param(
    [switch]$SkipE2E,
    [switch]$KeepUp,
    [switch]$NoScans,
    [int]$HttpPort = 18080,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = "Continue"

foreach ($arg in $ExtraArgs) {
    switch ($arg) {
        "--skip-e2e" { $SkipE2E = $true }
        "--keep-up"  { $KeepUp = $true }
        "--no-scans" { $NoScans = $true }
        default {
            Write-Error "Unknown argument: $arg. Valid flags: -SkipE2E/--skip-e2e, -KeepUp/--keep-up, -NoScans/--no-scans"
            exit 2
        }
    }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

if (Test-Path "C:\Program Files\Docker\Docker\resources\bin") {
    $env:Path += ";C:\Program Files\Docker\Docker\resources\bin"
}
if (Test-Path "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin") {
    $env:Path += ";$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
}

$Project = "threatnexus-verify"
$Results = [System.Collections.Generic.List[object]]::new()
$script:HasFailed = $false

function Add-Result($Name, $Status, $Detail) {
    $Results.Add([pscustomobject]@{ Status = $Status; Check = $Name; Detail = $Detail })
    Write-Host "[$Status] $Name - $Detail"
    if ($Status -eq "FAIL") { $script:HasFailed = $true }
}

function Find-Tool($Name, $Candidates = @()) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($c in $Candidates) {
        $full = Join-Path $RepoRoot $c
        if (Test-Path $full) { return $full }
    }
    return $null
}

$GitSha = (git rev-parse HEAD 2>$null)
if (-not $GitSha) { $GitSha = "dev" }
$GitShaShort = (git rev-parse --short=7 HEAD 2>$null)
if (-not $GitShaShort) { $GitShaShort = "dev" }
$Dirty = git status --porcelain 2>$null
$TagSuffix = if ($Dirty) { "-dirty" } else { "" }

$VerifyEnvFile = Join-Path $env:TEMP "threatnexus-verify-$PID.env"
$VerifyPgPass = "verify_throwaway_pg_pass_2026"
$VerifyJwtSecret = "verify-throwaway-jwt-secret-key-min-32-chars-ok"
@"
VERSION=2.0.0
GIT_SHA=$GitSha
APP_COMMIT_SHA=$GitSha
GIT_SHA_SHORT=$GitShaShort$TagSuffix
BUILD_DATE=$((Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
HTTP_PORT=$HttpPort
POSTGRES_DB=threatnexus_verify
POSTGRES_USER=threatnexus_verify
POSTGRES_PASSWORD=$VerifyPgPass
DATABASE_URL=postgresql+psycopg://threatnexus_verify:${VerifyPgPass}@db:5432/threatnexus_verify
ENVIRONMENT=production
EXPOSE_DOCS=false
SEED_ON_STARTUP=false
JWT_SECRET=$VerifyJwtSecret
JWT_ALGORITHM=HS256
JWT_EXPIRE_MINUTES=240
BCRYPT_ROUNDS=12
CORS_ORIGINS=http://127.0.0.1:${HttpPort},http://localhost:${HttpPort}
MAX_UPLOAD_MB=20
RATE_LIMIT_ENABLED=true
RATE_LIMIT_LOGIN_PER_MIN=30
RATE_LIMIT_UPLOAD_PER_MIN=30
VITE_API_BASE_URL=/api
VITE_USE_DEMO_DATA=false
"@ | Set-Content -Path $VerifyEnvFile -Encoding ASCII

$env:VERSION = "2.0.0"
$env:GIT_SHA = $GitSha
$env:GIT_SHA_SHORT = "$GitShaShort$TagSuffix"
$env:HTTP_PORT = "$HttpPort"
$env:POSTGRES_DB = "threatnexus_verify"
$env:POSTGRES_USER = "threatnexus_verify"
$env:POSTGRES_PASSWORD = $VerifyPgPass
$env:JWT_SECRET = $VerifyJwtSecret

$DockerExe = Find-Tool "docker"
$HadolintExe = Find-Tool "hadolint"
$NpmExe = Find-Tool "npm"
$PythonExe = Find-Tool "python" @("backend\.venv\Scripts\python.exe", ".venv\Scripts\python.exe")
if (Test-Path (Join-Path $RepoRoot "backend\.venv\Scripts\python.exe")) {
    $PythonExe = Join-Path $RepoRoot "backend\.venv\Scripts\python.exe"
}
$RuffExe = Find-Tool "ruff" @("backend\.venv\Scripts\ruff.exe", ".venv\Scripts\ruff.exe")
$PipAuditExe = Find-Tool "pip-audit" @("backend\.venv\Scripts\pip-audit.exe", ".venv\Scripts\pip-audit.exe")
$GitleaksExe = Find-Tool "gitleaks"
$TrivyExe = Find-Tool "trivy"

$DockerDaemonReady = $false
if ($DockerExe) {
    & $DockerExe info 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { $DockerDaemonReady = $true }
}

try {
    Write-Host "`n=== 1. Static Checks (Compose Config, Hadolint, Lint) ==="
    if ($DockerExe) {
        & $DockerExe compose --env-file $VerifyEnvFile -f docker-compose.yml config -q 2>&1 | Out-Null
        $c1 = $LASTEXITCODE
        & $DockerExe compose --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml config -q 2>&1 | Out-Null
        $c2 = $LASTEXITCODE
        if ($c1 -eq 0 -and $c2 -eq 0) {
            Add-Result "Compose config (dev + prod)" "PASS" "Valid"
        } else {
            Add-Result "Compose config (dev + prod)" "FAIL" "dev=$c1 prod=$c2"
        }
    } else {
        Add-Result "Compose config (dev + prod)" "BLOCKED" "docker CLI not installed"
    }

    if ($HadolintExe) {
        & $HadolintExe backend/Dockerfile frontend/Dockerfile 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Add-Result "Hadolint" "PASS" "Dockerfiles clean" }
        else { Add-Result "Hadolint" "FAIL" "Exit $LASTEXITCODE" }
    } else {
        Add-Result "Hadolint" "BLOCKED" "hadolint not installed"
    }

    if ($NpmExe) {
        Push-Location "$RepoRoot\frontend"
        & $NpmExe run lint
        $lintCode = $LASTEXITCODE
        Pop-Location
        if ($lintCode -eq 0) { Add-Result "Frontend lint" "PASS" "eslint clean" }
        else { Add-Result "Frontend lint" "FAIL" "Exit $lintCode" }
    } else {
        Add-Result "Frontend lint" "BLOCKED" "npm not installed"
    }

    if ($RuffExe) {
        Push-Location "$RepoRoot\backend"
        & $RuffExe check app tests
        $ruffCode = $LASTEXITCODE
        Pop-Location
        if ($ruffCode -eq 0) { Add-Result "Backend lint (ruff)" "PASS" "ruff clean" }
        else { Add-Result "Backend lint (ruff)" "FAIL" "Exit $ruffCode" }
    } else {
        Add-Result "Backend lint (ruff)" "BLOCKED" "ruff not installed"
    }

    Write-Host "`n=== 2. Frontend & Backend Test Suites + Coverage ==="
    if ($NpmExe -and (Test-Path "$RepoRoot\frontend\node_modules")) {
        Push-Location "$RepoRoot\frontend"
        & npx.cmd vitest run --coverage
        $feCode = $LASTEXITCODE
        Pop-Location
        if ($feCode -eq 0) { Add-Result "Frontend tests + coverage" "PASS" "vitest --coverage passed" }
        else { Add-Result "Frontend tests + coverage" "FAIL" "Exit $feCode" }
    } else {
        Add-Result "Frontend tests + coverage" "BLOCKED" "npm or frontend/node_modules missing"
    }

    if ($PythonExe) {
        & $PythonExe -m pytest --version 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Push-Location "$RepoRoot\backend"
            $prevJwt = $env:JWT_SECRET
            $prevDb = $env:DATABASE_URL
            Remove-Item Env:JWT_SECRET -ErrorAction SilentlyContinue
            Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue
            try {
                & $PythonExe -m pytest -v --cov=app --cov-report=term-missing
                $beCode = $LASTEXITCODE
            } finally {
                if ($null -ne $prevJwt) { $env:JWT_SECRET = $prevJwt }
                if ($null -ne $prevDb) { $env:DATABASE_URL = $prevDb }
                Pop-Location
            }
            if ($beCode -eq 0) { Add-Result "Backend tests + coverage" "PASS" "pytest --cov passed" }
            else { Add-Result "Backend tests + coverage" "FAIL" "Exit $beCode" }
        } else {
            Add-Result "Backend tests + coverage" "BLOCKED" "pytest not installed"
        }
    } else {
        Add-Result "Backend tests + coverage" "BLOCKED" "Python not found"
    }

    Write-Host "`n=== 3-7. Container Build, Smoke, Hardening, Persistence & Backup/Restore ==="
    if (-not $DockerDaemonReady) {
        Add-Result "Container E2E, smoke, persistence & restore" "BLOCKED" "Docker daemon not running (open //./pipe/dockerDesktopLinuxEngine failed)"
    } else {
        & "$PSScriptRoot\build-images.ps1"
        $bCode = $LASTEXITCODE
        $BeLabels = ((& $DockerExe inspect --format "{{json .Config.Labels}}" threatnexus-backend:latest) | ConvertFrom-Json)
        $FeLabels = ((& $DockerExe inspect --format "{{json .Config.Labels}}" threatnexus-frontend:latest) | ConvertFrom-Json)
        $BeRev = "$($BeLabels.'org.opencontainers.image.revision')".Trim()
        $FeRev = "$($FeLabels.'org.opencontainers.image.revision')".Trim()
        if ($bCode -eq 0 -and $BeRev -eq $GitSha -and $FeRev -eq $GitSha) {
            Add-Result "Image builds + OCI labels" "PASS" "revision=$GitSha"
        } else {
            Add-Result "Image builds + OCI labels" "FAIL" "build=$bCode BE=$BeRev FE=$FeRev expected=$GitSha"
        }

        $ComposeArgs = @("compose", "-p", $Project, "--env-file", $VerifyEnvFile, "-f", "docker-compose.yml", "-f", "docker-compose.prod.yml")
        & $DockerExe @ComposeArgs up -d --wait
        if ($LASTEXITCODE -eq 0) { Add-Result "Stack healthy (compose up --wait)" "PASS" "All services healthy" }
        else { Add-Result "Stack healthy (compose up --wait)" "FAIL" "Compose stack failed to become healthy" }

        & $DockerExe @ComposeArgs exec -T frontend nginx -t 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Add-Result "nginx -t" "PASS" "Config syntax ok" }
        else { Add-Result "nginx -t" "FAIL" "nginx -t failed" }

        # Fresh empty DB migration + second run no-op
        & $DockerExe @ComposeArgs exec -T db psql -U threatnexus_verify -d postgres -c "DROP DATABASE IF EXISTS threatnexus_mig_check; CREATE DATABASE threatnexus_mig_check;" 2>&1 | Out-Null
        $m1 = $LASTEXITCODE
        & $DockerExe @ComposeArgs exec -T -e "DATABASE_URL=postgresql+psycopg://threatnexus_verify:${VerifyPgPass}@db:5432/threatnexus_mig_check" backend alembic upgrade head 2>&1 | Out-Null
        $m2 = $LASTEXITCODE
        & $DockerExe @ComposeArgs exec -T -e "DATABASE_URL=postgresql+psycopg://threatnexus_verify:${VerifyPgPass}@db:5432/threatnexus_mig_check" backend alembic upgrade head 2>&1 | Out-Null
        $m3 = $LASTEXITCODE
        & $DockerExe @ComposeArgs exec -T db psql -U threatnexus_verify -d postgres -c "DROP DATABASE IF EXISTS threatnexus_mig_check;" 2>&1 | Out-Null
        if ($m1 -eq 0 -and $m2 -eq 0 -and $m3 -eq 0) {
            Add-Result "Migrations (fresh + no-op rerun)" "PASS" "alembic upgrade head clean on empty DB and idempotent"
        } else {
            Add-Result "Migrations (fresh + no-op rerun)" "FAIL" "m1=$m1 m2=$m2 m3=$m3"
        }

        & $DockerExe @ComposeArgs exec -T backend python /app/scripts/seed_database.py | Out-Null

        $Base = "http://127.0.0.1:$HttpPort"
        $RootResp = Invoke-WebRequest -Uri "$Base/" -UseBasicParsing
        $DeepResp = Invoke-WebRequest -Uri "$Base/incidents" -UseBasicParsing
        if ($RootResp.StatusCode -eq 200 -and $DeepResp.StatusCode -eq 200 -and $DeepResp.Content -match "ThreatNexus") {
            Add-Result "SPA & deep link (/incidents)" "PASS" "HTTP 200"
        } else {
            Add-Result "SPA & deep link (/incidents)" "FAIL" "Root=$($RootResp.StatusCode) Deep=$($DeepResp.StatusCode)"
        }

        $HealthJson = Invoke-RestMethod -Uri "$Base/api/health"
        $VerJson = Invoke-RestMethod -Uri "$Base/version.json"
        if ($HealthJson.status -eq "ok" -and $HealthJson.database -eq "ok" -and $HealthJson.commit -eq $GitSha -and $VerJson.commit -eq $GitSha) {
            Add-Result "Traceability (/api/health + /version.json)" "PASS" "commit=$GitSha"
        } else {
            Add-Result "Traceability (/api/health + /version.json)" "FAIL" "health=$($HealthJson.commit) ver=$($VerJson.commit)"
        }

        $HasSecHeaders = ($RootResp.Headers["X-Content-Type-Options"] -eq "nosniff") -and ($RootResp.Headers["X-Frame-Options"] -eq "DENY") -and [bool]$RootResp.Headers["Referrer-Policy"] -and [bool]$RootResp.Headers["Content-Security-Policy"] -and (-not $RootResp.Headers["Server"] -or $RootResp.Headers["Server"] -notmatch "\d+\.\d+")
        if ($HasSecHeaders) {
            Add-Result "Security headers & Server suppression" "PASS" "CSP/nosniff/DENY/Referrer-Policy present; no Server version"
        } else {
            Add-Result "Security headers & Server suppression" "FAIL" "Missing security headers or Server leaked"
        }

        try {
            Invoke-WebRequest -Uri "$Base/api/iocs" -UseBasicParsing | Out-Null
            Add-Result "Anonymous /api/iocs -> 401" "FAIL" "Expected 401"
        } catch {
            $Code = $_.Exception.Response.StatusCode.value__
            if ($Code -eq 401) { Add-Result "Anonymous /api/iocs -> 401" "PASS" "401 Unauthorized" }
            else { Add-Result "Anonymous /api/iocs -> 401" "FAIL" "Got $Code" }
        }

        $AdminLogin = Invoke-RestMethod -Uri "$Base/api/auth/login" -Method Post -ContentType "application/json" -Body '{"email":"admin@threatnexus.demo","password":"Admin#Demo1"}'
        $ViewerLogin = Invoke-RestMethod -Uri "$Base/api/auth/login" -Method Post -ContentType "application/json" -Body '{"email":"viewer@threatnexus.demo","password":"Viewer#Demo1"}'
        $AdminHdr = @{ Authorization = "Bearer $($AdminLogin.access_token)" }
        $ViewerHdr = @{ Authorization = "Bearer $($ViewerLogin.access_token)" }

        $IocsResp = Invoke-RestMethod -Uri "$Base/api/iocs" -Headers $AdminHdr
        try {
            Invoke-RestMethod -Uri "$Base/api/audit-logs" -Headers $ViewerHdr | Out-Null
            Add-Result "Auth 200 & RBAC 403" "FAIL" "Viewer allowed on /api/audit-logs"
        } catch {
            $Code403 = $_.Exception.Response.StatusCode.value__
            if ($Code403 -eq 403 -and $IocsResp.total -ge 5) {
                Add-Result "Auth 200 & RBAC 403" "PASS" "Admin /api/iocs total=$($IocsResp.total); Viewer /api/audit-logs -> 403"
            } else {
                Add-Result "Auth 200 & RBAC 403" "FAIL" "Viewer code=$Code403"
            }
        }

        Add-Result "WebSocket handshake" "NOT IMPLEMENTED" "Backend WS route not implemented; UI uses simulated EventTarget bus"

        try {
            Invoke-WebRequest -Uri "$Base/api/nonexistent-route-test" -Headers $AdminHdr -UseBasicParsing | Out-Null
            Add-Result "Unknown API route JSON" "FAIL" "Expected 404"
        } catch {
            $Stream = $_.Exception.Response.GetResponseStream()
            $Reader = New-Object System.IO.StreamReader($Stream)
            $ErrBody = $Reader.ReadToEnd()
            if ($ErrBody -match "Not Found" -and $ErrBody -notmatch "Traceback") {
                Add-Result "Unknown API route JSON" "PASS" "404 JSON without stack trace"
            } else {
                Add-Result "Unknown API route JSON" "FAIL" "$ErrBody"
            }
        }

        $TmpTxt = Join-Path $env:TEMP "tn_verify_upload_$PID.txt"
        "ThreatNexus verify upload test payload" | Set-Content -Path $TmpTxt -Encoding ASCII
        $EvdId = $null
        try {
            $UploadJson = & curl.exe -sf -H "Authorization: Bearer $($AdminLogin.access_token)" -F "incident_id=INC-2026-0042" -F "evidence_type=ARTIFACT" -F "source=verify-script" -F "file=@$TmpTxt;type=text/plain" "$Base/api/evidence/upload"
            if ($LASTEXITCODE -eq 0 -and $UploadJson) {
                $EvdObj = $UploadJson | ConvertFrom-Json
                $EvdId = $EvdObj.id
                $FetchedEvd = Invoke-RestMethod -Uri "$Base/api/evidence/$EvdId" -Headers $AdminHdr
                if ($FetchedEvd.sha256) {
                    Add-Result "Upload via Nginx & metadata fetch" "PASS" "Evidence $($FetchedEvd.evidence_code) sha256=$($FetchedEvd.sha256.Substring(0,12))..."
                } else {
                    Add-Result "Upload via Nginx & metadata fetch" "FAIL" "Missing sha256 in metadata"
                }
            } else {
                Add-Result "Upload via Nginx & metadata fetch" "FAIL" "curl exit $LASTEXITCODE"
            }
        } finally {
            Remove-Item $TmpTxt -ErrorAction SilentlyContinue
        }

        $BeUid = (& $DockerExe @ComposeArgs exec -T backend id -u).Trim()
        $FeUid = (& $DockerExe @ComposeArgs exec -T frontend id -u).Trim()
        $DbPorts = (& $DockerExe @ComposeArgs port db 5432 2>&1) | Out-String
        $DbUnexposed = ($DbPorts -match "no public port") -or ($DbPorts -match "error") -or ([string]::IsNullOrWhiteSpace($DbPorts))
        $HistoryMatch = (& $DockerExe history --no-trunc threatnexus-backend:latest threatnexus-frontend:latest) | Select-String -Pattern "POSTGRES_PASSWORD=|JWT_SECRET=|Admin#Demo1"
        if ([int]$BeUid -ne 0 -and [int]$FeUid -ne 0 -and (-not $HistoryMatch) -and $DbUnexposed) {
            Add-Result "Hardening (non-root, unexposed DB, clean layers)" "PASS" "BE uid=$BeUid, FE uid=$FeUid, DB unexposed"
        } else {
            Add-Result "Hardening (non-root, unexposed DB, clean layers)" "FAIL" "BE=$BeUid FE=$FeUid DbPorts=$DbPorts"
        }

        $CreatedIoc = Invoke-RestMethod -Uri "$Base/api/iocs" -Method Post -Headers $AdminHdr -ContentType "application/json" -Body '{"value":"198.51.100.222","threat_category":"Verify Persistence"}'
        $CreatedId = $CreatedIoc.ioc.id
        & $DockerExe @ComposeArgs restart backend db | Out-Null
        Start-Sleep -Seconds 5
        $AfterRestart = Invoke-RestMethod -Uri "$Base/api/iocs/$CreatedId" -Headers $AdminHdr
        & $DockerExe @ComposeArgs down | Out-Null
        & $DockerExe @ComposeArgs up -d --wait | Out-Null
        $AfterRecreate = Invoke-RestMethod -Uri "$Base/api/iocs/$CreatedId" -Headers $AdminHdr
        $EvdReverify = if ($EvdId) { Invoke-RestMethod -Method Post -Uri "$Base/api/evidence/$EvdId/verify" -Headers $AdminHdr } else { $null }
        if ($AfterRestart.normalized_value -eq "198.51.100.222" -and $AfterRecreate.normalized_value -eq "198.51.100.222" -and ($null -eq $EvdReverify -or $EvdReverify.integrity_status -eq "VERIFIED")) {
            Add-Result "Persistence across restart & down/up" "PASS" "IOC $CreatedId intact"
        } else {
            Add-Result "Persistence across restart & down/up" "FAIL" "Record or evidence missing after restart/recreate"
        }

        & $DockerExe @ComposeArgs exec -T db sh -c "pg_dump -U threatnexus_verify -Fc threatnexus_verify > /tmp/verify.dump"
        $CountBefore = (& $DockerExe @ComposeArgs exec -T db psql -U threatnexus_verify -d threatnexus_verify -tAc "SELECT count(*) FROM iocs;").Trim()
        & $DockerExe @ComposeArgs exec -T db psql -U threatnexus_verify -d threatnexus_verify -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" | Out-Null
        & $DockerExe @ComposeArgs exec -T db pg_restore -U threatnexus_verify -d threatnexus_verify --no-owner /tmp/verify.dump | Out-Null
        $CountAfter = (& $DockerExe @ComposeArgs exec -T db psql -U threatnexus_verify -d threatnexus_verify -tAc "SELECT count(*) FROM iocs;").Trim()
        if ($CountBefore -eq $CountAfter -and [int]$CountAfter -gt 0) {
            Add-Result "Backup -> wipe -> restore" "PASS" "iocs count before=$CountBefore after=$CountAfter"
        } else {
            Add-Result "Backup -> wipe -> restore" "FAIL" "before=$CountBefore after=$CountAfter"
        }

        if (-not $SkipE2E) {
            Push-Location "$RepoRoot\frontend"
            $env:E2E_BASE_URL = $Base
            & npx.cmd playwright test
            $pwCode = $LASTEXITCODE
            Pop-Location
            Add-Result "Playwright E2E" $(if ($pwCode -eq 0) { "PASS" } else { "FAIL" }) "exit=$pwCode ($Base)"
        } else {
            Add-Result "Playwright E2E" "NOT RUN" "-SkipE2E specified"
        }
    }

    Write-Host "`n=== 8. Security & Dependency Scans ==="
    if ($NoScans) {
        Add-Result "Security scans" "NOT RUN" "-NoScans specified"
    } else {
        if ($NpmExe -and (Test-Path "$RepoRoot\frontend\package-lock.json")) {
            Push-Location "$RepoRoot\frontend"
            & $NpmExe audit --omit=dev | Out-Null
            $naCode = $LASTEXITCODE
            Pop-Location
            Add-Result "npm audit --omit=dev" $(if ($naCode -eq 0) { "PASS" } else { "FAIL" }) "exit=$naCode"
        } else {
            Add-Result "npm audit --omit=dev" "BLOCKED" "npm or package-lock.json missing"
        }

        if ($PipAuditExe) {
            & $PipAuditExe -r "$RepoRoot\backend\requirements.txt" | Out-Null
            Add-Result "pip-audit" $(if ($LASTEXITCODE -eq 0) { "PASS" } else { "FAIL" }) "exit=$LASTEXITCODE"
        } else {
            Add-Result "pip-audit" "BLOCKED" "pip-audit not installed"
        }

        if ($GitleaksExe) {
            & $GitleaksExe detect --redact --source $RepoRoot | Out-Null
            Add-Result "gitleaks" $(if ($LASTEXITCODE -eq 0) { "PASS" } else { "FAIL" }) "exit=$LASTEXITCODE"
        } else {
            Add-Result "gitleaks" "BLOCKED" "gitleaks not installed"
        }

        if ($TrivyExe -and $DockerDaemonReady) {
            & $TrivyExe image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 threatnexus-backend:latest | Out-Null
            $t1 = $LASTEXITCODE
            & $TrivyExe image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 threatnexus-frontend:latest | Out-Null
            $t2 = $LASTEXITCODE
            Add-Result "trivy image" $(if ($t1 -eq 0 -and $t2 -eq 0) { "PASS" } else { "FAIL" }) "be=$t1 fe=$t2"
        } else {
            Add-Result "trivy image" "BLOCKED" "trivy binary or Docker daemon unavailable"
        }
    }

    Write-Host "`n=== 9. Docs & Env Consistency ==="
    if ($PythonExe) {
        & $PythonExe "$RepoRoot\scripts\check_docs_consistency.py" | Out-Null
        Add-Result "Docs link & env consistency" $(if ($LASTEXITCODE -eq 0) { "PASS" } else { "FAIL" }) "exit=$LASTEXITCODE"
    } else {
        Add-Result "Docs link & env consistency" "BLOCKED" "Python not found"
    }
}
finally {
    if (-not $KeepUp -and $DockerDaemonReady) {
        & $DockerExe compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml down -v --remove-orphans 2>$null | Out-Null
    }
    Remove-Item $VerifyEnvFile -ErrorAction SilentlyContinue
}

Write-Host "`n=== VERIFICATION SUMMARY ==="
$Results | Format-Table -AutoSize Status, Check, Detail | Out-String | Write-Host
if ($script:HasFailed) { exit 1 }
exit 0
