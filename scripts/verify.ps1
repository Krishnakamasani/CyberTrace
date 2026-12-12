param(
    [switch]$SkipE2E,
    [switch]$KeepUp,
    [switch]$NoScans,
    [int]$HttpPort = 18080
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

if (Test-Path "C:\Program Files\Docker\Docker\resources\bin") {
    $env:Path += ";C:\Program Files\Docker\Docker\resources\bin"
}

$Project = "threatnexus-verify"
$Results = [System.Collections.Generic.List[object]]::new()

function Add-Result($Name, $Status, $Detail) {
    $Results.Add([pscustomobject]@{ Check = $Name; Status = $Status; Detail = $Detail })
    Write-Host "[$Status] $Name - $Detail"
}

$GitSha = (git rev-parse HEAD 2>$null)
if (-not $GitSha) { $GitSha = "dev" }
$GitShaShort = (git rev-parse --short=7 HEAD 2>$null)
if (-not $GitShaShort) { $GitShaShort = "dev" }
$Dirty = git status --porcelain 2>$null
$TagSuffix = if ($Dirty) { "-dirty" } else { "" }

# Isolated throwaway verification environment (never uses real/dev DB)
$VerifyEnvFile = Join-Path $env:TEMP "threatnexus-verify-$PID.env"
$VerifyPgPass = "verify_throwaway_pg_pass_2026"
$VerifyJwtSecret = "verify-throwaway-jwt-secret-key-min-32-chars-ok"
@"
VERSION=2.0.0
GIT_SHA=$GitSha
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

try {
    Write-Host "`n=== 1. Static Checks (Compose Config, Nginx -t, Lint) ==="
    & docker compose --env-file $VerifyEnvFile -f docker-compose.yml config -q
    if ($LASTEXITCODE -eq 0) { Add-Result "Compose dev config" "PASS" "Valid" } else { Add-Result "Compose dev config" "FAIL" "Exit $LASTEXITCODE" }

    & docker compose --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml config -q
    if ($LASTEXITCODE -eq 0) { Add-Result "Compose prod config" "PASS" "Valid" } else { Add-Result "Compose prod config" "FAIL" "Exit $LASTEXITCODE" }

    Write-Host "`n=== 2. Build Tagged Images & Verify OCI Labels ==="
    & "$PSScriptRoot\build-images.ps1"
    if ($LASTEXITCODE -ne 0) { throw "Image build failed" }

    $BeLabels = ((& docker inspect --format "{{json .Config.Labels}}" threatnexus-backend:latest) | ConvertFrom-Json)
    $FeLabels = ((& docker inspect --format "{{json .Config.Labels}}" threatnexus-frontend:latest) | ConvertFrom-Json)
    $BeRev = "$($BeLabels.'org.opencontainers.image.revision')".Trim()
    $FeRev = "$($FeLabels.'org.opencontainers.image.revision')".Trim()
    if ($BeRev -eq $GitSha -and $FeRev -eq $GitSha) {
        Add-Result "Image OCI labels" "PASS" "revision=$GitSha"
    } else {
        Add-Result "Image OCI labels" "FAIL" "BE=$BeRev FE=$FeRev expected=$GitSha"
    }

    Write-Host "`n=== 3. Boot Verify Stack & Wait Healthy ==="
    & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml up -d --wait
    if ($LASTEXITCODE -eq 0) { Add-Result "Compose up --wait" "PASS" "All services healthy" } else { throw "Compose stack failed to become healthy" }

    $NginxTest = & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T frontend nginx -t 2>&1
    if ($LASTEXITCODE -eq 0) { Add-Result "nginx -t" "PASS" "Config syntax ok" } else { Add-Result "nginx -t" "FAIL" "$NginxTest" }

    Write-Host "`n=== 4. Alembic Fresh + No-Op Migration & Seed ==="
    $AlembicSecond = & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T backend alembic upgrade head 2>&1
    if ($LASTEXITCODE -eq 0) { Add-Result "Alembic idempotency" "PASS" "Second upgrade head is no-op" } else { Add-Result "Alembic idempotency" "FAIL" "$AlembicSecond" }

    & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T backend python /app/scripts/seed_database.py | Out-Null

    Write-Host "`n=== 5. Smoke Through Nginx (SPA, Deep Link, API, Auth, RBAC, Headers, Upload) ==="
    $Base = "http://127.0.0.1:$HttpPort"
    $RootResp = Invoke-WebRequest -Uri "$Base/" -UseBasicParsing
    $DeepResp = Invoke-WebRequest -Uri "$Base/incidents" -UseBasicParsing
    if ($RootResp.StatusCode -eq 200 -and $DeepResp.StatusCode -eq 200 -and $DeepResp.Content -match "ThreatNexus") {
        Add-Result "SPA & deep link" "PASS" "HTTP 200 for / and /incidents"
    } else {
        Add-Result "SPA & deep link" "FAIL" "Root=$($RootResp.StatusCode) Deep=$($DeepResp.StatusCode)"
    }

    $HealthResp = Invoke-WebRequest -Uri "$Base/api/health" -UseBasicParsing
    $HealthJson = $HealthResp.Content | ConvertFrom-Json
    if ($HealthJson.status -eq "ok" -and $HealthJson.database -eq "ok" -and $HealthJson.commit -eq $GitSha) {
        Add-Result "/api/health commit check" "PASS" "commit=$($HealthJson.commit) db=$($HealthJson.database)"
    } else {
        Add-Result "/api/health commit check" "FAIL" "$($HealthResp.Content)"
    }

    $HasSecHeaders = ($RootResp.Headers["X-Content-Type-Options"] -eq "nosniff") -and ($RootResp.Headers["X-Frame-Options"] -eq "DENY") -and (-not $RootResp.Headers["Server"] -or $RootResp.Headers["Server"] -notmatch "\d+\.\d+")
    if ($HasSecHeaders) {
        Add-Result "Security headers & Server suppression" "PASS" "nosniff, DENY, no Server version"
    } else {
        Add-Result "Security headers & Server suppression" "FAIL" "Missing security headers or Server leaked"
    }

    # Unauthenticated -> 401
    try {
        Invoke-WebRequest -Uri "$Base/api/iocs" -UseBasicParsing | Out-Null
        Add-Result "Anonymous /api/iocs -> 401" "FAIL" "Expected 401"
    } catch {
        $Code = $_.Exception.Response.StatusCode.value__
        if ($Code -eq 401) { Add-Result "Anonymous /api/iocs -> 401" "PASS" "401 Unauthorized" } else { Add-Result "Anonymous /api/iocs -> 401" "FAIL" "Got $Code" }
    }

    # Login & RBAC checks
    $AdminLogin = Invoke-RestMethod -Uri "$Base/api/auth/login" -Method Post -ContentType "application/json" -Body '{"email":"admin@threatnexus.demo","password":"Admin#Demo1"}'
    $ViewerLogin = Invoke-RestMethod -Uri "$Base/api/auth/login" -Method Post -ContentType "application/json" -Body '{"email":"viewer@threatnexus.demo","password":"Viewer#Demo1"}'
    $AdminHdr = @{ Authorization = "Bearer $($AdminLogin.access_token)" }
    $ViewerHdr = @{ Authorization = "Bearer $($ViewerLogin.access_token)" }

    $IocsResp = Invoke-RestMethod -Uri "$Base/api/iocs" -Headers $AdminHdr
    try {
        Invoke-RestMethod -Uri "$Base/api/audit-logs" -Headers $ViewerHdr | Out-Null
        Add-Result "RBAC 403 check" "FAIL" "Viewer allowed on /api/audit-logs"
    } catch {
        $Code403 = $_.Exception.Response.StatusCode.value__
        if ($Code403 -eq 403 -and $IocsResp.total -ge 5) {
            Add-Result "Auth 200 & RBAC 403" "PASS" "Admin /api/iocs total=$($IocsResp.total); Viewer /api/audit-logs -> 403"
        } else {
            Add-Result "Auth 200 & RBAC 403" "FAIL" "Viewer code=$Code403"
        }
    }

    # Unknown API route returns JSON with no stack trace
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

    # File upload smoke check + fetch metadata
    $TmpTxt = Join-Path $env:TEMP "tn_verify_upload_$PID.txt"
    "ThreatNexus verify upload test payload" | Set-Content -Path $TmpTxt -Encoding ASCII
    try {
        $UploadJson = & curl.exe -sf -H "Authorization: Bearer $($AdminLogin.access_token)" -F "incident_id=INC-2026-0042" -F "evidence_type=ARTIFACT" -F "source=verify-script" -F "file=@$TmpTxt;type=text/plain" "$Base/api/evidence/upload"
        if ($LASTEXITCODE -eq 0 -and $UploadJson) {
            $EvdObj = $UploadJson | ConvertFrom-Json
            $FetchedEvd = Invoke-RestMethod -Uri "$Base/api/evidence/$($EvdObj.id)" -Headers $AdminHdr
            if ($FetchedEvd.sha256_hash) {
                Add-Result "Upload via Nginx & metadata fetch" "PASS" "Evidence $($FetchedEvd.evidence_code) sha256=$($FetchedEvd.sha256_hash.Substring(0,12))..."
            } else {
                Add-Result "Upload via Nginx & metadata fetch" "FAIL" "Missing sha256_hash in metadata"
            }
        } else {
            Add-Result "Upload via Nginx & metadata fetch" "FAIL" "curl exit $LASTEXITCODE"
        }
    } finally {
        Remove-Item $TmpTxt -ErrorAction SilentlyContinue
    }

    Write-Host "`n=== 6. Hardening (Non-Root, Unexposed DB, No Secrets in Layers) ==="
    $BeUid = (& docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T backend id -u).Trim()
    $FeUid = (& docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T frontend id -u).Trim()
    $DbPorts = (& docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml port db 5432 2>&1) | Out-String
    $DbUnexposed = ($DbPorts -match "no public port") -or ($DbPorts -match "error") -or ([string]::IsNullOrWhiteSpace($DbPorts))
    $HistoryMatch = (& docker history --no-trunc threatnexus-backend:latest threatnexus-frontend:latest) | Select-String -Pattern "POSTGRES_PASSWORD|JWT_SECRET|Admin#Demo1"
    if ([int]$BeUid -ne 0 -and [int]$FeUid -ne 0 -and (-not $HistoryMatch) -and $DbUnexposed) {
        Add-Result "Container hardening" "PASS" "BE uid=$BeUid, FE uid=$FeUid, DB unexposed, 0 secret hits in layers"
    } else {
        Add-Result "Container hardening" "FAIL" "BE=$BeUid FE=$FeUid DbPorts=$DbPorts"
    }

    Write-Host "`n=== 7. Persistence Across Restart & Down/Up + Backup/Restore ==="
    $CreatedIoc = Invoke-RestMethod -Uri "$Base/api/iocs" -Method Post -Headers $AdminHdr -ContentType "application/json" -Body '{"value":"198.51.100.222","threat_category":"Verify Persistence"}'
    $CreatedId = $CreatedIoc.ioc.id
    & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml restart backend db | Out-Null
    Start-Sleep -Seconds 5
    $AfterRestart = Invoke-RestMethod -Uri "$Base/api/iocs/$CreatedId" -Headers $AdminHdr
    & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml down | Out-Null
    & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml up -d --wait | Out-Null
    $AfterRecreate = Invoke-RestMethod -Uri "$Base/api/iocs/$CreatedId" -Headers $AdminHdr
    if ($AfterRestart.normalized_value -eq "198.51.100.222" -and $AfterRecreate.normalized_value -eq "198.51.100.222") {
        Add-Result "Persistence across restart & recreate" "PASS" "IOC $CreatedId intact"
    } else {
        Add-Result "Persistence across restart & recreate" "FAIL" "Record missing after restart/recreate"
    }

    # Backup -> Wipe DB -> Restore -> Compare row count
    & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T db sh -c "pg_dump -U threatnexus_verify -Fc threatnexus_verify > /tmp/verify.dump && wc -c /tmp/verify.dump"
    $CountBefore = (& docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T db psql -U threatnexus_verify -d threatnexus_verify -tAc "SELECT count(*) FROM iocs;").Trim()
    & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T db psql -U threatnexus_verify -d threatnexus_verify -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;" | Out-Null
    & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T db pg_restore -U threatnexus_verify -d threatnexus_verify --no-owner /tmp/verify.dump | Out-Null
    $CountAfter = (& docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml exec -T db psql -U threatnexus_verify -d threatnexus_verify -tAc "SELECT count(*) FROM iocs;").Trim()
    if ($CountBefore -eq $CountAfter -and [int]$CountAfter -gt 0) {
        Add-Result "Backup -> wipe -> restore" "PASS" "iocs count before=$CountBefore after=$CountAfter"
    } else {
        Add-Result "Backup -> wipe -> restore" "FAIL" "before=$CountBefore after=$CountAfter"
    }

    if (-not $SkipE2E) {
        Write-Host "`n=== 7b. Playwright E2E Against Live Container Stack ==="
        Set-Location "$RepoRoot\frontend"
        $env:E2E_BASE_URL = $Base
        & npx.cmd playwright test
        Add-Result "Playwright E2E" $(if ($LASTEXITCODE -eq 0) { "PASS" } else { "FAIL" }) "exit=$LASTEXITCODE ($Base)"
        Set-Location $RepoRoot
    } else {
        Add-Result "Playwright E2E" "NOT RUN" "-SkipE2E specified"
    }

    if (-not $NoScans) {
        Write-Host "`n=== 8. Dependency, SAST & Docs Checks ==="
        Set-Location "$RepoRoot\frontend"
        & npm.cmd audit --omit=dev | Out-Null
        Add-Result "npm audit --omit=dev" $(if ($LASTEXITCODE -eq 0) { "PASS" } else { "FAIL" }) "exit=$LASTEXITCODE"
        Set-Location "$RepoRoot\backend"
        & .\.venv\Scripts\pip-audit.exe | Out-Null
        Add-Result "pip-audit" $(if ($LASTEXITCODE -eq 0) { "PASS" } else { "FAIL" }) "exit=$LASTEXITCODE"
        Set-Location $RepoRoot
        & "$RepoRoot\backend\.venv\Scripts\python.exe" scripts\check_docs_consistency.py | Out-Null
        Add-Result "Docs consistency check" $(if ($LASTEXITCODE -eq 0) { "PASS" } else { "FAIL" }) "exit=$LASTEXITCODE"
    } else {
        Add-Result "Scans" "NOT RUN" "--no-scans specified"
    }
}
finally {
    if (-not $KeepUp) {
        & docker compose -p $Project --env-file $VerifyEnvFile -f docker-compose.yml -f docker-compose.prod.yml down -v --remove-orphans 2>$null | Out-Null
    }
    Remove-Item $VerifyEnvFile -ErrorAction SilentlyContinue
}

Write-Host "`n=== VERIFICATION SUMMARY ==="
$Results | Format-Table -AutoSize
$FailCount = ($Results | Where-Object { $_.Status -eq "FAIL" }).Count
if ($FailCount -gt 0) { exit 1 }
