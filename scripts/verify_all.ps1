<#
.SYNOPSIS
    ThreatNexus Unified Local Verification Runner (Phase 12).
    Produces per-check logs in reports/verification/logs/ and
    structured results in reports/verification/verification_results.json.
    Exit codes: 0 = all required PASS, 1 = any FAIL, 2 = any required BLOCKED/NOT RUN.
#>
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$LogDir = Join-Path $RepoRoot "reports\verification\logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$JsonPath = Join-Path $RepoRoot "reports\verification\verification_results.json"

$Results = [System.Collections.Generic.List[object]]::new()

function Add-Result {
    param(
        [string]$Check,
        [string]$Status,
        [bool]$Required,
        [string]$StartedAt,
        [int]$DurationMs,
        [string]$Command,
        [string]$Summary,
        [string]$LogPath
    )
    $Results.Add([ordered]@{
        check      = $Check
        status     = $Status
        required   = $Required
        startedAt  = $StartedAt
        durationMs = $DurationMs
        command    = $Command
        summary    = $Summary
        logPath    = $LogPath
    })
}

function Invoke-Check {
    param(
        [string]$Name,
        [bool]$Required,
        [string]$CommandText,
        [scriptblock]$Action
    )
    $started = (Get-Date).ToUniversalTime().ToString("o")
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $logRel = "reports/verification/logs/$Name.log"
    $logFull = Join-Path $RepoRoot $logRel
    $status = "FAIL"
    $summary = ""

    try {
        $output = & $Action 2>&1
        $code = $LASTEXITCODE
        $output | Out-File -FilePath $logFull -Encoding utf8
        if ($code -eq 0) {
            $status = "PASS"
            $summary = "Exited with code 0"
        } else {
            $status = "FAIL"
            $summary = "Exited with code $code"
        }
    } catch {
        $_ | Out-File -FilePath $logFull -Encoding utf8
        $status = "FAIL"
        $summary = $_.Exception.Message
    }
    $sw.Stop()
    Add-Result -Check $Name -Status $status -Required $Required -StartedAt $started -DurationMs ([int]$sw.ElapsedMilliseconds) -Command $CommandText -Summary $summary -LogPath $logRel
}

$VenvPy = Join-Path $RepoRoot "backend\.venv\Scripts\python.exe"
$VenvRuff = Join-Path $RepoRoot "backend\.venv\Scripts\ruff.exe"
$VenvMypy = Join-Path $RepoRoot "backend\.venv\Scripts\mypy.exe"
$VenvPytest = Join-Path $RepoRoot "backend\.venv\Scripts\pytest.exe"
$VenvBandit = Join-Path $RepoRoot "backend\.venv\Scripts\bandit.exe"
$VenvPipAudit = Join-Path $RepoRoot "backend\.venv\Scripts\pip-audit.exe"

# 1. Toolchain & pip check
if (Test-Path $VenvPy) {
    Invoke-Check -Name "backend_pip_check" -Required $true -CommandText "$VenvPy -m pip check" -Action {
        & $VenvPy -m pip check
    }
} else {
    Add-Result -Check "backend_pip_check" -Status "BLOCKED" -Required $true -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command "backend\.venv\Scripts\python.exe -m pip check" -Summary "BLOCKED: backend\.venv missing (run py -3.12 -m venv backend\.venv)" -LogPath ""
}

# 2. Ruff lint
if (Test-Path $VenvRuff) {
    Invoke-Check -Name "backend_ruff" -Required $true -CommandText "ruff check app tests" -Action {
        Set-Location (Join-Path $RepoRoot "backend")
        & $VenvRuff check app tests
    }
} else {
    Add-Result -Check "backend_ruff" -Status "BLOCKED" -Required $true -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command "ruff check app tests" -Summary "BLOCKED: ruff not installed in backend\.venv" -LogPath ""
}

# 3. Mypy type check
if (Test-Path $VenvMypy) {
    Invoke-Check -Name "backend_mypy" -Required $true -CommandText "mypy app --ignore-missing-imports" -Action {
        Set-Location (Join-Path $RepoRoot "backend")
        & $VenvMypy app --ignore-missing-imports
    }
} else {
    Add-Result -Check "backend_mypy" -Status "BLOCKED" -Required $true -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command "mypy app --ignore-missing-imports" -Summary "BLOCKED: mypy not installed in backend\.venv" -LogPath ""
}

# 4. Backend unit & security pytest + coverage
if (Test-Path $VenvPytest) {
    Invoke-Check -Name "backend_pytest_unit_security" -Required $true -CommandText "pytest -m 'not postgres' --cov=app" -Action {
        Set-Location (Join-Path $RepoRoot "backend")
        $env:PYTHONPATH = "$RepoRoot;$RepoRoot\backend"
        & $VenvPytest tests/test_auth.py tests/test_collectors.py tests/test_correlation.py tests/test_forensics.py tests/test_incident.py tests/test_ioc.py tests/test_migrations.py tests/test_risk.py tests/unit tests/security/test_injection_ssrf_uploads_headers.py tests/security/test_jwt_and_auth.py --cov=app --cov-report=term-missing -q
    }
} else {
    Add-Result -Check "backend_pytest_unit_security" -Status "BLOCKED" -Required $true -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command "pytest" -Summary "BLOCKED: pytest not installed in backend\.venv" -LogPath ""
}

# 5. Live PostgreSQL integration & authz matrix check
if ($env:TEST_DATABASE_URL -and (Test-Path $VenvPytest)) {
    Invoke-Check -Name "backend_postgres_integration" -Required $true -CommandText "pytest tests/integration tests/security/test_authz_matrix.py" -Action {
        Set-Location (Join-Path $RepoRoot "backend")
        $env:PYTHONPATH = "$RepoRoot;$RepoRoot\backend"
        & $VenvPytest tests/integration tests/security/test_authz_matrix.py -q
    }
} else {
    Add-Result -Check "backend_postgres_integration" -Status "BLOCKED" -Required $true -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command "pytest tests/integration tests/security/test_authz_matrix.py" -Summary "BLOCKED: TEST_DATABASE_URL not set (create threatnexus_test on PostgreSQL 18 or start Docker Compose db)" -LogPath ""
}

# 6. Bandit & pip-audit
if (Test-Path $VenvBandit) {
    Invoke-Check -Name "backend_bandit" -Required $true -CommandText "bandit -r app -q" -Action {
        Set-Location (Join-Path $RepoRoot "backend")
        & $VenvBandit -r app -q
    }
}
if (Test-Path $VenvPipAudit) {
    Invoke-Check -Name "backend_pip_audit" -Required $true -CommandText "pip-audit" -Action {
        Set-Location (Join-Path $RepoRoot "backend")
        & $VenvPipAudit
    }
}

# 7. Frontend lint, tests, build, npm audit
$NpmCmd = if (Get-Command npm.cmd -ErrorAction SilentlyContinue) { "npm.cmd" } else { "npm" }
Invoke-Check -Name "frontend_eslint" -Required $true -CommandText "npm run lint" -Action {
    Set-Location (Join-Path $RepoRoot "frontend")
    & $NpmCmd run lint
}
Invoke-Check -Name "frontend_vitest" -Required $true -CommandText "npm test" -Action {
    Set-Location (Join-Path $RepoRoot "frontend")
    & $NpmCmd test
}
Invoke-Check -Name "frontend_vite_build" -Required $true -CommandText "npm run build" -Action {
    Set-Location (Join-Path $RepoRoot "frontend")
    & $NpmCmd run build
}
Invoke-Check -Name "frontend_npm_audit" -Required $true -CommandText "npm audit --omit=dev" -Action {
    Set-Location (Join-Path $RepoRoot "frontend")
    & $NpmCmd audit --omit=dev
}

# 8. Docs consistency
if (Test-Path $VenvPy) {
    Invoke-Check -Name "docs_consistency" -Required $true -CommandText "python scripts/check_docs_consistency.py" -Action {
        Set-Location $RepoRoot
        & $VenvPy scripts\check_docs_consistency.py
    }
}

# 9. Docker runtime & external security CLIs
$DockerCmd = Get-Command docker -ErrorAction SilentlyContinue
if ($DockerCmd) {
    Invoke-Check -Name "docker_compose_config" -Required $true -CommandText "docker compose --env-file .env.example -f docker-compose.yml config -q" -Action {
        Set-Location $RepoRoot
        & docker compose --env-file .env.example -f docker-compose.yml config -q
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        & docker compose --env-file .env.example -f docker-compose.yml -f docker-compose.prod.yml config -q
    }
    $null = & docker info 2>$null
    if ($LASTEXITCODE -ne 0) {
        Add-Result -Check "docker_runtime" -Status "BLOCKED" -Required $true -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command "docker info" -Summary "BLOCKED: Docker CLI installed, but Docker Desktop engine daemon is not running" -LogPath ""
    } else {
        Add-Result -Check "docker_runtime" -Status "NOT RUN" -Required $true -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command "docker info" -Summary "Docker daemon reachable; run scripts/verify.sh for container E2E" -LogPath ""
    }
} else {
    Add-Result -Check "docker_runtime" -Status "BLOCKED" -Required $true -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command "docker info && docker compose config" -Summary "BLOCKED: Docker Desktop/CLI not installed on Windows host (requires admin installer)" -LogPath ""
}

foreach ($bin in @("hadolint", "actionlint", "gitleaks", "trivy", "semgrep")) {
    $cmd = Get-Command $bin -ErrorAction SilentlyContinue
    if ($cmd) {
        Add-Result -Check "scanner_$bin" -Status "NOT RUN" -Required $false -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command $bin -Summary "Binary found at $($cmd.Source)" -LogPath ""
    } else {
        Add-Result -Check "scanner_$bin" -Status "BLOCKED" -Required $false -StartedAt ((Get-Date).ToUniversalTime().ToString("o")) -DurationMs 0 -Command $bin -Summary "BLOCKED: $bin binary not installed on Windows host (configured in .github/workflows/)" -LogPath ""
    }
}

Set-Location $RepoRoot
$Results | ConvertTo-Json -Depth 4 | Out-File -FilePath $JsonPath -Encoding utf8

Write-Output "=== VERIFICATION SUMMARY ==="
$Results | ForEach-Object {
    Write-Output ("[{0,-7}] {1,-32} | {2}" -f $_.status, $_.check, $_.summary)
}

$HasFail = ($Results | Where-Object { $_.status -eq "FAIL" }).Count -gt 0
$HasReqBlocked = ($Results | Where-Object { $_.required -and $_.status -in @("BLOCKED", "NOT RUN") }).Count -gt 0
if ($HasFail) { exit 1 }
if ($HasReqBlocked) { exit 2 }
exit 0
