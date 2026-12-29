<#
.SYNOPSIS
    Repeatable repository audit scan for ThreatNexus (Phase 1).
#>
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$ScanExcludes = '\\(\.git|node_modules|dist|\.venv|__pycache__|\.pytest_cache|playwright-report|test-results)\\'

Write-Output "=== 1. ZERO-BYTE FILES ==="
$AllFiles = Get-ChildItem -Recurse -File | Where-Object { $_.FullName -notmatch $ScanExcludes }
$ZeroFiles = $AllFiles | Where-Object { $_.Length -eq 0 }
$ZeroNonKeep = $ZeroFiles | Where-Object { $_.Name -ne ".gitkeep" }
Write-Output ("Zero-byte .gitkeep files: " + ($ZeroFiles.Count - $ZeroNonKeep.Count))
Write-Output ("Zero-byte non-.gitkeep files: " + $ZeroNonKeep.Count)
$ZeroNonKeep | ForEach-Object { Write-Output ("  ZERO: " + $_.FullName.Replace($RepoRoot + '\', '')) }

Write-Output "`n=== 2. STUB / TODO / PLACEHOLDER PATTERNS ==="
$CodeFiles = $AllFiles | Where-Object { $_.Extension -in @('.py', '.js', '.jsx', '.ts', '.tsx', '.html', '.sh', '.ps1') }
foreach ($f in $CodeFiles) {
    $rel = $f.FullName.Replace($RepoRoot + '\', '')
    if ($rel -eq 'scripts\audit_scan.ps1') { continue }
    $raw = Get-Content -Path $f.FullName -Raw -ErrorAction SilentlyContinue
    if (-not $raw) { continue }
    $lines = ($raw -split "`r?`n").Count
    if ($raw -match 'Implementation scaffold|NotImplementedError|\bTODO\b|\bFIXME\b') {
        Write-Output ("  MARKER [$lines lines]: $rel")
    } elseif ($f.Length -le 150 -and $f.Name -ne '__init__.py') {
        Write-Output ("  SMALL_FILE [$($f.Length)B, $lines lines]: $rel")
    }
}

Write-Output "`n=== 3. PYTHON COMPILEALL CHECK ==="
$PyCmd = Get-Command py -ErrorAction SilentlyContinue
if ($PyCmd) {
    & py -3 -m compileall -q backend detection correlation evidence forensics incident_response threat_intelligence scripts
    Write-Output ("compileall exit code: " + $LASTEXITCODE)
} else {
    Write-Output "py launcher not found"
}

Write-Output "`n=== 4. OPENAPI VS FRONTEND SERVICE ROUTES ==="
if (Test-Path "docs\api\openapi.snapshot.json") {
    $oa = Get-Content "docs\api\openapi.snapshot.json" -Raw | ConvertFrom-Json
    $oaPaths = $oa.paths.PSObject.Properties.Name | Sort-Object
    Write-Output ("OpenAPI paths count: " + $oaPaths.Count)
    $realSvc = Get-Content "frontend\src\services\realServices.js" -Raw
    $called = [regex]::Matches($realSvc, '/api/[a-zA-Z0-9_/{}-]+') | ForEach-Object { $_.Value } | Sort-Object -Unique
    Write-Output ("Distinct /api/* literals in realServices.js: " + $called.Count)
}

Write-Output "`n=== 5. POTENTIAL SECRET PATTERNS (NON-TEST/NON-DOC) ==="
$NonDocFiles = $AllFiles | Where-Object {
    $_.Extension -in @('.py', '.js', '.jsx', '.yml', '.yaml', '.json', '.sh', '.ps1') -and
    $_.FullName -notmatch '\\(tests|__tests__|test|docs)\\' -and
    $_.Name -notmatch 'package-lock\.json|openapi\.snapshot\.json|\.env\.example'
}
foreach ($f in $NonDocFiles) {
    $rel = $f.FullName.Replace($RepoRoot + '\', '')
    if ($rel -eq 'scripts\audit_scan.ps1') { continue }
    $hits = Select-String -Path $f.FullName -Pattern '(AKIA[0-9A-Z]{16}|BEGIN (RSA|EC|OPENSSH) PRIVATE KEY|password\s*=\s*[''"][^''"]{6,}[''"])' -ErrorAction SilentlyContinue
    foreach ($h in $hits) {
        Write-Output ("  MATCH ${rel}:$($h.LineNumber): $($h.Line.Trim())")
    }
}
