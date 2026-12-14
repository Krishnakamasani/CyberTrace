param(
    [switch]$NoCache,
    [string]$Version = "2.0.0"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

if (Test-Path "C:\Program Files\Docker\Docker\resources\bin") {
    $env:Path += ";C:\Program Files\Docker\Docker\resources\bin"
}
if (Test-Path "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin") {
    $env:Path += ";$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
}

$GitSha = (git rev-parse HEAD 2>$null)
if (-not $GitSha) { $GitSha = "dev" }
$GitShaShort = (git rev-parse --short=7 HEAD 2>$null)
if (-not $GitShaShort) { $GitShaShort = "dev" }
$BuildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

$DirtySuffix = ""
$Porcelain = git status --porcelain 2>$null
if ($Porcelain) {
    Write-Warning "Working tree is dirty; tagging images with -dirty suffix."
    $DirtySuffix = "-dirty"
}

$ImageTag = "$Version-$GitShaShort$DirtySuffix"
$ExtraArgs = @()
if ($NoCache) { $ExtraArgs += "--no-cache" }

Write-Host "[build] Building threatnexus-backend:$ImageTag (GIT_SHA=$GitSha)"
& docker build @ExtraArgs -f backend/Dockerfile `
    --build-arg "GIT_SHA=$GitSha" `
    --build-arg "VERSION=$Version" `
    --build-arg "BUILD_DATE=$BuildDate" `
    -t "threatnexus-backend:$ImageTag" `
    -t "threatnexus-backend:latest" `
    .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[build] Building threatnexus-frontend:$ImageTag (GIT_SHA=$GitSha)"
& docker build @ExtraArgs -f frontend/Dockerfile `
    --build-arg "GIT_SHA=$GitSha" `
    --build-arg "VERSION=$Version" `
    --build-arg "BUILD_DATE=$BuildDate" `
    --build-arg "VITE_API_BASE_URL=/api" `
    -t "threatnexus-frontend:$ImageTag" `
    -t "threatnexus-frontend:latest" `
    .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[build] Built image sizes:"
& docker images --format "table {{.Repository}}`t{{.Tag}}`t{{.Size}}" | Select-String "REPOSITORY|threatnexus-"
