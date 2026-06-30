param(
    [switch]$NoEditable
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = (Get-Command python -ErrorAction Stop).Source
$ShimDir = Join-Path $env:USERPROFILE ".local\bin"
$ShimPath = Join-Path $ShimDir "hermes.cmd"

Write-Host "Hermes SAST installer" -ForegroundColor Cyan
Write-Host "Project: $ProjectRoot"
Write-Host "Python:  $Python"

Push-Location $ProjectRoot
try {
    if ($NoEditable) {
        & $Python -m pip install .
    } else {
        & $Python -m pip install -e .
    }

    if ($LASTEXITCODE -ne 0) {
        throw "pip install failed with exit code $LASTEXITCODE"
    }

    $ScriptsDir = (& $Python -c "import sysconfig; print(sysconfig.get_path('scripts'))").Trim()
    $HermesExe = Join-Path $ScriptsDir "hermes.exe"

    if (-not (Test-Path $HermesExe)) {
        throw "Could not find hermes.exe after installation: $HermesExe"
    }

    New-Item -ItemType Directory -Force -Path $ShimDir | Out-Null
    @"
@echo off
"$HermesExe" %*
"@ | Set-Content -LiteralPath $ShimPath -Encoding ASCII

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathParts = @()
    if ($UserPath) {
        $PathParts = $UserPath -split ";" | Where-Object { $_ -ne "" }
    }

    if ($PathParts -notcontains $ShimDir) {
        [Environment]::SetEnvironmentVariable("Path", (($PathParts + $ShimDir) -join ";"), "User")
        Write-Host "Added to user PATH: $ShimDir" -ForegroundColor Green
    } else {
        Write-Host "User PATH already contains: $ShimDir" -ForegroundColor DarkGray
    }

    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")

    Write-Host ""
    Write-Host "Validating hermes command..." -ForegroundColor Cyan
    & hermes --help
    if ($LASTEXITCODE -ne 0) {
        throw "hermes validation failed with exit code $LASTEXITCODE"
    }

    Write-Host ""
    Write-Host "Hermes installed successfully." -ForegroundColor Green
    Write-Host "Open a new terminal and run:" -ForegroundColor Green
    Write-Host "  hermes" -ForegroundColor Green
    Write-Host "  hermes run" -ForegroundColor Green
    Write-Host "  hermes scan <path>" -ForegroundColor Green
}
finally {
    Pop-Location
}
