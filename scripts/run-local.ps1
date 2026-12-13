<#
.SYNOPSIS
    Runs the standalone Cloud Relay backend locally via .NET Aspire AppHost (default)
    or standalone without Docker (-NoDocker).

.EXAMPLE
    .\scripts\run-local.ps1
    .\scripts\run-local.ps1 -NoDocker
    .\scripts\run-local.ps1 -NoDocker -Port 5280
    .\scripts\run-local.ps1 -NoDocker -RequireApiKey -ApiKeyHashes "dev:<hex64>"
#>
[CmdletBinding()]
param(
    [switch]$NoDocker,
    [int]$Port = 5280,
    [switch]$RequireApiKey,
    [string]$ApiKeyHashes = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$appHostProj = Join-Path $repoRoot "backend\CloudRelay.AppHost\CloudRelay.AppHost.csproj"
$serverProj = Join-Path $repoRoot "backend\CloudRelay.Server\CloudRelay.Server.csproj"

if ($NoDocker) {
    $baseUrl = "http://localhost:${Port}"
    $env:ASPNETCORE_URLS = "http://127.0.0.1:${Port}"
    $env:Blobs__ProxyMode = "true"
    $env:Blobs__UseLocalEphemeralFallback = "true"
    $env:Cors__AllowedOrigins__0 = "*"
    $env:Relay__RequireApiKey = if ($RequireApiKey) { "true" } else { "false" }
    if (-not [string]::IsNullOrWhiteSpace($ApiKeyHashes)) {
        $env:Relay__ApiKeyHashes = $ApiKeyHashes
    }
    else {
        Remove-Item Env:Relay__ApiKeyHashes -ErrorAction SilentlyContinue
    }
    Remove-Item Env:ConnectionStrings__blobs -ErrorAction SilentlyContinue

    Write-Host ""
    Write-Host "Starting Cloud Relay (Standalone / Docker-less mode)" -ForegroundColor Yellow
    Write-Host "  Relay HTTP Base    : ${baseUrl}" -ForegroundColor Green
    Write-Host "  WebSocket Endpoint : ws://localhost:${Port}/ws" -ForegroundColor Cyan
    Write-Host "  Health / Config    : ${baseUrl}/api/health | ${baseUrl}/api/config" -ForegroundColor Cyan
    Write-Host "  API Key Auth       : $(if ($RequireApiKey) { 'REQUIRED' } else { 'disabled (local dev)' })"
    Write-Host "  Blob Storage Mode  : Ephemeral local temp-dir fallback (Blind Proxy)"
    Write-Host ""

    dotnet run --project $serverProj --no-launch-profile
}
else {
    $dockerOk = $false
    try {
        $null = docker info 2>&1
        if ($LASTEXITCODE -eq 0) {
            $dockerOk = $true
        }
    }
    catch {
        $dockerOk = $false
    }

    if (-not $dockerOk) {
        Write-Warning "Docker daemon does not appear to be running (required for Aspire Azurite emulator)."
        Write-Host "Tip: Start Docker Desktop, or re-run with: .\scripts\run-local.ps1 -NoDocker" -ForegroundColor Yellow
        exit 1
    }

    Write-Host "Starting Cloud Relay via .NET Aspire AppHost (Relay + Azurite Blob Storage)..." -ForegroundColor Cyan
    dotnet run --project $appHostProj
}
