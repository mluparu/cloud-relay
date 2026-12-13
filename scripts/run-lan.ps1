<#
.SYNOPSIS
    Runs Cloud Relay bound to the host LAN IP for real phones + TVs + cross-origin web testing.

.DESCRIPTION
    Detects the primary non-loopback LAN IPv4 address, enables single-port Blind Proxy mode for E2EE blobs
    (using Azurite if running on port 10000, or ephemeral local temp fallback otherwise), sets CORS to allow
    cross-origin LAN web apps, and prints exact endpoints + Windows Firewall guidance.

.EXAMPLE
    .\scripts\run-lan.ps1
    .\scripts\run-lan.ps1 -Port 5280
    .\scripts\run-lan.ps1 -LanIp 192.168.1.42
#>
[CmdletBinding()]
param(
    [int]$Port = 5280,
    [string]$LanIp = "",
    [switch]$RequireApiKey,
    [string]$ApiKeyHashes = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$serverProj = Join-Path $repoRoot "backend\CloudRelay.Server\CloudRelay.Server.csproj"

function Get-PrimaryLanIPv4 {
    try {
        $configs = Get-NetIPConfiguration -ErrorAction Stop |
            Where-Object {
                $_.IPv4DefaultGateway -ne $null -and
                $_.NetAdapter.Status -eq "Up" -and
                $_.InterfaceAlias -notmatch "Loopback|vEthernet|WSL|Docker|Tailscale"
            }

        foreach ($cfg in $configs) {
            $addr = $cfg.IPv4Address |
                Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
                Select-Object -First 1
            if ($addr) {
                return $addr.IPAddress
            }
        }
    }
    catch {
        # Fallback below if Get-NetIPConfiguration is unavailable.
    }

    $fallback = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
        Where-Object {
            $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
            -not [System.Net.IPAddress]::IsLoopback($_) -and
            $_.IPAddressToString -notlike "169.254.*"
        } |
        Select-Object -First 1

    if ($fallback) {
        return $fallback.IPAddressToString
    }

    return "127.0.0.1"
}

function Test-TcpPortOpen {
    param([string]$HostName, [int]$PortNumber)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $PortNumber, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(400, $false)) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    }
    catch {
        return $false
    }
    finally {
        $client.Dispose()
    }
}

if ([string]::IsNullOrWhiteSpace($LanIp)) {
    $LanIp = Get-PrimaryLanIPv4
}

$azuriteRunning = Test-TcpPortOpen -HostName "127.0.0.1" -PortNumber 10000
$lanBaseUrl = "http://${LanIp}:${Port}"

$env:ASPNETCORE_URLS = "http://0.0.0.0:${Port}"
$env:Blobs__ProxyMode = "true"
$env:Cors__AllowedOrigins__0 = "*"
$env:Relay__RequireApiKey = if ($RequireApiKey) { "true" } else { "false" }
if (-not [string]::IsNullOrWhiteSpace($ApiKeyHashes)) {
    $env:Relay__ApiKeyHashes = $ApiKeyHashes
}
else {
    Remove-Item Env:Relay__ApiKeyHashes -ErrorAction SilentlyContinue
}

if ($azuriteRunning) {
    $env:ConnectionStrings__blobs = "UseDevelopmentStorage=true"
    $env:Blobs__UseLocalEphemeralFallback = "false"
    $blobModeLabel = "Azurite (127.0.0.1:10000) via Blind Proxy"
}
else {
    Remove-Item Env:ConnectionStrings__blobs -ErrorAction SilentlyContinue
    $env:Blobs__UseLocalEphemeralFallback = "true"
    $blobModeLabel = "Ephemeral local temp-dir fallback via Blind Proxy (Azurite not detected)"
}

Write-Host ""
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host "  Cloud Relay — LAN Mode" -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host "  Listening on        : http://0.0.0.0:${Port}"
Write-Host "  LAN Relay Base URL  : ${lanBaseUrl}" -ForegroundColor Green
Write-Host "  LAN WebSocket URL   : ws://${LanIp}:${Port}/ws" -ForegroundColor Cyan
Write-Host "  Android Emulator    : http://10.0.2.2:${Port}" -ForegroundColor Cyan
Write-Host "  CORS AllowedOrigins : * (cross-origin LAN web apps enabled)"
Write-Host "  API Key Auth        : $(if ($RequireApiKey) { 'REQUIRED' } else { 'disabled (LAN dev)' })"
Write-Host "  Blob Storage Mode   : ${blobModeLabel}"
Write-Host "-----------------------------------------------------------------" -ForegroundColor DarkYellow
Write-Host "  Windows Firewall Note (run in elevated PowerShell if devices cannot reach ${LanIp}:${Port}):" -ForegroundColor Gray
Write-Host "    New-NetFirewallRule -DisplayName `"Cloud Relay ${Port}`" -Direction Inbound -Protocol TCP -LocalPort ${Port} -Action Allow" -ForegroundColor Gray
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host ""

dotnet run --project $serverProj --no-launch-profile
