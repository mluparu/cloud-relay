<#
.SYNOPSIS
    Generates a cryptographically random Cloud Relay developer API key and its SHA-256 hashes offline.

.DESCRIPTION
    Creates a 256-bit random API key (or hashes a provided -RawKey) using the Cloud Relay v1 contract:
      - Auth hash (stored on server): SHA256("cloud-relay-auth-v1:" + rawApiKey)
      - Telemetry key ID (non-PII):   <alias> if specified, else "k_" + first 12 hex chars of SHA256("cloud-relay-telemetry-v1:" + rawApiKey)

    The raw API key is printed ONLY to local stdout and is never written to disk or sent to Azure.

.EXAMPLE
    .\scripts\new-api-key.ps1 -Alias announcement-board
    .\scripts\new-api-key.ps1 -Alias demo -AsJson
    .\scripts\new-api-key.ps1 -RawKey "my-existing-key" -Alias dev -AsJson
#>
[CmdletBinding()]
param(
    [string]$Alias = "",
    [string]$RawKey = "",
    [switch]$AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module (Join-Path $PSScriptRoot "ApiKeyHelpers.psm1") -Force

$result = if ([string]::IsNullOrWhiteSpace($RawKey)) {
    New-CloudRelayApiKey -Alias $Alias
}
else {
    $hashes = Get-CloudRelayApiKeyHashes -RawKey $RawKey -Alias $Alias
    [PSCustomObject]@{
        RawKey         = $RawKey.Trim()
        Alias          = $hashes.Alias
        AuthHash       = $hashes.AuthHash
        TelemetryKeyId = $hashes.TelemetryKeyId
        ConfigEntry    = $hashes.ConfigEntry
    }
}

if ($AsJson) {
    $result | ConvertTo-Json -Depth 3
    return
}

$aliasArg = if (-not [string]::IsNullOrWhiteSpace($result.Alias)) { " -Alias $($result.Alias)" } else { "" }

Write-Host ""
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host "  Cloud Relay — Generated Developer API Key" -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host "  Raw API Key (client secret — save once, never commit to git):" -ForegroundColor Red
Write-Host "    $($result.RawKey)" -ForegroundColor White
Write-Host ""
Write-Host "  Auth Hash (SHA-256, safe for Relay__ApiKeyHashes):" -ForegroundColor Cyan
Write-Host "    $($result.AuthHash)" -ForegroundColor Green
Write-Host "  Config Entry      : $($result.ConfigEntry)"
Write-Host "  Telemetry Key ID  : $($result.TelemetryKeyId)"
Write-Host "-----------------------------------------------------------------" -ForegroundColor DarkYellow
Write-Host "  Register on Azure DevTest (zero redeploy):" -ForegroundColor Gray
Write-Host "    .\scripts\manage-api-keys.ps1 -Action add -Environment devtest${aliasArg} -Hash $($result.AuthHash)" -ForegroundColor Gray
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host ""
