<#
.SYNOPSIS
    Adds, lists, or revokes hashed developer API keys on a deployed Cloud Relay Azure Container App
    without rebuilding or redeploying code.

.DESCRIPTION
    Reads and updates the 'Relay__ApiKeyHashes' environment variable on the Azure Container App
    using the Azure CLI ('az containerapp show' / 'az containerapp update --set-env-vars').
    Raw API keys are NEVER sent to Azure; only SHA-256("cloud-relay-auth-v1:" + rawKey) hashes are stored.

.EXAMPLE
    .\scripts\manage-api-keys.ps1 -Action list -Environment devtest
    .\scripts\manage-api-keys.ps1 -Action add -Environment devtest -Alias announcement-board -Hash <hex64>
    .\scripts\manage-api-keys.ps1 -Action add -Environment devtest -Alias announcement-board -Generate
    .\scripts\manage-api-keys.ps1 -Action revoke -Environment devtest -Alias announcement-board
    .\scripts\manage-api-keys.ps1 -Action add -Environment devtest -Alias demo -Hash <hex64> -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet("add", "list", "revoke")]
    [string]$Action,

    [ValidateSet("devtest", "prod")]
    [string]$Environment = "devtest",

    [string]$Alias = "",
    [string]$Hash = "",
    [string]$RawKey = "",
    [switch]$Generate,

    [string]$ResourceGroup = "",
    [string]$ContainerAppName = "relay",
    [string]$ConfigPath = "",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module (Join-Path $PSScriptRoot "ApiKeyHelpers.psm1") -Force
Import-Module (Join-Path $PSScriptRoot "AzureDeployHelpers.psm1") -Force

$projectRoot = Split-Path -Parent $PSScriptRoot
$effectiveConfigPath = if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    Join-Path $projectRoot "azure-environments.json"
}
else {
    $ConfigPath
}

$config = Read-AzureEnvironmentsConfig -ConfigPath $effectiveConfigPath -AllowMissing
$azdEnvName = [string]$config["environments"][$Environment]["azdEnvName"]
$effectiveRg = if (-not [string]::IsNullOrWhiteSpace($ResourceGroup)) {
    $ResourceGroup.Trim()
}
else {
    "rg-$azdEnvName"
}

function Get-CurrentRelayApiKeyHashesFromAzure {
    param(
        [Parameter(Mandatory)][string]$AzExecutable,
        [Parameter(Mandatory)][string]$RgName,
        [Parameter(Mandatory)][string]$AppName
    )

    $output = & $AzExecutable containerapp show --name $AppName --resource-group $RgName --query "properties.template.containers[0].env[?name=='Relay__ApiKeyHashes'].value | [0]" -o tsv
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to inspect Container App '$AppName' in resource group '$RgName' via Azure CLI."
    }

    if ($null -eq $output) {
        return ""
    }

    return ([string]$output).Trim()
}

# Validate action inputs up front before touching Azure.
$effectiveHash = $Hash.Trim()
$generatedKey = $null

if ($Action -eq "add") {
    $inputModes = 0
    if ($Generate) { $inputModes++ }
    if (-not [string]::IsNullOrWhiteSpace($effectiveHash)) { $inputModes++ }
    if (-not [string]::IsNullOrWhiteSpace($RawKey)) { $inputModes++ }

    if ($inputModes -ne 1) {
        throw "For -Action add, specify exactly one of: -Hash <hex64>, -RawKey <key>, or -Generate."
    }

    if ($Generate) {
        $generatedKey = New-CloudRelayApiKey -Alias $Alias
        $effectiveHash = $generatedKey.AuthHash
    }
    elseif (-not [string]::IsNullOrWhiteSpace($RawKey)) {
        $computed = Get-CloudRelayApiKeyHashes -RawKey $RawKey -Alias $Alias
        $effectiveHash = $computed.AuthHash
    }
    else {
        if (-not (Test-ApiKeyHex64 -Hash $effectiveHash)) {
            throw "Invalid -Hash '$effectiveHash'. Expected a 64-character SHA-256 hex digest."
        }
        if (-not [string]::IsNullOrWhiteSpace($Alias) -and -not (Test-ApiKeyAlias -Alias $Alias.Trim())) {
            throw "Invalid -Alias '$Alias'. Alias must match '^[a-z0-9][a-z0-9_-]{0,31}$'."
        }
    }
}
elseif ($Action -eq "revoke") {
    if ([string]::IsNullOrWhiteSpace($Alias) -and [string]::IsNullOrWhiteSpace($effectiveHash)) {
        throw "For -Action revoke, specify either -Alias <alias> or -Hash <hex64>."
    }
}

if ($DryRun) {
    Write-Host ""
    Write-Host "[DryRun] Cloud Relay API Key Management" -ForegroundColor Cyan
    Write-Host "  Action         : $Action"
    Write-Host "  Environment    : $Environment ($azdEnvName)"
    Write-Host "  Resource Group : $effectiveRg"
    Write-Host "  Container App  : $ContainerAppName"

    if ($Action -eq "add") {
        $preview = Add-ApiKeyHashEntry -ExistingRawConfig "" -AuthHash $effectiveHash -Alias $Alias
        if ($null -ne $generatedKey) {
            Write-Host "  Generated Key  : $($generatedKey.RawKey)" -ForegroundColor Yellow
        }
        Write-Host "  Entry to Add   : $($preview.Added)" -ForegroundColor Green
        Write-Host "  Planned Cmd    : az containerapp update --name $ContainerAppName --resource-group $effectiveRg --set-env-vars Relay__ApiKeyHashes=<merged-hashes>" -ForegroundColor Gray
    }
    elseif ($Action -eq "list") {
        Write-Host "  Planned Cmd    : az containerapp show --name $ContainerAppName --resource-group $effectiveRg --query ..." -ForegroundColor Gray
    }
    elseif ($Action -eq "revoke") {
        Write-Host "  Target Alias   : $(if ($Alias) { $Alias } else { '<none>' })"
        Write-Host "  Target Hash    : $(if ($effectiveHash) { $effectiveHash } else { '<none>' })"
        Write-Host "  Planned Cmd    : az containerapp update --name $ContainerAppName --resource-group $effectiveRg --set-env-vars Relay__ApiKeyHashes=<remaining-hashes>" -ForegroundColor Gray
    }

    Write-Host "[DryRun] Validation succeeded. No Azure resources were modified." -ForegroundColor Green
    Write-Host ""
    return
}

$azCmd = Get-Command az -ErrorAction SilentlyContinue
if ($null -eq $azCmd) {
    throw "Azure CLI ('az') was not found on PATH. Install Azure CLI and run 'az login' first."
}

$currentRaw = Get-CurrentRelayApiKeyHashesFromAzure -AzExecutable $azCmd.Source -RgName $effectiveRg -AppName $ContainerAppName

if ($Action -eq "list") {
    $entries = ConvertFrom-ApiKeyHashesString -RawConfig $currentRaw
    Write-Host ""
    Write-Host "Cloud Relay API Keys ($Environment — $effectiveRg / $ContainerAppName): $($entries.Count) configured" -ForegroundColor Cyan
    if ($entries.Count -eq 0) {
        Write-Host "  (none — relay is currently fail-closed when Relay__RequireApiKey=true)" -ForegroundColor Yellow
    }
    else {
        foreach ($entry in $entries) {
            $aliasCol = if ([string]::IsNullOrWhiteSpace($entry.Alias)) { "<unaliased>" } else { $entry.Alias }
            Write-Host ("  - {0,-24} {1}...{2}" -f $aliasCol, $entry.AuthHash.Substring(0, 12), $entry.AuthHash.Substring(56))
        }
    }
    Write-Host ""
    return
}

if ($Action -eq "add") {
    $updated = Add-ApiKeyHashEntry -ExistingRawConfig $currentRaw -AuthHash $effectiveHash -Alias $Alias
    & $azCmd.Source containerapp update --name $ContainerAppName --resource-group $effectiveRg --set-env-vars "Relay__ApiKeyHashes=$($updated.RawConfig)" --output none
    if ($LASTEXITCODE -ne 0) {
        throw "az containerapp update failed with exit code $LASTEXITCODE."
    }

    Write-Host ""
    Write-Host "Added API key hash to '$ContainerAppName' ($effectiveRg)." -ForegroundColor Green
    Write-Host "  Entry       : $($updated.Added)"
    Write-Host "  Total Keys  : $($updated.Entries.Count)"
    if ($null -ne $generatedKey) {
        Write-Host "  Raw API Key (save once, never commit):" -ForegroundColor Red
        Write-Host "    $($generatedKey.RawKey)" -ForegroundColor White
    }
    Write-Host ""
    return
}

if ($Action -eq "revoke") {
    $updated = Remove-ApiKeyHashEntry -ExistingRawConfig $currentRaw -Alias $Alias -AuthHash $effectiveHash
    & $azCmd.Source containerapp update --name $ContainerAppName --resource-group $effectiveRg --set-env-vars "Relay__ApiKeyHashes=$($updated.RawConfig)" --output none
    if ($LASTEXITCODE -ne 0) {
        throw "az containerapp update failed with exit code $LASTEXITCODE."
    }

    Write-Host ""
    Write-Host "Revoked $($updated.Removed.Count) API key(s) from '$ContainerAppName' ($effectiveRg)." -ForegroundColor Yellow
    Write-Host "  Remaining Keys : $($updated.Entries.Count)"
    if ($updated.Entries.Count -eq 0) {
        Write-Warning "Zero API keys remain configured! Because Relay__RequireApiKey=true in Azure, the relay is now fail-closed until a new key is added."
    }
    Write-Host ""
}
