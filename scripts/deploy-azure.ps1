<#
.SYNOPSIS
    Deploys the standalone Cloud Relay backend to Microsoft Azure (Aspire + Azure Container Apps)
    using branch-based multi-environment selection (devtest / prod) with strict production safety gates.

.DESCRIPTION
    Resolves the target Azure environment from the current git branch:
      - main  -> devtest (azd env: cloud-relay-devtest)
      - prod  -> prod    (azd env: cloud-relay-prod), ONLY when:
                   1. git status --porcelain is completely clean (no staged, unstaged, or untracked files)
                   2. HEAD has a git tag pointing directly to it (lightweight or annotated)
      - other -> blocked unless -Environment devtest is explicitly passed.
                 (-Environment prod NEVER bypasses the prod branch, clean tree, or HEAD tag gates.)

    After deployment, discovers the deployed relay HTTPS URL, normalizes it, and saves/verifies/refreshes
    it in azure-environments.json.

.EXAMPLE
    .\scripts\deploy-azure.ps1 -DryRun
    .\scripts\deploy-azure.ps1
    .\scripts\deploy-azure.ps1 -Environment devtest
    .\scripts\deploy-azure.ps1 -DeployedUrl https://relay.example.westus2.azurecontainerapps.io
#>
[CmdletBinding()]
param(
    [string]$Environment = "",
    [switch]$DryRun,
    [string]$DeployedUrl = "",
    [string]$Location = "",
    [string]$Subscription = "",
    [string]$RepoRoot = "",
    [string]$ConfigPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module (Join-Path $PSScriptRoot "AzureDeployHelpers.psm1") -Force

$projectRoot = Split-Path -Parent $PSScriptRoot
$backendDir = Join-Path $projectRoot "backend"

$effectiveConfigPath = if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    Join-Path $projectRoot "azure-environments.json"
}
else {
    $ConfigPath
}

$effectiveRepoRoot = if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    Get-GitRepoRoot -StartPath $projectRoot
}
else {
    [System.IO.Path]::GetFullPath($RepoRoot)
}

function Invoke-ExternalCapture {
    param(
        [Parameter(Mandatory)][string]$FileName,
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$WorkingDirectory
    )

    $psi = [System.Diagnostics.ProcessStartInfo]::new($FileName)
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    foreach ($arg in $Arguments) {
        [void]$psi.ArgumentList.Add($arg)
    }

    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $lines = @()
        if (-not [string]::IsNullOrEmpty($stdout)) {
            $lines = @($stdout -split "`r?`n" | Where-Object { $_ -ne "" })
        }

        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout
            StdErr   = $stderr
            Lines    = $lines
        }
    }
    finally {
        $proc.Dispose()
    }
}

function Test-AzdEnvironmentExists {
    param(
        [Parameter(Mandatory)][string]$AzdExecutable,
        [Parameter(Mandatory)][string]$AzdEnvName,
        [Parameter(Mandatory)][string]$BackendDirectory
    )

    $res = Invoke-ExternalCapture -FileName $AzdExecutable -Arguments @("env", "list", "--output", "json") -WorkingDirectory $BackendDirectory
    if ($res.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($res.StdOut)) {
        return $false
    }

    try {
        $parsedEnvs = $res.StdOut | ConvertFrom-Json -AsHashtable
        $envs = if ($parsedEnvs -is [System.Collections.IDictionary]) { @($parsedEnvs) } else { @($parsedEnvs) }
        foreach ($envItem in $envs) {
            if (
                ($envItem -is [System.Collections.IDictionary]) -and
                $envItem.ContainsKey("Name") -and
                $null -ne $envItem["Name"] -and
                ([string]$envItem["Name"]).Equals($AzdEnvName, [System.StringComparison]::OrdinalIgnoreCase)
            ) {
                return $true
            }
        }
    }
    catch {
        return $false
    }

    return $false
}

function Resolve-PostDeployRelayUrl {
    param(
        [Parameter(Mandatory)][string]$AzdExecutable,
        [Parameter(Mandatory)][string]$AzdEnvName,
        [Parameter(Mandatory)][string]$BackendDirectory,
        [string]$OverrideUrl = ""
    )

    if (-not [string]::IsNullOrWhiteSpace($OverrideUrl)) {
        return [PSCustomObject]@{
            Url    = ConvertTo-NormalizedHttpsUrl -Url $OverrideUrl
            Source = "override (-DeployedUrl)"
        }
    }

    $envValues = [ordered]@{}
    $azdValuesRes = Invoke-ExternalCapture -FileName $AzdExecutable -Arguments @("env", "get-values", "-e", $AzdEnvName) -WorkingDirectory $BackendDirectory
    if ($azdValuesRes.ExitCode -eq 0 -and $azdValuesRes.Lines.Count -gt 0) {
        $envValues = ConvertFrom-AzdEnvValues -Lines $azdValuesRes.Lines
        $urlFromAzd = Find-RelayUrlFromAzdEnvValues -EnvValues $envValues
        if (-not [string]::IsNullOrWhiteSpace($urlFromAzd)) {
            return [PSCustomObject]@{
                Url    = $urlFromAzd
                Source = "azd env get-values -e $AzdEnvName"
            }
        }
    }

    $azCmd = Get-Command az -ErrorAction SilentlyContinue
    if ($null -ne $azCmd) {
        $rgName = if ($envValues.Contains("AZURE_RESOURCE_GROUP") -and -not [string]::IsNullOrWhiteSpace([string]$envValues["AZURE_RESOURCE_GROUP"])) {
            ([string]$envValues["AZURE_RESOURCE_GROUP"]).Trim()
        }
        else {
            "rg-$AzdEnvName"
        }

        $azRes = Invoke-ExternalCapture -FileName $azCmd.Source -Arguments @("containerapp", "list", "--resource-group", $rgName, "-o", "json") -WorkingDirectory $BackendDirectory
        if ($azRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($azRes.StdOut)) {
            $urlFromAz = Find-RelayUrlFromContainerAppsJson -JsonText $azRes.StdOut
            if (-not [string]::IsNullOrWhiteSpace($urlFromAz)) {
                return [PSCustomObject]@{
                    Url    = $urlFromAz
                    Source = "az containerapp list --resource-group $rgName"
                }
            }
        }
    }

    if ($envValues.Contains("AZURE_CONTAINER_APPS_ENVIRONMENT_DEFAULT_DOMAIN")) {
        $defaultDomain = ([string]$envValues["AZURE_CONTAINER_APPS_ENVIRONMENT_DEFAULT_DOMAIN"]).Trim().TrimEnd('/')
        if (-not [string]::IsNullOrWhiteSpace($defaultDomain)) {
            $constructed = ConvertTo-NormalizedHttpsUrl -Url "https://relay.$defaultDomain"
            return [PSCustomObject]@{
                Url    = $constructed
                Source = "azd AZURE_CONTAINER_APPS_ENVIRONMENT_DEFAULT_DOMAIN"
            }
        }
    }

    throw "Could not automatically discover the deployed HTTPS relay URL for azd environment '$AzdEnvName'. Inspect 'azd env get-values -e $AzdEnvName' or the Azure Portal Container App FQDN, then re-run with -DeployedUrl `"https://<your-relay-fqdn>`"."
}

# 1. Load environment config & validate optional -DeployedUrl upfront.
$config = Read-AzureEnvironmentsConfig -ConfigPath $effectiveConfigPath -AllowMissing
$normalizedOverrideUrl = ""
if (-not [string]::IsNullOrWhiteSpace($DeployedUrl)) {
    $normalizedOverrideUrl = ConvertTo-NormalizedHttpsUrl -Url $DeployedUrl
}

# 2. Resolve target environment and enforce all prod safety gates BEFORE any deploy step.
$target = Resolve-AzureDeployTarget -RepoRoot $effectiveRepoRoot -RequestedEnvironment $Environment -Config $config

$savedUrl = [string]$config["environments"][$target.Environment]["url"]
$savedUrlDisplay = if ([string]::IsNullOrWhiteSpace($savedUrl)) { "<not yet deployed>" } else { $savedUrl }
$branchDisplay = if ($target.IsDetachedHead) { "(detached HEAD)" } else { $target.Branch }
$shortSha = $target.HeadCommit.Substring(0, [Math]::Min(8, $target.HeadCommit.Length))

Write-Host ""
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host "  Cloud Relay — Azure Deployment ($($target.Environment.ToUpperInvariant()))" -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host "  Mode                : $(if ($DryRun) { 'DRY RUN (no changes will be deployed)' } else { 'LIVE DEPLOY' })" -ForegroundColor $(if ($DryRun) { 'Cyan' } else { 'Green' })
Write-Host "  Target Environment  : $($target.Environment)" -ForegroundColor Green
Write-Host "  azd Environment     : $($target.AzdEnvName)" -ForegroundColor Cyan
Write-Host "  Git Branch / HEAD   : $branchDisplay @ $shortSha"
if ($target.Environment -eq "prod") {
    Write-Host "  Prod Safety Gates   : PASSED (clean tree + tag on HEAD: $($target.HeadTags -join ', '))" -ForegroundColor Green
}
elseif ($target.UsedOverride) {
    Write-Host "  Override            : -Environment $($target.Environment)" -ForegroundColor Yellow
}
Write-Host "  Saved Relay URL     : $savedUrlDisplay"
Write-Host "  Config File         : $effectiveConfigPath"
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host ""

# 3. Handle -DryRun cleanly without requiring azd or modifying files.
if ($DryRun) {
    Write-Host "[DryRun] Planned execution steps:" -ForegroundColor Cyan
    Write-Host "  1. Select/create env: azd env select $($target.AzdEnvName) (or azd env new $($target.AzdEnvName)) in $backendDir"
    Write-Host "  2. Deploy to Azure  : azd up -e $($target.AzdEnvName) in $backendDir"
    Write-Host "  3. Discover & save  : Verify/update '$($target.Environment)' URL in $effectiveConfigPath"

    $azdExecutable = Resolve-AzdExecutable
    if ($null -eq $azdExecutable) {
        Write-Host "  Note                : 'azd' CLI was not found on PATH or standard install paths (required for non-DryRun deploys)." -ForegroundColor Yellow
    }
    elseif ($null -eq (Get-Command azd -ErrorAction SilentlyContinue)) {
        Write-Host "  azd CLI             : $azdExecutable" -ForegroundColor Gray
    }

    if (-not [string]::IsNullOrWhiteSpace($normalizedOverrideUrl)) {
        $previewResult = Update-AzureEnvironmentUrl -ConfigPath $effectiveConfigPath -Environment $target.Environment -DeployedUrl $normalizedOverrideUrl -DryRun
        Write-Host "  URL Preview         : $($previewResult.Status) -> $($previewResult.NewUrl) (no file modified in -DryRun)" -ForegroundColor Cyan
    }

    Write-Host ""
    Write-Host "[DryRun] Validation succeeded. Re-run without -DryRun to deploy." -ForegroundColor Green
    return
}

# 4. Verify azd CLI is installed before doing deploy work.
$azdExecutable = Resolve-AzdExecutable
if ($null -eq $azdExecutable) {
    throw "Azure Developer CLI ('azd') was not found on PATH or standard install paths. Install it from https://learn.microsoft.com/azure/developer/azure-developer-cli/install-azd and run 'azd auth login' first."
}

# 5. Select or create target azd environment and run azd up from backend/.
Push-Location $backendDir
try {
    $envExists = Test-AzdEnvironmentExists -AzdExecutable $azdExecutable -AzdEnvName $target.AzdEnvName -BackendDirectory $backendDir
    if ($envExists) {
        Write-Host "Selecting existing azd environment '$($target.AzdEnvName)'..." -ForegroundColor Cyan
        & $azdExecutable env select $target.AzdEnvName
        if ($LASTEXITCODE -ne 0) {
            throw "azd env select '$($target.AzdEnvName)' failed with exit code $LASTEXITCODE."
        }
    }
    else {
        Write-Host "Creating new azd environment '$($target.AzdEnvName)'..." -ForegroundColor Cyan
        $newArgs = @("env", "new", $target.AzdEnvName)
        if (-not [string]::IsNullOrWhiteSpace($Location)) {
            $newArgs += @("--location", $Location)
        }
        if (-not [string]::IsNullOrWhiteSpace($Subscription)) {
            $newArgs += @("--subscription", $Subscription)
        }
        & $azdExecutable @newArgs
        if ($LASTEXITCODE -ne 0) {
            throw "azd env new '$($target.AzdEnvName)' failed with exit code $LASTEXITCODE."
        }
    }

    Write-Host "Running 'azd up -e $($target.AzdEnvName)'..." -ForegroundColor Cyan
    & $azdExecutable up -e $target.AzdEnvName
    if ($LASTEXITCODE -ne 0) {
        throw "azd up -e '$($target.AzdEnvName)' failed with exit code $LASTEXITCODE."
    }

    # 6. Discover deployed relay HTTPS URL and update/verify azure-environments.json.
    $discovered = Resolve-PostDeployRelayUrl -AzdExecutable $azdExecutable -AzdEnvName $target.AzdEnvName -BackendDirectory $backendDir -OverrideUrl $normalizedOverrideUrl
    Write-Host "Discovered relay HTTPS URL ($($discovered.Source)): $($discovered.Url)" -ForegroundColor Green
}
finally {
    Pop-Location
}

$urlResult = Update-AzureEnvironmentUrl -ConfigPath $effectiveConfigPath -Environment $target.Environment -DeployedUrl $discovered.Url

Write-Host ""
switch ($urlResult.Status) {
    "Initialized" {
        Write-Host "Saved initial '$($target.Environment)' relay URL to azure-environments.json:" -ForegroundColor Green
        Write-Host "  URL        : $($urlResult.NewUrl)" -ForegroundColor Green
        Write-Host "  Updated At : $($urlResult.UpdatedAt)"
        Write-Host "Next steps : Register at least one API key hash via '.\scripts\manage-api-keys.ps1' and update client apps targeting '$($target.Environment)' (saved locally to gitignored 'azure-environments.json')." -ForegroundColor Yellow
    }
    "Unchanged" {
        Write-Host "Verified '$($target.Environment)' relay URL matches azure-environments.json: $($urlResult.NewUrl)" -ForegroundColor Green
    }
    "Updated" {
        Write-Host "Refreshed '$($target.Environment)' relay URL in azure-environments.json:" -ForegroundColor Yellow
        Write-Host "  Previous   : $($urlResult.PreviousUrl)" -ForegroundColor Yellow
        Write-Host "  New        : $($urlResult.NewUrl)" -ForegroundColor Green
        Write-Host "  Updated At : $($urlResult.UpdatedAt)"
        Write-Host "Next steps : Update any client apps that pin this relay URL (saved locally to gitignored 'azure-environments.json')." -ForegroundColor Yellow
    }
}
Write-Host ""
