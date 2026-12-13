<#
.SYNOPSIS
    Self-contained automated tests for AzureDeployHelpers.psm1 and deploy-azure.ps1.
    Runs directly under pwsh with zero external module dependencies using real temporary git repositories.

.EXAMPLE
    pwsh -NoProfile -File .\scripts\deploy-azure.Tests.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
$modulePath = Join-Path $scriptDir "AzureDeployHelpers.psm1"
$deployScriptPath = Join-Path $scriptDir "deploy-azure.ps1"
$repoRootDir = Split-Path -Parent $scriptDir
$committedExampleConfigPath = Join-Path $repoRootDir "azure-environments.example.json"
$gitignorePath = Join-Path $repoRootDir ".gitignore"

Import-Module $modulePath -Force

$script:Passed = 0
$script:Failed = 0
$script:Failures = New-Object System.Collections.Generic.List[string]

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "Assertion failed: $Message"
    }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Message = "")
    if ($Expected -ne $Actual) {
        $prefix = if ([string]::IsNullOrWhiteSpace($Message)) { "Assertion failed" } else { "Assertion failed ($Message)" }
        throw "${prefix}: expected '$Expected', got '$Actual'."
    }
}

function Assert-Throws {
    param(
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [string]$ExpectedPattern = "",
        [string]$Message = ""
    )

    $threw = $false
    $errMsg = ""
    try {
        & $ScriptBlock
    }
    catch {
        $threw = $true
        $errMsg = $_.Exception.Message
    }

    if (-not $threw) {
        $prefix = if ([string]::IsNullOrWhiteSpace($Message)) { "Expected exception" } else { $Message }
        throw "${prefix}, but no exception was thrown."
    }

    if (-not [string]::IsNullOrWhiteSpace($ExpectedPattern) -and ($errMsg -notmatch $ExpectedPattern)) {
        throw "Exception message '$errMsg' did not match expected pattern '$ExpectedPattern'."
    }
}

function Run-Test {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Body
    )

    try {
        & $Body
        $script:Passed++
        Write-Host "  [PASS] $Name" -ForegroundColor Green
    }
    catch {
        $script:Failed++
        $msg = "${Name}: $($_.Exception.Message)"
        $script:Failures.Add($msg)
        Write-Host "  [FAIL] $msg" -ForegroundColor Red
    }
}

function New-TempGitRepo {
    param(
        [string]$InitialBranch = "main"
    )

    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ("cr-deploy-test-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null

    $initRes = Invoke-GitCommand -RepoRoot $dir -Arguments @("init", "-b", $InitialBranch)
    if ($initRes.ExitCode -ne 0) {
        throw "git init failed: $($initRes.StdErr)"
    }

    foreach ($cfg in @(
        @("config", "user.name", "Cloud Relay Test"),
        @("config", "user.email", "test@cloudrelay.local"),
        @("config", "commit.gpgsign", "false"),
        @("config", "tag.gpgsign", "false")
    )) {
        $r = Invoke-GitCommand -RepoRoot $dir -Arguments $cfg
        if ($r.ExitCode -ne 0) {
            throw "git $($cfg -join ' ') failed: $($r.StdErr)"
        }
    }

    [System.IO.File]::WriteAllText((Join-Path $dir "README.txt"), "initial", [System.Text.UTF8Encoding]::new($false))
    $null = Invoke-GitCommand -RepoRoot $dir -Arguments @("add", "README.txt")
    $commitRes = Invoke-GitCommand -RepoRoot $dir -Arguments @("commit", "-m", "Initial commit")
    if ($commitRes.ExitCode -ne 0) {
        throw "git commit failed: $($commitRes.StdErr)"
    }

    return $dir
}

function New-TempConfigFile {
    param([string]$Directory)
    $path = Join-Path $Directory "azure-environments.json"
    $cfg = New-DefaultAzureEnvironmentsConfig
    Write-AzureEnvironmentsConfig -ConfigPath $path -Config $cfg
    return $path
}

function Remove-TempDir {
    param([string]$Path)
    if (-not [string]::IsNullOrWhiteSpace($Path) -and (Test-Path -LiteralPath $Path)) {
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "Running Cloud Relay Azure deployment workflow tests..." -ForegroundColor Cyan
Write-Host ""

# --- 1. Committed azure-environments.example.json & .gitignore verification ---
Run-Test "Committed azure-environments.example.json matches shared schema v1 and azure-environments.json is gitignored" {
    Assert-True (Test-Path -LiteralPath $committedExampleConfigPath) "azure-environments.example.json should exist"
    $raw = ConvertFrom-JsonToOrdered -JsonText (Get-Content -LiteralPath $committedExampleConfigPath -Raw -Encoding UTF8)
    Assert-Equal 1 $raw["schemaVersion"] "schemaVersion"
    Assert-Equal "cloud-relay-devtest" $raw["environments"]["devtest"]["azdEnvName"] "devtest azdEnvName"
    Assert-Equal "cloud-relay-prod" $raw["environments"]["prod"]["azdEnvName"] "prod azdEnvName"
    Assert-True ($raw["environments"]["devtest"].ContainsKey("url")) "devtest.url key"
    Assert-True ($raw["environments"]["devtest"].ContainsKey("updatedAt")) "devtest.updatedAt key"
    Assert-True ($raw["environments"]["prod"].ContainsKey("url")) "prod.url key"
    Assert-True ($raw["environments"]["prod"].ContainsKey("updatedAt")) "prod.updatedAt key"

    Assert-True (Test-Path -LiteralPath $gitignorePath) ".gitignore should exist"
    $gitignoreLines = Get-Content -LiteralPath $gitignorePath -Encoding UTF8 | ForEach-Object { $_.Trim() }
    Assert-True ($gitignoreLines -contains "azure-environments.json") "azure-environments.json must be listed in .gitignore"
}

Run-Test "Missing azure-environments.json auto-initializes from azure-environments.example.json on first update" {
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cr-init-test-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $exampleDest = Join-Path $tmpDir "azure-environments.example.json"
        Copy-Item -LiteralPath $committedExampleConfigPath -Destination $exampleDest -Force
        $targetCfg = Join-Path $tmpDir "azure-environments.json"
        Assert-True (-not (Test-Path -LiteralPath $targetCfg)) "target azure-environments.json should not exist initially"

        $dryRes = Update-AzureEnvironmentUrl -ConfigPath $targetCfg -Environment "devtest" `
            -DeployedUrl "https://relay.first-run.westus2.azurecontainerapps.io" -DryRun
        Assert-Equal "Initialized" $dryRes.Status "DryRun status"
        Assert-True (-not (Test-Path -LiteralPath $targetCfg)) "-DryRun must not create missing azure-environments.json"

        $liveRes = Update-AzureEnvironmentUrl -ConfigPath $targetCfg -Environment "devtest" `
            -DeployedUrl "https://relay.first-run.westus2.azurecontainerapps.io"
        Assert-Equal "Initialized" $liveRes.Status "Live status"
        Assert-True (Test-Path -LiteralPath $targetCfg) "azure-environments.json should be auto-created on non-DryRun save"
        $saved = Read-AzureEnvironmentsConfig -ConfigPath $targetCfg
        Assert-Equal "https://relay.first-run.westus2.azurecontainerapps.io" $saved["environments"]["devtest"]["url"] "saved devtest url"
        Assert-Equal "cloud-relay-prod" $saved["environments"]["prod"]["azdEnvName"] "preserved prod azdEnvName"
    }
    finally { Remove-TempDir $tmpDir }
}

# --- 2. Branch mapping & prod safety gate tests with real temp git repos ---
Run-Test "main branch resolves to devtest (cloud-relay-devtest)" {
    $repo = New-TempGitRepo -InitialBranch "main"
    try {
        $target = Resolve-AzureDeployTarget -RepoRoot $repo
        Assert-Equal "devtest" $target.Environment "Environment"
        Assert-Equal "cloud-relay-devtest" $target.AzdEnvName "AzdEnvName"
        Assert-Equal "main" $target.Branch "Branch"
        Assert-Equal $false $target.UsedOverride "UsedOverride"
    }
    finally { Remove-TempDir $repo }
}

Run-Test "prod + clean + lightweight tag on HEAD is allowed" {
    $repo = New-TempGitRepo -InitialBranch "prod"
    try {
        $tagRes = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "relay-v1.0.0")
        Assert-Equal 0 $tagRes.ExitCode "git tag lightweight"

        $target = Resolve-AzureDeployTarget -RepoRoot $repo
        Assert-Equal "prod" $target.Environment "Environment"
        Assert-Equal "cloud-relay-prod" $target.AzdEnvName "AzdEnvName"
        Assert-Equal "prod" $target.Branch "Branch"
        Assert-True ($target.HeadTags -contains "relay-v1.0.0") "HeadTags should include relay-v1.0.0"
    }
    finally { Remove-TempDir $repo }
}

Run-Test "prod + clean + annotated tag on HEAD is allowed" {
    $repo = New-TempGitRepo -InitialBranch "prod"
    try {
        $tagRes = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "-a", "relay-v1.1.0", "-m", "Release v1.1.0")
        Assert-Equal 0 $tagRes.ExitCode "git tag annotated"

        $target = Resolve-AzureDeployTarget -RepoRoot $repo
        Assert-Equal "prod" $target.Environment "Environment"
        Assert-Equal "cloud-relay-prod" $target.AzdEnvName "AzdEnvName"
        Assert-True ($target.HeadTags -contains "relay-v1.1.0") "HeadTags should include relay-v1.1.0"
    }
    finally { Remove-TempDir $repo }
}

Run-Test "prod + dirty tracked file (unstaged) is blocked" {
    $repo = New-TempGitRepo -InitialBranch "prod"
    try {
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "relay-v1.0.0")
        [System.IO.File]::WriteAllText((Join-Path $repo "README.txt"), "modified", [System.Text.UTF8Encoding]::new($false))

        Assert-Throws -ExpectedPattern "not clean" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo
        }
    }
    finally { Remove-TempDir $repo }
}

Run-Test "prod + dirty tracked file (staged) is blocked" {
    $repo = New-TempGitRepo -InitialBranch "prod"
    try {
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "relay-v1.0.0")
        [System.IO.File]::WriteAllText((Join-Path $repo "README.txt"), "staged modification", [System.Text.UTF8Encoding]::new($false))
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("add", "README.txt")

        Assert-Throws -ExpectedPattern "not clean" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo
        }
    }
    finally { Remove-TempDir $repo }
}

Run-Test "prod + untracked file is blocked" {
    $repo = New-TempGitRepo -InitialBranch "prod"
    try {
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "relay-v1.0.0")
        [System.IO.File]::WriteAllText((Join-Path $repo "stray.tmp"), "untracked", [System.Text.UTF8Encoding]::new($false))

        Assert-Throws -ExpectedPattern "not clean" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo
        }
    }
    finally { Remove-TempDir $repo }
}

Run-Test "prod + clean + tag only on parent commit (not HEAD) is blocked" {
    $repo = New-TempGitRepo -InitialBranch "prod"
    try {
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "-a", "relay-v1.0.0", "-m", "Older release")
        [System.IO.File]::WriteAllText((Join-Path $repo "README.txt"), "second commit", [System.Text.UTF8Encoding]::new($false))
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("add", "README.txt")
        $c2 = Invoke-GitCommand -RepoRoot $repo -Arguments @("commit", "-m", "Commit after tag")
        Assert-Equal 0 $c2.ExitCode "second commit"

        Assert-Throws -ExpectedPattern "tag pointing directly to it" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo
        }
    }
    finally { Remove-TempDir $repo }
}

Run-Test "prod + clean + no tags at all is blocked" {
    $repo = New-TempGitRepo -InitialBranch "prod"
    try {
        Assert-Throws -ExpectedPattern "tag pointing directly to it" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo
        }
    }
    finally { Remove-TempDir $repo }
}

Run-Test "feature branch blocked by default, -Environment prod blocked, -Environment devtest allowed" {
    $repo = New-TempGitRepo -InitialBranch "feat/quotas"
    try {
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "relay-v9.9.9")

        Assert-Throws -ExpectedPattern "Cannot map current git branch" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo
        }

        Assert-Throws -ExpectedPattern "requires checking out the 'prod' branch" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo -RequestedEnvironment "prod"
        }

        $target = Resolve-AzureDeployTarget -RepoRoot $repo -RequestedEnvironment "devtest"
        Assert-Equal "devtest" $target.Environment "Environment"
        Assert-Equal "cloud-relay-devtest" $target.AzdEnvName "AzdEnvName"
        Assert-Equal $true $target.UsedOverride "UsedOverride"
    }
    finally { Remove-TempDir $repo }
}

Run-Test "main branch with -Environment prod is blocked even when clean and tagged" {
    $repo = New-TempGitRepo -InitialBranch "main"
    try {
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "relay-v1.0.0")

        Assert-Throws -ExpectedPattern "requires checking out the 'prod' branch" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo -RequestedEnvironment "prod"
        }
    }
    finally { Remove-TempDir $repo }
}

Run-Test "detached HEAD blocked by default and for -Environment prod, allowed for -Environment devtest" {
    $repo = New-TempGitRepo -InitialBranch "prod"
    try {
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "relay-v1.0.0")
        $detachRes = Invoke-GitCommand -RepoRoot $repo -Arguments @("checkout", "--detach", "HEAD")
        Assert-Equal 0 $detachRes.ExitCode "git checkout --detach"

        Assert-Throws -ExpectedPattern "detached HEAD" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo
        }

        Assert-Throws -ExpectedPattern "requires checking out the 'prod' branch" -ScriptBlock {
            Resolve-AzureDeployTarget -RepoRoot $repo -RequestedEnvironment "prod"
        }

        $target = Resolve-AzureDeployTarget -RepoRoot $repo -RequestedEnvironment "devtest"
        Assert-Equal "devtest" $target.Environment "Environment"
        Assert-Equal $true $target.IsDetachedHead "IsDetachedHead"
    }
    finally { Remove-TempDir $repo }
}

# --- 3. URL normalization & discovery parsing tests ---
Run-Test "ConvertTo-NormalizedHttpsUrl normalizes valid HTTPS URLs and rejects invalid ones" {
    Assert-Equal "https://relay.env.westus2.azurecontainerapps.io" (ConvertTo-NormalizedHttpsUrl "  https://Relay.Env.WestUS2.azurecontainerapps.io///  ")
    Assert-Equal "https://relay.example.com:8443/sub" (ConvertTo-NormalizedHttpsUrl '"https://Relay.Example.com:8443/sub/"')

    Assert-Throws -ExpectedPattern "https://" -ScriptBlock {
        ConvertTo-NormalizedHttpsUrl "http://relay.example.com"
    }
    Assert-Throws -ExpectedPattern "cannot be empty" -ScriptBlock {
        ConvertTo-NormalizedHttpsUrl "   "
    }
    Assert-Throws -ExpectedPattern "query string or fragment" -ScriptBlock {
        ConvertTo-NormalizedHttpsUrl "https://relay.example.com/#s=abc"
    }
}

Run-Test "Find-RelayUrlFromAzdEnvValues discovers relay HTTPS URL and ignores storage/ACR URLs" {
    $envLines = @(
        '# azd generated env',
        'AZURE_ENV_NAME="cloud-relay-devtest"',
        'BLOBS_URI="https://storageabc123.blob.core.windows.net/"',
        'AZURE_CONTAINER_REGISTRY_ENDPOINT="https://acaenvacr123.azurecr.io"',
        'SERVICE_RELAY_ENDPOINT_HTTPS="https://relay.wittymeadow-1234.westus2.azurecontainerapps.io/"'
    )
    $parsed = ConvertFrom-AzdEnvValues -Lines $envLines
    $url = Find-RelayUrlFromAzdEnvValues -EnvValues $parsed
    Assert-Equal "https://relay.wittymeadow-1234.westus2.azurecontainerapps.io" $url
}

Run-Test "Find-RelayUrlFromContainerAppsJson selects relay app FQDN" {
    $json = @'
[
  {
    "name": "other-worker",
    "properties": {
      "configuration": {
        "ingress": { "external": true, "fqdn": "other.env.westus2.azurecontainerapps.io" }
      }
    }
  },
  {
    "name": "relay",
    "properties": {
      "configuration": {
        "ingress": { "external": true, "fqdn": "relay.env.westus2.azurecontainerapps.io" }
      }
    }
  }
]
'@
    $url = Find-RelayUrlFromContainerAppsJson -JsonText $json
    Assert-Equal "https://relay.env.westus2.azurecontainerapps.io" $url
}

# --- 4. URL save / match / changed-with-warning lifecycle tests ---
Run-Test "URL lifecycle: first save (no warning), same URL (no warning), changed URL (warning + file updated)" {
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cr-cfg-test-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $cfgPath = New-TempConfigFile -Directory $tmpDir
        $t1 = [DateTimeOffset]::Parse("2026-12-12T01:00:00Z")
        $t2 = [DateTimeOffset]::Parse("2026-12-12T02:00:00Z")
        $t3 = [DateTimeOffset]::Parse("2026-12-12T03:00:00Z")

        $warnings1 = $null
        $r1 = Update-AzureEnvironmentUrl -ConfigPath $cfgPath -Environment "devtest" `
            -DeployedUrl "https://relay.devtest-one.westus2.azurecontainerapps.io/" `
            -TimestampUtc $t1 -WarningVariable warnings1 -WarningAction SilentlyContinue

        Assert-Equal "Initialized" $r1.Status "first save status"
        Assert-Equal $true $r1.Changed "first save changed"
        Assert-Equal 0 @($warnings1).Count "first save should emit 0 warnings"

        $warnings2 = $null
        $r2 = Update-AzureEnvironmentUrl -ConfigPath $cfgPath -Environment "devtest" `
            -DeployedUrl "  https://RELAY.devtest-one.westus2.azurecontainerapps.io/ " `
            -TimestampUtc $t2 -WarningVariable warnings2 -WarningAction SilentlyContinue

        Assert-Equal "Unchanged" $r2.Status "same URL status"
        Assert-Equal $false $r2.Changed "same URL changed"
        Assert-Equal 0 @($warnings2).Count "same URL should emit 0 warnings"
        Assert-Equal "2026-12-12T01:00:00Z" $r2.UpdatedAt "timestamp unchanged on match"

        $warnings3 = $null
        $r3 = Update-AzureEnvironmentUrl -ConfigPath $cfgPath -Environment "devtest" `
            -DeployedUrl "https://relay.devtest-two.westus2.azurecontainerapps.io" `
            -TimestampUtc $t3 -WarningVariable warnings3 -WarningAction SilentlyContinue

        Assert-Equal "Updated" $r3.Status "changed URL status"
        Assert-Equal $true $r3.Changed "changed URL changed"
        Assert-True (@($warnings3).Count -ge 1) "changed URL must emit Write-Warning"
        $warningText = ([string]$warnings3[0])
        Assert-True ($warningText -match "devtest-one" -and $warningText -match "devtest-two") "warning must show old -> new URL"
    }
    finally { Remove-TempDir $tmpDir }
}

# --- 5. End-to-end deploy-azure.ps1 -DryRun integration tests ---
Run-Test "deploy-azure.ps1 -DryRun succeeds on main and clean+tagged prod even when azure-environments.json is missing/gitignored" {
    $repo = New-TempGitRepo -InitialBranch "main"
    try {
        [System.IO.File]::WriteAllText((Join-Path $repo ".gitignore"), "azure-environments.json`n", [System.Text.UTF8Encoding]::new($false))
        Copy-Item -LiteralPath $committedExampleConfigPath -Destination (Join-Path $repo "azure-environments.example.json") -Force
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("add", ".gitignore", "azure-environments.example.json")
        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("commit", "-m", "Add example config and gitignore")

        $cfgPath = Join-Path $repo "azure-environments.json"
        & $deployScriptPath -DryRun -RepoRoot $repo -ConfigPath $cfgPath -DeployedUrl "https://relay.preview.azurecontainerapps.io" | Out-Null
        Assert-True (-not (Test-Path -LiteralPath $cfgPath)) "-DryRun must not create azure-environments.json"

        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("checkout", "-b", "prod")
        Assert-Throws -ExpectedPattern "tag pointing directly to it" -ScriptBlock {
            & $deployScriptPath -DryRun -RepoRoot $repo -ConfigPath $cfgPath
        }

        $null = Invoke-GitCommand -RepoRoot $repo -Arguments @("tag", "-a", "relay-v1.0.0", "-m", "Prod release")
        & $deployScriptPath -DryRun -RepoRoot $repo -ConfigPath $cfgPath | Out-Null

        [System.IO.File]::WriteAllText((Join-Path $repo "dirty.txt"), "oops", [System.Text.UTF8Encoding]::new($false))
        Assert-Throws -ExpectedPattern "not clean" -ScriptBlock {
            & $deployScriptPath -DryRun -RepoRoot $repo -ConfigPath $cfgPath
        }
    }
    finally { Remove-TempDir $repo }
}

Write-Host ""
Write-Host "=================================================================" -ForegroundColor DarkYellow
Write-Host "  Results: $($script:Passed) passed, $($script:Failed) failed" -ForegroundColor $(if ($script:Failed -eq 0) { "Green" } else { "Red" })
Write-Host "=================================================================" -ForegroundColor DarkYellow

if ($script:Failed -gt 0) {
    Write-Host ""
    Write-Host "Failures:" -ForegroundColor Red
    foreach ($f in $script:Failures) {
        Write-Host "  - $f" -ForegroundColor Red
    }
    exit 1
}

exit 0
