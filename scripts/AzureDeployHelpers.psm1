Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$script:DefaultAzdEnvNames = [ordered]@{
    devtest = "cloud-relay-devtest"
    prod    = "cloud-relay-prod"
}

function New-DefaultAzureEnvironmentsConfig {
    [CmdletBinding()]
    param()

    return [ordered]@{
        schemaVersion = 1
        environments  = [ordered]@{
            devtest = [ordered]@{
                azdEnvName = $script:DefaultAzdEnvNames["devtest"]
                url        = ""
                updatedAt  = ""
            }
            prod    = [ordered]@{
                azdEnvName = $script:DefaultAzdEnvNames["prod"]
                url        = ""
                updatedAt  = ""
            }
        }
    }
}

function ConvertTo-OrderedValue {
    param($InputObject)

    if ($null -eq $InputObject) {
        return $null
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        $map = @{}
        foreach ($key in $InputObject.Keys) {
            $map[$key] = ConvertTo-OrderedValue -InputObject $InputObject[$key]
        }
        return $map
    }

    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $map = @{}
        foreach ($prop in $InputObject.PSObject.Properties) {
            $map[$prop.Name] = ConvertTo-OrderedValue -InputObject $prop.Value
        }
        return $map
    }

    if ($InputObject -is [System.Collections.IList] -and -not ($InputObject -is [string])) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $InputObject) {
            $list.Add((ConvertTo-OrderedValue -InputObject $item))
        }
        return ,$list.ToArray()
    }

    return $InputObject
}

function ConvertFrom-JsonToOrdered {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$JsonText
    )

    if ([string]::IsNullOrWhiteSpace($JsonText)) {
        return $null
    }

    $parsed = $JsonText | ConvertFrom-Json
    return (ConvertTo-OrderedValue -InputObject $parsed)
}

function Format-WindowsProcessArgument {
    param([string]$Arg)

    if ($null -eq $Arg -or $Arg.Length -eq 0) {
        return '""'
    }

    if ($Arg -notmatch '[\s"]') {
        return $Arg
    }

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append('"')
    $backslashCount = 0
    for ($i = 0; $i -lt $Arg.Length; $i++) {
        $ch = $Arg[$i]
        if ($ch -eq '\') {
            $backslashCount++
        }
        elseif ($ch -eq '"') {
            [void]$sb.Append('\', ($backslashCount * 2) + 1)
            [void]$sb.Append('"')
            $backslashCount = 0
        }
        else {
            if ($backslashCount -gt 0) {
                [void]$sb.Append('\', $backslashCount)
                $backslashCount = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashCount -gt 0) {
        [void]$sb.Append('\', $backslashCount * 2)
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Set-ProcessStartArguments {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Diagnostics.ProcessStartInfo]$StartInfo,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$Arguments
    )

    if ($null -ne $StartInfo.PSObject.Properties["ArgumentList"]) {
        foreach ($arg in $Arguments) {
            [void]$StartInfo.ArgumentList.Add($arg)
        }
    }
    else {
        $formatted = foreach ($arg in $Arguments) { Format-WindowsProcessArgument -Arg $arg }
        $StartInfo.Arguments = ($formatted -join " ")
    }
}

function Invoke-GitCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RepoRoot,
        [Parameter(Mandatory)]
        [string[]]$Arguments
    )

    $psi = [System.Diagnostics.ProcessStartInfo]::new("git")
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $gitArgs = @("-C", $RepoRoot) + $Arguments
    Set-ProcessStartArguments -StartInfo $psi -Arguments $gitArgs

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

function Get-GitRepoRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$StartPath
    )

    $res = Invoke-GitCommand -RepoRoot $StartPath -Arguments @("rev-parse", "--show-toplevel")
    if ($res.ExitCode -ne 0 -or $res.Lines.Count -eq 0) {
        throw "Path '$StartPath' is not inside a git repository. $($res.StdErr.Trim())"
    }

    return [System.IO.Path]::GetFullPath($res.Lines[0].Trim())
}

function Get-GitDeployContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RepoRoot
    )

    $workTreeCheck = Invoke-GitCommand -RepoRoot $RepoRoot -Arguments @("rev-parse", "--is-inside-work-tree")
    if ($workTreeCheck.ExitCode -ne 0 -or $workTreeCheck.StdOut.Trim() -ne "true") {
        throw "Path '$RepoRoot' is not inside a git working tree. $($workTreeCheck.StdErr.Trim())"
    }

    $headRes = Invoke-GitCommand -RepoRoot $RepoRoot -Arguments @("rev-parse", "--verify", "HEAD")
    if ($headRes.ExitCode -ne 0 -or $headRes.Lines.Count -eq 0) {
        throw "Git repository at '$RepoRoot' does not have a valid HEAD commit. $($headRes.StdErr.Trim())"
    }
    $headCommit = $headRes.Lines[0].Trim()

    $branchRes = Invoke-GitCommand -RepoRoot $RepoRoot -Arguments @("symbolic-ref", "--quiet", "--short", "HEAD")
    $branch = if ($branchRes.ExitCode -eq 0 -and $branchRes.Lines.Count -gt 0) {
        $branchRes.Lines[0].Trim()
    }
    else {
        ""
    }

    $statusRes = Invoke-GitCommand -RepoRoot $RepoRoot -Arguments @("status", "--porcelain", "--untracked-files=all")
    if ($statusRes.ExitCode -ne 0) {
        throw "Failed to inspect git working tree status at '$RepoRoot': $($statusRes.StdErr.Trim())"
    }
    $dirtyEntries = @($statusRes.Lines)

    $tagRes = Invoke-GitCommand -RepoRoot $RepoRoot -Arguments @("tag", "--points-at", "HEAD")
    if ($tagRes.ExitCode -ne 0) {
        throw "Failed to inspect git tags pointing at HEAD in '$RepoRoot': $($tagRes.StdErr.Trim())"
    }
    $headTags = @($tagRes.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })

    return [PSCustomObject]@{
        RepoRoot       = [System.IO.Path]::GetFullPath($RepoRoot)
        Branch         = $branch
        IsDetachedHead = [string]::IsNullOrEmpty($branch)
        HeadCommit     = $headCommit
        IsClean        = ($dirtyEntries.Count -eq 0)
        DirtyEntries   = $dirtyEntries
        HeadTags       = $headTags
    }
}

function ConvertTo-NormalizedHttpsUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Url
    )

    $cleaned = $Url.Trim()
    if (
        ($cleaned.StartsWith('"') -and $cleaned.EndsWith('"') -and $cleaned.Length -ge 2) -or
        ($cleaned.StartsWith("'") -and $cleaned.EndsWith("'") -and $cleaned.Length -ge 2)
    ) {
        $cleaned = $cleaned.Substring(1, $cleaned.Length - 2).Trim()
    }

    if ([string]::IsNullOrWhiteSpace($cleaned)) {
        throw "Deployed relay URL cannot be empty."
    }

    $cleaned = $cleaned.TrimEnd('/')

    [System.Uri]$uri = $null
    if (-not [System.Uri]::TryCreate($cleaned, [System.UriKind]::Absolute, [ref]$uri)) {
        throw "Invalid deployed relay URL '$Url'. Expected an absolute HTTPS URL such as 'https://relay.<env>.azurecontainerapps.io'."
    }

    if (-not $uri.Scheme.Equals("https", [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Invalid deployed relay URL '$Url'. Azure relay URLs must use the 'https://' scheme."
    }

    if ([string]::IsNullOrWhiteSpace($uri.Host)) {
        throw "Invalid deployed relay URL '$Url'. Host name is missing."
    }

    if (-not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
        throw "Invalid deployed relay URL '$Url'. Base URL must not contain a query string or fragment."
    }

    $portSegment = if ($uri.IsDefaultPort) { "" } else { ":$($uri.Port)" }
    $pathSegment = $uri.AbsolutePath.TrimEnd('/')
    return "https://$($uri.Host.ToLowerInvariant())$portSegment$pathSegment"
}

function Read-AzureEnvironmentsConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ConfigPath,
        [switch]$AllowMissing
    )

    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        if ($AllowMissing) {
            $parentDir = Split-Path -Parent $ConfigPath
            if (-not [string]::IsNullOrWhiteSpace($parentDir)) {
                $examplePath = Join-Path $parentDir "azure-environments.example.json"
                if (Test-Path -LiteralPath $examplePath) {
                    return Read-AzureEnvironmentsConfig -ConfigPath $examplePath
                }
            }
            return New-DefaultAzureEnvironmentsConfig
        }
        throw "Azure environments config file not found at '$ConfigPath'."
    }

    $raw = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "Azure environments config file '$ConfigPath' is empty."
    }

    $parsed = ConvertFrom-JsonToOrdered -JsonText $raw
    if (-not ($parsed -is [System.Collections.IDictionary])) {
        throw "Azure environments config file '$ConfigPath' must contain a JSON object."
    }

    $schemaVersion = if ($parsed.ContainsKey("schemaVersion")) { [int]$parsed["schemaVersion"] } else { 1 }
    if ($schemaVersion -ne 1) {
        throw "Unsupported azure-environments.json schemaVersion '$schemaVersion' in '$ConfigPath'. Expected 1."
    }

    if (-not $parsed.ContainsKey("environments") -or -not ($parsed["environments"] -is [System.Collections.IDictionary])) {
        throw "Azure environments config file '$ConfigPath' is missing the 'environments' object."
    }

    $result = New-DefaultAzureEnvironmentsConfig
    $result["schemaVersion"] = $schemaVersion

    foreach ($envKey in @("devtest", "prod")) {
        if ($parsed["environments"].ContainsKey($envKey) -and ($parsed["environments"][$envKey] -is [System.Collections.IDictionary])) {
            $src = $parsed["environments"][$envKey]
            $azdName = if ($src.ContainsKey("azdEnvName") -and -not [string]::IsNullOrWhiteSpace([string]$src["azdEnvName"])) {
                ([string]$src["azdEnvName"]).Trim()
            }
            else {
                $script:DefaultAzdEnvNames[$envKey]
            }
            $savedUrl = if ($src.ContainsKey("url") -and $null -ne $src["url"]) { ([string]$src["url"]).Trim() } else { "" }
            $updatedAt = ""
            if ($src.ContainsKey("updatedAt") -and $null -ne $src["updatedAt"]) {
                if ($src["updatedAt"] -is [DateTime]) {
                    $updatedAt = ([DateTime]$src["updatedAt"]).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
                }
                elseif ($src["updatedAt"] -is [DateTimeOffset]) {
                    $updatedAt = ([DateTimeOffset]$src["updatedAt"]).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
                }
                else {
                    $updatedAt = ([string]$src["updatedAt"]).Trim()
                }
            }

            $result["environments"][$envKey] = [ordered]@{
                azdEnvName = $azdName
                url        = $savedUrl
                updatedAt  = $updatedAt
            }
        }
    }

    return $result
}

function Write-AzureEnvironmentsConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ConfigPath,
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Config
    )

    $canonical = New-DefaultAzureEnvironmentsConfig
    $canonical["schemaVersion"] = [int]$Config["schemaVersion"]

    foreach ($envKey in @("devtest", "prod")) {
        $entry = $Config["environments"][$envKey]
        $canonical["environments"][$envKey] = [ordered]@{
            azdEnvName = [string]$entry["azdEnvName"]
            url        = [string]$entry["url"]
            updatedAt  = [string]$entry["updatedAt"]
        }
    }

    $parentDir = Split-Path -Parent $ConfigPath
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    $json = ($canonical | ConvertTo-Json -Depth 5) + [Environment]::NewLine
    [System.IO.File]::WriteAllText($ConfigPath, $json, [System.Text.UTF8Encoding]::new($false))
}

function Resolve-AzureDeployTarget {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RepoRoot,
        [string]$RequestedEnvironment = "",
        [System.Collections.IDictionary]$Config = $null
    )

    $effectiveConfig = if ($null -ne $Config) { $Config } else { New-DefaultAzureEnvironmentsConfig }
    $devtestAzdEnv = [string]$effectiveConfig["environments"]["devtest"]["azdEnvName"]
    $prodAzdEnv = [string]$effectiveConfig["environments"]["prod"]["azdEnvName"]

    $normalizedReq = if ([string]::IsNullOrWhiteSpace($RequestedEnvironment)) {
        ""
    }
    else {
        $RequestedEnvironment.Trim().ToLowerInvariant()
    }

    if ($normalizedReq -ne "" -and $normalizedReq -notin @("devtest", "prod")) {
        throw "Invalid -Environment value '$RequestedEnvironment'. Supported values are 'devtest' and 'prod'."
    }

    $git = Get-GitDeployContext -RepoRoot $RepoRoot
    $branchDisplay = if ($git.IsDetachedHead) { "(detached HEAD at $($git.HeadCommit.Substring(0, [Math]::Min(8, $git.HeadCommit.Length))))" } else { "'$($git.Branch)'" }

    $targetEnv = ""
    if ($normalizedReq -eq "prod") {
        $targetEnv = "prod"
        if ($git.IsDetachedHead -or $git.Branch -ne "prod") {
            throw "Production deployment blocked: '-Environment prod' requires checking out the 'prod' branch (current branch: $branchDisplay). Production safety gates (branch 'prod' + clean git status + git tag on HEAD) cannot be bypassed."
        }
    }
    elseif ($normalizedReq -eq "devtest") {
        $targetEnv = "devtest"
    }
    else {
        if (-not $git.IsDetachedHead -and $git.Branch -eq "main") {
            $targetEnv = "devtest"
        }
        elseif (-not $git.IsDetachedHead -and $git.Branch -eq "prod") {
            $targetEnv = "prod"
        }
        else {
            throw "Cannot map current git branch $branchDisplay to an Azure environment. Branch mapping: 'main' -> devtest ($devtestAzdEnv), 'prod' -> prod ($prodAzdEnv). Switch to 'main' or 'prod', or pass '-Environment devtest' explicitly to deploy this branch to devtest."
        }
    }

    if ($targetEnv -eq "prod") {
        if (-not $git.IsClean) {
            $previewCount = [Math]::Min(10, $git.DirtyEntries.Count)
            $previewLines = for ($i = 0; $i -lt $previewCount; $i++) { "  $($git.DirtyEntries[$i])" }
            $extraNote = if ($git.DirtyEntries.Count -gt $previewCount) { "`n  ... and $($git.DirtyEntries.Count - $previewCount) more" } else { "" }
            throw "Production deployment blocked: git working tree is not clean ($($git.DirtyEntries.Count) uncommitted or untracked item(s)):`n$($previewLines -join "`n")$extraNote`nCommit, stash, or remove all changes so 'git status --porcelain' is empty before deploying to 'prod'."
        }

        if (@($git.HeadTags).Count -eq 0) {
            $shortSha = $git.HeadCommit.Substring(0, [Math]::Min(8, $git.HeadCommit.Length))
            throw "Production deployment blocked: HEAD ($shortSha) on branch 'prod' does not have a git tag pointing directly to it. Tags on earlier ancestor commits do not qualify. Create a tag on HEAD first (e.g., 'git tag relay-v1.0.0' or 'git tag -a relay-v1.0.0 -m `"Release v1.0.0`"') before deploying to 'prod'."
        }
    }

    $azdEnvName = [string]$effectiveConfig["environments"][$targetEnv]["azdEnvName"]

    return [PSCustomObject]@{
        Environment    = $targetEnv
        AzdEnvName     = $azdEnvName
        Branch         = $git.Branch
        IsDetachedHead = $git.IsDetachedHead
        HeadCommit     = $git.HeadCommit
        IsClean        = $git.IsClean
        HeadTags       = @($git.HeadTags)
        UsedOverride   = ($normalizedReq -ne "")
    }
}

function ConvertFrom-AzdEnvValues {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$Lines
    )

    $values = [ordered]@{}
    foreach ($line in $Lines) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        $trimmed = $line.Trim()
        if ($trimmed.StartsWith("#")) {
            continue
        }

        $eqIdx = $trimmed.IndexOf('=')
        if ($eqIdx -le 0) {
            continue
        }

        $key = $trimmed.Substring(0, $eqIdx).Trim()
        $val = $trimmed.Substring($eqIdx + 1).Trim()

        if ($val.Length -ge 2 -and $val.StartsWith('"') -and $val.EndsWith('"')) {
            $val = $val.Substring(1, $val.Length - 2).Replace('\"', '"')
        }
        elseif ($val.Length -ge 2 -and $val.StartsWith("'") -and $val.EndsWith("'")) {
            $val = $val.Substring(1, $val.Length - 2)
        }

        $values[$key] = $val
    }

    return $values
}

function Test-IsRelayAppUrlCandidate {
    [CmdletBinding()]
    param(
        [string]$Candidate
    )

    if ([string]::IsNullOrWhiteSpace($Candidate)) {
        return $false
    }

    $trimmed = $Candidate.Trim()
    if (-not $trimmed.StartsWith("https://", [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }

    [System.Uri]$uri = $null
    if (-not [System.Uri]::TryCreate($trimmed, [System.UriKind]::Absolute, [ref]$uri)) {
        return $false
    }

    $hostLower = $uri.Host.ToLowerInvariant()
    if (
        $hostLower.EndsWith(".blob.core.windows.net") -or
        $hostLower.EndsWith(".table.core.windows.net") -or
        $hostLower.EndsWith(".queue.core.windows.net") -or
        $hostLower.EndsWith(".dfs.core.windows.net") -or
        $hostLower.EndsWith(".azurecr.io")
    ) {
        return $false
    }

    return $true
}

function Find-RelayUrlFromAzdEnvValues {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$EnvValues
    )

    $lookup = @{}
    foreach ($k in $EnvValues.Keys) {
        $lookup[$k.ToUpperInvariant()] = [string]$EnvValues[$k]
    }

    $preferredKeys = @(
        "SERVICE_RELAY_ENDPOINT_HTTPS",
        "SERVICE_RELAY_URI",
        "RELAY_HTTPS_URL",
        "RELAY_ENDPOINT_HTTPS",
        "RELAY_URI",
        "SERVICE_APP_ENDPOINT_HTTPS",
        "SERVICE_APP_URI"
    )

    foreach ($key in $preferredKeys) {
        if ($lookup.ContainsKey($key) -and (Test-IsRelayAppUrlCandidate -Candidate $lookup[$key])) {
            return ConvertTo-NormalizedHttpsUrl -Url $lookup[$key]
        }
    }

    foreach ($key in ($lookup.Keys | Sort-Object)) {
        if ($key -match '^(SERVICE_.*RELAY|RELAY_).*(HTTPS|ENDPOINT|URI|URL)$') {
            if (Test-IsRelayAppUrlCandidate -Candidate $lookup[$key]) {
                return ConvertTo-NormalizedHttpsUrl -Url $lookup[$key]
            }
        }
    }

    return $null
}

function Find-RelayUrlFromContainerAppsJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$JsonText
    )

    if ([string]::IsNullOrWhiteSpace($JsonText)) {
        return $null
    }

    $parsed = ConvertFrom-JsonToOrdered -JsonText $JsonText
    if ($null -eq $parsed) {
        return $null
    }

    $apps = if ($parsed -is [System.Collections.IDictionary]) {
        @($parsed)
    }
    else {
        @($parsed)
    }
    if ($apps.Count -eq 0) {
        return $null
    }

    $withIngress = @()
    foreach ($app in $apps) {
        if (-not ($app -is [System.Collections.IDictionary])) {
            continue
        }

        $fqdn = $null
        $external = $false
        $props = if ($app.ContainsKey("properties")) { $app["properties"] } else { $null }
        $config = if ($props -is [System.Collections.IDictionary] -and $props.ContainsKey("configuration")) { $props["configuration"] } else { $null }
        $ingress = if ($config -is [System.Collections.IDictionary] -and $config.ContainsKey("ingress")) { $config["ingress"] } else { $null }

        if ($ingress -is [System.Collections.IDictionary]) {
            if ($ingress.ContainsKey("fqdn") -and $null -ne $ingress["fqdn"] -and -not [string]::IsNullOrWhiteSpace([string]$ingress["fqdn"])) {
                $fqdn = ([string]$ingress["fqdn"]).Trim()
            }
            if ($ingress.ContainsKey("external") -and $null -ne $ingress["external"]) {
                $external = [bool]$ingress["external"]
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($fqdn)) {
            $appName = if ($app.ContainsKey("name") -and $null -ne $app["name"]) { [string]$app["name"] } else { "" }
            $withIngress += [PSCustomObject]@{
                Name     = $appName
                Fqdn     = $fqdn
                External = $external
            }
        }
    }

    if ($withIngress.Count -eq 0) {
        return $null
    }

    $selected = $withIngress | Where-Object { $_.Name.Equals("relay", [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
    if ($null -eq $selected) {
        $selected = $withIngress | Where-Object { $_.External -and $_.Name -match 'relay' } | Select-Object -First 1
    }
    if ($null -eq $selected) {
        $externalApps = @($withIngress | Where-Object { $_.External })
        if ($externalApps.Count -eq 1) {
            $selected = $externalApps[0]
        }
    }

    if ($null -eq $selected) {
        return $null
    }

    $rawUrl = if ($selected.Fqdn -match '^https?://') { $selected.Fqdn } else { "https://$($selected.Fqdn)" }
    return ConvertTo-NormalizedHttpsUrl -Url $rawUrl
}

function Update-AzureEnvironmentUrl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ConfigPath,
        [Parameter(Mandatory)]
        [ValidateSet("devtest", "prod")]
        [string]$Environment,
        [Parameter(Mandatory)]
        [string]$DeployedUrl,
        [Nullable[DateTimeOffset]]$TimestampUtc = $null,
        [switch]$DryRun
    )

    $normalizedUrl = ConvertTo-NormalizedHttpsUrl -Url $DeployedUrl
    $config = Read-AzureEnvironmentsConfig -ConfigPath $ConfigPath -AllowMissing
    $entry = $config["environments"][$Environment]

    $previousRaw = [string]$entry["url"]
    $previousUrl = if ([string]::IsNullOrWhiteSpace($previousRaw)) {
        ""
    }
    else {
        try {
            ConvertTo-NormalizedHttpsUrl -Url $previousRaw
        }
        catch {
            $previousRaw.Trim().TrimEnd('/')
        }
    }

    $nowUtc = if ($null -ne $TimestampUtc) {
        ([DateTimeOffset]$TimestampUtc).ToUniversalTime()
    }
    else {
        [DateTimeOffset]::UtcNow
    }
    $timestampIso = $nowUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)

    $status = ""
    $changed = $false
    $warningMessage = $null
    $resultUpdatedAt = [string]$entry["updatedAt"]

    if ([string]::IsNullOrWhiteSpace($previousUrl)) {
        $status = "Initialized"
        $changed = $true
        $entry["url"] = $normalizedUrl
        $entry["updatedAt"] = $timestampIso
        $resultUpdatedAt = $timestampIso

        if (-not $DryRun) {
            Write-AzureEnvironmentsConfig -ConfigPath $ConfigPath -Config $config
        }
    }
    elseif ($previousUrl -eq $normalizedUrl) {
        $status = "Unchanged"
        $changed = $false
    }
    else {
        $status = "Updated"
        $changed = $true
        $entry["url"] = $normalizedUrl
        $entry["updatedAt"] = $timestampIso
        $resultUpdatedAt = $timestampIso

        $warningMessage = "Azure '$Environment' relay URL changed: $previousUrl -> $normalizedUrl. Updated azure-environments.json; update any client apps that pin this relay URL."
        Write-Warning $warningMessage

        if (-not $DryRun) {
            Write-AzureEnvironmentsConfig -ConfigPath $ConfigPath -Config $config
        }
    }

    return [PSCustomObject]@{
        Environment    = $Environment
        AzdEnvName     = [string]$entry["azdEnvName"]
        Status         = $status
        Changed        = $changed
        PreviousUrl    = $previousUrl
        NewUrl         = $normalizedUrl
        UpdatedAt      = $resultUpdatedAt
        WarningMessage = $warningMessage
        ConfigPath     = $ConfigPath
    }
}

function Resolve-AzdExecutable {
    [CmdletBinding()]
    param(
        [string[]]$CandidatePaths = @()
    )

    $cmd = Get-Command azd -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }

    $pathsToCheck = if ($CandidatePaths.Count -gt 0) {
        $CandidatePaths
    }
    else {
        $candidates = [System.Collections.Generic.List[string]]::new()
        if (-not [string]::IsNullOrWhiteSpace($env:LocalAppData)) {
            $candidates.Add((Join-Path $env:LocalAppData "Programs\Azure Dev CLI\azd.exe"))
        }
        if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
            $candidates.Add((Join-Path $env:ProgramFiles "Azure Dev CLI\azd.exe"))
        }
        $programFilesX86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
        if (-not [string]::IsNullOrWhiteSpace($programFilesX86)) {
            $candidates.Add((Join-Path $programFilesX86 "Azure Dev CLI\azd.exe"))
        }
        $candidates.ToArray()
    }

    foreach ($candidate in $pathsToCheck) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return $candidate
        }
    }

    return $null
}

Export-ModuleMember -Function @(
    "New-DefaultAzureEnvironmentsConfig",
    "Invoke-GitCommand",
    "Get-GitRepoRoot",
    "Get-GitDeployContext",
    "ConvertTo-NormalizedHttpsUrl",
    "Read-AzureEnvironmentsConfig",
    "Write-AzureEnvironmentsConfig",
    "ConvertFrom-JsonToOrdered",
    "Set-ProcessStartArguments",
    "Resolve-AzureDeployTarget",
    "ConvertFrom-AzdEnvValues",
    "Find-RelayUrlFromAzdEnvValues",
    "Find-RelayUrlFromContainerAppsJson",
    "Update-AzureEnvironmentUrl",
    "Resolve-AzdExecutable"
)
