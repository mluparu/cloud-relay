Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$script:AuthHashPrefix = "cloud-relay-auth-v1:"
$script:TelemetryHashPrefix = "cloud-relay-telemetry-v1:"
$script:AliasPattern = '^[a-z0-9][a-z0-9_-]{0,31}$'
$script:Hex64Pattern = '^[0-9a-fA-F]{64}$'

function Test-ApiKeyAlias {
    [CmdletBinding()]
    param([string]$Alias)

    if ([string]::IsNullOrWhiteSpace($Alias)) {
        return $false
    }

    return ($Alias -cmatch $script:AliasPattern)
}

function Test-ApiKeyHex64 {
    [CmdletBinding()]
    param([string]$Hash)

    if ([string]::IsNullOrWhiteSpace($Hash)) {
        return $false
    }

    return ($Hash -match $script:Hex64Pattern)
}

function Get-Sha256HexLower {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Text)

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
    }
    finally {
        $sha.Dispose()
    }
    return ([System.BitConverter]::ToString($hash)).Replace("-", "").ToLowerInvariant()
}

function Get-CloudRelayApiKeyHashes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$RawKey,
        [string]$Alias = ""
    )

    $trimmedKey = $RawKey.Trim()
    if ([string]::IsNullOrWhiteSpace($trimmedKey)) {
        throw "Raw API key cannot be empty."
    }

    $normalizedAlias = ""
    if (-not [string]::IsNullOrWhiteSpace($Alias)) {
        $normalizedAlias = $Alias.Trim()
        if (-not (Test-ApiKeyAlias -Alias $normalizedAlias)) {
            throw "Invalid alias '$Alias'. Alias must match '$script:AliasPattern' (lowercase letters, digits, '-' or '_', 1-32 chars)."
        }
    }

    $authHash = Get-Sha256HexLower -Text ($script:AuthHashPrefix + $trimmedKey)
    $telemetryHash = Get-Sha256HexLower -Text ($script:TelemetryHashPrefix + $trimmedKey)
    $telemetryKeyId = if (-not [string]::IsNullOrEmpty($normalizedAlias)) {
        $normalizedAlias
    }
    else {
        "k_" + $telemetryHash.Substring(0, 12)
    }

    $configEntry = if (-not [string]::IsNullOrEmpty($normalizedAlias)) {
        "${normalizedAlias}:${authHash}"
    }
    else {
        $authHash
    }

    return [PSCustomObject]@{
        Alias          = $normalizedAlias
        AuthHash       = $authHash
        TelemetryKeyId = $telemetryKeyId
        ConfigEntry    = $configEntry
    }
}

function New-CloudRelayApiKey {
    [CmdletBinding()]
    param(
        [string]$Alias = "",
        [string]$Prefix = "cr_live_"
    )

    $randomBytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($randomBytes)
    }
    finally {
        $rng.Dispose()
    }
    $b64url = [Convert]::ToBase64String($randomBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $rawKey = "${Prefix}${b64url}"
    $hashes = Get-CloudRelayApiKeyHashes -RawKey $rawKey -Alias $Alias

    return [PSCustomObject]@{
        RawKey         = $rawKey
        Alias          = $hashes.Alias
        AuthHash       = $hashes.AuthHash
        TelemetryKeyId = $hashes.TelemetryKeyId
        ConfigEntry    = $hashes.ConfigEntry
    }
}

function ConvertFrom-ApiKeyHashesString {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$RawConfig = ""
    )

    $entries = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($RawConfig)) {
        return ,$entries.ToArray()
    }

    $tokens = $RawConfig -split '[,;\r\n]+'
    foreach ($rawToken in $tokens) {
        $token = $rawToken.Trim()
        if ([string]::IsNullOrWhiteSpace($token)) {
            continue
        }

        $alias = ""
        $hex = $token
        $colonIdx = $token.IndexOf(':')
        if ($colonIdx -ge 0) {
            $alias = $token.Substring(0, $colonIdx).Trim()
            $hex = $token.Substring($colonIdx + 1).Trim()
            if (-not (Test-ApiKeyAlias -Alias $alias)) {
                throw "Invalid alias '$alias' in Relay:ApiKeyHashes entry."
            }
        }

        if (-not (Test-ApiKeyHex64 -Hash $hex)) {
            throw "Invalid 64-char hex hash in Relay:ApiKeyHashes entry."
        }

        $hexLower = $hex.ToLowerInvariant()
        $entryStr = if (-not [string]::IsNullOrEmpty($alias)) { "${alias}:${hexLower}" } else { $hexLower }
        $entries.Add([PSCustomObject]@{
            Alias       = $alias
            AuthHash    = $hexLower
            ConfigEntry = $entryStr
        })
    }

    return ,$entries.ToArray()
}

function ConvertTo-ApiKeyHashesString {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]]$Entries = @()
    )

    if ($null -eq $Entries -or $Entries.Count -eq 0) {
        return ""
    }

    $parts = foreach ($entry in $Entries) {
        if (-not [string]::IsNullOrWhiteSpace($entry.Alias)) {
            "$($entry.Alias):$($entry.AuthHash.ToLowerInvariant())"
        }
        else {
            $entry.AuthHash.ToLowerInvariant()
        }
    }

    return ($parts -join ",")
}

function Add-ApiKeyHashEntry {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$ExistingRawConfig = "",
        [Parameter(Mandatory)]
        [string]$AuthHash,
        [string]$Alias = ""
    )

    if (-not (Test-ApiKeyHex64 -Hash $AuthHash)) {
        throw "Invalid -Hash '$AuthHash'. Expected a 64-character SHA-256 hex digest."
    }

    $normalizedAlias = ""
    if (-not [string]::IsNullOrWhiteSpace($Alias)) {
        $normalizedAlias = $Alias.Trim()
        if (-not (Test-ApiKeyAlias -Alias $normalizedAlias)) {
            throw "Invalid -Alias '$Alias'. Alias must match '$script:AliasPattern'."
        }
    }

    $normalizedHash = $AuthHash.Trim().ToLowerInvariant()
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($item in (ConvertFrom-ApiKeyHashesString -RawConfig $ExistingRawConfig)) {
        if ($item.AuthHash -eq $normalizedHash) {
            throw "API key hash '$($normalizedHash.Substring(0, 12))...' is already registered (alias: '$(if ($item.Alias) { $item.Alias } else { '<none>' })')."
        }
        if (-not [string]::IsNullOrEmpty($normalizedAlias) -and $item.Alias -eq $normalizedAlias) {
            throw "API key alias '$normalizedAlias' is already registered. Revoke it first or choose a different alias."
        }
        $entries.Add($item)
    }

    $entryStr = if (-not [string]::IsNullOrEmpty($normalizedAlias)) { "${normalizedAlias}:${normalizedHash}" } else { $normalizedHash }
    $entries.Add([PSCustomObject]@{
        Alias       = $normalizedAlias
        AuthHash    = $normalizedHash
        ConfigEntry = $entryStr
    })

    return [PSCustomObject]@{
        Entries   = $entries.ToArray()
        RawConfig = ConvertTo-ApiKeyHashesString -Entries $entries.ToArray()
        Added     = $entryStr
    }
}

function Remove-ApiKeyHashEntry {
    [CmdletBinding()]
    param(
        [AllowEmptyString()]
        [string]$ExistingRawConfig = "",
        [string]$Alias = "",
        [string]$AuthHash = ""
    )

    if ([string]::IsNullOrWhiteSpace($Alias) -and [string]::IsNullOrWhiteSpace($AuthHash)) {
        throw "Specify either -Alias or -Hash to revoke an API key."
    }

    $normalizedAlias = $Alias.Trim()
    $normalizedHash = $AuthHash.Trim().ToLowerInvariant()
    if (-not [string]::IsNullOrEmpty($normalizedHash) -and -not (Test-ApiKeyHex64 -Hash $normalizedHash)) {
        throw "Invalid -Hash '$AuthHash'. Expected a 64-character SHA-256 hex digest."
    }

    $remaining = [System.Collections.Generic.List[object]]::new()
    $removed = [System.Collections.Generic.List[object]]::new()

    foreach ($item in (ConvertFrom-ApiKeyHashesString -RawConfig $ExistingRawConfig)) {
        $matchAlias = (-not [string]::IsNullOrEmpty($normalizedAlias)) -and ($item.Alias -eq $normalizedAlias)
        $matchHash = (-not [string]::IsNullOrEmpty($normalizedHash)) -and ($item.AuthHash -eq $normalizedHash)

        if ($matchAlias -or $matchHash) {
            $removed.Add($item)
        }
        else {
            $remaining.Add($item)
        }
    }

    if ($removed.Count -eq 0) {
        throw "No matching API key entry found for the specified alias/hash."
    }

    return [PSCustomObject]@{
        Entries   = $remaining.ToArray()
        Removed   = $removed.ToArray()
        RawConfig = ConvertTo-ApiKeyHashesString -Entries $remaining.ToArray()
    }
}

Export-ModuleMember -Function @(
    "Test-ApiKeyAlias",
    "Test-ApiKeyHex64",
    "Get-CloudRelayApiKeyHashes",
    "New-CloudRelayApiKey",
    "ConvertFrom-ApiKeyHashesString",
    "ConvertTo-ApiKeyHashesString",
    "Add-ApiKeyHashEntry",
    "Remove-ApiKeyHashEntry"
)
