<#
.SYNOPSIS
    Offline automated tests for ApiKeyHelpers.psm1, new-api-key.ps1, and manage-api-keys.ps1.
    Verifies SHA-256 auth/telemetry hashing compatibility with C# ApiKeyAuthService,
    entry parsing/add/revoke logic, validation errors, and -DryRun execution.

.EXAMPLE
    pwsh -NoProfile -File .\scripts\manage-api-keys.Tests.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
$helpersPath = Join-Path $scriptDir "ApiKeyHelpers.psm1"
$newKeyScript = Join-Path $scriptDir "new-api-key.ps1"
$manageScript = Join-Path $scriptDir "manage-api-keys.ps1"

Import-Module $helpersPath -Force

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

Write-Host ""
Write-Host "Running Cloud Relay API key helper & management tests..." -ForegroundColor Cyan
Write-Host ""

Run-Test "Auth and telemetry SHA-256 hashes match C# ApiKeyAuthService domain-separated spec" {
    $rawKey = "cr_live_known_test_key_0123456789"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $expectedAuth = ([System.BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("cloud-relay-auth-v1:$rawKey")))).Replace("-", "").ToLowerInvariant()
        $expectedTelHash = ([System.BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("cloud-relay-telemetry-v1:$rawKey")))).Replace("-", "").ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
    $expectedTelId = "k_" + $expectedTelHash.Substring(0, 12)

    $unaliased = Get-CloudRelayApiKeyHashes -RawKey $rawKey
    Assert-Equal $expectedAuth $unaliased.AuthHash "AuthHash"
    Assert-Equal $expectedTelId $unaliased.TelemetryKeyId "Unaliased TelemetryKeyId"
    Assert-Equal $expectedAuth $unaliased.ConfigEntry "Unaliased ConfigEntry"

    $aliased = Get-CloudRelayApiKeyHashes -RawKey $rawKey -Alias "announcement-board"
    Assert-Equal $expectedAuth $aliased.AuthHash "Aliased AuthHash"
    Assert-Equal "announcement-board" $aliased.TelemetryKeyId "Aliased TelemetryKeyId"
    Assert-Equal "announcement-board:$expectedAuth" $aliased.ConfigEntry "Aliased ConfigEntry"
}

Run-Test "New-CloudRelayApiKey generates 256-bit base64url key with cr_live_ prefix" {
    $k1 = New-CloudRelayApiKey -Alias "my-app_1"
    $k2 = New-CloudRelayApiKey

    Assert-True ($k1.RawKey.StartsWith("cr_live_")) "prefix"
    Assert-Equal 51 $k1.RawKey.Length "cr_live_ (8) + 43 base64url chars"
    Assert-True ($k1.RawKey -ne $k2.RawKey) "randomness"
    Assert-Equal 64 $k1.AuthHash.Length "hex64 length"
    Assert-Equal "my-app_1" $k1.TelemetryKeyId "alias telemetry ID"
    Assert-True ($k2.TelemetryKeyId.StartsWith("k_") -and $k2.TelemetryKeyId.Length -eq 14) "unaliased telemetry ID"
}

Run-Test "Alias and hash validation reject malformed inputs" {
    Assert-True (Test-ApiKeyAlias "a") "1-char alias"
    Assert-True (Test-ApiKeyAlias "announcement-board_2") "valid alias"
    Assert-True (-not (Test-ApiKeyAlias "BadUpper")) "uppercase rejected"
    Assert-True (-not (Test-ApiKeyAlias "-leading-dash")) "leading dash rejected"
    Assert-True (-not (Test-ApiKeyAlias "has:colon")) "colon rejected"
    Assert-True (-not (Test-ApiKeyHex64 "not-hex")) "invalid hex rejected"

    Assert-Throws -ExpectedPattern "Invalid alias" -ScriptBlock {
        Get-CloudRelayApiKeyHashes -RawKey "abc" -Alias "InvalidAlias!"
    }
}

Run-Test "Add, parse, duplicate detection, and revoke entries work cleanly" {
    $k1 = New-CloudRelayApiKey -Alias "board"
    $k2 = New-CloudRelayApiKey

    $after1 = Add-ApiKeyHashEntry -ExistingRawConfig "" -AuthHash $k1.AuthHash -Alias "board"
    Assert-Equal 1 $after1.Entries.Count "count after 1"
    Assert-Equal "board:$($k1.AuthHash)" $after1.RawConfig "raw after 1"

    $after2 = Add-ApiKeyHashEntry -ExistingRawConfig $after1.RawConfig -AuthHash $k2.AuthHash
    Assert-Equal 2 $after2.Entries.Count "count after 2"

    # Duplicate alias rejected
    Assert-Throws -ExpectedPattern "already registered" -ScriptBlock {
        $k3 = New-CloudRelayApiKey
        Add-ApiKeyHashEntry -ExistingRawConfig $after2.RawConfig -AuthHash $k3.AuthHash -Alias "board"
    }

    # Duplicate hash rejected
    Assert-Throws -ExpectedPattern "already registered" -ScriptBlock {
        Add-ApiKeyHashEntry -ExistingRawConfig $after2.RawConfig -AuthHash $k2.AuthHash -Alias "other"
    }

    # Revoke by alias
    $afterRevoke1 = Remove-ApiKeyHashEntry -ExistingRawConfig $after2.RawConfig -Alias "board"
    Assert-Equal 1 $afterRevoke1.Entries.Count "remaining after alias revoke"
    Assert-Equal $k2.AuthHash $afterRevoke1.RawConfig "remaining hash"

    # Revoke by hash
    $afterRevoke2 = Remove-ApiKeyHashEntry -ExistingRawConfig $afterRevoke1.RawConfig -AuthHash $k2.AuthHash
    Assert-Equal 0 $afterRevoke2.Entries.Count "remaining after hash revoke"
    Assert-Equal "" $afterRevoke2.RawConfig "empty raw config"

    # Revoking non-existent throws
    Assert-Throws -ExpectedPattern "No matching API key" -ScriptBlock {
        Remove-ApiKeyHashEntry -ExistingRawConfig "" -Alias "missing"
    }
}

Run-Test "new-api-key.ps1 -AsJson outputs valid JSON with exact hashes" {
    $jsonText = & $newKeyScript -RawKey "deterministic-key-123" -Alias "ci-test" -AsJson
    $parsed = $jsonText | ConvertFrom-Json
    Assert-Equal "deterministic-key-123" $parsed.RawKey "RawKey"
    Assert-Equal "ci-test" $parsed.Alias "Alias"
    Assert-Equal "ci-test" $parsed.TelemetryKeyId "TelemetryKeyId"
    Assert-True (Test-ApiKeyHex64 $parsed.AuthHash) "AuthHash valid"
}

Run-Test "manage-api-keys.ps1 -DryRun validates add/list/revoke offline without touching Azure" {
    $k = New-CloudRelayApiKey -Alias "dryrun-app"

    & $manageScript -Action list -Environment devtest -DryRun | Out-Null
    & $manageScript -Action add -Environment devtest -Alias "dryrun-app" -Hash $k.AuthHash -DryRun | Out-Null
    & $manageScript -Action add -Environment prod -Alias "dryrun-gen" -Generate -DryRun | Out-Null
    & $manageScript -Action revoke -Environment devtest -Alias "dryrun-app" -DryRun | Out-Null

    # Missing input mode on add fails
    Assert-Throws -ExpectedPattern "specify exactly one" -ScriptBlock {
        & $manageScript -Action add -Environment devtest -DryRun
    }

    # Invalid hash fails
    Assert-Throws -ExpectedPattern "Invalid -Hash" -ScriptBlock {
        & $manageScript -Action add -Environment devtest -Hash "short" -DryRun
    }

    # Missing target on revoke fails
    Assert-Throws -ExpectedPattern "specify either -Alias" -ScriptBlock {
        & $manageScript -Action revoke -Environment devtest -DryRun
    }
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
