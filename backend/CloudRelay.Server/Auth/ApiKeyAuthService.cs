using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using CloudRelay.Server.Options;
using Microsoft.Extensions.Options;

namespace CloudRelay.Server.Auth;

public readonly record struct ApiKeyAuthResult(bool IsAuthorized, string KeyId);

/// <summary>
/// Constant-time hashed API key authenticator.
/// - Auth hash: SHA256("cloud-relay-auth-v1:" + rawApiKey) as 64 lowercase hex chars.
/// - Telemetry ID: configured alias if present, else "k_" + first 12 hex chars of SHA256("cloud-relay-telemetry-v1:" + rawApiKey),
///   or "anonymous" when RequireApiKey=false and no key was provided.
/// - Fail-closed: when RequireApiKey=true and no valid hashes are configured, every request is rejected.
/// </summary>
public sealed partial class ApiKeyAuthService
{
    public const string AuthHashPrefix = "cloud-relay-auth-v1:";
    public const string TelemetryHashPrefix = "cloud-relay-telemetry-v1:";
    public const string AnonymousKeyId = "anonymous";

    private sealed record ConfiguredKeyEntry(string? Alias, byte[] HashBytes);

    private readonly IOptionsMonitor<RelayOptions> _options;
    private readonly ILogger<ApiKeyAuthService> _logger;
    private readonly object _cacheLock = new();
    private string? _cachedRawConfig;
    private ConfiguredKeyEntry[] _cachedEntries = [];

    [GeneratedRegex("^[a-z0-9][a-z0-9_-]{0,31}$", RegexOptions.Compiled)]
    public static partial Regex AliasRegex();

    [GeneratedRegex("^[0-9a-fA-F]{64}$", RegexOptions.Compiled)]
    public static partial Regex Hex64Regex();

    public ApiKeyAuthService(
        IOptionsMonitor<RelayOptions> options,
        ILogger<ApiKeyAuthService> logger)
    {
        _options = options;
        _logger = logger;
    }

    public bool RequireApiKey => _options.CurrentValue.RequireApiKey;

    public ApiKeyAuthResult Authorize(string? rawApiKey)
    {
        var opts = _options.CurrentValue;
        var entries = GetParsedEntries(opts.ApiKeyHashes);

        if (string.IsNullOrWhiteSpace(rawApiKey))
        {
            return opts.RequireApiKey
                ? new ApiKeyAuthResult(false, AnonymousKeyId)
                : new ApiKeyAuthResult(true, AnonymousKeyId);
        }

        var trimmedKey = rawApiKey.Trim();
        var candidateHash = ComputeAuthHashBytes(trimmedKey);

        ConfiguredKeyEntry? matched = null;
        // Always compare against every configured entry to avoid leaking match index via timing.
        foreach (var entry in entries)
        {
            if (CryptographicOperations.FixedTimeEquals(entry.HashBytes, candidateHash))
            {
                matched = entry;
            }
        }

        if (matched is not null)
        {
            var keyId = matched.Alias ?? ComputeTelemetryKeyId(trimmedKey);
            return new ApiKeyAuthResult(true, keyId);
        }

        if (!opts.RequireApiKey)
        {
            return new ApiKeyAuthResult(true, ComputeTelemetryKeyId(trimmedKey));
        }

        return new ApiKeyAuthResult(false, AnonymousKeyId);
    }

    public static byte[] ComputeAuthHashBytes(string rawApiKey)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes(AuthHashPrefix + rawApiKey));
    }

    public static string ComputeAuthHashHex(string rawApiKey)
    {
        return Convert.ToHexStringLower(ComputeAuthHashBytes(rawApiKey));
    }

    public static string ComputeTelemetryKeyId(string rawApiKey)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(TelemetryHashPrefix + rawApiKey));
        return "k_" + Convert.ToHexStringLower(hash.AsSpan(0, 6));
    }

    private ConfiguredKeyEntry[] GetParsedEntries(string? rawConfig)
    {
        var normalized = rawConfig ?? string.Empty;
        lock (_cacheLock)
        {
            if (string.Equals(_cachedRawConfig, normalized, StringComparison.Ordinal))
            {
                return _cachedEntries;
            }

            _cachedEntries = ParseEntries(normalized);
            _cachedRawConfig = normalized;
            return _cachedEntries;
        }
    }

    private ConfiguredKeyEntry[] ParseEntries(string rawConfig)
    {
        if (string.IsNullOrWhiteSpace(rawConfig))
        {
            return [];
        }

        var result = new List<ConfiguredKeyEntry>();
        var tokens = rawConfig.Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var invalidCount = 0;

        foreach (var token in tokens)
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                continue;
            }

            string? alias = null;
            string hexPart;
            var colonIdx = token.IndexOf(':');
            if (colonIdx >= 0)
            {
                alias = token[..colonIdx].Trim();
                hexPart = token[(colonIdx + 1)..].Trim();
                if (!AliasRegex().IsMatch(alias))
                {
                    invalidCount++;
                    continue;
                }
            }
            else
            {
                hexPart = token;
            }

            if (!Hex64Regex().IsMatch(hexPart))
            {
                invalidCount++;
                continue;
            }

            result.Add(new ConfiguredKeyEntry(alias, Convert.FromHexString(hexPart)));
        }

        if (invalidCount > 0)
        {
            _logger.LogWarning("Skipped {InvalidCount} malformed entry/entries in Relay:ApiKeyHashes.", invalidCount);
        }

        return result.ToArray();
    }
}
