namespace CloudRelay.Server.Options;

public sealed class CorsOptions
{
    public const string SectionName = "Cors";

    /// <summary>
    /// Exact allowed origins (e.g. "https://board.example.com") or "*" to allow any origin (configured in appsettings.json).
    /// Initialized empty so overriding Cors:AllowedOrigins:0 in configuration cleanly replaces index 0 without retaining "*".
    /// Because Cloud Relay uses zero cookies/credentials, "*" carries no CSRF or E2EE confidentiality risk.
    /// </summary>
    public string[] AllowedOrigins { get; set; } = [];

    /// <summary>
    /// Optional subdomain wildcard patterns (e.g. "https://*.apps.example.com").
    /// Avoid wildcarding multi-tenant hosting suffixes such as "*.azurestaticapps.net".
    /// </summary>
    public string[] AllowedOriginPatterns { get; set; } = [];

    /// <summary>
    /// When true, validates the HTTP Origin header on /ws WebSocket upgrade requests when an Origin header is present.
    /// Native clients that omit Origin are always permitted.
    /// </summary>
    public bool EnforceWebSocketOrigin { get; set; } = false;

    /// <summary>Preflight cache lifetime in seconds for Access-Control-Max-Age (default 3600).</summary>
    public int PreflightMaxAgeSeconds { get; set; } = 3600;
}

public static class CorsOriginMatcher
{
    public static bool AllowsAnyOrigin(CorsOptions options)
    {
        return options.AllowedOrigins is { Length: > 0 } origins &&
               origins.Any(o => string.Equals(o?.Trim(), "*", StringComparison.Ordinal));
    }

    public static bool IsOriginAllowed(string? origin, CorsOptions options)
    {
        if (string.IsNullOrWhiteSpace(origin))
        {
            return false;
        }

        if (AllowsAnyOrigin(options))
        {
            return true;
        }

        var normalizedOrigin = origin.Trim().TrimEnd('/');

        if (options.AllowedOrigins is { Length: > 0 })
        {
            foreach (var allowed in options.AllowedOrigins)
            {
                if (!string.IsNullOrWhiteSpace(allowed) &&
                    string.Equals(allowed.Trim().TrimEnd('/'), normalizedOrigin, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (options.AllowedOriginPatterns is { Length: > 0 } &&
            Uri.TryCreate(normalizedOrigin, UriKind.Absolute, out var originUri))
        {
            foreach (var rawPattern in options.AllowedOriginPatterns)
            {
                if (MatchesOriginPattern(originUri, rawPattern))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool MatchesOriginPattern(Uri originUri, string? rawPattern)
    {
        if (string.IsNullOrWhiteSpace(rawPattern))
        {
            return false;
        }

        var pattern = rawPattern.Trim().TrimEnd('/');
        var schemeSep = pattern.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep <= 0)
        {
            return false;
        }

        var patternScheme = pattern[..schemeSep];
        if (!string.Equals(originUri.Scheme, patternScheme, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var hostPortPart = pattern[(schemeSep + 3)..];
        if (!hostPortPart.StartsWith("*.", StringComparison.Ordinal))
        {
            return string.Equals(originUri.GetLeftPart(UriPartial.Authority), pattern, StringComparison.OrdinalIgnoreCase);
        }

        var suffixWithOptionalPort = hostPortPart[1..]; // ".example.com" or ".example.com:8443"
        string hostSuffix;
        int? requiredPort = null;

        var colonIdx = suffixWithOptionalPort.LastIndexOf(':');
        if (colonIdx > 0 && int.TryParse(suffixWithOptionalPort[(colonIdx + 1)..], out var parsedPort))
        {
            hostSuffix = suffixWithOptionalPort[..colonIdx];
            requiredPort = parsedPort;
        }
        else
        {
            hostSuffix = suffixWithOptionalPort;
        }

        if (hostSuffix.Length < 4 || hostSuffix.Count(c => c == '.') < 2)
        {
            // Reject overly broad patterns like "*.com".
            return false;
        }

        if (requiredPort.HasValue && originUri.Port != requiredPort.Value)
        {
            return false;
        }

        if (!requiredPort.HasValue && !originUri.IsDefaultPort)
        {
            return false;
        }

        return originUri.Host.Length > hostSuffix.Length &&
               originUri.Host.EndsWith(hostSuffix, StringComparison.OrdinalIgnoreCase);
    }
}
