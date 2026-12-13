namespace CloudRelay.Server.Options;

public sealed class BlobStorageOptions
{
    public const string SectionName = "Blobs";

    /// <summary>Azure Blob Storage container name for ephemeral E2EE blobs.</summary>
    public string ContainerName { get; set; } = "ephemeral-blobs";

    /// <summary>
    /// When true, /api/blobs/upload-grant returns HMAC-signed relative proxy URLs (/api/blobs/{id}?sig=...)
    /// instead of direct Azure Storage SAS URLs. Ideal for single-port LAN testing and Managed Identity fallback.
    /// </summary>
    public bool ProxyMode { get; set; } = false;

    /// <summary>
    /// When true and no Azure Blob connection string is configured, falls back to an ephemeral
    /// local temporary directory store so Docker-less local/LAN dev and automated tests run cleanly.
    /// </summary>
    public bool UseLocalEphemeralFallback { get; set; } = false;

    /// <summary>Optional explicit directory for the local ephemeral blob fallback (defaults to OS temp).</summary>
    public string? LocalFallbackDirectory { get; set; }

    /// <summary>
    /// Optional base64 HMAC signing secret for proxy blob tokens.
    /// When omitted, a fresh cryptographically random 32-byte ephemeral key is generated in memory on startup.
    /// </summary>
    public string? SigningSecret { get; set; }
}
