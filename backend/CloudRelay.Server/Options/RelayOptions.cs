namespace CloudRelay.Server.Options;

public sealed class RelayOptions
{
    public const string SectionName = "Relay";

    /// <summary>Maximum ephemeral E2EE blob lifetime in seconds (default 7200 = 2 hours).</summary>
    public int BlobMaxAgeSeconds { get; set; } = 7200;

    /// <summary>Upload grant validity in seconds (default 300 = 5 minutes).</summary>
    public int UploadGrantTtlSeconds { get; set; } = 300;

    /// <summary>Default maximum simultaneous WebSocket peers per room when host omits maxPeers (default 10).</summary>
    public int MaxPeersPerRoom { get; set; } = 10;

    /// <summary>Hard upper ceiling for host-requested maxPeers (default 32).</summary>
    public int MaxPeersPerRoomCeiling { get; set; } = 32;

    /// <summary>Maximum WebSocket frame size in bytes (default 65536 = 64 KB).</summary>
    public int MaxFrameBytes { get; set; } = 65_536;

    /// <summary>Maximum encrypted blob size in bytes (default 10485760 = 10 MB).</summary>
    public long MaxBlobBytes { get; set; } = 10_485_760;

    /// <summary>Idle room eviction timeout in seconds (default 900 = 15 minutes).</summary>
    public int IdleRoomTtlSeconds { get; set; } = 900;

    /// <summary>Expired room tombstone retention in seconds (default 7200 = 2 hours).</summary>
    public int TombstoneTtlSeconds { get; set; } = 7200;

    /// <summary>Interval between idle room &amp; tombstone sweeps in seconds (default 60).</summary>
    public int RoomSweeperIntervalSeconds { get; set; } = 60;

    /// <summary>Interval between expired blob sweeps in seconds (default 300 = 5 minutes).</summary>
    public int BlobSweeperIntervalSeconds { get; set; } = 300;

    /// <summary>Per-IP WebSocket connection rate limit per minute (default 60).</summary>
    public int WsConnectPermitLimitPerMinute { get; set; } = 60;

    /// <summary>Per-IP blob upload-grant rate limit per minute (default 30).</summary>
    public int BlobGrantPermitLimitPerMinute { get; set; } = 30;

    /// <summary>Maximum seconds a WebSocket connection may remain open before sending a valid join frame (default 10).</summary>
    public int JoinTimeoutSeconds { get; set; } = 10;

    /// <summary>Global cap on simultaneous active rooms on this relay instance (default 200).</summary>
    public int MaxActiveRooms { get; set; } = 200;

    /// <summary>Global cap on in-memory expired room tombstones (default 2000).</summary>
    public int MaxTombstones { get; set; } = 2000;

    /// <summary>Maximum blob upload grants allowed per active room (default 50).</summary>
    public int MaxBlobsPerRoom { get; set; } = 50;

    /// <summary>Sustained relay frames per second allowed per WebSocket peer (default 30).</summary>
    public int MaxFramesPerSecondPerPeer { get; set; } = 30;

    /// <summary>Maximum burst relay frames allowed per WebSocket peer (default 60).</summary>
    public int MaxFramesBurstPerPeer { get; set; } = 60;

    /// <summary>
    /// When true, WebSocket join frames (apiKey field) and POST /api/blobs/upload-grant (X-Api-Key header)
    /// require a valid developer API key matching an entry in ApiKeyHashes (fail-closed if ApiKeyHashes is empty).
    /// </summary>
    public bool RequireApiKey { get; set; } = false;

    /// <summary>
    /// Comma-, semicolon-, or newline-separated list of hashed API keys in either
    /// '&lt;hex64&gt;' or '&lt;alias&gt;:&lt;hex64&gt;' format, where hex64 = SHA256("cloud-relay-auth-v1:" + rawApiKey).
    /// </summary>
    public string ApiKeyHashes { get; set; } = string.Empty;
}
