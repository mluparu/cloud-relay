using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using CloudRelay.Server.Options;
using CloudRelay.Server.Relay;
using CloudRelay.Server.Telemetry;
using Microsoft.Extensions.Options;

namespace CloudRelay.Server.Blobs;

public sealed record UploadGrantRequest(
    [property: JsonPropertyName("room")] string? Room,
    [property: JsonPropertyName("contentLength")] long ContentLength,
    [property: JsonPropertyName("app")] string? App = null,
    [property: JsonPropertyName("ttlSeconds")] int? TtlSeconds = null);

public sealed record UploadGrantResponse(
    [property: JsonPropertyName("blobId")] string BlobId,
    [property: JsonPropertyName("uploadUrl")] string UploadUrl,
    [property: JsonPropertyName("downloadUrl")] string DownloadUrl,
    [property: JsonPropertyName("uploadMethod")] string UploadMethod,
    [property: JsonPropertyName("uploadHeaders")] Dictionary<string, string> UploadHeaders,
    [property: JsonPropertyName("expiresAt")] string ExpiresAt,
    [property: JsonPropertyName("expiresAtMs")] long ExpiresAtMs);

public enum UploadGrantError
{
    None,
    InvalidApp,
    InvalidRoom,
    RoomNotActive,
    RoomExpired,
    InvalidContentLength,
    QuotaExceeded
}

public sealed record UploadGrantResult(UploadGrantError Error, UploadGrantResponse? Response, string? ErrorMessage);

public sealed partial class BlobGrantService
{
    private const int MinBlobTtlSeconds = 60;

    private readonly IBlobStore _blobStore;
    private readonly RoomManager _roomManager;
    private readonly IOptionsMonitor<RelayOptions> _relayOptions;
    private readonly IOptions<BlobStorageOptions> _blobOptions;
    private readonly TimeProvider _timeProvider;
    private readonly RelayMetrics _metrics;
    private readonly byte[] _hmacKey;

    [GeneratedRegex("^[a-fA-F0-9-]{32,36}$", RegexOptions.Compiled)]
    public static partial Regex BlobIdRegex();

    public BlobGrantService(
        IBlobStore blobStore,
        RoomManager roomManager,
        IOptionsMonitor<RelayOptions> relayOptions,
        IOptions<BlobStorageOptions> blobOptions,
        TimeProvider timeProvider,
        RelayMetrics metrics)
    {
        _blobStore = blobStore;
        _roomManager = roomManager;
        _relayOptions = relayOptions;
        _blobOptions = blobOptions;
        _timeProvider = timeProvider;
        _metrics = metrics;

        var configuredSecret = blobOptions.Value.SigningSecret;
        _hmacKey = !string.IsNullOrWhiteSpace(configuredSecret)
            ? SHA256.HashData(Encoding.UTF8.GetBytes(configuredSecret))
            : RandomNumberGenerator.GetBytes(32);
    }

    public async Task<UploadGrantResult> CreateUploadGrantAsync(UploadGrantRequest request, string keyId, CancellationToken ct)
    {
        if (!RelayProtocol.TryNormalizeAppSlug(request.App, out var appSlug))
        {
            return new UploadGrantResult(UploadGrantError.InvalidApp, null, "Invalid app identifier.");
        }

        Activity.Current?.SetTag("relay.app", appSlug);
        Activity.Current?.SetTag("relay.key_id", keyId);

        if (string.IsNullOrWhiteSpace(request.Room) || !RelayProtocol.RoomIdRegex().IsMatch(request.Room))
        {
            _metrics.RecordBlobGrant(appSlug, keyId, "invalid_room");
            return new UploadGrantResult(UploadGrantError.InvalidRoom, null, "Invalid room identifier.");
        }

        var opts = _relayOptions.CurrentValue;
        var maxBytes = opts.MaxBlobBytes;
        if (request.ContentLength < 1 || request.ContentLength > maxBytes)
        {
            _metrics.RecordBlobGrant(appSlug, keyId, "invalid_length");
            return new UploadGrantResult(
                UploadGrantError.InvalidContentLength,
                null,
                $"contentLength must be between 1 and {maxBytes} bytes.");
        }

        var roomStatus = _roomManager.TryReserveBlobGrant(appSlug, request.Room);
        switch (roomStatus)
        {
            case BlobGrantRoomStatus.Tombstoned:
                _metrics.RecordBlobGrant(appSlug, keyId, "room_expired");
                return new UploadGrantResult(UploadGrantError.RoomExpired, null, "Room has expired.");

            case BlobGrantRoomStatus.NotFound:
                _metrics.RecordBlobGrant(appSlug, keyId, "room_not_active");
                return new UploadGrantResult(UploadGrantError.RoomNotActive, null, "Room is not active or has expired.");

            case BlobGrantRoomStatus.QuotaExceeded:
                _metrics.RecordBlobGrant(appSlug, keyId, "quota_exceeded");
                return new UploadGrantResult(
                    UploadGrantError.QuotaExceeded,
                    null,
                    $"Room has reached the maximum of {opts.MaxBlobsPerRoom} blob uploads.");
        }

        var blobId = Guid.NewGuid().ToString("D");
        var now = _timeProvider.GetUtcNow();
        var maxTtl = Math.Max(MinBlobTtlSeconds, opts.BlobMaxAgeSeconds);
        var effectiveTtlSeconds = request.TtlSeconds.HasValue
            ? Math.Clamp(request.TtlSeconds.Value, MinBlobTtlSeconds, maxTtl)
            : maxTtl;

        var uploadExpiresAt = now.AddSeconds(opts.UploadGrantTtlSeconds);
        var downloadExpiresAt = now.AddSeconds(effectiveTtlSeconds);

        BlobDirectSasGrant? directSas = null;
        if (!_blobOptions.Value.ProxyMode)
        {
            directSas = await _blobStore.TryCreateDirectSasGrantAsync(blobId, uploadExpiresAt, downloadExpiresAt, ct);
        }

        _metrics.RecordBlobGrant(appSlug, keyId, "granted", request.ContentLength);

        if (directSas is not null)
        {
            return new UploadGrantResult(
                UploadGrantError.None,
                new UploadGrantResponse(
                    blobId,
                    directSas.UploadUrl,
                    directSas.DownloadUrl,
                    "PUT",
                    directSas.UploadHeaders,
                    downloadExpiresAt.ToString("O"),
                    downloadExpiresAt.ToUnixTimeMilliseconds()),
                null);
        }

        var uploadExpUnix = uploadExpiresAt.ToUnixTimeSeconds();
        var downloadExpUnix = downloadExpiresAt.ToUnixTimeSeconds();
        var uploadSig = ComputeUploadSignature(blobId, uploadExpUnix, request.ContentLength);
        var downloadSig = ComputeDownloadSignature(blobId, downloadExpUnix);

        var uploadUrl = $"/api/blobs/{blobId}?sig={uploadSig}&exp={uploadExpUnix}&len={request.ContentLength}";
        var downloadUrl = $"/api/blobs/{blobId}?sig={downloadSig}&exp={downloadExpUnix}";

        return new UploadGrantResult(
            UploadGrantError.None,
            new UploadGrantResponse(
                blobId,
                uploadUrl,
                downloadUrl,
                "PUT",
                new Dictionary<string, string>(),
                downloadExpiresAt.ToString("O"),
                downloadExpiresAt.ToUnixTimeMilliseconds()),
            null);
    }

    public bool ValidateUploadRequest(string blobId, string? sig, long expUnix, long maxLen, out bool isExpired)
    {
        isExpired = false;
        if (!BlobIdRegex().IsMatch(blobId) || string.IsNullOrEmpty(sig))
        {
            return false;
        }

        if (maxLen < 1 || maxLen > _relayOptions.CurrentValue.MaxBlobBytes)
        {
            return false;
        }

        var expected = ComputeUploadSignature(blobId, expUnix, maxLen);
        if (!FixedTimeEqualsAscii(expected, sig))
        {
            return false;
        }

        if (_timeProvider.GetUtcNow().ToUnixTimeSeconds() > expUnix)
        {
            isExpired = true;
            return false;
        }

        return true;
    }

    public bool ValidateDownloadRequest(string blobId, string? sig, long expUnix, out bool isExpired)
    {
        isExpired = false;
        if (!BlobIdRegex().IsMatch(blobId) || string.IsNullOrEmpty(sig))
        {
            return false;
        }

        var expected = ComputeDownloadSignature(blobId, expUnix);
        if (!FixedTimeEqualsAscii(expected, sig))
        {
            return false;
        }

        if (_timeProvider.GetUtcNow().ToUnixTimeSeconds() > expUnix)
        {
            isExpired = true;
            return false;
        }

        return true;
    }

    private string ComputeUploadSignature(string blobId, long expUnix, long maxLen)
    {
        return ComputeHmacBase64Url($"put:{blobId}:{expUnix}:{maxLen}");
    }

    private string ComputeDownloadSignature(string blobId, long expUnix)
    {
        return ComputeHmacBase64Url($"get:{blobId}:{expUnix}");
    }

    private string ComputeHmacBase64Url(string input)
    {
        var hash = HMACSHA256.HashData(_hmacKey, Encoding.UTF8.GetBytes(input));
        return Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static bool FixedTimeEqualsAscii(string a, string b)
    {
        if (a.Length != b.Length)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(a),
            Encoding.ASCII.GetBytes(b));
    }
}
