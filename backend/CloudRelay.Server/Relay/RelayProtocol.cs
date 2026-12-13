using System.Net.WebSockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace CloudRelay.Server.Relay;

public static partial class RelayProtocol
{
    public const int ProtocolVersion = 1;
    public const string DefaultAppSlug = "default";
    public const string DefaultExpireReason = "room_expired";

    public const WebSocketCloseStatus RoomExpiredCloseStatus = (WebSocketCloseStatus)4100;
    public const string RoomExpiredCloseReason = "Room expired";

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = false
    };

    [GeneratedRegex("^[A-Za-z0-9_-]{32,64}$", RegexOptions.Compiled)]
    public static partial Regex RoomIdRegex();

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{1,31}$", RegexOptions.Compiled)]
    public static partial Regex AppSlugRegex();

    [GeneratedRegex("^[a-z0-9_-]{1,32}$", RegexOptions.Compiled)]
    public static partial Regex ExpireReasonRegex();

    public static bool TryNormalizeAppSlug(string? rawApp, out string app)
    {
        if (string.IsNullOrWhiteSpace(rawApp))
        {
            app = DefaultAppSlug;
            return true;
        }

        if (AppSlugRegex().IsMatch(rawApp))
        {
            app = rawApp;
            return true;
        }

        app = string.Empty;
        return false;
    }

    public static bool TryNormalizeExpireReason(string? rawReason, out string reason)
    {
        if (string.IsNullOrWhiteSpace(rawReason))
        {
            reason = DefaultExpireReason;
            return true;
        }

        if (ExpireReasonRegex().IsMatch(rawReason))
        {
            reason = rawReason;
            return true;
        }

        reason = string.Empty;
        return false;
    }
}

public sealed class ClientFrame
{
    [JsonPropertyName("t")]
    public string? Type { get; set; }

    [JsonPropertyName("room")]
    public string? Room { get; set; }

    [JsonPropertyName("role")]
    public string? Role { get; set; }

    [JsonPropertyName("app")]
    public string? App { get; set; }

    [JsonPropertyName("apiKey")]
    public string? ApiKey { get; set; }

    [JsonPropertyName("hostSecret")]
    public string? HostSecret { get; set; }

    [JsonPropertyName("maxPeers")]
    public int? MaxPeers { get; set; }

    [JsonPropertyName("reason")]
    public string? Reason { get; set; }

    [JsonPropertyName("iv")]
    public string? Iv { get; set; }

    [JsonPropertyName("ct")]
    public string? Ct { get; set; }
}

public sealed record JoinedFrame(
    [property: JsonPropertyName("t")] string Type,
    [property: JsonPropertyName("peerId")] string PeerId,
    [property: JsonPropertyName("peers")] int Peers,
    [property: JsonPropertyName("maxPeers")] int MaxPeers);

public sealed record PeerCountFrame(
    [property: JsonPropertyName("t")] string Type,
    [property: JsonPropertyName("peers")] int Peers);

public sealed record RelayOutFrame(
    [property: JsonPropertyName("t")] string Type,
    [property: JsonPropertyName("from")] string From,
    [property: JsonPropertyName("iv")] string Iv,
    [property: JsonPropertyName("ct")] string Ct);

public sealed record RoomExpiredFrame(
    [property: JsonPropertyName("t")] string Type,
    [property: JsonPropertyName("reason")] string Reason);

public sealed record ErrorFrame(
    [property: JsonPropertyName("t")] string Type,
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("message")] string Message);

public sealed record PongFrame(
    [property: JsonPropertyName("t")] string Type);
