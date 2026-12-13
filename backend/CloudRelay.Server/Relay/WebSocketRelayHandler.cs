using System.Diagnostics;
using System.Net.WebSockets;
using System.Text.Json;
using CloudRelay.Server.Auth;
using CloudRelay.Server.Options;
using CloudRelay.Server.Telemetry;
using Microsoft.Extensions.Options;

namespace CloudRelay.Server.Relay;

public sealed class WebSocketRelayHandler
{
    private static readonly byte[] PongBytes = RoomManager.SerializeFrame(new PongFrame("pong"));

    private readonly RoomManager _roomManager;
    private readonly ApiKeyAuthService _apiKeyAuth;
    private readonly RelayMetrics _metrics;
    private readonly IOptionsMonitor<RelayOptions> _options;
    private readonly IOptionsMonitor<CorsOptions> _corsOptions;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<WebSocketRelayHandler> _logger;

    public WebSocketRelayHandler(
        RoomManager roomManager,
        ApiKeyAuthService apiKeyAuth,
        RelayMetrics metrics,
        IOptionsMonitor<RelayOptions> options,
        IOptionsMonitor<CorsOptions> corsOptions,
        TimeProvider timeProvider,
        ILogger<WebSocketRelayHandler> logger)
    {
        _roomManager = roomManager;
        _apiKeyAuth = apiKeyAuth;
        _metrics = metrics;
        _options = options;
        _corsOptions = corsOptions;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public async Task HandleAsync(HttpContext context)
    {
        if (!context.WebSockets.IsWebSocketRequest)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsJsonAsync(
                new ErrorFrame("error", "invalid_message", "WebSocket connection required."),
                RelayProtocol.JsonOptions);
            return;
        }

        var corsOpts = _corsOptions.CurrentValue;
        if (corsOpts.EnforceWebSocketOrigin)
        {
            var origin = context.Request.Headers.Origin.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(origin) && !CorsOriginMatcher.IsOriginAllowed(origin, corsOpts))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(
                    new ErrorFrame("error", "unauthorized", "Origin is not allowed."),
                    RelayProtocol.JsonOptions);
                return;
            }
        }

        using var socket = await context.WebSockets.AcceptWebSocketAsync();
        await ProcessConnectionAsync(socket, context.RequestAborted);
    }

    private async Task ProcessConnectionAsync(WebSocket socket, CancellationToken ct)
    {
        var opts = _options.CurrentValue;
        var maxFrameBytes = opts.MaxFrameBytes;
        var buffer = new byte[Math.Min(16_384, maxFrameBytes + 1)];
        using var messageStream = new MemoryStream(capacity: 4096);

        var joinTimeout = TimeSpan.FromSeconds(Math.Max(1, opts.JoinTimeoutSeconds));
        using var joinTimeoutCts = new CancellationTokenSource(joinTimeout, _timeProvider);
        using var preJoinCts = CancellationTokenSource.CreateLinkedTokenSource(ct, joinTimeoutCts.Token);

        RelayRoom? joinedRoom = null;
        RelayPeer? joinedPeer = null;

        try
        {
            while (socket.State == WebSocketState.Open && !ct.IsCancellationRequested)
            {
                messageStream.SetLength(0);
                var frameTooLarge = false;
                WebSocketReceiveResult result;
                var receiveToken = joinedRoom is null ? preJoinCts.Token : ct;

                try
                {
                    do
                    {
                        result = await socket.ReceiveAsync(buffer, receiveToken);

                        if (result.MessageType == WebSocketMessageType.Close)
                        {
                            if (socket.State == WebSocketState.CloseReceived)
                            {
                                await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "Closing", ct);
                            }

                            return;
                        }

                        if (!frameTooLarge)
                        {
                            if (messageStream.Length + result.Count > maxFrameBytes)
                            {
                                frameTooLarge = true;
                            }
                            else if (result.Count > 0)
                            {
                                messageStream.Write(buffer, 0, result.Count);
                            }
                        }
                    }
                    while (!result.EndOfMessage);
                }
                catch (OperationCanceledException) when (joinedRoom is null && joinTimeoutCts.IsCancellationRequested && !ct.IsCancellationRequested)
                {
                    await SendErrorAndCloseAsync(
                        socket,
                        null,
                        "unauthorized",
                        $"Connection did not join a room within {Math.Max(1, opts.JoinTimeoutSeconds)} seconds.",
                        WebSocketCloseStatus.PolicyViolation,
                        "Join timeout",
                        ct);
                    return;
                }

                if (frameTooLarge)
                {
                    await SendErrorAndCloseAsync(
                        socket,
                        joinedPeer,
                        "frame_too_large",
                        $"Frame exceeds {maxFrameBytes} byte limit.",
                        WebSocketCloseStatus.MessageTooBig,
                        "Frame too large",
                        ct);
                    return;
                }

                if (result.MessageType != WebSocketMessageType.Text)
                {
                    await SendErrorAsync(socket, joinedPeer, "invalid_message", "Only JSON text frames are supported.", ct);
                    continue;
                }

                ClientFrame? frame;
                try
                {
                    frame = JsonSerializer.Deserialize<ClientFrame>(
                        messageStream.GetBuffer().AsSpan(0, (int)messageStream.Length),
                        RelayProtocol.JsonOptions);
                }
                catch (JsonException)
                {
                    await SendErrorAsync(socket, joinedPeer, "invalid_message", "Malformed JSON frame.", ct);
                    continue;
                }

                if (frame is null || string.IsNullOrWhiteSpace(frame.Type))
                {
                    await SendErrorAsync(socket, joinedPeer, "invalid_message", "Missing frame type 't'.", ct);
                    continue;
                }

                switch (frame.Type)
                {
                    case "ping":
                        if (joinedRoom is not null)
                        {
                            _roomManager.TouchRoom(joinedRoom);
                        }

                        await SendRawAsync(socket, joinedPeer, PongBytes, ct);
                        break;

                    case "join":
                        if (joinedRoom is not null)
                        {
                            await SendErrorAsync(socket, joinedPeer, "invalid_message", "Connection already joined a room.", ct);
                            break;
                        }

                        if (!RelayProtocol.TryNormalizeAppSlug(frame.App, out var appSlug))
                        {
                            await SendErrorAsync(socket, null, "invalid_message", "Invalid app identifier.", ct);
                            break;
                        }

                        var auth = _apiKeyAuth.Authorize(frame.ApiKey);
                        if (!auth.IsAuthorized)
                        {
                            _metrics.RecordAuthFailure("ws");
                            _metrics.RecordJoin(appSlug, auth.KeyId, frame.Role ?? "unknown", "unauthorized_api_key");
                            await SendErrorAndCloseAsync(
                                socket,
                                null,
                                "unauthorized",
                                "Invalid or missing API key.",
                                WebSocketCloseStatus.PolicyViolation,
                                "Unauthorized",
                                ct);
                            return;
                        }

                        if (string.IsNullOrWhiteSpace(frame.Room) || !RelayProtocol.RoomIdRegex().IsMatch(frame.Room))
                        {
                            await SendErrorAsync(socket, null, "invalid_message", "Invalid room identifier.", ct);
                            break;
                        }

                        if (frame.Role is not ("host" or "guest"))
                        {
                            await SendErrorAsync(socket, null, "invalid_message", "Role must be 'host' or 'guest'.", ct);
                            break;
                        }

                        Activity.Current?.SetTag("relay.app", appSlug);
                        Activity.Current?.SetTag("relay.key_id", auth.KeyId);

                        var joinResult = await _roomManager.TryJoinAsync(
                            appSlug,
                            frame.Room,
                            frame.Role,
                            frame.HostSecret,
                            frame.MaxPeers,
                            auth.KeyId,
                            socket,
                            ct);

                        _metrics.RecordJoin(appSlug, auth.KeyId, frame.Role, joinResult.Outcome.ToString().ToLowerInvariant());

                        switch (joinResult.Outcome)
                        {
                            case JoinOutcome.Joined:
                                joinedRoom = joinResult.Room;
                                joinedPeer = joinResult.Peer;
                                break;

                            case JoinOutcome.Tombstoned:
                                await SendExpiredAndCloseAsync(socket, "room_expired", ct);
                                return;

                            case JoinOutcome.RoomNotFound:
                                await SendExpiredAndCloseAsync(socket, "room_not_found", ct);
                                return;

                            case JoinOutcome.RoomFull:
                                await SendErrorAndCloseAsync(
                                    socket,
                                    null,
                                    "room_full",
                                    $"Room has reached the maximum of {joinResult.MaxPeers} peers.",
                                    WebSocketCloseStatus.PolicyViolation,
                                    "Room full",
                                    ct);
                                return;

                            case JoinOutcome.Unauthorized:
                                await SendErrorAndCloseAsync(
                                    socket,
                                    null,
                                    "unauthorized",
                                    "Invalid or missing hostSecret.",
                                    WebSocketCloseStatus.PolicyViolation,
                                    "Unauthorized",
                                    ct);
                                return;

                            case JoinOutcome.QuotaExceeded:
                                await SendErrorAndCloseAsync(
                                    socket,
                                    null,
                                    "quota_exceeded",
                                    "Relay has reached the maximum number of active rooms.",
                                    WebSocketCloseStatus.PolicyViolation,
                                    "Quota exceeded",
                                    ct);
                                return;
                        }

                        break;

                    case "relay":
                        if (joinedRoom is null || joinedPeer is null)
                        {
                            await SendErrorAsync(socket, joinedPeer, "invalid_message", "Must join a room before relaying frames.", ct);
                            break;
                        }

                        if (string.IsNullOrWhiteSpace(frame.Iv) || string.IsNullOrWhiteSpace(frame.Ct))
                        {
                            await SendErrorAsync(socket, joinedPeer, "invalid_message", "Relay frame requires 'iv' and 'ct'.", ct);
                            break;
                        }

                        if (!joinedPeer.TryConsumeFrameToken(_timeProvider.GetUtcNow()))
                        {
                            await SendErrorAsync(socket, joinedPeer, "rate_limited", "Too many relay frames. Please slow down.", ct);
                            break;
                        }

                        await _roomManager.RelayFrameAsync(
                            joinedRoom,
                            joinedPeer,
                            frame.Iv,
                            frame.Ct,
                            (int)messageStream.Length,
                            ct);
                        break;

                    case "expire_room":
                        if (joinedRoom is null || joinedPeer is null)
                        {
                            await SendErrorAsync(socket, joinedPeer, "invalid_message", "Must join a room before expiring it.", ct);
                            break;
                        }

                        if (!RelayProtocol.TryNormalizeExpireReason(frame.Reason, out var expireReason))
                        {
                            await SendErrorAsync(socket, joinedPeer, "invalid_message", "Invalid expire_room reason.", ct);
                            break;
                        }

                        var expired = await _roomManager.TryExpireRoomAsync(joinedRoom, frame.HostSecret, expireReason, ct);
                        if (!expired)
                        {
                            await SendErrorAsync(socket, joinedPeer, "unauthorized", "Only the host with a valid hostSecret can expire the room.", ct);
                        }
                        else
                        {
                            return;
                        }

                        break;

                    default:
                        await SendErrorAsync(socket, joinedPeer, "invalid_message", $"Unknown frame type '{frame.Type}'.", ct);
                        break;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal disconnect/shutdown.
        }
        catch (WebSocketException ex)
        {
            _logger.LogDebug("WebSocket closed abruptly: {ErrorCode}", ex.WebSocketErrorCode);
        }
        finally
        {
            if (joinedRoom is not null && joinedPeer is not null)
            {
                await _roomManager.RemovePeerAsync(joinedRoom, joinedPeer, CancellationToken.None);
                joinedPeer.Dispose();
            }
        }
    }

    private static async Task SendRawAsync(WebSocket socket, RelayPeer? peer, byte[] payload, CancellationToken ct)
    {
        if (peer is not null)
        {
            await peer.TrySendTextAsync(payload, ct);
        }
        else if (socket.State == WebSocketState.Open)
        {
            await socket.SendAsync(payload, WebSocketMessageType.Text, endOfMessage: true, ct);
        }
    }

    private static Task SendErrorAsync(WebSocket socket, RelayPeer? peer, string code, string message, CancellationToken ct)
    {
        var bytes = RoomManager.SerializeFrame(new ErrorFrame("error", code, message));
        return SendRawAsync(socket, peer, bytes, ct);
    }

    private static async Task SendErrorAndCloseAsync(
        WebSocket socket,
        RelayPeer? peer,
        string code,
        string message,
        WebSocketCloseStatus closeStatus,
        string closeDescription,
        CancellationToken ct)
    {
        await SendErrorAsync(socket, peer, code, message, ct);
        if (peer is not null)
        {
            await peer.TryCloseAsync(closeStatus, closeDescription, ct);
        }
        else if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
        {
            try
            {
                await socket.CloseOutputAsync(closeStatus, closeDescription, ct);
            }
            catch
            {
                // Ignore close failures.
            }
        }
    }

    private static async Task SendExpiredAndCloseAsync(WebSocket socket, string reason, CancellationToken ct)
    {
        var bytes = RoomManager.SerializeFrame(new RoomExpiredFrame("room_expired", reason));
        if (socket.State == WebSocketState.Open)
        {
            await socket.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct);
            try
            {
                await socket.CloseOutputAsync(RelayProtocol.RoomExpiredCloseStatus, RelayProtocol.RoomExpiredCloseReason, ct);
            }
            catch
            {
                // Ignore close failures.
            }
        }
    }
}
