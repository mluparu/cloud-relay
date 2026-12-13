using System.Net.WebSockets;
using System.Text.Json;
using CloudRelay.Server.Relay;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CloudRelay.Server.Tests;

public sealed class WebSocketRelayTests
{
    private const string ValidRoomId = "SviBvQA0Yet6By5kvRf2uyqjH9dngx3t7S26xjbut-w";
    private const string HostSecret = "host-secret-0123456789abcdef0123456789abcdef";

    [Fact]
    public async Task HostAndGuest_JoinPingAndBlindRelayFanOut_Works()
    {
        await using var factory = new RelayTestFactory();
        var wsClient = factory.Server.CreateWebSocketClient();

        using var hostWs = await ConnectAsync(wsClient);
        await SendJsonAsync(hostWs, new { t = "join", room = ValidRoomId, role = "host", hostSecret = HostSecret });
        var hostJoined = await ReceiveJsonAsync(hostWs);
        Assert.Equal("joined", hostJoined.GetProperty("t").GetString());
        Assert.Equal(1, hostJoined.GetProperty("peers").GetInt32());
        Assert.Equal(10, hostJoined.GetProperty("maxPeers").GetInt32());
        var hostPeerId = hostJoined.GetProperty("peerId").GetString()!;

        await SendJsonAsync(hostWs, new { t = "ping" });
        var pong = await ReceiveJsonAsync(hostWs);
        Assert.Equal("pong", pong.GetProperty("t").GetString());

        using var guest1Ws = await ConnectAsync(wsClient);
        await SendJsonAsync(guest1Ws, new { t = "join", room = ValidRoomId, role = "guest" });
        var guest1Joined = await ReceiveJsonAsync(guest1Ws);
        Assert.Equal("joined", guest1Joined.GetProperty("t").GetString());
        Assert.Equal(2, guest1Joined.GetProperty("peers").GetInt32());
        var guest1PeerId = guest1Joined.GetProperty("peerId").GetString()!;

        var hostPeerCount = await ReceiveJsonAsync(hostWs);
        Assert.Equal("peer_count", hostPeerCount.GetProperty("t").GetString());
        Assert.Equal(2, hostPeerCount.GetProperty("peers").GetInt32());

        using var guest2Ws = await ConnectAsync(wsClient);
        await SendJsonAsync(guest2Ws, new { t = "join", room = ValidRoomId, role = "guest" });
        _ = await ReceiveJsonAsync(guest2Ws);
        _ = await ReceiveJsonAsync(hostWs);
        _ = await ReceiveJsonAsync(guest1Ws);

        const string iv = "qrvM3e7/ABEiM0RV";
        const string ct = "r8Oi3H0h4GI01UA8VMPi1D/YmKZijkNjJ5EUQxjH/Y0/sC3BObjfCIVN0g7rr4I1RgmLUUff";
        await SendJsonAsync(guest1Ws, new { t = "relay", iv, ct });

        var hostReceived = await ReceiveJsonAsync(hostWs);
        Assert.Equal("relay", hostReceived.GetProperty("t").GetString());
        Assert.Equal(guest1PeerId, hostReceived.GetProperty("from").GetString());
        Assert.Equal(iv, hostReceived.GetProperty("iv").GetString());
        Assert.Equal(ct, hostReceived.GetProperty("ct").GetString());

        var guest2Received = await ReceiveJsonAsync(guest2Ws);
        Assert.Equal("relay", guest2Received.GetProperty("t").GetString());
        Assert.Equal(guest1PeerId, guest2Received.GetProperty("from").GetString());
        Assert.Equal(ct, guest2Received.GetProperty("ct").GetString());

        await SendJsonAsync(hostWs, new { t = "relay", iv, ct = "b3BhcXVlLWhvc3Qtc25hcHNob3Q=" });
        var g1Reply = await ReceiveJsonAsync(guest1Ws);
        Assert.Equal(hostPeerId, g1Reply.GetProperty("from").GetString());
        Assert.Equal("b3BhcXVlLWhvc3Qtc25hcHNob3Q=", g1Reply.GetProperty("ct").GetString());
    }

    [Fact]
    public async Task RoomEnforcesDefaultTenPeers_AndClampsHostRequestedMaxPeers()
    {
        await using var factory = new RelayTestFactory();
        var wsClient = factory.Server.CreateWebSocketClient();

        // 1. Host requests maxPeers = 1 (clamped to minimum 2)
        using var hostLowWs = await ConnectAsync(wsClient);
        await SendJsonAsync(hostLowWs, new { t = "join", room = "RoomLowClamp0123456789abcdefghijklm", role = "host", hostSecret = HostSecret, maxPeers = 1 });
        var lowJoined = await ReceiveJsonAsync(hostLowWs);
        Assert.Equal(2, lowJoined.GetProperty("maxPeers").GetInt32());

        using var guestLowWs = await ConnectAsync(wsClient);
        await SendJsonAsync(guestLowWs, new { t = "join", room = "RoomLowClamp0123456789abcdefghijklm", role = "guest" });
        var gLowJoined = await ReceiveJsonAsync(guestLowWs);
        Assert.Equal(2, gLowJoined.GetProperty("peers").GetInt32());

        // 3rd peer rejected with room_full + 1008
        using var extraLowWs = await ConnectAsync(wsClient);
        await SendJsonAsync(extraLowWs, new { t = "join", room = "RoomLowClamp0123456789abcdefghijklm", role = "guest" });
        var fullErr = await ReceiveJsonAsync(extraLowWs);
        Assert.Equal("error", fullErr.GetProperty("t").GetString());
        Assert.Equal("room_full", fullErr.GetProperty("code").GetString());
        Assert.Equal(WebSocketCloseStatus.PolicyViolation, await ReceiveCloseStatusAsync(extraLowWs));

        // 2. Host requests maxPeers = 100 (clamped to ceiling 32)
        using var hostHighWs = await ConnectAsync(wsClient);
        await SendJsonAsync(hostHighWs, new { t = "join", room = "RoomHighClamp0123456789abcdefghijkl", role = "host", hostSecret = HostSecret, maxPeers = 100 });
        var highJoined = await ReceiveJsonAsync(hostHighWs);
        Assert.Equal(32, highJoined.GetProperty("maxPeers").GetInt32());
    }

    [Fact]
    public async Task FrameLargerThan64KB_IsRejectedWithFrameTooLarge()
    {
        await using var factory = new RelayTestFactory();
        var wsClient = factory.Server.CreateWebSocketClient();

        using var hostWs = await ConnectAsync(wsClient);
        await SendJsonAsync(hostWs, new { t = "join", room = ValidRoomId, role = "host", hostSecret = HostSecret });
        _ = await ReceiveJsonAsync(hostWs);

        var oversizedCt = new string('A', 70_000);
        await SendJsonAsync(hostWs, new { t = "relay", iv = "qrvM3e7/ABEiM0RV", ct = oversizedCt });

        var error = await ReceiveJsonAsync(hostWs);
        Assert.Equal("error", error.GetProperty("t").GetString());
        Assert.Equal("frame_too_large", error.GetProperty("code").GetString());

        var closeStatus = await ReceiveCloseStatusAsync(hostWs);
        Assert.Equal(WebSocketCloseStatus.MessageTooBig, closeStatus);
    }

    [Fact]
    public async Task ExpireRoom_IsHostOnly_SupportsCustomReason_ClosesAllWith4100_AndTombstonesLateJoiners()
    {
        await using var factory = new RelayTestFactory();
        var wsClient = factory.Server.CreateWebSocketClient();

        using var hostWs = await ConnectAsync(wsClient);
        await SendJsonAsync(hostWs, new { t = "join", room = ValidRoomId, role = "host", hostSecret = HostSecret });
        _ = await ReceiveJsonAsync(hostWs);

        using var guestWs = await ConnectAsync(wsClient);
        await SendJsonAsync(guestWs, new { t = "join", room = ValidRoomId, role = "guest" });
        _ = await ReceiveJsonAsync(guestWs);
        _ = await ReceiveJsonAsync(hostWs);

        // Guest with wrong secret cannot expire the room
        await SendJsonAsync(guestWs, new { t = "expire_room", hostSecret = "wrong-secret-0123456789abcdef" });
        var unauthorized = await ReceiveJsonAsync(guestWs);
        Assert.Equal("error", unauthorized.GetProperty("t").GetString());
        Assert.Equal("unauthorized", unauthorized.GetProperty("code").GetString());

        // Host expires the room with custom reason "qr_rotated"
        await SendJsonAsync(hostWs, new { t = "expire_room", hostSecret = HostSecret, reason = "qr_rotated" });

        var guestExpired = await ReceiveJsonAsync(guestWs);
        Assert.Equal("room_expired", guestExpired.GetProperty("t").GetString());
        Assert.Equal("qr_rotated", guestExpired.GetProperty("reason").GetString());
        Assert.Equal((WebSocketCloseStatus)4100, await ReceiveCloseStatusAsync(guestWs));

        var hostExpired = await ReceiveJsonAsync(hostWs);
        Assert.Equal("room_expired", hostExpired.GetProperty("t").GetString());
        Assert.Equal("qr_rotated", hostExpired.GetProperty("reason").GetString());
        Assert.Equal((WebSocketCloseStatus)4100, await ReceiveCloseStatusAsync(hostWs));

        // Late joiner gets room_expired + close code 4100
        using var lateGuestWs = await ConnectAsync(wsClient);
        await SendJsonAsync(lateGuestWs, new { t = "join", room = ValidRoomId, role = "guest" });
        var lateMsg = await ReceiveJsonAsync(lateGuestWs);
        Assert.Equal("room_expired", lateMsg.GetProperty("t").GetString());
        Assert.Equal("room_expired", lateMsg.GetProperty("reason").GetString());
        Assert.Equal((WebSocketCloseStatus)4100, await ReceiveCloseStatusAsync(lateGuestWs));
    }

    [Fact]
    public async Task GuestJoiningUnknownRoom_GetsRoomNotFoundAndClose4100()
    {
        await using var factory = new RelayTestFactory();
        var wsClient = factory.Server.CreateWebSocketClient();

        using var guestWs = await ConnectAsync(wsClient);
        await SendJsonAsync(guestWs, new { t = "join", room = "UnknownRoomId0123456789abcdefghijklm", role = "guest" });

        var msg = await ReceiveJsonAsync(guestWs);
        Assert.Equal("room_expired", msg.GetProperty("t").GetString());
        Assert.Equal("room_not_found", msg.GetProperty("reason").GetString());
        Assert.Equal((WebSocketCloseStatus)4100, await ReceiveCloseStatusAsync(guestWs));
    }

    [Fact]
    public async Task IdleRoomSweeper_EvictsRoomAfter15MinutesOfInactivity()
    {
        await using var factory = new RelayTestFactory();
        var wsClient = factory.Server.CreateWebSocketClient();

        using var hostWs = await ConnectAsync(wsClient);
        await SendJsonAsync(hostWs, new { t = "join", room = ValidRoomId, role = "host", hostSecret = HostSecret });
        _ = await ReceiveJsonAsync(hostWs);

        var roomManager = factory.Services.GetRequiredService<RoomManager>();
        Assert.True(roomManager.IsRoomActive(ValidRoomId));

        factory.TimeProvider.Advance(TimeSpan.FromMinutes(16));
        var evicted = await roomManager.SweepIdleRoomsAsync(CancellationToken.None);

        Assert.Equal(1, evicted);
        Assert.False(roomManager.IsRoomActive(ValidRoomId));
    }

    [Fact]
    public async Task JoinTimeout_ClosesUnjoinedWebSocketWith1008()
    {
        await using var factory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Relay:JoinTimeoutSeconds"] = "5"
        });
        var wsClient = factory.Server.CreateWebSocketClient();

        using var idleWs = await ConnectAsync(wsClient);
        // Allow server handler loop to enter ReceiveAsync
        await Task.Delay(50);

        factory.TimeProvider.Advance(TimeSpan.FromSeconds(6));

        var err = await ReceiveJsonAsync(idleWs);
        Assert.Equal("error", err.GetProperty("t").GetString());
        Assert.Equal("unauthorized", err.GetProperty("code").GetString());
        Assert.Equal(WebSocketCloseStatus.PolicyViolation, await ReceiveCloseStatusAsync(idleWs));
    }

    [Fact]
    public async Task Quotas_EnforceMaxActiveRooms_AndPerPeerFrameRateLimit()
    {
        await using var factory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Relay:MaxActiveRooms"] = "1",
            ["Relay:MaxFramesBurstPerPeer"] = "2",
            ["Relay:MaxFramesPerSecondPerPeer"] = "1"
        });
        var wsClient = factory.Server.CreateWebSocketClient();

        using var host1 = await ConnectAsync(wsClient);
        await SendJsonAsync(host1, new { t = "join", room = ValidRoomId, role = "host", hostSecret = HostSecret });
        _ = await ReceiveJsonAsync(host1);

        // 2nd room hits MaxActiveRooms -> quota_exceeded + 1008
        using var host2 = await ConnectAsync(wsClient);
        await SendJsonAsync(host2, new { t = "join", room = "SecondRoomId0123456789abcdefghijklmn", role = "host", hostSecret = HostSecret });
        var quotaErr = await ReceiveJsonAsync(host2);
        Assert.Equal("error", quotaErr.GetProperty("t").GetString());
        Assert.Equal("quota_exceeded", quotaErr.GetProperty("code").GetString());
        Assert.Equal(WebSocketCloseStatus.PolicyViolation, await ReceiveCloseStatusAsync(host2));

        // Join guest to room 1 and exhaust host1 burst of 2 frames
        using var guest1 = await ConnectAsync(wsClient);
        await SendJsonAsync(guest1, new { t = "join", room = ValidRoomId, role = "guest" });
        _ = await ReceiveJsonAsync(guest1);
        _ = await ReceiveJsonAsync(host1); // peer_count

        await SendJsonAsync(host1, new { t = "relay", iv = "qrvM3e7/ABEiM0RV", ct = "Zmlyc3Q=" });
        await SendJsonAsync(host1, new { t = "relay", iv = "qrvM3e7/ABEiM0RV", ct = "c2Vjb25k" });
        _ = await ReceiveJsonAsync(guest1);
        _ = await ReceiveJsonAsync(guest1);

        // 3rd frame in same instant -> rate_limited error (connection stays open)
        await SendJsonAsync(host1, new { t = "relay", iv = "qrvM3e7/ABEiM0RV", ct = "dGhpcmQ=" });
        var rateErr = await ReceiveJsonAsync(host1);
        Assert.Equal("error", rateErr.GetProperty("t").GetString());
        Assert.Equal("rate_limited", rateErr.GetProperty("code").GetString());

        // Advance time by 2s so token bucket refills, then relay succeeds again
        factory.TimeProvider.Advance(TimeSpan.FromSeconds(2));
        await SendJsonAsync(host1, new { t = "relay", iv = "qrvM3e7/ABEiM0RV", ct = "cmVjb3ZlcmVk" });
        var recovered = await ReceiveJsonAsync(guest1);
        Assert.Equal("cmVjb3ZlcmVk", recovered.GetProperty("ct").GetString());
    }

    internal static async Task<WebSocket> ConnectAsync(Microsoft.AspNetCore.TestHost.WebSocketClient client)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        return await client.ConnectAsync(new Uri("ws://localhost/ws"), cts.Token);
    }

    internal static async Task SendJsonAsync(WebSocket ws, object payload)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await ws.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, cts.Token);
    }

    internal static async Task<JsonElement> ReceiveJsonAsync(WebSocket ws)
    {
        var buffer = new byte[16_384];
        using var ms = new MemoryStream();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        WebSocketReceiveResult result;
        do
        {
            result = await ws.ReceiveAsync(buffer, cts.Token);
            Assert.NotEqual(WebSocketMessageType.Close, result.MessageType);
            ms.Write(buffer, 0, result.Count);
        }
        while (!result.EndOfMessage);

        using var doc = JsonDocument.Parse(ms.ToArray());
        return doc.RootElement.Clone();
    }

    internal static async Task<WebSocketCloseStatus?> ReceiveCloseStatusAsync(WebSocket ws)
    {
        var buffer = new byte[1024];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var result = await ws.ReceiveAsync(buffer, cts.Token);
        Assert.Equal(WebSocketMessageType.Close, result.MessageType);
        return result.CloseStatus;
    }
}
