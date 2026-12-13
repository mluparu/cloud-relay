using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Text.Json;
using CloudRelay.Server.Auth;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CloudRelay.Server.Tests;

public sealed class AuthCorsAndMultiAppTests
{
    private const string SharedRoomId = "SviBvQA0Yet6By5kvRf2uyqjH9dngx3t7S26xjbut-w";
    private const string HostSecretA = "host-secret-aaaa-0123456789abcdef";
    private const string HostSecretB = "host-secret-bbbb-0123456789abcdef";

    [Fact]
    public async Task AppIsolation_SameRoomIdAcrossDifferentApps_IsStrictlyIsolated()
    {
        await using var factory = new RelayTestFactory();
        using var http = factory.CreateClient();
        var wsClient = factory.Server.CreateWebSocketClient();

        using var hostA = await WebSocketRelayTests.ConnectAsync(wsClient);
        await WebSocketRelayTests.SendJsonAsync(hostA, new { t = "join", app = "app-alpha", room = SharedRoomId, role = "host", hostSecret = HostSecretA });
        var joinedA = await WebSocketRelayTests.ReceiveJsonAsync(hostA);
        Assert.Equal("joined", joinedA.GetProperty("t").GetString());

        // Different app can host the exact same roomId with its own hostSecret!
        using var hostB = await WebSocketRelayTests.ConnectAsync(wsClient);
        await WebSocketRelayTests.SendJsonAsync(hostB, new { t = "join", app = "app-beta", room = SharedRoomId, role = "host", hostSecret = HostSecretB });
        var joinedB = await WebSocketRelayTests.ReceiveJsonAsync(hostB);
        Assert.Equal("joined", joinedB.GetProperty("t").GetString());
        Assert.Equal(1, joinedB.GetProperty("peers").GetInt32());

        // Blob upload-grant must match app namespace
        var wrongAppGrant = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { app = "app-gamma", room = SharedRoomId, contentLength = 256 });
        Assert.Equal(HttpStatusCode.NotFound, wrongAppGrant.StatusCode);

        var okGrantA = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { app = "app-alpha", room = SharedRoomId, contentLength = 256 });
        Assert.Equal(HttpStatusCode.OK, okGrantA.StatusCode);

        // Expiring app-alpha does NOT affect app-beta
        await WebSocketRelayTests.SendJsonAsync(hostA, new { t = "expire_room", hostSecret = HostSecretA, reason = "session_ended" });
        var expA = await WebSocketRelayTests.ReceiveJsonAsync(hostA);
        Assert.Equal("session_ended", expA.GetProperty("reason").GetString());
        Assert.Equal((WebSocketCloseStatus)4100, await WebSocketRelayTests.ReceiveCloseStatusAsync(hostA));

        var okGrantB = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { app = "app-beta", room = SharedRoomId, contentLength = 256 });
        Assert.Equal(HttpStatusCode.OK, okGrantB.StatusCode);
    }

    [Fact]
    public async Task ApiKeyAuth_FailClosedWhenEmpty_AndEnforcesHashedKeysWithAliasAndTelemetryId()
    {
        // 1. Fail-closed when RequireApiKey=true and ApiKeyHashes is empty
        await using (var failClosedFactory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Relay:RequireApiKey"] = "true",
            ["Relay:ApiKeyHashes"] = ""
        }))
        {
            using var http = failClosedFactory.CreateClient();
            var cfg = await http.GetFromJsonAsync<JsonElement>("/api/config");
            Assert.True(cfg.GetProperty("requireApiKey").GetBoolean());

            var grantResp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = SharedRoomId, contentLength = 100 });
            Assert.Equal(HttpStatusCode.Unauthorized, grantResp.StatusCode);

            var wsClient = failClosedFactory.Server.CreateWebSocketClient();
            using var ws = await WebSocketRelayTests.ConnectAsync(wsClient);
            await WebSocketRelayTests.SendJsonAsync(ws, new { t = "join", room = SharedRoomId, role = "host", hostSecret = HostSecretA, apiKey = "any-key" });
            var err = await WebSocketRelayTests.ReceiveJsonAsync(ws);
            Assert.Equal("unauthorized", err.GetProperty("code").GetString());
            Assert.Equal(WebSocketCloseStatus.PolicyViolation, await WebSocketRelayTests.ReceiveCloseStatusAsync(ws));
        }

        // 2. Configured aliased + unaliased key hashes
        const string key1 = "cr_live_test_key_aliased_0123456789";
        const string key2 = "cr_live_test_key_unaliased_9876543210";
        var hash1 = ApiKeyAuthService.ComputeAuthHashHex(key1);
        var hash2 = ApiKeyAuthService.ComputeAuthHashHex(key2);

        await using var factory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Relay:RequireApiKey"] = "true",
            ["Relay:ApiKeyHashes"] = $"announcement-board:{hash1},{hash2}"
        });

        var authService = factory.Services.GetRequiredService<ApiKeyAuthService>();
        var res1 = authService.Authorize(key1);
        Assert.True(res1.IsAuthorized);
        Assert.Equal("announcement-board", res1.KeyId);

        var res2 = authService.Authorize(key2);
        Assert.True(res2.IsAuthorized);
        Assert.StartsWith("k_", res2.KeyId);
        Assert.Equal(14, res2.KeyId.Length); // "k_" + 12 hex chars
        Assert.Equal(ApiKeyAuthService.ComputeTelemetryKeyId(key2), res2.KeyId);

        Assert.False(authService.Authorize("wrong-key").IsAuthorized);
        Assert.False(authService.Authorize(null).IsAuthorized);

        // WS join with valid key succeeds; missing/wrong key closes 1008
        var wsClient2 = factory.Server.CreateWebSocketClient();
        using var badWs = await WebSocketRelayTests.ConnectAsync(wsClient2);
        await WebSocketRelayTests.SendJsonAsync(badWs, new { t = "join", room = SharedRoomId, role = "host", hostSecret = HostSecretA, apiKey = "wrong" });
        Assert.Equal("unauthorized", (await WebSocketRelayTests.ReceiveJsonAsync(badWs)).GetProperty("code").GetString());
        Assert.Equal(WebSocketCloseStatus.PolicyViolation, await WebSocketRelayTests.ReceiveCloseStatusAsync(badWs));

        using var goodWs = await WebSocketRelayTests.ConnectAsync(wsClient2);
        await WebSocketRelayTests.SendJsonAsync(goodWs, new { t = "join", app = "announcement-board", room = SharedRoomId, role = "host", hostSecret = HostSecretA, apiKey = key1 });
        var joined = await WebSocketRelayTests.ReceiveJsonAsync(goodWs);
        Assert.Equal("joined", joined.GetProperty("t").GetString());

        // Blob upload-grant without X-Api-Key -> 401; with valid X-Api-Key -> 200
        using var http2 = factory.CreateClient();
        var unauthBlob = await http2.PostAsJsonAsync("/api/blobs/upload-grant", new { app = "announcement-board", room = SharedRoomId, contentLength = 512 });
        Assert.Equal(HttpStatusCode.Unauthorized, unauthBlob.StatusCode);

        using var authReq = new HttpRequestMessage(HttpMethod.Post, "/api/blobs/upload-grant")
        {
            Content = JsonContent.Create(new { app = "announcement-board", room = SharedRoomId, contentLength = 512 })
        };
        authReq.Headers.Add("X-Api-Key", key2);
        var authBlob = await http2.SendAsync(authReq);
        Assert.Equal(HttpStatusCode.OK, authBlob.StatusCode);
    }

    [Fact]
    public async Task CorsPreflight_DoesNotConsumeRateLimit_AndErrorResponsesIncludeCorsHeaders()
    {
        await using var factory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Relay:BlobGrantPermitLimitPerMinute"] = "1",
            ["Cors:AllowedOrigins:0"] = "*"
        });
        using var http = factory.CreateClient();

        // Send 3 CORS OPTIONS preflights — must return 204 and NOT burn the 1/min blob-grant permit
        for (var i = 0; i < 3; i++)
        {
            using var preflight = new HttpRequestMessage(HttpMethod.Options, "/api/blobs/upload-grant");
            preflight.Headers.Add("Origin", "https://hearthboard.azurestaticapps.net");
            preflight.Headers.Add("Access-Control-Request-Method", "POST");
            preflight.Headers.Add("Access-Control-Request-Headers", "content-type,x-api-key");

            var resp = await http.SendAsync(preflight);
            Assert.Equal(HttpStatusCode.NoContent, resp.StatusCode);
            Assert.Equal("*", resp.Headers.GetValues("Access-Control-Allow-Origin").Single());
            Assert.Equal("3600", resp.Headers.GetValues("Access-Control-Max-Age").Single());
        }

        // First real POST hits endpoint (404 room not found) with CORS header
        using var req1 = new HttpRequestMessage(HttpMethod.Post, "/api/blobs/upload-grant")
        {
            Content = JsonContent.Create(new { room = SharedRoomId, contentLength = 100 })
        };
        req1.Headers.Add("Origin", "https://hearthboard.azurestaticapps.net");
        var resp1 = await http.SendAsync(req1);
        Assert.Equal(HttpStatusCode.NotFound, resp1.StatusCode);
        Assert.Equal("*", resp1.Headers.GetValues("Access-Control-Allow-Origin").Single());

        // Second real POST hits 429 rate_limited AND still includes Access-Control-Allow-Origin
        using var req2 = new HttpRequestMessage(HttpMethod.Post, "/api/blobs/upload-grant")
        {
            Content = JsonContent.Create(new { room = SharedRoomId, contentLength = 100 })
        };
        req2.Headers.Add("Origin", "https://hearthboard.azurestaticapps.net");
        var resp2 = await http.SendAsync(req2);
        Assert.Equal(HttpStatusCode.TooManyRequests, resp2.StatusCode);
        Assert.Equal("*", resp2.Headers.GetValues("Access-Control-Allow-Origin").Single());
    }

    [Fact]
    public async Task CorsOriginPatterns_AndOptionalWebSocketOriginEnforcement_Work()
    {
        await using var factory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Cors:AllowedOrigins:0"] = "https://exact.example.net",
            ["Cors:AllowedOriginPatterns:0"] = "https://*.apps.example.com",
            ["Cors:EnforceWebSocketOrigin"] = "true"
        });

        using var http = factory.CreateClient();

        // Allowed wildcard subdomain origin
        using var okReq = new HttpRequestMessage(HttpMethod.Get, "/api/health");
        okReq.Headers.Add("Origin", "https://board.apps.example.com");
        var okResp = await http.SendAsync(okReq);
        Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
        Assert.Equal("https://board.apps.example.com", okResp.Headers.GetValues("Access-Control-Allow-Origin").Single());

        // Disallowed origin receives no ACAO header
        using var badReq = new HttpRequestMessage(HttpMethod.Get, "/api/health");
        badReq.Headers.Add("Origin", "https://evil.example.org");
        var badResp = await http.SendAsync(badReq);
        Assert.False(badResp.Headers.Contains("Access-Control-Allow-Origin"));

        // WebSocket upgrade with disallowed Origin is rejected (403); absent Origin (native app) succeeds
        var wsClient = factory.Server.CreateWebSocketClient();
        wsClient.ConfigureRequest = req => req.Headers.Origin = "https://evil.example.org";
        await Assert.ThrowsAnyAsync<Exception>(() => wsClient.ConnectAsync(new Uri("ws://localhost/ws"), CancellationToken.None));

        var nativeWsClient = factory.Server.CreateWebSocketClient();
        using var nativeWs = await nativeWsClient.ConnectAsync(new Uri("ws://localhost/ws"), CancellationToken.None);
        Assert.Equal(WebSocketState.Open, nativeWs.State);
    }
}
