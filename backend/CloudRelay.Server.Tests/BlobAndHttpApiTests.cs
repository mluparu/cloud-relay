using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;
using CloudRelay.Server.Blobs;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CloudRelay.Server.Tests;

public sealed class BlobAndHttpApiTests
{
    private const string ValidRoomId = "SviBvQA0Yet6By5kvRf2uyqjH9dngx3t7S26xjbut-w";
    private const string HostSecret = "host-secret-0123456789abcdef0123456789abcdef";

    [Fact]
    public async Task UploadGrant_RejectsInactiveAndExpiredRooms_AndInvalidLengths_AndEnforcesPerRoomQuota()
    {
        await using var factory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Relay:MaxBlobsPerRoom"] = "2"
        });
        using var http = factory.CreateClient();

        // 1. Inactive room -> 404
        var inactiveResp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new
        {
            room = ValidRoomId,
            contentLength = 1024
        });
        Assert.Equal(HttpStatusCode.NotFound, inactiveResp.StatusCode);

        // Create active room via WebSocket host
        var wsClient = factory.Server.CreateWebSocketClient();
        using var hostWs = await WebSocketRelayTests.ConnectAsync(wsClient);
        await WebSocketRelayTests.SendJsonAsync(hostWs, new { t = "join", room = ValidRoomId, role = "host", hostSecret = HostSecret });
        _ = await WebSocketRelayTests.ReceiveJsonAsync(hostWs);

        // 2. Invalid content lengths (0 and > 10 MB) -> 400
        var zeroResp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 0 });
        Assert.Equal(HttpStatusCode.BadRequest, zeroResp.StatusCode);

        var hugeResp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 10_485_761 });
        Assert.Equal(HttpStatusCode.BadRequest, hugeResp.StatusCode);

        // 3. TTL clamping (30 -> 60s, 99999 -> 7200s) + MaxBlobsPerRoom = 2
        var grant1Resp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 512, ttlSeconds = 30 });
        Assert.Equal(HttpStatusCode.OK, grant1Resp.StatusCode);
        var grant1 = await grant1Resp.Content.ReadFromJsonAsync<UploadGrantResponse>();
        Assert.NotNull(grant1);
        var expectedMinMs = factory.TimeProvider.GetUtcNow().AddSeconds(60).ToUnixTimeMilliseconds();
        Assert.Equal(expectedMinMs, grant1.ExpiresAtMs);

        var grant2Resp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 512, ttlSeconds = 99999 });
        Assert.Equal(HttpStatusCode.OK, grant2Resp.StatusCode);
        var grant2 = await grant2Resp.Content.ReadFromJsonAsync<UploadGrantResponse>();
        Assert.NotNull(grant2);
        var expectedMaxMs = factory.TimeProvider.GetUtcNow().AddSeconds(7200).ToUnixTimeMilliseconds();
        Assert.Equal(expectedMaxMs, grant2.ExpiresAtMs);

        // 3rd grant exceeds MaxBlobsPerRoom -> 429 quota_exceeded
        var grant3Resp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 512 });
        Assert.Equal(HttpStatusCode.TooManyRequests, grant3Resp.StatusCode);
        var quotaBody = await grant3Resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("quota_exceeded", quotaBody.GetProperty("code").GetString());

        // 4. Expire room -> upload-grant returns 410 Gone
        await WebSocketRelayTests.SendJsonAsync(hostWs, new { t = "expire_room", hostSecret = HostSecret });
        _ = await WebSocketRelayTests.ReceiveJsonAsync(hostWs);

        var expiredResp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 1024 });
        Assert.Equal(HttpStatusCode.Gone, expiredResp.StatusCode);
    }

    [Fact]
    public async Task UploadGrant_CiphertextRoundtrip_AndTwoHourSweeperDeletion_Work()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cloud-relay-test-blobs-{Guid.NewGuid():N}");
        await using var factory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Blobs:LocalFallbackDirectory"] = tempDir
        });

        try
        {
            using var http = factory.CreateClient();
            var wsClient = factory.Server.CreateWebSocketClient();
            using var hostWs = await WebSocketRelayTests.ConnectAsync(wsClient);
            await WebSocketRelayTests.SendJsonAsync(hostWs, new { t = "join", room = ValidRoomId, role = "host", hostSecret = HostSecret });
            _ = await WebSocketRelayTests.ReceiveJsonAsync(hostWs);

            var ciphertext = RandomNumberGenerator.GetBytes(4096);

            var grantResp = await http.PostAsJsonAsync("/api/blobs/upload-grant", new
            {
                room = ValidRoomId,
                contentLength = ciphertext.Length
            });
            Assert.Equal(HttpStatusCode.OK, grantResp.StatusCode);

            var grant = await grantResp.Content.ReadFromJsonAsync<UploadGrantResponse>();
            Assert.NotNull(grant);
            Assert.Equal("PUT", grant.UploadMethod);
            Assert.StartsWith("/api/blobs/", grant.UploadUrl);
            Assert.StartsWith("/api/blobs/", grant.DownloadUrl);

            // Oversized payload rejected (413)
            var oversizedPayload = new byte[ciphertext.Length + 64];
            using (var badPut = new HttpRequestMessage(HttpMethod.Put, grant.UploadUrl))
            {
                badPut.Content = new ByteArrayContent(oversizedPayload);
                var badPutResp = await http.SendAsync(badPut);
                Assert.Equal(HttpStatusCode.RequestEntityTooLarge, badPutResp.StatusCode);
            }

            // Tampered signature rejected (403)
            var tamperedUrl = grant.UploadUrl.Replace("sig=", "sig=AAAA");
            using (var tamperedPut = new HttpRequestMessage(HttpMethod.Put, tamperedUrl))
            {
                tamperedPut.Content = new ByteArrayContent(ciphertext);
                var tamperedResp = await http.SendAsync(tamperedPut);
                Assert.Equal(HttpStatusCode.Forbidden, tamperedResp.StatusCode);
            }

            // Valid ciphertext upload -> 201 Created
            using (var putReq = new HttpRequestMessage(HttpMethod.Put, grant.UploadUrl))
            {
                putReq.Content = new ByteArrayContent(ciphertext);
                putReq.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
                var putResp = await http.SendAsync(putReq);
                Assert.Equal(HttpStatusCode.Created, putResp.StatusCode);
            }

            // Valid download -> 200 OK byte-for-byte identical
            var getResp = await http.GetAsync(grant.DownloadUrl);
            Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
            Assert.Equal("application/octet-stream", getResp.Content.Headers.ContentType?.MediaType);
            var downloaded = await getResp.Content.ReadAsByteArrayAsync();
            Assert.Equal(ciphertext, downloaded);

            var blobFilePath = Path.Combine(tempDir, $"{grant.BlobId}.bin");
            Assert.True(File.Exists(blobFilePath));

            // Advance past 2 hours (7201s) and sweep
            factory.TimeProvider.Advance(TimeSpan.FromSeconds(7201));
            var sweeper = factory.Services.GetRequiredService<BlobExpirationSweeper>();
            var deletedCount = await sweeper.SweepOnceAsync(CancellationToken.None);

            Assert.Equal(1, deletedCount);
            Assert.False(File.Exists(blobFilePath));

            var expiredGetResp = await http.GetAsync(grant.DownloadUrl);
            Assert.Equal(HttpStatusCode.Gone, expiredGetResp.StatusCode);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task RootHealthConfigAndNotFoundRoutes_ReturnGenericJson_WithNoSpaOrWellKnown()
    {
        await using var factory = new RelayTestFactory();
        using var http = factory.CreateClient();

        // GET /
        var root = await http.GetFromJsonAsync<JsonElement>("/");
        Assert.Equal("cloud-relay", root.GetProperty("service").GetString());
        Assert.Equal("ok", root.GetProperty("status").GetString());
        Assert.Equal(1, root.GetProperty("protocolVersion").GetInt32());

        // GET /api/health
        var health = await http.GetFromJsonAsync<JsonElement>("/api/health");
        Assert.Equal("ok", health.GetProperty("status").GetString());

        // GET /api/config
        var config = await http.GetFromJsonAsync<JsonElement>("/api/config");
        Assert.Equal(1, config.GetProperty("protocolVersion").GetInt32());
        Assert.Equal(10, config.GetProperty("maxPeersPerRoom").GetInt32());
        Assert.Equal(32, config.GetProperty("maxPeersPerRoomCeiling").GetInt32());
        Assert.Equal(65_536, config.GetProperty("maxFrameBytes").GetInt32());
        Assert.Equal(10_485_760, config.GetProperty("maxBlobBytes").GetInt64());
        Assert.Equal(7200, config.GetProperty("blobMaxAgeSeconds").GetInt32());
        Assert.Equal(300, config.GetProperty("uploadGrantTtlSeconds").GetInt32());
        Assert.Equal(900, config.GetProperty("idleRoomTtlSeconds").GetInt32());
        Assert.False(config.GetProperty("requireApiKey").GetBoolean());
        Assert.False(config.TryGetProperty("publicBaseUrl", out _));
        Assert.False(config.TryGetProperty("rotationSeconds", out _));

        // No SPA fallback (/tv) or .well-known routes on cloud-relay
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/tv")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/.well-known/apple-app-site-association")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/.well-known/assetlinks.json")).StatusCode);

        // Unknown /api/* returns 404 JSON
        var unknownApi = await http.GetAsync("/api/nonexistent");
        Assert.Equal(HttpStatusCode.NotFound, unknownApi.StatusCode);
        Assert.Equal("application/json", unknownApi.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task RateLimiting_EnforcesPerIpLimitOnBlobUploadGrant()
    {
        await using var factory = new RelayTestFactory(new Dictionary<string, string?>
        {
            ["Relay:BlobGrantPermitLimitPerMinute"] = "2"
        });
        using var http = factory.CreateClient();

        var r1 = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 100 });
        var r2 = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 100 });
        var r3 = await http.PostAsJsonAsync("/api/blobs/upload-grant", new { room = ValidRoomId, contentLength = 100 });

        Assert.Equal(HttpStatusCode.NotFound, r1.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, r2.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, r3.StatusCode);

        var body = await r3.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("rate_limited", body.GetProperty("code").GetString());
    }
}
