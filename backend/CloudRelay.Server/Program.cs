using System.Globalization;
using System.Threading.RateLimiting;
using CloudRelay.Server.Auth;
using CloudRelay.Server.Blobs;
using CloudRelay.Server.Options;
using CloudRelay.Server.Relay;
using CloudRelay.Server.Telemetry;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

builder.AddServiceDefaults();

builder.Services.Configure<RelayOptions>(builder.Configuration.GetSection(RelayOptions.SectionName));
builder.Services.Configure<BlobStorageOptions>(builder.Configuration.GetSection(BlobStorageOptions.SectionName));
builder.Services.Configure<CorsOptions>(builder.Configuration.GetSection(CorsOptions.SectionName));
builder.Services.TryAddSingleton(TimeProvider.System);

// Storage backend selection:
// 1. Real Azure Blob Storage / Azurite whenever ConnectionStrings:blobs is present (Aspire AppHost & Azure).
// 2. Ephemeral local temp-dir fallback ONLY when Blobs:UseLocalEphemeralFallback=true (Docker-less local/LAN & tests).
var blobsConnectionString = builder.Configuration.GetConnectionString("blobs");
if (!string.IsNullOrWhiteSpace(blobsConnectionString))
{
    builder.AddAzureBlobServiceClient("blobs");
    builder.Services.AddSingleton<IBlobStore, AzureBlobStore>();
}
else
{
    builder.Services.AddSingleton<IBlobStore>(sp =>
    {
        var opts = sp.GetRequiredService<IOptions<BlobStorageOptions>>();
        if (opts.Value.UseLocalEphemeralFallback)
        {
            return new LocalEphemeralBlobStore(opts, sp.GetRequiredService<ILogger<LocalEphemeralBlobStore>>());
        }

        throw new InvalidOperationException(
            "No Azure Blob Storage connection string ('ConnectionStrings:blobs') is configured and " +
            "'Blobs:UseLocalEphemeralFallback' is false. Run via Aspire AppHost (Azurite/Azure Storage) " +
            "or set Blobs__UseLocalEphemeralFallback=true for Docker-less local/LAN development.");
    });
}

builder.Services.AddSingleton<RelayMetrics>();
builder.Services.AddSingleton<ApiKeyAuthService>();
builder.Services.AddSingleton<RoomManager>();
builder.Services.AddSingleton<WebSocketRelayHandler>();
builder.Services.AddSingleton<BlobGrantService>();
builder.Services.AddSingleton<BlobExpirationSweeper>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<BlobExpirationSweeper>());
builder.Services.AddHostedService<IdleRoomSweeper>();

// Cross-origin CORS for external browser SPAs (Azure Static Web Apps, Vite dev, LAN hosts).
// Zero cookies / zero credentials are used; capabilities + optional API keys enforce authorization.
// Bound via IOptions<CorsOptions> so final merged configuration (env vars, test overrides) is always honored.
builder.Services.AddCors();
builder.Services.AddOptions<Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions>()
    .Configure<IOptions<CloudRelay.Server.Options.CorsOptions>>((aspCors, relayCorsAccessor) =>
    {
        var relayCors = relayCorsAccessor.Value;
        aspCors.AddDefaultPolicy(policy =>
        {
            if (CorsOriginMatcher.AllowsAnyOrigin(relayCors))
            {
                policy.AllowAnyOrigin();
            }
            else
            {
                policy.SetIsOriginAllowed(origin => CorsOriginMatcher.IsOriginAllowed(origin, relayCors));
            }

            policy.AllowAnyHeader()
                .WithMethods("GET", "POST", "PUT", "OPTIONS", "HEAD")
                .WithExposedHeaders("Content-Length")
                .SetPreflightMaxAge(TimeSpan.FromSeconds(Math.Max(60, relayCors.PreflightMaxAgeSeconds)));
        });
    });

// Per-IP rate limiting for WebSocket connections and blob upload grants.
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (context, ct) =>
    {
        context.HttpContext.Response.ContentType = "application/json";
        await context.HttpContext.Response.WriteAsJsonAsync(
            new ErrorFrame("error", "rate_limited", "Too many requests. Please slow down."),
            RelayProtocol.JsonOptions,
            ct);
    };

    options.AddPolicy("ws-connect", httpContext =>
    {
        var ip = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var opts = httpContext.RequestServices.GetRequiredService<IOptionsMonitor<RelayOptions>>().CurrentValue;
        return RateLimitPartition.GetFixedWindowLimiter(ip, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = Math.Max(1, opts.WsConnectPermitLimitPerMinute),
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true
        });
    });

    options.AddPolicy("blob-grant", httpContext =>
    {
        var ip = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var opts = httpContext.RequestServices.GetRequiredService<IOptionsMonitor<RelayOptions>>().CurrentValue;
        return RateLimitPartition.GetFixedWindowLimiter(ip, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = Math.Max(1, opts.BlobGrantPermitLimitPerMinute),
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true
        });
    });
});

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
});

var app = builder.Build();

// Critical middleware order: ForwardedHeaders -> Cors -> RateLimiter -> WebSockets
// Ensures OPTIONS preflights short-circuit before rate limiting and 429/401/410 errors include CORS headers.
app.UseForwardedHeaders();
app.UseCors();
app.UseRateLimiter();
app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(30)
});

app.MapDefaultEndpoints();

// Root service status endpoint (no static SPA hosting)
app.MapGet("/", () => Results.Ok(new
{
    service = "cloud-relay",
    status = "ok",
    protocolVersion = RelayProtocol.ProtocolVersion
}));

// WebSocket blind E2EE relay endpoint (/ws)
app.Map("/ws", async (HttpContext context, WebSocketRelayHandler handler) =>
{
    await handler.HandleAsync(context);
}).RequireRateLimiting("ws-connect");

// Health & generic transport capabilities endpoints
app.MapGet("/api/health", () => Results.Ok(new { status = "ok" }));

app.MapGet("/api/config", (IOptionsMonitor<RelayOptions> options) =>
{
    var opts = options.CurrentValue;
    return Results.Ok(new
    {
        protocolVersion = RelayProtocol.ProtocolVersion,
        maxPeersPerRoom = opts.MaxPeersPerRoom,
        maxPeersPerRoomCeiling = opts.MaxPeersPerRoomCeiling,
        maxFrameBytes = opts.MaxFrameBytes,
        maxBlobBytes = opts.MaxBlobBytes,
        blobMaxAgeSeconds = opts.BlobMaxAgeSeconds,
        uploadGrantTtlSeconds = opts.UploadGrantTtlSeconds,
        idleRoomTtlSeconds = opts.IdleRoomTtlSeconds,
        requireApiKey = opts.RequireApiKey
    });
});

// Ephemeral E2EE Blob upload grant endpoint
app.MapPost("/api/blobs/upload-grant", async (
    HttpContext context,
    UploadGrantRequest? request,
    ApiKeyAuthService apiKeyAuth,
    BlobGrantService grantService,
    RelayMetrics metrics,
    CancellationToken ct) =>
{
    var rawApiKey = context.Request.Headers["X-Api-Key"].FirstOrDefault();
    var auth = apiKeyAuth.Authorize(rawApiKey);
    if (!auth.IsAuthorized)
    {
        metrics.RecordAuthFailure("blob_grant");
        return Results.Json(
            new { code = "unauthorized", message = "Invalid or missing API key." },
            statusCode: StatusCodes.Status401Unauthorized);
    }

    if (request is null)
    {
        return Results.BadRequest(new { code = "invalid_request", message = "Request body is required." });
    }

    var result = await grantService.CreateUploadGrantAsync(request, auth.KeyId, ct);
    return result.Error switch
    {
        UploadGrantError.None => Results.Ok(result.Response),
        UploadGrantError.RoomExpired => Results.Json(
            new { code = "room_expired", message = result.ErrorMessage },
            statusCode: StatusCodes.Status410Gone),
        UploadGrantError.RoomNotActive => Results.NotFound(
            new { code = "room_not_active", message = result.ErrorMessage }),
        UploadGrantError.QuotaExceeded => Results.Json(
            new { code = "quota_exceeded", message = result.ErrorMessage },
            statusCode: StatusCodes.Status429TooManyRequests),
        _ => Results.BadRequest(new { code = "invalid_request", message = result.ErrorMessage })
    };
}).RequireRateLimiting("blob-grant");

// Blind Proxy Mode: HMAC-signed ephemeral E2EE ciphertext upload
app.MapPut("/api/blobs/{blobId}", async (
    string blobId,
    HttpContext context,
    BlobGrantService grantService,
    IBlobStore blobStore,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    var sig = context.Request.Query["sig"].FirstOrDefault();
    var expRaw = context.Request.Query["exp"].FirstOrDefault();
    var lenRaw = context.Request.Query["len"].FirstOrDefault();

    if (!long.TryParse(expRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var expUnix) ||
        !long.TryParse(lenRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var maxLen))
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    if (!grantService.ValidateUploadRequest(blobId, sig, expUnix, maxLen, out var isExpired))
    {
        return isExpired
            ? Results.StatusCode(StatusCodes.Status410Gone)
            : Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    if (context.Request.ContentLength.HasValue && context.Request.ContentLength.Value > maxLen)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }

    try
    {
        await blobStore.UploadAsync(blobId, context.Request.Body, maxLen, timeProvider.GetUtcNow(), ct);
        return Results.StatusCode(StatusCodes.Status201Created);
    }
    catch (PayloadTooLargeException)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }
});

// Blind Proxy Mode: HMAC-signed ephemeral E2EE ciphertext download
app.MapGet("/api/blobs/{blobId}", async (
    string blobId,
    HttpContext context,
    BlobGrantService grantService,
    IBlobStore blobStore,
    IOptionsMonitor<RelayOptions> options,
    TimeProvider timeProvider,
    CancellationToken ct) =>
{
    var sig = context.Request.Query["sig"].FirstOrDefault();
    var expRaw = context.Request.Query["exp"].FirstOrDefault();

    if (!long.TryParse(expRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var expUnix))
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    if (!grantService.ValidateDownloadRequest(blobId, sig, expUnix, out var isExpired))
    {
        return isExpired
            ? Results.StatusCode(StatusCodes.Status410Gone)
            : Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    var download = await blobStore.TryOpenDownloadAsync(blobId, ct);
    if (download is null)
    {
        return Results.NotFound();
    }

    var maxAge = TimeSpan.FromSeconds(options.CurrentValue.BlobMaxAgeSeconds);
    if (timeProvider.GetUtcNow() - download.CreatedAtUtc > maxAge)
    {
        await download.Content.DisposeAsync();
        return Results.StatusCode(StatusCodes.Status410Gone);
    }

    context.Response.Headers.CacheControl = "private, max-age=300";
    context.Response.ContentLength = download.ContentLength;
    return Results.Stream(download.Content, "application/octet-stream");
});

// Unknown /api/* routes return 404 JSON
app.Map("/api/{**catchall}", () => Results.NotFound(new { code = "not_found", message = "API endpoint not found." }));

app.Run();

public partial class Program;
