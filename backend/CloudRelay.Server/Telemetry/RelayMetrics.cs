using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace CloudRelay.Server.Telemetry;

/// <summary>
/// Non-PII OpenTelemetry metrics for Cloud Relay.
/// Intentionally tags metrics with <c>relay.app</c> and <c>relay.key_id</c> for per-app usage &amp; cost visibility.
/// Never records room IDs, API keys, host secrets, IP addresses, or payload contents.
/// </summary>
public sealed class RelayMetrics : IDisposable
{
    public const string MeterName = ServiceDefaultsExtensions.RelayMeterName;

    private readonly Meter _meter;
    private readonly Counter<long> _roomsCreated;
    private readonly Counter<long> _roomsExpired;
    private readonly Counter<long> _wsJoins;
    private readonly Counter<long> _wsFrames;
    private readonly Counter<long> _wsFrameBytes;
    private readonly Counter<long> _blobGrants;
    private readonly Counter<long> _blobBytesGranted;
    private readonly Counter<long> _authFailures;

    public RelayMetrics()
    {
        _meter = new Meter(MeterName, "1.0.0");
        _roomsCreated = _meter.CreateCounter<long>("relay.rooms.created", unit: "{room}", description: "Total rooms created.");
        _roomsExpired = _meter.CreateCounter<long>("relay.rooms.expired", unit: "{room}", description: "Total rooms expired or evicted.");
        _wsJoins = _meter.CreateCounter<long>("relay.ws.joins", unit: "{join}", description: "Total WebSocket room join attempts.");
        _wsFrames = _meter.CreateCounter<long>("relay.ws.frames", unit: "{frame}", description: "Total encrypted frames relayed.");
        _wsFrameBytes = _meter.CreateCounter<long>("relay.ws.frame_bytes", unit: "By", description: "Total encrypted frame bytes relayed.");
        _blobGrants = _meter.CreateCounter<long>("relay.blobs.grants", unit: "{grant}", description: "Total blob upload grant attempts.");
        _blobBytesGranted = _meter.CreateCounter<long>("relay.blobs.bytes_granted", unit: "By", description: "Total bytes granted for ephemeral blob uploads.");
        _authFailures = _meter.CreateCounter<long>("relay.auth.failures", unit: "{failure}", description: "Total API key authentication failures.");
    }

    public void RecordRoomCreated(string app, string keyId)
    {
        _roomsCreated.Add(1, new TagList
        {
            { "relay.app", app },
            { "relay.key_id", keyId }
        });
    }

    public void RecordRoomExpired(string app, string reason)
    {
        _roomsExpired.Add(1, new TagList
        {
            { "relay.app", app },
            { "relay.reason", reason }
        });
    }

    public void RecordJoin(string app, string keyId, string role, string outcome)
    {
        _wsJoins.Add(1, new TagList
        {
            { "relay.app", app },
            { "relay.key_id", keyId },
            { "relay.role", role },
            { "relay.outcome", outcome }
        });
    }

    public void RecordRelayedFrame(string app, int payloadBytes)
    {
        _wsFrames.Add(1, new TagList { { "relay.app", app } });
        _wsFrameBytes.Add(payloadBytes, new TagList { { "relay.app", app } });
    }

    public void RecordBlobGrant(string app, string keyId, string outcome, long contentLength = 0)
    {
        _blobGrants.Add(1, new TagList
        {
            { "relay.app", app },
            { "relay.key_id", keyId },
            { "relay.outcome", outcome }
        });

        if (contentLength > 0)
        {
            _blobBytesGranted.Add(contentLength, new TagList
            {
                { "relay.app", app },
                { "relay.key_id", keyId }
            });
        }
    }

    public void RecordAuthFailure(string surface)
    {
        _authFailures.Add(1, new TagList { { "relay.surface", surface } });
    }

    public void Dispose()
    {
        _meter.Dispose();
    }
}
