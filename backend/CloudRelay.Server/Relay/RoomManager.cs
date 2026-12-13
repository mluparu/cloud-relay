using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CloudRelay.Server.Options;
using CloudRelay.Server.Telemetry;
using Microsoft.Extensions.Options;

namespace CloudRelay.Server.Relay;

public sealed class RelayPeer : IDisposable
{
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly object _rateLock = new();
    private readonly double _framesPerSecond;
    private readonly double _burstCapacity;
    private double _tokens;
    private DateTimeOffset _lastRefillUtc;

    public RelayPeer(
        string peerId,
        string role,
        string keyId,
        WebSocket socket,
        int framesPerSecond,
        int burstCapacity,
        DateTimeOffset createdAtUtc)
    {
        PeerId = peerId;
        Role = role;
        KeyId = keyId;
        Socket = socket;
        _framesPerSecond = Math.Max(1, framesPerSecond);
        _burstCapacity = Math.Max(1, burstCapacity);
        _tokens = _burstCapacity;
        _lastRefillUtc = createdAtUtc;
    }

    public string PeerId { get; }
    public string Role { get; }
    public string KeyId { get; }
    public WebSocket Socket { get; }

    public bool TryConsumeFrameToken(DateTimeOffset nowUtc)
    {
        lock (_rateLock)
        {
            var elapsedSeconds = (nowUtc - _lastRefillUtc).TotalSeconds;
            if (elapsedSeconds > 0)
            {
                _tokens = Math.Min(_burstCapacity, _tokens + (elapsedSeconds * _framesPerSecond));
                _lastRefillUtc = nowUtc;
            }

            if (_tokens < 1.0)
            {
                return false;
            }

            _tokens -= 1.0;
            return true;
        }
    }

    public async Task<bool> TrySendTextAsync(ReadOnlyMemory<byte> utf8Payload, CancellationToken ct)
    {
        if (Socket.State != WebSocketState.Open)
        {
            return false;
        }

        await _sendLock.WaitAsync(ct);
        try
        {
            if (Socket.State != WebSocketState.Open)
            {
                return false;
            }

            await Socket.SendAsync(utf8Payload, WebSocketMessageType.Text, endOfMessage: true, ct);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public async Task TryCloseAsync(WebSocketCloseStatus status, string description, CancellationToken ct)
    {
        try
        {
            await _sendLock.WaitAsync(ct);
            try
            {
                if (Socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
                {
                    await Socket.CloseOutputAsync(status, description, ct);
                }
            }
            finally
            {
                _sendLock.Release();
            }
        }
        catch
        {
            // Peer already disconnected or aborted.
        }
    }

    public void Dispose()
    {
        _sendLock.Dispose();
    }
}

public sealed class RelayRoom
{
    private long _lastActivityUtcTicks;

    public RelayRoom(
        string app,
        string roomKey,
        string roomId,
        byte[] hostSecretHash,
        int maxPeers,
        DateTimeOffset createdAtUtc)
    {
        App = app;
        RoomKey = roomKey;
        RoomId = roomId;
        HostSecretHash = hostSecretHash;
        MaxPeers = maxPeers;
        _lastActivityUtcTicks = createdAtUtc.UtcTicks;
    }

    public string App { get; }
    public string RoomKey { get; }
    public string RoomId { get; }
    public byte[] HostSecretHash { get; }
    public int MaxPeers { get; }
    public object SyncLock { get; } = new();
    public ConcurrentDictionary<string, RelayPeer> Peers { get; } = new(StringComparer.Ordinal);
    public bool IsExpired { get; set; }
    public int BlobGrantsIssued { get; set; }

    public DateTimeOffset LastActivityUtc
    {
        get => new(Interlocked.Read(ref _lastActivityUtcTicks), TimeSpan.Zero);
        set => Interlocked.Exchange(ref _lastActivityUtcTicks, value.UtcTicks);
    }
}

public enum JoinOutcome
{
    Joined,
    Tombstoned,
    RoomNotFound,
    RoomFull,
    Unauthorized,
    QuotaExceeded
}

public enum BlobGrantRoomStatus
{
    Reserved,
    NotFound,
    Tombstoned,
    QuotaExceeded
}

public readonly record struct JoinResult(JoinOutcome Outcome, RelayRoom? Room, RelayPeer? Peer, int PeerCount, int MaxPeers);

/// <summary>
/// Blind, strictly in-memory, app-namespaced room registry and bounded ephemeral tombstone cache.
/// Zero persistence, zero PII logging, constant-time hostSecret verification.
/// </summary>
public sealed class RoomManager
{
    private readonly ConcurrentDictionary<string, RelayRoom> _rooms = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _tombstones = new(StringComparer.Ordinal);
    private readonly object _tombstoneLock = new();
    private readonly IOptionsMonitor<RelayOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly RelayMetrics _metrics;
    private readonly ILogger<RoomManager> _logger;

    public RoomManager(
        IOptionsMonitor<RelayOptions> options,
        TimeProvider timeProvider,
        RelayMetrics metrics,
        ILogger<RoomManager> logger)
    {
        _options = options;
        _timeProvider = timeProvider;
        _metrics = metrics;
        _logger = logger;
    }

    public int ActiveRoomCount => _rooms.Count;
    public int TombstoneCount => _tombstones.Count;

    public static string MakeRoomKey(string app, string roomId) => $"{app}:{roomId}";

    public bool IsTombstoned(string app, string roomId)
    {
        return IsTombstonedByKey(MakeRoomKey(app, roomId));
    }

    public bool IsTombstoned(string roomId)
    {
        return IsTombstoned(RelayProtocol.DefaultAppSlug, roomId);
    }

    public bool IsRoomActive(string app, string roomId)
    {
        if (string.IsNullOrEmpty(roomId) || !RelayProtocol.RoomIdRegex().IsMatch(roomId))
        {
            return false;
        }

        var roomKey = MakeRoomKey(app, roomId);
        if (IsTombstonedByKey(roomKey))
        {
            return false;
        }

        return _rooms.TryGetValue(roomKey, out var room) && !room.IsExpired;
    }

    public bool IsRoomActive(string roomId)
    {
        return IsRoomActive(RelayProtocol.DefaultAppSlug, roomId);
    }

    public BlobGrantRoomStatus TryReserveBlobGrant(string app, string roomId)
    {
        var roomKey = MakeRoomKey(app, roomId);
        if (IsTombstonedByKey(roomKey))
        {
            return BlobGrantRoomStatus.Tombstoned;
        }

        if (!_rooms.TryGetValue(roomKey, out var room))
        {
            return BlobGrantRoomStatus.NotFound;
        }

        var maxBlobs = Math.Max(1, _options.CurrentValue.MaxBlobsPerRoom);
        lock (room.SyncLock)
        {
            if (room.IsExpired || IsTombstonedByKey(roomKey))
            {
                return BlobGrantRoomStatus.Tombstoned;
            }

            if (room.BlobGrantsIssued >= maxBlobs)
            {
                return BlobGrantRoomStatus.QuotaExceeded;
            }

            room.BlobGrantsIssued++;
            room.LastActivityUtc = _timeProvider.GetUtcNow();
            return BlobGrantRoomStatus.Reserved;
        }
    }

    public async Task<JoinResult> TryJoinAsync(
        string app,
        string roomId,
        string role,
        string? hostSecret,
        int? requestedMaxPeers,
        string keyId,
        WebSocket socket,
        CancellationToken ct)
    {
        var roomKey = MakeRoomKey(app, roomId);
        if (IsTombstonedByKey(roomKey))
        {
            return new JoinResult(JoinOutcome.Tombstoned, null, null, 0, 0);
        }

        var opts = _options.CurrentValue;
        var now = _timeProvider.GetUtcNow();
        RelayRoom? room;

        if (role == "host")
        {
            if (string.IsNullOrWhiteSpace(hostSecret) || hostSecret.Length < 16)
            {
                return new JoinResult(JoinOutcome.Unauthorized, null, null, 0, 0);
            }

            var secretHash = HashSecret(hostSecret);
            var ceiling = Math.Max(2, opts.MaxPeersPerRoomCeiling);
            var defaultMax = Math.Clamp(opts.MaxPeersPerRoom, 2, ceiling);
            var effectiveMaxPeers = requestedMaxPeers.HasValue
                ? Math.Clamp(requestedMaxPeers.Value, 2, ceiling)
                : defaultMax;

            if (!_rooms.TryGetValue(roomKey, out room))
            {
                if (_rooms.Count >= Math.Max(1, opts.MaxActiveRooms))
                {
                    return new JoinResult(JoinOutcome.QuotaExceeded, null, null, 0, 0);
                }

                var candidate = new RelayRoom(app, roomKey, roomId, secretHash, effectiveMaxPeers, now);
                room = _rooms.GetOrAdd(roomKey, candidate);
                if (ReferenceEquals(room, candidate))
                {
                    _metrics.RecordRoomCreated(app, keyId);
                }
            }

            if (!CryptographicOperations.FixedTimeEquals(room.HostSecretHash, secretHash))
            {
                return new JoinResult(JoinOutcome.Unauthorized, null, null, 0, 0);
            }
        }
        else if (role == "guest")
        {
            if (!_rooms.TryGetValue(roomKey, out room))
            {
                return new JoinResult(JoinOutcome.RoomNotFound, null, null, 0, 0);
            }
        }
        else
        {
            return new JoinResult(JoinOutcome.Unauthorized, null, null, 0, 0);
        }

        RelayPeer peer;
        int peerCount;
        int roomMaxPeers;
        List<RelayPeer> otherPeers;

        lock (room.SyncLock)
        {
            if (room.IsExpired || IsTombstonedByKey(roomKey))
            {
                return new JoinResult(JoinOutcome.Tombstoned, null, null, 0, room.MaxPeers);
            }

            if (room.Peers.Count >= room.MaxPeers)
            {
                return new JoinResult(JoinOutcome.RoomFull, null, null, room.Peers.Count, room.MaxPeers);
            }

            peer = new RelayPeer(
                GeneratePeerId(),
                role,
                keyId,
                socket,
                opts.MaxFramesPerSecondPerPeer,
                opts.MaxFramesBurstPerPeer,
                now);
            otherPeers = room.Peers.Values.ToList();
            room.Peers[peer.PeerId] = peer;
            room.LastActivityUtc = now;
            peerCount = room.Peers.Count;
            roomMaxPeers = room.MaxPeers;
        }

        var joinedBytes = SerializeFrame(new JoinedFrame("joined", peer.PeerId, peerCount, roomMaxPeers));
        await peer.TrySendTextAsync(joinedBytes, ct);

        if (otherPeers.Count > 0)
        {
            var countBytes = SerializeFrame(new PeerCountFrame("peer_count", peerCount));
            await BroadcastBytesAsync(otherPeers, countBytes, ct);
        }

        return new JoinResult(JoinOutcome.Joined, room, peer, peerCount, roomMaxPeers);
    }

    public async Task RelayFrameAsync(RelayRoom room, RelayPeer sender, string iv, string ctPayload, int frameBytes, CancellationToken ct)
    {
        if (room.IsExpired)
        {
            return;
        }

        room.LastActivityUtc = _timeProvider.GetUtcNow();
        _metrics.RecordRelayedFrame(room.App, frameBytes);

        var recipients = new List<RelayPeer>();
        foreach (var kvp in room.Peers)
        {
            if (!string.Equals(kvp.Key, sender.PeerId, StringComparison.Ordinal))
            {
                recipients.Add(kvp.Value);
            }
        }

        if (recipients.Count == 0)
        {
            return;
        }

        var payloadBytes = SerializeFrame(new RelayOutFrame("relay", sender.PeerId, iv, ctPayload));
        await BroadcastBytesAsync(recipients, payloadBytes, ct);
    }

    public void TouchRoom(RelayRoom room)
    {
        room.LastActivityUtc = _timeProvider.GetUtcNow();
    }

    public async Task<bool> TryExpireRoomAsync(RelayRoom room, string? hostSecret, string reason, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(hostSecret))
        {
            return false;
        }

        var candidateHash = HashSecret(hostSecret);
        if (!CryptographicOperations.FixedTimeEquals(room.HostSecretHash, candidateHash))
        {
            return false;
        }

        List<RelayPeer> allPeers;
        lock (room.SyncLock)
        {
            if (room.IsExpired)
            {
                return true;
            }

            room.IsExpired = true;
            allPeers = room.Peers.Values.ToList();
            room.Peers.Clear();
        }

        _rooms.TryRemove(room.RoomKey, out _);
        var now = _timeProvider.GetUtcNow();
        var tombstoneExpiry = now.AddSeconds(_options.CurrentValue.TombstoneTtlSeconds);
        AddBoundedTombstone(room.RoomKey, tombstoneExpiry, now);
        _metrics.RecordRoomExpired(room.App, reason);

        var expiredBytes = SerializeFrame(new RoomExpiredFrame("room_expired", reason));
        using var closeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        closeCts.CancelAfter(TimeSpan.FromSeconds(5));

        var tasks = allPeers.Select(async p =>
        {
            await p.TrySendTextAsync(expiredBytes, closeCts.Token);
            await p.TryCloseAsync(RelayProtocol.RoomExpiredCloseStatus, RelayProtocol.RoomExpiredCloseReason, closeCts.Token);
        });

        await Task.WhenAll(tasks);
        _logger.LogInformation("Expired room tombstoned. App={RelayApp} Reason={Reason} ActiveRooms={ActiveRooms}", room.App, reason, _rooms.Count);
        return true;
    }

    public async Task RemovePeerAsync(RelayRoom room, RelayPeer peer, CancellationToken ct)
    {
        List<RelayPeer> remainingPeers;
        int remainingCount;

        lock (room.SyncLock)
        {
            if (!room.Peers.TryRemove(peer.PeerId, out _))
            {
                return;
            }

            remainingPeers = room.Peers.Values.ToList();
            remainingCount = remainingPeers.Count;
        }

        if (remainingCount > 0 && !room.IsExpired)
        {
            var countBytes = SerializeFrame(new PeerCountFrame("peer_count", remainingCount));
            await BroadcastBytesAsync(remainingPeers, countBytes, ct);
        }
    }

    public async Task<int> SweepIdleRoomsAsync(CancellationToken ct)
    {
        var now = _timeProvider.GetUtcNow();
        var idleCutoff = now.AddSeconds(-_options.CurrentValue.IdleRoomTtlSeconds);
        var evictedCount = 0;

        foreach (var kvp in _rooms)
        {
            var room = kvp.Value;
            if (room.LastActivityUtc > idleCutoff)
            {
                continue;
            }

            List<RelayPeer> stalePeers;
            lock (room.SyncLock)
            {
                if (room.LastActivityUtc > idleCutoff || room.IsExpired)
                {
                    continue;
                }

                room.IsExpired = true;
                stalePeers = room.Peers.Values.ToList();
                room.Peers.Clear();
            }

            if (_rooms.TryRemove(kvp.Key, out _))
            {
                evictedCount++;
                _metrics.RecordRoomExpired(room.App, "idle_timeout");
                var tasks = stalePeers.Select(p =>
                    p.TryCloseAsync(WebSocketCloseStatus.NormalClosure, "Room idle timeout", ct));
                await Task.WhenAll(tasks);
            }
        }

        SweepExpiredTombstones(now);

        if (evictedCount > 0)
        {
            _logger.LogInformation("Swept {EvictedCount} idle room(s). ActiveRooms={ActiveRooms}", evictedCount, _rooms.Count);
        }

        return evictedCount;
    }

    public static byte[] SerializeFrame<T>(T frame)
    {
        return JsonSerializer.SerializeToUtf8Bytes(frame, RelayProtocol.JsonOptions);
    }

    private bool IsTombstonedByKey(string roomKey)
    {
        if (_tombstones.TryGetValue(roomKey, out var expiresAt))
        {
            if (expiresAt > _timeProvider.GetUtcNow())
            {
                return true;
            }

            _tombstones.TryRemove(roomKey, out _);
        }

        return false;
    }

    private void AddBoundedTombstone(string roomKey, DateTimeOffset expiresAt, DateTimeOffset now)
    {
        var maxTombstones = Math.Max(1, _options.CurrentValue.MaxTombstones);
        lock (_tombstoneLock)
        {
            if (_tombstones.Count >= maxTombstones && !_tombstones.ContainsKey(roomKey))
            {
                SweepExpiredTombstones(now);
            }

            while (_tombstones.Count >= maxTombstones && !_tombstones.ContainsKey(roomKey))
            {
                string? oldestKey = null;
                var oldestTime = DateTimeOffset.MaxValue;
                foreach (var kvp in _tombstones)
                {
                    if (kvp.Value < oldestTime)
                    {
                        oldestTime = kvp.Value;
                        oldestKey = kvp.Key;
                    }
                }

                if (oldestKey is null)
                {
                    break;
                }

                _tombstones.TryRemove(oldestKey, out _);
            }

            _tombstones[roomKey] = expiresAt;
        }
    }

    private void SweepExpiredTombstones(DateTimeOffset now)
    {
        foreach (var kvp in _tombstones)
        {
            if (kvp.Value <= now)
            {
                _tombstones.TryRemove(kvp.Key, out _);
            }
        }
    }

    private static async Task BroadcastBytesAsync(List<RelayPeer> peers, byte[] payload, CancellationToken ct)
    {
        if (peers.Count == 1)
        {
            await peers[0].TrySendTextAsync(payload, ct);
            return;
        }

        var tasks = new Task[peers.Count];
        for (var i = 0; i < peers.Count; i++)
        {
            tasks[i] = peers[i].TrySendTextAsync(payload, ct);
        }

        await Task.WhenAll(tasks);
    }

    private static byte[] HashSecret(string secret)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes(secret));
    }

    private static string GeneratePeerId()
    {
        Span<byte> bytes = stackalloc byte[6];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexStringLower(bytes);
    }
}
