using System.Collections.Concurrent;
using CloudRelay.Server.Options;
using Microsoft.Extensions.Options;

namespace CloudRelay.Server.Blobs;

/// <summary>
/// Ephemeral temp-directory store for Docker-less local/LAN development and automated tests.
/// Only registered when Blobs:UseLocalEphemeralFallback=true and no Azure Storage connection string is present.
/// Stores strictly opaque client-encrypted ciphertext bytes and cleans up on expiration and process exit.
/// </summary>
public sealed class LocalEphemeralBlobStore : IBlobStore, IDisposable
{
    private sealed record LocalBlobEntry(string FilePath, long ContentLength, DateTimeOffset CreatedAtUtc);

    private readonly string _rootDir;
    private readonly bool _ownsDirectory;
    private readonly ConcurrentDictionary<string, LocalBlobEntry> _entries = new(StringComparer.Ordinal);
    private readonly ILogger<LocalEphemeralBlobStore> _logger;

    public LocalEphemeralBlobStore(
        IOptions<BlobStorageOptions> options,
        ILogger<LocalEphemeralBlobStore> logger)
    {
        _logger = logger;
        if (!string.IsNullOrWhiteSpace(options.Value.LocalFallbackDirectory))
        {
            _rootDir = options.Value.LocalFallbackDirectory;
            _ownsDirectory = false;
        }
        else
        {
            _rootDir = Path.Combine(Path.GetTempPath(), $"cloud-relay-blobs-{Guid.NewGuid():N}");
            _ownsDirectory = true;
        }

        Directory.CreateDirectory(_rootDir);
        _logger.LogInformation("Using ephemeral local fallback blob store (Docker-less dev/LAN mode).");
    }

    public Task EnsureInitializedAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(_rootDir);
        return Task.CompletedTask;
    }

    public Task<BlobDirectSasGrant?> TryCreateDirectSasGrantAsync(
        string blobId,
        DateTimeOffset uploadExpiresAt,
        DateTimeOffset downloadExpiresAt,
        CancellationToken ct)
    {
        return Task.FromResult<BlobDirectSasGrant?>(null);
    }

    public async Task UploadAsync(
        string blobId,
        Stream content,
        long maxAllowedBytes,
        DateTimeOffset createdAtUtc,
        CancellationToken ct)
    {
        var finalPath = Path.Combine(_rootDir, $"{blobId}.bin");
        var tempPath = Path.Combine(_rootDir, $"{blobId}.{Guid.NewGuid():N}.tmp");

        try
        {
            long bytesWritten;
            await using (var bounded = new BoundedReadStream(content, maxAllowedBytes))
            await using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                await bounded.CopyToAsync(fs, ct);
                bytesWritten = bounded.TotalRead;
            }

            File.Move(tempPath, finalPath, overwrite: true);
            _entries[blobId] = new LocalBlobEntry(finalPath, bytesWritten, createdAtUtc);
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
    }

    public Task<BlobDownloadResult?> TryOpenDownloadAsync(string blobId, CancellationToken ct)
    {
        if (!_entries.TryGetValue(blobId, out var entry) || !File.Exists(entry.FilePath))
        {
            return Task.FromResult<BlobDownloadResult?>(null);
        }

        Stream fs = new FileStream(entry.FilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        return Task.FromResult<BlobDownloadResult?>(new BlobDownloadResult(fs, entry.ContentLength, entry.CreatedAtUtc));
    }

    public Task<int> DeleteExpiredAsync(DateTimeOffset cutoffUtc, long maxBlobBytes, CancellationToken ct)
    {
        var deleted = 0;

        foreach (var kvp in _entries)
        {
            var isExpired = kvp.Value.CreatedAtUtc <= cutoffUtc;
            var isOversized = maxBlobBytes > 0 && kvp.Value.ContentLength > maxBlobBytes;
            if ((isExpired || isOversized) && _entries.TryRemove(kvp.Key, out var removed))
            {
                TryDeleteFile(removed.FilePath);
                deleted++;
            }
        }

        return Task.FromResult(deleted);
    }

    public void Dispose()
    {
        foreach (var entry in _entries.Values)
        {
            TryDeleteFile(entry.FilePath);
        }

        _entries.Clear();

        if (_ownsDirectory)
        {
            try
            {
                if (Directory.Exists(_rootDir))
                {
                    Directory.Delete(_rootDir, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup on process exit.
            }
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Ignore race conditions on cleanup.
        }
    }
}
