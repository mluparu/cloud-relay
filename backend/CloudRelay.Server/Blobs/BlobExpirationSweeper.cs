using CloudRelay.Server.Options;
using Microsoft.Extensions.Options;

namespace CloudRelay.Server.Blobs;

/// <summary>
/// Enforces strict maximum retention (BlobMaxAgeSeconds = 7200) and MaxBlobBytes across both
/// Azure Blob Storage / Azurite and the ephemeral local fallback store.
/// </summary>
public sealed class BlobExpirationSweeper : BackgroundService
{
    private readonly IBlobStore _blobStore;
    private readonly IOptionsMonitor<RelayOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<BlobExpirationSweeper> _logger;

    public BlobExpirationSweeper(
        IBlobStore blobStore,
        IOptionsMonitor<RelayOptions> options,
        TimeProvider timeProvider,
        ILogger<BlobExpirationSweeper> logger)
    {
        _blobStore = blobStore;
        _options = options;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public async Task<int> SweepOnceAsync(CancellationToken ct)
    {
        var opts = _options.CurrentValue;
        var cutoff = _timeProvider.GetUtcNow().AddSeconds(-opts.BlobMaxAgeSeconds);
        var deleted = await _blobStore.DeleteExpiredAsync(cutoff, opts.MaxBlobBytes, ct);
        if (deleted > 0)
        {
            _logger.LogInformation("Swept {DeletedCount} expired or oversized ephemeral blob(s).", deleted);
        }

        return deleted;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await _blobStore.EnsureInitializedAsync(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Initial blob store initialization deferred; will retry on sweep or request.");
        }

        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.CurrentValue.BlobSweeperIntervalSeconds));
        using var timer = new PeriodicTimer(interval, _timeProvider);

        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await SweepOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error during expired blob sweep.");
            }
        }
    }
}
