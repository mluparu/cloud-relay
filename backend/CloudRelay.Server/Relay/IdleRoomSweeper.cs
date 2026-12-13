using CloudRelay.Server.Options;
using Microsoft.Extensions.Options;

namespace CloudRelay.Server.Relay;

public sealed class IdleRoomSweeper : BackgroundService
{
    private readonly RoomManager _roomManager;
    private readonly IOptions<RelayOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<IdleRoomSweeper> _logger;

    public IdleRoomSweeper(
        RoomManager roomManager,
        IOptions<RelayOptions> options,
        TimeProvider timeProvider,
        ILogger<IdleRoomSweeper> logger)
    {
        _roomManager = roomManager;
        _options = options;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.Value.RoomSweeperIntervalSeconds));
        using var timer = new PeriodicTimer(interval, _timeProvider);

        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await _roomManager.SweepIdleRoomsAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error during idle room sweep.");
            }
        }
    }
}
