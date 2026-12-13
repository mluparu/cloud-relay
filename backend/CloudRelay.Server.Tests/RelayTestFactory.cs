using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace CloudRelay.Server.Tests;

public sealed class MutableTimeProvider : TimeProvider
{
    private readonly object _lock = new();
    private readonly List<FakeTimer> _timers = [];
    private DateTimeOffset _utcNow;

    public MutableTimeProvider(DateTimeOffset? initialUtcNow = null)
    {
        _utcNow = initialUtcNow ?? new DateTimeOffset(2026, 12, 5, 20, 0, 0, TimeSpan.Zero);
    }

    public override DateTimeOffset GetUtcNow()
    {
        lock (_lock)
        {
            return _utcNow;
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new FakeTimer(this, callback, state);
        timer.Change(dueTime, period);
        return timer;
    }

    public void Advance(TimeSpan delta)
    {
        List<(TimerCallback Callback, object? State)> toFire = [];

        lock (_lock)
        {
            _utcNow = _utcNow.Add(delta);
            foreach (var timer in _timers.ToArray())
            {
                if (timer.IsDisposed || !timer.NextFireUtc.HasValue)
                {
                    continue;
                }

                if (timer.NextFireUtc.Value <= _utcNow)
                {
                    toFire.Add((timer.Callback, timer.State));
                    if (timer.Period != Timeout.InfiniteTimeSpan && timer.Period > TimeSpan.Zero)
                    {
                        timer.NextFireUtc = _utcNow.Add(timer.Period);
                    }
                    else
                    {
                        timer.NextFireUtc = null;
                    }
                }
            }
        }

        foreach (var (callback, state) in toFire)
        {
            callback(state);
        }
    }

    private void Register(FakeTimer timer)
    {
        lock (_lock)
        {
            if (!_timers.Contains(timer))
            {
                _timers.Add(timer);
            }
        }
    }

    private void Unregister(FakeTimer timer)
    {
        lock (_lock)
        {
            _timers.Remove(timer);
        }
    }

    private sealed class FakeTimer : ITimer
    {
        private readonly MutableTimeProvider _owner;

        public FakeTimer(MutableTimeProvider owner, TimerCallback callback, object? state)
        {
            _owner = owner;
            Callback = callback;
            State = state;
            _owner.Register(this);
        }

        public TimerCallback Callback { get; }
        public object? State { get; }
        public DateTimeOffset? NextFireUtc { get; set; }
        public TimeSpan Period { get; set; } = Timeout.InfiniteTimeSpan;
        public bool IsDisposed { get; private set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            lock (_owner._lock)
            {
                if (IsDisposed)
                {
                    return false;
                }

                Period = period;
                if (dueTime == Timeout.InfiniteTimeSpan)
                {
                    NextFireUtc = null;
                }
                else
                {
                    NextFireUtc = _owner._utcNow.Add(dueTime);
                }

                return true;
            }
        }

        public void Dispose()
        {
            IsDisposed = true;
            NextFireUtc = null;
            _owner.Unregister(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

public sealed class RelayTestFactory : WebApplicationFactory<Program>
{
    private readonly Dictionary<string, string?> _overrides;

    public RelayTestFactory(Dictionary<string, string?>? configOverrides = null, MutableTimeProvider? timeProvider = null)
    {
        TimeProvider = timeProvider ?? new MutableTimeProvider();
        _overrides = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            ["Blobs:UseLocalEphemeralFallback"] = "true",
            ["Blobs:ProxyMode"] = "true",
            ["Relay:WsConnectPermitLimitPerMinute"] = "1000",
            ["Relay:BlobGrantPermitLimitPerMinute"] = "1000",
            ["Relay:RoomSweeperIntervalSeconds"] = "86400",
            ["Relay:BlobSweeperIntervalSeconds"] = "86400",
            ["Relay:RequireApiKey"] = "false",
            ["Relay:ApiKeyHashes"] = ""
        };

        if (configOverrides is not null)
        {
            foreach (var kvp in configOverrides)
            {
                _overrides[kvp.Key] = kvp.Value;
            }
        }
    }

    public MutableTimeProvider TimeProvider { get; }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        foreach (var kvp in _overrides)
        {
            builder.UseSetting(kvp.Key, kvp.Value);
        }

        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(_overrides);
        });

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(TimeProvider);
        });
    }
}
