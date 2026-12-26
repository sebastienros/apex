namespace Apex.MySqlClient.Fuzz.Helpers;

/// <summary>
/// Deterministic, thread-safe controllable <see cref="TimeProvider"/> for fuzzing pool
/// <c>AcquisitionTimeout</c>, <c>IdleTimeout</c>, <c>MaximumLifetime</c>, and <c>CleanerPeriod</c>
/// without wall-clock sleeps.
/// </summary>
internal sealed class FuzzTimeProvider : TimeProvider
{
    private readonly Lock _gate = new();
    private readonly List<FuzzTimer> _timers = [];
    private long _utcTicks;
    private long _timestampTicks;

    internal FuzzTimeProvider()
    {
        _utcTicks = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).Ticks;
        _timestampTicks = TimeSpan.TicksPerSecond;
    }

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => Volatile.Read(ref _timestampTicks);

    public override DateTimeOffset GetUtcNow() =>
        new(Volatile.Read(ref _utcTicks), TimeSpan.Zero);

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period)
    {
        var timer = new FuzzTimer(this, callback, state);
        lock (_gate)
        {
            _timers.Add(timer);
        }

        _ = timer.Change(dueTime, period);
        return timer;
    }

    internal void Advance(TimeSpan delta)
    {
        if (delta <= TimeSpan.Zero)
        {
            return;
        }

        List<(TimerCallback Callback, object? State)>? due = null;
        lock (_gate)
        {
            var newTimestamp = Volatile.Read(ref _timestampTicks) + delta.Ticks;
            var newUtc = Volatile.Read(ref _utcTicks) + delta.Ticks;
            Volatile.Write(ref _timestampTicks, newTimestamp);
            Volatile.Write(ref _utcTicks, newUtc);

            for (var i = _timers.Count - 1; i >= 0; i--)
            {
                var timer = _timers[i];
                if (timer.IsDisposed)
                {
                    _timers.RemoveAt(i);
                    continue;
                }

                if (timer.TryTakeDue(newTimestamp, out var cb, out var st))
                {
                    (due ??= []).Add((cb, st));
                }
            }
        }

        if (due is not null)
        {
            foreach (var (callback, state) in due)
            {
                callback(state);
            }
        }
    }

    private void RemoveTimer(FuzzTimer timer)
    {
        lock (_gate)
        {
            _ = _timers.Remove(timer);
        }
    }

    private sealed class FuzzTimer(
        FuzzTimeProvider owner,
        TimerCallback callback,
        object? state) : ITimer
    {
        private long _nextFireTicks = long.MaxValue;
        private long _periodTicks = -1;
        private bool _disposed;

        internal bool IsDisposed => _disposed;

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            var fireImmediately = false;
            lock (owner._gate)
            {
                if (_disposed)
                {
                    return false;
                }

                if (dueTime == Timeout.InfiniteTimeSpan)
                {
                    _nextFireTicks = long.MaxValue;
                    _periodTicks = -1;
                    return true;
                }

                var now = Volatile.Read(ref owner._timestampTicks);
                var dueTicks = Math.Max(0L, dueTime.Ticks);
                _periodTicks = period == Timeout.InfiniteTimeSpan || period <= TimeSpan.Zero
                    ? -1
                    : period.Ticks;

                if (dueTicks == 0)
                {
                    fireImmediately = true;
                    _nextFireTicks = _periodTicks > 0 ? now + _periodTicks : long.MaxValue;
                }
                else
                {
                    _nextFireTicks = now + dueTicks;
                }
            }

            if (fireImmediately)
            {
                ThreadPool.UnsafeQueueUserWorkItem(
                    static pair => pair.Callback(pair.State),
                    (Callback: callback, State: state),
                    preferLocal: false);
            }

            return true;
        }

        internal bool TryTakeDue(long nowTicks, out TimerCallback cb, out object? st)
        {
            if (!_disposed && _nextFireTicks <= nowTicks)
            {
                _nextFireTicks = _periodTicks > 0 ? nowTicks + _periodTicks : long.MaxValue;
                cb = callback;
                st = state;
                return true;
            }

            cb = null!;
            st = null;
            return false;
        }

        public void Dispose()
        {
            var removed = false;
            lock (owner._gate)
            {
                if (!_disposed)
                {
                    _disposed = true;
                    _nextFireTicks = long.MaxValue;
                    removed = true;
                }
            }

            if (removed)
            {
                owner.RemoveTimer(this);
            }
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
