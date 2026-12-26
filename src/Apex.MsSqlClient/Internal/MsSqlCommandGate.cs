using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Threading.Tasks.Sources;

namespace Apex.MsSqlClient.Internal;

/// <summary>
/// Serializes commands on one non-pipelined SQL Server connection in FIFO submission order.
/// Uncontended acquire/release is a single atomic compare-exchange with zero allocations and
/// zero thread-pool hops; contended callers queue on pooled <see cref="IValueTaskSource"/>
/// waiters with bounded capacity and early cancellation.
/// </summary>
internal sealed class MsSqlCommandGate
{
    private const int Closed = -1;
    private const int Idle = 0;
    private const int Busy = 1;
    private const int BusyWithWaiters = 2;
    private const int Draining = 3;

    private readonly int _queueCapacity;
    private readonly Action _abortTransport;
    private readonly object _gate = new();
    private Queue<Waiter>? _waiters;
    private TaskCompletionSource? _drainCompleted;
    private Exception? _terminalError;
    private int _state;
    private bool _abortedOnClose;

    internal MsSqlCommandGate(int queueCapacity, Action abortTransport)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(queueCapacity);
        _queueCapacity = queueCapacity;
        _abortTransport = abortTransport;
    }

    internal bool IsStopped => Volatile.Read(ref _state) < 0;

    internal bool WasAbortedOnClose => Volatile.Read(ref _abortedOnClose);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool TryAcquire() =>
        Interlocked.CompareExchange(ref _state, Busy, Idle) == Idle;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal ValueTask AcquireAsync(CancellationToken cancellationToken)
    {
        if (!cancellationToken.IsCancellationRequested &&
            Interlocked.CompareExchange(ref _state, Busy, Idle) == Idle)
        {
            return ValueTask.CompletedTask;
        }

        return AcquireSlowAsync(cancellationToken);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private ValueTask AcquireSlowAsync(CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled(cancellationToken);
        }

        Waiter waiter;
        lock (_gate)
        {
            while (true)
            {
                var state = Volatile.Read(ref _state);
                if (state < 0 || state == Draining)
                {
                    return ValueTask.FromException(GetTerminalError());
                }

                if (state == Idle)
                {
                    if (Interlocked.CompareExchange(ref _state, Busy, Idle) == Idle)
                    {
                        return ValueTask.CompletedTask;
                    }

                    continue;
                }

                var waiters = _waiters ??= new Queue<Waiter>(4);
                if (waiters.Count >= _queueCapacity)
                {
                    return ValueTask.FromException(
                        new InvalidOperationException("The SQL Server connection command queue is full."));
                }

                if (state == Busy &&
                    Interlocked.CompareExchange(ref _state, BusyWithWaiters, Busy) != Busy)
                {
                    continue;
                }

                waiter = Waiter.Rent(cancellationToken);
                waiters.Enqueue(waiter);
                break;
            }
        }

        return waiter.Task;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void Release()
    {
        if (Interlocked.CompareExchange(ref _state, Idle, Busy) == Busy)
        {
            return;
        }

        ReleaseSlow();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ReleaseSlow()
    {
        Waiter? granted = null;
        TaskCompletionSource? drainCompleted = null;
        lock (_gate)
        {
            var state = Volatile.Read(ref _state);
            if (state < 0)
            {
                return;
            }

            if (_waiters is { Count: > 0 } waiters)
            {
                while (waiters.TryDequeue(out var candidate))
                {
                    if (candidate.TryGrant())
                    {
                        granted = candidate;
                        break;
                    }

                    candidate.ReleaseQueue();
                }
            }

            if (granted is null)
            {
                if (state == Draining)
                {
                    Volatile.Write(ref _state, Closed);
                    drainCompleted = _drainCompleted;
                }
                else
                {
                    Volatile.Write(ref _state, Idle);
                }
            }
            else if (state != Draining)
            {
                Volatile.Write(ref _state, _waiters!.Count > 0 ? BusyWithWaiters : Busy);
            }
        }

        drainCompleted?.TrySetResult();
        granted?.CompleteGrantedAndReleaseQueue();
    }

    internal void Fault(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        Stop(exception, abortTransport: false);
    }

    internal ValueTask CloseAsync(TimeSpan closeTimeout)
    {
        if (closeTimeout <= TimeSpan.Zero)
        {
            Volatile.Write(ref _abortedOnClose, true);
            Stop(new ObjectDisposedException(nameof(MsSqlConnection)), abortTransport: true);
            return ValueTask.CompletedTask;
        }

        TaskCompletionSource? drainCompleted;
        lock (_gate)
        {
            while (true)
            {
                var state = Volatile.Read(ref _state);
                if (state == Closed)
                {
                    return ValueTask.CompletedTask;
                }

                Interlocked.CompareExchange(
                    ref _terminalError,
                    new ObjectDisposedException(nameof(MsSqlConnection)),
                    null);

                if (state == Idle)
                {
                    if (Interlocked.CompareExchange(ref _state, Closed, Idle) == Idle)
                    {
                        return ValueTask.CompletedTask;
                    }

                    continue;
                }

                if (state == Busy)
                {
                    if (Interlocked.CompareExchange(ref _state, Draining, Busy) != Busy)
                    {
                        continue;
                    }
                }
                else
                {
                    Volatile.Write(ref _state, Draining);
                }

                drainCompleted = _drainCompleted ??= new TaskCompletionSource(
                    TaskCreationOptions.RunContinuationsAsynchronously);
                break;
            }
        }

        return WaitForDrainAsync(drainCompleted.Task, closeTimeout);
    }

    private async ValueTask WaitForDrainAsync(Task drainTask, TimeSpan closeTimeout)
    {
        using CancellationTokenSource timeoutCts = new(closeTimeout);
        try
        {
            await drainTask.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            Volatile.Write(ref _abortedOnClose, true);
            Stop(new ObjectDisposedException(nameof(MsSqlConnection)), abortTransport: true);
        }
    }

    private void Stop(Exception error, bool abortTransport)
    {
        List<Waiter>? toFail = null;
        TaskCompletionSource? drainCompleted;
        Exception terminalError;
        bool wasActive;
        lock (_gate)
        {
            Interlocked.CompareExchange(ref _terminalError, error, null);
            terminalError = _terminalError!;
            wasActive = Interlocked.Exchange(ref _state, Closed) > 0;
            drainCompleted = _drainCompleted;
            if (_waiters is { Count: > 0 } waiters)
            {
                toFail = new List<Waiter>(waiters.Count);
                while (waiters.TryDequeue(out var waiter))
                {
                    toFail.Add(waiter);
                }
            }
        }

        drainCompleted?.TrySetResult();

        if (abortTransport && wasActive)
        {
            _abortTransport();
        }

        if (toFail is not null)
        {
            foreach (var waiter in toFail)
            {
                waiter.FailAndReleaseQueue(terminalError);
            }
        }
    }

    private Exception GetTerminalError() =>
        Volatile.Read(ref _terminalError)
        ?? new ObjectDisposedException(nameof(MsSqlConnection));

    private sealed class Waiter : IValueTaskSource
    {
        private static readonly ConcurrentQueue<Waiter> s_pool = new();
        private const int MaxPoolSize = 128;
        private static int s_poolCount;
        private static readonly Action<object?> s_cancel =
            static state => ((Waiter)state!).Cancel();

        private const int CallerOwner = 1;
        private const int QueueOwner = 2;

        private ManualResetValueTaskSourceCore<bool> _core;
        private CancellationToken _cancellationToken;
        private CancellationTokenRegistration _registration;
        private int _status; // 0 = pending, 1 = granted, 2 = cancelled/failed
        private int _owners;

        private Waiter()
        {
            _core.RunContinuationsAsynchronously = true;
        }

        internal ValueTask Task => new(this, _core.Version);

        internal static Waiter Rent(CancellationToken cancellationToken)
        {
            if (s_pool.TryDequeue(out var waiter))
            {
                Interlocked.Decrement(ref s_poolCount);
            }
            else
            {
                waiter = new Waiter();
            }

            waiter.Initialize(cancellationToken);
            return waiter;
        }

        private void Initialize(CancellationToken cancellationToken)
        {
            _core.Reset();
            _cancellationToken = cancellationToken;
            Volatile.Write(ref _status, 0);
            Volatile.Write(ref _owners, CallerOwner | QueueOwner);
            if (cancellationToken.CanBeCanceled)
            {
                _registration = cancellationToken.UnsafeRegister(s_cancel, this);
            }
        }

        internal bool TryGrant()
        {
            if (Interlocked.CompareExchange(ref _status, 1, 0) != 0)
            {
                return false;
            }

            _registration.Dispose();
            _registration = default;
            return true;
        }

        internal void CompleteGrantedAndReleaseQueue()
        {
            _core.SetResult(true);
            Release(QueueOwner);
        }

        internal void ReleaseQueue() => Release(QueueOwner);

        internal void FailAndReleaseQueue(Exception exception)
        {
            if (Interlocked.CompareExchange(ref _status, 2, 0) == 0)
            {
                _registration.Dispose();
                _registration = default;
                _core.SetException(exception);
            }

            Release(QueueOwner);
        }

        private void Cancel()
        {
            if (Interlocked.CompareExchange(ref _status, 2, 0) != 0)
            {
                return;
            }

            _core.SetException(new OperationCanceledException(_cancellationToken));
        }

        public void GetResult(short token)
        {
            try
            {
                _core.GetResult(token);
            }
            finally
            {
                _registration.Dispose();
                _registration = default;
                Release(CallerOwner);
            }
        }

        private void Release(int owner)
        {
            if (Interlocked.And(ref _owners, ~owner) != owner)
            {
                return;
            }

            _cancellationToken = default;
            if (Interlocked.Increment(ref s_poolCount) <= MaxPoolSize)
            {
                s_pool.Enqueue(this);
            }
            else
            {
                Interlocked.Decrement(ref s_poolCount);
            }
        }

        public ValueTaskSourceStatus GetStatus(short token) => _core.GetStatus(token);

        public void OnCompleted(
            Action<object?> continuation,
            object? state,
            short token,
            ValueTaskSourceOnCompletedFlags flags) =>
            _core.OnCompleted(continuation, state, token, flags);
    }
}
