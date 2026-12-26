using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Threading.Tasks.Sources;

namespace Apex.SqlClient.Internal;

internal delegate ValueTask<TConnection> SqlConnectionFactory<TConnection>(
    CancellationToken cancellationToken)
    where TConnection : class, ISqlConnection;

internal delegate bool SqlConnectionReusePredicate<in TConnection>(TConnection connection)
    where TConnection : class, ISqlConnection;

internal sealed class SqlConnectionPool<TConnection> : ISqlPool, ISqlResultReaderConnection
    where TConnection : class, ISqlConnection
{
    // The finite range CancellationTokenSource.CancelAfter and timers honor: they truncate
    // to whole milliseconds (a sub-millisecond period would make the cleaner fire once) and
    // reject anything above uint.MaxValue - 1 milliseconds.
    private static readonly TimeSpan MinimumTimerDuration = TimeSpan.FromMilliseconds(1);
    private static readonly TimeSpan MaximumTimerDuration =
        TimeSpan.FromMilliseconds(uint.MaxValue - 1);
    private readonly object _idleGate = new();
    private readonly object _disposeGate = new();
    private readonly Stack<PooledConnection> _idle = new();
    private readonly CancellationTokenSource _disposeCancellation = new();
    private readonly SqlPoolOptions _options;
    private readonly SqlConnectionFactory<TConnection> _connectionFactory;
    private readonly SqlConnectionReusePredicate<TConnection> _reusePredicate;
    private readonly TimeProvider _timeProvider;
    private readonly ITimer? _cleaner;
    private readonly ITimer? _waiterTimer;
    private readonly bool _tracksExpiration;
    private readonly bool _hasAcquisitionTimeout;
    private readonly long _acquisitionTimeoutTicks;
    private PoolWaiter? _waiterHead;
    private PoolWaiter? _waiterTail;
    private Task? _disposeTask;
    private TaskCompletionSource? _cleanDrain;
    private int _activeSlots;
    private int _liveWaiters;
    private int _inFlightCleans;
    private int _scheduledCleanRunning;
    private bool _waiterTimerArmed;
    private int _size;
    private int _disposed;

    internal SqlConnectionPool(
        SqlPoolOptions options,
        SqlConnectionFactory<TConnection> connectionFactory,
        SqlConnectionReusePredicate<TConnection> reusePredicate,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(connectionFactory);
        ArgumentNullException.ThrowIfNull(reusePredicate);
        ValidateOptions(options);

        _options = options;
        _connectionFactory = connectionFactory;
        _reusePredicate = reusePredicate;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _tracksExpiration =
            options.IdleTimeout != Timeout.InfiniteTimeSpan ||
            options.MaximumLifetime != Timeout.InfiniteTimeSpan;
        _hasAcquisitionTimeout = options.AcquisitionTimeout != Timeout.InfiniteTimeSpan;
        if (_hasAcquisitionTimeout)
        {
            _acquisitionTimeoutTicks = Math.Max(
                1L,
                (long)(options.AcquisitionTimeout.TotalSeconds * _timeProvider.TimestampFrequency));
            _waiterTimer = _timeProvider.CreateTimer(
                static state => ((SqlConnectionPool<TConnection>)state!).OnWaiterTimeout(),
                this,
                Timeout.InfiniteTimeSpan,
                Timeout.InfiniteTimeSpan);
        }

        if (options.CleanerPeriod > TimeSpan.Zero && _tracksExpiration)
        {
            _cleaner = _timeProvider.CreateTimer(
                static state => ((SqlConnectionPool<TConnection>)state!).ScheduleClean(),
                this,
                options.CleanerPeriod,
                options.CleanerPeriod);
        }
    }

    public int Size => Volatile.Read(ref _size);

    public ValueTask<ISqlConnection> GetConnectionAsync(
        CancellationToken cancellationToken = default)
    {
        var rent = RentAsync(cancellationToken);
        return rent.IsCompletedSuccessfully
            ? new ValueTask<ISqlConnection>(new Lease(this, rent.Result))
            : AwaitLeaseAsync(rent);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlConnection> AwaitLeaseAsync(ValueTask<PooledConnection> rent) =>
        new Lease(this, await rent.ConfigureAwait(false));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<PooledConnection> RentAsync(CancellationToken cancellationToken)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();

        PooledConnection? candidate = null;
        PoolWaiter? waiter = null;
        bool slotAcquired = false;
        bool needArmTimer = false;
        lock (_idleGate)
        {
            ThrowIfDisposed();
            if (_activeSlots < _options.MaximumSize)
            {
                _activeSlots++;
                slotAcquired = true;
                _idle.TryPop(out candidate);
            }
            else
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (_options.MaximumWaitQueueSize >= 0 &&
                    _liveWaiters >= _options.MaximumWaitQueueSize)
                {
                    return ValueTask.FromException<PooledConnection>(
                        new SqlClientException("The SQL pool wait queue is full."));
                }

                var deadline = _hasAcquisitionTimeout
                    ? _timeProvider.GetTimestamp() + _acquisitionTimeoutTicks
                    : 0L;
                waiter = PoolWaiter.Rent(this, deadline, cancellationToken);
                EnqueueWaiterLocked(waiter);
                waiter.ArmCancellation();
                if (_hasAcquisitionTimeout && !_waiterTimerArmed && waiter.InQueue)
                {
                    _waiterTimerArmed = true;
                    needArmTimer = true;
                }
            }
        }

        if (needArmTimer && Volatile.Read(ref _disposed) == 0)
        {
            try
            {
                _waiterTimer!.Change(_options.AcquisitionTimeout, Timeout.InfiniteTimeSpan);
            }
            catch (ObjectDisposedException)
            {
                // Pool was disposed concurrently.
            }
        }

        if (slotAcquired)
        {
            if (candidate is not null)
            {
                bool reusable;
                try
                {
                    reusable = IsReusable(candidate, GetExpirationNow());
                }
                catch (Exception exception)
                {
                    return DisposeCandidateAfterPredicateErrorAsync(
                        candidate,
                        ExceptionDispatchInfo.Capture(exception));
                }

                if (reusable)
                {
                    return new ValueTask<PooledConnection>(candidate);
                }

                return RentAfterSlotAsync(candidate, cancellationToken);
            }

            return RentAfterSlotAsync(staleCandidate: null, cancellationToken);
        }

        return waiter!.Task;
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<PooledConnection> DisposeCandidateAfterPredicateErrorAsync(
        PooledConnection candidate,
        ExceptionDispatchInfo error)
    {
        try
        {
            await DisposeConnectionQuietlyAsync(candidate.Connection).ConfigureAwait(false);
        }
        finally
        {
            ReleaseSlotWithoutConnection();
        }

        error.Throw();
        throw null!;
    }

    // Runs when a waiter was granted a slot without a physical connection (after a failed/evicted
    // connection released its slot). Opens or claims a connection and completes the waiter.
    private async Task CompleteWaiterAfterSlotAsync(PoolWaiter waiter)
    {
        try
        {
            var pooled = await RentAfterSlotAsync(staleCandidate: null, waiter.CancellationToken)
                .ConfigureAwait(false);
            waiter.CompleteDeferredAndReleaseQueue(pooled);
        }
        catch (Exception exception)
        {
            waiter.CompleteDeferredExceptionAndReleaseQueue(exception);
        }
    }

    // Runs when the caller already owns an active slot and needs to dispose a stale candidate
    // and/or take another idle connection or open a new physical connection.
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<PooledConnection> RentAfterSlotAsync(
        PooledConnection? staleCandidate,
        CancellationToken cancellationToken)
    {
        try
        {
            if (staleCandidate is not null)
            {
                await DisposeConnectionQuietlyAsync(staleCandidate.Connection).ConfigureAwait(false);
            }

            ThrowIfDisposed();
            while (TryTakeIdle(out var candidate))
            {
                var pooled = candidate!;
                bool reusable;
                try
                {
                    reusable = IsReusable(pooled, GetExpirationNow());
                }
                catch
                {
                    await DisposeConnectionQuietlyAsync(pooled.Connection).ConfigureAwait(false);
                    throw;
                }

                if (reusable)
                {
                    return pooled;
                }

                await DisposeConnectionQuietlyAsync(pooled.Connection).ConfigureAwait(false);
            }

            cancellationToken.ThrowIfCancellationRequested();
            using CancellationTokenSource factoryCancellation =
                CreateFactoryCancellation(cancellationToken);
            var connection =
                await _connectionFactory(factoryCancellation.Token).ConfigureAwait(false);
            if (Volatile.Read(ref _disposed) != 0)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw new ObjectDisposedException(GetType().Name);
            }

            Interlocked.Increment(ref _size);
            if (Volatile.Read(ref _disposed) != 0)
            {
                await DisposeConnectionAsync(connection).ConfigureAwait(false);
                throw new ObjectDisposedException(GetType().Name);
            }

            return new PooledConnection(connection, GetExpirationNow());
        }
        catch
        {
            ReleaseSlotWithoutConnection();
            throw;
        }
    }

    private CancellationTokenSource CreateFactoryCancellation(CancellationToken cancellationToken)
    {
        lock (_idleGate)
        {
            ThrowIfDisposed();
            return CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                _disposeCancellation.Token);
        }
    }

    // The one-shot operations use the physical connection directly, without a Lease, so
    // they allocate no closure, lease or gate. The connection is returned exactly as a
    // disposed lease would return it, including after a failure.
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<SqlRowSet> QueryAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        var pooled = await RentAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await pooled.Connection.QueryAsync(sql, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<SqlRowSet> QueryAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken = default)
    {
        var pooled = await RentAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await pooled.Connection.QueryAsync(sql, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<SqlCommandResult> ExecuteAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        var pooled = await RentAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await pooled.Connection.ExecuteAsync(sql, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<SqlCommandResult> ExecuteAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken = default)
    {
        var pooled = await RentAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await pooled.Connection.ExecuteAsync(sql, parameters, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }
        }
    }

    public ValueTask<ISqlRowReader> ExecuteReaderAsync(
        string sql,
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        var rent = RentAsync(cancellationToken);
        if (rent.IsCompletedSuccessfully)
        {
            var pooled = rent.Result;
            try
            {
                var readerTask = pooled.Connection.ExecuteReaderAsync(sql, parameters, cancellationToken);
                if (readerTask.IsCompletedSuccessfully)
                {
                    return new ValueTask<ISqlRowReader>(new PooledRowReader(this, pooled, readerTask.Result));
                }

                return FinishExecuteReaderAsync(pooled, readerTask);
            }
            catch (Exception exception)
            {
                return ReturnAndRethrowReaderAsync(pooled, ExceptionDispatchInfo.Capture(exception));
            }
        }

        return ExecuteReaderSlowAsync(rent, sql, parameters, cancellationToken);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> ExecuteReaderSlowAsync(
        ValueTask<PooledConnection> rent,
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        var pooled = await rent.ConfigureAwait(false);
        try
        {
            var reader = await pooled.Connection
                .ExecuteReaderAsync(sql, parameters, cancellationToken)
                .ConfigureAwait(false);
            return new PooledRowReader(this, pooled, reader);
        }
        catch
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }

            throw;
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> FinishExecuteReaderAsync(
        PooledConnection pooled,
        ValueTask<ISqlRowReader> readerTask)
    {
        try
        {
            var reader = await readerTask.ConfigureAwait(false);
            return new PooledRowReader(this, pooled, reader);
        }
        catch
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }

            throw;
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> ReturnAndRethrowReaderAsync(
        PooledConnection pooled,
        ExceptionDispatchInfo error)
    {
        var returning = ReturnFastOrAsync(pooled);
        if (!returning.IsCompletedSuccessfully)
        {
            await returning.ConfigureAwait(false);
        }

        error.Throw();
        throw null!;
    }

    ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderCoreAsync(sql, parameters, parameterNames: null, cancellationToken);

    ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderCoreAsync(sql, parameters, parameterNames, cancellationToken);

    private ValueTask<ISqlRowReader> ExecuteResultReaderCoreAsync(
        string sql,
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        var rent = RentAsync(cancellationToken);
        if (rent.IsCompletedSuccessfully)
        {
            var pooled = rent.Result;
            try
            {
                if (pooled.Connection is not ISqlResultReaderConnection resultConnection)
                {
                    throw new NotSupportedException("The pooled provider does not support result boundaries.");
                }

                var readerTask = parameterNames is null
                    ? resultConnection.ExecuteResultReaderAsync(sql, parameters, cancellationToken)
                    : resultConnection.ExecuteResultReaderAsync(sql, parameters, parameterNames, cancellationToken);
                if (readerTask.IsCompletedSuccessfully)
                {
                    var reader = readerTask.Result;
                    if (reader is ISqlResultBoundaryReader && reader is ISqlRecordsAffectedReader)
                    {
                        return new ValueTask<ISqlRowReader>(new PooledResultReader(this, pooled, reader));
                    }

                    return FinishInvalidPooledResultReaderAsync(pooled, reader);
                }

                return FinishExecuteResultReaderAsync(pooled, readerTask);
            }
            catch (Exception exception)
            {
                return ReturnAndRethrowReaderAsync(pooled, ExceptionDispatchInfo.Capture(exception));
            }
        }

        return ExecuteResultReaderSlowAsync(rent, sql, parameters, parameterNames, cancellationToken);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> ExecuteResultReaderSlowAsync(
        ValueTask<PooledConnection> rent,
        string sql,
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        var pooled = await rent.ConfigureAwait(false);
        try
        {
            if (pooled.Connection is not ISqlResultReaderConnection resultConnection)
            {
                throw new NotSupportedException("The pooled provider does not support result boundaries.");
            }

            var reader = parameterNames is null
                ? await resultConnection
                    .ExecuteResultReaderAsync(sql, parameters, cancellationToken)
                    .ConfigureAwait(false)
                : await resultConnection
                    .ExecuteResultReaderAsync(sql, parameters, parameterNames, cancellationToken)
                    .ConfigureAwait(false);
            if (reader is ISqlResultBoundaryReader && reader is ISqlRecordsAffectedReader)
            {
                return new PooledResultReader(this, pooled, reader);
            }

            await reader.DisposeAsync().ConfigureAwait(false);
            throw new NotSupportedException("The provider did not return a result-preserving reader.");
        }
        catch
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }

            throw;
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> FinishExecuteResultReaderAsync(
        PooledConnection pooled,
        ValueTask<ISqlRowReader> readerTask)
    {
        try
        {
            var reader = await readerTask.ConfigureAwait(false);
            if (reader is ISqlResultBoundaryReader && reader is ISqlRecordsAffectedReader)
            {
                return new PooledResultReader(this, pooled, reader);
            }

            await reader.DisposeAsync().ConfigureAwait(false);
            throw new NotSupportedException("The provider did not return a result-preserving reader.");
        }
        catch
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }

            throw;
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> FinishInvalidPooledResultReaderAsync(
        PooledConnection pooled,
        ISqlRowReader reader)
    {
        try
        {
            await reader.DisposeAsync().ConfigureAwait(false);
            throw new NotSupportedException("The provider did not return a result-preserving reader.");
        }
        catch
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }

            throw;
        }
    }

    public async IAsyncEnumerable<SqlRow> StreamAsync(
        string sql,
        SqlParameters parameters = default,
        int fetchSize = 50,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var pooled = await RentAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await foreach (var row in pooled.Connection.StreamAsync(
                               sql,
                               parameters,
                               fetchSize,
                               cancellationToken).ConfigureAwait(false))
            {
                yield return row;
            }
        }
        finally
        {
            var returning = ReturnFastOrAsync(pooled);
            if (!returning.IsCompletedSuccessfully)
            {
                await returning.ConfigureAwait(false);
            }
        }
    }

    public ValueTask DisposeAsync()
    {
        Task? disposeTask = Volatile.Read(ref _disposeTask);
        if (disposeTask is not null)
        {
            return new ValueTask(disposeTask);
        }

        TaskCompletionSource? owner = null;
        lock (_disposeGate)
        {
            if (_disposeTask is null)
            {
                Volatile.Write(ref _disposed, 1);
                owner = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                Volatile.Write(ref _disposeTask, owner.Task);
            }

            disposeTask = _disposeTask;
        }

        if (owner is not null)
        {
            _ = CompleteDisposeAsync(owner);
        }

        return new ValueTask(disposeTask);
    }

    private async Task CompleteDisposeAsync(TaskCompletionSource owner)
    {
        try
        {
            await DisposeCoreAsync().ConfigureAwait(false);
            owner.TrySetResult();
        }
        catch (Exception exception)
        {
            owner.TrySetException(exception);
        }
    }

    private async Task DisposeCoreAsync()
    {
        await _disposeCancellation.CancelAsync().ConfigureAwait(false);
        if (_cleaner is not null)
        {
            await _cleaner.DisposeAsync().ConfigureAwait(false);
        }

        if (_waiterTimer is not null)
        {
            await _waiterTimer.DisposeAsync().ConfigureAwait(false);
        }

        List<PooledConnection> idle;
        List<PoolWaiter>? waitersToFail = null;
        Task? cleanDrain = null;
        lock (_idleGate)
        {
            idle = [.. _idle];
            _idle.Clear();
            if (idle.Count > 0)
            {
                Interlocked.Add(ref _size, -idle.Count);
            }

            if (_liveWaiters > 0)
            {
                waitersToFail = new List<PoolWaiter>(_liveWaiters);
                while (TryDequeueWaiterLocked(out var waiter))
                {
                    waitersToFail.Add(waiter!);
                }
            }

            if (_inFlightCleans > 0)
            {
                cleanDrain = (_cleanDrain ??= new TaskCompletionSource(
                    TaskCreationOptions.RunContinuationsAsynchronously)).Task;
            }
        }

        if (waitersToFail is not null)
        {
            var disposedError = new ObjectDisposedException(GetType().Name);
            foreach (var waiter in waitersToFail)
            {
                waiter.FailAndReleaseQueue(disposedError);
            }
        }

        try
        {
            await DisposeDetachedConnectionsAsync(idle).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                if (cleanDrain is not null)
                {
                    await cleanDrain.ConfigureAwait(false);
                }
            }
            finally
            {
                lock (_idleGate)
                {
                    _disposeCancellation.Dispose();
                }
            }
        }
    }

    internal Task CleanAsync()
    {
        List<PooledConnection>? expired = null;
        ExceptionDispatchInfo? predicateError = null;
        lock (_idleGate)
        {
            if (_disposed != 0 || _idle.Count == 0)
            {
                return Task.CompletedTask;
            }

            List<PooledConnection> reusable = new(_idle.Count);
            var now = GetExpirationNow();
            while (_idle.TryPop(out var pooled))
            {
                bool isReusable;
                try
                {
                    isReusable = IsReusable(pooled, now);
                }
                catch (Exception exception)
                {
                    (expired ??= []).Add(pooled);
                    predicateError = ExceptionDispatchInfo.Capture(exception);
                    break;
                }

                if (isReusable)
                {
                    reusable.Add(pooled);
                }
                else
                {
                    (expired ??= []).Add(pooled);
                }
            }

            // Popping reversed the stack; push back from the coldest so the hottest connection
            // stays on top and idle pruning keeps its LIFO order.
            for (var i = reusable.Count - 1; i >= 0; i--)
            {
                _idle.Push(reusable[i]);
            }

            if (expired is null)
            {
                return Task.CompletedTask;
            }

            // Remove expired connections from pool size ownership immediately before releasing
            // _idleGate so concurrent RentAsync calls never observe Size > MaximumSize.
            Interlocked.Add(ref _size, -expired.Count);
            _inFlightCleans++;
        }

        return DisposeCleanedConnectionsAsync(expired, predicateError);
    }

    private async Task DisposeCleanedConnectionsAsync(
        List<PooledConnection> expired,
        ExceptionDispatchInfo? predicateError)
    {
        try
        {
            if (predicateError is not null)
            {
                try
                {
                    await DisposeDetachedConnectionsAsync(expired).ConfigureAwait(false);
                }
                catch
                {
                    // Preserve the original reuse predicate exception after disposing detached connections.
                }

                predicateError.Throw();
            }

            await DisposeDetachedConnectionsAsync(expired).ConfigureAwait(false);
        }
        finally
        {
            TaskCompletionSource? drain = null;
            lock (_idleGate)
            {
                if (--_inFlightCleans == 0)
                {
                    drain = _cleanDrain;
                    _cleanDrain = null;
                }
            }

            drain?.TrySetResult();
        }
    }

    private static async ValueTask DisposeDetachedConnectionsAsync(List<PooledConnection> connections)
    {
        List<Exception>? errors = null;
        if (connections.Count == 1)
        {
            try
            {
                await connections[0].Connection.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                errors = [exception];
            }
        }
        else if (connections.Count > 1)
        {
            var disposals = new Task?[connections.Count];
            for (var index = 0; index < disposals.Length; index++)
            {
                try
                {
                    var valueTask = connections[index].Connection.DisposeAsync();
                    if (valueTask.IsCompletedSuccessfully)
                    {
                        valueTask.GetAwaiter().GetResult();
                    }
                    else
                    {
                        disposals[index] = valueTask.AsTask();
                    }
                }
                catch (Exception exception)
                {
                    (errors ??= []).Add(exception);
                }
            }

            foreach (var disposal in disposals)
            {
                if (disposal is null)
                {
                    continue;
                }

                try
                {
                    await disposal.ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    (errors ??= []).Add(exception);
                }
            }
        }

        if (errors is not null)
        {
            if (errors.Count == 1)
            {
                ExceptionDispatchInfo.Capture(errors[0]).Throw();
            }

            throw new AggregateException(errors);
        }
    }

    private void EnqueueWaiterLocked(PoolWaiter waiter)
    {
        waiter.Previous = _waiterTail;
        waiter.Next = null;
        waiter.InQueue = true;
        if (_waiterTail is not null)
        {
            _waiterTail.Next = waiter;
        }
        else
        {
            _waiterHead = waiter;
        }

        _waiterTail = waiter;
        _liveWaiters++;
    }

    private bool TryDequeueWaiterLocked(out PoolWaiter? waiter)
    {
        waiter = _waiterHead;
        if (waiter is null)
        {
            return false;
        }

        RemoveWaiterLocked(waiter);
        return true;
    }

    private bool RemoveWaiterLocked(PoolWaiter waiter)
    {
        if (!waiter.InQueue)
        {
            return false;
        }

        waiter.InQueue = false;
        var previous = waiter.Previous;
        var next = waiter.Next;
        if (previous is not null)
        {
            previous.Next = next;
        }
        else
        {
            _waiterHead = next;
        }

        if (next is not null)
        {
            next.Previous = previous;
        }
        else
        {
            _waiterTail = previous;
        }

        waiter.Previous = null;
        waiter.Next = null;
        _liveWaiters--;
        return true;
    }

    private void OnWaiterTimeout()
    {
        List<PoolWaiter>? expired = null;
        TimeSpan nextDelay = Timeout.InfiniteTimeSpan;
        var now = _timeProvider.GetTimestamp();
        lock (_idleGate)
        {
            if (_disposed != 0)
            {
                _waiterTimerArmed = false;
                return;
            }

            while (_waiterHead is { } head)
            {
                if (head.IsCompleted)
                {
                    RemoveWaiterLocked(head);
                    head.ReleaseQueue();
                    continue;
                }

                if (head.DeadlineTicks <= now)
                {
                    RemoveWaiterLocked(head);
                    if (head.TryFailForTimeout())
                    {
                        (expired ??= []).Add(head);
                    }
                    else
                    {
                        head.ReleaseQueue();
                    }

                    continue;
                }

                var remainingSeconds = (double)(head.DeadlineTicks - now) / _timeProvider.TimestampFrequency;
                nextDelay = TimeSpan.FromSeconds(remainingSeconds);
                if (nextDelay < MinimumTimerDuration)
                {
                    nextDelay = MinimumTimerDuration;
                }
                else if (nextDelay > MaximumTimerDuration)
                {
                    nextDelay = MaximumTimerDuration;
                }

                break;
            }

            if (nextDelay == Timeout.InfiniteTimeSpan)
            {
                _waiterTimerArmed = false;
            }
        }

        if (nextDelay != Timeout.InfiniteTimeSpan && Volatile.Read(ref _disposed) == 0)
        {
            try
            {
                _waiterTimer!.Change(nextDelay, Timeout.InfiniteTimeSpan);
            }
            catch (ObjectDisposedException)
            {
                // Pool was disposed concurrently.
            }
        }

        if (expired is not null)
        {
            var timeoutError = new TimeoutException(
                $"Timed out waiting {_options.AcquisitionTimeout} for a SQL connection.");
            foreach (var waiter in expired)
            {
                waiter.CompleteTimeoutAndReleaseQueue(timeoutError);
            }
        }
    }

    private void OnWaiterCanceled(PoolWaiter waiter)
    {
        bool removed;
        lock (_idleGate)
        {
            removed = RemoveWaiterLocked(waiter);
        }

        if (removed)
        {
            waiter.ReleaseQueue();
        }
    }

    private void ReleaseSlotWithoutConnection()
    {
        PoolWaiter? handedTo = null;
        lock (_idleGate)
        {
            if (_disposed == 0)
            {
                while (TryDequeueWaiterLocked(out var candidate))
                {
                    if (candidate!.TryGrant(null))
                    {
                        handedTo = candidate;
                        break;
                    }

                    candidate.ReleaseQueue();
                }
            }

            if (handedTo is null && _activeSlots > 0)
            {
                _activeSlots--;
            }
        }

        if (handedTo is not null)
        {
            _ = CompleteWaiterAfterSlotAsync(handedTo);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool TryTakeIdle(out PooledConnection? pooled)
    {
        lock (_idleGate)
        {
            return _idle.TryPop(out pooled);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask ReturnFastOrAsync(PooledConnection pooled)
    {
        var now = GetExpirationNow();
        pooled.LastUsed = now;
        bool reusable;
        try
        {
            reusable = Volatile.Read(ref _disposed) == 0 && IsReusable(pooled, now);
        }
        catch (Exception exception)
        {
            return ReturnAfterPredicateErrorAsync(pooled, ExceptionDispatchInfo.Capture(exception));
        }

        if (reusable)
        {
            PoolWaiter? handedTo = null;
            var returned = false;
            lock (_idleGate)
            {
                if (_disposed == 0)
                {
                    while (TryDequeueWaiterLocked(out var candidate))
                    {
                        if (candidate!.TryGrant(pooled))
                        {
                            handedTo = candidate;
                            returned = true;
                            break;
                        }

                        candidate.ReleaseQueue();
                    }

                    if (!returned)
                    {
                        _idle.Push(pooled);
                        _activeSlots--;
                        returned = true;
                    }
                }
            }

            if (handedTo is not null)
            {
                handedTo.CompleteGrantedAndReleaseQueue();
                return ValueTask.CompletedTask;
            }

            if (returned)
            {
                return ValueTask.CompletedTask;
            }
        }

        return ReturnSlowAsync(pooled);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask ReturnAfterPredicateErrorAsync(
        PooledConnection pooled,
        ExceptionDispatchInfo error)
    {
        try
        {
            await DisposeConnectionQuietlyAsync(pooled.Connection).ConfigureAwait(false);
        }
        finally
        {
            ReleaseSlotWithoutConnection();
        }

        error.Throw();
    }

    private async ValueTask ReturnSlowAsync(PooledConnection pooled)
    {
        try
        {
            await DisposeConnectionAsync(pooled.Connection).ConfigureAwait(false);
        }
        finally
        {
            ReleaseSlotWithoutConnection();
        }
    }

    // The clock is only read when an expiration is configured; otherwise timestamps are
    // never compared and stay at their default.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private DateTimeOffset GetExpirationNow() =>
        _tracksExpiration ? _timeProvider.GetUtcNow() : default;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool IsReusable(PooledConnection pooled, DateTimeOffset now) =>
        _reusePredicate(pooled.Connection) &&
        (!_tracksExpiration ||
         (!HasElapsed(_options.IdleTimeout, pooled.LastUsed, now) &&
          !HasElapsed(_options.MaximumLifetime, pooled.Created, now)));

    private ValueTask DisposeConnectionAsync(TConnection connection)
    {
        Interlocked.Decrement(ref _size);
        return connection.DisposeAsync();
    }

    private async ValueTask DisposeConnectionQuietlyAsync(TConnection connection)
    {
        Interlocked.Decrement(ref _size);
        try
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
            // Evicting a stale idle connection must not fail an unrelated caller's acquisition.
        }
    }

    private void ScheduleClean()
    {
        if (Volatile.Read(ref _disposed) != 0 ||
            Interlocked.CompareExchange(ref _scheduledCleanRunning, 1, 0) != 0)
        {
            return;
        }

        Task cleaning;
        try
        {
            cleaning = CleanAsync();
        }
        catch
        {
            Volatile.Write(ref _scheduledCleanRunning, 0);
            return;
        }

        if (cleaning.IsCompleted)
        {
            Volatile.Write(ref _scheduledCleanRunning, 0);
            if (cleaning.IsFaulted)
            {
                _ = cleaning.Exception;
            }

            return;
        }

        _ = ObserveCleaningAsync(cleaning);
    }

    private async Task ObserveCleaningAsync(Task cleaning)
    {
        try
        {
            await cleaning.ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Periodic cleanup cannot report failures to a caller.
        }
        finally
        {
            Volatile.Write(ref _scheduledCleanRunning, 0);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ThrowIfDisposed() =>
        ObjectDisposedException.ThrowIf(_disposed != 0, this);

    private static bool HasElapsed(
        TimeSpan timeout,
        DateTimeOffset start,
        DateTimeOffset now) =>
        timeout != Timeout.InfiniteTimeSpan && now - start >= timeout;

    private static void ValidateOptions(SqlPoolOptions options)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaximumSize);

        if (options.MaximumWaitQueueSize < -1)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                options.MaximumWaitQueueSize,
                "MaximumWaitQueueSize must be -1 or greater.");
        }

        if (options.AcquisitionTimeout != Timeout.InfiniteTimeSpan &&
            !IsTimerDuration(options.AcquisitionTimeout))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                options.AcquisitionTimeout,
                "AcquisitionTimeout must be between 1 ms and 4,294,967,294 ms, " +
                "or Timeout.InfiniteTimeSpan.");
        }

        ValidateExpiration(options, options.IdleTimeout, nameof(SqlPoolOptions.IdleTimeout));
        ValidateExpiration(
            options,
            options.MaximumLifetime,
            nameof(SqlPoolOptions.MaximumLifetime));

        if (options.CleanerPeriod != Timeout.InfiniteTimeSpan &&
            options.CleanerPeriod != TimeSpan.Zero &&
            !IsTimerDuration(options.CleanerPeriod))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                options.CleanerPeriod,
                "CleanerPeriod must be zero or Timeout.InfiniteTimeSpan to disable cleanup, " +
                "or between 1 ms and 4,294,967,294 ms.");
        }
    }

    private static bool IsTimerDuration(TimeSpan value) =>
        value >= MinimumTimerDuration && value <= MaximumTimerDuration;

    private static void ValidateExpiration(SqlPoolOptions options, TimeSpan value, string name)
    {
        if (value != Timeout.InfiniteTimeSpan && value <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                value,
                $"{name} must be greater than zero, or Timeout.InfiniteTimeSpan.");
        }
    }

    private sealed class PooledConnection(
        TConnection connection,
        DateTimeOffset created)
    {
        internal TConnection Connection { get; } = connection;

        internal DateTimeOffset Created { get; } = created;

        internal DateTimeOffset LastUsed { get; set; } = created;
    }

    private sealed class PoolWaiter : IValueTaskSource<PooledConnection>
    {
        private static readonly ConcurrentQueue<PoolWaiter> s_pool = new();
        private const int MaxPoolSize = 512;
        private static int s_poolCount;
        private static readonly Action<object?> s_cancel =
            static state => ((PoolWaiter)state!).Cancel();

        private const int CallerOwner = 1;
        private const int QueueOwner = 2;

        private ManualResetValueTaskSourceCore<PooledConnection> _core;
        private SqlConnectionPool<TConnection>? _pool;
        private PooledConnection? _granted;
        private CancellationToken _cancellationToken;
        private CancellationTokenRegistration _registration;
        private long _deadlineTicks;
        private int _status; // 0 = pending, 1 = granted, 2 = failed/canceled/timed out
        private int _owners;

        private PoolWaiter()
        {
            _core.RunContinuationsAsynchronously = true;
        }

        internal PoolWaiter? Previous;

        internal PoolWaiter? Next;

        internal bool InQueue;

        internal long DeadlineTicks => _deadlineTicks;

        internal CancellationToken CancellationToken => _cancellationToken;

        internal bool IsCompleted => Volatile.Read(ref _status) != 0;

        internal ValueTask<PooledConnection> Task => new(this, _core.Version);

        internal static PoolWaiter Rent(
            SqlConnectionPool<TConnection> pool,
            long deadlineTicks,
            CancellationToken cancellationToken)
        {
            if (s_pool.TryDequeue(out var waiter))
            {
                Interlocked.Decrement(ref s_poolCount);
            }
            else
            {
                waiter = new PoolWaiter();
            }

            waiter.Initialize(pool, deadlineTicks, cancellationToken);
            return waiter;
        }

        private void Initialize(
            SqlConnectionPool<TConnection> pool,
            long deadlineTicks,
            CancellationToken cancellationToken)
        {
            _core.Reset();
            _pool = pool;
            _granted = null;
            _deadlineTicks = deadlineTicks;
            _cancellationToken = cancellationToken;
            _registration = default;
            Previous = null;
            Next = null;
            InQueue = false;
            Volatile.Write(ref _status, 0);
            Volatile.Write(ref _owners, CallerOwner | QueueOwner);
        }

        // Must be called under _idleGate after the waiter is enqueued so an inline cancellation
        // callback always observes the enqueued waiter and removes it symmetrically.
        internal void ArmCancellation()
        {
            var token = _cancellationToken;
            if (token.CanBeCanceled)
            {
                _registration = token.UnsafeRegister(s_cancel, this);
            }
        }

        internal bool TryGrant(PooledConnection? connection)
        {
            if (Interlocked.CompareExchange(ref _status, 1, 0) != 0)
            {
                return false;
            }

            _granted = connection;
            _registration.Dispose();
            _registration = default;
            if (connection is not null)
            {
                _cancellationToken = default;
            }

            return true;
        }

        internal void CompleteGrantedAndReleaseQueue()
        {
            var connection = _granted!;
            _granted = null;
            _core.SetResult(connection);
            Release(QueueOwner);
        }

        internal void CompleteDeferredAndReleaseQueue(PooledConnection connection)
        {
            _core.SetResult(connection);
            Release(QueueOwner);
        }

        internal void CompleteDeferredExceptionAndReleaseQueue(Exception exception)
        {
            _core.SetException(exception);
            Release(QueueOwner);
        }

        internal bool TryFailForTimeout()
        {
            if (Interlocked.CompareExchange(ref _status, 2, 0) != 0)
            {
                return false;
            }

            _registration.Dispose();
            _registration = default;
            _cancellationToken = default;
            return true;
        }

        internal void CompleteTimeoutAndReleaseQueue(TimeoutException exception)
        {
            _core.SetException(exception);
            Release(QueueOwner);
        }

        internal void FailAndReleaseQueue(Exception exception)
        {
            if (Interlocked.CompareExchange(ref _status, 2, 0) == 0)
            {
                _registration.Dispose();
                _registration = default;
                _cancellationToken = default;
                _core.SetException(exception);
            }

            Release(QueueOwner);
        }

        internal void ReleaseQueue() => Release(QueueOwner);

        private void Cancel()
        {
            if (Interlocked.CompareExchange(ref _status, 2, 0) != 0)
            {
                return;
            }

            var token = _cancellationToken;
            _cancellationToken = default;
            _pool?.OnWaiterCanceled(this);
            _registration.Dispose();
            _registration = default;
            _core.SetException(new OperationCanceledException(token));
        }

        public PooledConnection GetResult(short token)
        {
            try
            {
                return _core.GetResult(token);
            }
            finally
            {
                _registration.Dispose();
                _registration = default;
                Release(CallerOwner);
            }
        }

        public ValueTaskSourceStatus GetStatus(short token) => _core.GetStatus(token);

        public void OnCompleted(
            Action<object?> continuation,
            object? state,
            short token,
            ValueTaskSourceOnCompletedFlags flags) =>
            _core.OnCompleted(continuation, state, token, flags);

        private void Release(int owner)
        {
            if (Interlocked.And(ref _owners, ~owner) != owner)
            {
                return;
            }

            _pool = null;
            _granted = null;
            _cancellationToken = default;
            _registration = default;
            Previous = null;
            Next = null;
            InQueue = false;
            if (Interlocked.Increment(ref s_poolCount) <= MaxPoolSize)
            {
                s_pool.Enqueue(this);
            }
            else
            {
                Interlocked.Decrement(ref s_poolCount);
            }
        }
    }

    private class PooledRowReader(
        SqlConnectionPool<TConnection> pool,
        PooledConnection pooled,
        ISqlRowReader inner) : ISqlRowReader, ISqlDelegatedRowReader
    {
        private SqlConnectionPool<TConnection>? _pool = pool;
        private PooledConnection? _pooled = pooled;
        private readonly ISqlRowReader _inner = inner;
        private int _disposed;

        protected ISqlRowReader Inner => _inner;

        ISqlRowReader ISqlDelegatedRowReader.InnerReader => _inner;

        public IReadOnlyList<SqlColumn> Columns => _inner.Columns;

        public int FieldCount => _inner.FieldCount;

        public ValueTask<bool> ReadAsync(CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(cancellationToken);

        public bool IsNull(int ordinal) => _inner.IsNull(ordinal);

        public int GetOrdinal(string name) => _inner.GetOrdinal(name);

        public T Get<T>(int ordinal) => _inner.Get<T>(ordinal);

        public TElement[]? GetArray<TElement>(int ordinal) => _inner.GetArray<TElement>(ordinal);

        public bool GetBoolean(int ordinal) => _inner.GetBoolean(ordinal);

        public short GetInt16(int ordinal) => _inner.GetInt16(ordinal);

        public int GetInt32(int ordinal) => _inner.GetInt32(ordinal);

        public long GetInt64(int ordinal) => _inner.GetInt64(ordinal);

        public float GetFloat(int ordinal) => _inner.GetFloat(ordinal);

        public double GetDouble(int ordinal) => _inner.GetDouble(ordinal);

        public decimal GetDecimal(int ordinal) => _inner.GetDecimal(ordinal);

        public string GetString(int ordinal) => _inner.GetString(ordinal);

        public Guid GetGuid(int ordinal) => _inner.GetGuid(ordinal);

        public DateOnly GetDateOnly(int ordinal) => _inner.GetDateOnly(ordinal);

        public TimeOnly GetTimeOnly(int ordinal) => _inner.GetTimeOnly(ordinal);

        public DateTime GetDateTime(int ordinal) => _inner.GetDateTime(ordinal);

        public DateTimeOffset GetDateTimeOffset(int ordinal) => _inner.GetDateTimeOffset(ordinal);

        public byte[] GetBytes(int ordinal) => _inner.GetBytes(ordinal);

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return ValueTask.CompletedTask;
            }

            var owner = _pool;
            var rented = _pooled;
            _pool = null;
            _pooled = null;
            ValueTask innerDispose;
            try
            {
                innerDispose = _inner.DisposeAsync();
            }
            catch (Exception exception)
            {
                return FinishDisposeAfterThrowAsync(ExceptionDispatchInfo.Capture(exception), owner, rented);
            }

            if (innerDispose.IsCompletedSuccessfully)
            {
                try
                {
                    innerDispose.GetAwaiter().GetResult();
                }
                catch (Exception exception)
                {
                    return FinishDisposeAfterThrowAsync(ExceptionDispatchInfo.Capture(exception), owner, rented);
                }

                return owner is not null && rented is not null
                    ? owner.ReturnFastOrAsync(rented)
                    : ValueTask.CompletedTask;
            }

            return FinishDisposeAsync(innerDispose, owner, rented);
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
        private static async ValueTask FinishDisposeAsync(
            ValueTask innerDispose,
            SqlConnectionPool<TConnection>? owner,
            PooledConnection? rented)
        {
            try
            {
                await innerDispose.ConfigureAwait(false);
            }
            finally
            {
                if (owner is not null && rented is not null)
                {
                    var returning = owner.ReturnFastOrAsync(rented);
                    if (!returning.IsCompletedSuccessfully)
                    {
                        await returning.ConfigureAwait(false);
                    }
                }
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
        private static async ValueTask FinishDisposeAfterThrowAsync(
            ExceptionDispatchInfo error,
            SqlConnectionPool<TConnection>? owner,
            PooledConnection? rented)
        {
            if (owner is not null && rented is not null)
            {
                var returning = owner.ReturnFastOrAsync(rented);
                if (!returning.IsCompletedSuccessfully)
                {
                    await returning.ConfigureAwait(false);
                }
            }

            error.Throw();
        }
    }

    private sealed class PooledResultReader(
        SqlConnectionPool<TConnection> pool,
        PooledConnection pooled,
        ISqlRowReader inner) :
        PooledRowReader(pool, pooled, inner),
        ISqlResultBoundaryReader,
        ISqlRecordsAffectedReader
    {
        int ISqlRecordsAffectedReader.RecordsAffected =>
            ((ISqlRecordsAffectedReader)Inner).RecordsAffected;

        public ValueTask<bool> InitializeAsync(CancellationToken cancellationToken = default) =>
            ((ISqlResultBoundaryReader)Inner).InitializeAsync(cancellationToken);

        public ValueTask<bool> NextResultAsync(CancellationToken cancellationToken = default) =>
            ((ISqlResultBoundaryReader)Inner).NextResultAsync(cancellationToken);
    }

    private sealed class Lease : ISqlConnection, ISqlResultReaderConnection
    {
        private SqlConnectionPool<TConnection>? _pool;
        private PooledConnection? _pooled;
        private int _children;
        private bool _disposeRequested;
        private bool _returned;

        internal Lease(
            SqlConnectionPool<TConnection> pool,
            PooledConnection pooled)
        {
            _pool = pool;
            _pooled = pooled;
        }

        private TConnection Connection
        {
            get
            {
                lock (this)
                {
                    ThrowIfUnavailable();
                    return _pooled!.Connection;
                }
            }
        }

        public bool IsSecure => Connection.IsSecure;

        public DatabaseMetadata DatabaseMetadata => Connection.DatabaseMetadata;

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        public async ValueTask<SqlRowSet> QueryAsync(
            string sql,
            CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                return await connection.QueryAsync(sql, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                var ending = EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        public async ValueTask<SqlRowSet> QueryAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                return await connection.QueryAsync(sql, parameters, cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                var ending = EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        public async ValueTask<SqlCommandResult> ExecuteAsync(
            string sql,
            CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                return await connection.ExecuteAsync(sql, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                var ending = EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        public async ValueTask<SqlCommandResult> ExecuteAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                return await connection.ExecuteAsync(sql, parameters, cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                var ending = EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }
            }
        }

        public async IAsyncEnumerable<SqlRow> StreamAsync(
            string sql,
            SqlParameters parameters = default,
            int fetchSize = 50,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                await foreach (var row in connection.StreamAsync(
                                   sql,
                                   parameters,
                                   fetchSize,
                                   cancellationToken).ConfigureAwait(false))
                {
                    yield return row;
                }
            }
            finally
            {
                var ending = EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }
            }
        }

        public async ValueTask<ISqlPreparedStatement> PrepareAsync(
            string sql,
            CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                var statement =
                    await connection.PrepareAsync(sql, cancellationToken).ConfigureAwait(false);
                return new LeasePreparedStatement(this, statement);
            }
            catch
            {
                await EndChildFastOrAsync().ConfigureAwait(false);
                throw;
            }
        }

        public ValueTask<ISqlRowReader> ExecuteReaderAsync(
            string sql,
            SqlParameters parameters = default,
            CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                var readerTask = connection.ExecuteReaderAsync(sql, parameters, cancellationToken);
                if (readerTask.IsCompletedSuccessfully)
                {
                    return new ValueTask<ISqlRowReader>(new LeaseRowReader(this, readerTask.Result));
                }

                return FinishLeaseExecuteReaderAsync(readerTask);
            }
            catch (Exception exception)
            {
                return EndChildAndRethrowReaderAsync(ExceptionDispatchInfo.Capture(exception));
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        private async ValueTask<ISqlRowReader> FinishLeaseExecuteReaderAsync(
            ValueTask<ISqlRowReader> readerTask)
        {
            try
            {
                var reader = await readerTask.ConfigureAwait(false);
                return new LeaseRowReader(this, reader);
            }
            catch
            {
                var ending = EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }

                throw;
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        private async ValueTask<ISqlRowReader> EndChildAndRethrowReaderAsync(
            ExceptionDispatchInfo error)
        {
            var ending = EndChildFastOrAsync();
            if (!ending.IsCompletedSuccessfully)
            {
                await ending.ConfigureAwait(false);
            }

            error.Throw();
            throw null!;
        }

        ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken) =>
            ExecuteResultReaderCoreAsync(sql, parameters, parameterNames: null, cancellationToken);

        ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
            string sql,
            SqlParameters parameters,
            string[]? parameterNames,
            CancellationToken cancellationToken) =>
            ExecuteResultReaderCoreAsync(sql, parameters, parameterNames, cancellationToken);

        private ValueTask<ISqlRowReader> ExecuteResultReaderCoreAsync(
            string sql,
            SqlParameters parameters,
            string[]? parameterNames,
            CancellationToken cancellationToken)
        {
            var connection = BeginChild();
            try
            {
                if (connection is not ISqlResultReaderConnection resultConnection)
                {
                    throw new NotSupportedException("The pooled provider does not support result boundaries.");
                }

                var readerTask = parameterNames is null
                    ? resultConnection.ExecuteResultReaderAsync(sql, parameters, cancellationToken)
                    : resultConnection.ExecuteResultReaderAsync(sql, parameters, parameterNames, cancellationToken);
                if (readerTask.IsCompletedSuccessfully)
                {
                    var reader = readerTask.Result;
                    if (reader is ISqlResultBoundaryReader && reader is ISqlRecordsAffectedReader)
                    {
                        return new ValueTask<ISqlRowReader>(new LeaseResultReader(this, reader));
                    }

                    return FinishInvalidLeaseResultReaderAsync(reader);
                }

                return FinishLeaseExecuteResultReaderAsync(readerTask);
            }
            catch (Exception exception)
            {
                return EndChildAndRethrowReaderAsync(ExceptionDispatchInfo.Capture(exception));
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        private async ValueTask<ISqlRowReader> FinishLeaseExecuteResultReaderAsync(
            ValueTask<ISqlRowReader> readerTask)
        {
            try
            {
                var reader = await readerTask.ConfigureAwait(false);
                return await WrapResultReaderAsync(this, reader).ConfigureAwait(false);
            }
            catch
            {
                var ending = EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }

                throw;
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        private async ValueTask<ISqlRowReader> FinishInvalidLeaseResultReaderAsync(ISqlRowReader reader)
        {
            try
            {
                await reader.DisposeAsync().ConfigureAwait(false);
                throw new NotSupportedException("The provider did not return a result-preserving reader.");
            }
            catch
            {
                var ending = EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }

                throw;
            }
        }

        public async ValueTask<ISqlTransaction> BeginTransactionAsync(
            CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                var transaction =
                    await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
                return new LeaseTransaction(this, transaction);
            }
            catch
            {
                await EndChildFastOrAsync().ConfigureAwait(false);
                throw;
            }
        }

        public ValueTask DisposeAsync()
        {
            (SqlConnectionPool<TConnection>? Pool, PooledConnection? Pooled) target;
            lock (this)
            {
                if (_disposeRequested)
                {
                    return ValueTask.CompletedTask;
                }

                _disposeRequested = true;
                target = DetachIfReady();
            }

            return ReturnTargetFastOrAsync(target);
        }

        private TConnection BeginChild()
        {
            lock (this)
            {
                ThrowIfUnavailable();
                _children++;
                return _pooled!.Connection;
            }
        }

        private void PinChild()
        {
            lock (this)
            {
                ObjectDisposedException.ThrowIf(_returned || _pooled is null, this);
                _children++;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private ValueTask EndChildFastOrAsync()
        {
            (SqlConnectionPool<TConnection>? Pool, PooledConnection? Pooled) target;
            lock (this)
            {
                if (_children <= 0)
                {
                    throw new InvalidOperationException("The pool lease child count is corrupt.");
                }

                _children--;
                target = DetachIfReady();
            }

            return ReturnTargetFastOrAsync(target);
        }

        private void ThrowIfUnavailable()
        {
            ObjectDisposedException.ThrowIf(
                _disposeRequested || _returned || _pooled is null,
                this);
        }

        private (SqlConnectionPool<TConnection>? Pool, PooledConnection? Pooled) DetachIfReady()
        {
            if (!_disposeRequested || _children != 0 || _returned)
            {
                return default;
            }

            _returned = true;
            var pool = _pool;
            var pooled = _pooled;
            _pool = null;
            _pooled = null;
            return (pool, pooled);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static ValueTask ReturnTargetFastOrAsync(
            (SqlConnectionPool<TConnection>? Pool, PooledConnection? Pooled) target) =>
            target.Pool is not null && target.Pooled is not null
                ? target.Pool.ReturnFastOrAsync(target.Pooled)
                : ValueTask.CompletedTask;

        private sealed class LeasePreparedStatement : ISqlPreparedStatement, ISqlResultPreparedStatement
        {
            private readonly Lease _lease;
            private readonly ISqlPreparedStatement _inner;
            private int _disposed;

            internal LeasePreparedStatement(Lease lease, ISqlPreparedStatement inner)
            {
                _lease = lease;
                _inner = inner;
            }

            public string Sql => _inner.Sql;

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
            public async ValueTask<SqlRowSet> QueryAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default)
            {
                ThrowIfDisposed();
                _lease.PinChild();
                try
                {
                    ThrowIfDisposed();
                    return await _inner.QueryAsync(parameters, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    var ending = _lease.EndChildFastOrAsync();
                    if (!ending.IsCompletedSuccessfully)
                    {
                        await ending.ConfigureAwait(false);
                    }
                }
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
            public async ValueTask<TState> CollectAsync<TState>(
                TState state,
                Action<TState, SqlRow> collector,
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default)
            {
                ThrowIfDisposed();
                _lease.PinChild();
                try
                {
                    ThrowIfDisposed();
                    return await _inner.CollectAsync(state, collector, parameters, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    var ending = _lease.EndChildFastOrAsync();
                    if (!ending.IsCompletedSuccessfully)
                    {
                        await ending.ConfigureAwait(false);
                    }
                }
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
            public async ValueTask<SqlCommandResult> ExecuteAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default)
            {
                ThrowIfDisposed();
                _lease.PinChild();
                try
                {
                    ThrowIfDisposed();
                    return await _inner.ExecuteAsync(parameters, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    var ending = _lease.EndChildFastOrAsync();
                    if (!ending.IsCompletedSuccessfully)
                    {
                        await ending.ConfigureAwait(false);
                    }
                }
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
            public async ValueTask<IReadOnlyList<SqlCommandResult>> ExecuteBatchAsync(
                IReadOnlyList<SqlParameters> batch,
                CancellationToken cancellationToken = default)
            {
                ThrowIfDisposed();
                _lease.PinChild();
                try
                {
                    ThrowIfDisposed();
                    return await _inner.ExecuteBatchAsync(batch, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    var ending = _lease.EndChildFastOrAsync();
                    if (!ending.IsCompletedSuccessfully)
                    {
                        await ending.ConfigureAwait(false);
                    }
                }
            }

            public async ValueTask<ISqlCursor> OpenCursorAsync(
                SqlParameters parameters = default,
                int fetchSize = 50,
                CancellationToken cancellationToken = default)
            {
                ThrowIfDisposed();
                _lease.PinChild();
                try
                {
                    ThrowIfDisposed();
                    var cursor = await _inner.OpenCursorAsync(
                      parameters,
                      fetchSize,
                      cancellationToken).ConfigureAwait(false);
                    return new LeaseCursor(_lease, cursor);
                }
                catch
                {
                    await _lease.EndChildFastOrAsync().ConfigureAwait(false);
                    throw;
                }
            }

            public async ValueTask<ISqlRowReader> ExecuteReaderAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default)
            {
                ThrowIfDisposed();
                _lease.PinChild();
                try
                {
                    ThrowIfDisposed();
                    var reader = await _inner.ExecuteReaderAsync(
                      parameters,
                      cancellationToken).ConfigureAwait(false);
                    return new LeaseRowReader(_lease, reader);
                }
                catch
                {
                    await _lease.EndChildFastOrAsync().ConfigureAwait(false);
                    throw;
                }
            }

            ValueTask<ISqlRowReader> ISqlResultPreparedStatement.ExecuteResultReaderAsync(
                SqlParameters parameters,
                CancellationToken cancellationToken) =>
                ExecuteResultReaderCoreAsync(parameters, parameterNames: null, cancellationToken);

            ValueTask<ISqlRowReader> ISqlResultPreparedStatement.ExecuteResultReaderAsync(
                SqlParameters parameters,
                string[]? parameterNames,
                CancellationToken cancellationToken) =>
                ExecuteResultReaderCoreAsync(parameters, parameterNames, cancellationToken);

            private async ValueTask<ISqlRowReader> ExecuteResultReaderCoreAsync(
                SqlParameters parameters,
                string[]? parameterNames,
                CancellationToken cancellationToken)
            {
                ThrowIfDisposed();
                _lease.PinChild();
                try
                {
                    ThrowIfDisposed();
                    if (_inner is not ISqlResultPreparedStatement resultStatement)
                    {
                        throw new NotSupportedException("The pooled provider statement does not support result boundaries.");
                    }

                    var reader = parameterNames is null
                        ? await resultStatement
                            .ExecuteResultReaderAsync(parameters, cancellationToken)
                            .ConfigureAwait(false)
                        : await resultStatement
                            .ExecuteResultReaderAsync(parameters, parameterNames, cancellationToken)
                            .ConfigureAwait(false);
                    return await WrapResultReaderAsync(_lease, reader).ConfigureAwait(false);
                }
                catch
                {
                    await _lease.EndChildFastOrAsync().ConfigureAwait(false);
                    throw;
                }
            }

            public async IAsyncEnumerable<SqlRow> StreamAsync(
                SqlParameters parameters = default,
                int fetchSize = 50,
                [EnumeratorCancellation] CancellationToken cancellationToken = default)
            {
                ThrowIfDisposed();
                _lease.PinChild();
                try
                {
                    ThrowIfDisposed();
                    await foreach (var row in _inner.StreamAsync(
                                     parameters,
                                     fetchSize,
                                     cancellationToken).ConfigureAwait(false))
                    {
                        yield return row;
                    }
                }
                finally
                {
                    var ending = _lease.EndChildFastOrAsync();
                    if (!ending.IsCompletedSuccessfully)
                    {
                        await ending.ConfigureAwait(false);
                    }
                }
            }

            private void ThrowIfDisposed() =>
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            public ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                {
                    return ValueTask.CompletedTask;
                }

                ValueTask innerDispose;
                try
                {
                    innerDispose = _inner.DisposeAsync();
                }
                catch (Exception exception)
                {
                    return FinishDisposeAfterThrowAsync(_lease, ExceptionDispatchInfo.Capture(exception));
                }

                if (innerDispose.IsCompletedSuccessfully)
                {
                    try
                    {
                        innerDispose.GetAwaiter().GetResult();
                    }
                    catch (Exception exception)
                    {
                        return FinishDisposeAfterThrowAsync(_lease, ExceptionDispatchInfo.Capture(exception));
                    }

                    return _lease.EndChildFastOrAsync();
                }

                return FinishDisposeAsync(_lease, innerDispose);
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
            private static async ValueTask FinishDisposeAsync(Lease lease, ValueTask innerDispose)
            {
                try
                {
                    await innerDispose.ConfigureAwait(false);
                }
                finally
                {
                    var ending = lease.EndChildFastOrAsync();
                    if (!ending.IsCompletedSuccessfully)
                    {
                        await ending.ConfigureAwait(false);
                    }
                }
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
            private static async ValueTask FinishDisposeAfterThrowAsync(
                Lease lease,
                ExceptionDispatchInfo error)
            {
                var ending = lease.EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }

                error.Throw();
            }
        }

        private static ValueTask<ISqlRowReader> WrapResultReaderAsync(Lease lease, ISqlRowReader reader)
        {
            if (reader is ISqlResultBoundaryReader && reader is ISqlRecordsAffectedReader)
            {
                return new ValueTask<ISqlRowReader>(new LeaseResultReader(lease, reader));
            }

            return DisposeInvalidResultReaderAsync(reader);
        }

        private static async ValueTask<ISqlRowReader> DisposeInvalidResultReaderAsync(ISqlRowReader reader)
        {
            await reader.DisposeAsync().ConfigureAwait(false);
            throw new NotSupportedException("The provider did not return a result-preserving reader.");
        }

        private sealed class LeaseResultReader(Lease lease, ISqlRowReader inner) :
            LeaseRowReader(lease, inner),
            ISqlResultBoundaryReader,
            ISqlRecordsAffectedReader
        {
            int ISqlRecordsAffectedReader.RecordsAffected =>
                ((ISqlRecordsAffectedReader)Inner).RecordsAffected;

            public ValueTask<bool> InitializeAsync(CancellationToken cancellationToken = default) =>
                ((ISqlResultBoundaryReader)Inner).InitializeAsync(cancellationToken);

            public ValueTask<bool> NextResultAsync(CancellationToken cancellationToken = default) =>
                ((ISqlResultBoundaryReader)Inner).NextResultAsync(cancellationToken);
        }

        private class LeaseRowReader : ISqlRowReader, ISqlDelegatedRowReader
        {
            private readonly Lease _lease;
            private readonly ISqlRowReader _inner;
            private int _disposed;

            internal LeaseRowReader(Lease lease, ISqlRowReader inner)
            {
                _lease = lease;
                _inner = inner;
            }

            public IReadOnlyList<SqlColumn> Columns => _inner.Columns;

            protected ISqlRowReader Inner => _inner;

            ISqlRowReader ISqlDelegatedRowReader.InnerReader => _inner;

            public int FieldCount => _inner.FieldCount;

            public ValueTask<bool> ReadAsync(
                CancellationToken cancellationToken = default) =>
              _inner.ReadAsync(cancellationToken);

            public bool IsNull(int ordinal) => _inner.IsNull(ordinal);

            public int GetOrdinal(string name) => _inner.GetOrdinal(name);

            public T Get<T>(int ordinal) => _inner.Get<T>(ordinal);

            public TElement[]? GetArray<TElement>(int ordinal) =>
                _inner.GetArray<TElement>(ordinal);

            public bool GetBoolean(int ordinal) => _inner.GetBoolean(ordinal);

            public short GetInt16(int ordinal) => _inner.GetInt16(ordinal);

            public int GetInt32(int ordinal) => _inner.GetInt32(ordinal);

            public long GetInt64(int ordinal) => _inner.GetInt64(ordinal);

            public float GetFloat(int ordinal) => _inner.GetFloat(ordinal);

            public double GetDouble(int ordinal) => _inner.GetDouble(ordinal);

            public decimal GetDecimal(int ordinal) => _inner.GetDecimal(ordinal);

            public string GetString(int ordinal) => _inner.GetString(ordinal);

            public Guid GetGuid(int ordinal) => _inner.GetGuid(ordinal);

            public DateOnly GetDateOnly(int ordinal) => _inner.GetDateOnly(ordinal);

            public TimeOnly GetTimeOnly(int ordinal) => _inner.GetTimeOnly(ordinal);

            public DateTime GetDateTime(int ordinal) => _inner.GetDateTime(ordinal);

            public DateTimeOffset GetDateTimeOffset(int ordinal) =>
              _inner.GetDateTimeOffset(ordinal);

            public byte[] GetBytes(int ordinal) => _inner.GetBytes(ordinal);

            public ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                {
                    return ValueTask.CompletedTask;
                }

                ValueTask innerDispose;
                try
                {
                    innerDispose = _inner.DisposeAsync();
                }
                catch (Exception exception)
                {
                    return FinishDisposeAfterThrowAsync(_lease, ExceptionDispatchInfo.Capture(exception));
                }

                if (innerDispose.IsCompletedSuccessfully)
                {
                    try
                    {
                        innerDispose.GetAwaiter().GetResult();
                    }
                    catch (Exception exception)
                    {
                        return FinishDisposeAfterThrowAsync(_lease, ExceptionDispatchInfo.Capture(exception));
                    }

                    return _lease.EndChildFastOrAsync();
                }

                return FinishDisposeAsync(_lease, innerDispose);
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
            private static async ValueTask FinishDisposeAsync(Lease lease, ValueTask innerDispose)
            {
                try
                {
                    await innerDispose.ConfigureAwait(false);
                }
                finally
                {
                    var ending = lease.EndChildFastOrAsync();
                    if (!ending.IsCompletedSuccessfully)
                    {
                        await ending.ConfigureAwait(false);
                    }
                }
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
            private static async ValueTask FinishDisposeAfterThrowAsync(
                Lease lease,
                ExceptionDispatchInfo error)
            {
                var ending = lease.EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }

                error.Throw();
            }
        }

        private sealed class LeaseCursor : ISqlCursor
        {
            private readonly Lease _lease;
            private readonly ISqlCursor _inner;
            private int _disposed;

            internal LeaseCursor(Lease lease, ISqlCursor inner)
            {
                _lease = lease;
                _inner = inner;
            }

            public bool HasMore => _inner.HasMore;

            public IReadOnlyList<SqlColumn> Columns => _inner.Columns;

            public ValueTask<SqlRowSet> ReadAsync(
                int count,
                CancellationToken cancellationToken = default) =>
              _inner.ReadAsync(count, cancellationToken);

            public ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                {
                    return ValueTask.CompletedTask;
                }

                ValueTask innerDispose;
                try
                {
                    innerDispose = _inner.DisposeAsync();
                }
                catch (Exception exception)
                {
                    return FinishDisposeAfterThrowAsync(_lease, ExceptionDispatchInfo.Capture(exception));
                }

                if (innerDispose.IsCompletedSuccessfully)
                {
                    try
                    {
                        innerDispose.GetAwaiter().GetResult();
                    }
                    catch (Exception exception)
                    {
                        return FinishDisposeAfterThrowAsync(_lease, ExceptionDispatchInfo.Capture(exception));
                    }

                    return _lease.EndChildFastOrAsync();
                }

                return FinishDisposeAsync(_lease, innerDispose);
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
            private static async ValueTask FinishDisposeAsync(Lease lease, ValueTask innerDispose)
            {
                try
                {
                    await innerDispose.ConfigureAwait(false);
                }
                finally
                {
                    var ending = lease.EndChildFastOrAsync();
                    if (!ending.IsCompletedSuccessfully)
                    {
                        await ending.ConfigureAwait(false);
                    }
                }
            }

            [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
            private static async ValueTask FinishDisposeAfterThrowAsync(
                Lease lease,
                ExceptionDispatchInfo error)
            {
                var ending = lease.EndChildFastOrAsync();
                if (!ending.IsCompletedSuccessfully)
                {
                    await ending.ConfigureAwait(false);
                }

                error.Throw();
            }
        }

        private sealed class LeaseTransaction : ISqlTransaction
        {
            private readonly Lease _lease;
            private readonly ISqlTransaction _inner;
            private int _released;

            internal LeaseTransaction(Lease lease, ISqlTransaction inner)
            {
                _lease = lease;
                _inner = inner;
            }

            public bool IsCompleted => _inner.IsCompleted;

            public async ValueTask CommitAsync(
                CancellationToken cancellationToken = default)
            {
                await _inner.CommitAsync(cancellationToken).ConfigureAwait(false);
                await ReleaseAsync().ConfigureAwait(false);
            }

            public async ValueTask RollbackAsync(
                CancellationToken cancellationToken = default)
            {
                await _inner.RollbackAsync(cancellationToken).ConfigureAwait(false);
                await ReleaseAsync().ConfigureAwait(false);
            }

            public async ValueTask DisposeAsync()
            {
                try
                {
                    await _inner.DisposeAsync().ConfigureAwait(false);
                }
                finally
                {
                    await ReleaseAsync().ConfigureAwait(false);
                }
            }

            private ValueTask ReleaseAsync() =>
                Interlocked.Exchange(ref _released, 1) == 0
                    ? _lease.EndChildFastOrAsync()
                    : ValueTask.CompletedTask;
        }
    }
}
