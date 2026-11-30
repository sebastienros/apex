using System.Runtime.CompilerServices;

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
    private readonly Stack<PooledConnection> _idle = new();
    private readonly SemaphoreSlim _slots;
    private readonly CancellationTokenSource _disposeCancellation = new();
    private readonly SqlPoolOptions _options;
    private readonly SqlConnectionFactory<TConnection> _connectionFactory;
    private readonly SqlConnectionReusePredicate<TConnection> _reusePredicate;
    private readonly TimeProvider _timeProvider;
    private readonly ITimer? _cleaner;
    private readonly bool _tracksExpiration;
    private int _size;
    private int _waiters;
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
        _slots = new SemaphoreSlim(options.MaximumSize, options.MaximumSize);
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
        if (TryRentFast(cancellationToken, out var fastPooled, out var slotAcquired, out var staleCandidate))
        {
            return new ValueTask<ISqlConnection>(new Lease(this, fastPooled!));
        }

        return AwaitLeaseAsync(RentSlowAsync(slotAcquired, staleCandidate, cancellationToken));
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlConnection> AwaitLeaseAsync(ValueTask<PooledConnection> rent) =>
        new Lease(this, await rent.ConfigureAwait(false));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool TryRentFast(
        CancellationToken cancellationToken,
        out PooledConnection? pooled,
        out bool slotAcquired,
        out PooledConnection? staleCandidate)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        if (_slots.Wait(0))
        {
            try
            {
                ThrowIfDisposed();
                if (TryTakeIdle(out var candidate))
                {
                    if (IsReusable(candidate!, GetExpirationNow()))
                    {
                        pooled = candidate!;
                        slotAcquired = true;
                        staleCandidate = null;
                        return true;
                    }

                    pooled = null;
                    slotAcquired = true;
                    staleCandidate = candidate;
                    return false;
                }

                pooled = null;
                slotAcquired = true;
                staleCandidate = null;
                return false;
            }
            catch
            {
                _slots.Release();
                throw;
            }
        }

        pooled = null;
        slotAcquired = false;
        staleCandidate = null;
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<PooledConnection> RentAsync(CancellationToken cancellationToken) =>
        TryRentFast(cancellationToken, out var pooled, out var slotAcquired, out var staleCandidate)
            ? new ValueTask<PooledConnection>(pooled!)
            : RentSlowAsync(slotAcquired, staleCandidate, cancellationToken);

    // Takes a slot and a physical connection. The caller owns both until it passes the
    // connection to ReturnFastOrAsync, which releases the slot.
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<PooledConnection> RentSlowAsync(
        bool slotAcquired,
        PooledConnection? staleCandidate,
        CancellationToken cancellationToken)
    {
        if (!slotAcquired)
        {
            ThrowIfDisposed();
            await AcquireSlotAsync(cancellationToken).ConfigureAwait(false);
        }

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
                if (IsReusable(pooled, GetExpirationNow()))
                {
                    return pooled;
                }

                await DisposeConnectionQuietlyAsync(pooled.Connection).ConfigureAwait(false);
            }

            using CancellationTokenSource factoryCancellation =
              CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                _disposeCancellation.Token);
            var connection =
                await _connectionFactory(factoryCancellation.Token).ConfigureAwait(false);
            Interlocked.Increment(ref _size);
            if (_disposed != 0)
            {
                await DisposeConnectionAsync(connection).ConfigureAwait(false);
                throw new ObjectDisposedException(GetType().Name);
            }

            return new PooledConnection(connection, GetExpirationNow());
        }
        catch
        {
            _slots.Release();
            throw;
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

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<ISqlRowReader> ExecuteReaderAsync(
        string sql,
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        var pooled = await RentAsync(cancellationToken).ConfigureAwait(false);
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
    async ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        var pooled = await RentAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (pooled.Connection is not ISqlResultReaderConnection resultConnection)
            {
                throw new NotSupportedException("The pooled provider does not support result boundaries.");
            }

            var reader = await resultConnection
                .ExecuteResultReaderAsync(sql, parameters, cancellationToken)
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

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _disposeCancellation.CancelAsync().ConfigureAwait(false);
        if (_cleaner is not null)
        {
            await _cleaner.DisposeAsync().ConfigureAwait(false);
        }

        List<PooledConnection> idle;
        lock (_idleGate)
        {
            idle = [.. _idle];
            _idle.Clear();
        }

        try
        {
            await DisposeConnectionsAsync(idle).ConfigureAwait(false);
        }
        finally
        {
            _disposeCancellation.Dispose();
        }
    }

    internal async Task CleanAsync()
    {
        List<PooledConnection> expired = [];
        lock (_idleGate)
        {
            if (_disposed != 0)
            {
                return;
            }

            if (_idle.Count == 0)
            {
                return;
            }

            List<PooledConnection> reusable = new(_idle.Count);
            var now = GetExpirationNow();
            while (_idle.TryPop(out var pooled))
            {
                if (IsReusable(pooled, now))
                {
                    reusable.Add(pooled);
                }
                else
                {
                    expired.Add(pooled);
                }
            }

            // Popping reversed the stack; push back from the coldest so the hottest connection
            // stays on top and idle pruning keeps its LIFO order.
            for (var i = reusable.Count - 1; i >= 0; i--)
            {
                _idle.Push(reusable[i]);
            }
        }

        await DisposeConnectionsAsync(expired).ConfigureAwait(false);
    }

    private async ValueTask DisposeConnectionsAsync(List<PooledConnection> connections)
    {
        List<Exception>? errors = null;
        if (connections.Count == 1)
        {
            try
            {
                await DisposeConnectionAsync(connections[0].Connection).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                errors = [exception];
            }
        }
        else if (connections.Count > 1)
        {
            var disposals = new Task[connections.Count];
            for (var index = 0; index < disposals.Length; index++)
            {
                disposals[index] = DisposeConnectionAsync(connections[index].Connection).AsTask();
            }

            foreach (var disposal in disposals)
            {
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
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(errors[0]).Throw();
            }

            throw new AggregateException(errors);
        }
    }

    private async ValueTask AcquireSlotAsync(CancellationToken cancellationToken)
    {
        if (_slots.Wait(0, cancellationToken))
        {
            return;
        }

        var waiters = Interlocked.Increment(ref _waiters);
        if (_options.MaximumWaitQueueSize >= 0 &&
            waiters > _options.MaximumWaitQueueSize)
        {
            Interlocked.Decrement(ref _waiters);
            throw new SqlClientException("The SQL pool wait queue is full.");
        }

        CancellationTokenSource? timeout = null;
        try
        {
            CancellationToken waitToken;
            if (_options.AcquisitionTimeout == Timeout.InfiniteTimeSpan &&
                !cancellationToken.CanBeCanceled)
            {
                // Only disposal can end the wait, so there is nothing to link.
                waitToken = _disposeCancellation.Token;
            }
            else
            {
                timeout = CancellationTokenSource.CreateLinkedTokenSource(
                    cancellationToken,
                    _disposeCancellation.Token);
                if (_options.AcquisitionTimeout != Timeout.InfiniteTimeSpan)
                {
                    timeout.CancelAfter(_options.AcquisitionTimeout);
                }

                waitToken = timeout.Token;
            }

            try
            {
                await _slots.WaitAsync(waitToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_disposeCancellation.IsCancellationRequested)
            {
                throw new ObjectDisposedException(GetType().Name);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException(
                    $"Timed out waiting {_options.AcquisitionTimeout} for a SQL connection.");
            }
        }
        finally
        {
            timeout?.Dispose();
            Interlocked.Decrement(ref _waiters);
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
            reusable = _disposed == 0 && IsReusable(pooled, now);
        }
        catch
        {
            if (_disposed == 0)
            {
                _slots.Release();
            }

            throw;
        }

        if (reusable)
        {
            var returned = false;
            lock (_idleGate)
            {
                if (_disposed == 0)
                {
                    _idle.Push(pooled);
                    returned = true;
                }
            }

            if (returned)
            {
                if (_disposed == 0)
                {
                    _slots.Release();
                }

                return ValueTask.CompletedTask;
            }
        }

        return ReturnSlowAsync(pooled);
    }

    private async ValueTask ReturnSlowAsync(PooledConnection pooled)
    {
        try
        {
            await DisposeConnectionAsync(pooled.Connection).ConfigureAwait(false);
        }
        finally
        {
            if (_disposed == 0)
            {
                _slots.Release();
            }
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

    private async ValueTask DisposeConnectionAsync(TConnection connection)
    {
        try
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _size);
        }
    }

    private async ValueTask DisposeConnectionQuietlyAsync(TConnection connection)
    {
        try
        {
            await DisposeConnectionAsync(connection).ConfigureAwait(false);
        }
        catch
        {
            // Evicting a stale idle connection must not fail an unrelated caller's acquisition.
        }
    }

    private void ScheduleClean()
    {
        var cleaning = CleanAsync();
        if (!cleaning.IsCompletedSuccessfully)
        {
            _ = ObserveCleaningAsync(cleaning);
        }
    }

    private static async Task ObserveCleaningAsync(Task cleaning)
    {
        try
        {
            await cleaning.ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Periodic cleanup cannot report failures to a caller.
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

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            var owner = _pool;
            var rented = _pooled;
            _pool = null;
            _pooled = null;
            try
            {
                await _inner.DisposeAsync().ConfigureAwait(false);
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

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        public async ValueTask<ISqlRowReader> ExecuteReaderAsync(
            string sql,
            SqlParameters parameters = default,
            CancellationToken cancellationToken = default)
        {
            var connection = BeginChild();
            try
            {
                var reader = await connection.ExecuteReaderAsync(
                  sql,
                  parameters,
                  cancellationToken).ConfigureAwait(false);
                return new LeaseRowReader(this, reader);
            }
            catch
            {
                await EndChildFastOrAsync().ConfigureAwait(false);
                throw;
            }
        }

        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
        async ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken)
        {
            var connection = BeginChild();
            try
            {
                if (connection is not ISqlResultReaderConnection resultConnection)
                {
                    throw new NotSupportedException("The pooled provider does not support result boundaries.");
                }

                var reader = await resultConnection.ExecuteResultReaderAsync(
                    sql,
                    parameters,
                    cancellationToken).ConfigureAwait(false);
                return await WrapResultReaderAsync(this, reader).ConfigureAwait(false);
            }
            catch
            {
                await EndChildFastOrAsync().ConfigureAwait(false);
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

            public ValueTask<SqlRowSet> QueryAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default) =>
              _inner.QueryAsync(parameters, cancellationToken);

            public ValueTask<TState> CollectAsync<TState>(
                TState state,
                Action<TState, SqlRow> collector,
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default) =>
              _inner.CollectAsync(state, collector, parameters, cancellationToken);

            public ValueTask<SqlCommandResult> ExecuteAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default) =>
              _inner.ExecuteAsync(parameters, cancellationToken);

            public ValueTask<IReadOnlyList<SqlCommandResult>> ExecuteBatchAsync(
                IReadOnlyList<SqlParameters> batch,
                CancellationToken cancellationToken = default) =>
              _inner.ExecuteBatchAsync(batch, cancellationToken);

            public async ValueTask<ISqlCursor> OpenCursorAsync(
                SqlParameters parameters = default,
                int fetchSize = 50,
                CancellationToken cancellationToken = default)
            {
                _lease.PinChild();
                try
                {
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
                _lease.PinChild();
                try
                {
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

            async ValueTask<ISqlRowReader> ISqlResultPreparedStatement.ExecuteResultReaderAsync(
                SqlParameters parameters,
                CancellationToken cancellationToken)
            {
                _lease.PinChild();
                try
                {
                    if (_inner is not ISqlResultPreparedStatement resultStatement)
                    {
                        throw new NotSupportedException("The pooled provider statement does not support result boundaries.");
                    }

                    var reader = await resultStatement.ExecuteResultReaderAsync(
                        parameters,
                        cancellationToken).ConfigureAwait(false);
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
                _lease.PinChild();
                try
                {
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

            public async ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                {
                    return;
                }

                try
                {
                    await _inner.DisposeAsync().ConfigureAwait(false);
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

            public async ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                {
                    return;
                }

                try
                {
                    await _inner.DisposeAsync().ConfigureAwait(false);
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

            public async ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                {
                    return;
                }

                try
                {
                    await _inner.DisposeAsync().ConfigureAwait(false);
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
