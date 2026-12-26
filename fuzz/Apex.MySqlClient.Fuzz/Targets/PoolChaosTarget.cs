using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Multi-task concurrent contention chaos fuzzer for <see cref="SqlConnectionPool{TConnection}"/>
/// and <see cref="BoundedOrderedCommandScheduler"/> over <see cref="MySqlConnection"/>.
/// Exercises small pools under simultaneous checkout contention, wait-queue saturation,
/// acquisition/idle/lifetime timers, mid-wait and mid-IO cancellation (<c>Disabled</c> &amp;
/// <c>KillQuery</c>), early lease disposal with pinned children (readers, cursors, prepared
/// statements, transactions), fatal wire faults, concurrent <c>CleanAsync</c>, and optional
/// concurrent <c>DisposeAsync</c>, enforcing strict 2s deadlock watchdogs, zero slot leaks,
/// zero pool poisoning / protocol desync, and clean pool disposal hygiene.
/// </summary>
internal static class PoolChaosTarget
{
    private static readonly int[][] s_chunkPatterns =
    [
        [4096],
        [7, 13, 3],
        [1, 5, 19],
        [64, 2],
    ];

    private static readonly string[] s_paramQueries =
    [
        "SELECT ? AS p0",
        "SELECT ? AS p1",
        "SELECT ? AS p2",
    ];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        var cfg0 = data[0];
        var cfg1 = data[1];
        var cfg2 = data[2];
        var scriptBytes = data[3..].ToArray();

        RunWithWatchdogAsync(cfg0, cfg1, cfg2, scriptBytes).GetAwaiter().GetResult();
    }

    private static async Task RunWithWatchdogAsync(byte cfg0, byte cfg1, byte cfg2, byte[] scriptBytes)
    {
        try
        {
            await RunChaosAsync(cfg0, cfg1, cfg2, scriptBytes)
                .WaitAsync(TimeSpan.FromSeconds(2))
                .ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new FuzzInvariantException(
                "POOL CHAOS DEADLOCK DETECTED: concurrent storm or cleanup exceeded 2s watchdog.",
                ex);
        }
    }

    private static async Task RunChaosAsync(byte cfg0, byte cfg1, byte cfg2, byte[] scriptBytes)
    {
        var maxPoolSize = 1 + (cfg0 % 3); // 1..3
        var workerCount = 2 + ((cfg0 >> 2) % 5); // 2..6
        var opsPerWorker = 3 + ((cfg0 >> 5) % 6); // 3..8

        var maxWaitQueue = (cfg1 & 0x07) switch
        {
            0 => -1, // unlimited
            1 => 0,
            2 => 1,
            3 => 2,
            4 => 3,
            5 => 4,
            _ => -1,
        };
        var enableAcqTimeout = (cfg1 & 0x08) != 0;
        var enableExpirations = (cfg1 & 0x10) != 0;
        var enableCleaner = enableExpirations && (cfg1 & 0x20) != 0;
        var pipeliningLimit = (cfg1 & 0x40) != 0 ? 4 : 1;
        var cachePrepared = (cfg1 & 0x80) != 0;

        var deprecateEof = (cfg2 & 0x01) != 0;
        var queryCancel = ((cfg2 >> 1) & 0x03) switch
        {
            0 => MySqlQueryCancellation.Disabled,
            1 or 2 => MySqlQueryCancellation.KillQuery,
            _ => MySqlQueryCancellation.CloseConnection,
        };
        var chunkPattern = s_chunkPatterns[(cfg2 >> 3) & 0x03];
        var yieldOnAsyncIo = (cfg2 & 0x20) != 0;
        var concurrentDispose = (cfg2 & 0x40) != 0 && (cfg2 & 0x80) != 0; // ~25% of inputs test concurrent DisposeAsync

        var acqTimeoutMs = 5 + ((cfg0 ^ cfg2) % 21); // 5..25ms
        var timeProvider = new FuzzTimeProvider();

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzz",
            Password = "secret",
            Database = "test",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = false,
            AllowMultiStatements = true,
            CachePreparedStatements = cachePrepared,
            PreparedStatementCacheSize = 2,
            PipeliningLimit = pipeliningLimit,
            QueryCancellation = queryCancel,
        };

        var capabilities = MySqlCapabilities.Protocol41 |
            MySqlCapabilities.Transactions |
            MySqlCapabilities.MultiResults |
            MySqlCapabilities.PreparedStatementMultiResults |
            MySqlCapabilities.SecureConnection |
            MySqlCapabilities.PluginAuth |
            (deprecateEof ? MySqlCapabilities.DeprecateEof : MySqlCapabilities.None);

        var coordinator = new ScriptedServerCoordinator();
        var registry = new ConcurrentDictionary<string, (MySqlConnection Conn, ScriptedMySqlServerStream Stream)>(
            StringComparer.Ordinal);
        var nextConnId = 0;
        var factoryCalls = 0;
        var allowFactoryFaults = (cfg2 & 0x40) != 0 && (cfg2 & 0x80) == 0; // ~25% of non-dispose storms test factory faults

        async ValueTask<MySqlConnection> Factory(CancellationToken ct)
        {
            var callIndex = Interlocked.Increment(ref factoryCalls);
            if (yieldOnAsyncIo)
            {
                await Task.Yield();
            }

            ct.ThrowIfCancellationRequested();
            if (Volatile.Read(ref allowFactoryFaults) && (callIndex % 5) == 3)
            {
                throw new MySqlException(1040, "08004", "Simulated transient factory connect failure.");
            }

            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            MySqlWireAccessors.SocketIsConnected(socket) = true;
            var stream = new ScriptedMySqlServerStream(coordinator, deprecateEof, chunkPattern, yieldOnAsyncIo, socket);
            var conn = MySqlWireAccessors.CreateConnection(
                options,
                socket,
                stream,
                secure: false,
                capabilities,
                SqlAuthenticationMethod.Password);
            var id = Interlocked.Increment(ref nextConnId);
            var versionTag = $"8.4.{id.ToString(CultureInfo.InvariantCulture)}";
            MySqlWireAccessors.SetServerVersion(conn, new MySqlServerVersion(versionTag, 8, 4, id, IsMariaDb: false));
            registry[versionTag] = (conn, stream);
            return conn;
        }

        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = maxPoolSize,
            MaximumWaitQueueSize = maxWaitQueue,
            AcquisitionTimeout = enableAcqTimeout
                ? TimeSpan.FromMilliseconds(acqTimeoutMs)
                : Timeout.InfiniteTimeSpan,
            IdleTimeout = enableExpirations
                ? TimeSpan.FromMilliseconds(15)
                : Timeout.InfiniteTimeSpan,
            MaximumLifetime = enableExpirations
                ? TimeSpan.FromMilliseconds(40)
                : Timeout.InfiniteTimeSpan,
            CleanerPeriod = enableCleaner
                ? TimeSpan.FromMilliseconds(10)
                : TimeSpan.Zero,
        };

        var pool = new SqlConnectionPool<MySqlConnection>(
            poolOptions,
            Factory,
            static conn => conn.IsReadyForPool,
            timeProvider);

        var disposedByStorm = false;
        try
        {
            var workerTasks = new Task[workerCount];
            for (var w = 0; w < workerCount; w++)
            {
                var workerIndex = w;
                workerTasks[w] = Task.Run(() => RunWorkerAsync(
                    pool,
                    coordinator,
                    timeProvider,
                    workerIndex,
                    opsPerWorker,
                    cfg0,
                    cfg1,
                    cfg2,
                    scriptBytes));
            }

            Task? cleanerTask = null;
            if (enableExpirations || enableAcqTimeout)
            {
                cleanerTask = Task.Run(async () =>
                {
                    for (var tick = 0; tick < 6; tick++)
                    {
                        await Task.Yield();
                        timeProvider.Advance(TimeSpan.FromMilliseconds(8));
                        if ((tick & 1) == 0)
                        {
                            try
                            {
                                await pool.CleanAsync().ConfigureAwait(false);
                            }
                            catch (Exception ex) when (IsExpectedChaosException(ex))
                            {
                            }
                        }
                    }
                });
            }

            Task? disposeTask = null;
            if (concurrentDispose)
            {
                disposedByStorm = true;
                disposeTask = Task.Run(async () =>
                {
                    await Task.Yield();
                    await Task.Yield();
                    await pool.DisposeAsync().ConfigureAwait(false);
                });
            }

            await Task.WhenAll(workerTasks).ConfigureAwait(false);
            if (cleanerTask is not null)
            {
                await cleanerTask.ConfigureAwait(false);
            }

            if (disposeTask is not null)
            {
                await disposeTask.ConfigureAwait(false);
            }

            if (!disposedByStorm)
            {
                Volatile.Write(ref allowFactoryFaults, false);

                // Post-storm invariant 1: pool.Size must never exceed MaximumSize
                if (pool.Size > maxPoolSize)
                {
                    throw new FuzzInvariantException(
                        $"POOL SIZE INVARIANT VIOLATION: pool.Size ({pool.Size}) > MaximumSize ({maxPoolSize}) after storm.");
                }

                // Post-storm invariant 2 & 3: acquire ALL MaximumSize slots simultaneously within 1s
                // (proves zero slot/semaphore leaks) and run sentinel probe on every connection
                // (proves zero pool poisoning / protocol desync)!
                await VerifyAllSlotsAndSentinelsAsync(pool, coordinator, registry, maxPoolSize, cfg0, cfg1)
                    .ConfigureAwait(false);

                if (pool.Size > maxPoolSize)
                {
                    throw new FuzzInvariantException(
                        $"POOL SIZE INVARIANT VIOLATION after sentinel: pool.Size ({pool.Size}) > MaximumSize ({maxPoolSize}).");
                }
            }
        }
        finally
        {
            coordinator.ResetForNextStep();
            try
            {
                await pool.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
            }
            catch (TimeoutException ex)
            {
                throw new FuzzInvariantException("POOL CHAOS DISPOSE DEADLOCK DETECTED: DisposeAsync exceeded 1s.", ex);
            }
        }

        // Allow any in-flight background cleaner timer disposal to finish unwinding (max 200ms)
        if (enableCleaner && pool.Size != 0)
        {
            var deadline = Environment.TickCount64 + 200;
            while (pool.Size != 0 && Environment.TickCount64 < deadline)
            {
                await Task.Yield();
            }
        }

        // Final Pool Hygiene Invariant
        if (pool.Size != 0)
        {
            throw new FuzzInvariantException(
                $"POOL CHAOS HYGIENE VIOLATION: pool.Size was {pool.Size} after DisposeAsync (expected 0).");
        }

        foreach (var (versionTag, (conn, stream)) in registry)
        {
            if (!stream.IsDisposed)
            {
                throw new FuzzInvariantException(
                    $"POOL CHAOS HYGIENE VIOLATION: connection '{versionTag}' stream not disposed after pool.DisposeAsync().");
            }

            if (conn.IsUsable)
            {
                throw new FuzzInvariantException(
                    $"POOL CHAOS HYGIENE VIOLATION: connection '{versionTag}' still reports IsUsable == true after DisposeAsync.");
            }
        }
    }

    private static async Task RunWorkerAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        FuzzTimeProvider timeProvider,
        int workerIndex,
        int opsPerWorker,
        byte cfg0,
        byte cfg1,
        byte cfg2,
        byte[] scriptBytes)
    {
        var cursor = new WorkerCursor(scriptBytes, workerIndex, cfg0, cfg1, cfg2);

        for (var i = 0; i < opsPerWorker; i++)
        {
            var opByte = cursor.NextByte();
            var respByte = cursor.NextByte();
            var argByte = cursor.NextByte();

            var op = opByte % 12;
            var plan = DecodeChaosResponsePlan(respByte, argByte);
            var cancelKind = (opByte >> 4) & 0x03; // 0=none, 1=pre-canceled, 2=concurrent cancel race, 3=after-partial-read

            using var cts = new CancellationTokenSource();
            Task? racerCancel = null;
            if (cancelKind == 1)
            {
                cts.Cancel();
            }
            else if (cancelKind == 2)
            {
                var localCts = cts;
                var yields = 1 + (argByte & 0x03);
                racerCancel = Task.Run(async () =>
                {
                    for (var y = 0; y < yields; y++)
                    {
                        await Task.Yield();
                    }

                    localCts.Cancel();
                });
            }

            var ct = cancelKind == 0 ? CancellationToken.None : cts.Token;

            try
            {
                switch (op)
                {
                    case 0: // Pool QueryAsync (text)
                        coordinator.EnqueueResponse(plan);
                        _ = await pool.QueryAsync("SELECT id, name FROM t", ct).ConfigureAwait(false);
                        break;

                    case 1: // Pool QueryAsync (parameterized)
                        coordinator.EnqueueResponse(plan);
                        _ = await pool.QueryAsync(
                            s_paramQueries[argByte % s_paramQueries.Length],
                            SqlParameters.Create((int)argByte),
                            ct).ConfigureAwait(false);
                        break;

                    case 2: // Pool ExecuteAsync (text or parameterized)
                        coordinator.EnqueueResponse(plan);
                        if ((argByte & 1) == 0)
                        {
                            _ = await pool.ExecuteAsync("UPDATE t SET x = 1", ct).ConfigureAwait(false);
                        }
                        else
                        {
                            _ = await pool.ExecuteAsync(
                                "UPDATE t SET x = ?",
                                SqlParameters.Create((int)argByte),
                                ct).ConfigureAwait(false);
                        }

                        break;

                    case 3: // Pool ExecuteReaderAsync (partial/full read + early dispose)
                        await RunPooledReaderChaosAsync(pool, coordinator, plan, argByte, cancelKind == 3, cts, ct)
                            .ConfigureAwait(false);
                        break;

                    case 4: // Pool ExecuteResultReaderAsync (multi-result + early dispose)
                        await RunPooledResultReaderChaosAsync(pool, coordinator, plan, argByte, cancelKind == 3, cts, ct)
                            .ConfigureAwait(false);
                        break;

                    case 5: // Pool StreamAsync (early break)
                        await RunPooledStreamChaosAsync(pool, coordinator, plan, argByte, cancelKind == 3, cts, ct)
                            .ConfigureAwait(false);
                        break;

                    case 6: // Lease + PrepareAsync (including early lease dispose while stmt active!)
                        await RunLeasePreparedChaosAsync(pool, coordinator, plan, argByte, ct)
                            .ConfigureAwait(false);
                        break;

                    case 7: // Lease + OpenCursorAsync (including early lease dispose while cursor active!)
                        await RunLeaseCursorChaosAsync(pool, coordinator, plan, argByte, cancelKind == 3, cts, ct)
                            .ConfigureAwait(false);
                        break;

                    case 8: // Lease + BeginTransactionAsync (including early lease dispose while tx active!)
                        await RunLeaseTransactionChaosAsync(pool, coordinator, plan, argByte, ct)
                            .ConfigureAwait(false);
                        break;

                    case 9: // Lease + ExecuteReaderAsync with early lease dispose while child reader active!
                        await RunLeaseChildReaderChaosAsync(pool, coordinator, plan, argByte, ct)
                            .ConfigureAwait(false);
                        break;

                    case 10: // Pipelined burst on a single lease
                        await RunLeasePipelinedChaosAsync(pool, coordinator, plan, argByte, ct)
                            .ConfigureAwait(false);
                        break;

                    default: // Concurrent CleanAsync + time advance
                        timeProvider.Advance(TimeSpan.FromMilliseconds(5 + (argByte & 0x0F)));
                        await pool.CleanAsync().ConfigureAwait(false);
                        break;
                }
            }
            catch (FuzzInvariantException)
            {
                throw;
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
            finally
            {
                if (racerCancel is not null)
                {
                    await racerCancel.ConfigureAwait(false);
                }
            }
        }
    }

    private static async Task RunPooledReaderChaosAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        bool cancelAfterFirst,
        CancellationTokenSource cts,
        CancellationToken ct)
    {
        coordinator.EnqueueResponse(plan);
        var reader = await pool.ExecuteReaderAsync("SELECT id, name FROM t", SqlParameters.Empty, ct)
            .ConfigureAwait(false);
        try
        {
            var limit = argByte & 0x03; // 0..3 rows
            var read = 0;
            while (read < limit && await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (reader.FieldCount > 0 && !reader.IsNull(0))
                {
                    _ = reader.Get<object>(0);
                }

                read++;
                if (cancelAfterFirst && read == 1)
                {
                    cts.Cancel();
                }
            }
        }
        finally
        {
            try
            {
                await reader.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    private static async Task RunPooledResultReaderChaosAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        bool cancelAfterFirst,
        CancellationTokenSource cts,
        CancellationToken ct)
    {
        coordinator.EnqueueResponse(plan);
        var reader = await ((ISqlResultReaderConnection)pool)
            .ExecuteResultReaderAsync("SELECT 1; SELECT 2", SqlParameters.Empty, ct)
            .ConfigureAwait(false);
        try
        {
            var boundary = (ISqlResultBoundaryReader)reader;
            var maxSets = 1 + ((argByte >> 2) & 0x03);
            for (var s = 0; s < maxSets; s++)
            {
                var hasRow = await boundary.InitializeAsync(ct).ConfigureAwait(false);
                var rows = 0;
                var rowLimit = argByte & 0x03;
                while (hasRow && rows < rowLimit)
                {
                    if (reader.FieldCount > 0 && !reader.IsNull(0))
                    {
                        _ = reader.Get<object>(0);
                    }

                    rows++;
                    if (cancelAfterFirst && rows == 1)
                    {
                        cts.Cancel();
                    }

                    hasRow = await reader.ReadAsync(ct).ConfigureAwait(false);
                }

                if (s + 1 >= maxSets || !await boundary.NextResultAsync(ct).ConfigureAwait(false))
                {
                    break;
                }
            }
        }
        finally
        {
            try
            {
                await reader.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    private static async Task RunPooledStreamChaosAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        bool cancelAfterFirst,
        CancellationTokenSource cts,
        CancellationToken ct)
    {
        coordinator.EnqueueResponse(plan);
        var take = argByte & 0x03;
        var count = 0;
        await foreach (var row in pool.StreamAsync("SELECT id, name FROM t", SqlParameters.Empty, 2, ct)
                           .ConfigureAwait(false))
        {
            if (row.Count > 0 && !row.IsNull(0))
            {
                _ = row.Get<object>(0);
            }

            count++;
            if (cancelAfterFirst && count == 1)
            {
                cts.Cancel();
            }

            if (count >= take)
            {
                break;
            }
        }
    }

    private static async Task RunLeasePreparedChaosAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancellationToken ct)
    {
        var disposeLeaseFirst = (argByte & 0x40) != 0;
        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        ISqlPreparedStatement? stmt = null;
        try
        {
            stmt = await lease.PrepareAsync("SELECT ? AS a", ct).ConfigureAwait(false);
            if (disposeLeaseFirst)
            {
                // Early lease dispose while prepared statement pins the lease!
                await lease.DisposeAsync().ConfigureAwait(false);
            }

            coordinator.EnqueueResponse(plan);
            if ((argByte & 1) == 0)
            {
                _ = await stmt.QueryAsync(SqlParameters.Create((int)argByte), ct).ConfigureAwait(false);
            }
            else
            {
                _ = await stmt.ExecuteAsync(SqlParameters.Create((int)argByte), ct).ConfigureAwait(false);
            }
        }
        finally
        {
            if (stmt is not null)
            {
                try
                {
                    await stmt.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedChaosException(ex))
                {
                }
            }

            try
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    private static async Task RunLeaseCursorChaosAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        bool cancelAfterFirst,
        CancellationTokenSource cts,
        CancellationToken ct)
    {
        var disposeLeaseFirst = (argByte & 0x40) != 0;
        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        ISqlPreparedStatement? stmt = null;
        ISqlCursor? sqlCursor = null;
        try
        {
            stmt = await lease.PrepareAsync("SELECT ? AS c", ct).ConfigureAwait(false);
            coordinator.EnqueueResponse(plan);
            var fetchSize = 1 + (argByte & 0x03);
            sqlCursor = await stmt.OpenCursorAsync(SqlParameters.Create((int)argByte), fetchSize, ct)
                .ConfigureAwait(false);

            if (disposeLeaseFirst)
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }

            var pages = (argByte >> 2) & 0x03;
            for (var p = 0; p < pages && sqlCursor.HasMore; p++)
            {
                _ = await sqlCursor.ReadAsync(fetchSize, ct).ConfigureAwait(false);
                if (cancelAfterFirst && p == 0)
                {
                    cts.Cancel();
                }
            }
        }
        finally
        {
            if (sqlCursor is not null)
            {
                try
                {
                    await sqlCursor.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedChaosException(ex))
                {
                }
            }

            if (stmt is not null)
            {
                try
                {
                    await stmt.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedChaosException(ex))
                {
                }
            }

            try
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    private static async Task RunLeaseTransactionChaosAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancellationToken ct)
    {
        var disposeLeaseFirst = (argByte & 0x40) != 0;
        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        ISqlTransaction? tx = null;
        try
        {
            tx = await lease.BeginTransactionAsync(ct).ConfigureAwait(false);
            coordinator.EnqueueResponse(plan);
            _ = await lease.ExecuteAsync("INSERT INTO t VALUES (1)", ct).ConfigureAwait(false);

            if (disposeLeaseFirst)
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }

            var finish = argByte & 0x03;
            if (finish == 0)
            {
                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            else if (finish == 1)
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
            }
            // finish 2..3: leave uncommitted so DisposeAsync rolls back!
        }
        finally
        {
            if (tx is not null)
            {
                try
                {
                    await tx.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedChaosException(ex))
                {
                }
            }

            try
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    private static async Task RunLeaseChildReaderChaosAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancellationToken ct)
    {
        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        ISqlRowReader? reader = null;
        try
        {
            coordinator.EnqueueResponse(plan);
            reader = await lease.ExecuteReaderAsync("SELECT id, name FROM t", SqlParameters.Empty, ct)
                .ConfigureAwait(false);

            // Dispose lease FIRST while child reader is active (exercises Lease child pinning!)
            await lease.DisposeAsync().ConfigureAwait(false);

            if ((argByte & 1) != 0 && await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (reader.FieldCount > 0 && !reader.IsNull(0))
                {
                    _ = reader.Get<object>(0);
                }
            }
        }
        finally
        {
            if (reader is not null)
            {
                try
                {
                    await reader.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedChaosException(ex))
                {
                }
            }

            try
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    private static async Task RunLeasePipelinedChaosAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancellationToken ct)
    {
        await using var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        var burst = 2 + (argByte & 0x03); // 2..5
        var faultIdx = (argByte >> 2) % burst;
        for (var i = 0; i < burst; i++)
        {
            coordinator.EnqueueResponse(
                i == faultIdx
                    ? plan
                    : new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 2, Variant: (byte)i));
        }

        var tasks = new Task[burst];
        for (var i = 0; i < burst; i++)
        {
            tasks[i] = (i & 1) == 0
                ? lease.QueryAsync("SELECT id, name FROM t", ct).AsTask()
                : lease.ExecuteAsync("UPDATE t SET x = 1", ct).AsTask();
        }

        for (var i = 0; i < tasks.Length; i++)
        {
            try
            {
                await tasks[i].ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    /// <summary>
    /// Post-storm invariant verifier: simultaneously acquires ALL <paramref name="maxPoolSize"/>
    /// slots within 1 second (proving zero slot/semaphore leaks), checks every connection's
    /// <c>IsReadyForPool</c> and <c>UnreadBytes == 0</c>, and executes a unique sentinel query
    /// round-trip on each slot (proving zero pool poisoning or protocol desync).
    /// </summary>
    private static async Task VerifyAllSlotsAndSentinelsAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ConcurrentDictionary<string, (MySqlConnection Conn, ScriptedMySqlServerStream Stream)> registry,
        int maxPoolSize,
        byte cfg0,
        byte cfg1)
    {
        coordinator.ResetForNextStep();
        var leases = new List<ISqlConnection>(maxPoolSize);
        try
        {
            for (var i = 0; i < maxPoolSize; i++)
            {
                ISqlConnection lease;
                try
                {
                    lease = await pool.GetConnectionAsync(CancellationToken.None)
                        .AsTask()
                        .WaitAsync(TimeSpan.FromSeconds(1))
                        .ConfigureAwait(false);
                }
                catch (TimeoutException ex)
                {
                    throw new FuzzInvariantException(
                        $"POOL SLOT LEAK DETECTED: acquired only {i}/{maxPoolSize} slots after storm (pool.Size={pool.Size}).",
                        ex);
                }

                leases.Add(lease);
            }

            var baseNonce = 500_000 + (cfg0 << 8) + cfg1;
            for (var i = 0; i < leases.Count; i++)
            {
                var lease = leases[i];
                var tag = lease.DatabaseMetadata.FullVersion;
                if (!registry.TryGetValue(tag, out var entry))
                {
                    throw new FuzzInvariantException($"Pool chaos sentinel: connection '{tag}' not registered.");
                }

                if (!entry.Conn.IsReadyForPool)
                {
                    throw new FuzzInvariantException(
                        $"POOL POISONING DETECTED: slot {i} ('{tag}') has IsReadyForPool == false " +
                        $"(IsUsable={entry.Conn.IsUsable}, InTransaction={entry.Conn.InTransaction}, Status={entry.Conn.ServerStatus}).");
                }

                if (entry.Stream.UnreadBytes != 0)
                {
                    throw new FuzzInvariantException(
                        $"PROTOCOL DESYNC DETECTED: slot {i} ('{tag}') returned to pool with {entry.Stream.UnreadBytes} unread byte(s).");
                }

                var nonce = baseNonce + i;
                var sql = $"SELECT /*APEX_SENTINEL:{nonce.ToString(CultureInfo.InvariantCulture)}:0*/ {nonce.ToString(CultureInfo.InvariantCulture)}";
                var rows = await lease.QueryAsync(sql, CancellationToken.None)
                    .AsTask()
                    .WaitAsync(TimeSpan.FromSeconds(1))
                    .ConfigureAwait(false);

                if (rows.Count != 1 || rows.Columns.Count != 1 || rows[0].GetInt32(0) != nonce)
                {
                    throw new FuzzInvariantException(
                        $"POOL SENTINEL MISMATCH on slot {i} ('{tag}'): expected {nonce}.");
                }

                if (entry.Stream.UnreadBytes != 0 || !entry.Conn.IsReadyForPool)
                {
                    throw new FuzzInvariantException(
                        $"POST-SENTINEL UNHEALTHY on slot {i} ('{tag}'): Unread={entry.Stream.UnreadBytes}, Ready={entry.Conn.IsReadyForPool}.");
                }
            }
        }
        finally
        {
            foreach (var lease in leases)
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private static ScriptedResponse DecodeChaosResponsePlan(byte respByte, byte argByte)
    {
        var kind = (respByte & 0x0F) switch
        {
            0 or 1 => ScriptedResponseKind.Rows,
            2 => ScriptedResponseKind.EmptyRows,
            3 => ScriptedResponseKind.MultiResult2,
            4 => ScriptedResponseKind.MultiResult3,
            5 => ScriptedResponseKind.Ok,
            6 => ScriptedResponseKind.OkNoAutoCommit,
            7 => ScriptedResponseKind.NonFatalError,
            8 => ScriptedResponseKind.MidResultError,
            9 => ScriptedResponseKind.RePrepareError,
            10 => ScriptedResponseKind.FatalError,
            11 => ScriptedResponseKind.TruncateHeader,
            12 => ScriptedResponseKind.TruncateMidRow,
            13 => ScriptedResponseKind.CorruptPacket,
            14 => ScriptedResponseKind.MultiResultLargeRows,
            _ => ScriptedResponseKind.RichTypedRows,
        };
        var rowCount = 1 + ((respByte >> 4) & 0x03);
        var colCount = 1 + (argByte & 0x03);
        return new ScriptedResponse(kind, rowCount, colCount, argByte);
    }

    private static bool IsExpectedChaosException(Exception ex) =>
        ex is MySqlException or
            MySqlBatchException or
            MySqlConnectionAbortedException or
            SqlClientException or
            InvalidDataException or
            EndOfStreamException or
            IOException or
            OperationCanceledException or
            TimeoutException or
            ObjectDisposedException or
            FormatException or
            DecoderFallbackException or
            JsonException;

    private struct WorkerCursor(byte[] bytes, int workerIndex, byte cfg0, byte cfg1, byte cfg2)
    {
        private readonly byte[] _bytes = bytes;
        private int _index = bytes.Length == 0 ? 0 : (workerIndex * 7) % bytes.Length;
        private int _remaining = bytes.Length;
        private uint _prng = 0x9E37_79B9u ^
            ((uint)workerIndex * 0x85EB_CA6Bu) ^
            ((uint)cfg0 << 16) ^
            ((uint)cfg1 << 8) ^
            cfg2;

        internal byte NextByte()
        {
            if (_remaining > 0 && _bytes.Length > 0)
            {
                _remaining--;
                var b = _bytes[_index];
                _index = (_index + 1) % _bytes.Length;
                return b;
            }

            var x = _prng == 0 ? 0x6D2B_79F5u : _prng;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            _prng = x;
            return (byte)x;
        }
    }
}
