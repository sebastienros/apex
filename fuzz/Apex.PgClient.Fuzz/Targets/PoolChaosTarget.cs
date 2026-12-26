using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class PoolChaosTarget
{
    private const string ProbePrefix = "SELECT /*PROBE:";
    private const string TagPrefix = "SELECT /*TAG:";
    private const string FastFailCancelUnixDir = "/nonexistent-apex-fuzz-cancel";

    private static readonly TimeSpan s_stormWatchdog = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_postCheckWatchdog = TimeSpan.FromSeconds(1);

    private static readonly string[] s_paramSqls =
    [
        "SELECT $1::int4 AS a",
        "SELECT $1::int4 AS b",
        "SELECT $1::int4 AS c",
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 6)
        {
            return;
        }

        var mode = data[0] % 2;
        var bytes = data[1..].ToArray();

        if (mode == 0)
        {
            RunConnectionPoolChaosAsync(bytes).GetAwaiter().GetResult();
        }
        else
        {
            RunPipelinePoolChaosAsync(bytes).GetAwaiter().GetResult();
        }
    }

    // =========================================================================
    // Mode 0: SqlConnectionPool<PgConnection> Multi-Task Chaos
    // =========================================================================
    private static async Task RunConnectionPoolChaosAsync(byte[] bytes)
    {
        var cfg0 = bytes[0];
        var cfg1 = bytes[1];
        var cfg2 = bytes[2];

        var maxSize = 1 + (cfg0 % 3); // 1..3
        var waitQueueSize = ((cfg0 >> 2) % 6) - 1; // -1..4
        var useAcqTimeout = (cfg0 & 32) != 0;
        var useExpiration = (cfg0 & 64) != 0;
        var disposeMidStorm = (cfg0 & 128) != 0 && (cfg2 & 3) == 0; // ~12.5% mid-storm dispose

        var chunkMode = cfg1 & 7;
        var asyncYield = (cfg1 & 8) != 0;
        var cachePrepared = (cfg1 & 16) != 0;
        var injectFactoryFailures = (cfg1 & 32) != 0;
        var pipeliningLimit = ((cfg1 >> 6) & 3) switch { 0 => 1, 1 => 2, 2 => 4, _ => 8 };

        var workerCount = 2 + (cfg2 % 5);      // 2..6 concurrent tasks
        var opsPerWorker = 3 + ((cfg2 >> 3) % 6); // 3..8 ops per task
        var useRealClock = (cfg2 & 64) != 0;

        var acqTimeoutMs = 5 + (bytes[3] % 21); // 5..25ms
        var opData = bytes.AsMemory(4);
        var scriptCursor = new SharedScriptCursor(opData);
        var nonce = new NonceCounter(910_000);
        var faultsEnabled = 1;
        var factoryCalls = 0;

        var connectOptions = new PgConnectOptions
        {
            Host = FastFailCancelUnixDir,
            Port = 5432,
            Username = "fuzzuser",
            Password = "fuzzpassword",
            Database = "fuzzdb",
            ConnectTimeout = TimeSpan.FromMilliseconds(20),
            PipeliningLimit = pipeliningLimit,
            CachePreparedStatements = cachePrepared,
            PreparedStatementCacheSize = 2,
            StringCacheCapacity = 16,
            Utf8BytesCacheCapacity = 16,
        };

        var chaosTime = useRealClock ? null : new ChaosTimeProvider();
        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = maxSize,
            MaximumWaitQueueSize = waitQueueSize,
            AcquisitionTimeout = useAcqTimeout ? TimeSpan.FromMilliseconds(acqTimeoutMs) : Timeout.InfiniteTimeSpan,
            IdleTimeout = useExpiration ? TimeSpan.FromMilliseconds(10) : Timeout.InfiniteTimeSpan,
            MaximumLifetime = useExpiration ? TimeSpan.FromMilliseconds(25) : Timeout.InfiniteTimeSpan,
            CleanerPeriod = useExpiration ? TimeSpan.FromMilliseconds(5) : TimeSpan.Zero,
        };

        var pool = new SqlConnectionPool<PgConnection>(
            poolOptions,
            async ct =>
            {
                ct.ThrowIfCancellationRequested();
                if (asyncYield)
                {
                    await Task.Yield();
                }

                var callIdx = Interlocked.Increment(ref factoryCalls);
                if (injectFactoryFailures && Volatile.Read(ref faultsEnabled) != 0 && callIdx <= 2 && scriptCursor.TryNext(out var fb) && (fb & 3) == 0)
                {
                    throw new IOException("Synthetic chaos factory connect failure.");
                }

                var cursor = Volatile.Read(ref faultsEnabled) != 0 ? scriptCursor : SharedScriptCursor.Empty;
                var stream = new ChaosPgServerStream(cursor, chunkMode, asyncYield, () => Volatile.Read(ref faultsEnabled) != 0)
                {
                    RequireIdleOnProbe = true,
                };
                var conn = PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);
                conn.Notice += static n => { _ = n.Message; };
                conn.Notification += static n => { _ = n.Payload; };
                return conn;
            },
            static c => c.IsReadyForPool,
            chaosTime ?? TimeProvider.System);

        var disposed = false;
        try
        {
            var workers = new Task[workerCount];
            for (var w = 0; w < workerCount; w++)
            {
                var workerId = w;
                workers[w] = Task.Run(async () =>
                {
                    for (var step = 0; step < opsPerWorker; step++)
                    {
                        var idx = (workerId * opsPerWorker + step) * 2;
                        var opCode = opData.Length > 0 ? opData.Span[idx % opData.Length] % 12 : (workerId + step) % 12;
                        var opArg = opData.Length > 1 ? opData.Span[(idx + 1) % opData.Length] : (byte)(workerId * 7 + step);

                        if (disposeMidStorm && workerId == workerCount - 1 && step == opsPerWorker / 2)
                        {
                            disposed = true;
                            try
                            {
                                await pool.DisposeAsync();
                            }
                            catch (Exception ex) when (IsExpectedChaosException(ex))
                            {
                            }

                            continue;
                        }

                        try
                        {
                            await ExecutePoolChaosOpAsync(pool, chaosTime, opCode, opArg, nonce);
                        }
                        catch (Exception ex) when (IsExpectedChaosException(ex))
                        {
                        }
                    }
                });
            }

            try
            {
                await Task.WhenAll(workers).WaitAsync(s_stormWatchdog);
            }
            catch (TimeoutException ex)
            {
                throw new InvalidOperationException(
                    $"POOL CHAOS DEADLOCK DETECTED: Mode 0 storm (maxSize={maxSize}, workers={workerCount}, waitQueue={waitQueueSize}, acqTimeout={useAcqTimeout}, exp={useExpiration}, midDispose={disposeMidStorm}) timed out after 2s.",
                    ex);
            }

            // Disable faults for post-storm verification so fresh connections open cleanly.
            Volatile.Write(ref faultsEnabled, 0);

            if (!disposed)
            {
                var currentSize = pool.Size;
                if (currentSize < 0 || currentSize > maxSize)
                {
                    throw new InvalidOperationException(
                        $"POOL SIZE INVARIANT VIOLATION: pool.Size={currentSize} outside [0, {maxSize}].");
                }

                // Acquire ALL MaximumSize slots simultaneously to prove ZERO slot/semaphore leaks!
                var leases = new List<ISqlConnection>(maxSize);
                try
                {
                    for (var slot = 0; slot < maxSize; slot++)
                    {
                        ISqlConnection lease;
                        try
                        {
                            lease = await pool.GetConnectionAsync().AsTask().WaitAsync(s_postCheckWatchdog);
                        }
                        catch (TimeoutException ex)
                        {
                            throw new InvalidOperationException(
                                $"POOL SLOT LEAK DETECTED: failed to acquire slot {slot + 1}/{maxSize} within 1s (pool.Size={pool.Size}).",
                                ex);
                        }

                        leases.Add(lease);
                    }

                    // Probe EVERY acquired connection with a unique nonce to prove ZERO pool poisoning / protocol desync!
                    foreach (var lease in leases)
                    {
                        var probeNonce = nonce.Next();
                        SqlRowSet rows;
                        try
                        {
                            rows = await lease.QueryAsync(MakeProbeSql(probeNonce)).AsTask().WaitAsync(s_postCheckWatchdog);
                        }
                        catch (TimeoutException ex)
                        {
                            throw new InvalidOperationException(
                                "POOL POST-PROBE DEADLOCK DETECTED: sentinel probe timed out after 1s.",
                                ex);
                        }

                        AssertProbeResult(rows, probeNonce, "PoolChaos.PostStormSlotProbe");
                    }
                }
                finally
                {
                    foreach (var lease in leases)
                    {
                        await lease.DisposeAsync().AsTask().WaitAsync(s_postCheckWatchdog);
                    }
                }
            }
        }
        finally
        {
            Volatile.Write(ref faultsEnabled, 0);
            try
            {
                await pool.DisposeAsync().AsTask().WaitAsync(s_postCheckWatchdog);
            }
            catch (TimeoutException ex)
            {
                throw new InvalidOperationException(
                    "POOL DISPOSE DEADLOCK DETECTED: SqlConnectionPool.DisposeAsync() timed out after 1s.",
                    ex);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }

        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"POOL HYGIENE VIOLATION: SqlConnectionPool.Size was {pool.Size} after DisposeAsync().");
        }
    }

    private static async Task ExecutePoolChaosOpAsync(
        SqlConnectionPool<PgConnection> pool,
        ChaosTimeProvider? chaosTime,
        int opCode,
        byte opArg,
        NonceCounter nonce)
    {
        switch (opCode)
        {
            case 0: // Simple QueryAsync with FIFO tag check
            {
                var tag = nonce.Next();
                var rows = await pool.QueryAsync(MakeTagSql(tag));
                VerifyTagIfPresent(rows, tag, "PoolChaos.QueryAsync");
                break;
            }

            case 1: // Parameterized QueryAsync (exercises prepared statement cache + LRU)
            {
                var rows = await pool.QueryAsync(s_paramSqls[opArg % s_paramSqls.Length], SqlParameters.Create((int)opArg));
                ConsumeRows(rows);
                break;
            }

            case 2: // ExecuteAsync
            {
                var res = (opArg & 1) == 0
                    ? await pool.ExecuteAsync("UPDATE t SET v = 1")
                    : await pool.ExecuteAsync(s_paramSqls[opArg % s_paramSqls.Length], SqlParameters.Create((int)opArg));
                _ = res.AffectedRows;
                break;
            }

            case 3: // ExecuteReaderAsync with partial/all/early dispose
            {
                var maxRows = opArg % 4;
                await using var reader = await pool.ExecuteReaderAsync("SELECT v FROM chaos_reader");
                for (var r = 0; r < maxRows && await reader.ReadAsync(); r++)
                {
                    if (reader.FieldCount > 0 && !reader.IsNull(0)) _ = reader.GetInt32(0);
                }

                break;
            }

            case 4: // ExecuteResultReaderAsync multi-statement with early dispose
            {
                await using var reader = await ((ISqlResultReaderConnection)pool).ExecuteResultReaderAsync(
                    "SELECT 1; UPDATE t SET v = 2; SELECT 2",
                    default,
                    CancellationToken.None);
                var boundary = (ISqlResultBoundaryReader)reader;
                var hasRow = await boundary.InitializeAsync();
                if (hasRow && (opArg & 1) != 0)
                {
                    _ = await reader.ReadAsync();
                }

                if ((opArg & 2) != 0 && await boundary.NextResultAsync())
                {
                    _ = await boundary.InitializeAsync();
                }

                break;
            }

            case 5: // StreamAsync with early break
            {
                var breakAfter = opArg % 4;
                var seen = 0;
                await foreach (var row in pool.StreamAsync("SELECT v FROM chaos_stream", default, 2))
                {
                    if (row.Count > 0 && !row.IsNull(0)) _ = row.GetInt32(0);
                    if (++seen >= breakAfter) break;
                }

                break;
            }

            case 6: // Leased connection with child pinning (early lease dispose while reader/stmt active!)
            {
                var disposeLeaseBeforeChild = (opArg & 1) != 0;
                var lease = await pool.GetConnectionAsync();
                try
                {
                    if ((opArg & 2) != 0)
                    {
                        var stmt = await lease.PrepareAsync("SELECT $1::int4 AS p");
                        try
                        {
                            if (disposeLeaseBeforeChild)
                            {
                                await lease.DisposeAsync();
                            }

                            var rows = await stmt.QueryAsync(SqlParameters.Create((int)opArg));
                            ConsumeRows(rows);
                        }
                        finally
                        {
                            await stmt.DisposeAsync();
                        }
                    }
                    else
                    {
                        var reader = await lease.ExecuteReaderAsync("SELECT v FROM pinned_reader");
                        try
                        {
                            if (disposeLeaseBeforeChild)
                            {
                                await lease.DisposeAsync();
                            }

                            if ((opArg & 4) != 0 && await reader.ReadAsync() && reader.FieldCount > 0 && !reader.IsNull(0))
                            {
                                _ = reader.GetInt32(0);
                            }
                        }
                        finally
                        {
                            await reader.DisposeAsync();
                        }
                    }
                }
                finally
                {
                    await lease.DisposeAsync();
                }

                break;
            }

            case 7: // Leased transaction: commit / rollback / uncommitted dispose
            {
                await using var lease = await pool.GetConnectionAsync();
                var tx = await lease.BeginTransactionAsync();
                try
                {
                    if ((opArg & 1) != 0)
                    {
                        _ = await lease.QueryAsync("SELECT v FROM tx_chaos");
                    }

                    switch ((opArg >> 1) % 3)
                    {
                        case 0: await tx.CommitAsync(); break;
                        case 1: await tx.RollbackAsync(); break;
                        default: break;
                    }
                }
                finally
                {
                    await tx.DisposeAsync();
                }

                break;
            }

            case 8: // Leased concurrent pipelined burst (stresses BoundedOrderedCommandScheduler!)
            {
                await using var lease = await pool.GetConnectionAsync();
                var burst = 2 + (opArg % 3);
                var tags = new int[burst];
                var tasks = new Task<SqlRowSet>[burst];
                for (var k = 0; k < burst; k++)
                {
                    tags[k] = nonce.Next();
                    tasks[k] = lease.QueryAsync(MakeTagSql(tags[k])).AsTask();
                }

                for (var k = 0; k < burst; k++)
                {
                    try
                    {
                        var rows = await tasks[k];
                        VerifyTagIfPresent(rows, tags[k], "PoolChaos.LeasePipeline");
                    }
                    catch (Exception ex) when (IsExpectedChaosException(ex))
                    {
                    }
                }

                break;
            }

            case 9: // Mid-wait / mid-IO cancellation
            {
                using var cts = new CancellationTokenSource();
                if ((opArg & 1) == 0)
                {
                    // Race a cancellation right after starting acquisition/query
                    var task = pool.QueryAsync("SELECT v FROM cancel_chaos", cts.Token).AsTask();
                    if ((opArg & 2) != 0)
                    {
                        await Task.Yield();
                    }

                    await cts.CancelAsync();
                    _ = await task;
                }
                else
                {
                    // Cancel a leased GetConnectionAsync waiter concurrently
                    var acquireTask = pool.GetConnectionAsync(cts.Token).AsTask();
                    await cts.CancelAsync();
                    await using var maybeLease = await acquireTask;
                }

                break;
            }

            case 10: // Leased StreamAsync with early break
            {
                await using var lease = await pool.GetConnectionAsync();
                var limit = opArg % 3;
                var count = 0;
                await foreach (var row in lease.StreamAsync("SELECT v FROM lease_stream", default, 2))
                {
                    if (row.Count > 0 && !row.IsNull(0)) _ = row.GetInt32(0);
                    if (++count >= limit) break;
                }

                break;
            }

            default: // 11: Mid-storm CleanAsync & virtual clock advance
            {
                chaosTime?.Advance(TimeSpan.FromMilliseconds(5 + (opArg % 25)));
                await pool.CleanAsync();
                break;
            }
        }
    }

    // =========================================================================
    // Mode 1: SqlPipelinePool Multi-Task Chaos
    // =========================================================================
    private static async Task RunPipelinePoolChaosAsync(byte[] bytes)
    {
        var cfg0 = bytes[0];
        var cfg1 = bytes[1];
        var cfg2 = bytes[2];

        var connCount = 1 + (cfg0 % 3); // 1..3 slots
        var cachePrepared = (cfg0 & 8) != 0;
        var asyncYield = (cfg0 & 16) != 0;
        var injectFactoryFailure = (cfg0 & 32) != 0;
        var disposeMidStorm = (cfg0 & 64) != 0 && (cfg2 & 3) == 0; // ~12.5% mid-storm dispose
        var chunkMode = cfg1 & 7;
        var pipeliningLimit = ((cfg1 >> 3) & 3) switch { 0 => 1, 1 => 2, 2 => 4, _ => 8 };

        var workerCount = 2 + (cfg2 % 4);         // 2..5 concurrent tasks
        var opsPerWorker = 3 + ((cfg2 >> 2) % 6); // 3..8 ops per task
        var opData = bytes.AsMemory(3);

        var scriptCursor = new SharedScriptCursor(opData);
        var nonce = new NonceCounter(950_000);
        var faultsEnabled = 1;
        var connectCalls = 0;

        var connectOptions = new PgConnectOptions
        {
            Host = FastFailCancelUnixDir,
            Port = 5432,
            Username = "fuzzuser",
            Password = "fuzzpassword",
            Database = "fuzzdb",
            ConnectTimeout = TimeSpan.FromMilliseconds(20),
            PipeliningLimit = pipeliningLimit,
            CachePreparedStatements = cachePrepared,
            PreparedStatementCacheSize = 2,
            StringCacheCapacity = 16,
            Utf8BytesCacheCapacity = 16,
        };

        var pool = await SqlPipelinePool.CreateAsync(
            new SqlPipelinePoolOptions { ConnectionCount = connCount },
            async ct =>
            {
                ct.ThrowIfCancellationRequested();
                if (asyncYield)
                {
                    await Task.Yield();
                }

                var callIdx = Interlocked.Increment(ref connectCalls);
                // Keep initial CreateAsync calls clean so pool starts up; optionally fail a reconnect attempt.
                if (callIdx > connCount && callIdx <= connCount + 2 && injectFactoryFailure && Volatile.Read(ref faultsEnabled) != 0)
                {
                    throw new IOException("Synthetic pipeline reconnect failure.");
                }

                // Cap faulted connections so background replacement always stabilizes cleanly.
                var allowFaults = callIdx <= connCount + 6;
                var cursor = allowFaults && Volatile.Read(ref faultsEnabled) != 0 ? scriptCursor : SharedScriptCursor.Empty;
                var stream = new ChaosPgServerStream(
                    cursor,
                    chunkMode,
                    asyncYield,
                    () => allowFaults && Volatile.Read(ref faultsEnabled) != 0);
                return PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);
            },
            static c => ((PgConnection)c).IsUsable,
            CancellationToken.None,
            initialReconnectDelay: TimeSpan.FromMilliseconds(1),
            maximumReconnectDelay: TimeSpan.FromMilliseconds(5));

        var sharedStatements = new ISqlPreparedStatement?[3];
        var disposed = false;

        try
        {
            var workers = new Task[workerCount];
            for (var w = 0; w < workerCount; w++)
            {
                var workerId = w;
                workers[w] = Task.Run(async () =>
                {
                    for (var step = 0; step < opsPerWorker; step++)
                    {
                        var idx = (workerId * opsPerWorker + step) * 2;
                        var opCode = opData.Length > 0 ? opData.Span[idx % opData.Length] % 8 : (workerId + step) % 8;
                        var opArg = opData.Length > 1 ? opData.Span[(idx + 1) % opData.Length] : (byte)(workerId * 5 + step);

                        if (disposeMidStorm && workerId == workerCount - 1 && step == opsPerWorker / 2)
                        {
                            disposed = true;
                            try
                            {
                                await pool.DisposeAsync();
                            }
                            catch (Exception ex) when (IsExpectedChaosException(ex))
                            {
                            }

                            continue;
                        }

                        try
                        {
                            await ExecutePipelineChaosOpAsync(pool, sharedStatements, opCode, opArg, nonce);
                        }
                        catch (Exception ex) when (IsExpectedChaosException(ex))
                        {
                        }
                    }
                });
            }

            try
            {
                await Task.WhenAll(workers).WaitAsync(s_stormWatchdog);
            }
            catch (TimeoutException ex)
            {
                throw new InvalidOperationException(
                    $"PIPELINE POOL CHAOS DEADLOCK DETECTED: Mode 1 storm (slots={connCount}, workers={workerCount}, midDispose={disposeMidStorm}) timed out after 2s.",
                    ex);
            }

            Volatile.Write(ref faultsEnabled, 0);

            if (!disposed)
            {
                // Round-robin probe across slots: every successful response MUST match its exact nonce!
                for (var s = 0; s < connCount * 2; s++)
                {
                    var probeNonce = nonce.Next();
                    try
                    {
                        var rows = await pool.QueryAsync(MakeProbeSql(probeNonce)).AsTask().WaitAsync(s_postCheckWatchdog);
                        AssertProbeResult(rows, probeNonce, "PoolChaos.PipelinePostProbe");
                    }
                    catch (TimeoutException ex)
                    {
                        throw new InvalidOperationException(
                            "PIPELINE POOL POST-PROBE DEADLOCK DETECTED: sentinel probe timed out after 1s.",
                            ex);
                    }
                    catch (Exception ex) when (IsExpectedChaosException(ex))
                    {
                    }
                }
            }
        }
        finally
        {
            Volatile.Write(ref faultsEnabled, 0);
            for (var i = 0; i < sharedStatements.Length; i++)
            {
                var stmt = Interlocked.Exchange(ref sharedStatements[i], null);
                if (stmt is not null)
                {
                    try
                    {
                        await stmt.DisposeAsync().AsTask().WaitAsync(s_postCheckWatchdog);
                    }
                    catch (TimeoutException ex)
                    {
                        throw new InvalidOperationException(
                            "PIPELINE STATEMENT DISPOSE DEADLOCK DETECTED: timed out after 1s.",
                            ex);
                    }
                    catch (Exception ex) when (IsExpectedChaosException(ex))
                    {
                    }
                }
            }

            try
            {
                await pool.DisposeAsync().AsTask().WaitAsync(s_postCheckWatchdog);
            }
            catch (TimeoutException ex)
            {
                throw new InvalidOperationException(
                    "PIPELINE POOL DISPOSE DEADLOCK DETECTED: SqlPipelinePool.DisposeAsync() timed out after 1s.",
                    ex);
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    private static async Task ExecutePipelineChaosOpAsync(
        SqlPipelinePool pool,
        ISqlPreparedStatement?[] sharedStatements,
        int opCode,
        byte opArg,
        NonceCounter nonce)
    {
        switch (opCode)
        {
            case 0: // Tagged QueryAsync (FIFO ordering / desync check)
            {
                var tag = nonce.Next();
                var rows = await pool.QueryAsync(MakeTagSql(tag));
                VerifyTagIfPresent(rows, tag, "PipelineChaos.QueryAsync");
                break;
            }

            case 1: // Parameterized QueryAsync
            {
                var rows = await pool.QueryAsync(s_paramSqls[opArg % s_paramSqls.Length], SqlParameters.Create((int)opArg));
                ConsumeRows(rows);
                break;
            }

            case 2: // ExecuteAsync
            {
                var res = await pool.ExecuteAsync("UPDATE t SET v = 1");
                _ = res.AffectedRows;
                break;
            }

            case 3: // StreamAsync with early break
            {
                var limit = opArg % 4;
                var seen = 0;
                await foreach (var row in pool.StreamAsync("SELECT v FROM pipe_chaos", default, 2))
                {
                    if (row.Count > 0 && !row.IsNull(0)) _ = row.GetInt32(0);
                    if (++seen >= limit) break;
                }

                break;
            }

            case 4: // PrepareAsync and install/swap into shared slot
            {
                var slot = opArg % sharedStatements.Length;
                var sql = (opArg & 8) != 0 ? "SELECT /*HOLE_MAYBE*/ $1::int4 AS x" : "SELECT $1::int4 AS val";
                var stmt = await pool.PrepareAsync(sql);
                var old = Interlocked.Exchange(ref sharedStatements[slot], stmt);
                if (old is not null)
                {
                    await old.DisposeAsync();
                }

                break;
            }

            case 5: // Execute shared PipelinePreparedStatement (Query / Collect / Execute / Batch / Reader / Stream)
            {
                var stmt = Volatile.Read(ref sharedStatements[opArg % sharedStatements.Length]);
                if (stmt is null)
                {
                    return;
                }

                var p = SqlParameters.Create((int)opArg);
                switch ((opArg >> 2) % 6)
                {
                    case 0:
                        ConsumeRows(await stmt.QueryAsync(p));
                        break;
                    case 1:
                        _ = await stmt.ExecuteAsync(p);
                        break;
                    case 2:
                        _ = await stmt.CollectAsync(0, static (_, row) => { if (row.Count > 0 && !row.IsNull(0)) _ = row.GetInt32(0); }, p);
                        break;
                    case 3:
                        _ = await stmt.ExecuteBatchAsync([p, SqlParameters.Create((int)opArg + 1)]);
                        break;
                    case 4:
                        await using (var reader = await stmt.ExecuteReaderAsync(p))
                        {
                            if (await reader.ReadAsync() && reader.FieldCount > 0 && !reader.IsNull(0))
                            {
                                _ = reader.GetInt32(0);
                            }
                        }

                        break;
                    default:
                        await foreach (var row in stmt.StreamAsync(p, 2))
                        {
                            if (row.Count > 0 && !row.IsNull(0)) _ = row.GetInt32(0);
                            break;
                        }

                        break;
                }

                break;
            }

            case 6: // Concurrently dispose a shared PipelinePreparedStatement
            {
                var slot = opArg % sharedStatements.Length;
                var stmt = Interlocked.Exchange(ref sharedStatements[slot], null);
                if (stmt is not null)
                {
                    await stmt.DisposeAsync();
                }

                break;
            }

            default: // 7: Cancelled operation on pipeline pool
            {
                using var cts = new CancellationTokenSource();
                var t = pool.QueryAsync("SELECT v FROM cancel_pipe", cts.Token).AsTask();
                await cts.CancelAsync();
                _ = await t;
                break;
            }
        }
    }

    // =========================================================================
    // Helpers, Thread-Safe ChaosTimeProvider, & ChaosPgServerStream
    // =========================================================================
    private static string MakeProbeSql(int nonce) =>
        string.Create(CultureInfo.InvariantCulture, $"{ProbePrefix}{nonce}*/ {nonce}");

    private static string MakeTagSql(int tag) =>
        string.Create(CultureInfo.InvariantCulture, $"{TagPrefix}{tag}*/ {tag}");

    private static void VerifyTagIfPresent(SqlRowSet rows, int expectedTag, string source)
    {
        if (rows.Count > 0 && rows.Columns.Count > 0 && !rows[0].IsNull(0))
        {
            var got = rows[0].GetInt32(0);
            if (got != expectedTag)
            {
                throw new InvalidOperationException(
                    $"PROTOCOL DESYNC ({source}): expected tag {expectedTag}, got {got}.");
            }
        }
    }

    private static void AssertProbeResult(SqlRowSet rows, int expectedNonce, string source)
    {
        if (rows.Count != 1 || rows.Columns.Count != 1 || rows[0].IsNull(0))
        {
            throw new InvalidOperationException(
                $"POOL POISONING ({source}): probe {expectedNonce} returned {rows.Count} rows, {rows.Columns.Count} cols.");
        }

        var actual = rows[0].GetInt32(0);
        if (actual != expectedNonce)
        {
            throw new InvalidOperationException(
                $"POOL POISONING ({source}): probe expected nonce {expectedNonce}, got {actual}.");
        }
    }

    private static void ConsumeRows(SqlRowSet first)
    {
        var chain = 0;
        for (SqlRowSet? rs = first; rs is not null && chain++ < 8; rs = rs.Next)
        {
            for (var r = 0; r < Math.Min(rs.Count, 16); r++)
            {
                if (rs[r].Count > 0 && !rs[r].IsNull(0)) _ = rs[r].GetInt32(0);
            }
        }
    }

    private static bool IsExpectedChaosException(Exception ex) =>
        ex is PgException or
            PgBatchException or
            SqlClientException or
            InvalidDataException or
            EndOfStreamException or
            IOException or
            TimeoutException or
            OperationCanceledException or
            ObjectDisposedException ||
        (ex is AggregateException agg &&
            agg.InnerExceptions.Count > 0 &&
            agg.InnerExceptions.All(IsExpectedChaosException));

    private sealed class NonceCounter(int start)
    {
        private int _value = start;
        public int Next() => Interlocked.Increment(ref _value);
    }

    private sealed class SharedScriptCursor(ReadOnlyMemory<byte> data)
    {
        public static SharedScriptCursor Empty { get; } = new(ReadOnlyMemory<byte>.Empty);
        private readonly ReadOnlyMemory<byte> _data = data;
        private int _pos;

        public bool TryNext(out byte value)
        {
            var idx = Interlocked.Increment(ref _pos) - 1;
            if ((uint)idx < (uint)_data.Length)
            {
                value = _data.Span[idx];
                return true;
            }

            value = 0;
            return false;
        }
    }

    private sealed class ChaosTimeProvider : TimeProvider
    {
        private readonly object _gate = new();
        private readonly List<ChaosTimer> _timers = [];
        private DateTimeOffset _utcNow = new(2026, 12, 26, 0, 0, 0, TimeSpan.Zero);
        private long _timestamp = 1_000_000;

        public override DateTimeOffset GetUtcNow()
        {
            lock (_gate) return _utcNow;
        }

        public override long GetTimestamp()
        {
            lock (_gate) return _timestamp;
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ChaosTimer(this, callback, state);
            lock (_gate)
            {
                _timers.Add(timer);
                timer.SetLocked(_timestamp, dueTime, period);
            }

            return timer;
        }

        public void Advance(TimeSpan delta)
        {
            List<(TimerCallback Callback, object? State)>? due = null;
            lock (_gate)
            {
                _utcNow += delta;
                _timestamp += Math.Max(1L, (long)(delta.TotalSeconds * TimestampFrequency));
                for (var i = _timers.Count - 1; i >= 0; i--)
                {
                    var t = _timers[i];
                    if (t.Disposed)
                    {
                        _timers.RemoveAt(i);
                        continue;
                    }

                    if (t.IsDueLocked(_timestamp))
                    {
                        (due ??= []).Add((t.Callback, t.State));
                        t.RescheduleAfterFireLocked(_timestamp);
                    }
                }
            }

            if (due is not null)
            {
                foreach (var (cb, st) in due)
                {
                    cb(st);
                }
            }
        }

        private sealed class ChaosTimer(ChaosTimeProvider owner, TimerCallback callback, object? state) : ITimer
        {
            private long _dueTicks = long.MaxValue;
            private long _periodTicks;

            public TimerCallback Callback { get; } = callback;
            public object? State { get; } = state;
            public bool Disposed { get; private set; }

            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (owner._gate)
                {
                    if (Disposed) return false;
                    SetLocked(owner._timestamp, dueTime, period);
                    return true;
                }
            }

            internal void SetLocked(long nowTicks, TimeSpan dueTime, TimeSpan period)
            {
                _dueTicks = dueTime == Timeout.InfiniteTimeSpan
                    ? long.MaxValue
                    : nowTicks + Math.Max(1L, (long)(dueTime.TotalSeconds * owner.TimestampFrequency));
                _periodTicks = period == Timeout.InfiniteTimeSpan || period <= TimeSpan.Zero
                    ? 0
                    : Math.Max(1L, (long)(period.TotalSeconds * owner.TimestampFrequency));
            }

            internal bool IsDueLocked(long nowTicks) => !Disposed && nowTicks >= _dueTicks;

            internal void RescheduleAfterFireLocked(long nowTicks)
            {
                _dueTicks = _periodTicks > 0 ? nowTicks + _periodTicks : long.MaxValue;
            }

            public void Dispose()
            {
                lock (owner._gate) Disposed = true;
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class ChaosPgServerStream : Stream
    {
        private static readonly byte[] s_notice = FuzzHelpers.Frame((byte)'N', Encoding.UTF8.GetBytes("SNOTICE\0C00000\0Mchaos notice\0\0"));
        private static readonly byte[] s_parseComplete = FuzzHelpers.Frame((byte)'1', []);
        private static readonly byte[] s_bindComplete = FuzzHelpers.Frame((byte)'2', []);
        private static readonly byte[] s_closeComplete = FuzzHelpers.Frame((byte)'3', []);
        private static readonly byte[] s_noData = FuzzHelpers.Frame((byte)'n', []);
        private static readonly byte[] s_paramDesc1Int = FuzzHelpers.Frame((byte)'t', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.Int32BE(23)));
        private static readonly byte[] s_rowDescTextInt = FuzzHelpers.Frame((byte)'T', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 0)));
        private static readonly byte[] s_rowDescBinInt = FuzzHelpers.Frame((byte)'T', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 1)));
        private static readonly byte[] s_cmdBegin = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("BEGIN"));
        private static readonly byte[] s_cmdCommit = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COMMIT"));
        private static readonly byte[] s_cmdRollback = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("ROLLBACK"));
        private static readonly byte[] s_cmdUpdate3 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("UPDATE 3"));
        private static readonly byte[] s_cmdSelect1 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 1"));
        private static readonly byte[] s_errRecoverable = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C42601\0Mchaos error\0\0"));
        private static readonly byte[] s_errFailedTx = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C25P02\0Mtx aborted\0\0"));
        private static readonly byte[] s_errFatal = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mchaos fatal\0\0"));
        private static readonly byte[] s_readyIdle = FuzzHelpers.Frame((byte)'Z', [(byte)'I']);
        private static readonly byte[] s_readyTx = FuzzHelpers.Frame((byte)'Z', [(byte)'T']);
        private static readonly byte[] s_readyFailedTx = FuzzHelpers.Frame((byte)'Z', [(byte)'E']);

        private readonly object _gate = new();
        private readonly SharedScriptCursor _script;
        private readonly int _chunkMode;
        private readonly bool _asyncYield;
        private readonly Func<bool> _faultsAllowed;
        private readonly Dictionary<string, (string Sql, bool HasRows)> _statements = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _portals = new(StringComparer.Ordinal);
        private byte[] _inBuf = new byte[512];
        private int _inLen;
        private byte[] _outBuf = new byte[1024];
        private int _outReadPos;
        private int _outWritePos;
        private byte _txStatus = (byte)'I';
        private bool _inErrorState;
        private bool _faultEof;
        private bool _disposed;

        public ChaosPgServerStream(
            SharedScriptCursor script,
            int chunkMode,
            bool asyncYield,
            Func<bool> faultsAllowed)
        {
            _script = script;
            _chunkMode = chunkMode & 7;
            _asyncYield = asyncYield;
            _faultsAllowed = faultsAllowed;
        }

        public bool RequireIdleOnProbe { get; set; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || buffer.IsEmpty) return 0;
                var avail = _outWritePos - _outReadPos;
                if (avail <= 0) return 0;
                var chunk = _chunkMode switch { 0 => avail, 1 => 1, 2 => 3, 3 => 7, _ => Math.Min(avail, 23) };
                var toCopy = Math.Min(Math.Min(buffer.Length, avail), chunk);
                _outBuf.AsSpan(_outReadPos, toCopy).CopyTo(buffer);
                _outReadPos += toCopy;
                if (_outReadPos == _outWritePos) { _outReadPos = 0; _outWritePos = 0; }
                return toCopy;
            }
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if (_asyncYield) await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            return Read(buffer.AsSpan(offset, count));
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_asyncYield) await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            return Read(buffer.Span);
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || _faultEof || buffer.IsEmpty) return;
                if (_inBuf.Length < _inLen + buffer.Length)
                {
                    Array.Resize(ref _inBuf, Math.Max(_inBuf.Length * 2, _inLen + buffer.Length));
                }

                buffer.CopyTo(_inBuf.AsSpan(_inLen));
                _inLen += buffer.Length;
                ProcessIncomingLocked();
            }
        }

        public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if (_asyncYield) await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.AsSpan(offset, count));
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_asyncYield) await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.Span);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            lock (_gate) { _disposed = true; _faultEof = true; }
            base.Dispose(disposing);
        }

        private void ProcessIncomingLocked()
        {
            var offset = 0;
            while (!_faultEof && offset + 5 <= _inLen)
            {
                var msgType = _inBuf[offset];
                var msgLen = BinaryPrimitives.ReadInt32BigEndian(_inBuf.AsSpan(offset + 1, 4));
                if (msgLen < 4 || _inLen - offset < 1 + msgLen) break;
                var payload = _inBuf.AsSpan(offset + 5, msgLen - 4);
                offset += 1 + msgLen;

                switch (msgType)
                {
                    case (byte)'X': _faultEof = true; break;
                    case (byte)'Q': HandleSimpleQueryLocked(ReadCString(payload, out _)); break;
                    case (byte)'P': if (!_inErrorState) HandleParseLocked(payload); break;
                    case (byte)'B': if (!_inErrorState) HandleBindLocked(payload); break;
                    case (byte)'D': if (!_inErrorState) HandleDescribeLocked(payload); break;
                    case (byte)'E': if (!_inErrorState) HandleExecuteLocked(payload); break;
                    case (byte)'C': if (!_inErrorState) HandleCloseLocked(payload); break;
                    case (byte)'S': _inErrorState = false; EnqueueReadyForQuery(); break;
                }
            }

            if (offset > 0)
            {
                var rem = _inLen - offset;
                if (rem > 0) _inBuf.AsSpan(offset, rem).CopyTo(_inBuf);
                _inLen = rem;
            }
        }

        private void HandleSimpleQueryLocked(string sql)
        {
            if (TryExtractMarker(sql, ProbePrefix, out var probeNonce))
            {
                if (RequireIdleOnProbe && _txStatus != (byte)'I')
                {
                    throw new InvalidOperationException(
                        $"POOL POISONING: Sentinel probe executed in tx state '{(char)_txStatus}' instead of 'I'.");
                }

                Enqueue(s_rowDescTextInt);
                EnqueueTextIntRow(probeNonce);
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.StartsWith("BEGIN", StringComparison.OrdinalIgnoreCase))
            {
                if (_txStatus == (byte)'E') { Enqueue(s_errFailedTx); EnqueueReadyForQuery(); return; }
                _txStatus = (byte)'T';
                Enqueue(s_cmdBegin);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.Equals("COMMIT", StringComparison.OrdinalIgnoreCase))
            {
                _txStatus = (byte)'I';
                Enqueue(s_cmdCommit);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.Equals("ROLLBACK", StringComparison.OrdinalIgnoreCase))
            {
                _txStatus = (byte)'I';
                Enqueue(s_cmdRollback);
                EnqueueReadyForQuery();
                return;
            }

            if (_txStatus == (byte)'E')
            {
                Enqueue(s_errFailedTx);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.Contains(';', StringComparison.Ordinal))
            {
                Enqueue(s_rowDescTextInt);
                EnqueueTextIntRow(101);
                EnqueueTextIntRow(102);
                Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 2")));
                Enqueue(s_cmdUpdate3);
                Enqueue(s_rowDescTextInt);
                EnqueueTextIntRow(201);
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
                return;
            }

            var hasTag = TryExtractMarker(sql, TagPrefix, out var tagVal);
            if (!_faultsAllowed() || !_script.TryNext(out var action))
            {
                Enqueue(s_rowDescTextInt);
                EnqueueTextIntRow(hasTag ? tagVal : 1);
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
                return;
            }

            if ((action & 64) != 0) Enqueue(s_notice);

            switch (action & 15)
            {
                case 7: // Recoverable ERROR
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    break;
                case 8: // FATAL
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    break;
                case 9: // EOF mid-frame
                    Enqueue(s_rowDescTextInt);
                    Enqueue([(byte)'D', 0, 0, 0, 11, 0, 1]);
                    _faultEof = true;
                    break;
                case 10: // Corrupt frame
                    Enqueue(FuzzHelpers.Frame((byte)'?', [1, 2]));
                    _faultEof = true;
                    break;
                default:
                    Enqueue(s_rowDescTextInt);
                    var rows = 1 + ((action >> 4) & 3);
                    for (var r = 0; r < rows; r++) EnqueueTextIntRow(hasTag ? tagVal : r + 1);
                    Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString(
                        string.Create(CultureInfo.InvariantCulture, $"SELECT {rows}"))));
                    EnqueueReadyForQuery();
                    break;
            }
        }

        private void HandleParseLocked(ReadOnlySpan<byte> payload)
        {
            var stmtName = ReadCString(payload, out var next);
            var sql = ReadCString(payload[next..], out _);
            if (_txStatus == (byte)'E')
            {
                _inErrorState = true;
                Enqueue(s_errFailedTx);
                return;
            }

            // Occasionally fail Parse on "HOLE_MAYBE" so SqlPipelinePool creates a statement hole and runs RepairAsync!
            if (_faultsAllowed() && sql.Contains("/*HOLE_MAYBE*/", StringComparison.Ordinal) &&
                _script.TryNext(out var b) && (b & 3) == 0)
            {
                _inErrorState = true;
                Enqueue(s_errRecoverable);
                return;
            }

            var hasRows = !sql.StartsWith("UPDATE", StringComparison.OrdinalIgnoreCase);
            _statements[stmtName] = (sql, hasRows);
            Enqueue(s_parseComplete);
        }

        private void HandleBindLocked(ReadOnlySpan<byte> payload)
        {
            var portal = ReadCString(payload, out var next);
            var stmt = ReadCString(payload[next..], out _);
            if (_txStatus == (byte)'E')
            {
                _inErrorState = true;
                Enqueue(s_errFailedTx);
                return;
            }

            _portals[portal] = stmt;
            Enqueue(s_bindComplete);
        }

        private void HandleDescribeLocked(ReadOnlySpan<byte> payload)
        {
            if (payload.Length < 2) return;
            var kind = payload[0];
            var name = ReadCString(payload[1..], out _);
            var stmtName = kind == (byte)'S' ? name : (_portals.TryGetValue(name, out var s) ? s : string.Empty);
            var hasRows = !_statements.TryGetValue(stmtName, out var info) || info.HasRows;
            if (kind == (byte)'S') Enqueue(s_paramDesc1Int);
            Enqueue(hasRows ? s_rowDescBinInt : s_noData);
        }

        private void HandleExecuteLocked(ReadOnlySpan<byte> payload)
        {
            var portal = ReadCString(payload, out _);
            var stmt = _portals.TryGetValue(portal, out var s) ? s : string.Empty;
            var hasRows = !_statements.TryGetValue(stmt, out var info) || info.HasRows;
            if (!hasRows)
            {
                Enqueue(s_cmdUpdate3);
                return;
            }

            if (!_faultsAllowed() || !_script.TryNext(out var action))
            {
                Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(FuzzHelpers.Int32BE(1))));
                Enqueue(s_cmdSelect1);
                return;
            }

            switch (action & 15)
            {
                case 7:
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    _inErrorState = true;
                    Enqueue(s_errRecoverable);
                    break;
                case 8:
                    _inErrorState = true;
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    break;
                case 9:
                    Enqueue([(byte)'D', 0, 0, 0, 10, 0, 1]);
                    _faultEof = true;
                    break;
                default:
                    var count = 1 + ((action >> 4) & 3);
                    for (var r = 0; r < count; r++)
                    {
                        Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(FuzzHelpers.Int32BE(r + 10))));
                    }

                    Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString(
                        string.Create(CultureInfo.InvariantCulture, $"SELECT {count}"))));
                    break;
            }
        }

        private void HandleCloseLocked(ReadOnlySpan<byte> payload)
        {
            if (payload.Length >= 2)
            {
                var name = ReadCString(payload[1..], out _);
                if (payload[0] == (byte)'S') _statements.Remove(name);
                else _portals.Remove(name);
            }

            Enqueue(s_closeComplete);
        }

        private void EnqueueReadyForQuery() =>
            Enqueue(_txStatus switch { (byte)'T' => s_readyTx, (byte)'E' => s_readyFailedTx, _ => s_readyIdle });

        private void EnqueueTextIntRow(int value)
        {
            var utf8 = Encoding.UTF8.GetBytes(value.ToString(CultureInfo.InvariantCulture));
            Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(utf8)));
        }

        private void Enqueue(ReadOnlySpan<byte> bytes)
        {
            if (_outReadPos > 0 && _outBuf.Length - _outWritePos < bytes.Length)
            {
                var rem = _outWritePos - _outReadPos;
                _outBuf.AsSpan(_outReadPos, rem).CopyTo(_outBuf);
                _outReadPos = 0;
                _outWritePos = rem;
            }

            if (_outBuf.Length - _outWritePos < bytes.Length)
            {
                Array.Resize(ref _outBuf, Math.Max(_outBuf.Length * 2, _outWritePos + bytes.Length));
            }

            bytes.CopyTo(_outBuf.AsSpan(_outWritePos));
            _outWritePos += bytes.Length;
        }

        private static string ReadCString(ReadOnlySpan<byte> span, out int nextOffset)
        {
            var nul = span.IndexOf((byte)0);
            if (nul < 0) { nextOffset = span.Length; return Encoding.UTF8.GetString(span); }
            nextOffset = nul + 1;
            return Encoding.UTF8.GetString(span[..nul]);
        }

        private static bool TryExtractMarker(string sql, string prefix, out int value)
        {
            if (sql.StartsWith(prefix, StringComparison.Ordinal))
            {
                var end = sql.IndexOf("*/", prefix.Length, StringComparison.Ordinal);
                if (end > prefix.Length &&
                    int.TryParse(sql.AsSpan(prefix.Length, end - prefix.Length), NumberStyles.Integer, CultureInfo.InvariantCulture, out value))
                {
                    return true;
                }
            }

            value = 0;
            return false;
        }
    }
}
