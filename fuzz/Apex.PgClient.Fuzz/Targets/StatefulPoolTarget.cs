using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class StatefulPoolTarget
{
    private const string ProbePrefix = "SELECT /*PROBE:";
    private const string TagPrefix = "SELECT /*TAG:";

    // Non-existent Unix socket directory so if PgCancellation triggers TryCancelRequestAsync,
    // ConnectAsync fails instantaneously with ENOENT (zero DNS / zero TCP / zero timeout).
    private const string FastFailCancelUnixDir = "/nonexistent-apex-fuzz-cancel";

    private static readonly string[] s_paramSqls =
    [
        "SELECT $1::int4 AS a",
        "SELECT $1::int4 AS b",
        "SELECT $1::int4 AS c",
        "SELECT $1::int4 AS d",
    ];

    private static readonly TimeSpan s_deadlockGuard = TimeSpan.FromSeconds(5);

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        var mode = data[0] % 4;
        var flags = data[1];
        var rawOpCount = 4 + (data[2] % 9); // 4..12 operations
        var bytes = data[3..].ToArray();

        RunAsync(mode, flags, rawOpCount, bytes)
            .WaitAsync(s_deadlockGuard)
            .GetAwaiter()
            .GetResult();
    }

    private static async Task RunAsync(int mode, byte flags, int opCount, byte[] bytes)
    {
        var chunkMode = flags & 7;
        var cachePrepared = (flags & 8) != 0;
        var doStartup = (flags & 16) != 0;
        var maxPoolSize = ((flags >> 5) & 1) + 1;
        var pipeliningLimit = ((flags >> 6) & 3) switch
        {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => 8,
        };

        var opBytesLen = Math.Min(bytes.Length, opCount * 2);
        var opBytes = bytes.AsMemory(0, opBytesLen);
        var scriptBytes = opBytesLen < bytes.Length
            ? bytes.AsMemory(opBytesLen)
            : ReadOnlyMemory<byte>.Empty;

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

        switch (mode)
        {
            case 0:
            case 1:
                await RunConnectionPoolModeAsync(
                    connectOptions,
                    opBytes,
                    scriptBytes,
                    chunkMode,
                    doStartup,
                    maxPoolSize,
                    waitQueueLimit: mode == 0 ? 2 : 0);
                break;

            case 2:
                await RunDirectConnectionModeAsync(
                    connectOptions,
                    opBytes,
                    scriptBytes,
                    chunkMode,
                    doStartup);
                break;

            default:
                await RunPipelinePoolModeAsync(
                    connectOptions,
                    opBytes,
                    scriptBytes,
                    chunkMode,
                    doStartup);
                break;
        }
    }

    private static async Task RunConnectionPoolModeAsync(
        PgConnectOptions connectOptions,
        ReadOnlyMemory<byte> opBytes,
        ReadOnlyMemory<byte> scriptBytes,
        int chunkMode,
        bool doStartup,
        int maxPoolSize,
        int waitQueueLimit)
    {
        var timeProvider = new ManualTimeProvider();
        var scriptCursor = new SharedScriptCursor(scriptBytes);
        var tracked = new List<(PgConnection Conn, ScriptedPgServerStream Stream)>();
        var nonce = new NonceCounter(700_000);

        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = maxPoolSize,
            MaximumWaitQueueSize = waitQueueLimit,
            AcquisitionTimeout = Timeout.InfiniteTimeSpan,
            IdleTimeout = TimeSpan.FromSeconds(30),
            MaximumLifetime = TimeSpan.FromSeconds(120),
            CleanerPeriod = TimeSpan.Zero,
        };

        var pool = new SqlConnectionPool<PgConnection>(
            poolOptions,
            async ct =>
            {
                ct.ThrowIfCancellationRequested();
                var stream = new ScriptedPgServerStream(
                    scriptCursor,
                    chunkMode,
                    awaitingStartup: doStartup)
                {
                    RequireIdleOnProbe = true,
                };
                var conn = PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);
                conn.Notice += static n => { _ = n.Message; };
                conn.Notification += static n => { _ = n.Payload; };
                if (doStartup)
                {
                    await PgInternals.InitializeAsync(conn, ct);
                }

                lock (tracked)
                {
                    tracked.Add((conn, stream));
                }

                return conn;
            },
            static connection => connection.IsReadyForPool,
            timeProvider);

        try
        {
            var ops = opBytes.Length / 2;
            for (var i = 0; i < ops; i++)
            {
                var opCode = opBytes.Span[i * 2] % 12;
                var opArg = opBytes.Span[(i * 2) + 1];

                try
                {
                    await ExecutePoolOperationAsync(pool, timeProvider, tracked, opCode, opArg, nonce);
                }
                catch (Exception ex) when (IsExpectedStatefulException(ex))
                {
                }

                // After every completed operation (with zero leases held), probe the pool.
                // Since SqlConnectionPool pops LIFO, if the prior connection stayed reusable,
                // this probe runs on THAT EXACT connection and catches any protocol desync or
                // pool poisoning (unread frames, leftover rows, or non-idle tx status).
                await VerifyPoolProbeAsync(pool, nonce.Next());
            }

            // Final multi-slot hygiene check: rent every currently idle physical connection
            // simultaneously and probe each one with a unique tagged nonce!
            var idleCount = Math.Min(pool.Size, maxPoolSize);
            if (idleCount > 0)
            {
                var leases = new List<ISqlConnection>(idleCount);
                try
                {
                    for (var slot = 0; slot < idleCount; slot++)
                    {
                        leases.Add(await pool.GetConnectionAsync());
                    }

                    foreach (var lease in leases)
                    {
                        await VerifyConnectionProbeAsync(lease, nonce.Next());
                    }
                }
                finally
                {
                    foreach (var lease in leases)
                    {
                        await lease.DisposeAsync();
                    }
                }
            }
        }
        finally
        {
            await pool.DisposeAsync();
        }

        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"POOL HYGIENE VIOLATION: SqlConnectionPool.Size was {pool.Size} after DisposeAsync().");
        }
    }

    private static async Task ExecutePoolOperationAsync(
        SqlConnectionPool<PgConnection> pool,
        ManualTimeProvider timeProvider,
        List<(PgConnection Conn, ScriptedPgServerStream Stream)> tracked,
        int opCode,
        byte opArg,
        NonceCounter nonce)
    {
        switch (opCode)
        {
            case 0: // One-shot simple QueryAsync with optional tag check
            {
                var tag = nonce.Next();
                var rows = await pool.QueryAsync(MakeTagSql(tag));
                if (rows.Count > 0 && rows.Columns.Count > 0 && !rows[0].IsNull(0))
                {
                    var got = rows[0].GetInt32(0);
                    if (got != tag)
                    {
                        throw new InvalidOperationException(
                            $"PROTOCOL DESYNC: tagged QueryAsync expected {tag}, got {got}.");
                    }
                }

                break;
            }

            case 1: // One-shot parameterized extended QueryAsync (exercises prepared statement cache + LRU eviction)
            {
                var sql = s_paramSqls[opArg % s_paramSqls.Length];
                var rows = await pool.QueryAsync(sql, SqlParameters.Create((int)opArg));
                ConsumeRowSet(rows);
                break;
            }

            case 2: // One-shot ExecuteAsync (simple or parameterized)
            {
                var result = (opArg & 1) == 0
                    ? await pool.ExecuteAsync("UPDATE t SET v = 1")
                    : await pool.ExecuteAsync(s_paramSqls[opArg % s_paramSqls.Length], SqlParameters.Create((int)opArg));
                _ = result.AffectedRows;
                _ = result.CommandTag;
                break;
            }

            case 3: // One-shot ExecuteReaderAsync -> read k rows -> early DisposeAsync()
            {
                var maxRowsToRead = opArg % 5; // 0, 1, 2, 3, or 4
                var sql = (opArg & 8) == 0 ? "SELECT v FROM multi" : s_paramSqls[opArg % s_paramSqls.Length];
                var parameters = (opArg & 8) == 0 ? default : SqlParameters.Create((int)opArg);
                await using var reader = await pool.ExecuteReaderAsync(sql, parameters);
                var count = 0;
                while (count < maxRowsToRead && await reader.ReadAsync())
                {
                    if (reader.FieldCount > 0 && !reader.IsNull(0))
                    {
                        _ = reader.GetInt32(0);
                    }

                    count++;
                }

                break;
            }

            case 4: // One-shot ExecuteResultReaderAsync (multi-statement) -> advance k results/rows -> early DisposeAsync()
            {
                var maxResults = (opArg & 3) + 1;
                var maxRows = (opArg >> 2) & 3;
                await using var reader = await ((ISqlResultReaderConnection)pool).ExecuteResultReaderAsync(
                    "SELECT 1; UPDATE t SET v = 2; SELECT 2; SELECT 3",
                    default,
                    CancellationToken.None);
                var boundary = (ISqlResultBoundaryReader)reader;
                var resultsRead = 0;
                var hasRow = await boundary.InitializeAsync();
                while (resultsRead < maxResults)
                {
                    var rowsRead = 0;
                    while (hasRow && rowsRead < maxRows)
                    {
                        if (reader.FieldCount > 0 && !reader.IsNull(0))
                        {
                            _ = reader.GetInt32(0);
                        }

                        rowsRead++;
                        hasRow = await reader.ReadAsync();
                    }

                    _ = ((ISqlRecordsAffectedReader)reader).RecordsAffected;
                    resultsRead++;
                    if (resultsRead >= maxResults || !await boundary.NextResultAsync())
                    {
                        break;
                    }

                    hasRow = await boundary.InitializeAsync();
                }

                break;
            }

            case 5: // One-shot StreamAsync -> break early after k rows
            {
                var breakAfter = opArg % 5;
                var fetchSize = ((opArg >> 3) & 3) + 1;
                var seen = 0;
                await foreach (var row in pool.StreamAsync("SELECT v FROM stream_tbl", default, fetchSize))
                {
                    if (row.Count > 0 && !row.IsNull(0))
                    {
                        _ = row.GetInt32(0);
                    }

                    if (++seen >= breakAfter)
                    {
                        break;
                    }
                }

                break;
            }

            case 6: // Leased connection: PrepareAsync + execute + early reader + optional lease-before-child dispose (pinning)
            {
                var pinLeaseBeforeChild = (opArg & 1) != 0;
                var lease = await pool.GetConnectionAsync();
                try
                {
                    if ((opArg & 2) != 0)
                    {
                        var stmt = await lease.PrepareAsync("SELECT $1::int4 AS val");
                        try
                        {
                            if (pinLeaseBeforeChild)
                            {
                                // Dispose lease while prepared statement is still active;
                                // Lease must stay pinned until stmt.DisposeAsync() completes.
                                await lease.DisposeAsync();
                            }

                            var rows = await stmt.QueryAsync(SqlParameters.Create((int)opArg));
                            ConsumeRowSet(rows);

                            if ((opArg & 4) != 0)
                            {
                                var collected = 0;
                                collected = await stmt.CollectAsync(
                                    collected,
                                    static (acc, row) =>
                                    {
                                        if (row.Count > 0 && !row.IsNull(0))
                                        {
                                            _ = row.GetInt32(0);
                                        }
                                    },
                                    SqlParameters.Create((int)opArg + 1));
                            }
                        }
                        finally
                        {
                            await stmt.DisposeAsync();
                        }
                    }
                    else
                    {
                        var reader = await lease.ExecuteReaderAsync("SELECT v FROM lease_reader");
                        try
                        {
                            if (pinLeaseBeforeChild)
                            {
                                await lease.DisposeAsync();
                            }

                            var toRead = (opArg >> 2) & 3;
                            for (var r = 0; r < toRead && await reader.ReadAsync(); r++)
                            {
                                if (reader.FieldCount > 0 && !reader.IsNull(0))
                                {
                                    _ = reader.GetInt32(0);
                                }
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

            case 7: // Leased transaction: Begin -> query -> Commit / Rollback / uncommitted auto-rollback
            {
                await using var lease = await pool.GetConnectionAsync();
                var tx = await lease.BeginTransactionAsync();
                try
                {
                    if ((opArg & 1) != 0)
                    {
                        var rows = await lease.QueryAsync("SELECT v FROM tx_tbl");
                        ConsumeRowSet(rows);
                    }

                    switch ((opArg >> 1) % 3)
                    {
                        case 0:
                            await tx.CommitAsync();
                            break;
                        case 1:
                            await tx.RollbackAsync();
                            break;
                        default:
                            // Leave uncommitted: tx.DisposeAsync() must auto-rollback so connection
                            // returns to 'I' (idle) before returning to pool!
                            break;
                    }
                }
                finally
                {
                    await tx.DisposeAsync();
                }

                break;
            }

            case 8: // Raw BEGIN left open on lease -> pool MUST evict (never recycle a 'T' connection)
            {
                await using var lease = await pool.GetConnectionAsync();
                _ = await lease.ExecuteAsync("BEGIN");
                if ((opArg & 1) != 0)
                {
                    _ = await lease.QueryAsync("SELECT v FROM raw_tx");
                }

                break;
            }

            case 9: // Cancellation paths (pre-canceled, waiter-queue cancellation, or mid-read cancel)
            {
                switch (opArg % 3)
                {
                    case 0: // Pre-canceled token on pool & lease
                    {
                        using var cts = new CancellationTokenSource();
                        cts.Cancel();
                        try
                        {
                            _ = await pool.QueryAsync("SELECT 1", cts.Token);
                        }
                        catch (OperationCanceledException)
                        {
                        }

                        await using var lease = await pool.GetConnectionAsync();
                        try
                        {
                            _ = await lease.QueryAsync("SELECT 1", cts.Token);
                        }
                        catch (OperationCanceledException)
                        {
                        }

                        break;
                    }

                    case 1: // Waiter queue contention: fill all slots, enqueue a waiter, then cancel or release
                    {
                        var held = new List<ISqlConnection>();
                        try
                        {
                            // Acquire until full (at most 2 leases)
                            for (var k = 0; k < 2; k++)
                            {
                                var acquireTask = pool.GetConnectionAsync().AsTask();
                                if (!acquireTask.IsCompleted)
                                {
                                    // Pool is already full! Use this waiter to test handoff on release.
                                    var first = held[0];
                                    held.RemoveAt(0);
                                    await first.DisposeAsync();
                                    held.Add(await acquireTask);
                                    break;
                                }

                                held.Add(await acquireTask);
                            }

                            if (held.Count > 0)
                            {
                                using var waiterCts = new CancellationTokenSource();
                                var queued = pool.GetConnectionAsync(waiterCts.Token).AsTask();
                                if (!queued.IsCompleted)
                                {
                                    if ((opArg & 8) != 0)
                                    {
                                        waiterCts.Cancel();
                                        try
                                        {
                                            await using var never = await queued;
                                        }
                                        catch (OperationCanceledException)
                                        {
                                        }
                                    }
                                    else
                                    {
                                        var released = held[0];
                                        held.RemoveAt(0);
                                        await released.DisposeAsync();
                                        held.Add(await queued);
                                    }
                                }
                                else
                                {
                                    // Could be full wait-queue SqlClientException or immediate acquisition
                                    try
                                    {
                                        held.Add(await queued);
                                    }
                                    catch (SqlClientException)
                                    {
                                    }
                                }
                            }
                        }
                        finally
                        {
                            foreach (var l in held)
                            {
                                await l.DisposeAsync();
                            }
                        }

                        break;
                    }

                    default: // Mid-read cancellation on a reader (triggers PgRowReader.Cancel + fast-fail cancel socket)
                    {
                        using var cts = new CancellationTokenSource();
                        await using var lease = await pool.GetConnectionAsync();
                        ScriptedPgServerStream? targetStream = null;
                        lock (tracked)
                        {
                            for (var k = tracked.Count - 1; k >= 0; k--)
                            {
                                if (tracked[k].Conn.IsUsable)
                                {
                                    targetStream = tracked[k].Stream;
                                    break;
                                }
                            }
                        }

                        if (targetStream is not null)
                        {
                            targetStream.SetOneShotBeforeReadHook(() =>
                            {
                                try { cts.Cancel(); }
                                catch (ObjectDisposedException) { }
                            });
                        }
                        else
                        {
                            cts.Cancel();
                        }

                        try
                        {
                            await using var reader = await lease.ExecuteReaderAsync("SELECT v FROM cancel_tbl", default, cts.Token);
                            try
                            {
                                while (await reader.ReadAsync(cts.Token))
                                {
                                    cts.Cancel();
                                }
                            }
                            catch (OperationCanceledException)
                            {
                            }
                        }
                        finally
                        {
                            targetStream?.SetOneShotBeforeReadHook(null);
                        }

                        break;
                    }
                }

                break;
            }

            case 10: // Concurrent pipelined commands on a leased connection + FIFO tag ordering check
            {
                await using var lease = await pool.GetConnectionAsync();
                var burstCount = 2 + (opArg % 3); // 2..4 concurrent commands
                var tags = new int[burstCount];
                var tasks = new Task<SqlRowSet>[burstCount];

                for (var k = 0; k < burstCount; k++)
                {
                    tags[k] = nonce.Next();
                    tasks[k] = lease.QueryAsync(MakeTagSql(tags[k])).AsTask();
                }

                // Also fire a pre-canceled command in the same pipelined burst
                using var preCanceled = new CancellationTokenSource();
                preCanceled.Cancel();
                var canceledTask = lease.QueryAsync("SELECT 1", preCanceled.Token).AsTask();

                for (var k = 0; k < burstCount; k++)
                {
                    try
                    {
                        var rows = await tasks[k];
                        if (rows.Count > 0 && rows.Columns.Count > 0 && !rows[0].IsNull(0))
                        {
                            var got = rows[0].GetInt32(0);
                            if (got != tags[k])
                            {
                                throw new InvalidOperationException(
                                    $"PIPELINE ORDERING VIOLATION: slot {k} expected tag {tags[k]}, got {got}.");
                            }
                        }
                    }
                    catch (Exception ex) when (IsExpectedStatefulException(ex))
                    {
                    }
                }

                try
                {
                    _ = await canceledTask;
                }
                catch (Exception ex) when (IsExpectedStatefulException(ex))
                {
                }

                break;
            }

            default: // Deterministic virtual clock advance + CleanAsync (IdleTimeout & MaximumLifetime eviction)
            {
                var advanceSeconds = (opArg & 3) switch
                {
                    0 => 10,
                    1 => 35,  // triggers IdleTimeout (30s)
                    2 => 125, // triggers MaximumLifetime (120s)
                    _ => 1,
                };
                timeProvider.Advance(TimeSpan.FromSeconds(advanceSeconds));
                await pool.CleanAsync();
                break;
            }
        }
    }

    private static async Task RunDirectConnectionModeAsync(
        PgConnectOptions connectOptions,
        ReadOnlyMemory<byte> opBytes,
        ReadOnlyMemory<byte> scriptBytes,
        int chunkMode,
        bool doStartup)
    {
        var scriptCursor = new SharedScriptCursor(scriptBytes);
        var stream = new ScriptedPgServerStream(scriptCursor, chunkMode, awaitingStartup: doStartup);
        var conn = PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);
        conn.Notice += static n => { _ = n.Message; _ = n.SqlState; };
        conn.Notification += static n => { _ = n.Channel; _ = n.Payload; };

        var nonce = new NonceCounter(800_000);
        try
        {
            if (doStartup)
            {
                await PgInternals.InitializeAsync(conn, CancellationToken.None);
            }

            var ops = opBytes.Length / 2;
            for (var i = 0; i < ops; i++)
            {
                if (!conn.IsUsable)
                {
                    break;
                }

                var opCode = opBytes.Span[i * 2] % 11;
                var opArg = opBytes.Span[(i * 2) + 1];

                try
                {
                    await ExecuteDirectConnectionOpAsync(conn, stream, opCode, opArg, nonce);
                }
                catch (Exception ex) when (IsExpectedStatefulException(ex))
                {
                }

                if (conn.IsReadyForPool)
                {
                    if (stream.HasUnreadResponseBytes)
                    {
                        throw new InvalidOperationException(
                            "PROTOCOL DESYNC: Connection reported IsReadyForPool == true while unread response bytes remained on the wire.");
                    }

                    stream.RequireIdleOnProbe = true;
                    await VerifyConnectionProbeAsync(conn, nonce.Next());
                    stream.RequireIdleOnProbe = false;
                }
            }
        }
        finally
        {
            await conn.DisposeAsync();
        }

        if (conn.IsUsable || conn.IsReadyForPool)
        {
            throw new InvalidOperationException(
                "CONNECTION HYGIENE VIOLATION: PgConnection remained Usable/ReadyForPool after DisposeAsync().");
        }
    }

    private static async Task ExecuteDirectConnectionOpAsync(
        PgConnection conn,
        ScriptedPgServerStream stream,
        int opCode,
        byte opArg,
        NonceCounter nonce)
    {
        switch (opCode)
        {
            case 0: // Simple QueryAsync with tag verification
            {
                var tag = nonce.Next();
                var rows = await conn.QueryAsync(MakeTagSql(tag));
                if (rows.Count > 0 && rows.Columns.Count > 0 && !rows[0].IsNull(0))
                {
                    var got = rows[0].GetInt32(0);
                    if (got != tag)
                    {
                        throw new InvalidOperationException(
                            $"PROTOCOL DESYNC: direct QueryAsync expected {tag}, got {got}.");
                    }
                }

                break;
            }

            case 1: // Parameterized extended QueryAsync (cached & uncached)
            {
                var sql = s_paramSqls[opArg % s_paramSqls.Length];
                var rows = await conn.QueryAsync(sql, SqlParameters.Create((int)opArg));
                ConsumeRowSet(rows);
                break;
            }

            case 2: // QueryTypedAsync & ExecuteTypedAsync
            {
                var pgParams = PgParameters.Create(PgParameter.Create(PgType.Integer, (int)opArg));
                if ((opArg & 1) == 0)
                {
                    var rows = await conn.QueryTypedAsync("SELECT $1::int4", pgParams);
                    ConsumeRowSet(rows);
                }
                else
                {
                    var res = await conn.ExecuteTypedAsync("UPDATE t SET v = $1::int4", pgParams);
                    _ = res.AffectedRows;
                }

                break;
            }

            case 3: // ExecuteBatchAsync (2-4 commands, exercising normal & mid-batch errors)
            {
                var batch = new PgBatch();
                var cmdCount = 2 + (opArg % 3);
                for (var c = 0; c < cmdCount; c++)
                {
                    if ((c & 1) == 0)
                    {
                        batch.Add("SELECT $1::int4", PgParameters.Create(PgParameter.Create(PgType.Integer, c + opArg)));
                    }
                    else
                    {
                        batch.Add("SELECT 1");
                    }
                }

                var reader = await conn.ExecuteBatchAsync(batch);
                foreach (var rs in reader)
                {
                    ConsumeRowSet(rs);
                }

                break;
            }

            case 4: // ExecuteReaderAsync -> read k rows -> early dispose
            {
                var maxRows = opArg % 5;
                await using var reader = await conn.ExecuteReaderAsync("SELECT v FROM direct_reader");
                for (var r = 0; r < maxRows && await reader.ReadAsync(); r++)
                {
                    if (reader.FieldCount > 0 && !reader.IsNull(0))
                    {
                        _ = reader.GetInt32(0);
                    }
                }

                break;
            }

            case 5: // ExecuteResultReaderAsync (multi-statement) -> advance k results -> early dispose
            {
                var maxResults = (opArg & 3) + 1;
                var maxRows = (opArg >> 2) & 3;
                await using var reader = await conn.ExecuteResultReaderAsync(
                    "SELECT 1; UPDATE t SET v = 1; SELECT 2",
                    default,
                    CancellationToken.None);
                var boundary = (ISqlResultBoundaryReader)reader;
                var hasRow = await boundary.InitializeAsync();
                var resultCount = 0;
                while (resultCount < maxResults)
                {
                    var rowCount = 0;
                    while (hasRow && rowCount < maxRows)
                    {
                        if (reader.FieldCount > 0 && !reader.IsNull(0))
                        {
                            _ = reader.GetInt32(0);
                        }

                        rowCount++;
                        hasRow = await reader.ReadAsync();
                    }

                    _ = ((ISqlRecordsAffectedReader)reader).RecordsAffected;
                    resultCount++;
                    if (resultCount >= maxResults || !await boundary.NextResultAsync())
                    {
                        break;
                    }

                    hasRow = await boundary.InitializeAsync();
                }

                break;
            }

            case 6: // StreamAsync -> early break
            {
                var breakAfter = opArg % 5;
                var fetchSize = ((opArg >> 3) & 3) + 1;
                var seen = 0;
                await foreach (var row in conn.StreamAsync("SELECT v FROM direct_stream", default, fetchSize))
                {
                    if (row.Count > 0 && !row.IsNull(0))
                    {
                        _ = row.GetInt32(0);
                    }

                    if (++seen >= breakAfter)
                    {
                        break;
                    }
                }

                break;
            }

            case 7: // PrepareAsync -> Query / Collect / ExecuteReader -> Dispose
            {
                await using var stmt = await conn.PrepareAsync("SELECT $1::int4 AS val");
                var rows = await stmt.QueryAsync(SqlParameters.Create((int)opArg));
                ConsumeRowSet(rows);

                if ((opArg & 1) != 0)
                {
                    await using var reader = await stmt.ExecuteReaderAsync(SqlParameters.Create((int)opArg + 1));
                    if (await reader.ReadAsync() && reader.FieldCount > 0 && !reader.IsNull(0))
                    {
                        _ = reader.GetInt32(0);
                    }
                }

                break;
            }

            case 8: // BeginPgTransactionAsync -> optional savepoint -> query -> Commit / Rollback / uncommitted Dispose
            {
                var txOpts = new PgTransactionOptions
                {
                    IsolationLevel = (opArg & 3) switch
                    {
                        0 => PgIsolationLevel.ReadCommitted,
                        1 => PgIsolationLevel.RepeatableRead,
                        _ => PgIsolationLevel.Serializable,
                    },
                    ReadOnly = (opArg & 4) != 0,
                };
                var tx = await conn.BeginPgTransactionAsync(txOpts);
                try
                {
                    if ((opArg & 8) != 0)
                    {
                        await tx.CreateSavepointAsync("sp1");
                    }

                    try
                    {
                        var rows = await conn.QueryAsync("SELECT v FROM pg_tx");
                        ConsumeRowSet(rows);
                    }
                    catch (PgException)
                    {
                        if ((opArg & 8) != 0 && conn.IsTransactionFailed)
                        {
                            await tx.RollbackToSavepointAsync("sp1");
                        }
                    }

                    switch ((opArg >> 4) % 3)
                    {
                        case 0:
                            await tx.CommitAsync();
                            break;
                        case 1:
                            await tx.RollbackAsync();
                            break;
                        default:
                            // Uncommitted -> DisposeAsync must auto-rollback!
                            break;
                    }
                }
                finally
                {
                    await tx.DisposeAsync();
                }

                break;
            }

            case 9: // Queued cancellation behind an active reader (tests BoundedOrderedCommandScheduler.CancelQueued!)
            {
                using var queuedCts = new CancellationTokenSource();
                await using var reader = await conn.ExecuteReaderAsync("SELECT v FROM hold_pump");
                // Read one row so PumpAsync is paused at _advance.WaitAsync()
                var hasRow = await reader.ReadAsync();
                if (hasRow)
                {
                    // Queue a cancellable command while the pump is busy with the reader
                    var queuedQuery = conn.QueryAsync("SELECT 99", queuedCts.Token).AsTask();
                    queuedCts.Cancel();
                    try
                    {
                        _ = await queuedQuery;
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }

                break;
            }

            default: // Concurrent pipelined burst on BoundedOrderedCommandScheduler + FIFO tag ordering check
            {
                var burstCount = 2 + (opArg % 3); // 2..4 concurrent queries
                var tags = new int[burstCount];
                var tasks = new Task<SqlRowSet>[burstCount];
                for (var k = 0; k < burstCount; k++)
                {
                    tags[k] = nonce.Next();
                    tasks[k] = conn.QueryAsync(MakeTagSql(tags[k])).AsTask();
                }

                if ((opArg & 16) != 0)
                {
                    // Optional mid-burst cancel hook on the stream for one query
                    using var midCts = new CancellationTokenSource();
                    stream.SetOneShotBeforeReadHook(() =>
                    {
                        try { midCts.Cancel(); }
                        catch (ObjectDisposedException) { }
                    });
                    try
                    {
                        var cancelTask = conn.QueryAsync("SELECT 1", midCts.Token).AsTask();
                        _ = await cancelTask;
                    }
                    catch (Exception ex) when (IsExpectedStatefulException(ex))
                    {
                    }
                    finally
                    {
                        stream.SetOneShotBeforeReadHook(null);
                    }
                }

                for (var k = 0; k < burstCount; k++)
                {
                    try
                    {
                        var rows = await tasks[k];
                        if (rows.Count > 0 && rows.Columns.Count > 0 && !rows[0].IsNull(0))
                        {
                            var got = rows[0].GetInt32(0);
                            if (got != tags[k])
                            {
                                throw new InvalidOperationException(
                                    $"DIRECT PIPELINE ORDERING VIOLATION: slot {k} expected tag {tags[k]}, got {got}.");
                            }
                        }
                    }
                    catch (Exception ex) when (IsExpectedStatefulException(ex))
                    {
                    }
                }

                break;
            }
        }
    }

    private static async Task RunPipelinePoolModeAsync(
        PgConnectOptions connectOptions,
        ReadOnlyMemory<byte> opBytes,
        ReadOnlyMemory<byte> scriptBytes,
        int chunkMode,
        bool doStartup)
    {
        var scriptCursor = new SharedScriptCursor(scriptBytes);
        var nonce = 900_000;
        var connectionNumber = 0;

        var pool = await SqlPipelinePool.CreateAsync(
            new SqlPipelinePoolOptions { ConnectionCount = 2 },
            async ct =>
            {
                ct.ThrowIfCancellationRequested();
                // Initial connections consume the fuzz fault script; replacement connections
                // after the first 4 get clean streams so recovery terminates deterministically.
                var idx = Interlocked.Increment(ref connectionNumber);
                var cursor = idx <= 4 ? scriptCursor : SharedScriptCursor.Empty;
                var stream = new ScriptedPgServerStream(cursor, chunkMode, awaitingStartup: doStartup);
                var conn = PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);
                if (doStartup)
                {
                    await PgInternals.InitializeAsync(conn, ct);
                }

                return conn;
            },
            static connection => ((PgConnection)connection).IsUsable,
            CancellationToken.None,
            initialReconnectDelay: TimeSpan.FromMilliseconds(1),
            maximumReconnectDelay: TimeSpan.FromMilliseconds(2));

        var statements = new List<ISqlPreparedStatement>();
        try
        {
            var ops = opBytes.Length / 2;
            for (var i = 0; i < ops; i++)
            {
                var opCode = opBytes.Span[i * 2] % 6;
                var opArg = opBytes.Span[(i * 2) + 1];

                try
                {
                    switch (opCode)
                    {
                        case 0: // Concurrent tagged queries across pipeline pool
                        {
                            var count = 2 + (opArg % 3);
                            var tags = new int[count];
                            var tasks = new Task<SqlRowSet>[count];
                            for (var k = 0; k < count; k++)
                            {
                                tags[k] = ++nonce;
                                tasks[k] = pool.QueryAsync(MakeTagSql(tags[k])).AsTask();
                            }

                            for (var k = 0; k < count; k++)
                            {
                                try
                                {
                                    var rows = await tasks[k];
                                    if (rows.Count > 0 && rows.Columns.Count > 0 && !rows[0].IsNull(0))
                                    {
                                        var got = rows[0].GetInt32(0);
                                        if (got != tags[k])
                                        {
                                            throw new InvalidOperationException(
                                                $"PIPELINE POOL DESYNC: expected tag {tags[k]}, got {got}.");
                                        }
                                    }
                                }
                                catch (Exception ex) when (IsExpectedStatefulException(ex))
                                {
                                }
                            }

                            break;
                        }

                        case 1: // Parameterized QueryAsync
                        {
                            var rows = await pool.QueryAsync(
                                s_paramSqls[opArg % s_paramSqls.Length],
                                SqlParameters.Create((int)opArg));
                            ConsumeRowSet(rows);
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
                            var breakAfter = opArg % 4;
                            var seen = 0;
                            await foreach (var row in pool.StreamAsync("SELECT v FROM pipe_stream", default, 2))
                            {
                                if (row.Count > 0 && !row.IsNull(0))
                                {
                                    _ = row.GetInt32(0);
                                }

                                if (++seen >= breakAfter)
                                {
                                    break;
                                }
                            }

                            break;
                        }

                        case 4: // Pool-wide PrepareAsync (keep up to 2 active to test replacement re-prepare)
                        {
                            if (statements.Count < 2)
                            {
                                var stmt = await pool.PrepareAsync("SELECT $1::int4 AS val");
                                statements.Add(stmt);
                            }
                            else
                            {
                                var old = statements[0];
                                statements.RemoveAt(0);
                                await old.DisposeAsync();
                            }

                            break;
                        }

                        default: // Execute existing pool-wide prepared statement
                        {
                            if (statements.Count > 0)
                            {
                                var stmt = statements[opArg % statements.Count];
                                if ((opArg & 1) == 0)
                                {
                                    var rows = await stmt.QueryAsync(SqlParameters.Create((int)opArg));
                                    ConsumeRowSet(rows);
                                }
                                else
                                {
                                    _ = await stmt.CollectAsync(
                                        0,
                                        static (_, row) =>
                                        {
                                            if (row.Count > 0 && !row.IsNull(0))
                                            {
                                                _ = row.GetInt32(0);
                                            }
                                        },
                                        SqlParameters.Create((int)opArg));
                                }
                            }

                            break;
                        }
                    }
                }
                catch (Exception ex) when (IsExpectedStatefulException(ex))
                {
                }
            }

            // Probe both slots round-robin before disposal (allow fatal error if a slot is mid-replacement)
            for (var slot = 0; slot < 2; slot++)
            {
                var probeNonce = ++nonce;
                try
                {
                    var rows = await pool.QueryAsync(MakeProbeSql(probeNonce));
                    AssertProbeResult(rows, probeNonce, "SqlPipelinePool");
                }
                catch (Exception ex) when (IsExpectedStatefulException(ex))
                {
                }
            }
        }
        finally
        {
            foreach (var stmt in statements)
            {
                try
                {
                    await stmt.DisposeAsync();
                }
                catch (Exception ex) when (IsExpectedStatefulException(ex))
                {
                }
            }

            await pool.DisposeAsync();
        }
    }

    private static string MakeProbeSql(int nonce) =>
        string.Create(CultureInfo.InvariantCulture, $"{ProbePrefix}{nonce}*/ {nonce}");

    private static string MakeTagSql(int tag) =>
        string.Create(CultureInfo.InvariantCulture, $"{TagPrefix}{tag}*/ {tag}");

    private static async Task VerifyPoolProbeAsync(SqlConnectionPool<PgConnection> pool, int nonce)
    {
        var rows = await pool.QueryAsync(MakeProbeSql(nonce));
        AssertProbeResult(rows, nonce, "SqlConnectionPool");
    }

    private static async Task VerifyConnectionProbeAsync(ISqlConnection conn, int nonce)
    {
        var rows = await conn.QueryAsync(MakeProbeSql(nonce));
        AssertProbeResult(rows, nonce, "ISqlConnection");
    }

    private static void AssertProbeResult(SqlRowSet rows, int expectedNonce, string source)
    {
        if (rows.Count != 1 || rows.Columns.Count != 1 || rows[0].IsNull(0))
        {
            throw new InvalidOperationException(
                $"PROTOCOL DESYNC / POOL POISONING ({source}): probe {expectedNonce} returned {rows.Count} rows, {rows.Columns.Count} cols.");
        }

        var actual = rows[0].GetInt32(0);
        if (actual != expectedNonce)
        {
            throw new InvalidOperationException(
                $"PROTOCOL DESYNC / POOL POISONING ({source}): probe expected nonce {expectedNonce}, got {actual}.");
        }
    }

    private static void ConsumeRowSet(SqlRowSet first)
    {
        var chain = 0;
        for (SqlRowSet? rs = first; rs is not null && chain++ < 16; rs = rs.Next)
        {
            _ = rs.AffectedRows;
            _ = rs.CommandTag;
            var limit = Math.Min(rs.Count, 32);
            for (var r = 0; r < limit; r++)
            {
                var row = rs[r];
                if (row.Count > 0 && !row.IsNull(0))
                {
                    _ = row.GetInt32(0);
                }
            }
        }
    }

    private static bool IsExpectedStatefulException(Exception ex) =>
        ex is PgException or
            PgBatchException or
            SqlClientException or
            InvalidDataException or
            EndOfStreamException or
            IOException or
            OperationCanceledException or
            ObjectDisposedException ||
        (ex is AggregateException agg &&
            agg.InnerExceptions.Count > 0 &&
            agg.InnerExceptions.All(IsExpectedStatefulException));

    private sealed class NonceCounter(int start)
    {
        private int _value = start;

        public int Next() => Interlocked.Increment(ref _value);
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow = new(2026, 12, 26, 0, 0, 0, TimeSpan.Zero);
        private long _timestamp = 1_000_000;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public override long GetTimestamp() => _timestamp;

        public void Advance(TimeSpan delta)
        {
            _utcNow += delta;
            _timestamp += (long)(delta.TotalSeconds * TimestampFrequency);
        }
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

    /// <summary>
    /// Request-driven, zero-socket, zero-blocking in-memory PostgreSQL protocol server stream.
    /// Parses client frontend messages synchronously inside Write/WriteAsync and immediately enqueues
    /// fuzz-driven responses or wire faults so Read/ReadAsync never blocks.
    /// </summary>
    private sealed class ScriptedPgServerStream : Stream
    {
        private static readonly byte[] s_authOk = FuzzHelpers.Frame((byte)'R', FuzzHelpers.Int32BE(0));
        private static readonly byte[] s_paramStatus = FuzzHelpers.Frame(
            (byte)'S',
            FuzzHelpers.Join(FuzzHelpers.CString("server_version"), FuzzHelpers.CString("16.4")));
        private static readonly byte[] s_backendKey = FuzzHelpers.Frame(
            (byte)'K',
            FuzzHelpers.Join(FuzzHelpers.Int32BE(1234), FuzzHelpers.Int32BE(5678)));
        private static readonly byte[] s_notice = FuzzHelpers.Frame(
            (byte)'N',
            Encoding.UTF8.GetBytes("SNOTICE\0VNOTICE\0C00000\0Mfuzz notice\0\0"));
        private static readonly byte[] s_notification = FuzzHelpers.Frame(
            (byte)'A',
            FuzzHelpers.Join(FuzzHelpers.Int32BE(77), FuzzHelpers.CString("chan"), FuzzHelpers.CString("evt")));
        private static readonly byte[] s_parseComplete = FuzzHelpers.Frame((byte)'1', []);
        private static readonly byte[] s_bindComplete = FuzzHelpers.Frame((byte)'2', []);
        private static readonly byte[] s_closeComplete = FuzzHelpers.Frame((byte)'3', []);
        private static readonly byte[] s_noData = FuzzHelpers.Frame((byte)'n', []);
        private static readonly byte[] s_emptyQuery = FuzzHelpers.Frame((byte)'I', []);
        private static readonly byte[] s_paramDesc1Int = FuzzHelpers.Frame(
            (byte)'t',
            FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.Int32BE(23)));
        private static readonly byte[] s_rowDescTextInt = FuzzHelpers.Frame(
            (byte)'T',
            FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 0)));
        private static readonly byte[] s_rowDescBinInt = FuzzHelpers.Frame(
            (byte)'T',
            FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 1)));
        private static readonly byte[] s_cmdBegin = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("BEGIN"));
        private static readonly byte[] s_cmdCommit = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COMMIT"));
        private static readonly byte[] s_cmdRollback = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("ROLLBACK"));
        private static readonly byte[] s_cmdSavepoint = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SAVEPOINT"));
        private static readonly byte[] s_cmdRelease = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("RELEASE"));
        private static readonly byte[] s_cmdUpdate3 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("UPDATE 3"));
        private static readonly byte[] s_cmdSelect0 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 0"));
        private static readonly byte[] s_cmdSelect1 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 1"));
        private static readonly byte[] s_errRecoverable = FuzzHelpers.Frame(
            (byte)'E',
            Encoding.UTF8.GetBytes("SERROR\0VERROR\0C42601\0Mfuzz error\0\0"));
        private static readonly byte[] s_errInvalidStmt = FuzzHelpers.Frame(
            (byte)'E',
            Encoding.UTF8.GetBytes("SERROR\0VERROR\0C26000\0Minvalid prepared statement\0\0"));
        private static readonly byte[] s_errInFailedTx = FuzzHelpers.Frame(
            (byte)'E',
            Encoding.UTF8.GetBytes("SERROR\0VERROR\0C25P02\0Mcurrent transaction is aborted\0\0"));
        private static readonly byte[] s_errFatal = FuzzHelpers.Frame(
            (byte)'E',
            Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mfatal disconnect\0\0"));
        private static readonly byte[] s_readyIdle = FuzzHelpers.Frame((byte)'Z', [(byte)'I']);
        private static readonly byte[] s_readyTx = FuzzHelpers.Frame((byte)'Z', [(byte)'T']);
        private static readonly byte[] s_readyFailedTx = FuzzHelpers.Frame((byte)'Z', [(byte)'E']);

        private readonly object _gate = new();
        private readonly SharedScriptCursor _script;
        private readonly int _chunkMode;
        private readonly Dictionary<string, (string Sql, bool HasRows)> _statements = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _portals = new(StringComparer.Ordinal);
        private byte[] _inBuf = new byte[512];
        private int _inLen;
        private byte[] _outBuf = new byte[1024];
        private int _outReadPos;
        private int _outWritePos;
        private uint _prng;
        private bool _awaitingStartup;
        private byte _txStatus = (byte)'I';
        private bool _inErrorState;
        private bool _faultEof;
        private bool _disposed;
        private Action? _oneShotBeforeRead;

        public ScriptedPgServerStream(
            SharedScriptCursor script,
            int chunkMode,
            bool awaitingStartup)
        {
            _script = script;
            _chunkMode = chunkMode & 7;
            _awaitingStartup = awaitingStartup;
            _prng = (uint)(chunkMode + 1) * 2654435761u + 17u;
        }

        public bool RequireIdleOnProbe { get; set; }

        public bool HasUnreadResponseBytes
        {
            get
            {
                lock (_gate)
                {
                    return _outWritePos > _outReadPos;
                }
            }
        }

        public void SetOneShotBeforeReadHook(Action? hook)
        {
            lock (_gate)
            {
                _oneShotBeforeRead = hook;
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position
        {
            get => 0;
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override int Read(byte[] buffer, int offset, int count) =>
            Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            Action? hook;
            lock (_gate)
            {
                hook = _oneShotBeforeRead;
                _oneShotBeforeRead = null;
            }

            hook?.Invoke();

            lock (_gate)
            {
                if (_disposed || buffer.IsEmpty)
                {
                    return 0;
                }

                var available = _outWritePos - _outReadPos;
                if (available <= 0)
                {
                    return 0;
                }

                var chunk = GetNextChunkSize(available);
                var toCopy = Math.Min(Math.Min(buffer.Length, available), chunk);
                _outBuf.AsSpan(_outReadPos, toCopy).CopyTo(buffer);
                _outReadPos += toCopy;
                if (_outReadPos == _outWritePos)
                {
                    _outReadPos = 0;
                    _outWritePos = 0;
                }

                return toCopy;
            }
        }

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            Task.FromResult(Read(buffer.AsSpan(offset, count)));

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Read(buffer.Span));

        public override void Write(byte[] buffer, int offset, int count) =>
            Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || _faultEof || buffer.IsEmpty)
                {
                    return;
                }

                EnsureInCapacity(_inLen + buffer.Length);
                buffer.CopyTo(_inBuf.AsSpan(_inLen));
                _inLen += buffer.Length;
                ProcessIncomingMessagesLocked();
            }
        }

        public override Task WriteAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
        {
            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            lock (_gate)
            {
                _disposed = true;
                _faultEof = true;
            }

            base.Dispose(disposing);
        }

        private void ProcessIncomingMessagesLocked()
        {
            var offset = 0;
            while (!_faultEof && offset < _inLen)
            {
                if (_awaitingStartup)
                {
                    if (_inLen - offset < 4)
                    {
                        break;
                    }

                    var startupLen = BinaryPrimitives.ReadInt32BigEndian(_inBuf.AsSpan(offset, 4));
                    if (startupLen < 8 || _inLen - offset < startupLen)
                    {
                        break;
                    }

                    offset += startupLen;
                    _awaitingStartup = false;
                    Enqueue(s_authOk);
                    Enqueue(s_paramStatus);
                    Enqueue(s_backendKey);
                    Enqueue(s_notice);
                    Enqueue(s_readyIdle);
                    continue;
                }

                if (_inLen - offset < 5)
                {
                    break;
                }

                var msgType = _inBuf[offset];
                var msgLen = BinaryPrimitives.ReadInt32BigEndian(_inBuf.AsSpan(offset + 1, 4));
                if (msgLen < 4 || _inLen - offset < 1 + msgLen)
                {
                    break;
                }

                var payload = _inBuf.AsSpan(offset + 5, msgLen - 4);
                offset += 1 + msgLen;
                HandleFrontendMessageLocked(msgType, payload);
            }

            if (offset > 0)
            {
                var remaining = _inLen - offset;
                if (remaining > 0)
                {
                    _inBuf.AsSpan(offset, remaining).CopyTo(_inBuf);
                }

                _inLen = remaining;
            }
        }

        private void HandleFrontendMessageLocked(byte msgType, ReadOnlySpan<byte> payload)
        {
            switch (msgType)
            {
                case (byte)'X': // Terminate
                    _faultEof = true;
                    break;

                case (byte)'Q': // Simple Query
                    HandleSimpleQueryLocked(ReadCString(payload, out _));
                    break;

                case (byte)'P': // Parse
                    if (_inErrorState)
                    {
                        return;
                    }

                    HandleParseLocked(payload);
                    break;

                case (byte)'B': // Bind
                    if (_inErrorState)
                    {
                        return;
                    }

                    HandleBindLocked(payload);
                    break;

                case (byte)'D': // Describe
                    if (_inErrorState)
                    {
                        return;
                    }

                    HandleDescribeLocked(payload);
                    break;

                case (byte)'E': // Execute
                    if (_inErrorState)
                    {
                        return;
                    }

                    HandleExecuteLocked(payload);
                    break;

                case (byte)'C': // Close
                    if (_inErrorState)
                    {
                        return;
                    }

                    HandleCloseLocked(payload);
                    break;

                case (byte)'S': // Sync
                    _inErrorState = false;
                    EnqueueReadyForQuery();
                    break;
            }
        }

        private void HandleSimpleQueryLocked(string sql)
        {
            // 1. Sentinel probe query: NEVER inject faults!
            if (TryExtractMarker(sql, ProbePrefix, out var probeNonce))
            {
                if (RequireIdleOnProbe && _txStatus != (byte)'I')
                {
                    throw new InvalidOperationException(
                        $"POOL POISONING: Sentinel probe executed on connection in tx state '{(char)_txStatus}' instead of 'I'.");
                }

                Enqueue(s_rowDescTextInt);
                EnqueueTextIntRow(probeNonce);
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
                return;
            }

            // 2. Transaction control commands
            if (sql.StartsWith("BEGIN", StringComparison.OrdinalIgnoreCase))
            {
                if (_txStatus == (byte)'E')
                {
                    Enqueue(s_errInFailedTx);
                    EnqueueReadyForQuery();
                    return;
                }

                if (_script.TryNext(out var b) && (b & 15) == 15)
                {
                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    return;
                }

                _txStatus = (byte)'T';
                Enqueue(s_cmdBegin);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.Equals("COMMIT", StringComparison.OrdinalIgnoreCase))
            {
                if (_txStatus == (byte)'E')
                {
                    _txStatus = (byte)'I';
                    Enqueue(s_cmdRollback);
                    EnqueueReadyForQuery();
                    return;
                }

                _txStatus = (byte)'I';
                if (_script.TryNext(out var b) && (b & 15) == 15)
                {
                    // Deferred constraint error on COMMIT that still ends the transaction cleanly.
                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    return;
                }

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

            if (sql.StartsWith("SAVEPOINT ", StringComparison.OrdinalIgnoreCase))
            {
                if (_txStatus == (byte)'E')
                {
                    Enqueue(s_errInFailedTx);
                    EnqueueReadyForQuery();
                    return;
                }

                Enqueue(s_cmdSavepoint);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.StartsWith("ROLLBACK TO SAVEPOINT ", StringComparison.OrdinalIgnoreCase))
            {
                if (_txStatus == (byte)'E')
                {
                    _txStatus = (byte)'T';
                }

                Enqueue(s_cmdRollback);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.StartsWith("RELEASE SAVEPOINT ", StringComparison.OrdinalIgnoreCase))
            {
                if (_txStatus == (byte)'E')
                {
                    Enqueue(s_errInFailedTx);
                    EnqueueReadyForQuery();
                    return;
                }

                Enqueue(s_cmdRelease);
                EnqueueReadyForQuery();
                return;
            }

            // Failed transaction rejects ordinary statements until ROLLBACK / ROLLBACK TO SAVEPOINT.
            if (_txStatus == (byte)'E')
            {
                Enqueue(s_errInFailedTx);
                EnqueueReadyForQuery();
                return;
            }

            // 3. Tagged FIFO query
            var hasTag = TryExtractMarker(sql, TagPrefix, out var tagVal);

            // 4. Multi-statement simple query (for ExecuteResultReaderAsync)
            if (sql.Contains(';', StringComparison.Ordinal))
            {
                EmitMultiStatementSimpleQueryLocked();
                return;
            }

            // 5. Ordinary or tagged simple query driven by script byte
            if (!_script.TryNext(out var action))
            {
                Enqueue(s_rowDescTextInt);
                EnqueueTextIntRow(hasTag ? tagVal : 1);
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
                return;
            }

            MaybeEnqueueAsyncNoiseLocked(action);

            switch (action & 15)
            {
                case 0: // 0 rows
                    Enqueue(s_rowDescTextInt);
                    Enqueue(s_cmdSelect0);
                    EnqueueReadyForQuery();
                    break;

                case 1: // 1 row
                    Enqueue(s_rowDescTextInt);
                    EnqueueTextIntRow(hasTag ? tagVal : 42);
                    Enqueue(s_cmdSelect1);
                    EnqueueReadyForQuery();
                    break;

                case 2:
                case 3:
                case 4:
                case 5: // Multi-row (3..10 rows)
                {
                    var rowCount = 3 + ((action >> 4) & 7);
                    Enqueue(s_rowDescTextInt);
                    for (var r = 0; r < rowCount; r++)
                    {
                        if (r == 1 && (action & 64) != 0)
                        {
                            Enqueue(s_notice);
                        }

                        EnqueueTextIntRow(hasTag ? tagVal : r + 1);
                    }

                    Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString(
                        string.Create(CultureInfo.InvariantCulture, $"SELECT {rowCount}"))));
                    EnqueueReadyForQuery();
                    break;
                }

                case 6: // Non-row command completion (only for non-tagged queries)
                    if (hasTag)
                    {
                        Enqueue(s_rowDescTextInt);
                        EnqueueTextIntRow(tagVal);
                        Enqueue(s_cmdSelect1);
                    }
                    else
                    {
                        Enqueue(s_cmdUpdate3);
                    }

                    EnqueueReadyForQuery();
                    break;

                case 7: // Recoverable ERROR
                    if (_txStatus == (byte)'T')
                    {
                        _txStatus = (byte)'E';
                    }

                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    break;

                case 8: // Mid-stream ERROR after 2 rows
                    Enqueue(s_rowDescTextInt);
                    EnqueueTextIntRow(hasTag ? tagVal : 1);
                    EnqueueTextIntRow(hasTag ? tagVal : 2);
                    if (_txStatus == (byte)'T')
                    {
                        _txStatus = (byte)'E';
                    }

                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    break;

                case 9: // FATAL server disconnect
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    break;

                case 10: // Truncated EOF mid-result
                    Enqueue(s_rowDescTextInt);
                    Enqueue([(byte)'D', 0, 0, 0, 11, 0, 1]); // truncated DataRow
                    _faultEof = true;
                    break;

                case 11: // Corrupt frame (unexpected type or bad row field count)
                    EmitCorruptFrameLocked(action);
                    _faultEof = true;
                    break;

                default: // 12..15: healthy 2-row result
                    Enqueue(s_rowDescTextInt);
                    EnqueueTextIntRow(hasTag ? tagVal : 10);
                    EnqueueTextIntRow(hasTag ? tagVal : 20);
                    Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 2")));
                    EnqueueReadyForQuery();
                    break;
            }
        }

        private void EmitMultiStatementSimpleQueryLocked()
        {
            _script.TryNext(out var action);
            MaybeEnqueueAsyncNoiseLocked(action);

            var faultMode = action & 7;
            // Result set 1: 3 rows
            Enqueue(s_rowDescTextInt);
            EnqueueTextIntRow(101);
            EnqueueTextIntRow(102);
            EnqueueTextIntRow(103);
            Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 3")));

            if (faultMode == 5)
            {
                // Mid-multi-statement recoverable error
                if (_txStatus == (byte)'T')
                {
                    _txStatus = (byte)'E';
                }

                Enqueue(s_errRecoverable);
                EnqueueReadyForQuery();
                return;
            }

            if (faultMode == 6)
            {
                // Truncated EOF between result sets
                Enqueue([(byte)'T', 0, 0, 0, 12, 0, 1]);
                _faultEof = true;
                return;
            }

            if (faultMode == 7)
            {
                EmitCorruptFrameLocked(action);
                _faultEof = true;
                return;
            }

            // Result set 2: non-row DML
            Enqueue(s_cmdUpdate3);

            // Result set 3: 2 rows + empty query
            Enqueue(s_rowDescTextInt);
            EnqueueTextIntRow(201);
            EnqueueTextIntRow(202);
            Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 2")));
            if ((action & 16) != 0)
            {
                Enqueue(s_emptyQuery);
            }

            EnqueueReadyForQuery();
        }

        private void HandleParseLocked(ReadOnlySpan<byte> payload)
        {
            var stmtName = ReadCString(payload, out var next);
            var sql = ReadCString(payload[next..], out _);

            if (_txStatus == (byte)'E')
            {
                _inErrorState = true;
                Enqueue(s_errInFailedTx);
                return;
            }

            // Occasionally inject a parse error (only for non-probe, when script selects it)
            if (_script.TryNext(out var b) && (b & 31) == 31)
            {
                if (_txStatus == (byte)'T')
                {
                    _txStatus = (byte)'E';
                }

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
            var portalName = ReadCString(payload, out var next);
            var stmtName = ReadCString(payload[next..], out _);

            if (_txStatus == (byte)'E')
            {
                _inErrorState = true;
                Enqueue(s_errInFailedTx);
                return;
            }

            if (stmtName.Length > 0 && _script.TryNext(out var b) && (b & 15) == 14)
            {
                // Exercise PgConnection prepared-statement cache invalidation ("26000") + retry!
                if (_txStatus == (byte)'T')
                {
                    _txStatus = (byte)'E';
                }

                _inErrorState = true;
                Enqueue(s_errInvalidStmt);
                return;
            }

            _portals[portalName] = stmtName;
            Enqueue(s_bindComplete);
        }

        private void HandleDescribeLocked(ReadOnlySpan<byte> payload)
        {
            if (payload.Length < 2)
            {
                return;
            }

            var kind = payload[0];
            var name = ReadCString(payload[1..], out _);

            if (kind == (byte)'S')
            {
                Enqueue(s_paramDesc1Int);
                var hasRows = !_statements.TryGetValue(name, out var info) || info.HasRows;
                Enqueue(hasRows ? s_rowDescBinInt : s_noData);
            }
            else
            {
                var stmtName = _portals.TryGetValue(name, out var s) ? s : string.Empty;
                var hasRows = !_statements.TryGetValue(stmtName, out var info) || info.HasRows;
                Enqueue(hasRows ? s_rowDescBinInt : s_noData);
            }
        }

        private void HandleExecuteLocked(ReadOnlySpan<byte> payload)
        {
            var portalName = ReadCString(payload, out _);
            var stmtName = _portals.TryGetValue(portalName, out var s) ? s : string.Empty;
            var hasRows = !_statements.TryGetValue(stmtName, out var info) || info.HasRows;

            if (!hasRows)
            {
                Enqueue(s_cmdUpdate3);
                return;
            }

            if (!_script.TryNext(out var action))
            {
                EnqueueBinaryIntRow(1);
                Enqueue(s_cmdSelect1);
                return;
            }

            MaybeEnqueueAsyncNoiseLocked(action);

            switch (action & 15)
            {
                case 0: // 0 rows
                    Enqueue(s_cmdSelect0);
                    break;

                case 1:
                case 2:
                case 3:
                case 4:
                case 5: // Multi-row binary result (3..10 rows — ideal for early reader dispose + TryReadBufferedRow!)
                {
                    var rowCount = 3 + ((action >> 4) & 7);
                    for (var r = 0; r < rowCount; r++)
                    {
                        EnqueueBinaryIntRow(r + 100);
                    }

                    Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString(
                        string.Create(CultureInfo.InvariantCulture, $"SELECT {rowCount}"))));
                    break;
                }

                case 6: // Recoverable ERROR (tests mid-batch error too!)
                    if (_txStatus == (byte)'T')
                    {
                        _txStatus = (byte)'E';
                    }

                    _inErrorState = true;
                    Enqueue(s_errRecoverable);
                    break;

                case 7: // Mid-stream ERROR after 2 binary rows
                    EnqueueBinaryIntRow(1);
                    EnqueueBinaryIntRow(2);
                    if (_txStatus == (byte)'T')
                    {
                        _txStatus = (byte)'E';
                    }

                    _inErrorState = true;
                    Enqueue(s_errRecoverable);
                    break;

                case 8: // FATAL server disconnect
                    _inErrorState = true;
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    break;

                case 9: // Truncated EOF mid-row
                    EnqueueBinaryIntRow(1);
                    Enqueue([(byte)'D', 0, 0, 0, 10, 0, 1, 0, 0]);
                    _faultEof = true;
                    break;

                case 10: // Corrupt frame
                    EmitCorruptFrameLocked(action);
                    _faultEof = true;
                    break;

                default: // 11..15: healthy 1-2 rows
                    EnqueueBinaryIntRow(42);
                    if ((action & 1) != 0)
                    {
                        EnqueueBinaryIntRow(43);
                        Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 2")));
                    }
                    else
                    {
                        Enqueue(s_cmdSelect1);
                    }

                    break;
            }
        }

        private void HandleCloseLocked(ReadOnlySpan<byte> payload)
        {
            if (payload.Length >= 2)
            {
                var kind = payload[0];
                var name = ReadCString(payload[1..], out _);
                if (kind == (byte)'S')
                {
                    _statements.Remove(name);
                }
                else
                {
                    _portals.Remove(name);
                }
            }

            Enqueue(s_closeComplete);
        }

        private void MaybeEnqueueAsyncNoiseLocked(byte action)
        {
            if ((action & 32) != 0)
            {
                Enqueue(s_notice);
            }

            if ((action & 64) != 0)
            {
                Enqueue(s_notification);
            }

            if ((action & 128) != 0)
            {
                Enqueue(s_paramStatus);
            }
        }

        private void EmitCorruptFrameLocked(byte action)
        {
            switch ((action >> 4) & 3)
            {
                case 0: // Unexpected message type '?'
                    Enqueue(FuzzHelpers.Frame((byte)'?', [1, 2, 3]));
                    break;
                case 1: // Invalid message length < 4
                    Enqueue([(byte)'D', 0, 0, 0, 2]);
                    break;
                case 2: // Invalid ReadyForQuery status byte
                    Enqueue(FuzzHelpers.Frame((byte)'Z', [(byte)'X']));
                    break;
                default: // Mismatched DataRow column count (3 fields for 1-col RowDescription)
                    Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload([1], [2], [3])));
                    break;
            }
        }

        private void EnqueueReadyForQuery() =>
            Enqueue(_txStatus switch
            {
                (byte)'T' => s_readyTx,
                (byte)'E' => s_readyFailedTx,
                _ => s_readyIdle,
            });

        private void EnqueueTextIntRow(int value)
        {
            Span<byte> digits = stackalloc byte[16];
            var text = value.ToString(CultureInfo.InvariantCulture);
            var len = Encoding.UTF8.GetBytes(text, digits);
            Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(digits[..len].ToArray())));
        }

        private void EnqueueBinaryIntRow(int value) =>
            Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(FuzzHelpers.Int32BE(value))));

        private void Enqueue(ReadOnlySpan<byte> bytes)
        {
            if (_outReadPos > 0 && _outBuf.Length - _outWritePos < bytes.Length)
            {
                var remaining = _outWritePos - _outReadPos;
                _outBuf.AsSpan(_outReadPos, remaining).CopyTo(_outBuf);
                _outReadPos = 0;
                _outWritePos = remaining;
            }

            if (_outBuf.Length - _outWritePos < bytes.Length)
            {
                var newSize = Math.Max(_outBuf.Length * 2, _outWritePos + bytes.Length);
                Array.Resize(ref _outBuf, newSize);
            }

            bytes.CopyTo(_outBuf.AsSpan(_outWritePos));
            _outWritePos += bytes.Length;
        }

        private void EnsureInCapacity(int required)
        {
            if (_inBuf.Length < required)
            {
                Array.Resize(ref _inBuf, Math.Max(_inBuf.Length * 2, required));
            }
        }

        private int GetNextChunkSize(int available) =>
            _chunkMode switch
            {
                0 => available,
                1 => 1,
                2 => 2,
                3 => 3,
                4 => 5,
                5 => 13,
                6 => NextPrngChunk(available),
                _ => Math.Min(available, 64),
            };

        private int NextPrngChunk(int available)
        {
            var x = _prng;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            _prng = x;
            return Math.Min(available, (int)(x % 29u) + 1);
        }

        private static string ReadCString(ReadOnlySpan<byte> span, out int nextOffset)
        {
            var nul = span.IndexOf((byte)0);
            if (nul < 0)
            {
                nextOffset = span.Length;
                return Encoding.UTF8.GetString(span);
            }

            nextOffset = nul + 1;
            return Encoding.UTF8.GetString(span[..nul]);
        }

        private static bool TryExtractMarker(string sql, string prefix, out int value)
        {
            if (sql.StartsWith(prefix, StringComparison.Ordinal))
            {
                var end = sql.IndexOf("*/", prefix.Length, StringComparison.Ordinal);
                if (end > prefix.Length &&
                    int.TryParse(
                        sql.AsSpan(prefix.Length, end - prefix.Length),
                        NumberStyles.Integer,
                        CultureInfo.InvariantCulture,
                        out value))
                {
                    return true;
                }
            }

            value = 0;
            return false;
        }
    }
}
