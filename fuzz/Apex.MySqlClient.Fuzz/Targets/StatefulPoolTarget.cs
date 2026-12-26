using System.Collections.Concurrent;
using System.Data;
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
/// Deterministic, zero-socket stateful multi-command, cancellation, early-dispose, prepared
/// statement cache/eviction, transaction, pipelining, and <see cref="SqlConnectionPool{TConnection}"/>
/// reuse fuzzer for <see cref="MySqlConnection"/>. Enforces a strict protocol-sync &amp;
/// pool-poisoning sentinel probe invariant and a zero-leak pool disposal hygiene invariant.
/// </summary>
internal static class StatefulPoolTarget
{
    private static readonly int[][] s_chunkPatterns =
    [
        [4096],
        [1],
        [3, 7, 1, 19],
        [13, 2, 64],
    ];

    private static readonly string[] s_paramQueries =
    [
        "SELECT ? AS p0",
        "SELECT ? AS p1",
        "SELECT ? AS p2",
    ];

    private static readonly string[] s_paramExecs =
    [
        "UPDATE t SET a = ?",
        "UPDATE t SET b = ?",
        "UPDATE t SET c = ?",
    ];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var cfg0 = data[0];
        var cfg1 = data[1];
        var scriptBytes = data[2..].ToArray();

        RunAsync(cfg0, cfg1, scriptBytes).GetAwaiter().GetResult();
    }

    private static async Task RunAsync(byte cfg0, byte cfg1, byte[] scriptBytes)
    {
        var chunkPattern = s_chunkPatterns[cfg0 & 0x03];
        var deprecateEof = (cfg0 & 0x04) != 0;
        var cachePrepared = (cfg0 & 0x08) != 0;
        var pipeliningLimit = (cfg0 & 0x10) != 0 ? 4 : 1;
        var queryCancel = (cfg0 & 0x20) != 0
            ? MySqlQueryCancellation.CloseConnection
            : MySqlQueryCancellation.Disabled;
        var useSessionVars = (cfg0 & 0x40) != 0;
        var allowMulti = (cfg0 & 0x80) != 0;

        var zeroDates = (cfg1 & 0x03) switch
        {
            0 => MySqlZeroDateBehavior.Error,
            1 => MySqlZeroDateBehavior.Null,
            _ => MySqlZeroDateBehavior.MinValue,
        };
        var limitWaitQueue = (cfg1 & 0x04) != 0;
        var useAdoReader = (cfg1 & 0x08) != 0;
        var maxPoolSize = ((cfg1 >> 4) & 0x03) == 0 ? 1 : 2;
        var sentinelFreq = (cfg1 >> 6) & 0x03;

        var sessionVars = useSessionVars
            ? new Dictionary<string, string>(StringComparer.Ordinal) { ["sql_mode"] = "'STRICT_ALL_TABLES'" }
            : new Dictionary<string, string>(StringComparer.Ordinal);

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzz",
            Password = "secret",
            Database = "test",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = false,
            AllowMultiStatements = allowMulti,
            CachePreparedStatements = cachePrepared,
            PreparedStatementCacheSize = 2,
            PipeliningLimit = pipeliningLimit,
            ZeroDateBehavior = zeroDates,
            QueryCancellation = queryCancel,
            SessionVariables = sessionVars,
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

        ValueTask<MySqlConnection> Factory(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var stream = new ScriptedMySqlServerStream(coordinator, deprecateEof, chunkPattern);
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            MySqlWireAccessors.SocketIsConnected(socket) = true;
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
            return ValueTask.FromResult(conn);
        }

        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = maxPoolSize,
            MaximumWaitQueueSize = limitWaitQueue ? 1 : -1,
            AcquisitionTimeout = Timeout.InfiniteTimeSpan,
            IdleTimeout = Timeout.InfiniteTimeSpan,
            MaximumLifetime = Timeout.InfiniteTimeSpan,
            CleanerPeriod = TimeSpan.Zero,
        };

        var pool = new SqlConnectionPool<MySqlConnection>(
            poolOptions,
            Factory,
            static conn => conn.IsReadyForPool);

        var nonce = 100_000;
        var cursor = new ScriptCursor(scriptBytes, cfg0, cfg1);
        var opCount = Math.Clamp(Math.Max(4, scriptBytes.Length / 3), 4, 12);

        try
        {
            for (var step = 0; step < opCount; step++)
            {
                var opByte = cursor.NextByte();
                var respByte = cursor.NextByte();
                var argByte = cursor.NextByte();

                coordinator.ResetForNextStep();
                await ExecuteStepAsync(
                    pool,
                    coordinator,
                    registry,
                    maxPoolSize,
                    useAdoReader,
                    limitWaitQueue,
                    opByte,
                    respByte,
                    argByte,
                    () => ++nonce).ConfigureAwait(false);

                coordinator.ResetForNextStep();

                var shouldProbe = sentinelFreq switch
                {
                    0 => true,
                    1 => (step & 1) == 1,
                    2 => IsFaultOrErrorByte(respByte) || step == opCount - 1,
                    _ => step == 0 || step == opCount - 1,
                };
                if (shouldProbe)
                {
                    await VerifyPoolSentinelAsync(pool, coordinator, registry, maxPoolSize, () => ++nonce)
                        .ConfigureAwait(false);
                }
            }

            // Final sentinel probe across EVERY connection currently idle in the pool.
            coordinator.ResetForNextStep();
            await VerifyPoolSentinelAsync(pool, coordinator, registry, maxPoolSize, () => ++nonce)
                .ConfigureAwait(false);
        }
        finally
        {
            coordinator.ResetForNextStep();
            await pool.DisposeAsync().ConfigureAwait(false);
        }

        // Pool Hygiene Invariant: zero leaked connections, every stream and connection disposed.
        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"Pool hygiene violation: pool.Size was {pool.Size} after DisposeAsync (expected 0).");
        }

        foreach (var (versionTag, (conn, stream)) in registry)
        {
            if (!stream.IsDisposed)
            {
                throw new InvalidOperationException(
                    $"Pool hygiene violation: connection {versionTag} stream was not disposed after pool.DisposeAsync().");
            }

            if (conn.IsUsable)
            {
                throw new InvalidOperationException(
                    $"Pool hygiene violation: connection {versionTag} still reports IsUsable == true after pool.DisposeAsync().");
            }
        }
    }

    private static async Task ExecuteStepAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ConcurrentDictionary<string, (MySqlConnection Conn, ScriptedMySqlServerStream Stream)> registry,
        int maxPoolSize,
        bool useAdoReader,
        bool limitWaitQueue,
        byte opByte,
        byte respByte,
        byte argByte,
        Func<int> nextNonce)
    {
        var op = opByte & 0x0F;
        var cancelMode = (respByte & 0x0F) switch
        {
            13 => CancelMode.MidRead,
            14 => CancelMode.PreCanceled,
            _ => (opByte & 0x80) != 0 ? CancelMode.AfterPartialRead : CancelMode.None,
        };
        var plan = DecodeResponsePlan(respByte, argByte);

        using var cts = new CancellationTokenSource();
        if (cancelMode == CancelMode.PreCanceled)
        {
            cts.Cancel();
        }
        else if (cancelMode == CancelMode.MidRead)
        {
            coordinator.ArmMidReadCancel(
                cts,
                afterReads: 1 + (argByte & 0x03),
                eofAfterCancel: (argByte & 0x04) != 0);
        }

        var ct = cancelMode == CancelMode.None ? CancellationToken.None : cts.Token;

        try
        {
            switch (op)
            {
                case 0: // Pool QueryAsync (text)
                    coordinator.EnqueueResponse(plan);
                    ConsumeRowSetChain(await pool.QueryAsync("SELECT id, name FROM t", ct).ConfigureAwait(false));
                    break;

                case 1: // Pool QueryAsync (parameterized -> prepared cache + LRU + re-prepare)
                    {
                        var sql = s_paramQueries[argByte % s_paramQueries.Length];
                        if (plan.Kind is ScriptedResponseKind.TruncateHeader or ScriptedResponseKind.FatalError &&
                            (argByte & 0x10) != 0)
                        {
                            coordinator.SetNextPrepareFault(plan);
                        }
                        else
                        {
                            coordinator.EnqueueResponse(plan);
                        }

                        var rowSet = await pool.QueryAsync(sql, SqlParameters.Create((int)argByte), ct)
                            .ConfigureAwait(false);
                        ConsumeRowSetChain(rowSet);
                        break;
                    }

                case 2: // Pool ExecuteAsync (text)
                    coordinator.EnqueueResponse(plan);
                    _ = await pool.ExecuteAsync("UPDATE t SET x = 1", ct).ConfigureAwait(false);
                    break;

                case 3: // Pool ExecuteAsync (parameterized)
                    {
                        var sql = s_paramExecs[argByte % s_paramExecs.Length];
                        coordinator.EnqueueResponse(plan);
                        _ = await pool.ExecuteAsync(sql, SqlParameters.Create((int)argByte), ct)
                            .ConfigureAwait(false);
                        break;
                    }

                case 4: // Pool ExecuteReaderAsync -> read k rows -> early DisposeAsync
                    await RunPooledReaderOpAsync(pool, coordinator, plan, argByte, cancelMode, cts, ct)
                        .ConfigureAwait(false);
                    break;

                case 5: // Pool ExecuteResultReaderAsync (+ optional MySqlDbDataReader) -> advance partial -> early DisposeAsync
                    await RunPooledResultReaderOpAsync(pool, coordinator, plan, argByte, useAdoReader, cancelMode, cts, ct)
                        .ConfigureAwait(false);
                    break;

                case 6: // Pool StreamAsync -> break early after k rows
                    await RunPooledStreamOpAsync(pool, coordinator, plan, argByte, cancelMode, cts, ct)
                        .ConfigureAwait(false);
                    break;

                case 7: // Lease + PrepareAsync -> execute / collect / batch -> dispose (both orders)
                    await RunPreparedStatementOpAsync(pool, coordinator, plan, argByte, ct)
                        .ConfigureAwait(false);
                    break;

                case 8: // Lease + PrepareAsync -> OpenCursorAsync -> partial fetch -> early DisposeAsync
                    await RunCursorOpAsync(pool, coordinator, plan, argByte, cancelMode, cts, ct)
                        .ConfigureAwait(false);
                    break;

                case 9: // Lease + BeginTransactionAsync -> query -> commit / rollback / auto-rollback / raw tx leak check
                    await RunTransactionOpAsync(pool, coordinator, plan, argByte, ct)
                        .ConfigureAwait(false);
                    break;

                case 10: // Lease + PingAsync on physical MySqlConnection
                    await RunPingOrResetOpAsync(pool, coordinator, registry, plan, isReset: false, ct)
                        .ConfigureAwait(false);
                    break;

                case 11: // Lease + ResetAsync on physical MySqlConnection
                    await RunPingOrResetOpAsync(pool, coordinator, registry, plan, isReset: true, ct)
                        .ConfigureAwait(false);
                    break;

                case 12: // Pool contention & waiter handoff / cancellation / queue limit
                    await RunPoolContentionOpAsync(pool, coordinator, maxPoolSize, limitWaitQueue, argByte)
                        .ConfigureAwait(false);
                    break;

                case 13: // Pipelined burst on a single lease (Task.WhenAll)
                    await RunPipelinedBurstOpAsync(pool, coordinator, plan, argByte)
                        .ConfigureAwait(false);
                    break;

                case 14: // Transaction with nested early-disposed reader & optional fault
                    await RunTransactionWithReaderOpAsync(pool, coordinator, plan, argByte, ct)
                        .ConfigureAwait(false);
                    break;

                default: // Pool CleanAsync + immediate sentinel check
                    await pool.CleanAsync().ConfigureAwait(false);
                    await VerifyPoolSentinelAsync(pool, coordinator, registry, maxPoolSize, nextNonce)
                        .ConfigureAwait(false);
                    break;
            }
        }
        catch (Exception ex) when (IsExpectedSessionException(ex))
        {
        }
    }

    private static async Task RunPooledReaderOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancelMode cancelMode,
        CancellationTokenSource cts,
        CancellationToken ct)
    {
        var parameterized = (argByte & 0x08) != 0;
        var sql = parameterized ? s_paramQueries[argByte % s_paramQueries.Length] : "SELECT id, name FROM t";
        var parameters = parameterized ? SqlParameters.Create((int)argByte) : SqlParameters.Empty;
        var rowsToRead = argByte & 0x07; // 0..7 rows (0 = immediate dispose before reading!)

        coordinator.EnqueueResponse(plan);
        var reader = await pool.ExecuteReaderAsync(sql, parameters, ct).ConfigureAwait(false);
        try
        {
            var read = 0;
            while (read < rowsToRead && await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                for (var c = 0; c < reader.FieldCount && c < 8; c++)
                {
                    if (!reader.IsNull(c))
                    {
                        _ = reader.Get<object>(c);
                    }
                }

                read++;
                if (cancelMode == CancelMode.AfterPartialRead && read == 1)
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
            catch (Exception ex) when (IsExpectedSessionException(ex))
            {
            }
        }
    }

    private static async Task RunPooledResultReaderOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        bool useAdoReader,
        CancelMode cancelMode,
        CancellationTokenSource cts,
        CancellationToken ct)
    {
        var parameterized = (argByte & 0x08) != 0;
        var sql = parameterized ? s_paramQueries[argByte % s_paramQueries.Length] : "SELECT 1; SELECT 2";
        var parameters = parameterized ? SqlParameters.Create((int)argByte) : SqlParameters.Empty;
        var maxSets = 1 + ((argByte >> 4) & 0x03);
        var maxRowsPerSet = argByte & 0x03;

        // Bias toward multi-result when normal rows selected so NextResultAsync gets heavy coverage
        var effectivePlan = plan.Kind == ScriptedResponseKind.Rows && (argByte & 0x40) != 0
            ? plan with { Kind = ScriptedResponseKind.MultiResult2 }
            : plan;
        coordinator.EnqueueResponse(effectivePlan);

        var reader = await ((ISqlResultReaderConnection)pool)
            .ExecuteResultReaderAsync(sql, parameters, ct).ConfigureAwait(false);
        try
        {
            if (useAdoReader || (argByte & 0x80) != 0)
            {
                await using var ado = new MySqlDbDataReader(reader, CommandBehavior.Default, connection: null);
                await MySqlWireAccessors.InitializeAdoReaderAsync(ado, ct).ConfigureAwait(false);
                var set = 0;
                do
                {
                    var row = 0;
                    while (row < maxRowsPerSet && await ado.ReadAsync(ct).ConfigureAwait(false))
                    {
                        for (var c = 0; c < ado.FieldCount && c < 8; c++)
                        {
                            if (!ado.IsDBNull(c))
                            {
                                _ = ado.GetValue(c);
                            }
                        }

                        row++;
                        if (cancelMode == CancelMode.AfterPartialRead && row == 1)
                        {
                            cts.Cancel();
                        }
                    }
                }
                while (++set < maxSets && await ado.NextResultAsync(ct).ConfigureAwait(false));
                return;
            }

            var boundary = (ISqlResultBoundaryReader)reader;
            var sets = 0;
            while (sets < maxSets)
            {
                var hasRow = await boundary.InitializeAsync(ct).ConfigureAwait(false);
                var rows = 0;
                while (hasRow && rows < maxRowsPerSet)
                {
                    for (var c = 0; c < reader.FieldCount && c < 8; c++)
                    {
                        if (!reader.IsNull(c))
                        {
                            _ = reader.Get<object>(c);
                        }
                    }

                    rows++;
                    if (cancelMode == CancelMode.AfterPartialRead && rows == 1)
                    {
                        cts.Cancel();
                    }

                    hasRow = await reader.ReadAsync(ct).ConfigureAwait(false);
                }

                sets++;
                if (sets >= maxSets || !await boundary.NextResultAsync(ct).ConfigureAwait(false))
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
            catch (Exception ex) when (IsExpectedSessionException(ex))
            {
            }
        }
    }

    private static async Task RunPooledStreamOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancelMode cancelMode,
        CancellationTokenSource cts,
        CancellationToken ct)
    {
        var parameterized = (argByte & 0x08) != 0;
        var sql = parameterized ? s_paramQueries[argByte % s_paramQueries.Length] : "SELECT id, name FROM t";
        var parameters = parameterized ? SqlParameters.Create((int)argByte) : SqlParameters.Empty;
        var fetchSize = 1 + (argByte & 0x03);
        var take = (argByte >> 4) & 0x07;

        coordinator.EnqueueResponse(plan);
        var count = 0;
        await foreach (var row in pool.StreamAsync(sql, parameters, fetchSize, ct).ConfigureAwait(false))
        {
            for (var c = 0; c < row.Count && c < 8; c++)
            {
                if (!row.IsNull(c))
                {
                    _ = row.Get<object>(c);
                }
            }

            count++;
            if (cancelMode == CancelMode.AfterPartialRead && count == 1)
            {
                cts.Cancel();
            }

            if (count >= take)
            {
                break;
            }
        }
    }

    private static async Task RunPreparedStatementOpAsync(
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
            if (plan.Kind is ScriptedResponseKind.NonFatalError or ScriptedResponseKind.FatalError or ScriptedResponseKind.TruncateHeader &&
                (argByte & 0x20) != 0)
            {
                coordinator.SetNextPrepareFault(plan);
            }

            stmt = await lease.PrepareAsync("SELECT ? AS a, ? AS b", ct).ConfigureAwait(false);
            var mode = argByte & 0x03;
            var p = SqlParameters.Create((int)argByte, $"v{argByte.ToString(CultureInfo.InvariantCulture)}");

            if (mode == 0)
            {
                coordinator.EnqueueResponse(plan);
                ConsumeRowSetChain(await stmt.QueryAsync(p, ct).ConfigureAwait(false));
                // Reuse the prepared statement a second time!
                coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 2));
                ConsumeRowSetChain(await stmt.QueryAsync(p, ct).ConfigureAwait(false));
            }
            else if (mode == 1)
            {
                coordinator.EnqueueResponse(plan);
                _ = await stmt.ExecuteAsync(p, ct).ConfigureAwait(false);
            }
            else if (mode == 2)
            {
                coordinator.EnqueueResponse(plan);
                _ = await stmt.CollectAsync(
                    0,
                    static (acc, row) =>
                    {
                        if (row.Count > 0 && !row.IsNull(0))
                        {
                            _ = row.Get<object>(0);
                        }
                    },
                    p,
                    ct).ConfigureAwait(false);
            }
            else
            {
                // Pipelined ExecuteBatchAsync with 2-3 parameter sets
                var batchSize = 2 + ((argByte >> 2) & 0x01);
                var batch = new SqlParameters[batchSize];
                for (var i = 0; i < batchSize; i++)
                {
                    batch[i] = SqlParameters.Create(i + 1, "b");
                    coordinator.EnqueueResponse(i == 1 ? plan : new ScriptedResponse(ScriptedResponseKind.Ok, Variant: (byte)i));
                }

                _ = await stmt.ExecuteBatchAsync(batch, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            if (disposeLeaseFirst)
            {
                try
                {
                    await lease.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }

                if (stmt is not null)
                {
                    try
                    {
                        await stmt.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (IsExpectedSessionException(ex))
                    {
                    }
                }
            }
            else
            {
                if (stmt is not null)
                {
                    try
                    {
                        await stmt.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (IsExpectedSessionException(ex))
                    {
                    }
                }

                try
                {
                    await lease.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }
        }
    }

    private static async Task RunCursorOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancelMode cancelMode,
        CancellationTokenSource cts,
        CancellationToken ct)
    {
        var disposeLeaseEarly = (argByte & 0x40) != 0;
        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        ISqlPreparedStatement? stmt = null;
        ISqlCursor? cursor = null;
        try
        {
            stmt = await lease.PrepareAsync("SELECT ? AS id", ct).ConfigureAwait(false);
            coordinator.EnqueueResponse(plan);
            var fetchSize = 1 + (argByte & 0x03);
            cursor = await stmt.OpenCursorAsync(SqlParameters.Create((int)argByte), fetchSize, ct)
                .ConfigureAwait(false);

            var pagesToRead = (argByte >> 2) & 0x03; // 0..3 pages (0 = immediate early dispose)
            for (var p = 0; p < pagesToRead && cursor.HasMore; p++)
            {
                var batch = await cursor.ReadAsync(fetchSize, ct).ConfigureAwait(false);
                ConsumeRowSetChain(batch);
                if (cancelMode == CancelMode.AfterPartialRead && p == 0)
                {
                    cts.Cancel();
                }
            }
        }
        finally
        {
            if (disposeLeaseEarly)
            {
                try
                {
                    await lease.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }

            if (cursor is not null)
            {
                try
                {
                    await cursor.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }

            if (stmt is not null)
            {
                try
                {
                    await stmt.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }

            if (!disposeLeaseEarly)
            {
                try
                {
                    await lease.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }
        }
    }

    private static async Task RunTransactionOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancellationToken ct)
    {
        var txMode = argByte & 0x03;
        var disposeLeaseBeforeTx = (argByte & 0x40) != 0;
        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        ISqlTransaction? tx = null;
        try
        {
            if (txMode == 3 && (argByte & 0x20) != 0)
            {
                // Raw SQL START TRANSACTION left uncommitted: pool MUST see IsReadyForPool == false and evict!
                _ = await lease.ExecuteAsync("START TRANSACTION", ct).ConfigureAwait(false);
                coordinator.EnqueueResponse(plan);
                _ = await lease.ExecuteAsync("INSERT INTO t VALUES (1)", ct).ConfigureAwait(false);
                return;
            }

            tx = await lease.BeginTransactionAsync(ct).ConfigureAwait(false);
            coordinator.EnqueueResponse(plan);
            ConsumeRowSetChain(await lease.QueryAsync("SELECT id FROM t", ct).ConfigureAwait(false));

            if (txMode == 0)
            {
                if ((argByte & 0x10) != 0)
                {
                    coordinator.SetNextTxControlFault(new ScriptedResponse(ScriptedResponseKind.NonFatalError, Variant: 3));
                }

                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            else if (txMode == 1)
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
            }
            // txMode 2 or 3: leave uncommitted so tx.DisposeAsync() triggers auto-rollback!
        }
        finally
        {
            if (disposeLeaseBeforeTx)
            {
                try
                {
                    await lease.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }

                if (tx is not null)
                {
                    try
                    {
                        await tx.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (IsExpectedSessionException(ex))
                    {
                    }
                }
            }
            else
            {
                if (tx is not null)
                {
                    try
                    {
                        await tx.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (IsExpectedSessionException(ex))
                    {
                    }
                }

                try
                {
                    await lease.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }
        }
    }

    private static async Task RunTransactionWithReaderOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte,
        CancellationToken ct)
    {
        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        ISqlTransaction? tx = null;
        ISqlRowReader? reader = null;
        try
        {
            tx = await lease.BeginTransactionAsync(ct).ConfigureAwait(false);
            coordinator.EnqueueResponse(plan);
            reader = await lease.ExecuteReaderAsync("SELECT id, name FROM t", SqlParameters.Empty, ct)
                .ConfigureAwait(false);
            if ((argByte & 1) != 0 && await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (reader.FieldCount > 0 && !reader.IsNull(0))
                {
                    _ = reader.Get<object>(0);
                }
            }

            await reader.DisposeAsync().ConfigureAwait(false);
            reader = null;

            if ((argByte & 2) != 0)
            {
                await tx.CommitAsync(ct).ConfigureAwait(false);
            }
            else
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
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
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }

            if (tx is not null)
            {
                try
                {
                    await tx.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }

            try
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedSessionException(ex))
            {
            }
        }
    }

    private static async Task RunPingOrResetOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ConcurrentDictionary<string, (MySqlConnection Conn, ScriptedMySqlServerStream Stream)> registry,
        ScriptedResponse plan,
        bool isReset,
        CancellationToken ct)
    {
        await using var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
        if (!registry.TryGetValue(lease.DatabaseMetadata.FullVersion, out var entry))
        {
            throw new InvalidOperationException(
                $"Unknown connection version tag '{lease.DatabaseMetadata.FullVersion}'.");
        }

        coordinator.EnqueueResponse(plan);
        if (isReset)
        {
            await entry.Conn.ResetAsync(ct).ConfigureAwait(false);
        }
        else
        {
            await entry.Conn.PingAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task RunPoolContentionOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        int maxPoolSize,
        bool limitWaitQueue,
        byte argByte)
    {
        var leases = new List<ISqlConnection>(maxPoolSize);
        try
        {
            for (var i = 0; i < maxPoolSize; i++)
            {
                leases.Add(await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false));
            }

            var mode = argByte & 0x03;
            using var waiterCts = new CancellationTokenSource();
            var waiterTask = pool.GetConnectionAsync(waiterCts.Token).AsTask();

            if (limitWaitQueue && (argByte & 0x04) != 0)
            {
                // Queue size is 1, so a 2nd waiter must fail immediately with SqlClientException.
                try
                {
                    await using var overflow = await pool.GetConnectionAsync(CancellationToken.None)
                        .ConfigureAwait(false);
                }
                catch (SqlClientException)
                {
                }
            }

            if (mode == 0)
            {
                // Cancel the queued waiter before releasing leases.
                waiterCts.Cancel();
                try
                {
                    await using var canceled = await waiterTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
            }
            else if (mode == 1)
            {
                // Healthy handoff: dispose lease 0 so waiter receives the pooled connection directly.
                var released = leases[0];
                leases.RemoveAt(0);
                await released.DisposeAsync().ConfigureAwait(false);

                await using var handed = await waiterTask.ConfigureAwait(false);
                coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 1));
                ConsumeRowSetChain(await handed.QueryAsync("SELECT 1", CancellationToken.None).ConfigureAwait(false));
            }
            else
            {
                // Broken handoff: fault lease 0 so pool discards it and spawns a fresh connection for waiter.
                var broken = leases[0];
                leases.RemoveAt(0);
                coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.FatalError, Variant: 0));
                try
                {
                    _ = await broken.QueryAsync("SELECT 1", CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }

                await broken.DisposeAsync().ConfigureAwait(false);

                await using var fresh = await waiterTask.ConfigureAwait(false);
                coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Ok));
                _ = await fresh.ExecuteAsync("SELECT 1", CancellationToken.None).ConfigureAwait(false);
            }
        }
        finally
        {
            foreach (var lease in leases)
            {
                try
                {
                    await lease.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSessionException(ex))
                {
                }
            }
        }
    }

    private static async Task RunPipelinedBurstOpAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ScriptedResponse plan,
        byte argByte)
    {
        await using var lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
        var burstCount = 2 + (argByte & 0x03); // 2..5 pipelined commands
        var faultIdx = (argByte >> 2) % burstCount;

        for (var i = 0; i < burstCount; i++)
        {
            var itemPlan = i == faultIdx
                ? plan
                : new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 2, Variant: (byte)i);
            coordinator.EnqueueResponse(itemPlan);
        }

        var tasks = new Task[burstCount];
        for (var i = 0; i < burstCount; i++)
        {
            tasks[i] = (i & 1) == 0
                ? lease.QueryAsync("SELECT id, name FROM t", CancellationToken.None).AsTask()
                : lease.ExecuteAsync("UPDATE t SET x = 1", CancellationToken.None).AsTask();
        }

        for (var i = 0; i < tasks.Length; i++)
        {
            try
            {
                await tasks[i].ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedSessionException(ex))
            {
            }
        }
    }

    /// <summary>
    /// CRITICAL Protocol-Sync &amp; Pool-Poisoning Sentinel Invariant:
    /// Simultaneously checks out every currently idle connection in the pool (up to <paramref name="maxPoolSize"/>),
    /// asserts each pooled connection is ready with zero unread leftover bytes on its stream, executes a
    /// uniquely tagged sentinel query (<c>SELECT /*APEX_SENTINEL:nonce*/ nonce</c>), and asserts exact
    /// round-trip match of the unique nonce before returning all leases to the pool.
    /// </summary>
    private static async Task VerifyPoolSentinelAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ConcurrentDictionary<string, (MySqlConnection Conn, ScriptedMySqlServerStream Stream)> registry,
        int maxPoolSize,
        Func<int> nextNonce)
    {
        coordinator.ResetForNextStep();
        var probeCount = Math.Clamp(pool.Size, 1, maxPoolSize);
        var leases = new List<ISqlConnection>(probeCount);
        try
        {
            for (var i = 0; i < probeCount; i++)
            {
                leases.Add(await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false));
            }

            foreach (var lease in leases)
            {
                var versionTag = lease.DatabaseMetadata.FullVersion;
                if (!registry.TryGetValue(versionTag, out var entry))
                {
                    throw new InvalidOperationException(
                        $"Sentinel failure: pooled connection version '{versionTag}' not registered.");
                }

                if (!entry.Conn.IsReadyForPool)
                {
                    throw new InvalidOperationException(
                        $"Pool poisoning detected: pool handed out connection '{versionTag}' with IsReadyForPool == false " +
                        $"(IsUsable={entry.Conn.IsUsable}, InTransaction={entry.Conn.InTransaction}, Status={entry.Conn.ServerStatus}).");
                }

                if (entry.Stream.UnreadBytes != 0)
                {
                    throw new InvalidOperationException(
                        $"Protocol desync detected: pooled connection '{versionTag}' returned to pool with " +
                        $"{entry.Stream.UnreadBytes} unread server byte(s) remaining on the wire.");
                }

                var nonce = nextNonce();
                var asString = (nonce & 1) != 0;
                var sql = $"SELECT /*APEX_SENTINEL:{nonce.ToString(CultureInfo.InvariantCulture)}:{(asString ? "1" : "0")}*/ {nonce.ToString(CultureInfo.InvariantCulture)}";

                var rows = await lease.QueryAsync(sql, CancellationToken.None).ConfigureAwait(false);
                if (rows.Count != 1 || rows.Next is not null || rows.Columns.Count != 1 ||
                    !string.Equals(rows.Columns[0].Name, "sentinel", StringComparison.Ordinal))
                {
                    throw new InvalidOperationException(
                        $"Sentinel shape mismatch on '{versionTag}': Count={rows.Count}, HasNext={rows.Next is not null}, Cols={rows.Columns.Count}.");
                }

                if (asString)
                {
                    var expected = $"S:{nonce.ToString(CultureInfo.InvariantCulture)}";
                    var actual = rows[0].GetString(0);
                    if (!string.Equals(actual, expected, StringComparison.Ordinal))
                    {
                        throw new InvalidOperationException(
                            $"Sentinel value mismatch on '{versionTag}': expected '{expected}', got '{actual}'.");
                    }
                }
                else
                {
                    var actual = rows[0].GetInt32(0);
                    if (actual != nonce)
                    {
                        throw new InvalidOperationException(
                            $"Sentinel value mismatch on '{versionTag}': expected {nonce}, got {actual}.");
                    }
                }

                if (entry.Stream.UnreadBytes != 0)
                {
                    throw new InvalidOperationException(
                        $"Protocol desync after sentinel probe on '{versionTag}': {entry.Stream.UnreadBytes} trailing unread byte(s).");
                }

                if (!entry.Conn.IsReadyForPool)
                {
                    throw new InvalidOperationException(
                        $"Sentinel probe left connection '{versionTag}' not ready for pool (Status={entry.Conn.ServerStatus}).");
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

    private static ScriptedResponse DecodeResponsePlan(byte respByte, byte argByte)
    {
        var kind = (respByte & 0x0F) switch
        {
            0 => ScriptedResponseKind.Rows,
            1 => ScriptedResponseKind.EmptyRows,
            2 => ScriptedResponseKind.MultiResult2,
            3 => ScriptedResponseKind.MultiResult3,
            4 => ScriptedResponseKind.Ok,
            5 => ScriptedResponseKind.OkNoAutoCommit,
            6 => ScriptedResponseKind.NonFatalError,
            7 => ScriptedResponseKind.MidResultError,
            8 => ScriptedResponseKind.RePrepareError,
            9 => ScriptedResponseKind.FatalError,
            10 => ScriptedResponseKind.TruncateHeader,
            11 => ScriptedResponseKind.TruncateMidRow,
            12 => ScriptedResponseKind.CorruptPacket,
            13 => ScriptedResponseKind.Rows, // MidRead cancel uses multi-row payload
            14 => ScriptedResponseKind.Rows, // PreCanceled
            _ => ScriptedResponseKind.RichTypedRows,
        };

        var rowCount = (respByte & 0x0F) == 13
            ? 3 + ((respByte >> 4) & 0x03)
            : (respByte >> 4) & 0x07;
        var colCount = 1 + (argByte & 0x03);
        return new ScriptedResponse(kind, rowCount, colCount, argByte);
    }

    private static bool IsFaultOrErrorByte(byte respByte) =>
        (respByte & 0x0F) is >= 5 and <= 14;

    private static void ConsumeRowSetChain(SqlRowSet? rowSet)
    {
        var sets = 0;
        for (var current = rowSet; current is not null && sets++ < 16; current = current.Next)
        {
            foreach (var row in current)
            {
                for (var c = 0; c < row.Count && c < 8; c++)
                {
                    if (!row.IsNull(c))
                    {
                        _ = row.Get<object>(c);
                    }
                }
            }
        }
    }

    private static bool IsExpectedSessionException(Exception ex) =>
        ex is MySqlException or
            MySqlBatchException or
            MySqlConnectionAbortedException or
            SqlClientException or
            InvalidDataException or
            EndOfStreamException or
            IOException or
            OperationCanceledException or
            FormatException or
            DecoderFallbackException or
            JsonException or
            System.Data.Common.DbException;

    private enum CancelMode : byte
    {
        None = 0,
        PreCanceled = 1,
        MidRead = 2,
        AfterPartialRead = 3,
    }

    private struct ScriptCursor(byte[] bytes, byte seed0, byte seed1)
    {
        private readonly byte[] _bytes = bytes;
        private int _index;
        private uint _prng = 0x9E37_79B9u ^ ((uint)seed0 << 8) ^ seed1 ^ (uint)(bytes.Length * 31);

        internal byte NextByte()
        {
            if (_index < _bytes.Length)
            {
                return _bytes[_index++];
            }

            // Deterministic xorshift32 extension when input is shorter than the op script
            var x = _prng == 0 ? 0x6D2B_79F5u : _prng;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            _prng = x;
            return (byte)x;
        }
    }
}
