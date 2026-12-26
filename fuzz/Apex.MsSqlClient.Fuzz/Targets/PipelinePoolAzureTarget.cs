using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Apex.MySqlClient;
using Apex.PgClient;
using Apex.SqlClient;
using Apex.SqlClient.AzureIdentity;
using Apex.SqlClient.Internal;
using Azure.Core;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class PipelinePoolAzureTarget
{
    private static readonly TimeSpan s_watchdog = TimeSpan.FromSeconds(2);
    private static readonly string[] s_sqlPool =
    [
        "SELECT 1",
        "SELECT id, val FROM t WHERE id = @P1",
        "SELECT migrating",
        "UPDATE t SET v = @P1",
        "INSERT INTO t VALUES (@P1)",
    ];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        var control = data[0];
        if ((control & 0x01) == 0)
        {
            RunMode0PipelinePoolChaos(control, data[1..]);
        }
        else
        {
            RunMode1AzureIdentity(control, data[1..]);
        }
    }

    // =========================================================================
    // MODE 0: Synthetic SqlPipelinePool adversarial chaos
    // =========================================================================

    private static void RunMode0PipelinePoolChaos(byte control, ReadOnlySpan<byte> data)
    {
        var cursor = new FuzzByteCursor(data);

        // Always verify GrowDelay near TimeSpan.MaxValue (zero overflow, monotonic, bounded)
        VerifyGrowDelayAndInvalidOptions(ref cursor);

        var scenario = (control >> 1) & 0x07;
        switch (scenario)
        {
            case 0:
                RunPartialStartupFailureAsync(control, cursor.Rest().ToArray())
                    .WaitAsync(s_watchdog).GetAwaiter().GetResult();
                break;
            case 1:
                RunStalledPrepareAndDisposeAsync(control, cursor.Rest().ToArray())
                    .WaitAsync(s_watchdog).GetAwaiter().GetResult();
                break;
            case 2:
                RunSlowDisposeWhileReplacementDiesAsync(control, cursor.Rest().ToArray())
                    .WaitAsync(s_watchdog).GetAwaiter().GetResult();
                break;
            default:
                RunConcurrentChaosStormAsync(control, cursor.Rest().ToArray())
                    .WaitAsync(s_watchdog).GetAwaiter().GetResult();
                break;
        }
    }

    private static void VerifyGrowDelayAndInvalidOptions(ref FuzzByteCursor cursor)
    {
        var rawA = ((long)cursor.NextInt32() << 32) | (uint)cursor.NextInt32();
        var rawB = ((long)cursor.NextInt32() << 32) | (uint)cursor.NextInt32();

        long maxTicks = (cursor.NextByte() & 0x03) switch
        {
            0 => long.MaxValue,
            1 => long.MaxValue - 1,
            2 => (long.MaxValue / 2) + 1,
            _ => Math.Max(1L, rawB & long.MaxValue),
        };
        long delayTicks = (cursor.NextByte() & 0x03) switch
        {
            0 => (long.MaxValue / 2) + 1,
            1 => maxTicks,
            2 => Math.Max(1L, maxTicks / 2),
            _ => Math.Clamp(Math.Max(1L, rawA & long.MaxValue), 1L, maxTicks),
        };

        var current = TimeSpan.FromTicks(Math.Min(delayTicks, maxTicks));
        var maximum = TimeSpan.FromTicks(maxTicks);
        for (var i = 0; i < 6; i++)
        {
            var next = SqlPipelinePool.GrowDelay(current, maximum);
            if (next < current || next > maximum || next <= TimeSpan.Zero)
            {
                throw new InvalidOperationException(
                    $"SqlPipelinePool.GrowDelay violated monotonicity/bounds: cur={current.Ticks}, max={maximum.Ticks}, next={next.Ticks}.");
            }

            current = next;
        }

        // Also validate CreateAsync argument bounds reject before calling factory.
        var factoryCalls = 0;
        AssertThrowsOutOfRangeAsync(() => SqlPipelinePool.CreateAsync(
            new SqlPipelinePoolOptions { ConnectionCount = 0 },
            _ =>
            {
                Interlocked.Increment(ref factoryCalls);
                return ValueTask.FromException<ISqlConnection>(new InvalidOperationException());
            },
            static _ => true,
            CancellationToken.None));
        AssertThrowsOutOfRangeAsync(() => SqlPipelinePool.CreateAsync(
            new SqlPipelinePoolOptions { ConnectionCount = 1 },
            _ =>
            {
                Interlocked.Increment(ref factoryCalls);
                return ValueTask.FromException<ISqlConnection>(new InvalidOperationException());
            },
            static _ => true,
            CancellationToken.None,
            initialReconnectDelay: TimeSpan.Zero));
        AssertThrowsOutOfRangeAsync(() => SqlPipelinePool.CreateAsync(
            new SqlPipelinePoolOptions { ConnectionCount = 1 },
            _ =>
            {
                Interlocked.Increment(ref factoryCalls);
                return ValueTask.FromException<ISqlConnection>(new InvalidOperationException());
            },
            static _ => true,
            CancellationToken.None,
            initialReconnectDelay: TimeSpan.FromMilliseconds(10),
            maximumReconnectDelay: TimeSpan.FromMilliseconds(5)));

        if (factoryCalls != 0)
        {
            throw new InvalidOperationException($"CreateAsync called factory {factoryCalls} times on invalid options.");
        }
    }

    private static void AssertThrowsOutOfRangeAsync(Func<ValueTask<SqlPipelinePool>> call)
    {
        try
        {
            _ = call().AsTask().GetAwaiter().GetResult();
        }
        catch (ArgumentOutOfRangeException)
        {
            return;
        }

        throw new InvalidOperationException("Expected ArgumentOutOfRangeException from SqlPipelinePool.CreateAsync.");
    }

    private static async Task RunPartialStartupFailureAsync(byte control, byte[] bytes)
    {
        var idx = 0;
        byte Next() => idx < bytes.Length ? bytes[idx++] : (byte)0;

        var connCount = 2 + (Next() % 5); // 2..6
        var failSlot = Next() % connCount;
        var alsoFailSecond = (control & 0x10) != 0;
        var secondFailSlot = (failSlot + 1) % connCount;
        var ignoreCancelOnConnect = (control & 0x20) != 0;
        var throwOnCleanupDispose = (control & 0x40) != 0;
        var preCancel = (control & 0x80) != 0;

        var factory = new FakePipelineFactory
        {
            YieldOnConnect = (Next() & 1) != 0,
            IgnoreCancellationOnConnect = ignoreCancelOnConnect,
            ThrowOnDispose = throwOnCleanupDispose,
        };

        var slotCounter = -1;
        using var cts = new CancellationTokenSource();
        if (preCancel)
        {
            await cts.CancelAsync().ConfigureAwait(false);
        }

        SqlPipelinePool? pool = null;
        try
        {
            pool = await SqlPipelinePool.CreateAsync(
                new SqlPipelinePoolOptions { ConnectionCount = connCount },
                async ct =>
                {
                    var slot = Interlocked.Increment(ref slotCounter);
                    if (slot % 2 == 0)
                    {
                        await Task.Yield();
                    }

                    if (!ignoreCancelOnConnect)
                    {
                        ct.ThrowIfCancellationRequested();
                    }

                    if (slot == failSlot || (alsoFailSecond && slot == secondFailSlot))
                    {
                        await Task.Yield();
                        throw new IOException($"Startup connect failure on slot {slot}.");
                    }

                    return factory.CreateConnection();
                },
                static c => ((FakePipelineConnection)c).IsUsable,
                cts.Token,
                initialReconnectDelay: TimeSpan.FromMilliseconds(1),
                maximumReconnectDelay: TimeSpan.FromMilliseconds(2)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or AggregateException)
        {
        }

        if (pool is not null)
        {
            try
            {
                await pool.DisposeAsync().ConfigureAwait(false);
            }
            catch (AggregateException) when (throwOnCleanupDispose)
            {
            }
        }

        factory.AssertNoLeaks("partial-startup-failure");
    }

    private static async Task RunStalledPrepareAndDisposeAsync(byte control, byte[] bytes)
    {
        var idx = 0;
        byte Next() => idx < bytes.Length ? bytes[idx++] : (byte)0;

        var connCount = 1 + (Next() % 4); // 1..4
        var stallAll = (control & 0x10) != 0;
        var startSecondPrepare = (control & 0x20) != 0;
        var prePrepareOne = (control & 0x40) != 0;
        var concurrentDoubleDispose = (control & 0x80) != 0;
        var killOtherSlot = connCount > 1 && (Next() & 1) != 0;

        var factory = new FakePipelineFactory { YieldOnConnect = (Next() & 1) != 0 };
        var pool = await factory.CreatePoolAsync(connCount).ConfigureAwait(false);
        var prepareGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        try
        {
            if (prePrepareOne)
            {
                _ = await pool.PrepareAsync("SELECT 1").ConfigureAwait(false);
            }

            var initialConns = factory.SnapshotConnections();
            if (stallAll)
            {
                foreach (var c in initialConns)
                {
                    c.PrepareGate = prepareGate.Task;
                }
            }
            else
            {
                initialConns[0].PrepareGate = prepareGate.Task;
            }

            if (killOtherSlot)
            {
                initialConns[1].Kill();
            }

            var prepare1 = pool.PrepareAsync("SELECT stalled_1").AsTask();
            await initialConns[0].PrepareStarted.Task.WaitAsync(s_watchdog).ConfigureAwait(false);

            Task<ISqlPreparedStatement>? prepare2 = startSecondPrepare
                ? pool.PrepareAsync("SELECT stalled_2").AsTask()
                : null;

            // DisposeAsync MUST cancel stalled PrepareAsync via _disposeCancellation and NEVER deadlock on _lifecycle!
            if (concurrentDoubleDispose)
            {
                var d1 = pool.DisposeAsync().AsTask();
                var d2 = pool.DisposeAsync().AsTask();
                await Task.WhenAll(d1, d2).WaitAsync(s_watchdog).ConfigureAwait(false);
            }
            else
            {
                await pool.DisposeAsync().AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
            }

            await AssertCompletesAsDisposedOrCanceledAsync(prepare1, "prepare1").ConfigureAwait(false);
            if (prepare2 is not null)
            {
                await AssertCompletesAsDisposedOrCanceledAsync(prepare2, "prepare2").ConfigureAwait(false);
            }
        }
        finally
        {
            prepareGate.TrySetResult();
            await pool.DisposeAsync().AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
        }

        factory.AssertNoLeaks("stalled-prepare-dispose");
    }

    private static async Task AssertCompletesAsDisposedOrCanceledAsync(
        Task<ISqlPreparedStatement> task,
        string label)
    {
        try
        {
            var stmt = await task.WaitAsync(s_watchdog).ConfigureAwait(false);
            await stmt.DisposeAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
        }
        catch (OperationCanceledException)
        {
        }
        catch (TimeoutException ex)
        {
            throw new InvalidOperationException($"Stalled {label} hung after pool.DisposeAsync()!", ex);
        }
    }

    private static async Task RunSlowDisposeWhileReplacementDiesAsync(byte control, byte[] bytes)
    {
        var idx = 0;
        byte Next() => idx < bytes.Length ? bytes[idx++] : (byte)0;

        var connCount = 1 + (Next() % 3); // 1..3
        var withPrepared = (control & 0x10) != 0;
        var rejectStmtOnReplacement = (control & 0x20) != 0;
        var yieldOnConnect = (control & 0x40) != 0;

        var factory = new FakePipelineFactory { YieldOnConnect = yieldOnConnect };
        var pool = await factory.CreatePoolAsync(connCount).ConfigureAwait(false);
        var slowDisposeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        try
        {
            ISqlPreparedStatement? stmt = null;
            if (withPrepared)
            {
                stmt = await pool.PrepareAsync("SELECT migrating").ConfigureAwait(false);
            }

            if (rejectStmtOnReplacement)
            {
                factory.RejectedSql = "SELECT migrating";
            }

            var initial = factory.SnapshotConnections();
            var first = initial[0];
            first.DisposeGate = slowDisposeGate.Task;

            // Kill slot 0 and drive enough ops to hit slot 0 and trigger replacement1.
            first.Kill();
            for (var i = 0; i < connCount + 2; i++)
            {
                try
                {
                    await pool.QueryAsync("SELECT 1").ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or SqlClientException)
                {
                }
            }

            // Once first.DisposeStarted fires, replacement1 is ALREADY installed in slot 0
            // while first.DisposeAsync() is still blocked on slowDisposeGate!
            await first.DisposeStarted.Task.WaitAsync(s_watchdog).ConfigureAwait(false);

            var afterFirst = factory.SnapshotConnections();
            var replacement1 = afterFirst[^1];
            if (!replacement1.IsUsable)
            {
                throw new InvalidOperationException("Expected replacement1 to be usable after swap.");
            }

            // Immediately kill replacement1 while first's DisposeAsync is STILL blocked!
            replacement1.Kill();
            for (var i = 0; i < connCount + 2; i++)
            {
                try
                {
                    if (stmt is not null && (i & 1) == 0)
                    {
                        await stmt.ExecuteAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        await pool.ExecuteAsync("SELECT 1").ConfigureAwait(false);
                    }
                }
                catch (Exception ex) when (ex is IOException or SqlClientException)
                {
                }
            }

            // replacement2 MUST install and start disposing replacement1 WITHOUT waiting on slowDisposeGate!
            await replacement1.DisposeStarted.Task.WaitAsync(s_watchdog).ConfigureAwait(false);

            if (slowDisposeGate.Task.IsCompleted)
            {
                throw new InvalidOperationException("slowDisposeGate should still be unreleased.");
            }

            if (factory.ConnectionsCreated < connCount + 2)
            {
                throw new InvalidOperationException(
                    $"Expected replacement2 to be created (created={factory.ConnectionsCreated}, connCount={connCount}).");
            }

            // Clear rejected SQL and allow slowDisposeGate to finish before final pool dispose.
            factory.RejectedSql = null;
            if (stmt is not null)
            {
                await stmt.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            slowDisposeGate.TrySetResult();
            await pool.DisposeAsync().AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
        }

        factory.AssertNoLeaks("slow-dispose-replacement-dies");
    }

    private static async Task RunConcurrentChaosStormAsync(byte control, byte[] bytes)
    {
        var idx = 0;
        byte Next() => idx < bytes.Length ? bytes[idx++] : (byte)0;

        var connCount = 1 + (Next() % 4); // 1..4
        var workerCount = 2 + (Next() % 4); // 2..5
        var opsPerWorker = 3 + (Next() % 5); // 3..7
        var disposeMidStorm = (control & 0x10) != 0;
        var yieldOnConnect = (control & 0x20) != 0;
        var slowDisposeYield = (control & 0x40) != 0;
        var allowDisposeThrow = (control & 0x80) != 0;

        var workerScripts = new byte[workerCount][];
        for (var w = 0; w < workerCount; w++)
        {
            var script = new byte[opsPerWorker * 2];
            for (var j = 0; j < script.Length; j++)
            {
                script[j] = Next();
            }

            workerScripts[w] = script;
        }

        var factory = new FakePipelineFactory
        {
            YieldOnConnect = yieldOnConnect,
            SlowDisposeYield = slowDisposeYield,
            ThrowOnDispose = allowDisposeThrow,
        };

        var pool = await factory.CreatePoolAsync(connCount).ConfigureAwait(false);
        var sharedStatements = new List<ISqlPreparedStatement>();
        var stmtGate = new object();

        try
        {
            var tasks = new Task[workerCount + (disposeMidStorm ? 1 : 0)];
            for (var w = 0; w < workerCount; w++)
            {
                var script = workerScripts[w];
                tasks[w] = Task.Run(() => RunChaosWorkerAsync(pool, factory, sharedStatements, stmtGate, script, opsPerWorker));
            }

            if (disposeMidStorm)
            {
                tasks[workerCount] = Task.Run(async () =>
                {
                    await Task.Yield();
                    await Task.Yield();
                    try
                    {
                        await pool.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (AggregateException) when (allowDisposeThrow)
                    {
                    }
                });
            }

            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        finally
        {
            // Dispose any prepared statements left in sharedStatements? No — test pool.DisposeAsync() cleaning up
            // active statements too! (Workers already dispose some statements mid-storm via op 13.)
            try
            {
                await pool.DisposeAsync().ConfigureAwait(false);
            }
            catch (AggregateException) when (allowDisposeThrow)
            {
            }
        }

        // Post-dispose checks: pool operations must throw ObjectDisposedException.
        AssertPostDisposeThrows(() => pool.QueryAsync("SELECT 1"));
        AssertPostDisposeThrows(() => pool.ExecuteAsync("SELECT 1"));
        AssertPostDisposeThrows(() => pool.PrepareAsync("SELECT 1"));

        factory.AssertNoLeaks("concurrent-chaos-storm");
    }

    private static void AssertPostDisposeThrows<T>(Func<ValueTask<T>> call)
    {
        try
        {
            _ = call().AsTask().GetAwaiter().GetResult();
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        throw new InvalidOperationException("Disposed SqlPipelinePool operation did not throw ObjectDisposedException.");
    }

    private static async Task RunChaosWorkerAsync(
        SqlPipelinePool pool,
        FakePipelineFactory factory,
        List<ISqlPreparedStatement> sharedStatements,
        object stmtGate,
        byte[] script,
        int opsPerWorker)
    {
        for (var i = 0; i < opsPerWorker; i++)
        {
            var op = script[i * 2] % 14;
            var arg = script[i * 2 + 1];
            var sql = s_sqlPool[arg % s_sqlPool.Length];
            var useCanceled = (arg & 0x80) != 0 && (arg & 0x40) != 0;
            using var cts = useCanceled ? new CancellationTokenSource() : null;
            if (cts is not null)
            {
                await cts.CancelAsync().ConfigureAwait(false);
            }

            var ct = cts?.Token ?? CancellationToken.None;

            try
            {
                switch (op)
                {
                    case 0:
                        _ = (arg & 1) == 0
                            ? await pool.QueryAsync(sql, ct).ConfigureAwait(false)
                            : await pool.QueryAsync(sql, SqlParameters.Create((int)arg), ct).ConfigureAwait(false);
                        break;
                    case 1:
                        _ = (arg & 1) == 0
                            ? await pool.ExecuteAsync(sql, ct).ConfigureAwait(false)
                            : await pool.ExecuteAsync(sql, SqlParameters.Create((int)arg), ct).ConfigureAwait(false);
                        break;
                    case 2:
                    {
                        var seen = 0;
                        await foreach (var _ in pool.StreamAsync(sql, SqlParameters.Create((int)arg), fetchSize: 1 + (arg % 4), ct).ConfigureAwait(false))
                        {
                            if (++seen >= (arg % 3))
                            {
                                break;
                            }
                        }

                        break;
                    }
                    case 3:
                    {
                        var stmt = await pool.PrepareAsync(sql, ct).ConfigureAwait(false);
                        var keep = false;
                        lock (stmtGate)
                        {
                            if (sharedStatements.Count < 6)
                            {
                                sharedStatements.Add(stmt);
                                keep = true;
                            }
                        }

                        if (!keep)
                        {
                            await stmt.DisposeAsync().ConfigureAwait(false);
                        }

                        break;
                    }
                    case 4:
                    {
                        var stmt = PickStatement(sharedStatements, stmtGate, arg);
                        if (stmt is not null)
                        {
                            _ = await stmt.QueryAsync(SqlParameters.Create((int)arg), ct).ConfigureAwait(false);
                        }

                        break;
                    }
                    case 5:
                    {
                        var stmt = PickStatement(sharedStatements, stmtGate, arg);
                        if (stmt is not null)
                        {
                            _ = await stmt.CollectAsync(0, static (state, row) => { _ = state; _ = row; }, SqlParameters.Create((int)arg), ct)
                                .ConfigureAwait(false);
                        }

                        break;
                    }
                    case 6:
                    {
                        var stmt = PickStatement(sharedStatements, stmtGate, arg);
                        if (stmt is not null)
                        {
                            _ = await stmt.ExecuteAsync(SqlParameters.Create((int)arg), ct).ConfigureAwait(false);
                        }

                        break;
                    }
                    case 7:
                    {
                        var stmt = PickStatement(sharedStatements, stmtGate, arg);
                        if (stmt is not null)
                        {
                            SqlParameters[] batch = [SqlParameters.Create((int)arg), SqlParameters.Create(arg + 1)];
                            _ = await stmt.ExecuteBatchAsync(batch, ct).ConfigureAwait(false);
                        }

                        break;
                    }
                    case 8:
                    {
                        var stmt = PickStatement(sharedStatements, stmtGate, arg);
                        if (stmt is not null)
                        {
                            await using var cursor = await stmt.OpenCursorAsync(
                                SqlParameters.Create((int)arg),
                                fetchSize: 1 + (arg % 4),
                                ct).ConfigureAwait(false);
                            for (var r = 0; r < (arg % 3) && cursor.HasMore; r++)
                            {
                                _ = await cursor.ReadAsync(2, ct).ConfigureAwait(false);
                            }
                        }

                        break;
                    }
                    case 9:
                    {
                        var stmt = PickStatement(sharedStatements, stmtGate, arg);
                        if (stmt is not null)
                        {
                            await using var reader = await stmt.ExecuteReaderAsync(SqlParameters.Create((int)arg), ct)
                                .ConfigureAwait(false);
                            for (var r = 0; r < (arg % 3); r++)
                            {
                                if (!await reader.ReadAsync(ct).ConfigureAwait(false))
                                {
                                    break;
                                }
                            }
                        }

                        break;
                    }
                    case 10:
                    {
                        var stmt = PickStatement(sharedStatements, stmtGate, arg);
                        if (stmt is not null)
                        {
                            var seen = 0;
                            await foreach (var _ in stmt.StreamAsync(SqlParameters.Create((int)arg), fetchSize: 1 + (arg % 3), ct).ConfigureAwait(false))
                            {
                                if (++seen >= (arg % 3))
                                {
                                    break;
                                }
                            }
                        }

                        break;
                    }
                    case 11:
                        factory.KillOneConnection(arg);
                        break;
                    case 12:
                        factory.MutateChaosFaults(arg);
                        break;
                    default:
                    {
                        ISqlPreparedStatement? toDispose = null;
                        lock (stmtGate)
                        {
                            if (sharedStatements.Count > 0)
                            {
                                var pick = arg % sharedStatements.Count;
                                toDispose = sharedStatements[pick];
                                sharedStatements.RemoveAt(pick);
                            }
                        }

                        if (toDispose is not null)
                        {
                            await toDispose.DisposeAsync().ConfigureAwait(false);
                        }

                        break;
                    }
                }
            }
            catch (Exception ex) when (IsExpectedChaosException(ex))
            {
            }
        }
    }

    private static ISqlPreparedStatement? PickStatement(
        List<ISqlPreparedStatement> sharedStatements,
        object stmtGate,
        byte arg)
    {
        lock (stmtGate)
        {
            return sharedStatements.Count == 0 ? null : sharedStatements[arg % sharedStatements.Count];
        }
    }

    private static bool IsExpectedChaosException(Exception ex) =>
        ex is IOException or SqlClientException or ObjectDisposedException or OperationCanceledException or AggregateException;

    // =========================================================================
    // MODE 1: AzureTokenAuthenticationProvider (via AzureIdentityExtensions)
    // =========================================================================

    private static void RunMode1AzureIdentity(byte control, ReadOnlySpan<byte> data)
    {
        var cursor = new FuzzByteCursor(data);
        var driverKind = (control >> 1) & 0x03; // 0=MsSql, 1=Pg, 2=MySql, 3=All 3
        var callerCount = 1 + ((control >> 3) & 0x03); // 1..4 concurrent callers
        var useExplicitUser = (control & 0x20) != 0;
        var cancelSome = (control & 0x40) != 0;
        var asyncYield = (control & 0x80) != 0;

        var optFlags = cursor.NextByte();
        var dbTokenKind = cursor.NextByte() % 7;
        var mgmtTokenKind = cursor.NextByte() % 7;
        var throwMode = cursor.NextByte() % 5; // 0=never, 1=db throws IO, 2=mgmt throws IO, 3=first throws then ok, 4=cancel check

        var explicitUser = useExplicitUser ? BuildFuzzOptionString(optFlags, ref cursor) : null;
        var customDbScope = (optFlags & 0x10) != 0 ? BuildFuzzOptionString((byte)(optFlags >> 1), ref cursor) : null;
        var customMgmtScope = (optFlags & 0x20) != 0
            ? BuildFuzzOptionString((byte)(optFlags >> 2), ref cursor)
            : "https://management.azure.com/.default";

        var dbToken = BuildFuzzAccessToken(dbTokenKind, ref cursor);
        var mgmtToken = BuildFuzzAccessToken(mgmtTokenKind, ref cursor);

        var idOpts = new AzureIdentityOptions
        {
            Username = explicitUser,
            DatabaseScope = customDbScope,
            ManagementScope = customMgmtScope,
        };

        if (driverKind == 3)
        {
            RunSingleDriverAzureIdentity(0, dbToken, mgmtToken, idOpts, callerCount, cancelSome, asyncYield, throwMode);
            RunSingleDriverAzureIdentity(1, dbToken, mgmtToken, idOpts, callerCount, cancelSome, asyncYield, throwMode);
            RunSingleDriverAzureIdentity(2, dbToken, mgmtToken, idOpts, callerCount, cancelSome, asyncYield, throwMode);
        }
        else
        {
            RunSingleDriverAzureIdentity(driverKind, dbToken, mgmtToken, idOpts, callerCount, cancelSome, asyncYield, throwMode);
        }
    }

    private static void RunSingleDriverAzureIdentity(
        int driverKind,
        AccessToken dbToken,
        AccessToken mgmtToken,
        AzureIdentityOptions idOpts,
        int callerCount,
        bool cancelSome,
        bool asyncYield,
        int throwMode)
    {
        var credential = new FuzzTokenCredential(dbToken, mgmtToken, idOpts.ManagementScope, asyncYield, throwMode);
        SqlAuthenticationProvider? provider;
        bool inferUsername;

        try
        {
            switch (driverKind)
            {
                case 0:
                {
                    var ms = new MsSqlConnectOptions
                    {
                        EncryptionMode = MsSqlEncryptionMode.Disable,
                        TrustServerCertificate = true,
                    }.UseAzureIdentity(credential, idOpts);
                    if (ms.EncryptionMode != MsSqlEncryptionMode.Require || ms.TrustServerCertificate)
                    {
                        throw new InvalidOperationException("MsSql UseAzureIdentity did not enforce TLS/TrustServerCertificate=false.");
                    }

                    // Also test Strict preservation.
                    var msStrict = new MsSqlConnectOptions
                    {
                        EncryptionMode = MsSqlEncryptionMode.Strict,
                    }.UseAzureIdentity(credential, idOpts);
                    if (msStrict.EncryptionMode != MsSqlEncryptionMode.Strict)
                    {
                        throw new InvalidOperationException("MsSql UseAzureIdentity did not preserve Strict encryption.");
                    }

                    provider = ms.AuthenticationProvider;
                    inferUsername = false;
                    break;
                }
                case 1:
                {
                    var pg = new PgConnectOptions().UseAzureIdentity(credential, idOpts);
                    if (pg.SslMode != PgSslMode.VerifyFull)
                    {
                        throw new InvalidOperationException("Pg UseAzureIdentity did not enforce VerifyFull.");
                    }

                    provider = pg.AuthenticationProvider;
                    inferUsername = true;
                    break;
                }
                default:
                {
                    var my = new MySqlConnectOptions().UseAzureIdentity(credential, idOpts);
                    if (my.SslMode != MySqlSslMode.VerifyIdentity ||
                        my.AuthenticationPlugin != MySqlAuthenticationPlugin.ClearPassword ||
                        !my.AllowCleartextPassword)
                    {
                        throw new InvalidOperationException("MySql UseAzureIdentity did not enforce VerifyIdentity + ClearPassword.");
                    }

                    provider = my.AuthenticationProvider;
                    inferUsername = true;
                    break;
                }
            }
        }
        catch (ArgumentException)
        {
            // Expected when DatabaseScope, ManagementScope (for inferred), or explicit Username (for inferred) is null/whitespace.
            var expectedArgErr =
                (idOpts.DatabaseScope is not null && string.IsNullOrWhiteSpace(idOpts.DatabaseScope)) ||
                (driverKind != 0 &&
                 (string.IsNullOrWhiteSpace(idOpts.ManagementScope) ||
                  (idOpts.Username is not null && string.IsNullOrWhiteSpace(idOpts.Username))));
            if (!expectedArgErr)
            {
                throw;
            }

            return;
        }

        if (provider is null)
        {
            throw new InvalidOperationException("UseAzureIdentity left AuthenticationProvider null.");
        }

        RunConcurrentAzureCallsAsync(provider, inferUsername, callerCount, cancelSome)
            .WaitAsync(s_watchdog).GetAwaiter().GetResult();
    }

    private static async Task RunConcurrentAzureCallsAsync(
        SqlAuthenticationProvider provider,
        bool inferUsername,
        int callerCount,
        bool cancelSome)
    {
        var tasks = new Task<SqlAuthenticationCredential?>[callerCount];
        for (var i = 0; i < callerCount; i++)
        {
            var callerIdx = i;
            tasks[i] = Task.Run(async () =>
            {
                using var cts = (cancelSome && (callerIdx & 1) == 1) ? new CancellationTokenSource() : null;
                if (cts is not null)
                {
                    await cts.CancelAsync().ConfigureAwait(false);
                }

                try
                {
                    return await provider(cts?.Token ?? CancellationToken.None).ConfigureAwait(false);
                }
                catch (InvalidOperationException)
                {
                    // Expected when access token is empty/whitespace or no supported username claim exists.
                    return null;
                }
                catch (OperationCanceledException) when (cts is not null)
                {
                    return null;
                }
                catch (IOException)
                {
                    // Expected when FuzzTokenCredential injected an IOException.
                    return null;
                }
            });
        }

        var results = await Task.WhenAll(tasks).ConfigureAwait(false);

        string? firstObservedUsername = null;
        foreach (var cred in results)
        {
            if (cred is null)
            {
                continue;
            }

            // STRICT INVARIANTS
            if (cred.Method != SqlAuthenticationMethod.BearerToken)
            {
                throw new InvalidOperationException($"Expected BearerToken method, got {cred.Method}.");
            }

            if (string.IsNullOrWhiteSpace(cred.Secret))
            {
                throw new InvalidOperationException("AzureTokenAuthenticationProvider returned empty/whitespace Secret!");
            }

            if (inferUsername)
            {
                if (string.IsNullOrWhiteSpace(cred.Username))
                {
                    throw new InvalidOperationException(
                        $"AzureTokenAuthenticationProvider returned null/whitespace Username '{cred.Username}' when inference enabled!");
                }

                if (firstObservedUsername is null)
                {
                    firstObservedUsername = cred.Username;
                }
                else if (!string.Equals(firstObservedUsername, cred.Username, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException(
                        $"Concurrent AzureTokenAuthenticationProvider callers observed inconsistent usernames: '{firstObservedUsername}' vs '{cred.Username}'.");
                }
            }
            else if (cred.Username is not null)
            {
                throw new InvalidOperationException(
                    $"Expected null Username when inference disabled, got '{cred.Username}'.");
            }
        }
    }

    private static string BuildFuzzOptionString(byte flags, ref FuzzByteCursor cursor)
    {
        return (flags & 0x07) switch
        {
            0 => "",
            1 => "   ",
            2 => "\t\r\n",
            3 => "https://database.usgovcloudapi.net/.default",
            4 => "explicit-user@contoso.com",
            _ => Encoding.UTF8.GetString(cursor.NextSlice(1 + (cursor.NextByte() % 32))),
        };
    }

    private static AccessToken BuildFuzzAccessToken(int kind, ref FuzzByteCursor cursor)
    {
        var expires = DateTimeOffset.UtcNow.AddHours(1);
        switch (kind)
        {
            case 0:
                // default(AccessToken) where Token is null
                return default;
            case 1:
            {
                // Empty or whitespace-only token
                string[] whites = ["", " ", "   ", "\t\r\n", "\u00A0\u2000"];
                return new AccessToken(whites[cursor.NextByte() % whites.Length], expires);
            }
            case 2:
            {
                // Malformed raw string / arbitrary '.' splits / invalid Base64Url
                var selector = cursor.NextByte();
                if ((selector & 0x80) != 0)
                {
                    var raw = Encoding.UTF8.GetString(cursor.NextSlice(1 + (cursor.NextByte() % 128)));
                    return new AccessToken(raw, expires);
                }

                string[] malformed =
                [
                    "no-dots-at-all",
                    ".",
                    "..",
                    "...",
                    "hdr..sig",
                    ".payload.",
                    "hdr.!.sig",
                    "hdr.a.sig", // mod 4 == 1 invalid base64
                    "hdr.e30==.sig",
                    "hdr." + new string('A', 1200) + ".sig", // > 1024 invalid json
                    "hdr." + new string('-', 1025) + ".sig", // > 1024 base64url '-'
                    "hdr." + new string('_', 1026) + ".sig", // > 1024 base64url '_'
                    "hdr.e30.sig.extra.dots",
                    "  hdr.e30.sig  ",
                ];
                return new AccessToken(malformed[selector % malformed.Length], expires);
            }
            case 3:
            {
                // Valid header + Base64Url-encoded raw fuzz bytes (tests invalid UTF-8, non-object JSON, deep nesting, >1024 bytes)
                var sub = cursor.NextByte() % 6;
                byte[] payloadBytes = sub switch
                {
                    0 => "null"u8.ToArray(),
                    1 => "[1,2,3]"u8.ToArray(),
                    2 => "\"just-a-string\""u8.ToArray(),
                    3 => Encoding.UTF8.GetBytes(new string('[', 80) + new string(']', 80)), // > 64 nesting depth!
                    4 => Encoding.UTF8.GetBytes("{\"pad\":\"" + new string('p', 900) + "\",\"upn\":\"large-jwt@contoso.com\"}"), // > 1024 base64 chars!
                    _ => cursor.NextSlice(1 + (cursor.NextByte() % 96)).ToArray(),
                };
                return new AccessToken($"eyJhbGciOiJub25lIn0.{Base64UrlEncode(payloadBytes)}.sig", expires);
            }
            case 4:
            {
                // Whitespace & percent-encoded xms_mirid + claim precedence / type confusion
                var variant = cursor.NextByte() % 8;
                var json = variant switch
                {
                    0 => "{\"xms_mirid\":\"/subscriptions/sub/userAssignedIdentities/%20%20\",\"upn\":\"   \",\"preferred_username\":\"valid@contoso.com\"}",
                    1 => "{\"xms_mirid\":\"/a/b/%09%0A%20\",\"upn\":\"\\t\",\"preferred_username\":\"  \",\"unique_name\":\"\\r\\n\"}",
                    2 => "{\"xms_mirid\":\"/sub/rg/mi%20name\",\"upn\":\"shadowed@contoso.com\"}",
                    3 => "{\"xms_mirid\":\"/sub/rg/%ZZ%2%\",\"upn\":\"u@c.com\"}",
                    4 => "{\"xms_mirid\":\"///\",\"upn\":12345,\"preferred_username\":true,\"unique_name\":[\"arr\"]}",
                    5 => "{\"xms_mirid\":null,\"upn\":{},\"preferred_username\":\"pref@contoso.com\"}",
                    6 => "{\"xms_mirid\":\"no-slash-mi%20%20\",\"unique_name\":\"uniq@contoso.com\"}",
                    _ => "{\"xms_mirid\":\"/sub/rg/" + EscapeJsonValue(cursor.NextSlice(cursor.NextByte() % 32)) +
                         "\",\"upn\":\"" + EscapeJsonValue(cursor.NextSlice(cursor.NextByte() % 24)) + "\"}",
                };
                var payload = Base64UrlEncode(Encoding.UTF8.GetBytes(json));
                return new AccessToken($"eyJhbGciOiJub25lIn0.{payload}.sig", expires);
            }
            case 5:
            {
                // Valid JWT with > 1024-byte payload and whitespace claims only (triggers fallback to management token!)
                var pad = new string('x', 850 + (cursor.NextByte() % 200));
                var json = "{\"pad\":\"" + pad + "\",\"xms_mirid\":\"/a/%20\",\"upn\":\"  \",\"preferred_username\":\"\\t\"}";
                var payload = Base64UrlEncode(Encoding.UTF8.GetBytes(json));
                return new AccessToken($"eyJhbGciOiJub25lIn0.{payload}.sig", expires);
            }
            default:
            {
                // Clean valid JWT with fuzz claim chosen from xms_mirid / upn / preferred_username / unique_name
                var claimPick = cursor.NextByte() % 4;
                var valSlice = cursor.NextSlice(1 + (cursor.NextByte() % 24));
                var rawVal = valSlice.Length > 0 ? EscapeJsonValue(valSlice) : "user@contoso.com";
                var json = claimPick switch
                {
                    0 => "{\"xms_mirid\":\"/subscriptions/s/userAssignedIdentities/" + rawVal + "\"}",
                    1 => "{\"upn\":\"" + rawVal + "\"}",
                    2 => "{\"preferred_username\":\"" + rawVal + "\"}",
                    _ => "{\"unique_name\":\"" + rawVal + "\"}",
                };
                var payload = Base64UrlEncode(Encoding.UTF8.GetBytes(json));
                return new AccessToken($"eyJhbGciOiJub25lIn0.{payload}.sig", expires);
            }
        }
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string EscapeJsonValue(ReadOnlySpan<byte> bytes)
    {
        var str = Encoding.UTF8.GetString(bytes);
        var encoded = JsonSerializer.Serialize(str);
        return encoded.Length >= 2 ? encoded[1..^1] : string.Empty;
    }

    // =========================================================================
    // Synthetic SqlPipelinePool fakes & leak tracker
    // =========================================================================

    private sealed class FakePipelineFactory
    {
        private readonly object _gate = new();
        private readonly List<FakePipelineConnection> _connections = [];
        private int _connectionsCreated;
        private int _connectionsDisposed;
        private int _statementsCreated;
        private int _statementsDisposed;
        private int _cursorsCreated;
        private int _cursorsDisposed;
        private int _readersCreated;
        private int _readersDisposed;
        private int _doubleDisposeCount;
        private int _remainingConnectFailures;
        private int _dieDuringNextPrepare;
        private string? _rejectedSql;

        internal bool YieldOnConnect { get; init; }

        internal bool IgnoreCancellationOnConnect { get; init; }

        internal bool SlowDisposeYield { get; init; }

        internal bool ThrowOnDispose { get; init; }

        internal string? RejectedSql
        {
            get => Volatile.Read(ref _rejectedSql);
            set => Volatile.Write(ref _rejectedSql, value);
        }

        internal int ConnectionsCreated => Volatile.Read(ref _connectionsCreated);

        internal int ConnectionsDisposed => Volatile.Read(ref _connectionsDisposed);

        internal FakePipelineConnection[] SnapshotConnections()
        {
            lock (_gate)
            {
                return _connections.ToArray();
            }
        }

        internal ValueTask<SqlPipelinePool> CreatePoolAsync(int connectionCount) =>
            SqlPipelinePool.CreateAsync(
                new SqlPipelinePoolOptions { ConnectionCount = connectionCount },
                ConnectAsync,
                static c => ((FakePipelineConnection)c).IsUsable,
                CancellationToken.None,
                initialReconnectDelay: TimeSpan.FromMilliseconds(1),
                maximumReconnectDelay: TimeSpan.FromMilliseconds(3));

        internal FakePipelineConnection CreateConnection()
        {
            var conn = new FakePipelineConnection(this);
            Interlocked.Increment(ref _connectionsCreated);
            lock (_gate)
            {
                _connections.Add(conn);
            }

            return conn;
        }

        private async ValueTask<ISqlConnection> ConnectAsync(CancellationToken cancellationToken)
        {
            if (YieldOnConnect)
            {
                await Task.Yield();
            }

            if (!IgnoreCancellationOnConnect)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            if (Interlocked.Decrement(ref _remainingConnectFailures) >= 0)
            {
                throw new IOException("Synthetic transient reconnect failure.");
            }

            return CreateConnection();
        }

        internal void KillOneConnection(byte selector)
        {
            FakePipelineConnection? target = null;
            lock (_gate)
            {
                if (_connections.Count > 0)
                {
                    target = _connections[selector % _connections.Count];
                }
            }

            target?.Kill();
        }

        internal void MutateChaosFaults(byte arg)
        {
            switch (arg % 4)
            {
                case 0:
                    RejectedSql = (arg & 4) != 0 ? "SELECT migrating" : null;
                    break;
                case 1:
                    Volatile.Write(ref _dieDuringNextPrepare, 1);
                    break;
                case 2:
                    Volatile.Write(ref _remainingConnectFailures, 1 + (arg % 2));
                    break;
                default:
                    RejectedSql = null;
                    Volatile.Write(ref _remainingConnectFailures, 0);
                    break;
            }
        }

        internal bool TakeDieDuringPrepare() => Interlocked.Exchange(ref _dieDuringNextPrepare, 0) != 0;

        internal void RecordConnectionDisposed(bool alreadyDisposed)
        {
            if (alreadyDisposed)
            {
                Interlocked.Increment(ref _doubleDisposeCount);
            }
            else
            {
                Interlocked.Increment(ref _connectionsDisposed);
            }
        }

        internal void RecordStatementCreated() => Interlocked.Increment(ref _statementsCreated);

        internal void RecordStatementDisposed(bool alreadyDisposed)
        {
            if (alreadyDisposed)
            {
                Interlocked.Increment(ref _doubleDisposeCount);
            }
            else
            {
                Interlocked.Increment(ref _statementsDisposed);
            }
        }

        internal void RecordCursorCreated() => Interlocked.Increment(ref _cursorsCreated);

        internal void RecordCursorDisposed() => Interlocked.Increment(ref _cursorsDisposed);

        internal void RecordReaderCreated() => Interlocked.Increment(ref _readersCreated);

        internal void RecordReaderDisposed() => Interlocked.Increment(ref _readersDisposed);

        internal void AssertNoLeaks(string context)
        {
            var cc = Volatile.Read(ref _connectionsCreated);
            var cd = Volatile.Read(ref _connectionsDisposed);
            var sc = Volatile.Read(ref _statementsCreated);
            var sd = Volatile.Read(ref _statementsDisposed);
            var curC = Volatile.Read(ref _cursorsCreated);
            var curD = Volatile.Read(ref _cursorsDisposed);
            var rc = Volatile.Read(ref _readersCreated);
            var rd = Volatile.Read(ref _readersDisposed);
            var dd = Volatile.Read(ref _doubleDisposeCount);

            if (cc != cd || sc != sd || curC != curD || rc != rd || dd != 0)
            {
                throw new InvalidOperationException(
                    $"SqlPipelinePool LEAK/DISPOSE INVARIANT FAILED [{context}]: " +
                    $"conns={cc}/{cd}, stmts={sc}/{sd}, cursors={curC}/{curD}, readers={rc}/{rd}, doubleDispose={dd}.");
            }
        }
    }

    private sealed class FakePipelineConnection(FakePipelineFactory factory) : ISqlConnection
    {
        private int _usable = 1;
        private int _disposed;

        internal bool IsUsable => Volatile.Read(ref _usable) != 0;

        internal Task? PrepareGate { get; set; }

        internal Task? DisposeGate { get; set; }

        internal TaskCompletionSource PrepareStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal TaskCompletionSource DisposeStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool IsSecure => false;

        public DatabaseMetadata DatabaseMetadata { get; } = new("FakePipeline", "1.0", 1, 0);

        internal void Kill() => Volatile.Write(ref _usable, 0);

        internal void EnsureUsable(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsUsable)
            {
                throw new IOException("Synthetic pipeline connection is dead.");
            }
        }

        public ValueTask<SqlRowSet> QueryAsync(string sql, CancellationToken cancellationToken = default)
        {
            EnsureUsable(cancellationToken);
            return ValueTask.FromResult(SqlRowSet.Empty);
        }

        public ValueTask<SqlRowSet> QueryAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken = default) =>
            QueryAsync(sql, cancellationToken);

        public ValueTask<SqlCommandResult> ExecuteAsync(string sql, CancellationToken cancellationToken = default)
        {
            EnsureUsable(cancellationToken);
            return ValueTask.FromResult(new SqlCommandResult(1, "OK"));
        }

        public ValueTask<SqlCommandResult> ExecuteAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken = default) =>
            ExecuteAsync(sql, cancellationToken);

        public async IAsyncEnumerable<SqlRow> StreamAsync(
            string sql,
            SqlParameters parameters = default,
            int fetchSize = 50,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            EnsureUsable(cancellationToken);
            await Task.Yield();
            EnsureUsable(cancellationToken);
            yield return default;
            yield return default;
        }

        public async ValueTask<ISqlPreparedStatement> PrepareAsync(
            string sql,
            CancellationToken cancellationToken = default)
        {
            EnsureUsable(cancellationToken);
            if (PrepareGate is { } gate)
            {
                PrepareStarted.TrySetResult();
                await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            else if (factory.YieldOnConnect)
            {
                await Task.Yield();
                cancellationToken.ThrowIfCancellationRequested();
            }

            if (factory.TakeDieDuringPrepare())
            {
                Kill();
                throw new IOException("Connection died mid-PrepareAsync.");
            }

            if (string.Equals(sql, factory.RejectedSql, StringComparison.Ordinal))
            {
                throw new SqlClientException("Synthetic prepare rejected: object missing.");
            }

            factory.RecordStatementCreated();
            return new FakePipelineStatement(this, factory, sql);
        }

        public ValueTask<ISqlRowReader> ExecuteReaderAsync(
            string sql,
            SqlParameters parameters = default,
            CancellationToken cancellationToken = default)
        {
            EnsureUsable(cancellationToken);
            factory.RecordReaderCreated();
            return ValueTask.FromResult<ISqlRowReader>(new FakePipelineRowReader(factory));
        }

        public ValueTask<ISqlTransaction> BeginTransactionAsync(CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public async ValueTask DisposeAsync()
        {
            Kill();
            var already = Interlocked.Exchange(ref _disposed, 1) != 0;
            factory.RecordConnectionDisposed(already);
            DisposeStarted.TrySetResult();

            if (DisposeGate is { } gate)
            {
                await gate.ConfigureAwait(false);
            }
            else if (factory.SlowDisposeYield)
            {
                await Task.Yield();
                await Task.Yield();
            }

            if (factory.ThrowOnDispose && !already)
            {
                throw new IOException("Synthetic error during connection DisposeAsync.");
            }
        }
    }

    private sealed class FakePipelineStatement(
        FakePipelineConnection connection,
        FakePipelineFactory factory,
        string sql) : ISqlPreparedStatement
    {
        private int _disposed;

        public string Sql { get; } = sql;

        public ValueTask<SqlRowSet> QueryAsync(
            SqlParameters parameters = default,
            CancellationToken cancellationToken = default)
        {
            connection.EnsureUsable(cancellationToken);
            return ValueTask.FromResult(SqlRowSet.Empty);
        }

        public ValueTask<SqlCommandResult> ExecuteAsync(
            SqlParameters parameters = default,
            CancellationToken cancellationToken = default)
        {
            connection.EnsureUsable(cancellationToken);
            return ValueTask.FromResult(new SqlCommandResult(1, "EXEC"));
        }

        public ValueTask<IReadOnlyList<SqlCommandResult>> ExecuteBatchAsync(
            IReadOnlyList<SqlParameters> batch,
            CancellationToken cancellationToken = default)
        {
            connection.EnsureUsable(cancellationToken);
            var results = new SqlCommandResult[batch.Count];
            for (var i = 0; i < results.Length; i++)
            {
                results[i] = new SqlCommandResult(1, "BATCH");
            }

            return ValueTask.FromResult<IReadOnlyList<SqlCommandResult>>(results);
        }

        public ValueTask<ISqlCursor> OpenCursorAsync(
            SqlParameters parameters = default,
            int fetchSize = 50,
            CancellationToken cancellationToken = default)
        {
            connection.EnsureUsable(cancellationToken);
            factory.RecordCursorCreated();
            return ValueTask.FromResult<ISqlCursor>(new FakePipelineCursor(connection, factory));
        }

        public ValueTask<ISqlRowReader> ExecuteReaderAsync(
            SqlParameters parameters = default,
            CancellationToken cancellationToken = default)
        {
            connection.EnsureUsable(cancellationToken);
            factory.RecordReaderCreated();
            return ValueTask.FromResult<ISqlRowReader>(new FakePipelineRowReader(factory));
        }

        public async IAsyncEnumerable<SqlRow> StreamAsync(
            SqlParameters parameters = default,
            int fetchSize = 50,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            connection.EnsureUsable(cancellationToken);
            await Task.Yield();
            connection.EnsureUsable(cancellationToken);
            yield return default;
            yield return default;
        }

        public async ValueTask DisposeAsync()
        {
            var already = Interlocked.Exchange(ref _disposed, 1) != 0;
            factory.RecordStatementDisposed(already);
            if (factory.SlowDisposeYield)
            {
                await Task.Yield();
            }

            if (factory.ThrowOnDispose && !already)
            {
                throw new IOException("Synthetic error during statement DisposeAsync.");
            }
        }
    }

    private sealed class FakePipelineCursor(
        FakePipelineConnection connection,
        FakePipelineFactory factory) : ISqlCursor
    {
        private int _remainingPages = 2;
        private int _disposed;

        public bool HasMore => Volatile.Read(ref _remainingPages) > 0;

        public IReadOnlyList<SqlColumn> Columns => Array.Empty<SqlColumn>();

        public ValueTask<SqlRowSet> ReadAsync(int count, CancellationToken cancellationToken = default)
        {
            connection.EnsureUsable(cancellationToken);
            if (Interlocked.Decrement(ref _remainingPages) < 0)
            {
                Volatile.Write(ref _remainingPages, 0);
            }

            return ValueTask.FromResult(SqlRowSet.Empty);
        }

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                factory.RecordCursorDisposed();
            }

            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakePipelineRowReader(FakePipelineFactory factory) : ISqlRowReader
    {
        private int _remainingRows = 2;
        private int _disposed;

        public IReadOnlyList<SqlColumn> Columns => Array.Empty<SqlColumn>();

        public int FieldCount => 0;

        public ValueTask<bool> ReadAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Interlocked.Decrement(ref _remainingRows) >= 0);
        }

        public bool IsNull(int ordinal) => true;

        public int GetOrdinal(string name) => -1;

        public T Get<T>(int ordinal) => default!;

        public bool GetBoolean(int ordinal) => false;

        public short GetInt16(int ordinal) => 0;

        public int GetInt32(int ordinal) => 0;

        public long GetInt64(int ordinal) => 0;

        public float GetFloat(int ordinal) => 0;

        public double GetDouble(int ordinal) => 0;

        public string GetString(int ordinal) => string.Empty;

        public Guid GetGuid(int ordinal) => Guid.Empty;

        public DateOnly GetDateOnly(int ordinal) => default;

        public TimeOnly GetTimeOnly(int ordinal) => default;

        public DateTime GetDateTime(int ordinal) => default;

        public DateTimeOffset GetDateTimeOffset(int ordinal) => default;

        public byte[] GetBytes(int ordinal) => [];

        public TElement[]? GetArray<TElement>(int ordinal) => null;

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                factory.RecordReaderDisposed();
            }

            return ValueTask.CompletedTask;
        }
    }

    // =========================================================================
    // Mock TokenCredential for AzureTokenAuthenticationProvider fuzzing
    // =========================================================================

    private sealed class FuzzTokenCredential(
        AccessToken dbToken,
        AccessToken mgmtToken,
        string managementScope,
        bool asyncYield,
        int throwMode) : TokenCredential
    {
        private int _calls;

        public override AccessToken GetToken(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public override async ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken)
        {
            var call = Interlocked.Increment(ref _calls);
            if (asyncYield)
            {
                await Task.Yield();
            }

            if (throwMode == 4 || cancellationToken.IsCancellationRequested)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            var isManagement = requestContext.Scopes.Length > 0 &&
                               string.Equals(requestContext.Scopes[0], managementScope, StringComparison.Ordinal);

            if (throwMode == 1 && !isManagement)
            {
                throw new IOException("Injected database token fetch failure.");
            }

            if (throwMode == 2 && isManagement)
            {
                throw new IOException("Injected management token fetch failure.");
            }

            if (throwMode == 3 && call == 1)
            {
                throw new IOException("Injected transient first token fetch failure.");
            }

            return isManagement ? mgmtToken : dbToken;
        }
    }
}
