using System.Globalization;
using System.Security.Authentication;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class PoolChaosTarget
{
    private const string LeaseCorruptMessage = "The pool lease child count is corrupt.";

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 6)
        {
            return;
        }

        TdsFuzzHarness.FakeConnectedSocket.EnsureVerified();

        var header = data[0];
        var poolCfg = data[1];
        var chunkSize = TdsFuzzHarness.ChunkSizes[header & 0x07];
        var clientPacketSize = TdsFuzzHarness.ClientPacketSizes[(header >> 3) & 0x03];
        var serverPacketSize = TdsFuzzHarness.ServerPacketSizes[(header >> 5) & 0x03];
        var yieldOnRead = (header & 0x80) != 0;

        var maxSize = 1 + (poolCfg & 0x03) % 3; // 1..3
        var waitQueueCfg = (poolCfg >> 2) & 0x03;
        var maxWaitQueue = waitQueueCfg switch
        {
            0 => -1,
            1 => 0,
            2 => 2,
            _ => 4,
        };
        var useAcqTimeout = (poolCfg & 0x10) != 0;
        var useExpiration = (poolCfg & 0x20) != 0;
        var useCleanerTimer = useExpiration && (poolCfg & 0x40) != 0;
        var disposeMidStorm = (poolCfg & 0x80) != 0;

        var cursor = new FuzzByteCursor(data[2..]);
        var workerCount = 2 + (cursor.NextByte() % 5); // 2..6 concurrent workers
        var opsPerWorker = 3 + (cursor.NextByte() % 6); // 3..8 ops per worker
        var timeoutMs = 5 + (cursor.NextByte() % 21); // 5..25ms when enabled

        // Pre-slice deterministic per-worker op scripts from the fuzz span so Task.Run lambdas don't capture ReadOnlySpan.
        var workerScripts = new byte[workerCount][];
        for (var w = 0; w < workerCount; w++)
        {
            var script = new byte[opsPerWorker * 3];
            for (var i = 0; i < script.Length; i++)
            {
                script[i] = cursor.NextByte();
            }

            workerScripts[w] = script;
        }

        var timeProvider = new ChaosTimeProvider();
        var options = TdsFuzzHarness.CreateOptions(clientPacketSize);
        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = maxSize,
            MaximumWaitQueueSize = maxWaitQueue,
            AcquisitionTimeout = useAcqTimeout ? TimeSpan.FromMilliseconds(timeoutMs) : Timeout.InfiniteTimeSpan,
            IdleTimeout = useExpiration ? TimeSpan.FromMilliseconds(15) : Timeout.InfiniteTimeSpan,
            MaximumLifetime = useExpiration ? TimeSpan.FromMilliseconds(40) : Timeout.InfiniteTimeSpan,
            CleanerPeriod = useCleanerTimer ? TimeSpan.FromMilliseconds(10) : Timeout.InfiniteTimeSpan,
        };

        var controller = new ScriptedTdsController(chunkSize, serverPacketSize, clientPacketSize, yieldOnAsyncRead: yieldOnRead);
        var innerPool = new SqlConnectionPool<MsSqlConnection>(
            poolOptions,
            ct => TdsFuzzHarness.OpenScriptedConnectionAsync(controller, options, ct),
            static connection => connection.IsReadyForPool,
            timeProvider);
        var pool = TdsFuzzHarness.WrapPool(innerPool);

        var nonceBase = 0x4000_0000 + ((data[0] << 16) | (data[1] << 8) | data[2]);

        try
        {
            RunStormAsync(
                pool,
                innerPool,
                controller,
                timeProvider,
                workerScripts,
                opsPerWorker,
                disposeMidStorm).WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
        }
        catch (TimeoutException ex)
        {
            throw new InvalidOperationException(
                $"POOL CHAOS DEADLOCK DETECTED during storm (maxSize={maxSize}, workers={workerCount}, ops={opsPerWorker}, waitQ={maxWaitQueue}, disposeMid={disposeMidStorm}).",
                ex);
        }

        if (!disposeMidStorm)
        {
            VerifyPostStormInvariants(pool, innerPool, controller, maxSize, nonceBase, useCleanerTimer);
        }
        else
        {
            DisposePoolWithWatchdog(pool, maxSize, "post-disposed-storm");
            VerifyPoolEmptyAndStreamsDisposed(pool, controller, useCleanerTimer);
        }
    }

    private static async Task RunStormAsync(
        MsSqlPool pool,
        SqlConnectionPool<MsSqlConnection> innerPool,
        ScriptedTdsController controller,
        ChaosTimeProvider timeProvider,
        byte[][] workerScripts,
        int opsPerWorker,
        bool disposeMidStorm)
    {
        var tasks = new Task[workerScripts.Length + (disposeMidStorm ? 1 : 0)];
        for (var w = 0; w < workerScripts.Length; w++)
        {
            var workerId = w;
            var script = workerScripts[w];
            tasks[w] = Task.Run(() => RunWorkerAsync(pool, innerPool, controller, timeProvider, workerId, script, opsPerWorker));
        }

        if (disposeMidStorm)
        {
            tasks[workerScripts.Length] = Task.Run(async () =>
            {
                await Task.Yield();
                await Task.Yield();
                try
                {
                    await pool.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedChaosError(ex))
                {
                }
            });
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private static async Task RunWorkerAsync(
        MsSqlPool pool,
        SqlConnectionPool<MsSqlConnection> innerPool,
        ScriptedTdsController controller,
        ChaosTimeProvider timeProvider,
        int workerId,
        byte[] script,
        int opsPerWorker)
    {
        for (var opIdx = 0; opIdx < opsPerWorker; opIdx++)
        {
            var baseOff = opIdx * 3;
            var opByte = script[baseOff];
            var respByte = script[baseOff + 1];
            var argByte = script[baseOff + 2];

            // Map respByte to a balanced mix of normal, multi-result, NBC+PLP, many rows, non-fatal err, fatal err, truncation, corrupt token, unexpected tx
            byte profile = (respByte % 16) switch
            {
                0 or 1 => 0,  // single result
                2 => 1,       // empty
                3 => 2,       // multi-result
                4 => 3,       // all types
                5 => 4,       // DML
                6 => 6,       // non-fatal sev 16
                7 => 7,       // mid-result err
                8 => 8,       // deadlock tx abort
                9 => 9,       // fatal sev 20 + sever
                10 => 10,     // INFO + ENVCHANGE + skippable
                11 => 11,     // many rows (4..20)
                12 => 12,     // mid-message truncation + sever
                13 => 13,     // corrupt unknown token
                14 => 14,     // bad TDS header/type + sever
                _ => 15,      // unexpected BeginTransaction
            };

            try
            {
                switch (opByte % 12)
                {
                    case 0:
                        await OpQueryAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 1:
                        await OpExecuteAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 2:
                        await OpRowReaderAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 3:
                        await OpResultReaderAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 4:
                        await OpStreamAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 5:
                        await OpLeasePreparedAndCursorAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 6:
                        await OpLeaseTransactionAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 7:
                        await OpLeaseEarlyDisposeWithActiveChildAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 8:
                        await OpSharedLeaseCommandGateContentionAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 9:
                        await OpCancelMidWaitOrMidIoAsync(pool, controller, profile, argByte).ConfigureAwait(false);
                        break;
                    case 10:
                        if ((argByte & 1) != 0)
                        {
                            timeProvider.AdvanceUtc(TimeSpan.FromMilliseconds(50));
                        }

                        await innerPool.CleanAsync().ConfigureAwait(false);
                        break;
                    default:
                        await OpLeaseCancelRequestRaceAsync(pool, controller, profile, argByte, workerId).ConfigureAwait(false);
                        break;
                }
            }
            catch (Exception ex) when (IsExpectedChaosError(ex))
            {
            }
        }
    }

    private static async Task OpQueryAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        controller.EnqueueResponse(profile, argByte);
        var rows = (argByte & 1) == 0
            ? await pool.QueryAsync("SELECT id, val FROM t", CancellationToken.None).ConfigureAwait(false)
            : await pool.QueryAsync("SELECT @P1", SqlParameters.Create(42), CancellationToken.None).ConfigureAwait(false);
        for (var i = 0; i < Math.Min(rows.Count, 8); i++)
        {
            _ = rows[i].Count;
        }
    }

    private static async Task OpExecuteAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        controller.EnqueueResponse(profile, argByte);
        if ((argByte & 1) == 0)
        {
            _ = await pool.ExecuteAsync("UPDATE t SET v = 1", CancellationToken.None).ConfigureAwait(false);
        }
        else
        {
            _ = await pool.ExecuteAsync("UPDATE t SET v = @P1", SqlParameters.Create(7), CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static async Task OpRowReaderAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        byte attFault = (argByte & 0xC0) == 0xC0 ? (byte)(1 + ((argByte >> 4) & 1)) : (byte)0;
        controller.EnqueueResponse(profile, argByte, attentionFault: attFault);
        var maxRows = argByte & 0x03; // 0..2 early, 3 = all
        ISqlRowReader? reader = null;
        try
        {
            reader = await pool.ExecuteReaderAsync("SELECT id, val FROM t", default, CancellationToken.None).ConfigureAwait(false);
            var n = 0;
            while ((maxRows == 3 || n < maxRows) &&
                   n < 32 &&
                   await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false))
            {
                if (reader.FieldCount > 0)
                {
                    _ = reader.IsNull(0);
                }

                n++;
            }
        }
        finally
        {
            await DisposeQuietlyAsync(reader).ConfigureAwait(false);
        }
    }

    private static async Task OpResultReaderAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        controller.EnqueueResponse(profile, argByte);
        var earlyStop = (argByte & 1) != 0;
        ISqlRowReader? reader = null;
        try
        {
            reader = await ((ISqlResultReaderConnection)pool)
                .ExecuteResultReaderAsync("SELECT 1; SELECT 2", default, CancellationToken.None)
                .ConfigureAwait(false);
            var boundary = (ISqlResultBoundaryReader)reader;
            var rs = 0;
            do
            {
                if (await boundary.InitializeAsync(CancellationToken.None).ConfigureAwait(false))
                {
                    var n = 0;
                    do
                    {
                        if (reader.FieldCount > 0)
                        {
                            _ = reader.IsNull(0);
                        }

                        n++;
                    }
                    while ((!earlyStop || n < 1) &&
                           n < 16 &&
                           await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false));
                }

                rs++;
            }
            while ((!earlyStop || rs < 1) &&
                   rs < 6 &&
                   await boundary.NextResultAsync(CancellationToken.None).ConfigureAwait(false));
        }
        finally
        {
            await DisposeQuietlyAsync(reader).ConfigureAwait(false);
        }
    }

    private static async Task OpStreamAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        controller.EnqueueResponse(profile, argByte);
        var fetchSize = 1 + (argByte & 0x03);
        var maxTake = (argByte >> 2) & 0x03; // 0..2 early break, 3 = full
        var count = 0;
        await foreach (var row in pool.StreamAsync("SELECT id, val FROM t", default, fetchSize, CancellationToken.None).ConfigureAwait(false))
        {
            _ = row.Count;
            count++;
            if (maxTake < 3 && count >= maxTake)
            {
                break;
            }

            if (count >= 32)
            {
                break;
            }
        }
    }

    private static async Task OpLeasePreparedAndCursorAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        ISqlConnection? lease = null;
        ISqlPreparedStatement? stmt = null;
        ISqlCursor? cursor = null;
        try
        {
            lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
            stmt = await lease.PrepareAsync("SELECT @P1", CancellationToken.None).ConfigureAwait(false);
            controller.EnqueueResponse(profile, argByte);

            if ((argByte & 1) == 0)
            {
                cursor = await stmt.OpenCursorAsync(SqlParameters.Create(1), 1 + (argByte & 3), CancellationToken.None).ConfigureAwait(false);
                var pages = 0;
                while (cursor.HasMore && pages++ < 3)
                {
                    _ = await cursor.ReadAsync(2, CancellationToken.None).ConfigureAwait(false);
                }
            }
            else
            {
                _ = await stmt.QueryAsync(SqlParameters.Create(1), CancellationToken.None).ConfigureAwait(false);
                controller.EnqueueResponse((byte)((profile + 1) % 16), argByte);
                _ = await stmt.ExecuteAsync(SqlParameters.Create(2), CancellationToken.None).ConfigureAwait(false);
            }
        }
        finally
        {
            // Randomize disposal order to stress Lease child reference counting
            if ((argByte & 0x08) != 0)
            {
                await DisposeQuietlyAsync(lease).ConfigureAwait(false);
                await DisposeQuietlyAsync(stmt).ConfigureAwait(false);
                await DisposeQuietlyAsync(cursor).ConfigureAwait(false);
            }
            else
            {
                await DisposeQuietlyAsync(cursor).ConfigureAwait(false);
                await DisposeQuietlyAsync(stmt).ConfigureAwait(false);
                await DisposeQuietlyAsync(lease).ConfigureAwait(false);
            }
        }
    }

    private static async Task OpLeaseTransactionAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        ISqlConnection? lease = null;
        ISqlTransaction? tx = null;
        try
        {
            lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
            if ((argByte & 0x80) != 0)
            {
                controller.SetNextBeginTxFault((byte)(1 + (argByte & 0x03) % 3));
            }

            tx = await lease.BeginTransactionAsync(CancellationToken.None).ConfigureAwait(false);
            controller.EnqueueResponse(profile, argByte);
            try
            {
                _ = await lease.QueryAsync("SELECT 1", CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedChaosError(ex))
            {
            }

            switch (argByte & 0x03)
            {
                case 0:
                    await tx.CommitAsync(CancellationToken.None).ConfigureAwait(false);
                    break;
                case 1:
                    await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    break;
                case 2:
                    // Uncommitted dispose (auto-rollback)
                    break;
                default:
                    // Dispose lease while transaction is still open!
                    await DisposeQuietlyAsync(lease).ConfigureAwait(false);
                    lease = null;
                    await DisposeQuietlyAsync(tx).ConfigureAwait(false);
                    tx = null;
                    break;
            }
        }
        finally
        {
            await DisposeQuietlyAsync(tx).ConfigureAwait(false);
            await DisposeQuietlyAsync(lease).ConfigureAwait(false);
        }
    }

    private static async Task OpLeaseEarlyDisposeWithActiveChildAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        ISqlConnection? lease = null;
        ISqlRowReader? reader = null;
        ISqlPreparedStatement? stmt = null;
        ISqlCursor? cursor = null;
        try
        {
            lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
            if ((argByte & 1) == 0)
            {
                controller.EnqueueResponse(profile, argByte);
                reader = await lease.ExecuteReaderAsync("SELECT id, val FROM t", default, CancellationToken.None).ConfigureAwait(false);
                _ = await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false);

                // Dispose lease while reader is STILL active!
                await DisposeQuietlyAsync(lease).ConfigureAwait(false);
                lease = null;

                // Continue reading / dispose reader after lease disposal!
                if ((argByte & 2) != 0)
                {
                    _ = await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }
            else
            {
                stmt = await lease.PrepareAsync("SELECT @P1", CancellationToken.None).ConfigureAwait(false);
                controller.EnqueueResponse(11, argByte);
                cursor = await stmt.OpenCursorAsync(SqlParameters.Create(1), 2, CancellationToken.None).ConfigureAwait(false);

                // Dispose lease while BOTH prepared statement AND cursor are active!
                await DisposeQuietlyAsync(lease).ConfigureAwait(false);
                lease = null;

                _ = await cursor.ReadAsync(2, CancellationToken.None).ConfigureAwait(false);
            }
        }
        finally
        {
            await DisposeQuietlyAsync(reader).ConfigureAwait(false);
            await DisposeQuietlyAsync(cursor).ConfigureAwait(false);
            await DisposeQuietlyAsync(stmt).ConfigureAwait(false);
            await DisposeQuietlyAsync(lease).ConfigureAwait(false);
        }
    }

    private static async Task OpSharedLeaseCommandGateContentionAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        ISqlConnection? lease = null;
        try
        {
            lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
            var sharedLease = lease;

            // Launch 3 concurrent operations on the SAME lease to hammer MsSqlCommandGate!
            using var cancelCts = new CancellationTokenSource();
            controller.EnqueueResponse(11, argByte);
            controller.EnqueueResponse(profile, argByte);
            controller.EnqueueResponse(0, argByte);

            var t1 = Task.Run(async () =>
            {
                ISqlRowReader? r = null;
                try
                {
                    r = await sharedLease.ExecuteReaderAsync("SELECT id, val FROM t", default, CancellationToken.None).ConfigureAwait(false);
                    _ = await r.ReadAsync(CancellationToken.None).ConfigureAwait(false);
                    await Task.Yield();
                }
                catch (Exception ex) when (IsExpectedChaosError(ex))
                {
                }
                finally
                {
                    await DisposeQuietlyAsync(r).ConfigureAwait(false);
                }
            });

            var t2 = Task.Run(async () =>
            {
                try
                {
                    var p = sharedLease.QueryAsync("SELECT 2", cancelCts.Token).AsTask();
                    if ((argByte & 1) != 0)
                    {
                        cancelCts.Cancel();
                    }

                    _ = await p.ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedChaosError(ex))
                {
                }
            });

            var t3 = Task.Run(async () =>
            {
                try
                {
                    _ = await sharedLease.ExecuteAsync("UPDATE t SET v = 1", CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedChaosError(ex))
                {
                }
            });

            await Task.WhenAll(t1, t2, t3).ConfigureAwait(false);
        }
        finally
        {
            await DisposeQuietlyAsync(lease).ConfigureAwait(false);
        }
    }

    private static async Task OpCancelMidWaitOrMidIoAsync(MsSqlPool pool, ScriptedTdsController controller, byte profile, byte argByte)
    {
        using var cts = new CancellationTokenSource();
        var mode = argByte & 0x03;
        if (mode == 0)
        {
            // Immediate / pre-canceled token
            cts.Cancel();
            _ = await pool.QueryAsync("SELECT 1", cts.Token).ConfigureAwait(false);
            return;
        }

        if (mode == 1)
        {
            // Cancel after a very short timer while racing in pool wait queue or I/O (Attention packet flow!)
            cts.CancelAfter(1);
            controller.EnqueueResponse(11, argByte);
            ISqlRowReader? r = null;
            try
            {
                r = await pool.ExecuteReaderAsync("SELECT id, val FROM t", default, cts.Token).ConfigureAwait(false);
                while (await r.ReadAsync(cts.Token).ConfigureAwait(false))
                {
                }
            }
            finally
            {
                await DisposeQuietlyAsync(r).ConfigureAwait(false);
            }

            return;
        }

        // Cancel via stream read countdown -> deterministic mid-IO Attention packet!
        controller.EnqueueResponse(profile == 12 ? (byte)11 : profile, argByte);
        controller.ArmMidReadCancel(cts, 1 + ((argByte >> 2) & 0x03));
        try
        {
            if (mode == 2)
            {
                _ = await pool.QueryAsync("SELECT id, val FROM t", cts.Token).ConfigureAwait(false);
            }
            else
            {
                await foreach (var _ in pool.StreamAsync("SELECT id, val FROM t", default, 2, cts.Token).ConfigureAwait(false))
                {
                }
            }
        }
        finally
        {
            controller.ClearMidReadCancel();
        }
    }

    private static async Task OpLeaseCancelRequestRaceAsync(
        MsSqlPool pool,
        ScriptedTdsController controller,
        byte profile,
        byte argByte,
        int workerId)
    {
        ISqlConnection? lease = null;
        ISqlRowReader? reader = null;
        try
        {
            lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
            controller.EnqueueResponse(11, (byte)(argByte + workerId));
            reader = await lease.ExecuteReaderAsync("SELECT id, val FROM t", default, CancellationToken.None).ConfigureAwait(false);
            if (await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false))
            {
                using var cts = new CancellationTokenSource();
                cts.Cancel();
                _ = await reader.ReadAsync(cts.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            await DisposeQuietlyAsync(reader).ConfigureAwait(false);
            await DisposeQuietlyAsync(lease).ConfigureAwait(false);
        }
    }

    private static void VerifyPostStormInvariants(
        MsSqlPool pool,
        SqlConnectionPool<MsSqlConnection> innerPool,
        ScriptedTdsController controller,
        int maxSize,
        int nonceBase,
        bool cleanerTimerEnabled)
    {
        controller.EnterSentinelMode();

        var leases = new ISqlConnection?[maxSize];
        try
        {
            // 1. Acquire ALL MaximumSize slots simultaneously within 1s -> proves zero slot/semaphore leaks!
            for (var i = 0; i < maxSize; i++)
            {
                try
                {
                    leases[i] = pool.GetConnectionAsync(CancellationToken.None)
                        .AsTask()
                        .WaitAsync(TimeSpan.FromSeconds(1))
                        .GetAwaiter()
                        .GetResult();
                }
                catch (TimeoutException ex)
                {
                    throw new InvalidOperationException(
                        $"POOL SLOT LEAK DETECTED: failed to acquire slot {i + 1}/{maxSize} within 1s after chaos storm (pool.Size={pool.Size}).",
                        ex);
                }
                catch (Exception ex)
                {
                    throw new InvalidOperationException(
                        $"POST-STORM ACQUIRE FAILURE at slot {i + 1}/{maxSize}: {ex.GetType().Name}: {ex.Message}",
                        ex);
                }
            }

            // 2. Run a sentinel probe on EVERY acquired connection -> proves zero pool poisoning / protocol desync!
            for (var i = 0; i < maxSize; i++)
            {
                var nonce = nonceBase + i + 1;
                try
                {
                    TdsFuzzHarness.RunSentinelProbeAsync(
                        leases[i]!,
                        nonce,
                        $"pool-chaos slot={i + 1}/{maxSize}")
                        .WaitAsync(TimeSpan.FromSeconds(1))
                        .GetAwaiter()
                        .GetResult();
                }
                catch (TimeoutException ex)
                {
                    throw new InvalidOperationException(
                        $"POOL CHAOS DEADLOCK DETECTED during post-storm sentinel probe on slot {i + 1}/{maxSize}.",
                        ex);
                }
            }

            // 3. Verify pool.Size invariant while all MaximumSize slots are held
            if (cleanerTimerEnabled && pool.Size > maxSize)
            {
                SpinWait.SpinUntil(() => pool.Size <= maxSize, TimeSpan.FromMilliseconds(50));
            }

            var sizeDuringHold = pool.Size;
            if (sizeDuringHold < maxSize || sizeDuringHold > maxSize)
            {
                throw new InvalidOperationException(
                    $"POOL SIZE INVARIANT VIOLATION while holding all {maxSize} slots: pool.Size={sizeDuringHold} (expected {maxSize}).");
            }
        }
        finally
        {
            for (var i = 0; i < maxSize; i++)
            {
                if (leases[i] is not null)
                {
                    try
                    {
                        leases[i]!.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
                    }
                    catch (TimeoutException ex)
                    {
                        throw new InvalidOperationException(
                            $"POOL CHAOS DEADLOCK DETECTED disposing post-storm lease {i + 1}/{maxSize}.",
                            ex);
                    }
                }
            }
        }

        // Run one explicit CleanAsync after returning leases
        innerPool.CleanAsync().WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();

        var sizeAfterReturn = pool.Size;
        if (sizeAfterReturn < 0 || sizeAfterReturn > maxSize)
        {
            throw new InvalidOperationException(
                $"POOL SIZE INVARIANT VIOLATION after returning leases: pool.Size={sizeAfterReturn} (maxSize={maxSize}).");
        }

        // 4. Verify clean pool.DisposeAsync() completes within 1s and leaves Size == 0 with all streams disposed!
        DisposePoolWithWatchdog(pool, maxSize, "post-storm");
        VerifyPoolEmptyAndStreamsDisposed(pool, controller, cleanerTimerEnabled);
    }

    private static void DisposePoolWithWatchdog(MsSqlPool pool, int maxSize, string phase)
    {
        try
        {
            pool.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        }
        catch (TimeoutException ex)
        {
            throw new InvalidOperationException(
                $"POOL CHAOS DEADLOCK DETECTED: pool.DisposeAsync() hung (>1s) in {phase} (maxSize={maxSize}, pool.Size={pool.Size}).",
                ex);
        }
        catch (Exception ex) when (IsExpectedChaosError(ex))
        {
        }
    }

    private static void VerifyPoolEmptyAndStreamsDisposed(
        MsSqlPool pool,
        ScriptedTdsController controller,
        bool cleanerTimerEnabled)
    {
        if (cleanerTimerEnabled && (pool.Size != 0 || !controller.AllStreamsDisposed()))
        {
            SpinWait.SpinUntil(
                () => pool.Size == 0 && controller.AllStreamsDisposed(),
                TimeSpan.FromMilliseconds(50));
        }

        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"Pool hygiene violation after pool-chaos DisposeAsync: pool.Size={pool.Size} (expected 0).");
        }

        controller.VerifyAllStreamsDisposed();
    }

    private static async ValueTask DisposeQuietlyAsync(IAsyncDisposable? disposable)
    {
        if (disposable is null)
        {
            return;
        }

        try
        {
            await disposable.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (IsExpectedChaosError(ex))
        {
        }
    }

    private static bool IsExpectedChaosError(Exception ex)
    {
        if (ex is AggregateException agg)
        {
            if (agg.InnerExceptions.Count == 0)
            {
                return false;
            }

            foreach (var inner in agg.InnerExceptions)
            {
                if (!IsExpectedChaosError(inner))
                {
                    return false;
                }
            }

            return true;
        }

        if (ex is ObjectDisposedException)
        {
            return true;
        }

        if (ex is InvalidOperationException ioe)
        {
            if (string.Equals(ioe.Message, LeaseCorruptMessage, StringComparison.Ordinal))
            {
                return false;
            }

            return ioe.Message.Contains("command queue is full", StringComparison.Ordinal)
                || ioe.Message.Contains("transaction is already active", StringComparison.Ordinal)
                || ioe.Message.Contains("already been rolled back", StringComparison.Ordinal)
                || ioe.Message.Contains("already completed", StringComparison.Ordinal)
                || ioe.Message.Contains("no active SQL Server command", StringComparison.Ordinal)
                || ioe.Message.Contains("ReadAsync must return true", StringComparison.Ordinal)
                || ioe.Message.Contains("Concurrent row reads", StringComparison.Ordinal);
        }

        return ex is InvalidDataException
            or EndOfStreamException
            or MsSqlException
            or SqlClientException
            or AuthenticationException
            or NotSupportedException
            or IOException
            or OperationCanceledException
            or TimeoutException;
    }
}
