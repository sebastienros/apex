using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Transactions;
using Apex.PgClient.Internal;
using Apex.SqlClient;

namespace Apex.PgClient.Fuzz.Targets;

internal static class AmbientTxSubscriberTarget
{
    private const string ProbePrefix = "SELECT /*PROBE:";
    private const string FastFailUnixDir = "/nonexistent-apex-fuzz-sub";

    private static readonly TimeSpan s_watchdog = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_cleanupWatchdog = TimeSpan.FromSeconds(1);

    private static readonly IsolationLevel[] s_isolationLevels =
    [
        IsolationLevel.ReadCommitted,
        IsolationLevel.RepeatableRead,
        IsolationLevel.Serializable,
        IsolationLevel.Snapshot,
        IsolationLevel.ReadUncommitted,
        IsolationLevel.Unspecified,
        IsolationLevel.Chaos, // unsupported -> NotSupportedException
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        var mode = data[0] % 3;
        var rest = data[1..];

        switch (mode)
        {
            case 0:
                RunAmbientTxModeAsync(rest.ToArray()).GetAwaiter().GetResult();
                break;

            case 1:
                RunSubscriberReconnectModeAsync(rest.ToArray()).GetAwaiter().GetResult();
                break;

            default:
                RunCopyAndRegistryModeAsync(rest.ToArray()).GetAwaiter().GetResult();
                break;
        }
    }

    // =========================================================================
    // Mode 0: PgConnection.EnlistTransactionAsync + PgAmbientTransactionEnlistment
    // =========================================================================
    private static async Task RunAmbientTxModeAsync(byte[] bytes)
    {
        if (bytes.Length < 4)
        {
            return;
        }

        var cfg0 = bytes[0];
        var cfg1 = bytes[1];
        var cfg2 = bytes[2];
        var cfg3 = bytes[3];

        var twoPhase = (cfg0 & 1) != 0;
        var secondBeforePg = (cfg0 & 2) != 0;
        var secondBehavior = (cfg0 >> 2) & 7; // 0=Prepared, 1=ForceRollback, 2=Throw, 3=RaceRollback, 4=Done, 5..7=Prepared+Yield
        var iso = s_isolationLevels[(cfg0 >> 5) % s_isolationLevels.Length];

        var scenario = cfg1 % 11;
        var action = cfg2 & 3; // 0,1=Commit, 2=Rollback, 3=Timeout/Dispose
        var chunkMode = (cfg2 >> 2) & 7;
        var asyncYield = (cfg2 & 32) != 0;
        var raceConcurrentRollback = (cfg2 & 64) != 0;
        var preFailTx = (cfg2 & 128) != 0;

        var rollbackTimeoutMs = 10 + (cfg3 % 21); // 10..30ms

        var socket = PgInternals.CreateVirtualConnectedSocket();
        var serverStream = new AmbientTxServerStream(socket, chunkMode, asyncYield, scenario, cfg3);
        var connectOptions = CreateConnectOptions();
        var conn = PgInternals.CreateConnection(
            connectOptions,
            socket,
            serverStream,
            false,
            null,
            SqlAuthenticationMethod.Password);
        conn.Notice += static n => { _ = n.Message; };
        conn.Notification += static n => { _ = n.Payload; };

        var nonce = 710_000 + (cfg3 * 13);
        ISqlRowReader? activeReader = null;
        PgBinaryImporter? activeImporter = null;
        Task? backgroundOp = null;

        try
        {
            // Scenario 10: guard checks (already ended tx, unsupported iso, double enlist)
            if (scenario == 10)
            {
                await RunAmbientGuardChecksAsync(conn, iso, cfg3).WaitAsync(s_watchdog).ConfigureAwait(false);
                await RunPostTxSentinelProbeAsync(conn, serverStream, ++nonce, "AmbientTx.Guards").ConfigureAwait(false);
                return;
            }

            // Scenario 8: direct PgAmbientTransactionEnlistment with short rollbackTimeout on hanging server
            if (scenario == 8)
            {
                await RunHangingRollbackTimeoutScenarioAsync(conn, serverStream, rollbackTimeoutMs)
                    .WaitAsync(s_watchdog)
                    .ConfigureAwait(false);
                return;
            }

            // Determine transaction completion action before configuring txTimeout so
            // commit-oracle scenarios never spuriously time out before Commit() runs.
            var wantCommit = action is 0 or 1;
            if (scenario is 1 or 2 or 3 or 6 or 7)
            {
                wantCommit = action != 2;
            }

            var txTimeout = action == 3 && !wantCommit
                ? TimeSpan.FromMilliseconds(20)
                : TimeSpan.FromMilliseconds(500);

            using var tx = new CommittableTransaction(new TransactionOptions
            {
                IsolationLevel = iso,
                Timeout = txTimeout,
            });

            // Scenario 9: tx.Rollback() fires during BEGIN before EnlistVolatile completes, optionally dropping socket on cleanup!
            if (scenario == 9)
            {
                if (iso == IsolationLevel.Chaos)
                {
                    iso = IsolationLevel.ReadCommitted;
                }

                using var raceTx = new CommittableTransaction(new TransactionOptions
                {
                    IsolationLevel = iso,
                    Timeout = TimeSpan.FromMilliseconds(500),
                });
                var dropOnCleanup = (cfg3 & 1) != 0;
                serverStream.ConfigureEnlistRace(() =>
                {
                    try { raceTx.Rollback(); }
                    catch (TransactionException) { }
                }, dropOnCleanup);

                Exception? enlistErr = null;
                try
                {
                    await conn.EnlistTransactionAsync(raceTx).AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    enlistErr = ex;
                }

                if (enlistErr is not TransactionException)
                {
                    throw new InvalidOperationException(
                        $"AMBIENT ENLIST RACE VIOLATION: expected TransactionException, got {enlistErr?.GetType().FullName ?? "NO EXCEPTION"}: {enlistErr?.Message}");
                }

                if (dropOnCleanup && (conn.IsUsable || conn.IsReadyForPool))
                {
                    throw new InvalidOperationException(
                        "AMBIENT ENLIST RACE VIOLATION: dead cleanup rollback left connection Usable/ReadyForPool!");
                }

                await RunPostTxSentinelProbeAsync(conn, serverStream, ++nonce, "AmbientTx.EnlistRace").ConfigureAwait(false);
                return;
            }

            FuzzSecondEnlistment? second = null;
            if (twoPhase && secondBeforePg)
            {
                second = new FuzzSecondEnlistment(tx, secondBehavior);
                tx.EnlistVolatile(second, EnlistmentOptions.None);
            }

            // Enlist PostgreSQL connection.
            if (iso == IsolationLevel.Chaos)
            {
                var unsupportedThrew = false;
                try
                {
                    await conn.EnlistTransactionAsync(tx).AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                }
                catch (NotSupportedException)
                {
                    unsupportedThrew = true;
                }

                if (!unsupportedThrew)
                {
                    throw new InvalidOperationException(
                        "AMBIENT TX VIOLATION: IsolationLevel.Chaos did not throw NotSupportedException.");
                }

                await RunPostTxSentinelProbeAsync(conn, serverStream, ++nonce, "AmbientTx.ChaosIso").ConfigureAwait(false);
                return;
            }

            await conn.EnlistTransactionAsync(tx).AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);

            if (twoPhase && !secondBeforePg)
            {
                second = new FuzzSecondEnlistment(tx, secondBehavior);
                tx.EnlistVolatile(second, EnlistmentOptions.None);
            }

            var pgWasAlreadyFailed = false;
            var pgPreWireDead = false;
            var pgHasActiveCopyOrReader = false;

            // Optional pre-failure to put connection in 'E' state before scenario action.
            if (preFailTx && scenario is 0 or 2 or 3 or 7)
            {
                try
                {
                    _ = await conn.ExecuteAsync("SELECT fail_stmt").AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                }
                catch (PgException)
                {
                    pgWasAlreadyFailed = true;
                }
            }

            switch (scenario)
            {
                case 0: // Clean query inside ambient tx
                    if (!pgWasAlreadyFailed)
                    {
                        _ = await conn.ExecuteAsync("UPDATE items SET v = 1").AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                    }

                    break;

                case 1: // Pipelined failing SQL right before Commit() -> PG returns CommandTag("ROLLBACK") on COMMIT!
                {
                    serverStream.ArmDelayedFailureAndRollbackTag();
                    backgroundOp = conn.ExecuteAsync("INSERT INTO pipe_fail VALUES (1)").AsTask();
                    await serverStream.WaitForDelayedStatementReceivedAsync().WaitAsync(s_watchdog).ConfigureAwait(false);
                    // Release the failure slightly after Commit() queues behind it.
                    _ = Task.Run(async () =>
                    {
                        await Task.Delay(5).ConfigureAwait(false);
                        serverStream.ReleaseDelayedStatement();
                    });
                    break;
                }

                case 2: // Server directly responds to COMMIT with CommandTag("ROLLBACK") + ReadyForQuery('I')
                    serverStream.ForceRollbackTagOnCommit = true;
                    break;

                case 3: // Deferred constraint / serialization error on COMMIT + ReadyForQuery('I')
                    serverStream.ForceDeferredErrorOnCommit = true;
                    break;

                case 4: // Active PgBinaryImporter (COPY)
                    activeImporter = await conn.BeginBinaryImportAsync("COPY t FROM STDIN (FORMAT BINARY)")
                        .AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                    pgHasActiveCopyOrReader = true;
                    break;

                case 5: // Open PgRowReader holding barrier
                    activeReader = await conn.ExecuteReaderAsync("SELECT 'open_reader_row'")
                        .AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                    if (!await activeReader.ReadAsync().AsTask().WaitAsync(s_watchdog).ConfigureAwait(false))
                    {
                        throw new InvalidOperationException("Harness bug: open reader did not yield row 1.");
                    }

                    pgHasActiveCopyOrReader = true;
                    break;

                case 6: // Pre-wire connection drop before Commit()
                    if ((cfg3 & 1) == 0)
                    {
                        await conn.DisposeAsync().AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                    }
                    else
                    {
                        serverStream.DropOnNextQuery = true;
                        try
                        {
                            _ = await conn.ExecuteAsync("SELECT drop_before_commit").AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                        }
                        catch (Exception ex) when (IsExpectedAmbientInnerException(ex))
                        {
                        }
                    }

                    pgPreWireDead = true;
                    break;

                case 7: // Post-wire connection drop after COMMIT is written to wire!
                    serverStream.DropAfterCommitReceived = true;
                    break;
            }

            // Execute transaction completion: Commit, Rollback, or short Timeout/Dispose.
            Task? concurrentRollbackTask = null;
            if (wantCommit)
            {
                if (raceConcurrentRollback)
                {
                    concurrentRollbackTask = Task.Run(async () =>
                    {
                        await Task.Yield();
                        try { tx.Rollback(); }
                        catch (TransactionException) { }
                        catch (ObjectDisposedException) { }
                    });
                }

                Exception? commitEx = null;
                try
                {
                    await Task.Run(tx.Commit).WaitAsync(s_watchdog).ConfigureAwait(false);
                }
                catch (TimeoutException ex)
                {
                    throw new InvalidOperationException(
                        $"AMBIENT TX DEADLOCK: Commit() exceeded 2s watchdog (scenario={scenario}, twoPhase={twoPhase}, secondBeh={secondBehavior}).",
                        ex);
                }
                catch (Exception ex)
                {
                    commitEx = ex;
                }

                if (concurrentRollbackTask is not null)
                {
                    await concurrentRollbackTask.WaitAsync(s_watchdog).ConfigureAwait(false);
                }

                // === STRICT COMMIT ORACLES ===
                var secondCanAbort = twoPhase && secondBehavior is 1 or 2 or 3;

                // 1. Scenarios where PG returned ROLLBACK tag or failed/dropped MUST NEVER report Committed!
                if ((scenario is 1 or 2 or 3 or 4 or 5 or 6 or 7) || pgWasAlreadyFailed)
                {
                    if (commitEx is null)
                    {
                        throw new InvalidOperationException(
                            $"AMBIENT TX COMMIT VIOLATION: tx.Commit() succeeded unexpectedly! scenario={scenario}, twoPhase={twoPhase}, preFailed={pgWasAlreadyFailed}.");
                    }
                }

                // 2. Pre-wire failures (dead/disposed/COPY/reader/already-failed/ROLLBACK-tag/deferred error)
                //    MUST NEVER report TransactionInDoubtException!
                if (pgPreWireDead || pgHasActiveCopyOrReader || pgWasAlreadyFailed || scenario is 1 or 2 or 3)
                {
                    if (commitEx is TransactionInDoubtException)
                    {
                        throw new InvalidOperationException(
                            $"AMBIENT TX INDOUBT VIOLATION: pre-wire / definitive failure reported TransactionInDoubtException! scenario={scenario}, preDead={pgPreWireDead}, copyOrReader={pgHasActiveCopyOrReader}, preFailed={pgWasAlreadyFailed}.",
                            commitEx);
                    }
                }

                // 3. Post-wire drop in 1PC on a healthy non-failed transaction without concurrent rollback
                //    MUST report TransactionInDoubtException (NEVER silently Committed, NEVER Aborted)!
                if (scenario == 7 && !twoPhase && !pgWasAlreadyFailed && !raceConcurrentRollback)
                {
                    if (commitEx is not TransactionInDoubtException)
                    {
                        throw new InvalidOperationException(
                            $"AMBIENT TX POST-WIRE DROP VIOLATION: 1PC post-COMMIT drop threw {commitEx?.GetType().FullName ?? "NONE"} instead of TransactionInDoubtException!",
                            commitEx);
                    }
                }

                // 4. Clean 1PC or cooperative 2PC without concurrent rollback MUST commit cleanly!
                if (scenario == 0 && !pgWasAlreadyFailed && !raceConcurrentRollback && !secondCanAbort)
                {
                    if (commitEx is not null)
                    {
                        throw new InvalidOperationException(
                            $"AMBIENT TX CLEAN COMMIT FAILED: scenario=0 threw {commitEx.GetType().FullName}: {commitEx.Message}",
                            commitEx);
                    }
                }

                // 5. Active COPY or active reader MUST invalidate the connection!
                if (pgHasActiveCopyOrReader && (conn.IsUsable || conn.IsReadyForPool))
                {
                    throw new InvalidOperationException(
                        $"AMBIENT TX INVALIDATION VIOLATION: active COPY/reader commit left connection usable (scenario={scenario}).");
                }
            }
            else if (action == 2)
            {
                try
                {
                    await Task.Run(() => tx.Rollback()).WaitAsync(s_watchdog).ConfigureAwait(false);
                }
                catch (TimeoutException ex)
                {
                    throw new InvalidOperationException(
                        $"AMBIENT TX DEADLOCK: Rollback() exceeded 2s watchdog (scenario={scenario}).",
                        ex);
                }
                catch (TransactionException)
                {
                }

                if (pgHasActiveCopyOrReader && (conn.IsUsable || conn.IsReadyForPool))
                {
                    throw new InvalidOperationException(
                        $"AMBIENT TX INVALIDATION VIOLATION: active COPY/reader rollback left connection usable (scenario={scenario}).");
                }
            }
            else
            {
                // Uncommitted CommittableTransaction.Dispose() on a ThreadPool thread immediately
                // triggers Rollback(Enlistment) (same callback path as TransactionScope abort/timeout)
                // without stalling on System.Transactions' 1-second timer-wheel granularity.
                try
                {
                    await Task.Run(tx.Dispose).WaitAsync(s_watchdog).ConfigureAwait(false);
                }
                catch (TimeoutException ex)
                {
                    throw new InvalidOperationException(
                        $"AMBIENT TX DEADLOCK: uncommitted Dispose() exceeded 2s watchdog (scenario={scenario}).",
                        ex);
                }

                if (pgHasActiveCopyOrReader && (conn.IsUsable || conn.IsReadyForPool))
                {
                    throw new InvalidOperationException(
                        $"AMBIENT TX DISPOSE VIOLATION: uncommitted tx dispose did not invalidate connection with active COPY/reader (scenario={scenario}).");
                }
            }

            // Await any in-flight background statement (scenario 1) cleanly.
            if (backgroundOp is not null)
            {
                try
                {
                    await backgroundOp.WaitAsync(s_watchdog).ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedAmbientInnerException(ex))
                {
                }
            }

            // Dispose active importer or reader before sentinel check.
            if (activeImporter is not null)
            {
                try { await activeImporter.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false); }
                catch (Exception ex) when (IsExpectedAmbientInnerException(ex)) { }
                activeImporter = null;
            }

            if (activeReader is not null)
            {
                try { await activeReader.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false); }
                catch (Exception ex) when (IsExpectedAmbientInnerException(ex)) { }
                activeReader = null;
            }

            // Post-tx sentinel probe: if connection claims IsReadyForPool, server MUST be in 'I' state and pass probe!
            await RunPostTxSentinelProbeAsync(conn, serverStream, ++nonce, $"AmbientTx.Scenario{scenario}").ConfigureAwait(false);
        }
        finally
        {
            serverStream.ReleaseAllStalls();
            if (activeImporter is not null)
            {
                try { await activeImporter.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false); }
                catch { }
            }

            if (activeReader is not null)
            {
                try { await activeReader.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false); }
                catch { }
            }

            try
            {
                await conn.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false);
            }
            catch
            {
            }

            serverStream.Dispose();
        }
    }

    private static async Task RunAmbientGuardChecksAsync(PgConnection conn, IsolationLevel iso, byte selector)
    {
        // 1. Enlisting an already rolled-back transaction must throw TransactionException.
        using (var aborted = new CommittableTransaction(new TransactionOptions { Timeout = TimeSpan.FromMilliseconds(200) }))
        {
            aborted.Rollback();
            var threw = false;
            try { await conn.EnlistTransactionAsync(aborted).ConfigureAwait(false); }
            catch (TransactionException) { threw = true; }
            if (!threw)
            {
                throw new InvalidOperationException("EnlistTransactionAsync accepted an already-aborted transaction!");
            }
        }

        // 2. Enlisting while a transaction is already active on the connection must throw InvalidOperationException.
        var validIso = iso == IsolationLevel.Chaos ? IsolationLevel.ReadCommitted : iso;
        using var tx1 = new CommittableTransaction(new TransactionOptions { IsolationLevel = validIso, Timeout = TimeSpan.FromMilliseconds(300) });
        using var tx2 = new CommittableTransaction(new TransactionOptions { IsolationLevel = validIso, Timeout = TimeSpan.FromMilliseconds(300) });
        await conn.EnlistTransactionAsync(tx1).ConfigureAwait(false);

        var doubleEnlistThrew = false;
        try { await conn.EnlistTransactionAsync(tx2).ConfigureAwait(false); }
        catch (InvalidOperationException) { doubleEnlistThrew = true; }
        if (!doubleEnlistThrew)
        {
            throw new InvalidOperationException("EnlistTransactionAsync allowed double enlistment on same connection!");
        }

        if ((selector & 1) == 0)
        {
            await Task.Run(tx1.Commit).ConfigureAwait(false);
        }
        else
        {
            await Task.Run(() => tx1.Rollback()).ConfigureAwait(false);
        }
    }

    private static async Task RunHangingRollbackTimeoutScenarioAsync(
        PgConnection conn,
        AmbientTxServerStream serverStream,
        int rollbackTimeoutMs)
    {
        serverStream.HangOnRollback = true;
        var pgTx = await conn.BeginPgTransactionAsync().ConfigureAwait(false);
        var enlistment = new PgAmbientTransactionEnlistment(pgTx, TimeSpan.FromMilliseconds(rollbackTimeoutMs));
        using (var tx = new CommittableTransaction(new TransactionOptions { Timeout = TimeSpan.FromMilliseconds(500) }))
        {
            tx.EnlistVolatile(enlistment, EnlistmentOptions.None);
            await Task.Run(() => tx.Rollback()).ConfigureAwait(false);
        }

        if (conn.IsUsable || conn.IsReadyForPool)
        {
            throw new InvalidOperationException(
                "AMBIENT ROLLBACK TIMEOUT VIOLATION: hanging ROLLBACK left connection Usable/ReadyForPool!");
        }
    }

    private static async Task RunPostTxSentinelProbeAsync(
        PgConnection conn,
        AmbientTxServerStream serverStream,
        int probeNonce,
        string source)
    {
        if (!conn.IsReadyForPool)
        {
            return;
        }

        if (serverStream.TxStatus != (byte)'I')
        {
            throw new InvalidOperationException(
                $"AMBIENT TX LEAK ({source}): IsReadyForPool == true while server tx status is '{(char)serverStream.TxStatus}' (expected 'I')!");
        }

        var sql = string.Create(CultureInfo.InvariantCulture, $"{ProbePrefix}{probeNonce}*/ {probeNonce}");
        SqlRowSet rows;
        try
        {
            rows = await conn.QueryAsync(sql).AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new InvalidOperationException($"AMBIENT TX SENTINEL DEADLOCK ({source}): probe timed out.", ex);
        }

        if (rows.Count != 1 || rows.Columns.Count != 1 || rows[0].IsNull(0) || rows[0].GetInt32(0) != probeNonce)
        {
            throw new InvalidOperationException(
                $"AMBIENT TX SENTINEL CORRUPTION ({source}): expected nonce {probeNonce}, got rows={rows.Count}.");
        }
    }

    private sealed class FuzzSecondEnlistment(CommittableTransaction tx, int behavior) : IEnlistmentNotification
    {
        public void Prepare(PreparingEnlistment preparingEnlistment)
        {
            switch (behavior)
            {
                case 0:
                    preparingEnlistment.Prepared();
                    break;
                case 1:
                    preparingEnlistment.ForceRollback(new InvalidOperationException("Second resource voted ForceRollback."));
                    break;
                case 2:
                    // Throw after voting ForceRollback or directly throw to exercise exception path safely.
                    preparingEnlistment.ForceRollback(new FormatException("Second resource faulted during Prepare."));
                    throw new FormatException("Second resource threw from Prepare.");
                case 3:
                    _ = Task.Run(() =>
                    {
                        try { tx.Rollback(); }
                        catch (TransactionException) { }
                        catch (ObjectDisposedException) { }
                    });
                    preparingEnlistment.Prepared();
                    break;
                case 4:
                    preparingEnlistment.Done();
                    break;
                default:
                    Thread.SpinWait(64);
                    preparingEnlistment.Prepared();
                    break;
            }
        }

        public void Commit(Enlistment enlistment) => enlistment.Done();
        public void Rollback(Enlistment enlistment) => enlistment.Done();
        public void InDoubt(Enlistment enlistment) => enlistment.Done();
    }

    private static bool IsExpectedAmbientInnerException(Exception ex) =>
        ex is PgException or
            SqlClientException or
            TransactionException or
            IOException or
            EndOfStreamException or
            InvalidDataException or
            InvalidOperationException or
            OperationCanceledException or
            ObjectDisposedException or
            FormatException;

    // =========================================================================
    // Mode 1: PgSubscriber Reconnect Chaos & Concurrent Lifecycle
    // =========================================================================
    private static async Task RunSubscriberReconnectModeAsync(byte[] bytes)
    {
        if (bytes.Length < 5)
        {
            return;
        }

        var cfg0 = bytes[0];
        var cfg1 = bytes[1];
        var cfg2 = bytes[2];

        var maxRetries = 1 + (cfg0 & 3);           // 1..4 retries
        var backoffMs = (cfg0 >> 2) % 3;           // 0..2ms
        var useNonexistentHost = (cfg0 & 16) != 0; // force SocketException on reconnect!
        var useInitialVirtualConn = (cfg0 & 32) != 0;
        var throwInPolicy = (cfg0 & 64) != 0 && (cfg1 & 7) == 0; // ~12.5% throwing reconnect policy
        var concurrentDispose = (cfg0 & 128) != 0;

        var workerCount = 2 + (cfg1 % 3);          // 2..4 concurrent workers
        var opsPerWorker = 2 + ((cfg1 >> 2) % 5);  // 2..6 ops per worker
        var chunkMode = (cfg1 >> 5) & 7;

        var opBytes = bytes.AsMemory(3);

        var server = UnixPgSubscriberServer.Instance;
        using var iterCts = new CancellationTokenSource(s_watchdog);
        var scenario = new SubscriberServerScenario(bytes, iterCts.Token);
        server.SetScenario(scenario);

        var connectOptions = new PgConnectOptions
        {
            Host = useNonexistentHost ? FastFailUnixDir : server.SocketDir,
            Port = 5432,
            Username = "fuzzsub",
            Password = "fuzzpassword",
            Database = "fuzzdb",
            SslMode = PgSslMode.Disable,
            ConnectTimeout = TimeSpan.FromMilliseconds(200),
            ReconnectAttempts = 0,
        };

        var policyCalls = 0;
        Func<int, TimeSpan?> reconnectPolicy = attempt =>
        {
            var n = Interlocked.Increment(ref policyCalls);
            if (throwInPolicy && n == 2)
            {
                throw new FormatException("Synthetic throwing reconnect policy.");
            }

            return attempt < maxRetries ? TimeSpan.FromMilliseconds(backoffMs) : null;
        };

        PgSubscriber? subscriber = null;
        SubscriberInitialStream? initialVirtualStream = null;
        using var readerCts = new CancellationTokenSource();
        Exception? notificationsError = null;
        var notificationsReceived = 0;

        try
        {
            if (useInitialVirtualConn || useNonexistentHost)
            {
                var sock = PgInternals.CreateVirtualConnectedSocket();
                initialVirtualStream = new SubscriberInitialStream(sock, chunkMode);
                var initConn = PgInternals.CreateConnection(
                    connectOptions,
                    sock,
                    initialVirtualStream,
                    false,
                    null,
                    SqlAuthenticationMethod.Password);
                subscriber = PgInternals.CreateSubscriber(connectOptions, initConn, reconnectPolicy);
            }
            else
            {
                try
                {
                    subscriber = await PgSubscriber.ConnectAsync(connectOptions, reconnectPolicy, iterCts.Token)
                        .AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedSubscriberException(ex, allowCancelledByDispose: false))
                {
                    return;
                }
            }

            // Consumer task draining subscriber.Notifications.
            var consumerTask = Task.Run(async () =>
            {
                try
                {
                    await foreach (var note in subscriber.Notifications.WithCancellation(readerCts.Token).ConfigureAwait(false))
                    {
                        _ = note.Channel;
                        _ = note.Payload;
                        Interlocked.Increment(ref notificationsReceived);
                    }
                }
                catch (OperationCanceledException) when (readerCts.IsCancellationRequested)
                {
                }
                catch (Exception ex)
                {
                    notificationsError = ex;
                }
            });

            // Concurrent workers racing SubscribeAsync, UnsubscribeAsync, drops/pushes, and DisposeAsync!
            var disposeTriggered = 0;
            Task? midDisposeTask = null;
            var workers = new Task[workerCount];
            for (var w = 0; w < workerCount; w++)
            {
                var workerId = w;
                workers[w] = Task.Run(async () =>
                {
                    for (var step = 0; step < opsPerWorker; step++)
                    {
                        var idx = (workerId * opsPerWorker + step) * 2;
                        var opCode = opBytes.Length > 0 ? opBytes.Span[idx % opBytes.Length] % 8 : (workerId + step) % 8;
                        var opArg = opBytes.Length > 1 ? opBytes.Span[(idx + 1) % opBytes.Length] : (byte)(workerId * 11 + step);

                        if (concurrentDispose && workerId == workerCount - 1 && step == opsPerWorker / 2 &&
                            Interlocked.Exchange(ref disposeTriggered, 1) == 0)
                        {
                            midDisposeTask = subscriber.DisposeAsync().AsTask();
                            continue;
                        }

                        try
                        {
                            switch (opCode)
                            {
                                case 0: // SubscribeAsync
                                    await subscriber.SubscribeAsync(BuildChannelName(opArg, opBytes.Span)).ConfigureAwait(false);
                                    break;

                                case 1: // UnsubscribeAsync
                                    await subscriber.UnsubscribeAsync(BuildChannelName(opArg, opBytes.Span)).ConfigureAwait(false);
                                    break;

                                case 2: // Inspect Channels & ProcessId
                                    _ = subscriber.Channels;
                                    _ = subscriber.ProcessId;
                                    await Task.Yield();
                                    break;

                                case 3: // Push unsolicited NotificationResponse on initial virtual stream or Unix server
                                    if (initialVirtualStream is not null && !initialVirtualStream.IsClosed)
                                    {
                                        initialVirtualStream.PushNotification(BuildChannelName((byte)(opArg % 4), opBytes.Span), opArg);
                                    }
                                    else
                                    {
                                        scenario.RequestPushNotification();
                                    }

                                    await Task.Yield();
                                    break;

                                case 4: // Drop current connection (EOF -> triggers ReconnectAsync!)
                                    if (initialVirtualStream is not null && !initialVirtualStream.IsClosed)
                                    {
                                        initialVirtualStream.TriggerEof();
                                    }
                                    else
                                    {
                                        scenario.RequestDropCurrent();
                                    }

                                    await Task.Yield();
                                    break;

                                case 5: // Inject FATAL error -> triggers ReconnectAsync!
                                    if (initialVirtualStream is not null && !initialVirtualStream.IsClosed)
                                    {
                                        initialVirtualStream.PushFatalError();
                                    }
                                    else
                                    {
                                        scenario.RequestFatalError();
                                    }

                                    await Task.Yield();
                                    break;

                                case 6: // Subscribe with pre-canceled or fast-canceled token
                                {
                                    using var cts = new CancellationTokenSource();
                                    if ((opArg & 1) == 0)
                                    {
                                        await cts.CancelAsync().ConfigureAwait(false);
                                    }

                                    var t = subscriber.SubscribeAsync("ch_cancel", cts.Token).AsTask();
                                    if ((opArg & 1) != 0)
                                    {
                                        await cts.CancelAsync().ConfigureAwait(false);
                                    }

                                    await t.ConfigureAwait(false);
                                    break;
                                }

                                default: // Brief yield to allow background ReconnectAsync to interleave
                                    await Task.Delay(1).ConfigureAwait(false);
                                    break;
                            }
                        }
                        catch (Exception ex)
                        {
                            AssertSubscriberExceptionInvariants(ex, "WorkerOp");
                            if (!IsExpectedSubscriberException(ex, allowCancelledByDispose: true))
                            {
                                throw;
                            }
                        }
                    }
                });
            }

            try
            {
                await Task.WhenAll(workers).WaitAsync(s_watchdog).ConfigureAwait(false);
                if (midDisposeTask is not null)
                {
                    await midDisposeTask.WaitAsync(s_watchdog).ConfigureAwait(false);
                }

                // If we didn't dispose mid-storm and reconnects were meant to exhaust on nonexistent host,
                // wait briefly for Notifications to surface the real reconnect exception!
                if (useNonexistentHost && !concurrentDispose && initialVirtualStream is not null)
                {
                    initialVirtualStream.TriggerEof();
                    await consumerTask.WaitAsync(s_watchdog).ConfigureAwait(false);
                }

                await subscriber.DisposeAsync().AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                await subscriber.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false);
                await readerCts.CancelAsync().ConfigureAwait(false);
                await consumerTask.WaitAsync(s_watchdog).ConfigureAwait(false);
            }
            catch (TimeoutException ex)
            {
                throw new InvalidOperationException(
                    $"SUBSCRIBER RECONNECT DEADLOCK: Mode 1 exceeded 2s watchdog (nonexistent={useNonexistentHost}, maxRetries={maxRetries}, concurrentDispose={concurrentDispose}).",
                    ex);
            }

            // === STRICT INVARIANTS ===
            if (notificationsError is not null)
            {
                AssertSubscriberExceptionInvariants(notificationsError, "Notifications");
                if (notificationsError is ObjectDisposedException ode &&
                    (ode.ObjectName?.Contains(nameof(PgConnection), StringComparison.OrdinalIgnoreCase) == true))
                {
                    throw new InvalidOperationException(
                        $"SUBSCRIBER RECONNECT MASKING BUG: real reconnect exception was masked by ObjectDisposedException({ode.ObjectName})!",
                        notificationsError);
                }
            }

            // When reconnects exhausted against nonexistent Unix socket without premature DisposeAsync,
            // Notifications MUST have surfaced the real SocketException/IOException — NEVER ObjectDisposedException!
            if (useNonexistentHost && !concurrentDispose && !throwInPolicy)
            {
                if (notificationsError is null)
                {
                    throw new InvalidOperationException(
                        "SUBSCRIBER RECONNECT VIOLATION: exhausted reconnects against nonexistent host completed Notifications cleanly without error!");
                }

                if (notificationsError is ObjectDisposedException)
                {
                    throw new InvalidOperationException(
                        $"SUBSCRIBER RECONNECT MASKING BUG: exhausted reconnects threw ObjectDisposedException({((ObjectDisposedException)notificationsError).ObjectName}) instead of real error!",
                        notificationsError);
                }
            }
        }
        finally
        {
            await iterCts.CancelAsync().ConfigureAwait(false);
            scenario.CloseAllServerSockets();
            server.ClearScenario(scenario);
            initialVirtualStream?.Dispose();

            if (subscriber is not null)
            {
                try
                {
                    await subscriber.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    private static void AssertSubscriberExceptionInvariants(Exception ex, string source)
    {
        for (Exception? cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is ObjectDisposedException ode)
            {
                if (ode.ObjectName?.Contains(nameof(SemaphoreSlim), StringComparison.OrdinalIgnoreCase) == true)
                {
                    throw new InvalidOperationException(
                        $"SUBSCRIBER LIFECYCLE RACE BUG ({source}): ObjectDisposedException(SemaphoreSlim) escaped!",
                        ex);
                }

                if (cur != ex &&
                    ex is InvalidOperationException &&
                    ode.ObjectName?.Contains(nameof(PgConnection), StringComparison.OrdinalIgnoreCase) == true)
                {
                    throw new InvalidOperationException(
                        $"SUBSCRIBER RECONNECT MASKING BUG ({source}): stopped subscriber InnerException was masked by ObjectDisposedException(PgConnection)!",
                        ex);
                }
            }
        }
    }

    private static bool IsExpectedSubscriberException(Exception ex, bool allowCancelledByDispose) =>
        ex is PgException or
            SqlClientException or
            IOException or
            SocketException or
            EndOfStreamException or
            InvalidDataException or
            InvalidOperationException or
            ArgumentException or
            FormatException or
            OperationCanceledException ||
        (allowCancelledByDispose && ex is ObjectDisposedException);

    private static string BuildChannelName(byte selector, ReadOnlySpan<byte> tail) =>
        (selector % 10) switch
        {
            0 => "orders",
            1 => "events",
            2 => "ch\"quote\"x",
            3 => "a\"; SELECT 1; --",
            4 => new string('\u00e9', 31), // 62 UTF-8 bytes (valid)
            5 => new string('\u00e9', 32), // 64 UTF-8 bytes (>63 -> ArgumentException)
            6 => string.Empty,             // invalid
            7 => "   ",                    // invalid
            8 => "chan\0nul",              // NUL -> ArgumentException
            _ => tail.Length > 0
                ? Encoding.UTF8.GetString(tail[..Math.Min(tail.Length, 24)])
                : "default_sub",
        };

    // =========================================================================
    // Mode 2: PgBinaryImporter Mid-Write Faults + PgTypeRegistry Custom Codecs
    //         & Exotic 1D Arrays + PgRowDecoder.TryDecodeRegistered<T>
    // =========================================================================
    private static async Task RunCopyAndRegistryModeAsync(byte[] bytes)
    {
        if (bytes.Length < 4)
        {
            return;
        }

        // Part B (synchronous): PgTypeRegistry + PgParameterEncoder exotic 1D arrays + PgRowDecoder.TryDecodeRegistered<T>
        RunTypeRegistryAndExoticArraysOracle(bytes);

        // Part A (async): PgBinaryImporter mid-write faults + frame boundary & invalidation invariants
        await RunBinaryImporterFaultModeAsync(bytes).WaitAsync(s_watchdog).ConfigureAwait(false);
    }

    private static async Task RunBinaryImporterFaultModeAsync(byte[] bytes)
    {
        var cfg0 = bytes[0];
        var cfg1 = bytes[1];
        var cfg2 = bytes[2];

        var chunkMode = cfg0 & 7;
        var writeFaultAt = (cfg0 >> 3) % 6;   // 0=none, 1=header, 2=row1, 3=row2/complete, 4=trailer, 5=CopyDone/Fail
        var writeFaultKind = cfg1 & 7;        // 0=sync IO, 1=async IO, 2=pre-canceled, 3=async cancel, 4=server error, 5=server fatal, 6=server EOF, 7=clean
        var colCount = 1 + ((cfg1 >> 3) % 4); // 1..4 cols
        var rowCount = 1 + ((cfg1 >> 5) % 3); // 1..3 rows
        var callComplete = (cfg2 & 1) != 0;
        var useCustomCodecInCopy = (cfg2 & 2) != 0;

        var registry = new PgTypeRegistry();
        var customGood = new PgType(50_100, "fuzz.good_copy_type");
        var customNull = new PgType(50_101, "fuzz.null_copy_type");
        var customThrow = new PgType(50_102, "fuzz.throw_copy_type");
        registry.Register<CustomRefBox>(
            customGood,
            static v => Encoding.UTF8.GetBytes(v.Text),
            static m => new CustomRefBox(Encoding.UTF8.GetString(m.Span)));
        registry.Register<string>(
            customNull,
            static _ => null!,
            static _ => null!);
        registry.Register<CustomValueStruct>(
            customThrow,
            static _ => throw new FormatException("custom copy encode boom"),
            static _ => throw new FormatException("custom copy decode boom"));

        var socket = PgInternals.CreateVirtualConnectedSocket();
        var serverStream = new CopyFaultServerStream(socket, chunkMode, colCount, writeFaultAt, writeFaultKind);
        var connectOptions = CreateConnectOptions() with { TypeRegistry = registry };
        var conn = PgInternals.CreateConnection(
            connectOptions,
            socket,
            serverStream,
            false,
            null,
            SqlAuthenticationMethod.Password);

        var copyWriteFaulted = false;
        PgBinaryImporter? importer = null;

        try
        {
            try
            {
                importer = await conn.BeginBinaryImportAsync("COPY fuzz_w4 FROM STDIN (FORMAT BINARY)")
                    .ConfigureAwait(false);

                for (var r = 0; r < rowCount; r++)
                {
                    using var rowCts = new CancellationTokenSource();
                    if (writeFaultKind == 2 && r == 1)
                    {
                        await rowCts.CancelAsync().ConfigureAwait(false);
                    }

                    try
                    {
                        await importer.StartRowAsync(rowCts.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException or OperationCanceledException)
                    {
                        copyWriteFaulted = true;
                        throw;
                    }

                    for (var c = 0; c < colCount; c++)
                    {
                        var sel = bytes[(3 + r * 4 + c) % bytes.Length];
                        try
                        {
                            if (useCustomCodecInCopy && c == 0)
                            {
                                var p = (sel % 4) switch
                                {
                                    0 => PgParameter.Create(customGood, new CustomRefBox("copy_custom")),
                                    1 => PgParameter.Create(customNull, "trigger_null_encode"),
                                    2 => PgParameter.Create(customThrow, new CustomValueStruct(7)),
                                    _ => CreateNonZeroLowerBoundIntArrayParam(sel),
                                };
                                await importer.WriteAsync(p).ConfigureAwait(false);
                            }
                            else if ((sel & 7) == 0)
                            {
                                await importer.WriteNullAsync().ConfigureAwait(false);
                            }
                            else
                            {
                                var p = (sel % 5) switch
                                {
                                    0 => PgParameter.Create(PgType.Integer, (int)sel),
                                    1 => PgParameter.Create(PgType.Text, "row-" + sel.ToString(CultureInfo.InvariantCulture)),
                                    2 => CreateNonZeroLowerBoundIntArrayParam(sel),
                                    3 => PgParameter.Create(PgType.Bytea, new byte[] { 1, 2, sel }),
                                    _ => PgParameter.Create(PgType.Boolean, (sel & 16) != 0),
                                };
                                await importer.WriteAsync(p).ConfigureAwait(false);
                            }
                        }
                        catch (Exception ex) when (ex is InvalidOperationException or FormatException or NotSupportedException or InvalidCastException)
                        {
                            // Custom null-returning or throwing encoder MUST NOT throw NullReferenceException.
                            // Fill column with NULL so remaining columns/CompleteAsync can still run.
                            await importer.WriteNullAsync().ConfigureAwait(false);
                        }
                    }
                }

                if (callComplete)
                {
                    using var completeCts = new CancellationTokenSource();
                    if (writeFaultKind == 2 && rowCount == 1)
                    {
                        await completeCts.CancelAsync().ConfigureAwait(false);
                    }

                    try
                    {
                        await importer.CompleteAsync(completeCts.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException or OperationCanceledException)
                    {
                        if (serverStream.FaultTriggeredDuringCopyData)
                        {
                            copyWriteFaulted = true;
                        }

                        throw;
                    }
                }
            }
            catch (Exception ex) when (IsExpectedAmbientInnerException(ex) || ex is NotSupportedException)
            {
                if (serverStream.FaultTriggeredDuringCopyData)
                {
                    copyWriteFaulted = true;
                }
            }
            finally
            {
                if (importer is not null)
                {
                    try
                    {
                        await importer.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (IsExpectedAmbientInnerException(ex))
                    {
                    }
                }
            }

            // === STRICT COPY INVARIANTS ===
            // 1. Validate EVERY complete wire frame written before any fault!
            serverStream.ValidateReceivedFrames();

            // 2. If WriteCopyDataAsync failed or was canceled, connection MUST be invalidated and CopyFail ('f') MUST NEVER be sent!
            if (copyWriteFaulted)
            {
                if (conn.IsUsable || conn.IsReadyForPool)
                {
                    throw new InvalidOperationException(
                        "COPY MID-WRITE FAULT VIOLATION: connection stayed Usable/ReadyForPool after WriteCopyDataAsync failed!");
                }

                if (serverStream.SawCopyFail)
                {
                    throw new InvalidOperationException(
                        "COPY MID-WRITE FAULT VIOLATION: CopyFail ('f') was sent after invalidated WriteCopyDataAsync!");
                }
            }

            // 3. If connection still claims IsReadyForPool, server must be idle ('I'), out of COPY mode, and pass sentinel probe!
            if (conn.IsReadyForPool)
            {
                if (serverStream.IsInCopyMode)
                {
                    throw new InvalidOperationException(
                        "COPY PROTOCOL DESYNC: IsReadyForPool == true while server is still in COPY IN mode!");
                }

                var probeNonce = 730_000 + cfg2;
                var rows = await conn.QueryAsync(string.Create(CultureInfo.InvariantCulture, $"{ProbePrefix}{probeNonce}*/ {probeNonce}"))
                    .ConfigureAwait(false);
                if (rows.Count != 1 || rows[0].GetInt32(0) != probeNonce)
                {
                    throw new InvalidOperationException($"COPY POST-PROBE FAILED: expected {probeNonce}.");
                }
            }
        }
        finally
        {
            await conn.DisposeAsync().ConfigureAwait(false);
            serverStream.Dispose();
        }
    }

    private static PgParameter CreateNonZeroLowerBoundIntArrayParam(byte seed)
    {
        var lower = (seed % 7) - 3; // -3..+3
        var len = seed % 4;         // 0..3
        var arr = Array.CreateInstance(typeof(int), [len], [lower]);
        for (var i = 0; i < len; i++)
        {
            arr.SetValue((seed * 17) + i, lower + i);
        }

        return PgParameter.Create(PgType.IntegerArray, SqlValue.From(arr));
    }

    private static void RunTypeRegistryAndExoticArraysOracle(byte[] bytes)
    {
        // 1. Fresh PgTypeRegistry: default(PgType) & invalid PgType guards MUST NOT pollute registry!
        var fresh = new PgTypeRegistry();
        AssertThrows<ArgumentOutOfRangeException>(() => fresh.Register<int>(default, static _ => [1], static _ => 1), "Register(default)");
        AssertThrows<ArgumentOutOfRangeException>(() => fresh.RegisterType(default), "RegisterType(default)");
        AssertThrows<ArgumentNullException>(() => fresh.Register<int>(new PgType(50_000, "t"), null!, static _ => 1), "Register(null encode)");
        AssertThrows<ArgumentNullException>(() => fresh.Register<int>(new PgType(50_000, "t"), static _ => [1], null!), "Register(null decode)");
        AssertThrows<ArgumentOutOfRangeException>(() => _ = new PgType(0, "zero"), "PgType(0)");
        AssertThrows<ArgumentException>(() => _ = new PgType(50_000, "  "), "PgType(whitespace)");

        if (fresh.TryGetType(0u, out _) || fresh.HasCodecs)
        {
            throw new InvalidOperationException("PgTypeRegistry polluted by failed Register(default)!");
        }

        // 2. Register fuzzed custom codecs (including built-in OID override, null-returning, throwing, value & ref types).
        var cfg = bytes[0];
        var overrideBuiltIn = (cfg & 1) != 0;
        var nullReturning = (cfg & 2) != 0;
        var throwingCodec = (cfg & 4) != 0;

        var customRefOid = overrideBuiltIn ? 25u : 50_200u;
        var customValOid = overrideBuiltIn ? 23u : 50_201u;
        var customRefType = new PgType(customRefOid, overrideBuiltIn ? "text" : "fuzz.custom_ref");
        var customValType = new PgType(customValOid, overrideBuiltIn ? "int4" : "fuzz.custom_val");

        fresh.Register<CustomRefBox>(
            customRefType,
            v => throwingCodec
                ? throw new FormatException("encode ref boom")
                : nullReturning
                    ? null!
                    : Encoding.UTF8.GetBytes(v.Text),
            m => throwingCodec
                ? throw new FormatException("decode ref boom")
                : nullReturning
                    ? null!
                    : new CustomRefBox(Encoding.UTF8.GetString(m.Span)));

        fresh.Register<CustomValueStruct>(
            customValType,
            v => throwingCodec
                ? throw new FormatException("encode val boom")
                : nullReturning
                    ? null!
                    : FuzzHelpers.Int32BE(v.Value),
            m => throwingCodec
                ? throw new FormatException("decode val boom")
                : new CustomValueStruct(m.Length >= 4 ? BinaryPrimitives.ReadInt32BigEndian(m.Span) : m.Length));

        // 3. Test PgParameterEncoder with custom codecs (assert null-returning throws InvalidOperationException, NEVER NRE!).
        var refParam = PgParameter.Create(customRefType, new CustomRefBox("hello"));
        var valParam = PgParameter.Create(customValType, new CustomValueStruct(42));
        var wrongTypeParam = PgParameter.Create(customValType, "wrong_clr_type");

        if (!overrideBuiltIn)
        {
            if (nullReturning && !throwingCodec)
            {
                AssertThrows<InvalidOperationException>(
                    () => _ = PgParameterEncoder.Encode(refParam, PgParameterFormat.Binary, fresh),
                    "null-returning custom encoder");
            }
            else if (throwingCodec)
            {
                AssertThrows<FormatException>(
                    () => _ = PgParameterEncoder.Encode(refParam, PgParameterFormat.Binary, fresh),
                    "throwing custom encoder");
            }
            else
            {
                var encoded = PgParameterEncoder.Encode(refParam, PgParameterFormat.Binary, fresh);
                if (!encoded.AsSpan().SequenceEqual("hello"u8))
                {
                    throw new InvalidOperationException("Custom codec binary encode round-trip mismatch.");
                }
            }
        }
        else
        {
            // Built-in OID 25 routes through PgParameterEncoder's built-in switch; custom OID 1700 (numeric) routes through EncodeCustom.
            try { _ = PgParameterEncoder.Encode(refParam, PgParameterFormat.Binary, fresh); }
            catch (Exception ex) when (ex is InvalidCastException or InvalidOperationException or FormatException) { }

            fresh.Register<CustomRefBox>(
                PgType.Numeric,
                v => throwingCodec
                    ? throw new FormatException("numeric encode boom")
                    : nullReturning
                        ? null!
                        : Encoding.UTF8.GetBytes(v.Text),
                m => new CustomRefBox(Encoding.UTF8.GetString(m.Span)));
            var numParam = PgParameter.Create(PgType.Numeric, new CustomRefBox("123.45"));
            if (nullReturning && !throwingCodec)
            {
                AssertThrows<InvalidOperationException>(
                    () => _ = PgParameterEncoder.Encode(numParam, PgParameterFormat.Binary, fresh),
                    "null-returning numeric OID override encoder");
            }
            else if (throwingCodec)
            {
                AssertThrows<FormatException>(
                    () => _ = PgParameterEncoder.Encode(numParam, PgParameterFormat.Binary, fresh),
                    "throwing numeric OID override encoder");
            }
            else
            {
                var encoded = PgParameterEncoder.Encode(numParam, PgParameterFormat.Binary, fresh);
                if (!encoded.AsSpan().SequenceEqual("123.45"u8))
                {
                    throw new InvalidOperationException("Numeric OID override binary encode mismatch.");
                }
            }
        }

        try { _ = PgParameterEncoder.Encode(valParam, PgParameterFormat.Binary, fresh); }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or InvalidCastException) { }

        try { _ = PgParameterEncoder.Encode(wrongTypeParam, PgParameterFormat.Binary, fresh); }
        catch (Exception ex) when (ex is InvalidCastException or NotSupportedException) { }

        // 4. Test PgRowDecoder.TryDecodeRegistered<T> across binary/text, NULL/non-NULL, value/nullable/ref/incompatible types!
        var decoder = new PgRowDecoder(8, 64, 8, 64, fresh);
        var payload = bytes.Length > 4 ? bytes[4..Math.Min(bytes.Length, 20)] : [0, 0, 0, 7];
        var nonNullRow = FuzzHelpers.DataRowPayload(payload);
        var nullRow = FuzzHelpers.DataRowPayload((byte[]?)null);

        foreach (var fmt in new[] { SqlDataFormat.Binary, SqlDataFormat.Text })
        {
            var colRef = new SqlColumn("c_ref", customRefOid, -1, -1, fmt);
            var colVal = new SqlColumn("c_val", customValOid, 4, -1, fmt);

            foreach (var row in new[] { nonNullRow, nullRow })
            {
                ExerciseDecoder<CustomRefBox?>(decoder, row, colRef);
                ExerciseDecoder<CustomValueStruct>(decoder, row, colRef);
                ExerciseDecoder<CustomValueStruct?>(decoder, row, colRef);
                ExerciseDecoder<int>(decoder, row, colRef);
                ExerciseDecoder<int?>(decoder, row, colRef);
                ExerciseDecoder<string?>(decoder, row, colRef);
                ExerciseDecoder<Uri?>(decoder, row, colRef);
                ExerciseDecoder<object?>(decoder, row, colRef);

                ExerciseDecoder<CustomValueStruct>(decoder, row, colVal);
                ExerciseDecoder<CustomValueStruct?>(decoder, row, colVal);
                ExerciseDecoder<int>(decoder, row, colVal);
                ExerciseDecoder<string?>(decoder, row, colVal);
                ExerciseDecoder<Uri?>(decoder, row, colVal);
                ExerciseDecoder<object?>(decoder, row, colVal);
            }
        }

        // Strict check when custom decoder returns null! for binary non-null field:
        if (nullReturning && !throwingCodec)
        {
            var binRefCol = new SqlColumn("c_ref", customRefOid, -1, -1, SqlDataFormat.Binary);
            AssertThrows<InvalidCastException>(
                () => _ = decoder.Decode<int>(nonNullRow, 0, binRefCol, false),
                "null-returning custom decoder -> non-nullable int");
            AssertThrows<InvalidCastException>(
                () => _ = decoder.Decode<Uri>(nonNullRow, 0, binRefCol, false),
                "null-returning custom decoder -> incompatible Uri");
            if (decoder.Decode<CustomRefBox?>(nonNullRow, 0, binRefCol, false) is not null)
            {
                throw new InvalidOperationException("null-returning custom decoder did not return null for CustomRefBox?.");
            }
        }

        // 5. Exotic 1D arrays with arbitrary non-zero lower bounds + round-trip verification!
        var lowerBound = ((bytes[1] % 21) - 10) * (1 + (bytes[2] & 3)); // -40..+40
        var arrLen = bytes[3] % 6;                                      // 0..5

        // int[] with non-zero lower bound
        var intArr = Array.CreateInstance(typeof(int), [arrLen], [lowerBound]);
        var expectedInts = new int[arrLen];
        for (var i = 0; i < arrLen; i++)
        {
            var v = unchecked((bytes[(i + 1) % bytes.Length] * 1009) - 5000);
            intArr.SetValue(v, lowerBound + i);
            expectedInts[i] = v;
        }

        var intParam = PgParameter.Create(PgType.IntegerArray, SqlValue.From(intArr));
        if (PgParameterEncoder.ResolveFormat(intParam, fresh) != PgParameterFormat.Binary)
        {
            throw new InvalidOperationException("Exotic 1D int array did not resolve to Binary format.");
        }

        var encodedIntBin = PgParameterEncoder.Encode(intParam, PgParameterFormat.Binary, fresh);
        var decodedInts = PgBinaryCodec.DecodeArray<int>(PgType.IntegerArray.Oid, encodedIntBin);
        if (decodedInts is null || !decodedInts.AsSpan().SequenceEqual(expectedInts))
        {
            throw new InvalidOperationException($"Exotic 1D int[] (lower={lowerBound}, len={arrLen}) binary round-trip mismatch!");
        }

        _ = PgParameterEncoder.Encode(intParam, PgParameterFormat.Text, fresh);

        // string?[] with non-zero lower bound & embedded nulls
        var strArr = Array.CreateInstance(typeof(string), [arrLen], [lowerBound - 5]);
        var expectedStrs = new string?[arrLen];
        for (var i = 0; i < arrLen; i++)
        {
            var s = ((bytes[(i + 2) % bytes.Length] & 3) == 0)
                ? null
                : string.Create(CultureInfo.InvariantCulture, $"s_{lowerBound}_{i}");
            strArr.SetValue(s, lowerBound - 5 + i);
            expectedStrs[i] = s;
        }

        var strParam = PgParameter.Create(PgType.TextArray, SqlValue.From(strArr));
        var encodedStrBin = PgParameterEncoder.Encode(strParam, PgParameterFormat.Binary, fresh);
        var decodedStrs = PgBinaryCodec.DecodeArray<string?>(PgType.TextArray.Oid, encodedStrBin);
        if (decodedStrs is null || decodedStrs.Length != expectedStrs.Length)
        {
            throw new InvalidOperationException($"Exotic 1D string?[] (lower={lowerBound - 5}, len={arrLen}) binary length mismatch!");
        }

        for (var i = 0; i < expectedStrs.Length; i++)
        {
            if (!string.Equals(decodedStrs[i], expectedStrs[i], StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Exotic 1D string?[] element[{i}] mismatch: '{decodedStrs[i]}' != '{expectedStrs[i]}'.");
            }
        }

        _ = PgParameterEncoder.Encode(strParam, PgParameterFormat.Text, fresh);

        // int?[] with non-zero lower bound
        var nullableIntArr = Array.CreateInstance(typeof(int?), [arrLen], [lowerBound + 7]);
        var expectedNullableInts = new int?[arrLen];
        for (var i = 0; i < arrLen; i++)
        {
            int? v = (bytes[i % bytes.Length] & 1) == 0 ? null : i * 11 - 3;
            nullableIntArr.SetValue(v, lowerBound + 7 + i);
            expectedNullableInts[i] = v;
        }

        var nullableIntParam = PgParameter.Create(PgType.IntegerArray, SqlValue.From(nullableIntArr));
        var encodedNullableBin = PgParameterEncoder.Encode(nullableIntParam, PgParameterFormat.Binary, fresh);
        var decodedNullable = PgBinaryCodec.DecodeArray<int?>(PgType.IntegerArray.Oid, encodedNullableBin);
        if (decodedNullable is null || !decodedNullable.AsSpan().SequenceEqual(expectedNullableInts))
        {
            throw new InvalidOperationException("Exotic 1D int?[] binary round-trip mismatch!");
        }

        // 2D array must be rejected cleanly in binary encoding (NotSupportedException)
        var arr2d = new int[2, 2] { { 1, 2 }, { 3, 4 } };
        var param2d = PgParameter.Create(PgType.IntegerArray, SqlValue.From(arr2d));
        AssertThrows<NotSupportedException>(
            () => _ = PgParameterEncoder.Encode(param2d, PgParameterFormat.Binary, fresh),
            "2D array binary encode");
    }

    private static void ExerciseDecoder<T>(PgRowDecoder decoder, ReadOnlyMemory<byte> row, SqlColumn col)
    {
        try
        {
            _ = decoder.Decode<T>(row, 0, col, copyReadOnlyMemory: false);
        }
        catch (Exception ex) when (ex is InvalidCastException or InvalidDataException or FormatException or OverflowException or NotSupportedException or PgUnsupportedTypeException)
        {
        }

        try
        {
            _ = decoder.DecodeObject(row, 0, col);
        }
        catch (Exception ex) when (ex is InvalidCastException or InvalidDataException or FormatException or OverflowException or NotSupportedException or PgUnsupportedTypeException)
        {
        }

        try
        {
            _ = decoder.DecodeString(row, 0, col);
        }
        catch (Exception ex) when (ex is InvalidCastException or InvalidDataException or FormatException or OverflowException or NotSupportedException or PgUnsupportedTypeException)
        {
        }
    }

    private static void AssertThrows<TException>(Action action, string label)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }

        throw new InvalidOperationException($"INVARIANT VIOLATION: {label} did not throw {typeof(TException).Name}.");
    }

    private sealed class CustomRefBox(string text)
    {
        public string Text { get; } = text;
    }

    private readonly record struct CustomValueStruct(int Value);

    private static PgConnectOptions CreateConnectOptions() => new()
    {
        Host = FastFailUnixDir,
        Port = 5432,
        Username = "fuzzuser",
        Password = "fuzzpassword",
        Database = "fuzzdb",
        ConnectTimeout = TimeSpan.FromMilliseconds(50),
        PipeliningLimit = 4,
    };

    // =========================================================================
    // AmbientTxServerStream (in-memory virtual PG server hooked to virtual Socket)
    // =========================================================================
    private sealed class AmbientTxServerStream : Stream
    {
        private static readonly byte[] s_parseComplete = FuzzHelpers.Frame((byte)'1', []);
        private static readonly byte[] s_bindComplete = FuzzHelpers.Frame((byte)'2', []);
        private static readonly byte[] s_rowDescTextInt = FuzzHelpers.Frame((byte)'T', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 0)));
        private static readonly byte[] s_rowDescTextStr = FuzzHelpers.Frame((byte)'T', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 25, -1, -1, 0)));
        private static readonly byte[] s_cmdBegin = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("BEGIN"));
        private static readonly byte[] s_cmdCommit = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COMMIT"));
        private static readonly byte[] s_cmdRollback = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("ROLLBACK"));
        private static readonly byte[] s_cmdSelect1 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 1"));
        private static readonly byte[] s_cmdUpdate1 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("UPDATE 1"));
        private static readonly byte[] s_copyIn1Col = FuzzHelpers.Frame((byte)'G', [1, 0, 1, 0, 1]);
        private static readonly byte[] s_errConstraint = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C23505\0Mdeferred constraint violation\0\0"));
        private static readonly byte[] s_errSerial = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C40001\0Mserialization failure\0\0"));
        private static readonly byte[] s_errStmt = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C22012\0Mdivision by zero\0\0"));

        private readonly object _gate = new();
        private readonly Socket _socket;
        private readonly int _chunkMode;
        private readonly bool _asyncYield;
        private readonly int _scenario;
        private readonly byte _seed;
        private readonly Queue<byte> _outQueue = new();
        private readonly List<byte> _inBuf = [];
        private TaskCompletionSource _dataAvailable = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource? _delayedStmtReceived;
        private TaskCompletionSource? _delayedStmtRelease;
        private Action? _onBeginEnlistRace;
        private bool _dropOnEnlistCleanup;
        private bool _eof;
        private bool _stallingForAbort;
        private bool _disposed;
        private byte _txStatus = (byte)'I';

        public AmbientTxServerStream(Socket socket, int chunkMode, bool asyncYield, int scenario, byte seed)
        {
            _socket = socket;
            _chunkMode = chunkMode & 7;
            _asyncYield = asyncYield;
            _scenario = scenario;
            _seed = seed;
        }

        public byte TxStatus { get { lock (_gate) return _txStatus; } }
        public bool ForceRollbackTagOnCommit { get; set; }
        public bool ForceDeferredErrorOnCommit { get; set; }
        public bool DropOnNextQuery { get; set; }
        public bool DropAfterCommitReceived { get; set; }
        public bool HangOnRollback { get; set; }

        public void ArmDelayedFailureAndRollbackTag()
        {
            lock (_gate)
            {
                _delayedStmtReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _delayedStmtRelease = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
        }

        public Task WaitForDelayedStatementReceivedAsync()
        {
            lock (_gate)
            {
                return _delayedStmtReceived?.Task ?? Task.CompletedTask;
            }
        }

        public void ReleaseDelayedStatement()
        {
            lock (_gate)
            {
                _delayedStmtRelease?.TrySetResult();
            }
        }

        public void ConfigureEnlistRace(Action onBegin, bool dropOnCleanup)
        {
            lock (_gate)
            {
                _onBeginEnlistRace = onBegin;
                _dropOnEnlistCleanup = dropOnCleanup;
            }
        }

        public void ReleaseAllStalls()
        {
            lock (_gate)
            {
                _eof = true;
                _stallingForAbort = false;
                _delayedStmtReceived?.TrySetResult();
                _delayedStmtRelease?.TrySetResult();
                _dataAvailable.TrySetResult();
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || !_socket.Connected)
                {
                    throw new IOException("Virtual socket closed.");
                }

                if (_outQueue.Count == 0)
                {
                    return 0;
                }

                return DequeueLocked(buffer);
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_asyncYield)
            {
                await Task.Yield();
            }

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Task waitTask;
                bool stalling;
                lock (_gate)
                {
                    if (_disposed || !_socket.Connected)
                    {
                        throw new IOException("Virtual socket aborted.");
                    }

                    if (_outQueue.Count > 0)
                    {
                        return DequeueLocked(buffer.Span);
                    }

                    if (_eof)
                    {
                        return 0;
                    }

                    stalling = _stallingForAbort;
                    waitTask = _dataAvailable.Task;
                }

                if (stalling)
                {
                    // Poll _socket.Connected every 5ms so AbortForAmbientTransaction (_socket.Dispose()) wakes immediately!
                    var delay = Task.Delay(5, cancellationToken);
                    _ = await Task.WhenAny(waitTask, delay).ConfigureAwait(false);
                }
                else
                {
                    await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
            }
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (_disposed || !_socket.Connected)
            {
                throw new IOException("Virtual socket closed on write.");
            }

            Action? pendingCallback = null;
            lock (_gate)
            {
                if (_eof)
                {
                    return;
                }

                foreach (var b in buffer)
                {
                    _inBuf.Add(b);
                }

                pendingCallback = ProcessIncomingLocked();
            }

            pendingCallback?.Invoke();
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_asyncYield)
            {
                await Task.Yield();
            }

            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.Span);
        }

        protected override void Dispose(bool disposing)
        {
            ReleaseAllStalls();
            lock (_gate) { _disposed = true; }
            base.Dispose(disposing);
        }

        private int DequeueLocked(Span<byte> destination)
        {
            var avail = _outQueue.Count;
            var chunk = _chunkMode switch { 0 => avail, 1 => 1, 2 => 3, 3 => 7, _ => Math.Min(avail, 31) };
            var count = Math.Min(Math.Min(destination.Length, avail), chunk);
            for (var i = 0; i < count; i++)
            {
                destination[i] = _outQueue.Dequeue();
            }

            if (_outQueue.Count == 0 && !_eof)
            {
                _dataAvailable = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }

            return count;
        }

        private void EnqueueLocked(ReadOnlySpan<byte> bytes)
        {
            foreach (var b in bytes)
            {
                _outQueue.Enqueue(b);
            }

            _dataAvailable.TrySetResult();
        }

        private Action? ProcessIncomingLocked()
        {
            Action? deferredCallback = null;
            var offset = 0;
            var span = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_inBuf);
            while (!_eof && offset + 5 <= span.Length)
            {
                var type = span[offset];
                var len = BinaryPrimitives.ReadInt32BigEndian(span.Slice(offset + 1, 4));
                if (len < 4 || span.Length - offset < 1 + len)
                {
                    break;
                }

                var payload = span.Slice(offset + 5, len - 4);
                offset += 1 + len;

                switch (type)
                {
                    case (byte)'X':
                        _eof = true;
                        _dataAvailable.TrySetResult();
                        break;

                    case (byte)'Q':
                    {
                        var nul = payload.IndexOf((byte)0);
                        var sql = Encoding.UTF8.GetString(nul >= 0 ? payload[..nul] : payload);
                        var cb = HandleSimpleQueryLocked(sql);
                        if (cb is not null)
                        {
                            deferredCallback = cb;
                        }

                        break;
                    }

                    case (byte)'S': // Sync from extended ExecuteReaderAsync (scenario 5)
                    {
                        if (_scenario == 5)
                        {
                            EnqueueLocked(s_parseComplete);
                            EnqueueLocked(s_bindComplete);
                            EnqueueLocked(s_rowDescTextStr);
                            EnqueueLocked(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload("open_reader_row"u8.ToArray())));
                            // Stall subsequent reads so PgRowReader keeps the barrier held until transport abort!
                            _stallingForAbort = true;
                        }
                        else
                        {
                            EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [_txStatus]));
                        }

                        break;
                    }

                    case (byte)'d':
                        // COPY data frame
                        break;

                    case (byte)'c': // CopyDone
                        EnqueueLocked(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COPY 0")));
                        EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [_txStatus]));
                        break;

                    case (byte)'f': // CopyFail
                        EnqueueLocked(FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C57014\0Mcopy aborted\0\0")));
                        if (_txStatus == (byte)'T')
                        {
                            _txStatus = (byte)'E';
                        }

                        EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [_txStatus]));
                        break;
                }
            }

            if (offset > 0)
            {
                _inBuf.RemoveRange(0, offset);
            }

            return deferredCallback;
        }

        private Action? HandleSimpleQueryLocked(string sql)
        {
            if (sql.StartsWith(ProbePrefix, StringComparison.Ordinal))
            {
                var end = sql.IndexOf("*/", ProbePrefix.Length, StringComparison.Ordinal);
                var valStr = end > 0 ? sql[ProbePrefix.Length..end] : "0";
                EnqueueLocked(s_rowDescTextInt);
                EnqueueLocked(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(Encoding.UTF8.GetBytes(valStr))));
                EnqueueLocked(s_cmdSelect1);
                EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [_txStatus]));
                return null;
            }

            if (DropOnNextQuery)
            {
                DropOnNextQuery = false;
                _eof = true;
                _dataAvailable.TrySetResult();
                return null;
            }

            if (sql.StartsWith("BEGIN", StringComparison.OrdinalIgnoreCase))
            {
                var raceCb = _onBeginEnlistRace;
                var dropCleanup = _dropOnEnlistCleanup;
                _onBeginEnlistRace = null;
                _txStatus = (byte)'T';
                if (raceCb is not null)
                {
                    return () =>
                    {
                        raceCb();
                        lock (_gate)
                        {
                            EnqueueLocked(s_cmdBegin);
                            EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'T']));
                            if (dropCleanup)
                            {
                                _eof = true;
                                _dataAvailable.TrySetResult();
                            }
                        }
                    };
                }

                EnqueueLocked(s_cmdBegin);
                EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'T']));
                return null;
            }

            if (sql.StartsWith("COPY ", StringComparison.OrdinalIgnoreCase))
            {
                EnqueueLocked(s_copyIn1Col);
                _stallingForAbort = true;
                return null;
            }

            if (sql.Equals("COMMIT", StringComparison.OrdinalIgnoreCase))
            {
                if (DropAfterCommitReceived)
                {
                    _eof = true;
                    _dataAvailable.TrySetResult();
                    return null;
                }

                if (ForceDeferredErrorOnCommit)
                {
                    _txStatus = (byte)'I';
                    EnqueueLocked((_seed & 1) == 0 ? s_errConstraint : s_errSerial);
                    EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                    return null;
                }

                if (ForceRollbackTagOnCommit || _txStatus == (byte)'E')
                {
                    _txStatus = (byte)'I';
                    EnqueueLocked(s_cmdRollback);
                    EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                    return null;
                }

                _txStatus = (byte)'I';
                EnqueueLocked(s_cmdCommit);
                EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                return null;
            }

            if (sql.Equals("ROLLBACK", StringComparison.OrdinalIgnoreCase))
            {
                if (HangOnRollback)
                {
                    _stallingForAbort = true;
                    return null;
                }

                _txStatus = (byte)'I';
                EnqueueLocked(s_cmdRollback);
                EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                return null;
            }

            if (sql.Contains("pipe_fail", StringComparison.Ordinal))
            {
                var release = _delayedStmtRelease;
                var received = _delayedStmtReceived;
                if (release is not null && received is not null)
                {
                    received.TrySetResult();
                    _stallingForAbort = true;
                    return () =>
                    {
                        _ = Task.Run(async () =>
                        {
                            await release.Task.ConfigureAwait(false);
                            lock (_gate)
                            {
                                _stallingForAbort = false;
                                if (_txStatus == (byte)'T')
                                {
                                    _txStatus = (byte)'E';
                                }

                                EnqueueLocked(s_errStmt);
                                EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [_txStatus]));
                            }
                        });
                    };
                }
            }

            if (sql.Contains("fail_stmt", StringComparison.Ordinal))
            {
                if (_txStatus == (byte)'T')
                {
                    _txStatus = (byte)'E';
                }

                EnqueueLocked(s_errStmt);
                EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [_txStatus]));
                return null;
            }

            EnqueueLocked(s_cmdUpdate1);
            EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [_txStatus]));
            return null;
        }
    }

    // =========================================================================
    // Persistent Unix Domain Socket Server for PgSubscriber Reconnect Chaos
    // =========================================================================
    private sealed class UnixPgSubscriberServer
    {
        private static readonly Lazy<UnixPgSubscriberServer> s_instance = new(() => new UnixPgSubscriberServer());
        private readonly Socket _listener;
        private SubscriberServerScenario? _activeScenario;

        public static UnixPgSubscriberServer Instance => s_instance.Value;

        public string SocketDir { get; }

        private UnixPgSubscriberServer()
        {
            SocketDir = Path.Combine(
                Path.GetTempPath(),
                string.Create(CultureInfo.InvariantCulture, $"apex-w4-pgsub-{Environment.ProcessId}"));
            Directory.CreateDirectory(SocketDir);
            var sockPath = Path.Combine(SocketDir, ".s.PGSQL.5432");
            if (File.Exists(sockPath))
            {
                try { File.Delete(sockPath); }
                catch { }
            }

            _listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            _listener.Bind(new UnixDomainSocketEndPoint(sockPath));
            _listener.Listen(32);

            _ = Task.Run(AcceptLoopAsync);
        }

        public void SetScenario(SubscriberServerScenario scenario) =>
            Volatile.Write(ref _activeScenario, scenario);

        public void ClearScenario(SubscriberServerScenario scenario) =>
            Interlocked.CompareExchange(ref _activeScenario, null, scenario);

        private async Task AcceptLoopAsync()
        {
            while (true)
            {
                Socket client;
                try
                {
                    client = await _listener.AcceptAsync().ConfigureAwait(false);
                }
                catch
                {
                    break;
                }

                var scenario = Volatile.Read(ref _activeScenario);
                if (scenario is null)
                {
                    try { client.Dispose(); } catch { }
                    continue;
                }

                _ = Task.Run(() => scenario.HandleConnectionAsync(client));
            }
        }
    }

    private sealed class SubscriberServerScenario(byte[] bytes, CancellationToken iterToken)
    {
        private readonly ConcurrentBag<Socket> _sockets = [];
        private readonly byte[] _bytes = bytes;
        private int _connIndex;
        private volatile Socket? _currentClient;
        private int _pushRequested;
        private int _dropRequested;
        private int _fatalRequested;

        public void RequestPushNotification() => Interlocked.Increment(ref _pushRequested);

        public void RequestDropCurrent()
        {
            Interlocked.Increment(ref _dropRequested);
            var cur = _currentClient;
            if (cur is not null)
            {
                try { cur.Shutdown(SocketShutdown.Both); } catch { }
                try { cur.Dispose(); } catch { }
            }
        }

        public void RequestFatalError() => Interlocked.Increment(ref _fatalRequested);

        public void CloseAllServerSockets()
        {
            foreach (var s in _sockets)
            {
                try { s.Dispose(); } catch { }
            }
        }

        public async Task HandleConnectionAsync(Socket client)
        {
            _sockets.Add(client);
            _currentClient = client;
            var idx = Interlocked.Increment(ref _connIndex) - 1;
            var behavior = _bytes[(2 + idx) % _bytes.Length] % 6;

            try
            {
                using (client)
                await using (var stream = new NetworkStream(client, ownsSocket: false))
                {
                    // Behavior 0 (only on reconnect idx > 0): immediate drop before startup!
                    if (behavior == 0 && idx > 0)
                    {
                        return;
                    }

                    // Read StartupMessage
                    var lenBuf = new byte[4];
                    await stream.ReadExactlyAsync(lenBuf, iterToken).ConfigureAwait(false);
                    var startupLen = BinaryPrimitives.ReadInt32BigEndian(lenBuf);
                    if (startupLen < 8 || startupLen > 65536)
                    {
                        return;
                    }

                    var body = new byte[startupLen - 4];
                    await stream.ReadExactlyAsync(body, iterToken).ConfigureAwait(false);

                    // Behavior 1 (reconnect): send FATAL 57P01 during startup -> triggers another retry!
                    if (behavior == 1 && idx > 0)
                    {
                        await stream.WriteAsync(
                            FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mstartup fatal\0\0")),
                            iterToken).ConfigureAwait(false);
                        return;
                    }

                    // Behavior 2 (reconnect): send non-fatal 28P01 -> stops reconnect loop with real PgException!
                    if (behavior == 2 && idx > 0)
                    {
                        await stream.WriteAsync(
                            FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C28P01\0Mauth failed\0\0")),
                            iterToken).ConfigureAwait(false);
                        return;
                    }

                    // Startup complete: AuthOK + BackendKeyData + ReadyForQuery('I')
                    var startupOk = FuzzHelpers.Join(
                        FuzzHelpers.Frame((byte)'R', FuzzHelpers.Int32BE(0)),
                        FuzzHelpers.Frame((byte)'K', FuzzHelpers.Join(FuzzHelpers.Int32BE(500 + idx), FuzzHelpers.Int32BE(999))),
                        FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                    await stream.WriteAsync(startupOk, iterToken).ConfigureAwait(false);

                    // Deliver an initial notification if behavior == 3 or 4
                    if (behavior is 3 or 4)
                    {
                        var note = FuzzHelpers.Frame(
                            (byte)'A',
                            FuzzHelpers.Join(
                                FuzzHelpers.Int32BE(500 + idx),
                                FuzzHelpers.CString("orders"),
                                FuzzHelpers.CString("reconn-msg")));
                        await stream.WriteAsync(note, iterToken).ConfigureAwait(false);
                    }

                    // Serve LISTEN/UNLISTEN queries and process push/fatal/drop triggers.
                    var header = new byte[5];
                    var handledQueries = 0;
                    while (!iterToken.IsCancellationRequested)
                    {
                        if (Interlocked.Exchange(ref _fatalRequested, 0) > 0)
                        {
                            await stream.WriteAsync(
                                FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mmid-sub fatal\0\0")),
                                iterToken).ConfigureAwait(false);
                            return;
                        }

                        if (Interlocked.Exchange(ref _pushRequested, 0) > 0)
                        {
                            var note = FuzzHelpers.Frame(
                                (byte)'A',
                                FuzzHelpers.Join(
                                    FuzzHelpers.Int32BE(500 + idx),
                                    FuzzHelpers.CString("events"),
                                    FuzzHelpers.CString("pushed")));
                            await stream.WriteAsync(note, iterToken).ConfigureAwait(false);
                        }

                        var readTask = stream.ReadAsync(header, iterToken).AsTask();
                        var completed = await Task.WhenAny(readTask, Task.Delay(5, iterToken)).ConfigureAwait(false);
                        if (completed != readTask)
                        {
                            if (behavior == 4 && handledQueries >= 1)
                            {
                                // Drop mid-session to force reconnect!
                                return;
                            }

                            continue;
                        }

                        var n = await readTask.ConfigureAwait(false);
                        if (n == 0)
                        {
                            return;
                        }

                        if (n < 5)
                        {
                            await stream.ReadExactlyAsync(header.AsMemory(n, 5 - n), iterToken).ConfigureAwait(false);
                        }

                        var msgType = header[0];
                        var msgLen = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1, 4));
                        if (msgLen < 4 || msgLen > 65536)
                        {
                            return;
                        }

                        var payloadLen = msgLen - 4;
                        if (payloadLen > 0)
                        {
                            var payload = new byte[payloadLen];
                            await stream.ReadExactlyAsync(payload, iterToken).ConfigureAwait(false);
                        }

                        if (msgType == (byte)'X')
                        {
                            return;
                        }

                        if (msgType == (byte)'Q')
                        {
                            handledQueries++;
                            var resp = FuzzHelpers.Join(
                                FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("LISTEN")),
                                FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                            await stream.WriteAsync(resp, iterToken).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch
            {
            }
        }
    }

    // In-memory initial connection stream for PgSubscriber Mode 1 when testing fast drop -> real reconnect
    private sealed class SubscriberInitialStream(Socket socket, int chunkMode) : Stream
    {
        private readonly object _gate = new();
        private readonly Queue<byte> _outQueue = new();
        private readonly List<byte> _inBuf = [];
        private TaskCompletionSource _dataAvailable = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _eof;
        private bool _disposed;

        public bool IsClosed { get { lock (_gate) return _eof || _disposed || !socket.Connected; } }

        public void PushNotification(string channel, byte seq)
        {
            lock (_gate)
            {
                if (_eof || _disposed) return;
                EnqueueLocked(FuzzHelpers.Frame(
                    (byte)'A',
                    FuzzHelpers.Join(
                        FuzzHelpers.Int32BE(100 + seq),
                        FuzzHelpers.CString(channel),
                        FuzzHelpers.CString("init-note"))));
            }
        }

        public void PushFatalError()
        {
            lock (_gate)
            {
                if (_eof || _disposed) return;
                EnqueueLocked(FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Minit fatal\0\0")));
                _eof = true;
                _dataAvailable.TrySetResult();
            }
        }

        public void TriggerEof()
        {
            lock (_gate)
            {
                _eof = true;
                _dataAvailable.TrySetResult();
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || !socket.Connected) throw new IOException("Closed.");
                if (_outQueue.Count == 0) return 0;
                return DequeueLocked(buffer);
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Task waitTask;
                lock (_gate)
                {
                    if (_disposed || !socket.Connected)
                    {
                        throw new IOException("Initial subscriber stream closed.");
                    }

                    if (_outQueue.Count > 0)
                    {
                        return DequeueLocked(buffer.Span);
                    }

                    if (_eof)
                    {
                        return 0;
                    }

                    waitTask = _dataAvailable.Task;
                }

                await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || !socket.Connected) throw new IOException("Closed.");
                if (_eof) return;
                foreach (var b in buffer) _inBuf.Add(b);
                var span = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_inBuf);
                var offset = 0;
                while (offset + 5 <= span.Length)
                {
                    var type = span[offset];
                    var len = BinaryPrimitives.ReadInt32BigEndian(span.Slice(offset + 1, 4));
                    if (len < 4 || span.Length - offset < 1 + len) break;
                    offset += 1 + len;
                    if (type == (byte)'X')
                    {
                        _eof = true;
                        _dataAvailable.TrySetResult();
                        break;
                    }

                    if (type == (byte)'Q')
                    {
                        EnqueueLocked(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("LISTEN")));
                        EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                    }
                }

                if (offset > 0) _inBuf.RemoveRange(0, offset);
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        protected override void Dispose(bool disposing)
        {
            lock (_gate)
            {
                _disposed = true;
                _eof = true;
                _dataAvailable.TrySetResult();
            }

            base.Dispose(disposing);
        }

        private int DequeueLocked(Span<byte> dest)
        {
            var avail = _outQueue.Count;
            var chunk = (chunkMode & 3) switch { 0 => avail, 1 => 1, 2 => 3, _ => Math.Min(avail, 19) };
            var count = Math.Min(Math.Min(dest.Length, avail), chunk);
            for (var i = 0; i < count; i++) dest[i] = _outQueue.Dequeue();
            if (_outQueue.Count == 0 && !_eof)
            {
                _dataAvailable = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }

            return count;
        }

        private void EnqueueLocked(ReadOnlySpan<byte> bytes)
        {
            foreach (var b in bytes) _outQueue.Enqueue(b);
            _dataAvailable.TrySetResult();
        }
    }

    // =========================================================================
    // CopyFaultServerStream (Mode 2: validates PG frames & injects mid-write faults)
    // =========================================================================
    private sealed class CopyFaultServerStream(
        Socket socket,
        int chunkMode,
        int colCount,
        int writeFaultAt,
        int writeFaultKind) : Stream
    {
        private readonly object _gate = new();
        private readonly List<byte> _recordedAll = [];
        private readonly List<byte> _inBuf = [];
        private readonly Queue<byte> _outQueue = new();
        private int _copyWriteCount;
        private bool _inCopyMode;
        private bool _eof;
        private bool _disposed;

        public bool IsInCopyMode { get { lock (_gate) return _inCopyMode; } }
        public bool SawCopyFail { get; private set; }
        public bool FaultTriggeredDuringCopyData { get; private set; }

        public void ValidateReceivedFrames()
        {
            lock (_gate)
            {
                var span = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_recordedAll);
                var pos = 0;
                while (pos < span.Length)
                {
                    if (pos + 5 > span.Length)
                    {
                        throw new InvalidOperationException(
                            $"COPY WIRE CORRUPTION: truncated 5-byte header at offset {pos}/{span.Length}.");
                    }

                    var type = span[pos];
                    if (type is not ((byte)'Q' or (byte)'d' or (byte)'c' or (byte)'f' or (byte)'X'))
                    {
                        throw new InvalidOperationException(
                            $"COPY WIRE CORRUPTION: invalid frontend frame type 0x{type:X2} at offset {pos}.");
                    }

                    var len = BinaryPrimitives.ReadInt32BigEndian(span.Slice(pos + 1, 4));
                    if (len < 4 || pos + 1 + len > span.Length)
                    {
                        throw new InvalidOperationException(
                            $"COPY WIRE CORRUPTION: invalid frame length {len} for type '{(char)type}' at offset {pos}/{span.Length}.");
                    }

                    pos += 1 + len;
                }
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || !socket.Connected) throw new IOException("Socket closed.");
                if (_outQueue.Count == 0) return 0;
                var avail = _outQueue.Count;
                var chunk = (chunkMode & 3) switch { 0 => avail, 1 => 1, 2 => 3, _ => Math.Min(avail, 17) };
                var count = Math.Min(Math.Min(buffer.Length, avail), chunk);
                for (var i = 0; i < count; i++) buffer[i] = _outQueue.Dequeue();
                return count;
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Task.FromResult(Read(buffer.AsSpan(offset, count)));

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || !socket.Connected) throw new IOException("Socket closed.");
                if (_eof) return;
                foreach (var b in buffer)
                {
                    _recordedAll.Add(b);
                    _inBuf.Add(b);
                }

                ProcessIncomingLocked();
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var isCopyDataFrame = buffer.Length >= 5 && buffer.Span[0] == (byte)'d';
            if (cancellationToken.IsCancellationRequested)
            {
                if (isCopyDataFrame)
                {
                    FaultTriggeredDuringCopyData = true;
                }

                cancellationToken.ThrowIfCancellationRequested();
            }

            // Inject mid-COPY write faults cleanly before recording bytes so we verify PgWireWriter buffer reset & connection invalidation!
            if (isCopyDataFrame && writeFaultAt > 0)
            {
                var n = Interlocked.Increment(ref _copyWriteCount);
                if (n == writeFaultAt)
                {
                    if (writeFaultKind == 0)
                    {
                        FaultTriggeredDuringCopyData = true;
                        throw new IOException("Sync CopyData IO fault.");
                    }

                    if (writeFaultKind == 1)
                    {
                        FaultTriggeredDuringCopyData = true;
                        return FailAsync(new IOException("Async CopyData IO fault."));
                    }

                    if (writeFaultKind == 3)
                    {
                        FaultTriggeredDuringCopyData = true;
                        return FailAsync(new OperationCanceledException("Async CopyData canceled."));
                    }
                }
            }

            Write(buffer.Span);
            return ValueTask.CompletedTask;

            static async ValueTask FailAsync(Exception ex)
            {
                await Task.Yield();
                throw ex;
            }
        }

        protected override void Dispose(bool disposing)
        {
            lock (_gate) { _disposed = true; _eof = true; }
            base.Dispose(disposing);
        }

        private void ProcessIncomingLocked()
        {
            var span = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_inBuf);
            var offset = 0;
            while (!_eof && offset + 5 <= span.Length)
            {
                var type = span[offset];
                var len = BinaryPrimitives.ReadInt32BigEndian(span.Slice(offset + 1, 4));
                if (len < 4 || span.Length - offset < 1 + len) break;
                var payload = span.Slice(offset + 5, len - 4);
                offset += 1 + len;

                switch (type)
                {
                    case (byte)'X':
                        _eof = true;
                        break;

                    case (byte)'Q':
                    {
                        var nul = payload.IndexOf((byte)0);
                        var sql = Encoding.UTF8.GetString(nul >= 0 ? payload[..nul] : payload);
                        if (sql.StartsWith(ProbePrefix, StringComparison.Ordinal))
                        {
                            var end = sql.IndexOf("*/", ProbePrefix.Length, StringComparison.Ordinal);
                            var val = end > 0 ? sql[ProbePrefix.Length..end] : "0";
                            EnqueueLocked(FuzzHelpers.Frame((byte)'T', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 0))));
                            EnqueueLocked(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(Encoding.UTF8.GetBytes(val))));
                            EnqueueLocked(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 1")));
                            EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                        }
                        else if (sql.StartsWith("COPY ", StringComparison.OrdinalIgnoreCase))
                        {
                            _inCopyMode = true;
                            var copyResp = new byte[3 + colCount * 2];
                            copyResp[0] = 1; // binary format
                            BinaryPrimitives.WriteInt16BigEndian(copyResp.AsSpan(1, 2), (short)colCount);
                            for (var c = 0; c < colCount; c++)
                            {
                                BinaryPrimitives.WriteInt16BigEndian(copyResp.AsSpan(3 + c * 2, 2), 1);
                            }

                            EnqueueLocked(FuzzHelpers.Frame((byte)'G', copyResp));
                        }

                        break;
                    }

                    case (byte)'d':
                        break;

                    case (byte)'c': // CopyDone
                        _inCopyMode = false;
                        if (writeFaultKind == 4)
                        {
                            EnqueueLocked(FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C22P02\0Mbad copy data\0\0")));
                            EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                        }
                        else if (writeFaultKind == 5)
                        {
                            EnqueueLocked(FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mfatal copy\0\0")));
                            _eof = true;
                        }
                        else if (writeFaultKind == 6)
                        {
                            _eof = true;
                        }
                        else
                        {
                            EnqueueLocked(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COPY 1")));
                            EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                        }

                        break;

                    case (byte)'f': // CopyFail
                        SawCopyFail = true;
                        _inCopyMode = false;
                        EnqueueLocked(FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C57014\0Mcopy canceled\0\0")));
                        EnqueueLocked(FuzzHelpers.Frame((byte)'Z', [(byte)'I']));
                        break;
                }
            }

            if (offset > 0) _inBuf.RemoveRange(0, offset);
        }

        private void EnqueueLocked(ReadOnlySpan<byte> bytes)
        {
            foreach (var b in bytes) _outQueue.Enqueue(b);
        }
    }
}
