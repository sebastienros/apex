using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class SchedulerChaosTarget
{
    private static readonly TimeSpan s_watchdog = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_cleanupWatchdog = TimeSpan.FromSeconds(1);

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
                RunSchedulerChaosAsync(rest.ToArray()).GetAwaiter().GetResult();
                break;

            case 1:
                RunEventAndLruOracleAsync(rest.ToArray()).GetAwaiter().GetResult();
                break;

            default:
                RunRowPageAndOrdinalOracle(rest);
                break;
        }
    }

    // =========================================================================
    // Mode 0: Direct BoundedOrderedCommandScheduler Adversarial Chaos
    // =========================================================================
    private static async Task RunSchedulerChaosAsync(byte[] bytes)
    {
        if (bytes.Length < 5)
        {
            return;
        }

        var cfg0 = bytes[0];
        var cfg1 = bytes[1];
        var cfg2 = bytes[2];
        var cfg3 = bytes[3];

        var inFlightLimit = 1 + (cfg0 & 3);            // 1..4
        var queueCapacity = 1 + ((cfg0 >> 2) & 3);     // 1..4
        var useFlushBatch = (cfg0 & 16) != 0;
        var useAbortTransport = (cfg0 & 32) != 0;
        var preferStateOverload = (cfg0 & 64) != 0;
        var raceConcurrentDispose = (cfg0 & 128) != 0;

        var closeTimeoutMs = 5 + (cfg1 % 21);          // 5..25ms
        var abortGraceMs = 5 + ((cfg1 >> 4) * 20 / 15); // 5..25ms

        var cmdCount = 4 + (cfg2 % 13);                // 4..16 commands
        var flushMode = (cfg2 >> 4) & 7;               // 0..7
        var waitBeforeClose = (cfg2 & 128) != 0;

        var endAction = cfg3 & 3;                      // 0=Close, 1=StallClose, 2=Fault, 3=Dispose
        var goodbyeMode = (cfg3 >> 2) & 3;
        var producerCount = 1 + ((cfg3 >> 4) & 3);     // 1..4 concurrent producers
        var flushFailAt = 1 + ((cfg3 >> 6) & 3);       // 1..4

        var opBytes = bytes.AsSpan(4);

        var transportAbortedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var abortTransportCalls = 0;
        var disposedCompleted = 0;
        var stalledIgnoringCt = 0;
        var flushCalls = 0;
        var sendSeqCounter = 0;
        var lastFlushedSendSeq = 0;
        var prevRecvSendSeq = 0;

        var sendCalls = new int[cmdCount];
        var recvCalls = new int[cmdCount];
        var wasSent = new int[cmdCount];
        var sendSeq = new int[cmdCount];
        var sendFinishedBeforeFlush = new bool[cmdCount];
        var cmdCts = new CancellationTokenSource?[cmdCount];

        Action? abortCallback = useAbortTransport
            ? () =>
            {
                Interlocked.Increment(ref abortTransportCalls);
                transportAbortedTcs.TrySetResult();
            }
            : null;

        Func<CancellationToken, ValueTask>? flushCallback = useFlushBatch
            ? ct => ExecuteFlushAsync(
                flushMode,
                flushFailAt,
                useAbortTransport,
                transportAbortedTcs.Task,
                ref flushCalls,
                ref stalledIgnoringCt,
                ref sendSeqCounter,
                ref lastFlushedSendSeq,
                ref disposedCompleted,
                ct)
            : null;

        var scheduler = new BoundedOrderedCommandScheduler(
            inFlightLimit,
            queueCapacity,
            isFatal: static ex => ex is IOException,
            flushBatchAsync: flushCallback,
            abortTransport: abortCallback,
            closeTimeout: TimeSpan.FromMilliseconds(closeTimeoutMs),
            abortGracePeriod: TimeSpan.FromMilliseconds(abortGraceMs));

        var commandSpecs = new CommandSpec[cmdCount];
        for (var i = 0; i < cmdCount; i++)
        {
            var b0 = opBytes.Length > 0 ? opBytes[(i * 2) % opBytes.Length] : (byte)(i * 37);
            var b1 = opBytes.Length > 1 ? opBytes[(i * 2 + 1) % opBytes.Length] : (byte)(i * 19 + 3);
            var cancelMode = b1 & 7;
            if (cancelMode >= 3)
            {
                cmdCts[i] = new CancellationTokenSource();
                if (cancelMode == 3)
                {
                    cmdCts[i]!.Cancel();
                }
            }

            commandSpecs[i] = new CommandSpec(
                Id: i,
                ExpectedResult: unchecked(i * 1009 + 7),
                Magic: unchecked((uint)(i * 2654435761u ^ 0xA5A55A5Au)),
                Barrier: (b0 & 1) != 0,
                FlushBatch: (b0 & 2) != 0,
                SendBehavior: (b0 >> 2) & 7,
                RecvBehavior: (b0 >> 5) & 7,
                CancelMode: cancelMode,
                UseStateOverload: preferStateOverload ? (b1 & 8) == 0 : (b1 & 8) != 0,
                TriggerMidFault: endAction == 2 && (b1 & 128) != 0);
        }

        var completions = new Task<int>?[cmdCount];
        var nextCmdIndex = -1;
        var faultTriggered = 0;

        try
        {
            // Launch concurrent producer tasks enqueuing into tiny queueCapacity (1..4).
            var producers = new Task[producerCount];
            for (var p = 0; p < producerCount; p++)
            {
                producers[p] = Task.Run(async () =>
                {
                    while (true)
                    {
                        var id = Interlocked.Increment(ref nextCmdIndex);
                        if (id >= cmdCount)
                        {
                            break;
                        }

                        var spec = commandSpecs[id];
                        var ct = cmdCts[id]?.Token ?? CancellationToken.None;
                        var state = new CmdState(
                            spec,
                            useAbortTransport,
                            useFlushBatch,
                            transportAbortedTcs.Task,
                            cmdCts[id],
                            sendCalls,
                            recvCalls,
                            wasSent,
                            sendSeq,
                            sendFinishedBeforeFlush,
                            () => Volatile.Read(ref disposedCompleted) != 0,
                            () => Interlocked.Increment(ref sendSeqCounter),
                            () => Interlocked.Increment(ref stalledIgnoringCt),
                            () => Volatile.Read(ref lastFlushedSendSeq),
                            seq => VerifyAndAdvanceReceiveOrder(seq, ref prevRecvSendSeq));

                        ValueTask<int> vt = spec.UseStateOverload
                            ? scheduler.ExecuteAsync(
                                state,
                                static (s, token) => s.SendAsync(token),
                                static (s, token) => s.ReceiveAsync(token),
                                barrier: spec.Barrier,
                                cancellationToken: ct,
                                flushBatch: spec.FlushBatch)
                            : scheduler.ExecuteAsync(
                                token => state.SendAsync(token),
                                token => state.ReceiveAsync(token),
                                barrier: spec.Barrier,
                                cancellationToken: ct,
                                flushBatch: spec.FlushBatch);

                        completions[id] = vt.AsTask();

                        // Cancel queued command right after enqueue.
                        if (spec.CancelMode == 4 && cmdCts[id] is { } queuedCts)
                        {
                            await queuedCts.CancelAsync().ConfigureAwait(false);
                        }

                        if (spec.TriggerMidFault && Interlocked.Exchange(ref faultTriggered, 1) == 0)
                        {
                            scheduler.Fault(new IOException("Mid-enqueue chaos Fault()."));
                        }

                        if ((id & 3) == 1)
                        {
                            await Task.Yield();
                        }
                    }
                });
            }

            await Task.WhenAll(producers).WaitAsync(s_watchdog).ConfigureAwait(false);

            // Optionally let some non-stalling work run before close/dispose.
            if (waitBeforeClose && !HasStallingSpec(commandSpecs, useAbortTransport, useFlushBatch, flushMode))
            {
                var firstHalf = Math.Min(cmdCount / 2, completions.Length);
                if (firstHalf > 0)
                {
                    var sample = completions[0];
                    if (sample is not null)
                    {
                        try
                        {
                            _ = await sample.WaitAsync(TimeSpan.FromMilliseconds(15)).ConfigureAwait(false);
                        }
                        catch (Exception ex) when (IsExpectedSchedulerException(ex) || ex is TimeoutException)
                        {
                        }
                    }
                }
            }

            // Execute teardown/end action (racing concurrent DisposeAsync when enabled).
            Task? concurrentDispose = null;
            if (raceConcurrentDispose)
            {
                concurrentDispose = Task.Run(async () =>
                {
                    await Task.Yield();
                    await scheduler.DisposeAsync().ConfigureAwait(false);
                });
            }

            switch (endAction)
            {
                case 0: // CloseAsync with fuzzed goodbye
                case 1: // CloseAsync with stalling goodbye when abortTransport is available
                {
                    var effectiveGoodbyeMode = endAction == 1 ? 3 : goodbyeMode;
                    try
                    {
                        await scheduler.CloseAsync(ct => ExecuteGoodbyeAsync(
                            effectiveGoodbyeMode,
                            useAbortTransport,
                            transportAbortedTcs.Task,
                            ref stalledIgnoringCt,
                            ref disposedCompleted,
                            ct)).AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                    }
                    catch (TimeoutException ex)
                    {
                        throw new InvalidOperationException(
                            $"SCHEDULER DEADLOCK: CloseAsync exceeded 2s watchdog (inFlight={inFlightLimit}, queue={queueCapacity}, abort={useAbortTransport}).",
                            ex);
                    }
                    catch (Exception ex) when (IsExpectedSchedulerException(ex))
                    {
                    }

                    break;
                }

                case 2: // Explicit Fault()
                    scheduler.Fault(new IOException("End-of-storm Fault()."));
                    break;

                default: // Direct DisposeAsync
                    break;
            }

            try
            {
                await scheduler.DisposeAsync().AsTask().WaitAsync(s_watchdog).ConfigureAwait(false);
                if (concurrentDispose is not null)
                {
                    await concurrentDispose.WaitAsync(s_watchdog).ConfigureAwait(false);
                }
            }
            catch (TimeoutException ex)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER DEADLOCK: DisposeAsync exceeded 2s watchdog (inFlight={inFlightLimit}, queue={queueCapacity}, abort={useAbortTransport}, stalled={Volatile.Read(ref stalledIgnoringCt)}).",
                    ex);
            }

            // Once DisposeAsync has returned, NO delegate may ever execute again.
            Volatile.Write(ref disposedCompleted, 1);

            // Double DisposeAsync must be a fast, safe no-op.
            await scheduler.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false);

            // Every single enqueued ValueTask MUST complete cleanly without hanging or result corruption!
            for (var i = 0; i < cmdCount; i++)
            {
                var task = completions[i]
                    ?? throw new InvalidOperationException($"Harness bug: completion[{i}] was null.");
                try
                {
                    var result = await task.WaitAsync(s_watchdog).ConfigureAwait(false);
                    if (result != commandSpecs[i].ExpectedResult)
                    {
                        throw new InvalidOperationException(
                            $"SCHEDULER CORRUPTION: command {i} returned {result}, expected {commandSpecs[i].ExpectedResult} (possible recycled Command<TState,T> corruption!).");
                    }
                }
                catch (TimeoutException ex)
                {
                    throw new InvalidOperationException(
                        $"SCHEDULER HANG: command {i} ValueTask never completed within 2s after DisposeAsync!",
                        ex);
                }
                catch (Exception ex) when (IsExpectedSchedulerException(ex))
                {
                }
            }

            // Strict post-dispose invariants
            if (!scheduler.IsStopped)
            {
                throw new InvalidOperationException("SCHEDULER INVARIANT VIOLATION: IsStopped == false after DisposeAsync.");
            }

            var abortCount = Volatile.Read(ref abortTransportCalls);
            if (abortCount > 1)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER INVARIANT VIOLATION: abortTransport called {abortCount} times (must be at most 1).");
            }

            if (useAbortTransport && Volatile.Read(ref stalledIgnoringCt) > 0 && abortCount != 1)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER INVARIANT VIOLATION: stalled I/O ran ({Volatile.Read(ref stalledIgnoringCt)}) but abortTransport count was {abortCount}.");
            }

            // Executing after DisposeAsync must immediately fail with ObjectDisposedException.
            var rejectedAfterDispose = false;
            try
            {
                _ = await scheduler.ExecuteAsync(
                    static _ => ValueTask.CompletedTask,
                    static _ => ValueTask.FromResult(1)).AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                rejectedAfterDispose = true;
            }

            if (!rejectedAfterDispose)
            {
                throw new InvalidOperationException(
                    "SCHEDULER INVARIANT VIOLATION: ExecuteAsync after DisposeAsync did not throw ObjectDisposedException.");
            }
        }
        finally
        {
            transportAbortedTcs.TrySetResult();
            try
            {
                await scheduler.DisposeAsync().AsTask().WaitAsync(s_cleanupWatchdog).ConfigureAwait(false);
            }
            catch
            {
            }

            foreach (var cts in cmdCts)
            {
                cts?.Dispose();
            }
        }
    }

    private static bool HasStallingSpec(
        CommandSpec[] specs,
        bool useAbortTransport,
        bool useFlushBatch,
        int flushMode)
    {
        if (useFlushBatch && flushMode == 6)
        {
            return true;
        }

        if (!useAbortTransport)
        {
            return false;
        }

        foreach (var s in specs)
        {
            if (s.SendBehavior == 7 || s.RecvBehavior == 7)
            {
                return true;
            }
        }

        return false;
    }

    private static void VerifyAndAdvanceReceiveOrder(int cmdSendSeq, ref int prevRecvSendSeq)
    {
        var previous = Interlocked.Exchange(ref prevRecvSendSeq, cmdSendSeq);
        if (cmdSendSeq <= previous)
        {
            throw new InvalidOperationException(
                $"SCHEDULER FIFO VIOLATION: received sendSeq={cmdSendSeq} after sendSeq={previous}.");
        }
    }

    private static ValueTask ExecuteFlushAsync(
        int flushMode,
        int flushFailAt,
        bool useAbortTransport,
        Task transportAborted,
        ref int flushCalls,
        ref int stalledIgnoringCt,
        ref int sendSeqCounter,
        ref int lastFlushedSendSeq,
        ref int disposedCompleted,
        CancellationToken ct)
    {
        if (Volatile.Read(ref disposedCompleted) != 0)
        {
            throw new InvalidOperationException("SCHEDULER LIFECYCLE VIOLATION: flushBatchAsync invoked after DisposeAsync returned!");
        }

        var call = Interlocked.Increment(ref flushCalls);
        var shouldTrigger = call == flushFailAt;

        switch (flushMode)
        {
            case 0:
                Volatile.Write(ref lastFlushedSendSeq, Volatile.Read(ref sendSeqCounter));
                return ValueTask.CompletedTask;

            case 1:
                Volatile.Write(ref lastFlushedSendSeq, Volatile.Read(ref sendSeqCounter));
                return YieldSuccessAsync();

            case 2 when shouldTrigger:
                // Synchronous fatal failure BEFORE returning — must NOT allow unflushed commands to receive!
                throw new IOException("Sync fatal flush failure.");

            case 3 when shouldTrigger:
                Volatile.Write(ref lastFlushedSendSeq, Volatile.Read(ref sendSeqCounter));
                return FailFlushAsync(new IOException("Async fatal flush failure."));

            case 4 when shouldTrigger:
                throw new FormatException("Sync non-fatal flush failure.");

            case 5 when shouldTrigger:
                Volatile.Write(ref lastFlushedSendSeq, Volatile.Read(ref sendSeqCounter));
                return FailFlushAsync(new FormatException("Async non-fatal flush failure."));

            case 6 when shouldTrigger:
                Volatile.Write(ref lastFlushedSendSeq, Volatile.Read(ref sendSeqCounter));
                if (useAbortTransport)
                {
                    Interlocked.Increment(ref stalledIgnoringCt);
                    return StallUntilAbortedAsync(transportAborted);
                }

                return DelayCancellableAsync(ct);

            default:
                Volatile.Write(ref lastFlushedSendSeq, Volatile.Read(ref sendSeqCounter));
                return DelayBriefSuccessAsync(ct);
        }

        static async ValueTask YieldSuccessAsync() => await Task.Yield();

        static async ValueTask FailFlushAsync(Exception ex)
        {
            await Task.Yield();
            throw ex;
        }

        static async ValueTask StallUntilAbortedAsync(Task aborted)
        {
            await aborted.ConfigureAwait(false);
            throw new IOException("Flush aborted by transport abort.");
        }

        static async ValueTask DelayCancellableAsync(CancellationToken token)
        {
            await Task.Delay(5, token).ConfigureAwait(false);
        }

        static async ValueTask DelayBriefSuccessAsync(CancellationToken token)
        {
            await Task.Delay(1, token).ConfigureAwait(false);
        }
    }

    private static ValueTask ExecuteGoodbyeAsync(
        int goodbyeMode,
        bool useAbortTransport,
        Task transportAborted,
        ref int stalledIgnoringCt,
        ref int disposedCompleted,
        CancellationToken ct)
    {
        if (Volatile.Read(ref disposedCompleted) != 0)
        {
            throw new InvalidOperationException("SCHEDULER LIFECYCLE VIOLATION: goodbye delegate ran after DisposeAsync returned!");
        }

        switch (goodbyeMode)
        {
            case 0:
                return ValueTask.CompletedTask;
            case 1:
                return YieldAsync();
            case 2:
                throw new IOException("Sync goodbye IO failure.");
            default:
                if (useAbortTransport)
                {
                    Interlocked.Increment(ref stalledIgnoringCt);
                    return StallGoodbyeAsync(transportAborted);
                }

                return WaitCancelGoodbyeAsync(ct);
        }

        static async ValueTask YieldAsync() => await Task.Yield();

        static async ValueTask StallGoodbyeAsync(Task aborted)
        {
            await aborted.ConfigureAwait(false);
            throw new IOException("Goodbye aborted by transport abort.");
        }

        static async ValueTask WaitCancelGoodbyeAsync(CancellationToken token)
        {
            await Task.Delay(15, token).ConfigureAwait(false);
        }
    }

    private static bool IsExpectedSchedulerException(Exception ex) =>
        ex is IOException or
            FormatException or
            OperationCanceledException or
            ObjectDisposedException;

    private readonly record struct CommandSpec(
        int Id,
        int ExpectedResult,
        uint Magic,
        bool Barrier,
        bool FlushBatch,
        int SendBehavior,
        int RecvBehavior,
        int CancelMode,
        bool UseStateOverload,
        bool TriggerMidFault);

    private readonly struct CmdState(
        CommandSpec spec,
        bool useAbortTransport,
        bool useFlushBatch,
        Task transportAborted,
        CancellationTokenSource? ownCts,
        int[] sendCalls,
        int[] recvCalls,
        int[] wasSent,
        int[] sendSeq,
        bool[] sendFinishedBeforeFlush,
        Func<bool> isDisposedCompleted,
        Func<int> nextSendSeq,
        Action markStalledIgnoringCt,
        Func<int> getLastFlushedSendSeq,
        Action<int> verifyReceiveOrder)
    {
        public ValueTask SendAsync(CancellationToken ct)
        {
            if (isDisposedCompleted())
            {
                throw new InvalidOperationException("SCHEDULER LIFECYCLE VIOLATION: sendAsync ran after DisposeAsync returned!");
            }

            var expectedMagic = unchecked((uint)(spec.Id * 2654435761u ^ 0xA5A55A5Au));
            if (spec.Magic != expectedMagic)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER STATE CORRUPTION: sendAsync saw magic 0x{spec.Magic:X8} != 0x{expectedMagic:X8} for cmd {spec.Id}.");
            }

            var calls = Interlocked.Increment(ref sendCalls[spec.Id]);
            if (calls != 1)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER INVARIANT VIOLATION: sendAsync called {calls} times for cmd {spec.Id}.");
            }

            if (spec.CancelMode == 5 && ownCts is not null)
            {
                ownCts.Cancel();
            }

            switch (spec.SendBehavior)
            {
                case 0:
                    ct.ThrowIfCancellationRequested();
                    MarkSent();
                    return ValueTask.CompletedTask;

                case 1:
                    return SendYieldAsync(this, ct);

                case 2:
                    throw new FormatException("Sync non-fatal send error.");

                case 3:
                    return SendAsyncFault(new FormatException("Async non-fatal send error."));

                case 4:
                    throw new IOException("Sync fatal send error.");

                case 5:
                    return SendAsyncFault(new IOException("Async fatal send error."));

                case 6:
                    return SendDelayAsync(this, ct);

                default:
                    if (useAbortTransport)
                    {
                        markStalledIgnoringCt();
                        return SendStallAsync(transportAborted);
                    }

                    return SendDelayAsync(this, ct);
            }
        }

        public ValueTask<int> ReceiveAsync(CancellationToken ct)
        {
            if (isDisposedCompleted())
            {
                throw new InvalidOperationException("SCHEDULER LIFECYCLE VIOLATION: receiveAsync ran after DisposeAsync returned!");
            }

            var expectedMagic = unchecked((uint)(spec.Id * 2654435761u ^ 0xA5A55A5Au));
            if (spec.Magic != expectedMagic)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER STATE CORRUPTION: receiveAsync saw magic 0x{spec.Magic:X8} != 0x{expectedMagic:X8} for cmd {spec.Id}.");
            }

            var calls = Interlocked.Increment(ref recvCalls[spec.Id]);
            if (calls != 1)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER INVARIANT VIOLATION: receiveAsync called {calls} times for cmd {spec.Id}.");
            }

            if (Volatile.Read(ref wasSent[spec.Id]) != 1)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER INVARIANT VIOLATION: receiveAsync called for unsent cmd {spec.Id}!");
            }

            var mySeq = Volatile.Read(ref sendSeq[spec.Id]);
            verifyReceiveOrder(mySeq);

            if (useFlushBatch && spec.FlushBatch && getLastFlushedSendSeq() < mySeq)
            {
                throw new InvalidOperationException(
                    $"SCHEDULER FLUSH ORDER VIOLATION: cmd {spec.Id} (sendSeq={mySeq}, flushBatch=true) entered receiveAsync while lastFlushedSendSeq={getLastFlushedSendSeq()}.");
            }

            if (spec.CancelMode == 6 && ownCts is not null)
            {
                ownCts.Cancel();
            }

            switch (spec.RecvBehavior)
            {
                case 0:
                    ct.ThrowIfCancellationRequested();
                    return ValueTask.FromResult(spec.ExpectedResult);

                case 1:
                    return RecvYieldAsync(spec.ExpectedResult, ct);

                case 2:
                    throw new FormatException("Sync non-fatal receive error.");

                case 3:
                    return RecvAsyncFault(new FormatException("Async non-fatal receive error."));

                case 4:
                    throw new IOException("Sync fatal receive error.");

                case 5:
                    return RecvAsyncFault(new IOException("Async fatal receive error."));

                case 6:
                    return RecvDelayAsync(spec.ExpectedResult, ct);

                default:
                    if (useAbortTransport)
                    {
                        markStalledIgnoringCt();
                        return RecvStallAsync(transportAborted);
                    }

                    return RecvDelayAsync(spec.ExpectedResult, ct);
            }
        }

        private void MarkSent()
        {
            var seq = nextSendSeq();
            Volatile.Write(ref sendSeq[spec.Id], seq);
            Volatile.Write(ref wasSent[spec.Id], 1);
            sendFinishedBeforeFlush[spec.Id] = spec.FlushBatch;
        }

        private static async ValueTask SendYieldAsync(CmdState self, CancellationToken ct)
        {
            await Task.Yield();
            ct.ThrowIfCancellationRequested();
            self.MarkSent();
        }

        private static async ValueTask SendDelayAsync(CmdState self, CancellationToken ct)
        {
            await Task.Delay(2, ct).ConfigureAwait(false);
            self.MarkSent();
        }

        private static async ValueTask SendAsyncFault(Exception ex)
        {
            await Task.Yield();
            throw ex;
        }

        private static async ValueTask SendStallAsync(Task aborted)
        {
            await aborted.ConfigureAwait(false);
            throw new IOException("Send aborted by transport abort.");
        }

        private static async ValueTask<int> RecvYieldAsync(int result, CancellationToken ct)
        {
            await Task.Yield();
            ct.ThrowIfCancellationRequested();
            return result;
        }

        private static async ValueTask<int> RecvDelayAsync(int result, CancellationToken ct)
        {
            await Task.Delay(2, ct).ConfigureAwait(false);
            return result;
        }

        private static async ValueTask<int> RecvAsyncFault(Exception ex)
        {
            await Task.Yield();
            throw ex;
        }

        private static async ValueTask<int> RecvStallAsync(Task aborted)
        {
            await aborted.ConfigureAwait(false);
            throw new IOException("Receive aborted by transport abort.");
        }
    }

    // =========================================================================
    // Mode 1: AsyncAutoResetEvent & LruCache<TKey, TValue> Differential Oracle
    // =========================================================================
    private static async Task RunEventAndLruOracleAsync(byte[] bytes)
    {
        if (bytes.Length < 3)
        {
            return;
        }

        RunLruCacheOracle(bytes);
        await RunAsyncAutoResetEventStressAsync(bytes).WaitAsync(s_watchdog).ConfigureAwait(false);
    }

    private static void RunLruCacheOracle(byte[] bytes)
    {
        var cfg = bytes[0];
        var capacity = 1 + (cfg & 7); // 1..8
        var useModComparer = (cfg & 8) != 0;
        IEqualityComparer<int> comparer = useModComparer
            ? ModuloIntComparer.Instance
            : EqualityComparer<int>.Default;

        // Validate capacity bounds guard.
        var threwZero = false;
        try { _ = new LruCache<int, string>(0); }
        catch (ArgumentOutOfRangeException) { threwZero = true; }
        if (!threwZero)
        {
            throw new InvalidOperationException("LruCache(0) did not throw ArgumentOutOfRangeException.");
        }

        var cache = new LruCache<int, string>(capacity, comparer);
        var oracle = new LinkedList<(int Key, string Value)>();

        for (var i = 1; i < bytes.Length; i++)
        {
            var b = bytes[i];
            var op = b & 3;
            var rawKey = ((b >> 2) & 15) + (useModComparer ? ((b & 64) != 0 ? 100 : 0) : 0);
            var val = string.Create(CultureInfo.InvariantCulture, $"v{i}_{rawKey}");

            switch (op)
            {
                case 0: // Add
                {
                    var gotEvictedFlag = cache.Add(rawKey, val, out var gotEvicted);
                    var (expEvictedFlag, expEvicted) = OracleAdd(oracle, capacity, comparer, rawKey, val);
                    if (gotEvictedFlag != expEvictedFlag ||
                        !string.Equals(gotEvicted, expEvicted, StringComparison.Ordinal) ||
                        cache.Count != oracle.Count)
                    {
                        throw new InvalidOperationException(
                            $"LRU ORACLE MISMATCH on Add(cap={capacity}, key={rawKey}): got=({gotEvictedFlag}, '{gotEvicted}', cnt={cache.Count}), exp=({expEvictedFlag}, '{expEvicted}', cnt={oracle.Count}).");
                    }

                    break;
                }

                case 1: // TryGet
                {
                    var gotFound = cache.TryGet(rawKey, out var gotVal);
                    var (expFound, expVal) = OracleTryGet(oracle, comparer, rawKey);
                    if (gotFound != expFound ||
                        !string.Equals(gotVal, expVal, StringComparison.Ordinal) ||
                        cache.Count != oracle.Count)
                    {
                        throw new InvalidOperationException(
                            $"LRU ORACLE MISMATCH on TryGet(cap={capacity}, key={rawKey}): got=({gotFound}, '{gotVal}'), exp=({expFound}, '{expVal}').");
                    }

                    break;
                }

                case 2: // Remove
                {
                    var gotRemoved = cache.Remove(rawKey, out var gotVal);
                    var (expRemoved, expVal) = OracleRemove(oracle, comparer, rawKey);
                    if (gotRemoved != expRemoved ||
                        !string.Equals(gotVal, expVal, StringComparison.Ordinal) ||
                        cache.Count != oracle.Count)
                    {
                        throw new InvalidOperationException(
                            $"LRU ORACLE MISMATCH on Remove(cap={capacity}, key={rawKey}): got=({gotRemoved}, '{gotVal}', cnt={cache.Count}), exp=({expRemoved}, '{expVal}', cnt={oracle.Count}).");
                    }

                    break;
                }

                default: // DrainValues (1/4) or Add duplicate/update (3/4)
                {
                    if ((b & 12) == 12)
                    {
                        var drained = cache.DrainValues();
                        var expected = OracleDrain(oracle);
                        AssertSequenceEqual(drained, expected, $"DrainValues(cap={capacity}, step={i})");
                        if (cache.Count != 0)
                        {
                            throw new InvalidOperationException($"LRU ORACLE MISMATCH: Count={cache.Count} after DrainValues.");
                        }
                    }
                    else
                    {
                        var gotEvictedFlag = cache.Add(rawKey, val, out var gotEvicted);
                        var (expEvictedFlag, expEvicted) = OracleAdd(oracle, capacity, comparer, rawKey, val);
                        if (gotEvictedFlag != expEvictedFlag ||
                            !string.Equals(gotEvicted, expEvicted, StringComparison.Ordinal) ||
                            cache.Count != oracle.Count)
                        {
                            throw new InvalidOperationException(
                                $"LRU ORACLE MISMATCH on Add2(cap={capacity}, key={rawKey}): got=({gotEvictedFlag}, '{gotEvicted}'), exp=({expEvictedFlag}, '{expEvicted}').");
                        }
                    }

                    break;
                }
            }
        }

        // Final full drain check proves exact MRU->LRU ordering!
        var finalDrained = cache.DrainValues();
        var finalExpected = OracleDrain(oracle);
        AssertSequenceEqual(finalDrained, finalExpected, $"FinalDrainValues(cap={capacity})");
        if (cache.Count != 0)
        {
            throw new InvalidOperationException($"LRU ORACLE MISMATCH: Count={cache.Count} after final DrainValues.");
        }
    }

    private static (bool Evicted, string? Value) OracleAdd(
        LinkedList<(int Key, string Value)> oracle,
        int capacity,
        IEqualityComparer<int> comparer,
        int key,
        string value)
    {
        for (var node = oracle.First; node is not null; node = node.Next)
        {
            if (comparer.Equals(node.Value.Key, key))
            {
                oracle.Remove(node);
                oracle.AddFirst((key, value));
                return (false, null);
            }
        }

        if (oracle.Count < capacity)
        {
            oracle.AddFirst((key, value));
            return (false, null);
        }

        var victim = oracle.Last!;
        var evictedValue = victim.Value.Value;
        oracle.RemoveLast();
        oracle.AddFirst((key, value));
        return (true, evictedValue);
    }

    private static (bool Found, string? Value) OracleTryGet(
        LinkedList<(int Key, string Value)> oracle,
        IEqualityComparer<int> comparer,
        int key)
    {
        for (var node = oracle.First; node is not null; node = node.Next)
        {
            if (comparer.Equals(node.Value.Key, key))
            {
                var entry = node.Value;
                oracle.Remove(node);
                oracle.AddFirst(entry);
                return (true, entry.Value);
            }
        }

        return (false, null);
    }

    private static (bool Removed, string? Value) OracleRemove(
        LinkedList<(int Key, string Value)> oracle,
        IEqualityComparer<int> comparer,
        int key)
    {
        for (var node = oracle.First; node is not null; node = node.Next)
        {
            if (comparer.Equals(node.Value.Key, key))
            {
                var val = node.Value.Value;
                oracle.Remove(node);
                return (true, val);
            }
        }

        return (false, null);
    }

    private static string[] OracleDrain(LinkedList<(int Key, string Value)> oracle)
    {
        var arr = new string[oracle.Count];
        var idx = 0;
        foreach (var entry in oracle)
        {
            arr[idx++] = entry.Value;
        }

        oracle.Clear();
        return arr;
    }

    private static void AssertSequenceEqual(string[] actual, string[] expected, string context)
    {
        if (actual.Length != expected.Length)
        {
            throw new InvalidOperationException(
                $"LRU ORACLE MISMATCH ({context}): length actual={actual.Length}, expected={expected.Length}.");
        }

        for (var i = 0; i < actual.Length; i++)
        {
            if (!string.Equals(actual[i], expected[i], StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"LRU ORACLE MISMATCH ({context}) at [{i}]: actual='{actual[i]}', expected='{expected[i]}'.");
            }
        }
    }

    private sealed class ModuloIntComparer : IEqualityComparer<int>
    {
        public static ModuloIntComparer Instance { get; } = new();
        public bool Equals(int x, int y) => (x & 7) == (y & 7);
        public int GetHashCode(int obj) => obj & 7;
    }

    private static async Task RunAsyncAutoResetEventStressAsync(byte[] bytes)
    {
        var cfg = bytes[0];
        var initialSignaled = (cfg & 16) != 0;
        var ev = new AsyncAutoResetEvent(initialSignaled);

        // If initially signaled, first WaitAsync must complete synchronously.
        if (initialSignaled)
        {
            var initialWait = ev.WaitAsync();
            if (!initialWait.IsCompletedSuccessfully)
            {
                throw new InvalidOperationException("AsyncAutoResetEvent(signaled: true) did not complete first WaitAsync synchronously.");
            }

            await initialWait.ConfigureAwait(false);
        }

        // Verify single-waiter enforcement.
        var parked = ev.WaitAsync();
        var rejectedSecond = false;
        try
        {
            await ev.WaitAsync().ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            rejectedSecond = true;
        }

        if (!rejectedSecond)
        {
            throw new InvalidOperationException("AsyncAutoResetEvent allowed two concurrent waiters!");
        }

        ev.Set(runContinuationInline: (cfg & 32) != 0);
        await parked.ConfigureAwait(false);

        // Verify re-entrant WaitAsync inside an inline continuation (runContinuationInline: true).
        var reenteredCount = 0;
        ValueTask secondReenterWait = default;
        var firstWait = ev.WaitAsync();
        var awaiter = firstWait.ConfigureAwait(false).GetAwaiter();
        awaiter.OnCompleted(() =>
        {
            Interlocked.Increment(ref reenteredCount);
            secondReenterWait = ev.WaitAsync();
        });
        ev.Set(runContinuationInline: true);
        if (Volatile.Read(ref reenteredCount) != 1)
        {
            throw new InvalidOperationException("AsyncAutoResetEvent.Set(runContinuationInline: true) did not run continuation inline.");
        }

        ev.Set(runContinuationInline: (cfg & 64) != 0);
        await secondReenterWait.ConfigureAwait(false);

        // Concurrent producer/consumer stress with coalescing bursts and mixed inline/async Set.
        var rounds = 8 + (bytes.Length % 25); // 8..32 rounds
        var done = 0;
        var consumed = 0;
        var produced = 0;

        var consumer = Task.Run(async () =>
        {
            while (true)
            {
                await ev.WaitAsync().ConfigureAwait(false);
                var c = Interlocked.Increment(ref consumed);
                if (Volatile.Read(ref done) != 0 && c >= Volatile.Read(ref produced))
                {
                    break;
                }

                if ((c & 3) == 0)
                {
                    await Task.Yield();
                }

                if (Volatile.Read(ref done) != 0)
                {
                    break;
                }
            }
        });

        var producer = Task.Run(async () =>
        {
            for (var r = 0; r < rounds; r++)
            {
                var b = bytes[r % bytes.Length];
                var inline = (b & 1) != 0;
                var burst = 1 + ((b >> 1) & 3); // 1..4 coalesced Set calls
                Interlocked.Increment(ref produced);
                for (var k = 0; k < burst; k++)
                {
                    ev.Set(runContinuationInline: inline && k == 0);
                }

                if ((b & 8) != 0)
                {
                    await Task.Yield();
                }
            }

            Volatile.Write(ref done, 1);
            ev.Set(runContinuationInline: false);
        });

        await Task.WhenAll(producer, consumer).ConfigureAwait(false);
    }

    // =========================================================================
    // Mode 2: SqlRowPageCollectionBuilder / SqlRowPageBuilder / SqlRowSet /
    //         SqlColumnOrdinalMap Differential Oracle
    // =========================================================================
    private static void RunRowPageAndOrdinalOracle(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 3)
        {
            return;
        }

        RunSqlColumnOrdinalMapOracle(bytes);
        RunRowPageCollectionOracle(bytes);
    }

    private static void RunSqlColumnOrdinalMapOracle(ReadOnlySpan<byte> bytes)
    {
        var colCount = bytes[0] % 13; // 0..12
        var cols = new SqlColumn[colCount];
        var probeNames = new List<string?> { null, string.Empty, "id", "ID", "Id", "dup", "missing" };

        for (var i = 0; i < colCount; i++)
        {
            var sel = bytes[(1 + i) % bytes.Length];
            switch (sel % 9)
            {
                case 0:
                    cols[i] = default; // Name == null!
                    break;
                case 1:
                    cols[i] = new SqlColumn(string.Empty, 25, -1, -1, SqlDataFormat.Text);
                    break;
                case 2:
                    cols[i] = new SqlColumn("id", 23, 4, -1, SqlDataFormat.Binary);
                    break;
                case 3:
                    cols[i] = new SqlColumn("ID", 23, 4, -1, SqlDataFormat.Binary);
                    break;
                case 4:
                    cols[i] = new SqlColumn("Id", 23, 4, -1, SqlDataFormat.Text);
                    break;
                case 5:
                    cols[i] = new SqlColumn("dup", 25, -1, -1, SqlDataFormat.Text);
                    break;
                case 6:
                    cols[i] = new SqlColumn("col_" + (sel >> 4).ToString(CultureInfo.InvariantCulture), 25, -1, -1, SqlDataFormat.Text);
                    probeNames.Add(cols[i].Name);
                    break;
                case 7:
                {
                    var sliceStart = Math.Min(bytes.Length - 1, (1 + i) % bytes.Length);
                    var sliceLen = Math.Min(bytes.Length - sliceStart, 1 + (sel & 7));
                    var fuzzName = Encoding.UTF8.GetString(bytes.Slice(sliceStart, sliceLen));
                    cols[i] = new SqlColumn(fuzzName, 25, -1, -1, SqlDataFormat.Text);
                    probeNames.Add(fuzzName);
                    break;
                }
                default:
                    cols[i] = new SqlColumn("é_col", 25, -1, -1, SqlDataFormat.Text);
                    probeNames.Add("é_col");
                    break;
            }
        }

        IReadOnlyList<SqlColumn> listCols = new List<SqlColumn>(cols);
        var mapFromArray = new SqlColumnOrdinalMap(cols);
        var mapFromList = new SqlColumnOrdinalMap(listCols);
        var cachedFromArray = SqlColumnOrdinalMapCache.GetOrAdd(cols);
        var cachedFromList = SqlColumnOrdinalMapCache.GetOrAdd(listCols);

        if (!mapFromArray.Matches(cols) || !mapFromArray.Matches(listCols) ||
            !mapFromList.Matches(cols) || !mapFromList.Matches(listCols) ||
            !cachedFromArray.Matches(cols) || !cachedFromList.Matches(listCols))
        {
            throw new InvalidOperationException("SqlColumnOrdinalMap.Matches failed on identical columns.");
        }

        // Verify null vs empty name distinction and case-sensitivity mismatch.
        if (colCount > 0)
        {
            var mutated = (SqlColumn[])cols.Clone();
            mutated[0] = cols[0].Name is null
                ? new SqlColumn(string.Empty, 25, -1, -1, SqlDataFormat.Text)
                : new SqlColumn(cols[0].Name + "X", 25, -1, -1, SqlDataFormat.Text);
            if (mapFromArray.Matches(mutated) || mapFromList.Matches(mutated))
            {
                throw new InvalidOperationException("SqlColumnOrdinalMap.Matches falsely returned true on mutated columns.");
            }
        }

        // Differential check every probe name against linear scan (first ordinal, Ordinal comparison).
        foreach (var probe in probeNames)
        {
            var expFound = false;
            var expOrd = -1;
            if (probe is not null)
            {
                for (var i = 0; i < cols.Length; i++)
                {
                    if (string.Equals(cols[i].Name, probe, StringComparison.Ordinal))
                    {
                        expFound = true;
                        expOrd = i;
                        break;
                    }
                }
            }

            foreach (var map in new[] { mapFromArray, mapFromList, cachedFromArray, cachedFromList })
            {
                var gotFound = map.TryGetValue(probe, out var gotOrd);
                if (gotFound != expFound || (gotFound && gotOrd != expOrd))
                {
                    throw new InvalidOperationException(
                        $"SqlColumnOrdinalMap ORACLE MISMATCH for '{probe ?? "<null>"}': got=({gotFound},{gotOrd}), exp=({expFound},{expOrd}).");
                }
            }
        }
    }

    private static void RunRowPageCollectionOracle(ReadOnlySpan<byte> bytes)
    {
        var cfg = bytes[0];
        var retainScratch = (cfg & 1) != 0;
        var cycles = 1 + ((cfg >> 1) & 3); // 1..4 cycles
        var decoder = RawEchoRowDecoder.Instance;
        SqlColumn[] columns = [new("raw", 17, -1, -1, SqlDataFormat.Binary)];
        var context = SqlRowContext.Create(columns, decoder);

        var builder = new SqlRowPageCollectionBuilder(decoder, retainScratchOnReset: retainScratch);
        var priorResults = new List<(SqlRowSet RowSet, List<byte[]> Oracle)>(cycles);

        // Validate ComputeNextCapacity edge invariants.
        if (SqlRowPageBuilder.ComputeNextCapacity(Array.MaxLength, Array.MaxLength) != Array.MaxLength)
        {
            throw new InvalidOperationException("SqlRowPageBuilder.ComputeNextCapacity failed at Array.MaxLength.");
        }

        var cursor = 1;
        for (var cycle = 0; cycle < cycles; cycle++)
        {
            var oracle = new List<byte[]>();
            var pageBuilder = new SqlRowPageBuilder(
                decoder,
                rowCapacity: 1 + (NextByte(bytes, ref cursor) & 3),
                byteCapacity: (NextByte(bytes, ref cursor) & 7) switch { 0 => 0, 1 => 1, 2 => 8, _ => 32 });

            var opSteps = 1 + (NextByte(bytes, ref cursor) % 16); // 1..16 steps
            var totalBytesInCycle = 0;
            const int MaxCycleBytes = 512 * 1024;
            var usePageBuilder = true;

            for (var s = 0; s < opSteps && totalBytesInCycle < MaxCycleBytes; s++)
            {
                var opByte = NextByte(bytes, ref cursor);
                var opKind = opByte % 11;

                switch (opKind)
                {
                    case 0: // 0-byte empty row via Add
                        AddRow(builder, pageBuilder, usePageBuilder, oracle, [], ref totalBytesInCycle);
                        break;

                    case 1: // Small row (1..32 bytes) via Add
                    {
                        var len = 1 + (NextByte(bytes, ref cursor) & 31);
                        var row = MakeDeterministicRow(len, (byte)(s + cycle * 31), NextByte(bytes, ref cursor));
                        AddRow(builder, pageBuilder, usePageBuilder, oracle, row, ref totalBytesInCycle);
                        break;
                    }

                    case 2: // GetScratchSpan + AdvanceScratch (with exact or smaller actualLen)
                    {
                        var minLen = NextByte(bytes, ref cursor) switch
                        {
                            0 => 0,
                            < 64 => 1 + (opByte & 63),
                            < 180 => 1024 + (opByte * 16),
                            < 230 => 32767, // DedicatedPageBytes - 1!
                            _ => 32768,     // >= DedicatedPageBytes -> returns default!
                        };

                        if (totalBytesInCycle + minLen > MaxCycleBytes)
                        {
                            minLen = Math.Min(minLen, 64);
                        }

                        var span = builder.GetScratchSpan(minLen);
                        if (minLen >= 32768)
                        {
                            if (!span.IsEmpty)
                            {
                                throw new InvalidOperationException(
                                    $"GetScratchSpan({minLen}) returned non-empty span of length {span.Length} (>= DedicatedPageBytes).");
                            }

                            // Fallback to Add for oversized row
                            var oversized = MakeDeterministicRow(minLen, (byte)s, opByte);
                            AddRow(builder, pageBuilder, usePageBuilder, oracle, oversized, ref totalBytesInCycle);
                        }
                        else if (minLen > 0 && span.Length < minLen)
                        {
                            throw new InvalidOperationException(
                                $"GetScratchSpan({minLen}) returned span too short ({span.Length}).");
                        }
                        else
                        {
                            var actualLen = minLen == 0 ? 0 : ((opByte & 128) != 0 ? minLen : Math.Max(0, minLen - (opByte & 7)));
                            var row = MakeDeterministicRow(actualLen, (byte)(s + 7), opByte);
                            row.CopyTo(span);
                            builder.AdvanceScratch(actualLen);
                            if (usePageBuilder)
                            {
                                pageBuilder.Add(row);
                            }

                            oracle.Add(row);
                            totalBytesInCycle += actualLen;
                        }

                        break;
                    }

                    case 3: // Bulk uniform burst crossing 256-row page boundary (255, 256, or 257 tiny rows!)
                    {
                        if (oracle.Count > 600)
                        {
                            break;
                        }

                        var burstCount = (opByte & 3) switch { 0 => 255, 1 => 256, 2 => 257, _ => 32 };
                        var useScratchInBurst = (opByte & 4) != 0;
                        for (var k = 0; k < burstCount; k++)
                        {
                            var row = new byte[4];
                            row[0] = (byte)(k & 0xFF);
                            row[1] = (byte)((k >> 8) & 0xFF);
                            row[2] = (byte)cycle;
                            row[3] = (byte)s;
                            if (useScratchInBurst && (k & 1) == 0)
                            {
                                var sp = builder.GetScratchSpan(4);
                                row.CopyTo(sp);
                                builder.AdvanceScratch(4);
                                if (usePageBuilder)
                                {
                                    pageBuilder.Add(row);
                                }

                                oracle.Add(row);
                                totalBytesInCycle += 4;
                            }
                            else
                            {
                                AddRow(builder, pageBuilder, usePageBuilder, oracle, row, ref totalBytesInCycle);
                            }
                        }

                        break;
                    }

                    case 4: // Medium row crossing 64 KiB byte boundary (16384..32767 bytes)
                    {
                        var len = (opByte & 3) switch { 0 => 16384, 1 => 24576, 2 => 32766, _ => 32767 };
                        if (totalBytesInCycle + len <= MaxCycleBytes)
                        {
                            usePageBuilder = false;
                            var row = MakeDeterministicRow(len, (byte)s, opByte);
                            AddRow(builder, pageBuilder, false, oracle, row, ref totalBytesInCycle);
                        }

                        break;
                    }

                    case 5: // Oversized row >= DedicatedPageBytes (32768, 32769, 65536, 65537)
                    {
                        var len = (opByte & 3) switch { 0 => 32768, 1 => 32769, 2 => 65536, _ => 65537 };
                        if (totalBytesInCycle + len <= MaxCycleBytes)
                        {
                            usePageBuilder = false;
                            var row = MakeDeterministicRow(len, (byte)s, opByte);
                            AddRow(builder, pageBuilder, false, oracle, row, ref totalBytesInCycle);
                        }

                        break;
                    }

                    case 6: // Exact 64 KiB boundary pack (two 32767-byte rows + 2-byte row -> exact 65536!)
                    {
                        if (totalBytesInCycle + 65540 <= MaxCycleBytes)
                        {
                            usePageBuilder = false;
                            AddRow(builder, pageBuilder, false, oracle, MakeDeterministicRow(32767, 1, opByte), ref totalBytesInCycle);
                            AddRow(builder, pageBuilder, false, oracle, MakeDeterministicRow(32767, 2, opByte), ref totalBytesInCycle);
                            AddRow(builder, pageBuilder, false, oracle, MakeDeterministicRow(2, 3, opByte), ref totalBytesInCycle);
                            AddRow(builder, pageBuilder, false, oracle, MakeDeterministicRow(1, 4, opByte), ref totalBytesInCycle);
                        }

                        break;
                    }

                    case 7: // Mid-cycle Reset() or Release() before build!
                    {
                        if ((opByte & 1) == 0)
                        {
                            builder.Reset();
                        }
                        else
                        {
                            builder.Release();
                        }

                        if (builder.Count != 0)
                        {
                            throw new InvalidOperationException($"Builder.Count={builder.Count} after mid-cycle reset/release.");
                        }

                        oracle.Clear();
                        pageBuilder = new SqlRowPageBuilder(decoder, 2, 16);
                        usePageBuilder = true;
                        totalBytesInCycle = 0;
                        break;
                    }

                    default: // Fuzz-sized row 0..512 bytes
                    {
                        var len = (NextByte(bytes, ref cursor) << 1) | (opByte & 1);
                        var row = MakeDeterministicRow(len, (byte)s, opByte);
                        AddRow(builder, pageBuilder, usePageBuilder, oracle, row, ref totalBytesInCycle);
                        break;
                    }
                }

                if (builder.Count != oracle.Count)
                {
                    throw new InvalidOperationException(
                        $"SqlRowPageCollectionBuilder.Count={builder.Count} != oracle.Count={oracle.Count}.");
                }
            }

            // Build either via BuildRowSet or Build(columns)
            var useBuildArray = (NextByte(bytes, ref cursor) & 3) == 0;
            if (useBuildArray)
            {
                var builtArray = builder.Build(columns);
                var builtArrayAgain = builder.Build(columns);
                if (!ReferenceEquals(builtArray, builtArrayAgain))
                {
                    throw new InvalidOperationException("SqlRowPageCollectionBuilder.Build(columns) was not idempotent.");
                }

                VerifyRowsArrayAgainstOracle(builtArray, oracle, $"Cycle{cycle}.Build");

                // Verify Add/GetScratchSpan after Build throw InvalidOperationException.
                AssertAlreadyBuiltThrows(() => builder.Add([1]), "Add after Build");
                AssertAlreadyBuiltThrows(() => _ = builder.GetScratchSpan(1), "GetScratchSpan after Build");
            }
            else
            {
                var tag = oracle.Count == 0 && (cycle & 1) == 0 ? string.Empty : "SELECT";
                var ctx = oracle.Count == 0 && tag.Length == 0
                    ? SqlRowContext.Create(Array.Empty<SqlColumn>(), decoder)
                    : context;
                var rowSet = builder.BuildRowSet(ctx, oracle.Count, tag);
                VerifyRowSetAgainstOracle(rowSet, oracle, $"Cycle{cycle}.BuildRowSet");
                priorResults.Add((rowSet, oracle));

                // Verify Add/GetScratchSpan/BuildRowSet after BuildRowSet throw InvalidOperationException.
                AssertAlreadyBuiltThrows(() => builder.Add([1]), "Add after BuildRowSet");
                AssertAlreadyBuiltThrows(() => _ = builder.GetScratchSpan(1), "GetScratchSpan after BuildRowSet");
                AssertAlreadyBuiltThrows(() => _ = builder.BuildRowSet(context, 0, "X"), "BuildRowSet twice");
            }

            // Also verify SqlRowPageBuilder when populated in lockstep.
            if (usePageBuilder)
            {
                if (pageBuilder.Count != oracle.Count)
                {
                    throw new InvalidOperationException(
                        $"SqlRowPageBuilder.Count={pageBuilder.Count} != oracle.Count={oracle.Count}.");
                }

                var pbRows = pageBuilder.Build(columns);
                VerifyRowsArrayAgainstOracle(pbRows, oracle, $"Cycle{cycle}.SqlRowPageBuilder.Build");

                var pbBatch = pageBuilder.BuildBatch(context);
                if (pbBatch.Count != oracle.Count)
                {
                    throw new InvalidOperationException($"SqlRowPageBatch.Count={pbBatch.Count} != {oracle.Count}.");
                }

                for (var i = 0; i < oracle.Count; i++)
                {
                    var got = pbBatch.CreateRow(i).Get<ReadOnlyMemory<byte>>(0).Span;
                    if (!got.SequenceEqual(oracle[i]))
                    {
                        throw new InvalidOperationException($"SqlRowPageBatch.CreateRow({i}) mismatch.");
                    }
                }
            }

            // Reset or Release for next cycle.
            if ((NextByte(bytes, ref cursor) & 1) == 0)
            {
                builder.Reset();
            }
            else
            {
                builder.Release();
            }
        }

        // Release must be idempotent.
        builder.Release();
        builder.Release();

        // Re-verify ALL prior SqlRowSet instances after later cycles reused ArrayPool scratch buffers!
        for (var i = 0; i < priorResults.Count; i++)
        {
            var (rs, oracle) = priorResults[i];
            VerifyRowSetAgainstOracle(rs, oracle, $"PostReuseAliasingCheck.Cycle{i}");
        }
    }

    private static void AddRow(
        SqlRowPageCollectionBuilder builder,
        SqlRowPageBuilder pageBuilder,
        bool usePageBuilder,
        List<byte[]> oracle,
        byte[] row,
        ref int totalBytes)
    {
        builder.Add(row);
        if (usePageBuilder)
        {
            pageBuilder.Add(row);
        }

        oracle.Add(row);
        totalBytes += row.Length;
    }

    private static byte[] MakeDeterministicRow(int length, byte seedA, byte seedB)
    {
        if (length == 0)
        {
            return [];
        }

        var buf = new byte[length];
        buf[0] = seedA;
        if (length > 1)
        {
            buf[length - 1] = seedB;
        }

        if (length > 2)
        {
            buf[length / 2] = (byte)(seedA ^ seedB ^ (length & 0xFF));
        }

        return buf;
    }

    private static void VerifyRowsArrayAgainstOracle(SqlRow[] rows, List<byte[]> oracle, string context)
    {
        if (rows.Length != oracle.Count)
        {
            throw new InvalidOperationException(
                $"ROW ARRAY COUNT MISMATCH ({context}): got={rows.Length}, exp={oracle.Count}.");
        }

        for (var i = 0; i < oracle.Count; i++)
        {
            var actual = rows[i].Get<ReadOnlyMemory<byte>>(0).Span;
            if (!actual.SequenceEqual(oracle[i]))
            {
                throw new InvalidOperationException(
                    $"ROW ARRAY CONTENT MISMATCH ({context}) at row {i}: actualLen={actual.Length}, expLen={oracle[i].Length}.");
            }
        }
    }

    private static void VerifyRowSetAgainstOracle(SqlRowSet rowSet, List<byte[]> oracle, string context)
    {
        if (rowSet.Count != oracle.Count)
        {
            throw new InvalidOperationException(
                $"SqlRowSet COUNT MISMATCH ({context}): got={rowSet.Count}, exp={oracle.Count}.");
        }

        // Out-of-bounds checks
        AssertOutOfRangeThrows(() => _ = rowSet[-1], $"{context}[-1]");
        AssertOutOfRangeThrows(() => _ = rowSet[rowSet.Count], $"{context}[Count]");

        // 1. Random access forward & reverse (exercises uniform shift AND binary search!)
        for (var i = 0; i < oracle.Count; i++)
        {
            var actual = rowSet[i].Get<ReadOnlyMemory<byte>>(0).Span;
            if (!actual.SequenceEqual(oracle[i]))
            {
                throw new InvalidOperationException(
                    $"SqlRowSet RANDOM ACCESS MISMATCH ({context}) at [{i}]: actualLen={actual.Length}, expLen={oracle[i].Length}.");
            }
        }

        for (var i = oracle.Count - 1; i >= 0; i -= Math.Max(1, oracle.Count / 17))
        {
            var actual = rowSet[i].Get<ReadOnlyMemory<byte>>(0).Span;
            if (!actual.SequenceEqual(oracle[i]))
            {
                throw new InvalidOperationException(
                    $"SqlRowSet REVERSE ACCESS MISMATCH ({context}) at [{i}].");
            }
        }

        // 2. Struct Enumerator equivalence
        var idx = 0;
        foreach (var row in rowSet)
        {
            if (idx >= oracle.Count)
            {
                throw new InvalidOperationException($"SqlRowSet.Enumerator yielded more than {oracle.Count} rows ({context}).");
            }

            if (!row.Get<ReadOnlyMemory<byte>>(0).Span.SequenceEqual(oracle[idx]))
            {
                throw new InvalidOperationException($"SqlRowSet.Enumerator content mismatch at [{idx}] ({context}).");
            }

            idx++;
        }

        if (idx != oracle.Count)
        {
            throw new InvalidOperationException($"SqlRowSet.Enumerator yielded {idx} rows, expected {oracle.Count} ({context}).");
        }

        // 3. Boxed IEnumerable<SqlRow> enumerator + Reset() equivalence
        using var boxed = ((IEnumerable<SqlRow>)rowSet).GetEnumerator();
        for (var pass = 0; pass < 2; pass++)
        {
            var bIdx = 0;
            while (boxed.MoveNext())
            {
                if (bIdx >= oracle.Count || !boxed.Current.Get<ReadOnlyMemory<byte>>(0).Span.SequenceEqual(oracle[bIdx]))
                {
                    throw new InvalidOperationException($"SqlRowSet BoxedEnumerator pass {pass} mismatch at [{bIdx}] ({context}).");
                }

                bIdx++;
            }

            if (bIdx != oracle.Count)
            {
                throw new InvalidOperationException($"SqlRowSet BoxedEnumerator pass {pass} yielded {bIdx} != {oracle.Count} ({context}).");
            }

            if (oracle.Count > 0 && pass == 0)
            {
                boxed.Reset();
            }
            else
            {
                break;
            }
        }
    }

    private static void AssertAlreadyBuiltThrows(Action action, string label)
    {
        var threw = false;
        try { action(); }
        catch (InvalidOperationException) { threw = true; }
        if (!threw)
        {
            throw new InvalidOperationException($"INVARIANT VIOLATION: {label} did not throw InvalidOperationException.");
        }
    }

    private static void AssertOutOfRangeThrows(Action action, string label)
    {
        var threw = false;
        try { action(); }
        catch (ArgumentOutOfRangeException) { threw = true; }
        if (!threw)
        {
            throw new InvalidOperationException($"INVARIANT VIOLATION: {label} did not throw ArgumentOutOfRangeException.");
        }
    }

    private static byte NextByte(ReadOnlySpan<byte> data, ref int cursor)
    {
        var idx = cursor++;
        return data[idx % data.Length];
    }

    private sealed class RawEchoRowDecoder : ISqlRowDecoder
    {
        public static RawEchoRowDecoder Instance { get; } = new();

        public int GetFieldCount(ReadOnlyMemory<byte> row) => 1;
        public bool IsNull(ReadOnlyMemory<byte> row, int ordinal) => false;
        public object? DecodeObject(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.ToArray();
        public T Decode<T>(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column, bool copyReadOnlyMemory)
        {
            if (typeof(T) == typeof(ReadOnlyMemory<byte>))
            {
                return Unsafe.As<ReadOnlyMemory<byte>, T>(ref row);
            }

            throw new NotSupportedException();
        }
        public bool DecodeBoolean(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length > 0 && row.Span[0] != 0;
        public bool? DecodeNullableBoolean(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => DecodeBoolean(row, ordinal, column);
        public short DecodeInt16(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => (short)row.Length;
        public short? DecodeNullableInt16(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => (short)row.Length;
        public int DecodeInt32(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public int? DecodeNullableInt32(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public long DecodeInt64(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public long? DecodeNullableInt64(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public float DecodeFloat(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public float? DecodeNullableFloat(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public double DecodeDouble(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public double? DecodeNullableDouble(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public decimal DecodeDecimal(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public decimal? DecodeNullableDecimal(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.Length;
        public string? DecodeString(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => Convert.ToHexStringLower(row.Span);
        public byte[]? DecodeBytes(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row.ToArray();
        public ReadOnlyMemory<byte> DecodeReadOnlyMemory(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row;
        public ReadOnlyMemory<byte>? DecodeNullableReadOnlyMemory(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => row;
        public Guid DecodeGuid(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => Guid.Empty;
        public Guid? DecodeNullableGuid(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => Guid.Empty;
        public DateOnly DecodeDateOnly(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public DateOnly? DecodeNullableDateOnly(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public TimeOnly DecodeTimeOnly(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public TimeOnly? DecodeNullableTimeOnly(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public DateTime DecodeDateTime(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public DateTime? DecodeNullableDateTime(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public DateTimeOffset DecodeDateTimeOffset(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public DateTimeOffset? DecodeNullableDateTimeOffset(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public JsonElement DecodeJsonElement(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public JsonElement? DecodeNullableJsonElement(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => default;
        public TElement[]? DecodeArray<TElement>(ReadOnlyMemory<byte> row, int ordinal, SqlColumn column) => [];
    }
}
