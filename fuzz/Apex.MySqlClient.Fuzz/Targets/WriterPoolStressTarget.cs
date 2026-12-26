using System.Buffers;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Pipelines;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks.Sources;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Dual-mode Wave 4 stress fuzzer targeting:
/// <list type="bullet">
///   <item>Mode 0: <see cref="MySqlPacketWriter"/> (<c>IValueTaskSource</c> single-consumption contract,
///         sync/async fault &amp; cancellation buffer reset/shrink, <see cref="PipeWriter"/> framing,
///         <c>0xFFFFFF</c> 16 MiB split boundary) and full <see cref="MySqlParameterEncoder"/> -&gt;
///         <see cref="MySqlPacketWriter"/> -&gt; <see cref="MySqlPacketReader"/> -&gt;
///         <see cref="MySqlRowDecoder"/> round-trips across every parameter type.</item>
///   <item>Mode 1: Synthetic <see cref="SqlConnectionPool{TConnection}"/> adversarial chaos over an
///         in-memory <see cref="FakeSqlConnection"/> enforcing every Wave 4 pool invariant:
///         <c>_liveWaiters</c> leak freedom under tight inline cancellation, burst enqueue/cancel
///         recovery, <c>LeasePreparedStatement</c> vs <c>DisposeAsync</c> after early lease dispose
///         with active-operation use-after-return detection, faulting <c>_reusePredicate</c> across
///         all 4 call sites with zero leaks, and overlapping <c>ScheduleClean</c>/<c>CleanAsync</c>
///         + concurrent <c>DisposeAsync</c> with strict <c>0 &lt;= Size &lt;= MaximumSize</c>,
///         immediate <c>Size == 0</c>, and <c>created == disposed</c>.</item>
/// </list>
/// </summary>
internal static class WriterPoolStressTarget
{
    private static readonly Utf8StringCache s_stringCache = new(64, 64);

    // Pre-allocated static buffers for oversized (>1 MiB shrink) and 16 MiB (0xFFFFFF) split tests
    // so GC / RSS stay tightly bounded across tens of thousands of libFuzzer executions.
    private static readonly Lazy<byte[]> s_oversizedBuffer = new(static () => CreatePatternBuffer((1024 * 1024) + 256));
    private static readonly Lazy<byte[]> s_splitBoundaryBuffer = new(static () => CreatePatternBuffer(MySqlProtocol.MaximumFramePayloadLength + 64));
    private static readonly Lazy<string> s_splitBoundaryText = new(static () => new string('X', MySqlProtocol.MaximumFramePayloadLength + 16));
    private static readonly Lazy<string> s_largeText5000 = new(static () => new string('q', 5000));

    private static byte[] CreatePatternBuffer(int length)
    {
        var buffer = new byte[length];
        for (var i = 0; i < length; i++)
        {
            buffer[i] = (byte)((i * 31) + 7);
        }

        return buffer;
    }

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var selector = data[0];
        var body = data[1..];

        if ((selector & 0x01) == 0)
        {
            var subMode = (selector >> 1) & 0x03;
            switch (subMode)
            {
                case 0:
                    RunPacketWriterContractAndFaults(body);
                    break;
                case 1:
                    RunPipeWriterAndSplitBoundary(body);
                    break;
                default:
                    RunParameterEncoderFullRoundTrip(body);
                    break;
            }
        }
        else
        {
            var poolScenario = (selector >> 1) & 0x07;
            RunPoolChaosWithWatchdog(poolScenario, body);
        }
    }

    // =========================================================================
    // MODE 0A: MySqlPacketWriter IValueTaskSource contract + fault/shrink tests
    // =========================================================================

    private static void RunPacketWriterContractAndFaults(ReadOnlySpan<byte> body)
    {
        if (body.Length < 2)
        {
            return;
        }

        var cursor = new FuzzCursor(body);
        var stepCount = 2 + (cursor.NextByte() % 10); // 2..11 steps
        var allowOversized = (cursor.NextByte() & 0x01) != 0;

        using var stream = new StrictTrackingValueTaskSourceStream();
        var writer = new MySqlPacketWriter(stream);
        var expectedFrames = new List<(byte Sequence, byte[] Payload)>();
        var oversizedUsed = false;

        for (var step = 0; step < stepCount; step++)
        {
            var opByte = cursor.NextByte();
            var op = opByte & 0x07;
            var writeMode = (WriteBehavior)((opByte >> 3) & 0x07);
            var preCancel = (opByte & 0x40) != 0 && writeMode is WriteBehavior.SyncSucceeded or WriteBehavior.AsyncSucceeded;
            var flushNow = (opByte & 0x80) != 0 || step == stepCount - 1;

            switch (op)
            {
                case 0: // WritePacket small/medium fuzzed payload
                    {
                        var seq = cursor.NextByte();
                        var len = cursor.NextByte() % 192;
                        var payload = cursor.NextBytes(len);
                        writer.WritePacket(seq, payload);
                        expectedFrames.Add((seq, payload));
                        break;
                    }

                case 1: // WriteCommand
                    {
                        var cmd = (MySqlCommand)(cursor.NextByte() switch
                        {
                            < 64 => (byte)MySqlCommand.Ping,
                            < 128 => (byte)MySqlCommand.Quit,
                            < 192 => (byte)MySqlCommand.ResetConnection,
                            _ => (byte)MySqlCommand.Query,
                        });
                        writer.WriteCommand(cmd);
                        expectedFrames.Add((0, [(byte)cmd]));
                        break;
                    }

                case 2: // WriteStatementClose
                    {
                        var stmtId = cursor.NextUInt32();
                        writer.WriteStatementClose(stmtId);
                        var payload = new byte[5];
                        payload[0] = (byte)MySqlCommand.StatementClose;
                        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(1), stmtId);
                        expectedFrames.Add((0, payload));
                        break;
                    }

                case 3: // WriteTextCommand (short <= 4096 chars, ASCII + multi-byte UTF-8)
                    {
                        var cmd = (cursor.NextByte() & 1) == 0 ? MySqlCommand.Query : MySqlCommand.StatementPrepare;
                        var textLen = cursor.NextByte() % 96;
                        var text = BuildValidUtf8Text(ref cursor, textLen);
                        writer.WriteTextCommand(cmd, text);
                        var utf8 = Encoding.UTF8.GetBytes(text);
                        var payload = new byte[1 + utf8.Length];
                        payload[0] = (byte)cmd;
                        utf8.CopyTo(payload, 1);
                        expectedFrames.Add((0, payload));
                        break;
                    }

                case 4: // WriteTextCommand large (> 4096 chars, exercises WriteTextCommandLarge!)
                    {
                        var text = s_largeText5000.Value;
                        writer.WriteTextCommand(MySqlCommand.Query, text);
                        var utf8 = Encoding.UTF8.GetBytes(text);
                        var payload = new byte[1 + utf8.Length];
                        payload[0] = (byte)MySqlCommand.Query;
                        utf8.CopyTo(payload, 1);
                        expectedFrames.Add((0, payload));
                        break;
                    }

                case 5: // Empty FlushAsync (must NOT call WriteAsync when buffer is empty!)
                    {
                        if (expectedFrames.Count == 0)
                        {
                            var beforeCalls = stream.WriteAsyncCallCount;
                            stream.NextBehavior = WriteBehavior.SyncThrowIo;
                            writer.FlushAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
                            if (stream.WriteAsyncCallCount != beforeCalls)
                            {
                                throw new FuzzInvariantException(
                                    "PACKET WRITER VIOLATION: FlushAsync invoked Stream.WriteAsync when buffer was empty!");
                            }
                        }

                        flushNow = false;
                        break;
                    }

                case 6: // Oversized payload (> 1 MiB RetainedBufferLimit -> must shrink after flush!)
                    {
                        if (allowOversized && !oversizedUsed)
                        {
                            oversizedUsed = true;
                            var seq = cursor.NextByte();
                            var big = s_oversizedBuffer.Value;
                            writer.WritePacket(seq, big);
                            if (writer.RetainedCapacity <= 1024 * 1024)
                            {
                                throw new FuzzInvariantException(
                                    $"PACKET WRITER VIOLATION: expected RetainedCapacity > 1 MiB before flush, got {writer.RetainedCapacity.ToString(CultureInfo.InvariantCulture)}.");
                            }

                            expectedFrames.Add((seq, big));
                            flushNow = true;
                        }
                        else
                        {
                            var seq = cursor.NextByte();
                            writer.WritePacket(seq, []);
                            expectedFrames.Add((seq, []));
                        }

                        break;
                    }

                default: // Zero-length + multi-packet coalesced burst
                    {
                        var seq = cursor.NextByte();
                        writer.WritePacket(seq, []);
                        expectedFrames.Add((seq, []));
                        var p2 = cursor.NextBytes(1 + (cursor.NextByte() % 32));
                        writer.WritePacket((byte)(seq + 1), p2);
                        expectedFrames.Add(((byte)(seq + 1), p2));
                        break;
                    }
            }

            if (!flushNow || expectedFrames.Count == 0)
            {
                continue;
            }

            var wasOversized = writer.RetainedCapacity > 1024 * 1024;
            stream.ResetCapture();
            stream.NextBehavior = writeMode;

            using var cts = new CancellationTokenSource();
            if (preCancel)
            {
                cts.Cancel();
            }

            var expectFailure = preCancel || writeMode is WriteBehavior.SyncThrowIo
                or WriteBehavior.SyncFaultedVts
                or WriteBehavior.AsyncFaultedVts
                or WriteBehavior.SyncCanceledVts
                or WriteBehavior.AsyncCanceledVts;

            Exception? flushError = null;
            try
            {
                writer.FlushAsync(cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
            }
            catch (TimeoutException ex)
            {
                throw new FuzzInvariantException("MySqlPacketWriter.FlushAsync exceeded 2s watchdog.", ex);
            }
            catch (FuzzInvariantException)
            {
                throw;
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                flushError = ex;
            }

            // INVARIANT 1: Every IValueTaskSource returned by WriteAsync MUST have GetResult called EXACTLY ONCE!
            stream.AssertAllValueTasksConsumed();

            // INVARIANT 2: Oversized buffer MUST shrink back to <= 16 KiB after FlushAsync (success OR failure!)
            if (wasOversized && writer.RetainedCapacity > 16 * 1024)
            {
                throw new FuzzInvariantException(
                    $"PACKET WRITER SHRINK VIOLATION: RetainedCapacity remained {writer.RetainedCapacity.ToString(CultureInfo.InvariantCulture)} (> 16 KiB) after FlushAsync (failed={(flushError is not null)}).");
            }

            if (expectFailure)
            {
                if (flushError is null)
                {
                    throw new FuzzInvariantException(
                        $"PACKET WRITER FAULT VIOLATION: expected failure for writeMode={writeMode}, preCancel={preCancel}, but FlushAsync succeeded!");
                }

                // INVARIANT 3: Buffer MUST be reset after failure — ZERO stale bytes may leak into next packet!
                stream.ResetCapture();
                stream.NextBehavior = WriteBehavior.SyncSucceeded;
                var sentinelSeq = (byte)(0xA0 + (step & 0x0F));
                byte[] sentinelPayload = [0xFA, 0xCE, (byte)step, sentinelSeq, 0x5A];
                writer.WritePacket(sentinelSeq, sentinelPayload);
                writer.FlushAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
                stream.AssertAllValueTasksConsumed();

                VerifyCapturedFrames(stream.GetCapturedBytes(), [(sentinelSeq, sentinelPayload)]);
            }
            else
            {
                if (flushError is not null)
                {
                    throw new FuzzInvariantException(
                        $"PACKET WRITER UNEXPECTED ERROR: FlushAsync threw {flushError.GetType().Name} on succeeding mode {writeMode}.",
                        flushError);
                }

                // INVARIANT 4: Exact frame & payload round-trip through MySqlPacketReader!
                VerifyCapturedFrames(stream.GetCapturedBytes(), expectedFrames);
            }

            expectedFrames.Clear();
        }
    }

    // =========================================================================
    // MODE 0B: PipeWriter.AsStream() + 0xFFFFFF (16 MiB) split boundary framing
    // =========================================================================

    private static void RunPipeWriterAndSplitBoundary(ReadOnlySpan<byte> body)
    {
        if (body.Length < 2)
        {
            return;
        }

        var cursor = new FuzzCursor(body);
        var cfg = cursor.NextByte();
        var useBackpressure = (cfg & 0x10) != 0;

        // Part 1: MySqlPacketWriter(PipeWriter) round-trip through MySqlPacketReader(PipeReader)
        var pipeOptions = useBackpressure
            ? new PipeOptions(pauseWriterThreshold: 4096, resumeWriterThreshold: 2048)
            : new PipeOptions(pauseWriterThreshold: 0, resumeWriterThreshold: 0);
        var pipe = new Pipe(pipeOptions);
        var pipeWriter = new MySqlPacketWriter(pipe.Writer);
        var pipeReader = new MySqlPacketReader(pipe.Reader);

        var frameCount = 1 + (cursor.NextByte() % 6);
        var expected = new List<(byte Sequence, byte[] Payload)>(frameCount);
        for (var i = 0; i < frameCount; i++)
        {
            var kind = cursor.NextByte() & 0x03;
            if (kind == 0)
            {
                var seq = cursor.NextByte();
                var payload = cursor.NextBytes(cursor.NextByte() % 256);
                pipeWriter.WritePacket(seq, payload);
                expected.Add((seq, payload));
            }
            else if (kind == 1)
            {
                pipeWriter.WriteCommand(MySqlCommand.Ping);
                expected.Add((0, [(byte)MySqlCommand.Ping]));
            }
            else if (kind == 2)
            {
                var id = cursor.NextUInt32();
                pipeWriter.WriteStatementClose(id);
                var payload = new byte[5];
                payload[0] = (byte)MySqlCommand.StatementClose;
                BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(1), id);
                expected.Add((0, payload));
            }
            else
            {
                var text = (cursor.NextByte() & 0x07) == 0
                    ? s_largeText5000.Value
                    : BuildValidUtf8Text(ref cursor, cursor.NextByte() % 128);
                pipeWriter.WriteTextCommand(MySqlCommand.Query, text);
                var utf8 = Encoding.UTF8.GetBytes(text);
                var payload = new byte[1 + utf8.Length];
                payload[0] = (byte)MySqlCommand.Query;
                utf8.CopyTo(payload, 1);
                expected.Add((0, payload));
            }
        }

        // Run flush concurrently with reader drain so backpressure PipeOptions never deadlocks!
        RunPipeRoundTripAsync(pipe, pipeWriter, pipeReader, expected)
            .WaitAsync(TimeSpan.FromSeconds(2))
            .GetAwaiter()
            .GetResult();

        // Part 2: Gated 0xFFFFFF (16 MiB) multi-packet split boundary stress (single static allocation, zero-copy sink!)
        if ((cfg & 0x0F) == 0x0F)
        {
            var variant = (cfg >> 5) & 0x03;
            var startSeq = cursor.NextByte();
            var failOnFlush = (cfg & 0x80) != 0;
            Exercise16MiBSplitBoundary(variant, startSeq, cursor.NextByte(), failOnFlush);
        }
    }

    private static async Task RunPipeRoundTripAsync(
        Pipe pipe,
        MySqlPacketWriter writer,
        MySqlPacketReader reader,
        List<(byte Sequence, byte[] Payload)> expected)
    {
        var writeTask = Task.Run(async () =>
        {
            await writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
            await pipe.Writer.CompleteAsync().ConfigureAwait(false);
        });

        try
        {
            for (var i = 0; i < expected.Count; i++)
            {
                using var packet = await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false);
                if (packet.Sequence != expected[i].Sequence || !packet.Span.SequenceEqual(expected[i].Payload))
                {
                    throw new FuzzInvariantException(
                        $"PIPE WRITER ROUND-TRIP MISMATCH at frame {i.ToString(CultureInfo.InvariantCulture)}: expected seq={expected[i].Sequence.ToString(CultureInfo.InvariantCulture)} len={expected[i].Payload.Length.ToString(CultureInfo.InvariantCulture)}, actual seq={packet.Sequence.ToString(CultureInfo.InvariantCulture)} len={packet.Length.ToString(CultureInfo.InvariantCulture)}.");
                }
            }

            await writeTask.ConfigureAwait(false);
        }
        finally
        {
            await reader.CompleteAsync().ConfigureAwait(false);
            await pipe.Reader.CompleteAsync().ConfigureAwait(false);
        }
    }

    private static void Exercise16MiBSplitBoundary(int variant, byte startSeq, byte extraByte, bool failOnFlush)
    {
        var source = s_splitBoundaryBuffer.Value;
        int payloadLen;
        var isTextCmd = false;
        switch (variant)
        {
            case 0: // 0xFFFFFF - 1 (single frame, just below split limit)
                payloadLen = MySqlProtocol.MaximumFramePayloadLength - 1;
                break;
            case 1: // Exact 0xFFFFFF (MUST emit 0xFFFFFF frame + 0-byte continuation frame!)
                payloadLen = MySqlProtocol.MaximumFramePayloadLength;
                break;
            case 2: // 0xFFFFFF + 1..64 (2 frames, tests seq wraparound when startSeq == 0xFF!)
                payloadLen = MySqlProtocol.MaximumFramePayloadLength + 1 + (extraByte & 0x3F);
                break;
            default: // WriteTextCommand crossing 0xFFFFFF boundary!
                isTextCmd = true;
                startSeq = 0;
                payloadLen = 1 + s_splitBoundaryText.Value.Length;
                break;
        }

        using var sink = new SplitFrameValidatingStream(
            expectedTotalPayloadLength: payloadLen,
            expectedStartSequence: startSeq,
            isTextCommand: isTextCmd,
            sourcePattern: source,
            failWrite: failOnFlush);

        var writer = new MySqlPacketWriter(sink);
        if (isTextCmd)
        {
            writer.WriteTextCommand(MySqlCommand.Query, s_splitBoundaryText.Value);
        }
        else
        {
            writer.WritePacket(startSeq, source.AsSpan(0, payloadLen));
        }

        try
        {
            writer.FlushAsync(CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
            if (failOnFlush)
            {
                throw new FuzzInvariantException("16 MiB split flush should have failed when failOnFlush=true.");
            }
        }
        catch (IOException) when (failOnFlush)
        {
        }

        sink.AssertVerified(expectCompleted: !failOnFlush);

        // Writer MUST release the >16 MiB internal ArrayBufferWriter back to <= 16 KiB!
        if (writer.RetainedCapacity > 16 * 1024)
        {
            throw new FuzzInvariantException(
                $"16 MiB SPLIT SHRINK VIOLATION: RetainedCapacity was {writer.RetainedCapacity.ToString(CultureInfo.InvariantCulture)} after flush.");
        }
    }

    // =========================================================================
    // MODE 0C: Full MySqlParameterEncoder -> Writer -> Reader -> RowDecoder RT
    // =========================================================================

    private static void RunParameterEncoderFullRoundTrip(ReadOnlySpan<byte> body)
    {
        var cursor = new FuzzCursor(body);
        var flags = cursor.NextByte();
        var cursorType = (MySqlCursorType)(flags & 0x07);
        var testLargeBitmap = (flags & 0x80) != 0 && (flags & 0x40) != 0;
        var count = testLargeBitmap
            ? 513 + (cursor.NextByte() & 0x07) // > 512 params -> crosses 64-byte stackalloc bitmap threshold!
            : (flags & 0x20) != 0
                ? 0 // 0 parameters
                : 1 + (cursor.NextByte() & 0x1F); // 1..32 parameters

        var items = new EncodedParam[count];
        var sqlValues = new SqlValue[count];
        var docs = new List<JsonDocument>();

        try
        {
            for (var i = 0; i < count; i++)
            {
                var kind = testLargeBitmap
                    ? (cursor.NextByte() & 0x07) // fast mix across 513+ params
                    : (cursor.NextByte() % 33);
                items[i] = BuildParamValue(kind, ref cursor, docs);
                sqlValues[i] = items[i].Value;
            }

            // Encode via MySqlParameterEncoder.WriteExecute
            var payloadWriter = new MySqlPayloadWriter();
            byte[] executePayload;
            try
            {
                var parameters = SqlParameters.FromOwned(sqlValues);
                MySqlParameterEncoder.WriteExecute(payloadWriter, statementId: 0x12345678u, cursorType, parameters, count);
                executePayload = payloadWriter.WrittenSpan.ToArray();

                // Verify expectedCount mismatch throws ArgumentException
                if ((flags & 0x08) != 0)
                {
                    var mismatchThrew = false;
                    try
                    {
                        MySqlParameterEncoder.WriteExecute(payloadWriter, 1u, MySqlCursorType.NoCursor, parameters, count + 1);
                    }
                    catch (ArgumentException)
                    {
                        mismatchThrew = true;
                    }

                    if (!mismatchThrew)
                    {
                        throw new FuzzInvariantException("MySqlParameterEncoder failed to reject mismatched expectedCount!");
                    }
                }

                // Verify >64-bit BitArray throws ArgumentOutOfRangeException & unsupported type throws NotSupportedException
                if ((flags & 0x10) != 0)
                {
                    var bitThrew = false;
                    var tmp = new MySqlPayloadWriter();
                    try
                    {
                        MySqlParameterEncoder.WriteExecute(tmp, 1u, MySqlCursorType.NoCursor, SqlParameters.Create(SqlValue.From(new BitArray(65))), 1);
                    }
                    catch (ArgumentOutOfRangeException)
                    {
                        bitThrew = true;
                    }
                    finally
                    {
                        tmp.Release();
                    }

                    if (!bitThrew)
                    {
                        throw new FuzzInvariantException("MySqlParameterEncoder failed to reject 65-bit BitArray!");
                    }

                    var objThrew = false;
                    var tmp2 = new MySqlPayloadWriter();
                    try
                    {
                        MySqlParameterEncoder.WriteExecute(tmp2, 1u, MySqlCursorType.NoCursor, SqlParameters.Create(SqlValue.From(new object())), 1);
                    }
                    catch (NotSupportedException)
                    {
                        objThrew = true;
                    }
                    finally
                    {
                        tmp2.Release();
                    }

                    if (!objThrew)
                    {
                        throw new FuzzInvariantException("MySqlParameterEncoder failed to reject unsupported object parameter!");
                    }
                }
            }
            finally
            {
                payloadWriter.Release();
            }

            // Frame through MySqlPacketWriter -> StrictTrackingValueTaskSourceStream -> MySqlPacketReader!
            using var wireStream = new StrictTrackingValueTaskSourceStream
            {
                NextBehavior = (flags & 0x08) != 0 ? WriteBehavior.AsyncSucceeded : WriteBehavior.SyncSucceeded,
            };
            var packetWriter = new MySqlPacketWriter(wireStream);
            packetWriter.WritePacket(sequence: 0, executePayload);
            packetWriter.FlushAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            wireStream.AssertAllValueTasksConsumed();

            byte[] wirePayload;
            using (var readStream = new MemoryStream(wireStream.GetCapturedBytes(), writable: false))
            {
                var packetReader = new MySqlPacketReader(readStream);
                try
                {
                    using var pkt = packetReader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
                    if (pkt.Sequence != 0 || !pkt.Span.SequenceEqual(executePayload))
                    {
                        throw new FuzzInvariantException("COM_STMT_EXECUTE framing round-trip through MySqlPacketWriter/Reader failed!");
                    }

                    wirePayload = pkt.Span.ToArray();
                }
                finally
                {
                    packetReader.CompleteAsync().AsTask().GetAwaiter().GetResult();
                }
            }

            // Parse COM_STMT_EXECUTE header and verify exact round-trip decode through MySqlRowDecoder!
            var span = wirePayload.AsSpan();
            if (span.Length < 10 ||
                span[0] != (byte)MySqlCommand.StatementExecute ||
                BinaryPrimitives.ReadUInt32LittleEndian(span[1..]) != 0x12345678u ||
                span[5] != (byte)cursorType ||
                BinaryPrimitives.ReadUInt32LittleEndian(span[6..]) != 1u)
            {
                throw new FuzzInvariantException("MySqlParameterEncoder produced malformed COM_STMT_EXECUTE header!");
            }

            if (count == 0)
            {
                if (span.Length != 10)
                {
                    throw new FuzzInvariantException(
                        $"MySqlParameterEncoder zero-param packet had unexpected length {span.Length.ToString(CultureInfo.InvariantCulture)} (expected 10).");
                }

                return;
            }

            var paramBitmapLen = (count + 7) / 8;
            var headerLen = 10 + paramBitmapLen + 1 + (count * 2);
            if (span.Length < headerLen || span[10 + paramBitmapLen] != 1)
            {
                throw new FuzzInvariantException("MySqlParameterEncoder produced malformed COM_STMT_EXECUTE type section!");
            }

            var paramNullBitmap = span.Slice(10, paramBitmapLen);
            var typesSpan = span.Slice(10 + paramBitmapLen + 1, count * 2);
            var valuesPayload = span[headerLen..];

            var columns = new MySqlColumnMetadata[count];
            var rowBitmapLen = (count + 9) / 8;
            var binaryRow = new byte[1 + rowBitmapLen + valuesPayload.Length];
            binaryRow[0] = MySqlProtocol.OkHeader;

            for (var i = 0; i < count; i++)
            {
                var paramIsNull = (paramNullBitmap[i >> 3] & (1 << (i & 7))) != 0;
                if (paramIsNull != items[i].IsNull)
                {
                    throw new FuzzInvariantException(
                        $"Parameter null bitmap mismatch at index {i.ToString(CultureInfo.InvariantCulture)}: encoded={paramIsNull}, expected={items[i].IsNull}.");
                }

                if (paramIsNull)
                {
                    binaryRow[1 + ((i + 2) >> 3)] |= (byte)(1 << ((i + 2) & 7));
                }

                var wireType = (MySqlType)typesSpan[i * 2];
                var unsigned = (typesSpan[(i * 2) + 1] & 0x80) != 0;
                var isBlob = wireType == MySqlType.Blob;
                var colFlags = (unsigned ? MySqlColumnFlags.Unsigned : MySqlColumnFlags.None) |
                               (isBlob ? (MySqlColumnFlags.Blob | MySqlColumnFlags.Binary) : MySqlColumnFlags.None);
                var charset = isBlob ? MySqlProtocol.BinaryCollation : MySqlProtocol.Utf8Mb4Collation;
                columns[i] = new MySqlColumnMetadata(
                    $"p{i.ToString(CultureInfo.InvariantCulture)}",
                    $"p{i.ToString(CultureInfo.InvariantCulture)}",
                    "t",
                    "t",
                    "test",
                    wireType,
                    colFlags,
                    charset,
                    255,
                    0);
            }

            valuesPayload.CopyTo(binaryRow.AsSpan(1 + rowBitmapLen));

            var decoder = new MySqlRowDecoder(s_stringCache, MySqlZeroDateBehavior.Error);
            decoder.SetColumns(columns, binary: true);
            decoder.ValidateRow(binaryRow);

            ReadOnlyMemory<byte> rowMem = binaryRow;
            for (var i = 0; i < count; i++)
            {
                VerifyParamRoundTrip(decoder, rowMem, i, items[i]);
            }

            if (!testLargeBitmap)
            {
                MySqlRowDecoder.NotifyBufferMutated();
                for (var i = count - 1; i >= 0; i--)
                {
                    VerifyParamRoundTrip(decoder, rowMem, i, items[i]);
                }
            }
        }
        finally
        {
            foreach (var doc in docs)
            {
                doc.Dispose();
            }
        }
    }

    private static EncodedParam BuildParamValue(int kind, ref FuzzCursor cursor, List<JsonDocument> docs)
    {
        switch (kind)
        {
            case 0: return new EncodedParam(ParamKind.Null, SqlValue.Null, null);
            case 1:
                {
                    var v = (cursor.NextByte() & 1) != 0;
                    return new EncodedParam(ParamKind.Boolean, SqlValue.From(v), v);
                }
            case 2:
                {
                    var v = unchecked((sbyte)cursor.NextByte());
                    return new EncodedParam(ParamKind.SByte, SqlValue.From(v), v);
                }
            case 3:
                {
                    var v = cursor.NextByte();
                    return new EncodedParam(ParamKind.Byte, SqlValue.From(v), v);
                }
            case 4:
                {
                    var v = unchecked((short)cursor.NextUInt16());
                    return new EncodedParam(ParamKind.Int16, SqlValue.From(v), v);
                }
            case 5:
                {
                    var v = cursor.NextUInt16();
                    return new EncodedParam(ParamKind.UInt16, SqlValue.From(v), v);
                }
            case 6:
                {
                    var v = unchecked((int)cursor.NextUInt32());
                    return new EncodedParam(ParamKind.Int32, SqlValue.From(v), v);
                }
            case 7:
                {
                    var v = cursor.NextUInt32();
                    return new EncodedParam(ParamKind.UInt32, SqlValue.From(v), v);
                }
            case 8:
                {
                    var v = unchecked((long)cursor.NextUInt64());
                    return new EncodedParam(ParamKind.Int64, SqlValue.From(v), v);
                }
            case 9:
                {
                    var v = cursor.NextUInt64();
                    return new EncodedParam(ParamKind.UInt64, SqlValue.From(v), v);
                }
            case 10:
                {
                    var v = BitConverter.Int32BitsToSingle(unchecked((int)cursor.NextUInt32()));
                    return new EncodedParam(ParamKind.Single, SqlValue.From(v), v);
                }
            case 11:
                {
                    var v = BitConverter.Int64BitsToDouble(unchecked((long)cursor.NextUInt64()));
                    return new EncodedParam(ParamKind.Double, SqlValue.From(v), v);
                }
            case 12:
                {
                    var v = BitConverter.UInt16BitsToHalf(cursor.NextUInt16());
                    return new EncodedParam(ParamKind.Half, SqlValue.From(v), v);
                }
            case 13:
                {
                    var lo = unchecked((int)cursor.NextUInt32());
                    var mid = unchecked((int)cursor.NextUInt32());
                    var hi = unchecked((int)cursor.NextUInt32());
                    var b = cursor.NextByte();
                    var v = new decimal(lo, mid, hi, (b & 0x80) != 0, (byte)(b % 29));
                    return new EncodedParam(ParamKind.Decimal, SqlValue.From(v), v);
                }
            case 14:
                {
                    // Exercises both <=128B stackalloc TryFormatUtf8 and >128B fallback ToString()!
                    var variant = cursor.NextByte() & 0x03;
                    MySqlDecimal v;
                    if (variant == 3)
                    {
                        var digits = new string((char)('1' + (cursor.NextByte() % 9)), 140);
                        v = MySqlDecimal.Parse("-" + digits + ".50");
                    }
                    else
                    {
                        var unscaled = new BigInteger(unchecked((long)cursor.NextUInt64()));
                        v = MySqlDecimal.Create(unscaled, cursor.NextByte() % 45);
                    }

                    return new EncodedParam(ParamKind.MySqlDecimal, SqlValue.From(v), v);
                }
            case 15:
                {
                    var a = new BigInteger(unchecked((long)cursor.NextUInt64()));
                    var b = new BigInteger(unchecked((long)cursor.NextUInt64()));
                    var v = (a * new BigInteger(1_000_000_000_000_000_000L)) + b;
                    return new EncodedParam(ParamKind.BigInteger, SqlValue.From(v), v);
                }
            case 16:
                {
                    var v = new Int128(cursor.NextUInt64(), cursor.NextUInt64());
                    return new EncodedParam(ParamKind.Int128, SqlValue.From(v), v);
                }
            case 17:
                {
                    var v = new UInt128(cursor.NextUInt64(), cursor.NextUInt64());
                    return new EncodedParam(ParamKind.UInt128, SqlValue.From(v), v);
                }
            case 18:
                {
                    var lenKind = cursor.NextByte();
                    var len = (lenKind & 0x07) == 7 ? 260 : (lenKind % 24);
                    var v = BuildValidUtf8Text(ref cursor, len);
                    return new EncodedParam(ParamKind.String, SqlValue.From(v), v);
                }
            case 19:
                {
                    var cp = cursor.NextUInt16();
                    if (cp is >= 0xD800 and <= 0xDFFF)
                    {
                        cp = 'Z';
                    }

                    var v = (char)cp;
                    return new EncodedParam(ParamKind.Char, SqlValue.From(v), v.ToString());
                }
            case 20:
                {
                    var text = BuildValidUtf8Text(ref cursor, cursor.NextByte() % 20);
                    var chars = text.ToCharArray();
                    return new EncodedParam(ParamKind.CharArray, SqlValue.From(chars), text);
                }
            case 21:
                {
                    var lenKind = cursor.NextByte();
                    var len = (lenKind & 0x07) == 7 ? 260 : (lenKind % 24);
                    var bytes = cursor.NextBytes(len);
                    return new EncodedParam(ParamKind.Bytes, SqlValue.From(bytes), bytes);
                }
            case 22:
                {
                    var len = cursor.NextByte() % 24;
                    var backing = cursor.NextBytes(len + 4);
                    var mem = new ReadOnlyMemory<byte>(backing, 2, len);
                    return new EncodedParam(ParamKind.ReadOnlyMemory, SqlValue.From(mem), mem.ToArray());
                }
            case 23:
                {
                    var g = new Guid(cursor.NextBytes(16));
                    return new EncodedParam(ParamKind.Guid, SqlValue.From(g), g);
                }
            case 24:
                {
                    var dayNumber = (int)(cursor.NextUInt32() % (uint)(DateOnly.MaxValue.DayNumber + 1));
                    var v = DateOnly.FromDayNumber(dayNumber);
                    return new EncodedParam(ParamKind.DateOnly, SqlValue.From(v), v);
                }
            case 25:
                {
                    var rawTicks = (long)(cursor.NextUInt64() % (ulong)TimeSpan.TicksPerDay);
                    var v = new TimeOnly(rawTicks - (rawTicks % TimeSpan.TicksPerMicrosecond));
                    return new EncodedParam(ParamKind.TimeOnly, SqlValue.From(v), v);
                }
            case 26:
                {
                    var variant = cursor.NextByte() & 0x03;
                    var year = 1 + (cursor.NextUInt16() % 9999);
                    var month = 1 + (cursor.NextByte() % 12);
                    var day = 1 + (cursor.NextByte() % DateTime.DaysInMonth(year, month));
                    var h = variant == 0 ? 0 : cursor.NextByte() % 24;
                    var m = variant == 0 ? 0 : cursor.NextByte() % 60;
                    var s = variant == 0 ? 0 : cursor.NextByte() % 60;
                    var micros = variant >= 2 ? (int)(cursor.NextUInt32() % 1_000_000) : 0;
                    var v = new DateTime(year, month, day, h, m, s, DateTimeKind.Unspecified).AddTicks(micros * 10L);
                    return new EncodedParam(ParamKind.DateTime, SqlValue.From(v), v);
                }
            case 27:
                {
                    var year = 2 + (cursor.NextUInt16() % 9997);
                    var month = 1 + (cursor.NextByte() % 12);
                    var day = 1 + (cursor.NextByte() % DateTime.DaysInMonth(year, month));
                    var h = cursor.NextByte() % 24;
                    var m = cursor.NextByte() % 60;
                    var s = cursor.NextByte() % 60;
                    var micros = (int)(cursor.NextUInt32() % 1_000_000);
                    var offsetMinutes = (cursor.NextByte() % 25 - 12) * 30;
                    var dto = new DateTimeOffset(year, month, day, h, m, s, TimeSpan.FromMinutes(offsetMinutes))
                        .AddTicks(micros * 10L);
                    return new EncodedParam(ParamKind.DateTimeOffset, SqlValue.From(dto), dto.UtcDateTime);
                }
            case 28:
                {
                    var variant = cursor.NextByte() & 0x03;
                    TimeSpan v;
                    if (variant == 0)
                    {
                        v = TimeSpan.Zero;
                    }
                    else if (variant == 3 && (cursor.NextByte() & 0x07) == 0)
                    {
                        // Boundary: TimeSpan.MinValue truncated to whole microseconds!
                        v = new TimeSpan((TimeSpan.MinValue.Ticks / TimeSpan.TicksPerMicrosecond) * TimeSpan.TicksPerMicrosecond);
                    }
                    else
                    {
                        var raw = unchecked((long)cursor.NextUInt64());
                        var aligned = (raw / TimeSpan.TicksPerMicrosecond) * TimeSpan.TicksPerMicrosecond;
                        if (variant == 1)
                        {
                            aligned = (aligned / TimeSpan.TicksPerSecond) * TimeSpan.TicksPerSecond;
                        }

                        v = new TimeSpan(aligned);
                    }

                    return new EncodedParam(ParamKind.TimeSpan, SqlValue.From(v), v);
                }
            case 29:
                {
                    var ipv6 = (cursor.NextByte() & 1) != 0;
                    var v = ipv6 ? new IPAddress(cursor.NextBytes(16)) : new IPAddress(cursor.NextBytes(4));
                    return new EncodedParam(ParamKind.IPAddress, SqlValue.From(v), v);
                }
            case 30:
                {
                    var len = (cursor.NextByte() & 1) == 0 ? 6 : 8;
                    var v = new PhysicalAddress(cursor.NextBytes(len));
                    return new EncodedParam(ParamKind.PhysicalAddress, SqlValue.From(v), v);
                }
            case 31:
                {
                    var bitCount = cursor.NextByte() % 65; // 0..64
                    var bits = new BitArray(bitCount);
                    ulong expectedBits = 0;
                    for (var i = 0; i < bitCount; i++)
                    {
                        var set = (cursor.NextByte() & 1) != 0;
                        bits[i] = set;
                        expectedBits = (expectedBits << 1) | (set ? 1UL : 0UL);
                    }

                    return new EncodedParam(ParamKind.BitArray, SqlValue.From(bits), expectedBits);
                }
            default:
                {
                    var useElement = (cursor.NextByte() & 1) != 0;
                    var num = unchecked((int)cursor.NextUInt32());
                    var json = $"{{\"n\":{num.ToString(CultureInfo.InvariantCulture)},\"ok\":true}}";
                    var doc = JsonDocument.Parse(json);
                    docs.Add(doc);
                    return useElement
                        ? new EncodedParam(ParamKind.JsonText, SqlValue.From(doc.RootElement), doc.RootElement.GetRawText())
                        : new EncodedParam(ParamKind.JsonText, SqlValue.From(doc), doc.RootElement.GetRawText());
                }
        }
    }

    private static void VerifyParamRoundTrip(
        MySqlRowDecoder decoder,
        ReadOnlyMemory<byte> rowMem,
        int ordinal,
        EncodedParam expected)
    {
        var col = decoder.Columns[ordinal];
        var isNull = decoder.IsNull(rowMem, ordinal);
        if (isNull != expected.IsNull)
        {
            throw new FuzzInvariantException(
                $"Param round-trip IsNull mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)} ({expected.Kind}).");
        }

        if (expected.IsNull)
        {
            return;
        }

        switch (expected.Kind)
        {
            case ParamKind.Boolean:
                AssertEqual(ordinal, expected.Kind, (bool)expected.Expected!, decoder.DecodeBoolean(rowMem, ordinal, col));
                break;
            case ParamKind.SByte:
                AssertEqual(ordinal, expected.Kind, (sbyte)expected.Expected!, decoder.Decode<sbyte>(rowMem, ordinal));
                break;
            case ParamKind.Byte:
                AssertEqual(ordinal, expected.Kind, (byte)expected.Expected!, decoder.Decode<byte>(rowMem, ordinal));
                break;
            case ParamKind.Int16:
                AssertEqual(ordinal, expected.Kind, (short)expected.Expected!, decoder.DecodeInt16(rowMem, ordinal, col));
                break;
            case ParamKind.UInt16:
                AssertEqual(ordinal, expected.Kind, (ushort)expected.Expected!, decoder.Decode<ushort>(rowMem, ordinal));
                break;
            case ParamKind.Int32:
                AssertEqual(ordinal, expected.Kind, (int)expected.Expected!, decoder.DecodeInt32(rowMem, ordinal, col));
                break;
            case ParamKind.UInt32:
                AssertEqual(ordinal, expected.Kind, (uint)expected.Expected!, decoder.Decode<uint>(rowMem, ordinal));
                break;
            case ParamKind.Int64:
                AssertEqual(ordinal, expected.Kind, (long)expected.Expected!, decoder.DecodeInt64(rowMem, ordinal, col));
                break;
            case ParamKind.UInt64:
                AssertEqual(ordinal, expected.Kind, (ulong)expected.Expected!, decoder.Decode<ulong>(rowMem, ordinal));
                break;
            case ParamKind.Single:
                {
                    var exp = (float)expected.Expected!;
                    var act = decoder.DecodeFloat(rowMem, ordinal, col);
                    if (!(float.IsNaN(exp) && float.IsNaN(act)) &&
                        BitConverter.SingleToInt32Bits(exp) != BitConverter.SingleToInt32Bits(act))
                    {
                        throw new FuzzInvariantException($"Single round-trip mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)}.");
                    }

                    break;
                }
            case ParamKind.Double:
                {
                    var exp = (double)expected.Expected!;
                    var act = decoder.DecodeDouble(rowMem, ordinal, col);
                    if (!(double.IsNaN(exp) && double.IsNaN(act)) &&
                        BitConverter.DoubleToInt64Bits(exp) != BitConverter.DoubleToInt64Bits(act))
                    {
                        throw new FuzzInvariantException($"Double round-trip mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)}.");
                    }

                    break;
                }
            case ParamKind.Half:
                {
                    var exp = (Half)expected.Expected!;
                    var act = decoder.Decode<Half>(rowMem, ordinal);
                    if (!(Half.IsNaN(exp) && Half.IsNaN(act)) &&
                        BitConverter.HalfToUInt16Bits(exp) != BitConverter.HalfToUInt16Bits(act))
                    {
                        throw new FuzzInvariantException(
                            $"Half round-trip mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)}: exp=0x{BitConverter.HalfToUInt16Bits(exp):X4}, act=0x{BitConverter.HalfToUInt16Bits(act):X4}.");
                    }

                    break;
                }
            case ParamKind.Decimal:
                AssertEqual(ordinal, expected.Kind, (decimal)expected.Expected!, decoder.DecodeDecimal(rowMem, ordinal, col));
                break;
            case ParamKind.MySqlDecimal:
                {
                    var exp = (MySqlDecimal)expected.Expected!;
                    var act = decoder.Decode<MySqlDecimal>(rowMem, ordinal);
                    if (exp != act || exp.UnscaledValue != act.UnscaledValue || exp.Scale != act.Scale)
                    {
                        throw new FuzzInvariantException($"MySqlDecimal round-trip mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)}.");
                    }

                    break;
                }
            case ParamKind.BigInteger:
                AssertEqual(ordinal, expected.Kind, (BigInteger)expected.Expected!, decoder.Decode<BigInteger>(rowMem, ordinal));
                break;
            case ParamKind.Int128:
                AssertEqual(ordinal, expected.Kind, (Int128)expected.Expected!, decoder.Decode<Int128>(rowMem, ordinal));
                break;
            case ParamKind.UInt128:
                AssertEqual(ordinal, expected.Kind, (UInt128)expected.Expected!, decoder.Decode<UInt128>(rowMem, ordinal));
                break;
            case ParamKind.String:
            case ParamKind.Char:
            case ParamKind.CharArray:
            case ParamKind.JsonText:
                {
                    var exp = (string)expected.Expected!;
                    var act = decoder.DecodeString(rowMem, ordinal, col);
                    if (!string.Equals(exp, act, StringComparison.Ordinal))
                    {
                        throw new FuzzInvariantException(
                            $"String ({expected.Kind}) round-trip mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)}.");
                    }

                    break;
                }
            case ParamKind.Bytes:
            case ParamKind.ReadOnlyMemory:
                {
                    var exp = (byte[])expected.Expected!;
                    var act = decoder.DecodeBytes(rowMem, ordinal, col);
                    if (act is null || !exp.AsSpan().SequenceEqual(act))
                    {
                        throw new FuzzInvariantException(
                            $"Bytes ({expected.Kind}) round-trip mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)}.");
                    }

                    break;
                }
            case ParamKind.Guid:
                AssertEqual(ordinal, expected.Kind, (Guid)expected.Expected!, decoder.DecodeGuid(rowMem, ordinal, col));
                break;
            case ParamKind.DateOnly:
                AssertEqual(ordinal, expected.Kind, (DateOnly)expected.Expected!, decoder.DecodeDateOnly(rowMem, ordinal, col));
                break;
            case ParamKind.TimeOnly:
                AssertEqual(ordinal, expected.Kind, (TimeOnly)expected.Expected!, decoder.DecodeTimeOnly(rowMem, ordinal, col));
                break;
            case ParamKind.DateTime:
                AssertEqual(ordinal, expected.Kind, (DateTime)expected.Expected!, decoder.DecodeDateTime(rowMem, ordinal, col));
                break;
            case ParamKind.DateTimeOffset:
                {
                    var expUtc = (DateTime)expected.Expected!;
                    var actDto = decoder.DecodeDateTimeOffset(rowMem, ordinal, col);
                    if (actDto.UtcDateTime != expUtc)
                    {
                        throw new FuzzInvariantException(
                            $"DateTimeOffset round-trip mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)}: expected={expUtc:O}, actual={actDto.UtcDateTime:O}.");
                    }

                    break;
                }
            case ParamKind.TimeSpan:
                AssertEqual(ordinal, expected.Kind, (TimeSpan)expected.Expected!, decoder.Decode<TimeSpan>(rowMem, ordinal));
                break;
            case ParamKind.IPAddress:
                AssertEqual(ordinal, expected.Kind, (IPAddress)expected.Expected!, decoder.Decode<IPAddress>(rowMem, ordinal));
                break;
            case ParamKind.PhysicalAddress:
                AssertEqual(ordinal, expected.Kind, (PhysicalAddress)expected.Expected!, decoder.Decode<PhysicalAddress>(rowMem, ordinal));
                break;
            case ParamKind.BitArray:
                AssertEqual(ordinal, expected.Kind, (ulong)expected.Expected!, decoder.Decode<ulong>(rowMem, ordinal));
                break;
        }
    }

    private static void AssertEqual<T>(int ordinal, ParamKind kind, T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new FuzzInvariantException(
                $"Param round-trip mismatch at col {ordinal.ToString(CultureInfo.InvariantCulture)} ({kind}): expected='{expected}', actual='{actual}'.");
        }
    }

    // =========================================================================
    // MODE 1: Synthetic SqlConnectionPool<FakeSqlConnection> Adversarial Chaos
    // =========================================================================

    private static void RunPoolChaosWithWatchdog(int scenario, ReadOnlySpan<byte> body)
    {
        var bytes = body.ToArray();
        try
        {
            RunPoolScenarioAsync(scenario, bytes)
                .WaitAsync(TimeSpan.FromSeconds(2))
                .GetAwaiter()
                .GetResult();
        }
        catch (TimeoutException ex)
        {
            throw new FuzzInvariantException(
                $"SYNTHETIC POOL DEADLOCK: scenario {scenario.ToString(CultureInfo.InvariantCulture)} exceeded 2s watchdog.",
                ex);
        }
    }

    private static Task RunPoolScenarioAsync(int scenario, byte[] bytes) =>
        scenario switch
        {
            0 => RunInlineCancellationLiveWaitersTestAsync(bytes),
            1 => RunBurstEnqueueCancelRecoveryTestAsync(bytes),
            2 => RunLeasePreparedStatementDisposeRaceTestAsync(bytes),
            3 => RunFaultingReusePredicateTestAsync(bytes),
            4 => RunOverlappingCleanAndConcurrentDisposeTestAsync(bytes),
            _ => RunCombinedSyntheticPoolChaosAsync(bytes),
        };

    // --- Pool Scenario 0: Tight inline cancellation around RentAsync + _liveWaiters leak oracle ---
    private static async Task RunInlineCancellationLiveWaitersTestAsync(byte[] bytes)
    {
        var cfg0 = bytes.Length > 0 ? bytes[0] : (byte)0;
        var cfg1 = bytes.Length > 1 ? bytes[1] : (byte)0;
        var maxSize = 1 + (cfg0 & 0x01); // 1..2
        var maxWaitQueue = 1 + ((cfg0 >> 1) & 0x01); // 1..2!
        var useTimeout = (cfg0 & 0x04) != 0;
        var rounds = 4 + ((cfg0 >> 3) % 10); // 4..13 rounds
        var racersPerRound = 2 + ((cfg1 & 0x03)); // 2..5 racers

        var timeProvider = new FuzzTimeProvider();
        var tracker = new PoolLifecycleTracker(maxSize);
        var pool = new SqlConnectionPool<FakeSqlConnection>(
            new SqlPoolOptions
            {
                MaximumSize = maxSize,
                MaximumWaitQueueSize = maxWaitQueue,
                AcquisitionTimeout = useTimeout ? TimeSpan.FromMilliseconds(20) : Timeout.InfiniteTimeSpan,
                CleanerPeriod = TimeSpan.Zero,
            },
            tracker.CreateConnectionAsync,
            tracker.DefaultReusePredicate,
            timeProvider);

        try
        {
            // Hold ALL MaximumSize slots busy
            var busy = new ISqlConnection[maxSize];
            for (var i = 0; i < maxSize; i++)
            {
                busy[i] = await pool.GetConnectionAsync().ConfigureAwait(false);
                tracker.TrackLeaseAcquired(busy[i]);
                tracker.ObservePoolSize(pool);
            }

            // Hammer tight inline cancellation around RentAsync!
            for (var r = 0; r < rounds; r++)
            {
                var roundByte = bytes.Length > 2 ? bytes[2 + (r % (bytes.Length - 2))] : (byte)r;
                var tasks = new Task[racersPerRound];
                for (var t = 0; t < racersPerRound; t++)
                {
                    var localT = t;
                    var spin = (roundByte + t) & 0x07;
                    tasks[t] = Task.Run(async () =>
                    {
                        using var cts = new CancellationTokenSource();
                        if ((roundByte & 0x08) != 0 && localT == 0)
                        {
                            // Pre-canceled token
                            cts.Cancel();
                        }

                        var cancelTask = Task.Run(() =>
                        {
                            Thread.SpinWait(spin * 8);
                            cts.Cancel();
                        });

                        try
                        {
                            var lease = await pool.GetConnectionAsync(cts.Token).ConfigureAwait(false);
                            tracker.TrackLeaseAcquired(lease);
                            tracker.ObservePoolSize(pool);
                            await lease.DisposeAsync().ConfigureAwait(false);
                        }
                        catch (Exception ex) when (ex is OperationCanceledException or SqlClientException or TimeoutException)
                        {
                        }
                        finally
                        {
                            await cancelTask.ConfigureAwait(false);
                        }
                    });
                }

                // Occasionally release one busy slot concurrently so ReturnFastOrAsync races OnWaiterCanceled!
                var releasedBusy0 = false;
                if ((roundByte & 0x10) != 0)
                {
                    await busy[0].DisposeAsync().ConfigureAwait(false);
                    releasedBusy0 = true;
                }

                if (useTimeout && (roundByte & 0x20) != 0)
                {
                    timeProvider.Advance(TimeSpan.FromMilliseconds(25));
                }

                await Task.WhenAll(tasks).ConfigureAwait(false);

                if (releasedBusy0)
                {
                    // After all racers have exited, the slot MUST be free and acquirable!
                    busy[0] = await pool.GetConnectionAsync().ConfigureAwait(false);
                    tracker.TrackLeaseAcquired(busy[0]);
                }

                tracker.ObservePoolSize(pool);
            }

            // POST-STORM _liveWaiters LEAK VERIFICATION:
            // All MaximumSize slots are currently held busy; MaximumWaitQueueSize new waiters MUST be able to enqueue!
            var probeCts = new CancellationTokenSource();
            var probeWaiters = new Task<ISqlConnection>[maxWaitQueue];
            for (var i = 0; i < maxWaitQueue; i++)
            {
                probeWaiters[i] = pool.GetConnectionAsync(probeCts.Token).AsTask();
                if (probeWaiters[i].IsFaulted)
                {
                    throw new FuzzInvariantException(
                        $"_liveWaiters LEAK DETECTED: probe waiter #{i.ToString(CultureInfo.InvariantCulture)} (of MaximumWaitQueueSize={maxWaitQueue.ToString(CultureInfo.InvariantCulture)}) failed immediately after inline cancel storm: {probeWaiters[i].Exception?.GetBaseException().Message}");
                }
            }

            // And the (MaximumWaitQueueSize + 1)-th waiter MUST be rejected as wait-queue-full!
            var overflow = pool.GetConnectionAsync(CancellationToken.None);
            var overflowRejected = false;
            try
            {
                var unexpected = await overflow.ConfigureAwait(false);
                await unexpected.DisposeAsync().ConfigureAwait(false);
            }
            catch (SqlClientException)
            {
                overflowRejected = true;
            }

            if (!overflowRejected)
            {
                throw new FuzzInvariantException(
                    $"WAIT QUEUE CAP VIOLATION: waiter #{(maxWaitQueue + 1).ToString(CultureInfo.InvariantCulture)} was NOT rejected with SqlClientException when MaximumWaitQueueSize={maxWaitQueue.ToString(CultureInfo.InvariantCulture)}!");
            }

            // Cancel probe waiters cleanly and verify they unwind
            probeCts.Cancel();
            for (var i = 0; i < probeWaiters.Length; i++)
            {
                try
                {
                    var lease = await probeWaiters[i].ConfigureAwait(false);
                    await lease.DisposeAsync().ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
            }

            probeCts.Dispose();

            // Release busy slots
            for (var i = 0; i < busy.Length; i++)
            {
                await busy[i].DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            await pool.DisposeAsync().ConfigureAwait(false);
        }

        tracker.AssertPostDisposeClean(pool);
    }

    // --- Pool Scenario 1: Repeated burst enqueue + cancel while slots held busy ---
    private static async Task RunBurstEnqueueCancelRecoveryTestAsync(byte[] bytes)
    {
        var cfg0 = bytes.Length > 0 ? bytes[0] : (byte)0;
        var cfg1 = bytes.Length > 1 ? bytes[1] : (byte)0;
        var maxSize = 1 + (cfg0 & 0x01); // 1..2
        var maxWaitQueue = ((cfg0 >> 1) & 0x03) switch
        {
            0 => -1, // unlimited
            1 => 2,
            2 => 4,
            _ => 8,
        };
        var useTimeout = (cfg0 & 0x08) != 0;
        var waves = 3 + ((cfg0 >> 4) % 8); // 3..10 waves
        var burstSize = 4 + (cfg1 % 13); // 4..16 waiters per burst

        var timeProvider = new FuzzTimeProvider();
        var tracker = new PoolLifecycleTracker(maxSize) { YieldOnFactory = (cfg1 & 0x80) != 0 };
        var pool = new SqlConnectionPool<FakeSqlConnection>(
            new SqlPoolOptions
            {
                MaximumSize = maxSize,
                MaximumWaitQueueSize = maxWaitQueue,
                AcquisitionTimeout = useTimeout ? TimeSpan.FromMilliseconds(15) : Timeout.InfiniteTimeSpan,
                CleanerPeriod = TimeSpan.Zero,
            },
            tracker.CreateConnectionAsync,
            tracker.DefaultReusePredicate,
            timeProvider);

        try
        {
            var busy = new ISqlConnection[maxSize];
            for (var i = 0; i < maxSize; i++)
            {
                busy[i] = await pool.GetConnectionAsync().ConfigureAwait(false);
                tracker.TrackLeaseAcquired(busy[i]);
            }

            for (var w = 0; w < waves; w++)
            {
                var waveByte = bytes.Length > 2 ? bytes[2 + (w % (bytes.Length - 2))] : (byte)w;
                var ctsArr = new CancellationTokenSource[burstSize];
                var waiterTasks = new Task<ISqlConnection>[burstSize];

                for (var i = 0; i < burstSize; i++)
                {
                    ctsArr[i] = new CancellationTokenSource();
                    waiterTasks[i] = pool.GetConnectionAsync(ctsArr[i].Token).AsTask();
                }

                // Cancel in varied order (middle-first, reverse, forward) to exercise doubly-linked list removal!
                var orderMode = waveByte & 0x03;
                if (orderMode == 0)
                {
                    // Middle, then tail, then head
                    for (var i = 1; i < burstSize - 1; i++) ctsArr[i].Cancel();
                    if (burstSize > 1) ctsArr[burstSize - 1].Cancel();
                    ctsArr[0].Cancel();
                }
                else if (orderMode == 1)
                {
                    // Reverse order
                    for (var i = burstSize - 1; i >= 0; i--) ctsArr[i].Cancel();
                }
                else if (orderMode == 2 && useTimeout)
                {
                    // Cancel half, time out the rest via FuzzTimeProvider!
                    for (var i = 0; i < burstSize; i += 2) ctsArr[i].Cancel();
                    timeProvider.Advance(TimeSpan.FromMilliseconds(20));
                    for (var i = 1; i < burstSize; i += 2) ctsArr[i].Cancel();
                }
                else
                {
                    // Release one busy slot (optionally unhealthy!) while canceling waiters concurrently!
                    var markUnhealthy = (waveByte & 0x08) != 0;
                    if (markUnhealthy)
                    {
                        tracker.MarkAllNextReuseFalse();
                    }

                    var releaseTask = busy[0].DisposeAsync().AsTask();
                    for (var i = 0; i < burstSize; i++)
                    {
                        ctsArr[i].Cancel();
                    }

                    await releaseTask.ConfigureAwait(false);
                    tracker.ClearNextReuseFalse();
                }

                for (var i = 0; i < burstSize; i++)
                {
                    try
                    {
                        var lease = await waiterTasks[i].ConfigureAwait(false);
                        tracker.TrackLeaseAcquired(lease);
                        await lease.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or SqlClientException)
                    {
                    }
                    finally
                    {
                        ctsArr[i].Dispose();
                    }
                }

                if (orderMode == 3)
                {
                    // Re-acquire busy[0] after it was released during the race
                    busy[0] = await pool.GetConnectionAsync().ConfigureAwait(false);
                    tracker.TrackLeaseAcquired(busy[0]);
                }

                tracker.ObservePoolSize(pool);
            }

            // Release all busy slots and verify full slot recovery + wait queue capacity
            for (var i = 0; i < busy.Length; i++)
            {
                await busy[i].DisposeAsync().ConfigureAwait(false);
            }

            var verify = new ISqlConnection[maxSize];
            for (var i = 0; i < maxSize; i++)
            {
                verify[i] = await pool.GetConnectionAsync().ConfigureAwait(false);
                tracker.TrackLeaseAcquired(verify[i]);
            }

            if (maxWaitQueue > 0)
            {
                using var probeCts = new CancellationTokenSource();
                var probes = new Task<ISqlConnection>[maxWaitQueue];
                for (var i = 0; i < maxWaitQueue; i++)
                {
                    probes[i] = pool.GetConnectionAsync(probeCts.Token).AsTask();
                    if (probes[i].IsFaulted)
                    {
                        throw new FuzzInvariantException(
                            $"BURST WAIT QUEUE LEAK: waiter #{i.ToString(CultureInfo.InvariantCulture)} rejected after burst cancel recovery!");
                    }
                }

                probeCts.Cancel();
                for (var i = 0; i < probes.Length; i++)
                {
                    try
                    {
                        var lease = await probes[i].ConfigureAwait(false);
                        await lease.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
            }

            for (var i = 0; i < verify.Length; i++)
            {
                await verify[i].DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            await pool.DisposeAsync().ConfigureAwait(false);
        }

        tracker.AssertPostDisposeClean(pool);
    }

    // --- Pool Scenario 2: Concurrent LeasePreparedStatement ops racing stmt.DisposeAsync() after early lease.DisposeAsync() ---
    private static async Task RunLeasePreparedStatementDisposeRaceTestAsync(byte[] bytes)
    {
        var cfg0 = bytes.Length > 0 ? bytes[0] : (byte)0;
        var cfg1 = bytes.Length > 1 ? bytes[1] : (byte)0;
        var maxSize = 1 + (cfg0 & 0x01); // 1..2 (tiny so returned conn immediately goes to contender!)
        var iterations = 3 + ((cfg0 >> 1) % 6); // 3..8 iterations
        var yieldOps = (cfg0 & 0x10) != 0;
        var yieldDispose = (cfg0 & 0x20) != 0;
        var contenderCount = 1 + ((cfg0 >> 6) & 0x03); // 1..4 contending lease workers

        var tracker = new PoolLifecycleTracker(maxSize)
        {
            YieldOnCommands = yieldOps,
            YieldOnDispose = yieldDispose,
            UseSyncVtsDispose = (cfg1 & 0x04) != 0,
        };
        var pool = new SqlConnectionPool<FakeSqlConnection>(
            new SqlPoolOptions
            {
                MaximumSize = maxSize,
                MaximumWaitQueueSize = -1,
                AcquisitionTimeout = Timeout.InfiniteTimeSpan,
                CleanerPeriod = TimeSpan.Zero,
            },
            tracker.CreateConnectionAsync,
            tracker.DefaultReusePredicate);

        try
        {
            var stopContenders = 0;
            var contenderTasks = new Task[contenderCount];
            for (var c = 0; c < contenderCount; c++)
            {
                var cid = c;
                contenderTasks[c] = Task.Run(async () =>
                {
                    var loops = 0;
                    while (Volatile.Read(ref stopContenders) == 0 && loops++ < 64)
                    {
                        var lease = await pool.GetConnectionAsync().ConfigureAwait(false);
                        tracker.TrackLeaseAcquired(lease);
                        try
                        {
                            tracker.ObservePoolSize(pool);
                            if ((cid & 1) == 0)
                            {
                                _ = await lease.QueryAsync("SELECT 1").ConfigureAwait(false);
                            }
                            else
                            {
                                _ = await lease.ExecuteAsync("UPDATE t SET x=1").ConfigureAwait(false);
                            }
                        }
                        finally
                        {
                            await lease.DisposeAsync().ConfigureAwait(false);
                        }
                    }
                });
            }

            try
            {
                for (var iter = 0; iter < iterations; iter++)
                {
                    var opByte = bytes.Length > 2 ? bytes[2 + (iter % (bytes.Length - 2))] : (byte)(cfg1 + iter);
                    var lease = await pool.GetConnectionAsync().ConfigureAwait(false);
                    tracker.TrackLeaseAcquired(lease);

                    var stmt = await lease.PrepareAsync("SELECT ? AS v").ConfigureAwait(false);

                    // Early lease.DisposeAsync() while stmt pins the lease!
                    await lease.DisposeAsync().ConfigureAwait(false);

                    var opA = opByte & 0x07;
                    var opB = (opByte >> 3) & 0x07;
                    var disposeYields = (opByte >> 6) & 0x03;

                    var raceOpA = Task.Run(() => ExecutePreparedStatementOpAsync(stmt, opA));
                    var raceOpB = (opByte & 0x40) != 0
                        ? Task.Run(() => ExecutePreparedStatementOpAsync(stmt, opB))
                        : Task.CompletedTask;
                    var raceDispose = Task.Run(async () =>
                    {
                        for (var y = 0; y < disposeYields; y++)
                        {
                            await Task.Yield();
                        }

                        await stmt.DisposeAsync().ConfigureAwait(false);
                    });

                    await Task.WhenAll(raceOpA, raceOpB, raceDispose).ConfigureAwait(false);
                    // Ensure disposed
                    await stmt.DisposeAsync().ConfigureAwait(false);
                    tracker.ObservePoolSize(pool);
                }
            }
            finally
            {
                Volatile.Write(ref stopContenders, 1);
            }

            await Task.WhenAll(contenderTasks).ConfigureAwait(false);

            // Verify all MaximumSize slots can still be acquired (no child-count corruption / slot leak!)
            var check = new ISqlConnection[maxSize];
            for (var i = 0; i < maxSize; i++)
            {
                check[i] = await pool.GetConnectionAsync().ConfigureAwait(false);
                tracker.TrackLeaseAcquired(check[i]);
            }

            for (var i = 0; i < maxSize; i++)
            {
                await check[i].DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            await pool.DisposeAsync().ConfigureAwait(false);
        }

        tracker.AssertPostDisposeClean(pool);
    }

    private static async Task ExecutePreparedStatementOpAsync(ISqlPreparedStatement stmt, int op)
    {
        try
        {
            switch (op & 0x07)
            {
                case 0:
                    _ = await stmt.QueryAsync(SqlParameters.Create(1)).ConfigureAwait(false);
                    break;
                case 1:
                    _ = await stmt.CollectAsync(0, static (int _, SqlRow _) => { }, SqlParameters.Create(2))
                        .ConfigureAwait(false);
                    break;
                case 2:
                    _ = await stmt.ExecuteAsync(SqlParameters.Create(3)).ConfigureAwait(false);
                    break;
                case 3:
                    _ = await stmt.ExecuteBatchAsync([SqlParameters.Create(1), SqlParameters.Create(2)])
                        .ConfigureAwait(false);
                    break;
                case 4:
                    await using (var cursor = await stmt.OpenCursorAsync(SqlParameters.Create(4), fetchSize: 2).ConfigureAwait(false))
                    {
                        _ = await cursor.ReadAsync(2).ConfigureAwait(false);
                    }

                    break;
                case 5:
                    await using (var reader = await stmt.ExecuteReaderAsync(SqlParameters.Create(5)).ConfigureAwait(false))
                    {
                        _ = await reader.ReadAsync().ConfigureAwait(false);
                    }

                    break;
                case 6:
                    await using (var resReader = await ((ISqlResultPreparedStatement)stmt)
                                     .ExecuteResultReaderAsync(SqlParameters.Create(6), CancellationToken.None)
                                     .ConfigureAwait(false))
                    {
                        _ = await ((ISqlResultBoundaryReader)resReader).InitializeAsync().ConfigureAwait(false);
                    }

                    break;
                default:
                    await foreach (var _ in stmt.StreamAsync(SqlParameters.Create(7), fetchSize: 2).ConfigureAwait(false))
                    {
                        break;
                    }

                    break;
            }
        }
        catch (ObjectDisposedException)
        {
            // Expected when stmt.DisposeAsync() won the race!
        }
    }

    // --- Pool Scenario 3: Faulting _reusePredicate across RentAsync, RentAfterSlotAsync, CleanAsync, ReturnFastOrAsync ---
    private static async Task RunFaultingReusePredicateTestAsync(byte[] bytes)
    {
        var cfg0 = bytes.Length > 0 ? bytes[0] : (byte)0;
        var cfg1 = bytes.Length > 1 ? bytes[1] : (byte)0;
        var maxSize = 2 + (cfg0 & 0x01); // 2..3 (at least 2 so RentAfterSlotAsync pops 2nd idle!)
        var throwOnDispose = (cfg0 & 0x04) != 0;
        var yieldOnDispose = (cfg0 & 0x08) != 0;
        var faultMask = cfg1;

        var timeProvider = new FuzzTimeProvider();
        var tracker = new PoolLifecycleTracker(maxSize)
        {
            YieldOnDispose = yieldOnDispose,
            ThrowOnDispose = throwOnDispose,
        };

        // Programmable per-call behavior queue for _reusePredicate: 0=true, 1=false, 2=throw!
        var predicatePlan = new ConcurrentQueue<int>();
        var predicateCallCount = 0;

        bool FaultingPredicate(FakeSqlConnection conn)
        {
            conn.OnReuseCheck();
            var call = Interlocked.Increment(ref predicateCallCount);
            if (predicatePlan.TryDequeue(out var action))
            {
                if (action == 2)
                {
                    throw new InvalidOperationException("Simulated reuse predicate fault (scripted).");
                }

                return action == 0;
            }

            if ((faultMask & (1 << (call & 7))) != 0)
            {
                throw new InvalidOperationException("Simulated reuse predicate fault (mask).");
            }

            return true;
        }

        var pool = new SqlConnectionPool<FakeSqlConnection>(
            new SqlPoolOptions
            {
                MaximumSize = maxSize,
                MaximumWaitQueueSize = 2,
                IdleTimeout = TimeSpan.FromMilliseconds(25),
                CleanerPeriod = TimeSpan.FromMilliseconds(10),
            },
            tracker.CreateConnectionAsync,
            FaultingPredicate,
            timeProvider);

        try
        {
            // 1. ReturnFastOrAsync fault: rent -> release -> predicate throws!
            predicatePlan.Clear();
            var l1 = await pool.GetConnectionAsync().ConfigureAwait(false);
            tracker.TrackLeaseAcquired(l1);
            predicatePlan.Enqueue(2); // throw in ReturnFastOrAsync!
            try
            {
                await l1.DisposeAsync().ConfigureAwait(false);
            }
            catch (InvalidOperationException)
            {
            }

            tracker.ObservePoolSize(pool);

            // 2. RentAsync fast-pop fault: put 1 idle -> next RentAsync pops it and throws!
            var l2 = await pool.GetConnectionAsync().ConfigureAwait(false);
            tracker.TrackLeaseAcquired(l2);
            predicatePlan.Enqueue(0); // ReturnFastOrAsync -> reusable (pushes to _idle)
            await l2.DisposeAsync().ConfigureAwait(false);

            predicatePlan.Enqueue(2); // RentAsync pops idle -> throws!
            try
            {
                var l2b = await pool.GetConnectionAsync().ConfigureAwait(false);
                await l2b.DisposeAsync().ConfigureAwait(false);
            }
            catch (InvalidOperationException)
            {
            }

            tracker.ObservePoolSize(pool);

            // 3. RentAfterSlotAsync fault: put 2 idles -> 1st returns false (stale), 2nd throws in RentAfterSlotAsync!
            var a = await pool.GetConnectionAsync().ConfigureAwait(false);
            var b = await pool.GetConnectionAsync().ConfigureAwait(false);
            tracker.TrackLeaseAcquired(a);
            tracker.TrackLeaseAcquired(b);
            predicatePlan.Enqueue(0); // a -> idle
            predicatePlan.Enqueue(0); // b -> idle
            await a.DisposeAsync().ConfigureAwait(false);
            await b.DisposeAsync().ConfigureAwait(false);

            predicatePlan.Enqueue(1); // RentAsync top idle -> false (enters RentAfterSlotAsync!)
            predicatePlan.Enqueue(2); // RentAfterSlotAsync 2nd idle -> throws!
            try
            {
                var c = await pool.GetConnectionAsync().ConfigureAwait(false);
                await c.DisposeAsync().ConfigureAwait(false);
            }
            catch (InvalidOperationException)
            {
            }

            tracker.ObservePoolSize(pool);

            // 4. CleanAsync & ScheduleClean fault: put 2 idles -> CleanAsync throws on 1st or 2nd!
            var d = await pool.GetConnectionAsync().ConfigureAwait(false);
            var e = await pool.GetConnectionAsync().ConfigureAwait(false);
            tracker.TrackLeaseAcquired(d);
            tracker.TrackLeaseAcquired(e);
            predicatePlan.Enqueue(0);
            predicatePlan.Enqueue(0);
            await d.DisposeAsync().ConfigureAwait(false);
            await e.DisposeAsync().ConfigureAwait(false);

            if ((cfg0 & 0x10) != 0)
            {
                predicatePlan.Enqueue(0); // 1st reusable
                predicatePlan.Enqueue(2); // 2nd throws in CleanAsync!
            }
            else
            {
                predicatePlan.Enqueue(2); // 1st throws in CleanAsync!
            }

            try
            {
                await pool.CleanAsync().ConfigureAwait(false);
            }
            catch (InvalidOperationException)
            {
            }

            // Also fire periodic ScheduleClean with a predicate fault (must not crash or jam _scheduledCleanRunning!)
            predicatePlan.Enqueue(2);
            timeProvider.Advance(TimeSpan.FromMilliseconds(15));
            tracker.ObservePoolSize(pool);

            // 5. Concurrent fuzz workers with random predicate faults from mask
            var workerTasks = new Task[3];
            for (var w = 0; w < workerTasks.Length; w++)
            {
                workerTasks[w] = Task.Run(async () =>
                {
                    for (var i = 0; i < 4; i++)
                    {
                        try
                        {
                            var lease = await pool.GetConnectionAsync().ConfigureAwait(false);
                            tracker.TrackLeaseAcquired(lease);
                            tracker.ObservePoolSize(pool);
                            try
                            {
                                _ = await lease.ExecuteAsync("SELECT 1").ConfigureAwait(false);
                            }
                            finally
                            {
                                await lease.DisposeAsync().ConfigureAwait(false);
                            }
                        }
                        catch (Exception ex) when (ex is InvalidOperationException or IOException or SqlClientException or AggregateException)
                        {
                        }
                    }
                });
            }

            await Task.WhenAll(workerTasks).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                await pool.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (throwOnDispose && ex is IOException or AggregateException)
            {
            }
        }

        tracker.AssertPostDisposeClean(pool);
    }

    // --- Pool Scenario 4: Overlapping ScheduleClean / CleanAsync + concurrent pool.DisposeAsync() ---
    private static async Task RunOverlappingCleanAndConcurrentDisposeTestAsync(byte[] bytes)
    {
        var cfg0 = bytes.Length > 0 ? bytes[0] : (byte)0;
        var cfg1 = bytes.Length > 1 ? bytes[1] : (byte)0;
        var maxSize = 2 + (cfg0 & 0x03); // 2..5
        var throwOnDispose = (cfg0 & 0x04) != 0;
        var fireMultipleCleanerTicks = (cfg0 & 0x08) != 0;
        var alsoCallExplicitClean = (cfg0 & 0x10) != 0;
        var failReuseDuringClean = (cfg0 & 0x20) != 0;

        var timeProvider = new FuzzTimeProvider();
        var tracker = new PoolLifecycleTracker(maxSize)
        {
            YieldOnDispose = (cfg0 & 0x40) != 0,
            ThrowOnDispose = throwOnDispose,
            UseSyncVtsDispose = (cfg0 & 0x80) != 0,
        };

        var pool = new SqlConnectionPool<FakeSqlConnection>(
            new SqlPoolOptions
            {
                MaximumSize = maxSize,
                MaximumWaitQueueSize = 4,
                IdleTimeout = TimeSpan.FromMilliseconds(10),
                MaximumLifetime = TimeSpan.FromMilliseconds(30),
                CleanerPeriod = TimeSpan.FromMilliseconds(5),
            },
            tracker.CreateConnectionAsync,
            conn =>
            {
                conn.OnReuseCheck();
                if (conn.ThrowOnNextReuse)
                {
                    conn.ThrowOnNextReuse = false;
                    throw new InvalidOperationException("Simulated clean predicate error.");
                }

                return conn.IsReusable;
            },
            timeProvider);

        // Phase A: Fill all MaximumSize slots into _idle
        var leases = new ISqlConnection[maxSize];
        for (var i = 0; i < maxSize; i++)
        {
            leases[i] = await pool.GetConnectionAsync().ConfigureAwait(false);
            tracker.TrackLeaseAcquired(leases[i]);
            tracker.ObservePoolSize(pool);
        }

        for (var i = 0; i < maxSize; i++)
        {
            await leases[i].DisposeAsync().ConfigureAwait(false);
            tracker.ObservePoolSize(pool);
        }

        // Phase B: Gate disposal of idle connections so ScheduleClean & explicit CleanAsync are GUARANTEED
        // to be in-flight when 2 concurrent pool.DisposeAsync() calls run!
        var cleanGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var idleGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allConns = tracker.GetCreatedSnapshot();
        for (var i = 0; i < allConns.Length; i++)
        {
            if ((i & 1) == 0)
            {
                allConns[i].IsReusable = false;
                allConns[i].DisposeGate = cleanGate.Task;
                if (failReuseDuringClean && i == 0)
                {
                    allConns[i].ThrowOnNextReuse = true;
                }
            }
            else
            {
                allConns[i].DisposeGate = idleGate.Task;
            }
        }

        // Trigger ScheduleClean via FuzzTimeProvider (multiple ticks to verify non-overlapping tick guard!)
        timeProvider.Advance(TimeSpan.FromMilliseconds(6));
        tracker.ObservePoolSize(pool);
        if (fireMultipleCleanerTicks)
        {
            timeProvider.Advance(TimeSpan.FromMilliseconds(6));
            timeProvider.Advance(TimeSpan.FromMilliseconds(6));
            tracker.ObservePoolSize(pool);
        }

        Task? explicitCleanTask = null;
        if (alsoCallExplicitClean)
        {
            explicitCleanTask = pool.CleanAsync();
            tracker.ObservePoolSize(pool);
        }

        // Start TWO concurrent pool.DisposeAsync() calls while clean is blocked on cleanGate!
        var dispose1 = pool.DisposeAsync().AsTask();
        var dispose2 = pool.DisposeAsync().AsTask();
        tracker.ObservePoolSize(pool);

        // Release gates in fuzz-controlled order
        var releaseOrder = (cfg1 & 0x03);
        var releaser = Task.Run(async () =>
        {
            await Task.Yield();
            if (releaseOrder == 0)
            {
                idleGate.TrySetResult();
                await Task.Yield();
                cleanGate.TrySetResult();
            }
            else if (releaseOrder == 1)
            {
                cleanGate.TrySetResult();
                await Task.Yield();
                idleGate.TrySetResult();
            }
            else
            {
                cleanGate.TrySetResult();
                idleGate.TrySetResult();
            }
        });

        try
        {
            await Task.WhenAll(dispose1, dispose2).ConfigureAwait(false);
        }
        catch (Exception ex) when (throwOnDispose && ex is IOException or AggregateException)
        {
        }

        // STRICT IMMEDIATE INVARIANT: the VERY INSTANT await pool.DisposeAsync() returns (ZERO yields!),
        // pool.Size MUST be 0 AND created == disposed!
        tracker.AssertPostDisposeClean(pool);

        await releaser.ConfigureAwait(false);
        if (explicitCleanTask is not null)
        {
            try
            {
                await explicitCleanTask.ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or AggregateException)
            {
            }
        }

        // Verify post-dispose GetConnectionAsync throws ObjectDisposedException and CleanAsync completes cleanly
        await pool.CleanAsync().ConfigureAwait(false);
        var postDisposeThrew = false;
        try
        {
            var unexpected = await pool.GetConnectionAsync().ConfigureAwait(false);
            await unexpected.DisposeAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            postDisposeThrew = true;
        }

        if (!postDisposeThrew)
        {
            throw new FuzzInvariantException("POST-DISPOSE VIOLATION: GetConnectionAsync did not throw ObjectDisposedException!");
        }
    }

    // --- Pool Scenarios 5..7: Combined all-in-one synthetic chaos storm ---
    private static async Task RunCombinedSyntheticPoolChaosAsync(byte[] bytes)
    {
        var cursor = new FuzzCursor(bytes);
        var cfg0 = cursor.NextByte();
        var cfg1 = cursor.NextByte();

        var maxSize = 1 + (cfg0 % 3); // 1..3
        var workerCount = 2 + ((cfg0 >> 2) % 4); // 2..5
        var opsPerWorker = 3 + ((cfg0 >> 5) % 5); // 3..7
        var maxWaitQueue = (cfg1 & 0x07) switch
        {
            0 => -1,
            1 => 0,
            2 => 1,
            3 => 2,
            4 => 3,
            _ => -1,
        };
        var enableAcqTimeout = (cfg1 & 0x08) != 0;
        var enableExpirations = (cfg1 & 0x10) != 0;
        var enableFaults = (cfg1 & 0x20) != 0;
        var concurrentDispose = (cfg1 & 0x40) != 0 && (cfg1 & 0x80) != 0;

        var timeProvider = new FuzzTimeProvider();
        var tracker = new PoolLifecycleTracker(maxSize)
        {
            YieldOnFactory = (cfg0 & 0x04) != 0,
            YieldOnCommands = (cfg0 & 0x08) != 0,
            YieldOnDispose = (cfg0 & 0x10) != 0,
            UseSyncVtsDispose = (cfg0 & 0x20) != 0,
            ThrowOnDispose = enableFaults && (cfg0 & 0x80) != 0,
            FactoryFaultModulo = enableFaults ? 7 : 0,
        };

        var predCalls = 0;
        bool CombinedPredicate(FakeSqlConnection conn)
        {
            conn.OnReuseCheck();
            var c = Interlocked.Increment(ref predCalls);
            if (enableFaults && (c % 11) == 5)
            {
                throw new InvalidOperationException("Simulated combined predicate fault.");
            }

            if (enableFaults && (c % 9) == 4)
            {
                return false;
            }

            return conn.IsReusable;
        }

        var pool = new SqlConnectionPool<FakeSqlConnection>(
            new SqlPoolOptions
            {
                MaximumSize = maxSize,
                MaximumWaitQueueSize = maxWaitQueue,
                AcquisitionTimeout = enableAcqTimeout ? TimeSpan.FromMilliseconds(12) : Timeout.InfiniteTimeSpan,
                IdleTimeout = enableExpirations ? TimeSpan.FromMilliseconds(15) : Timeout.InfiniteTimeSpan,
                MaximumLifetime = enableExpirations ? TimeSpan.FromMilliseconds(35) : Timeout.InfiniteTimeSpan,
                CleanerPeriod = enableExpirations ? TimeSpan.FromMilliseconds(8) : TimeSpan.Zero,
            },
            tracker.CreateConnectionAsync,
            CombinedPredicate,
            timeProvider);

        try
        {
            var workerTasks = new Task[workerCount];
            for (var w = 0; w < workerCount; w++)
            {
                var workerId = w;
                workerTasks[w] = Task.Run(async () =>
                {
                    for (var i = 0; i < opsPerWorker; i++)
                    {
                        var opByte = bytes.Length > 2
                            ? bytes[2 + (((workerId * 7) + i) % (bytes.Length - 2))]
                            : (byte)((workerId * 13) + i);

                        using var cts = new CancellationTokenSource();
                        Task? racer = null;
                        var cancelMode = (opByte >> 4) & 0x03;
                        if (cancelMode == 1)
                        {
                            cts.Cancel();
                        }
                        else if (cancelMode == 2)
                        {
                            var localCts = cts;
                            racer = Task.Run(() =>
                            {
                                Thread.SpinWait((opByte & 0x0F) * 4);
                                localCts.Cancel();
                            });
                        }

                        var ct = cancelMode == 0 ? CancellationToken.None : cts.Token;
                        try
                        {
                            tracker.ObservePoolSize(pool);
                            switch (opByte & 0x07)
                            {
                                case 0:
                                    _ = await pool.QueryAsync("SELECT 1", ct).ConfigureAwait(false);
                                    break;
                                case 1:
                                    _ = await pool.ExecuteAsync("UPDATE t SET a=1", ct).ConfigureAwait(false);
                                    break;
                                case 2:
                                    await using (var rdr = await pool.ExecuteReaderAsync("SELECT 1", SqlParameters.Empty, ct).ConfigureAwait(false))
                                    {
                                        _ = await rdr.ReadAsync(ct).ConfigureAwait(false);
                                    }

                                    break;
                                case 3:
                                    await foreach (var _ in pool.StreamAsync("SELECT 1", SqlParameters.Empty, 2, ct).ConfigureAwait(false))
                                    {
                                        break;
                                    }

                                    break;
                                case 4: // Lease + PreparedStatement early-lease-dispose race!
                                    {
                                        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
                                        tracker.TrackLeaseAcquired(lease);
                                        ISqlPreparedStatement? stmt = null;
                                        try
                                        {
                                            stmt = await lease.PrepareAsync("SELECT ?", ct).ConfigureAwait(false);
                                            await lease.DisposeAsync().ConfigureAwait(false);
                                            var t1 = Task.Run(() => ExecutePreparedStatementOpAsync(stmt, opByte >> 2));
                                            var t2 = Task.Run(() => stmt.DisposeAsync().AsTask());
                                            await Task.WhenAll(t1, t2).ConfigureAwait(false);
                                        }
                                        finally
                                        {
                                            if (stmt is not null)
                                            {
                                                try
                                                {
                                                    await stmt.DisposeAsync().ConfigureAwait(false);
                                                }
                                                catch (Exception ex) when (IsExpectedPoolChaosException(ex))
                                                {
                                                }
                                            }

                                            try
                                            {
                                                await lease.DisposeAsync().ConfigureAwait(false);
                                            }
                                            catch (Exception ex) when (IsExpectedPoolChaosException(ex))
                                            {
                                            }
                                        }

                                        break;
                                    }
                                case 5: // Lease + Transaction + early lease dispose
                                    {
                                        var lease = await pool.GetConnectionAsync(ct).ConfigureAwait(false);
                                        tracker.TrackLeaseAcquired(lease);
                                        ISqlTransaction? tx = null;
                                        try
                                        {
                                            tx = await lease.BeginTransactionAsync(ct).ConfigureAwait(false);
                                            await lease.DisposeAsync().ConfigureAwait(false);
                                            if ((opByte & 0x08) != 0)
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
                                            if (tx is not null)
                                            {
                                                try
                                                {
                                                    await tx.DisposeAsync().ConfigureAwait(false);
                                                }
                                                catch (Exception ex) when (IsExpectedPoolChaosException(ex))
                                                {
                                                }
                                            }

                                            try
                                            {
                                                await lease.DisposeAsync().ConfigureAwait(false);
                                            }
                                            catch (Exception ex) when (IsExpectedPoolChaosException(ex))
                                            {
                                            }
                                        }

                                        break;
                                    }
                                case 6: // Pooled ResultReader
                                    await using (var rr = await ((ISqlResultReaderConnection)pool)
                                                     .ExecuteResultReaderAsync("SELECT 1", SqlParameters.Empty, ct)
                                                     .ConfigureAwait(false))
                                    {
                                        _ = await ((ISqlResultBoundaryReader)rr).InitializeAsync(ct).ConfigureAwait(false);
                                    }

                                    break;
                                default:
                                    timeProvider.Advance(TimeSpan.FromMilliseconds(10));
                                    await pool.CleanAsync().ConfigureAwait(false);
                                    break;
                            }
                        }
                        catch (FuzzInvariantException)
                        {
                            throw;
                        }
                        catch (Exception ex) when (IsExpectedPoolChaosException(ex))
                        {
                        }
                        finally
                        {
                            if (racer is not null)
                            {
                                await racer.ConfigureAwait(false);
                            }
                        }
                    }
                });
            }

            Task? disposeTask = null;
            if (concurrentDispose)
            {
                disposeTask = Task.Run(async () =>
                {
                    await Task.Yield();
                    try
                    {
                        await pool.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (tracker.ThrowOnDispose && ex is IOException or AggregateException)
                    {
                    }
                });
            }

            await Task.WhenAll(workerTasks).ConfigureAwait(false);
            if (disposeTask is not null)
            {
                await disposeTask.ConfigureAwait(false);
            }
        }
        finally
        {
            try
            {
                await pool.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (tracker.ThrowOnDispose && ex is IOException or AggregateException)
            {
            }
        }

        tracker.AssertPostDisposeClean(pool);
    }

    private static bool IsExpectedPoolChaosException(Exception ex) =>
        ex is OperationCanceledException or
            TimeoutException or
            ObjectDisposedException or
            SqlClientException or
            InvalidOperationException or
            IOException or
            AggregateException;

    // =========================================================================
    // Helpers, Tracking Streams & Synthetic FakeSqlConnection
    // =========================================================================

    private static void VerifyCapturedFrames(byte[] wireBytes, List<(byte Sequence, byte[] Payload)> expected)
    {
        using var ms = new MemoryStream(wireBytes, writable: false);
        var reader = new MySqlPacketReader(ms);
        try
        {
            for (var i = 0; i < expected.Count; i++)
            {
                using var pkt = reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
                if (pkt.Sequence != expected[i].Sequence || !pkt.Span.SequenceEqual(expected[i].Payload))
                {
                    throw new FuzzInvariantException(
                        $"WRITER FRAME MISMATCH at #{i.ToString(CultureInfo.InvariantCulture)}: expected seq={expected[i].Sequence.ToString(CultureInfo.InvariantCulture)} len={expected[i].Payload.Length.ToString(CultureInfo.InvariantCulture)}, got seq={pkt.Sequence.ToString(CultureInfo.InvariantCulture)} len={pkt.Length.ToString(CultureInfo.InvariantCulture)}.");
                }
            }

            if (ms.Position != wireBytes.Length)
            {
                throw new FuzzInvariantException(
                    $"WRITER TRAILING BYTES LEAK: {((int)(wireBytes.Length - ms.Position)).ToString(CultureInfo.InvariantCulture)} extra byte(s) left in stream after expected frames!");
            }
        }
        finally
        {
            reader.CompleteAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static string BuildValidUtf8Text(ref FuzzCursor cursor, int length)
    {
        var sb = new StringBuilder(length);
        for (var i = 0; i < length; i++)
        {
            var b = cursor.NextByte();
            if ((b & 0xE0) == 0xE0)
            {
                sb.Append('é');
            }
            else if ((b & 0xE0) == 0xC0)
            {
                sb.Append('中');
            }
            else
            {
                sb.Append((char)(0x20 + (b % 95)));
            }
        }

        return sb.ToString();
    }

    private enum WriteBehavior : byte
    {
        SyncSucceeded = 0,
        AsyncSucceeded = 1,
        SyncThrowIo = 2,
        SyncFaultedVts = 3,
        AsyncFaultedVts = 4,
        SyncCanceledVts = 5,
        AsyncCanceledVts = 6,
        CompletedTask = 7,
    }

    /// <summary>
    /// Custom <see cref="Stream"/> + <see cref="IValueTaskSource"/> that verifies EVERY synchronously-
    /// or asynchronously-completed <see cref="ValueTask"/> returned by <see cref="WriteAsync(ReadOnlyMemory{byte}, CancellationToken)"/>
    /// has <see cref="IValueTaskSource.GetResult"/> invoked EXACTLY ONCE with the matching token.
    /// </summary>
    private sealed class StrictTrackingValueTaskSourceStream : Stream, IValueTaskSource
    {
        private readonly MemoryStream _captured = new();
        private ManualResetValueTaskSourceCore<bool> _asyncCore;
        private short _syncToken;
        private bool _inUse;
        private bool _isAsyncMode;
        private Exception? _syncException;

        internal WriteBehavior NextBehavior { get; set; } = WriteBehavior.SyncSucceeded;
        internal int WriteAsyncCallCount { get; private set; }
        internal int IssuedVtsCount { get; private set; }
        internal int GetResultCallCount { get; private set; }

        internal void ResetCapture()
        {
            _captured.SetLength(0);
        }

        internal byte[] GetCapturedBytes() => _captured.ToArray();

        internal void AssertAllValueTasksConsumed()
        {
            if (_inUse || GetResultCallCount != IssuedVtsCount)
            {
                throw new FuzzInvariantException(
                    $"VALUETASK CONTRACT VIOLATION: unconsumed IValueTaskSource! inUse={_inUse}, issued={IssuedVtsCount.ToString(CultureInfo.InvariantCulture)}, getResult={GetResultCallCount.ToString(CultureInfo.InvariantCulture)}.");
            }
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _captured.Length;
        public override long Position
        {
            get => _captured.Position;
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WriteAsyncCallCount++;
            if (_inUse)
            {
                throw new FuzzInvariantException(
                    "VALUETASK CONTRACT VIOLATION: Stream.WriteAsync called while previous IValueTaskSource was NEVER consumed via GetResult!");
            }

            cancellationToken.ThrowIfCancellationRequested();

            switch (NextBehavior)
            {
                case WriteBehavior.CompletedTask:
                    _captured.Write(buffer.Span);
                    return ValueTask.CompletedTask;

                case WriteBehavior.SyncThrowIo:
                    throw new IOException("Simulated direct synchronous WriteAsync failure.");

                case WriteBehavior.SyncSucceeded:
                    _captured.Write(buffer.Span);
                    _isAsyncMode = false;
                    _syncException = null;
                    _inUse = true;
                    _syncToken++;
                    IssuedVtsCount++;
                    return new ValueTask(this, _syncToken);

                case WriteBehavior.SyncFaultedVts:
                    _isAsyncMode = false;
                    _syncException = new IOException("Simulated sync-completed faulted IValueTaskSource.");
                    _inUse = true;
                    _syncToken++;
                    IssuedVtsCount++;
                    return new ValueTask(this, _syncToken);

                case WriteBehavior.SyncCanceledVts:
                    _isAsyncMode = false;
                    _syncException = new OperationCanceledException("Simulated sync-completed canceled IValueTaskSource.");
                    _inUse = true;
                    _syncToken++;
                    IssuedVtsCount++;
                    return new ValueTask(this, _syncToken);

                case WriteBehavior.AsyncSucceeded:
                    _captured.Write(buffer.Span);
                    return StartAsyncVts(exception: null);

                case WriteBehavior.AsyncFaultedVts:
                    return StartAsyncVts(new IOException("Simulated async faulted IValueTaskSource."));

                case WriteBehavior.AsyncCanceledVts:
                    return StartAsyncVts(new OperationCanceledException("Simulated async canceled IValueTaskSource."));

                default:
                    _captured.Write(buffer.Span);
                    return ValueTask.CompletedTask;
            }
        }

        private void CompleteAsyncCore(Exception? error)
        {
            if (error is not null)
            {
                _asyncCore.SetException(error);
            }
            else
            {
                _asyncCore.SetResult(true);
            }
        }

        private ValueTask StartAsyncVts(Exception? exception)
        {
            _isAsyncMode = true;
            _asyncCore.Reset();
            _asyncCore.RunContinuationsAsynchronously = true;
            _inUse = true;
            IssuedVtsCount++;
            var token = _asyncCore.Version;
            ThreadPool.UnsafeQueueUserWorkItem(
                static state => state.Self.CompleteAsyncCore(state.Error),
                (Self: this, Error: exception),
                preferLocal: false);
            return new ValueTask(this, token);
        }

        public ValueTaskSourceStatus GetStatus(short token)
        {
            if (_isAsyncMode)
            {
                return _asyncCore.GetStatus(token);
            }

            if (token != _syncToken)
            {
                throw new FuzzInvariantException("VALUETASK CONTRACT VIOLATION: mismatched sync IValueTaskSource token in GetStatus.");
            }

            return _syncException switch
            {
                null => ValueTaskSourceStatus.Succeeded,
                OperationCanceledException => ValueTaskSourceStatus.Canceled,
                _ => ValueTaskSourceStatus.Faulted,
            };
        }

        public void GetResult(short token)
        {
            if (!_inUse)
            {
                throw new FuzzInvariantException("VALUETASK CONTRACT VIOLATION: duplicate or unexpected GetResult invocation!");
            }

            if (_isAsyncMode)
            {
                _inUse = false;
                GetResultCallCount++;
                _ = _asyncCore.GetResult(token);
                return;
            }

            if (token != _syncToken)
            {
                throw new FuzzInvariantException("VALUETASK CONTRACT VIOLATION: mismatched sync IValueTaskSource token in GetResult.");
            }

            _inUse = false;
            GetResultCallCount++;
            if (_syncException is { } ex)
            {
                throw ex;
            }
        }

        public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
        {
            if (_isAsyncMode)
            {
                _asyncCore.OnCompleted(continuation, state, token, flags);
                return;
            }

            continuation(state);
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => _captured.Write(buffer, offset, count);
    }

    /// <summary>
    /// Zero-copy streaming validator for 16 MiB (<c>0xFFFFFF</c>) multi-packet split boundary tests
    /// that also enforces exact once-only <see cref="IValueTaskSource.GetResult"/> consumption.
    /// </summary>
    private sealed class SplitFrameValidatingStream(
        int expectedTotalPayloadLength,
        byte expectedStartSequence,
        bool isTextCommand,
        byte[] sourcePattern,
        bool failWrite) : Stream, IValueTaskSource
    {
        private short _token;
        private bool _inUse;
        private int _issued;
        private int _consumed;
        private int _framesSeen;
        private int _payloadBytesSeen;
        private bool _sawTerminatingFrame;

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _payloadBytesSeen;
        public override long Position
        {
            get => _payloadBytesSeen;
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_inUse)
            {
                throw new FuzzInvariantException("SPLIT STREAM VALUETASK VIOLATION: previous IValueTaskSource unconsumed!");
            }

            if (failWrite)
            {
                throw new IOException("Simulated 16 MiB split write failure.");
            }

            ValidateBuffer(buffer.Span);
            _inUse = true;
            _token++;
            _issued++;
            return new ValueTask(this, _token);
        }

        private void ValidateBuffer(ReadOnlySpan<byte> data)
        {
            var pos = 0;
            while (pos < data.Length)
            {
                if (data.Length - pos < MySqlProtocol.PacketHeaderLength)
                {
                    throw new FuzzInvariantException("16 MiB SPLIT VIOLATION: truncated frame header.");
                }

                var header = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
                var frameLen = (int)(header & 0x00FF_FFFF);
                var frameSeq = (byte)(header >> 24);
                var expectedSeq = (byte)(expectedStartSequence + _framesSeen);

                if (frameSeq != expectedSeq)
                {
                    throw new FuzzInvariantException(
                        $"16 MiB SPLIT SEQUENCE VIOLATION: frame #{_framesSeen.ToString(CultureInfo.InvariantCulture)} expected seq {expectedSeq.ToString(CultureInfo.InvariantCulture)}, got {frameSeq.ToString(CultureInfo.InvariantCulture)}.");
                }

                pos += 4;
                if (data.Length - pos < frameLen)
                {
                    throw new FuzzInvariantException("16 MiB SPLIT VIOLATION: truncated frame payload.");
                }

                var framePayload = data.Slice(pos, frameLen);
                if (frameLen > 0)
                {
                    if (isTextCommand)
                    {
                        if (_payloadBytesSeen == 0 && framePayload[0] != (byte)MySqlCommand.Query)
                        {
                            throw new FuzzInvariantException("16 MiB SPLIT TEXT VIOLATION: missing COM_QUERY prefix byte.");
                        }

                        var startCheck = _payloadBytesSeen == 0 ? 1 : 0;
                        if (framePayload.Length > startCheck && framePayload[startCheck] != (byte)'X')
                        {
                            throw new FuzzInvariantException("16 MiB SPLIT TEXT VIOLATION: unexpected start byte.");
                        }

                        if (framePayload[^1] != (byte)'X')
                        {
                            throw new FuzzInvariantException("16 MiB SPLIT TEXT VIOLATION: unexpected end byte.");
                        }
                    }
                    else
                    {
                        // Spot-check start, middle, and end against pattern without O(N) re-copy
                        var offset = _payloadBytesSeen;
                        if (framePayload[0] != sourcePattern[offset] ||
                            framePayload[frameLen / 2] != sourcePattern[offset + (frameLen / 2)] ||
                            framePayload[^1] != sourcePattern[offset + frameLen - 1])
                        {
                            throw new FuzzInvariantException("16 MiB SPLIT PAYLOAD CORRUPTION detected!");
                        }
                    }
                }

                _payloadBytesSeen += frameLen;
                _framesSeen++;
                if (frameLen < MySqlProtocol.MaximumFramePayloadLength)
                {
                    _sawTerminatingFrame = true;
                }

                pos += frameLen;
            }
        }

        internal void AssertVerified(bool expectCompleted)
        {
            if (_inUse || _issued != _consumed)
            {
                throw new FuzzInvariantException(
                    $"16 MiB SPLIT VALUETASK VIOLATION: inUse={_inUse}, issued={_issued.ToString(CultureInfo.InvariantCulture)}, consumed={_consumed.ToString(CultureInfo.InvariantCulture)}.");
            }

            if (!expectCompleted)
            {
                return;
            }

            var expectedFrames = (expectedTotalPayloadLength / MySqlProtocol.MaximumFramePayloadLength) + 1;
            if (!_sawTerminatingFrame || _framesSeen != expectedFrames || _payloadBytesSeen != expectedTotalPayloadLength)
            {
                throw new FuzzInvariantException(
                    $"16 MiB SPLIT FRAMING VIOLATION: expected frames={expectedFrames.ToString(CultureInfo.InvariantCulture)} payload={expectedTotalPayloadLength.ToString(CultureInfo.InvariantCulture)}, got frames={_framesSeen.ToString(CultureInfo.InvariantCulture)} payload={_payloadBytesSeen.ToString(CultureInfo.InvariantCulture)} sawTerm={_sawTerminatingFrame}.");
            }
        }

        public ValueTaskSourceStatus GetStatus(short token) =>
            token == _token ? ValueTaskSourceStatus.Succeeded : throw new FuzzInvariantException("Split stream bad token.");

        public void GetResult(short token)
        {
            if (!_inUse || token != _token)
            {
                throw new FuzzInvariantException("Split stream invalid GetResult call.");
            }

            _inUse = false;
            _consumed++;
        }

        public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags) =>
            continuation(state);

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => ValidateBuffer(buffer.AsSpan(offset, count));
    }

    private sealed class TrackingSyncDisposeSource(string label) : IValueTaskSource
    {
        private const short FixedToken = 17;
        private int _getResultCount;

        internal string Label { get; } = label;
        internal int GetResultCount => Volatile.Read(ref _getResultCount);

        internal ValueTask AsValueTask() => new(this, FixedToken);

        public ValueTaskSourceStatus GetStatus(short token)
        {
            if (token != FixedToken)
            {
                throw new FuzzInvariantException($"POOL VALUETASK TOKEN MISMATCH on {Label}.");
            }

            return ValueTaskSourceStatus.Succeeded;
        }

        public void GetResult(short token)
        {
            if (token != FixedToken)
            {
                throw new FuzzInvariantException($"POOL VALUETASK TOKEN MISMATCH in GetResult on {Label}.");
            }

            var calls = Interlocked.Increment(ref _getResultCount);
            if (calls > 1)
            {
                throw new FuzzInvariantException(
                    $"POOL VALUETASK DOUBLE-CONSUME VIOLATION: GetResult called {calls.ToString(CultureInfo.InvariantCulture)} times on {Label}!");
            }
        }

        public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags) =>
            continuation(state);
    }

    private sealed class PoolLifecycleTracker(int maxSize)
    {
        private readonly ConcurrentBag<FakeSqlConnection> _created = [];
        private readonly ConcurrentBag<TrackingSyncDisposeSource> _syncDisposeSources = [];
        private readonly ConcurrentDictionary<int, int> _activeLeaseOwners = new();
        private int _nextId;
        private int _factoryCalls;
        private int _createdCount;
        private int _disposedCount;
        private int _forceReuseFalse;
        private int _nextLeaseToken;

        internal bool YieldOnFactory { get; set; }
        internal bool YieldOnCommands { get; set; }
        internal bool YieldOnDispose { get; set; }
        internal bool ThrowOnDispose { get; set; }
        internal bool UseSyncVtsDispose { get; set; }
        internal int FactoryFaultModulo { get; set; }

        internal ValueTask CreateTrackedSyncDisposeValueTask(string label)
        {
            var source = new TrackingSyncDisposeSource(label);
            _syncDisposeSources.Add(source);
            return source.AsValueTask();
        }

        internal void MarkAllNextReuseFalse() => Volatile.Write(ref _forceReuseFalse, 1);
        internal void ClearNextReuseFalse() => Volatile.Write(ref _forceReuseFalse, 0);

        internal FakeSqlConnection[] GetCreatedSnapshot() => [.. _created];

        internal async ValueTask<FakeSqlConnection> CreateConnectionAsync(CancellationToken ct)
        {
            var call = Interlocked.Increment(ref _factoryCalls);
            if (YieldOnFactory)
            {
                await Task.Yield();
            }

            ct.ThrowIfCancellationRequested();
            if (FactoryFaultModulo > 0 && (call % FactoryFaultModulo) == 0)
            {
                throw new IOException("Simulated synthetic factory connection failure.");
            }

            var id = Interlocked.Increment(ref _nextId);
            var conn = new FakeSqlConnection(this, id)
            {
                YieldOnCommands = YieldOnCommands,
                YieldOnDispose = YieldOnDispose,
                ThrowOnDispose = ThrowOnDispose,
                UseSyncVtsDispose = UseSyncVtsDispose,
            };
            _created.Add(conn);
            Interlocked.Increment(ref _createdCount);
            return conn;
        }

        internal bool DefaultReusePredicate(FakeSqlConnection conn)
        {
            conn.OnReuseCheck();
            return Volatile.Read(ref _forceReuseFalse) == 0 && conn.IsReusable;
        }

        internal void TrackLeaseAcquired(ISqlConnection lease)
        {
            var connId = int.Parse(lease.DatabaseMetadata.FullVersion, CultureInfo.InvariantCulture);
            var token = Interlocked.Increment(ref _nextLeaseToken);
            if (!_activeLeaseOwners.TryAdd(connId, token))
            {
                throw new FuzzInvariantException(
                    $"SHARED CONNECTION VIOLATION: physical FakeSqlConnection #{connId.ToString(CultureInfo.InvariantCulture)} is simultaneously held by TWO live leases!");
            }
        }

        internal void ReleaseLeaseTracking(int connId) => _activeLeaseOwners.TryRemove(connId, out _);

        internal void RecordDisposed() => Interlocked.Increment(ref _disposedCount);

        internal void ObservePoolSize(SqlConnectionPool<FakeSqlConnection> pool)
        {
            var size = pool.Size;
            if (size < 0 || size > maxSize)
            {
                throw new FuzzInvariantException(
                    $"POOL SIZE BOUND VIOLATION: observed pool.Size={size.ToString(CultureInfo.InvariantCulture)} outside [0, {maxSize.ToString(CultureInfo.InvariantCulture)}]!");
            }
        }

        internal void AssertPostDisposeClean(SqlConnectionPool<FakeSqlConnection> pool)
        {
            var size = pool.Size;
            if (size != 0)
            {
                throw new FuzzInvariantException(
                    $"POST-DISPOSE SIZE VIOLATION: pool.Size was {size.ToString(CultureInfo.InvariantCulture)} immediately after DisposeAsync() (expected 0)!");
            }

            var created = Volatile.Read(ref _createdCount);
            var disposed = Volatile.Read(ref _disposedCount);
            if (created != disposed)
            {
                throw new FuzzInvariantException(
                    $"CONNECTION LEAK VIOLATION: created={created.ToString(CultureInfo.InvariantCulture)} != disposed={disposed.ToString(CultureInfo.InvariantCulture)} after DisposeAsync()!");
            }

            foreach (var conn in _created)
            {
                if (conn.DisposeCount != 1)
                {
                    throw new FuzzInvariantException(
                        $"DISPOSE COUNT VIOLATION: FakeSqlConnection #{conn.Id.ToString(CultureInfo.InvariantCulture)} had DisposeCount={conn.DisposeCount.ToString(CultureInfo.InvariantCulture)} (expected 1)!");
                }
            }

            foreach (var source in _syncDisposeSources)
            {
                if (source.GetResultCount != 1)
                {
                    throw new FuzzInvariantException(
                        $"POOL VALUETASK CONTRACT VIOLATION: synchronously-completed IValueTaskSource returned by {source.Label} had GetResult called {source.GetResultCount.ToString(CultureInfo.InvariantCulture)} time(s) (expected 1)!");
                }
            }
        }
    }

    /// <summary>
    /// Fast in-memory <see cref="ISqlConnection"/> with active-operation &amp; lifecycle generation
    /// enforcement: throws <see cref="FuzzInvariantException"/> immediately if any command runs on
    /// a connection already returned to idle, handed to another lease, or disposed!
    /// </summary>
    private sealed class FakeSqlConnection : ISqlConnection, ISqlResultReaderConnection
    {
        private readonly PoolLifecycleTracker _tracker;
        private int _inFlightCommands;
        private int _generation;
        private int _disposeCount;
        private int _isReusable = 1;

        internal FakeSqlConnection(PoolLifecycleTracker tracker, int id)
        {
            _tracker = tracker;
            Id = id;
            DatabaseMetadata = new DatabaseMetadata("FakeSql", id.ToString(CultureInfo.InvariantCulture), 1, 0);
        }

        internal int Id { get; }
        internal int DisposeCount => Volatile.Read(ref _disposeCount);
        internal int CurrentGeneration => Volatile.Read(ref _generation);
        internal bool IsReusable
        {
            get => Volatile.Read(ref _isReusable) != 0;
            set => Volatile.Write(ref _isReusable, value ? 1 : 0);
        }

        internal bool YieldOnCommands { get; set; }
        internal bool YieldOnDispose { get; set; }
        internal bool ThrowOnDispose { get; set; }
        internal bool UseSyncVtsDispose { get; set; }
        internal bool ThrowOnNextReuse { get; set; }
        internal Task? DisposeGate { get; set; }

        public bool IsSecure => false;
        public DatabaseMetadata DatabaseMetadata { get; }

        internal void OnReuseCheck()
        {
            if (Volatile.Read(ref _disposeCount) != 0)
            {
                throw new FuzzInvariantException(
                    $"USE-AFTER-DISPOSE IN PREDICATE: reuse predicate called on disposed FakeSqlConnection #{Id.ToString(CultureInfo.InvariantCulture)}!");
            }

            var active = Volatile.Read(ref _inFlightCommands);
            if (active != 0)
            {
                throw new FuzzInvariantException(
                    $"RETURNED-WHILE-ACTIVE VIOLATION: FakeSqlConnection #{Id.ToString(CultureInfo.InvariantCulture)} checked/returned to pool while {active.ToString(CultureInfo.InvariantCulture)} command(s) still in flight!");
            }

            Interlocked.Increment(ref _generation);
            _tracker.ReleaseLeaseTracking(Id);
        }

        private void AssertOwned(int? boundGeneration)
        {
            if (Volatile.Read(ref _disposeCount) != 0)
            {
                throw new FuzzInvariantException(
                    $"USE-AFTER-DISPOSE VIOLATION: command executed on disposed FakeSqlConnection #{Id.ToString(CultureInfo.InvariantCulture)}!");
            }

            if (boundGeneration.HasValue && Volatile.Read(ref _generation) != boundGeneration.Value)
            {
                throw new FuzzInvariantException(
                    $"USE-AFTER-RETURN / CROSS-LEASE VIOLATION: command ran on FakeSqlConnection #{Id.ToString(CultureInfo.InvariantCulture)} at generation {Volatile.Read(ref _generation).ToString(CultureInfo.InvariantCulture)} (bound to {boundGeneration.Value.ToString(CultureInfo.InvariantCulture)}) — connection was already returned to idle or handed to another lease!");
            }
        }

        internal async ValueTask<T> RunCheckedAsync<T>(int? boundGeneration, Func<T> resultFactory, CancellationToken ct)
        {
            Interlocked.Increment(ref _inFlightCommands);
            try
            {
                AssertOwned(boundGeneration);
                ct.ThrowIfCancellationRequested();
                if (YieldOnCommands)
                {
                    await Task.Yield();
                }

                AssertOwned(boundGeneration);
                ct.ThrowIfCancellationRequested();
                return resultFactory();
            }
            finally
            {
                Interlocked.Decrement(ref _inFlightCommands);
            }
        }

        internal async ValueTask RunCheckedAsync(int? boundGeneration, CancellationToken ct)
        {
            Interlocked.Increment(ref _inFlightCommands);
            try
            {
                AssertOwned(boundGeneration);
                ct.ThrowIfCancellationRequested();
                if (YieldOnCommands)
                {
                    await Task.Yield();
                }

                AssertOwned(boundGeneration);
                ct.ThrowIfCancellationRequested();
            }
            finally
            {
                Interlocked.Decrement(ref _inFlightCommands);
            }
        }

        public ValueTask<SqlRowSet> QueryAsync(string sql, CancellationToken cancellationToken = default) =>
            RunCheckedAsync<SqlRowSet>(null, static () => SqlRowSet.Empty, cancellationToken);

        public ValueTask<SqlRowSet> QueryAsync(string sql, SqlParameters parameters, CancellationToken cancellationToken = default) =>
            RunCheckedAsync<SqlRowSet>(null, static () => SqlRowSet.Empty, cancellationToken);

        public ValueTask<SqlCommandResult> ExecuteAsync(string sql, CancellationToken cancellationToken = default) =>
            RunCheckedAsync(null, static () => new SqlCommandResult(1, "OK"), cancellationToken);

        public ValueTask<SqlCommandResult> ExecuteAsync(string sql, SqlParameters parameters, CancellationToken cancellationToken = default) =>
            RunCheckedAsync(null, static () => new SqlCommandResult(1, "OK"), cancellationToken);

        public async IAsyncEnumerable<SqlRow> StreamAsync(
            string sql,
            SqlParameters parameters = default,
            int fetchSize = 50,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await RunCheckedAsync(null, cancellationToken).ConfigureAwait(false);
            yield break;
        }

        public ValueTask<ISqlPreparedStatement> PrepareAsync(string sql, CancellationToken cancellationToken = default)
        {
            var gen = CurrentGeneration;
            return RunCheckedAsync<ISqlPreparedStatement>(
                gen,
                () => new FakePreparedStatement(this, sql, gen),
                cancellationToken);
        }

        public ValueTask<ISqlRowReader> ExecuteReaderAsync(
            string sql,
            SqlParameters parameters = default,
            CancellationToken cancellationToken = default)
        {
            var gen = CurrentGeneration;
            return RunCheckedAsync<ISqlRowReader>(gen, () => new FakeRowReader(this, gen), cancellationToken);
        }

        ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken)
        {
            var gen = CurrentGeneration;
            return RunCheckedAsync<ISqlRowReader>(gen, () => new FakeRowReader(this, gen), cancellationToken);
        }

        public ValueTask<ISqlTransaction> BeginTransactionAsync(CancellationToken cancellationToken = default)
        {
            var gen = CurrentGeneration;
            return RunCheckedAsync<ISqlTransaction>(gen, () => new FakeTransaction(this, gen), cancellationToken);
        }

        public ValueTask DisposeAsync()
        {
            var count = Interlocked.Increment(ref _disposeCount);
            if (count > 1)
            {
                throw new FuzzInvariantException(
                    $"DOUBLE DISPOSE VIOLATION: FakeSqlConnection #{Id.ToString(CultureInfo.InvariantCulture)} disposed {count.ToString(CultureInfo.InvariantCulture)} times!");
            }

            var active = Volatile.Read(ref _inFlightCommands);
            if (active != 0)
            {
                throw new FuzzInvariantException(
                    $"DISPOSED-WHILE-ACTIVE VIOLATION: FakeSqlConnection #{Id.ToString(CultureInfo.InvariantCulture)} disposed while {active.ToString(CultureInfo.InvariantCulture)} command(s) in flight!");
            }

            Interlocked.Increment(ref _generation);
            _tracker.ReleaseLeaseTracking(Id);

            if (DisposeGate is null && !YieldOnDispose && !ThrowOnDispose && UseSyncVtsDispose)
            {
                _tracker.RecordDisposed();
                return _tracker.CreateTrackedSyncDisposeValueTask($"FakeSqlConnection#{Id.ToString(CultureInfo.InvariantCulture)}.DisposeAsync");
            }

            return FinishDisposeAsync();
        }

        private async ValueTask FinishDisposeAsync()
        {
            if (DisposeGate is { } gate)
            {
                await gate.ConfigureAwait(false);
            }
            else if (YieldOnDispose)
            {
                await Task.Yield();
            }

            _tracker.RecordDisposed();
            if (ThrowOnDispose)
            {
                throw new IOException($"Simulated DisposeAsync failure on FakeSqlConnection #{Id.ToString(CultureInfo.InvariantCulture)}.");
            }
        }

        internal ValueTask RunCheckedDisposeAsync(int boundGeneration, string childLabel)
        {
            if (UseSyncVtsDispose && !YieldOnCommands)
            {
                Interlocked.Increment(ref _inFlightCommands);
                try
                {
                    AssertOwned(boundGeneration);
                }
                finally
                {
                    Interlocked.Decrement(ref _inFlightCommands);
                }

                return _tracker.CreateTrackedSyncDisposeValueTask(childLabel);
            }

            return RunCheckedAsync(boundGeneration, CancellationToken.None);
        }

        private sealed class FakePreparedStatement(FakeSqlConnection owner, string sql, int boundGeneration)
            : ISqlPreparedStatement, ISqlResultPreparedStatement
        {
            public string Sql { get; } = sql;

            public ValueTask<SqlRowSet> QueryAsync(SqlParameters parameters = default, CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync(boundGeneration, static () => SqlRowSet.Empty, cancellationToken);

            public ValueTask<TState> CollectAsync<TState>(
                TState state,
                Action<TState, SqlRow> collector,
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync(boundGeneration, () => state, cancellationToken);

            public ValueTask<SqlCommandResult> ExecuteAsync(SqlParameters parameters = default, CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync(boundGeneration, static () => new SqlCommandResult(1, "EXEC"), cancellationToken);

            public ValueTask<IReadOnlyList<SqlCommandResult>> ExecuteBatchAsync(
                IReadOnlyList<SqlParameters> batch,
                CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync<IReadOnlyList<SqlCommandResult>>(
                    boundGeneration,
                    () => [new SqlCommandResult(batch.Count, "BATCH")],
                    cancellationToken);

            public ValueTask<ISqlCursor> OpenCursorAsync(
                SqlParameters parameters = default,
                int fetchSize = 50,
                CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync<ISqlCursor>(boundGeneration, () => new FakeCursor(owner, boundGeneration), cancellationToken);

            public ValueTask<ISqlRowReader> ExecuteReaderAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync<ISqlRowReader>(boundGeneration, () => new FakeRowReader(owner, boundGeneration), cancellationToken);

            ValueTask<ISqlRowReader> ISqlResultPreparedStatement.ExecuteResultReaderAsync(
                SqlParameters parameters,
                CancellationToken cancellationToken) =>
                owner.RunCheckedAsync<ISqlRowReader>(boundGeneration, () => new FakeRowReader(owner, boundGeneration), cancellationToken);

            public async IAsyncEnumerable<SqlRow> StreamAsync(
                SqlParameters parameters = default,
                int fetchSize = 50,
                [EnumeratorCancellation] CancellationToken cancellationToken = default)
            {
                await owner.RunCheckedAsync(boundGeneration, cancellationToken).ConfigureAwait(false);
                yield break;
            }

            public ValueTask DisposeAsync() =>
                owner.RunCheckedDisposeAsync(boundGeneration, "FakePreparedStatement.DisposeAsync");
        }

        private sealed class FakeCursor(FakeSqlConnection owner, int boundGeneration) : ISqlCursor
        {
            public bool HasMore => false;
            public IReadOnlyList<SqlColumn> Columns => Array.Empty<SqlColumn>();

            public ValueTask<SqlRowSet> ReadAsync(int count, CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync(boundGeneration, static () => SqlRowSet.Empty, cancellationToken);

            public ValueTask DisposeAsync() =>
                owner.RunCheckedDisposeAsync(boundGeneration, "FakeCursor.DisposeAsync");
        }

        private sealed class FakeRowReader(FakeSqlConnection owner, int boundGeneration)
            : ISqlRowReader, ISqlResultBoundaryReader, ISqlRecordsAffectedReader
        {
            public IReadOnlyList<SqlColumn> Columns => Array.Empty<SqlColumn>();
            public int FieldCount => 0;
            public int RecordsAffected => 0;

            public ValueTask<bool> InitializeAsync(CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync(boundGeneration, static () => false, cancellationToken);

            public ValueTask<bool> ReadAsync(CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync(boundGeneration, static () => false, cancellationToken);

            public ValueTask<bool> NextResultAsync(CancellationToken cancellationToken = default) =>
                owner.RunCheckedAsync(boundGeneration, static () => false, cancellationToken);

            public bool IsNull(int ordinal) => true;
            public int GetOrdinal(string name) => -1;
            public T Get<T>(int ordinal) => throw new ArgumentOutOfRangeException(nameof(ordinal));
            public TElement[]? GetArray<TElement>(int ordinal) => null;
            public bool GetBoolean(int ordinal) => false;
            public short GetInt16(int ordinal) => 0;
            public int GetInt32(int ordinal) => 0;
            public long GetInt64(int ordinal) => 0;
            public float GetFloat(int ordinal) => 0;
            public double GetDouble(int ordinal) => 0;
            public decimal GetDecimal(int ordinal) => 0;
            public string GetString(int ordinal) => string.Empty;
            public Guid GetGuid(int ordinal) => Guid.Empty;
            public DateOnly GetDateOnly(int ordinal) => default;
            public TimeOnly GetTimeOnly(int ordinal) => default;
            public DateTime GetDateTime(int ordinal) => default;
            public DateTimeOffset GetDateTimeOffset(int ordinal) => default;
            public byte[] GetBytes(int ordinal) => [];

            public ValueTask DisposeAsync() =>
                owner.RunCheckedDisposeAsync(boundGeneration, "FakeRowReader.DisposeAsync");
        }

        private sealed class FakeTransaction(FakeSqlConnection owner, int boundGeneration) : ISqlTransaction
        {
            private int _completed;
            public bool IsCompleted => Volatile.Read(ref _completed) != 0;

            public async ValueTask CommitAsync(CancellationToken cancellationToken = default)
            {
                await owner.RunCheckedAsync(boundGeneration, cancellationToken).ConfigureAwait(false);
                Volatile.Write(ref _completed, 1);
            }

            public async ValueTask RollbackAsync(CancellationToken cancellationToken = default)
            {
                await owner.RunCheckedAsync(boundGeneration, cancellationToken).ConfigureAwait(false);
                Volatile.Write(ref _completed, 1);
            }

            public ValueTask DisposeAsync() =>
                Volatile.Read(ref _completed) != 0
                    ? ValueTask.CompletedTask
                    : owner.RunCheckedAsync(boundGeneration, CancellationToken.None);
        }
    }

    private enum ParamKind : byte
    {
        Null,
        Boolean,
        SByte,
        Byte,
        Int16,
        UInt16,
        Int32,
        UInt32,
        Int64,
        UInt64,
        Single,
        Double,
        Half,
        Decimal,
        MySqlDecimal,
        BigInteger,
        Int128,
        UInt128,
        String,
        Char,
        CharArray,
        Bytes,
        ReadOnlyMemory,
        Guid,
        DateOnly,
        TimeOnly,
        DateTime,
        DateTimeOffset,
        TimeSpan,
        IPAddress,
        PhysicalAddress,
        BitArray,
        JsonText,
    }

    private readonly record struct EncodedParam(ParamKind Kind, SqlValue Value, object? Expected)
    {
        internal bool IsNull => Kind == ParamKind.Null;
    }

    private ref struct FuzzCursor(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> _data = data;
        private int _pos;
        private uint _prng = 0x9E37_79B9u ^ (uint)(data.Length * 131);

        internal byte NextByte()
        {
            if (_pos < _data.Length)
            {
                return _data[_pos++];
            }

            var x = _prng == 0 ? 0x243F_6A88u : _prng;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            _prng = x;
            return (byte)x;
        }

        internal ushort NextUInt16() => (ushort)(NextByte() | (NextByte() << 8));

        internal uint NextUInt32() =>
            (uint)NextByte() | ((uint)NextByte() << 8) | ((uint)NextByte() << 16) | ((uint)NextByte() << 24);

        internal ulong NextUInt64() => NextUInt32() | ((ulong)NextUInt32() << 32);

        internal byte[] NextBytes(int length)
        {
            if (length <= 0)
            {
                return [];
            }

            var result = new byte[length];
            for (var i = 0; i < length; i++)
            {
                result[i] = NextByte();
            }

            return result;
        }
    }
}
