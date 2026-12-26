using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using Apex.PgClient.Internal;
using Apex.SqlClient;

namespace Apex.PgClient.Fuzz.Targets;

internal static class WireProxySecurityTarget
{
    private static readonly Encoding s_strictUtf8 = new UTF8Encoding(false, true);

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
        {
            return;
        }

        var mode = data[0] % 2;
        var rest = data[1..];

        if (mode == 0)
        {
            RunWireWriterRollbackModeAsync(rest.ToArray()).GetAwaiter().GetResult();
        }
        else
        {
            RunProxyConnectorSecurityModeAsync(rest.ToArray()).GetAwaiter().GetResult();
        }
    }

    // =========================================================================
    // Mode 0: PgWireWriter Fault-Injection & Rollback Invariants
    // =========================================================================
    private static async Task RunWireWriterRollbackModeAsync(byte[] bytes)
    {
        if (bytes.Length < 4)
        {
            return;
        }

        var cfg = bytes[0];
        var seedPrefix = (cfg & 1) != 0;
        var allowHuge = (cfg & 130) == 130; // ~1/4 of inputs exercise >1 MiB retained buffer shrink
        var useCustomCodecs = (cfg & 4) != 0;
        var opCount = 1 + ((cfg >> 3) % 8); // 1..8 ops

        var registry = new PgTypeRegistry();
        var customGood = new PgType(50_300, "fuzz.wire_good");
        var customNull = new PgType(50_301, "fuzz.wire_null");
        var customThrow = new PgType(50_302, "fuzz.wire_throw");
        if (useCustomCodecs)
        {
            registry.Register<string>(customGood, static s => Encoding.UTF8.GetBytes(s), static m => Encoding.UTF8.GetString(m.Span));
            registry.Register<string>(customNull, static _ => null!, static _ => null!);
            registry.Register<int>(customThrow, static _ => throw new FormatException("wire custom encode fail"), static _ => 0);
        }

        using var stream = new AuditingFaultStream();
        var writer = new PgWireWriter(stream, registry);
        var hasStartupFrame = false;
        var hugeUsed = false;

        if (seedPrefix)
        {
            writer.WriteQuery("SELECT 1");
            if (writer.WrittenCount <= 0)
            {
                throw new InvalidOperationException("PgWireWriter.WriteQuery(\"SELECT 1\") wrote 0 bytes.");
            }
        }

        var cursor = 1;
        for (var step = 0; step < opCount; step++)
        {
            var opCode = NextByte(bytes, ref cursor) % 16;
            var strSelA = NextByte(bytes, ref cursor);
            var strSelB = NextByte(bytes, ref cursor);
            var faultSel = NextByte(bytes, ref cursor);

            var strA = BuildAdversarialString(strSelA, bytes, ref cursor, allowHuge && !hugeUsed, ref hugeUsed);
            var strB = BuildAdversarialString(strSelB, bytes, ref cursor, allowHuge: false, ref hugeUsed);

            // Configure sink fault mode & cancellation token for this step.
            var faultMode = faultSel % 7; // 0,1=sync ok, 2=async ok, 3=sync IO, 4=async IO, 5=pre-cancel, 6=async cancel
            stream.ConfigureNextWrite(faultMode);
            using var cts = new CancellationTokenSource();
            if (faultMode == 5)
            {
                await cts.CancelAsync().ConfigureAwait(false);
            }

            var markBefore = writer.WrittenCount;
            var sinkLenBefore = stream.CommittedLength;
            var writeAttemptsBefore = stream.WriteAttempts;
            var didFlush = false;

            try
            {
                switch (opCode)
                {
                    case 0: // WriteQuery / WriteQueryAsync
                        if ((faultSel & 16) != 0)
                        {
                            writer.WriteQuery(strA);
                        }
                        else
                        {
                            didFlush = (faultSel & 32) == 0;
                            await writer.WriteQueryAsync(strA, cts.Token, flush: didFlush).ConfigureAwait(false);
                        }

                        break;

                    case 1: // WriteExtendedQuery / WriteExtendedQueryAsync (SqlParameters)
                    {
                        var sqlParams = BuildSqlParameters(strSelB, strB);
                        didFlush = (faultSel & 16) == 0;
                        await writer.WriteExtendedQueryAsync(strA, sqlParams, cts.Token, flush: didFlush).ConfigureAwait(false);
                        break;
                    }

                    case 2: // WriteExtendedQueryAsync (PgParameters)
                    {
                        var pgParams = BuildPgParameters(strSelB, strB, useCustomCodecs, customGood, customNull, customThrow);
                        didFlush = true;
                        await writer.WriteExtendedQueryAsync(strA, pgParams, cts.Token).ConfigureAwait(false);
                        break;
                    }

                    case 3: // WritePrepareAsync
                        didFlush = true;
                        await writer.WritePrepareAsync(strA, strB, cts.Token).ConfigureAwait(false);
                        break;

                    case 4: // WriteOpenPortalAsync (0 params & >0 params -> exercises WriteBindDescribeExecute)
                    {
                        var portalParams = (faultSel & 16) != 0 ? default : BuildSqlParameters(strSelB, strB);
                        var fetchSize = (faultSel & 32) != 0 ? 0 : 10;
                        didFlush = true;
                        await writer.WriteOpenPortalAsync(strA, strB, portalParams, fetchSize, cts.Token).ConfigureAwait(false);
                        break;
                    }

                    case 5: // WritePreparedQuery / WritePreparedQueryAsync (0 params -> WriteBindDescribeExecuteNoParameters, >0 -> WriteBindDescribeExecute)
                    {
                        var prepParams = (faultSel & 16) != 0 ? default : BuildSqlParameters(strSelB, strB);
                        var describe = (faultSel & 32) != 0;
                        didFlush = (faultSel & 64) == 0;
                        await writer.WritePreparedQueryAsync(strA, prepParams, cts.Token, describePortal: describe, flush: didFlush).ConfigureAwait(false);
                        break;
                    }

                    case 6: // WriteBatchAsync (0..3 commands, mixing valid & failing)
                    {
                        var batch = new PgBatch();
                        var cmdCount = faultSel % 4; // 0..3
                        for (var c = 0; c < cmdCount; c++)
                        {
                            var cmdSql = c == cmdCount - 1 ? strA : "SELECT $1";
                            var cmdParams = c == cmdCount - 1
                                ? BuildPgParameters(strSelB, strB, useCustomCodecs, customGood, customNull, customThrow)
                                : PgParameters.Create(PgParameter.Create(PgType.Integer, c));
                            batch.Add(cmdSql, cmdParams);
                        }

                        didFlush = true;
                        await writer.WriteBatchAsync(batch, cts.Token).ConfigureAwait(false);
                        break;
                    }

                    case 7: // WriteCopyDataAsync (including > 1 MiB payload shrink test!)
                    {
                        byte[] copyPayload;
                        if (allowHuge && !hugeUsed && (strSelA & 3) == 0)
                        {
                            hugeUsed = true;
                            copyPayload = new byte[PgWireWriter.RetainedBufferLimit + 8192];
                            copyPayload[0] = 0xAA;
                            copyPayload[^1] = 0x55;
                        }
                        else
                        {
                            var len = strSelA % 128;
                            copyPayload = new byte[len];
                            for (var k = 0; k < len; k++) copyPayload[k] = NextByte(bytes, ref cursor);
                        }

                        didFlush = true;
                        await writer.WriteCopyDataAsync(copyPayload, cts.Token).ConfigureAwait(false);
                        break;
                    }

                    case 8: // WriteCopyDoneAsync
                        didFlush = true;
                        await writer.WriteCopyDoneAsync(cts.Token).ConfigureAwait(false);
                        break;

                    case 9: // WriteCopyFailAsync
                        didFlush = true;
                        await writer.WriteCopyFailAsync(strA, cts.Token).ConfigureAwait(false);
                        break;

                    case 10: // WriteExecutePortalAsync
                        didFlush = true;
                        await writer.WriteExecutePortalAsync(strA, (faultSel & 16) != 0 ? 0 : 25, cts.Token).ConfigureAwait(false);
                        break;

                    case 11: // WriteClosePortalAsync
                        didFlush = true;
                        await writer.WriteClosePortalAsync(strA, cts.Token).ConfigureAwait(false);
                        break;

                    case 12: // WriteCloseStatementAsync
                        didFlush = true;
                        await writer.WriteCloseStatementAsync(strA, cts.Token).ConfigureAwait(false);
                        break;

                    case 13: // Auth messages: WritePasswordAsync / WriteSaslInitialAsync / WriteSaslResponseAsync
                        didFlush = true;
                        switch (faultSel % 3)
                        {
                            case 0:
                                await writer.WritePasswordAsync(strA, cts.Token).ConfigureAwait(false);
                                break;
                            case 1:
                                await writer.WriteSaslInitialAsync(strA, strB, cts.Token).ConfigureAwait(false);
                                break;
                            default:
                                await writer.WriteSaslResponseAsync(strA, cts.Token).ConfigureAwait(false);
                                break;
                        }

                        break;

                    case 14: // WriteStartupAsync (only if nothing has been written yet so frame 0 is StartupMessage!)
                        if (stream.CommittedLength == 0 && writer.WrittenCount == 0 && !hasStartupFrame)
                        {
                            var opts = new PgConnectOptions
                            {
                                Host = "localhost",
                                Username = strA,
                                Database = strB,
                                Properties = new Dictionary<string, string> { ["application_name"] = "fuzz_w4" },
                            };
                            didFlush = true;
                            await writer.WriteStartupAsync(opts, cts.Token).ConfigureAwait(false);
                            hasStartupFrame = true;
                        }
                        else
                        {
                            didFlush = true;
                            await writer.WriteTerminateAsync(cts.Token).ConfigureAwait(false);
                        }

                        break;

                    default: // FlushAsync or WriteTerminateAsync
                        didFlush = true;
                        if ((faultSel & 16) != 0)
                        {
                            await writer.FlushAsync(cts.Token).ConfigureAwait(false);
                        }
                        else
                        {
                            await writer.WriteTerminateAsync(cts.Token).ConfigureAwait(false);
                        }

                        break;
                }

                // === SUCCESS INVARIANTS ===
                if (didFlush)
                {
                    if (writer.WrittenCount != 0)
                    {
                        throw new InvalidOperationException(
                            $"WIRE WRITER INVARIANT VIOLATION: WrittenCount={writer.WrittenCount} after successful flush (op={opCode}).");
                    }

                    if (writer.RetainedCapacity > PgWireWriter.RetainedBufferLimit)
                    {
                        throw new InvalidOperationException(
                            $"WIRE WRITER MEMORY LEAK: RetainedCapacity={writer.RetainedCapacity} > {PgWireWriter.RetainedBufferLimit} after flush (op={opCode}).");
                    }
                }
            }
            catch (Exception ex) when (ex is ArgumentException or EncoderFallbackException or NotSupportedException or InvalidCastException or InvalidOperationException or FormatException or OverflowException)
            {
                // === PRE-FLUSH ENCODING ERROR ROLLBACK INVARIANTS ===
                if (stream.WriteAttempts != writeAttemptsBefore || stream.CommittedLength != sinkLenBefore)
                {
                    throw new InvalidOperationException(
                        $"WIRE WRITER ROLLBACK VIOLATION (op={opCode}): stream was written during failed encoding ({ex.GetType().Name})!",
                        ex);
                }

                if (writer.WrittenCount != markBefore)
                {
                    throw new InvalidOperationException(
                        $"WIRE WRITER ROLLBACK VIOLATION (op={opCode}, {ex.GetType().Name}): WrittenCount={writer.WrittenCount} != markBefore={markBefore} — leaked partial bytes!",
                        ex);
                }

                if (markBefore == 0 && writer.RetainedCapacity > PgWireWriter.RetainedBufferLimit)
                {
                    throw new InvalidOperationException(
                        $"WIRE WRITER ROLLBACK SHRINK VIOLATION (op={opCode}): RetainedCapacity={writer.RetainedCapacity} > {PgWireWriter.RetainedBufferLimit} after rollback to 0!",
                        ex);
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                // === FAILED/CANCELED FLUSH RESET INVARIANTS ===
                if (writer.WrittenCount != 0)
                {
                    throw new InvalidOperationException(
                        $"WIRE WRITER FLUSH RESET VIOLATION (op={opCode}, {ex.GetType().Name}): WrittenCount={writer.WrittenCount} != 0 after failed FlushAsync!",
                        ex);
                }

                if (writer.RetainedCapacity > PgWireWriter.RetainedBufferLimit)
                {
                    throw new InvalidOperationException(
                        $"WIRE WRITER FLUSH SHRINK VIOLATION (op={opCode}, {ex.GetType().Name}): RetainedCapacity={writer.RetainedCapacity} > {PgWireWriter.RetainedBufferLimit} after failed FlushAsync!",
                        ex);
                }
            }
        }

        // Final clean flush of any deferred unflushed messages, then validate EVERY SINGLE BYTE written to the sink!
        stream.ConfigureNextWrite(0);
        await writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
        if (writer.WrittenCount != 0)
        {
            throw new InvalidOperationException($"WIRE WRITER FINAL FLUSH VIOLATION: WrittenCount={writer.WrittenCount}.");
        }

        ValidateAllFrontendWireFrames(stream.GetCommittedBytes(), hasStartupFrame);
    }

    private static string BuildAdversarialString(
        byte selector,
        byte[] bytes,
        ref int cursor,
        bool allowHuge,
        ref bool hugeUsed)
    {
        return (selector % 14) switch
        {
            0 => string.Empty,
            1 => "SELECT 1",
            2 => "bad\0embedded_nul",
            3 => "\0leading_nul",
            4 => "trailing_nul\0",
            5 => "unpaired_high_" + '\uD800' + "_x",
            6 => "unpaired_low_" + '\uDFFF' + "_y",
            7 => "utf8_é中🚀_valid",
            8 => new string('s', 70),                             // > 64 chars (slow path WriteBindDescribeExecute*)
            9 => new string('s', 70) + "bad\0nul",                // > 64 chars + NUL
            10 => new string('s', 70) + '\uD800',                 // > 64 chars + unpaired surrogate
            11 => new string('q', 270) + ((selector & 16) != 0 ? "\0" : string.Empty),  // > 256 chars (slow path WriteCString)
            12 => new string('w', 2100) + ((selector & 16) != 0 ? "\uD800" : string.Empty), // > 2048 chars (slow path WriteQuery/WriteParse)
            _ => BuildHugeOrRawString(selector, bytes, ref cursor, allowHuge, ref hugeUsed),
        };
    }

    private static string BuildHugeOrRawString(
        byte selector,
        byte[] bytes,
        ref int cursor,
        bool allowHuge,
        ref bool hugeUsed)
    {
        if (allowHuge && !hugeUsed && (selector & 1) == 0)
        {
            hugeUsed = true;
            var huge = new string('h', PgWireWriter.RetainedBufferLimit + 4096);
            return (selector & 2) != 0 ? huge + "\0" : huge;
        }

        var len = 1 + (NextByte(bytes, ref cursor) % 24);
        var buf = new char[len];
        for (var i = 0; i < len; i++)
        {
            var b = NextByte(bytes, ref cursor);
            buf[i] = b == 0 ? '\0' : (char)(32 + (b % 95));
        }

        return new string(buf);
    }

    private static SqlParameters BuildSqlParameters(byte selector, string strVal)
    {
        var count = selector % 4;
        if (count == 0) return default;
        var arr = new SqlValue[count];
        for (var i = 0; i < count; i++)
        {
            arr[i] = ((selector + i) % 8) switch
            {
                0 => SqlValue.Null,
                1 => SqlValue.From(42 + i),
                2 => SqlValue.From(strVal),
                3 => SqlValue.From(new byte[] { 0xDE, 0xAD, (byte)i }),
                4 => SqlValue.From(true),
                5 => SqlValue.From(123.45m),
                6 => SqlValue.From(Guid.Empty),
                _ => SqlValue.From(new UnencodableDummy()), // triggers NotSupportedException/InvalidCastException mid-Bind!
            };
        }

        return SqlParameters.Create(arr);
    }

    private static PgParameters BuildPgParameters(
        byte selector,
        string strVal,
        bool useCustom,
        PgType customGood,
        PgType customNull,
        PgType customThrow)
    {
        var count = selector % 4;
        if (count == 0) return default;
        var arr = new PgParameter[count];
        for (var i = 0; i < count; i++)
        {
            arr[i] = ((selector + i) % 7) switch
            {
                0 => PgParameter.Create(PgType.Integer, 100 + i),
                1 => PgParameter.Create(PgType.Text, strVal),
                2 => PgParameter.Create(PgType.Boolean, SqlValue.Null),
                3 => useCustom
                    ? PgParameter.Create(customGood, strVal)
                    : PgParameter.Create(PgType.Bytea, new byte[] { 1, 2, 3 }),
                4 => useCustom
                    ? PgParameter.Create(customNull, "null_codec")
                    : new PgParameter(PgType.Money, SqlValue.From("$1"), PgParameterFormat.Binary), // unsupported binary -> NotSupportedException
                5 => useCustom
                    ? PgParameter.Create(customThrow, 7)
                    : PgParameter.Create(PgType.Integer, "wrong_type"), // InvalidCastException
                _ => new PgParameter(new PgType(99_999, "unknown_t"), SqlValue.From("x"), PgParameterFormat.Binary),
            };
        }

        return PgParameters.Create(arr);
    }

    private sealed class UnencodableDummy;

    private static void ValidateAllFrontendWireFrames(ReadOnlySpan<byte> wire, bool hasStartupFrame)
    {
        var pos = 0;
        if (hasStartupFrame && wire.Length > 0)
        {
            if (wire.Length < 8)
            {
                throw new InvalidOperationException($"WIRE FRAME CORRUPTION: truncated StartupMessage ({wire.Length} bytes).");
            }

            var startupLen = BinaryPrimitives.ReadInt32BigEndian(wire[..4]);
            var protocol = BinaryPrimitives.ReadInt32BigEndian(wire.Slice(4, 4));
            if (startupLen < 9 || startupLen > wire.Length || protocol != 196608 || wire[startupLen - 1] != 0)
            {
                throw new InvalidOperationException(
                    $"WIRE FRAME CORRUPTION: invalid StartupMessage (len={startupLen}, proto={protocol}, total={wire.Length}).");
            }

            pos = startupLen;
        }

        while (pos < wire.Length)
        {
            if (pos + 5 > wire.Length)
            {
                throw new InvalidOperationException(
                    $"WIRE FRAME CORRUPTION: trailing partial header ({wire.Length - pos} bytes) at offset {pos}/{wire.Length}.");
            }

            var type = wire[pos];
            var len = BinaryPrimitives.ReadInt32BigEndian(wire.Slice(pos + 1, 4));
            if (len < 4 || pos + 1 + len > wire.Length)
            {
                throw new InvalidOperationException(
                    $"WIRE FRAME CORRUPTION: invalid frame length {len} for type 0x{type:X2} ('{(char)type}') at offset {pos}/{wire.Length}.");
            }

            var payload = wire.Slice(pos + 5, len - 4);
            switch (type)
            {
                case (byte)'S':
                case (byte)'c':
                case (byte)'X':
                    if (payload.Length != 0)
                    {
                        throw new InvalidOperationException(
                            $"WIRE FRAME CORRUPTION: '{(char)type}' frame has non-empty payload ({payload.Length} bytes).");
                    }

                    break;

                case (byte)'Q':
                case (byte)'f':
                    ValidateSingleCString(payload, (char)type);
                    break;

                case (byte)'D':
                case (byte)'C':
                    if (payload.Length < 2 || (payload[0] != (byte)'P' && payload[0] != (byte)'S'))
                    {
                        throw new InvalidOperationException(
                            $"WIRE FRAME CORRUPTION: '{(char)type}' frame has invalid target byte.");
                    }

                    ValidateSingleCString(payload[1..], (char)type);
                    break;

                case (byte)'E':
                {
                    var nul = payload.IndexOf((byte)0);
                    if (nul < 0 || nul + 1 + 4 != payload.Length)
                    {
                        throw new InvalidOperationException(
                            $"WIRE FRAME CORRUPTION: Execute ('E') frame has malformed portal/fetchSize layout (len={payload.Length}).");
                    }

                    break;
                }

                case (byte)'P':
                {
                    var pOff = 0;
                    AdvanceCString(payload, ref pOff, 'P');
                    AdvanceCString(payload, ref pOff, 'P');
                    if (pOff + 2 > payload.Length)
                    {
                        throw new InvalidOperationException("WIRE FRAME CORRUPTION: Parse ('P') missing param count.");
                    }

                    var pCount = BinaryPrimitives.ReadInt16BigEndian(payload.Slice(pOff, 2));
                    pOff += 2;
                    if (pCount < 0 || pOff + (pCount * 4) != payload.Length)
                    {
                        throw new InvalidOperationException(
                            $"WIRE FRAME CORRUPTION: Parse ('P') paramCount={pCount}, remaining={payload.Length - pOff}.");
                    }

                    break;
                }

                case (byte)'B':
                {
                    var bOff = 0;
                    AdvanceCString(payload, ref bOff, 'B');
                    AdvanceCString(payload, ref bOff, 'B');
                    if (bOff + 2 > payload.Length) throw new InvalidOperationException("WIRE FRAME CORRUPTION: Bind missing format count.");
                    var fmtCount = BinaryPrimitives.ReadInt16BigEndian(payload.Slice(bOff, 2));
                    bOff += 2 + (fmtCount * 2);
                    if (fmtCount < 0 || bOff + 2 > payload.Length) throw new InvalidOperationException("WIRE FRAME CORRUPTION: Bind truncated formats.");
                    var valCount = BinaryPrimitives.ReadInt16BigEndian(payload.Slice(bOff, 2));
                    bOff += 2;
                    if (valCount < 0) throw new InvalidOperationException("WIRE FRAME CORRUPTION: Bind negative valCount.");
                    for (var v = 0; v < valCount; v++)
                    {
                        if (bOff + 4 > payload.Length) throw new InvalidOperationException("WIRE FRAME CORRUPTION: Bind truncated param len.");
                        var vLen = BinaryPrimitives.ReadInt32BigEndian(payload.Slice(bOff, 4));
                        bOff += 4;
                        if (vLen >= 0)
                        {
                            if (bOff + vLen > payload.Length) throw new InvalidOperationException("WIRE FRAME CORRUPTION: Bind truncated param payload.");
                            bOff += vLen;
                        }
                        else if (vLen != -1)
                        {
                            throw new InvalidOperationException($"WIRE FRAME CORRUPTION: Bind invalid param len {vLen}.");
                        }
                    }

                    if (bOff + 2 > payload.Length) throw new InvalidOperationException("WIRE FRAME CORRUPTION: Bind missing result format count.");
                    var resFmtCount = BinaryPrimitives.ReadInt16BigEndian(payload.Slice(bOff, 2));
                    bOff += 2 + (resFmtCount * 2);
                    if (resFmtCount < 0 || bOff != payload.Length)
                    {
                        throw new InvalidOperationException($"WIRE FRAME CORRUPTION: Bind trailing bytes ({bOff} != {payload.Length}).");
                    }

                    break;
                }

                case (byte)'d':
                case (byte)'p':
                    // Arbitrary opaque payload length already validated.
                    break;

                default:
                    throw new InvalidOperationException(
                        $"WIRE FRAME CORRUPTION: unknown frontend message type 0x{type:X2} at offset {pos}.");
            }

            pos += 1 + len;
        }
    }

    private static void ValidateSingleCString(ReadOnlySpan<byte> payload, char type)
    {
        if (payload.Length == 0 || payload[^1] != 0)
        {
            throw new InvalidOperationException($"WIRE FRAME CORRUPTION: '{type}' frame does not end with NUL.");
        }

        if (payload[..^1].Contains((byte)0))
        {
            throw new InvalidOperationException($"WIRE FRAME CORRUPTION: '{type}' frame contains interior NUL byte!");
        }
    }

    private static void AdvanceCString(ReadOnlySpan<byte> payload, ref int offset, char type)
    {
        var nul = payload[offset..].IndexOf((byte)0);
        if (nul < 0)
        {
            throw new InvalidOperationException($"WIRE FRAME CORRUPTION: '{type}' frame missing NUL terminator at offset {offset}.");
        }

        offset += nul + 1;
    }

    private sealed class AuditingFaultStream : Stream
    {
        private readonly MemoryStream _committed = new();
        private int _nextFaultMode;

        public int WriteAttempts { get; private set; }
        public long CommittedLength => _committed.Length;

        public void ConfigureNextWrite(int faultMode) => _nextFaultMode = faultMode;

        public byte[] GetCommittedBytes() => _committed.ToArray();

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _committed.Length;
        public override long Position { get => _committed.Position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            WriteAttempts++;
            _committed.Write(buffer, offset, count);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            WriteAttempts++;
            cancellationToken.ThrowIfCancellationRequested();

            switch (_nextFaultMode)
            {
                case 2: // Async success
                    return WriteSuccessAsync(buffer, cancellationToken);
                case 3: // Sync IOException
                    throw new IOException("Synthetic sync FlushAsync IO fault.");
                case 4: // Async IOException
                    return FailAsync(new IOException("Synthetic async FlushAsync IO fault."));
                case 6: // Async OperationCanceledException
                    return FailAsync(new OperationCanceledException("Synthetic async FlushAsync cancel."));
                default: // Sync success
                    _committed.Write(buffer.Span);
                    return ValueTask.CompletedTask;
            }
        }

        private async ValueTask WriteSuccessAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct)
        {
            await Task.Yield();
            ct.ThrowIfCancellationRequested();
            _committed.Write(buffer.Span);
        }

        private static async ValueTask FailAsync(Exception ex)
        {
            await Task.Yield();
            throw ex;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _committed.Dispose();
            base.Dispose(disposing);
        }
    }

    // =========================================================================
    // Mode 1: PgProxyConnector Request-Smuggling & Adversarial-Reply Invariants
    // =========================================================================
    private static async Task RunProxyConnectorSecurityModeAsync(byte[] bytes)
    {
        if (bytes.Length < 6)
        {
            return;
        }

        var cfg0 = bytes[0];
        var proxyType = (PgProxyType)(cfg0 % 3);
        var hasUsername = (cfg0 & 4) != 0;
        var hasPassword = (cfg0 & 8) != 0;
        var chunkMode = (cfg0 >> 4) & 7;
        var testValidateOptions = (cfg0 & 128) != 0;

        var cursor = 1;
        var targetPort = PickPort(NextByte(bytes, ref cursor), allowInvalid: false);
        var validateTargetPort = PickPort(NextByte(bytes, ref cursor), allowInvalid: true);
        var validateProxyPort = PickPort(NextByte(bytes, ref cursor), allowInvalid: true);

        var targetHost = BuildProxyString(NextByte(bytes, ref cursor), bytes, ref cursor, isHost: true);
        var proxyHost = BuildProxyString(NextByte(bytes, ref cursor), bytes, ref cursor, isHost: true);
        string? proxyUser = hasUsername ? BuildProxyString(NextByte(bytes, ref cursor), bytes, ref cursor, isHost: false) : null;
        string? proxyPass = hasPassword ? BuildProxyString(NextByte(bytes, ref cursor), bytes, ref cursor, isHost: false) : null;

        var replySlice = cursor < bytes.Length ? bytes[cursor..] : [];

        // 1. ValidateOptions bounds & Unix-socket-with-proxy invariants!
        if (testValidateOptions)
        {
            var valOpts = new PgConnectOptions
            {
                Host = targetHost,
                Port = validateTargetPort,
                Username = "pguser",
                Password = "pgpassword",
                Database = "pgdb",
                Proxy = new PgProxyOptions
                {
                    Type = proxyType,
                    Host = proxyHost,
                    Port = validateProxyPort,
                    Username = proxyUser,
                    Password = proxyPass,
                },
            };

            Exception? valEx = null;
            try
            {
                PgInternals.ValidateOptions(valOpts);
            }
            catch (Exception ex) when (ex is ArgumentException or ArgumentOutOfRangeException)
            {
                valEx = ex;
            }

            if (validateTargetPort is <= 0 or > 65535 && valEx is null)
            {
                throw new InvalidOperationException($"ValidateOptions accepted invalid target port {validateTargetPort}!");
            }

            if (validateProxyPort is <= 0 or > 65535 && valEx is null)
            {
                throw new InvalidOperationException($"ValidateOptions accepted invalid proxy port {validateProxyPort}!");
            }

            if (!string.IsNullOrWhiteSpace(targetHost) && Path.IsPathRooted(targetHost) && valEx is null)
            {
                throw new InvalidOperationException($"ValidateOptions accepted Unix socket host '{targetHost}' with proxy!");
            }

            // Also verify Proxy.ToString() and Options.ToString() never leak a unique secret password!
            const string SentinelSecret = "APEX_W4_UNIQUE_PROXY_SECRET_987654321";
            var redactedProxy = (valOpts.Proxy with { Password = SentinelSecret }).ToString();
            var redactedOptions = (valOpts with { Password = SentinelSecret, Proxy = valOpts.Proxy with { Password = SentinelSecret } }).ToString();
            if (redactedProxy.Contains(SentinelSecret, StringComparison.Ordinal) ||
                redactedOptions.Contains(SentinelSecret, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("PgProxyOptions/PgConnectOptions.ToString() leaked password secret!");
            }
        }

        // 2. Drive PgProxyConnector directly against ProxyAuditDuplexStream!
        var proxy = new PgProxyOptions
        {
            Type = proxyType,
            Host = string.IsNullOrWhiteSpace(proxyHost) ? "proxy.internal" : proxyHost,
            Port = 1080,
            Username = proxyUser,
            Password = proxyPass,
        };
        var options = new PgConnectOptions
        {
            Host = targetHost,
            Port = targetPort,
            Username = "pguser",
            Password = "pgpassword",
            Database = "pgdb",
            Proxy = proxy,
        };

        using var auditStream = new ProxyAuditDuplexStream(replySlice, chunkMode);
        Exception? connectEx = null;
        try
        {
            switch (proxyType)
            {
                case PgProxyType.HttpConnect:
                    await PgInternals.ConnectHttpAsync(auditStream, options, proxy, CancellationToken.None).ConfigureAwait(false);
                    break;
                case PgProxyType.Socks4a:
                    await PgInternals.ConnectSocks4aAsync(auditStream, options, proxy, CancellationToken.None).ConfigureAwait(false);
                    break;
                default:
                    await PgInternals.ConnectSocks5Async(auditStream, options, proxy, CancellationToken.None).ConfigureAwait(false);
                    break;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or EndOfStreamException or InvalidDataException or AuthenticationException or EncoderFallbackException or OverflowException)
        {
            connectEx = ex;
        }

        var written = auditStream.GetWrittenBytes();

        // === STRICT PROTOCOL SECURITY & SMUGGLING INVARIANTS ===
        switch (proxyType)
        {
            case PgProxyType.HttpConnect:
                VerifyHttpConnectInvariants(options, proxy, replySlice, written, auditStream.BytesRead, connectEx);
                break;
            case PgProxyType.Socks4a:
                VerifySocks4aInvariants(options, proxy, replySlice, written, auditStream.BytesRead, connectEx);
                break;
            default:
                VerifySocks5Invariants(options, proxy, replySlice, written, auditStream.BytesRead, connectEx);
                break;
        }
    }

    private static void VerifyHttpConnectInvariants(
        PgConnectOptions options,
        PgProxyOptions proxy,
        byte[] reply,
        byte[] written,
        int bytesRead,
        Exception? connectEx)
    {
        var hostHasControlOrSpace = false;
        foreach (var ch in options.Host)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                hostHasControlOrSpace = true;
                break;
            }
        }

        if (hostHasControlOrSpace)
        {
            if (connectEx is not ArgumentException || written.Length != 0)
            {
                throw new InvalidOperationException(
                    $"HTTP CONNECT SMUGGLING: host with control/whitespace wrote {written.Length} bytes (ex={connectEx?.GetType().Name ?? "NONE"})!");
            }

            return;
        }

        if (written.Length > 0)
        {
            if (written.AsSpan().Contains((byte)0))
            {
                throw new InvalidOperationException("HTTP CONNECT SMUGGLING: emitted request contains NUL byte!");
            }

            var reqText = s_strictUtf8.GetString(written);
            if (!reqText.EndsWith("\r\n\r\n", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("HTTP CONNECT FRAMING: emitted request does not end with CRLFCRLF.");
            }

            var headerBlock = reqText[..^4];
            var lines = headerBlock.Split("\r\n", StringSplitOptions.None);
            foreach (var line in lines)
            {
                if (line.Contains('\r') || line.Contains('\n'))
                {
                    throw new InvalidOperationException("HTTP CONNECT CRLF SMUGGLING: bare CR or LF inside header line!");
                }
            }

            var expectedLines = proxy.Username is not null ? 3 : 2;
            if (lines.Length != expectedLines)
            {
                throw new InvalidOperationException(
                    $"HTTP CONNECT HEADER INJECTION: expected {expectedLines} lines, emitted {lines.Length} lines!");
            }

            // Parse Request-Line: "CONNECT <authority> HTTP/1.1"
            var reqParts = lines[0].Split(' ');
            if (reqParts.Length != 3 ||
                !string.Equals(reqParts[0], "CONNECT", StringComparison.Ordinal) ||
                !string.Equals(reqParts[2], "HTTP/1.1", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"HTTP CONNECT REQUEST-LINE SMUGGLING: '{lines[0]}'");
            }

            var authority = reqParts[1];
            if (!string.Equals(lines[1], "Host: " + authority, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"HTTP CONNECT HOST MISMATCH: line0='{authority}', line1='{lines[1]}'");
            }

            // Parse back RFC 9110 authority-form: uri-host ":" port — zero authority/userinfo/path/port smuggling!
            VerifyHttpConnectAuthority(authority, options.Host, options.Port);

            if (proxy.Username is not null)
            {
                const string AuthPrefix = "Proxy-Authorization: Basic ";
                if (!lines[2].StartsWith(AuthPrefix, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"HTTP CONNECT AUTH HEADER CORRUPT: '{lines[2]}'");
                }

                var decodedCreds = s_strictUtf8.GetString(Convert.FromBase64String(lines[2][AuthPrefix.Length..]));
                var expectedCreds = proxy.Username + ":" + (proxy.Password ?? string.Empty);
                if (!string.Equals(decodedCreds, expectedCreds, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("HTTP CONNECT BASIC AUTH MISMATCH.");
                }
            }
        }

        if (connectEx is null)
        {
            // Verify reply genuinely contained CRLFCRLF within 16 KiB and HTTP/... 200 without over-reading!
            var headerEnd = FindCrLfCrLf(reply);
            if (headerEnd < 0 || headerEnd > 16 * 1024)
            {
                throw new InvalidOperationException("HTTP CONNECT ORACLE: succeeded without valid <=16KB CRLFCRLF reply!");
            }

            if (bytesRead != headerEnd)
            {
                throw new InvalidOperationException(
                    $"HTTP CONNECT OVER-READ: read {bytesRead} bytes, header ended at {headerEnd}!");
            }

            var statusLine = Encoding.Latin1.GetString(reply, 0, headerEnd).Split("\r\n", 2)[0];
            var statusCode = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries).ElementAtOrDefault(1);
            if (!statusLine.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) || statusCode != "200")
            {
                throw new InvalidOperationException($"HTTP CONNECT ORACLE: accepted non-200 status line '{statusLine}'!");
            }
        }
    }

    private static void VerifyHttpConnectAuthority(string authority, string expectedHost, int expectedPort)
    {
        var portSuffix = ":" + expectedPort.ToString(CultureInfo.InvariantCulture);
        if (!authority.EndsWith(portSuffix, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"HTTP CONNECT PORT SMUGGLING: authority '{authority}' does not end with '{portSuffix}'.");
        }

        var hostPart = authority[..^portSuffix.Length];
        if (hostPart.Length == 0)
        {
            throw new InvalidOperationException($"HTTP CONNECT EMPTY HOST: authority '{authority}'.");
        }

        // Authority-form (RFC 9110 §9.3.6) MUST NEVER contain userinfo (@), path (/), query (?), fragment (#), or backslash (\).
        if (hostPart.IndexOfAny(['@', '/', '?', '#', '\\']) >= 0)
        {
            throw new InvalidOperationException(
                $"HTTP CONNECT AUTHORITY SMUGGLING: emitted authority '{authority}' contains forbidden URI delimiter (@/?#\\) from options.Host='{expectedHost}'!");
        }

        if (hostPart.StartsWith('['))
        {
            if (!hostPart.EndsWith(']') || hostPart.Length < 4)
            {
                throw new InvalidOperationException(
                    $"HTTP CONNECT MALFORMED IPv6 AUTHORITY: '{authority}' from options.Host='{expectedHost}'.");
            }

            var inner = hostPart[1..^1];
            if (!IPAddress.TryParse(inner, out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
            {
                throw new InvalidOperationException(
                    $"HTTP CONNECT INVALID BRACKETED HOST: '{authority}' from options.Host='{expectedHost}'.");
            }
        }
        else
        {
            // Non-bracketed host MUST NOT contain ':' (which would smuggle a different target port!), '[' or ']'.
            if (hostPart.IndexOfAny([':', '[', ']']) >= 0)
            {
                throw new InvalidOperationException(
                    $"HTTP CONNECT PORT/BRACKET SMUGGLING: emitted authority '{authority}' contains unbracketed ':' or brackets from options.Host='{expectedHost}'!");
            }

            if (!string.Equals(hostPart, expectedHost, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"HTTP CONNECT HOST MISMATCH: parsed '{hostPart}' != expected '{expectedHost}'.");
            }
        }
    }

    private static void VerifySocks4aInvariants(
        PgConnectOptions options,
        PgProxyOptions proxy,
        byte[] reply,
        byte[] written,
        int bytesRead,
        Exception? connectEx)
    {
        var hasNul = options.Host.Contains('\0', StringComparison.Ordinal) ||
            (proxy.Username?.Contains('\0', StringComparison.Ordinal) == true);
        if (hasNul)
        {
            if (connectEx is not ArgumentException || written.Length != 0)
            {
                throw new InvalidOperationException(
                    $"SOCKS4A NUL SMUGGLING: embedded NUL wrote {written.Length} bytes (ex={connectEx?.GetType().Name ?? "NONE"})!");
            }

            return;
        }

        if (written.Length > 0)
        {
            if (written.Length < 10 || written[0] != 4 || written[1] != 1)
            {
                throw new InvalidOperationException("SOCKS4A FRAMING: invalid header bytes.");
            }

            var port = BinaryPrimitives.ReadUInt16BigEndian(written.AsSpan(2, 2));
            if (port != options.Port)
            {
                throw new InvalidOperationException($"SOCKS4A PORT MISMATCH: emitted {port} != {options.Port}.");
            }

            if (written[4] != 0 || written[5] != 0 || written[6] != 0 || written[7] != 1)
            {
                throw new InvalidOperationException("SOCKS4A FRAMING: invalid 0.0.0.1 marker.");
            }

            var userNul = Array.IndexOf(written, (byte)0, 8);
            if (userNul < 0)
            {
                throw new InvalidOperationException("SOCKS4A FRAMING: missing user NUL terminator.");
            }

            var emittedUser = s_strictUtf8.GetString(written, 8, userNul - 8);
            if (!string.Equals(emittedUser, proxy.Username ?? string.Empty, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"SOCKS4A USER SMUGGLING: emitted '{emittedUser}' != '{proxy.Username ?? ""}'.");
            }

            var hostNul = Array.IndexOf(written, (byte)0, userNul + 1);
            if (hostNul != written.Length - 1)
            {
                throw new InvalidOperationException(
                    $"SOCKS4A HOST NUL SMUGGLING: host NUL at {hostNul}, total len {written.Length}.");
            }

            var emittedHost = s_strictUtf8.GetString(written, userNul + 1, hostNul - (userNul + 1));
            if (!string.Equals(emittedHost, options.Host, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"SOCKS4A HOST MISMATCH: emitted '{emittedHost}' != '{options.Host}'.");
            }
        }

        if (connectEx is null)
        {
            if (reply.Length < 8 || reply[0] != 0 || reply[1] != 90 || bytesRead != 8)
            {
                throw new InvalidOperationException(
                    $"SOCKS4A REPLY ORACLE VIOLATION: succeeded on reply len={reply.Length}, VN={(reply.Length > 0 ? reply[0] : -1)}, CD={(reply.Length > 1 ? reply[1] : -1)}, read={bytesRead}!");
            }
        }
    }

    private static void VerifySocks5Invariants(
        PgConnectOptions options,
        PgProxyOptions proxy,
        byte[] reply,
        byte[] written,
        int bytesRead,
        Exception? connectEx)
    {
        var hasUser = proxy.Username is not null;
        byte[] expectedGreeting = hasUser ? [5, 2, 0, 2] : [5, 1, 0];

        if (written.Length < expectedGreeting.Length ||
            !written.AsSpan(0, expectedGreeting.Length).SequenceEqual(expectedGreeting))
        {
            throw new InvalidOperationException(
                $"SOCKS5 GREETING CORRUPT: wrote {written.Length} bytes, expected greeting [{string.Join(',', expectedGreeting)}].");
        }

        var wOff = expectedGreeting.Length;
        var rOff = 0;

        // If proxy replied with method selection:
        if (reply.Length >= 2)
        {
            var selVer = reply[0];
            var selMethod = reply[1];
            rOff = 2;

            // STRICT INVARIANT: when proxy.Username is null, NEVER send RFC 1929 auth subnegotiation!
            if (!hasUser && selVer == 5 && selMethod == 2)
            {
                if (connectEx is not AuthenticationException || written.Length != expectedGreeting.Length)
                {
                    throw new InvalidOperationException(
                        $"SOCKS5 UNSOLICITED AUTH LEAK: Username is null, proxy chose method 2, wrote {written.Length} bytes, ex={connectEx?.GetType().Name ?? "NONE"}!");
                }

                return;
            }

            if (selVer != 5 || selMethod == 0xFF || (selMethod != 0 && selMethod != 2))
            {
                if (connectEx is null || written.Length != expectedGreeting.Length)
                {
                    throw new InvalidOperationException(
                        $"SOCKS5 INVALID METHOD ACCEPTED: sel=({selVer},{selMethod}), wrote={written.Length}, ex={connectEx?.GetType().Name ?? "NONE"}!");
                }

                return;
            }

            if (selMethod == 2)
            {
                // Verify RFC 1929 auth packet if emitted; if not emitted, credentials must have been
                // rejected locally (>255 UTF-8 bytes or invalid UTF-16) before writing to the proxy.
                if (wOff >= written.Length)
                {
                    if (connectEx is not (ArgumentException or EncoderFallbackException))
                    {
                        throw new InvalidOperationException(
                            $"SOCKS5 RFC1929 AUTH SKIPPED UNEXPECTEDLY: ex={connectEx?.GetType().Name ?? "NONE"}!");
                    }

                    return;
                }

                if (written[wOff] != 1)
                {
                    throw new InvalidOperationException($"SOCKS5 RFC1929 AUTH VERSION CORRUPT: {written[wOff]}.");
                }

                var uLen = written[wOff + 1];
                var emittedUser = s_strictUtf8.GetString(written, wOff + 2, uLen);
                var pLen = written[wOff + 2 + uLen];
                var emittedPass = s_strictUtf8.GetString(written, wOff + 3 + uLen, pLen);
                if (!string.Equals(emittedUser, proxy.Username ?? string.Empty, StringComparison.Ordinal) ||
                    !string.Equals(emittedPass, proxy.Password ?? string.Empty, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("SOCKS5 RFC1929 CREDENTIALS MISMATCH.");
                }

                wOff += 3 + uLen + pLen;

                // STRICT INVARIANT: RFC 1929 reply MUST have VER == 1 and STATUS == 0!
                if (reply.Length < rOff + 2)
                {
                    if (connectEx is null)
                    {
                        throw new InvalidOperationException("SOCKS5 RFC1929: succeeded on truncated auth reply!");
                    }

                    return;
                }

                var authVer = reply[rOff];
                var authStatus = reply[rOff + 1];
                rOff += 2;
                if (authVer != 1 || authStatus != 0)
                {
                    if (connectEx is not AuthenticationException || wOff != written.Length)
                    {
                        throw new InvalidOperationException(
                            $"SOCKS5 RFC1929 INVALID AUTH REPLY ACCEPTED: VER={authVer}, STATUS={authStatus}, extraWritten={written.Length - wOff}, ex={connectEx?.GetType().Name ?? "NONE"}!");
                    }

                    return;
                }
            }

            // Parse SOCKS5 CONNECT request if emitted.
            if (wOff < written.Length)
            {
                if (written.Length - wOff < 7 || written[wOff] != 5 || written[wOff + 1] != 1 || written[wOff + 2] != 0)
                {
                    throw new InvalidOperationException("SOCKS5 CONNECT HEADER CORRUPT.");
                }

                var atyp = written[wOff + 3];
                var addrStart = wOff + 4;
                int portOffset;
                if (atyp == 1)
                {
                    var ip = new IPAddress(written.AsSpan(addrStart, 4));
                    if (!IPAddress.TryParse(options.Host, out var expIp) || !ip.Equals(expIp))
                    {
                        throw new InvalidOperationException($"SOCKS5 IPv4 MISMATCH: {ip} != {options.Host}.");
                    }

                    portOffset = addrStart + 4;
                }
                else if (atyp == 4)
                {
                    var ip = new IPAddress(written.AsSpan(addrStart, 16));
                    if (!IPAddress.TryParse(options.Host, out var expIp) || !ip.GetAddressBytes().AsSpan().SequenceEqual(expIp.GetAddressBytes()))
                    {
                        throw new InvalidOperationException($"SOCKS5 IPv6 MISMATCH: {ip} != {options.Host}.");
                    }

                    portOffset = addrStart + 16;
                }
                else if (atyp == 3)
                {
                    var dLen = written[addrStart];
                    var domain = s_strictUtf8.GetString(written, addrStart + 1, dLen);
                    if (!string.Equals(domain, options.Host, StringComparison.Ordinal))
                    {
                        throw new InvalidOperationException($"SOCKS5 DOMAIN MISMATCH: '{domain}' != '{options.Host}'.");
                    }

                    portOffset = addrStart + 1 + dLen;
                }
                else
                {
                    throw new InvalidOperationException($"SOCKS5 CONNECT INVALID ATYP: {atyp}.");
                }

                var emittedPort = BinaryPrimitives.ReadUInt16BigEndian(written.AsSpan(portOffset, 2));
                if (emittedPort != options.Port || portOffset + 2 != written.Length)
                {
                    throw new InvalidOperationException(
                        $"SOCKS5 CONNECT PORT/TRAILING MISMATCH: port={emittedPort} (exp {options.Port}), end={portOffset + 2} (len {written.Length}).");
                }
            }

            if (connectEx is null)
            {
                // Verify CONNECT reply header & exact consumption (zero over-read).
                if (reply.Length < rOff + 4 || reply[rOff] != 5 || reply[rOff + 1] != 0)
                {
                    throw new InvalidOperationException("SOCKS5 CONNECT ORACLE: succeeded on invalid CONNECT reply header!");
                }

                var repAtyp = reply[rOff + 3];
                var expectedTotal = repAtyp switch
                {
                    1 => rOff + 4 + 4 + 2,
                    4 => rOff + 4 + 16 + 2,
                    3 when reply.Length > rOff + 4 => rOff + 4 + 1 + reply[rOff + 4] + 2,
                    _ => -1,
                };
                if (expectedTotal < 0 || reply.Length < expectedTotal || bytesRead != expectedTotal)
                {
                    throw new InvalidOperationException(
                        $"SOCKS5 CONNECT OVER-READ/TRUNCATION: read={bytesRead}, expected={expectedTotal}, replyLen={reply.Length}.");
                }
            }
        }
        else if (connectEx is null)
        {
            throw new InvalidOperationException("SOCKS5 ORACLE: succeeded with truncated <2 byte reply!");
        }
    }

    private static int FindCrLfCrLf(byte[] data)
    {
        for (var i = 3; i < data.Length; i++)
        {
            if (data[i - 3] == '\r' && data[i - 2] == '\n' && data[i - 1] == '\r' && data[i] == '\n')
            {
                return i + 1;
            }
        }

        return -1;
    }

    private static int PickPort(byte b, bool allowInvalid)
    {
        if (!allowInvalid)
        {
            return (b % 5) switch
            {
                0 => 5432,
                1 => 1,
                2 => 65535,
                3 => 443,
                _ => 1000 + (b * 200),
            };
        }

        return (b % 7) switch
        {
            0 => 5432,
            1 => 0,
            2 => -1,
            3 => 65536,
            4 => 70000,
            5 => int.MaxValue,
            _ => 1080,
        };
    }

    private static string BuildProxyString(byte sel, byte[] bytes, ref int cursor, bool isHost)
    {
        return (sel % 20) switch
        {
            0 => isHost ? "db.internal" : "proxyuser",
            1 => isHost ? "127.0.0.1" : "proxypass",
            2 => isHost ? "::1" : "p@ss:w0rd",
            3 => isHost ? "[::1]" : string.Empty,
            4 => isHost ? "db.internal\r\nX-Injected: 1" : "user\r\nEvil: 1",
            5 => isHost ? "db.internal\nHost: evil" : "pass\0nul",
            6 => isHost ? "db.internal\0evil.com" : "user\0evil.com",
            7 => isHost ? "db.internal HTTP/1.1" : "user name",
            8 => isHost ? "db.internal\tbad" : "u:p:extra",
            9 => isHost ? "evil.com:443" : new string('u', 260),
            10 => isHost ? "evil.com:443@db.internal" : "é_utf8_🚀",
            11 => isHost ? "evil.com/path" : "bad" + '\uD800' + "surrogate",
            12 => isHost ? "evil.com?q=1" : new string('p', 255),
            13 => isHost ? "evil.com#frag" : "a\x7fb",
            14 => isHost ? "/var/run/postgresql" : "high_\u00ff_byte",
            15 => isHost ? new string('a', 260) + ".com" : "secret_proxy_password_12345",
            16 => isHost ? "bad" + '\uD800' + ".com" : "admin",
            17 => isHost ? "2001:db8::1" : "secret",
            18 => isHost ? "   " : " ",
            _ => BuildFuzzedRawToken(bytes, ref cursor),
        };
    }

    private static string BuildFuzzedRawToken(byte[] bytes, ref int cursor)
    {
        var len = 1 + (NextByte(bytes, ref cursor) % 16);
        var chars = new char[len];
        for (var i = 0; i < len; i++)
        {
            chars[i] = (char)NextByte(bytes, ref cursor);
        }

        return new string(chars);
    }

    private static byte NextByte(byte[] bytes, ref int cursor)
    {
        var idx = cursor++;
        return bytes[idx % bytes.Length];
    }

    private sealed class ProxyAuditDuplexStream(byte[] replyBytes, int chunkMode) : Stream
    {
        private readonly MemoryStream _written = new();
        private int _readPos;

        public int BytesRead => _readPos;

        public byte[] GetWrittenBytes() => _written.ToArray();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => replyBytes.Length;
        public override long Position { get => _readPos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            var rem = replyBytes.Length - _readPos;
            if (rem <= 0 || buffer.IsEmpty) return 0;
            var chunk = (chunkMode & 3) switch { 0 => rem, 1 => 1, 2 => 2, _ => Math.Min(rem, 5) };
            var toCopy = Math.Min(Math.Min(buffer.Length, rem), chunk);
            replyBytes.AsSpan(_readPos, toCopy).CopyTo(buffer);
            _readPos += toCopy;
            return toCopy;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Task.FromResult(Read(buffer.AsSpan(offset, count)));

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Read(buffer.Span));

        public override void Write(byte[] buffer, int offset, int count) => _written.Write(buffer, offset, count);

        public override void Write(ReadOnlySpan<byte> buffer) => _written.Write(buffer);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            _written.Write(buffer, offset, count);
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _written.Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _written.Dispose();
            base.Dispose(disposing);
        }
    }
}
