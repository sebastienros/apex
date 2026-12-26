using System.Buffers;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks.Sources;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class TlsFramingWriterTarget
{
    private static readonly int[] s_edgePacketSizes = [512, 513, 520, 600, 1024, 4096, 8000, 16384, 32767];
    private static readonly int[] s_chunkSizes = [1, 2, 3, 7, 13, 64, 512, int.MaxValue];
    private static readonly int[] s_callerBufSizes = [1, 2, 5, 17, 64, 256, 1024, 4096];

    private static readonly byte[] s_freshFramedMarker = "FRESH_FRAMED_MARKER_OK!"u8.ToArray();
    private static readonly byte[] s_rawAfterFaultMarker = "RAW_AFTER_FAULT_OK!"u8.ToArray();

    private static readonly UInt128 s_maxNumericMagnitude =
        ((UInt128)10_000_000_000_000_000_000UL * 10_000_000_000_000_000_000UL) - 1;

    private static readonly Func<ApexDbParameterCollection, int, string[]?> s_extractParamNames =
        typeof(MsSqlAdoReaderFactory)
            .GetMethod("ExtractParameterNames", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<ApexDbParameterCollection, int, string[]?>>();

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        var control = data[0];
        if ((control & 0x01) == 0)
        {
            RunMode0TlsHandshakeStream(control, data[1..]);
        }
        else
        {
            RunMode1PacketWriterAndRequestWriter(control, data[1..]);
        }
    }

    // =========================================================================
    // MODE 0: TdsTlsHandshakeStream framing, fault-injection & disposal invariants
    // =========================================================================

    private static void RunMode0TlsHandshakeStream(byte control, ReadOnlySpan<byte> payload)
    {
        var subMode = (control >> 1) & 0x03;
        switch (subMode)
        {
            case 0:
            case 1:
                RunTlsHappyPathRoundTrip(control, payload);
                break;
            case 2:
                RunTlsFaultInjection(control, payload);
                break;
            default:
                RunTlsAdversarialRawWire(control, payload);
                break;
        }
    }

    private static int PickPacketSize(ref FuzzByteCursor cursor, bool allow32768)
    {
        var selector = cursor.NextByte();
        if ((selector & 0x80) == 0)
        {
            if (allow32768 && (selector & 0x0F) == 0x0F)
            {
                return 32768;
            }

            return s_edgePacketSizes[selector % s_edgePacketSizes.Length];
        }

        var maxSize = allow32768 ? 32768 : 32767;
        var raw = cursor.NextUInt16();
        return 512 + (raw % (maxSize - 512 + 1));
    }

    private static void RunTlsHappyPathRoundTrip(byte control, ReadOnlySpan<byte> data)
    {
        var cursor = new FuzzByteCursor(data);
        var leaveInnerOpen = (control & 0x08) != 0;
        var disposeAsync = (control & 0x10) != 0;
        var useAsyncWrite = (control & 0x20) != 0;
        var useAsyncRead = (control & 0x40) != 0;
        var switchMidBuffer = (control & 0x80) != 0;

        var writePacketSize = PickPacketSize(ref cursor, allow32768: false);
        var readPacketSize = PickPacketSize(ref cursor, allow32768: false);
        var readChunkSize = s_chunkSizes[cursor.NextByte() & 0x07];
        var callerBufSize = s_callerBufSizes[cursor.NextByte() & 0x07];
        var flags = cursor.NextByte();
        var asyncYield = (flags & 0x01) != 0;
        var forceMultiPacket = (flags & 0x02) != 0;
        var includeEmptyRecord = (flags & 0x04) != 0;
        var recordCount = 1 + (cursor.NextByte() % 4); // 1..4 TLS records

        var rest = cursor.Rest();
        var records = new List<byte[]>(recordCount + 1);
        var totalFramedExpected = new List<byte>();

        if (includeEmptyRecord)
        {
            records.Add([]);
        }

        var pos = 0;
        for (var i = 0; i < recordCount; i++)
        {
            var desiredLen = 1 + ((rest.Length > 0 ? rest[pos % rest.Length] : (byte)(i + 1)) % 128);
            if (forceMultiPacket && i == 0)
            {
                // Cap expansion so fuzz iterations stay fast while reliably spanning multiple packets.
                var cappedPkt = Math.Min(writePacketSize, 4096);
                desiredLen = (cappedPkt - 8) * 2 + 19;
                if (writePacketSize > 4096 && writePacketSize <= 16384 && (flags & 0x08) != 0)
                {
                    desiredLen = writePacketSize + 37;
                }
            }

            var rec = new byte[desiredLen];
            for (var j = 0; j < desiredLen; j++)
            {
                rec[j] = rest.Length > 0
                    ? (byte)(rest[(pos + j) % rest.Length] ^ (byte)(i * 31 + j))
                    : (byte)((i * 37 + j + 1) & 0xFF);
            }

            pos += Math.Max(1, desiredLen % Math.Max(1, rest.Length));
            records.Add(rec);
            totalFramedExpected.AddRange(rec);
        }

        var rawTailLen = 1 + ((flags >> 4) & 0x0F) * 3;
        var rawTail = new byte[rawTailLen];
        for (var i = 0; i < rawTailLen; i++)
        {
            rawTail[i] = (byte)(0xC0 ^ (i * 13) ^ (rest.Length > 0 ? rest[i % rest.Length] : 0x5A));
        }

        // Write framed records + raw tail through TdsTlsHandshakeStream.
        using var wireCapture = new MemoryStream();
        using (var writeStream = new TdsTlsHandshakeStream(wireCapture, writePacketSize, leaveInnerStreamOpen: true))
        {
            for (var i = 0; i < records.Count; i++)
            {
                var rec = records[i];
                if (useAsyncWrite || ((flags & 0x10) != 0 && (i & 1) == 1))
                {
                    writeStream.WriteAsync(rec.AsMemory(), CancellationToken.None).AsTask().GetAwaiter().GetResult();
                }
                else if ((i & 1) == 0)
                {
                    writeStream.Write(rec.AsSpan());
                }
                else
                {
                    writeStream.Write(rec, 0, rec.Length);
                }
            }

            if (useAsyncWrite)
            {
                writeStream.FlushAsync(CancellationToken.None).GetAwaiter().GetResult();
            }
            else
            {
                writeStream.Flush();
            }

            var framedWireLength = (int)wireCapture.Length;
            VerifyFramedPreLoginPackets(wireCapture.GetBuffer().AsSpan(0, framedWireLength), records, writePacketSize);

            writeStream.SwitchToRaw();
            if (useAsyncWrite)
            {
                writeStream.WriteAsync(rawTail.AsMemory(), CancellationToken.None).AsTask().GetAwaiter().GetResult();
            }
            else
            {
                writeStream.Write(rawTail.AsSpan());
            }
        }

        var fullWire = wireCapture.ToArray();
        var framedExpectedArr = totalFramedExpected.ToArray();
        var framedWireEnd = fullWire.Length - rawTail.Length;

        // Read back through TdsTlsHandshakeStream with arbitrary chunk splits and caller buffer sizes.
        var trackingInner = new TrackingChunkedStream(fullWire, readChunkSize, asyncYield);
        var readStream = new TdsTlsHandshakeStream(trackingInner, readPacketSize, leaveInnerOpen);
        try
        {
            // Empty reads before disposal must return 0.
            if (readStream.Read(Span<byte>.Empty) != 0)
            {
                throw new InvalidOperationException("TdsTlsHandshakeStream.Read(empty) returned non-zero.");
            }

            if (readStream.ReadAsync(Memory<byte>.Empty, CancellationToken.None).AsTask().GetAwaiter().GetResult() != 0)
            {
                throw new InvalidOperationException("TdsTlsHandshakeStream.ReadAsync(empty) returned non-zero.");
            }

            var readBuf = new byte[callerBufSize];
            if (!switchMidBuffer)
            {
                // Drain ALL framed bytes, switch to raw when buffer is empty, then read raw tail.
                var actualFramed = ReadExactBytes(readStream, framedExpectedArr.Length, readBuf, useAsyncRead);
                if (!actualFramed.AsSpan().SequenceEqual(framedExpectedArr))
                {
                    throw new InvalidOperationException("TdsTlsHandshakeStream framed round-trip byte mismatch.");
                }

                readStream.SwitchToRaw();
                if (readStream.RetainedReadBufferLength != 0)
                {
                    throw new InvalidOperationException(
                        $"SwitchToRaw on empty buffer retained {readStream.RetainedReadBufferLength} bytes.");
                }

                var actualRaw = ReadAllRemainingBytes(readStream, readBuf, useAsyncRead, maxBytes: rawTail.Length + 64);
                if (!actualRaw.AsSpan().SequenceEqual(rawTail))
                {
                    throw new InvalidOperationException("TdsTlsHandshakeStream raw tail byte mismatch after SwitchToRaw.");
                }
            }
            else
            {
                // Read a partial slice so SwitchToRaw() happens mid-packet while buffered bytes remain.
                // Ensure we have a single framed packet at the start for exact mid-buffer verification.
                var firstNonEmptyRecordLen = 0;
                for (var i = 0; i < records.Count; i++)
                {
                    if (records[i].Length > 0)
                    {
                        firstNonEmptyRecordLen = records[i].Length;
                        break;
                    }
                }

                var firstPacketPayloadLen = Math.Min(firstNonEmptyRecordLen, writePacketSize - 8);
                var partialTarget = firstPacketPayloadLen > 1
                    ? 1 + (flags % (firstPacketPayloadLen - 1))
                    : firstPacketPayloadLen;

                var part1 = ReadExactBytes(readStream, partialTarget, readBuf, useAsyncRead);
                if (!part1.AsSpan().SequenceEqual(framedExpectedArr.AsSpan(0, partialTarget)))
                {
                    throw new InvalidOperationException("TdsTlsHandshakeStream partial pre-SwitchToRaw byte mismatch.");
                }

                readStream.SwitchToRaw();

                // Remaining bytes of the first packet are served from the retained buffer, then raw transport bytes follow.
                var remainingInFirstPacket = firstPacketPayloadLen - partialTarget;
                if (remainingInFirstPacket > 0)
                {
                    var part2 = ReadExactBytes(readStream, remainingInFirstPacket, readBuf, useAsyncRead);
                    if (!part2.AsSpan().SequenceEqual(framedExpectedArr.AsSpan(partialTarget, remainingInFirstPacket)))
                    {
                        throw new InvalidOperationException(
                            "TdsTlsHandshakeStream mid-buffer SwitchToRaw drained wrong bytes.");
                    }
                }

                if (readStream.RetainedReadBufferLength != 0)
                {
                    throw new InvalidOperationException(
                        $"RetainedReadBufferLength={readStream.RetainedReadBufferLength} after draining post-SwitchToRaw buffer.");
                }

                // After draining buffered bytes, further reads come directly from trackingInner at its current position.
                var innerPosBefore = trackingInner.Position;
                var expectedDirectTail = fullWire.AsSpan((int)innerPosBefore);
                var actualDirectTail = ReadAllRemainingBytes(
                    readStream,
                    readBuf,
                    useAsyncRead,
                    maxBytes: fullWire.Length + 64);
                if (!actualDirectTail.AsSpan().SequenceEqual(expectedDirectTail))
                {
                    throw new InvalidOperationException(
                        "TdsTlsHandshakeStream raw pass-through mismatch after mid-buffer SwitchToRaw.");
                }
            }

            _ = framedWireEnd;
        }
        finally
        {
            DisposeAndAssertPostDisposeInvariants(readStream, trackingInner, leaveInnerOpen, disposeAsync);
            if (leaveInnerOpen)
            {
                trackingInner.Dispose();
            }
        }
    }

    private static void VerifyFramedPreLoginPackets(
        ReadOnlySpan<byte> wire,
        List<byte[]> records,
        int packetSize)
    {
        var offset = 0;
        var maxPayload = packetSize - 8;
        foreach (var rec in records)
        {
            var recPos = 0;
            byte expectedPacketId = 1;
            do
            {
                if (offset + 8 > wire.Length)
                {
                    throw new InvalidOperationException("Truncated PreLogin packet header written by TdsTlsHandshakeStream.");
                }

                var hdr = wire.Slice(offset, 8);
                if (hdr[0] != TdsMessageType.PreLogin)
                {
                    throw new InvalidOperationException($"Expected PreLogin type 0x12, got 0x{hdr[0]:X2}.");
                }

                var pktLen = BinaryPrimitives.ReadUInt16BigEndian(hdr[2..]);
                if (pktLen < 8 || pktLen > packetSize || offset + pktLen > wire.Length)
                {
                    throw new InvalidOperationException($"Invalid PreLogin packet length {pktLen} (packetSize={packetSize}).");
                }

                if (hdr[6] != expectedPacketId)
                {
                    throw new InvalidOperationException($"Expected packetId {expectedPacketId}, got {hdr[6]}.");
                }

                expectedPacketId++;
                var payloadLen = pktLen - 8;
                var expectedChunk = Math.Min(maxPayload, rec.Length - recPos);
                if (payloadLen != expectedChunk)
                {
                    throw new InvalidOperationException($"Expected payload chunk {expectedChunk}, got {payloadLen}.");
                }

                var expectedStatus = (recPos + payloadLen == rec.Length) ? (byte)0x01 : (byte)0x00;
                if (hdr[1] != expectedStatus)
                {
                    throw new InvalidOperationException($"Expected status 0x{expectedStatus:X2}, got 0x{hdr[1]:X2}.");
                }

                if (payloadLen > 0 && !wire.Slice(offset + 8, payloadLen).SequenceEqual(rec.AsSpan(recPos, payloadLen)))
                {
                    throw new InvalidOperationException("Framed PreLogin payload bytes differ from source record.");
                }

                offset += pktLen;
                recPos += payloadLen;
            }
            while (recPos < rec.Length);
        }

        if (offset != wire.Length)
        {
            throw new InvalidOperationException($"Unconsumed trailing wire bytes: {wire.Length - offset}.");
        }
    }

    private static void RunTlsFaultInjection(byte control, ReadOnlySpan<byte> data)
    {
        var cursor = new FuzzByteCursor(data);
        var leaveInnerOpen = (control & 0x08) != 0;
        var disposeAsync = (control & 0x10) != 0;
        var useAsyncRead = (control & 0x40) != 0;
        var packetSize = PickPacketSize(ref cursor, allow32768: false);
        var chunkSize = s_chunkSizes[cursor.NextByte() & 0x07];
        var faultKind = cursor.NextByte() % 6; // 0=EOF, 1=IOEx, 2=Cancel, 3=BadType, 4=BadLen, 5=TooManyEmpty
        var faultInHeader = (cursor.NextByte() & 0x01) != 0;
        var asyncYield = (cursor.NextByte() & 0x01) != 0;
        var primeLen = 16 + (cursor.NextByte() % 128);
        var faultPayloadLen = 16 + (cursor.NextByte() % 240);
        var faultOffsetSeed = cursor.NextByte();
        var rest = cursor.Rest();

        // Prime payload: all non-zero bytes so stale bytes are unmistakable against zeros or fresh markers.
        var primePayload = new byte[primeLen];
        for (var i = 0; i < primeLen; i++)
        {
            var b = rest.Length > 0 ? rest[i % rest.Length] : (byte)(0xAA ^ i);
            primePayload[i] = b == 0 ? (byte)0xA5 : b;
        }

        var primePacket = TdsPacketFramer.Frame(primePayload, TdsMessageType.PreLogin, Math.Max(512, primeLen + 8));

        // Build second packet segment that will fault mid-header or mid-payload.
        byte[] faultSegment;
        int faultByteIndex;
        if (faultKind == 3)
        {
            // Invalid TDS packet type (!= PreLogin 0x12)
            faultSegment = BuildRawPacketHeader(type: TdsMessageType.TabularResult, totalLen: 24);
            faultByteIndex = int.MaxValue;
        }
        else if (faultKind == 4)
        {
            // Invalid length (< 8 or > 32767)
            ushort[] badLengths = [0, 1, 7, 32768, 65535];
            var badLen = badLengths[faultOffsetSeed % badLengths.Length];
            faultSegment = BuildRawPacketHeader(type: TdsMessageType.PreLogin, totalLen: badLen);
            faultByteIndex = int.MaxValue;
        }
        else if (faultKind == 5)
        {
            // 9 consecutive empty PreLogin packets (> MaxConsecutiveEmptyPackets == 8)
            var empty = BuildRawPacketHeader(type: TdsMessageType.PreLogin, totalLen: 8);
            faultSegment = new byte[empty.Length * 9];
            for (var i = 0; i < 9; i++)
            {
                empty.CopyTo(faultSegment, i * 8);
            }

            faultByteIndex = int.MaxValue;
        }
        else
        {
            var hdr = BuildRawPacketHeader(type: TdsMessageType.PreLogin, totalLen: (ushort)(8 + faultPayloadLen));
            var partialBody = new byte[faultPayloadLen];
            Array.Fill(partialBody, (byte)0x5C);
            if (faultInHeader)
            {
                faultByteIndex = faultOffsetSeed % 8; // 0..7
                faultSegment = faultKind == 0 ? hdr[..faultByteIndex] : [.. hdr, .. partialBody];
            }
            else
            {
                faultByteIndex = 8 + (faultOffsetSeed % faultPayloadLen); // mid-payload!
                faultSegment = faultKind == 0
                    ? [.. hdr, .. partialBody[..(faultByteIndex - 8)]]
                    : [.. hdr, .. partialBody];
            }
        }

        using var cts = new CancellationTokenSource();
        var inner = new FaultInjectingStream(chunkSize, asyncYield);
        inner.Load(primePacket, faultAtByte: int.MaxValue, faultAction: null);

        var stream = new TdsTlsHandshakeStream(inner, packetSize, leaveInnerOpen);
        try
        {
            // 1. Prime _readPayload with non-zero data and fully consume it.
            var readBuf = new byte[Math.Max(16, primeLen)];
            var primed = ReadExactBytes(stream, primeLen, readBuf, useAsyncRead);
            if (!primed.AsSpan().SequenceEqual(primePayload))
            {
                throw new InvalidOperationException("Failed to read priming PreLogin packet.");
            }

            // 2. Inject fault during second framed packet read.
            Action? faultAction = faultKind switch
            {
                1 => static () => throw new IOException("Injected TLS framing I/O fault."),
                2 => () => cts.Cancel(),
                _ => null,
            };

            // For cancellation fault we must use ReadAsync with cts.Token.
            var effectiveAsync = useAsyncRead || faultKind == 2;
            inner.Load(
                faultSegment,
                faultAtByte: faultKind is 1 or 2 ? faultByteIndex : int.MaxValue,
                faultAction: faultAction);

            var scratch = new byte[Math.Max(32, faultPayloadLen)];
            var faultThrown = false;
            try
            {
                _ = effectiveAsync
                    ? stream.ReadAsync(scratch.AsMemory(), cts.Token).AsTask().GetAwaiter().GetResult()
                    : stream.Read(scratch.AsSpan());
            }
            catch (EndOfStreamException) when (faultKind == 0)
            {
                faultThrown = true;
            }
            catch (IOException) when (faultKind == 1)
            {
                faultThrown = true;
            }
            catch (OperationCanceledException) when (faultKind == 2)
            {
                faultThrown = true;
            }
            catch (InvalidDataException) when (faultKind is 3 or 4 or 5)
            {
                faultThrown = true;
            }

            if (!faultThrown)
            {
                throw new InvalidOperationException($"Expected fault kind {faultKind} to throw, but Read succeeded.");
            }

            // 3. INVARIANT: Subsequent framed read on EOF MUST throw EndOfStreamException, NEVER return stale/zeroed bytes!
            inner.Load([], faultAtByte: int.MaxValue, faultAction: null);
            var eofThrown = false;
            try
            {
                var n = useAsyncRead
                    ? stream.ReadAsync(scratch.AsMemory(), CancellationToken.None).AsTask().GetAwaiter().GetResult()
                    : stream.Read(scratch.AsSpan());
                throw new InvalidOperationException(
                    $"STALE/ZEROED BYTES LEAK: Post-fault framed read returned {n} bytes on EOF!");
            }
            catch (EndOfStreamException)
            {
                eofThrown = true;
            }

            if (!eofThrown)
            {
                throw new InvalidOperationException("Post-fault framed EOF check failed.");
            }

            // 4. INVARIANT: Subsequent framed read with fresh packet MUST return ONLY the fresh bytes!
            var freshPacket = TdsPacketFramer.Frame(s_freshFramedMarker, TdsMessageType.PreLogin, 512);
            inner.Load(freshPacket, faultAtByte: int.MaxValue, faultAction: null);
            var freshRead = ReadExactBytes(stream, s_freshFramedMarker.Length, scratch, useAsyncRead);
            if (!freshRead.AsSpan().SequenceEqual(s_freshFramedMarker))
            {
                throw new InvalidOperationException(
                    "STALE/ZEROED BYTES LEAK: Post-fault framed read returned bytes other than fresh packet!");
            }

            // 5. Trigger a second mid-payload partial fault, then immediately SwitchToRaw() and verify raw read!
            var partialHdr = BuildRawPacketHeader(type: TdsMessageType.PreLogin, totalLen: 40);
            byte[] truncated = [.. partialHdr, 0x33, 0x44, 0x55, 0x66];
            inner.Load(truncated, faultAtByte: int.MaxValue, faultAction: null);
            var secondFaulted = false;
            try
            {
                _ = useAsyncRead
                    ? stream.ReadAsync(scratch.AsMemory(), CancellationToken.None).AsTask().GetAwaiter().GetResult()
                    : stream.Read(scratch.AsSpan());
            }
            catch (EndOfStreamException)
            {
                secondFaulted = true;
            }

            if (!secondFaulted)
            {
                throw new InvalidOperationException("Second truncated framed read did not throw EndOfStreamException.");
            }

            inner.Load(s_rawAfterFaultMarker, faultAtByte: int.MaxValue, faultAction: null);
            stream.SwitchToRaw();
            if (stream.RetainedReadBufferLength != 0)
            {
                throw new InvalidOperationException(
                    $"SwitchToRaw after failed framed read retained {stream.RetainedReadBufferLength} bytes.");
            }

            var rawRead = ReadAllRemainingBytes(stream, scratch, useAsyncRead, maxBytes: 64);
            if (!rawRead.AsSpan().SequenceEqual(s_rawAfterFaultMarker))
            {
                throw new InvalidOperationException(
                    "STALE/ZEROED BYTES LEAK: Post-fault SwitchToRaw read returned stale or zeroed bytes!");
            }
        }
        finally
        {
            DisposeAndAssertPostDisposeInvariants(stream, inner, leaveInnerOpen, disposeAsync);
            if (leaveInnerOpen)
            {
                inner.Dispose();
            }
        }
    }

    private static void RunTlsAdversarialRawWire(byte control, ReadOnlySpan<byte> data)
    {
        var cursor = new FuzzByteCursor(data);
        var leaveInnerOpen = (control & 0x08) != 0;
        var disposeAsync = (control & 0x10) != 0;
        var packetSize = PickPacketSize(ref cursor, allow32768: true);
        var chunkSize = s_chunkSizes[cursor.NextByte() & 0x07];
        var asyncYield = (cursor.NextByte() & 0x01) != 0;
        var opCount = 2 + (cursor.NextByte() % 12);

        var ops = new byte[opCount * 2];
        for (var i = 0; i < ops.Length; i++)
        {
            ops[i] = cursor.NextByte();
        }

        var wireBytes = cursor.Rest().ToArray();
        var inner = new TrackingChunkedStream(wireBytes, chunkSize, asyncYield);
        var stream = new TdsTlsHandshakeStream(inner, packetSize, leaveInnerOpen);
        var disposed = false;
        var disposedAsyncFirst = false;
        var readBuf = new byte[256];

        try
        {
            for (var i = 0; i < opCount; i++)
            {
                var op = ops[i * 2] % 10;
                var arg = ops[i * 2 + 1];
                var readLen = arg % (readBuf.Length + 1);
                var writeLen = Math.Min(wireBytes.Length, 1 + (arg % 64));

                if (disposed)
                {
                    AssertPostDisposeThrow(() => _ = stream.Read(readBuf.AsSpan(0, readLen)), "Read(Span)");
                    AssertPostDisposeThrow(() => stream.SwitchToRaw(), "SwitchToRaw");
                    continue;
                }

                try
                {
                    switch (op)
                    {
                        case 0:
                            _ = stream.Read(readBuf.AsSpan(0, readLen));
                            break;
                        case 1:
                            _ = stream.Read(readBuf, 0, readLen);
                            break;
                        case 2:
                            _ = stream.ReadAsync(readBuf.AsMemory(0, readLen), CancellationToken.None)
                                .AsTask().GetAwaiter().GetResult();
                            break;
                        case 3:
                            _ = stream.ReadAsync(readBuf.AsMemory(0, Math.Min(readLen, 1)), CancellationToken.None)
                                .AsTask().GetAwaiter().GetResult();
                            break;
                        case 4:
                            stream.Write(wireBytes.AsSpan(0, writeLen));
                            break;
                        case 5:
                            stream.Write(wireBytes, 0, writeLen);
                            break;
                        case 6:
                            stream.WriteAsync(wireBytes.AsMemory(0, writeLen), CancellationToken.None)
                                .AsTask().GetAwaiter().GetResult();
                            break;
                        case 7:
                            stream.Flush();
                            stream.FlushAsync(CancellationToken.None).GetAwaiter().GetResult();
                            break;
                        case 8:
                            stream.SwitchToRaw();
                            break;
                        default:
                            disposed = true;
                            disposedAsyncFirst = (arg & 1) != 0;
                            if (disposedAsyncFirst)
                            {
                                stream.DisposeAsync().AsTask().GetAwaiter().GetResult();
                            }
                            else
                            {
                                stream.Dispose();
                            }

                            break;
                    }
                }
                catch (InvalidDataException)
                {
                }
                catch (EndOfStreamException)
                {
                }
                catch (IOException)
                {
                }
            }
        }
        finally
        {
            if (!disposed)
            {
                disposedAsyncFirst = disposeAsync;
                DisposeAndAssertPostDisposeInvariants(stream, inner, leaveInnerOpen, disposeAsync);
            }
            else
            {
                AssertAlreadyDisposedInvariants(stream, inner, leaveInnerOpen, disposedAsyncFirst);
            }

            if (leaveInnerOpen)
            {
                inner.Dispose();
            }
        }
    }

    private static void DisposeAndAssertPostDisposeInvariants(
        TdsTlsHandshakeStream stream,
        ITrackingDisposeStream inner,
        bool leaveInnerOpen,
        bool disposeAsync)
    {
        if (disposeAsync)
        {
            stream.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
        else
        {
            stream.Dispose();
        }

        AssertAlreadyDisposedInvariants(stream, inner, leaveInnerOpen, disposeAsync);
    }

    private static void AssertAlreadyDisposedInvariants(
        TdsTlsHandshakeStream stream,
        ITrackingDisposeStream inner,
        bool leaveInnerOpen,
        bool disposedAsyncFirst)
    {
        // Idempotent repeated sync + async disposal.
        stream.Dispose();
        stream.DisposeAsync().AsTask().GetAwaiter().GetResult();

        if (stream.CanRead || stream.CanWrite)
        {
            throw new InvalidOperationException("Disposed TdsTlsHandshakeStream still reports CanRead or CanWrite.");
        }

        var expectedSync = (!leaveInnerOpen && !disposedAsyncFirst) ? 1 : 0;
        var expectedAsync = (!leaveInnerOpen && disposedAsyncFirst) ? 1 : 0;
        if (inner.DisposeCount != expectedSync || inner.DisposeAsyncCount != expectedAsync)
        {
            throw new InvalidOperationException(
                $"Inner stream dispose mismatch (leaveOpen={leaveInnerOpen}, asyncFirst={disposedAsyncFirst}): " +
                $"sync={inner.DisposeCount} (exp {expectedSync}), async={inner.DisposeAsyncCount} (exp {expectedAsync}).");
        }

        var buf = new byte[16];
        AssertPostDisposeThrow(() => _ = stream.Read(buf.AsSpan()), "Read(Span)");
        AssertPostDisposeThrow(() => _ = stream.Read(Span<byte>.Empty), "Read(Span.Empty)");
        AssertPostDisposeThrow(() => _ = stream.Read(buf, 0, buf.Length), "Read(byte[],full)");
        AssertPostDisposeThrow(() => _ = stream.Read(buf, 0, 0), "Read(byte[],0)");
        AssertPostDisposeThrow(
            () => _ = stream.ReadAsync(buf.AsMemory(), CancellationToken.None).AsTask().GetAwaiter().GetResult(),
            "ReadAsync(Memory)");
        AssertPostDisposeThrow(
            () => _ = stream.ReadAsync(Memory<byte>.Empty, CancellationToken.None).AsTask().GetAwaiter().GetResult(),
            "ReadAsync(Memory.Empty)");
        AssertPostDisposeThrow(
            () => _ = stream.ReadAsync(buf, 0, buf.Length, CancellationToken.None).GetAwaiter().GetResult(),
            "ReadAsync(byte[],full)");
        AssertPostDisposeThrow(
            () => _ = stream.ReadAsync(buf, 0, 0, CancellationToken.None).GetAwaiter().GetResult(),
            "ReadAsync(byte[],0)");
        AssertPostDisposeThrow(() => stream.Write(buf.AsSpan()), "Write(Span)");
        AssertPostDisposeThrow(() => stream.Write(ReadOnlySpan<byte>.Empty), "Write(Span.Empty)");
        AssertPostDisposeThrow(() => stream.Write(buf, 0, buf.Length), "Write(byte[])");
        AssertPostDisposeThrow(
            () => stream.WriteAsync(buf.AsMemory(), CancellationToken.None).AsTask().GetAwaiter().GetResult(),
            "WriteAsync(Memory)");
        AssertPostDisposeThrow(
            () => stream.WriteAsync(ReadOnlyMemory<byte>.Empty, CancellationToken.None).AsTask().GetAwaiter().GetResult(),
            "WriteAsync(Memory.Empty)");
        AssertPostDisposeThrow(
            () => stream.WriteAsync(buf, 0, buf.Length, CancellationToken.None).GetAwaiter().GetResult(),
            "WriteAsync(byte[],full)");
        AssertPostDisposeThrow(
            () => stream.WriteAsync(buf, 0, 0, CancellationToken.None).GetAwaiter().GetResult(),
            "WriteAsync(byte[],0)");
        AssertPostDisposeThrow(() => stream.Flush(), "Flush");
        AssertPostDisposeThrow(
            () => stream.FlushAsync(CancellationToken.None).GetAwaiter().GetResult(),
            "FlushAsync");
        AssertPostDisposeThrow(() => stream.SwitchToRaw(), "SwitchToRaw");
    }

    private static void AssertPostDisposeThrow(Action action, string operationName)
    {
        try
        {
            action();
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Post-dispose {operationName} threw {ex.GetType().Name} instead of ObjectDisposedException.",
                ex);
        }

        throw new InvalidOperationException(
            $"Post-dispose {operationName} succeeded instead of throwing ObjectDisposedException.");
    }

    private static byte[] BuildRawPacketHeader(byte type, ushort totalLen, byte status = 0x01, byte packetId = 1)
    {
        var hdr = new byte[8];
        hdr[0] = type;
        hdr[1] = status;
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(2), totalLen);
        hdr[6] = packetId;
        return hdr;
    }

    private static byte[] ReadExactBytes(Stream stream, int total, byte[] buf, bool useAsync)
    {
        var result = new byte[total];
        var filled = 0;
        while (filled < total)
        {
            var want = Math.Min(buf.Length, total - filled);
            var n = useAsync
                ? stream.ReadAsync(buf.AsMemory(0, want), CancellationToken.None).AsTask().GetAwaiter().GetResult()
                : stream.Read(buf.AsSpan(0, want));
            if (n <= 0)
            {
                throw new EndOfStreamException($"Unexpected EOF after {filled}/{total} bytes.");
            }

            buf.AsSpan(0, n).CopyTo(result.AsSpan(filled));
            filled += n;
        }

        return result;
    }

    private static byte[] ReadAllRemainingBytes(Stream stream, byte[] buf, bool useAsync, int maxBytes)
    {
        using var ms = new MemoryStream();
        while (ms.Length <= maxBytes)
        {
            var n = useAsync
                ? stream.ReadAsync(buf.AsMemory(), CancellationToken.None).AsTask().GetAwaiter().GetResult()
                : stream.Read(buf.AsSpan());
            if (n == 0)
            {
                break;
            }

            ms.Write(buf, 0, n);
        }

        return ms.ToArray();
    }

    // =========================================================================
    // MODE 1: TdsPacketWriter IValueTaskSource & TdsRequestWriter adversarial encoding
    // =========================================================================

    private static void RunMode1PacketWriterAndRequestWriter(byte control, ReadOnlySpan<byte> payload)
    {
        var subMode = (control >> 1) & 0x03;
        if (subMode == 0)
        {
            RunPacketWriterValueTaskSourceContract(control, payload);
        }
        else
        {
            RunRequestWriterAdversarial(control, payload);
        }
    }

    private static void RunPacketWriterValueTaskSourceContract(byte control, ReadOnlySpan<byte> data)
    {
        var cursor = new FuzzByteCursor(data);
        var skipFlush = (control & 0x08) != 0;
        var runConcurrentBurst = (control & 0x10) != 0;
        var packetSize = PickPacketSize(ref cursor, allow32768: false);
        var opCount = 2 + (cursor.NextByte() % 8);

        var stream = new StrictValueTaskSourceStream();
        var writer = new TdsPacketWriter(stream, packetSize, skipFlush: skipFlush);
        var currentPacketSize = packetSize;
        var rest = cursor.Rest();

        try
        {
            // Verify invalid PacketSize bounds reject cleanly.
            AssertThrowsArgOutOfRange(() => writer.PacketSize = 511);
            AssertThrowsArgOutOfRange(() => writer.PacketSize = 32768);

            for (var i = 0; i < opCount; i++)
            {
                var opByte = cursor.NextByte();
                var modeByte = cursor.NextByte();
                var lenByte = cursor.NextByte();

                // Configure WriteAsync/FlushAsync completion mode:
                // 0 = sync IValueTaskSource success (most important fast path!)
                // 1 = async IValueTaskSource success
                // 2 = sync IValueTaskSource fault (IOException)
                // 3 = async FlushAsync (with sync IValueTaskSource write)
                // 4 = faulted FlushAsync (with sync IValueTaskSource write)
                var writeMode = (WriteCompletionMode)(modeByte % 5);
                stream.ConfigureNext(writeMode);
                stream.ClearCaptured();

                var msgType = (opByte & 0x07) switch
                {
                    0 => TdsMessageType.SqlBatch,
                    1 => TdsMessageType.Rpc,
                    2 => TdsMessageType.PreLogin,
                    3 => TdsMessageType.Login7,
                    4 => TdsMessageType.FedAuthToken,
                    _ => TdsMessageType.Attention,
                };

                var opKind = (opByte >> 3) % 4;
                if (opKind == 3)
                {
                    // Dynamic PacketSize resize
                    var nextSize = 512 + (((lenByte << 8) | modeByte) % (32767 - 512 + 1));
                    writer.PacketSize = nextSize;
                    currentPacketSize = nextSize;
                    continue;
                }

                var expectFault = writeMode == WriteCompletionMode.SyncFault ||
                                  (writeMode == WriteCompletionMode.FaultedFlush && !skipFlush);

                byte[] expectedPayload;
                byte expectedType;

                try
                {
                    if (opKind == 0)
                    {
                        // WriteSinglePacketDirectAsync: frame with 8 reserved header bytes, length 8..currentPacketSize
                        var maxPayload = Math.Min(currentPacketSize - 8, 2048);
                        var payloadLen = lenByte % (maxPayload + 1);
                        var frame = new byte[8 + payloadLen];
                        FillDeterministic(frame.AsSpan(8), rest, i * 17 + lenByte);
                        expectedPayload = frame[8..];
                        expectedType = msgType;
                        writer.WriteSinglePacketDirectAsync(msgType, frame, CancellationToken.None)
                            .AsTask().GetAwaiter().GetResult();
                    }
                    else if (opKind == 1)
                    {
                        // WriteMessageAsync: empty, single-packet, or multi-packet!
                        var payloadLen = (lenByte & 0x80) != 0
                            ? Math.Min(currentPacketSize * 2 + 29, 10000)
                            : lenByte * 4;
                        expectedPayload = new byte[payloadLen];
                        FillDeterministic(expectedPayload, rest, i * 29 + lenByte);
                        expectedType = msgType;
                        writer.WriteMessageAsync(msgType, expectedPayload, CancellationToken.None)
                            .AsTask().GetAwaiter().GetResult();
                    }
                    else
                    {
                        // WriteAttentionAsync
                        expectedPayload = [];
                        expectedType = TdsMessageType.Attention;
                        writer.WriteAttentionAsync(CancellationToken.None)
                            .AsTask().GetAwaiter().GetResult();
                    }
                }
                catch (IOException) when (expectFault)
                {
                    stream.AssertAllValueTaskSourcesConsumedExactlyOnce();
                    continue;
                }

                if (expectFault)
                {
                    throw new InvalidOperationException($"Expected IOException for writeMode={writeMode}, but write succeeded.");
                }

                // STRICT INVARIANT 1: Every IValueTaskSource issued had GetResult(token) invoked EXACTLY ONCE!
                stream.AssertAllValueTaskSourcesConsumedExactlyOnce();

                // STRICT INVARIANT 2: Emitted TDS packet headers & lengths are valid and round-trip identically!
                var captured = stream.GetCapturedBytes();
                VerifyEmittedTdsMessage(captured, expectedType, expectedPayload, currentPacketSize);
            }

            // Concurrent write-lock contention + queued WriteWaiter cancellation
            if (runConcurrentBurst)
            {
                RunConcurrentPacketWriterBurstAsync(writer, stream, currentPacketSize)
                    .WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
                stream.AssertAllValueTaskSourcesConsumedExactlyOnce();
            }
        }
        finally
        {
            writer.Dispose();
            writer.Dispose(); // idempotent

            var dummyFrame = new byte[12];
            AssertPostDisposeThrow(
                () => writer.WriteSinglePacketDirectAsync(TdsMessageType.SqlBatch, dummyFrame, CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult(),
                "TdsPacketWriter.WriteSinglePacketDirectAsync");
            AssertPostDisposeThrow(
                () => writer.WriteMessageAsync(TdsMessageType.SqlBatch, ReadOnlyMemory<byte>.Empty, CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult(),
                "TdsPacketWriter.WriteMessageAsync");
            AssertPostDisposeThrow(
                () => writer.WriteAttentionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult(),
                "TdsPacketWriter.WriteAttentionAsync");

            stream.AssertAllValueTaskSourcesConsumedExactlyOnce();
            stream.Dispose();
        }
    }

    private static async Task RunConcurrentPacketWriterBurstAsync(
        TdsPacketWriter writer,
        StrictValueTaskSourceStream stream,
        int packetSize)
    {
        stream.ConfigureNext(WriteCompletionMode.SyncSuccess);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        stream.SetBlockingGate(gate.Task);

        // Task 0 acquires write lock and blocks inside WriteAsync.
        var frame0 = new byte[16];
        var t0 = writer.WriteSinglePacketDirectAsync(TdsMessageType.SqlBatch, frame0, CancellationToken.None).AsTask();

        // Task 1 queues on AcquireWriteLockSlowAsync with a cancellable token, then we cancel it!
        using var cancelCts = new CancellationTokenSource();
        var t1 = writer.WriteMessageAsync(TdsMessageType.Rpc, new byte[24], cancelCts.Token).AsTask();

        // Task 2 queues behind Task 1 and should succeed once gate releases.
        var t2 = writer.WriteAttentionAsync(CancellationToken.None).AsTask();

        // Task 3 queues a direct single packet behind Task 2.
        var frame3 = new byte[Math.Min(packetSize, 32)];
        var t3 = writer.WriteSinglePacketDirectAsync(TdsMessageType.SqlBatch, frame3, CancellationToken.None).AsTask();

        await Task.Yield();
        await cancelCts.CancelAsync().ConfigureAwait(false);
        stream.ClearBlockingGate();
        gate.TrySetResult();

        await t0.ConfigureAwait(false);
        try
        {
            await t1.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        await t2.ConfigureAwait(false);
        await t3.ConfigureAwait(false);
    }

    private static void RunRequestWriterAdversarial(byte control, ReadOnlySpan<byte> data)
    {
        var cursor = new FuzzByteCursor(data);
        var flags = cursor.NextByte();
        var paramCountByte = cursor.NextByte();
        var nameMode = cursor.NextByte() % 5; // 0=null, 1=ExtractParameterNames, 2=direct weird Unicode, 3=duplicates/missing-@, 4=extra-length array
        var packetSize = PickPacketSize(ref cursor, allow32768: false);
        var txDesc = ((long)cursor.NextInt32() << 32) | (uint)cursor.NextInt32();

        // Parameter counts: cover 0, 1..16, and > 64 (up to 128) to stress s_paramNameBVarChars (>64) & ArrayPool definitions!
        int paramCount;
        if ((control & 0x08) != 0)
        {
            paramCount = 65 + (paramCountByte % 64); // 65..128
        }
        else if ((control & 0x10) != 0)
        {
            paramCount = 0;
        }
        else
        {
            paramCount = 1 + (paramCountByte % 16); // 1..16
        }

        var sqlLen = cursor.NextByte() % 96;
        var sqlSlice = cursor.NextSlice(sqlLen);
        var sql = sqlSlice.Length > 0 ? Encoding.UTF8.GetString(sqlSlice) : "SELECT @P1";

        List<JsonDocument> ownedDocs = [];
        try
        {
            var values = new SqlValue[paramCount];
            var rawNames = new string[paramCount];
            for (var i = 0; i < paramCount; i++)
            {
                var kindByte = cursor.NextByte();
                var argByte = cursor.NextByte();
                values[i] = BuildFuzzSqlValue(kindByte, argByte, ref cursor, ownedDocs, allowPlp: i < 2);
                rawNames[i] = BuildFuzzParameterName(nameMode, i, kindByte, argByte, ref cursor);
            }

            var parameters = paramCount == 0
                ? SqlParameters.Empty
                : SqlParameters.FromOwned(values);

            // Resolve parameterNames according to nameMode
            string[]? parameterNames = null;
            var namesSafeForDefinitionsMatch = true;
            switch (nameMode)
            {
                case 0:
                    parameterNames = null;
                    break;
                case 1:
                {
                    var adoParams = new MsSqlDbParameterCollection();
                    for (var i = 0; i < paramCount; i++)
                    {
                        adoParams.Add(new MsSqlDbParameter { ParameterName = rawNames[i], Value = i });
                    }

                    try
                    {
                        parameterNames = s_extractParamNames(adoParams, paramCount);
                    }
                    catch (ArgumentException)
                    {
                        parameterNames = null;
                    }

                    break;
                }
                case 2:
                case 3:
                    parameterNames = paramCount == 0 ? null : rawNames;
                    namesSafeForDefinitionsMatch = !ContainsSpaceOrComma(parameterNames);
                    break;
                default:
                {
                    // Extra parameter names (Length > parameters.Count)
                    var extra = new string[paramCount + 3];
                    for (var i = 0; i < paramCount; i++)
                    {
                        extra[i] = rawNames[i];
                    }

                    extra[paramCount] = "@extra1";
                    extra[paramCount + 1] = "@extra2";
                    extra[paramCount + 2] = "@extra3";
                    parameterNames = extra;
                    namesSafeForDefinitionsMatch = !ContainsSpaceOrComma(parameterNames);
                    break;
                }
            }

            // 1. BuildDefinitions & DefinitionsMatch self-consistency
            var definitions = TdsRequestWriter.BuildDefinitions(parameters, parameterNames);
            if (namesSafeForDefinitionsMatch &&
                !TdsRequestWriter.DefinitionsMatch(definitions, parameters, parameterNames))
            {
                throw new InvalidOperationException(
                    $"TdsRequestWriter.DefinitionsMatch returned false for its own BuildDefinitions (count={paramCount}, nameMode={nameMode}).");
            }

            // All-NULL parameter set of same count must also match definitions (NULL matches any declared type).
            if (paramCount > 0 && namesSafeForDefinitionsMatch)
            {
                var allNulls = new SqlValue[paramCount];
                Array.Fill(allNulls, SqlValue.Null);
                var nullParams = SqlParameters.FromOwned(allNulls);
                if (!TdsRequestWriter.DefinitionsMatch(definitions, nullParams, parameterNames))
                {
                    throw new InvalidOperationException(
                        "TdsRequestWriter.DefinitionsMatch returned false for all-NULL parameters against own definitions.");
                }
            }

            // Mismatched counts between definitions and parameters (as happens on prepared handle reuse with wrong param count!)
            var mismatchDefs = BuildMismatchDefinitions(flags, paramCount);
            _ = TdsRequestWriter.DefinitionsMatch(mismatchDefs, parameters, parameterNames);
            _ = TdsRequestWriter.DefinitionsMatch(sql, parameters, parameterNames);

            // 2. Build all TDS request payloads & verify framing through TdsPacketWriter + TdsPacketReader!
            var sqlBatchPayload = TdsRequestWriter.BuildSqlBatch(sql, txDesc);
            VerifyAllHeaders(sqlBatchPayload.Span, txDesc, isRpc: false, expectedProcId: 0);

            var execSqlPayload = TdsRequestWriter.BuildExecuteSql(sql, parameters, txDesc, parameterNames);
            VerifyAllHeaders(execSqlPayload.Span, txDesc, isRpc: true, expectedProcId: TdsProcedureId.ExecuteSql);

            var prepExecPayload = TdsRequestWriter.BuildPrepareExecute(sql, definitions, parameters, txDesc, parameterNames);
            VerifyAllHeaders(prepExecPayload.Span, txDesc, isRpc: true, expectedProcId: TdsProcedureId.PrepExec);

            var execHandlePayload = TdsRequestWriter.BuildExecute(
                handle: 77,
                parameters,
                txDesc,
                parameterNames,
                definitions: (flags & 0x20) != 0 ? mismatchDefs : definitions);
            VerifyAllHeaders(execHandlePayload.Span, txDesc, isRpc: true, expectedProcId: TdsProcedureId.Execute);

            var unprepPayload = TdsRequestWriter.BuildUnprepare(77, txDesc);
            VerifyAllHeaders(unprepPayload.Span, txDesc, isRpc: true, expectedProcId: TdsProcedureId.Unprepare);

            // 3. Frame emitted requests through TdsPacketWriter over StrictValueTaskSourceStream and parse back!
            using var vtStream = new StrictValueTaskSourceStream();
            using var pktWriter = new TdsPacketWriter(vtStream, packetSize, skipFlush: (flags & 0x40) != 0);

            FrameAndVerifyRequest(pktWriter, vtStream, TdsMessageType.SqlBatch, sqlBatchPayload, packetSize);
            FrameAndVerifyRequest(pktWriter, vtStream, TdsMessageType.Rpc, execSqlPayload, packetSize);
            FrameAndVerifyRequest(pktWriter, vtStream, TdsMessageType.Rpc, prepExecPayload, packetSize);
            FrameAndVerifyRequest(pktWriter, vtStream, TdsMessageType.Rpc, execHandlePayload, packetSize);
            FrameAndVerifyRequest(pktWriter, vtStream, TdsMessageType.Rpc, unprepPayload, packetSize);

            // 4. Verify explicit out-of-range numeric (> 38 digits) and TimeSpan (< 0 or >= 1 day) checks!
            if ((flags & 0x80) != 0)
            {
                VerifyExpectedNumericAndTimeBounds(txDesc);
            }
        }
        finally
        {
            foreach (var doc in ownedDocs)
            {
                doc.Dispose();
            }
        }
    }

    private static SqlValue BuildFuzzSqlValue(
        byte kindByte,
        byte argByte,
        ref FuzzByteCursor cursor,
        List<JsonDocument> ownedDocs,
        bool allowPlp)
    {
        switch (kindByte % 25)
        {
            case 0:
                return SqlValue.Null;
            case 1:
                return (argByte & 1) != 0;
            case 2:
                return SqlValue.From(argByte);
            case 3:
                return SqlValue.From((sbyte)argByte);
            case 4:
                return (short)((argByte << 8) | cursor.NextByte());
            case 5:
                return cursor.NextInt32();
            case 6:
                return ((long)cursor.NextInt32() << 32) | (uint)cursor.NextInt32();
            case 7:
                return (argByte & 0x03) switch
                {
                    0 => float.NaN,
                    1 => float.PositiveInfinity,
                    2 => float.MinValue,
                    _ => BitConverter.Int32BitsToSingle(cursor.NextInt32()),
                };
            case 8:
                return (argByte & 0x03) switch
                {
                    0 => double.NegativeInfinity,
                    1 => double.NaN,
                    2 => double.MaxValue,
                    _ => BitConverter.Int64BitsToDouble(((long)cursor.NextInt32() << 32) | (uint)cursor.NextInt32()),
                };
            case 9:
                return (argByte & 0x07) switch
                {
                    0 => decimal.MinValue,
                    1 => decimal.MaxValue,
                    2 => decimal.Zero,
                    3 => -0.0m,
                    4 => 0.0000000000000000000000000001m,
                    5 => -79228162514264337593543950335m,
                    _ => new decimal(
                        cursor.NextInt32(),
                        cursor.NextInt32(),
                        cursor.NextInt32(),
                        isNegative: (argByte & 0x08) != 0,
                        scale: (byte)(cursor.NextByte() % 29)),
                };
            case 10:
            {
                // Short or PLP string (> 4000 chars => > 8000 UTF-16 bytes) including surrogates!
                if (allowPlp && (argByte & 0x01) != 0)
                {
                    var len = 4001 + (argByte % 300);
                    var chars = new char[len];
                    var fill = (argByte & 0x02) != 0 ? '\uD800' : ((argByte & 0x04) != 0 ? 'é' : 'X');
                    Array.Fill(chars, fill);
                    if ((argByte & 0x08) != 0 && len >= 4)
                    {
                        chars[0] = '\uD83D';
                        chars[1] = '\uDE00';
                        chars[^1] = '\uDFFF';
                    }

                    return new string(chars);
                }

                var raw = cursor.NextSlice(argByte % 32);
                if ((argByte & 0x40) != 0)
                {
                    return "lone\uD800mid\uDFFFend";
                }

                return Encoding.UTF8.GetString(raw);
            }
            case 11:
            {
                // Short or PLP byte[] (> 8000 bytes)
                if (allowPlp && (argByte & 0x01) != 0)
                {
                    var big = new byte[8001 + (argByte % 512)];
                    Array.Fill(big, argByte);
                    return big;
                }

                return cursor.NextSlice(argByte % 48).ToArray();
            }
            case 12:
            {
                // ReadOnlyMemory<byte> (short or PLP > 8000 bytes)
                if (allowPlp && (argByte & 0x01) != 0)
                {
                    var big = new byte[8001 + (argByte % 256)];
                    Array.Fill(big, (byte)(argByte ^ 0x55));
                    return new ReadOnlyMemory<byte>(big);
                }

                return new ReadOnlyMemory<byte>(cursor.NextSlice(argByte % 32).ToArray());
            }
            case 13:
            {
                Span<byte> g = stackalloc byte[16];
                for (var j = 0; j < 16; j++)
                {
                    g[j] = cursor.NextByte();
                }

                return new Guid(g);
            }
            case 14:
                return (argByte & 0x03) switch
                {
                    0 => DateOnly.MinValue,
                    1 => DateOnly.MaxValue,
                    _ => DateOnly.FromDayNumber(Math.Abs(cursor.NextInt32()) % (DateOnly.MaxValue.DayNumber + 1)),
                };
            case 15:
                return (argByte & 0x03) switch
                {
                    0 => TimeOnly.MinValue,
                    1 => TimeOnly.MaxValue,
                    _ => new TimeOnly(
                        Math.Abs(((long)cursor.NextInt32() << 32) | (uint)cursor.NextInt32()) % TimeSpan.TicksPerDay),
                };
            case 16:
            {
                var kind = (DateTimeKind)(argByte % 3);
                return ((argByte >> 2) % 4) switch
                {
                    0 => DateTime.MinValue,
                    1 => DateTime.MaxValue,
                    2 => new DateTime(1753, 1, 1, 0, 0, 0, kind),
                    _ => new DateTime(
                        (long)((ulong)(((long)cursor.NextInt32() << 32) | (uint)cursor.NextInt32()) %
                               ((ulong)DateTime.MaxValue.Ticks + 1UL)),
                        kind),
                };
            }
            case 17:
            {
                var offsetMin = (argByte % 29 - 14) * 60; // -14h .. +14h
                var offset = TimeSpan.FromMinutes(offsetMin);
                return ((argByte >> 5) % 4) switch
                {
                    0 => DateTimeOffset.MinValue,
                    1 => DateTimeOffset.MaxValue,
                    2 => new DateTimeOffset(new DateTime(9999, 12, 31, 23, 59, 59, DateTimeKind.Utc), TimeSpan.Zero),
                    _ => CreateSafeDateTimeOffset(cursor.NextInt32(), cursor.NextInt32(), offset),
                };
            }
            case 18:
            {
                // Valid-range Int128 (up to 38 digits)
                var v = (argByte & 0x07) switch
                {
                    0 => (Int128)0,
                    1 => (Int128)(-1),
                    2 => (Int128)s_maxNumericMagnitude,
                    3 => -(Int128)s_maxNumericMagnitude,
                    4 => (Int128)long.MinValue,
                    5 => (Int128)long.MaxValue,
                    _ => BuildSafeInt128(cursor.NextInt32(), cursor.NextInt32(), (argByte & 0x08) != 0),
                };
                return SqlValue.From(v);
            }
            case 19:
            {
                // Valid-range UInt128 (up to 38 digits)
                UInt128 v = (argByte & 0x03) switch
                {
                    0 => UInt128.Zero,
                    1 => s_maxNumericMagnitude,
                    2 => (UInt128)ulong.MaxValue,
                    _ => new UInt128((ulong)(uint)cursor.NextInt32(), (ulong)(uint)cursor.NextInt32()) % (s_maxNumericMagnitude + 1),
                };
                return SqlValue.From(v);
            }
            case 20:
            {
                // Valid-range BigInteger (up to 38 digits)
                var bi = (argByte & 0x03) switch
                {
                    0 => BigInteger.Zero,
                    1 => BigInteger.Parse("99999999999999999999999999999999999999", CultureInfo.InvariantCulture),
                    2 => BigInteger.Parse("-99999999999999999999999999999999999999", CultureInfo.InvariantCulture),
                    _ => new BigInteger(cursor.NextInt32()) * 1_000_000_000L,
                };
                return SqlValue.From(bi);
            }
            case 21:
            {
                // JsonDocument (compact or > 4000 chars PLP!)
                var json = BuildValidJsonText(argByte, allowLarge: allowPlp && (argByte & 0x01) != 0, ref cursor);
                var doc = JsonDocument.Parse(json);
                ownedDocs.Add(doc);
                return doc;
            }
            case 22:
            {
                // JsonElement (detached Clone or backed by tracked JsonDocument)
                var json = BuildValidJsonText(argByte, allowLarge: allowPlp && (argByte & 0x01) != 0, ref cursor);
                var doc = JsonDocument.Parse(json);
                ownedDocs.Add(doc);
                return (argByte & 0x02) != 0 ? doc.RootElement.Clone() : doc.RootElement;
            }
            case 23:
            {
                var ticks = Math.Abs(((long)cursor.NextInt32() << 32) | (uint)cursor.NextInt32()) % TimeSpan.TicksPerDay;
                return SqlValue.From(TimeSpan.FromTicks(ticks));
            }
            default:
                return (argByte & 0x03) switch
                {
                    0 => SqlValue.From((Half)1.25f),
                    1 => SqlValue.From(IPAddress.IPv6Loopback),
                    2 => SqlValue.From(new PhysicalAddress([1, 2, 3, 4, 5, 6])),
                    _ => SqlValue.From(new BitArray([argByte, (byte)~argByte])),
                };
        }
    }

    private static DateTimeOffset CreateSafeDateTimeOffset(int hi, int lo, TimeSpan offset)
    {
        var utcTicks = (long)((ulong)(((long)hi << 32) | (uint)lo) % ((ulong)DateTime.MaxValue.Ticks + 1UL));
        var localTicks = utcTicks + offset.Ticks;
        if (localTicks < DateTime.MinValue.Ticks)
        {
            localTicks = DateTime.MinValue.Ticks + Math.Abs(offset.Ticks);
        }
        else if (localTicks > DateTime.MaxValue.Ticks)
        {
            localTicks = DateTime.MaxValue.Ticks - Math.Abs(offset.Ticks);
        }

        return new DateTimeOffset(localTicks, offset);
    }

    private static Int128 BuildSafeInt128(int a, int b, bool neg)
    {
        var raw = new UInt128((ulong)(uint)a, (ulong)(uint)b) % (s_maxNumericMagnitude + 1);
        var val = (Int128)raw;
        return neg ? -val : val;
    }

    private static string BuildValidJsonText(byte argByte, bool allowLarge, ref FuzzByteCursor cursor)
    {
        if (allowLarge)
        {
            return "{\"blob\":\"" + new string('j', 4100 + (argByte % 200)) + "\"}";
        }

        return ((argByte >> 2) % 5) switch
        {
            0 => "{}",
            1 => "null",
            2 => "[1,true,false,\"text\",{\"nested\":123.45}]",
            3 => "\"unicode-\\u03B1\\u03B2\\u03B3\"",
            _ => "{\"k\":" + (cursor.NextByte() - 128).ToString(CultureInfo.InvariantCulture) + "}",
        };
    }

    private static string BuildFuzzParameterName(
        int nameMode,
        int index,
        byte kindByte,
        byte argByte,
        ref FuzzByteCursor cursor)
    {
        if (nameMode == 1)
        {
            // Feed diverse raw names into ExtractParameterNames (including invalid ones that throw ArgumentException).
            return (argByte % 9) switch
            {
                0 => "@p" + index.ToString(CultureInfo.InvariantCulture),
                1 => "no_at_" + index.ToString(CultureInfo.InvariantCulture), // missing @ prefix
                2 => "@dup", // duplicate
                3 => "@αβγ_" + index.ToString(CultureInfo.InvariantCulture), // Unicode letters
                4 => "@日本語" + index.ToString(CultureInfo.InvariantCulture),
                5 => "  @trimmed_#$  ",
                6 => "", // empty -> unnamed slot mixed with named
                7 => "@@doubleAt",
                _ => Encoding.UTF8.GetString(cursor.NextSlice(1 + (kindByte % 24))),
            };
        }

        if (nameMode == 2)
        {
            // Direct weird Unicode names (length <= 128)
            return (argByte % 8) switch
            {
                0 => "@αβγ" + index.ToString(CultureInfo.InvariantCulture),
                1 => "@日本語" + index.ToString(CultureInfo.InvariantCulture),
                2 => "@\uD83D\uDE00_" + index.ToString(CultureInfo.InvariantCulture), // surrogate pair
                3 => "@\uD800" + index.ToString(CultureInfo.InvariantCulture), // lone surrogate
                4 => "missingAt" + index.ToString(CultureInfo.InvariantCulture), // no @ prefix
                5 => "@_#$@" + new string('z', Math.Min(120, 1 + (kindByte % 120))),
                6 => "@nul\0char",
                _ => "@p_" + index.ToString(CultureInfo.InvariantCulture),
            };
        }

        // nameMode 3 or 4: duplicates + missing @ + edge prefixes
        return (argByte % 5) switch
        {
            0 => "@dup",
            1 => "dup_no_at",
            2 => "@P" + (index + 1).ToString(CultureInfo.InvariantCulture),
            3 => "@@x",
            _ => "@n" + index.ToString(CultureInfo.InvariantCulture),
        };
    }

    private static bool ContainsSpaceOrComma(string[]? names)
    {
        if (names is null)
        {
            return false;
        }

        foreach (var n in names)
        {
            if (n.Contains(' ', StringComparison.Ordinal) || n.Contains(',', StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string BuildMismatchDefinitions(byte flags, int paramCount)
    {
        return (flags & 0x07) switch
        {
            0 => "",
            1 => "@P1 varbinary(8000)",
            2 => "@P1 varbinary(max),@P2 numeric(38,2)",
            3 => "@P1 int,@P2 varbinary(8000),@P3 varbinary(max),@P4 nvarchar(4000)",
            4 => "@dup varbinary(max),@dup varbinary(8000)",
            _ => TdsRequestWriter.BuildDefinitions(
                SqlParameters.Create(
                    new byte[16],
                    new byte[8001],
                    paramCount)),
        };
    }

    private static void VerifyAllHeaders(
        ReadOnlySpan<byte> payload,
        long expectedTxDesc,
        bool isRpc,
        ushort expectedProcId)
    {
        var minLen = isRpc ? 28 : 22;
        if (payload.Length < minLen)
        {
            throw new InvalidOperationException($"Emitted TDS request payload too short: {payload.Length} < {minLen}.");
        }

        var totalHdrLen = BinaryPrimitives.ReadInt32LittleEndian(payload);
        var txHdrLen = BinaryPrimitives.ReadInt32LittleEndian(payload[4..]);
        var txHdrType = BinaryPrimitives.ReadUInt16LittleEndian(payload[8..]);
        var txDesc = BinaryPrimitives.ReadInt64LittleEndian(payload[10..]);
        var outstanding = BinaryPrimitives.ReadInt32LittleEndian(payload[18..]);

        if (totalHdrLen != 22 || txHdrLen != 18 || txHdrType != 2 || txDesc != expectedTxDesc || outstanding != 1)
        {
            throw new InvalidOperationException("Invalid TDS ALL_HEADERS emitted by TdsRequestWriter.");
        }

        if (isRpc)
        {
            var procLen = BinaryPrimitives.ReadUInt16LittleEndian(payload[22..]);
            var procId = BinaryPrimitives.ReadUInt16LittleEndian(payload[24..]);
            var optFlags = BinaryPrimitives.ReadUInt16LittleEndian(payload[26..]);
            if (procLen != ushort.MaxValue || procId != expectedProcId || optFlags != 0)
            {
                throw new InvalidOperationException(
                    $"Invalid RPC header: procLen=0x{procLen:X4}, procId={procId} (exp {expectedProcId}), flags=0x{optFlags:X4}.");
            }
        }
    }

    private static void FrameAndVerifyRequest(
        TdsPacketWriter writer,
        StrictValueTaskSourceStream stream,
        byte messageType,
        ReadOnlyMemory<byte> payload,
        int packetSize)
    {
        stream.ConfigureNext(WriteCompletionMode.SyncSuccess);
        stream.ClearCaptured();

        if (payload.Length + 8 <= packetSize)
        {
            var directFrame = new byte[8 + payload.Length];
            payload.Span.CopyTo(directFrame.AsSpan(8));
            writer.WriteSinglePacketDirectAsync(messageType, directFrame, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
        }
        else
        {
            writer.WriteMessageAsync(messageType, payload, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
        }

        stream.AssertAllValueTaskSourcesConsumedExactlyOnce();
        var captured = stream.GetCapturedBytes();
        VerifyEmittedTdsMessage(captured, messageType, payload.Span, packetSize);
    }

    private static void VerifyEmittedTdsMessage(
        byte[] captured,
        byte expectedType,
        ReadOnlySpan<byte> expectedPayload,
        int packetSize)
    {
        if (captured.Length < 8)
        {
            throw new InvalidOperationException($"Emitted TDS frame shorter than 8 bytes ({captured.Length}).");
        }

        // 1. Independently validate every packet header & length.
        var offset = 0;
        var reassembledLen = 0;
        byte expectedPacketId = 1;
        var sawFinal = false;
        while (offset < captured.Length)
        {
            if (sawFinal)
            {
                throw new InvalidOperationException("Extra bytes emitted after TDS END_OF_MESSAGE packet.");
            }

            if (offset + 8 > captured.Length)
            {
                throw new InvalidOperationException("Truncated TDS packet header in emitted frame.");
            }

            var hdr = captured.AsSpan(offset, 8);
            if (hdr[0] != expectedType)
            {
                throw new InvalidOperationException($"Expected TDS type 0x{expectedType:X2}, got 0x{hdr[0]:X2}.");
            }

            var pktLen = BinaryPrimitives.ReadUInt16BigEndian(hdr[2..]);
            if (pktLen < 8 || pktLen > packetSize || offset + pktLen > captured.Length)
            {
                throw new InvalidOperationException(
                    $"Invalid TDS packet length {pktLen} (packetSize={packetSize}, captured={captured.Length}).");
            }

            if (hdr[6] != expectedPacketId)
            {
                throw new InvalidOperationException($"Expected TDS packetId {expectedPacketId}, got {hdr[6]}.");
            }

            expectedPacketId++;
            var status = hdr[1];
            if (status != 0x00 && status != 0x01)
            {
                throw new InvalidOperationException($"Unexpected TDS status byte 0x{status:X2}.");
            }

            sawFinal = status == 0x01;
            reassembledLen += pktLen - 8;
            offset += pktLen;
        }

        if (!sawFinal || reassembledLen != expectedPayload.Length)
        {
            throw new InvalidOperationException(
                $"TDS framing mismatch: sawFinal={sawFinal}, reassembledLen={reassembledLen}, expected={expectedPayload.Length}.");
        }

        // 2. Round-trip parse with TdsPacketReader and compare payload byte-for-byte.
        using var ms = new MemoryStream(captured, writable: false);
        var reader = new TdsPacketReader(ms);
        var msg = reader.ReadMessageAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
        if (msg.Type != expectedType || !msg.Payload.Span.SequenceEqual(expectedPayload))
        {
            throw new InvalidOperationException("TdsPacketReader reassembled payload did not match original request.");
        }

        if (ms.Position != captured.Length)
        {
            throw new InvalidOperationException("TdsPacketReader left unread trailing bytes.");
        }
    }

    private static void VerifyExpectedNumericAndTimeBounds(long txDesc)
    {
        SqlValue[] overflowValues =
        [
            SqlValue.From(Int128.MinValue),
            SqlValue.From(Int128.MaxValue),
            SqlValue.From(UInt128.MaxValue),
            SqlValue.From(s_maxNumericMagnitude + 1),
            SqlValue.From(BigInteger.Pow(10, 38)),
        ];

        foreach (var v in overflowValues)
        {
            var threwExpected = false;
            try
            {
                _ = TdsRequestWriter.BuildExecuteSql("SELECT @P1", SqlParameters.Create(v), txDesc);
            }
            catch (OverflowException ex) when (ex.Message.Contains("38 digits", StringComparison.Ordinal))
            {
                threwExpected = true;
            }

            if (!threwExpected)
            {
                throw new InvalidOperationException("Expected OverflowException('38 digits') for >38-digit numeric.");
            }
        }

        TimeSpan[] badTimes = [TimeSpan.FromTicks(-1), TimeSpan.FromDays(1), TimeSpan.MaxValue, TimeSpan.MinValue];
        foreach (var t in badTimes)
        {
            AssertThrowsArgOutOfRange(
                () => _ = TdsRequestWriter.BuildExecuteSql("SELECT @P1", SqlParameters.Create(SqlValue.From(t)), txDesc));
        }
    }

    private static void AssertThrowsArgOutOfRange(Action action)
    {
        try
        {
            action();
        }
        catch (ArgumentOutOfRangeException)
        {
            return;
        }

        throw new InvalidOperationException("Expected ArgumentOutOfRangeException.");
    }

    private static void FillDeterministic(Span<byte> dest, ReadOnlySpan<byte> source, int seed)
    {
        for (var i = 0; i < dest.Length; i++)
        {
            dest[i] = source.Length > 0
                ? (byte)(source[(seed + i) % source.Length] ^ (byte)(i * 13 + seed))
                : (byte)((i * 29 + seed + 1) & 0xFF);
        }
    }

    // =========================================================================
    // Helper streams & IValueTaskSource tracker
    // =========================================================================

    private interface ITrackingDisposeStream
    {
        int DisposeCount { get; }
        int DisposeAsyncCount { get; }
    }

    private sealed class TrackingChunkedStream : Stream, ITrackingDisposeStream
    {
        private readonly byte[] _data;
        private readonly int _chunkSize;
        private readonly bool _asyncYield;
        private int _position;
        private int _disposeCount;
        private int _disposeAsyncCount;
        private bool _disposed;

        internal TrackingChunkedStream(byte[] data, int chunkSize, bool asyncYield)
        {
            _data = data;
            _chunkSize = chunkSize <= 0 ? int.MaxValue : chunkSize;
            _asyncYield = asyncYield;
        }

        public int DisposeCount => Volatile.Read(ref _disposeCount);

        public int DisposeAsyncCount => Volatile.Read(ref _disposeAsyncCount);

        public override bool CanRead => !_disposed;

        public override bool CanSeek => false;

        public override bool CanWrite => !_disposed;

        public override long Length => _data.Length;

        public override long Position
        {
            get => _position;
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            var remaining = _data.Length - _position;
            if (remaining <= 0 || buffer.IsEmpty)
            {
                return 0;
            }

            var toCopy = Math.Min(Math.Min(remaining, buffer.Length), _chunkSize);
            _data.AsSpan(_position, toCopy).CopyTo(buffer);
            _position += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled<int>(cancellationToken);
            }

            if (!_asyncYield)
            {
                return new ValueTask<int>(Read(buffer.Span));
            }

            return ReadYieldAsync(buffer, cancellationToken);
        }

        private async ValueTask<int> ReadYieldAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            return Read(buffer.Span);
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.CompletedTask;

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _disposed = true;
                Interlocked.Increment(ref _disposeCount);
            }

            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync()
        {
            _disposed = true;
            Interlocked.Increment(ref _disposeAsyncCount);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FaultInjectingStream : Stream, ITrackingDisposeStream
    {
        private readonly int _chunkSize;
        private readonly bool _asyncYield;
        private byte[] _data = [];
        private int _position;
        private int _faultAtByte = int.MaxValue;
        private Action? _faultAction;
        private bool _faultFired;
        private int _disposeCount;
        private int _disposeAsyncCount;
        private bool _disposed;

        internal FaultInjectingStream(int chunkSize, bool asyncYield)
        {
            _chunkSize = chunkSize <= 0 ? int.MaxValue : chunkSize;
            _asyncYield = asyncYield;
        }

        public int DisposeCount => Volatile.Read(ref _disposeCount);

        public int DisposeAsyncCount => Volatile.Read(ref _disposeAsyncCount);

        internal void Load(byte[] data, int faultAtByte, Action? faultAction)
        {
            _data = data;
            _position = 0;
            _faultAtByte = faultAtByte;
            _faultAction = faultAction;
            _faultFired = false;
        }

        public override bool CanRead => !_disposed;

        public override bool CanSeek => false;

        public override bool CanWrite => !_disposed;

        public override long Length => _data.Length;

        public override long Position
        {
            get => _position;
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_faultAction is not null && !_faultFired && _position >= _faultAtByte)
            {
                _faultFired = true;
                _faultAction();
            }

            var remaining = _data.Length - _position;
            if (remaining <= 0 || buffer.IsEmpty)
            {
                return 0;
            }

            var maxBeforeFault = (_faultAction is not null && !_faultFired && _faultAtByte > _position)
                ? _faultAtByte - _position
                : int.MaxValue;
            var toCopy = Math.Min(Math.Min(remaining, buffer.Length), Math.Min(_chunkSize, maxBeforeFault));
            if (toCopy <= 0)
            {
                _faultFired = true;
                _faultAction!();
                return 0;
            }

            _data.AsSpan(_position, toCopy).CopyTo(buffer);
            _position += toCopy;
            return toCopy;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled<int>(cancellationToken);
            }

            if (_asyncYield)
            {
                return ReadYieldAsync(buffer, cancellationToken);
            }

            var n = Read(buffer.Span);
            cancellationToken.ThrowIfCancellationRequested();
            return new ValueTask<int>(n);
        }

        private async ValueTask<int> ReadYieldAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            var n = Read(buffer.Span);
            cancellationToken.ThrowIfCancellationRequested();
            return n;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _disposed = true;
                Interlocked.Increment(ref _disposeCount);
            }

            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync()
        {
            _disposed = true;
            Interlocked.Increment(ref _disposeAsyncCount);
            return ValueTask.CompletedTask;
        }
    }

    private enum WriteCompletionMode
    {
        SyncSuccess = 0,
        AsyncSuccess = 1,
        SyncFault = 2,
        AsyncFlush = 3,
        FaultedFlush = 4,
    }

    /// <summary>
    /// Custom Stream returning tracked <see cref="IValueTaskSource"/> instances from WriteAsync,
    /// asserting EVERY issued ValueTask has GetResult(token) invoked EXACTLY ONCE.
    /// </summary>
    private sealed class StrictValueTaskSourceStream : Stream
    {
        private readonly ConcurrentQueue<TrackedValueTaskSource> _sources = new();
        private readonly object _captureGate = new();
        private readonly MemoryStream _captured = new();
        private WriteCompletionMode _mode = WriteCompletionMode.SyncSuccess;
        private Task? _blockingGate;

        internal void ConfigureNext(WriteCompletionMode mode) => _mode = mode;

        internal void SetBlockingGate(Task gate) => Volatile.Write(ref _blockingGate, gate);

        internal void ClearBlockingGate() => Volatile.Write(ref _blockingGate, null);

        internal void ClearCaptured()
        {
            lock (_captureGate)
            {
                _captured.SetLength(0);
            }
        }

        internal byte[] GetCapturedBytes()
        {
            lock (_captureGate)
            {
                return _captured.ToArray();
            }
        }

        internal void AssertAllValueTaskSourcesConsumedExactlyOnce()
        {
            while (_sources.TryDequeue(out var source))
            {
                var calls = source.GetResultCalls;
                if (calls != 1)
                {
                    throw new InvalidOperationException(
                        $"IValueTaskSource contract violation: expected GetResult(token) count == 1, observed {calls} (mode={source.Mode}).");
                }
            }
        }

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            return _mode switch
            {
                WriteCompletionMode.AsyncFlush => FlushYieldAsync(cancellationToken),
                WriteCompletionMode.FaultedFlush => Task.FromException(new IOException("Injected flush fault.")),
                _ => Task.CompletedTask,
            };
        }

        private static async Task FlushYieldAsync(CancellationToken cancellationToken)
        {
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            lock (_captureGate)
            {
                _captured.Write(buffer, offset, count);
            }
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            var gate = Volatile.Read(ref _blockingGate);
            if (gate is not null)
            {
                var gatedSource = new TrackedValueTaskSource(WriteCompletionMode.AsyncSuccess);
                _sources.Enqueue(gatedSource);
                var copy = buffer.ToArray();
                _ = CompleteAfterGateAsync(gatedSource, gate, copy);
                return gatedSource.AsValueTask();
            }

            var mode = _mode;
            var source = new TrackedValueTaskSource(mode);
            _sources.Enqueue(source);

            if (mode == WriteCompletionMode.SyncFault)
            {
                source.SetException(new IOException("Injected sync IValueTaskSource write fault."));
                return source.AsValueTask();
            }

            lock (_captureGate)
            {
                _captured.Write(buffer.Span);
            }

            if (mode == WriteCompletionMode.AsyncSuccess)
            {
                _ = Task.Run(source.SetSuccess, CancellationToken.None);
            }
            else
            {
                // Synchronous completion on an IValueTaskSource!
                source.SetSuccess();
            }

            return source.AsValueTask();
        }

        private async Task CompleteAfterGateAsync(TrackedValueTaskSource source, Task gate, byte[] copy)
        {
            await gate.ConfigureAwait(false);
            lock (_captureGate)
            {
                _captured.Write(copy, 0, copy.Length);
            }

            source.SetSuccess();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _captured.Dispose();
            }

            base.Dispose(disposing);
        }

        private sealed class TrackedValueTaskSource : IValueTaskSource
        {
            private ManualResetValueTaskSourceCore<bool> _core;
            private int _getResultCalls;

            internal TrackedValueTaskSource(WriteCompletionMode mode)
            {
                Mode = mode;
                _core.RunContinuationsAsynchronously = true;
            }

            internal WriteCompletionMode Mode { get; }

            internal int GetResultCalls => Volatile.Read(ref _getResultCalls);

            internal ValueTask AsValueTask() => new(this, _core.Version);

            internal void SetSuccess() => _core.SetResult(true);

            internal void SetException(Exception ex) => _core.SetException(ex);

            public void GetResult(short token)
            {
                var calls = Interlocked.Increment(ref _getResultCalls);
                if (calls > 1)
                {
                    throw new InvalidOperationException(
                        $"IValueTaskSource.GetResult invoked {calls} times (expected exactly once)!");
                }

                _ = _core.GetResult(token);
            }

            public ValueTaskSourceStatus GetStatus(short token) => _core.GetStatus(token);

            public void OnCompleted(
                Action<object?> continuation,
                object? state,
                short token,
                ValueTaskSourceOnCompletedFlags flags) =>
                _core.OnCompleted(continuation, state, token, flags);
        }
    }
}
