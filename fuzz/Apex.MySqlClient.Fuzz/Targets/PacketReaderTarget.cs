using System.IO.Pipelines;
using System.Text;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Fuzzes <see cref="MySqlPacketReader"/> (chunked <see cref="Stream"/> and <see cref="PipeReader"/>
/// paths, <c>TryPeek</c>/<c>Consume</c> fast path, <c>ReadFromStreamAsync</c>, max payload limits)
/// and <see cref="MySqlPayloadReader"/> / <see cref="MySqlPayloadWriter"/> / <see cref="MySqlPacketWriter"/>.
/// </summary>
internal static class PacketReaderTarget
{
    private static readonly int[] s_chunkSizes = [1, 2, 3, 4, 7, 15, 64, 512, 4096, 32768];
    private static readonly int[] s_maxPayloadLimits =
    [
        0,
        1,
        4,
        15,
        64,
        512,
        4096,
        32764,
        32768,
        65536,
        MySqlProtocol.MaximumPreAuthPayloadLength,
    ];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            ExercisePayloadReader(data);
            return;
        }

        var control = data[0];
        var body = data.Length > 1 ? data[1..] : ReadOnlySpan<byte>.Empty;

        // 1. Always exercise MySqlPayloadReader directly on the raw bytes.
        ExercisePayloadReader(body);

        // 2. Exercise MySqlPacketReader streaming / chunked / TryPeek / ReadFromStream paths.
        var bodyBytes = body.ToArray();
        var chunkSize = s_chunkSizes[control % s_chunkSizes.Length];
        var maxPayload = s_maxPayloadLimits[(control >> 4) % s_maxPayloadLimits.Length];
        var mode = (control >> 2) & 0x03;

        switch (mode)
        {
            case 0:
                ExerciseStreamReader(bodyBytes, [chunkSize], maxPayload, usePeekFastPath: true);
                break;
            case 1:
                ExerciseStreamReader(bodyBytes, [1, 3, 2, 7, chunkSize], maxPayload, usePeekFastPath: false);
                break;
            case 2:
                ExerciseReadFromStream(bodyBytes, chunkSize, maxPayload);
                break;
            default:
                ExercisePipeReader(bodyBytes, chunkSize, maxPayload);
                break;
        }

        // 3. Round-trip MySqlPayloadWriter + MySqlPacketWriter -> MySqlPacketReader
        if (body.Length >= 4)
        {
            ExerciseWriterRoundTrip(body);
        }
    }

    private static void ExerciseStreamReader(
        byte[] wireBytes,
        int[] chunkPattern,
        int maxPayloadLength,
        bool usePeekFastPath)
    {
        using var stream = new ChunkedMemoryStream(wireBytes, chunkPattern);
        var reader = new MySqlPacketReader(stream);
        try
        {
            var packetsRead = 0;
            while (packetsRead < 512)
            {
                if (usePeekFastPath && reader.TryPeek(out var peeked, out var totalLength))
                {
                    if (peeked.Length > maxPayloadLength)
                    {
                        break;
                    }

                    _ = peeked.Header;
                    _ = peeked.Sequence;
                    _ = peeked.Span.Length;
                    reader.Consume(totalLength);
                    packetsRead++;
                    continue;
                }

                using var packet = reader.ReadAsync(CancellationToken.None, maxPayloadLength)
                    .AsTask().GetAwaiter().GetResult();
                _ = packet.Header;
                _ = packet.Sequence;
                _ = packet.Span.Length;
                packetsRead++;
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
        finally
        {
            reader.CompleteAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static void ExerciseReadFromStream(byte[] wireBytes, int chunkSize, int maxPayloadLength)
    {
        using var stream = new ChunkedMemoryStream(wireBytes, chunkSize);
        try
        {
            for (var i = 0; i < 64; i++)
            {
                using var packet = MySqlPacketReader.ReadFromStreamAsync(
                    stream,
                    CancellationToken.None,
                    maxPayloadLength).AsTask().GetAwaiter().GetResult();
                _ = packet.Header;
                _ = packet.Sequence;
                _ = packet.Span.Length;
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
    }

    private static void ExercisePipeReader(byte[] wireBytes, int chunkSize, int maxPayloadLength)
    {
        using var stream = new ChunkedMemoryStream(wireBytes, chunkSize);
        var pipeReader = PipeReader.Create(stream, new StreamPipeReaderOptions(leaveOpen: true));
        var reader = new MySqlPacketReader(pipeReader);
        try
        {
            for (var i = 0; i < 64; i++)
            {
                using var packet = reader.ReadAsync(CancellationToken.None, maxPayloadLength)
                    .AsTask().GetAwaiter().GetResult();
                _ = packet.Header;
                _ = packet.Sequence;
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
        finally
        {
            reader.CompleteAsync().AsTask().GetAwaiter().GetResult();
            pipeReader.Complete();
        }
    }

    private static void ExercisePayloadReader(ReadOnlySpan<byte> payload)
    {
        // Opcode-driven sequential reads across every MySqlPayloadReader primitive.
        try
        {
            MySqlPayloadReader reader = new(payload);
            var steps = 0;
            while (reader.Remaining > 0 && steps++ < 64)
            {
                var op = reader.ReadByte() & 0x0F;
                switch (op)
                {
                    case 0:
                        _ = reader.PeekByte();
                        _ = reader.ReadByte();
                        break;
                    case 1:
                        _ = reader.ReadUInt16();
                        break;
                    case 2:
                        _ = reader.ReadUInt24();
                        break;
                    case 3:
                        _ = reader.ReadUInt32();
                        break;
                    case 4:
                        _ = reader.ReadUInt64();
                        break;
                    case 5:
                        var skip = reader.ReadByte();
                        reader.Skip(skip == 0xFF ? -1 : skip);
                        break;
                    case 6:
                        _ = reader.ReadLengthEncodedInteger();
                        break;
                    case 7:
                        _ = reader.ReadRequiredLengthEncodedInteger();
                        break;
                    case 8:
                        _ = reader.ReadLengthEncodedSpan(out _);
                        break;
                    case 9:
                        _ = reader.ReadLengthEncodedString();
                        break;
                    case 10:
                        _ = reader.ReadNullTerminatedString();
                        break;
                    case 11:
                        _ = reader.ReadRemainingString();
                        break;
                    case 12:
                        _ = reader.ReadRemainingSpan();
                        break;
                    case 13:
                        var len = reader.ReadByte();
                        _ = reader.ReadSpan(len == 0xFF ? -1 : len);
                        break;
                    case 14:
                        var rawU64 = reader.ReadUInt64();
                        _ = MySqlPayloadReader.ToLength(rawU64);
                        break;
                    default:
                        reader.Skip(int.MaxValue);
                        break;
                }
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (DecoderFallbackException)
        {
        }

        // Also run direct single-shot parsers from position 0 on the full payload.
        try { MySqlPayloadReader r = new(payload); _ = r.ReadLengthEncodedInteger(); }
        catch (InvalidDataException) { }

        try { MySqlPayloadReader r = new(payload); _ = r.ReadLengthEncodedString(); }
        catch (InvalidDataException) { }
        catch (DecoderFallbackException) { }

        try { MySqlPayloadReader r = new(payload); _ = r.ReadNullTerminatedString(); }
        catch (InvalidDataException) { }
        catch (DecoderFallbackException) { }

        try { MySqlPayloadReader r = new(payload); _ = r.ReadRemainingString(); }
        catch (InvalidDataException) { }
        catch (DecoderFallbackException) { }
    }

    private static void ExerciseWriterRoundTrip(ReadOnlySpan<byte> data)
    {
        var sequence = data[0];
        var slice = data[1..];
        if (slice.Length > 4096)
        {
            slice = slice[..4096];
        }

        var payloadWriter = new MySqlPayloadWriter();
        try
        {
            payloadWriter.WriteLengthEncodedInteger((ulong)slice.Length);
            payloadWriter.WriteLengthEncodedBytes(slice);

            using var ms = new MemoryStream();
            var packetWriter = new MySqlPacketWriter(ms);
            packetWriter.WritePacket(sequence, payloadWriter.WrittenSpan);
            packetWriter.FlushAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();

            ms.Position = 0;
            var reader = new MySqlPacketReader(ms);
            try
            {
                using var packet = reader.ReadAsync(CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
                if (packet.Sequence != sequence || !packet.Span.SequenceEqual(payloadWriter.WrittenSpan))
                {
                    throw new InvalidOperationException("MySqlPacketWriter/Reader round-trip mismatch.");
                }

                MySqlPayloadReader pr = new(packet.Span);
                var len = pr.ReadRequiredLengthEncodedInteger();
                var roundTripped = pr.ReadLengthEncodedSpan(out var isNull);
                if (isNull || len != (ulong)slice.Length || !roundTripped.SequenceEqual(slice))
                {
                    throw new InvalidOperationException("MySqlPayloadWriter/Reader round-trip mismatch.");
                }
            }
            finally
            {
                reader.CompleteAsync().AsTask().GetAwaiter().GetResult();
            }
        }
        finally
        {
            payloadWriter.Release();
        }
    }
}
