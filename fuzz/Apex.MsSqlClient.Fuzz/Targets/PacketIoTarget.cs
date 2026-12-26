using Apex.MsSqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class PacketIoTarget
{
    private static readonly int[] s_chunkSizes = [1, 2, 3, 7, 13, 64, 512, int.MaxValue];
    private static readonly int[] s_maxMessageLimits = [64, 1024, 65536, int.MaxValue];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        var control = data[0];
        var wireBytes = data.Length > 1 ? data[1..].ToArray() : [];
        var chunkSize = s_chunkSizes[control & 0x07];
        var receiveBufferSize = (control & 0x08) != 0 ? 512 : 4096;
        var maxMessageBytes = s_maxMessageLimits[(control >> 4) & 0x03];
        var mode = (control >> 6) & 0x03;

        switch (mode)
        {
            case 0:
                RunExactReader(wireBytes, chunkSize, maxMessageBytes);
                break;
            case 1:
                RunBufferedReadMessages(wireBytes, chunkSize, receiveBufferSize, maxMessageBytes);
                break;
            case 2:
                RunBufferedIncremental(wireBytes, chunkSize, receiveBufferSize);
                break;
            default:
                RunTlsHandshakeStream(wireBytes, chunkSize);
                break;
        }
    }

    private static void RunExactReader(byte[] wireBytes, int chunkSize, int maxMessageBytes)
    {
        using ChunkedMemoryStream stream = new(wireBytes, chunkSize);
        TdsPacketReader reader = new(stream);
        try
        {
            for (var i = 0; i < 32; i++)
            {
                var msg = reader.ReadMessageAsync(CancellationToken.None, maxMessageBytes)
                    .AsTask().GetAwaiter().GetResult();
                _ = msg.Type;
                _ = msg.Payload.Length;
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
    }

    private static void RunBufferedReadMessages(
        byte[] wireBytes,
        int chunkSize,
        int receiveBufferSize,
        int maxMessageBytes)
    {
        using ChunkedMemoryStream stream = new(wireBytes, chunkSize);
        var reader = TdsPacketReader.CreateBuffered(stream, receiveBufferSize);
        try
        {
            for (var i = 0; i < 32; i++)
            {
                var msg = reader.ReadMessageAsync(CancellationToken.None, maxMessageBytes)
                    .AsTask().GetAwaiter().GetResult();
                _ = msg.Type;
                _ = msg.Payload.Length;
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
            reader.Release();
        }
    }

    private static void RunBufferedIncremental(
        byte[] wireBytes,
        int chunkSize,
        int receiveBufferSize)
    {
        using ChunkedMemoryStream stream = new(wireBytes, chunkSize);
        var reader = TdsPacketReader.CreateBuffered(stream, receiveBufferSize);
        var scratch = new byte[64];
        try
        {
            for (var msgIndex = 0; msgIndex < 16; msgIndex++)
            {
                _ = reader.BeginMessageAsync(CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();

                var steps = 0;
                while (!reader.EndOfMessage && steps++ < 128)
                {
                    var buffered = reader.GetBufferedPayload();
                    if (buffered.Length > 0)
                    {
                        var op = buffered[0] & 0x03;
                        if (op == 0)
                        {
                            _ = reader.TryCoalesceNextPacket();
                            buffered = reader.GetBufferedPayload();
                            var take = Math.Min(buffered.Length, 1 + (buffered[0] & 0x0F));
                            reader.AdvancePayload(take);
                        }
                        else if (op == 1)
                        {
                            var want = 1 + (buffered[0] & 0x1F);
                            if (!reader.TryReadPayload(want, out _))
                            {
                                reader.ReadPayloadExactlyAsync(
                                    scratch.AsMemory(0, Math.Min(want, scratch.Length)),
                                    CancellationToken.None).AsTask().GetAwaiter().GetResult();
                            }
                        }
                        else if (op == 2)
                        {
                            var skip = 1 + (buffered[0] & 0x1F);
                            reader.SkipPayloadAsync(skip, CancellationToken.None)
                                .AsTask().GetAwaiter().GetResult();
                        }
                        else
                        {
                            reader.AdvancePayload(buffered.Length);
                        }
                    }
                    else
                    {
                        reader.ReadPayloadExactlyAsync(
                            scratch.AsMemory(0, 1),
                            CancellationToken.None).AsTask().GetAwaiter().GetResult();
                    }
                }
                if (!reader.EndOfMessage)
                {
                    break;
                }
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
            reader.Release();
        }
    }

    private static void RunTlsHandshakeStream(byte[] wireBytes, int chunkSize)
    {
        var readBuf = new byte[Math.Clamp(chunkSize, 1, 256)];

        // Sync reads
        try
        {
            using ChunkedMemoryStream syncInner = new(wireBytes, chunkSize);
            using TdsTlsHandshakeStream syncTls = new(syncInner, packetSize: 512);
            for (var i = 0; i < 64; i++)
            {
                var n = syncTls.Read(readBuf.AsSpan());
                if (n == 0)
                {
                    break;
                }

                if (i == 3)
                {
                    syncTls.SwitchToRaw();
                }
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }

        // Async reads
        try
        {
            using ChunkedMemoryStream asyncInner = new(wireBytes, chunkSize);
            using TdsTlsHandshakeStream asyncTls = new(asyncInner, packetSize: 512);
            for (var i = 0; i < 64; i++)
            {
                var n = asyncTls.ReadAsync(readBuf.AsMemory(), CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
                if (n == 0)
                {
                    break;
                }
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }

        // Framing writes round-trip
        if (wireBytes.Length > 0)
        {
            using MemoryStream framedOut = new();
            using TdsTlsHandshakeStream writeTls = new(framedOut, packetSize: 512);
            var sliceLen = Math.Min(wireBytes.Length, 2048);
            writeTls.Write(wireBytes.AsSpan(0, sliceLen));
            writeTls.WriteAsync(wireBytes.AsMemory(0, sliceLen), CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            writeTls.SwitchToRaw();
            writeTls.Write(wireBytes.AsSpan(0, Math.Min(sliceLen, 16)));
        }
    }
}
