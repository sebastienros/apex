using System.Buffers;
using System.Buffers.Binary;

namespace Apex.MsSqlClient.Fuzz;

/// <summary>
/// Deterministic finite read-only stream delivering bytes in fixed or fuzz-controlled chunk sizes,
/// completing synchronously and returning 0 on EOF so fuzz iterations never block.
/// </summary>
internal sealed class ChunkedMemoryStream : Stream
{
    private readonly byte[] _data;
    private readonly int _chunkSize;
    private int _position;

    internal ChunkedMemoryStream(byte[] data, int chunkSize)
    {
        _data = data;
        _chunkSize = chunkSize <= 0 ? int.MaxValue : chunkSize;
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => _data.Length;

    public override long Position
    {
        get => _position;
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        Read(buffer.AsSpan(offset, count));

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

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<int>(cancellationToken);
        }

        return new ValueTask<int>(Read(buffer.Span));
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<int>(cancellationToken);
        }

        return Task.FromResult(Read(buffer.AsSpan(offset, count)));
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>
/// Deterministic finite in-memory duplex stream for driving full MsSqlConnection sessions:
/// writes are accepted and counted (never blocking), reads yield fuzz bytes in bounded chunks
/// and immediately return 0 on EOF.
/// </summary>
internal sealed class FiniteDuplexStream : Stream
{
    private readonly byte[] _readData;
    private readonly int _chunkSize;
    private int _readPosition;
    private long _bytesWritten;

    internal FiniteDuplexStream(byte[] readData, int chunkSize)
    {
        _readData = readData;
        _chunkSize = chunkSize <= 0 ? int.MaxValue : chunkSize;
    }

    internal long BytesWritten => _bytesWritten;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => _readData.Length;

    public override long Position
    {
        get => _readPosition;
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) =>
        Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        var remaining = _readData.Length - _readPosition;
        if (remaining <= 0 || buffer.IsEmpty)
        {
            return 0;
        }

        var toCopy = Math.Min(Math.Min(remaining, buffer.Length), _chunkSize);
        _readData.AsSpan(_readPosition, toCopy).CopyTo(buffer);
        _readPosition += toCopy;
        return toCopy;
    }

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<int>(cancellationToken);
        }

        return new ValueTask<int>(Read(buffer.Span));
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<int>(cancellationToken);
        }

        return Task.FromResult(Read(buffer.AsSpan(offset, count)));
    }

    public override void Write(byte[] buffer, int offset, int count) => _bytesWritten += count;

    public override void Write(ReadOnlySpan<byte> buffer) => _bytesWritten += buffer.Length;

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        _bytesWritten += buffer.Length;
        return ValueTask.CompletedTask;
    }

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        _bytesWritten += count;
        return Task.CompletedTask;
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}

internal static class TdsPacketFramer
{
    internal static byte[] Frame(ReadOnlySpan<byte> payload, byte messageType, int packetSize)
    {
        var maxPayload = Math.Max(1, packetSize - 8);
        ArrayBufferWriter<byte> writer = new(payload.Length + 64);
        var offset = 0;
        byte packetId = 1;
        do
        {
            var chunk = Math.Min(maxPayload, payload.Length - offset);
            var isLast = offset + chunk == payload.Length;
            var header = writer.GetSpan(8);
            header[0] = messageType;
            header[1] = isLast ? (byte)0x01 : (byte)0x00;
            BinaryPrimitives.WriteUInt16BigEndian(header[2..], checked((ushort)(chunk + 8)));
            header[4] = 0;
            header[5] = 0;
            header[6] = packetId++;
            header[7] = 0;
            writer.Advance(8);

            if (chunk > 0)
            {
                var dest = writer.GetSpan(chunk);
                payload.Slice(offset, chunk).CopyTo(dest);
                writer.Advance(chunk);
            }

            offset += chunk;
        }
        while (offset < payload.Length);

        return writer.WrittenSpan.ToArray();
    }
}
