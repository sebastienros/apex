using System.Buffers.Binary;

namespace Apex.MsSqlClient.Internal;

internal sealed class TdsTlsHandshakeStream : Stream
{
    private const int MaxConsecutiveEmptyPackets = 8;

    private readonly Stream _inner;
    private readonly int _packetSize;
    private readonly bool _leaveInnerStreamOpen;
    private readonly byte[] _header = new byte[8];
    private byte[] _writePacket;
    private byte[] _readPayload = [];
    private int _readLength;
    private int _readPosition;
    private bool _raw;
    private int _disposed;

    internal TdsTlsHandshakeStream(
        Stream inner,
        int packetSize,
        bool leaveInnerStreamOpen = false)
    {
        _inner = inner;
        _packetSize = packetSize;
        _leaveInnerStreamOpen = leaveInnerStreamOpen;
        _writePacket = new byte[packetSize];
    }

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    internal int RetainedReadBufferLength => _readPayload.Length;

    internal void SwitchToRaw()
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        _raw = true;
        _writePacket = [];
        if (_readPosition >= _readLength)
        {
            _readPayload = [];
            _readPosition = 0;
            _readLength = 0;
        }
    }

    public override bool CanRead => !IsDisposed && _inner.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => !IsDisposed && _inner.CanWrite;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        _inner.Flush();
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return _inner.FlushAsync(cancellationToken);
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (buffer.IsEmpty)
        {
            return 0;
        }

        if (TryCopyBuffered(buffer, out var copied))
        {
            return copied;
        }

        if (_raw)
        {
            return _inner.Read(buffer);
        }

        ReadFramedPayload();
        _ = TryCopyBuffered(buffer, out copied);
        return copied;
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (_raw && _readLength == 0)
        {
            return buffer.IsEmpty ? new ValueTask<int>(0) : _inner.ReadAsync(buffer, cancellationToken);
        }

        return ReadSlowAsync(buffer, cancellationToken);
    }

    private async ValueTask<int> ReadSlowAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        if (TryCopyBuffered(buffer.Span, out var copied))
        {
            return copied;
        }

        if (_raw)
        {
            return await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        await ReadFramedPayloadAsync(cancellationToken).ConfigureAwait(false);
        _ = TryCopyBuffered(buffer.Span, out copied);
        return copied;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (_raw)
        {
            _inner.Write(buffer);
            return;
        }

        WriteFramed(buffer);
    }

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (_raw)
        {
            return _inner.WriteAsync(buffer, cancellationToken);
        }

        return TdsPacketWriter.WriteMessageCoreAsync(
          _inner,
          TdsMessageType.PreLogin,
          buffer,
          _packetSize,
          cancellationToken,
          _writePacket);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _readPayload = [];
            _readLength = 0;
            _readPosition = 0;
            _writePacket = [];
            if (!_leaveInnerStreamOpen)
            {
                _inner.Dispose();
            }
        }

        base.Dispose(disposing);
    }

    public override ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return ValueTask.CompletedTask;
        }

        _readPayload = [];
        _readLength = 0;
        _readPosition = 0;
        _writePacket = [];
        GC.SuppressFinalize(this);
        return _leaveInnerStreamOpen ? ValueTask.CompletedTask : _inner.DisposeAsync();
    }

    private bool TryCopyBuffered(Span<byte> destination, out int copied)
    {
        var remaining = _readLength - _readPosition;
        if (remaining <= 0)
        {
            copied = 0;
            return false;
        }

        copied = Math.Min(destination.Length, remaining);
        _readPayload.AsSpan(_readPosition, copied).CopyTo(destination);
        _readPosition += copied;
        if (_readPosition == _readLength)
        {
            _readPosition = 0;
            _readLength = 0;
            if (_raw)
            {
                _readPayload = [];
            }
        }

        return true;
    }

    private void ReadFramedPayload()
    {
        var emptyPackets = 0;
        int payloadLength;
        do
        {
            _inner.ReadExactly(_header);
            payloadLength = PreparePayload(_header);
            if (payloadLength > 0)
            {
                var payload = _readPayload;
                _inner.ReadExactly(payload.AsSpan(0, payloadLength));
                ObjectDisposedException.ThrowIf(IsDisposed, this);
                _readPosition = 0;
                _readLength = payloadLength;
            }
            else if (++emptyPackets > MaxConsecutiveEmptyPackets)
            {
                throw new InvalidDataException(
                  "SQL Server sent too many consecutive empty encapsulated TLS TDS packets.");
            }
        }
        while (payloadLength == 0);
    }

    private async ValueTask ReadFramedPayloadAsync(CancellationToken cancellationToken)
    {
        var emptyPackets = 0;
        int payloadLength;
        do
        {
            await _inner.ReadExactlyAsync(_header, cancellationToken).ConfigureAwait(false);
            payloadLength = PreparePayload(_header);
            if (payloadLength > 0)
            {
                var payload = _readPayload;
                await _inner.ReadExactlyAsync(
                  payload.AsMemory(0, payloadLength),
                  cancellationToken).ConfigureAwait(false);
                ObjectDisposedException.ThrowIf(IsDisposed, this);
                _readPosition = 0;
                _readLength = payloadLength;
            }
            else if (++emptyPackets > MaxConsecutiveEmptyPackets)
            {
                throw new InvalidDataException(
                  "SQL Server sent too many consecutive empty encapsulated TLS TDS packets.");
            }
        }
        while (payloadLength == 0);
    }

    private int PreparePayload(ReadOnlySpan<byte> header)
    {
        if (header[0] != TdsMessageType.PreLogin)
        {
            throw new InvalidDataException(
              $"Expected encapsulated TLS PRELOGIN packet, received type 0x{header[0]:X2}.");
        }

        int length = BinaryPrimitives.ReadUInt16BigEndian(header[2..]);
        if (length < 8 || length > 32767)
        {
            throw new InvalidDataException($"Invalid encapsulated TLS TDS packet length {length}.");
        }

        _readPosition = 0;
        _readLength = 0;
        var payloadLength = length - 8;
        if (_readPayload.Length < payloadLength)
        {
            _readPayload = new byte[payloadLength];
        }

        return payloadLength;
    }

    private void WriteFramed(ReadOnlySpan<byte> payload)
    {
        var packet = _writePacket;
        var maximumPayload = _packetSize - 8;
        var position = 0;
        byte packetId = 1;
        do
        {
            var count = Math.Min(maximumPayload, payload.Length - position);
            packet[0] = TdsMessageType.PreLogin;
            packet[1] = position + count == payload.Length ? (byte)1 : (byte)0;
            BinaryPrimitives.WriteUInt16BigEndian(
              packet.AsSpan(2),
              checked((ushort)(count + 8)));
            packet[6] = packetId++;
            if (count > 0)
            {
                payload.Slice(position, count).CopyTo(packet.AsSpan(8));
            }

            _inner.Write(packet.AsSpan(0, count + 8));
            position += count;
        }
        while (position < payload.Length);

        _inner.Flush();
    }
}
