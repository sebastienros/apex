namespace Apex.MySqlClient.Fuzz.Helpers;

/// <summary>
/// Deterministic finite in-memory duplex <see cref="Stream"/> that yields server bytes in
/// controlled chunks (then returns 0 for EOF) and accepts/discards client writes without ever
/// blocking or opening OS handles.
/// </summary>
internal sealed class ChunkedMemoryStream : Stream
{
    private readonly byte[] _data;
    private readonly int[] _chunkPattern;
    private int _position;
    private int _patternIndex;
    private long _bytesWritten;

    internal ChunkedMemoryStream(byte[] data, int chunkSize)
    {
        _data = data;
        _chunkPattern = [Math.Max(1, chunkSize)];
    }

    internal ChunkedMemoryStream(byte[] data, int[] chunkPattern)
    {
        _data = data;
        _chunkPattern = chunkPattern.Length > 0 ? chunkPattern : [4096];
    }

    internal long BytesWritten => _bytesWritten;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => _data.Length;

    public override long Position
    {
        get => _position;
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.CompletedTask;
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        if (_position >= _data.Length || buffer.IsEmpty)
        {
            return 0;
        }

        var chunk = _chunkPattern[_patternIndex % _chunkPattern.Length];
        _patternIndex++;
        var remaining = _data.Length - _position;
        var toCopy = Math.Min(buffer.Length, Math.Min(chunk, remaining));
        _data.AsSpan(_position, toCopy).CopyTo(buffer);
        _position += toCopy;
        return toCopy;
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Read(buffer.AsSpan(offset, count)));
    }

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Read(buffer.Span));
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        _bytesWritten += count;

    public override void Write(ReadOnlySpan<byte> buffer) =>
        _bytesWritten += buffer.Length;

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _bytesWritten += count;
        return Task.CompletedTask;
    }

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _bytesWritten += buffer.Length;
        return ValueTask.CompletedTask;
    }

    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException();

    public override void SetLength(long value) =>
        throw new NotSupportedException();
}
