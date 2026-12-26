using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using Apex.MySqlClient.Internal;

namespace Apex.MySqlClient.Tests;

[TestClass]
public sealed class MySqlPacketWriterTests
{
    [TestMethod]
    public async Task WritesSingleFrameBelowLimit()
    {
        Pipe pipe = new(new PipeOptions(pauseWriterThreshold: 0, resumeWriterThreshold: 0));
        MySqlPacketWriter writer = new(pipe.Writer);

        writer.WritePacket(sequence: 2, [1, 2, 3]);
        await writer.FlushAsync(CancellationToken.None);

        var frame = await ReadAllAsync(pipe.Reader, 7);
        Assert.AreEqual(3, ReadLength(frame));
        Assert.AreEqual(2, frame[3]);
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, frame[4..]);
        await pipe.Writer.CompleteAsync();
    }

    [TestMethod]
    public async Task ReleasesOversizedBufferAfterFlush()
    {
        Pipe pipe = new(new PipeOptions(pauseWriterThreshold: 0, resumeWriterThreshold: 0));
        MySqlPacketWriter writer = new(pipe.Writer);
        var payload = new byte[4 * 1024 * 1024];

        writer.WritePacket(sequence: 0, payload);
        Assert.IsTrue(writer.RetainedCapacity > payload.Length);
        await writer.FlushAsync(CancellationToken.None);

        Assert.IsTrue(writer.RetainedCapacity <= 16 * 1024);
        _ = await ReadAllAsync(pipe.Reader, payload.Length + 4);
        writer.WritePacket(sequence: 1, [1, 2, 3]);
        await writer.FlushAsync(CancellationToken.None);
        var frame = await ReadAllAsync(pipe.Reader, 7);
        Assert.AreEqual(3, ReadLength(frame));
        await pipe.Writer.CompleteAsync();
    }

    [TestMethod]
    public async Task SplitsPayloadAtMaximumFrameLength()
    {
        Pipe pipe = new(new PipeOptions(pauseWriterThreshold: 0, resumeWriterThreshold: 0));
        MySqlPacketWriter writer = new(pipe.Writer);
        var payload = new byte[MySqlProtocol.MaximumFramePayloadLength + 10];

        writer.WritePacket(sequence: 0, payload);
        await writer.FlushAsync(CancellationToken.None);

        var firstHeader = await ReadAllAsync(pipe.Reader, 4);
        Assert.AreEqual(MySqlProtocol.MaximumFramePayloadLength, ReadLength(firstHeader));
        Assert.AreEqual(0, firstHeader[3]);
        _ = await ReadAllAsync(pipe.Reader, MySqlProtocol.MaximumFramePayloadLength);

        var secondHeader = await ReadAllAsync(pipe.Reader, 4);
        Assert.AreEqual(10, ReadLength(secondHeader));
        Assert.AreEqual(1, secondHeader[3]);
        _ = await ReadAllAsync(pipe.Reader, 10);

        await pipe.Writer.CompleteAsync();
    }

    [TestMethod]
    public async Task WritesZeroLengthContinuationFrameForExactBoundaryPayload()
    {
        Pipe pipe = new(new PipeOptions(pauseWriterThreshold: 0, resumeWriterThreshold: 0));
        MySqlPacketWriter writer = new(pipe.Writer);
        var payload = new byte[MySqlProtocol.MaximumFramePayloadLength];

        writer.WritePacket(sequence: 5, payload);
        await writer.FlushAsync(CancellationToken.None);

        var firstHeader = await ReadAllAsync(pipe.Reader, 4);
        Assert.AreEqual(MySqlProtocol.MaximumFramePayloadLength, ReadLength(firstHeader));
        Assert.AreEqual(5, firstHeader[3]);
        _ = await ReadAllAsync(pipe.Reader, MySqlProtocol.MaximumFramePayloadLength);

        var secondHeader = await ReadAllAsync(pipe.Reader, 4);
        Assert.AreEqual(0, ReadLength(secondHeader));
        Assert.AreEqual(6, secondHeader[3]);

        await pipe.Writer.CompleteAsync();
    }

    [TestMethod]
    public async Task WritesSingleByteCommand()
    {
        Pipe pipe = new(new PipeOptions(pauseWriterThreshold: 0, resumeWriterThreshold: 0));
        MySqlPacketWriter writer = new(pipe.Writer);

        writer.WriteCommand(MySqlCommand.Ping);
        await writer.FlushAsync(CancellationToken.None);

        var frame = await ReadAllAsync(pipe.Reader, 5);
        Assert.AreEqual(1, ReadLength(frame));
        Assert.AreEqual(0, frame[3]);
        Assert.AreEqual((byte)MySqlCommand.Ping, frame[4]);
        await pipe.Writer.CompleteAsync();
    }

    [TestMethod]
    public async Task WritesTextCommandWithSequenceZero()
    {
        Pipe pipe = new(new PipeOptions(pauseWriterThreshold: 0, resumeWriterThreshold: 0));
        MySqlPacketWriter writer = new(pipe.Writer);

        writer.WriteTextCommand(MySqlCommand.Query, "SELECT 1");
        await writer.FlushAsync(CancellationToken.None);

        var frame = await ReadAllAsync(pipe.Reader, 4 + 1 + 8);
        Assert.AreEqual(9, ReadLength(frame));
        Assert.AreEqual((byte)MySqlCommand.Query, frame[4]);
        Assert.AreEqual("SELECT 1", System.Text.Encoding.UTF8.GetString(frame[5..]));
        await pipe.Writer.CompleteAsync();
    }

    [TestMethod]
    public async Task FlushAsyncInvokesGetResultOnSynchronouslyCompletedValueTaskSource()
    {
        TrackingValueTaskSourceStream stream = new();
        MySqlPacketWriter writer = new(stream);

        writer.WritePacket(sequence: 0, [1, 2, 3]);
        await writer.FlushAsync(CancellationToken.None);

        Assert.AreEqual(1, stream.GetResultCallCount);
        CollectionAssert.AreEqual(new byte[] { 3, 0, 0, 0, 1, 2, 3 }, stream.WrittenBytes);

        // Reuse the same IValueTaskSource on a second flush to verify reset/recycling succeeded.
        writer.WritePacket(sequence: 1, [4, 5]);
        await writer.FlushAsync(CancellationToken.None);

        Assert.AreEqual(2, stream.GetResultCallCount);
        CollectionAssert.AreEqual(new byte[] { 3, 0, 0, 0, 1, 2, 3, 2, 0, 0, 1, 4, 5 }, stream.WrittenBytes);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task FlushAsyncResetsBufferWhenWriteFails(bool failSynchronously)
    {
        FailOnceWriteStream stream = new(failSynchronously);
        MySqlPacketWriter writer = new(stream);

        writer.WritePacket(sequence: 0, "STALE"u8);
        await Assert.ThrowsExactlyAsync<IOException>(() => writer.FlushAsync(CancellationToken.None).AsTask());

        // Subsequent flush must not resend stale bytes left over from the failed write.
        writer.WritePacket(sequence: 1, "FRESH"u8);
        await writer.FlushAsync(CancellationToken.None);

        CollectionAssert.AreEqual(
          new byte[] { 5, 0, 0, 1, (byte)'F', (byte)'R', (byte)'E', (byte)'S', (byte)'H' },
          stream.WrittenBytes);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task FlushAsyncReleasesOversizedBufferWhenWriteFails(bool failSynchronously)
    {
        FailOnceWriteStream stream = new(failSynchronously);
        MySqlPacketWriter writer = new(stream);
        var oversized = new byte[2 * 1024 * 1024];

        writer.WritePacket(sequence: 0, oversized);
        Assert.IsTrue(writer.RetainedCapacity > oversized.Length);

        await Assert.ThrowsExactlyAsync<IOException>(() => writer.FlushAsync(CancellationToken.None).AsTask());
        Assert.IsTrue(writer.RetainedCapacity <= 16 * 1024);
    }

    private static int ReadLength(ReadOnlySpan<byte> header) =>
      header[0] | (header[1] << 8) | (header[2] << 16);

    private static async Task<byte[]> ReadAllAsync(PipeReader reader, int count)
    {
        var result = new byte[count];
        var offset = 0;
        while (offset < count)
        {
            var read = await reader.ReadAsync();
            var buffer = read.Buffer;
            var toCopy = (int)Math.Min(count - offset, buffer.Length);
            buffer.Slice(0, toCopy).CopyTo(result.AsSpan(offset, toCopy));
            offset += toCopy;
            reader.AdvanceTo(buffer.GetPosition(toCopy));
        }

        return result;
    }

    private sealed class TrackingValueTaskSourceStream : Stream, System.Threading.Tasks.Sources.IValueTaskSource
    {
        private readonly MemoryStream _written = new();
        private short _token;
        private bool _inUse;

        public int GetResultCallCount { get; private set; }

        public byte[] WrittenBytes => _written.ToArray();

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _written.Length;
        public override long Position
        {
            get => _written.Position;
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_inUse)
            {
                throw new InvalidOperationException("Previous IValueTaskSource operation was never consumed via GetResult().");
            }

            _written.Write(buffer.Span);
            _inUse = true;
            _token++;
            return new ValueTask(this, _token);
        }

        public System.Threading.Tasks.Sources.ValueTaskSourceStatus GetStatus(short token)
        {
            if (token != _token)
            {
                throw new InvalidOperationException("Mismatched IValueTaskSource token.");
            }

            return System.Threading.Tasks.Sources.ValueTaskSourceStatus.Succeeded;
        }

        public void GetResult(short token)
        {
            if (token != _token || !_inUse)
            {
                throw new InvalidOperationException("Invalid GetResult invocation.");
            }

            _inUse = false;
            GetResultCallCount++;
        }

        public void OnCompleted(
            Action<object?> continuation,
            object? state,
            short token,
            System.Threading.Tasks.Sources.ValueTaskSourceOnCompletedFlags flags) =>
          continuation(state);

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => _written.Write(buffer, offset, count);
    }

    private sealed class FailOnceWriteStream(bool failSynchronously) : Stream
    {
        private readonly MemoryStream _written = new();
        private bool _failed;

        public byte[] WrittenBytes => _written.ToArray();

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _written.Length;
        public override long Position
        {
            get => _written.Position;
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_failed)
            {
                _failed = true;
                if (failSynchronously)
                {
                    throw new IOException("Simulated synchronous write failure.");
                }

                return FailAsynchronouslyAsync();
            }

            _written.Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        private static async ValueTask FailAsynchronouslyAsync()
        {
            await Task.Yield();
            throw new IOException("Simulated asynchronous write failure.");
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => _written.Write(buffer, offset, count);
    }
}
