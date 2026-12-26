using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks.Sources;
using Apex.MsSqlClient.Internal;

namespace Apex.MsSqlClient.Tests;

[TestClass]
public sealed class MsSqlWave4HardeningTests
{
    [TestMethod]
    public async Task TdsTlsHandshakeStream_DisposeAndDisposeAsync_DisposesInnerStreamUnlessLeftOpen()
    {
        using (var inner = new TrackingDisposeStream())
        {
            var stream = new TdsTlsHandshakeStream(inner, packetSize: 512);
            stream.Dispose();
            Assert.AreEqual(1, inner.DisposeCount);
            Assert.AreEqual(0, inner.DisposeAsyncCount);
            Assert.IsFalse(stream.CanRead);
            Assert.IsFalse(stream.CanWrite);

            // Repeated synchronous/asynchronous disposal is idempotent.
            stream.Dispose();
            await stream.DisposeAsync();
            Assert.AreEqual(1, inner.DisposeCount);
            Assert.AreEqual(0, inner.DisposeAsyncCount);
        }

        await using (var inner = new TrackingDisposeStream())
        {
            var stream = new TdsTlsHandshakeStream(inner, packetSize: 512);
            await stream.DisposeAsync();
            Assert.AreEqual(0, inner.DisposeCount);
            Assert.AreEqual(1, inner.DisposeAsyncCount);
            Assert.IsFalse(stream.CanRead);
            Assert.IsFalse(stream.CanWrite);

            stream.Dispose();
            await stream.DisposeAsync();
            Assert.AreEqual(0, inner.DisposeCount);
            Assert.AreEqual(1, inner.DisposeAsyncCount);
        }

        using (var inner = new TrackingDisposeStream())
        {
            var stream = new TdsTlsHandshakeStream(inner, packetSize: 512, leaveInnerStreamOpen: true);
            stream.Dispose();
            Assert.AreEqual(0, inner.DisposeCount);
            Assert.AreEqual(0, inner.DisposeAsyncCount);
            Assert.IsFalse(stream.CanRead);
            Assert.IsFalse(stream.CanWrite);
        }

        await using (var inner = new TrackingDisposeStream())
        {
            var stream = new TdsTlsHandshakeStream(inner, packetSize: 512, leaveInnerStreamOpen: true);
            await stream.DisposeAsync();
            Assert.AreEqual(0, inner.DisposeCount);
            Assert.AreEqual(0, inner.DisposeAsyncCount);
            Assert.IsFalse(stream.CanRead);
            Assert.IsFalse(stream.CanWrite);
        }
    }

    [TestMethod]
    public async Task TdsTlsHandshakeStream_PostDisposeAfterPartialRead_ThrowsObjectDisposedException()
    {
        var packet = CreatePreLoginPacket("0123456789ABCDEF"u8);

        foreach (var disposeAsync in new[] { false, true })
        {
            using var inner = new MemoryStream(packet);
            var stream = new TdsTlsHandshakeStream(inner, packetSize: 512, leaveInnerStreamOpen: true);

            // Partially consume the buffered packet so _readPosition > 0 before disposal.
            var prefix = new byte[4];
            Assert.AreEqual(4, stream.Read(prefix));
            CollectionAssert.AreEqual("0123"u8.ToArray(), prefix);

            if (disposeAsync)
            {
                await stream.DisposeAsync();
            }
            else
            {
                stream.Dispose();
            }

            Assert.IsFalse(stream.CanRead);
            Assert.IsFalse(stream.CanWrite);

            var buffer = new byte[8];
            Assert.ThrowsExactly<ObjectDisposedException>(() => stream.Read(buffer.AsSpan()));
            Assert.ThrowsExactly<ObjectDisposedException>(() => stream.Read(Span<byte>.Empty));
            Assert.ThrowsExactly<ObjectDisposedException>(() => stream.Read(buffer, 0, buffer.Length));
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
                async () => _ = await stream.ReadAsync(buffer.AsMemory()));
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
                async () => _ = await stream.ReadAsync(Memory<byte>.Empty));
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
                async () => _ = await stream.ReadAsync(buffer, 0, buffer.Length, CancellationToken.None));
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
                async () => _ = await stream.ReadAsync(buffer, 0, 0, CancellationToken.None));
            Assert.ThrowsExactly<ObjectDisposedException>(() => stream.Write(buffer.AsSpan()));
            Assert.ThrowsExactly<ObjectDisposedException>(() => stream.Write(buffer, 0, buffer.Length));
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
                async () => await stream.WriteAsync(buffer.AsMemory()));
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
                async () => await stream.WriteAsync(buffer, 0, buffer.Length, CancellationToken.None));
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
                async () => await stream.WriteAsync(buffer, 0, 0, CancellationToken.None));
            Assert.ThrowsExactly<ObjectDisposedException>(() => stream.Flush());
            await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
                () => stream.FlushAsync(CancellationToken.None));
            Assert.ThrowsExactly<ObjectDisposedException>(() => stream.SwitchToRaw());
        }
    }

    [TestMethod]
    public async Task TdsTlsHandshakeStream_ByteArrayAsyncOverloads_RoundTripAndValidateArguments()
    {
        var payload = "hello-tds-bytearray-async"u8.ToArray();
        using var wire = new MemoryStream();
        await using (var writer = new TdsTlsHandshakeStream(wire, packetSize: 512, leaveInnerStreamOpen: true))
        {
            await Assert.ThrowsExactlyAsync<ArgumentNullException>(
                () => writer.WriteAsync(null!, 0, 0, CancellationToken.None));
            await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(
                () => writer.WriteAsync(payload, -1, 1, CancellationToken.None));
            await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(
                () => writer.WriteAsync(payload, 0, payload.Length + 1, CancellationToken.None));

            await writer.WriteAsync(payload, 0, payload.Length, CancellationToken.None);
            writer.SwitchToRaw();
            var rawTail = "raw!"u8.ToArray();
            await writer.WriteAsync(rawTail, 0, rawTail.Length, CancellationToken.None);
        }

        wire.Position = 0;
        await using var reader = new TdsTlsHandshakeStream(wire, packetSize: 512, leaveInnerStreamOpen: true);
        var readBuf = new byte[payload.Length + 4];
        await Assert.ThrowsExactlyAsync<ArgumentNullException>(
            () => reader.ReadAsync(null!, 0, 0, CancellationToken.None));
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(
            () => reader.ReadAsync(readBuf, -1, 1, CancellationToken.None));
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(
            () => reader.ReadAsync(readBuf, 0, readBuf.Length + 1, CancellationToken.None));

        Assert.AreEqual(0, await reader.ReadAsync(readBuf, 0, 0, CancellationToken.None));
        var read = await reader.ReadAsync(readBuf, 0, payload.Length, CancellationToken.None);
        Assert.AreEqual(payload.Length, read);
        CollectionAssert.AreEqual(payload, readBuf[..payload.Length]);

        reader.SwitchToRaw();
        var rawRead = await reader.ReadAsync(readBuf, payload.Length, 4, CancellationToken.None);
        Assert.AreEqual(4, rawRead);
        CollectionAssert.AreEqual("raw!"u8.ToArray(), readBuf[payload.Length..]);
    }

    [TestMethod]
    public async Task TdsTlsHandshakeStream_FailedReadExactlyAsync_NeverServesStaleOrZeroedBytes()
    {
        var firstPayload = Enumerable.Repeat((byte)0xAA, 16).ToArray();
        var firstPacket = CreatePreLoginPacket(firstPayload);
        // Header claims 16 payload bytes (total length 24), followed by only 4 bytes (EOF).
        var truncatedHeader = CreatePreLoginHeader(payloadLength: 16);
        byte[] truncatedBody = [0x11, 0x22, 0x33, 0x44];

        using var inner = new ScriptedReadStream(
            [firstPacket, [.. truncatedHeader, .. truncatedBody]],
            afterResetChunks: ["raw-ok"u8.ToArray()]);
        using var stream = new TdsTlsHandshakeStream(inner, packetSize: 512, leaveInnerStreamOpen: true);

        // Prime _readPayload with non-zero bytes from the first packet.
        var firstRead = new byte[16];
        await stream.ReadExactlyAsync(firstRead);
        CollectionAssert.AreEqual(firstPayload, firstRead);

        // Second framed read fails mid-payload with EndOfStreamException.
        var secondRead = new byte[16];
        await Assert.ThrowsExactlyAsync<EndOfStreamException>(
            async () => _ = await stream.ReadAsync(secondRead));

        // Even before SwitchToRaw, a subsequent read must not serve stale/zeroed bytes.
        await Assert.ThrowsExactlyAsync<EndOfStreamException>(
            async () => _ = await stream.ReadAsync(secondRead));

        // After SwitchToRaw, raw bytes from the transport are returned and buffer is released.
        inner.SwitchToAfterResetChunks();
        stream.SwitchToRaw();
        Assert.AreEqual(0, stream.RetainedReadBufferLength);

        var rawBuffer = new byte[6];
        var rawRead = await stream.ReadAsync(rawBuffer);
        Assert.AreEqual(6, rawRead);
        CollectionAssert.AreEqual("raw-ok"u8.ToArray(), rawBuffer);
    }

    [TestMethod]
    public void TdsTlsHandshakeStream_FailedReadExactlySync_NeverServesStaleOrZeroedBytes()
    {
        var firstPayload = Enumerable.Repeat((byte)0xBB, 16).ToArray();
        var firstPacket = CreatePreLoginPacket(firstPayload);
        var truncatedHeader = CreatePreLoginHeader(payloadLength: 16);
        byte[] truncatedBody = [0x55, 0x66];

        using var inner = new ScriptedReadStream(
            [firstPacket, [.. truncatedHeader, .. truncatedBody]],
            afterResetChunks: ["raw-sync"u8.ToArray()]);
        using var stream = new TdsTlsHandshakeStream(inner, packetSize: 512, leaveInnerStreamOpen: true);

        var firstRead = new byte[16];
        stream.ReadExactly(firstRead);
        CollectionAssert.AreEqual(firstPayload, firstRead);

        var secondRead = new byte[16];
        Assert.ThrowsExactly<EndOfStreamException>(() => stream.Read(secondRead));
        Assert.ThrowsExactly<EndOfStreamException>(() => stream.Read(secondRead));

        inner.SwitchToAfterResetChunks();
        stream.SwitchToRaw();
        Assert.AreEqual(0, stream.RetainedReadBufferLength);

        var rawBuffer = new byte[8];
        var rawRead = stream.Read(rawBuffer);
        Assert.AreEqual(8, rawRead);
        CollectionAssert.AreEqual("raw-sync"u8.ToArray(), rawBuffer);
    }

    [TestMethod]
    public async Task TdsTlsHandshakeStream_SwitchToRaw_ReleasesReadBufferImmediatelyOrOnceDrained()
    {
        // Case 1: buffer already drained when SwitchToRaw() is called.
        var largePayload = new byte[4096];
        Random.Shared.NextBytes(largePayload);
        using (var inner = new MemoryStream([.. CreatePreLoginPacket(largePayload), .. "tail-1"u8]))
        using (var stream = new TdsTlsHandshakeStream(inner, packetSize: 4096))
        {
            var handshakeBytes = new byte[largePayload.Length];
            await stream.ReadExactlyAsync(handshakeBytes);
            CollectionAssert.AreEqual(largePayload, handshakeBytes);
            Assert.IsGreaterThanOrEqualTo(largePayload.Length, stream.RetainedReadBufferLength);

            stream.SwitchToRaw();
            Assert.AreEqual(0, stream.RetainedReadBufferLength);

            var rawTail = new byte[6];
            Assert.AreEqual(6, await stream.ReadAsync(rawTail));
            CollectionAssert.AreEqual("tail-1"u8.ToArray(), rawTail);
        }

        // Case 2: buffered bytes remain when SwitchToRaw() is called — preserved, then released on drain.
        var framedPayload = "0123456789ABCDEF"u8.ToArray();
        using (var inner = new MemoryStream([.. CreatePreLoginPacket(framedPayload), .. "after-raw"u8]))
        using (var stream = new TdsTlsHandshakeStream(inner, packetSize: 512))
        {
            var firstPart = new byte[6];
            Assert.AreEqual(6, await stream.ReadAsync(firstPart));
            CollectionAssert.AreEqual("012345"u8.ToArray(), firstPart);
            Assert.IsGreaterThanOrEqualTo(framedPayload.Length, stream.RetainedReadBufferLength);

            stream.SwitchToRaw();
            Assert.IsGreaterThanOrEqualTo(framedPayload.Length, stream.RetainedReadBufferLength);

            var secondPart = new byte[10];
            Assert.AreEqual(10, await stream.ReadAsync(secondPart));
            CollectionAssert.AreEqual("6789ABCDEF"u8.ToArray(), secondPart);
            Assert.AreEqual(0, stream.RetainedReadBufferLength);

            var rawPart = new byte[9];
            Assert.AreEqual(9, await stream.ReadAsync(rawPart));
            CollectionAssert.AreEqual("after-raw"u8.ToArray(), rawPart);
        }
    }

    [TestMethod]
    public async Task TdsPacketWriter_WriteSinglePacketDirectAsync_ConsumesSyncValueTaskSource()
    {
        foreach (var skipFlush in new[] { true, false })
        {
            using var stream = new SyncValueTaskSourceWriteStream();
            using var writer = new TdsPacketWriter(stream, packetSize: 512, skipFlush: skipFlush);

            var frame1 = new byte[8 + 4];
            "PING"u8.CopyTo(frame1.AsSpan(8));
            await writer.WriteSinglePacketDirectAsync(TdsMessageType.SqlBatch, frame1, CancellationToken.None);

            Assert.AreEqual(1, stream.GetResultCount);
            Assert.AreEqual(skipFlush ? 0 : 1, stream.FlushCount);

            var frame2 = new byte[8 + 4];
            "PONG"u8.CopyTo(frame2.AsSpan(8));
            await writer.WriteSinglePacketDirectAsync(TdsMessageType.SqlBatch, frame2, CancellationToken.None);

            Assert.AreEqual(2, stream.GetResultCount);
            Assert.AreEqual(skipFlush ? 0 : 2, stream.FlushCount);
            Assert.AreEqual(2, stream.WrittenFrames.Count);
            Assert.AreEqual(TdsMessageType.SqlBatch, stream.WrittenFrames[0][0]);
            Assert.AreEqual(1, stream.WrittenFrames[0][1]);
            Assert.AreEqual(frame1.Length, BinaryPrimitives.ReadUInt16BigEndian(stream.WrittenFrames[0].AsSpan(2)));
            CollectionAssert.AreEqual("PING"u8.ToArray(), stream.WrittenFrames[0][8..]);
            CollectionAssert.AreEqual("PONG"u8.ToArray(), stream.WrittenFrames[1][8..]);
        }
    }

    [TestMethod]
    public async Task BeginTransactionAsync_OnBrokenConnectionMidTransaction_SurfacesFatalError()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using CancellationTokenSource serverStop = new(TimeSpan.FromSeconds(10));

        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(serverStop.Token);
            await using var stream = client.GetStream();
            await CompleteLoginAsync(stream, serverStop.Token);
            var reader = new TdsPacketReader(stream);
            using var writer = new TdsPacketWriter(stream, 4096);

            // Handle BEGIN TRANSACTION and return ENVCHANGE(BeginTransaction) + DONE(0).
            var beginMessage = await reader.ReadMessageAsync(serverStop.Token);
            Assert.AreEqual(TdsMessageType.SqlBatch, beginMessage.Type);
            await writer.WriteMessageAsync(
                TdsMessageType.TabularResult,
                BuildBeginTransactionResponse(0x0102030405060708L),
                serverStop.Token);

            // Read the next query inside the transaction, then drop the TCP connection abruptly.
            _ = await reader.ReadMessageAsync(serverStop.Token);
            client.Client.Shutdown(SocketShutdown.Both);
            client.Close();
        });

        await using var connection = await MsSqlClient.ConnectAsync(TestOptions(port), serverStop.Token);
        await using var transaction = await connection.BeginTransactionAsync(serverStop.Token);

        Assert.IsTrue(connection.HasActiveTransaction);
        Assert.IsTrue(connection.IsUsable);

        // While the connection is healthy, starting a nested transaction still fails with InvalidOperationException.
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(
            () => connection.BeginTransactionAsync(serverStop.Token).AsTask());

        // Trigger the fatal mid-transaction disconnect.
        var queryError = await Assert.ThrowsAsync<IOException>(
            () => connection.QueryAsync("SELECT 1", serverStop.Token).AsTask());
        Assert.IsTrue(connection.HasActiveTransaction);
        Assert.IsFalse(connection.IsUsable);

        // Calling BeginTransactionAsync on the broken connection must surface the fatal connection error,
        // not misleadingly report "A transaction is already active."
        var beginError = await Assert.ThrowsAsync<IOException>(
            () => connection.BeginTransactionAsync(serverStop.Token).AsTask());
        Assert.AreSame(queryError, beginError);

        // Disposing the transaction on a broken connection remains a clean no-op.
        await transaction.DisposeAsync();
        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    private static byte[] CreatePreLoginHeader(int payloadLength)
    {
        var header = new byte[8];
        header[0] = TdsMessageType.PreLogin;
        header[1] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), checked((ushort)(payloadLength + 8)));
        header[6] = 1;
        return header;
    }

    private static byte[] CreatePreLoginPacket(ReadOnlySpan<byte> payload)
    {
        var packet = new byte[8 + payload.Length];
        CreatePreLoginHeader(payload.Length).CopyTo(packet);
        payload.CopyTo(packet.AsSpan(8));
        return packet;
    }

    private static MsSqlConnectOptions TestOptions(int port) => new()
    {
        Host = "127.0.0.1",
        Port = port,
        Username = "sa",
        Password = "secret",
        Database = "test",
        EncryptionMode = MsSqlEncryptionMode.Disable,
    };

    private static async Task CompleteLoginAsync(Stream stream, CancellationToken cancellationToken)
    {
        var reader = new TdsPacketReader(stream);
        Assert.AreEqual(TdsMessageType.PreLogin, (await reader.ReadMessageAsync(cancellationToken)).Type);
        using var writer = new TdsPacketWriter(stream, 4096);
        await writer.WriteMessageAsync(
            TdsMessageType.TabularResult,
            TdsPreLogin.Encode(TdsEncryptionLevel.NotSupported),
            cancellationToken);
        Assert.AreEqual(TdsMessageType.Login7, (await reader.ReadMessageAsync(cancellationToken)).Type);

        ArrayBufferWriter<byte> body = new();
        body.WriteByte(1);
        body.Write("\x04\x00\x00\x74"u8);
        body.WriteBVarChar("SQL Server");
        body.WriteByte(16);
        body.WriteByte(0);
        body.WriteUInt16BigEndian(1000);
        ArrayBufferWriter<byte> response = new();
        response.WriteByte(TdsTokenType.LoginAck);
        response.WriteUInt16LittleEndian((ushort)body.WrittenCount);
        response.Write(body.WrittenSpan);
        WriteDone(response, 0);
        await writer.WriteMessageAsync(TdsMessageType.TabularResult, response.WrittenMemory, cancellationToken);
    }

    private static byte[] BuildBeginTransactionResponse(long descriptor)
    {
        ArrayBufferWriter<byte> response = new();
        response.WriteByte(TdsTokenType.EnvironmentChange);
        response.WriteUInt16LittleEndian(11);
        response.WriteByte(TdsEnvironmentChange.BeginTransaction);
        response.WriteByte(8);
        response.WriteInt64LittleEndian(descriptor);
        response.WriteByte(0);
        WriteDone(response, 0);
        return response.WrittenMemory.ToArray();
    }

    private static void WriteDone(ArrayBufferWriter<byte> response, TdsDoneStatus status)
    {
        response.WriteByte(TdsTokenType.Done);
        response.WriteUInt16LittleEndian((ushort)status);
        response.WriteUInt16LittleEndian(0);
        response.WriteInt64LittleEndian(0);
    }

    private sealed class TrackingDisposeStream : Stream
    {
        private bool _disposed;

        internal int DisposeCount { get; private set; }

        internal int DisposeAsyncCount { get; private set; }

        public override bool CanRead => !_disposed;

        public override bool CanSeek => false;

        public override bool CanWrite => !_disposed;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => 0;

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _disposed = true;
                DisposeCount++;
            }

            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync()
        {
            _disposed = true;
            DisposeAsyncCount++;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class ScriptedReadStream : Stream
    {
        private readonly Queue<byte[]> _chunks;
        private readonly Queue<byte[]> _afterResetChunks;
        private byte[]? _current;
        private int _offset;

        internal ScriptedReadStream(IEnumerable<byte[]> initialChunks, IEnumerable<byte[]> afterResetChunks)
        {
            _chunks = new Queue<byte[]>(initialChunks);
            _afterResetChunks = new Queue<byte[]>(afterResetChunks);
        }

        internal void SwitchToAfterResetChunks()
        {
            _chunks.Clear();
            _current = null;
            _offset = 0;
            while (_afterResetChunks.TryDequeue(out var chunk))
            {
                _chunks.Enqueue(chunk);
            }
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            while (_current is null || _offset >= _current.Length)
            {
                if (!_chunks.TryDequeue(out _current))
                {
                    return 0;
                }

                _offset = 0;
            }

            var copied = Math.Min(buffer.Length, _current.Length - _offset);
            _current.AsSpan(_offset, copied).CopyTo(buffer);
            _offset += copied;
            return copied;
        }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default) =>
            new(Read(buffer.Span));

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class SyncValueTaskSourceWriteStream : Stream, IValueTaskSource
    {
        private ManualResetValueTaskSourceCore<bool> _core;
        private bool _pendingConsumption;

        internal int GetResultCount { get; private set; }

        internal int FlushCount { get; private set; }

        internal List<byte[]> WrittenFrames { get; } = [];

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => FlushCount++;

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            FlushCount++;
            return Task.CompletedTask;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            WrittenFrames.Add(buffer.AsSpan(offset, count).ToArray());

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            Assert.IsFalse(
                _pendingConsumption,
                "Previous IValueTaskSource was never consumed via GetResult(token) before reuse.");
            WrittenFrames.Add(buffer.ToArray());
            _core.Reset();
            _pendingConsumption = true;
            _core.SetResult(true);
            return new ValueTask(this, _core.Version);
        }

        public void GetResult(short token)
        {
            _core.GetResult(token);
            _pendingConsumption = false;
            GetResultCount++;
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
