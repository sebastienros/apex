using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Linq.Expressions;
using System.Net.Sockets;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Text;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz;

internal ref struct FuzzByteCursor
{
    private readonly ReadOnlySpan<byte> _data;
    private int _pos;

    internal FuzzByteCursor(ReadOnlySpan<byte> data)
    {
        _data = data;
        _pos = 0;
    }

    internal int Remaining => _data.Length - _pos;

    internal byte NextByte() => _pos < _data.Length ? _data[_pos++] : (byte)0;

    internal ushort NextUInt16()
    {
        var lo = NextByte();
        var hi = NextByte();
        return (ushort)(lo | (hi << 8));
    }

    internal int NextInt32()
    {
        var b0 = NextByte();
        var b1 = NextByte();
        var b2 = NextByte();
        var b3 = NextByte();
        return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
    }

    internal ReadOnlySpan<byte> NextSlice(int maxLength)
    {
        if (_pos >= _data.Length || maxLength <= 0)
        {
            return [];
        }

        var len = Math.Min(maxLength, _data.Length - _pos);
        var slice = _data.Slice(_pos, len);
        _pos += len;
        return slice;
    }

    internal ReadOnlySpan<byte> Rest()
    {
        if (_pos >= _data.Length)
        {
            return [];
        }

        var slice = _data[_pos..];
        _pos = _data.Length;
        return slice;
    }
}

/// <summary>
/// Thread-safe TimeProvider that delegates timers/timestamps to TimeProvider.System while allowing
/// instantaneous UTC clock advancement to trigger IdleTimeout / MaximumLifetime expiration without wall-clock sleeps.
/// </summary>
internal sealed class ChaosTimeProvider : TimeProvider
{
    private long _utcAdvanceTicks;

    public override DateTimeOffset GetUtcNow() =>
        base.GetUtcNow() + TimeSpan.FromTicks(Interlocked.Read(ref _utcAdvanceTicks));

    internal void AdvanceUtc(TimeSpan delta) =>
        Interlocked.Add(ref _utcAdvanceTicks, delta.Ticks);
}

internal static class TdsFuzzHarness
{
    internal const string SentinelPrefix = "SELECT /*SENTINEL*/ ";

    internal static readonly int[] ChunkSizes = [1, 3, 7, 17, 64, 256, 1024, int.MaxValue];
    internal static readonly int[] ClientPacketSizes = [512, 1024, 4096, 8000];
    internal static readonly int[] ServerPacketSizes = [16, 64, 512, 4096];

    internal static readonly Func<Stream, TdsEncryptionLevel, int, bool, CancellationToken, ValueTask<TdsPreLoginResponse>> ExchangePreLogin =
        typeof(MsSqlConnection)
            .GetMethod("ExchangePreLoginAsync", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<Stream, TdsEncryptionLevel, int, bool, CancellationToken, ValueTask<TdsPreLoginResponse>>>();

    internal static readonly Func<MsSqlConnectOptions, Socket, Stream, bool, Version?, TdsFedAuthLogin?, MsSqlConnection> CreateConnection =
        BuildConnectionFactory();

    internal static readonly Func<MsSqlConnection, CancellationToken, ValueTask<MsSqlRoutingInfo?>> InitializeConnection =
        typeof(MsSqlConnection)
            .GetMethod("InitializeAsync", BindingFlags.Instance | BindingFlags.NonPublic)!
            .CreateDelegate<Func<MsSqlConnection, CancellationToken, ValueTask<MsSqlRoutingInfo?>>>();

    private static readonly Action<MsSqlPool, SqlConnectionPool<MsSqlConnection>> s_setPoolField =
        BuildFieldSetter<MsSqlPool, SqlConnectionPool<MsSqlConnection>>("_pool")!;

    private static Func<MsSqlConnectOptions, Socket, Stream, bool, Version?, TdsFedAuthLogin?, MsSqlConnection> BuildConnectionFactory()
    {
        var ctor = typeof(MsSqlConnection).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic,
            binder: null,
            types:
            [
                typeof(MsSqlConnectOptions),
                typeof(Socket),
                typeof(Stream),
                typeof(bool),
                typeof(Version),
                typeof(TdsFedAuthLogin?),
            ],
            modifiers: null)!;

        var p0 = Expression.Parameter(typeof(MsSqlConnectOptions), "options");
        var p1 = Expression.Parameter(typeof(Socket), "socket");
        var p2 = Expression.Parameter(typeof(Stream), "stream");
        var p3 = Expression.Parameter(typeof(bool), "secure");
        var p4 = Expression.Parameter(typeof(Version), "preLoginVersion");
        var p5 = Expression.Parameter(typeof(TdsFedAuthLogin?), "fedAuth");

        var body = Expression.New(ctor, p0, p1, p2, p3, p4, p5);
        return Expression
            .Lambda<Func<MsSqlConnectOptions, Socket, Stream, bool, Version?, TdsFedAuthLogin?, MsSqlConnection>>(
                body, p0, p1, p2, p3, p4, p5)
            .Compile();
    }

    internal static Action<TTarget, TValue>? BuildFieldSetter<TTarget, TValue>(string fieldName)
    {
        var field = typeof(TTarget).GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic);
        if (field is null || field.FieldType != typeof(TValue))
        {
            return null;
        }

        var dm = new DynamicMethod(
            $"Set_{typeof(TTarget).Name}_{fieldName}",
            typeof(void),
            [typeof(TTarget), typeof(TValue)],
            typeof(TTarget),
            skipVisibility: true);
        var il = dm.GetILGenerator();
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Ldarg_1);
        il.Emit(OpCodes.Stfld, field);
        il.Emit(OpCodes.Ret);
        return dm.CreateDelegate<Action<TTarget, TValue>>();
    }

    internal static MsSqlPool WrapPool(SqlConnectionPool<MsSqlConnection> innerPool)
    {
        var wrapper = (MsSqlPool)RuntimeHelpers.GetUninitializedObject(typeof(MsSqlPool));
        s_setPoolField(wrapper, innerPool);
        return wrapper;
    }

    internal static MsSqlConnectOptions CreateOptions(int packetSize = 4096) =>
        new()
        {
            Host = "fuzz-host",
            Port = 1433,
            Username = "sa",
            Password = "fuzz-password",
            Database = "master",
            EncryptionMode = MsSqlEncryptionMode.Disable,
            ConnectTimeout = TimeSpan.Zero,
            PacketSize = packetSize,
            StringCacheCapacity = 16,
            StringCacheMaximumByteLength = 64,
        };

    internal static async ValueTask<MsSqlConnection> OpenScriptedConnectionAsync(
        ScriptedTdsController controller,
        MsSqlConnectOptions options,
        CancellationToken cancellationToken)
    {
        FakeConnectedSocket.EnsureVerified();
        var stream = controller.CreateStream();
        try
        {
            var preLogin = await ExchangePreLogin(
                stream,
                TdsEncryptionLevel.NotSupported,
                options.PacketSize,
                false,
                cancellationToken).ConfigureAwait(false);

            var socket = FakeConnectedSocket.Create();
            var conn = CreateConnection(options, socket, stream, true, preLogin.ServerVersion, null);
            conn.InfoMessage += static _ => { };
            try
            {
                var routing = await InitializeConnection(conn, cancellationToken).ConfigureAwait(false);
                if (routing is not null)
                {
                    throw new InvalidOperationException("Unexpected routing redirect in scripted handshake.");
                }

                return conn;
            }
            catch
            {
                await conn.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal static MsSqlConnection CreateRawConnection(
        Stream stream,
        MsSqlConnectOptions options,
        Version? preLoginVersion = null,
        TdsFedAuthLogin? fedAuth = null)
    {
        FakeConnectedSocket.EnsureVerified();
        var socket = FakeConnectedSocket.Create();
        var conn = CreateConnection(options, socket, stream, true, preLoginVersion, fedAuth);
        conn.InfoMessage += static _ => { };
        return conn;
    }

    internal static async Task RunSentinelProbeAsync(ISqlClient client, int nonce, string context)
    {
        var sql = string.Create(CultureInfo.InvariantCulture, $"{SentinelPrefix}{nonce}");
        SqlRowSet rows;
        try
        {
            rows = await client.QueryAsync(sql, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"SENTINEL FAILURE ({context}, nonce={nonce}): probe threw {ex.GetType().Name}: {ex.Message}",
                ex);
        }

        if (rows.Count != 1 || rows.Columns.Count != 1 || rows.Next is not null)
        {
            throw new InvalidOperationException(
                $"SENTINEL FAILURE ({context}, nonce={nonce}): unexpected shape count={rows.Count}, cols={rows.Columns.Count}, hasNext={rows.Next is not null}.");
        }

        if (rows[0].IsNull(0))
        {
            throw new InvalidOperationException(
                $"SENTINEL FAILURE ({context}, nonce={nonce}): sentinel column was NULL.");
        }

        var actual = rows[0].GetInt32(0);
        if (actual != nonce)
        {
            throw new InvalidOperationException(
                $"SENTINEL DESYNC ({context}): expected nonce {nonce}, got {actual}.");
        }
    }

    internal static void RunSentinelProbe(ISqlClient client, int nonce, string context) =>
        RunSentinelProbeAsync(client, nonce, context).GetAwaiter().GetResult();

    internal static bool IsExpectedNativeError(Exception ex)
    {
        if (ex is AggregateException agg && agg.InnerExceptions.Count == 1)
        {
            ex = agg.InnerExceptions[0];
        }

        return ex is InvalidDataException
            or EndOfStreamException
            or MsSqlException
            or SqlClientException
            or AuthenticationException
            or NotSupportedException
            or IOException
            or OperationCanceledException
            or ObjectDisposedException
            or TimeoutException;
    }

    /// <summary>
    /// Zero-syscall, zero-OS-handle connected Socket stand-in so MsSqlConnection.IsUsable
    /// and IsReadyForPool faithfully reflect real lifecycle transitions.
    /// </summary>
    internal sealed class FakeConnectedSocket : Socket
    {
        private static readonly Action<Socket, bool> s_setConnected = BuildSocketFieldSetter<bool>("_isConnected");
        private static readonly Action<Socket, bool>? s_setDisposedBool = TryBuildSocketFieldSetter<bool>("_disposed");
        private static readonly Action<Socket, int>? s_setDisposedInt = TryBuildSocketFieldSetter<int>("_disposed");
        private static readonly Action<Socket, SafeSocketHandle>? s_setHandle = TryBuildSocketFieldSetter<SafeSocketHandle>("_handle");
        private static readonly SafeSocketHandle s_dummyOpenHandle = CreateDummyOpenHandle();
        private static bool s_verified;

        private FakeConnectedSocket()
            : base(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
        }

        private static SafeSocketHandle CreateDummyOpenHandle()
        {
            var handle = new SafeSocketHandle(new IntPtr(1), ownsHandle: false);
            GC.SuppressFinalize(handle);
            return handle;
        }

        internal static void EnsureVerified()
        {
            if (Volatile.Read(ref s_verified))
            {
                return;
            }

            var probe = Create();
            if (!probe.Connected)
            {
                throw new InvalidOperationException("FakeConnectedSocket must report Connected == true before Dispose.");
            }

            probe.Dispose();
            if (probe.Connected)
            {
                throw new InvalidOperationException("FakeConnectedSocket must report Connected == false after Dispose.");
            }

            Volatile.Write(ref s_verified, true);
        }

        internal static FakeConnectedSocket Create()
        {
            var socket = (FakeConnectedSocket)RuntimeHelpers.GetUninitializedObject(typeof(FakeConnectedSocket));
            GC.SuppressFinalize(socket);
            s_setHandle?.Invoke(socket, s_dummyOpenHandle);
            s_setConnected(socket, true);
            return socket;
        }

        protected override void Dispose(bool disposing)
        {
            s_setConnected(this, false);
            s_setDisposedBool?.Invoke(this, true);
            s_setDisposedInt?.Invoke(this, 1);
        }

        private static Action<Socket, T> BuildSocketFieldSetter<T>(string fieldName) =>
            TryBuildSocketFieldSetter<T>(fieldName)
            ?? throw new MissingFieldException(typeof(Socket).FullName, fieldName);

        private static Action<Socket, T>? TryBuildSocketFieldSetter<T>(string fieldName) =>
            BuildFieldSetter<Socket, T>(fieldName);
    }
}

internal readonly record struct ScriptedResponseSpec(
    byte Profile,
    byte Arg,
    byte AttentionFault = 0,
    bool OmitPrepHandle = false,
    byte[]? RawPayload = null);

internal sealed class ScriptedTdsController
{
    private readonly object _gate = new();
    private readonly Queue<ScriptedResponseSpec> _responses = new();
    private readonly List<ScriptedTdsStream> _streams = [];
    private readonly int _chunkSize;
    private readonly int _serverPacketSize;
    private readonly int _loginPacketSize;
    private readonly bool _yieldOnAsyncRead;
    private byte _nextBeginTxFault;
    private CancellationTokenSource? _midReadCts;
    private int _midReadCountdown;
    private bool _quietSentinelMode;

    internal ScriptedTdsController(
        int chunkSize,
        int serverPacketSize,
        int loginPacketSize,
        bool yieldOnAsyncRead = false)
    {
        _chunkSize = chunkSize;
        _serverPacketSize = serverPacketSize;
        _loginPacketSize = loginPacketSize;
        _yieldOnAsyncRead = yieldOnAsyncRead;
    }

    internal bool YieldOnAsyncRead => _yieldOnAsyncRead && !Volatile.Read(ref _quietSentinelMode);

    internal ScriptedTdsStream CreateStream()
    {
        var stream = new ScriptedTdsStream(this, _chunkSize, _serverPacketSize, _loginPacketSize);
        lock (_gate)
        {
            _streams.Add(stream);
        }

        return stream;
    }

    internal void EnqueueResponse(
        byte profile,
        byte arg,
        byte attentionFault = 0,
        bool omitPrepHandle = false,
        byte[]? rawPayload = null)
    {
        lock (_gate)
        {
            _responses.Enqueue(new ScriptedResponseSpec(profile, arg, attentionFault, omitPrepHandle, rawPayload));
        }
    }

    internal void EnterSentinelMode()
    {
        Volatile.Write(ref _quietSentinelMode, true);
        ClearQueuedScripts();
    }

    internal void ClearQueuedScripts()
    {
        lock (_gate)
        {
            _responses.Clear();
            _nextBeginTxFault = 0;
            _midReadCts = null;
            _midReadCountdown = 0;
        }
    }

    internal void SetNextBeginTxFault(byte fault)
    {
        lock (_gate)
        {
            _nextBeginTxFault = fault;
        }
    }

    internal byte TakeBeginTxFault()
    {
        lock (_gate)
        {
            var f = _nextBeginTxFault;
            _nextBeginTxFault = 0;
            return f;
        }
    }

    internal ScriptedResponseSpec TakeResponseSpec()
    {
        lock (_gate)
        {
            return _responses.Count > 0
                ? _responses.Dequeue()
                : new ScriptedResponseSpec(Profile: 0, Arg: 0);
        }
    }

    internal void ArmMidReadCancel(CancellationTokenSource cts, int afterReads)
    {
        lock (_gate)
        {
            _midReadCts = cts;
            _midReadCountdown = Math.Max(1, afterReads);
        }
    }

    internal void ClearMidReadCancel()
    {
        lock (_gate)
        {
            _midReadCts = null;
            _midReadCountdown = 0;
        }
    }

    internal CancellationTokenSource? OnStreamReadDelivered()
    {
        lock (_gate)
        {
            if (_midReadCts is null || _midReadCountdown <= 0)
            {
                return null;
            }

            _midReadCountdown--;
            if (_midReadCountdown == 0)
            {
                var cts = _midReadCts;
                _midReadCts = null;
                return cts;
            }

            return null;
        }
    }

    internal bool AllStreamsDisposed()
    {
        lock (_gate)
        {
            foreach (var stream in _streams)
            {
                if (!stream.IsDisposed)
                {
                    return false;
                }
            }

            return true;
        }
    }

    internal void VerifyAllStreamsDisposed()
    {
        if (!AllStreamsDisposed())
        {
            throw new InvalidOperationException(
                "Pool hygiene violation: a physical ScriptedTdsStream was not disposed after pool.DisposeAsync().");
        }
    }
}

/// <summary>
/// Thread-safe, zero-socket, in-memory TDS server stream supporting rich TDS response profiles,
/// multi-result sets, all scalar/LOB/special types, overflow RowCounts, errors, transactions,
/// prepared statements, attention packets, and optional async yield interleaving.
/// </summary>
internal sealed class ScriptedTdsStream : Stream
{
    private readonly object _sync = new();
    private readonly ScriptedTdsController _controller;
    private readonly int _chunkSize;
    private readonly int _serverPacketSize;
    private readonly int _loginPacketSize;
    private readonly ArrayBufferWriter<byte> _rxMessage = new();
    private byte[] _rxBuf = new byte[512];
    private int _rxOffset;
    private int _rxCount;
    private byte _rxMessageType;
    private byte[] _txBuf = new byte[2048];
    private int _txOffset;
    private int _txCount;
    private long _serverTxDescriptor;
    private long _nextTxDescriptor = 100;
    private int _nextPrepHandle = 1;
    private byte _pendingAttentionFault;
    private bool _severed;
    private bool _disposed;

    internal ScriptedTdsStream(
        ScriptedTdsController controller,
        int chunkSize,
        int serverPacketSize,
        int loginPacketSize)
    {
        _controller = controller;
        _chunkSize = chunkSize <= 0 ? int.MaxValue : chunkSize;
        _serverPacketSize = serverPacketSize;
        _loginPacketSize = loginPacketSize;
    }

    internal bool IsDisposed
    {
        get
        {
            lock (_sync)
            {
                return _disposed;
            }
        }
    }

    public override bool CanRead => true;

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

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        lock (_sync)
        {
            _disposed = true;
            _severed = true;
            _txCount = 0;
            _txOffset = 0;
        }

        base.Dispose(disposing);
    }

    public override ValueTask DisposeAsync()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
        return ValueTask.CompletedTask;
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        int toCopy;
        CancellationTokenSource? ctsToCancel = null;
        lock (_sync)
        {
            if (_disposed || _txCount <= 0 || buffer.IsEmpty)
            {
                return 0;
            }

            toCopy = Math.Min(Math.Min(_txCount, buffer.Length), _chunkSize);
            _txBuf.AsSpan(_txOffset, toCopy).CopyTo(buffer);
            _txOffset += toCopy;
            _txCount -= toCopy;
            if (_txCount == 0)
            {
                _txOffset = 0;
            }

            if (!_severed && toCopy > 0)
            {
                ctsToCancel = _controller.OnStreamReadDelivered();
            }
        }

        if (ctsToCancel is not null)
        {
            try
            {
                ctsToCancel.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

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

        if (_controller.YieldOnAsyncRead)
        {
            return ReadYieldingAsync(buffer, cancellationToken);
        }

        return new ValueTask<int>(Read(buffer.Span));
    }

    private async ValueTask<int> ReadYieldingAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        await Task.Yield();
        cancellationToken.ThrowIfCancellationRequested();
        return Read(buffer.Span);
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count) =>
        Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (_severed || buffer.IsEmpty)
            {
                return;
            }

            AppendRx(buffer);
            ProcessIncomingPacketsLocked();
        }
    }

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled(cancellationToken);
        }

        Write(buffer.Span);
        return ValueTask.CompletedTask;
    }

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled(cancellationToken);
        }

        Write(buffer.AsSpan(offset, count));
        return Task.CompletedTask;
    }

    private void AppendRx(ReadOnlySpan<byte> data)
    {
        if (_rxOffset > 0 && _rxBuf.Length - (_rxOffset + _rxCount) < data.Length)
        {
            Buffer.BlockCopy(_rxBuf, _rxOffset, _rxBuf, 0, _rxCount);
            _rxOffset = 0;
        }

        if (_rxBuf.Length - (_rxOffset + _rxCount) < data.Length)
        {
            var nextSize = Math.Max(_rxBuf.Length * 2, _rxCount + data.Length);
            var grown = new byte[nextSize];
            Buffer.BlockCopy(_rxBuf, _rxOffset, grown, 0, _rxCount);
            _rxBuf = grown;
            _rxOffset = 0;
        }

        data.CopyTo(_rxBuf.AsSpan(_rxOffset + _rxCount));
        _rxCount += data.Length;
    }

    private void EnqueueTx(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        if (_txOffset > 0 && _txBuf.Length - (_txOffset + _txCount) < data.Length)
        {
            Buffer.BlockCopy(_txBuf, _txOffset, _txBuf, 0, _txCount);
            _txOffset = 0;
        }

        if (_txBuf.Length - (_txOffset + _txCount) < data.Length)
        {
            var nextSize = Math.Max(_txBuf.Length * 2, _txCount + data.Length);
            var grown = new byte[nextSize];
            Buffer.BlockCopy(_txBuf, _txOffset, grown, 0, _txCount);
            _txBuf = grown;
            _txOffset = 0;
        }

        data.CopyTo(_txBuf.AsSpan(_txOffset + _txCount));
        _txCount += data.Length;
    }

    private void ProcessIncomingPacketsLocked()
    {
        while (_rxCount >= 8)
        {
            var header = _rxBuf.AsSpan(_rxOffset, 8);
            var msgType = header[0];
            var status = header[1];
            int packetLen = BinaryPrimitives.ReadUInt16BigEndian(header[2..]);
            if (packetLen < 8)
            {
                throw new InvalidOperationException(
                    $"Client sent invalid TDS packet length {packetLen} (< 8).");
            }

            if (_rxCount < packetLen)
            {
                break;
            }

            if (_rxMessage.WrittenCount == 0)
            {
                _rxMessageType = msgType;
            }

            var payloadLen = packetLen - 8;
            if (payloadLen > 0)
            {
                _rxMessage.Write(_rxBuf.AsSpan(_rxOffset + 8, payloadLen));
            }

            _rxOffset += packetLen;
            _rxCount -= packetLen;
            if (_rxCount == 0)
            {
                _rxOffset = 0;
            }

            if ((status & 0x01) != 0)
            {
                var completeType = _rxMessageType;
                var completePayload = _rxMessage.WrittenSpan;
                HandleClientMessageLocked(completeType, completePayload);
                _rxMessage.ResetWrittenCount();
            }
        }
    }

    private void HandleClientMessageLocked(byte msgType, ReadOnlySpan<byte> payload)
    {
        switch (msgType)
        {
            case TdsMessageType.PreLogin:
                EnqueueFramed(TdsPreLogin.Encode(TdsEncryptionLevel.NotSupported));
                break;

            case TdsMessageType.Login7:
                EnqueueFramed(BuildLoginAck(_loginPacketSize));
                break;

            case TdsMessageType.Attention:
                HandleAttentionLocked();
                break;

            case TdsMessageType.SqlBatch:
                HandleSqlBatchLocked(payload);
                break;

            case TdsMessageType.Rpc:
                HandleRpcLocked(payload);
                break;

            default:
                throw new InvalidOperationException(
                    $"Client sent unexpected TDS message type 0x{msgType:X2}.");
        }
    }

    private void HandleAttentionLocked()
    {
        var fault = _pendingAttentionFault;
        _pendingAttentionFault = 0;

        if (_severed)
        {
            return;
        }

        switch (fault)
        {
            case 1:
                EnqueueFramed(BuildAttentionAckWithTrailingToken());
                _severed = true;
                break;

            case 2:
                _severed = true;
                break;

            default:
                EnqueueFramed(BuildDoneOnly(TdsDoneStatus.Attention));
                break;
        }
    }

    private void HandleSqlBatchLocked(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 22)
        {
            throw new InvalidOperationException(
                $"Client sent truncated SqlBatch ALL_HEADERS ({payload.Length} bytes).");
        }

        var clientTxDesc = BinaryPrimitives.ReadInt64LittleEndian(payload.Slice(10, 8));
        var sql = Encoding.Unicode.GetString(payload[22..]);

        if (sql.StartsWith(TdsFuzzHarness.SentinelPrefix, StringComparison.Ordinal))
        {
            if (_severed)
            {
                throw new InvalidOperationException(
                    "POOL POISONING: sentinel probe was dispatched on a severed physical connection!");
            }

            if (_txCount != 0)
            {
                throw new InvalidOperationException(
                    $"PROTOCOL DESYNC: sentinel probe arrived with {_txCount} unread response byte(s) still queued!");
            }

            if (clientTxDesc != 0)
            {
                throw new InvalidOperationException(
                    $"POOL POISONING: sentinel probe carried non-zero transaction descriptor {clientTxDesc} in ALL_HEADERS!");
            }

            if (_serverTxDescriptor != 0)
            {
                throw new InvalidOperationException(
                    $"POOL POISONING: sentinel probe ran on a connection with open server transaction {_serverTxDescriptor}!");
            }

            var nonce = int.Parse(sql.AsSpan(TdsFuzzHarness.SentinelPrefix.Length), CultureInfo.InvariantCulture);
            EnqueueFramed(BuildSingleIntRow(nonce));
            return;
        }

        if (_severed)
        {
            return;
        }

        if (string.Equals(sql, "BEGIN TRANSACTION", StringComparison.Ordinal))
        {
            var fault = _controller.TakeBeginTxFault();
            switch (fault)
            {
                case 1:
                    EnqueueFramed(BuildErrorOnly(3902, 16, "Cannot begin transaction."));
                    return;
                case 2:
                    EnqueueFramed(BuildDoneOnly(0));
                    return;
                case 3:
                    EnqueueFramed(BuildErrorOnly(20, 20, "Fatal error on BEGIN TRANSACTION."));
                    _severed = true;
                    return;
                default:
                    _serverTxDescriptor = ++_nextTxDescriptor;
                    EnqueueFramed(BuildBeginTxResponse(_serverTxDescriptor));
                    return;
            }
        }

        if (string.Equals(sql, "COMMIT TRANSACTION", StringComparison.Ordinal))
        {
            var oldTx = _serverTxDescriptor;
            _serverTxDescriptor = 0;
            EnqueueFramed(BuildEndTxResponse(TdsEnvironmentChange.CommitTransaction, oldTx));
            return;
        }

        if (string.Equals(sql, "ROLLBACK TRANSACTION", StringComparison.Ordinal))
        {
            var oldTx = _serverTxDescriptor;
            _serverTxDescriptor = 0;
            EnqueueFramed(BuildEndTxResponse(TdsEnvironmentChange.RollbackTransaction, oldTx));
            return;
        }

        var spec = _controller.TakeResponseSpec();
        EmitScriptedResponseLocked(spec, isRpc: false, isPrepExec: false);
    }

    private void HandleRpcLocked(ReadOnlySpan<byte> payload)
    {
        if (_severed)
        {
            return;
        }

        if (payload.Length < 28)
        {
            throw new InvalidOperationException(
                $"Client sent truncated RPC header ({payload.Length} bytes).");
        }

        var procId = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(24, 2));
        if (procId == TdsProcedureId.Unprepare)
        {
            EnqueueFramed(BuildRpcDoneOnly());
            return;
        }

        if (procId is TdsProcedureId.ExecuteSql or TdsProcedureId.PrepExec)
        {
            ReadOnlySpan<byte> markerSql = Encoding.Unicode.GetBytes("@named_p1");
            if (payload.IndexOf(markerSql) >= 0)
            {
                ReadOnlySpan<byte> markerDef = Encoding.Unicode.GetBytes("@named_p1 ");
                if (payload.IndexOf(markerDef) < 0)
                {
                    throw new InvalidOperationException(
                        "NAMED PARAMETER DROP: RPC SQL references '@named_p1' but parameter definitions omitted '@named_p1 ' (likely fell back to positional @P1 on pooled Lease/LeasePreparedStatement!).");
                }
            }
        }

        var spec = _controller.TakeResponseSpec();
        EmitScriptedResponseLocked(spec, isRpc: true, isPrepExec: procId == TdsProcedureId.PrepExec);
    }

    private void EmitScriptedResponseLocked(ScriptedResponseSpec spec, bool isRpc, bool isPrepExec)
    {
        _pendingAttentionFault = spec.AttentionFault;

        if (spec.RawPayload is not null)
        {
            EnqueueFramed(spec.RawPayload);
            return;
        }

        var profile = spec.Profile % 20;

        if (profile == 12)
        {
            ArrayBufferWriter<byte> partial = new();
            WriteIntAndStringColumns(partial);
            partial.WriteByte(TdsTokenType.Row);
            partial.WriteInt32LittleEndian(1);
            partial.WriteUInt16LittleEndian(20);
            partial.Write((ReadOnlySpan<byte>)[0x41, 0x00]);
            EnqueueRawPacket(TdsMessageType.TabularResult, endOfMessage: false, partial.WrittenSpan);
            _severed = true;
            return;
        }

        if (profile == 14)
        {
            if ((spec.Arg & 1) == 0)
            {
                EnqueueTx(TdsPacketFramer.Frame(BuildDoneOnly(0), TdsMessageType.SqlBatch, _serverPacketSize));
                _severed = true;
            }
            else
            {
                EnqueueTx([TdsMessageType.TabularResult, 0x01, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00]);
                _severed = true;
            }

            return;
        }

        ArrayBufferWriter<byte> w = new();
        var hadError = false;

        switch (profile)
        {
            case 0:
                WriteIntAndStringResult(w, 1 + (spec.Arg % 5), moreAfter: isRpc, isRpc: isRpc);
                break;

            case 1:
                WriteIntAndStringColumns(w);
                WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC1, 0, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 2:
                WriteIntAndStringResult(w, 2, moreAfter: true, isRpc: isRpc);
                WriteNbcPlpResult(w, rows: 2, moreAfter: true, isRpc: isRpc);
                WriteBitResult(w, moreAfter: isRpc, isRpc: isRpc);
                break;

            case 3:
                WriteAllAdoTypesResult(w, rows: 1 + (spec.Arg % 3), moreAfter: isRpc, isRpc: isRpc);
                break;

            case 4:
                WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC5, 1 + (spec.Arg % 50), isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 5:
                // Valid TDS DONE with RowCount > int.MaxValue (or int.MaxValue for batch accumulation overflow)
                long largeRowCount = (spec.Arg & 1) == 0
                    ? (long)int.MaxValue + 7
                    : int.MaxValue;
                WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC5, largeRowCount, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 6:
                hadError = true;
                WriteErrorToken(w, 50000, 1, 16, "Non-fatal fuzz error.");
                WriteDone(w, isRpc ? TdsDoneStatus.Error | TdsDoneStatus.More : TdsDoneStatus.Error, 0xC1, 0, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 7:
                hadError = true;
                WriteIntAndStringColumns(w);
                WriteIntAndStringRow(w, 1, "before_err");
                WriteErrorToken(w, 8134, 1, 16, "Divide by zero error encountered.");
                WriteDone(w, TdsDoneStatus.Error | TdsDoneStatus.More, 0xC1, 1, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                WriteBitResult(w, moreAfter: isRpc, isRpc: isRpc);
                break;

            case 8:
                hadError = true;
                if (_serverTxDescriptor != 0)
                {
                    var envType = (spec.Arg & 1) == 0
                        ? TdsEnvironmentChange.RollbackTransaction
                        : TdsEnvironmentChange.TransactionEnded;
                    WriteEnvChangeBytes(w, envType, ReadOnlySpan<byte>.Empty, _serverTxDescriptor);
                    _serverTxDescriptor = 0;
                }

                WriteErrorToken(w, 1205, 51, 13, "Transaction was deadlocked.");
                WriteDone(w, isRpc ? TdsDoneStatus.Error | TdsDoneStatus.More : TdsDoneStatus.Error, 0xC1, 0, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 9:
                hadError = true;
                WriteErrorToken(w, 20, 1, 20, "Fatal server error (severity 20).");
                WriteDone(w, isRpc ? TdsDoneStatus.Error | TdsDoneStatus.More : TdsDoneStatus.Error, 0xC1, 0, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                _severed = true;
                break;

            case 10:
                WriteInfoToken(w, 5701, 1, 0, "Changed database context to 'fuzzdb'.");
                WriteEnvChangeString(w, TdsEnvironmentChange.Database, "fuzzdb", "master");
                WriteEnvChangeString(w, TdsEnvironmentChange.PacketSize, (spec.Arg & 1) == 0 ? "1024" : "4096", "4096");
                WriteIntAndStringColumns(w);
                w.WriteByte(TdsTokenType.Order);
                w.WriteUInt16LittleEndian(2);
                w.WriteUInt16LittleEndian(1);
                w.WriteByte(TdsTokenType.TableName);
                w.WriteUInt16LittleEndian(0);
                w.WriteByte(TdsTokenType.ColumnInfo);
                w.WriteUInt16LittleEndian(0);
                WriteIntAndStringRow(w, 10, "skip_ok");
                WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC1, 1, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 11:
                var rowCount = 4 + (spec.Arg % 17);
                WriteSingleIntColumn(w, "n");
                for (var i = 1; i <= rowCount; i++)
                {
                    w.WriteByte(TdsTokenType.Row);
                    w.WriteInt32LittleEndian(i);
                }

                WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC1, rowCount, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 13:
                WriteIntAndStringColumns(w);
                WriteIntAndStringRow(w, 1, "pre_corrupt");
                w.WriteByte(0x66);
                w.Write(new byte[32]);
                WriteDone(w, 0, 0xC1, 1, TdsTokenType.Done);
                EnqueueFramed(w.WrittenSpan);
                return;

            case 15:
                if (_serverTxDescriptor == 0)
                {
                    _serverTxDescriptor = ++_nextTxDescriptor;
                    WriteEnvChangeBeginTx(w, _serverTxDescriptor);
                }

                WriteSingleIntColumn(w, "tx");
                w.WriteByte(TdsTokenType.Row);
                w.WriteInt32LittleEndian(1);
                WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC1, 1, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 16:
                WriteNbcPlpResult(w, rows: 3, moreAfter: isRpc, isRpc: isRpc);
                break;

            case 17:
                // Multi-statement DML DONE sequence
                WriteDone(w, TdsDoneStatus.More | TdsDoneStatus.Count, 0xC4, 3, TdsTokenType.DoneInProc);
                WriteDone(w, TdsDoneStatus.More | TdsDoneStatus.Count, 0xC5, 5, TdsTokenType.DoneProc);
                WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC6, 2, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                break;

            case 18:
                // SELECT DONE (CurCmd=0xC1) followed by DML DONE + final result set
                WriteDone(w, TdsDoneStatus.More | TdsDoneStatus.Count, 0xC1, 0, TdsTokenType.DoneInProc);
                WriteDone(w, TdsDoneStatus.More | TdsDoneStatus.Count, 0xC5, 4, TdsTokenType.DoneInProc);
                WriteIntAndStringResult(w, 1, moreAfter: isRpc, isRpc: isRpc);
                break;

            default:
                // Profile 19: Empty + non-empty + NULL strings & binaries for GetBytes / GetChars edge cases
                WriteBytesAndCharsEdgeResult(w, moreAfter: isRpc, isRpc: isRpc);
                break;
        }

        if (isRpc)
        {
            w.WriteByte(TdsTokenType.ReturnStatus);
            w.WriteInt32LittleEndian(hadError ? -1 : 0);
            if (isPrepExec && !hadError && !spec.OmitPrepHandle)
            {
                WritePrepHandleReturnValue(w, _nextPrepHandle++);
            }

            WriteDone(w, hadError ? TdsDoneStatus.Error : 0, 0xE0, 0, TdsTokenType.DoneProc);
        }

        EnqueueFramed(w.WrittenSpan);
    }

    private void EnqueueFramed(ReadOnlySpan<byte> payload)
    {
        EnqueueTx(TdsPacketFramer.Frame(payload, TdsMessageType.TabularResult, _serverPacketSize));
    }

    private void EnqueueRawPacket(byte msgType, bool endOfMessage, ReadOnlySpan<byte> payload)
    {
        Span<byte> header = stackalloc byte[8];
        header[0] = msgType;
        header[1] = endOfMessage ? (byte)0x01 : (byte)0x00;
        BinaryPrimitives.WriteUInt16BigEndian(header[2..], checked((ushort)(payload.Length + 8)));
        header[4] = 0;
        header[5] = 0;
        header[6] = 1;
        header[7] = 0;
        EnqueueTx(header);
        EnqueueTx(payload);
    }

    // --- TDS token builders ---

    private static byte[] BuildLoginAck(int packetSize)
    {
        ArrayBufferWriter<byte> w = new();
        WriteEnvChangeString(w, TdsEnvironmentChange.Database, "master", "master");
        WriteEnvChangeString(
            w,
            TdsEnvironmentChange.PacketSize,
            packetSize.ToString(CultureInfo.InvariantCulture),
            "4096");

        ArrayBufferWriter<byte> ack = new();
        ack.WriteByte(1);
        ack.Write((ReadOnlySpan<byte>)[0x74, 0x00, 0x00, 0x04]);
        ack.WriteBVarChar("Microsoft SQL Server");
        ack.WriteByte(16);
        ack.WriteByte(0);
        ack.WriteUInt16BigEndian(1000);
        w.WriteByte(TdsTokenType.LoginAck);
        w.WriteUInt16LittleEndian(checked((ushort)ack.WrittenCount));
        w.Write(ack.WrittenSpan);

        WriteDone(w, 0, 0, 0, TdsTokenType.Done);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildSingleIntRow(int value)
    {
        ArrayBufferWriter<byte> w = new();
        WriteSingleIntColumn(w, "nonce");
        w.WriteByte(TdsTokenType.Row);
        w.WriteInt32LittleEndian(value);
        WriteDone(w, TdsDoneStatus.Count, 0xC1, 1, TdsTokenType.Done);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildDoneOnly(TdsDoneStatus status)
    {
        ArrayBufferWriter<byte> w = new();
        WriteDone(w, status, 0xC1, 0, TdsTokenType.Done);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildRpcDoneOnly()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteByte(TdsTokenType.ReturnStatus);
        w.WriteInt32LittleEndian(0);
        WriteDone(w, 0, 0xE0, 0, TdsTokenType.DoneProc);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildAttentionAckWithTrailingToken()
    {
        ArrayBufferWriter<byte> w = new();
        WriteDone(w, TdsDoneStatus.Attention, 0xC1, 0, TdsTokenType.Done);
        WriteInfoToken(w, 50002, 1, 0, "unexpected trailing token after attention");
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildErrorOnly(int number, byte severity, string message)
    {
        ArrayBufferWriter<byte> w = new();
        WriteErrorToken(w, number, 1, severity, message);
        WriteDone(w, TdsDoneStatus.Error, 0xC1, 0, TdsTokenType.Done);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildBeginTxResponse(long txDescriptor)
    {
        ArrayBufferWriter<byte> w = new();
        WriteEnvChangeBeginTx(w, txDescriptor);
        WriteDone(w, 0, 0xD4, 0, TdsTokenType.Done);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildEndTxResponse(byte envType, long oldTxDescriptor)
    {
        ArrayBufferWriter<byte> w = new();
        WriteEnvChangeBytes(w, envType, ReadOnlySpan<byte>.Empty, oldTxDescriptor);
        WriteDone(w, 0, 0xD5, 0, TdsTokenType.Done);
        return w.WrittenSpan.ToArray();
    }

    private static void WriteEnvChangeBeginTx(ArrayBufferWriter<byte> w, long txDescriptor)
    {
        Span<byte> desc = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(desc, txDescriptor);
        ArrayBufferWriter<byte> body = new();
        body.WriteByte(TdsEnvironmentChange.BeginTransaction);
        body.WriteByte(8);
        body.Write(desc);
        body.WriteByte(0);
        w.WriteByte(TdsTokenType.EnvironmentChange);
        w.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
        w.Write(body.WrittenSpan);
    }

    private static void WriteEnvChangeBytes(
        ArrayBufferWriter<byte> w,
        byte envType,
        ReadOnlySpan<byte> newValue,
        long oldTxDescriptor)
    {
        Span<byte> oldDesc = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(oldDesc, oldTxDescriptor);
        ArrayBufferWriter<byte> body = new();
        body.WriteByte(envType);
        body.WriteByte(checked((byte)newValue.Length));
        body.Write(newValue);
        body.WriteByte(8);
        body.Write(oldDesc);
        w.WriteByte(TdsTokenType.EnvironmentChange);
        w.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
        w.Write(body.WrittenSpan);
    }

    private static void WriteEnvChangeString(
        ArrayBufferWriter<byte> w,
        byte envType,
        string newValue,
        string oldValue)
    {
        ArrayBufferWriter<byte> body = new();
        body.WriteByte(envType);
        body.WriteBVarChar(newValue);
        body.WriteBVarChar(oldValue);
        w.WriteByte(TdsTokenType.EnvironmentChange);
        w.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
        w.Write(body.WrittenSpan);
    }

    private static void WriteColMeta(ArrayBufferWriter<byte> w, string name, byte type, ReadOnlySpan<byte> typeInfo = default)
    {
        w.WriteUInt32LittleEndian(0);
        w.WriteUInt16LittleEndian(1);
        w.WriteByte(type);
        w.Write(typeInfo);
        w.WriteBVarChar(name);
    }

    private static byte[] CharInfo(ushort maxLen, uint collationInfo = 0x00D0_0409, byte sortId = 0x34)
    {
        var b = new byte[7];
        BinaryPrimitives.WriteUInt16LittleEndian(b, maxLen);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(2), collationInfo);
        b[6] = sortId;
        return b;
    }

    private static void WriteSingleIntColumn(ArrayBufferWriter<byte> w, string name)
    {
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.WriteUInt16LittleEndian(1);
        WriteColMeta(w, name, TdsDataType.Int4);
    }

    private static void WriteIntAndStringColumns(ArrayBufferWriter<byte> w)
    {
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.WriteUInt16LittleEndian(2);
        WriteColMeta(w, "id", TdsDataType.Int4);
        WriteColMeta(w, "val", TdsDataType.NVarChar, CharInfo(200));
    }

    private static void WriteIntAndStringRow(ArrayBufferWriter<byte> w, int id, string val)
    {
        w.WriteByte(TdsTokenType.Row);
        w.WriteInt32LittleEndian(id);
        var bytes = Encoding.Unicode.GetBytes(val);
        w.WriteUInt16LittleEndian(checked((ushort)bytes.Length));
        w.Write(bytes);
    }

    private static void WriteIntAndStringResult(
        ArrayBufferWriter<byte> w,
        int rows,
        bool moreAfter,
        bool isRpc)
    {
        WriteIntAndStringColumns(w);
        for (var i = 1; i <= rows; i++)
        {
            WriteIntAndStringRow(w, i, string.Create(CultureInfo.InvariantCulture, $"r{i}"));
        }

        var status = moreAfter ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count;
        WriteDone(w, status, 0xC1, rows, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
    }

    private static void WriteAllAdoTypesResult(
        ArrayBufferWriter<byte> w,
        int rows,
        bool moreAfter,
        bool isRpc)
    {
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.WriteUInt16LittleEndian(24);
        WriteColMeta(w, "c_bit", TdsDataType.BitN, [1]);
        WriteColMeta(w, "c_u8", TdsDataType.IntN, [1]);
        WriteColMeta(w, "c_i16", TdsDataType.IntN, [2]);
        WriteColMeta(w, "c_i32", TdsDataType.IntN, [4]);
        WriteColMeta(w, "c_i64", TdsDataType.IntN, [8]);
        WriteColMeta(w, "c_f4", TdsDataType.FloatN, [4]);
        WriteColMeta(w, "c_f8", TdsDataType.FloatN, [8]);
        WriteColMeta(w, "c_dec", TdsDataType.DecimalN, [17, 18, 2]);
        WriteColMeta(w, "c_mny4", TdsDataType.MoneyN, [4]);
        WriteColMeta(w, "c_mny8", TdsDataType.MoneyN, [8]);
        WriteColMeta(w, "c_gid", TdsDataType.Guid, [16]);
        WriteColMeta(w, "c_dt", TdsDataType.Date);
        WriteColMeta(w, "c_tm", TdsDataType.Time, [7]);
        WriteColMeta(w, "c_dt4", TdsDataType.DateTimeN, [4]);
        WriteColMeta(w, "c_dt8", TdsDataType.DateTimeN, [8]);
        WriteColMeta(w, "c_dt2", TdsDataType.DateTime2, [7]);
        WriteColMeta(w, "c_dto", TdsDataType.DateTimeOffset, [7]);
        WriteColMeta(w, "c_nvc", TdsDataType.NVarChar, CharInfo(200));
        WriteColMeta(w, "c_vc", TdsDataType.BigVarChar, CharInfo(200, TdsCollation.Utf8Flag | 0x0409, 0));
        WriteColMeta(w, "c_ch", TdsDataType.NChar, CharInfo(4));
        WriteColMeta(w, "c_bin", TdsDataType.BigVarBinary, [0x40, 0x00]);
        WriteColMeta(w, "c_xml", TdsDataType.Xml, [0]);
        WriteColMeta(w, "c_json", TdsDataType.Json);

        ArrayBufferWriter<byte> udtInfo = new();
        udtInfo.WriteUInt16LittleEndian(100);
        udtInfo.WriteBVarChar("db");
        udtInfo.WriteBVarChar("dbo");
        udtInfo.WriteBVarChar("Geo");
        udtInfo.WriteUInt16LittleEndian(4);
        udtInfo.WriteUtf16("Asm1");
        WriteColMeta(w, "c_udt", TdsDataType.Udt, udtInfo.WrittenSpan);

        for (var r = 0; r < rows; r++)
        {
            var isNullRow = r == 1;
            w.WriteByte(TdsTokenType.Row);
            if (isNullRow)
            {
                // All nullable columns NULL
                w.WriteByte(0); // bit
                w.WriteByte(0); // u8
                w.WriteByte(0); // i16
                w.WriteByte(0); // i32
                w.WriteByte(0); // i64
                w.WriteByte(0); // f4
                w.WriteByte(0); // f8
                w.WriteByte(0); // dec
                w.WriteByte(0); // mny4
                w.WriteByte(0); // mny8
                w.WriteByte(0); // gid
                w.WriteByte(0); // dt
                w.WriteByte(0); // tm
                w.WriteByte(0); // dt4
                w.WriteByte(0); // dt8
                w.WriteByte(0); // dt2
                w.WriteByte(0); // dto
                w.WriteUInt16LittleEndian(0xFFFF); // nvc NULL
                w.WriteUInt16LittleEndian(0xFFFF); // vc NULL
                w.WriteUInt16LittleEndian(0xFFFF); // ch NULL
                w.WriteUInt16LittleEndian(0xFFFF); // bin NULL
                w.WriteUInt64LittleEndian(ulong.MaxValue); // xml PLP NULL
                w.WriteUInt64LittleEndian(ulong.MaxValue); // json PLP NULL
                w.WriteUInt64LittleEndian(ulong.MaxValue); // udt PLP NULL
                continue;
            }

            w.WriteByte(1);
            w.WriteByte(1); // bit = true
            w.WriteByte(1);
            w.WriteByte((byte)(42 + r)); // u8
            w.WriteByte(2);
            w.WriteInt16LittleEndian((short)(-100 - r)); // i16
            w.WriteByte(4);
            w.WriteInt32LittleEndian(100000 + r); // i32
            w.WriteByte(8);
            w.WriteInt64LittleEndian(9876543210L + r); // i64
            w.WriteByte(4);
            w.WriteInt32LittleEndian(BitConverter.SingleToInt32Bits(1.25f)); // f4
            w.WriteByte(8);
            w.WriteInt64LittleEndian(BitConverter.DoubleToInt64Bits(-3.75)); // f8
            w.WriteByte(13);
            w.WriteByte(1);
            w.WriteInt32LittleEndian(12345);
            w.WriteInt32LittleEndian(0);
            w.WriteInt32LittleEndian(0); // dec = 123.45
            w.WriteByte(4);
            w.WriteInt32LittleEndian(50000); // mny4 = 5.0000
            w.WriteByte(8);
            w.WriteInt32LittleEndian(0);
            w.WriteUInt32LittleEndian(25000); // mny8 = 2.5000
            w.WriteByte(16);
            w.Write((ReadOnlySpan<byte>)[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]); // gid
            w.WriteByte(3);
            w.WriteUInt24LittleEndian(new DateOnly(2026, 12, 26).DayNumber); // dt
            w.WriteByte(5);
            w.WriteUInt40LittleEndian(new TimeOnly(12, 30, 0).Ticks); // tm
            w.WriteByte(4);
            w.WriteUInt16LittleEndian(100);
            w.WriteUInt16LittleEndian(90); // dt4
            w.WriteByte(8);
            w.WriteInt32LittleEndian(100);
            w.WriteUInt32LittleEndian(300); // dt8
            w.WriteByte(8);
            w.WriteUInt40LittleEndian(new TimeOnly(12, 30, 0).Ticks);
            w.WriteUInt24LittleEndian(new DateOnly(2026, 12, 26).DayNumber); // dt2
            w.WriteByte(10);
            w.WriteUInt40LittleEndian(new TimeOnly(12, 30, 0).Ticks);
            w.WriteUInt24LittleEndian(new DateOnly(2026, 12, 26).DayNumber);
            w.WriteInt16LittleEndian(-300); // dto

            var nvc = Encoding.Unicode.GetBytes("HelloWorld");
            w.WriteUInt16LittleEndian((ushort)nvc.Length);
            w.Write(nvc);

            var vc = "utf8_€"u8;
            w.WriteUInt16LittleEndian((ushort)vc.Length);
            w.Write(vc);

            var ch = Encoding.Unicode.GetBytes("Z");
            w.WriteUInt16LittleEndian((ushort)ch.Length);
            w.Write(ch);

            w.WriteUInt16LittleEndian(5);
            w.Write((ReadOnlySpan<byte>)[10, 20, 30, 40, 50]);

            var xml = Encoding.Unicode.GetBytes("<x/>");
            w.WriteUInt64LittleEndian((ulong)xml.Length);
            w.WriteUInt32LittleEndian((uint)xml.Length);
            w.Write(xml);
            w.WriteUInt32LittleEndian(0);

            var json = "{\"a\":1}"u8;
            w.WriteUInt64LittleEndian((ulong)json.Length);
            w.WriteUInt32LittleEndian((uint)json.Length);
            w.Write(json);
            w.WriteUInt32LittleEndian(0);

            w.WriteUInt64LittleEndian(3);
            w.WriteUInt32LittleEndian(3);
            w.Write((ReadOnlySpan<byte>)[0x01, 0x02, 0x03]);
            w.WriteUInt32LittleEndian(0);
        }

        var status = moreAfter ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count;
        WriteDone(w, status, 0xC1, rows, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
    }

    private static void WriteBytesAndCharsEdgeResult(
        ArrayBufferWriter<byte> w,
        bool moreAfter,
        bool isRpc)
    {
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.WriteUInt16LittleEndian(2);
        WriteColMeta(w, "txt", TdsDataType.NVarChar, CharInfo(200));
        WriteColMeta(w, "bin", TdsDataType.BigVarBinary, [0x40, 0x00]);

        // Row 0: empty string and empty byte[]
        w.WriteByte(TdsTokenType.Row);
        w.WriteUInt16LittleEndian(0);
        w.WriteUInt16LittleEndian(0);

        // Row 1: non-empty string and byte[]
        w.WriteByte(TdsTokenType.Row);
        var s = Encoding.Unicode.GetBytes("abcdef0123456789");
        w.WriteUInt16LittleEndian((ushort)s.Length);
        w.Write(s);
        w.WriteUInt16LittleEndian(8);
        w.Write((ReadOnlySpan<byte>)[1, 2, 3, 4, 5, 6, 7, 8]);

        // Row 2: SQL NULL string and SQL NULL byte[]
        w.WriteByte(TdsTokenType.Row);
        w.WriteUInt16LittleEndian(0xFFFF);
        w.WriteUInt16LittleEndian(0xFFFF);

        var status = moreAfter ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count;
        WriteDone(w, status, 0xC1, 3, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
    }

    private static void WriteNbcPlpResult(
        ArrayBufferWriter<byte> w,
        int rows,
        bool moreAfter,
        bool isRpc)
    {
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.WriteUInt16LittleEndian(3);
        WriteColMeta(w, "c0", TdsDataType.IntN, [4]);
        WriteColMeta(w, "c1", TdsDataType.NVarChar, CharInfo(ushort.MaxValue));
        WriteColMeta(w, "c2", TdsDataType.BigVarBinary, [0xFF, 0xFF]);

        for (var i = 0; i < rows; i++)
        {
            w.WriteByte(TdsTokenType.NbcRow);
            byte bitmap = (i % 3) switch
            {
                0 => 0x01,
                1 => 0x04,
                _ => 0x00,
            };
            w.WriteByte(bitmap);

            if ((bitmap & 0x01) == 0)
            {
                w.WriteByte(4);
                w.WriteInt32LittleEndian(i + 1);
            }

            var p1 = Encoding.Unicode.GetBytes("plp_");
            var p2 = Encoding.Unicode.GetBytes(i.ToString(CultureInfo.InvariantCulture));
            w.WriteUInt64LittleEndian(checked((ulong)(p1.Length + p2.Length)));
            w.WriteUInt32LittleEndian(checked((uint)p1.Length));
            w.Write(p1);
            w.WriteUInt32LittleEndian(checked((uint)p2.Length));
            w.Write(p2);
            w.WriteUInt32LittleEndian(0);

            if ((bitmap & 0x04) == 0)
            {
                w.WriteUInt64LittleEndian(TdsRowCodec.UnknownPlpLength);
                w.WriteUInt32LittleEndian(3);
                w.Write((ReadOnlySpan<byte>)[0xAA, (byte)i, 0xBB]);
                w.WriteUInt32LittleEndian(0);
            }
        }

        var status = moreAfter ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count;
        WriteDone(w, status, 0xC1, rows, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
    }

    private static void WriteBitResult(ArrayBufferWriter<byte> w, bool moreAfter, bool isRpc)
    {
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.WriteUInt16LittleEndian(1);
        WriteColMeta(w, "ok", TdsDataType.BitN, [1]);

        w.WriteByte(TdsTokenType.Row);
        w.WriteByte(1);
        w.WriteByte(1);

        var status = moreAfter ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count;
        WriteDone(w, status, 0xC1, 1, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
    }

    private static void WritePrepHandleReturnValue(ArrayBufferWriter<byte> w, int handle)
    {
        w.WriteByte(TdsTokenType.ReturnValue);
        w.WriteUInt16LittleEndian(0);
        w.WriteBVarChar(string.Empty);
        w.WriteByte(1);
        w.WriteUInt32LittleEndian(0);
        w.WriteUInt16LittleEndian(0);
        w.WriteByte(TdsDataType.IntN);
        w.WriteByte(4);
        w.WriteByte(4);
        w.WriteInt32LittleEndian(handle);
    }

    private static void WriteInfoToken(
        ArrayBufferWriter<byte> w,
        int number,
        byte state,
        byte severity,
        string message) =>
        WriteMessageToken(w, TdsTokenType.Info, number, state, severity, message);

    private static void WriteErrorToken(
        ArrayBufferWriter<byte> w,
        int number,
        byte state,
        byte severity,
        string message) =>
        WriteMessageToken(w, TdsTokenType.Error, number, state, severity, message);

    private static void WriteMessageToken(
        ArrayBufferWriter<byte> w,
        byte tokenType,
        int number,
        byte state,
        byte severity,
        string message)
    {
        ArrayBufferWriter<byte> body = new();
        body.WriteInt32LittleEndian(number);
        body.WriteByte(state);
        body.WriteByte(severity);
        body.WriteUInt16LittleEndian(checked((ushort)message.Length));
        body.WriteUtf16(message);
        body.WriteBVarChar("fuzz-srv");
        body.WriteBVarChar(string.Empty);
        body.WriteInt32LittleEndian(1);

        w.WriteByte(tokenType);
        w.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
        w.Write(body.WrittenSpan);
    }

    private static void WriteDone(
        ArrayBufferWriter<byte> w,
        TdsDoneStatus status,
        ushort cmd,
        long rowCount,
        byte token)
    {
        w.WriteByte(token);
        w.WriteUInt16LittleEndian((ushort)status);
        w.WriteUInt16LittleEndian(cmd);
        w.WriteInt64LittleEndian(rowCount);
    }
}
