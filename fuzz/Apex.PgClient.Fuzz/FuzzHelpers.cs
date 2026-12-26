using System.Buffers.Binary;
using System.Linq.Expressions;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using Apex.PgClient.Internal;
using Apex.SqlClient;

namespace Apex.PgClient.Fuzz;

internal static class FuzzHelpers
{
    internal static readonly uint[] AllScalarOids =
    [
        16,   // bool
        17,   // bytea
        18,   // "char"
        19,   // name
        20,   // int8
        21,   // int2
        23,   // int4
        25,   // text
        26,   // oid (unsupported)
        114,  // json
        142,  // xml (unsupported)
        600,  // point
        601,  // lseg
        602,  // path
        603,  // box
        604,  // polygon
        628,  // line
        650,  // cidr
        700,  // float4
        701,  // float8
        705,  // unknown
        718,  // circle
        774,  // macaddr8
        790,  // money
        829,  // macaddr
        869,  // inet
        1042, // bpchar
        1043, // varchar
        1082, // date
        1083, // time
        1114, // timestamp
        1184, // timestamptz
        1186, // interval
        1266, // timetz
        1560, // bit
        1562, // varbit
        1700, // numeric
        2278, // void (unsupported)
        2950, // uuid
        3614, // tsvector
        3615, // tsquery
        3802, // jsonb
        3904, // int4range
        3906, // numrange
        3908, // tsrange
        3910, // tstzrange
        3912, // daterange
        3926, // int8range
        99999, // unknown/custom
    ];

    internal static readonly uint[] AllArrayOids =
    [
        1000, // bool[]
        1001, // bytea[]
        1002, // "char"[]
        1003, // name[]
        1005, // int2[]
        1007, // int4[]
        1009, // text[]
        1014, // bpchar[]
        1015, // varchar[]
        1016, // int8[]
        1017, // point[]
        1018, // lseg[]
        1019, // path[]
        1020, // box[]
        1021, // float4[]
        1022, // float8[]
        1027, // polygon[]
        1040, // macaddr[]
        1041, // inet[]
        1115, // timestamp[]
        1182, // date[]
        1183, // time[]
        1185, // timestamptz[]
        1187, // interval[]
        1231, // numeric[]
        1270, // timetz[]
        775,  // macaddr8[]
        1561, // bit[]
        1563, // varbit[]
        199,  // json[]
        629,  // line[]
        651,  // cidr[]
        719,  // circle[]
        791,  // money[]
        2951, // uuid[]
        3807, // jsonb[]
    ];

    internal static readonly uint[] AllOids = [.. AllScalarOids, .. AllArrayOids];

    internal static byte[] Frame(byte type, ReadOnlySpan<byte> payload)
    {
        var buffer = new byte[5 + payload.Length];
        buffer[0] = type;
        BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(1, 4), 4 + payload.Length);
        payload.CopyTo(buffer.AsSpan(5));
        return buffer;
    }

    internal static byte[] Join(params byte[][] parts)
    {
        var total = 0;
        foreach (var part in parts)
        {
            total += part.Length;
        }

        var result = new byte[total];
        var offset = 0;
        foreach (var part in parts)
        {
            part.CopyTo(result, offset);
            offset += part.Length;
        }

        return result;
    }

    internal static byte[] Int16BE(short value)
    {
        var b = new byte[2];
        BinaryPrimitives.WriteInt16BigEndian(b, value);
        return b;
    }

    internal static byte[] Int32BE(int value)
    {
        var b = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(b, value);
        return b;
    }

    internal static byte[] Int64BE(long value)
    {
        var b = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(b, value);
        return b;
    }

    internal static byte[] CString(string text)
    {
        var utf8 = Encoding.UTF8.GetBytes(text);
        var result = new byte[utf8.Length + 1];
        utf8.CopyTo(result, 0);
        return result;
    }

    internal static byte[] ColumnDesc(
        string name,
        uint typeOid,
        short typeSize = -1,
        int typeModifier = -1,
        short format = 0)
    {
        return Join(
            CString(name),
            Int32BE(0),
            Int16BE(0),
            Int32BE(unchecked((int)typeOid)),
            Int16BE(typeSize),
            Int32BE(typeModifier),
            Int16BE(format));
    }

    internal static byte[] DataRowPayload(params byte[]?[] fields)
    {
        var parts = new List<byte[]> { Int16BE(checked((short)fields.Length)) };
        foreach (var field in fields)
        {
            if (field is null)
            {
                parts.Add(Int32BE(-1));
            }
            else
            {
                parts.Add(Int32BE(field.Length));
                parts.Add(field);
            }
        }

        return Join([.. parts]);
    }
}

/// <summary>
/// Deterministic finite in-memory duplex stream for protocol fuzzing.
/// Reads yield fixed or fuzz-varied chunk sizes until EOF (0), never blocking.
/// Writes are discarded immediately without buffering.
/// </summary>
internal sealed class FuzzDuplexStream : Stream
{
    private readonly byte[] _data;
    private readonly int _chunkMode;
    private int _position;
    private uint _prng;

    public FuzzDuplexStream(ReadOnlySpan<byte> readData, int chunkMode = 0)
    {
        _data = readData.ToArray();
        _chunkMode = chunkMode & 7;
        _prng = readData.Length > 0 ? (uint)readData[0] * 2654435761u + 1u : 1u;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => _data.Length;
    public override long Position
    {
        get => _position;
        set => throw new NotSupportedException();
    }

    public override void Flush() { }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) =>
        Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        var remaining = _data.Length - _position;
        if (remaining <= 0 || buffer.IsEmpty)
        {
            return 0;
        }

        var chunk = GetNextChunkSize(remaining);
        var toCopy = Math.Min(Math.Min(buffer.Length, remaining), chunk);
        _data.AsSpan(_position, toCopy).CopyTo(buffer);
        _position += toCopy;
        return toCopy;
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken) =>
        Task.FromResult(Read(buffer.AsSpan(offset, count)));

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Read(buffer.Span));

    public override void Write(byte[] buffer, int offset, int count) { }

    public override void Write(ReadOnlySpan<byte> buffer) { }

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default) =>
        ValueTask.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    private int GetNextChunkSize(int remaining) =>
        _chunkMode switch
        {
            0 => remaining,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => 5,
            5 => 13,
            6 => NextPrngChunk(remaining),
            _ => Math.Min(remaining, 64),
        };

    private int NextPrngChunk(int remaining)
    {
        // Deterministic xorshift32 for reproducible chunk boundaries.
        var x = _prng;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        _prng = x;
        var size = (int)(x % 31u) + 1;
        return Math.Min(remaining, size);
    }
}

/// <summary>
/// Strongly typed compiled delegates to private internal methods/constructors on PgConnection
/// and PgProxyConnector so fuzz harnesses avoid TargetInvocationException wrapping and run at native speed.
/// </summary>
internal static class PgInternals
{
    internal delegate SqlColumn[] ParseColumnsArrayDelegate(ReadOnlySpan<byte> payload, SqlDataFormat? resultFormat);
    internal delegate PgException ParseErrorDelegate(ReadOnlySpan<byte> payload);
    internal delegate (long AffectedRows, string CommandTag) ParseCommandCompletionDelegate(ReadOnlySpan<byte> payload);
    internal delegate string SelectSaslMechanismDelegate(PgConnection connection, ref PgPayloadReader reader);

    internal static readonly ParseColumnsArrayDelegate ParseColumnsArray =
        CreateStaticDelegate<ParseColumnsArrayDelegate>(typeof(PgConnection), "ParseColumnsArray");

    internal static readonly ParseErrorDelegate ParseError =
        CreateStaticDelegate<ParseErrorDelegate>(typeof(PgConnection), "ParseError");

    internal static readonly ParseCommandCompletionDelegate ParseCommandCompletion =
        CreateStaticDelegate<ParseCommandCompletionDelegate>(typeof(PgConnection), "ParseCommandCompletion");

    internal static readonly Func<string, string> GetOperation =
        CreateStaticDelegate<Func<string, string>>(typeof(PgConnection), "GetOperation");

    internal static readonly SelectSaslMechanismDelegate SelectSaslMechanism =
        CreateInstanceDelegate<SelectSaslMechanismDelegate>(typeof(PgConnection), "SelectSaslMechanism");

    internal static readonly Func<PgConnection, CancellationToken, ValueTask> InitializeAsync =
        CreateInstanceDelegate<Func<PgConnection, CancellationToken, ValueTask>>(typeof(PgConnection), "InitializeAsync");

    internal static readonly Action<PgConnectOptions> ValidateOptions =
        CreateStaticDelegate<Action<PgConnectOptions>>(typeof(PgConnection), "ValidateOptions");

    internal static readonly Func<Stream, PgConnectOptions, PgProxyOptions, CancellationToken, ValueTask> ConnectHttpAsync =
        CreateStaticDelegate<Func<Stream, PgConnectOptions, PgProxyOptions, CancellationToken, ValueTask>>(typeof(PgProxyConnector), "ConnectHttpAsync");

    internal static readonly Func<Stream, PgConnectOptions, PgProxyOptions, CancellationToken, ValueTask> ConnectSocks4aAsync =
        CreateStaticDelegate<Func<Stream, PgConnectOptions, PgProxyOptions, CancellationToken, ValueTask>>(typeof(PgProxyConnector), "ConnectSocks4aAsync");

    internal static readonly Func<Stream, PgConnectOptions, PgProxyOptions, CancellationToken, ValueTask> ConnectSocks5Async =
        CreateStaticDelegate<Func<Stream, PgConnectOptions, PgProxyOptions, CancellationToken, ValueTask>>(typeof(PgProxyConnector), "ConnectSocks5Async");

    internal static readonly Func<PgConnectOptions, Socket, Stream, bool, byte[]?, SqlAuthenticationMethod, PgConnection> CreateConnection =
        CompilePgConnectionCtor();

    internal static readonly Func<PgConnectOptions, PgConnection, Func<int, TimeSpan?>, PgSubscriber> CreateSubscriber =
        CompilePgSubscriberCtor();

    internal static readonly Func<ApexDbParameter, SqlValue> ConvertAdoParameter =
        CreateInstanceDelegate<Func<ApexDbParameter, SqlValue>>(typeof(ApexDbParameter), "ToSqlValue");

    // Shared already-disposed dummy socket so wire-session never allocates/leaks OS socket FDs.
    private static readonly Socket s_dummySocket = CreateDisposedSocket();

    internal static PgConnection CreateInMemoryConnection(
        PgConnectOptions options,
        Stream stream,
        bool secure = false,
        byte[]? channelBindingData = null,
        SqlAuthenticationMethod authenticationMethod = SqlAuthenticationMethod.Password) =>
        CreateConnection(options, s_dummySocket, stream, secure, channelBindingData, authenticationMethod);

    /// <summary>
    /// Creates an in-memory PgConnection backed by a virtual Socket whose <see cref="Socket.Connected"/>
    /// starts <see langword="true"/> and transitions cleanly to <see langword="false"/> upon
    /// <see cref="Socket.Dispose()"/>, allocating zero OS file descriptors.
    /// </summary>
    internal static PgConnection CreateVirtualConnectedConnection(
        PgConnectOptions options,
        Stream stream,
        bool secure = false,
        byte[]? channelBindingData = null,
        SqlAuthenticationMethod authenticationMethod = SqlAuthenticationMethod.Password) =>
        CreateConnection(options, CreateVirtualConnectedSocket(), stream, secure, channelBindingData, authenticationMethod);

    internal static Socket CreateVirtualConnectedSocket()
    {
        var socket = (Socket)RuntimeHelpers.GetUninitializedObject(typeof(Socket));
        GC.SuppressFinalize(socket);
        SocketIsConnected(socket) = true;
        return socket;
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_isConnected")]
    private static extern ref bool SocketIsConnected(Socket socket);

    private static Socket CreateDisposedSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Dispose();
        return socket;
    }

    private static TDelegate CreateStaticDelegate<TDelegate>(Type declaringType, string methodName)
        where TDelegate : Delegate
    {
        var method = declaringType.GetMethod(
            methodName,
            BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)
            ?? throw new MissingMethodException(declaringType.FullName, methodName);
        return (TDelegate)Delegate.CreateDelegate(typeof(TDelegate), method);
    }

    private static TDelegate CreateInstanceDelegate<TDelegate>(Type declaringType, string methodName)
        where TDelegate : Delegate
    {
        var method = declaringType.GetMethod(
            methodName,
            BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            ?? throw new MissingMethodException(declaringType.FullName, methodName);
        return (TDelegate)Delegate.CreateDelegate(typeof(TDelegate), method);
    }

    private static Func<PgConnectOptions, Socket, Stream, bool, byte[]?, SqlAuthenticationMethod, PgConnection> CompilePgConnectionCtor()
    {
        var ctor = typeof(PgConnection).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic,
            null,
            [
                typeof(PgConnectOptions),
                typeof(Socket),
                typeof(Stream),
                typeof(bool),
                typeof(byte[]),
                typeof(SqlAuthenticationMethod),
            ],
            null)
            ?? throw new MissingMethodException(typeof(PgConnection).FullName, ".ctor");

        var p0 = Expression.Parameter(typeof(PgConnectOptions), "options");
        var p1 = Expression.Parameter(typeof(Socket), "socket");
        var p2 = Expression.Parameter(typeof(Stream), "stream");
        var p3 = Expression.Parameter(typeof(bool), "secure");
        var p4 = Expression.Parameter(typeof(byte[]), "channelBindingData");
        var p5 = Expression.Parameter(typeof(SqlAuthenticationMethod), "authenticationMethod");

        var newExpr = Expression.New(ctor, p0, p1, p2, p3, p4, p5);
        return Expression.Lambda<Func<PgConnectOptions, Socket, Stream, bool, byte[]?, SqlAuthenticationMethod, PgConnection>>(
            newExpr, p0, p1, p2, p3, p4, p5).Compile();
    }

    private static Func<PgConnectOptions, PgConnection, Func<int, TimeSpan?>, PgSubscriber> CompilePgSubscriberCtor()
    {
        var ctor = typeof(PgSubscriber).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic,
            null,
            [
                typeof(PgConnectOptions),
                typeof(PgConnection),
                typeof(Func<int, TimeSpan?>),
            ],
            null)
            ?? throw new MissingMethodException(typeof(PgSubscriber).FullName, ".ctor");

        var p0 = Expression.Parameter(typeof(PgConnectOptions), "options");
        var p1 = Expression.Parameter(typeof(PgConnection), "connection");
        var p2 = Expression.Parameter(typeof(Func<int, TimeSpan?>), "reconnectPolicy");

        var newExpr = Expression.New(ctor, p0, p1, p2);
        return Expression.Lambda<Func<PgConnectOptions, PgConnection, Func<int, TimeSpan?>, PgSubscriber>>(
            newExpr, p0, p1, p2).Compile();
    }
}
