using System.Linq.Expressions;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class WireSessionTarget
{
    private static readonly int[] s_chunkSizes = [1, 2, 5, 17, 64, 512, 4096, int.MaxValue];
    private static readonly Socket s_disposedSocket = CreateDisposedSocket();

    private static readonly Func<Stream, TdsEncryptionLevel, int, bool, CancellationToken, ValueTask<TdsPreLoginResponse>> s_exchangePreLogin =
        typeof(MsSqlConnection)
            .GetMethod("ExchangePreLoginAsync", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<Stream, TdsEncryptionLevel, int, bool, CancellationToken, ValueTask<TdsPreLoginResponse>>>();

    private static readonly Func<MsSqlConnectOptions, Socket, Stream, bool, Version?, TdsFedAuthLogin?, MsSqlConnection> s_createConnection =
        BuildConnectionFactory();

    private static readonly Func<MsSqlConnection, CancellationToken, ValueTask<MsSqlRoutingInfo?>> s_initializeConnection =
        typeof(MsSqlConnection)
            .GetMethod("InitializeAsync", BindingFlags.Instance | BindingFlags.NonPublic)!
            .CreateDelegate<Func<MsSqlConnection, CancellationToken, ValueTask<MsSqlRoutingInfo?>>>();

    private static Socket CreateDisposedSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Dispose();
        return socket;
    }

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

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var control = data[0];
        var body = data[1..];
        var chunkSize = s_chunkSizes[control & 0x07];
        var scenario = (control >> 3) & 0x07;
        var autoFrame = (control & 0x40) != 0;

        byte[] wireBytes = autoFrame && scenario >= 2
            ? TdsPacketFramer.Frame(body, TdsMessageType.TabularResult, packetSize: 512)
            : body.ToArray();

        using FiniteDuplexStream stream = new(wireBytes, chunkSize);
        var options = new MsSqlConnectOptions
        {
            Host = "fuzz-host",
            Port = 1433,
            Username = "sa",
            Password = "fuzz-password",
            Database = "master",
            EncryptionMode = MsSqlEncryptionMode.Disable,
            ConnectTimeout = TimeSpan.Zero,
            PacketSize = 4096,
            StringCacheCapacity = 16,
            StringCacheMaximumByteLength = 64,
        };

        try
        {
            switch (scenario)
            {
                case 0:
                    RunFullHandshakeAndQuery(stream, options, withFedAuth: false);
                    break;
                case 1:
                    RunFullHandshakeAndQuery(stream, options, withFedAuth: true);
                    break;
                case 2:
                    RunSqlBatchQuery(stream, options);
                    break;
                case 3:
                    RunExecuteAndRpcQuery(stream, options);
                    break;
                case 4:
                    RunRowReaderSession(stream, options);
                    break;
                case 5:
                    RunResultReaderSession(stream, options);
                    break;
                case 6:
                    RunPreparedStatementSession(stream, options);
                    break;
                default:
                    RunStreamAndTransactionSession(stream, options);
                    break;
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
        catch (MsSqlException)
        {
        }
        catch (SqlClientException)
        {
        }
        catch (AuthenticationException)
        {
        }
        catch (NotSupportedException)
        {
        }
        catch (IOException)
        {
        }
    }

    private static MsSqlConnection CreateConnection(
        FiniteDuplexStream stream,
        MsSqlConnectOptions options,
        Version? preLoginVersion = null,
        TdsFedAuthLogin? fedAuth = null)
    {
        // Pass secure: true so TdsPacketReader/TdsPacketWriter operate strictly on our in-memory
        // FiniteDuplexStream and never invoke raw Socket syscalls.
        var conn = s_createConnection(options, s_disposedSocket, stream, true, preLoginVersion, fedAuth);
        conn.InfoMessage += static _ => { };
        return conn;
    }

    private static void RunFullHandshakeAndQuery(
        FiniteDuplexStream stream,
        MsSqlConnectOptions options,
        bool withFedAuth)
    {
        var preLogin = s_exchangePreLogin(
            stream,
            TdsEncryptionLevel.NotSupported,
            options.PacketSize,
            withFedAuth,
            CancellationToken.None).AsTask().GetAwaiter().GetResult();

        TdsFedAuthLogin? fedAuth = withFedAuth
            ? new TdsFedAuthLogin("fuzz-bearer-token", preLogin.FederatedAuthenticationRequired, preLogin.Nonce)
            : null;

        var conn = CreateConnection(stream, options, preLogin.ServerVersion, fedAuth);
        try
        {
            var routing = s_initializeConnection(conn, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            if (routing is not null)
            {
                return;
            }

            if (withFedAuth)
            {
                var rows = conn.QueryAsync("SELECT @P1", SqlParameters.Create(42), CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
                ConsumeRowSet(rows);
            }
            else
            {
                var rows = conn.QueryAsync("SELECT 1", CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
                ConsumeRowSet(rows);
            }
        }
        finally
        {
            DisposeSafely(conn);
        }
    }

    private static void RunSqlBatchQuery(FiniteDuplexStream stream, MsSqlConnectOptions options)
    {
        var conn = CreateConnection(stream, options);
        try
        {
            var rows = conn.QueryAsync("SELECT 1", CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            ConsumeRowSet(rows);
        }
        finally
        {
            DisposeSafely(conn);
        }
    }

    private static void RunExecuteAndRpcQuery(FiniteDuplexStream stream, MsSqlConnectOptions options)
    {
        var conn = CreateConnection(stream, options);
        try
        {
            _ = conn.ExecuteAsync("DELETE FROM t", CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            var rows = conn.QueryAsync(
                "SELECT @P1, @P2",
                SqlParameters.Create("hello", 7),
                CancellationToken.None).AsTask().GetAwaiter().GetResult();
            ConsumeRowSet(rows);
        }
        finally
        {
            DisposeSafely(conn);
        }
    }

    private static void RunRowReaderSession(FiniteDuplexStream stream, MsSqlConnectOptions options)
    {
        var conn = CreateConnection(stream, options);
        try
        {
            var reader = conn.ExecuteReaderAsync("SELECT 1", default, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            try
            {
                var rowLimit = 0;
                while (rowLimit++ < 64 &&
                       reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
                {
                    var fieldCount = Math.Min(reader.FieldCount, 32);
                    for (var i = 0; i < fieldCount; i++)
                    {
                        if (!reader.IsNull(i))
                        {
                            ReadReaderCell(reader, i);
                        }
                    }
                }
            }
            finally
            {
                DisposeReaderSafely(reader);
            }
        }
        finally
        {
            DisposeSafely(conn);
        }
    }

    private static void RunResultReaderSession(FiniteDuplexStream stream, MsSqlConnectOptions options)
    {
        var conn = CreateConnection(stream, options);
        try
        {
            var reader = conn.ExecuteResultReaderAsync("SELECT 1; SELECT 2", default, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            try
            {
                var results = (ISqlResultBoundaryReader)reader;
                var resultSets = 0;
                do
                {
                    if (results.InitializeAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
                    {
                        var rowLimit = 0;
                        do
                        {
                            var fieldCount = Math.Min(reader.FieldCount, 32);
                            for (var i = 0; i < fieldCount; i++)
                            {
                                if (!reader.IsNull(i))
                                {
                                    ReadReaderCell(reader, i);
                                }
                            }
                        }
                        while (++rowLimit < 32 &&
                               reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult());
                    }
                }
                while (++resultSets < 8 &&
                       results.NextResultAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult());

                _ = ((ISqlRecordsAffectedReader)reader).RecordsAffected;
            }
            finally
            {
                DisposeReaderSafely(reader);
            }
        }
        finally
        {
            DisposeSafely(conn);
        }
    }

    private static void RunPreparedStatementSession(FiniteDuplexStream stream, MsSqlConnectOptions options)
    {
        var conn = CreateConnection(stream, options);
        try
        {
            var stmt = conn.PrepareAsync("SELECT @P1", CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            try
            {
                var r1 = stmt.QueryAsync(SqlParameters.Create(7), CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
                ConsumeRowSet(r1);

                var r2 = stmt.QueryAsync(SqlParameters.Create(8), CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
                ConsumeRowSet(r2);
            }
            finally
            {
                try
                {
                    stmt.DisposeAsync().AsTask().GetAwaiter().GetResult();
                }
                catch (InvalidDataException)
                {
                }
                catch (EndOfStreamException)
                {
                }
                catch (MsSqlException)
                {
                }
                catch (SqlClientException)
                {
                }
                catch (NotSupportedException)
                {
                }
                catch (IOException)
                {
                }
            }
        }
        finally
        {
            DisposeSafely(conn);
        }
    }

    private static void RunStreamAndTransactionSession(FiniteDuplexStream stream, MsSqlConnectOptions options)
    {
        var conn = CreateConnection(stream, options);
        try
        {
            var enumerator = conn.StreamAsync("SELECT 1", default, fetchSize: 2, CancellationToken.None)
                .GetAsyncEnumerator(CancellationToken.None);
            try
            {
                var rowLimit = 0;
                while (rowLimit++ < 32 &&
                       enumerator.MoveNextAsync().AsTask().GetAwaiter().GetResult())
                {
                    var row = enumerator.Current;
                    var cols = Math.Min(row.Count, 16);
                    for (var i = 0; i < cols; i++)
                    {
                        _ = row.IsNull(i);
                    }
                }
            }
            finally
            {
                try
                {
                    enumerator.DisposeAsync().AsTask().GetAwaiter().GetResult();
                }
                catch (InvalidDataException)
                {
                }
                catch (EndOfStreamException)
                {
                }
                catch (MsSqlException)
                {
                }
                catch (SqlClientException)
                {
                }
                catch (NotSupportedException)
                {
                }
                catch (IOException)
                {
                }
            }

            try
            {
                var tx = conn.BeginTransactionAsync(CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
                tx.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
            catch (InvalidOperationException ex) when (ex.Message == "A transaction is already active.")
            {
                // Valid TDS behavior: the fuzzed StreamAsync response contained an ENVCHANGE BeginTransaction token.
            }
        }
        finally
        {
            DisposeSafely(conn);
        }
    }

    private static void ConsumeRowSet(SqlRowSet rows)
    {
        var current = rows;
        var rsCount = 0;
        while (current is not null && rsCount++ < 8)
        {
            var rowLimit = Math.Min(current.Count, 32);
            for (var r = 0; r < rowLimit; r++)
            {
                var row = current[r];
                var colLimit = Math.Min(row.Count, 16);
                for (var c = 0; c < colLimit; c++)
                {
                    _ = row.IsNull(c);
                }
            }

            current = current.Next;
        }
    }

    private static void ReadReaderCell(ISqlRowReader reader, int ordinal)
    {
        var type = (byte)reader.Columns[ordinal].TypeId;
        switch (type)
        {
            case TdsDataType.Int4:
                _ = reader.GetInt32(ordinal);
                break;
            case TdsDataType.Int8:
                _ = reader.GetInt64(ordinal);
                break;
            case TdsDataType.Bit:
            case TdsDataType.BitN:
                _ = reader.GetBoolean(ordinal);
                break;
            case TdsDataType.Float8:
                _ = reader.GetDouble(ordinal);
                break;
            case TdsDataType.NVarChar:
            case TdsDataType.VarChar:
            case TdsDataType.BigVarChar:
                _ = reader.GetString(ordinal);
                break;
            case TdsDataType.BigVarBinary:
            case TdsDataType.VarBinary:
                _ = reader.GetBytes(ordinal);
                break;
            case TdsDataType.Decimal:
            case TdsDataType.Numeric:
            case TdsDataType.DecimalN:
            case TdsDataType.NumericN:
                try
                {
                    _ = reader.Get<object>(ordinal);
                }
                catch (OverflowException)
                {
                }

                break;
            default:
                _ = reader.Get<object>(ordinal);
                break;
        }
    }

    private static void DisposeReaderSafely(ISqlRowReader reader)
    {
        try
        {
            reader.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
        catch (MsSqlException)
        {
        }
        catch (SqlClientException)
        {
        }
        catch (NotSupportedException)
        {
        }
        catch (IOException)
        {
        }
    }

    private static void DisposeSafely(MsSqlConnection conn)
    {
        conn.DisposeAsync().AsTask().GetAwaiter().GetResult();
    }
}
