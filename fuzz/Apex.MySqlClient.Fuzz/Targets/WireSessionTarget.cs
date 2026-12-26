using System.Data;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Full <see cref="MySqlConnection"/> protocol session fuzz target driven over a deterministic
/// finite in-memory <see cref="ChunkedMemoryStream"/> (never touching real network sockets or
/// blocking). Exercises handshake, simple text queries, prepared statements (binary protocol),
/// streaming row readers, multi-result sets, cursors, ADO.NET <see cref="MySqlDbDataReader"/>,
/// ping, and reset.
/// </summary>
internal static class WireSessionTarget
{
    private static readonly int[] s_chunks = [1, 3, 17, 4096];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var cfg0 = data[0];
        var cfg1 = data[1];
        var wireBytes = data[2..].ToArray();

        var scenario = cfg0 & 0x03;
        var chunkSize = s_chunks[(cfg0 >> 2) & 0x03];
        var zeroDates = (cfg1 & 0x03) switch
        {
            0 => MySqlZeroDateBehavior.Error,
            1 => MySqlZeroDateBehavior.Null,
            _ => MySqlZeroDateBehavior.MinValue,
        };
        var authMode = (cfg1 >> 2) & 0x03;
        var useAdoReader = (cfg1 & 0x10) != 0;
        var allowMulti = (cfg1 & 0x20) != 0;
        var cachePrepared = (cfg1 & 0x40) != 0;
        var pipeliningLimit = (cfg1 & 0x80) != 0 ? 4 : 1;

        RunSessionAsync(
            wireBytes,
            scenario,
            chunkSize,
            zeroDates,
            authMode,
            useAdoReader,
            allowMulti,
            cachePrepared,
            pipeliningLimit).GetAwaiter().GetResult();
    }

    private static async Task RunSessionAsync(
        byte[] wireBytes,
        int scenario,
        int chunkSize,
        MySqlZeroDateBehavior zeroDates,
        int authMode,
        bool useAdoReader,
        bool allowMulti,
        bool cachePrepared,
        int pipeliningLimit)
    {
        var sessionVars = authMode == 3
            ? new Dictionary<string, string>(StringComparer.Ordinal) { ["sql_mode"] = "'STRICT_ALL_TABLES'" }
            : new Dictionary<string, string>(StringComparer.Ordinal);

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzz",
            Password = "secret",
            Database = "test",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = false,
            AllowMultiStatements = allowMulti,
            AllowPublicKeyRetrieval = authMode == 3,
            CachePreparedStatements = cachePrepared,
            PipeliningLimit = pipeliningLimit,
            ZeroDateBehavior = zeroDates,
            QueryCancellation = MySqlQueryCancellation.Disabled,
            SessionVariables = sessionVars,
        };

        using var stream = new ChunkedMemoryStream(wireBytes, chunkSize);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        MySqlCapabilities capabilities;
        MySqlHandshake handshake = default;
        var runAuth = authMode is 0 or 3;
        if (runAuth)
        {
            try
            {
                using var greeting = await MySqlPacketReader.ReadFromStreamAsync(
                    stream,
                    CancellationToken.None,
                    MySqlProtocol.MaximumPreAuthPayloadLength).ConfigureAwait(false);
                if (MySqlPackets.IsError(greeting.Span))
                {
                    _ = MySqlPackets.ReadError(greeting.Span);
                    return;
                }

                handshake = MySqlHandshake.Parse(greeting.Span, greeting.Sequence);
                capabilities = MySqlWireAccessors.ComputeCapabilities(null, options, handshake, upgradeToTls: false);
            }
            catch (Exception ex) when (IsExpectedWireException(ex))
            {
                return;
            }
        }
        else
        {
            capabilities = MySqlCapabilities.Protocol41 |
                MySqlCapabilities.Transactions |
                MySqlCapabilities.MultiResults |
                MySqlCapabilities.PreparedStatementMultiResults |
                MySqlCapabilities.SecureConnection |
                MySqlCapabilities.PluginAuth |
                (authMode == 1 ? MySqlCapabilities.DeprecateEof : MySqlCapabilities.None);
        }

        var conn = MySqlWireAccessors.CreateConnection(
            options,
            socket,
            stream,
            secure: false,
            capabilities,
            SqlAuthenticationMethod.Password);
        try
        {
            if (runAuth)
            {
                MySqlWireAccessors.SetServerVersion(conn, MySqlConnection.ParseServerVersion(handshake.ServerVersion));
                await MySqlWireAccessors.AuthenticateAsync(
                    conn,
                    handshake,
                    (byte)(handshake.Sequence + 1),
                    CancellationToken.None).ConfigureAwait(false);
                if (authMode == 3)
                {
                    await MySqlWireAccessors.ApplySessionVariablesAsync(conn, CancellationToken.None)
                        .ConfigureAwait(false);
                }
            }

            switch (scenario)
            {
                case 0:
                    await RunSimpleTextQueryAsync(conn).ConfigureAwait(false);
                    break;
                case 1:
                    await RunPreparedBinaryQueryAsync(conn).ConfigureAwait(false);
                    break;
                case 2:
                    await RunStreamingReaderAsync(conn, useAdoReader).ConfigureAwait(false);
                    break;
                default:
                    await RunMultiCommandSessionAsync(conn).ConfigureAwait(false);
                    break;
            }
        }
        catch (Exception ex) when (IsExpectedWireException(ex))
        {
        }
        finally
        {
            try
            {
                await conn.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedWireException(ex))
            {
            }
        }
    }

    private static async Task RunSimpleTextQueryAsync(MySqlConnection conn)
    {
        var rowSet = await conn.QueryAsync("SELECT * FROM t", CancellationToken.None).ConfigureAwait(false);
        ConsumeRowSetChain(rowSet, binary: false);

        // Execute a second command on the same connection if bytes remain (tests multi-command + shape cache)
        var second = await conn.ExecuteAsync("UPDATE t SET x = 1", CancellationToken.None).ConfigureAwait(false);
        _ = second.AffectedRows;
    }

    private static async Task RunPreparedBinaryQueryAsync(MySqlConnection conn)
    {
        await using var stmt = await conn.PrepareAsync("SELECT * FROM t WHERE id = ?", CancellationToken.None)
            .ConfigureAwait(false);
        var rowSet = await stmt.QueryAsync(SqlParameters.Create(1), CancellationToken.None).ConfigureAwait(false);
        ConsumeRowSetChain(rowSet, binary: true);

        // Also exercise CollectAsync if more responses remain
        _ = await stmt.CollectAsync(
            0,
            static (acc, row) =>
            {
                for (var i = 0; i < row.Count && i < 16; i++)
                {
                    try
                    {
                        _ = row.IsNull(i);
                        _ = row.Get<object>(i);
                    }
                    catch (Exception ex) when (IsExpectedCellDecodeException(ex, default, binary: true))
                    {
                    }
                }
            },
            SqlParameters.Create(2),
            CancellationToken.None).ConfigureAwait(false);
    }

    private static async Task RunStreamingReaderAsync(MySqlConnection conn, bool useAdoReader)
    {
        await using var reader = await conn.ExecuteResultReaderAsync(
            "SELECT 1; SELECT 2",
            SqlParameters.Empty,
            CancellationToken.None).ConfigureAwait(false);

        if (useAdoReader)
        {
            await using var ado = new MySqlDbDataReader(reader, CommandBehavior.Default, connection: null);
            await MySqlWireAccessors.InitializeAdoReaderAsync(ado, CancellationToken.None).ConfigureAwait(false);
            var resultSets = 0;
            do
            {
                var fieldCount = ado.FieldCount;
                for (var i = 0; i < fieldCount && i < 32; i++)
                {
                    _ = ado.GetName(i);
                    _ = ado.GetFieldType(i);
                    _ = ado.GetDataTypeName(i);
                }

                var rows = 0;
                while (rows++ < 64 && await ado.ReadAsync(CancellationToken.None).ConfigureAwait(false))
                {
                    for (var i = 0; i < ado.FieldCount && i < 32; i++)
                    {
                        try
                        {
                            if (!ado.IsDBNull(i))
                            {
                                _ = ado.GetValue(i);
                            }
                        }
                        catch (Exception ex) when (IsExpectedCellDecodeException(ex, reader.Columns[i], binary: false))
                        {
                        }
                    }
                }
            }
            while (++resultSets < 16 && await ado.NextResultAsync(CancellationToken.None).ConfigureAwait(false));
            return;
        }

        var boundary = (ISqlResultBoundaryReader)reader;
        var sets = 0;
        while (sets++ < 16)
        {
            var hasRow = await boundary.InitializeAsync(CancellationToken.None).ConfigureAwait(false);
            var rowCount = 0;
            while (hasRow && rowCount++ < 64)
            {
                for (var i = 0; i < reader.FieldCount && i < 32; i++)
                {
                    try
                    {
                        if (!reader.IsNull(i))
                        {
                            _ = reader.Get<object>(i);
                        }
                    }
                    catch (Exception ex) when (IsExpectedCellDecodeException(ex, reader.Columns[i], binary: false))
                    {
                    }
                }

                hasRow = await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false);
            }

            if (!await boundary.NextResultAsync(CancellationToken.None).ConfigureAwait(false))
            {
                break;
            }
        }
    }

    private static async Task RunMultiCommandSessionAsync(MySqlConnection conn)
    {
        // 1. StreamAsync
        var streamed = 0;
        await foreach (var row in conn.StreamAsync("SELECT 1", SqlParameters.Empty, fetchSize: 4, CancellationToken.None)
            .ConfigureAwait(false))
        {
            for (var i = 0; i < row.Count && i < 16; i++)
            {
                try
                {
                    _ = row.Get<object>(i);
                }
                catch (Exception ex) when (IsExpectedCellDecodeException(ex, default, binary: false, allowIntegerOverflow: true))
                {
                }
            }

            if (++streamed >= 32)
            {
                break;
            }
        }

        // 2. Ping & Reset
        await conn.PingAsync(CancellationToken.None).ConfigureAwait(false);
        await conn.ResetAsync(CancellationToken.None).ConfigureAwait(false);

        // 3. Prepared statement + OpenCursorAsync
        await using var stmt = await conn.PrepareAsync("SELECT ?", CancellationToken.None).ConfigureAwait(false);
        await using var cursor = await stmt.OpenCursorAsync(SqlParameters.Create(1), fetchSize: 2, CancellationToken.None)
            .ConfigureAwait(false);
        for (var page = 0; page < 8 && cursor.HasMore; page++)
        {
            var batch = await cursor.ReadAsync(2, CancellationToken.None).ConfigureAwait(false);
            ConsumeRowSetChain(batch, binary: true);
        }
    }

    private static void ConsumeRowSetChain(SqlRowSet? rowSet, bool binary)
    {
        var sets = 0;
        for (var current = rowSet; current is not null && sets++ < 16; current = current.Next)
        {
            var cols = current.Columns;
            var rows = 0;
            foreach (var row in current)
            {
                if (rows++ >= 64)
                {
                    break;
                }

                for (var i = 0; i < row.Count && i < 32; i++)
                {
                    try
                    {
                        if (!row.IsNull(i))
                        {
                            _ = row.Get<object>(i);
                        }
                    }
                    catch (Exception ex) when (IsExpectedCellDecodeException(ex, cols[i], binary))
                    {
                    }
                }
            }
        }
    }

    private static bool IsExpectedWireException(Exception ex) =>
        ex is InvalidDataException or
            EndOfStreamException or
            FormatException or
            MySqlException or
            SqlClientException or
            System.Data.Common.DbException or
            AuthenticationException or
            NotSupportedException or
            MySqlUnsupportedTypeException or
            DecoderFallbackException or
            IOException ||
        (ex is ArgumentException ae && ae.GetType() == typeof(ArgumentException) &&
            ae.Message.Contains("parameters", StringComparison.Ordinal)) ||
        (ex is InvalidOperationException ioe &&
            ioe.Message.Contains("authentication response is too large", StringComparison.Ordinal));

    private static bool IsExpectedCellDecodeException(
        Exception ex,
        SqlColumn column,
        bool binary,
        bool allowIntegerOverflow = false)
    {
        if (ex is InvalidDataException or FormatException or DecoderFallbackException or JsonException)
        {
            return true;
        }

        if (!binary && ex is OverflowException)
        {
            if (allowIntegerOverflow)
            {
                return true;
            }

            var type = (MySqlType)column.TypeId;
            return type is MySqlType.Tiny or MySqlType.Short or MySqlType.Year or
                MySqlType.Int24 or MySqlType.Long or MySqlType.LongLong;
        }

        return false;
    }
}
