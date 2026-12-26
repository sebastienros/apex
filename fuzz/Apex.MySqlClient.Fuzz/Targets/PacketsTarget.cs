using System.Net.Sockets;
using System.Text;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Fuzzes all MySQL protocol packet parsers: Handshake v10, server version parsing, OK/ERR/EOF
/// packets across capability combinations, ColumnDefinition41, <see cref="MySqlResultShapeCache"/>,
/// ADO.NET column type mapping, AuthSwitchRequest/AuthMoreData shapes, and StmtPrepareOk.
/// </summary>
internal static class PacketsTarget
{
    private static readonly MySqlCapabilities[] s_capabilitySets =
    [
        MySqlCapabilities.None,
        MySqlCapabilities.Transactions,
        MySqlCapabilities.Protocol41,
        MySqlCapabilities.Protocol41 | MySqlCapabilities.Transactions | MySqlCapabilities.DeprecateEof,
    ];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        // 1. Packet classification predicates (must never throw)
        _ = MySqlPackets.IsOk(data);
        _ = MySqlPackets.IsError(data);
        _ = MySqlPackets.IsEof(data, deprecateEof: false);
        _ = MySqlPackets.IsEof(data, deprecateEof: true);

        // 2. Handshake v10 + server version parsing
        var seq = data.IsEmpty ? (byte)0 : data[0];
        try
        {
            var handshake = MySqlHandshake.Parse(data, seq);
            var version = MySqlConnection.ParseServerVersion(handshake.ServerVersion);
            _ = version.ProductName;
            _ = handshake.Nonce.Length;
            _ = handshake.AuthenticationPlugin;
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
        catch (DecoderFallbackException)
        {
        }

        // Direct ParseServerVersion on arbitrary UTF-8 text (must never throw)
        var versionText = Encoding.UTF8.GetString(data.Length > 256 ? data[..256] : data);
        var parsedVersion = MySqlConnection.ParseServerVersion(versionText);
        _ = parsedVersion.ProductName;

        // 3. OK / EOF / ERR packet parsers
        foreach (var caps in s_capabilitySets)
        {
            try
            {
                var ok = MySqlPackets.ReadOk(data, caps);
                _ = ok.ToCommandInfo();
            }
            catch (InvalidDataException)
            {
            }
            catch (DecoderFallbackException)
            {
            }

            try
            {
                var eof = MySqlPackets.ReadEof(data, caps);
                _ = eof.ToCommandInfo();
            }
            catch (InvalidDataException)
            {
            }
            catch (DecoderFallbackException)
            {
            }
        }

        try
        {
            var err = MySqlPackets.ReadError(data);
            _ = err.ErrorNumber;
            _ = err.SqlState;
            _ = err.IsFatal;
            _ = err.IsInterrupted;
            _ = err.Message;
            _ = MySqlAdoErrors.Translate(err);
        }
        catch (InvalidDataException)
        {
        }
        catch (DecoderFallbackException)
        {
        }

        // 4. ColumnDefinition41 + MySqlColumnCodec + ADO.NET column mapping
        try
        {
            var meta = MySqlColumnCodec.Read(data);
            var textCol = MySqlColumnCodec.ToColumn(meta, binary: false);
            var binCol = MySqlColumnCodec.ToColumn(meta, binary: true);
            _ = MySqlColumnMetadata.FromColumn(textCol);
            _ = MySqlColumnMetadata.FromColumn(binCol);
            _ = MySqlAdoColumnTypes.GetFieldType(textCol);
            _ = MySqlAdoColumnTypes.GetDataTypeName(textCol);
            _ = MySqlAdoColumnTypes.GetFieldType(binCol);
            _ = MySqlAdoColumnTypes.GetDataTypeName(binCol);
        }
        catch (InvalidDataException)
        {
        }
        catch (DecoderFallbackException)
        {
        }

        // 5. MySqlResultShapeCache with multiple length-delimited column definitions
        ExerciseResultShapeCache(data);

        // 6. StmtPrepareOk, HandleCompletionPacket, EnsureEndOfMetadata, TryCompleteResultSet
        ExerciseConnectionPacketParsers(data);
    }

    private static void ExerciseResultShapeCache(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        var cache = new MySqlResultShapeCache(
            new Utf8StringCache(capacity: 16, maximumByteLength: 64),
            MySqlZeroDateBehavior.Error);

        cache.Begin();
        var count = 0;
        var pos = 0;
        while (pos + 2 <= data.Length && count < 16)
        {
            var len = data[pos] | (data[pos + 1] << 8);
            pos += 2;
            if (len > data.Length - pos)
            {
                len = data.Length - pos;
            }

            cache.Append(data.Slice(pos, len));
            pos += len;
            count++;
        }

        if (count == 0)
        {
            return;
        }

        try
        {
            var textDecoder = cache.Complete(count, binary: false);
            _ = textDecoder.FieldCount;
            _ = textDecoder.Columns.Length;
        }
        catch (InvalidDataException)
        {
        }
        catch (DecoderFallbackException)
        {
        }
    }

    private static readonly MySqlConnection s_connLegacyEof = CreateStaticParserConnection(deprecateEof: false);
    private static readonly MySqlConnection s_connDeprecateEof = CreateStaticParserConnection(deprecateEof: true);

    private static MySqlConnection CreateStaticParserConnection(bool deprecateEof)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var stream = new ChunkedMemoryStream([], 64);
        var capabilities = MySqlCapabilities.Protocol41 |
            MySqlCapabilities.Transactions |
            (deprecateEof ? MySqlCapabilities.DeprecateEof : MySqlCapabilities.None);
        return MySqlWireAccessors.CreateConnection(
            new MySqlConnectOptions { QueryCancellation = MySqlQueryCancellation.Disabled },
            socket,
            stream,
            secure: false,
            capabilities,
            SqlAuthenticationMethod.Password);
    }

    private static void ExerciseConnectionPacketParsers(ReadOnlySpan<byte> data)
    {
        var conn = data.Length > 0 && (data[0] & 1) != 0 ? s_connDeprecateEof : s_connLegacyEof;

        try
        {
            _ = MySqlWireAccessors.ReadPrepareOk(conn, data);
        }
        catch (InvalidDataException)
        {
        }
        catch (MySqlException)
        {
        }
        catch (DecoderFallbackException)
        {
        }

        try
        {
            MySqlWireAccessors.HandleCompletionPacket(conn, data);
        }
        catch (InvalidDataException)
        {
        }
        catch (MySqlException)
        {
        }
        catch (DecoderFallbackException)
        {
        }

        try
        {
            MySqlWireAccessors.EnsureEndOfMetadata(conn, data);
        }
        catch (InvalidDataException)
        {
        }
        catch (MySqlException)
        {
        }
        catch (DecoderFallbackException)
        {
        }

        try
        {
            _ = MySqlWireAccessors.TryCompleteResultSet(conn, data);
        }
        catch (InvalidDataException)
        {
        }
        catch (MySqlException)
        {
        }
        catch (DecoderFallbackException)
        {
        }
    }
}
