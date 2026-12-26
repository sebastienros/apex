using System.Buffers.Binary;
using System.Collections;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Fuzzes <see cref="MySqlAuthentication"/> (native, caching_sha2, sha256, RSA OAEP PEM encryption),
/// <see cref="MySqlConnection"/> authentication state machine, <see cref="MySqlOperationName"/>,
/// <see cref="ApexSqlText"/> / <see cref="MySqlAdoReaderFactory"/>, and
/// <see cref="MySqlParameterEncoder"/>.
/// </summary>
internal static class AuthHandshakeTarget
{
    private static readonly string s_validRsaPem = CreateValidRsaPem();

    private static string CreateValidRsaPem()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportSubjectPublicKeyInfoPem();
    }

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            _ = MySqlOperationName.Get(string.Empty);
            return;
        }

        var mode = data[0] & 0x03;
        var body = data[1..];

        switch (mode)
        {
            case 0:
                ExerciseAuthPrimitives(body);
                break;
            case 1:
                ExerciseAuthHandshakeStateMachine(body);
                break;
            case 2:
                ExerciseSqlTextAndOperationName(body);
                break;
            default:
                ExerciseParameterEncoder(body);
                break;
        }
    }

    private static void ExerciseAuthPrimitives(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty)
        {
            _ = MySqlAuthentication.ScrambleNativePassword([], []);
            _ = MySqlAuthentication.ScrambleCachingSha2Password([], []);
            return;
        }

        var pwdLen = Math.Min(body[0], Math.Max(0, body.Length - 1));
        var rest = body[1..];
        var password = rest[..pwdLen];
        var afterPwd = rest[pwdLen..];

        // Realistic + boundary nonce lengths (0..64)
        var nonceLen = afterPwd.IsEmpty ? 0 : Math.Min(afterPwd[0] & 0x3F, Math.Max(0, afterPwd.Length - 1));
        var nonce = afterPwd.Length > 1 ? afterPwd.Slice(1, nonceLen) : ReadOnlySpan<byte>.Empty;
        var pemBytes = afterPwd.Length > 1 + nonceLen ? afterPwd[(1 + nonceLen)..] : ReadOnlySpan<byte>.Empty;

        _ = MySqlAuthentication.GetPasswordBytes(Encoding.UTF8.GetString(password));
        _ = MySqlAuthentication.GetNullTerminatedPassword(password);
        _ = MySqlAuthentication.ScrambleNativePassword(password, nonce);
        _ = MySqlAuthentication.ScrambleCachingSha2Password(password, nonce);

        // EncryptPassword with fuzz-supplied PEM (exact surface exposed to server AuthMoreData!)
        var fuzzPem = Encoding.UTF8.GetString(pemBytes);
        try
        {
            _ = MySqlAuthentication.EncryptPassword(password, nonce, fuzzPem);
        }
        catch (InvalidDataException)
        {
        }

        // Also test EncryptPassword with a valid 2048-bit RSA key when password fits RSA-OAEP-SHA1 limit (<= 213 bytes)
        if (password.Length <= 210)
        {
            try
            {
                _ = MySqlAuthentication.EncryptPassword(password, nonce, s_validRsaPem);
            }
            catch (InvalidDataException)
            {
            }
        }
    }

    private static void ExerciseAuthHandshakeStateMachine(ReadOnlySpan<byte> body)
    {
        if (body.Length < 2)
        {
            return;
        }

        var cfg = body[0];
        var wireBytes = body[1..].ToArray();

        var plugin = (cfg & 0x07) switch
        {
            0 => MySqlAuthenticationPlugin.Default,
            1 => MySqlAuthenticationPlugin.NativePassword,
            2 => MySqlAuthenticationPlugin.CachingSha2Password,
            3 => MySqlAuthenticationPlugin.Sha256Password,
            4 => MySqlAuthenticationPlugin.ClearPassword,
            _ => MySqlAuthenticationPlugin.Default,
        };
        var secure = (cfg & 0x08) != 0;
        var allowPubKey = (cfg & 0x10) != 0;
        var allowClear = (cfg & 0x20) != 0;
        var emptyPwd = (cfg & 0x40) != 0;
        var usePresetKey = (cfg & 0x80) != 0;

        var options = new MySqlConnectOptions
        {
            Username = "fuzzuser",
            Password = emptyPwd ? string.Empty : "fuzzpass",
            Database = "fuzzdb",
            AuthenticationPlugin = plugin,
            AllowPublicKeyRetrieval = allowPubKey,
            AllowCleartextPassword = allowClear,
            ServerRsaPublicKey = usePresetKey ? s_validRsaPem : null,
            SslMode = secure ? MySqlSslMode.Required : MySqlSslMode.Disabled,
            QueryCancellation = MySqlQueryCancellation.Disabled,
        };

        using var stream = new ChunkedMemoryStream(wireBytes, chunkSize: 13);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        MySqlHandshake handshake;
        try
        {
            using var greeting = MySqlPacketReader.ReadFromStreamAsync(
                stream,
                CancellationToken.None,
                MySqlProtocol.MaximumPreAuthPayloadLength).AsTask().GetAwaiter().GetResult();
            if (MySqlPackets.IsError(greeting.Span))
            {
                _ = MySqlPackets.ReadError(greeting.Span);
                return;
            }

            handshake = MySqlHandshake.Parse(greeting.Span, greeting.Sequence);
        }
        catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException or NotSupportedException or DecoderFallbackException)
        {
            return;
        }

        MySqlCapabilities capabilities;
        try
        {
            capabilities = MySqlWireAccessors.ComputeCapabilities(null, options, handshake, secure);
        }
        catch (NotSupportedException)
        {
            return;
        }

        var conn = MySqlWireAccessors.CreateConnection(
            options,
            socket,
            stream,
            secure,
            capabilities,
            SqlAuthenticationMethod.Password);
        try
        {
            MySqlWireAccessors.SetServerVersion(conn, MySqlConnection.ParseServerVersion(handshake.ServerVersion));
            MySqlWireAccessors.AuthenticateAsync(conn, handshake, (byte)(handshake.Sequence + 1), CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
        }
        catch (Exception ex) when (IsExpectedAuthException(ex))
        {
        }
        finally
        {
            conn.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static void ExerciseSqlTextAndOperationName(ReadOnlySpan<byte> body)
    {
        var sql = Encoding.UTF8.GetString(body);
        _ = MySqlOperationName.Get(sql);
        _ = MySqlAdoReaderFactory.Instance.CanExecuteNonQuery(sql, new MySqlDbParameterCollection());
    }

    private static void ExerciseParameterEncoder(ReadOnlySpan<byte> body)
    {
        if (body.Length < 2)
        {
            return;
        }

        var cursorType = (MySqlCursorType)(body[0] & 0x07);
        var count = Math.Min(body[1] & 0x1F, 16);
        var pos = 2;
        var values = new SqlValue[count];
        var disposableDocs = new List<JsonDocument>();
        try
        {
            for (var i = 0; i < count; i++)
            {
                var kind = pos < body.Length ? body[pos++] % 30 : 0;
                values[i] = BuildParameter(kind, body, ref pos, disposableDocs);
            }

            var parameters = SqlParameters.Create(values);
            var writer = new MySqlPayloadWriter();
            try
            {
                MySqlParameterEncoder.WriteExecute(writer, statementId: 42, cursorType, parameters, count);
                // Verify encoded header & bitmap can be read back cleanly.
                MySqlPayloadReader reader = new(writer.WrittenSpan);
                _ = reader.ReadByte();
                _ = reader.ReadUInt32();
                _ = reader.ReadByte();
                _ = reader.ReadUInt32();
                if (count > 0)
                {
                    reader.Skip((count + 7) / 8);
                    _ = reader.ReadByte();
                    reader.Skip(count * 2);
                }
            }
            finally
            {
                writer.Release();
            }
        }
        finally
        {
            foreach (var doc in disposableDocs)
            {
                doc.Dispose();
            }
        }
    }

    private static SqlValue BuildParameter(
        int kind,
        ReadOnlySpan<byte> body,
        ref int pos,
        List<JsonDocument> docs)
    {
        ulong u64 = ReadU64(body, ref pos);
        switch (kind)
        {
            case 0: return SqlValue.Null;
            case 1: return SqlValue.From((u64 & 1) != 0);
            case 2: return SqlValue.From(unchecked((sbyte)u64));
            case 3: return SqlValue.From(unchecked((byte)u64));
            case 4: return SqlValue.From(unchecked((short)u64));
            case 5: return SqlValue.From(unchecked((ushort)u64));
            case 6: return SqlValue.From(unchecked((int)u64));
            case 7: return SqlValue.From(unchecked((uint)u64));
            case 8: return SqlValue.From(unchecked((long)u64));
            case 9: return SqlValue.From(u64);
            case 10: return SqlValue.From(BitConverter.Int32BitsToSingle(unchecked((int)u64)));
            case 11: return SqlValue.From(BitConverter.Int64BitsToDouble(unchecked((long)u64)));
            case 12: return SqlValue.From(BitConverter.Int16BitsToHalf(unchecked((short)u64)));
            case 13:
                {
                    var scale = (byte)(u64 % 29);
                    var neg = (u64 & 0x100) != 0;
                    return SqlValue.From(new decimal(unchecked((int)u64), unchecked((int)(u64 >> 32)), 0, neg, scale));
                }
            case 14: return SqlValue.From(MySqlDecimal.Create(new BigInteger(unchecked((long)u64)), (int)(u64 % 40)));
            case 15: return SqlValue.From(new BigInteger(unchecked((long)u64)) * new BigInteger(1_000_000_000_000L));
            case 16: return SqlValue.From(new Int128(u64, u64 ^ 0x5555_5555_5555_5555UL));
            case 17: return SqlValue.From(new UInt128(u64, u64));
            case 18: return SqlValue.From(Encoding.UTF8.GetString(ReadSlice(body, ref pos, 32)));
            case 19:
                {
                    // Avoid lone UTF-16 surrogates in char parameter (valid Unicode BMP scalar)
                    var cp = (int)(u64 & 0xFFFF);
                    if (cp is >= 0xD800 and <= 0xDFFF) cp = 'A';
                    return SqlValue.From((char)cp);
                }
            case 20: return SqlValue.From(Encoding.UTF8.GetString(ReadSlice(body, ref pos, 16)).ToCharArray());
            case 21: return SqlValue.From(ReadSlice(body, ref pos, 32).ToArray());
            case 22: return SqlValue.From(new ReadOnlyMemory<byte>(ReadSlice(body, ref pos, 32).ToArray()));
            case 23:
                {
                    Span<byte> g = stackalloc byte[16];
                    BinaryPrimitives.WriteUInt64LittleEndian(g, u64);
                    BinaryPrimitives.WriteUInt64LittleEndian(g[8..], ~u64);
                    return SqlValue.From(new Guid(g));
                }
            case 24:
                {
                    var dayNumber = (int)(u64 % (ulong)(DateOnly.MaxValue.DayNumber + 1));
                    return SqlValue.From(DateOnly.FromDayNumber(dayNumber));
                }
            case 25:
                {
                    var ticks = (long)(u64 % (ulong)TimeSpan.TicksPerDay);
                    return SqlValue.From(new TimeOnly(ticks));
                }
            case 26:
                {
                    var ticks = (long)(u64 % (ulong)(DateTime.MaxValue.Ticks + 1));
                    return SqlValue.From(new DateTime(ticks, DateTimeKind.Unspecified));
                }
            case 27:
                {
                    var ticks = (long)(u64 % (ulong)(DateTimeOffset.MaxValue.Ticks + 1));
                    return SqlValue.From(new DateTimeOffset(ticks, TimeSpan.Zero));
                }
            case 28:
                {
                    // Arbitrary TimeSpan ticks across full Int64 range (including TimeSpan.MinValue!)
                    return SqlValue.From(new TimeSpan(unchecked((long)u64)));
                }
            default:
                {
                    var sub = (int)(u64 & 0x03);
                    if (sub == 0) return SqlValue.From(new IPAddress(unchecked((uint)u64)));
                    if (sub == 1) return SqlValue.From(new PhysicalAddress([(byte)u64, (byte)(u64 >> 8), 1, 2, 3, 4]));
                    if (sub == 2) return SqlValue.From(new BitArray((int)(u64 % 65)));
                    var doc = JsonDocument.Parse("{\"k\":1}");
                    docs.Add(doc);
                    return SqlValue.From(doc);
                }
        }
    }

    private static ulong ReadU64(ReadOnlySpan<byte> body, ref int pos)
    {
        if (pos >= body.Length)
        {
            return 0;
        }

        if (pos + 8 <= body.Length)
        {
            var v = BinaryPrimitives.ReadUInt64LittleEndian(body[pos..]);
            pos += 8;
            return v;
        }

        ulong acc = 0;
        var shift = 0;
        while (pos < body.Length)
        {
            acc |= (ulong)body[pos++] << shift;
            shift += 8;
        }

        return acc;
    }

    private static ReadOnlySpan<byte> ReadSlice(ReadOnlySpan<byte> body, ref int pos, int maxLen)
    {
        if (pos >= body.Length)
        {
            return ReadOnlySpan<byte>.Empty;
        }

        var len = Math.Min(body[pos++] % (maxLen + 1), body.Length - pos);
        var slice = body.Slice(pos, len);
        pos += len;
        return slice;
    }

    private static bool IsExpectedAuthException(Exception ex) =>
        ex is InvalidDataException or
            EndOfStreamException or
            MySqlException or
            AuthenticationException or
            NotSupportedException or
            DecoderFallbackException ||
        (ex is InvalidOperationException ioe &&
            ioe.Message.Contains("authentication response is too large", StringComparison.Ordinal));
}
