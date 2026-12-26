using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Text;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using ConnectorBuilder = MySqlConnector.MySqlConnectionStringBuilder;
using ConnectorSslMode = MySqlConnector.MySqlSslMode;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// High-throughput differential fuzz target comparing Apex MySQL parsers and codecs against
/// <see cref="MySqlConnector.MySqlConnectionStringBuilder"/>, BCL <see cref="decimal"/>,
/// a reference arbitrary-precision decimal oracle, and <see cref="MySqlParameterEncoder"/>
/// -&gt; <see cref="MySqlRowDecoder"/> / <see cref="MySqlValueCodec"/> binary wire round-trips.
/// </summary>
internal static class DifferentialTarget
{
    private static readonly BigInteger s_decimalMaxUnscaled = new(decimal.MaxValue);
    private static readonly Utf8StringCache s_stringCache = new(capacity: 64, maximumByteLength: 64);

    private static readonly string[] s_serverKeys = ["Server", "Host", "Data Source", "Address"];
    private static readonly string[] s_userKeys = ["User ID", "Uid", "User", "Username"];
    private static readonly string[] s_pwdKeys = ["Password", "Pwd"];
    private static readonly string[] s_dbKeys = ["Database", "Initial Catalog"];
    private static readonly string[] s_sslValues = ["None", "Preferred", "Required", "VerifyCA", "VerifyFull"];
    private static readonly string[] s_boolTrue = ["true", "1", "yes"];
    private static readonly string[] s_boolFalse = ["false", "0", "no"];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        var mode = data[0] & 0x03;
        var body = data[1..];
        switch (mode)
        {
            case 0:
                RunRawConnectionStringDifferential(body);
                break;

            case 1:
                RunStructuredConnectionStringDifferential(body);
                break;

            case 2:
                RunMySqlDecimalDifferential(body);
                break;

            default:
                RunParameterRoundTripDifferential(body);
                break;
        }
    }

    // -------------------------------------------------------------------------
    // Pillar 1: Connection string differential (Apex vs MySqlConnector)
    // -------------------------------------------------------------------------

    private static void RunRawConnectionStringDifferential(ReadOnlySpan<byte> body)
    {
        var raw = Encoding.UTF8.GetString(body);
        CompareConnectionStrings(raw);
    }

    private static void RunStructuredConnectionStringDifferential(ReadOnlySpan<byte> body)
    {
        var reader = new ByteCursor(body);
        var sb = new StringBuilder(128);
        var mask = reader.NextByte();
        var style = reader.NextByte();

        // Server / Host
        if ((mask & 0x01) != 0)
        {
            var key = s_serverKeys[reader.NextByte() % s_serverKeys.Length];
            var val = ReadFuzzToken(ref reader, maxLen: 20, allowSpecial: true);
            AppendKv(sb, key, val, style);
        }

        // Port
        if ((mask & 0x02) != 0)
        {
            var portRaw = reader.NextUInt16();
            var port = (portRaw % 65535) + 1;
            var portStr = (style & 0x80) != 0
                ? $"0{port.ToString(CultureInfo.InvariantCulture)}"
                : port.ToString(CultureInfo.InvariantCulture);
            AppendKv(sb, "Port", portStr, (byte)(style >> 1));
        }

        // Database
        if ((mask & 0x04) != 0)
        {
            var key = s_dbKeys[reader.NextByte() % s_dbKeys.Length];
            var val = ReadFuzzToken(ref reader, maxLen: 20, allowSpecial: true);
            AppendKv(sb, key, val, (byte)(style >> 2));
        }

        // User ID
        if ((mask & 0x08) != 0)
        {
            var key = s_userKeys[reader.NextByte() % s_userKeys.Length];
            var val = ReadFuzzToken(ref reader, maxLen: 16, allowSpecial: true);
            AppendKv(sb, key, val, (byte)(style >> 3));
        }

        // Password (rich quoting / semicolons / equals / quotes!)
        if ((mask & 0x10) != 0)
        {
            var key = s_pwdKeys[reader.NextByte() % s_pwdKeys.Length];
            var val = ReadFuzzToken(ref reader, maxLen: 24, allowSpecial: true);
            AppendKv(sb, key, val, (byte)(style >> 4));
        }

        // SslMode
        if ((mask & 0x20) != 0)
        {
            var ssl = s_sslValues[reader.NextByte() % s_sslValues.Length];
            AppendKv(sb, "SslMode", ssl, 0);
        }

        // ConnectionTimeout
        if ((mask & 0x40) != 0)
        {
            var timeout = 1 + (reader.NextUInt16() % 3600);
            var key = (reader.NextByte() & 1) == 0 ? "ConnectionTimeout" : "Connection Timeout";
            AppendKv(sb, key, timeout.ToString(CultureInfo.InvariantCulture), 0);
        }

        // Extra shared boolean options
        if ((mask & 0x80) != 0)
        {
            var b = reader.NextByte();
            var val = (b & 1) != 0
                ? s_boolTrue[(b >> 1) % s_boolTrue.Length]
                : s_boolFalse[(b >> 1) % s_boolFalse.Length];
            var key = ((b >> 4) & 0x03) switch
            {
                0 => "UseAffectedRows",
                1 => "AllowLoadLocalInfile",
                2 => "AllowPublicKeyRetrieval",
                _ => "Application Name",
            };
            if (string.Equals(key, "Application Name", StringComparison.Ordinal))
            {
                AppendKv(sb, key, ReadFuzzToken(ref reader, maxLen: 12, allowSpecial: true), style);
            }
            else
            {
                AppendKv(sb, key, val, 0);
            }
        }

        if (sb.Length == 0)
        {
            sb.Append("Server=localhost;Port=3306");
        }

        CompareConnectionStrings(sb.ToString());
    }

    private static void CompareConnectionStrings(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return;
        }

        // MySqlConnectOptions supports mysql:// and mariadb:// URIs; MySqlConnector does not.
        if (input.StartsWith("mysql://", StringComparison.OrdinalIgnoreCase) ||
            input.StartsWith("mariadb://", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                _ = MySqlConnectOptions.Parse(input);
            }
            catch (Exception ex) when (ex is FormatException or ArgumentException)
            {
            }

            return;
        }

        MySqlConnectOptions? apex = null;
        try
        {
            apex = MySqlConnectOptions.Parse(input);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
        }

        ConnectorBuilder? connector = null;
        try
        {
            connector = new ConnectorBuilder(input);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or KeyNotFoundException or OverflowException or NotSupportedException)
        {
        }

        if (apex is null || connector is null)
        {
            return;
        }

        // Filter out documented/non-bug grammar differences between DbConnectionStringBuilder
        // and MySqlConnectionStringParser (non-ASCII Unicode whitespace like NBSP, ASCII
        // control characters in unquoted values, and DbConnectionStringBuilder's '==' key-escaping).
        if (ContainsNonAsciiWhitespaceOrControl(input) || input.Contains("==", StringComparison.Ordinal))
        {
            return;
        }

        // Only compare Host/Server when explicitly set (Apex defaults to "localhost", MySqlConnector to "").
        if (connector.ContainsKey("Server"))
        {
            AssertEqual("Host/Server", apex.Host, connector.Server, input);
        }

        // Port defaults to 3306 in both.
        if ((uint)apex.Port != connector.Port)
        {
            throw new InvalidOperationException(
                $"Connection-string differential mismatch on Port: Apex={apex.Port}, MySqlConnector={connector.Port}, Input='{Describe(input)}'.");
        }

        // Database defaults to "" in both.
        AssertEqual("Database", apex.Database, connector.Database, input);

        // Only compare Username/UserID when explicitly set (Apex defaults to "root", MySqlConnector to "").
        if (connector.ContainsKey("User ID"))
        {
            AssertEqual("Username/UserID", apex.Username, connector.UserID, input);
        }

        // Password defaults to "" in both.
        AssertEqual("Password", apex.Password, connector.Password, input);

        // SslMode when explicitly set.
        if (connector.ContainsKey("SslMode"))
        {
            var expectedSsl = connector.SslMode switch
            {
                ConnectorSslMode.None => MySqlSslMode.Disabled,
                ConnectorSslMode.Preferred => MySqlSslMode.Preferred,
                ConnectorSslMode.Required => MySqlSslMode.Required,
                ConnectorSslMode.VerifyCA => MySqlSslMode.VerifyCa,
                ConnectorSslMode.VerifyFull => MySqlSslMode.VerifyIdentity,
                _ => apex.SslMode,
            };
            if (apex.SslMode != expectedSsl)
            {
                throw new InvalidOperationException(
                    $"Connection-string differential mismatch on SslMode: Apex={apex.SslMode}, MySqlConnector={connector.SslMode}, Input='{Describe(input)}'.");
            }
        }

        // ConnectTimeout when explicitly set (Apex defaults to 30s, MySqlConnector to 15s).
        if (connector.ContainsKey("ConnectionTimeout"))
        {
            var apexSeconds = (uint)apex.ConnectTimeout.TotalSeconds;
            if (apexSeconds != connector.ConnectionTimeout)
            {
                throw new InvalidOperationException(
                    $"Connection-string differential mismatch on ConnectTimeout: Apex={apexSeconds}, MySqlConnector={connector.ConnectionTimeout}, Input='{Describe(input)}'.");
            }
        }

        if (connector.ContainsKey("UseAffectedRows") && apex.UseAffectedRows != connector.UseAffectedRows)
        {
            throw new InvalidOperationException(
                $"Connection-string differential mismatch on UseAffectedRows: Apex={apex.UseAffectedRows}, MySqlConnector={connector.UseAffectedRows}, Input='{Describe(input)}'.");
        }

        if (connector.ContainsKey("AllowLoadLocalInfile") && apex.AllowLoadLocalInfile != connector.AllowLoadLocalInfile)
        {
            throw new InvalidOperationException(
                $"Connection-string differential mismatch on AllowLoadLocalInfile: Apex={apex.AllowLoadLocalInfile}, MySqlConnector={connector.AllowLoadLocalInfile}, Input='{Describe(input)}'.");
        }

        if (connector.ContainsKey("AllowPublicKeyRetrieval") && apex.AllowPublicKeyRetrieval != connector.AllowPublicKeyRetrieval)
        {
            throw new InvalidOperationException(
                $"Connection-string differential mismatch on AllowPublicKeyRetrieval: Apex={apex.AllowPublicKeyRetrieval}, MySqlConnector={connector.AllowPublicKeyRetrieval}, Input='{Describe(input)}'.");
        }
    }

    private static void AppendKv(StringBuilder sb, string key, string value, byte style)
    {
        if (sb.Length > 0)
        {
            sb.Append(';');
            if ((style & 0x20) != 0)
            {
                sb.Append(';');
            }

            if ((style & 0x40) != 0)
            {
                sb.Append(' ');
            }
        }

        sb.Append(key);
        if ((style & 0x08) != 0)
        {
            sb.Append(" = ");
        }
        else
        {
            sb.Append('=');
        }

        var mustQuote = value.Length > 0 && (
            value.Contains(';', StringComparison.Ordinal) ||
            value[0] is ' ' or '\'' or '"' ||
            value[^1] == ' ');

        var quoteMode = style & 0x03;
        if (mustQuote && quoteMode == 0)
        {
            quoteMode = 1;
        }

        if (quoteMode == 1)
        {
            sb.Append('\'');
            sb.Append(value.Replace("'", "''", StringComparison.Ordinal));
            sb.Append('\'');
        }
        else if (quoteMode == 2)
        {
            sb.Append('"');
            sb.Append(value.Replace("\"", "\"\"", StringComparison.Ordinal));
            sb.Append('"');
        }
        else
        {
            // Ensure unquoted value doesn't contain characters that require quoting.
            var safe = value.Trim().Replace(";", string.Empty, StringComparison.Ordinal);
            if (safe.Length > 0 && safe[0] is '\'' or '"')
            {
                safe = "x" + safe;
            }

            sb.Append(safe);
        }
    }

    private static string ReadFuzzToken(ref ByteCursor cursor, int maxLen, bool allowSpecial)
    {
        const string safeAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-:@/";
        const string specialAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789._-;='\" :/";
        var alphabet = allowSpecial ? specialAlphabet : safeAlphabet;
        var len = cursor.NextByte() % (maxLen + 1);
        if (len == 0)
        {
            return string.Empty;
        }

        Span<char> chars = stackalloc char[len];
        for (var i = 0; i < len; i++)
        {
            chars[i] = alphabet[cursor.NextByte() % alphabet.Length];
        }

        return new string(chars);
    }

    private static bool ContainsNonAsciiWhitespaceOrControl(string input)
    {
        for (var i = 0; i < input.Length; i++)
        {
            var c = input[i];
            if (c < 0x20 || c == 0x7F || (c > 0x7F && char.IsWhiteSpace(c)))
            {
                return true;
            }
        }

        return false;
    }

    private static void AssertEqual(string field, string apexVal, string connectorVal, string input)
    {
        if (!string.Equals(apexVal, connectorVal, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"Connection-string differential mismatch on {field}: Apex='{apexVal}', MySqlConnector='{connectorVal}', Input='{Describe(input)}'.");
        }
    }

    // -------------------------------------------------------------------------
    // Pillar 2: MySqlDecimal differential (Apex vs BCL decimal + BigInteger oracle)
    // -------------------------------------------------------------------------

    private static void RunMySqlDecimalDifferential(ReadOnlySpan<byte> body)
    {
        // 1. Direct raw UTF-8 text from fuzz bytes
        if (!body.IsEmpty)
        {
            var rawText = Encoding.UTF8.GetString(body);
            CheckSingleDecimal(rawText, body);
        }

        // 2. Structured high-precision / boundary decimal constructed from fuzz bytes
        var structured = BuildStructuredDecimalString(body);
        CheckSingleDecimal(structured, Encoding.UTF8.GetBytes(structured));
    }

    private static string BuildStructuredDecimalString(ReadOnlySpan<byte> body)
    {
        var cursor = new ByteCursor(body);
        var flags = cursor.NextByte();
        var sb = new StringBuilder(96);

        var signMode = flags & 0x03;
        if (signMode == 1)
        {
            sb.Append('-');
        }
        else if (signMode == 2)
        {
            sb.Append('+');
        }

        var special = (flags >> 2) & 0x07;
        switch (special)
        {
            case 1:
                // Exact decimal.MaxValue boundary
                sb.Append("79228162514264337593543950335");
                if ((flags & 0x20) != 0)
                {
                    sb.Append(".00000000000000000000000000000");
                }

                return sb.ToString();

            case 2:
                // UInt128.MaxValue boundary (39 digits -> tests medium->large transition)
                sb.Append("34028236692093846346337460743176821145");
                sb.Append((char)('0' + (cursor.NextByte() % 10)));
                if ((flags & 0x20) != 0)
                {
                    sb.Append('.');
                    sb.Append((char)('0' + (cursor.NextByte() % 10)));
                }

                return sb.ToString();

            case 3:
                // ulong.MaxValue boundary (20 digits -> tests small->medium transition)
                sb.Append("1844674407370955161");
                sb.Append((char)('0' + (cursor.NextByte() % 10)));
                sb.Append((char)('0' + (cursor.NextByte() % 10)));
                return sb.ToString();

            case 4:
                // High scale (>80 fractional digits -> tests ToString() BigInteger fallback)
                sb.Append("0.");
                var zeros = 28 + (cursor.NextByte() % 70);
                sb.Append('0', zeros);
                sb.Append((char)('0' + (cursor.NextByte() % 10)));
                return sb.ToString();

            default:
                var intDigits = cursor.NextByte() % 48;
                var fracDigits = cursor.NextByte() % 48;
                var hasDot = (flags & 0x20) != 0 || fracDigits > 0;
                if (intDigits == 0 && fracDigits == 0)
                {
                    intDigits = 1;
                }

                for (var i = 0; i < intDigits; i++)
                {
                    sb.Append((char)('0' + (cursor.NextByte() % 10)));
                }

                if (hasDot)
                {
                    sb.Append('.');
                    for (var i = 0; i < fracDigits; i++)
                    {
                        sb.Append((char)('0' + (cursor.NextByte() % 10)));
                    }
                }

                return sb.ToString();
        }
    }

    private static void CheckSingleDecimal(string text, ReadOnlySpan<byte> utf8)
    {
        var refValid = TryParseReferenceDecimal(text, out var refUnscaled, out var refScale);

        var apexStrOk = false;
        MySqlDecimal apexStr = default;
        try
        {
            apexStr = MySqlDecimal.Parse(text);
            apexStrOk = true;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
        }

        // Only compare UTF-8 overload directly when utf8 is valid round-trip UTF-8 of text
        var utf8MatchesText = Encoding.UTF8.GetBytes(text).AsSpan().SequenceEqual(utf8);
        if (utf8MatchesText)
        {
            var apexUtf8Ok = false;
            MySqlDecimal apexUtf8 = default;
            try
            {
                apexUtf8 = MySqlDecimal.Parse(utf8);
                apexUtf8Ok = true;
            }
            catch (FormatException)
            {
            }

            if (apexStrOk != apexUtf8Ok)
            {
                throw new InvalidOperationException(
                    $"MySqlDecimal.Parse(string) vs Parse(ReadOnlySpan<byte>) disagreed on '{Describe(text)}': str={apexStrOk}, utf8={apexUtf8Ok}.");
            }

            if (apexStrOk && apexStr != apexUtf8)
            {
                throw new InvalidOperationException(
                    $"MySqlDecimal.Parse(string) vs Parse(ReadOnlySpan<byte>) produced different values on '{Describe(text)}': '{apexStr}' vs '{apexUtf8}'.");
            }
        }

        if (refValid != apexStrOk)
        {
            throw new InvalidOperationException(
                $"MySqlDecimal.Parse disagreed with reference grammar on '{Describe(text)}': ref={refValid}, apex={apexStrOk}.");
        }

        if (!refValid)
        {
            return;
        }

        if (apexStr.UnscaledValue != refUnscaled || apexStr.Scale != refScale)
        {
            throw new InvalidOperationException(
                $"MySqlDecimal value mismatch on '{Describe(text)}': expected ({refUnscaled}, scale {refScale}), got ({apexStr.UnscaledValue}, scale {apexStr.Scale}).");
        }

        // Create() round-trip check
        var created = MySqlDecimal.Create(refUnscaled, refScale);
        if (created != apexStr || created.UnscaledValue != refUnscaled || created.Scale != refScale)
        {
            throw new InvalidOperationException(
                $"MySqlDecimal.Create mismatch on '{Describe(text)}': created=({created.UnscaledValue}, {created.Scale}), parsed=({apexStr.UnscaledValue}, {apexStr.Scale}).");
        }

        // ToString() -> Parse() exact round-trip
        var formatted = apexStr.ToString();
        var reparsed = MySqlDecimal.Parse(formatted);
        if (reparsed != apexStr || reparsed.UnscaledValue != refUnscaled || reparsed.Scale != refScale)
        {
            throw new InvalidOperationException(
                $"MySqlDecimal ToString->Parse round-trip mismatch: orig=({refUnscaled}, {refScale}), formatted='{formatted}', reparsed=({reparsed.UnscaledValue}, {reparsed.Scale}).");
        }

        // TryFormatUtf8 -> Parse(ReadOnlySpan<byte>) exact round-trip + tight buffer boundary check
        Span<byte> utf8Buf = stackalloc byte[256];
        if (apexStr.TryFormatUtf8(utf8Buf, out var written))
        {
            var utf8Formatted = Encoding.UTF8.GetString(utf8Buf[..written]);
            if (!string.Equals(utf8Formatted, formatted, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"MySqlDecimal TryFormatUtf8 vs ToString mismatch: utf8='{utf8Formatted}', str='{formatted}'.");
            }

            var reparsedUtf8 = MySqlDecimal.Parse(utf8Buf[..written]);
            if (reparsedUtf8 != apexStr)
            {
                throw new InvalidOperationException(
                    $"MySqlDecimal TryFormatUtf8->Parse round-trip mismatch: orig='{formatted}', reparsed='{reparsedUtf8}'.");
            }

            if (written > 0 && apexStr.TryFormatUtf8(utf8Buf[..(written - 1)], out _))
            {
                throw new InvalidOperationException(
                    $"MySqlDecimal.TryFormatUtf8 succeeded into undersized buffer ({written - 1} < {written}) for '{formatted}'.");
            }
        }

        // BCL decimal.TryParse differential
        var bclOk = decimal.TryParse(
            text,
            NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint,
            CultureInfo.InvariantCulture,
            out var bclDec);

        var inExactDecimalRange = refScale <= 28 && BigInteger.Abs(refUnscaled) <= s_decimalMaxUnscaled;
        if (inExactDecimalRange && !bclOk)
        {
            throw new InvalidOperationException(
                $"Reference expected exact System.Decimal range for '{Describe(text)}', but decimal.TryParse failed.");
        }

        if (bclOk)
        {
            var apexDec = apexStr.ToDecimal();
            if (apexDec != bclDec)
            {
                throw new InvalidOperationException(
                    $"MySqlDecimal.ToDecimal() mismatch vs decimal.TryParse on '{Describe(text)}': apex={apexDec}, bcl={bclDec}.");
            }
        }
        else
        {
            var overflowed = false;
            try
            {
                _ = apexStr.ToDecimal();
            }
            catch (OverflowException)
            {
                overflowed = true;
            }

            if (!overflowed)
            {
                throw new InvalidOperationException(
                    $"MySqlDecimal.ToDecimal() succeeded on '{Describe(text)}' where decimal.TryParse overflowed.");
            }
        }

        // Cross-check MySqlValueCodec.ParseDecimal against BCL decimal when it succeeds.
        // Outside exact System.Decimal range (>28-29 digits), Utf8Parser rounds ties away from zero
        // whereas decimal.TryParse uses banker's rounding (to even), so exact equality applies within
        // exact decimal range.
        if (utf8MatchesText)
        {
            try
            {
                var codecDec = MySqlValueCodec.ParseDecimal(utf8);
                if (!bclOk || (inExactDecimalRange && codecDec != bclDec))
                {
                    throw new InvalidOperationException(
                        $"MySqlValueCodec.ParseDecimal disagreed with decimal.TryParse on '{Describe(text)}': codec={codecDec}, bclOk={bclOk}, bcl={bclDec}.");
                }
            }
            catch (FormatException)
            {
            }
        }
    }

    private static bool TryParseReferenceDecimal(string text, out BigInteger unscaled, out int scale)
    {
        unscaled = BigInteger.Zero;
        scale = 0;
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        var pos = 0;
        var negative = false;
        if (text[0] == '-')
        {
            negative = true;
            pos = 1;
        }
        else if (text[0] == '+')
        {
            pos = 1;
        }

        var seenDot = false;
        var digits = 0;
        var mag = BigInteger.Zero;
        for (; pos < text.Length; pos++)
        {
            var c = text[pos];
            if (c == '.' && !seenDot)
            {
                seenDot = true;
                continue;
            }

            if (c is < '0' or > '9')
            {
                return false;
            }

            digits++;
            if (seenDot)
            {
                scale++;
            }

            mag = (mag * 10) + (c - '0');
        }

        if (digits == 0)
        {
            return false;
        }

        unscaled = mag.IsZero ? BigInteger.Zero : (negative ? -mag : mag);
        return true;
    }

    // -------------------------------------------------------------------------
    // Pillar 3: Parameter encode -> binary wire decode round-trip differential
    // -------------------------------------------------------------------------

    private static void RunParameterRoundTripDifferential(ReadOnlySpan<byte> body)
    {
        var cursor = new ByteCursor(body);
        var count = 1 + (cursor.NextByte() & 0x0F); // 1..16 columns (crosses 1-byte and 2-byte null bitmaps!)
        var items = new TypedTestValue[count];
        var sqlValues = new SqlValue[count];

        for (var i = 0; i < count; i++)
        {
            var kind = cursor.NextByte() % 23;
            items[i] = GenerateTypedValue(kind, ref cursor);
            sqlValues[i] = items[i].Value;
        }

        // Encode via MySqlParameterEncoder.WriteExecute
        var writer = new MySqlPayloadWriter();
        byte[] encodedExec;
        try
        {
            MySqlParameterEncoder.WriteExecute(
                writer,
                statementId: 42,
                MySqlCursorType.NoCursor,
                SqlParameters.FromOwned(sqlValues),
                expectedCount: count);
            encodedExec = writer.WrittenSpan.ToArray();
        }
        finally
        {
            writer.Release();
        }

        // Parse COM_STMT_EXECUTE wire header and transpose to a MySQL Binary Resultset Row
        var span = encodedExec.AsSpan();
        var paramBitmapLen = (count + 7) / 8;
        var headerLen = 10 + paramBitmapLen + 1 + (count * 2);
        if (span.Length < headerLen ||
            span[0] != (byte)MySqlCommand.StatementExecute ||
            BinaryPrimitives.ReadUInt32LittleEndian(span[1..]) != 42u ||
            span[5] != (byte)MySqlCursorType.NoCursor ||
            BinaryPrimitives.ReadUInt32LittleEndian(span[6..]) != 1u ||
            span[10 + paramBitmapLen] != 1)
        {
            throw new InvalidOperationException("MySqlParameterEncoder produced malformed COM_STMT_EXECUTE framing.");
        }

        var paramNullBitmap = span.Slice(10, paramBitmapLen);
        var typesSpan = span.Slice(10 + paramBitmapLen + 1, count * 2);
        var valuesPayload = span[headerLen..];

        // Build matching MySqlColumnMetadata[] and 2-bit-offset row null bitmap
        var columns = new MySqlColumnMetadata[count];
        var rowBitmapLen = (count + 9) / 8;
        var binaryRow = new byte[1 + rowBitmapLen + valuesPayload.Length];
        binaryRow[0] = MySqlProtocol.OkHeader;

        for (var i = 0; i < count; i++)
        {
            var paramIsNull = (paramNullBitmap[i >> 3] & (1 << (i & 7))) != 0;
            if (paramIsNull != items[i].IsNull)
            {
                throw new InvalidOperationException(
                    $"Null bitmap mismatch at param {i}: encoded={paramIsNull}, expected={items[i].IsNull}.");
            }

            if (paramIsNull)
            {
                binaryRow[1 + ((i + 2) >> 3)] |= (byte)(1 << ((i + 2) & 7));
            }

            var wireType = (MySqlType)typesSpan[i * 2];
            var unsigned = (typesSpan[(i * 2) + 1] & 0x80) != 0;
            var isBlob = wireType == MySqlType.Blob;
            var flags = (unsigned ? MySqlColumnFlags.Unsigned : MySqlColumnFlags.None) |
                        (isBlob ? (MySqlColumnFlags.Blob | MySqlColumnFlags.Binary) : MySqlColumnFlags.None);
            var charset = isBlob ? MySqlProtocol.BinaryCollation : MySqlProtocol.Utf8Mb4Collation;
            columns[i] = new MySqlColumnMetadata(
                $"c{i.ToString(CultureInfo.InvariantCulture)}",
                $"c{i.ToString(CultureInfo.InvariantCulture)}",
                "t",
                "t",
                "test",
                wireType,
                flags,
                charset,
                255,
                0);
        }

        valuesPayload.CopyTo(binaryRow.AsSpan(1 + rowBitmapLen));

        // Decode with MySqlRowDecoder and assert EXACT round-trip equality!
        var decoder = new MySqlRowDecoder(s_stringCache, MySqlZeroDateBehavior.Error);
        decoder.SetColumns(columns, binary: true);
        decoder.ValidateRow(binaryRow);

        ReadOnlyMemory<byte> rowMem = binaryRow;
        for (var i = 0; i < count; i++)
        {
            VerifyDecodedColumn(decoder, rowMem, i, items[i]);
        }

        // Also re-verify in reverse order after buffer mutation notification (stresses FieldCursor!)
        MySqlRowDecoder.NotifyBufferMutated();
        for (var i = count - 1; i >= 0; i--)
        {
            VerifyDecodedColumn(decoder, rowMem, i, items[i]);
        }
    }

    private static TypedTestValue GenerateTypedValue(int kind, ref ByteCursor cursor)
    {
        switch (kind)
        {
            case 0:
                return new TypedTestValue(ValueKind.Null, SqlValue.Null, null);

            case 1:
                {
                    var v = unchecked((sbyte)cursor.NextByte());
                    return new TypedTestValue(ValueKind.SByte, SqlValue.From(v), v);
                }

            case 2:
                {
                    var v = cursor.NextByte();
                    return new TypedTestValue(ValueKind.Byte, SqlValue.From(v), v);
                }

            case 3:
                {
                    var v = unchecked((short)cursor.NextUInt16());
                    return new TypedTestValue(ValueKind.Int16, SqlValue.From(v), v);
                }

            case 4:
                {
                    var v = cursor.NextUInt16();
                    return new TypedTestValue(ValueKind.UInt16, SqlValue.From(v), v);
                }

            case 5:
                {
                    var v = unchecked((int)cursor.NextUInt32());
                    return new TypedTestValue(ValueKind.Int32, SqlValue.From(v), v);
                }

            case 6:
                {
                    var v = cursor.NextUInt32();
                    return new TypedTestValue(ValueKind.UInt32, SqlValue.From(v), v);
                }

            case 7:
                {
                    var v = unchecked((long)cursor.NextUInt64());
                    return new TypedTestValue(ValueKind.Int64, SqlValue.From(v), v);
                }

            case 8:
                {
                    var v = cursor.NextUInt64();
                    return new TypedTestValue(ValueKind.UInt64, SqlValue.From(v), v);
                }

            case 9:
                {
                    var v = BitConverter.Int32BitsToSingle(unchecked((int)cursor.NextUInt32()));
                    return new TypedTestValue(ValueKind.Single, SqlValue.From(v), v);
                }

            case 10:
                {
                    var v = BitConverter.Int64BitsToDouble(unchecked((long)cursor.NextUInt64()));
                    return new TypedTestValue(ValueKind.Double, SqlValue.From(v), v);
                }

            case 11:
                {
                    var lo = unchecked((int)cursor.NextUInt32());
                    var mid = unchecked((int)cursor.NextUInt32());
                    var hi = unchecked((int)cursor.NextUInt32());
                    var b = cursor.NextByte();
                    var v = new decimal(lo, mid, hi, isNegative: (b & 0x80) != 0, scale: (byte)(b % 29));
                    return new TypedTestValue(ValueKind.Decimal, SqlValue.From(v), v);
                }

            case 12:
                {
                    var decStr = BuildStructuredDecimalString(cursor.PeekRemaining(16));
                    _ = cursor.NextByte();
                    var v = MySqlDecimal.Parse(decStr);
                    return new TypedTestValue(ValueKind.MySqlDecimal, (SqlValue)v, v);
                }

            case 13:
                {
                    var v = (cursor.NextByte() & 1) != 0;
                    return new TypedTestValue(ValueKind.Boolean, SqlValue.From(v), v);
                }

            case 14:
                {
                    Span<byte> g = stackalloc byte[16];
                    for (var j = 0; j < 16; j++)
                    {
                        g[j] = cursor.NextByte();
                    }

                    var v = new Guid(g);
                    return new TypedTestValue(ValueKind.Guid, SqlValue.From(v), v);
                }

            case 15:
                {
                    var year = 1 + (cursor.NextUInt16() % 9999);
                    var month = 1 + (cursor.NextByte() % 12);
                    var day = 1 + (cursor.NextByte() % DateTime.DaysInMonth(year, month));
                    var v = new DateOnly(year, month, day);
                    return new TypedTestValue(ValueKind.DateOnly, SqlValue.From(v), v);
                }

            case 16:
                {
                    // Microsecond-aligned TimeOnly
                    var rawTicks = (long)(cursor.NextUInt64() % (ulong)TimeSpan.TicksPerDay);
                    var v = new TimeOnly(rawTicks - (rawTicks % TimeSpan.TicksPerMicrosecond));
                    return new TypedTestValue(ValueKind.TimeOnly, SqlValue.From(v), v);
                }

            case 17:
                {
                    // Microsecond-aligned DateTime covering 4-byte (midnight), 7-byte (hms), and 11-byte (micros) forms
                    var variant = cursor.NextByte() & 0x03;
                    var year = 1 + (cursor.NextUInt16() % 9999);
                    var month = 1 + (cursor.NextByte() % 12);
                    var day = 1 + (cursor.NextByte() % DateTime.DaysInMonth(year, month));
                    var hour = variant == 0 ? 0 : cursor.NextByte() % 24;
                    var minute = variant == 0 ? 0 : cursor.NextByte() % 60;
                    var second = variant == 0 ? 0 : cursor.NextByte() % 60;
                    var micros = variant >= 2 ? (int)(cursor.NextUInt32() % 1_000_000) : 0;
                    var v = new DateTime(year, month, day, hour, minute, second, DateTimeKind.Unspecified)
                        .AddTicks(micros * 10L);
                    return new TypedTestValue(ValueKind.DateTime, SqlValue.From(v), v);
                }

            case 18:
                {
                    // Microsecond-aligned TimeSpan covering 0-byte (Zero), 8-byte (no micros), 12-byte (micros), negative & multi-day
                    var variant = cursor.NextByte() & 0x03;
                    if (variant == 0)
                    {
                        return new TypedTestValue(ValueKind.TimeSpan, SqlValue.From(TimeSpan.Zero), TimeSpan.Zero);
                    }

                    var rawTicks = unchecked((long)cursor.NextUInt64());
                    // Truncate toward zero to whole microseconds (also avoids long.MinValue sub-microsecond remainder)
                    var aligned = (rawTicks / TimeSpan.TicksPerMicrosecond) * TimeSpan.TicksPerMicrosecond;
                    if (variant == 1)
                    {
                        aligned = (aligned / TimeSpan.TicksPerSecond) * TimeSpan.TicksPerSecond;
                    }

                    var v = new TimeSpan(aligned);
                    return new TypedTestValue(ValueKind.TimeSpan, SqlValue.From(v), v);
                }

            case 19:
                {
                    // Valid UTF-8 strings including empty, multi-byte Unicode, and >250-byte lenenc
                    var lenKind = cursor.NextByte();
                    var len = (lenKind & 0x03) == 3 ? 260 : (lenKind % 24);
                    var sb = new StringBuilder(len);
                    for (var j = 0; j < len; j++)
                    {
                        var b = cursor.NextByte();
                        if ((b & 0xE0) == 0xE0)
                        {
                            sb.Append('é');
                        }
                        else if ((b & 0xE0) == 0xC0)
                        {
                            sb.Append('中');
                        }
                        else
                        {
                            sb.Append((char)(0x20 + (b % 95)));
                        }
                    }

                    var v = sb.ToString();
                    return new TypedTestValue(ValueKind.String, SqlValue.From(v), v);
                }

            case 20:
                {
                    var lenKind = cursor.NextByte();
                    var len = (lenKind & 0x03) == 3 ? 260 : (lenKind % 24);
                    var bytes = new byte[len];
                    for (var j = 0; j < len; j++)
                    {
                        bytes[j] = cursor.NextByte();
                    }

                    return new TypedTestValue(ValueKind.Bytes, SqlValue.From(bytes), bytes);
                }

            case 21:
                {
                    var v = new IPAddress([cursor.NextByte(), cursor.NextByte(), cursor.NextByte(), cursor.NextByte()]);
                    return new TypedTestValue(ValueKind.IPAddress, SqlValue.From(v), v);
                }

            default:
                {
                    var v = new PhysicalAddress([
                        cursor.NextByte(), cursor.NextByte(), cursor.NextByte(),
                        cursor.NextByte(), cursor.NextByte(), cursor.NextByte(),
                    ]);
                    return new TypedTestValue(ValueKind.PhysicalAddress, SqlValue.From(v), v);
                }
        }
    }

    private static void VerifyDecodedColumn(
        MySqlRowDecoder decoder,
        ReadOnlyMemory<byte> rowMem,
        int ordinal,
        TypedTestValue expected)
    {
        var col = decoder.Columns[ordinal];
        var isNull = decoder.IsNull(rowMem, ordinal);
        if (isNull != expected.IsNull)
        {
            throw new InvalidOperationException(
                $"Round-trip IsNull mismatch at col {ordinal} ({expected.Kind}): decoded={isNull}, expected={expected.IsNull}.");
        }

        if (expected.IsNull)
        {
            return;
        }

        switch (expected.Kind)
        {
            case ValueKind.SByte:
                AssertExact(ordinal, expected.Kind, (sbyte)expected.Raw!, decoder.Decode<sbyte>(rowMem, ordinal));
                break;

            case ValueKind.Byte:
                AssertExact(ordinal, expected.Kind, (byte)expected.Raw!, decoder.Decode<byte>(rowMem, ordinal));
                break;

            case ValueKind.Int16:
                AssertExact(ordinal, expected.Kind, (short)expected.Raw!, decoder.DecodeInt16(rowMem, ordinal, col));
                break;

            case ValueKind.UInt16:
                AssertExact(ordinal, expected.Kind, (ushort)expected.Raw!, decoder.Decode<ushort>(rowMem, ordinal));
                break;

            case ValueKind.Int32:
                AssertExact(ordinal, expected.Kind, (int)expected.Raw!, decoder.DecodeInt32(rowMem, ordinal, col));
                break;

            case ValueKind.UInt32:
                AssertExact(ordinal, expected.Kind, (uint)expected.Raw!, decoder.Decode<uint>(rowMem, ordinal));
                break;

            case ValueKind.Int64:
                AssertExact(ordinal, expected.Kind, (long)expected.Raw!, decoder.DecodeInt64(rowMem, ordinal, col));
                break;

            case ValueKind.UInt64:
                AssertExact(ordinal, expected.Kind, (ulong)expected.Raw!, decoder.Decode<ulong>(rowMem, ordinal));
                break;

            case ValueKind.Single:
                {
                    var exp = (float)expected.Raw!;
                    var act = decoder.DecodeFloat(rowMem, ordinal, col);
                    if (!(float.IsNaN(exp) && float.IsNaN(act)) &&
                        BitConverter.SingleToInt32Bits(exp) != BitConverter.SingleToInt32Bits(act))
                    {
                        throw new InvalidOperationException(
                            $"Round-trip Single bit mismatch at col {ordinal}: expected=0x{BitConverter.SingleToInt32Bits(exp):X8} ({exp}), actual=0x{BitConverter.SingleToInt32Bits(act):X8} ({act}).");
                    }

                    break;
                }

            case ValueKind.Double:
                {
                    var exp = (double)expected.Raw!;
                    var act = decoder.DecodeDouble(rowMem, ordinal, col);
                    if (!(double.IsNaN(exp) && double.IsNaN(act)) &&
                        BitConverter.DoubleToInt64Bits(exp) != BitConverter.DoubleToInt64Bits(act))
                    {
                        throw new InvalidOperationException(
                            $"Round-trip Double bit mismatch at col {ordinal}: expected=0x{BitConverter.DoubleToInt64Bits(exp):X16} ({exp}), actual=0x{BitConverter.DoubleToInt64Bits(act):X16} ({act}).");
                    }

                    break;
                }

            case ValueKind.Decimal:
                {
                    var exp = (decimal)expected.Raw!;
                    var act = decoder.DecodeDecimal(rowMem, ordinal, col);
                    if (exp != act)
                    {
                        throw new InvalidOperationException(
                            $"Round-trip Decimal mismatch at col {ordinal}: expected={exp}, actual={act}.");
                    }

                    var rawField = decoder.GetField(rowMem.Span, ordinal, out _);
                    var codecDec = MySqlValueCodec.ParseDecimal(rawField);
                    if (codecDec != exp)
                    {
                        throw new InvalidOperationException(
                            $"Round-trip MySqlValueCodec.ParseDecimal mismatch at col {ordinal}: expected={exp}, actual={codecDec}.");
                    }

                    break;
                }

            case ValueKind.MySqlDecimal:
                {
                    var exp = (MySqlDecimal)expected.Raw!;
                    var act = decoder.Decode<MySqlDecimal>(rowMem, ordinal);
                    if (exp != act || exp.UnscaledValue != act.UnscaledValue || exp.Scale != act.Scale)
                    {
                        throw new InvalidOperationException(
                            $"Round-trip MySqlDecimal mismatch at col {ordinal}: expected='{exp}' ({exp.UnscaledValue}, s={exp.Scale}), actual='{act}' ({act.UnscaledValue}, s={act.Scale}).");
                    }

                    break;
                }

            case ValueKind.Boolean:
                AssertExact(ordinal, expected.Kind, (bool)expected.Raw!, decoder.DecodeBoolean(rowMem, ordinal, col));
                break;

            case ValueKind.Guid:
                AssertExact(ordinal, expected.Kind, (Guid)expected.Raw!, decoder.DecodeGuid(rowMem, ordinal, col));
                break;

            case ValueKind.DateOnly:
                {
                    var exp = (DateOnly)expected.Raw!;
                    var act = decoder.DecodeDateOnly(rowMem, ordinal, col);
                    AssertExact(ordinal, expected.Kind, exp, act);
                    var rawField = decoder.GetField(rowMem.Span, ordinal, out _);
                    var dt = MySqlValueCodec.ReadBinaryDateTime(rawField, out var isZero);
                    if (isZero || DateOnly.FromDateTime(dt) != exp)
                    {
                        throw new InvalidOperationException(
                            $"Round-trip ReadBinaryDateTime(DateOnly) mismatch at col {ordinal}: expected={exp}, dt={dt}, isZero={isZero}.");
                    }

                    break;
                }

            case ValueKind.TimeOnly:
                {
                    var exp = (TimeOnly)expected.Raw!;
                    var act = decoder.DecodeTimeOnly(rowMem, ordinal, col);
                    AssertExact(ordinal, expected.Kind, exp, act);
                    var rawField = decoder.GetField(rowMem.Span, ordinal, out _);
                    var ts = MySqlValueCodec.ReadBinaryTime(rawField);
                    if (ts != exp.ToTimeSpan())
                    {
                        throw new InvalidOperationException(
                            $"Round-trip ReadBinaryTime(TimeOnly) mismatch at col {ordinal}: expected={exp}, ts={ts}.");
                    }

                    break;
                }

            case ValueKind.DateTime:
                {
                    var exp = (DateTime)expected.Raw!;
                    var act = decoder.DecodeDateTime(rowMem, ordinal, col);
                    AssertExact(ordinal, expected.Kind, exp, act);
                    var rawField = decoder.GetField(rowMem.Span, ordinal, out _);
                    var codecDt = MySqlValueCodec.ReadBinaryDateTime(rawField, out var isZero);
                    if (isZero || codecDt != exp)
                    {
                        throw new InvalidOperationException(
                            $"Round-trip ReadBinaryDateTime mismatch at col {ordinal}: expected={exp:O}, actual={codecDt:O}, isZero={isZero}.");
                    }

                    break;
                }

            case ValueKind.TimeSpan:
                {
                    var exp = (TimeSpan)expected.Raw!;
                    var act = decoder.Decode<TimeSpan>(rowMem, ordinal);
                    AssertExact(ordinal, expected.Kind, exp, act);
                    var rawField = decoder.GetField(rowMem.Span, ordinal, out _);
                    var codecTs = MySqlValueCodec.ReadBinaryTime(rawField);
                    if (codecTs != exp)
                    {
                        throw new InvalidOperationException(
                            $"Round-trip ReadBinaryTime mismatch at col {ordinal}: expected={exp}, actual={codecTs}.");
                    }

                    break;
                }

            case ValueKind.String:
                {
                    var exp = (string)expected.Raw!;
                    var act = decoder.DecodeString(rowMem, ordinal, col);
                    if (!string.Equals(exp, act, StringComparison.Ordinal))
                    {
                        throw new InvalidOperationException(
                            $"Round-trip String mismatch at col {ordinal}: expected len={exp.Length}, actual len={act?.Length ?? -1}.");
                    }

                    break;
                }

            case ValueKind.Bytes:
                {
                    var exp = (byte[])expected.Raw!;
                    var act = decoder.DecodeBytes(rowMem, ordinal, col);
                    if (act is null || !exp.AsSpan().SequenceEqual(act))
                    {
                        throw new InvalidOperationException(
                            $"Round-trip Bytes mismatch at col {ordinal}: expected len={exp.Length}, actual len={act?.Length ?? -1}.");
                    }

                    break;
                }

            case ValueKind.IPAddress:
                AssertExact(ordinal, expected.Kind, (IPAddress)expected.Raw!, decoder.Decode<IPAddress>(rowMem, ordinal));
                break;

            case ValueKind.PhysicalAddress:
                AssertExact(ordinal, expected.Kind, (PhysicalAddress)expected.Raw!, decoder.Decode<PhysicalAddress>(rowMem, ordinal));
                break;
        }
    }

    private static void AssertExact<T>(int ordinal, ValueKind kind, T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new InvalidOperationException(
                $"Round-trip {kind} mismatch at col {ordinal}: expected='{expected}', actual='{actual}'.");
        }
    }

    private static string Describe(string input) =>
        input.Length <= 128 ? input : input[..128] + "...";

    private enum ValueKind : byte
    {
        Null,
        SByte,
        Byte,
        Int16,
        UInt16,
        Int32,
        UInt32,
        Int64,
        UInt64,
        Single,
        Double,
        Decimal,
        MySqlDecimal,
        Boolean,
        Guid,
        DateOnly,
        TimeOnly,
        DateTime,
        TimeSpan,
        String,
        Bytes,
        IPAddress,
        PhysicalAddress,
    }

    private readonly record struct TypedTestValue(ValueKind Kind, SqlValue Value, object? Raw)
    {
        internal bool IsNull => Kind == ValueKind.Null;
    }

    private ref struct ByteCursor(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> _data = data;
        private int _pos;
        private uint _prng = 0xA5A5_5A5Au ^ (uint)(data.Length * 131);

        internal byte NextByte()
        {
            if (_pos < _data.Length)
            {
                return _data[_pos++];
            }

            var x = _prng == 0 ? 0x243F_6A88u : _prng;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            _prng = x;
            return (byte)x;
        }

        internal ushort NextUInt16() => (ushort)(NextByte() | (NextByte() << 8));

        internal uint NextUInt32() =>
            (uint)NextByte() | ((uint)NextByte() << 8) | ((uint)NextByte() << 16) | ((uint)NextByte() << 24);

        internal ulong NextUInt64() =>
            NextUInt32() | ((ulong)NextUInt32() << 32);

        internal ReadOnlySpan<byte> PeekRemaining(int maxLen)
        {
            var rem = _data.Length - _pos;
            if (rem <= 0)
            {
                return ReadOnlySpan<byte>.Empty;
            }

            return _data.Slice(_pos, Math.Min(rem, maxLen));
        }
    }
}
