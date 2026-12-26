using System.Buffers;
using System.Buffers.Binary;
using System.Data.SqlTypes;
using System.Globalization;
using System.Numerics;
using System.Text;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;
using Microsoft.Data.SqlClient;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class DifferentialTarget
{
    private static readonly string[] s_serverKeys = ["Server", "Data Source", "Address", "Addr", "Network Address"];
    private static readonly string[] s_databaseKeys = ["Database", "Initial Catalog"];
    private static readonly string[] s_userKeys = ["User ID", "UID"];
    private static readonly string[] s_passwordKeys = ["Password", "PWD"];
    private static readonly string[] s_appKeys = ["Application Name", "App"];
    private static readonly string[] s_trustKeys = ["TrustServerCertificate", "Trust Server Certificate"];
    private static readonly string[] s_timeoutKeys = ["Connect Timeout", "Connection Timeout"];
    private static readonly string[] s_encryptValues = ["true", "false", "yes", "no", "optional", "mandatory", "strict"];
    private static readonly string[] s_boolValues = ["true", "false", "yes", "no"];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var control = data[0];
        var body = data[1..];

        switch (control & 0x03)
        {
            case 0:
                RunRawConnectionStringDifferential(body);
                break;
            case 1:
                RunStructuredConnectionStringDifferential(body);
                break;
            case 2:
                RunNumericMoneyTemporalDifferential(control, body);
                break;
            default:
                RunParameterRoundTripDifferential(control, body);
                break;
        }
    }

    // =========================================================================
    // 1. Connection String Differential: MsSqlConnectOptions.Parse vs
    //    Microsoft.Data.SqlClient.SqlConnectionStringBuilder
    // =========================================================================

    private static void RunRawConnectionStringDifferential(ReadOnlySpan<byte> body)
    {
        var text = Encoding.UTF8.GetString(body);
        CompareConnectionString(text);
    }

    private static void RunStructuredConnectionStringDifferential(ReadOnlySpan<byte> body)
    {
        var cursor = new ByteCursor(body);
        var pairCount = 1 + (cursor.NextByte() % 8);
        StringBuilder sb = new(128);

        for (var i = 0; i < pairCount; i++)
        {
            if (i > 0)
            {
                sb.Append(';');
                if ((cursor.NextByte() & 1) != 0)
                {
                    sb.Append(' ');
                }
            }

            var kind = cursor.NextByte() % 9;
            var quoteMode = cursor.NextByte() % 4; // 0=unquoted, 1=single, 2=double, 3=unquoted with spaces
            switch (kind)
            {
                case 0:
                    AppendPair(sb, s_serverKeys[cursor.NextByte() % s_serverKeys.Length], BuildServerValue(ref cursor), quoteMode);
                    break;
                case 1:
                    AppendPair(sb, s_databaseKeys[cursor.NextByte() % s_databaseKeys.Length], BuildTextValue(ref cursor), quoteMode);
                    break;
                case 2:
                    AppendPair(sb, s_userKeys[cursor.NextByte() % s_userKeys.Length], BuildTextValue(ref cursor), quoteMode);
                    break;
                case 3:
                    AppendPair(sb, s_passwordKeys[cursor.NextByte() % s_passwordKeys.Length], BuildTextValue(ref cursor), quoteMode);
                    break;
                case 4:
                    AppendPair(sb, "Encrypt", s_encryptValues[cursor.NextByte() % s_encryptValues.Length], quoteMode);
                    break;
                case 5:
                    AppendPair(sb, s_trustKeys[cursor.NextByte() % s_trustKeys.Length], s_boolValues[cursor.NextByte() % s_boolValues.Length], quoteMode);
                    break;
                case 6:
                    AppendPair(sb, s_appKeys[cursor.NextByte() % s_appKeys.Length], BuildTextValue(ref cursor), quoteMode);
                    break;
                case 7:
                    AppendPair(sb, "Packet Size", (512 + (cursor.NextUInt16() % 32256)).ToString(CultureInfo.InvariantCulture), quoteMode);
                    break;
                default:
                    AppendPair(sb, s_timeoutKeys[cursor.NextByte() % s_timeoutKeys.Length], (cursor.NextByte() % 120).ToString(CultureInfo.InvariantCulture), quoteMode);
                    break;
            }
        }

        CompareConnectionString(sb.ToString());
    }

    private static string BuildServerValue(ref ByteCursor cursor)
    {
        var flags = cursor.NextByte();
        var prefix = (flags & 0x03) == 1 ? "tcp:" : string.Empty;
        string host = ((flags >> 2) & 0x03) switch
        {
            0 => "localhost",
            1 => "127.0.0.1",
            2 => "[::1]",
            _ => "db-" + (cursor.NextByte() % 10).ToString(CultureInfo.InvariantCulture) + ".example.com",
        };

        if ((flags & 0x10) != 0)
        {
            var port = 1 + (cursor.NextUInt16() % 65535);
            return string.Create(CultureInfo.InvariantCulture, $"{prefix}{host},{port}");
        }

        return prefix + host;
    }

    private static string BuildTextValue(ref ByteCursor cursor)
    {
        var len = cursor.NextByte() % 16;
        if (len == 0)
        {
            return string.Empty;
        }

        ReadOnlySpan<char> alphabet = "abcXYZ019_- ;='\"@!#$%^&*()+[]".AsSpan();
        var chars = new char[len];
        for (var i = 0; i < len; i++)
        {
            chars[i] = alphabet[cursor.NextByte() % alphabet.Length];
        }

        return new string(chars);
    }

    private static void AppendPair(StringBuilder sb, string key, string value, int quoteMode)
    {
        sb.Append(key);
        sb.Append('=');
        switch (quoteMode)
        {
            case 1:
                sb.Append('\'');
                sb.Append(value.Replace("'", "''", StringComparison.Ordinal));
                sb.Append('\'');
                break;
            case 2:
                sb.Append('"');
                sb.Append(value.Replace("\"", "\"\"", StringComparison.Ordinal));
                sb.Append('"');
                break;
            case 3:
                sb.Append(' ');
                sb.Append(value);
                sb.Append(' ');
                break;
            default:
                sb.Append(value);
                break;
        }
    }

    private static void CompareConnectionString(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        var trimmed = text.TrimStart();
        if (trimmed.StartsWith("sqlserver://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("mssql://", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        // Parse with Apex
        MsSqlConnectOptions? apex = null;
        try
        {
            apex = MsSqlConnectOptions.Parse(text);
        }
        catch (FormatException)
        {
        }
        catch (ArgumentException)
        {
        }

        // Parse with Microsoft.Data.SqlClient
        SqlConnectionStringBuilder? builder = null;
        try
        {
            builder = new SqlConnectionStringBuilder(text);
        }
        catch (ArgumentException)
        {
        }
        catch (FormatException)
        {
        }
        catch (OverflowException)
        {
        }
        catch (KeyNotFoundException)
        {
        }
        catch (NotSupportedException)
        {
        }

        if (apex is null || builder is null)
        {
            return;
        }

        // Avoid intentional documented difference: Apex supports ODBC {brace} quoting
        // with }} escapes, whereas SqlConnectionStringBuilder treats { literally.
        if (ContainsBraceQuotedValue(text))
        {
            return;
        }

        // Avoid subtle Unicode whitespace / control-character trimming differences
        // and DbConnectionStringBuilder's '==' key-escaping quirk.
        if (ContainsNonAsciiWhitespaceOrControl(text) || text.Contains("==", StringComparison.Ordinal))
        {
            return;
        }

        if (builder.ShouldSerialize("Data Source"))
        {
            var rawDataSource = builder.DataSource;
            if (!IsSpecialSqlServerDataSource(rawDataSource) &&
                TryNormalizeDataSource(rawDataSource, out var expectedHost, out var expectedPort))
            {
                if (!string.Equals(apex.Host, expectedHost, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException(
                        $"CONNECTION STRING DIFF (Host): input='{text}' | Apex='{apex.Host}' vs SqlClient='{expectedHost}' (raw DataSource='{rawDataSource}').");
                }

                if (expectedPort is int explicitPort)
                {
                    if (apex.Port != explicitPort)
                    {
                        throw new InvalidOperationException(
                            $"CONNECTION STRING DIFF (Port): input='{text}' | Apex={apex.Port} vs SqlClient={explicitPort} (raw DataSource='{rawDataSource}').");
                    }
                }
                else if (!HasMultipleServerAliases(text) && apex.Port != 1433)
                {
                    throw new InvalidOperationException(
                        $"CONNECTION STRING DIFF (Default Port): input='{text}' | Apex={apex.Port} vs expected 1433 (raw DataSource='{rawDataSource}').");
                }
            }
        }

        if (builder.ShouldSerialize("Initial Catalog") &&
            !string.Equals(apex.Database, builder.InitialCatalog, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"CONNECTION STRING DIFF (Database): input='{text}' | Apex='{apex.Database}' vs SqlClient='{builder.InitialCatalog}'.");
        }

        if (builder.ShouldSerialize("User ID") &&
            !string.Equals(apex.Username, builder.UserID, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"CONNECTION STRING DIFF (Username): input='{text}' | Apex='{apex.Username}' vs SqlClient='{builder.UserID}'.");
        }

        if (builder.ShouldSerialize("Password") &&
            !string.Equals(apex.Password, builder.Password, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"CONNECTION STRING DIFF (Password): input='{text}' | Apex='{apex.Password}' vs SqlClient='{builder.Password}'.");
        }

        if (builder.ShouldSerialize("Application Name") &&
            !string.Equals(apex.ApplicationName, builder.ApplicationName, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"CONNECTION STRING DIFF (ApplicationName): input='{text}' | Apex='{apex.ApplicationName}' vs SqlClient='{builder.ApplicationName}'.");
        }

        if (builder.ShouldSerialize("TrustServerCertificate") &&
            apex.TrustServerCertificate != builder.TrustServerCertificate)
        {
            throw new InvalidOperationException(
                $"CONNECTION STRING DIFF (TrustServerCertificate): input='{text}' | Apex={apex.TrustServerCertificate} vs SqlClient={builder.TrustServerCertificate}.");
        }

        if (builder.ShouldSerialize("Encrypt"))
        {
            var sqlEncrypt = builder.Encrypt;
            var ok = sqlEncrypt == SqlConnectionEncryptOption.Strict
                ? apex.EncryptionMode == MsSqlEncryptionMode.Strict
                : sqlEncrypt == SqlConnectionEncryptOption.Mandatory
                    ? apex.EncryptionMode == MsSqlEncryptionMode.Require
                    : apex.EncryptionMode is MsSqlEncryptionMode.Optional or MsSqlEncryptionMode.Disable;

            if (!ok)
            {
                throw new InvalidOperationException(
                    $"CONNECTION STRING DIFF (Encrypt): input='{text}' | Apex={apex.EncryptionMode} vs SqlClient={sqlEncrypt}.");
            }
        }
    }

    private static bool ContainsBraceQuotedValue(string text)
    {
        var i = 0;
        while (i < text.Length)
        {
            var eq = text.IndexOf('=', i);
            if (eq < 0)
            {
                break;
            }

            var j = eq + 1;
            while (j < text.Length && char.IsWhiteSpace(text[j]))
            {
                j++;
            }

            if (j < text.Length && text[j] == '{')
            {
                return true;
            }

            i = eq + 1;
        }

        return false;
    }

    private static bool ContainsNonAsciiWhitespaceOrControl(string text)
    {
        foreach (var ch in text)
        {
            if (ch < 0x20 || (ch > 0x7E && char.IsWhiteSpace(ch)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsSpecialSqlServerDataSource(string dataSource)
    {
        var trimmed = dataSource.Trim();
        return trimmed.Contains('\\', StringComparison.Ordinal)
            || trimmed.StartsWith("np:", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("lpc:", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("admin:", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("via:", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "(local)", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, ".", StringComparison.Ordinal);
    }

    private static bool TryNormalizeDataSource(string raw, out string host, out int? port)
    {
        host = string.Empty;
        port = null;
        var server = raw.StartsWith("tcp:", StringComparison.OrdinalIgnoreCase)
            ? raw[4..]
            : raw;
        if (server.Length == 0)
        {
            return false;
        }

        var comma = server.LastIndexOf(',');
        if (comma < 0)
        {
            var h = UnwrapBrackets(server.Trim());
            if (h.Length == 0)
            {
                return false;
            }

            host = h;
            return true;
        }

        var hostPart = UnwrapBrackets(server[..comma].Trim());
        var portPart = server[(comma + 1)..].Trim();
        if (hostPart.Length == 0 ||
            !int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort) ||
            parsedPort is <= 0 or > ushort.MaxValue)
        {
            return false;
        }

        host = hostPart;
        port = parsedPort;
        return true;
    }

    private static string UnwrapBrackets(string host) =>
        host.Length >= 2 && host[0] == '[' && host[^1] == ']' ? host[1..^1] : host;

    private static bool HasMultipleServerAliases(string text)
    {
        try
        {
            var dict = MsSqlConnectionStringParser.Parse(text);
            var serverKeys = 0;
            foreach (var key in dict.Keys)
            {
                var norm = key.Replace(" ", string.Empty, StringComparison.Ordinal)
                    .Replace("_", string.Empty, StringComparison.Ordinal)
                    .Replace("-", string.Empty, StringComparison.Ordinal);
                if (norm.Equals("server", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("datasource", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("address", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("addr", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("networkaddress", StringComparison.OrdinalIgnoreCase))
                {
                    serverKeys++;
                }
            }

            return serverKeys > 1;
        }
        catch (FormatException)
        {
            return true;
        }
    }

    // =========================================================================
    // 2. Numeric / Decimal / Money / Temporal / Guid Differential:
    //    MsSqlRowDecoder vs System.Data.SqlTypes (SqlDecimal, SqlMoney,
    //    SqlDateTime, SqlGuid) & exact spec arithmetic
    // =========================================================================

    private static void RunNumericMoneyTemporalDifferential(byte control, ReadOnlySpan<byte> body)
    {
        MsSqlRowDecoder decoder = new(stringCacheCapacity: 16, stringCacheMaximumByteLength: 64);
        var subMode = (control >> 2) & 0x03;
        switch (subMode)
        {
            case 0:
            case 1:
                RunDecimalDifferential(decoder, control, body);
                break;
            case 2:
                RunMoneyDifferential(decoder, body);
                break;
            default:
                RunTemporalAndGuidDifferential(decoder, body);
                break;
        }
    }

    private static void RunDecimalDifferential(MsSqlRowDecoder decoder, byte control, ReadOnlySpan<byte> body)
    {
        var cursor = new ByteCursor(body);
        var useNumericType = (control & 0x04) != 0;
        var tdsType = useNumericType ? TdsDataType.NumericN : TdsDataType.DecimalN;

        var rawPrec = (byte)(1 + (cursor.NextByte() % 38)); // 1..38
        var scale = (byte)(cursor.NextByte() % (rawPrec + 1)); // 0..rawPrec
        var flags = cursor.NextByte();
        var positive = (flags & 0x01) != 0;
        var magWords = 1 + ((flags >> 1) & 0x03); // 1, 2, 3, or 4 uint32 words => 4, 8, 12, 16 bytes

        var d1 = cursor.NextInt32();
        var d2 = magWords >= 2 ? cursor.NextInt32() : 0;
        var d3 = magWords >= 3 ? cursor.NextInt32() : 0;
        var d4 = magWords >= 4 ? cursor.NextInt32() : 0;

        // If the fuzz magnitude exceeds 10^rawPrec - 1, promote precision to 38 or clamp d4 so SqlDecimal is valid.
        SqlDecimal sqlDec;
        byte precision = rawPrec;
        try
        {
            sqlDec = new SqlDecimal(precision, scale, positive, d1, d2, d3, d4);
        }
        catch (OverflowException)
        {
            precision = 38;
            if (scale > 38)
            {
                scale = 38;
            }

            try
            {
                sqlDec = new SqlDecimal(precision, scale, positive, d1, d2, d3, d4);
            }
            catch (OverflowException)
            {
                // Clamp high word so value fits within 10^38 - 1 (max d4 for 10^38-1 is 0x4B3B4CA8)
                d4 = (int)((uint)d4 % 0x4B3B_4CA8u);
                sqlDec = new SqlDecimal(precision, scale, positive, d1, d2, d3, d4);
            }
        }

        // Determine TDS wire magnitude length (4, 8, 12, or 16 bytes) sufficient for all non-zero words
        var minWords = d4 != 0 ? 4 : d3 != 0 ? 3 : d2 != 0 ? 2 : 1;
        var wireWords = Math.Max(magWords, minWords);
        var wireLen = 1 + (wireWords * 4);
        Span<byte> wireValue = stackalloc byte[17];
        wireValue[0] = positive ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteInt32LittleEndian(wireValue[1..], d1);
        if (wireWords >= 2)
        {
            BinaryPrimitives.WriteInt32LittleEndian(wireValue[5..], d2);
        }

        if (wireWords >= 3)
        {
            BinaryPrimitives.WriteInt32LittleEndian(wireValue[9..], d3);
        }

        if (wireWords >= 4)
        {
            BinaryPrimitives.WriteInt32LittleEndian(wireValue[13..], d4);
        }

        var fieldBytes = wireValue[..wireLen];

        // Build column + row via TdsRowCodec.TryReadRow to exercise full row framing too
        var typeInfo = new TdsTypeInfo(tdsType, MaximumLength: 17, Precision: precision, Scale: scale);
        var column = typeInfo.ToColumn("dec");
        var rowMemory = EncodeSingleFieldViaRowCodec(typeInfo, fieldBytes);

        // Reference: System.Data.SqlTypes.SqlDecimal.Value
        decimal? expectedDecimal = null;
        var refOverflow = false;
        try
        {
            expectedDecimal = sqlDec.Value;
        }
        catch (OverflowException)
        {
            refOverflow = true;
        }

        // Subject: Apex MsSqlRowDecoder (buffered DecodeDecimal, DecodeObject, and zero-copy DecodeDecimalField)
        decimal? actualDecimal = null;
        var apexOverflow = false;
        try
        {
            actualDecimal = decoder.DecodeDecimal(rowMemory, 0, column);
            var zeroCopy = MsSqlRowDecoder.DecodeDecimalField(fieldBytes, isNull: false, 0, column);
            var boxed = (decimal)decoder.DecodeObject(rowMemory, 0, column)!;

            if (actualDecimal.Value != zeroCopy || actualDecimal.Value.Scale != zeroCopy.Scale)
            {
                throw new InvalidOperationException(
                    $"APEX INTERNAL DIFF (Decimal buffered vs zero-copy): buffered={actualDecimal.Value} (scale {actualDecimal.Value.Scale}) vs zeroCopy={zeroCopy} (scale {zeroCopy.Scale}).");
            }

            if (actualDecimal.Value != boxed || actualDecimal.Value.Scale != boxed.Scale)
            {
                throw new InvalidOperationException(
                    $"APEX INTERNAL DIFF (Decimal buffered vs DecodeObject): buffered={actualDecimal.Value} vs boxed={boxed}.");
            }
        }
        catch (OverflowException)
        {
            apexOverflow = true;
        }

        if (refOverflow != apexOverflow)
        {
            throw new InvalidOperationException(
                $"DECIMAL OVERFLOW DIFF (p={precision}, s={scale}, pos={positive}, d=[{d1},{d2},{d3},{d4}]): SqlDecimal overflow={refOverflow} vs Apex overflow={apexOverflow}.");
        }

        if (!refOverflow &&
            (actualDecimal!.Value != expectedDecimal!.Value ||
             actualDecimal.Value.Scale != expectedDecimal.Value.Scale))
        {
            throw new InvalidOperationException(
                $"DECIMAL VALUE/SCALE DIFF (p={precision}, s={scale}, pos={positive}, d=[{d1},{d2},{d3},{d4}]): " +
                $"Apex={actualDecimal.Value} (scale={actualDecimal.Value.Scale}) vs SqlDecimal={expectedDecimal.Value} (scale={expectedDecimal.Value.Scale}).");
        }

        // Also check scale == 0 BigInteger / Int128 / UInt128 decoders against exact 128-bit value
        if (scale == 0)
        {
            BigInteger mag = new(fieldBytes[1..], isUnsigned: true, isBigEndian: false);
            BigInteger expectedBig = positive ? mag : -mag;
            var actualBig = decoder.Decode<BigInteger>(rowMemory, 0, column, copyReadOnlyMemory: false);
            if (actualBig != expectedBig)
            {
                throw new InvalidOperationException(
                    $"BIGINTEGER DIFF: Apex={actualBig} vs expected={expectedBig}.");
            }

            if (expectedBig >= (BigInteger)Int128.MinValue && expectedBig <= (BigInteger)Int128.MaxValue)
            {
                var actualI128 = decoder.Decode<Int128>(rowMemory, 0, column, copyReadOnlyMemory: false);
                if (actualI128 != (Int128)expectedBig)
                {
                    throw new InvalidOperationException(
                        $"INT128 DIFF: Apex={actualI128} vs expected={expectedBig}.");
                }
            }

            if (expectedBig >= BigInteger.Zero && expectedBig <= (BigInteger)UInt128.MaxValue)
            {
                var actualU128 = decoder.Decode<UInt128>(rowMemory, 0, column, copyReadOnlyMemory: false);
                if (actualU128 != (UInt128)expectedBig)
                {
                    throw new InvalidOperationException(
                        $"UINT128 DIFF: Apex={actualU128} vs expected={expectedBig}.");
                }
            }
        }
    }

    private static void RunMoneyDifferential(MsSqlRowDecoder decoder, ReadOnlySpan<byte> body)
    {
        var cursor = new ByteCursor(body);
        var high = cursor.NextInt32();
        var low = cursor.NextUInt32();

        // 1. TDS MONEY (8-byte swapped high/low 32-bit int) & MONEYN(8)
        Span<byte> money8 = stackalloc byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(money8, high);
        BinaryPrimitives.WriteUInt32LittleEndian(money8[4..], low);

        var scaled64 = ((long)high << 32) | low;
        var expectedMoney = ScaledInt64ToDecimal4(scaled64);
        var expectedSqlMoney = new SqlMoney(expectedMoney);

        foreach (var type in (ReadOnlySpan<byte>)[TdsDataType.Money, TdsDataType.MoneyN])
        {
            var typeInfo = new TdsTypeInfo(type, MaximumLength: 8);
            var column = typeInfo.ToColumn("m8");
            var rowMem = EncodeSingleFieldViaRowCodec(typeInfo, money8);

            var actual = decoder.DecodeDecimal(rowMem, 0, column);
            var zeroCopy = MsSqlRowDecoder.DecodeDecimalField(money8, isNull: false, 0, column);
            var boxed = (decimal)decoder.DecodeObject(rowMem, 0, column)!;

            if (actual != expectedMoney || zeroCopy != expectedMoney || boxed != expectedMoney ||
                new SqlMoney(actual) != expectedSqlMoney)
            {
                throw new InvalidOperationException(
                    $"MONEY8 DIFF (type=0x{type:X2}, high={high}, low={low}): Apex={actual} vs expected={expectedMoney} (SqlMoney={expectedSqlMoney.Value}).");
            }
        }

        // 2. TDS SMALLMONEY (Money4, 4-byte) & MONEYN(4)
        var raw32 = cursor.NextInt32();
        Span<byte> money4 = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(money4, raw32);

        var expectedSmall = ScaledInt64ToDecimal4(raw32);
        var expectedSqlSmall = new SqlMoney(expectedSmall);

        foreach (var type in (ReadOnlySpan<byte>)[TdsDataType.Money4, TdsDataType.MoneyN])
        {
            var typeInfo = new TdsTypeInfo(type, MaximumLength: 4);
            var column = typeInfo.ToColumn("m4");
            var rowMem = EncodeSingleFieldViaRowCodec(typeInfo, money4);

            var actual = decoder.DecodeDecimal(rowMem, 0, column);
            var zeroCopy = MsSqlRowDecoder.DecodeDecimalField(money4, isNull: false, 0, column);
            var boxed = (decimal)decoder.DecodeObject(rowMem, 0, column)!;

            if (actual != expectedSmall || zeroCopy != expectedSmall || boxed != expectedSmall ||
                new SqlMoney(actual) != expectedSqlSmall)
            {
                throw new InvalidOperationException(
                    $"SMALLMONEY DIFF (type=0x{type:X2}, raw={raw32}): Apex={actual} vs expected={expectedSmall} (SqlMoney={expectedSqlSmall.Value}).");
            }
        }
    }

    private static decimal ScaledInt64ToDecimal4(long scaled)
    {
        var isNeg = scaled < 0;
        var abs = isNeg ? unchecked((ulong)(-(scaled + 1)) + 1UL) : (ulong)scaled;
        var lo = unchecked((int)(uint)abs);
        var mid = unchecked((int)(uint)(abs >> 32));
        return new decimal(lo, mid, 0, isNeg, 4);
    }

    private static void RunTemporalAndGuidDifferential(MsSqlRowDecoder decoder, ReadOnlySpan<byte> body)
    {
        var cursor = new ByteCursor(body);

        // 1. Legacy DATETIME (8 bytes) vs System.Data.SqlTypes.SqlDateTime
        {
            // SqlDateTime valid dayTicks: [-53690 .. 2958463], timeTicks: [0 .. 25_919_999]
            const int minDays = -53690;
            const int maxDays = 2_958_463;
            var days = minDays + (int)(cursor.NextUInt32() % (uint)(maxDays - minDays + 1));
            var timeTicks = (int)(cursor.NextUInt32() % 25_920_000u);
            var expected = new SqlDateTime(days, timeTicks).Value;

            Span<byte> dt8 = stackalloc byte[8];
            BinaryPrimitives.WriteInt32LittleEndian(dt8, days);
            BinaryPrimitives.WriteUInt32LittleEndian(dt8[4..], (uint)timeTicks);

            foreach (var type in (ReadOnlySpan<byte>)[TdsDataType.DateTime, TdsDataType.DateTimeN])
            {
                var typeInfo = new TdsTypeInfo(type, MaximumLength: 8);
                var col = typeInfo.ToColumn("dt");
                var rowMem = EncodeSingleFieldViaRowCodec(typeInfo, dt8);

                var actual = decoder.DecodeDateTime(rowMem, 0, col);
                var zeroCopy = MsSqlRowDecoder.DecodeDateTimeField(dt8, isNull: false, 0, col);
                if (actual.Ticks != expected.Ticks || zeroCopy.Ticks != expected.Ticks)
                {
                    throw new InvalidOperationException(
                        $"DATETIME DIFF (days={days}, ticks300={timeTicks}): Apex={actual:O} ({actual.Ticks}) vs SqlDateTime={expected:O} ({expected.Ticks}).");
                }
            }
        }

        // 2. SMALLDATETIME (4 bytes)
        {
            var days = cursor.NextUInt16();
            var minutes = (ushort)(cursor.NextUInt16() % 1440);
            var expected = new DateTime(1900, 1, 1, 0, 0, 0, DateTimeKind.Unspecified).AddDays(days).AddMinutes(minutes);

            Span<byte> dt4 = stackalloc byte[4];
            BinaryPrimitives.WriteUInt16LittleEndian(dt4, days);
            BinaryPrimitives.WriteUInt16LittleEndian(dt4[2..], minutes);

            foreach (var type in (ReadOnlySpan<byte>)[TdsDataType.DateTime4, TdsDataType.DateTimeN])
            {
                var typeInfo = new TdsTypeInfo(type, MaximumLength: 4);
                var col = typeInfo.ToColumn("sdt");
                var rowMem = EncodeSingleFieldViaRowCodec(typeInfo, dt4);

                var actual = decoder.DecodeDateTime(rowMem, 0, col);
                var zeroCopy = MsSqlRowDecoder.DecodeDateTimeField(dt4, isNull: false, 0, col);
                if (actual.Ticks != expected.Ticks || zeroCopy.Ticks != expected.Ticks)
                {
                    throw new InvalidOperationException(
                        $"SMALLDATETIME DIFF (days={days}, minutes={minutes}): Apex={actual:O} vs expected={expected:O}.");
                }
            }
        }

        // 3. DATE (3 bytes)
        {
            var dayNum = (int)(cursor.NextUInt32() % (uint)(DateOnly.MaxValue.DayNumber + 1));
            var expected = DateOnly.FromDayNumber(dayNum);
            Span<byte> date3 = [(byte)dayNum, (byte)(dayNum >> 8), (byte)(dayNum >> 16)];
            var typeInfo = new TdsTypeInfo(TdsDataType.Date, MaximumLength: 3);
            var col = typeInfo.ToColumn("d");
            var rowMem = EncodeSingleFieldViaRowCodec(typeInfo, date3);
            var actual = decoder.DecodeDateOnly(rowMem, 0, col);
            var zeroCopy = MsSqlRowDecoder.DecodeDateOnlyField(date3, isNull: false, 0, col);
            if (actual != expected || zeroCopy != expected)
            {
                throw new InvalidOperationException($"DATE DIFF: Apex={actual} vs expected={expected}.");
            }
        }

        // 4. TIME / DATETIME2 / DATETIMEOFFSET across all scales 0..7
        {
            var scale = (byte)(cursor.NextByte() % 8);
            var timeLen = scale <= 2 ? 3 : scale <= 4 ? 4 : 5;
            var factor = Pow10(7 - scale);
            var maxUnits = (TimeSpan.TicksPerDay - 1) / factor;
            var units = (long)(cursor.NextUInt64() % (ulong)(maxUnits + 1));
            var expectedTime = new TimeOnly(units * factor);

            Span<byte> timeBytes = stackalloc byte[5];
            WriteUnsignedLittleEndian(timeBytes[..timeLen], units);

            // TIME
            var timeInfo = new TdsTypeInfo(TdsDataType.Time, MaximumLength: timeLen, Scale: scale);
            var timeCol = timeInfo.ToColumn("t");
            var timeRow = EncodeSingleFieldViaRowCodec(timeInfo, timeBytes[..timeLen]);
            var actualTime = decoder.DecodeTimeOnly(timeRow, 0, timeCol);
            var zcTime = MsSqlRowDecoder.DecodeTimeOnlyField(timeBytes[..timeLen], isNull: false, 0, timeCol);
            if (actualTime != expectedTime || zcTime != expectedTime)
            {
                throw new InvalidOperationException($"TIME(scale={scale}) DIFF: Apex={actualTime.Ticks} vs expected={expectedTime.Ticks}.");
            }

            // DATETIME2
            var dayNum = (int)(cursor.NextUInt32() % (uint)(DateOnly.MaxValue.DayNumber + 1));
            var date = DateOnly.FromDayNumber(dayNum);
            var expectedDt2 = date.ToDateTime(expectedTime, DateTimeKind.Unspecified);

            Span<byte> dt2Bytes = stackalloc byte[8];
            timeBytes[..timeLen].CopyTo(dt2Bytes);
            dt2Bytes[timeLen] = (byte)dayNum;
            dt2Bytes[timeLen + 1] = (byte)(dayNum >> 8);
            dt2Bytes[timeLen + 2] = (byte)(dayNum >> 16);

            var dt2Info = new TdsTypeInfo(TdsDataType.DateTime2, MaximumLength: timeLen + 3, Scale: scale);
            var dt2Col = dt2Info.ToColumn("dt2");
            var dt2Row = EncodeSingleFieldViaRowCodec(dt2Info, dt2Bytes[..(timeLen + 3)]);
            var actualDt2 = decoder.DecodeDateTime(dt2Row, 0, dt2Col);
            var zcDt2 = MsSqlRowDecoder.DecodeDateTimeField(dt2Bytes[..(timeLen + 3)], isNull: false, 0, dt2Col);
            if (actualDt2.Ticks != expectedDt2.Ticks || zcDt2.Ticks != expectedDt2.Ticks)
            {
                throw new InvalidOperationException($"DATETIME2(scale={scale}) DIFF: Apex={actualDt2:O} vs expected={expectedDt2:O}.");
            }

            // DATETIMEOFFSET
            // Keep date away from MinValue/MaxValue +/- 14h edge when adding offset so UTC+offset stays in range
            var safeDay = Math.Clamp(dayNum, 1, DateOnly.MaxValue.DayNumber - 1);
            var offsetMinutes = (short)(-840 + (int)(cursor.NextUInt16() % 1681u));
            var offset = TimeSpan.FromMinutes(offsetMinutes);
            var utc = DateOnly.FromDayNumber(safeDay).ToDateTime(expectedTime, DateTimeKind.Utc);
            var expectedDto = new DateTimeOffset(utc.Ticks + offset.Ticks, offset);

            Span<byte> dtoBytes = stackalloc byte[10];
            timeBytes[..timeLen].CopyTo(dtoBytes);
            dtoBytes[timeLen] = (byte)safeDay;
            dtoBytes[timeLen + 1] = (byte)(safeDay >> 8);
            dtoBytes[timeLen + 2] = (byte)(safeDay >> 16);
            BinaryPrimitives.WriteInt16LittleEndian(dtoBytes[(timeLen + 3)..], offsetMinutes);

            var dtoInfo = new TdsTypeInfo(TdsDataType.DateTimeOffset, MaximumLength: timeLen + 5, Scale: scale);
            var dtoCol = dtoInfo.ToColumn("dto");
            var dtoRow = EncodeSingleFieldViaRowCodec(dtoInfo, dtoBytes[..(timeLen + 5)]);
            var actualDto = decoder.DecodeDateTimeOffset(dtoRow, 0, dtoCol);
            var zcDto = MsSqlRowDecoder.DecodeDateTimeOffsetField(dtoBytes[..(timeLen + 5)], isNull: false, 0, dtoCol);
            if (actualDto.UtcTicks != expectedDto.UtcTicks || actualDto.Offset != expectedDto.Offset ||
                zcDto.UtcTicks != expectedDto.UtcTicks || zcDto.Offset != expectedDto.Offset)
            {
                throw new InvalidOperationException($"DATETIMEOFFSET(scale={scale}) DIFF: Apex={actualDto:O} vs expected={expectedDto:O}.");
            }
        }

        // 5. GUID (16 bytes) vs System.Data.SqlTypes.SqlGuid
        {
            var guidBytes = new byte[16];
            for (var i = 0; i < 16; i++)
            {
                guidBytes[i] = cursor.NextByte();
            }

            var expectedGuid = new SqlGuid(guidBytes).Value;
            var typeInfo = new TdsTypeInfo(TdsDataType.Guid, MaximumLength: 16);
            var col = typeInfo.ToColumn("g");
            var rowMem = EncodeSingleFieldViaRowCodec(typeInfo, guidBytes);
            var actualGuid = decoder.DecodeGuid(rowMem, 0, col);
            var zcGuid = MsSqlRowDecoder.DecodeGuidField(guidBytes, isNull: false, 0, col);
            if (actualGuid != expectedGuid || zcGuid != expectedGuid)
            {
                throw new InvalidOperationException($"GUID DIFF: Apex={actualGuid} vs SqlGuid={expectedGuid}.");
            }
        }
    }

    // =========================================================================
    // 3. Full Round-Trip Equivalence: TdsRequestWriter parameter encoding ->
    //    TdsTypeCodec + TdsRowCodec wire extraction -> MsSqlRowDecoder decoding
    //    across ALL supported CLR types
    // =========================================================================

    private static void RunParameterRoundTripDifferential(byte control, ReadOnlySpan<byte> body)
    {
        MsSqlRowDecoder decoder = new(stringCacheCapacity: 16, stringCacheMaximumByteLength: 64);
        var cursor = new ByteCursor(body);

        // If bit 2 is set, run ALL 16 core CLR types in one multi-round-trip sweep;
        // otherwise run 1..4 fuzz-selected types (including PLP large strings/bytes).
        if ((control & 0x04) != 0)
        {
            for (var kind = 0; kind < 16; kind++)
            {
                VerifySingleTypeRoundTrip(decoder, kind, ref cursor);
            }
        }
        else
        {
            var count = 1 + (cursor.NextByte() % 4);
            for (var i = 0; i < count; i++)
            {
                var kind = cursor.NextByte() % 21;
                VerifySingleTypeRoundTrip(decoder, kind, ref cursor);
            }
        }
    }

    private static void VerifySingleTypeRoundTrip(MsSqlRowDecoder decoder, int kind, ref ByteCursor cursor)
    {
        switch (kind)
        {
            case 0: // bool
            {
                var expected = (cursor.NextByte() & 1) != 0;
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeBoolean(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeBooleanField(field, false, 0, col);
                var obj = (bool)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || zc != expected || obj != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (bool): expected={expected}, actual={actual}.");
                }

                break;
            }

            case 1: // byte
            {
                var expected = cursor.NextByte();
                var (row, _, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.Decode<byte>(row, 0, col, copyReadOnlyMemory: false);
                var obj = (byte)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || obj != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (byte): expected={expected}, actual={actual}.");
                }

                break;
            }

            case 2: // short
            {
                var expected = cursor.NextInt16();
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeInt16(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeInt16Field(field, false, 0, col);
                var obj = (short)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || zc != expected || obj != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (short): expected={expected}, actual={actual}.");
                }

                break;
            }

            case 3: // int
            {
                var expected = cursor.NextInt32();
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeInt32(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeInt32Field(field, false, 0, col);
                var obj = (int)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || zc != expected || obj != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (int): expected={expected}, actual={actual}.");
                }

                break;
            }

            case 4: // long
            {
                var expected = cursor.NextInt64();
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeInt64(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeInt64Field(field, false, 0, col);
                var obj = (long)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || zc != expected || obj != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (long): expected={expected}, actual={actual}.");
                }

                break;
            }

            case 5: // float
            {
                var bits = cursor.NextInt32();
                var expected = BitConverter.Int32BitsToSingle(bits);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeFloat(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeFloatField(field, false, 0, col);
                var obj = (float)decoder.DecodeObject(row, 0, col)!;
                if (BitConverter.SingleToInt32Bits(actual) != bits ||
                    BitConverter.SingleToInt32Bits(zc) != bits ||
                    BitConverter.SingleToInt32Bits(obj) != bits)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (float): expected bits=0x{bits:X8}, actual=0x{BitConverter.SingleToInt32Bits(actual):X8}.");
                }

                break;
            }

            case 6: // double
            {
                var bits = cursor.NextInt64();
                var expected = BitConverter.Int64BitsToDouble(bits);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeDouble(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeDoubleField(field, false, 0, col);
                var obj = (double)decoder.DecodeObject(row, 0, col)!;
                if (BitConverter.DoubleToInt64Bits(actual) != bits ||
                    BitConverter.DoubleToInt64Bits(zc) != bits ||
                    BitConverter.DoubleToInt64Bits(obj) != bits)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (double): expected bits=0x{bits:X16}, actual=0x{BitConverter.DoubleToInt64Bits(actual):X16}.");
                }

                break;
            }

            case 7: // decimal
            {
                var lo = cursor.NextInt32();
                var mid = cursor.NextInt32();
                var hi = cursor.NextInt32();
                var flags = cursor.NextByte();
                var isNeg = (flags & 1) != 0;
                var scale = (byte)((flags >> 1) % 29); // 0..28
                var expected = new decimal(lo, mid, hi, isNeg, scale);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeDecimal(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeDecimalField(field, false, 0, col);
                var obj = (decimal)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || actual.Scale != expected.Scale ||
                    zc != expected || zc.Scale != expected.Scale ||
                    obj != expected || obj.Scale != expected.Scale)
                {
                    throw new InvalidOperationException(
                        $"ROUNDTRIP DIFF (decimal): expected={expected} (scale={expected.Scale}), actual={actual} (scale={actual.Scale}).");
                }

                break;
            }

            case 8: // Guid
            {
                Span<byte> gBytes = stackalloc byte[16];
                for (var i = 0; i < 16; i++)
                {
                    gBytes[i] = cursor.NextByte();
                }

                var expected = new Guid(gBytes);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeGuid(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeGuidField(field, false, 0, col);
                var obj = (Guid)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || zc != expected || obj != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (Guid): expected={expected}, actual={actual}.");
                }

                break;
            }

            case 9: // DateOnly
            {
                var dayNum = (int)(cursor.NextUInt32() % (uint)(DateOnly.MaxValue.DayNumber + 1));
                var expected = DateOnly.FromDayNumber(dayNum);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeDateOnly(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeDateOnlyField(field, false, 0, col);
                var obj = (DateOnly)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || zc != expected || obj != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (DateOnly): expected={expected}, actual={actual}.");
                }

                break;
            }

            case 10: // TimeOnly
            {
                var ticks = (long)(cursor.NextUInt64() % (ulong)TimeSpan.TicksPerDay);
                var expected = new TimeOnly(ticks);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeTimeOnly(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeTimeOnlyField(field, false, 0, col);
                var obj = (TimeOnly)decoder.DecodeObject(row, 0, col)!;
                if (actual != expected || zc != expected || obj != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (TimeOnly): expected={expected.Ticks}, actual={actual.Ticks}.");
                }

                break;
            }

            case 11: // DateTime
            {
                var ticks = (long)(cursor.NextUInt64() % (ulong)(DateTime.MaxValue.Ticks + 1));
                var expected = new DateTime(ticks, DateTimeKind.Unspecified);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeDateTime(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeDateTimeField(field, false, 0, col);
                var obj = (DateTime)decoder.DecodeObject(row, 0, col)!;
                if (actual.Ticks != expected.Ticks || zc.Ticks != expected.Ticks || obj.Ticks != expected.Ticks)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (DateTime): expected={expected:O}, actual={actual:O}.");
                }

                break;
            }

            case 12: // DateTimeOffset (SQL Server stores offset in whole minutes -840..840)
            {
                var safeDay = 1 + (int)(cursor.NextUInt32() % (uint)(DateOnly.MaxValue.DayNumber - 1));
                var timeTicks = (long)(cursor.NextUInt64() % (ulong)TimeSpan.TicksPerDay);
                var offsetMin = (short)(-840 + (int)(cursor.NextUInt16() % 1681u));
                var offset = TimeSpan.FromMinutes(offsetMin);
                var utcTicks = DateOnly.FromDayNumber(safeDay).ToDateTime(new TimeOnly(timeTicks), DateTimeKind.Utc).Ticks;
                var expected = new DateTimeOffset(utcTicks + offset.Ticks, offset);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeDateTimeOffset(row, 0, col);
                var zc = MsSqlRowDecoder.DecodeDateTimeOffsetField(field, false, 0, col);
                var obj = (DateTimeOffset)decoder.DecodeObject(row, 0, col)!;
                if (actual.UtcTicks != expected.UtcTicks || actual.Offset != expected.Offset ||
                    zc.UtcTicks != expected.UtcTicks || zc.Offset != expected.Offset ||
                    obj.UtcTicks != expected.UtcTicks || obj.Offset != expected.Offset)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (DateTimeOffset): expected={expected:O}, actual={actual:O}.");
                }

                break;
            }

            case 13: // string (short UTF-16 incl. non-ASCII & surrogate pairs)
            {
                var len = cursor.NextByte() % 64;
                var expected = BuildValidUnicodeString(ref cursor, len);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeString(row, 0, col);
                var zc = decoder.DecodeStringField(field, false, col);
                var obj = (string)decoder.DecodeObject(row, 0, col)!;
                if (!string.Equals(actual, expected, StringComparison.Ordinal) ||
                    !string.Equals(zc, expected, StringComparison.Ordinal) ||
                    !string.Equals(obj, expected, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (string len={len}): actual len={actual?.Length} != expected len={expected.Length}.");
                }

                break;
            }

            case 14: // byte[] (short varbinary(8000))
            {
                var len = cursor.NextByte() % 128;
                var expected = new byte[len];
                for (var i = 0; i < len; i++)
                {
                    expected[i] = cursor.NextByte();
                }

                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeBytes(row, 0, col)!;
                var zc = MsSqlRowDecoder.DecodeBytesField(field, false, col)!;
                var obj = (byte[])decoder.DecodeObject(row, 0, col)!;
                if (!actual.AsSpan().SequenceEqual(expected) ||
                    !zc.AsSpan().SequenceEqual(expected) ||
                    !obj.AsSpan().SequenceEqual(expected))
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (byte[] len={len}): bytes mismatched.");
                }

                break;
            }

            case 15: // SqlValue.Null
            {
                var (row, _, col) = EncodeAndExtractParameter(SqlValue.Null);
                if (!decoder.IsNull(row, 0) || decoder.DecodeObject(row, 0, col) is not null)
                {
                    throw new InvalidOperationException("ROUNDTRIP DIFF (Null): decoded non-null.");
                }

                break;
            }

            case 16: // Large string (>4000 chars -> nvarchar(max) PLP round-trip)
            {
                var extra = 1 + (cursor.NextByte() % 64);
                var expected = new string((char)('a' + (cursor.NextByte() % 26)), 4000 + extra);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeString(row, 0, col);
                var zc = decoder.DecodeStringField(field, false, col);
                if (!string.Equals(actual, expected, StringComparison.Ordinal) ||
                    !string.Equals(zc, expected, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (nvarchar(max) len={expected.Length}): mismatch.");
                }

                break;
            }

            case 17: // Large byte[] (>8000 bytes -> varbinary(max) PLP round-trip)
            {
                var extra = 1 + (cursor.NextByte() % 64);
                var fill = cursor.NextByte();
                var expected = new byte[8000 + extra];
                Array.Fill(expected, fill);
                expected[0] = (byte)(fill ^ 0x5A);
                expected[^1] = (byte)(fill ^ 0xA5);
                var (row, field, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.DecodeBytes(row, 0, col)!;
                var zc = MsSqlRowDecoder.DecodeBytesField(field, false, col)!;
                if (!actual.AsSpan().SequenceEqual(expected) || !zc.AsSpan().SequenceEqual(expected))
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (varbinary(max) len={expected.Length}): mismatch.");
                }

                break;
            }

            case 18: // sbyte
            {
                var expected = unchecked((sbyte)cursor.NextByte());
                var (row, _, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.Decode<sbyte>(row, 0, col, copyReadOnlyMemory: false);
                if (actual != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (sbyte): expected={expected}, actual={actual}.");
                }

                break;
            }

            case 19: // TimeSpan (00:00:00 .. <24:00:00)
            {
                var ticks = (long)(cursor.NextUInt64() % (ulong)TimeSpan.TicksPerDay);
                var expected = TimeSpan.FromTicks(ticks);
                var (row, _, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.Decode<TimeSpan>(row, 0, col, copyReadOnlyMemory: false);
                if (actual != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (TimeSpan): expected={expected}, actual={actual}.");
                }

                break;
            }

            default: // Int128 within SQL Server 38-digit numeric limit
            {
                var lo = cursor.NextUInt64();
                var hi = cursor.NextUInt64() % 5421010862427522170UL; // stays well within 10^38 - 1
                var neg = (cursor.NextByte() & 1) != 0;
                var mag = new UInt128(hi, lo);
                var expected = neg ? -(Int128)mag : (Int128)mag;
                var (row, _, col) = EncodeAndExtractParameter(SqlValue.From(expected));
                var actual = decoder.Decode<Int128>(row, 0, col, copyReadOnlyMemory: false);
                if (actual != expected)
                {
                    throw new InvalidOperationException($"ROUNDTRIP DIFF (Int128): expected={expected}, actual={actual}.");
                }

                break;
            }
        }
    }

    private static (ReadOnlyMemory<byte> Row, byte[] FieldBytes, SqlColumn Column) EncodeAndExtractParameter(SqlValue value)
    {
        var parameters = SqlParameters.Create(value);
        var definitions = TdsRequestWriter.BuildDefinitions(parameters);
        if (!TdsRequestWriter.DefinitionsMatch(definitions, parameters))
        {
            throw new InvalidOperationException(
                $"TdsRequestWriter.DefinitionsMatch returned false for its own BuildDefinitions '{definitions}' ({value.Kind}).");
        }

        var rpcPayload = TdsRequestWriter.BuildExecuteSql("SELECT @P1", parameters, transactionDescriptor: 0);
        TdsPayloadReader reader = new(rpcPayload.Span);

        // Skip 28-byte RPC header (22-byte ALL_HEADERS + 0xFFFF + ExecuteSql(10) + flags(0))
        reader.Skip(28);

        // Skip param 0 (sql) and param 1 (definitions)
        TdsRowBuffer scratch = new();
        SkipRpcParam(ref reader, scratch);
        SkipRpcParam(ref reader, scratch);

        // Read param 2 (@P1)
        var paramName = reader.ReadBVarChar();
        if (!string.Equals(paramName, "@P1", StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Expected RPC parameter '@P1', got '{paramName}'.");
        }

        _ = reader.ReadByte(); // status flags
        var typeInfo = TdsTypeCodec.ReadTypeInfo(ref reader);
        scratch.Clear();
        TdsRowCodec.ReadValue(ref reader, typeInfo, scratch);

        if (reader.Remaining != 0)
        {
            throw new InvalidOperationException(
                $"TdsRequestWriter left {reader.Remaining} trailing byte(s) after encoding {value.Kind}.");
        }

        var encoded = scratch.WrittenSpan;
        var len = BinaryPrimitives.ReadInt32LittleEndian(encoded);
        TdsRowBuffer row = new();
        row.BeginRow(1);
        byte[] fieldBytes;
        if (len < 0)
        {
            row.WriteRowNull();
            fieldBytes = [];
        }
        else
        {
            fieldBytes = encoded.Slice(sizeof(int), len).ToArray();
            row.WriteRowValue(fieldBytes);
        }

        return (row.WrittenMemory, fieldBytes, typeInfo.ToColumn("p1"));
    }

    private static void SkipRpcParam(ref TdsPayloadReader reader, TdsRowBuffer scratch)
    {
        _ = reader.ReadBVarChar();
        _ = reader.ReadByte();
        var typeInfo = TdsTypeCodec.ReadTypeInfo(ref reader);
        scratch.Clear();
        TdsRowCodec.ReadValue(ref reader, typeInfo, scratch);
    }

    private static ReadOnlyMemory<byte> EncodeSingleFieldViaRowCodec(TdsTypeInfo typeInfo, ReadOnlySpan<byte> fieldBytes)
    {
        // Frame fieldBytes using the exact TDS ROW wire format for typeInfo, then decode with TdsRowCodec.TryReadRow!
        ArrayBufferWriter<byte> rowWire = new();
        switch (typeInfo.Type)
        {
            case TdsDataType.Money:
            case TdsDataType.Money4:
            case TdsDataType.DateTime:
            case TdsDataType.DateTime4:
                rowWire.Write(fieldBytes);
                break;

            default:
                // 1-byte length-prefixed types: DecimalN, NumericN, MoneyN, DateTimeN, Date, Time, DateTime2, DateTimeOffset, Guid
                rowWire.WriteByte(checked((byte)fieldBytes.Length));
                rowWire.Write(fieldBytes);
                break;
        }

        var column = new TdsColumn(typeInfo.ToColumn("c"), typeInfo);
        TdsColumn[] columns = [column];
        TdsRowBuffer rowBuf = new();
        if (!TdsRowCodec.TryReadRow(rowWire.WrittenSpan, columns, nullCompressed: false, rowBuf, out var consumed) ||
            consumed != rowWire.WrittenCount)
        {
            throw new InvalidOperationException(
                $"TdsRowCodec.TryReadRow failed on valid wire payload for type 0x{typeInfo.Type:X2} (len={fieldBytes.Length}).");
        }

        return rowBuf.WrittenMemory;
    }

    private static string BuildValidUnicodeString(ref ByteCursor cursor, int length)
    {
        if (length == 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(length);
        for (var i = 0; i < length; i++)
        {
            var pick = cursor.NextByte();
            if (pick < 128)
            {
                sb.Append((char)(0x20 + (pick % 95))); // printable ASCII
            }
            else if (pick < 200)
            {
                sb.Append((char)(0x00A0 + (pick - 128))); // Latin-1 Supplement
            }
            else if (pick < 240)
            {
                sb.Append((char)(0x20AC + (pick - 200))); // Euro & symbols
            }
            else if (i + 1 < length)
            {
                // Valid surrogate pair (e.g., U+1F600..)
                var rune = new Rune(0x1F600 + (pick - 240));
                sb.Append(rune.ToString());
                i++;
            }
            else
            {
                sb.Append('Z');
            }
        }

        return sb.ToString();
    }

    private static long Pow10(int exp)
    {
        long r = 1;
        for (var i = 0; i < exp; i++)
        {
            r *= 10;
        }

        return r;
    }

    private static void WriteUnsignedLittleEndian(Span<byte> dest, long value)
    {
        for (var i = 0; i < dest.Length; i++)
        {
            dest[i] = (byte)(value >> (8 * i));
        }
    }

    private ref struct ByteCursor
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _pos;

        internal ByteCursor(ReadOnlySpan<byte> data)
        {
            _data = data;
            _pos = 0;
        }

        internal byte NextByte() => _pos < _data.Length ? _data[_pos++] : (byte)0;

        internal short NextInt16() => unchecked((short)NextUInt16());

        internal ushort NextUInt16()
        {
            var b0 = NextByte();
            var b1 = NextByte();
            return (ushort)(b0 | (b1 << 8));
        }

        internal int NextInt32() => unchecked((int)NextUInt32());

        internal uint NextUInt32()
        {
            uint b0 = NextByte();
            uint b1 = NextByte();
            uint b2 = NextByte();
            uint b3 = NextByte();
            return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
        }

        internal long NextInt64() => unchecked((long)NextUInt64());

        internal ulong NextUInt64()
        {
            ulong lo = NextUInt32();
            ulong hi = NextUInt32();
            return lo | (hi << 32);
        }
    }
}
