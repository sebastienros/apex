using System.Buffers.Binary;
using System.Collections;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Text;
using Apex.PgClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;
using Npgsql;

namespace Apex.PgClient.Fuzz.Targets;

internal static class DifferentialTarget
{
    private static readonly PgSslMode[] s_sslModes =
    [
        PgSslMode.Disable,
        PgSslMode.Allow,
        PgSslMode.Prefer,
        PgSslMode.Require,
        PgSslMode.VerifyCa,
        PgSslMode.VerifyFull,
    ];

    private static readonly string[] s_npgsqlSslModeNames =
    [
        "Disable",
        "Allow",
        "Prefer",
        "Require",
        "VerifyCA",
        "VerifyFull",
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var mode = data[0] % 6;
        var payload = data[1..];

        switch (mode)
        {
            case 0:
                RunRawConnectionStringDifferential(payload);
                break;
            case 1:
                RunStructuredConnectionStringDifferential(payload);
                break;
            case 2:
                RunTextNumericDifferential(payload);
                break;
            case 3:
                RunBinaryNumericDifferential(payload);
                break;
            case 4:
                RunScalarRoundTripDifferential(payload);
                break;
            default:
                RunArrayRoundTripDifferential(payload);
                break;
        }
    }

    // =========================================================================
    // Mode 0: Raw UTF-8 Connection String Differential
    // =========================================================================

    private static void RunRawConnectionStringDifferential(ReadOnlySpan<byte> payload)
    {
        var raw = Encoding.UTF8.GetString(payload);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return;
        }

        var isUri = raw.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) ||
                    raw.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase);

        if (isUri)
        {
            CompareUriWithSystemUri(raw);
            return;
        }

        // 1. ADO.NET semicolon-delimited differential: PgAdoConnectionString.Parse vs NpgsqlConnectionStringBuilder
        if (raw.Contains(';', StringComparison.Ordinal))
        {
            CompareAdoWithNpgsql(raw);
        }

        // 2. Shared single-key grammar subset: PgConnectOptions.Parse vs NpgsqlConnectionStringBuilder
        // Exclude syntax where libpq and ADO.NET intentionally diverge:
        // - ';' (ADO separator vs libpq literal char)
        // - '\'' / '"' / '\\' (libpq backslash escaping vs ADO doubled-quote escaping)
        // - ',' (Npgsql multi-host)
        if (!raw.Contains(';', StringComparison.Ordinal) &&
            !raw.Contains('\'', StringComparison.Ordinal) &&
            !raw.Contains('"', StringComparison.Ordinal) &&
            !raw.Contains('\\', StringComparison.Ordinal) &&
            !raw.Contains(',', StringComparison.Ordinal))
        {
            var trimmed = raw.Trim();
            var eqIdx = trimmed.IndexOf('=', StringComparison.Ordinal);
            if (eqIdx > 0 && trimmed.IndexOf('=', eqIdx + 1) < 0)
            {
                var valueSpan = trimmed.AsSpan(eqIdx + 1).Trim();
                // Single-KV only: no whitespace inside the value (libpq would start a second key=value pair).
                if (!ContainsAnyWhitespace(valueSpan))
                {
                    CompareNativeSingleKvWithNpgsql(raw);
                }
            }
        }
    }

    private static void CompareAdoWithNpgsql(string raw)
    {
        PgConnectOptions? apex = null;
        try
        {
            apex = PgAdoConnectionString.Parse(raw);
        }
        catch (FormatException)
        {
        }
        catch (ArgumentException ex) when (ex.GetType() == typeof(ArgumentException))
        {
        }

        NpgsqlConnectionStringBuilder? npgsql = null;
        try
        {
            npgsql = new NpgsqlConnectionStringBuilder(raw);
        }
        catch (ArgumentException)
        {
        }
        catch (FormatException)
        {
        }
        catch (KeyNotFoundException)
        {
        }
        catch (OverflowException)
        {
        }
        catch (NotSupportedException)
        {
        }

        if (apex is null || npgsql is null ||
            ContainsNonAsciiWhitespaceOrControl(raw) ||
            raw.Contains("==", StringComparison.Ordinal))
        {
            return;
        }

        AssertConnectionOptionsMatch(apex, npgsql, raw, "PgAdoConnectionString.Parse");
    }

    private static void CompareNativeSingleKvWithNpgsql(string raw)
    {
        PgConnectOptions? apex = null;
        try
        {
            apex = PgConnectOptions.Parse(raw);
        }
        catch (FormatException)
        {
        }
        catch (ArgumentException ex) when (ex.GetType() == typeof(ArgumentException))
        {
        }

        NpgsqlConnectionStringBuilder? npgsql = null;
        try
        {
            npgsql = new NpgsqlConnectionStringBuilder(raw);
        }
        catch (ArgumentException)
        {
        }
        catch (FormatException)
        {
        }
        catch (KeyNotFoundException)
        {
        }
        catch (OverflowException)
        {
        }
        catch (NotSupportedException)
        {
        }

        if (apex is null || npgsql is null ||
            ContainsNonAsciiWhitespaceOrControl(raw) ||
            raw.Contains("==", StringComparison.Ordinal))
        {
            return;
        }

        AssertConnectionOptionsMatch(apex, npgsql, raw, "PgConnectOptions.Parse");
    }

    private static void AssertConnectionOptionsMatch(
        PgConnectOptions apex,
        NpgsqlConnectionStringBuilder npgsql,
        string input,
        string apexParserName)
    {
        // Exclude multi-host comma-separated hosts (Npgsql-specific multi-host feature).
        if (apex.Host.Contains(',', StringComparison.Ordinal) ||
            (npgsql.Host?.Contains(',', StringComparison.Ordinal) ?? false))
        {
            return;
        }

        var explicitKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string key in npgsql.Keys)
        {
            explicitKeys.Add(key);
        }

        if (explicitKeys.Contains("Host"))
        {
            var expectedHost = npgsql.Host ?? string.Empty;
            if (!string.Equals(apex.Host, expectedHost, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"CONNSTR DIFF ({apexParserName} vs Npgsql) Host mismatch on '{input}': apex='{apex.Host}', npgsql='{expectedHost}'.");
            }
        }

        if (explicitKeys.Contains("Port") && apex.Port != npgsql.Port)
        {
            throw new InvalidOperationException(
                $"CONNSTR DIFF ({apexParserName} vs Npgsql) Port mismatch on '{input}': apex={apex.Port}, npgsql={npgsql.Port}.");
        }

        if (explicitKeys.Contains("Database"))
        {
            var expectedDb = npgsql.Database ?? string.Empty;
            if (!string.Equals(apex.Database, expectedDb, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"CONNSTR DIFF ({apexParserName} vs Npgsql) Database mismatch on '{input}': apex='{apex.Database}', npgsql='{expectedDb}'.");
            }
        }

        if (explicitKeys.Contains("Username"))
        {
            var expectedUser = npgsql.Username ?? string.Empty;
            if (!string.Equals(apex.Username, expectedUser, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"CONNSTR DIFF ({apexParserName} vs Npgsql) Username mismatch on '{input}': apex='{apex.Username}', npgsql='{expectedUser}'.");
            }
        }

        if (explicitKeys.Contains("Password"))
        {
            var expectedPass = npgsql.Password ?? string.Empty;
            if (!string.Equals(apex.Password, expectedPass, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"CONNSTR DIFF ({apexParserName} vs Npgsql) Password mismatch on '{input}': apexLen={apex.Password.Length}, npgsqlLen={expectedPass.Length}.");
            }
        }

        if (explicitKeys.Contains("SSL Mode") &&
            !string.Equals(apex.SslMode.ToString(), npgsql.SslMode.ToString(), StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"CONNSTR DIFF ({apexParserName} vs Npgsql) SslMode mismatch on '{input}': apex={apex.SslMode}, npgsql={npgsql.SslMode}.");
        }
    }

    private static void CompareUriWithSystemUri(string raw)
    {
        var trimmed = raw.Trim();
        // System.Uri silently strips \r, \n, \t inside URIs, whereas libpq/Apex preserves them.
        if (trimmed.Contains('\r', StringComparison.Ordinal) ||
            trimmed.Contains('\n', StringComparison.Ordinal) ||
            trimmed.Contains('\t', StringComparison.Ordinal))
        {
            return;
        }

        PgConnectOptions? apex = null;
        try
        {
            apex = PgConnectOptions.Parse(raw);
        }
        catch (FormatException)
        {
        }
        catch (ArgumentException ex) when (ex.GetType() == typeof(ArgumentException))
        {
        }

        if (apex is null || !Uri.TryCreate(trimmed, UriKind.Absolute, out var sysUri))
        {
            return;
        }

        // Skip intentional System.Uri vs ConnectionUriParser differences:
        // - Empty host, multi-host, port 0, non-ASCII authority (IDN), dot-segment normalization,
        //   invalid percent sequences, or query params overriding authority/path fields.
        if (string.IsNullOrEmpty(apex.Host) ||
            string.IsNullOrEmpty(sysUri.Host) ||
            apex.Host.Contains(',', StringComparison.Ordinal) ||
            apex.Port <= 0 ||
            sysUri.Port == 0 ||
            HasNonAscii(sysUri.Authority) ||
            HasInvalidPercentEncoding(trimmed) ||
            trimmed.Contains("/.", StringComparison.Ordinal) ||
            trimmed.Contains('\\', StringComparison.Ordinal))
        {
            return;
        }

        // If query overrides host/port/user/username/password/database/dbname, don't compare against authority/path.
        if (sysUri.Query.Length > 1)
        {
            var queryMap = ConnectionStringQueryParser.Parse(sysUri.Query);
            foreach (var key in queryMap.Keys)
            {
                if (key.ToLowerInvariant() is "host" or "port" or "user" or "username" or "password" or "database" or "dbname")
                {
                    return;
                }
            }
        }

        // Compare Host (IPv6 via IPAddress equality since System.Uri canonicalizes compression).
        if (sysUri.HostNameType == UriHostNameType.IPv6)
        {
            var sysHost = sysUri.DnsSafeHost;
            if (IPAddress.TryParse(apex.Host, out var apexIp) &&
                IPAddress.TryParse(sysHost, out var sysIp) &&
                !apexIp.Equals(sysIp))
            {
                throw new InvalidOperationException(
                    $"URI DIFF IPv6 Host mismatch on '{raw}': apex='{apex.Host}', sysUri='{sysHost}'.");
            }
        }
        else if (!string.Equals(apex.Host, sysUri.Host, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"URI DIFF Host mismatch on '{raw}': apex='{apex.Host}', sysUri='{sysUri.Host}'.");
        }

        // Compare Port
        var expectedPort = sysUri.Port > 0 ? sysUri.Port : 5432;
        if (apex.Port != expectedPort)
        {
            throw new InvalidOperationException(
                $"URI DIFF Port mismatch on '{raw}': apex={apex.Port}, sysUri={expectedPort}.");
        }

        // Compare Database when a single non-empty path segment is present
        // (skip malformed UTF-8 percent escapes: ConnectionUriParser decodes to U+FFFD whereas System.Uri leaves them escaped).
        var rawPath = sysUri.AbsolutePath.TrimStart('/');
        if (rawPath.Length > 0 && !rawPath.Contains('/', StringComparison.Ordinal) && !apex.Database.Contains('\uFFFD'))
        {
            var expectedDb = Uri.UnescapeDataString(rawPath);
            if (!string.Equals(apex.Database, expectedDb, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"URI DIFF Database mismatch on '{raw}': apex='{apex.Database}', sysUri='{expectedDb}'.");
            }
        }

        // Compare UserInfo when present (no invalid control chars or invalid UTF-8 percent-escapes)
        if (sysUri.UserInfo.Length > 0 && !apex.Username.Contains('\uFFFD') && !apex.Password.Contains('\uFFFD'))
        {
            var colon = sysUri.UserInfo.IndexOf(':', StringComparison.Ordinal);
            var expectedUser = Uri.UnescapeDataString(colon < 0 ? sysUri.UserInfo : sysUri.UserInfo[..colon]);
            var expectedPass = colon < 0 ? string.Empty : Uri.UnescapeDataString(sysUri.UserInfo[(colon + 1)..]);
            if (!string.Equals(apex.Username, expectedUser, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"URI DIFF Username mismatch on '{raw}': apex='{apex.Username}', sysUri='{expectedUser}'.");
            }

            if (!string.Equals(apex.Password, expectedPass, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"URI DIFF Password mismatch on '{raw}': apexLen={apex.Password.Length}, sysLen={expectedPass.Length}.");
            }
        }
    }

    // =========================================================================
    // Mode 1: Structured KV + URI Cross-Format Differential
    // =========================================================================

    private static void RunStructuredConnectionStringDifferential(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 6)
        {
            return;
        }

        var cursor = new ByteCursor(payload);
        var styleFlags = cursor.NextByte();
        var sslIdx = cursor.NextByte() % s_sslModes.Length;
        var port = (cursor.NextUInt16() % 65535) + 1;

        var host = BuildSafeHost(ref cursor, styleFlags);
        var database = BuildTrickyValue(ref cursor, minLen: 1, maxLen: 20);
        var username = BuildTrickyValue(ref cursor, minLen: 1, maxLen: 20);
        var password = BuildTrickyValue(ref cursor, minLen: 0, maxLen: 24);
        var sslMode = s_sslModes[sslIdx];
        var npgsqlSsl = s_npgsqlSslModeNames[sslIdx];

        var sp = (styleFlags & 1) != 0 ? " " : string.Empty;
        var trailingSemi = (styleFlags & 2) != 0 ? ";" : string.Empty;

        // 1. Build ADO.NET semicolon-delimited string with fuzz-chosen quoting styles
        var adoHost = FormatAdoValue(host, (styleFlags >> 2) % 3);
        var adoDb = FormatAdoValue(database, (styleFlags >> 3) % 3);
        var adoUser = FormatAdoValue(username, (styleFlags >> 4) % 3);
        var adoPass = FormatAdoValue(password, (styleFlags >> 5) % 3);
        var ado = string.Create(
            CultureInfo.InvariantCulture,
            $"Host{sp}={sp}{adoHost};{sp}Port{sp}={sp}{port};{sp}Database{sp}={sp}{adoDb};{sp}Username{sp}={sp}{adoUser};{sp}Password{sp}={sp}{adoPass};{sp}SslMode{sp}={sp}{npgsqlSsl}{trailingSemi}");

        var apexAdo = PgAdoConnectionString.Parse(ado);
        var npgsqlAdo = new NpgsqlConnectionStringBuilder(ado);

        AssertConnectionOptionsMatch(apexAdo, npgsqlAdo, ado, "Structured-PgAdoConnectionString");
        AssertExactOptions(apexAdo, host, port, database, username, password, sslMode, "Structured-ADO");

        // 2. Build equivalent libpq space-delimited string
        var libpq = string.Create(
            CultureInfo.InvariantCulture,
            $"host={FormatLibpqValue(host)} port={port} dbname={FormatLibpqValue(database)} user={FormatLibpqValue(username)} password={FormatLibpqValue(password)} sslmode={npgsqlSsl}");
        var apexLibpq = PgConnectOptions.Parse(libpq);
        AssertExactOptions(apexLibpq, host, port, database, username, password, sslMode, "Structured-Libpq");

        // 3. Build equivalent postgresql:// URI with percent-encoding
        var uriHost = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
        var uriScheme = (styleFlags & 128) != 0 ? "postgres" : "postgresql";
        var uri = string.Create(
            CultureInfo.InvariantCulture,
            $"{uriScheme}://{Uri.EscapeDataString(username)}:{Uri.EscapeDataString(password)}@{uriHost}:{port}/{Uri.EscapeDataString(database)}?sslmode={npgsqlSsl}");
        var apexUri = PgConnectOptions.Parse(uri);
        AssertExactOptions(apexUri, host.ToLowerInvariant(), port, database, username, password, sslMode, "Structured-URI");
    }

    private static void AssertExactOptions(
        PgConnectOptions actual,
        string host,
        int port,
        string database,
        string username,
        string password,
        PgSslMode sslMode,
        string context)
    {
        if (!string.Equals(actual.Host, host, StringComparison.Ordinal) ||
            actual.Port != port ||
            !string.Equals(actual.Database, database, StringComparison.Ordinal) ||
            !string.Equals(actual.Username, username, StringComparison.Ordinal) ||
            !string.Equals(actual.Password, password, StringComparison.Ordinal) ||
            actual.SslMode != sslMode)
        {
            throw new InvalidOperationException(
                $"CONNSTR ROUND-TRIP MISMATCH ({context}): " +
                $"expected=({host},{port},{database},{username},len={password.Length},{sslMode}), " +
                $"actual=({actual.Host},{actual.Port},{actual.Database},{actual.Username},len={actual.Password.Length},{actual.SslMode}).");
        }
    }

    private static string BuildSafeHost(ref ByteCursor cursor, byte styleFlags)
    {
        return (styleFlags >> 6) switch
        {
            0 => "localhost",
            1 => "::1",
            2 => string.Create(
                CultureInfo.InvariantCulture,
                $"127.0.{cursor.NextByte() % 10}.{1 + (cursor.NextByte() % 250)}"),
            _ => BuildHostnameLabel(ref cursor),
        };
    }

    private static string BuildHostnameLabel(ref ByteCursor cursor)
    {
        var len = 2 + (cursor.NextByte() % 12);
        var sb = new StringBuilder(len + 6);
        for (var i = 0; i < len; i++)
        {
            var b = cursor.NextByte();
            var ch = (b % 36) switch
            {
                < 26 => (char)('a' + (b % 26)),
                var d => (char)('0' + (d - 26)),
            };
            sb.Append(ch);
        }

        sb.Append(".local");
        return sb.ToString();
    }

    private static string BuildTrickyValue(ref ByteCursor cursor, int minLen, int maxLen)
    {
        const string alphabet = "abcXYZ019 _-'\"\\;=@:/%?#&+~!";
        var span = maxLen - minLen + 1;
        var len = minLen + (cursor.NextByte() % span);
        var sb = new StringBuilder(len);
        for (var i = 0; i < len; i++)
        {
            var b = cursor.NextByte();
            if (b >= 248)
            {
                // Non-ASCII UTF-8 characters (accented / CJK / Greek)
                sb.Append((b & 3) switch
                {
                    0 => 'é',
                    1 => 'Ω',
                    2 => '中',
                    _ => 'ü',
                });
            }
            else
            {
                sb.Append(alphabet[b % alphabet.Length]);
            }
        }

        return sb.ToString();
    }

    private static string FormatAdoValue(string value, int quoteStyle)
    {
        var needsQuotes = value.Length == 0 ||
            char.IsWhiteSpace(value[0]) ||
            char.IsWhiteSpace(value[^1]) ||
            value.Contains(';', StringComparison.Ordinal) ||
            value.Contains('=', StringComparison.Ordinal) ||
            value.Contains('\'', StringComparison.Ordinal) ||
            value.Contains('"', StringComparison.Ordinal);

        if (!needsQuotes && quoteStyle == 0)
        {
            return value;
        }

        if (quoteStyle == 1)
        {
            return "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
        }

        return "'" + value.Replace("'", "''", StringComparison.Ordinal) + "'";
    }

    private static string FormatLibpqValue(string value)
    {
        var sb = new StringBuilder(value.Length + 4);
        sb.Append('\'');
        foreach (var ch in value)
        {
            if (ch is '\\' or '\'')
            {
                sb.Append('\\');
            }

            sb.Append(ch);
        }

        sb.Append('\'');
        return sb.ToString();
    }

    // =========================================================================
    // Mode 2: Text Numeric / Decimal Differential
    // =========================================================================

    private static void RunTextNumericDifferential(ReadOnlySpan<byte> payload)
    {
        // 1. Raw UTF-8 fuzz string
        var rawText = Encoding.UTF8.GetString(payload);
        VerifyTextNumeric(rawText);

        // 2. Structured numeric string built from fuzz bytes (hits exponent, scale, signs, rounding, extremes)
        var structured = BuildStructuredNumericText(payload);
        VerifyTextNumeric(structured);
    }

    private static void VerifyTextNumeric(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        // Skip strings with underscores/currency (not part of the standard finite decimal comparison).
        var cleanForDecimal = !text.Contains('_', StringComparison.Ordinal) &&
                              !text.Contains('$', StringComparison.Ordinal);

        const NumberStyles DecimalStyles = NumberStyles.Float | NumberStyles.AllowLeadingSign;
        decimal bclDec = 0;
        var bclOk = cleanForDecimal &&
                    decimal.TryParse(text, DecimalStyles, CultureInfo.InvariantCulture, out bclDec);

        PgNumeric? pgNum = null;
        try
        {
            pgNum = PgNumeric.Parse(text);
        }
        catch (FormatException)
        {
        }
        catch (ArgumentException)
        {
        }

        if (pgNum is { } num)
        {
            // Structural round-trip invariant: Parse(text) -> ToString() -> Parse(formatted)
            var formatted = num.ToString();
            var reparsed = PgNumeric.Parse(formatted);
            if (reparsed.SpecialValue != num.SpecialValue ||
                reparsed.UnscaledValue != num.UnscaledValue ||
                reparsed.Scale != num.Scale)
            {
                throw new InvalidOperationException(
                    $"PGNUMERIC ROUND-TRIP MISMATCH on '{text}': " +
                    $"first=({num.SpecialValue},{num.UnscaledValue},scale={num.Scale}), " +
                    $"formatted='{formatted}', " +
                    $"reparsed=({reparsed.SpecialValue},{reparsed.UnscaledValue},scale={reparsed.Scale}).");
            }

            if (num.IsFinite)
            {
                decimal pgDec = 0;
                var pgDecOk = false;
                try
                {
                    pgDec = num.ToDecimal();
                    pgDecOk = true;
                }
                catch (OverflowException)
                {
                }

                if (pgDecOk && bclOk && pgDec != bclDec)
                {
                    throw new InvalidOperationException(
                        $"DECIMAL DIFFERENTIAL MISMATCH on '{text}': PgNumeric.ToDecimal()={pgDec}, decimal.TryParse={bclDec}.");
                }

                if (pgDecOk)
                {
                    var textDec = PgTextCodec.DecodeDecimal(Encoding.UTF8.GetBytes(formatted));
                    if (textDec != pgDec || textDec.Scale != pgDec.Scale)
                    {
                        throw new InvalidOperationException(
                            $"TEXT DECIMAL MISMATCH on '{formatted}': PgTextCodec.DecodeDecimal={textDec} (scale {textDec.Scale}), ToDecimal={pgDec} (scale {pgDec.Scale}).");
                    }
                }
            }
        }

        // Reverse check: every BCL decimal formatted with InvariantCulture MUST round-trip through PgNumeric.
        if (bclOk)
        {
            var canonical = bclDec.ToString(CultureInfo.InvariantCulture);
            var roundTripped = PgNumeric.Parse(canonical).ToDecimal();
            if (roundTripped != bclDec)
            {
                throw new InvalidOperationException(
                    $"BCL->PGNUMERIC ROUND-TRIP MISMATCH: bcl={bclDec}, canonical='{canonical}', roundTripped={roundTripped}.");
            }
        }
    }

    private static string BuildStructuredNumericText(ReadOnlySpan<byte> payload)
    {
        var cursor = new ByteCursor(payload);
        var flags = cursor.NextByte();
        var sb = new StringBuilder(64);

        if ((flags & 1) != 0)
        {
            sb.Append((flags & 2) != 0 ? '-' : '+');
        }

        var intDigits = cursor.NextByte() % 32;
        var fracDigits = cursor.NextByte() % 32;
        if (intDigits == 0 && fracDigits == 0)
        {
            intDigits = 1;
        }

        for (var i = 0; i < intDigits; i++)
        {
            sb.Append((char)('0' + (cursor.NextByte() % 10)));
        }

        if (fracDigits > 0 || (flags & 4) != 0)
        {
            sb.Append('.');
            for (var i = 0; i < fracDigits; i++)
            {
                sb.Append((char)('0' + (cursor.NextByte() % 10)));
            }
        }

        if ((flags & 8) != 0)
        {
            sb.Append((flags & 16) != 0 ? 'E' : 'e');
            var exp = (cursor.NextByte() % 81) - 40; // -40..+40
            if (exp >= 0 && (flags & 32) != 0)
            {
                sb.Append('+');
            }

            sb.Append(exp.ToString(CultureInfo.InvariantCulture));
        }

        return sb.ToString();
    }

    // =========================================================================
    // Mode 3: Binary / Text Numeric 4-Way Differential
    // =========================================================================

    private static void RunBinaryNumericDifferential(ReadOnlySpan<byte> payload)
    {
        // 1. Raw binary payload
        VerifyBinaryNumeric(payload);

        // 2. Structured well-formed binary NUMERIC payload built from fuzz bytes
        var structured = BuildStructuredBinaryNumeric(payload);
        VerifyBinaryNumeric(structured);
    }

    private static void VerifyBinaryNumeric(ReadOnlySpan<byte> binary)
    {
        PgNumeric decoded;
        try
        {
            decoded = PgBinaryCodec.DecodeNumeric(binary);
        }
        catch (InvalidDataException)
        {
            // Verify DecodeDecimal also rejects invalid payloads!
            var fastRejected = false;
            try
            {
                _ = PgBinaryCodec.DecodeDecimal(binary);
            }
            catch (InvalidDataException)
            {
                fastRejected = true;
            }
            catch (OverflowException)
            {
                fastRejected = true;
            }

            if (!fastRejected)
            {
                throw new InvalidOperationException(
                    "BINARY NUMERIC DIFF: DecodeNumeric rejected payload with InvalidDataException, but DecodeDecimal succeeded!");
            }

            return;
        }

        // 1. Independent pure BigInteger base-10000 reference decoder
        var reference = ReferenceDecodeBinaryNumeric(binary);
        if (decoded.SpecialValue != reference.SpecialValue ||
            decoded.UnscaledValue != reference.UnscaledValue ||
            decoded.Scale != reference.Scale)
        {
            throw new InvalidOperationException(
                $"BINARY NUMERIC REFERENCE MISMATCH: " +
                $"apex=({decoded.SpecialValue},{decoded.UnscaledValue},scale={decoded.Scale}), " +
                $"ref=({reference.SpecialValue},{reference.UnscaledValue},scale={reference.Scale}).");
        }

        // 2. Binary -> ToString() -> PgNumeric.Parse() exact structural round-trip
        var formatted = decoded.ToString();
        var reparsed = PgNumeric.Parse(formatted);
        if (reparsed.SpecialValue != decoded.SpecialValue ||
            reparsed.UnscaledValue != decoded.UnscaledValue ||
            reparsed.Scale != decoded.Scale)
        {
            throw new InvalidOperationException(
                $"BINARY->TEXT NUMERIC ROUND-TRIP MISMATCH: formatted='{formatted}', " +
                $"decoded=({decoded.SpecialValue},{decoded.UnscaledValue},scale={decoded.Scale}), " +
                $"reparsed=({reparsed.SpecialValue},{reparsed.UnscaledValue},scale={reparsed.Scale}).");
        }

        // 3. Fast UInt128 DecodeDecimal vs DecodeNumeric().ToDecimal() vs PgTextCodec.DecodeDecimal
        decimal fastDec = 0;
        Exception? fastErr = null;
        try
        {
            fastDec = PgBinaryCodec.DecodeDecimal(binary);
        }
        catch (Exception ex) when (ex is OverflowException or InvalidDataException or FormatException)
        {
            fastErr = ex;
        }

        decimal slowDec = 0;
        Exception? slowErr = null;
        try
        {
            slowDec = decoded.ToDecimal();
        }
        catch (Exception ex) when (ex is OverflowException or InvalidDataException or FormatException)
        {
            slowErr = ex;
        }

        if ((fastErr is null) != (slowErr is null))
        {
            throw new InvalidOperationException(
                $"BINARY DECIMAL DIFF: fastErr={fastErr?.GetType().Name}, slowErr={slowErr?.GetType().Name}, formatted='{formatted}'.");
        }

        if (fastErr is null)
        {
            if (fastDec != slowDec || fastDec.Scale != slowDec.Scale)
            {
                throw new InvalidOperationException(
                    $"BINARY DECIMAL VALUE/SCALE DIFF: fast={fastDec}(scale {fastDec.Scale}), slow={slowDec}(scale {slowDec.Scale}), formatted='{formatted}'.");
            }

            var textDec = PgTextCodec.DecodeDecimal(Encoding.UTF8.GetBytes(formatted));
            if (textDec != fastDec || textDec.Scale != fastDec.Scale)
            {
                throw new InvalidOperationException(
                    $"BINARY vs TEXT DECIMAL DIFF: text={textDec}(scale {textDec.Scale}), binary={fastDec}(scale {fastDec.Scale}), formatted='{formatted}'.");
            }
        }
    }

    private static byte[] BuildStructuredBinaryNumeric(ReadOnlySpan<byte> payload)
    {
        var cursor = new ByteCursor(payload);
        var signChoice = cursor.NextByte() % 16;
        ushort sign = signChoice switch
        {
            13 => 0xC000, // NaN
            14 => 0xD000, // +Infinity
            15 => 0xF000, // -Infinity
            >= 7 => 0x4000, // Negative
            _ => 0x0000, // Positive
        };

        var ndigits = sign >= 0xC000 ? 0 : cursor.NextByte() % 12;
        var weight = (short)((cursor.NextByte() % 33) - 16); // -16..+16
        var dscale = (ushort)(cursor.NextByte() % 48);

        var bytes = new byte[(4 + ndigits) * 2];
        BinaryPrimitives.WriteInt16BigEndian(bytes.AsSpan(0, 2), (short)ndigits);
        BinaryPrimitives.WriteInt16BigEndian(bytes.AsSpan(2, 2), weight);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(4, 2), sign);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(6, 2), dscale);

        for (var i = 0; i < ndigits; i++)
        {
            var digit = (ushort)(cursor.NextUInt16() % 10000);
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan((4 + i) * 2, 2), digit);
        }

        return bytes;
    }

    /// <summary>
    /// Independent PostgreSQL base-10000 binary NUMERIC reference decoder using pure BigInteger arithmetic.
    /// </summary>
    private static PgNumeric ReferenceDecodeBinaryNumeric(ReadOnlySpan<byte> binary)
    {
        int ndigits = BinaryPrimitives.ReadInt16BigEndian(binary);
        int weight = BinaryPrimitives.ReadInt16BigEndian(binary[2..]);
        ushort sign = BinaryPrimitives.ReadUInt16BigEndian(binary[4..]);
        int dscale = BinaryPrimitives.ReadUInt16BigEndian(binary[6..]);

        if (sign == 0xC000) return PgNumeric.NaN;
        if (sign == 0xD000) return PgNumeric.PositiveInfinity;
        if (sign == 0xF000) return PgNumeric.NegativeInfinity;

        // Compute exact rational value: sum_{i=0}^{ndigits-1} digit[i] * 10000^(weight - i)
        // scaled by 10^dscale (truncating fractional digits past dscale).
        var rawDigits = BigInteger.Zero;
        for (var i = 0; i < ndigits; i++)
        {
            int d = BinaryPrimitives.ReadUInt16BigEndian(binary[((4 + i) * 2)..]);
            rawDigits = (rawDigits * 10000) + d;
        }

        if (rawDigits.IsZero)
        {
            return PgNumeric.Create(BigInteger.Zero, dscale);
        }

        // Value is rawDigits * 10^(4 * (weight - ndigits + 1)).
        // We want unscaled = floor(Value * 10^dscale) = floor(rawDigits * 10^(4 * (weight - ndigits + 1) + dscale)).
        var powerOf10 = (4L * (weight - ndigits + 1)) + dscale;
        BigInteger unscaled;
        if (powerOf10 >= 0)
        {
            unscaled = rawDigits * BigInteger.Pow(10, (int)powerOf10);
        }
        else
        {
            var shift = -powerOf10;
            // Avoid huge BigInteger.Pow if shift exceeds digit count (result truncates to 0).
            var approxDigits = (ndigits * 4L) + 1;
            unscaled = shift >= approxDigits
                ? BigInteger.Zero
                : rawDigits / BigInteger.Pow(10, (int)shift);
        }

        if (sign == 0x4000)
        {
            unscaled = -unscaled;
        }

        return PgNumeric.Create(unscaled, dscale);
    }

    // =========================================================================
    // Mode 4: Scalar Parameter Encode -> Wire Decode Round-Trip Differential
    // =========================================================================

    private static void RunScalarRoundTripDifferential(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 1)
        {
            return;
        }

        var kind = payload[0] % 22;
        var cursor = new ByteCursor(payload[1..]);

        switch (kind)
        {
            case 0: // short (OID 21)
            {
                var v = cursor.NextInt16();
                var bin = EncodeBinaryParam(PgType.Smallint, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeInt16(bin), "short/bin");
                AssertEqual(v, (short)PgBinaryCodec.Decode(21, bin), "short/bin-obj");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertEqual(v, PgTextCodec.DecodeInt16(txt), "short/txt");
                AssertEqual(v, (short)PgTextCodec.Decode(21, txt), "short/txt-obj");
                break;
            }

            case 1: // int (OID 23)
            {
                var v = cursor.NextInt32();
                var bin = EncodeBinaryParam(PgType.Integer, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeInt32(bin), "int/bin");
                AssertEqual(v, (int)PgBinaryCodec.Decode(23, bin), "int/bin-obj");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertEqual(v, PgTextCodec.DecodeInt32(txt), "int/txt");
                AssertEqual(v, (int)PgTextCodec.Decode(23, txt), "int/txt-obj");
                break;
            }

            case 2: // long (OID 20)
            {
                var v = cursor.NextInt64();
                var bin = EncodeBinaryParam(PgType.Bigint, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeInt64(bin), "long/bin");
                AssertEqual(v, (long)PgBinaryCodec.Decode(20, bin), "long/bin-obj");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertEqual(v, PgTextCodec.DecodeInt64(txt), "long/txt");
                AssertEqual(v, (long)PgTextCodec.Decode(20, txt), "long/txt-obj");
                break;
            }

            case 3: // float (OID 700)
            {
                var v = BitConverter.Int32BitsToSingle(cursor.NextInt32());
                var bin = EncodeBinaryParam(PgType.Real, SqlValue.From(v));
                AssertFloatEqual(v, PgBinaryCodec.DecodeFloat(bin), "float/bin");
                AssertFloatEqual(v, (float)PgBinaryCodec.Decode(700, bin), "float/bin-obj");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertFloatEqual(v, PgTextCodec.DecodeFloat(txt), "float/txt");
                AssertFloatEqual(v, (float)PgTextCodec.Decode(700, txt), "float/txt-obj");
                break;
            }

            case 4: // double (OID 701)
            {
                var v = BitConverter.Int64BitsToDouble(cursor.NextInt64());
                var bin = EncodeBinaryParam(PgType.DoublePrecision, SqlValue.From(v));
                AssertDoubleEqual(v, PgBinaryCodec.DecodeDouble(bin), "double/bin");
                AssertDoubleEqual(v, (double)PgBinaryCodec.Decode(701, bin), "double/bin-obj");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertDoubleEqual(v, PgTextCodec.DecodeDouble(txt), "double/txt");
                AssertDoubleEqual(v, (double)PgTextCodec.Decode(701, txt), "double/txt-obj");
                break;
            }

            case 5: // decimal (OID 1700)
            {
                var v = BuildFuzzDecimal(ref cursor);
                var param = new PgParameter(PgType.Numeric, SqlValue.From(v), PgParameterFormat.Auto);
                var fmt = PgParameterEncoder.ResolveFormat(param);
                var encoded = PgParameterEncoder.Encode(param, fmt);
                AssertEqual(v, PgTextCodec.DecodeDecimal(encoded), "decimal/txt");
                AssertEqual(v, PgTextCodec.DecodeNumeric(encoded).ToDecimal(), "decimal/pgnum");
                break;
            }

            case 6: // PgNumeric (OID 1700)
            {
                var v = BuildFuzzPgNumeric(ref cursor);
                var txt = FormatTextBytes(SqlValue.From(v));
                var decoded = PgTextCodec.DecodeNumeric(txt);
                if (decoded.SpecialValue != v.SpecialValue ||
                    decoded.UnscaledValue != v.UnscaledValue ||
                    decoded.Scale != v.Scale)
                {
                    throw new InvalidOperationException($"PgNumeric round-trip mismatch: expected={v}, actual={decoded}.");
                }

                break;
            }

            case 7: // bool (OID 16)
            {
                var v = (cursor.NextByte() & 1) != 0;
                var bin = EncodeBinaryParam(PgType.Boolean, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeBoolean(bin), "bool/bin");
                AssertEqual(v, (bool)PgBinaryCodec.Decode(16, bin), "bool/bin-obj");
                // FormatParameter outputs "true"/"false"; wire output is "t"/"f".
                var formatted = PgTextCodec.FormatParameter(SqlValue.From(v));
                AssertEqual(v ? "true" : "false", formatted, "bool/format");
                AssertEqual(v, PgTextCodec.DecodeBoolean(v ? "t"u8 : "f"u8), "bool/txt");
                break;
            }

            case 8: // Guid (OID 2950)
            {
                var v = cursor.NextGuid();
                var bin = EncodeBinaryParam(PgType.Uuid, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeGuid(bin), "guid/bin");
                AssertEqual(v, (Guid)PgBinaryCodec.Decode(2950, bin), "guid/bin-obj");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertEqual(v, PgTextCodec.DecodeGuid(txt), "guid/txt");
                AssertEqual(v, (Guid)PgTextCodec.Decode(2950, txt), "guid/txt-obj");
                break;
            }

            case 9: // DateOnly (OID 1082)
            {
                var v = BuildFuzzDateOnly(ref cursor);
                var bin = EncodeBinaryParam(PgType.Date, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeDateOnly(bin), "date/bin");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertEqual(v, PgTextCodec.DecodeDateOnly(txt), "date/txt");
                break;
            }

            case 10: // TimeOnly (OID 1083)
            {
                var v = BuildFuzzTimeOnly(ref cursor, alignMicroseconds: false);
                var bin = EncodeBinaryParam(PgType.Time, SqlValue.From(v));
                // PostgreSQL binary TIME has microsecond precision (10 ticks per microsecond).
                var expectedBin = new TimeOnly((v.Ticks / 10) * 10);
                AssertEqual(expectedBin, PgBinaryCodec.DecodeTimeOnly(bin), "time/bin");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertEqual(v, PgTextCodec.DecodeTimeOnly(txt), "time/txt");
                break;
            }

            case 11: // DateTime (OID 1114 Unspecified & OID 1184 Utc)
            {
                var v = BuildFuzzDateTime(ref cursor, DateTimeKind.Unspecified);
                var bin = EncodeBinaryParam(PgType.Timestamp, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeDateTime(bin), "timestamp/bin");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertEqual(v, PgTextCodec.DecodeDateTime(txt), "timestamp/txt");

                var utc = DateTime.SpecifyKind(v, DateTimeKind.Utc);
                var binTz = EncodeBinaryParam(PgType.TimestampTz, SqlValue.From(utc));
                AssertEqual(utc, PgBinaryCodec.DecodeDateTimeOffset(binTz).UtcDateTime, "timestamp-utc/bin-tz");
                var txtTz = FormatTextBytes(SqlValue.From(utc));
                AssertEqual(utc, PgTextCodec.DecodeDateTimeOffset(txtTz).UtcDateTime, "timestamp-utc/txt-tz");
                break;
            }

            case 12: // DateTimeOffset (OID 1184)
            {
                var v = BuildFuzzDateTimeOffset(ref cursor);
                var bin = EncodeBinaryParam(PgType.TimestampTz, SqlValue.From(v));
                AssertEqual(v.UtcTicks, PgBinaryCodec.DecodeDateTimeOffset(bin).UtcTicks, "timestamptz/bin");
                var txt = FormatTextBytes(SqlValue.From(v));
                var decodedTxt = PgTextCodec.DecodeDateTimeOffset(txt);
                if (decodedTxt != v || decodedTxt.Offset != v.Offset)
                {
                    throw new InvalidOperationException($"DateTimeOffset text round-trip mismatch: expected={v:O}, actual={decodedTxt:O}.");
                }

                break;
            }

            case 13: // PgInterval (OID 1186) — FormatParameter + ISO-8601 text vs binary 16-byte wire differential
            {
                var years = (cursor.NextUInt16() % 201) - 100;
                var months = (cursor.NextByte() % 23) - 11;
                var days = (cursor.NextUInt16() % 1001) - 500;
                var hours = (cursor.NextByte() % 47) - 23;
                var minutes = (cursor.NextByte() % 119) - 59;
                var seconds = (cursor.NextByte() % 119) - 59;
                var micros = (int)((cursor.NextUInt32() % 1_999_999u) - 999_999L);

                // Keep seconds and micros same sign for canonical ISO-8601 representation.
                if (seconds < 0 && micros > 0) micros = -micros;
                if (seconds > 0 && micros < 0) micros = -micros;
                if (seconds == 0 && micros < 0) seconds = -1;

                var interval = new PgInterval(years, months, days, hours, minutes, seconds, micros);
                _ = PgTextCodec.FormatParameter(SqlValue.From(interval));

                // Encode to PostgreSQL 16-byte binary wire format and decode via PgBinaryCodec.
                var totalMonths = (years * 12) + months;
                var totalMicros = (((((long)hours * 60) + minutes) * 60 + seconds) * 1_000_000L) + micros;
                var bin = new byte[16];
                BinaryPrimitives.WriteInt64BigEndian(bin.AsSpan(0, 8), totalMicros);
                BinaryPrimitives.WriteInt32BigEndian(bin.AsSpan(8, 4), days);
                BinaryPrimitives.WriteInt32BigEndian(bin.AsSpan(12, 4), totalMonths);
                var fromBin = PgBinaryCodec.DecodeInterval(bin);

                // Encode normalized components as ISO-8601 and decode via PgTextCodec.
                var iso = FormatIso8601Interval(fromBin);
                var fromTxt = PgTextCodec.DecodeInterval(Encoding.UTF8.GetBytes(iso));

                AssertEqual(fromBin, fromTxt, $"interval/bin-vs-iso('{iso}')");
                break;
            }

            case 14: // PgTimeWithTimeZone (OID 1266)
            {
                var time = BuildFuzzTimeOnly(ref cursor, alignMicroseconds: true);
                var offsetSecs = (int)(cursor.NextUInt32() % 172_799u) - 86_399; // -23:59:59 .. +23:59:59
                var v = new PgTimeWithTimeZone(time, TimeSpan.FromSeconds(offsetSecs));

                var txt = FormatTextBytes(SqlValue.From(v));
                var fromTxt = PgTextCodec.DecodeTimeWithTimeZone(txt);
                AssertEqual(v, fromTxt, "timetz/txt");

                // PostgreSQL binary TIMETZ: int64 micros, int32 (-offsetSeconds)
                var bin = new byte[12];
                BinaryPrimitives.WriteInt64BigEndian(bin.AsSpan(0, 8), time.Ticks / 10);
                BinaryPrimitives.WriteInt32BigEndian(bin.AsSpan(8, 4), -offsetSecs);
                var fromBin = PgBinaryCodec.DecodeTimeWithTimeZone(bin);
                AssertEqual(v, fromBin, "timetz/bin-vs-txt");
                break;
            }

            case 15: // PgInet (OID 869)
            {
                var isV6 = (cursor.NextByte() & 1) != 0;
                var hasPrefix = (cursor.NextByte() & 1) != 0;
                var addr = BuildFuzzIpAddress(ref cursor, isV6);
                var maxPrefix = isV6 ? 128 : 32;
                int? prefix = hasPrefix ? cursor.NextByte() % (maxPrefix + 1) : null;
                var v = new PgInet(addr, prefix);

                var txt = FormatTextBytes(SqlValue.From(v));
                var fromTxt = PgTextCodec.DecodeInet(txt);
                AssertEqual(v, fromTxt, "inet/txt");

                var bin = EncodeBinaryNetwork(addr, prefix ?? maxPrefix, isCidr: false);
                var fromBin = PgBinaryCodec.DecodeInet(bin);
                AssertEqual(addr, fromBin.Address, "inet/bin-addr");
                AssertEqual(prefix ?? maxPrefix, fromBin.PrefixLength, "inet/bin-prefix");
                break;
            }

            case 16: // PgCidr (OID 650)
            {
                var isV6 = (cursor.NextByte() & 1) != 0;
                var addr = BuildFuzzIpAddress(ref cursor, isV6);
                var maxPrefix = isV6 ? 128 : 32;
                var prefix = cursor.NextByte() % (maxPrefix + 1);
                var v = new PgCidr(addr, prefix);

                var txt = FormatTextBytes(SqlValue.From(v));
                var fromTxt = PgTextCodec.DecodeCidr(txt);
                AssertEqual(v, fromTxt, "cidr/txt");

                var bin = EncodeBinaryNetwork(addr, prefix, isCidr: true);
                var fromBin = PgBinaryCodec.DecodeCidr(bin);
                AssertEqual(v, fromBin, "cidr/bin-vs-txt");
                break;
            }

            case 17: // BitArray (OID 1560/1562 — lengths 0..96 hit both scalar and Vector128 SIMD decoders!)
            {
                var bitCount = cursor.NextByte() % 97;
                var bits = new BitArray(bitCount);
                for (var i = 0; i < bitCount; i++)
                {
                    bits[i] = (cursor.NextByte() & 1) != 0;
                }

                var txt = FormatTextBytes(SqlValue.From(bits));
                var fromTxt = PgTextCodec.DecodeBitArray(txt);
                AssertBitArrayEqual(bits, fromTxt, "bitarray/txt");

                var bin = EncodeBinaryBitArray(bits);
                var fromBin = PgBinaryCodec.DecodeBitArray(bin);
                AssertBitArrayEqual(bits, fromBin, "bitarray/bin-vs-txt");
                break;
            }

            case 18: // string (OID 25 & OID 1043)
            {
                var v = Encoding.UTF8.GetString(cursor.RemainingSpan);
                var binText = EncodeBinaryParam(PgType.Text, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeString(binText), "text/bin");
                var binVarchar = EncodeBinaryParam(PgType.Varchar, SqlValue.From(v));
                AssertEqual(v, PgBinaryCodec.DecodeString(binVarchar), "varchar/bin");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertEqual(v, PgTextCodec.DecodeString(txt), "text/txt");
                break;
            }

            case 19: // byte[] (OID 17)
            {
                var v = cursor.RemainingSpan.ToArray();
                var bin = EncodeBinaryParam(PgType.Bytea, SqlValue.From(v));
                AssertBytesEqual(v, PgBinaryCodec.DecodeBytes(bin), "bytea/bin");
                var txt = FormatTextBytes(SqlValue.From(v));
                AssertBytesEqual(v, PgTextCodec.DecodeBytes(txt), "bytea/txt");
                break;
            }

            case 20: // PgMoney (OID 790) & PhysicalAddress (OID 829/774)
            {
                var cents = cursor.NextInt64() / 1000L; // safe range avoiding overflow
                var money = new PgMoney(cents / 100m);
                var moneyTxt = FormatTextBytes(SqlValue.From(money));
                AssertEqual(money, PgTextCodec.DecodeMoney(moneyTxt), "money/txt");
                var moneyBin = FuzzHelpers.Int64BE(cents);
                AssertEqual(money, PgBinaryCodec.DecodeMoney(moneyBin), "money/bin-vs-txt");

                var mac6Bytes = new byte[6];
                for (var i = 0; i < 6; i++)
                {
                    mac6Bytes[i] = cursor.NextByte();
                }

                var mac6 = new PhysicalAddress(mac6Bytes);
                var mac6Txt = FormatTextBytes(SqlValue.From(mac6));
                AssertEqual(mac6, PgTextCodec.DecodePhysicalAddress(mac6Txt), "mac6/txt");
                AssertEqual(mac6, PgBinaryCodec.DecodePhysicalAddress(mac6Bytes), "mac6/bin");

                var mac8Bytes = new byte[8];
                for (var i = 0; i < 8; i++)
                {
                    mac8Bytes[i] = cursor.NextByte();
                }

                var mac8 = new PhysicalAddress(mac8Bytes);
                AssertEqual(mac8, PgBinaryCodec.DecodePhysicalAddress(mac8Bytes), "mac8/bin");
                break;
            }

            default: // Geometry: PgPoint, PgBox, PgCircle (text FormatParameter -> Decode)
            {
                var x1 = BuildFiniteDouble(ref cursor);
                var y1 = BuildFiniteDouble(ref cursor);
                var x2 = BuildFiniteDouble(ref cursor);
                var y2 = BuildFiniteDouble(ref cursor);
                var r = Math.Abs(BuildFiniteDouble(ref cursor));

                var pt = new PgPoint(x1, y1);
                var ptTxt = FormatTextBytes(SqlValue.From(pt));
                AssertEqual(pt, PgTextCodec.DecodePoint(ptTxt), "point/txt");

                var box = new PgBox(new PgPoint(x1, y1), new PgPoint(x2, y2));
                var boxTxt = FormatTextBytes(SqlValue.From(box));
                AssertEqual(box, PgTextCodec.DecodeBox(boxTxt), "box/txt");

                var circle = new PgCircle(new PgPoint(x1, y1), r);
                var circleTxt = FormatTextBytes(SqlValue.From(circle));
                AssertEqual(circle, PgTextCodec.DecodeCircle(circleTxt), "circle/txt");
                break;
            }
        }
    }

    // =========================================================================
    // Mode 5: Array Parameter Encode -> Wire Decode Round-Trip Differential
    // =========================================================================

    private static void RunArrayRoundTripDifferential(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 2)
        {
            return;
        }

        var kind = payload[0] % 14;
        var count = payload[1] % 8; // 0..7 elements (includes empty arrays!)
        var cursor = new ByteCursor(payload[2..]);

        switch (kind)
        {
            case 0: // bool?[] (OID 1000, Binary)
            {
                var arr = new bool?[count];
                for (var i = 0; i < count; i++)
                {
                    var b = cursor.NextByte();
                    arr[i] = (b & 3) == 0 ? null : (b & 4) != 0;
                }

                var bin = EncodeBinaryParam(PgType.BooleanArray, SqlValue.From(arr));
                AssertArrayEqual(arr, PgBinaryCodec.DecodeArray<bool?>(1000, bin), "bool?[]/bin");
                AssertArrayEqual(arr, (bool?[])PgBinaryCodec.Decode(1000, bin), "bool?[]/bin-obj");
                break;
            }

            case 1: // short?[] (OID 1005, Binary + Text)
            {
                var arr = new short?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0 ? null : cursor.NextInt16();
                }

                var bin = EncodeBinaryParam(PgType.SmallintArray, SqlValue.From(arr));
                AssertArrayEqual(arr, PgBinaryCodec.DecodeArray<short?>(1005, bin), "short?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertArrayEqual(arr, PgTextCodec.DecodeArray<short?>(1005, txt), "short?[]/txt");
                break;
            }

            case 2: // int?[] (OID 1007, Binary + Text)
            {
                var arr = new int?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0 ? null : cursor.NextInt32();
                }

                var bin = EncodeBinaryParam(PgType.IntegerArray, SqlValue.From(arr));
                AssertArrayEqual(arr, PgBinaryCodec.DecodeArray<int?>(1007, bin), "int?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertArrayEqual(arr, PgTextCodec.DecodeArray<int?>(1007, txt), "int?[]/txt");
                break;
            }

            case 3: // long?[] (OID 1016, Binary + Text)
            {
                var arr = new long?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0 ? null : cursor.NextInt64();
                }

                var bin = EncodeBinaryParam(PgType.BigintArray, SqlValue.From(arr));
                AssertArrayEqual(arr, PgBinaryCodec.DecodeArray<long?>(1016, bin), "long?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertArrayEqual(arr, PgTextCodec.DecodeArray<long?>(1016, txt), "long?[]/txt");
                break;
            }

            case 4: // float?[] (OID 1021, Binary + Text)
            {
                var arr = new float?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0
                        ? null
                        : BitConverter.Int32BitsToSingle(cursor.NextInt32());
                }

                var bin = EncodeBinaryParam(PgType.RealArray, SqlValue.From(arr));
                AssertFloatArrayEqual(arr, PgBinaryCodec.DecodeArray<float?>(1021, bin), "float?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertFloatArrayEqual(arr, PgTextCodec.DecodeArray<float?>(1021, txt), "float?[]/txt");
                break;
            }

            case 5: // double?[] (OID 1022, Binary + Text)
            {
                var arr = new double?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0
                        ? null
                        : BitConverter.Int64BitsToDouble(cursor.NextInt64());
                }

                var bin = EncodeBinaryParam(PgType.DoublePrecisionArray, SqlValue.From(arr));
                AssertDoubleArrayEqual(arr, PgBinaryCodec.DecodeArray<double?>(1022, bin), "double?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertDoubleArrayEqual(arr, PgTextCodec.DecodeArray<double?>(1022, txt), "double?[]/txt");
                break;
            }

            case 6: // decimal?[] (OID 1231, Text)
            {
                var arr = new decimal?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0 ? null : BuildFuzzDecimal(ref cursor);
                }

                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertArrayEqual(arr, PgTextCodec.DecodeArray<decimal?>(1231, txt), "decimal?[]/txt");
                break;
            }

            case 7: // string?[] (OID 1009, Binary + Text — nulls, "NULL", quotes, escapes, braces, commas, Unicode!)
            {
                var arr = new string?[count];
                for (var i = 0; i < count; i++)
                {
                    var sel = cursor.NextByte() % 10;
                    arr[i] = sel switch
                    {
                        0 => null,
                        1 => string.Empty,
                        2 => "NULL",
                        3 => "null",
                        4 => "a\"b\\c",
                        5 => "{1,2};\"\\NULL",
                        6 => "  leading and trailing  ",
                        _ => BuildTrickyValue(ref cursor, minLen: 0, maxLen: 16),
                    };
                }

                var bin = EncodeBinaryParam(PgType.TextArray, SqlValue.From(arr));
                AssertArrayEqual(arr, PgBinaryCodec.DecodeArray<string?>(1009, bin), "string?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertArrayEqual(arr, PgTextCodec.DecodeArray<string?>(1009, txt), "string?[]/txt");
                break;
            }

            case 8: // byte[]?[] (OID 1001, Binary + Text)
            {
                var arr = new byte[]?[count];
                for (var i = 0; i < count; i++)
                {
                    var b = cursor.NextByte();
                    if ((b & 3) == 0)
                    {
                        arr[i] = null;
                    }
                    else
                    {
                        var len = (b >> 2) % 8;
                        var elem = new byte[len];
                        for (var j = 0; j < len; j++)
                        {
                            elem[j] = cursor.NextByte();
                        }

                        arr[i] = elem;
                    }
                }

                var bin = EncodeBinaryParam(PgType.ByteaArray, SqlValue.From(arr));
                AssertBytesArrayEqual(arr, PgBinaryCodec.DecodeArray<byte[]?>(1001, bin), "byte[]?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertBytesArrayEqual(arr, PgTextCodec.DecodeArray<byte[]?>(1001, txt), "byte[]?[]/txt");
                break;
            }

            case 9: // Guid?[] (OID 2951, Binary + Text)
            {
                var arr = new Guid?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0 ? null : cursor.NextGuid();
                }

                var bin = EncodeBinaryParam(PgType.UuidArray, SqlValue.From(arr));
                AssertArrayEqual(arr, PgBinaryCodec.DecodeArray<Guid?>(2951, bin), "guid?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertArrayEqual(arr, PgTextCodec.DecodeArray<Guid?>(2951, txt), "guid?[]/txt");
                break;
            }

            case 10: // DateOnly?[] (OID 1182, Binary + Text)
            {
                var arr = new DateOnly?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0 ? null : BuildFuzzDateOnly(ref cursor);
                }

                var bin = EncodeBinaryParam(PgType.DateArray, SqlValue.From(arr));
                AssertArrayEqual(arr, PgBinaryCodec.DecodeArray<DateOnly?>(1182, bin), "date?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertArrayEqual(arr, PgTextCodec.DecodeArray<DateOnly?>(1182, txt), "date?[]/txt");
                break;
            }

            case 11: // TimeOnly?[] (OID 1183, Binary + Text)
            {
                var arr = new TimeOnly?[count];
                for (var i = 0; i < count; i++)
                {
                    arr[i] = (cursor.NextByte() & 3) == 0 ? null : BuildFuzzTimeOnly(ref cursor, alignMicroseconds: true);
                }

                var bin = EncodeBinaryParam(PgType.TimeArray, SqlValue.From(arr));
                AssertArrayEqual(arr, PgBinaryCodec.DecodeArray<TimeOnly?>(1183, bin), "time?[]/bin");
                var txt = FormatTextBytes(SqlValue.From(arr));
                AssertArrayEqual(arr, PgTextCodec.DecodeArray<TimeOnly?>(1183, txt), "time?[]/txt");
                break;
            }

            case 12: // DateTime?[] (OID 1115 Unspecified, Binary + Text) & DateTimeOffset?[] (OID 1185, Binary + Text)
            {
                var dtArr = new DateTime?[count];
                var dtoArr = new DateTimeOffset?[count];
                for (var i = 0; i < count; i++)
                {
                    var isNull = (cursor.NextByte() & 3) == 0;
                    dtArr[i] = isNull ? null : BuildFuzzDateTime(ref cursor, DateTimeKind.Unspecified);
                    dtoArr[i] = isNull ? null : BuildFuzzDateTimeOffset(ref cursor);
                }

                var dtBin = EncodeBinaryParam(PgType.TimestampArray, SqlValue.From(dtArr));
                AssertArrayEqual(dtArr, PgBinaryCodec.DecodeArray<DateTime?>(1115, dtBin), "datetime?[]/bin");
                var dtTxt = FormatTextBytes(SqlValue.From(dtArr));
                AssertArrayEqual(dtArr, PgTextCodec.DecodeArray<DateTime?>(1115, dtTxt), "datetime?[]/txt");

                var dtoBin = EncodeBinaryParam(PgType.TimestampTzArray, SqlValue.From(dtoArr));
                var dtoBinDec = PgBinaryCodec.DecodeArray<DateTimeOffset?>(1185, dtoBin);
                AssertEqual(dtoArr.Length, dtoBinDec.Length, "dto?[]/bin-len");
                for (var i = 0; i < dtoArr.Length; i++)
                {
                    AssertEqual(dtoArr[i]?.UtcTicks, dtoBinDec[i]?.UtcTicks, $"dto?[]/bin[{i}]");
                }

                var dtoTxt = FormatTextBytes(SqlValue.From(dtoArr));
                AssertArrayEqual(dtoArr, PgTextCodec.DecodeArray<DateTimeOffset?>(1185, dtoTxt), "dto?[]/txt");
                break;
            }

            default: // PgBox?[] (OID 1020, semicolon-delimited text!) & BitArray?[] (OID 1561, text)
            {
                var boxes = new PgBox?[count];
                for (var i = 0; i < count; i++)
                {
                    boxes[i] = (cursor.NextByte() & 3) == 0
                        ? null
                        : new PgBox(
                            new PgPoint(BuildFiniteDouble(ref cursor), BuildFiniteDouble(ref cursor)),
                            new PgPoint(BuildFiniteDouble(ref cursor), BuildFiniteDouble(ref cursor)));
                }

                var boxTxt = FormatTextBytes(SqlValue.From(boxes));
                AssertArrayEqual(boxes, PgTextCodec.DecodeArray<PgBox?>(1020, boxTxt), "box?[]/txt");
                break;
            }
        }
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static byte[] EncodeBinaryParam(PgType type, SqlValue value)
    {
        var param = new PgParameter(type, value, PgParameterFormat.Binary);
        var resolved = PgParameterEncoder.ResolveFormat(param);
        if (resolved != PgParameterFormat.Binary)
        {
            throw new InvalidOperationException($"Expected binary format for {type.Name}, got {resolved}.");
        }

        return PgParameterEncoder.Encode(param, resolved);
    }

    private static byte[] FormatTextBytes(SqlValue value) =>
        Encoding.UTF8.GetBytes(PgTextCodec.FormatParameter(value));

    private static decimal BuildFuzzDecimal(ref ByteCursor cursor)
    {
        var lo = cursor.NextInt32();
        var mid = cursor.NextInt32();
        var hi = cursor.NextInt32();
        var flags = cursor.NextByte();
        var isNeg = (flags & 1) != 0;
        var scale = (byte)((flags >> 1) % 29);
        return new decimal(lo, mid, hi, isNeg, scale);
    }

    private static PgNumeric BuildFuzzPgNumeric(ref ByteCursor cursor)
    {
        var mode = cursor.NextByte() % 16;
        if (mode == 13) return PgNumeric.NaN;
        if (mode == 14) return PgNumeric.PositiveInfinity;
        if (mode == 15) return PgNumeric.NegativeInfinity;

        var byteLen = 1 + (cursor.NextByte() % 24);
        var bytes = new byte[byteLen];
        for (var i = 0; i < byteLen; i++)
        {
            bytes[i] = cursor.NextByte();
        }

        var unscaled = new BigInteger(bytes);
        var scale = cursor.NextByte() % 48;
        return PgNumeric.Create(unscaled, scale);
    }

    private static DateOnly BuildFuzzDateOnly(ref ByteCursor cursor)
    {
        var maxDay = DateOnly.MaxValue.DayNumber;
        var day = (int)(cursor.NextUInt32() % (uint)(maxDay + 1));
        return DateOnly.FromDayNumber(day);
    }

    private static TimeOnly BuildFuzzTimeOnly(ref ByteCursor cursor, bool alignMicroseconds)
    {
        var maxTicks = (ulong)TimeOnly.MaxValue.Ticks + 1UL;
        var ticks = (long)(cursor.NextUInt64() % maxTicks);
        if (alignMicroseconds)
        {
            ticks = (ticks / 10) * 10;
        }

        return new TimeOnly(ticks);
    }

    private static DateTime BuildFuzzDateTime(ref ByteCursor cursor, DateTimeKind kind)
    {
        // Keep away from MinValue/MaxValue +/-14h offset boundaries while covering full year range 0001..9999.
        const long MinMicros = 86_400_000_000L; // 0001-01-02
        long maxMicros = (DateTime.MaxValue.Ticks / 10) - 86_400_000_000L;
        var range = (ulong)(maxMicros - MinMicros);
        var micros = MinMicros + (long)(cursor.NextUInt64() % range);
        return new DateTime(micros * 10, kind);
    }

    private static DateTimeOffset BuildFuzzDateTimeOffset(ref ByteCursor cursor)
    {
        var utcDt = BuildFuzzDateTime(ref cursor, DateTimeKind.Utc);
        var offsetMinutes = (cursor.NextUInt16() % 1681) - 840; // -14:00 .. +14:00
        var offset = TimeSpan.FromMinutes(offsetMinutes);
        return new DateTimeOffset(utcDt).ToOffset(offset);
    }

    private static IPAddress BuildFuzzIpAddress(ref ByteCursor cursor, bool isV6)
    {
        var bytes = new byte[isV6 ? 16 : 4];
        for (var i = 0; i < bytes.Length; i++)
        {
            bytes[i] = cursor.NextByte();
        }

        return new IPAddress(bytes);
    }

    private static byte[] EncodeBinaryNetwork(IPAddress address, int prefix, bool isCidr)
    {
        var addrBytes = address.GetAddressBytes();
        var family = address.AddressFamily == AddressFamily.InterNetwork ? (byte)2 : (byte)3;
        var result = new byte[4 + addrBytes.Length];
        result[0] = family;
        result[1] = (byte)prefix;
        result[2] = isCidr ? (byte)1 : (byte)0;
        result[3] = (byte)addrBytes.Length;
        addrBytes.CopyTo(result, 4);
        return result;
    }

    private static byte[] EncodeBinaryBitArray(BitArray bits)
    {
        var byteCount = (bits.Count + 7) / 8;
        var result = new byte[4 + byteCount];
        BinaryPrimitives.WriteInt32BigEndian(result.AsSpan(0, 4), bits.Count);
        for (var i = 0; i < bits.Count; i++)
        {
            if (bits[i])
            {
                result[4 + (i / 8)] |= (byte)(1 << (7 - (i % 8)));
            }
        }

        return result;
    }

    private static string FormatIso8601Interval(PgInterval v)
    {
        var sb = new StringBuilder("P");
        if (v.Years != 0) sb.Append(CultureInfo.InvariantCulture, $"{v.Years}Y");
        if (v.Months != 0) sb.Append(CultureInfo.InvariantCulture, $"{v.Months}M");
        if (v.Days != 0) sb.Append(CultureInfo.InvariantCulture, $"{v.Days}D");

        if (v.Hours != 0 || v.Minutes != 0 || v.Seconds != 0 || v.Microseconds != 0)
        {
            sb.Append('T');
            if (v.Hours != 0) sb.Append(CultureInfo.InvariantCulture, $"{v.Hours}H");
            if (v.Minutes != 0) sb.Append(CultureInfo.InvariantCulture, $"{v.Minutes}M");
            if (v.Seconds != 0 || v.Microseconds != 0)
            {
                var neg = v.Seconds < 0 || v.Microseconds < 0;
                var absSec = Math.Abs((long)v.Seconds);
                var absMicros = Math.Abs((long)v.Microseconds);
                if (neg) sb.Append('-');
                sb.Append(CultureInfo.InvariantCulture, $"{absSec}");
                if (absMicros != 0)
                {
                    sb.Append(CultureInfo.InvariantCulture, $".{absMicros:D6}");
                }

                sb.Append('S');
            }
        }

        return sb.ToString();
    }

    private static double BuildFiniteDouble(ref ByteCursor cursor)
    {
        var raw = BitConverter.Int64BitsToDouble(cursor.NextInt64());
        return double.IsFinite(raw) ? raw : 0.0;
    }

    private static bool ContainsAnyWhitespace(ReadOnlySpan<char> span)
    {
        foreach (var ch in span)
        {
            if (char.IsWhiteSpace(ch))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsNonAsciiWhitespaceOrControl(string value)
    {
        foreach (var ch in value)
        {
            if (ch < 0x20 || (ch > 0x7E && char.IsWhiteSpace(ch)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasNonAscii(string value)
    {
        foreach (var ch in value)
        {
            if (ch > 0x7F)
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasInvalidPercentEncoding(string value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '%')
            {
                if (i + 2 >= value.Length ||
                    !Uri.IsHexDigit(value[i + 1]) ||
                    !Uri.IsHexDigit(value[i + 2]))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void AssertEqual<T>(T expected, T actual, string context)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new InvalidOperationException(
                $"ROUND-TRIP MISMATCH ({context}): expected={expected}, actual={actual}.");
        }
    }

    private static void AssertFloatEqual(float expected, float actual, string context)
    {
        if (float.IsNaN(expected))
        {
            if (!float.IsNaN(actual))
            {
                throw new InvalidOperationException($"ROUND-TRIP MISMATCH ({context}): expected=NaN, actual={actual}.");
            }

            return;
        }

        if (expected != actual)
        {
            throw new InvalidOperationException($"ROUND-TRIP MISMATCH ({context}): expected={expected:R}, actual={actual:R}.");
        }
    }

    private static void AssertDoubleEqual(double expected, double actual, string context)
    {
        if (double.IsNaN(expected))
        {
            if (!double.IsNaN(actual))
            {
                throw new InvalidOperationException($"ROUND-TRIP MISMATCH ({context}): expected=NaN, actual={actual}.");
            }

            return;
        }

        if (expected != actual)
        {
            throw new InvalidOperationException($"ROUND-TRIP MISMATCH ({context}): expected={expected:R}, actual={actual:R}.");
        }
    }

    private static void AssertBytesEqual(byte[] expected, byte[] actual, string context)
    {
        if (!expected.AsSpan().SequenceEqual(actual))
        {
            throw new InvalidOperationException(
                $"ROUND-TRIP MISMATCH ({context}): expectedLen={expected.Length}, actualLen={actual.Length}.");
        }
    }

    private static void AssertBitArrayEqual(BitArray expected, BitArray actual, string context)
    {
        if (expected.Length != actual.Length)
        {
            throw new InvalidOperationException(
                $"ROUND-TRIP MISMATCH ({context}): expectedLen={expected.Length}, actualLen={actual.Length}.");
        }

        for (var i = 0; i < expected.Length; i++)
        {
            if (expected[i] != actual[i])
            {
                throw new InvalidOperationException(
                    $"ROUND-TRIP MISMATCH ({context}): bit[{i}] expected={expected[i]}, actual={actual[i]}.");
            }
        }
    }

    private static void AssertArrayEqual<T>(T[] expected, T[] actual, string context)
    {
        if (expected.Length != actual.Length)
        {
            throw new InvalidOperationException(
                $"ARRAY ROUND-TRIP LENGTH MISMATCH ({context}): expected={expected.Length}, actual={actual.Length}.");
        }

        for (var i = 0; i < expected.Length; i++)
        {
            if (!EqualityComparer<T>.Default.Equals(expected[i], actual[i]))
            {
                throw new InvalidOperationException(
                    $"ARRAY ROUND-TRIP ELEMENT MISMATCH ({context}[{i}]): expected={expected[i]}, actual={actual[i]}.");
            }
        }
    }

    private static void AssertFloatArrayEqual(float?[] expected, float?[] actual, string context)
    {
        if (expected.Length != actual.Length)
        {
            throw new InvalidOperationException(
                $"ARRAY ROUND-TRIP LENGTH MISMATCH ({context}): expected={expected.Length}, actual={actual.Length}.");
        }

        for (var i = 0; i < expected.Length; i++)
        {
            if (expected[i] is null != actual[i] is null)
            {
                throw new InvalidOperationException($"ARRAY ROUND-TRIP NULL MISMATCH ({context}[{i}]).");
            }

            if (expected[i] is { } e && actual[i] is { } a)
            {
                AssertFloatEqual(e, a, $"{context}[{i}]");
            }
        }
    }

    private static void AssertDoubleArrayEqual(double?[] expected, double?[] actual, string context)
    {
        if (expected.Length != actual.Length)
        {
            throw new InvalidOperationException(
                $"ARRAY ROUND-TRIP LENGTH MISMATCH ({context}): expected={expected.Length}, actual={actual.Length}.");
        }

        for (var i = 0; i < expected.Length; i++)
        {
            if (expected[i] is null != actual[i] is null)
            {
                throw new InvalidOperationException($"ARRAY ROUND-TRIP NULL MISMATCH ({context}[{i}]).");
            }

            if (expected[i] is { } e && actual[i] is { } a)
            {
                AssertDoubleEqual(e, a, $"{context}[{i}]");
            }
        }
    }

    private static void AssertBytesArrayEqual(byte[]?[] expected, byte[]?[] actual, string context)
    {
        if (expected.Length != actual.Length)
        {
            throw new InvalidOperationException(
                $"ARRAY ROUND-TRIP LENGTH MISMATCH ({context}): expected={expected.Length}, actual={actual.Length}.");
        }

        for (var i = 0; i < expected.Length; i++)
        {
            if (expected[i] is null != actual[i] is null)
            {
                throw new InvalidOperationException($"ARRAY ROUND-TRIP NULL MISMATCH ({context}[{i}]).");
            }

            if (expected[i] is { } e && actual[i] is { } a)
            {
                AssertBytesEqual(e, a, $"{context}[{i}]");
            }
        }
    }

    private ref struct ByteCursor(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> _data = data;
        private int _pos;

        public readonly ReadOnlySpan<byte> RemainingSpan =>
            _pos < _data.Length ? _data[_pos..] : ReadOnlySpan<byte>.Empty;

        public byte NextByte() =>
            _pos < _data.Length ? _data[_pos++] : (byte)0;

        public ushort NextUInt16()
        {
            if (_pos + 2 <= _data.Length)
            {
                var v = BinaryPrimitives.ReadUInt16BigEndian(_data[_pos..]);
                _pos += 2;
                return v;
            }

            return (ushort)((NextByte() << 8) | NextByte());
        }

        public short NextInt16() => unchecked((short)NextUInt16());

        public uint NextUInt32()
        {
            if (_pos + 4 <= _data.Length)
            {
                var v = BinaryPrimitives.ReadUInt32BigEndian(_data[_pos..]);
                _pos += 4;
                return v;
            }

            return ((uint)NextUInt16() << 16) | NextUInt16();
        }

        public int NextInt32() => unchecked((int)NextUInt32());

        public ulong NextUInt64()
        {
            if (_pos + 8 <= _data.Length)
            {
                var v = BinaryPrimitives.ReadUInt64BigEndian(_data[_pos..]);
                _pos += 8;
                return v;
            }

            return ((ulong)NextUInt32() << 32) | NextUInt32();
        }

        public long NextInt64() => unchecked((long)NextUInt64());

        public Guid NextGuid()
        {
            Span<byte> b = stackalloc byte[16];
            for (var i = 0; i < 16; i++)
            {
                b[i] = NextByte();
            }

            return new Guid(b);
        }
    }
}
