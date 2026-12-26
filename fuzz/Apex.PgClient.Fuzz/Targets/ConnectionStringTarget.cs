using System.Text;
using Apex.PgClient.Internal;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class ConnectionStringTarget
{
    private const string SentinelSecret = "SENTINEL_PG_SECRET_9f8e7d6c5b4a";

    public static void Run(ReadOnlySpan<byte> data)
    {
        var input = Encoding.UTF8.GetString(data);

        // 1. Direct PgConnectOptions.Parse
        try
        {
            var options = PgConnectOptions.Parse(input);
            _ = options.ToString();
        }
        catch (FormatException)
        {
        }
        catch (ArgumentException ex) when (ex.GetType() == typeof(ArgumentException))
        {
        }

        // 2. Direct PgConnectionStringParser.ParseKeywords
        try
        {
            _ = PgConnectionStringParser.ParseKeywords(input);
        }
        catch (FormatException)
        {
        }

        // 3. ADO.NET PgAdoConnectionString.ToNative & Parse & PgDbConnection
        try
        {
            _ = PgAdoConnectionString.ToNative(input);
            var adoOptions = PgAdoConnectionString.Parse(input);
            _ = adoOptions.ToString();
            using var dbConn = new PgDbConnection(input);
            _ = dbConn.Database;
            _ = dbConn.DataSource;
        }
        catch (FormatException)
        {
        }
        catch (ArgumentException ex) when (ex.GetType() == typeof(ArgumentException))
        {
        }

        // 4. Shared Apex.SqlClient URI & query parsers (must never throw)
        if (ConnectionUriParser.TryParse(input, out var uri))
        {
            _ = ConnectionUriParser.UnescapeDataString(uri.Path.AsSpan());
            _ = ConnectionUriParser.UnescapeDataString(uri.UserInfo.AsSpan());
            _ = ConnectionStringQueryParser.Parse(uri.Query);
        }

        _ = ConnectionUriParser.UnescapeDataString(input.AsSpan(), plusAsSpace: false);
        _ = ConnectionUriParser.UnescapeDataString(input.AsSpan(), plusAsSpace: true);
        _ = ConnectionStringQueryParser.Parse(input);

        // 5. Security invariants: injected sentinel password must NEVER leak in ToString() or exception messages.
        if (!input.Contains(SentinelSecret, StringComparison.Ordinal))
        {
            CheckSentinelParse($"host=localhost password={SentinelSecret} {input}", useAdo: false);
            CheckSentinelParse($"postgresql://appuser:{SentinelSecret}@localhost:5432/appdb?{input}", useAdo: false);
            CheckSentinelParse($"Host=localhost;Password={SentinelSecret};{input}", useAdo: true);

            // Unknown/misspelled/libpq key with sentinel secret as its value must never reveal the value.
            var safeKey = SanitizeKey(input);
            if (safeKey.Length > 0 && !IsKnownNonSecretDriverKey(safeKey))
            {
                CheckSentinelParse($"host=localhost {safeKey}={SentinelSecret}", useAdo: false);
            }

            // Proxy options ToString() must redact password.
            var proxy = new PgProxyOptions
            {
                Type = PgProxyType.HttpConnect,
                Host = "proxy.local",
                Port = 3128,
                Username = "u",
                Password = SentinelSecret,
            };
            var withProxy = new PgConnectOptions
            {
                Host = "db.local",
                Password = SentinelSecret,
                Proxy = proxy,
            };
            AssertNoLeak(proxy.ToString(), "PgProxyOptions.ToString()");
            AssertNoLeak(withProxy.ToString(), "PgConnectOptions(with Proxy).ToString()");
        }
    }

    private static void CheckSentinelParse(string connectionString, bool useAdo)
    {
        try
        {
            var options = useAdo
                ? PgAdoConnectionString.Parse(connectionString)
                : PgConnectOptions.Parse(connectionString);
            AssertNoLeak(options.ToString(), useAdo ? "PgAdoConnectionString.Parse().ToString()" : "PgConnectOptions.Parse().ToString()");
        }
        catch (FormatException ex)
        {
            AssertNoLeak(ex.Message, "FormatException.Message");
        }
        catch (ArgumentException ex) when (ex.GetType() == typeof(ArgumentException))
        {
            AssertNoLeak(ex.Message, "ArgumentException.Message");
        }
    }

    private static void AssertNoLeak(string text, string context)
    {
        if (text.Contains(SentinelSecret, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"SECURITY INVARIANT VIOLATION: secret password leaked via {context}: {text}");
        }
    }

    private static string SanitizeKey(string input)
    {
        var sb = new StringBuilder(Math.Min(input.Length, 64));
        for (var i = 0; i < input.Length && sb.Length < 64; i++)
        {
            var c = input[i];
            if (!char.IsWhiteSpace(c) && c is not ('=' or '\'' or '"' or '\\' or ';' or '&' or '?' or '#'))
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    private static bool IsKnownNonSecretDriverKey(string key) =>
        key.ToLowerInvariant() is
            "host" or "port" or "user" or "username" or "password" or "database" or "dbname" or
            "sslmode" or "sslnegotiation" or "channel_binding" or "channelbinding" or
            "pipelininglimit" or "useexperimentallowleveltls" or "cachepreparedstatements";
}
