using System.Text;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class ConnectionStringTarget
{
    private const string SentinelSecret = "APEX_FUZZ_SECRET_9f8e7d6c5b4a";

    internal static void Run(ReadOnlySpan<byte> data)
    {
        var text = Encoding.UTF8.GetString(data);

        // 1. Direct MsSqlConnectOptions.Parse + ADO.NET MsSqlDbConnection + ValidateOptions + Login7
        MsSqlConnectOptions? parsed = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            try
            {
                _ = MsSqlConnectOptions.Parse(text);
            }
            catch (ArgumentException)
            {
            }

            using var emptyConn = new MsSqlDbConnection(text);
            emptyConn.ConnectionString = text;
        }
        else
        {
            try
            {
                parsed = MsSqlConnectOptions.Parse(text);
            }
            catch (FormatException)
            {
            }

            if (parsed is not null)
            {
                _ = parsed.ToString();

                using var dbConn = new MsSqlDbConnection(text);
                dbConn.ConnectionString = text;
                _ = dbConn.Database;
                _ = dbConn.DataSource;
                _ = dbConn.ConnectionTimeout;

                using var factoryConn = MsSqlDbProviderFactory.Instance.CreateConnection();
                factoryConn!.ConnectionString = text;

                var validOptions = false;
                try
                {
                    MsSqlConnection.ValidateOptions(parsed);
                    validOptions = true;
                }
                catch (ArgumentException)
                {
                }

                if (validOptions)
                {
                    try
                    {
                        _ = TdsLogin7.Encode(parsed);
                    }
                    catch (ArgumentOutOfRangeException)
                    {
                    }
                }
            }
            else
            {
                try
                {
                    using var invalidConn = new MsSqlDbConnection(text);
                }
                catch (FormatException)
                {
                }
            }
        }

        // 2. Direct internal parsers
        try
        {
            _ = MsSqlConnectionStringParser.Parse(text);
        }
        catch (FormatException)
        {
        }

        _ = MsSqlConnectionStringParser.ParseQuery(text);
        if (ConnectionUriParser.TryParse(text, out var uri))
        {
            _ = ConnectionUriParser.UnescapeDataString(uri.Path);
            _ = ConnectionUriParser.UnescapeDataString(uri.UserInfo);
            _ = ConnectionUriParser.UnescapeDataString(uri.Query, plusAsSpace: true);
        }

        // 3. Security invariant: sentinel password must NEVER leak in ToString() or exception messages
        if (!text.Contains(SentinelSecret, StringComparison.Ordinal))
        {
            if (parsed is not null)
            {
                var withSecret = parsed with { Password = SentinelSecret };
                AssertNoSecretLeak(withSecret.ToString(), "MsSqlConnectOptions.ToString()");
            }

            CheckParseSecretIsolation($"Server=localhost;Password={SentinelSecret};{text}", "KV-prefix");
            CheckParseSecretIsolation($"Server=localhost;Password='{SentinelSecret}'{text}", "KV-quoted-trailer");
            CheckParseSecretIsolation($"sqlserver://sa:{SentinelSecret}@{text}", "URI-userinfo");

            var fedAuth = new TdsFedAuthLogin(SentinelSecret, true, ReadOnlyMemory<byte>.Empty);
            AssertNoSecretLeak(fedAuth.ToString(), "TdsFedAuthLogin.ToString()");
        }
    }

    private static void CheckParseSecretIsolation(string input, string context)
    {
        try
        {
            var options = MsSqlConnectOptions.Parse(input);
            AssertNoSecretLeak(options.ToString(), $"{context}:ToString");
        }
        catch (FormatException ex)
        {
            AssertNoSecretLeak(ex.Message, $"{context}:FormatException.Message");
        }
        catch (ArgumentException ex)
        {
            AssertNoSecretLeak(ex.Message, $"{context}:ArgumentException.Message");
        }
    }

    private static void AssertNoSecretLeak(string text, string context)
    {
        if (text.Contains(SentinelSecret, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"SECURITY VIOLATION: Sentinel password leaked via {context}: '{text}'.");
        }
    }
}
