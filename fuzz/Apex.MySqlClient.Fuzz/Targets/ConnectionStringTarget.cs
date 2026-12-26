using System.Text;
using Apex.MySqlClient.Internal;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Fuzzes <see cref="MySqlConnectOptions.Parse"/>, <see cref="MySqlConnectionStringParser"/>,
/// <see cref="ConnectionUriParser"/>, <see cref="MySqlDbConnection"/> connection-string handling,
/// and enforces password redaction invariants across <c>ToString()</c> and all thrown exceptions.
/// </summary>
internal static class ConnectionStringTarget
{
    private const string SecretSentinel = "APEX_SECRET_PWD_9f3a7b2c";

    internal static void Run(ReadOnlySpan<byte> data)
    {
        var raw = Encoding.UTF8.GetString(data);

        // 1. Direct parse via MySqlConnectOptions.Parse
        ParseAndCheck(raw, checkSentinel: false);

        // 2. Direct ADO.NET MySqlDbConnection constructor & ConnectionString setter
        ExerciseAdoNetConnectionString(raw);

        // 3. Direct internal parsers
        try
        {
            _ = MySqlConnectionStringParser.ParseKeywords(raw);
        }
        catch (FormatException)
        {
        }

        _ = MySqlConnectionStringParser.ParseQuery(raw);

        if (ConnectionUriParser.TryParse(raw, out var uri))
        {
            _ = ConnectionUriParser.UnescapeDataString(uri.Path);
            _ = ConnectionUriParser.UnescapeDataString(uri.UserInfo);
            _ = ConnectionUriParser.UnescapeDataString(uri.Query, plusAsSpace: true);
        }

        // 4. Security invariants: secret password must NEVER appear in ToString() or any exception
        if (raw.Contains(SecretSentinel, StringComparison.Ordinal))
        {
            return;
        }

        ParseAndCheck($"Server=localhost;Password={SecretSentinel};{raw}", checkSentinel: true);
        ParseAndCheck($"Server=localhost;Pwd='{SecretSentinel}';{raw}", checkSentinel: true);
        ParseAndCheck($"Server=localhost;Password=\"{SecretSentinel}\";{raw}", checkSentinel: true);
        ParseAndCheck($"mysql://user:{SecretSentinel}@localhost:3306/app?{raw}", checkSentinel: true);
        ParseAndCheck($"mariadb://user:{SecretSentinel}@{raw}", checkSentinel: true);

        // Simulate unquoted semicolon inside a password splitting the secret into a trailing fragment.
        var noEquals = raw.Replace("=", string.Empty, StringComparison.Ordinal);
        ParseAndCheck($"Server=localhost;Password={noEquals};{SecretSentinel}", checkSentinel: true);
    }

    private static void ParseAndCheck(string input, bool checkSentinel)
    {
        try
        {
            var options = MySqlConnectOptions.Parse(input);
            var rendered = options.ToString();
            if (checkSentinel && rendered.Contains(SecretSentinel, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"Secret password sentinel leaked into MySqlConnectOptions.ToString(): {rendered}");
            }
        }
        catch (Exception ex) when (IsExpectedParseException(ex))
        {
            if (checkSentinel && ex.Message.Contains(SecretSentinel, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"Secret password sentinel leaked into {ex.GetType().Name}.Message: {ex.Message}",
                    ex);
            }
        }
    }

    private static void ExerciseAdoNetConnectionString(string raw)
    {
        try
        {
            using var conn = new MySqlDbConnection(raw);
            _ = conn.Database;
            _ = conn.DataSource;
            _ = conn.ConnectionTimeout;
            _ = conn.ConnectionString;
        }
        catch (Exception ex) when (IsExpectedParseException(ex))
        {
        }

        try
        {
            using var conn = new MySqlDbConnection();
            conn.ConnectionString = raw;
            _ = conn.Database;
            _ = conn.DataSource;
        }
        catch (Exception ex) when (IsExpectedParseException(ex))
        {
        }
    }

    private static bool IsExpectedParseException(Exception ex) =>
        ex is FormatException || ex.GetType() == typeof(ArgumentException);
}
