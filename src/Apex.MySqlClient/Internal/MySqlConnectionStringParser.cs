using System.Text;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient.Internal;

/// <summary>Parses the keyword and URI query forms of a MySQL connection string.</summary>
internal static class MySqlConnectionStringParser
{
    /// <summary>Parses a semicolon separated <c>key=value</c> connection string.</summary>
    internal static IReadOnlyDictionary<string, string> ParseKeywords(string connectionString)
    {
        Dictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase);
        foreach ((var key, var value) in ParseKeywordEntries(connectionString))
        {
            values[key] = value;
        }

        return values;
    }

    /// <summary>
    /// Parses a semicolon separated <c>key=value</c> connection string into ordered entries so
    /// aliased options preserve last-writer-wins precedence.
    /// </summary>
    internal static IReadOnlyList<KeyValuePair<string, string>> ParseKeywordEntries(
        string connectionString)
    {
        List<KeyValuePair<string, string>> entries = [];
        var input = connectionString.AsSpan();
        var position = 0;
        while (position < input.Length)
        {
            SkipWhitespace(input, ref position);
            while (position < input.Length && input[position] == ';')
            {
                position++;
                SkipWhitespace(input, ref position);
            }

            if (position == input.Length)
            {
                break;
            }

            var keyStart = position;
            while (position < input.Length && input[position] != '=')
            {
                position++;
            }

            if (position == input.Length)
            {
                // Do not echo the trailing text: an unquoted semicolon inside a password splits
                // the secret across entries and leaves the remainder here.
                throw new FormatException("MySQL connection-string entry is missing '='.");
            }

            var key = input[keyStart..position].Trim().ToString();
            if (key.Length == 0)
            {
                throw new FormatException("MySQL connection-string key is empty.");
            }

            position++;
            SkipWhitespace(input, ref position);
            var value = position < input.Length && input[position] is '\'' or '"'
              ? ParseQuoted(input, ref position)
              : ParseUnquoted(input, ref position);
            entries.Add(new KeyValuePair<string, string>(key, value));
        }

        return entries;
    }

    /// <summary>Parses the query component of a <c>mysql://</c> or <c>mariadb://</c> URI.</summary>
    internal static IReadOnlyDictionary<string, string> ParseQuery(string query)
      => ConnectionStringQueryParser.Parse(query);

    /// <summary>
    /// Parses the query component of a <c>mysql://</c> or <c>mariadb://</c> URI into ordered
    /// entries so aliased options preserve last-writer-wins precedence.
    /// </summary>
    internal static IReadOnlyList<KeyValuePair<string, string>> ParseQueryEntries(string query)
    {
        List<KeyValuePair<string, string>> entries = [];
        foreach (var part in query.TrimStart('?').Split(
                   '&',
                   StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = part.IndexOf('=', StringComparison.Ordinal);
            var key = separator < 0 ? part : part[..separator];
            var value = separator < 0 ? string.Empty : part[(separator + 1)..];
            entries.Add(new KeyValuePair<string, string>(
              ConnectionUriParser.UnescapeDataString(key, plusAsSpace: true),
              ConnectionUriParser.UnescapeDataString(value, plusAsSpace: true)));
        }

        return entries;
    }

    private static string ParseQuoted(ReadOnlySpan<char> input, ref int position)
    {
        var quote = input[position++];
        StringBuilder value = new();
        while (position < input.Length)
        {
            var current = input[position++];
            if (current == quote)
            {
                if (position < input.Length && input[position] == quote)
                {
                    position++;
                    value.Append(quote);
                    continue;
                }

                SkipWhitespace(input, ref position);
                if (position < input.Length && input[position] != ';')
                {
                    throw new FormatException(
                      "MySQL quoted connection-string value must be followed by a semicolon.");
                }

                if (position < input.Length)
                {
                    position++;
                }

                return value.ToString();
            }

            value.Append(current);
        }

        throw new FormatException("MySQL quoted connection-string value is unterminated.");
    }

    private static string ParseUnquoted(ReadOnlySpan<char> input, ref int position)
    {
        var start = position;
        while (position < input.Length && input[position] != ';')
        {
            position++;
        }

        var value = input[start..position];
        if (position < input.Length)
        {
            position++;
        }

        return value.TrimEnd().ToString();
    }

    private static void SkipWhitespace(ReadOnlySpan<char> input, ref int position)
    {
        while (position < input.Length && char.IsWhiteSpace(input[position]))
        {
            position++;
        }
    }

}
