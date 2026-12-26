using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Internal;

internal static class MsSqlConnectionStringParser
{
    internal static IReadOnlyDictionary<string, string> Parse(string connectionString)
    {
        var entries = ParseEntries(connectionString);
        Dictionary<string, string> values = new(entries.Count, StringComparer.OrdinalIgnoreCase);
        foreach ((var key, var value) in entries)
        {
            values[key] = value;
        }

        return values;
    }

    internal static List<KeyValuePair<string, string>> ParseEntries(string connectionString)
    {
        List<KeyValuePair<string, string>> entries = [];
        var position = 0;
        while (position < connectionString.Length)
        {
            SkipWhitespaceAndSeparators(connectionString, ref position);
            if (position == connectionString.Length)
            {
                break;
            }

            var separator = connectionString.AsSpan(position).IndexOfAny('=', ';');
            if (separator < 0 || connectionString[position + separator] != '=')
            {
                throw new FormatException("SQL Server connection options must use key=value syntax.");
            }

            var equals = position + separator;

            var key = connectionString[position..equals].Trim();
            if (key.Length == 0)
            {
                throw new FormatException("SQL Server connection option name cannot be empty.");
            }

            position = equals + 1;
            var value = ReadValue(connectionString, ref position);
            entries.Add(new KeyValuePair<string, string>(key, value));
        }

        return entries;
    }

    internal static IReadOnlyDictionary<string, string> ParseQuery(string query) =>
      ConnectionStringQueryParser.Parse(query);

    internal static List<KeyValuePair<string, string>> ParseQueryEntries(string query)
    {
        List<KeyValuePair<string, string>> entries = [];
        foreach (var part in query.TrimStart('?').Split(
                   '&',
                   StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = part.IndexOf('=');
            var key = separator < 0 ? part : part[..separator];
            var value = separator < 0 ? string.Empty : part[(separator + 1)..];
            entries.Add(new KeyValuePair<string, string>(
                ConnectionUriParser.UnescapeDataString(key, plusAsSpace: true),
                ConnectionUriParser.UnescapeDataString(value, plusAsSpace: true)));
        }

        return entries;
    }

    private static string ReadValue(string text, ref int position)
    {
        while (position < text.Length && char.IsWhiteSpace(text[position]))
        {
            position++;
        }

        if (position == text.Length)
        {
            return string.Empty;
        }

        var quote = text[position];
        if (quote is '\'' or '"' or '{')
        {
            position++;
            var terminator = quote == '{' ? '}' : quote;
            System.Text.StringBuilder value = new();
            while (position < text.Length)
            {
                var current = text[position++];
                if (current == terminator)
                {
                    if (position < text.Length && text[position] == terminator)
                    {
                        value.Append(terminator);
                        position++;
                        continue;
                    }

                    while (position < text.Length && char.IsWhiteSpace(text[position]))
                    {
                        position++;
                    }

                    if (position < text.Length && text[position] != ';')
                    {
                        throw new FormatException("Unexpected characters after quoted SQL Server option.");
                    }

                    return value.ToString();
                }

                value.Append(current);
            }

            throw new FormatException("Unterminated quoted SQL Server connection option.");
        }

        var end = text.IndexOf(';', position);
        if (end < 0)
        {
            end = text.Length;
        }

        var result = text[position..end].Trim();
        position = end;
        return result;
    }

    private static void SkipWhitespaceAndSeparators(string text, ref int position)
    {
        while (position < text.Length &&
               (char.IsWhiteSpace(text[position]) || text[position] == ';'))
        {
            position++;
        }
    }
}
