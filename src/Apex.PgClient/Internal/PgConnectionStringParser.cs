namespace Apex.PgClient.Internal;

internal static class PgConnectionStringParser
{
    public static IReadOnlyDictionary<string, string> ParseKeywords(string connectionString)
    {
        OrderedDictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase);
        var input = connectionString.AsSpan();
        var position = 0;
        while (position < input.Length)
        {
            SkipWhitespace(input, ref position);
            if (position == input.Length)
            {
                break;
            }

            var keyStart = position;
            while (position < input.Length && input[position] != '=' && !char.IsWhiteSpace(input[position]))
            {
                position++;
            }

            if (position == keyStart)
            {
                throw new FormatException("PostgreSQL connection-string key is empty.");
            }

            var key = input[keyStart..position].ToString();
            SkipWhitespace(input, ref position);
            if (position == input.Length || input[position++] != '=')
            {
                throw new FormatException("PostgreSQL connection-string key has no value.");
            }

            SkipWhitespace(input, ref position);
            var value = position < input.Length && input[position] == '\''
              ? ParseQuoted(input, ref position)
              : ParseUnquoted(input, ref position);
            // Move repeated keys to the end so mixed aliases (e.g. user=a username=b user=c)
            // preserve strict last-writer-wins order when applied.
            _ = values.Remove(key);
            values.Add(key, value);
        }

        return values;
    }

    private static string ParseQuoted(ReadOnlySpan<char> input, ref int position)
    {
        position++;
        System.Text.StringBuilder value = new();
        while (position < input.Length)
        {
            var current = input[position++];
            if (current == '\'')
            {
                return value.ToString();
            }

            if (current == '\\')
            {
                if (position == input.Length)
                {
                    throw new FormatException("PostgreSQL quoted connection-string value has a trailing escape.");
                }

                current = input[position++];
            }

            value.Append(current);
        }

        throw new FormatException("PostgreSQL quoted connection-string value is unterminated.");
    }

    private static string ParseUnquoted(ReadOnlySpan<char> input, ref int position)
    {
        System.Text.StringBuilder value = new();
        while (position < input.Length && !char.IsWhiteSpace(input[position]))
        {
            var current = input[position++];
            if (current == '\\')
            {
                if (position == input.Length)
                {
                    throw new FormatException("PostgreSQL connection-string value has a trailing escape.");
                }

                current = input[position++];
            }

            value.Append(current);
        }

        return value.ToString();
    }

    private static void SkipWhitespace(ReadOnlySpan<char> input, ref int position)
    {
        while (position < input.Length && char.IsWhiteSpace(input[position]))
        {
            position++;
        }
    }
}
