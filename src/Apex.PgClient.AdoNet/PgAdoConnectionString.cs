using System.Text;

namespace Apex.PgClient;

/// <summary>
/// Accepts ADO.NET-style <c>Key=Value;</c> connection strings in addition to the libpq keyword
/// strings and URIs understood by <see cref="PgConnectOptions.Parse(string)"/>.
/// </summary>
/// <remarks>
/// The native parser keeps libpq semantics (whitespace-separated, <c>;</c> is an ordinary value
/// character). Only this adapter translates ADO.NET syntax, by re-emitting it as an equivalent
/// libpq keyword string, so the native driver's parsing is unaffected by ADO.NET conventions.
/// </remarks>
internal static class PgAdoConnectionString
{
    internal static PgConnectOptions Parse(string connectionString) =>
        string.IsNullOrWhiteSpace(connectionString)
            ? new PgConnectOptions()
            : PgConnectOptions.Parse(ToNative(connectionString));

    internal static string ToNative(string connectionString)
    {
        if (IsUri(connectionString) || !IsAdoStyle(connectionString))
        {
            return connectionString;
        }

        StringBuilder result = new(connectionString.Length + 16);
        var input = connectionString.AsSpan();
        var position = 0;
        while (position < input.Length)
        {
            SkipSeparators(input, ref position);
            if (position == input.Length)
            {
                break;
            }

            var keyStart = position;
            while (position < input.Length && input[position] is not ('=' or ';'))
            {
                position++;
            }

            var key = input[keyStart..position].Trim();
            if (key.IsEmpty)
            {
                throw new FormatException("PostgreSQL connection-string key is empty.");
            }

            if (position == input.Length || input[position] != '=')
            {
                throw new FormatException("PostgreSQL connection-string key has no value.");
            }

            position++;
            SkipWhitespace(input, ref position);
            var value = position < input.Length && input[position] is '\'' or '"'
                ? ParseQuoted(input, ref position)
                : ParseUnquoted(input, ref position);

            if (result.Length > 0)
            {
                result.Append(' ');
            }

            result.Append(key).Append("='");
            foreach (var current in value)
            {
                if (current is '\\' or '\'')
                {
                    result.Append('\\');
                }

                result.Append(current);
            }

            result.Append('\'');
        }

        return result.ToString();
    }

    private static bool IsUri(string connectionString) =>
        connectionString.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase) ||
        connectionString.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase);

    private static bool IsAdoStyle(string connectionString)
    {
        var input = connectionString.AsSpan();
        var state = StyleScanState.ExpectKey;
        var sawDoubleQuotedValue = false;
        for (var i = 0; i < input.Length; i++)
        {
            var current = input[i];
            switch (state)
            {
                case StyleScanState.ExpectKey:
                    if (char.IsWhiteSpace(current))
                    {
                        break;
                    }

                    if (current == ';')
                    {
                        return true;
                    }

                    state = current == '=' ? StyleScanState.ExpectValue : StyleScanState.InKey;
                    break;

                case StyleScanState.InKey:
                    if (current == ';')
                    {
                        return true;
                    }

                    if (current == '=')
                    {
                        state = StyleScanState.ExpectValue;
                    }

                    break;

                case StyleScanState.ExpectValue:
                    if (char.IsWhiteSpace(current))
                    {
                        break;
                    }

                    if (current == ';')
                    {
                        return true;
                    }

                    if (current == '\'')
                    {
                        state = StyleScanState.InSingleQuote;
                    }
                    else if (current == '"')
                    {
                        sawDoubleQuotedValue = true;
                        state = StyleScanState.InDoubleQuote;
                    }
                    else
                    {
                        state = StyleScanState.InUnquotedValue;
                        if (current == '\\' && i + 1 < input.Length && (input[i + 1] == '\\' || char.IsWhiteSpace(input[i + 1])))
                        {
                            i++;
                        }
                    }

                    break;

                case StyleScanState.InUnquotedValue:
                    if (current == ';')
                    {
                        return true;
                    }

                    if (current == '\\' && i + 1 < input.Length && (input[i + 1] == '\\' || char.IsWhiteSpace(input[i + 1])))
                    {
                        i++;
                    }
                    else if (char.IsWhiteSpace(current))
                    {
                        state = StyleScanState.ExpectKey;
                    }

                    break;

                case StyleScanState.InSingleQuote:
                    if (current == '\\' && i + 1 < input.Length)
                    {
                        var next = input[i + 1];
                        if (next == '\\')
                        {
                            i++;
                        }
                        else if (next == '\'' && !ClosesSingleQuotedAdoValueBeforeSemicolon(input, i + 1))
                        {
                            i++;
                        }
                    }
                    else if (current == '\'')
                    {
                        if (i + 1 < input.Length && input[i + 1] == '\'')
                        {
                            i++;
                        }
                        else
                        {
                            state = StyleScanState.ExpectKey;
                        }
                    }

                    break;

                case StyleScanState.InDoubleQuote:
                    if (current == '"')
                    {
                        if (i + 1 < input.Length && input[i + 1] == '"')
                        {
                            i++;
                        }
                        else
                        {
                            state = StyleScanState.ExpectKey;
                        }
                    }

                    break;
            }
        }

        return sawDoubleQuotedValue;
    }

    // Distinguishes an ADO.NET single-quoted value ending in a literal backslash followed by ';'
    // (e.g. Password='\';Host=db) from a libpq escaped quote followed by a literal ';' inside the
    // same quoted value (e.g. password='a\';b' dbname=app).
    private static bool ClosesSingleQuotedAdoValueBeforeSemicolon(ReadOnlySpan<char> input, int quoteIndex)
    {
        var j = quoteIndex + 1;
        while (j < input.Length && char.IsWhiteSpace(input[j]))
        {
            j++;
        }

        if (j >= input.Length || input[j] != ';')
        {
            return false;
        }

        // If the remainder after ';' has no closing quote before '=' (or no quote at all),
        // treat quoteIndex as the ADO.NET closing quote rather than a libpq \' escape.
        for (var k = j + 1; k < input.Length; k++)
        {
            if (input[k] == '\'')
            {
                return false;
            }

            if (input[k] == '=')
            {
                return true;
            }
        }

        return true;
    }

    private enum StyleScanState : byte
    {
        ExpectKey,
        InKey,
        ExpectValue,
        InUnquotedValue,
        InSingleQuote,
        InDoubleQuote,
    }

    // ADO.NET quoting: the value is wrapped in ' or ", and the quote character is doubled to
    // include it literally. Backslashes have no special meaning.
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
                    throw new FormatException("PostgreSQL connection-string quoted value is followed by unexpected text.");
                }

                return value.ToString();
            }

            value.Append(current);
        }

        throw new FormatException("PostgreSQL connection-string quoted value is unterminated.");
    }

    private static string ParseUnquoted(ReadOnlySpan<char> input, ref int position)
    {
        var start = position;
        while (position < input.Length && input[position] != ';')
        {
            position++;
        }

        return input[start..position].Trim().ToString();
    }

    private static void SkipSeparators(ReadOnlySpan<char> input, ref int position)
    {
        while (position < input.Length && (input[position] == ';' || char.IsWhiteSpace(input[position])))
        {
            position++;
        }
    }

    private static void SkipWhitespace(ReadOnlySpan<char> input, ref int position)
    {
        while (position < input.Length && char.IsWhiteSpace(input[position]))
        {
            position++;
        }
    }
}
