using System.Text;
using System.Text.Json;
using Apex.PgClient.Internal;
using Apex.SqlClient;

namespace Apex.PgClient.Fuzz.Targets;

internal static class ArrayParserTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        var text = Encoding.UTF8.GetString(data);

        // 1. Comma-delimited array literal + FormatParameter round-trip invariant
        try
        {
            var parsed = PgArrayParser.Parse(text, ',');
            var formatted = PgTextCodec.FormatParameter(SqlValue.From(parsed));
            var reparsed = PgArrayParser.Parse(formatted, ',');
            if (reparsed.Length != parsed.Length)
            {
                throw new InvalidOperationException(
                    $"Array round-trip length mismatch: {parsed.Length} -> {reparsed.Length} for '{formatted}'");
            }

            for (var i = 0; i < parsed.Length; i++)
            {
                if (!string.Equals(parsed[i], reparsed[i], StringComparison.Ordinal))
                {
                    throw new InvalidOperationException(
                        $"Array round-trip element {i} mismatch: '{parsed[i]}' vs '{reparsed[i]}'");
                }
            }
        }
        catch (FormatException)
        {
        }
        catch (NotSupportedException)
        {
        }

        // 2. Semicolon-delimited (box[] style) array literal
        try
        {
            _ = PgArrayParser.Parse(text, ';');
        }
        catch (FormatException)
        {
        }
        catch (NotSupportedException)
        {
        }

        // 3. Typed array decoding via PgTextCodec using byte 0 to select array OID
        if (data.Length >= 2)
        {
            var arrayOid = FuzzHelpers.AllArrayOids[data[0] % FuzzHelpers.AllArrayOids.Length];
            var payload = data[1..].ToArray();
            try
            {
                _ = PgTextCodec.Decode(arrayOid, payload);
            }
            catch (FormatException)
            {
            }
            catch (NotSupportedException)
            {
            }
            catch (InvalidDataException)
            {
            }
            catch (JsonException)
            {
            }
        }
    }
}
