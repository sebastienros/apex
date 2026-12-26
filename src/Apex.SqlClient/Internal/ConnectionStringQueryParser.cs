namespace Apex.SqlClient.Internal;

internal static class ConnectionStringQueryParser
{
    internal static IReadOnlyDictionary<string, string> Parse(string query)
    {
        OrderedDictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase);
        foreach (var part in query.TrimStart('?').Split(
                   '&',
                   StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = part.IndexOf('=');
            var key = separator < 0 ? part : part[..separator];
            var value = separator < 0 ? string.Empty : part[(separator + 1)..];
            var decodedKey = Decode(key);
            _ = values.Remove(decodedKey);
            values.Add(decodedKey, Decode(value));
        }

        return values;
    }

    private static string Decode(string value) =>
      ConnectionUriParser.UnescapeDataString(value, plusAsSpace: true);
}
