using System.IO.Hashing;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Apex.SqlClient.Internal;

internal sealed class SqlColumnOrdinalMap
{
    internal static readonly SqlColumnOrdinalMap Empty = new(Array.Empty<SqlColumn>());

    private readonly Dictionary<string, int> _ordinals;
    private readonly string?[] _names;

    internal SqlColumnOrdinalMap(SqlColumn[] columns)
    {
        _ordinals = new Dictionary<string, int>(columns.Length, StringComparer.Ordinal);
        _names = columns.Length == 0 ? [] : new string?[columns.Length];
        for (var i = 0; i < columns.Length; i++)
        {
            var name = columns[i].Name;
            _names[i] = name;
            if (name is not null)
            {
                _ordinals.TryAdd(name, i);
            }
        }
    }

    internal SqlColumnOrdinalMap(IReadOnlyList<SqlColumn> columns)
    {
        var count = columns.Count;
        _ordinals = new Dictionary<string, int>(count, StringComparer.Ordinal);
        _names = count == 0 ? [] : new string?[count];
        for (var i = 0; i < count; i++)
        {
            var name = columns[i].Name;
            _names[i] = name;
            if (name is not null)
            {
                _ordinals.TryAdd(name, i);
            }
        }
    }

    internal bool Matches(SqlColumn[] columns)
    {
        var names = _names;
        if (names.Length != columns.Length)
        {
            return false;
        }

        for (var i = 0; i < names.Length; i++)
        {
            if (!string.Equals(names[i], columns[i].Name, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    internal bool Matches(IReadOnlyList<SqlColumn> columns)
    {
        if (columns is SqlColumn[] array)
        {
            return Matches(array);
        }

        if (_names.Length != columns.Count)
        {
            return false;
        }

        for (var i = 0; i < _names.Length; i++)
        {
            if (!string.Equals(_names[i], columns[i].Name, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool TryGetValue(string? name, out int ordinal)
    {
        if (name is null)
        {
            ordinal = 0;
            return false;
        }

        return _ordinals.TryGetValue(name, out ordinal);
    }
}

internal static class SqlColumnOrdinalMapCache
{
    private const int Capacity = 256;
    private const int IndexMask = Capacity - 1;
    private static readonly SqlColumnOrdinalMap?[] s_entries = new SqlColumnOrdinalMap[Capacity];

    internal static SqlColumnOrdinalMap GetOrAdd(SqlColumn[] columns)
    {
        if (columns.Length == 0)
        {
            return SqlColumnOrdinalMap.Empty;
        }

        var hash = GetNamesHashCode(columns);
        var index = hash & IndexMask;
        var cached = Volatile.Read(ref s_entries[index]);
        if (cached is not null && cached.Matches(columns))
        {
            return cached;
        }

        SqlColumnOrdinalMap map = new(columns);
        Volatile.Write(ref s_entries[index], map);
        return map;
    }

    internal static SqlColumnOrdinalMap GetOrAdd(IReadOnlyList<SqlColumn> columns)
    {
        if (columns is SqlColumn[] array)
        {
            return GetOrAdd(array);
        }

        if (columns.Count == 0)
        {
            return SqlColumnOrdinalMap.Empty;
        }

        var hash = GetNamesHashCode(columns);
        var index = hash & IndexMask;
        var cached = Volatile.Read(ref s_entries[index]);
        if (cached is not null && cached.Matches(columns))
        {
            return cached;
        }

        SqlColumnOrdinalMap map = new(columns);
        Volatile.Write(ref s_entries[index], map);
        return map;
    }

    private static int GetNamesHashCode(SqlColumn[] columns)
    {
        var hash = unchecked((ulong)columns.Length);
        for (var i = 0; i < columns.Length; i++)
        {
            hash = XxHash3.HashToUInt64(
              MemoryMarshal.AsBytes(columns[i].Name.AsSpan()),
              unchecked((long)hash));
        }

        return unchecked((int)(hash ^ (hash >> 32)));
    }

    private static int GetNamesHashCode(IReadOnlyList<SqlColumn> columns)
    {
        var hash = unchecked((ulong)columns.Count);
        for (var i = 0; i < columns.Count; i++)
        {
            hash = XxHash3.HashToUInt64(
              MemoryMarshal.AsBytes(columns[i].Name.AsSpan()),
              unchecked((long)hash));
        }

        return unchecked((int)(hash ^ (hash >> 32)));
    }
}
