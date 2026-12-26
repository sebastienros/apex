using System.IO.Hashing;
using System.Text;

namespace Apex.PgClient.Internal;

internal sealed class Utf8StringCache
{
    private static readonly Encoding s_utf8 = new UTF8Encoding(false, true);
    private readonly int _maximumByteLength;
    private Table? _table;

    internal Utf8StringCache(int capacity, int maximumByteLength)
    {
        if (capacity <= 0 || maximumByteLength <= 0)
        {
            return;
        }

        var normalizedCapacity = 1;
        while (normalizedCapacity < capacity)
        {
            normalizedCapacity <<= 1;
        }

        _table = new Table(normalizedCapacity);
        _maximumByteLength = maximumByteLength;
    }

    internal string GetString(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return string.Empty;
        }

        var table = Volatile.Read(ref _table);
        if (table is null || value.Length > _maximumByteLength)
        {
            return DecodeUtf8(value);
        }

        var hash = XxHash3.HashToUInt64(value);
        hash = hash == 0 ? 1 : hash;
        var index = (int)hash & (table.Entries.Length - 1);
        var entry = Volatile.Read(ref table.Entries[index]);
        if (entry is not null &&
            entry.Hash == hash &&
            entry.Utf8 is not null &&
            entry.Utf8.AsSpan().SequenceEqual(value))
        {
            return entry.Value!;
        }

        var decoded = DecodeUtf8(value);
        if (unchecked((ulong)Volatile.Read(ref table.CandidateHashes[index])) == hash)
        {
            Volatile.Write(ref table.Entries[index], new Entry(hash, value.ToArray(), decoded));
            Volatile.Write(ref table.CandidateHashes[index], 0);
        }
        else
        {
            Volatile.Write(ref table.CandidateHashes[index], unchecked((long)hash));
        }

        return decoded;
    }

    private static string DecodeUtf8(ReadOnlySpan<byte> value)
    {
        try
        {
            return s_utf8.GetString(value);
        }
        catch (DecoderFallbackException ex)
        {
            throw new InvalidDataException("PostgreSQL string value contains invalid UTF-8 bytes.", ex);
        }
    }

    internal void Disable() => Volatile.Write(ref _table, null);

    private sealed record Entry(ulong Hash, byte[] Utf8, string Value);

    private sealed class Table(int capacity)
    {
        internal Entry?[] Entries { get; } = new Entry?[capacity];

        internal long[] CandidateHashes { get; } = new long[capacity];
    }
}

internal sealed class Utf8BytesCache
{
    private readonly int _maximumByteLength;
    private Table? _table;

    internal Utf8BytesCache(int capacity, int maximumByteLength)
    {
        if (capacity <= 0 || maximumByteLength <= 0)
        {
            return;
        }

        var normalizedCapacity = 1;
        while (normalizedCapacity < capacity)
        {
            normalizedCapacity <<= 1;
        }

        _table = new Table(normalizedCapacity);
        _maximumByteLength = maximumByteLength;
    }

    internal ReadOnlyMemory<byte> GetBytes(ReadOnlySpan<byte> value)
    {
        var table = Volatile.Read(ref _table);
        if (table is null || value.Length > _maximumByteLength)
        {
            return value.ToArray();
        }

        var hash = XxHash3.HashToUInt64(value);
        hash = hash == 0 ? 1 : hash;
        var index = (int)hash & (table.Entries.Length - 1);
        var entry = Volatile.Read(ref table.Entries[index]);
        if (entry is not null &&
            entry.Hash == hash &&
            entry.Value.AsSpan().SequenceEqual(value))
        {
            return entry.Value;
        }

        var bytes = value.ToArray();
        if (unchecked((ulong)Volatile.Read(ref table.CandidateHashes[index])) == hash)
        {
            Volatile.Write(ref table.Entries[index], new Entry(hash, bytes));
            Volatile.Write(ref table.CandidateHashes[index], 0);
        }
        else
        {
            Volatile.Write(ref table.CandidateHashes[index], unchecked((long)hash));
        }

        return bytes;
    }

    internal void Disable() => Volatile.Write(ref _table, null);

    private sealed record Entry(ulong Hash, byte[] Value);

    private sealed class Table(int capacity)
    {
        internal Entry?[] Entries { get; } = new Entry?[capacity];

        internal long[] CandidateHashes { get; } = new long[capacity];
    }
}

internal static class BoxedScalarCache
{
    private const int Minimum = -128;
    private const int Maximum = 255;
    private static readonly object[] s_int32Values = CreateInt32Cache();
    private static readonly object[] s_int16Values = CreateInt16Cache();
    private static readonly object[] s_int64Values = CreateInt64Cache();
    private static readonly object s_true = true;
    private static readonly object s_false = false;

    private static object[] CreateInt32Cache()
    {
        var values = new object[Maximum - Minimum + 1];
        for (var i = 0; i < values.Length; i++)
        {
            values[i] = Minimum + i;
        }

        return values;
    }

    private static object[] CreateInt16Cache()
    {
        var values = new object[Maximum - Minimum + 1];
        for (var i = 0; i < values.Length; i++)
        {
            values[i] = (short)(Minimum + i);
        }

        return values;
    }

    private static object[] CreateInt64Cache()
    {
        var values = new object[Maximum - Minimum + 1];
        for (var i = 0; i < values.Length; i++)
        {
            values[i] = (long)(Minimum + i);
        }

        return values;
    }

    internal static object Box(bool value) => value ? s_true : s_false;

    internal static object Box(int value) =>
      value is >= Minimum and <= Maximum
        ? s_int32Values[value - Minimum]
        : value;

    internal static object Box(short value) =>
      value is >= Minimum and <= Maximum
        ? s_int16Values[value - Minimum]
        : value;

    internal static object Box(long value) =>
      value is >= Minimum and <= Maximum
        ? s_int64Values[value - Minimum]
        : value;
}
