using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Apex.SqlClient.Internal;

namespace Apex.SqlClient;

/// <summary>An immutable materialized database row.</summary>
public readonly struct SqlRow
{
    private readonly SqlRowContext _context;
    private readonly ReadOnlyMemory<byte> _memory;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal SqlRow(SqlRowContext context, ReadOnlyMemory<byte> memory)
    {
        _context = context;
        _memory = memory;
    }

    internal SqlRow(
        IReadOnlyList<SqlColumn> columns,
        SqlColumnOrdinalMap ordinals,
        SqlRowPage page,
        int offset,
        int length)
    {
        _context = page.Context ?? SqlRowContext.Create(columns, ordinals, page.Decoder);
        _memory = new ReadOnlyMemory<byte>(page.Data, offset, length);
    }

    internal SqlRow(
        IReadOnlyList<SqlColumn> columns,
        SqlColumnOrdinalMap ordinals,
        ISqlRowDecoder decoder,
        ReadOnlyMemory<byte> memory)
    {
        _context = SqlRowContext.Create(columns, ordinals, decoder);
        _memory = memory;
    }

    public int Count => _context.Decoder.GetFieldCount(_memory);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool IsNull(int ordinal) =>
      _context.Decoder.IsNull(_memory, ordinal);

    [SuppressMessage(
        "Usage",
        "CA2201:Do not raise reserved exception types",
        Justification = "Matches the IDataRecord.GetOrdinal contract.")]
    public int GetOrdinal(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (_context.Ordinals.TryGetValue(name, out var ordinal))
        {
            return ordinal;
        }

        ThrowColumnNotFound(name);
        return -1;
    }

    /// <summary>
    /// Gets a common CLR or provider-specific value without routing through
    /// object decoding.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public T Get<T>(int ordinal) =>
      SqlRowDecoder.Decode<T>(
        _context.Decoder,
        _memory,
        ordinal,
        _context.Columns[ordinal],
        copyReadOnlyMemory: false);

    public T Get<T>(string name) => Get<T>(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool GetBoolean(int ordinal) =>
      _context.Decoder.DecodeBoolean(_memory, ordinal, _context.Columns[ordinal]);

    public bool GetBoolean(string name) => GetBoolean(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public short GetInt16(int ordinal) =>
      _context.Decoder.DecodeInt16(_memory, ordinal, _context.Columns[ordinal]);

    public short GetInt16(string name) => GetInt16(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int GetInt32(int ordinal) =>
      _context.Decoder.DecodeInt32(_memory, ordinal, _context.Columns[ordinal]);

    public int GetInt32(string name) => GetInt32(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public long GetInt64(int ordinal) =>
      _context.Decoder.DecodeInt64(_memory, ordinal, _context.Columns[ordinal]);

    public long GetInt64(string name) => GetInt64(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public float GetFloat(int ordinal) =>
      _context.Decoder.DecodeFloat(_memory, ordinal, _context.Columns[ordinal]);

    public float GetFloat(string name) => GetFloat(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public double GetDouble(int ordinal) =>
      _context.Decoder.DecodeDouble(_memory, ordinal, _context.Columns[ordinal]);

    public double GetDouble(string name) => GetDouble(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public decimal GetDecimal(int ordinal) =>
      _context.Decoder.DecodeDecimal(_memory, ordinal, _context.Columns[ordinal]);

    public decimal GetDecimal(string name) => GetDecimal(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public string GetString(int ordinal) =>
      _context.Decoder.DecodeString(_memory, ordinal, _context.Columns[ordinal])!;

    public string GetString(string name) => GetString(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Guid GetGuid(int ordinal) =>
      _context.Decoder.DecodeGuid(_memory, ordinal, _context.Columns[ordinal]);

    public Guid GetGuid(string name) => GetGuid(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public DateOnly GetDateOnly(int ordinal) =>
      _context.Decoder.DecodeDateOnly(_memory, ordinal, _context.Columns[ordinal]);

    public DateOnly GetDateOnly(string name) => GetDateOnly(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public TimeOnly GetTimeOnly(int ordinal) =>
      _context.Decoder.DecodeTimeOnly(_memory, ordinal, _context.Columns[ordinal]);

    public TimeOnly GetTimeOnly(string name) => GetTimeOnly(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public DateTime GetDateTime(int ordinal) =>
      _context.Decoder.DecodeDateTime(_memory, ordinal, _context.Columns[ordinal]);

    public DateTime GetDateTime(string name) => GetDateTime(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public DateTimeOffset GetDateTimeOffset(int ordinal) =>
      _context.Decoder.DecodeDateTimeOffset(_memory, ordinal, _context.Columns[ordinal]);

    public DateTimeOffset GetDateTimeOffset(string name) =>
      GetDateTimeOffset(GetOrdinal(name));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public byte[] GetBytes(int ordinal) =>
      _context.Decoder.DecodeBytes(_memory, ordinal, _context.Columns[ordinal])!;

    public byte[] GetBytes(string name) => GetBytes(GetOrdinal(name));

    public TElement[]? GetArray<TElement>(int ordinal) =>
      _context.Decoder.DecodeArray<TElement>(
        _memory,
        ordinal,
        _context.Columns[ordinal]);

    public TElement[]? GetArray<TElement>(string name) =>
      GetArray<TElement>(GetOrdinal(name));

    public bool TryGet<T>(int ordinal, [MaybeNullWhen(false)] out T value)
    {
        if (!IsNull(ordinal))
        {
            try
            {
                value = Get<T>(ordinal);
                return true;
            }
            catch (InvalidCastException)
            {
            }
        }

        value = default;
        return false;
    }

    [DoesNotReturn]
    [SuppressMessage(
        "Usage",
        "CA2201:Do not raise reserved exception types",
        Justification = "Matches the IDataRecord.GetOrdinal contract.")]
    private static void ThrowColumnNotFound(string name) =>
      throw new IndexOutOfRangeException($"Column '{name}' does not exist.");
}
