using System.IO.Hashing;
using System.Runtime.CompilerServices;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Internal;

/// <summary>The parsed column metadata of one result set, shared by results of the same shape.</summary>
internal sealed class TdsResultShape
{
    internal static readonly TdsResultShape Empty = new([]);

    private MsSqlRowDecoder? _cachedDecoder;
    private SqlRowContext? _cachedContext;

    internal TdsResultShape(TdsColumn[] columns)
    {
        Columns = columns;
        var sqlColumns = columns.Length == 0 ? [] : new SqlColumn[columns.Length];
        for (var i = 0; i < columns.Length; i++)
        {
            sqlColumns[i] = columns[i].Column;
        }

        SqlColumns = sqlColumns;
        Ordinals = SqlColumnOrdinalMapCache.GetOrAdd(sqlColumns);
    }

    internal TdsColumn[] Columns { get; }

    internal SqlColumn[] SqlColumns { get; }

    internal SqlColumnOrdinalMap Ordinals { get; }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal SqlRowContext GetContext(MsSqlRowDecoder decoder)
    {
        if (ReferenceEquals(_cachedDecoder, decoder) && _cachedContext is { } cached)
        {
            return cached;
        }

        SqlRowContext context = new(SqlColumns, Ordinals, decoder);
        if (_cachedDecoder is null)
        {
            _cachedContext = context;
            _cachedDecoder = decoder;
        }

        return context;
    }
}

/// <summary>
/// Remembers the column metadata of recent result sets on one connection, keyed by the raw bytes
/// of their COLMETADATA token. Uses 32 sets x 2 ways (64 slots) to avoid direct-mapped thrashing.
/// </summary>
internal sealed class TdsResultShapeCache
{
    private const int SetCount = 32;
    private const int SetMask = SetCount - 1;
    internal const int MaximumCachedKeyLength = 16 * 1024;
    private const int RetainedScratchLimit = 64 * 1024;
    private readonly Shape?[] _shapes = new Shape?[SetCount * 2];
    private readonly byte[] _victimWay = new byte[SetCount];
    private byte[] _scratch = [];

    /// <summary>
    /// Returns the shape for a complete COLMETADATA body (the bytes after the token type), parsing
    /// it only on a miss.
    /// </summary>
    internal TdsResultShape GetOrAdd(ReadOnlySpan<byte> metadata)
    {
        var hash = XxHash3.HashToUInt64(metadata);
        var setIndex = (int)hash & SetMask;
        var slot0 = setIndex << 1;

        var cached0 = _shapes[slot0];
        if (cached0 is not null && cached0.Hash == hash && metadata.SequenceEqual(cached0.Key))
        {
            _victimWay[setIndex] = 1;
            return cached0.Result;
        }

        var cached1 = _shapes[slot0 + 1];
        if (cached1 is not null && cached1.Hash == hash && metadata.SequenceEqual(cached1.Key))
        {
            _victimWay[setIndex] = 0;
            return cached1.Result;
        }

        var result = Parse(metadata);
        // Only a shape that will be cached needs its own copy of the key.
        if (metadata.Length <= MaximumCachedKeyLength)
        {
            int targetWay = cached0 is null ? 0 : cached1 is null ? 1 : _victimWay[setIndex];
            _shapes[slot0 + targetWay] = new Shape(hash, metadata.ToArray(), result);
            _victimWay[setIndex] = (byte)(1 - targetWay);
        }

        return result;
    }

    /// <summary>Parses COLMETADATA without caching it.</summary>
    internal static TdsResultShape Parse(ReadOnlySpan<byte> metadata)
    {
        TdsPayloadReader reader = new(metadata);
        var columns = TdsTypeCodec.ReadColumns(ref reader);
        if (reader.Position != metadata.Length)
        {
            throw new InvalidDataException(
              "SQL Server COLMETADATA did not end where its column list ended.");
        }

        return columns.Length == 0 ? TdsResultShape.Empty : new TdsResultShape(columns);
    }

    internal byte[] GetScratch(int length, int preserve)
    {
        if (_scratch.Length < length)
        {
            var grown = new byte[Math.Max(length, Math.Max(1024, _scratch.Length * 2))];
            _scratch.AsSpan(0, preserve).CopyTo(grown);
            _scratch = grown;
        }

        return _scratch;
    }

    internal void TrimScratch()
    {
        if (_scratch.Length > RetainedScratchLimit)
        {
            _scratch = [];
        }
    }

    private sealed class Shape(ulong hash, byte[] key, TdsResultShape result)
    {
        internal ulong Hash { get; } = hash;

        internal byte[] Key { get; } = key;

        internal TdsResultShape Result { get; } = result;
    }
}
