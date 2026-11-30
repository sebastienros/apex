using System.IO.Hashing;
using System.Runtime.CompilerServices;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Internal;

/// <summary>
/// Per-connection cache mapping raw PostgreSQL <c>RowDescription</c> (<c>'T'</c>) payloads to
/// pre-parsed <see cref="SqlRowContext"/> instances (<see cref="SqlColumn"/> array + ordinal map).
/// </summary>
internal sealed class PgResultShapeCache
{
    // 64 slots, 2-way set associative (32 sets x 2 ways) to prevent collision thrashing
    // when connections interleave multiple queries.
    private const int SetCount = 32;
    private const int SetMask = SetCount - 1;

    private readonly Entry?[] _way0 = new Entry?[SetCount];
    private readonly Entry?[] _way1 = new Entry?[SetCount];

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal SqlRowContext GetOrAdd(
        ReadOnlySpan<byte> rowDescriptionPayload,
        PgRowDecoder decoder,
        Func<ReadOnlySpan<byte>, SqlColumn[]> parser)
    {
        var hash = XxHash3.HashToUInt64(rowDescriptionPayload);
        var set = (int)hash & SetMask;

        var e0 = _way0[set];
        if (e0 is not null && e0.Hash == hash && e0.Payload.AsSpan().SequenceEqual(rowDescriptionPayload))
        {
            return e0.Context;
        }

        var e1 = _way1[set];
        if (e1 is not null && e1.Hash == hash && e1.Payload.AsSpan().SequenceEqual(rowDescriptionPayload))
        {
            // Promote hit to MRU way0.
            _way1[set] = e0;
            _way0[set] = e1;
            return e1.Context;
        }

        return AddMiss(rowDescriptionPayload, hash, set, e0, decoder, parser);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private SqlRowContext AddMiss(
        ReadOnlySpan<byte> rowDescriptionPayload,
        ulong hash,
        int set,
        Entry? previousWay0,
        PgRowDecoder decoder,
        Func<ReadOnlySpan<byte>, SqlColumn[]> parser)
    {
        var columns = parser(rowDescriptionPayload);
        var context = new SqlRowContext(
            columns,
            SqlColumnOrdinalMapCache.GetOrAdd(columns),
            decoder);
        var created = new Entry(hash, rowDescriptionPayload.ToArray(), context);
        _way1[set] = previousWay0;
        _way0[set] = created;
        return context;
    }

    private sealed record Entry(ulong Hash, byte[] Payload, SqlRowContext Context);
}
