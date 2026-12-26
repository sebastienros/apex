using System.Buffers;
using System.Runtime.CompilerServices;

namespace Apex.SqlClient.Internal;

internal sealed class SqlRowContext
{
    internal SqlRowContext(
        SqlColumn[] columns,
        SqlColumnOrdinalMap ordinals,
        ISqlRowDecoder decoder)
    {
        Columns = columns;
        Ordinals = ordinals;
        Decoder = decoder;
    }

    internal static SqlRowContext Create(
        IReadOnlyList<SqlColumn> columns,
        ISqlRowDecoder decoder)
    {
        var array = columns as SqlColumn[] ?? (columns.Count == 0 ? [] : [.. columns]);
        return new SqlRowContext(array, SqlColumnOrdinalMapCache.GetOrAdd(array), decoder);
    }

    internal static SqlRowContext Create(
        IReadOnlyList<SqlColumn> columns,
        SqlColumnOrdinalMap ordinals,
        ISqlRowDecoder decoder)
    {
        var array = columns as SqlColumn[] ?? (columns.Count == 0 ? [] : [.. columns]);
        return new SqlRowContext(array, ordinals, decoder);
    }

    internal SqlColumn[] Columns { get; }

    internal SqlColumnOrdinalMap Ordinals { get; }

    internal ISqlRowDecoder Decoder { get; }
}

internal readonly record struct SqlRowSlicePage(
    byte[] Data,
    int[]? Offsets,
    int StartIndex,
    int RowCount);

internal sealed class SqlRowPage
{
    internal SqlRowPage(byte[] data, ISqlRowDecoder decoder, SqlRowContext? context = null)
    {
        Data = data;
        Decoder = decoder;
        Context = context;
    }

    internal byte[] Data { get; }

    internal ISqlRowDecoder Decoder { get; }

    internal SqlRowContext? Context { get; }
}

internal sealed class SqlRowPageBuilder
{
    private readonly ISqlRowDecoder _decoder;
    private RowRange[] _rows;
    private byte[] _buffer;
    private int _count;
    private int _length;

    internal SqlRowPageBuilder(
        ISqlRowDecoder decoder,
        int rowCapacity = 16,
        int byteCapacity = 1024)
    {
        ArgumentNullException.ThrowIfNull(decoder);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(rowCapacity);
        ArgumentOutOfRangeException.ThrowIfNegative(byteCapacity);
        _decoder = decoder;
        _rows = new RowRange[rowCapacity];
        _buffer = byteCapacity == 0 ? [] : new byte[byteCapacity];
    }

    internal int Count => _count;

    internal int ByteLength => _length;

    internal void Add(ReadOnlySpan<byte> row)
    {
        EnsureCapacity(row.Length);
        row.CopyTo(_buffer.AsSpan(_length));
        if (_count == _rows.Length)
        {
            Array.Resize(ref _rows, ComputeNextCapacity(_rows.Length, checked(_count + 1)));
        }

        _rows[_count++] = new RowRange(_length, row.Length);
        _length += row.Length;
    }

    internal SqlRow[] Build(IReadOnlyList<SqlColumn> columns)
    {
        var batch = BuildBatch(columns);
        if (batch.Count == 0)
        {
            return [];
        }

        SqlRow[] rows = new SqlRow[batch.Count];
        for (var i = 0; i < rows.Length; i++)
        {
            rows[i] = batch.CreateRow(i);
        }

        return rows;
    }

    internal SqlRowPageBatch BuildBatch(IReadOnlyList<SqlColumn> columns)
    {
        var context = SqlRowContext.Create(columns, _decoder);
        return new SqlRowPageBatch(
            new SqlRowPage(_buffer, _decoder, context),
            context,
            _rows,
            _count);
    }

    internal SqlRowPageBatch BuildBatch(SqlRowContext context) =>
      new(
        new SqlRowPage(_buffer, _decoder, context),
        context,
        _rows,
        _count);

    private void EnsureCapacity(int additional)
    {
        var required = checked(_length + additional);
        if (required <= _buffer.Length)
        {
            return;
        }

        Array.Resize(ref _buffer, ComputeNextCapacity(_buffer.Length, required));
    }

    internal static int ComputeNextCapacity(int currentLength, int required)
    {
        if (required > Array.MaxLength)
        {
            throw new InvalidOperationException(
                $"Row page capacity {required} exceeds the maximum supported array length ({Array.MaxLength}).");
        }

        var doubled = Math.Min((long)currentLength * 2, Array.MaxLength);
        return (int)Math.Max(required, doubled);
    }

    internal readonly record struct RowRange(int Offset, int Length);
}

// Buffers a whole result. Rows are accumulated in pooled 64 KiB scratch buffers; each completed
// page is copied once into an uninitialized exact-size array that its rows alias for their
// lifetime, with compact 4-byte-per-row offset tables instead of materializing large SqlRow[] arrays.
internal sealed class SqlRowPageCollectionBuilder
{
    internal const int MaximumPageRowsShift = 8;
    internal const int MaximumPageRows = 1 << MaximumPageRowsShift;
    internal const int MaximumPageBytes = 64 * 1024;
    private const int DedicatedPageBytes = MaximumPageBytes / 2;

    private readonly ISqlRowDecoder _decoder;
    private readonly bool _retainScratchOnReset;
    private byte[]? _scratch;
    private int[]? _offsets;
    private SqlRowSlicePage _firstPage;
    private List<SqlRowSlicePage>? _additionalPages;
    private SqlRow[]? _built;
    private bool _builtRowSet;
    private bool _allPriorPagesUniform = true;
    private int _count;
    private int _pageStart;
    private int _pageLength;

    internal SqlRowPageCollectionBuilder(ISqlRowDecoder decoder, bool retainScratchOnReset = false)
    {
        _decoder = decoder;
        _retainScratchOnReset = retainScratchOnReset;
    }

    internal int Count => _count;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void Add(ReadOnlySpan<byte> row)
    {
        if (_built is not null || _builtRowSet)
        {
            ThrowAlreadyBuilt();
        }

        if (row.Length >= DedicatedPageBytes)
        {
            AddOversizedRow(row);
            return;
        }

        var pageCount = _count - _pageStart;
        if (pageCount > 0 &&
            (pageCount == MaximumPageRows || row.Length > MaximumPageBytes - _pageLength))
        {
            FlushPage(uniform: pageCount == MaximumPageRows);
            pageCount = 0;
        }

        var scratch = _scratch ??= ArrayPool<byte>.Shared.Rent(MaximumPageBytes);
        row.CopyTo(scratch.AsSpan(_pageLength));
        var offsets = _offsets ??= ArrayPool<int>.Shared.Rent(MaximumPageRows + 1);
        if (pageCount == 0)
        {
            offsets[0] = 0;
        }

        _pageLength += row.Length;
        offsets[pageCount + 1] = _pageLength;
        _count++;
    }

    /// <summary>
    /// Reserves space in the current 64 KiB scratch page so a protocol reader can decode a row
    /// directly into the page buffer without an intermediate row buffer copy.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal Span<byte> GetScratchSpan(int minimumLength)
    {
        if (_built is not null || _builtRowSet)
        {
            ThrowAlreadyBuilt();
        }

        ArgumentOutOfRangeException.ThrowIfNegative(minimumLength);

        if (minimumLength < DedicatedPageBytes)
        {
            var pageCount = _count - _pageStart;
            if (pageCount > 0 &&
                (pageCount == MaximumPageRows || minimumLength > MaximumPageBytes - _pageLength))
            {
                FlushPage(uniform: pageCount == MaximumPageRows);
            }

            if (minimumLength <= MaximumPageBytes - _pageLength)
            {
                var scratch = _scratch ??= ArrayPool<byte>.Shared.Rent(MaximumPageBytes);
                return scratch.AsSpan(_pageLength);
            }
        }

        return default;
    }

    /// <summary>Commits a row written directly into <see cref="GetScratchSpan"/>.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void AdvanceScratch(int rowLength)
    {
        var pageCount = _count - _pageStart;
        var offsets = _offsets ??= ArrayPool<int>.Shared.Rent(MaximumPageRows + 1);
        if (pageCount == 0)
        {
            offsets[0] = 0;
        }

        _pageLength += rowLength;
        offsets[pageCount + 1] = _pageLength;
        _count++;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void AddOversizedRow(ReadOnlySpan<byte> row)
    {
        FlushPage(uniform: false);
        var copy = GC.AllocateUninitializedArray<byte>(row.Length);
        row.CopyTo(copy);
        AddPage(new SqlRowSlicePage(copy, null, _count, 1));
        _allPriorPagesUniform = false;
        _count++;
        _pageStart = _count;
    }

    internal SqlRowSet BuildRowSet(
        SqlRowContext context,
        long affectedRows,
        string commandTag,
        SqlRowSet? next = null)
    {
        if (_builtRowSet || _built is not null)
        {
            ThrowAlreadyBuilt();
        }

        _builtRowSet = true;
        if (_count == 0)
        {
            FinishScratch();
            if (context.Columns.Length == 0 &&
                affectedRows == 0 &&
                commandTag.Length == 0 &&
                next is null)
            {
                return SqlRowSet.Empty;
            }

            return new SqlRowSet(context, 0, null, null, null, true, affectedRows, commandTag, next);
        }

        // Fast path: every row is still in the first scratch page (1..256 rows under 64 KiB).
        if (_firstPage.Data is null)
        {
            var data = _pageLength == 0
                ? Array.Empty<byte>()
                : GC.AllocateUninitializedArray<byte>(_pageLength);
            if (_pageLength > 0)
            {
                _scratch.AsSpan(0, _pageLength).CopyTo(data);
            }

            if (_count == 1)
            {
                FinishScratch();
                return new SqlRowSet(context, 1, data, null, null, true, affectedRows, commandTag, next);
            }

            var offsets = GC.AllocateUninitializedArray<int>(_count + 1);
            _offsets.AsSpan(0, _count + 1).CopyTo(offsets);
            FinishScratch();
            return new SqlRowSet(context, _count, data, offsets, null, true, affectedRows, commandTag, next);
        }

        var uniform = _allPriorPagesUniform;
        FlushPage(uniform: true);
        var totalPages = 1 + (_additionalPages?.Count ?? 0);
        var pages = new SqlRowSlicePage[totalPages];
        pages[0] = _firstPage;
        if (_additionalPages is { } additional)
        {
            for (var i = 0; i < additional.Count; i++)
            {
                pages[i + 1] = additional[i];
            }

            additional.Clear();
        }

        _firstPage = default;
        FinishScratch();
        return new SqlRowSet(context, _count, null, null, pages, uniform, affectedRows, commandTag, next);
    }

    internal SqlRow[] Build(IReadOnlyList<SqlColumn> columns) =>
      _built ?? Build(columns, SqlColumnOrdinalMapCache.GetOrAdd(columns));

    /// <summary>Builds the rows with an ordinal map the caller already holds for these columns.</summary>
    internal SqlRow[] Build(IReadOnlyList<SqlColumn> columns, SqlColumnOrdinalMap ordinals)
    {
        if (_built is not null)
        {
            return _built;
        }

        var context = SqlRowContext.Create(columns, ordinals, _decoder);
        var rowSet = BuildRowSet(context, 0, string.Empty);
        if (rowSet.Count == 0)
        {
            return _built = [];
        }

        var rows = new SqlRow[rowSet.Count];
        var index = 0;
        foreach (var row in rowSet)
        {
            rows[index++] = row;
        }

        return _built = rows;
    }

    /// <summary>Resets a connection-owned builder for the next result set.</summary>
    internal void Reset()
    {
        _firstPage = default;
        _additionalPages?.Clear();
        _built = null;
        _builtRowSet = false;
        _allPriorPagesUniform = true;
        _count = 0;
        _pageStart = 0;
        _pageLength = 0;
        if (!_retainScratchOnReset)
        {
            ReturnScratch();
        }
    }

    /// <summary>Returns all pooled scratch buffers.</summary>
    internal void Release()
    {
        _firstPage = default;
        _additionalPages?.Clear();
        _built = null;
        _builtRowSet = false;
        _allPriorPagesUniform = true;
        _count = 0;
        _pageStart = 0;
        _pageLength = 0;
        ReturnScratch();
    }

    private void FlushPage(bool uniform)
    {
        var rowCount = _count - _pageStart;
        if (rowCount == 0)
        {
            return;
        }

        var data = _pageLength == 0
            ? Array.Empty<byte>()
            : GC.AllocateUninitializedArray<byte>(_pageLength);
        if (_pageLength > 0)
        {
            _scratch.AsSpan(0, _pageLength).CopyTo(data);
        }

        int[]? offsets = null;
        if (rowCount > 1)
        {
            offsets = GC.AllocateUninitializedArray<int>(rowCount + 1);
            _offsets.AsSpan(0, rowCount + 1).CopyTo(offsets);
        }

        AddPage(new SqlRowSlicePage(data, offsets, _pageStart, rowCount));
        if (!uniform)
        {
            _allPriorPagesUniform = false;
        }

        _pageStart = _count;
        _pageLength = 0;
    }

    private void AddPage(SqlRowSlicePage page)
    {
        if (_firstPage.Data is null)
        {
            _firstPage = page;
        }
        else
        {
            (_additionalPages ??= []).Add(page);
        }
    }

    private void FinishScratch()
    {
        _pageStart = _count;
        _pageLength = 0;
        if (!_retainScratchOnReset)
        {
            ReturnScratch();
        }
    }

    private void ReturnScratch()
    {
        if (_scratch is { } scratch)
        {
            _scratch = null;
            ArrayPool<byte>.Shared.Return(scratch);
        }

        if (_offsets is { } offsets)
        {
            _offsets = null;
            ArrayPool<int>.Shared.Return(offsets);
        }
    }

    private static void ThrowAlreadyBuilt() =>
        throw new InvalidOperationException("The row collection has already been built.");
}

internal sealed class SqlRowPageBatch
{
    private readonly SqlRowContext _context;
    private readonly byte[] _data;
    private readonly SqlRowPageBuilder.RowRange[] _rows;

    internal SqlRowPageBatch(
        SqlRowPage page,
        SqlRowContext context,
        SqlRowPageBuilder.RowRange[] rows,
        int count)
    {
        _data = page.Data;
        _context = context;
        _rows = rows;
        Count = count;
    }

    internal SqlRowPageBatch(
        SqlRowPage page,
        IReadOnlyList<SqlColumn> columns,
        SqlRowPageBuilder.RowRange[] rows,
        int count)
        : this(page, page.Context ?? SqlRowContext.Create(columns, page.Decoder), rows, count)
    {
    }

    internal int Count { get; }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal SqlRow CreateRow(int index)
    {
        if ((uint)index >= (uint)Count)
        {
            throw new ArgumentOutOfRangeException(nameof(index));
        }

        var range = _rows[index];
        return new SqlRow(
          _context,
          new ReadOnlyMemory<byte>(_data, range.Offset, range.Length));
    }
}
