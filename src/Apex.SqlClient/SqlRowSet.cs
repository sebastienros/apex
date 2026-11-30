using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Apex.SqlClient.Internal;

namespace Apex.SqlClient;

/// <summary>A buffered query result that remains valid for its managed lifetime.</summary>
public sealed class SqlRowSet : IReadOnlyList<SqlRow>
{
    private readonly SqlRowContext? _context;
    private readonly byte[]? _singleData;
    private readonly int[]? _singleOffsets;
    private readonly SqlRowSlicePage[]? _pages;
    private readonly SqlRow[]? _rows;
    private readonly int _count;
    private readonly bool _uniformPages;

    internal SqlRowSet(
        IReadOnlyList<SqlColumn> columns,
        SqlRow[] rows,
        long affectedRows,
        string commandTag,
        SqlRowSet? next = null)
    {
        Columns = columns;
        _rows = rows;
        _count = rows.Length;
        AffectedRows = affectedRows;
        CommandTag = commandTag;
        Next = next;
    }

    internal SqlRowSet(
        SqlRowContext context,
        int count,
        byte[]? singleData,
        int[]? singleOffsets,
        SqlRowSlicePage[]? pages,
        bool uniformPages,
        long affectedRows,
        string commandTag,
        SqlRowSet? next = null)
    {
        Columns = context.Columns;
        _context = context;
        _count = count;
        _singleData = singleData;
        _singleOffsets = singleOffsets;
        _pages = pages;
        _uniformPages = uniformPages;
        AffectedRows = affectedRows;
        CommandTag = commandTag;
        Next = next;
    }

    public static SqlRowSet Empty { get; } =
        new(Array.Empty<SqlColumn>(), Array.Empty<SqlRow>(), 0, string.Empty);

    public IReadOnlyList<SqlColumn> Columns { get; }

    public long AffectedRows { get; }

    public string CommandTag { get; }

    public SqlRowSet? Next { get; }

    public int Count => _count;

    public SqlRow this[int index]
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            if ((uint)index >= (uint)_count)
            {
                ThrowIndexOutOfRange();
            }

            if (_singleData is { } singleData)
            {
                if (_singleOffsets is { } offsets)
                {
                    var start = offsets[index];
                    return new SqlRow(
                        _context!,
                        new ReadOnlyMemory<byte>(singleData, start, offsets[index + 1] - start));
                }

                return new SqlRow(_context!, singleData);
            }

            if (_pages is not null)
            {
                return GetMultiPageRow(index);
            }

            return _rows![index];
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private SqlRow GetMultiPageRow(int index)
    {
        var pages = _pages!;
        SqlRowSlicePage page;
        int localIndex;
        if (_uniformPages)
        {
            page = pages[index >> SqlRowPageCollectionBuilder.MaximumPageRowsShift];
            localIndex = index & (SqlRowPageCollectionBuilder.MaximumPageRows - 1);
        }
        else
        {
            int lo = 0;
            int hi = pages.Length - 1;
            while (lo <= hi)
            {
                var mid = (lo + hi) >>> 1;
                var candidate = pages[mid];
                if (index < candidate.StartIndex)
                {
                    hi = mid - 1;
                }
                else if (index >= candidate.StartIndex + candidate.RowCount)
                {
                    lo = mid + 1;
                }
                else
                {
                    page = candidate;
                    localIndex = index - candidate.StartIndex;
                    goto Found;
                }
            }

            ThrowIndexOutOfRange();
            return default;
        }

    Found:
        if (page.Offsets is { } offsets)
        {
            var start = offsets[localIndex];
            return new SqlRow(
                _context!,
                new ReadOnlyMemory<byte>(page.Data, start, offsets[localIndex + 1] - start));
        }

        return new SqlRow(_context!, page.Data);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Enumerator GetEnumerator() => new(this);

    IEnumerator<SqlRow> IEnumerable<SqlRow>.GetEnumerator() =>
        _count == 0 ? ((IEnumerable<SqlRow>)Array.Empty<SqlRow>()).GetEnumerator() : new BoxedEnumerator(this);

    IEnumerator IEnumerable.GetEnumerator() =>
        ((IEnumerable<SqlRow>)this).GetEnumerator();

    [DoesNotReturn]
    private static void ThrowIndexOutOfRange() =>
        throw new ArgumentOutOfRangeException("index");

    public struct Enumerator
    {
        private readonly SqlRowSet _rowSet;
        private byte[]? _pageData;
        private int[]? _pageOffsets;
        private int _pageIndex;
        private int _localIndex;
        private int _localCount;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal Enumerator(SqlRowSet rowSet)
        {
            _rowSet = rowSet;
            if (rowSet._singleData is { } singleData)
            {
                _pageData = singleData;
                _pageOffsets = rowSet._singleOffsets;
                _pageIndex = 0;
                _localIndex = -1;
                _localCount = rowSet._count;
            }
            else if (rowSet._pages is { Length: > 0 } pages)
            {
                var first = pages[0];
                _pageData = first.Data;
                _pageOffsets = first.Offsets;
                _pageIndex = 0;
                _localIndex = -1;
                _localCount = first.RowCount;
            }
            else
            {
                _pageData = null;
                _pageOffsets = null;
                _pageIndex = 0;
                _localIndex = -1;
                _localCount = rowSet._count;
            }
        }

        public readonly SqlRow Current
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get
            {
                if (_pageData is { } data)
                {
                    if (_pageOffsets is { } offsets)
                    {
                        var start = offsets[_localIndex];
                        return new SqlRow(
                            _rowSet._context!,
                            new ReadOnlyMemory<byte>(data, start, offsets[_localIndex + 1] - start));
                    }

                    return new SqlRow(_rowSet._context!, data);
                }

                return _rowSet._rows![_localIndex];
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool MoveNext()
        {
            var next = _localIndex + 1;
            if (next < _localCount)
            {
                _localIndex = next;
                return true;
            }

            return MoveNextPage();
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private bool MoveNextPage()
        {
            if (_rowSet._pages is { } pages)
            {
                var nextPage = _pageIndex + 1;
                if (nextPage < pages.Length)
                {
                    var page = pages[nextPage];
                    _pageIndex = nextPage;
                    _pageData = page.Data;
                    _pageOffsets = page.Offsets;
                    _localIndex = 0;
                    _localCount = page.RowCount;
                    return true;
                }
            }

            return false;
        }
    }

    private sealed class BoxedEnumerator(SqlRowSet rowSet) : IEnumerator<SqlRow>
    {
        private Enumerator _enumerator = new(rowSet);

        public SqlRow Current => _enumerator.Current;

        object IEnumerator.Current => Current;

        public bool MoveNext() => _enumerator.MoveNext();

        public void Reset() => _enumerator = new Enumerator(rowSet);

        public void Dispose()
        {
        }
    }
}
