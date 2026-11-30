using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Apex.SqlClient;

/// <summary>An immutable ordered set of SQL parameter values.</summary>
public readonly struct SqlParameters : IReadOnlyList<SqlValue>
{
    private static readonly SqlValue[] s_singleInlineSentinel = [];

    private readonly SqlValue _first;
    private readonly SqlValue[]? _values;

    public static SqlParameters Empty => default;

    public int Count =>
        _values is null ? 0 : (_values.Length == 0 ? 1 : _values.Length);

    public SqlValue this[int index]
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            var values = _values;
            if (values is null)
            {
                ThrowIndexOutOfRange();
            }

            if (values.Length == 0)
            {
                if (index != 0)
                {
                    ThrowIndexOutOfRange();
                }

                return _first;
            }

            if ((uint)index >= (uint)values.Length)
            {
                ThrowIndexOutOfRange();
            }

            return values[index];
        }
    }

    /// <summary>Creates a single-parameter collection without allocating an array.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static SqlParameters Create(SqlValue value) =>
        new(value, s_singleInlineSentinel);

    public static SqlParameters Create(params SqlValue[] values)
    {
        ArgumentNullException.ThrowIfNull(values);
        return values.Length switch
        {
            0 => Empty,
            1 => new SqlParameters(values[0], s_singleInlineSentinel),
            _ => new SqlParameters(default, (SqlValue[])values.Clone()),
        };
    }

    /// <summary>Creates parameters from a copy of <paramref name="values"/>.</summary>
    /// <remarks>
    /// Argument lists bind to this overload, which copies the values once instead of
    /// allocating a params array and then cloning it.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static SqlParameters Create(params ReadOnlySpan<SqlValue> values) => From(values);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static SqlParameters From(ReadOnlySpan<SqlValue> values) =>
        values.Length switch
        {
            0 => Empty,
            1 => new SqlParameters(values[0], s_singleInlineSentinel),
            _ => new SqlParameters(default, values.ToArray()),
        };

    internal static SqlParameters FromOwned(SqlValue[] values) =>
        values.Length switch
        {
            0 => Empty,
            1 => new SqlParameters(values[0], s_singleInlineSentinel),
            _ => new SqlParameters(default, values),
        };

    public static SqlParameters FromObjects(ReadOnlySpan<object?> values)
    {
        if (values.IsEmpty)
        {
            return Empty;
        }

        if (values.Length == 1)
        {
            return new SqlParameters(SqlValue.From(values[0]), s_singleInlineSentinel);
        }

        SqlValue[] converted = new SqlValue[values.Length];
        for (var i = 0; i < values.Length; i++)
        {
            converted[i] = SqlValue.From(values[i]);
        }

        return new SqlParameters(default, converted);
    }

    [UnscopedRef]
    internal ReadOnlySpan<SqlValue> Span
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            var values = _values;
            if (values is null)
            {
                return default;
            }

            return values.Length == 0
                ? MemoryMarshal.CreateReadOnlySpan(in _first, 1)
                : values;
        }
    }

    private SqlParameters(SqlValue first, SqlValue[] values)
    {
        _first = first;
        _values = values;
    }

    public Enumerator GetEnumerator() => new(this);

    IEnumerator<SqlValue> IEnumerable<SqlValue>.GetEnumerator() =>
        Count == 0 ? ((IEnumerable<SqlValue>)Array.Empty<SqlValue>()).GetEnumerator() : new BoxedEnumerator(this);

    IEnumerator IEnumerable.GetEnumerator() =>
        ((IEnumerable<SqlValue>)this).GetEnumerator();

    [DoesNotReturn]
    private static void ThrowIndexOutOfRange() =>
        throw new ArgumentOutOfRangeException("index");

    public struct Enumerator
    {
        private readonly SqlParameters _parameters;
        private int _index;

        internal Enumerator(SqlParameters parameters)
        {
            _parameters = parameters;
            _index = -1;
        }

        public SqlValue Current => _parameters[_index];

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool MoveNext()
        {
            var next = _index + 1;
            if (next < _parameters.Count)
            {
                _index = next;
                return true;
            }

            return false;
        }
    }

    private sealed class BoxedEnumerator(SqlParameters parameters) : IEnumerator<SqlValue>
    {
        private int _index = -1;

        public SqlValue Current => parameters[_index];

        object IEnumerator.Current => Current;

        public bool MoveNext()
        {
            var next = _index + 1;
            if (next < parameters.Count)
            {
                _index = next;
                return true;
            }

            return false;
        }

        public void Reset() => _index = -1;

        public void Dispose()
        {
        }
    }
}
