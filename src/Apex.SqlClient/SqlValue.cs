using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Apex.SqlClient;

/// <summary>A typed SQL parameter value that avoids boxing common scalar values.</summary>
public readonly struct SqlValue
{
    private readonly SqlValuePayload _payload;
    private readonly object? _reference;

    private SqlValue(
        SqlValueKind kind,
        SqlValuePayload payload = default,
        object? reference = null)
    {
        Kind = kind;
        _payload = payload;
        _reference = reference;
    }

    public static SqlValue Null => default;

    public SqlValueKind Kind { get; }

    public bool IsNull => Kind == SqlValueKind.Null;

    internal bool AsBoolean => _payload.Scalar != 0;

    internal short AsInt16 => (short)_payload.Scalar;

    internal int AsInt32 => (int)_payload.Scalar;

    internal long AsInt64 => _payload.Scalar;

    internal float AsSingle => BitConverter.Int32BitsToSingle((int)_payload.Scalar);

    internal double AsDouble => BitConverter.Int64BitsToDouble(_payload.Scalar);

    internal decimal AsDecimal => _payload.Decimal;

    internal string AsString => (string)_reference!;

    internal byte[] AsBytes => (byte[])_reference!;

    internal ReadOnlyMemory<byte> AsReadOnlyMemory => GetReadOnlyMemory();

    internal Guid AsGuid => _payload.Guid;

    internal DateOnly AsDateOnly => DateOnly.FromDayNumber((int)_payload.Scalar);

    internal TimeOnly AsTimeOnly => new(_payload.Scalar);

    internal DateTime AsDateTime => DateTime.FromBinary(_payload.Scalar);

    internal DateTimeOffset AsDateTimeOffset => _payload.DateTimeOffset;

    internal object? RawReference => _reference;

    public static SqlValue From(object? value) =>
      value switch
      {
          null => Null,
          SqlValue sqlValue => sqlValue,
          bool typed => typed,
          short typed => typed,
          int typed => typed,
          long typed => typed,
          float typed => typed,
          double typed => typed,
          decimal typed => typed,
          string typed => typed,
          byte[] typed when value.GetType() == typeof(byte[]) => typed,
          sbyte[] typed when value.GetType() == typeof(sbyte[]) =>
          new SqlValue(SqlValueKind.Object, reference: typed),
          ReadOnlyMemory<byte> typed => typed,
          Guid typed => typed,
          DateOnly typed => typed,
          TimeOnly typed => typed,
          DateTime typed => typed,
          DateTimeOffset typed => typed,
          JsonDocument typed => typed,
          JsonElement typed => typed,
          _ => new SqlValue(SqlValueKind.Object, reference: value),
      };

    public T? Get<T>()
    {
        if (IsNull)
        {
            return default;
        }

        if (TryGetKnownValue(out T knownValue))
        {
            return knownValue;
        }

        var value = ToObject();
        if (value is null)
        {
            return default;
        }

        return value is T typed
          ? typed
          : throw new InvalidCastException(
            $"SQL value contains {value.GetType().FullName}, not {typeof(T).FullName}.");
    }

    public T GetRequired<T>()
    {
        if (IsNull)
        {
            throw new InvalidCastException("SQL value contains NULL.");
        }

        if (TryGetKnownValue(out T knownValue))
        {
            return knownValue;
        }

        var value = ToObject();
        if (value is null)
        {
            throw new InvalidCastException("SQL value contains NULL.");
        }

        return value is T typed
          ? typed
          : throw new InvalidCastException(
            $"SQL value contains {value.GetType().FullName}, not {typeof(T).FullName}.");
    }

    public object? ToObject() =>
      Kind switch
      {
          SqlValueKind.Null => null,
          SqlValueKind.Boolean => _payload.Scalar != 0,
          SqlValueKind.Int16 => (short)_payload.Scalar,
          SqlValueKind.Int32 => (int)_payload.Scalar,
          SqlValueKind.Int64 => _payload.Scalar,
          SqlValueKind.Single => BitConverter.Int32BitsToSingle((int)_payload.Scalar),
          SqlValueKind.Double => BitConverter.Int64BitsToDouble(_payload.Scalar),
          SqlValueKind.Decimal => _payload.Decimal,
          SqlValueKind.Guid => _payload.Guid,
          SqlValueKind.DateOnly => DateOnly.FromDayNumber((int)_payload.Scalar),
          SqlValueKind.TimeOnly => new TimeOnly(_payload.Scalar),
          SqlValueKind.DateTime => DateTime.FromBinary(_payload.Scalar),
          SqlValueKind.DateTimeOffset => _payload.DateTimeOffset,
          SqlValueKind.ReadOnlyMemory => GetReadOnlyMemory(),
          _ => _reference,
      };

    private ReadOnlyMemory<byte> GetReadOnlyMemory()
    {
        var start = _payload.RangeStart;
        var length = _payload.RangeLength;
        return _reference is MemoryManager<byte> manager
          ? manager.Memory.Slice(start, length)
          : new ReadOnlyMemory<byte>((byte[]?)_reference, start, length);
    }

    public static implicit operator SqlValue(bool value) =>
      new(SqlValueKind.Boolean, new SqlValuePayload(value ? 1 : 0));

    public static implicit operator SqlValue(short value) =>
      new(SqlValueKind.Int16, new SqlValuePayload(value));

    public static implicit operator SqlValue(int value) =>
      new(SqlValueKind.Int32, new SqlValuePayload(value));

    public static implicit operator SqlValue(long value) =>
      new(SqlValueKind.Int64, new SqlValuePayload(value));

    public static implicit operator SqlValue(float value) =>
      new(
        SqlValueKind.Single,
        new SqlValuePayload(BitConverter.SingleToInt32Bits(value)));

    public static implicit operator SqlValue(double value) =>
      new(
        SqlValueKind.Double,
        new SqlValuePayload(BitConverter.DoubleToInt64Bits(value)));

    public static implicit operator SqlValue(decimal value) =>
      new(SqlValueKind.Decimal, new SqlValuePayload(value));

    public static implicit operator SqlValue(string? value) =>
      value is null ? Null : new(SqlValueKind.String, reference: value);

    public static implicit operator SqlValue(byte[]? value) =>
      value is null ? Null : new(SqlValueKind.Bytes, reference: value);

    // Stores the memory's owner (a MemoryManager or an array) in the reference field and its
    // range in the payload, so wrapping memory does not box it. Byte memory is always backed
    // by one or the other; TryGetArray also succeeds, with an empty array, for empty memory.
    public static implicit operator SqlValue(ReadOnlyMemory<byte> value)
    {
        if (MemoryMarshal.TryGetMemoryManager(
              value,
              out MemoryManager<byte>? manager,
              out var managerStart,
              out var managerLength))
        {
            return new(
              SqlValueKind.ReadOnlyMemory,
              SqlValuePayload.FromRange(managerStart, managerLength),
              manager);
        }

        _ = MemoryMarshal.TryGetArray(value, out var segment);
        return new(
          SqlValueKind.ReadOnlyMemory,
          SqlValuePayload.FromRange(segment.Offset, segment.Count),
          segment.Array);
    }

    public static implicit operator SqlValue(Guid value) =>
      new(SqlValueKind.Guid, new SqlValuePayload(value));

    public static implicit operator SqlValue(DateOnly value) =>
      new(SqlValueKind.DateOnly, new SqlValuePayload(value.DayNumber));

    public static implicit operator SqlValue(TimeOnly value) =>
      new(SqlValueKind.TimeOnly, new SqlValuePayload(value.Ticks));

    public static implicit operator SqlValue(DateTime value) =>
      new(SqlValueKind.DateTime, new SqlValuePayload(value.ToBinary()));

    public static implicit operator SqlValue(DateTimeOffset value) =>
      new(SqlValueKind.DateTimeOffset, new SqlValuePayload(value));

    public static implicit operator SqlValue(JsonDocument? value) =>
      value is null ? Null : new(SqlValueKind.JsonDocument, reference: value);

    public static implicit operator SqlValue(JsonElement value) =>
      new(SqlValueKind.JsonElement, reference: value);

    private bool TryGetKnownValue<T>(out T value)
    {
        switch (Kind)
        {
            case SqlValueKind.Boolean when typeof(T) == typeof(bool):
                value = Reinterpret<bool, T>(_payload.Scalar != 0);
                return true;
            case SqlValueKind.Int16 when typeof(T) == typeof(short):
                value = Reinterpret<short, T>((short)_payload.Scalar);
                return true;
            case SqlValueKind.Int32 when typeof(T) == typeof(int):
                value = Reinterpret<int, T>((int)_payload.Scalar);
                return true;
            case SqlValueKind.Int64 when typeof(T) == typeof(long):
                value = Reinterpret<long, T>(_payload.Scalar);
                return true;
            case SqlValueKind.Single when typeof(T) == typeof(float):
                value = Reinterpret<float, T>(
                  BitConverter.Int32BitsToSingle((int)_payload.Scalar));
                return true;
            case SqlValueKind.Double when typeof(T) == typeof(double):
                value = Reinterpret<double, T>(
                  BitConverter.Int64BitsToDouble(_payload.Scalar));
                return true;
            case SqlValueKind.Decimal when typeof(T) == typeof(decimal):
                value = Reinterpret<decimal, T>(_payload.Decimal);
                return true;
            case SqlValueKind.Guid when typeof(T) == typeof(Guid):
                value = Reinterpret<Guid, T>(_payload.Guid);
                return true;
            case SqlValueKind.DateOnly when typeof(T) == typeof(DateOnly):
                value = Reinterpret<DateOnly, T>(
                  DateOnly.FromDayNumber((int)_payload.Scalar));
                return true;
            case SqlValueKind.TimeOnly when typeof(T) == typeof(TimeOnly):
                value = Reinterpret<TimeOnly, T>(new TimeOnly(_payload.Scalar));
                return true;
            case SqlValueKind.DateTime when typeof(T) == typeof(DateTime):
                value = Reinterpret<DateTime, T>(
                  DateTime.FromBinary(_payload.Scalar));
                return true;
            case SqlValueKind.DateTimeOffset when typeof(T) == typeof(DateTimeOffset):
                value = Reinterpret<DateTimeOffset, T>(_payload.DateTimeOffset);
                return true;
            case SqlValueKind.ReadOnlyMemory:
                // The reference holds the memory's owner, which must not escape on its own.
                if (typeof(T) == typeof(ReadOnlyMemory<byte>))
                {
                    value = Reinterpret<ReadOnlyMemory<byte>, T>(GetReadOnlyMemory());
                    return true;
                }

                value = default!;
                return false;
            default:
                if (_reference is T reference)
                {
                    value = reference;
                    return true;
                }

                value = default!;
                return false;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static TTo Reinterpret<TFrom, TTo>(TFrom value)
      where TFrom : struct =>
      Unsafe.As<TFrom, TTo>(ref value);

    [StructLayout(LayoutKind.Explicit)]
    private readonly struct SqlValuePayload
    {
        [FieldOffset(0)]
        public readonly long Scalar;

        [FieldOffset(0)]
        public readonly decimal Decimal;

        [FieldOffset(0)]
        public readonly Guid Guid;

        [FieldOffset(0)]
        public readonly DateTimeOffset DateTimeOffset;

        public SqlValuePayload(long value)
        {
            this = default;
            Scalar = value;
        }

        public int RangeStart => (int)(Scalar >> 32);

        public int RangeLength => (int)Scalar;

        public static SqlValuePayload FromRange(int start, int length) =>
          new(((long)start << 32) | (uint)length);

        public SqlValuePayload(decimal value)
        {
            this = default;
            Decimal = value;
        }

        public SqlValuePayload(Guid value)
        {
            this = default;
            Guid = value;
        }

        public SqlValuePayload(DateTimeOffset value)
        {
            this = default;
            DateTimeOffset = value;
        }
    }
}

public enum SqlValueKind : byte
{
    Null,
    Boolean,
    Int16,
    Int32,
    Int64,
    Single,
    Double,
    Decimal,
    String,
    Bytes,
    ReadOnlyMemory,
    Guid,
    DateOnly,
    TimeOnly,
    DateTime,
    DateTimeOffset,
    JsonDocument,
    JsonElement,
    Object,
}
