using System.Buffers.Binary;
using System.Collections;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Internal;

internal sealed class PgRowDecoder : ISqlRowDecoder
{
    private readonly Utf8StringCache _strings;
    private readonly Utf8BytesCache _bytes;
    private readonly PgTypeRegistry _typeRegistry;

    internal PgRowDecoder(
        int stringCacheCapacity,
        int stringCacheMaximumByteLength,
        PgTypeRegistry? typeRegistry = null)
        : this(
            stringCacheCapacity,
            stringCacheMaximumByteLength,
            stringCacheCapacity,
            stringCacheMaximumByteLength,
            typeRegistry)
    {
    }

    internal PgRowDecoder(
        int stringCacheCapacity,
        int stringCacheMaximumByteLength,
        int utf8BytesCacheCapacity,
        int utf8BytesCacheMaximumByteLength,
        PgTypeRegistry? typeRegistry = null)
    {
        _typeRegistry = typeRegistry ?? new PgTypeRegistry();
        _strings = new Utf8StringCache(
          stringCacheCapacity,
          stringCacheMaximumByteLength);
        _bytes = new Utf8BytesCache(
          utf8BytesCacheCapacity,
          utf8BytesCacheMaximumByteLength);
    }

    public int GetFieldCount(ReadOnlyMemory<byte> row) =>
      GetFieldCount(row.Span);

    internal static int GetFieldCount(ReadOnlySpan<byte> row)
    {
        Ensure(row, 0, sizeof(short));
        return BinaryPrimitives.ReadUInt16BigEndian(row);
    }

    public bool IsNull(ReadOnlyMemory<byte> row, int ordinal) =>
      GetField(row, ordinal).IsNull;

    public object? DecodeObject(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureFormat(column, typeof(object));
        var field = GetField(row, ordinal);
        if (field.IsNull)
        {
            return null;
        }

        if (_typeRegistry.HasCodecs &&
            column.Format == SqlDataFormat.Binary &&
            _typeRegistry.TryDecode(column.TypeId, field.Value, out var registered))
        {
            return registered;
        }

        if (CanDecodeAsString(column))
        {
            return _strings.GetString(field.Value.Span);
        }

        return column.TypeId switch
        {
            16 => BoxedScalarCache.Box(
              DecodeBooleanValue(column.Format, field.Value.Span)),
            21 => BoxedScalarCache.Box(
              DecodeInt16Value(column.Format, field.Value.Span)),
            23 => BoxedScalarCache.Box(
              DecodeInt32Value(column.Format, field.Value.Span)),
            20 => BoxedScalarCache.Box(
              DecodeInt64Value(column.Format, field.Value.Span)),
            _ => DecodeProviderValue(column, field.Value),
        };
    }

    private object? DecodeProviderValue(SqlColumn column, ReadOnlyMemory<byte> value)
    {
        if (column.Format == SqlDataFormat.Binary &&
            _typeRegistry.TryDecode(column.TypeId, value, out var decoded))
        {
            return decoded;
        }

        return column.Format == SqlDataFormat.Binary
          ? PgBinaryCodec.Decode(column.TypeId, value)
          : PgTextCodec.Decode(column.TypeId, value);
    }

    public bool DecodeBoolean(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 16, typeof(bool));
        var field = GetRequiredField(row, ordinal);
        return DecodeBooleanValue(column.Format, field.Value.Span);
    }

    public bool? DecodeNullableBoolean(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 16, typeof(bool?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeBooleanValue(column.Format, field.Value.Span);
    }

    public short DecodeInt16(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 21, typeof(short));
        var field = GetRequiredField(row, ordinal);
        return DecodeInt16Value(column.Format, field.Value.Span);
    }

    public short? DecodeNullableInt16(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 21, typeof(short?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeInt16Value(column.Format, field.Value.Span);
    }

    public int DecodeInt32(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 23, typeof(int));
        var field = GetRequiredField(row, ordinal);
        return DecodeInt32Value(column.Format, field.Value.Span);
    }

    public int? DecodeNullableInt32(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 23, typeof(int?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeInt32Value(column.Format, field.Value.Span);
    }

    public long DecodeInt64(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 20, typeof(long));
        var field = GetRequiredField(row, ordinal);
        return DecodeInt64Value(column.Format, field.Value.Span);
    }

    public long? DecodeNullableInt64(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 20, typeof(long?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeInt64Value(column.Format, field.Value.Span);
    }

    public float DecodeFloat(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 700, typeof(float));
        var field = GetRequiredField(row, ordinal);
        return DecodeFloatValue(column.Format, field.Value.Span);
    }

    public float? DecodeNullableFloat(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 700, typeof(float?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeFloatValue(column.Format, field.Value.Span);
    }

    public double DecodeDouble(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 701, typeof(double));
        var field = GetRequiredField(row, ordinal);
        return DecodeDoubleValue(column.Format, field.Value.Span);
    }

    public double? DecodeNullableDouble(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 701, typeof(double?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeDoubleValue(column.Format, field.Value.Span);
    }

    public decimal DecodeDecimal(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1700, typeof(decimal));
        var field = GetRequiredField(row, ordinal);
        return DecodeDecimalValue(column.Format, field.Value.Span);
    }

    public decimal? DecodeNullableDecimal(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1700, typeof(decimal?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeDecimalValue(column.Format, field.Value.Span);
    }

    public string? DecodeString(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var field = GetField(row, ordinal);
        if (column.Format == SqlDataFormat.Binary &&
            _typeRegistry.CanDecode(column.TypeId, typeof(string)))
        {
            if (field.IsNull)
            {
                return null;
            }

            _typeRegistry.TryDecode(column.TypeId, field.Value, out var decoded);
            return decoded is null
                ? null
                : decoded as string ??
                    throw new InvalidCastException(
                        $"PostgreSQL type OID {column.TypeId} does not decode as System.String.");
        }

        EnsureStringType(column, typeof(string));
        return field.IsNull ? null : _strings.GetString(field.Value.Span);
    }

    public byte[]? DecodeBytes(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var field = GetField(row, ordinal);
        if (field.IsNull)
        {
            return null;
        }

        if (column.TypeId == 17 && IsKnownFormat(column.Format))
        {
            return column.Format == SqlDataFormat.Binary
              ? PgBinaryCodec.DecodeBytes(field.Value.Span)
              : PgTextCodec.DecodeBytes(field.Value.Span);
        }

        EnsureStringType(column, typeof(byte[]));
        return field.Value.ToArray();
    }

    public ReadOnlyMemory<byte> DecodeReadOnlyMemory(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var field = GetRequiredField(row, ordinal);
        if (column.TypeId == 17 && IsKnownFormat(column.Format))
        {
            return column.Format == SqlDataFormat.Binary
              ? field.Value
              : PgTextCodec.DecodeBytes(field.Value.Span);
        }

        EnsureStringType(column, typeof(ReadOnlyMemory<byte>));
        return _bytes.GetBytes(field.Value.Span);
    }

    public ReadOnlyMemory<byte>? DecodeNullableReadOnlyMemory(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var field = GetField(row, ordinal);
        if (field.IsNull)
        {
            return null;
        }

        if (column.TypeId == 17 && IsKnownFormat(column.Format))
        {
            return column.Format == SqlDataFormat.Binary
              ? field.Value
              : PgTextCodec.DecodeBytes(field.Value.Span);
        }

        EnsureStringType(column, typeof(ReadOnlyMemory<byte>?));
        return _bytes.GetBytes(field.Value.Span);
    }

    public Guid DecodeGuid(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 2950, typeof(Guid));
        var field = GetRequiredField(row, ordinal);
        return DecodeGuidValue(column.Format, field.Value.Span);
    }

    public Guid? DecodeNullableGuid(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 2950, typeof(Guid?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeGuidValue(column.Format, field.Value.Span);
    }

    public DateOnly DecodeDateOnly(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1082, typeof(DateOnly));
        var field = GetRequiredField(row, ordinal);
        return DecodeDateOnlyValue(column.Format, field.Value.Span);
    }

    public DateOnly? DecodeNullableDateOnly(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1082, typeof(DateOnly?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeDateOnlyValue(column.Format, field.Value.Span);
    }

    public TimeOnly DecodeTimeOnly(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1083, typeof(TimeOnly));
        var field = GetRequiredField(row, ordinal);
        return DecodeTimeOnlyValue(column.Format, field.Value.Span);
    }

    public TimeOnly? DecodeNullableTimeOnly(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1083, typeof(TimeOnly?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeTimeOnlyValue(column.Format, field.Value.Span);
    }

    public DateTime DecodeDateTime(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1114, typeof(DateTime));
        var field = GetRequiredField(row, ordinal);
        return DecodeDateTimeValue(column.Format, field.Value.Span);
    }

    public DateTime? DecodeNullableDateTime(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1114, typeof(DateTime?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeDateTimeValue(column.Format, field.Value.Span);
    }

    public DateTimeOffset DecodeDateTimeOffset(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1184, typeof(DateTimeOffset));
        var field = GetRequiredField(row, ordinal);
        return DecodeDateTimeOffsetValue(
          column.Format,
          field.Value.Span);
    }

    public DateTimeOffset? DecodeNullableDateTimeOffset(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1184, typeof(DateTimeOffset?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeDateTimeOffsetValue(
            column.Format,
            field.Value.Span);
    }

    public JsonElement DecodeJsonElement(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureJsonType(column, typeof(JsonElement));
        var field = GetRequiredField(row, ordinal);
        return DecodeJsonValue(column, field.Value);
    }

    public JsonElement? DecodeNullableJsonElement(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureJsonType(column, typeof(JsonElement?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodeJsonValue(column, field.Value);
    }

    public TElement[]? DecodeArray<TElement>(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureArrayType(column, typeof(TElement[]));
        var field = GetField(row, ordinal);
        if (field.IsNull)
        {
            return null;
        }

        return column.Format == SqlDataFormat.Binary
                    ? PgBinaryCodec.DecodeArray<TElement>(column.TypeId, field.Value)
                    : PgTextCodec.DecodeArray<TElement>(column.TypeId, field.Value);
    }

    public T Decode<T>(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column,
        bool copyReadOnlyMemory)
    {
        if (_typeRegistry.HasCodecs &&
            column.Format == SqlDataFormat.Binary &&
            TryDecodeRegistered(row, ordinal, column, out T registered))
        {
            return registered;
        }

        if (typeof(T) == typeof(string))
        {
            var value = DecodeString(row, ordinal, column);
            return Unsafe.As<string?, T>(ref value);
        }

        if (typeof(T) == typeof(object))
        {
            return (T)DecodeObject(row, ordinal, column)!;
        }

        if (typeof(T) == typeof(byte[]))
        {
            var value = DecodeBytes(row, ordinal, column);
            return Unsafe.As<byte[]?, T>(ref value);
        }

        if (typeof(T) == typeof(int))
        {
            var value = DecodeInt32(row, ordinal, column);
            return Unsafe.As<int, T>(ref value);
        }

        if (typeof(T) == typeof(Guid))
        {
            var value = DecodeGuid(row, ordinal, column);
            return Unsafe.As<Guid, T>(ref value);
        }

        if (typeof(T) == typeof(PgPoint))
        {
            var value = DecodePgPoint(row, ordinal, column);
            return Unsafe.As<PgPoint, T>(ref value);
        }

        if (typeof(T) == typeof(long))
        {
            var value = DecodeInt64(row, ordinal, column);
            return Unsafe.As<long, T>(ref value);
        }

        if (typeof(T) == typeof(bool))
        {
            var value = DecodeBoolean(row, ordinal, column);
            return Unsafe.As<bool, T>(ref value);
        }

        if (typeof(T) == typeof(short))
        {
            var value = DecodeInt16(row, ordinal, column);
            return Unsafe.As<short, T>(ref value);
        }

        if (typeof(T) == typeof(float))
        {
            var value = DecodeFloat(row, ordinal, column);
            return Unsafe.As<float, T>(ref value);
        }

        if (typeof(T) == typeof(double))
        {
            var value = DecodeDouble(row, ordinal, column);
            return Unsafe.As<double, T>(ref value);
        }

        if (typeof(T) == typeof(decimal))
        {
            var value = DecodeDecimal(row, ordinal, column);
            return Unsafe.As<decimal, T>(ref value);
        }

        if (typeof(T) == typeof(DateOnly))
        {
            var value = DecodeDateOnly(row, ordinal, column);
            return Unsafe.As<DateOnly, T>(ref value);
        }

        if (typeof(T) == typeof(TimeOnly))
        {
            var value = DecodeTimeOnly(row, ordinal, column);
            return Unsafe.As<TimeOnly, T>(ref value);
        }

        if (typeof(T) == typeof(DateTime))
        {
            var value = DecodeDateTime(row, ordinal, column);
            return Unsafe.As<DateTime, T>(ref value);
        }

        if (typeof(T) == typeof(DateTimeOffset))
        {
            var value = DecodeDateTimeOffset(row, ordinal, column);
            return Unsafe.As<DateTimeOffset, T>(ref value);
        }

        if (typeof(T) == typeof(ReadOnlyMemory<byte>))
        {
            var value = DecodeReadOnlyMemory(row, ordinal, column);
            if (copyReadOnlyMemory)
            {
                value = value.ToArray();
            }

            return Unsafe.As<ReadOnlyMemory<byte>, T>(ref value);
        }

        if (typeof(T) == typeof(JsonElement))
        {
            var value = DecodeJsonElement(row, ordinal, column);
            return Unsafe.As<JsonElement, T>(ref value);
        }

        if (typeof(T) == typeof(int?))
        {
            var value = DecodeNullableInt32(row, ordinal, column);
            return Unsafe.As<int?, T>(ref value);
        }

        if (typeof(T) == typeof(long?))
        {
            var value = DecodeNullableInt64(row, ordinal, column);
            return Unsafe.As<long?, T>(ref value);
        }

        if (typeof(T) == typeof(bool?))
        {
            var value = DecodeNullableBoolean(row, ordinal, column);
            return Unsafe.As<bool?, T>(ref value);
        }

        if (typeof(T) == typeof(short?))
        {
            var value = DecodeNullableInt16(row, ordinal, column);
            return Unsafe.As<short?, T>(ref value);
        }

        if (typeof(T) == typeof(float?))
        {
            var value = DecodeNullableFloat(row, ordinal, column);
            return Unsafe.As<float?, T>(ref value);
        }

        if (typeof(T) == typeof(double?))
        {
            var value = DecodeNullableDouble(row, ordinal, column);
            return Unsafe.As<double?, T>(ref value);
        }

        if (typeof(T) == typeof(decimal?))
        {
            var value = DecodeNullableDecimal(row, ordinal, column);
            return Unsafe.As<decimal?, T>(ref value);
        }

        if (typeof(T) == typeof(Guid?))
        {
            var value = DecodeNullableGuid(row, ordinal, column);
            return Unsafe.As<Guid?, T>(ref value);
        }

        if (typeof(T) == typeof(DateOnly?))
        {
            var value = DecodeNullableDateOnly(row, ordinal, column);
            return Unsafe.As<DateOnly?, T>(ref value);
        }

        if (typeof(T) == typeof(TimeOnly?))
        {
            var value = DecodeNullableTimeOnly(row, ordinal, column);
            return Unsafe.As<TimeOnly?, T>(ref value);
        }

        if (typeof(T) == typeof(DateTime?))
        {
            var value = DecodeNullableDateTime(row, ordinal, column);
            return Unsafe.As<DateTime?, T>(ref value);
        }

        if (typeof(T) == typeof(DateTimeOffset?))
        {
            var value = DecodeNullableDateTimeOffset(row, ordinal, column);
            return Unsafe.As<DateTimeOffset?, T>(ref value);
        }

        if (typeof(T) == typeof(ReadOnlyMemory<byte>?))
        {
            var value = DecodeNullableReadOnlyMemory(row, ordinal, column);
            if (copyReadOnlyMemory && value.HasValue)
            {
                value = value.Value.ToArray();
            }

            return Unsafe.As<ReadOnlyMemory<byte>?, T>(ref value);
        }

        if (typeof(T) == typeof(JsonElement?))
        {
            var value = DecodeNullableJsonElement(row, ordinal, column);
            return Unsafe.As<JsonElement?, T>(ref value);
        }

        if (typeof(T) == typeof(PgNumeric))
        {
            var value = DecodePgNumeric(row, ordinal, column);
            return Unsafe.As<PgNumeric, T>(ref value);
        }

        if (typeof(T) == typeof(PgMoney))
        {
            var value = DecodePgMoney(row, ordinal, column);
            return Unsafe.As<PgMoney, T>(ref value);
        }

        if (typeof(T) == typeof(PgInterval))
        {
            var value = DecodePgInterval(row, ordinal, column);
            return Unsafe.As<PgInterval, T>(ref value);
        }

        if (typeof(T) == typeof(PgTimeWithTimeZone))
        {
            var value = DecodePgTimeWithTimeZone(row, ordinal, column);
            return Unsafe.As<PgTimeWithTimeZone, T>(ref value);
        }

        if (typeof(T) == typeof(PgLineSegment))
        {
            var value = DecodePgLineSegment(row, ordinal, column);
            return Unsafe.As<PgLineSegment, T>(ref value);
        }

        if (typeof(T) == typeof(PgPath))
        {
            var value = DecodePgPath(row, ordinal, column);
            return Unsafe.As<PgPath?, T>(ref value);
        }

        if (typeof(T) == typeof(PgBox))
        {
            var value = DecodePgBox(row, ordinal, column);
            return Unsafe.As<PgBox, T>(ref value);
        }

        if (typeof(T) == typeof(PgPolygon))
        {
            var value = DecodePgPolygon(row, ordinal, column);
            return Unsafe.As<PgPolygon?, T>(ref value);
        }

        if (typeof(T) == typeof(PgLine))
        {
            var value = DecodePgLine(row, ordinal, column);
            return Unsafe.As<PgLine, T>(ref value);
        }

        if (typeof(T) == typeof(PgCidr))
        {
            var value = DecodePgCidr(row, ordinal, column);
            return Unsafe.As<PgCidr, T>(ref value);
        }

        if (typeof(T) == typeof(PgCircle))
        {
            var value = DecodePgCircle(row, ordinal, column);
            return Unsafe.As<PgCircle, T>(ref value);
        }

        if (typeof(T) == typeof(PgInet))
        {
            var value = DecodePgInet(row, ordinal, column);
            return Unsafe.As<PgInet, T>(ref value);
        }

        if (typeof(T) == typeof(PgNumeric?))
        {
            var value = DecodeNullablePgNumeric(row, ordinal, column);
            return Unsafe.As<PgNumeric?, T>(ref value);
        }

        if (typeof(T) == typeof(PgMoney?))
        {
            var value = DecodeNullablePgMoney(row, ordinal, column);
            return Unsafe.As<PgMoney?, T>(ref value);
        }

        if (typeof(T) == typeof(PgInterval?))
        {
            var value = DecodeNullablePgInterval(row, ordinal, column);
            return Unsafe.As<PgInterval?, T>(ref value);
        }

        if (typeof(T) == typeof(PgTimeWithTimeZone?))
        {
            var value = DecodeNullablePgTimeWithTimeZone(row, ordinal, column);
            return Unsafe.As<PgTimeWithTimeZone?, T>(ref value);
        }

        if (typeof(T) == typeof(PgPoint?))
        {
            var value = DecodeNullablePgPoint(row, ordinal, column);
            return Unsafe.As<PgPoint?, T>(ref value);
        }

        if (typeof(T) == typeof(PgLineSegment?))
        {
            var value = DecodeNullablePgLineSegment(row, ordinal, column);
            return Unsafe.As<PgLineSegment?, T>(ref value);
        }

        if (typeof(T) == typeof(PgBox?))
        {
            var value = DecodeNullablePgBox(row, ordinal, column);
            return Unsafe.As<PgBox?, T>(ref value);
        }

        if (typeof(T) == typeof(PgLine?))
        {
            var value = DecodeNullablePgLine(row, ordinal, column);
            return Unsafe.As<PgLine?, T>(ref value);
        }

        if (typeof(T) == typeof(PgCidr?))
        {
            var value = DecodeNullablePgCidr(row, ordinal, column);
            return Unsafe.As<PgCidr?, T>(ref value);
        }

        if (typeof(T) == typeof(PgCircle?))
        {
            var value = DecodeNullablePgCircle(row, ordinal, column);
            return Unsafe.As<PgCircle?, T>(ref value);
        }

        if (typeof(T) == typeof(PgInet?))
        {
            var value = DecodeNullablePgInet(row, ordinal, column);
            return Unsafe.As<PgInet?, T>(ref value);
        }

        return DecodeAlternative<T>(row, ordinal, column);
    }

    private static T DecodeAlternative<T>(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var requestedType = typeof(T);

        if (typeof(T) == typeof(byte) || typeof(T) == typeof(byte?))
        {
            EnsureType(column, 21, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            return CastAlternative<T, byte>(checked((byte)DecodeInt16Value(column.Format, bytes)));
        }

        if (typeof(T) == typeof(sbyte) || typeof(T) == typeof(sbyte?))
        {
            EnsureType(column, 21, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            return CastAlternative<T, sbyte>(checked((sbyte)DecodeInt16Value(column.Format, bytes)));
        }

        if (typeof(T) == typeof(Half) || typeof(T) == typeof(Half?))
        {
            EnsureType(column, 700, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            return CastAlternative<T, Half>(checked((Half)DecodeFloatValue(column.Format, bytes)));
        }

        if (typeof(T) == typeof(BigInteger) || typeof(T) == typeof(BigInteger?))
        {
            EnsureType(column, 1700, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            return CastAlternative<T, BigInteger>(DecodeBigIntegerValue(column.Format, bytes));
        }

        if (typeof(T) == typeof(Int128) || typeof(T) == typeof(Int128?))
        {
            EnsureType(column, 1700, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            return CastAlternative<T, Int128>(checked((Int128)DecodeBigIntegerValue(column.Format, bytes)));
        }

        if (typeof(T) == typeof(UInt128) || typeof(T) == typeof(UInt128?))
        {
            EnsureType(column, 1700, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            return CastAlternative<T, UInt128>(checked((UInt128)DecodeBigIntegerValue(column.Format, bytes)));
        }

        if (typeof(T) == typeof(TimeSpan) || typeof(T) == typeof(TimeSpan?))
        {
            EnsureOneOfTypes(column, requestedType, 1083, 1186);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            TimeSpan duration = column.TypeId == 1083
              ? DecodeTimeOnlyValue(column.Format, bytes).ToTimeSpan()
              : column.Format == SqlDataFormat.Binary
                ? PgBinaryCodec.DecodeTimeSpan(bytes)
                : PgTextCodec.DecodeTimeSpan(bytes);
            return CastAlternative<T, TimeSpan>(duration);
        }

        if (typeof(T) == typeof(char) || typeof(T) == typeof(char?))
        {
            EnsureStringType(column, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            return CastAlternative<T, char>(PgTextCodec.DecodeChar(bytes));
        }

        if (typeof(T) == typeof(char[]))
        {
            EnsureStringType(column, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            return (T)(object)PgTextCodec.DecodeChars(bytes);
        }

        if (typeof(T) == typeof(IPAddress))
        {
            EnsureType(column, 869, requestedType);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            IPAddress address = column.Format == SqlDataFormat.Binary
              ? PgBinaryCodec.DecodeIPAddress(bytes)
              : PgTextCodec.DecodeIPAddress(bytes);
            return (T)(object)address;
        }

        if (typeof(T) == typeof(PhysicalAddress))
        {
            EnsureOneOfTypes(column, requestedType, 774, 829);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            PhysicalAddress physicalAddress = column.Format == SqlDataFormat.Binary
              ? PgBinaryCodec.DecodePhysicalAddress(bytes)
              : PgTextCodec.DecodePhysicalAddress(bytes);
            return (T)(object)physicalAddress;
        }

        if (typeof(T) == typeof(BitArray))
        {
            EnsureOneOfTypes(column, requestedType, 1560, 1562);
            if (!TryGetAlternativeBytes<T>(row, ordinal, out var bytes))
            {
                return default!;
            }

            BitArray bits = column.Format == SqlDataFormat.Binary
              ? PgBinaryCodec.DecodeBitArray(bytes)
              : PgTextCodec.DecodeBitArray(bytes);
            return (T)(object)bits;
        }

        throw CannotRead(column, requestedType);
    }

    private static bool TryGetAlternativeBytes<T>(
        ReadOnlyMemory<byte> row,
        int ordinal,
        out ReadOnlySpan<byte> bytes)
    {
        var field = GetField(row, ordinal);
        if (field.IsNull)
        {
            if (default(T) is null)
            {
                bytes = default;
                return false;
            }

            throw new InvalidCastException($"Column {ordinal} contains NULL.");
        }

        bytes = field.Value.Span;
        return true;
    }

    private static T CastAlternative<T, TValue>(TValue value)
      where TValue : struct
    {
        if (typeof(T) == typeof(TValue))
        {
            return Unsafe.As<TValue, T>(ref value);
        }

        TValue? nullable = value;
        return Unsafe.As<TValue?, T>(ref nullable);
    }

    private static BigInteger DecodeBigIntegerValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeBigInteger(value)
        : PgTextCodec.DecodeBigInteger(value);

    internal void DisableCache()
    {
        _strings.Disable();
        _bytes.Disable();
    }

    internal static PgNumeric DecodePgNumeric(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1700, typeof(PgNumeric));
        var field = GetRequiredField(row, ordinal);
        return DecodePgNumericValue(column.Format, field.Value.Span);
    }

    internal static PgMoney DecodePgMoney(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 790, typeof(PgMoney));
        var field = GetRequiredField(row, ordinal);
        return DecodePgMoneyValue(column.Format, field.Value.Span);
    }

    internal static PgInterval DecodePgInterval(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1186, typeof(PgInterval));
        var field = GetRequiredField(row, ordinal);
        return DecodePgIntervalValue(column.Format, field.Value.Span);
    }

    internal static PgTimeWithTimeZone DecodePgTimeWithTimeZone(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1266, typeof(PgTimeWithTimeZone));
        var field = GetRequiredField(row, ordinal);
        return DecodePgTimeWithTimeZoneValue(
          column.Format,
          field.Value.Span);
    }

    internal static PgPoint DecodePgPoint(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 600, typeof(PgPoint));
        var field = GetRequiredField(row, ordinal);
        return DecodePgPointValue(column.Format, field.Value.Span);
    }

    internal static PgLineSegment DecodePgLineSegment(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 601, typeof(PgLineSegment));
        var field = GetRequiredField(row, ordinal);
        return DecodePgLineSegmentValue(
          column.Format,
          field.Value.Span);
    }

    internal static PgPath? DecodePgPath(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 602, typeof(PgPath));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgPathValue(column.Format, field.Value.Span);
    }

    internal static PgBox DecodePgBox(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 603, typeof(PgBox));
        var field = GetRequiredField(row, ordinal);
        return DecodePgBoxValue(column.Format, field.Value.Span);
    }

    internal static PgPolygon? DecodePgPolygon(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 604, typeof(PgPolygon));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgPolygonValue(column.Format, field.Value.Span);
    }

    internal static PgLine DecodePgLine(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 628, typeof(PgLine));
        var field = GetRequiredField(row, ordinal);
        return DecodePgLineValue(column.Format, field.Value.Span);
    }

    internal static PgCidr DecodePgCidr(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 650, typeof(PgCidr));
        var field = GetRequiredField(row, ordinal);
        return DecodePgCidrValue(column.Format, field.Value.Span);
    }

    internal static PgCircle DecodePgCircle(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 718, typeof(PgCircle));
        var field = GetRequiredField(row, ordinal);
        return DecodePgCircleValue(column.Format, field.Value.Span);
    }

    internal static PgInet DecodePgInet(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 869, typeof(PgInet));
        var field = GetRequiredField(row, ordinal);
        return DecodePgInetValue(column.Format, field.Value.Span);
    }

    private static PgNumeric? DecodeNullablePgNumeric(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1700, typeof(PgNumeric?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgNumericValue(column.Format, field.Value.Span);
    }

    private static PgMoney? DecodeNullablePgMoney(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 790, typeof(PgMoney?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgMoneyValue(column.Format, field.Value.Span);
    }

    private static PgInterval? DecodeNullablePgInterval(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 1186, typeof(PgInterval?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgIntervalValue(column.Format, field.Value.Span);
    }

    private static PgTimeWithTimeZone?
      DecodeNullablePgTimeWithTimeZone(
          ReadOnlyMemory<byte> row,
          int ordinal,
          SqlColumn column)
    {
        EnsureType(column, 1266, typeof(PgTimeWithTimeZone?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgTimeWithTimeZoneValue(
            column.Format,
            field.Value.Span);
    }

    private static PgPoint? DecodeNullablePgPoint(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 600, typeof(PgPoint?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgPointValue(column.Format, field.Value.Span);
    }

    private static PgLineSegment? DecodeNullablePgLineSegment(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 601, typeof(PgLineSegment?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgLineSegmentValue(
            column.Format,
            field.Value.Span);
    }

    private static PgBox? DecodeNullablePgBox(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 603, typeof(PgBox?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgBoxValue(column.Format, field.Value.Span);
    }

    private static PgLine? DecodeNullablePgLine(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 628, typeof(PgLine?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgLineValue(column.Format, field.Value.Span);
    }

    private static PgCidr? DecodeNullablePgCidr(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 650, typeof(PgCidr?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgCidrValue(column.Format, field.Value.Span);
    }

    private static PgCircle? DecodeNullablePgCircle(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 718, typeof(PgCircle?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgCircleValue(column.Format, field.Value.Span);
    }

    private static PgInet? DecodeNullablePgInet(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        EnsureType(column, 869, typeof(PgInet?));
        var field = GetField(row, ordinal);
        return field.IsNull
          ? null
          : DecodePgInetValue(column.Format, field.Value.Span);
    }

    // A registered codec wins over the built-in decoders for binary columns.
    private bool TryDecodeRegistered<T>(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column,
        out T value)
    {
        var field = GetField(row, ordinal);
        if (field.IsNull)
        {
            var targetType = Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T);
            if (!_typeRegistry.CanDecode(column.TypeId, targetType))
            {
                value = default!;
                return false;
            }

            if (default(T) is not null)
            {
                throw new InvalidCastException($"Column {ordinal} contains NULL.");
            }

            value = default!;
            return true;
        }

        if (!_typeRegistry.TryDecode(column.TypeId, field.Value, out var registeredValue))
        {
            value = default!;
            return false;
        }

        if (registeredValue is null)
        {
            var targetType = Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T);
            if (!_typeRegistry.CanDecode(column.TypeId, typeof(T)) &&
                !_typeRegistry.CanDecode(column.TypeId, targetType))
            {
                throw new InvalidCastException(
                    $"PostgreSQL type OID {column.TypeId} decoded as NULL and cannot be read as {typeof(T).FullName}.");
            }

            if (default(T) is not null)
            {
                throw new InvalidCastException(
                    $"PostgreSQL type OID {column.TypeId} decoded as NULL, which cannot be assigned to {typeof(T).FullName}.");
            }

            value = default!;
            return true;
        }

        value = registeredValue is T typed
          ? typed
          : throw new InvalidCastException(
              $"PostgreSQL type OID {column.TypeId} decodes as {registeredValue.GetType().FullName}, not {typeof(T).FullName}.");
        return true;
    }

    private static Field GetRequiredField(
        ReadOnlyMemory<byte> row,
        int ordinal)
    {
        var field = GetField(row, ordinal);
        if (field.IsNull)
        {
            throw new InvalidCastException(
              $"Column {ordinal} contains NULL.");
        }

        return field;
    }

    private static uint s_mutationEpoch = 1;

    [ThreadStatic]
    private static RowCursor t_cursor;

    private struct RowCursor
    {
        public byte[]? Array;
        public uint Epoch;
        public int RowOffset;
        public int RowLength;
        public int Count;
        public int LastOrdinal;
        public int LastPos;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void NotifyBufferMutated() =>
        Interlocked.Increment(ref s_mutationEpoch);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Field GetField(
        ReadOnlyMemory<byte> row,
        int ordinal)
    {
        var span = row.Span;
        Ensure(span, 0, sizeof(short));
        int count = BinaryPrimitives.ReadUInt16BigEndian(span);
        if ((uint)ordinal >= (uint)count)
        {
            ThrowOrdinalOutOfRange();
        }

        if (ordinal == 0)
        {
            Ensure(span, sizeof(short), sizeof(int));
            var len0 = BinaryPrimitives.ReadInt32BigEndian(span[sizeof(short)..]);
            if (len0 < 0)
            {
                return new Field(default, IsNull: true);
            }

            Ensure(span, sizeof(short) + sizeof(int), len0);
            return new Field(row.Slice(sizeof(short) + sizeof(int), len0), IsNull: false);
        }

        if (ordinal == 1)
        {
            Ensure(span, sizeof(short), sizeof(int));
            var len0 = BinaryPrimitives.ReadInt32BigEndian(span[sizeof(short)..]);
            var pos1 = sizeof(short) + sizeof(int);
            if (len0 >= 0)
            {
                Ensure(span, pos1, len0);
                pos1 += len0;
            }

            Ensure(span, pos1, sizeof(int));
            var len1 = BinaryPrimitives.ReadInt32BigEndian(span[pos1..]);
            pos1 += sizeof(int);
            if (len1 < 0)
            {
                return new Field(default, IsNull: true);
            }

            Ensure(span, pos1, len1);
            return new Field(row.Slice(pos1, len1), IsNull: false);
        }

        return GetFieldCached(row, span, count, ordinal);
    }

    private static Field GetFieldCached(
        ReadOnlyMemory<byte> row,
        ReadOnlySpan<byte> span,
        int count,
        int ordinal)
    {
        var startOrdinal = 0;
        var position = sizeof(short);
        var hasSegment = System.Runtime.InteropServices.MemoryMarshal.TryGetArray(row, out var segment) &&
                         segment.Array is not null;
        var epoch = Volatile.Read(ref s_mutationEpoch);
        ref var cursor = ref t_cursor;
        if (hasSegment &&
            cursor.Epoch == epoch &&
            ReferenceEquals(cursor.Array, segment.Array) &&
            cursor.RowOffset == segment.Offset &&
            cursor.RowLength == segment.Count &&
            cursor.Count == count &&
            ordinal >= cursor.LastOrdinal &&
            (uint)cursor.LastPos <= (uint)span.Length)
        {
            startOrdinal = cursor.LastOrdinal;
            position = cursor.LastPos;
        }

        for (var i = startOrdinal; i < count; i++)
        {
            var headerPos = position;
            Ensure(span, position, sizeof(int));
            var length = BinaryPrimitives.ReadInt32BigEndian(span[position..]);
            position += sizeof(int);
            if (length < 0)
            {
                if (i == ordinal)
                {
                    if (hasSegment)
                    {
                        cursor.Array = segment.Array;
                        cursor.Epoch = epoch;
                        cursor.RowOffset = segment.Offset;
                        cursor.RowLength = segment.Count;
                        cursor.Count = count;
                        cursor.LastOrdinal = ordinal;
                        cursor.LastPos = headerPos;
                    }

                    return new Field(default, IsNull: true);
                }

                continue;
            }

            Ensure(span, position, length);
            if (i == ordinal)
            {
                if (hasSegment)
                {
                    cursor.Array = segment.Array;
                    cursor.Epoch = epoch;
                    cursor.RowOffset = segment.Offset;
                    cursor.RowLength = segment.Count;
                    cursor.Count = count;
                    cursor.LastOrdinal = ordinal;
                    cursor.LastPos = headerPos;
                }

                return new Field(
                  row.Slice(position, length),
                  IsNull: false);
            }

            position += length;
        }

        throw new InvalidDataException(
          "PostgreSQL row ended before the requested field.");
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void ThrowOrdinalOutOfRange() =>
        throw new ArgumentOutOfRangeException("ordinal");

    private static bool DecodeBooleanValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeBoolean(value)
        : PgTextCodec.DecodeBoolean(value);

    private static short DecodeInt16Value(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeInt16(value)
        : PgTextCodec.DecodeInt16(value);

    private static int DecodeInt32Value(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeInt32(value)
        : PgTextCodec.DecodeInt32(value);

    private static long DecodeInt64Value(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeInt64(value)
        : PgTextCodec.DecodeInt64(value);

    private static float DecodeFloatValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeFloat(value)
        : PgTextCodec.DecodeFloat(value);

    private static double DecodeDoubleValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeDouble(value)
        : PgTextCodec.DecodeDouble(value);

    private static decimal DecodeDecimalValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeDecimal(value)
        : PgTextCodec.DecodeDecimal(value);

    private static Guid DecodeGuidValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeGuid(value)
        : PgTextCodec.DecodeGuid(value);

    private static DateOnly DecodeDateOnlyValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeDateOnly(value)
        : PgTextCodec.DecodeDateOnly(value);

    private static TimeOnly DecodeTimeOnlyValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeTimeOnly(value)
        : PgTextCodec.DecodeTimeOnly(value);

    private static DateTime DecodeDateTimeValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeDateTime(value)
        : PgTextCodec.DecodeDateTime(value);

    private static DateTimeOffset DecodeDateTimeOffsetValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeDateTimeOffset(value)
        : PgTextCodec.DecodeDateTimeOffset(value);

    private static JsonElement DecodeJsonValue(
        SqlColumn column,
        ReadOnlyMemory<byte> value) =>
      column.Format == SqlDataFormat.Binary
        ? column.TypeId == 3802
          ? PgBinaryCodec.DecodeJsonb(value)
          : PgBinaryCodec.DecodeJson(value)
        : PgTextCodec.DecodeJson(value);

    private static PgNumeric DecodePgNumericValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeNumeric(value)
        : PgTextCodec.DecodeNumeric(value);

    private static PgMoney DecodePgMoneyValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeMoney(value)
        : PgTextCodec.DecodeMoney(value);

    private static PgInterval DecodePgIntervalValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeInterval(value)
        : PgTextCodec.DecodeInterval(value);

    private static PgTimeWithTimeZone
      DecodePgTimeWithTimeZoneValue(
          SqlDataFormat format,
          ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeTimeWithTimeZone(value)
        : PgTextCodec.DecodeTimeWithTimeZone(value);

    private static PgPoint DecodePgPointValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodePoint(value)
        : PgTextCodec.DecodePoint(value);

    private static PgLineSegment DecodePgLineSegmentValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeLineSegment(value)
        : PgTextCodec.DecodeLineSegment(value);

    private static PgPath DecodePgPathValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodePath(value)
        : PgTextCodec.DecodePath(value);

    private static PgBox DecodePgBoxValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeBox(value)
        : PgTextCodec.DecodeBox(value);

    private static PgPolygon DecodePgPolygonValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodePolygon(value)
        : PgTextCodec.DecodePolygon(value);

    private static PgLine DecodePgLineValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeLine(value)
        : PgTextCodec.DecodeLine(value);

    private static PgCidr DecodePgCidrValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeCidr(value)
        : PgTextCodec.DecodeCidr(value);

    private static PgCircle DecodePgCircleValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeCircle(value)
        : PgTextCodec.DecodeCircle(value);

    private static PgInet DecodePgInetValue(
        SqlDataFormat format,
        ReadOnlySpan<byte> value) =>
      format == SqlDataFormat.Binary
        ? PgBinaryCodec.DecodeInet(value)
        : PgTextCodec.DecodeInet(value);

    private static bool IsStringType(uint typeId) =>
      typeId is 18 or 19 or 25 or 705 or 1042 or 1043 or 3614 or 3615 ||
      typeId is not (
        16 or 17 or 20 or 21 or 23 or 26 or 114 or 142 or 600 or 601 or
        602 or 603 or 604 or 628 or 650 or 700 or 701 or 718 or 774 or
        790 or 829 or 869 or 1082 or 1083 or 1114 or 1184 or 1186 or
        1266 or 1560 or 1562 or 1700 or 2278 or 2950 or 3802 or
        1000 or 1001 or 1002 or 1003 or 1005 or 1007 or 1009 or 1014 or 1015 or
        1016 or 1017 or 1018 or 1019 or 1020 or 1021 or 1022 or 1027 or
        1040 or 1041 or 1115 or 1182 or 1183 or 1185 or 1187 or 1231 or 1270 or
        199 or 629 or 651 or 719 or 775 or 791 or 1561 or 1563 or 2951 or 3807);

    private static bool IsArrayType(uint typeId) =>
      typeId is
        1000 or 1001 or 1002 or 1003 or 1005 or 1007 or 1009 or 1014 or 1015 or
        1016 or 1017 or 1018 or 1019 or 1020 or 1021 or 1022 or 1027 or
        1040 or 1041 or 1115 or 1182 or 1183 or 1185 or 1187 or 1231 or 1270 or
        199 or 629 or 651 or 719 or 775 or 791 or 1561 or 1563 or 2951 or 3807;

    private static bool CanDecodeAsString(SqlColumn column) =>
      IsKnownFormat(column.Format) &&
      (column.Format == SqlDataFormat.Text &&
       IsStringType(column.TypeId) ||
       column.TypeId is 18 or 19 or 25 or 1042 or 1043);

    private static void EnsureType(
        SqlColumn column,
        uint expectedTypeId,
        Type requestedType)
    {
        if (column.TypeId != expectedTypeId ||
            !IsKnownFormat(column.Format))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static void EnsureOneOfTypes(
        SqlColumn column,
        Type requestedType,
        uint firstTypeId,
        uint secondTypeId)
    {
        if (column.TypeId != firstTypeId &&
            column.TypeId != secondTypeId ||
            !IsKnownFormat(column.Format))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static void EnsureStringType(
        SqlColumn column,
        Type requestedType)
    {
        if (!CanDecodeAsString(column))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static void EnsureJsonType(
        SqlColumn column,
        Type requestedType)
    {
        if (column.TypeId is not (114 or 3802) ||
            !IsKnownFormat(column.Format))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static void EnsureArrayType(
        SqlColumn column,
        Type requestedType)
    {
        if (!IsArrayType(column.TypeId) ||
            !IsKnownFormat(column.Format))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static void EnsureFormat(
        SqlColumn column,
        Type requestedType)
    {
        if (!IsKnownFormat(column.Format))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static bool IsKnownFormat(SqlDataFormat format) =>
      format is SqlDataFormat.Text or SqlDataFormat.Binary;

    private static InvalidCastException CannotRead(
        SqlColumn column,
        Type requestedType) =>
      new(
        $"PostgreSQL type OID {column.TypeId} in {column.Format} format " +
        $"cannot be read as {requestedType.FullName}.");

    private static void Ensure(
        ReadOnlySpan<byte> value,
        int position,
        int length)
    {
        if (length < 0 ||
            position < 0 ||
            position > value.Length - length)
        {
            throw new InvalidDataException(
              "PostgreSQL row is truncated.");
        }
    }

    private readonly record struct Field(
        ReadOnlyMemory<byte> Value,
        bool IsNull);
}
