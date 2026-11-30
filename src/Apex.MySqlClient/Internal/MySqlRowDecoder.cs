using System.Buffers;
using System.Buffers.Binary;
using System.Collections;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient.Internal;

/// <summary>
/// Decodes the rows of one result set. An instance is bound to the column definitions and to
/// the protocol, text for COM_QUERY and binary for prepared statements.
/// </summary>
internal sealed class MySqlRowDecoder : ISqlRowDecoder
{
    private const sbyte BytePrefixedWidth = -1;
    private const sbyte LengthEncodedWidth = -2;
    private const int PooledJsonLimit = 1024 * 1024;
    private static uint s_mutationEpoch = 1;

    [ThreadStatic]
    private static FieldCursor t_cursor;

    private struct FieldCursor
    {
        public byte[]? Array;
        public MySqlRowDecoder? Decoder;
        public uint Epoch;
        public int RowOffset;
        public int RowLength;
        public int LastOrdinal;
        public int LastOffset;
        public int LastLength;
        public int NextPosition;
        public bool LastIsNull;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void NotifyBufferMutated() =>
        Interlocked.Increment(ref s_mutationEpoch);

    private readonly Utf8StringCache _strings;
    private readonly MySqlZeroDateBehavior _zeroDates;
    private MySqlColumnMetadata[] _metadata = [];
    private SqlColumn[] _columns = [];
    private SqlRowContext _context;
    private bool _binary;
    private int _nullBitmapLength;
    private sbyte[] _binaryWidths = [];

    internal MySqlRowDecoder(Utf8StringCache strings, MySqlZeroDateBehavior zeroDates)
    {
        _strings = strings;
        _zeroDates = zeroDates;
        _context = new SqlRowContext([], SqlColumnOrdinalMap.Empty, this);
    }

    internal SqlColumn[] Columns => _columns;

    internal SqlRowContext Context => _context;

    internal MySqlColumnMetadata[] Metadata => _metadata;

    internal bool IsBinary => _binary;

    internal int FieldCount => _metadata.Length;

    internal void SetColumns(MySqlColumnMetadata[] metadata, bool binary)
    {
        _metadata = metadata;
        _binary = binary;
        _nullBitmapLength = (metadata.Length + 9) / 8;
        SqlColumn[] columns = metadata.Length == 0 ? [] : new SqlColumn[metadata.Length];
        var widths = binary && metadata.Length > 0 ? new sbyte[metadata.Length] : [];
        for (var i = 0; i < columns.Length; i++)
        {
            columns[i] = MySqlColumnCodec.ToColumn(metadata[i], binary);
            if (binary)
            {
                widths[i] = GetBinaryWidth(metadata[i].Type);
            }
        }

        _columns = columns;
        _binaryWidths = widths;
        _context = new SqlRowContext(columns, SqlColumnOrdinalMapCache.GetOrAdd(columns), this);
    }

    /// <summary>
    /// Classifies how a non-NULL binary protocol value is framed: a fixed byte count, a one byte
    /// length prefix (temporal types), or a length encoded integer prefix.
    /// </summary>
    private static sbyte GetBinaryWidth(MySqlType type) =>
      type switch
      {
          MySqlType.Tiny => 1,
          MySqlType.Short or MySqlType.Year => 2,
          MySqlType.Int24 or MySqlType.Long or MySqlType.Float => 4,
          MySqlType.LongLong or MySqlType.Double => 8,
          MySqlType.Null => 0,
          MySqlType.Date or MySqlType.NewDate or
          MySqlType.DateTime or MySqlType.DateTime2 or
          MySqlType.Timestamp or MySqlType.Timestamp2 or
          MySqlType.Time or MySqlType.Time2 => BytePrefixedWidth,
          _ => LengthEncodedWidth,
      };

    /// <summary>
    /// Checks that a row packet holds exactly one well-formed value per column, so later field
    /// reads cannot run past it. Binary rows are walked with the per-column width table, and
    /// temporal length prefixes are checked here so a malformed row fails on the receive path.
    /// </summary>
    internal void ValidateRow(ReadOnlySpan<byte> row)
    {
        int position;
        if (_binary)
        {
            var baseOffset = 1 + _nullBitmapLength;
            if (row.Length < baseOffset || row[0] != MySqlProtocol.OkHeader)
            {
                throw new InvalidDataException("MySQL binary row header is invalid.");
            }

            var bitmap = row.Slice(1, _nullBitmapLength);
            var widths = _binaryWidths;
            position = baseOffset;
            for (var i = 0; i < widths.Length; i++)
            {
                if (IsNullInBitmap(bitmap, i))
                {
                    continue;
                }

                var width = widths[i];
                if (width >= 0)
                {
                    position += width;
                }
                else if (width == BytePrefixedWidth)
                {
                    var length = ReadPrefix(row, position);
                    ValidateTemporalLength(_metadata[i].Type, length);
                    position += 1 + length;
                }
                else
                {
                    position = SkipLengthEncoded(row, position);
                }
            }

            if (position > row.Length)
            {
                throw TruncatedRow();
            }

            if (position != row.Length)
            {
                throw new InvalidDataException("MySQL binary row has trailing data.");
            }

            return;
        }

        position = 0;
        for (var i = 0; i < _metadata.Length; i++)
        {
            position = SkipLengthEncoded(row, position);
        }

        if (position > row.Length)
        {
            throw TruncatedRow();
        }

        if (position != row.Length)
        {
            throw new InvalidDataException("MySQL text row has trailing data.");
        }
    }

    private static void ValidateTemporalLength(MySqlType type, byte length)
    {
        switch (type)
        {
            case MySqlType.Date:
            case MySqlType.NewDate:
                if (length is not (0 or 4))
                {
                    throw new InvalidDataException($"Invalid MySQL binary DATE length {length}.");
                }

                break;
            case MySqlType.Time:
            case MySqlType.Time2:
                if (length is not (0 or 8 or 12))
                {
                    throw new InvalidDataException($"Invalid MySQL binary TIME length {length}.");
                }

                break;
            default:
                if (length is not (0 or 4 or 7 or 11))
                {
                    throw new InvalidDataException($"Invalid MySQL binary DATETIME length {length}.");
                }

                break;
        }
    }

    public int GetFieldCount(ReadOnlyMemory<byte> row) => _metadata.Length;

    internal int GetFieldCount(ReadOnlySpan<byte> _) => _metadata.Length;

    public bool IsNull(ReadOnlyMemory<byte> row, int ordinal)
    {
        if (_binary)
        {
            if ((uint)ordinal >= (uint)_metadata.Length)
            {
                throw new ArgumentOutOfRangeException(nameof(ordinal));
            }

            if (_zeroDates != MySqlZeroDateBehavior.Null ||
                !IsTemporalZeroType(_metadata[ordinal].Type))
            {
                var span = row.Span;
                var baseOffset = 1 + _nullBitmapLength;
                if (span.Length < baseOffset || span[0] != MySqlProtocol.OkHeader)
                {
                    throw new InvalidDataException("MySQL binary row header is invalid.");
                }

                return IsNullInBitmap(span.Slice(1, _nullBitmapLength), ordinal);
            }
        }

        var value = GetField(row, ordinal, out var isNull);
        return isNull || IsNullZeroDate(value, ordinal);
    }

    public object? DecodeObject(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(object));
        var value = GetField(row, ordinal, out var isNull);
        if (isNull)
        {
            return null;
        }

        var unsigned = metadata.IsUnsigned;
        switch (metadata.Type)
        {
            case MySqlType.Tiny:
                return unsigned
                  ? BoxedScalarCache.Box(checked((byte)ReadUInt64(value, metadata)))
                  : BoxedScalarCache.Box(checked((sbyte)ReadInt64(value, metadata)));
            case MySqlType.Short:
                return unsigned
                  ? BoxedScalarCache.Box(checked((ushort)ReadUInt64(value, metadata)))
                  : BoxedScalarCache.Box(checked((short)ReadInt64(value, metadata)));
            case MySqlType.Year:
                return BoxedScalarCache.Box(checked((int)ReadInt64(value, metadata)));
            case MySqlType.Int24:
            case MySqlType.Long:
                return unsigned
                  ? BoxedScalarCache.Box(checked((uint)ReadUInt64(value, metadata)))
                  : BoxedScalarCache.Box(checked((int)ReadInt64(value, metadata)));
            case MySqlType.LongLong:
                return unsigned
                  ? BoxedScalarCache.Box(ReadUInt64(value, metadata))
                  : BoxedScalarCache.Box(ReadInt64(value, metadata));
            case MySqlType.Bit:
                return BoxedScalarCache.Box(MySqlValueCodec.ParseBit(value));
            case MySqlType.Float:
                return _binary
                  ? BitConverter.Int32BitsToSingle(ReadBinaryInt32(value))
                  : MySqlValueCodec.ParseSingle(value);
            case MySqlType.Double:
                return _binary
                  ? BitConverter.Int64BitsToDouble(ReadBinaryInt64(value))
                  : MySqlValueCodec.ParseDouble(value);
            case MySqlType.Decimal:
            case MySqlType.NewDecimal:
                return MySqlDecimal.Parse(value);
            case MySqlType.Date:
            case MySqlType.NewDate:
                return DecodeDateObject(value);
            case MySqlType.DateTime:
            case MySqlType.DateTime2:
            case MySqlType.Timestamp:
            case MySqlType.Timestamp2:
                return DecodeDateTimeObject(value);
            case MySqlType.Time:
            case MySqlType.Time2:
                return DecodeTime(value);
            case MySqlType.Json:
                return DecodeJson(value);
            case MySqlType.Null:
                return null;
            case MySqlType.Geometry:
            case MySqlType.Vector:
                return value.ToArray();
            default:
                return IsBinaryContent(metadata)
                  ? value.ToArray()
                  : _strings.GetString(value);
        }
    }

    internal object? DecodeObject(ReadOnlyMemory<byte> row, int ordinal) =>
      DecodeObject(row, ordinal, _columns[ordinal]);

    public bool DecodeBoolean(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureSignedType(ordinal, column, typeof(bool), MySqlType.Tiny);
        return ReadInt64(GetRequiredField(row, ordinal), metadata) != 0;
    }

    public bool? DecodeNullableBoolean(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureSignedType(ordinal, column, typeof(bool?), MySqlType.Tiny);
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : ReadInt64(value, metadata) != 0;
    }

    public short DecodeInt16(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureSignedIntegerType(ordinal, column, typeof(short));
        return checked((short)ReadInt64(GetRequiredField(row, ordinal), metadata));
    }

    public short? DecodeNullableInt16(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureSignedIntegerType(ordinal, column, typeof(short?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : checked((short)ReadInt64(value, metadata));
    }

    public int DecodeInt32(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureSignedIntegerType(ordinal, column, typeof(int));
        return checked((int)ReadInt64(GetRequiredField(row, ordinal), metadata));
    }

    public int? DecodeNullableInt32(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureSignedIntegerType(ordinal, column, typeof(int?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : checked((int)ReadInt64(value, metadata));
    }

    public long DecodeInt64(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureSignedIntegerType(ordinal, column, typeof(long));
        return ReadInt64(GetRequiredField(row, ordinal), metadata);
    }

    public long? DecodeNullableInt64(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureSignedIntegerType(ordinal, column, typeof(long?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : ReadInt64(value, metadata);
    }

    public float DecodeFloat(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureNumericType(ordinal, column, typeof(float));
        return (float)ReadDouble(GetRequiredField(row, ordinal), metadata);
    }

    public float? DecodeNullableFloat(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureNumericType(ordinal, column, typeof(float?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : (float)ReadDouble(value, metadata);
    }

    public double DecodeDouble(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureNumericType(ordinal, column, typeof(double));
        return ReadDouble(GetRequiredField(row, ordinal), metadata);
    }

    public double? DecodeNullableDouble(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureNumericType(ordinal, column, typeof(double?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : ReadDouble(value, metadata);
    }

    public decimal DecodeDecimal(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureNumericType(ordinal, column, typeof(decimal));
        return ReadDecimal(GetRequiredField(row, ordinal), metadata);
    }

    public decimal? DecodeNullableDecimal(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureNumericType(ordinal, column, typeof(decimal?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : ReadDecimal(value, metadata);
    }

    public string? DecodeString(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(string));
        EnsureStringType(metadata, column, typeof(string));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : _strings.GetString(value);
    }

    public byte[]? DecodeBytes(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(byte[]));
        EnsureBytesType(metadata, column, typeof(byte[]));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : value.ToArray();
    }

    public ReadOnlyMemory<byte> DecodeReadOnlyMemory(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(ReadOnlyMemory<byte>));
        EnsureBytesType(metadata, column, typeof(ReadOnlyMemory<byte>));
        return GetRequiredFieldMemory(row, ordinal);
    }

    public ReadOnlyMemory<byte>? DecodeNullableReadOnlyMemory(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(ReadOnlyMemory<byte>?));
        EnsureBytesType(metadata, column, typeof(ReadOnlyMemory<byte>?));
        var value = GetFieldMemory(row, ordinal, out var isNull);
        return isNull ? null : value;
    }

    public Guid DecodeGuid(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(Guid));
        EnsureGuidType(metadata, column, typeof(Guid));
        return ReadGuid(GetRequiredField(row, ordinal), metadata);
    }

    public Guid? DecodeNullableGuid(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(Guid?));
        EnsureGuidType(metadata, column, typeof(Guid?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : ReadGuid(value, metadata);
    }

    public DateOnly DecodeDateOnly(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureDateType(ordinal, column, typeof(DateOnly));
        return ReadDateOnly(GetRequiredField(row, ordinal), metadata);
    }

    public DateOnly? DecodeNullableDateOnly(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureDateType(ordinal, column, typeof(DateOnly?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull || IsNullZeroDate(value, ordinal) ? null : ReadDateOnly(value, metadata);
    }

    public TimeOnly DecodeTimeOnly(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureTimeType(ordinal, column, typeof(TimeOnly));
        return ReadTimeOnly(GetRequiredField(row, ordinal), metadata);
    }

    public TimeOnly? DecodeNullableTimeOnly(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureTimeType(ordinal, column, typeof(TimeOnly?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull || IsNullZeroDate(value, ordinal) ? null : ReadTimeOnly(value, metadata);
    }

    public DateTime DecodeDateTime(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureDateType(ordinal, column, typeof(DateTime));
        return ReadDateTime(GetRequiredField(row, ordinal), metadata);
    }

    public DateTime? DecodeNullableDateTime(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureDateType(ordinal, column, typeof(DateTime?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull || IsNullZeroDate(value, ordinal) ? null : ReadDateTime(value, metadata);
    }

    public DateTimeOffset DecodeDateTimeOffset(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureDateType(ordinal, column, typeof(DateTimeOffset));
        return new DateTimeOffset(ReadDateTime(GetRequiredField(row, ordinal), metadata), TimeSpan.Zero);
    }

    public DateTimeOffset? DecodeNullableDateTimeOffset(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata =
          EnsureDateType(ordinal, column, typeof(DateTimeOffset?));
        var value = GetField(row, ordinal, out var isNull);
        return isNull || IsNullZeroDate(value, ordinal)
          ? null
          : new DateTimeOffset(ReadDateTime(value, metadata), TimeSpan.Zero);
    }

    public JsonElement DecodeJsonElement(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        _ = EnsureType(ordinal, column, typeof(JsonElement), MySqlType.Json);
        return DecodeJson(GetRequiredField(row, ordinal));
    }

    public JsonElement? DecodeNullableJsonElement(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        _ = EnsureType(ordinal, column, typeof(JsonElement?), MySqlType.Json);
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : DecodeJson(value);
    }

    public TElement[]? DecodeArray<TElement>(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        _ = EnsureColumn(ordinal, column, typeof(TElement[]));
        throw CannotRead(column, typeof(TElement[]));
    }

    public T Decode<T>(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column,
        bool copyReadOnlyMemory)
    {
        if (IsNull(row, ordinal))
        {
            return default(T) is null
              ? default!
              : throw new InvalidCastException($"Column {ordinal} contains NULL.");
        }

        if ((MySqlType)column.TypeId == MySqlType.Json &&
            TypedDecoder<T>.s_kind is not (
              TypedDecoderKind.String or
              TypedDecoderKind.JsonElement or
              TypedDecoderKind.NullableJsonElement or
              TypedDecoderKind.Object))
        {
            _ = EnsureType(ordinal, column, typeof(T), MySqlType.Json);
            var json = GetRequiredField(row, ordinal);
            return DecodeJsonValue<T>(json, ordinal);
        }

        var kind = TypedDecoder<T>.s_kind;
        switch (kind)
        {
            case TypedDecoderKind.Boolean:
                return Cast<bool, T>(DecodeBoolean(row, ordinal, column));
            case TypedDecoderKind.NullableBoolean:
                return Cast<bool?, T>(DecodeNullableBoolean(row, ordinal, column));
            case TypedDecoderKind.Int16:
                return Cast<short, T>(DecodeInt16(row, ordinal, column));
            case TypedDecoderKind.NullableInt16:
                return Cast<short?, T>(DecodeNullableInt16(row, ordinal, column));
            case TypedDecoderKind.Int32:
                return Cast<int, T>(DecodeInt32(row, ordinal, column));
            case TypedDecoderKind.NullableInt32:
                return Cast<int?, T>(DecodeNullableInt32(row, ordinal, column));
            case TypedDecoderKind.Int64:
                return Cast<long, T>(DecodeInt64(row, ordinal, column));
            case TypedDecoderKind.NullableInt64:
                return Cast<long?, T>(DecodeNullableInt64(row, ordinal, column));
            case TypedDecoderKind.Float:
                return Cast<float, T>(DecodeFloat(row, ordinal, column));
            case TypedDecoderKind.NullableFloat:
                return Cast<float?, T>(DecodeNullableFloat(row, ordinal, column));
            case TypedDecoderKind.Double:
                return Cast<double, T>(DecodeDouble(row, ordinal, column));
            case TypedDecoderKind.NullableDouble:
                return Cast<double?, T>(DecodeNullableDouble(row, ordinal, column));
            case TypedDecoderKind.Decimal:
                return Cast<decimal, T>(DecodeDecimal(row, ordinal, column));
            case TypedDecoderKind.NullableDecimal:
                return Cast<decimal?, T>(DecodeNullableDecimal(row, ordinal, column));
            case TypedDecoderKind.String:
                return Cast<string?, T>(DecodeString(row, ordinal, column));
            case TypedDecoderKind.Bytes:
                return Cast<byte[]?, T>(DecodeBytes(row, ordinal, column));
            case TypedDecoderKind.ReadOnlyMemory:
                {
                    var value = DecodeReadOnlyMemory(row, ordinal, column);
                    if (copyReadOnlyMemory)
                    {
                        value = value.ToArray();
                    }

                    return Cast<ReadOnlyMemory<byte>, T>(value);
                }
            case TypedDecoderKind.NullableReadOnlyMemory:
                {
                    var value =
                      DecodeNullableReadOnlyMemory(row, ordinal, column);
                    if (copyReadOnlyMemory && value.HasValue)
                    {
                        value = value.Value.ToArray();
                    }

                    return Cast<ReadOnlyMemory<byte>?, T>(value);
                }
            case TypedDecoderKind.Guid:
                return Cast<Guid, T>(DecodeGuid(row, ordinal, column));
            case TypedDecoderKind.NullableGuid:
                return Cast<Guid?, T>(DecodeNullableGuid(row, ordinal, column));
            case TypedDecoderKind.DateOnly:
                return Cast<DateOnly, T>(DecodeDateOnly(row, ordinal, column));
            case TypedDecoderKind.NullableDateOnly:
                return Cast<DateOnly?, T>(DecodeNullableDateOnly(row, ordinal, column));
            case TypedDecoderKind.TimeOnly:
                return Cast<TimeOnly, T>(DecodeTimeOnly(row, ordinal, column));
            case TypedDecoderKind.NullableTimeOnly:
                return Cast<TimeOnly?, T>(DecodeNullableTimeOnly(row, ordinal, column));
            case TypedDecoderKind.DateTime:
                return Cast<DateTime, T>(DecodeDateTime(row, ordinal, column));
            case TypedDecoderKind.NullableDateTime:
                return Cast<DateTime?, T>(DecodeNullableDateTime(row, ordinal, column));
            case TypedDecoderKind.DateTimeOffset:
                return Cast<DateTimeOffset, T>(DecodeDateTimeOffset(row, ordinal, column));
            case TypedDecoderKind.NullableDateTimeOffset:
                return Cast<DateTimeOffset?, T>(DecodeNullableDateTimeOffset(row, ordinal, column));
            case TypedDecoderKind.JsonElement:
                return Cast<JsonElement, T>(DecodeJsonElement(row, ordinal, column));
            case TypedDecoderKind.NullableJsonElement:
                return Cast<JsonElement?, T>(DecodeNullableJsonElement(row, ordinal, column));
            case TypedDecoderKind.Object:
                return (T)DecodeObject(row, ordinal, column)!;
            case TypedDecoderKind.MySqlDecimal:
                return Cast<MySqlDecimal, T>(DecodeMySqlDecimal(row, ordinal, column));
            case TypedDecoderKind.NullableMySqlDecimal:
                return Cast<MySqlDecimal?, T>(DecodeNullableMySqlDecimal(row, ordinal, column));
            case TypedDecoderKind.SByte:
                return Cast<sbyte, T>(DecodeSByte(row, ordinal, column));
            case TypedDecoderKind.NullableSByte:
                return Cast<sbyte?, T>(DecodeNullableSByte(row, ordinal, column));
            case TypedDecoderKind.Byte:
                return Cast<byte, T>(DecodeByte(row, ordinal, column));
            case TypedDecoderKind.NullableByte:
                return Cast<byte?, T>(DecodeNullableByte(row, ordinal, column));
            case TypedDecoderKind.UInt16:
                return Cast<ushort, T>(DecodeUInt16(row, ordinal, column));
            case TypedDecoderKind.NullableUInt16:
                return Cast<ushort?, T>(DecodeNullableUInt16(row, ordinal, column));
            case TypedDecoderKind.UInt32:
                return Cast<uint, T>(DecodeUInt32(row, ordinal, column));
            case TypedDecoderKind.NullableUInt32:
                return Cast<uint?, T>(DecodeNullableUInt32(row, ordinal, column));
            case TypedDecoderKind.UInt64:
                return Cast<ulong, T>(DecodeUInt64(row, ordinal, column));
            case TypedDecoderKind.NullableUInt64:
                return Cast<ulong?, T>(DecodeNullableUInt64(row, ordinal, column));
            case TypedDecoderKind.TimeSpan:
                return Cast<TimeSpan, T>(DecodeTimeSpan(row, ordinal, column));
            case TypedDecoderKind.NullableTimeSpan:
                return Cast<TimeSpan?, T>(DecodeNullableTimeSpan(row, ordinal, column));
            case TypedDecoderKind.Half:
            case TypedDecoderKind.NullableHalf:
            case TypedDecoderKind.BigInteger:
            case TypedDecoderKind.NullableBigInteger:
            case TypedDecoderKind.Int128:
            case TypedDecoderKind.NullableInt128:
            case TypedDecoderKind.UInt128:
            case TypedDecoderKind.NullableUInt128:
            case TypedDecoderKind.Char:
            case TypedDecoderKind.NullableChar:
            case TypedDecoderKind.Chars:
            case TypedDecoderKind.IPAddress:
            case TypedDecoderKind.PhysicalAddress:
            case TypedDecoderKind.BitArray:
                return DecodeAlternative<T>(row, ordinal, column, kind);
            default:
                throw CannotRead(column, typeof(T));
        }
    }

    private T DecodeAlternative<T>(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column,
        TypedDecoderKind kind)
    {
        var requestedType = typeof(T);
        var metadata = EnsureColumn(ordinal, column, requestedType);
        switch (kind)
        {
            case TypedDecoderKind.Half:
            case TypedDecoderKind.NullableHalf:
                _ = EnsureType(ordinal, column, requestedType, MySqlType.Float);
                break;
            case TypedDecoderKind.BigInteger:
            case TypedDecoderKind.NullableBigInteger:
            case TypedDecoderKind.Int128:
            case TypedDecoderKind.NullableInt128:
            case TypedDecoderKind.UInt128:
            case TypedDecoderKind.NullableUInt128:
                _ = EnsureType(
                  ordinal,
                  column,
                  requestedType,
                  MySqlType.Decimal,
                  MySqlType.NewDecimal);
                break;
            case TypedDecoderKind.Char:
            case TypedDecoderKind.NullableChar:
            case TypedDecoderKind.Chars:
            case TypedDecoderKind.IPAddress:
                EnsureStringType(metadata, column, requestedType);
                break;
            case TypedDecoderKind.PhysicalAddress:
                EnsureBytesType(metadata, column, requestedType);
                break;
            case TypedDecoderKind.BitArray:
                _ = EnsureType(ordinal, column, requestedType, MySqlType.Bit);
                break;
            default:
                throw CannotRead(column, requestedType);
        }

        var bytes = GetRequiredField(row, ordinal);
        switch (kind)
        {
            case TypedDecoderKind.Half:
            case TypedDecoderKind.NullableHalf:
                return CastAlternative<T, Half>(checked((Half)ReadDouble(bytes, metadata)));
            case TypedDecoderKind.BigInteger:
            case TypedDecoderKind.NullableBigInteger:
                                return CastAlternative<T, BigInteger>(
                                    DecodeIntegralNumeric(bytes, column, requestedType));
            case TypedDecoderKind.Int128:
            case TypedDecoderKind.NullableInt128:
                                return CastAlternative<T, Int128>(checked((Int128)DecodeIntegralNumeric(
                                    bytes, column, requestedType)));
            case TypedDecoderKind.UInt128:
            case TypedDecoderKind.NullableUInt128:
                                return CastAlternative<T, UInt128>(checked((UInt128)DecodeIntegralNumeric(
                                    bytes, column, requestedType)));
            case TypedDecoderKind.Char:
            case TypedDecoderKind.NullableChar:
                string text = _strings.GetString(bytes);
                char character = text.Length == 1
                  ? text[0]
                  : throw CannotRead(column, requestedType);
                return CastAlternative<T, char>(character);
            case TypedDecoderKind.Chars:
                return (T)(object)_strings.GetString(bytes).ToCharArray();
            case TypedDecoderKind.IPAddress:
                return (T)(object)IPAddress.Parse(_strings.GetString(bytes));
            case TypedDecoderKind.PhysicalAddress:
                if (bytes.Length is not (6 or 8))
                {
                    throw CannotRead(column, requestedType);
                }

                return (T)(object)new PhysicalAddress(bytes.ToArray());
            case TypedDecoderKind.BitArray:
                int bitCount = checked((int)metadata.ColumnLength);
                if (bitCount is < 0 or > 64)
                {
                    throw CannotRead(column, requestedType);
                }

                ulong bitValue = MySqlValueCodec.ParseBit(bytes);
                var bits = new BitArray(bitCount);
                for (var i = 0; i < bitCount; i++)
                {
                    bits[i] = (bitValue & (1UL << (bitCount - 1 - i))) != 0;
                }

                return (T)(object)bits;
            default:
                throw CannotRead(column, requestedType);
        }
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

    private static BigInteger DecodeIntegralNumeric(
        ReadOnlySpan<byte> value,
        SqlColumn column,
        Type requestedType)
    {
        var numeric = MySqlDecimal.Parse(value);
        return numeric.Scale == 0
          ? numeric.UnscaledValue
          : throw CannotRead(column, requestedType);
    }

    internal T Decode<T>(ReadOnlyMemory<byte> row, int ordinal)
    {
        if ((uint)ordinal >= (uint)_columns.Length)
        {
            throw new ArgumentOutOfRangeException(nameof(ordinal));
        }

        return Decode<T>(row, ordinal, _columns[ordinal], copyReadOnlyMemory: false);
    }

    private MySqlDecimal DecodeMySqlDecimal(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        _ = EnsureType(ordinal, column, typeof(MySqlDecimal), MySqlType.Decimal, MySqlType.NewDecimal);
        return MySqlDecimal.Parse(GetRequiredField(row, ordinal));
    }

    private MySqlDecimal? DecodeNullableMySqlDecimal(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        _ = EnsureType(ordinal, column, typeof(MySqlDecimal?), MySqlType.Decimal, MySqlType.NewDecimal);
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : MySqlDecimal.Parse(value);
    }

    private sbyte DecodeSByte(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureSignedType(ordinal, column, typeof(sbyte), MySqlType.Tiny);
        return checked((sbyte)ReadInt64(GetRequiredField(row, ordinal), metadata));
    }

    private sbyte? DecodeNullableSByte(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureSignedType(ordinal, column, typeof(sbyte?), MySqlType.Tiny);
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : checked((sbyte)ReadInt64(value, metadata));
    }

    private byte DecodeByte(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureUnsignedType(ordinal, column, typeof(byte), MySqlType.Tiny);
        return checked((byte)ReadUInt64(GetRequiredField(row, ordinal), metadata));
    }

    private byte? DecodeNullableByte(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureUnsignedType(ordinal, column, typeof(byte?), MySqlType.Tiny);
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : checked((byte)ReadUInt64(value, metadata));
    }

    private ushort DecodeUInt16(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureUnsignedType(ordinal, column, typeof(ushort), MySqlType.Short);
        return checked((ushort)ReadUInt64(GetRequiredField(row, ordinal), metadata));
    }

    private ushort? DecodeNullableUInt16(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureUnsignedType(ordinal, column, typeof(ushort?), MySqlType.Short);
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : checked((ushort)ReadUInt64(value, metadata));
    }

    private uint DecodeUInt32(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureUnsignedType(ordinal, column, typeof(uint), MySqlType.Int24, MySqlType.Long);
        return checked((uint)ReadUInt64(GetRequiredField(row, ordinal), metadata));
    }

    private uint? DecodeNullableUInt32(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureUnsignedType(ordinal, column, typeof(uint?), MySqlType.Int24, MySqlType.Long);
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : checked((uint)ReadUInt64(value, metadata));
    }

    private ulong DecodeUInt64(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(ulong));
        if (metadata.Type != MySqlType.Bit &&
            (metadata.Type != MySqlType.LongLong || !metadata.IsUnsigned))
        {
            throw CannotRead(column, typeof(ulong));
        }

        return ReadUInt64(GetRequiredField(row, ordinal), metadata);
    }

    private ulong? DecodeNullableUInt64(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureColumn(ordinal, column, typeof(ulong?));
        if (metadata.Type != MySqlType.Bit &&
            (metadata.Type != MySqlType.LongLong || !metadata.IsUnsigned))
        {
            throw CannotRead(column, typeof(ulong?));
        }

        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : ReadUInt64(value, metadata);
    }

    private TimeSpan DecodeTimeSpan(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureType(ordinal, column, typeof(TimeSpan), MySqlType.Time, MySqlType.Time2);
        return ReadTimeSpan(GetRequiredField(row, ordinal), metadata);
    }

    private TimeSpan? DecodeNullableTimeSpan(
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var metadata = EnsureType(ordinal, column, typeof(TimeSpan?), MySqlType.Time, MySqlType.Time2);
        var value = GetField(row, ordinal, out var isNull);
        return isNull ? null : ReadTimeSpan(value, metadata);
    }

    private ReadOnlySpan<byte> GetRequiredField(ReadOnlyMemory<byte> row, int ordinal)
    {
        var value = GetField(row, ordinal, out var isNull);
        if (isNull || IsNullZeroDate(value, ordinal))
        {
            throw new InvalidCastException($"Column {ordinal} contains NULL.");
        }

        return value;
    }

    private ReadOnlyMemory<byte> GetRequiredFieldMemory(ReadOnlyMemory<byte> row, int ordinal)
    {
        var value = GetFieldMemory(row, ordinal, out var isNull);
        if (isNull)
        {
            throw new InvalidCastException($"Column {ordinal} contains NULL.");
        }

        return value;
    }

    private ReadOnlyMemory<byte> GetFieldMemory(
        ReadOnlyMemory<byte> row,
        int ordinal,
        out bool isNull)
    {
        var (offset, length) = LocateField(row, ordinal, out isNull);
        return isNull ? default : row.Slice(offset, length);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsTemporalZeroType(MySqlType type) =>
        type is MySqlType.Date or MySqlType.NewDate or MySqlType.DateTime or
            MySqlType.DateTime2 or MySqlType.Timestamp or MySqlType.Timestamp2;

    private bool IsNullZeroDate(ReadOnlySpan<byte> value, int ordinal) =>
      _zeroDates == MySqlZeroDateBehavior.Null &&
      IsZeroTemporal(value, _metadata[ordinal].Type);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private MySqlColumnMetadata EnsureColumn(
        int ordinal,
        SqlColumn column,
        Type requestedType)
    {
        if ((uint)ordinal >= (uint)_metadata.Length)
        {
            ThrowOrdinalOutOfRange();
        }

        ref readonly var expected = ref _columns[ordinal];
        if (!ReferenceEquals(column.Name, expected.Name) && column.Name != expected.Name ||
            column.TypeId != expected.TypeId ||
            column.TypeSize != expected.TypeSize ||
            column.TypeModifier != expected.TypeModifier ||
            column.Format != expected.Format)
        {
            throw CannotRead(column, requestedType);
        }

        return _metadata[ordinal];
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void ThrowOrdinalOutOfRange() =>
        throw new ArgumentOutOfRangeException("ordinal");

    private MySqlColumnMetadata EnsureType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1) =>
      EnsureTypeCore(ordinal, column, requestedType, type1, type1, type1, type1);

    private MySqlColumnMetadata EnsureType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1,
        MySqlType type2) =>
      EnsureTypeCore(ordinal, column, requestedType, type1, type2, type1, type1);

    private MySqlColumnMetadata EnsureType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1,
        MySqlType type2,
        MySqlType type3) =>
      EnsureTypeCore(ordinal, column, requestedType, type1, type2, type3, type1);

    private MySqlColumnMetadata EnsureType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1,
        MySqlType type2,
        MySqlType type3,
        MySqlType type4) =>
      EnsureTypeCore(ordinal, column, requestedType, type1, type2, type3, type4);

    private MySqlColumnMetadata EnsureTypeCore(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1,
        MySqlType type2,
        MySqlType type3,
        MySqlType type4)
    {
        var metadata = EnsureColumn(ordinal, column, requestedType);
        if (metadata.Type == MySqlType.Null)
        {
            return metadata;
        }

        if (metadata.Type != type1 &&
            metadata.Type != type2 &&
            metadata.Type != type3 &&
            metadata.Type != type4)
        {
            throw CannotRead(column, requestedType);
        }

        return metadata;
    }

    private MySqlColumnMetadata EnsureSignedType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1) =>
      EnsureSignedType(ordinal, column, requestedType, type1, type1, type1);

    private MySqlColumnMetadata EnsureSignedType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1,
        MySqlType type2) =>
      EnsureSignedType(ordinal, column, requestedType, type1, type2, type1);

    private MySqlColumnMetadata EnsureSignedType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1,
        MySqlType type2,
        MySqlType type3)
    {
        var metadata =
          EnsureType(ordinal, column, requestedType, type1, type2, type3);
        if (metadata.IsUnsigned)
        {
            throw CannotRead(column, requestedType);
        }

        return metadata;
    }

    private MySqlColumnMetadata EnsureSignedIntegerType(
        int ordinal,
        SqlColumn column,
        Type requestedType)
    {
        var metadata =
          EnsureColumn(ordinal, column, requestedType);
        if (metadata.Type == MySqlType.Null)
        {
            return metadata;
        }

        if (metadata.IsUnsigned && metadata.Type != MySqlType.Year ||
            metadata.Type is not (
              MySqlType.Tiny or
              MySqlType.Short or
              MySqlType.Int24 or
              MySqlType.Long or
              MySqlType.LongLong or
              MySqlType.Year))
        {
            throw CannotRead(column, requestedType);
        }

        return metadata;
    }

    private MySqlColumnMetadata EnsureNumericType(
        int ordinal,
        SqlColumn column,
        Type requestedType)
    {
        var metadata =
          EnsureColumn(ordinal, column, requestedType);
        if (metadata.Type is not (
          MySqlType.Null or
          MySqlType.Tiny or
          MySqlType.Short or
          MySqlType.Int24 or
          MySqlType.Long or
          MySqlType.LongLong or
          MySqlType.Year or
          MySqlType.Bit or
          MySqlType.Float or
          MySqlType.Double or
          MySqlType.Decimal or
          MySqlType.NewDecimal))
        {
            throw CannotRead(column, requestedType);
        }

        return metadata;
    }

    private MySqlColumnMetadata EnsureDateType(
        int ordinal,
        SqlColumn column,
        Type requestedType)
    {
        var metadata =
          EnsureColumn(ordinal, column, requestedType);
        if (metadata.Type is not (
          MySqlType.Null or
          MySqlType.Date or
          MySqlType.NewDate or
          MySqlType.DateTime or
          MySqlType.DateTime2 or
          MySqlType.Timestamp or
          MySqlType.Timestamp2))
        {
            throw CannotRead(column, requestedType);
        }

        return metadata;
    }

    private MySqlColumnMetadata EnsureTimeType(
        int ordinal,
        SqlColumn column,
        Type requestedType)
    {
        var metadata =
          EnsureColumn(ordinal, column, requestedType);
        if (metadata.Type is not (
          MySqlType.Null or
          MySqlType.Time or
          MySqlType.Time2 or
          MySqlType.DateTime or
          MySqlType.DateTime2 or
          MySqlType.Timestamp or
          MySqlType.Timestamp2))
        {
            throw CannotRead(column, requestedType);
        }

        return metadata;
    }

    private MySqlColumnMetadata EnsureUnsignedType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1) =>
      EnsureUnsignedType(ordinal, column, requestedType, type1, type1);

    private MySqlColumnMetadata EnsureUnsignedType(
        int ordinal,
        SqlColumn column,
        Type requestedType,
        MySqlType type1,
        MySqlType type2)
    {
        var metadata =
          EnsureType(ordinal, column, requestedType, type1, type2);
        if (metadata.Type == MySqlType.Null)
        {
            return metadata;
        }

        if (!metadata.IsUnsigned)
        {
            throw CannotRead(column, requestedType);
        }

        return metadata;
    }

    private static void EnsureStringType(
        MySqlColumnMetadata metadata,
        SqlColumn column,
        Type requestedType)
    {
        if (metadata.Type == MySqlType.Null)
        {
            return;
        }

        if (IsBinaryContent(metadata) || metadata.Type is not (
          MySqlType.VarChar or MySqlType.VarString or MySqlType.String or
          MySqlType.Enum or MySqlType.Set or MySqlType.Json or
          MySqlType.TinyBlob or MySqlType.Blob or MySqlType.MediumBlob or MySqlType.LongBlob))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static void EnsureBytesType(
        MySqlColumnMetadata metadata,
        SqlColumn column,
        Type requestedType)
    {
        if (metadata.Type == MySqlType.Null)
        {
            return;
        }

        if (!IsBinaryContent(metadata) &&
            metadata.Type is not (MySqlType.Bit or MySqlType.Geometry or MySqlType.Vector))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static void EnsureGuidType(
        MySqlColumnMetadata metadata,
        SqlColumn column,
        Type requestedType)
    {
        if (metadata.Type == MySqlType.Null)
        {
            return;
        }

        if (!IsBinaryContent(metadata) &&
            metadata.Type is not (MySqlType.VarChar or MySqlType.VarString or MySqlType.String))
        {
            throw CannotRead(column, requestedType);
        }
    }

    private static InvalidCastException CannotRead(SqlColumn column, Type requestedType) =>
      new(
        $"MySQL type 0x{column.TypeId:X2} ({column.Format}) cannot be read as " +
        $"{requestedType.FullName}.");

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static TTo Cast<TFrom, TTo>(TFrom value) =>
      Unsafe.As<TFrom, TTo>(ref value);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ReadOnlySpan<byte> GetField(ReadOnlyMemory<byte> row, int ordinal, out bool isNull)
    {
        var (offset, length) = LocateField(row, ordinal, out isNull);
        return isNull ? default : row.Span.Slice(offset, length);
    }

    private (int Offset, int Length) LocateField(ReadOnlyMemory<byte> row, int ordinal, out bool isNull)
    {
        if ((uint)ordinal >= (uint)_metadata.Length)
        {
            ThrowOrdinalOutOfRange();
        }

        var span = row.Span;
        return _binary
          ? LocateBinaryFieldCached(row, span, ordinal, out isNull)
          : LocateTextFieldCached(row, span, ordinal, out isNull);
    }

    /// <summary>Locates one field inside a row payload of the bound protocol.</summary>
    internal ReadOnlySpan<byte> GetField(ReadOnlySpan<byte> row, int ordinal, out bool isNull)
    {
        var (offset, length) = LocateField(row, ordinal, out isNull);
        return isNull ? default : row.Slice(offset, length);
    }

    /// <summary>
    /// Finds the offset and length of one field. Rows are validated when they are received, so the
    /// fields before <paramref name="ordinal"/> are skipped with a tight loop that only reads their
    /// length prefixes; the requested value itself is read with full validation.
    /// </summary>
    private (int Offset, int Length) LocateField(ReadOnlySpan<byte> row, int ordinal, out bool isNull)
    {
        if ((uint)ordinal >= (uint)_metadata.Length)
        {
            ThrowOrdinalOutOfRange();
        }

        return _binary
          ? LocateBinaryField(row, ordinal, out isNull)
          : LocateTextField(row, ordinal, out isNull);
    }

    private (int Offset, int Length) LocateTextFieldCached(
        ReadOnlyMemory<byte> row,
        ReadOnlySpan<byte> span,
        int ordinal,
        out bool isNull)
    {
        var startOrdinal = 0;
        var position = 0;
        var hasSegment = MemoryMarshal.TryGetArray(row, out var segment) && segment.Array is not null;
        var epoch = Volatile.Read(ref s_mutationEpoch);
        ref var cursor = ref t_cursor;
        if (hasSegment &&
            cursor.Epoch == epoch &&
            ReferenceEquals(cursor.Array, segment.Array) &&
            ReferenceEquals(cursor.Decoder, this) &&
            cursor.RowOffset == segment.Offset &&
            cursor.RowLength == segment.Count)
        {
            if (ordinal == cursor.LastOrdinal)
            {
                isNull = cursor.LastIsNull;
                return (cursor.LastOffset, cursor.LastLength);
            }

            if (ordinal > cursor.LastOrdinal && (uint)cursor.NextPosition <= (uint)span.Length)
            {
                startOrdinal = cursor.LastOrdinal + 1;
                position = cursor.NextPosition;
            }
        }

        for (var i = startOrdinal; i < ordinal; i++)
        {
            position = SkipLengthEncoded(span, position);
        }

        int valueOffset;
        int valueLength;
        int nextPosition;
        var first = ReadPrefix(span, position);
        if (first < MySqlProtocol.NullHeader)
        {
            valueOffset = position + 1;
            valueLength = first;
            nextPosition = valueOffset + first;
            if ((uint)nextPosition > (uint)span.Length)
            {
                throw TruncatedRow();
            }

            isNull = false;
        }
        else if (first == MySqlProtocol.NullHeader)
        {
            valueOffset = 0;
            valueLength = 0;
            nextPosition = position + 1;
            isNull = true;
        }
        else
        {
            MySqlPayloadReader reader = new(SliceFrom(span, position));
            var value = reader.ReadLengthEncodedSpan(out isNull);
            valueLength = value.Length;
            nextPosition = position + reader.Position;
            valueOffset = nextPosition - valueLength;
        }

        if (hasSegment)
        {
            cursor.Array = segment.Array;
            cursor.Decoder = this;
            cursor.Epoch = epoch;
            cursor.RowOffset = segment.Offset;
            cursor.RowLength = segment.Count;
            cursor.LastOrdinal = ordinal;
            cursor.LastOffset = valueOffset;
            cursor.LastLength = valueLength;
            cursor.NextPosition = nextPosition;
            cursor.LastIsNull = isNull;
        }

        return (valueOffset, valueLength);
    }

    private (int Offset, int Length) LocateBinaryFieldCached(
        ReadOnlyMemory<byte> row,
        ReadOnlySpan<byte> span,
        int ordinal,
        out bool isNull)
    {
        var baseOffset = 1 + _nullBitmapLength;
        if (span.Length < baseOffset || span[0] != MySqlProtocol.OkHeader)
        {
            throw new InvalidDataException("MySQL binary row header is invalid.");
        }

        var bitmap = span.Slice(1, _nullBitmapLength);
        if (IsNullInBitmap(bitmap, ordinal))
        {
            isNull = true;
            return default;
        }

        isNull = false;
        var startOrdinal = 0;
        var position = baseOffset;
        var hasSegment = MemoryMarshal.TryGetArray(row, out var segment) && segment.Array is not null;
        var epoch = Volatile.Read(ref s_mutationEpoch);
        ref var cursor = ref t_cursor;
        if (hasSegment &&
            cursor.Epoch == epoch &&
            ReferenceEquals(cursor.Array, segment.Array) &&
            ReferenceEquals(cursor.Decoder, this) &&
            cursor.RowOffset == segment.Offset &&
            cursor.RowLength == segment.Count)
        {
            if (ordinal == cursor.LastOrdinal)
            {
                return (cursor.LastOffset, cursor.LastLength);
            }

            if (ordinal > cursor.LastOrdinal && (uint)cursor.NextPosition <= (uint)span.Length)
            {
                startOrdinal = cursor.LastOrdinal + 1;
                position = cursor.NextPosition;
            }
        }

        var widths = _binaryWidths;
        for (var i = startOrdinal; i < ordinal; i++)
        {
            if (IsNullInBitmap(bitmap, i))
            {
                continue;
            }

            var width = widths[i];
            position = width switch
            {
                >= 0 => position + width,
                BytePrefixedWidth => position + 1 + ReadPrefix(span, position),
                _ => SkipLengthEncoded(span, position),
            };
        }

        MySqlPayloadReader reader = new(SliceFrom(span, position));
        var value = ReadBinaryValue(ref reader, _metadata[ordinal].Type);
        var nextPosition = position + reader.Position;
        var valueOffset = nextPosition - value.Length;
        if (hasSegment)
        {
            cursor.Array = segment.Array;
            cursor.Decoder = this;
            cursor.Epoch = epoch;
            cursor.RowOffset = segment.Offset;
            cursor.RowLength = segment.Count;
            cursor.LastOrdinal = ordinal;
            cursor.LastOffset = valueOffset;
            cursor.LastLength = value.Length;
            cursor.NextPosition = nextPosition;
            cursor.LastIsNull = false;
        }

        return (valueOffset, value.Length);
    }

    private static (int Offset, int Length) LocateTextField(
        ReadOnlySpan<byte> row,
        int ordinal,
        out bool isNull)
    {
        var position = 0;
        for (var i = 0; i < ordinal; i++)
        {
            position = SkipLengthEncoded(row, position);
        }

        MySqlPayloadReader reader = new(SliceFrom(row, position));
        var value = reader.ReadLengthEncodedSpan(out isNull);
        return (position + reader.Position - value.Length, value.Length);
    }

    private (int Offset, int Length) LocateBinaryField(
        ReadOnlySpan<byte> row,
        int ordinal,
        out bool isNull)
    {
        var baseOffset = 1 + _nullBitmapLength;
        if (row.Length < baseOffset || row[0] != MySqlProtocol.OkHeader)
        {
            throw new InvalidDataException("MySQL binary row header is invalid.");
        }

        var bitmap = row.Slice(1, _nullBitmapLength);
        if (IsNullInBitmap(bitmap, ordinal))
        {
            isNull = true;
            return default;
        }

        isNull = false;
        var widths = _binaryWidths;
        var position = baseOffset;
        for (var i = 0; i < ordinal; i++)
        {
            if (IsNullInBitmap(bitmap, i))
            {
                continue;
            }

            var width = widths[i];
            position = width switch
            {
                >= 0 => position + width,
                BytePrefixedWidth => position + 1 + ReadPrefix(row, position),
                _ => SkipLengthEncoded(row, position),
            };
        }

        MySqlPayloadReader reader = new(SliceFrom(row, position));
        var value = ReadBinaryValue(ref reader, _metadata[ordinal].Type);
        return (position + reader.Position - value.Length, value.Length);
    }

    /// <summary>Returns the position after the length encoded string starting at <paramref name="position"/>.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int SkipLengthEncoded(ReadOnlySpan<byte> row, int position)
    {
        var first = ReadPrefix(row, position);
        if (first < MySqlProtocol.NullHeader)
        {
            return position + 1 + first;
        }

        return first == MySqlProtocol.NullHeader
          ? position + 1
          : SkipLongLengthEncoded(row, position);
    }

    private static int SkipLongLengthEncoded(ReadOnlySpan<byte> row, int position)
    {
        MySqlPayloadReader reader = new(SliceFrom(row, position));
        _ = reader.ReadLengthEncodedSpan(out _);
        return position + reader.Position;
    }

    private static ReadOnlySpan<byte> SliceFrom(ReadOnlySpan<byte> row, int position) =>
      (uint)position <= (uint)row.Length ? row[position..] : throw TruncatedRow();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static byte ReadPrefix(ReadOnlySpan<byte> row, int position) =>
      (uint)position < (uint)row.Length ? row[position] : throw TruncatedRow();

    private static InvalidDataException TruncatedRow() =>
      new("MySQL packet payload is truncated.");

    private static bool IsNullInBitmap(ReadOnlySpan<byte> bitmap, int ordinal)
    {
        var bit = ordinal + 2;
        return (bitmap[bit >> 3] & (1 << (bit & 7))) != 0;
    }

    private static ReadOnlySpan<byte> ReadBinaryValue(
        scoped ref MySqlPayloadReader reader,
        MySqlType type)
    {
        switch (type)
        {
            case MySqlType.Tiny:
                return reader.ReadSpan(1);
            case MySqlType.Short:
            case MySqlType.Year:
                return reader.ReadSpan(2);
            case MySqlType.Int24:
            case MySqlType.Long:
            case MySqlType.Float:
                return reader.ReadSpan(4);
            case MySqlType.LongLong:
            case MySqlType.Double:
                return reader.ReadSpan(8);
            case MySqlType.Date:
            case MySqlType.NewDate:
                {
                    int length = reader.ReadByte();
                    if (length is not (0 or 4))
                    {
                        throw new InvalidDataException($"Invalid MySQL binary DATE length {length}.");
                    }

                    return reader.ReadSpan(length);
                }
            case MySqlType.DateTime:
            case MySqlType.DateTime2:
            case MySqlType.Timestamp:
            case MySqlType.Timestamp2:
                {
                    int length = reader.ReadByte();
                    if (length is not (0 or 4 or 7 or 11))
                    {
                        throw new InvalidDataException($"Invalid MySQL binary DATETIME length {length}.");
                    }

                    return reader.ReadSpan(length);
                }
            case MySqlType.Time:
            case MySqlType.Time2:
                {
                    int length = reader.ReadByte();
                    if (length is not (0 or 8 or 12))
                    {
                        throw new InvalidDataException($"Invalid MySQL binary TIME length {length}.");
                    }

                    return reader.ReadSpan(length);
                }
            case MySqlType.Null:
                return default;
            default:
                return reader.ReadLengthEncodedSpan(out _);
        }
    }

    private object? HandleZeroDate(bool dateOnly) =>
      _zeroDates switch
      {
          MySqlZeroDateBehavior.Null => null,
          MySqlZeroDateBehavior.MinValue => dateOnly ? DateOnly.MinValue : DateTime.MinValue,
          _ => throw new FormatException(
          "MySQL returned a zero date. Set MySqlConnectOptions.ZeroDateBehavior to read it."),
      };

    private object? DecodeDateObject(ReadOnlySpan<byte> value)
    {
        var date = DecodeDate(value, out _);
        return date is { } parsed ? parsed : HandleZeroDate(dateOnly: true);
    }

    private object? DecodeDateTimeObject(ReadOnlySpan<byte> value)
    {
        var timestamp = DecodeDateTime(value, out _);
        return timestamp is { } parsed ? parsed : HandleZeroDate(dateOnly: false);
    }

    private DateOnly ZeroDateOnly() =>
      HandleZeroDate(dateOnly: true) is DateOnly date
        ? date
        : throw new InvalidCastException("The column contains a zero date, which maps to NULL.");

    private DateTime ZeroDateTime() =>
      HandleZeroDate(dateOnly: false) is DateTime timestamp
        ? timestamp
        : throw new InvalidCastException("The column contains a zero date, which maps to NULL.");

    private DateOnly? DecodeDate(ReadOnlySpan<byte> value, out bool isZero)
    {
        if (_binary)
        {
            var timestamp = MySqlValueCodec.ReadBinaryDateTime(value, out isZero);
            return isZero ? null : DateOnly.FromDateTime(timestamp);
        }

        var date = MySqlValueCodec.ParseDate(value, out isZero);
        return isZero ? null : date;
    }

    private DateTime? DecodeDateTime(ReadOnlySpan<byte> value, out bool isZero)
    {
        var timestamp = _binary
          ? MySqlValueCodec.ReadBinaryDateTime(value, out isZero)
          : MySqlValueCodec.ParseDateTime(value, out isZero);
        return isZero ? null : timestamp;
    }

    private TimeSpan DecodeTime(ReadOnlySpan<byte> value) =>
      _binary ? MySqlValueCodec.ReadBinaryTime(value) : MySqlValueCodec.ParseTime(value);

    private long ReadInt64(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata)
    {
        switch (metadata.Type)
        {
            case MySqlType.Tiny:
                return _binary
                  ? metadata.IsUnsigned ? value[0] : (sbyte)value[0]
                  : ParseInteger(value, metadata);
            case MySqlType.Short:
            case MySqlType.Year:
                return _binary
                  ? metadata.IsUnsigned
                    ? BinaryPrimitives.ReadUInt16LittleEndian(value)
                    : BinaryPrimitives.ReadInt16LittleEndian(value)
                  : ParseInteger(value, metadata);
            case MySqlType.Int24:
            case MySqlType.Long:
                return _binary
                  ? metadata.IsUnsigned
                    ? BinaryPrimitives.ReadUInt32LittleEndian(value)
                    : BinaryPrimitives.ReadInt32LittleEndian(value)
                  : ParseInteger(value, metadata);
            case MySqlType.LongLong:
                if (!_binary)
                {
                    return ParseInteger(value, metadata);
                }

                if (!metadata.IsUnsigned)
                {
                    return BinaryPrimitives.ReadInt64LittleEndian(value);
                }

                var unsigned = BinaryPrimitives.ReadUInt64LittleEndian(value);
                return unsigned <= long.MaxValue
                  ? (long)unsigned
                  : throw new OverflowException(
                    $"MySQL unsigned value {unsigned} does not fit in System.Int64.");
            case MySqlType.Bit:
                var bits = MySqlValueCodec.ParseBit(value);
                return bits <= long.MaxValue
                  ? (long)bits
                  : throw new OverflowException($"MySQL BIT value {bits} does not fit in System.Int64.");
            case MySqlType.Decimal:
            case MySqlType.NewDecimal:
                return checked((long)MySqlValueCodec.ParseDecimal(value));
            default:
                throw new InvalidCastException(
                  $"MySQL type 0x{(byte)metadata.Type:X2} cannot be read as an integer.");
        }
    }

    private ulong ReadUInt64(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata)
    {
        if (metadata.Type is MySqlType.Bit)
        {
            return MySqlValueCodec.ParseBit(value);
        }

        if (metadata.Type is MySqlType.LongLong && metadata.IsUnsigned)
        {
            return _binary
              ? BinaryPrimitives.ReadUInt64LittleEndian(value)
              : MySqlValueCodec.ParseUInt64(value);
        }

        var signed = ReadInt64(value, metadata);
        return signed >= 0
          ? (ulong)signed
          : throw new OverflowException(
            $"MySQL value {signed} cannot be read as an unsigned integer.");
    }

    private static long ParseInteger(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata)
    {
        if (!metadata.IsUnsigned)
        {
            return MySqlValueCodec.ParseInt64(value);
        }

        var unsigned = MySqlValueCodec.ParseUInt64(value);
        return unsigned <= long.MaxValue
          ? (long)unsigned
          : throw new OverflowException(
            $"MySQL unsigned value {unsigned} does not fit in System.Int64.");
    }

    private double ReadDouble(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata) =>
      metadata.Type switch
      {
          MySqlType.Float => _binary
          ? BitConverter.Int32BitsToSingle(ReadBinaryInt32(value))
          : MySqlValueCodec.ParseSingle(value),
          MySqlType.Double => _binary
          ? BitConverter.Int64BitsToDouble(ReadBinaryInt64(value))
          : MySqlValueCodec.ParseDouble(value),
          MySqlType.Decimal or MySqlType.NewDecimal => MySqlValueCodec.ParseDouble(value),
          _ => metadata.IsUnsigned ? ReadUInt64(value, metadata) : ReadInt64(value, metadata),
      };

    private decimal ReadDecimal(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata) =>
      metadata.Type switch
      {
          MySqlType.Decimal or MySqlType.NewDecimal => MySqlValueCodec.ParseDecimal(value),
          MySqlType.Float or MySqlType.Double => (decimal)ReadDouble(value, metadata),
          _ => metadata.IsUnsigned ? ReadUInt64(value, metadata) : ReadInt64(value, metadata),
      };

    private DateOnly ReadDateOnly(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata)
    {
        switch (metadata.Type)
        {
            case MySqlType.Date:
            case MySqlType.NewDate:
                return DecodeDate(value, out _) ?? ZeroDateOnly();
            case MySqlType.DateTime:
            case MySqlType.DateTime2:
            case MySqlType.Timestamp:
            case MySqlType.Timestamp2:
                return DateOnly.FromDateTime(ReadDateTime(value, metadata));
            default:
                throw new InvalidCastException(
                  $"MySQL type 0x{(byte)metadata.Type:X2} cannot be read as a date.");
        }
    }

    private DateTime ReadDateTime(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata)
    {
        switch (metadata.Type)
        {
            case MySqlType.Date:
            case MySqlType.NewDate:
                return DecodeDate(value, out _) is { } date
                  ? date.ToDateTime(default, DateTimeKind.Unspecified)
                  : ZeroDateTime();
            case MySqlType.DateTime:
            case MySqlType.DateTime2:
            case MySqlType.Timestamp:
            case MySqlType.Timestamp2:
                return DecodeDateTime(value, out _) ?? ZeroDateTime();
            default:
                throw new InvalidCastException(
                  $"MySQL type 0x{(byte)metadata.Type:X2} cannot be read as a date and time.");
        }
    }

    private TimeSpan ReadTimeSpan(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata) =>
      metadata.Type is MySqlType.Time or MySqlType.Time2
        ? DecodeTime(value)
        : throw new InvalidCastException(
          $"MySQL type 0x{(byte)metadata.Type:X2} cannot be read as a duration.");

    private TimeOnly ReadTimeOnly(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata)
    {
        if (metadata.Type is MySqlType.DateTime or MySqlType.DateTime2 or
            MySqlType.Timestamp or MySqlType.Timestamp2)
        {
            return TimeOnly.FromDateTime(ReadDateTime(value, metadata));
        }

        var time = ReadTimeSpan(value, metadata);
        return time >= TimeSpan.Zero && time < TimeSpan.FromDays(1)
          ? TimeOnly.FromTimeSpan(time)
          : throw new InvalidCastException(
            $"MySQL TIME value {time} is outside a single day and cannot be read as a time of day.");
    }

    private Guid ReadGuid(ReadOnlySpan<byte> value, MySqlColumnMetadata metadata)
    {
        if (IsBinaryContent(metadata) && value.Length == 16)
        {
            return new Guid(value, bigEndian: true);
        }

        Span<char> characters = stackalloc char[38];
        if (value.Length is 32 or 36 or 38)
        {
            var length = 0;
            foreach (var item in value)
            {
                if (length == characters.Length)
                {
                    break;
                }

                characters[length++] = (char)item;
            }

            if (Guid.TryParse(characters[..length], out var parsed))
            {
                return parsed;
            }
        }

        throw new InvalidCastException(
          $"MySQL type 0x{(byte)metadata.Type:X2} cannot be read as a GUID.");
    }

    private static JsonElement DecodeJson(ReadOnlySpan<byte> value)
    {
        if (value.Length > PooledJsonLimit)
        {
            // Do not leave a huge array cached in the shared pool after one large document.
            using JsonDocument large = JsonDocument.Parse(value.ToArray());
            return large.RootElement.Clone();
        }

        // Parse from a pooled copy instead of a new array; Clone() detaches the element from it.
        var buffer = ArrayPool<byte>.Shared.Rent(value.Length);
        try
        {
            value.CopyTo(buffer);
            using var document = JsonDocument.Parse(buffer.AsMemory(0, value.Length));
            return document.RootElement.Clone();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static T DecodeJsonValue<T>(ReadOnlySpan<byte> value, int ordinal)
    {
        var json = DecodeJson(value);
        if (typeof(T) == typeof(JsonElement))
        {
            return Cast<JsonElement, T>(json);
        }

        if (typeof(T) == typeof(object))
        {
            object decoded = json;
            return (T)decoded;
        }

        if (typeof(T) == typeof(bool))
        {
            var decoded = json.ValueKind is JsonValueKind.True or JsonValueKind.False
              ? json.GetBoolean()
              : throw JsonCastException<T>(ordinal);
            return Cast<bool, T>(decoded);
        }

        if (typeof(T) == typeof(bool?))
        {
            bool? decoded = json.ValueKind is JsonValueKind.True or JsonValueKind.False
              ? json.GetBoolean()
              : throw JsonCastException<T>(ordinal);
            return Cast<bool?, T>(decoded);
        }

        if (typeof(T) == typeof(int))
        {
            var decoded = json.TryGetInt32(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<int, T>(decoded);
        }

        if (typeof(T) == typeof(int?))
        {
            int? decoded = json.TryGetInt32(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<int?, T>(decoded);
        }

        if (typeof(T) == typeof(long))
        {
            var decoded = json.TryGetInt64(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<long, T>(decoded);
        }

        if (typeof(T) == typeof(long?))
        {
            long? decoded = json.TryGetInt64(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<long?, T>(decoded);
        }

        if (typeof(T) == typeof(float))
        {
            var decoded = json.TryGetSingle(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<float, T>(decoded);
        }

        if (typeof(T) == typeof(float?))
        {
            float? decoded = json.TryGetSingle(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<float?, T>(decoded);
        }

        if (typeof(T) == typeof(double))
        {
            var decoded = json.TryGetDouble(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<double, T>(decoded);
        }

        if (typeof(T) == typeof(double?))
        {
            double? decoded = json.TryGetDouble(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<double?, T>(decoded);
        }

        if (typeof(T) == typeof(decimal))
        {
            var decoded = json.TryGetDecimal(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<decimal, T>(decoded);
        }

        if (typeof(T) == typeof(decimal?))
        {
            decimal? decoded = json.TryGetDecimal(out var parsed)
              ? parsed
              : throw JsonCastException<T>(ordinal);
            return Cast<decimal?, T>(decoded);
        }

        if (typeof(T) == typeof(string))
        {
            var decoded = json.ValueKind == JsonValueKind.String
              ? json.GetString()!
              : json.GetRawText();
            return Cast<string, T>(decoded);
        }

        throw JsonCastException<T>(ordinal);
    }

    private static InvalidCastException JsonCastException<T>(int ordinal) =>
      new($"MySQL JSON column {ordinal} cannot be read as {typeof(T).FullName}.");

    private bool IsZeroTemporal(ReadOnlySpan<byte> value, MySqlType type)
    {
        if (type is not (
          MySqlType.Date or MySqlType.NewDate or MySqlType.DateTime or MySqlType.DateTime2 or
          MySqlType.Timestamp or MySqlType.Timestamp2))
        {
            return false;
        }

        return _binary
          ? value.IsEmpty ||
            value.Length >= 4 &&
            value[0] == 0 &&
            value[1] == 0 &&
            value[2] == 0 &&
            value[3] == 0
          : value.StartsWith("0000-00-00"u8);
    }

    private static int ReadBinaryInt32(ReadOnlySpan<byte> value) =>
      BinaryPrimitives.ReadInt32LittleEndian(value);

    private static long ReadBinaryInt64(ReadOnlySpan<byte> value) =>
      BinaryPrimitives.ReadInt64LittleEndian(value);

    private static bool IsBinaryContent(MySqlColumnMetadata metadata) =>
      metadata.Type is MySqlType.Geometry or MySqlType.Vector ||
      (metadata.IsBinary && metadata.Type is not (
        MySqlType.Decimal or MySqlType.NewDecimal or MySqlType.Json));

    private static class TypedDecoder<T>
    {
        internal static readonly TypedDecoderKind s_kind = ResolveTypedDecoder(typeof(T));
    }

    private static TypedDecoderKind ResolveTypedDecoder(Type type)
    {
        if (type == typeof(bool))
        {
            return TypedDecoderKind.Boolean;
        }

        if (type == typeof(bool?))
        {
            return TypedDecoderKind.NullableBoolean;
        }

        if (type == typeof(short))
        {
            return TypedDecoderKind.Int16;
        }

        if (type == typeof(short?))
        {
            return TypedDecoderKind.NullableInt16;
        }

        if (type == typeof(int))
        {
            return TypedDecoderKind.Int32;
        }

        if (type == typeof(int?))
        {
            return TypedDecoderKind.NullableInt32;
        }

        if (type == typeof(long))
        {
            return TypedDecoderKind.Int64;
        }

        if (type == typeof(long?))
        {
            return TypedDecoderKind.NullableInt64;
        }

        if (type == typeof(float))
        {
            return TypedDecoderKind.Float;
        }

        if (type == typeof(float?))
        {
            return TypedDecoderKind.NullableFloat;
        }

        if (type == typeof(double))
        {
            return TypedDecoderKind.Double;
        }

        if (type == typeof(double?))
        {
            return TypedDecoderKind.NullableDouble;
        }

        if (type == typeof(decimal))
        {
            return TypedDecoderKind.Decimal;
        }

        if (type == typeof(decimal?))
        {
            return TypedDecoderKind.NullableDecimal;
        }

        if (type == typeof(string))
        {
            return TypedDecoderKind.String;
        }

        if (type == typeof(byte[]))
        {
            return TypedDecoderKind.Bytes;
        }

        if (type == typeof(ReadOnlyMemory<byte>))
        {
            return TypedDecoderKind.ReadOnlyMemory;
        }

        if (type == typeof(ReadOnlyMemory<byte>?))
        {
            return TypedDecoderKind.NullableReadOnlyMemory;
        }

        if (type == typeof(Guid))
        {
            return TypedDecoderKind.Guid;
        }

        if (type == typeof(Guid?))
        {
            return TypedDecoderKind.NullableGuid;
        }

        if (type == typeof(DateOnly))
        {
            return TypedDecoderKind.DateOnly;
        }

        if (type == typeof(DateOnly?))
        {
            return TypedDecoderKind.NullableDateOnly;
        }

        if (type == typeof(TimeOnly))
        {
            return TypedDecoderKind.TimeOnly;
        }

        if (type == typeof(TimeOnly?))
        {
            return TypedDecoderKind.NullableTimeOnly;
        }

        if (type == typeof(DateTime))
        {
            return TypedDecoderKind.DateTime;
        }

        if (type == typeof(DateTime?))
        {
            return TypedDecoderKind.NullableDateTime;
        }

        if (type == typeof(DateTimeOffset))
        {
            return TypedDecoderKind.DateTimeOffset;
        }

        if (type == typeof(DateTimeOffset?))
        {
            return TypedDecoderKind.NullableDateTimeOffset;
        }

        if (type == typeof(JsonElement))
        {
            return TypedDecoderKind.JsonElement;
        }

        if (type == typeof(JsonElement?))
        {
            return TypedDecoderKind.NullableJsonElement;
        }

        if (type == typeof(object))
        {
            return TypedDecoderKind.Object;
        }

        if (type == typeof(MySqlDecimal))
        {
            return TypedDecoderKind.MySqlDecimal;
        }

        if (type == typeof(MySqlDecimal?))
        {
            return TypedDecoderKind.NullableMySqlDecimal;
        }

        if (type == typeof(sbyte))
        {
            return TypedDecoderKind.SByte;
        }

        if (type == typeof(sbyte?))
        {
            return TypedDecoderKind.NullableSByte;
        }

        if (type == typeof(byte))
        {
            return TypedDecoderKind.Byte;
        }

        if (type == typeof(byte?))
        {
            return TypedDecoderKind.NullableByte;
        }

        if (type == typeof(ushort))
        {
            return TypedDecoderKind.UInt16;
        }

        if (type == typeof(ushort?))
        {
            return TypedDecoderKind.NullableUInt16;
        }

        if (type == typeof(uint))
        {
            return TypedDecoderKind.UInt32;
        }

        if (type == typeof(uint?))
        {
            return TypedDecoderKind.NullableUInt32;
        }

        if (type == typeof(ulong))
        {
            return TypedDecoderKind.UInt64;
        }

        if (type == typeof(ulong?))
        {
            return TypedDecoderKind.NullableUInt64;
        }

        if (type == typeof(TimeSpan))
        {
            return TypedDecoderKind.TimeSpan;
        }

        if (type == typeof(TimeSpan?))
        {
            return TypedDecoderKind.NullableTimeSpan;
        }

        if (type == typeof(Half))
        {
            return TypedDecoderKind.Half;
        }

        if (type == typeof(Half?))
        {
            return TypedDecoderKind.NullableHalf;
        }

        if (type == typeof(BigInteger))
        {
            return TypedDecoderKind.BigInteger;
        }

        if (type == typeof(BigInteger?))
        {
            return TypedDecoderKind.NullableBigInteger;
        }

        if (type == typeof(Int128))
        {
            return TypedDecoderKind.Int128;
        }

        if (type == typeof(Int128?))
        {
            return TypedDecoderKind.NullableInt128;
        }

        if (type == typeof(UInt128))
        {
            return TypedDecoderKind.UInt128;
        }

        if (type == typeof(UInt128?))
        {
            return TypedDecoderKind.NullableUInt128;
        }

        if (type == typeof(char))
        {
            return TypedDecoderKind.Char;
        }

        if (type == typeof(char?))
        {
            return TypedDecoderKind.NullableChar;
        }

        if (type == typeof(char[]))
        {
            return TypedDecoderKind.Chars;
        }

        if (type == typeof(IPAddress))
        {
            return TypedDecoderKind.IPAddress;
        }

        if (type == typeof(PhysicalAddress))
        {
            return TypedDecoderKind.PhysicalAddress;
        }

        if (type == typeof(BitArray))
        {
            return TypedDecoderKind.BitArray;
        }

        return TypedDecoderKind.Unsupported;
    }

    private enum TypedDecoderKind : byte
    {
        Unsupported,
        Boolean,
        NullableBoolean,
        Int16,
        NullableInt16,
        Int32,
        NullableInt32,
        Int64,
        NullableInt64,
        Float,
        NullableFloat,
        Double,
        NullableDouble,
        Decimal,
        NullableDecimal,
        String,
        Bytes,
        ReadOnlyMemory,
        NullableReadOnlyMemory,
        Guid,
        NullableGuid,
        DateOnly,
        NullableDateOnly,
        TimeOnly,
        NullableTimeOnly,
        DateTime,
        NullableDateTime,
        DateTimeOffset,
        NullableDateTimeOffset,
        JsonElement,
        NullableJsonElement,
        Object,
        MySqlDecimal,
        NullableMySqlDecimal,
        SByte,
        NullableSByte,
        Byte,
        NullableByte,
        UInt16,
        NullableUInt16,
        UInt32,
        NullableUInt32,
        UInt64,
        NullableUInt64,
        TimeSpan,
        NullableTimeSpan,
        Half,
        NullableHalf,
        BigInteger,
        NullableBigInteger,
        Int128,
        NullableInt128,
        UInt128,
        NullableUInt128,
        Char,
        NullableChar,
        Chars,
        IPAddress,
        PhysicalAddress,
        BitArray,
    }
}
