using System.Buffers.Binary;
using System.Collections;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Text.Json;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class TypeRowCodecTarget
{
    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var control = data[0];
        var body = data[1..];
        MsSqlRowDecoder decoder = new(stringCacheCapacity: 16, stringCacheMaximumByteLength: 64);

        switch (control & 0x03)
        {
            case 0:
                RunMetadataAndRow(body, decoder, nullCompressed: (control & 0x04) != 0);
                break;
            case 1:
                RunSingleTypeAndValue(body, decoder);
                break;
            case 2:
                RunRawRowDecoder(body, decoder);
                break;
            default:
                RunResultShapeCacheAndReturnValue(body);
                break;
        }
    }

    private static void RunMetadataAndRow(
        ReadOnlySpan<byte> body,
        MsSqlRowDecoder decoder,
        bool nullCompressed)
    {
        int measured;
        TdsColumn[] columns;
        int metaEnd;
        try
        {
            measured = TdsTypeCodec.MeasureColumns(body);
            TdsPayloadReader reader = new(body);
            columns = TdsTypeCodec.ReadColumns(ref reader);
            metaEnd = reader.Position;
        }
        catch (InvalidDataException)
        {
            return;
        }
        catch (NotSupportedException)
        {
            return;
        }

        if (measured != metaEnd)
        {
            throw new InvalidOperationException(
                $"TdsTypeCodec.MeasureColumns ({measured}) disagreed with ReadColumns ({metaEnd}).");
        }

        if (columns.Length == 0 || columns.Length > 256)
        {
            return;
        }

        var rowSpan = body[metaEnd..];
        TdsRowBuffer rowBuf = new();

        var readOk = TdsRowCodec.TryReadRow(rowSpan, columns, nullCompressed, rowBuf, out var consumed1);

        var scratch = new byte[Math.Max(256, rowSpan.Length + sizeof(ushort) + (columns.Length << 2))];
        var toSpanOk = TdsRowCodec.TryReadRowToSpan(
            rowSpan,
            columns,
            nullCompressed,
            scratch,
            out var consumed2,
            out var written2);

        var offsets = new int[columns.Length];
        var lengths = new int[columns.Length];
        var scanOk = TdsRowCodec.TryScanRow(
            rowSpan,
            baseOffset: 0,
            columns,
            nullCompressed,
            offsets,
            lengths,
            out var consumed3);

        if (toSpanOk && (!readOk || consumed1 != consumed2))
        {
            throw new InvalidOperationException(
                $"TdsRowCodec.TryReadRowToSpan ({toSpanOk},{consumed2}) disagreed with TryReadRow ({readOk},{consumed1}).");
        }

        if (scanOk && (!readOk || consumed1 != consumed3))
        {
            throw new InvalidOperationException(
                $"TdsRowCodec.TryScanRow ({scanOk},{consumed3}) disagreed with TryReadRow ({readOk},{consumed1}).");
        }

        if (readOk)
        {
            var rowMem = rowBuf.WrittenMemory;
            _ = decoder.GetFieldCount(rowMem);
            for (var i = 0; i < columns.Length; i++)
            {
                ExerciseDecoderForColumn(decoder, rowMem, i, columns[i].Column);
            }
        }

        if (toSpanOk && written2 > 0)
        {
            var spanMem = scratch.AsMemory(0, written2);
            _ = decoder.GetFieldCount(spanMem);
            _ = decoder.IsNull(spanMem, 0);
        }

        if (scanOk)
        {
            for (var i = 0; i < columns.Length; i++)
            {
                var len = lengths[i];
                var isNull = len < 0;
                var fieldBytes = isNull ? default : rowSpan.Slice(offsets[i], len);
                ExerciseZeroCopyFieldDecoder(decoder, fieldBytes, isNull, i, columns[i].Column);
            }
        }
    }

    private static void RunSingleTypeAndValue(ReadOnlySpan<byte> body, MsSqlRowDecoder decoder)
    {
        TdsTypeInfo typeInfo;
        TdsRowBuffer standalone = new();
        try
        {
            TdsPayloadReader reader = new(body);
            typeInfo = TdsTypeCodec.ReadTypeInfo(ref reader);
            _ = TdsFieldLayout.For(typeInfo);
            _ = TdsFieldLayout.FixedLengthOf(typeInfo.Type);
            _ = TdsFieldLayout.TypeInfoKindOf(typeInfo.Type);
            TdsRowCodec.ReadValue(ref reader, typeInfo, standalone);
        }
        catch (InvalidDataException)
        {
            return;
        }
        catch (NotSupportedException)
        {
            return;
        }

        var column = typeInfo.ToColumn("col");
        _ = MsSqlAdoColumnTypes.GetFieldType(column);
        _ = MsSqlAdoColumnTypes.GetDataTypeName(column);

        // Convert standalone [int32 len][bytes] into 1-column row directory format for MsSqlRowDecoder
        var encoded = standalone.WrittenSpan;
        if (encoded.Length < sizeof(int))
        {
            return;
        }

        var len = BinaryPrimitives.ReadInt32LittleEndian(encoded);
        TdsRowBuffer row = new();
        row.BeginRow(1);
        if (len < 0)
        {
            row.WriteRowNull();
        }
        else if (encoded.Length == sizeof(int) + len)
        {
            row.WriteRowValue(encoded.Slice(sizeof(int), len));
        }
        else
        {
            return;
        }

        ExerciseDecoderForColumn(decoder, row.WrittenMemory, 0, column);
    }

    private static void RunRawRowDecoder(ReadOnlySpan<byte> body, MsSqlRowDecoder decoder)
    {
        if (body.Length < 8)
        {
            return;
        }

        var typeId = body[0];
        var typeSize = BinaryPrimitives.ReadInt16LittleEndian(body[1..]);
        var modifier = BinaryPrimitives.ReadInt32LittleEndian(body[3..]);
        var format = (body[7] & 1) == 0 ? SqlDataFormat.Binary : SqlDataFormat.Text;
        var column = new SqlColumn("fuzz", typeId, typeSize, modifier, format);
        var rowMem = body[8..].ToArray().AsMemory();

        try
        {
            var count = decoder.GetFieldCount(rowMem);
            if (count > 0)
            {
                _ = decoder.IsNull(rowMem, 0);
                ExerciseDecoderForColumn(decoder, rowMem, 0, column);
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
        catch (InvalidCastException)
        {
        }
    }

    private static void RunResultShapeCacheAndReturnValue(ReadOnlySpan<byte> body)
    {
        TdsResultShapeCache cache = new();
        try
        {
            var measured = TdsTypeCodec.MeasureColumns(body);
            if (measured >= 0)
            {
                var slice = body[..measured];
                _ = cache.GetOrAdd(slice);
                _ = cache.GetOrAdd(slice);
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }

        try
        {
            var rvHeaderLen = TdsTypeCodec.MeasureReturnValueHeader(body);
            if (rvHeaderLen >= 0)
            {
                TdsTokenReader reader = new(body.ToArray());
                var rv = reader.ReadReturnValue();
                try
                {
                    _ = rv.GetPreparedHandle();
                }
                catch (InvalidDataException)
                {
                }
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
    }

    private static void ExerciseDecoderForColumn(
        MsSqlRowDecoder decoder,
        ReadOnlyMemory<byte> row,
        int ordinal,
        SqlColumn column)
    {
        var type = (byte)column.TypeId;

        // 1. DecodeObject — must never throw InvalidCastException for valid format, and only
        // OverflowException for decimal values outside System.Decimal range.
        try
        {
            _ = decoder.DecodeObject(row, ordinal, column);
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
        catch (OverflowException) when (type is
            TdsDataType.Decimal or TdsDataType.Numeric or
            TdsDataType.DecimalN or TdsDataType.NumericN)
        {
        }
        catch (InvalidCastException) when (column.Format != SqlDataFormat.Binary)
        {
        }

        // 2. Type-specific scalar & alternative decoders
        try
        {
            switch (type)
            {
                case TdsDataType.Bit:
                case TdsDataType.BitN:
                    _ = decoder.DecodeNullableBoolean(row, ordinal, column);
                    break;
                case TdsDataType.Int1:
                    _ = decoder.Decode<byte?>(row, ordinal, column, false);
                    TryOverflow(() => _ = decoder.Decode<sbyte?>(row, ordinal, column, false));
                    break;
                case TdsDataType.Int2:
                    _ = decoder.DecodeNullableInt16(row, ordinal, column);
                    TryOverflow(() => _ = decoder.Decode<sbyte?>(row, ordinal, column, false));
                    break;
                case TdsDataType.Int4:
                    _ = decoder.DecodeNullableInt32(row, ordinal, column);
                    break;
                case TdsDataType.Int8:
                    _ = decoder.DecodeNullableInt64(row, ordinal, column);
                    break;
                case TdsDataType.IntN:
                    if (column.TypeSize == 1)
                    {
                        _ = decoder.Decode<byte?>(row, ordinal, column, false);
                    }
                    else if (column.TypeSize == 2)
                    {
                        _ = decoder.DecodeNullableInt16(row, ordinal, column);
                    }
                    else if (column.TypeSize == 4)
                    {
                        _ = decoder.DecodeNullableInt32(row, ordinal, column);
                    }
                    else if (column.TypeSize == 8)
                    {
                        _ = decoder.DecodeNullableInt64(row, ordinal, column);
                    }

                    break;
                case TdsDataType.Float4:
                    _ = decoder.DecodeNullableFloat(row, ordinal, column);
                    _ = decoder.Decode<Half?>(row, ordinal, column, false);
                    break;
                case TdsDataType.Float8:
                    _ = decoder.DecodeNullableDouble(row, ordinal, column);
                    break;
                case TdsDataType.FloatN:
                    if (column.TypeSize == 4)
                    {
                        _ = decoder.DecodeNullableFloat(row, ordinal, column);
                    }
                    else if (column.TypeSize == 8)
                    {
                        _ = decoder.DecodeNullableDouble(row, ordinal, column);
                    }

                    break;
                case TdsDataType.Decimal:
                case TdsDataType.Numeric:
                case TdsDataType.DecimalN:
                case TdsDataType.NumericN:
                    TryOverflow(() => _ = decoder.DecodeNullableDecimal(row, ordinal, column));
                    if ((byte)column.TypeModifier == 0)
                    {
                        _ = decoder.Decode<BigInteger?>(row, ordinal, column, false);
                        TryOverflow(() => _ = decoder.Decode<Int128?>(row, ordinal, column, false));
                        TryOverflow(() => _ = decoder.Decode<UInt128?>(row, ordinal, column, false));
                    }

                    break;
                case TdsDataType.Money:
                case TdsDataType.Money4:
                case TdsDataType.MoneyN:
                    _ = decoder.DecodeNullableDecimal(row, ordinal, column);
                    break;
                case TdsDataType.Guid:
                    _ = decoder.DecodeNullableGuid(row, ordinal, column);
                    break;
                case TdsDataType.Date:
                    _ = decoder.DecodeNullableDateOnly(row, ordinal, column);
                    break;
                case TdsDataType.Time:
                    _ = decoder.DecodeNullableTimeOnly(row, ordinal, column);
                    _ = decoder.Decode<TimeSpan?>(row, ordinal, column, false);
                    break;
                case TdsDataType.DateTime:
                case TdsDataType.DateTime4:
                case TdsDataType.DateTimeN:
                case TdsDataType.DateTime2:
                    _ = decoder.DecodeNullableDateTime(row, ordinal, column);
                    break;
                case TdsDataType.DateTimeOffset:
                    _ = decoder.DecodeNullableDateTimeOffset(row, ordinal, column);
                    break;
                case TdsDataType.Json:
                    _ = decoder.DecodeString(row, ordinal, column);
                    try
                    {
                        _ = decoder.DecodeNullableJsonElement(row, ordinal, column);
                    }
                    catch (JsonException)
                    {
                    }

                    break;
                case TdsDataType.NVarChar:
                case TdsDataType.NChar:
                case TdsDataType.NText:
                case TdsDataType.Xml:
                case TdsDataType.Char:
                case TdsDataType.VarChar:
                case TdsDataType.BigChar:
                case TdsDataType.BigVarChar:
                case TdsDataType.Text:
                    _ = decoder.DecodeString(row, ordinal, column);
                    _ = decoder.Decode<char[]>(row, ordinal, column, false);
                    try
                    {
                        _ = decoder.Decode<char?>(row, ordinal, column, false);
                    }
                    catch (InvalidCastException)
                    {
                    }

                    try
                    {
                        _ = decoder.Decode<IPAddress>(row, ordinal, column, false);
                    }
                    catch (FormatException)
                    {
                    }

                    try
                    {
                        _ = decoder.Decode<BitArray>(row, ordinal, column, false);
                    }
                    catch (InvalidCastException)
                    {
                    }

                    break;
                case TdsDataType.Binary:
                case TdsDataType.VarBinary:
                case TdsDataType.BigBinary:
                case TdsDataType.BigVarBinary:
                case TdsDataType.Image:
                case TdsDataType.Udt:
                    _ = decoder.DecodeBytes(row, ordinal, column);
                    _ = decoder.DecodeNullableReadOnlyMemory(row, ordinal, column);
                    _ = decoder.Decode<PhysicalAddress>(row, ordinal, column, false);
                    break;
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
        catch (InvalidCastException) when (column.Format != SqlDataFormat.Binary)
        {
        }
    }

    private static void ExerciseZeroCopyFieldDecoder(
        MsSqlRowDecoder decoder,
        ReadOnlySpan<byte> value,
        bool isNull,
        int ordinal,
        SqlColumn column)
    {
        if (isNull)
        {
            return;
        }

        var type = (byte)column.TypeId;
        try
        {
            switch (type)
            {
                case TdsDataType.Bit:
                case TdsDataType.BitN:
                    _ = MsSqlRowDecoder.DecodeBooleanField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Int2:
                    _ = MsSqlRowDecoder.DecodeInt16Field(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Int4:
                    _ = MsSqlRowDecoder.DecodeInt32Field(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Int8:
                    _ = MsSqlRowDecoder.DecodeInt64Field(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Float4:
                    _ = MsSqlRowDecoder.DecodeFloatField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Float8:
                    _ = MsSqlRowDecoder.DecodeDoubleField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Decimal:
                case TdsDataType.Numeric:
                case TdsDataType.DecimalN:
                case TdsDataType.NumericN:
                    try
                    {
                        _ = MsSqlRowDecoder.DecodeDecimalField(value, isNull, ordinal, column);
                    }
                    catch (OverflowException)
                    {
                    }

                    break;
                case TdsDataType.Money:
                case TdsDataType.Money4:
                case TdsDataType.MoneyN:
                    _ = MsSqlRowDecoder.DecodeDecimalField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Guid:
                    _ = MsSqlRowDecoder.DecodeGuidField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Date:
                    _ = MsSqlRowDecoder.DecodeDateOnlyField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.Time:
                    _ = MsSqlRowDecoder.DecodeTimeOnlyField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.DateTime:
                case TdsDataType.DateTime4:
                case TdsDataType.DateTime2:
                    _ = MsSqlRowDecoder.DecodeDateTimeField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.DateTimeOffset:
                    _ = MsSqlRowDecoder.DecodeDateTimeOffsetField(value, isNull, ordinal, column);
                    break;
                case TdsDataType.NVarChar:
                case TdsDataType.NChar:
                case TdsDataType.NText:
                case TdsDataType.Xml:
                case TdsDataType.Json:
                case TdsDataType.Char:
                case TdsDataType.VarChar:
                case TdsDataType.BigChar:
                case TdsDataType.BigVarChar:
                case TdsDataType.Text:
                    _ = decoder.DecodeStringField(value, isNull, column);
                    break;
                case TdsDataType.Binary:
                case TdsDataType.VarBinary:
                case TdsDataType.BigBinary:
                case TdsDataType.BigVarBinary:
                case TdsDataType.Image:
                case TdsDataType.Udt:
                    _ = MsSqlRowDecoder.DecodeBytesField(value, isNull, column);
                    break;
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
    }

    private static void TryOverflow(Action action)
    {
        try
        {
            action();
        }
        catch (OverflowException)
        {
        }
    }
}
