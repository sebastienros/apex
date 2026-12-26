using System.Collections;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Text;
using System.Text.Json;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Fuzzes MySQL Binary Protocol row decoding (<see cref="MySqlRowDecoder"/> with 2-bit offset null
/// bitmap and arbitrary column metadata) and <see cref="MySqlValueCodec"/> binary temporal/scalar
/// decoders.
/// </summary>
internal static class BinaryCodecTarget
{
    private static readonly Utf8StringCache s_stringCache = new(capacity: 64, maximumByteLength: 64);

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            ExerciseBinaryScalars(data);
            return;
        }

        var control = data[0];
        var mode = (control >> 6) & 0x03;
        var zeroBehavior = (control & 0x03) switch
        {
            0 => MySqlZeroDateBehavior.Error,
            1 => MySqlZeroDateBehavior.Null,
            _ => MySqlZeroDateBehavior.MinValue,
        };

        var body = data[1..];
        if (mode == 2)
        {
            ExerciseBinaryScalars(body);
            return;
        }

        MySqlColumnMetadata[] columns;
        ReadOnlySpan<byte> rowSpan;
        if (mode == 3)
        {
            if (!TextCodecTarget.TryReadColumnDefinitions(body, out columns, out rowSpan))
            {
                return;
            }
        }
        else
        {
            var rawColCount = (control >> 2) & 0x0F;
            var colCount = rawColCount == 15 ? 24 : rawColCount;
            var bytesPerCol = mode == 1 ? 3 : 2;
            var schemaBytes = colCount * bytesPerCol;
            if (body.Length < schemaBytes)
            {
                colCount = body.Length / bytesPerCol;
                schemaBytes = colCount * bytesPerCol;
            }

            columns = TextCodecTarget.BuildColumns(body[..schemaBytes], colCount, bytesPerCol);
            rowSpan = body[schemaBytes..];
        }

        ExerciseBinaryRow(columns, rowSpan, zeroBehavior);
    }

    private static void ExerciseBinaryScalars(ReadOnlySpan<byte> value)
    {
        try
        {
            _ = MySqlValueCodec.ReadBinaryDateTime(value, out _);
        }
        catch (FormatException)
        {
        }

        try
        {
            _ = MySqlValueCodec.ReadBinaryTime(value);
        }
        catch (FormatException)
        {
        }

        try
        {
            _ = MySqlValueCodec.ParseBit(value);
        }
        catch (FormatException)
        {
        }

        TextCodecTarget.ExerciseMySqlDecimal(value);
    }

    private static void ExerciseBinaryRow(
        MySqlColumnMetadata[] columns,
        ReadOnlySpan<byte> rowSpan,
        MySqlZeroDateBehavior zeroBehavior)
    {
        var decoder = new MySqlRowDecoder(s_stringCache, zeroBehavior);
        decoder.SetColumns(columns, binary: true);

        var rowBytes = rowSpan.ToArray();
        ReadOnlyMemory<byte> rowMem = rowBytes;

        bool valid;
        try
        {
            decoder.ValidateRow(rowSpan);
            valid = true;
        }
        catch (InvalidDataException)
        {
            valid = false;
        }

        if (!valid)
        {
            if (columns.Length > 0)
            {
                try
                {
                    _ = decoder.IsNull(rowMem, 0);
                    _ = decoder.GetField(rowSpan, 0, out _);
                }
                catch (InvalidDataException)
                {
                }
            }

            return;
        }

        // Valid binary row: decode every column forward and backward (stresses FieldCursor cache).
        for (var i = 0; i < columns.Length; i++)
        {
            DecodeBinaryColumn(decoder, rowMem, rowSpan, i, columns[i]);
        }

        // Also invalidate cursor epoch and re-read in reverse.
        MySqlRowDecoder.NotifyBufferMutated();
        for (var i = columns.Length - 1; i >= 0; i--)
        {
            try
            {
                _ = decoder.IsNull(rowMem, i);
                _ = decoder.GetField(rowSpan, i, out _);
            }
            catch (InvalidDataException)
            {
            }
        }

        var sqlRow = new SqlRow(decoder.Context, rowMem);
        for (var i = 0; i < columns.Length; i++)
        {
            try
            {
                _ = sqlRow.IsNull(i);
                _ = sqlRow.Get<object>(i);
            }
            catch (Exception ex) when (IsExpectedBinaryObjectDecodeException(ex))
            {
            }
        }
    }

    private static void DecodeBinaryColumn(
        MySqlRowDecoder decoder,
        ReadOnlyMemory<byte> rowMem,
        ReadOnlySpan<byte> rowSpan,
        int ordinal,
        MySqlColumnMetadata meta)
    {
        var col = decoder.Columns[ordinal];
        try
        {
            _ = decoder.IsNull(rowMem, ordinal);
            _ = decoder.GetField(rowSpan, ordinal, out _);
            _ = decoder.DecodeObject(rowMem, ordinal, col);
        }
        catch (Exception ex) when (IsExpectedBinaryObjectDecodeException(ex))
        {
        }

        switch (meta.Type)
        {
            case MySqlType.Tiny:
                TryTyped(() => _ = decoder.DecodeBoolean(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<sbyte>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<byte>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeInt32(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDecimal(rowMem, ordinal, col), allowOverflow: false);
                break;

            case MySqlType.Short:
            case MySqlType.Year:
            case MySqlType.Int24:
            case MySqlType.Long:
            case MySqlType.LongLong:
                TryTyped(() => _ = decoder.DecodeInt16(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeInt32(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeInt64(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<ushort>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<uint>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<ulong>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeFloat(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDouble(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDecimal(rowMem, ordinal, col), allowOverflow: false);
                break;

            case MySqlType.Float:
            case MySqlType.Double:
                TryTyped(() => _ = decoder.DecodeFloat(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDouble(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<Half>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDecimal(rowMem, ordinal, col), allowOverflow: true);
                break;

            case MySqlType.Decimal:
            case MySqlType.NewDecimal:
                TryTyped(() => _ = decoder.Decode<MySqlDecimal>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDecimal(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeDouble(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<BigInteger>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<Int128>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<UInt128>(rowMem, ordinal), allowOverflow: true);
                break;

            case MySqlType.Bit:
                TryTyped(() => _ = decoder.Decode<ulong>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeInt64(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeBytes(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<BitArray>(rowMem, ordinal), allowOverflow: false);
                break;

            case MySqlType.Date:
            case MySqlType.NewDate:
            case MySqlType.DateTime:
            case MySqlType.DateTime2:
            case MySqlType.Timestamp:
            case MySqlType.Timestamp2:
                TryTyped(() => _ = decoder.DecodeDateOnly(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeNullableDateOnly(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDateTime(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeNullableDateTime(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDateTimeOffset(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeTimeOnly(rowMem, ordinal, col), allowOverflow: false);
                break;

            case MySqlType.Time:
            case MySqlType.Time2:
                TryTyped(() => _ = decoder.Decode<TimeSpan>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<TimeSpan?>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeTimeOnly(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeNullableTimeOnly(rowMem, ordinal, col), allowOverflow: false);
                break;

            case MySqlType.Json:
                TryTyped(() => _ = decoder.DecodeJsonElement(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeString(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<int>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<string>(rowMem, ordinal), allowOverflow: false);
                break;

            default:
                TryTyped(() => _ = decoder.DecodeString(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeBytes(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeReadOnlyMemory(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeGuid(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<char>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<IPAddress>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<PhysicalAddress>(rowMem, ordinal), allowOverflow: false);
                break;
        }
    }

    private static bool IsExpectedBinaryObjectDecodeException(Exception ex) =>
        ex is InvalidDataException or FormatException or DecoderFallbackException or JsonException;

    private static void TryTyped(Action action, bool allowOverflow)
    {
        try
        {
            action();
        }
        catch (InvalidDataException)
        {
        }
        catch (FormatException)
        {
        }
        catch (InvalidCastException)
        {
        }
        catch (DecoderFallbackException)
        {
        }
        catch (JsonException)
        {
        }
        catch (OverflowException) when (allowOverflow)
        {
        }
    }
}
