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
/// Fuzzes MySQL Text Protocol row decoding (<see cref="MySqlRowDecoder"/>),
/// <see cref="MySqlValueCodec"/> text parsers across all MySQL types, and
/// <see cref="MySqlDecimal"/> parsing + round-trip invariants.
/// </summary>
internal static class TextCodecTarget
{
    private static readonly MySqlType[] s_allTypes = Enum.GetValues<MySqlType>();
    private static readonly Utf8StringCache s_stringCache = new(capacity: 64, maximumByteLength: 64);

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            ExerciseScalarCodecs(data);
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
            ExerciseScalarCodecs(body);
            return;
        }

        // Also exercise MySqlDecimal and MySqlValueCodec on a prefix when short.
        if (body.Length <= 256)
        {
            ExerciseScalarCodecs(body);
        }

        MySqlColumnMetadata[] columns;
        ReadOnlySpan<byte> rowSpan;
        if (mode == 3)
        {
            if (!TryReadColumnDefinitions(body, out columns, out rowSpan))
            {
                return;
            }
        }
        else
        {
            var rawColCount = (control >> 2) & 0x0F;
            var colCount = rawColCount == 15 ? 20 : rawColCount;
            var bytesPerCol = mode == 1 ? 3 : 2;
            var schemaBytes = colCount * bytesPerCol;
            if (body.Length < schemaBytes)
            {
                colCount = body.Length / bytesPerCol;
                schemaBytes = colCount * bytesPerCol;
            }

            columns = BuildColumns(body[..schemaBytes], colCount, bytesPerCol);
            rowSpan = body[schemaBytes..];
        }

        ExerciseTextRow(columns, rowSpan, zeroBehavior);
    }

    internal static void ExerciseScalarCodecs(ReadOnlySpan<byte> value)
    {
        _ = MySqlValueCodec.Describe(value);

        try { _ = MySqlValueCodec.ParseInt64(value); } catch (FormatException) { }
        try { _ = MySqlValueCodec.ParseUInt64(value); } catch (FormatException) { }
        try { _ = MySqlValueCodec.ParseSingle(value); } catch (FormatException) { }
        try { _ = MySqlValueCodec.ParseDouble(value); } catch (FormatException) { }
        try { _ = MySqlValueCodec.ParseDecimal(value); } catch (FormatException) { }
        try { _ = MySqlValueCodec.ParseBit(value); } catch (FormatException) { }
        try { _ = MySqlValueCodec.ParseDate(value, out _); } catch (FormatException) { }
        try { _ = MySqlValueCodec.ParseDateTime(value, out _); } catch (FormatException) { }
        try { _ = MySqlValueCodec.ParseTime(value); } catch (FormatException) { }

        ExerciseMySqlDecimal(value);
        ExerciseAutoFramedJson(value);
    }

    private static readonly MySqlColumnMetadata[] s_singleJsonColumn =
    [
        new MySqlColumnMetadata("j", "j", string.Empty, string.Empty, string.Empty, MySqlType.Json, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 65535, 0),
    ];

    private static void ExerciseAutoFramedJson(ReadOnlySpan<byte> value)
    {
        if (value.Length > 4096)
        {
            return;
        }

        var writer = new MySqlPayloadWriter(value.Length + 10);
        byte[] framed;
        try
        {
            writer.WriteLengthEncodedBytes(value);
            framed = writer.WrittenSpan.ToArray();
        }
        finally
        {
            writer.Release();
        }

        var decoder = new MySqlRowDecoder(s_stringCache, MySqlZeroDateBehavior.Error);
        decoder.SetColumns(s_singleJsonColumn, binary: false);
        DecodeColumn(decoder, framed, framed, 0, s_singleJsonColumn[0]);
    }

    internal static void ExerciseMySqlDecimal(ReadOnlySpan<byte> value)
    {
        MySqlDecimal parsed;
        try
        {
            parsed = MySqlDecimal.Parse(value);
        }
        catch (FormatException)
        {
            return;
        }

        // Round-trip & formatting invariants on every successfully parsed MySqlDecimal
        var scale = parsed.Scale;
        var unscaled = parsed.UnscaledValue;
        var text = parsed.ToString();

        var reparsedFromString = MySqlDecimal.Parse(text);
        if (reparsedFromString != parsed ||
            reparsedFromString.Scale != scale ||
            reparsedFromString.UnscaledValue != unscaled)
        {
            throw new InvalidOperationException(
                $"MySqlDecimal string round-trip mismatch: '{text}' -> '{reparsedFromString}'.");
        }

        var utf8Text = Encoding.UTF8.GetBytes(text);
        var reparsedFromUtf8 = MySqlDecimal.Parse(utf8Text);
        if (reparsedFromUtf8 != parsed)
        {
            throw new InvalidOperationException(
                $"MySqlDecimal UTF-8 round-trip mismatch for '{text}'.");
        }

        // Exercise TryFormatUtf8 across tight and roomy buffers.
        Span<byte> tiny = stackalloc byte[4];
        _ = parsed.TryFormatUtf8(tiny, out _);

        Span<byte> buf = stackalloc byte[128];
        if (parsed.TryFormatUtf8(buf, out var written))
        {
            var formattedUtf8 = buf[..written];
            var fromFormatted = MySqlDecimal.Parse(formattedUtf8);
            if (fromFormatted != parsed || !formattedUtf8.SequenceEqual(utf8Text))
            {
                throw new InvalidOperationException(
                    $"MySqlDecimal TryFormatUtf8 mismatch: expected '{text}', got '{Encoding.UTF8.GetString(formattedUtf8)}'.");
            }
        }

        // Exercise Create(unscaled, scale) round-trip
        var recreated = MySqlDecimal.Create(unscaled, scale);
        if (recreated != parsed || recreated.ToString() != text)
        {
            throw new InvalidOperationException(
                $"MySqlDecimal.Create round-trip mismatch for '{text}'.");
        }

        // ToDecimal may legitimately throw OverflowException when value is outside System.Decimal range.
        try
        {
            _ = parsed.ToDecimal();
        }
        catch (OverflowException)
        {
        }
        catch (FormatException)
        {
        }
    }

    private static void ExerciseTextRow(
        MySqlColumnMetadata[] columns,
        ReadOnlySpan<byte> rowSpan,
        MySqlZeroDateBehavior zeroBehavior)
    {
        var decoder = new MySqlRowDecoder(s_stringCache, zeroBehavior);
        decoder.SetColumns(columns, binary: false);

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

        // Even on unvalidated rows, IsNull / GetField must fail cleanly with InvalidDataException.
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

        // Valid row: decode every column forward and backward to exercise thread-static FieldCursor.
        for (var i = 0; i < columns.Length; i++)
        {
            DecodeColumn(decoder, rowMem, rowSpan, i, columns[i]);
        }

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

        // Also test SqlRow wrapper
        var sqlRow = new SqlRow(decoder.Context, rowMem);
        for (var i = 0; i < columns.Length; i++)
        {
            try
            {
                _ = sqlRow.IsNull(i);
                _ = sqlRow.Get<object>(i);
            }
            catch (Exception ex) when (IsExpectedObjectDecodeException(ex, columns[i].Type))
            {
            }
        }
    }

    internal static void DecodeColumn(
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
        catch (Exception ex) when (IsExpectedObjectDecodeException(ex, meta.Type))
        {
        }

        // Typed decoders matched to column category
        switch (meta.Type)
        {
            case MySqlType.Tiny:
                TryTyped(() => _ = decoder.DecodeBoolean(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeNullableBoolean(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<sbyte>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<byte>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeInt16(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeInt32(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeInt64(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeDouble(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeDecimal(rowMem, ordinal, col), allowOverflow: true);
                break;

            case MySqlType.Short:
            case MySqlType.Year:
            case MySqlType.Int24:
            case MySqlType.Long:
            case MySqlType.LongLong:
                TryTyped(() => _ = decoder.DecodeInt16(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeNullableInt16(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeInt32(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeNullableInt32(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeInt64(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeNullableInt64(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<ushort>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<uint>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<ulong>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeFloat(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeDouble(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeDecimal(rowMem, ordinal, col), allowOverflow: true);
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
                TryTyped(() => _ = decoder.Decode<MySqlDecimal?>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeDecimal(rowMem, ordinal, col), allowOverflow: true);
                TryTyped(() => _ = decoder.DecodeDouble(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<BigInteger>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<Int128>(rowMem, ordinal), allowOverflow: true);
                TryTyped(() => _ = decoder.Decode<UInt128>(rowMem, ordinal), allowOverflow: true);
                break;

            case MySqlType.Bit:
                TryTyped(() => _ = decoder.Decode<ulong>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<ulong?>(rowMem, ordinal), allowOverflow: false);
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
                TryTyped(() => _ = decoder.DecodeNullableDateTimeOffset(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeTimeOnly(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeNullableTimeOnly(rowMem, ordinal, col), allowOverflow: false);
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
                TryTyped(() => _ = decoder.DecodeNullableJsonElement(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeString(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<bool>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<int>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<long>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<double>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<decimal>(rowMem, ordinal), allowOverflow: false);
                break;

            default:
                TryTyped(() => _ = decoder.DecodeString(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeBytes(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeReadOnlyMemory(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.DecodeGuid(rowMem, ordinal, col), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<char>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<char[]>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<IPAddress>(rowMem, ordinal), allowOverflow: false);
                TryTyped(() => _ = decoder.Decode<PhysicalAddress>(rowMem, ordinal), allowOverflow: false);
                break;
        }
    }

    internal static MySqlColumnMetadata[] BuildColumns(
        ReadOnlySpan<byte> schema,
        int colCount,
        int bytesPerCol)
    {
        var columns = new MySqlColumnMetadata[colCount];
        for (var i = 0; i < colCount; i++)
        {
            var b0 = schema[i * bytesPerCol];
            var b1 = schema[(i * bytesPerCol) + 1];

            // Map most values to valid MySqlType enum values, plus keep ~10% arbitrary raw bytes.
            var type = b0 < 230
                ? s_allTypes[b0 % s_allTypes.Length]
                : (MySqlType)b0;

            var flags = MySqlColumnFlags.None;
            if ((b1 & 0x01) != 0) flags |= MySqlColumnFlags.Unsigned;
            if ((b1 & 0x02) != 0) flags |= MySqlColumnFlags.Binary;
            if ((b1 & 0x04) != 0) flags |= MySqlColumnFlags.NotNull;
            if ((b1 & 0x08) != 0) flags |= MySqlColumnFlags.Enum;
            if ((b1 & 0x10) != 0) flags |= MySqlColumnFlags.Set;

            var charset = (b1 & 0x20) != 0 ? MySqlProtocol.BinaryCollation : MySqlProtocol.Utf8Mb4Collation;
            uint colLen = (b1 & 0xC0) switch
            {
                0x00 => 8u,
                0x40 => 64u,
                0x80 => 0u,
                _ => 128u,
            };
            if (bytesPerCol >= 3)
            {
                var b2 = schema[(i * bytesPerCol) + 2];
                colLen = b2 switch
                {
                    0xFE => (uint)int.MaxValue,
                    0xFF => uint.MaxValue,
                    _ => b2,
                };
            }

            columns[i] = new MySqlColumnMetadata(
                $"c{i}",
                $"c{i}",
                string.Empty,
                string.Empty,
                string.Empty,
                type,
                flags,
                charset,
                colLen,
                Decimals: 0);
        }

        return columns;
    }

    internal static bool TryReadColumnDefinitions(
        ReadOnlySpan<byte> body,
        out MySqlColumnMetadata[] columns,
        out ReadOnlySpan<byte> rowSpan)
    {
        columns = [];
        rowSpan = default;
        if (body.Length < 1)
        {
            return false;
        }

        var count = body[0] % 16;
        var pos = 1;
        var list = new MySqlColumnMetadata[count];
        for (var i = 0; i < count; i++)
        {
            if (pos + 2 > body.Length)
            {
                return false;
            }

            var len = body[pos] | (body[pos + 1] << 8);
            pos += 2;
            if (pos + len > body.Length)
            {
                return false;
            }

            try
            {
                list[i] = MySqlColumnCodec.Read(body.Slice(pos, len));
            }
            catch (InvalidDataException)
            {
                return false;
            }
            catch (DecoderFallbackException)
            {
                return false;
            }

            pos += len;
        }

        columns = list;
        rowSpan = body[pos..];
        return true;
    }

    private static bool IsExpectedObjectDecodeException(Exception ex, MySqlType type)
    {
        if (ex is InvalidDataException or FormatException or DecoderFallbackException or JsonException)
        {
            return true;
        }

        // In text protocol, server text integers can legitimately overflow the column's declared width.
        if (ex is OverflowException && type is
            MySqlType.Tiny or MySqlType.Short or MySqlType.Year or
            MySqlType.Int24 or MySqlType.Long or MySqlType.LongLong)
        {
            return true;
        }

        return false;
    }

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
