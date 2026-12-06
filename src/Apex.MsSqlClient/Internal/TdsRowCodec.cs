using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Apex.MsSqlClient.Internal;

/// <summary>
/// Decodes ROW, NBCROW and RETURNVALUE values that are fully in memory into the
/// <see cref="TdsRowBuffer"/> format. Rows use an O(1) offset directory: a 2-byte field count,
/// then per field a 4-byte end offset relative to the payload start (with bit 31 set for NULL),
/// followed by the concatenated field bytes. Standalone RETURNVALUE values keep a 4-byte length
/// (-1 for NULL) followed by value bytes.
/// </summary>
internal static class TdsRowCodec
{
    internal static void ReadRow(
        ref TdsPayloadReader reader,
        ReadOnlySpan<TdsColumn> columns,
        bool nullCompressed,
        TdsRowBuffer row)
    {
        if (!TryReadRow(reader.RemainingSpan, columns, nullCompressed, row, out var consumed))
        {
            throw InvalidRow();
        }

        reader.Position += consumed;
    }

    /// <summary>
    /// Decodes a ROW or NBCROW token from <paramref name="source"/> in one pass. Returns
    /// <see langword="false"/> when the row continues past the end of <paramref name="source"/> or
    /// has invalid lengths, so the caller can fall back to the incremental reader, which reads
    /// across packets and reports the error. It never throws for bad data, and on
    /// <see langword="false"/> <paramref name="row"/> may be partly written.
    /// </summary>
    internal static bool TryReadRow(
        ReadOnlySpan<byte> source,
        ReadOnlySpan<TdsColumn> columns,
        bool nullCompressed,
        TdsRowBuffer row,
        out int consumed)
    {
        consumed = 0;
        var count = columns.Length;
        var position = 0;
        ReadOnlySpan<byte> nullBitmap = default;
        if (nullCompressed)
        {
            var bitmapLength = (count + 7) / 8;
            if (source.Length < bitmapLength)
            {
                return false;
            }

            nullBitmap = source[..bitmapLength];
            position = bitmapLength;
        }

        row.BeginRow(count);
        for (var i = 0; i < count; i++)
        {
            if (nullCompressed && (nullBitmap[i >> 3] & (1 << (i & 7))) != 0)
            {
                row.WriteRowNull();
                continue;
            }

            if (!TryReadRowField(source, ref position, columns[i].Layout, row))
            {
                return false;
            }
        }

        consumed = position;
        return true;
    }

    /// <summary>
    /// Scans a ROW or NBCROW token directly in <paramref name="source"/> without copying any field
    /// bytes, recording each field's offset (relative to <paramref name="baseOffset"/>) and byte
    /// length (-1 for NULL) in caller-owned arrays. Returns <see langword="false"/> if the row is
    /// incomplete or contains a multi-chunk PLP value that requires reassembly.
    /// </summary>
    internal static bool TryScanRow(
        ReadOnlySpan<byte> source,
        int baseOffset,
        ReadOnlySpan<TdsColumn> columns,
        bool nullCompressed,
        int[] fieldOffsets,
        int[] fieldLengths,
        out int consumed)
    {
        consumed = 0;
        var count = columns.Length;
        var position = 0;
        ReadOnlySpan<byte> nullBitmap = default;
        if (nullCompressed)
        {
            var bitmapLength = (count + 7) >> 3;
            if (source.Length < bitmapLength)
            {
                return false;
            }

            nullBitmap = source[..bitmapLength];
            position = bitmapLength;
        }

        for (var i = 0; i < count; i++)
        {
            if (nullCompressed && (nullBitmap[i >> 3] & (1 << (i & 7))) != 0)
            {
                fieldOffsets[i] = 0;
                fieldLengths[i] = -1;
                continue;
            }

            var layout = columns[i].Layout;
            int length;
            switch (layout.Kind)
            {
                case TdsFieldKind.Fixed:
                    length = layout.FixedLength;
                    break;
                case TdsFieldKind.ByteLength:
                    if (position >= source.Length)
                    {
                        return false;
                    }

                    length = source[position++];
                    if (length == 0)
                    {
                        fieldOffsets[i] = 0;
                        fieldLengths[i] = -1;
                        continue;
                    }

                    break;
                case TdsFieldKind.UShortLength:
                    if (source.Length - position < sizeof(ushort))
                    {
                        return false;
                    }

                    length = BinaryPrimitives.ReadUInt16LittleEndian(source[position..]);
                    position += sizeof(ushort);
                    if (length == ushort.MaxValue)
                    {
                        fieldOffsets[i] = 0;
                        fieldLengths[i] = -1;
                        continue;
                    }

                    break;
                case TdsFieldKind.Plp:
                    if (!TryScanPlpField(source, baseOffset, ref position, out fieldOffsets[i], out fieldLengths[i]))
                    {
                        return false;
                    }

                    continue;
                case TdsFieldKind.TextPointer:
                    if (!TryReadTextPointerLength(source, ref position, out length))
                    {
                        return false;
                    }

                    if (length < 0)
                    {
                        fieldOffsets[i] = 0;
                        fieldLengths[i] = -1;
                        continue;
                    }

                    break;
                case TdsFieldKind.Null:
                    fieldOffsets[i] = 0;
                    fieldLengths[i] = -1;
                    continue;
                default:
                    throw layout.Unsupported();
            }

            if (length > source.Length - position)
            {
                return false;
            }

            fieldOffsets[i] = baseOffset + position;
            fieldLengths[i] = length;
            position += length;
        }

        consumed = position;
        return true;
    }

    private static bool TryScanPlpField(
        ReadOnlySpan<byte> source,
        int baseOffset,
        ref int position,
        out int offset,
        out int length)
    {
        offset = 0;
        length = -1;
        if (source.Length - position < sizeof(ulong))
        {
            return false;
        }

        var totalLength = BinaryPrimitives.ReadUInt64LittleEndian(source[position..]);
        position += sizeof(ulong);
        if (totalLength == ulong.MaxValue)
        {
            return true;
        }

        if (source.Length - position < sizeof(uint))
        {
            return false;
        }

        var firstChunk = BinaryPrimitives.ReadUInt32LittleEndian(source[position..]);
        position += sizeof(uint);
        if (firstChunk == 0)
        {
            if (!PlpLengthMatches(totalLength, 0))
            {
                return false;
            }

            offset = baseOffset + position;
            length = 0;
            return true;
        }

        if (firstChunk > (uint)(source.Length - position))
        {
            return false;
        }

        var chunkStart = position;
        position += (int)firstChunk;
        if (source.Length - position < sizeof(uint))
        {
            return false;
        }

        var nextChunk = BinaryPrimitives.ReadUInt32LittleEndian(source[position..]);
        if (nextChunk != 0)
        {
            // Multi-chunk PLP requires contiguous reassembly into TdsRowBuffer.
            return false;
        }

        position += sizeof(uint);
        if (!PlpLengthMatches(totalLength, (int)firstChunk))
        {
            return false;
        }

        offset = baseOffset + chunkStart;
        length = (int)firstChunk;
        return true;
    }

    /// <summary>
    /// Decodes a ROW or NBCROW token directly into <paramref name="destination"/> (typically a
    /// <see cref="Apex.SqlClient.Internal.SqlRowPageCollectionBuilder"/> scratch page), skipping
    /// the intermediate <see cref="TdsRowBuffer"/> copy. Returns <see langword="false"/> if the
    /// row does not fit in <paramref name="source"/> or <paramref name="destination"/>.
    /// </summary>
    internal static bool TryReadRowToSpan(
        ReadOnlySpan<byte> source,
        ReadOnlySpan<TdsColumn> columns,
        bool nullCompressed,
        Span<byte> destination,
        out int consumed,
        out int written)
    {
        consumed = 0;
        written = 0;
        var count = columns.Length;
        var headerLength = sizeof(ushort) + (count << 2);
        if (destination.Length < headerLength)
        {
            return false;
        }

        var position = 0;
        ReadOnlySpan<byte> nullBitmap = default;
        if (nullCompressed)
        {
            var bitmapLength = (count + 7) >> 3;
            if (source.Length < bitmapLength)
            {
                return false;
            }

            nullBitmap = source[..bitmapLength];
            position = bitmapLength;
        }

        BinaryPrimitives.WriteUInt16LittleEndian(destination, (ushort)count);
        var writePos = headerLength;
        var dirOffset = sizeof(ushort);

        for (var i = 0; i < count; i++)
        {
            if (nullCompressed && (nullBitmap[i >> 3] & (1 << (i & 7))) != 0)
            {
                BinaryPrimitives.WriteInt32LittleEndian(
                    destination[dirOffset..],
                    (writePos - headerLength) | TdsRowBuffer.NullDirectoryFlag);
                dirOffset += sizeof(int);
                continue;
            }

            var layout = columns[i].Layout;
            int length;
            switch (layout.Kind)
            {
                case TdsFieldKind.Fixed:
                    length = layout.FixedLength;
                    break;
                case TdsFieldKind.ByteLength:
                    if (position >= source.Length)
                    {
                        return false;
                    }

                    length = source[position++];
                    if (length == 0)
                    {
                        BinaryPrimitives.WriteInt32LittleEndian(
                            destination[dirOffset..],
                            (writePos - headerLength) | TdsRowBuffer.NullDirectoryFlag);
                        dirOffset += sizeof(int);
                        continue;
                    }

                    break;
                case TdsFieldKind.UShortLength:
                    if (source.Length - position < sizeof(ushort))
                    {
                        return false;
                    }

                    length = BinaryPrimitives.ReadUInt16LittleEndian(source[position..]);
                    position += sizeof(ushort);
                    if (length == ushort.MaxValue)
                    {
                        BinaryPrimitives.WriteInt32LittleEndian(
                            destination[dirOffset..],
                            (writePos - headerLength) | TdsRowBuffer.NullDirectoryFlag);
                        dirOffset += sizeof(int);
                        continue;
                    }

                    break;
                case TdsFieldKind.Plp:
                    return false;
                case TdsFieldKind.TextPointer:
                    if (!TryReadTextPointerLength(source, ref position, out length))
                    {
                        return false;
                    }

                    if (length < 0)
                    {
                        BinaryPrimitives.WriteInt32LittleEndian(
                            destination[dirOffset..],
                            (writePos - headerLength) | TdsRowBuffer.NullDirectoryFlag);
                        dirOffset += sizeof(int);
                        continue;
                    }

                    break;
                case TdsFieldKind.Null:
                    BinaryPrimitives.WriteInt32LittleEndian(
                        destination[dirOffset..],
                        (writePos - headerLength) | TdsRowBuffer.NullDirectoryFlag);
                    dirOffset += sizeof(int);
                    continue;
                default:
                    throw layout.Unsupported();
            }

            if (length > source.Length - position || length > destination.Length - writePos)
            {
                return false;
            }

            if (length > 0)
            {
                source.Slice(position, length).CopyTo(destination[writePos..]);
                position += length;
                writePos += length;
            }

            BinaryPrimitives.WriteInt32LittleEndian(destination[dirOffset..], writePos - headerLength);
            dirOffset += sizeof(int);
        }

        consumed = position;
        written = writePos;
        return true;
    }

    internal static void ReadValue(
        ref TdsPayloadReader reader,
        TdsTypeInfo typeInfo,
        TdsRowBuffer value)
    {
        value.Clear();
        var position = 0;
        if (!TryReadStandaloneField(reader.RemainingSpan, ref position, TdsFieldLayout.For(typeInfo), value))
        {
            throw InvalidRow();
        }

        reader.Position += position;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool TryReadRowField(
        ReadOnlySpan<byte> source,
        ref int position,
        TdsFieldLayout layout,
        TdsRowBuffer row)
    {
        int length;
        switch (layout.Kind)
        {
            case TdsFieldKind.Fixed:
                length = layout.FixedLength;
                break;
            case TdsFieldKind.ByteLength:
                if (position >= source.Length)
                {
                    return false;
                }

                length = source[position++];
                if (length == 0)
                {
                    row.WriteRowNull();
                    return true;
                }

                break;
            case TdsFieldKind.UShortLength:
                if (source.Length - position < sizeof(ushort))
                {
                    return false;
                }

                length = BinaryPrimitives.ReadUInt16LittleEndian(source[position..]);
                position += sizeof(ushort);
                if (length == ushort.MaxValue)
                {
                    row.WriteRowNull();
                    return true;
                }

                break;
            case TdsFieldKind.Plp:
                return TryReadPlpRow(source, ref position, row);
            case TdsFieldKind.TextPointer:
                if (!TryReadTextPointerLength(source, ref position, out length))
                {
                    return false;
                }

                if (length < 0)
                {
                    row.WriteRowNull();
                    return true;
                }

                break;
            case TdsFieldKind.Null:
                row.WriteRowNull();
                return true;
            default:
                throw layout.Unsupported();
        }

        if (length > source.Length - position)
        {
            return false;
        }

        row.WriteRowValue(source.Slice(position, length));
        position += length;
        return true;
    }

    private static bool TryReadStandaloneField(
        ReadOnlySpan<byte> source,
        ref int position,
        TdsFieldLayout layout,
        TdsRowBuffer row)
    {
        int length;
        switch (layout.Kind)
        {
            case TdsFieldKind.Fixed:
                length = layout.FixedLength;
                break;
            case TdsFieldKind.ByteLength:
                if (position >= source.Length)
                {
                    return false;
                }

                length = source[position++];
                if (length == 0)
                {
                    row.WriteNull();
                    return true;
                }

                break;
            case TdsFieldKind.UShortLength:
                if (source.Length - position < sizeof(ushort))
                {
                    return false;
                }

                length = BinaryPrimitives.ReadUInt16LittleEndian(source[position..]);
                position += sizeof(ushort);
                if (length == ushort.MaxValue)
                {
                    row.WriteNull();
                    return true;
                }

                break;
            case TdsFieldKind.Plp:
                return TryReadPlpStandalone(source, ref position, row);
            case TdsFieldKind.TextPointer:
                if (!TryReadTextPointerLength(source, ref position, out length))
                {
                    return false;
                }

                if (length < 0)
                {
                    row.WriteNull();
                    return true;
                }

                break;
            case TdsFieldKind.Null:
                row.WriteNull();
                return true;
            default:
                throw layout.Unsupported();
        }

        if (length > source.Length - position)
        {
            return false;
        }

        row.WriteValue(source.Slice(position, length));
        position += length;
        return true;
    }

    private static bool TryReadTextPointerLength(
        ReadOnlySpan<byte> source,
        ref int position,
        out int length)
    {
        length = -1;
        if (position >= source.Length)
        {
            return false;
        }

        int pointerLength = source[position];
        if (pointerLength == 0)
        {
            position++;
            return true;
        }

        // Pointer length byte, pointer, 8-byte timestamp, 4-byte data length.
        var header = 1 + pointerLength + 8 + sizeof(int);
        if (header > source.Length - position)
        {
            return false;
        }

        length = BinaryPrimitives.ReadInt32LittleEndian(source[(position + header - sizeof(int))..]);
        if (length < 0)
        {
            // Invalid; the incremental reader reports it.
            return false;
        }

        position += header;
        return true;
    }

    private static bool TryReadPlpRow(ReadOnlySpan<byte> source, ref int position, TdsRowBuffer row)
    {
        if (source.Length - position < sizeof(ulong))
        {
            return false;
        }

        var totalLength = BinaryPrimitives.ReadUInt64LittleEndian(source[position..]);
        position += sizeof(ulong);
        if (totalLength == ulong.MaxValue)
        {
            row.WriteRowNull();
            return true;
        }

        var valueOffset = row.WrittenCount;
        while (true)
        {
            if (source.Length - position < sizeof(uint))
            {
                return false;
            }

            var chunkLength = BinaryPrimitives.ReadUInt32LittleEndian(source[position..]);
            position += sizeof(uint);
            if (chunkLength == 0)
            {
                break;
            }

            if (chunkLength > (uint)(source.Length - position))
            {
                return false;
            }

            row.Write(source.Slice(position, (int)chunkLength));
            position += (int)chunkLength;
        }

        var valueLength = row.WrittenCount - valueOffset;
        if (!PlpLengthMatches(totalLength, valueLength))
        {
            return false;
        }

        row.CompleteRowVariableField();
        return true;
    }

    private static bool TryReadPlpStandalone(ReadOnlySpan<byte> source, ref int position, TdsRowBuffer row)
    {
        if (source.Length - position < sizeof(ulong))
        {
            return false;
        }

        var totalLength = BinaryPrimitives.ReadUInt64LittleEndian(source[position..]);
        position += sizeof(ulong);
        if (totalLength == ulong.MaxValue)
        {
            row.WriteNull();
            return true;
        }

        var lengthOffset = row.WrittenCount;
        row.WriteInt32LittleEndian(0);
        var valueOffset = row.WrittenCount;
        while (true)
        {
            if (source.Length - position < sizeof(uint))
            {
                return false;
            }

            var chunkLength = BinaryPrimitives.ReadUInt32LittleEndian(source[position..]);
            position += sizeof(uint);
            if (chunkLength == 0)
            {
                break;
            }

            if (chunkLength > (uint)(source.Length - position))
            {
                return false;
            }

            row.Write(source.Slice(position, (int)chunkLength));
            position += (int)chunkLength;
        }

        var valueLength = row.WrittenCount - valueOffset;
        if (!PlpLengthMatches(totalLength, valueLength))
        {
            return false;
        }

        row.PatchInt32LittleEndian(lengthOffset, valueLength);
        return true;
    }

    /// <summary>Checks a standalone PLP value against its declared length and writes its field length.</summary>
    internal static void CompletePlp(
        TdsRowBuffer row,
        int lengthOffset,
        int valueOffset,
        ulong totalLength)
    {
        var valueLength = checked(row.WrittenCount - valueOffset);
        if (!PlpLengthMatches(totalLength, valueLength))
        {
            throw new InvalidDataException(
              $"SQL Server PLP value declared {totalLength} bytes but contained {valueLength}.");
        }

        row.PatchInt32LittleEndian(lengthOffset, valueLength);
    }

    /// <summary>Checks a row PLP field against its declared length and records its end offset in the row directory.</summary>
    internal static void CompleteRowPlp(
        TdsRowBuffer row,
        int valueOffset,
        ulong totalLength)
    {
        var valueLength = checked(row.WrittenCount - valueOffset);
        if (!PlpLengthMatches(totalLength, valueLength))
        {
            throw new InvalidDataException(
              $"SQL Server PLP value declared {totalLength} bytes but contained {valueLength}.");
        }

        row.CompleteRowVariableField();
    }

    internal const ulong UnknownPlpLength = 0xFFFF_FFFF_FFFF_FFFE;

    private static bool PlpLengthMatches(ulong totalLength, int valueLength) =>
      totalLength == UnknownPlpLength || totalLength == (ulong)valueLength;

    private static InvalidDataException InvalidRow() =>
      new("A SQL Server row is truncated or has invalid lengths.");

    internal static InvalidDataException NegativeLobLength() =>
      new("SQL Server LOB value has a negative length.");
}
