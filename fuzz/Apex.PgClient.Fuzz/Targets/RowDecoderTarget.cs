using System.Buffers.Binary;
using System.Collections;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Text.Json;
using Apex.PgClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class RowDecoderTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        var flags = data[0];
        var descLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(1, 2));
        var body = data[3..];
        if (descLen > body.Length)
        {
            descLen = (ushort)body.Length;
        }

        var descPayload = body[..descLen];
        var rowPayload = body[descLen..];

        SqlDataFormat? formatOverride = (flags & 3) switch
        {
            1 => SqlDataFormat.Text,
            2 => SqlDataFormat.Binary,
            _ => null,
        };

        var cacheCap = (flags & 4) != 0 ? 16 : 0;
        var decoder = new PgRowDecoder(cacheCap, 64, cacheCap, 128);
        var shapeCache = new PgResultShapeCache();

        SqlRowContext context;
        try
        {
            context = shapeCache.GetOrAdd(
                descPayload,
                decoder,
                span => PgInternals.ParseColumnsArray(span, formatOverride));
        }
        catch (InvalidDataException)
        {
            return;
        }

        var columns = context.Columns;
        for (var i = 0; i < columns.Length; i++)
        {
            _ = PgAdoColumnTypes.GetFieldType(columns[i]);
            _ = PgAdoColumnTypes.GetDataTypeName(columns[i]);
        }

        // Exercise SqlRowPageCollectionBuilder + SqlRow
        var rowMemory = new ReadOnlyMemory<byte>(rowPayload.ToArray());
        var row = new SqlRow(context, rowMemory);

        int fieldCount;
        try
        {
            fieldCount = row.Count;
        }
        catch (InvalidDataException)
        {
            return;
        }

        var limit = Math.Min(columns.Length, Math.Min(fieldCount, 64));

        // Forward pass (hits ordinal 0, 1, and GetFieldCached cursor fast path)
        for (var i = 0; i < limit; i++)
        {
            DecodeColumn(row, i, columns[i]);
        }

        // Reverse pass + buffer mutation notification (exercises cursor invalidation)
        if (limit > 0)
        {
            PgRowDecoder.NotifyBufferMutated();
            for (var i = limit - 1; i >= 0; i--)
            {
                try
                {
                    if (!row.IsNull(i))
                    {
                        _ = row.Get<object>(i);
                    }
                }
                catch (Exception ex) when (IsExpectedDecodeException(ex, columns[i]))
                {
                }
            }

            // Exercise GetOrdinal for first column if non-empty name
            if (!string.IsNullOrEmpty(columns[0].Name))
            {
                _ = row.GetOrdinal(columns[0].Name);
            }
        }

        // Also test SqlRowPageCollectionBuilder with the row
        var builder = new SqlRowPageCollectionBuilder(decoder, retainScratchOnReset: false);
        try
        {
            builder.Add(rowPayload);
            var rowSet = builder.BuildRowSet(context, 1, "SELECT 1");
            if (rowSet.Count > 0 && limit > 0)
            {
                try
                {
                    _ = rowSet[0].IsNull(0);
                    _ = rowSet[0].Get<object>(0);
                }
                catch (Exception ex) when (IsExpectedDecodeException(ex, columns[0]))
                {
                }
            }
        }
        finally
        {
            builder.Release();
            decoder.DisableCache();
        }
    }

    private static void DecodeColumn(SqlRow row, int ordinal, SqlColumn col)
    {
        try
        {
            if (row.IsNull(ordinal))
            {
                _ = row.Get<int?>(ordinal);
                _ = row.Get<string?>(ordinal);
                return;
            }

            _ = row.Get<object>(ordinal);
            _ = row.TryGet<int>(ordinal, out _);
            _ = row.TryGet<string>(ordinal, out _);

            switch (col.TypeId)
            {
                case 16: _ = row.GetBoolean(ordinal); break;
                case 17:
                    _ = row.GetBytes(ordinal);
                    _ = row.Get<ReadOnlyMemory<byte>>(ordinal);
                    break;
                case 18 or 19 or 25 or 1042 or 1043:
                    _ = row.GetString(ordinal);
                    _ = row.Get<ReadOnlyMemory<byte>>(ordinal);
                    break;
                case 20: _ = row.GetInt64(ordinal); break;
                case 21: _ = row.GetInt16(ordinal); break;
                case 23: _ = row.GetInt32(ordinal); break;
                case 700: _ = row.GetFloat(ordinal); break;
                case 701: _ = row.GetDouble(ordinal); break;
                case 790: _ = row.Get<PgMoney>(ordinal); break;
                case 1082: _ = row.GetDateOnly(ordinal); break;
                case 1083: _ = row.GetTimeOnly(ordinal); break;
                case 1114: _ = row.GetDateTime(ordinal); break;
                case 1184: _ = row.GetDateTimeOffset(ordinal); break;
                case 1186: _ = row.Get<PgInterval>(ordinal); break;
                case 1266: _ = row.Get<PgTimeWithTimeZone>(ordinal); break;
                case 1700:
                    _ = row.Get<PgNumeric>(ordinal);
                    try { _ = row.GetDecimal(ordinal); } catch (OverflowException) { }
                    break;
                case 2950: _ = row.GetGuid(ordinal); break;
                case 600: _ = row.Get<PgPoint>(ordinal); break;
                case 601: _ = row.Get<PgLineSegment>(ordinal); break;
                case 602: _ = row.Get<PgPath>(ordinal); break;
                case 603: _ = row.Get<PgBox>(ordinal); break;
                case 604: _ = row.Get<PgPolygon>(ordinal); break;
                case 628: _ = row.Get<PgLine>(ordinal); break;
                case 650: _ = row.Get<PgCidr>(ordinal); break;
                case 718: _ = row.Get<PgCircle>(ordinal); break;
                case 869: _ = row.Get<PgInet>(ordinal); break;
                case 774 or 829: _ = row.Get<PhysicalAddress>(ordinal); break;
                case 1560 or 1562: _ = row.Get<BitArray>(ordinal); break;
                case 114 or 3802: _ = row.Get<JsonElement>(ordinal); break;
                case 1007: _ = row.GetArray<int?>(ordinal); break;
                case 1009: _ = row.GetArray<string?>(ordinal); break;
                case 1231: _ = row.GetArray<PgNumeric?>(ordinal); break;
                case 1701: _ = row.Get<BigInteger>(ordinal); break;
            }
        }
        catch (Exception ex) when (IsExpectedDecodeException(ex, col))
        {
        }
    }

    private static bool IsExpectedDecodeException(Exception ex, SqlColumn col = default) =>
        ex is InvalidDataException or
            FormatException or
            NotSupportedException or
            PgUnsupportedTypeException or
            JsonException or
            InvalidCastException ||
        (ex is OverflowException &&
         col.Format == SqlDataFormat.Binary &&
         col.TypeId is 1083 or 1114 or 1184 or 1266 or 1183 or 1115 or 1185 or 1270);
}
