using System.Buffers.Binary;
using System.Collections;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Text;
using Apex.PgClient.Internal;
using Apex.SqlClient;

namespace Apex.PgClient.Fuzz.Targets;

internal static class SqlTextTarget
{
    private static readonly PgDbParameterCollection s_emptyAdoParams = new();

    private static readonly PgType[] s_paramTypes =
    [
        PgType.Boolean,
        PgType.Bytea,
        PgType.Smallint,
        PgType.Integer,
        PgType.Bigint,
        PgType.Text,
        PgType.Varchar,
        PgType.Real,
        PgType.DoublePrecision,
        PgType.Numeric,
        PgType.Money,
        PgType.Date,
        PgType.Time,
        PgType.Timestamp,
        PgType.TimestampTz,
        PgType.Interval,
        PgType.TimeTz,
        PgType.Uuid,
        PgType.Json,
        PgType.Jsonb,
        PgType.IntegerArray,
        PgType.TextArray,
        PgType.ByteaArray,
        PgType.BigintArray,
        PgType.NumericArray,
        PgType.JsonbArray,
        new PgType(600, "point"),
        new PgType(869, "inet"),
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        var sql = Encoding.UTF8.GetString(data);

        // 1. PgSqlText invariants — must NEVER throw on any string
        var multi = PgSqlText.HasMultipleStatements(sql);
        var single = PgSqlText.IsSingleStatement(sql);
        if (multi && single)
        {
            throw new InvalidOperationException(
                $"PgSqlText contradiction: both HasMultipleStatements and IsSingleStatement are true for '{sql}'.");
        }

        _ = PgSqlText.GetLeadingKeyword(sql);
        _ = PgAdoReaderFactory.Instance.CanExecuteNonQuery(sql, s_emptyAdoParams);
        _ = PgInternals.GetOperation(sql);
        _ = PgConnection.ReportsRecordsAffected(sql);

        // 2. PgWireWriter null-byte rejection security invariant & framing
        using var sink = new FuzzDuplexStream([]);
        var writer = new PgWireWriter(sink, new PgTypeRegistry());
        if (sql.Contains('\0', StringComparison.Ordinal))
        {
            var rejected = false;
            try
            {
                writer.WriteQuery(sql);
            }
            catch (ArgumentException ex) when (ex.GetType() == typeof(ArgumentException))
            {
                rejected = true;
            }

            if (!rejected)
            {
                throw new InvalidOperationException("SECURITY INVARIANT VIOLATION: PgWireWriter.WriteQuery accepted SQL containing embedded NUL byte!");
            }
        }
        else
        {
            writer.WriteQuery(sql);
            writer.FlushAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();

            if (sql.Length > 0)
            {
                var param = SqlValue.From(sql);
                writer.WriteExtendedQuery(sql, SqlParameters.Create(param));
                writer.FlushAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            }
        }

        // 3. PgParameterEncoder & PgTextCodec.FormatParameter
        if (data.Length >= 3)
        {
            var typeIdx = data[0] % s_paramTypes.Length;
            var format = (PgParameterFormat)(data[1] % 3);
            var valueKind = data[2] % 16;
            var rest = data[3..];
            var pgType = s_paramTypes[typeIdx];
            var sqlValue = BuildSqlValue(valueKind, rest);
            var parameter = new PgParameter(pgType, sqlValue, format);

            try
            {
                var resolved = PgParameterEncoder.ResolveFormat(parameter);
                if (!sqlValue.IsNull)
                {
                    _ = PgParameterEncoder.Encode(parameter, resolved);
                }
            }
            catch (NotSupportedException)
            {
            }
            catch (InvalidCastException)
            {
            }

            if (!sqlValue.IsNull)
            {
                _ = PgTextCodec.FormatParameter(sqlValue);
            }
        }
    }

    private static SqlValue BuildSqlValue(int kind, ReadOnlySpan<byte> rest)
    {
        return kind switch
        {
            0 => SqlValue.Null,
            1 => SqlValue.From(rest.Length > 0 && (rest[0] & 1) != 0),
            2 => SqlValue.From(rest.Length >= 2 ? BinaryPrimitives.ReadInt16BigEndian(rest) : (short)0),
            3 => SqlValue.From(rest.Length >= 4 ? BinaryPrimitives.ReadInt32BigEndian(rest) : 0),
            4 => SqlValue.From(rest.Length >= 8 ? BinaryPrimitives.ReadInt64BigEndian(rest) : 0L),
            5 => SqlValue.From(rest.Length >= 4 ? BitConverter.Int32BitsToSingle(BinaryPrimitives.ReadInt32BigEndian(rest)) : 0f),
            6 => SqlValue.From(rest.Length >= 8 ? BitConverter.Int64BitsToDouble(BinaryPrimitives.ReadInt64BigEndian(rest)) : 0d),
            7 => SqlValue.From(Encoding.UTF8.GetString(rest)),
            8 => SqlValue.From(rest.ToArray()),
            9 => SqlValue.From(rest.Length >= 16 ? new Guid(rest[..16]) : Guid.Empty),
            10 => SqlValue.From(new DateOnly(2026, (rest.Length > 0 ? rest[0] % 12 : 0) + 1, (rest.Length > 1 ? rest[1] % 28 : 0) + 1)),
            11 => SqlValue.From(new DateTime(2026, 1, 1, 0, 0, 0, rest.Length > 0 && (rest[0] & 1) != 0 ? DateTimeKind.Utc : DateTimeKind.Unspecified)),
            12 => SqlValue.From(new PgInterval(
                rest.Length >= 4 ? BinaryPrimitives.ReadInt32BigEndian(rest) : 0,
                rest.Length >= 8 ? BinaryPrimitives.ReadInt32BigEndian(rest[4..]) : 0,
                0, 0, 0,
                rest.Length >= 12 ? BinaryPrimitives.ReadInt32BigEndian(rest[8..]) : 0,
                rest.Length >= 16 ? BinaryPrimitives.ReadInt32BigEndian(rest[12..]) : 0)),
            13 => SqlValue.From(new string?[] { Encoding.UTF8.GetString(rest), null, "a\"b\\c" }),
            14 => SqlValue.From(new BigInteger(rest.Length > 0 ? rest[..Math.Min(rest.Length, 32)] : [0])),
            _ => SqlValue.From(new BitArray(rest.Length > 0 ? rest[..Math.Min(rest.Length, 16)].ToArray() : [0])),
        };
    }
}
