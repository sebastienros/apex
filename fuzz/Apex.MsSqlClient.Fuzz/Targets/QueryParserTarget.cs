using System.Buffers;
using System.Collections;
using System.Net;
using System.Net.NetworkInformation;
using System.Numerics;
using System.Reflection;
using System.Text;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class QueryParserTarget
{
    private static readonly Func<ApexDbParameterCollection, int, string[]?> s_extractParamNames =
        typeof(MsSqlAdoReaderFactory)
            .GetMethod("ExtractParameterNames", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<ApexDbParameterCollection, int, string[]?>>();

    internal static void Run(ReadOnlySpan<byte> data)
    {
        var sql = Encoding.UTF8.GetString(data);

        // 1. SQL text inspection (ADO.NET non-query routing + ApexSqlText + GetOperation)
        _ = MsSqlConnection.GetOperation(sql);

        var emptyParams = new MsSqlDbParameterCollection();
        _ = MsSqlAdoReaderFactory.Instance.CanExecuteNonQuery(sql, emptyParams);

        // 2. Named parameter validation (ExtractParameterNames)
        var namedParams = new MsSqlDbParameterCollection();
        var rawParamName = sql.Length > 160 ? sql[..160] : sql;
        namedParams.Add(new MsSqlDbParameter { ParameterName = rawParamName, Value = 1 });
        _ = MsSqlAdoReaderFactory.Instance.CanExecuteNonQuery(sql, namedParams);
        try
        {
            _ = s_extractParamNames(namedParams, 1);
        }
        catch (ArgumentException)
        {
        }

        // 3. TdsRequestWriter: SQLBatch, sp_executesql, sp_prepexec, sp_execute, sp_unprepare, DefinitionsMatch
        var txDesc = data.Length >= 8 ? BitConverter.ToInt64(data[..8]) : 0L;
        _ = TdsRequestWriter.BuildSqlBatch(sql, txDesc);

        var fuzzParams = BuildFuzzParameters(data, sql);
        var definitions = TdsRequestWriter.BuildDefinitions(fuzzParams);
        if (!TdsRequestWriter.DefinitionsMatch(definitions, fuzzParams))
        {
            throw new InvalidOperationException("TdsRequestWriter.DefinitionsMatch returned false for its own BuildDefinitions output.");
        }

        // Fuzz DefinitionsMatch and GetDeclaredType with arbitrary fuzz string as definitions!
        _ = TdsRequestWriter.DefinitionsMatch(sql, fuzzParams);

        var nullParams = SqlParameters.Create(SqlValue.Null, SqlValue.Null, SqlValue.Null);
        _ = TdsRequestWriter.DefinitionsMatch(sql, nullParams);
        _ = TdsRequestWriter.BuildExecute(1, nullParams, txDesc, parameterNames: null, definitions: sql);

        try
        {
            _ = TdsRequestWriter.BuildExecuteSql(sql, fuzzParams, txDesc);
            _ = TdsRequestWriter.BuildPrepareExecute(sql, definitions, fuzzParams, txDesc);
            _ = TdsRequestWriter.BuildExecute(42, fuzzParams, txDesc, parameterNames: null, definitions: definitions);
            _ = TdsRequestWriter.BuildUnprepare(42, txDesc);
        }
        catch (OverflowException)
        {
        }
        catch (ArgumentOutOfRangeException)
        {
        }

        // 4. TdsLogin7.Encode with fuzz-derived fields
        var field = sql.Length > 140 ? sql[..140] : sql;
        var opts = new MsSqlConnectOptions
        {
            Host = string.IsNullOrEmpty(field) ? "localhost" : field,
            Username = field,
            Password = field,
            Database = field,
            ApplicationName = field,
            ClientInterfaceName = field,
            WorkstationId = field,
            EncryptionMode = (data.Length > 0 && (data[0] & 1) != 0)
                ? MsSqlEncryptionMode.Strict
                : MsSqlEncryptionMode.Require,
        };
        try
        {
            _ = TdsLogin7.Encode(opts);
            if (!string.IsNullOrEmpty(field))
            {
                _ = TdsLogin7.Encode(opts, new TdsFedAuthLogin(field, true, data.Length > 32 ? data[..32].ToArray() : []));
            }
        }
        catch (ArgumentOutOfRangeException)
        {
        }
    }

    private static SqlParameters BuildFuzzParameters(ReadOnlySpan<byte> data, string sql)
    {
        if (data.IsEmpty)
        {
            return SqlParameters.Create(SqlValue.Null);
        }

        var selector = data[0] % 10;
        var bytes = data.Length > 1 ? data[1..].ToArray() : [];
        return selector switch
        {
            0 => SqlParameters.Create(SqlValue.Null, true, (short)-42, 12345, 9876543210L),
            1 => SqlParameters.Create(1.5f, -2.5d, 12345.67m, sql),
            2 => SqlParameters.Create(bytes, new ReadOnlyMemory<byte>(bytes), Guid.Empty),
            3 => SqlParameters.Create(
                new DateOnly(2026, 12, 26),
                new TimeOnly(12, 34, 56),
                new DateTime(2026, 12, 26, 1, 2, 3, DateTimeKind.Utc),
                new DateTimeOffset(2026, 12, 26, 1, 2, 3, TimeSpan.FromHours(-5))),
            4 => SqlParameters.Create(
                SqlValue.From((byte)200),
                SqlValue.From((sbyte)-10),
                SqlValue.From((Half)1.5f),
                SqlValue.From('Z')),
            5 => SqlParameters.Create(
                SqlValue.From(new BigInteger(bytes)),
                SqlValue.From((Int128)123456789L),
                SqlValue.From((UInt128)987654321UL)),
            6 => SqlParameters.Create(
                SqlValue.From(TimeSpan.FromTicks(data.Length >= 8 ? Math.Abs(BitConverter.ToInt64(data[..8])) % TimeSpan.TicksPerDay : 0)),
                SqlValue.From(sql.ToCharArray()),
                SqlValue.From(IPAddress.Loopback)),
            7 => SqlParameters.Create(
                SqlValue.From(new PhysicalAddress(bytes.Length > 0 ? bytes : [1, 2, 3, 4, 5, 6])),
                SqlValue.From(new BitArray(bytes.Length > 0 ? bytes : [0x55]))),
            8 => SqlParameters.Create(new string('A', Math.Min(data.Length * 128, 8200))),
            _ => SqlParameters.Create(sql, bytes, SqlValue.Null),
        };
    }
}
