using System.Collections.Concurrent;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Full-stack ADO.NET fuzz target driving <see cref="MySqlDbConnection"/>,
/// <see cref="MySqlDbCommand"/>, <see cref="MySqlDbDataReader"/>, <see cref="MySqlDbBatch"/>,
/// <see cref="MySqlDbTransaction"/>, <see cref="MySqlDbParameter"/>, and
/// <see cref="ApexDbTypeConverter"/> over deterministic in-memory
/// <see cref="ScriptedMySqlServerStream"/> instances backed by
/// <see cref="SqlConnectionPool{TConnection}"/>.
/// </summary>
internal static class AdoNetTarget
{
    private static readonly int[][] s_chunkPatterns =
    [
        [4096],
        [1],
        [3, 7, 1, 19],
        [13, 2, 64],
    ];

    private static readonly CommandBehavior[] s_behaviors =
    [
        CommandBehavior.Default,
        CommandBehavior.SingleRow,
        CommandBehavior.SingleResult,
        CommandBehavior.SequentialAccess,
        CommandBehavior.CloseConnection,
        CommandBehavior.SingleRow | CommandBehavior.CloseConnection,
        CommandBehavior.SingleResult | CommandBehavior.CloseConnection,
        CommandBehavior.SingleRow | CommandBehavior.SequentialAccess,
        CommandBehavior.SingleResult | CommandBehavior.SequentialAccess | CommandBehavior.CloseConnection,
        CommandBehavior.KeyInfo, // Unsupported -> ValidateBehavior path
    ];

    private static readonly string[] s_nonQuerySqls =
    [
        "UPDATE t SET x = 1",
        "INSERT INTO t VALUES (?)",
        "DELETE FROM t WHERE id = 1 RETURNING id",
        "UPDATE t SET x = 1; DELETE FROM t",
        "# hash comment\nREPLACE INTO t VALUES (1)",
        "CREATE TABLE t (id INT)",
        "SELECT id, name FROM t",
        "DO 1",
    ];

    private static readonly IsolationLevel[] s_isolationLevels =
    [
        IsolationLevel.Unspecified,
        IsolationLevel.ReadUncommitted,
        IsolationLevel.ReadCommitted,
        IsolationLevel.RepeatableRead,
        IsolationLevel.Serializable,
        IsolationLevel.Chaos,
        IsolationLevel.Snapshot,
    ];

    private static readonly DbType[] s_dbTypes =
    [
        DbType.AnsiString,
        DbType.Binary,
        DbType.Byte,
        DbType.Boolean,
        DbType.Currency,
        DbType.Date,
        DbType.DateTime,
        DbType.Decimal,
        DbType.Double,
        DbType.Guid,
        DbType.Int16,
        DbType.Int32,
        DbType.Int64,
        DbType.Object,
        DbType.SByte,
        DbType.Single,
        DbType.String,
        DbType.Time,
        DbType.UInt16,
        DbType.UInt32,
        DbType.UInt64,
        DbType.VarNumeric,
        DbType.AnsiStringFixedLength,
        DbType.StringFixedLength,
        DbType.Xml,
        DbType.DateTime2,
        DbType.DateTimeOffset,
        (DbType)255,
    ];

    private enum SmallByteEnum : byte { A = 1, B = 200 }
    private enum LargeUInt64Enum : ulong { Max = ulong.MaxValue }

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var cfg0 = data[0];
        var cfg1 = data[1];
        var scriptBytes = data[2..].ToArray();

        RunWithWatchdogAsync(cfg0, cfg1, scriptBytes).GetAwaiter().GetResult();
    }

    private static async Task RunWithWatchdogAsync(byte cfg0, byte cfg1, byte[] scriptBytes)
    {
        try
        {
            await RunAsync(cfg0, cfg1, scriptBytes)
                .WaitAsync(TimeSpan.FromSeconds(2))
                .ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new FuzzInvariantException("ADONET DEADLOCK/HANG DETECTED: iteration exceeded 2s watchdog.", ex);
        }
    }

    private static async Task RunAsync(byte cfg0, byte cfg1, byte[] scriptBytes)
    {
        var chunkPattern = s_chunkPatterns[cfg0 & 0x03];
        var deprecateEof = (cfg0 & 0x04) != 0;
        var cachePrepared = (cfg0 & 0x08) != 0;
        var pipeliningLimit = (cfg0 & 0x10) != 0 ? 4 : 1;
        var autoOpenForCommands = (cfg0 & 0x20) != 0;
        var allowMulti = (cfg0 & 0x40) != 0;
        var queryCancel = (cfg0 & 0x80) != 0
            ? MySqlQueryCancellation.CloseConnection
            : MySqlQueryCancellation.Disabled;

        var zeroDates = (cfg1 & 0x03) switch
        {
            0 => MySqlZeroDateBehavior.Error,
            1 => MySqlZeroDateBehavior.Null,
            _ => MySqlZeroDateBehavior.MinValue,
        };
        var maxPoolSize = (cfg1 & 0x04) != 0 ? 2 : 1;
        var commandTimeout = ((cfg1 >> 3) & 0x03) switch
        {
            0 => 0,
            1 => 30,
            2 => 1,
            _ => int.MaxValue,
        };
        var sentinelEveryStep = (cfg1 & 0x20) == 0;
        var reuseDbConnection = (cfg1 & 0x40) != 0;

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzz",
            Password = "secret",
            Database = "test",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = false,
            AllowMultiStatements = allowMulti,
            CachePreparedStatements = cachePrepared,
            PreparedStatementCacheSize = 2,
            PipeliningLimit = pipeliningLimit,
            ZeroDateBehavior = zeroDates,
            QueryCancellation = queryCancel,
        };

        const string connectionString = "Server=127.0.0.1;Port=3306;User ID=fuzz;Password=secret;Database=test;SslMode=Disabled";

        var capabilities = MySqlCapabilities.Protocol41 |
            MySqlCapabilities.Transactions |
            MySqlCapabilities.MultiResults |
            MySqlCapabilities.PreparedStatementMultiResults |
            MySqlCapabilities.SecureConnection |
            MySqlCapabilities.PluginAuth |
            (deprecateEof ? MySqlCapabilities.DeprecateEof : MySqlCapabilities.None);

        var coordinator = new ScriptedServerCoordinator();
        var registry = new ConcurrentDictionary<string, (MySqlConnection Conn, ScriptedMySqlServerStream Stream)>(
            StringComparer.Ordinal);
        var nextConnId = 0;

        ValueTask<MySqlConnection> Factory(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            MySqlWireAccessors.SocketIsConnected(socket) = true;
            var stream = new ScriptedMySqlServerStream(coordinator, deprecateEof, chunkPattern, yieldOnAsyncIo: false, socket);
            var conn = MySqlWireAccessors.CreateConnection(
                options,
                socket,
                stream,
                secure: false,
                capabilities,
                SqlAuthenticationMethod.Password);
            var id = Interlocked.Increment(ref nextConnId);
            var versionTag = $"8.4.{id.ToString(CultureInfo.InvariantCulture)}";
            MySqlWireAccessors.SetServerVersion(conn, new MySqlServerVersion(versionTag, 8, 4, id, IsMariaDb: false));
            registry[versionTag] = (conn, stream);
            return ValueTask.FromResult(conn);
        }

        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = maxPoolSize,
            MaximumWaitQueueSize = -1,
            AcquisitionTimeout = Timeout.InfiniteTimeSpan,
            IdleTimeout = Timeout.InfiniteTimeSpan,
            MaximumLifetime = Timeout.InfiniteTimeSpan,
            CleanerPeriod = TimeSpan.Zero,
        };

        var pool = new SqlConnectionPool<MySqlConnection>(
            poolOptions,
            Factory,
            static conn => conn.IsReadyForPool);

        Func<CancellationToken, ValueTask<ISqlConnection>> pooledOpen = pool.GetConnectionAsync;
        MySqlDbConnection CreateAdoConnection(bool autoOpen) =>
            new(connectionString, options, pooledOpen, autoOpen);

        var nonce = 200_000;
        var cursor = new ScriptCursor(scriptBytes, cfg0, cfg1);
        var opCount = Math.Clamp(Math.Max(3, scriptBytes.Length / 4), 3, 10);

        MySqlDbConnection? sharedConn = null;
        try
        {
            for (var step = 0; step < opCount; step++)
            {
                var opByte = cursor.NextByte();
                var respByte = cursor.NextByte();
                var argByte = cursor.NextByte();
                var extraByte = cursor.NextByte();

                coordinator.ResetForNextStep();

                var useShared = reuseDbConnection && !autoOpenForCommands;
                MySqlDbConnection conn;
                var ownsConn = !useShared;
                if (useShared)
                {
                    sharedConn ??= CreateAdoConnection(autoOpen: false);
                    conn = sharedConn;
                    if (conn.State != ConnectionState.Open)
                    {
                        await GuardTranslationAsync(
                            () => conn.OpenAsync(CancellationToken.None),
                            "MySqlDbConnection.OpenAsync").ConfigureAwait(false);
                    }
                }
                else
                {
                    conn = CreateAdoConnection(autoOpenForCommands);
                    if (!autoOpenForCommands)
                    {
                        await GuardTranslationAsync(
                            () => conn.OpenAsync(CancellationToken.None),
                            "MySqlDbConnection.OpenAsync").ConfigureAwait(false);
                    }
                }

                try
                {
                    await ExecuteStepAsync(
                        conn,
                        () => CreateAdoConnection(autoOpen: false),
                        coordinator,
                        maxPoolSize,
                        commandTimeout,
                        autoOpenForCommands,
                        opByte,
                        respByte,
                        argByte,
                        extraByte).ConfigureAwait(false);
                }
                catch (FuzzInvariantException)
                {
                    throw;
                }
                catch (SqlClientException leaked)
                {
                    throw new FuzzInvariantException(
                        $"ADONET EXCEPTION TRANSLATION VIOLATION: leaked raw {leaked.GetType().FullName}: {leaked.Message}",
                        leaked);
                }
                catch (Exception ex) when (IsExpectedAdoException(ex))
                {
                }
                finally
                {
                    if (ownsConn)
                    {
                        try
                        {
                            await GuardTranslationAsync(
                                () => conn.DisposeAsync().AsTask(),
                                "MySqlDbConnection.DisposeAsync").ConfigureAwait(false);
                        }
                        catch (FuzzInvariantException)
                        {
                            throw;
                        }
                        catch (Exception ex) when (IsExpectedAdoException(ex))
                        {
                        }
                    }
                }

                // Close shared connection before sentinel check if we are probing every step so all slots are free
                if (sentinelEveryStep || step == opCount - 1)
                {
                    if (sharedConn is not null)
                    {
                        try
                        {
                            await GuardTranslationAsync(
                                () => sharedConn.CloseAsync(),
                                "MySqlDbConnection.CloseAsync").ConfigureAwait(false);
                        }
                        catch (FuzzInvariantException)
                        {
                            throw;
                        }
                        catch (Exception ex) when (IsExpectedAdoException(ex))
                        {
                        }
                    }

                    coordinator.ResetForNextStep();
                    await VerifyPoolSentinelAsync(pool, coordinator, registry, maxPoolSize, () => ++nonce)
                        .ConfigureAwait(false);
                }
            }
        }
        finally
        {
            if (sharedConn is not null)
            {
                try
                {
                    await sharedConn.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedAdoException(ex) || ex is SqlClientException)
                {
                }
            }

            coordinator.ResetForNextStep();
            await pool.DisposeAsync().ConfigureAwait(false);
        }

        // Pool Hygiene Invariant: zero leaked connections, every stream & connection disposed
        if (pool.Size != 0)
        {
            throw new FuzzInvariantException(
                $"ADONET pool hygiene violation: pool.Size was {pool.Size} after DisposeAsync (expected 0).");
        }

        foreach (var (versionTag, (conn, stream)) in registry)
        {
            if (!stream.IsDisposed)
            {
                throw new FuzzInvariantException(
                    $"ADONET pool hygiene violation: connection {versionTag} stream was not disposed after pool.DisposeAsync().");
            }

            if (conn.IsUsable)
            {
                throw new FuzzInvariantException(
                    $"ADONET pool hygiene violation: connection {versionTag} still reports IsUsable == true after pool.DisposeAsync().");
            }
        }
    }

    private static async Task ExecuteStepAsync(
        MySqlDbConnection conn,
        Func<MySqlDbConnection> createSecondaryConn,
        ScriptedServerCoordinator coordinator,
        int maxPoolSize,
        int commandTimeout,
        bool autoOpen,
        byte opByte,
        byte respByte,
        byte argByte,
        byte extraByte)
    {
        var op = opByte % 12;
        var plan = DecodeResponsePlan(respByte, argByte);

        switch (op)
        {
            case 0:
                await RunCommandExecuteReaderAsync(conn, coordinator, commandTimeout, autoOpen, plan, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 1:
                await RunCommandExecuteScalarAsync(conn, coordinator, commandTimeout, plan, argByte)
                    .ConfigureAwait(false);
                break;

            case 2:
                await RunCommandExecuteNonQueryAsync(conn, coordinator, commandTimeout, plan, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 3:
                await RunCommandPrepareLifecycleAsync(conn, createSecondaryConn, coordinator, maxPoolSize, commandTimeout, plan, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 4:
                await RunBatchExecuteReaderAsync(conn, coordinator, commandTimeout, plan, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 5:
                await RunBatchPrepareAndInvalidationAsync(conn, createSecondaryConn, coordinator, maxPoolSize, commandTimeout, plan, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 6:
                await RunBatchNonQueryAndScalarAsync(conn, coordinator, commandTimeout, plan, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 7:
                await RunTransactionOpAsync(conn, createSecondaryConn, coordinator, commandTimeout, autoOpen, plan, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 8:
                await RunParameterAndTypeConverterOpAsync(conn, coordinator, commandTimeout, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 9:
                await RunGetBytesAndCharsProbeAsync(conn, coordinator, commandTimeout, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            case 10:
                await RunConnectionLifecycleAndCancelOpAsync(conn, coordinator, commandTimeout, plan, argByte, extraByte)
                    .ConfigureAwait(false);
                break;

            default:
                await RunProviderFactoryAndSchemaOpAsync(conn, coordinator, commandTimeout, plan, argByte)
                    .ConfigureAwait(false);
                break;
        }
    }

    private static async Task RunCommandExecuteReaderAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        bool autoOpen,
        ScriptedResponse plan,
        byte argByte,
        byte extraByte)
    {
        var behavior = s_behaviors[argByte % s_behaviors.Length];
        var parameterized = (argByte & 0x10) != 0;
        var cancelMidRead = (argByte & 0x20) != 0;
        var earlyClose = (argByte & 0x40) != 0;
        var useSyncDispose = (argByte & 0x80) != 0;

        await using var cmd = (MySqlDbCommand)conn.CreateCommand();
        cmd.CommandTimeout = commandTimeout;
        cmd.CommandText = parameterized ? "SELECT ? AS id, ? AS name" : "SELECT * FROM t";
        if (parameterized)
        {
            cmd.Parameters.Add(new MySqlDbParameter { ParameterName = "@p0", Value = (int)argByte });
            cmd.Parameters.Add(new MySqlDbParameter { ParameterName = "@p1", Value = "v" });
        }

        coordinator.EnqueueResponse(plan);

        DbDataReader reader;
        try
        {
            reader = await cmd.ExecuteReaderAsync(behavior, CancellationToken.None).ConfigureAwait(false);
        }
        catch (SqlClientException leaked)
        {
            throw new FuzzInvariantException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION in ExecuteReaderAsync: {leaked.GetType().FullName}",
                leaked);
        }

        try
        {
            await ExerciseDataReaderAsync(reader, cmd, earlyClose, cancelMidRead, extraByte).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                if (useSyncDispose)
                {
                    reader.Dispose();
                }
                else
                {
                    await reader.DisposeAsync().ConfigureAwait(false);
                }
            }
            catch (SqlClientException leaked)
            {
                throw new FuzzInvariantException(
                    $"ADONET EXCEPTION TRANSLATION VIOLATION in reader.DisposeAsync: {leaked.GetType().FullName}",
                    leaked);
            }
        }

        if (!reader.IsClosed)
        {
            throw new FuzzInvariantException("MySqlDbDataReader.IsClosed was false after disposal.");
        }

        if (((behavior & CommandBehavior.CloseConnection) != 0 || autoOpen) && conn.State != ConnectionState.Closed)
        {
            throw new FuzzInvariantException(
                $"MySqlDbConnection remained {conn.State} after closing reader (behavior={behavior}, autoOpen={autoOpen}).");
        }
    }

    private static async Task ExerciseDataReaderAsync(
        DbDataReader reader,
        DbCommand? ownerCommand,
        bool earlyClose,
        bool cancelMidRead,
        byte extraByte)
    {
        var maxSets = earlyClose ? 1 : 4;
        var maxRows = earlyClose ? (extraByte & 0x01) : 6;
        var set = 0;

        do
        {
            _ = reader.Depth;
            _ = reader.HasRows;
            _ = reader.IsClosed;
            _ = GuardTranslation(() => reader.RecordsAffected, "reader.RecordsAffected");

            var fieldCount = reader.FieldCount;
            if (fieldCount > 0)
            {
                var colSchema = reader.GetColumnSchema();
                if (colSchema.Count != fieldCount)
                {
                    throw new FuzzInvariantException(
                        $"GetColumnSchema count mismatch: {colSchema.Count} != FieldCount {fieldCount}.");
                }

                using var schemaTable = reader.GetSchemaTable();
                if (schemaTable is null || schemaTable.Rows.Count != fieldCount)
                {
                    throw new FuzzInvariantException(
                        $"GetSchemaTable row count mismatch: expected {fieldCount}, got {schemaTable?.Rows.Count ?? -1}.");
                }

                for (var c = 0; c < fieldCount; c++)
                {
                    var name = reader.GetName(c);
                    var exactOrd = reader.GetOrdinal(name);
                    if (exactOrd < 0 || exactOrd >= fieldCount)
                    {
                        throw new FuzzInvariantException($"GetOrdinal('{name}') returned invalid ordinal {exactOrd}.");
                    }

                    _ = reader.GetOrdinal(name.ToUpperInvariant());
                    _ = reader.GetFieldType(c);
                    _ = reader.GetDataTypeName(c);
                }

                try
                {
                    _ = reader.GetOrdinal("__nonexistent_column__");
                    throw new FuzzInvariantException("GetOrdinal on missing column did not throw IndexOutOfRangeException.");
                }
                catch (IndexOutOfRangeException)
                {
                }
            }
            else
            {
                using var nullSchema = reader.GetSchemaTable();
                if (nullSchema is not null)
                {
                    throw new FuzzInvariantException("GetSchemaTable on 0-column result should return null.");
                }
            }

            var row = 0;
            while (row < maxRows &&
                   await GuardTranslationAsync(() => reader.ReadAsync(CancellationToken.None), "reader.ReadAsync")
                       .ConfigureAwait(false))
            {
                ExerciseCurrentRow(reader, extraByte);
                row++;
                if (cancelMidRead && row == 1 && ownerCommand is not null)
                {
                    ownerCommand.Cancel();
                }
            }

            if (earlyClose)
            {
                break;
            }
        }
        while (++set < maxSets &&
               await GuardTranslationAsync(() => reader.NextResultAsync(CancellationToken.None), "reader.NextResultAsync")
                   .ConfigureAwait(false));
    }

    private static void ExerciseCurrentRow(DbDataReader reader, byte extraByte)
    {
        var fieldCount = reader.FieldCount;
        if (fieldCount == 0)
        {
            return;
        }

        // GetValues with shorter, exact, and larger arrays
        var targetLen = (extraByte & 0x03) switch
        {
            0 => Math.Max(0, fieldCount - 1),
            1 => fieldCount,
            _ => fieldCount + 2,
        };
        var vals = new object[targetLen];
        var copied = GuardTranslation(() => reader.GetValues(vals), "reader.GetValues");
        if (copied != Math.Min(targetLen, fieldCount))
        {
            throw new FuzzInvariantException(
                $"GetValues returned {copied}, expected {Math.Min(targetLen, fieldCount)}.");
        }

        // Exercise indexer by ordinal & name
        _ = GuardTranslation(() => reader[0], "reader[0]");
        var firstName = reader.GetName(0);
        if (firstName.Length > 0)
        {
            _ = GuardTranslation(() => reader[firstName], "reader[name]");
        }

        // Exercise IsDBNull / IsDBNullAsync / GetValue / GetFieldValue<T> / GetFieldValueAsync<T>
        for (var c = 0; c < fieldCount; c++)
        {
            var isNull = GuardTranslation(() => reader.IsDBNull(c), "reader.IsDBNull");
            var isNullAsync = GuardTranslationAsync(
                () => reader.IsDBNullAsync(c, CancellationToken.None),
                "reader.IsDBNullAsync").GetAwaiter().GetResult();
            if (isNull != isNullAsync)
            {
                throw new FuzzInvariantException($"IsDBNull({c})={isNull} != IsDBNullAsync({c})={isNullAsync}.");
            }

            var val = GuardTranslation(() => reader.GetValue(c), "reader.GetValue");
            if (isNull && val != DBNull.Value)
            {
                throw new FuzzInvariantException($"Column {c} reported IsDBNull=true but GetValue returned {val}.");
            }

            _ = GuardTranslation(() => reader.GetFieldValue<object>(c), "reader.GetFieldValue<object>");
            _ = GuardTranslationAsync(
                () => reader.GetFieldValueAsync<object>(c, CancellationToken.None),
                "reader.GetFieldValueAsync<object>").GetAwaiter().GetResult();

            if (!isNull)
            {
                ExerciseMatchingTypedGetter(reader, c);
            }
        }

        // Probe GetBytes / GetChars on string & binary columns (including NULL columns!)
        ExerciseBytesAndCharsOnRow(reader, extraByte);
    }

    private static void ExerciseMatchingTypedGetter(DbDataReader reader, int ordinal)
    {
        var name = reader.GetName(ordinal);
        var fieldType = reader.GetFieldType(ordinal);

        if (string.Equals(name, "b_bool", StringComparison.Ordinal))
        {
            _ = GuardTranslation(() => reader.GetBoolean(ordinal), "GetBoolean");
            _ = GuardTranslation(() => reader.GetFieldValue<bool>(ordinal), "GetFieldValue<bool>");
        }
        else if (fieldType == typeof(byte))
        {
            _ = GuardTranslation(() => reader.GetByte(ordinal), "GetByte");
        }
        else if (fieldType == typeof(short))
        {
            _ = GuardTranslation(() => reader.GetInt16(ordinal), "GetInt16");
        }
        else if (fieldType == typeof(int))
        {
            _ = GuardTranslation(() => reader.GetInt32(ordinal), "GetInt32");
            _ = GuardTranslation(() => reader.GetInt64(ordinal), "GetInt64");
        }
        else if (fieldType == typeof(long))
        {
            _ = GuardTranslation(() => reader.GetInt64(ordinal), "GetInt64");
        }
        else if (fieldType == typeof(float))
        {
            _ = GuardTranslation(() => reader.GetFloat(ordinal), "GetFloat");
            _ = GuardTranslation(() => reader.GetDouble(ordinal), "GetDouble");
        }
        else if (fieldType == typeof(double))
        {
            _ = GuardTranslation(() => reader.GetDouble(ordinal), "GetDouble");
        }
        else if (fieldType == typeof(MySqlDecimal))
        {
            _ = GuardTranslation(() => reader.GetDecimal(ordinal), "GetDecimal");
            _ = GuardTranslation(() => reader.GetFieldValue<MySqlDecimal>(ordinal), "GetFieldValue<MySqlDecimal>");
        }
        else if (fieldType == typeof(DateTime))
        {
            _ = GuardTranslation(() => reader.GetDateTime(ordinal), "GetDateTime");
            _ = GuardTranslation(() => reader.GetFieldValue<DateTimeOffset>(ordinal), "GetFieldValue<DateTimeOffset>");
        }
        else if (fieldType == typeof(DateOnly))
        {
            _ = GuardTranslation(() => reader.GetFieldValue<DateOnly>(ordinal), "GetFieldValue<DateOnly>");
            _ = GuardTranslation(() => reader.GetDateTime(ordinal), "GetDateTime(DateOnly)");
        }
        else if (fieldType == typeof(TimeSpan))
        {
            _ = GuardTranslation(() => reader.GetFieldValue<TimeSpan>(ordinal), "GetFieldValue<TimeSpan>");
            _ = GuardTranslation(() => reader.GetFieldValue<TimeOnly>(ordinal), "GetFieldValue<TimeOnly>");
        }
        else if (fieldType == typeof(string))
        {
            _ = GuardTranslation(() => reader.GetString(ordinal), "GetString");
            if (string.Equals(name, "g_guid", StringComparison.Ordinal))
            {
                _ = GuardTranslation(() => reader.GetGuid(ordinal), "GetGuid");
            }
            else if (string.Equals(name, "c_char", StringComparison.Ordinal))
            {
                _ = GuardTranslation(() => reader.GetChar(ordinal), "GetChar");
            }
        }
        else if (fieldType == typeof(byte[]))
        {
            _ = GuardTranslation(() => reader.GetFieldValue<byte[]>(ordinal), "GetFieldValue<byte[]>");
        }
    }

    private static void ExerciseBytesAndCharsOnRow(DbDataReader reader, byte extraByte)
    {
        var fieldCount = reader.FieldCount;
        var dataOffset = (extraByte & 0x07) switch
        {
            0 => 0L,
            1 => 1L,
            2 => 2L,
            3 => 100L,
            4 => -1L,
            5 => long.MaxValue,
            6 => long.MinValue,
            _ => 4L,
        };
        var bufLen = ((extraByte >> 3) & 0x03) switch
        {
            0 => 0,
            1 => 4,
            2 => 16,
            _ => 64,
        };
        var bufOffset = ((extraByte >> 5) & 0x03) switch
        {
            0 => 0,
            1 => 1,
            2 => -1,
            _ => bufLen,
        };
        var readLen = (extraByte & 0x80) != 0 ? int.MaxValue : Math.Max(0, bufLen - Math.Max(0, bufOffset));

        for (var c = 0; c < fieldCount; c++)
        {
            var fieldType = reader.GetFieldType(c);
            if (fieldType == typeof(byte[]))
            {
                // Null-buffer length probe + buffered read (also tests NULL binary column!)
                try
                {
                    _ = GuardTranslation(() => reader.GetBytes(c, 0, null, 0, 0), "GetBytes(null)");
                }
                catch (Exception ex) when (ex is ArgumentOutOfRangeException or InvalidCastException or InvalidOperationException)
                {
                }

                try
                {
                    var byteBuf = new byte[bufLen];
                    _ = GuardTranslation(() => reader.GetBytes(c, dataOffset, byteBuf, bufOffset, readLen), "GetBytes");
                }
                catch (Exception ex) when (ex is ArgumentOutOfRangeException or InvalidCastException or InvalidOperationException)
                {
                }
            }
            else if (fieldType == typeof(string))
            {
                try
                {
                    _ = GuardTranslation(() => reader.GetChars(c, 0, null, 0, 0), "GetChars(null)");
                }
                catch (Exception ex) when (ex is ArgumentOutOfRangeException or InvalidCastException or InvalidOperationException)
                {
                }

                try
                {
                    var charBuf = new char[bufLen];
                    _ = GuardTranslation(() => reader.GetChars(c, dataOffset, charBuf, bufOffset, readLen), "GetChars");
                }
                catch (Exception ex) when (ex is ArgumentOutOfRangeException or InvalidCastException or InvalidOperationException)
                {
                }
            }
        }
    }

    private static async Task RunCommandExecuteScalarAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        ScriptedResponse plan,
        byte argByte)
    {
        var parameterized = (argByte & 1) != 0;
        await using var cmd = (MySqlDbCommand)conn.CreateCommand();
        cmd.CommandTimeout = commandTimeout;
        cmd.CommandText = parameterized ? "SELECT ? AS val" : "SELECT id FROM t";
        if (parameterized)
        {
            cmd.Parameters.Add(new MySqlDbParameter { Value = (int)argByte });
        }

        coordinator.EnqueueResponse(plan);
        _ = await GuardTranslationAsync(
            () => cmd.ExecuteScalarAsync(CancellationToken.None),
            "ExecuteScalarAsync").ConfigureAwait(false);
    }

    private static async Task RunCommandExecuteNonQueryAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        ScriptedResponse plan,
        byte argByte,
        byte extraByte)
    {
        var sql = s_nonQuerySqls[argByte % s_nonQuerySqls.Length];
        await using var cmd = (MySqlDbCommand)conn.CreateCommand();
        cmd.CommandTimeout = commandTimeout;
        cmd.CommandText = sql;
        if (sql.Contains('?', StringComparison.Ordinal))
        {
            cmd.Parameters.Add(new MySqlDbParameter { Value = (int)extraByte });
        }

        // Explicitly bias some executions toward OkLargeAffectedRows (> int.MaxValue)
        var effectivePlan = (extraByte & 0x07) == 0
            ? new ScriptedResponse(ScriptedResponseKind.OkLargeAffectedRows, Variant: extraByte)
            : plan;
        coordinator.EnqueueResponse(effectivePlan);

        _ = await GuardTranslationAsync(
            () => cmd.ExecuteNonQueryAsync(CancellationToken.None),
            "ExecuteNonQueryAsync").ConfigureAwait(false);
    }

    private static async Task RunCommandPrepareLifecycleAsync(
        MySqlDbConnection conn,
        Func<MySqlDbConnection> createSecondaryConn,
        ScriptedServerCoordinator coordinator,
        int maxPoolSize,
        int commandTimeout,
        ScriptedResponse plan,
        byte argByte,
        byte extraByte)
    {
        await using var cmd = (MySqlDbCommand)conn.CreateCommand();
        cmd.CommandTimeout = commandTimeout;
        cmd.CommandText = "SELECT ? AS a, ? AS b";
        cmd.Parameters.Add(new MySqlDbParameter { Value = (int)argByte });
        cmd.Parameters.Add(new MySqlDbParameter { Value = "abc" });

        if ((argByte & 0x08) != 0 &&
            plan.Kind is ScriptedResponseKind.NonFatalError or ScriptedResponseKind.FatalError or ScriptedResponseKind.TruncateHeader)
        {
            coordinator.SetNextPrepareFault(plan);
        }

        await GuardTranslationAsync(
            () => cmd.PrepareAsync(CancellationToken.None),
            "cmd.PrepareAsync").ConfigureAwait(false);

        // Execute prepared command once
        coordinator.EnqueueResponse(plan);
        if ((argByte & 0x03) == 0)
        {
            await using var reader = await GuardTranslationAsync(
                () => cmd.ExecuteReaderAsync(CancellationToken.None),
                "prepared ExecuteReaderAsync").ConfigureAwait(false);
            await ExerciseDataReaderAsync(reader, cmd, earlyClose: (extraByte & 1) != 0, cancelMidRead: false, extraByte)
                .ConfigureAwait(false);
        }
        else if ((argByte & 0x03) == 1)
        {
            _ = await GuardTranslationAsync(
                () => cmd.ExecuteScalarAsync(CancellationToken.None),
                "prepared ExecuteScalarAsync").ConfigureAwait(false);
        }
        else
        {
            _ = await GuardTranslationAsync(
                () => cmd.ExecuteNonQueryAsync(CancellationToken.None),
                "prepared ExecuteNonQueryAsync").ConfigureAwait(false);
        }

        // Reuse prepared statement a second time before invalidation
        if ((argByte & 0x10) != 0 && conn.State == ConnectionState.Open)
        {
            coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 2));
            _ = await GuardTranslationAsync(
                () => cmd.ExecuteScalarAsync(CancellationToken.None),
                "prepared reuse ExecuteScalarAsync").ConfigureAwait(false);
        }

        // Invalidate prepared state via CommandText change OR Connection change OR Connection.CloseAsync while prepared!
        var invalidationMode = (extraByte >> 2) & 0x03;
        if (invalidationMode == 0)
        {
            cmd.CommandText = "UPDATE t SET a = ?, b = ?";
            coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Ok, Variant: 2));
            _ = await GuardTranslationAsync(
                () => cmd.ExecuteNonQueryAsync(CancellationToken.None),
                "post-CommandText-change ExecuteNonQueryAsync").ConfigureAwait(false);
        }
        else if (invalidationMode == 1)
        {
            if (maxPoolSize < 2 && conn.State == ConnectionState.Open)
            {
                await GuardTranslationAsync(() => conn.CloseAsync(), "conn.CloseAsync before secondary open")
                    .ConfigureAwait(false);
            }

            await using var otherConn = createSecondaryConn();
            await GuardTranslationAsync(() => otherConn.OpenAsync(CancellationToken.None), "otherConn.OpenAsync")
                .ConfigureAwait(false);
            cmd.Connection = otherConn;
            coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 2));
            _ = await GuardTranslationAsync(
                () => cmd.ExecuteScalarAsync(CancellationToken.None),
                "post-Connection-change ExecuteScalarAsync").ConfigureAwait(false);
        }
        else if (invalidationMode == 2 && conn.State == ConnectionState.Open)
        {
            // Close connection while prepared command is registered (exercises ReleasePreparedForCloseAsync!)
            if ((extraByte & 0x10) != 0)
            {
                // Close connection while BOTH a prepared command AND an open reader exist!
                coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 3, ColCount: 2));
                await using var openReader = await GuardTranslationAsync(
                    () => cmd.ExecuteReaderAsync(CancellationToken.None),
                    "openReader before CloseAsync").ConfigureAwait(false);
                _ = await GuardTranslationAsync(() => openReader.ReadAsync(CancellationToken.None), "openReader.ReadAsync")
                    .ConfigureAwait(false);
                await GuardTranslationAsync(() => conn.CloseAsync(), "conn.CloseAsync with open reader + prepared")
                    .ConfigureAwait(false);
            }
            else
            {
                await GuardTranslationAsync(() => conn.CloseAsync(), "conn.CloseAsync with prepared")
                    .ConfigureAwait(false);
            }
        }
    }

    private static async Task RunBatchExecuteReaderAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        ScriptedResponse plan,
        byte argByte,
        byte extraByte)
    {
        var cmdCount = 1 + (argByte & 0x03); // 1..4 commands
        var faultIdx = (argByte >> 2) % cmdCount;
        var behavior = s_behaviors[(argByte >> 4) % s_behaviors.Length];
        var earlyClose = (extraByte & 0x01) != 0;
        var cancelMidBatch = (extraByte & 0x02) != 0;

        await using var batch = (MySqlDbBatch)conn.CreateBatch();
        batch.Timeout = commandTimeout;

        for (var i = 0; i < cmdCount; i++)
        {
            var bc = batch.CreateBatchCommand();
            var useParam = ((argByte >> i) & 1) != 0;
            bc.CommandText = useParam ? "SELECT ? AS id" : "SELECT id, name FROM t";
            if (useParam)
            {
                var p = bc.CreateParameter();
                p.Value = i + 1;
                bc.Parameters.Add(p);
            }

            batch.BatchCommands.Add(bc);
            coordinator.EnqueueResponse(
                i == faultIdx
                    ? plan
                    : new ScriptedResponse(
                        i == 0 ? ScriptedResponseKind.AdoAllTypesRows : ScriptedResponseKind.MultiResult2,
                        RowCount: 2,
                        ColCount: 2,
                        Variant: (byte)i));
        }

        DbDataReader reader;
        try
        {
            reader = await batch.ExecuteReaderAsync(behavior, CancellationToken.None).ConfigureAwait(false);
        }
        catch (SqlClientException leaked)
        {
            throw new FuzzInvariantException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION in batch.ExecuteReaderAsync: {leaked.GetType().FullName}",
                leaked);
        }

        try
        {
            var maxSets = earlyClose ? 1 : cmdCount * 3;
            var sets = 0;
            do
            {
                _ = reader.Depth;
                _ = reader.HasRows;
                _ = reader.IsClosed;
                _ = GuardTranslation(() => reader.RecordsAffected, "batchReader.RecordsAffected");
                if (reader.FieldCount > 0)
                {
                    _ = reader.GetColumnSchema();
                    using var st = reader.GetSchemaTable();
                }

                var rows = 0;
                while (rows < 4 &&
                       await GuardTranslationAsync(() => reader.ReadAsync(CancellationToken.None), "batchReader.ReadAsync")
                           .ConfigureAwait(false))
                {
                    ExerciseCurrentRow(reader, extraByte);
                    rows++;
                    if (cancelMidBatch && rows == 1)
                    {
                        batch.Cancel();
                    }
                }

                if (earlyClose)
                {
                    break;
                }
            }
            while (++sets < maxSets &&
                   await GuardTranslationAsync(() => reader.NextResultAsync(CancellationToken.None), "batchReader.NextResultAsync")
                       .ConfigureAwait(false));
        }
        finally
        {
            try
            {
                await reader.DisposeAsync().ConfigureAwait(false);
            }
            catch (SqlClientException leaked)
            {
                throw new FuzzInvariantException(
                    $"ADONET EXCEPTION TRANSLATION VIOLATION in batchReader.DisposeAsync: {leaked.GetType().FullName}",
                    leaked);
            }
        }
    }

    private static async Task RunBatchPrepareAndInvalidationAsync(
        MySqlDbConnection conn,
        Func<MySqlDbConnection> createSecondaryConn,
        ScriptedServerCoordinator coordinator,
        int maxPoolSize,
        int commandTimeout,
        ScriptedResponse plan,
        byte argByte,
        byte extraByte)
    {
        await using var batch = (MySqlDbBatch)conn.CreateBatch();
        batch.Timeout = commandTimeout;

        var bc0 = batch.CreateBatchCommand();
        bc0.CommandText = "SELECT ? AS id";
        var p0 = bc0.CreateParameter();
        p0.Value = 1;
        bc0.Parameters.Add(p0);
        batch.BatchCommands.Add(bc0);

        var bc1 = batch.CreateBatchCommand();
        bc1.CommandText = "UPDATE t SET x = ?";
        var p1 = bc1.CreateParameter();
        p1.Value = 2;
        bc1.Parameters.Add(p1);
        batch.BatchCommands.Add(bc1);

        if ((argByte & 0x08) != 0 && plan.Kind is ScriptedResponseKind.NonFatalError or ScriptedResponseKind.FatalError)
        {
            coordinator.SetNextPrepareFault(plan);
        }

        await GuardTranslationAsync(() => batch.PrepareAsync(CancellationToken.None), "batch.PrepareAsync")
            .ConfigureAwait(false);

        // First execution using prepared batch
        coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 2));
        coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Ok, Variant: 3));
        _ = await GuardTranslationAsync(() => batch.ExecuteNonQueryAsync(CancellationToken.None), "prepared batch.ExecuteNonQueryAsync")
            .ConfigureAwait(false);

        // Mutate batch to invalidate PreparedBatchState
        switch (extraByte & 0x03)
        {
            case 0:
                bc0.CommandText = "UPDATE t SET y = ?";
                break;
            case 1:
                var pExtra = bc1.CreateParameter();
                pExtra.Value = 99;
                bc1.Parameters.Add(pExtra);
                bc1.CommandText = "UPDATE t SET x = ?, y = ?";
                break;
            case 2:
                batch.BatchCommands.RemoveAt(1);
                break;
            default:
                if (maxPoolSize < 2 && conn.State == ConnectionState.Open)
                {
                    await GuardTranslationAsync(() => conn.CloseAsync(), "conn.CloseAsync before batch secondary open")
                        .ConfigureAwait(false);
                }

                await using (var other = createSecondaryConn())
                {
                    await GuardTranslationAsync(() => other.OpenAsync(CancellationToken.None), "other.OpenAsync")
                        .ConfigureAwait(false);
                    batch.Connection = other;
                    coordinator.EnqueueResponse(plan);
                    coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Ok, Variant: 1));
                    _ = await GuardTranslationAsync(() => batch.ExecuteScalarAsync(CancellationToken.None), "batch after Connection swap")
                        .ConfigureAwait(false);
                }

                return;
        }

        // Re-execute after invalidation
        coordinator.EnqueueResponse(plan);
        coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Ok, Variant: 2));
        _ = await GuardTranslationAsync(() => batch.ExecuteNonQueryAsync(CancellationToken.None), "batch after invalidation")
            .ConfigureAwait(false);
    }

    private static async Task RunBatchNonQueryAndScalarAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        ScriptedResponse plan,
        byte argByte,
        byte extraByte)
    {
        await using var batch = (MySqlDbBatch)conn.CreateBatch();
        batch.Timeout = commandTimeout;

        // Test empty batch occasionally
        if ((argByte & 0x0F) == 15)
        {
            _ = await GuardTranslationAsync(() => batch.ExecuteScalarAsync(CancellationToken.None), "empty batch.ExecuteScalarAsync")
                .ConfigureAwait(false);
            _ = await GuardTranslationAsync(() => batch.ExecuteNonQueryAsync(CancellationToken.None), "empty batch.ExecuteNonQueryAsync")
                .ConfigureAwait(false);
            return;
        }

        var isScalar = (argByte & 0x10) != 0;
        var count = 2 + (argByte & 0x01); // 2..3
        for (var i = 0; i < count; i++)
        {
            var bc = batch.CreateBatchCommand();
            bc.CommandText = isScalar
                ? (i == 0 ? "UPDATE t SET x = 1" : "SELECT id, name FROM t")
                : "UPDATE t SET x = 1";
            batch.BatchCommands.Add(bc);

            if ((extraByte & 0x07) == 0 && !isScalar)
            {
                // Test cumulative RecordsAffected across multiple commands reaching/exceeding int.MaxValue!
                coordinator.EnqueueResponse(
                    i == 0
                        ? new ScriptedResponse(ScriptedResponseKind.OkMaxIntAffectedRows)
                        : new ScriptedResponse(ScriptedResponseKind.Ok, Variant: 5));
            }
            else
            {
                coordinator.EnqueueResponse(
                    i == 0
                        ? plan
                        : new ScriptedResponse(
                            isScalar ? ScriptedResponseKind.AdoAllTypesRows : ScriptedResponseKind.Ok,
                            RowCount: 2,
                            Variant: (byte)(i + 1)));
            }
        }

        if (isScalar)
        {
            _ = await GuardTranslationAsync(() => batch.ExecuteScalarAsync(CancellationToken.None), "batch.ExecuteScalarAsync")
                .ConfigureAwait(false);
        }
        else
        {
            _ = await GuardTranslationAsync(() => batch.ExecuteNonQueryAsync(CancellationToken.None), "batch.ExecuteNonQueryAsync")
                .ConfigureAwait(false);
            for (var i = 0; i < batch.BatchCommands.Count; i++)
            {
                _ = batch.BatchCommands[i].RecordsAffected;
            }
        }
    }

    private static async Task RunTransactionOpAsync(
        MySqlDbConnection conn,
        Func<MySqlDbConnection> createSecondaryConn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        bool autoOpen,
        ScriptedResponse plan,
        byte argByte,
        byte extraByte)
    {
        if (autoOpen && conn.State != ConnectionState.Open)
        {
            await GuardTranslationAsync(() => conn.OpenAsync(CancellationToken.None), "OpenAsync before BeginTx")
                .ConfigureAwait(false);
        }

        var isolation = s_isolationLevels[argByte % s_isolationLevels.Length];
        if ((extraByte & 0x08) != 0 && plan.Kind is ScriptedResponseKind.NonFatalError or ScriptedResponseKind.FatalError)
        {
            coordinator.SetNextTxControlFault(plan);
        }

        DbTransaction tx;
        try
        {
            tx = await conn.BeginTransactionAsync(isolation, CancellationToken.None).ConfigureAwait(false);
        }
        catch (SqlClientException leaked)
        {
            throw new FuzzInvariantException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION in BeginTransactionAsync: {leaked.GetType().FullName}",
                leaked);
        }

        try
        {
            _ = tx.IsolationLevel;
            _ = tx.Connection;

            // Execute command inside transaction
            await using (var cmd = (MySqlDbCommand)conn.CreateCommand())
            {
                cmd.CommandTimeout = commandTimeout;
                cmd.Transaction = tx;
                cmd.CommandText = "UPDATE t SET x = 1";
                coordinator.EnqueueResponse(plan);
                _ = await GuardTranslationAsync(() => cmd.ExecuteNonQueryAsync(CancellationToken.None), "tx ExecuteNonQueryAsync")
                    .ConfigureAwait(false);
            }

            // Optionally test mismatched transaction on another connection
            if ((extraByte & 0x10) != 0)
            {
                await using var otherConn = createSecondaryConn();
                await using var badCmd = (MySqlDbCommand)otherConn.CreateCommand();
                badCmd.CommandText = "SELECT 1";
                badCmd.Transaction = tx;
                try
                {
                    _ = await badCmd.ExecuteScalarAsync(CancellationToken.None).ConfigureAwait(false);
                    throw new FuzzInvariantException("Command accepted transaction belonging to a different connection.");
                }
                catch (InvalidOperationException)
                {
                }
            }

            var finish = extraByte & 0x03;
            if (finish == 0)
            {
                if ((extraByte & 0x04) != 0)
                {
                    coordinator.SetNextTxControlFault(new ScriptedResponse(ScriptedResponseKind.NonFatalError, Variant: 1));
                }

                await GuardTranslationAsync(() => tx.CommitAsync(CancellationToken.None), "tx.CommitAsync")
                    .ConfigureAwait(false);
            }
            else if (finish == 1)
            {
                await GuardTranslationAsync(() => tx.RollbackAsync(CancellationToken.None), "tx.RollbackAsync")
                    .ConfigureAwait(false);
            }
            // finish 2 or 3: dispose without commit -> auto-rollback!
        }
        finally
        {
            try
            {
                await tx.DisposeAsync().ConfigureAwait(false);
            }
            catch (SqlClientException leaked)
            {
                throw new FuzzInvariantException(
                    $"ADONET EXCEPTION TRANSLATION VIOLATION in tx.DisposeAsync: {leaked.GetType().FullName}",
                    leaked);
            }
        }
    }

    private static async Task RunParameterAndTypeConverterOpAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        byte argByte,
        byte extraByte)
    {
        // Exhaustively probe ApexDbTypeConverter (DbType x CLR value matrix) via MySqlDbParameter
        var dbType = s_dbTypes[argByte % s_dbTypes.Length];
        var clrVal = BuildFuzzClrValue(extraByte);
        var param = new MySqlDbParameter
        {
            ParameterName = "@p",
            DbType = dbType,
            Value = clrVal,
            IsNullable = (argByte & 0x80) != 0,
            Size = extraByte,
            SourceColumn = "col",
        };

        SqlValue? converted = null;
        try
        {
            converted = MySqlWireAccessors.ParameterToSqlValue(param);
        }
        catch (Exception ex) when (ex is InvalidCastException or OverflowException or NotSupportedException or ArgumentException)
        {
        }

        // Also test ResetDbType() path (inferred type)
        param.ResetDbType();
        try
        {
            _ = MySqlWireAccessors.ParameterToSqlValue(param);
        }
        catch (Exception ex) when (ex is InvalidCastException or NotSupportedException or ArgumentException or MySqlUnsupportedTypeException)
        {
        }

        // Test ParameterDirection.Output rejection
        param.Direction = ParameterDirection.Output;
        try
        {
            _ = MySqlWireAccessors.ParameterToSqlValue(param);
            throw new FuzzInvariantException("ParameterDirection.Output was not rejected by ToSqlValue.");
        }
        catch (NotSupportedException)
        {
        }

        // Exercise MySqlDbParameterCollection operations + real wire round-trip with valid parameter
        await using var cmd = (MySqlDbCommand)conn.CreateCommand();
        cmd.CommandTimeout = commandTimeout;
        cmd.CommandText = "SELECT ? AS p0";

        var p1 = new MySqlDbParameter { ParameterName = "@a", DbType = DbType.Int32, Value = (int)argByte };
        var p2 = new MySqlDbParameter { ParameterName = "@b", Value = "temp" };
        cmd.Parameters.AddRange(new DbParameter[] { p1, p2 });
        _ = cmd.Parameters.Contains("@a");
        _ = cmd.Parameters.Contains(p1);
        _ = cmd.Parameters.IndexOf("@B");
        var copyArr = new DbParameter[2];
        cmd.Parameters.CopyTo(copyArr, 0);
        cmd.Parameters.RemoveAt("@b");

        if (converted.HasValue && converted.Value.Kind != SqlValueKind.Null && (argByte & 0x40) != 0)
        {
            cmd.Parameters[0] = new MySqlDbParameter { ParameterName = "@a", Value = converted.Value };
        }

        coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 1));
        _ = await GuardTranslationAsync(() => cmd.ExecuteScalarAsync(CancellationToken.None), "param ExecuteScalarAsync")
            .ConfigureAwait(false);
    }

    private static async Task RunGetBytesAndCharsProbeAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        byte argByte,
        byte extraByte)
    {
        var binary = (argByte & 1) != 0;
        await using var cmd = (MySqlDbCommand)conn.CreateCommand();
        cmd.CommandTimeout = commandTimeout;
        cmd.CommandText = binary ? "SELECT ? AS k" : "SELECT * FROM all_types";
        if (binary)
        {
            cmd.Parameters.Add(new MySqlDbParameter { Value = 1 });
        }

        coordinator.EnqueueResponse(new ScriptedResponse(
            ScriptedResponseKind.AdoAllTypesRows,
            RowCount: 2,
            Variant: extraByte));

        await using var reader = await GuardTranslationAsync(
            () => cmd.ExecuteReaderAsync(CommandBehavior.SequentialAccess, CancellationToken.None),
            "GetBytes/GetChars ExecuteReaderAsync").ConfigureAwait(false);

        while (await GuardTranslationAsync(() => reader.ReadAsync(CancellationToken.None), "probe ReadAsync")
                   .ConfigureAwait(false))
        {
            // Col 11 = bin_blob (non-null), Col 13 = b_nullable (NULL on odd rows!)
            // Col 9 = g_guid (non-null string), Col 12 = s_nullable (NULL on odd rows!)
            ProbeGetBytesColumn(reader, 11, argByte, extraByte);
            ProbeGetBytesColumn(reader, 13, argByte, extraByte);
            ProbeGetCharsColumn(reader, 9, argByte, extraByte);
            ProbeGetCharsColumn(reader, 12, argByte, extraByte);
        }
    }

    private static void ProbeGetBytesColumn(DbDataReader reader, int ordinal, byte argByte, byte extraByte)
    {
        var isNull = reader.IsDBNull(ordinal);
        if (isNull && (argByte & 0x02) == 0)
        {
            // Explicitly probe GetBytes on a NULL binary column!
            // Acceptable: InvalidCastException or InvalidOperationException or DbException.
            // Unacceptable: NullReferenceException!
            try
            {
                _ = GuardTranslation(() => reader.GetBytes(ordinal, 0, null, 0, 0), "GetBytes(NULL, nullBuf)");
            }
            catch (Exception ex) when (ex is InvalidCastException or InvalidOperationException or DbException)
            {
            }

            try
            {
                var buf = new byte[8];
                _ = GuardTranslation(() => reader.GetBytes(ordinal, 0, buf, 0, buf.Length), "GetBytes(NULL, buf)");
            }
            catch (Exception ex) when (ex is InvalidCastException or InvalidOperationException or DbException)
            {
            }

            return;
        }

        if (isNull)
        {
            return;
        }

        // Valid length probe
        var totalLen = GuardTranslation(() => reader.GetBytes(ordinal, 0, null, 0, 0), "GetBytes(null probe)");
        var full1 = new byte[totalLen];
        var read1 = GuardTranslation(() => reader.GetBytes(ordinal, 0, full1, 0, full1.Length), "GetBytes(full 1)");
        var full2 = new byte[totalLen];
        var read2 = GuardTranslation(() => reader.GetBytes(ordinal, 0, full2, 0, full2.Length), "GetBytes(full 2 cached)");
        if (read1 != totalLen || read2 != totalLen || !full1.AsSpan().SequenceEqual(full2))
        {
            throw new FuzzInvariantException("GetBytes cached second read diverged from first read.");
        }

        // Fuzzed boundary offsets (negative, exact end, past end, overflow)
        long[] offsets = [-1, 0, totalLen, totalLen + 1, long.MaxValue, long.MinValue, (extraByte & 0x0F)];
        foreach (var offset in offsets)
        {
            try
            {
                var small = new byte[4];
                _ = GuardTranslation(() => reader.GetBytes(ordinal, offset, small, 0, small.Length), "GetBytes(fuzzed offset)");
            }
            catch (ArgumentOutOfRangeException)
            {
            }
        }

        // Fuzzed bufferOffset & length
        var target = new byte[4];
        try
        {
            _ = GuardTranslation(() => reader.GetBytes(ordinal, 0, target, 2, int.MaxValue), "GetBytes(len=int.MaxValue)");
        }
        catch (ArgumentOutOfRangeException)
        {
        }

        try
        {
            _ = GuardTranslation(() => reader.GetBytes(ordinal, 0, target, -1, 2), "GetBytes(bufOffset=-1)");
        }
        catch (ArgumentOutOfRangeException)
        {
        }
    }

    private static void ProbeGetCharsColumn(DbDataReader reader, int ordinal, byte argByte, byte extraByte)
    {
        var isNull = reader.IsDBNull(ordinal);
        if (isNull && (argByte & 0x04) == 0)
        {
            try
            {
                _ = GuardTranslation(() => reader.GetChars(ordinal, 0, null, 0, 0), "GetChars(NULL, nullBuf)");
            }
            catch (Exception ex) when (ex is InvalidCastException or InvalidOperationException or DbException)
            {
            }

            try
            {
                var buf = new char[8];
                _ = GuardTranslation(() => reader.GetChars(ordinal, 0, buf, 0, buf.Length), "GetChars(NULL, buf)");
            }
            catch (Exception ex) when (ex is InvalidCastException or InvalidOperationException or DbException)
            {
            }

            return;
        }

        if (isNull)
        {
            return;
        }

        var totalLen = GuardTranslation(() => reader.GetChars(ordinal, 0, null, 0, 0), "GetChars(null probe)");
        var full1 = new char[totalLen];
        var read1 = GuardTranslation(() => reader.GetChars(ordinal, 0, full1, 0, full1.Length), "GetChars(full 1)");
        var full2 = new char[totalLen];
        var read2 = GuardTranslation(() => reader.GetChars(ordinal, 0, full2, 0, full2.Length), "GetChars(full 2 cached)");
        if (read1 != totalLen || read2 != totalLen || !full1.AsSpan().SequenceEqual(full2))
        {
            throw new FuzzInvariantException("GetChars cached second read diverged from first read.");
        }

        long[] offsets = [-1, 0, totalLen, totalLen + 1, long.MaxValue, (extraByte & 0x0F)];
        foreach (var offset in offsets)
        {
            try
            {
                var small = new char[4];
                _ = GuardTranslation(() => reader.GetChars(ordinal, offset, small, 0, small.Length), "GetChars(fuzzed offset)");
            }
            catch (ArgumentOutOfRangeException)
            {
            }
        }
    }

    private static async Task RunConnectionLifecycleAndCancelOpAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        ScriptedResponse plan,
        byte argByte,
        byte extraByte)
    {
        _ = conn.Database;
        _ = conn.DataSource;
        _ = conn.ServerVersion;
        _ = conn.ConnectionTimeout;
        _ = conn.State;

        // Idempotent OpenAsync when already open
        if (conn.State == ConnectionState.Open)
        {
            await GuardTranslationAsync(() => conn.OpenAsync(CancellationToken.None), "idempotent OpenAsync")
                .ConfigureAwait(false);
        }

        // Pool-bound connection rejects changing ConnectionString
        try
        {
            conn.ConnectionString = "Server=localhost;Database=other";
            throw new FuzzInvariantException("Pool-bound MySqlDbConnection allowed changing ConnectionString.");
        }
        catch (InvalidOperationException)
        {
        }

        // Unpooled connection allows changing ConnectionString when closed
        if ((argByte & 0x01) != 0)
        {
            await using var unpooled = new MySqlDbConnection();
            unpooled.ConnectionString = "Server=localhost;Port=3306;Database=mydb;ConnectTimeout=5";
            _ = unpooled.Database;
            _ = unpooled.DataSource;
            _ = unpooled.ConnectionTimeout;
        }

        // Cancel() when idle must be a safe no-op; pre-canceled token must throw OperationCanceledException
        await using var cmd = (MySqlDbCommand)conn.CreateCommand();
        cmd.CommandTimeout = commandTimeout;
        cmd.Cancel();

        if ((argByte & 0x02) != 0)
        {
            cmd.CommandText = "SELECT id, name FROM t";
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            coordinator.EnqueueResponse(plan);
            try
            {
                await using var _ = await cmd.ExecuteReaderAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (SqlClientException leaked)
            {
                throw new FuzzInvariantException(
                    $"ADONET EXCEPTION TRANSLATION VIOLATION on pre-canceled ExecuteReaderAsync: {leaked.GetType().FullName}",
                    leaked);
            }
        }

        // Mid-read cancellation triggered by scripted coordinator
        if ((argByte & 0x04) != 0)
        {
            cmd.CommandText = "SELECT id, name FROM t";
            using var cts = new CancellationTokenSource();
            coordinator.EnqueueResponse(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 5, ColCount: 2));
            coordinator.ArmMidReadCancel(cts, afterReads: 1 + (extraByte & 0x01), eofAfterCancel: (extraByte & 0x02) != 0);
            try
            {
                await using var reader = await cmd.ExecuteReaderAsync(cts.Token).ConfigureAwait(false);
                while (await reader.ReadAsync(cts.Token).ConfigureAwait(false))
                {
                }
            }
            catch (SqlClientException leaked)
            {
                throw new FuzzInvariantException(
                    $"ADONET EXCEPTION TRANSLATION VIOLATION on mid-read cancel: {leaked.GetType().FullName}",
                    leaked);
            }
            catch (Exception ex) when (IsExpectedAdoException(ex))
            {
            }
        }
    }

    private static async Task RunProviderFactoryAndSchemaOpAsync(
        MySqlDbConnection conn,
        ScriptedServerCoordinator coordinator,
        int commandTimeout,
        ScriptedResponse plan,
        byte argByte)
    {
        var factory = MySqlDbProviderFactory.Instance;
        if (!factory.CanCreateBatch)
        {
            throw new FuzzInvariantException("MySqlDbProviderFactory.CanCreateBatch was false.");
        }

        using var fConn = factory.CreateConnection();
        using var fCmd = factory.CreateCommand();
        _ = factory.CreateParameter();
        using var fBatch = factory.CreateBatch();
        _ = factory.CreateBatchCommand();

        await using var cmd = (MySqlDbCommand)conn.CreateCommand();
        cmd.CommandTimeout = commandTimeout;
        cmd.CommandText = "SELECT * FROM all_types";

        var schemaPlan = (argByte & 0x03) switch
        {
            0 => new ScriptedResponse(ScriptedResponseKind.AdoAllTypesRows, RowCount: 1, Variant: argByte),
            1 => new ScriptedResponse(ScriptedResponseKind.EmptyRows, ColCount: 2),
            2 => new ScriptedResponse(ScriptedResponseKind.Ok, Variant: 1),
            _ => plan,
        };
        coordinator.EnqueueResponse(schemaPlan);

        await using var reader = await GuardTranslationAsync(
            () => cmd.ExecuteReaderAsync(CancellationToken.None),
            "schema ExecuteReaderAsync").ConfigureAwait(false);

        _ = reader.GetColumnSchema();
        using var dt = reader.GetSchemaTable();
        await GuardTranslationAsync(() => reader.CloseAsync(), "schema reader.CloseAsync").ConfigureAwait(false);

        // Accessing GetColumnSchema after close must throw InvalidOperationException
        try
        {
            _ = reader.GetColumnSchema();
            throw new FuzzInvariantException("GetColumnSchema succeeded on closed reader.");
        }
        catch (InvalidOperationException)
        {
        }
    }

    private static object? BuildFuzzClrValue(byte selector) => (selector % 30) switch
    {
        0 => null,
        1 => DBNull.Value,
        2 => true,
        3 => (sbyte)-42,
        4 => (byte)200,
        5 => short.MinValue,
        6 => ushort.MaxValue,
        7 => int.MinValue,
        8 => uint.MaxValue,
        9 => long.MaxValue,
        10 => ulong.MaxValue,
        11 => 1.5f,
        12 => float.NaN,
        13 => double.PositiveInfinity,
        14 => 12345.6789m,
        15 => "hello",
        16 => 'Z',
        17 => new[] { 'a', 'b', 'c' },
        18 => new byte[] { 1, 2, 3, 4 },
        19 => new ReadOnlyMemory<byte>([5, 6, 7]),
        20 => new Memory<byte>([8, 9]),
        21 => new ArraySegment<byte>([10, 11, 12], 1, 2),
        22 => new Guid("12345678-1234-1234-1234-123456789abc"),
        23 => new DateOnly(2025, 6, 15),
        24 => new TimeOnly(10, 20, 30),
        25 => new DateTime(2025, 6, 15, 10, 20, 30, DateTimeKind.Utc),
        26 => new DateTime(2025, 6, 15, 10, 20, 30, DateTimeKind.Unspecified),
        27 => new DateTimeOffset(2025, 6, 15, 10, 20, 30, TimeSpan.Zero),
        28 => TimeSpan.FromMinutes(90),
        _ => (selector & 1) == 0 ? (object)SmallByteEnum.B : LargeUInt64Enum.Max,
    };

    private static T GuardTranslation<T>(Func<T> action, string site)
    {
        try
        {
            return action();
        }
        catch (SqlClientException leaked)
        {
            throw new FuzzInvariantException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION at {site}: leaked raw {leaked.GetType().FullName}: {leaked.Message}",
                leaked);
        }
    }

    private static async Task GuardTranslationAsync(Func<Task> action, string site)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (SqlClientException leaked)
        {
            throw new FuzzInvariantException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION at {site}: leaked raw {leaked.GetType().FullName}: {leaked.Message}",
                leaked);
        }
    }

    private static async Task<T> GuardTranslationAsync<T>(Func<Task<T>> action, string site)
    {
        try
        {
            return await action().ConfigureAwait(false);
        }
        catch (SqlClientException leaked)
        {
            throw new FuzzInvariantException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION at {site}: leaked raw {leaked.GetType().FullName}: {leaked.Message}",
                leaked);
        }
    }

    private static async Task VerifyPoolSentinelAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ConcurrentDictionary<string, (MySqlConnection Conn, ScriptedMySqlServerStream Stream)> registry,
        int maxPoolSize,
        Func<int> nextNonce)
    {
        coordinator.ResetForNextStep();
        var probeCount = Math.Clamp(pool.Size, 1, maxPoolSize);
        var leases = new List<ISqlConnection>(probeCount);
        try
        {
            for (var i = 0; i < probeCount; i++)
            {
                leases.Add(await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false));
            }

            foreach (var lease in leases)
            {
                var versionTag = lease.DatabaseMetadata.FullVersion;
                if (!registry.TryGetValue(versionTag, out var entry))
                {
                    throw new FuzzInvariantException(
                        $"ADONET sentinel failure: pooled connection '{versionTag}' not registered.");
                }

                if (!entry.Conn.IsReadyForPool)
                {
                    throw new FuzzInvariantException(
                        $"ADONET pool poisoning detected: connection '{versionTag}' has IsReadyForPool == false " +
                        $"(IsUsable={entry.Conn.IsUsable}, InTransaction={entry.Conn.InTransaction}, Status={entry.Conn.ServerStatus}).");
                }

                if (entry.Stream.UnreadBytes != 0)
                {
                    throw new FuzzInvariantException(
                        $"ADONET protocol desync detected: connection '{versionTag}' returned to pool with {entry.Stream.UnreadBytes} unread byte(s).");
                }

                var nonce = nextNonce();
                var sql = $"SELECT /*APEX_SENTINEL:{nonce.ToString(CultureInfo.InvariantCulture)}:0*/ {nonce.ToString(CultureInfo.InvariantCulture)}";
                var rows = await lease.QueryAsync(sql, CancellationToken.None).ConfigureAwait(false);
                if (rows.Count != 1 || rows.Next is not null || rows.Columns.Count != 1 || rows[0].GetInt32(0) != nonce)
                {
                    throw new FuzzInvariantException(
                        $"ADONET sentinel mismatch on '{versionTag}': expected nonce {nonce}.");
                }

                if (entry.Stream.UnreadBytes != 0 || !entry.Conn.IsReadyForPool)
                {
                    throw new FuzzInvariantException(
                        $"ADONET sentinel left connection '{versionTag}' unhealthy (Unread={entry.Stream.UnreadBytes}, Ready={entry.Conn.IsReadyForPool}).");
                }
            }
        }
        finally
        {
            foreach (var lease in leases)
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private static ScriptedResponse DecodeResponsePlan(byte respByte, byte argByte)
    {
        var kind = (respByte & 0x0F) switch
        {
            0 => ScriptedResponseKind.AdoAllTypesRows,
            1 => ScriptedResponseKind.Rows,
            2 => ScriptedResponseKind.EmptyRows,
            3 => ScriptedResponseKind.MultiResult2,
            4 => ScriptedResponseKind.MultiResult3,
            5 => ScriptedResponseKind.MultiResultMixedOkAndRows,
            6 => ScriptedResponseKind.Ok,
            7 => ScriptedResponseKind.OkLargeAffectedRows,
            8 => ScriptedResponseKind.OkNoAutoCommit,
            9 => ScriptedResponseKind.NonFatalError,
            10 => ScriptedResponseKind.MidResultError,
            11 => ScriptedResponseKind.FatalError,
            12 => ScriptedResponseKind.TruncateHeader,
            13 => ScriptedResponseKind.TruncateMidRow,
            14 => ScriptedResponseKind.CorruptPacket,
            _ => ScriptedResponseKind.RichTypedRows,
        };
        var rowCount = 1 + ((respByte >> 4) & 0x03);
        var colCount = 1 + (argByte & 0x03);
        return new ScriptedResponse(kind, rowCount, colCount, argByte);
    }

    private static bool IsExpectedAdoException(Exception ex) =>
        ex is DbException or
            NotSupportedException or
            OperationCanceledException or
            IOException or
            EndOfStreamException or
            InvalidDataException or
            FormatException or
            DecoderFallbackException or
            JsonException or
            ObjectDisposedException;

    private struct ScriptCursor(byte[] bytes, byte seed0, byte seed1)
    {
        private readonly byte[] _bytes = bytes;
        private int _index;
        private uint _prng = 0x9E37_79B9u ^ ((uint)seed0 << 8) ^ seed1 ^ (uint)(bytes.Length * 31);

        internal byte NextByte()
        {
            if (_index < _bytes.Length)
            {
                return _bytes[_index++];
            }

            var x = _prng == 0 ? 0x6D2B_79F5u : _prng;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            _prng = x;
            return (byte)x;
        }
    }
}
