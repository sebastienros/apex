using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Reflection;
using System.Text;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class AdoNetTarget
{
    private const string ConnectionString = "Server=fuzz-host,1433;Database=master;User Id=sa;Password=fuzz-password;Encrypt=Disable";

    private static readonly Func<ApexDbParameterCollection, int, string[]?> s_extractParamNames =
        typeof(MsSqlAdoReaderFactory)
            .GetMethod("ExtractParameterNames", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<ApexDbParameterCollection, int, string[]?>>();

    private static readonly Func<DbType, object, string?, SqlValue> s_convertDbType =
        typeof(ApexDbParameter).Assembly
            .GetType("Apex.SqlClient.ApexDbTypeConverter", throwOnError: true)!
            .GetMethod("ToSqlValue", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<DbType, object, string?, SqlValue>>();

    private static readonly CommandBehavior[] s_validBehaviors =
    [
        CommandBehavior.Default,
        CommandBehavior.SingleRow,
        CommandBehavior.SingleResult,
        CommandBehavior.SequentialAccess,
        CommandBehavior.CloseConnection,
        CommandBehavior.SingleRow | CommandBehavior.SequentialAccess,
        CommandBehavior.SingleResult | CommandBehavior.CloseConnection,
        CommandBehavior.SingleRow | CommandBehavior.CloseConnection,
    ];

    private static readonly DbType[] s_dbTypes =
    [
        DbType.Object,
        DbType.Boolean,
        DbType.Byte,
        DbType.SByte,
        DbType.Int16,
        DbType.Int32,
        DbType.Int64,
        DbType.UInt16,
        DbType.UInt32,
        DbType.UInt64,
        DbType.Single,
        DbType.Double,
        DbType.Decimal,
        DbType.Currency,
        DbType.VarNumeric,
        DbType.String,
        DbType.StringFixedLength,
        DbType.AnsiString,
        DbType.AnsiStringFixedLength,
        DbType.Xml,
        DbType.Binary,
        DbType.Guid,
        DbType.Date,
        DbType.Time,
        DbType.DateTime,
        DbType.DateTime2,
        DbType.DateTimeOffset,
        DbType.DateTime2 + 99, // Unknown DbType value
    ];

    private enum SampleEnum
    {
        Zero = 0,
        One = 1,
    }

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        TdsFuzzHarness.FakeConnectedSocket.EnsureVerified();

        var header = data[0];
        var chunkSize = TdsFuzzHarness.ChunkSizes[header & 0x07];
        var clientPacketSize = TdsFuzzHarness.ClientPacketSizes[(header >> 3) & 0x03];
        var serverPacketSize = TdsFuzzHarness.ServerPacketSizes[(header >> 5) & 0x03];
        var autoOpenDefault = (header & 0x80) != 0;

        var cursor = new FuzzByteCursor(data[1..]);
        var opCount = 2 + (cursor.NextByte() % 7); // 2..8 ADO.NET operations

        var options = TdsFuzzHarness.CreateOptions(clientPacketSize);
        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = 2,
            IdleTimeout = Timeout.InfiniteTimeSpan,
            MaximumLifetime = Timeout.InfiniteTimeSpan,
            CleanerPeriod = Timeout.InfiniteTimeSpan,
            AcquisitionTimeout = Timeout.InfiniteTimeSpan,
        };

        var controller = new ScriptedTdsController(chunkSize, serverPacketSize, clientPacketSize);
        var innerPool = new SqlConnectionPool<MsSqlConnection>(
            poolOptions,
            ct => TdsFuzzHarness.OpenScriptedConnectionAsync(controller, options, ct),
            static connection => connection.IsReadyForPool);
        var pool = TdsFuzzHarness.WrapPool(innerPool);

        var nonce = 0x2000_0000 + ((data[0] << 16) | (data[1] << 8) | data[2]);

        try
        {
            for (var step = 0; step < opCount; step++)
            {
                var opByte = cursor.NextByte();
                var profile = cursor.NextByte();
                var arg1 = cursor.NextByte();
                var arg2 = cursor.NextByte();
                var autoOpen = ((arg2 & 0x80) != 0) ^ autoOpenDefault;
                var useUnpooled = (arg2 & 0x40) != 0;

                Func<CancellationToken, ValueTask<ISqlConnection>> openFunc = useUnpooled
                    ? async ct => await TdsFuzzHarness.OpenScriptedConnectionAsync(controller, options, ct).ConfigureAwait(false)
                    : innerPool.GetConnectionAsync;

                ExecuteAdoStep(
                    options,
                    openFunc,
                    controller,
                    opByte,
                    profile,
                    arg1,
                    arg2,
                    autoOpen,
                    ref cursor);

                controller.ClearQueuedScripts();
                nonce++;
                TdsFuzzHarness.RunSentinelProbe(pool, nonce, $"adonet step={step} op={opByte % 10}");
            }
        }
        finally
        {
            var disposeTask = pool.DisposeAsync().AsTask();
            if (!disposeTask.Wait(TimeSpan.FromSeconds(3)))
            {
                throw new TimeoutException("MsSqlPool.DisposeAsync() hung during adonet fuzzing.");
            }
        }

        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"Pool hygiene violation after adonet fuzzing: pool.Size={pool.Size} (expected 0).");
        }

        controller.VerifyAllStreamsDisposed();
    }

    private static void ExecuteAdoStep(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte opByte,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen,
        ref FuzzByteCursor cursor)
    {
        switch (opByte % 10)
        {
            case 0:
                RunCommandReader(options, openFunc, controller, profile, arg1, arg2, autoOpen);
                break;
            case 1:
                RunCommandScalar(options, openFunc, controller, profile, arg1, arg2, autoOpen);
                break;
            case 2:
                RunCommandNonQuery(options, openFunc, controller, profile, arg1, arg2, autoOpen);
                break;
            case 3:
                RunPreparedCommandLifecycle(options, openFunc, controller, profile, arg1, arg2, autoOpen);
                break;
            case 4:
                RunBatchReader(options, openFunc, controller, profile, arg1, arg2, autoOpen);
                break;
            case 5:
                RunBatchNonQueryAndScalar(options, openFunc, controller, profile, arg1, arg2, autoOpen);
                break;
            case 6:
                RunBatchPreparedLifecycle(options, openFunc, controller, profile, arg1, arg2, autoOpen);
                break;
            case 7:
                RunTransactionLifecycle(options, openFunc, controller, profile, arg1, arg2);
                break;
            case 8:
                RunCancelAndTimeout(options, openFunc, controller, profile, arg1, arg2, autoOpen);
                break;
            default:
                RunParametersAndTypeConverter(options, openFunc, controller, profile, arg1, arg2, autoOpen, ref cursor);
                break;
        }
    }

    private static MsSqlDbConnection CreateDbConnection(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        bool autoOpen)
    {
        var conn = new MsSqlDbConnection(ConnectionString, options, openFunc, autoOpenForCommands: autoOpen);
        conn.StateChange += static (_, _) => { };
        return conn;
    }

    private static void OpenIfNeeded(MsSqlDbConnection conn, bool autoOpen)
    {
        if (!autoOpen)
        {
            RunAdoCall(
                () => conn.OpenAsync(CancellationToken.None).GetAwaiter().GetResult(),
                "MsSqlDbConnection.OpenAsync");
            _ = conn.ServerVersion;
            _ = conn.Database;
            _ = conn.DataSource;
            _ = conn.ConnectionTimeout;
            _ = conn.State;
        }
    }

    private static void RunCommandReader(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        try
        {
            OpenIfNeeded(conn, autoOpen);
            var behavior = s_validBehaviors[arg1 & 0x07];
            var maxRows = (arg1 >> 3) & 0x03; // 0..2 early, 3 = all
            var readAll = maxRows == 3;
            var maxResults = 1 + ((arg1 >> 5) & 0x03);
            var useNamedParams = (arg2 & 0x01) != 0;

            using var cmd = (MsSqlDbCommand)conn.CreateCommand();
            cmd.CommandText = useNamedParams
                ? "SELECT @named_p1, @named_p2"
                : "SELECT 1; SELECT 2";
            if (useNamedParams)
            {
                cmd.Parameters.Add(new MsSqlDbParameter { ParameterName = "@named_p1", Value = 42 });
                cmd.Parameters.Add(new MsSqlDbParameter { ParameterName = "named_p2", Value = "hello" });
            }

            controller.EnqueueResponse(profile, arg2);

            DbDataReader? reader = null;
            try
            {
                reader = RunAdoCall(
                    () => cmd.ExecuteReaderAsync(behavior, CancellationToken.None).GetAwaiter().GetResult(),
                    "MsSqlDbCommand.ExecuteReaderAsync");

                if (reader is not null)
                {
                    ExerciseDataReader(reader, behavior, readAll, maxRows, maxResults, arg1, arg2);
                }
            }
            finally
            {
                DisposeAdoSafely(reader, "MsSqlDbDataReader.DisposeAsync");
            }

            if ((behavior & CommandBehavior.CloseConnection) != 0 && reader is not null && conn.State != ConnectionState.Closed)
            {
                throw new InvalidOperationException(
                    $"CommandBehavior.CloseConnection invariant violated: connection State was {conn.State} after reader disposal.");
            }
        }
        finally
        {
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunCommandScalar(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        try
        {
            OpenIfNeeded(conn, autoOpen);
            using var cmd = (MsSqlDbCommand)conn.CreateCommand();
            cmd.CommandText = (arg1 & 1) == 0 ? "SELECT 1" : "SELECT @val";
            if ((arg1 & 1) != 0)
            {
                cmd.Parameters.Add(new MsSqlDbParameter { ParameterName = (arg1 & 2) == 0 ? "@val" : string.Empty, Value = 123 });
            }

            controller.EnqueueResponse(profile, arg2);
            _ = RunAdoCall(
                () => cmd.ExecuteScalarAsync(CancellationToken.None).GetAwaiter().GetResult(),
                "MsSqlDbCommand.ExecuteScalarAsync");
        }
        finally
        {
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunCommandNonQuery(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        try
        {
            OpenIfNeeded(conn, autoOpen);
            using var cmd = (MsSqlDbCommand)conn.CreateCommand();
            switch (arg1 % 6)
            {
                case 0:
                    // Native fast path: single DML without OUTPUT or named params
                    cmd.CommandText = "UPDATE [dbo].[Items] SET [v] = 1 WHERE [id] = 2";
                    break;
                case 1:
                    // Native fast path with unnamed positional param
                    cmd.CommandText = "INSERT INTO [dbo].[Items] ([v]) VALUES (@P1)";
                    cmd.Parameters.Add(new MsSqlDbParameter { Value = 99 });
                    break;
                case 2:
                    // Reader path: OUTPUT clause
                    cmd.CommandText = "DELETE FROM [dbo].[Items] OUTPUT deleted.id WHERE id = 1";
                    break;
                case 3:
                    // Reader path: multi-statement
                    cmd.CommandText = "INSERT INTO [t] VALUES (1); UPDATE [t] SET v = 2";
                    break;
                case 4:
                    // Reader path: named parameters
                    cmd.CommandText = "MERGE INTO t USING s ON t.id = @id WHEN MATCHED THEN DELETE;";
                    cmd.Parameters.Add(new MsSqlDbParameter { ParameterName = "@id", Value = 5 });
                    break;
                default:
                    // Reader path: non-DML
                    cmd.CommandText = "SELECT 1";
                    break;
            }

            // Pick DML profiles more frequently (including Profile 5 large RowCount!)
            var effectiveProfile = (arg1 & 0x40) != 0 ? (byte)(4 + (profile % 2)) : profile;
            controller.EnqueueResponse(effectiveProfile, arg2);

            _ = RunAdoCall(
                () => cmd.ExecuteNonQueryAsync(CancellationToken.None).GetAwaiter().GetResult(),
                "MsSqlDbCommand.ExecuteNonQueryAsync");
        }
        finally
        {
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunPreparedCommandLifecycle(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        MsSqlDbCommand? cmd = null;
        try
        {
            OpenIfNeeded(conn, autoOpen);
            cmd = (MsSqlDbCommand)conn.CreateCommand();
            var useNamed = (arg1 & 2) != 0;
            cmd.CommandText = (arg1 & 1) == 0
                ? (useNamed ? "SELECT @named_p1, @named_p2" : "SELECT @P1, @P2")
                : (useNamed ? "UPDATE t SET v = @named_p1 WHERE id = @named_p2" : "UPDATE t SET v = @P1 WHERE id = @P2");
            var p1 = new MsSqlDbParameter { ParameterName = useNamed ? "@named_p1" : string.Empty, Value = 10 };
            var p2 = new MsSqlDbParameter { ParameterName = useNamed ? "named_p2" : string.Empty, Value = "abc" };
            cmd.Parameters.Add(p1);
            cmd.Parameters.Add(p2);

            RunAdoCall(
                () => cmd.PrepareAsync(CancellationToken.None).GetAwaiter().GetResult(),
                "MsSqlDbCommand.PrepareAsync");

            // First execution (sp_prepexec)
            var omitHandle = (arg1 & 0x80) != 0;
            controller.EnqueueResponse(profile, arg2, omitPrepHandle: omitHandle);
            if ((arg1 & 0x04) == 0)
            {
                DbDataReader? r1 = null;
                try
                {
                    r1 = RunAdoCall(
                        () => cmd.ExecuteReaderAsync(CommandBehavior.Default, CancellationToken.None).GetAwaiter().GetResult(),
                        "Prepared.ExecuteReaderAsync#1");
                    if (r1 is not null)
                    {
                        ExerciseDataReader(r1, CommandBehavior.Default, readAll: false, maxRows: 1, maxResults: 2, arg1, arg2);
                    }
                }
                finally
                {
                    DisposeAdoSafely(r1, "Prepared.Reader#1.DisposeAsync");
                }
            }
            else
            {
                _ = RunAdoCall(
                    () => cmd.ExecuteNonQueryAsync(CancellationToken.None).GetAwaiter().GetResult(),
                    "Prepared.ExecuteNonQueryAsync#1");
            }

            // Optionally invalidate by changing CommandText
            if ((arg1 & 0x08) != 0)
            {
                cmd.CommandText = "SELECT @P1 + 1, @P2";
            }

            // Optionally change parameter value/type to trigger sp_executesql fallback
            if ((arg1 & 0x10) != 0)
            {
                p1.Value = 123.45m;
            }

            // Second execution (sp_execute or re-prepared/unprepared after invalidation)
            var profile2 = (byte)((profile + 1) % 20);
            controller.EnqueueResponse(profile2, arg2);
            _ = RunAdoCall(
                () => cmd.ExecuteScalarAsync(CancellationToken.None).GetAwaiter().GetResult(),
                "Prepared.ExecuteScalarAsync#2");

            // Optionally close connection BEFORE disposing prepared command -> exercises ReleasePreparedForCloseAsync!
            if ((arg1 & 0x20) != 0)
            {
                DisposeAdoSafely(conn, "Prepared.EarlyCloseConnection");
            }
        }
        finally
        {
            DisposeAdoSafely(cmd, "Prepared.Command.DisposeAsync");
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunBatchReader(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        try
        {
            OpenIfNeeded(conn, autoOpen);
            var cmdCount = 1 + (arg1 % 4); // 1..4 commands
            var behavior = s_validBehaviors[(arg1 >> 2) & 0x07];
            var maxResults = 1 + ((arg1 >> 5) & 0x07);
            var earlyClose = (arg2 & 0x01) != 0;

            using var batch = (MsSqlDbBatch)conn.CreateBatch();
            for (var i = 0; i < cmdCount; i++)
            {
                var bc = batch.CreateBatchCommand();
                bc.CommandText = (i & 1) == 0 ? "SELECT @P1" : "UPDATE t SET v = 1; SELECT 2";
                if ((i & 1) == 0)
                {
                    bc.Parameters.Add(new MsSqlDbParameter
                    {
                        ParameterName = (arg2 & 0x02) != 0 ? "@x" : string.Empty,
                        Value = i + 1,
                    });
                }

                batch.BatchCommands.Add(bc);

                // Mid-batch error injection when bit 2 is set and i == 1
                var cmdProfile = ((arg2 & 0x04) != 0 && i == 1)
                    ? (byte)6
                    : (byte)((profile + i) % 20);
                controller.EnqueueResponse(cmdProfile, (byte)(arg2 + i));
            }

            DbDataReader? reader = null;
            try
            {
                reader = RunAdoCall(
                    () => batch.ExecuteReaderAsync(behavior, CancellationToken.None).GetAwaiter().GetResult(),
                    "MsSqlDbBatch.ExecuteReaderAsync");

                if (reader is not null)
                {
                    ExerciseDataReader(
                        reader,
                        behavior,
                        readAll: !earlyClose,
                        maxRows: earlyClose ? 1 : 3,
                        maxResults: earlyClose ? 1 : maxResults,
                        arg1,
                        arg2);
                }
            }
            finally
            {
                DisposeAdoSafely(reader, "ApexDbBatchDataReader.DisposeAsync");
            }
        }
        finally
        {
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunBatchNonQueryAndScalar(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        try
        {
            OpenIfNeeded(conn, autoOpen);
            var cmdCount = arg1 % 4; // 0..3 commands (0 tests empty batch!)
            using var batch = (MsSqlDbBatch)conn.CreateBatch();
            for (var i = 0; i < cmdCount; i++)
            {
                var bc = batch.CreateBatchCommand();
                bc.CommandText = (arg1 & 0x04) == 0
                    ? "UPDATE t SET v = 1"
                    : "SELECT 1";
                batch.BatchCommands.Add(bc);

                // Profile 5 with arg=1 returns int.MaxValue so 2 commands test CombineRecordsAffected overflow!
                var cmdProfile = (arg1 & 0x08) != 0 ? (byte)5 : (byte)((profile + i) % 20);
                controller.EnqueueResponse(cmdProfile, arg2);
            }

            if ((arg1 & 0x10) == 0)
            {
                _ = RunAdoCall(
                    () => batch.ExecuteNonQueryAsync(CancellationToken.None).GetAwaiter().GetResult(),
                    "MsSqlDbBatch.ExecuteNonQueryAsync");
            }
            else
            {
                _ = RunAdoCall(
                    () => batch.ExecuteScalarAsync(CancellationToken.None).GetAwaiter().GetResult(),
                    "MsSqlDbBatch.ExecuteScalarAsync");
            }
        }
        finally
        {
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunBatchPreparedLifecycle(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        MsSqlDbBatch? batch = null;
        try
        {
            OpenIfNeeded(conn, autoOpen);
            batch = (MsSqlDbBatch)conn.CreateBatch();
            var bc1 = (MsSqlDbBatchCommand)batch.CreateBatchCommand();
            bc1.CommandText = "SELECT @P1";
            bc1.Parameters.Add(new MsSqlDbParameter { Value = 1 });
            var bc2 = (MsSqlDbBatchCommand)batch.CreateBatchCommand();
            bc2.CommandText = "UPDATE t SET v = @P1";
            bc2.Parameters.Add(new MsSqlDbParameter { Value = 2 });
            batch.BatchCommands.Add(bc1);
            batch.BatchCommands.Add(bc2);

            RunAdoCall(
                () => batch.PrepareAsync(CancellationToken.None).GetAwaiter().GetResult(),
                "MsSqlDbBatch.PrepareAsync");

            // First execution (prepares handles)
            controller.EnqueueResponse(profile, arg2);
            controller.EnqueueResponse((byte)((profile + 4) % 20), arg2);
            _ = RunAdoCall(
                () => batch.ExecuteNonQueryAsync(CancellationToken.None).GetAwaiter().GetResult(),
                "MsSqlDbBatch.Prepared.ExecuteNonQueryAsync#1");

            // Mutate PreparedBatchState to test invalidation!
            switch (arg1 & 0x03)
            {
                case 0:
                    // No mutation -> reuse prepared state
                    break;
                case 1:
                    bc1.CommandText = "SELECT @P1 + 10";
                    break;
                case 2:
                    bc2.Parameters.Add(new MsSqlDbParameter { Value = 3 });
                    break;
                default:
                    var bc3 = batch.CreateBatchCommand();
                    bc3.CommandText = "SELECT 3";
                    batch.BatchCommands.Add(bc3);
                    controller.EnqueueResponse(0, arg2);
                    break;
            }

            controller.EnqueueResponse((byte)((profile + 1) % 20), arg2);
            controller.EnqueueResponse((byte)((profile + 2) % 20), arg2);
            _ = RunAdoCall(
                () => batch.ExecuteScalarAsync(CancellationToken.None).GetAwaiter().GetResult(),
                "MsSqlDbBatch.Prepared.ExecuteScalarAsync#2");
        }
        finally
        {
            DisposeAdoSafely(batch, "MsSqlDbBatch.DisposeAsync");
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunTransactionLifecycle(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen: false);
        DbTransaction? tx = null;
        try
        {
            OpenIfNeeded(conn, autoOpen: false);

            var isolation = (arg1 & 0x03) switch
            {
                0 => IsolationLevel.Unspecified,
                1 => IsolationLevel.ReadCommitted,
                2 => IsolationLevel.Serializable, // unsupported -> NotSupportedException
                _ => IsolationLevel.ReadCommitted,
            };

            var beginFault = (arg1 & 0xC0) == 0xC0 ? (byte)(1 + ((arg1 >> 4) & 0x03) % 3) : (byte)0;
            controller.SetNextBeginTxFault(beginFault);

            tx = RunAdoCall(
                () => conn.BeginTransactionAsync(isolation, CancellationToken.None).AsTask().GetAwaiter().GetResult(),
                "MsSqlDbConnection.BeginTransactionAsync");

            if (tx is not null)
            {
                _ = tx.IsolationLevel;
                using var cmd = (MsSqlDbCommand)conn.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = "SELECT 1";
                controller.EnqueueResponse(profile, arg2);
                _ = RunAdoCall(
                    () => cmd.ExecuteScalarAsync(CancellationToken.None).GetAwaiter().GetResult(),
                    "Tx.ExecuteScalarAsync");

                switch ((arg1 >> 2) & 0x03)
                {
                    case 0:
                        RunAdoCall(
                            () => tx.CommitAsync(CancellationToken.None).GetAwaiter().GetResult(),
                            "MsSqlDbTransaction.CommitAsync");
                        break;
                    case 1:
                        RunAdoCall(
                            () => tx.RollbackAsync(CancellationToken.None).GetAwaiter().GetResult(),
                            "MsSqlDbTransaction.RollbackAsync");
                        break;
                    case 2:
                        // Uncommitted dispose -> auto-rollback!
                        break;
                    default:
                        // Batch inside transaction
                        using (var batch = (MsSqlDbBatch)conn.CreateBatch())
                        {
                            batch.Transaction = tx;
                            var bc = batch.CreateBatchCommand();
                            bc.CommandText = "UPDATE t SET v = 1";
                            batch.BatchCommands.Add(bc);
                            controller.EnqueueResponse(4, arg2);
                            _ = RunAdoCall(
                                () => batch.ExecuteNonQueryAsync(CancellationToken.None).GetAwaiter().GetResult(),
                                "Tx.Batch.ExecuteNonQueryAsync");
                        }

                        RunAdoCall(
                            () => tx.CommitAsync(CancellationToken.None).GetAwaiter().GetResult(),
                            "MsSqlDbTransaction.CommitAsync#2");
                        break;
                }
            }
        }
        finally
        {
            DisposeAdoSafely(tx, "MsSqlDbTransaction.DisposeAsync");
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunCancelAndTimeout(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen)
    {
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        try
        {
            OpenIfNeeded(conn, autoOpen);
            using var cmd = (MsSqlDbCommand)conn.CreateCommand();
            cmd.CommandText = "SELECT id, val FROM t";
            cmd.CommandTimeout = (arg1 & 0x03) switch
            {
                0 => 0,
                1 => 1,
                2 => 30,
                _ => int.MaxValue,
            };

            // Cancel when idle must be a safe no-op
            cmd.Cancel();

            using var cts = new CancellationTokenSource();
            var mode = (arg1 >> 2) & 0x03;
            if (mode == 0)
            {
                // Pre-canceled token
                cts.Cancel();
                controller.EnqueueResponse(profile, arg2);
                _ = RunAdoCall(
                    () => cmd.ExecuteScalarAsync(cts.Token).GetAwaiter().GetResult(),
                    "Cancel.PreCanceled.ExecuteScalarAsync");
            }
            else if (mode == 1)
            {
                // Mid-read cancel via Stream read countdown
                controller.EnqueueResponse(11, arg2);
                controller.ArmMidReadCancel(cts, 1 + (arg2 & 0x07));
                try
                {
                    DbDataReader? reader = null;
                    try
                    {
                        reader = RunAdoCall(
                            () => cmd.ExecuteReaderAsync(CommandBehavior.Default, cts.Token).GetAwaiter().GetResult(),
                            "Cancel.MidRead.ExecuteReaderAsync");
                        if (reader is not null)
                        {
                            while (RunAdoCall(
                                () => reader.ReadAsync(cts.Token).GetAwaiter().GetResult(),
                                "Cancel.MidRead.ReadAsync"))
                            {
                            }
                        }
                    }
                    finally
                    {
                        DisposeAdoSafely(reader, "Cancel.MidRead.Reader.DisposeAsync");
                    }
                }
                finally
                {
                    controller.ClearMidReadCancel();
                }
            }
            else if (mode == 2)
            {
                // Open reader, read 1 row, call cmd.Cancel(), then read again
                controller.EnqueueResponse(11, arg2);
                DbDataReader? reader = null;
                try
                {
                    reader = RunAdoCall(
                        () => cmd.ExecuteReaderAsync(CommandBehavior.Default, CancellationToken.None).GetAwaiter().GetResult(),
                        "Cancel.CmdCancel.ExecuteReaderAsync");
                    if (reader is not null)
                    {
                        _ = RunAdoCall(
                            () => reader.ReadAsync(CancellationToken.None).GetAwaiter().GetResult(),
                            "Cancel.CmdCancel.ReadAsync#1");
                        cmd.Cancel();
                        _ = RunAdoCall(
                            () => reader.ReadAsync(CancellationToken.None).GetAwaiter().GetResult(),
                            "Cancel.CmdCancel.ReadAsync#2");
                    }
                }
                finally
                {
                    DisposeAdoSafely(reader, "Cancel.CmdCancel.Reader.DisposeAsync");
                }
            }
            else
            {
                // Batch Cancel()
                using var batch = (MsSqlDbBatch)conn.CreateBatch();
                batch.Timeout = cmd.CommandTimeout;
                batch.Cancel();
                var bc = batch.CreateBatchCommand();
                bc.CommandText = "SELECT 1";
                batch.BatchCommands.Add(bc);
                cts.Cancel();
                controller.EnqueueResponse(0, arg2);
                _ = RunAdoCall(
                    () => batch.ExecuteNonQueryAsync(cts.Token).GetAwaiter().GetResult(),
                    "Cancel.Batch.ExecuteNonQueryAsync");
            }
        }
        finally
        {
            DisposeAdoSafely(conn, "MsSqlDbConnection.DisposeAsync");
        }
    }

    private static void RunParametersAndTypeConverter(
        MsSqlConnectOptions options,
        Func<CancellationToken, ValueTask<ISqlConnection>> openFunc,
        ScriptedTdsController controller,
        byte profile,
        byte arg1,
        byte arg2,
        bool autoOpen,
        ref FuzzByteCursor cursor)
    {
        // 1. Fuzz ApexDbTypeConverter with DbType x CLR value matrix
        var dbType = s_dbTypes[arg1 % s_dbTypes.Length];
        object clrValue = (arg2 % 24) switch
        {
            0 => true,
            1 => (byte)200,
            2 => (sbyte)-42,
            3 => (short)-1234,
            4 => 123456,
            5 => long.MaxValue,
            6 => (ushort)65000,
            7 => uint.MaxValue,
            8 => ulong.MaxValue,
            9 => 1.5f,
            10 => double.NaN,
            11 => -99.95m,
            12 => "hello",
            13 => 'Z',
            14 => new[] { 'a', 'b' },
            15 => new byte[] { 1, 2, 3 },
            16 => (ReadOnlyMemory<byte>)new byte[] { 4, 5 },
            17 => (Memory<byte>)new byte[] { 6, 7 },
            18 => new ArraySegment<byte>([8, 9]),
            19 => Guid.Empty,
            20 => new DateOnly(2026, 12, 26),
            21 => new TimeOnly(12, 30, 0),
            22 => new DateTime(2026, 12, 26, 1, 2, 3, (arg1 & 1) == 0 ? DateTimeKind.Utc : DateTimeKind.Unspecified),
            _ => (arg1 & 1) == 0 ? (object)DateTimeOffset.UnixEpoch : SampleEnum.One,
        };

        try
        {
            _ = s_convertDbType(dbType, clrValue, "@p");
        }
        catch (InvalidCastException)
        {
        }
        catch (OverflowException)
        {
            // Expected when narrowing e.g. long.MaxValue -> DbType.Int16 via Convert.ToInt16
        }
        catch (NotSupportedException)
        {
        }
        catch (ArgumentException)
        {
        }

        // 2. Fuzz parameter name validation (with/without @, Unicode, > 128 chars, whitespace, mixed)
        var rawSlice = cursor.NextSlice(16);
        var rawName = (arg1 % 10) switch
        {
            0 => string.Empty,
            1 => "   ",
            2 => "@",
            3 => "@é_λ_Ж1",
            4 => "bare_param_name",
            5 => "@" + new string('a', 127), // length 128 (max valid)
            6 => "@" + new string('a', 128), // length 129 (invalid)
            7 => "@_#$@valid",
            8 => "@123bad",
            _ => Encoding.UTF8.GetString(rawSlice),
        };

        var pCol = new MsSqlDbParameterCollection();
        var param1 = new MsSqlDbParameter { ParameterName = rawName, Value = 1 };
        var param2 = new MsSqlDbParameter { ParameterName = (arg2 & 1) == 0 ? string.Empty : "@ok", Value = DBNull.Value };
        pCol.Add(param1);
        pCol.Add(param2);
        _ = pCol.Contains(rawName);
        _ = pCol.IndexOf(param1);
        param1.ResetDbType();

        try
        {
            _ = s_extractParamNames(pCol, pCol.Count);
        }
        catch (ArgumentException)
        {
        }

        // 3. Execute MsSqlDbCommand with the fuzzed parameter + DbType over synthetic TDS wire
        var conn = CreateDbConnection(options, openFunc, autoOpen);
        try
        {
            OpenIfNeeded(conn, autoOpen);
            using var cmd = (MsSqlDbCommand)conn.CreateCommand();
            cmd.CommandText = "SELECT @p1, @p2";
            var cmdParam1 = new MsSqlDbParameter
            {
                ParameterName = rawName,
                Value = (arg2 & 0x80) != 0 ? DBNull.Value : clrValue,
            };
            if ((arg1 & 0x40) != 0)
            {
                cmdParam1.DbType = dbType;
            }

            cmd.Parameters.Add(cmdParam1);
            cmd.Parameters.Add(new MsSqlDbParameter { ParameterName = string.Empty, Value = "v" });

            controller.EnqueueResponse(profile, arg2);
            try
            {
                _ = cmd.ExecuteScalarAsync(CancellationToken.None).GetAwaiter().GetResult();
            }
            catch (SqlClientException ex)
            {
                throw new InvalidOperationException(
                    $"ADONET EXCEPTION LEAK in Parameters.ExecuteScalarAsync: raw {ex.GetType().FullName} escaped!",
                    ex);
            }
            catch (Exception ex) when (IsExpectedAdoException(ex) || ex is OverflowException)
            {
                // OverflowException is allowed here only because clrValue/dbType intentionally narrows e.g. ulong.MaxValue -> Int16
            }
        }
        finally
        {
            DisposeAdoSafely(conn, "Parameters.Conn.DisposeAsync");
        }
    }

    private static void ExerciseDataReader(
        DbDataReader reader,
        CommandBehavior behavior,
        bool readAll,
        int maxRows,
        int maxResults,
        byte arg1,
        byte arg2)
    {
        var resultIndex = 0;
        do
        {
            _ = reader.HasRows;
            _ = reader.IsClosed;
            _ = reader.Depth;
            var fieldCount = reader.FieldCount;

            if (fieldCount > 0)
            {
                var schema = reader.GetColumnSchema();
                if (schema.Count != fieldCount)
                {
                    throw new InvalidOperationException(
                        $"GetColumnSchema().Count ({schema.Count}) != FieldCount ({fieldCount}).");
                }

                using var schemaTable = reader.GetSchemaTable();
                if (schemaTable is null || schemaTable.Rows.Count != fieldCount)
                {
                    throw new InvalidOperationException(
                        $"GetSchemaTable() row count mismatch (expected {fieldCount}).");
                }

                for (var c = 0; c < Math.Min(fieldCount, 32); c++)
                {
                    var name = reader.GetName(c);
                    var ft = reader.GetFieldType(c);
                    var dtn = reader.GetDataTypeName(c);
                    if (ft is null || string.IsNullOrEmpty(dtn))
                    {
                        throw new InvalidOperationException(
                            $"Column {c} returned null FieldType or empty DataTypeName.");
                    }

                    if (!string.IsNullOrEmpty(name))
                    {
                        var ordExact = reader.GetOrdinal(name);
                        var ordUpper = reader.GetOrdinal(name.ToUpperInvariant());
                        if (ordExact < 0 || ordUpper < 0)
                        {
                            throw new InvalidOperationException($"GetOrdinal failed for column '{name}'.");
                        }
                    }
                }

                // Missing column name MUST throw IndexOutOfRangeException per DbDataReader contract
                try
                {
                    _ = reader.GetOrdinal("__nonexistent_fuzz_col__");
                    throw new InvalidOperationException("GetOrdinal did not throw for missing column.");
                }
                catch (IndexOutOfRangeException)
                {
                }
            }
            else
            {
                using var schemaTable = reader.GetSchemaTable();
                if (schemaTable is not null)
                {
                    throw new InvalidOperationException("GetSchemaTable() should return null when FieldCount == 0.");
                }
            }

            var rowsRead = 0;
            while ((readAll || rowsRead < maxRows) && rowsRead < 32)
            {
                var moved = RunAdoCall(
                    () => reader.ReadAsync(CancellationToken.None).GetAwaiter().GetResult(),
                    "DbDataReader.ReadAsync");
                if (!moved)
                {
                    break;
                }

                rowsRead++;
                var cols = Math.Min(reader.FieldCount, 32);
                if (cols > 0)
                {
                    var values = new object[cols];
                    _ = RunAdoCall(() => reader.GetValues(values), "DbDataReader.GetValues");

                    for (var c = 0; c < cols; c++)
                    {
                        var isNull = RunAdoCall(() => reader.IsDBNull(c), "DbDataReader.IsDBNull");
                        var isNullAsync = RunAdoCall(
                            () => reader.IsDBNullAsync(c, CancellationToken.None).GetAwaiter().GetResult(),
                            "DbDataReader.IsDBNullAsync");
                        if (isNull != isNullAsync)
                        {
                            throw new InvalidOperationException(
                                $"IsDBNull ({isNull}) != IsDBNullAsync ({isNullAsync}) at ordinal {c}.");
                        }

                        var fieldType = reader.GetFieldType(c);
                        if (!isNull)
                        {
                            ExerciseTypedGetter(reader, c, fieldType, arg1, arg2);
                            if ((arg2 & 0x10) != 0 && fieldType == typeof(byte[]))
                            {
                                VerifyFieldValueParity<ReadOnlyMemory<byte>>(reader, c);
                            }
                        }
                        else
                        {
                            if ((arg2 & 0x10) != 0 && fieldType == typeof(int))
                            {
                                VerifyFieldValueParity<int?>(reader, c);
                            }

                            if ((arg2 & 0x08) != 0)
                            {
                                // Exercise GetBytes / GetChars on NULL binary/string columns — must NOT throw NullReferenceException!
                                if (fieldType == typeof(byte[]))
                                {
                                    ExerciseGetBytes(reader, c, arg1, arg2);
                                }
                                else if (fieldType == typeof(string))
                                {
                                    ExerciseGetChars(reader, c, arg1, arg2);
                                }
                            }
                        }
                    }
                }

                if ((behavior & CommandBehavior.SingleRow) != 0 && rowsRead > 1)
                {
                    throw new InvalidOperationException(
                        $"CommandBehavior.SingleRow violated: read {rowsRead} rows in one result set.");
                }
            }

            _ = RunAdoCall(() => reader.RecordsAffected, "DbDataReader.RecordsAffected");
            resultIndex++;
        }
        while (resultIndex < maxResults &&
               RunAdoCall(
                   () => reader.NextResultAsync(CancellationToken.None).GetAwaiter().GetResult(),
                   "DbDataReader.NextResultAsync"));
    }

    private static void ExerciseTypedGetter(DbDataReader reader, int ordinal, Type fieldType, byte arg1, byte arg2)
    {
        RunAdoCall(() =>
        {
            _ = reader.GetValue(ordinal);
            _ = reader.GetFieldValue<object>(ordinal);
            _ = reader.GetFieldValueAsync<object>(ordinal, CancellationToken.None).GetAwaiter().GetResult();

            if (fieldType == typeof(bool))
            {
                _ = reader.GetBoolean(ordinal);
                _ = reader.GetFieldValue<bool>(ordinal);
            }
            else if (fieldType == typeof(byte))
            {
                _ = reader.GetByte(ordinal);
            }
            else if (fieldType == typeof(short))
            {
                _ = reader.GetInt16(ordinal);
            }
            else if (fieldType == typeof(int))
            {
                _ = reader.GetInt32(ordinal);
                _ = reader.GetFieldValueAsync<int>(ordinal, CancellationToken.None).GetAwaiter().GetResult();
            }
            else if (fieldType == typeof(long))
            {
                _ = reader.GetInt64(ordinal);
            }
            else if (fieldType == typeof(float))
            {
                _ = reader.GetFloat(ordinal);
            }
            else if (fieldType == typeof(double))
            {
                _ = reader.GetDouble(ordinal);
            }
            else if (fieldType == typeof(decimal))
            {
                _ = reader.GetDecimal(ordinal);
            }
            else if (fieldType == typeof(DateTime))
            {
                _ = reader.GetDateTime(ordinal);
            }
            else if (fieldType == typeof(Guid))
            {
                _ = reader.GetGuid(ordinal);
            }
            else if (fieldType == typeof(string))
            {
                var s = reader.GetString(ordinal);
                if (s.Length == 1)
                {
                    _ = reader.GetChar(ordinal);
                }

                ExerciseGetChars(reader, ordinal, arg1, arg2);
            }
            else if (fieldType == typeof(byte[]))
            {
                ExerciseGetBytes(reader, ordinal, arg1, arg2);
            }
        }, $"TypedGetter(ord={ordinal}, type={fieldType.Name})");
    }

    private static void ExerciseGetBytes(DbDataReader reader, int ordinal, byte arg1, byte arg2)
    {
        // Null-buffer length probe
        RunAdoCall(() =>
        {
            var totalLen = reader.GetBytes(ordinal, 0, null, 0, 0);
            if (totalLen < 0)
            {
                throw new InvalidOperationException($"GetBytes null-buffer probe returned negative length {totalLen}.");
            }
        }, "GetBytes(null buffer)");

        // Valid chunked read + fuzzed boundary/negative/overflow offsets
        var buf = new byte[8];
        long dataOffset = (arg1 & 0x07) switch
        {
            0 => 0,
            1 => 1,
            2 => -1,
            3 => 100,
            4 => long.MaxValue,
            5 => long.MinValue,
            6 => int.MaxValue,
            _ => 2,
        };
        int bufOffset = (arg2 & 0x03) switch
        {
            0 => 0,
            1 => 2,
            2 => -1,
            _ => buf.Length,
        };
        int length = ((arg2 >> 2) & 0x03) switch
        {
            0 => 0,
            1 => 4,
            2 => -1,
            _ => int.MaxValue,
        };

        RunAdoCall(() => _ = reader.GetBytes(ordinal, dataOffset, buf, bufOffset, length), "GetBytes(fuzzed)");
    }

    private static void ExerciseGetChars(DbDataReader reader, int ordinal, byte arg1, byte arg2)
    {
        RunAdoCall(() =>
        {
            var totalLen = reader.GetChars(ordinal, 0, null, 0, 0);
            if (totalLen < 0)
            {
                throw new InvalidOperationException($"GetChars null-buffer probe returned negative length {totalLen}.");
            }
        }, "GetChars(null buffer)");

        var buf = new char[8];
        long dataOffset = (arg1 & 0x07) switch
        {
            0 => 0,
            1 => 1,
            2 => -1,
            3 => 100,
            4 => long.MaxValue,
            5 => long.MinValue,
            6 => int.MaxValue,
            _ => 2,
        };
        int bufOffset = (arg2 & 0x03) switch
        {
            0 => 0,
            1 => 2,
            2 => -1,
            _ => buf.Length,
        };
        int length = ((arg2 >> 2) & 0x03) switch
        {
            0 => 0,
            1 => 4,
            2 => -1,
            _ => int.MaxValue,
        };

        RunAdoCall(() => _ = reader.GetChars(ordinal, dataOffset, buf, bufOffset, length), "GetChars(fuzzed)");
    }

    private static T? RunAdoCall<T>(Func<T> call, string opName)
    {
        try
        {
            return call();
        }
        catch (Exception ex)
        {
            VerifyAdoException(ex, opName);
            return default;
        }
    }

    private static void RunAdoCall(Action call, string opName)
    {
        try
        {
            call();
        }
        catch (Exception ex)
        {
            VerifyAdoException(ex, opName);
        }
    }

    private static void DisposeAdoSafely(IAsyncDisposable? disposable, string opName)
    {
        if (disposable is null)
        {
            return;
        }

        try
        {
            disposable.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            VerifyAdoException(ex, opName);
        }
    }

    private static void VerifyFieldValueParity<T>(DbDataReader reader, int ordinal)
    {
        bool asyncOk;
        try
        {
            _ = reader.GetFieldValueAsync<T>(ordinal, CancellationToken.None).GetAwaiter().GetResult();
            asyncOk = true;
        }
        catch (Exception ex) when (IsExpectedAdoException(ex) && ex is not SqlClientException)
        {
            asyncOk = false;
        }

        if (!asyncOk)
        {
            return;
        }

        try
        {
            _ = reader.GetFieldValue<T>(ordinal);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"ADONET PARITY VIOLATION on {reader.GetType().Name}: GetFieldValueAsync<{typeof(T).Name}>({ordinal}) succeeded, " +
                $"but GetFieldValue<{typeof(T).Name}>({ordinal}) threw {ex.GetType().FullName}: {ex.Message}",
                ex);
        }
    }

    private static void VerifyAdoException(Exception ex, string opName)
    {
        if (ex is AggregateException agg && agg.InnerExceptions.Count == 1)
        {
            ex = agg.InnerExceptions[0];
        }

        if (ex is InvalidOperationException ioe &&
            (ioe.Message.StartsWith("NAMED PARAMETER DROP:", StringComparison.Ordinal) ||
             ioe.Message.StartsWith("ADONET ", StringComparison.Ordinal)))
        {
            throw new InvalidOperationException(ioe.Message, ioe);
        }

        // Strict invariant: SqlClientException / MsSqlException must ALWAYS be translated to DbException!
        if (ex is SqlClientException)
        {
            throw new InvalidOperationException(
                $"ADONET EXCEPTION LEAK in {opName}: raw {ex.GetType().FullName} was not translated to DbException: {ex.Message}",
                ex);
        }

        // Strict invariant: zero NullReferenceException, IndexOutOfRangeException, or OverflowException on valid TDS payloads!
        if (ex is NullReferenceException or IndexOutOfRangeException or OverflowException)
        {
            throw new InvalidOperationException(
                $"ADONET INVARIANT VIOLATION in {opName}: unexpected {ex.GetType().FullName}: {ex.Message}",
                ex);
        }

        if (!IsExpectedAdoException(ex))
        {
            throw new InvalidOperationException(
                $"ADONET UNEXPECTED EXCEPTION in {opName}: {ex.GetType().FullName}: {ex.Message}",
                ex);
        }
    }

    private static bool IsExpectedAdoException(Exception ex) =>
        ex is DbException
            or InvalidOperationException
            or InvalidCastException
            or ArgumentOutOfRangeException
            or ArgumentException
            or NotSupportedException
            or OperationCanceledException
            or ObjectDisposedException
            or InvalidDataException
            or EndOfStreamException
            or IOException
            or TimeoutException;
}
