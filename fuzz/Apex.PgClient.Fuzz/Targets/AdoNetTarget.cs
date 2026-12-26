using System.Buffers.Binary;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Text;
using Apex.PgClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class AdoNetTarget
{
    private const string ProbePrefix = "SELECT /*PROBE:";
    private const string FastFailCancelUnixDir = "/nonexistent-apex-fuzz-cancel";
    private const string DummyConnString = "Host=/nonexistent-apex-fuzz-cancel;Port=5432;Username=fuzz;Password=fuzz;Database=fuzzdb";

    private static readonly TimeSpan s_deadlockGuard = TimeSpan.FromSeconds(5);

    private static readonly CommandBehavior[] s_validBehaviors =
    [
        CommandBehavior.Default,
        CommandBehavior.SingleRow,
        CommandBehavior.SingleResult,
        CommandBehavior.SequentialAccess,
        CommandBehavior.CloseConnection,
        CommandBehavior.SingleRow | CommandBehavior.CloseConnection,
        CommandBehavior.SingleResult | CommandBehavior.SequentialAccess,
        CommandBehavior.SingleRow | CommandBehavior.SingleResult | CommandBehavior.SequentialAccess | CommandBehavior.CloseConnection,
    ];

    private static readonly string[] s_nonQuerySqls =
    [
        "UPDATE t SET v = 1",
        "UPDATE t SET v = $1",
        "INSERT INTO t(v) VALUES (1)",
        "INSERT INTO t(v) VALUES ($1) RETURNING id",
        "DELETE FROM t WHERE id = 1",
        "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE",
        "CREATE TABLE t (id int)",
        "SET work_mem = '4MB'",
        "UPDATE t SET v = 1; DELETE FROM t",
        "SELECT 1",
        "DO $$ BEGIN PERFORM 1; END $$",
        "/* leading */ UPDATE t SET v = 2 /* large */",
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
        (DbType)999,
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        var selector = data[0] % 5;
        if (selector == 3)
        {
            RunParameterConverterMode(data[1..]);
            return;
        }

        var bytes = data[1..].ToArray();
        if (selector == 4)
        {
            RunDirectReaderFuzzAsync(bytes)
                .WaitAsync(s_deadlockGuard)
                .GetAwaiter()
                .GetResult();
            return;
        }

        RunFullAdoNetPoolModeAsync(bytes)
            .WaitAsync(s_deadlockGuard)
            .GetAwaiter()
            .GetResult();
    }

    private static void RunParameterConverterMode(ReadOnlySpan<byte> data)
    {
        using var sink = new FuzzDuplexStream([]);
        var writer = new PgWireWriter(sink, new PgTypeRegistry());

        var offset = 0;
        var iterations = 0;
        while (offset + 2 < data.Length && iterations++ < 32)
        {
            var dbTypeIdx = data[offset++] % s_dbTypes.Length;
            var valueKind = data[offset++] % 31;
            var flags = data[offset++];
            var sliceLen = Math.Min(data.Length - offset, 20);
            var slice = data.Slice(offset, sliceLen);
            offset += Math.Min(sliceLen, 4);

            var param = new PgDbParameter
            {
                ParameterName = (flags & 1) != 0 ? "p1" : string.Empty,
                Direction = (flags & 6) switch
                {
                    2 => ParameterDirection.Output,
                    4 => ParameterDirection.InputOutput,
                    6 => ParameterDirection.ReturnValue,
                    _ => ParameterDirection.Input,
                },
                IsNullable = (flags & 8) != 0,
                Size = (flags & 16) != 0 ? sliceLen : 0,
                Value = BuildClrValue(valueKind, slice),
            };

            if ((flags & 32) != 0)
            {
                param.DbType = s_dbTypes[dbTypeIdx];
                if ((flags & 64) != 0)
                {
                    param.ResetDbType();
                    if ((flags & 128) != 0)
                    {
                        param.DbType = s_dbTypes[(dbTypeIdx + 1) % s_dbTypes.Length];
                    }
                }
            }

            SqlValue converted;
            try
            {
                converted = PgInternals.ConvertAdoParameter(param);
            }
            catch (Exception ex) when (ex is InvalidCastException or NotSupportedException or OverflowException or ArgumentException)
            {
                continue;
            }

            try
            {
                writer.WriteExtendedQuery("SELECT $1", SqlParameters.Create(converted));
                writer.FlushAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            }
            catch (Exception ex) when (ex is NotSupportedException or InvalidCastException or ArgumentException)
            {
            }
        }
    }

    private static async Task RunDirectReaderFuzzAsync(byte[] bytes)
    {
        if (bytes.Length < 4)
        {
            return;
        }

        var flags = bytes[0];
        var chunkMode = flags & 7;
        var binary = (flags & 8) != 0;
        var behavior = s_validBehaviors[(flags >> 4) % s_validBehaviors.Length];
        var offsetSeed = bytes.AsMemory(1);

        var connectOptions = CreateConnectOptions(cachePrepared: false, pipeliningLimit: 1);
        var script = new SharedScriptCursor(offsetSeed);
        var stream = new AdoNetPgServerStream(script, chunkMode, awaitingStartup: false, richProfile: true, binaryResult: binary);
        var pgConn = PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);

        var poolOptions = new SqlPoolOptions { MaximumSize = 1, CleanerPeriod = TimeSpan.Zero };
        var returnedConn = false;
        var pool = new SqlConnectionPool<PgConnection>(
            poolOptions,
            ct =>
            {
                if (!returnedConn)
                {
                    returnedConn = true;
                    return ValueTask.FromResult(pgConn);
                }

                var freshStream = new AdoNetPgServerStream(SharedScriptCursor.Empty, 0, awaitingStartup: false, richProfile: false, binaryResult: false);
                return ValueTask.FromResult(PgInternals.CreateVirtualConnectedConnection(connectOptions, freshStream));
            },
            static c => c.IsReadyForPool);

        try
        {
            await using var conn = new PgDbConnection(DummyConnString, connectOptions, pool.GetConnectionAsync, autoOpenForCommands: true);
            await using var cmd = (PgDbCommand)conn.CreateCommand();
            cmd.CommandText = "SELECT /*RICH*/ * FROM rich_table";
            cmd.CommandTimeout = (flags & 128) != 0 ? 1 : 0;

            try
            {
                await using var reader = (PgDbDataReader)await GuardAdoCallAsync(
                    "DirectReader.ExecuteReaderAsync",
                    () => cmd.ExecuteReaderAsync(behavior));

                ExerciseReaderMetadata(reader);

                var rowIdx = 0;
                while (rowIdx++ < 6 && await GuardAdoCallAsync("DirectReader.ReadAsync", () => reader.ReadAsync()))
                {
                    await ExerciseAllReaderGettersAsync(reader, offsetSeed, rowIdx);
                    ExerciseGetBytesAndGetChars(reader, offsetSeed.Span, rowIdx);
                }

                _ = await GuardAdoCallAsync("DirectReader.NextResultAsync", () => reader.NextResultAsync());
                _ = GuardAdoCall("DirectReader.RecordsAffected", () => reader.RecordsAffected);
                await GuardAdoCallAsync("DirectReader.CloseAsync", () => reader.CloseAsync());
                if (!reader.IsClosed)
                {
                    throw new InvalidOperationException("ADONET INVARIANT VIOLATION: PgDbDataReader.IsClosed was false after CloseAsync.");
                }
            }
            catch (Exception ex) when (IsExpectedAdoException(ex))
            {
            }
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    private static async Task RunFullAdoNetPoolModeAsync(byte[] bytes)
    {
        if (bytes.Length < 4)
        {
            return;
        }

        var flags = bytes[0];
        var chunkMode = flags & 7;
        var autoOpen = (flags & 8) != 0;
        var cachePrepared = (flags & 16) != 0;
        var binaryResult = (flags & 32) != 0;
        var richProfile = (flags & 64) != 0;
        var doStartup = (flags & 128) != 0;

        var opCount = 3 + (bytes[1] % 9); // 3..11 ops
        var opBytesLen = Math.Min(bytes.Length - 2, opCount * 3);
        var opBytes = bytes.AsMemory(2, opBytesLen);
        var scriptBytes = 2 + opBytesLen < bytes.Length
            ? bytes.AsMemory(2 + opBytesLen)
            : ReadOnlyMemory<byte>.Empty;

        var connectOptions = CreateConnectOptions(cachePrepared, pipeliningLimit: (flags & 3) + 1);
        var scriptCursor = new SharedScriptCursor(scriptBytes);
        var tracked = new List<(PgConnection Conn, AdoNetPgServerStream Stream)>();
        var nonce = new NonceCounter(500_000);

        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = 2,
            MaximumWaitQueueSize = 4,
            AcquisitionTimeout = Timeout.InfiniteTimeSpan,
            CleanerPeriod = TimeSpan.Zero,
        };

        var pool = new SqlConnectionPool<PgConnection>(
            poolOptions,
            async ct =>
            {
                ct.ThrowIfCancellationRequested();
                var stream = new AdoNetPgServerStream(
                    scriptCursor,
                    chunkMode,
                    awaitingStartup: doStartup,
                    richProfile: richProfile,
                    binaryResult: binaryResult)
                {
                    RequireIdleOnProbe = true,
                };
                var conn = PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);
                conn.Notice += static n => { _ = n.Message; };
                conn.Notification += static n => { _ = n.Payload; };
                if (doStartup)
                {
                    await PgInternals.InitializeAsync(conn, ct);
                }

                lock (tracked)
                {
                    tracked.Add((conn, stream));
                }

                return conn;
            },
            static c => c.IsReadyForPool);

        try
        {
            var ops = opBytes.Length / 3;
            for (var i = 0; i < ops; i++)
            {
                var opCode = opBytes.Span[i * 3] % 12;
                var opArg1 = opBytes.Span[(i * 3) + 1];
                var opArg2 = opBytes.Span[(i * 3) + 2];
                var stepAutoOpen = autoOpen ^ ((opArg2 & 128) != 0);

                try
                {
                    await ExecuteAdoStepAsync(
                        pool,
                        connectOptions,
                        tracked,
                        opCode,
                        opArg1,
                        opArg2,
                        stepAutoOpen,
                        scriptBytes);
                }
                catch (Exception ex) when (IsExpectedAdoException(ex))
                {
                }

                // Post-step pool sentinel probe: ensures ADO.NET command/batch/reader/tx disposal
                // never leaks an active transaction, unread wire bytes, or desynced connection back into the pool.
                await VerifyPoolProbeAsync(pool, nonce.Next());
            }

            // Final multi-slot probe on all idle connections.
            var idleCount = Math.Min(pool.Size, poolOptions.MaximumSize);
            if (idleCount > 0)
            {
                var leases = new List<ISqlConnection>(idleCount);
                try
                {
                    for (var s = 0; s < idleCount; s++)
                    {
                        leases.Add(await pool.GetConnectionAsync());
                    }

                    foreach (var lease in leases)
                    {
                        var probeNonce = nonce.Next();
                        var rows = await lease.QueryAsync(MakeProbeSql(probeNonce));
                        AssertProbeResult(rows, probeNonce, "AdoNet.FinalSlotProbe");
                    }
                }
                finally
                {
                    foreach (var lease in leases)
                    {
                        await lease.DisposeAsync();
                    }
                }
            }
        }
        finally
        {
            await pool.DisposeAsync();
        }

        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"ADONET POOL HYGIENE VIOLATION: SqlConnectionPool.Size was {pool.Size} after DisposeAsync().");
        }
    }

    private static async Task ExecuteAdoStepAsync(
        SqlConnectionPool<PgConnection> pool,
        PgConnectOptions options,
        List<(PgConnection Conn, AdoNetPgServerStream Stream)> tracked,
        int opCode,
        byte opArg1,
        byte opArg2,
        bool autoOpen,
        ReadOnlyMemory<byte> fuzzTail)
    {
        await using var conn = new PgDbConnection(DummyConnString, options, pool.GetConnectionAsync, autoOpenForCommands: autoOpen);
        if (!autoOpen)
        {
            await GuardAdoCallAsync("OpenAsync", () => conn.OpenAsync());
        }

        switch (opCode)
        {
            case 0: // ExecuteReaderAsync with fuzzed CommandBehavior + full PgDbDataReader exercise
            {
                await using var cmd = (PgDbCommand)conn.CreateCommand();
                cmd.CommandText = (opArg1 & 16) != 0 ? "SELECT /*RICH*/ * FROM items" : "SELECT $1 AS val";
                if ((opArg1 & 16) == 0)
                {
                    var p = (PgDbParameter)cmd.CreateParameter();
                    p.ParameterName = "p1";
                    p.Value = (int)opArg1;
                    cmd.Parameters.Add(p);
                }

                var behavior = (opArg1 & 64) != 0
                    ? CommandBehavior.SchemaOnly // intentionally unsupported -> NotSupportedException
                    : s_validBehaviors[opArg1 % s_validBehaviors.Length];

                await using var reader = (PgDbDataReader)await GuardAdoCallAsync(
                    "ExecuteReaderAsync",
                    () => cmd.ExecuteReaderAsync(behavior));

                ExerciseReaderMetadata(reader);

                var maxRows = opArg2 & 3;
                var readCount = 0;
                while (readCount < maxRows && await GuardAdoCallAsync("Reader.ReadAsync", () => reader.ReadAsync()))
                {
                    await ExerciseAllReaderGettersAsync(reader, fuzzTail, readCount);
                    if ((opArg2 & 4) != 0)
                    {
                        ExerciseGetBytesAndGetChars(reader, fuzzTail.Span, readCount);
                    }

                    readCount++;
                }

                if ((opArg2 & 8) != 0)
                {
                    while (await GuardAdoCallAsync("Reader.NextResultAsync", () => reader.NextResultAsync()))
                    {
                        ExerciseReaderMetadata(reader);
                        if (await GuardAdoCallAsync("Reader.ReadAsync.Next", () => reader.ReadAsync()))
                        {
                            await ExerciseAllReaderGettersAsync(reader, fuzzTail, readCount++);
                        }
                    }
                }

                _ = GuardAdoCall("Reader.RecordsAffected", () => reader.RecordsAffected);
                await GuardAdoCallAsync("Reader.CloseAsync", () => reader.CloseAsync());
                if (!reader.IsClosed)
                {
                    throw new InvalidOperationException("ADONET INVARIANT VIOLATION: reader.IsClosed false after CloseAsync.");
                }

                // Access after close must throw InvalidOperationException, never NRE/SqlClientException.
                try
                {
                    _ = await GuardAdoCallAsync("Reader.ReadAfterClose", () => reader.ReadAsync());
                }
                catch (InvalidOperationException)
                {
                }

                if ((behavior & CommandBehavior.CloseConnection) != 0 && conn.State != ConnectionState.Closed)
                {
                    throw new InvalidOperationException("ADONET INVARIANT VIOLATION: CloseConnection behavior did not close PgDbConnection.");
                }

                break;
            }

            case 1: // ExecuteScalarAsync
            {
                await using var cmd = (PgDbCommand)conn.CreateCommand();
                cmd.CommandText = (opArg1 & 3) switch
                {
                    0 => "SELECT /*RICH*/ * FROM scalar_tbl",
                    1 => "UPDATE t SET v = 1; SELECT 42",
                    2 => "SELECT $1 AS x",
                    _ => "UPDATE t SET v = 1",
                };
                if ((opArg1 & 3) == 2)
                {
                    var p = (PgDbParameter)cmd.CreateParameter();
                    p.Value = (int)opArg2;
                    cmd.Parameters.Add(p);
                }

                _ = await GuardAdoCallAsync("ExecuteScalarAsync", () => cmd.ExecuteScalarAsync());
                break;
            }

            case 2: // ExecuteNonQueryAsync (DML/DDL/RETURNING/multi-statement + large AffectedRows)
            {
                await using var cmd = (PgDbCommand)conn.CreateCommand();
                var sql = s_nonQuerySqls[opArg1 % s_nonQuerySqls.Length];
                if ((opArg2 & 1) != 0)
                {
                    sql = "/*LARGE_AFFECTED*/ " + sql;
                }

                cmd.CommandText = sql;
                if (sql.Contains("$1", StringComparison.Ordinal))
                {
                    var p = (PgDbParameter)cmd.CreateParameter();
                    p.Value = (int)opArg2;
                    cmd.Parameters.Add(p);
                }

                _ = await GuardAdoCallAsync("ExecuteNonQueryAsync", () => cmd.ExecuteNonQueryAsync());
                break;
            }

            case 3: // PrepareAsync + reuse + CommandText / Connection invalidation + DisposeAsync / connection close
            {
                await using var cmd = (PgDbCommand)conn.CreateCommand();
                cmd.CommandText = (opArg1 & 1) == 0 ? "SELECT $1::int4 AS a" : "UPDATE t SET v = $1";
                var p = (PgDbParameter)cmd.CreateParameter();
                p.Value = (int)opArg1;
                cmd.Parameters.Add(p);

                await GuardAdoCallAsync("Command.PrepareAsync", () => cmd.PrepareAsync());

                // First execution using prepared statement
                if ((opArg1 & 2) != 0)
                {
                    _ = await GuardAdoCallAsync("Prepared.ExecuteNonQueryAsync", () => cmd.ExecuteNonQueryAsync());
                }
                else
                {
                    await using var r1 = await GuardAdoCallAsync("Prepared.ExecuteReaderAsync", () => cmd.ExecuteReaderAsync());
                    if (await GuardAdoCallAsync("Prepared.ReadAsync", () => r1.ReadAsync()) && r1.FieldCount > 0)
                    {
                        _ = GuardAdoCall("Prepared.GetValue", () => r1.GetValue(0));
                    }
                }

                // Optionally leave a reader open when closing connection to hit ReleasePreparedCommandsAsync non-waiting branch!
                if ((opArg1 & 4) != 0 && !autoOpen)
                {
                    var openReader = await GuardAdoCallAsync("Prepared.OpenReaderBeforeConnClose", () => cmd.ExecuteReaderAsync());
                    try
                    {
                        await GuardAdoCallAsync("Conn.CloseWithPreparedAndReader", () => conn.CloseAsync());
                    }
                    finally
                    {
                        await GuardAdoCallAsync("OpenReader.DisposeAsync", () => openReader.DisposeAsync().AsTask());
                    }

                    break;
                }

                // Invalidate via CommandText change or re-prepare
                if ((opArg1 & 8) != 0)
                {
                    cmd.CommandText = "SELECT $1::int4 AS b";
                    _ = await GuardAdoCallAsync("Invalidated.ExecuteScalarAsync", () => cmd.ExecuteScalarAsync());
                }
                else if ((opArg1 & 16) != 0)
                {
                    await GuardAdoCallAsync("Command.RePrepareAsync", () => cmd.PrepareAsync());
                    _ = await GuardAdoCallAsync("RePrepared.ExecuteScalarAsync", () => cmd.ExecuteScalarAsync());
                }

                // Explicit DisposeAsync of prepared command (must close auto-opened connection cleanly!)
                await GuardAdoCallAsync("Command.DisposeAsync", () => cmd.DisposeAsync().AsTask());
                if (autoOpen && conn.State != ConnectionState.Closed)
                {
                    throw new InvalidOperationException(
                        "ADONET INVARIANT VIOLATION: auto-opened PgDbConnection remained open after prepared command DisposeAsync.");
                }

                break;
            }

            case 4: // Cancel() and CommandTimeout
            {
                await using var cmd = (PgDbCommand)conn.CreateCommand();
                cmd.CommandText = "SELECT /*RICH*/ * FROM cancel_tbl";
                cmd.CommandTimeout = (opArg1 & 3) switch
                {
                    0 => 0,
                    1 => 1,
                    2 => 30,
                    _ => int.MaxValue,
                };

                // Cancel when idle must be a safe no-op
                cmd.Cancel();

                // Arm stream hook to trigger cmd.Cancel() mid-read
                AdoNetPgServerStream? targetStream = null;
                if ((opArg1 & 4) != 0)
                {
                    lock (tracked)
                    {
                        for (var k = tracked.Count - 1; k >= 0; k--)
                        {
                            if (tracked[k].Conn.IsUsable)
                            {
                                targetStream = tracked[k].Stream;
                                break;
                            }
                        }
                    }

                    targetStream?.SetOneShotBeforeReadHook(() => cmd.Cancel());
                }

                using var cts = new CancellationTokenSource();
                if ((opArg1 & 8) != 0)
                {
                    cts.Cancel();
                }

                try
                {
                    await using var reader = await GuardAdoCallAsync(
                        "Cancel.ExecuteReaderAsync",
                        () => cmd.ExecuteReaderAsync(cts.Token));
                    while (await GuardAdoCallAsync("Cancel.ReadAsync", () => reader.ReadAsync(cts.Token)))
                    {
                        if ((opArg1 & 16) != 0)
                        {
                            cmd.Cancel();
                        }
                    }
                }
                finally
                {
                    targetStream?.SetOneShotBeforeReadHook(null);
                }

                break;
            }

            case 5: // PgDbBatch ExecuteReaderAsync (PrepareAsync + mutation invalidation + multi-command NextResultAsync + early close)
            {
                await using var batch = (PgDbBatch)conn.CreateBatch();
                batch.Timeout = (opArg1 & 1) != 0 ? 1 : 0;
                var cmdCount = 1 + (opArg1 % 4); // 1..4 commands
                for (var c = 0; c < cmdCount; c++)
                {
                    var bc = (PgDbBatchCommand)batch.CreateBatchCommand();
                    bc.CommandText = ((opArg2 & 1) != 0 && (c & 1) != 0)
                        ? "/*LARGE_AFFECTED*/ UPDATE t SET v = $1"
                        : (c % 3) switch
                        {
                            0 => "SELECT /*RICH*/ * FROM b0",
                            1 => "UPDATE t SET v = $1",
                            _ => "SELECT 1; UPDATE t SET v = 2; SELECT 2",
                        };
                    if (bc.CommandText.Contains("$1", StringComparison.Ordinal))
                    {
                        var bp = (PgDbParameter)bc.CreateParameter();
                        bp.ParameterName = "p0";
                        bp.Value = c + opArg2;
                        bc.Parameters.Add(bp);
                    }

                    batch.BatchCommands.Add(bc);
                }

                if ((opArg1 & 8) != 0)
                {
                    await GuardAdoCallAsync("Batch.PrepareAsync", () => batch.PrepareAsync());

                    // Optionally mutate PreparedBatchState to test invalidation
                    switch ((opArg1 >> 4) & 3)
                    {
                        case 1:
                            batch.BatchCommands[0].CommandText = "SELECT $1::int4 AS mutated";
                            var mp = batch.BatchCommands[0].CreateParameter();
                            mp.Value = 7;
                            batch.BatchCommands[0].Parameters.Add(mp);
                            break;
                        case 2:
                            var extra = batch.CreateBatchCommand();
                            extra.CommandText = "UPDATE t SET v = 9";
                            batch.BatchCommands.Add(extra);
                            break;
                        case 3:
                            if (batch.BatchCommands.Count > 1)
                            {
                                batch.BatchCommands.RemoveAt(batch.BatchCommands.Count - 1);
                            }

                            break;
                    }
                }

                var behavior = s_validBehaviors[opArg2 % s_validBehaviors.Length];
                await using var reader = await GuardAdoCallAsync(
                    "Batch.ExecuteReaderAsync",
                    () => batch.ExecuteReaderAsync(behavior));

                var maxResults = 1 + ((opArg2 >> 3) & 3);
                var resultIdx = 0;
                do
                {
                    _ = GuardAdoCall("BatchReader.FieldCount", () => reader.FieldCount);
                    _ = GuardAdoCall("BatchReader.HasRows", () => reader.HasRows);
                    _ = GuardAdoCall("BatchReader.RecordsAffected", () => reader.RecordsAffected);
                    if (reader is IDbColumnSchemaGenerator gen)
                    {
                        _ = GuardAdoCall("BatchReader.GetColumnSchema", () => gen.GetColumnSchema());
                    }

                    using (GuardAdoCall("BatchReader.GetSchemaTable", () => reader.GetSchemaTable()))
                    {
                    }

                    var rowsToRead = (opArg2 >> 5) & 3;
                    for (var r = 0; r < rowsToRead && await GuardAdoCallAsync("BatchReader.ReadAsync", () => reader.ReadAsync()); r++)
                    {
                        if (reader.FieldCount > 0)
                        {
                            _ = GuardAdoCall("BatchReader.GetValue", () => reader.GetValue(0));
                            var vals = new object[reader.FieldCount];
                            _ = GuardAdoCall("BatchReader.GetValues", () => reader.GetValues(vals));
                            if (reader.FieldCount > 6 &&
                                !reader.IsDBNull(6) &&
                                reader.GetFieldType(6) == typeof(PgNumeric))
                            {
                                var asyncDec = await GuardAdoCallAsync("BatchReader.GetFieldValueAsync<decimal>", () => reader.GetFieldValueAsync<decimal>(6));
                                decimal syncDec;
                                try
                                {
                                    syncDec = GuardAdoCall("BatchReader.GetFieldValue<decimal>", () => reader.GetFieldValue<decimal>(6));
                                }
                                catch (InvalidCastException ex)
                                {
                                    throw new InvalidOperationException(
                                        $"ADONET BATCH READER MISSING OVERRIDE: GetFieldValueAsync<decimal> returned {asyncDec} but GetFieldValue<decimal> threw InvalidCastException: {ex.Message}",
                                        ex);
                                }

                                if (syncDec != asyncDec)
                                {
                                    throw new InvalidOperationException(
                                        $"ADONET BATCH READER MISMATCH: GetFieldValue<decimal>={syncDec} != GetFieldValueAsync<decimal>={asyncDec}.");
                                }
                            }

                            ExerciseGetBytesAndGetChars(reader, fuzzTail.Span, r);
                        }
                    }

                    if ((opArg1 & 64) != 0)
                    {
                        batch.Cancel();
                    }

                    resultIdx++;
                }
                while (resultIdx < maxResults &&
                    await GuardAdoCallAsync("BatchReader.NextResultAsync", () => reader.NextResultAsync()));

                await GuardAdoCallAsync("BatchReader.CloseAsync", () => reader.CloseAsync());
                if (!reader.IsClosed)
                {
                    throw new InvalidOperationException("ADONET INVARIANT VIOLATION: Batch reader not closed after CloseAsync.");
                }

                break;
            }

            case 6: // PgDbBatch ExecuteNonQueryAsync & ExecuteScalarAsync
            {
                await using var batch = (PgDbBatch)conn.CreateBatch();
                var count = opArg1 % 4; // includes 0 (empty batch)
                for (var c = 0; c < count; c++)
                {
                    var bc = batch.CreateBatchCommand();
                    bc.CommandText = (opArg2 & 1) != 0
                        ? "/*LARGE_AFFECTED*/ UPDATE t SET v = 1"
                        : (c == count - 1 ? "SELECT 99" : "UPDATE t SET v = 1");
                    batch.BatchCommands.Add(bc);
                }

                if ((opArg1 & 4) != 0 && count > 0)
                {
                    await GuardAdoCallAsync("Batch2.PrepareAsync", () => batch.PrepareAsync());
                }

                if ((opArg1 & 8) != 0)
                {
                    _ = await GuardAdoCallAsync("Batch.ExecuteNonQueryAsync", () => batch.ExecuteNonQueryAsync());
                    foreach (DbBatchCommand bc in batch.BatchCommands)
                    {
                        _ = bc.RecordsAffected;
                    }
                }
                else
                {
                    _ = await GuardAdoCallAsync("Batch.ExecuteScalarAsync", () => batch.ExecuteScalarAsync());
                }

                break;
            }

            case 7: // PgDbTransaction: BeginTransactionAsync -> command/batch -> Commit / Rollback / uncommitted DisposeAsync
            {
                if (autoOpen)
                {
                    await GuardAdoCallAsync("Tx.OpenAsync", () => conn.OpenAsync());
                }

                var isolation = (opArg1 & 3) switch
                {
                    0 => IsolationLevel.Unspecified,
                    1 => IsolationLevel.ReadCommitted,
                    2 => IsolationLevel.ReadCommitted,
                    _ => IsolationLevel.Serializable, // unsupported -> NotSupportedException
                };

                var tx = await GuardAdoCallAsync(
                    "BeginTransactionAsync",
                    () => conn.BeginTransactionAsync(isolation).AsTask());
                try
                {
                    await using var cmd = (PgDbCommand)conn.CreateCommand();
                    cmd.Transaction = tx;
                    cmd.CommandText = (opArg1 & 4) != 0 ? "UPDATE t SET v = 1" : "SELECT 1";
                    _ = await GuardAdoCallAsync("Tx.ExecuteNonQueryAsync", () => cmd.ExecuteNonQueryAsync());

                    if ((opArg1 & 8) != 0)
                    {
                        await using var batch = (PgDbBatch)conn.CreateBatch();
                        batch.Transaction = tx;
                        var bc = batch.CreateBatchCommand();
                        bc.CommandText = "UPDATE t SET v = 2";
                        batch.BatchCommands.Add(bc);
                        _ = await GuardAdoCallAsync("Tx.Batch.ExecuteNonQueryAsync", () => batch.ExecuteNonQueryAsync());
                    }

                    switch ((opArg1 >> 4) % 3)
                    {
                        case 0:
                            await GuardAdoCallAsync("Tx.CommitAsync", () => tx.CommitAsync());
                            break;
                        case 1:
                            await GuardAdoCallAsync("Tx.RollbackAsync", () => tx.RollbackAsync());
                            break;
                        default:
                            // Leave uncommitted: tx.DisposeAsync() must auto-rollback!
                            break;
                    }
                }
                finally
                {
                    await GuardAdoCallAsync("Tx.DisposeAsync", () => tx.DisposeAsync().AsTask());
                }

                break;
            }

            case 8: // PgDbParameter + PgDbParameterCollection + ApexDbTypeConverter through PgDbCommand
            {
                await using var cmd = (PgDbCommand)conn.CreateCommand();
                cmd.CommandText = "SELECT $1, $2";
                var p1 = (PgDbParameter)cmd.CreateParameter();
                p1.ParameterName = "a";
                p1.Value = BuildClrValue(opArg1 % 31, fuzzTail.Span);
                if ((opArg2 & 1) != 0)
                {
                    p1.DbType = s_dbTypes[opArg2 % s_dbTypes.Length];
                }

                var p2 = (PgDbParameter)cmd.CreateParameter();
                p2.ParameterName = "b";
                p2.Value = BuildClrValue((opArg1 + 7) % 31, fuzzTail.Span);
                if ((opArg2 & 2) != 0)
                {
                    p2.DbType = s_dbTypes[(opArg2 + 5) % s_dbTypes.Length];
                }

                cmd.Parameters.AddRange(new[] { p1, p2 });
                _ = cmd.Parameters.Contains("A");
                _ = cmd.Parameters.IndexOf("b");
                _ = cmd.Parameters["a"];
                if ((opArg2 & 4) != 0)
                {
                    cmd.Parameters.RemoveAt("b");
                    cmd.Parameters.Insert(1, p2);
                }

                try
                {
                    _ = await GuardAdoCallAsync("Params.ExecuteScalarAsync", () => cmd.ExecuteScalarAsync());
                }
                catch (OverflowException)
                {
                    // Narrowing Convert.ToInt16/Byte/etc. inside ApexDbTypeConverter legitimately throws OverflowException.
                }

                break;
            }

            case 9: // Intensive GetBytes & GetChars boundary/offset/overflow test
            {
                await using var cmd = (PgDbCommand)conn.CreateCommand();
                cmd.CommandText = "SELECT /*RICH*/ * FROM bytes_chars_tbl";
                await using var reader = (PgDbDataReader)await GuardAdoCallAsync(
                    "BytesChars.ExecuteReaderAsync",
                    () => cmd.ExecuteReaderAsync());
                if (await GuardAdoCallAsync("BytesChars.ReadAsync", () => reader.ReadAsync()))
                {
                    ExerciseGetBytesAndGetChars(reader, fuzzTail.Span, opArg1);
                }

                break;
            }

            case 10: // Connection properties, StateChange, PgDbProviderFactory
            {
                var stateEvents = 0;
                conn.StateChange += (_, _) => stateEvents++;
                _ = conn.Database;
                _ = conn.DataSource;
                _ = conn.ServerVersion;
                _ = conn.ConnectionTimeout;
                _ = conn.ConnectionString;
                await GuardAdoCallAsync("Conn.OpenAgain", () => conn.OpenAsync());
                await GuardAdoCallAsync("Conn.CloseAsync", () => conn.CloseAsync());
                await GuardAdoCallAsync("Conn.CloseAgain", () => conn.CloseAsync());
                _ = stateEvents;

                var factory = PgDbProviderFactory.Instance;
                _ = factory.CanCreateBatch;
                _ = factory.CanCreateDataSourceEnumerator;
                using var c2 = factory.CreateConnection();
                using var cmd2 = factory.CreateCommand();
                _ = factory.CreateParameter();
                using var b2 = factory.CreateBatch();
                _ = factory.CreateBatchCommand();
                break;
            }

            default: // 11: Multi-statement simple query via ExecuteReaderAsync
            {
                await using var cmd = (PgDbCommand)conn.CreateCommand();
                cmd.CommandText = "SELECT /*RICH*/ 1; UPDATE t SET v = 2; SELECT 2";
                var behavior = s_validBehaviors[opArg1 % s_validBehaviors.Length];
                await using var reader = (PgDbDataReader)await GuardAdoCallAsync(
                    "MultiStmt.ExecuteReaderAsync",
                    () => cmd.ExecuteReaderAsync(behavior));
                do
                {
                    ExerciseReaderMetadata(reader);
                    var limit = (opArg2 & 3) + 1;
                    for (var r = 0; r < limit && await GuardAdoCallAsync("MultiStmt.ReadAsync", () => reader.ReadAsync()); r++)
                    {
                        await ExerciseAllReaderGettersAsync(reader, fuzzTail, r);
                    }
                }
                while (await GuardAdoCallAsync("MultiStmt.NextResultAsync", () => reader.NextResultAsync()));

                _ = GuardAdoCall("MultiStmt.RecordsAffected", () => reader.RecordsAffected);
                break;
            }
        }
    }

    private static void ExerciseReaderMetadata(PgDbDataReader reader)
    {
        var fieldCount = GuardAdoCall("FieldCount", () => reader.FieldCount);
        _ = GuardAdoCall("HasRows", () => reader.HasRows);
        _ = GuardAdoCall("Depth", () => reader.Depth);
        _ = GuardAdoCall("IsClosed", () => reader.IsClosed);
        _ = GuardAdoCall("RecordsAffected", () => reader.RecordsAffected);

        var schema = GuardAdoCall("GetColumnSchema", () => reader.GetColumnSchema());
        if (schema.Count != fieldCount)
        {
            throw new InvalidOperationException(
                $"ADONET SCHEMA MISMATCH: GetColumnSchema().Count={schema.Count} != FieldCount={fieldCount}.");
        }

        using var table = GuardAdoCall("GetSchemaTable", () => reader.GetSchemaTable());
        if (fieldCount == 0 && table is not null)
        {
            throw new InvalidOperationException("ADONET SCHEMA VIOLATION: GetSchemaTable() non-null for 0-column result.");
        }

        if (fieldCount > 0 && (table is null || table.Rows.Count != fieldCount))
        {
            throw new InvalidOperationException("ADONET SCHEMA VIOLATION: GetSchemaTable() row count mismatch.");
        }

        for (var i = 0; i < fieldCount; i++)
        {
            var name = GuardAdoCall("GetName", () => reader.GetName(i));
            _ = GuardAdoCall("GetFieldType", () => reader.GetFieldType(i));
            _ = GuardAdoCall("GetDataTypeName", () => reader.GetDataTypeName(i));
            var ord = GuardAdoCall("GetOrdinal", () => reader.GetOrdinal(name));
            if (ord < 0 || ord >= fieldCount)
            {
                throw new InvalidOperationException($"ADONET ORDINAL VIOLATION: GetOrdinal('{name}') returned {ord}.");
            }

            _ = GuardAdoCall("GetOrdinal.Upper", () => reader.GetOrdinal(name.ToUpperInvariant()));
        }

        try
        {
            _ = reader.GetOrdinal("__nonexistent_column_xyz__");
            throw new InvalidOperationException("ADONET ORDINAL VIOLATION: GetOrdinal succeeded for missing column.");
        }
        catch (IndexOutOfRangeException)
        {
        }
    }

    private static async Task ExerciseAllReaderGettersAsync(PgDbDataReader reader, ReadOnlyMemory<byte> fuzz, int rowSeed)
    {
        var fc = reader.FieldCount;
        if (fc <= 0)
        {
            return;
        }

        var valuesShort = new object[Math.Max(1, fc / 2)];
        _ = GuardAdoCall("GetValues.Short", () => reader.GetValues(valuesShort));
        var valuesFull = new object[fc + 1];
        var copied = GuardAdoCall("GetValues.Full", () => reader.GetValues(valuesFull));
        if (copied != fc)
        {
            throw new InvalidOperationException($"ADONET GetValues returned {copied}, expected {fc}.");
        }

        for (var i = 0; i < fc; i++)
        {
            var isNull = GuardAdoCall("IsDBNull", () => reader.IsDBNull(i));
            var isNullAsync = await GuardAdoCallAsync("IsDBNullAsync", () => reader.IsDBNullAsync(i));
            if (isNull != isNullAsync)
            {
                throw new InvalidOperationException($"ADONET IsDBNull ({isNull}) != IsDBNullAsync ({isNullAsync}).");
            }

            var val = GuardAdoCall("GetValue", () => reader.GetValue(i));
            if (isNull && !ReferenceEquals(val, DBNull.Value))
            {
                throw new InvalidOperationException($"ADONET NULL VIOLATION: IsDBNull({i}) was true but GetValue returned {val?.GetType().Name}.");
            }

            _ = GuardAdoCall("Indexer.Int", () => reader[i]);
            _ = GuardAdoCall("Indexer.Name", () => reader[reader.GetName(i)]);
            _ = await GuardAdoCallAsync("GetFieldValueAsync<object>", () => reader.GetFieldValueAsync<object>(i));

            if (isNull)
            {
                continue;
            }

            var fieldType = reader.GetFieldType(i);
            TryTypedGetter(() =>
            {
                if (fieldType == typeof(bool)) _ = reader.GetBoolean(i);
                else if (fieldType == typeof(short)) { _ = reader.GetInt16(i); _ = reader.GetByte(i); }
                else if (fieldType == typeof(int)) _ = reader.GetInt32(i);
                else if (fieldType == typeof(long)) _ = reader.GetInt64(i);
                else if (fieldType == typeof(float)) _ = reader.GetFloat(i);
                else if (fieldType == typeof(double)) _ = reader.GetDouble(i);
                else if (fieldType == typeof(PgNumeric)) _ = reader.GetDecimal(i);
                else if (fieldType == typeof(DateTime)) _ = reader.GetDateTime(i);
                else if (fieldType == typeof(Guid)) _ = reader.GetGuid(i);
                else if (fieldType == typeof(string)) { _ = reader.GetString(i); _ = reader.GetChar(i); }
                else if (fieldType == typeof(byte[])) _ = reader.GetFieldValue<byte[]>(i);
                else if (fieldType == typeof(DateOnly)) _ = reader.GetFieldValue<DateOnly>(i);
                else if (fieldType == typeof(TimeOnly)) _ = reader.GetFieldValue<TimeOnly>(i);
                else if (fieldType == typeof(DateTimeOffset)) _ = reader.GetFieldValue<DateTimeOffset>(i);
            });

            // Cross-type probe using fuzz byte to test invalid cast / conversion error translation
            var fuzzSpan = fuzz.Span;
            var probeKind = (fuzzSpan.Length > 0 ? fuzzSpan[(i + rowSeed) % fuzzSpan.Length] : (byte)(i + rowSeed)) % 13;
            TryTypedGetter(() =>
            {
                switch (probeKind)
                {
                    case 0: _ = reader.GetBoolean(i); break;
                    case 1: _ = reader.GetByte(i); break;
                    case 2: _ = reader.GetChar(i); break;
                    case 3: _ = reader.GetInt16(i); break;
                    case 4: _ = reader.GetInt32(i); break;
                    case 5: _ = reader.GetInt64(i); break;
                    case 6: _ = reader.GetFloat(i); break;
                    case 7: _ = reader.GetDouble(i); break;
                    case 8: _ = reader.GetDecimal(i); break;
                    case 9: _ = reader.GetDateTime(i); break;
                    case 10: _ = reader.GetGuid(i); break;
                    case 11: _ = reader.GetString(i); break;
                    default: _ = reader.GetFieldValue<int>(i); break;
                }
            });
        }

        // Verify pre-canceled IsDBNullAsync / GetFieldValueAsync return canceled tasks.
        using var canceledCts = new CancellationTokenSource();
        canceledCts.Cancel();
        try
        {
            _ = await reader.IsDBNullAsync(0, canceledCts.Token);
        }
        catch (OperationCanceledException)
        {
        }

        try
        {
            _ = await reader.GetFieldValueAsync<object>(0, canceledCts.Token);
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static void ExerciseGetBytesAndGetChars(DbDataReader reader, ReadOnlySpan<byte> fuzz, int seed)
    {
        var fc = reader.FieldCount;
        if (fc <= 0)
        {
            return;
        }

        long[] candidateDataOffsets = [long.MinValue, -1, 0, 1, 2, 4, 16, int.MaxValue, (long)int.MaxValue + 1, long.MaxValue];
        int[] candidateBufOffsets = [int.MinValue, -1, 0, 1, 4, 8, int.MaxValue];
        int[] candidateLengths = [int.MinValue, -1, 0, 1, 3, 8, int.MaxValue];

        var byteBuf = new byte[8];
        var charBuf = new char[8];

        for (var col = 0; col < Math.Min(fc, 12); col++)
        {
            var b0 = fuzz.Length > 0 ? fuzz[(col + seed) % fuzz.Length] : (byte)(col + seed);
            var b1 = fuzz.Length > 1 ? fuzz[(col + seed + 1) % fuzz.Length] : (byte)(col * 3 + seed);
            var b2 = fuzz.Length > 2 ? fuzz[(col + seed + 2) % fuzz.Length] : (byte)(col * 5 + seed);

            Action probeBytes = () => TryGetBytesChars(() =>
            {
                var len = reader.GetBytes(col, 0, null, 0, 0);
                if (len < 0)
                {
                    throw new InvalidOperationException($"ADONET GetBytes null-buffer returned negative length {len}.");
                }

                if (len > 0)
                {
                    var copied = reader.GetBytes(col, 0, byteBuf, 0, Math.Min(byteBuf.Length, (int)len));
                    if (copied < 0 || copied > byteBuf.Length)
                    {
                        throw new InvalidOperationException($"ADONET GetBytes copied out-of-range count {copied}.");
                    }
                }
            });

            Action probeChars = () => TryGetBytesChars(() =>
            {
                var len = reader.GetChars(col, 0, null, 0, 0);
                if (len < 0)
                {
                    throw new InvalidOperationException($"ADONET GetChars null-buffer returned negative length {len}.");
                }

                if (len > 0)
                {
                    var copied = reader.GetChars(col, 0, charBuf, 0, Math.Min(charBuf.Length, (int)len));
                    if (copied < 0 || copied > charBuf.Length)
                    {
                        throw new InvalidOperationException($"ADONET GetChars copied out-of-range count {copied}.");
                    }
                }
            });

            if ((b0 & 1) == 0)
            {
                probeBytes();
                probeChars();
            }
            else
            {
                probeChars();
                probeBytes();
            }

            // Fuzzed boundary / negative / overflow offsets
            var dataOffset = candidateDataOffsets[b0 % candidateDataOffsets.Length];
            var bufOffset = candidateBufOffsets[b1 % candidateBufOffsets.Length];
            var length = candidateLengths[b2 % candidateLengths.Length];
            var useNullBuf = (b0 & 128) != 0;

            TryGetBytesChars(() =>
            {
                _ = reader.GetBytes(col, dataOffset, useNullBuf ? null : byteBuf, bufOffset, length);
            });

            TryGetBytesChars(() =>
            {
                _ = reader.GetChars(col, dataOffset, useNullBuf ? null : charBuf, bufOffset, length);
            });
        }
    }

    private static void TryGetBytesChars(Action action)
    {
        try
        {
            action();
        }
        catch (SqlClientException raw)
        {
            throw new InvalidOperationException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION: raw {raw.GetType().FullName} leaked from GetBytes/GetChars.",
                raw);
        }
        catch (Exception ex) when (
            ex is DbException or
                ArgumentOutOfRangeException or
                InvalidCastException or
                InvalidOperationException or
                FormatException or
                NotSupportedException)
        {
        }
    }

    private static void TryTypedGetter(Action action)
    {
        try
        {
            action();
        }
        catch (SqlClientException raw)
        {
            throw new InvalidOperationException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION: raw {raw.GetType().FullName} leaked from typed getter.",
                raw);
        }
        catch (Exception ex) when (
            ex is DbException or
                InvalidCastException or
                InvalidOperationException or
                FormatException or
                NotSupportedException or
                OverflowException)
        {
        }
    }

    private static T GuardAdoCall<T>(string op, Func<T> action)
    {
        try
        {
            return action();
        }
        catch (SqlClientException raw)
        {
            throw new InvalidOperationException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION: raw {raw.GetType().FullName} leaked from {op}: {raw.Message}",
                raw);
        }
    }

    private static async Task<T> GuardAdoCallAsync<T>(string op, Func<Task<T>> action)
    {
        try
        {
            return await action();
        }
        catch (SqlClientException raw)
        {
            throw new InvalidOperationException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION: raw {raw.GetType().FullName} leaked from {op}: {raw.Message}",
                raw);
        }
    }

    private static async Task GuardAdoCallAsync(string op, Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (SqlClientException raw)
        {
            throw new InvalidOperationException(
                $"ADONET EXCEPTION TRANSLATION VIOLATION: raw {raw.GetType().FullName} leaked from {op}: {raw.Message}",
                raw);
        }
    }

    private static object? BuildClrValue(int kind, ReadOnlySpan<byte> slice)
    {
        var i32 = slice.Length >= 4 ? BinaryPrimitives.ReadInt32BigEndian(slice) : (slice.Length > 0 ? slice[0] : 42);
        var i64 = slice.Length >= 8 ? BinaryPrimitives.ReadInt64BigEndian(slice) : (long)i32;

        return kind switch
        {
            0 => null,
            1 => DBNull.Value,
            2 => (i32 & 1) != 0,
            3 => unchecked((byte)i32),
            4 => unchecked((sbyte)i32),
            5 => unchecked((short)i32),
            6 => unchecked((ushort)i32),
            7 => i32,
            8 => unchecked((uint)i32),
            9 => i64,
            10 => unchecked((ulong)i64),
            11 => BitConverter.Int32BitsToSingle(i32),
            12 => BitConverter.Int64BitsToDouble(i64),
            13 => (decimal)i32 / 100m,
            14 => slice.Length > 0 ? (char)(32 + (slice[0] % 95)) : 'A',
            15 => new[] { 'a', 'b', '\u00e9' },
            16 => Encoding.UTF8.GetString(slice),
            17 => slice.ToArray(),
            18 => (ReadOnlyMemory<byte>)slice.ToArray(),
            19 => (Memory<byte>)slice.ToArray(),
            20 => slice.Length > 0 ? new ArraySegment<byte>(slice.ToArray(), 0, slice.Length) : default(ArraySegment<byte>),
            21 => slice.Length >= 16 ? new Guid(slice[..16]) : Guid.Empty,
            22 => new DateOnly(2026, (int)(unchecked((uint)i32) % 12u) + 1, (int)((unchecked((uint)i32) / 12u) % 28u) + 1),
            23 => new TimeOnly((int)(unchecked((uint)i32) % 24u), (int)((unchecked((uint)i32) / 24u) % 60u), (int)((unchecked((uint)i32) / 1440u) % 60u)),
            24 => new DateTime(2026, 6, 15, 12, 30, 0, DateTimeKind.Utc),
            25 => new DateTime(2026, 6, 15, 12, 30, 0, DateTimeKind.Local),
            26 => new DateTime(2026, 6, 15, 12, 30, 0, DateTimeKind.Unspecified),
            27 => new DateTimeOffset(2026, 6, 15, 12, 30, 0, TimeSpan.FromHours(2)),
            28 => TimeSpan.FromMilliseconds(i32 % 100_000),
            29 => (DayOfWeek)(int)(unchecked((uint)i32) % 7u),
            _ => SqlValue.From(i32),
        };
    }

    private static PgConnectOptions CreateConnectOptions(bool cachePrepared, int pipeliningLimit) =>
        new()
        {
            Host = FastFailCancelUnixDir,
            Port = 5432,
            Username = "fuzzuser",
            Password = "fuzzpassword",
            Database = "fuzzdb",
            ConnectTimeout = TimeSpan.FromMilliseconds(20),
            PipeliningLimit = pipeliningLimit,
            CachePreparedStatements = cachePrepared,
            PreparedStatementCacheSize = 2,
            StringCacheCapacity = 16,
            Utf8BytesCacheCapacity = 16,
        };

    private static string MakeProbeSql(int nonce) =>
        string.Create(CultureInfo.InvariantCulture, $"{ProbePrefix}{nonce}*/ {nonce}");

    private static async Task VerifyPoolProbeAsync(SqlConnectionPool<PgConnection> pool, int nonce)
    {
        var rows = await pool.QueryAsync(MakeProbeSql(nonce));
        AssertProbeResult(rows, nonce, "AdoNet.PoolProbe");
    }

    private static void AssertProbeResult(SqlRowSet rows, int expectedNonce, string source)
    {
        if (rows.Count != 1 || rows.Columns.Count != 1 || rows[0].IsNull(0))
        {
            throw new InvalidOperationException(
                $"ADONET POOL POISONING ({source}): probe {expectedNonce} returned {rows.Count} rows, {rows.Columns.Count} cols.");
        }

        var actual = rows[0].GetInt32(0);
        if (actual != expectedNonce)
        {
            throw new InvalidOperationException(
                $"ADONET POOL POISONING ({source}): probe expected nonce {expectedNonce}, got {actual}.");
        }
    }

    private static bool IsExpectedAdoException(Exception ex) =>
        !(ex is InvalidOperationException ioe && ioe.Message.StartsWith("ADONET ", StringComparison.Ordinal)) &&
        (ex is DbException or
            InvalidDataException or
            EndOfStreamException or
            IOException or
            InvalidOperationException or
            ArgumentException or
            NotSupportedException or
            InvalidCastException or
            FormatException or
            OperationCanceledException or
            ObjectDisposedException ||
        (ex is AggregateException agg &&
            agg.InnerExceptions.Count > 0 &&
            agg.InnerExceptions.All(IsExpectedAdoException)));

    private sealed class NonceCounter(int start)
    {
        private int _value = start;
        public int Next() => Interlocked.Increment(ref _value);
    }

    private sealed class SharedScriptCursor(ReadOnlyMemory<byte> data)
    {
        public static SharedScriptCursor Empty { get; } = new(ReadOnlyMemory<byte>.Empty);
        private readonly ReadOnlyMemory<byte> _data = data;
        private int _pos;

        public bool TryNext(out byte value)
        {
            var idx = Interlocked.Increment(ref _pos) - 1;
            if ((uint)idx < (uint)_data.Length)
            {
                value = _data.Span[idx];
                return true;
            }

            value = 0;
            return false;
        }
    }

    private sealed class AdoNetPgServerStream : Stream
    {
        private static readonly byte[] s_authOk = FuzzHelpers.Frame((byte)'R', FuzzHelpers.Int32BE(0));
        private static readonly byte[] s_paramStatus = FuzzHelpers.Frame(
            (byte)'S',
            FuzzHelpers.Join(FuzzHelpers.CString("server_version"), FuzzHelpers.CString("16.4")));
        private static readonly byte[] s_backendKey = FuzzHelpers.Frame(
            (byte)'K',
            FuzzHelpers.Join(FuzzHelpers.Int32BE(1234), FuzzHelpers.Int32BE(5678)));
        private static readonly byte[] s_notice = FuzzHelpers.Frame(
            (byte)'N',
            Encoding.UTF8.GetBytes("SNOTICE\0VNOTICE\0C00000\0Mado notice\0\0"));
        private static readonly byte[] s_parseComplete = FuzzHelpers.Frame((byte)'1', []);
        private static readonly byte[] s_bindComplete = FuzzHelpers.Frame((byte)'2', []);
        private static readonly byte[] s_closeComplete = FuzzHelpers.Frame((byte)'3', []);
        private static readonly byte[] s_noData = FuzzHelpers.Frame((byte)'n', []);
        private static readonly byte[] s_emptyQuery = FuzzHelpers.Frame((byte)'I', []);
        private static readonly byte[] s_paramDesc1Int = FuzzHelpers.Frame(
            (byte)'t',
            FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.Int32BE(23)));

        private static readonly byte[] s_rowDescProbeInt = FuzzHelpers.Frame(
            (byte)'T',
            FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 0)));

        private static readonly byte[] s_rowDescSimpleText = FuzzHelpers.Frame(
            (byte)'T',
            FuzzHelpers.Join(
                FuzzHelpers.Int16BE(2),
                FuzzHelpers.ColumnDesc("id", 23, 4, -1, 0),
                FuzzHelpers.ColumnDesc("payload", 25, -1, -1, 0)));

        private static readonly byte[] s_rowDescSimpleBin = FuzzHelpers.Frame(
            (byte)'T',
            FuzzHelpers.Join(
                FuzzHelpers.Int16BE(2),
                FuzzHelpers.ColumnDesc("id", 23, 4, -1, 1),
                FuzzHelpers.ColumnDesc("raw", 17, -1, -1, 1)));

        private static readonly byte[] s_rowDescRichText = BuildRichRowDesc(binary: false);
        private static readonly byte[] s_rowDescRichBin = BuildRichRowDesc(binary: true);

        private static readonly byte[] s_cmdBegin = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("BEGIN"));
        private static readonly byte[] s_cmdCommit = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COMMIT"));
        private static readonly byte[] s_cmdRollback = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("ROLLBACK"));
        private static readonly byte[] s_cmdUpdate3 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("UPDATE 3"));
        private static readonly byte[] s_cmdUpdateHuge = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("UPDATE 2147483648"));
        private static readonly byte[] s_cmdUpdateLargeHalf = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("UPDATE 1500000000"));
        private static readonly byte[] s_cmdInsert5 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("INSERT 0 5"));
        private static readonly byte[] s_cmdCreateTable = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("CREATE TABLE"));
        private static readonly byte[] s_cmdSelect0 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 0"));
        private static readonly byte[] s_cmdSelect1 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 1"));
        private static readonly byte[] s_errRecoverable = FuzzHelpers.Frame(
            (byte)'E',
            Encoding.UTF8.GetBytes("SERROR\0VERROR\0C42601\0Mado fuzz error\0\0"));
        private static readonly byte[] s_errInFailedTx = FuzzHelpers.Frame(
            (byte)'E',
            Encoding.UTF8.GetBytes("SERROR\0VERROR\0C25P02\0Mcurrent transaction is aborted\0\0"));
        private static readonly byte[] s_errFatal = FuzzHelpers.Frame(
            (byte)'E',
            Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mfatal disconnect\0\0"));
        private static readonly byte[] s_readyIdle = FuzzHelpers.Frame((byte)'Z', [(byte)'I']);
        private static readonly byte[] s_readyTx = FuzzHelpers.Frame((byte)'Z', [(byte)'T']);
        private static readonly byte[] s_readyFailedTx = FuzzHelpers.Frame((byte)'Z', [(byte)'E']);

        private readonly object _gate = new();
        private readonly SharedScriptCursor _script;
        private readonly int _chunkMode;
        private readonly bool _richProfile;
        private readonly bool _binaryResult;
        private readonly Dictionary<string, (string Sql, bool HasRows, bool UseRich, bool UseBinary)> _statements = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _portals = new(StringComparer.Ordinal);
        private byte[] _inBuf = new byte[512];
        private int _inLen;
        private byte[] _outBuf = new byte[2048];
        private int _outReadPos;
        private int _outWritePos;
        private uint _prng;
        private bool _awaitingStartup;
        private byte _txStatus = (byte)'I';
        private bool _inErrorState;
        private bool _faultEof;
        private bool _disposed;
        private Action? _oneShotBeforeRead;

        public AdoNetPgServerStream(
            SharedScriptCursor script,
            int chunkMode,
            bool awaitingStartup,
            bool richProfile,
            bool binaryResult)
        {
            _script = script;
            _chunkMode = chunkMode & 7;
            _awaitingStartup = awaitingStartup;
            _richProfile = richProfile;
            _binaryResult = binaryResult;
            _prng = (uint)(chunkMode + 3) * 2654435761u + 29u;
        }

        public bool RequireIdleOnProbe { get; set; }

        public void SetOneShotBeforeReadHook(Action? hook)
        {
            lock (_gate)
            {
                _oneShotBeforeRead = hook;
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position
        {
            get => 0;
            set => throw new NotSupportedException();
        }

        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            Action? hook;
            lock (_gate)
            {
                hook = _oneShotBeforeRead;
                _oneShotBeforeRead = null;
            }

            hook?.Invoke();

            lock (_gate)
            {
                if (_disposed || buffer.IsEmpty)
                {
                    return 0;
                }

                var available = _outWritePos - _outReadPos;
                if (available <= 0)
                {
                    return 0;
                }

                var chunk = GetNextChunkSize(available);
                var toCopy = Math.Min(Math.Min(buffer.Length, available), chunk);
                _outBuf.AsSpan(_outReadPos, toCopy).CopyTo(buffer);
                _outReadPos += toCopy;
                if (_outReadPos == _outWritePos)
                {
                    _outReadPos = 0;
                    _outWritePos = 0;
                }

                return toCopy;
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Task.FromResult(Read(buffer.AsSpan(offset, count)));

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Read(buffer.Span));

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || _faultEof || buffer.IsEmpty)
                {
                    return;
                }

                if (_inBuf.Length < _inLen + buffer.Length)
                {
                    Array.Resize(ref _inBuf, Math.Max(_inBuf.Length * 2, _inLen + buffer.Length));
                }

                buffer.CopyTo(_inBuf.AsSpan(_inLen));
                _inLen += buffer.Length;
                ProcessIncomingLocked();
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            lock (_gate)
            {
                _disposed = true;
                _faultEof = true;
            }

            base.Dispose(disposing);
        }

        private void ProcessIncomingLocked()
        {
            var offset = 0;
            while (!_faultEof && offset < _inLen)
            {
                if (_awaitingStartup)
                {
                    if (_inLen - offset < 4) break;
                    var startupLen = BinaryPrimitives.ReadInt32BigEndian(_inBuf.AsSpan(offset, 4));
                    if (startupLen < 8 || _inLen - offset < startupLen) break;
                    offset += startupLen;
                    _awaitingStartup = false;
                    Enqueue(s_authOk);
                    Enqueue(s_paramStatus);
                    Enqueue(s_backendKey);
                    Enqueue(s_readyIdle);
                    continue;
                }

                if (_inLen - offset < 5) break;
                var msgType = _inBuf[offset];
                var msgLen = BinaryPrimitives.ReadInt32BigEndian(_inBuf.AsSpan(offset + 1, 4));
                if (msgLen < 4 || _inLen - offset < 1 + msgLen) break;

                var payload = _inBuf.AsSpan(offset + 5, msgLen - 4);
                offset += 1 + msgLen;
                HandleFrontendLocked(msgType, payload);
            }

            if (offset > 0)
            {
                var remaining = _inLen - offset;
                if (remaining > 0) _inBuf.AsSpan(offset, remaining).CopyTo(_inBuf);
                _inLen = remaining;
            }
        }

        private void HandleFrontendLocked(byte msgType, ReadOnlySpan<byte> payload)
        {
            switch (msgType)
            {
                case (byte)'X':
                    _faultEof = true;
                    break;
                case (byte)'Q':
                    HandleSimpleQueryLocked(ReadCString(payload, out _));
                    break;
                case (byte)'P':
                    if (!_inErrorState) HandleParseLocked(payload);
                    break;
                case (byte)'B':
                    if (!_inErrorState) HandleBindLocked(payload);
                    break;
                case (byte)'D':
                    if (!_inErrorState) HandleDescribeLocked(payload);
                    break;
                case (byte)'E':
                    if (!_inErrorState) HandleExecuteLocked(payload);
                    break;
                case (byte)'C':
                    if (!_inErrorState) HandleCloseLocked(payload);
                    break;
                case (byte)'S':
                    _inErrorState = false;
                    EnqueueReadyForQuery();
                    break;
            }
        }

        private void HandleSimpleQueryLocked(string sql)
        {
            if (TryExtractProbe(sql, out var probeNonce))
            {
                if (RequireIdleOnProbe && _txStatus != (byte)'I')
                {
                    throw new InvalidOperationException(
                        $"ADONET POOL POISONING: Sentinel probe executed in tx state '{(char)_txStatus}' instead of 'I'.");
                }

                Enqueue(s_rowDescProbeInt);
                EnqueueTextIntRow(probeNonce);
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.StartsWith("BEGIN", StringComparison.OrdinalIgnoreCase))
            {
                if (_txStatus == (byte)'E')
                {
                    Enqueue(s_errInFailedTx);
                    EnqueueReadyForQuery();
                    return;
                }

                _txStatus = (byte)'T';
                Enqueue(s_cmdBegin);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.Equals("COMMIT", StringComparison.OrdinalIgnoreCase))
            {
                _txStatus = (byte)'I';
                Enqueue(s_cmdCommit);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.Equals("ROLLBACK", StringComparison.OrdinalIgnoreCase))
            {
                _txStatus = (byte)'I';
                Enqueue(s_cmdRollback);
                EnqueueReadyForQuery();
                return;
            }

            if (_txStatus == (byte)'E')
            {
                Enqueue(s_errInFailedTx);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.Contains(';', StringComparison.Ordinal) && !sql.Contains("$$", StringComparison.Ordinal))
            {
                EmitMultiResultSimpleLocked(sql);
                return;
            }

            var isLargeAffected = sql.Contains("/*LARGE_AFFECTED*/", StringComparison.Ordinal);
            var isNonQuery = IsDmlOrDdl(sql) && !sql.Contains("RETURNING", StringComparison.OrdinalIgnoreCase);

            _script.TryNext(out var action);
            if ((action & 64) != 0)
            {
                Enqueue(s_notice);
            }

            if (isLargeAffected)
            {
                Enqueue((action & 1) == 0 ? s_cmdUpdateLargeHalf : s_cmdUpdateHuge);
                EnqueueReadyForQuery();
                return;
            }

            switch (action & 15)
            {
                case 7: // Recoverable ERROR
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    return;

                case 8: // Mid-stream ERROR after 1 row
                    EmitRowDescLocked(useRich: _richProfile || sql.Contains("/*RICH*/", StringComparison.Ordinal), useBin: false);
                    EmitRowLocked(useRich: _richProfile || sql.Contains("/*RICH*/", StringComparison.Ordinal), useBin: false, rowNum: 0, nullMask: action);
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    return;

                case 9: // FATAL
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    return;

                case 10: // Truncated EOF
                    Enqueue(s_rowDescSimpleText);
                    Enqueue([(byte)'D', 0, 0, 0, 12, 0, 2]);
                    _faultEof = true;
                    return;
            }

            if (isNonQuery)
            {
                Enqueue((action & 3) switch
                {
                    0 => s_cmdUpdate3,
                    1 => s_cmdInsert5,
                    2 => s_cmdCreateTable,
                    _ => s_cmdUpdate3,
                });
                EnqueueReadyForQuery();
                return;
            }

            var useRich = _richProfile || sql.Contains("/*RICH*/", StringComparison.Ordinal);
            EmitRowDescLocked(useRich, useBin: false);
            var rowCount = (action & 15) == 0 ? 0 : 1 + ((action >> 4) & 3);
            for (var r = 0; r < rowCount; r++)
            {
                EmitRowLocked(useRich, useBin: false, rowNum: r, nullMask: (byte)(action + r));
            }

            Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString(
                string.Create(CultureInfo.InvariantCulture, $"SELECT {rowCount}"))));
            EnqueueReadyForQuery();
        }

        private void EmitMultiResultSimpleLocked(string sql)
        {
            _script.TryNext(out var action);
            var useRich = _richProfile || sql.Contains("/*RICH*/", StringComparison.Ordinal);

            // Result 1: non-row DML or 2 rows
            if ((action & 1) != 0)
            {
                Enqueue(s_cmdUpdate3);
            }
            else
            {
                EmitRowDescLocked(useRich, useBin: false);
                EmitRowLocked(useRich, useBin: false, rowNum: 0, nullMask: action);
                EmitRowLocked(useRich, useBin: false, rowNum: 1, nullMask: (byte)(action + 1));
                Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 2")));
            }

            if ((action & 15) == 13)
            {
                if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                Enqueue(s_errRecoverable);
                EnqueueReadyForQuery();
                return;
            }

            // Result 2: DML
            Enqueue(s_cmdUpdate3);

            // Result 3: 1 row
            EmitRowDescLocked(useRich: false, useBin: false);
            EmitRowLocked(useRich: false, useBin: false, rowNum: 2, nullMask: 0);
            Enqueue(s_cmdSelect1);

            if ((action & 16) != 0)
            {
                Enqueue(s_emptyQuery);
            }

            EnqueueReadyForQuery();
        }

        private void HandleParseLocked(ReadOnlySpan<byte> payload)
        {
            var stmtName = ReadCString(payload, out var next);
            var sql = ReadCString(payload[next..], out _);
            if (_txStatus == (byte)'E')
            {
                _inErrorState = true;
                Enqueue(s_errInFailedTx);
                return;
            }

            var hasRows = !IsDmlOrDdl(sql) || sql.Contains("RETURNING", StringComparison.OrdinalIgnoreCase);
            var useRich = _richProfile || sql.Contains("/*RICH*/", StringComparison.Ordinal);
            _statements[stmtName] = (sql, hasRows, useRich, _binaryResult);
            Enqueue(s_parseComplete);
        }

        private void HandleBindLocked(ReadOnlySpan<byte> payload)
        {
            var portalName = ReadCString(payload, out var next);
            var stmtName = ReadCString(payload[next..], out _);
            if (_txStatus == (byte)'E')
            {
                _inErrorState = true;
                Enqueue(s_errInFailedTx);
                return;
            }

            _portals[portalName] = stmtName;
            Enqueue(s_bindComplete);
        }

        private void HandleDescribeLocked(ReadOnlySpan<byte> payload)
        {
            if (payload.Length < 2) return;
            var kind = payload[0];
            var name = ReadCString(payload[1..], out _);
            var stmtName = kind == (byte)'S' ? name : (_portals.TryGetValue(name, out var s) ? s : string.Empty);
            var info = _statements.TryGetValue(stmtName, out var found)
                ? found
                : (Sql: string.Empty, HasRows: true, UseRich: _richProfile, UseBinary: _binaryResult);

            if (kind == (byte)'S')
            {
                Enqueue(s_paramDesc1Int);
            }

            if (!info.HasRows)
            {
                Enqueue(s_noData);
            }
            else
            {
                EmitRowDescLocked(info.UseRich, info.UseBinary);
            }
        }

        private void HandleExecuteLocked(ReadOnlySpan<byte> payload)
        {
            var portalName = ReadCString(payload, out _);
            var stmtName = _portals.TryGetValue(portalName, out var s) ? s : string.Empty;
            var info = _statements.TryGetValue(stmtName, out var found)
                ? found
                : (Sql: string.Empty, HasRows: true, UseRich: _richProfile, UseBinary: _binaryResult);

            _script.TryNext(out var action);
            if (info.Sql.Contains("/*LARGE_AFFECTED*/", StringComparison.Ordinal))
            {
                Enqueue((action & 1) == 0 ? s_cmdUpdateLargeHalf : s_cmdUpdateHuge);
                return;
            }

            if (!info.HasRows)
            {
                Enqueue((action & 15) == 7 ? s_errRecoverable : s_cmdUpdate3);
                if ((action & 15) == 7)
                {
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    _inErrorState = true;
                }

                return;
            }

            switch (action & 15)
            {
                case 0:
                    Enqueue(s_cmdSelect0);
                    return;
                case 7:
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    _inErrorState = true;
                    Enqueue(s_errRecoverable);
                    return;
                case 8:
                    EmitRowLocked(info.UseRich, info.UseBinary, rowNum: 0, nullMask: action);
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    _inErrorState = true;
                    Enqueue(s_errRecoverable);
                    return;
                case 9:
                    _inErrorState = true;
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    return;
                default:
                    var rowCount = 1 + ((action >> 4) & 3);
                    for (var r = 0; r < rowCount; r++)
                    {
                        EmitRowLocked(info.UseRich, info.UseBinary, rowNum: r, nullMask: (byte)(action + r));
                    }

                    Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString(
                        string.Create(CultureInfo.InvariantCulture, $"SELECT {rowCount}"))));
                    return;
            }
        }

        private void HandleCloseLocked(ReadOnlySpan<byte> payload)
        {
            if (payload.Length >= 2)
            {
                var kind = payload[0];
                var name = ReadCString(payload[1..], out _);
                if (kind == (byte)'S') _statements.Remove(name);
                else _portals.Remove(name);
            }

            Enqueue(s_closeComplete);
        }

        private void EmitRowDescLocked(bool useRich, bool useBin)
        {
            if (useRich)
            {
                Enqueue(useBin ? s_rowDescRichBin : s_rowDescRichText);
            }
            else
            {
                Enqueue(useBin ? s_rowDescSimpleBin : s_rowDescSimpleText);
            }
        }

        private void EmitRowLocked(bool useRich, bool useBin, int rowNum, byte nullMask)
        {
            if (!useRich)
            {
                if (useBin)
                {
                    var raw = (nullMask & 1) != 0 ? null : new byte[] { 0x01, 0x02, (byte)rowNum, 0xFF };
                    Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(FuzzHelpers.Int32BE(rowNum + 1), raw)));
                }
                else
                {
                    var text = (nullMask & 1) != 0 ? null : Encoding.UTF8.GetBytes(rowNum == 0 ? "hello-é-中" : "");
                    Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(Encoding.UTF8.GetBytes((rowNum + 1).ToString(CultureInfo.InvariantCulture)), text)));
                }

                return;
            }

            if (useBin)
            {
                var guidBytes = Guid.Parse("12345678-1234-5678-9012-123456789abc").ToByteArray(bigEndian: true);
                var numBytes = FuzzHelpers.Join(
                    FuzzHelpers.Int16BE(2), FuzzHelpers.Int16BE(0), FuzzHelpers.Int16BE(0), FuzzHelpers.Int16BE(2),
                    FuzzHelpers.Int16BE(12), FuzzHelpers.Int16BE(3400));
                byte[]?[] fields =
                [
                    (nullMask & 1) != 0 ? null : new byte[] { (byte)(rowNum & 1) },
                    (nullMask & 2) != 0 ? null : FuzzHelpers.Int16BE((short)(65 + (rowNum % 20))),
                    FuzzHelpers.Int32BE(100 + rowNum),
                    FuzzHelpers.Int64BE(1_000_000L + rowNum),
                    FuzzHelpers.Int32BE(BitConverter.SingleToInt32Bits(1.5f)),
                    FuzzHelpers.Int64BE(BitConverter.DoubleToInt64Bits(2.75)),
                    numBytes,
                    (nullMask & 4) != 0 ? null : Encoding.UTF8.GetBytes(rowNum % 2 == 0 ? "A" : "café-Ω-123456"),
                    (nullMask & 8) != 0 ? null : (rowNum % 2 == 0 ? Array.Empty<byte>() : [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]),
                    guidBytes,
                    FuzzHelpers.Int64BE(1_000_000_000L),
                    FuzzHelpers.Int64BE(1_000_000_000L),
                    FuzzHelpers.Int32BE(9500),
                    FuzzHelpers.Int64BE(36_000_000_000L),
                ];
                Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(fields)));
            }
            else
            {
                byte[]?[] fields =
                [
                    (nullMask & 1) != 0 ? null : Encoding.UTF8.GetBytes((rowNum & 1) == 0 ? "t" : "f"),
                    (nullMask & 2) != 0 ? null : Encoding.UTF8.GetBytes((65 + (rowNum % 20)).ToString(CultureInfo.InvariantCulture)),
                    Encoding.UTF8.GetBytes((100 + rowNum).ToString(CultureInfo.InvariantCulture)),
                    Encoding.UTF8.GetBytes((1_000_000L + rowNum).ToString(CultureInfo.InvariantCulture)),
                    Encoding.UTF8.GetBytes("1.5"),
                    Encoding.UTF8.GetBytes("2.75"),
                    Encoding.UTF8.GetBytes("12.34"),
                    (nullMask & 4) != 0 ? null : Encoding.UTF8.GetBytes(rowNum % 2 == 0 ? "A" : "café-Ω-123456"),
                    (nullMask & 8) != 0 ? null : Encoding.UTF8.GetBytes(rowNum % 2 == 0 ? "\\x" : "\\xdeadbeef0102"),
                    Encoding.UTF8.GetBytes("12345678-1234-5678-9012-123456789abc"),
                    Encoding.UTF8.GetBytes("2026-06-15 12:34:56"),
                    Encoding.UTF8.GetBytes("2026-06-15 12:34:56+00"),
                    Encoding.UTF8.GetBytes("2026-06-15"),
                    Encoding.UTF8.GetBytes("12:34:56"),
                ];
                Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(fields)));
            }
        }

        private static byte[] BuildRichRowDesc(bool binary)
        {
            var fmt = (short)(binary ? 1 : 0);
            return FuzzHelpers.Frame(
                (byte)'T',
                FuzzHelpers.Join(
                    FuzzHelpers.Int16BE(14),
                    FuzzHelpers.ColumnDesc("c_bool", 16, 1, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_i2", 21, 2, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_i4", 23, 4, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_i8", 20, 8, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_f4", 700, 4, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_f8", 701, 8, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_num", 1700, -1, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_txt", 25, -1, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_bin", 17, -1, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_uuid", 2950, 16, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_ts", 1114, 8, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_tstz", 1184, 8, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_date", 1082, 4, -1, fmt),
                    FuzzHelpers.ColumnDesc("c_time", 1083, 8, -1, fmt)));
        }

        private static bool IsDmlOrDdl(string sql)
        {
            var kw = PgSqlText.GetLeadingKeyword(sql);
            return kw.Equals("UPDATE", StringComparison.OrdinalIgnoreCase) ||
                   kw.Equals("INSERT", StringComparison.OrdinalIgnoreCase) ||
                   kw.Equals("DELETE", StringComparison.OrdinalIgnoreCase) ||
                   kw.Equals("MERGE", StringComparison.OrdinalIgnoreCase) ||
                   kw.Equals("CREATE", StringComparison.OrdinalIgnoreCase) ||
                   kw.Equals("SET", StringComparison.OrdinalIgnoreCase) ||
                   kw.Equals("DO", StringComparison.OrdinalIgnoreCase);
        }

        private void EnqueueReadyForQuery() =>
            Enqueue(_txStatus switch
            {
                (byte)'T' => s_readyTx,
                (byte)'E' => s_readyFailedTx,
                _ => s_readyIdle,
            });

        private void EnqueueTextIntRow(int value)
        {
            var utf8 = Encoding.UTF8.GetBytes(value.ToString(CultureInfo.InvariantCulture));
            Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(utf8)));
        }

        private void Enqueue(ReadOnlySpan<byte> bytes)
        {
            if (_outReadPos > 0 && _outBuf.Length - _outWritePos < bytes.Length)
            {
                var remaining = _outWritePos - _outReadPos;
                _outBuf.AsSpan(_outReadPos, remaining).CopyTo(_outBuf);
                _outReadPos = 0;
                _outWritePos = remaining;
            }

            if (_outBuf.Length - _outWritePos < bytes.Length)
            {
                Array.Resize(ref _outBuf, Math.Max(_outBuf.Length * 2, _outWritePos + bytes.Length));
            }

            bytes.CopyTo(_outBuf.AsSpan(_outWritePos));
            _outWritePos += bytes.Length;
        }

        private int GetNextChunkSize(int available) =>
            _chunkMode switch
            {
                0 => available,
                1 => 1,
                2 => 2,
                3 => 3,
                4 => 5,
                5 => 13,
                6 => NextPrngChunk(available),
                _ => Math.Min(available, 64),
            };

        private int NextPrngChunk(int available)
        {
            var x = _prng;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            _prng = x;
            return Math.Min(available, (int)(x % 29u) + 1);
        }

        private static string ReadCString(ReadOnlySpan<byte> span, out int nextOffset)
        {
            var nul = span.IndexOf((byte)0);
            if (nul < 0)
            {
                nextOffset = span.Length;
                return Encoding.UTF8.GetString(span);
            }

            nextOffset = nul + 1;
            return Encoding.UTF8.GetString(span[..nul]);
        }

        private static bool TryExtractProbe(string sql, out int value)
        {
            if (sql.StartsWith(ProbePrefix, StringComparison.Ordinal))
            {
                var end = sql.IndexOf("*/", ProbePrefix.Length, StringComparison.Ordinal);
                if (end > ProbePrefix.Length &&
                    int.TryParse(
                        sql.AsSpan(ProbePrefix.Length, end - ProbePrefix.Length),
                        NumberStyles.Integer,
                        CultureInfo.InvariantCulture,
                        out value))
                {
                    return true;
                }
            }

            value = 0;
            return false;
        }
    }
}
