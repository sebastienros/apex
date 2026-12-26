using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Linq.Expressions;
using System.Net.Sockets;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Text;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class StatefulPoolTarget
{
    private const string SentinelPrefix = "SELECT /*SENTINEL*/ ";

    private static readonly int[] s_chunkSizes = [1, 3, 7, 17, 64, 256, 1024, int.MaxValue];
    private static readonly int[] s_clientPacketSizes = [512, 1024, 4096, 8000];
    private static readonly int[] s_serverPacketSizes = [16, 64, 512, 4096];

    private static readonly Func<Stream, TdsEncryptionLevel, int, bool, CancellationToken, ValueTask<TdsPreLoginResponse>> s_exchangePreLogin =
        typeof(MsSqlConnection)
            .GetMethod("ExchangePreLoginAsync", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<Stream, TdsEncryptionLevel, int, bool, CancellationToken, ValueTask<TdsPreLoginResponse>>>();

    private static readonly Func<MsSqlConnectOptions, Socket, Stream, bool, Version?, TdsFedAuthLogin?, MsSqlConnection> s_createConnection =
        BuildConnectionFactory();

    private static readonly Func<MsSqlConnection, CancellationToken, ValueTask<MsSqlRoutingInfo?>> s_initializeConnection =
        typeof(MsSqlConnection)
            .GetMethod("InitializeAsync", BindingFlags.Instance | BindingFlags.NonPublic)!
            .CreateDelegate<Func<MsSqlConnection, CancellationToken, ValueTask<MsSqlRoutingInfo?>>>();

    private static readonly Action<MsSqlPool, SqlConnectionPool<MsSqlConnection>> s_setPoolField =
        BuildFieldSetter<MsSqlPool, SqlConnectionPool<MsSqlConnection>>("_pool")!;

    private static Func<MsSqlConnectOptions, Socket, Stream, bool, Version?, TdsFedAuthLogin?, MsSqlConnection> BuildConnectionFactory()
    {
        var ctor = typeof(MsSqlConnection).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic,
            binder: null,
            types:
            [
                typeof(MsSqlConnectOptions),
                typeof(Socket),
                typeof(Stream),
                typeof(bool),
                typeof(Version),
                typeof(TdsFedAuthLogin?),
            ],
            modifiers: null)!;

        var p0 = Expression.Parameter(typeof(MsSqlConnectOptions), "options");
        var p1 = Expression.Parameter(typeof(Socket), "socket");
        var p2 = Expression.Parameter(typeof(Stream), "stream");
        var p3 = Expression.Parameter(typeof(bool), "secure");
        var p4 = Expression.Parameter(typeof(Version), "preLoginVersion");
        var p5 = Expression.Parameter(typeof(TdsFedAuthLogin?), "fedAuth");

        var body = Expression.New(ctor, p0, p1, p2, p3, p4, p5);
        return Expression
            .Lambda<Func<MsSqlConnectOptions, Socket, Stream, bool, Version?, TdsFedAuthLogin?, MsSqlConnection>>(
                body, p0, p1, p2, p3, p4, p5)
            .Compile();
    }

    private static Action<TTarget, TValue>? BuildFieldSetter<TTarget, TValue>(string fieldName)
    {
        var field = typeof(TTarget).GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic);
        if (field is null || field.FieldType != typeof(TValue))
        {
            return null;
        }

        var dm = new DynamicMethod(
            $"Set_{typeof(TTarget).Name}_{fieldName}",
            typeof(void),
            [typeof(TTarget), typeof(TValue)],
            typeof(TTarget),
            skipVisibility: true);
        var il = dm.GetILGenerator();
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Ldarg_1);
        il.Emit(OpCodes.Stfld, field);
        il.Emit(OpCodes.Ret);
        return dm.CreateDelegate<Action<TTarget, TValue>>();
    }

    private static MsSqlPool WrapPool(SqlConnectionPool<MsSqlConnection> innerPool)
    {
        var wrapper = (MsSqlPool)RuntimeHelpers.GetUninitializedObject(typeof(MsSqlPool));
        s_setPoolField(wrapper, innerPool);
        return wrapper;
    }

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 4)
        {
            return;
        }

        FakeConnectedSocket.EnsureVerified();

        var header = data[0];
        var chunkSize = s_chunkSizes[header & 0x07];
        var clientPacketSize = s_clientPacketSizes[(header >> 3) & 0x03];
        var serverPacketSize = s_serverPacketSizes[(header >> 5) & 0x03];
        var cursor = new FuzzCursor(data[1..]);

        var opCount = 4 + (cursor.NextByte() % 9); // 4..12 operations

        var options = new MsSqlConnectOptions
        {
            Host = "fuzz-pool-host",
            Port = 1433,
            Username = "sa",
            Password = "fuzz-password",
            Database = "master",
            EncryptionMode = MsSqlEncryptionMode.Disable,
            ConnectTimeout = TimeSpan.Zero,
            PacketSize = clientPacketSize,
            StringCacheCapacity = 16,
            StringCacheMaximumByteLength = 64,
        };

        var poolOptions = new SqlPoolOptions
        {
            MaximumSize = 2,
            IdleTimeout = Timeout.InfiniteTimeSpan,
            MaximumLifetime = Timeout.InfiniteTimeSpan,
            CleanerPeriod = Timeout.InfiniteTimeSpan,
            AcquisitionTimeout = Timeout.InfiniteTimeSpan,
        };

        var controller = new ServerScriptController(chunkSize, serverPacketSize, clientPacketSize);
        var innerPool = new SqlConnectionPool<MsSqlConnection>(
            poolOptions,
            ct => OpenScriptedConnectionAsync(controller, options, ct),
            static connection => connection.IsReadyForPool);
        var pool = WrapPool(innerPool);

        // Mix initial nonce from fuzz bytes so every run & step has a distinct sentinel value.
        var nonce = 0x1000_0000 + ((data[0] << 16) | (data[1] << 8) | data[2]);

        try
        {
            for (var step = 0; step < opCount; step++)
            {
                var opByte = cursor.NextByte();
                var respProfile = cursor.NextByte();
                var argByte = cursor.NextByte();

                ExecuteStep(pool, innerPool, controller, opByte, respProfile, argByte);

                // Protocol-sync & pool-poisoning sentinel probe after every step.
                controller.ClearQueuedScripts();
                nonce++;
                RunSentinelProbe(pool, nonce, step);
            }
        }
        finally
        {
            var disposeTask = pool.DisposeAsync().AsTask();
            if (!disposeTask.Wait(TimeSpan.FromSeconds(3)))
            {
                throw new TimeoutException("MsSqlPool.DisposeAsync() hung during stateful-pool fuzzing.");
            }
        }

        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"Pool hygiene violation: pool.Size was {pool.Size} after DisposeAsync() (expected 0).");
        }

        controller.VerifyAllStreamsDisposed();
    }

    private static async ValueTask<MsSqlConnection> OpenScriptedConnectionAsync(
        ServerScriptController controller,
        MsSqlConnectOptions options,
        CancellationToken cancellationToken)
    {
        var stream = controller.CreateStream();
        try
        {
            var preLogin = await s_exchangePreLogin(
                stream,
                TdsEncryptionLevel.NotSupported,
                options.PacketSize,
                false,
                cancellationToken).ConfigureAwait(false);

            var socket = FakeConnectedSocket.Create();
            var conn = s_createConnection(options, socket, stream, true, preLogin.ServerVersion, null);
            conn.InfoMessage += static _ => { };
            try
            {
                var routing = await s_initializeConnection(conn, cancellationToken).ConfigureAwait(false);
                if (routing is not null)
                {
                    throw new InvalidOperationException("Unexpected routing redirect in scripted handshake.");
                }

                return conn;
            }
            catch
            {
                await conn.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static void RunSentinelProbe(MsSqlPool pool, int nonce, int step)
    {
        var sql = string.Create(CultureInfo.InvariantCulture, $"{SentinelPrefix}{nonce}");
        SqlRowSet rows;
        try
        {
            rows = pool.QueryAsync(sql, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"SENTINEL FAILURE at step {step} (nonce={nonce}): pool probe threw {ex.GetType().Name}: {ex.Message}",
                ex);
        }

        if (rows.Count != 1 || rows.Columns.Count != 1 || rows.Next is not null)
        {
            throw new InvalidOperationException(
                $"SENTINEL FAILURE at step {step} (nonce={nonce}): unexpected shape count={rows.Count}, cols={rows.Columns.Count}, hasNext={rows.Next is not null}.");
        }

        if (rows[0].IsNull(0))
        {
            throw new InvalidOperationException(
                $"SENTINEL FAILURE at step {step} (nonce={nonce}): sentinel column was NULL.");
        }

        var actual = rows[0].GetInt32(0);
        if (actual != nonce)
        {
            throw new InvalidOperationException(
                $"SENTINEL DESYNC at step {step}: expected nonce {nonce}, got {actual}.");
        }
    }

    private static void ExecuteStep(
        MsSqlPool pool,
        SqlConnectionPool<MsSqlConnection> innerPool,
        ServerScriptController controller,
        byte opByte,
        byte respProfile,
        byte argByte)
    {
        switch (opByte % 12)
        {
            case 0:
                RunBatchQuery(pool, controller, respProfile, argByte);
                break;
            case 1:
                RunRpcQuery(pool, controller, respProfile, argByte);
                break;
            case 2:
                RunExecuteNonQuery(pool, controller, respProfile, argByte);
                break;
            case 3:
                RunRowReaderEarlyDispose(pool, controller, respProfile, argByte);
                break;
            case 4:
                RunResultReaderEarlyDispose(pool, controller, respProfile, argByte);
                break;
            case 5:
                RunStreamEarlyBreak(pool, controller, respProfile, argByte);
                break;
            case 6:
                RunPreparedStatementLifecycle(pool, controller, respProfile, argByte);
                break;
            case 7:
                RunTransactionLifecycle(pool, controller, respProfile, argByte);
                break;
            case 8:
                RunCancellationAndAttention(pool, controller, respProfile, argByte);
                break;
            case 9:
                RunDualSlotPoolContention(pool, controller, respProfile, argByte);
                break;
            case 10:
                RunCommandGateContention(pool, controller, respProfile, argByte);
                break;
            default:
                RunDeferredLeaseAndClean(pool, innerPool, controller, respProfile, argByte);
                break;
        }
    }

    private static void RunBatchQuery(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        controller.EnqueueResponse(respProfile, argByte);
        try
        {
            var rows = pool.QueryAsync("SELECT id, val FROM t", CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            ConsumeRowSet(rows);
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
    }

    private static void RunRpcQuery(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        controller.EnqueueResponse(respProfile, argByte);
        var parameters = BuildParameters(argByte);
        try
        {
            var rows = pool.QueryAsync("SELECT @P1, @P2", parameters, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            ConsumeRowSet(rows);
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
    }

    private static void RunExecuteNonQuery(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        controller.EnqueueResponse(respProfile, argByte);
        try
        {
            if ((argByte & 1) == 0)
            {
                _ = pool.ExecuteAsync("UPDATE t SET v = 1", CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
            }
            else
            {
                _ = pool.ExecuteAsync("UPDATE t SET v = @P1 WHERE id = @P2", BuildParameters(argByte), CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
            }
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
    }

    private static void RunRowReaderEarlyDispose(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        // Optionally test attention fault modes when high bit is set and profile is a multi-row response
        byte attentionFault = (argByte & 0xC0) == 0xC0 ? (byte)(((argByte >> 4) & 0x03) % 3) : (byte)0;
        controller.EnqueueResponse(respProfile, argByte, attentionFault);
        var maxRows = argByte & 0x07; // 0..6 = early stop, 7 = read all
        var readAll = maxRows == 7;

        ISqlRowReader? reader = null;
        try
        {
            reader = (argByte & 0x08) == 0
                ? pool.ExecuteReaderAsync("SELECT id, val FROM t", default, CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult()
                : pool.ExecuteReaderAsync("SELECT @P1, @P2", BuildParameters(argByte), CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();

            var count = 0;
            while ((readAll || count < maxRows) &&
                   count < 64 &&
                   reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
            {
                ReadCurrentRowCells(reader);
                count++;
            }
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
        finally
        {
            DisposeSafely(reader);
        }
    }

    private static void RunResultReaderEarlyDispose(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        controller.EnqueueResponse(respProfile, argByte);
        var maxResults = 1 + (argByte & 0x03);
        var maxRows = (argByte >> 2) & 0x03; // 0..2 = early, 3 = all
        var readAllRows = maxRows == 3;

        ISqlRowReader? reader = null;
        try
        {
            reader = ((ISqlResultReaderConnection)pool).ExecuteResultReaderAsync(
                "SELECT 1; SELECT 2",
                default,
                CancellationToken.None).AsTask().GetAwaiter().GetResult();
            var boundary = (ISqlResultBoundaryReader)reader;
            var resultsSeen = 0;
            do
            {
                if (boundary.InitializeAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
                {
                    var rowsRead = 0;
                    do
                    {
                        ReadCurrentRowCells(reader);
                        rowsRead++;
                    }
                    while ((readAllRows || rowsRead < maxRows) &&
                           rowsRead < 32 &&
                           reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult());
                }

                resultsSeen++;
            }
            while (resultsSeen < maxResults &&
                   boundary.NextResultAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult());

            _ = ((ISqlRecordsAffectedReader)reader).RecordsAffected;
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
        finally
        {
            DisposeSafely(reader);
        }
    }

    private static void RunStreamEarlyBreak(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        controller.EnqueueResponse(respProfile, argByte);
        var fetchSize = 1 + (argByte & 0x03);
        var maxTake = (argByte >> 2) & 0x07; // 0..6 = early break, 7 = full drain
        var readAll = maxTake == 7;

        IAsyncEnumerator<SqlRow>? enumerator = null;
        try
        {
            enumerator = pool.StreamAsync("SELECT id, val FROM t", default, fetchSize, CancellationToken.None)
                .GetAsyncEnumerator(CancellationToken.None);
            var taken = 0;
            while ((readAll || taken < maxTake) &&
                   taken < 64 &&
                   enumerator.MoveNextAsync().AsTask().GetAwaiter().GetResult())
            {
                var row = enumerator.Current;
                for (var c = 0; c < Math.Min(row.Count, 8); c++)
                {
                    _ = row.IsNull(c);
                }

                taken++;
            }
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
        finally
        {
            DisposeSafely(enumerator);
        }
    }

    private static void RunPreparedStatementLifecycle(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        var secondProfile = (byte)((respProfile + (argByte & 0x07)) & 0x0F);
        var omitPrepHandle = (argByte & 0x80) != 0 && (argByte & 0x40) != 0;
        var skipExec = (argByte & 0x80) != 0 && (argByte & 0x40) == 0;

        ISqlConnection? lease = null;
        ISqlPreparedStatement? stmt = null;
        try
        {
            lease = pool.GetConnectionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            stmt = lease.PrepareAsync("SELECT @P1, @P2", CancellationToken.None).AsTask().GetAwaiter().GetResult();

            if (!skipExec)
            {
                var p1 = BuildParameters(argByte);
                controller.EnqueueResponse(respProfile, argByte, omitPrepHandle: omitPrepHandle);

                // First execution: triggers sp_prepexec
                switch (argByte & 0x03)
                {
                    case 0:
                        ConsumeRowSet(stmt.QueryAsync(p1, CancellationToken.None).AsTask().GetAwaiter().GetResult());
                        break;
                    case 1:
                        _ = stmt.ExecuteAsync(p1, CancellationToken.None).AsTask().GetAwaiter().GetResult();
                        break;
                    case 2:
                        ISqlRowReader? r = null;
                        try
                        {
                            r = stmt.ExecuteReaderAsync(p1, CancellationToken.None).AsTask().GetAwaiter().GetResult();
                            var limit = (argByte >> 2) & 0x03;
                            var n = 0;
                            while (n < limit && r.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
                            {
                                ReadCurrentRowCells(r);
                                n++;
                            }
                        }
                        finally
                        {
                            DisposeSafely(r);
                        }

                        break;
                    default:
                        controller.EnqueueResponse(secondProfile, argByte);
                        _ = stmt.ExecuteBatchAsync([p1, p1], CancellationToken.None).AsTask().GetAwaiter().GetResult();
                        break;
                }

                // Second execution: triggers sp_execute (or sp_executesql fallback on mismatched types)
                var mismatchType = (argByte & 0x10) != 0;
                var p2 = mismatchType
                    ? SqlParameters.Create("fallback-type", 123.45m)
                    : p1;
                controller.EnqueueResponse(secondProfile, (byte)(argByte ^ 0x55));
                ConsumeRowSet(stmt.QueryAsync(p2, CancellationToken.None).AsTask().GetAwaiter().GetResult());
            }
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
        finally
        {
            // Optionally dispose lease BEFORE stmt to exercise Lease child reference counting
            if ((argByte & 0x20) != 0)
            {
                DisposeSafely(lease);
                DisposeSafely(stmt);
            }
            else
            {
                DisposeSafely(stmt);
                DisposeSafely(lease);
            }
        }
    }

    private static void RunTransactionLifecycle(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        var beginFault = (argByte & 0xE0) == 0xE0 ? (byte)(1 + ((argByte >> 3) & 0x03) % 3) : (byte)0;
        var completionMode = argByte & 0x03;

        ISqlConnection? lease = null;
        ISqlTransaction? tx = null;
        try
        {
            lease = pool.GetConnectionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            controller.SetNextBeginTxFault(beginFault);
            tx = lease.BeginTransactionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();

            // Execute 1..2 operations inside transaction
            controller.EnqueueResponse(respProfile, argByte);
            try
            {
                if ((argByte & 0x04) == 0)
                {
                    ConsumeRowSet(lease.QueryAsync("SELECT 1", CancellationToken.None)
                        .AsTask().GetAwaiter().GetResult());
                }
                else
                {
                    ISqlRowReader? reader = null;
                    try
                    {
                        reader = lease.ExecuteReaderAsync("SELECT 1", default, CancellationToken.None)
                            .AsTask().GetAwaiter().GetResult();
                        if (reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
                        {
                            ReadCurrentRowCells(reader);
                        }
                    }
                    finally
                    {
                        DisposeSafely(reader);
                    }
                }
            }
            catch (Exception ex) when (IsExpectedCommandError(ex))
            {
            }

            switch (completionMode)
            {
                case 0:
                    tx.CommitAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
                    break;
                case 1:
                    tx.RollbackAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
                    break;
                case 2:
                    // Uncommitted dispose -> auto-rollback!
                    break;
                default:
                    // Dispose lease while transaction is still open -> Lease defers pool return until tx completes!
                    DisposeSafely(lease);
                    lease = null;
                    tx.DisposeAsync().AsTask().GetAwaiter().GetResult();
                    tx = null;
                    break;
            }
        }
        catch (Exception ex) when (IsExpectedCommandError(ex) || ex is InvalidOperationException)
        {
        }
        finally
        {
            DisposeSafely(tx);
            DisposeSafely(lease);
        }
    }

    private static void RunCancellationAndAttention(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        switch (argByte & 0x03)
        {
            case 0:
                // Pre-canceled token on QueryAsync / ExecuteAsync / ExecuteReaderAsync
                using (var cts = new CancellationTokenSource())
                {
                    cts.Cancel();
                    try
                    {
                        if ((argByte & 0x04) == 0)
                        {
                            _ = pool.QueryAsync("SELECT 1", cts.Token).AsTask().GetAwaiter().GetResult();
                        }
                        else if ((argByte & 0x08) == 0)
                        {
                            _ = pool.ExecuteAsync("UPDATE t SET v = 1", cts.Token).AsTask().GetAwaiter().GetResult();
                        }
                        else
                        {
                            ISqlRowReader? r = null;
                            try
                            {
                                r = pool.ExecuteReaderAsync("SELECT 1", default, cts.Token)
                                    .AsTask().GetAwaiter().GetResult();
                            }
                            finally
                            {
                                DisposeSafely(r);
                            }
                        }
                    }
                    catch (Exception ex) when (IsExpectedCommandError(ex))
                    {
                    }
                }

                break;

            case 1:
                // Mid-read CancellationToken firing inside Stream.Read() -> sends TDS Attention!
                using (var cts = new CancellationTokenSource())
                {
                    var triggerAfterReads = 1 + ((argByte >> 2) & 0x07);
                    controller.EnqueueResponse(respProfile, argByte);
                    controller.ArmMidReadCancel(cts, triggerAfterReads);
                    try
                    {
                        if ((argByte & 0x20) == 0)
                        {
                            ConsumeRowSet(pool.QueryAsync("SELECT id, val FROM t", cts.Token)
                                .AsTask().GetAwaiter().GetResult());
                        }
                        else
                        {
                            _ = pool.ExecuteAsync("UPDATE t SET v = 1", cts.Token)
                                .AsTask().GetAwaiter().GetResult();
                        }
                    }
                    catch (Exception ex) when (IsExpectedCommandError(ex))
                    {
                    }
                    finally
                    {
                        controller.ClearMidReadCancel();
                    }
                }

                break;

            case 2:
                // ExecuteReaderAsync -> read 1 row -> cancel on next ReadAsync(canceledToken)
                controller.EnqueueResponse(respProfile, argByte);
                ISqlRowReader? reader = null;
                try
                {
                    reader = pool.ExecuteReaderAsync("SELECT id, val FROM t", default, CancellationToken.None)
                        .AsTask().GetAwaiter().GetResult();
                    if (reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
                    {
                        ReadCurrentRowCells(reader);
                    }

                    using var cts = new CancellationTokenSource();
                    cts.Cancel();
                    _ = reader.ReadAsync(cts.Token).AsTask().GetAwaiter().GetResult();
                }
                catch (Exception ex) when (IsExpectedCommandError(ex))
                {
                }
                finally
                {
                    DisposeSafely(reader);
                }

                break;

            default:
                // StreamAsync with mid-read cancel!
                using (var cts = new CancellationTokenSource())
                {
                    var triggerAfterReads = 1 + ((argByte >> 2) & 0x07);
                    controller.EnqueueResponse(respProfile, argByte);
                    controller.ArmMidReadCancel(cts, triggerAfterReads);
                    IAsyncEnumerator<SqlRow>? enumerator = null;
                    try
                    {
                        enumerator = pool.StreamAsync("SELECT id, val FROM t", default, 2, cts.Token)
                            .GetAsyncEnumerator(cts.Token);
                        var count = 0;
                        while (count++ < 32 && enumerator.MoveNextAsync().AsTask().GetAwaiter().GetResult())
                        {
                            _ = enumerator.Current.Count;
                        }
                    }
                    catch (Exception ex) when (IsExpectedCommandError(ex))
                    {
                    }
                    finally
                    {
                        controller.ClearMidReadCancel();
                        DisposeSafely(enumerator);
                    }
                }

                break;
        }
    }

    private static void RunDualSlotPoolContention(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        var profile2 = (byte)((respProfile + 1) & 0x0F);
        var profile3 = (byte)((respProfile + 2) & 0x0F);

        ISqlConnection? lease1 = null;
        ISqlConnection? lease2 = null;
        Task<SqlRowSet>? pendingWaiter = null;
        Task<ISqlConnection>? canceledWaiter = null;
        using var cancelCts = new CancellationTokenSource();

        try
        {
            lease1 = pool.GetConnectionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            lease2 = pool.GetConnectionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();

            // Both slots (MaxSize = 2) are now occupied!
            // Enqueue a waiter that we immediately cancel (tests PoolWaiter cancellation),
            // and a waiter that will receive lease1's slot on release (tests PoolWaiter handoff).
            canceledWaiter = pool.GetConnectionAsync(cancelCts.Token).AsTask();
            cancelCts.Cancel();

            controller.EnqueueResponse(respProfile, argByte);
            try
            {
                ConsumeRowSet(lease1.QueryAsync("SELECT 1", CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult());
            }
            catch (Exception ex) when (IsExpectedCommandError(ex))
            {
            }

            controller.EnqueueResponse(profile2, argByte);
            try
            {
                ConsumeRowSet(lease2.QueryAsync("SELECT 2", CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult());
            }
            catch (Exception ex) when (IsExpectedCommandError(ex))
            {
            }

            controller.EnqueueResponse(profile3, argByte);
            pendingWaiter = pool.QueryAsync("SELECT 3", CancellationToken.None).AsTask();

            // Returning lease1 hands off the slot/connection directly to pendingWaiter!
            DisposeSafely(lease1);
            lease1 = null;

            if (!pendingWaiter.Wait(TimeSpan.FromSeconds(3)))
            {
                throw new TimeoutException("Queued pool waiter hung after lease release.");
            }

            try
            {
                ConsumeRowSet(pendingWaiter.GetAwaiter().GetResult());
            }
            catch (Exception ex) when (IsExpectedCommandError(ex))
            {
            }

            pendingWaiter = null;
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
        finally
        {
            DisposeSafely(lease1);
            DisposeSafely(lease2);

            if (canceledWaiter is not null)
            {
                try
                {
                    if (canceledWaiter.Wait(TimeSpan.FromSeconds(3)))
                    {
                        DisposeSafely(canceledWaiter.GetAwaiter().GetResult());
                    }
                }
                catch (Exception ex) when (IsExpectedCommandError(ex))
                {
                }
            }

            if (pendingWaiter is not null)
            {
                try
                {
                    _ = pendingWaiter.Wait(TimeSpan.FromSeconds(3));
                }
                catch (Exception ex) when (IsExpectedCommandError(ex))
                {
                }
            }
        }
    }

    private static void RunCommandGateContention(
        MsSqlPool pool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        var secondProfile = (byte)((respProfile + 3) & 0x0F);

        ISqlConnection? lease = null;
        ISqlRowReader? reader = null;
        Task<SqlRowSet>? queuedQuery = null;
        Task<SqlCommandResult>? canceledQueued = null;
        using var cancelCts = new CancellationTokenSource();

        try
        {
            lease = pool.GetConnectionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();

            // Hold MsSqlCommandGate via an open reader
            controller.EnqueueResponse(respProfile, argByte);
            reader = lease.ExecuteReaderAsync("SELECT id, val FROM t", default, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();

            if ((argByte & 1) == 0 &&
                reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
            {
                ReadCurrentRowCells(reader);
            }

            // Queue a canceled waiter + an active waiter on MsSqlCommandGate!
            canceledQueued = lease.ExecuteAsync("UPDATE t SET v = 0", cancelCts.Token).AsTask();
            cancelCts.Cancel();

            controller.EnqueueResponse(secondProfile, argByte);
            queuedQuery = lease.QueryAsync("SELECT 2", CancellationToken.None).AsTask();

            // Disposing reader releases MsSqlCommandGate -> grants queuedQuery (or faults it if broken)
            DisposeSafely(reader);
            reader = null;

            if (!queuedQuery.Wait(TimeSpan.FromSeconds(3)))
            {
                throw new TimeoutException("MsSqlCommandGate waiter hung after reader disposal.");
            }

            try
            {
                ConsumeRowSet(queuedQuery.GetAwaiter().GetResult());
            }
            catch (Exception ex) when (IsExpectedCommandError(ex))
            {
            }

            queuedQuery = null;
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
        finally
        {
            DisposeSafely(reader);
            if (canceledQueued is not null)
            {
                try
                {
                    _ = canceledQueued.Wait(TimeSpan.FromSeconds(3));
                }
                catch (Exception ex) when (IsExpectedCommandError(ex))
                {
                }
            }

            if (queuedQuery is not null)
            {
                try
                {
                    _ = queuedQuery.Wait(TimeSpan.FromSeconds(3));
                }
                catch (Exception ex) when (IsExpectedCommandError(ex))
                {
                }
            }

            DisposeSafely(lease);
        }
    }

    private static void RunDeferredLeaseAndClean(
        MsSqlPool pool,
        SqlConnectionPool<MsSqlConnection> innerPool,
        ServerScriptController controller,
        byte respProfile,
        byte argByte)
    {
        ISqlConnection? lease = null;
        ISqlRowReader? reader = null;
        try
        {
            lease = pool.GetConnectionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            controller.EnqueueResponse(respProfile, argByte);
            reader = lease.ExecuteReaderAsync("SELECT id, val FROM t", default, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();
            if ((argByte & 1) == 0 &&
                reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult())
            {
                ReadCurrentRowCells(reader);
            }

            // Dispose lease BEFORE reader -> Lease must defer returning connection until reader is disposed!
            DisposeSafely(lease);
            lease = null;

            DisposeSafely(reader);
            reader = null;

            innerPool.CleanAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
        finally
        {
            DisposeSafely(reader);
            DisposeSafely(lease);
        }
    }

    private static SqlParameters BuildParameters(byte argByte) =>
        (argByte & 0x07) switch
        {
            0 => SqlParameters.Create(42, "hello"),
            1 => SqlParameters.Create(SqlValue.Null, -7L),
            2 => SqlParameters.Create(123.45m, true),
            3 => SqlParameters.Create(new byte[] { 1, 2, 3, 4 }, Guid.Empty),
            4 => SqlParameters.Create(new DateOnly(2026, 12, 26), new TimeOnly(12, 30, 0)),
            5 => SqlParameters.Create(new DateTime(2026, 12, 26, 1, 2, 3, DateTimeKind.Unspecified), DateTimeOffset.UnixEpoch),
            6 => SqlParameters.Create(1.5f, -2.25d),
            _ => SqlParameters.Create((short)-12, (byte)200),
        };

    private static void ConsumeRowSet(SqlRowSet rows)
    {
        var current = rows;
        var rsLimit = 0;
        while (current is not null && rsLimit++ < 8)
        {
            var rowLimit = Math.Min(current.Count, 32);
            for (var r = 0; r < rowLimit; r++)
            {
                var row = current[r];
                var colLimit = Math.Min(row.Count, 16);
                for (var c = 0; c < colLimit; c++)
                {
                    if (!row.IsNull(c))
                    {
                        _ = row.Get<object>(c);
                    }
                }
            }

            current = current.Next;
        }
    }

    private static void ReadCurrentRowCells(ISqlRowReader reader)
    {
        var cols = Math.Min(reader.FieldCount, 16);
        for (var i = 0; i < cols; i++)
        {
            if (reader.IsNull(i))
            {
                continue;
            }

            switch ((byte)reader.Columns[i].TypeId)
            {
                case TdsDataType.Int4:
                    _ = reader.GetInt32(i);
                    break;
                case TdsDataType.NVarChar:
                    _ = reader.GetString(i);
                    break;
                case TdsDataType.BigVarBinary:
                    _ = reader.GetBytes(i);
                    break;
                case TdsDataType.Bit:
                case TdsDataType.BitN:
                    _ = reader.GetBoolean(i);
                    break;
                default:
                    _ = reader.Get<object>(i);
                    break;
            }
        }
    }

    private static void DisposeSafely(IAsyncDisposable? disposable)
    {
        if (disposable is null)
        {
            return;
        }

        try
        {
            disposable.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
        catch (Exception ex) when (IsExpectedCommandError(ex))
        {
        }
    }

    private static bool IsExpectedCommandError(Exception ex)
    {
        if (ex is AggregateException agg && agg.InnerExceptions.Count == 1)
        {
            ex = agg.InnerExceptions[0];
        }

        return ex is InvalidDataException
            or EndOfStreamException
            or MsSqlException
            or SqlClientException
            or AuthenticationException
            or NotSupportedException
            or IOException
            or OperationCanceledException
            or ObjectDisposedException;
    }

    private ref struct FuzzCursor
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _pos;

        internal FuzzCursor(ReadOnlySpan<byte> data)
        {
            _data = data;
            _pos = 0;
        }

        internal byte NextByte() => _pos < _data.Length ? _data[_pos++] : (byte)0;
    }

    /// <summary>
    /// Zero-syscall, zero-OS-handle connected Socket stand-in so <see cref="MsSqlConnection.IsUsable"/>
    /// and <see cref="MsSqlConnection.IsReadyForPool"/> faithfully reflect real lifecycle transitions
    /// (true while open, false immediately after MarkBroken / AbortTransport / DisposeAsync).
    /// </summary>
    private sealed class FakeConnectedSocket : Socket
    {
        private static readonly Action<Socket, bool> s_setConnected = BuildFieldSetter<bool>("_isConnected");
        private static readonly Action<Socket, bool>? s_setDisposedBool = TryBuildFieldSetter<bool>("_disposed");
        private static readonly Action<Socket, int>? s_setDisposedInt = TryBuildFieldSetter<int>("_disposed");
        private static readonly Action<Socket, SafeSocketHandle>? s_setHandle = TryBuildFieldSetter<SafeSocketHandle>("_handle");
        private static readonly SafeSocketHandle s_dummyOpenHandle = CreateDummyOpenHandle();
        private static bool s_verified;

        private FakeConnectedSocket()
            : base(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
        {
        }

        private static SafeSocketHandle CreateDummyOpenHandle()
        {
            var handle = new SafeSocketHandle(new IntPtr(1), ownsHandle: false);
            GC.SuppressFinalize(handle);
            return handle;
        }

        internal static void EnsureVerified()
        {
            if (s_verified)
            {
                return;
            }

            var probe = Create();
            if (!probe.Connected)
            {
                throw new InvalidOperationException("FakeConnectedSocket must report Connected == true before Dispose.");
            }

            probe.Dispose();
            if (probe.Connected)
            {
                throw new InvalidOperationException("FakeConnectedSocket must report Connected == false after Dispose.");
            }

            s_verified = true;
        }

        internal static FakeConnectedSocket Create()
        {
            var socket = (FakeConnectedSocket)RuntimeHelpers.GetUninitializedObject(typeof(FakeConnectedSocket));
            GC.SuppressFinalize(socket);
            s_setHandle?.Invoke(socket, s_dummyOpenHandle);
            s_setConnected(socket, true);
            return socket;
        }

        protected override void Dispose(bool disposing)
        {
            s_setConnected(this, false);
            s_setDisposedBool?.Invoke(this, true);
            s_setDisposedInt?.Invoke(this, 1);
        }

        private static Action<Socket, T> BuildFieldSetter<T>(string fieldName) =>
            TryBuildFieldSetter<T>(fieldName)
            ?? throw new MissingFieldException(typeof(Socket).FullName, fieldName);

        private static Action<Socket, T>? TryBuildFieldSetter<T>(string fieldName) =>
            StatefulPoolTarget.BuildFieldSetter<Socket, T>(fieldName);
    }

    private readonly record struct ResponseSpec(
        byte Profile,
        byte Arg,
        byte AttentionFault,
        bool OmitPrepHandle);

    private sealed class ServerScriptController
    {
        private readonly object _gate = new();
        private readonly Queue<ResponseSpec> _responses = new();
        private readonly List<ScriptedTdsServerStream> _streams = [];
        private readonly int _chunkSize;
        private readonly int _serverPacketSize;
        private readonly int _loginPacketSize;
        private byte _nextBeginTxFault;
        private CancellationTokenSource? _midReadCts;
        private int _midReadCountdown;

        internal ServerScriptController(int chunkSize, int serverPacketSize, int loginPacketSize)
        {
            _chunkSize = chunkSize;
            _serverPacketSize = serverPacketSize;
            _loginPacketSize = loginPacketSize;
        }

        internal ScriptedTdsServerStream CreateStream()
        {
            var stream = new ScriptedTdsServerStream(this, _chunkSize, _serverPacketSize, _loginPacketSize);
            lock (_gate)
            {
                _streams.Add(stream);
            }

            return stream;
        }

        internal void EnqueueResponse(
            byte profile,
            byte arg,
            byte attentionFault = 0,
            bool omitPrepHandle = false)
        {
            lock (_gate)
            {
                _responses.Enqueue(new ResponseSpec(profile, arg, attentionFault, omitPrepHandle));
            }
        }

        internal void ClearQueuedScripts()
        {
            lock (_gate)
            {
                _responses.Clear();
                _nextBeginTxFault = 0;
                _midReadCts = null;
                _midReadCountdown = 0;
            }
        }

        internal void SetNextBeginTxFault(byte fault)
        {
            lock (_gate)
            {
                _nextBeginTxFault = fault;
            }
        }

        internal byte TakeBeginTxFault()
        {
            lock (_gate)
            {
                var f = _nextBeginTxFault;
                _nextBeginTxFault = 0;
                return f;
            }
        }

        internal ResponseSpec TakeResponseSpec()
        {
            lock (_gate)
            {
                return _responses.Count > 0
                    ? _responses.Dequeue()
                    : new ResponseSpec(Profile: 0, Arg: 0, AttentionFault: 0, OmitPrepHandle: false);
            }
        }

        internal void ArmMidReadCancel(CancellationTokenSource cts, int afterReads)
        {
            lock (_gate)
            {
                _midReadCts = cts;
                _midReadCountdown = Math.Max(1, afterReads);
            }
        }

        internal void ClearMidReadCancel()
        {
            lock (_gate)
            {
                _midReadCts = null;
                _midReadCountdown = 0;
            }
        }

        internal CancellationTokenSource? OnStreamReadDelivered()
        {
            lock (_gate)
            {
                if (_midReadCts is null || _midReadCountdown <= 0)
                {
                    return null;
                }

                _midReadCountdown--;
                if (_midReadCountdown == 0)
                {
                    var cts = _midReadCts;
                    _midReadCts = null;
                    return cts;
                }

                return null;
            }
        }

        internal void VerifyAllStreamsDisposed()
        {
            lock (_gate)
            {
                foreach (var stream in _streams)
                {
                    if (!stream.IsDisposed)
                    {
                        throw new InvalidOperationException(
                            "Pool hygiene violation: a physical ScriptedTdsServerStream was not disposed after pool.DisposeAsync().");
                    }
                }
            }
        }
    }

    /// <summary>
    /// Zero-socket, deterministic, synchronous in-memory TDS server stream.
    /// Reassembles client TDS messages inside Write/WriteAsync and immediately enqueues
    /// framed TabularResult responses driven by the fuzz action script. Never blocks on reads.
    /// </summary>
    private sealed class ScriptedTdsServerStream : Stream
    {
        private readonly object _sync = new();
        private readonly ServerScriptController _controller;
        private readonly int _chunkSize;
        private readonly int _serverPacketSize;
        private readonly int _loginPacketSize;
        private readonly ArrayBufferWriter<byte> _rxMessage = new();
        private byte[] _rxBuf = new byte[512];
        private int _rxOffset;
        private int _rxCount;
        private byte _rxMessageType;
        private byte[] _txBuf = new byte[1024];
        private int _txOffset;
        private int _txCount;
        private long _serverTxDescriptor;
        private long _nextTxDescriptor = 100;
        private int _nextPrepHandle = 1;
        private byte _pendingAttentionFault;
        private bool _severed;
        private bool _disposed;

        internal ScriptedTdsServerStream(
            ServerScriptController controller,
            int chunkSize,
            int serverPacketSize,
            int loginPacketSize)
        {
            _controller = controller;
            _chunkSize = chunkSize <= 0 ? int.MaxValue : chunkSize;
            _serverPacketSize = serverPacketSize;
            _loginPacketSize = loginPacketSize;
        }

        internal bool IsDisposed
        {
            get
            {
                lock (_sync)
                {
                    return _disposed;
                }
            }
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            lock (_sync)
            {
                _disposed = true;
                _severed = true;
                _txCount = 0;
                _txOffset = 0;
            }

            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync()
        {
            Dispose(disposing: true);
            GC.SuppressFinalize(this);
            return ValueTask.CompletedTask;
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            int toCopy;
            CancellationTokenSource? ctsToCancel = null;
            lock (_sync)
            {
                if (_disposed || _txCount <= 0 || buffer.IsEmpty)
                {
                    return 0;
                }

                toCopy = Math.Min(Math.Min(_txCount, buffer.Length), _chunkSize);
                _txBuf.AsSpan(_txOffset, toCopy).CopyTo(buffer);
                _txOffset += toCopy;
                _txCount -= toCopy;
                if (_txCount == 0)
                {
                    _txOffset = 0;
                }

                if (!_severed && toCopy > 0)
                {
                    ctsToCancel = _controller.OnStreamReadDelivered();
                }
            }

            // Fire mid-read cancellation OUTSIDE _sync so reentrant Attention writes never invert locks.
            if (ctsToCancel is not null)
            {
                try
                {
                    ctsToCancel.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }
            }

            return toCopy;
        }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled<int>(cancellationToken);
            }

            return new ValueTask<int>(Read(buffer.Span));
        }

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return Task.FromCanceled<int>(cancellationToken);
            }

            return Task.FromResult(Read(buffer.AsSpan(offset, count)));
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (_severed || buffer.IsEmpty)
                {
                    return;
                }

                AppendRx(buffer);
                ProcessIncomingPacketsLocked();
            }
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled(cancellationToken);
            }

            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override Task WriteAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return Task.FromCanceled(cancellationToken);
            }

            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        private void AppendRx(ReadOnlySpan<byte> data)
        {
            if (_rxOffset > 0 && _rxBuf.Length - (_rxOffset + _rxCount) < data.Length)
            {
                Buffer.BlockCopy(_rxBuf, _rxOffset, _rxBuf, 0, _rxCount);
                _rxOffset = 0;
            }

            if (_rxBuf.Length - (_rxOffset + _rxCount) < data.Length)
            {
                var nextSize = Math.Max(_rxBuf.Length * 2, _rxCount + data.Length);
                var grown = new byte[nextSize];
                Buffer.BlockCopy(_rxBuf, _rxOffset, grown, 0, _rxCount);
                _rxBuf = grown;
                _rxOffset = 0;
            }

            data.CopyTo(_rxBuf.AsSpan(_rxOffset + _rxCount));
            _rxCount += data.Length;
        }

        private void EnqueueTx(ReadOnlySpan<byte> data)
        {
            if (data.IsEmpty)
            {
                return;
            }

            if (_txOffset > 0 && _txBuf.Length - (_txOffset + _txCount) < data.Length)
            {
                Buffer.BlockCopy(_txBuf, _txOffset, _txBuf, 0, _txCount);
                _txOffset = 0;
            }

            if (_txBuf.Length - (_txOffset + _txCount) < data.Length)
            {
                var nextSize = Math.Max(_txBuf.Length * 2, _txCount + data.Length);
                var grown = new byte[nextSize];
                Buffer.BlockCopy(_txBuf, _txOffset, grown, 0, _txCount);
                _txBuf = grown;
                _txOffset = 0;
            }

            data.CopyTo(_txBuf.AsSpan(_txOffset + _txCount));
            _txCount += data.Length;
        }

        private void ProcessIncomingPacketsLocked()
        {
            while (_rxCount >= 8)
            {
                var header = _rxBuf.AsSpan(_rxOffset, 8);
                var msgType = header[0];
                var status = header[1];
                int packetLen = BinaryPrimitives.ReadUInt16BigEndian(header[2..]);
                if (packetLen < 8)
                {
                    throw new InvalidOperationException(
                        $"Client sent invalid TDS packet length {packetLen} (< 8).");
                }

                if (_rxCount < packetLen)
                {
                    break;
                }

                if (_rxMessage.WrittenCount == 0)
                {
                    _rxMessageType = msgType;
                }

                var payloadLen = packetLen - 8;
                if (payloadLen > 0)
                {
                    _rxMessage.Write(_rxBuf.AsSpan(_rxOffset + 8, payloadLen));
                }

                _rxOffset += packetLen;
                _rxCount -= packetLen;
                if (_rxCount == 0)
                {
                    _rxOffset = 0;
                }

                if ((status & 0x01) != 0)
                {
                    var completeType = _rxMessageType;
                    var completePayload = _rxMessage.WrittenSpan;
                    HandleClientMessageLocked(completeType, completePayload);
                    _rxMessage.ResetWrittenCount();
                }
            }
        }

        private void HandleClientMessageLocked(byte msgType, ReadOnlySpan<byte> payload)
        {
            switch (msgType)
            {
                case TdsMessageType.PreLogin:
                    EnqueueFramed(TdsPreLogin.Encode(TdsEncryptionLevel.NotSupported));
                    break;

                case TdsMessageType.Login7:
                    EnqueueFramed(BuildLoginAck(_loginPacketSize));
                    break;

                case TdsMessageType.Attention:
                    HandleAttentionLocked();
                    break;

                case TdsMessageType.SqlBatch:
                    HandleSqlBatchLocked(payload);
                    break;

                case TdsMessageType.Rpc:
                    HandleRpcLocked(payload);
                    break;

                default:
                    throw new InvalidOperationException(
                        $"Client sent unexpected TDS message type 0x{msgType:X2}.");
            }
        }

        private void HandleAttentionLocked()
        {
            var fault = _pendingAttentionFault;
            _pendingAttentionFault = 0;

            if (_severed)
            {
                return;
            }

            switch (fault)
            {
                case 1:
                    // Send DONE(Attention) followed by a trailing INFO token inside the same message!
                    // MsSqlRowReader must mark connection broken so it is evicted from the pool.
                    EnqueueFramed(BuildAttentionAckWithTrailingToken());
                    _severed = true;
                    break;

                case 2:
                    // Simulate server disconnect without sending Attention ack.
                    _severed = true;
                    break;

                default:
                    EnqueueFramed(BuildDoneOnly(TdsDoneStatus.Attention));
                    break;
            }
        }

        private void HandleSqlBatchLocked(ReadOnlySpan<byte> payload)
        {
            if (payload.Length < 22)
            {
                throw new InvalidOperationException(
                    $"Client sent truncated SqlBatch ALL_HEADERS ({payload.Length} bytes).");
            }

            var clientTxDesc = BinaryPrimitives.ReadInt64LittleEndian(payload.Slice(10, 8));
            var sql = Encoding.Unicode.GetString(payload[22..]);

            if (sql.StartsWith(SentinelPrefix, StringComparison.Ordinal))
            {
                if (_severed)
                {
                    throw new InvalidOperationException(
                        "POOL POISONING: sentinel probe was dispatched on a severed physical connection!");
                }

                if (_txCount != 0)
                {
                    throw new InvalidOperationException(
                        $"PROTOCOL DESYNC: sentinel probe arrived with {_txCount} unread response byte(s) still queued!");
                }

                if (clientTxDesc != 0)
                {
                    throw new InvalidOperationException(
                        $"POOL POISONING: sentinel probe carried non-zero transaction descriptor {clientTxDesc} in ALL_HEADERS!");
                }

                if (_serverTxDescriptor != 0)
                {
                    throw new InvalidOperationException(
                        $"POOL POISONING: sentinel probe ran on a connection with open server transaction {_serverTxDescriptor}!");
                }

                var nonce = int.Parse(sql.AsSpan(SentinelPrefix.Length), CultureInfo.InvariantCulture);
                EnqueueFramed(BuildSingleIntRow(nonce));
                return;
            }

            if (_severed)
            {
                return;
            }

            if (string.Equals(sql, "BEGIN TRANSACTION", StringComparison.Ordinal))
            {
                var fault = _controller.TakeBeginTxFault();
                switch (fault)
                {
                    case 1:
                        EnqueueFramed(BuildErrorOnly(3902, 16, "Cannot begin transaction."));
                        return;
                    case 2:
                        // Omit ENVCHANGE(BeginTransaction) -> client must throw InvalidDataException and MarkBroken()
                        EnqueueFramed(BuildDoneOnly(0));
                        return;
                    case 3:
                        EnqueueFramed(BuildErrorOnly(20, 20, "Fatal error on BEGIN TRANSACTION."));
                        _severed = true;
                        return;
                    default:
                        _serverTxDescriptor = ++_nextTxDescriptor;
                        EnqueueFramed(BuildBeginTxResponse(_serverTxDescriptor));
                        return;
                }
            }

            if (string.Equals(sql, "COMMIT TRANSACTION", StringComparison.Ordinal))
            {
                var oldTx = _serverTxDescriptor;
                _serverTxDescriptor = 0;
                EnqueueFramed(BuildEndTxResponse(TdsEnvironmentChange.CommitTransaction, oldTx));
                return;
            }

            if (string.Equals(sql, "ROLLBACK TRANSACTION", StringComparison.Ordinal))
            {
                var oldTx = _serverTxDescriptor;
                _serverTxDescriptor = 0;
                EnqueueFramed(BuildEndTxResponse(TdsEnvironmentChange.RollbackTransaction, oldTx));
                return;
            }

            var spec = _controller.TakeResponseSpec();
            EmitScriptedResponseLocked(spec, isRpc: false, isPrepExec: false);
        }

        private void HandleRpcLocked(ReadOnlySpan<byte> payload)
        {
            if (_severed)
            {
                return;
            }

            if (payload.Length < 28)
            {
                throw new InvalidOperationException(
                    $"Client sent truncated RPC header ({payload.Length} bytes).");
            }

            var procId = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(24, 2));
            if (procId == TdsProcedureId.Unprepare)
            {
                EnqueueFramed(BuildRpcDoneOnly());
                return;
            }

            var spec = _controller.TakeResponseSpec();
            EmitScriptedResponseLocked(spec, isRpc: true, isPrepExec: procId == TdsProcedureId.PrepExec);
        }

        private void EmitScriptedResponseLocked(ResponseSpec spec, bool isRpc, bool isPrepExec)
        {
            _pendingAttentionFault = spec.AttentionFault;
            var profile = spec.Profile & 0x0F;

            // Handle framing-level fault profiles first
            if (profile == 12)
            {
                // Mid-message truncation: EOM = 0, partial row, then sever stream!
                ArrayBufferWriter<byte> partial = new();
                WriteIntAndStringColumns(partial);
                partial.WriteByte(TdsTokenType.Row);
                partial.WriteInt32LittleEndian(1);
                partial.WriteUInt16LittleEndian(20);
                partial.Write((ReadOnlySpan<byte>)[0x41, 0x00]); // truncated UTF-16
                EnqueueRawPacket(TdsMessageType.TabularResult, endOfMessage: false, partial.WrittenSpan);
                _severed = true;
                return;
            }

            if (profile == 14)
            {
                if ((spec.Arg & 1) == 0)
                {
                    // Wrong TDS message type (SqlBatch instead of TabularResult)
                    EnqueueTx(TdsPacketFramer.Frame(BuildDoneOnly(0), TdsMessageType.SqlBatch, _serverPacketSize));
                    _severed = true;
                }
                else
                {
                    // Malformed TDS header length (< 8)
                    EnqueueTx([TdsMessageType.TabularResult, 0x01, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00]);
                    _severed = true;
                }

                return;
            }

            ArrayBufferWriter<byte> w = new();
            var hadError = false;

            switch (profile)
            {
                case 0:
                    // Single result set, 1..5 rows
                    var rows0 = 1 + (spec.Arg % 5);
                    WriteIntAndStringResult(w, rows0, moreAfter: isRpc, isRpc: isRpc);
                    break;

                case 1:
                    // Empty result set (COLMETADATA + DONE)
                    WriteIntAndStringColumns(w);
                    WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC1, 0, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                    break;

                case 2:
                    // Multi-result set (3 result sets: ROW, NBCROW, 1-col BitN)
                    WriteIntAndStringResult(w, 2, moreAfter: true, isRpc: isRpc);
                    WriteNbcPlpResult(w, rows: 2, moreAfter: true, isRpc: isRpc);
                    WriteBitResult(w, moreAfter: isRpc, isRpc: isRpc);
                    break;

                case 3:
                    // NBCROW + multi-chunk PLP (known & unknown length + NULLs)
                    WriteNbcPlpResult(w, rows: 3, moreAfter: isRpc, isRpc: isRpc);
                    break;

                case 4:
                    // INFO + ENVCHANGE(Database) + rows
                    WriteInfoToken(w, 5701, 1, 0, "Changed database context to 'fuzzdb'.");
                    WriteEnvChangeString(w, TdsEnvironmentChange.Database, "fuzzdb", "master");
                    WriteIntAndStringResult(w, 2, moreAfter: isRpc, isRpc: isRpc);
                    break;

                case 5:
                    // Dynamic ENVCHANGE(PacketSize) + rows
                    var newPktSize = (spec.Arg & 1) == 0 ? "1024" : "4096";
                    WriteEnvChangeString(w, TdsEnvironmentChange.PacketSize, newPktSize, "4096");
                    WriteIntAndStringResult(w, 2, moreAfter: isRpc, isRpc: isRpc);
                    break;

                case 6:
                    // Non-fatal severity 16 ERROR (connection MUST stay usable)
                    hadError = true;
                    WriteErrorToken(w, 50000, 1, 16, "Non-fatal fuzz error.");
                    WriteDone(w, isRpc ? TdsDoneStatus.Error | TdsDoneStatus.More : TdsDoneStatus.Error, 0xC1, 0, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                    break;

                case 7:
                    // COLMETADATA -> 1 row -> ERROR(sev 16) -> DONE(Error|More) -> second result set -> DONE
                    hadError = true;
                    WriteIntAndStringColumns(w);
                    WriteIntAndStringRow(w, 1, "before_err");
                    WriteErrorToken(w, 8134, 1, 16, "Divide by zero error encountered.");
                    WriteDone(w, TdsDoneStatus.Error | TdsDoneStatus.More, 0xC1, 1, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                    WriteBitResult(w, moreAfter: isRpc, isRpc: isRpc);
                    break;

                case 8:
                    // Server-side transaction abort (deadlock 1205 / XACT_ABORT) with ENVCHANGE Rollback/TransactionEnded
                    hadError = true;
                    if (_serverTxDescriptor != 0)
                    {
                        var envType = (spec.Arg & 1) == 0
                            ? TdsEnvironmentChange.RollbackTransaction
                            : TdsEnvironmentChange.TransactionEnded;
                        WriteEnvChangeBytes(w, envType, ReadOnlySpan<byte>.Empty, _serverTxDescriptor);
                        _serverTxDescriptor = 0;
                    }

                    WriteErrorToken(w, 1205, 51, 13, "Transaction was deadlocked and has been chosen as the deadlock victim.");
                    WriteDone(w, isRpc ? TdsDoneStatus.Error | TdsDoneStatus.More : TdsDoneStatus.Error, 0xC1, 0, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                    break;

                case 9:
                    // Fatal severity 20 ERROR -> real SQL Server severs TCP connection right after sending!
                    hadError = true;
                    WriteErrorToken(w, 20, 1, 20, "Fatal server error (severity 20).");
                    WriteDone(w, isRpc ? TdsDoneStatus.Error | TdsDoneStatus.More : TdsDoneStatus.Error, 0xC1, 0, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                    _severed = true;
                    break;

                case 10:
                    // Skippable tokens (INFO, ORDER, TABNAME, COLINFO) interleaved with rows
                    WriteInfoToken(w, 50001, 1, 10, "Diagnostic message");
                    WriteIntAndStringColumns(w);
                    w.WriteByte(TdsTokenType.Order);
                    w.WriteUInt16LittleEndian(2);
                    w.WriteUInt16LittleEndian(1);
                    w.WriteByte(TdsTokenType.TableName);
                    w.WriteUInt16LittleEndian(0);
                    w.WriteByte(TdsTokenType.ColumnInfo);
                    w.WriteUInt16LittleEndian(0);
                    WriteIntAndStringRow(w, 10, "skip_ok");
                    WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC1, 1, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                    break;

                case 11:
                    // Many small Int4 rows (20 rows) to stress zero-copy buffered row scan + early dispose/cancel
                    WriteSingleIntColumn(w, "n");
                    for (var i = 1; i <= 20; i++)
                    {
                        w.WriteByte(TdsTokenType.Row);
                        w.WriteInt32LittleEndian(i);
                    }

                    WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC1, 20, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                    break;

                case 13:
                    // Corrupt unknown token 0x66 mid-message with trailing bytes (client must MarkBroken!)
                    WriteIntAndStringColumns(w);
                    WriteIntAndStringRow(w, 1, "pre_corrupt");
                    w.WriteByte(0x66);
                    w.Write(new byte[32]);
                    WriteDone(w, 0, 0xC1, 1, TdsTokenType.Done);
                    EnqueueFramed(w.WrittenSpan);
                    return;

                default:
                    // Profile 15: unexpected ENVCHANGE(BeginTransaction) emitted during query
                    // If outside explicit transaction, IsReadyForPool MUST become false so pool evicts it!
                    if (_serverTxDescriptor == 0)
                    {
                        _serverTxDescriptor = ++_nextTxDescriptor;
                        WriteEnvChangeBeginTx(w, _serverTxDescriptor);
                    }

                    WriteSingleIntColumn(w, "tx");
                    w.WriteByte(TdsTokenType.Row);
                    w.WriteInt32LittleEndian(1);
                    WriteDone(w, isRpc ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count, 0xC1, 1, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
                    break;
            }

            if (isRpc)
            {
                w.WriteByte(TdsTokenType.ReturnStatus);
                w.WriteInt32LittleEndian(hadError ? -1 : 0);
                if (isPrepExec && !hadError && !spec.OmitPrepHandle)
                {
                    WritePrepHandleReturnValue(w, _nextPrepHandle++);
                }

                WriteDone(w, hadError ? TdsDoneStatus.Error : 0, 0xE0, 0, TdsTokenType.DoneProc);
            }

            EnqueueFramed(w.WrittenSpan);
        }

        private void EnqueueFramed(ReadOnlySpan<byte> payload)
        {
            EnqueueTx(TdsPacketFramer.Frame(payload, TdsMessageType.TabularResult, _serverPacketSize));
        }

        private void EnqueueRawPacket(byte msgType, bool endOfMessage, ReadOnlySpan<byte> payload)
        {
            Span<byte> header = stackalloc byte[8];
            header[0] = msgType;
            header[1] = endOfMessage ? (byte)0x01 : (byte)0x00;
            BinaryPrimitives.WriteUInt16BigEndian(header[2..], checked((ushort)(payload.Length + 8)));
            header[4] = 0;
            header[5] = 0;
            header[6] = 1;
            header[7] = 0;
            EnqueueTx(header);
            EnqueueTx(payload);
        }

        // --- TDS token builders ---

        private static byte[] BuildLoginAck(int packetSize)
        {
            ArrayBufferWriter<byte> w = new();
            WriteEnvChangeString(w, TdsEnvironmentChange.Database, "master", "master");
            WriteEnvChangeString(
                w,
                TdsEnvironmentChange.PacketSize,
                packetSize.ToString(CultureInfo.InvariantCulture),
                "4096");

            ArrayBufferWriter<byte> ack = new();
            ack.WriteByte(1);
            ack.Write((ReadOnlySpan<byte>)[0x74, 0x00, 0x00, 0x04]);
            ack.WriteBVarChar("Microsoft SQL Server");
            ack.WriteByte(16);
            ack.WriteByte(0);
            ack.WriteUInt16BigEndian(1000);
            w.WriteByte(TdsTokenType.LoginAck);
            w.WriteUInt16LittleEndian(checked((ushort)ack.WrittenCount));
            w.Write(ack.WrittenSpan);

            WriteDone(w, 0, 0, 0, TdsTokenType.Done);
            return w.WrittenSpan.ToArray();
        }

        private static byte[] BuildSingleIntRow(int value)
        {
            ArrayBufferWriter<byte> w = new();
            WriteSingleIntColumn(w, "nonce");
            w.WriteByte(TdsTokenType.Row);
            w.WriteInt32LittleEndian(value);
            WriteDone(w, TdsDoneStatus.Count, 0xC1, 1, TdsTokenType.Done);
            return w.WrittenSpan.ToArray();
        }

        private static byte[] BuildDoneOnly(TdsDoneStatus status)
        {
            ArrayBufferWriter<byte> w = new();
            WriteDone(w, status, 0xC1, 0, TdsTokenType.Done);
            return w.WrittenSpan.ToArray();
        }

        private static byte[] BuildRpcDoneOnly()
        {
            ArrayBufferWriter<byte> w = new();
            w.WriteByte(TdsTokenType.ReturnStatus);
            w.WriteInt32LittleEndian(0);
            WriteDone(w, 0, 0xE0, 0, TdsTokenType.DoneProc);
            return w.WrittenSpan.ToArray();
        }

        private static byte[] BuildAttentionAckWithTrailingToken()
        {
            ArrayBufferWriter<byte> w = new();
            WriteDone(w, TdsDoneStatus.Attention, 0xC1, 0, TdsTokenType.Done);
            WriteInfoToken(w, 50002, 1, 0, "unexpected trailing token after attention");
            return w.WrittenSpan.ToArray();
        }

        private static byte[] BuildErrorOnly(int number, byte severity, string message)
        {
            ArrayBufferWriter<byte> w = new();
            WriteErrorToken(w, number, 1, severity, message);
            WriteDone(w, TdsDoneStatus.Error, 0xC1, 0, TdsTokenType.Done);
            return w.WrittenSpan.ToArray();
        }

        private static byte[] BuildBeginTxResponse(long txDescriptor)
        {
            ArrayBufferWriter<byte> w = new();
            WriteEnvChangeBeginTx(w, txDescriptor);
            WriteDone(w, 0, 0xD4, 0, TdsTokenType.Done);
            return w.WrittenSpan.ToArray();
        }

        private static byte[] BuildEndTxResponse(byte envType, long oldTxDescriptor)
        {
            ArrayBufferWriter<byte> w = new();
            WriteEnvChangeBytes(w, envType, ReadOnlySpan<byte>.Empty, oldTxDescriptor);
            WriteDone(w, 0, 0xD5, 0, TdsTokenType.Done);
            return w.WrittenSpan.ToArray();
        }

        private static void WriteEnvChangeBeginTx(ArrayBufferWriter<byte> w, long txDescriptor)
        {
            Span<byte> desc = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(desc, txDescriptor);
            ArrayBufferWriter<byte> body = new();
            body.WriteByte(TdsEnvironmentChange.BeginTransaction);
            body.WriteByte(8);
            body.Write(desc);
            body.WriteByte(0);
            w.WriteByte(TdsTokenType.EnvironmentChange);
            w.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
            w.Write(body.WrittenSpan);
        }

        private static void WriteEnvChangeBytes(
            ArrayBufferWriter<byte> w,
            byte envType,
            ReadOnlySpan<byte> newValue,
            long oldTxDescriptor)
        {
            Span<byte> oldDesc = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(oldDesc, oldTxDescriptor);
            ArrayBufferWriter<byte> body = new();
            body.WriteByte(envType);
            body.WriteByte(checked((byte)newValue.Length));
            body.Write(newValue);
            body.WriteByte(8);
            body.Write(oldDesc);
            w.WriteByte(TdsTokenType.EnvironmentChange);
            w.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
            w.Write(body.WrittenSpan);
        }

        private static void WriteEnvChangeString(
            ArrayBufferWriter<byte> w,
            byte envType,
            string newValue,
            string oldValue)
        {
            ArrayBufferWriter<byte> body = new();
            body.WriteByte(envType);
            body.WriteBVarChar(newValue);
            body.WriteBVarChar(oldValue);
            w.WriteByte(TdsTokenType.EnvironmentChange);
            w.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
            w.Write(body.WrittenSpan);
        }

        private static void WriteSingleIntColumn(ArrayBufferWriter<byte> w, string name)
        {
            w.WriteByte(TdsTokenType.ColumnMetadata);
            w.WriteUInt16LittleEndian(1);
            w.WriteUInt32LittleEndian(0);
            w.WriteUInt16LittleEndian(0);
            w.WriteByte(TdsDataType.Int4);
            w.WriteBVarChar(name);
        }

        private static void WriteIntAndStringColumns(ArrayBufferWriter<byte> w)
        {
            w.WriteByte(TdsTokenType.ColumnMetadata);
            w.WriteUInt16LittleEndian(2);
            w.WriteUInt32LittleEndian(0);
            w.WriteUInt16LittleEndian(1);
            w.WriteByte(TdsDataType.Int4);
            w.WriteBVarChar("id");

            w.WriteUInt32LittleEndian(0);
            w.WriteUInt16LittleEndian(1);
            w.WriteByte(TdsDataType.NVarChar);
            w.WriteUInt16LittleEndian(200);
            w.Write((ReadOnlySpan<byte>)[0x09, 0x04, 0xD0, 0x00, 0x34]);
            w.WriteBVarChar("val");
        }

        private static void WriteIntAndStringRow(ArrayBufferWriter<byte> w, int id, string val)
        {
            w.WriteByte(TdsTokenType.Row);
            w.WriteInt32LittleEndian(id);
            var bytes = Encoding.Unicode.GetBytes(val);
            w.WriteUInt16LittleEndian(checked((ushort)bytes.Length));
            w.Write(bytes);
        }

        private static void WriteIntAndStringResult(
            ArrayBufferWriter<byte> w,
            int rows,
            bool moreAfter,
            bool isRpc)
        {
            WriteIntAndStringColumns(w);
            for (var i = 1; i <= rows; i++)
            {
                WriteIntAndStringRow(w, i, string.Create(CultureInfo.InvariantCulture, $"r{i}"));
            }

            var status = moreAfter ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count;
            WriteDone(w, status, 0xC1, rows, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
        }

        private static void WriteNbcPlpResult(
            ArrayBufferWriter<byte> w,
            int rows,
            bool moreAfter,
            bool isRpc)
        {
            w.WriteByte(TdsTokenType.ColumnMetadata);
            w.WriteUInt16LittleEndian(3);

            // c0: IntN(4)
            w.WriteUInt32LittleEndian(0);
            w.WriteUInt16LittleEndian(1);
            w.WriteByte(TdsDataType.IntN);
            w.WriteByte(4);
            w.WriteBVarChar("c0");

            // c1: NVarChar(max) PLP
            w.WriteUInt32LittleEndian(0);
            w.WriteUInt16LittleEndian(1);
            w.WriteByte(TdsDataType.NVarChar);
            w.WriteUInt16LittleEndian(ushort.MaxValue);
            w.Write((ReadOnlySpan<byte>)[0x09, 0x04, 0xD0, 0x00, 0x34]);
            w.WriteBVarChar("c1");

            // c2: BigVarBinary(max) PLP
            w.WriteUInt32LittleEndian(0);
            w.WriteUInt16LittleEndian(1);
            w.WriteByte(TdsDataType.BigVarBinary);
            w.WriteUInt16LittleEndian(ushort.MaxValue);
            w.WriteBVarChar("c2");

            for (var i = 0; i < rows; i++)
            {
                w.WriteByte(TdsTokenType.NbcRow);
                // Alternate NULL bitmap: row 0 has c0 null; row 1 has c2 null; row 2 has none null
                byte bitmap = (i % 3) switch
                {
                    0 => 0x01,
                    1 => 0x04,
                    _ => 0x00,
                };
                w.WriteByte(bitmap);

                if ((bitmap & 0x01) == 0)
                {
                    w.WriteByte(4);
                    w.WriteInt32LittleEndian(i + 1);
                }

                // c1 known-length 2-chunk PLP
                var p1 = Encoding.Unicode.GetBytes("plp_");
                var p2 = Encoding.Unicode.GetBytes(i.ToString(CultureInfo.InvariantCulture));
                w.WriteUInt64LittleEndian(checked((ulong)(p1.Length + p2.Length)));
                w.WriteUInt32LittleEndian(checked((uint)p1.Length));
                w.Write(p1);
                w.WriteUInt32LittleEndian(checked((uint)p2.Length));
                w.Write(p2);
                w.WriteUInt32LittleEndian(0);

                if ((bitmap & 0x04) == 0)
                {
                    // c2 unknown-length PLP
                    w.WriteUInt64LittleEndian(TdsRowCodec.UnknownPlpLength);
                    w.WriteUInt32LittleEndian(3);
                    w.Write((ReadOnlySpan<byte>)[0xAA, (byte)i, 0xBB]);
                    w.WriteUInt32LittleEndian(0);
                }
            }

            var status = moreAfter ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count;
            WriteDone(w, status, 0xC1, rows, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
        }

        private static void WriteBitResult(ArrayBufferWriter<byte> w, bool moreAfter, bool isRpc)
        {
            w.WriteByte(TdsTokenType.ColumnMetadata);
            w.WriteUInt16LittleEndian(1);
            w.WriteUInt32LittleEndian(0);
            w.WriteUInt16LittleEndian(1);
            w.WriteByte(TdsDataType.BitN);
            w.WriteByte(1);
            w.WriteBVarChar("ok");

            w.WriteByte(TdsTokenType.Row);
            w.WriteByte(1);
            w.WriteByte(1);

            var status = moreAfter ? TdsDoneStatus.More | TdsDoneStatus.Count : TdsDoneStatus.Count;
            WriteDone(w, status, 0xC1, 1, isRpc ? TdsTokenType.DoneInProc : TdsTokenType.Done);
        }

        private static void WritePrepHandleReturnValue(ArrayBufferWriter<byte> w, int handle)
        {
            w.WriteByte(TdsTokenType.ReturnValue);
            w.WriteUInt16LittleEndian(0);
            w.WriteBVarChar(string.Empty);
            w.WriteByte(1); // output
            w.WriteUInt32LittleEndian(0);
            w.WriteUInt16LittleEndian(0);
            w.WriteByte(TdsDataType.IntN);
            w.WriteByte(4);
            w.WriteByte(4);
            w.WriteInt32LittleEndian(handle);
        }

        private static void WriteInfoToken(
            ArrayBufferWriter<byte> w,
            int number,
            byte state,
            byte severity,
            string message) =>
            WriteMessageToken(w, TdsTokenType.Info, number, state, severity, message);

        private static void WriteErrorToken(
            ArrayBufferWriter<byte> w,
            int number,
            byte state,
            byte severity,
            string message) =>
            WriteMessageToken(w, TdsTokenType.Error, number, state, severity, message);

        private static void WriteMessageToken(
            ArrayBufferWriter<byte> w,
            byte tokenType,
            int number,
            byte state,
            byte severity,
            string message)
        {
            ArrayBufferWriter<byte> body = new();
            body.WriteInt32LittleEndian(number);
            body.WriteByte(state);
            body.WriteByte(severity);
            body.WriteUInt16LittleEndian(checked((ushort)message.Length));
            body.WriteUtf16(message);
            body.WriteBVarChar("fuzz-srv");
            body.WriteBVarChar(string.Empty);
            body.WriteInt32LittleEndian(1);

            w.WriteByte(tokenType);
            w.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
            w.Write(body.WrittenSpan);
        }

        private static void WriteDone(
            ArrayBufferWriter<byte> w,
            TdsDoneStatus status,
            ushort cmd,
            long rowCount,
            byte token)
        {
            w.WriteByte(token);
            w.WriteUInt16LittleEndian((ushort)status);
            w.WriteUInt16LittleEndian(cmd);
            w.WriteInt64LittleEndian(rowCount);
        }
    }
}
