using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Apex.PgClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class SubmachinesTarget
{
    private const string ProbePrefix = "SELECT /*PROBE:";
    private const string FastFailCancelUnixDir = "/nonexistent-apex-fuzz-cancel";

    private static readonly TimeSpan s_defaultGuard = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan s_subscriberGuard = TimeSpan.FromMilliseconds(1500);
    private static readonly PgDbParameterCollection s_emptyAdoParams = new();

    private static readonly int[] s_fetchSizes = [-1, 0, 1, 2, 5, 10, int.MaxValue];

    private static readonly string[] s_nonQueryKeywords =
    [
        "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "ALTER", "DROP",
        "TRUNCATE", "GRANT", "REVOKE", "COMMENT", "SET", "RESET", "LOCK", "DO",
    ];

    private static readonly string[] s_queryKeywords =
    [
        "SELECT", "WITH", "VALUES", "EXPLAIN", "SHOW", "TABLE", "COPY",
    ];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
        {
            return;
        }

        var mode = data[0] % 4;
        var rest = data[1..];

        switch (mode)
        {
            case 0:
                RunCursorModeAsync(rest.ToArray())
                    .WaitAsync(s_defaultGuard)
                    .GetAwaiter()
                    .GetResult();
                break;

            case 1:
                try
                {
                    RunSubscriberModeAsync(rest.ToArray())
                        .WaitAsync(s_subscriberGuard)
                        .GetAwaiter()
                        .GetResult();
                }
                catch (TimeoutException ex)
                {
                    throw new InvalidOperationException(
                        "SUBSCRIBER DEADLOCK DETECTED: Mode 1 exceeded 1.5s watchdog timeout.",
                        ex);
                }

                break;

            case 2:
                RunBinaryCopyModeAsync(rest.ToArray())
                    .WaitAsync(s_defaultGuard)
                    .GetAwaiter()
                    .GetResult();
                break;

            default:
                RunSqlLexerMode(rest);
                break;
        }
    }

    // =========================================================================
    // Mode 0: PgCursor & LeaseCursor over SqlConnectionPool<PgConnection>
    // =========================================================================
    private static async Task RunCursorModeAsync(byte[] bytes)
    {
        if (bytes.Length < 4)
        {
            return;
        }

        var flags = bytes[0];
        var chunkMode = flags & 7;
        var beginTx = (flags & 8) == 0; // 7/8 with tx, 1/8 without tx to hit guard
        var pinLeaseEarly = (flags & 16) != 0;
        var maxPoolSize = ((flags >> 5) & 1) + 1;
        var doStartup = (flags & 64) != 0;
        var openFetchSize = s_fetchSizes[bytes[1] % s_fetchSizes.Length];
        var readSteps = 1 + (bytes[2] % 6); // 1..6 reads
        var opData = bytes.AsSpan(3);
        var readCountsLen = Math.Min(opData.Length, readSteps);
        var readCounts = bytes.AsMemory(3, readCountsLen);
        var scriptBytes = 3 + readCountsLen < bytes.Length
            ? bytes.AsMemory(3 + readCountsLen)
            : ReadOnlyMemory<byte>.Empty;

        var connectOptions = CreateConnectOptions();
        var scriptCursor = new SharedScriptCursor(scriptBytes);
        var nonce = new NonceCounter(610_000);

        var pool = new SqlConnectionPool<PgConnection>(
            new SqlPoolOptions
            {
                MaximumSize = maxPoolSize,
                CleanerPeriod = TimeSpan.Zero,
            },
            async ct =>
            {
                ct.ThrowIfCancellationRequested();
                var stream = new CursorPgServerStream(scriptCursor, chunkMode, awaitingStartup: doStartup)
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

                return conn;
            },
            static c => c.IsReadyForPool);

        try
        {
            try
            {
                var lease = await pool.GetConnectionAsync();
                ISqlTransaction? tx = null;
                ISqlPreparedStatement? stmt = null;
                ISqlCursor? cursor = null;
                try
                {
                    if (beginTx)
                    {
                        tx = await lease.BeginTransactionAsync();
                    }

                    stmt = await lease.PrepareAsync("SELECT $1::int4 AS val");
                    cursor = await stmt.OpenCursorAsync(SqlParameters.Create((int)flags), openFetchSize);

                    // Verify Columns metadata is accessible immediately after open.
                    _ = cursor.Columns;
                    var initialHasMore = cursor.HasMore;
                    _ = initialHasMore;

                    if (pinLeaseEarly)
                    {
                        // Dispose lease while cursor & statement are still active: LeaseCursor must keep lease pinned!
                        await lease.DisposeAsync();
                    }

                    for (var s = 0; s < readCounts.Length; s++)
                    {
                        var rc = s_fetchSizes[readCounts.Span[s] % s_fetchSizes.Length];
                        var hadMoreBefore = cursor.HasMore;
                        try
                        {
                            var rows = await cursor.ReadAsync(rc);
                            if (!hadMoreBefore && rows.Count != 0)
                            {
                                throw new InvalidOperationException(
                                    $"CURSOR INVARIANT VIOLATION: ReadAsync returned {rows.Count} rows when HasMore was false.");
                            }

                            for (var r = 0; r < Math.Min(rows.Count, 16); r++)
                            {
                                if (rows[r].Count > 0 && !rows[r].IsNull(0))
                                {
                                    _ = rows[r].GetInt32(0);
                                }
                            }
                        }
                        catch (ArgumentOutOfRangeException) when (rc <= 0)
                        {
                        }
                    }

                    // Early or normal cursor disposal -> triggers ClosePortalAsync
                    await cursor.DisposeAsync();
                    if (cursor.HasMore)
                    {
                        throw new InvalidOperationException("CURSOR INVARIANT VIOLATION: HasMore was true after DisposeAsync.");
                    }

                    // Double dispose must be a no-op
                    await cursor.DisposeAsync();

                    // ReadAsync after DisposeAsync must throw ObjectDisposedException
                    try
                    {
                        _ = await cursor.ReadAsync(1);
                        throw new InvalidOperationException("CURSOR INVARIANT VIOLATION: ReadAsync succeeded after DisposeAsync.");
                    }
                    catch (ObjectDisposedException)
                    {
                    }

                    cursor = null;

                    if (stmt is not null)
                    {
                        await stmt.DisposeAsync();
                        stmt = null;
                    }

                    if (tx is not null)
                    {
                        switch ((flags >> 6) % 3)
                        {
                            case 0:
                                await tx.CommitAsync();
                                break;
                            case 1:
                                await tx.RollbackAsync();
                                break;
                            default:
                                // Uncommitted -> auto-rollback in DisposeAsync
                                break;
                        }
                    }
                }
                finally
                {
                    if (cursor is not null)
                    {
                        try { await cursor.DisposeAsync(); }
                        catch (Exception ex) when (IsExpectedProtocolException(ex)) { }
                    }

                    if (stmt is not null)
                    {
                        try { await stmt.DisposeAsync(); }
                        catch (Exception ex) when (IsExpectedProtocolException(ex)) { }
                    }

                    if (tx is not null)
                    {
                        try { await tx.DisposeAsync(); }
                        catch (Exception ex) when (IsExpectedProtocolException(ex)) { }
                    }

                    try { await lease.DisposeAsync(); }
                    catch (Exception ex) when (IsExpectedProtocolException(ex)) { }
                }
            }
            catch (Exception ex) when (IsExpectedProtocolException(ex))
            {
            }

            // Post-cursor pool sentinel probe!
            var probeNonce = nonce.Next();
            var probeRows = await pool.QueryAsync(MakeProbeSql(probeNonce));
            AssertProbeResult(probeRows, probeNonce, "Submachines.CursorPoolProbe");
        }
        finally
        {
            await pool.DisposeAsync();
        }

        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"CURSOR POOL HYGIENE VIOLATION: SqlConnectionPool.Size was {pool.Size} after DisposeAsync().");
        }
    }

    // =========================================================================
    // Mode 1: PgSubscriber & PgConnection.WaitForNotificationAsync
    // =========================================================================
    private static async Task RunSubscriberModeAsync(byte[] bytes)
    {
        if (bytes.Length < 4)
        {
            return;
        }

        var flags = bytes[0];
        var chunkMode = flags & 7;
        var connectOptions = CreateConnectOptions();

        // Sub-path A: direct PgConnection.WaitForNotificationAsync over fuzzed frames
        if ((flags & 8) != 0)
        {
            var payload = bytes.AsSpan(1);
            using var duplex = new FuzzDuplexStream(payload, chunkMode);
            await using var conn = PgInternals.CreateVirtualConnectedConnection(connectOptions, duplex);
            conn.Notice += static n => { _ = n.Message; };
            conn.Notification += static n => { _ = n.Channel; _ = n.Payload; };

            using var cts = new CancellationTokenSource();
            if ((flags & 16) != 0)
            {
                cts.Cancel();
            }

            for (var i = 0; i < 4; i++)
            {
                try
                {
                    var notif = await conn.WaitForNotificationAsync(cts.Token);
                    _ = notif.ProcessId;
                    _ = notif.Channel;
                    _ = notif.Payload;
                }
                catch (Exception ex) when (IsExpectedProtocolException(ex))
                {
                    break;
                }
            }

            return;
        }

        // Sub-path B: full PgSubscriber lifecycle with cancellable async server stream
        var opCount = 2 + (bytes[1] % 7); // 2..8 ops
        var opLen = Math.Min(bytes.Length - 2, opCount * 2);
        var opSpan = bytes.AsMemory(2, opLen);
        var tail = 2 + opLen < bytes.Length ? bytes.AsMemory(2 + opLen) : ReadOnlyMemory<byte>.Empty;

        var stream = new SubscriberPgServerStream(new SharedScriptCursor(tail), chunkMode);
        var pgConn = PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);
        var subscriber = PgInternals.CreateSubscriber(connectOptions, pgConn, static _ => null);

        using var readerCts = new CancellationTokenSource();
        var readNotificationsTask = Task.Run(async () =>
        {
            var received = 0;
            try
            {
                await foreach (var n in subscriber.Notifications.WithCancellation(readerCts.Token))
                {
                    _ = n.ProcessId;
                    _ = n.Channel;
                    _ = n.Payload;
                    if (++received >= 16)
                    {
                        break;
                    }
                }
            }
            catch (Exception ex) when (IsExpectedProtocolException(ex))
            {
            }
        });

        Task? concurrentDisposeTask = null;
        try
        {
            _ = subscriber.ProcessId;
            _ = subscriber.Channels;

            var ops = opSpan.Length / 2;
            for (var i = 0; i < ops; i++)
            {
                var opCode = opSpan.Span[i * 2] % 8;
                var opArg = opSpan.Span[(i * 2) + 1];

                try
                {
                    switch (opCode)
                    {
                        case 0: // SubscribeAsync with diverse channel names
                            await subscriber.SubscribeAsync(BuildChannelName(opArg, tail.Span));
                            _ = subscriber.Channels;
                            break;

                        case 1: // UnsubscribeAsync
                            await subscriber.UnsubscribeAsync(BuildChannelName(opArg, tail.Span));
                            _ = subscriber.Channels;
                            break;

                        case 2: // Push unsolicited NotificationResponse ('A')
                            stream.PushUnsolicited(FuzzHelpers.Frame(
                                (byte)'A',
                                FuzzHelpers.Join(
                                    FuzzHelpers.Int32BE(100 + opArg),
                                    FuzzHelpers.CString(BuildChannelName((byte)(opArg % 4), tail.Span)),
                                    FuzzHelpers.CString(string.Create(CultureInfo.InvariantCulture, $"msg-{opArg}")))));
                            await Task.Yield();
                            break;

                        case 3: // Push unsolicited NoticeResponse ('N') & ParameterStatus ('S')
                            stream.PushUnsolicited(FuzzHelpers.Frame(
                                (byte)'N',
                                Encoding.UTF8.GetBytes("SNOTICE\0VNOTICE\0C00000\0Msub notice\0\0")));
                            stream.PushUnsolicited(FuzzHelpers.Frame(
                                (byte)'S',
                                FuzzHelpers.Join(FuzzHelpers.CString("TimeZone"), FuzzHelpers.CString("UTC"))));
                            await Task.Yield();
                            break;

                        case 4: // Push unsolicited ErrorResponse ('E', non-fatal or FATAL)
                            var errBytes = (opArg & 1) == 0
                                ? Encoding.UTF8.GetBytes("SERROR\0VERROR\0C42601\0Munsolicited error\0\0")
                                : Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Msub fatal\0\0");
                            stream.PushUnsolicited(FuzzHelpers.Frame((byte)'E', errBytes));
                            await Task.Yield();
                            break;

                        case 5: // Push unexpected message type or malformed frame
                            if ((opArg & 1) == 0)
                            {
                                stream.PushUnsolicited(FuzzHelpers.Frame((byte)'?', [1, 2]));
                            }
                            else
                            {
                                stream.PushUnsolicited([(byte)'A', 0, 0, 0, 2]); // invalid len < 4
                            }

                            await Task.Yield();
                            break;

                        case 6: // Signal clean EOF from server
                            stream.SignalEof();
                            await Task.Yield();
                            break;

                        default: // Launch concurrent DisposeAsync racing with next op!
                            concurrentDisposeTask ??= subscriber.DisposeAsync().AsTask();
                            break;
                    }
                }
                catch (Exception ex) when (IsExpectedProtocolException(ex))
                {
                }
            }
        }
        finally
        {
            if (concurrentDisposeTask is not null)
            {
                await concurrentDisposeTask;
            }

            await subscriber.DisposeAsync();
            // Double DisposeAsync must be safe and non-blocking
            await subscriber.DisposeAsync();

            await readerCts.CancelAsync();
            await readNotificationsTask;
            stream.Dispose();
        }
    }

    private static string BuildChannelName(byte selector, ReadOnlySpan<byte> tail) =>
        (selector % 10) switch
        {
            0 => "events",
            1 => "ch\"an\"nel",
            2 => "a\"; SELECT 1; --",
            3 => new string('\u00e9', 31), // 62 UTF-8 bytes (valid!)
            4 => new string('\u00e9', 32), // 64 UTF-8 bytes (> 63 -> ArgumentException)
            5 => new string('a', 64),      // 64 ASCII bytes (> 63 -> ArgumentException)
            6 => string.Empty,             // empty -> ArgumentException
            7 => "   ",                    // whitespace -> ArgumentException
            8 => "chan\0nul",              // embedded NUL -> PgWireWriter ArgumentException
            _ => tail.Length > 0
                ? Encoding.UTF8.GetString(tail[..Math.Min(tail.Length, 40)])
                : "default_ch",
        };

    // =========================================================================
    // Mode 2: PgBinaryImporter (COPY FROM STDIN BINARY)
    // =========================================================================
    private static async Task RunBinaryCopyModeAsync(byte[] bytes)
    {
        if (bytes.Length < 4)
        {
            return;
        }

        var flags = bytes[0];
        var chunkMode = flags & 7;
        var inTransaction = (flags & 8) != 0;
        var callComplete = (flags & 16) != 0;
        var cancelComplete = (flags & 32) != 0;
        var probeMidCopyGuard = (flags & 64) != 0;
        var rowCount = bytes[1] % 4; // 0..3 rows
        var opBytes = bytes.AsMemory(2);

        var connectOptions = CreateConnectOptions();
        var scriptCursor = new SharedScriptCursor(opBytes);
        var stream = new CopyPgServerStream(scriptCursor, chunkMode)
        {
            RequireIdleOnProbe = true,
        };
        var conn = PgInternals.CreateVirtualConnectedConnection(connectOptions, stream);
        conn.Notice += static n => { _ = n.Message; };
        conn.Notification += static n => { _ = n.Payload; };
        var nonce = new NonceCounter(620_000);

        try
        {
            ISqlTransaction? tx = null;
            try
            {
                if (inTransaction)
                {
                    tx = await conn.BeginTransactionAsync();
                }

                PgBinaryImporter? importer = null;
                try
                {
                    importer = await conn.BeginBinaryImportAsync("COPY fuzz_tbl FROM STDIN (FORMAT BINARY)");

                    // Verify ThrowIfCopyActive rejects concurrent commands during active COPY!
                    if (probeMidCopyGuard)
                    {
                        var rejected = false;
                        try
                        {
                            _ = await conn.QueryAsync("SELECT 1");
                        }
                        catch (InvalidOperationException)
                        {
                            rejected = true;
                        }

                        if (!rejected)
                        {
                            throw new InvalidOperationException(
                                "COPY GUARD VIOLATION: QueryAsync was not rejected while COPY was active.");
                        }
                    }

                    // Optionally test WriteAsync / WriteNullAsync BEFORE StartRowAsync
                    if (opBytes.Length > 0 && (opBytes.Span[0] & 1) != 0)
                    {
                        try
                        {
                            await importer.WriteNullAsync();
                        }
                        catch (InvalidOperationException)
                        {
                        }
                    }

                    var colCount = stream.LastNegotiatedColumnCount;
                    var effectiveCols = Math.Clamp(colCount, 0, 8);
                    for (var r = 0; r < rowCount; r++)
                    {
                        await importer.StartRowAsync();
                        var b = opBytes.Length > r ? opBytes.Span[r] : (byte)r;
                        // Occasionally leave row incomplete or try to over-write
                        var writes = (b & 15) switch
                        {
                            14 when effectiveCols > 0 => effectiveCols - 1, // incomplete row
                            15 => effectiveCols + 1,                        // over-write -> InvalidOperationException
                            _ => effectiveCols,
                        };

                        for (var c = 0; c < writes; c++)
                        {
                            var paramByte = opBytes.Length > (r * 4 + c) ? opBytes.Span[(r * 4 + c) % opBytes.Length] : (byte)(r + c);
                            try
                            {
                                if ((paramByte & 7) == 0)
                                {
                                    await importer.WriteNullAsync();
                                }
                                else
                                {
                                    await importer.WriteAsync(BuildCopyParameter(paramByte));
                                }
                            }
                            catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or InvalidCastException)
                            {
                                // Fill with NULL if a type failed to encode so we can still test CompleteAsync
                                if (c < effectiveCols && (paramByte & 128) != 0)
                                {
                                    try { await importer.WriteNullAsync(); }
                                    catch (InvalidOperationException) { }
                                }
                            }
                        }
                    }

                    if (callComplete)
                    {
                        using var completeCts = new CancellationTokenSource();
                        if (cancelComplete)
                        {
                            completeCts.Cancel();
                        }

                        await importer.CompleteAsync(completeCts.Token);
                    }
                }
                finally
                {
                    if (importer is not null)
                    {
                        try
                        {
                            await importer.DisposeAsync();
                        }
                        catch (Exception ex) when (IsExpectedProtocolException(ex))
                        {
                        }
                    }
                }

                if (tx is not null)
                {
                    if ((flags & 128) != 0 && !conn.IsTransactionFailed)
                    {
                        await tx.CommitAsync();
                    }
                    else
                    {
                        await tx.RollbackAsync();
                    }
                }
            }
            catch (Exception ex) when (IsExpectedProtocolException(ex))
            {
            }
            finally
            {
                if (tx is not null)
                {
                    try { await tx.DisposeAsync(); }
                    catch (Exception ex) when (IsExpectedProtocolException(ex)) { }
                }
            }

            // CRITICAL POST-COPY INVARIANT:
            // If PgConnection still claims IsReadyForPool == true, then:
            //   1. Server MUST NOT still be in COPY IN mode.
            //   2. Stream MUST NOT have unread response bytes left over.
            //   3. A sentinel probe query MUST succeed with exact nonce on an idle ('I') connection!
            if (conn.IsReadyForPool)
            {
                if (stream.IsInCopyMode)
                {
                    throw new InvalidOperationException(
                        "COPY PROTOCOL DESYNC: PgConnection.IsReadyForPool == true while server is still in COPY IN mode!");
                }

                if (stream.HasUnreadResponseBytes)
                {
                    throw new InvalidOperationException(
                        "COPY PROTOCOL DESYNC: PgConnection.IsReadyForPool == true while unread response bytes remain!");
                }

                var probeNonce = nonce.Next();
                var probeRows = await conn.QueryAsync(MakeProbeSql(probeNonce));
                AssertProbeResult(probeRows, probeNonce, "Submachines.CopyPostProbe");
            }
        }
        finally
        {
            await conn.DisposeAsync();
        }
    }

    private static PgParameter BuildCopyParameter(byte selector) =>
        (selector % 19) switch
        {
            0 => PgParameter.Create(PgType.Boolean, (selector & 16) != 0),
            1 => PgParameter.Create(PgType.Smallint, (short)(selector - 128)),
            2 => PgParameter.Create(PgType.Integer, (int)selector),
            3 => PgParameter.Create(PgType.Bigint, (long)selector * 1_000_000L),
            4 => PgParameter.Create(PgType.Real, 1.25f),
            5 => PgParameter.Create(PgType.DoublePrecision, -3.5),
            6 => PgParameter.Create(PgType.Numeric, 123.45m),
            7 => PgParameter.Create(PgType.Text, "copy-text-é"),
            8 => PgParameter.Create(PgType.Bytea, new byte[] { 0xDE, 0xAD, selector }),
            9 => PgParameter.Create(PgType.Uuid, Guid.Parse("12345678-1234-5678-9012-123456789abc")),
            10 => PgParameter.Create(PgType.Date, new DateOnly(2026, 6, 15)),
            11 => PgParameter.Create(PgType.Time, new TimeOnly(12, 34, 56)),
            12 => PgParameter.Create(PgType.Timestamp, new DateTime(2026, 6, 15, 12, 34, 56, DateTimeKind.Unspecified)),
            13 => PgParameter.Create(PgType.TimestampTz, new DateTimeOffset(2026, 6, 15, 12, 34, 56, TimeSpan.Zero)),
            14 => PgParameter.Create(PgType.Interval, new PgInterval(0, 1, 2, 0, 0, 3, 400)),
            15 => PgParameter.Create(PgType.Jsonb, "{\"a\":1}"),
            16 => PgParameter.Create(PgType.IntegerArray, new int?[] { 1, null, 3 }),
            17 => PgParameter.Create(PgType.Money, "$12.34"), // text-only or unsupported -> NotSupportedException
            _ => new PgParameter(new PgType(99999, "custom_unknown"), SqlValue.From("x"), PgParameterFormat.Text),
        };

    // =========================================================================
    // Mode 3: PgSqlText & PgAdoReaderFactory.CanExecuteNonQuery SQL Lexer
    // =========================================================================
    private static void RunSqlLexerMode(ReadOnlySpan<byte> data)
    {
        // Part A: Raw UTF-8 fuzzing
        var rawSql = Encoding.UTF8.GetString(data);
        var rawMulti = PgSqlText.HasMultipleStatements(rawSql);
        var rawSingle = PgSqlText.IsSingleStatement(rawSql);
        if (rawMulti && rawSingle)
        {
            throw new InvalidOperationException(
                $"PgSqlText CONTRADICTION: raw SQL has both HasMultipleStatements=true and IsSingleStatement=true: '{rawSql}'");
        }

        _ = PgSqlText.GetLeadingKeyword(rawSql);
        var rawCanNonQuery = PgAdoReaderFactory.Instance.CanExecuteNonQuery(rawSql, s_emptyAdoParams);
        if (rawCanNonQuery && rawMulti)
        {
            throw new InvalidOperationException(
                $"PgAdoReaderFactory CONTRADICTION: CanExecuteNonQuery=true on multi-statement SQL: '{rawSql}'");
        }

        if (data.Length < 4)
        {
            return;
        }

        // Part B: Structured SQL oracle with dollar quotes, nested block comments, line comments,
        // E'...' escapes, doubled quotes, semicolons, and RETURNING.
        var isNonQuery = (data[0] & 1) != 0;
        var trailingSemicolon = (data[0] & 2) != 0;
        var trailingComment = (data[0] & 4) != 0;
        var keyword = isNonQuery
            ? s_nonQueryKeywords[data[1] % s_nonQueryKeywords.Length]
            : s_queryKeywords[data[1] % s_queryKeywords.Length];

        var sb = new StringBuilder(256);

        // Leading whitespace & comments (all containing semicolons that MUST be ignored!)
        var prefixCount = data[2] % 4;
        for (var p = 0; p < prefixCount; p++)
        {
            var pick = data[Math.Min(3 + p, data.Length - 1)] % 4;
            switch (pick)
            {
                case 0: sb.Append("  \t\r\n "); break;
                case 1: sb.Append("-- leading ; SELECT 2;\n"); break;
                case 2: sb.Append("/* leading ; /* nested ; */ ; */ "); break;
                default: sb.Append("-- cr comment;\r"); break;
            }
        }

        sb.Append(keyword);
        sb.Append(" tbl SET x = ");

        // Body fragments: all valid PG tokens with semicolons safely inside quotes/comments
        var bodyStart = Math.Min(3 + prefixCount, data.Length);
        var fragCount = Math.Min(data.Length - bodyStart, 6);
        for (var f = 0; f < fragCount; f++)
        {
            if (f > 0) sb.Append(" || ");
            switch (data[bodyStart + f] % 11)
            {
                case 0: sb.Append("'semi;colon''escaped'"); break;
                case 1: sb.Append("E'esc\\';still;in;lit\\\\'"); break;
                case 2: sb.Append("e'lower\\';semi\\\\'"); break;
                case 3: sb.Append("\"col;name\"\"quoted\""); break;
                case 4: sb.Append("$$dollar;semi;SELECT 2;$$"); break;
                case 5: sb.Append("$tag_1$nested;$$;semi;$tag_2$;$tag_1$"); break;
                case 6: sb.Append("/* outer ; /* inner ; */ ; */ 1"); break;
                case 7: sb.Append("-- inline ; comment\n 2"); break;
                case 8: sb.Append("foo$bar"); break;
                case 9: sb.Append("$1"); break;
                default: sb.Append("fooE'not_escape;still_single'"); break;
            }
        }

        if (fragCount == 0)
        {
            sb.Append('1');
        }

        if (trailingSemicolon)
        {
            sb.Append(';');
        }

        if (trailingComment)
        {
            sb.Append(" /* trail ; */ -- end;\n");
        }

        var singleSql = sb.ToString();

        // Oracle 1: Leading keyword must match
        var gotKeyword = PgSqlText.GetLeadingKeyword(singleSql);
        if (!gotKeyword.Equals(keyword, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"PgSqlText KEYWORD BUG: expected '{keyword}', got '{gotKeyword.ToString()}' for SQL: {singleSql}");
        }

        // Oracle 2: Semicolons inside dollar quotes / comments / string literals MUST NOT split the statement!
        if (!PgSqlText.IsSingleStatement(singleSql) || PgSqlText.HasMultipleStatements(singleSql))
        {
            throw new InvalidOperationException(
                $"PgSqlText FALSE SPLIT BUG: single statement misclassified for SQL: {singleSql}");
        }

        var canNonQuerySingle = PgAdoReaderFactory.Instance.CanExecuteNonQuery(singleSql, s_emptyAdoParams);
        if (canNonQuerySingle != isNonQuery)
        {
            throw new InvalidOperationException(
                $"PgAdoReaderFactory ROUTING BUG: expected CanExecuteNonQuery={isNonQuery}, got {canNonQuerySingle} for SQL: {singleSql}");
        }

        // Oracle 3: Appending a real second statement MUST yield HasMultipleStatements=true, IsSingleStatement=false, CanExecuteNonQuery=false!
        var twoStmtSql = trailingSemicolon
            ? singleSql + " SELECT 1"
            : singleSql + "; SELECT 1";
        if (!PgSqlText.HasMultipleStatements(twoStmtSql) || PgSqlText.IsSingleStatement(twoStmtSql))
        {
            throw new InvalidOperationException(
                $"PgSqlText MISSED MULTI-STATEMENT BUG: two-statement SQL misclassified: {twoStmtSql}");
        }

        if (PgAdoReaderFactory.Instance.CanExecuteNonQuery(twoStmtSql, s_emptyAdoParams))
        {
            throw new InvalidOperationException(
                $"PgAdoReaderFactory MULTI-STATEMENT BUG: CanExecuteNonQuery returned true for 2-statement SQL: {twoStmtSql}");
        }

        // Oracle 4: Adding RETURNING must disable CanExecuteNonQuery!
        if (!trailingSemicolon && !trailingComment)
        {
            var returningSql = singleSql + " RETURNING id";
            if (PgAdoReaderFactory.Instance.CanExecuteNonQuery(returningSql, s_emptyAdoParams))
            {
                throw new InvalidOperationException(
                    $"PgAdoReaderFactory RETURNING BUG: CanExecuteNonQuery returned true for RETURNING SQL: {returningSql}");
            }
        }
    }

    // =========================================================================
    // Shared helpers & tailored synthetic PG streams
    // =========================================================================
    private static PgConnectOptions CreateConnectOptions() =>
        new()
        {
            Host = FastFailCancelUnixDir,
            Port = 5432,
            Username = "fuzzuser",
            Password = "fuzzpassword",
            Database = "fuzzdb",
            ConnectTimeout = TimeSpan.FromMilliseconds(20),
            PipeliningLimit = 1,
            CachePreparedStatements = false,
            StringCacheCapacity = 16,
            Utf8BytesCacheCapacity = 16,
        };

    private static string MakeProbeSql(int nonce) =>
        string.Create(CultureInfo.InvariantCulture, $"{ProbePrefix}{nonce}*/ {nonce}");

    private static void AssertProbeResult(SqlRowSet rows, int expectedNonce, string source)
    {
        if (rows.Count != 1 || rows.Columns.Count != 1 || rows[0].IsNull(0))
        {
            throw new InvalidOperationException(
                $"SUBMACHINE POOL POISONING ({source}): probe {expectedNonce} returned {rows.Count} rows, {rows.Columns.Count} cols.");
        }

        var actual = rows[0].GetInt32(0);
        if (actual != expectedNonce)
        {
            throw new InvalidOperationException(
                $"SUBMACHINE POOL POISONING ({source}): probe expected nonce {expectedNonce}, got {actual}.");
        }
    }

    private static bool IsExpectedProtocolException(Exception ex) =>
        !(ex is InvalidOperationException ioe &&
            (ioe.Message.StartsWith("CURSOR ", StringComparison.Ordinal) ||
             ioe.Message.StartsWith("COPY ", StringComparison.Ordinal) ||
             ioe.Message.StartsWith("SUBMACHINE ", StringComparison.Ordinal) ||
             ioe.Message.StartsWith("SUBSCRIBER ", StringComparison.Ordinal))) &&
        (ex is PgException or
            SqlClientException or
            InvalidDataException or
            EndOfStreamException or
            IOException or
            InvalidOperationException or
            ArgumentException or
            NotSupportedException or
            OperationCanceledException or
            ObjectDisposedException ||
        (ex is AggregateException agg &&
            agg.InnerExceptions.Count > 0 &&
            agg.InnerExceptions.All(IsExpectedProtocolException)));

    private sealed class NonceCounter(int start)
    {
        private int _value = start;
        public int Next() => Interlocked.Increment(ref _value);
    }

    private sealed class SharedScriptCursor(ReadOnlyMemory<byte> data)
    {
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

    // -------------------------------------------------------------------------
    // Cursor-aware PG Server Stream (handles PortalSuspended 's', CommandComplete 'C', Close 'P')
    // -------------------------------------------------------------------------
    private sealed class CursorPgServerStream : Stream
    {
        private static readonly byte[] s_authOk = FuzzHelpers.Frame((byte)'R', FuzzHelpers.Int32BE(0));
        private static readonly byte[] s_backendKey = FuzzHelpers.Frame((byte)'K', FuzzHelpers.Join(FuzzHelpers.Int32BE(11), FuzzHelpers.Int32BE(22)));
        private static readonly byte[] s_parseComplete = FuzzHelpers.Frame((byte)'1', []);
        private static readonly byte[] s_bindComplete = FuzzHelpers.Frame((byte)'2', []);
        private static readonly byte[] s_closeComplete = FuzzHelpers.Frame((byte)'3', []);
        private static readonly byte[] s_portalSuspended = FuzzHelpers.Frame((byte)'s', []);
        private static readonly byte[] s_emptyQuery = FuzzHelpers.Frame((byte)'I', []);
        private static readonly byte[] s_notice = FuzzHelpers.Frame((byte)'N', Encoding.UTF8.GetBytes("SNOTICE\0C00000\0Mcursor notice\0\0"));
        private static readonly byte[] s_paramDesc1Int = FuzzHelpers.Frame((byte)'t', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.Int32BE(23)));
        private static readonly byte[] s_rowDescTextInt = FuzzHelpers.Frame((byte)'T', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 0)));
        private static readonly byte[] s_rowDescBinInt = FuzzHelpers.Frame((byte)'T', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 1)));
        private static readonly byte[] s_cmdBegin = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("BEGIN"));
        private static readonly byte[] s_cmdCommit = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COMMIT"));
        private static readonly byte[] s_cmdRollback = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("ROLLBACK"));
        private static readonly byte[] s_cmdSelect1 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 1"));
        private static readonly byte[] s_errRecoverable = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C42601\0Mcursor error\0\0"));
        private static readonly byte[] s_errFailedTx = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C25P02\0Mtx aborted\0\0"));
        private static readonly byte[] s_errFatal = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mcursor fatal\0\0"));
        private static readonly byte[] s_readyIdle = FuzzHelpers.Frame((byte)'Z', [(byte)'I']);
        private static readonly byte[] s_readyTx = FuzzHelpers.Frame((byte)'Z', [(byte)'T']);
        private static readonly byte[] s_readyFailedTx = FuzzHelpers.Frame((byte)'Z', [(byte)'E']);

        private readonly object _gate = new();
        private readonly SharedScriptCursor _script;
        private readonly int _chunkMode;
        private readonly Dictionary<string, int> _portalRemaining = new(StringComparer.Ordinal);
        private byte[] _inBuf = new byte[512];
        private int _inLen;
        private byte[] _outBuf = new byte[1024];
        private int _outReadPos;
        private int _outWritePos;
        private bool _awaitingStartup;
        private byte _txStatus = (byte)'I';
        private bool _inErrorState;
        private bool _faultEof;
        private bool _disposed;

        public CursorPgServerStream(SharedScriptCursor script, int chunkMode, bool awaitingStartup)
        {
            _script = script;
            _chunkMode = chunkMode & 7;
            _awaitingStartup = awaitingStartup;
        }

        public bool RequireIdleOnProbe { get; set; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || buffer.IsEmpty) return 0;
                var avail = _outWritePos - _outReadPos;
                if (avail <= 0) return 0;
                var chunk = _chunkMode switch { 0 => avail, 1 => 1, 2 => 2, 3 => 5, _ => Math.Min(avail, 17) };
                var toCopy = Math.Min(Math.Min(buffer.Length, avail), chunk);
                _outBuf.AsSpan(_outReadPos, toCopy).CopyTo(buffer);
                _outReadPos += toCopy;
                if (_outReadPos == _outWritePos) { _outReadPos = 0; _outWritePos = 0; }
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
                if (_disposed || _faultEof || buffer.IsEmpty) return;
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
            lock (_gate) { _disposed = true; _faultEof = true; }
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
                    var len = BinaryPrimitives.ReadInt32BigEndian(_inBuf.AsSpan(offset, 4));
                    if (len < 8 || _inLen - offset < len) break;
                    offset += len;
                    _awaitingStartup = false;
                    Enqueue(s_authOk);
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

                switch (msgType)
                {
                    case (byte)'X': _faultEof = true; break;
                    case (byte)'Q': HandleSimpleQueryLocked(ReadCString(payload, out _)); break;
                    case (byte)'P':
                        if (!_inErrorState) Enqueue(s_parseComplete);
                        break;
                    case (byte)'B':
                        if (!_inErrorState)
                        {
                            var portal = ReadCString(payload, out _);
                            _script.TryNext(out var b);
                            _portalRemaining[portal] = 1 + (b % 7);
                            Enqueue(s_bindComplete);
                        }

                        break;
                    case (byte)'D':
                        if (!_inErrorState && payload.Length >= 2)
                        {
                            if (payload[0] == (byte)'S') Enqueue(s_paramDesc1Int);
                            Enqueue(s_rowDescBinInt);
                        }

                        break;
                    case (byte)'E':
                        if (!_inErrorState) HandleExecutePortalLocked(payload);
                        break;
                    case (byte)'C':
                        if (!_inErrorState)
                        {
                            if (payload.Length >= 2 && payload[0] == (byte)'P')
                            {
                                _portalRemaining.Remove(ReadCString(payload[1..], out _));
                            }

                            Enqueue(s_closeComplete);
                        }

                        break;
                    case (byte)'S':
                        _inErrorState = false;
                        EnqueueReadyForQuery();
                        break;
                }
            }

            if (offset > 0)
            {
                var rem = _inLen - offset;
                if (rem > 0) _inBuf.AsSpan(offset, rem).CopyTo(_inBuf);
                _inLen = rem;
            }
        }

        private void HandleSimpleQueryLocked(string sql)
        {
            if (TryExtractProbe(sql, out var probeNonce))
            {
                if (RequireIdleOnProbe && _txStatus != (byte)'I')
                {
                    throw new InvalidOperationException(
                        $"CURSOR POOL POISONING: Sentinel probe ran in tx state '{(char)_txStatus}' instead of 'I'.");
                }

                Enqueue(s_rowDescTextInt);
                var utf8 = Encoding.UTF8.GetBytes(probeNonce.ToString(CultureInfo.InvariantCulture));
                Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(utf8)));
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.StartsWith("BEGIN", StringComparison.OrdinalIgnoreCase))
            {
                _txStatus = (byte)'T';
                Enqueue(s_cmdBegin);
                EnqueueReadyForQuery();
            }
            else if (sql.Equals("COMMIT", StringComparison.OrdinalIgnoreCase))
            {
                _txStatus = (byte)'I';
                Enqueue(s_cmdCommit);
                EnqueueReadyForQuery();
            }
            else if (sql.Equals("ROLLBACK", StringComparison.OrdinalIgnoreCase))
            {
                _txStatus = (byte)'I';
                Enqueue(s_cmdRollback);
                EnqueueReadyForQuery();
            }
            else if (_txStatus == (byte)'E')
            {
                Enqueue(s_errFailedTx);
                EnqueueReadyForQuery();
            }
            else
            {
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
            }
        }

        private void HandleExecutePortalLocked(ReadOnlySpan<byte> payload)
        {
            var portal = ReadCString(payload, out var next);
            var maxRows = payload.Length >= next + 4
                ? BinaryPrimitives.ReadInt32BigEndian(payload.Slice(next, 4))
                : 0;
            if (_txStatus == (byte)'E')
            {
                _inErrorState = true;
                Enqueue(s_errFailedTx);
                return;
            }

            _script.TryNext(out var action);
            if ((action & 64) != 0) Enqueue(s_notice);

            switch (action & 15)
            {
                case 10: // Recoverable ERROR on portal fetch
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    _inErrorState = true;
                    Enqueue(s_errRecoverable);
                    return;

                case 11: // FATAL
                    _inErrorState = true;
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    return;

                case 12: // Malformed: no 'C' or 's' before Sync's 'Z'
                    return;

                case 13: // Unexpected frame
                    Enqueue(FuzzHelpers.Frame((byte)'?', [1]));
                    _faultEof = true;
                    return;

                case 14: // EmptyQueryResponse ('I')
                    Enqueue(s_emptyQuery);
                    return;

                case 15: // Truncated EOF mid-row
                    Enqueue([(byte)'D', 0, 0, 0, 10, 0, 1]);
                    _faultEof = true;
                    return;
            }

            var remaining = _portalRemaining.TryGetValue(portal, out var rem) ? rem : 2;
            var toEmit = maxRows > 0 ? Math.Min(Math.Min(maxRows, remaining), 4) : Math.Min(remaining, 4);
            for (var r = 0; r < toEmit; r++)
            {
                Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(FuzzHelpers.Int32BE(r + 10))));
            }

            remaining -= toEmit;
            _portalRemaining[portal] = Math.Max(0, remaining);
            if (remaining > 0 && (action & 15) != 9)
            {
                Enqueue(s_portalSuspended);
            }
            else
            {
                Enqueue(FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString(
                    string.Create(CultureInfo.InvariantCulture, $"SELECT {toEmit}"))));
            }
        }

        private void EnqueueReadyForQuery() =>
            Enqueue(_txStatus switch { (byte)'T' => s_readyTx, (byte)'E' => s_readyFailedTx, _ => s_readyIdle });

        private void Enqueue(ReadOnlySpan<byte> bytes)
        {
            if (_outReadPos > 0 && _outBuf.Length - _outWritePos < bytes.Length)
            {
                var rem = _outWritePos - _outReadPos;
                _outBuf.AsSpan(_outReadPos, rem).CopyTo(_outBuf);
                _outReadPos = 0;
                _outWritePos = rem;
            }

            if (_outBuf.Length - _outWritePos < bytes.Length)
            {
                Array.Resize(ref _outBuf, Math.Max(_outBuf.Length * 2, _outWritePos + bytes.Length));
            }

            bytes.CopyTo(_outBuf.AsSpan(_outWritePos));
            _outWritePos += bytes.Length;
        }
    }

    // -------------------------------------------------------------------------
    // Cancellable async PG Server Stream for PgSubscriber
    // -------------------------------------------------------------------------
    private sealed class SubscriberPgServerStream : Stream
    {
        private static readonly byte[] s_cmdListen = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("LISTEN"));
        private static readonly byte[] s_cmdUnlisten = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("UNLISTEN"));
        private static readonly byte[] s_errRecoverable = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C42601\0Mlisten err\0\0"));
        private static readonly byte[] s_errFatal = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mlisten fatal\0\0"));
        private static readonly byte[] s_readyIdle = FuzzHelpers.Frame((byte)'Z', [(byte)'I']);

        private readonly object _gate = new();
        private readonly SharedScriptCursor _script;
        private readonly int _chunkMode;
        private byte[] _inBuf = new byte[512];
        private int _inLen;
        private byte[] _outBuf = new byte[1024];
        private int _outReadPos;
        private int _outWritePos;
        private TaskCompletionSource? _dataAvailable;
        private bool _eof;
        private bool _disposed;

        public SubscriberPgServerStream(SharedScriptCursor script, int chunkMode)
        {
            _script = script;
            _chunkMode = chunkMode & 7;
        }

        public void PushUnsolicited(ReadOnlySpan<byte> frame)
        {
            TaskCompletionSource? wake;
            lock (_gate)
            {
                if (_disposed || _eof) return;
                EnqueueLocked(frame);
                wake = _dataAvailable;
                _dataAvailable = null;
            }

            wake?.TrySetResult();
        }

        public void SignalEof()
        {
            TaskCompletionSource? wake;
            lock (_gate)
            {
                _eof = true;
                wake = _dataAvailable;
                _dataAvailable = null;
            }

            wake?.TrySetResult();
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (true)
            {
                Task waitTask;
                lock (_gate)
                {
                    if (_disposed || buffer.IsEmpty) return 0;
                    var avail = _outWritePos - _outReadPos;
                    if (avail > 0)
                    {
                        var chunk = _chunkMode switch { 0 => avail, 1 => 1, 2 => 3, _ => Math.Min(avail, 16) };
                        var toCopy = Math.Min(Math.Min(buffer.Length, avail), chunk);
                        _outBuf.AsSpan(_outReadPos, toCopy).CopyTo(buffer.Span);
                        _outReadPos += toCopy;
                        if (_outReadPos == _outWritePos) { _outReadPos = 0; _outWritePos = 0; }
                        return toCopy;
                    }

                    if (_eof) return 0;
                    cancellationToken.ThrowIfCancellationRequested();
                    _dataAvailable ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    waitTask = _dataAvailable.Task;
                }

                await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            TaskCompletionSource? wake = null;
            lock (_gate)
            {
                if (_disposed || _eof || buffer.IsEmpty) return;
                if (_inBuf.Length < _inLen + buffer.Length)
                {
                    Array.Resize(ref _inBuf, Math.Max(_inBuf.Length * 2, _inLen + buffer.Length));
                }

                buffer.CopyTo(_inBuf.AsSpan(_inLen));
                _inLen += buffer.Length;
                ProcessIncomingLocked();
                if (_outWritePos > _outReadPos || _eof)
                {
                    wake = _dataAvailable;
                    _dataAvailable = null;
                }
            }

            wake?.TrySetResult();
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
            TaskCompletionSource? wake;
            lock (_gate)
            {
                _disposed = true;
                _eof = true;
                wake = _dataAvailable;
                _dataAvailable = null;
            }

            wake?.TrySetResult();
            base.Dispose(disposing);
        }

        private void ProcessIncomingLocked()
        {
            var offset = 0;
            while (!_eof && offset + 5 <= _inLen)
            {
                var msgType = _inBuf[offset];
                var msgLen = BinaryPrimitives.ReadInt32BigEndian(_inBuf.AsSpan(offset + 1, 4));
                if (msgLen < 4 || _inLen - offset < 1 + msgLen) break;
                var payload = _inBuf.AsSpan(offset + 5, msgLen - 4);
                offset += 1 + msgLen;

                if (msgType == (byte)'X')
                {
                    _eof = true;
                    break;
                }

                if (msgType == (byte)'Q')
                {
                    var sql = ReadCString(payload, out _);
                    _script.TryNext(out var action);
                    if ((action & 15) == 13)
                    {
                        EnqueueLocked(s_errRecoverable);
                        EnqueueLocked(s_readyIdle);
                    }
                    else if ((action & 15) == 14)
                    {
                        EnqueueLocked(s_errFatal);
                        EnqueueLocked(s_readyIdle);
                        _eof = true;
                    }
                    else
                    {
                        if ((action & 32) != 0)
                        {
                            // Piggyback a notification before CommandComplete!
                            EnqueueLocked(FuzzHelpers.Frame(
                                (byte)'A',
                                FuzzHelpers.Join(FuzzHelpers.Int32BE(55), FuzzHelpers.CString("events"), FuzzHelpers.CString("piggyback"))));
                        }

                        EnqueueLocked(sql.StartsWith("UNLISTEN", StringComparison.OrdinalIgnoreCase) ? s_cmdUnlisten : s_cmdListen);
                        EnqueueLocked(s_readyIdle);
                    }
                }
            }

            if (offset > 0)
            {
                var rem = _inLen - offset;
                if (rem > 0) _inBuf.AsSpan(offset, rem).CopyTo(_inBuf);
                _inLen = rem;
            }
        }

        private void EnqueueLocked(ReadOnlySpan<byte> bytes)
        {
            if (_outReadPos > 0 && _outBuf.Length - _outWritePos < bytes.Length)
            {
                var rem = _outWritePos - _outReadPos;
                _outBuf.AsSpan(_outReadPos, rem).CopyTo(_outBuf);
                _outReadPos = 0;
                _outWritePos = rem;
            }

            if (_outBuf.Length - _outWritePos < bytes.Length)
            {
                Array.Resize(ref _outBuf, Math.Max(_outBuf.Length * 2, _outWritePos + bytes.Length));
            }

            bytes.CopyTo(_outBuf.AsSpan(_outWritePos));
            _outWritePos += bytes.Length;
        }
    }

    // -------------------------------------------------------------------------
    // COPY IN BINARY PG Server Stream
    // -------------------------------------------------------------------------
    private sealed class CopyPgServerStream : Stream
    {
        private static readonly byte[] s_notice = FuzzHelpers.Frame((byte)'N', Encoding.UTF8.GetBytes("SNOTICE\0C00000\0Mcopy notice\0\0"));
        private static readonly byte[] s_rowDescTextInt = FuzzHelpers.Frame((byte)'T', FuzzHelpers.Join(FuzzHelpers.Int16BE(1), FuzzHelpers.ColumnDesc("v", 23, 4, -1, 0)));
        private static readonly byte[] s_cmdBegin = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("BEGIN"));
        private static readonly byte[] s_cmdCommit = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COMMIT"));
        private static readonly byte[] s_cmdRollback = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("ROLLBACK"));
        private static readonly byte[] s_cmdSelect1 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("SELECT 1"));
        private static readonly byte[] s_cmdCopy2 = FuzzHelpers.Frame((byte)'C', FuzzHelpers.CString("COPY 2"));
        private static readonly byte[] s_errRecoverable = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C22P02\0Mcopy data error\0\0"));
        private static readonly byte[] s_errCopyAborted = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SERROR\0VERROR\0C57014\0Mcopy aborted\0\0"));
        private static readonly byte[] s_errFatal = FuzzHelpers.Frame((byte)'E', Encoding.UTF8.GetBytes("SFATAL\0VFATAL\0C57P01\0Mcopy fatal\0\0"));
        private static readonly byte[] s_readyIdle = FuzzHelpers.Frame((byte)'Z', [(byte)'I']);
        private static readonly byte[] s_readyTx = FuzzHelpers.Frame((byte)'Z', [(byte)'T']);
        private static readonly byte[] s_readyFailedTx = FuzzHelpers.Frame((byte)'Z', [(byte)'E']);

        private readonly object _gate = new();
        private readonly SharedScriptCursor _script;
        private readonly int _chunkMode;
        private byte[] _inBuf = new byte[512];
        private int _inLen;
        private byte[] _outBuf = new byte[1024];
        private int _outReadPos;
        private int _outWritePos;
        private byte _txStatus = (byte)'I';
        private bool _inCopyMode;
        private bool _faultEof;
        private bool _disposed;

        public CopyPgServerStream(SharedScriptCursor script, int chunkMode)
        {
            _script = script;
            _chunkMode = chunkMode & 7;
        }

        public bool RequireIdleOnProbe { get; set; }
        public int LastNegotiatedColumnCount { get; private set; }

        public bool IsInCopyMode
        {
            get { lock (_gate) return _inCopyMode; }
        }

        public bool HasUnreadResponseBytes
        {
            get { lock (_gate) return _outWritePos > _outReadPos; }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            lock (_gate)
            {
                if (_disposed || buffer.IsEmpty) return 0;
                var avail = _outWritePos - _outReadPos;
                if (avail <= 0) return 0;
                var chunk = _chunkMode switch { 0 => avail, 1 => 1, 2 => 2, 3 => 5, _ => Math.Min(avail, 19) };
                var toCopy = Math.Min(Math.Min(buffer.Length, avail), chunk);
                _outBuf.AsSpan(_outReadPos, toCopy).CopyTo(buffer);
                _outReadPos += toCopy;
                if (_outReadPos == _outWritePos) { _outReadPos = 0; _outWritePos = 0; }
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
                if (_disposed || _faultEof || buffer.IsEmpty) return;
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
            lock (_gate) { _disposed = true; _faultEof = true; }
            base.Dispose(disposing);
        }

        private void ProcessIncomingLocked()
        {
            var offset = 0;
            while (!_faultEof && offset + 5 <= _inLen)
            {
                var msgType = _inBuf[offset];
                var msgLen = BinaryPrimitives.ReadInt32BigEndian(_inBuf.AsSpan(offset + 1, 4));
                if (msgLen < 4 || _inLen - offset < 1 + msgLen) break;
                var payload = _inBuf.AsSpan(offset + 5, msgLen - 4);
                offset += 1 + msgLen;

                switch (msgType)
                {
                    case (byte)'X':
                        _faultEof = true;
                        break;

                    case (byte)'Q':
                        HandleQueryLocked(ReadCString(payload, out _));
                        break;

                    case (byte)'d': // CopyData
                        if (!_inCopyMode)
                        {
                            throw new InvalidOperationException("COPY PROTOCOL DESYNC: Client sent CopyData ('d') outside COPY IN mode!");
                        }

                        break;

                    case (byte)'c': // CopyDone
                        HandleCopyDoneLocked();
                        break;

                    case (byte)'f': // CopyFail
                        HandleCopyFailLocked();
                        break;
                }
            }

            if (offset > 0)
            {
                var rem = _inLen - offset;
                if (rem > 0) _inBuf.AsSpan(offset, rem).CopyTo(_inBuf);
                _inLen = rem;
            }
        }

        private void HandleQueryLocked(string sql)
        {
            if (TryExtractProbe(sql, out var probeNonce))
            {
                if (_inCopyMode)
                {
                    throw new InvalidOperationException("COPY PROTOCOL DESYNC: Sentinel probe 'Q' received while server still in COPY IN mode!");
                }

                if (RequireIdleOnProbe && _txStatus != (byte)'I')
                {
                    throw new InvalidOperationException($"COPY POOL POISONING: Sentinel probe ran in tx state '{(char)_txStatus}' instead of 'I'.");
                }

                Enqueue(s_rowDescTextInt);
                var utf8 = Encoding.UTF8.GetBytes(probeNonce.ToString(CultureInfo.InvariantCulture));
                Enqueue(FuzzHelpers.Frame((byte)'D', FuzzHelpers.DataRowPayload(utf8)));
                Enqueue(s_cmdSelect1);
                EnqueueReadyForQuery();
                return;
            }

            if (sql.StartsWith("BEGIN", StringComparison.OrdinalIgnoreCase))
            {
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

            if (sql.StartsWith("COPY ", StringComparison.OrdinalIgnoreCase))
            {
                HandleCopyStartLocked();
                return;
            }

            Enqueue(s_cmdSelect1);
            EnqueueReadyForQuery();
        }

        private void HandleCopyStartLocked()
        {
            _script.TryNext(out var action);
            if ((action & 64) != 0) Enqueue(s_notice);

            switch (action & 15)
            {
                case 0: // Valid binary COPY with 0 columns
                    EmitCopyInResponseLocked(overallFormat: 1, colCount: 0, colFormat: 1);
                    break;
                case 1:
                case 2:
                case 3:
                case 4:
                case 5:
                case 6: // Valid binary COPY with 1..6 columns
                    EmitCopyInResponseLocked(overallFormat: 1, colCount: (short)(action & 15), colFormat: 1);
                    break;
                case 7: // Overall format 0 (text instead of binary -> InvalidDataException)
                    EmitCopyInResponseLocked(overallFormat: 0, colCount: 1, colFormat: 0);
                    break;
                case 8: // Negative column count -> InvalidDataException
                    Enqueue(FuzzHelpers.Frame((byte)'G', FuzzHelpers.Join([1], FuzzHelpers.Int16BE(-1))));
                    break;
                case 9: // Non-binary column format -> InvalidDataException
                    EmitCopyInResponseLocked(overallFormat: 1, colCount: 2, colFormat: 0);
                    break;
                case 10: // Truncated CopyInResponse claiming 32767 columns -> InvalidDataException
                    Enqueue(FuzzHelpers.Frame((byte)'G', FuzzHelpers.Join([1], FuzzHelpers.Int16BE(short.MaxValue), FuzzHelpers.Int16BE(1))));
                    break;
                case 11: // Recoverable ErrorResponse + ReadyForQuery (e.g. table does not exist)
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    break;
                case 12: // ReadyForQuery without ErrorResponse or 'G'
                    EnqueueReadyForQuery();
                    break;
                case 13: // FATAL + ReadyForQuery + EOF
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    break;
                case 14: // Unexpected message type
                    Enqueue(FuzzHelpers.Frame((byte)'?', [1]));
                    _faultEof = true;
                    break;
                default: // EOF
                    _faultEof = true;
                    break;
            }
        }

        private void EmitCopyInResponseLocked(byte overallFormat, short colCount, short colFormat)
        {
            List<byte[]> parts = [[overallFormat], FuzzHelpers.Int16BE(colCount)];
            for (var i = 0; i < colCount; i++)
            {
                parts.Add(FuzzHelpers.Int16BE(colFormat));
            }

            Enqueue(FuzzHelpers.Frame((byte)'G', FuzzHelpers.Join([.. parts])));
            if (overallFormat == 1 && colCount >= 0 && (colCount == 0 || colFormat == 1))
            {
                _inCopyMode = true;
                LastNegotiatedColumnCount = colCount;
            }
        }

        private void HandleCopyDoneLocked()
        {
            _inCopyMode = false;
            _script.TryNext(out var action);
            if ((action & 64) != 0) Enqueue(s_notice);

            switch (action & 7)
            {
                case 0:
                case 1:
                case 2: // Clean CommandComplete + ReadyForQuery
                    Enqueue(s_cmdCopy2);
                    EnqueueReadyForQuery();
                    break;
                case 3: // Recoverable ErrorResponse + ReadyForQuery
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    Enqueue(s_errRecoverable);
                    EnqueueReadyForQuery();
                    break;
                case 4: // FATAL ErrorResponse + ReadyForQuery + EOF!
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    break;
                case 5: // FATAL ErrorResponse + EOF (no ReadyForQuery)
                    Enqueue(s_errFatal);
                    _faultEof = true;
                    break;
                case 6: // Unexpected completion message
                    Enqueue(FuzzHelpers.Frame((byte)'?', [9]));
                    _faultEof = true;
                    break;
                default: // Abrupt EOF
                    _faultEof = true;
                    break;
            }
        }

        private void HandleCopyFailLocked()
        {
            _inCopyMode = false;
            _script.TryNext(out var action);
            switch (action & 3)
            {
                case 0:
                case 1:
                    if (_txStatus == (byte)'T') _txStatus = (byte)'E';
                    Enqueue(s_errCopyAborted);
                    EnqueueReadyForQuery();
                    break;
                case 2:
                    Enqueue(s_errFatal);
                    EnqueueReadyForQuery();
                    _faultEof = true;
                    break;
                default:
                    _faultEof = true;
                    break;
            }
        }

        private void EnqueueReadyForQuery() =>
            Enqueue(_txStatus switch { (byte)'T' => s_readyTx, (byte)'E' => s_readyFailedTx, _ => s_readyIdle });

        private void Enqueue(ReadOnlySpan<byte> bytes)
        {
            if (_outReadPos > 0 && _outBuf.Length - _outWritePos < bytes.Length)
            {
                var rem = _outWritePos - _outReadPos;
                _outBuf.AsSpan(_outReadPos, rem).CopyTo(_outBuf);
                _outReadPos = 0;
                _outWritePos = rem;
            }

            if (_outBuf.Length - _outWritePos < bytes.Length)
            {
                Array.Resize(ref _outBuf, Math.Max(_outBuf.Length * 2, _outWritePos + bytes.Length));
            }

            bytes.CopyTo(_outBuf.AsSpan(_outWritePos));
            _outWritePos += bytes.Length;
        }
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
