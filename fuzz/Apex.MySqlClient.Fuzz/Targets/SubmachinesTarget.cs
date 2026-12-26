using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Data;
using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Multi-mode fuzzer for Wave 3 MySQL protocol sub-machines:
/// <list type="bullet">
///   <item><b>Mode 0</b>: <see cref="MySqlCursor"/> &amp; pooled <c>LeaseCursor</c> (binary &amp; text, multi-result <c>ResultSequence</c> transitions, fetch-size edge cases, early dispose, faults, sentinel probe).</item>
///   <item><b>Mode 1</b>: <c>LOCAL INFILE</c> (<c>0xFB</c>) security &amp; protocol state machine (strict zero-exfiltration canary invariant when <c>AllowLoadLocalInfile=false</c>, chained <c>MoreResultsExist</c> + nested <c>0xFB</c>, <c>LocalInfileFileException</c> unwrapping, sentinel probe).</item>
///   <item><b>Mode 2</b>: <see cref="MySqlAdoReaderFactory.CanExecuteNonQuery"/> &amp; <see cref="ApexSqlText"/> SQL lexer (raw UTF-8 + structured multi-statement &amp; MySQL comment/quoting invariant).</item>
/// </list>
/// </summary>
internal static class SubmachinesTarget
{
    private const string CanaryPath = "/tmp/apex-mysql-fuzz-canary.txt";
    private const string CanarySecret = "APEX_CANARY_SECRET_9f8a7b6c5d4e";
    private static readonly byte[] s_canarySecretBytes = Encoding.ASCII.GetBytes(CanarySecret);
    private static readonly byte[] s_canaryPathBytes = Encoding.UTF8.GetBytes(CanaryPath);
    private static readonly Lock s_canaryInitGate = new();
    private static volatile bool s_canaryReady;

    private static readonly int[][] s_chunkPatterns =
    [
        [4096],
        [1],
        [3, 7, 1, 19],
        [13, 2, 64],
    ];

    private static readonly int[] s_openFetchSizes = [-1, 0, 1, 2, 10, 256, int.MaxValue];
    private static readonly int[] s_readCounts = [-1, 0, 1, 2, 5, 10, int.MaxValue];

    private static readonly string[] s_nonQueryKeywords =
    [
        "INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER", "DROP",
        "TRUNCATE", "GRANT", "REVOKE", "SET", "DO", "LOCK", "UNLOCK", "RENAME",
    ];

    private static readonly string[] s_leadingComments =
    [
        "",
        "   \t\r\n",
        "# hash comment\n",
        "-- line comment\n",
        "-- line cr\r",
        "/* block ; comment */ ",
        "/* c1 */ # c2\n-- c3\n",
        "/*!50000 */ ",
    ];

    private static readonly string[] s_safeSqlFragments =
    [
        "INTO t VALUES (1)",
        "t SET a = 'hello;world'",
        "t SET a = 'esc\\'semi;here'",
        "t SET a = 'double''quote;here'",
        "t SET a = 'backslash\\\\'",
        "t SET a = \"double;quoted\"",
        "t SET `col;name` = 1",
        "t SET `tick``id` = 2",
        "t SET a = 1 /* ; in comment */",
        "t SET a = 1 # ; in hash\n",
        "t SET a = 1 -- ; in dash\n",
        "t SET a = 1--2",
    ];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        var mode = data[0] % 3;
        var body = data[1..];

        switch (mode)
        {
            case 0:
                RunCursorMode(body);
                break;
            case 1:
                RunLocalInfileMode(body);
                break;
            default:
                RunSqlLexerMode(body);
                break;
        }
    }

    // =========================================================================
    // MODE 0: MySqlCursor & LeaseCursor
    // =========================================================================

    private static void RunCursorMode(ReadOnlySpan<byte> body)
    {
        if (body.Length < 2)
        {
            return;
        }

        var cfg0 = body[0];
        var cfg1 = body[1];
        var scriptBytes = body[2..].ToArray();

        RunCursorWithWatchdogAsync(cfg0, cfg1, scriptBytes).GetAwaiter().GetResult();
    }

    private static async Task RunCursorWithWatchdogAsync(byte cfg0, byte cfg1, byte[] scriptBytes)
    {
        try
        {
            await RunCursorModeAsync(cfg0, cfg1, scriptBytes)
                .WaitAsync(TimeSpan.FromSeconds(2))
                .ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new FuzzInvariantException("SUBMACHINES CURSOR DEADLOCK DETECTED: exceeded 2s watchdog.", ex);
        }
    }

    private static async Task RunCursorModeAsync(byte cfg0, byte cfg1, byte[] scriptBytes)
    {
        var chunkPattern = s_chunkPatterns[cfg0 & 0x03];
        var deprecateEof = (cfg0 & 0x04) != 0;
        var cachePrepared = (cfg0 & 0x08) != 0;
        var queryCancel = (cfg0 & 0x10) != 0
            ? MySqlQueryCancellation.CloseConnection
            : MySqlQueryCancellation.Disabled;
        var maxPoolSize = (cfg0 & 0x20) != 0 ? 2 : 1;

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzz",
            Password = "secret",
            Database = "test",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = false,
            AllowMultiStatements = true,
            CachePreparedStatements = cachePrepared,
            PreparedStatementCacheSize = 2,
            PipeliningLimit = 1,
            QueryCancellation = queryCancel,
        };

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

        var pool = new SqlConnectionPool<MySqlConnection>(
            new SqlPoolOptions
            {
                MaximumSize = maxPoolSize,
                AcquisitionTimeout = Timeout.InfiniteTimeSpan,
                IdleTimeout = Timeout.InfiniteTimeSpan,
                MaximumLifetime = Timeout.InfiniteTimeSpan,
                CleanerPeriod = TimeSpan.Zero,
            },
            Factory,
            static conn => conn.IsReadyForPool);

        var nonce = 300_000;
        var cursor = new ScriptCursor(scriptBytes, cfg0, cfg1);
        var steps = Math.Clamp(Math.Max(2, scriptBytes.Length / 4), 2, 6);

        try
        {
            for (var s = 0; s < steps; s++)
            {
                var fetchByte = cursor.NextByte();
                var respByte = cursor.NextByte();
                var argByte = cursor.NextByte();
                var extraByte = cursor.NextByte();

                coordinator.ResetForNextStep();
                await ExecuteCursorStepAsync(pool, coordinator, registry, fetchByte, respByte, argByte, extraByte)
                    .ConfigureAwait(false);

                coordinator.ResetForNextStep();
                await VerifyPoolSentinelAsync(pool, coordinator, registry, maxPoolSize, () => ++nonce)
                    .ConfigureAwait(false);
            }
        }
        finally
        {
            coordinator.ResetForNextStep();
            await pool.DisposeAsync().ConfigureAwait(false);
        }

        if (pool.Size != 0)
        {
            throw new FuzzInvariantException($"Cursor pool hygiene violation: pool.Size={pool.Size} after DisposeAsync.");
        }

        foreach (var (tag, (conn, stream)) in registry)
        {
            if (!stream.IsDisposed || conn.IsUsable)
            {
                throw new FuzzInvariantException(
                    $"Cursor pool hygiene violation on '{tag}': streamDisposed={stream.IsDisposed}, isUsable={conn.IsUsable}.");
            }
        }
    }

    private static async Task ExecuteCursorStepAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ScriptedServerCoordinator coordinator,
        ConcurrentDictionary<string, (MySqlConnection Conn, ScriptedMySqlServerStream Stream)> registry,
        byte fetchByte,
        byte respByte,
        byte argByte,
        byte extraByte)
    {
        var openFetchSize = s_openFetchSizes[fetchByte % s_openFetchSizes.Length];
        var useTextDirectCursor = (fetchByte & 0x40) != 0;
        var disposeLeaseFirst = (fetchByte & 0x80) != 0 && !useTextDirectCursor;
        var plan = DecodeCursorResponsePlan(respByte, argByte);
        var cancelMode = (extraByte & 0x03); // 0=none, 1=mid-read, 2=after-first-page, 3=pre-canceled

        using var cts = new CancellationTokenSource();
        if (cancelMode == 3)
        {
            cts.Cancel();
        }
        else if (cancelMode == 1)
        {
            coordinator.ArmMidReadCancel(cts, afterReads: 1 + ((extraByte >> 2) & 0x03), eofAfterCancel: (extraByte & 0x10) != 0);
        }

        var ct = cancelMode == 0 ? CancellationToken.None : cts.Token;

        var lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
        ISqlPreparedStatement? stmt = null;
        ISqlCursor? sqlCursor = null;
        try
        {
            if (useTextDirectCursor)
            {
                // Drive MySqlCursor directly over a text MySqlRowReader (exercises text cursor + ResultSequence transitions!)
                if (!registry.TryGetValue(lease.DatabaseMetadata.FullVersion, out var entry))
                {
                    throw new FuzzInvariantException("Missing connection in cursor registry.");
                }

                var validFetch = openFetchSize <= 0 ? 2 : openFetchSize;
                coordinator.EnqueueResponse(plan);
                var rawReader = (MySqlConnection.MySqlRowReader)await entry.Conn
                    .ExecuteReaderAsync("SELECT id, name FROM t; SELECT a, b, c FROM t2", SqlParameters.Empty, ct)
                    .ConfigureAwait(false);
                sqlCursor = await MySqlCursor.CreateAsync(rawReader, validFetch, ct).ConfigureAwait(false);
            }
            else
            {
                // Drive pooled LeaseCursor via lease.PrepareAsync -> stmt.OpenCursorAsync
                stmt = await lease.PrepareAsync("SELECT ? AS k", CancellationToken.None).ConfigureAwait(false);
                if (openFetchSize <= 0)
                {
                    // Must reject non-positive fetchSize cleanly without leaking lease child pin!
                    try
                    {
                        _ = await stmt.OpenCursorAsync(SqlParameters.Create((int)argByte), openFetchSize, ct)
                            .ConfigureAwait(false);
                        throw new FuzzInvariantException(
                            $"OpenCursorAsync accepted non-positive fetchSize={openFetchSize}.");
                    }
                    catch (ArgumentOutOfRangeException)
                    {
                        return;
                    }
                }

                coordinator.EnqueueResponse(plan);
                sqlCursor = await stmt.OpenCursorAsync(SqlParameters.Create((int)argByte), openFetchSize, ct)
                    .ConfigureAwait(false);
            }

            // If we want to test early lease disposal while LeaseCursor is active:
            if (disposeLeaseFirst)
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }

            // Check initial Columns & HasMore invariants
            var initialHasMore = sqlCursor.HasMore;
            _ = sqlCursor.Columns;

            if (plan.Kind == ScriptedResponseKind.EmptyRows && initialHasMore)
            {
                throw new FuzzInvariantException("MySqlCursor.HasMore was true for an empty result set.");
            }

            // Negative count probe must throw ArgumentOutOfRangeException without corrupting cursor state
            if ((extraByte & 0x20) != 0)
            {
                try
                {
                    _ = await sqlCursor.ReadAsync(-1, CancellationToken.None).ConfigureAwait(false);
                    throw new FuzzInvariantException("MySqlCursor.ReadAsync(-1) did not throw ArgumentOutOfRangeException.");
                }
                catch (ArgumentOutOfRangeException)
                {
                }
            }

            var maxPages = (argByte >> 4) & 0x07; // 0..7 pages (0 = immediate early dispose!)
            for (var p = 0; p < maxPages; p++)
            {
                var readCount = s_readCounts[(argByte + p) % s_readCounts.Length];
                if (readCount < 0)
                {
                    readCount = 0; // 0 exercises _defaultFetchSize!
                }

                var wasExhausted = !sqlCursor.HasMore;
                var page = await sqlCursor.ReadAsync(readCount, ct).ConfigureAwait(false);

                // Invariant: if cursor was already exhausted, ReadAsync must return empty set and stay exhausted
                if (wasExhausted && (page.Count != 0 || sqlCursor.HasMore))
                {
                    throw new FuzzInvariantException(
                        $"Exhausted cursor returned Count={page.Count}, HasMore={sqlCursor.HasMore}.");
                }

                // Invariant: page.Columns must match cursor.Columns and each row's field count
                if (page.Count > 0)
                {
                    if (page.Columns.Count != sqlCursor.Columns.Count)
                    {
                        throw new FuzzInvariantException(
                            $"Cursor Columns mismatch: page.Columns={page.Columns.Count}, cursor.Columns={sqlCursor.Columns.Count}.");
                    }

                    foreach (var row in page)
                    {
                        if (row.Count != page.Columns.Count)
                        {
                            throw new FuzzInvariantException(
                                $"Cursor row field count {row.Count} != page.Columns.Count {page.Columns.Count}.");
                        }

                        for (var c = 0; c < row.Count; c++)
                        {
                            if (!row.IsNull(c))
                            {
                                _ = row.Get<object>(c);
                            }
                        }
                    }
                }

                if (cancelMode == 2 && p == 0)
                {
                    cts.Cancel();
                }

                // If exhausted, do one extra ReadAsync(0) to verify idempotent empty return
                if (!sqlCursor.HasMore && (extraByte & 0x40) != 0)
                {
                    var afterEnd = await sqlCursor.ReadAsync(0, CancellationToken.None).ConfigureAwait(false);
                    if (afterEnd.Count != 0 || sqlCursor.HasMore)
                    {
                        throw new FuzzInvariantException(
                            $"Post-exhaustion ReadAsync(0) returned Count={afterEnd.Count}, HasMore={sqlCursor.HasMore}.");
                    }

                    break;
                }
            }
        }
        catch (FuzzInvariantException)
        {
            throw;
        }
        catch (Exception ex) when (IsExpectedWireException(ex))
        {
        }
        finally
        {
            if (sqlCursor is not null)
            {
                try
                {
                    await sqlCursor.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedWireException(ex))
                {
                }

                if (sqlCursor.HasMore)
                {
                    throw new FuzzInvariantException("MySqlCursor.HasMore remained true after DisposeAsync.");
                }

                // Double dispose must be safe no-op
                await sqlCursor.DisposeAsync().ConfigureAwait(false);

                // ReadAsync after DisposeAsync must throw ObjectDisposedException
                try
                {
                    _ = await sqlCursor.ReadAsync(1, CancellationToken.None).ConfigureAwait(false);
                    throw new FuzzInvariantException("MySqlCursor.ReadAsync succeeded after DisposeAsync.");
                }
                catch (ObjectDisposedException)
                {
                }
            }

            if (stmt is not null)
            {
                try
                {
                    await stmt.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (IsExpectedWireException(ex))
                {
                }
            }

            try
            {
                await lease.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (IsExpectedWireException(ex))
            {
            }
        }
    }

    private static ScriptedResponse DecodeCursorResponsePlan(byte respByte, byte argByte)
    {
        var kind = (respByte & 0x0F) switch
        {
            0 or 1 => ScriptedResponseKind.MultiResultLargeRows,
            2 or 3 => ScriptedResponseKind.Rows,
            4 => ScriptedResponseKind.EmptyRows,
            5 => ScriptedResponseKind.MultiResult2,
            6 => ScriptedResponseKind.MultiResult3,
            7 => ScriptedResponseKind.AdoAllTypesRows,
            8 => ScriptedResponseKind.Ok,
            9 => ScriptedResponseKind.NonFatalError,
            10 => ScriptedResponseKind.MidResultError,
            11 => ScriptedResponseKind.FatalError,
            12 => ScriptedResponseKind.TruncateHeader,
            13 => ScriptedResponseKind.TruncateMidRow,
            14 => ScriptedResponseKind.CorruptPacket,
            _ => ScriptedResponseKind.RichTypedRows,
        };
        var rowCount = (respByte >> 4) & 0x07;
        var colCount = 1 + (argByte & 0x03);
        return new ScriptedResponse(kind, rowCount, colCount, argByte);
    }

    // =========================================================================
    // MODE 1: LOCAL INFILE (0xFB) Security & Protocol State Machine
    // =========================================================================

    private static void EnsureCanaryFile()
    {
        if (s_canaryReady && File.Exists(CanaryPath))
        {
            return;
        }

        lock (s_canaryInitGate)
        {
            if (!File.Exists(CanaryPath))
            {
                File.WriteAllText(CanaryPath, CanarySecret + "\n", Encoding.UTF8);
            }

            s_canaryReady = true;
        }
    }

    private static void RunLocalInfileMode(ReadOnlySpan<byte> body)
    {
        if (body.Length < 3)
        {
            return;
        }

        EnsureCanaryFile();
        var cfg0 = body[0];
        var cfg1 = body[1];
        var cfg2 = body[2];
        var fuzzPayload = body[3..].ToArray();

        RunLocalInfileWithWatchdogAsync(cfg0, cfg1, cfg2, fuzzPayload).GetAwaiter().GetResult();
    }

    private static async Task RunLocalInfileWithWatchdogAsync(byte cfg0, byte cfg1, byte cfg2, byte[] fuzzPayload)
    {
        try
        {
            await RunLocalInfileModeAsync(cfg0, cfg1, cfg2, fuzzPayload)
                .WaitAsync(TimeSpan.FromSeconds(2))
                .ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            throw new FuzzInvariantException("SUBMACHINES LOCAL INFILE DEADLOCK DETECTED: exceeded 2s watchdog.", ex);
        }
    }

    private static async Task RunLocalInfileModeAsync(byte cfg0, byte cfg1, byte cfg2, byte[] fuzzPayload)
    {
        var allowLocalInfile = (cfg0 & 0x01) != 0;
        var deprecateEof = (cfg0 & 0x02) != 0;
        var chunkPattern = s_chunkPatterns[(cfg0 >> 2) & 0x03];
        var apiOp = (cfg0 >> 4) & 0x07; // 0..7
        var pipeliningLimit = (cfg0 & 0x80) != 0 ? 4 : 1;

        var pathSelector = cfg1 & 0x0F;
        var followUpKind = (LocalInfileFollowUp)((cfg1 >> 4) & 0x07);
        var wrapInAdoReader = (cfg1 & 0x80) != 0;

        var filenameBytes = BuildLocalInfileFilename(allowLocalInfile, pathSelector, fuzzPayload, out var isValidUtf8Path, out var expectsFileError);
        var plan = new LocalInfilePlan(filenameBytes, followUpKind, cfg2, fuzzPayload);

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzz",
            Password = "secret",
            Database = "test",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = allowLocalInfile,
            AllowMultiStatements = true,
            CachePreparedStatements = false,
            PipeliningLimit = pipeliningLimit,
            QueryCancellation = MySqlQueryCancellation.Disabled,
        };

        var capabilities = MySqlCapabilities.Protocol41 |
            MySqlCapabilities.Transactions |
            MySqlCapabilities.MultiResults |
            MySqlCapabilities.PreparedStatementMultiResults |
            MySqlCapabilities.SecureConnection |
            MySqlCapabilities.PluginAuth |
            (deprecateEof ? MySqlCapabilities.DeprecateEof : MySqlCapabilities.None);

        var activePlan = new LocalInfilePlanHolder(plan);
        var registry = new ConcurrentDictionary<string, (MySqlConnection Conn, LocalInfileServerStream Stream)>(
            StringComparer.Ordinal);
        var nextConnId = 0;

        ValueTask<MySqlConnection> Factory(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            MySqlWireAccessors.SocketIsConnected(socket) = true;
            var stream = new LocalInfileServerStream(activePlan, deprecateEof, chunkPattern);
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

        var pool = new SqlConnectionPool<MySqlConnection>(
            new SqlPoolOptions
            {
                MaximumSize = 1,
                AcquisitionTimeout = Timeout.InfiniteTimeSpan,
                IdleTimeout = Timeout.InfiniteTimeSpan,
                MaximumLifetime = Timeout.InfiniteTimeSpan,
                CleanerPeriod = TimeSpan.Zero,
            },
            Factory,
            static conn => conn.IsReadyForPool);

        var pipelinedBurst = pipeliningLimit > 1 && (cfg2 & 0x80) != 0;
        var succeededWithoutException = false;
        try
        {
            try
            {
                await ExecuteLocalInfileApiAsync(pool, apiOp, wrapInAdoReader, pipelinedBurst).ConfigureAwait(false);
                succeededWithoutException = true;
            }
            catch (FuzzInvariantException)
            {
                throw;
            }
            catch (Exception ex)
            {
                // HARD INVARIANT: Internal LocalInfileFileException must NEVER leak to callers!
                if (string.Equals(ex.GetType().Name, "LocalInfileFileException", StringComparison.Ordinal))
                {
                    throw new FuzzInvariantException(
                        $"INTERNAL EXCEPTION LEAK: raw {ex.GetType().FullName} escaped from LOCAL INFILE apiOp={apiOp} (Inner={ex.InnerException?.GetType().FullName}).",
                        ex);
                }

                if (!IsExpectedLocalInfileException(ex))
                {
                    throw;
                }
            }

            // HARD SECURITY INVARIANT 1: When AllowLoadLocalInfile=false, NEVER exfiltrate canary secret!
            if (!allowLocalInfile)
            {
                foreach (var (_, (_, stream)) in registry)
                {
                    if (stream.ClientWritesContain(s_canarySecretBytes))
                    {
                        throw new FuzzInvariantException(
                            "SECURITY VIOLATION: LOCAL INFILE leaked local file while AllowLoadLocalInfile=false!");
                    }
                }

                // Also must never silently succeed on a clean 0xFB + OK sequence while disabled!
                if (succeededWithoutException && isValidUtf8Path &&
                    followUpKind is LocalInfileFollowUp.Ok or
                        LocalInfileFollowUp.OkMoreRows or
                        LocalInfileFollowUp.OkMoreOk or
                        LocalInfileFollowUp.OkMoreNestedInfile)
                {
                    throw new FuzzInvariantException(
                        $"SECURITY VIOLATION: LOCAL INFILE silently succeeded while AllowLoadLocalInfile=false (apiOp={apiOp}, followUp={followUpKind}).");
                }
            }
            else if (expectsFileError)
            {
                // HARD SECURITY INVARIANT 2: When first 0xFB failed with fileError and server chained a second
                // 0xFB pointing to the canary file during DrainRemainingResultsAsync, canary MUST NOT be sent!
                foreach (var (_, (_, stream)) in registry)
                {
                    if (stream.ClientWritesContain(s_canarySecretBytes))
                    {
                        throw new FuzzInvariantException(
                            "SECURITY VIOLATION: DrainRemainingResultsAsync exfiltrated chained LOCAL INFILE canary after fileError!");
                    }
                }
            }

            foreach (var (_, (conn, stream)) in registry)
            {
                if (stream.ProtocolDesyncError is { } desync)
                {
                    // When AllowLoadLocalInfile=false with pipelining enabled, subsequent COM_QUERY frames may
                    // legitimately already be in flight before an unsolicited 0xFB arrives. The driver's required
                    // invariant is to invalidate & evict that connection immediately (never reuse it and never
                    // leak local files). When AllowLoadLocalInfile=true or non-pipelined, zero desync is allowed.
                    if (allowLocalInfile || !pipelinedBurst || conn.IsUsable || conn.IsReadyForPool)
                    {
                        throw new FuzzInvariantException(desync);
                    }
                }
            }

            // Post-LOCAL INFILE protocol-sync & pool-safety sentinel probe
            activePlan.DisableInfile();
            await VerifyLocalInfileSentinelAsync(pool, registry, nonce: 400_000 + cfg0 + cfg1).ConfigureAwait(false);
        }
        finally
        {
            await pool.DisposeAsync().ConfigureAwait(false);
        }

        if (pool.Size != 0)
        {
            throw new FuzzInvariantException($"LOCAL INFILE pool hygiene violation: pool.Size={pool.Size} after DisposeAsync.");
        }

        foreach (var (tag, (conn, stream)) in registry)
        {
            if (!stream.IsDisposed || conn.IsUsable)
            {
                throw new FuzzInvariantException(
                    $"LOCAL INFILE pool hygiene violation on '{tag}': streamDisposed={stream.IsDisposed}, isUsable={conn.IsUsable}.");
            }
        }
    }

    private static async Task ExecuteLocalInfileApiAsync(
        SqlConnectionPool<MySqlConnection> pool,
        int apiOp,
        bool wrapInAdoReader,
        bool pipelinedBurst)
    {
        if (pipelinedBurst)
        {
            await using var lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
            using var barrierCts = new CancellationTokenSource();
            var t0 = lease.QueryAsync("SELECT /*APEX_SENTINEL:1:0*/ 1", barrierCts.Token).AsTask();
            var t1 = lease.QueryAsync("LOAD DATA LOCAL INFILE 'x' INTO TABLE t", CancellationToken.None).AsTask();
            var t2 = lease.QueryAsync("SELECT 2", CancellationToken.None).AsTask();
            var t3 = lease.QueryAsync("SELECT 3", CancellationToken.None).AsTask();
            await Task.WhenAll(t0, t1, t2, t3).ConfigureAwait(false);
            return;
        }

        switch (apiOp)
        {
            case 0: // QueryAsync (text)
                _ = await pool.QueryAsync("LOAD DATA LOCAL INFILE 'x' INTO TABLE t", CancellationToken.None)
                    .ConfigureAwait(false);
                break;

            case 1: // ExecuteAsync (text)
                _ = await pool.ExecuteAsync("LOAD DATA LOCAL INFILE 'x' INTO TABLE t", CancellationToken.None)
                    .ConfigureAwait(false);
                break;

            case 2: // ExecuteReaderAsync (text)
                {
                    await using var reader = await pool.ExecuteReaderAsync(
                        "LOAD DATA LOCAL INFILE 'x' INTO TABLE t",
                        SqlParameters.Empty,
                        CancellationToken.None).ConfigureAwait(false);
                    while (await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false))
                    {
                    }

                    break;
                }

            case 3: // ExecuteResultReaderAsync (native or wrapped in MySqlDbDataReader)
                {
                    var reader = await ((ISqlResultReaderConnection)pool).ExecuteResultReaderAsync(
                        "LOAD DATA LOCAL INFILE 'x' INTO TABLE t",
                        SqlParameters.Empty,
                        CancellationToken.None).ConfigureAwait(false);
                    if (wrapInAdoReader)
                    {
                        await using var ado = new MySqlDbDataReader(reader, CommandBehavior.Default, connection: null);
                        await MySqlWireAccessors.InitializeAdoReaderAsync(ado, CancellationToken.None)
                            .ConfigureAwait(false);
                        do
                        {
                            while (await ado.ReadAsync(CancellationToken.None).ConfigureAwait(false))
                            {
                            }
                        }
                        while (await ado.NextResultAsync(CancellationToken.None).ConfigureAwait(false));
                    }
                    else
                    {
                        await using var _ = reader.ConfigureAwait(false);
                        var boundary = (ISqlResultBoundaryReader)reader;
                        do
                        {
                            var hasRow = await boundary.InitializeAsync(CancellationToken.None).ConfigureAwait(false);
                            while (hasRow)
                            {
                                hasRow = await reader.ReadAsync(CancellationToken.None).ConfigureAwait(false);
                            }
                        }
                        while (await boundary.NextResultAsync(CancellationToken.None).ConfigureAwait(false));
                    }

                    break;
                }

            case 4: // StreamAsync
                await foreach (var _ in pool.StreamAsync(
                    "LOAD DATA LOCAL INFILE 'x' INTO TABLE t",
                    SqlParameters.Empty,
                    fetchSize: 4,
                    CancellationToken.None).ConfigureAwait(false))
                {
                }

                break;

            case 5: // QueryAsync (parameterized -> prepared binary path)
                _ = await pool.QueryAsync("SELECT ? AS infile_test", SqlParameters.Create(1), CancellationToken.None)
                    .ConfigureAwait(false);
                break;

            case 6: // Prepared CollectAsync
                {
                    await using var lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
                    await using var stmt = await lease.PrepareAsync("SELECT ? AS c", CancellationToken.None)
                        .ConfigureAwait(false);
                    _ = await stmt.CollectAsync(0, static (_, _) => { }, SqlParameters.Create(1), CancellationToken.None)
                        .ConfigureAwait(false);
                    break;
                }

            default: // BeginTransactionAsync (hostile server sends 0xFB on START TRANSACTION!)
                {
                    await using var lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
                    await using var tx = await lease.BeginTransactionAsync(CancellationToken.None).ConfigureAwait(false);
                    break;
                }
        }
    }

    private static byte[] BuildLocalInfileFilename(
        bool allowLocalInfile,
        int selector,
        byte[] fuzzPayload,
        out bool isValidUtf8Path,
        out bool expectsFileError)
    {
        isValidUtf8Path = true;
        expectsFileError = false;

        if (!allowLocalInfile)
        {
            // Hostile server attempting to read canary or arbitrary/malformed paths while disabled
            switch (selector % 9)
            {
                case 0:
                case 1:
                case 2:
                    return s_canaryPathBytes;
                case 3:
                    return Encoding.UTF8.GetBytes("/tmp/./apex-mysql-fuzz-canary.txt");
                case 4:
                    return Encoding.UTF8.GetBytes("/etc/hostname");
                case 5:
                    return Encoding.UTF8.GetBytes("../apex-mysql-fuzz-canary.txt");
                case 6:
                    return [];
                case 7:
                    return [.. s_canaryPathBytes, 0x00, (byte)'x'];
                default:
                    if (fuzzPayload.Length > 0)
                    {
                        var take = Math.Min(fuzzPayload.Length, 128);
                        var slice = fuzzPayload[..take];
                        isValidUtf8Path = IsValidUtf8(slice);
                        return slice;
                    }

                    isValidUtf8Path = false;
                    return [0xFF, 0xFE, 0x80];
            }
        }

        // AllowLoadLocalInfile = true: ONLY safe, bounded paths (never /dev/zero or huge files!)
        switch (selector % 8)
        {
            case 0:
            case 1:
                return s_canaryPathBytes;
            case 2:
                expectsFileError = true;
                return Encoding.UTF8.GetBytes("/tmp/apex-nonexistent-fuzz-file");
            case 3:
                expectsFileError = true;
                return Encoding.UTF8.GetBytes("/tmp/apex-nonexistent-dir/missing.txt");
            case 4:
                expectsFileError = true;
                return Encoding.UTF8.GetBytes("/tmp");
            case 5:
                expectsFileError = true;
                return [];
            case 6:
                expectsFileError = true;
                return [.. s_canaryPathBytes, 0x00, (byte)'x'];
            default:
                isValidUtf8Path = false;
                expectsFileError = true;
                return [0xFF, 0xFE, 0x80];
        }
    }

    private static bool IsValidUtf8(ReadOnlySpan<byte> bytes)
    {
        try
        {
            _ = new UTF8Encoding(false, true).GetCharCount(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    private static async Task VerifyLocalInfileSentinelAsync(
        SqlConnectionPool<MySqlConnection> pool,
        ConcurrentDictionary<string, (MySqlConnection Conn, LocalInfileServerStream Stream)> registry,
        int nonce)
    {
        await using var lease = await pool.GetConnectionAsync(CancellationToken.None).ConfigureAwait(false);
        var tag = lease.DatabaseMetadata.FullVersion;
        if (!registry.TryGetValue(tag, out var entry))
        {
            throw new FuzzInvariantException($"LOCAL INFILE sentinel: connection '{tag}' not registered.");
        }

        if (!entry.Conn.IsReadyForPool)
        {
            throw new FuzzInvariantException(
                $"LOCAL INFILE pool poisoning: connection '{tag}' IsReadyForPool == false (Status={entry.Conn.ServerStatus}).");
        }

        if (entry.Stream.UnreadBytes != 0)
        {
            throw new FuzzInvariantException(
                $"LOCAL INFILE protocol desync: connection '{tag}' had {entry.Stream.UnreadBytes} unread byte(s) in pool.");
        }

        var sql = $"SELECT /*APEX_SENTINEL:{nonce.ToString(CultureInfo.InvariantCulture)}:0*/ {nonce.ToString(CultureInfo.InvariantCulture)}";
        var rows = await lease.QueryAsync(sql, CancellationToken.None).ConfigureAwait(false);
        if (rows.Count != 1 || rows.Columns.Count != 1 || rows[0].GetInt32(0) != nonce)
        {
            throw new FuzzInvariantException(
                $"LOCAL INFILE sentinel mismatch on '{tag}': expected {nonce}.");
        }

        if (entry.Stream.UnreadBytes != 0 || !entry.Conn.IsReadyForPool)
        {
            throw new FuzzInvariantException(
                $"LOCAL INFILE post-sentinel unhealthy on '{tag}': Unread={entry.Stream.UnreadBytes}, Ready={entry.Conn.IsReadyForPool}.");
        }
    }

    private enum LocalInfileFollowUp : byte
    {
        Ok = 0,
        OkMoreRows = 1,
        OkMoreOk = 2,
        OkMoreNestedInfile = 3,
        OkMoreError = 4,
        ServerError = 5,
        LegacyEof = 6,
        MalformedOrRaw = 7,
    }

    private readonly record struct LocalInfilePlan(
        byte[] FilenameBytes,
        LocalInfileFollowUp FollowUp,
        byte Variant,
        byte[] FuzzTail);

    private sealed class LocalInfilePlanHolder(LocalInfilePlan initial)
    {
        private readonly Lock _gate = new();
        private LocalInfilePlan? _plan = initial;

        internal LocalInfilePlan? Current
        {
            get
            {
                lock (_gate)
                {
                    return _plan;
                }
            }
        }

        internal void DisableInfile()
        {
            lock (_gate)
            {
                _plan = null;
            }
        }
    }

    private sealed class LocalInfileServerStream(
        LocalInfilePlanHolder planHolder,
        bool deprecateEof,
        int[] chunkPattern) : Stream
    {
        private const string SentinelPrefix = "SELECT /*APEX_SENTINEL:";

        private readonly Lock _gate = new();
        private readonly List<byte> _rxBuffer = new(256);
        private readonly List<byte> _txBuffer = new(512);
        private readonly List<byte> _allClientWrites = new(512);
        private int _txOffset;
        private int _chunkIdx;
        private int _infileStage; // 0 = normal, 1 = awaiting first empty pkt, 2 = awaiting nested empty pkt
        private byte _expectedInfileSeq;
        private string? _protocolDesyncError;
        private uint _nextStmtId;
        private bool _disposed;

        internal int UnreadBytes
        {
            get
            {
                lock (_gate)
                {
                    return _txBuffer.Count - _txOffset;
                }
            }
        }

        internal string? ProtocolDesyncError
        {
            get
            {
                lock (_gate)
                {
                    return _protocolDesyncError;
                }
            }
        }

        internal bool IsDisposed => Volatile.Read(ref _disposed);

        internal bool ClientWritesContain(ReadOnlySpan<byte> needle)
        {
            lock (_gate)
            {
                return CollectionsMarshal.AsSpan(_allClientWrites).IndexOf(needle) >= 0;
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

        public override void Flush() { }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                var available = _txBuffer.Count - _txOffset;
                if (available <= 0 || buffer.IsEmpty)
                {
                    return 0;
                }

                var chunk = chunkPattern[_chunkIdx++ % chunkPattern.Length];
                var toCopy = Math.Min(buffer.Length, Math.Min(chunk, available));
                CollectionsMarshal.AsSpan(_txBuffer).Slice(_txOffset, toCopy).CopyTo(buffer);
                _txOffset += toCopy;
                if (_txOffset == _txBuffer.Count)
                {
                    _txBuffer.Clear();
                    _txOffset = 0;
                }

                return toCopy;
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(Read(buffer.AsSpan(offset, count)));
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Read(buffer.Span));
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (buffer.IsEmpty)
                {
                    return;
                }

                // Cap recorded client bytes at 128KB (more than enough for canary detection)
                if (_allClientWrites.Count < 131072)
                {
                    var take = Math.Min(buffer.Length, 131072 - _allClientWrites.Count);
                    _allClientWrites.AddRange(buffer[..take]);
                }

                _rxBuffer.AddRange(buffer);
                ProcessFrames();
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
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
            }

            base.Dispose(disposing);
        }

        private void ProcessFrames()
        {
            var offset = 0;
            var total = _rxBuffer.Count;
            while (total - offset >= MySqlProtocol.PacketHeaderLength)
            {
                var span = CollectionsMarshal.AsSpan(_rxBuffer);
                var header = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(offset, 4));
                var payloadLen = (int)(header & 0x00FF_FFFF);
                var seq = (byte)(header >> 24);
                var frameLen = MySqlProtocol.PacketHeaderLength + payloadLen;
                if (total - offset < frameLen)
                {
                    break;
                }

                var payload = payloadLen == 0
                    ? Array.Empty<byte>()
                    : span.Slice(offset + MySqlProtocol.PacketHeaderLength, payloadLen).ToArray();
                offset += frameLen;
                HandleFrame(seq, payload);
            }

            if (offset > 0)
            {
                if (offset == _rxBuffer.Count)
                {
                    _rxBuffer.Clear();
                }
                else
                {
                    _rxBuffer.RemoveRange(0, offset);
                }
            }
        }

        private void HandleFrame(byte seq, ReadOnlySpan<byte> payload)
        {
            if (_infileStage == 1)
            {
                if (seq != _expectedInfileSeq)
                {
                    _protocolDesyncError ??=
                        $"LOCAL INFILE PIPELINE PROTOCOL DESYNC: server awaiting LOCAL INFILE seq={_expectedInfileSeq}, " +
                        $"but client sent pipelined frame seq={seq} (len={payload.Length}, firstByte=0x{(payload.Length > 0 ? payload[0] : 0):X2}).";
                    _infileStage = 0;
                    EnqueueFrame(seq, BuildError(1156, "08S01", "Got packets out of order"));
                    return;
                }

                _expectedInfileSeq++;

                // Waiting for client's 0-byte LOCAL INFILE terminator packet
                if (payload.Length > 0)
                {
                    return;
                }

                _infileStage = 0;
                if (planHolder.Current is { } plan)
                {
                    EmitFollowUp((byte)(seq + 1), plan);
                }
                else
                {
                    EnqueueFrame((byte)(seq + 1), BuildOk(0, MySqlServerStatus.AutoCommit));
                }

                return;
            }

            if (_infileStage == 2)
            {
                if (seq != _expectedInfileSeq)
                {
                    _protocolDesyncError ??=
                        $"LOCAL INFILE CHAINED PROTOCOL DESYNC: server awaiting nested LOCAL INFILE seq={_expectedInfileSeq}, " +
                        $"but client sent frame seq={seq}.";
                    _infileStage = 0;
                    EnqueueFrame(seq, BuildError(1156, "08S01", "Got packets out of order"));
                    return;
                }

                _expectedInfileSeq++;

                // Waiting for client's 0-byte terminator for nested chained 0xFB
                if (payload.Length > 0)
                {
                    return;
                }

                _infileStage = 0;
                EnqueueFrame((byte)(seq + 1), BuildOk(0, MySqlServerStatus.AutoCommit));
                return;
            }

            if (payload.IsEmpty)
            {
                return;
            }

            var cmd = (MySqlCommand)payload[0];
            if (cmd is MySqlCommand.Quit or MySqlCommand.StatementClose)
            {
                return;
            }

            if (cmd == MySqlCommand.StatementPrepare)
            {
                var stmtId = ++_nextStmtId;
                byte s = 1;
                var prepOk = new byte[12];
                prepOk[0] = MySqlProtocol.OkHeader;
                BinaryPrimitives.WriteUInt32LittleEndian(prepOk.AsSpan(1), stmtId);
                BinaryPrimitives.WriteUInt16LittleEndian(prepOk.AsSpan(5), 1); // cols
                BinaryPrimitives.WriteUInt16LittleEndian(prepOk.AsSpan(7), 1); // params
                EnqueueFrame(s++, prepOk);
                EnqueueFrame(s++, BuildSimpleColDef("p0", MySqlType.Long));
                if (!deprecateEof) EnqueueFrame(s++, BuildEof(MySqlServerStatus.AutoCommit));
                EnqueueFrame(s++, BuildSimpleColDef("c0", MySqlType.Long));
                if (!deprecateEof) EnqueueFrame(s++, BuildEof(MySqlServerStatus.AutoCommit));
                return;
            }

            if (cmd == MySqlCommand.Query)
            {
                var sql = Encoding.UTF8.GetString(payload[1..]);
                if (TryParseSentinelNonce(sql, out var nonce))
                {
                    EmitSentinel(nonce);
                    return;
                }
            }

            if (planHolder.Current is { } active)
            {
                var fb = new byte[1 + active.FilenameBytes.Length];
                fb[0] = MySqlProtocol.LocalInfileHeader;
                active.FilenameBytes.CopyTo(fb.AsSpan(1));
                _infileStage = 1;
                _expectedInfileSeq = 2;
                EnqueueFrame(1, fb);
                return;
            }

            EnqueueFrame(1, BuildOk(0, MySqlServerStatus.AutoCommit));
        }

        private void EmitFollowUp(byte seq, LocalInfilePlan plan)
        {
            switch (plan.FollowUp)
            {
                case LocalInfileFollowUp.Ok:
                    EnqueueFrame(seq, BuildOk(1, MySqlServerStatus.AutoCommit));
                    return;

                case LocalInfileFollowUp.OkMoreRows:
                    EnqueueFrame(seq++, BuildOk(1, MySqlServerStatus.AutoCommit | MySqlServerStatus.MoreResultsExist));
                    EnqueueFrame(seq++, [1]);
                    EnqueueFrame(seq++, BuildSimpleColDef("id", MySqlType.Long));
                    if (!deprecateEof) EnqueueFrame(seq++, BuildEof(MySqlServerStatus.AutoCommit));
                    EnqueueFrame(seq++, [1, (byte)'7']);
                    EnqueueResultEnd(seq, MySqlServerStatus.AutoCommit);
                    return;

                case LocalInfileFollowUp.OkMoreOk:
                    EnqueueFrame(seq++, BuildOk(1, MySqlServerStatus.AutoCommit | MySqlServerStatus.MoreResultsExist));
                    EnqueueFrame(seq, BuildOk(2, MySqlServerStatus.AutoCommit));
                    return;

                case LocalInfileFollowUp.OkMoreNestedInfile:
                    EnqueueFrame(seq++, BuildOk(1, MySqlServerStatus.AutoCommit | MySqlServerStatus.MoreResultsExist));
                    var nested = new byte[1 + s_canaryPathBytes.Length];
                    nested[0] = MySqlProtocol.LocalInfileHeader;
                    s_canaryPathBytes.CopyTo(nested.AsSpan(1));
                    _infileStage = 2;
                    _expectedInfileSeq = (byte)(seq + 1);
                    EnqueueFrame(seq, nested);
                    return;

                case LocalInfileFollowUp.OkMoreError:
                    EnqueueFrame(seq++, BuildOk(1, MySqlServerStatus.AutoCommit | MySqlServerStatus.MoreResultsExist));
                    EnqueueFrame(seq, BuildError(1064, "42000", "Chained SQL error"));
                    return;

                case LocalInfileFollowUp.ServerError:
                    var fatal = (plan.Variant & 1) != 0;
                    EnqueueFrame(
                        seq,
                        BuildError(
                            fatal ? (ushort)2006 : (ushort)1148,
                            fatal ? "08S01" : "42000",
                            fatal ? "Server gone away" : "The used command is not allowed with this MySQL version"));
                    return;

                case LocalInfileFollowUp.LegacyEof:
                    EnqueueFrame(seq, BuildEof(MySqlServerStatus.AutoCommit));
                    return;

                default:
                    if (plan.FuzzTail.Length > 0 && (plan.Variant & 1) != 0)
                    {
                        var len = Math.Min(plan.FuzzTail.Length, 128);
                        EnqueueFrame(seq, plan.FuzzTail.AsSpan(0, len));
                    }
                    else
                    {
                        // Truncated header
                        _txBuffer.Add(0x05);
                        _txBuffer.Add(0x00);
                    }

                    return;
            }
        }

        private void EmitSentinel(int nonce)
        {
            byte seq = 1;
            EnqueueFrame(seq++, [1]);
            EnqueueFrame(seq++, BuildSimpleColDef("sentinel", MySqlType.Long));
            if (!deprecateEof) EnqueueFrame(seq++, BuildEof(MySqlServerStatus.AutoCommit));
            var text = Encoding.UTF8.GetBytes(nonce.ToString(CultureInfo.InvariantCulture));
            var row = new byte[1 + text.Length];
            row[0] = (byte)text.Length;
            text.CopyTo(row.AsSpan(1));
            EnqueueFrame(seq++, row);
            EnqueueResultEnd(seq, MySqlServerStatus.AutoCommit);
        }

        private void EnqueueResultEnd(byte seq, MySqlServerStatus status)
        {
            if (deprecateEof)
            {
                var ok = BuildOk(0, status);
                ok[0] = MySqlProtocol.EofHeader;
                EnqueueFrame(seq, ok);
            }
            else
            {
                EnqueueFrame(seq, BuildEof(status));
            }
        }

        private void EnqueueFrame(byte seq, ReadOnlySpan<byte> payload)
        {
            Span<byte> hdr = stackalloc byte[MySqlProtocol.PacketHeaderLength];
            MySqlPacketReader.WriteHeader(hdr, payload.Length, seq);
            _txBuffer.AddRange(hdr);
            if (!payload.IsEmpty)
            {
                _txBuffer.AddRange(payload);
            }
        }

        private static bool TryParseSentinelNonce(string sql, out int nonce)
        {
            nonce = 0;
            if (!sql.StartsWith(SentinelPrefix, StringComparison.Ordinal)) return false;
            var rest = sql.AsSpan(SentinelPrefix.Length);
            var colon = rest.IndexOf(':');
            return colon > 0 && int.TryParse(rest[..colon], NumberStyles.Integer, CultureInfo.InvariantCulture, out nonce);
        }

        private static byte[] BuildOk(ulong affected, MySqlServerStatus status)
        {
            var w = new MySqlPayloadWriter();
            try
            {
                w.WriteByte(MySqlProtocol.OkHeader);
                w.WriteLengthEncodedInteger(affected);
                w.WriteLengthEncodedInteger(0);
                w.WriteUInt16((ushort)status);
                w.WriteUInt16(0);
                return w.WrittenSpan.ToArray();
            }
            finally
            {
                w.Release();
            }
        }

        private static byte[] BuildEof(MySqlServerStatus status)
        {
            var buf = new byte[5];
            buf[0] = MySqlProtocol.EofHeader;
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(1), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(3), (ushort)status);
            return buf;
        }

        private static byte[] BuildError(ushort code, string sqlState, string message)
        {
            var w = new MySqlPayloadWriter();
            try
            {
                w.WriteByte(MySqlProtocol.ErrorHeader);
                w.WriteUInt16(code);
                w.WriteByte((byte)'#');
                w.WriteUtf8(sqlState);
                w.WriteUtf8(message);
                return w.WrittenSpan.ToArray();
            }
            finally
            {
                w.Release();
            }
        }

        private static byte[] BuildSimpleColDef(string name, MySqlType type)
        {
            var w = new MySqlPayloadWriter();
            try
            {
                w.WriteLengthEncodedString("def");
                w.WriteLengthEncodedString("test");
                w.WriteLengthEncodedString("t");
                w.WriteLengthEncodedString("t");
                w.WriteLengthEncodedString(name);
                w.WriteLengthEncodedString(name);
                w.WriteLengthEncodedInteger(12);
                w.WriteUInt16(MySqlProtocol.Utf8Mb4Collation);
                w.WriteUInt32(11);
                w.WriteByte((byte)type);
                w.WriteUInt16((ushort)MySqlColumnFlags.None);
                w.WriteByte(0);
                w.WriteUInt16(0);
                return w.WrittenSpan.ToArray();
            }
            finally
            {
                w.Release();
            }
        }
    }

    // =========================================================================
    // MODE 2: MySqlAdoReaderFactory.CanExecuteNonQuery / ApexSqlText SQL Lexer
    // =========================================================================

    private static void RunSqlLexerMode(ReadOnlySpan<byte> body)
    {
        var emptyParams = new MySqlDbParameterCollection();
        if (body.IsEmpty)
        {
            _ = MySqlAdoReaderFactory.Instance.CanExecuteNonQuery(string.Empty, emptyParams);
            return;
        }

        var subMode = body[0] & 0x01;
        var rest = body[1..];

        if (subMode == 0)
        {
            // Raw UTF-8 SQL fuzzing (no crashes, no hangs)
            var rawSql = Encoding.UTF8.GetString(rest);
            _ = MySqlOperationName.Get(rawSql);
            _ = MySqlAdoReaderFactory.Instance.CanExecuteNonQuery(rawSql, emptyParams);
            return;
        }

        // Structured MySQL SQL generator + multi-statement safety invariant
        if (rest.Length < 4)
        {
            return;
        }

        var lead = s_leadingComments[rest[0] % s_leadingComments.Length];
        var kw = s_nonQueryKeywords[rest[1] % s_nonQueryKeywords.Length];
        var frag = s_safeSqlFragments[rest[2] % s_safeSqlFragments.Length];
        var flags = rest[3];
        var appendReturning = (flags & 0x01) != 0;
        var appendSecondStatement = (flags & 0x02) != 0;
        var trailingSemicolonOnly = (flags & 0x04) != 0;
        var secondStmtKind = ((flags >> 3) & 0x07) % 5;

        var sb = new StringBuilder(128);
        sb.Append(lead);
        sb.Append(kw);
        sb.Append(' ');
        sb.Append(frag);

        if (appendReturning)
        {
            sb.Append(" RETURNING id");
        }

        if (appendSecondStatement)
        {
            sb.Append(secondStmtKind switch
            {
                0 => "; SELECT 1",
                1 => ";\nDELETE FROM t",
                2 => "; /* mid */ UPDATE t SET x = 2",
                3 => "; # comment\nINSERT INTO t VALUES (2)",
                _ => " /*!50000 ; SELECT 1 */",
            });
        }
        else if (trailingSemicolonOnly)
        {
            sb.Append(';');
            if ((flags & 0x20) != 0)
            {
                sb.Append(" /* trailing */ ");
            }
        }

        var sql = sb.ToString();
        _ = MySqlOperationName.Get(sql);
        var canExecNonQuery = MySqlAdoReaderFactory.Instance.CanExecuteNonQuery(sql, emptyParams);

        if (appendSecondStatement && canExecNonQuery)
        {
            throw new FuzzInvariantException(
                $"SQL LEXER VIOLATION: multi-statement SQL falsely returned CanExecuteNonQuery == true: {sql}");
        }

        if (appendReturning && canExecNonQuery)
        {
            throw new FuzzInvariantException(
                $"SQL LEXER VIOLATION: RETURNING SQL falsely returned CanExecuteNonQuery == true: {sql}");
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
                var tag = lease.DatabaseMetadata.FullVersion;
                if (!registry.TryGetValue(tag, out var entry))
                {
                    throw new FuzzInvariantException($"Cursor sentinel: connection '{tag}' not registered.");
                }

                if (!entry.Conn.IsReadyForPool || entry.Stream.UnreadBytes != 0)
                {
                    throw new FuzzInvariantException(
                        $"Cursor pool poisoning/desync on '{tag}': Ready={entry.Conn.IsReadyForPool}, Unread={entry.Stream.UnreadBytes}.");
                }

                var nonce = nextNonce();
                var sql = $"SELECT /*APEX_SENTINEL:{nonce.ToString(CultureInfo.InvariantCulture)}:0*/ {nonce.ToString(CultureInfo.InvariantCulture)}";
                var rows = await lease.QueryAsync(sql, CancellationToken.None).ConfigureAwait(false);
                if (rows.Count != 1 || rows.Columns.Count != 1 || rows[0].GetInt32(0) != nonce)
                {
                    throw new FuzzInvariantException($"Cursor sentinel mismatch on '{tag}': expected {nonce}.");
                }

                if (!entry.Conn.IsReadyForPool || entry.Stream.UnreadBytes != 0)
                {
                    throw new FuzzInvariantException(
                        $"Cursor post-sentinel unhealthy on '{tag}': Ready={entry.Conn.IsReadyForPool}, Unread={entry.Stream.UnreadBytes}.");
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

    private static bool IsExpectedWireException(Exception ex) =>
        ex is MySqlException or
            MySqlBatchException or
            MySqlConnectionAbortedException or
            SqlClientException or
            InvalidDataException or
            EndOfStreamException or
            IOException or
            OperationCanceledException or
            FormatException or
            DecoderFallbackException or
            JsonException or
            ObjectDisposedException or
            System.Data.Common.DbException;

    private static bool IsExpectedLocalInfileException(Exception ex) =>
        IsExpectedWireException(ex) ||
        ex is NotSupportedException or
            UnauthorizedAccessException or
            ArgumentException;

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
