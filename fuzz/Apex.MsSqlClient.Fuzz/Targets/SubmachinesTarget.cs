using System.Buffers;
using System.Globalization;
using System.Reflection;
using System.Security.Authentication;
using System.Text;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class SubmachinesTarget
{
    private static readonly Func<ApexDbParameterCollection, int, string[]?> s_extractParamNames =
        typeof(MsSqlAdoReaderFactory)
            .GetMethod("ExtractParameterNames", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<ApexDbParameterCollection, int, string[]?>>();

    private static readonly Func<string, bool, bool, bool, bool, bool> s_isSingleStatement =
        CreateIsSingleStatementInvoker();

    private static Func<string, bool, bool, bool, bool, bool> CreateIsSingleStatementInvoker()
    {
        var method = typeof(ApexDbParameter).Assembly
            .GetType("Apex.SqlClient.ApexSqlText", throwOnError: true)!
            .GetMethod("IsSingleStatement", BindingFlags.Static | BindingFlags.NonPublic)!;
        var paramCount = method.GetParameters().Length;
        if (paramCount == 5)
        {
            return method.CreateDelegate<Func<string, bool, bool, bool, bool, bool>>();
        }

        if (paramCount == 8)
        {
            var full = method.CreateDelegate<Func<string, bool, bool, bool, bool, bool, bool, bool, bool>>();
            return (sql, backslashEscapes, allowHashComments, allowBacktickIdentifiers, allowBracketIdentifiers) =>
                full(
                    sql,
                    backslashEscapes,
                    allowHashComments,
                    allowBacktickIdentifiers,
                    allowBracketIdentifiers,
                    allowBracketIdentifiers, // T-SQL nested block comments
                    false,
                    false);
        }

        throw new MissingMethodException("Apex.SqlClient.ApexSqlText", $"IsSingleStatement({paramCount} params)");
    }

    private static readonly int[] s_fetchSizes = [-1, 0, 1, 2, 5, 10, int.MaxValue];
    private static readonly int[] s_readCounts = [-5, -1, 0, 1, 2, 3, 10, int.MaxValue];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
        {
            return;
        }

        var mode = data[0] % 3;
        switch (mode)
        {
            case 0:
                RunCursorSubmachine(data);
                break;
            case 1:
                RunRoutingAndResultReaderSubmachine(data);
                break;
            default:
                RunQueryParserAndSqlLexerSubmachine(data);
                break;
        }
    }

    // =========================================================================
    // Mode 0: MsSqlCursor & LeaseCursor
    // =========================================================================
    private static void RunCursorSubmachine(ReadOnlySpan<byte> data)
    {
        TdsFuzzHarness.FakeConnectedSocket.EnsureVerified();

        var control = data[0];
        var header = data[1];
        var chunkSize = TdsFuzzHarness.ChunkSizes[header & 0x07];
        var clientPacketSize = TdsFuzzHarness.ClientPacketSizes[(header >> 3) & 0x03];
        var serverPacketSize = TdsFuzzHarness.ServerPacketSizes[(header >> 5) & 0x03];

        var cursor = new FuzzByteCursor(data[2..]);
        var steps = 1 + (cursor.NextByte() % 4); // 1..4 cursor cycles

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

        var nonce = 0x3000_0000 + ((control << 16) | (header << 8) | data[2]);

        try
        {
            for (var step = 0; step < steps; step++)
            {
                var profileSel = cursor.NextByte();
                var fetchIdx = cursor.NextByte();
                var flags = cursor.NextByte();
                var readCount1Idx = cursor.NextByte();
                var readCount2Idx = cursor.NextByte();
                var readCount3Idx = cursor.NextByte();

                // Focus on cursor-relevant profiles: 1 (empty), 11 (many rows), 0 (1..5 rows),
                // 3 (all types), 16 (NBC+PLP), 2 (multi-result), 6 (non-fatal err), 9 (fatal err)
                byte profile = (profileSel % 8) switch
                {
                    0 => 1,
                    1 => 11,
                    2 => 0,
                    3 => 3,
                    4 => 16,
                    5 => 2,
                    6 => 6,
                    _ => 9,
                };
                var expectedExactRows = profile == 1 ? 0 : profile == 11 ? 4 + (flags % 17) : -1;

                var fetchSize = s_fetchSizes[fetchIdx % s_fetchSizes.Length];

                ISqlConnection? lease = null;
                ISqlPreparedStatement? stmt = null;
                ISqlCursor? sqlCursor = null;
                try
                {
                    lease = pool.GetConnectionAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
                    stmt = lease.PrepareAsync("SELECT @P1", CancellationToken.None).AsTask().GetAwaiter().GetResult();

                    if (fetchSize <= 0)
                    {
                        try
                        {
                            sqlCursor = stmt.OpenCursorAsync(SqlParameters.Create(1), fetchSize, CancellationToken.None)
                                .AsTask().GetAwaiter().GetResult();
                            throw new InvalidOperationException(
                                $"OpenCursorAsync accepted non-positive fetchSize={fetchSize} without throwing ArgumentOutOfRangeException.");
                        }
                        catch (ArgumentOutOfRangeException)
                        {
                        }

                        // Now open with a valid positive fetch size
                        fetchSize = 1 + (fetchIdx % 4);
                    }

                    controller.EnqueueResponse(profile, flags);
                    sqlCursor = stmt.OpenCursorAsync(SqlParameters.Create(step + 1), fetchSize, CancellationToken.None)
                        .AsTask().GetAwaiter().GetResult();

                    var colCount = sqlCursor.Columns.Count;
                    if (expectedExactRows == 0 && sqlCursor.HasMore)
                    {
                        throw new InvalidOperationException(
                            "MsSqlCursor invariant violation: HasMore was true on an empty result set.");
                    }

                    if (expectedExactRows > 0 && !sqlCursor.HasMore)
                    {
                        throw new InvalidOperationException(
                            $"MsSqlCursor invariant violation: HasMore was false on non-empty result set ({expectedExactRows} rows).");
                    }

                    // Test disposal order options (dispose lease and/or stmt while cursor is still open!)
                    var earlyLeaseDispose = (flags & 0x20) != 0;
                    var earlyStmtDispose = (flags & 0x40) != 0;
                    if (earlyLeaseDispose)
                    {
                        DisposeNativeSafely(lease);
                        lease = null;
                    }

                    var earlyCursorStop = (flags & 0x80) != 0;
                    int[] scriptedCounts =
                    [
                        s_readCounts[readCount1Idx % s_readCounts.Length],
                        s_readCounts[readCount2Idx % s_readCounts.Length],
                        s_readCounts[readCount3Idx % s_readCounts.Length],
                    ];

                    var totalRead = 0;
                    var pages = 0;
                    var sawFinalTag = false;
                    while (pages < 32)
                    {
                        var requestedCount = pages < scriptedCounts.Length
                            ? scriptedCounts[pages]
                            : (pages % 2 == 0 ? 0 : 10);

                        if (requestedCount < 0)
                        {
                            try
                            {
                                _ = sqlCursor.ReadAsync(requestedCount, CancellationToken.None)
                                    .AsTask().GetAwaiter().GetResult();
                                throw new InvalidOperationException(
                                    $"MsSqlCursor.ReadAsync accepted negative count={requestedCount}.");
                            }
                            catch (ArgumentOutOfRangeException)
                            {
                                pages++;
                                continue;
                            }
                        }

                        var hadMoreBefore = sqlCursor.HasMore;
                        var page = sqlCursor.ReadAsync(requestedCount, CancellationToken.None)
                            .AsTask().GetAwaiter().GetResult();

                        if (page.Columns.Count != colCount)
                        {
                            throw new InvalidOperationException(
                                $"MsSqlCursor page.Columns.Count ({page.Columns.Count}) != cursor.Columns.Count ({colCount}).");
                        }

                        var effectiveMax = requestedCount == 0 ? fetchSize : requestedCount;
                        if (page.Count > effectiveMax)
                        {
                            throw new InvalidOperationException(
                                $"MsSqlCursor returned {page.Count} rows exceeding requested max {effectiveMax}.");
                        }

                        if (!hadMoreBefore && page.Count != 0)
                        {
                            throw new InvalidOperationException(
                                $"MsSqlCursor returned {page.Count} rows when HasMore was already false.");
                        }

                        if (sqlCursor.HasMore)
                        {
                            if (page.AffectedRows != 0 || page.CommandTag.Length != 0)
                            {
                                throw new InvalidOperationException(
                                    $"MsSqlCursor reported AffectedRows={page.AffectedRows}/Tag='{page.CommandTag}' while HasMore was still true.");
                            }
                        }
                        else if (hadMoreBefore)
                        {
                            sawFinalTag = !string.IsNullOrEmpty(page.CommandTag);
                            if (expectedExactRows >= 0 && page.AffectedRows != expectedExactRows)
                            {
                                throw new InvalidOperationException(
                                    $"MsSqlCursor final page AffectedRows={page.AffectedRows} != expected {expectedExactRows}.");
                            }
                        }

                        for (var r = 0; r < page.Count; r++)
                        {
                            var row = page[r];
                            for (var c = 0; c < Math.Min(row.Count, 8); c++)
                            {
                                _ = row.IsNull(c);
                            }
                        }

                        totalRead += page.Count;
                        pages++;

                        if (earlyCursorStop && pages >= 2)
                        {
                            break;
                        }

                        if (!sqlCursor.HasMore && !hadMoreBefore)
                        {
                            break;
                        }
                    }

                    if (!earlyCursorStop && expectedExactRows >= 0)
                    {
                        if (totalRead != expectedExactRows)
                        {
                            throw new InvalidOperationException(
                                $"MsSqlCursor total rows read ({totalRead}) != expected ({expectedExactRows}).");
                        }

                        if (expectedExactRows > 0 && !sawFinalTag)
                        {
                            throw new InvalidOperationException(
                                "MsSqlCursor final page did not carry a non-empty CommandTag.");
                        }
                    }

                    if (earlyStmtDispose)
                    {
                        DisposeNativeSafely(stmt);
                        stmt = null;
                    }

                    // Dispose cursor and verify post-dispose invariants (HasMore == false, ReadAsync throws ODE, double dispose ok)
                    sqlCursor.DisposeAsync().AsTask().GetAwaiter().GetResult();
                    if (sqlCursor.HasMore)
                    {
                        throw new InvalidOperationException("MsSqlCursor.HasMore was true after DisposeAsync.");
                    }

                    try
                    {
                        _ = sqlCursor.ReadAsync(1, CancellationToken.None).AsTask().GetAwaiter().GetResult();
                        throw new InvalidOperationException("MsSqlCursor.ReadAsync succeeded after DisposeAsync.");
                    }
                    catch (ObjectDisposedException)
                    {
                    }

                    // Double dispose must be idempotent
                    sqlCursor.DisposeAsync().AsTask().GetAwaiter().GetResult();
                    sqlCursor = null;
                }
                catch (Exception ex) when (TdsFuzzHarness.IsExpectedNativeError(ex))
                {
                }
                finally
                {
                    DisposeNativeSafely(sqlCursor);
                    DisposeNativeSafely(stmt);
                    DisposeNativeSafely(lease);
                }

                controller.ClearQueuedScripts();
                nonce++;
                TdsFuzzHarness.RunSentinelProbe(pool, nonce, $"submachines/cursor step={step}");
            }
        }
        finally
        {
            var disposeTask = pool.DisposeAsync().AsTask();
            if (!disposeTask.Wait(TimeSpan.FromSeconds(3)))
            {
                throw new TimeoutException("MsSqlPool.DisposeAsync() hung during cursor submachine fuzzing.");
            }
        }

        if (pool.Size != 0)
        {
            throw new InvalidOperationException(
                $"Pool hygiene violation after cursor fuzzing: pool.Size={pool.Size}.");
        }

        controller.VerifyAllStreamsDisposed();
    }

    // =========================================================================
    // Mode 1: ENVCHANGE Routing / MsSqlRoutingInfo, RETURNVALUE, INFO, NBCROW, ExecuteResultReaderAsync
    // =========================================================================
    private static void RunRoutingAndResultReaderSubmachine(ReadOnlySpan<byte> data)
    {
        var control = data[0];
        var subMode = (control >> 2) & 0x03;
        var chunkSize = TdsFuzzHarness.ChunkSizes[(control >> 4) & 0x07];
        var body = data[1..];

        switch (subMode)
        {
            case 0:
                RunLoginRoutingFuzz(body, chunkSize, rawFramed: false);
                break;
            case 1:
                RunLoginRoutingFuzz(body, chunkSize, rawFramed: true);
                break;
            case 2:
                RunDirectResultReaderFuzz(body, chunkSize);
                break;
            default:
                RunReturnValueAndEnvChangeDirectFuzz(body);
                break;
        }
    }

    private static void RunLoginRoutingFuzz(ReadOnlySpan<byte> body, int chunkSize, bool rawFramed)
    {
        if (body.IsEmpty)
        {
            return;
        }

        byte[] tokenPayload;
        if (rawFramed)
        {
            tokenPayload = body.ToArray();
        }
        else
        {
            // Structured ENVCHANGE Routing builder driven by fuzz bytes (odd UTF-16 lengths, huge host, port 0, multi-envchange, etc.)
            var cursor = new FuzzByteCursor(body);
            var flags = cursor.NextByte();
            ArrayBufferWriter<byte> w = new();

            if ((flags & 0x01) != 0)
            {
                WriteEnvChangeString(w, TdsEnvironmentChange.Database, "routed_db", "master");
            }

            if ((flags & 0x02) != 0)
            {
                WriteEnvChangeString(w, TdsEnvironmentChange.PacketSize, (flags & 0x04) != 0 ? "8192" : "1024", "4096");
            }

            var routingCount = 1 + ((flags >> 3) & 0x03);
            for (var i = 0; i < routingCount; i++)
            {
                var rFlags = cursor.NextByte();
                var protocol = (rFlags & 0x07) == 0 ? (byte)1 : (byte)0;
                var port = (rFlags & 0x08) != 0 ? (ushort)0 : cursor.NextUInt16();
                var rawHostLen = cursor.NextByte();
                var hostBytes = cursor.NextSlice(Math.Min((int)rawHostLen, 128));

                ArrayBufferWriter<byte> routingBody = new();
                routingBody.WriteByte(protocol);
                routingBody.WriteUInt16LittleEndian(port);
                if ((rFlags & 0x10) != 0)
                {
                    // Char count mismatch or huge char count
                    routingBody.WriteUInt16LittleEndian(cursor.NextUInt16());
                    routingBody.Write(hostBytes);
                }
                else if ((rFlags & 0x20) != 0)
                {
                    // Odd byte length / raw bytes directly as UTF-16
                    routingBody.WriteUInt16LittleEndian((ushort)(hostBytes.Length / 2));
                    routingBody.Write(hostBytes);
                }
                else
                {
                    var hostStr = Encoding.UTF8.GetString(hostBytes);
                    routingBody.WriteUInt16LittleEndian((ushort)hostStr.Length);
                    routingBody.WriteUtf16(hostStr);
                }

                // Optionally truncate routing payload
                var routingSpan = routingBody.WrittenSpan;
                if ((rFlags & 0x40) != 0 && routingSpan.Length > 1)
                {
                    routingSpan = routingSpan[..(routingSpan.Length - 1)];
                }

                ArrayBufferWriter<byte> envBody = new();
                envBody.WriteByte(TdsEnvironmentChange.Routing);
                var declaredLen = (rFlags & 0x80) != 0
                    ? cursor.NextUInt16()
                    : checked((ushort)routingSpan.Length);
                envBody.WriteUInt16LittleEndian(declaredLen);
                envBody.Write(routingSpan);
                envBody.WriteUInt16LittleEndian(0);

                w.WriteByte(TdsTokenType.EnvironmentChange);
                w.WriteUInt16LittleEndian(checked((ushort)envBody.WrittenCount));
                w.Write(envBody.WrittenSpan);
            }

            if ((flags & 0x20) != 0)
            {
                // LOGINACK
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
            }

            if ((flags & 0x40) != 0)
            {
                // INFO token
                ArrayBufferWriter<byte> info = new();
                info.WriteInt32LittleEndian(5701);
                info.WriteByte(1);
                info.WriteByte(0);
                info.WriteUInt16LittleEndian(2);
                info.WriteUtf16("ok");
                info.WriteBVarChar("s");
                info.WriteBVarChar("");
                info.WriteInt32LittleEndian(1);
                w.WriteByte(TdsTokenType.Info);
                w.WriteUInt16LittleEndian(checked((ushort)info.WrittenCount));
                w.Write(info.WrittenSpan);
            }

            w.WriteByte(TdsTokenType.Done);
            w.WriteUInt16LittleEndian(0);
            w.WriteUInt16LittleEndian(0);
            w.WriteInt64LittleEndian(0);

            tokenPayload = w.WrittenSpan.ToArray();
        }

        var wireBytes = TdsPacketFramer.Frame(tokenPayload, TdsMessageType.TabularResult, packetSize: 512);
        using var stream = new FiniteDuplexStream(wireBytes, chunkSize);
        var options = TdsFuzzHarness.CreateOptions(4096);
        var conn = TdsFuzzHarness.CreateRawConnection(stream, options);
        try
        {
            var routing = TdsFuzzHarness.InitializeConnection(conn, CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();

            if (routing is { } info)
            {
                if (string.IsNullOrWhiteSpace(info.Host) || info.Port is <= 0 or > 65535)
                {
                    throw new InvalidOperationException(
                        $"MsSqlRoutingInfo invariant violated: Host='{info.Host}', Port={info.Port}.");
                }
            }
        }
        catch (Exception ex) when (
            ex is InvalidDataException
                or EndOfStreamException
                or NotSupportedException
                or MsSqlException
                or SqlClientException
                or AuthenticationException
                or IOException)
        {
        }
        finally
        {
            conn.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static void RunDirectResultReaderFuzz(ReadOnlySpan<byte> body, int chunkSize)
    {
        if (body.Length < 2)
        {
            return;
        }

        var flags = body[0];
        var payload = body[1..];
        var autoFrame = (flags & 0x01) != 0;
        var packetSize = TdsFuzzHarness.ServerPacketSizes[(flags >> 1) & 0x03];
        var earlyDispose = (flags & 0x08) != 0;
        var useParams = (flags & 0x10) != 0;

        var wireBytes = autoFrame
            ? TdsPacketFramer.Frame(payload, TdsMessageType.TabularResult, packetSize)
            : payload.ToArray();

        using var stream = new FiniteDuplexStream(wireBytes, chunkSize);
        var options = TdsFuzzHarness.CreateOptions(4096);
        var conn = TdsFuzzHarness.CreateRawConnection(stream, options);
        var infoCount = 0;
        conn.InfoMessage += _ => infoCount++;

        ISqlRowReader? reader = null;
        try
        {
            reader = useParams
                ? conn.ExecuteResultReaderAsync("SELECT @p1", SqlParameters.Create(7), ["@p1"], CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult()
                : conn.ExecuteResultReaderAsync("SELECT 1; SELECT 2", default, CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();

            var boundary = (ISqlResultBoundaryReader)reader;
            var records = (ISqlRecordsAffectedReader)reader;

            var resultLimit = earlyDispose ? 1 : 12;
            var resultSets = 0;
            do
            {
                var hasRows = boundary.InitializeAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
                if (hasRows)
                {
                    var rowLimit = earlyDispose ? 1 : 32;
                    var rowsRead = 0;
                    do
                    {
                        var fieldCount = Math.Min(reader.FieldCount, 32);
                        for (var c = 0; c < fieldCount; c++)
                        {
                            if (!reader.IsNull(c))
                            {
                                ReadSafeCell(reader, c);
                            }
                        }

                        rowsRead++;
                    }
                    while (rowsRead < rowLimit &&
                           reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult());
                }

                _ = records.RecordsAffected;
                resultSets++;
            }
            while (resultSets < resultLimit &&
                   boundary.NextResultAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult());
        }
        catch (Exception ex) when (TdsFuzzHarness.IsExpectedNativeError(ex))
        {
        }
        finally
        {
            DisposeNativeSafely(reader);
            conn.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static void RunReturnValueAndEnvChangeDirectFuzz(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty)
        {
            return;
        }

        // 1. Direct ENVCHANGE(Routing) parser fuzz
        var routingEnv = new byte[1 + body.Length];
        routingEnv[0] = TdsEnvironmentChange.Routing;
        body.CopyTo(routingEnv.AsSpan(1));
        try
        {
            var info = TdsTokenReader.ParseEnvironmentChange(routingEnv);
            if (info.Routing is { } r && (string.IsNullOrWhiteSpace(r.Host) || r.Port is <= 0 or > 65535))
            {
                throw new InvalidOperationException(
                    $"TdsTokenReader.ParseEnvironmentChange returned invalid Routing Host='{r.Host}', Port={r.Port}.");
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }

        // 2. Direct ENVCHANGE(arbitrary type) parser fuzz
        try
        {
            var info = TdsTokenReader.ParseEnvironmentChange(body);
            if (info.PacketSize is int ps && ps is < 512 or > 32767)
            {
                throw new InvalidOperationException(
                    $"TdsTokenReader.ParseEnvironmentChange returned out-of-range PacketSize={ps}.");
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }

        // 3. Direct RETURNVALUE token + GetPreparedHandle() fuzz
        try
        {
            var tokenReader = new TdsTokenReader(body.ToArray());
            var rv = tokenReader.ReadReturnValue();
            try
            {
                var handle = rv.GetPreparedHandle();
                if (handle <= 0)
                {
                    throw new InvalidOperationException($"GetPreparedHandle returned non-positive handle {handle}.");
                }
            }
            catch (InvalidDataException)
            {
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
    }

    // =========================================================================
    // Mode 2: TdsQueryParser + MsSqlAdoReaderFactory.CanExecuteNonQuery / ApexSqlText SQL Lexer
    // =========================================================================
    private static void RunQueryParserAndSqlLexerSubmachine(ReadOnlySpan<byte> data)
    {
        var control = data[0];
        var body = data[1..];

        // Sub-path A: TdsQueryParser reuse across multiple messages (both Query & NonQuery paths)
        if ((control & 0x04) != 0)
        {
            RunTdsQueryParserReuseFuzz(body, control);
            return;
        }

        // Sub-path B: Raw UTF-8 SQL lexer & TdsRequestWriter fuzzing
        var rawSql = Encoding.UTF8.GetString(body);
        FuzzRawSqlLexer(rawSql, body);

        // Sub-path C: Structured T-SQL invariant checks!
        FuzzStructuredTSqlInvariants(body);
    }

    private static void RunTdsQueryParserReuseFuzz(ReadOnlySpan<byte> body, byte control)
    {
        if (body.Length < 2)
        {
            return;
        }

        var chunkSize = TdsFuzzHarness.ChunkSizes[(control >> 3) & 0x07];
        var packetSize = TdsFuzzHarness.ServerPacketSizes[(control >> 6) & 0x03];
        var decoder = new MsSqlRowDecoder(stringCacheCapacity: 8, stringCacheMaximumByteLength: 64);
        var shapes = new TdsResultShapeCache();
        var parser = new TdsQueryParser(decoder, shapes);

        try
        {
            // Split body into 2 chunks to exercise TdsQueryParser.Reset() and multi-message reuse!
            var split = body.Length / 2;
            ReadOnlySpan<byte> part1 = body[..split];
            ReadOnlySpan<byte> part2 = body[split..];

            ParseOnePayload(parser, part1, chunkSize, packetSize, nonQuery: (control & 0x01) != 0);
            parser.Reset();
            ParseOnePayload(parser, part2, chunkSize, packetSize, nonQuery: (control & 0x01) == 0);
        }
        finally
        {
            parser.Release();
        }
    }

    private static void ParseOnePayload(
        TdsQueryParser parser,
        ReadOnlySpan<byte> payload,
        int chunkSize,
        int packetSize,
        bool nonQuery)
    {
        var framed = TdsPacketFramer.Frame(payload, TdsMessageType.TabularResult, packetSize);
        using var stream = new ChunkedMemoryStream(framed, chunkSize);
        var packetReader = TdsPacketReader.CreateBuffered(stream);
        try
        {
            var msgType = packetReader.BeginMessageAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            if (msgType != TdsMessageType.TabularResult)
            {
                return;
            }

            var tokens = new TdsStreamingTokenReader(packetReader, CancellationToken.None);
            if (nonQuery)
            {
                _ = parser.ParseNonQueryMessageAsync(
                    tokens,
                    infoHandler: static _ => { },
                    environmentHandler: static _ => { },
                    returnValueHandler: static _ => { }).AsTask().GetAwaiter().GetResult();
            }
            else
            {
                var resp = parser.ParseMessageAsync(
                    tokens,
                    infoHandler: static _ => { },
                    environmentHandler: static _ => { },
                    returnValueHandler: static _ => { }).AsTask().GetAwaiter().GetResult();
                var cur = resp.Rows;
                var rs = 0;
                while (cur is not null && rs++ < 16)
                {
                    for (var r = 0; r < Math.Min(cur.Count, 16); r++)
                    {
                        var row = cur[r];
                        for (var c = 0; c < Math.Min(row.Count, 8); c++)
                        {
                            _ = row.IsNull(c);
                        }
                    }

                    cur = cur.Next;
                }
            }
        }
        catch (Exception ex) when (TdsFuzzHarness.IsExpectedNativeError(ex))
        {
        }
        finally
        {
            packetReader.Release();
        }
    }

    private static void FuzzRawSqlLexer(string rawSql, ReadOnlySpan<byte> bytes)
    {
        _ = MsSqlConnection.GetOperation(rawSql);
        var empty = new MsSqlDbParameterCollection();
        _ = MsSqlAdoReaderFactory.Instance.CanExecuteNonQuery(rawSql, empty);
        _ = s_isSingleStatement(rawSql, false, false, false, true);

        // Verify SqlBatch preserves exact SQL verbatim (never mangles placeholders inside strings/comments/brackets)
        var batch = TdsRequestWriter.BuildSqlBatch(rawSql, 0L);
        var expectedSqlBytes = Encoding.Unicode.GetBytes(rawSql);
        if (batch.Length != 22 + expectedSqlBytes.Length ||
            !batch.Span[22..].SequenceEqual(expectedSqlBytes))
        {
            throw new InvalidOperationException(
                "TdsRequestWriter.BuildSqlBatch altered SQL text bytes instead of preserving them verbatim.");
        }

        // Also fuzz ExtractParameterNames on slices of rawSql
        var pCol = new MsSqlDbParameterCollection();
        var pName = rawSql.Length > 140 ? rawSql[..140] : rawSql;
        pCol.Add(new MsSqlDbParameter { ParameterName = pName, Value = 1 });
        _ = MsSqlAdoReaderFactory.Instance.CanExecuteNonQuery(rawSql, pCol);
        try
        {
            var names = s_extractParamNames(pCol, 1);
            if (names is not null)
            {
                var parameters = SqlParameters.Create(1);
                var defs = TdsRequestWriter.BuildDefinitions(parameters, names);
                if (!TdsRequestWriter.DefinitionsMatch(defs, parameters, names))
                {
                    throw new InvalidOperationException(
                        $"DefinitionsMatch returned false for BuildDefinitions output '{defs}'.");
                }

                _ = TdsRequestWriter.BuildExecuteSql(rawSql, parameters, 0L, names);
                _ = TdsRequestWriter.BuildPrepareExecute(rawSql, defs, parameters, 0L, names);
            }
        }
        catch (ArgumentException)
        {
        }
        catch (OverflowException)
        {
        }

        _ = bytes.Length;
    }

    private static void FuzzStructuredTSqlInvariants(ReadOnlySpan<byte> body)
    {
        if (body.Length < 4)
        {
            return;
        }

        var cursor = new FuzzByteCursor(body);
        var leadKind = cursor.NextByte() % 6;
        var dmlKind = cursor.NextByte() % 5;
        var midTokenKind = cursor.NextByte() % 8;
        var secondStmtKind = cursor.NextByte() % 5;
        var extraByte = cursor.NextByte();

        var emptyParams = new MsSqlDbParameterCollection();

        // Build leading trivia (whitespace, -- line comment, /* block */, nested /* /* */ ... */)
        var leadingIsNestedWithFakeDml = false;
        string leading = leadKind switch
        {
            0 => "   \t\r\n",
            1 => "-- INSERT INTO fake; SELECT 1\n",
            2 => "/* UPDATE fake; */ ",
            3 => "/* outer /* inner */ still comment */ ",
            4 => BuildNestedCommentWithFakeDml(out leadingIsNestedWithFakeDml),
            _ => string.Empty,
        };

        string dml = dmlKind switch
        {
            0 => "INSERT INTO [dbo].[t]]1] ([a;b], [c]) VALUES (N'O''Brien; @P1', '@P2')",
            1 => "UPDATE [dbo].[t] SET [v] = 'x;y -- /* @P1' WHERE [id] = @P1",
            2 => "DELETE FROM [dbo].[t] WHERE [name] = \"col\"\";x\"",
            3 => "MERGE INTO [t] USING [s] ON [t].[id] = [s].[id] WHEN MATCHED THEN DELETE",
            _ => "SELECT [a;b], N'foo;bar' FROM [dbo].[t]",
        };

        bool isRealDml = dmlKind < 4;

        // Middle clause / comment / string / bracketed identifier
        string middle = midTokenKind switch
        {
            0 => string.Empty,
            1 => " /* simple ; comment */",
            2 => " -- trailing ; comment\n",
            3 => " /* outer /* inner */ still ; comment */",
            4 => " /* outer /* inner */ ' still inside outer comment */",
            5 => " /* outer /* inner */ [ still inside outer comment */",
            6 => " /* outer /* inner */ -- still inside outer comment */",
            _ => " /* outer /* inner */ \" still inside outer comment */",
        };

        // Optional real second statement after a real top-level semicolon
        bool hasSecondStatement = secondStmtKind >= 2;
        string tail = secondStmtKind switch
        {
            0 => string.Empty,
            1 => ";   /* trailing empty */",
            2 => "; DELETE FROM [dbo].[t]",
            3 => "; SELECT 1",
            _ => "; INSERT INTO [dbo].[t] VALUES (2)",
        };

        var sql = leading + dml + middle + tail;

        var canNonQuery = MsSqlAdoReaderFactory.Instance.CanExecuteNonQuery(sql, emptyParams);
        var isSingle = s_isSingleStatement(sql, false, false, false, true);

        // Invariant 1: Real multi-statement T-SQL MUST NEVER return CanExecuteNonQuery == true or IsSingleStatement == true!
        if (hasSecondStatement && (canNonQuery || isSingle))
        {
            throw new InvalidOperationException(
                $"T-SQL LEXER INVARIANT VIOLATION: multi-statement query misclassified as single/non-query! " +
                $"CanExecuteNonQuery={canNonQuery}, IsSingleStatement={isSingle}, SQL={sql}");
        }

        // Invariant 2: A SELECT statement (even preceded by valid T-SQL nested block comments containing DML text)
        // MUST NEVER return CanExecuteNonQuery == true!
        if (!isRealDml && canNonQuery)
        {
            throw new InvalidOperationException(
                $"T-SQL LEXER INVARIANT VIOLATION: non-DML SELECT statement returned CanExecuteNonQuery=true! " +
                $"nestedFakeDml={leadingIsNestedWithFakeDml}, SQL={sql}");
        }

        // Invariant 3: Verify TdsRequestWriter.BuildExecuteSql preserves SQL with placeholders in strings/comments/brackets verbatim!
        if ((extraByte & 1) != 0)
        {
            var rpc = TdsRequestWriter.BuildExecuteSql(sql, SqlParameters.Create(42), 0L);
            var sqlUtf16 = Encoding.Unicode.GetBytes(sql);
            if (rpc.Span.IndexOf(sqlUtf16) < 0)
            {
                throw new InvalidOperationException(
                    $"TdsRequestWriter.BuildExecuteSql did not preserve SQL text verbatim: {sql}");
            }
        }
    }

    private static string BuildNestedCommentWithFakeDml(out bool flag)
    {
        flag = true;
        return "/* outer /* inner */ INSERT INTO fake VALUES (1) */ ";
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

    private static void ReadSafeCell(ISqlRowReader reader, int ordinal)
    {
        var type = (byte)reader.Columns[ordinal].TypeId;
        switch (type)
        {
            case TdsDataType.Int4:
                _ = reader.GetInt32(ordinal);
                break;
            case TdsDataType.Int8:
                _ = reader.GetInt64(ordinal);
                break;
            case TdsDataType.Bit:
            case TdsDataType.BitN:
                _ = reader.GetBoolean(ordinal);
                break;
            case TdsDataType.NVarChar:
            case TdsDataType.VarChar:
            case TdsDataType.BigVarChar:
                _ = reader.GetString(ordinal);
                break;
            case TdsDataType.BigVarBinary:
            case TdsDataType.VarBinary:
                _ = reader.GetBytes(ordinal);
                break;
            case TdsDataType.Decimal:
            case TdsDataType.Numeric:
            case TdsDataType.DecimalN:
            case TdsDataType.NumericN:
                try
                {
                    _ = reader.Get<object>(ordinal);
                }
                catch (OverflowException)
                {
                }

                break;
            default:
                _ = reader.Get<object>(ordinal);
                break;
        }
    }

    private static void DisposeNativeSafely(IAsyncDisposable? disposable)
    {
        if (disposable is null)
        {
            return;
        }

        try
        {
            disposable.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
        catch (Exception ex) when (TdsFuzzHarness.IsExpectedNativeError(ex))
        {
        }
    }
}
