using System.Security.Authentication;
using System.Text.Json;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class WireSessionTarget
{
    private static readonly byte[] s_channelBinding = [0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var mode = data[0] % 12;
        var flags = data[1];
        var chunkMode = flags & 7;
        var wireBytes = data[2..];

        var options = new PgConnectOptions
        {
            Host = "fuzz.local",
            Port = 5432,
            Username = "fuzzuser",
            Password = "fuzzpassword",
            Database = "fuzzdb",
            ChannelBinding = (flags & 24) switch
            {
                8 => PgChannelBinding.Disable,
                16 => PgChannelBinding.Require,
                _ => PgChannelBinding.Prefer,
            },
            CachePreparedStatements = (flags & 32) != 0,
            StringCacheCapacity = 16,
            Utf8BytesCacheCapacity = 16,
        };

        var secure = (flags & 64) != 0;
        var authMethod = (flags & 128) != 0
            ? SqlAuthenticationMethod.BearerToken
            : SqlAuthenticationMethod.Password;
        var cb = secure ? s_channelBinding : null;

        RunAsync(mode, options, wireBytes.ToArray(), chunkMode, secure, cb, authMethod)
            .GetAwaiter()
            .GetResult();
    }

    private static async Task RunAsync(
        int mode,
        PgConnectOptions options,
        byte[] wireBytes,
        int chunkMode,
        bool secure,
        byte[]? channelBinding,
        SqlAuthenticationMethod authMethod)
    {
        await using var stream = new FuzzDuplexStream(wireBytes, chunkMode);
        await using var conn = PgInternals.CreateInMemoryConnection(options, stream, secure, channelBinding, authMethod);

        // Attach event listeners to exercise Notice / Notification parsing and InvokeSafely.
        conn.Notice += static n => { _ = n.Message; _ = n.SqlState; };
        conn.Notification += static n => { _ = n.Channel; _ = n.Payload; };

        try
        {
            switch (mode)
            {
                case 0: // Full startup/auth handshake + follow-up simple query
                    await PgInternals.InitializeAsync(conn, CancellationToken.None);
                    _ = conn.DatabaseMetadata;
                    _ = conn.ProcessId;
                    _ = conn.SecretKey;
                    var postInitRows = await conn.QueryAsync("SELECT 1");
                    ConsumeRowSetChain(postInitRows);
                    break;

                case 1: // Simple query (single or multi-result)
                    var simpleRows = await conn.QueryAsync("SELECT 1");
                    ConsumeRowSetChain(simpleRows);
                    break;

                case 2: // Extended query with parameters (cached or uncached)
                    var extRows = await conn.QueryAsync("SELECT $1", SqlParameters.Create(42));
                    ConsumeRowSetChain(extRows);
                    break;

                case 3: // Typed extended query
                    var typedRows = await conn.QueryTypedAsync(
                        "SELECT $1",
                        PgParameters.Create(PgParameter.Create(PgType.Integer, 42)));
                    ConsumeRowSetChain(typedRows);
                    break;

                case 4: // Non-query ExecuteAsync
                    var cmdResult = await conn.ExecuteAsync("UPDATE t SET x = 1");
                    _ = cmdResult.AffectedRows;
                    _ = cmdResult.CommandTag;
                    break;

                case 5: // Streaming PgRowReader (exercises PumpAsync + TryReadBufferedRow)
                    await using (var reader = await conn.ExecuteReaderAsync("SELECT 1"))
                    {
                        var readLimit = 0;
                        while (readLimit++ < 256 && await reader.ReadAsync())
                        {
                            var colCount = Math.Min(reader.FieldCount, 32);
                            for (var i = 0; i < colCount; i++)
                            {
                                try
                                {
                                    if (!reader.IsNull(i))
                                    {
                                        _ = reader.Get<object>(i);
                                    }
                                }
                                catch (Exception ex) when (IsExpectedCellException(ex))
                                {
                                }
                            }
                        }
                    }

                    break;

                case 6: // Multi-result streaming PgResultReader
                    await using (var resultReader = await conn.ExecuteResultReaderAsync("SELECT 1; SELECT 2", default, default))
                    {
                        var boundary = (ISqlResultBoundaryReader)resultReader;
                        var resultSets = 0;
                        do
                        {
                            var hasRow = await boundary.InitializeAsync();
                            var rowLimit = 0;
                            while (hasRow && rowLimit++ < 128)
                            {
                                var colCount = Math.Min(resultReader.FieldCount, 32);
                                for (var i = 0; i < colCount; i++)
                                {
                                    try
                                    {
                                        if (!resultReader.IsNull(i))
                                        {
                                            _ = resultReader.Get<object>(i);
                                        }
                                    }
                                    catch (Exception ex) when (IsExpectedCellException(ex))
                                    {
                                    }
                                }

                                hasRow = await resultReader.ReadAsync();
                            }

                            _ = ((ISqlRecordsAffectedReader)resultReader).RecordsAffected;
                        }
                        while (++resultSets < 32 && await boundary.NextResultAsync());
                    }

                    break;

                case 7: // PrepareAsync + Execute + Collect + Close
                    await using (var stmt = await conn.PrepareAsync("SELECT $1"))
                    {
                        var rows = await stmt.QueryAsync(SqlParameters.Create(7));
                        ConsumeRowSetChain(rows);
                    }

                    break;

                case 8: // Batch execution
                    var batch = new PgBatch();
                    batch.Add("SELECT 1");
                    batch.Add("SELECT 2");
                    var batchReader = await conn.ExecuteBatchAsync(batch);
                    foreach (var rs in batchReader)
                    {
                        ConsumeRowSetChain(rs);
                    }

                    break;

                case 9: // Binary COPY IN
                    await using (var importer = await conn.BeginBinaryImportAsync("COPY t FROM STDIN BINARY"))
                    {
                        await importer.CompleteAsync();
                    }

                    break;

                case 10: // WaitForNotificationAsync
                    var notification = await conn.WaitForNotificationAsync(CancellationToken.None);
                    _ = notification.Channel;
                    _ = notification.Payload;
                    break;

                case 11: // BeginTransactionAsync + CommitAsync
                    await using (var tx = await conn.BeginTransactionAsync())
                    {
                        await tx.CommitAsync();
                    }

                    break;
            }
        }
        catch (Exception ex) when (IsExpectedProtocolException(ex))
        {
        }
    }

    private static void ConsumeRowSetChain(SqlRowSet first)
    {
        var chainLimit = 0;
        for (SqlRowSet? rs = first; rs is not null && chainLimit++ < 64; rs = rs.Next)
        {
            _ = rs.AffectedRows;
            _ = rs.CommandTag;
            var rowLimit = Math.Min(rs.Count, 128);
            var colLimit = Math.Min(rs.Columns.Count, 32);
            for (var r = 0; r < rowLimit; r++)
            {
                var row = rs[r];
                for (var c = 0; c < colLimit; c++)
                {
                    try
                    {
                        if (!row.IsNull(c))
                        {
                            _ = row.Get<object>(c);
                        }
                    }
                    catch (Exception ex) when (IsExpectedCellException(ex))
                    {
                    }
                }
            }
        }
    }

    private static bool IsExpectedProtocolException(Exception ex) =>
        ex is InvalidDataException or
            EndOfStreamException or
            IOException or
            PgException or
            PgBatchException or
            SqlClientException or
            AuthenticationException or
            NotSupportedException or
            PgUnsupportedTypeException or
            FormatException or
            JsonException;

    private static bool IsExpectedCellException(Exception ex) =>
        IsExpectedProtocolException(ex) || ex is InvalidCastException;
}
