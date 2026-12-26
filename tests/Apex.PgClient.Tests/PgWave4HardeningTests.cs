using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Transactions;
using Apex.PgClient.Internal;
using Apex.SqlClient;
using static Apex.PgClient.Tests.PgConnectionWireTests;

namespace Apex.PgClient.Tests;

[TestClass]
public sealed class PgWave4HardeningTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    // =========================================================================
    // Area 1: PgWireWriter RollbackTo(mark), FlushAsync buffer reset/shrink,
    //         and PgConnection.WriteCopyDataAsync invalidation
    // =========================================================================

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task PgWireWriterRollsBackAllControlWritersOnEncodingError(bool unpairedSurrogate)
    {
        var invalidText = unpairedSurrogate ? "bad" + '\uD800' + "surrogate" : "bad\0name";
        var expectedException = unpairedSurrogate ? typeof(EncoderFallbackException) : typeof(ArgumentException);
        using MemoryStream stream = new();
        PgWireWriter writer = new(stream, new PgTypeRegistry());

        // Seed an earlier unflushed pipelined message to prove RollbackTo preserves the prefix.
        writer.WriteQuery("SELECT 1");
        var prefixLength = writer.WrittenCount;
        Assert.IsGreaterThan(0, prefixLength);

        async Task AssertRolledBackAsync(Func<ValueTask> action)
        {
            var thrown = await Assert.ThrowsAsync<Exception>(() => action().AsTask());
            Assert.IsInstanceOfType(thrown, expectedException);
            Assert.AreEqual(prefixLength, writer.WrittenCount);
            Assert.AreEqual(0, stream.Length);
        }

        await AssertRolledBackAsync(() => writer.WritePrepareAsync(invalidText, "SELECT 1", CancellationToken.None));
        await AssertRolledBackAsync(() => writer.WritePrepareAsync("stmt1", invalidText, CancellationToken.None));
        await AssertRolledBackAsync(() => writer.WriteCopyFailAsync(invalidText, CancellationToken.None));
        await AssertRolledBackAsync(() => writer.WriteExecutePortalAsync(invalidText, 10, CancellationToken.None));
        await AssertRolledBackAsync(() => writer.WriteClosePortalAsync(invalidText, CancellationToken.None));
        await AssertRolledBackAsync(() => writer.WriteCloseStatementAsync(invalidText, CancellationToken.None));

        // Long statement name (> 64 chars) hits the non-fast path of WriteBindDescribeExecuteNoParameters.
        var longInvalidStatement = new string('s', 70) + invalidText;
        var thrownNoParams = Assert.Throws<Exception>(() =>
            writer.WritePreparedQuery(longInvalidStatement, default, describePortal: true));
        Assert.IsInstanceOfType(thrownNoParams, expectedException);
        Assert.AreEqual(prefixLength, writer.WrittenCount);

        // Non-empty portal name with 0 parameters also hits WriteBindDescribeExecuteNoParameters via WriteOpenPortalAsync.
        await AssertRolledBackAsync(() =>
            writer.WriteOpenPortalAsync(invalidText, "stmt1", default, 10, CancellationToken.None));

        // Flushing now must send ONLY the clean prefix ("SELECT 1") with zero partial garbage bytes.
        await writer.FlushAsync(CancellationToken.None);
        Assert.AreEqual(0, writer.WrittenCount);

        stream.Position = 0;
        var (type, payload) = await ReadMessageAsync(stream);
        Assert.AreEqual((byte)'Q', type);
        Assert.AreEqual("SELECT 1", FirstCStringValue(payload));
        Assert.AreEqual(stream.Length, stream.Position);
    }

    [TestMethod]
    public async Task PrepareAsyncEncodingErrorLeavesConnectionUsableWithoutPartialWireBytes()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            // Must receive ONLY the subsequent valid query, with zero leftover Parse bytes.
            var (type, payload) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            Assert.AreEqual("SELECT 'clean'", FirstCStringValue(payload));
            await WriteSingleTextResultAsync(stream, "clean", cts.Token);

            var (terminate, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'X', terminate);
        });

        await using (var connection = await PgClient.ConnectAsync(CreateOptions(port)))
        {
            await Assert.ThrowsExactlyAsync<ArgumentException>(
                () => connection.PrepareAsync("SELECT 'bad\0sql'").AsTask().WaitAsync(Timeout));
            await Assert.ThrowsExactlyAsync<EncoderFallbackException>(
                () => connection.PrepareAsync("SELECT '\uD800'").AsTask().WaitAsync(Timeout));

            Assert.IsTrue(connection.IsUsable);
            Assert.IsTrue(connection.IsReadyForPool);

            var rows = await connection.QueryAsync("SELECT 'clean'").AsTask().WaitAsync(Timeout);
            Assert.AreEqual("clean", rows[0].Get<string>(0));
        }

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task PgWireWriterResetsBufferOnFailedOrCanceledFlushSoCopyFailNeverContainsStaleCopyData(
        bool failAsynchronously)
    {
        using FailingOnceStream stream = new(failAsynchronously);
        PgWireWriter writer = new(stream, new PgTypeRegistry());

        var payload = new byte[64];
        payload.AsSpan().Fill(0xAB);

        await Assert.ThrowsExactlyAsync<IOException>(
            () => writer.WriteCopyDataAsync(payload, CancellationToken.None).AsTask());
        Assert.AreEqual(0, writer.WrittenCount);

        // Next write must contain ONLY the CopyFail ('f') message, with zero stale CopyData ('d') bytes.
        await writer.WriteCopyFailAsync("abort copy", CancellationToken.None);
        Assert.AreEqual(0, writer.WrittenCount);

        var written = stream.WrittenBytes;
        using MemoryStream reader = new(written);
        var (type, failPayload) = await ReadMessageAsync(reader);
        Assert.AreEqual((byte)'f', type);
        Assert.AreEqual("abort copy", FirstCStringValue(failPayload));
        Assert.AreEqual(reader.Length, reader.Position);
    }

    [TestMethod]
    public async Task PgWireWriterShrinksRetainedBufferAfterLargeSuccessfulOrFailedFlush()
    {
        var largeSize = PgWireWriter.RetainedBufferLimit + (128 * 1024);
        var largePayload = new byte[largeSize];

        // 1. Successful flush shrinks retained buffer back below threshold.
        using (MemoryStream sink = new())
        {
            PgWireWriter writer = new(sink, new PgTypeRegistry());
            await writer.WriteCopyDataAsync(largePayload, CancellationToken.None);
            Assert.IsLessThanOrEqualTo(PgWireWriter.RetainedBufferLimit, writer.RetainedCapacity);
            Assert.AreEqual(0, writer.WrittenCount);
        }

        // 2. Failed/canceled flush also shrinks retained buffer in finally.
        using (FailingOnceStream failing = new(failAsynchronously: true))
        {
            PgWireWriter writer = new(failing, new PgTypeRegistry());
            await Assert.ThrowsExactlyAsync<IOException>(
                () => writer.WriteCopyDataAsync(largePayload, CancellationToken.None).AsTask());
            Assert.IsLessThanOrEqualTo(PgWireWriter.RetainedBufferLimit, writer.RetainedCapacity);
            Assert.AreEqual(0, writer.WrittenCount);
        }

        // 3. Failed encoding that grew past threshold and rolled back to mark 0 shrinks retained buffer.
        using (MemoryStream sink = new())
        {
            PgWireWriter writer = new(sink, new PgTypeRegistry());
            var hugeInvalidSql = new string('a', largeSize) + "\0";
            await Assert.ThrowsExactlyAsync<ArgumentException>(
                () => writer.WritePrepareAsync("stmt", hugeInvalidSql, CancellationToken.None).AsTask());
            Assert.IsLessThanOrEqualTo(PgWireWriter.RetainedBufferLimit, writer.RetainedCapacity);
            Assert.AreEqual(0, writer.WrittenCount);
        }
    }

    [TestMethod]
    public async Task WriteCopyDataCancellationMidCopyInvalidatesConnectionAndNeverSendsCopyFail()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var sawCopyFail = false;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            var (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            // CopyInResponse: binary format (1), 1 column in binary format (1).
            await WriteMessageAsync(stream, (byte)'G', [1, 0, 1, 0, 1], cts.Token);

            // Drain whatever arrives until EOF; must NEVER see CopyFail ('f').
            try
            {
                while (true)
                {
                    var (msgType, _) = await ReadMessageAsync(stream, cts.Token);
                    if (msgType == (byte)'f')
                    {
                        sawCopyFail = true;
                        break;
                    }
                }
            }
            catch (EndOfStreamException)
            {
            }
            catch (IOException)
            {
            }
        });

        await using (var connection = await PgClient.ConnectAsync(CreateOptions(port)))
        {
            var importer = await connection.BeginBinaryImportAsync(
                "COPY t FROM STDIN (FORMAT BINARY)").AsTask().WaitAsync(Timeout);
            await importer.StartRowAsync().AsTask().WaitAsync(Timeout);
            await importer.WriteAsync(PgParameter.Create(PgType.Integer, 42)).AsTask().WaitAsync(Timeout);

            using CancellationTokenSource canceled = new();
            await canceled.CancelAsync();

            // Flushing the completed row via StartRowAsync with a canceled token fails WriteCopyDataAsync.
            await Assert.ThrowsAsync<OperationCanceledException>(
                () => importer.StartRowAsync(canceled.Token).AsTask().WaitAsync(Timeout));

            Assert.IsFalse(connection.IsUsable);
            Assert.IsFalse(connection.IsReadyForPool);

            // Disposing the importer after invalidated WriteCopyDataAsync must NOT send 'f' CopyFail.
            await importer.DisposeAsync().AsTask().WaitAsync(Timeout);
        }

        await server.WaitAsync(Timeout);
        Assert.IsFalse(sawCopyFail, "CopyFail ('f') must never be sent after a failed/canceled CopyData write.");
    }

    // =========================================================================
    // Area 2: PgTransaction, PgAmbientTransactionEnlistment, PgConnection
    // =========================================================================

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task AmbientCommitReturningRollbackCommandTagThrowsTransactionAbortedException(
        bool twoPhase)
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            // BEGIN
            var (type, payload) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            StringAssert.StartsWith(FirstCStringValue(payload), "BEGIN");
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);

            // COMMIT arrives while PostgreSQL is in aborted transaction state -> answers CommandTag "ROLLBACK"!
            (type, payload) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            Assert.AreEqual("COMMIT", FirstCStringValue(payload));
            await WriteMessageAsync(stream, (byte)'C', CString("ROLLBACK"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'I'], cts.Token);

            var (terminate, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'X', terminate);
        });

        await using (var connection = await PgClient.ConnectAsync(CreateOptions(port)))
        {
            RecordingEnlistment secondResource = new();
            await Assert.ThrowsExactlyAsync<TransactionAbortedException>(async () =>
            {
                using TransactionScope scope = new(TransactionScopeAsyncFlowOption.Enabled);
                await connection.EnlistTransactionAsync(Transaction.Current!).AsTask().WaitAsync(Timeout);
                if (twoPhase)
                {
                    Transaction.Current!.EnlistVolatile(secondResource, EnlistmentOptions.None);
                }

                scope.Complete();
            });

            if (twoPhase)
            {
                Assert.AreEqual("rollback", secondResource.Outcome);
            }

            // PostgreSQL cleanly completed the rollback and returned ReadyForQuery('I'), so connection stays pool-ready.
            Assert.IsTrue(connection.IsUsable);
            Assert.IsTrue(connection.IsReadyForPool);
        }

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    public async Task AmbientCommitAfterInFlightStatementFailureDoesNotSilentlyCommit()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource statementReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource releaseFailure = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            // BEGIN
            var (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);

            // In-flight statement fails only after TransactionScope.Dispose has already entered COMMIT.
            (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            statementReceived.TrySetResult();
            await releaseFailure.Task.WaitAsync(cts.Token);
            await WriteMessageAsync(stream, (byte)'E', ErrorFields("ERROR", "23505", "duplicate"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'E'], cts.Token);

            // Next message is COMMIT, which PostgreSQL answers with CommandComplete("ROLLBACK") + ReadyForQuery('I').
            (type, var payload) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            Assert.AreEqual("COMMIT", FirstCStringValue(payload));
            await WriteMessageAsync(stream, (byte)'C', CString("ROLLBACK"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'I'], cts.Token);

            (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'X', type);
        });

        await using (var connection = await PgClient.ConnectAsync(CreateOptions(port)))
        {
            Task<SqlCommandResult>? failingQuery = null;
            var scopeTask = Task.Run(async () =>
            {
                using TransactionScope scope = new(TransactionScopeAsyncFlowOption.Enabled);
                await connection.EnlistTransactionAsync(Transaction.Current!).AsTask().WaitAsync(Timeout);
                // Start a failing query without awaiting it so _transactionStatus is still 'T' when
                // TransactionScope.Dispose() calls SinglePhaseCommit -> CommitAmbientAsync().
                failingQuery = connection.ExecuteAsync("INSERT INTO t VALUES (1)").AsTask();
                await statementReceived.Task.WaitAsync(Timeout);
                scope.Complete();
                // Release the failure slightly after exiting the scope body so COMMIT queues behind it.
                _ = Task.Run(async () =>
                {
                    await Task.Delay(30);
                    releaseFailure.TrySetResult();
                });
            });

            await Assert.ThrowsExactlyAsync<TransactionAbortedException>(() => scopeTask.WaitAsync(Timeout));
            Assert.IsNotNull(failingQuery);
            await Assert.ThrowsExactlyAsync<PgException>(() => failingQuery.WaitAsync(Timeout));

            Assert.IsTrue(connection.IsUsable);
            Assert.IsTrue(connection.IsReadyForPool);
        }

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    public async Task AmbientRollbackWithActiveCopyDoesNotThrowAndInvalidatesConnection()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            var (type, payload) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            StringAssert.StartsWith(FirstCStringValue(payload), "BEGIN");
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);

            (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            await WriteMessageAsync(stream, (byte)'G', [1, 0, 1, 0, 1], cts.Token);

            // Wait for client abort/disconnect.
            try
            {
                while (await stream.ReadAsync(new byte[64], cts.Token) > 0)
                {
                }
            }
            catch (IOException)
            {
            }
        });

        await using var connection = await PgClient.ConnectAsync(CreateOptions(port));
        PgBinaryImporter importer;
        using (TransactionScope scope = new(TransactionScopeAsyncFlowOption.Enabled))
        {
            await connection.EnlistTransactionAsync(Transaction.Current!).AsTask().WaitAsync(Timeout);
            importer = await connection.BeginBinaryImportAsync("COPY t FROM STDIN (FORMAT BINARY)")
                .AsTask().WaitAsync(Timeout);
            // Exit TransactionScope without scope.Complete() while COPY is active.
            // Rollback must not throw InvalidOperationException and must invalidate the connection.
        }

        Assert.IsFalse(connection.IsUsable);
        Assert.IsFalse(connection.IsReadyForPool);
        await Assert.ThrowsAsync<Exception>(() => importer.DisposeAsync().AsTask().WaitAsync(Timeout));
        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    public async Task AmbientTimeoutRollbackWithActiveCopyDoesNotCrashTimeoutThread()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            _ = await ReadMessageAsync(stream, cts.Token);
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);

            _ = await ReadMessageAsync(stream, cts.Token);
            await WriteMessageAsync(stream, (byte)'G', [1, 0, 1, 0, 1], cts.Token);

            try
            {
                while (await stream.ReadAsync(new byte[64], cts.Token) > 0)
                {
                }
            }
            catch (IOException)
            {
            }
        });

        await using var connection = await PgClient.ConnectAsync(CreateOptions(port));
        PgBinaryImporter? importer = null;
        using (TransactionScope scope = new(
            TransactionScopeOption.Required,
            new TransactionOptions { Timeout = TimeSpan.FromMilliseconds(150) },
            TransactionScopeAsyncFlowOption.Enabled))
        {
            await connection.EnlistTransactionAsync(Transaction.Current!).AsTask().WaitAsync(Timeout);
            importer = await connection.BeginBinaryImportAsync("COPY t FROM STDIN (FORMAT BINARY)")
                .AsTask().WaitAsync(Timeout);

            // Wait for System.Transactions timeout thread to fire Rollback(Enlistment).
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
            while (connection.IsUsable && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25);
            }
        }

        Assert.IsFalse(connection.IsUsable);
        Assert.IsFalse(connection.IsReadyForPool);
        if (importer is not null)
        {
            await Assert.ThrowsAsync<Exception>(() => importer.DisposeAsync().AsTask().WaitAsync(Timeout));
        }

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task AmbientScopeWithActiveRowReaderDoesNotDeadlockAndInvalidatesConnection(
        bool completeScope)
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            // BEGIN
            var (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);

            // Extended query for ExecuteReaderAsync: Parse, Bind, Describe, Execute, Sync
            do
            {
                (type, _) = await ReadMessageAsync(stream, cts.Token);
            }
            while (type != (byte)'S');

            // Send RowDescription + 1 DataRow, then keep the result open so PgRowReader holds the barrier!
            await WriteMessageAsync(stream, (byte)'1', [], cts.Token);
            await WriteMessageAsync(stream, (byte)'2', [], cts.Token);
            await WriteMessageAsync(stream, (byte)'T', Join(Int16(1), Column("v", 25, -1)), cts.Token);
            await WriteMessageAsync(stream, (byte)'D', DataRow("row1"), cts.Token);

            try
            {
                while (await stream.ReadAsync(new byte[64], cts.Token) > 0)
                {
                }
            }
            catch (IOException)
            {
            }
        });

        await using var connection = await PgClient.ConnectAsync(CreateOptions(port));
        ISqlRowReader? reader = null;
        var runScope = Task.Run(async () =>
        {
            using TransactionScope scope = new(TransactionScopeAsyncFlowOption.Enabled);
            await connection.EnlistTransactionAsync(Transaction.Current!).AsTask().WaitAsync(Timeout);
            reader = await connection.ExecuteReaderAsync("SELECT 'row1'").AsTask().WaitAsync(Timeout);
            Assert.IsTrue(await reader.ReadAsync().AsTask().WaitAsync(Timeout));
            Assert.AreEqual("row1", reader.GetString(0));
            Assert.IsTrue(connection.HasActiveReader);
            if (completeScope)
            {
                scope.Complete();
            }
        });

        if (completeScope)
        {
            // Must throw TransactionAbortedException (NOT TransactionInDoubtException and NOT deadlock!).
            await Assert.ThrowsExactlyAsync<TransactionAbortedException>(() => runScope.WaitAsync(Timeout));
        }
        else
        {
            await runScope.WaitAsync(Timeout);
        }

        Assert.IsFalse(connection.IsUsable);
        Assert.IsFalse(connection.IsReadyForPool);

        if (reader is not null)
        {
            await Assert.ThrowsAsync<Exception>(() => reader.DisposeAsync().AsTask().WaitAsync(Timeout));
        }

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    public async Task AmbientRollbackTimesOutBoundedlyWhenServerHangs()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource rollbackReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            _ = await ReadMessageAsync(stream, cts.Token);
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);

            // Read ROLLBACK and intentionally never reply until the client aborts the socket.
            var (type, payload) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            Assert.AreEqual("ROLLBACK", FirstCStringValue(payload));
            rollbackReceived.TrySetResult();

            try
            {
                while (await stream.ReadAsync(new byte[64], cts.Token) > 0)
                {
                }
            }
            catch (IOException)
            {
            }
        });

        await using var connection = await PgClient.ConnectAsync(CreateOptions(port));
        var pgTransaction = await connection.BeginPgTransactionAsync().AsTask().WaitAsync(Timeout);
        PgAmbientTransactionEnlistment enlistment = new(pgTransaction, TimeSpan.FromMilliseconds(150));

        using (CommittableTransaction tx = new())
        {
            tx.EnlistVolatile(enlistment, EnlistmentOptions.None);
            await Task.Run(() => tx.Rollback()).WaitAsync(TimeSpan.FromSeconds(5));
        }

        await rollbackReceived.Task.WaitAsync(Timeout);
        Assert.IsFalse(connection.IsUsable);
        Assert.IsFalse(connection.IsReadyForPool);
        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task ConcurrentOrSequentialPrepareAndRollbackNeverSendsSpuriousRollbackAfterCommit(
        bool concurrentRollback)
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        ConcurrentQueue<string> queries = new();
        TaskCompletionSource commitReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource releaseCommit = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            while (true)
            {
                var (type, payload) = await ReadMessageAsync(stream, cts.Token);
                if (type == (byte)'X')
                {
                    break;
                }

                Assert.AreEqual((byte)'Q', type);
                var sql = FirstCStringValue(payload);
                queries.Enqueue(sql);
                if (sql.StartsWith("BEGIN", StringComparison.Ordinal))
                {
                    await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
                    await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);
                }
                else if (sql == "COMMIT")
                {
                    commitReceived.TrySetResult();
                    if (concurrentRollback)
                    {
                        await releaseCommit.Task.WaitAsync(cts.Token);
                    }

                    await WriteMessageAsync(stream, (byte)'C', CString("COMMIT"), cts.Token);
                    await WriteMessageAsync(stream, (byte)'Z', [(byte)'I'], cts.Token);
                }
                else
                {
                    await WriteMessageAsync(stream, (byte)'C', CString(sql), cts.Token);
                    await WriteMessageAsync(stream, (byte)'Z', [(byte)'I'], cts.Token);
                }
            }
        });

        await using (var connection = await PgClient.ConnectAsync(CreateOptions(port)))
        {
            using CommittableTransaction tx = new();
            await connection.EnlistTransactionAsync(tx).AsTask().WaitAsync(Timeout);
            tx.EnlistVolatile(new AbortOnPrepareEnlistment(), EnlistmentOptions.None);

            var commitTask = Task.Run(() => tx.Commit());
            if (concurrentRollback)
            {
                // Wait until Prepare is mid-COMMIT on the wire, then fire Rollback concurrently!
                await commitReceived.Task.WaitAsync(Timeout);
                var rollbackTask = Task.Run(() =>
                {
                    try
                    {
                        tx.Rollback();
                    }
                    catch (TransactionException)
                    {
                    }
                });
                await Task.Delay(50);
                releaseCommit.TrySetResult();
                await rollbackTask.WaitAsync(Timeout);
            }

            await Assert.ThrowsExactlyAsync<TransactionAbortedException>(
                () => commitTask.WaitAsync(Timeout));

            Assert.IsTrue(connection.IsUsable);
            Assert.IsTrue(connection.IsReadyForPool);
        }

        await server.WaitAsync(Timeout);
        var recorded = queries.ToArray();
        Assert.AreEqual(2, recorded.Length, $"Expected only BEGIN and COMMIT, got: {string.Join(", ", recorded)}");
        StringAssert.StartsWith(recorded[0], "BEGIN");
        Assert.AreEqual("COMMIT", recorded[1]);
    }

    [TestMethod]
    public async Task AmbientSinglePhaseCommitDropAfterSendReportsInDoubt()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            var (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);

            // Receive COMMIT and drop connection before responding -> genuinely InDoubt.
            (type, var payload) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            Assert.AreEqual("COMMIT", FirstCStringValue(payload));
        });

        await using var connection = await PgClient.ConnectAsync(CreateOptions(port));
        await Assert.ThrowsExactlyAsync<TransactionInDoubtException>(async () =>
        {
            using TransactionScope scope = new(TransactionScopeAsyncFlowOption.Enabled);
            await connection.EnlistTransactionAsync(Transaction.Current!).AsTask().WaitAsync(Timeout);
            scope.Complete();
        });

        Assert.IsFalse(connection.IsUsable);
        Assert.IsFalse(connection.IsReadyForPool);
        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    [DataRow("disposed")]
    [DataRow("dead")]
    [DataRow("copy")]
    public async Task AmbientCommitPreSendFailuresReportAbortedNotInDoubt(string mode)
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            // BEGIN
            var (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);

            if (mode == "dead")
            {
                // Read query and drop socket so connection is already stopped before COMMIT.
                _ = await ReadMessageAsync(stream, cts.Token);
                return;
            }

            if (mode == "copy")
            {
                _ = await ReadMessageAsync(stream, cts.Token);
                await WriteMessageAsync(stream, (byte)'G', [1, 0, 1, 0, 1], cts.Token);
            }

            try
            {
                while (await stream.ReadAsync(new byte[64], cts.Token) > 0)
                {
                }
            }
            catch (IOException)
            {
            }
        });

        var connection = await PgClient.ConnectAsync(CreateOptions(port));
        PgBinaryImporter? importer = null;
        try
        {
            // Must throw TransactionAbortedException — NEVER TransactionInDoubtException!
            await Assert.ThrowsExactlyAsync<TransactionAbortedException>(async () =>
            {
                using TransactionScope scope = new(TransactionScopeAsyncFlowOption.Enabled);
                await connection.EnlistTransactionAsync(Transaction.Current!).AsTask().WaitAsync(Timeout);
                switch (mode)
                {
                    case "disposed":
                        await connection.DisposeAsync().AsTask().WaitAsync(Timeout);
                        break;
                    case "dead":
                        await Assert.ThrowsAsync<IOException>(
                            () => connection.ExecuteAsync("SELECT 1").AsTask().WaitAsync(Timeout));
                        break;
                    case "copy":
                        importer = await connection.BeginBinaryImportAsync("COPY t FROM STDIN (FORMAT BINARY)")
                            .AsTask().WaitAsync(Timeout);
                        break;
                }

                scope.Complete();
            });
        }
        finally
        {
            if (importer is not null)
            {
                try
                {
                    await importer.DisposeAsync().AsTask().WaitAsync(Timeout);
                }
                catch
                {
                }
            }

            await connection.DisposeAsync().AsTask().WaitAsync(Timeout);
        }

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    public async Task EnlistVolatileFailureIsNotMaskedByRollbackFailureOnDeadSocket()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using CommittableTransaction tx = new();

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            // Receive BEGIN, roll back the ambient transaction BEFORE returning ReadyForQuery('T'),
            // and immediately drop the socket so the cleanup ROLLBACK also fails with IOException.
            var (type, payload) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            StringAssert.StartsWith(FirstCStringValue(payload), "BEGIN");

            tx.Rollback();
            await WriteMessageAsync(stream, (byte)'C', CString("BEGIN"), cts.Token);
            await WriteMessageAsync(stream, (byte)'Z', [(byte)'T'], cts.Token);
        });

        await using var connection = await PgClient.ConnectAsync(CreateOptions(port));
        // Must surface TransactionException from EnlistVolatile — NOT IOException from RollbackAsync!
        var exception = await Assert.ThrowsExactlyAsync<TransactionException>(
            () => connection.EnlistTransactionAsync(tx).AsTask().WaitAsync(Timeout));
        Assert.IsNotInstanceOfType<IOException>(exception);

        Assert.IsFalse(connection.IsUsable);
        Assert.IsFalse(connection.IsReadyForPool);
        await server.WaitAsync(Timeout);
    }

    // =========================================================================
    // Area 3: PgSubscriber reconnect error, _lifecycle race, TLS 1.3 notify
    // =========================================================================

    [TestMethod]
    public async Task PgSubscriberSurfacesRealReconnectErrorInsteadOfObjectDisposedException()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource initialConnected = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using (var client = await listener.AcceptTcpClientAsync(cts.Token))
            await using (var stream = client.GetStream())
            {
                await ReadStartupAsync(stream, cts.Token);
                await WriteStartupCompleteAsync(stream, cts.Token);
                initialConnected.TrySetResult();
            }

            // Stop listening so reconnect attempts fail with SocketException (ConnectionRefused).
            listener.Stop();
        });

        var retries = 0;
        var subscriber = await PgSubscriber.ConnectAsync(
            CreateOptions(port),
            attempt =>
            {
                retries++;
                return attempt < 2 ? TimeSpan.Zero : null;
            }).AsTask().WaitAsync(Timeout);

        await initialConnected.Task.WaitAsync(Timeout);
        await server.WaitAsync(Timeout);

        var error = await Assert.ThrowsAsync<Exception>(
            () => DrainAsync(subscriber.Notifications).WaitAsync(Timeout));
        Assert.IsNotInstanceOfType<ObjectDisposedException>(error);
        Assert.IsInstanceOfType<SocketException>(error);
        Assert.AreEqual(3, retries);

        // Subsequent SubscribeAsync must expose the same real reconnect error, not ObjectDisposedException.
        var stopped = await Assert.ThrowsExactlyAsync<InvalidOperationException>(
            () => subscriber.SubscribeAsync("orders").AsTask().WaitAsync(Timeout));
        Assert.AreSame(error, stopped.InnerException);

        await subscriber.DisposeAsync().AsTask().WaitAsync(Timeout);
    }

    [TestMethod]
    public async Task PgSubscriberConcurrentSubscribeAndDisposeNeverThrowsSemaphoreDisposed()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource firstListenReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource releaseFirstListen = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            var listenCount = 0;
            try
            {
                while (true)
                {
                    var (type, _) = await ReadMessageAsync(stream, cts.Token);
                    if (type == (byte)'X')
                    {
                        break;
                    }

                    if (type == (byte)'Q')
                    {
                        if (++listenCount == 1)
                        {
                            firstListenReceived.TrySetResult();
                            await releaseFirstListen.Task.WaitAsync(cts.Token);
                        }

                        await WriteMessageAsync(stream, (byte)'C', CString("LISTEN"), cts.Token);
                        await WriteMessageAsync(stream, (byte)'Z', [(byte)'I'], cts.Token);
                    }
                }
            }
            catch (EndOfStreamException)
            {
            }
            catch (IOException)
            {
            }
        });

        var subscriber = await PgSubscriber.ConnectAsync(CreateOptions(port)).AsTask().WaitAsync(Timeout);
        Assert.AreEqual(123, subscriber.ProcessId);

        // Hold _lifecycle inside first SubscribeAsync while queueing a second SubscribeAsync and DisposeAsync!
        var firstSubscribe = subscriber.SubscribeAsync("ch_one").AsTask();
        await firstListenReceived.Task.WaitAsync(Timeout);

        var queuedSubscribe = subscriber.SubscribeAsync("ch_two").AsTask();
        var queuedUnsubscribe = subscriber.UnsubscribeAsync("ch_one").AsTask();
        var disposeTask = subscriber.DisposeAsync().AsTask();

        // Give queued waiters a moment to enter _lifecycle.WaitAsync, then release the first LISTEN.
        await Task.Delay(50);
        releaseFirstListen.TrySetResult();

        await firstSubscribe.WaitAsync(Timeout);
        await disposeTask.WaitAsync(Timeout);

        // Both queued callers must either succeed cleanly or throw ObjectDisposedException for PgSubscriber
        // — NEVER ObjectDisposedException for SemaphoreSlim!
        foreach (var queued in new[] { queuedSubscribe, queuedUnsubscribe })
        {
            try
            {
                await queued.WaitAsync(Timeout);
            }
            catch (ObjectDisposedException ex)
            {
                StringAssert.Contains(
                    ex.ObjectName,
                    nameof(PgSubscriber),
                    $"Unexpected ObjectDisposedException target: {ex.ObjectName}");
            }
        }

        Assert.AreEqual(0, subscriber.ProcessId);
        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    [DataRow(false)]
#if NET11_0_OR_GREATER
    [DataRow(true)]
#endif
    public async Task PgSubscriberOverTls13WithNewSessionTicketDoesNotDeadlockOnSubscribeOrDispose(
        bool useExperimentalLowLevelTls)
    {
        using var certificate = CreateSelfSignedCertificate();
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var network = client.GetStream();

            var sslRequest = new byte[8];
            await network.ReadExactlyAsync(sslRequest, cts.Token);
            await network.WriteAsync(new byte[] { (byte)'S' }, cts.Token);
            await network.FlushAsync(cts.Token);

            await using SslStream tls = new(network, leaveInnerStreamOpen: false);
            await tls.AuthenticateAsServerAsync(
                new SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate,
                    EnabledSslProtocols = OperatingSystem.IsMacOS() ? SslProtocols.Tls12 : SslProtocols.Tls13,
                    AllowTlsResume = true,
                },
                cts.Token);

            await ReadStartupAsync(tls, cts.Token);
            await WriteStartupCompleteAsync(tls, cts.Token);

            var (type, payload) = await ReadMessageAsync(tls, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            Assert.AreEqual("LISTEN \"events\"", FirstCStringValue(payload));
            await WriteMessageAsync(tls, (byte)'C', CString("LISTEN"), cts.Token);
            await WriteMessageAsync(tls, (byte)'Z', [(byte)'I'], cts.Token);

            // Deliver a notification over TLS 1.3.
            await WriteMessageAsync(
                tls,
                (byte)'A',
                Join(Int32(777), CString("events"), CString("hello-tls13")),
                cts.Token);

            (type, payload) = await ReadMessageAsync(tls, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            Assert.AreEqual("UNLISTEN \"events\"", FirstCStringValue(payload));
            await WriteMessageAsync(tls, (byte)'C', CString("UNLISTEN"), cts.Token);
            await WriteMessageAsync(tls, (byte)'Z', [(byte)'I'], cts.Token);

            (type, _) = await ReadMessageAsync(tls, cts.Token);
            Assert.AreEqual((byte)'X', type);
        });

        var options = CreateOptions(port) with
        {
            SslMode = PgSslMode.Require,
            UseExperimentalLowLevelTls = useExperimentalLowLevelTls,
        };

        await using var subscriber = await PgSubscriber.ConnectAsync(options).AsTask().WaitAsync(Timeout);
        // Allow TLS 1.3 post-handshake NewSessionTicket records to arrive on the socket while idle.
        await Task.Delay(75);

        await subscriber.SubscribeAsync("events").AsTask().WaitAsync(Timeout);

        await using var enumerator = subscriber.Notifications.GetAsyncEnumerator();
        Assert.IsTrue(await enumerator.MoveNextAsync().AsTask().WaitAsync(Timeout));
        Assert.AreEqual("events", enumerator.Current.Channel);
        Assert.AreEqual("hello-tls13", enumerator.Current.Payload);

        await subscriber.UnsubscribeAsync("events").AsTask().WaitAsync(Timeout);
        await subscriber.DisposeAsync().AsTask().WaitAsync(Timeout);
        await server.WaitAsync(Timeout);
    }

    // =========================================================================
    // Area 4: PgProxyConnector (SOCKS4a NUL/version, SOCKS5 unsolicited auth &
    //         RFC 1929 version) & ValidateOptions Proxy.Port upper bound
    // =========================================================================

    [TestMethod]
    [DataRow("db.internal\0evil", "user")]
    [DataRow("db.internal", "user\0evil.internal")]
    public async Task Socks4aRejectsEmbeddedNulInHostOrUsernameBeforeWriting(
        string targetHost,
        string proxyUser)
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var proxyPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        var bytesReceived = 0;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            var buf = new byte[64];
            bytesReceived = await stream.ReadAsync(buf, cts.Token);
        });

        await Assert.ThrowsExactlyAsync<ArgumentException>(() => PgClient.ConnectAsync(new PgConnectOptions
        {
            Host = targetHost,
            Port = 5432,
            Username = "pguser",
            Password = "pgpassword",
            Database = "db",
            Proxy = new PgProxyOptions
            {
                Type = PgProxyType.Socks4a,
                Host = "127.0.0.1",
                Port = proxyPort,
                Username = proxyUser,
            },
        }).AsTask().WaitAsync(Timeout));

        await server.WaitAsync(Timeout);
        Assert.AreEqual(0, bytesReceived, "SOCKS4a request with embedded NUL must be rejected before writing.");
    }

    [TestMethod]
    public async Task Socks4aRejectsNonZeroReplyVersionByte()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var proxyPort = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            var buf = new byte[64];
            _ = await stream.ReadAsync(buf, cts.Token);
            // Invalid VN byte (1 instead of 0) with CD=90 (granted).
            await stream.WriteAsync(new byte[] { 1, 90, 0, 0, 0, 0, 0, 0 }, cts.Token);
            await stream.FlushAsync(cts.Token);
        });

        await Assert.ThrowsExactlyAsync<IOException>(() => PgClient.ConnectAsync(new PgConnectOptions
        {
            Host = "database.internal",
            Port = 5432,
            Username = "user",
            Password = "pass",
            Database = "db",
            Proxy = new PgProxyOptions
            {
                Type = PgProxyType.Socks4a,
                Host = "127.0.0.1",
                Port = proxyPort,
            },
        }).AsTask().WaitAsync(Timeout));

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    public async Task Socks5RejectsUnsolicitedAuthMethod2AndDoesNotLeakPassword()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var proxyPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        var extraBytesRead = 0;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();

            var greeting = new byte[3];
            await stream.ReadExactlyAsync(greeting, cts.Token);
            CollectionAssert.AreEqual(new byte[] { 5, 1, 0 }, greeting);

            // Rogue proxy replies with method 2 (username/password) even though client only offered method 0!
            await stream.WriteAsync(new byte[] { 5, 2 }, cts.Token);
            await stream.FlushAsync(cts.Token);

            // Client must immediately close without sending credentials.
            extraBytesRead = await stream.ReadAsync(new byte[128], cts.Token);
        });

        await Assert.ThrowsExactlyAsync<AuthenticationException>(() => PgClient.ConnectAsync(new PgConnectOptions
        {
            Host = "database.internal",
            Port = 5432,
            Username = "user",
            Password = "pass",
            Database = "db",
            Proxy = new PgProxyOptions
            {
                Type = PgProxyType.Socks5,
                Host = "127.0.0.1",
                Port = proxyPort,
                Username = null,
                Password = "must-never-be-leaked",
            },
        }).AsTask().WaitAsync(Timeout));

        await server.WaitAsync(Timeout);
        Assert.AreEqual(0, extraBytesRead, "Client must not send credentials after unsolicited SOCKS5 auth method 2.");
    }

    [TestMethod]
    public async Task Socks5RejectsInvalidRfc1929AuthVersionByte()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var proxyPort = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();

            var greeting = new byte[4];
            await stream.ReadExactlyAsync(greeting, cts.Token);
            CollectionAssert.AreEqual(new byte[] { 5, 2, 0, 2 }, greeting);
            await stream.WriteAsync(new byte[] { 5, 2 }, cts.Token);
            await stream.FlushAsync(cts.Token);

            var authBuf = new byte[64];
            _ = await stream.ReadAsync(authBuf, cts.Token);
            // Invalid RFC 1929 version byte (2 instead of 1) with status 0.
            await stream.WriteAsync(new byte[] { 2, 0 }, cts.Token);
            await stream.FlushAsync(cts.Token);
        });

        await Assert.ThrowsExactlyAsync<AuthenticationException>(() => PgClient.ConnectAsync(new PgConnectOptions
        {
            Host = "database.internal",
            Port = 5432,
            Username = "user",
            Password = "pass",
            Database = "db",
            Proxy = new PgProxyOptions
            {
                Type = PgProxyType.Socks5,
                Host = "127.0.0.1",
                Port = proxyPort,
                Username = "proxy-user",
                Password = "proxy-pass",
            },
        }).AsTask().WaitAsync(Timeout));

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    [DataRow(65536)]
    [DataRow(70000)]
    [DataRow(int.MaxValue)]
    public async Task ValidateOptionsRejectsProxyPortAbove65535(int invalidPort)
    {
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() => PgClient.ConnectAsync(new PgConnectOptions
        {
            Host = "database.internal",
            Port = 5432,
            Username = "user",
            Password = "pass",
            Database = "db",
            Proxy = new PgProxyOptions
            {
                Type = PgProxyType.Socks5,
                Host = "127.0.0.1",
                Port = invalidPort,
            },
        }).AsTask());
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("evil.com:80@db.internal")]
    [DataRow("evil.com:80")]
    [DataRow("db.internal/path")]
    [DataRow("db.internal?q=1")]
    [DataRow("db.internal#frag")]
    [DataRow(@"db.internal\path")]
    [DataRow("[::1]:80")]
    [DataRow("[::1")]
    [DataRow("::1]")]
    [DataRow("[::1]]")]
    [DataRow("[127.0.0.1]")]
    [DataRow("fe80::1%eth0")]
    [DataRow("[fe80::1%1]")]
    [DataRow("db.internal\r\nX-Injected: 1")]
    [DataRow("db.internal ")]
    public void ValidateHttpConnectHostRejectsAuthorityPathPortAndIpv6ZoneSmuggling(string invalidHost)
    {
        Assert.ThrowsExactly<ArgumentException>(() => PgProxyConnector.ValidateHttpConnectHost(invalidHost));
    }

    [TestMethod]
    [DataRow("database.internal")]
    [DataRow("127.0.0.1")]
    [DataRow("::1")]
    [DataRow("[::1]")]
    [DataRow("2001:db8::1")]
    [DataRow("[::ffff:127.0.0.1]")]
    public void ValidateHttpConnectHostAcceptsValidHostnamesIpv4AndUnscopedIpv6(string validHost)
    {
        PgProxyConnector.ValidateHttpConnectHost(validHost);
    }

    [TestMethod]
    [DataRow("::1")]
    [DataRow("[::1]")]
    public async Task HttpConnectProxyNormalizesIpv6AuthorityWithoutDoubleBrackets(string targetHost)
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var proxyPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        string? receivedRequest = null;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            var buffer = new byte[1024];
            var total = 0;
            while (total < buffer.Length)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(total, 1), cts.Token);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total >= 4 &&
                    buffer[total - 4] == '\r' &&
                    buffer[total - 3] == '\n' &&
                    buffer[total - 2] == '\r' &&
                    buffer[total - 1] == '\n')
                {
                    break;
                }
            }

            receivedRequest = Encoding.ASCII.GetString(buffer, 0, total);
            await stream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(), cts.Token);
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);
            _ = await ReadMessageAsync(stream, cts.Token);
        });

        await using (var connection = await PgClient.ConnectAsync(new PgConnectOptions
        {
            Host = targetHost,
            Port = 5432,
            Username = "user",
            Password = "pass",
            Database = "db",
            Proxy = new PgProxyOptions
            {
                Type = PgProxyType.HttpConnect,
                Host = "127.0.0.1",
                Port = proxyPort,
            },
        }))
        {
            Assert.IsTrue(connection.IsUsable);
        }

        await server.WaitAsync(Timeout);
        Assert.AreEqual("CONNECT [::1]:5432 HTTP/1.1\r\nHost: [::1]:5432\r\n\r\n", receivedRequest);
    }

    [TestMethod]
    public async Task HttpConnectProxyRejectsSmuggledHostBeforeWritingToProxy()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var proxyPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        var bytesReceived = 0;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            var buffer = new byte[64];
            try
            {
                bytesReceived = await stream.ReadAsync(buffer, cts.Token);
            }
            catch (IOException)
            {
            }
        });

        await Assert.ThrowsExactlyAsync<ArgumentException>(() => PgClient.ConnectAsync(new PgConnectOptions
        {
            Host = "evil.internal:80@db.internal",
            Port = 5432,
            Username = "user",
            Password = "pass",
            Database = "db",
            Proxy = new PgProxyOptions
            {
                Type = PgProxyType.HttpConnect,
                Host = "127.0.0.1",
                Port = proxyPort,
            },
        }).AsTask());

        await server.WaitAsync(Timeout);
        Assert.AreEqual(0, bytesReceived);
    }

    // =========================================================================
    // Area 5: PgTypeRegistry, PgParameterEncoder, PgRowDecoder, PgBinaryImporter
    // =========================================================================

    [TestMethod]
    public void PgTypeRegistryRegisterRejectsDefaultPgTypeWithoutPollutingRegistry()
    {
        PgTypeRegistry registry = new();

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            registry.Register<int>(default, _ => [1], _ => 1));
        Assert.IsFalse(registry.TryGetType(0u, out _));
        Assert.IsFalse(registry.HasCodecs);

        // Verify RegisterType directly also refuses default(PgType) without polluting _typesByOid.
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            registry.RegisterType(default));
        Assert.IsFalse(registry.TryGetType(0u, out _));

        // Verify PgType constructor rejects zero OID and null/whitespace names.
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new PgType(0, "bad"));
        Assert.ThrowsExactly<ArgumentNullException>(() => new PgType(50_000, null!));
        Assert.ThrowsExactly<ArgumentException>(() => new PgType(50_000, ""));
        Assert.ThrowsExactly<ArgumentException>(() => new PgType(50_000, "   "));
    }

    [TestMethod]
    public async Task CustomCodecReturningNullOnEncodeThrowsInvalidOperationExceptionInEncoderAndBinaryImporter()
    {
        PgTypeRegistry registry = new();
        PgType customType = new(50_001, "public.null_encoder");
        registry.Register<string>(
            customType,
            static _ => null!,
            static bytes => Encoding.UTF8.GetString(bytes.Span));

        var param = PgParameter.Create(customType, "hello");
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            PgParameterEncoder.Encode(param, PgParameterFormat.Binary, registry));

        // Also verify PgBinaryImporter surfaces InvalidOperationException (not NullReferenceException).
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using CancellationTokenSource cts = new(Timeout);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            await using var stream = client.GetStream();
            await ReadStartupAsync(stream, cts.Token);
            await WriteStartupCompleteAsync(stream, cts.Token);

            var (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'Q', type);
            await WriteMessageAsync(stream, (byte)'G', [1, 0, 1, 0, 1], cts.Token);

            while (true)
            {
                (type, _) = await ReadMessageAsync(stream, cts.Token);
                if (type == (byte)'f')
                {
                    await WriteMessageAsync(
                        stream,
                        (byte)'E',
                        ErrorFields("ERROR", "57014", "aborted"),
                        cts.Token);
                    await WriteMessageAsync(stream, (byte)'Z', [(byte)'I'], cts.Token);
                    break;
                }
            }

            (type, _) = await ReadMessageAsync(stream, cts.Token);
            Assert.AreEqual((byte)'X', type);
        });

        var options = CreateOptions(port) with { TypeRegistry = registry };
        await using (var connection = await PgClient.ConnectAsync(options))
        {
            await using var importer = await connection.BeginBinaryImportAsync("COPY t FROM STDIN (FORMAT BINARY)")
                .AsTask().WaitAsync(Timeout);
            await importer.StartRowAsync().AsTask().WaitAsync(Timeout);

            await Assert.ThrowsExactlyAsync<InvalidOperationException>(
                () => importer.WriteAsync(param).AsTask().WaitAsync(Timeout));
        }

        await server.WaitAsync(Timeout);
    }

    [TestMethod]
    public void CustomCodecReturningNullOnDecodeDoesNotThrowNullReferenceException()
    {
        PgTypeRegistry registry = new();
        PgType customType = new(50_002, "public.null_decoder");
        registry.Register<string>(
            customType,
            Encoding.UTF8.GetBytes,
            static _ => null!);

        PgRowDecoder decoder = new(0, 0, 0, 0, registry);
        var row = DataRowBytes([1, 2, 3]);
        SqlColumn column = new("col", customType.Oid, -1, -1, SqlDataFormat.Binary);

        // Non-nullable value type and incompatible reference type must throw InvalidCastException (NOT NRE!).
        Assert.ThrowsExactly<InvalidCastException>(() =>
            decoder.Decode<int>(row, 0, column, copyReadOnlyMemory: false));
        Assert.ThrowsExactly<InvalidCastException>(() =>
            decoder.Decode<Uri>(row, 0, column, copyReadOnlyMemory: false));

        // Compatible nullable / reference types return null cleanly.
        Assert.IsNull(decoder.Decode<string>(row, 0, column, copyReadOnlyMemory: false));
        Assert.IsNull(decoder.Decode<object>(row, 0, column, copyReadOnlyMemory: false));
        Assert.IsNull(decoder.DecodeString(row, 0, column));
        Assert.IsNull(decoder.DecodeObject(row, 0, column));
    }

    [TestMethod]
    public void NonZeroLowerBoundOneDimensionalArrayEncodesCleanlyInBinaryAndText()
    {
        var nonZeroIntArray = Array.CreateInstance(typeof(int), [3], [5]);
        nonZeroIntArray.SetValue(10, 5);
        nonZeroIntArray.SetValue(20, 6);
        nonZeroIntArray.SetValue(30, 7);

        var intParam = PgParameter.Create(PgType.IntegerArray, SqlValue.From(nonZeroIntArray));
        Assert.AreEqual(PgParameterFormat.Binary, PgParameterEncoder.ResolveFormat(intParam));
        var encodedBinary = PgParameterEncoder.Encode(intParam, PgParameterFormat.Binary);
        var decoded = PgBinaryCodec.DecodeArray<int>(PgType.IntegerArray.Oid, encodedBinary);
        CollectionAssert.AreEqual(new[] { 10, 20, 30 }, decoded);

        var encodedText = Encoding.UTF8.GetString(PgParameterEncoder.Encode(intParam, PgParameterFormat.Text));
        Assert.AreEqual("{\"10\",\"20\",\"30\"}", encodedText);

        var nonZeroNullableArray = Array.CreateInstance(typeof(string), [3], [-2]);
        nonZeroNullableArray.SetValue("a", -2);
        nonZeroNullableArray.SetValue(null, -1);
        nonZeroNullableArray.SetValue("c", 0);

        var textParam = PgParameter.Create(PgType.TextArray, SqlValue.From(nonZeroNullableArray));
        var encodedTextBinary = PgParameterEncoder.Encode(textParam, PgParameterFormat.Binary);
        var decodedStrings = PgBinaryCodec.DecodeArray<string?>(PgType.TextArray.Oid, encodedTextBinary);
        CollectionAssert.AreEqual(new string?[] { "a", null, "c" }, decodedStrings);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static PgConnectOptions CreateOptions(int port) => new()
    {
        Host = "127.0.0.1",
        Port = port,
        Username = "user",
        Password = "pass",
        Database = "db",
    };

    private static byte[] ErrorFields(string severity, string sqlState, string message) =>
        Join(
            [(byte)'S'], CString(severity),
            [(byte)'V'], CString(severity),
            [(byte)'C'], CString(sqlState),
            [(byte)'M'], CString(message),
            [0]);

    private static async Task DrainAsync(IAsyncEnumerable<PgNotification> notifications)
    {
        await foreach (var _ in notifications)
        {
        }
    }

    private static X509Certificate2 CreateSelfSignedCertificate()
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=localhost",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), password: null);
    }

    private sealed class FailingOnceStream(bool failAsynchronously) : Stream
    {
        private readonly MemoryStream _inner = new();
        private bool _failed;

        public byte[] WrittenBytes => _inner.ToArray();

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _inner.Length;
        public override long Position
        {
            get => _inner.Position;
            set => throw new NotSupportedException();
        }

        public override void Flush() => _inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_failed)
            {
                _failed = true;
                if (failAsynchronously)
                {
                    return FailAsync();
                }

                throw new IOException("Simulated synchronous write failure.");
            }

            return _inner.WriteAsync(buffer, cancellationToken);
        }

        private static async ValueTask FailAsync()
        {
            await Task.Yield();
            throw new IOException("Simulated asynchronous write failure.");
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class RecordingEnlistment : IEnlistmentNotification
    {
        public string? Outcome { get; private set; }

        public void Prepare(PreparingEnlistment preparingEnlistment) =>
            preparingEnlistment.Prepared();

        public void Commit(Enlistment enlistment)
        {
            Outcome = "commit";
            enlistment.Done();
        }

        public void Rollback(Enlistment enlistment)
        {
            Outcome = "rollback";
            enlistment.Done();
        }

        public void InDoubt(Enlistment enlistment)
        {
            Outcome = "indoubt";
            enlistment.Done();
        }
    }

    private sealed class AbortOnPrepareEnlistment : IEnlistmentNotification
    {
        public void Prepare(PreparingEnlistment preparingEnlistment) =>
            preparingEnlistment.ForceRollback(new InvalidOperationException("Second resource voted abort."));

        public void Commit(Enlistment enlistment) => enlistment.Done();

        public void Rollback(Enlistment enlistment) => enlistment.Done();

        public void InDoubt(Enlistment enlistment) => enlistment.Done();
    }
}
