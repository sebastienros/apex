using System.Buffers.Binary;
using System.Collections;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient.Tests;

/// <summary>
/// Regression tests for bugs discovered during coverage-guided SharpFuzz + libFuzzer testing
/// of <see cref="Apex.MySqlClient"/>.
/// </summary>
[TestClass]
public sealed class MySqlFuzzRegressionTests
{
    private static readonly byte[] s_nonce =
    [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    ];

    // --- Bug 1: MySqlAuthentication.EncryptPassword CryptographicException handling ---

    [TestMethod]
    public void EncryptPasswordTranslatesCorruptedAsn1PemToInvalidDataException()
    {
        // Exact malformed PEM armor + corrupted ASN.1 DER body discovered by libFuzzer.
        const string corruptedPem =
            "-----BEGIN PUBLIC KEY-----\n" +
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAs9SvsrBN4yp50Q0dWZD6dyakZVC+jcNTz1GqR8z+/KvXgm+qjUQ+LPnUZl435UuH\n" +
            "qxTyUntSXZqV2GRTv+L94uwZFaZcMsB4H8sF//g0MR+WUCuixjI5qrGqz+vHEmCu\n" +
            "XwIDAQAB\n" +
            "-----END PUBLIC KEY-----";

        Assert.ThrowsExactly<InvalidDataException>(() =>
            MySqlAuthentication.EncryptPassword("secret"u8, s_nonce, corruptedPem));
    }

    [TestMethod]
    public void EncryptPasswordTranslatesNonRsaPemKeyToInvalidDataException()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecPublicKeyPem = ecdsa.ExportSubjectPublicKeyInfoPem();

        Assert.ThrowsExactly<InvalidDataException>(() =>
            MySqlAuthentication.EncryptPassword("secret"u8, s_nonce, ecPublicKeyPem));
    }

    [TestMethod]
    public void EncryptPasswordTranslatesUndersizedRsaKeyEncryptFailureToInvalidDataException()
    {
        // A 1024-bit RSA key (128 bytes) with OAEP-SHA1 can encrypt at most 86 bytes.
        // A password exceeding that bound causes rsa.Encrypt to throw CryptographicException.
        using var rsa = RSA.Create(1024);
        var smallPublicKeyPem = rsa.ExportSubjectPublicKeyInfoPem();
        var longPassword = new byte[120];
        Array.Fill(longPassword, (byte)'p');

        Assert.ThrowsExactly<InvalidDataException>(() =>
            MySqlAuthentication.EncryptPassword(longPassword, s_nonce, smallPublicKeyPem));
    }

    // --- Bug 2: MySqlRowDecoder.DecodeJsonValue<T> non-number JsonValueKind ---

    [TestMethod]
    [DataRow("null")]
    [DataRow("\"str\"")]
    [DataRow("true")]
    [DataRow("false")]
    [DataRow("{\"a\":1}")]
    [DataRow("[1,2,3]")]
    public void JsonNumericDecodersThrowInvalidCastExceptionForNonNumberJsonElements(string json)
    {
        var metadata = new MySqlColumnMetadata(
            "doc", "doc", string.Empty, string.Empty, string.Empty,
            MySqlType.Json, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 65535, 0);
        var decoder = new MySqlRowDecoder(new Utf8StringCache(0, 0), MySqlZeroDateBehavior.Error);
        decoder.SetColumns([metadata], binary: false);
        var rowBytes = BuildSingleTextFieldRow(Encoding.UTF8.GetBytes(json));
        var sqlRow = new SqlRow(decoder.Context, rowBytes);

        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<int>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<int?>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<long>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<long?>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<float>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<float?>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<double>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<double?>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<decimal>(rowBytes, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<decimal?>(rowBytes, 0));

        // SqlRow.TryGet<T> relies on InvalidCastException to return false cleanly.
        Assert.IsFalse(sqlRow.TryGet<int>(0, out _));
        Assert.IsFalse(sqlRow.TryGet<long>(0, out _));
        Assert.IsFalse(sqlRow.TryGet<float>(0, out _));
        Assert.IsFalse(sqlRow.TryGet<double>(0, out _));
        Assert.IsFalse(sqlRow.TryGet<decimal>(0, out _));
    }

    // --- Bug 3: MySqlValueCodec.ReadBinaryTime overflow and range validation ---

    [TestMethod]
    public void ReadBinaryTimeRejectsOverflowingDaysAndInvalidComponentsWithFormatException()
    {
        // Exact wire payloads discovered by libFuzzer (days exceeding TimeSpan range / invalid hours)
        byte[] fuzzPayload1 = [0xE8, 0x07, 0x03, 0xF3, 0x00, 0x1C, 0x22, 0x00];
        byte[] fuzzPayload2 = [0x00, 0x01, 0x00, 0x00, 0x0A, 0x14, 0x1E, 0x3F];
        // days >= int.MaxValue (0x80000000)
        byte[] highBitDays = [0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00];
        // microseconds >= int.MaxValue (0x80000000)
        byte[] highBitMicros = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x80];
        // microseconds = 1_000_000 (out of range)
        byte[] millionMicros = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x40, 0x42, 0x0F, 0x00];
        // invalid hour (24), minute (60), second (60)
        byte[] badHour = [0x00, 0x00, 0x00, 0x00, 0x00, 24, 0, 0];
        byte[] badMinute = [0x00, 0x00, 0x00, 0x00, 0x00, 0, 60, 0];
        byte[] badSecond = [0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 60];
        // days = 10_675_199 (maxDays) + 23:59:59 exceeds TimeSpan.MaxValue / MinValue
        byte[] maxDaysOverflowPos = [0x00, 0xFF, 0xE3, 0xA2, 0x00, 23, 59, 59];
        byte[] maxDaysOverflowNeg = [0x01, 0xFF, 0xE3, 0xA2, 0x00, 23, 59, 59];

        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(fuzzPayload1));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(fuzzPayload2));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(highBitDays));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(highBitMicros));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(millionMicros));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(badHour));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(badMinute));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(badSecond));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(maxDaysOverflowPos));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryTime(maxDaysOverflowNeg));
    }

    // --- Bug 4: MySqlValueCodec.ReadBinaryDateTime high-bit microseconds overflow ---

    [TestMethod]
    public void ReadBinaryDateTimeRejectsHighBitMicrosecondsWithFormatException()
    {
        // Exact 11-byte payloads discovered by libFuzzer (microseconds >= 0x80000000)
        byte[] fuzzScalar = [0xFC, 0x23, 0x45, 0x08, 0x01, 0x00, 0x00, 0x67, 0x80, 0xAB, 0xCD];
        byte[] fuzzRowField = [0xE8, 0x07, 0x03, 0x0F, 0x0D, 0x2D, 0x17, 0x40, 0xE2, 0xFF, 0xF6];
        // Zero date with high-bit microseconds must also fail cleanly with FormatException
        byte[] zeroDateBadMicros = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80];
        // Zero date with invalid hour
        byte[] zeroDateBadHour = [0x00, 0x00, 0x00, 0x00, 25, 0x00, 0x00];

        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryDateTime(fuzzScalar, out _));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryDateTime(fuzzRowField, out _));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryDateTime(zeroDateBadMicros, out _));
        Assert.ThrowsExactly<FormatException>(() => MySqlValueCodec.ReadBinaryDateTime(zeroDateBadHour, out _));

        // Also verify through MySqlRowDecoder.DecodeObject after ValidateRow succeeds.
        var metadata = new MySqlColumnMetadata(
            "dt", "dt", string.Empty, string.Empty, string.Empty,
            MySqlType.DateTime, MySqlColumnFlags.None, MySqlProtocol.BinaryCollation, 19, 6);
        var decoder = new MySqlRowDecoder(new Utf8StringCache(0, 0), MySqlZeroDateBehavior.Error);
        decoder.SetColumns([metadata], binary: true);
        byte[] binaryRow = [0x00, 0x00, 11, .. fuzzRowField];

        decoder.ValidateRow(binaryRow);
        Assert.ThrowsExactly<FormatException>(() => decoder.DecodeObject(binaryRow, 0));
    }

    // --- Bug 5: MySqlRowDecoder.DecodeAlternative<BitArray> uint ColumnLength overflow ---

    [TestMethod]
    public void DecodeBitArrayRejectsColumnLengthAboveInt32MaxWithInvalidCastException()
    {
        var metadata = new MySqlColumnMetadata(
            "bits", "bits", string.Empty, string.Empty, string.Empty,
            MySqlType.Bit, MySqlColumnFlags.Unsigned, MySqlProtocol.BinaryCollation, uint.MaxValue, 0);
        var decoder = new MySqlRowDecoder(new Utf8StringCache(0, 0), MySqlZeroDateBehavior.Error);
        decoder.SetColumns([metadata], binary: false);
        byte[] row = [1, 0x05];

        Assert.ThrowsExactly<InvalidCastException>(() => decoder.Decode<BitArray>(row, 0));
    }

    // --- Bug 6: MySqlParameterEncoder.WriteTime TimeSpan.MinValue overflow ---

    [TestMethod]
    public void ParameterEncoderWritesTimeSpanMinValueWithoutOverflowAndRoundTrips()
    {
        var writer = new MySqlPayloadWriter();
        try
        {
            MySqlParameterEncoder.WriteExecute(
                writer,
                statementId: 1,
                MySqlCursorType.NoCursor,
                SqlParameters.Create(SqlValue.From(TimeSpan.MinValue)),
                expectedCount: 1);

            var payload = writer.WrittenSpan.ToArray();
            MySqlPayloadReader reader = new(payload);
            // Skip header(10) + null bitmap(1) + new_params_bound_flag(1) + type(2)
            reader.Skip(14);
            var len = reader.ReadByte();
            Assert.AreEqual((byte)12, len);
            var encodedTime = reader.ReadSpan(len);
            Assert.AreEqual((byte)1, encodedTime[0]); // negative

            // Binary TIME carries microsecond precision; TimeSpan.MinValue truncated to microseconds:
            var expected = new TimeSpan(-10_675_199, -2, -48, -5, -477, -580);
            Assert.AreEqual(expected, MySqlValueCodec.ReadBinaryTime(encodedTime));
        }
        finally
        {
            writer.Release();
        }
    }

    // --- Bug 7: Pool poisoning / protocol desync on fatal wire error + concurrent cancellation ---

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task StreamingReaderFatalWireErrorWithConcurrentCancellationEvictsConnectionFromPool(
        bool closeSocketMidPacket)
    {
        var rowReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelTriggered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var acceptedCount = 0;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            // Connection 1: serves 1 row, then faults while the client's CancellationToken is canceled.
            using (var client1 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                Interlocked.Increment(ref acceptedCount);
                await using var stream1 = client1.GetStream();
                await CompleteServerHandshakeAsync(stream1).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream1).ConfigureAwait(false);
                await WriteServerPacketAsync(stream1, 1, [1]).ConfigureAwait(false);
                await WriteServerPacketAsync(stream1, 2, BuildSimpleColumnDef("id", MySqlType.Long)).ConfigureAwait(false);
                await WriteServerPacketAsync(stream1, 3, BuildSingleTextFieldRow("1"u8.ToArray())).ConfigureAwait(false);
                await WriteServerPacketAsync(stream1, 4, BuildSingleTextFieldRow("2"u8.ToArray())).ConfigureAwait(false);

                await cancelTriggered.Task.ConfigureAwait(false);
                if (closeSocketMidPacket)
                {
                    // Partial 2-byte header followed by immediate TCP FIN -> EndOfStreamException
                    await stream1.WriteAsync(new byte[] { 0x08, 0x00 }).ConfigureAwait(false);
                    client1.Client.Shutdown(SocketShutdown.Send);
                }
                else
                {
                    // Malformed row length prefix (claims 9 bytes, sends 2) + extra unread bytes on open socket
                    await WriteServerPacketAsync(stream1, 5, [0x09, (byte)'x', (byte)'y']).ConfigureAwait(false);
                    await WriteServerPacketAsync(stream1, 6, BuildSingleTextFieldRow("999"u8.ToArray())).ConfigureAwait(false);
                    await WriteServerPacketAsync(stream1, 7, BuildFinalOk()).ConfigureAwait(false);
                }

                await rowReceived.Task.ConfigureAwait(false);
            }

            // Connection 2: fresh connection opened after pool evicts connection 1.
            using (var client2 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                Interlocked.Increment(ref acceptedCount);
                await using var stream2 = client2.GetStream();
                await CompleteServerHandshakeAsync(stream2).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream2).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 1, [1]).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 2, BuildSimpleColumnDef("sentinel", MySqlType.Long)).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 3, BuildSingleTextFieldRow("424242"u8.ToArray())).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 4, BuildFinalOk()).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream2).ConfigureAwait(false); // COM_QUIT
            }
        });

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = port,
            Username = "root",
            Password = "pass",
            SslMode = MySqlSslMode.Disabled,
            QueryCancellation = MySqlQueryCancellation.Disabled,
        };

        await using var pool = MySqlPool.Create(options, new SqlPoolOptions { MaximumSize = 1 });
        using var cts = new CancellationTokenSource();

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
        {
            await foreach (var row in pool.StreamAsync("SELECT id FROM t", default, fetchSize: 1, cts.Token)
                .ConfigureAwait(false))
            {
                Assert.AreEqual(1, row.GetInt32(0));
                await cts.CancelAsync().ConfigureAwait(false);
                cancelTriggered.TrySetResult();
            }
        }).ConfigureAwait(false);

        rowReceived.TrySetResult();

        // Connection 1 MUST have been evicted rather than returned to the pool with unread/corrupt wire state.
        var sentinel = await pool.QueryAsync("SELECT 424242").ConfigureAwait(false);
        Assert.AreEqual(1, sentinel.Count);
        Assert.AreEqual(424242, sentinel[0].GetInt32(0));
        Assert.AreEqual(2, Volatile.Read(ref acceptedCount));

        await pool.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    [TestMethod]
    public async Task QueryAsyncFatalWireErrorWithConcurrentCancellationEvictsConnectionFromPool()
    {
        var readyToCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelCompleted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseServer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var acceptedCount = 0;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using (var client1 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                Interlocked.Increment(ref acceptedCount);
                await using var stream1 = client1.GetStream();
                await CompleteServerHandshakeAsync(stream1).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream1).ConfigureAwait(false);
                await WriteServerPacketAsync(stream1, 1, [1]).ConfigureAwait(false);
                await WriteServerPacketAsync(stream1, 2, BuildSimpleColumnDef("id", MySqlType.Long)).ConfigureAwait(false);
                readyToCancel.TrySetResult();

                await cancelCompleted.Task.ConfigureAwait(false);
                // Corrupt row packet + trailing unread packet on an otherwise open TCP socket -> InvalidDataException
                await WriteServerPacketAsync(stream1, 3, [0x09, (byte)'a']).ConfigureAwait(false);
                await WriteServerPacketAsync(stream1, 4, BuildFinalOk()).ConfigureAwait(false);
                await releaseServer.Task.ConfigureAwait(false);
            }

            using (var client2 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                Interlocked.Increment(ref acceptedCount);
                await using var stream2 = client2.GetStream();
                await CompleteServerHandshakeAsync(stream2).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream2).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 1, [1]).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 2, BuildSimpleColumnDef("sentinel", MySqlType.Long)).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 3, BuildSingleTextFieldRow("777"u8.ToArray())).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 4, BuildFinalOk()).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream2).ConfigureAwait(false); // COM_QUIT
            }
        });

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = port,
            Username = "root",
            Password = "pass",
            SslMode = MySqlSslMode.Disabled,
            QueryCancellation = MySqlQueryCancellation.Disabled,
        };

        await using var pool = MySqlPool.Create(options, new SqlPoolOptions { MaximumSize = 1 });
        using var cts = new CancellationTokenSource();

        var queryTask = pool.QueryAsync("SELECT id FROM t", cts.Token).AsTask();
        await readyToCancel.Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        await cts.CancelAsync().ConfigureAwait(false);
        cancelCompleted.TrySetResult();

        await Assert.ThrowsAsync<OperationCanceledException>(() => queryTask).ConfigureAwait(false);
        releaseServer.TrySetResult();

        var sentinel = await pool.QueryAsync("SELECT 777").ConfigureAwait(false);
        Assert.AreEqual(1, sentinel.Count);
        Assert.AreEqual(777, sentinel[0].GetInt32(0));
        Assert.AreEqual(2, Volatile.Read(ref acceptedCount));

        await pool.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    [TestMethod]
    public async Task PreparedReaderFatalErrorDuringPrepareWithConcurrentCancellationEvictsConnectionFromPool()
    {
        var readyToCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelCompleted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseServer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var acceptedCount = 0;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using (var client1 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                Interlocked.Increment(ref acceptedCount);
                await using var stream1 = client1.GetStream();
                await CompleteServerHandshakeAsync(stream1).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream1).ConfigureAwait(false); // COM_STMT_PREPARE
                readyToCancel.TrySetResult();
                await cancelCompleted.Task.ConfigureAwait(false);

                // Malformed PREPARE_OK payload + extra trailing packet on an open socket -> InvalidDataException
                // while _sent is still false in MySqlRowReader.SendPreparedAsync.
                await WriteServerPacketAsync(stream1, 1, [0x00, 0x01]).ConfigureAwait(false);
                await WriteServerPacketAsync(stream1, 2, BuildSimpleColumnDef("stale", MySqlType.Long)).ConfigureAwait(false);
                await releaseServer.Task.ConfigureAwait(false);
            }

            using (var client2 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                Interlocked.Increment(ref acceptedCount);
                await using var stream2 = client2.GetStream();
                await CompleteServerHandshakeAsync(stream2).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream2).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 1, [1]).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 2, BuildSimpleColumnDef("sentinel", MySqlType.Long)).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 3, BuildSingleTextFieldRow("888"u8.ToArray())).ConfigureAwait(false);
                await WriteServerPacketAsync(stream2, 4, BuildFinalOk()).ConfigureAwait(false);

                _ = await ReadClientPacketAsync(stream2).ConfigureAwait(false); // COM_QUIT
            }
        });

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = port,
            Username = "root",
            Password = "pass",
            SslMode = MySqlSslMode.Disabled,
            QueryCancellation = MySqlQueryCancellation.CloseConnection,
        };

        await using var pool = MySqlPool.Create(options, new SqlPoolOptions { MaximumSize = 1 });
        using var cts = new CancellationTokenSource();

        await using (var reader = await pool.ExecuteReaderAsync("SELECT ? AS id", SqlParameters.Create(1), cts.Token)
            .ConfigureAwait(false))
        {
            var readTask = reader.ReadAsync(cts.Token).AsTask();
            await readyToCancel.Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            await cts.CancelAsync().ConfigureAwait(false);
            cancelCompleted.TrySetResult();

            await Assert.ThrowsAsync<OperationCanceledException>(() => readTask).ConfigureAwait(false);
        }

        releaseServer.TrySetResult();

        var sentinel = await pool.QueryAsync("SELECT 888").ConfigureAwait(false);
        Assert.AreEqual(1, sentinel.Count);
        Assert.AreEqual(888, sentinel[0].GetInt32(0));
        Assert.AreEqual(2, Volatile.Read(ref acceptedCount));

        await pool.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    // --- Bug 8: Mixed-alias connection-string last-writer-wins precedence ---

    [TestMethod]
    public void ConnectionStringPreservesLastWriterWinsAcrossMixedAliases()
    {
        var hosts = MySqlConnectOptions.Parse("Server=a;Host=b;Server=c");
        Assert.AreEqual("c", hosts.Host);

        var hostChain = MySqlConnectOptions.Parse("Host=a;Data Source=b;Address=c;Host=d");
        Assert.AreEqual("d", hostChain.Host);

        var passwords = MySqlConnectOptions.Parse("Password=a;Pwd=b;Password=c");
        Assert.AreEqual("c", passwords.Password);

        var clearedPassword = MySqlConnectOptions.Parse("Password=secret;Pwd=");
        Assert.AreEqual(string.Empty, clearedPassword.Password);

        var users = MySqlConnectOptions.Parse("User ID=u1;Uid=u2;User=u3;Username=u4;User ID=u5");
        Assert.AreEqual("u5", users.Username);

        var databases = MySqlConnectOptions.Parse("Database=d1;Initial Catalog=d2;DbName=d3;Schema=d4;Database=d5");
        Assert.AreEqual("d5", databases.Database);

        var affected = MySqlConnectOptions.Parse("UseAffectedRows=true;UseFoundRows=true;UseAffectedRows=true");
        Assert.IsTrue(affected.UseAffectedRows);

        var found = MySqlConnectOptions.Parse("UseFoundRows=true;UseAffectedRows=true;UseFoundRows=true");
        Assert.IsFalse(found.UseAffectedRows);

        var uriAliases = MySqlConnectOptions.Parse(
            "mysql://root@db/app?server=a&host=b&server=c&usefoundrows=true&useaffectedrows=true&usefoundrows=false");
        Assert.AreEqual("c", uriAliases.Host);
        Assert.IsTrue(uriAliases.UseAffectedRows);
    }

    // --- Bug 9: MySqlValueCodec.ParseDecimal midpoint Banker's rounding consistency ---

    [TestMethod]
    [DataRow("5746243.05642907993973140094825")]
    [DataRow("5746243.05642907993973140094835")]
    [DataRow("-5746243.05642907993973140094825")]
    [DataRow("1.5e2")]
    [DataRow("+12.34")]
    public void ParseDecimalAlignsMidpointBankersRoundingWithSystemDecimal(string text)
    {
        var expected = decimal.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
        var actual = MySqlValueCodec.ParseDecimal(Encoding.UTF8.GetBytes(text));

        Assert.AreEqual(expected, actual);
        if (!text.Contains('e', StringComparison.OrdinalIgnoreCase))
        {
            Assert.AreEqual(MySqlDecimal.Parse(text).ToDecimal(), actual);
        }
    }

    [TestMethod]
    [DataRow(" 12.34")]
    [DataRow("12.34 ")]
    [DataRow("1,000")]
    [DataRow("")]
    [DataRow(".")]
    public void ParseDecimalRejectsWhitespaceAndThousandsSeparators(string text)
    {
        Assert.ThrowsExactly<FormatException>(() =>
            MySqlValueCodec.ParseDecimal(Encoding.UTF8.GetBytes(text)));
    }

    private static async Task CompleteServerHandshakeAsync(Stream stream)
    {
        const uint caps = (uint)(
            MySqlCapabilities.LongPassword | MySqlCapabilities.LongFlag | MySqlCapabilities.Protocol41 |
            MySqlCapabilities.Transactions | MySqlCapabilities.SecureConnection |
            MySqlCapabilities.PluginAuth | MySqlCapabilities.PluginAuthLengthEncodedClientData |
            MySqlCapabilities.MultiResults | MySqlCapabilities.PreparedStatementMultiResults |
            MySqlCapabilities.DeprecateEof | MySqlCapabilities.ConnectWithDatabase |
            MySqlCapabilities.FoundRows);

        var w = new MySqlPayloadWriter();
        byte[] greeting;
        try
        {
            w.WriteByte(10);
            w.WriteNullTerminatedString("8.4.2");
            w.WriteUInt32(1);
            w.WriteBytes(s_nonce.AsSpan(0, 8));
            w.WriteByte(0);
            w.WriteUInt16((ushort)(caps & 0xFFFF));
            w.WriteByte(MySqlProtocol.Utf8Mb4Collation);
            w.WriteUInt16((ushort)MySqlServerStatus.AutoCommit);
            w.WriteUInt16((ushort)(caps >> 16));
            w.WriteByte(21);
            w.WriteZero(10);
            w.WriteBytes(s_nonce.AsSpan(8, 12));
            w.WriteByte(0);
            w.WriteNullTerminatedString(MySqlProtocol.NativePasswordPlugin);
            greeting = w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }

        await WriteServerPacketAsync(stream, 0, greeting).ConfigureAwait(false);
        _ = await ReadClientPacketAsync(stream).ConfigureAwait(false); // HandshakeResponse41
        await WriteServerPacketAsync(stream, 2, [0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadClientPacketAsync(Stream stream)
    {
        var header = new byte[MySqlProtocol.PacketHeaderLength];
        await stream.ReadExactlyAsync(header).ConfigureAwait(false);
        var length = header[0] | (header[1] << 8) | (header[2] << 16);
        var payload = new byte[length];
        if (length > 0)
        {
            await stream.ReadExactlyAsync(payload).ConfigureAwait(false);
        }

        return payload;
    }

    private static async Task WriteServerPacketAsync(Stream stream, byte sequence, byte[] payload)
    {
        var frame = new byte[MySqlProtocol.PacketHeaderLength + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)payload.Length | ((uint)sequence << 24));
        payload.CopyTo(frame.AsSpan(MySqlProtocol.PacketHeaderLength));
        await stream.WriteAsync(frame).ConfigureAwait(false);
        await stream.FlushAsync().ConfigureAwait(false);
    }

    private static byte[] BuildSimpleColumnDef(string name, MySqlType type)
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
            w.WriteUInt16(0);
            w.WriteByte(0);
            w.WriteUInt16(0);
            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildFinalOk() => [MySqlProtocol.EofHeader, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];

    private static byte[] BuildSingleTextFieldRow(byte[] field)
    {
        var writer = new MySqlPayloadWriter();
        try
        {
            writer.WriteLengthEncodedBytes(field);
            return writer.WrittenSpan.ToArray();
        }
        finally
        {
            writer.Release();
        }
    }
}
