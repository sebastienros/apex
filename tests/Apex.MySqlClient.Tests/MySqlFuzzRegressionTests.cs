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
                try
                {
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
                }
                catch (IOException)
                {
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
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
                try
                {
                    // Corrupt row packet + trailing unread packet on an otherwise open TCP socket -> InvalidDataException
                    await WriteServerPacketAsync(stream1, 3, [0x09, (byte)'a']).ConfigureAwait(false);
                    await WriteServerPacketAsync(stream1, 4, BuildFinalOk()).ConfigureAwait(false);
                }
                catch (IOException)
                {
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
                }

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

                try
                {
                    // Malformed PREPARE_OK payload + extra trailing packet on an open socket -> InvalidDataException
                    // while _sent is still false in MySqlRowReader.SendPreparedAsync.
                    await WriteServerPacketAsync(stream1, 1, [0x00, 0x01]).ConfigureAwait(false);
                    await WriteServerPacketAsync(stream1, 2, BuildSimpleColumnDef("stale", MySqlType.Long)).ConfigureAwait(false);
                }
                catch (IOException)
                {
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
                }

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

    // --- Bug 10: Pipelined LOCAL INFILE (0xFB) while AllowLoadLocalInfile is disabled ---

    [TestMethod]
    public async Task PipelinedLocalInfileWhileDisabledInvalidatesConnectionWithoutWritingToWire()
    {
        var canaryPath = Path.Combine(Path.GetTempPath(), $"apex-infile-canary-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(canaryPath, "APEX_LOCAL_INFILE_CANARY_SECRET").ConfigureAwait(false);
        try
        {
            var pingReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var allowPingReply = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var extraClientBytes = Array.Empty<byte>();
            var receivedQueries = new List<string>();

            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            var serverTask = Task.Run(async () =>
            {
                using var clientSocket = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                await using var stream = clientSocket.GetStream();
                await CompleteServerHandshakeAsync(stream).ConfigureAwait(false);

                // Barrier COM_PING holds the pump while all 3 pipelined COM_QUERY commands enqueue.
                var ping = await ReadClientPacketAsync(stream).ConfigureAwait(false);
                Assert.AreEqual((byte)MySqlCommand.Ping, ping[0]);
                pingReceived.TrySetResult();
                await allowPingReply.Task.ConfigureAwait(false);
                await WriteServerPacketAsync(stream, 1, BuildOkPacket(MySqlServerStatus.AutoCommit))
                    .ConfigureAwait(false);

                // Read all 3 pipelined COM_QUERY packets before writing any reply to prove pipelining.
                for (var i = 0; i < 3; i++)
                {
                    var cmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
                    Assert.AreEqual((byte)MySqlCommand.Query, cmd[0]);
                    receivedQueries.Add(Encoding.UTF8.GetString(cmd, 1, cmd.Length - 1));
                }

                // Reply to query 1 with an unsolicited 0xFB LOCAL INFILE request AND pack a trailing
                // OK packet into the same write to verify query 2 never reads buffered bytes after
                // invalidation.
                byte[] infileFrame = BuildServerFrame(1, [MySqlProtocol.LocalInfileHeader, .. Encoding.UTF8.GetBytes(canaryPath)]);
                byte[] fakeSecondReply = BuildServerFrame(1, BuildOkPacket(MySqlServerStatus.AutoCommit));
                byte[] combined = [.. infileFrame, .. fakeSecondReply];
                await stream.WriteAsync(combined).ConfigureAwait(false);
                await stream.FlushAsync().ConfigureAwait(false);

                // Client must NOT write an empty terminator packet, canary bytes, or COM_QUIT.
                extraClientBytes = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
            });

            var options = new MySqlConnectOptions
            {
                Host = "127.0.0.1",
                Port = port,
                Username = "root",
                Password = "pass",
                SslMode = MySqlSslMode.Disabled,
                AllowLoadLocalInfile = false,
                PipeliningLimit = 4,
            };

            await using var client = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);

            var pingTask = client.PingAsync().AsTask();
            await pingReceived.Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

            var q1 = client.QueryAsync("SELECT 1").AsTask();
            var q2 = client.QueryAsync("SELECT 2").AsTask();
            var q3 = client.QueryAsync("SELECT 3").AsTask();

            allowPingReply.TrySetResult();
            await pingTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

            await Assert.ThrowsExactlyAsync<NotSupportedException>(() => q1).ConfigureAwait(false);
            await Assert.ThrowsExactlyAsync<NotSupportedException>(() => q2).ConfigureAwait(false);
            await Assert.ThrowsExactlyAsync<NotSupportedException>(() => q3).ConfigureAwait(false);

            Assert.IsFalse(client.IsUsable);
            Assert.IsFalse(client.IsReadyForPool);

            await client.DisposeAsync().ConfigureAwait(false);
            await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

            CollectionAssert.AreEqual(new[] { "SELECT 1", "SELECT 2", "SELECT 3" }, receivedQueries);
            Assert.IsEmpty(extraClientBytes, "Client must not write any bytes after unsolicited LOCAL INFILE.");
        }
        finally
        {
            if (File.Exists(canaryPath))
            {
                File.Delete(canaryPath);
            }
        }
    }

    [TestMethod]
    public async Task PipelinedLocalInfileWhileDisabledEvictsConnectionFromPool()
    {
        var canaryPath = Path.Combine(Path.GetTempPath(), $"apex-pool-canary-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(canaryPath, "POOL_CANARY_SECRET").ConfigureAwait(false);
        try
        {
            var barrierReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var allowBarrierReply = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var extraClientBytes = Array.Empty<byte>();
            var acceptedCount = 0;

            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            var serverTask = Task.Run(async () =>
            {
                // Connection 1: receives a pipelined burst, replies 0xFB to query 1.
                using (var client1 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
                {
                    Interlocked.Increment(ref acceptedCount);
                    await using var stream1 = client1.GetStream();
                    await CompleteServerHandshakeAsync(stream1).ConfigureAwait(false);

                    // Barrier command (cancellable QueryAsync) holds pump while pipelined burst queues.
                    var barrierCmd = await ReadClientPacketAsync(stream1).ConfigureAwait(false);
                    Assert.AreEqual((byte)MySqlCommand.Query, barrierCmd[0]);
                    barrierReceived.TrySetResult();
                    await allowBarrierReply.Task.ConfigureAwait(false);
                    await WriteServerPacketAsync(stream1, 1, BuildOkPacket(MySqlServerStatus.AutoCommit))
                        .ConfigureAwait(false);

                    // Confirm all 3 pipelined queries arrived together on the wire.
                    for (var i = 1; i <= 3; i++)
                    {
                        var cmd = await ReadClientPacketAsync(stream1).ConfigureAwait(false);
                        Assert.AreEqual((byte)MySqlCommand.Query, cmd[0]);
                        Assert.AreEqual($"SELECT {i}", Encoding.UTF8.GetString(cmd, 1, cmd.Length - 1));
                    }

                    byte[] infileFrame = BuildServerFrame(1, [MySqlProtocol.LocalInfileHeader, .. Encoding.UTF8.GetBytes(canaryPath)]);
                    byte[] trailingOk = BuildServerFrame(1, BuildOkPacket(MySqlServerStatus.AutoCommit));
                    await stream1.WriteAsync((byte[])[.. infileFrame, .. trailingOk]).ConfigureAwait(false);
                    await stream1.FlushAsync().ConfigureAwait(false);

                    extraClientBytes = await ReadUntilDisconnectAsync(stream1).ConfigureAwait(false);
                }

                // Connection 2: fresh connection opened after MySqlPool evicts connection 1.
                using (var client2 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
                {
                    Interlocked.Increment(ref acceptedCount);
                    await using var stream2 = client2.GetStream();
                    await CompleteServerHandshakeAsync(stream2).ConfigureAwait(false);

                    var cmd = await ReadClientPacketAsync(stream2).ConfigureAwait(false);
                    Assert.AreEqual((byte)MySqlCommand.Query, cmd[0]);
                    await WriteServerPacketAsync(stream2, 1, [1]).ConfigureAwait(false);
                    await WriteServerPacketAsync(stream2, 2, BuildSimpleColumnDef("sentinel", MySqlType.Long))
                        .ConfigureAwait(false);
                    await WriteServerPacketAsync(stream2, 3, BuildSingleTextFieldRow("424242"u8.ToArray()))
                        .ConfigureAwait(false);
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
                AllowLoadLocalInfile = false,
                PipeliningLimit = 4,
            };

            await using var pool = MySqlPool.Create(options, new SqlPoolOptions { MaximumSize = 1 });

            await using (var leased = await pool.GetConnectionAsync().ConfigureAwait(false))
            {
                using var barrierCts = new CancellationTokenSource();
                var barrierTask = leased.QueryAsync("SELECT 0", barrierCts.Token).AsTask();
                await barrierReceived.Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

                var q1 = leased.QueryAsync("SELECT 1").AsTask();
                var q2 = leased.QueryAsync("SELECT 2").AsTask();
                var q3 = leased.QueryAsync("SELECT 3").AsTask();

                allowBarrierReply.TrySetResult();
                await barrierTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

                await Assert.ThrowsExactlyAsync<NotSupportedException>(() => q1).ConfigureAwait(false);
                await Assert.ThrowsExactlyAsync<NotSupportedException>(() => q2).ConfigureAwait(false);
                await Assert.ThrowsExactlyAsync<NotSupportedException>(() => q3).ConfigureAwait(false);
            }

            // Connection 1 must have been evicted so this query runs on a fresh connection 2.
            var sentinel = await pool.QueryAsync("SELECT 424242").ConfigureAwait(false);
            Assert.AreEqual(1, sentinel.Count);
            Assert.AreEqual(424242, sentinel[0].GetInt32(0));
            Assert.AreEqual(2, Volatile.Read(ref acceptedCount));

            await pool.DisposeAsync().ConfigureAwait(false);
            await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            Assert.IsEmpty(extraClientBytes, "Client must not write any bytes after unsolicited LOCAL INFILE.");
        }
        finally
        {
            if (File.Exists(canaryPath))
            {
                File.Delete(canaryPath);
            }
        }
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task DisabledLocalInfileOnReaderOrNonPipelinedCommandInvalidatesWithoutWritingToWire(bool useReader)
    {
        var extraClientBytes = Array.Empty<byte>();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var clientSocket = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = clientSocket.GetStream();
            await CompleteServerHandshakeAsync(stream).ConfigureAwait(false);

            var cmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual((byte)MySqlCommand.Query, cmd[0]);

            // Include an invalid UTF-8 byte in the filename payload to confirm the disabled path
            // rejects 0xFB before decoding the untrusted path.
            await WriteServerPacketAsync(stream, 1, [MySqlProtocol.LocalInfileHeader, 0xFF, (byte)'a'])
                .ConfigureAwait(false);
            extraClientBytes = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
        });

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = port,
            Username = "root",
            Password = "pass",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = false,
            PipeliningLimit = 1,
        };

        await using var client = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);
        if (useReader)
        {
            var reader = await client.ExecuteReaderAsync("SELECT 1").ConfigureAwait(false);
            try
            {
                await Assert.ThrowsExactlyAsync<NotSupportedException>(() => reader.ReadAsync().AsTask())
                    .ConfigureAwait(false);
            }
            finally
            {
                try
                {
                    await reader.DisposeAsync().ConfigureAwait(false);
                }
                catch (NotSupportedException)
                {
                }
            }
        }
        else
        {
            await Assert.ThrowsExactlyAsync<NotSupportedException>(() => client.ExecuteAsync("SELECT 1").AsTask())
                .ConfigureAwait(false);
        }

        Assert.IsFalse(client.IsUsable);
        Assert.IsFalse(client.IsReadyForPool);

        await client.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.IsEmpty(extraClientBytes);
    }

    // --- Bug 11: ExecuteTransactionControlAsync unwrapping LocalInfileFileException ---

    [TestMethod]
    [DataRow("BEGIN")]
    [DataRow("COMMIT")]
    [DataRow("ROLLBACK")]
    public async Task TransactionControlLocalInfileMissingFileThrowsFileNotFoundExceptionAndKeepsConnectionUsable(
        string phase)
    {
        var missingPath = Path.Combine(Path.GetTempPath(), $"apex-tx-missing-{Guid.NewGuid():N}.csv");
        Assert.IsFalse(File.Exists(missingPath));

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var clientSocket = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = clientSocket.GetStream();
            await CompleteServerHandshakeAsync(stream, allowLocalFiles: true).ConfigureAwait(false);

            if (phase == "BEGIN")
            {
                var beginCmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
                Assert.AreEqual("START TRANSACTION", Encoding.UTF8.GetString(beginCmd, 1, beginCmd.Length - 1));

                await WriteServerPacketAsync(
                    stream,
                    1,
                    [MySqlProtocol.LocalInfileHeader, .. Encoding.UTF8.GetBytes(missingPath)]).ConfigureAwait(false);
                var (terminatorSeq, terminatorPayload) = await ReadClientPacketWithSequenceAsync(stream)
                    .ConfigureAwait(false);
                Assert.AreEqual((byte)2, terminatorSeq);
                Assert.IsEmpty(terminatorPayload);
                await WriteServerPacketAsync(stream, 3, BuildOkPacket(MySqlServerStatus.AutoCommit))
                    .ConfigureAwait(false);
            }
            else
            {
                var beginCmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
                Assert.AreEqual("START TRANSACTION", Encoding.UTF8.GetString(beginCmd, 1, beginCmd.Length - 1));
                await WriteServerPacketAsync(stream, 1, BuildOkPacket(MySqlServerStatus.InTransaction))
                    .ConfigureAwait(false);

                var expectedSql = phase == "COMMIT" ? "COMMIT" : "ROLLBACK";
                var txCmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
                Assert.AreEqual(expectedSql, Encoding.UTF8.GetString(txCmd, 1, txCmd.Length - 1));

                await WriteServerPacketAsync(
                    stream,
                    1,
                    [MySqlProtocol.LocalInfileHeader, .. Encoding.UTF8.GetBytes(missingPath)]).ConfigureAwait(false);
                var (terminatorSeq, terminatorPayload) = await ReadClientPacketWithSequenceAsync(stream)
                    .ConfigureAwait(false);
                Assert.AreEqual((byte)2, terminatorSeq);
                Assert.IsEmpty(terminatorPayload);
                await WriteServerPacketAsync(stream, 3, BuildOkPacket(MySqlServerStatus.InTransaction))
                    .ConfigureAwait(false);

                // Clean rollback sent by tx.DisposeAsync() since Commit/Rollback failed.
                var cleanupRollback = await ReadClientPacketAsync(stream).ConfigureAwait(false);
                Assert.AreEqual("ROLLBACK", Encoding.UTF8.GetString(cleanupRollback, 1, cleanupRollback.Length - 1));
                await WriteServerPacketAsync(stream, 1, BuildOkPacket(MySqlServerStatus.AutoCommit))
                    .ConfigureAwait(false);
            }

            // Follow-up query proves connection stayed synchronized and usable.
            var probeCmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual("SELECT 99", Encoding.UTF8.GetString(probeCmd, 1, probeCmd.Length - 1));
            await WriteServerPacketAsync(stream, 1, [1]).ConfigureAwait(false);
            await WriteServerPacketAsync(stream, 2, BuildSimpleColumnDef("v", MySqlType.Long))
                .ConfigureAwait(false);
            await WriteServerPacketAsync(stream, 3, BuildSingleTextFieldRow("99"u8.ToArray()))
                .ConfigureAwait(false);
            await WriteServerPacketAsync(stream, 4, BuildFinalOk()).ConfigureAwait(false);

            var quit = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual((byte)MySqlCommand.Quit, quit[0]);
        });

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = port,
            Username = "root",
            Password = "pass",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = true,
        };

        await using var client = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);
        if (phase == "BEGIN")
        {
            var ex = await Assert.ThrowsExactlyAsync<FileNotFoundException>(
                () => client.BeginTransactionAsync().AsTask()).ConfigureAwait(false);
            Assert.IsInstanceOfType<IOException>(ex);
        }
        else
        {
            await using var tx = await client.BeginTransactionAsync().ConfigureAwait(false);
            var ex = phase == "COMMIT"
                ? await Assert.ThrowsExactlyAsync<FileNotFoundException>(() => tx.CommitAsync().AsTask())
                    .ConfigureAwait(false)
                : await Assert.ThrowsExactlyAsync<FileNotFoundException>(() => tx.RollbackAsync().AsTask())
                    .ConfigureAwait(false);
            Assert.IsInstanceOfType<IOException>(ex);
        }

        Assert.IsTrue(client.IsUsable);
        var rows = await client.QueryAsync("SELECT 99").ConfigureAwait(false);
        Assert.AreEqual(1, rows.Count);
        Assert.AreEqual(99, rows[0].GetInt32(0));

        await client.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task ParameterizedQueryFatalLocalInfileInvalidUtf8DoesNotSendStatementClose(bool isQuery)
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        byte[] trailingClientBytes = [];

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = socket.GetStream();
            await CompleteServerHandshakeAsync(stream, allowLocalFiles: true).ConfigureAwait(false);

            // 1. COM_STMT_PREPARE -> respond with STMT_PREPARE_OK (stmtId=1, cols=0, params=1) + 1 param col def
            var prepareCmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual((byte)MySqlCommand.StatementPrepare, prepareCmd[0]);
            var prepOk = new byte[12];
            prepOk[0] = MySqlProtocol.OkHeader;
            BinaryPrimitives.WriteUInt32LittleEndian(prepOk.AsSpan(1), 1u);
            BinaryPrimitives.WriteUInt16LittleEndian(prepOk.AsSpan(5), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(prepOk.AsSpan(7), 1);
            await WriteServerPacketAsync(stream, 1, prepOk).ConfigureAwait(false);
            await WriteServerPacketAsync(stream, 2, BuildSimpleColumnDef("p0", MySqlType.Long))
                .ConfigureAwait(false);

            // 2. COM_STMT_EXECUTE -> respond with 0xFB + malformed UTF-8 filename bytes
            var execCmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual((byte)MySqlCommand.StatementExecute, execCmd[0]);
            await WriteServerPacketAsync(stream, 1, [MySqlProtocol.LocalInfileHeader, 0xFF, 0xFE])
                .ConfigureAwait(false);

            // Client must invalidate immediately and NEVER write COM_STMT_CLOSE (0x19) onto the stream.
            trailingClientBytes = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
        });

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = port,
            Username = "root",
            Password = "pass",
            SslMode = MySqlSslMode.Disabled,
            AllowLoadLocalInfile = true,
            CachePreparedStatements = false,
        };

        await using var client = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);
        if (isQuery)
        {
            await Assert.ThrowsExactlyAsync<DecoderFallbackException>(
                () => client.QueryAsync("SELECT ?", SqlParameters.Create(1)).AsTask()).ConfigureAwait(false);
        }
        else
        {
            await Assert.ThrowsExactlyAsync<DecoderFallbackException>(
                () => client.ExecuteAsync("UPDATE t SET a = ?", SqlParameters.Create(1)).AsTask()).ConfigureAwait(false);
        }

        Assert.IsFalse(client.IsUsable);
        Assert.IsFalse(client.IsReadyForPool);

        await client.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.AreEqual(0, trailingClientBytes.Length, "Client must not emit COM_STMT_CLOSE after a fatal wire error.");
    }

    private static async Task CompleteServerHandshakeAsync(Stream stream, bool allowLocalFiles = false)
    {
        var capabilities =
            MySqlCapabilities.LongPassword | MySqlCapabilities.LongFlag | MySqlCapabilities.Protocol41 |
            MySqlCapabilities.Transactions | MySqlCapabilities.SecureConnection |
            MySqlCapabilities.PluginAuth | MySqlCapabilities.PluginAuthLengthEncodedClientData |
            MySqlCapabilities.MultiResults | MySqlCapabilities.PreparedStatementMultiResults |
            MySqlCapabilities.DeprecateEof | MySqlCapabilities.ConnectWithDatabase |
            MySqlCapabilities.FoundRows;
        if (allowLocalFiles)
        {
            capabilities |= MySqlCapabilities.LocalFiles;
        }

        var caps = (uint)capabilities;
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
        var (_, payload) = await ReadClientPacketWithSequenceAsync(stream).ConfigureAwait(false);
        return payload;
    }

    private static async Task<(byte Sequence, byte[] Payload)> ReadClientPacketWithSequenceAsync(Stream stream)
    {
        var header = new byte[MySqlProtocol.PacketHeaderLength];
        await stream.ReadExactlyAsync(header).ConfigureAwait(false);
        var length = header[0] | (header[1] << 8) | (header[2] << 16);
        var payload = new byte[length];
        if (length > 0)
        {
            await stream.ReadExactlyAsync(payload).ConfigureAwait(false);
        }

        return (header[3], payload);
    }

    private static async Task<byte[]> ReadUntilDisconnectAsync(Stream stream)
    {
        using MemoryStream received = new();
        var buffer = new byte[256];
        try
        {
            while (true)
            {
                var read = await stream.ReadAsync(buffer).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                received.Write(buffer, 0, read);
            }
        }
        catch (IOException)
        {
        }
        catch (SocketException)
        {
        }

        return received.ToArray();
    }

    private static byte[] BuildServerFrame(byte sequence, byte[] payload)
    {
        var frame = new byte[MySqlProtocol.PacketHeaderLength + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)payload.Length | ((uint)sequence << 24));
        payload.CopyTo(frame.AsSpan(MySqlProtocol.PacketHeaderLength));
        return frame;
    }

    private static byte[] BuildOkPacket(MySqlServerStatus status)
    {
        var value = (ushort)status;
        return [0x00, 0x00, 0x00, (byte)(value & 0xFF), (byte)(value >> 8), 0x00, 0x00];
    }

    private static async Task WriteServerPacketAsync(Stream stream, byte sequence, byte[] payload)
    {
        var frame = BuildServerFrame(sequence, payload);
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
