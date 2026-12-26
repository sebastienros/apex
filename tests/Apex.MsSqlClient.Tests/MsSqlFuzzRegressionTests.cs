using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MsSqlClient.Tests;

[TestClass]
public sealed class MsSqlFuzzRegressionTests
{
    private const ushort TdsUpdateCommand = 0x00C5;

    [TestMethod]
    public async Task StreamingReaderDoesNotPreAllocateForTruncatedPlpChunk()
    {
        // Column metadata: 1 column, NVARCHAR(MAX) (PLP), followed by a ROW claiming a 1.74 GB PLP chunk
        // on a truncated packet stream.
        ArrayBufferWriter<byte> payload = new();
        payload.WriteByte(TdsTokenType.ColumnMetadata);
        payload.WriteUInt16LittleEndian(1);
        payload.WriteUInt32LittleEndian(0);
        payload.WriteUInt16LittleEndian(0);
        payload.WriteByte(TdsDataType.NVarChar);
        payload.WriteUInt16LittleEndian(ushort.MaxValue);
        payload.WriteUInt32LittleEndian(0x0409);
        payload.WriteByte(0);
        payload.WriteBVarChar("plp");

        payload.WriteByte(TdsTokenType.Row);
        payload.WriteUInt64LittleEndian(TdsRowCodec.UnknownPlpLength);
        payload.WriteUInt32LittleEndian(0x6800_0000u); // 1.74 GB claimed chunk
        payload.Write((ReadOnlySpan<byte>)[0x41, 0x00, 0x42, 0x00]); // truncated after 4 bytes

        var wire = CreateTdsPacket(TdsMessageType.TabularResult, endOfMessage: true, payload.WrittenSpan);
        using MemoryStream stream = new(wire);
        var packetReader = TdsPacketReader.CreateBuffered(stream);
        try
        {
            TdsStreamingTokenReader tokenReader = new(packetReader, CancellationToken.None);
            TdsRowBuffer row = new();

            await packetReader.BeginMessageAsync(CancellationToken.None);
            var token = await tokenReader.ReadTokenTypeAsync();
            Assert.AreEqual(TdsTokenType.ColumnMetadata, token);
            var columns = await tokenReader.ReadColumnsAsync();

            token = await tokenReader.ReadTokenTypeAsync();
            Assert.AreEqual(TdsTokenType.Row, token);

            var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
            await Assert.ThrowsExactlyAsync<InvalidDataException>(async () =>
                await tokenReader.ReadRowAsync(columns, nullCompressed: false, row));
            var allocatedAfter = GC.GetAllocatedBytesForCurrentThread();

            Assert.IsLessThan(
                512 * 1024,
                allocatedAfter - allocatedBefore,
                $"Expected bounded allocation on truncated PLP chunk, allocated {allocatedAfter - allocatedBefore} bytes.");
        }
        finally
        {
            packetReader.Release();
        }

        // Non-EOM packet truncated before continuation packet -> EndOfStreamException with bounded allocation.
        var nonEomWire = CreateTdsPacket(TdsMessageType.TabularResult, endOfMessage: false, payload.WrittenSpan);
        using MemoryStream nonEomStream = new(nonEomWire);
        var nonEomReader = TdsPacketReader.CreateBuffered(nonEomStream);
        try
        {
            TdsStreamingTokenReader tokenReader = new(nonEomReader, CancellationToken.None);
            TdsRowBuffer row = new();

            await nonEomReader.BeginMessageAsync(CancellationToken.None);
            Assert.AreEqual(TdsTokenType.ColumnMetadata, await tokenReader.ReadTokenTypeAsync());
            var columns = await tokenReader.ReadColumnsAsync();
            Assert.AreEqual(TdsTokenType.Row, await tokenReader.ReadTokenTypeAsync());

            var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
            await Assert.ThrowsExactlyAsync<EndOfStreamException>(async () =>
                await tokenReader.ReadRowAsync(columns, nullCompressed: false, row));
            var allocatedAfter = GC.GetAllocatedBytesForCurrentThread();

            Assert.IsLessThan(
                512 * 1024,
                allocatedAfter - allocatedBefore,
                $"Expected bounded allocation on non-EOM truncated PLP chunk, allocated {allocatedAfter - allocatedBefore} bytes.");
        }
        finally
        {
            nonEomReader.Release();
        }
    }

    [TestMethod]
    public async Task StreamingReaderDoesNotPreAllocateForFuzzerTruncatedPlpPayload()
    {
        // Exact wire payload discovered by libFuzzer (137 bytes: 1 control byte + 136-byte token stream).
        var rawFuzzInput = Convert.FromBase64String(
            "goEDAAAAAAABACYEAmMAMAAAAAAAAQDn//8JBNAANAJjADEAAAAAAAEApf//AmMAMgDSARYAAAAAAAAAAwEASAgAAAEADAAAAGgAZQBsAGwAbwAgAAoAAAB3AG8AcgBsAGQAAAAAAP7//////wf/BCYAAADerb7vAAAAAP0QAMEAAQAAAAAAAAA=");
        var tokenStream = rawFuzzInput.AsSpan(1);
        var wire = CreateTdsPacket(TdsMessageType.TabularResult, endOfMessage: true, tokenStream);

        using MemoryStream stream = new(wire);
        var packetReader = TdsPacketReader.CreateBuffered(stream);
        try
        {
            TdsStreamingTokenReader tokenReader = new(packetReader, CancellationToken.None);
            TdsRowBuffer row = new();
            IReadOnlyList<TdsColumn>? columns = null;

            var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
            await packetReader.BeginMessageAsync(CancellationToken.None);

            Exception? caught = null;
            try
            {
                while (true)
                {
                    var token = await tokenReader.ReadTokenTypeAsync();
                    switch (token)
                    {
                        case TdsTokenType.ColumnMetadata:
                            columns = await tokenReader.ReadColumnsAsync();
                            break;
                        case TdsTokenType.Row:
                            await tokenReader.ReadRowAsync(columns!, nullCompressed: false, row);
                            break;
                        case TdsTokenType.NbcRow:
                            await tokenReader.ReadRowAsync(columns!, nullCompressed: true, row);
                            break;
                        case TdsTokenType.Done:
                        case TdsTokenType.DoneProc:
                        case TdsTokenType.DoneInProc:
                            var done = await tokenReader.ReadDoneAsync();
                            if ((done.Status & TdsDoneStatus.More) == 0 && packetReader.EndOfMessage)
                            {
                                return;
                            }

                            break;
                        default:
                            Assert.Fail($"Unexpected token 0x{token:X2}.");
                            break;
                    }
                }
            }
            catch (Exception ex) when (ex is EndOfStreamException or InvalidDataException)
            {
                caught = ex;
            }

            var allocatedAfter = GC.GetAllocatedBytesForCurrentThread();
            Assert.IsNotNull(caught, "Expected truncated PLP payload to throw EndOfStreamException or InvalidDataException.");
            Assert.IsLessThan(
                512 * 1024,
                allocatedAfter - allocatedBefore,
                $"Expected bounded allocation, allocated {allocatedAfter - allocatedBefore} bytes.");
        }
        finally
        {
            packetReader.Release();
        }
    }

    [TestMethod]
    public async Task StreamingReaderDoesNotPreAllocateForTruncatedTextPointer()
    {
        // Column metadata: 1 column, NTEXT (TextPointer), followed by a ROW claiming int.MaxValue bytes.
        ArrayBufferWriter<byte> payload = new();
        payload.WriteByte(TdsTokenType.ColumnMetadata);
        payload.WriteUInt16LittleEndian(1);
        payload.WriteUInt32LittleEndian(0);
        payload.WriteUInt16LittleEndian(0);
        payload.WriteByte(TdsDataType.NText);
        payload.WriteInt32LittleEndian(100);
        payload.WriteUInt32LittleEndian(0x0409);
        payload.WriteByte(0);
        payload.WriteByte(0); // table name parts = 0
        payload.WriteBVarChar("ntext_col");

        payload.WriteByte(TdsTokenType.Row);
        payload.WriteByte(16); // pointer length
        payload.Write(new byte[16 + 8]); // pointer + 8-byte timestamp
        payload.WriteInt32LittleEndian(int.MaxValue); // claimed 2 GB length
        payload.Write((ReadOnlySpan<byte>)[0x41, 0x00]); // truncated

        var wire = CreateTdsPacket(TdsMessageType.TabularResult, endOfMessage: false, payload.WrittenSpan);
        using MemoryStream stream = new(wire);
        var packetReader = TdsPacketReader.CreateBuffered(stream);
        try
        {
            TdsStreamingTokenReader tokenReader = new(packetReader, CancellationToken.None);
            TdsRowBuffer row = new();

            await packetReader.BeginMessageAsync(CancellationToken.None);
            Assert.AreEqual(TdsTokenType.ColumnMetadata, await tokenReader.ReadTokenTypeAsync());
            var columns = await tokenReader.ReadColumnsAsync();
            Assert.AreEqual(TdsTokenType.Row, await tokenReader.ReadTokenTypeAsync());

            var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
            await Assert.ThrowsExactlyAsync<EndOfStreamException>(async () =>
                await tokenReader.ReadRowAsync(columns, nullCompressed: false, row));
            var allocatedAfter = GC.GetAllocatedBytesForCurrentThread();

            Assert.IsLessThan(
                512 * 1024,
                allocatedAfter - allocatedBefore,
                $"Expected bounded allocation on truncated TextPointer, allocated {allocatedAfter - allocatedBefore} bytes.");
        }
        finally
        {
            packetReader.Release();
        }
    }

    [TestMethod]
    public async Task StreamingReaderRejectsPlpChunksExceedingDeclaredTotalLength()
    {
        // Row path
        ArrayBufferWriter<byte> rowPayload = new();
        rowPayload.WriteByte(TdsTokenType.ColumnMetadata);
        rowPayload.WriteUInt16LittleEndian(1);
        rowPayload.WriteUInt32LittleEndian(0);
        rowPayload.WriteUInt16LittleEndian(0);
        rowPayload.WriteByte(TdsDataType.BigVarBinary);
        rowPayload.WriteUInt16LittleEndian(ushort.MaxValue);
        rowPayload.WriteBVarChar("bin");

        rowPayload.WriteByte(TdsTokenType.Row);
        rowPayload.WriteUInt64LittleEndian(4); // declared total = 4
        rowPayload.WriteUInt32LittleEndian(10); // chunk = 10 > 4

        var rowWire = CreateTdsPacket(TdsMessageType.TabularResult, endOfMessage: true, rowPayload.WrittenSpan);
        using (MemoryStream stream = new(rowWire))
        {
            var packetReader = TdsPacketReader.CreateBuffered(stream);
            try
            {
                TdsStreamingTokenReader tokenReader = new(packetReader, CancellationToken.None);
                TdsRowBuffer row = new();
                await packetReader.BeginMessageAsync(CancellationToken.None);
                Assert.AreEqual(TdsTokenType.ColumnMetadata, await tokenReader.ReadTokenTypeAsync());
                var columns = await tokenReader.ReadColumnsAsync();
                Assert.AreEqual(TdsTokenType.Row, await tokenReader.ReadTokenTypeAsync());

                await Assert.ThrowsExactlyAsync<InvalidDataException>(async () =>
                    await tokenReader.ReadRowAsync(columns, nullCompressed: false, row));
            }
            finally
            {
                packetReader.Release();
            }
        }

        // RETURNVALUE SkipReturnValueAsync path
        ArrayBufferWriter<byte> rvPayload = new();
        rvPayload.WriteByte(TdsTokenType.ReturnValue);
        rvPayload.WriteUInt16LittleEndian(1);
        rvPayload.WriteBVarChar("@out");
        rvPayload.WriteByte(1);
        rvPayload.WriteUInt32LittleEndian(0);
        rvPayload.WriteUInt16LittleEndian(0);
        rvPayload.WriteByte(TdsDataType.BigVarBinary);
        rvPayload.WriteUInt16LittleEndian(ushort.MaxValue);
        rvPayload.WriteUInt64LittleEndian(4); // declared total = 4
        rvPayload.WriteUInt32LittleEndian(10); // chunk = 10 > 4

        var rvWire = CreateTdsPacket(TdsMessageType.TabularResult, endOfMessage: true, rvPayload.WrittenSpan);
        using (MemoryStream stream = new(rvWire))
        {
            var packetReader = TdsPacketReader.CreateBuffered(stream);
            try
            {
                TdsStreamingTokenReader tokenReader = new(packetReader, CancellationToken.None);
                await packetReader.BeginMessageAsync(CancellationToken.None);
                Assert.AreEqual(TdsTokenType.ReturnValue, await tokenReader.ReadTokenTypeAsync());

                await Assert.ThrowsExactlyAsync<InvalidDataException>(async () =>
                    await tokenReader.SkipReturnValueAsync());
            }
            finally
            {
                packetReader.Release();
            }
        }
    }

    [TestMethod]
    public void RowBufferRejectsLengthOverflowWithInvalidDataException()
    {
        TdsRowBuffer row = new();
        row.WriteInt32LittleEndian(1);

        Assert.ThrowsExactly<InvalidDataException>(() => row.GetMemory(int.MaxValue));
        Assert.ThrowsExactly<InvalidDataException>(() => row.GetSpan(Array.MaxLength));
    }

    [TestMethod]
    public async Task PreparedStatementDisposalAfterMidMessageUnsupportedTokenDoesNotThrowInvalidOperation()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            await CompleteLoginAsync(stream);

            TdsPacketReader reader = new(stream);
            using TdsPacketWriter writer = new(stream, 4096);

            // 1. sp_prepexec -> return handle 42 and a valid int result
            var firstRpc = await reader.ReadMessageAsync(CancellationToken.None);
            Assert.AreEqual(TdsMessageType.Rpc, firstRpc.Type);
            await writer.WriteMessageAsync(
                TdsMessageType.TabularResult,
                BuildPreparedIntResult(value: 10, preparedHandle: 42),
                CancellationToken.None);

            // 2. sp_execute -> return unsupported token 0x5B followed by trailing unread bytes in the same message
            var secondRpc = await reader.ReadMessageAsync(CancellationToken.None);
            Assert.AreEqual(TdsMessageType.Rpc, secondRpc.Type);
            byte[] malformed = [0x5B, 0xFF, 0x00, 0x03, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0x00];
            await writer.WriteMessageAsync(TdsMessageType.TabularResult, malformed, CancellationToken.None);
        });

        await using var connection = await MsSqlClient.ConnectAsync(CreateTestOptions(port));
        var prepared = await connection.PrepareAsync("SELECT @p1");
        try
        {
            // First execution prepares handle 42.
            var firstRows = await prepared.QueryAsync(SqlParameters.Create(SqlValue.From(1)));
            Assert.AreEqual(10, firstRows[0].GetInt32(0));

            // Second execution hits unsupported token 0x5B mid-message.
            await Assert.ThrowsExactlyAsync<NotSupportedException>(async () =>
                await prepared.QueryAsync(SqlParameters.Create(SqlValue.From(2))));
        }
        finally
        {
            // Disposal must not crash with InvalidOperationException("The current TDS message must be consumed...").
            await prepared.DisposeAsync();
        }

        // Subsequent commands on the faulted connection fail with the faulted error rather than reader desync.
        await Assert.ThrowsExactlyAsync<NotSupportedException>(async () =>
            await connection.QueryAsync("SELECT 1"));

        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [TestMethod]
    public async Task RowReaderIgnoresUnsolicitedServerDoneAttentionFlag()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            await CompleteLoginAsync(stream);

            TdsPacketReader reader = new(stream);
            using TdsPacketWriter writer = new(stream, 4096);

            // 1st query: server sends ROW + unsolicited DONE with Attention bit + final DONE.
            var query1 = await reader.ReadMessageAsync(CancellationToken.None);
            Assert.AreEqual(TdsMessageType.SqlBatch, query1.Type);

            ArrayBufferWriter<byte> response1 = new();
            WriteSingleIntColumnAndRow(response1, "v", 1);
            WriteDone(response1, (ushort)(TdsDoneStatus.More | TdsDoneStatus.Attention));
            WriteDone(response1, 0);
            await writer.WriteMessageAsync(TdsMessageType.TabularResult, response1.WrittenMemory, CancellationToken.None);

            // 2nd query: verify the connection stayed synchronized and healthy.
            var query2 = await reader.ReadMessageAsync(CancellationToken.None);
            Assert.AreEqual(TdsMessageType.SqlBatch, query2.Type);

            ArrayBufferWriter<byte> response2 = new();
            WriteSingleIntColumnAndRow(response2, "v", 2);
            WriteDone(response2, 0);
            await writer.WriteMessageAsync(TdsMessageType.TabularResult, response2.WrittenMemory, CancellationToken.None);
        });

        await using var connection = await MsSqlClient.ConnectAsync(CreateTestOptions(port));
        await using (var rowReader = await connection.ExecuteReaderAsync("SELECT 1", cancellationToken: CancellationToken.None))
        {
            Assert.IsTrue(await rowReader.ReadAsync(CancellationToken.None));
            Assert.AreEqual(1, rowReader.GetInt32(0));
            // Must NOT throw OperationCanceledException when cancellation was never requested.
            Assert.IsFalse(await rowReader.ReadAsync(CancellationToken.None));
        }

        var nextRows = await connection.QueryAsync("SELECT 2");
        Assert.AreEqual(2, nextRows[0].GetInt32(0));

        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [TestMethod]
    public void RowDecoderRejectsOutOfRangeTemporalWireValuesWithInvalidDataException()
    {
        MsSqlRowDecoder decoder = new();

        // 1. DATE with dayNumber > DateOnly.MaxValue.DayNumber (3,652,058 = 0x37B9DA)
        SqlColumn dateColumn = new("d", TdsDataType.Date, 3, 0, SqlDataFormat.Binary);
        var badDateRow = EncodeSingleColumnRow([0x00, 0x00, 0x38]); // 3,670,016
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeObject(badDateRow, 0, dateColumn));
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateOnly(badDateRow, 0, dateColumn));
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.Decode<DateOnly>(badDateRow, 0, dateColumn, copyReadOnlyMemory: false));

        // 2. TIME with scale=0 and 5-byte value overflowing units * 10^7, and >= 24h
        SqlColumn timeScale0 = new("t0", TdsDataType.Time, 5, 0, SqlDataFormat.Binary);
        var overflowTimeRow = EncodeSingleColumnRow([0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeObject(overflowTimeRow, 0, timeScale0));
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeTimeOnly(overflowTimeRow, 0, timeScale0));

        SqlColumn timeScale7 = new("t7", TdsDataType.Time, 5, 7, SqlDataFormat.Binary);
        byte[] dayTicksBytes = new byte[5];
        long ticksPerDay = TimeSpan.TicksPerDay;
        for (var i = 0; i < 5; i++)
        {
            dayTicksBytes[i] = (byte)(ticksPerDay >> (i * 8));
        }

        var outOfDayTimeRow = EncodeSingleColumnRow(dayTicksBytes);
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeTimeOnly(outOfDayTimeRow, 0, timeScale7));

        var shortTimeRow = EncodeSingleColumnRow([0x01, 0x02]); // < 3 bytes
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeTimeOnly(shortTimeRow, 0, timeScale7));

        // 3. DATETIME2 with out-of-range date component
        SqlColumn dt2Column = new("dt2", TdsDataType.DateTime2, 8, 7, SqlDataFormat.Binary);
        var badDt2Row = EncodeSingleColumnRow([0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF]);
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeObject(badDt2Row, 0, dt2Column));
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateTime(badDt2Row, 0, dt2Column));

        // 4. DATETIMEOFFSET with offsetMinutes > 840 (exact fuzzer pattern: 10 bytes, offset = 0x0700 = 1792 min)
        SqlColumn dtoColumn = new("dto", TdsDataType.DateTimeOffset, 10, 7, SqlDataFormat.Binary);
        var badOffsetRow = EncodeSingleColumnRow([0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x00, 0x07]);
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeObject(badOffsetRow, 0, dtoColumn));
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateTimeOffset(badOffsetRow, 0, dtoColumn));

        // DATETIMEOFFSET where offsetMinutes is valid (-60) but UTC=0001-01-01T00:00:00 -> local < DateTime.MinValue
        byte[] underflowDto = new byte[10];
        BinaryPrimitives.WriteInt16LittleEndian(underflowDto.AsSpan(8), -60);
        var underflowDtoRow = EncodeSingleColumnRow(underflowDto);
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateTimeOffset(underflowDtoRow, 0, dtoColumn));

        // DATETIMEOFFSET where offsetMinutes is valid (+60) and UTC=9999-12-31T23:59:59 -> local > DateTime.MaxValue
        byte[] overflowDto = new byte[10];
        var maxTimeTicks = TimeSpan.TicksPerDay - 1;
        for (var i = 0; i < 5; i++)
        {
            overflowDto[i] = (byte)(maxTimeTicks >> (i * 8));
        }

        var maxDays = DateOnly.MaxValue.DayNumber;
        overflowDto[5] = (byte)maxDays;
        overflowDto[6] = (byte)(maxDays >> 8);
        overflowDto[7] = (byte)(maxDays >> 16);
        BinaryPrimitives.WriteInt16LittleEndian(overflowDto.AsSpan(8), 60);
        var overflowDtoRow = EncodeSingleColumnRow(overflowDto);
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateTimeOffset(overflowDtoRow, 0, dtoColumn));

        // 5. Legacy DATETIME with out-of-range days and out-of-range 1/300th-second counter
        SqlColumn dtColumn = new("dt", TdsDataType.DateTime, 8, 0, SqlDataFormat.Binary);
        byte[] badDays = new byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(badDays, -700_000);
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeObject(EncodeSingleColumnRow(badDays), 0, dtColumn));
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateTime(EncodeSingleColumnRow(badDays), 0, dtColumn));

        byte[] badTicks = new byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(badTicks.AsSpan(4), 25_920_000); // >= 24h in 1/300s
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateTime(EncodeSingleColumnRow(badTicks), 0, dtColumn));

        // 6. SMALLDATETIME with minutes >= 1440
        SqlColumn smallDtColumn = new("sdt", TdsDataType.DateTime4, 4, 0, SqlDataFormat.Binary);
        byte[] badSmallDt = new byte[4];
        BinaryPrimitives.WriteUInt16LittleEndian(badSmallDt.AsSpan(2), 1440);
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeObject(EncodeSingleColumnRow(badSmallDt), 0, smallDtColumn));
        Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateTime(EncodeSingleColumnRow(badSmallDt), 0, smallDtColumn));
    }

    [TestMethod]
    public void RowDecoderRejectsInvalidGuidWireLengthWithInvalidDataException()
    {
        MsSqlRowDecoder decoder = new();
        SqlColumn guidColumn = new("g", TdsDataType.Guid, 16, 0, SqlDataFormat.Binary);

        foreach (var badLength in new[] { 0, 1, 15, 17 })
        {
            var row = EncodeSingleColumnRow(new byte[badLength]);
            Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeObject(row, 0, guidColumn));
            Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeGuid(row, 0, guidColumn));
            Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeNullableGuid(row, 0, guidColumn));
            Assert.ThrowsExactly<InvalidDataException>(() => decoder.Decode<Guid>(row, 0, guidColumn, copyReadOnlyMemory: false));
        }
    }

    [TestMethod]
    public void RowDecoderRejectsInvalidDateTimeNWireLengthWithInvalidDataException()
    {
        MsSqlRowDecoder decoder = new();
        SqlColumn dtNColumn = new("dtn", TdsDataType.DateTimeN, 8, 0, SqlDataFormat.Binary);

        foreach (var badLength in new[] { 1, 3, 5, 7, 9 })
        {
            var row = EncodeSingleColumnRow(new byte[badLength]);
            Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeObject(row, 0, dtNColumn));
            Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeDateTime(row, 0, dtNColumn));
            Assert.ThrowsExactly<InvalidDataException>(() => decoder.DecodeNullableDateTime(row, 0, dtNColumn));
            Assert.ThrowsExactly<InvalidDataException>(() => decoder.Decode<DateTime>(row, 0, dtNColumn, copyReadOnlyMemory: false));
        }
    }

    [TestMethod]
    public void CollationCodecRejectsInvalidUtf8AndDbcsBytesWithInvalidDataException()
    {
        // Exact invalid UTF-8 bytes from fuzzer artifact 01 (b64: B4FW6hA= -> bytes after control byte: 81 56 EA 10).
        Assert.ThrowsExactly<InvalidDataException>(() =>
            TdsCollationCodec.Decode([0x81, 0x56, 0xEA, 0x10], codePage: 65001));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            TdsCollationCodec.Decode([0xFF], codePage: 65001));

        // Exact invalid DBCS byte from fuzzer artifact 02 (b64: 398= -> control 0xDF, body [0xDF]) and truncated lead bytes.
        Assert.ThrowsExactly<InvalidDataException>(() =>
            TdsCollationCodec.Decode([0xDF], codePage: 936));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            TdsCollationCodec.Decode([0x81], codePage: 932));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            TdsCollationCodec.Decode([0x81], codePage: 949));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            TdsCollationCodec.Decode([0x81], codePage: 950));
    }

    [TestMethod]
    public async Task ResultReaderDoesNotOverflowOnLargeOrNegativeDoneRowCount()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            await CompleteLoginAsync(stream);

            TdsPacketReader reader = new(stream);
            using TdsPacketWriter writer = new(stream, 4096);

            // Query 1: Two UPDATE DONE tokens with row counts exceeding int.MaxValue and summing past long.MaxValue.
            _ = await reader.ReadMessageAsync(CancellationToken.None);
            ArrayBufferWriter<byte> response1 = new();
            WriteDone(response1, (ushort)(TdsDoneStatus.More | TdsDoneStatus.Count), TdsUpdateCommand, (long)int.MaxValue + 100L);
            WriteDone(response1, (ushort)TdsDoneStatus.Count, TdsUpdateCommand, long.MaxValue);
            await writer.WriteMessageAsync(TdsMessageType.TabularResult, response1.WrittenMemory, CancellationToken.None);

            // Query 2: Negative row count followed by a valid count of 3.
            _ = await reader.ReadMessageAsync(CancellationToken.None);
            ArrayBufferWriter<byte> response2 = new();
            WriteDone(response2, (ushort)(TdsDoneStatus.More | TdsDoneStatus.Count), TdsUpdateCommand, -5);
            WriteDone(response2, (ushort)TdsDoneStatus.Count, TdsUpdateCommand, 3);
            await writer.WriteMessageAsync(TdsMessageType.TabularResult, response2.WrittenMemory, CancellationToken.None);
        });

        await using var connection = await MsSqlClient.ConnectAsync(CreateTestOptions(port));

        await using (var reader1 = await connection.ExecuteResultReaderAsync("UPDATE t SET x = 1", default, CancellationToken.None))
        {
            var results1 = (ISqlResultBoundaryReader)reader1;
            Assert.IsFalse(await results1.InitializeAsync());
            while (await results1.NextResultAsync())
            {
                Assert.IsFalse(await results1.InitializeAsync());
            }

            // Exceeding int.MaxValue must saturate safely without OverflowException and report -1.
            Assert.AreEqual(-1, ((ISqlRecordsAffectedReader)reader1).RecordsAffected);
        }

        await using (var reader2 = await connection.ExecuteResultReaderAsync("UPDATE t SET x = 2", default, CancellationToken.None))
        {
            var results2 = (ISqlResultBoundaryReader)reader2;
            Assert.IsFalse(await results2.InitializeAsync());
            while (await results2.NextResultAsync())
            {
                Assert.IsFalse(await results2.InitializeAsync());
            }

            Assert.AreEqual(3, ((ISqlRecordsAffectedReader)reader2).RecordsAffected);
        }

        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [TestMethod]
    public async Task ExecuteReaderAsyncFatalSeverityErrorMarksConnectionBrokenAndEvictsFromPool()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var acceptedConnections = 0;

        var server = Task.Run(async () =>
        {
            // Connection 1: returns a non-fatal Severity 16 error followed by a fatal Severity 20 error,
            // then closes the socket (real SQL Server behavior).
            using (var client1 = await listener.AcceptTcpClientAsync())
            {
                Interlocked.Increment(ref acceptedConnections);
                await using var stream = client1.GetStream();
                await CompleteLoginAsync(stream);

                TdsPacketReader reader = new(stream);
                using TdsPacketWriter writer = new(stream, 4096);
                _ = await reader.ReadMessageAsync(CancellationToken.None);

                ArrayBufferWriter<byte> fatal = new();
                WriteError(fatal, 50000, 16, "Non-fatal preceding error.");
                WriteError(fatal, 20, 20, "Fatal connection-terminating error.");
                WriteDone(fatal, (ushort)TdsDoneStatus.Error);
                await writer.WriteMessageAsync(TdsMessageType.TabularResult, fatal.WrittenMemory, CancellationToken.None);
            }

            // Connection 2: must be opened fresh by the pool and answer the next query cleanly.
            using (var client2 = await listener.AcceptTcpClientAsync())
            {
                Interlocked.Increment(ref acceptedConnections);
                await using var stream = client2.GetStream();
                await CompleteLoginAsync(stream);

                TdsPacketReader reader = new(stream);
                using TdsPacketWriter writer = new(stream, 4096);
                _ = await reader.ReadMessageAsync(CancellationToken.None);

                ArrayBufferWriter<byte> ok = new();
                WriteSingleIntColumnAndRow(ok, "value", 42);
                WriteDone(ok, (ushort)TdsDoneStatus.Count, 0xC1, 1);
                await writer.WriteMessageAsync(TdsMessageType.TabularResult, ok.WrittenMemory, CancellationToken.None);
            }
        });

        await using var pool = MsSqlPool.Create(
            CreateTestOptions(port),
            new SqlPoolOptions { MaximumSize = 1 });

        MsSqlException? caught = null;
        try
        {
            await using var reader = await pool.ExecuteReaderAsync("SELECT 1");
            _ = await reader.ReadAsync();
        }
        catch (MsSqlException ex)
        {
            caught = ex;
        }

        Assert.IsNotNull(caught);
        Assert.HasCount(2, caught.Errors);
        Assert.AreEqual(20, caught.Errors[1].Severity);

        // Pool must have evicted the broken connection and opened connection #2.
        var rows = await pool.QueryAsync("SELECT 42");
        Assert.AreEqual(42, rows[0].GetInt32(0));
        Assert.AreEqual(2, Volatile.Read(ref acceptedConnections));

        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [TestMethod]
    public async Task ExecuteResultReaderAsyncFatalSeverityErrorMarksConnectionBrokenAndEvictsFromPool()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var acceptedConnections = 0;

        var server = Task.Run(async () =>
        {
            // Connection 1: returns 1 row, then Severity 20 error on early reader disposal drain, then closes socket.
            using (var client1 = await listener.AcceptTcpClientAsync())
            {
                Interlocked.Increment(ref acceptedConnections);
                await using var stream = client1.GetStream();
                await CompleteLoginAsync(stream);

                TdsPacketReader reader = new(stream);
                using TdsPacketWriter writer = new(stream, 4096);
                _ = await reader.ReadMessageAsync(CancellationToken.None);

                ArrayBufferWriter<byte> response = new();
                WriteSingleIntColumnAndRow(response, "value", 1);
                WriteError(response, 20, 20, "Fatal error after first row.");
                WriteDone(response, (ushort)TdsDoneStatus.Error);
                await writer.WriteMessageAsync(TdsMessageType.TabularResult, response.WrittenMemory, CancellationToken.None);
            }

            // Connection 2: fresh connection opened after pool eviction.
            using (var client2 = await listener.AcceptTcpClientAsync())
            {
                Interlocked.Increment(ref acceptedConnections);
                await using var stream = client2.GetStream();
                await CompleteLoginAsync(stream);

                TdsPacketReader reader = new(stream);
                using TdsPacketWriter writer = new(stream, 4096);
                _ = await reader.ReadMessageAsync(CancellationToken.None);

                ArrayBufferWriter<byte> ok = new();
                WriteSingleIntColumnAndRow(ok, "value", 77);
                WriteDone(ok, (ushort)TdsDoneStatus.Count, 0xC1, 1);
                await writer.WriteMessageAsync(TdsMessageType.TabularResult, ok.WrittenMemory, CancellationToken.None);
            }
        });

        await using var pool = MsSqlPool.Create(
            CreateTestOptions(port),
            new SqlPoolOptions { MaximumSize = 1 });

        MsSqlException? caught = null;
        try
        {
            await using var reader = await ((ISqlResultReaderConnection)pool).ExecuteResultReaderAsync(
                "SELECT 1",
                default,
                CancellationToken.None);
            var results = (ISqlResultBoundaryReader)reader;
            Assert.IsTrue(await results.InitializeAsync());
            Assert.AreEqual(1, reader.GetInt32(0));
            // Dispose early without calling ReadAsync again: DisposeSlowAsync drains remaining tokens,
            // sees Severity 20, and must mark the connection broken before returning it to the pool.
        }
        catch (MsSqlException ex)
        {
            caught = ex;
        }

        Assert.IsNotNull(caught);
        Assert.AreEqual(20, caught.Severity);

        var next = await pool.QueryAsync("SELECT 77");
        Assert.AreEqual(77, next[0].GetInt32(0));
        Assert.AreEqual(2, Volatile.Read(ref acceptedConnections));

        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [TestMethod]
    public async Task StreamAsyncFatalSeverityErrorMarksConnectionBrokenAndEvictsFromPool()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var acceptedConnections = 0;

        var server = Task.Run(async () =>
        {
            // Connection 1: returns 1 row then fatal Severity 20 error and closes socket.
            using (var client1 = await listener.AcceptTcpClientAsync())
            {
                Interlocked.Increment(ref acceptedConnections);
                await using var stream = client1.GetStream();
                await CompleteLoginAsync(stream);

                TdsPacketReader reader = new(stream);
                using TdsPacketWriter writer = new(stream, 4096);
                _ = await reader.ReadMessageAsync(CancellationToken.None);

                ArrayBufferWriter<byte> response = new();
                WriteSingleIntColumnAndRow(response, "value", 9);
                WriteError(response, 20, 20, "Fatal streaming error.");
                WriteDone(response, (ushort)TdsDoneStatus.Error);
                await writer.WriteMessageAsync(TdsMessageType.TabularResult, response.WrittenMemory, CancellationToken.None);
            }

            // Connection 2: fresh pooled connection for subsequent query.
            using (var client2 = await listener.AcceptTcpClientAsync())
            {
                Interlocked.Increment(ref acceptedConnections);
                await using var stream = client2.GetStream();
                await CompleteLoginAsync(stream);

                TdsPacketReader reader = new(stream);
                using TdsPacketWriter writer = new(stream, 4096);
                _ = await reader.ReadMessageAsync(CancellationToken.None);

                ArrayBufferWriter<byte> ok = new();
                WriteSingleIntColumnAndRow(ok, "value", 99);
                WriteDone(ok, (ushort)TdsDoneStatus.Count, 0xC1, 1);
                await writer.WriteMessageAsync(TdsMessageType.TabularResult, ok.WrittenMemory, CancellationToken.None);
            }
        });

        await using var pool = MsSqlPool.Create(
            CreateTestOptions(port),
            new SqlPoolOptions { MaximumSize = 1 });

        List<int> seen = [];
        MsSqlException? caught = null;
        try
        {
            await foreach (var row in pool.StreamAsync("SELECT 9", fetchSize: 1))
            {
                seen.Add(row.GetInt32(0));
            }
        }
        catch (MsSqlException ex)
        {
            caught = ex;
        }

        Assert.IsNotNull(caught);
        Assert.AreEqual(20, caught.Severity);
        CollectionAssert.AreEqual(new[] { 9 }, seen);

        var next = await pool.QueryAsync("SELECT 99");
        Assert.AreEqual(99, next[0].GetInt32(0));
        Assert.AreEqual(2, Volatile.Read(ref acceptedConnections));

        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [TestMethod]
    public async Task DirectConnectionMarksNotReadyForPoolOnReaderSeverity20Only()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            await using var stream = client.GetStream();
            await CompleteLoginAsync(stream);

            TdsPacketReader reader = new(stream);
            using TdsPacketWriter writer = new(stream, 4096);

            // Query 1: non-fatal Severity 16 error keeps connection usable and ready for pool.
            _ = await reader.ReadMessageAsync(CancellationToken.None);
            ArrayBufferWriter<byte> sev16 = new();
            WriteError(sev16, 50000, 16, "Non-fatal error.");
            WriteDone(sev16, (ushort)TdsDoneStatus.Error);
            await writer.WriteMessageAsync(TdsMessageType.TabularResult, sev16.WrittenMemory, CancellationToken.None);

            // Query 2: fatal Severity 20 error must mark connection broken even before EOF.
            _ = await reader.ReadMessageAsync(CancellationToken.None);
            ArrayBufferWriter<byte> sev20 = new();
            WriteError(sev20, 20, 20, "Fatal error.");
            WriteDone(sev20, (ushort)TdsDoneStatus.Error);
            await writer.WriteMessageAsync(TdsMessageType.TabularResult, sev20.WrittenMemory, CancellationToken.None);

            // Keep socket open briefly to prove client marks broken on Severity 20 itself, not TCP FIN.
            await Task.Delay(50);
        });

        await using var connection = await MsSqlClient.ConnectAsync(CreateTestOptions(port));

        await Assert.ThrowsExactlyAsync<MsSqlException>(async () =>
        {
            await using var reader1 = await connection.ExecuteReaderAsync("SELECT 1");
            _ = await reader1.ReadAsync();
        });
        Assert.IsTrue(connection.IsUsable);
        Assert.IsTrue(connection.IsReadyForPool);

        var fatalEx = await Assert.ThrowsExactlyAsync<MsSqlException>(async () =>
        {
            await using var reader2 = await connection.ExecuteReaderAsync("SELECT 2");
            _ = await reader2.ReadAsync();
        });
        Assert.AreEqual(20, fatalEx.Severity);
        Assert.IsFalse(connection.IsUsable);
        Assert.IsFalse(connection.IsReadyForPool);

        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [TestMethod]
    public void ConnectOptionsParsePreservesLastWriterWinsAcrossMixedAliases()
    {
        var pwdMixed = MsSqlConnectOptions.Parse("PWD=first;Password=second;PWD=third");
        Assert.AreEqual("third", pwdMixed.Password);

        var passwordMixed = MsSqlConnectOptions.Parse("Password=first;PWD=second;Password=third");
        Assert.AreEqual("third", passwordMixed.Password);

        var serverMixed = MsSqlConnectOptions.Parse("Server=first;Data Source=second;Server=third");
        Assert.AreEqual("third", serverMixed.Host);
        Assert.AreEqual(1433, serverMixed.Port);

        var serverPortReset = MsSqlConnectOptions.Parse(
            "Server=first,1444;Data Source=second,1445;Address=third,1446;Server=fourth");
        Assert.AreEqual("fourth", serverPortReset.Host);
        Assert.AreEqual(1433, serverPortReset.Port);

        var explicitPortKept = MsSqlConnectOptions.Parse("Port=1444;Server=first;Data Source=second");
        Assert.AreEqual("second", explicitPortKept.Host);
        Assert.AreEqual(1444, explicitPortKept.Port);

        var allAliases = MsSqlConnectOptions.Parse(
            "Database=db1;Initial Catalog=db2;Database=db3;" +
            "UID=u1;User ID=u2;UID=u3;" +
            "App=a1;Application Name=a2;App=a3;" +
            "Encrypt=false;EncryptionMode=strict;Encrypt=optional");
        Assert.AreEqual("db3", allAliases.Database);
        Assert.AreEqual("u3", allAliases.Username);
        Assert.AreEqual("a3", allAliases.ApplicationName);
        Assert.AreEqual(MsSqlEncryptionMode.Optional, allAliases.EncryptionMode);

        var uriAliases = MsSqlConnectOptions.Parse(
            "sqlserver://localhost/app?app=a1&applicationName=a2&app=a3&encrypt=false&encryptionMode=strict&encrypt=optional");
        Assert.AreEqual("a3", uriAliases.ApplicationName);
        Assert.AreEqual(MsSqlEncryptionMode.Optional, uriAliases.EncryptionMode);
    }

    [TestMethod]
    public async Task CommandGateConcurrentAcquireReleaseNeverDeadlocksOrViolatesMutualExclusion()
    {
        MsSqlCommandGate gate = new(queueCapacity: 64, abortTransport: static () => { });
        var activeOwners = 0;
        var mutualExclusionViolations = 0;

        for (var round = 0; round < 200; round++)
        {
            using CancellationTokenSource cancelCts = new();
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var tasks = new Task[4];
            for (var i = 0; i < tasks.Length; i++)
            {
                var worker = i;
                tasks[i] = Task.Run(async () =>
                {
                    await start.Task.ConfigureAwait(false);
                    for (var step = 0; step < 25; step++)
                    {
                        var token = worker == 1 && (step & 3) == 0 ? cancelCts.Token : CancellationToken.None;
                        var acquired = false;
                        try
                        {
                            if ((worker & 1) == 0 && !token.CanBeCanceled && gate.TryAcquire())
                            {
                                acquired = true;
                            }
                            else
                            {
                                var acquireTask = gate.AcquireAsync(token);
                                if (worker == 1 && (step & 3) == 0)
                                {
                                    cancelCts.Cancel();
                                }

                                await acquireTask.ConfigureAwait(false);
                                acquired = true;
                            }

                            var owners = Interlocked.Increment(ref activeOwners);
                            if (owners != 1)
                            {
                                Interlocked.Increment(ref mutualExclusionViolations);
                            }

                            Thread.SpinWait(10);
                            Interlocked.Decrement(ref activeOwners);
                        }
                        catch (OperationCanceledException)
                        {
                        }
                        finally
                        {
                            if (acquired)
                            {
                                gate.Release();
                            }
                        }
                    }
                });
            }

            start.SetResult();
            await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }

        Assert.AreEqual(0, Volatile.Read(ref mutualExclusionViolations));
        Assert.AreEqual(0, Volatile.Read(ref activeOwners));
        Assert.IsTrue(gate.TryAcquire());
        gate.Release();
    }

    [TestMethod]
    public async Task CommandGateConcurrentCloseWithTryAcquireAndReleaseNeverHangs()
    {
        for (var round = 0; round < 100; round++)
        {
            MsSqlCommandGate gate = new(queueCapacity: 16, abortTransport: static () => { });
            var stopWorkers = 0;
            var worker1 = Task.Run(async () =>
            {
                while (Volatile.Read(ref stopWorkers) == 0)
                {
                    if (gate.TryAcquire())
                    {
                        Thread.SpinWait(5);
                        gate.Release();
                    }
                    else
                    {
                        try
                        {
                            await gate.AcquireAsync(CancellationToken.None).ConfigureAwait(false);
                            gate.Release();
                        }
                        catch (ObjectDisposedException)
                        {
                            break;
                        }
                    }
                }
            });

            var worker2 = Task.Run(() =>
            {
                while (Volatile.Read(ref stopWorkers) == 0)
                {
                    if (gate.TryAcquire())
                    {
                        Thread.SpinWait(5);
                        gate.Release();
                    }
                }
            });

            Thread.SpinWait(50);
            await gate.CloseAsync(TimeSpan.FromSeconds(5)).AsTask().WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            Volatile.Write(ref stopWorkers, 1);
            await Task.WhenAll(worker1, worker2).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            Assert.IsFalse(gate.WasAbortedOnClose);
            Assert.IsTrue(gate.IsStopped);
        }
    }

    [TestMethod]
    public async Task TryTriggerCommandAttentionAfterCommandCompletesDoesNotSendRogueAttention()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var attentionCount = 0;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await CompleteLoginAsync(stream).ConfigureAwait(false);

            TdsPacketReader reader = new(stream);
            using TdsPacketWriter writer = new(stream, 4096);
            var expectedValues = new[] { 11, 22, 99 };
            var queryIndex = 0;
            while (queryIndex < expectedValues.Length)
            {
                var message = await reader.ReadMessageAsync(CancellationToken.None).ConfigureAwait(false);
                if (message.Type == TdsMessageType.Attention)
                {
                    Interlocked.Increment(ref attentionCount);
                    ArrayBufferWriter<byte> ack = new();
                    WriteDone(ack, (ushort)TdsDoneStatus.Attention);
                    await writer.WriteMessageAsync(TdsMessageType.TabularResult, ack.WrittenMemory, CancellationToken.None).ConfigureAwait(false);
                    continue;
                }

                Assert.AreEqual(TdsMessageType.SqlBatch, message.Type);
                ArrayBufferWriter<byte> response = new();
                WriteSingleIntColumnAndRow(response, "v", expectedValues[queryIndex++]);
                WriteDone(response, 0);
                await writer.WriteMessageAsync(TdsMessageType.TabularResult, response.WrittenMemory, CancellationToken.None).ConfigureAwait(false);
            }
        });

        await using var connection = await MsSqlClient.ConnectAsync(CreateTestOptions(port)).ConfigureAwait(false);

        // Command 1: complete reader normally, then simulate a late ReadSlowWithCancelAsync callback.
        long staleCommandId;
        await using (var reader1 = await connection.ExecuteReaderAsync("SELECT 11", default, CancellationToken.None).ConfigureAwait(false))
        {
            staleCommandId = connection.CurrentCommandId;
            Assert.IsTrue(await reader1.ReadAsync(CancellationToken.None).ConfigureAwait(false));
            Assert.AreEqual(11, reader1.GetInt32(0));
            Assert.IsFalse(await reader1.ReadAsync(CancellationToken.None).ConfigureAwait(false));
        }

        // Connection is now idle: stale callback must NOT activate an AttentionState or send TDS ATTENTION.
        Assert.IsNull(connection.TryTriggerCommandAttention(staleCommandId, CancellationToken.None));
        Assert.IsTrue(connection.IsReadyForPool);

        // Command 2: stale callback from Command 1 must NOT cancel Command 2.
        await using (var reader2 = await connection.ExecuteReaderAsync("SELECT 22", default, CancellationToken.None).ConfigureAwait(false))
        {
            Assert.AreNotEqual(staleCommandId, connection.CurrentCommandId);
            Assert.IsNull(connection.TryTriggerCommandAttention(staleCommandId, CancellationToken.None));
            Assert.IsTrue(await reader2.ReadAsync(CancellationToken.None).ConfigureAwait(false));
            Assert.AreEqual(22, reader2.GetInt32(0));
            Assert.IsFalse(await reader2.ReadAsync(CancellationToken.None).ConfigureAwait(false));
        }

        // Sentinel query must observe exact response 99 with zero unsolicited ATTENTION packets.
        var sentinel = await connection.QueryAsync("SELECT 99", CancellationToken.None).ConfigureAwait(false);
        Assert.AreEqual(1, sentinel.Count);
        Assert.AreEqual(99, sentinel[0].GetInt32(0));
        Assert.IsTrue(connection.IsReadyForPool);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.AreEqual(0, Volatile.Read(ref attentionCount));
    }

    [TestMethod]
    public async Task ReaderCompletionRacingCancellationNeverDesynchronizesSubsequentQuery()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await CompleteLoginAsync(stream).ConfigureAwait(false);

            TdsPacketReader reader = new(stream);
            using TdsPacketWriter writer = new(stream, 4096);
            try
            {
                while (true)
                {
                    var message = await reader.ReadMessageAsync(CancellationToken.None).ConfigureAwait(false);
                    if (message.Type == TdsMessageType.Attention)
                    {
                        ArrayBufferWriter<byte> ack = new();
                        WriteDone(ack, (ushort)TdsDoneStatus.Attention);
                        await writer.WriteMessageAsync(TdsMessageType.TabularResult, ack.WrittenMemory, CancellationToken.None).ConfigureAwait(false);
                        continue;
                    }

                    Assert.AreEqual(TdsMessageType.SqlBatch, message.Type);
                    var sql = System.Text.Encoding.Unicode.GetString(message.Payload.Span[22..]);
                    var value = int.Parse(sql["SELECT ".Length..], System.Globalization.CultureInfo.InvariantCulture);
                    ArrayBufferWriter<byte> response = new();
                    WriteSingleIntColumnAndRow(response, "v", value);
                    WriteDone(response, 0);
                    await writer.WriteMessageAsync(TdsMessageType.TabularResult, response.WrittenMemory, CancellationToken.None).ConfigureAwait(false);
                }
            }
            catch (EndOfStreamException)
            {
            }
        });

        await using (var connection = await MsSqlClient.ConnectAsync(CreateTestOptions(port)).ConfigureAwait(false))
        {
            for (var round = 1; round <= 100; round++)
            {
                using CancellationTokenSource cts = new();
                var cancelTask = Task.Run(() =>
                {
                    Thread.SpinWait((round & 7) * 20);
                    cts.Cancel();
                });

                try
                {
                    await using var reader = await connection.ExecuteReaderAsync(
                        $"SELECT {round}",
                        default,
                        cts.Token).ConfigureAwait(false);
                    while (await reader.ReadAsync(cts.Token).ConfigureAwait(false))
                    {
                        _ = reader.GetInt32(0);
                    }
                }
                catch (OperationCanceledException)
                {
                }

                await cancelTask.ConfigureAwait(false);
                Assert.IsTrue(connection.IsReadyForPool, $"Connection should remain reusable after round {round}.");

                var sentinelValue = 10_000 + round;
                var sentinel = await connection.QueryAsync($"SELECT {sentinelValue}", CancellationToken.None).ConfigureAwait(false);
                Assert.AreEqual(1, sentinel.Count, $"Sentinel query returned empty result after round {round} (possible unread DONE(ATTN) desync).");
                Assert.AreEqual(sentinelValue, sentinel[0].GetInt32(0));
            }
        }

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    private static MsSqlConnectOptions CreateTestOptions(int port) =>
        new()
        {
            Host = IPAddress.Loopback.ToString(),
            Port = port,
            Username = "sa",
            Password = "secret",
            Database = "master",
            EncryptionMode = MsSqlEncryptionMode.Disable,
        };

    private static ReadOnlyMemory<byte> EncodeSingleColumnRow(ReadOnlySpan<byte> value)
    {
        TdsRowBuffer buffer = new();
        buffer.BeginRow(1);
        buffer.WriteRowValue(value);
        return buffer.WrittenMemory.ToArray();
    }

    private static byte[] CreateTdsPacket(byte type, bool endOfMessage, ReadOnlySpan<byte> payload)
    {
        var packet = new byte[8 + payload.Length];
        packet[0] = type;
        packet[1] = endOfMessage ? (byte)0x01 : (byte)0x00;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), checked((ushort)packet.Length));
        packet[6] = 1;
        payload.CopyTo(packet.AsSpan(8));
        return packet;
    }

    private static async Task CompleteLoginAsync(NetworkStream stream)
    {
        TdsPacketReader reader = new(stream);
        var preLogin = await reader.ReadMessageAsync(CancellationToken.None);
        Assert.AreEqual(TdsMessageType.PreLogin, preLogin.Type);
        using (TdsPacketWriter writer = new(stream, 4096))
        {
            await writer.WriteMessageAsync(
                TdsMessageType.TabularResult,
                TdsPreLogin.Encode(TdsEncryptionLevel.NotSupported),
                CancellationToken.None);
        }

        var login = await reader.ReadMessageAsync(CancellationToken.None);
        Assert.AreEqual(TdsMessageType.Login7, login.Type);

        ArrayBufferWriter<byte> body = new();
        body.WriteByte(1);
        body.Write("\x04\x00\x00\x74"u8);
        body.WriteBVarChar("SQL Server");
        body.WriteByte(16);
        body.WriteByte(0);
        body.WriteUInt16BigEndian(1000);

        ArrayBufferWriter<byte> response = new();
        response.WriteByte(TdsTokenType.LoginAck);
        response.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
        response.Write(body.WrittenSpan);
        WriteDone(response, 0);

        using TdsPacketWriter loginWriter = new(stream, 4096);
        await loginWriter.WriteMessageAsync(
            TdsMessageType.TabularResult,
            response.WrittenMemory,
            CancellationToken.None);
    }

    private static void WriteSingleIntColumnAndRow(ArrayBufferWriter<byte> response, string name, int value)
    {
        response.WriteByte(TdsTokenType.ColumnMetadata);
        response.WriteUInt16LittleEndian(1);
        response.WriteUInt32LittleEndian(0);
        response.WriteUInt16LittleEndian(0);
        response.WriteByte(TdsDataType.Int4);
        response.WriteBVarChar(name);
        response.WriteByte(TdsTokenType.Row);
        response.WriteInt32LittleEndian(value);
    }

    private static byte[] BuildPreparedIntResult(int value, int preparedHandle)
    {
        ArrayBufferWriter<byte> response = new();
        WriteSingleIntColumnAndRow(response, "value", value);
        WriteDone(response, (ushort)TdsDoneStatus.More);
        response.WriteByte(TdsTokenType.ReturnStatus);
        response.WriteInt32LittleEndian(0);
        response.WriteByte(TdsTokenType.ReturnValue);
        response.WriteUInt16LittleEndian(1);
        response.WriteBVarChar(string.Empty);
        response.WriteByte(1);
        response.WriteUInt32LittleEndian(0);
        response.WriteUInt16LittleEndian(0);
        response.WriteByte(TdsDataType.IntN);
        response.WriteByte(sizeof(int));
        response.WriteByte(sizeof(int));
        response.WriteInt32LittleEndian(preparedHandle);
        response.WriteByte(TdsTokenType.DoneProc);
        response.WriteUInt16LittleEndian(0);
        response.WriteUInt16LittleEndian(0);
        response.WriteInt64LittleEndian(0);
        return response.WrittenMemory.ToArray();
    }

    private static void WriteDone(ArrayBufferWriter<byte> response, ushort status, ushort currentCommand = 0, long rowCount = 0)
    {
        response.WriteByte(TdsTokenType.Done);
        response.WriteUInt16LittleEndian(status);
        response.WriteUInt16LittleEndian(currentCommand);
        response.WriteInt64LittleEndian(rowCount);
    }

    private static void WriteError(ArrayBufferWriter<byte> response, int number, byte severity, string message)
    {
        ArrayBufferWriter<byte> body = new();
        body.WriteInt32LittleEndian(number);
        body.WriteByte(1);
        body.WriteByte(severity);
        body.WriteUInt16LittleEndian(checked((ushort)message.Length));
        body.WriteUtf16(message);
        body.WriteBVarChar("server");
        body.WriteBVarChar(string.Empty);
        body.WriteInt32LittleEndian(1);

        response.WriteByte(TdsTokenType.Error);
        response.WriteUInt16LittleEndian(checked((ushort)body.WrittenCount));
        response.Write(body.WrittenSpan);
    }
}
