using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Text;
using Apex.PgClient.Internal;
using Apex.SqlClient;

namespace Apex.PgClient.Tests;

[TestClass]
public sealed class PgFuzzRegressionTests
{
    // Fix 1: PgPayloadReader translates DecoderFallbackException to InvalidDataException,
    // which PgConnection.IsFatalConnectionError treats as fatal so pooled connections are never poisoned.
    [TestMethod]
    public void PayloadReaderTranslatesInvalidUtf8ToFatalInvalidDataException()
    {
        var cstringError = Assert.ThrowsExactly<InvalidDataException>(() =>
        {
            PgPayloadReader reader = new([0xFF, 0xFE, 0x00]);
            _ = reader.ReadCString();
        });
        Assert.IsInstanceOfType<DecoderFallbackException>(cstringError.InnerException);
        Assert.IsTrue(PgConnection.IsFatalConnectionError(cstringError));

        var stringError = Assert.ThrowsExactly<InvalidDataException>(() =>
        {
            PgPayloadReader reader = new([0xC0, 0xAF]);
            _ = reader.ReadString(2);
        });
        Assert.IsInstanceOfType<DecoderFallbackException>(stringError.InnerException);
        Assert.IsTrue(PgConnection.IsFatalConnectionError(stringError));
    }

    [TestMethod]
    public async Task ConnectionTreatsInvalidUtf8ServerFrameAsFatalInvalidDataException()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await ReadStartupMessageAsync(stream);
            await WritePgMessageAsync(stream, (byte)'R', [0, 0, 0, 0]);
            // ParameterStatus with invalid UTF-8 bytes in value
            await WritePgMessageAsync(stream, (byte)'S', [.. Encoding.ASCII.GetBytes("application_name\0"), 0xFF, 0xFE, 0x00]);
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            await clientDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        });

        try
        {
            var exception = await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
                PgClient.ConnectAsync(CreateLoopbackOptions(port)).AsTask());
            Assert.IsTrue(PgConnection.IsFatalConnectionError(exception));
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask;
    }

    // Fix 2: Empty, whitespace-only, or hyphen-only server_version in ParameterStatus must not throw IndexOutOfRangeException.
    [TestMethod]
    [DataRow("")]
    [DataRow("   ")]
    [DataRow("---")]
    [DataRow(" - - ")]
    public async Task ConnectionHandlesMalformedServerVersionParameterStatus(string serverVersion)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await ReadStartupMessageAsync(stream);
            await WritePgMessageAsync(stream, (byte)'R', [0, 0, 0, 0]);
            await WritePgMessageAsync(
                stream,
                (byte)'S',
                Encoding.UTF8.GetBytes($"server_version\0{serverVersion}\0"));
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            await clientDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        });

        try
        {
            await using var connection = await PgClient.ConnectAsync(CreateLoopbackOptions(port));
            Assert.AreEqual(0, connection.DatabaseMetadata.MajorVersion);
            Assert.AreEqual(0, connection.DatabaseMetadata.MinorVersion);
            Assert.AreEqual(serverVersion, connection.DatabaseMetadata.FullVersion);
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask;
    }

    // Fix 3: Negative and oversized RowDescription column counts fail fast with InvalidDataException
    // before array allocation in both buffered and streaming query paths.
    [TestMethod]
    [DataRow((short)-1)]
    [DataRow(short.MinValue)]
    [DataRow((short)1)]
    [DataRow(short.MaxValue)]
    public async Task ConnectionRejectsInvalidRowDescriptionColumnCountWithoutAllocationOrOverflow(short columnCount)
    {
        var rowDescPayload = Int16(columnCount);

        // Buffered query path (ParseColumnsArray)
        await AssertInvalidRowDescriptionAsync(rowDescPayload, streaming: false);

        // Streaming query path (ReadCommandResultAsync)
        await AssertInvalidRowDescriptionAsync(rowDescPayload, streaming: true);
    }

    // Fix 4: PgNumeric.Parse, PgNumeric.Create, PgNumeric.ToDecimal, and PgTextCodec empty numeric handling.
    [TestMethod]
    [DataRow("1e10000000")]
    [DataRow("1e-500000000")]
    [DataRow("1e9999999999")]
    [DataRow("1e-2147483648")]
    [DataRow("99.e9999999")]
    [DataRow("0e10000000")]
    [DataRow("1e131073")]
    [DataRow("1e-16384")]
    public void PgNumericParseRejectsExcessiveExponentOrScaleFast(string text)
    {
        var stopwatch = Stopwatch.StartNew();
        Assert.ThrowsExactly<FormatException>(() => PgNumeric.Parse(text));
        stopwatch.Stop();
        Assert.IsLessThan(1000L, stopwatch.ElapsedMilliseconds);
    }

    [TestMethod]
    public void PgNumericBoundsAndEmptyTextCodecContract()
    {
        // Public PgNumeric.Parse("") retains its ArgumentException contract.
        Assert.ThrowsExactly<ArgumentException>(() => PgNumeric.Parse(string.Empty));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => PgNumeric.Create(BigInteger.One, 16_384));

        // Zero with max allowed positive exponent skips BigInteger.Pow.
        var zero = PgNumeric.Parse("0e131072");
        Assert.AreEqual(BigInteger.Zero, zero.UnscaledValue);
        Assert.AreEqual(0, zero.Scale);

        // ToDecimal fast-rejects large BigInteger without formatting it.
        var huge = PgNumeric.Create(BigInteger.Pow(10, 5000), 0);
        Assert.ThrowsExactly<OverflowException>(() => huge.ToDecimal());

        // Wire text NUMERIC and NUMERIC[] reject empty/whitespace cells with FormatException.
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(1700, Array.Empty<byte>()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(1700, "   "u8.ToArray()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeNumeric(ReadOnlySpan<byte>.Empty));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(1231, "{\"\"}"u8.ToArray()));
    }

    // Fix 5: Binary NUMERIC and DECIMAL validation and fast overflow rejection.
    [TestMethod]
    public void BinaryNumericRejectsMalformedHeadersAndFastRejectsHugeDecimalOverflow()
    {
        // Exact fuzz reproducers: negative digitCount (Int16.MinValue and -1)
        byte[] negMinDigits = [0x80, 0x00, 0x7F, 0xFF, 0x00, 0x00, 0x00, 0x00];
        byte[] negOneDigits = [0xFF, 0xFF, 0x7F, 0xFF, 0x00, 0x00, 0x00, 0x00];
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeNumeric(negMinDigits));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDecimal(negMinDigits));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeNumeric(negOneDigits));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDecimal(negOneDigits));

        // Unknown sign
        byte[] badSign = [.. Int16(0), .. Int16(0), .. UInt16(0x1234), .. UInt16(0)];
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeNumeric(badSign));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDecimal(badSign));

        // Display scale > 16383
        byte[] hugeScale = [.. Int16(0), .. Int16(0), .. UInt16(0), .. UInt16(16_384)];
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeNumeric(hugeScale));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDecimal(hugeScale));

        // Trailing bytes beyond (4 + digitCount) * 2
        byte[] trailingBytes = [.. Int16(1), .. Int16(0), .. UInt16(0), .. UInt16(0), .. Int16(1), 0x00, 0x00];
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeNumeric(trailingBytes));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDecimal(trailingBytes));

        // Zero coefficient with extreme weights skips BigInteger.Pow
        byte[] zeroMaxWeight = [.. Int16(0), .. Int16(short.MaxValue), .. UInt16(0), .. UInt16(2)];
        Assert.AreEqual("0.00", PgBinaryCodec.DecodeNumeric(zeroMaxWeight).ToString());
        Assert.AreEqual(0.00m, PgBinaryCodec.DecodeDecimal(zeroMaxWeight));

        // Extreme negative weight truncation skips BigInteger.Pow
        byte[] tinyTruncated = [.. Int16(1), .. Int16(short.MinValue), .. UInt16(0), .. UInt16(0), .. Int16(1)];
        Assert.AreEqual("0", PgBinaryCodec.DecodeNumeric(tinyTruncated).ToString());
        Assert.AreEqual(0m, PgBinaryCodec.DecodeDecimal(tinyTruncated));

        // Exact fuzz reproducers: max-weight decimal overflow must fail fast without BigInteger.Pow/ToString CPU burn.
        byte[] maxWeightPayload = [0x00, 0x01, 0x7F, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
        byte[] largeWeightPayload = [0x00, 0x03, 0x40, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x09, 0xB3, 0x1A, 0x2C];
        var stopwatch = Stopwatch.StartNew();
        Assert.ThrowsExactly<OverflowException>(() => PgBinaryCodec.DecodeDecimal(maxWeightPayload));
        Assert.ThrowsExactly<OverflowException>(() => PgBinaryCodec.DecodeDecimal(largeWeightPayload));
        stopwatch.Stop();
        Assert.IsLessThan(500L, stopwatch.ElapsedMilliseconds);
    }

    // Fix 6: Binary temporal decoders reject out-of-range wire values with InvalidDataException
    // while keeping the existing OverflowException contract on Int64 ticks multiplication overflow.
    [TestMethod]
    public void BinaryTemporalDecodersThrowInvalidDataExceptionForOutOfRangeValues()
    {
        // DATE (OID 1082): outside DateOnly range (0001-01-01 .. 9999-12-31)
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDateOnly(Int32(-730_120)));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDateOnly(Int32(2_921_940)));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDateOnly(Int32(int.MaxValue - 1)));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDateOnly(Int32(int.MinValue + 1)));
        Assert.AreEqual(DateOnly.MinValue, PgBinaryCodec.DecodeDateOnly(Int32(int.MinValue)));
        Assert.AreEqual(DateOnly.MaxValue, PgBinaryCodec.DecodeDateOnly(Int32(int.MaxValue)));

        // TIME (OID 1083): negative or >= 24h
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeTimeOnly(Int64(-1)));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeTimeOnly(Int64(86_400_000_000L)));
        Assert.ThrowsExactly<OverflowException>(() => PgBinaryCodec.DecodeTimeOnly(Int64(1_844_674_407_370_955_162L)));

        // TIMESTAMP (OID 1114) & TIMESTAMPTZ (OID 1184): outside DateTime/DateTimeOffset range
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDateTime(Int64(-63_082_281_600_000_001L)));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDateTime(Int64(252_455_616_000_000_000L)));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDateTimeOffset(Int64(-63_082_281_600_000_001L)));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeDateTimeOffset(Int64(252_455_616_000_000_000L)));

        // TIMETZ (OID 1266): out-of-range time ticks or timezone offset (including Int32.MinValue)
        Assert.ThrowsExactly<InvalidDataException>(() =>
            PgBinaryCodec.DecodeTimeWithTimeZone([.. Int64(-1), .. Int32(0)]));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            PgBinaryCodec.DecodeTimeWithTimeZone([.. Int64(86_400_000_000L), .. Int32(0)]));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            PgBinaryCodec.DecodeTimeWithTimeZone([.. Int64(0), .. Int32(int.MinValue)]));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            PgBinaryCodec.DecodeTimeWithTimeZone([.. Int64(0), .. Int32(86_401)]));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            PgBinaryCodec.DecodeTimeWithTimeZone([.. Int64(0), .. Int32(-86_401)]));
    }

    // Fix 7: Binary INTERVAL folds large Int64 microseconds (> Int32.MaxValue hours) into Days,
    // and throws InvalidDataException if total days still overflows Int32.
    [TestMethod]
    public void BinaryIntervalFoldsLargeMicrosecondsAndRejectsDayOverflow()
    {
        var minInterval = PgBinaryCodec.DecodeInterval([.. Int64(long.MinValue), .. Int32(0), .. Int32(0)]);
        Assert.AreEqual(-106_751_991, minInterval.Days);
        Assert.AreEqual(-4, minInterval.Hours);
        Assert.AreEqual(0, minInterval.Minutes);
        Assert.AreEqual(-54, minInterval.Seconds);
        Assert.AreEqual(-775_808, minInterval.Microseconds);

        var maxInterval = PgBinaryCodec.DecodeInterval([.. Int64(long.MaxValue), .. Int32(0), .. Int32(0)]);
        Assert.AreEqual(106_751_991, maxInterval.Days);
        Assert.AreEqual(4, maxInterval.Hours);
        Assert.AreEqual(0, maxInterval.Minutes);
        Assert.AreEqual(54, maxInterval.Seconds);
        Assert.AreEqual(775_807, maxInterval.Microseconds);

        Assert.ThrowsExactly<InvalidDataException>(() =>
            PgBinaryCodec.DecodeInterval([.. Int64(long.MaxValue), .. Int32(int.MaxValue), .. Int32(0)]));
        Assert.ThrowsExactly<InvalidDataException>(() =>
            PgBinaryCodec.DecodeInterval([.. Int64(long.MinValue), .. Int32(int.MinValue), .. Int32(0)]));
    }

    // Fix 8: Binary and text INET/CIDR decoders validate address family, length, and prefix bounds.
    [TestMethod]
    public void NetworkDecodersValidateFamilyLengthAndPrefixRange()
    {
        // Binary: invalid family, wrong address length, trailing bytes, out-of-range prefix
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeInet([0, 24, 0, 4, 10, 0, 0, 1]));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeInet([2, 24, 0, 5, 10, 0, 0, 1, 2]));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeInet([2, 24, 0, 4, 10, 0, 0, 1, 99]));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeInet([2, 33, 0, 4, 10, 0, 0, 1]));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeCidr([3, 129, 1, 16, .. new byte[16]]));
        Assert.ThrowsExactly<InvalidDataException>(() => PgBinaryCodec.DecodeCidr([3, 64, 1, 4, 10, 0, 0, 1]));

        // Valid binary IPv4 and IPv6 still decode cleanly
        var v4 = PgBinaryCodec.DecodeInet([2, 24, 0, 4, 192, 0, 2, 1]);
        Assert.AreEqual(IPAddress.Parse("192.0.2.1"), v4.Address);
        Assert.AreEqual(24, v4.PrefixLength);

        // Text: prefix overflow, negative prefix, out-of-range prefix, invalid IP
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeInet("10.0.0.1/99999999999"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeInet("10.0.0.1/-1"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeInet("10.0.0.1/33"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeCidr("2001:db8::/129"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeInet("not-an-ip/24"u8));
    }

    // Fix 9: HTTP CONNECT proxy response decoding handles non-UTF-8 Latin-1 bytes without DecoderFallbackException.
    [TestMethod]
    public async Task HttpConnectProxyDecodesNonUtf8ResponseWithLatin1()
    {
        // Case 1: HTTP 407 with non-UTF-8 bytes in reason phrase throws IOException (not DecoderFallbackException)
        await AssertHttpProxyResponseAsync(
            [.. Encoding.ASCII.GetBytes("HTTP/1.1 407 Auth "), 0xFF, 0xFE, .. Encoding.ASCII.GetBytes("\r\n\r\n")],
            expectSuccess: false);

        // Case 2: HTTP 200 with non-UTF-8 Latin-1 header succeeds cleanly
        await AssertHttpProxyResponseAsync(
            [.. Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nX-Note: caf"), 0xE9, .. Encoding.ASCII.GetBytes("\r\n\r\n")],
            expectSuccess: true);
    }

    // Fix 10: PgTextCodec and Utf8StringCache translate DecoderFallbackException to InvalidDataException.
    [TestMethod]
    public void TextCodecAndUtf8StringCacheTranslateInvalidUtf8ToInvalidDataException()
    {
        byte[] badUtf8 = [0xFF, 0xFE];
        byte[] badUtf8Array = [(byte)'{', 0xFF, (byte)'}'];
        Assert.ThrowsExactly<InvalidDataException>(() => PgTextCodec.Decode(25, badUtf8));
        Assert.ThrowsExactly<InvalidDataException>(() => PgTextCodec.DecodeString(badUtf8));
        Assert.ThrowsExactly<InvalidDataException>(() => PgTextCodec.DecodeArray<string?>(1009, badUtf8Array));

        Utf8StringCache cache = new(capacity: 16, maximumByteLength: 4);
        Assert.ThrowsExactly<InvalidDataException>(() => cache.GetString(badUtf8));
        Assert.ThrowsExactly<InvalidDataException>(() => cache.GetString([0x41, 0x42, 0x43, 0x44, 0xFF, 0xFE]));
    }

    // Fix 11: PgTextCodec scalar, array, money, timetz, and interval parsers throw FormatException
    // instead of OverflowException or ArgumentOutOfRangeException on malformed text.
    [TestMethod]
    public void TextCodecParsersThrowFormatExceptionOnOverflowOrOutOfRange()
    {
        // Scalar & array integer overflow
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(21, "99999"u8.ToArray()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(23, "99999999999"u8.ToArray()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(20, "99999999999999999999"u8.ToArray()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(1005, "{99999}"u8.ToArray()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(1007, "{99999999999}"u8.ToArray()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(1016, "{99999999999999999999}"u8.ToArray()));

        // Money overflow and >2 fractional digits
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(790, "$99999999999999999999999999999999"u8.ToArray()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(790, "$12.345"u8.ToArray()));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.Decode(791, "{$12.345}"u8.ToArray()));
        Assert.AreEqual(new PgMoney(-12.34m), PgTextCodec.DecodeMoney("-$12.34"u8));

        // TimeWithTimeZone offset overflow, out-of-range, extra segments, signed sub-parts
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeTimeWithTimeZone("12:00:00+99999999999:00"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeTimeWithTimeZone("12:00:00+25:00"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeTimeWithTimeZone("12:00:00+12:60"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeTimeWithTimeZone("12:00:00+12:00:60"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeTimeWithTimeZone("12:00:00+01:02:03:04"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeTimeWithTimeZone("12:00:00+-01:00"u8));

        // ISO-8601 interval component overflow and negated Int32.MinValue
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeInterval("P99999999999Y"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeInterval("-P-2147483648Y"u8));
    }

    // Fix 12: PgWireReader grows buffers progressively for >1 MB frames instead of pre-allocating
    // the full declared length upfront from an unauthenticated/truncated 5-byte frame header.
    [TestMethod]
    public async Task WireReaderDoesNotPreAllocateHugeBufferFromTruncatedHeader()
    {
        // Frame claims max 64 MB message (including 4-byte length field) but stream hits EOF immediately after the 5-byte header.
        var headerOnly = new byte[5];
        headerOnly[0] = (byte)'D';
        BinaryPrimitives.WriteInt32BigEndian(headerOnly.AsSpan(1), 64 * 1024 * 1024);

        using (MemoryStream stream = new(headerOnly))
        {
            PgWireReader reader = new(stream);
            await Assert.ThrowsExactlyAsync<EndOfStreamException>(() =>
                reader.ReadAsync(CancellationToken.None).AsTask());
            Assert.IsLessThanOrEqualTo(65_536, reader.BufferLength);
            await reader.CompleteAsync();
        }

        // Frame claims 64 MB message, delivers 100 KB, then hits EOF: buffer grows only to fit ~100 KB.
        var partial = new byte[5 + (100 * 1024)];
        partial[0] = (byte)'D';
        BinaryPrimitives.WriteInt32BigEndian(partial.AsSpan(1), 64 * 1024 * 1024);
        using (MemoryStream stream = new(partial))
        {
            PgWireReader reader = new(stream);
            await Assert.ThrowsExactlyAsync<EndOfStreamException>(() =>
                reader.ReadAsync(CancellationToken.None).AsTask());
            Assert.IsLessThanOrEqualTo(262_144, reader.BufferLength);
            await reader.CompleteAsync();
        }
    }

    // Fix 13: PgConnection.IsFatalConnectionError unwraps PgBatchException so FATAL errors
    // inside ExecuteBatchAsync mark the connection unusable and never poison PgPool.
    [TestMethod]
    public void IsFatalConnectionErrorUnwrapsPgBatchException()
    {
        PgException fatalSeverity = new(new Dictionary<char, string>
        {
            ['S'] = "FATAL",
            ['V'] = "FATAL",
            ['C'] = "57P01",
            ['M'] = "terminating connection due to administrator command",
        });
        PgException panicSeverity = new(new Dictionary<char, string>
        {
            ['S'] = "PANIC",
            ['V'] = "PANIC",
            ['C'] = "XX000",
            ['M'] = "server panic",
        });
        PgException connectionFailureState = new(new Dictionary<char, string>
        {
            ['S'] = "ERROR",
            ['V'] = "ERROR",
            ['C'] = "08006",
            ['M'] = "connection failure",
        });
        PgException recoverableError = new(new Dictionary<char, string>
        {
            ['S'] = "ERROR",
            ['V'] = "ERROR",
            ['C'] = "22012",
            ['M'] = "division by zero",
        });

        Assert.IsTrue(PgConnection.IsFatalConnectionError(new PgBatchException(0, fatalSeverity)));
        Assert.IsTrue(PgConnection.IsFatalConnectionError(new PgBatchException(1, panicSeverity)));
        Assert.IsTrue(PgConnection.IsFatalConnectionError(new PgBatchException(0, connectionFailureState)));
        Assert.IsFalse(PgConnection.IsFatalConnectionError(new PgBatchException(0, recoverableError)));
    }

    [TestMethod]
    public async Task FatalErrorInsideExecuteBatchMarksConnectionUnusableAndNotReadyForPool()
    {
        await AssertBatchErrorPoolReadinessAsync(
            severity: "FATAL",
            sqlState: "57P01",
            message: "terminating connection due to administrator command",
            expectReusable: false);

        await AssertBatchErrorPoolReadinessAsync(
            severity: "ERROR",
            sqlState: "22012",
            message: "division by zero",
            expectReusable: true);
    }

    // Fix 14: PgTextCodec.DecodeDecimal uses decimal.TryParse (Banker's rounding) to match
    // PgBinaryCodec.DecodeDecimal and PgNumeric.ToDecimal().
    [TestMethod]
    public void TextDecimalDecoderMatchesBinaryAndPgNumericBankersRounding()
    {
        const string fuzzReproducer = "-712555355535076800000003.000005";
        var expected = -712555355535076800000003.00000m;
        var textDecoded = PgTextCodec.DecodeDecimal(Encoding.UTF8.GetBytes(fuzzReproducer));
        var numericDecoded = PgNumeric.Parse(fuzzReproducer).ToDecimal();
        byte[] binaryPayload =
        [
            .. Int16(8),      // ndigits
            .. Int16(5),      // weight (10000^5 = 10^20)
            .. UInt16(0x4000), // negative sign
            .. UInt16(6),     // display scale
            .. Int16(7125),
            .. Int16(5535),
            .. Int16(5535),
            .. Int16(768),
            .. Int16(0),
            .. Int16(3),
            .. Int16(0),
            .. Int16(500),
        ];
        var binaryDecoded = PgBinaryCodec.DecodeDecimal(binaryPayload);

        Assert.AreEqual(expected, textDecoded);
        Assert.AreEqual(expected, numericDecoded);
        Assert.AreEqual(expected, binaryDecoded);
        Assert.AreEqual(5, textDecoded.Scale);
        Assert.AreEqual(binaryDecoded.Scale, textDecoded.Scale);

        // Positive half-to-even rounds down to even last digit; odd half-to-even rounds away from zero.
        Assert.AreEqual(
            712555355535076800000003.00000m,
            PgTextCodec.DecodeDecimal("712555355535076800000003.000005"u8));
        Assert.AreEqual(
            -712555355535076800000003.00002m,
            PgTextCodec.DecodeDecimal("-712555355535076800000003.000015"u8));

        // Preserves scale and scientific notation, and rejects leading/trailing whitespace and non-finite inputs.
        var negZero = PgTextCodec.DecodeDecimal("-0.000"u8);
        Assert.AreEqual(0m, negZero);
        Assert.AreEqual(3, negZero.Scale);
        Assert.AreEqual(150m, PgTextCodec.DecodeDecimal("1.5e2"u8));
        Assert.AreEqual(
            decimal.Parse(fuzzReproducer, NumberStyles.Float, CultureInfo.InvariantCulture),
            textDecoded);

        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeDecimal(" 1.5"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeDecimal("1.5 "u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeDecimal(ReadOnlySpan<byte>.Empty));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeDecimal("NaN"u8));
        Assert.ThrowsExactly<FormatException>(() => PgTextCodec.DecodeDecimal("Infinity"u8));
        Assert.ThrowsExactly<FormatException>(() =>
            PgTextCodec.DecodeDecimal("9999999999999999999999999999999999"u8));
    }

    // Fix 15: PgTextCodec supports both 6-byte macaddr and 8-byte macaddr8 text formats.
    [TestMethod]
    public void TextPhysicalAddressDecoderSupportsMacaddrAndMacaddr8Formats()
    {
        PhysicalAddress mac6 = new([0x08, 0x00, 0x2b, 0x01, 0x02, 0x03]);
        PhysicalAddress mac8 = new([0x08, 0x00, 0x2b, 0xff, 0xfe, 0x01, 0x02, 0x03]);

        // FormatParameter <-> DecodePhysicalAddress round-trip for both 6-byte and 8-byte addresses.
        var formatted6 = PgTextCodec.FormatParameter(SqlValue.From(mac6));
        var formatted8 = PgTextCodec.FormatParameter(SqlValue.From(mac8));
        Assert.AreEqual("08:00:2b:01:02:03", formatted6);
        Assert.AreEqual("08:00:2b:ff:fe:01:02:03", formatted8);
        Assert.AreEqual(mac6, PgTextCodec.DecodePhysicalAddress(Encoding.UTF8.GetBytes(formatted6)));
        Assert.AreEqual(mac8, PgTextCodec.DecodePhysicalAddress(Encoding.UTF8.GetBytes(formatted8)));

        foreach (var variant6 in new[]
        {
            "08:00:2b:01:02:03",
            "08-00-2B-01-02-03",
            "0800.2b01.0203",
            "0800:2b01:0203",
            "0800-2b01-0203",
            "08002b:010203",
            "08002b-010203",
            "08002b010203",
        })
        {
            var utf8 = Encoding.UTF8.GetBytes(variant6);
            Assert.AreEqual(mac6, PgTextCodec.DecodePhysicalAddress(utf8), variant6);
            Assert.AreEqual(mac6, PgTextCodec.Decode(829, utf8), variant6);
        }

        foreach (var variant8 in new[]
        {
            "08:00:2b:ff:fe:01:02:03",
            "08-00-2B-FF-FE-01-02-03",
            "0800.2bff.fe01.0203",
            "0800:2bff:fe01:0203",
            "0800-2bff-fe01-0203",
            "08002bff:fe010203",
            "08002bff-fe010203",
            "08002bfffe010203",
        })
        {
            var utf8 = Encoding.UTF8.GetBytes(variant8);
            Assert.AreEqual(mac8, PgTextCodec.DecodePhysicalAddress(utf8), variant8);
            Assert.AreEqual(mac8, PgTextCodec.Decode(774, utf8), variant8);
        }

        // Array decoding for macaddr8[] (OID 775) and macaddr[] (OID 1040).
        var decodedMac8Array = PgTextCodec.DecodeArray<PhysicalAddress?>(
            775,
            "{08:00:2b:ff:fe:01:02:03,NULL,0800.2bff.fe01.0203}"u8.ToArray());
        Assert.HasCount(3, decodedMac8Array);
        Assert.AreEqual(mac8, decodedMac8Array[0]);
        Assert.IsNull(decodedMac8Array[1]);
        Assert.AreEqual(mac8, decodedMac8Array[2]);

        var decodedMac6Array = PgTextCodec.DecodeArray<PhysicalAddress?>(
            1040,
            "{08:00:2b:01:02:03,08002b010203}"u8.ToArray());
        Assert.HasCount(2, decodedMac6Array);
        Assert.AreEqual(mac6, decodedMac6Array[0]);
        Assert.AreEqual(mac6, decodedMac6Array[1]);

        foreach (var malformed in new[]
        {
            string.Empty,
            "08:00-2b:01:02:03",
            "08:00:2b:01:02",
            "08:00:2b:01:02:03:04",
            "08:00:2b:01:02:03:04:05:06",
            "08:00:2g:01:02:03",
            " 08:00:2b:01:02:03",
            "08:00:2b:01:02:03 ",
            ":08:00:2b:01:02:03",
            "08:00:2b:01:02:03:",
            "0800.2b01-0203",
        })
        {
            Assert.ThrowsExactly<FormatException>(
                () => PgTextCodec.DecodePhysicalAddress(Encoding.UTF8.GetBytes(malformed)),
                malformed);
        }
    }

    // Fix 16: Mixed-alias keys in libpq keyword and URI connection strings preserve last-writer-wins order.
    [TestMethod]
    public void ConnectionStringParserPreservesLastWriterWinsAcrossMixedAliases()
    {
        var libpqUserFirst = PgConnectOptions.Parse(
            "host=db user=a username=b user=c dbname=x database=y dbname=z " +
            "channel_binding=disable channelbinding=require channel_binding=prefer");
        Assert.AreEqual("c", libpqUserFirst.Username);
        Assert.AreEqual("z", libpqUserFirst.Database);
        Assert.AreEqual(PgChannelBinding.Prefer, libpqUserFirst.ChannelBinding);

        var libpqAliasFirst = PgConnectOptions.Parse(
            "host=db username=a user=b username=c database=x dbname=y database=z " +
            "channelbinding=require channel_binding=prefer channelbinding=disable");
        Assert.AreEqual("c", libpqAliasFirst.Username);
        Assert.AreEqual("z", libpqAliasFirst.Database);
        Assert.AreEqual(PgChannelBinding.Disable, libpqAliasFirst.ChannelBinding);

        var uri = PgConnectOptions.Parse(
            "postgresql://localhost/init?user=a&username=b&user=c&dbname=x&database=y&dbname=z" +
            "&channel_binding=disable&channelbinding=require&channel_binding=prefer");
        Assert.AreEqual("c", uri.Username);
        Assert.AreEqual("z", uri.Database);
        Assert.AreEqual(PgChannelBinding.Prefer, uri.ChannelBinding);
    }

    // Fix 17: Cancelable receive paths must never mask a FATAL/PANIC or fatal-SQLSTATE PgException
    // as OperationCanceledException, which would leave IsReadyForPool == true on a dead connection.
    [TestMethod]
    [DataRow("query", "FATAL", "57P01")]
    [DataRow("prepared-query", "FATAL", "57P01")]
    [DataRow("execute", "FATAL", "57P01")]
    [DataRow("prepared-collect", "FATAL", "57P01")]
    [DataRow("batch", "FATAL", "57P01")]
    [DataRow("reader", "FATAL", "57P01")]
    [DataRow("result-reader", "FATAL", "57P01")]
    [DataRow("query", "PANIC", "XX000")]
    [DataRow("batch", "ERROR", "08006")]
    [DataRow("reader", "ERROR", "57P02")]
    public async Task CancelableReceivePathsPropagateFatalErrorAndMarkConnectionUnusable(
        string path,
        string severity,
        string sqlState)
    {
        var timeout = TimeSpan.FromSeconds(10);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource commandReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await WriteAuthenticatedStartupAsync(stream);

            if (path is "prepared-query" or "prepared-collect")
            {
                await ReadUntilSyncAsync(stream);
                await WritePgMessageAsync(stream, (byte)'1', []);
                await WritePgMessageAsync(stream, (byte)'T', BuildSingleInt4RowDescription());
                await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            }

            await ReadCommandFrameAsync(stream, expectSync: path is not ("query" or "execute"));
            commandReceived.SetResult();

            // Wait for the concurrent CancelRequest connection so we deterministically race
            // cancellation against a FATAL ErrorResponse + ReadyForQuery('I') on an open socket.
            using (var cancelSocket = await listener.AcceptSocketAsync())
            {
                await using var cancelStream = new NetworkStream(cancelSocket, ownsSocket: false);
                var cancelBytes = new byte[16];
                await cancelStream.ReadExactlyAsync(cancelBytes);
                await WritePgMessageAsync(
                    stream,
                    (byte)'E',
                    BuildErrorPayload(severity, sqlState, "terminating connection"));
                await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            }

            await clientDone.Task.WaitAsync(timeout);
        });

        try
        {
            await using var connection = await PgClient.ConnectAsync(CreateLoopbackOptions(port));
            ISqlPreparedStatement? prepared = path is "prepared-query" or "prepared-collect"
                ? await connection.PrepareAsync("SELECT 1")
                : null;

            using CancellationTokenSource cts = new();
            Task operation = path switch
            {
                "query" => connection.QueryAsync("SELECT 1", cts.Token).AsTask(),
                "prepared-query" => prepared!.QueryAsync(default, cts.Token).AsTask(),
                "execute" => connection.ExecuteAsync("SELECT 1", cts.Token).AsTask(),
                "prepared-collect" => prepared!.CollectAsync(0, static (_, _) => { }, default, cts.Token).AsTask(),
                "batch" => ExecuteSingleBatchAsync(connection, cts.Token),
                "reader" => ReadAllRowsAsync(connection, cts.Token, resultReader: false),
                "result-reader" => ReadAllRowsAsync(connection, cts.Token, resultReader: true),
                _ => throw new ArgumentOutOfRangeException(nameof(path)),
            };

            await commandReceived.Task.WaitAsync(timeout);
            cts.Cancel();

            if (path == "batch")
            {
                var batchError = await Assert.ThrowsExactlyAsync<PgBatchException>(() => operation.WaitAsync(timeout));
                Assert.AreEqual(severity, batchError.ServerError.Severity);
                Assert.AreEqual(sqlState, batchError.ServerError.SqlState);
            }
            else
            {
                var pgError = await Assert.ThrowsExactlyAsync<PgException>(() => operation.WaitAsync(timeout));
                Assert.AreEqual(severity, pgError.Severity);
                Assert.AreEqual(sqlState, pgError.SqlState);
            }

            Assert.IsFalse(connection.IsUsable, $"Expected {path} fatal error to mark connection unusable.");
            Assert.IsFalse(connection.IsReadyForPool, $"Expected {path} fatal error to prevent pool reuse.");
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask.WaitAsync(timeout);
    }

    [TestMethod]
    [DataRow("query")]
    [DataRow("prepared-query")]
    [DataRow("execute")]
    [DataRow("prepared-collect")]
    [DataRow("batch")]
    [DataRow("reader")]
    public async Task CancelableReceivePathsStillTranslateNonFatal57014ToCancellationAndStayReusable(string path)
    {
        var timeout = TimeSpan.FromSeconds(10);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource commandReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await WriteAuthenticatedStartupAsync(stream);

            if (path is "prepared-query" or "prepared-collect")
            {
                await ReadUntilSyncAsync(stream);
                await WritePgMessageAsync(stream, (byte)'1', []);
                await WritePgMessageAsync(stream, (byte)'T', BuildSingleInt4RowDescription());
                await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            }

            await ReadCommandFrameAsync(stream, expectSync: path is not ("query" or "execute"));
            commandReceived.SetResult();

            using (var cancelSocket = await listener.AcceptSocketAsync())
            {
                await using var cancelStream = new NetworkStream(cancelSocket, ownsSocket: false);
                await cancelStream.ReadExactlyAsync(new byte[16]);
                await WritePgMessageAsync(
                    stream,
                    (byte)'E',
                    BuildErrorPayload("ERROR", "57014", "canceling statement due to user request"));
                await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            }

            await clientDone.Task.WaitAsync(timeout);
        });

        try
        {
            await using var connection = await PgClient.ConnectAsync(CreateLoopbackOptions(port));
            ISqlPreparedStatement? prepared = path is "prepared-query" or "prepared-collect"
                ? await connection.PrepareAsync("SELECT 1")
                : null;

            using CancellationTokenSource cts = new();
            Task operation = path switch
            {
                "query" => connection.QueryAsync("SELECT 1", cts.Token).AsTask(),
                "prepared-query" => prepared!.QueryAsync(default, cts.Token).AsTask(),
                "execute" => connection.ExecuteAsync("SELECT 1", cts.Token).AsTask(),
                "prepared-collect" => prepared!.CollectAsync(0, static (_, _) => { }, default, cts.Token).AsTask(),
                "batch" => ExecuteSingleBatchAsync(connection, cts.Token),
                "reader" => ReadAllRowsAsync(connection, cts.Token, resultReader: false),
                _ => throw new ArgumentOutOfRangeException(nameof(path)),
            };

            await commandReceived.Task.WaitAsync(timeout);
            cts.Cancel();

            await Assert.ThrowsAsync<OperationCanceledException>(() => operation.WaitAsync(timeout));
            Assert.IsTrue(connection.IsUsable, $"Expected non-fatal 57014 on {path} to keep connection usable.");
            Assert.IsTrue(connection.IsReadyForPool, $"Expected non-fatal 57014 on {path} to keep connection pool-ready.");
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask.WaitAsync(timeout);
    }

    [TestMethod]
    public async Task PgPoolEvictsConnectionAfterConcurrentCancelAndFatalError()
    {
        var timeout = TimeSpan.FromSeconds(10);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource commandReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var sessionCount = 0;

        var serverTask = Task.Run(async () =>
        {
            // Session 1: accepts query, receives CancelRequest, replies FATAL + ReadyForQuery('I'),
            // and deliberately keeps the TCP socket open to verify pool eviction relies on driver state.
            using var socket1 = await listener.AcceptSocketAsync();
            Interlocked.Increment(ref sessionCount);
            await using var stream1 = new NetworkStream(socket1, ownsSocket: false);
            await WriteAuthenticatedStartupAsync(stream1);
            await ReadCommandFrameAsync(stream1, expectSync: false);
            commandReceived.SetResult();

            using (var cancelSocket = await listener.AcceptSocketAsync())
            {
                await using var cancelStream = new NetworkStream(cancelSocket, ownsSocket: false);
                await cancelStream.ReadExactlyAsync(new byte[16]);
                await WritePgMessageAsync(
                    stream1,
                    (byte)'E',
                    BuildErrorPayload("FATAL", "57P01", "terminating connection due to administrator command"));
                await WritePgMessageAsync(stream1, (byte)'Z', [(byte)'I']);
            }

            // Session 2: must be opened by PgPool because session 1 was evicted, not returned to pool.
            using var socket2 = await listener.AcceptSocketAsync();
            Interlocked.Increment(ref sessionCount);
            await using var stream2 = new NetworkStream(socket2, ownsSocket: false);
            await WriteAuthenticatedStartupAsync(stream2);
            await ReadCommandFrameAsync(stream2, expectSync: false);
            await WritePgMessageAsync(stream2, (byte)'C', Encoding.ASCII.GetBytes("SELECT 0\0"));
            await WritePgMessageAsync(stream2, (byte)'Z', [(byte)'I']);
            await clientDone.Task.WaitAsync(timeout);
        });

        try
        {
            await using var pool = PgPool.Create(
                CreateLoopbackOptions(port),
                new SqlPoolOptions { MaximumSize = 1 });

            using CancellationTokenSource cts = new();
            var failedQuery = pool.QueryAsync("SELECT 1", cts.Token).AsTask();
            await commandReceived.Task.WaitAsync(timeout);
            cts.Cancel();

            var fatal = await Assert.ThrowsExactlyAsync<PgException>(() => failedQuery.WaitAsync(timeout));
            Assert.AreEqual("FATAL", fatal.Severity);
            Assert.AreEqual("57P01", fatal.SqlState);

            _ = await pool.ExecuteAsync("SELECT 2").AsTask().WaitAsync(timeout);
            Assert.AreEqual(2, Volatile.Read(ref sessionCount));
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask.WaitAsync(timeout);
    }

    // Fix 18: AbortCopyAsync / ReadCopyCompletionAsync must propagate FATAL/PANIC/fatal-SQLSTATE
    // errors even when ReadyForQuery('I') follows, while keeping normal non-fatal 57014 aborts clean.
    [TestMethod]
    [DataRow("FATAL", "57P01")]
    [DataRow("PANIC", "XX000")]
    [DataRow("ERROR", "08006")]
    public async Task CopyAbortPropagatesFatalErrorAndEvictsFromPoolWhenReadyForQueryFollows(
        string severity,
        string sqlState)
    {
        var timeout = TimeSpan.FromSeconds(10);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await WriteAuthenticatedStartupAsync(stream);

            // COPY query ('Q') -> CopyInResponse ('G': format=1 binary, 1 binary column)
            await ReadCommandFrameAsync(stream, expectSync: false);
            await WritePgMessageAsync(stream, (byte)'G', [1, 0, 1, 0, 1]);

            // Drain CopyData ('d') until CopyFail ('f')
            await ReadUntilMessageTypeAsync(stream, (byte)'f');
            await WritePgMessageAsync(
                stream,
                (byte)'E',
                BuildErrorPayload(severity, sqlState, "fatal copy termination"));
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);

            await clientDone.Task.WaitAsync(timeout);
        });

        try
        {
            await using var connection = await PgClient.ConnectAsync(CreateLoopbackOptions(port));
            var importer = await connection.BeginBinaryImportAsync("COPY t FROM STDIN (FORMAT BINARY)");
            var fatal = await Assert.ThrowsExactlyAsync<PgException>(() => importer.DisposeAsync().AsTask().WaitAsync(timeout));
            Assert.AreEqual(severity, fatal.Severity);
            Assert.AreEqual(sqlState, fatal.SqlState);
            Assert.IsFalse(connection.IsUsable);
            Assert.IsFalse(connection.IsReadyForPool);
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask.WaitAsync(timeout);
    }

    [TestMethod]
    public async Task CopyAbortWithNonFatal57014SucceedsCleanlyAndKeepsConnectionPoolReady()
    {
        var timeout = TimeSpan.FromSeconds(10);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await WriteAuthenticatedStartupAsync(stream);

            await ReadCommandFrameAsync(stream, expectSync: false);
            await WritePgMessageAsync(stream, (byte)'G', [1, 0, 1, 0, 1]);

            await ReadUntilMessageTypeAsync(stream, (byte)'f');
            await WritePgMessageAsync(
                stream,
                (byte)'E',
                BuildErrorPayload("ERROR", "57014", "COPY from stdin failed: Binary COPY was disposed before completion."));
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);

            // Subsequent query on the same connection must succeed.
            await ReadCommandFrameAsync(stream, expectSync: false);
            await WritePgMessageAsync(stream, (byte)'C', Encoding.ASCII.GetBytes("SELECT 0\0"));
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);

            await clientDone.Task.WaitAsync(timeout);
        });

        try
        {
            await using var connection = await PgClient.ConnectAsync(CreateLoopbackOptions(port));
            await using (var importer = await connection.BeginBinaryImportAsync("COPY t FROM STDIN (FORMAT BINARY)"))
            {
                // Dispose without CompleteAsync triggers AbortCopyAsync.
                _ = importer;
            }

            Assert.IsTrue(connection.IsUsable);
            Assert.IsTrue(connection.IsReadyForPool);
            var followUp = await connection.ExecuteAsync("SELECT 1").AsTask().WaitAsync(timeout);
            Assert.AreEqual("SELECT 0", followUp.CommandTag);
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask.WaitAsync(timeout);
    }

    [TestMethod]
    public async Task CopyCompleteMarksConnectionDeadOnFatalErrorAndReusableOnNonFatalError()
    {
        await AssertCopyCompleteOutcomeAsync(
            severity: "FATAL",
            sqlState: "57P01",
            expectReusable: false);

        await AssertCopyCompleteOutcomeAsync(
            severity: "ERROR",
            sqlState: "23505",
            expectReusable: true);
    }

    // Fix 19: PgNumeric.Parse explicitly validates significand and exponent spans so trailing NUL
    // bytes cannot corrupt the scale and post-decimal signs or malformed syntax throw FormatException.
    [TestMethod]
    [DataRow(".5\0")]
    [DataRow("1.5\0\0")]
    [DataRow("1\0")]
    [DataRow("\01")]
    [DataRow("1e2\0")]
    [DataRow("1e+2\0")]
    [DataRow("1e-2\0")]
    [DataRow("1e\0")]
    [DataRow("NaN\0")]
    [DataRow("Infinity\0")]
    [DataRow(".-5")]
    [DataRow(".+5")]
    [DataRow("1.-5")]
    [DataRow("1.+5")]
    [DataRow(".")]
    [DataRow("+.")]
    [DataRow("-.")]
    [DataRow("+")]
    [DataRow("-")]
    [DataRow("1..2")]
    [DataRow("1.2.3")]
    [DataRow("--5")]
    [DataRow("++5")]
    [DataRow("+-5")]
    [DataRow("1 2")]
    [DataRow("1_000")]
    [DataRow("1e")]
    [DataRow("1e+")]
    [DataRow("1e-")]
    [DataRow("1e2e3")]
    [DataRow("1e 2")]
    [DataRow("1 e2")]
    [DataRow("e5")]
    [DataRow(".e5")]
    [DataRow("\u0661")]
    [DataRow("1e\u0662")]
    public void PgNumericParseRejectsTrailingNulPostDecimalSignsAndMalformedSyntax(string input)
    {
        Assert.ThrowsExactly<FormatException>(() => PgNumeric.Parse(input));
    }

    [TestMethod]
    public void PgNumericParseRejectsSoakReproducerAndPreservesValidInputs()
    {
        // Exact 300s pg/differential soak reproducer: ".5" followed by 53 NUL bytes used to corrupt 0.5 into 5e-54.
        Assert.ThrowsExactly<FormatException>(() => PgNumeric.Parse(".5" + new string('\0', 53)));
        Assert.ThrowsExactly<ArgumentNullException>(() => PgNumeric.Parse(null!));
        Assert.ThrowsExactly<ArgumentException>(() => PgNumeric.Parse(string.Empty));
        Assert.ThrowsExactly<ArgumentException>(() => PgNumeric.Parse("   "));

        Assert.AreEqual(PgNumeric.NaN, PgNumeric.Parse("  NaN  "));
        Assert.AreEqual(PgNumeric.NaN, PgNumeric.Parse("nan"));
        Assert.AreEqual(PgNumeric.PositiveInfinity, PgNumeric.Parse("Infinity"));
        Assert.AreEqual(PgNumeric.PositiveInfinity, PgNumeric.Parse("  +Infinity  "));
        Assert.AreEqual(PgNumeric.NegativeInfinity, PgNumeric.Parse("  -infinity  "));

        var half = PgNumeric.Parse(".5");
        Assert.AreEqual(new BigInteger(5), half.UnscaledValue);
        Assert.AreEqual(1, half.Scale);
        Assert.AreEqual(0.5m, half.ToDecimal());

        var plusHalf = PgNumeric.Parse("+.5");
        Assert.AreEqual(0.5m, plusHalf.ToDecimal());
        Assert.AreEqual(1, plusHalf.Scale);

        var minusHalf = PgNumeric.Parse("-.5");
        Assert.AreEqual(-0.5m, minusHalf.ToDecimal());
        Assert.AreEqual(1, minusHalf.Scale);

        var trailingDot = PgNumeric.Parse("5.");
        Assert.AreEqual(new BigInteger(5), trailingDot.UnscaledValue);
        Assert.AreEqual(0, trailingDot.Scale);
        Assert.AreEqual(5m, trailingDot.ToDecimal());

        var negTrailingDot = PgNumeric.Parse("-5.");
        Assert.AreEqual(-5m, negTrailingDot.ToDecimal());

        var negHalf = PgNumeric.Parse("-0.5");
        Assert.AreEqual(-0.5m, negHalf.ToDecimal());
        Assert.AreEqual(1, negHalf.Scale);

        var scientific = PgNumeric.Parse("  +123.45e-6  ");
        Assert.AreEqual(new BigInteger(12345), scientific.UnscaledValue);
        Assert.AreEqual(8, scientific.Scale);
        Assert.AreEqual(0.00012345m, scientific.ToDecimal());

        var expanded = PgNumeric.Parse("1.5E+3");
        Assert.AreEqual(new BigInteger(1500), expanded.UnscaledValue);
        Assert.AreEqual(0, expanded.Scale);
        Assert.AreEqual(1500m, expanded.ToDecimal());

        var maxScale = PgNumeric.Parse("1e-16383");
        Assert.AreEqual(BigInteger.One, maxScale.UnscaledValue);
        Assert.AreEqual(16_383, maxScale.Scale);
    }

    private static async Task AssertCopyCompleteOutcomeAsync(
        string severity,
        string sqlState,
        bool expectReusable)
    {
        var timeout = TimeSpan.FromSeconds(10);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await WriteAuthenticatedStartupAsync(stream);

            await ReadCommandFrameAsync(stream, expectSync: false);
            await WritePgMessageAsync(stream, (byte)'G', [1, 0, 1, 0, 1]);

            await ReadUntilMessageTypeAsync(stream, (byte)'c');
            await WritePgMessageAsync(
                stream,
                (byte)'E',
                BuildErrorPayload(severity, sqlState, "copy completion error"));
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);

            if (expectReusable)
            {
                await ReadCommandFrameAsync(stream, expectSync: false);
                await WritePgMessageAsync(stream, (byte)'C', Encoding.ASCII.GetBytes("SELECT 0\0"));
                await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            }

            await clientDone.Task.WaitAsync(timeout);
        });

        try
        {
            await using var connection = await PgClient.ConnectAsync(CreateLoopbackOptions(port));
            await using (var importer = await connection.BeginBinaryImportAsync("COPY t FROM STDIN (FORMAT BINARY)"))
            {
                var error = await Assert.ThrowsExactlyAsync<PgException>(() =>
                    importer.CompleteAsync().AsTask().WaitAsync(timeout));
                Assert.AreEqual(severity, error.Severity);
                Assert.AreEqual(sqlState, error.SqlState);
            }

            Assert.AreEqual(expectReusable, connection.IsUsable);
            Assert.AreEqual(expectReusable, connection.IsReadyForPool);

            if (expectReusable)
            {
                var followUp = await connection.ExecuteAsync("SELECT 1").AsTask().WaitAsync(timeout);
                Assert.AreEqual("SELECT 0", followUp.CommandTag);
            }
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask.WaitAsync(timeout);
    }

    private static async Task ExecuteSingleBatchAsync(PgConnection connection, CancellationToken cancellationToken)
    {
        PgBatch batch = new();
        batch.Add("SELECT 1");
        _ = await connection.ExecuteBatchAsync(batch, cancellationToken);
    }

    private static async Task ReadAllRowsAsync(
        PgConnection connection,
        CancellationToken cancellationToken,
        bool resultReader)
    {
        await using var reader = resultReader
            ? await connection.ExecuteResultReaderAsync("SELECT 1", default, cancellationToken)
            : await connection.ExecuteReaderAsync("SELECT 1", default, cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
        }
    }

    private static async Task WriteAuthenticatedStartupAsync(Stream stream)
    {
        await ReadStartupMessageAsync(stream);
        await WritePgMessageAsync(stream, (byte)'R', [0, 0, 0, 0]);
        await WritePgMessageAsync(stream, (byte)'K', [.. Int32(123), .. Int32(456)]);
        await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
    }

    private static async Task ReadCommandFrameAsync(Stream stream, bool expectSync)
    {
        if (expectSync)
        {
            await ReadUntilSyncAsync(stream);
            return;
        }

        var header = new byte[5];
        await stream.ReadExactlyAsync(header);
        var length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1));
        if (length > 4)
        {
            await stream.ReadExactlyAsync(new byte[length - 4]);
        }
    }

    private static async Task ReadUntilMessageTypeAsync(Stream stream, byte expectedType)
    {
        var header = new byte[5];
        while (true)
        {
            await stream.ReadExactlyAsync(header);
            var type = header[0];
            var length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1));
            if (length > 4)
            {
                await stream.ReadExactlyAsync(new byte[length - 4]);
            }

            if (type == expectedType)
            {
                return;
            }
        }
    }

    private static byte[] BuildErrorPayload(string severity, string sqlState, string message) =>
        Encoding.UTF8.GetBytes($"S{severity}\0V{severity}\0C{sqlState}\0M{message}\0\0");

    private static byte[] BuildSingleInt4RowDescription() =>
    [
        .. Int16(1),
        .. Encoding.ASCII.GetBytes("col\0"),
        .. Int32(0),
        .. Int16(0),
        .. Int32(23),
        .. Int16(4),
        .. Int32(-1),
        .. Int16(1),
    ];

    private static async Task AssertBatchErrorPoolReadinessAsync(
        string severity,
        string sqlState,
        string message,
        bool expectReusable)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await ReadStartupMessageAsync(stream);
            await WritePgMessageAsync(stream, (byte)'R', [0, 0, 0, 0]);
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);

            await ReadUntilSyncAsync(stream);
            var errorPayload = Encoding.UTF8.GetBytes(
                $"S{severity}\0V{severity}\0C{sqlState}\0M{message}\0\0");
            await WritePgMessageAsync(stream, (byte)'E', errorPayload);
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            await clientDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        });

        try
        {
            await using var connection = await PgClient.ConnectAsync(CreateLoopbackOptions(port));
            PgBatch batch = new();
            batch.Add("SELECT 1");

            var exception = await Assert.ThrowsExactlyAsync<PgBatchException>(() =>
                connection.ExecuteBatchAsync(batch).AsTask());
            Assert.AreEqual(0, exception.CommandIndex);
            Assert.AreEqual(severity, exception.ServerError.Severity);
            Assert.AreEqual(sqlState, exception.ServerError.SqlState);
            Assert.AreEqual(expectReusable, connection.IsUsable);
            Assert.AreEqual(expectReusable, connection.IsReadyForPool);
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask;
    }

    private static async Task ReadUntilSyncAsync(Stream stream)
    {
        var header = new byte[5];
        while (true)
        {
            await stream.ReadExactlyAsync(header);
            var type = header[0];
            var length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1));
            if (length > 4)
            {
                await stream.ReadExactlyAsync(new byte[length - 4]);
            }

            if (type == (byte)'S')
            {
                return;
            }
        }
    }

    private static async Task AssertInvalidRowDescriptionAsync(byte[] rowDescriptionPayload, bool streaming)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            await ReadStartupMessageAsync(stream);
            await WritePgMessageAsync(stream, (byte)'R', [0, 0, 0, 0]);
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);

            // Drain query message ('Q')
            var header = new byte[5];
            await stream.ReadExactlyAsync(header);
            var len = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(1));
            if (len > 4)
            {
                await stream.ReadExactlyAsync(new byte[len - 4]);
            }

            await WritePgMessageAsync(stream, (byte)'T', rowDescriptionPayload);
            await WritePgMessageAsync(stream, (byte)'Z', [(byte)'I']);
            await clientDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        });

        try
        {
            await using var connection = await PgClient.ConnectAsync(CreateLoopbackOptions(port));
            if (streaming)
            {
                await Assert.ThrowsExactlyAsync<InvalidDataException>(async () =>
                {
                    await using var reader = await connection.ExecuteReaderAsync("SELECT 1");
                    while (await reader.ReadAsync())
                    {
                    }
                });
            }
            else
            {
                await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
                    connection.QueryAsync("SELECT 1").AsTask());
            }
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask;
    }

    private static async Task AssertHttpProxyResponseAsync(byte[] responseBytes, bool expectSuccess)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        TaskCompletionSource clientDone = new(TaskCreationOptions.RunContinuationsAsynchronously);

        var serverTask = Task.Run(async () =>
        {
            using var socket = await listener.AcceptSocketAsync();
            await using var stream = new NetworkStream(socket, ownsSocket: false);
            var buffer = new byte[1024];
            var received = 0;
            while (received < buffer.Length)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(received));
                if (read == 0)
                {
                    break;
                }

                received += read;
                if (received >= 4 && Encoding.ASCII.GetString(buffer, 0, received).Contains("\r\n\r\n", StringComparison.Ordinal))
                {
                    break;
                }
            }

            await stream.WriteAsync(responseBytes);
            await stream.FlushAsync();
            await clientDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        });

        var options = new PgConnectOptions
        {
            Host = "db.internal",
            Port = 5432,
            Database = "app",
            Username = "app",
            SslMode = PgSslMode.Disable,
            Proxy = new PgProxyOptions
            {
                Type = PgProxyType.HttpConnect,
                Host = "127.0.0.1",
                Port = port,
            },
        };

        try
        {
            using var clientSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            if (expectSuccess)
            {
                await using var stream = await PgProxyConnector.ConnectAsync(clientSocket, options, CancellationToken.None);
                Assert.IsNotNull(stream);
            }
            else
            {
                await Assert.ThrowsExactlyAsync<IOException>(() =>
                    PgProxyConnector.ConnectAsync(clientSocket, options, CancellationToken.None).AsTask());
            }
        }
        finally
        {
            clientDone.TrySetResult();
        }

        await serverTask;
    }

    private static PgConnectOptions CreateLoopbackOptions(int port) =>
        new()
        {
            Host = "127.0.0.1",
            Port = port,
            Database = "app",
            Username = "app",
            SslMode = PgSslMode.Disable,
        };

    private static async Task ReadStartupMessageAsync(Stream stream)
    {
        var startupHeader = new byte[8];
        await stream.ReadExactlyAsync(startupHeader);
        var startupLength = BinaryPrimitives.ReadInt32BigEndian(startupHeader);
        if (startupLength > 8)
        {
            await stream.ReadExactlyAsync(new byte[startupLength - 8]);
        }
    }

    private static async Task WritePgMessageAsync(Stream stream, byte type, byte[] payload)
    {
        var frame = new byte[5 + payload.Length];
        frame[0] = type;
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(1), payload.Length + 4);
        payload.CopyTo(frame.AsSpan(5));
        await stream.WriteAsync(frame);
        await stream.FlushAsync();
    }

    private static byte[] Int16(short value)
    {
        var bytes = new byte[2];
        BinaryPrimitives.WriteInt16BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] UInt16(ushort value)
    {
        var bytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] Int32(int value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] Int64(long value)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        return bytes;
    }
}
