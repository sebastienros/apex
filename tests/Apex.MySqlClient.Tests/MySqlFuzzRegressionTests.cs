using System.Collections;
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
