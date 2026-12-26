using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Apex.PgClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class TextCodecTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 1)
        {
            return;
        }

        var selector = data[0];
        var payload = data[1..];
        var memory = payload.ToArray();

        try
        {
            if (selector < FuzzHelpers.AllOids.Length)
            {
                var oid = FuzzHelpers.AllOids[selector];
                var decoded = PgTextCodec.Decode(oid, memory);
                if (decoded is PgNumeric numeric)
                {
                    VerifyPgNumericRoundTrip(numeric);
                }
            }
            else
            {
                var directMode = selector - FuzzHelpers.AllOids.Length;
                switch (directMode % 39)
                {
                    case 0: _ = PgTextCodec.DecodeBoolean(payload); break;
                    case 1: _ = PgTextCodec.DecodeBytes(payload); break;
                    case 2: _ = PgTextCodec.DecodeInt16(payload); break;
                    case 3: _ = PgTextCodec.DecodeInt32(payload); break;
                    case 4: _ = PgTextCodec.DecodeInt64(payload); break;
                    case 5: _ = PgTextCodec.DecodeFloat(payload); break;
                    case 6: _ = PgTextCodec.DecodeDouble(payload); break;
                    case 7: _ = PgTextCodec.DecodeDecimal(payload); break;
                    case 8: _ = PgTextCodec.DecodeBigInteger(payload); break;
                    case 9: _ = PgTextCodec.DecodeString(payload); break;
                    case 10:
                        try { _ = PgTextCodec.DecodeChar(payload); }
                        catch (InvalidCastException) { }
                        break;
                    case 11: _ = PgTextCodec.DecodeChars(payload); break;
                    case 12: _ = PgTextCodec.DecodeGuid(payload); break;
                    case 13: _ = PgTextCodec.DecodeDateOnly(payload); break;
                    case 14: _ = PgTextCodec.DecodeTimeOnly(payload); break;
                    case 15: _ = PgTextCodec.DecodeDateTime(payload); break;
                    case 16: _ = PgTextCodec.DecodeDateTimeOffset(payload); break;
                    case 17: _ = PgTextCodec.DecodeJson(memory); break;
                    case 18:
                        var num = PgTextCodec.DecodeNumeric(payload);
                        VerifyPgNumericRoundTrip(num);
                        break;
                    case 19: _ = PgTextCodec.DecodeMoney(payload); break;
                    case 20: _ = PgTextCodec.DecodeInterval(payload); break;
                    case 21:
                        try { _ = PgTextCodec.DecodeTimeSpan(payload); }
                        catch (InvalidCastException) { }
                        break;
                    case 22: _ = PgTextCodec.DecodeTimeWithTimeZone(payload); break;
                    case 23: _ = PgTextCodec.DecodePoint(payload); break;
                    case 24: _ = PgTextCodec.DecodeLineSegment(payload); break;
                    case 25: _ = PgTextCodec.DecodePath(payload); break;
                    case 26: _ = PgTextCodec.DecodeBox(payload); break;
                    case 27: _ = PgTextCodec.DecodePolygon(payload); break;
                    case 28: _ = PgTextCodec.DecodeLine(payload); break;
                    case 29: _ = PgTextCodec.DecodeCidr(payload); break;
                    case 30: _ = PgTextCodec.DecodeCircle(payload); break;
                    case 31: _ = PgTextCodec.DecodeInet(payload); break;
                    case 32: _ = PgTextCodec.DecodeIPAddress(payload); break;
                    case 33: _ = PgTextCodec.DecodePhysicalAddress(payload); break;
                    case 34: _ = PgTextCodec.DecodeBitArray(payload); break;
                    case 35:
                        // Direct PgNumeric.Parse with forgiving UTF-8 string
                        var str = Encoding.UTF8.GetString(payload);
                        if (!string.IsNullOrWhiteSpace(str))
                        {
                            var parsed = PgNumeric.Parse(str);
                            VerifyPgNumericRoundTrip(parsed);
                        }

                        break;
                    case 36:
                        try { _ = PgTextCodec.DecodeArray<decimal?>(1231, memory); }
                        catch (OverflowException) { }
                        break;
                    case 37:
                        try { _ = PgTextCodec.DecodeArray<Int128?>(1231, memory); }
                        catch (InvalidCastException) { }
                        catch (OverflowException) { }
                        break;
                    default:
                        if (payload.Length >= 4)
                        {
                            var arbitraryOid = BinaryPrimitives.ReadUInt32BigEndian(payload);
                            _ = PgTextCodec.Decode(arbitraryOid, memory.AsMemory(4));
                        }

                        break;
                }
            }
        }
        catch (FormatException)
        {
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
        catch (PgUnsupportedTypeException)
        {
        }
        catch (JsonException)
        {
        }
    }

    private static void VerifyPgNumericRoundTrip(PgNumeric numeric)
    {
        var formatted = numeric.ToString();
        var reparsed = PgNumeric.Parse(formatted);
        if (reparsed.SpecialValue != numeric.SpecialValue)
        {
            throw new InvalidOperationException($"PgNumeric round-trip special value mismatch: '{formatted}' -> {reparsed.SpecialValue} != {numeric.SpecialValue}");
        }

        if (numeric.IsFinite && !string.Equals(reparsed.ToString(), formatted, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"PgNumeric round-trip mismatch: '{formatted}' -> '{reparsed}'");
        }

        try
        {
            _ = numeric.ToDecimal();
        }
        catch (OverflowException)
        {
            // Documented contract: ToDecimal throws OverflowException for non-finite or out-of-range numeric values.
        }
    }
}
