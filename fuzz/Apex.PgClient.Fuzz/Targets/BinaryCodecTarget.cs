using System.Buffers.Binary;
using System.Numerics;
using System.Text.Json;
using Apex.PgClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class BinaryCodecTarget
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
                // Explicit documented OverflowException contract for timestamp/time ticks * 10 (PgReviewBugFixTests).
                if (oid is 1083 or 1114 or 1184 or 1266 or 1183 or 1115 or 1185 or 1270)
                {
                    try
                    {
                        _ = PgBinaryCodec.Decode(oid, memory);
                    }
                    catch (OverflowException)
                    {
                    }
                }
                else
                {
                    _ = PgBinaryCodec.Decode(oid, memory);
                }
            }
            else
            {
                var mode = (selector - FuzzHelpers.AllOids.Length) % 18;
                switch (mode)
                {
                    case 0:
                        // Differential invariant: DecodeDecimal (fast UInt128 path) MUST agree with DecodeNumeric().ToDecimal().
                        VerifyBinaryDecimalEquivalence(payload);
                        break;
                    case 1:
                        try { _ = PgBinaryCodec.DecodeBigInteger(payload); }
                        catch (InvalidCastException) { }
                        break;
                    case 2:
                        try { _ = PgBinaryCodec.DecodeTimeSpan(payload); }
                        catch (InvalidCastException) { }
                        catch (OverflowException) { }
                        break;
                    case 3:
                        try { _ = PgBinaryCodec.DecodeChar(payload); }
                        catch (InvalidCastException) { }
                        break;
                    case 4:
                        _ = PgBinaryCodec.DecodeChars(payload);
                        break;
                    case 5:
                        _ = PgBinaryCodec.DecodeIPAddress(payload);
                        break;
                    case 6:
                        try { _ = PgBinaryCodec.DecodeArray<int>(1007, memory); }
                        catch (InvalidCastException) { }
                        break;
                    case 7:
                        try { _ = PgBinaryCodec.DecodeArray<decimal>(1231, memory); }
                        catch (InvalidCastException) { }
                        catch (OverflowException) { }
                        break;
                    case 8:
                        try { _ = PgBinaryCodec.DecodeArray<decimal?>(1231, memory); }
                        catch (OverflowException) { }
                        break;
                    case 9:
                        try { _ = PgBinaryCodec.DecodeArray<Int128?>(1231, memory); }
                        catch (InvalidCastException) { }
                        catch (OverflowException) { }
                        break;
                    case 10:
                        try { _ = PgBinaryCodec.DecodeArray<UInt128?>(1231, memory); }
                        catch (InvalidCastException) { }
                        catch (OverflowException) { }
                        break;
                    case 11:
                        try { _ = PgBinaryCodec.DecodeArray<BigInteger?>(1231, memory); }
                        catch (InvalidCastException) { }
                        break;
                    case 12:
                        try { _ = PgBinaryCodec.DecodeArray<Half?>(1021, memory); }
                        catch (OverflowException) { }
                        break;
                    case 13:
                        try { _ = PgBinaryCodec.DecodeArray<byte?>(1005, memory); }
                        catch (OverflowException) { }
                        break;
                    case 14:
                        try { _ = PgBinaryCodec.DecodeArray<sbyte?>(1005, memory); }
                        catch (OverflowException) { }
                        break;
                    case 15:
                        try { _ = PgBinaryCodec.DecodeArray<TimeSpan?>(1187, memory); }
                        catch (InvalidCastException) { }
                        catch (OverflowException) { }
                        break;
                    case 16:
                        try { _ = PgBinaryCodec.DecodeArray<char?>(1009, memory); }
                        catch (InvalidCastException) { }
                        break;
                    default:
                        if (payload.Length >= 4)
                        {
                            var arbitraryOid = BinaryPrimitives.ReadUInt32BigEndian(payload);
                            _ = PgBinaryCodec.Decode(arbitraryOid, memory.AsMemory(4));
                        }

                        break;
                }
            }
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
        catch (FormatException)
        {
        }
        catch (JsonException)
        {
        }
    }

    private static void VerifyBinaryDecimalEquivalence(ReadOnlySpan<byte> payload)
    {
        decimal fastResult = 0;
        Exception? fastError = null;
        try
        {
            fastResult = PgBinaryCodec.DecodeDecimal(payload);
        }
        catch (Exception ex) when (ex is InvalidDataException or OverflowException or FormatException)
        {
            fastError = ex;
        }

        decimal slowResult = 0;
        Exception? slowError = null;
        try
        {
            slowResult = PgBinaryCodec.DecodeNumeric(payload).ToDecimal();
        }
        catch (Exception ex) when (ex is InvalidDataException or OverflowException or FormatException)
        {
            slowError = ex;
        }

        if ((fastError is null) != (slowError is null))
        {
            throw new InvalidOperationException(
                $"PgBinaryCodec.DecodeDecimal vs DecodeNumeric().ToDecimal() disagreement: fastError={fastError?.GetType().Name}, slowError={slowError?.GetType().Name}");
        }

        if (fastError is null && (fastResult != slowResult || fastResult.Scale != slowResult.Scale))
        {
            throw new InvalidOperationException(
                $"PgBinaryCodec.DecodeDecimal vs DecodeNumeric().ToDecimal() value/scale mismatch: fast={fastResult} (scale {fastResult.Scale}), slow={slowResult} (scale {slowResult.Scale})");
        }
    }
}
