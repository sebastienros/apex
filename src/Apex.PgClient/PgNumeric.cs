using System.Globalization;
using System.Numerics;

namespace Apex.PgClient;

public readonly record struct PgNumeric
{
    private PgNumeric(BigInteger unscaledValue, int scale, PgNumericSpecialValue specialValue)
    {
        UnscaledValue = unscaledValue;
        Scale = scale;
        SpecialValue = specialValue;
    }

    public BigInteger UnscaledValue { get; }

    public int Scale { get; }

    public PgNumericSpecialValue SpecialValue { get; }

    public bool IsFinite => SpecialValue == PgNumericSpecialValue.Finite;

    public static PgNumeric NaN { get; } =
      new(BigInteger.Zero, 0, PgNumericSpecialValue.NaN);

    public static PgNumeric PositiveInfinity { get; } =
      new(BigInteger.Zero, 0, PgNumericSpecialValue.PositiveInfinity);

    public static PgNumeric NegativeInfinity { get; } =
      new(BigInteger.Zero, 0, PgNumericSpecialValue.NegativeInfinity);

    internal const int MaxIntegerDigits = 131_072;
    internal const int MaxScale = 16_383;

    public static PgNumeric Create(BigInteger unscaledValue, int scale)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(scale);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(scale, MaxScale);
        return new PgNumeric(unscaledValue, scale, PgNumericSpecialValue.Finite);
    }

    public static PgNumeric Parse(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        var text = value.AsSpan().Trim();
        if (text.Equals("NaN", StringComparison.OrdinalIgnoreCase))
        {
            return NaN;
        }

        if (text.Equals("Infinity", StringComparison.OrdinalIgnoreCase) ||
            text.Equals("+Infinity", StringComparison.OrdinalIgnoreCase))
        {
            return PositiveInfinity;
        }

        if (text.Equals("-Infinity", StringComparison.OrdinalIgnoreCase))
        {
            return NegativeInfinity;
        }

        var exponentIndex = text.IndexOfAny('e', 'E');
        var exponent = 0;
        if (exponentIndex >= 0)
        {
            var exponentSpan = text[(exponentIndex + 1)..];
            var expStart = exponentSpan.Length > 0 && exponentSpan[0] is '+' or '-' ? 1 : 0;
            if (expStart == exponentSpan.Length)
            {
                throw new FormatException("Invalid PostgreSQL numeric exponent.");
            }

            for (var i = expStart; i < exponentSpan.Length; i++)
            {
                if (!char.IsAsciiDigit(exponentSpan[i]))
                {
                    throw new FormatException("Invalid PostgreSQL numeric exponent.");
                }
            }

            if (!int.TryParse(
                    exponentSpan,
                    NumberStyles.AllowLeadingSign,
                    CultureInfo.InvariantCulture,
                    out exponent))
            {
                throw new FormatException("Invalid PostgreSQL numeric exponent.");
            }
        }

        var significand = exponentIndex < 0 ? text : text[..exponentIndex];
        var sigStart = significand.Length > 0 && significand[0] is '+' or '-' ? 1 : 0;
        var decimalIndex = -1;
        var hasDigit = false;
        for (var i = sigStart; i < significand.Length; i++)
        {
            var ch = significand[i];
            if (char.IsAsciiDigit(ch))
            {
                hasDigit = true;
            }
            else if (ch == '.' && decimalIndex < 0)
            {
                decimalIndex = i;
            }
            else
            {
                throw new FormatException("Invalid PostgreSQL numeric value.");
            }
        }

        if (!hasDigit)
        {
            throw new FormatException("Invalid PostgreSQL numeric value.");
        }

        var fractionalDigits = decimalIndex < 0 ? 0 : significand.Length - decimalIndex - 1;
        BigInteger unscaled;
        if (decimalIndex < 0)
        {
            unscaled = BigInteger.Parse(significand, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        }
        else
        {
            var digits = string.Concat(significand[..decimalIndex], significand[(decimalIndex + 1)..]);
            unscaled = BigInteger.Parse(digits, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        }

        var scaleLong = (long)fractionalDigits - exponent;
        if (scaleLong > MaxScale)
        {
            throw new FormatException($"PostgreSQL numeric scale {scaleLong} exceeds the maximum of {MaxScale}.");
        }

        int scale;
        if (scaleLong < 0)
        {
            var expansion = -scaleLong;
            if (expansion > MaxIntegerDigits)
            {
                throw new FormatException($"PostgreSQL numeric exponent expansion {expansion} exceeds the maximum of {MaxIntegerDigits}.");
            }

            if (!unscaled.IsZero)
            {
                var integerDigits = significand.Length - sigStart - (decimalIndex >= 0 ? 1 : 0);
                if (integerDigits + expansion > MaxIntegerDigits)
                {
                    throw new FormatException($"PostgreSQL numeric precision exceeds the maximum of {MaxIntegerDigits} integer digits.");
                }

                unscaled *= BigInteger.Pow(10, (int)expansion);
            }

            scale = 0;
        }
        else
        {
            scale = (int)scaleLong;
        }

        return new PgNumeric(unscaled, scale, PgNumericSpecialValue.Finite);
    }

    public decimal ToDecimal()
    {
        if (!IsFinite)
        {
            throw new OverflowException("A non-finite PostgreSQL numeric cannot convert to decimal.");
        }

        // Fast-reject values guaranteed to exceed decimal.MaxValue (< 2^96) without formatting a huge BigInteger.
        var abs = BigInteger.Abs(UnscaledValue);
        var maxBitsForDecimal = 99L + ((long)Scale * 3322L / 1000L);
        if (abs.GetBitLength() > maxBitsForDecimal)
        {
            throw new OverflowException("PostgreSQL numeric value is outside the range of System.Decimal.");
        }

        return decimal.Parse(ToString(), NumberStyles.Number, CultureInfo.InvariantCulture);
    }

    public override string ToString()
    {
        if (!IsFinite)
        {
            return SpecialValue switch
            {
                PgNumericSpecialValue.NaN => "NaN",
                PgNumericSpecialValue.PositiveInfinity => "Infinity",
                _ => "-Infinity",
            };
        }

        var negative = UnscaledValue.Sign < 0;
        var digits = BigInteger.Abs(UnscaledValue).ToString(CultureInfo.InvariantCulture);
        if (Scale == 0)
        {
            return negative ? "-" + digits : digits;
        }

        if (digits.Length <= Scale)
        {
            digits = new string('0', Scale - digits.Length + 1) + digits;
        }

        var decimalPosition = digits.Length - Scale;
        var formatted = digits.Insert(decimalPosition, ".");
        return negative ? "-" + formatted : formatted;
    }
}

public enum PgNumericSpecialValue : byte
{
    Finite,
    NaN,
    PositiveInfinity,
    NegativeInfinity,
}
