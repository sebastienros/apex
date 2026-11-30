using System.Globalization;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text;
using Apex.SqlClient;

namespace Apex.MySqlClient;

/// <summary>An arbitrary-precision fixed-point MySQL DECIMAL value.</summary>
public readonly record struct MySqlDecimal
{
    private const int NegativeFlag = unchecked((int)0x8000_0000);
    private const int LargeFlag = 0x4000_0000;
    private const int ScaleMask = 0x3FFF_FFFF;

    private readonly UInt128 _inlineMagnitude;
    private readonly BigInteger _largeUnscaled;
    private readonly int _scaleAndFlags;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private MySqlDecimal(UInt128 inlineMagnitude, BigInteger largeUnscaled, int scaleAndFlags)
    {
        _inlineMagnitude = inlineMagnitude;
        _largeUnscaled = largeUnscaled;
        _scaleAndFlags = scaleAndFlags;
    }

    private bool IsNegative => (_scaleAndFlags & NegativeFlag) != 0;

    private bool IsLarge => (_scaleAndFlags & LargeFlag) != 0;

    /// <summary>Gets the signed integer formed by removing the decimal separator.</summary>
    public BigInteger UnscaledValue
    {
        get
        {
            if (IsLarge)
            {
                return _largeUnscaled;
            }

            if (_inlineMagnitude == 0)
            {
                return BigInteger.Zero;
            }

            BigInteger value = _inlineMagnitude;
            return IsNegative ? -value : value;
        }
    }

    /// <summary>Gets the number of fractional decimal digits.</summary>
    public int Scale => _scaleAndFlags & ScaleMask;

    /// <summary>Creates a fixed-point value from its unscaled coefficient and scale.</summary>
    public static MySqlDecimal Create(BigInteger unscaledValue, int scale)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(scale);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(scale, ScaleMask);

        if (unscaledValue.IsZero)
        {
            return new MySqlDecimal(0, default, scale);
        }

        var negative = unscaledValue.Sign < 0;
        var abs = negative ? BigInteger.Negate(unscaledValue) : unscaledValue;
        if (abs.GetByteCount(isUnsigned: true) <= 16)
        {
            return new MySqlDecimal(
                (UInt128)abs,
                default,
                scale | (negative ? NegativeFlag : 0));
        }

        return new MySqlDecimal(
            0,
            unscaledValue,
            scale | LargeFlag | (negative ? NegativeFlag : 0));
    }

    /// <summary>Parses an invariant MySQL DECIMAL representation.</summary>
    public static MySqlDecimal Parse(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        return TryParse(value.AsSpan(), out var result)
          ? result
          : throw new FormatException($"Invalid MySQL DECIMAL value '{value}'.");
    }

    /// <summary>Parses the UTF-8 text a MySQL server sends for DECIMAL values.</summary>
    internal static MySqlDecimal Parse(ReadOnlySpan<byte> value) =>
      TryParse(value, out var result)
        ? result
        : throw new FormatException(
          $"Invalid MySQL DECIMAL value '{Encoding.UTF8.GetString(value)}'.");

    /// <summary>
    /// Accumulates the coefficient in <see cref="ulong"/>, then <see cref="UInt128"/>, and only
    /// falls back to per-digit <see cref="BigInteger"/> arithmetic beyond 38 significant digits.
    /// Values up to 38 digits stay completely inline without allocating a <see cref="BigInteger"/> array.
    /// </summary>
    private static bool TryParse<TChar>(ReadOnlySpan<TChar> text, out MySqlDecimal result)
      where TChar : unmanaged, IBinaryInteger<TChar>
    {
        result = default;
        if (text.IsEmpty)
        {
            return false;
        }

        var sign = uint.CreateTruncating(text[0]);
        var negative = sign == '-';
        if (negative || sign == '+')
        {
            text = text[1..];
        }

        // Below these thresholds, value * 10 + 9 cannot overflow the accumulator.
        const ulong SmallLimit = (ulong.MaxValue - 9) / 10;
        var mediumLimit = (UInt128.MaxValue - 9) / 10;
        ulong small = 0;
        UInt128 medium = 0;
        BigInteger large = default;
        var width = 0;
        var scale = 0;
        var separator = false;
        var digits = 0;
        foreach (var character in text)
        {
            var code = uint.CreateTruncating(character);
            if (code == '.' && !separator)
            {
                separator = true;
                continue;
            }

            var digit = code - '0';
            if (digit > 9)
            {
                return false;
            }

            digits++;
            if (separator)
            {
                scale++;
            }

            switch (width)
            {
                case 0 when small <= SmallLimit:
                    small = (small * 10) + digit;
                    break;
                case 0:
                    medium = ((UInt128)small * 10) + digit;
                    width = 1;
                    break;
                case 1 when medium <= mediumLimit:
                    medium = (medium * 10) + digit;
                    break;
                case 1:
                    large = ((BigInteger)medium * 10) + digit;
                    width = 2;
                    break;
                default:
                    large = (large * 10) + digit;
                    break;
            }
        }

        if (digits == 0 || scale > ScaleMask)
        {
            return false;
        }

        switch (width)
        {
            case 0:
                if (small == 0)
                {
                    result = new MySqlDecimal(0, default, scale);
                    return true;
                }

                result = new MySqlDecimal(
                    small,
                    default,
                    scale | (negative ? NegativeFlag : 0));
                return true;
            case 1:
                result = new MySqlDecimal(
                    medium,
                    default,
                    scale | (negative ? NegativeFlag : 0));
                return true;
            default:
                var signedLarge = negative ? -large : large;
                if (large.GetByteCount(isUnsigned: true) <= 16)
                {
                    result = new MySqlDecimal(
                        (UInt128)large,
                        default,
                        scale | (negative ? NegativeFlag : 0));
                    return true;
                }

                result = new MySqlDecimal(
                    0,
                    signedLarge,
                    scale | LargeFlag | (negative ? NegativeFlag : 0));
                return true;
        }
    }

    /// <summary>Converts the value to <see cref="decimal"/>, failing when it is out of range.</summary>
    public decimal ToDecimal()
    {
        var scale = Scale;
        if (!IsLarge && (uint)scale <= 28 && (_inlineMagnitude >> 96) == 0)
        {
            return new decimal(
                unchecked((int)(uint)_inlineMagnitude),
                unchecked((int)(uint)(_inlineMagnitude >> 32)),
                unchecked((int)(uint)(_inlineMagnitude >> 64)),
                IsNegative,
                (byte)scale);
        }

        return decimal.Parse(ToString(), NumberStyles.Number, CultureInfo.InvariantCulture);
    }

    /// <summary>Converts the value to a common SQL parameter.</summary>
    public static implicit operator SqlValue(MySqlDecimal value) => SqlValue.From(value);

    internal bool TryFormatUtf8(Span<byte> destination, out int bytesWritten)
    {
        if (IsLarge)
        {
            bytesWritten = 0;
            return false;
        }

        Span<byte> rawDigits = stackalloc byte[40];
        _ = _inlineMagnitude.TryFormat(rawDigits, out var digitsLen, default, CultureInfo.InvariantCulture);
        var scale = Scale;
        var negative = IsNegative;
        var signLen = negative ? 1 : 0;
        if (scale == 0)
        {
            var total = signLen + digitsLen;
            if (destination.Length < total)
            {
                bytesWritten = 0;
                return false;
            }

            if (negative)
            {
                destination[0] = (byte)'-';
            }

            rawDigits[..digitsLen].CopyTo(destination[signLen..]);
            bytesWritten = total;
            return true;
        }

        if (digitsLen <= scale)
        {
            var leadingZeros = scale - digitsLen;
            var total = signLen + 2 + scale;
            if (destination.Length < total)
            {
                bytesWritten = 0;
                return false;
            }

            var pos = 0;
            if (negative)
            {
                destination[pos++] = (byte)'-';
            }

            destination[pos++] = (byte)'0';
            destination[pos++] = (byte)'.';
            destination.Slice(pos, leadingZeros).Fill((byte)'0');
            pos += leadingZeros;
            rawDigits[..digitsLen].CopyTo(destination[pos..]);
            bytesWritten = total;
            return true;
        }
        else
        {
            var intDigits = digitsLen - scale;
            var total = signLen + digitsLen + 1;
            if (destination.Length < total)
            {
                bytesWritten = 0;
                return false;
            }

            var pos = 0;
            if (negative)
            {
                destination[pos++] = (byte)'-';
            }

            rawDigits[..intDigits].CopyTo(destination[pos..]);
            pos += intDigits;
            destination[pos++] = (byte)'.';
            rawDigits.Slice(intDigits, scale).CopyTo(destination[pos..]);
            bytesWritten = total;
            return true;
        }
    }

    /// <inheritdoc />
    public override string ToString()
    {
        var scale = Scale;
        if (!IsLarge && scale <= 80)
        {
            Span<char> rawDigits = stackalloc char[40];
            _ = _inlineMagnitude.TryFormat(rawDigits, out var digitsLen, default, CultureInfo.InvariantCulture);
            var negative = IsNegative;
            Span<char> formatted = stackalloc char[128];
            var pos = 0;
            if (negative)
            {
                formatted[pos++] = '-';
            }

            if (scale == 0)
            {
                rawDigits[..digitsLen].CopyTo(formatted[pos..]);
                pos += digitsLen;
                return new string(formatted[..pos]);
            }

            if (digitsLen <= scale)
            {
                formatted[pos++] = '0';
                formatted[pos++] = '.';
                var leadingZeros = scale - digitsLen;
                formatted.Slice(pos, leadingZeros).Fill('0');
                pos += leadingZeros;
                rawDigits[..digitsLen].CopyTo(formatted[pos..]);
                pos += digitsLen;
                return new string(formatted[..pos]);
            }

            var intDigits = digitsLen - scale;
            rawDigits[..intDigits].CopyTo(formatted[pos..]);
            pos += intDigits;
            formatted[pos++] = '.';
            rawDigits.Slice(intDigits, scale).CopyTo(formatted[pos..]);
            pos += scale;
            return new string(formatted[..pos]);
        }

        var isNeg = UnscaledValue.Sign < 0;
        var digits = BigInteger.Abs(UnscaledValue).ToString(CultureInfo.InvariantCulture);
        if (scale != 0)
        {
            if (digits.Length <= scale)
            {
                digits = new string('0', scale - digits.Length + 1) + digits;
            }

            digits = digits.Insert(digits.Length - scale, ".");
        }

        return isNeg ? "-" + digits : digits;
    }
}
