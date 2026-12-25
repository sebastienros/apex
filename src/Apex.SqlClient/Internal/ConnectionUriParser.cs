using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Apex.SqlClient.Internal;

internal readonly record struct ParsedConnectionUri(
    string Scheme,
    string Host,
    int? Port,
    string Path,
    string UserInfo,
    string Query);

/// <summary>
/// Lightweight URI parser for database connection URIs (<c>scheme://[userinfo@]host[:port][/path][?query]</c>)
/// that avoids rooting <c>System.Private.Uri</c> in NativeAOT binaries.
/// </summary>
internal static class ConnectionUriParser
{
    internal static bool TryParse(string value, out ParsedConnectionUri result)
    {
        result = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var span = value.AsSpan().Trim();
        var schemeEnd = span.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd <= 0 || !IsValidScheme(span[..schemeEnd]))
        {
            return false;
        }

        var scheme = ToLowerAscii(span[..schemeEnd]);
        var remainder = span[(schemeEnd + 3)..];

        var fragmentIndex = remainder.IndexOf('#');
        if (fragmentIndex >= 0)
        {
            remainder = remainder[..fragmentIndex];
        }

        ReadOnlySpan<char> query = default;
        var queryIndex = remainder.IndexOf('?');
        if (queryIndex >= 0)
        {
            query = remainder[queryIndex..];
            remainder = remainder[..queryIndex];
        }

        ReadOnlySpan<char> authority;
        ReadOnlySpan<char> path;
        var pathIndex = remainder.IndexOf('/');
        if (pathIndex >= 0)
        {
            authority = remainder[..pathIndex];
            path = remainder[pathIndex..];
        }
        else
        {
            authority = remainder;
            path = "/";
        }

        ReadOnlySpan<char> userInfo = default;
        ReadOnlySpan<char> hostPort = authority;
        var atIndex = authority.IndexOf('@');
        if (atIndex >= 0)
        {
            if (authority[(atIndex + 1)..].IndexOf('@') >= 0)
            {
                return false;
            }

            userInfo = authority[..atIndex];
            hostPort = authority[(atIndex + 1)..];
        }

        if (!TryParseHostAndPort(hostPort, out var host, out var port))
        {
            return false;
        }

        result = new ParsedConnectionUri(
          scheme,
          host,
          port,
          path.ToString(),
          userInfo.ToString(),
          query.ToString());
        return true;
    }

    internal static string UnescapeDataString(ReadOnlySpan<char> value, bool plusAsSpace = false)
    {
        var hasPercent = value.IndexOf('%') >= 0;
        var hasPlus = plusAsSpace && value.IndexOf('+') >= 0;
        if (!hasPercent && !hasPlus)
        {
            return value.ToString();
        }

        if (!hasPercent)
        {
            return string.Create(
              value.Length,
              value,
              static (destination, source) =>
              {
                  for (var i = 0; i < source.Length; i++)
                  {
                      destination[i] = source[i] == '+' ? ' ' : source[i];
                  }
              });
        }

        StringBuilder builder = new(value.Length);
        Span<byte> stackBytes = stackalloc byte[128];
        byte[]? rentedBytes = null;
        try
        {
            var byteCount = 0;
            var i = 0;
            while (i < value.Length)
            {
                if (value[i] == '%' &&
                    i + 2 < value.Length &&
                    TryParseHexByte(value[i + 1], value[i + 2], out var decoded))
                {
                    if (rentedBytes is null)
                    {
                        if (byteCount == stackBytes.Length)
                        {
                            rentedBytes = ArrayPool<byte>.Shared.Rent(stackBytes.Length * 2);
                            stackBytes.CopyTo(rentedBytes);
                            rentedBytes[byteCount++] = decoded;
                        }
                        else
                        {
                            stackBytes[byteCount++] = decoded;
                        }
                    }
                    else
                    {
                        if (byteCount == rentedBytes.Length)
                        {
                            var bigger = ArrayPool<byte>.Shared.Rent(rentedBytes.Length * 2);
                            rentedBytes.AsSpan(0, byteCount).CopyTo(bigger);
                            ArrayPool<byte>.Shared.Return(rentedBytes);
                            rentedBytes = bigger;
                        }

                        rentedBytes[byteCount++] = decoded;
                    }

                    i += 3;
                    continue;
                }

                if (byteCount > 0)
                {
                    var utf8 = rentedBytes is null
                      ? stackBytes[..byteCount]
                      : rentedBytes.AsSpan(0, byteCount);
                    AppendUtf8(builder, utf8);
                    byteCount = 0;
                }

                var ch = value[i++];
                builder.Append(plusAsSpace && ch == '+' ? ' ' : ch);
            }

            if (byteCount > 0)
            {
                var utf8 = rentedBytes is null
                  ? stackBytes[..byteCount]
                  : rentedBytes.AsSpan(0, byteCount);
                AppendUtf8(builder, utf8);
            }

            return builder.ToString();
        }
        finally
        {
            if (rentedBytes is not null)
            {
                ArrayPool<byte>.Shared.Return(rentedBytes);
            }
        }
    }

    private static void AppendUtf8(StringBuilder builder, ReadOnlySpan<byte> utf8)
    {
        var charCount = Encoding.UTF8.GetCharCount(utf8);
        if (charCount <= 128)
        {
            Span<char> chars = stackalloc char[charCount];
            Encoding.UTF8.GetChars(utf8, chars);
            builder.Append(chars);
            return;
        }

        var rented = ArrayPool<char>.Shared.Rent(charCount);
        try
        {
            var written = Encoding.UTF8.GetChars(utf8, rented);
            builder.Append(rented, 0, written);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(rented);
        }
    }

    private static bool TryParseHostAndPort(
        ReadOnlySpan<char> hostPort,
        out string host,
        out int? port)
    {
        host = string.Empty;
        port = null;
        if (hostPort.IsEmpty)
        {
            return true;
        }

        if (hostPort[0] == '[')
        {
            var closeBracket = hostPort.IndexOf(']');
            if (closeBracket <= 1)
            {
                return false;
            }

            var ipv6Span = hostPort[1..closeBracket];
            if (!IPAddress.TryParse(ipv6Span, out var ip) ||
                ip.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }

            var rest = hostPort[(closeBracket + 1)..];
            if (!rest.IsEmpty)
            {
                if (rest[0] != ':' || !TryParsePort(rest[1..], out port))
                {
                    return false;
                }
            }

            host = ipv6Span.ToString();
            return true;
        }

        var colonIndex = hostPort.IndexOf(':');
        ReadOnlySpan<char> hostSpan;
        if (colonIndex >= 0)
        {
            if (hostPort[(colonIndex + 1)..].IndexOf(':') >= 0)
            {
                return false;
            }

            hostSpan = hostPort[..colonIndex];
            if (!TryParsePort(hostPort[(colonIndex + 1)..], out port))
            {
                return false;
            }
        }
        else
        {
            hostSpan = hostPort;
        }

        for (var i = 0; i < hostSpan.Length; i++)
        {
            var ch = hostSpan[i];
            if (ch <= 0x20 || ch is '[' or ']' or '\\' or '/' or '?' or '#' or '@')
            {
                return false;
            }
        }

        host = ToLowerAscii(hostSpan);
        return true;
    }

    private static bool TryParsePort(ReadOnlySpan<char> portSpan, out int? port)
    {
        port = null;
        if (portSpan.IsEmpty)
        {
            return true;
        }

        for (var i = 0; i < portSpan.Length; i++)
        {
            if (!char.IsAsciiDigit(portSpan[i]))
            {
                return false;
            }
        }

        if (!ushort.TryParse(
              portSpan,
              NumberStyles.None,
              CultureInfo.InvariantCulture,
              out var parsed))
        {
            return false;
        }

        port = parsed;
        return true;
    }

    private static bool IsValidScheme(ReadOnlySpan<char> scheme)
    {
        if (scheme.IsEmpty || !char.IsAsciiLetter(scheme[0]))
        {
            return false;
        }

        for (var i = 1; i < scheme.Length; i++)
        {
            var ch = scheme[i];
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('+' or '-' or '.'))
            {
                return false;
            }
        }

        return true;
    }

    private static string ToLowerAscii(ReadOnlySpan<char> value)
    {
        var hasUpper = false;
        for (var i = 0; i < value.Length; i++)
        {
            if (char.IsAsciiLetterUpper(value[i]))
            {
                hasUpper = true;
                break;
            }
        }

        if (!hasUpper)
        {
            return value.ToString();
        }

        return string.Create(
          value.Length,
          value,
          static (destination, source) =>
          {
              for (var i = 0; i < source.Length; i++)
              {
                  var ch = source[i];
                  destination[i] = char.IsAsciiLetterUpper(ch) ? (char)(ch | 0x20) : ch;
              }
          });
    }

    private static bool TryParseHexByte(char hi, char lo, out byte value)
    {
        var h = ParseHexNibble(hi);
        var l = ParseHexNibble(lo);
        if ((h | l) < 0)
        {
            value = 0;
            return false;
        }

        value = (byte)((h << 4) | l);
        return true;
    }

    private static int ParseHexNibble(char ch) => ch switch
    {
        >= '0' and <= '9' => ch - '0',
        >= 'a' and <= 'f' => ch - 'a' + 10,
        >= 'A' and <= 'F' => ch - 'A' + 10,
        _ => -1,
    };
}
