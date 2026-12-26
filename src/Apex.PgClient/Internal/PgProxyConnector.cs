using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

namespace Apex.PgClient.Internal;

internal static class PgProxyConnector
{
    private static readonly Encoding s_utf8 = new UTF8Encoding(false, true);

    public static async ValueTask<NetworkStream> ConnectAsync(
        Socket socket,
        PgConnectOptions options,
        CancellationToken cancellationToken)
    {
        if (options.Proxy is null)
        {
            await socket.ConnectAsync(CreateTargetEndPoint(options), cancellationToken)
              .ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: false);
        }

        var proxy = options.Proxy;
        await socket.ConnectAsync(
          new DnsEndPoint(proxy.Host, proxy.Port),
          cancellationToken).ConfigureAwait(false);
        NetworkStream stream = new(socket, ownsSocket: false);
        try
        {
            switch (proxy.Type)
            {
                case PgProxyType.HttpConnect:
                    await ConnectHttpAsync(stream, options, proxy, cancellationToken).ConfigureAwait(false);
                    break;
                case PgProxyType.Socks4a:
                    await ConnectSocks4aAsync(stream, options, proxy, cancellationToken).ConfigureAwait(false);
                    break;
                case PgProxyType.Socks5:
                    await ConnectSocks5Async(stream, options, proxy, cancellationToken).ConfigureAwait(false);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(options), "Unknown PostgreSQL proxy type.");
            }

            return stream;
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static EndPoint CreateTargetEndPoint(PgConnectOptions options) =>
            Path.IsPathRooted(options.Host)
        ? new UnixDomainSocketEndPoint(
          Path.Combine(options.Host, $".s.PGSQL.{options.Port}"))
        : new DnsEndPoint(options.Host, options.Port);

    private static readonly SearchValues<char> s_httpConnectForbiddenDelimiters =
        SearchValues.Create(['@', '/', '?', '#', '\\']);
    private static readonly SearchValues<char> s_httpConnectNonHostChars =
        SearchValues.Create([':', '[', ']', '%']);

    internal static void ValidateHttpConnectHost(string host)
    {
        if (string.IsNullOrEmpty(host))
        {
            throw new ArgumentException(
                "PostgreSQL HTTP CONNECT target host cannot be empty.",
                nameof(host));
        }

        foreach (var ch in host)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                throw new ArgumentException(
                    "PostgreSQL HTTP CONNECT target host cannot contain control or whitespace characters.",
                    nameof(host));
            }
        }

        if (host.AsSpan().ContainsAny(s_httpConnectForbiddenDelimiters))
        {
            throw new ArgumentException(
                "PostgreSQL HTTP CONNECT target host cannot contain URI authority or path delimiters.",
                nameof(host));
        }

        if (TryParseUnscopedIPv6(host, out _))
        {
            return;
        }

        if (host.AsSpan().ContainsAny(s_httpConnectNonHostChars))
        {
            throw new ArgumentException(
                "PostgreSQL HTTP CONNECT target host cannot contain ':', '[', ']', or '%' unless it is a valid unscoped IPv6 literal.",
                nameof(host));
        }
    }

    private static bool TryParseUnscopedIPv6(string host, out IPAddress? address)
    {
        var candidate = host.AsSpan();
        if (candidate.Length >= 2 && candidate[0] == '[' && candidate[^1] == ']')
        {
            candidate = candidate[1..^1];
        }

        if (candidate.IndexOfAny('[', ']', '%') >= 0)
        {
            address = null;
            return false;
        }

        if (IPAddress.TryParse(candidate, out address) &&
            address.AddressFamily == AddressFamily.InterNetworkV6 &&
            address.ScopeId == 0)
        {
            return true;
        }

        address = null;
        return false;
    }

    private static async ValueTask ConnectHttpAsync(
        Stream stream,
        PgConnectOptions options,
        PgProxyOptions proxy,
        CancellationToken cancellationToken)
    {
        ValidateHttpConnectHost(options.Host);
        if (options.Port is <= 0 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options),
                options.Port,
                "PostgreSQL HTTP CONNECT target port must be between 1 and 65535.");
        }

        var authority = TryParseUnscopedIPv6(options.Host, out var httpAddress)
          ? $"[{httpAddress}]:{options.Port}"
          : $"{options.Host}:{options.Port}";
        var request = new StringBuilder()
          .Append("CONNECT ").Append(authority)
          .Append(" HTTP/1.1\r\nHost: ").Append(authority)
          .Append("\r\n");
        if (proxy.Username is not null)
        {
            var credentials = Convert.ToBase64String(
              s_utf8.GetBytes(proxy.Username + ":" + (proxy.Password ?? string.Empty)));
            request.Append("Proxy-Authorization: Basic ").Append(credentials).Append("\r\n");
        }

        request.Append("\r\n");
        await stream.WriteAsync(s_utf8.GetBytes(request.ToString()), cancellationToken)
          .ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        var response = new byte[16 * 1024];
        var length = 0;
        var headersComplete = false;
        while (length < response.Length)
        {
            var read = await stream.ReadAsync(response.AsMemory(length, 1), cancellationToken)
              .ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("HTTP proxy closed during CONNECT.");
            }

            length += read;
            if (length >= 4 &&
                response[length - 4] == '\r' &&
                response[length - 3] == '\n' &&
                response[length - 2] == '\r' &&
                response[length - 1] == '\n')
            {
                headersComplete = true;
                break;
            }
        }

        if (!headersComplete)
        {
            throw new InvalidDataException("HTTP proxy CONNECT response headers exceed 16 KB.");
        }

        var statusLine = Encoding.Latin1.GetString(response, 0, length).Split("\r\n", 2)[0];
        if (!statusLine.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) ||
            statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries).ElementAtOrDefault(1) != "200")
        {
            throw new IOException($"HTTP proxy CONNECT failed: {statusLine}");
        }
    }

    private static void ValidateSocks4aField(string value, string paramName)
    {
        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "SOCKS4a proxy fields cannot contain NUL characters.",
                paramName);
        }
    }

    private static async ValueTask ConnectSocks4aAsync(
        Stream stream,
        PgConnectOptions options,
        PgProxyOptions proxy,
        CancellationToken cancellationToken)
    {
        ValidateSocks4aField(options.Host, nameof(options));
        if (proxy.Username is not null)
        {
            ValidateSocks4aField(proxy.Username, nameof(proxy));
        }

        var host = s_utf8.GetBytes(options.Host);
        var user = s_utf8.GetBytes(proxy.Username ?? string.Empty);
        var request = new byte[10 + user.Length + host.Length];
        request[0] = 4;
        request[1] = 1;
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(2), checked((ushort)options.Port));
        request[7] = 1;
        user.CopyTo(request, 8);
        host.CopyTo(request, 9 + user.Length);
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        var response = new byte[8];
        await stream.ReadExactlyAsync(response, cancellationToken).ConfigureAwait(false);
        if (response[0] != 0 || response[1] != 90)
        {
            throw new IOException(
                $"SOCKS4a proxy rejected the connection with version {response[0]} and status {response[1]}.");
        }
    }

    private static async ValueTask ConnectSocks5Async(
        Stream stream,
        PgConnectOptions options,
        PgProxyOptions proxy,
        CancellationToken cancellationToken)
    {
        var authenticate = proxy.Username is not null;
        var greeting = authenticate
          ? new byte[] { 5, 2, 0, 2 }
          : new byte[] { 5, 1, 0 };
        await stream.WriteAsync(greeting, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        var selection = new byte[2];
        await stream.ReadExactlyAsync(selection, cancellationToken).ConfigureAwait(false);
        if (selection[0] != 5 || selection[1] == 0xFF)
        {
            throw new IOException("SOCKS5 proxy did not accept an authentication method.");
        }

        if (selection[1] == 2)
        {
            if (!authenticate)
            {
                throw new AuthenticationException(
                    "SOCKS5 proxy selected username/password authentication when no credentials were offered.");
            }

            await AuthenticateSocks5Async(stream, proxy, cancellationToken).ConfigureAwait(false);
        }
        else if (selection[1] != 0)
        {
            throw new IOException($"SOCKS5 proxy selected unsupported method {selection[1]}.");
        }

        byte addressType;
        byte[] host;
        if (IPAddress.TryParse(options.Host, out var address))
        {
            host = address.GetAddressBytes();
            addressType = address.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
        }
        else
        {
            host = s_utf8.GetBytes(options.Host);
            addressType = 3;
        }

        if (addressType == 3 && host.Length > byte.MaxValue)
        {
            throw new ArgumentException("SOCKS5 target host is too long.", nameof(options));
        }

        var addressPrefixLength = addressType == 3 ? 1 : 0;
        var request = new byte[6 + addressPrefixLength + host.Length];
        request[0] = 5;
        request[1] = 1;
        request[2] = 0;
        request[3] = addressType;
        var addressOffset = 4;
        if (addressType == 3)
        {
            request[addressOffset++] = checked((byte)host.Length);
        }

        host.CopyTo(request, addressOffset);
        BinaryPrimitives.WriteUInt16BigEndian(
          request.AsSpan(addressOffset + host.Length),
          checked((ushort)options.Port));
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        var header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        if (header[0] != 5 || header[1] != 0)
        {
            throw new IOException($"SOCKS5 proxy rejected the connection with status {header[1]}.");
        }

        var addressLength = header[3] switch
        {
            1 => 4,
            4 => 16,
            3 => await ReadLengthAsync(stream, cancellationToken).ConfigureAwait(false),
            _ => throw new IOException($"SOCKS5 proxy returned unknown address type {header[3]}."),
        };
        var addressAndPort = new byte[addressLength + 2];
        await stream.ReadExactlyAsync(addressAndPort, cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask AuthenticateSocks5Async(
        Stream stream,
        PgProxyOptions proxy,
        CancellationToken cancellationToken)
    {
        var username = s_utf8.GetBytes(proxy.Username ?? string.Empty);
        var password = s_utf8.GetBytes(proxy.Password ?? string.Empty);
        if (username.Length > byte.MaxValue || password.Length > byte.MaxValue)
        {
            throw new ArgumentException("SOCKS5 proxy credentials are too long.", nameof(proxy));
        }

        var request = new byte[3 + username.Length + password.Length];
        request[0] = 1;
        request[1] = checked((byte)username.Length);
        username.CopyTo(request, 2);
        request[2 + username.Length] = checked((byte)password.Length);
        password.CopyTo(request, 3 + username.Length);
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        var response = new byte[2];
        await stream.ReadExactlyAsync(response, cancellationToken).ConfigureAwait(false);
        if (response[0] != 1 || response[1] != 0)
        {
            throw new AuthenticationException("SOCKS5 proxy authentication failed.");
        }
    }

    private static async ValueTask<int> ReadLengthAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        var length = new byte[1];
        await stream.ReadExactlyAsync(length, cancellationToken).ConfigureAwait(false);
        return length[0];
    }
}
