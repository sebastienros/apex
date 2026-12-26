using System.Security.Authentication;
using System.Text;
using Apex.PgClient.Internal;

namespace Apex.PgClient.Fuzz.Targets;

internal static class ScramAuthTarget
{
    private static readonly byte[] s_channelBindingBytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var selector = data[0];
        var flags = data[1];
        var payload = data[2..];

        switch (selector % 7)
        {
            case 0:
                RunScramRaw(payload, flags);
                break;
            case 1:
                RunScramNoncePrefixed(payload, flags);
                break;
            case 2:
                RunSelectSaslMechanism(payload, flags);
                break;
            case 3:
                RunValidateHttpConnectHost(payload);
                break;
            case 4:
                RunProxyHttp(payload, flags);
                break;
            case 5:
                RunProxySocks4a(payload, flags);
                break;
            case 6:
                RunProxySocks5(payload, flags);
                break;
        }
    }

    private static void RunScramRaw(ReadOnlySpan<byte> payload, byte flags)
    {
        var split = payload.IndexOf((byte)0);
        var firstPart = split >= 0 ? payload[..split] : payload;
        var secondPart = split >= 0 ? payload[(split + 1)..] : payload;
        var serverFirst = Encoding.UTF8.GetString(firstPart);
        var serverFinal = Encoding.UTF8.GetString(secondPart);

        var cb = (flags & 1) != 0 ? s_channelBindingBytes : null;
        var advertise = (flags & 2) != 0;
        var client = new PgScramClient("user=test,name", "secretpass", cb, advertise);
        _ = client.ClientFirstMessage;

        try
        {
            _ = client.HandleServerFirst(serverFirst);
        }
        catch (Exception ex) when (ex is InvalidDataException or FormatException)
        {
        }

        try
        {
            client.HandleServerFinal(serverFinal);
        }
        catch (Exception ex) when (ex is InvalidDataException or FormatException)
        {
        }
    }

    private static void RunScramNoncePrefixed(ReadOnlySpan<byte> payload, byte flags)
    {
        var split = payload.IndexOf((byte)0);
        var firstPart = split >= 0 ? payload[..split] : payload;
        var secondPart = split >= 0 ? payload[(split + 1)..] : ReadOnlySpan<byte>.Empty;

        var cb = (flags & 1) != 0 ? s_channelBindingBytes : null;
        var advertise = (flags & 2) != 0;
        var client = new PgScramClient("alice", "s3cr3t", cb, advertise);
        var firstMsg = client.ClientFirstMessage;
        var nonceIdx = firstMsg.IndexOf(",r=", StringComparison.Ordinal);
        var clientNonce = firstMsg[(nonceIdx + 3)..];

        var serverFirst = $"r={clientNonce}{Encoding.UTF8.GetString(firstPart)}";
        try
        {
            _ = client.HandleServerFirst(serverFirst);
        }
        catch (Exception ex) when (ex is InvalidDataException or FormatException)
        {
        }

        if (!secondPart.IsEmpty)
        {
            try
            {
                client.HandleServerFinal(Encoding.UTF8.GetString(secondPart));
            }
            catch (Exception ex) when (ex is InvalidDataException or FormatException)
            {
            }
        }
    }

    private static void RunSelectSaslMechanism(ReadOnlySpan<byte> payload, byte flags)
    {
        var binding = (flags & 3) switch
        {
            0 => PgChannelBinding.Disable,
            1 => PgChannelBinding.Prefer,
            _ => PgChannelBinding.Require,
        };
        var secure = (flags & 4) != 0;
        var cb = (flags & 8) != 0 ? s_channelBindingBytes : null;

        var options = new PgConnectOptions { ChannelBinding = binding };
        using var stream = new FuzzDuplexStream([]);
        var conn = PgInternals.CreateInMemoryConnection(options, stream, secure, cb);
        try
        {
            PgPayloadReader reader = new(payload);
            try
            {
                _ = PgInternals.SelectSaslMechanism(conn, ref reader);
            }
            catch (Exception ex) when (ex is InvalidDataException or AuthenticationException or NotSupportedException)
            {
            }
        }
        finally
        {
            conn.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static void RunValidateHttpConnectHost(ReadOnlySpan<byte> payload)
    {
        var host = Encoding.UTF8.GetString(payload);
        try
        {
            PgProxyConnector.ValidateHttpConnectHost(host);
        }
        catch (ArgumentException ex) when (ex.GetType() == typeof(ArgumentException))
        {
        }
    }

    private static void RunProxyHttp(ReadOnlySpan<byte> payload, byte flags)
    {
        var chunkMode = flags & 7;
        var withAuth = (flags & 8) != 0;
        var ipv6 = (flags & 16) != 0;
        var options = new PgConnectOptions
        {
            Host = ipv6 ? "::1" : "db.internal",
            Port = 5432,
        };
        var proxy = new PgProxyOptions
        {
            Type = PgProxyType.HttpConnect,
            Host = "proxy.internal",
            Port = 3128,
            Username = withAuth ? "proxyuser" : null,
            Password = withAuth ? "proxypass" : null,
        };
        using var stream = new FuzzDuplexStream(payload, chunkMode);
        try
        {
            PgInternals.ConnectHttpAsync(stream, options, proxy, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or EndOfStreamException or AuthenticationException)
        {
        }
    }

    private static void RunProxySocks4a(ReadOnlySpan<byte> payload, byte flags)
    {
        var chunkMode = flags & 7;
        var options = new PgConnectOptions { Host = "db.internal", Port = 5432 };
        var proxy = new PgProxyOptions
        {
            Type = PgProxyType.Socks4a,
            Host = "proxy.internal",
            Port = 1080,
            Username = (flags & 8) != 0 ? "user" : null,
        };
        using var stream = new FuzzDuplexStream(payload, chunkMode);
        try
        {
            PgInternals.ConnectSocks4aAsync(stream, options, proxy, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or EndOfStreamException or AuthenticationException)
        {
        }
    }

    private static void RunProxySocks5(ReadOnlySpan<byte> payload, byte flags)
    {
        var chunkMode = flags & 7;
        var withAuth = (flags & 8) != 0;
        var host = (flags & 48) switch
        {
            16 => "127.0.0.1",
            32 => "::1",
            _ => "db.internal",
        };
        var options = new PgConnectOptions { Host = host, Port = 5432 };
        var proxy = new PgProxyOptions
        {
            Type = PgProxyType.Socks5,
            Host = "proxy.internal",
            Port = 1080,
            Username = withAuth ? "proxyuser" : null,
            Password = withAuth ? "proxypass" : null,
        };
        using var stream = new FuzzDuplexStream(payload, chunkMode);
        try
        {
            PgInternals.ConnectSocks5Async(stream, options, proxy, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or EndOfStreamException or AuthenticationException)
        {
        }
    }
}
