using System.Text;
using Apex.MsSqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class PreLoginFedAuthTarget
{
    private static readonly int[] s_codePages =
    [
        1200, 65001, 437, 850, 874, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258,
        932, 936, 949, 950, 0, 9999,
    ];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            RunPreLogin(data);
            return;
        }

        var control = data[0];
        var body = data[1..];
        switch (control & 0x03)
        {
            case 0:
                RunPreLogin(body);
                break;
            case 1:
                RunFedAuth(body, control);
                break;
            case 2:
                RunCollationHeaderAndDecode(body, unicode: (control & 0x04) != 0);
                break;
            default:
                RunDirectCodePageDecode(body, s_codePages[(control >> 2) % s_codePages.Length]);
                break;
        }
    }

    private static void RunPreLogin(ReadOnlySpan<byte> body)
    {
        try
        {
            var response = TdsPreLogin.Parse(body);
            _ = response.ServerVersion?.ToString();
            _ = response.EncryptionLevel;
            _ = response.MarsSupported;
            _ = response.FederatedAuthenticationRequired;
            _ = response.Nonce.Length;

            // Round-trip Encode -> Parse
            var encoded = TdsPreLogin.Encode(
                response.EncryptionLevel,
                response.FederatedAuthenticationRequired);
            var roundTripped = TdsPreLogin.Parse(encoded);
            if (roundTripped.EncryptionLevel != response.EncryptionLevel ||
                roundTripped.FederatedAuthenticationRequired != response.FederatedAuthenticationRequired)
            {
                throw new InvalidOperationException("TdsPreLogin round-trip mismatch.");
            }
        }
        catch (InvalidDataException)
        {
        }
    }

    private static void RunFedAuth(ReadOnlySpan<byte> body, byte control)
    {
        try
        {
            var info = TdsFedAuth.ParseInfo(body);
            _ = info.StsUrl.Length;
            _ = info.ServicePrincipalName.Length;
        }
        catch (InvalidDataException)
        {
        }

        if (body.Length > 0)
        {
            var split = Math.Min(body.Length, 1 + (control >> 2));
            var token = Encoding.UTF8.GetString(body[..split]);
            var nonce = body[split..].ToArray();
            if (!string.IsNullOrEmpty(token))
            {
                var login = new TdsFedAuthLogin(token, (control & 0x04) != 0, nonce);
                _ = TdsFedAuth.EncodeLoginFeature(login);
                _ = TdsFedAuth.EncodeTokenMessage(login);
                _ = login.ToString();
            }
        }
    }

    private static void RunCollationHeaderAndDecode(ReadOnlySpan<byte> body, bool unicode)
    {
        try
        {
            TdsPayloadReader reader = new(body);
            var collation = TdsCollationCodec.Read(ref reader, unicode);
            _ = collation.Lcid;
            _ = collation.IsUtf8;
            _ = TdsCollationCodec.ResolveCodePage(collation.Info, collation.SortId);

            var remaining = reader.RemainingSpan;
            var decoded = TdsCollationCodec.Decode(remaining, collation.CodePage);
            MsSqlStringCache cache = new(16, 64);
            var first = cache.GetString(remaining, collation.CodePage);
            var second = cache.GetString(remaining, collation.CodePage);
            var third = cache.GetString(remaining, collation.CodePage);
            if (!string.Equals(decoded, first, StringComparison.Ordinal) ||
                !string.Equals(first, second, StringComparison.Ordinal) ||
                !string.Equals(second, third, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("MsSqlStringCache mismatch with TdsCollationCodec.Decode.");
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
    }

    private static void RunDirectCodePageDecode(ReadOnlySpan<byte> body, int codePage)
    {
        try
        {
            _ = TdsCollationCodec.Decode(body, codePage);
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
    }
}
