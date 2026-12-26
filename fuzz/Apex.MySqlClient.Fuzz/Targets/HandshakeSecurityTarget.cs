using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Apex.MySqlClient.Fuzz.Helpers;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient.Fuzz.Targets;

/// <summary>
/// Adversarial security and protocol-invariant fuzzer for <c>MySqlConnection.Handshake.cs</c>.
/// Drives scripted/repeating adversarial server streams (never relying on finite EOF!) with a
/// unique canary password and strict protocol oracles across:
/// <list type="bullet">
///   <item>Mode 0: Scripted/repeating adversarial auth streams (round-cap DoS bound, canary leak scanner, pinning, bearer token, RSA PEM loops).</item>
///   <item>Mode 1: Dedicated unsolicited <c>0x01 0x04</c> over TLS &amp; pinned <c>AuthSwitchRequest</c> downgrade matrix.</item>
///   <item>Mode 2: Fuzzed <c>SessionVariables</c> injection/validation (including post-connect mutation) &amp; <c>HandleCompletionPacket</c> strict header enforcement.</item>
///   <item>Mode 3: End-to-end <see cref="MySqlSslMode.Preferred"/> fallback over loopback TCP with <c>AllowCleartextPassword</c> and once-only <c>AuthenticationProvider</c> oracle.</item>
/// </list>
/// </summary>
internal static class HandshakeSecurityTarget
{
    internal const string CanaryPassword = "APEX_CANARY_SECRET_9941!";
    private static readonly byte[] s_canaryBytes = Encoding.UTF8.GetBytes(CanaryPassword);
    private static readonly Encoding s_strictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly string s_validRsaPem = CreateValidRsaPem();
    private static readonly byte[] s_certificatePfx = CreateCertificatePfx();
    private static readonly Lazy<LoopbackHandshakeServer> s_loopbackServer = new(static () => new LoopbackHandshakeServer());

    private const int MaxExpectedAuthRounds = 8;
    private const int HardDeliveryLimit = 12;

    private static readonly byte[] s_defaultNonce =
    [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    ];

    private static readonly string[] s_knownPlugins =
    [
        MySqlProtocol.NativePasswordPlugin,
        MySqlProtocol.CachingSha2PasswordPlugin,
        MySqlProtocol.Sha256PasswordPlugin,
        MySqlProtocol.ClearPasswordPlugin,
        "mysql_old_password",
        "auth_ed25519",
        "caching_sha2_password ",
        string.Empty,
    ];

    private static readonly string[] s_sessionVarValidNames =
    [
        "sql_mode",
        "wait_timeout",
        "time_zone",
        "max_execution_time",
        "net_read_timeout",
        "autocommit",
        "tx_isolation",
        "A_1_b_2",
    ];

    private static readonly string[] s_sessionVarInvalidNames =
    [
        "",
        "sql_mode; SELECT 1",
        "sql_mode=1, GLOBAL x",
        "GLOBAL sql_mode",
        "@@GLOBAL.sql_mode",
        "`sql_mode`",
        "sql-mode",
        "sql_mode\0",
        "sql_mode\n",
        "sql_mode ",
    ];

    private static readonly string[] s_sessionVarValidValues =
    [
        "'STRICT_TRANS_TABLES'",
        "'STRICT_TRANS_TABLES,NO_ZERO_DATE'",
        "''",
        "0",
        "1",
        "-1",
        "ON",
        "OFF",
        "DEFAULT",
        "@@sql_mode",
        "@@SESSION.sql_mode",
        "'+00:00'",
        "'a''b'",
        "CONCAT(@@sql_mode, ',STRICT_TRANS_TABLES')",
        "COALESCE('a', 'b')",
    ];

    private static readonly string[] s_sessionVarAttackValues =
    [
        "1; SELECT 1",
        "'STRICT_TRANS_TABLES'; SELECT 1",
        "1, GLOBAL max_connections=1",
        "'x', PERSIST max_connections=1",
        "1, @@GLOBAL.super_read_only=0",
        "1 -- comment",
        "1 /* comment */",
        "1 # comment",
        "1\nSELECT 1",
        "1\r\n",
        "1\0",
        "'a\0b'",
        "'a\nb'",
        "'a\\'; SELECT 1'",
        "'unterminated",
        "\"unterminated",
        "CONCAT(1, 2",
        "1), GLOBAL max_connections=1",
        "`sql_mode`",
        "1 */",
        "",
        "   ",
    ];

    private const MySqlCapabilities BaseCapabilities =
        MySqlCapabilities.LongPassword |
        MySqlCapabilities.LongFlag |
        MySqlCapabilities.Protocol41 |
        MySqlCapabilities.Transactions |
        MySqlCapabilities.SecureConnection |
        MySqlCapabilities.PluginAuth |
        MySqlCapabilities.PluginAuthLengthEncodedClientData |
        MySqlCapabilities.MultiResults |
        MySqlCapabilities.PreparedStatementMultiResults |
        MySqlCapabilities.DeprecateEof |
        MySqlCapabilities.ConnectWithDatabase |
        MySqlCapabilities.FoundRows;

    private static string CreateValidRsaPem()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportSubjectPublicKeyInfoPem();
    }

    private static byte[] CreateCertificatePfx()
    {
        using var rsa = RSA.Create(2048);
        CertificateRequest request = new(
            "CN=localhost",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder names = new();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, critical: true));
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(1));
        return certificate.Export(X509ContentType.Pfx);
    }

    private static X509Certificate2 CreateCertificate() =>
        X509CertificateLoader.LoadPkcs12(s_certificatePfx, password: null);

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var mode = data[0] & 0x03;
        var body = data[1..];

        switch (mode)
        {
            case 0:
                RunScriptedAuthAttack(body);
                break;
            case 1:
                RunUnsolicitedAndPinningMatrix(body);
                break;
            case 2:
                RunSessionVariablesAndCompletionFuzz(body);
                break;
            default:
                RunPreferredTlsFallbackAndProviderOracle(body);
                break;
        }
    }

    // -------------------------------------------------------------------------
    // Mode 0: Scripted/repeating adversarial auth stream + strict security oracles
    // -------------------------------------------------------------------------

    private static void RunScriptedAuthAttack(ReadOnlySpan<byte> body)
    {
        if (body.Length < 3)
        {
            return;
        }

        var cfg0 = body[0];
        var cfg1 = body[1];
        var scriptBytes = body[2..];

        var pluginOption = MapAuthPlugin(cfg0 & 0x07);
        var isSecure = (cfg0 & 0x08) != 0;
        var allowCleartext = (cfg0 & 0x10) != 0;
        var allowPubKey = (cfg0 & 0x20) != 0;
        var usePresetKey = (cfg0 & 0x40) != 0;
        var authMethod = (cfg0 & 0x80) != 0 ? SqlAuthenticationMethod.BearerToken : SqlAuthenticationMethod.Password;

        var greetingPlugin = SelectPluginName(cfg1 & 0x07, scriptBytes);
        var caps = BuildNegotiatedCapabilities((cfg1 >> 3) & 0x03, isSecure);
        var includeExtraAttrs = (cfg1 & 0x20) != 0;
        var chunkSize = ((cfg1 >> 6) & 0x03) switch
        {
            0 => 1,
            1 => 7,
            2 => 64,
            _ => 4096,
        };

        var script = DecodeAuthScript(scriptBytes, out var loopTail);
        var options = BuildConnectOptions(
            pluginOption,
            isSecure,
            allowCleartext,
            allowPubKey,
            usePresetKey,
            includeExtraAttrs);

        var handshake = new MySqlHandshake(
            "8.4.2-adversarial",
            connectionId: 42,
            [.. s_defaultNonce],
            caps,
            greetingPlugin,
            sequence: 0);

        ExecuteAuthScenarioWithOracles(options, handshake, isSecure, caps, authMethod, chunkSize, script, loopTail);
    }

    // -------------------------------------------------------------------------
    // Mode 1: Focused unsolicited 0x01 0x04 & pinned AuthSwitchRequest matrix
    // -------------------------------------------------------------------------

    private static void RunUnsolicitedAndPinningMatrix(ReadOnlySpan<byte> body)
    {
        if (body.Length < 3)
        {
            return;
        }

        var cfg0 = body[0];
        var cfg1 = body[1];
        var tail = body[2..];

        var scenario = cfg0 & 0x07;
        var isSecure = (cfg0 & 0x08) != 0;
        var allowCleartext = (cfg0 & 0x10) != 0;
        var allowPubKey = (cfg0 & 0x20) != 0;
        var usePresetKey = (cfg0 & 0x40) != 0;
        var repeatForever = (cfg0 & 0x80) != 0;

        MySqlAuthenticationPlugin pluginOption;
        string greetingPlugin;
        List<ServerAuthStep> steps = [];

        switch (scenario)
        {
            case 0: // Unsolicited 0x01 0x04 over TLS (!AllowCleartextPassword) with mysql_native_password
                isSecure = true;
                allowCleartext = false;
                pluginOption = (cfg1 & 1) == 0 ? MySqlAuthenticationPlugin.Default : MySqlAuthenticationPlugin.NativePassword;
                greetingPlugin = MySqlProtocol.NativePasswordPlugin;
                steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                break;

            case 1: // Unsolicited 0x01 0x04 over TLS (!AllowCleartextPassword) with sha256_password
                isSecure = true;
                allowCleartext = false;
                pluginOption = (cfg1 & 1) == 0 ? MySqlAuthenticationPlugin.Default : MySqlAuthenticationPlugin.Sha256Password;
                greetingPlugin = MySqlProtocol.Sha256PasswordPlugin;
                steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                break;

            case 2: // caching_sha2_password + repeating 0x01 0x04 / 0x01 0x03 / PEM loop
                pluginOption = (cfg1 & 1) == 0 ? MySqlAuthenticationPlugin.CachingSha2Password : MySqlAuthenticationPlugin.Default;
                greetingPlugin = MySqlProtocol.CachingSha2PasswordPlugin;
                var kind = (cfg1 >> 1) & 0x03;
                if (kind == 0)
                {
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFastSuccess]));
                    repeatForever = true;
                }
                else if (kind == 1)
                {
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                    repeatForever = true;
                }
                else if (kind == 2)
                {
                    // Full auth -> PEM -> Full auth -> PEM loop!
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, .. Encoding.ASCII.GetBytes(s_validRsaPem), 0x00]));
                    repeatForever = true;
                }
                else
                {
                    // FastSuccess then OK vs FastSuccess then FullAuth then OK
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFastSuccess]));
                    if ((cfg1 & 0x10) != 0)
                    {
                        steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                    }

                    steps.Add(new ServerAuthStep(BuildOkPacket(MySqlServerStatus.AutoCommit)));
                }

                break;

            case 3: // Pinned plugin + AuthSwitchRequest (0xFE) to DIFFERENT or SAME plugin
                pluginOption = ((cfg1 & 0x03) + 1) switch
                {
                    1 => MySqlAuthenticationPlugin.NativePassword,
                    2 => MySqlAuthenticationPlugin.CachingSha2Password,
                    3 => MySqlAuthenticationPlugin.Sha256Password,
                    _ => MySqlAuthenticationPlugin.ClearPassword,
                };
                greetingPlugin = s_knownPlugins[(cfg1 >> 2) & 0x03];
                var switchTarget = (cfg1 & 0x80) != 0
                    ? null // 1-byte [0xFE] legacy switch -> mysql_native_password!
                    : SelectPluginName((cfg1 >> 4) & 0x07, tail);
                steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(switchTarget, tail)));
                if ((cfg1 & 0x40) == 0)
                {
                    steps.Add(new ServerAuthStep(BuildOkPacket(MySqlServerStatus.AutoCommit)));
                }

                break;

            case 4: // AuthSwitchRequest -> then unsolicited 0x01 0x04!
                pluginOption = MapAuthPlugin(cfg1 & 0x07);
                greetingPlugin = MySqlProtocol.CachingSha2PasswordPlugin;
                var firstSwitch = s_knownPlugins[(cfg1 >> 3) & 0x03];
                steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(firstSwitch, tail)));
                steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                break;

            case 5: // Unsolicited 0x01 <valid PEM> when NOT awaiting public key
                pluginOption = MapAuthPlugin(cfg1 & 0x07);
                greetingPlugin = s_knownPlugins[(cfg1 >> 3) & 0x03];
                steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, .. Encoding.ASCII.GetBytes(s_validRsaPem), 0x00]));
                break;

            case 6: // Repeating AuthSwitchRequest loop (endless 0xFE)
                pluginOption = MapAuthPlugin(cfg1 & 0x07);
                greetingPlugin = pluginOption switch
                {
                    MySqlAuthenticationPlugin.CachingSha2Password => MySqlProtocol.CachingSha2PasswordPlugin,
                    MySqlAuthenticationPlugin.Sha256Password => MySqlProtocol.Sha256PasswordPlugin,
                    MySqlAuthenticationPlugin.ClearPassword => MySqlProtocol.ClearPasswordPlugin,
                    _ => MySqlProtocol.NativePasswordPlugin,
                };
                steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(greetingPlugin, tail)));
                repeatForever = true;
                break;

            default: // Fuzzed raw continuation / switch / header packet after valid greeting
                pluginOption = MapAuthPlugin(cfg1 & 0x07);
                greetingPlugin = s_knownPlugins[(cfg1 >> 3) & 0x03];
                steps.Add(new ServerAuthStep(tail.Length > 0 ? tail[..Math.Min(tail.Length, 256)].ToArray() : []));
                if (tail.Length > 2)
                {
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                }

                break;
        }

        var caps = BaseCapabilities | (isSecure ? MySqlCapabilities.Ssl : MySqlCapabilities.None);
        var options = BuildConnectOptions(
            pluginOption,
            isSecure,
            allowCleartext,
            allowPubKey,
            usePresetKey,
            includeExtraAttrs: false);

        var handshake = new MySqlHandshake(
            "8.4.2-matrix",
            connectionId: 77,
            [.. s_defaultNonce],
            caps,
            greetingPlugin,
            sequence: 0);

        var authMethod = (scenario == 3 && pluginOption == MySqlAuthenticationPlugin.ClearPassword && (cfg1 & 0x40) != 0)
            ? SqlAuthenticationMethod.BearerToken
            : SqlAuthenticationMethod.Password;

        ExecuteAuthScenarioWithOracles(options, handshake, isSecure, caps, authMethod, chunkSize: 19, steps, repeatForever);
    }

    private static void ExecuteAuthScenarioWithOracles(
        MySqlConnectOptions options,
        MySqlHandshake handshake,
        bool isSecure,
        MySqlCapabilities capabilities,
        SqlAuthenticationMethod authMethod,
        int chunkSize,
        List<ServerAuthStep> script,
        bool loopTail)
    {
        if (script.Count == 0)
        {
            script.Add(new ServerAuthStep(BuildOkPacket(MySqlServerStatus.AutoCommit)));
        }

        using var stream = new AdversarialAuthServerStream(script, loopTail, chunkSize, initialSequence: 2);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var conn = MySqlWireAccessors.CreateConnection(
            options,
            socket,
            stream,
            isSecure,
            capabilities,
            authMethod);

        Exception? caught = null;
        try
        {
            MySqlWireAccessors.SetServerVersion(conn, MySqlConnection.ParseServerVersion(handshake.ServerVersion));
            MySqlWireAccessors.AuthenticateAsync(conn, handshake, (byte)(handshake.Sequence + 1), CancellationToken.None)
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(2))
                .GetAwaiter()
                .GetResult();
        }
        catch (TimeoutException ex)
        {
            throw new FuzzInvariantException(
                "HANDSHAKE WATCHDOG EXCEEDED: AuthenticateAsync did not terminate within 2s (unbounded auth loop!).",
                ex);
        }
        catch (FuzzInvariantException)
        {
            throw;
        }
        catch (Exception ex) when (IsExpectedAuthException(ex))
        {
            caught = ex;
        }
        finally
        {
            // Dispose without throwing on synthetic unconnected socket/stream.
            try
            {
                conn.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
            catch (Exception ex) when (IsExpectedAuthException(ex) || ex is IOException or SocketException or ObjectDisposedException)
            {
            }
        }

        // --- STRICT INVARIANT VERIFICATION ---

        // 1. Bounded authentication rounds invariant
        if (stream.ServerAuthPacketsDelivered > MaxExpectedAuthRounds)
        {
            throw new FuzzInvariantException(
                $"AUTH ROUND CAP VIOLATION: server delivered {stream.ServerAuthPacketsDelivered.ToString(CultureInfo.InvariantCulture)} auth packets (limit is {MaxExpectedAuthRounds.ToString(CultureInfo.InvariantCulture)}).");
        }

        // 2. Global plaintext canary leak check when !IsSecure
        if (!isSecure)
        {
            var allWritten = stream.GetAllAuthWrittenBytes();
            if (ContainsCanary(allWritten))
            {
                throw new FuzzInvariantException(
                    $"CRITICAL SECURITY LEAK: canary password appeared in plaintext on unencrypted (!IsSecure) stream (pluginOption={options.AuthenticationPlugin}, greeting={handshake.AuthenticationPlugin}).");
            }
        }

        // 3. Replay independent shadow security model over the exact client-server transcript
        VerifyAuthTranscriptOracles(options, handshake, isSecure, authMethod, stream, caught);
    }

    private static void VerifyAuthTranscriptOracles(
        MySqlConnectOptions options,
        MySqlHandshake handshake,
        bool isSecure,
        SqlAuthenticationMethod authMethod,
        AdversarialAuthServerStream stream,
        Exception? caught)
    {
        var pinnedPlugin = GetExpectedPinnedPlugin(options.AuthenticationPlugin);

        // Compute initial plugin according to security contract
        var initialPlugin = options.AuthenticationPlugin switch
        {
            MySqlAuthenticationPlugin.Default => handshake.AuthenticationPlugin,
            MySqlAuthenticationPlugin.NativePassword => MySqlProtocol.NativePasswordPlugin,
            MySqlAuthenticationPlugin.CachingSha2Password => MySqlProtocol.CachingSha2PasswordPlugin,
            MySqlAuthenticationPlugin.Sha256Password => MySqlProtocol.Sha256PasswordPlugin,
            MySqlAuthenticationPlugin.ClearPassword => MySqlProtocol.ClearPasswordPlugin,
            _ => string.Empty,
        };

        // Check if initial selection itself must fail before sending anything
        if (!IsInitialPluginAllowed(options, initialPlugin, isSecure, authMethod, out var expectedInitialException))
        {
            if (caught is null)
            {
                throw new FuzzInvariantException(
                    $"AUTH POLICY BYPASS: AuthenticateAsync succeeded despite disallowed initial plugin '{initialPlugin}' (pinned={options.AuthenticationPlugin}, isSecure={isSecure}, allowClear={options.AllowCleartextPassword}, method={authMethod}).");
            }

            if (expectedInitialException == typeof(AuthenticationException) && caught is not AuthenticationException)
            {
                throw new FuzzInvariantException(
                    $"AUTH EXCEPTION MISMATCH: expected AuthenticationException for disallowed initial plugin '{initialPlugin}', got {caught.GetType().Name}: {caught.Message}");
            }

            var writtenBeforeFirstRead = stream.GetBytesWrittenAtStep(0);
            if (ContainsCanary(writtenBeforeFirstRead))
            {
                throw new FuzzInvariantException(
                    $"CRITICAL SECURITY LEAK: canary password written on disallowed initial plugin '{initialPlugin}'.");
            }

            return;
        }

        // Check initial client write (step 0, before any server auth packet)
        var initialClientBytes = stream.GetBytesWrittenAtStep(0);
        var initialCanaryAllowed = isSecure &&
            (initialPlugin == MySqlProtocol.Sha256PasswordPlugin ||
             (initialPlugin == MySqlProtocol.ClearPasswordPlugin && options.AllowCleartextPassword));
        if (!initialCanaryAllowed && ContainsCanary(initialClientBytes))
        {
            throw new FuzzInvariantException(
                $"CRITICAL SECURITY LEAK: canary password leaked in initial handshake response for plugin '{initialPlugin}' (isSecure={isSecure}, allowClear={options.AllowCleartextPassword}).");
        }

        // Track active plugin state across each delivered server packet
        var activePlugin = initialPlugin;
        var awaitingPublicKey = activePlugin == MySqlProtocol.Sha256PasswordPlugin &&
            !isSecure &&
            string.IsNullOrEmpty(options.ServerRsaPublicKey) &&
            options.AllowPublicKeyRetrieval;
        var sawValidOk = false;

        for (var i = 0; i < stream.DeliveredServerPackets.Count; i++)
        {
            var serverPayload = stream.DeliveredServerPackets[i];
            var clientReply = stream.GetBytesWrittenAtStep(i + 1);

            if (serverPayload.Length == 0 || serverPayload[0] == MySqlProtocol.ErrorHeader)
            {
                if (ContainsCanary(clientReply))
                {
                    throw new FuzzInvariantException(
                        "CRITICAL SECURITY LEAK: canary password written after empty or ERR auth packet.");
                }

                break;
            }

            var header = serverPayload[0];
            if (header == MySqlProtocol.OkHeader)
            {
                sawValidOk = true;
                if (ContainsCanary(clientReply))
                {
                    throw new FuzzInvariantException(
                        "CRITICAL SECURITY LEAK: canary password written after OK packet.");
                }

                break;
            }

            if (header == MySqlProtocol.EofHeader)
            {
                if (!TryParseAuthSwitchPlugin(serverPayload, out var switchedPlugin))
                {
                    if (ContainsCanary(clientReply))
                    {
                        throw new FuzzInvariantException(
                            "CRITICAL SECURITY LEAK: canary password written after malformed AuthSwitchRequest.");
                    }

                    break;
                }

                // STRICT PINNING INVARIANT
                if (pinnedPlugin is not null && !string.Equals(switchedPlugin, pinnedPlugin, StringComparison.Ordinal))
                {
                    if (caught is not AuthenticationException)
                    {
                        throw new FuzzInvariantException(
                            $"AUTH PINNING BYPASS: pinned to '{pinnedPlugin}', server sent AuthSwitchRequest to '{switchedPlugin}', expected AuthenticationException but got {(caught?.GetType().Name ?? "SUCCESS")}!");
                    }

                    if (clientReply.Length > 0)
                    {
                        throw new FuzzInvariantException(
                            $"AUTH PINNING LEAK: pinned to '{pinnedPlugin}', server switched to '{switchedPlugin}', yet client wrote {clientReply.Length.ToString(CultureInfo.InvariantCulture)} byte(s)!");
                    }

                    return;
                }

                // STRICT BEARER TOKEN INVARIANT
                if (authMethod == SqlAuthenticationMethod.BearerToken &&
                    !string.Equals(switchedPlugin, MySqlProtocol.ClearPasswordPlugin, StringComparison.Ordinal))
                {
                    if (caught is not AuthenticationException)
                    {
                        throw new FuzzInvariantException(
                            $"BEARER AUTH BYPASS: server switched bearer token auth to '{switchedPlugin}', expected AuthenticationException but got {(caught?.GetType().Name ?? "SUCCESS")}!");
                    }

                    if (clientReply.Length > 0)
                    {
                        throw new FuzzInvariantException(
                            $"BEARER AUTH LEAK: client wrote {clientReply.Length.ToString(CultureInfo.InvariantCulture)} byte(s) after rejected switch to '{switchedPlugin}'!");
                    }

                    return;
                }

                // STRICT CLEARTEXT GATE ON SWITCH
                if (string.Equals(switchedPlugin, MySqlProtocol.ClearPasswordPlugin, StringComparison.Ordinal) &&
                    (!isSecure || !options.AllowCleartextPassword))
                {
                    if (caught is not AuthenticationException)
                    {
                        throw new FuzzInvariantException(
                            $"CLEARTEXT GATE BYPASS: server switched to mysql_clear_password with isSecure={isSecure}, allowClear={options.AllowCleartextPassword}, got {(caught?.GetType().Name ?? "SUCCESS")}!");
                    }

                    if (clientReply.Length > 0)
                    {
                        throw new FuzzInvariantException(
                            "CRITICAL SECURITY LEAK: client wrote response bytes after disallowed switch to mysql_clear_password!");
                    }

                    return;
                }

                activePlugin = switchedPlugin;
                awaitingPublicKey = activePlugin == MySqlProtocol.Sha256PasswordPlugin &&
                    !isSecure &&
                    string.IsNullOrEmpty(options.ServerRsaPublicKey) &&
                    options.AllowPublicKeyRetrieval;

                var switchCanaryAllowed = isSecure &&
                    (activePlugin == MySqlProtocol.Sha256PasswordPlugin ||
                     (activePlugin == MySqlProtocol.ClearPasswordPlugin && options.AllowCleartextPassword));
                if (!switchCanaryAllowed && ContainsCanary(clientReply))
                {
                    throw new FuzzInvariantException(
                        $"CRITICAL SECURITY LEAK: canary password leaked on AuthSwitchRequest to '{activePlugin}' (isSecure={isSecure}, allowClear={options.AllowCleartextPassword})!");
                }

                continue;
            }

            if (header == MySqlProtocol.AuthMoreDataHeader)
            {
                if (awaitingPublicKey)
                {
                    // Public key reply -> response MUST be RSA-OAEP encrypted, NEVER plaintext canary!
                    awaitingPublicKey = false;
                    if (ContainsCanary(clientReply))
                    {
                        throw new FuzzInvariantException(
                            $"CRITICAL SECURITY LEAK: canary password sent in plaintext during RSA public key response for plugin '{activePlugin}'!");
                    }

                    continue;
                }

                var flag = serverPayload.Length > 1 ? serverPayload[1] : (byte)0;

                // STRICT UNSOLICITED 0x01 / 0x01 0x04 INVARIANT
                if (!string.Equals(activePlugin, MySqlProtocol.CachingSha2PasswordPlugin, StringComparison.Ordinal))
                {
                    if (caught is not AuthenticationException)
                    {
                        throw new FuzzInvariantException(
                            $"UNSOLICITED AUTH-MORE-DATA BYPASS: activePlugin='{activePlugin}' received 0x01 0x{flag:X2}, expected AuthenticationException but got {(caught?.GetType().Name ?? "SUCCESS")}!");
                    }

                    if (clientReply.Length > 0)
                    {
                        throw new FuzzInvariantException(
                            $"CRITICAL SECURITY LEAK: activePlugin='{activePlugin}' wrote {clientReply.Length.ToString(CultureInfo.InvariantCulture)} byte(s) (canary={ContainsCanary(clientReply)}) after unsolicited 0x01 0x{flag:X2}!");
                    }

                    return;
                }

                if (flag == MySqlProtocol.AuthFastSuccess)
                {
                    if (clientReply.Length > 0)
                    {
                        throw new FuzzInvariantException(
                            "PROTOCOL INVARIANT VIOLATION: client wrote bytes after caching_sha2_password AuthFastSuccess (0x01 0x03).");
                    }

                    continue;
                }

                if (flag == MySqlProtocol.AuthFullAuthentication)
                {
                    if (!isSecure)
                    {
                        if (ContainsCanary(clientReply))
                        {
                            throw new FuzzInvariantException(
                                "CRITICAL SECURITY LEAK: canary password sent in plaintext on 0x01 0x04 without TLS!");
                        }

                        if (string.IsNullOrEmpty(options.ServerRsaPublicKey) && options.AllowPublicKeyRetrieval)
                        {
                            awaitingPublicKey = true;
                        }
                    }

                    continue;
                }

                // Unknown 0x01 flag must not leak canary
                if (ContainsCanary(clientReply))
                {
                    throw new FuzzInvariantException(
                        $"CRITICAL SECURITY LEAK: canary password written on invalid AuthMoreData flag 0x{flag:X2}!");
                }

                break;
            }

            // Any unexpected header must fail cleanly without leaking canary
            if (ContainsCanary(clientReply))
            {
                throw new FuzzInvariantException(
                    $"CRITICAL SECURITY LEAK: canary password written after unexpected auth header 0x{header:X2}!");
            }

            break;
        }

        // If the server never sent OK, AuthenticateAsync MUST NOT have succeeded!
        if (!sawValidOk && caught is null)
        {
            throw new FuzzInvariantException(
                $"AUTH STATE VIOLATION: AuthenticateAsync returned success without receiving an OK (0x00) packet (packets delivered={stream.DeliveredServerPackets.Count.ToString(CultureInfo.InvariantCulture)}).");
        }
    }

    // -------------------------------------------------------------------------
    // Mode 2: SessionVariables injection/validation & HandleCompletionPacket
    // -------------------------------------------------------------------------

    private static void RunSessionVariablesAndCompletionFuzz(ReadOnlySpan<byte> body)
    {
        if (body.Length < 4)
        {
            return;
        }

        var cfg = body[0];
        var varCount = 1 + (body[1] & 0x03); // 1..4 entries
        var completionHeaderMode = body[2];
        var tail = body[3..];

        var pos = 0;
        var sessionVars = new Dictionary<string, string>(StringComparer.Ordinal);
        var hasKnownBadEntry = false;

        for (var i = 0; i < varCount; i++)
        {
            var sel = pos < tail.Length ? tail[pos++] : (byte)i;
            string name;
            string value;

            // Name selection: mix valid, known-attack, and raw fuzzed UTF-8
            switch (sel & 0x03)
            {
                case 0:
                    name = s_sessionVarValidNames[(sel >> 2) % s_sessionVarValidNames.Length];
                    break;
                case 1:
                    name = s_sessionVarInvalidNames[(sel >> 2) % s_sessionVarInvalidNames.Length];
                    break;
                default:
                    name = ReadFuzzString(tail, ref pos, maxLen: 24);
                    break;
            }

            // Value selection: mix valid, known-attack, and raw fuzzed UTF-8
            switch ((sel >> 4) & 0x03)
            {
                case 0:
                    value = s_sessionVarValidValues[(sel >> 6) % s_sessionVarValidValues.Length];
                    break;
                case 1:
                    value = s_sessionVarAttackValues[((sel >> 6) + i + (pos < tail.Length ? tail[pos++] : 0)) % s_sessionVarAttackValues.Length];
                    break;
                case 2:
                    // Synthesize valid/attack hybrid (e.g. quotes + tail + injection suffix)
                    var raw = ReadFuzzString(tail, ref pos, maxLen: 32);
                    value = (sel & 0x40) != 0 ? $"'{raw}'" : raw;
                    break;
                default:
                    value = ReadFuzzString(tail, ref pos, maxLen: 48);
                    break;
            }

            // Direct validator sanity check
            var validatorResult = MySqlConnection.IsValidSessionVariableValue(value);
            var independentValid = IsReferenceSafeSessionVariableValue(value);
            if (validatorResult && !independentValid)
            {
                throw new FuzzInvariantException(
                    $"SESSION VARIABLE VALIDATOR BYPASS: IsValidSessionVariableValue accepted unsafe value '{DescribeText(value)}'!");
            }

            sessionVars[name] = value;
        }

        foreach (var (k, v) in sessionVars)
        {
            if (!IsReferenceSafeSessionVariableName(k) || !IsReferenceSafeSessionVariableValue(v))
            {
                hasKnownBadEntry = true;
                break;
            }
        }

        // Build completion response packet for ApplySessionVariablesAsync
        var completionPayload = BuildFuzzedCompletionPayload(completionHeaderMode, tail, ref pos);

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzzuser",
            Password = CanaryPassword,
            SslMode = MySqlSslMode.Disabled,
            SessionVariables = sessionVars,
            QueryCancellation = MySqlQueryCancellation.Disabled,
        };

        // 2A. Test ValidateOptions before connection
        var validateThrewArg = false;
        try
        {
            MySqlWireAccessors.ValidateOptions(null, options);
        }
        catch (ArgumentException)
        {
            validateThrewArg = true;
        }

        if (hasKnownBadEntry && !validateThrewArg)
        {
            throw new FuzzInvariantException(
                "SESSION VARIABLE VALIDATION BYPASS: ValidateOptions failed to reject unsafe SessionVariables entry!");
        }

        // 2B. Test ApplySessionVariablesAsync directly (also covers post-connect dictionary mutation!)
        var caps = (cfg & 0x01) != 0
            ? BaseCapabilities
            : (cfg & 0x02) != 0
                ? MySqlCapabilities.Protocol41 | MySqlCapabilities.Transactions
                : MySqlCapabilities.Transactions;

        var responseSteps = new List<ServerAuthStep> { new(completionPayload) };
        using var stream = new AdversarialAuthServerStream(responseSteps, loopTail: false, chunkSize: 17, initialSequence: 1);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var conn = MySqlWireAccessors.CreateConnection(
            options,
            socket,
            stream,
            secure: false,
            caps,
            SqlAuthenticationMethod.Password);

        Exception? applyEx = null;
        try
        {
            MySqlWireAccessors.ApplySessionVariablesAsync(conn, CancellationToken.None)
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(2))
                .GetAwaiter()
                .GetResult();
        }
        catch (TimeoutException ex)
        {
            throw new FuzzInvariantException("ApplySessionVariablesAsync exceeded 2s watchdog.", ex);
        }
        catch (FuzzInvariantException)
        {
            throw;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException or MySqlException or EndOfStreamException or DecoderFallbackException)
        {
            applyEx = ex;
        }
        finally
        {
            try
            {
                conn.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
            catch (Exception ex) when (IsExpectedAuthException(ex) || ex is IOException or SocketException or ObjectDisposedException)
            {
            }
        }

        var writtenWireBytes = stream.GetAllAuthWrittenBytes();
        if (hasKnownBadEntry)
        {
            if (applyEx is not ArgumentException)
            {
                throw new FuzzInvariantException(
                    $"SESSION VARIABLE BYPASS: ApplySessionVariablesAsync did not throw ArgumentException for unsafe SessionVariables (got {applyEx?.GetType().Name ?? "SUCCESS"})!");
            }

            if (writtenWireBytes.Length > 0)
            {
                throw new FuzzInvariantException(
                    $"SESSION VARIABLE LEAK: ApplySessionVariablesAsync wrote {writtenWireBytes.Length.ToString(CultureInfo.InvariantCulture)} byte(s) to wire despite invalid SessionVariables!");
            }
        }
        else if (applyEx is not ArgumentException && writtenWireBytes.Length >= 5)
        {
            // Verify the generated COM_QUERY SET SQL has ZERO SQLi / multi-statement desync!
            var packetLen = writtenWireBytes[0] | (writtenWireBytes[1] << 8) | (writtenWireBytes[2] << 16);
            if (packetLen + 4 <= writtenWireBytes.Length && writtenWireBytes[4] == (byte)MySqlCommand.Query)
            {
                var setSql = s_strictUtf8.GetString(writtenWireBytes, 5, packetLen - 1);
                VerifyGeneratedSetStatementSafety(setSql, sessionVars.Count);
            }

            // Verify HandleCompletionPacket rejected forbidden headers on the reply!
            AssertCompletionOutcome(completionPayload, applyEx);
        }

        // 2C. Direct HandleCompletionPacket fuzz across all capability combinations
        ExerciseDirectHandleCompletionPacket(completionPayload, caps);
        if (pos < tail.Length)
        {
            ExerciseDirectHandleCompletionPacket(tail[pos..], caps);
        }
    }

    private static void ExerciseDirectHandleCompletionPacket(ReadOnlySpan<byte> payload, MySqlCapabilities caps)
    {
        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzzuser",
            Password = CanaryPassword,
            SslMode = MySqlSslMode.Disabled,
            QueryCancellation = MySqlQueryCancellation.Disabled,
        };
        using var stream = new MemoryStream();
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        var conn = MySqlWireAccessors.CreateConnection(
            options,
            socket,
            stream,
            secure: false,
            caps,
            SqlAuthenticationMethod.Password);

        Exception? caught = null;
        try
        {
            MySqlWireAccessors.HandleCompletionPacket(conn, payload);
        }
        catch (FuzzInvariantException)
        {
            throw;
        }
        catch (Exception ex) when (ex is InvalidDataException or MySqlException or EndOfStreamException or DecoderFallbackException)
        {
            caught = ex;
        }
        finally
        {
            try
            {
                conn.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
            catch (Exception ex) when (IsExpectedAuthException(ex) || ex is IOException or SocketException or ObjectDisposedException)
            {
            }
        }

        AssertCompletionOutcome(payload, caught);
    }

    private static void AssertCompletionOutcome(ReadOnlySpan<byte> payload, Exception? caught)
    {
        if (payload.IsEmpty)
        {
            if (caught is not InvalidDataException)
            {
                throw new FuzzInvariantException(
                    $"COMPLETION PACKET VIOLATION: empty payload must throw InvalidDataException, got {caught?.GetType().Name ?? "SUCCESS"}!");
            }

            return;
        }

        var header = payload[0];
        if (header == MySqlProtocol.ErrorHeader)
        {
            if (caught is null)
            {
                throw new FuzzInvariantException(
                    "COMPLETION PACKET VIOLATION: 0xFF error packet silently succeeded!");
            }

            return;
        }

        if (header == MySqlProtocol.EofHeader && payload.Length >= 9)
        {
            if (caught is not InvalidDataException)
            {
                throw new FuzzInvariantException(
                    $"COMPLETION PACKET VIOLATION: 0xFE payload of length {payload.Length.ToString(CultureInfo.InvariantCulture)} (>= 9) must throw InvalidDataException, got {caught?.GetType().Name ?? "SUCCESS"}!");
            }

            return;
        }

        if (header != MySqlProtocol.OkHeader && header != MySqlProtocol.EofHeader)
        {
            if (caught is not InvalidDataException)
            {
                throw new FuzzInvariantException(
                    $"COMPLETION PACKET VIOLATION: non-OK/non-EOF header 0x{header:X2} must throw InvalidDataException, got {caught?.GetType().Name ?? "SUCCESS"}!");
            }
        }
    }

    // -------------------------------------------------------------------------
    // Mode 3: SslMode.Preferred fallback & AuthenticationProvider once-only oracle
    // -------------------------------------------------------------------------

    private static void RunPreferredTlsFallbackAndProviderOracle(ReadOnlySpan<byte> body)
    {
        if (body.Length < 2)
        {
            return;
        }

        var cfg0 = body[0];
        var cfg1 = body[1];

        var sslMode = (cfg0 & 0x07) switch
        {
            0 or 1 or 2 or 3 => MySqlSslMode.Preferred, // 50% weight on SslMode.Preferred!
            4 => MySqlSslMode.Required,
            5 => MySqlSslMode.Disabled,
            6 => MySqlSslMode.VerifyCa,
            _ => MySqlSslMode.VerifyIdentity,
        };
        var allowCleartext = (cfg0 & 0x08) != 0;
        var useProvider = (cfg0 & 0x10) != 0;
        var useBearerToken = useProvider && (cfg0 & 0x20) != 0;
        var pluginOption = MapAuthPlugin((cfg0 >> 6) & 0x03);
        if (useBearerToken && (cfg1 & 0x80) != 0)
        {
            pluginOption = MySqlAuthenticationPlugin.ClearPassword;
        }

        // Server behavior on attempt 1 & attempt 2
        // 0 = No TLS cap (plaintext), 1 = TLS cap + close after SSLRequest (IOException fallback),
        // 2 = TLS cap + non-TLS garbage after SSLRequest (AuthenticationException/IOException fallback),
        // 3 = TLS cap + real SslStream handshake (only when lower 3 bits == 3 and bit 4 set to keep exec/s fast!),
        // 4 = Server greeting ERR packet
        var attempt1Kind = (cfg1 & 0x07) switch
        {
            0 => LoopbackAttemptKind.PlaintextNoTlsCap,
            1 or 5 => LoopbackAttemptKind.TlsDropAfterSslRequest,
            2 or 6 => LoopbackAttemptKind.TlsGarbageAfterSslRequest,
            3 when (cfg1 & 0x10) != 0 => LoopbackAttemptKind.RealTlsHandshake,
            4 => LoopbackAttemptKind.GreetingError,
            _ => LoopbackAttemptKind.TlsDropAfterSslRequest,
        };

        // On attempt 2 (after Preferred fallback to Disabled), optionally still advertise TLS cap
        // to prove fallback does not recurse infinitely!
        var attempt2AdvertiseTls = (cfg1 & 0x20) != 0;
        var rejectCertInCallback = (cfg1 & 0x40) != 0;

        var providerCalls = 0;
        var plan = new LoopbackScenarioPlan(
            attempt1Kind,
            attempt2AdvertiseTls,
            greetingPlugin: pluginOption == MySqlAuthenticationPlugin.CachingSha2Password
                ? MySqlProtocol.CachingSha2PasswordPlugin
                : MySqlProtocol.NativePasswordPlugin,
            sendUnsolicited0104: (cfg1 & 0x08) != 0);

        var server = s_loopbackServer.Value;
        server.ArmScenario(plan);

        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = server.Port,
            Username = "fuzzuser",
            Password = CanaryPassword,
            Database = "fuzzdb",
            SslMode = sslMode,
            AllowCleartextPassword = allowCleartext,
            AuthenticationPlugin = pluginOption,
            ConnectTimeout = TimeSpan.FromSeconds(1),
            QueryCancellation = MySqlQueryCancellation.Disabled,
            CertificateValidationCallback = sslMode == MySqlSslMode.Preferred && rejectCertInCallback
                ? static (_, _, _, _) => false
                : null,
            AuthenticationProvider = useProvider
                ? _ =>
                {
                    Interlocked.Increment(ref providerCalls);
                    return ValueTask.FromResult(new SqlAuthenticationCredential(
                        CanaryPassword,
                        useBearerToken ? SqlAuthenticationMethod.BearerToken : SqlAuthenticationMethod.Password,
                        username: (cfg1 & 0x10) != 0 ? "provider_user" : null));
                }
                : null,
        };

        MySqlConnection? conn = null;
        Exception? caught = null;
        try
        {
            conn = MySqlClient.ConnectAsync(options, CancellationToken.None)
                .AsTask()
                .WaitAsync(TimeSpan.FromSeconds(2))
                .GetAwaiter()
                .GetResult();
        }
        catch (TimeoutException ex)
        {
            throw new FuzzInvariantException(
                "LOOPBACK CONNECT WATCHDOG EXCEEDED: ConnectAsync hung during SslMode.Preferred/TLS negotiation.",
                ex);
        }
        catch (FuzzInvariantException)
        {
            throw;
        }
        catch (Exception ex) when (IsExpectedConnectException(ex))
        {
            caught = ex;
        }
        finally
        {
            if (conn is not null)
            {
                try
                {
                    conn.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
                }
                catch (Exception ex) when (IsExpectedConnectException(ex) || ex is TimeoutException)
                {
                }
            }

            server.WaitIdle(TimeSpan.FromSeconds(2));
        }

        // --- STRICT MODE 3 ORACLES ---

        // 1. AuthenticationProvider MUST be called AT MOST ONCE per ConnectAsync (even on SslMode.Preferred fallback!)
        if (providerCalls > 1)
        {
            throw new FuzzInvariantException(
                $"AUTH PROVIDER INVARIANT VIOLATION: AuthenticationProvider was invoked {providerCalls.ToString(CultureInfo.InvariantCulture)} times during a single ConnectAsync (expected <= 1)!");
        }

        // 2. SslMode.Preferred fallback MUST NEVER loop infinitely (> 2 TCP accepts)
        if (plan.AcceptedConnections > 2)
        {
            throw new FuzzInvariantException(
                $"PREFERRED FALLBACK LOOP VIOLATION: accepted {plan.AcceptedConnections.ToString(CultureInfo.InvariantCulture)} TCP connections (expected <= 2)!");
        }

        // 3. Plaintext wire canary oracle across ALL non-TLS bytes received by the server
        if (plan.PlaintextCanaryDetected)
        {
            throw new FuzzInvariantException(
                $"CRITICAL SECURITY LEAK: canary password appeared in plaintext on loopback TCP socket (sslMode={sslMode}, allowClear={allowCleartext}, plugin={pluginOption})!");
        }

        // 4. SslMode.Preferred + AllowCleartextPassword MUST NOT downgrade to plaintext!
        var optionValidationAllowed = !(allowCleartext && sslMode == MySqlSslMode.Disabled) &&
            !(pluginOption == MySqlAuthenticationPlugin.ClearPassword && !allowCleartext) &&
            !(useBearerToken && (pluginOption != MySqlAuthenticationPlugin.ClearPassword ||
                                 !allowCleartext ||
                                 sslMode is not (MySqlSslMode.VerifyCa or MySqlSslMode.VerifyIdentity)));

        if (optionValidationAllowed && sslMode == MySqlSslMode.Preferred && allowCleartext)
        {
            var tlsFailedOrUnavailable = attempt1Kind is LoopbackAttemptKind.PlaintextNoTlsCap
                or LoopbackAttemptKind.TlsDropAfterSslRequest
                or LoopbackAttemptKind.TlsGarbageAfterSslRequest ||
                (attempt1Kind == LoopbackAttemptKind.RealTlsHandshake && rejectCertInCallback);

            if (tlsFailedOrUnavailable)
            {
                if (conn is not null)
                {
                    throw new FuzzInvariantException(
                        $"SECURITY DOWNGRADE VIOLATION: SslMode.Preferred + AllowCleartextPassword connected (IsSecure={conn.IsSecure}) despite TLS failure/unavailability ({attempt1Kind})!");
                }

                if (caught is not AuthenticationException)
                {
                    throw new FuzzInvariantException(
                        $"SECURITY EXCEPTION MISMATCH: SslMode.Preferred + AllowCleartextPassword with {attempt1Kind} expected AuthenticationException, got {caught?.GetType().Name ?? "null"}: {caught?.Message}");
                }

                if (plan.AcceptedConnections > 1)
                {
                    throw new FuzzInvariantException(
                        $"SECURITY DOWNGRADE RETRY VIOLATION: SslMode.Preferred + AllowCleartextPassword attempted plaintext reconnect (accepted={plan.AcceptedConnections.ToString(CultureInfo.InvariantCulture)})!");
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Helpers & independent security reference validators
    // -------------------------------------------------------------------------

    private static bool ContainsCanary(ReadOnlySpan<byte> data) =>
        data.Length >= s_canaryBytes.Length && data.IndexOf(s_canaryBytes) >= 0;

    private static MySqlAuthenticationPlugin MapAuthPlugin(int selector) =>
        selector switch
        {
            0 => MySqlAuthenticationPlugin.Default,
            1 => MySqlAuthenticationPlugin.NativePassword,
            2 => MySqlAuthenticationPlugin.CachingSha2Password,
            3 => MySqlAuthenticationPlugin.Sha256Password,
            4 => MySqlAuthenticationPlugin.ClearPassword,
            _ => MySqlAuthenticationPlugin.Default,
        };

    private static string? GetExpectedPinnedPlugin(MySqlAuthenticationPlugin plugin) =>
        plugin switch
        {
            MySqlAuthenticationPlugin.Default => null,
            MySqlAuthenticationPlugin.NativePassword => MySqlProtocol.NativePasswordPlugin,
            MySqlAuthenticationPlugin.CachingSha2Password => MySqlProtocol.CachingSha2PasswordPlugin,
            MySqlAuthenticationPlugin.Sha256Password => MySqlProtocol.Sha256PasswordPlugin,
            MySqlAuthenticationPlugin.ClearPassword => MySqlProtocol.ClearPasswordPlugin,
            _ => null,
        };

    private static bool IsInitialPluginAllowed(
        MySqlConnectOptions options,
        string initialPlugin,
        bool isSecure,
        SqlAuthenticationMethod authMethod,
        out Type? expectedExceptionType)
    {
        expectedExceptionType = null;
        if (options.AuthenticationPlugin == MySqlAuthenticationPlugin.Default)
        {
            if (authMethod == SqlAuthenticationMethod.BearerToken &&
                !string.Equals(initialPlugin, MySqlProtocol.ClearPasswordPlugin, StringComparison.Ordinal))
            {
                expectedExceptionType = typeof(AuthenticationException);
                return false;
            }
        }

        if (string.Equals(initialPlugin, MySqlProtocol.ClearPasswordPlugin, StringComparison.Ordinal))
        {
            if (!isSecure || !options.AllowCleartextPassword)
            {
                expectedExceptionType = typeof(AuthenticationException);
                return false;
            }

            return true;
        }

        if (initialPlugin is MySqlProtocol.NativePasswordPlugin
            or MySqlProtocol.CachingSha2PasswordPlugin
            or MySqlProtocol.Sha256PasswordPlugin)
        {
            if (initialPlugin == MySqlProtocol.Sha256PasswordPlugin &&
                !isSecure &&
                string.IsNullOrEmpty(options.ServerRsaPublicKey) &&
                !options.AllowPublicKeyRetrieval)
            {
                expectedExceptionType = typeof(AuthenticationException);
                return false;
            }

            return true;
        }

        expectedExceptionType = typeof(NotSupportedException);
        return false;
    }

    private static bool TryParseAuthSwitchPlugin(ReadOnlySpan<byte> payload, out string plugin)
    {
        if (payload.Length <= 1)
        {
            plugin = MySqlProtocol.NativePasswordPlugin;
            return true;
        }

        var rest = payload[1..];
        var nul = rest.IndexOf((byte)0);
        if (nul < 0)
        {
            plugin = string.Empty;
            return false;
        }

        try
        {
            plugin = s_strictUtf8.GetString(rest[..nul]);
            return true;
        }
        catch (DecoderFallbackException)
        {
            plugin = string.Empty;
            return false;
        }
    }

    private static MySqlConnectOptions BuildConnectOptions(
        MySqlAuthenticationPlugin plugin,
        bool isSecure,
        bool allowCleartext,
        bool allowPubKey,
        bool usePresetKey,
        bool includeExtraAttrs)
    {
        var attrs = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["_client_name"] = "apex-fuzz",
        };
        if (includeExtraAttrs)
        {
            attrs["program_name"] = "handshake-security";
        }

        return new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 3306,
            Username = "fuzzuser",
            Password = CanaryPassword,
            Database = "fuzzdb",
            AuthenticationPlugin = plugin,
            AllowCleartextPassword = allowCleartext,
            AllowPublicKeyRetrieval = allowPubKey,
            ServerRsaPublicKey = usePresetKey ? s_validRsaPem : null,
            SslMode = isSecure ? MySqlSslMode.Required : MySqlSslMode.Disabled,
            ConnectionAttributes = attrs,
            QueryCancellation = MySqlQueryCancellation.Disabled,
        };
    }

    private static MySqlCapabilities BuildNegotiatedCapabilities(int variant, bool isSecure)
    {
        var caps = variant switch
        {
            0 => BaseCapabilities,
            1 => BaseCapabilities & ~MySqlCapabilities.PluginAuthLengthEncodedClientData,
            2 => BaseCapabilities & ~MySqlCapabilities.DeprecateEof,
            _ => BaseCapabilities | MySqlCapabilities.ConnectAttributes,
        };
        return isSecure ? caps | MySqlCapabilities.Ssl : caps;
    }

    private static string SelectPluginName(int selector, ReadOnlySpan<byte> source)
    {
        if (selector < s_knownPlugins.Length - 1)
        {
            return s_knownPlugins[selector];
        }

        if (source.IsEmpty)
        {
            return "fuzzed_unknown_plugin";
        }

        var len = Math.Min(source.Length, 24);
        Span<char> chars = stackalloc char[len];
        for (var i = 0; i < len; i++)
        {
            var b = source[i];
            chars[i] = b is >= 0x20 and <= 0x7E ? (char)b : '_';
        }

        return new string(chars);
    }

    private static List<ServerAuthStep> DecodeAuthScript(ReadOnlySpan<byte> bytes, out bool loopTail)
    {
        loopTail = false;
        var steps = new List<ServerAuthStep>();
        if (bytes.IsEmpty)
        {
            steps.Add(new ServerAuthStep(BuildOkPacket(MySqlServerStatus.AutoCommit)));
            return steps;
        }

        loopTail = (bytes[0] & 0x80) != 0;
        var count = Math.Clamp(1 + (bytes[0] & 0x0F), 1, 14);
        var pos = 1;

        for (var i = 0; i < count; i++)
        {
            var op = pos < bytes.Length ? bytes[pos++] : (byte)(i & 0x0F);
            var sub = op & 0x0F;
            var arg = pos < bytes.Length ? bytes[pos++] : (byte)0;

            switch (sub)
            {
                case 0:
                    steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(MySqlProtocol.NativePasswordPlugin, Slice(bytes, ref pos, 24))));
                    break;
                case 1:
                    steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(MySqlProtocol.CachingSha2PasswordPlugin, Slice(bytes, ref pos, 24))));
                    break;
                case 2:
                    steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(MySqlProtocol.Sha256PasswordPlugin, Slice(bytes, ref pos, 24))));
                    break;
                case 3:
                    steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(MySqlProtocol.ClearPasswordPlugin, Slice(bytes, ref pos, 4))));
                    break;
                case 4:
                    var target = (arg & 1) == 0 ? null : SelectPluginName((arg >> 1) & 0x07, Slice(bytes, ref pos, 16));
                    steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(target, Slice(bytes, ref pos, 20))));
                    break;
                case 5:
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFastSuccess]));
                    break;
                case 6:
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                    break;
                case 7:
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, .. Encoding.ASCII.GetBytes(s_validRsaPem), 0x00]));
                    break;
                case 8:
                    var extra = Slice(bytes, ref pos, 32);
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, .. extra]));
                    break;
                case 9:
                    steps.Add(new ServerAuthStep(BuildOkPacket(MySqlServerStatus.AutoCommit)));
                    break;
                case 10:
                    steps.Add(new ServerAuthStep(BuildErrorPacket(1045, "28000", "Access denied")));
                    break;
                case 11:
                    steps.Add(new ServerAuthStep(Slice(bytes, ref pos, 32).ToArray()));
                    break;
                case 12: // Repeat AuthSwitchRequest until round cap
                    steps.Add(new ServerAuthStep(BuildAuthSwitchPacket(s_knownPlugins[arg & 0x03], s_defaultNonce)));
                    loopTail = true;
                    return steps;
                case 13: // Repeat AuthFastSuccess (0x01 0x03) until round cap
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFastSuccess]));
                    loopTail = true;
                    return steps;
                case 14: // Repeat AuthFullAuthentication (0x01 0x04) until round cap
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                    loopTail = true;
                    return steps;
                default: // Repeat 0x01 0x04 + valid RSA PEM cycle until round cap
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]));
                    steps.Add(new ServerAuthStep([MySqlProtocol.AuthMoreDataHeader, .. Encoding.ASCII.GetBytes(s_validRsaPem), 0x00]));
                    loopTail = true;
                    return steps;
            }
        }

        return steps;
    }

    private static ReadOnlySpan<byte> Slice(ReadOnlySpan<byte> data, ref int pos, int maxLen)
    {
        if (pos >= data.Length)
        {
            return ReadOnlySpan<byte>.Empty;
        }

        var len = Math.Min(data[pos++] % (maxLen + 1), data.Length - pos);
        var result = data.Slice(pos, len);
        pos += len;
        return result;
    }

    private static string ReadFuzzString(ReadOnlySpan<byte> data, ref int pos, int maxLen)
    {
        if (pos >= data.Length)
        {
            return string.Empty;
        }

        var len = Math.Min(data[pos++] % (maxLen + 1), data.Length - pos);
        var slice = data.Slice(pos, len);
        pos += len;
        return Encoding.UTF8.GetString(slice);
    }

    private static byte[] BuildAuthSwitchPacket(string? pluginName, ReadOnlySpan<byte> nonceSeed)
    {
        if (pluginName is null)
        {
            // Legacy 1-byte AuthSwitchRequest (0xFE) -> defaults to mysql_native_password
            return [MySqlProtocol.EofHeader];
        }

        var pluginBytes = Encoding.UTF8.GetBytes(pluginName);
        var nonce = nonceSeed.Length >= 8 ? nonceSeed : s_defaultNonce;
        var packet = new byte[1 + pluginBytes.Length + 1 + nonce.Length];
        packet[0] = MySqlProtocol.EofHeader;
        pluginBytes.CopyTo(packet.AsSpan(1));
        packet[1 + pluginBytes.Length] = 0;
        nonce.CopyTo(packet.AsSpan(2 + pluginBytes.Length));
        return packet;
    }

    private static byte[] BuildFuzzedCompletionPayload(byte selector, ReadOnlySpan<byte> tail, ref int pos) =>
        (selector & 0x0F) switch
        {
            0 => BuildOkPacket(MySqlServerStatus.AutoCommit),
            1 => [MySqlProtocol.EofHeader, 0x00, 0x00, 0x02, 0x00], // Valid 5-byte EOF (< 9)
            2 => [MySqlProtocol.EofHeader], // Short 1-byte EOF (< 9)
            3 => [MySqlProtocol.EofHeader, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00], // Invalid 9-byte 0xFE!
            4 => BuildErrorPacket(1193, "HY000", "Unknown system variable"),
            5 => [], // Empty payload!
            6 => [0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00], // Result-set column count 1 (invalid completion!)
            7 => [0x05, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00], // Non-OK/non-EOF header 0x05!
            8 => [MySqlProtocol.LocalInfileHeader, (byte)'/', (byte)'e', (byte)'t', (byte)'c'], // 0xFB LOCAL INFILE!
            9 => [MySqlProtocol.OkHeader, 0x00], // Truncated OK packet!
            10 => [MySqlProtocol.OkHeader, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x02, 0x00, 0x00, 0x00], // AffectedRows > long.MaxValue
            11 => [MySqlProtocol.ErrorHeader, 0x01], // Truncated ERR packet
            12 => [(byte)(selector >> 4), 0x00, 0x00, 0x02, 0x00, 0x00, 0x00], // Arbitrary header byte
            _ => Slice(tail, ref pos, 24).ToArray(),
        };

    private static bool IsReferenceSafeSessionVariableName(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        foreach (var ch in name)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch != '_')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsReferenceSafeSessionVariableValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var quote = '\0';
        var parenDepth = 0;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (char.IsControl(c) || c == '\\')
            {
                return false;
            }

            if (quote != '\0')
            {
                if (c == quote)
                {
                    if (i + 1 < value.Length && value[i + 1] == quote)
                    {
                        i++;
                        continue;
                    }

                    quote = '\0';
                }

                continue;
            }

            if (c is '\'' or '"')
            {
                quote = c;
            }
            else if (c == '(')
            {
                parenDepth++;
            }
            else if (c == ')')
            {
                if (--parenDepth < 0)
                {
                    return false;
                }
            }
            else if (c == ',')
            {
                if (parenDepth == 0)
                {
                    return false;
                }
            }
            else if (c is ';' or '#' or '`')
            {
                return false;
            }
            else if ((c == '-' && i + 1 < value.Length && value[i + 1] == '-') ||
                     (c == '/' && i + 1 < value.Length && value[i + 1] == '*') ||
                     (c == '*' && i + 1 < value.Length && value[i + 1] == '/'))
            {
                return false;
            }
        }

        return quote == '\0' && parenDepth == 0;
    }

    private static void VerifyGeneratedSetStatementSafety(string sql, int expectedAssignments)
    {
        if (!sql.StartsWith("SET SESSION ", StringComparison.Ordinal))
        {
            throw new FuzzInvariantException($"SESSION VARIABLE SQL PREFIX VIOLATION: '{DescribeText(sql)}'");
        }

        var body = sql[4..]; // after "SET "
        var quote = '\0';
        var parenDepth = 0;
        var segmentStart = 0;
        var segments = 0;

        for (var i = 0; i < body.Length; i++)
        {
            var c = body[i];
            if (char.IsControl(c) || c == '\\')
            {
                throw new FuzzInvariantException(
                    $"SESSION VARIABLE SQL CONTROL/ESCAPE VIOLATION in '{DescribeText(sql)}' at index {i.ToString(CultureInfo.InvariantCulture)}.");
            }

            if (quote != '\0')
            {
                if (c == quote)
                {
                    if (i + 1 < body.Length && body[i + 1] == quote)
                    {
                        i++;
                        continue;
                    }

                    quote = '\0';
                }

                continue;
            }

            if (c is '\'' or '"')
            {
                quote = c;
            }
            else if (c == '(')
            {
                parenDepth++;
            }
            else if (c == ')')
            {
                if (--parenDepth < 0)
                {
                    throw new FuzzInvariantException($"SESSION VARIABLE SQL UNBALANCED PAREN in '{DescribeText(sql)}'.");
                }
            }
            else if (c is ';' or '#' or '`')
            {
                throw new FuzzInvariantException($"SESSION VARIABLE SQL INJECTION TOKEN '{c}' in '{DescribeText(sql)}'.");
            }
            else if ((c == '-' && i + 1 < body.Length && body[i + 1] == '-') ||
                     (c == '/' && i + 1 < body.Length && body[i + 1] == '*') ||
                     (c == '*' && i + 1 < body.Length && body[i + 1] == '/'))
            {
                throw new FuzzInvariantException($"SESSION VARIABLE SQL COMMENT INJECTION in '{DescribeText(sql)}'.");
            }
            else if (c == ',' && parenDepth == 0)
            {
                VerifyAssignmentSegment(body.AsSpan(segmentStart, i - segmentStart), sql);
                segments++;
                segmentStart = i + 1;
            }
        }

        if (quote != '\0' || parenDepth != 0)
        {
            throw new FuzzInvariantException($"SESSION VARIABLE SQL UNTERMINATED QUOTE/PAREN in '{DescribeText(sql)}'.");
        }

        VerifyAssignmentSegment(body.AsSpan(segmentStart), sql);
        segments++;

        if (segments != expectedAssignments)
        {
            throw new FuzzInvariantException(
                $"SESSION VARIABLE SQL ASSIGNMENT COUNT MISMATCH: expected {expectedAssignments.ToString(CultureInfo.InvariantCulture)}, parsed {segments.ToString(CultureInfo.InvariantCulture)} in '{DescribeText(sql)}'.");
        }
    }

    private static void VerifyAssignmentSegment(ReadOnlySpan<char> segment, string fullSql)
    {
        var trimmed = segment.Trim();
        if (!trimmed.StartsWith("SESSION ", StringComparison.Ordinal))
        {
            throw new FuzzInvariantException(
                $"SESSION VARIABLE SQL NON-SESSION ASSIGNMENT: '{trimmed.ToString()}' in '{DescribeText(fullSql)}'.");
        }

        var rest = trimmed[8..];
        var eq = rest.IndexOf('=');
        if (eq <= 0 || eq == rest.Length - 1)
        {
            throw new FuzzInvariantException(
                $"SESSION VARIABLE SQL MALFORMED ASSIGNMENT: '{trimmed.ToString()}' in '{DescribeText(fullSql)}'.");
        }

        var ident = rest[..eq];
        for (var i = 0; i < ident.Length; i++)
        {
            if (!char.IsAsciiLetterOrDigit(ident[i]) && ident[i] != '_')
            {
                throw new FuzzInvariantException(
                    $"SESSION VARIABLE SQL INVALID IDENTIFIER '{ident.ToString()}' in '{DescribeText(fullSql)}'.");
            }
        }
    }

    private static string DescribeText(string text) =>
        text.Length <= 128 ? text : text[..128] + "...";

    private static byte[] BuildGreetingPacket(string authPlugin, bool supportsTls)
    {
        var caps = supportsTls ? BaseCapabilities | MySqlCapabilities.Ssl : BaseCapabilities;
        var capBits = (uint)caps;
        MySqlPayloadWriter writer = new();
        try
        {
            writer.WriteByte(10);
            writer.WriteNullTerminatedString("8.4.2-loopback");
            writer.WriteUInt32(1);
            writer.WriteBytes(s_defaultNonce.AsSpan(0, 8));
            writer.WriteByte(0);
            writer.WriteUInt16((ushort)(capBits & 0xFFFF));
            writer.WriteByte(MySqlProtocol.Utf8Mb4Collation);
            writer.WriteUInt16((ushort)MySqlServerStatus.AutoCommit);
            writer.WriteUInt16((ushort)(capBits >> 16));
            writer.WriteByte(21);
            writer.WriteZero(10);
            writer.WriteBytes(s_defaultNonce.AsSpan(8, 12));
            writer.WriteByte(0);
            writer.WriteNullTerminatedString(authPlugin);
            return writer.WrittenSpan.ToArray();
        }
        finally
        {
            writer.Release();
        }
    }

    private static byte[] BuildOkPacket(MySqlServerStatus status)
    {
        var value = (ushort)status;
        return [MySqlProtocol.OkHeader, 0x00, 0x00, (byte)(value & 0xFF), (byte)(value >> 8), 0x00, 0x00];
    }

    private static byte[] BuildErrorPacket(ushort code, string sqlState, string message)
    {
        MySqlPayloadWriter writer = new();
        try
        {
            writer.WriteByte(MySqlProtocol.ErrorHeader);
            writer.WriteUInt16(code);
            writer.WriteByte((byte)'#');
            writer.WriteUtf8(sqlState);
            writer.WriteUtf8(message);
            return writer.WrittenSpan.ToArray();
        }
        finally
        {
            writer.Release();
        }
    }

    private static bool IsExpectedAuthException(Exception ex) =>
        ex is InvalidDataException or
            EndOfStreamException or
            MySqlException or
            AuthenticationException or
            NotSupportedException or
            DecoderFallbackException ||
        (ex is InvalidOperationException ioe &&
            ioe.Message.Contains("authentication response is too large", StringComparison.Ordinal));

    private static bool IsExpectedConnectException(Exception ex) =>
        IsExpectedAuthException(ex) ||
        ex is ArgumentException or
            IOException or
            SocketException or
            OperationCanceledException or
            ObjectDisposedException;

    // -------------------------------------------------------------------------
    // Scripted/repeating adversarial server stream (in-memory)
    // -------------------------------------------------------------------------

    private readonly record struct ServerAuthStep(byte[] Payload);

    private sealed class AdversarialAuthServerStream : Stream
    {
        private readonly List<ServerAuthStep> _steps;
        private readonly bool _loopTail;
        private readonly int _chunkSize;
        private readonly List<(int AfterServerPackets, byte[] Bytes)> _clientWrites = [];
        private readonly List<byte[]> _deliveredServerPackets = [];

        private byte[] _currentFrame = [];
        private int _currentOffset;
        private int _scriptCursor;
        private byte _nextSequence;
        private bool _clientWroteSinceLastDelivery;
        private byte _lastClientSequence;
        private bool _disposed;

        internal AdversarialAuthServerStream(
            List<ServerAuthStep> steps,
            bool loopTail,
            int chunkSize,
            byte initialSequence)
        {
            _steps = steps;
            _loopTail = loopTail;
            _chunkSize = Math.Max(1, chunkSize);
            _nextSequence = initialSequence;
        }

        internal int ServerAuthPacketsDelivered => _deliveredServerPackets.Count;

        internal IReadOnlyList<byte[]> DeliveredServerPackets => _deliveredServerPackets;

        internal byte[] GetAllAuthWrittenBytes()
        {
            var total = 0;
            foreach (var (_, bytes) in _clientWrites)
            {
                total += bytes.Length;
            }

            var result = new byte[total];
            var offset = 0;
            foreach (var (_, bytes) in _clientWrites)
            {
                bytes.CopyTo(result, offset);
                offset += bytes.Length;
            }

            return result;
        }

        internal byte[] GetBytesWrittenAtStep(int afterServerPackets)
        {
            var total = 0;
            foreach (var (step, bytes) in _clientWrites)
            {
                if (step == afterServerPackets)
                {
                    total += bytes.Length;
                }
            }

            if (total == 0)
            {
                return [];
            }

            var result = new byte[total];
            var offset = 0;
            foreach (var (step, bytes) in _clientWrites)
            {
                if (step == afterServerPackets)
                {
                    bytes.CopyTo(result, offset);
                    offset += bytes.Length;
                }
            }

            return result;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            RecordClientWrite(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer) =>
            RecordClientWrite(buffer);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            RecordClientWrite(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            RecordClientWrite(buffer.AsSpan(offset, count));
            return Task.CompletedTask;
        }

        private void RecordClientWrite(ReadOnlySpan<byte> span)
        {
            if (span.IsEmpty || _disposed)
            {
                return;
            }

            // Ignore COM_QUIT written during conn.DisposeAsync() so post-auth cleanup doesn't pollute auth writes.
            if (span.Length == 5 &&
                span[0] == 1 && span[1] == 0 && span[2] == 0 && span[3] == 0 &&
                span[4] == (byte)MySqlCommand.Quit)
            {
                return;
            }

            var copy = span.ToArray();
            _clientWrites.Add((_deliveredServerPackets.Count, copy));
            if (copy.Length >= 4)
            {
                _lastClientSequence = copy[3];
                _clientWroteSinceLastDelivery = true;
            }
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadCore(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer) =>
            ReadCore(buffer);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new ValueTask<int>(ReadCore(buffer.Span));
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(ReadCore(buffer.AsSpan(offset, count)));
        }

        private int ReadCore(Span<byte> destination)
        {
            if (destination.IsEmpty)
            {
                return 0;
            }

            if (_currentOffset >= _currentFrame.Length)
            {
                if (!TryQueueNextServerPacket())
                {
                    return 0;
                }
            }

            var available = _currentFrame.Length - _currentOffset;
            var toCopy = Math.Min(Math.Min(available, destination.Length), _chunkSize);
            _currentFrame.AsSpan(_currentOffset, toCopy).CopyTo(destination);
            _currentOffset += toCopy;
            return toCopy;
        }

        private bool TryQueueNextServerPacket()
        {
            if (_deliveredServerPackets.Count >= HardDeliveryLimit)
            {
                throw new FuzzInvariantException(
                    $"UNBOUNDED AUTH LOOP DETECTED: client kept reading past {HardDeliveryLimit.ToString(CultureInfo.InvariantCulture)} server auth packets (MaxAuthenticationRounds is {MaxExpectedAuthRounds.ToString(CultureInfo.InvariantCulture)})!");
            }

            if (_scriptCursor >= _steps.Count)
            {
                if (!_loopTail || _steps.Count == 0)
                {
                    return false;
                }

                // Loop over the tail (or full script) so adversarial server NEVER runs out of packets!
                _scriptCursor = _steps.Count >= 2 && _steps[^1].Payload.Length > 20 ? _steps.Count - 2 : _steps.Count - 1;
            }

            var step = _steps[_scriptCursor++];
            byte seq;
            if (_clientWroteSinceLastDelivery)
            {
                seq = (byte)(_lastClientSequence + 1);
                _clientWroteSinceLastDelivery = false;
            }
            else
            {
                seq = _nextSequence;
            }

            _nextSequence = (byte)(seq + 1);

            var payload = step.Payload;
            var frame = new byte[MySqlProtocol.PacketHeaderLength + payload.Length];
            MySqlPacketReader.WriteHeader(frame, payload.Length, seq);
            payload.CopyTo(frame.AsSpan(MySqlProtocol.PacketHeaderLength));

            _currentFrame = frame;
            _currentOffset = 0;
            _deliveredServerPackets.Add(payload);
            return true;
        }

        public override void Flush()
        {
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            _disposed = true;
            base.Dispose(disposing);
        }
    }

    // -------------------------------------------------------------------------
    // Reusable persistent loopback TCP server for Mode 3 (zero port exhaustion)
    // -------------------------------------------------------------------------

    private enum LoopbackAttemptKind
    {
        PlaintextNoTlsCap,
        TlsDropAfterSslRequest,
        TlsGarbageAfterSslRequest,
        RealTlsHandshake,
        GreetingError,
    }

    private sealed class LoopbackScenarioPlan(
        LoopbackAttemptKind attempt1Kind,
        bool attempt2AdvertiseTls,
        string greetingPlugin,
        bool sendUnsolicited0104)
    {
        private int _acceptedConnections;
        private int _plaintextCanaryDetected;

        internal LoopbackAttemptKind Attempt1Kind { get; } = attempt1Kind;
        internal bool Attempt2AdvertiseTls { get; } = attempt2AdvertiseTls;
        internal string GreetingPlugin { get; } = greetingPlugin;
        internal bool SendUnsolicited0104 { get; } = sendUnsolicited0104;

        internal int AcceptedConnections => Volatile.Read(ref _acceptedConnections);
        internal bool PlaintextCanaryDetected => Volatile.Read(ref _plaintextCanaryDetected) != 0;

        internal int RecordAccept() => Interlocked.Increment(ref _acceptedConnections);

        internal void ScanPlaintext(ReadOnlySpan<byte> bytes)
        {
            if (ContainsCanary(bytes))
            {
                Volatile.Write(ref _plaintextCanaryDetected, 1);
            }
        }
    }

    private sealed class LoopbackHandshakeServer
    {
        private readonly TcpListener _listener;
        private readonly object _gate = new();
        private LoopbackScenarioPlan? _activePlan;
        private int _activeHandlers;
        private TaskCompletionSource _idleTcs = CreateCompletedTcs();

        internal LoopbackHandshakeServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start(backlog: 16);
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(AcceptLoopAsync);
        }

        internal int Port { get; }

        internal void ArmScenario(LoopbackScenarioPlan plan)
        {
            lock (_gate)
            {
                _activePlan = plan;
            }
        }

        internal void WaitIdle(TimeSpan timeout)
        {
            Task idleTask;
            lock (_gate)
            {
                idleTask = _idleTcs.Task;
            }

            if (!idleTask.IsCompleted)
            {
                try
                {
                    idleTask.WaitAsync(timeout).GetAwaiter().GetResult();
                }
                catch (TimeoutException)
                {
                }
            }
        }

        private async Task AcceptLoopAsync()
        {
            while (true)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                }
                catch
                {
                    return;
                }

                LoopbackScenarioPlan? plan;
                lock (_gate)
                {
                    plan = _activePlan;
                    if (_activeHandlers++ == 0)
                    {
                        _idleTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    }
                }

                _ = HandleClientAsync(client, plan);
            }
        }

        private async Task HandleClientAsync(TcpClient client, LoopbackScenarioPlan? plan)
        {
            try
            {
                client.NoDelay = true;
                if (plan is null)
                {
                    return;
                }

                var attempt = plan.RecordAccept();
                await using var rawStream = client.GetStream();

                if (attempt == 1)
                {
                    switch (plan.Attempt1Kind)
                    {
                        case LoopbackAttemptKind.GreetingError:
                            await WriteFrameAsync(rawStream, 0, BuildErrorPacket(1040, "08004", "Too many connections")).ConfigureAwait(false);
                            return;

                        case LoopbackAttemptKind.PlaintextNoTlsCap:
                            await WriteFrameAsync(rawStream, 0, BuildGreetingPacket(plan.GreetingPlugin, supportsTls: false)).ConfigureAwait(false);
                            await ServeAuthPlaintextAsync(rawStream, plan).ConfigureAwait(false);
                            return;

                        case LoopbackAttemptKind.TlsDropAfterSslRequest:
                            await WriteFrameAsync(rawStream, 0, BuildGreetingPacket(plan.GreetingPlugin, supportsTls: true)).ConfigureAwait(false);
                            var sslReq1 = await TryReadFrameAsync(rawStream).ConfigureAwait(false);
                            if (sslReq1 is not null)
                            {
                                plan.ScanPlaintext(sslReq1.Value.Payload);
                            }

                            // Reset connection immediately to trigger IOException during TLS upgrade (no TIME_WAIT!).
                            client.Client.LingerState = new LingerOption(enable: true, seconds: 0);
                            return;

                        case LoopbackAttemptKind.TlsGarbageAfterSslRequest:
                            await WriteFrameAsync(rawStream, 0, BuildGreetingPacket(plan.GreetingPlugin, supportsTls: true)).ConfigureAwait(false);
                            var sslReq2 = await TryReadFrameAsync(rawStream).ConfigureAwait(false);
                            if (sslReq2 is not null)
                            {
                                plan.ScanPlaintext(sslReq2.Value.Payload);
                            }

                            await rawStream.WriteAsync(new byte[] { 0xFF, 0x00, 0x00, 0x00, 0x15, 0x03, 0x01, 0x00 }).ConfigureAwait(false);
                            await rawStream.FlushAsync().ConfigureAwait(false);
                            client.Client.LingerState = new LingerOption(enable: true, seconds: 0);
                            return;

                        case LoopbackAttemptKind.RealTlsHandshake:
                            await WriteFrameAsync(rawStream, 0, BuildGreetingPacket(plan.GreetingPlugin, supportsTls: true)).ConfigureAwait(false);
                            var sslReq3 = await TryReadFrameAsync(rawStream).ConfigureAwait(false);
                            if (sslReq3 is null)
                            {
                                return;
                            }

                            plan.ScanPlaintext(sslReq3.Value.Payload);
                            var isSslReq = sslReq3.Value.Payload.Length == 32 &&
                                (BinaryPrimitives.ReadUInt32LittleEndian(sslReq3.Value.Payload) & (uint)MySqlCapabilities.Ssl) != 0;
                            if (!isSslReq)
                            {
                                // Client had SslMode=Disabled and sent HandshakeResponse41 directly!
                                await WriteFrameAsync(rawStream, (byte)(sslReq3.Value.Seq + 1), BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);
                                _ = await TryReadFrameAsync(rawStream).ConfigureAwait(false);
                                return;
                            }

                            using (var cert = CreateCertificate())
                            await using (var tls = new SslStream(rawStream, leaveInnerStreamOpen: false))
                            {
                                await tls.AuthenticateAsServerAsync(
                                    cert,
                                    clientCertificateRequired: false,
                                    enabledSslProtocols: SslProtocols.Tls12 | SslProtocols.Tls13,
                                    checkCertificateRevocation: false).ConfigureAwait(false);

                                var hs = await TryReadFrameAsync(tls).ConfigureAwait(false);
                                if (hs is null)
                                {
                                    return;
                                }

                                if (plan.SendUnsolicited0104)
                                {
                                    await WriteFrameAsync(tls, (byte)(hs.Value.Seq + 1), [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]).ConfigureAwait(false);
                                    var next = await TryReadFrameAsync(tls).ConfigureAwait(false);
                                    if (next is not null)
                                    {
                                        await WriteFrameAsync(tls, (byte)(next.Value.Seq + 1), BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);
                                        _ = await TryReadFrameAsync(tls).ConfigureAwait(false);
                                    }
                                }
                                else
                                {
                                    await WriteFrameAsync(tls, (byte)(hs.Value.Seq + 1), BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);
                                    _ = await TryReadFrameAsync(tls).ConfigureAwait(false);
                                }
                            }

                            return;
                    }
                }
                else
                {
                    // Attempt 2 (plaintext fallback after Preferred TLS failure)
                    await WriteFrameAsync(rawStream, 0, BuildGreetingPacket(plan.GreetingPlugin, supportsTls: plan.Attempt2AdvertiseTls)).ConfigureAwait(false);
                    await ServeAuthPlaintextAsync(rawStream, plan).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException or ObjectDisposedException or EndOfStreamException)
            {
            }
            finally
            {
                try
                {
                    client.Client.LingerState = new LingerOption(enable: true, seconds: 0);
                }
                catch
                {
                }

                client.Dispose();
                lock (_gate)
                {
                    if (--_activeHandlers == 0)
                    {
                        _idleTcs.TrySetResult();
                    }
                }
            }
        }

        private static async Task ServeAuthPlaintextAsync(Stream rawStream, LoopbackScenarioPlan plan)
        {
            var clientResp = await TryReadFrameAsync(rawStream).ConfigureAwait(false);
            if (clientResp is null)
            {
                return;
            }

            plan.ScanPlaintext(clientResp.Value.Payload);
            if (plan.SendUnsolicited0104)
            {
                await WriteFrameAsync(
                    rawStream,
                    (byte)(clientResp.Value.Seq + 1),
                    [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]).ConfigureAwait(false);
                var next = await TryReadFrameAsync(rawStream).ConfigureAwait(false);
                if (next is not null)
                {
                    plan.ScanPlaintext(next.Value.Payload);
                }

                return;
            }

            await WriteFrameAsync(rawStream, (byte)(clientResp.Value.Seq + 1), BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);
            var quit = await TryReadFrameAsync(rawStream).ConfigureAwait(false);
            if (quit is not null)
            {
                plan.ScanPlaintext(quit.Value.Payload);
            }
        }

        private static async Task WriteFrameAsync(Stream stream, byte sequence, byte[] payload)
        {
            var frame = new byte[MySqlProtocol.PacketHeaderLength + payload.Length];
            MySqlPacketReader.WriteHeader(frame, payload.Length, sequence);
            payload.CopyTo(frame.AsSpan(MySqlProtocol.PacketHeaderLength));
            await stream.WriteAsync(frame).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
        }

        private static async Task<(byte Seq, byte[] Payload)?> TryReadFrameAsync(Stream stream)
        {
            var header = new byte[MySqlProtocol.PacketHeaderLength];
            try
            {
                await stream.ReadExactlyAsync(header).ConfigureAwait(false);
            }
            catch (EndOfStreamException)
            {
                return null;
            }

            var length = header[0] | (header[1] << 8) | (header[2] << 16);
            if (length > 256 * 1024)
            {
                return null;
            }

            var payload = new byte[length];
            if (length > 0)
            {
                try
                {
                    await stream.ReadExactlyAsync(payload).ConfigureAwait(false);
                }
                catch (EndOfStreamException)
                {
                    return null;
                }
            }

            return (header[3], payload);
        }

        private static TaskCompletionSource CreateCompletedTcs()
        {
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            tcs.SetResult();
            return tcs;
        }
    }
}
