using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient.Tests;

/// <summary>
/// Regression tests for MySQL Wave 4 security, protocol hardening, and connection state fixes.
/// </summary>
[TestClass]
public sealed class MySqlWave4HardeningTests
{
    private static readonly byte[] s_nonce =
    [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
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

    // --- 1a: Unbounded authentication continuation loop DoS cap ---

    [TestMethod]
    public async Task EndlessAuthSwitchRequestsAreRejectedByRoundCap()
    {
        var switchRoundsSent = 0;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await WriteServerPacketAsync(stream, 0, BuildGreeting(MySqlProtocol.NativePasswordPlugin)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false);

            byte seq = 2;
            byte[] authSwitch = [MySqlProtocol.EofHeader, .. Encoding.UTF8.GetBytes(MySqlProtocol.NativePasswordPlugin), 0, .. s_nonce, 0];
            try
            {
                for (var i = 0; i < 32; i++)
                {
                    await WriteServerPacketAsync(stream, seq, authSwitch).ConfigureAwait(false);
                    switchRoundsSent++;
                    var (clientSeq, _) = await ReadClientPacketWithSequenceAsync(stream).ConfigureAwait(false);
                    seq = (byte)(clientSeq + 1);
                }
            }
            catch (Exception ex) when (ex is IOException or EndOfStreamException or SocketException or ObjectDisposedException)
            {
            }
        });

        var options = CreateOptions(port);
        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.AreEqual(8, switchRoundsSent);
    }

    [TestMethod]
    public async Task EndlessAuthFastSuccessPacketsAreRejectedByRoundCap()
    {
        var packetsSent = 0;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await WriteServerPacketAsync(stream, 0, BuildGreeting(MySqlProtocol.CachingSha2PasswordPlugin)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false);

            try
            {
                for (var i = 0; i < 32; i++)
                {
                    await WriteServerPacketAsync(
                        stream,
                        (byte)(2 + i),
                        [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFastSuccess]).ConfigureAwait(false);
                    packetsSent++;
                }

                _ = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
            {
            }
        });

        var options = CreateOptions(port);
        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.IsTrue(packetsSent >= 8);
    }

    [TestMethod]
    public async Task EndlessAuthFullAuthenticationPacketsAreRejectedByRoundCap()
    {
        using var certificate = CreateCertificate();
        var roundsSent = 0;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var rawStream = client.GetStream();
            await WriteServerPacketAsync(
                rawStream,
                0,
                BuildGreeting(MySqlProtocol.CachingSha2PasswordPlugin, supportsTls: true)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(rawStream).ConfigureAwait(false); // SSLRequest

            await using var tls = new SslStream(rawStream, leaveInnerStreamOpen: false);
            await tls.AuthenticateAsServerAsync(
                certificate,
                clientCertificateRequired: false,
                enabledSslProtocols: SslProtocols.Tls12 | SslProtocols.Tls13,
                checkCertificateRevocation: false).ConfigureAwait(false);

            var (clientSeq, _) = await ReadClientPacketWithSequenceAsync(tls).ConfigureAwait(false);
            var seq = (byte)(clientSeq + 1);
            try
            {
                for (var i = 0; i < 32; i++)
                {
                    await WriteServerPacketAsync(
                        tls,
                        seq,
                        [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]).ConfigureAwait(false);
                    roundsSent++;
                    (clientSeq, _) = await ReadClientPacketWithSequenceAsync(tls).ConfigureAwait(false);
                    seq = (byte)(clientSeq + 1);
                }
            }
            catch (Exception ex) when (ex is IOException or EndOfStreamException or SocketException or ObjectDisposedException)
            {
            }
        });

        var options = CreateOptions(port) with { SslMode = MySqlSslMode.Required };
        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.AreEqual(8, roundsSent);
    }

    // --- 1b: Cleartext password leak prevention on unsolicited 0x01 0x04 ---

    [TestMethod]
    public async Task UnsolicitedAuthFullAuthenticationWithNativePasswordOverTlsRejectsWithoutLeakingCleartext()
    {
        using var certificate = CreateCertificate();
        byte[] trailingClientBytes = [];
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var rawStream = client.GetStream();
            await WriteServerPacketAsync(
                rawStream,
                0,
                BuildGreeting(MySqlProtocol.NativePasswordPlugin, supportsTls: true)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(rawStream).ConfigureAwait(false); // SSLRequest

            await using var tls = new SslStream(rawStream, leaveInnerStreamOpen: false);
            await tls.AuthenticateAsServerAsync(
                certificate,
                clientCertificateRequired: false,
                enabledSslProtocols: SslProtocols.Tls12 | SslProtocols.Tls13,
                checkCertificateRevocation: false).ConfigureAwait(false);

            var (clientSeq, _) = await ReadClientPacketWithSequenceAsync(tls).ConfigureAwait(false);

            // Malicious server sends caching_sha2_password AuthFullAuthentication (0x01 0x04) on a
            // mysql_native_password TLS session to trick the client into sending its plaintext password.
            await WriteServerPacketAsync(
                tls,
                (byte)(clientSeq + 1),
                [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]).ConfigureAwait(false);

            trailingClientBytes = await ReadUntilDisconnectAsync(tls).ConfigureAwait(false);
        });

        var options = CreateOptions(port) with
        {
            Password = "super-secret-password",
            SslMode = MySqlSslMode.Required,
            AllowCleartextPassword = false,
        };

        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.IsEmpty(
            trailingClientBytes,
            "Client must never send plaintext password bytes on unsolicited 0x01 0x04 for mysql_native_password.");
    }

    [TestMethod]
    public async Task UnsolicitedAuthFastSuccessWithNativePasswordIsRejected()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await WriteServerPacketAsync(stream, 0, BuildGreeting(MySqlProtocol.NativePasswordPlugin)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            await WriteServerPacketAsync(
                stream,
                2,
                [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFastSuccess]).ConfigureAwait(false);
            _ = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
        });

        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(CreateOptions(port)).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    [TestMethod]
    public async Task UnsolicitedAuthFullAuthenticationWithSha256PasswordOverTlsIsRejected()
    {
        using var certificate = CreateCertificate();
        byte[] trailingClientBytes = [];
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var rawStream = client.GetStream();
            await WriteServerPacketAsync(
                rawStream,
                0,
                BuildGreeting(MySqlProtocol.Sha256PasswordPlugin, supportsTls: true)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(rawStream).ConfigureAwait(false); // SSLRequest

            await using var tls = new SslStream(rawStream, leaveInnerStreamOpen: false);
            await tls.AuthenticateAsServerAsync(
                certificate,
                clientCertificateRequired: false,
                enabledSslProtocols: SslProtocols.Tls12 | SslProtocols.Tls13,
                checkCertificateRevocation: false).ConfigureAwait(false);

            var (clientSeq, _) = await ReadClientPacketWithSequenceAsync(tls).ConfigureAwait(false);
            await WriteServerPacketAsync(
                tls,
                (byte)(clientSeq + 1),
                [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]).ConfigureAwait(false);

            trailingClientBytes = await ReadUntilDisconnectAsync(tls).ConfigureAwait(false);
        });

        var options = CreateOptions(port) with
        {
            SslMode = MySqlSslMode.Required,
            AuthenticationPlugin = MySqlAuthenticationPlugin.Sha256Password,
        };

        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.IsEmpty(trailingClientBytes);
    }

    [TestMethod]
    public async Task CachingSha2PasswordFullAuthenticationOverTlsSucceeds()
    {
        using var certificate = CreateCertificate();
        byte[] receivedPassword = [];
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var rawStream = client.GetStream();
            await WriteServerPacketAsync(
                rawStream,
                0,
                BuildGreeting(MySqlProtocol.CachingSha2PasswordPlugin, supportsTls: true)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(rawStream).ConfigureAwait(false); // SSLRequest

            await using var tls = new SslStream(rawStream, leaveInnerStreamOpen: false);
            await tls.AuthenticateAsServerAsync(
                certificate,
                clientCertificateRequired: false,
                enabledSslProtocols: SslProtocols.Tls12 | SslProtocols.Tls13,
                checkCertificateRevocation: false).ConfigureAwait(false);

            var (clientSeq, _) = await ReadClientPacketWithSequenceAsync(tls).ConfigureAwait(false);
            await WriteServerPacketAsync(
                tls,
                (byte)(clientSeq + 1),
                [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFullAuthentication]).ConfigureAwait(false);

            (clientSeq, receivedPassword) = await ReadClientPacketWithSequenceAsync(tls).ConfigureAwait(false);
            await WriteServerPacketAsync(
                tls,
                (byte)(clientSeq + 1),
                BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);

            _ = await ReadClientPacketAsync(tls).ConfigureAwait(false); // COM_QUIT
        });

        var options = CreateOptions(port) with
        {
            SslMode = MySqlSslMode.Required,
            AllowCleartextPassword = false,
            AuthenticationPlugin = MySqlAuthenticationPlugin.CachingSha2Password,
        };

        await using var conn = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);
        Assert.IsTrue(conn.IsSecure);
        await conn.DisposeAsync().ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        CollectionAssert.AreEqual(Encoding.UTF8.GetBytes("pass\0"), receivedPassword);
    }

    [TestMethod]
    public async Task CachingSha2PasswordFastAuthenticationSucceeds()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await WriteServerPacketAsync(stream, 0, BuildGreeting(MySqlProtocol.CachingSha2PasswordPlugin)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            await WriteServerPacketAsync(
                stream,
                2,
                [MySqlProtocol.AuthMoreDataHeader, MySqlProtocol.AuthFastSuccess]).ConfigureAwait(false);
            await WriteServerPacketAsync(stream, 3, BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false); // COM_QUIT
        });

        var options = CreateOptions(port) with
        {
            AuthenticationPlugin = MySqlAuthenticationPlugin.CachingSha2Password,
        };

        await using var conn = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);
        Assert.IsTrue(conn.IsUsable);
        await conn.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    // --- 1c: Pinned AuthenticationPlugin bypass rejection on AuthSwitchRequest (0xFE) ---

    [TestMethod]
    [DataRow(MySqlAuthenticationPlugin.CachingSha2Password, MySqlProtocol.NativePasswordPlugin)]
    [DataRow(MySqlAuthenticationPlugin.Sha256Password, MySqlProtocol.NativePasswordPlugin)]
    [DataRow(MySqlAuthenticationPlugin.NativePassword, MySqlProtocol.CachingSha2PasswordPlugin)]
    [DataRow(MySqlAuthenticationPlugin.CachingSha2Password, "unknown_plugin")]
    public async Task PinnedAuthenticationPluginRejectsAuthSwitchToDifferentPlugin(
        MySqlAuthenticationPlugin pinned,
        string switchedPlugin)
    {
        byte[] trailingClientBytes = [];
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await WriteServerPacketAsync(stream, 0, BuildGreeting(MySqlProtocol.CachingSha2PasswordPlugin)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false);

            byte[] authSwitch = [MySqlProtocol.EofHeader, .. Encoding.UTF8.GetBytes(switchedPlugin), 0, .. s_nonce, 0];
            await WriteServerPacketAsync(stream, 2, authSwitch).ConfigureAwait(false);
            trailingClientBytes = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
        });

        var options = CreateOptions(port) with
        {
            AuthenticationPlugin = pinned,
            AllowPublicKeyRetrieval = true,
        };

        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.IsEmpty(trailingClientBytes, "Client must not respond to a downgraded AuthSwitchRequest.");
    }

    [TestMethod]
    public async Task PinnedNativePasswordOverTlsRejectsAuthSwitchToClearPasswordEvenWhenAllowed()
    {
        using var certificate = CreateCertificate();
        byte[] trailingClientBytes = [];
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var rawStream = client.GetStream();
            await WriteServerPacketAsync(
                rawStream,
                0,
                BuildGreeting(MySqlProtocol.NativePasswordPlugin, supportsTls: true)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(rawStream).ConfigureAwait(false); // SSLRequest

            await using var tls = new SslStream(rawStream, leaveInnerStreamOpen: false);
            await tls.AuthenticateAsServerAsync(
                certificate,
                clientCertificateRequired: false,
                enabledSslProtocols: SslProtocols.Tls12 | SslProtocols.Tls13,
                checkCertificateRevocation: false).ConfigureAwait(false);

            var (clientSeq, _) = await ReadClientPacketWithSequenceAsync(tls).ConfigureAwait(false);
            byte[] authSwitch = [MySqlProtocol.EofHeader, .. Encoding.UTF8.GetBytes(MySqlProtocol.ClearPasswordPlugin), 0];
            await WriteServerPacketAsync(tls, (byte)(clientSeq + 1), authSwitch).ConfigureAwait(false);
            trailingClientBytes = await ReadUntilDisconnectAsync(tls).ConfigureAwait(false);
        });

        var options = CreateOptions(port) with
        {
            SslMode = MySqlSslMode.Required,
            AllowCleartextPassword = true,
            AuthenticationPlugin = MySqlAuthenticationPlugin.NativePassword,
        };

        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.IsEmpty(trailingClientBytes);
    }

    [TestMethod]
    public async Task PinnedAuthenticationPluginAllowsAuthSwitchToSamePlugin()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await WriteServerPacketAsync(stream, 0, BuildGreeting(MySqlProtocol.NativePasswordPlugin)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false);

            byte[] authSwitch = [MySqlProtocol.EofHeader, .. Encoding.UTF8.GetBytes(MySqlProtocol.CachingSha2PasswordPlugin), 0, .. s_nonce, 0];
            await WriteServerPacketAsync(stream, 2, authSwitch).ConfigureAwait(false);
            var (clientSeq, _) = await ReadClientPacketWithSequenceAsync(stream).ConfigureAwait(false);
            await WriteServerPacketAsync(stream, (byte)(clientSeq + 1), BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false); // COM_QUIT
        });

        var options = CreateOptions(port) with
        {
            AuthenticationPlugin = MySqlAuthenticationPlugin.CachingSha2Password,
        };

        await using var conn = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);
        Assert.IsTrue(conn.IsUsable);
        await conn.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    [TestMethod]
    public async Task DefaultAuthenticationPluginAllowsAuthSwitchToSupportedPlugin()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await WriteServerPacketAsync(stream, 0, BuildGreeting(MySqlProtocol.NativePasswordPlugin)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false);

            byte[] authSwitch = [MySqlProtocol.EofHeader, .. Encoding.UTF8.GetBytes(MySqlProtocol.CachingSha2PasswordPlugin), 0, .. s_nonce, 0];
            await WriteServerPacketAsync(stream, 2, authSwitch).ConfigureAwait(false);
            var (clientSeq, _) = await ReadClientPacketWithSequenceAsync(stream).ConfigureAwait(false);
            await WriteServerPacketAsync(stream, (byte)(clientSeq + 1), BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false); // COM_QUIT
        });

        await using var conn = await MySqlClient.ConnectAsync(CreateOptions(port)).ConfigureAwait(false);
        Assert.IsTrue(conn.IsUsable);
        await conn.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    // --- 1d: SessionVariables value validation & HandleCompletionPacket strict header check ---

    [TestMethod]
    [DataRow("'STRICT_TRANS_TABLES'")]
    [DataRow("'STRICT_TRANS_TABLES,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO'")]
    [DataRow("''")]
    [DataRow("0")]
    [DataRow("1")]
    [DataRow("-1")]
    [DataRow("ON")]
    [DataRow("OFF")]
    [DataRow("DEFAULT")]
    [DataRow("@@sql_mode")]
    [DataRow("@@SESSION.sql_mode")]
    [DataRow("'+00:00'")]
    [DataRow("'America/New_York'")]
    [DataRow("'a''b'")]
    [DataRow("CONCAT(@@sql_mode, ',STRICT_TRANS_TABLES')")]
    public void SessionVariableValueValidatorAcceptsLegitimateValues(string value)
    {
        Assert.IsTrue(MySqlConnection.IsValidSessionVariableValue(value));
    }

    [TestMethod]
    [DataRow("1; SELECT 1")]
    [DataRow("'STRICT_TRANS_TABLES'; SELECT 1")]
    [DataRow("1, GLOBAL max_connections=1")]
    [DataRow("'STRICT_TRANS_TABLES', PERSIST max_connections=1")]
    [DataRow("1, @@GLOBAL.super_read_only=0")]
    [DataRow("1 -- comment")]
    [DataRow("1 /* comment */")]
    [DataRow("1 # comment")]
    [DataRow("1\nSELECT 1")]
    [DataRow("1\r\n")]
    [DataRow("1\0")]
    [DataRow("'a\0b'")]
    [DataRow("'a\nb'")]
    [DataRow("'a\\'; SELECT 1'")]
    [DataRow("'unterminated")]
    [DataRow("CONCAT(1, 2")]
    [DataRow("1), GLOBAL max_connections=1")]
    [DataRow("`sql_mode`")]
    [DataRow("")]
    [DataRow("   ")]
    public async Task SessionVariablesRejectsInjectionAndControlCharactersBeforeConnecting(string dangerousValue)
    {
        var options = new MySqlConnectOptions
        {
            Host = "127.0.0.1",
            Port = 1,
            SslMode = MySqlSslMode.Disabled,
            SessionVariables = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["sql_mode"] = dangerousValue,
            },
        };

        var error = await Assert.ThrowsExactlyAsync<ArgumentException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);
        StringAssert.Contains(error.Message, "sql_mode");
    }

    [TestMethod]
    public async Task SessionVariablesSendsValidatedSetStatementAndRejectsPostConnectMutationOnReset()
    {
        var receivedSetSql = string.Empty;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await CompleteNativeHandshakeAsync(stream).ConfigureAwait(false);

            var setCmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual((byte)MySqlCommand.Query, setCmd[0]);
            receivedSetSql = Encoding.UTF8.GetString(setCmd, 1, setCmd.Length - 1);
            await WriteServerPacketAsync(stream, 1, BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);

            var resetCmd = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual((byte)MySqlCommand.ResetConnection, resetCmd[0]);
            await WriteServerPacketAsync(stream, 1, BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);

            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false); // COM_QUIT
        });

        var vars = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["sql_mode"] = "'STRICT_TRANS_TABLES,NO_ZERO_DATE'",
            ["wait_timeout"] = "30",
        };
        var options = CreateOptions(port) with { SessionVariables = vars };

        await using var conn = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);
        Assert.AreEqual(
            "SET SESSION sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE', SESSION wait_timeout=30",
            receivedSetSql);

        // Mutating the dictionary after ConnectAsync must still be caught inside ApplySessionVariablesAsync.
        vars["wait_timeout"] = "30; SELECT 1";
        await Assert.ThrowsExactlyAsync<ArgumentException>(
            () => conn.ResetAsync().AsTask()).ConfigureAwait(false);

        await conn.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    [TestMethod]
    [DataRow(new byte[] { 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00 })]
    [DataRow(new byte[] { 0x42, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00 })]
    [DataRow(new byte[] { 0xFB, 0x2F, 0x65, 0x74, 0x63 })]
    [DataRow(new byte[] { })]
    [DataRow(new byte[] { 0xFE, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 })]
    public async Task HandleCompletionPacketRejectsUnexpectedHeaderBytesOnSessionVariablesAndPing(byte[] badPacket)
    {
        // 1. During ApplySessionVariablesAsync (handshake)
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            var serverTask = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                await using var stream = client.GetStream();
                await CompleteNativeHandshakeAsync(stream).ConfigureAwait(false);
                _ = await ReadClientPacketAsync(stream).ConfigureAwait(false); // SET SESSION ...
                await WriteServerPacketAsync(stream, 1, badPacket).ConfigureAwait(false);
                _ = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
            });

            var options = CreateOptions(port) with
            {
                SessionVariables = new Dictionary<string, string>(StringComparer.Ordinal) { ["wait_timeout"] = "10" },
            };

            await Assert.ThrowsExactlyAsync<InvalidDataException>(
                () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);
            await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }

        // 2. During PingAsync
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            var serverTask = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                await using var stream = client.GetStream();
                await CompleteNativeHandshakeAsync(stream).ConfigureAwait(false);
                var ping = await ReadClientPacketAsync(stream).ConfigureAwait(false);
                Assert.AreEqual((byte)MySqlCommand.Ping, ping[0]);
                await WriteServerPacketAsync(stream, 1, badPacket).ConfigureAwait(false);
                _ = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
            });

            await using var conn = await MySqlClient.ConnectAsync(CreateOptions(port)).ConfigureAwait(false);
            await Assert.ThrowsExactlyAsync<InvalidDataException>(
                () => conn.PingAsync().AsTask()).ConfigureAwait(false);
            Assert.IsFalse(conn.IsUsable);

            await conn.DisposeAsync().ConfigureAwait(false);
            await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
    }

    // --- 1e: SslMode.Preferred fallback hardening ---

    [TestMethod]
    [DataRow(MySqlAuthenticationPlugin.Default)]
    [DataRow(MySqlAuthenticationPlugin.ClearPassword)]
    public async Task SslModePreferredWithAllowCleartextPasswordFailsWithAuthenticationExceptionWhenServerLacksTls(
        MySqlAuthenticationPlugin plugin)
    {
        var providerCalls = 0;
        var acceptedCount = 0;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            Interlocked.Increment(ref acceptedCount);
            await using var stream = client.GetStream();
            await WriteServerPacketAsync(
                stream,
                0,
                BuildGreeting(MySqlProtocol.NativePasswordPlugin, supportsTls: false)).ConfigureAwait(false);
            _ = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
        });

        var options = CreateOptions(port) with
        {
            SslMode = MySqlSslMode.Preferred,
            AllowCleartextPassword = true,
            AuthenticationPlugin = plugin,
            AuthenticationProvider = _ =>
            {
                Interlocked.Increment(ref providerCalls);
                return ValueTask.FromResult(new SqlAuthenticationCredential("pass", SqlAuthenticationMethod.Password, "root"));
            },
        };

        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.AreEqual(1, providerCalls);
        Assert.AreEqual(1, acceptedCount);
    }

    [TestMethod]
    public async Task SslModePreferredWithAllowCleartextPasswordFailsWithAuthenticationExceptionWhenTlsHandshakeFails()
    {
        var providerCalls = 0;
        var acceptedCount = 0;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            Interlocked.Increment(ref acceptedCount);
            await using var stream = client.GetStream();
            // Server advertises TLS capability, reads SSLRequest, then sends non-TLS garbage and closes.
            await WriteServerPacketAsync(
                stream,
                0,
                BuildGreeting(MySqlProtocol.NativePasswordPlugin, supportsTls: true)).ConfigureAwait(false);
            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false); // SSLRequest
            await stream.WriteAsync(new byte[] { 0xFF, 0x00, 0x00, 0x00 }).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
        });

        var options = CreateOptions(port) with
        {
            SslMode = MySqlSslMode.Preferred,
            AllowCleartextPassword = true,
            AuthenticationProvider = _ =>
            {
                Interlocked.Increment(ref providerCalls);
                return ValueTask.FromResult(new SqlAuthenticationCredential("pass", SqlAuthenticationMethod.Password, "root"));
            },
        };

        await Assert.ThrowsExactlyAsync<AuthenticationException>(
            () => MySqlClient.ConnectAsync(options).AsTask()).ConfigureAwait(false);

        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        Assert.AreEqual(1, providerCalls);
        Assert.AreEqual(1, acceptedCount);
    }

    [TestMethod]
    public async Task SslModePreferredFallbackToPlaintextDoesNotReinvokeAuthenticationProvider()
    {
        var providerCalls = 0;
        var acceptedCount = 0;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            // Attempt 1: advertise TLS, read SSLRequest, then close socket so TLS upgrade throws IOException.
            using (var client1 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                Interlocked.Increment(ref acceptedCount);
                await using var stream1 = client1.GetStream();
                await WriteServerPacketAsync(
                    stream1,
                    0,
                    BuildGreeting(MySqlProtocol.NativePasswordPlugin, supportsTls: true)).ConfigureAwait(false);
                _ = await ReadClientPacketAsync(stream1).ConfigureAwait(false); // SSLRequest
            }

            // Attempt 2: plaintext fallback completes cleanly.
            using (var client2 = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                Interlocked.Increment(ref acceptedCount);
                await using var stream2 = client2.GetStream();
                await CompleteNativeHandshakeAsync(stream2).ConfigureAwait(false);
                _ = await ReadClientPacketAsync(stream2).ConfigureAwait(false); // COM_QUIT
            }
        });

        var options = CreateOptions(port) with
        {
            SslMode = MySqlSslMode.Preferred,
            AllowCleartextPassword = false,
            AuthenticationProvider = _ =>
            {
                Interlocked.Increment(ref providerCalls);
                return ValueTask.FromResult(new SqlAuthenticationCredential("pass", SqlAuthenticationMethod.Password, "root"));
            },
        };

        await using var conn = await MySqlClient.ConnectAsync(options).ConfigureAwait(false);
        Assert.IsFalse(conn.IsSecure);
        Assert.IsTrue(conn.IsUsable);
        Assert.AreEqual(1, providerCalls, "AuthenticationProvider must not be re-invoked during SslMode.Preferred fallback.");
        Assert.AreEqual(2, acceptedCount);

        await conn.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    // --- 3: Stale InTransaction on broken connection must surface fatal error ---

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task BeginTransactionAsyncAfterFatalWireErrorMidTransactionSurfacesFatalError(bool dropSocket)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await CompleteNativeHandshakeAsync(stream).ConfigureAwait(false);

            var begin = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual("START TRANSACTION", Encoding.UTF8.GetString(begin, 1, begin.Length - 1));
            await WriteServerPacketAsync(
                stream,
                1,
                BuildOkPacket(MySqlServerStatus.InTransaction)).ConfigureAwait(false);

            var query = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual("SELECT 1", Encoding.UTF8.GetString(query, 1, query.Length - 1));
            if (dropSocket)
            {
                // Truncated packet header + FIN -> EndOfStreamException
                await stream.WriteAsync(new byte[] { 0x05, 0x00 }).ConfigureAwait(false);
                client.Client.Shutdown(SocketShutdown.Send);
            }
            else
            {
                // Column count = 0 -> InvalidDataException while socket stays open
                await WriteServerPacketAsync(stream, 1, [0xFC, 0x00, 0x00]).ConfigureAwait(false);
            }

            _ = await ReadUntilDisconnectAsync(stream).ConfigureAwait(false);
        });

        await using var conn = await MySqlClient.ConnectAsync(CreateOptions(port)).ConfigureAwait(false);
        var tx = await conn.BeginTransactionAsync().ConfigureAwait(false);
        Assert.IsTrue(conn.InTransaction);

        if (dropSocket)
        {
            await Assert.ThrowsExactlyAsync<EndOfStreamException>(
                () => conn.QueryAsync("SELECT 1").AsTask()).ConfigureAwait(false);
        }
        else
        {
            await Assert.ThrowsExactlyAsync<InvalidDataException>(
                () => conn.QueryAsync("SELECT 1").AsTask()).ConfigureAwait(false);
        }

        Assert.IsFalse(conn.IsUsable);

        // Even though _status still has InTransaction because ROLLBACK cannot run on the dead
        // connection, BeginTransactionAsync must surface the fatal error rather than claiming
        // "A transaction is already active."
        if (dropSocket)
        {
            await Assert.ThrowsExactlyAsync<EndOfStreamException>(
                () => conn.BeginTransactionAsync().AsTask()).ConfigureAwait(false);
        }
        else
        {
            await Assert.ThrowsExactlyAsync<InvalidDataException>(
                () => conn.BeginTransactionAsync().AsTask()).ConfigureAwait(false);
        }

        // Also verify tx.DisposeAsync fails with the same fatal error rather than hanging.
        if (dropSocket)
        {
            await Assert.ThrowsExactlyAsync<EndOfStreamException>(
                () => tx.DisposeAsync().AsTask()).ConfigureAwait(false);
        }
        else
        {
            await Assert.ThrowsExactlyAsync<InvalidDataException>(
                () => tx.DisposeAsync().AsTask()).ConfigureAwait(false);
        }

        await conn.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    [TestMethod]
    public async Task BeginTransactionAsyncOnHealthyActiveTransactionStillThrowsInvalidOperationException()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
            await using var stream = client.GetStream();
            await CompleteNativeHandshakeAsync(stream).ConfigureAwait(false);

            var begin = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual("START TRANSACTION", Encoding.UTF8.GetString(begin, 1, begin.Length - 1));
            await WriteServerPacketAsync(
                stream,
                1,
                BuildOkPacket(MySqlServerStatus.InTransaction)).ConfigureAwait(false);

            var rollback = await ReadClientPacketAsync(stream).ConfigureAwait(false);
            Assert.AreEqual("ROLLBACK", Encoding.UTF8.GetString(rollback, 1, rollback.Length - 1));
            await WriteServerPacketAsync(
                stream,
                1,
                BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);

            _ = await ReadClientPacketAsync(stream).ConfigureAwait(false); // COM_QUIT
        });

        await using var conn = await MySqlClient.ConnectAsync(CreateOptions(port)).ConfigureAwait(false);
        await using (var tx = await conn.BeginTransactionAsync().ConfigureAwait(false))
        {
            Assert.IsTrue(conn.InTransaction);
            Assert.IsTrue(conn.IsUsable);
            var ex = await Assert.ThrowsExactlyAsync<InvalidOperationException>(
                () => conn.BeginTransactionAsync().AsTask()).ConfigureAwait(false);
            StringAssert.Contains(ex.Message, "already active");
            await tx.RollbackAsync().ConfigureAwait(false);
        }

        await conn.DisposeAsync().ConfigureAwait(false);
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
    }

    private static MySqlConnectOptions CreateOptions(int port) =>
      new()
      {
          Host = "127.0.0.1",
          Port = port,
          Username = "root",
          Password = "pass",
          SslMode = MySqlSslMode.Disabled,
          QueryCancellation = MySqlQueryCancellation.Disabled,
      };

    private static byte[] BuildGreeting(string authPlugin, bool supportsTls = false)
    {
        var capabilities = supportsTls
          ? BaseCapabilities | MySqlCapabilities.Ssl
          : BaseCapabilities;
        var caps = (uint)capabilities;
        MySqlPayloadWriter writer = new();
        try
        {
            writer.WriteByte(10);
            writer.WriteNullTerminatedString("8.4.2");
            writer.WriteUInt32(1);
            writer.WriteBytes(s_nonce.AsSpan(0, 8));
            writer.WriteByte(0);
            writer.WriteUInt16((ushort)(caps & 0xFFFF));
            writer.WriteByte(MySqlProtocol.Utf8Mb4Collation);
            writer.WriteUInt16((ushort)MySqlServerStatus.AutoCommit);
            writer.WriteUInt16((ushort)(caps >> 16));
            writer.WriteByte(21);
            writer.WriteZero(10);
            writer.WriteBytes(s_nonce.AsSpan(8, 12));
            writer.WriteByte(0);
            writer.WriteNullTerminatedString(authPlugin);
            return writer.WrittenSpan.ToArray();
        }
        finally
        {
            writer.Release();
        }
    }

    private static async Task CompleteNativeHandshakeAsync(Stream stream)
    {
        await WriteServerPacketAsync(stream, 0, BuildGreeting(MySqlProtocol.NativePasswordPlugin)).ConfigureAwait(false);
        _ = await ReadClientPacketAsync(stream).ConfigureAwait(false);
        await WriteServerPacketAsync(stream, 2, BuildOkPacket(MySqlServerStatus.AutoCommit)).ConfigureAwait(false);
    }

    private static byte[] BuildOkPacket(MySqlServerStatus status)
    {
        var value = (ushort)status;
        return [0x00, 0x00, 0x00, (byte)(value & 0xFF), (byte)(value >> 8), 0x00, 0x00];
    }

    private static async Task WriteServerPacketAsync(Stream stream, byte sequence, byte[] payload)
    {
        var frame = new byte[MySqlProtocol.PacketHeaderLength + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)payload.Length | ((uint)sequence << 24));
        payload.CopyTo(frame.AsSpan(MySqlProtocol.PacketHeaderLength));
        await stream.WriteAsync(frame).ConfigureAwait(false);
        await stream.FlushAsync().ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadClientPacketAsync(Stream stream)
    {
        var (_, payload) = await ReadClientPacketWithSequenceAsync(stream).ConfigureAwait(false);
        return payload;
    }

    private static async Task<(byte Sequence, byte[] Payload)> ReadClientPacketWithSequenceAsync(Stream stream)
    {
        var header = new byte[MySqlProtocol.PacketHeaderLength];
        await stream.ReadExactlyAsync(header).ConfigureAwait(false);
        var length = header[0] | (header[1] << 8) | (header[2] << 16);
        var payload = new byte[length];
        if (length > 0)
        {
            await stream.ReadExactlyAsync(payload).ConfigureAwait(false);
        }

        return (header[3], payload);
    }

    private static async Task<byte[]> ReadUntilDisconnectAsync(Stream stream)
    {
        using MemoryStream received = new();
        var buffer = new byte[256];
        try
        {
            while (true)
            {
                var read = await stream.ReadAsync(buffer).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                received.Write(buffer, 0, read);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
        }

        return received.ToArray();
    }

    private static readonly byte[] s_certificatePfx = CreateCertificatePfx();

    private static X509Certificate2 CreateCertificate() =>
      X509CertificateLoader.LoadPkcs12(s_certificatePfx, password: null);

    private static byte[] CreateCertificatePfx()
    {
        using RSA rsa = RSA.Create(2048);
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
}
