using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient;

/// <summary>A direct connection to a MySQL or MariaDB server.</summary>
public sealed partial class MySqlConnection : ISqlConnection, ISqlResultReaderConnection
{
    private static readonly Encoding s_utf8 = new UTF8Encoding(false, true);
    private static readonly Func<MySqlConnection, CancellationToken, ValueTask> s_sendPing =
        static (conn, token) =>
        {
            token.ThrowIfCancellationRequested();
            conn._writer.WriteCommand(MySqlCommand.Ping);
            return conn._writer.FlushAsync(CancellationToken.None);
        };
    private static readonly Func<MySqlConnection, CancellationToken, ValueTask<bool>> s_receivePing =
        static (conn, _) => conn.ReceivePingAsync();
    private static readonly Func<MySqlConnection, CancellationToken, ValueTask> s_sendReset =
        static (conn, token) =>
        {
            token.ThrowIfCancellationRequested();
            conn._writer.WriteCommand(MySqlCommand.ResetConnection);
            return conn._writer.FlushAsync(CancellationToken.None);
        };
    private static readonly Func<MySqlConnection, CancellationToken, ValueTask<bool>> s_receiveReset =
        static (conn, _) => conn.ReceiveResetAsync();

    private readonly MySqlConnectOptions _options;
    private readonly Socket _socket;
    private readonly Stream _stream;
    private readonly MySqlPacketReader _reader;
    private readonly MySqlPacketWriter _writer;
    private readonly MySqlPayloadWriter _payload = new();
    private readonly SqlRowPageCollectionBuilder _rowBuilder = new(null!, retainScratchOnReset: true);
    private readonly Utf8StringCache _strings;
    private readonly BoundedOrderedCommandScheduler _scheduler;
    private readonly object _statementCacheGate = new();
    private readonly LruCache<string, MySqlStatement>? _statementCache;
    private readonly MySqlCapabilities _capabilities;
    private readonly SqlAuthenticationMethod _authenticationMethod;
    private MySqlServerStatus _status = MySqlServerStatus.AutoCommit;
    private MySqlCommandInfo _lastCommandInfo = MySqlCommandInfo.Empty;
    private IReadOnlyList<MySqlColumnMetadata> _lastColumns = Array.Empty<MySqlColumnMetadata>();
    private MySqlResultShapeCache? _resultShapes;
    private DatabaseMetadata _databaseMetadata = new("MySQL", "unknown", 0, 0);
    private MySqlServerVersion _serverVersion = new("unknown", 0, 0, 0, false);
    private uint _connectionId;
    private Exception? _fatalError;
    private int _broken;
    private int _disposed;

    private MySqlConnection(
        MySqlConnectOptions options,
        Socket socket,
        Stream stream,
        bool secure,
        MySqlCapabilities capabilities,
        SqlAuthenticationMethod authenticationMethod)
    {
        _options = options;
        _socket = socket;
        _stream = stream;
        IsSecure = secure;
        _capabilities = capabilities;
        _authenticationMethod = authenticationMethod;
        _reader = new MySqlPacketReader(stream);
        _writer = new MySqlPacketWriter(stream);
        _strings = new Utf8StringCache(
          options.StringCacheCapacity,
          options.StringCacheMaximumByteLength);
        _scheduler = new BoundedOrderedCommandScheduler(
          options.PipeliningLimit,
          (int)Math.Max(16, Math.Min(4096, (long)options.PipeliningLimit * 4)),
          IsFatalError,
          _writer.FlushAsync,
          abortTransport: socket.Dispose);
        _statementCache = options.CachePreparedStatements && options.PreparedStatementCacheSize > 0
          ? new LruCache<string, MySqlStatement>(options.PreparedStatementCacheSize, StringComparer.Ordinal)
          : null;
    }

    /// <summary>Gets a value indicating whether the transport is protected by TLS.</summary>
    public bool IsSecure { get; }

    /// <summary>Gets the product name and version reported during the handshake.</summary>
    public DatabaseMetadata DatabaseMetadata => _databaseMetadata;

    /// <summary>Gets the parsed server version, including the MariaDB micro version.</summary>
    public MySqlServerVersion ServerVersion => _serverVersion;

    /// <summary>Gets the server side identifier of this session, used by <c>KILL QUERY</c>.</summary>
    public uint ConnectionId => _connectionId;

    /// <summary>Gets the session status flags reported by the most recent command.</summary>
    public MySqlServerStatus ServerStatus => _status;

    /// <summary>Gets a value indicating whether a transaction is open on the session.</summary>
    public bool InTransaction => (_status & MySqlServerStatus.InTransaction) != 0;

    /// <summary>
    /// Gets the affected rows, generated identifier, warning count and informational message of
    /// the most recently completed command.
    /// </summary>
    public MySqlCommandInfo LastCommandInfo => _lastCommandInfo;

    /// <summary>Gets the MySQL metadata of the columns of the most recent result set.</summary>
    public IReadOnlyList<MySqlColumnMetadata> LastColumns => _lastColumns;

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    internal bool IsUsable =>
      !IsDisposed && !_scheduler.IsStopped && Volatile.Read(ref _broken) == 0 && _socket.Connected;

    internal bool IsReadyForPool =>
      IsUsable &&
      !InTransaction &&
      (_status & MySqlServerStatus.AutoCommit) != 0;

    internal bool DeprecateEof => (_capabilities & MySqlCapabilities.DeprecateEof) != 0;

    /// <inheritdoc />
    public ValueTask<SqlRowSet> QueryAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteQueryRowsCoreAsync(sql, default, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<SqlRowSet> QueryAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteQueryRowsCoreAsync(sql, parameters, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<SqlCommandResult> ExecuteAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteNonQueryCoreAsync(sql, default, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<SqlCommandResult> ExecuteAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteNonQueryCoreAsync(sql, parameters, cancellationToken);
    }

    /// <inheritdoc />
    /// <remarks>
    /// MySQL delivers a result set as a stream of row packets, so rows are handed to the caller
    /// as they arrive and the reader applies backpressure to the connection. The fetch size is
    /// validated but does not change how much the server sends ahead.
    /// </remarks>
    public IAsyncEnumerable<SqlRow> StreamAsync(
        string sql,
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return parameters.Count == 0
            ? StreamTextRowsAsync(sql, fetchSize, cancellationToken)
            : StreamPreparedRowsAsync(sql, parameters, fetchSize, cancellationToken);
    }

    /// <inheritdoc />
    public async ValueTask<ISqlPreparedStatement> PrepareAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        var statement = await PrepareCoreAsync(sql, cancellationToken).ConfigureAwait(false);
        return new MySqlPreparedStatement(this, statement);
    }

    /// <inheritdoc />
    public ValueTask<ISqlRowReader> ExecuteReaderAsync(
        string sql,
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return parameters.Count == 0
          ? ValueTask.FromResult<ISqlRowReader>(CreateTextReader(sql, cancellationToken))
          : ExecutePreparedReaderCoreAsync(sql, parameters, cancellationToken);
    }

    /// <inheritdoc />
    public async ValueTask<ISqlTransaction> BeginTransactionAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (InTransaction && IsUsable)
        {
            throw new InvalidOperationException("A transaction is already active.");
        }

        await ExecuteTransactionControlAsync("START TRANSACTION", cancellationToken)
          .ConfigureAwait(false);
        return new MySqlTransaction(this);
    }

    /// <summary>Sends COM_PING to verify that the session is alive.</summary>
    /// <param name="cancellationToken">Cancels the command before it is submitted.</param>
    public async ValueTask PingAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        _ = await _scheduler.ExecuteAsync(
          this,
          s_sendPing,
          s_receivePing,
          barrier: true,
          cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<bool> ReceivePingAsync()
    {
        using var packet = await _reader.ReadAsync(CancellationToken.None).ConfigureAwait(false);
        HandleCompletionPacket(packet.Span);
        return true;
    }

    /// <summary>Sends COM_RESET_CONNECTION, clearing session state and prepared statements.</summary>
    /// <param name="cancellationToken">Cancels the command before it is submitted.</param>
    public async ValueTask ResetAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        _ = await _scheduler.ExecuteAsync(
          this,
          s_sendReset,
          s_receiveReset,
          barrier: true,
          cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<bool> ReceiveResetAsync()
    {
        using (var packet = await _reader.ReadAsync(CancellationToken.None).ConfigureAwait(false))
        {
            HandleCompletionPacket(packet.Span);
        }

        // The server destroyed every prepared statement. Forget the cached ones before the
        // barrier is released, so no later command can look one up and execute it.
        ClearStatementCache();

        // COM_RESET_CONNECTION also resets session variables, so re-apply the configured
        // ones inside the same barrier before any other command runs.
        await ApplySessionVariablesAsync(CancellationToken.None).ConfigureAwait(false);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            if (Volatile.Read(ref _broken) == 0)
            {
                await _scheduler.CloseAsync(
                  token =>
                  {
                      token.ThrowIfCancellationRequested();
                      _writer.WriteCommand(MySqlCommand.Quit);
                      return _writer.FlushAsync(CancellationToken.None);
                  }).ConfigureAwait(false);
            }
        }
        catch (Exception exception) when (!_socket.Connected || IsFatalError(exception))
        {
        }
        finally
        {
            await _scheduler.DisposeAsync().ConfigureAwait(false);
            await _reader.CompleteAsync().ConfigureAwait(false);
            try
            {
                await _stream.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                _socket.Dispose();
                _payload.Release();
                _rowBuilder.Release();
                _strings.Disable();
            }
        }
    }

    internal static bool IsFatalConnectionError(Exception exception) =>
      exception is IOException or
        SocketException or
        InvalidDataException or
        EndOfStreamException or
        AuthenticationException or
        ObjectDisposedException or
        DecoderFallbackException or
        MySqlConnectionAbortedException ||
      exception is MySqlException { IsFatal: true };

    private bool IsFatalError(Exception exception) =>
      IsFatalConnectionError(exception) ||
      ReferenceEquals(exception, Volatile.Read(ref _fatalError));

    /// <summary>Marks the connection unusable so it is discarded instead of returned to a pool.</summary>
    internal void Invalidate(Exception reason)
    {
        if (Interlocked.Exchange(ref _broken, 1) != 0)
        {
            return;
        }

        Volatile.Write(ref _fatalError, reason);
        _scheduler.Fault(reason);
        try
        {
            _socket.Shutdown(SocketShutdown.Both);
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }

        _socket.Dispose();
    }

    private static Socket CreateSocket(MySqlConnectOptions options)
    {
        if (IsUnixSocket(options))
        {
            return new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        }

        return new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true,
            DualMode = true,
        };
    }

    private static bool IsUnixSocket(MySqlConnectOptions options) =>
      options.Host.Length > 0 && options.Host[0] == '/';

    private static ValueTask<Stream> UpgradeToTlsAsync(
        Stream stream,
        MySqlConnectOptions options,
        CancellationToken cancellationToken)
    {
        if (!SqlClientFeatures.EnableTls)
        {
            throw new NotSupportedException(
              "TLS support is disabled because the 'Apex.SqlClient.EnableTls' feature switch is set to false.");
        }

        return UpgradeToTlsCoreAsync(stream, options, cancellationToken);
    }

    private static async ValueTask<Stream> UpgradeToTlsCoreAsync(
        Stream stream,
        MySqlConnectOptions options,
        CancellationToken cancellationToken)
    {
        var validation =
          options.CertificateValidationCallback ??
          options.SslMode switch
          {
              MySqlSslMode.Preferred or MySqlSslMode.Required => static (_, _, _, _) => true,
              MySqlSslMode.VerifyCa => VerifyCertificateAuthority,
              _ => null,
          };

        X509CertificateCollection? clientCertificates = null;
        if (options.ClientCertificates.Count > 0)
        {
            clientCertificates = new X509CertificateCollection();
            for (var i = 0; i < options.ClientCertificates.Count; i++)
            {
                _ = clientCertificates.Add(options.ClientCertificates[i]);
            }
        }

        SslClientAuthenticationOptions authenticationOptions = new()
        {
            TargetHost = IsUnixSocket(options) ? "localhost" : options.Host,
            EnabledSslProtocols = SslProtocols.None,
            ClientCertificates = clientCertificates,
            CertificateRevocationCheckMode = options.CertificateRevocationCheckMode,
            RemoteCertificateValidationCallback = validation,
        };

        if (options.UseExperimentalLowLevelTls)
        {
#if NET11_0_OR_GREATER
            if (!SqlClientFeatures.EnableExperimentalLowLevelTls)
            {
                throw new NotSupportedException(
                  "Experimental low-level TLS is disabled because the 'Apex.SqlClient.EnableExperimentalLowLevelTls' feature switch is set to false.");
            }

            return await LowLevelTlsStream.AuthenticateAsClientAsync(
                stream,
                authenticationOptions,
                cancellationToken).ConfigureAwait(false);
#else
            throw new PlatformNotSupportedException(
              "Experimental low-level TLS requires .NET 11 or later.");
#endif
        }

        SslStream ssl = new(stream, leaveInnerStreamOpen: false);
        try
        {
            await ssl.AuthenticateAsClientAsync(
              authenticationOptions,
              cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return ssl;
    }

    private static bool VerifyCertificateAuthority(
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors errors) =>
      certificate is not null &&
      chain is not null &&
      (errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) == SslPolicyErrors.None;

    private static void ValidateOptions(MySqlConnectOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Host);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Username);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Port);
        if (options.Port > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Port must be at most 65535.");
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.PipeliningLimit);
        ArgumentOutOfRangeException.ThrowIfNegative(options.PreparedStatementCacheSize);
        ArgumentOutOfRangeException.ThrowIfNegative(options.PreparedStatementCacheSqlLengthLimit);
        ArgumentOutOfRangeException.ThrowIfNegative(options.StringCacheCapacity);
        ArgumentOutOfRangeException.ThrowIfNegative(options.StringCacheMaximumByteLength);
        if (options.ConnectTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Connect timeout must be positive.");
        }
        if (options.StringCacheCapacity > 1_048_576)
        {
            throw new ArgumentOutOfRangeException(
              nameof(options),
              "String cache capacity must be at most 1,048,576.");
        }

        if (options.StringCacheMaximumByteLength > 4096)
        {
            throw new ArgumentOutOfRangeException(
              nameof(options),
              "Cached strings must be at most 4,096 UTF-8 bytes.");
        }

        if (options.Collation == 0)
        {
            throw new ArgumentException("A collation identifier is required.", nameof(options));
        }

        if (options.AuthenticationPlugin == MySqlAuthenticationPlugin.ClearPassword &&
            !options.AllowCleartextPassword)
        {
            throw new ArgumentException(
              "mysql_clear_password requires AllowCleartextPassword to be enabled.",
              nameof(options));
        }

        if (options.AllowCleartextPassword && options.SslMode is MySqlSslMode.Disabled)
        {
            throw new ArgumentException(
              "Cleartext passwords require TLS.",
              nameof(options));
        }

        if (!SqlClientFeatures.EnableTls &&
            options.SslMode is MySqlSslMode.Required or MySqlSslMode.VerifyCa or MySqlSslMode.VerifyIdentity)
        {
            throw new NotSupportedException(
              "TLS support is disabled because the 'Apex.SqlClient.EnableTls' feature switch is set to false.");
        }

        ArgumentNullException.ThrowIfNull(options.SessionVariables);
        ValidateSessionVariables(options.SessionVariables);
    }
}
