using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks.Sources;
using System.Transactions;
using Apex.PgClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient;

public sealed class PgConnection : ISqlConnection, ISqlResultReaderConnection
{
    private readonly PgConnectOptions _options;
    private readonly Socket _socket;
    private readonly Stream _stream;
    private readonly PgWireReader _reader;
    private readonly PgWireWriter _writer;
    private readonly PgRowDecoder _rowDecoder;
    private readonly PgResultShapeCache _shapeCache = new();
    private readonly SqlRowPageCollectionBuilder _rowBuilder;
    private readonly PgTypeRegistry _typeRegistry;
    private readonly byte[]? _channelBindingData;
    private readonly SqlAuthenticationMethod _authenticationMethod;
    private readonly BoundedOrderedCommandScheduler _scheduler;
    private readonly object _statementCacheGate = new();
    private readonly LruCache<string, CachedPgStatement>? _statementCache;
    private static readonly Func<ReadOnlySpan<byte>, SqlColumn[]> s_parseColumnsDefault =
        static span => ParseColumnsArray(span);
    private int _disposed;
    private int _processId;
    private int _secretKey;
    private int _statementSequence;
    private int _copyActive;
    private int _activeReaders;
    private int _portalSequence;
    private byte _transactionStatus = (byte)'I';
    private DatabaseMetadata _databaseMetadata =
        new("PostgreSQL", "unknown", 0, 0);

    private PgConnection(
        PgConnectOptions options,
        Socket socket,
        Stream stream,
        bool secure,
        byte[]? channelBindingData,
        SqlAuthenticationMethod authenticationMethod)
    {
        _options = options;
        _socket = socket;
        _stream = stream;
        IsSecure = secure;
        _channelBindingData = channelBindingData;
        _authenticationMethod = authenticationMethod;
        _reader = new PgWireReader(stream);
        _typeRegistry = options.TypeRegistry ?? new PgTypeRegistry();
        _writer = new PgWireWriter(stream, _typeRegistry);
        _rowDecoder = new PgRowDecoder(
          options.StringCacheCapacity,
          options.StringCacheMaximumByteLength,
          options.Utf8BytesCacheCapacity,
          options.Utf8BytesCacheMaximumByteLength,
          _typeRegistry);
        _rowBuilder = new SqlRowPageCollectionBuilder(_rowDecoder, retainScratchOnReset: true);
        _scheduler = new BoundedOrderedCommandScheduler(
          options.PipeliningLimit,
          (int)Math.Max(16, Math.Min(4096, (long)options.PipeliningLimit * 4)),
                    IsFatalConnectionError,
                    _writer.FlushAsync,
                    abortTransport: socket.Dispose);
        _statementCache = options.CachePreparedStatements && options.PreparedStatementCacheSize > 0
          ? new LruCache<string, CachedPgStatement>(
            options.PreparedStatementCacheSize,
            StringComparer.Ordinal)
          : null;
    }

    public event Action<PgNotice>? Notice;

    public event Action<PgNotification>? Notification;

    public bool IsSecure { get; }

    public DatabaseMetadata DatabaseMetadata => _databaseMetadata;

    public int ProcessId => _processId;

    public int SecretKey => _secretKey;

    public PgTypeRegistry TypeRegistry => _typeRegistry;

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    internal bool IsUsable => !IsDisposed && !_scheduler.IsStopped && _socket.Connected;

    internal bool IsCopyActive => Volatile.Read(ref _copyActive) != 0;

    internal bool HasActiveReader => Volatile.Read(ref _activeReaders) > 0;

    internal bool IsReadyForPool =>
        IsUsable &&
        Volatile.Read(ref _transactionStatus) == (byte)'I' &&
        Volatile.Read(ref _copyActive) == 0 &&
        Volatile.Read(ref _activeReaders) == 0;

    internal bool IsTransactionFailed => Volatile.Read(ref _transactionStatus) == (byte)'E';

    internal static async ValueTask<PgConnection> ConnectAsync(
        PgConnectOptions options,
        CancellationToken cancellationToken)
    {
        ValidateOptions(options);
        using CancellationTokenSource timeout =
          CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(options.ConnectTimeout);
        var authenticationMethod = SqlAuthenticationMethod.Password;
        if (options.AuthenticationProvider is not null)
        {
            var credential = await options.AuthenticationProvider(timeout.Token).ConfigureAwait(false);
            options = options with
            {
                Username = credential.Username ?? options.Username,
                Password = credential.Secret,
            };
            authenticationMethod = credential.Method;
            ArgumentException.ThrowIfNullOrWhiteSpace(options.Username);
        }

        if (authenticationMethod == SqlAuthenticationMethod.BearerToken &&
            options.SslMode is not (PgSslMode.VerifyCa or PgSslMode.VerifyFull))
        {
            throw new AuthenticationException(
                "PostgreSQL bearer token authentication requires verified TLS.");
        }

        var socket = CreateSocket(options);
        Stream? stream = null;
        PgConnection? connection = null;
        try
        {
            stream = await PgProxyConnector.ConnectAsync(socket, options, timeout.Token)
              .ConfigureAwait(false);
            var secure = false;
            byte[]? channelBindingData = null;
            if (options.SslNegotiation == PgSslNegotiation.Direct)
            {
                if (options.SslMode == PgSslMode.Disable)
                {
                    throw new InvalidOperationException("Direct SSL negotiation requires SSL to be enabled.");
                }

                stream = await UpgradeToTlsAsync(stream, options, timeout.Token).ConfigureAwait(false);
                secure = true;
                channelBindingData = GetChannelBindingData(stream);
            }
            else if (options.SslMode is PgSslMode.Prefer or PgSslMode.Require or
                     PgSslMode.VerifyCa or PgSslMode.VerifyFull)
            {
                var response = await RequestSslAsync(stream, timeout.Token).ConfigureAwait(false);
                if (response == (byte)'S')
                {
                    stream = await UpgradeToTlsAsync(stream, options, timeout.Token).ConfigureAwait(false);
                    secure = true;
                    channelBindingData = GetChannelBindingData(stream);
                }
                else if (response != (byte)'N')
                {
                    throw new InvalidDataException($"Unexpected PostgreSQL SSL response 0x{response:X2}.");
                }
                else if (options.SslMode is not PgSslMode.Prefer)
                {
                    throw new AuthenticationException("The PostgreSQL server does not support SSL.");
                }
            }

            connection = new PgConnection(
                options,
                socket,
                stream,
                secure,
                channelBindingData,
                authenticationMethod);
            try
            {
                await connection.InitializeAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (PgException exception) when (
              options.SslMode == PgSslMode.Allow &&
              IsSslRequired(exception))
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                connection = null;
                return await ConnectAsync(
                  options with { SslMode = PgSslMode.Require },
                  cancellationToken).ConfigureAwait(false);
            }

            return connection;
        }
        catch
        {
            if (connection is not null)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }
            else if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            socket.Dispose();
            throw;
        }
    }

    public ValueTask<SqlRowSet> QueryAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteQueryCoreAsync(sql, default, cancellationToken);
    }

    public ValueTask<SqlRowSet> QueryAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteQueryCoreAsync(sql, parameters, cancellationToken);
    }

    public ValueTask<SqlRowSet> QueryTypedAsync(
        string sql,
        PgParameters parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteTypedQueryCoreAsync(sql, parameters, cancellationToken);
    }

    public ValueTask<SqlCommandResult> ExecuteAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteNonQueryCoreAsync(sql, default, cancellationToken);
    }

    public ValueTask<SqlCommandResult> ExecuteAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteNonQueryCoreAsync(sql, parameters, cancellationToken);
    }

    public async ValueTask<SqlCommandResult> ExecuteTypedAsync(
        string sql,
        PgParameters parameters,
        CancellationToken cancellationToken = default)
    {
        var result = await QueryTypedAsync(sql, parameters, cancellationToken).ConfigureAwait(false);
        return new SqlCommandResult(result.AffectedRows, result.CommandTag);
    }

    public async ValueTask<PgBatchReader> ExecuteBatchAsync(
        PgBatch batch,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentNullException.ThrowIfNull(batch);
        ThrowIfCopyActive();
        if (batch.Count == 0)
        {
            throw new ArgumentException("A PostgreSQL batch must contain at least one command.", nameof(batch));
        }

        var activity = SqlClientDiagnostics.StartQuery(
            "postgresql",
            _options.Database,
            _options.Host,
            _options.Port,
            "BATCH");
        SqlClientDiagnostics.SetTag(activity, "db.operation.batch.size", batch.Count);
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        Exception? error = null;
        try
        {
            return await _scheduler.ExecuteAsync(
                async token =>
                {
                    token.ThrowIfCancellationRequested();
                    ThrowIfCopyActive();
                    await _writer.WriteBatchAsync(batch, CancellationToken.None).ConfigureAwait(false);
                },
                async _ => new PgBatchReader(
                    await ReadBatchResultsAsync(cancellationToken).ConfigureAwait(false)),
                barrier: true,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            error = exception;
            SqlClientDiagnostics.SetError(activity, exception.Message);
            throw;
        }
        finally
        {
            SqlClientDiagnostics.FinishQuery(
                activity,
                System.Diagnostics.Stopwatch.GetElapsedTime(started),
                "postgresql",
                "BATCH",
                error);
        }
    }

    public async ValueTask<PgBinaryImporter> BeginBinaryImportAsync(
        string copySql,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(copySql);
        if (Volatile.Read(ref _copyActive) != 0)
        {
            throw new InvalidOperationException("A COPY operation is already active.");
        }

        var activity = SqlClientDiagnostics.StartQuery(
            "postgresql",
            _options.Database,
            _options.Host,
            _options.Port,
            "COPY");
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var ownsCopy = false;
        try
        {
            var columnCount = await _scheduler.ExecuteAsync(
                async token =>
                {
                    token.ThrowIfCancellationRequested();
                    if (Interlocked.CompareExchange(ref _copyActive, 1, 0) != 0)
                    {
                        throw new InvalidOperationException("A COPY operation is already active.");
                    }

                    ownsCopy = true;
                    await _writer.WriteQueryAsync(copySql, CancellationToken.None).ConfigureAwait(false);
                },
                _ => ReadCopyInResponseAsync(cancellationToken),
                barrier: true,
                cancellationToken).ConfigureAwait(false);
            PgBinaryImporter importer = new(this, columnCount, activity, started);
            await importer.InitializeAsync(cancellationToken).ConfigureAwait(false);
            return importer;
        }
        catch (Exception exception)
        {
            if (ownsCopy)
            {
                // A PgException from ReadCopyInResponseAsync is only thrown after ReadyForQuery,
                // so the protocol is cleanly synchronized and the connection stays reusable.
                if (exception is not PgException || IsFatalConnectionError(exception))
                {
                    _socket.Dispose();
                }

                Volatile.Write(ref _copyActive, 0);
            }
            SqlClientDiagnostics.SetError(activity, exception.Message);
            SqlClientDiagnostics.DisposeActivity(activity);
            SqlClientDiagnostics.RecordQuery(
                System.Diagnostics.Stopwatch.GetElapsedTime(started),
                "postgresql",
                "COPY",
                exception);
            throw;
        }
    }

    public async ValueTask ReloadTypesAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QueryAsync(
            """
            SELECT t.oid::int8 AS oid,
                   n.nspname || '.' || t.typname AS qualified_name
            FROM pg_catalog.pg_type AS t
            JOIN pg_catalog.pg_namespace AS n ON n.oid = t.typnamespace
            """,
            cancellationToken).ConfigureAwait(false);
        foreach (var row in rows)
        {
            _typeRegistry.RegisterType(
                new PgType(checked((uint)row.Get<long>("oid")), row.Get<string>("qualified_name")));
        }
    }

    public IAsyncEnumerable<SqlRow> StreamAsync(
        string sql,
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ThrowIfCopyActive();
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return StreamRowsAsync(
            sql,
            statementName: null,
            parameters,
            fetchSize,
            cancellationToken);
    }

    public async ValueTask<ISqlPreparedStatement> PrepareAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ThrowIfCopyActive();
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        if (_options.UseLayer7Proxy && Volatile.Read(ref _transactionStatus) != (byte)'T')
        {
            throw new InvalidOperationException(
              "Explicit prepared statements require an active transaction with a layer-7 proxy.");
        }

        var name = "A" + Interlocked.Increment(ref _statementSequence)
          .ToString("x", CultureInfo.InvariantCulture);
        var operation = GetOperation(sql);
        return await _scheduler.ExecuteAsync(
          (Connection: this, Name: name, Sql: sql, Operation: operation),
          static (state, token) =>
          {
              token.ThrowIfCancellationRequested();
              state.Connection.ThrowIfCopyActive();
              return state.Connection._writer.WritePrepareAsync(state.Name, state.Sql, CancellationToken.None);
          },
          static async (state, _) =>
          {
              var columns = await state.Connection.ReadPreparedColumnsArrayAsync(CancellationToken.None).ConfigureAwait(false);
              var context = new SqlRowContext(
                  columns,
                  SqlColumnOrdinalMapCache.GetOrAdd(columns),
                  state.Connection._rowDecoder);
              return (ISqlPreparedStatement)new PgPreparedStatement(
                  state.Connection,
                  state.Name,
                  state.Sql,
                  state.Operation,
                  context);
          },
          barrier: true,
          cancellationToken).ConfigureAwait(false);
    }

    public ValueTask<ISqlRowReader> ExecuteReaderAsync(
        string sql,
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ThrowIfCopyActive();
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ValueTask.FromResult<ISqlRowReader>(
          new PgRowReader(
            this,
            sql,
            statementName: null,
            parameters,
            cancellationToken));
    }

    internal ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ThrowIfCopyActive();
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        // The extended protocol accepts one statement, so parameterless multi-statement text uses the
        // simple query protocol, which returns each statement's result (in text format).
        return ValueTask.FromResult<ISqlRowReader>(
          new PgResultReader(
            this,
            sql,
            statementName: null,
            parameters,
            cancellationToken,
            simpleQuery: parameters.Count == 0 && PgSqlText.HasMultipleStatements(sql)));
    }

    ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(sql, parameters, cancellationToken);

    public async ValueTask<ISqlTransaction> BeginTransactionAsync(
        CancellationToken cancellationToken = default)
    {
        return await BeginTransactionCoreAsync(
            "BEGIN",
            cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<PgTransaction> BeginPgTransactionAsync(
        PgTransactionOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ThrowIfCopyActive();
        options ??= new PgTransactionOptions();
        if (options.Deferrable &&
            (!options.ReadOnly || options.IsolationLevel != PgIsolationLevel.Serializable))
        {
            throw new ArgumentException(
                "Deferrable transactions must be serializable and read-only.",
                nameof(options));
        }

        return await BeginTransactionCoreAsync(
            BuildBeginTransactionSql(options),
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<PgTransaction> BeginTransactionCoreAsync(
        string beginSql,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ThrowIfCopyActive();
        return await _scheduler.ExecuteAsync(
          async token =>
          {
              token.ThrowIfCancellationRequested();
              ThrowIfCopyActive();
              if (Volatile.Read(ref _transactionStatus) != (byte)'I')
              {
                  throw new InvalidOperationException("A transaction is already active.");
              }

              await _writer.WriteQueryAsync(beginSql, CancellationToken.None).ConfigureAwait(false);
          },
          async _ =>
          {
              await ReadQueryResultsAsync(CancellationToken.None).ConfigureAwait(false);
              return new PgTransaction(this);
          },
          barrier: true,
          cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask EnlistTransactionAsync(
        Transaction transaction,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        if (transaction.TransactionInformation.Status != TransactionStatus.Active)
        {
           throw new TransactionException("Only an active ambient transaction can be enlisted.");
        }

        var isolation = transaction.IsolationLevel switch
        {
            System.Transactions.IsolationLevel.Serializable => PgIsolationLevel.Serializable,
            System.Transactions.IsolationLevel.RepeatableRead or
            System.Transactions.IsolationLevel.Snapshot => PgIsolationLevel.RepeatableRead,
            System.Transactions.IsolationLevel.ReadCommitted or
            System.Transactions.IsolationLevel.ReadUncommitted or
            System.Transactions.IsolationLevel.Unspecified => PgIsolationLevel.ReadCommitted,
            _ => throw new NotSupportedException(
                $"Ambient transaction isolation level '{transaction.IsolationLevel}' is not supported by PostgreSQL."),
        };

        var pgTransaction = await BeginPgTransactionAsync(
           new PgTransactionOptions { IsolationLevel = isolation },
           cancellationToken).ConfigureAwait(false);
        try
        {
           transaction.EnlistVolatile(
               new PgAmbientTransactionEnlistment(pgTransaction),
               EnlistmentOptions.None);
        }
        catch
        {
           try
           {
               await pgTransaction.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
           }
           catch (Exception rollbackException)
           {
               // Never mask the original enlistment failure; invalidate the connection so it
               // cannot be returned to a pool with an open transaction.
               AbortForAmbientTransaction(rollbackException);
           }

           throw;
        }
    }

    private static string BuildBeginTransactionSql(PgTransactionOptions options)
    {
        var isolation = options.IsolationLevel switch
        {
           PgIsolationLevel.ReadCommitted => "READ COMMITTED",
           PgIsolationLevel.RepeatableRead => "REPEATABLE READ",
           PgIsolationLevel.Serializable => "SERIALIZABLE",
           _ => throw new ArgumentOutOfRangeException(
               nameof(options),
               options.IsolationLevel,
               "Unsupported PostgreSQL isolation level."),
        };
        return "BEGIN ISOLATION LEVEL " + isolation +
              (options.ReadOnly ? " READ ONLY" : " READ WRITE") +
              (options.Deferrable ? " DEFERRABLE" : " NOT DEFERRABLE");
    }

    public async ValueTask CancelRequestAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        using CancellationTokenSource timeout =
          CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.ConnectTimeout);
        var cancelSocket = CreateSocket(_options);
        try
        {
            var stream = await PgProxyConnector
              .ConnectAsync(cancelSocket, _options, timeout.Token)
              .ConfigureAwait(false);
            await using var _ = stream.ConfigureAwait(false);
            var message = GC.AllocateUninitializedArray<byte>(16);
            BinaryPrimitives.WriteInt32BigEndian(message, 16);
            BinaryPrimitives.WriteInt32BigEndian(message.AsSpan(4), 80877102);
            BinaryPrimitives.WriteInt32BigEndian(message.AsSpan(8), _processId);
            BinaryPrimitives.WriteInt32BigEndian(message.AsSpan(12), _secretKey);
            await stream.WriteAsync(message, timeout.Token).ConfigureAwait(false);
            await stream.FlushAsync(timeout.Token).ConfigureAwait(false);

            // The server closes the cancel connection only after it has signalled the backend.
            // libpq waits for this too: returning on flush lets the signal arrive after the next
            // command has started, which then fails with 57014 instead of the one meant here.
            try
            {
                while (await stream.ReadAsync(message, timeout.Token).ConfigureAwait(false) > 0)
                {
                }
            }
            catch (Exception exception) when (exception is IOException or SocketException)
            {
                // A reset also means the server is done with the request.
            }
        }
        finally
        {
            cancelSocket.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            if (Volatile.Read(ref _copyActive) == 0)
            {
                await _scheduler.CloseAsync(
                async token =>
                {
                    token.ThrowIfCancellationRequested();
                    await _writer.WriteTerminateAsync(CancellationToken.None).ConfigureAwait(false);
                }).ConfigureAwait(false);
            }
            else
            {
                _socket.Dispose();
            }
        }
        catch (Exception exception) when (
          !_socket.Connected ||
          IsFatalConnectionError(exception))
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
                _rowBuilder.Release();
                _rowDecoder.DisableCache();
            }
        }
    }

    private async ValueTask InitializeAsync(CancellationToken cancellationToken)
    {
        await _writer.WriteStartupAsync(_options, cancellationToken).ConfigureAwait(false);
        PgScramClient? scram = null;
        var scramServerFinalVerified = false;

        while (true)
        {
            using var message = await _reader.ReadAsync(
                cancellationToken,
                PgWireReader.MaximumPreAuthMessageLength).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'R':
                    PgPayloadReader authentication = new(message.Payload.Span);
                    var authenticationType = authentication.ReadInt32();
                    switch (authenticationType)
                    {
                        case 0:
                            ValidateAuthenticationCompletion(scram, scramServerFinalVerified);
                            break;
                        case 3:
                            RejectNonBindingAuthentication();
                            await _writer.WritePasswordAsync(_options.Password, cancellationToken)
                                .ConfigureAwait(false);
                            break;
                        case 5:
                            RejectBearerPasswordHashing();
                            RejectNonBindingAuthentication();
                            if (authentication.Remaining != 4)
                            {
                                throw new InvalidDataException("The PostgreSQL MD5 salt is invalid.");
                            }

                            var md5 = PgWireWriter.Md5Password(
                                _options.Password,
                                _options.Username,
                                authentication.ReadSpan(4));
                            await _writer.WritePasswordAsync(md5, cancellationToken).ConfigureAwait(false);
                            break;
                        case 10:
                            RejectBearerPasswordHashing();
                            var mechanism = SelectSaslMechanism(ref authentication);
                            scram = new PgScramClient(
                              _options.Username,
                              _options.Password,
                              mechanism == "SCRAM-SHA-256-PLUS" ? _channelBindingData : null,
                              advertiseChannelBinding:
                                mechanism != "SCRAM-SHA-256-PLUS" &&
                                _options.ChannelBinding == PgChannelBinding.Prefer &&
                                IsSecure);
                            await _writer.WriteSaslInitialAsync(
                                mechanism,
                                scram.ClientFirstMessage,
                                cancellationToken).ConfigureAwait(false);
                            break;
                        case 11:
                            if (scram is null)
                            {
                                throw new InvalidDataException("Unexpected PostgreSQL SASL continuation.");
                            }

                            var clientFinal = scram.HandleServerFirst(
                                authentication.ReadString(authentication.Remaining));
                            await _writer.WriteSaslResponseAsync(clientFinal, cancellationToken)
                                .ConfigureAwait(false);
                            break;
                        case 12:
                            if (scram is null)
                            {
                                throw new InvalidDataException("Unexpected PostgreSQL SASL completion.");
                            }

                            scram.HandleServerFinal(authentication.ReadString(authentication.Remaining));
                            scramServerFinalVerified = true;
                            break;
                        default:
                            throw new NotSupportedException(
                                $"PostgreSQL authentication type {authenticationType} is not supported.");
                    }

                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'K':
                    PgPayloadReader keyData = new(message.Payload.Span);
                    _processId = keyData.ReadInt32();
                    _secretKey = keyData.ReadInt32();
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'E':
                    throw ParseError(message.Payload.Span);
                case (byte)'Z':
                    ValidateAuthenticationCompletion(scram, scramServerFinalVerified);
                    UpdateTransactionStatus(message.Payload.Span);
                    return;
                default:
                    throw new InvalidDataException(
                        $"Unexpected PostgreSQL startup message '{(char)message.Type}'.");
            }
        }
    }

    private void ValidateAuthenticationCompletion(PgScramClient? scram, bool scramServerFinalVerified)
    {
        if (scram is not null && !scramServerFinalVerified)
        {
            throw new AuthenticationException(
              "PostgreSQL SCRAM authentication completed without verifying the server signature.");
        }

        if (_options.ChannelBinding == PgChannelBinding.Require &&
            !scramServerFinalVerified)
        {
            throw new AuthenticationException(
              "PostgreSQL channel binding was required but authentication did not verify SCRAM-SHA-256-PLUS.");
        }
    }

    private void RejectBearerPasswordHashing()
    {
        if (_authenticationMethod == SqlAuthenticationMethod.BearerToken)
        {
            throw new AuthenticationException(
                "PostgreSQL bearer tokens require cleartext password authentication over TLS.");
        }
    }

    private void RejectNonBindingAuthentication()
    {
        if (_options.ChannelBinding == PgChannelBinding.Require)
        {
            throw new AuthenticationException(
              "PostgreSQL channel binding requires SCRAM-SHA-256-PLUS authentication.");
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ExecuteQueryCoreAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ThrowIfCopyActive();
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? GetOperation(sql) : string.Empty;
        var activity = diagnosticsEnabled
            ? SqlClientDiagnostics.StartQuery(
                "postgresql",
                _options.Database,
                _options.Host,
                _options.Port,
                operation)
            : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            ValueTask<SqlRowSet> execution;
            var cachedExecution = false;

            QueryState state = new(this, sql, parameters, cancellationToken);
            if (parameters.Count == 0)
            {
                execution = _scheduler.ExecuteAsync(
                  state,
                  static (state, token) =>
                  {
                      token.ThrowIfCancellationRequested();
                      state.Connection.ThrowIfCopyActive();
                      state.Connection._writer.WriteQuery(state.Sql);
                      return ValueTask.CompletedTask;
                  },
                  static (state, _) => state.Connection.ReceiveQueryFastOrCancelableAsync(state.CancellationToken),
                  barrier: cancellationToken.CanBeCanceled,
                  cancellationToken: cancellationToken,
                  flushBatch: true);
            }
            else if (_statementCache is not null &&
                     sql.Length <= _options.PreparedStatementCacheSqlLengthLimit)
            {
                cachedExecution = true;
                execution = _scheduler.ExecuteAsync(
                  state,
                  static (state, _) =>
                  {
                      state.Connection.ThrowIfCopyActive();
                      return ValueTask.CompletedTask;
                  },
                  static (state, _) => state.Connection.PrepareCacheAndExecuteAsync(
                    state.Sql,
                    state.Parameters,
                    state.CancellationToken),
                  barrier: true,
                  cancellationToken);
            }
            else
            {
                execution = _scheduler.ExecuteAsync(
                  state,
                  static (state, token) =>
                  {
                      token.ThrowIfCancellationRequested();
                      state.Connection.ThrowIfCopyActive();
                      state.Connection._writer.WriteExtendedQuery(state.Sql, state.Parameters);
                      return ValueTask.CompletedTask;
                  },
                  static (state, _) => state.Connection.ReceiveQueryFastOrCancelableAsync(state.CancellationToken),
                  barrier: cancellationToken.CanBeCanceled,
                  cancellationToken: cancellationToken,
                  flushBatch: true);
            }

            try
            {
                return await execution.ConfigureAwait(false);
            }
            catch (PgException exception) when (
              cachedExecution &&
              !IsFatalConnectionError(exception) &&
              exception.SqlState is "26000" or "0A000")
            {
                lock (_statementCacheGate)
                {
                    _statementCache!.Remove(sql, out _);
                }

                return await _scheduler.ExecuteAsync(
                  new QueryState(this, sql, parameters, cancellationToken),
                  static (state, _) =>
                  {
                      state.Connection.ThrowIfCopyActive();
                      return ValueTask.CompletedTask;
                  },
                  static (state, _) => state.Connection.PrepareCacheAndExecuteAsync(
                    state.Sql,
                    state.Parameters,
                    state.CancellationToken),
                  barrier: true,
                  cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception exception)
        {
            error = exception;
            SqlClientDiagnostics.SetError(activity, exception.Message);
            throw;
        }
        finally
        {
            if (diagnosticsEnabled)
            {
                SqlClientDiagnostics.FinishQuery(
                  activity,
                  System.Diagnostics.Stopwatch.GetElapsedTime(started),
                  "postgresql",
                  operation,
                  error);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> ExecuteNonQueryCoreAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ThrowIfCopyActive();
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? GetOperation(sql) : string.Empty;
        var activity = diagnosticsEnabled
            ? SqlClientDiagnostics.StartQuery(
                "postgresql",
                _options.Database,
                _options.Host,
                _options.Port,
                operation)
            : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            if (_statementCache is not null &&
                parameters.Count > 0 &&
                sql.Length <= _options.PreparedStatementCacheSqlLengthLimit)
            {
                var rows = await ExecuteQueryCoreAsync(sql, parameters, cancellationToken).ConfigureAwait(false);
                return new SqlCommandResult(rows.AffectedRows, rows.CommandTag);
            }

            QueryState state = new(this, sql, parameters, cancellationToken);
            ValueTask<SqlCommandResult> execution = parameters.Count == 0
                ? _scheduler.ExecuteAsync(
                    state,
                    static (state, token) =>
                    {
                        token.ThrowIfCancellationRequested();
                        state.Connection.ThrowIfCopyActive();
                        state.Connection._writer.WriteQuery(state.Sql);
                        return ValueTask.CompletedTask;
                    },
                    static (state, _) => state.Connection.ReceiveCommandResultFastOrCancelableAsync(state.CancellationToken),
                    barrier: cancellationToken.CanBeCanceled,
                    cancellationToken: cancellationToken,
                    flushBatch: true)
                : _scheduler.ExecuteAsync(
                    state,
                    static (state, token) =>
                    {
                        token.ThrowIfCancellationRequested();
                        state.Connection.ThrowIfCopyActive();
                        state.Connection._writer.WriteExtendedQuery(state.Sql, state.Parameters);
                        return ValueTask.CompletedTask;
                    },
                    static (state, _) => state.Connection.ReceiveCommandResultFastOrCancelableAsync(state.CancellationToken),
                    barrier: cancellationToken.CanBeCanceled,
                    cancellationToken: cancellationToken,
                    flushBatch: true);
            return await execution.ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            error = exception;
            SqlClientDiagnostics.SetError(activity, exception.Message);
            throw;
        }
        finally
        {
            if (diagnosticsEnabled)
            {
                SqlClientDiagnostics.FinishQuery(
                  activity,
                  System.Diagnostics.Stopwatch.GetElapsedTime(started),
                  "postgresql",
                  operation,
                  error);
            }
        }
    }

    private readonly record struct QueryState(
        PgConnection Connection,
        string Sql,
        SqlParameters Parameters,
        CancellationToken CancellationToken);

    private readonly record struct PreparedQueryState(
        PgPreparedStatement Statement,
        SqlParameters Parameters,
        CancellationToken CancellationToken);

    private readonly record struct PreparedCollectState<TState>(
        PgPreparedStatement Statement,
        TState State,
        Action<TState, SqlRow> Collector,
        SqlParameters Parameters,
        CancellationToken CancellationToken);

    private sealed record CachedPgStatement(
        string Name,
        byte[] NameUtf8);

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ExecuteTypedQueryCoreAsync(
        string sql,
        PgParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ThrowIfCopyActive();
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? GetOperation(sql) : string.Empty;
        var activity = diagnosticsEnabled
            ? SqlClientDiagnostics.StartQuery(
                "postgresql",
                _options.Database,
                _options.Host,
                _options.Port,
                operation)
            : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            return await _scheduler.ExecuteAsync(
                (Connection: this, Sql: sql, Parameters: parameters, CancellationToken: cancellationToken),
                static (state, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    state.Connection.ThrowIfCopyActive();
                    return state.Connection._writer.WriteExtendedQueryAsync(
                        state.Sql,
                        state.Parameters,
                        CancellationToken.None);
                },
                static (state, _) => state.Connection.ReceiveQueryFastOrCancelableAsync(state.CancellationToken),
                barrier: true,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            error = exception;
            SqlClientDiagnostics.SetError(activity, exception.Message);
            throw;
        }
        finally
        {
            if (diagnosticsEnabled)
            {
                SqlClientDiagnostics.FinishQuery(
                    activity,
                    System.Diagnostics.Stopwatch.GetElapsedTime(started),
                    "postgresql",
                    operation,
                    error);
            }
        }
    }

    private async ValueTask<SqlRowSet> PrepareCacheAndExecuteAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfCopyActive();
        CachedPgStatement? existing;
        lock (_statementCacheGate)
        {
            _statementCache!.TryGet(sql, out existing);
        }

        if (existing is null)
        {
            var name = "A" + Interlocked.Increment(ref _statementSequence)
                .ToString("x", CultureInfo.InvariantCulture);
            await _writer.WritePrepareAsync(name, sql, CancellationToken.None).ConfigureAwait(false);
            _ = await ReadPreparedColumnsArrayAsync(CancellationToken.None).ConfigureAwait(false);
            existing = new CachedPgStatement(name, System.Text.Encoding.UTF8.GetBytes(name));
            CachedPgStatement? evicted;
            lock (_statementCacheGate)
            {
                _statementCache!.Add(sql, existing, out evicted);
            }

            if (evicted is not null)
            {
                await _writer.WriteCloseStatementAsync(evicted.Name, CancellationToken.None).ConfigureAwait(false);
                await ReadReadyAsync((byte)'3', CancellationToken.None).ConfigureAwait(false);
            }
        }

        _writer.WritePreparedQueryCString(existing.NameUtf8, parameters, describePortal: true);
        await _writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
        return await ReceiveQueryFastOrCancelableAsync(cancellationToken).ConfigureAwait(false);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<SqlRowSet> ReceiveQueryFastOrCancelableAsync(CancellationToken cancellationToken) =>
        cancellationToken.CanBeCanceled
            ? ReceiveQueryCancelableAsync(cancellationToken, null)
            : ReadQueryResultsAsync(CancellationToken.None);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<SqlRowSet> ReceivePreparedQueryFastOrCancelableAsync(
        SqlRowContext context,
        CancellationToken cancellationToken) =>
        cancellationToken.CanBeCanceled
            ? ReceiveQueryCancelableAsync(cancellationToken, context)
            : ReadPreparedQueryResultsAsync(context, CancellationToken.None);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<SqlCommandResult> ReceiveCommandResultFastOrCancelableAsync(
        CancellationToken cancellationToken) =>
        cancellationToken.CanBeCanceled
            ? ReceiveCommandResultCancelableAsync(cancellationToken)
            : ReadCommandResultAsync(CancellationToken.None);

    private async ValueTask<SqlRowSet> ReceiveQueryCancelableAsync(
        CancellationToken cancellationToken,
        SqlRowContext? preparedContext)
    {
        var cancellation = PgCancellation.Create(this, cancellationToken);
        SqlRowSet result;
        try
        {
            result = preparedContext is null
              ? await ReadQueryResultsAsync(CancellationToken.None).ConfigureAwait(false)
              : await ReadPreparedQueryResultsAsync(
                  preparedContext,
                  CancellationToken.None).ConfigureAwait(false);
        }
        catch (PgException exception) when (
            cancellationToken.IsCancellationRequested &&
            !IsFatalConnectionError(exception))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        finally
        {
            await PgCancellation.CloseAsync(cancellation).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        return result;
    }

    private async ValueTask<SqlCommandResult> ReceiveCommandResultCancelableAsync(
        CancellationToken cancellationToken)
    {
        var cancellation = PgCancellation.Create(this, cancellationToken);
        SqlCommandResult result;
        try
        {
            result = await ReadCommandResultAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (PgException exception) when (
            cancellationToken.IsCancellationRequested &&
            !IsFatalConnectionError(exception))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        finally
        {
            await PgCancellation.CloseAsync(cancellation).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        return result;
    }

    internal ValueTask<SqlRowSet> ExecutePreparedAsync(
        PgPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (!SqlClientDiagnostics.IsEnabled)
        {
            return _scheduler.ExecuteAsync(
                new PreparedQueryState(statement, parameters, cancellationToken),
                static (state, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    var conn = state.Statement.Connection;
                    conn.ThrowIfCopyActive();
                    if (state.Parameters.Count == 0)
                    {
                        conn._writer.WriteRawBytes(state.Statement.NoParamNoDescribePacket);
                    }
                    else
                    {
                        conn._writer.WritePreparedQueryCString(
                            state.Statement.NameUtf8,
                            state.Parameters,
                            describePortal: false);
                    }

                    return ValueTask.CompletedTask;
                },
                static (state, _) => state.Statement.Connection.ReceivePreparedQueryFastOrCancelableAsync(
                    state.Statement.Context,
                    state.CancellationToken),
                barrier: cancellationToken.CanBeCanceled,
                cancellationToken: cancellationToken,
                flushBatch: true);
        }

        return ExecutePreparedWithDiagnosticsAsync(statement, parameters, cancellationToken);
    }

    private async ValueTask<SqlRowSet> ExecutePreparedWithDiagnosticsAsync(
        PgPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        var operation = statement.Operation;
        var activity = SqlClientDiagnostics.StartQuery(
            "postgresql",
            _options.Database,
            _options.Host,
            _options.Port,
            operation);
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        Exception? error = null;
        try
        {
            return await _scheduler.ExecuteAsync(
                new PreparedQueryState(statement, parameters, cancellationToken),
                static (state, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    var conn = state.Statement.Connection;
                    conn.ThrowIfCopyActive();
                    if (state.Parameters.Count == 0)
                    {
                        conn._writer.WriteRawBytes(state.Statement.NoParamNoDescribePacket);
                    }
                    else
                    {
                        conn._writer.WritePreparedQueryCString(
                            state.Statement.NameUtf8,
                            state.Parameters,
                            describePortal: false);
                    }

                    return ValueTask.CompletedTask;
                },
                static (state, _) => state.Statement.Connection.ReceivePreparedQueryFastOrCancelableAsync(
                    state.Statement.Context,
                    state.CancellationToken),
                barrier: cancellationToken.CanBeCanceled,
                cancellationToken: cancellationToken,
                flushBatch: true).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            error = exception;
            SqlClientDiagnostics.SetError(activity, exception.Message);
            throw;
        }
        finally
        {
            SqlClientDiagnostics.FinishQuery(
                activity,
                System.Diagnostics.Stopwatch.GetElapsedTime(started),
                "postgresql",
                operation,
                error);
        }
    }

    internal ValueTask<SqlCommandResult> ExecutePreparedNonQueryAsync(
        PgPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (!SqlClientDiagnostics.IsEnabled)
        {
            return _scheduler.ExecuteAsync(
                new PreparedQueryState(statement, parameters, cancellationToken),
                static (state, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    var conn = state.Statement.Connection;
                    conn.ThrowIfCopyActive();
                    if (state.Parameters.Count == 0)
                    {
                        conn._writer.WriteRawBytes(state.Statement.NoParamNoDescribePacket);
                    }
                    else
                    {
                        conn._writer.WritePreparedQueryCString(
                            state.Statement.NameUtf8,
                            state.Parameters,
                            describePortal: false);
                    }

                    return ValueTask.CompletedTask;
                },
                static (state, _) => state.Statement.Connection.ReceiveCommandResultFastOrCancelableAsync(
                    state.CancellationToken),
                barrier: cancellationToken.CanBeCanceled,
                cancellationToken: cancellationToken,
                flushBatch: true);
        }

        return ExecutePreparedNonQueryWithDiagnosticsAsync(statement, parameters, cancellationToken);
    }

    private async ValueTask<SqlCommandResult> ExecutePreparedNonQueryWithDiagnosticsAsync(
        PgPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        var operation = statement.Operation;
        var activity = SqlClientDiagnostics.StartQuery(
            "postgresql",
            _options.Database,
            _options.Host,
            _options.Port,
            operation);
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        Exception? error = null;
        try
        {
            return await _scheduler.ExecuteAsync(
                new PreparedQueryState(statement, parameters, cancellationToken),
                static (state, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    var conn = state.Statement.Connection;
                    conn.ThrowIfCopyActive();
                    if (state.Parameters.Count == 0)
                    {
                        conn._writer.WriteRawBytes(state.Statement.NoParamNoDescribePacket);
                    }
                    else
                    {
                        conn._writer.WritePreparedQueryCString(
                            state.Statement.NameUtf8,
                            state.Parameters,
                            describePortal: false);
                    }

                    return ValueTask.CompletedTask;
                },
                static (state, _) => state.Statement.Connection.ReceiveCommandResultFastOrCancelableAsync(
                    state.CancellationToken),
                barrier: cancellationToken.CanBeCanceled,
                cancellationToken: cancellationToken,
                flushBatch: true).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            error = exception;
            SqlClientDiagnostics.SetError(activity, exception.Message);
            throw;
        }
        finally
        {
            SqlClientDiagnostics.FinishQuery(
                activity,
                System.Diagnostics.Stopwatch.GetElapsedTime(started),
                "postgresql",
                operation,
                error);
        }
    }

    internal ValueTask<TState> ExecutePreparedCollectAsync<TState>(
        PgPreparedStatement statement,
        TState state,
        Action<TState, SqlRow> collector,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (!SqlClientDiagnostics.IsEnabled)
        {
            return _scheduler.ExecuteAsync(
                new PreparedCollectState<TState>(statement, state, collector, parameters, cancellationToken),
                static (s, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    var conn = s.Statement.Connection;
                    conn.ThrowIfCopyActive();
                    if (s.Parameters.Count == 0)
                    {
                        conn._writer.WriteRawBytes(s.Statement.NoParamNoDescribePacket);
                    }
                    else
                    {
                        conn._writer.WritePreparedQueryCString(
                            s.Statement.NameUtf8,
                            s.Parameters,
                            describePortal: false);
                    }

                    return ValueTask.CompletedTask;
                },
                static (s, _) => s.Statement.Connection.ReceivePreparedCollectionAsync(
                    s.Statement.Context,
                    s.State,
                    s.Collector,
                    s.CancellationToken),
                barrier: cancellationToken.CanBeCanceled,
                cancellationToken,
                flushBatch: true);
        }

        return ExecutePreparedCollectWithDiagnosticsAsync(statement, state, collector, parameters, cancellationToken);
    }

    private async ValueTask<TState> ExecutePreparedCollectWithDiagnosticsAsync<TState>(
        PgPreparedStatement statement,
        TState state,
        Action<TState, SqlRow> collector,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        var operation = statement.Operation;
        var activity = SqlClientDiagnostics.StartQuery(
            "postgresql",
            _options.Database,
            _options.Host,
            _options.Port,
            operation);
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        Exception? error = null;
        try
        {
            return await _scheduler.ExecuteAsync(
                new PreparedCollectState<TState>(statement, state, collector, parameters, cancellationToken),
                static (s, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    var conn = s.Statement.Connection;
                    conn.ThrowIfCopyActive();
                    if (s.Parameters.Count == 0)
                    {
                        conn._writer.WriteRawBytes(s.Statement.NoParamNoDescribePacket);
                    }
                    else
                    {
                        conn._writer.WritePreparedQueryCString(
                            s.Statement.NameUtf8,
                            s.Parameters,
                            describePortal: false);
                    }

                    return ValueTask.CompletedTask;
                },
                static (s, _) => s.Statement.Connection.ReceivePreparedCollectionAsync(
                    s.Statement.Context,
                    s.State,
                    s.Collector,
                    s.CancellationToken),
                barrier: cancellationToken.CanBeCanceled,
                cancellationToken,
                flushBatch: true).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            error = exception;
            SqlClientDiagnostics.SetError(activity, exception.Message);
            throw;
        }
        finally
        {
            SqlClientDiagnostics.FinishQuery(
                activity,
                System.Diagnostics.Stopwatch.GetElapsedTime(started),
                "postgresql",
                operation,
                error);
        }
    }

    internal sealed class CommitAttemptState
    {
        private int _commitStarted;

        internal bool CommitStarted => Volatile.Read(ref _commitStarted) != 0;

        internal void MarkCommitStarted() => Volatile.Write(ref _commitStarted, 1);
    }

    internal async ValueTask ExecuteTransactionControlAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        await _scheduler.ExecuteAsync(
          (Connection: this, Sql: sql),
          static (state, token) =>
          {
              token.ThrowIfCancellationRequested();
              state.Connection.ThrowIfCopyActive();
              return state.Connection._writer.WriteQueryAsync(state.Sql, CancellationToken.None);
          },
          static (state, _) => state.Connection.ReadCommandResultAsync(CancellationToken.None),
          barrier: true,
          cancellationToken).ConfigureAwait(false);
    }

    internal ValueTask<SqlCommandResult> ExecuteCommitAsync(
        CommitAttemptState attempt,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return _scheduler.ExecuteAsync(
          (Connection: this, Attempt: attempt),
          static (state, token) =>
          {
              token.ThrowIfCancellationRequested();
              state.Connection.ThrowIfCopyActive();
              if (!state.Connection._socket.Connected)
              {
                  throw new IOException("The PostgreSQL connection is closed.");
              }

              if (!state.Connection.IsTransactionFailed)
              {
                  state.Attempt.MarkCommitStarted();
              }

              return state.Connection._writer.WriteQueryAsync("COMMIT", CancellationToken.None);
          },
          static (state, _) => state.Connection.ReadCommandResultAsync(CancellationToken.None),
          barrier: true,
          cancellationToken);
    }

    internal void AbortForAmbientTransaction(Exception reason)
    {
        try
        {
            _socket.Dispose();
        }
        catch (ObjectDisposedException)
        {
        }

        _scheduler.Fault(reason);
    }

    internal ValueTask WriteCopyDataAsync(
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _copyActive) == 0)
        {
            throw new InvalidOperationException("No COPY operation is active.");
        }

        ValueTask write;
        try
        {
            write = _writer.WriteCopyDataAsync(payload, cancellationToken);
        }
        catch (Exception exception)
        {
            InvalidateCopyConnection(exception);
            throw;
        }

        if (write.IsCompletedSuccessfully)
        {
            write.GetAwaiter().GetResult();
            return ValueTask.CompletedTask;
        }

        return AwaitWriteCopyDataAsync(write);
    }

    private async ValueTask AwaitWriteCopyDataAsync(ValueTask write)
    {
        try
        {
            await write.ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            InvalidateCopyConnection(exception);
            throw;
        }
    }

    private void InvalidateCopyConnection(Exception exception)
    {
        try
        {
            _socket.Dispose();
        }
        catch (ObjectDisposedException)
        {
        }

        _scheduler.Fault(exception);
        Volatile.Write(ref _copyActive, 0);
    }

    internal async ValueTask CompleteCopyAsync(CancellationToken cancellationToken)
    {
        var synchronized = false;
        try
        {
            await _scheduler.ExecuteAsync(
                async token =>
                {
                    token.ThrowIfCancellationRequested();
                    await _writer.WriteCopyDoneAsync(cancellationToken).ConfigureAwait(false);
                },
                async _ =>
                {
                    await ReadCopyCompletionAsync(
                        CancellationToken.None,
                        throwServerError: true).ConfigureAwait(false);
                    return true;
                },
                barrier: true).ConfigureAwait(false);
            synchronized = true;
            cancellationToken.ThrowIfCancellationRequested();
        }
        catch (PgException exception) when (!IsFatalConnectionError(exception))
        {
            // ReadCopyCompletionAsync throws PgException only after ReadyForQuery.
            synchronized = true;
            throw;
        }
        catch
        {
            _socket.Dispose();
            throw;
        }
        finally
        {
            if (synchronized || !_socket.Connected)
            {
                Volatile.Write(ref _copyActive, 0);
            }
        }
    }

    internal async ValueTask AbortCopyAsync(string message)
    {
        if (Volatile.Read(ref _copyActive) == 0)
        {
            return;
        }

        try
        {
            await _scheduler.ExecuteAsync(
                async _ =>
                {
                    await _writer.WriteCopyFailAsync(message, CancellationToken.None).ConfigureAwait(false);
                },
                async _ =>
                {
                    await ReadCopyCompletionAsync(
                        CancellationToken.None,
                        throwServerError: false).ConfigureAwait(false);
                    return true;
                },
                barrier: true).ConfigureAwait(false);
        }
        catch
        {
            _socket.Dispose();
            throw;
        }
        finally
        {
            Volatile.Write(ref _copyActive, 0);
        }
    }

    internal async ValueTask ClosePreparedAsync(string name)
    {
        if (IsDisposed)
        {
            return;
        }

        await _scheduler.ExecuteAsync(
          async token =>
          {
              token.ThrowIfCancellationRequested();
              ThrowIfCopyActive();
              await _writer.WriteCloseStatementAsync(name, CancellationToken.None).ConfigureAwait(false);
          },
          async _ =>
          {
              await ReadReadyAsync((byte)'3', CancellationToken.None).ConfigureAwait(false);
              return true;
          },
          barrier: true).ConfigureAwait(false);
    }

    internal async ValueTask<ISqlCursor> CreateCursorAsync(
        string statementName,
        SqlParameters parameters,
        int fetchSize,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (Volatile.Read(ref _transactionStatus) != (byte)'T')
        {
            throw new InvalidOperationException(
              "PostgreSQL cursors require an active transaction.");
        }

        var portalName = "P" + Interlocked.Increment(ref _portalSequence)
          .ToString("x", CultureInfo.InvariantCulture);
        var initialPage = await ReadPortalAsync(
          portalName,
          statementName,
          parameters,
          Array.Empty<SqlColumn>(),
          bound: false,
          fetchSize,
          cancellationToken).ConfigureAwait(false);
        return new PgCursor(
          this,
          statementName,
          portalName,
          parameters,
          fetchSize,
          initialPage);
    }

    internal async ValueTask<PortalPage> ReadPortalAsync(
        string portalName,
        string statementName,
        SqlParameters parameters,
        IReadOnlyList<SqlColumn> columns,
        bool bound,
        int fetchSize,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return await _scheduler.ExecuteAsync(
          async token =>
          {
              token.ThrowIfCancellationRequested();
              ThrowIfCopyActive();
              if (bound)
              {
                  await _writer.WriteExecutePortalAsync(
                portalName,
                fetchSize,
                CancellationToken.None).ConfigureAwait(false);
              }
              else
              {
                  await _writer.WriteOpenPortalAsync(
                portalName,
                statementName,
                parameters,
                fetchSize,
                CancellationToken.None).ConfigureAwait(false);
              }
          },
          _ => ReadPortalPageAsync(columns, CancellationToken.None),
          barrier: true,
          cancellationToken).ConfigureAwait(false);
    }

    internal async ValueTask ClosePortalAsync(string portalName)
    {
        if (IsDisposed)
        {
            return;
        }

        await _scheduler.ExecuteAsync(
          async token =>
          {
              token.ThrowIfCancellationRequested();
              ThrowIfCopyActive();
              await _writer.WriteClosePortalAsync(
            portalName,
            CancellationToken.None).ConfigureAwait(false);
          },
          async _ =>
          {
              await ReadReadyAsync((byte)'3', CancellationToken.None).ConfigureAwait(false);
              return true;
          },
          barrier: true).ConfigureAwait(false);
    }

    internal async ValueTask<PgNotification> WaitForNotificationAsync(
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return await _scheduler.ExecuteAsync(
          static _ => ValueTask.CompletedTask,
          ReadNotificationAsync,
          barrier: true,
          cancellationToken).ConfigureAwait(false);
    }

    internal IAsyncEnumerable<SqlRow> StreamPreparedRowsAsync(
        string statementName,
        SqlParameters parameters,
        int fetchSize,
        CancellationToken cancellationToken) =>
      StreamRowsAsync(
          sql: null,
          statementName,
          parameters,
          fetchSize,
          cancellationToken);

    internal ValueTask<ISqlRowReader> ExecutePreparedReaderAsync(
        string statementName,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
      ValueTask.FromResult<ISqlRowReader>(
        new PgRowReader(
          this,
          sql: null,
          statementName,
          parameters,
          cancellationToken));

    internal ValueTask<ISqlRowReader> ExecuteResultPreparedReaderAsync(
        string statementName,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
      ValueTask.FromResult<ISqlRowReader>(
        new PgResultReader(
          this,
          sql: null,
          statementName,
          parameters,
          cancellationToken));

    private async IAsyncEnumerable<SqlRow> StreamRowsAsync(
        string? sql,
        string? statementName,
        SqlParameters parameters,
        int capacity,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var pageCapacity = Math.Min(capacity, 256);
        PgRowReader reader = new(
          this,
          sql,
          statementName,
          parameters,
          cancellationToken);
        await using var _ = reader.ConfigureAwait(false);
        var hasRow = await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        while (hasRow)
        {
            SqlRowPageBuilder page = new(
              _rowDecoder,
              rowCapacity: pageCapacity,
              byteCapacity: Math.Max(256, pageCapacity * 16));
            do
            {
                reader.CopyCurrentTo(page);
                if (page.Count >= pageCapacity)
                {
                    hasRow = await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                    break;
                }

                hasRow = await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            while (hasRow);

            var batch = reader.CurrentContext is { } ctx
                ? page.BuildBatch(ctx)
                : page.BuildBatch(reader.Columns);
            for (var i = 0; i < batch.Count; i++)
            {
                yield return batch.CreateRow(i);
            }
        }
    }

    private async Task TryCancelRequestAsync()
    {
        try
        {
            await CancelRequestAsync(CancellationToken.None).ConfigureAwait(false);
        }

        catch (Exception)
        {
            _socket.Dispose();
        }
    }

    private async ValueTask<PgNotification> ReadNotificationAsync(
        CancellationToken cancellationToken)
    {
        while (true)
        {
            if (SqlClientFeatures.EnableTls &&
                _stream is SslStream ssl &&
                !_reader.HasBufferedData &&
                cancellationToken.CanBeCanceled)
            {
                // Wait for decrypted application data (or EOF) rather than raw socket readiness:
                // TLS 1.3 post-handshake control records (such as NewSessionTicket or KeyUpdate)
                // wake the socket with zero plaintext bytes and would wedge a non-cancellable
                // SslStream.ReadAsync. Zero-byte SslStream.ReadAsync consumes control records and
                // cancels cleanly while idle without corrupting TLS state.
                _ = await ssl.ReadAsync(Memory<byte>.Empty, cancellationToken).ConfigureAwait(false);
            }

            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'A':
                    return HandleNotification(message.Payload.Span);
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'E':
                    throw ParseError(message.Payload.Span);
                default:
                    throw new InvalidDataException(
                      $"Unexpected idle PostgreSQL message '{(char)message.Type}'.");
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ReadQueryResultsAsync(
        CancellationToken cancellationToken)
    {
        _rowBuilder.Reset();
        var emptyContext = new SqlRowContext([], SqlColumnOrdinalMap.Empty, _rowDecoder);
        var currentContext = emptyContext;
        List<CompletedResultEntry>? completedResults = null;
        CompletedResultEntry firstCompleted = default;
        var hasFirstCompleted = false;
        PgException? error = null;

        while (true)
        {
            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'T':
                    currentContext = _shapeCache.GetOrAdd(
                        message.Payload.Span,
                        _rowDecoder,
                        s_parseColumnsDefault);
                    break;
                case (byte)'D':
                    ValidateRow(message.Payload.Span, currentContext.Columns.Length);
                    _rowBuilder.Add(message.Payload.Span);
                    break;
                case (byte)'C':
                    {
                        var (affectedRows, commandTag) = ParseCommandCompletion(message.Payload.Span);
                        var built = _rowBuilder.BuildRowSet(currentContext, affectedRows, commandTag);
                        _rowBuilder.Reset();
                        currentContext = emptyContext;
                        if (!hasFirstCompleted)
                        {
                            firstCompleted = new CompletedResultEntry(currentContext, built);
                            hasFirstCompleted = true;
                        }
                        else
                        {
                            (completedResults ??= [firstCompleted]).Add(new CompletedResultEntry(currentContext, built));
                        }

                        break;
                    }
                case (byte)'I':
                    {
                        var built = _rowBuilder.BuildRowSet(currentContext, 0, string.Empty);
                        _rowBuilder.Reset();
                        currentContext = emptyContext;
                        if (!hasFirstCompleted)
                        {
                            firstCompleted = new CompletedResultEntry(currentContext, built);
                            hasFirstCompleted = true;
                        }
                        else
                        {
                            (completedResults ??= [firstCompleted]).Add(new CompletedResultEntry(currentContext, built));
                        }

                        break;
                    }
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'1':
                case (byte)'2':
                case (byte)'3':
                case (byte)'n':
                case (byte)'t':
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    _rowBuilder.Reset();
                    if (error is not null)
                    {
                        throw error;
                    }

                    if (!hasFirstCompleted)
                    {
                        return SqlRowSet.Empty;
                    }

                    if (completedResults is null)
                    {
                        return firstCompleted.RowSet;
                    }

                    return LinkCompletedResults(completedResults);
                default:
                    throw new InvalidDataException(
                      $"Unexpected PostgreSQL query message '{(char)message.Type}'.");
            }
        }
    }

    private readonly record struct CompletedResultEntry(SqlRowContext Context, SqlRowSet RowSet);

    private static SqlRowSet LinkCompletedResults(List<CompletedResultEntry> entries)
    {
        SqlRowSet? next = null;
        for (var i = entries.Count - 1; i >= 0; i--)
        {
            var current = entries[i].RowSet;
            if (next is null)
            {
                next = current;
            }
            else
            {
                SqlRow[] copied = current.Count == 0 ? [] : new SqlRow[current.Count];
                for (var r = 0; r < copied.Length; r++)
                {
                    copied[r] = current[r];
                }

                next = new SqlRowSet(current.Columns, copied, current.AffectedRows, current.CommandTag, next);
            }
        }

        return next!;
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ReadPreparedQueryResultsAsync(
        SqlRowContext context,
        CancellationToken cancellationToken)
    {
        _rowBuilder.Reset();
        var columnsCount = context.Columns.Length;
        long affectedRows = 0;
        var commandTag = string.Empty;
        var completed = false;
        PgException? error = null;

        while (true)
        {
            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'D':
                    ValidateRow(message.Payload.Span, columnsCount);
                    _rowBuilder.Add(message.Payload.Span);
                    break;
                case (byte)'C':
                    (affectedRows, commandTag) = ParseCommandCompletion(message.Payload.Span);
                    completed = true;
                    break;
                case (byte)'I':
                    completed = true;
                    break;
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'2':
                case (byte)'n':
                case (byte)'t':
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    if (error is not null)
                    {
                        _rowBuilder.Reset();
                        throw error;
                    }

                    if (!completed)
                    {
                        _rowBuilder.Reset();
                        throw new InvalidDataException(
                            "PostgreSQL prepared query did not complete.");
                    }

                    var result = _rowBuilder.BuildRowSet(context, affectedRows, commandTag);
                    _rowBuilder.Reset();
                    return result;
                default:
                    _rowBuilder.Reset();
                    throw new InvalidDataException(
                      $"Unexpected PostgreSQL prepared-query message '{(char)message.Type}'.");
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> ReadCommandResultAsync(
        CancellationToken cancellationToken)
    {
        long firstAffected = 0;
        var firstTag = string.Empty;
        var hasFirst = false;
        var expectedColumns = -1;
        PgException? error = null;

        while (true)
        {
            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'T':
                    PgPayloadReader headerReader = new(message.Payload.Span);
                    expectedColumns = headerReader.ReadInt16();
                    if (expectedColumns < 0 || expectedColumns > headerReader.Remaining / 19)
                    {
                        throw new InvalidDataException($"Invalid PostgreSQL RowDescription column count {expectedColumns}.");
                    }

                    break;
                case (byte)'D':
                    if (expectedColumns >= 0)
                    {
                        ValidateRow(message.Payload.Span, expectedColumns);
                    }

                    break;
                case (byte)'C':
                    if (!hasFirst)
                    {
                        (firstAffected, firstTag) = ParseCommandCompletion(message.Payload.Span);
                        hasFirst = true;
                    }

                    expectedColumns = -1;
                    break;
                case (byte)'I':
                    hasFirst = true;
                    expectedColumns = -1;
                    break;
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'1':
                case (byte)'2':
                case (byte)'3':
                case (byte)'n':
                case (byte)'t':
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    if (error is not null)
                    {
                        throw error;
                    }

                    return new SqlCommandResult(firstAffected, firstTag);
                default:
                    throw new InvalidDataException(
                      $"Unexpected PostgreSQL query message '{(char)message.Type}'.");
            }
        }
    }

    private ValueTask<TState> ReceivePreparedCollectionAsync<TState>(
        SqlRowContext context,
        TState state,
        Action<TState, SqlRow> collector,
        CancellationToken cancellationToken)
    {
        if (!cancellationToken.CanBeCanceled)
        {
            return ReceivePreparedCollectionCoreAsync(
                context,
                state,
                collector,
                cancellation: null,
                cancellationToken);
        }

        return ReceivePreparedCollectionCancelableAsync(
            context,
            state,
            collector,
            cancellationToken);
    }

    private async ValueTask<TState> ReceivePreparedCollectionCancelableAsync<TState>(
        SqlRowContext context,
        TState state,
        Action<TState, SqlRow> collector,
        CancellationToken cancellationToken)
    {
        var cancellation = PgCancellation.Create(this, cancellationToken);
        try
        {
            return await ReceivePreparedCollectionCoreAsync(
                context,
                state,
                collector,
                cancellation,
                cancellationToken).ConfigureAwait(false);
        }
        catch (PgException exception) when (
            cancellationToken.IsCancellationRequested &&
            !IsFatalConnectionError(exception))
        {
            throw new OperationCanceledException(cancellationToken);
        }
        finally
        {
            await PgCancellation.CloseAsync(cancellation).ConfigureAwait(false);
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<TState> ReceivePreparedCollectionCoreAsync<TState>(
        SqlRowContext context,
        TState state,
        Action<TState, SqlRow> collector,
        PgCancellation? cancellation,
        CancellationToken cancellationToken)
    {
        var columnsCount = context.Columns.Length;
        var completed = false;
        PgException? error = null;
        System.Runtime.ExceptionServices.ExceptionDispatchInfo? collectorError = null;

        while (true)
        {
            using var message =
                await _reader.ReadAsync(CancellationToken.None).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'D':
                    ValidateRow(message.Payload.Span, columnsCount);
                    if (collectorError is null)
                    {
                        try
                        {
                            collector(state, new SqlRow(context, message.Payload));
                        }
                        catch (Exception exception)
                        {
                            collectorError =
                              System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(
                                  exception);
                        }
                    }

                    break;
                case (byte)'C':
                case (byte)'I':
                    completed = true;
                    break;
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'2':
                case (byte)'n':
                case (byte)'t':
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    if (error is not null)
                    {
                        throw error;
                    }

                    if (!completed)
                    {
                        throw new InvalidDataException(
                            "PostgreSQL prepared query did not complete.");
                    }

                    await PgCancellation.CloseAsync(cancellation).ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
                    collectorError?.Throw();
                    return state;
                default:
                    throw new InvalidDataException(
                        $"Unexpected PostgreSQL prepared-query message '{(char)message.Type}'.");
            }
        }
    }

    private async ValueTask<SqlRowSet> ReadBatchResultsAsync(
        CancellationToken cancellationToken)
    {
        var cancellation = PgCancellation.Create(this, cancellationToken);
        try
        {
            return await ReadBatchResultsCoreAsync(cancellation, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            await PgCancellation.CloseAsync(cancellation).ConfigureAwait(false);
        }
    }

    private async ValueTask<SqlRowSet> ReadBatchResultsCoreAsync(
        PgCancellation? cancellation,
        CancellationToken cancellationToken)
    {
        List<ResultBuilder> results = [];
        ResultBuilder current = new(_rowDecoder);
        PgException? error = null;
        var errorIndex = -1;
        while (true)
        {
            using var message = await _reader.ReadAsync(CancellationToken.None).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'T':
                    current.SetContext(_shapeCache.GetOrAdd(
                        message.Payload.Span,
                        _rowDecoder,
                        s_parseColumnsDefault));
                    break;
                case (byte)'D':
                    current.AddRow(message.Payload.Span);
                    break;
                case (byte)'C':
                    current.Complete(ParseCommandTag(message.Payload.Span));
                    results.Add(current);
                    current = new ResultBuilder(_rowDecoder);
                    break;
                case (byte)'I':
                    current.Complete(string.Empty);
                    results.Add(current);
                    current = new ResultBuilder(_rowDecoder);
                    break;
                case (byte)'E':
                    {
                        var parsed = ParseError(message.Payload.Span);
                        if (error is null ||
                            (!IsFatalConnectionError(error) && IsFatalConnectionError(parsed)))
                        {
                            error = parsed;
                            errorIndex = results.Count;
                        }

                        break;
                    }
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'1':
                case (byte)'2':
                case (byte)'3':
                case (byte)'n':
                case (byte)'t':
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    // The batch is over: never start a cancel now, it could only hit the next
                    // command. Wait out one already started before reporting the outcome.
                    await PgCancellation.CloseAsync(cancellation).ConfigureAwait(false);
                    if (error is not null && IsFatalConnectionError(error))
                    {
                        throw new PgBatchException(errorIndex, error);
                    }

                    if (cancellationToken.IsCancellationRequested)
                    {
                        throw new OperationCanceledException(cancellationToken);
                    }

                    if (error is not null)
                    {
                        throw new PgBatchException(errorIndex, error);
                    }

                    return BuildResultChain(results);
                default:
                    throw new InvalidDataException(
                        $"Unexpected PostgreSQL batch message '{(char)message.Type}'.");
            }
        }
    }

    private async ValueTask<int> ReadCopyInResponseAsync(
        CancellationToken cancellationToken)
    {
        PgException? error = null;
        while (true)
        {
            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'G':
                    PgPayloadReader response = new(message.Payload.Span);
                    var overallFormat = response.ReadByte();
                    var columnCount = response.ReadInt16();
                    if (overallFormat != 1 || columnCount < 0)
                    {
                        throw new InvalidDataException(
                            "The server did not start a binary COPY import.");
                    }

                    for (var i = 0; i < columnCount; i++)
                    {
                        if (response.ReadInt16() != 1)
                        {
                            throw new InvalidDataException(
                                "The server returned a non-binary COPY column.");
                        }
                    }

                    return columnCount;
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    throw error is not null
                      ? error
                      : new InvalidDataException(
                        "PostgreSQL rejected COPY without an error response.");
                default:
                    throw new InvalidDataException(
                        $"Unexpected PostgreSQL COPY response '{(char)message.Type}'.");
            }
        }
    }

    private async ValueTask ReadCopyCompletionAsync(
        CancellationToken cancellationToken,
        bool throwServerError)
    {
        PgException? error = null;
        while (true)
        {
            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'C':
                    break;
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    if (error is not null && (throwServerError || IsFatalConnectionError(error)))
                    {
                        throw error;
                    }

                    return;
                default:
                    throw new InvalidDataException(
                        $"Unexpected PostgreSQL COPY completion '{(char)message.Type}'.");
            }
        }
    }

    private void ThrowIfCopyActive()
    {
        if (Volatile.Read(ref _copyActive) != 0)
        {
            throw new InvalidOperationException(
                "The connection cannot execute commands while a COPY operation is active.");
        }
    }

    private async ValueTask<PortalPage> ReadPortalPageAsync(
        IReadOnlyList<SqlColumn> existingColumns,
        CancellationToken cancellationToken)
    {
        var columns = existingColumns;
        SqlRowPageCollectionBuilder rows = new(_rowDecoder);
        var commandTag = string.Empty;
        var hasMore = false;
        var completed = false;
        PgException? error = null;
        while (true)
        {
            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'T':
                    columns = ParseColumns(message.Payload.Span);
                    break;
                case (byte)'D':
                    ValidateRow(message.Payload.Span, columns);
                    rows.Add(message.Payload.Span);
                    break;
                case (byte)'C':
                    commandTag = ParseCommandTag(message.Payload.Span);
                    completed = true;
                    break;
                case (byte)'I':
                    completed = true;
                    break;
                case (byte)'s':
                    hasMore = true;
                    completed = true;
                    break;
                case (byte)'2':
                case (byte)'n':
                    break;
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    if (error is not null)
                    {
                        throw error;
                    }

                    if (!completed)
                    {
                        throw new InvalidDataException("PostgreSQL portal execution did not complete.");
                    }

                    return new PortalPage(
                      new SqlRowSet(
                        columns,
                        rows.Build(columns),
                        ParseAffectedRows(commandTag),
                        commandTag),
                      hasMore);
                default:
                    throw new InvalidDataException(
                      $"Unexpected PostgreSQL portal message '{(char)message.Type}'.");
            }
        }
    }

    private async ValueTask ReadReadyAsync(
        byte expectedCompletion,
        CancellationToken cancellationToken)
    {
        var completed = false;
        PgException? error = null;
        while (true)
        {
            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case var type when type == expectedCompletion:
                    completed = true;
                    break;
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    if (error is not null)
                    {
                        throw error;
                    }

                    if (!completed)
                    {
                        throw new InvalidDataException(
                            $"PostgreSQL did not send completion '{(char)expectedCompletion}'.");
                    }

                    return;
                default:
                    throw new InvalidDataException(
                        $"Unexpected PostgreSQL control message '{(char)message.Type}'.");
            }
        }
    }

    private async ValueTask<SqlColumn[]> ReadPreparedColumnsArrayAsync(
        CancellationToken cancellationToken)
    {
        SqlColumn[]? columns = null;
        var parsed = false;
        var described = false;
        PgException? error = null;
        while (true)
        {
            using var message = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            switch (message.Type)
            {
                case (byte)'1':
                    parsed = true;
                    break;
                case (byte)'t':
                    break;
                case (byte)'T':
                    columns = ParseColumnsArray(message.Payload.Span, SqlDataFormat.Binary);
                    described = true;
                    break;
                case (byte)'n':
                    columns = [];
                    described = true;
                    break;
                case (byte)'E':
                    RecordServerError(ref error, message.Payload.Span);
                    break;
                case (byte)'N':
                    HandleNotice(message.Payload.Span);
                    break;
                case (byte)'S':
                    HandleParameterStatus(message.Payload.Span);
                    break;
                case (byte)'A':
                    HandleNotification(message.Payload.Span);
                    break;
                case (byte)'Z':
                    UpdateTransactionStatus(message.Payload.Span);
                    if (error is not null)
                    {
                        throw error;
                    }

                    if (!parsed || !described)
                    {
                        throw new InvalidDataException(
                          "PostgreSQL did not describe the prepared statement.");
                    }

                    return columns!;
                default:
                    throw new InvalidDataException(
                      $"Unexpected PostgreSQL prepare message '{(char)message.Type}'.");
            }
        }
    }

    private static IReadOnlyList<SqlColumn> ParseColumns(
        ReadOnlySpan<byte> payload,
        SqlDataFormat? resultFormat = null) =>
      ParseColumnsArray(payload, resultFormat);

    private static SqlColumn[] ParseColumnsArray(
        ReadOnlySpan<byte> payload,
        SqlDataFormat? resultFormat = null)
    {
        PgPayloadReader reader = new(payload);
        int count = reader.ReadInt16();
        if (count < 0)
        {
            throw new InvalidDataException(
                $"PostgreSQL RowDescription has negative column count {count}.");
        }

        if (count == 0)
        {
            return [];
        }

        if (count > reader.Remaining / 19)
        {
            throw new InvalidDataException(
                $"PostgreSQL RowDescription column count {count} exceeds its {reader.Remaining}-byte payload.");
        }

        SqlColumn[] columns = new SqlColumn[count];
        for (var i = 0; i < count; i++)
        {
            var name = reader.ReadCString();
            _ = reader.ReadInt32();
            _ = reader.ReadInt16();
            var typeId = unchecked((uint)reader.ReadInt32());
            var typeSize = reader.ReadInt16();
            var typeModifier = reader.ReadInt32();
            SqlDataFormat format = resultFormat ?? (SqlDataFormat)reader.ReadInt16();
            if (resultFormat is not null)
            {
                _ = reader.ReadInt16();
            }

            columns[i] = new SqlColumn(name, typeId, typeSize, typeModifier, format);
        }

        return columns;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ValidateRow(
        ReadOnlySpan<byte> payload,
        int expectedColumnCount)
    {
        var count = PgRowDecoder.GetFieldCount(payload);
        if (count != expectedColumnCount)
        {
            ThrowRowColumnCountMismatch(count, expectedColumnCount);
        }
    }

    private static void ValidateRow(
        ReadOnlySpan<byte> payload,
        IReadOnlyList<SqlColumn> columns) =>
      ValidateRow(payload, columns.Count);

    [DoesNotReturn]
    private static void ThrowRowColumnCountMismatch(int count, int expected) =>
        throw new InvalidDataException(
            $"PostgreSQL row has {count} values but {expected} columns were described.");

    private static (long AffectedRows, string CommandTag) ParseCommandCompletion(ReadOnlySpan<byte> payload)
    {
        var nul = payload.IndexOf((byte)0);
        if (nul < 0)
        {
            throw new InvalidDataException("PostgreSQL command tag is missing its NUL terminator.");
        }

        var tagBytes = payload[..nul];
        if (tagBytes.IsEmpty)
        {
            return (0, string.Empty);
        }

        // Fast-path common PostgreSQL tags with zero string allocations and integer digit scan.
        switch (tagBytes[0])
        {
            case (byte)'S':
                if (tagBytes.SequenceEqual("SELECT 1"u8)) return (1, "SELECT 1");
                if (tagBytes.SequenceEqual("SELECT 0"u8)) return (0, "SELECT 0");
                if (tagBytes.SequenceEqual("SET"u8)) return (0, "SET");
                break;
            case (byte)'I':
                if (tagBytes.SequenceEqual("INSERT 0 1"u8)) return (1, "INSERT 0 1");
                if (tagBytes.SequenceEqual("INSERT 0 0"u8)) return (0, "INSERT 0 0");
                break;
            case (byte)'U':
                if (tagBytes.SequenceEqual("UPDATE 1"u8)) return (1, "UPDATE 1");
                if (tagBytes.SequenceEqual("UPDATE 0"u8)) return (0, "UPDATE 0");
                break;
            case (byte)'D':
                if (tagBytes.SequenceEqual("DELETE 1"u8)) return (1, "DELETE 1");
                if (tagBytes.SequenceEqual("DELETE 0"u8)) return (0, "DELETE 0");
                break;
            case (byte)'B':
                if (tagBytes.SequenceEqual("BEGIN"u8)) return (0, "BEGIN");
                break;
            case (byte)'C':
                if (tagBytes.SequenceEqual("COMMIT"u8)) return (0, "COMMIT");
                break;
            case (byte)'R':
                if (tagBytes.SequenceEqual("ROLLBACK"u8)) return (0, "ROLLBACK");
                break;
        }

        long affected = 0;
        var lastSpace = tagBytes.LastIndexOf((byte)' ');
        if (lastSpace >= 0)
        {
            _ = System.Buffers.Text.Utf8Parser.TryParse(tagBytes[(lastSpace + 1)..], out affected, out _);
        }

        return (affected, System.Text.Encoding.UTF8.GetString(tagBytes));
    }

    private static string ParseCommandTag(ReadOnlySpan<byte> payload) =>
        ParseCommandCompletion(payload).CommandTag;

    private static SqlRowSet BuildResultChain(IReadOnlyList<ResultBuilder> builders)
    {
        if (builders.Count == 0)
        {
            return SqlRowSet.Empty;
        }

        SqlRowSet? next = null;
        for (var i = builders.Count - 1; i >= 0; i--)
        {
            next = builders[i].Build(next);
        }

        return next!;
    }

    private string SelectSaslMechanism(ref PgPayloadReader reader)
    {
        var supportsScram = false;
        var supportsScramPlus = false;
        while (reader.Remaining > 0)
        {
            var mechanism = reader.ReadCString();
            if (mechanism.Length == 0)
            {
                break;
            }

            supportsScram |= mechanism == "SCRAM-SHA-256";
            supportsScramPlus |= mechanism == "SCRAM-SHA-256-PLUS";
        }

        if (!IsSecure &&
            supportsScramPlus &&
            _options.ChannelBinding != PgChannelBinding.Disable)
        {
            throw new AuthenticationException(
              "The PostgreSQL server offered SCRAM-SHA-256-PLUS authentication over a non-SSL connection.");
        }

        if (_options.ChannelBinding != PgChannelBinding.Disable &&
              IsSecure &&
              _channelBindingData is not null &&
              supportsScramPlus)
        {
            return "SCRAM-SHA-256-PLUS";
        }

        if (_options.ChannelBinding == PgChannelBinding.Require)
        {
            throw new AuthenticationException(
              "PostgreSQL channel binding is required but SCRAM-SHA-256-PLUS is unavailable.");
        }

        return supportsScram
            ? "SCRAM-SHA-256"
            : throw new NotSupportedException("The server does not offer SCRAM-SHA-256.");
    }

    private void HandleParameterStatus(ReadOnlySpan<byte> payload)
    {
        PgPayloadReader reader = new(payload);
        var name = reader.ReadCString();
        var value = reader.ReadCString();
        if (name == "server_version")
        {
            var tokens = value.Split(' ', '-', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0)
            {
                _databaseMetadata = new DatabaseMetadata("PostgreSQL", value, 0, 0);
                return;
            }

            var parts = tokens[0].Split('.');
            var major = int.TryParse(parts.ElementAtOrDefault(0), out var parsedMajor) ? parsedMajor : 0;
            var minor = int.TryParse(parts.ElementAtOrDefault(1), out var parsedMinor) ? parsedMinor : 0;
            _databaseMetadata = new DatabaseMetadata("PostgreSQL", value, major, minor);
        }
    }

    private void HandleNotice(ReadOnlySpan<byte> payload)
    {
        var fields = ParseErrorFields(payload);
        PgNotice notice = new(
            Get(fields, 'M') ?? "PostgreSQL notice",
            Get(fields, 'V') ?? Get(fields, 'S'),
            Get(fields, 'C'),
            Get(fields, 'D'),
            Get(fields, 'H'));
        InvokeSafely(Notice, notice);
    }

    private PgNotification HandleNotification(ReadOnlySpan<byte> payload)
    {
        PgPayloadReader reader = new(payload);
        PgNotification notification = new(
            reader.ReadInt32(),
            reader.ReadCString(),
            reader.ReadCString());
        InvokeSafely(Notification, notification);
        return notification;
    }

    private static void InvokeSafely<T>(Action<T>? handlers, T value)
    {
        if (handlers is null)
        {
            return;
        }

        foreach (var entry in handlers.GetInvocationList())
        {
            try
            {
                ((Action<T>)entry)(value);
            }
            catch (Exception exception)
            {
                if (SqlClientFeatures.EnableDiagnostics)
                {
                    System.Diagnostics.Trace.TraceError(
                      "Apex SQL client event handler failed: {0}",
                      exception);
                }
            }
        }
    }

    private static PgException ParseError(ReadOnlySpan<byte> payload) =>
        new(ParseErrorFields(payload));

    private static void RecordServerError(ref PgException? current, ReadOnlySpan<byte> payload)
    {
        var parsed = ParseError(payload);
        if (current is null || !IsFatalConnectionError(current))
        {
            current = parsed;
        }
    }

    private static IReadOnlyDictionary<char, string> ParseErrorFields(ReadOnlySpan<byte> payload)
    {
        PgPayloadReader reader = new(payload);
        Dictionary<char, string> fields = [];
        while (reader.Remaining > 0)
        {
            var type = (char)reader.ReadByte();
            if (type == '\0')
            {
                break;
            }

            fields[type] = reader.ReadCString();
        }

        return fields;
    }

    private static string? Get(IReadOnlyDictionary<char, string> fields, char key) =>
        fields.TryGetValue(key, out var value) ? value : null;

    private void UpdateTransactionStatus(ReadOnlySpan<byte> payload)
    {
        if (payload.Length != 1 ||
            payload[0] is not ((byte)'I' or (byte)'T' or (byte)'E'))
        {
            throw new InvalidDataException("The PostgreSQL transaction status is invalid.");
        }

        Volatile.Write(ref _transactionStatus, payload[0]);
    }

    private static string GetOperation(string sql)
    {
        var text = sql.AsSpan().TrimStart();
        if (text.IsEmpty)
        {
            return string.Empty;
        }

        var separator = text.IndexOfAny(" \t\r\n;(/*");
        var word = separator < 0 ? text : text[..separator];
        switch (word.Length)
        {
            case 2:
                if (word.Equals("DO", StringComparison.OrdinalIgnoreCase)) return "DO";
                break;
            case 3:
                if (word.Equals("SET", StringComparison.OrdinalIgnoreCase)) return "SET";
                break;
            case 4:
                if (word.Equals("WITH", StringComparison.OrdinalIgnoreCase)) return "WITH";
                if (word.Equals("CALL", StringComparison.OrdinalIgnoreCase)) return "CALL";
                if (word.Equals("COPY", StringComparison.OrdinalIgnoreCase)) return "COPY";
                if (word.Equals("SHOW", StringComparison.OrdinalIgnoreCase)) return "SHOW";
                if (word.Equals("DROP", StringComparison.OrdinalIgnoreCase)) return "DROP";
                break;
            case 5:
                if (word.Equals("BEGIN", StringComparison.OrdinalIgnoreCase)) return "BEGIN";
                if (word.Equals("MERGE", StringComparison.OrdinalIgnoreCase)) return "MERGE";
                if (word.Equals("ALTER", StringComparison.OrdinalIgnoreCase)) return "ALTER";
                if (word.Equals("FETCH", StringComparison.OrdinalIgnoreCase)) return "FETCH";
                if (word.Equals("CLOSE", StringComparison.OrdinalIgnoreCase)) return "CLOSE";
                break;
            case 6:
                if (word.Equals("SELECT", StringComparison.OrdinalIgnoreCase)) return "SELECT";
                if (word.Equals("INSERT", StringComparison.OrdinalIgnoreCase)) return "INSERT";
                if (word.Equals("UPDATE", StringComparison.OrdinalIgnoreCase)) return "UPDATE";
                if (word.Equals("DELETE", StringComparison.OrdinalIgnoreCase)) return "DELETE";
                if (word.Equals("COMMIT", StringComparison.OrdinalIgnoreCase)) return "COMMIT";
                if (word.Equals("CREATE", StringComparison.OrdinalIgnoreCase)) return "CREATE";
                if (word.Equals("VALUES", StringComparison.OrdinalIgnoreCase)) return "VALUES";
                break;
            case 8:
                if (word.Equals("ROLLBACK", StringComparison.OrdinalIgnoreCase)) return "ROLLBACK";
                if (word.Equals("TRUNCATE", StringComparison.OrdinalIgnoreCase)) return "TRUNCATE";
                break;
        }

        return word.ToString().ToUpperInvariant();
    }

    internal static bool IsFatalConnectionError(Exception exception) =>
      exception switch
      {
          IOException or
          SocketException or
          InvalidDataException or
          AuthenticationException or
          ObjectDisposedException or
          // The server ends the session only for FATAL/PANIC severity. SQLSTATE class alone is not
          // enough: 08P01 (protocol violation, e.g. a Bind with the wrong parameter count) arrives as
          // ERROR and leaves the session usable.
          PgException { Severity: "FATAL" or "PANIC" } or
          PgException { SqlState: "57P01" or "57P02" or "57P03" or "08006" } => true,
          PgBatchException batchException =>
            (batchException.ServerError is { } serverError && IsFatalConnectionError(serverError)) ||
            (batchException.InnerException is { } inner &&
             !ReferenceEquals(inner, batchException.ServerError) &&
             IsFatalConnectionError(inner)),
          _ => false,
      };

    /// <summary>Returns whether a command tag reports an ADO.NET RecordsAffected count.</summary>
    internal static bool ReportsRecordsAffected(string commandTag) =>
        commandTag.StartsWith("INSERT ", StringComparison.Ordinal) ||
        commandTag.StartsWith("UPDATE ", StringComparison.Ordinal) ||
        commandTag.StartsWith("DELETE ", StringComparison.Ordinal) ||
        commandTag.StartsWith("MERGE ", StringComparison.Ordinal);

    private static long ParseAffectedRows(string commandTag)
    {
        var tag = commandTag.AsSpan();
        var lastSpace = tag.LastIndexOf(' ');
        return lastSpace >= 0 &&
               long.TryParse(tag[(lastSpace + 1)..], out var affected)
          ? affected
          : 0;
    }

    private static Socket CreateSocket(PgConnectOptions options)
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

    private static bool IsUnixSocket(PgConnectOptions options) =>
        Path.IsPathRooted(options.Host);

    private static async ValueTask<byte> RequestSslAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        var request = new byte[8];
        BinaryPrimitives.WriteInt32BigEndian(request, 8);
        BinaryPrimitives.WriteInt32BigEndian(request.AsSpan(4), 80877103);
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        var response = new byte[1];
        await stream.ReadExactlyAsync(response, cancellationToken).ConfigureAwait(false);
        return response[0];
    }

    private static ValueTask<Stream> UpgradeToTlsAsync(
        Stream stream,
        PgConnectOptions options,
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
        PgConnectOptions options,
        CancellationToken cancellationToken)
    {
        var validation =
            options.CertificateValidationCallback ??
            options.SslMode switch
            {
                PgSslMode.Require or PgSslMode.Prefer => static (_, _, _, _) => true,
                PgSslMode.VerifyCa => VerifyCertificateAuthority,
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
            TargetHost = options.Host,
            EnabledSslProtocols = SslProtocols.None,
            ClientCertificates = clientCertificates,
            CertificateRevocationCheckMode = options.CertificateRevocationCheckMode,
            RemoteCertificateValidationCallback = validation,
        };
        if (options.SslNegotiation == PgSslNegotiation.Direct)
        {
            authenticationOptions.ApplicationProtocols =
              [new SslApplicationProtocol("postgresql")];
        }

        if (options.UseExperimentalLowLevelTls)
        {
#if NET11_0_OR_GREATER
            if (!SqlClientFeatures.EnableExperimentalLowLevelTls)
            {
                throw new NotSupportedException(
                  "Experimental low-level TLS is disabled because the 'Apex.SqlClient.EnableExperimentalLowLevelTls' feature switch is set to false.");
            }

            LowLevelTlsStream tls = await LowLevelTlsStream.AuthenticateAsClientAsync(
                stream,
                authenticationOptions,
                cancellationToken).ConfigureAwait(false);
            try
            {
                ValidateDirectTlsAlpn(tls.NegotiatedApplicationProtocol, options);
                return tls;
            }
            catch
            {
                await tls.DisposeAsync().ConfigureAwait(false);
                throw;
            }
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
            ValidateDirectTlsAlpn(ssl.NegotiatedApplicationProtocol, options);
            return ssl;
        }
        catch
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static void ValidateDirectTlsAlpn(
        SslApplicationProtocol negotiatedProtocol,
        PgConnectOptions options)
    {
        if (options.SslNegotiation == PgSslNegotiation.Direct &&
            negotiatedProtocol != new SslApplicationProtocol("postgresql"))
        {
            throw new AuthenticationException(
              "PostgreSQL direct TLS did not negotiate the required 'postgresql' ALPN protocol.");
        }
    }

    private static bool VerifyCertificateAuthority(
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors errors) =>
        certificate is not null &&
        chain is not null &&
        (errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) == SslPolicyErrors.None;

    private static byte[] GetChannelBindingData(Stream stream)
    {
        if (!SqlClientFeatures.EnableTls)
        {
            throw new NotSupportedException(
              "TLS support is disabled because the 'Apex.SqlClient.EnableTls' feature switch is set to false.");
        }

        return GetChannelBindingDataCore(stream);
    }

    private static byte[] GetChannelBindingDataCore(Stream stream)
    {
#if NET11_0_OR_GREATER
        if (SqlClientFeatures.EnableExperimentalLowLevelTls &&
            stream is LowLevelTlsStream tls)
        {
            using var remoteCertificate = tls.RemoteCertificate ??
                throw new AuthenticationException(
                    "The TLS server certificate is unavailable for PostgreSQL channel binding.");
            return ComputeChannelBindingHash(remoteCertificate);
        }
#endif
        var certificate = (stream is SslStream ssl ? ssl.RemoteCertificate : null) ??
            throw new AuthenticationException(
                "The TLS server certificate is unavailable for PostgreSQL channel binding.");
        using var certificate2 =
          X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        return ComputeChannelBindingHash(certificate2);
    }

    private static byte[] ComputeChannelBindingHash(X509Certificate2 certificate)
    {
        var signatureAlgorithm = certificate.SignatureAlgorithm.Value ?? string.Empty;
        return signatureAlgorithm switch
        {
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" =>
              SHA384.HashData(certificate.RawData),
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" =>
              SHA512.HashData(certificate.RawData),
            _ => SHA256.HashData(certificate.RawData),
        };
    }

    private static bool IsSslRequired(PgException exception) =>
      exception.SqlState == "28000" &&
      (exception.Message.Contains("SSL off", StringComparison.OrdinalIgnoreCase) ||
       exception.Message.Contains("no encryption", StringComparison.OrdinalIgnoreCase));

    private static void ValidateOptions(PgConnectOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Host);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Username);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Database);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Port);
        if (options.Port > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Port must be at most 65535.");
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.PipeliningLimit);
        ArgumentOutOfRangeException.ThrowIfNegative(options.PreparedStatementCacheSize);
        ArgumentOutOfRangeException.ThrowIfNegative(options.StringCacheCapacity);
        ArgumentOutOfRangeException.ThrowIfNegative(options.StringCacheMaximumByteLength);
        ArgumentOutOfRangeException.ThrowIfNegative(options.Utf8BytesCacheCapacity);
        ArgumentOutOfRangeException.ThrowIfNegative(options.Utf8BytesCacheMaximumByteLength);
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

        if (options.Utf8BytesCacheCapacity > 1_048_576)
        {
            throw new ArgumentOutOfRangeException(
              nameof(options),
              "UTF-8 byte cache capacity must be at most 1,048,576.");
        }

        if (options.Utf8BytesCacheMaximumByteLength > 4096)
        {
            throw new ArgumentOutOfRangeException(
              nameof(options),
              "Cached UTF-8 byte values must be at most 4,096 bytes.");
        }

        if (options.Proxy is not null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(options.Proxy.Host);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Proxy.Port);
            if (options.Proxy.Port > ushort.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(options), "Proxy port must be at most 65535.");
            }

            if (IsUnixSocket(options))
            {
                throw new ArgumentException(
                  "Proxy transport cannot target a Unix domain socket.",
                  nameof(options));
            }
        }

        if (options.UseLayer7Proxy && options.CachePreparedStatements)
        {
            throw new ArgumentException(
              "Prepared statement caching must be disabled with a layer-7 proxy.",
              nameof(options));
        }
        if (options.ChannelBinding == PgChannelBinding.Require &&
            options.SslMode == PgSslMode.Disable)
        {
            throw new ArgumentException(
              "PostgreSQL channel binding requires SSL.",
              nameof(options));
        }

        if (options.SslNegotiation == PgSslNegotiation.Direct &&
            options.SslMode is PgSslMode.Disable or PgSslMode.Allow or PgSslMode.Prefer)
        {
            throw new ArgumentException(
              "PostgreSQL direct TLS requires Require, VerifyCa, or VerifyFull SSL mode.",
              nameof(options));
        }

        if (!SqlClientFeatures.EnableTls &&
            options.SslMode is PgSslMode.Require or PgSslMode.VerifyCa or PgSslMode.VerifyFull)
        {
            throw new NotSupportedException(
              "TLS support is disabled because the 'Apex.SqlClient.EnableTls' feature switch is set to false.");
        }
    }

    /// <summary>
    /// Sends a CancelRequest when a command's token fires, and makes sure that request can never
    /// reach the next command. The receive path must call <see cref="CloseAsync(PgCancellation?)"/>
    /// before it returns or throws: after that no request can start, and one already sent has
    /// been processed by the server (see <see cref="CancelRequestAsync"/>).
    /// </summary>
    private sealed class PgCancellation
    {
        private readonly PgConnection _connection;
        private CancellationTokenRegistration _registration;
        private Task? _request;

        private PgCancellation(PgConnection connection)
        {
            _connection = connection;
        }

        public static PgCancellation? Create(
            PgConnection connection,
            CancellationToken cancellationToken)
        {
            if (!cancellationToken.CanBeCanceled)
            {
                return null;
            }

            PgCancellation cancellation = new(connection);
            cancellation._registration = cancellationToken.Register(
                static state => ((PgCancellation)state!).Cancel(),
                cancellation);
            return cancellation;
        }

        public static Task CloseAsync(PgCancellation? cancellation) =>
            cancellation?.Close() ?? Task.CompletedTask;

        private Task Close()
        {
            // Dispose unregisters a callback that has not run, and waits for one that is running,
            // so after it no request can start and one already started is published.
            _registration.Dispose();
            return Volatile.Read(ref _request) ?? Task.CompletedTask;
        }

        private void Cancel() =>
            Interlocked.Exchange(ref _request, _connection.TryCancelRequestAsync());
    }

    private sealed class ResultBuilder
    {
        private readonly SqlRowPageCollectionBuilder _rows;
        private SqlRowContext _context;
        private string _commandTag = string.Empty;

        internal ResultBuilder(PgRowDecoder decoder)
        {
            _rows = new SqlRowPageCollectionBuilder(decoder);
            _context = new SqlRowContext([], SqlColumnOrdinalMap.Empty, decoder);
        }

        public void SetContext(SqlRowContext context) => _context = context;

        public void AddRow(ReadOnlySpan<byte> row)
        {
            ValidateRow(row, _context.Columns.Length);
            _rows.Add(row);
        }

        public void Complete(string commandTag) => _commandTag = commandTag;

        public SqlRowSet Build(SqlRowSet? next)
        {
            var affectedRows = PgConnection.ParseAffectedRows(_commandTag);
            return _rows.BuildRowSet(_context, affectedRows, _commandTag, next);
        }
    }

    private sealed class PgResultReader(
        PgConnection connection,
        string? sql,
        string? statementName,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        bool simpleQuery = false) :
        PgRowReader(
            connection,
            sql,
            statementName,
            parameters,
            cancellationToken,
            preserveResultBoundaries: true,
            simpleQuery),
        ISqlResultBoundaryReader,
        ISqlRecordsAffectedReader
    {
        int ISqlRecordsAffectedReader.RecordsAffected => RecordsAffected;
    }

    private class PgRowReader : ISqlRowReader, IValueTaskSource<bool>
    {
        private static readonly Func<ReaderSendState, CancellationToken, ValueTask> s_sendAsync =
            static (state, token) => state.Reader.SendReaderCommandAsync(state, token);
        private static readonly Func<ReaderSendState, CancellationToken, ValueTask<bool>> s_pumpAsync =
            static (state, _) => state.Reader.PumpAsync();

        private readonly PgConnection _connection;
        private readonly AsyncAutoResetEvent _advance = new();
        private readonly SqlResultReaderState? _results;
        private readonly object _gate = new();
        private readonly CancellationTokenRegistration _operationCancellation;
        private readonly CancellationToken _operationCancellationToken;
        private readonly Task _operation;
        private Action? _cancelAction;
        private ManualResetValueTaskSourceCore<bool> _readCompletion;
        private CancellationTokenRegistration _readCancellation;
        private CancellationToken _readCancellationToken;
        private CancellationToken _cancellationToken;
        private PgWireMessage _current;
        private SqlColumn[] _columns = [];
        private SqlRowContext? _context;
        private Exception? _error;
        private Task? _cancelRequest;
        private bool _hasCurrent;
        private bool _currentDelivered;
        private bool _completed;
        private bool _stopped;
        private bool _canceled;
        private bool _cancelClosed;
        private bool _sent;
        private bool _readPending;
        private bool _readSignaled;
        private int _disposed;
        private int _readerReleased;

        private readonly struct ReaderSendState(
            PgRowReader reader,
            string? sql,
            string? statementName,
            SqlParameters parameters,
            bool simpleQuery)
        {
            public readonly PgRowReader Reader = reader;
            public readonly string? Sql = sql;
            public readonly string? StatementName = statementName;
            public readonly SqlParameters Parameters = parameters;
            public readonly bool SimpleQuery = simpleQuery;
        }

        internal PgRowReader(
            PgConnection connection,
            string? sql,
            string? statementName,
            SqlParameters parameters,
            CancellationToken cancellationToken,
            bool preserveResultBoundaries = false,
            bool simpleQuery = false)
        {
            _connection = connection;
            _results = preserveResultBoundaries ? new SqlResultReaderState() : null;
            _operationCancellationToken = cancellationToken;
            _readCompletion.RunContinuationsAsynchronously = true;
            Interlocked.Increment(ref connection._activeReaders);
            try
            {
                _operationCancellation = cancellationToken.CanBeCanceled
                  ? cancellationToken.Register(CancelAction)
                  : default;
                var scheduled = connection._scheduler.ExecuteAsync(
                  new ReaderSendState(this, sql, statementName, parameters, simpleQuery),
                  s_sendAsync,
                  s_pumpAsync,
                  barrier: true,
                  cancellationToken);
                _operation = RunOperationAsync(scheduled);
            }
            catch
            {
                ReleaseActiveReader();
                _operationCancellation.Dispose();
                throw;
            }
        }

        private Action CancelAction => _cancelAction ??= Cancel;

        internal SqlRowContext? CurrentContext => _context;

        public IReadOnlyList<SqlColumn> Columns => _columns;

        public int FieldCount => _columns.Length;

        protected int RecordsAffected => _results?.RecordsAffected ?? -1;

        private ValueTask SendReaderCommandAsync(ReaderSendState state, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            _connection.ThrowIfCopyActive();
            if (state.SimpleQuery)
            {
                _connection._writer.WriteQuery(state.Sql!);
            }
            else if (state.Sql is not null)
            {
                _connection._writer.WriteExtendedQuery(state.Sql, state.Parameters);
            }
            else
            {
                _connection._writer.WritePreparedQuery(state.StatementName!, state.Parameters, describePortal: true);
            }

            var flushTask = _connection._writer.FlushAsync(CancellationToken.None);
            if (!flushTask.IsCompletedSuccessfully)
            {
                return AwaitFlushAndMarkSentAsync(flushTask);
            }

            flushTask.GetAwaiter().GetResult();
            MarkSent();
            return ValueTask.CompletedTask;
        }

        private async ValueTask AwaitFlushAndMarkSentAsync(ValueTask flushTask)
        {
            await flushTask.ConfigureAwait(false);
            MarkSent();
        }

        private void MarkSent()
        {
            Task? cancelRequest = null;
            lock (_gate)
            {
                _sent = true;
                if (_canceled && _cancelRequest is null)
                {
                    cancelRequest = _cancelRequest = _connection.TryCancelRequestAsync();
                }
            }

            _ = cancelRequest;
        }

        public ValueTask<bool> InitializeAsync(CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            cancellationToken.ThrowIfCancellationRequested();
            var results = _results ?? throw new NotSupportedException("This reader does not preserve result boundaries.");
            Task<bool> wait;
            lock (_gate)
            {
                ThrowIfError();
                if (_hasCurrent)
                {
                    _currentDelivered = true;
                    return ValueTask.FromResult(true);
                }
                if (results.Ended || _completed) return ValueTask.FromResult(false);
                wait = results.Initialize();
            }

            // Cancel the operation, not just the wait, so an abandoned initializer cannot later
            // consume the first row of the result.
            return AwaitResultTransitionAsync(wait, cancellationToken);
        }

        public ValueTask<bool> NextResultAsync(CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            cancellationToken.ThrowIfCancellationRequested();
            var results = _results ?? throw new NotSupportedException("This reader does not preserve result boundaries.");
            Task<bool> wait;
            bool advanceRow;
            bool advanceResult;
            lock (_gate)
            {
                ThrowIfError();
                if (_completed) return ValueTask.FromResult(false);
                wait = results.NextResult();
                advanceRow = _hasCurrent;
                advanceResult = results.Ended;
            }

            if (advanceRow) _advance.Set();
            if (advanceResult) results.Advance.Set();
            return AwaitResultTransitionAsync(wait, cancellationToken);
        }

        private async ValueTask<bool> AwaitResultTransitionAsync(
            Task<bool> wait,
            CancellationToken cancellationToken)
        {
            if (!cancellationToken.CanBeCanceled)
            {
                return await wait.ConfigureAwait(false);
            }

            lock (_gate)
            {
                _readCancellationToken = cancellationToken;
            }

            try
            {
                using var registration = cancellationToken.Register(CancelAction);
                return await wait.ConfigureAwait(false);
            }
            finally
            {
                lock (_gate)
                {
                    if (_readCancellationToken == cancellationToken)
                    {
                        _readCancellationToken = default;
                    }
                }
            }
        }

        public ValueTask<bool> ReadAsync(
            CancellationToken cancellationToken = default)
        {
            if (_disposed == 0 &&
                !_operationCancellationToken.CanBeCanceled &&
                !cancellationToken.CanBeCanceled &&
                _error is null &&
                !_completed &&
                _hasCurrent &&
                _currentDelivered &&
                !_readPending &&
                !_stopped &&
                (_results is null || (!_results.Ended && !_results.HasPendingTransition)) &&
                TryReadBufferedRow())
            {
                return ValueTask.FromResult(true);
            }

            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            cancellationToken.ThrowIfCancellationRequested();
            bool advance;
            short version;
            lock (_gate)
            {
                ThrowIfError();
                if (_canceled)
                {
                    if (_hasCurrent)
                    {
                        _advance.Set();
                    }

                    return ValueTask.FromException<bool>(
                      new OperationCanceledException(_cancellationToken));
                }

                if (_completed)
                {
                    return ValueTask.FromResult(false);
                }

                if (_results is { Ended: true })
                {
                    return ValueTask.FromResult(false);
                }

                if (_hasCurrent && !_currentDelivered)
                {
                    _currentDelivered = true;
                    return ValueTask.FromResult(true);
                }

                if (_readPending)
                {
                    throw new InvalidOperationException("Concurrent row reads are not supported.");
                }

                if (_hasCurrent && TryReadBufferedRow())
                {
                    return ValueTask.FromResult(true);
                }

                advance = _hasCurrent;
                _readPending = true;
                _readCompletion.Reset();
                version = _readCompletion.Version;
                _readCancellationToken = cancellationToken;
                _readCancellation = cancellationToken.CanBeCanceled
                  ? cancellationToken.Register(CancelAction)
                  : default;
            }

            if (advance)
            {
                // The pump resumes on this thread and handles what is already received (a message
                // other than a row, the end of the result) before this returns. The read is then
                // already complete and its await does not yield; the pump only goes asynchronous,
                // and the read with it, when it must wait for the network.
                _advance.Set(runContinuationInline: true);
            }

            return new ValueTask<bool>(this, version);
        }

        /// <summary>
        /// Replaces the delivered row with the next one when that DataRow is already received in
        /// full, without waking the pump. Runs under <see cref="_gate"/> once the current row is
        /// delivered: the pump then has nothing left to do with the protocol until it is resumed
        /// through <see cref="_advance"/>, which only happens after this reader stops taking this
        /// path (a read that falls through, <see cref="Cancel"/>, <see cref="NextResultAsync"/> or
        /// dispose). Any other message is left unread for the pump.
        /// </summary>
        private bool TryReadBufferedRow()
        {
            if (_stopped ||
                _canceled ||
                _results is { HasPendingTransition: true } ||
                !_connection._reader.TryPeek(out var message, out var length) ||
                message.Type != (byte)'D')
            {
                return false;
            }

            try
            {
                ValidateRow(message.Payload.Span, _columns.Length);
            }
            catch (Exception)
            {
                // Nothing was consumed: the pump reads the same row again and reports the failure.
                return false;
            }

            _connection._reader.Consume(length);
            _current.Dispose();
            _current = message;
            return true;
        }

        public bool GetResult(short token)
        {
            CancellationTokenRegistration registration;
            CancellationToken cancellationToken;
            bool result;
            try
            {
                result = _readCompletion.GetResult(token);
            }
            finally
            {
                lock (_gate)
                {
                    registration = _readCancellation;
                    cancellationToken = _readCancellationToken;
                    _readCancellation = default;
                    _readCancellationToken = default;
                    _readPending = false;
                    _readSignaled = false;
                }

                registration.Dispose();
            }

            cancellationToken.ThrowIfCancellationRequested();
            return result;
        }

        public ValueTaskSourceStatus GetStatus(short token) =>
          _readCompletion.GetStatus(token);

        public void OnCompleted(
            Action<object?> continuation,
            object? state,
            short token,
            ValueTaskSourceOnCompletedFlags flags) =>
          _readCompletion.OnCompleted(continuation, state, token, flags);

        public bool IsNull(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.IsNull(_current.Payload, ordinal);
        }

        [SuppressMessage(
            "Usage",
            "CA2201:Do not raise reserved exception types",
            Justification = "Matches the IDataRecord.GetOrdinal contract.")]
        public int GetOrdinal(string name)
        {
            ArgumentException.ThrowIfNullOrEmpty(name);
            if (_context is { } context && context.Ordinals.TryGetValue(name, out var ordinal))
            {
                return ordinal;
            }

            var columns = _columns;
            for (var i = 0; i < columns.Length; i++)
            {
                if (string.Equals(columns[i].Name, name, StringComparison.Ordinal))
                {
                    return i;
                }
            }

            throw new IndexOutOfRangeException($"Column '{name}' does not exist.");
        }

        public T Get<T>(int ordinal)
        {
            EnsureCurrent();
            return SqlRowDecoder.Decode<T>(
              _connection._rowDecoder,
              _current.Payload,
              ordinal,
              _columns[ordinal],
              copyReadOnlyMemory: true);
        }

        public TElement[]? GetArray<TElement>(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeArray<TElement>(
                _current.Payload,
                ordinal,
                _columns[ordinal]);
        }

        public bool GetBoolean(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeBoolean(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public short GetInt16(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeInt16(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public int GetInt32(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeInt32(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public long GetInt64(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeInt64(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public float GetFloat(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeFloat(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public double GetDouble(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeDouble(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public decimal GetDecimal(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeDecimal(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public string GetString(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeString(
              _current.Payload,
              ordinal,
              _columns[ordinal])!;
        }

        public Guid GetGuid(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeGuid(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public DateOnly GetDateOnly(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeDateOnly(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public TimeOnly GetTimeOnly(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeTimeOnly(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public DateTime GetDateTime(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeDateTime(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public DateTimeOffset GetDateTimeOffset(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeDateTimeOffset(
              _current.Payload,
              ordinal,
              _columns[ordinal]);
        }

        public byte[] GetBytes(int ordinal)
        {
            EnsureCurrent();
            return _connection._rowDecoder.DecodeBytes(
              _current.Payload,
              ordinal,
              _columns[ordinal])!;
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            lock (_gate)
            {
                _stopped = true;
            }

            _advance.Set();
            _results?.Advance.Set();
            try
            {
                await _operation.ConfigureAwait(false);
            }
            finally
            {
                ReleaseActiveReader();
                _operationCancellation.Dispose();
                DisposeCurrent();
            }

            if (_error is not null and not OperationCanceledException)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(_error).Throw();
            }
        }

        internal void CopyCurrentTo(SqlRowPageBuilder page)
        {
            EnsureCurrent();
            page.Add(_current.Payload.Span);
        }

        private async ValueTask<bool> PumpAsync()
        {
            PgException? serverError = null;
            try
            {
                while (true)
                {
                    var message =
                      await _connection._reader.ReadAsync(CancellationToken.None)
                        .ConfigureAwait(false);
                    var retained = false;
                    try
                    {
                        switch (message.Type)
                        {
                            case (byte)'T':
                                {
                                    var context = _connection._shapeCache.GetOrAdd(
                                      message.Payload.Span,
                                      _connection._rowDecoder,
                                      s_parseColumnsDefault);
                                    _context = context;
                                    _columns = context.Columns;
                                    ResultStarted();
                                    break;
                                }
                            case (byte)'D':
                                ValidateRow(
                                  message.Payload.Span,
                                  _columns.Length);
                                lock (_gate)
                                {
                                    // A pending NextResultAsync skips the rest of this result.
                                    if (!_stopped && _results is not { SkipsRows: true })
                                    {
                                        _current = message;
                                        _hasCurrent = true;
                                        _currentDelivered = _results?.PublishRow() ?? false;
                                        retained = true;
                                    }
                                }

                                if (retained)
                                {
                                    SignalRead(result: true, error: null);
                                    await _advance.WaitAsync().ConfigureAwait(false);
                                    DisposeCurrent();
                                }

                                break;
                            case (byte)'E':
                                RecordServerError(ref serverError, message.Payload.Span);
                                break;
                            case (byte)'N':
                                _connection.HandleNotice(message.Payload.Span);
                                break;
                            case (byte)'S':
                                _connection.HandleParameterStatus(message.Payload.Span);
                                break;
                            case (byte)'A':
                                _connection.HandleNotification(message.Payload.Span);
                                break;
                            case (byte)'1':
                            case (byte)'2':
                            case (byte)'3':
                            case (byte)'I':
                            case (byte)'n':
                            case (byte)'t':
                                break;
                            case (byte)'C':
                                if (_results is not null)
                                {
                                    var commandTag = ParseCommandTag(message.Payload.Span);
                                    if (ReportsRecordsAffected(commandTag))
                                    {
                                        _results.AddRecordsAffected(ParseAffectedRows(commandTag));
                                    }
                                    if (!_results.Active)
                                    {
                                        _context = null;
                                        _columns = [];
                                        ResultStarted();
                                    }

                                    await ResultCompletedAsync().ConfigureAwait(false);
                                }
                                break;
                            case (byte)'Z':
                                _connection.UpdateTransactionStatus(message.Payload.Span);
                                // Snapshot both under one lock and stop Cancel from sending a
                                // request now: one sent after ReadyForQuery could only cancel
                                // the next command on this connection.
                                Task? cancelRequest;
                                bool canceled;
                                lock (_gate)
                                {
                                    _cancelClosed = true;
                                    cancelRequest = _cancelRequest;
                                    canceled = _canceled;
                                }

                                if (cancelRequest is not null)
                                {
                                    await cancelRequest.ConfigureAwait(false);
                                }

                                if (serverError is not null && IsFatalConnectionError(serverError))
                                {
                                    throw serverError;
                                }

                                if (canceled)
                                {
                                    throw new OperationCanceledException(_cancellationToken);
                                }

                                if (serverError is not null)
                                {
                                    throw serverError;
                                }

                                Complete(error: null);
                                return true;
                            default:
                                throw new InvalidDataException(
                                  $"Unexpected PostgreSQL reader message '{(char)message.Type}'.");
                        }
                    }
                    finally
                    {
                        if (!retained)
                        {
                            message.Dispose();
                        }
                    }
                }
            }
            catch (Exception exception)
            {
                // The connection may serve the next command once this throws, so stop new cancel
                // requests and let one in flight be processed first, as on ReadyForQuery.
                Task? cancelRequest;
                lock (_gate)
                {
                    _cancelClosed = true;
                    cancelRequest = _cancelRequest;
                }

                if (cancelRequest is not null)
                {
                    await cancelRequest.ConfigureAwait(false);
                }

                Complete(exception);
                throw;
            }
        }

        private async Task RunOperationAsync(ValueTask<bool> operation)
        {
            try
            {
                _ = await operation.ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                Complete(exception);
            }
        }

        private void Cancel()
        {
            bool advance;
            lock (_gate)
            {
                if (_completed || _canceled || _cancelClosed)
                {
                    return;
                }

                _canceled = true;
                _stopped = true;
                _cancellationToken = _readCancellationToken.IsCancellationRequested
                  ? _readCancellationToken
                  : _operationCancellationToken;
                advance = !_hasCurrent || !_currentDelivered;
                if (_sent)
                {
                    _cancelRequest = _connection.TryCancelRequestAsync();
                }
            }

            if (advance) _advance.Set();
            _results?.Advance.Set();
        }

        private void ReleaseActiveReader()
        {
            if (Interlocked.Exchange(ref _readerReleased, 1) == 0)
            {
                Interlocked.Decrement(ref _connection._activeReaders);
            }
        }

        private void Complete(Exception? error)
        {
            lock (_gate)
            {
                if (_completed)
                {
                    return;
                }

                _error = error;
                _completed = true;
                _results?.Complete(error);
            }

            ReleaseActiveReader();
            SignalRead(result: false, error);
        }

        private void ResultStarted()
        {
            if (_results is null) return;
            lock (_gate)
            {
                _results.Start();
            }
        }

        private ValueTask ResultCompletedAsync()
        {
            if (_results is null) return ValueTask.CompletedTask;
            bool waitForNext;
            lock (_gate)
            {
                waitForNext = _results.End(_stopped);
            }

            SignalRead(result: false, error: null);
            return waitForNext ? _results.Advance.WaitAsync() : ValueTask.CompletedTask;
        }

        private void DisposeCurrent()
        {
            lock (_gate)
            {
                if (!_hasCurrent)
                {
                    return;
                }

                _current.Dispose();
                _current = default;
                _hasCurrent = false;
                _currentDelivered = false;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void EnsureCurrent()
        {
            if (_disposed == 0 && _error is null && _hasCurrent && _currentDelivered)
            {
                return;
            }

            EnsureCurrentSlow();
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private void EnsureCurrentSlow()
        {
            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            lock (_gate)
            {
                ThrowIfError();
                if (!_hasCurrent)
                {
                    throw new InvalidOperationException("ReadAsync must return true first.");
                }
            }
        }

        private void ThrowIfError()
        {
            if (_error is not null)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo
                  .Capture(_error)
                  .Throw();
            }
        }

        private void SignalRead(bool result, Exception? error)
        {
            bool signal;
            lock (_gate)
            {
                signal = _readPending && !_readSignaled && (!result || !_currentDelivered);
                _readSignaled |= signal;
                if (signal && result)
                {
                    _currentDelivered = true;
                }
            }

            if (!signal)
            {
                return;
            }

            if (error is not null)
            {
                _readCompletion.SetException(error);
            }
            else
            {
                _readCompletion.SetResult(result);
            }
        }
    }

    internal readonly record struct PortalPage(SqlRowSet Rows, bool HasMore);
}
