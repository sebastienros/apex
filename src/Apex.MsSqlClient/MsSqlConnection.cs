using System.Buffers;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient;

public sealed class MsSqlConnection : ISqlConnection, ISqlResultReaderConnection
{
    private readonly MsSqlConnectOptions _options;
    private readonly TdsFedAuthLogin? _fedAuth;
    private readonly Socket _socket;
    private readonly Stream _stream;
    private readonly TdsPacketReader _reader;
    private const int InitialRequestBytes = 1024;
    private const int MaximumRetainedRequestBytes = 64 * 1024;
    private const int MaximumRetainedReaderRowBytes = 64 * 1024;
    private static readonly string[] s_commonOperations =
    [
        "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "WITH", "EXEC", "EXECUTE",
        "BEGIN", "COMMIT", "ROLLBACK", "SAVE", "SET", "DECLARE", "IF", "USE",
        "CREATE", "ALTER", "DROP", "TRUNCATE", "WAITFOR",
    ];
    private readonly TdsPacketWriter _writer;
    private ArrayBufferWriter<byte> _request = new(InitialRequestBytes);
    private readonly MsSqlRowDecoder _rowDecoder;
    private readonly TdsResultShapeCache _resultShapes = new();
    private readonly TdsQueryParser _queryParser;
    private readonly TdsStreamingTokenReader _queryTokens;
    private SqlRowPageCollectionBuilder? _streamPageBuilder;
    private TdsRowBuffer _readerRowBuffer = new();
    private int[] _readerFieldOffsets = new int[16];
    private int[] _readerFieldLengths = new int[16];
    private readonly Action<MsSqlInfo> _infoHandler;
    private readonly Action<TdsEnvironmentChangeInfo> _environmentHandler;
    private readonly MsSqlCommandGate _commandGate;
    private readonly object _attentionGate = new();
    private int _attentionSlot; // 0 = idle, 1 = active (fast path), 2 = AttentionState attached
    private long _commandId;
    private AttentionState? _activeAttention;
    private AttentionState? _pooledAttention;
    private DatabaseMetadata _databaseMetadata =
      new("Microsoft SQL Server", "unknown", 0, 0);
    private string _database;
    private long _transactionDescriptor;
    private volatile bool _broken;
    private bool _transportClosed;
    private int _activeReader;
    private int _disposed;

    internal bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    internal bool IsTransportClosed => Volatile.Read(ref _transportClosed);

    internal bool WasAbortedOnClose => _commandGate.WasAbortedOnClose;

    internal long CurrentCommandId => Volatile.Read(ref _commandId);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void MarkReaderActive() => Volatile.Write(ref _activeReader, 1);

    private MsSqlConnection(
        MsSqlConnectOptions options,
        Socket socket,
        Stream stream,
        bool secure,
        Version? preLoginVersion,
        TdsFedAuthLogin? fedAuth)
    {
        _options = options;
        _fedAuth = fedAuth;
        _socket = socket;
        _stream = stream;
        var rawSocket = secure ? null : socket;
        // The connection is created after PRELOGIN and any TLS switch, so the reader may buffer
        // past the current message.
        _reader = TdsPacketReader.CreateBuffered(stream, socket: rawSocket);
        _writer = new TdsPacketWriter(stream, options.PacketSize, socket: rawSocket, skipFlush: true);
        _rowDecoder = new MsSqlRowDecoder(
          options.StringCacheCapacity,
          options.StringCacheMaximumByteLength);
        _queryParser = new TdsQueryParser(_rowDecoder, _resultShapes);
        _queryTokens = new TdsStreamingTokenReader(_reader, CancellationToken.None);
        _infoHandler = InvokeInfo;
        _environmentHandler = HandleEnvironmentChange;
        _commandGate = new MsSqlCommandGate(queueCapacity: 64, abortTransport: AbortTransport);
        _database = options.Database;
        IsSecure = secure;
        if (preLoginVersion is not null)
        {
            _databaseMetadata = new DatabaseMetadata(
              "Microsoft SQL Server",
              preLoginVersion.ToString(),
              preLoginVersion.Major,
              preLoginVersion.Minor);
        }
    }

    public event Action<MsSqlInfo>? InfoMessage;

    public bool IsSecure { get; }

    public DatabaseMetadata DatabaseMetadata => _databaseMetadata;

    internal bool IsUsable =>
      !IsDisposed && !_broken && !_commandGate.IsStopped && _socket.Connected;

    internal bool IsReadyForPool => IsUsable && _transactionDescriptor == 0;

    // The server clears the descriptor (ENVCHANGE) when it rolls a transaction back on its own,
    // for example for a deadlock victim (1205) or an XACT_ABORT error.
    internal bool HasActiveTransaction => Interlocked.Read(ref _transactionDescriptor) != 0;

    internal MsSqlCommandGate CommandGate => _commandGate;

    internal TdsPacketReader Reader => _reader;

    internal TdsStreamingTokenReader QueryTokens => _queryTokens;

    internal TdsRowBuffer ReaderRowBuffer => _readerRowBuffer;

    internal int[] ReaderFieldOffsets => _readerFieldOffsets;

    internal int[] ReaderFieldLengths => _readerFieldLengths;

    internal MsSqlRowDecoder RowDecoder => _rowDecoder;

    // Used only by the receive path, which handles one command at a time.
    internal TdsResultShapeCache ResultShapes => _resultShapes;

    internal bool IsAttentionAttached => Volatile.Read(ref _attentionSlot) == 2;

    internal void GrowReaderFieldArrays(int count, out int[] offsets, out int[] lengths)
    {
        var capacity = Math.Max(count, _readerFieldOffsets.Length * 2);
        offsets = new int[capacity];
        lengths = new int[capacity];
        _readerFieldOffsets = offsets;
        _readerFieldLengths = lengths;
    }

    internal static async ValueTask<MsSqlConnection> ConnectAsync(
        MsSqlConnectOptions options,
        CancellationToken cancellationToken)
    {
        ValidateOptions(options);
        using CancellationTokenSource timeout =
          CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (options.ConnectTimeout > TimeSpan.Zero)
        {
            timeout.CancelAfter(options.ConnectTimeout);
        }

        var current = options;
        for (var redirect = 0; redirect <= 3; redirect++)
        {
            (var resolved, var accessToken) =
              await ResolveCredentialAsync(current, timeout.Token).ConfigureAwait(false);
            var connection = await ConnectPhysicalAsync(resolved, accessToken, timeout.Token)
              .ConfigureAwait(false);
            try
            {
                var routing =
                  await connection.InitializeAsync(timeout.Token).ConfigureAwait(false);
                if (routing is null)
                {
                    return connection;
                }

                if (redirect == 3)
                {
                    throw new InvalidDataException(
                      "SQL Server exceeded the maximum of three routing redirects.");
                }

                current = current with
                {
                    Host = routing.Value.Host,
                    Port = routing.Value.Port,
                };
            }
            catch
            {
                await connection.DisposeAsync().ConfigureAwait(false);
                throw;
            }

            await connection.DisposeAsync().ConfigureAwait(false);
        }

        throw new InvalidOperationException("Unreachable SQL Server routing state.");
    }

    public ValueTask<SqlRowSet> QueryAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteQueryNoParamsAsync(sql, cancellationToken);
    }

    public ValueTask<SqlRowSet> QueryAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return parameters.Count == 0
            ? ExecuteQueryNoParamsAsync(sql, cancellationToken)
            : ExecuteQueryCoreAsync(sql, parameters, cancellationToken);
    }

    public ValueTask<SqlCommandResult> ExecuteAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return ExecuteNonQueryNoParamsAsync(sql, cancellationToken);
    }

    public ValueTask<SqlCommandResult> ExecuteAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return parameters.Count == 0
            ? ExecuteNonQueryNoParamsAsync(sql, cancellationToken)
            : ExecuteNonQueryCoreAsync(sql, parameters, cancellationToken);
    }

    public IAsyncEnumerable<SqlRow> StreamAsync(
        string sql,
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);
        return StreamSqlRowsAsync(sql, parameters, fetchSize, cancellationToken);
    }

    private IAsyncEnumerable<SqlRow> StreamSqlRowsAsync(
        string sql,
        SqlParameters parameters,
        int fetchSize,
        CancellationToken cancellationToken) =>
        StreamRowsCoreAsync(
            StartReaderAsync(
                sql,
                parameters,
                preserveResultBoundaries: false,
                parameterNames: null,
                cancellationToken),
            fetchSize,
            cancellationToken);

    internal async IAsyncEnumerable<SqlRow> StreamRowsCoreAsync(
        ValueTask<MsSqlRowReader> readerTask,
        int fetchSize,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var reader = readerTask.IsCompletedSuccessfully
            ? readerTask.Result
            : await readerTask.ConfigureAwait(false);
        var pageCapacity = Math.Min(fetchSize, 256);
        var page = _streamPageBuilder ??= new SqlRowPageCollectionBuilder(
            _rowDecoder,
            retainScratchOnReset: true);
        page.Reset();
        try
        {
            await using (reader.ConfigureAwait(false))
            {
                SqlRowContext? pageContext = null;
                IReadOnlyList<SqlColumn>? pageColumns = null;
                var pageGeneration = 0;
                while (true)
                {
                    if (page.Count == pageCapacity)
                    {
                        var fullBatch = page.BuildRowSet(
                            pageContext ?? SqlRowContext.Create(pageColumns!, _rowDecoder),
                            0,
                            string.Empty);
                        page.Reset();
                        for (var i = 0; i < fullBatch.Count; i++)
                        {
                            yield return fullBatch[i];
                        }

                        continue;
                    }

                    if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                    {
                        if (page.Count > 0)
                        {
                            var finalBatch = page.BuildRowSet(
                                pageContext ?? SqlRowContext.Create(pageColumns!, _rowDecoder),
                                0,
                                string.Empty);
                            page.Reset();
                            for (var i = 0; i < finalBatch.Count; i++)
                            {
                                yield return finalBatch[i];
                            }
                        }

                        yield break;
                    }

                    var currentGeneration = reader.ResultSetGeneration;
                    if (page.Count > 0 && currentGeneration != pageGeneration)
                    {
                        var completedBatch = page.BuildRowSet(
                            pageContext ?? SqlRowContext.Create(pageColumns!, _rowDecoder),
                            0,
                            string.Empty);
                        page.Reset();
                        for (var i = 0; i < completedBatch.Count; i++)
                        {
                            yield return completedBatch[i];
                        }
                    }

                    if (page.Count == 0)
                    {
                        pageContext = reader.CurrentContext;
                        pageColumns = reader.Columns;
                        pageGeneration = currentGeneration;
                    }

                    reader.CopyCurrentTo(page);
                }
            }
        }
        finally
        {
            page.Reset();
        }
    }

    public ValueTask<ISqlPreparedStatement> PrepareAsync(
        string sql,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<ISqlPreparedStatement>(
          new MsSqlPreparedStatement(this, sql));
    }

    public ValueTask<ISqlRowReader> ExecuteReaderAsync(
        string sql,
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return StartReaderAsInterfaceAsync(
            sql,
            parameters,
            preserveResultBoundaries: false,
            parameterNames: null,
            cancellationToken);
    }

    internal ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(sql, parameters, parameterNames: null, cancellationToken);

    internal ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return StartReaderAsInterfaceAsync(
            sql,
            parameters,
            preserveResultBoundaries: true,
            parameterNames,
            cancellationToken);
    }

    ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(sql, parameters, cancellationToken);

    ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(sql, parameters, parameterNames, cancellationToken);

    internal ValueTask<ISqlRowReader> StartReaderAsInterfaceAsync(
        string sql,
        in SqlParameters parameters,
        bool preserveResultBoundaries,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        if (!cancellationToken.IsCancellationRequested && _commandGate.TryAcquire())
        {
            try
            {
                var sendTask = WriteRequestAsync(sql, in parameters, CancellationToken.None, parameterNames);
                if (sendTask.IsCompletedSuccessfully)
                {
                    var attention = BeginCommandAttention(cancellationToken);
                    MsSqlRowReader reader = preserveResultBoundaries
                        ? new MsSqlResultReader(this, null, false, cancellationToken, attention)
                        : new MsSqlRowReader(this, false, null, false, cancellationToken, attention);
                    return new ValueTask<ISqlRowReader>(reader);
                }

                return CompleteStartReaderAfterSendAsync(
                    sendTask,
                    preserveResultBoundaries,
                    statement: null,
                    preparesHandle: false,
                    cancellationToken);
            }
            catch (Exception exception)
            {
                HandleSendFailureAndReleaseGate(exception);
                throw;
            }
        }

        return StartReaderSlowAsync(
            sql,
            parameters,
            preserveResultBoundaries,
            parameterNames,
            cancellationToken);
    }

    internal ValueTask<MsSqlRowReader> StartReaderAsync(
        string sql,
        SqlParameters parameters,
        bool preserveResultBoundaries,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        var task = StartReaderAsInterfaceAsync(
            sql,
            in parameters,
            preserveResultBoundaries,
            parameterNames,
            cancellationToken);
        return task.IsCompletedSuccessfully
            ? new ValueTask<MsSqlRowReader>((MsSqlRowReader)task.Result)
            : CastReaderAsync(task);
    }

    internal ValueTask<ISqlRowReader> StartPreparedReaderAsInterfaceAsync(
        MsSqlPreparedStatement statement,
        in SqlParameters parameters,
        bool preserveResultBoundaries,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        if (!cancellationToken.IsCancellationRequested && _commandGate.TryAcquire())
        {
            try
            {
                var payload = BeginRequest();
                var preparesHandle = statement.WriteRequest(
                    payload,
                    parameters,
                    Interlocked.Read(ref _transactionDescriptor),
                    parameterNames);
                var sendTask = SendRequestAsync(TdsMessageType.Rpc, CancellationToken.None);
                if (sendTask.IsCompletedSuccessfully)
                {
                    var attention = BeginCommandAttention(cancellationToken);
                    MsSqlRowReader reader = preserveResultBoundaries
                        ? new MsSqlResultReader(this, statement, preparesHandle, cancellationToken, attention)
                        : new MsSqlRowReader(this, false, statement, preparesHandle, cancellationToken, attention);
                    return new ValueTask<ISqlRowReader>(reader);
                }

                return CompleteStartReaderAfterSendAsync(
                    sendTask,
                    preserveResultBoundaries,
                    statement,
                    preparesHandle,
                    cancellationToken);
            }
            catch (Exception exception)
            {
                HandleSendFailureAndReleaseGate(exception);
                throw;
            }
        }

        return StartPreparedReaderSlowAsync(
            statement,
            parameters,
            preserveResultBoundaries,
            parameterNames,
            cancellationToken);
    }

    internal ValueTask<MsSqlRowReader> StartPreparedReaderAsync(
        MsSqlPreparedStatement statement,
        SqlParameters parameters,
        bool preserveResultBoundaries,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        var task = StartPreparedReaderAsInterfaceAsync(
            statement,
            in parameters,
            preserveResultBoundaries,
            parameterNames,
            cancellationToken);
        return task.IsCompletedSuccessfully
            ? new ValueTask<MsSqlRowReader>((MsSqlRowReader)task.Result)
            : CastReaderAsync(task);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private static async ValueTask<MsSqlRowReader> CastReaderAsync(ValueTask<ISqlRowReader> task) =>
        (MsSqlRowReader)await task.ConfigureAwait(false);

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> CompleteStartReaderAfterSendAsync(
        ValueTask sendTask,
        bool preserveResultBoundaries,
        MsSqlPreparedStatement? statement,
        bool preparesHandle,
        CancellationToken cancellationToken)
    {
        try
        {
            await sendTask.ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            HandleSendFailureAndReleaseGate(exception);
            throw;
        }

        var attention = BeginCommandAttention(cancellationToken);
        return preserveResultBoundaries
            ? new MsSqlResultReader(this, statement, preparesHandle, cancellationToken, attention)
            : new MsSqlRowReader(this, false, statement, preparesHandle, cancellationToken, attention);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> StartReaderSlowAsync(
        string sql,
        SqlParameters parameters,
        bool preserveResultBoundaries,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await WriteRequestAsync(sql, in parameters, CancellationToken.None, parameterNames)
                .ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            HandleSendFailureAndReleaseGate(exception);
            throw;
        }

        var attention = BeginCommandAttention(cancellationToken);
        return preserveResultBoundaries
            ? new MsSqlResultReader(this, null, false, cancellationToken, attention)
            : new MsSqlRowReader(this, false, null, false, cancellationToken, attention);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ISqlRowReader> StartPreparedReaderSlowAsync(
        MsSqlPreparedStatement statement,
        SqlParameters parameters,
        bool preserveResultBoundaries,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
        bool preparesHandle;
        try
        {
            var payload = BeginRequest();
            preparesHandle = statement.WriteRequest(
                payload,
                parameters,
                Interlocked.Read(ref _transactionDescriptor),
                parameterNames);
            await SendRequestAsync(TdsMessageType.Rpc, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            HandleSendFailureAndReleaseGate(exception);
            throw;
        }

        var attention = BeginCommandAttention(cancellationToken);
        return preserveResultBoundaries
            ? new MsSqlResultReader(this, statement, preparesHandle, cancellationToken, attention)
            : new MsSqlRowReader(this, false, statement, preparesHandle, cancellationToken, attention);
    }

    private void HandleSendFailureAndReleaseGate(Exception exception)
    {
        if (IsFatalConnectionError(exception))
        {
            MarkBroken();
            _commandGate.Fault(exception);
        }

        _commandGate.Release();
    }

    public async ValueTask<ISqlTransaction> BeginTransactionAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (Interlocked.Read(ref _transactionDescriptor) != 0)
        {
            throw new InvalidOperationException("A transaction is already active.");
        }

        await ExecuteTransactionControlAsync(
          "BEGIN TRANSACTION",
          cancellationToken).ConfigureAwait(false);
        if (Interlocked.Read(ref _transactionDescriptor) == 0)
        {
            var error = new InvalidDataException(
              "SQL Server did not return a transaction descriptor after BEGIN TRANSACTION.");
            MarkBroken();
            _commandGate.Fault(error);
            throw error;
        }

        return new MsSqlTransaction(this);
    }

    public async ValueTask CancelRequestAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        AttentionState attention;
        TaskCompletionSource? sendCompletion;
        Task sendTask;
        lock (_attentionGate)
        {
            if (_activeAttention is not null)
            {
                attention = _activeAttention;
            }
            else if (Interlocked.CompareExchange(ref _attentionSlot, 2, 1) == 1)
            {
                attention = ActivatePooledAttentionLocked(CancellationToken.None, null);
            }
            else
            {
                throw new InvalidOperationException("There is no active SQL Server command to cancel.");
            }

            sendTask = attention.TryBeginCancel(cancellationToken, out sendCompletion);
        }

        if (sendCompletion is not null)
        {
            attention.StartSendAttention(sendCompletion);
        }

        await sendTask.ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            var closeTimeout = Volatile.Read(ref _activeReader) != 0
                ? TimeSpan.Zero
                : BoundedOrderedCommandScheduler.DefaultCloseTimeout;
            await _commandGate.CloseAsync(closeTimeout).ConfigureAwait(false);
        }
        finally
        {
            Volatile.Write(ref _transportClosed, true);
            AbortActiveAttention();
            _queryParser.Release();
            _streamPageBuilder?.Release();
            _rowDecoder.DisableCache();
            _writer.Dispose();
            AttentionState? pooled;
            lock (_attentionGate)
            {
                pooled = _pooledAttention;
                _pooledAttention = null;
            }

            pooled?.DisposePermanent();
            try
            {
                await _stream.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                _socket.Dispose();
                _reader.Release();
            }
        }
    }

    internal ValueTask WriteRequestAsync(
        string sql,
        in SqlParameters parameters,
        CancellationToken cancellationToken,
        string[]? parameterNames = null)
    {
        var payload = BeginRequest();
        byte messageType;
        if (parameters.Count == 0)
        {
            TdsRequestWriter.WriteSqlBatch(
              payload,
              sql,
              Interlocked.Read(ref _transactionDescriptor));
            messageType = TdsMessageType.SqlBatch;
        }
        else
        {
            TdsRequestWriter.WriteExecuteSql(
              payload,
              sql,
              parameters,
              Interlocked.Read(ref _transactionDescriptor),
              parameterNames);
            messageType = TdsMessageType.Rpc;
        }

        return SendRequestAsync(messageType, cancellationToken);
    }

    internal ValueTask WriteSqlBatchRequestAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        var payload = BeginRequest();
        TdsRequestWriter.WriteSqlBatch(
          payload,
          sql,
          Interlocked.Read(ref _transactionDescriptor));
        return SendRequestAsync(TdsMessageType.SqlBatch, cancellationToken);
    }

    internal ValueTask<SqlRowSet> ExecutePreparedAsync(
        MsSqlPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (!SqlClientDiagnostics.IsEnabled &&
            !cancellationToken.IsCancellationRequested &&
            _commandGate.TryAcquire())
        {
            try
            {
                var payload = BeginRequest();
                var preparesHandle = statement.WriteRequest(
                    payload,
                    parameters,
                    Interlocked.Read(ref _transactionDescriptor));
                var sendTask = SendRequestAsync(TdsMessageType.Rpc, CancellationToken.None);
                if (sendTask.IsCompletedSuccessfully)
                {
                    return ReceiveQueryAsync(
                        cancellationToken,
                        preparesHandle ? statement : null,
                        releaseGate: true);
                }

                return FinishQueryAfterSendHoldingGateAsync(
                    sendTask,
                    cancellationToken,
                    preparesHandle ? statement : null);
            }
            catch (Exception exception)
            {
                HandleSendFailureAndReleaseGate(exception);
                throw;
            }
        }

        return ExecutePreparedSlowAsync(statement, parameters, cancellationToken);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ExecutePreparedSlowAsync(
        MsSqlPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? statement.Operation : string.Empty;
        var activity = diagnosticsEnabled
          ? SqlClientDiagnostics.StartQuery(
            "sqlserver",
            _database,
            _options.Host,
            _options.Port,
            operation)
          : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            if (cancellationToken.IsCancellationRequested || !_commandGate.TryAcquire())
            {
                await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
            }

            try
            {
                var payload = BeginRequest();
                var preparesHandle = statement.WriteRequest(
                  payload,
                  parameters,
                  Interlocked.Read(ref _transactionDescriptor));
                var sendTask = SendRequestAsync(TdsMessageType.Rpc, CancellationToken.None);
                if (!sendTask.IsCompletedSuccessfully)
                {
                    await sendTask.ConfigureAwait(false);
                }

                return await ReceiveQueryAsync(
                    cancellationToken,
                    preparesHandle ? statement : null).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                if (IsFatalConnectionError(exception))
                {
                    MarkBroken();
                    _commandGate.Fault(exception);
                }

                throw;
            }
            finally
            {
                _commandGate.Release();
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
                  "sqlserver",
                  operation,
                  error);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    internal async ValueTask<IReadOnlyList<SqlCommandResult>> ExecutePreparedBatchAsync(
        MsSqlPreparedStatement statement,
        IReadOnlyList<SqlParameters> batch,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var count = batch.Count;
        var results = new SqlCommandResult[count];
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? statement.Operation : string.Empty;

        if (cancellationToken.IsCancellationRequested || !_commandGate.TryAcquire())
        {
            await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
        }

        ExceptionDispatchInfo? firstNonFatalError = null;
        try
        {
            for (var i = 0; i < count; i++)
            {
                ObjectDisposedException.ThrowIf(IsTransportClosed || _commandGate.WasAbortedOnClose, this);
                var activity = diagnosticsEnabled
                  ? SqlClientDiagnostics.StartQuery(
                    "sqlserver",
                    _database,
                    _options.Host,
                    _options.Port,
                    operation)
                  : null;
                var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
                Exception? itemError = null;
                try
                {
                    var payload = BeginRequest();
                    var preparesHandle = statement.WriteRequest(
                        payload,
                        batch[i],
                        Interlocked.Read(ref _transactionDescriptor));
                    var sendTask = SendRequestAsync(TdsMessageType.Rpc, CancellationToken.None);
                    if (!sendTask.IsCompletedSuccessfully)
                    {
                        await sendTask.ConfigureAwait(false);
                    }

                    results[i] = await ReceiveNonQueryAsync(
                        cancellationToken,
                        preparesHandle ? statement : null).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    itemError = exception;
                    SqlClientDiagnostics.SetError(activity, exception.Message);
                    if (_broken || IsFatalConnectionError(exception))
                    {
                        MarkBroken();
                        _commandGate.Fault(exception);
                        throw;
                    }

                    if (exception is OperationCanceledException)
                    {
                        throw;
                    }

                    firstNonFatalError ??= ExceptionDispatchInfo.Capture(exception);
                }
                finally
                {
                    if (diagnosticsEnabled)
                    {
                        SqlClientDiagnostics.FinishQuery(
                            activity,
                            System.Diagnostics.Stopwatch.GetElapsedTime(started),
                            "sqlserver",
                            operation,
                            itemError);
                    }
                }
            }
        }
        finally
        {
            _commandGate.Release();
        }

        firstNonFatalError?.Throw();
        return results;
    }

    internal ValueTask<SqlCommandResult> ExecutePreparedNonQueryAsync(
        MsSqlPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (!SqlClientDiagnostics.IsEnabled &&
            !cancellationToken.IsCancellationRequested &&
            _commandGate.TryAcquire())
        {
            try
            {
                var payload = BeginRequest();
                var preparesHandle = statement.WriteRequest(
                    payload,
                    parameters,
                    Interlocked.Read(ref _transactionDescriptor));
                var sendTask = SendRequestAsync(TdsMessageType.Rpc, CancellationToken.None);
                if (sendTask.IsCompletedSuccessfully)
                {
                    return ReceiveNonQueryAsync(
                        cancellationToken,
                        preparesHandle ? statement : null,
                        releaseGate: true);
                }

                return FinishNonQueryAfterSendHoldingGateAsync(
                    sendTask,
                    cancellationToken,
                    preparesHandle ? statement : null);
            }
            catch (Exception exception)
            {
                HandleSendFailureAndReleaseGate(exception);
                throw;
            }
        }

        return ExecutePreparedNonQuerySlowAsync(statement, parameters, cancellationToken);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> ExecutePreparedNonQuerySlowAsync(
        MsSqlPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? statement.Operation : string.Empty;
        var activity = diagnosticsEnabled
          ? SqlClientDiagnostics.StartQuery(
            "sqlserver",
            _database,
            _options.Host,
            _options.Port,
            operation)
          : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            if (cancellationToken.IsCancellationRequested || !_commandGate.TryAcquire())
            {
                await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
            }

            try
            {
                var payload = BeginRequest();
                var preparesHandle = statement.WriteRequest(
                  payload,
                  parameters,
                  Interlocked.Read(ref _transactionDescriptor));
                var sendTask = SendRequestAsync(TdsMessageType.Rpc, CancellationToken.None);
                if (!sendTask.IsCompletedSuccessfully)
                {
                    await sendTask.ConfigureAwait(false);
                }

                return await ReceiveNonQueryAsync(
                    cancellationToken,
                    preparesHandle ? statement : null).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                if (IsFatalConnectionError(exception))
                {
                    MarkBroken();
                    _commandGate.Fault(exception);
                }

                throw;
            }
            finally
            {
                _commandGate.Release();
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
                  "sqlserver",
                  operation,
                  error);
            }
        }
    }

    internal async ValueTask ClosePreparedAsync(MsSqlPreparedStatement statement)
    {
        if (IsDisposed || _broken || _commandGate.IsStopped)
        {
            statement.MarkUnprepared(statement.GetHandleForClose());
            return;
        }

        await _commandGate.AcquireAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            var handle = statement.GetHandleForClose();
            if (handle > 0)
            {
                var payload = BeginRequest();
                TdsRequestWriter.WriteUnprepare(
                  payload,
                  handle,
                  Interlocked.Read(ref _transactionDescriptor));
                await SendRequestAsync(TdsMessageType.Rpc, CancellationToken.None).ConfigureAwait(false);
                _ = await ReceiveNonQueryAsync(CancellationToken.None).ConfigureAwait(false);
                statement.MarkUnprepared(handle);
            }
        }
        catch (Exception exception)
        {
            if (IsFatalConnectionError(exception))
            {
                MarkBroken();
                _commandGate.Fault(exception);
            }

            throw;
        }
        finally
        {
            _commandGate.Release();
        }
    }

    internal async ValueTask ExecuteTransactionControlAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        _ = await ExecuteNonQueryNoParamsAsync(sql, cancellationToken).ConfigureAwait(false);
    }

    internal void HandleEnvironmentChange(TdsEnvironmentChangeInfo change)
    {
        if (change.Database is not null)
        {
            _database = change.Database;
        }

        if (change.PacketSize is int packetSize)
        {
            _writer.PacketSize = packetSize;
        }

        if (change.TransactionDescriptor is long transactionDescriptor)
        {
            Interlocked.Exchange(ref _transactionDescriptor, transactionDescriptor);
        }
    }

    internal void InvokeInfo(MsSqlInfo info) => InvokeSafely(InfoMessage, info);

    internal static MsSqlException CreateException(IReadOnlyList<MsSqlInfo> errors)
    {
        var first = errors[0];
        return new MsSqlException(
          first.Number,
          first.State,
          first.Severity,
          first.Message,
          first.ServerName,
          first.ProcedureName,
          first.LineNumber,
          errors);
    }

    internal static void ProcessAncillaryToken(
        byte token,
        TdsTokenReader reader,
        MsSqlConnection connection,
        List<MsSqlInfo> errors)
    {
        switch (token)
        {
            case TdsTokenType.Info:
                connection.InvokeInfo(reader.ReadMessage());
                break;
            case TdsTokenType.Error:
                errors.Add(reader.ReadMessage());
                break;
            case TdsTokenType.EnvironmentChange:
                connection.HandleEnvironmentChange(reader.ReadEnvironmentChange());
                break;
            case TdsTokenType.ReturnStatus:
                reader.SkipReturnStatus();
                break;
            case TdsTokenType.ReturnValue:
                reader.SkipReturnValue();
                break;
            case TdsTokenType.Order:
            case TdsTokenType.TableName:
            case TdsTokenType.ColumnInfo:
            case TdsTokenType.Sspi:
                reader.SkipUShortLengthToken();
                break;
            case TdsTokenType.SessionState:
            case TdsTokenType.FedAuthInfo:
                reader.SkipUIntLengthToken();
                break;
            case TdsTokenType.FeatureExtAck:
                reader.SkipFeatureExtAck();
                break;
            case TdsTokenType.LoginAck:
                _ = reader.ReadLoginAck();
                break;
            default:
                throw new NotSupportedException(
                  $"SQL Server response token 0x{token:X2} is not supported.");
        }
    }

    internal static async ValueTask ProcessAncillaryTokenAsync(
        byte token,
        TdsStreamingTokenReader reader,
        MsSqlConnection connection,
        List<MsSqlInfo> errors)
    {
        switch (token)
        {
            case TdsTokenType.Info:
                connection.InvokeInfo(await reader.ReadMessageAsync().ConfigureAwait(false));
                break;
            case TdsTokenType.Error:
                errors.Add(await reader.ReadMessageAsync().ConfigureAwait(false));
                break;
            case TdsTokenType.EnvironmentChange:
                connection.HandleEnvironmentChange(
                  await reader.ReadEnvironmentChangeAsync().ConfigureAwait(false));
                break;
            case TdsTokenType.ReturnValue:
                await reader.SkipReturnValueAsync().ConfigureAwait(false);
                break;
            default:
                if (!await reader.TrySkipTokenAsync(token).ConfigureAwait(false))
                {
                    throw new NotSupportedException(
                      $"SQL Server response token 0x{token:X2} is not supported.");
                }

                break;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private AttentionState? BeginCommandAttention(CancellationToken cancellationToken)
    {
        Volatile.Write(ref _commandId, _commandId + 1);
        if (!cancellationToken.CanBeCanceled)
        {
            Interlocked.Exchange(ref _attentionSlot, 1);
            return null;
        }

        return BeginAttention(cancellationToken);
    }

    internal AttentionState BeginAttention(
        CancellationToken cancellationToken,
        Action? onAbort = null)
    {
        lock (_attentionGate)
        {
            if (_activeAttention is not null)
            {
                throw new InvalidOperationException(
                  "A SQL Server command is already active on this connection.");
            }

            Interlocked.Exchange(ref _attentionSlot, 2);
            return ActivatePooledAttentionLocked(cancellationToken, onAbort);
        }
    }

    private AttentionState ActivatePooledAttentionLocked(
        CancellationToken cancellationToken,
        Action? onAbort)
    {
        var attention = _pooledAttention;
        _pooledAttention = null;
        if (attention is null)
        {
            attention = new AttentionState(this, _options.ConnectTimeout);
        }

        _activeAttention = attention;
        attention.Activate(cancellationToken, onAbort);
        return attention;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal AttentionState? TryGetActiveAttention()
    {
        if (Volatile.Read(ref _attentionSlot) != 2)
        {
            return null;
        }

        lock (_attentionGate)
        {
            return _activeAttention;
        }
    }

    internal AttentionState? TryTriggerCommandAttention(
        long expectedCommandId,
        CancellationToken cancellationToken)
    {
        AttentionState attention;
        TaskCompletionSource? sendCompletion;
        lock (_attentionGate)
        {
            if (Volatile.Read(ref _commandId) != expectedCommandId)
            {
                return null;
            }

            if (_activeAttention is not null)
            {
                attention = _activeAttention;
            }
            else if (Interlocked.CompareExchange(ref _attentionSlot, 2, 1) == 1)
            {
                attention = ActivatePooledAttentionLocked(CancellationToken.None, null);
            }
            else
            {
                return null;
            }

            _ = attention.TryBeginCancel(cancellationToken, out sendCompletion);
            if (!attention.IsCancellationRequested)
            {
                return null;
            }
        }

        if (sendCompletion is not null)
        {
            attention.StartSendAttention(sendCompletion);
        }

        return attention;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool TryCompleteReaderAttention(
        AttentionState? knownAttention,
        out AttentionState? racedAttention)
    {
        if (knownAttention is null &&
            Interlocked.CompareExchange(ref _attentionSlot, 0, 1) == 1)
        {
            racedAttention = null;
            return true;
        }

        return TryCompleteAttentionSlow(knownAttention, out racedAttention);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private bool TryCompleteAttentionSlow(
        AttentionState? knownAttention,
        out AttentionState? racedAttention)
    {
        lock (_attentionGate)
        {
            var attention = knownAttention ?? _activeAttention;
            if (attention is null)
            {
                Interlocked.Exchange(ref _attentionSlot, 0);
                racedAttention = null;
                return true;
            }

            if (attention.TryCompleteCommand())
            {
                racedAttention = null;
                return true;
            }

            racedAttention = attention;
            return false;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void ReleaseReaderCommand(AttentionState? knownAttention)
    {
        Volatile.Write(ref _activeReader, 0);
        if (knownAttention is null &&
            Interlocked.CompareExchange(ref _attentionSlot, 0, 1) == 1)
        {
            if (_readerRowBuffer.Capacity > MaximumRetainedReaderRowBytes)
            {
                _readerRowBuffer = new TdsRowBuffer();
            }

            _commandGate.Release();
            return;
        }

        ReleaseReaderCommandSlow(knownAttention);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ReleaseReaderCommandSlow(AttentionState? knownAttention)
    {
        AttentionState? attention;
        lock (_attentionGate)
        {
            attention = knownAttention ?? _activeAttention;
            if (attention is null)
            {
                Interlocked.Exchange(ref _attentionSlot, 0);
            }
        }

        if (attention is not null)
        {
            EndAttention(attention);
        }

        if (_readerRowBuffer.Capacity > MaximumRetainedReaderRowBytes)
        {
            _readerRowBuffer = new TdsRowBuffer();
        }

        _commandGate.Release();
    }

    internal void EndAttention(AttentionState attention)
    {
        lock (_attentionGate)
        {
            if (ReferenceEquals(_activeAttention, attention))
            {
                _activeAttention = null;
                Interlocked.Exchange(ref _attentionSlot, 0);
            }

            attention.StopAcceptingCancellations();
        }

        if (attention.TryRecycle())
        {
            lock (_attentionGate)
            {
                if (!IsDisposed && _pooledAttention is null)
                {
                    _pooledAttention = attention;
                    return;
                }
            }
        }

        attention.DisposePermanent();
    }

    private void AbortActiveAttention()
    {
        AttentionState? attention;
        lock (_attentionGate)
        {
            attention = _activeAttention;
        }

        attention?.AbortRead();
    }

    internal void AbortTransport()
    {
        AbortActiveAttention();
        _socket.Dispose();
    }

    internal void MarkBroken()
    {
        _broken = true;
        _socket.Dispose();
    }

    private static async ValueTask<MsSqlConnection> ConnectPhysicalAsync(
        MsSqlConnectOptions options,
        string? accessToken,
        CancellationToken cancellationToken)
    {
        Socket socket = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp)
        {
            DualMode = true,
            NoDelay = true,
        };
        Stream? stream = null;
        try
        {
            await socket.ConnectAsync(options.Host, options.Port, cancellationToken)
              .ConfigureAwait(false);
            stream = new NetworkStream(socket, ownsSocket: false);
            var secure = false;
            if (options.EncryptionMode == MsSqlEncryptionMode.Strict)
            {
                stream = await UpgradeToTlsAsync(
                  stream,
                  options,
                  encapsulateHandshake: false,
                  cancellationToken).ConfigureAwait(false);
                secure = true;
            }

            var preLogin = await ExchangePreLoginAsync(
              stream,
              options.EncryptionMode == MsSqlEncryptionMode.Disable
                ? TdsEncryptionLevel.NotSupported
                : TdsEncryptionLevel.On,
              options.PacketSize,
              requestFederatedAuthentication: accessToken is not null,
              cancellationToken).ConfigureAwait(false);

            if (options.EncryptionMode != MsSqlEncryptionMode.Strict)
            {
                var serverRequiresTls =
                  preLogin.EncryptionLevel is TdsEncryptionLevel.On or TdsEncryptionLevel.Required;
                if (options.EncryptionMode == MsSqlEncryptionMode.Disable && serverRequiresTls)
                {
                    throw new AuthenticationException(
                      "SQL Server requires encryption, but encryption was explicitly disabled.");
                }

                if (serverRequiresTls)
                {
                    stream = await UpgradeToTlsAsync(
                      stream,
                      options,
                      encapsulateHandshake: true,
                      cancellationToken).ConfigureAwait(false);
                    secure = true;
                }
                else if (preLogin.EncryptionLevel == TdsEncryptionLevel.Off &&
                         options.EncryptionMode != MsSqlEncryptionMode.Disable)
                {
                    throw new AuthenticationException(
                      "SQL Server negotiated login-only TLS, which this driver rejects to avoid " +
                      "an unsafe TLS-to-plaintext downgrade. Require full-session encryption.");
                }
                else if (options.EncryptionMode == MsSqlEncryptionMode.Require)
                {
                    throw new AuthenticationException(
                      "SQL Server does not support the required full-session encryption.");
                }
            }

            return new MsSqlConnection(
              options,
              socket,
              stream,
              secure,
              preLogin.ServerVersion,
              CreateFedAuthLogin(accessToken, secure, preLogin));
        }
        catch
        {
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            socket.Dispose();
            throw;
        }
    }

    private static async ValueTask<(MsSqlConnectOptions Options, string? AccessToken)>
      ResolveCredentialAsync(
        MsSqlConnectOptions options,
        CancellationToken cancellationToken)
    {
        if (options.AuthenticationProvider is null)
        {
            return (options, null);
        }

        var credential = await options.AuthenticationProvider(cancellationToken)
          .ConfigureAwait(false) ??
          throw new InvalidOperationException(
            "The SQL Server authentication provider returned no credential.");
        var bearer = credential.Method == SqlAuthenticationMethod.BearerToken;
        var resolved = options with
        {
            Username = credential.Username ?? options.Username,
            Password = bearer ? string.Empty : credential.Secret,
        };
        if (!bearer)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(resolved.Username);
            return (resolved, null);
        }

        if (resolved.EncryptionMode is not (MsSqlEncryptionMode.Require or
            MsSqlEncryptionMode.Strict))
        {
            throw new AuthenticationException(
              "SQL Server bearer token authentication requires full-session encryption; " +
              "use Encrypt=true or Encrypt=strict.");
        }

        if (resolved.TrustServerCertificate)
        {
            throw new AuthenticationException(
              "SQL Server bearer token authentication requires server certificate validation; " +
              "TrustServerCertificate must be false.");
        }

        return (resolved, credential.Secret);
    }

    private static TdsFedAuthLogin? CreateFedAuthLogin(
        string? accessToken,
        bool secure,
        TdsPreLoginResponse preLogin)
    {
        if (accessToken is null)
        {
            return null;
        }

        if (!secure)
        {
            throw new AuthenticationException(
              "SQL Server bearer token authentication requires an encrypted connection.");
        }

        return new TdsFedAuthLogin(
          accessToken,
          preLogin.FederatedAuthenticationRequired,
          preLogin.Nonce);
    }

    private static async ValueTask<TdsPreLoginResponse> ExchangePreLoginAsync(
        Stream stream,
        TdsEncryptionLevel requestedLevel,
        int packetSize,
        bool requestFederatedAuthentication,
        CancellationToken cancellationToken)
    {
        using TdsPacketWriter writer = new(stream, packetSize);
        TdsPacketReader reader = new(stream);
        await writer.WriteMessageAsync(
          TdsMessageType.PreLogin,
          TdsPreLogin.Encode(requestedLevel, requestFederatedAuthentication),
          cancellationToken).ConfigureAwait(false);
        var response =
          await reader.ReadMessageAsync(cancellationToken, maxMessageBytes: 64 * 1024)
            .ConfigureAwait(false);
        if (response.Type != TdsMessageType.TabularResult)
        {
            throw new InvalidDataException(
              $"Expected SQL Server PRELOGIN response, received TDS type 0x{response.Type:X2}.");
        }

        return TdsPreLogin.Parse(response.Payload.Span);
    }

    private static ValueTask<Stream> UpgradeToTlsAsync(
        Stream stream,
        MsSqlConnectOptions options,
        bool encapsulateHandshake,
        CancellationToken cancellationToken)
    {
        if (!SqlClientFeatures.EnableTls)
        {
            throw new NotSupportedException(
              "TLS support is disabled because the 'Apex.SqlClient.EnableTls' feature switch is set to false.");
        }

        return UpgradeToTlsCoreAsync(stream, options, encapsulateHandshake, cancellationToken);
    }

    private static async ValueTask<Stream> UpgradeToTlsCoreAsync(
        Stream stream,
        MsSqlConnectOptions options,
        bool encapsulateHandshake,
        CancellationToken cancellationToken)
    {
        var handshakeStream = encapsulateHandshake
          ? new TdsTlsHandshakeStream(stream, options.PacketSize)
          : null;
        var transport = handshakeStream ?? stream;
        var validation =
          options.CertificateValidationCallback ??
          (options.TrustServerCertificate && options.EncryptionMode != MsSqlEncryptionMode.Strict
            ? static (_, _, _, _) => true
            : null);
        X509CertificateCollection? certificates = null;
        if (options.ClientCertificates.Count > 0)
        {
            certificates = new X509CertificateCollection();
            for (var i = 0; i < options.ClientCertificates.Count; i++)
            {
                _ = certificates.Add(options.ClientCertificates[i]);
            }
        }

        SslClientAuthenticationOptions authentication = new()
        {
            TargetHost = string.IsNullOrWhiteSpace(options.TlsHostName)
              ? options.Host
              : options.TlsHostName.Trim(),
            EnabledSslProtocols = SslProtocols.None,
            CertificateRevocationCheckMode = options.CertificateRevocationCheckMode,
            ClientCertificates = certificates,
            RemoteCertificateValidationCallback = validation,
        };
        if (options.EncryptionMode == MsSqlEncryptionMode.Strict)
        {
            authentication.ApplicationProtocols = [new SslApplicationProtocol("tds/8.0")];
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
                transport,
                authentication,
                cancellationToken).ConfigureAwait(false);
            try
            {
                ValidateStrictTlsAlpn(tls.NegotiatedApplicationProtocol, options);
            }
            catch
            {
                await tls.DisposeAsync().ConfigureAwait(false);
                throw;
            }

            handshakeStream?.SwitchToRaw();
            return tls;
#else
            throw new PlatformNotSupportedException(
              "Experimental low-level TLS requires .NET 11 or later.");
#endif
        }

        SslStream ssl = new(transport, leaveInnerStreamOpen: false);
        try
        {
            await ssl.AuthenticateAsClientAsync(authentication, cancellationToken)
              .ConfigureAwait(false);
            ValidateStrictTlsAlpn(ssl.NegotiatedApplicationProtocol, options);
        }
        catch
        {
            await ssl.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        handshakeStream?.SwitchToRaw();
        return ssl;
    }

    private static void ValidateStrictTlsAlpn(
        SslApplicationProtocol negotiatedProtocol,
        MsSqlConnectOptions options)
    {
        if (options.EncryptionMode == MsSqlEncryptionMode.Strict &&
            negotiatedProtocol != new SslApplicationProtocol("tds/8.0"))
        {
            throw new AuthenticationException(
              "SQL Server strict encryption did not negotiate the 'tds/8.0' ALPN protocol.");
        }
    }

    private async ValueTask<MsSqlRoutingInfo?> InitializeAsync(
        CancellationToken cancellationToken)
    {
        await _writer.WriteMessageAsync(
          TdsMessageType.Login7,
          TdsLogin7.Encode(_options, _fedAuth),
          cancellationToken).ConfigureAwait(false);
        List<MsSqlInfo> errors = [];
        var loginAcknowledged = false;
        var fedAuthAcknowledged = false;
        var fedAuthTokenSent = false;
        MsSqlRoutingInfo? routing = null;
        var final = false;
        while (!final)
        {
            var message =
              await _reader.ReadMessageAsync(cancellationToken, maxMessageBytes: 1024 * 1024)
                .ConfigureAwait(false);
            if (message.Type != TdsMessageType.TabularResult)
            {
                throw new InvalidDataException(
                  $"Expected SQL Server LOGIN response, received TDS type 0x{message.Type:X2}.");
            }

            TdsTokenReader tokens = new(message.Payload);
            var fedAuthInfoRequested = false;
            var tokenCount = 0;
            while (tokens.HasRemaining)
            {
                var token = tokens.ReadTokenType();
                tokenCount++;
                switch (token)
                {
                    case TdsTokenType.LoginAck:
                        var login = tokens.ReadLoginAck();
                        loginAcknowledged = true;
                        _databaseMetadata = new DatabaseMetadata(
                          "Microsoft SQL Server",
                          login.ProductVersion.ToString(),
                          login.ProductVersion.Major,
                          login.ProductVersion.Minor);
                        break;
                    case TdsTokenType.EnvironmentChange:
                        var change = tokens.ReadEnvironmentChange();
                        HandleEnvironmentChange(change);
                        routing ??= change.Routing;
                        break;
                    case TdsTokenType.Info:
                        InvokeInfo(tokens.ReadMessage());
                        break;
                    case TdsTokenType.Error:
                        errors.Add(tokens.ReadMessage());
                        break;
                    case TdsTokenType.FedAuthInfo:
                        _ = tokens.ReadFedAuthInfo();
                        fedAuthInfoRequested = true;
                        break;
                    case TdsTokenType.FeatureExtAck:
                        var acknowledgement = tokens.ReadFeatureExtAck();
                        if (acknowledgement.FedAuthAcknowledged)
                        {
                            ValidateFedAuthAcknowledgement(acknowledgement);
                            fedAuthAcknowledged = true;
                        }

                        break;
                    case TdsTokenType.Done:
                    case TdsTokenType.DoneProc:
                    case TdsTokenType.DoneInProc:
                        var done = tokens.ReadDone();
                        final |= (done.Status & TdsDoneStatus.More) == 0;
                        break;
                    case TdsTokenType.Sspi:
                        tokens.SkipUShortLengthToken();
                        throw new AuthenticationException(
                          "SQL Server requested integrated authentication; only SQL authentication is supported.");
                    default:
                        throw new NotSupportedException(
                          $"SQL Server login token 0x{token:X2} is not supported.");
                }
            }

            if (!fedAuthInfoRequested)
            {
                continue;
            }

            if (tokenCount != 1)
            {
                throw new InvalidDataException(
                  "SQL Server sent FEDAUTHINFO with other tokens in the same message.");
            }

            if (_fedAuth is not { } fedAuth)
            {
                throw new AuthenticationException(
                  "SQL Server requested a federated authentication token, but the connection " +
                  "does not use bearer token authentication.");
            }

            if (fedAuthTokenSent)
            {
                throw new InvalidDataException(
                  "SQL Server requested a federated authentication token more than once.");
            }

            fedAuthTokenSent = true;
            await _writer.WriteMessageAsync(
              TdsMessageType.FedAuthToken,
              TdsFedAuth.EncodeTokenMessage(fedAuth),
              cancellationToken).ConfigureAwait(false);
        }

        if (errors.Count > 0)
        {
            throw CreateException(errors);
        }

        if (!loginAcknowledged)
        {
            throw new AuthenticationException(
              "SQL Server completed LOGIN7 without a LOGINACK token.");
        }

        if (_fedAuth is not null && routing is null && !fedAuthAcknowledged)
        {
            throw new AuthenticationException(
              "SQL Server did not acknowledge the FEDAUTH feature extension.");
        }

        return routing;
    }

    private void ValidateFedAuthAcknowledgement(TdsFeatureExtAck acknowledgement)
    {
        if (_fedAuth is null)
        {
            throw new InvalidDataException(
              "SQL Server acknowledged the FEDAUTH feature that was never requested.");
        }

        if (acknowledgement.FedAuthDataLength != 0)
        {
            throw new InvalidDataException(
              "SQL Server acknowledged the FEDAUTH feature with unexpected data.");
        }
    }

    private ValueTask<SqlRowSet> ExecuteQueryNoParamsAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (!SqlClientDiagnostics.IsEnabled &&
            !cancellationToken.IsCancellationRequested &&
            _commandGate.TryAcquire())
        {
            try
            {
                var sendTask = WriteSqlBatchRequestAsync(sql, CancellationToken.None);
                if (sendTask.IsCompletedSuccessfully)
                {
                    return ReceiveQueryAsync(cancellationToken, preparingStatement: null, releaseGate: true);
                }

                return FinishQueryAfterSendHoldingGateAsync(sendTask, cancellationToken, preparingStatement: null);
            }
            catch (Exception exception)
            {
                HandleSendFailureAndReleaseGate(exception);
                throw;
            }
        }

        return ExecuteQueryNoParamsSlowAsync(sql, cancellationToken);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> FinishQueryAfterSendHoldingGateAsync(
        ValueTask sendTask,
        CancellationToken cancellationToken,
        MsSqlPreparedStatement? preparingStatement)
    {
        try
        {
            await sendTask.ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            HandleSendFailureAndReleaseGate(exception);
            throw;
        }

        return await ReceiveQueryAsync(cancellationToken, preparingStatement, releaseGate: true)
            .ConfigureAwait(false);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> FinishNonQueryAfterSendHoldingGateAsync(
        ValueTask sendTask,
        CancellationToken cancellationToken,
        MsSqlPreparedStatement? preparingStatement)
    {
        try
        {
            await sendTask.ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            HandleSendFailureAndReleaseGate(exception);
            throw;
        }

        return await ReceiveNonQueryAsync(cancellationToken, preparingStatement, releaseGate: true)
            .ConfigureAwait(false);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ExecuteQueryNoParamsSlowAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? GetOperation(sql) : string.Empty;
        var activity = diagnosticsEnabled
          ? SqlClientDiagnostics.StartQuery(
            "sqlserver",
            _database,
            _options.Host,
            _options.Port,
            operation)
          : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            if (cancellationToken.IsCancellationRequested || !_commandGate.TryAcquire())
            {
                await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
            }

            try
            {
                var sendTask = WriteSqlBatchRequestAsync(sql, CancellationToken.None);
                if (!sendTask.IsCompletedSuccessfully)
                {
                    await sendTask.ConfigureAwait(false);
                }

                return await ReceiveQueryAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                if (IsFatalConnectionError(exception))
                {
                    MarkBroken();
                    _commandGate.Fault(exception);
                }

                throw;
            }
            finally
            {
                _commandGate.Release();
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
                  "sqlserver",
                  operation,
                  error);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ExecuteQueryCoreAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? GetOperation(sql) : string.Empty;
        var activity = diagnosticsEnabled
          ? SqlClientDiagnostics.StartQuery(
            "sqlserver",
            _database,
            _options.Host,
            _options.Port,
            operation)
          : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            if (cancellationToken.IsCancellationRequested || !_commandGate.TryAcquire())
            {
                await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
            }

            try
            {
                var sendTask = WriteRequestAsync(sql, in parameters, CancellationToken.None);
                if (!sendTask.IsCompletedSuccessfully)
                {
                    await sendTask.ConfigureAwait(false);
                }

                return await ReceiveQueryAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                if (IsFatalConnectionError(exception))
                {
                    MarkBroken();
                    _commandGate.Fault(exception);
                }

                throw;
            }
            finally
            {
                _commandGate.Release();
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
                  "sqlserver",
                  operation,
                  error);
            }
        }
    }

    private ValueTask<SqlCommandResult> ExecuteNonQueryNoParamsAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        if (!SqlClientDiagnostics.IsEnabled &&
            !cancellationToken.IsCancellationRequested &&
            _commandGate.TryAcquire())
        {
            try
            {
                var sendTask = WriteSqlBatchRequestAsync(sql, CancellationToken.None);
                if (sendTask.IsCompletedSuccessfully)
                {
                    return ReceiveNonQueryAsync(cancellationToken, preparingStatement: null, releaseGate: true);
                }

                return FinishNonQueryAfterSendHoldingGateAsync(sendTask, cancellationToken, preparingStatement: null);
            }
            catch (Exception exception)
            {
                HandleSendFailureAndReleaseGate(exception);
                throw;
            }
        }

        return ExecuteNonQueryNoParamsSlowAsync(sql, cancellationToken);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> ExecuteNonQueryNoParamsSlowAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? GetOperation(sql) : string.Empty;
        var activity = diagnosticsEnabled
          ? SqlClientDiagnostics.StartQuery(
            "sqlserver",
            _database,
            _options.Host,
            _options.Port,
            operation)
          : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            if (cancellationToken.IsCancellationRequested || !_commandGate.TryAcquire())
            {
                await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
            }

            try
            {
                var sendTask = WriteSqlBatchRequestAsync(sql, CancellationToken.None);
                if (!sendTask.IsCompletedSuccessfully)
                {
                    await sendTask.ConfigureAwait(false);
                }

                return await ReceiveNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                if (IsFatalConnectionError(exception))
                {
                    MarkBroken();
                    _commandGate.Fault(exception);
                }

                throw;
            }
            finally
            {
                _commandGate.Release();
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
                  "sqlserver",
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
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? GetOperation(sql) : string.Empty;
        var activity = diagnosticsEnabled
          ? SqlClientDiagnostics.StartQuery(
            "sqlserver",
            _database,
            _options.Host,
            _options.Port,
            operation)
          : null;
        var started = diagnosticsEnabled ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            if (cancellationToken.IsCancellationRequested || !_commandGate.TryAcquire())
            {
                await _commandGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
            }

            try
            {
                var sendTask = WriteRequestAsync(sql, in parameters, CancellationToken.None);
                if (!sendTask.IsCompletedSuccessfully)
                {
                    await sendTask.ConfigureAwait(false);
                }

                return await ReceiveNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                if (IsFatalConnectionError(exception))
                {
                    MarkBroken();
                    _commandGate.Fault(exception);
                }

                throw;
            }
            finally
            {
                _commandGate.Release();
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
                  "sqlserver",
                  operation,
                  error);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ReceiveQueryAsync(
        CancellationToken cancellationToken,
        MsSqlPreparedStatement? preparingStatement = null,
        bool releaseGate = false)
    {
        var attention = BeginCommandAttention(cancellationToken);
        var parser = _queryParser;
        parser.Reset();
        var tokens = _queryTokens;
        tokens.Reset(attention is not null ? attention.ReadCancellationToken : CancellationToken.None);
        Action<TdsReturnValue>? returnValueHandler = preparingStatement is null
          ? null
          : preparingStatement.CaptureReturnValue;
        try
        {
            while (true)
            {
                var activeAttention = attention ?? TryGetActiveAttention();
                var readToken = activeAttention is not null
                  ? activeAttention.ReadCancellationToken
                  : CancellationToken.None;
                if (activeAttention is not null && attention is null)
                {
                    attention = activeAttention;
                    tokens.Reset(readToken);
                }

                var messageType = await _reader.BeginMessageAsync(readToken)
                  .ConfigureAwait(false);
                if (messageType != TdsMessageType.TabularResult)
                {
                    throw new InvalidDataException(
                      $"Expected SQL Server result, received TDS type 0x{messageType:X2}.");
                }

                var response = await parser.ParseMessageAsync(
                  tokens,
                  _infoHandler,
                  _environmentHandler,
                  returnValueHandler).ConfigureAwait(false);
                activeAttention = attention ?? TryGetActiveAttention();
                if (response.AttentionAcknowledged &&
                    activeAttention is { IsCancellationRequested: true })
                {
                    attention = activeAttention;
                    activeAttention.Acknowledge();
                    await activeAttention.GetSendTask().ConfigureAwait(false);
                    if (response.Error is not null && IsFatalConnectionError(response.Error))
                    {
                        MarkBroken();
                        _commandGate.Fault(response.Error);
                    }

                    throw new OperationCanceledException(activeAttention.CancellationToken);
                }

                AttentionState? racedAttention = null;
                if (response.IsFinal && TryCompleteReaderAttention(attention, out racedAttention))
                {
                    if (response.Error is not null)
                    {
                        throw response.Error;
                    }

                    preparingStatement?.EnsureHandleInitialized();
                    cancellationToken.ThrowIfCancellationRequested();
                    return response.Rows;
                }

                if (racedAttention is not null)
                {
                    attention = racedAttention;
                    tokens.Reset(racedAttention.ReadCancellationToken);
                }
            }
        }
        catch (Exception exception)
        {
            var activeAttention = attention ?? TryGetActiveAttention();
            var desynchronized = !_reader.EndOfMessage ||
                (activeAttention is { IsCancellationRequested: true, IsAcknowledged: false });
            if (desynchronized || (releaseGate && IsFatalConnectionError(exception)))
            {
                MarkBroken();
                _commandGate.Fault(exception);
            }

            if (_commandGate.WasAbortedOnClose && exception is not ObjectDisposedException)
            {
                throw new ObjectDisposedException(nameof(MsSqlConnection), exception);
            }

            throw;
        }
        finally
        {
            if (attention is not null || Volatile.Read(ref _attentionSlot) != 0)
            {
                EndQueryAttention(attention);
            }

            if (releaseGate)
            {
                _commandGate.Release();
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> ReceiveNonQueryAsync(
        CancellationToken cancellationToken,
        MsSqlPreparedStatement? preparingStatement = null,
        bool releaseGate = false)
    {
        var attention = BeginCommandAttention(cancellationToken);
        var parser = _queryParser;
        parser.Reset();
        var tokens = _queryTokens;
        tokens.Reset(attention is not null ? attention.ReadCancellationToken : CancellationToken.None);
        Action<TdsReturnValue>? returnValueHandler = preparingStatement is null
          ? null
          : preparingStatement.CaptureReturnValue;
        try
        {
            while (true)
            {
                var activeAttention = attention ?? TryGetActiveAttention();
                var readToken = activeAttention is not null
                  ? activeAttention.ReadCancellationToken
                  : CancellationToken.None;
                if (activeAttention is not null && attention is null)
                {
                    attention = activeAttention;
                    tokens.Reset(readToken);
                }

                var messageType = await _reader.BeginMessageAsync(readToken)
                  .ConfigureAwait(false);
                if (messageType != TdsMessageType.TabularResult)
                {
                    throw new InvalidDataException(
                      $"Expected SQL Server result, received TDS type 0x{messageType:X2}.");
                }

                var response = await parser.ParseNonQueryMessageAsync(
                  tokens,
                  _infoHandler,
                  _environmentHandler,
                  returnValueHandler).ConfigureAwait(false);
                activeAttention = attention ?? TryGetActiveAttention();
                if (response.AttentionAcknowledged &&
                    activeAttention is { IsCancellationRequested: true })
                {
                    attention = activeAttention;
                    activeAttention.Acknowledge();
                    await activeAttention.GetSendTask().ConfigureAwait(false);
                    if (response.Error is not null && IsFatalConnectionError(response.Error))
                    {
                        MarkBroken();
                        _commandGate.Fault(response.Error);
                    }

                    throw new OperationCanceledException(activeAttention.CancellationToken);
                }

                AttentionState? racedAttention = null;
                if (response.IsFinal && TryCompleteReaderAttention(attention, out racedAttention))
                {
                    if (response.Error is not null)
                    {
                        throw response.Error;
                    }

                    preparingStatement?.EnsureHandleInitialized();
                    cancellationToken.ThrowIfCancellationRequested();
                    return new SqlCommandResult(response.AffectedRows, response.CommandTag);
                }

                if (racedAttention is not null)
                {
                    attention = racedAttention;
                    tokens.Reset(racedAttention.ReadCancellationToken);
                }
            }
        }
        catch (Exception exception)
        {
            var activeAttention = attention ?? TryGetActiveAttention();
            var desynchronized = !_reader.EndOfMessage ||
                (activeAttention is { IsCancellationRequested: true, IsAcknowledged: false });
            if (desynchronized || (releaseGate && IsFatalConnectionError(exception)))
            {
                MarkBroken();
                _commandGate.Fault(exception);
            }

            if (_commandGate.WasAbortedOnClose && exception is not ObjectDisposedException)
            {
                throw new ObjectDisposedException(nameof(MsSqlConnection), exception);
            }

            throw;
        }
        finally
        {
            if (attention is not null || Volatile.Read(ref _attentionSlot) != 0)
            {
                EndQueryAttention(attention);
            }

            if (releaseGate)
            {
                _commandGate.Release();
            }
        }
    }

    private void EndQueryAttention(AttentionState? knownAttention)
    {
        if (knownAttention is null &&
            Interlocked.CompareExchange(ref _attentionSlot, 0, 1) == 1)
        {
            return;
        }

        AttentionState? attention;
        lock (_attentionGate)
        {
            attention = knownAttention ?? _activeAttention;
            if (attention is null)
            {
                Interlocked.Exchange(ref _attentionSlot, 0);
            }
        }

        if (attention is not null)
        {
            EndAttention(attention);
        }
    }

    private async Task SendAttentionSafeAsync()
    {
        try
        {
            await _writer.WriteAttentionAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            MarkBroken();
            throw;
        }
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

    // Returns the upper-cased first keyword, reusing a constant for common statements so the
    // per-query diagnostics tag does not allocate.
    internal static string GetOperation(string sql)
    {
        var text = sql.AsSpan().TrimStart();
        var separator = text.IndexOfAny(" \t\r\n");
        var keyword = separator < 0 ? text : text[..separator];
        foreach (var operation in s_commonOperations)
        {
            if (keyword.Equals(operation, StringComparison.OrdinalIgnoreCase))
            {
                return operation;
            }
        }

        return keyword.ToString().ToUpperInvariant();
    }

    // Request payloads are built into one buffer per connection, reserving the first 8 bytes for
    // the TDS packet header so single-packet requests can be written directly without copying.
    private ArrayBufferWriter<byte> BeginRequest()
    {
        _request.ResetWrittenCount();
        _ = _request.GetSpan(8);
        _request.Advance(8);
        return _request;
    }

    private ValueTask SendRequestAsync(
        byte messageType,
        CancellationToken cancellationToken)
    {
        var written = _request.WrittenMemory;
        ValueTask sendTask;
        if (written.Length <= _writer.PacketSize &&
            MemoryMarshal.TryGetArray(written, out var segment) &&
            segment.Array is not null)
        {
            sendTask = _writer.WriteSinglePacketDirectAsync(
              messageType,
              segment.Array.AsMemory(segment.Offset, segment.Count),
              cancellationToken);
        }
        else
        {
            sendTask = _writer.WriteMessageAsync(
              messageType,
              written[8..],
              cancellationToken);
        }

        if (sendTask.IsCompletedSuccessfully)
        {
            TrimRequestBuffer();
            return ValueTask.CompletedTask;
        }

        return AwaitSendAndTrimAsync(sendTask);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask AwaitSendAndTrimAsync(ValueTask sendTask)
    {
        try
        {
            await sendTask.ConfigureAwait(false);
        }
        finally
        {
            TrimRequestBuffer();
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void TrimRequestBuffer()
    {
        if (_request.Capacity > MaximumRetainedRequestBytes)
        {
            _request = new ArrayBufferWriter<byte>(InitialRequestBytes);
        }
    }

    internal static bool IsFatalConnectionError(Exception exception) =>
      exception is IOException or
        SocketException or
        InvalidDataException or
        AuthenticationException or
        ObjectDisposedException ||
      (exception is MsSqlException sqlException && HasFatalSeverity(sqlException));

    private static bool HasFatalSeverity(MsSqlException exception)
    {
        if (exception.Severity >= 20)
        {
            return true;
        }

        for (var i = 0; i < exception.Errors.Count; i++)
        {
            if (exception.Errors[i].Severity >= 20)
            {
                return true;
            }
        }

        return false;
    }

    internal static void ValidateOptions(MsSqlConnectOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Host);
        if (options.AuthenticationProvider is null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(options.Username);
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(options.ApplicationName);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.ClientInterfaceName);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.Port);
        if (options.Port > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Port must be at most 65535.");
        }

        if (options.PacketSize is < 512 or > 32767)
        {
            throw new ArgumentOutOfRangeException(
              nameof(options),
              "SQL Server packet size must be between 512 and 32767 bytes.");
        }

        if (options.ConnectTimeout < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
              nameof(options),
              "Connect timeout cannot be negative.");
        }

        ArgumentOutOfRangeException.ThrowIfNegative(options.PreparedStatementCacheSize);
        ArgumentOutOfRangeException.ThrowIfNegative(
          options.PreparedStatementCacheSqlLengthLimit);
        if (options.CachePreparedStatements)
        {
            throw new ArgumentException(
              "Automatic prepared statement caching is not supported by Apex.MsSqlClient; " +
              "use PrepareAsync for an explicit server-side prepared handle.",
              nameof(options));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(options.StringCacheCapacity);
        ArgumentOutOfRangeException.ThrowIfNegative(options.StringCacheMaximumByteLength);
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
              "Cached strings must be at most 4,096 bytes.");
        }

        ArgumentNullException.ThrowIfNull(options.ClientCertificates);
        if (!SqlClientFeatures.EnableTls &&
            options.EncryptionMode is MsSqlEncryptionMode.Require or MsSqlEncryptionMode.Strict)
        {
            throw new NotSupportedException(
              "TLS support is disabled because the 'Apex.SqlClient.EnableTls' feature switch is set to false.");
        }
    }

    internal sealed class AttentionState
    {
        private readonly MsSqlConnection _connection;
        private readonly object _gate = new();
        private readonly CancellationTokenSource _drainCancellation = new();
        private readonly TimeSpan _drainTimeout;
        private CancellationTokenRegistration _registration;
        private Action? _onAbort;
        private Task? _sendTask;
        private CancellationToken _cancellationToken;
        private bool _acknowledged;
        private volatile bool _cancellationRequested;
        private bool _commandCompleted;
        private bool _consumerParked;
        private bool _drainTimerArmed;
        private bool _aborted;
        private bool _disposed;

        internal AttentionState(
            MsSqlConnection connection,
            TimeSpan drainTimeout)
        {
            _connection = connection;
            _drainTimeout = drainTimeout;
            _drainCancellation.Token.UnsafeRegister(
                static state =>
                {
                    var self = (AttentionState)state!;
                    if (self._drainTimerArmed && !self._acknowledged && !self._commandCompleted)
                    {
                        self._connection.MarkBroken();
                    }
                },
                this);
        }

        internal void Activate(CancellationToken cancellationToken, Action? onAbort)
        {
            _cancellationToken = cancellationToken;
            _onAbort = onAbort;
            _acknowledged = false;
            _cancellationRequested = false;
            _commandCompleted = false;
            _consumerParked = false;
            _drainTimerArmed = false;
            _aborted = false;
            _sendTask = null;
            _registration = cancellationToken.CanBeCanceled
              ? cancellationToken.Register(
                static state => ((AttentionState)state!).CancelFromRegistration(),
                this)
              : default;
        }

        internal bool IsCancellationRequested => _cancellationRequested;

        internal CancellationToken CancellationToken
        {
            get
            {
                lock (_gate)
                {
                    return _cancellationToken;
                }
            }
        }

        internal CancellationToken ReadCancellationToken =>
          _drainCancellation.Token;

        internal bool IsAcknowledged
        {
            get
            {
                lock (_gate)
                {
                    return _acknowledged;
                }
            }
        }

        internal void Cancel(CancellationToken cancellationToken)
        {
            _ = TryBeginCancel(cancellationToken, out var sendCompletion);
            if (sendCompletion is not null)
            {
                StartSendAttention(sendCompletion);
            }
        }

        internal Task TryBeginCancel(
            CancellationToken cancellationToken,
            out TaskCompletionSource? sendCompletion)
        {
            lock (_gate)
            {
                if (_cancellationRequested)
                {
                    sendCompletion = null;
                    return _sendTask ?? Task.CompletedTask;
                }

                if (_commandCompleted || _disposed)
                {
                    sendCompletion = null;
                    return Task.CompletedTask;
                }

                _cancellationRequested = true;
                _cancellationToken = cancellationToken;
                sendCompletion = new TaskCompletionSource(
                  TaskCreationOptions.RunContinuationsAsynchronously);
                _sendTask = sendCompletion.Task;
                if (!_consumerParked && !_drainTimerArmed && _drainTimeout > TimeSpan.Zero)
                {
                    _drainTimerArmed = true;
                    _drainCancellation.CancelAfter(_drainTimeout);
                }

                return _sendTask;
            }
        }

        internal void StartSendAttention(TaskCompletionSource sendCompletion) =>
            _ = SendAndCompleteAsync(sendCompletion);

        internal void SetConsumerParked(bool parked)
        {
            lock (_gate)
            {
                _consumerParked = parked;
                if (!parked &&
                    _cancellationRequested &&
                    !_acknowledged &&
                    !_commandCompleted &&
                    !_disposed &&
                    !_drainTimerArmed &&
                    _drainTimeout > TimeSpan.Zero)
                {
                    _drainTimerArmed = true;
                    _drainCancellation.CancelAfter(_drainTimeout);
                }
            }
        }

        internal void AbortIfConsumerParked()
        {
            Action? onAbort = null;
            lock (_gate)
            {
                if (_disposed || _commandCompleted || !_consumerParked)
                {
                    return;
                }

                _aborted = true;
                _drainCancellation.Cancel();
                onAbort = _onAbort;
            }

            onAbort?.Invoke();
        }

        internal void AbortRead()
        {
            Action? onAbort = null;
            lock (_gate)
            {
                if (_disposed || _commandCompleted)
                {
                    return;
                }

                _aborted = true;
                _drainCancellation.Cancel();
                onAbort = _onAbort;
            }

            onAbort?.Invoke();
        }

        internal bool TryCompleteCommand()
        {
            lock (_gate)
            {
                if (_cancellationRequested)
                {
                    return false;
                }

                _commandCompleted = true;
                return true;
            }
        }

        internal void StopAcceptingCancellations()
        {
            lock (_gate)
            {
                _commandCompleted = true;
            }
        }

        internal void Acknowledge()
        {
            lock (_gate)
            {
                _acknowledged = true;
            }
        }

        internal Task GetSendTask()
        {
            lock (_gate)
            {
                return _sendTask ?? Task.CompletedTask;
            }
        }

        internal bool TryRecycle()
        {
            _registration.Dispose();
            _registration = default;
            lock (_gate)
            {
                if (_disposed || _cancellationRequested || _drainTimerArmed || _aborted)
                {
                    return false;
                }

                if (!_drainCancellation.TryReset())
                {
                    return false;
                }

                _onAbort = null;
                _cancellationToken = default;
                _commandCompleted = false;
                _consumerParked = false;
                _acknowledged = false;
                _sendTask = null;
                return true;
            }
        }

        internal void DisposePermanent()
        {
            _registration.Dispose();
            _registration = default;
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                _onAbort = null;
                _drainCancellation.Dispose();
            }
        }

        private async Task SendAndCompleteAsync(TaskCompletionSource completion)
        {
            try
            {
                await _connection.SendAttentionSafeAsync().ConfigureAwait(false);
                completion.TrySetResult();
            }
            catch (Exception exception)
            {
                completion.TrySetException(exception);
            }
        }

        private void CancelFromRegistration() => Cancel(_cancellationToken);
    }
}
