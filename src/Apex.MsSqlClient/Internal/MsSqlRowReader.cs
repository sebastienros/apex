using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Threading.Tasks.Sources;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Internal;

internal sealed class MsSqlResultReader :
    MsSqlRowReader,
    ISqlResultBoundaryReader,
    ISqlRecordsAffectedReader
{
    internal MsSqlResultReader(
        MsSqlConnection connection,
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        string[]? parameterNames = null)
        : base(connection, sql, parameters, cancellationToken, preserveResultBoundaries: true, parameterNames)
    {
    }

    internal MsSqlResultReader(
        MsSqlConnection connection,
        MsSqlPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        string[]? parameterNames = null)
        : base(connection, statement, parameters, cancellationToken, preserveResultBoundaries: true, parameterNames)
    {
    }

    int ISqlRecordsAffectedReader.RecordsAffected => RecordsAffected;
}

internal class MsSqlRowReader : ISqlRowReader, IValueTaskSource<bool>
{
    private static readonly Func<ReaderSendState, CancellationToken, ValueTask> s_sendAsync =
        static (state, token) => state.Reader.SendReaderCommandAsync(state, token);
    private static readonly Func<ReaderSendState, CancellationToken, ValueTask<bool>> s_pumpAsync =
        static (state, shutdownToken) => state.Reader.PumpAsync(shutdownToken);

    private readonly MsSqlConnection _connection;
    private readonly AsyncAutoResetEvent _advance = new();
    private readonly SqlResultReaderState? _results;
    private readonly object _gate = new();
    private readonly CancellationTokenRegistration _operationCancellation;
    private readonly CancellationToken _operationCancellationToken;
    private readonly Task _operation;
    private readonly TdsRowBuffer _current = new();
    private readonly MsSqlPreparedStatement? _statement;
    private Action? _cancelAction;
    private ManualResetValueTaskSourceCore<bool> _readCompletion;
    private CancellationTokenRegistration _readCancellation;
    private CancellationToken _readCancellationToken;
    private CancellationToken _cancellationToken;
    private MsSqlConnection.AttentionState? _attention;
    private TdsStreamingTokenReader? _tokens;
    private TdsColumn[] _tdsColumns = Array.Empty<TdsColumn>();
    private SqlColumn[] _columns = [];
    private TdsResultShape? _shape;
    private SqlColumnOrdinalMap? _ordinals;
    private int _resultSetGeneration;
    private int _resultCount;
    private int _currentResultIndex;
    private bool _hasCurrentResult;
    private Exception? _error;
    private bool _cancelBeforeAttention;
    private bool _hasCurrent;
    private bool _currentDelivered;
    private bool _completed;
    private bool _stopped;
    private bool _canceled;
    private bool _readPending;
    private bool _readSignaled;
    private bool _preparesHandle;
    private int _disposed;

    private readonly struct ReaderSendState(
        MsSqlRowReader reader,
        string sql,
        SqlParameters parameters,
        string[]? parameterNames)
    {
        public readonly MsSqlRowReader Reader = reader;
        public readonly string Sql = sql;
        public readonly SqlParameters Parameters = parameters;
        public readonly string[]? ParameterNames = parameterNames;
    }

    internal MsSqlRowReader(
        MsSqlConnection connection,
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        bool preserveResultBoundaries = false,
        string[]? parameterNames = null)
      : this(connection, sql, statement: null, parameters, cancellationToken, preserveResultBoundaries, parameterNames)
    {
    }

    internal MsSqlRowReader(
        MsSqlConnection connection,
        MsSqlPreparedStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        bool preserveResultBoundaries = false,
        string[]? parameterNames = null)
      : this(connection, statement.Sql, statement, parameters, cancellationToken, preserveResultBoundaries, parameterNames)
    {
    }

    private MsSqlRowReader(
        MsSqlConnection connection,
        string sql,
        MsSqlPreparedStatement? statement,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        bool preserveResultBoundaries,
        string[]? parameterNames)
    {
        _connection = connection;
        _statement = statement;
        _results = preserveResultBoundaries ? new SqlResultReaderState() : null;
        _operationCancellationToken = cancellationToken;
        _readCompletion.RunContinuationsAsynchronously = true;
        _operationCancellation = cancellationToken.CanBeCanceled
          ? cancellationToken.Register(CancelAction)
          : default;
        var scheduled = connection.Scheduler.ExecuteAsync(
          new ReaderSendState(this, sql, parameters, parameterNames),
          s_sendAsync,
          s_pumpAsync,
          barrier: true,
          cancellationToken);
        _operation = RunOperationAsync(scheduled);
    }

    private Action CancelAction => _cancelAction ??= Cancel;

    internal SqlRowContext? CurrentContext => _shape?.GetContext(_connection.RowDecoder);

    public IReadOnlyList<SqlColumn> Columns => _columns;

    public int FieldCount => _columns.Length;

    protected int RecordsAffected => _results?.RecordsAffected ?? -1;

    private ValueTask SendReaderCommandAsync(ReaderSendState state, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (_statement is null)
        {
            return _connection.WriteRequestAsync(
              state.Sql,
              state.Parameters,
              CancellationToken.None,
              state.ParameterNames);
        }

        return WritePreparedForReaderAsync(state);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask WritePreparedForReaderAsync(ReaderSendState state)
    {
        _preparesHandle = await _connection.WritePreparedRequestAsync(
          _statement!,
          state.Parameters,
          CancellationToken.None,
          state.ParameterNames).ConfigureAwait(false);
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
        using var registration = cancellationToken.CanBeCanceled
            ? cancellationToken.Register(CancelAction)
            : default;
        return await wait.ConfigureAwait(false);
    }

    internal int ResultSetGeneration => _resultSetGeneration;

    internal int CurrentResultIndex => _currentResultIndex;

    internal SqlRow CurrentRow
    {
        get
        {
            EnsureCurrent();
            return new SqlRow(
                _shape!.GetContext(_connection.RowDecoder),
                _current.WrittenMemory);
        }
    }

    public ValueTask<bool> ReadAsync(CancellationToken cancellationToken = default)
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
            _attention is { IsCancellationRequested: false } &&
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
            _advance.Set(runContinuationInline: true);
        }

        return new ValueTask<bool>(this, version);
    }

    private bool TryReadBufferedRow()
    {
        if (_stopped ||
            _canceled ||
            _attention?.IsCancellationRequested == true ||
            _tdsColumns.Length == 0 ||
            _results is { HasPendingTransition: true })
        {
            return false;
        }

        try
        {
            return TdsStreamingTokenReader.TryReadBufferedRow(_connection.Reader, _tdsColumns, _current);
        }
        catch (Exception)
        {
            return false;
        }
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
        return _connection.RowDecoder.IsNull(_current.WrittenMemory, ordinal);
    }

    [SuppressMessage(
        "Usage",
        "CA2201:Do not raise reserved exception types",
        Justification = "Matches the IDataRecord.GetOrdinal contract.")]
    public int GetOrdinal(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (_ordinals is { } ordinals && ordinals.TryGetValue(name, out var ordinal))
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
          _connection.RowDecoder,
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal],
          copyReadOnlyMemory: true);
    }

    public TElement[]? GetArray<TElement>(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeArray<TElement>(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public bool GetBoolean(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeBoolean(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public short GetInt16(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeInt16(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public int GetInt32(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeInt32(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public long GetInt64(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeInt64(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public float GetFloat(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeFloat(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public double GetDouble(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeDouble(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public string GetString(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeString(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal])!;
    }

    public Guid GetGuid(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeGuid(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public DateOnly GetDateOnly(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeDateOnly(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public TimeOnly GetTimeOnly(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeTimeOnly(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public DateTime GetDateTime(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeDateTime(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public DateTimeOffset GetDateTimeOffset(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeDateTimeOffset(
          _current.WrittenMemory,
          ordinal,
          _columns[ordinal]);
    }

    public byte[] GetBytes(int ordinal)
    {
        EnsureCurrent();
        return _connection.RowDecoder.DecodeBytes(
          _current.WrittenMemory,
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

        if (_results is null)
        {
            Cancel();
        }

        _advance.Set();
        _results?.Advance.Set();
        try
        {
            await _operation.ConfigureAwait(false);
        }
        finally
        {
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
        page.Add(_current.WrittenSpan);
    }

    private async ValueTask<bool> PumpAsync(CancellationToken shutdownToken)
    {
        List<MsSqlInfo>? errors = null;
        var final = false;
        var drainingError = false;
        var attention =
          _connection.BeginAttention(_operationCancellationToken, AbortForShutdown);
        bool cancelBeforeAttention;
        CancellationToken cancelToken;
        lock (_gate)
        {
            _attention = attention;
            cancelBeforeAttention = _cancelBeforeAttention;
            cancelToken = _cancellationToken;
        }

        if (cancelBeforeAttention)
        {
            attention.Cancel(cancelToken);
        }

        var shutdownRegistration = shutdownToken.CanBeCanceled
          ? shutdownToken.Register(MsSqlConnection.s_onSchedulerShutdown, _connection)
          : default;

        var tokens = _tokens ??= new TdsStreamingTokenReader(
          _connection.Reader,
          attention.ReadCancellationToken);
        tokens.Reset(attention.ReadCancellationToken);

        try
        {
            while (true)
            {
                if (_connection.Scheduler.IsStopped || _connection.IsDisposed)
                {
                    throw new OperationCanceledException(shutdownToken);
                }

                var messageType = await _connection.Reader.BeginMessageAsync(
                  attention.ReadCancellationToken).ConfigureAwait(false);
                if (messageType != TdsMessageType.TabularResult)
                {
                    throw new InvalidDataException(
                      $"Expected SQL Server result, received TDS type 0x{messageType:X2}.");
                }

                while (tokens.HasRemaining)
                {
                    var token = await tokens.ReadTokenTypeAsync().ConfigureAwait(false);
                    switch (token)
                    {
                        case TdsTokenType.ColumnMetadata:
                            var shape = await tokens.ReadColumnMetadataAsync(
                              _connection.ResultShapes).ConfigureAwait(false);
                            _tdsColumns = shape.Columns;
                            if (!drainingError && !attention.IsCancellationRequested)
                            {
                                _shape = shape;
                                _columns = shape.SqlColumns;
                                _ordinals = shape.Ordinals;
                                _currentResultIndex = _resultCount;
                                _hasCurrentResult = true;
                                _resultSetGeneration++;
                                ResultStarted();
                            }

                            break;
                        case TdsTokenType.Row:
                        case TdsTokenType.NbcRow:
                            if (_tdsColumns.Length == 0)
                            {
                                throw new InvalidDataException(
                                  "SQL Server sent a ROW token before COLMETADATA.");
                            }

                            await tokens.ReadRowAsync(
                              _tdsColumns,
                              nullCompressed: token == TdsTokenType.NbcRow,
                              _current).ConfigureAwait(false);
                            var retained = false;
                            var attentionRequested = attention.IsCancellationRequested;
                            lock (_gate)
                            {
                                if (!_stopped &&
                                    !drainingError &&
                                    !attentionRequested &&
                                    _results is not { SkipsRows: true })
                                {
                                    _hasCurrent = true;
                                    _currentDelivered = _results?.PublishRow() ?? false;
                                    retained = true;
                                }
                            }

                            if (retained)
                            {
                                SignalRead(result: true, error: null);
                                attention.SetConsumerParked(true);
                                try
                                {
                                    if (_connection.Scheduler.IsStopped || _connection.IsDisposed)
                                    {
                                        throw new OperationCanceledException(shutdownToken);
                                    }

                                    await _advance.WaitAsync().ConfigureAwait(false);
                                }
                                finally
                                {
                                    attention.SetConsumerParked(false);
                                }

                                if (_connection.Scheduler.IsStopped || _connection.IsDisposed)
                                {
                                    throw new OperationCanceledException(shutdownToken);
                                }

                                DisposeCurrent();
                            }

                            break;
                        case TdsTokenType.Done:
                        case TdsTokenType.DoneProc:
                        case TdsTokenType.DoneInProc:
                            var done = await tokens.ReadDoneAsync().ConfigureAwait(false);
                            final |= (done.Status & TdsDoneStatus.More) == 0;
                            if ((done.Status & TdsDoneStatus.Error) != 0)
                            {
                                drainingError = true;
                            }

                            var hadCurrentResult = _hasCurrentResult;
                            var hasCountResult = (done.Status & TdsDoneStatus.Count) != 0;
                            if (_results is not null &&
                                hasCountResult &&
                                done.CurrentCommand != TdsSelectCommand)
                            {
                                _results.AddRecordsAffected(done.RowCount);
                            }

                            var isTerminal = (done.Status & TdsDoneStatus.More) == 0;
                            var hasSyntheticResult = !hadCurrentResult &&
                                (hasCountResult || (_resultCount == 0 && isTerminal));
                            if (hadCurrentResult)
                            {
                                _resultCount++;
                                _hasCurrentResult = false;
                            }
                            else if (hasSyntheticResult)
                            {
                                _resultCount++;
                            }

                            _tdsColumns = Array.Empty<TdsColumn>();
                            var suppressingResults = drainingError || attention.IsCancellationRequested;
                            var publishSyntheticResult = _results is not null &&
                                !suppressingResults &&
                                hasSyntheticResult;
                            if (publishSyntheticResult)
                            {
                                _shape = null;
                                _columns = [];
                                _ordinals = null;
                                ResultStarted();
                            }

                            if ((done.Status & TdsDoneStatus.Attention) != 0)
                            {
                                attention.Acknowledge();
                                await attention.GetSendTask().ConfigureAwait(false);
                                throw new OperationCanceledException(attention.CancellationToken);
                            }

                            if (_results is not null && !suppressingResults && (hadCurrentResult || publishSyntheticResult))
                            {
                                attention.SetConsumerParked(true);
                                try
                                {
                                    if (_connection.Scheduler.IsStopped || _connection.IsDisposed)
                                    {
                                        throw new OperationCanceledException(shutdownToken);
                                    }

                                    await ResultCompletedAsync().ConfigureAwait(false);
                                }
                                finally
                                {
                                    attention.SetConsumerParked(false);
                                }

                                if (_connection.Scheduler.IsStopped || _connection.IsDisposed)
                                {
                                    throw new OperationCanceledException(shutdownToken);
                                }
                            }

                            break;
                        case TdsTokenType.ReturnValue:
                            if (_preparesHandle)
                            {
                                var returnValue =
                                  await tokens.ReadReturnValueAsync().ConfigureAwait(false);
                                _statement!.CaptureReturnValue(returnValue);
                            }
                            else
                            {
                                await tokens.SkipReturnValueAsync().ConfigureAwait(false);
                            }

                            break;
                        case TdsTokenType.Error:
                            (errors ??= []).Add(await tokens.ReadMessageAsync().ConfigureAwait(false));
                            break;
                        default:
                            await MsSqlConnection.ProcessAncillaryTokenAsync(
                              token,
                              tokens,
                              _connection,
                              errors ??= []).ConfigureAwait(false);
                            break;
                    }
                }

                if (attention.IsCancellationRequested ||
                    !final ||
                    !attention.TryCompleteCommand())
                {
                    continue;
                }

                if (errors is { Count: > 0 })
                {
                    throw MsSqlConnection.CreateException(errors);
                }

                if (_preparesHandle)
                {
                    _statement!.EnsureHandleInitialized();
                }

                Complete(error: null);
                return true;
            }
        }
        catch (Exception exception)
        {
            if (!_connection.Reader.EndOfMessage ||
                attention.IsCancellationRequested &&
                !attention.IsAcknowledged)
            {
                _connection.MarkBroken();
            }

            Complete(exception);
            throw;
        }
        finally
        {
            shutdownRegistration.Dispose();
            lock (_gate)
            {
                _attention = null;
            }

            _connection.EndAttention(attention);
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
        MsSqlConnection.AttentionState? attention;
        CancellationToken cancellationToken;
        lock (_gate)
        {
            if (_completed || _canceled)
            {
                return;
            }

            _canceled = true;
            _stopped = true;
            _cancellationToken = _readCancellationToken.IsCancellationRequested
              ? _readCancellationToken
              : _operationCancellationToken;
            cancellationToken = _cancellationToken;
            advance = !_hasCurrent || !_currentDelivered;
            attention = _attention;
            if (attention is null)
            {
                _cancelBeforeAttention = true;
            }
        }

        attention?.Cancel(cancellationToken);
        if (advance) _advance.Set();
        _results?.Advance.Set();
    }

    private void AbortForShutdown()
    {
        lock (_gate)
        {
            if (_completed)
            {
                return;
            }

            _stopped = true;
        }

        _advance.Set();
        _results?.Advance.Set();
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

    // TDS DONE CurCmd value for SELECT statements (TdsEnums.SELECT in SqlClient).
    private const ushort TdsSelectCommand = 0xC1;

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
