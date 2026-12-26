using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Threading.Tasks.Sources;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient;

public sealed partial class MySqlConnection
{
    private sealed class MySqlResultReader(
        MySqlConnection connection,
        string? textSql,
        bool binary,
        CancellationToken cancellationToken,
        MySqlStatement? statement = null,
        bool ownsStatement = false,
        string? preparedSql = null,
        SqlParameters preparedParameters = default) :
        MySqlRowReader(connection, textSql, binary, cancellationToken, statement, ownsStatement,
            preserveResultBoundaries: true, preparedSql, preparedParameters),
        ISqlResultBoundaryReader,
        ISqlRecordsAffectedReader
    {
        int ISqlRecordsAffectedReader.RecordsAffected => RecordsAffected;
    }

    /// <summary>
    /// Streams rows without buffering them. The current row points straight at the pooled wire
    /// buffer, so its values are only valid until the next read. A row that is already received is
    /// read by <see cref="ReadAsync"/> itself; otherwise the pump and the consumer meet through an
    /// auto reset event instead of a channel, which keeps the hand off allocation free.
    /// </summary>
    internal class MySqlRowReader : ISqlRowReader, IValueTaskSource<bool>
    {
        private static readonly Func<ReaderSendState, CancellationToken, ValueTask> s_sendAsync =
            static (state, token) => state.Reader.SendReaderCommandAsync(state.TextSql, token);
        private static readonly Func<ReaderSendState, CancellationToken, ValueTask<bool>> s_pumpAsync =
            static (state, _) => state.Reader.PumpAsync();

        private readonly MySqlConnection _connection;
        private readonly AsyncAutoResetEvent _advance = new();
        private readonly SqlResultReaderState? _results;
        private readonly object _gate = new();
        private readonly CancellationTokenRegistration _operationCancellation;
        private readonly CancellationToken _operationCancellationToken;
        private readonly bool _binary;
        private readonly string? _preparedSql;
        private readonly SqlParameters _preparedParameters;
        private readonly Task _operation;
        private Action? _cancelAction;
        private MySqlStatement? _statement;
        private MySqlStatement? _ownedStatement;
        private ManualResetValueTaskSourceCore<bool> _readCompletion;
        private CancellationTokenRegistration _readCancellation;
        private CancellationToken _readCancellationToken;
        private CancellationToken _cancellationToken;
        private MySqlPacket _current;
        private MySqlRowDecoder? _decoder;
        private int _resultSequence;
        private SqlColumn[] _columns = [];
        private Exception? _error;
        private Task<bool>? _cancelRequest;
        private bool _hasCurrent;
        private bool _currentDelivered;
        private bool _completed;
        private bool _stopped;
        private bool _canceled;
        private bool _sent;
        private bool _readPending;
        private bool _readSignaled;
        private bool _pumpFinished;
        private int _disposed;

        private readonly struct ReaderSendState(MySqlRowReader reader, string? textSql)
        {
            public readonly MySqlRowReader Reader = reader;
            public readonly string? TextSql = textSql;
        }

        internal MySqlRowReader(
            MySqlConnection connection,
            string? textSql,
            bool binary,
            CancellationToken cancellationToken,
            MySqlStatement? statement = null,
            bool ownsStatement = false,
            bool preserveResultBoundaries = false,
            string? preparedSql = null,
            SqlParameters preparedParameters = default)
        {
            Debug.Assert((textSql is null && statement is null) == (preparedSql is not null));
            _preparedSql = preparedSql;
            _preparedParameters = preparedParameters;
            _connection = connection;
            _results = preserveResultBoundaries ? new SqlResultReaderState() : null;
            _binary = binary;
            _statement = statement;
            _ownedStatement = ownsStatement ? statement : null;
            _operationCancellationToken = cancellationToken;
            _readCompletion.RunContinuationsAsynchronously = true;
            _operationCancellation = cancellationToken.CanBeCanceled
              ? cancellationToken.Register(CancelAction)
              : default;
            var scheduled = connection._scheduler.ExecuteAsync(
              new ReaderSendState(this, textSql),
              s_sendAsync,
              s_pumpAsync,
              barrier: true,
              cancellationToken);
            _operation = RunOperationAsync(scheduled);
        }

        private Action CancelAction => _cancelAction ??= Cancel;

        public IReadOnlyList<SqlColumn> Columns => _columns;

        public int FieldCount => _columns.Length;

        protected int RecordsAffected => _results?.RecordsAffected ?? -1;

        private ValueTask SendReaderCommandAsync(string? textSql, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (_preparedSql is not null)
            {
                // Prepared from SQL: resolved, written and flushed by the receive phase.
                return ValueTask.CompletedTask;
            }

            if (textSql is not null)
            {
                _connection._writer.WriteTextCommand(MySqlCommand.Query, textSql);
            }
            else
            {
                _connection.WriteExecute(_statement!, _preparedParameters, MySqlCursorType.NoCursor);
            }

            var flushTask = _connection._writer.FlushAsync(CancellationToken.None);
            if (!flushTask.IsCompletedSuccessfully)
            {
                return AwaitFlushAndMarkSentAsync(flushTask);
            }

            MarkSent();
            return ValueTask.CompletedTask;
        }

        private async ValueTask AwaitFlushAndMarkSentAsync(ValueTask flushTask)
        {
            await flushTask.ConfigureAwait(false);
            MarkSent();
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
            if (cancellationToken.CanBeCanceled)
            {
                lock (_gate)
                {
                    _readCancellationToken = cancellationToken;
                }
            }

            try
            {
                using var registration = cancellationToken.CanBeCanceled
                    ? cancellationToken.Register(CancelAction)
                    : default;
                var result = await wait.ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                return result;
            }
            finally
            {
                if (cancellationToken.CanBeCanceled)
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
        }

        internal MySqlRowDecoder Decoder =>
          _decoder ?? throw new InvalidOperationException("ReadAsync must return true first.");

        internal int ResultSequence => _resultSequence;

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
                _advance.Set(runContinuationInline: true);
            }

            return new ValueTask<bool>(this, version);
        }

        private bool TryReadBufferedRow()
        {
            if (_stopped ||
                _canceled ||
                _decoder is not { } decoder ||
                _results is { HasPendingTransition: true } ||
                !_connection._reader.TryPeek(out var packet, out var length))
            {
                return false;
            }

            var span = packet.Span;
            if (MySqlPackets.IsError(span) || MySqlPackets.IsEof(span, _connection.DeprecateEof))
            {
                return false;
            }

            try
            {
                decoder.ValidateRow(span);
            }
            catch (Exception)
            {
                // Nothing was consumed: the pump reads the same row again and reports the failure.
                return false;
            }

            _connection._reader.Consume(length);
            _current.Dispose();
            _current = packet;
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

        public ValueTaskSourceStatus GetStatus(short token) => _readCompletion.GetStatus(token);

        public void OnCompleted(
            Action<object?> continuation,
            object? state,
            short token,
            ValueTaskSourceOnCompletedFlags flags) =>
          _readCompletion.OnCompleted(continuation, state, token, flags);

        public bool IsNull(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.IsNull(_current.Memory, ordinal);
        }

        [SuppressMessage(
            "Usage",
            "CA2201:Do not raise reserved exception types",
            Justification = "Matches the IDataRecord.GetOrdinal contract.")]
        public int GetOrdinal(string name)
        {
            ArgumentException.ThrowIfNullOrEmpty(name);
            if (_decoder is { } decoder && decoder.Context.Ordinals.TryGetValue(name, out var ordinal))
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
              _decoder!,
              _current.Memory,
              ordinal,
              _columns[ordinal],
              copyReadOnlyMemory: true);
        }

        public TElement[]? GetArray<TElement>(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeArray<TElement>(
              _current.Memory,
              ordinal,
              _columns[ordinal]);
        }

        public bool GetBoolean(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeBoolean(_current.Memory, ordinal, _columns[ordinal]);
        }

        public short GetInt16(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeInt16(_current.Memory, ordinal, _columns[ordinal]);
        }

        public int GetInt32(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeInt32(_current.Memory, ordinal, _columns[ordinal]);
        }

        public long GetInt64(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeInt64(_current.Memory, ordinal, _columns[ordinal]);
        }

        public float GetFloat(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeFloat(_current.Memory, ordinal, _columns[ordinal]);
        }

        public double GetDouble(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeDouble(_current.Memory, ordinal, _columns[ordinal]);
        }

        public decimal GetDecimal(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeDecimal(_current.Memory, ordinal, _columns[ordinal]);
        }

        public string GetString(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeString(_current.Memory, ordinal, _columns[ordinal])!;
        }

        public Guid GetGuid(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeGuid(_current.Memory, ordinal, _columns[ordinal]);
        }

        public DateOnly GetDateOnly(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeDateOnly(_current.Memory, ordinal, _columns[ordinal]);
        }

        public TimeOnly GetTimeOnly(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeTimeOnly(_current.Memory, ordinal, _columns[ordinal]);
        }

        public DateTime GetDateTime(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeDateTime(_current.Memory, ordinal, _columns[ordinal]);
        }

        public DateTimeOffset GetDateTimeOffset(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeDateTimeOffset(_current.Memory, ordinal, _columns[ordinal]);
        }

        public byte[] GetBytes(int ordinal)
        {
            EnsureCurrent();
            return _decoder!.DecodeBytes(_current.Memory, ordinal, _columns[ordinal])!;
        }

        internal void CopyCurrentTo(SqlRowPageBuilder page)
        {
            EnsureCurrent();
            page.Add(_current.Span);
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
                _operationCancellation.Dispose();
                DisposeCurrent();
                if (_ownedStatement is not null)
                {
                    await _connection.CloseStatementAsync(_ownedStatement).ConfigureAwait(false);
                }
            }

            if (_error is not null and not OperationCanceledException)
            {
                ExceptionDispatchInfo.Capture(_error).Throw();
            }
        }

        private void MarkSent()
        {
            lock (_gate)
            {
                _sent = true;
                _cancelRequest ??= _canceled ? _connection.CancelRunningCommandAsync() : null;
            }
        }

        private async ValueTask<bool> SendPreparedAsync(string sql)
        {
            var statement = await _connection.GetOrPrepareAsync(sql).ConfigureAwait(false);
            _statement = statement;
            if (!statement.IsCached)
            {
                _ownedStatement = statement;
            }

            lock (_gate)
            {
                if (_canceled)
                {
                    return false;
                }
            }

            _connection.WriteExecute(statement, _preparedParameters, MySqlCursorType.NoCursor);
            await _connection._writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
            MarkSent();
            return true;
        }

        private async ValueTask<bool> PumpAsync()
        {
            Exception? failure = null;
            try
            {
                if (_preparedSql is not null && !await SendPreparedAsync(_preparedSql).ConfigureAwait(false))
                {
                    failure = new OperationCanceledException(_cancellationToken);
                }
                else
                {
                    await PumpResultsAsync().ConfigureAwait(false);
                }
            }
            catch (Exception exception)
            {
                failure = exception;
            }

            if (failure is MySqlException { ErrorNumber: 1243 or 1615 } &&
                _statement is { IsCached: true } statement)
            {
                _connection.RemoveCachedStatement(statement.Sql, statement);
                if (failure is MySqlException { ErrorNumber: 1615 } && _connection.IsUsable)
                {
                    _connection.WriteStatementClose(statement);
                    await _connection._writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }

            Task<bool>? cancelRequest;
            bool canceled;
            lock (_gate)
            {
                _pumpFinished = true;
                cancelRequest = _cancelRequest;
                canceled = _canceled;
            }

            if (failure is not null && IsFatalConnectionError(failure))
            {
                _connection.Invalidate(failure);
            }

            await _connection.FinishKillAsync(cancelRequest, failure).ConfigureAwait(false);
            if (canceled && IsCancellationOutcome(failure))
            {
                OperationCanceledException cancellation = new(_cancellationToken);
                Complete(cancellation);
                throw cancellation;
            }

            Complete(failure);
            if (failure is not null)
            {
                ExceptionDispatchInfo.Throw(failure);
            }

            return true;
        }

        private async ValueTask PumpResultsAsync()
        {
            while (true)
            {
                int columnCount;
                long affectedRows = -1;
                using (var header =
                  await _connection._reader.ReadAsync(CancellationToken.None).ConfigureAwait(false))
                {
                    var result = _connection.ReadResultHeader(header.Span);
                    if (result.IsLocalInfile)
                    {
                        var fileName = s_utf8.GetString(header.Span[1..]);
                        await _connection.HandleLocalInfileAsync(
                            fileName,
                            header.Sequence,
                            CancellationToken.None)
                          .ConfigureAwait(false);
                        affectedRows = _connection._lastCommandInfo.AffectedRows;
                    }

                    columnCount = result.IsCompletion ? 0 : result.ColumnCount;
                    if (result.IsCompletion)
                    {
                        affectedRows = result.AffectedRows;
                    }
                }

                if (columnCount > 0)
                {
                    await PumpResultSetAsync(columnCount).ConfigureAwait(false);
                }
                else if (_results is not null)
                {
                    _results.AddRecordsAffected(affectedRows);
                    _columns = [];
                    ResultStarted();
                    await ResultCompletedAsync().ConfigureAwait(false);
                }

                if ((_connection._status & MySqlServerStatus.MoreResultsExist) == 0)
                {
                    return;
                }
            }
        }

        private async ValueTask PumpResultSetAsync(int columnCount)
        {
            var decoder = await _connection.ReadColumnDefinitionsAsync(
              columnCount,
              _binary,
              CancellationToken.None).ConfigureAwait(false);
            _decoder = decoder;
            _resultSequence++;
            _columns = decoder.Columns;
            ResultStarted();
            while (true)
            {
                var packet = await _connection._reader.ReadAsync(CancellationToken.None)
                  .ConfigureAwait(false);
                var retained = false;
                try
                {
                    if (_connection.TryCompleteResultSet(packet.Span))
                    {
                        if (_results is not null)
                        {
                            await ResultCompletedAsync().ConfigureAwait(false);
                        }
                        return;
                    }

                    decoder.ValidateRow(packet.Span);
                    lock (_gate)
                    {
                        if (!_stopped && _results is not { SkipsRows: true })
                        {
                            _current = packet;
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
                }
                finally
                {
                    if (!retained)
                    {
                        packet.Dispose();
                    }
                }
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
                if (_completed || _canceled || _pumpFinished)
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
                    _cancelRequest ??= _connection.CancelRunningCommandAsync();
                }
            }

            if (advance) _advance.Set();
            _results?.Advance.Set();
        }

        private void Complete(Exception? error)
        {
            if (error is LocalInfileFileException localInfile)
            {
                error = localInfile.InnerException;
            }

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
            if (_disposed == 0 && _error is null && _hasCurrent && _currentDelivered && _decoder is not null)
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
                if (!_hasCurrent || _decoder is null)
                {
                    throw new InvalidOperationException("ReadAsync must return true first.");
                }
            }
        }

        private void ThrowIfError()
        {
            if (_error is not null)
            {
                ExceptionDispatchInfo.Capture(_error).Throw();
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
}
