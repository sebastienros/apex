using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient;

public sealed partial class MySqlConnection
{
    private static readonly Task<bool> s_notKilled = Task.FromResult(false);

    private static readonly Func<TextQueryState, CancellationToken, ValueTask> s_sendTextQuery =
        static (state, token) =>
        {
            token.ThrowIfCancellationRequested();
            state.Connection._writer.WriteTextCommand(MySqlCommand.Query, state.Sql);
            return ValueTask.CompletedTask;
        };
    private static readonly Func<TextQueryState, CancellationToken, ValueTask<SqlRowSet>> s_receiveTextQueryRows =
        static (state, _) => state.Connection.ReceiveQueryRowsFastOrCancelableAsync(binary: false, state.CancellationToken);
    private static readonly Func<TextQueryState, CancellationToken, ValueTask<SqlCommandResult>> s_receiveTextCommandResult =
        static (state, _) => state.Connection.ReceiveCommandResultFastOrCancelableAsync(binary: false, state.CancellationToken);

    private static readonly Func<ParamQueryState, CancellationToken, ValueTask> s_noopParamSend =
        static (_, _) => ValueTask.CompletedTask;
    private static readonly Func<ParamQueryState, CancellationToken, ValueTask<SqlRowSet>> s_receiveParamQueryRows =
        static (state, _) => state.Connection.PrepareAndExecuteRowsAsync(state.Sql, state.Parameters, state.CancellationToken);
    private static readonly Func<ParamQueryState, CancellationToken, ValueTask<SqlCommandResult>> s_receiveParamCommandResult =
        static (state, _) => state.Connection.PrepareAndExecuteNonQueryAsync(state.Sql, state.Parameters, state.CancellationToken);

    private static readonly Func<PreparedQueryState, CancellationToken, ValueTask> s_sendPrepared =
        static (state, token) =>
        {
            token.ThrowIfCancellationRequested();
            state.Connection.WriteExecute(state.Statement, state.Parameters, MySqlCursorType.NoCursor);
            return ValueTask.CompletedTask;
        };
    private static readonly Func<PreparedQueryState, CancellationToken, ValueTask<SqlRowSet>> s_receivePreparedRows =
        static (state, _) => state.Connection.ReceiveQueryRowsFastOrCancelableAsync(binary: true, state.CancellationToken);
    private static readonly Func<PreparedQueryState, CancellationToken, ValueTask<SqlCommandResult>> s_receivePreparedCommandResult =
        static (state, _) => state.Connection.ReceiveCommandResultFastOrCancelableAsync(binary: true, state.CancellationToken);

    private static readonly Func<(MySqlConnection Connection, bool Binary), ValueTask<SqlRowSet>> s_readRowsCallback =
        static state => state.Connection.ReadResultsAsync(state.Binary, CancellationToken.None);
    private static readonly Func<(MySqlConnection Connection, bool Binary), ValueTask<SqlCommandResult>> s_readCommandResultCallback =
        static state => state.Connection.ReadNonQueryResultsAsync(state.Binary, CancellationToken.None);
    private static readonly Func<DirectStatementState, ValueTask<SqlRowSet>> s_directStatementRowsCallback =
        static state => state.Connection.ExecuteStatementDirectRowsCoreAsync(state.Statement, state.Parameters);
    private static readonly Func<DirectStatementState, ValueTask<SqlCommandResult>> s_directStatementNonQueryCallback =
        static state => state.Connection.ExecuteStatementDirectNonQueryCoreAsync(state.Statement, state.Parameters);

    private static readonly Func<(MySqlConnection Connection, string Sql), CancellationToken, ValueTask> s_sendTxControl =
        static (state, token) =>
        {
            token.ThrowIfCancellationRequested();
            state.Connection._writer.WriteTextCommand(MySqlCommand.Query, state.Sql);
            return state.Connection._writer.FlushAsync(CancellationToken.None);
        };
    private static readonly Func<(MySqlConnection Connection, string Sql), CancellationToken, ValueTask<bool>> s_receiveTxControl =
        static (state, _) => state.Connection.ReceiveTransactionControlAsync();

    private static readonly Func<(MySqlConnection Connection, string Sql), CancellationToken, ValueTask> s_sendPrepare =
        static (state, token) =>
        {
            token.ThrowIfCancellationRequested();
            state.Connection._writer.WriteTextCommand(MySqlCommand.StatementPrepare, state.Sql);
            return state.Connection._writer.FlushAsync(CancellationToken.None);
        };
    private static readonly Func<(MySqlConnection Connection, string Sql), CancellationToken, ValueTask<MySqlStatement>> s_receivePrepare =
        static (state, _) => state.Connection.ReadPrepareResponseAsync(state.Sql, CancellationToken.None);

    private static readonly Func<(MySqlConnection Connection, uint StatementId), CancellationToken, ValueTask> s_sendCloseStmt =
        static (state, token) =>
        {
            token.ThrowIfCancellationRequested();
            state.Connection._writer.WriteStatementClose(state.StatementId);
            return state.Connection._writer.FlushAsync(CancellationToken.None);
        };
    private static readonly Func<(MySqlConnection Connection, uint StatementId), CancellationToken, ValueTask<bool>> s_receiveCloseStmt =
        static (_, _) => ValueTask.FromResult(true);

    private readonly record struct TextQueryState(
        MySqlConnection Connection,
        string Sql,
        CancellationToken CancellationToken);

    private readonly record struct ParamQueryState(
        MySqlConnection Connection,
        string Sql,
        SqlParameters Parameters,
        CancellationToken CancellationToken);

    private readonly record struct PreparedQueryState(
        MySqlConnection Connection,
        MySqlStatement Statement,
        SqlParameters Parameters,
        CancellationToken CancellationToken);

    private readonly record struct DirectStatementState(
        MySqlConnection Connection,
        MySqlStatement Statement,
        SqlParameters Parameters);

    private readonly record struct PreparedCollectState<TState>(
        MySqlConnection Connection,
        MySqlStatement Statement,
        TState State,
        Action<TState, SqlRow> Collector,
        SqlParameters Parameters,
        CancellationToken CancellationToken);

    // The KILL QUERY started for the command in ReceiveWithCancellationAsync. That method runs
    // only under the scheduler barrier, so one connection has at most one such command at a
    // time and the state can live on the connection instead of in a per-command object.
    private readonly Lock _commandKillGate = new();
    private Task<bool>? _commandKill;

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ExecuteQueryRowsCoreAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? MySqlOperationName.Get(sql) : string.Empty;
        var activity = diagnosticsEnabled
          ? SqlClientDiagnostics.StartQuery(
            "mysql",
            _options.Database,
            _options.Host,
            _options.Port,
            operation)
          : null;
        var started = diagnosticsEnabled ? Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            if (parameters.Count == 0)
            {
                return await _scheduler.ExecuteAsync(
                  new TextQueryState(this, sql, cancellationToken),
                  s_sendTextQuery,
                  s_receiveTextQueryRows,
                  barrier: cancellationToken.CanBeCanceled || _options.AllowLoadLocalInfile,
                  cancellationToken,
                  flushBatch: true).ConfigureAwait(false);
            }

            return await _scheduler.ExecuteAsync(
              new ParamQueryState(this, sql, parameters, cancellationToken),
              s_noopParamSend,
              s_receiveParamQueryRows,
              barrier: true,
              cancellationToken).ConfigureAwait(false);
        }
        catch (LocalInfileFileException wrapper)
        {
            error = wrapper.InnerException!;
            SqlClientDiagnostics.SetError(activity, error.Message);
            ExceptionDispatchInfo.Capture(error).Throw();
            throw;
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
                  Stopwatch.GetElapsedTime(started),
                  "mysql",
                  operation,
                  error);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    internal async ValueTask<SqlCommandResult> ExecuteNonQueryCoreAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? MySqlOperationName.Get(sql) : string.Empty;
        var activity = diagnosticsEnabled
          ? SqlClientDiagnostics.StartQuery(
            "mysql",
            _options.Database,
            _options.Host,
            _options.Port,
            operation)
          : null;
        var started = diagnosticsEnabled ? Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            if (parameters.Count == 0)
            {
                return await _scheduler.ExecuteAsync(
                  new TextQueryState(this, sql, cancellationToken),
                  s_sendTextQuery,
                  s_receiveTextCommandResult,
                  barrier: cancellationToken.CanBeCanceled || _options.AllowLoadLocalInfile,
                  cancellationToken,
                  flushBatch: true).ConfigureAwait(false);
            }

            return await _scheduler.ExecuteAsync(
              new ParamQueryState(this, sql, parameters, cancellationToken),
              s_noopParamSend,
              s_receiveParamCommandResult,
              barrier: true,
              cancellationToken).ConfigureAwait(false);
        }
        catch (LocalInfileFileException wrapper)
        {
            error = wrapper.InnerException!;
            SqlClientDiagnostics.SetError(activity, error.Message);
            ExceptionDispatchInfo.Capture(error).Throw();
            throw;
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
                  Stopwatch.GetElapsedTime(started),
                  "mysql",
                  operation,
                  error);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> PrepareAndExecuteRowsAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var statement = await GetOrPrepareAsync(sql).ConfigureAwait(false);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return await ExecuteStatementDirectRowsAsync(statement, parameters, cancellationToken)
                  .ConfigureAwait(false);
            }
            catch (MySqlException exception) when (
              statement.IsCached &&
              !cancellationToken.IsCancellationRequested &&
              exception.ErrorNumber is 1243 or 1615)
            {
                RemoveCachedStatement(sql, statement);
                if (IsUsable)
                {
                    WriteStatementClose(statement);
                    await FlushWriterAsync().ConfigureAwait(false);
                }

                statement = await GetOrPrepareAsync(sql).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                return await ExecuteStatementDirectRowsAsync(statement, parameters, cancellationToken)
                  .ConfigureAwait(false);
            }
        }
        catch (Exception exception) when (IsFatalError(exception))
        {
            Invalidate(exception);
            throw;
        }
        finally
        {
            if (!statement.IsCached && IsUsable)
            {
                WriteStatementClose(statement);
                await FlushWriterAsync().ConfigureAwait(false);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> PrepareAndExecuteNonQueryAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var statement = await GetOrPrepareAsync(sql).ConfigureAwait(false);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return await ExecuteStatementDirectNonQueryAsync(statement, parameters, cancellationToken)
                  .ConfigureAwait(false);
            }
            catch (MySqlException exception) when (
              statement.IsCached &&
              !cancellationToken.IsCancellationRequested &&
              exception.ErrorNumber is 1243 or 1615)
            {
                RemoveCachedStatement(sql, statement);
                if (IsUsable)
                {
                    WriteStatementClose(statement);
                    await FlushWriterAsync().ConfigureAwait(false);
                }

                statement = await GetOrPrepareAsync(sql).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                return await ExecuteStatementDirectNonQueryAsync(statement, parameters, cancellationToken)
                  .ConfigureAwait(false);
            }
        }
        catch (Exception exception) when (IsFatalError(exception))
        {
            Invalidate(exception);
            throw;
        }
        finally
        {
            if (!statement.IsCached && IsUsable)
            {
                WriteStatementClose(statement);
                await FlushWriterAsync().ConfigureAwait(false);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<SqlRowSet> ExecuteStatementDirectRowsAsync(
        MySqlStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
      cancellationToken.CanBeCanceled
        ? ReceiveCancellableAsync(
            new DirectStatementState(this, statement, parameters),
            s_directStatementRowsCallback,
            cancellationToken)
        : ExecuteStatementDirectRowsCoreAsync(statement, parameters);

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ExecuteStatementDirectRowsCoreAsync(
        MySqlStatement statement,
        SqlParameters parameters)
    {
        WriteExecute(statement, parameters, MySqlCursorType.NoCursor);
        await _writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
        return await ReadResultsAsync(binary: true, CancellationToken.None).ConfigureAwait(false);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<SqlCommandResult> ExecuteStatementDirectNonQueryAsync(
        MySqlStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
      cancellationToken.CanBeCanceled
        ? ReceiveCancellableAsync(
            new DirectStatementState(this, statement, parameters),
            s_directStatementNonQueryCallback,
            cancellationToken)
        : ExecuteStatementDirectNonQueryCoreAsync(statement, parameters);

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> ExecuteStatementDirectNonQueryCoreAsync(
        MySqlStatement statement,
        SqlParameters parameters)
    {
        WriteExecute(statement, parameters, MySqlCursorType.NoCursor);
        await _writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
        return await ReadNonQueryResultsAsync(binary: true, CancellationToken.None).ConfigureAwait(false);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    internal async ValueTask<SqlRowSet> ExecutePreparedAsync(
        MySqlStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? statement.Operation : string.Empty;
        var activity = diagnosticsEnabled
            ? SqlClientDiagnostics.StartQuery(
                "mysql",
                _options.Database,
                _options.Host,
                _options.Port,
                operation)
            : null;
        var started = diagnosticsEnabled ? Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            return await _scheduler.ExecuteAsync(
                new PreparedQueryState(this, statement, parameters, cancellationToken),
                s_sendPrepared,
                s_receivePreparedRows,
                barrier: cancellationToken.CanBeCanceled || _options.AllowLoadLocalInfile,
                cancellationToken,
                flushBatch: true).ConfigureAwait(false);
        }
        catch (LocalInfileFileException wrapper)
        {
            error = wrapper.InnerException!;
            SqlClientDiagnostics.SetError(activity, error.Message);
            ExceptionDispatchInfo.Capture(error).Throw();
            throw;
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
                    Stopwatch.GetElapsedTime(started),
                    "mysql",
                    operation,
                    error);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    internal async ValueTask<SqlCommandResult> ExecutePreparedNonQueryAsync(
        MySqlStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? statement.Operation : string.Empty;
        var activity = diagnosticsEnabled
            ? SqlClientDiagnostics.StartQuery(
                "mysql",
                _options.Database,
                _options.Host,
                _options.Port,
                operation)
            : null;
        var started = diagnosticsEnabled ? Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            return await _scheduler.ExecuteAsync(
                new PreparedQueryState(this, statement, parameters, cancellationToken),
                s_sendPrepared,
                s_receivePreparedCommandResult,
                barrier: cancellationToken.CanBeCanceled || _options.AllowLoadLocalInfile,
                cancellationToken,
                flushBatch: true).ConfigureAwait(false);
        }
        catch (LocalInfileFileException wrapper)
        {
            error = wrapper.InnerException!;
            SqlClientDiagnostics.SetError(activity, error.Message);
            ExceptionDispatchInfo.Capture(error).Throw();
            throw;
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
                    Stopwatch.GetElapsedTime(started),
                    "mysql",
                    operation,
                    error);
            }
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    internal async ValueTask<TState> ExecutePreparedCollectAsync<TState>(
        MySqlStatement statement,
        TState state,
        Action<TState, SqlRow> collector,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        var diagnosticsEnabled = SqlClientDiagnostics.IsEnabled;
        var operation = diagnosticsEnabled ? statement.Operation : string.Empty;
        var activity = diagnosticsEnabled
            ? SqlClientDiagnostics.StartQuery(
                "mysql",
                _options.Database,
                _options.Host,
                _options.Port,
                operation)
            : null;
        var started = diagnosticsEnabled ? Stopwatch.GetTimestamp() : 0;
        Exception? error = null;
        try
        {
            return await _scheduler.ExecuteAsync(
                new PreparedCollectState<TState>(this, statement, state, collector, parameters, cancellationToken),
                static (s, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    s.Connection.WriteExecute(s.Statement, s.Parameters, MySqlCursorType.NoCursor);
                    return ValueTask.CompletedTask;
                },
                static (s, _) => s.CancellationToken.CanBeCanceled
                    ? s.Connection.ReceiveCancellableAsync(
                        s,
                        static receive => receive.Connection.ReadCollectedResultsAsync(
                            receive.State,
                            receive.Collector,
                            CancellationToken.None),
                        s.CancellationToken)
                    : s.Connection.ReadCollectedResultsAsync(
                        s.State,
                        s.Collector,
                        CancellationToken.None),
                barrier: cancellationToken.CanBeCanceled || _options.AllowLoadLocalInfile,
                cancellationToken,
                flushBatch: true).ConfigureAwait(false);
        }
        catch (LocalInfileFileException wrapper)
        {
            error = wrapper.InnerException!;
            SqlClientDiagnostics.SetError(activity, error.Message);
            ExceptionDispatchInfo.Capture(error).Throw();
            throw;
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
                    Stopwatch.GetElapsedTime(started),
                    "mysql",
                    operation,
                    error);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<SqlRowSet> ReceiveQueryRowsFastOrCancelableAsync(
        bool binary,
        CancellationToken cancellationToken) =>
      cancellationToken.CanBeCanceled
        ? ReceiveCancellableAsync((Connection: this, Binary: binary), s_readRowsCallback, cancellationToken)
        : ReadResultsAsync(binary, CancellationToken.None);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<SqlCommandResult> ReceiveCommandResultFastOrCancelableAsync(
        bool binary,
        CancellationToken cancellationToken) =>
      cancellationToken.CanBeCanceled
        ? ReceiveCancellableAsync((Connection: this, Binary: binary), s_readCommandResultCallback, cancellationToken)
        : ReadNonQueryResultsAsync(binary, CancellationToken.None);

    internal async ValueTask ExecuteTransactionControlAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        try
        {
            _ = await _scheduler.ExecuteAsync(
              (Connection: this, Sql: sql),
              s_sendTxControl,
              s_receiveTxControl,
              barrier: true,
              cancellationToken).ConfigureAwait(false);
        }
        catch (LocalInfileFileException wrapper)
        {
            ExceptionDispatchInfo.Capture(wrapper.InnerException!).Throw();
            throw;
        }
    }

    private async ValueTask<bool> ReceiveTransactionControlAsync()
    {
        _ = await ReadNonQueryResultsAsync(binary: false, CancellationToken.None).ConfigureAwait(false);
        return true;
    }

    internal ValueTask<MySqlStatement> PrepareCoreAsync(
        string sql,
        CancellationToken cancellationToken) =>
      _scheduler.ExecuteAsync(
        (Connection: this, Sql: sql),
        s_sendPrepare,
        s_receivePrepare,
        barrier: true,
        cancellationToken);

    internal async ValueTask CloseStatementAsync(MySqlStatement statement)
    {
        if (IsDisposed || statement.IsCached || !IsUsable)
        {
            return;
        }

        try
        {
            _ = await _scheduler.ExecuteAsync(
              (Connection: this, StatementId: statement.Id),
              s_sendCloseStmt,
              s_receiveCloseStmt,
              barrier: true).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsFatalError(exception) ||
                                          exception is ObjectDisposedException)
        {
        }
    }

    internal async ValueTask<ISqlCursor> OpenCursorAsync(
        MySqlStatement statement,
        SqlParameters parameters,
        int fetchSize,
        bool ownsStatement,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return await MySqlCursor.CreateAsync(
          CreatePreparedReader(statement, parameters, ownsStatement, cancellationToken),
          fetchSize,
          cancellationToken).ConfigureAwait(false);
    }

    private IAsyncEnumerable<SqlRow> StreamPreparedRowsAsync(
        string sql,
        SqlParameters parameters,
        int fetchSize,
        CancellationToken cancellationToken) =>
      StreamRowsAsync(CreatePreparedReader(sql, parameters, cancellationToken), fetchSize, cancellationToken);

    internal IAsyncEnumerable<SqlRow> StreamPreparedRowsAsync(
        MySqlStatement statement,
        SqlParameters parameters,
        bool ownsStatement,
        int fetchSize,
        CancellationToken cancellationToken) =>
      StreamRowsAsync(
        CreatePreparedReader(statement, parameters, ownsStatement, cancellationToken),
        fetchSize,
        cancellationToken);

    internal ValueTask<ISqlRowReader> ExecutePreparedReaderAsync(
        MySqlStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return ValueTask.FromResult<ISqlRowReader>(CreatePreparedReader(
          statement,
          parameters,
          ownsStatement: false,
          cancellationToken));
    }

    internal ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(sql);
        return parameters.Count == 0
          ? ValueTask.FromResult<ISqlRowReader>(
            CreateTextReader(sql, cancellationToken, preserveResultBoundaries: true))
          : ExecutePreparedReaderCoreAsync(
            sql,
            parameters,
            cancellationToken,
            preserveResultBoundaries: true);
    }

    ValueTask<ISqlRowReader> ISqlResultReaderConnection.ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(sql, parameters, cancellationToken);

    internal ValueTask<ISqlRowReader> ExecuteResultPreparedReaderAsync(
        MySqlStatement statement,
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);
        return ValueTask.FromResult<ISqlRowReader>(CreatePreparedReader(
          statement,
          parameters,
          ownsStatement: false,
          cancellationToken,
          preserveResultBoundaries: true));
    }

    private ValueTask<ISqlRowReader> ExecutePreparedReaderCoreAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        bool preserveResultBoundaries = false) =>
      ValueTask.FromResult<ISqlRowReader>(CreatePreparedReader(
        sql,
        parameters,
        cancellationToken,
        preserveResultBoundaries));

    private MySqlRowReader CreatePreparedReader(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        bool preserveResultBoundaries = false) =>
      preserveResultBoundaries
        ? new MySqlResultReader(this, textSql: null, binary: true, cancellationToken, preparedSql: sql, preparedParameters: parameters)
        : new MySqlRowReader(this, textSql: null, binary: true, cancellationToken, preparedSql: sql, preparedParameters: parameters);

    private MySqlRowReader CreatePreparedReader(
        MySqlStatement statement,
        SqlParameters parameters,
        bool ownsStatement,
        CancellationToken cancellationToken,
        bool preserveResultBoundaries = false) =>
      preserveResultBoundaries
        ? new MySqlResultReader(this, textSql: null, binary: true, cancellationToken, statement, ownsStatement, preparedParameters: parameters)
        : new MySqlRowReader(this, textSql: null, binary: true, cancellationToken, statement, ownsStatement, preparedParameters: parameters);

    private MySqlRowReader CreateTextReader(
        string sql,
        CancellationToken cancellationToken,
        bool preserveResultBoundaries = false) =>
      preserveResultBoundaries
        ? new MySqlResultReader(this, textSql: sql, binary: false, cancellationToken)
        : new MySqlRowReader(this, textSql: sql, binary: false, cancellationToken);

    private IAsyncEnumerable<SqlRow> StreamTextRowsAsync(
        string sql,
        int fetchSize,
        CancellationToken cancellationToken) =>
      StreamRowsAsync(CreateTextReader(sql, cancellationToken), fetchSize, cancellationToken);

    private static async IAsyncEnumerable<SqlRow> StreamRowsAsync(
        MySqlRowReader reader,
        int fetchSize,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await using var _ = reader.ConfigureAwait(false);
        var pageCapacity = Math.Min(fetchSize, 256);
        var hasCurrent = await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        while (hasCurrent)
        {
            var decoder = reader.Decoder;
            var result = reader.ResultSequence;
            SqlRowPageBuilder page = new(
              decoder,
              rowCapacity: pageCapacity,
              byteCapacity: Math.Max(256, pageCapacity * 16));
            while (hasCurrent &&
                   page.Count < pageCapacity &&
                   result == reader.ResultSequence)
            {
                reader.CopyCurrentTo(page);
                hasCurrent = await reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }

            var batch = page.BuildBatch(decoder.Context);
            for (var i = 0; i < batch.Count; i++)
            {
                yield return batch.CreateRow(i);
            }
        }
    }

    private async ValueTask<MySqlStatement> GetOrPrepareAsync(string sql)
    {
        if (_statementCache is null || sql.Length > _options.PreparedStatementCacheSqlLengthLimit)
        {
            return await PrepareRawAsync(sql).ConfigureAwait(false);
        }

        MySqlStatement? existing;
        lock (_statementCacheGate)
        {
            _statementCache.TryGet(sql, out existing);
        }

        if (existing is not null)
        {
            return existing;
        }

        var prepared = await PrepareRawAsync(sql).ConfigureAwait(false);
        prepared.IsCached = true;
        MySqlStatement? evicted;
        lock (_statementCacheGate)
        {
            _statementCache.Add(sql, prepared, out evicted);
        }

        if (evicted is not null)
        {
            evicted.IsCached = false;
            WriteStatementClose(evicted);
            await FlushWriterAsync().ConfigureAwait(false);
        }

        return prepared;
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<MySqlStatement> PrepareRawAsync(string sql)
    {
        _writer.WriteTextCommand(MySqlCommand.StatementPrepare, sql);
        await _writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
        return await ReadPrepareResponseAsync(sql, CancellationToken.None).ConfigureAwait(false);
    }

    private ValueTask FlushWriterAsync() =>
      _writer.FlushAsync(CancellationToken.None);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void WriteStatementClose(MySqlStatement statement) =>
      _writer.WriteStatementClose(statement.Id);

    internal void WriteExecute(
        MySqlStatement statement,
        SqlParameters parameters,
        MySqlCursorType cursorType)
    {
        _payload.Reset();
        MySqlParameterEncoder.WriteExecute(
          _payload,
          statement.Id,
          cursorType,
          parameters,
          statement.ParameterCount);
        _writer.WritePacket(0, _payload.WrittenSpan);
    }

    private void ClearStatementCache()
    {
        if (_statementCache is null)
        {
            return;
        }

        lock (_statementCacheGate)
        {
            foreach (var statement in _statementCache.DrainValues())
            {
                statement.IsCached = false;
            }
        }
    }

    private void RemoveCachedStatement(string sql, MySqlStatement statement)
    {
        if (_statementCache is null)
        {
            return;
        }

        lock (_statementCacheGate)
        {
            if (_statementCache.TryGet(sql, out var cached) &&
                ReferenceEquals(cached, statement))
            {
                _statementCache.Remove(sql, out _);
                statement.IsCached = false;
            }
        }
    }

    private async ValueTask<T> ReceiveCancellableAsync<TState, T>(
        TState state,
        Func<TState, ValueTask<T>> receiveAsync,
        CancellationToken cancellationToken)
    {
        Debug.Assert(_commandKill is null, "A previous command's KILL QUERY was not collected.");
        var registration = cancellationToken.Register(
          static connection => ((MySqlConnection)connection!).RequestCommandKill(),
          this);
        T result = default!;
        Exception? failure = null;
        try
        {
            result = await receiveAsync(state).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            failure = exception;
        }

        await registration.DisposeAsync().ConfigureAwait(false);
        Task<bool>? kill;
        lock (_commandKillGate)
        {
            kill = _commandKill;
            _commandKill = null;
        }

        if (failure is not null && IsFatalConnectionError(failure))
        {
            Invalidate(failure);
        }

        await FinishKillAsync(kill, failure).ConfigureAwait(false);
        if (cancellationToken.IsCancellationRequested && IsCancellationOutcome(failure))
        {
            throw new OperationCanceledException(cancellationToken);
        }

        if (failure is not null)
        {
            ExceptionDispatchInfo.Throw(failure);
        }

        return result;
    }

    private async ValueTask FinishKillAsync(Task<bool>? kill, Exception? failure)
    {
        if (kill is not null && await kill.ConfigureAwait(false))
        {
            await AbsorbPendingKillAsync(failure).ConfigureAwait(false);
        }
    }

    private static bool IsCancellationOutcome(Exception? failure) =>
      failure is null or OperationCanceledException or MySqlException { IsInterrupted: true } ||
      IsFatalConnectionError(failure);

    private async ValueTask AbsorbPendingKillAsync(Exception? outcome)
    {
        if (outcome is MySqlException { ErrorNumber: 1317 } ||
            (outcome is not null && IsFatalConnectionError(outcome)) ||
            !IsUsable)
        {
            return;
        }

        var commandInfo = _lastCommandInfo;
        var columns = _lastColumns;
        try
        {
            _writer.WriteTextCommand(MySqlCommand.Query, "DO SLEEP(0)");
            await _writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
            _ = await ReadNonQueryResultsAsync(binary: false, CancellationToken.None).ConfigureAwait(false);
        }
        catch (MySqlException exception) when (exception.ErrorNumber == 1317)
        {
        }
        catch (LocalInfileFileException wrapper)
        {
            Invalidate(wrapper.InnerException!);
        }
        catch (Exception exception)
        {
            Invalidate(exception);
        }
        finally
        {
            _lastCommandInfo = commandInfo;
            _lastColumns = columns;
        }
    }

    private Task<bool> CancelRunningCommandAsync() =>
      _options.QueryCancellation switch
      {
          MySqlQueryCancellation.Disabled => s_notKilled,
          MySqlQueryCancellation.CloseConnection => InvalidateForCancellation(),
          _ => KillRunningQueryAsync(),
      };

    private Task<bool> InvalidateForCancellation()
    {
        Invalidate(new MySqlConnectionAbortedException(
          "The MySQL connection was closed to cancel a running command."));
        return s_notKilled;
    }

    private async Task<bool> KillRunningQueryAsync()
    {
        var connectionId = _connectionId;
        if (connectionId == 0)
        {
            return await InvalidateForCancellation().ConfigureAwait(false);
        }

        try
        {
            var adminOptions = _options with
            {
                CachePreparedStatements = false,
                PipeliningLimit = 1,
                QueryCancellation = MySqlQueryCancellation.Disabled,
                SessionVariables = new Dictionary<string, string>(StringComparer.Ordinal),
            };
            var admin =
              await ConnectAsync(adminOptions, CancellationToken.None).ConfigureAwait(false);
            await using var _ = admin.ConfigureAwait(false);
            await admin.ExecuteAsync(
              $"KILL QUERY {connectionId.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
              CancellationToken.None).ConfigureAwait(false);
            return true;
        }
        catch (Exception)
        {
            return await InvalidateForCancellation().ConfigureAwait(false);
        }
    }

    private void RequestCommandKill()
    {
        lock (_commandKillGate)
        {
            _commandKill ??= CancelRunningCommandAsync();
        }
    }
}
