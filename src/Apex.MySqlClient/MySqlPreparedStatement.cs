using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient;

/// <summary>A statement prepared with COM_STMT_PREPARE and bound to one connection.</summary>
internal sealed class MySqlPreparedStatement : ISqlPreparedStatement, ISqlResultPreparedStatement
{
    private readonly MySqlConnection _connection;
    private readonly MySqlStatement _statement;
    private bool _disposed;

    internal MySqlPreparedStatement(MySqlConnection connection, MySqlStatement statement)
    {
        _connection = connection;
        _statement = statement;
    }

    public string Sql => _statement.Sql;

    public ValueTask<SqlRowSet> QueryAsync(
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _connection.ExecutePreparedAsync(_statement, parameters, cancellationToken);
    }

    public ValueTask<TState> CollectAsync<TState>(
        TState state,
        Action<TState, SqlRow> collector,
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(collector);
        return _connection.ExecutePreparedCollectAsync(
            _statement,
            state,
            collector,
            parameters,
            cancellationToken);
    }

    public ValueTask<SqlCommandResult> ExecuteAsync(
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _connection.ExecutePreparedNonQueryAsync(_statement, parameters, cancellationToken);
    }

    /// <summary>
    /// Runs every parameter set through the shared command scheduler, which preserves submission
    /// order. Whether the executions overlap on the wire is controlled by
    /// <see cref="MySqlConnectOptions.PipeliningLimit"/>.
    /// </summary>
    public async ValueTask<IReadOnlyList<SqlCommandResult>> ExecuteBatchAsync(
        IReadOnlyList<SqlParameters> batch,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(batch);
        if (batch.Count == 0)
        {
            return [];
        }

        Task<SqlCommandResult>[] pending = new Task<SqlCommandResult>[batch.Count];
        for (var i = 0; i < batch.Count; i++)
        {
            pending[i] = ExecuteAsync(batch[i], cancellationToken).AsTask();
        }

        try
        {
            return await Task.WhenAll(pending).ConfigureAwait(false);
        }
        catch
        {
            cancellationToken.ThrowIfCancellationRequested();
            List<SqlCommandResult> successful = new(batch.Count);
            for (var i = 0; i < pending.Length; i++)
            {
                var execution = pending[i];
                if (execution.Status == TaskStatus.RanToCompletion)
                {
                    successful.Add(execution.Result);
                    continue;
                }

                if (execution.IsCanceled)
                {
                    throw new OperationCanceledException(cancellationToken);
                }

                var failure = execution.Exception?.InnerExceptions.FirstOrDefault() ??
                  new SqlClientException("MySQL prepared batch execution failed.");
                throw new MySqlBatchException(i, successful, failure);
            }

            throw;
        }
    }

    public async ValueTask<ISqlCursor> OpenCursorAsync(
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);
        cancellationToken.ThrowIfCancellationRequested();
        return await _connection.OpenCursorAsync(
          _statement,
          parameters,
          fetchSize,
          ownsStatement: false,
          cancellationToken).ConfigureAwait(false);
    }

    public ValueTask<ISqlRowReader> ExecuteReaderAsync(
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _connection.ExecutePreparedReaderAsync(_statement, parameters, cancellationToken);
    }

    internal ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _connection.ExecuteResultPreparedReaderAsync(_statement, parameters, cancellationToken);
    }

    ValueTask<ISqlRowReader> ISqlResultPreparedStatement.ExecuteResultReaderAsync(
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(parameters, cancellationToken);

    /// <inheritdoc />
    /// <remarks>
    /// Rows are streamed from the wire under backpressure, so the fetch size is validated but
    /// does not change how much the server sends ahead.
    /// </remarks>
    public IAsyncEnumerable<SqlRow> StreamAsync(
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);
        return _connection.StreamPreparedRowsAsync(
            _statement,
            parameters,
            ownsStatement: false,
            fetchSize,
            cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await _connection.CloseStatementAsync(_statement).ConfigureAwait(false);
    }
}
