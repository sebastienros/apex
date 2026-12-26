using System.Buffers;
using System.Runtime.CompilerServices;
using Apex.MsSqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MsSqlClient;

internal sealed class MsSqlPreparedStatement : ISqlPreparedStatement, ISqlResultPreparedStatement
{
    private readonly MsSqlConnection _connection;
    private readonly object _gate = new();
    private Task? _disposeTask;
    private int _handle;
    private string? _handleDefinitions;
    private int _handleParameterCount;
    private string? _preparingDefinitions;
    private int _preparingParameterCount;
    private bool _hasExecution;
    private bool _preparing;

    internal MsSqlPreparedStatement(MsSqlConnection connection, string sql)
    {
        _connection = connection;
        Sql = sql;
        Operation = MsSqlConnection.GetOperation(sql);
    }

    public string Sql { get; }

    internal string Operation { get; }

    public ValueTask<SqlRowSet> QueryAsync(
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            _hasExecution = true;
            return _connection.ExecutePreparedAsync(this, parameters, cancellationToken);
        }
    }

    public async ValueTask<TState> CollectAsync<TState>(
        TState state,
        Action<TState, SqlRow> collector,
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(collector);
        lock (_gate)
        {
            ThrowIfDisposed();
            _hasExecution = true;
        }

        var reader = await _connection.StartPreparedReaderAsync(
            this,
            parameters,
            preserveResultBoundaries: false,
            parameterNames: null,
            cancellationToken).ConfigureAwait(false);
        await using (reader.ConfigureAwait(false))
        {
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                if (reader.CurrentResultIndex == 0)
                {
                    collector(state, reader.CurrentRow);
                }
            }
        }

        return state;
    }

    public ValueTask<SqlCommandResult> ExecuteAsync(
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            _hasExecution = true;
            return _connection.ExecutePreparedNonQueryAsync(this, parameters, cancellationToken);
        }
    }

    public ValueTask<IReadOnlyList<SqlCommandResult>> ExecuteBatchAsync(
        IReadOnlyList<SqlParameters> batch,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(batch);
        if (batch.Count == 0)
        {
            return ValueTask.FromResult<IReadOnlyList<SqlCommandResult>>([]);
        }

        lock (_gate)
        {
            ThrowIfDisposed();
            _hasExecution = true;
        }

        return _connection.ExecutePreparedBatchAsync(this, batch, cancellationToken);
    }

    public async ValueTask<ISqlCursor> OpenCursorAsync(
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);
        var rows = await QueryAsync(parameters, cancellationToken).ConfigureAwait(false);
        return new MsSqlCursor(rows, fetchSize);
    }

    public ValueTask<ISqlRowReader> ExecuteReaderAsync(
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            _hasExecution = true;
        }

        return _connection.StartPreparedReaderAsInterfaceAsync(
            this,
            in parameters,
            preserveResultBoundaries: false,
            parameterNames: null,
            cancellationToken);
    }

    internal ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(parameters, parameterNames: null, cancellationToken);

    internal ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            _hasExecution = true;
        }

        return _connection.StartPreparedReaderAsInterfaceAsync(
            this,
            in parameters,
            preserveResultBoundaries: true,
            parameterNames,
            cancellationToken);
    }

    ValueTask<ISqlRowReader> ISqlResultPreparedStatement.ExecuteResultReaderAsync(
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(parameters, cancellationToken);

    ValueTask<ISqlRowReader> ISqlResultPreparedStatement.ExecuteResultReaderAsync(
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(parameters, parameterNames, cancellationToken);

    public IAsyncEnumerable<SqlRow> StreamAsync(
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);
        lock (_gate)
        {
            ThrowIfDisposed();
            _hasExecution = true;
        }

        return _connection.StreamRowsCoreAsync(
            _connection.StartPreparedReaderAsync(
                this,
                parameters,
                preserveResultBoundaries: false,
                parameterNames: null,
                cancellationToken),
            fetchSize,
            cancellationToken);
    }

    public ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (_disposeTask is not null)
            {
                return new ValueTask(_disposeTask);
            }

            _disposeTask = _hasExecution
              ? _connection.ClosePreparedAsync(this).AsTask()
              : Task.CompletedTask;
            return new ValueTask(_disposeTask);
        }
    }

    internal bool WriteRequest(
        IBufferWriter<byte> payload,
        SqlParameters parameters,
        long transactionDescriptor,
        string[]? parameterNames = null)
    {
        lock (_gate)
        {
            if (_handle > 0)
            {
                // The handle is bound to the declarations it was prepared with (decimal scale,
                // string/binary length class, type, parameter names). Values that need different
                // declarations run unprepared instead of being rounded, truncated, or overflowed.
                // A different parameter count still goes to sp_execute so the server rejects it,
                // because sp_executesql would silently accept unused parameters.
                if (parameters.Count != _handleParameterCount ||
                    TdsRequestWriter.DefinitionsMatch(_handleDefinitions!, parameters, parameterNames))
                {
                    TdsRequestWriter.WriteExecute(
                      payload,
                      _handle,
                      parameters,
                      transactionDescriptor,
                      parameterNames,
                      _handleDefinitions);
                }
                else
                {
                    TdsRequestWriter.WriteExecuteSql(
                      payload,
                      Sql,
                      parameters,
                      transactionDescriptor,
                      parameterNames);
                }

                return false;
            }

            var definitions = TdsRequestWriter.BuildDefinitions(parameters, parameterNames);
            TdsRequestWriter.WritePrepareExecute(
              payload,
              Sql,
              definitions,
              parameters,
              transactionDescriptor,
              parameterNames);
            _preparingDefinitions = definitions;
            _preparingParameterCount = parameters.Count;
            _preparing = true;
            return true;
        }
    }

    internal void CaptureReturnValue(TdsReturnValue returnValue)
    {
        lock (_gate)
        {
            if (!_preparing ||
                !returnValue.IsOutput ||
                returnValue.Name.Length != 0 ||
                returnValue.Value is null)
            {
                return;
            }

            _handle = returnValue.GetPreparedHandle();
            _handleDefinitions = _preparingDefinitions;
            _handleParameterCount = _preparingParameterCount;
            _preparing = false;
        }
    }

    internal void EnsureHandleInitialized()
    {
        lock (_gate)
        {
            if (_handle <= 0)
            {
                _preparing = false;
                throw new InvalidDataException(
                  "SQL Server did not return a handle for sp_prepexec.");
            }
        }
    }

    internal int GetHandleForClose()
    {
        lock (_gate)
        {
            return _handle;
        }
    }

    internal void MarkUnprepared(int handle)
    {
        lock (_gate)
        {
            if (_handle == handle)
            {
                _handle = 0;
                _preparing = false;
            }
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposeTask is not null, this);
    }
}
