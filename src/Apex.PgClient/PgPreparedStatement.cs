using System.Buffers.Binary;
using System.Text;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.PgClient;

internal sealed class PgPreparedStatement : ISqlPreparedStatement, ISqlResultPreparedStatement
{
    private readonly PgConnection _connection;
    private readonly string _name;
    private readonly byte[] _nameUtf8;
    private readonly byte[] _noParamNoDescribePacket;
    private readonly string _operation;
    private readonly SqlRowContext _context;
    private bool _disposed;

    public PgPreparedStatement(
        PgConnection connection,
        string name,
        string sql,
        string operation,
        SqlRowContext context)
    {
        _connection = connection;
        _name = name;
        _nameUtf8 = Encoding.UTF8.GetBytes(name);
        _noParamNoDescribePacket = BuildNoParamNoDescribePacket(_nameUtf8);
        _operation = operation;
        _context = context;
        Sql = sql;
    }

    public string Sql { get; }

    internal PgConnection Connection => _connection;

    internal string Name => _name;

    internal byte[] NameUtf8 => _nameUtf8;

    internal byte[] NoParamNoDescribePacket => _noParamNoDescribePacket;

    internal string Operation => _operation;

    internal SqlRowContext Context => _context;

    public ValueTask<SqlRowSet> QueryAsync(
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _connection.ExecutePreparedAsync(this, parameters, cancellationToken);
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
            this,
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
        return _connection.ExecutePreparedNonQueryAsync(this, parameters, cancellationToken);
    }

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

        if (batch.Count == 1)
        {
            return [await ExecuteAsync(batch[0], cancellationToken).ConfigureAwait(false)];
        }

        Task<SqlCommandResult>[] pending = new Task<SqlCommandResult>[batch.Count];
        for (var i = 0; i < batch.Count; i++)
        {
            pending[i] = ExecuteAsync(batch[i], cancellationToken).AsTask();
        }

        return await Task.WhenAll(pending).ConfigureAwait(false);
    }

    public async ValueTask<ISqlCursor> OpenCursorAsync(
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);

        cancellationToken.ThrowIfCancellationRequested();
        return await _connection.CreateCursorAsync(
          _name,
          parameters,
          fetchSize,
          cancellationToken).ConfigureAwait(false);
    }

    public ValueTask<ISqlRowReader> ExecuteReaderAsync(
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _connection.ExecutePreparedReaderAsync(
          _name,
          parameters,
          cancellationToken);
    }

    internal ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        SqlParameters parameters,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _connection.ExecuteResultPreparedReaderAsync(
          _name,
          parameters,
          cancellationToken);
    }

    ValueTask<ISqlRowReader> ISqlResultPreparedStatement.ExecuteResultReaderAsync(
        SqlParameters parameters,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(parameters, cancellationToken);

    public IAsyncEnumerable<SqlRow> StreamAsync(
        SqlParameters parameters = default,
        int fetchSize = 50,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(fetchSize);
        return _connection.StreamPreparedRowsAsync(
            _name,
            parameters,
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
        await _connection.ClosePreparedAsync(_name).ConfigureAwait(false);
    }

    private static byte[] BuildNoParamNoDescribePacket(ReadOnlySpan<byte> nameUtf8)
    {
        // Bind("", name, 0 formats, 0 params, 1 binary result) + Execute("", 0) + Sync
        int bindTotal = 15 + nameUtf8.Length;
        byte[] packet = new byte[bindTotal + 15];
        packet[0] = (byte)'B';
        BinaryPrimitives.WriteInt32BigEndian(packet.AsSpan(1, 4), bindTotal - 1);
        packet[5] = 0;
        nameUtf8.CopyTo(packet.AsSpan(6));
        int pos = 6 + nameUtf8.Length;
        packet[pos] = 0;
        packet[pos + 6] = 1;
        packet[pos + 8] = 1;

        int tail = bindTotal;
        packet[tail] = (byte)'E';
        packet[tail + 4] = 9;
        packet[tail + 10] = (byte)'S';
        packet[tail + 14] = 4;
        return packet;
    }
}
