using Apex.SqlClient;

namespace Apex.PgClient;

public sealed class PgTransaction : ISqlTransaction
{
    private readonly PgConnection _connection;
    private int _completed;

    internal PgTransaction(PgConnection connection)
    {
        _connection = connection;
    }

    internal PgConnection Connection => _connection;

    public bool IsCompleted => Volatile.Read(ref _completed) != 0;

    internal void MarkCompleted() => Volatile.Write(ref _completed, 1);

    public async ValueTask CommitAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfCompleted();
        try
        {
            await _connection.ExecuteTransactionControlAsync("COMMIT", cancellationToken).ConfigureAwait(false);
            MarkCompleted();
        }
        catch (PgException) when (_connection.IsReadyForPool)
        {
            MarkCompleted();
            throw;
        }
    }

    // A transaction that hit an error answers COMMIT with a ROLLBACK tag and no error. That is fine
    // for an explicit commit, but an ambient transaction must learn that PostgreSQL rolled back.
    internal async ValueTask CommitAmbientAsync(PgConnection.CommitAttemptState attempt)
    {
        ThrowIfCompleted();
        if (_connection.HasActiveReader)
        {
            throw new InvalidOperationException(
                "Cannot commit an ambient PostgreSQL transaction while a row reader is active.");
        }

        if (_connection.IsCopyActive)
        {
            throw new InvalidOperationException(
                "Cannot commit an ambient PostgreSQL transaction while a COPY operation is active.");
        }

        if (_connection.IsTransactionFailed)
        {
            try
            {
                await RollbackAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception exception) when (PgConnection.IsFatalConnectionError(exception))
            {
                // Losing the session also ends the failed transaction without committing it.
            }

            throw new System.Transactions.TransactionAbortedException(
                "The PostgreSQL transaction failed before COMMIT and was rolled back.");
        }

        try
        {
            var result = await _connection.ExecuteCommitAsync(attempt, CancellationToken.None).ConfigureAwait(false);
            MarkCompleted();
            if (string.Equals(result.CommandTag, "ROLLBACK", StringComparison.OrdinalIgnoreCase))
            {
                throw new System.Transactions.TransactionAbortedException(
                    "The PostgreSQL transaction failed before COMMIT and was rolled back.");
            }
        }
        catch (PgException) when (_connection.IsReadyForPool)
        {
            MarkCompleted();
            throw;
        }
    }

    public async ValueTask RollbackAsync(CancellationToken cancellationToken = default)
    {
        if (IsCompleted)
        {
            return;
        }

        await _connection.ExecuteTransactionControlAsync("ROLLBACK", cancellationToken).ConfigureAwait(false);
        MarkCompleted();
    }

    public ValueTask CreateSavepointAsync(
        string name,
        CancellationToken cancellationToken = default)
    {
        ThrowIfCompleted();
        return _connection.ExecuteTransactionControlAsync(
            "SAVEPOINT " + QuoteIdentifier(name),
            cancellationToken);
    }

    public ValueTask RollbackToSavepointAsync(
        string name,
        CancellationToken cancellationToken = default)
    {
        ThrowIfCompleted();
        return _connection.ExecuteTransactionControlAsync(
            "ROLLBACK TO SAVEPOINT " + QuoteIdentifier(name),
            cancellationToken);
    }

    public ValueTask ReleaseSavepointAsync(
        string name,
        CancellationToken cancellationToken = default)
    {
        ThrowIfCompleted();
        return _connection.ExecuteTransactionControlAsync(
            "RELEASE SAVEPOINT " + QuoteIdentifier(name),
            cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (IsCompleted)
        {
            return;
        }

        if (!_connection.IsUsable)
        {
            MarkCompleted();
            return;
        }

        try
        {
            await RollbackAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception exception) when (PgConnection.IsFatalConnectionError(exception))
        {
            MarkCompleted();
        }
    }

    private void ThrowIfCompleted()
    {
        if (IsCompleted)
        {
            throw new InvalidOperationException("The transaction has already completed.");
        }
    }

    private static string QuoteIdentifier(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (System.Text.Encoding.UTF8.GetByteCount(name) > 63)
        {
            throw new ArgumentException(
                "PostgreSQL identifiers cannot exceed 63 UTF-8 bytes.",
                nameof(name));
        }

        return "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
