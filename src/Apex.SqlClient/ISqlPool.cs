namespace Apex.SqlClient;

/// <summary>A bounded pool of reusable SQL connections.</summary>
public interface ISqlPool : ISqlClient
{
    int Size { get; }

    ValueTask<ISqlConnection> GetConnectionAsync(CancellationToken cancellationToken = default);

    ValueTask<ISqlRowReader> ExecuteReaderAsync(
        string sql,
        SqlParameters parameters = default,
        CancellationToken cancellationToken = default);

    async ValueTask<TResult> WithConnectionAsync<TResult>(
        Func<ISqlConnection, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operation);
        var connection = await GetConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (connection.ConfigureAwait(false))
        {
            return await operation(connection, cancellationToken).ConfigureAwait(false);
        }
    }

    async ValueTask<TResult> WithTransactionAsync<TResult>(
        Func<ISqlConnection, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operation);
        var connection = await GetConnectionAsync(cancellationToken).ConfigureAwait(false);
        await using (connection.ConfigureAwait(false))
        {
            var transaction =
                await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await using (transaction.ConfigureAwait(false))
            {
                try
                {
                    var result = await operation(connection, cancellationToken).ConfigureAwait(false);
                    await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
                    return result;
                }
                catch (Exception operationError)
                {
                    try
                    {
                        await transaction.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception rollbackError)
                    {
                        throw new AggregateException(operationError, rollbackError);
                    }

                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(operationError).Throw();
                    throw;
                }
            }
        }
    }
}
