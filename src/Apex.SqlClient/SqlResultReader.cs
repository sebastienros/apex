namespace Apex.SqlClient;

/// <summary>A streaming reader that preserves individual result sets.</summary>
internal interface ISqlMultiResultReader : ISqlRowReader
{
    /// <summary>Advances to the next result after the current result has been drained.</summary>
    ValueTask<bool> NextResultAsync(CancellationToken cancellationToken = default);
}

/// <summary>A result reader that can establish metadata without losing its first row.</summary>
internal interface ISqlResultBoundaryReader : ISqlMultiResultReader
{
    /// <summary>
    /// Establishes the current result's metadata and positions on its first row, if any.
    /// A true return value consumes that row's read notification; its values remain borrowed
    /// until the next read, result transition, or disposal.
    /// </summary>
    ValueTask<bool> InitializeAsync(CancellationToken cancellationToken = default);
}

internal interface ISqlResultReaderConnection
{
    ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken);

    ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        string sql,
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(sql, parameters, cancellationToken);
}

internal interface ISqlResultPreparedStatement
{
    ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        SqlParameters parameters,
        CancellationToken cancellationToken);

    ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
        SqlParameters parameters,
        string[]? parameterNames,
        CancellationToken cancellationToken) =>
        ExecuteResultReaderAsync(parameters, cancellationToken);
}

internal interface ISqlRecordsAffectedReader
{
    int RecordsAffected { get; }
}

/// <summary>
/// Exposes the underlying native reader of a lease/pool wrapper so adapters can read
/// fields and rows directly without paying a wrapper interface hop per cell.
/// </summary>
internal interface ISqlDelegatedRowReader
{
    ISqlRowReader InnerReader { get; }
}
