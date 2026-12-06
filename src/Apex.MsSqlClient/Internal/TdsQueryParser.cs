using System.Runtime.CompilerServices;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Internal;

internal readonly record struct TdsQueryResponse(
    SqlRowSet Rows,
    MsSqlException? Error,
    bool IsFinal,
    bool AttentionAcknowledged);

internal readonly record struct TdsNonQueryResponse(
    long AffectedRows,
    string CommandTag,
    MsSqlException? Error,
    bool IsFinal,
    bool AttentionAcknowledged);

/// <summary>
/// Collects a buffered response (<c>QueryAsync</c>/<c>ExecuteAsync</c>) into compact
/// <see cref="SqlRowSet"/> results (or a <see cref="TdsNonQueryResponse"/> without buffering rows).
/// Reuses a single connection-owned <see cref="SqlRowPageCollectionBuilder"/> so single-result
/// queries avoid per-query builder/array allocations and LOH pressure.
/// </summary>
internal sealed class TdsQueryParser
{
    private const int RetainedRowBufferLimit = 64 * 1024;
    private readonly MsSqlRowDecoder _decoder;
    private readonly TdsResultShapeCache? _shapes;
    private readonly SqlRowPageCollectionBuilder _rowBuilder;
    private TdsRowBuffer _row = new();
    private List<MsSqlInfo>? _errors;
    private SqlRowSet? _firstResult;
    private List<SqlRowSet>? _additionalResults;
    private TdsResultShape? _currentShape;
    private TdsColumn[] _columns = [];
    private long _nonQueryAffectedRows;
    private string _nonQueryCommandTag = string.Empty;
    private bool _hasFirstNonQuery;
    private bool _final;
    private bool _attention;

    internal TdsQueryParser(MsSqlRowDecoder decoder, TdsResultShapeCache? shapes = null)
    {
        _decoder = decoder;
        _shapes = shapes;
        _rowBuilder = new SqlRowPageCollectionBuilder(decoder, retainScratchOnReset: true);
    }

    internal int RowBufferCapacity => _row.Capacity;

    /// <summary>Forgets the previous response so the parser can be reused for the next one.</summary>
    internal void Reset()
    {
        if (_row.Capacity > RetainedRowBufferLimit)
        {
            _row = new TdsRowBuffer();
        }

        _rowBuilder.Reset();
        _firstResult = null;
        _additionalResults?.Clear();
        _errors = null;
        _currentShape = null;
        _columns = [];
        _nonQueryAffectedRows = 0;
        _nonQueryCommandTag = string.Empty;
        _hasFirstNonQuery = false;
        _final = false;
        _attention = false;
    }

    internal void Release()
    {
        _rowBuilder.Release();
    }

    /// <summary>
    /// Parses the rest of the current message. Results accumulate across the messages of one
    /// response; <see cref="TdsQueryResponse.Rows"/> is built once the final DONE arrives.
    /// </summary>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    internal async ValueTask<TdsQueryResponse> ParseMessageAsync(
        TdsStreamingTokenReader tokens,
        Action<MsSqlInfo>? infoHandler = null,
        Action<TdsEnvironmentChangeInfo>? environmentHandler = null,
        Action<TdsReturnValue>? returnValueHandler = null)
    {
        while (tokens.HasRemaining)
        {
            if (_currentShape is not null)
            {
                var columns = _columns;
                var minHeader = sizeof(ushort) + (columns.Length << 2);
                while (true)
                {
                    var scratch = _rowBuilder.GetScratchSpan(minHeader);
                    if (!scratch.IsEmpty &&
                        tokens.TryReadBufferedRowToSpan(columns, scratch, out var written))
                    {
                        _rowBuilder.AdvanceScratch(written);
                        continue;
                    }

                    if (tokens.TryReadBufferedRow(columns, _row))
                    {
                        _rowBuilder.Add(_row.WrittenSpan);
                        continue;
                    }

                    break;
                }

                if (!tokens.HasRemaining)
                {
                    break;
                }
            }

            var token = await tokens.ReadTokenTypeAsync().ConfigureAwait(false);
            switch (token)
            {
                case TdsTokenType.ColumnMetadata:
                    var shape = await tokens.ReadColumnMetadataAsync(_shapes).ConfigureAwait(false);
                    _columns = shape.Columns;
                    _currentShape = shape;
                    _rowBuilder.Reset();
                    break;
                case TdsTokenType.Row:
                case TdsTokenType.NbcRow:
                    if (_currentShape is null)
                    {
                        throw new InvalidDataException(
                          "SQL Server sent a ROW token before COLMETADATA.");
                    }

                    await tokens.ReadRowAsync(
                      _columns,
                      nullCompressed: token == TdsTokenType.NbcRow,
                      _row).ConfigureAwait(false);
                    _rowBuilder.Add(_row.WrittenSpan);
                    break;
                case TdsTokenType.Done:
                case TdsTokenType.DoneProc:
                case TdsTokenType.DoneInProc:
                    HandleDone(token, await tokens.ReadDoneAsync().ConfigureAwait(false));
                    break;
                case TdsTokenType.Info:
                    var info = await tokens.ReadMessageAsync().ConfigureAwait(false);
                    infoHandler?.Invoke(info);
                    break;
                case TdsTokenType.Error:
                    (_errors ??= []).Add(await tokens.ReadMessageAsync().ConfigureAwait(false));
                    break;
                case TdsTokenType.EnvironmentChange:
                    var change = await tokens.ReadEnvironmentChangeAsync().ConfigureAwait(false);
                    environmentHandler?.Invoke(change);
                    break;
                case TdsTokenType.ReturnValue:
                    if (returnValueHandler is null)
                    {
                        await tokens.SkipReturnValueAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        var returnValue = await tokens.ReadReturnValueAsync().ConfigureAwait(false);
                        returnValueHandler(returnValue);
                    }

                    break;
                default:
                    if (!await tokens.TrySkipTokenAsync(token).ConfigureAwait(false))
                    {
                        throw new NotSupportedException(
                          $"SQL Server response token 0x{token:X2} is not supported.");
                    }

                    break;
            }
        }

        return new TdsQueryResponse(
          _final ? BuildFinalRowSet() : SqlRowSet.Empty,
          BuildError(_errors),
          _final,
          _attention);
    }

    /// <summary>
    /// Parses a non-query response (<c>ExecuteAsync</c>), skipping row buffering and
    /// <see cref="SqlRowSet"/> allocation.
    /// </summary>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    internal async ValueTask<TdsNonQueryResponse> ParseNonQueryMessageAsync(
        TdsStreamingTokenReader tokens,
        Action<MsSqlInfo>? infoHandler = null,
        Action<TdsEnvironmentChangeInfo>? environmentHandler = null,
        Action<TdsReturnValue>? returnValueHandler = null)
    {
        while (tokens.HasRemaining)
        {
            if (_currentShape is not null)
            {
                while (tokens.TryReadBufferedRow(_columns, _row))
                {
                }

                if (!tokens.HasRemaining)
                {
                    break;
                }
            }

            var token = await tokens.ReadTokenTypeAsync().ConfigureAwait(false);
            switch (token)
            {
                case TdsTokenType.ColumnMetadata:
                    var shape = await tokens.ReadColumnMetadataAsync(_shapes).ConfigureAwait(false);
                    _columns = shape.Columns;
                    _currentShape = shape;
                    break;
                case TdsTokenType.Row:
                case TdsTokenType.NbcRow:
                    if (_currentShape is null)
                    {
                        throw new InvalidDataException(
                          "SQL Server sent a ROW token before COLMETADATA.");
                    }

                    await tokens.ReadRowAsync(
                      _columns,
                      nullCompressed: token == TdsTokenType.NbcRow,
                      _row).ConfigureAwait(false);
                    break;
                case TdsTokenType.Done:
                case TdsTokenType.DoneProc:
                case TdsTokenType.DoneInProc:
                    HandleNonQueryDone(token, await tokens.ReadDoneAsync().ConfigureAwait(false));
                    break;
                case TdsTokenType.Info:
                    var info = await tokens.ReadMessageAsync().ConfigureAwait(false);
                    infoHandler?.Invoke(info);
                    break;
                case TdsTokenType.Error:
                    (_errors ??= []).Add(await tokens.ReadMessageAsync().ConfigureAwait(false));
                    break;
                case TdsTokenType.EnvironmentChange:
                    var change = await tokens.ReadEnvironmentChangeAsync().ConfigureAwait(false);
                    environmentHandler?.Invoke(change);
                    break;
                case TdsTokenType.ReturnValue:
                    if (returnValueHandler is null)
                    {
                        await tokens.SkipReturnValueAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        var returnValue = await tokens.ReadReturnValueAsync().ConfigureAwait(false);
                        returnValueHandler(returnValue);
                    }

                    break;
                default:
                    if (!await tokens.TrySkipTokenAsync(token).ConfigureAwait(false))
                    {
                        throw new NotSupportedException(
                          $"SQL Server response token 0x{token:X2} is not supported.");
                    }

                    break;
            }
        }

        return new TdsNonQueryResponse(
          _nonQueryAffectedRows,
          _nonQueryCommandTag,
          BuildError(_errors),
          _final,
          _attention);
    }

    private void HandleDone(byte token, TdsDoneToken done)
    {
        _attention |= (done.Status & TdsDoneStatus.Attention) != 0;
        var hasCount = (done.Status & TdsDoneStatus.Count) != 0;
        if (_currentShape is { } shape)
        {
            var rowSet = _rowBuilder.BuildRowSet(
              shape.GetContext(_decoder),
              hasCount ? done.RowCount : 0,
              TokenName(token));
            _rowBuilder.Reset();
            AddCompletedResult(rowSet);
            _currentShape = null;
            _columns = [];
        }
        else if (hasCount || (_firstResult is null && (done.Status & TdsDoneStatus.More) == 0))
        {
            var rowSet = new SqlRowSet(
              [],
              Array.Empty<SqlRow>(),
              hasCount ? done.RowCount : 0,
              TokenName(token));
            AddCompletedResult(rowSet);
        }

        if ((done.Status & TdsDoneStatus.More) == 0)
        {
            _final = true;
        }
    }

    private void HandleNonQueryDone(byte token, TdsDoneToken done)
    {
        _attention |= (done.Status & TdsDoneStatus.Attention) != 0;
        var hasCount = (done.Status & TdsDoneStatus.Count) != 0;
        if (_currentShape is not null)
        {
            if (!_hasFirstNonQuery)
            {
                _nonQueryAffectedRows = hasCount ? done.RowCount : 0;
                _nonQueryCommandTag = TokenName(token);
                _hasFirstNonQuery = true;
            }

            _currentShape = null;
            _columns = [];
        }
        else if (hasCount || (!_hasFirstNonQuery && (done.Status & TdsDoneStatus.More) == 0))
        {
            if (!_hasFirstNonQuery)
            {
                _nonQueryAffectedRows = hasCount ? done.RowCount : 0;
                _nonQueryCommandTag = TokenName(token);
                _hasFirstNonQuery = true;
            }
        }

        if ((done.Status & TdsDoneStatus.More) == 0)
        {
            _final = true;
        }
    }

    private void AddCompletedResult(SqlRowSet rowSet)
    {
        if (_firstResult is null)
        {
            _firstResult = rowSet;
        }
        else
        {
            (_additionalResults ??= []).Add(rowSet);
        }
    }

    private SqlRowSet BuildFinalRowSet()
    {
        if (_firstResult is null)
        {
            return SqlRowSet.Empty;
        }

        if (_additionalResults is null || _additionalResults.Count == 0)
        {
            return _firstResult;
        }

        // Link multi-result chain from tail to head.
        SqlRowSet? next = null;
        for (var i = _additionalResults.Count - 1; i >= 0; i--)
        {
            next = LinkRowSet(_additionalResults[i], next);
        }

        return LinkRowSet(_firstResult, next);
    }

    private static SqlRowSet LinkRowSet(SqlRowSet current, SqlRowSet? next)
    {
        if (next is null)
        {
            return current;
        }

        SqlRow[] copied = current.Count == 0 ? [] : new SqlRow[current.Count];
        for (var i = 0; i < copied.Length; i++)
        {
            copied[i] = current[i];
        }

        return new SqlRowSet(current.Columns, copied, current.AffectedRows, current.CommandTag, next);
    }

    private static string TokenName(byte token) =>
      token switch
      {
          TdsTokenType.DoneProc => "DONEPROC",
          TdsTokenType.DoneInProc => "DONEINPROC",
          _ => "DONE",
      };

    private static MsSqlException? BuildError(List<MsSqlInfo>? errors)
    {
        if (errors is null)
        {
            return null;
        }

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
}
