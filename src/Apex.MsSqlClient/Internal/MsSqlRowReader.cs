using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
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
        MsSqlPreparedStatement? statement,
        bool preparesHandle,
        CancellationToken operationCancellationToken,
        MsSqlConnection.AttentionState? attention)
        : base(
            connection,
            preserveResultBoundaries: true,
            statement,
            preparesHandle,
            operationCancellationToken,
            attention)
    {
    }

    int ISqlRecordsAffectedReader.RecordsAffected => RecordsAffected;
}

/// <summary>
/// Pull-based, zero-copy streaming row reader for SQL Server.
/// Owns the connection's command gate from creation until final DONE or disposal, reads buffered
/// rows directly out of <see cref="TdsPacketReader.ReceiveBuffer"/> without copying field bytes,
/// and releases the gate synchronously as soon as the final DONE token is consumed.
/// </summary>
internal class MsSqlRowReader : ISqlRowReader
{
    // TDS DONE CurCmd value for SELECT statements (TdsEnums.SELECT in SqlClient).
    private const ushort TdsSelectCommand = 0xC1;

    private readonly MsSqlConnection _connection;
    private readonly bool _preserveResultBoundaries;
    private readonly MsSqlPreparedStatement? _statement;
    private readonly bool _preparesHandle;
    private readonly CancellationToken _operationCancellationToken;
    private readonly TdsStreamingTokenReader _tokens;
    private readonly TdsRowBuffer _rowBuffer;
    private readonly long _commandId;
    private MsSqlConnection.AttentionState? _attention;
    private int[] _fieldOffsets;
    private int[] _fieldLengths;
    private TdsColumn[] _tdsColumns = Array.Empty<TdsColumn>();
    private SqlColumn[] _columns = [];
    private TdsResultShape? _shape;
    private SqlColumnOrdinalMap? _ordinals;
    private List<MsSqlInfo>? _errors;
    private Exception? _error;
    private int _resultSetGeneration;
    private int _resultCount;
    private int _currentResultIndex;
    private long _recordsAffected = -1;
    private bool _hasCurrent;
    private bool _currentIsZeroCopy;
    private bool _hasCurrentResult;
    private bool _inMessage;
    private bool _resultEnded;
    private bool _drainingError;
    private bool _final;
    private bool _completed;
    private bool _gateReleased;
    private bool _readInProgress;
    private int _disposed;

    internal MsSqlRowReader(
        MsSqlConnection connection,
        bool preserveResultBoundaries,
        MsSqlPreparedStatement? statement,
        bool preparesHandle,
        CancellationToken operationCancellationToken,
        MsSqlConnection.AttentionState? attention)
    {
        _connection = connection;
        _preserveResultBoundaries = preserveResultBoundaries;
        _statement = statement;
        _preparesHandle = preparesHandle;
        _operationCancellationToken = operationCancellationToken;
        _commandId = connection.CurrentCommandId;
        _attention = attention;
        _tokens = connection.QueryTokens;
        _tokens.Reset(attention is not null ? attention.ReadCancellationToken : CancellationToken.None);
        _rowBuffer = connection.ReaderRowBuffer;
        _fieldOffsets = connection.ReaderFieldOffsets;
        _fieldLengths = connection.ReaderFieldLengths;
        connection.MarkReaderActive();
    }

    internal SqlRowContext? CurrentContext => _shape?.GetContext(_connection.RowDecoder);

    public IReadOnlyList<SqlColumn> Columns => _columns;

    public int FieldCount => _columns.Length;

    protected int RecordsAffected =>
        _recordsAffected is >= 0 and <= int.MaxValue ? (int)_recordsAffected : -1;

    internal int ResultSetGeneration => _resultSetGeneration;

    internal int CurrentResultIndex => _currentResultIndex;

    internal SqlRow CurrentRow
    {
        get
        {
            EnsureCurrent();
            EnsureMaterialized();
            return new SqlRow(
                _shape!.GetContext(_connection.RowDecoder),
                _rowBuffer.WrittenMemory);
        }
    }

    public ValueTask<bool> InitializeAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        ObjectDisposedException.ThrowIf(_connection.IsTransportClosed, _connection);
        cancellationToken.ThrowIfCancellationRequested();
        if (!_preserveResultBoundaries)
        {
            throw new NotSupportedException("This reader does not preserve result boundaries.");
        }

        ThrowIfError();
        if (_hasCurrent)
        {
            return new ValueTask<bool>(true);
        }

        if (_resultEnded || _completed)
        {
            return new ValueTask<bool>(false);
        }

        return ReadSlowAsync(cancellationToken, stopOnMetadata: false, skipRows: false);
    }

    public ValueTask<bool> NextResultAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        ObjectDisposedException.ThrowIf(_connection.IsTransportClosed, _connection);
        cancellationToken.ThrowIfCancellationRequested();
        if (!_preserveResultBoundaries)
        {
            throw new NotSupportedException("This reader does not preserve result boundaries.");
        }

        ThrowIfError();
        if (_completed)
        {
            return new ValueTask<bool>(false);
        }

        return NextResultCoreAsync(cancellationToken);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<bool> NextResultCoreAsync(CancellationToken cancellationToken)
    {
        if (!_resultEnded)
        {
            // Skip unread rows of the current result set until its DONE token.
            _hasCurrent = false;
            _ = await ReadSlowAsync(cancellationToken, stopOnMetadata: false, skipRows: true)
                .ConfigureAwait(false);
        }

        if (_completed)
        {
            return false;
        }

        _resultEnded = false;
        _hasCurrent = false;
        _hasCurrentResult = false;
        _tdsColumns = Array.Empty<TdsColumn>();
        _columns = [];
        _ordinals = null;
        _shape = null;

        return await ReadSlowAsync(cancellationToken, stopOnMetadata: true, skipRows: false)
            .ConfigureAwait(false);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ValueTask<bool> ReadAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed == 0 &&
            !_connection.IsTransportClosed &&
            !_completed &&
            !_resultEnded &&
            !_readInProgress &&
            !cancellationToken.CanBeCanceled &&
            !_connection.IsAttentionAttached &&
            _tdsColumns.Length > 0 &&
            _inMessage &&
            TdsStreamingTokenReader.TryScanBufferedRow(
                _connection.Reader,
                _tdsColumns,
                _fieldOffsets,
                _fieldLengths))
        {
            _hasCurrent = true;
            _currentIsZeroCopy = true;
            return new ValueTask<bool>(true);
        }

        return ReadSlowAsync(cancellationToken, stopOnMetadata: false, skipRows: false);
    }

    private ValueTask<bool> ReadSlowAsync(
        CancellationToken cancellationToken,
        bool stopOnMetadata,
        bool skipRows)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        ObjectDisposedException.ThrowIf(_connection.IsTransportClosed, _connection);
        ThrowIfError();

        if (_completed)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new ValueTask<bool>(false);
        }

        if (_resultEnded)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new ValueTask<bool>(false);
        }

        if (_readInProgress)
        {
            throw new InvalidOperationException("Concurrent row reads are not supported.");
        }

        if (cancellationToken.CanBeCanceled)
        {
            return ReadSlowWithCancelAsync(cancellationToken, stopOnMetadata, skipRows);
        }

        _readInProgress = true;
        _hasCurrent = false;
        return AdvanceTokensAsync(stopOnMetadata, skipRows);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<bool> ReadSlowWithCancelAsync(
        CancellationToken cancellationToken,
        bool stopOnMetadata,
        bool skipRows)
    {
        _readInProgress = true;
        _hasCurrent = false;
        if (cancellationToken.IsCancellationRequested)
        {
            _readInProgress = false;
            var attention = _connection.TryTriggerCommandAttention(_commandId, cancellationToken);
            if (attention is null)
            {
                throw new OperationCanceledException(cancellationToken);
            }

            _attention = attention;
            _tokens.Reset(attention.ReadCancellationToken);
            try
            {
                await DrainAttentionAndThrowAsync(attention).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                HandleFatalOrTerminalError(exception);
                throw;
            }
        }

        using var readReg = cancellationToken.UnsafeRegister(
            static state =>
            {
                var (reader, token) = ((MsSqlRowReader, CancellationToken))state!;
                _ = reader._connection.TryTriggerCommandAttention(reader._commandId, token);
            },
            (this, cancellationToken));

        return await AdvanceTokensAsync(stopOnMetadata, skipRows).ConfigureAwait(false);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<bool> AdvanceTokensAsync(bool stopOnMetadata, bool skipRows)
    {
        try
        {
        var packetReader = _connection.Reader;
        var tokens = _tokens;

        while (true)
        {
            ObjectDisposedException.ThrowIf(_connection.IsTransportClosed, _connection);

            var activeAttention = _attention ?? _connection.TryGetActiveAttention();
            if (activeAttention is { IsCancellationRequested: true })
            {
                _attention = activeAttention;
                tokens.Reset(activeAttention.ReadCancellationToken);
                await DrainAttentionAndThrowAsync(activeAttention).ConfigureAwait(false);
            }

            if (!_inMessage)
            {
                var readToken = activeAttention is not null
                    ? activeAttention.ReadCancellationToken
                    : CancellationToken.None;
                var messageType = await packetReader.BeginMessageAsync(readToken).ConfigureAwait(false);
                if (messageType != TdsMessageType.TabularResult)
                {
                    throw new InvalidDataException(
                        $"Expected SQL Server result, received TDS type 0x{messageType:X2}.");
                }

                _inMessage = true;
            }

            while (tokens.HasRemaining)
            {
                activeAttention = _attention ?? _connection.TryGetActiveAttention();
                if (activeAttention is { IsCancellationRequested: true })
                {
                    _attention = activeAttention;
                    tokens.Reset(activeAttention.ReadCancellationToken);
                    await DrainAttentionAndThrowAsync(activeAttention).ConfigureAwait(false);
                }

                if (_tdsColumns.Length > 0 && !_drainingError && !skipRows && !stopOnMetadata)
                {
                    if (TdsStreamingTokenReader.TryScanBufferedRow(
                            packetReader,
                            _tdsColumns,
                            _fieldOffsets,
                            _fieldLengths))
                    {
                        _hasCurrent = true;
                        _currentIsZeroCopy = true;
                        return true;
                    }
                }

                var token = await tokens.ReadTokenTypeAsync().ConfigureAwait(false);
                switch (token)
                {
                    case TdsTokenType.ColumnMetadata:
                        var shape = await tokens.ReadColumnMetadataAsync(_connection.ResultShapes)
                            .ConfigureAwait(false);
                        _tdsColumns = shape.Columns;
                        EnsureFieldArrayCapacity(_tdsColumns.Length);
                        if (!_drainingError)
                        {
                            _shape = shape;
                            _columns = shape.SqlColumns;
                            _ordinals = shape.Ordinals;
                            _currentResultIndex = _resultCount;
                            _hasCurrentResult = true;
                            _resultSetGeneration++;
                            if (stopOnMetadata)
                            {
                                return true;
                            }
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
                            _rowBuffer).ConfigureAwait(false);
                        if (!_drainingError && !skipRows)
                        {
                            _hasCurrent = true;
                            _currentIsZeroCopy = false;
                            return true;
                        }

                        break;

                    case TdsTokenType.Done:
                    case TdsTokenType.DoneProc:
                    case TdsTokenType.DoneInProc:
                        var done = await tokens.ReadDoneAsync().ConfigureAwait(false);
                        if ((done.Status & TdsDoneStatus.Attention) != 0)
                        {
                            activeAttention = _attention ?? _connection.TryGetActiveAttention();
                            if (activeAttention is { IsCancellationRequested: true })
                            {
                                activeAttention.Acknowledge();
                                await activeAttention.GetSendTask().ConfigureAwait(false);
                                if (!tokens.HasRemaining)
                                {
                                    _inMessage = false;
                                }

                                if (!_connection.Reader.EndOfMessage)
                                {
                                    _connection.MarkBroken();
                                    _connection.CommandGate.Fault(new InvalidDataException(
                                        "SQL Server sent trailing tokens after an ATTENTION acknowledgement."));
                                }
                                else if (_errors is { Count: > 0 })
                                {
                                    var exception = MsSqlConnection.CreateException(_errors);
                                    if (MsSqlConnection.IsFatalConnectionError(exception))
                                    {
                                        _connection.MarkBroken();
                                        _connection.CommandGate.Fault(exception);
                                    }
                                }

                                var oce = new OperationCanceledException(activeAttention.CancellationToken);
                                CompleteClean(oce);
                                throw oce;
                            }
                        }

                        var isTerminal = (done.Status & TdsDoneStatus.More) == 0;
                        _final |= isTerminal;
                        if ((done.Status & TdsDoneStatus.Error) != 0)
                        {
                            _drainingError = true;
                        }

                        var hadCurrentResult = _hasCurrentResult;
                        var hasCountResult = (done.Status & TdsDoneStatus.Count) != 0;
                        if (_preserveResultBoundaries &&
                            hasCountResult &&
                            done.CurrentCommand != TdsSelectCommand &&
                            done.RowCount >= 0)
                        {
                            _recordsAffected = _recordsAffected < 0
                                ? done.RowCount
                                : done.RowCount > long.MaxValue - _recordsAffected
                                    ? long.MaxValue
                                    : _recordsAffected + done.RowCount;
                        }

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

                        if (_preserveResultBoundaries && !_drainingError)
                        {
                            if (hadCurrentResult)
                            {
                                _hasCurrent = false;
                                _resultEnded = true;
                                if (_final && !tokens.HasRemaining)
                                {
                                    _inMessage = false;
                                    await FinishResponseOnFinalDoneAsync().ConfigureAwait(false);
                                }

                                return false;
                            }

                            if (hasSyntheticResult)
                            {
                                _shape = null;
                                _columns = [];
                                _ordinals = null;
                                _hasCurrent = false;
                                _resultEnded = true;
                                if (_final && !tokens.HasRemaining)
                                {
                                    _inMessage = false;
                                    await FinishResponseOnFinalDoneAsync().ConfigureAwait(false);
                                }

                                return stopOnMetadata;
                            }
                        }

                        break;

                    case TdsTokenType.ReturnValue:
                        if (_preparesHandle)
                        {
                            var returnValue = await tokens.ReadReturnValueAsync().ConfigureAwait(false);
                            _statement!.CaptureReturnValue(returnValue);
                        }
                        else
                        {
                            await tokens.SkipReturnValueAsync().ConfigureAwait(false);
                        }

                        break;

                    case TdsTokenType.Error:
                        (_errors ??= []).Add(await tokens.ReadMessageAsync().ConfigureAwait(false));
                        break;

                    case TdsTokenType.Info:
                        _connection.InvokeInfo(await tokens.ReadMessageAsync().ConfigureAwait(false));
                        break;

                    case TdsTokenType.EnvironmentChange:
                        _connection.HandleEnvironmentChange(
                            await tokens.ReadEnvironmentChangeAsync().ConfigureAwait(false));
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

            _inMessage = false;

            if (_final)
            {
                if (TryFinishResponseOnFinalDone())
                {
                    return false;
                }
            }
        }
        }
        catch (Exception exception)
        {
            HandleFatalOrTerminalError(exception);
            if (_connection.WasAbortedOnClose && exception is not ObjectDisposedException)
            {
                throw new ObjectDisposedException(nameof(MsSqlConnection), exception);
            }

            throw;
        }
        finally
        {
            _readInProgress = false;
        }
    }

    private async ValueTask FinishResponseOnFinalDoneAsync()
    {
        if (!TryFinishResponseOnFinalDone())
        {
            var attention = _attention ?? _connection.TryGetActiveAttention();
            if (attention is not null)
            {
                await DrainAttentionAndThrowAsync(attention).ConfigureAwait(false);
            }
        }
    }

    private bool TryFinishResponseOnFinalDone()
    {
        if (!_connection.TryCompleteReaderAttention(_attention, out var racedAttention))
        {
            _attention = racedAttention;
            _tokens.Reset(racedAttention!.ReadCancellationToken);
            return false;
        }

        if (_errors is { Count: > 0 })
        {
            var exception = MsSqlConnection.CreateException(_errors);
            if (MsSqlConnection.IsFatalConnectionError(exception))
            {
                _connection.MarkBroken();
                _connection.CommandGate.Fault(exception);
            }

            CompleteClean(exception);
            throw exception;
        }

        if (_preparesHandle)
        {
            _statement!.EnsureHandleInitialized();
        }

        CompleteClean(error: null);
        return true;
    }

    private async ValueTask DrainAttentionAndThrowAsync(MsSqlConnection.AttentionState attention)
    {
        var packetReader = _connection.Reader;
        var tokens = _tokens;
        tokens.Reset(attention.ReadCancellationToken);
        MsSqlInfo? fatalError = null;

        while (true)
        {
            if (!_inMessage)
            {
                var messageType = await packetReader.BeginMessageAsync(attention.ReadCancellationToken)
                    .ConfigureAwait(false);
                if (messageType != TdsMessageType.TabularResult)
                {
                    throw new InvalidDataException(
                        $"Expected SQL Server result, received TDS type 0x{messageType:X2}.");
                }

                _inMessage = true;
            }

            while (tokens.HasRemaining)
            {
                var token = await tokens.ReadTokenTypeAsync().ConfigureAwait(false);
                switch (token)
                {
                    case TdsTokenType.ColumnMetadata:
                        var shape = await tokens.ReadColumnMetadataAsync(_connection.ResultShapes)
                            .ConfigureAwait(false);
                        _tdsColumns = shape.Columns;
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
                            _rowBuffer).ConfigureAwait(false);
                        break;
                    case TdsTokenType.Done:
                    case TdsTokenType.DoneProc:
                    case TdsTokenType.DoneInProc:
                        var done = await tokens.ReadDoneAsync().ConfigureAwait(false);
                        _tdsColumns = Array.Empty<TdsColumn>();
                        if ((done.Status & TdsDoneStatus.Attention) != 0)
                        {
                            attention.Acknowledge();
                            await attention.GetSendTask().ConfigureAwait(false);
                            // Consume any remaining bytes in this final packet if any.
                            if (!tokens.HasRemaining)
                            {
                                _inMessage = false;
                            }

                            if (!_connection.Reader.EndOfMessage)
                            {
                                _connection.MarkBroken();
                                _connection.CommandGate.Fault(new InvalidDataException(
                                    "SQL Server sent trailing tokens after an ATTENTION acknowledgement."));
                            }
                            else if (fatalError is not null)
                            {
                                _connection.MarkBroken();
                                _connection.CommandGate.Fault(MsSqlConnection.CreateException([fatalError]));
                            }

                            var oce = new OperationCanceledException(attention.CancellationToken);
                            CompleteClean(oce);
                            throw oce;
                        }

                        break;
                    case TdsTokenType.ReturnValue:
                        await tokens.SkipReturnValueAsync().ConfigureAwait(false);
                        break;
                    case TdsTokenType.Error:
                        var error = await tokens.ReadMessageAsync().ConfigureAwait(false);
                        if (error.Severity >= 20)
                        {
                            fatalError ??= error;
                        }

                        break;
                    case TdsTokenType.Info:
                        _connection.InvokeInfo(await tokens.ReadMessageAsync().ConfigureAwait(false));
                        break;
                    case TdsTokenType.EnvironmentChange:
                        _connection.HandleEnvironmentChange(
                            await tokens.ReadEnvironmentChangeAsync().ConfigureAwait(false));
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

            _inMessage = false;
        }
    }

    private void HandleFatalOrTerminalError(Exception exception)
    {
        if (exception is OperationCanceledException && _completed)
        {
            return;
        }

        if (exception is MsSqlException && _completed)
        {
            return;
        }

        var activeAttention = _attention ?? _connection.TryGetActiveAttention();
        if (!_connection.Reader.EndOfMessage ||
            (activeAttention is { IsCancellationRequested: true, IsAcknowledged: false }) ||
            MsSqlConnection.IsFatalConnectionError(exception))
        {
            _connection.MarkBroken();
            _connection.CommandGate.Fault(exception);
        }

        CompleteClean(exception);
    }

    private void CompleteClean(Exception? error)
    {
        _error ??= error;
        _completed = true;
        _hasCurrent = false;
        if (!_gateReleased)
        {
            _gateReleased = true;
            _connection.ReleaseReaderCommand(_attention);
            _attention = null;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void EnsureFieldArrayCapacity(int columnCount)
    {
        if (columnCount > _fieldOffsets.Length)
        {
            _connection.GrowReaderFieldArrays(columnCount, out _fieldOffsets, out _fieldLengths);
        }
    }

    public bool IsNull(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            return _fieldLengths[ordinal] < 0;
        }

        return _connection.RowDecoder.IsNull(_rowBuffer.WrittenMemory, ordinal);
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
        if (_currentIsZeroCopy)
        {
            if (typeof(T) == typeof(int))
            {
                var v = GetInt32(ordinal);
                return Unsafe.As<int, T>(ref v);
            }

            if (typeof(T) == typeof(string))
            {
                var v = GetStringNullable(ordinal);
                return Unsafe.As<string?, T>(ref v);
            }

            if (typeof(T) == typeof(long))
            {
                var v = GetInt64(ordinal);
                return Unsafe.As<long, T>(ref v);
            }

            if (typeof(T) == typeof(bool))
            {
                var v = GetBoolean(ordinal);
                return Unsafe.As<bool, T>(ref v);
            }

            if (typeof(T) == typeof(double))
            {
                var v = GetDouble(ordinal);
                return Unsafe.As<double, T>(ref v);
            }

            EnsureMaterialized();
        }

        return SqlRowDecoder.Decode<T>(
            _connection.RowDecoder,
            _rowBuffer.WrittenMemory,
            ordinal,
            _columns[ordinal],
            copyReadOnlyMemory: true);
    }

    public TElement[]? GetArray<TElement>(int ordinal)
    {
        EnsureCurrent();
        EnsureMaterialized();
        return _connection.RowDecoder.DecodeArray<TElement>(
            _rowBuffer.WrittenMemory,
            ordinal,
            _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool GetBoolean(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeBooleanField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeBoolean(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public short GetInt16(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeInt16Field(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeInt16(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int GetInt32(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeInt32Field(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeInt32(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public long GetInt64(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeInt64Field(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeInt64(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public float GetFloat(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeFloatField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeFloat(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public double GetDouble(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeDoubleField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeDouble(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public decimal GetDecimal(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeDecimalField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeDecimal(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public string GetString(int ordinal) => GetStringNullable(ordinal)!;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private string? GetStringNullable(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return _connection.RowDecoder.DecodeStringField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeString(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Guid GetGuid(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeGuidField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeGuid(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public DateOnly GetDateOnly(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeDateOnlyField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeDateOnly(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public TimeOnly GetTimeOnly(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeTimeOnlyField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeTimeOnly(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public DateTime GetDateTime(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeDateTimeField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeDateTime(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public DateTimeOffset GetDateTimeOffset(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeDateTimeOffsetField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                ordinal,
                _columns[ordinal]);
        }

        return _connection.RowDecoder.DecodeDateTimeOffset(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal]);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public byte[] GetBytes(int ordinal)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            CheckOrdinal(ordinal);
            var len = _fieldLengths[ordinal];
            return MsSqlRowDecoder.DecodeBytesField(
                len < 0 ? default : _connection.Reader.ReceiveBuffer.AsSpan(_fieldOffsets[ordinal], len),
                len < 0,
                _columns[ordinal])!;
        }

        return _connection.RowDecoder.DecodeBytes(_rowBuffer.WrittenMemory, ordinal, _columns[ordinal])!;
    }

    internal void CopyCurrentTo(SqlRowPageCollectionBuilder builder)
    {
        EnsureCurrent();
        if (_currentIsZeroCopy)
        {
            var count = _columns.Length;
            var headerLength = sizeof(ushort) + (count << 2);
            var payloadBytes = 0;
            for (var i = 0; i < count; i++)
            {
                var len = _fieldLengths[i];
                if (len > 0)
                {
                    payloadBytes += len;
                }
            }

            var totalLength = headerLength + payloadBytes;
            var dest = builder.GetScratchSpan(totalLength);
            if (dest.Length >= totalLength)
            {
                WriteZeroCopyRowToSpan(dest, count, headerLength);
                builder.AdvanceScratch(totalLength);
                return;
            }

            EnsureMaterialized();
        }

        builder.Add(_rowBuffer.WrittenSpan);
    }

    private void WriteZeroCopyRowToSpan(Span<byte> dest, int count, int headerLength)
    {
        var receiveBuffer = _connection.Reader.ReceiveBuffer;
        BinaryPrimitives.WriteUInt16LittleEndian(dest, (ushort)count);
        var writePos = headerLength;
        var dirOffset = sizeof(ushort);
        for (var i = 0; i < count; i++)
        {
            var len = _fieldLengths[i];
            if (len < 0)
            {
                BinaryPrimitives.WriteInt32LittleEndian(
                    dest[dirOffset..],
                    (writePos - headerLength) | TdsRowBuffer.NullDirectoryFlag);
            }
            else
            {
                if (len > 0)
                {
                    receiveBuffer.AsSpan(_fieldOffsets[i], len).CopyTo(dest[writePos..]);
                    writePos += len;
                }

                BinaryPrimitives.WriteInt32LittleEndian(dest[dirOffset..], writePos - headerLength);
            }

            dirOffset += sizeof(int);
        }
    }

    private void EnsureMaterialized()
    {
        if (!_currentIsZeroCopy)
        {
            return;
        }

        var count = _columns.Length;
        var receiveBuffer = _connection.Reader.ReceiveBuffer;
        _rowBuffer.BeginRow(count);
        for (var i = 0; i < count; i++)
        {
            var len = _fieldLengths[i];
            if (len < 0)
            {
                _rowBuffer.WriteRowNull();
            }
            else
            {
                _rowBuffer.WriteRowValue(receiveBuffer.AsSpan(_fieldOffsets[i], len));
            }
        }

        _currentIsZeroCopy = false;
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return ValueTask.CompletedTask;
        }

        _hasCurrent = false;
        if (_completed && _gateReleased)
        {
            if (_error is not null and not OperationCanceledException)
            {
                return ValueTask.FromException(_error);
            }

            return ValueTask.CompletedTask;
        }

        return DisposeSlowAsync();
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask DisposeSlowAsync()
    {
        try
        {
            if (!_completed && !_connection.IsDisposed)
            {
                var activeAttention = _attention ?? _connection.TryGetActiveAttention();
                if (activeAttention is { IsCancellationRequested: true })
                {
                    _attention = activeAttention;
                    try
                    {
                        await DrainAttentionAndThrowAsync(activeAttention).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
                else if (!_preserveResultBoundaries)
                {
                    // Native row reader disposed before consuming the full response:
                    // send TDS ATTENTION and drain until acknowledged so the connection stays reusable.
                    var attention = _connection.TryTriggerCommandAttention(_commandId, CancellationToken.None);
                    if (attention is not null)
                    {
                        _attention = attention;
                        try
                        {
                            await DrainAttentionAndThrowAsync(attention).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                        }
                    }
                }
                else
                {
                    // Result reader (ADO.NET): drain remaining tokens/results without sending ATTENTION.
                    _resultEnded = false;
                    while (!_completed)
                    {
                        _resultEnded = false;
                        _ = await AdvanceTokensAsync(stopOnMetadata: false, skipRows: true)
                            .ConfigureAwait(false);
                    }
                }
            }
        }
        catch (Exception exception)
        {
            if (!_completed)
            {
                HandleFatalOrTerminalError(exception);
            }
        }
        finally
        {
            if (!_gateReleased)
            {
                CompleteClean(error: null);
            }
        }

        if (_error is not null and not OperationCanceledException)
        {
            ExceptionDispatchInfo.Capture(_error).Throw();
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void EnsureCurrent()
    {
        if (_disposed == 0 && !_connection.IsDisposed && _error is null && _hasCurrent)
        {
            return;
        }

        EnsureCurrentSlow();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void EnsureCurrentSlow()
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        ObjectDisposedException.ThrowIf(_connection.IsTransportClosed, _connection);
        ThrowIfError();
        if (!_hasCurrent)
        {
            throw new InvalidOperationException("ReadAsync must return true first.");
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void CheckOrdinal(int ordinal)
    {
        if ((uint)ordinal >= (uint)_columns.Length)
        {
            ThrowOrdinalOutOfRange();
        }
    }

    [DoesNotReturn]
    private static void ThrowOrdinalOutOfRange() =>
        throw new ArgumentOutOfRangeException("ordinal");

    private void ThrowIfError()
    {
        if (_error is not null)
        {
            ExceptionDispatchInfo.Capture(_error).Throw();
        }
    }
}
