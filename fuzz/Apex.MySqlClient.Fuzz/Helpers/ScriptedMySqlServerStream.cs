using System.Buffers.Binary;
using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Apex.MySqlClient.Internal;

namespace Apex.MySqlClient.Fuzz.Helpers;

internal enum ScriptedResponseKind : byte
{
    Rows = 0,
    EmptyRows = 1,
    MultiResult2 = 2,
    MultiResult3 = 3,
    Ok = 4,
    OkNoAutoCommit = 5,
    NonFatalError = 6,
    MidResultError = 7,
    RePrepareError = 8,
    FatalError = 9,
    TruncateHeader = 10,
    TruncateMidRow = 11,
    CorruptPacket = 12,
    RichTypedRows = 13,
    OkLargeAffectedRows = 14,
    AdoAllTypesRows = 15,
    MultiResultMixedOkAndRows = 16,
    OkMaxIntAffectedRows = 17,
    MultiResultLargeRows = 18,
}

internal readonly record struct ScriptedResponse(
    ScriptedResponseKind Kind,
    int RowCount = 2,
    int ColCount = 2,
    byte Variant = 0);

/// <summary>
/// Shared script & fault-injection coordinator used across all <see cref="ScriptedMySqlServerStream"/>
/// instances owned by a single fuzz-run pool, so pool-level calls (which may reuse any idle
/// connection or spin up a fresh one) deterministically consume the active operation's response plan.
/// </summary>
internal sealed class ScriptedServerCoordinator
{
    private readonly Lock _gate = new();
    private readonly Queue<ScriptedResponse> _script = new();
    private ScriptedResponse? _pendingPrepareFault;
    private ScriptedResponse? _pendingTxControlFault;
    private CancellationTokenSource? _pendingCancelCts;
    private int _cancelAfterReads;
    private bool _eofAfterCancel;

    internal void EnqueueResponse(ScriptedResponse response)
    {
        lock (_gate)
        {
            _script.Enqueue(response);
        }
    }

    internal void SetNextPrepareFault(ScriptedResponse? fault)
    {
        lock (_gate)
        {
            _pendingPrepareFault = fault;
        }
    }

    internal void SetNextTxControlFault(ScriptedResponse? fault)
    {
        lock (_gate)
        {
            _pendingTxControlFault = fault;
        }
    }

    internal void ArmMidReadCancel(CancellationTokenSource cts, int afterReads, bool eofAfterCancel)
    {
        lock (_gate)
        {
            _pendingCancelCts = cts;
            _cancelAfterReads = Math.Max(1, afterReads);
            _eofAfterCancel = eofAfterCancel;
        }
    }

    internal void ResetForNextStep()
    {
        lock (_gate)
        {
            _script.Clear();
            _pendingPrepareFault = null;
            _pendingTxControlFault = null;
            _pendingCancelCts = null;
            _cancelAfterReads = 0;
            _eofAfterCancel = false;
        }
    }

    internal ScriptedResponse DequeueOrDefault(ScriptedResponse fallback)
    {
        lock (_gate)
        {
            return _script.Count > 0 ? _script.Dequeue() : fallback;
        }
    }

    internal ScriptedResponse? TakePrepareFault()
    {
        lock (_gate)
        {
            var fault = _pendingPrepareFault;
            _pendingPrepareFault = null;
            return fault;
        }
    }

    internal ScriptedResponse? TakeTxControlFault()
    {
        lock (_gate)
        {
            var fault = _pendingTxControlFault;
            _pendingTxControlFault = null;
            return fault;
        }
    }

    internal bool TryTriggerReadCancel(out bool eofAfterCancel)
    {
        CancellationTokenSource? ctsToCancel = null;
        eofAfterCancel = false;
        lock (_gate)
        {
            if (_pendingCancelCts is not null && _cancelAfterReads > 0)
            {
                _cancelAfterReads--;
                if (_cancelAfterReads == 0)
                {
                    ctsToCancel = _pendingCancelCts;
                    _pendingCancelCts = null;
                    eofAfterCancel = _eofAfterCancel;
                }
            }
        }

        if (ctsToCancel is not null)
        {
            ctsToCancel.Cancel();
            return true;
        }

        return false;
    }
}

/// <summary>
/// Zero-socket, deterministic in-memory MySQL protocol server <see cref="Stream"/>.
/// Synchronously parses client command frames inside <see cref="Write(ReadOnlySpan{byte})"/> /
/// <see cref="WriteAsync(ReadOnlyMemory{byte}, CancellationToken)"/> and immediately enqueues
/// valid (or fuzz-faulted) MySQL response packet sequences with accurate sequence numbers,
/// transaction status tracking, prepared statement lifecycle tracking, fragmented chunk reads,
/// mid-read cancellation triggers, and tagged sentinel probe responses.
/// </summary>
internal sealed class ScriptedMySqlServerStream : Stream
{
    private const string SentinelPrefix = "SELECT /*APEX_SENTINEL:";

    private readonly Lock _ioGate = new();
    private readonly ScriptedServerCoordinator _coordinator;
    private readonly bool _deprecateEof;
    private readonly int[] _chunkPattern;
    private readonly bool _yieldOnAsyncIo;
    private readonly Socket? _socket;
    private readonly List<byte> _rxBuffer = new(256);
    private readonly List<byte> _txBuffer = new(1024);
    private readonly Dictionary<uint, (int ParamCount, int ColCount)> _statements = [];

    private int _txOffset;
    private int _chunkPatternIndex;
    private uint _nextStmtId;
    private bool _inTransaction;
    private bool _autoCommit = true;
    private bool _abortOnDrain;
    private bool _aborted;
    private bool _disposed;

    internal ScriptedMySqlServerStream(
        ScriptedServerCoordinator coordinator,
        bool deprecateEof,
        int[] chunkPattern,
        bool yieldOnAsyncIo = false,
        Socket? socket = null)
    {
        _coordinator = coordinator;
        _deprecateEof = deprecateEof;
        _chunkPattern = chunkPattern.Length > 0 ? chunkPattern : [4096];
        _yieldOnAsyncIo = yieldOnAsyncIo;
        _socket = socket;
    }

    internal int UnreadBytes
    {
        get
        {
            lock (_ioGate)
            {
                return _txBuffer.Count - _txOffset;
            }
        }
    }

    internal bool IsDisposed => Volatile.Read(ref _disposed);

    internal bool IsAborted => Volatile.Read(ref _aborted);

    internal int CommandsHandled { get; private set; }

    internal int ActiveServerStatements
    {
        get
        {
            lock (_ioGate)
            {
                return _statements.Count;
            }
        }
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.CompletedTask;
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);
        if (buffer.IsEmpty)
        {
            return 0;
        }

        if (_coordinator.TryTriggerReadCancel(out var eofAfterCancel) && eofAfterCancel)
        {
            lock (_ioGate)
            {
                _aborted = true;
            }

            return 0;
        }

        lock (_ioGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_aborted || (_socket is not null && !_socket.Connected))
            {
                _aborted = true;
                return 0;
            }

            var available = _txBuffer.Count - _txOffset;
            if (available <= 0)
            {
                if (_abortOnDrain)
                {
                    _aborted = true;
                }

                return 0;
            }

            var chunk = _chunkPattern[_chunkPatternIndex % _chunkPattern.Length];
            _chunkPatternIndex++;
            var toCopy = Math.Min(buffer.Length, Math.Min(chunk, available));
            CollectionsMarshal.AsSpan(_txBuffer).Slice(_txOffset, toCopy).CopyTo(buffer);
            _txOffset += toCopy;
            if (_txOffset == _txBuffer.Count)
            {
                _txBuffer.Clear();
                _txOffset = 0;
            }

            return toCopy;
        }
    }

    public override Task<int> ReadAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_yieldOnAsyncIo)
        {
            return ReadAsyncYielding(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        }

        return Task.FromResult(Read(buffer.AsSpan(offset, count)));
    }

    public override ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_yieldOnAsyncIo)
        {
            return ReadAsyncYielding(buffer, cancellationToken);
        }

        return ValueTask.FromResult(Read(buffer.Span));
    }

    private async ValueTask<int> ReadAsyncYielding(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        await Task.Yield();
        cancellationToken.ThrowIfCancellationRequested();
        return Read(buffer.Span);
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        lock (_ioGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_aborted || (_socket is not null && !_socket.Connected))
            {
                _aborted = true;
                throw new IOException("Simulated MySQL server transport abort.");
            }

            if (buffer.IsEmpty)
            {
                return;
            }

            _rxBuffer.AddRange(buffer);
            ProcessIncomingFrames();
        }
    }

    public override Task WriteAsync(
        byte[] buffer,
        int offset,
        int count,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Write(buffer.AsSpan(offset, count));
        return _yieldOnAsyncIo ? YieldAsync(cancellationToken).AsTask() : Task.CompletedTask;
    }

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Write(buffer.Span);
        return _yieldOnAsyncIo ? YieldAsync(cancellationToken) : ValueTask.CompletedTask;
    }

    private static async ValueTask YieldAsync(CancellationToken cancellationToken)
    {
        await Task.Yield();
        cancellationToken.ThrowIfCancellationRequested();
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        lock (_ioGate)
        {
            _disposed = true;
        }

        base.Dispose(disposing);
    }

    private MySqlServerStatus CurrentStatus =>
        (_autoCommit ? MySqlServerStatus.AutoCommit : MySqlServerStatus.None) |
        (_inTransaction ? MySqlServerStatus.InTransaction : MySqlServerStatus.None);

    private void ProcessIncomingFrames()
    {
        var offset = 0;
        var totalBytes = _rxBuffer.Count;
        while (totalBytes - offset >= MySqlProtocol.PacketHeaderLength)
        {
            var span = CollectionsMarshal.AsSpan(_rxBuffer);
            var header = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(offset, 4));
            var payloadLen = (int)(header & 0x00FF_FFFF);
            var seq = (byte)(header >> 24);
            var frameLen = MySqlProtocol.PacketHeaderLength + payloadLen;
            if (totalBytes - offset < frameLen)
            {
                break;
            }

            var payloadCopy = payloadLen == 0
                ? Array.Empty<byte>()
                : span.Slice(offset + MySqlProtocol.PacketHeaderLength, payloadLen).ToArray();
            offset += frameLen;
            HandleClientFrame(seq, payloadCopy);
        }

        if (offset > 0)
        {
            if (offset == _rxBuffer.Count)
            {
                _rxBuffer.Clear();
            }
            else
            {
                _rxBuffer.RemoveRange(0, offset);
            }
        }
    }

    private void HandleClientFrame(byte seq, ReadOnlySpan<byte> payload)
    {
        if (seq != 0)
        {
            throw new InvalidOperationException(
                $"MySQL protocol desync: client sent command packet with non-zero sequence {seq}.");
        }

        if (payload.IsEmpty)
        {
            throw new InvalidOperationException("MySQL protocol desync: client sent empty command payload.");
        }

        CommandsHandled++;
        var command = (MySqlCommand)payload[0];
        switch (command)
        {
            case MySqlCommand.Quit:
                return;

            case MySqlCommand.StatementClose:
                if (payload.Length >= 5)
                {
                    var closeId = BinaryPrimitives.ReadUInt32LittleEndian(payload[1..]);
                    _ = _statements.Remove(closeId);
                }

                // COM_STMT_CLOSE has no server reply in MySQL.
                return;

            case MySqlCommand.StatementReset:
                EnqueueFrame(1, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
                return;

            case MySqlCommand.Ping:
                HandlePing();
                return;

            case MySqlCommand.ResetConnection:
                HandleResetConnection();
                return;

            case MySqlCommand.Query:
                HandleQuery(Encoding.UTF8.GetString(payload[1..]));
                return;

            case MySqlCommand.StatementPrepare:
                HandleStatementPrepare(Encoding.UTF8.GetString(payload[1..]));
                return;

            case MySqlCommand.StatementExecute:
                HandleStatementExecute(payload[1..]);
                return;

            default:
                EnqueueFrame(1, BuildError(1047, "08S01", $"Unknown command 0x{(byte)command:X2}"));
                return;
        }
    }

    private void HandlePing()
    {
        var plan = _coordinator.DequeueOrDefault(new ScriptedResponse(ScriptedResponseKind.Ok));
        if (TryEmitControlFaultOrError(plan))
        {
            return;
        }

        EnqueueFrame(1, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
    }

    private void HandleResetConnection()
    {
        _inTransaction = false;
        _autoCommit = true;
        _statements.Clear();

        var plan = _coordinator.DequeueOrDefault(new ScriptedResponse(ScriptedResponseKind.Ok));
        if (TryEmitControlFaultOrError(plan))
        {
            return;
        }

        EnqueueFrame(1, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
    }

    private void HandleQuery(string sql)
    {
        if (TryParseSentinel(sql, out var nonce, out var isString))
        {
            EmitSentinelResponse(nonce, isString);
            return;
        }

        if (string.Equals(sql, "START TRANSACTION", StringComparison.OrdinalIgnoreCase))
        {
            if (_coordinator.TakeTxControlFault() is { } fault && TryEmitControlFaultOrError(fault))
            {
                return;
            }

            _inTransaction = true;
            EnqueueFrame(1, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
            return;
        }

        if (string.Equals(sql, "COMMIT", StringComparison.OrdinalIgnoreCase))
        {
            if (_coordinator.TakeTxControlFault() is { } fault && TryEmitControlFaultOrError(fault))
            {
                return;
            }

            _inTransaction = false;
            EnqueueFrame(1, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
            return;
        }

        if (string.Equals(sql, "ROLLBACK", StringComparison.OrdinalIgnoreCase))
        {
            _inTransaction = false;
            EnqueueFrame(1, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
            return;
        }

        if (sql.StartsWith("SET TRANSACTION ", StringComparison.OrdinalIgnoreCase))
        {
            if (_coordinator.TakeTxControlFault() is { } fault && TryEmitControlFaultOrError(fault))
            {
                return;
            }

            EnqueueFrame(1, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
            return;
        }

        if (sql.StartsWith("SET SESSION ", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(sql, "DO SLEEP(0)", StringComparison.OrdinalIgnoreCase))
        {
            EnqueueFrame(1, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
            return;
        }

        var plan = _coordinator.DequeueOrDefault(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 2));
        EmitCommandResponse(plan, binary: false);
    }

    private void HandleStatementPrepare(string sql)
    {
        if (_coordinator.TakePrepareFault() is { } fault && TryEmitControlFaultOrError(fault))
        {
            return;
        }

        var paramCount = 0;
        for (var i = 0; i < sql.Length; i++)
        {
            if (sql[i] == '?')
            {
                paramCount++;
            }
        }

        const int colCount = 2;
        var stmtId = ++_nextStmtId;
        _statements[stmtId] = (paramCount, colCount);

        byte seq = 1;
        EnqueueFrame(seq++, BuildPrepareOk(stmtId, colCount, (ushort)paramCount));
        if (paramCount > 0)
        {
            for (var i = 0; i < paramCount; i++)
            {
                EnqueueFrame(seq++, BuildColumnDef($"p{i}", MySqlType.Long));
            }

            if (!_deprecateEof)
            {
                EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
            }
        }

        for (var i = 0; i < colCount; i++)
        {
            EnqueueFrame(seq++, BuildColumnDef(i == 0 ? "id" : "val", i == 0 ? MySqlType.Long : MySqlType.VarString));
        }

        if (!_deprecateEof)
        {
            EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
        }
    }

    private void HandleStatementExecute(ReadOnlySpan<byte> body)
    {
        if (body.Length < 9)
        {
            EnqueueFrame(1, BuildError(1210, "HY000", "Malformed COM_STMT_EXECUTE."));
            return;
        }

        var stmtId = BinaryPrimitives.ReadUInt32LittleEndian(body);
        if (!_statements.ContainsKey(stmtId))
        {
            EnqueueFrame(1, BuildError(1243, "HY000", $"Unknown prepared statement handler ({stmtId})"));
            return;
        }

        var plan = _coordinator.DequeueOrDefault(new ScriptedResponse(ScriptedResponseKind.Rows, RowCount: 1, ColCount: 2));
        if (plan.Kind == ScriptedResponseKind.RePrepareError)
        {
            var code = (plan.Variant & 1) == 0 ? (ushort)1243 : (ushort)1615;
            if (code == 1243)
            {
                _ = _statements.Remove(stmtId);
            }

            EnqueueFrame(1, BuildError(code, "HY000", code == 1243 ? "Unknown statement" : "Needs re-prepare"));
            return;
        }

        EmitCommandResponse(plan, binary: true);
    }

    private void EmitSentinelResponse(int nonce, bool isString)
    {
        byte seq = 1;
        EnqueueFrame(seq++, [1]);
        EnqueueFrame(
            seq++,
            BuildColumnDef(
                "sentinel",
                isString ? MySqlType.VarString : MySqlType.Long,
                MySqlColumnFlags.NotNull,
                MySqlProtocol.Utf8Mb4Collation,
                isString ? 64u : 11u,
                0));
        if (!_deprecateEof)
        {
            EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
        }

        var payloadText = isString
            ? $"S:{nonce.ToString(CultureInfo.InvariantCulture)}"
            : nonce.ToString(CultureInfo.InvariantCulture);
        EnqueueFrame(seq++, BuildTextRow([Encoding.UTF8.GetBytes(payloadText)]));
        EnqueueResultTerminator(seq, CurrentStatus, 0);
    }

    private bool TryEmitControlFaultOrError(ScriptedResponse plan)
    {
        switch (plan.Kind)
        {
            case ScriptedResponseKind.NonFatalError:
                EmitNonFatalError(plan.Variant);
                return true;

            case ScriptedResponseKind.FatalError:
                EmitFatalError(plan.Variant);
                return true;

            case ScriptedResponseKind.TruncateHeader:
                EmitTruncatedHeader();
                return true;

            case ScriptedResponseKind.CorruptPacket:
                EnqueueFrame(1, [0x00, 0x01]);
                return true;

            default:
                return false;
        }
    }

    private void EmitCommandResponse(ScriptedResponse plan, bool binary)
    {
        byte seq = 1;
        switch (plan.Kind)
        {
            case ScriptedResponseKind.Rows:
                EmitResultSet(ref seq, binary, Math.Clamp(plan.RowCount, 0, 8), Math.Clamp(plan.ColCount, 1, 3), plan.Variant, moreResults: false);
                return;

            case ScriptedResponseKind.EmptyRows:
                EmitResultSet(ref seq, binary, rowCount: 0, colCount: Math.Clamp(plan.ColCount, 1, 2), plan.Variant, moreResults: false);
                return;

            case ScriptedResponseKind.MultiResult2:
                EmitMultiResult2(ref seq, binary, plan.RowCount, plan.Variant);
                return;

            case ScriptedResponseKind.MultiResult3:
                EnqueueFrame(seq++, BuildOk(1, 10, CurrentStatus | MySqlServerStatus.MoreResultsExist, 0, "ok1"));
                EmitResultSet(ref seq, binary, Math.Clamp(plan.RowCount, 1, 4), 2, plan.Variant, moreResults: true);
                EmitResultSet(ref seq, binary, 0, 1, plan.Variant, moreResults: false);
                return;

            case ScriptedResponseKind.Ok:
                EnqueueFrame(
                    seq,
                    BuildOk(
                        affected: (ulong)(plan.Variant & 0x0F),
                        lastId: (ulong)(plan.RowCount + 1),
                        status: CurrentStatus,
                        warnings: (ushort)((plan.Variant >> 4) & 0x03),
                        info: (plan.Variant & 0x40) != 0 ? "Rows matched: 1" : string.Empty));
                return;

            case ScriptedResponseKind.OkNoAutoCommit:
                _autoCommit = false;
                EnqueueFrame(seq, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
                return;

            case ScriptedResponseKind.NonFatalError:
            case ScriptedResponseKind.RePrepareError:
                EmitNonFatalError(plan.Variant);
                return;

            case ScriptedResponseKind.MidResultError:
                EmitMidResultError(ref seq, binary, plan.Variant);
                return;

            case ScriptedResponseKind.FatalError:
                EmitFatalError(plan.Variant);
                return;

            case ScriptedResponseKind.TruncateHeader:
                EmitTruncatedHeader();
                return;

            case ScriptedResponseKind.TruncateMidRow:
                EmitTruncatedMidRow(ref seq, binary);
                return;

            case ScriptedResponseKind.CorruptPacket:
                EmitCorruptPacket(ref seq, binary, plan.Variant);
                return;

            case ScriptedResponseKind.RichTypedRows:
                EmitRichResultSet(ref seq, binary, Math.Clamp(plan.RowCount, 1, 3), plan.Variant);
                return;

            case ScriptedResponseKind.OkLargeAffectedRows:
                {
                    var affected = (plan.Variant & 0x03) switch
                    {
                        0 => (ulong)int.MaxValue + 1UL,
                        1 => (ulong)int.MaxValue + 10_000UL + plan.Variant,
                        2 => 1UL << 40,
                        _ => (ulong)long.MaxValue,
                    };
                    EnqueueFrame(seq, BuildOk(affected, 1, CurrentStatus, 0, "large affected"));
                    return;
                }

            case ScriptedResponseKind.AdoAllTypesRows:
                EmitAdoAllTypesResultSet(ref seq, binary, Math.Clamp(plan.RowCount, 1, 3), plan.Variant, moreResults: false);
                return;

            case ScriptedResponseKind.MultiResultMixedOkAndRows:
                EmitMultiResultMixedOkAndRows(ref seq, binary, plan.RowCount, plan.Variant);
                return;

            case ScriptedResponseKind.OkMaxIntAffectedRows:
                EnqueueFrame(seq, BuildOk((ulong)int.MaxValue, 1, CurrentStatus, 0, string.Empty));
                return;

            case ScriptedResponseKind.MultiResultLargeRows:
                EmitMultiResultLargeRows(ref seq, binary, plan.RowCount, plan.Variant);
                return;

            default:
                EnqueueFrame(seq, BuildOk(0, 0, CurrentStatus, 0, string.Empty));
                return;
        }
    }

    private void EmitMultiResultMixedOkAndRows(ref byte seq, bool binary, int rowCount, byte variant)
    {
        var r1 = Math.Clamp(rowCount, 1, 3);
        switch (variant & 0x03)
        {
            case 0:
                EnqueueFrame(seq++, BuildOk(3, 1, CurrentStatus | MySqlServerStatus.MoreResultsExist, 0, string.Empty));
                EmitAdoAllTypesResultSet(ref seq, binary, r1, variant, moreResults: true);
                EnqueueFrame(seq++, BuildOk(5, 2, CurrentStatus, 0, string.Empty));
                break;
            case 1:
                EmitResultSet(ref seq, binary, 0, 2, variant, moreResults: true);
                EmitAdoAllTypesResultSet(ref seq, binary, r1, variant, moreResults: false);
                break;
            case 2:
                EnqueueFrame(seq++, BuildOk((ulong)int.MaxValue, 1, CurrentStatus | MySqlServerStatus.MoreResultsExist, 0, string.Empty));
                EnqueueFrame(seq++, BuildOk(2, 2, CurrentStatus, 0, string.Empty));
                break;
            default:
                EmitAdoAllTypesResultSet(ref seq, binary, r1, variant, moreResults: true);
                EmitResultSet(ref seq, binary, Math.Clamp(r1, 1, 2), 3, (byte)(variant + 1), moreResults: false);
                break;
        }
    }

    private void EmitMultiResultLargeRows(ref byte seq, bool binary, int rowCount, byte variant)
    {
        var r1 = Math.Clamp(rowCount + 2, 2, 7);
        var r2 = Math.Clamp((rowCount ^ 2) + 2, 2, 6);
        switch (variant & 0x03)
        {
            case 0:
                EmitResultSet(ref seq, binary, r1, 2, variant, moreResults: true);
                EmitResultSet(ref seq, binary, r2, 3, (byte)(variant + 1), moreResults: false);
                break;
            case 1:
                EmitResultSet(ref seq, binary, 0, 2, variant, moreResults: true);
                EmitResultSet(ref seq, binary, r1, 1, variant, moreResults: true);
                EmitResultSet(ref seq, binary, r2, 3, (byte)(variant + 2), moreResults: false);
                break;
            case 2:
                EmitResultSet(ref seq, binary, r1, 1, variant, moreResults: true);
                EmitResultSet(ref seq, binary, 0, 2, variant, moreResults: true);
                EmitResultSet(ref seq, binary, r2, 2, variant, moreResults: false);
                break;
            default:
                EmitAdoAllTypesResultSet(ref seq, binary, Math.Clamp(rowCount, 2, 4), variant, moreResults: true);
                EmitResultSet(ref seq, binary, r2, 1, variant, moreResults: false);
                break;
        }
    }

    private void EmitAdoAllTypesResultSet(ref byte seq, bool binary, int rowCount, byte variant, bool moreResults)
    {
        const int colCount = 16;
        var status = moreResults
            ? CurrentStatus | MySqlServerStatus.MoreResultsExist
            : CurrentStatus;
        EnqueueFrame(seq++, [colCount]);
        EnqueueFrame(seq++, BuildColumnDef("b_bool", MySqlType.Tiny, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 1, 0));
        EnqueueFrame(seq++, BuildColumnDef("u_byte", MySqlType.Tiny, MySqlColumnFlags.Unsigned, MySqlProtocol.Utf8Mb4Collation, 3, 0));
        EnqueueFrame(seq++, BuildColumnDef("i_short", MySqlType.Short, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 6, 0));
        EnqueueFrame(seq++, BuildColumnDef("i_int", MySqlType.Long, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 11, 0));
        EnqueueFrame(seq++, BuildColumnDef("i_long", MySqlType.LongLong, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 20, 0));
        EnqueueFrame(seq++, BuildColumnDef("f_single", MySqlType.Float, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 12, 31));
        EnqueueFrame(seq++, BuildColumnDef("f_double", MySqlType.Double, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 22, 31));
        EnqueueFrame(seq++, BuildColumnDef("n_dec", MySqlType.NewDecimal, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 16, 4));
        EnqueueFrame(seq++, BuildColumnDef("d_dt", MySqlType.DateTime, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 19, 0));
        EnqueueFrame(seq++, BuildColumnDef("g_guid", MySqlType.VarString, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 36, 0));
        EnqueueFrame(seq++, BuildColumnDef("c_char", MySqlType.VarString, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 4, 0));
        EnqueueFrame(seq++, BuildColumnDef("bin_blob", MySqlType.Blob, MySqlColumnFlags.Binary, 63, 255, 0));
        EnqueueFrame(seq++, BuildColumnDef("s_nullable", MySqlType.VarString, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 64, 0));
        EnqueueFrame(seq++, BuildColumnDef("b_nullable", MySqlType.Blob, MySqlColumnFlags.Binary, 63, 64, 0));
        EnqueueFrame(seq++, BuildColumnDef("d_date", MySqlType.Date, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 10, 0));
        EnqueueFrame(seq++, BuildColumnDef("t_time", MySqlType.Time, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 10, 0));

        if (!_deprecateEof)
        {
            EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
        }

        byte[] blobData = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, (byte)(variant & 0xFF)];
        byte[] optBlobData = [0x10, 0x20, 0x30, 0x40];
        var strData = $"hello-world-{(variant & 0x0F).ToString(CultureInfo.InvariantCulture)}";
        var charStr = ((char)('A' + (variant % 26))).ToString();

        Span<byte> bitmap = stackalloc byte[3];
        for (var r = 0; r < rowCount; r++)
        {
            var nullStr = ((r + variant) & 1) == 1;
            var nullBlob = ((r + (variant >> 1)) & 1) == 1;
            var boolVal = (r & 1) == 0;
            if (binary)
            {
                var w = new MySqlPayloadWriter();
                try
                {
                    w.WriteByte(0x00);
                    // 16 columns -> (16 + 9) / 8 = 3 null-bitmap bytes
                    bitmap.Clear();
                    if (nullStr)
                    {
                        bitmap[(12 + 2) >> 3] |= (byte)(1 << ((12 + 2) & 7));
                    }

                    if (nullBlob)
                    {
                        bitmap[(13 + 2) >> 3] |= (byte)(1 << ((13 + 2) & 7));
                    }

                    w.WriteBytes(bitmap);
                    w.WriteByte(boolVal ? (byte)1 : (byte)0); // b_bool (Tiny)
                    w.WriteByte((byte)(42 + r)); // u_byte (Tiny unsigned)
                    w.WriteUInt16((ushort)(1200 + r)); // i_short
                    w.WriteInt32(100_000 + r); // i_int
                    w.WriteInt64(9_000_000_000L + r); // i_long
                    w.WriteInt32(BitConverter.SingleToInt32Bits(1.5f + r)); // f_single
                    w.WriteInt64(BitConverter.DoubleToInt64Bits(2.25d + r)); // f_double
                    w.WriteLengthEncodedString("123.4500"); // n_dec
                    // d_dt (7 bytes)
                    w.WriteByte(7);
                    w.WriteUInt16(2025);
                    w.WriteByte(6);
                    w.WriteByte((byte)(15 + r));
                    w.WriteByte(10);
                    w.WriteByte(20);
                    w.WriteByte(30);
                    w.WriteLengthEncodedString("12345678-1234-1234-1234-123456789abc"); // g_guid
                    w.WriteLengthEncodedString(charStr); // c_char
                    w.WriteLengthEncodedBytes(blobData); // bin_blob
                    if (!nullStr)
                    {
                        w.WriteLengthEncodedString(strData); // s_nullable
                    }

                    if (!nullBlob)
                    {
                        w.WriteLengthEncodedBytes(optBlobData); // b_nullable
                    }

                    // d_date (4 bytes)
                    w.WriteByte(4);
                    w.WriteUInt16(2025);
                    w.WriteByte(6);
                    w.WriteByte((byte)(15 + r));
                    // t_time (8 bytes)
                    w.WriteByte(8);
                    w.WriteByte(0);
                    w.WriteUInt32(0);
                    w.WriteByte(1);
                    w.WriteByte(2);
                    w.WriteByte(3);

                    EnqueueFrame(seq++, w.WrittenSpan);
                }
                finally
                {
                    w.Release();
                }
            }
            else
            {
                EnqueueFrame(
                    seq++,
                    BuildTextRow(
                    [
                        boolVal ? "1"u8.ToArray() : "0"u8.ToArray(),
                        Encoding.UTF8.GetBytes((42 + r).ToString(CultureInfo.InvariantCulture)),
                        Encoding.UTF8.GetBytes((1200 + r).ToString(CultureInfo.InvariantCulture)),
                        Encoding.UTF8.GetBytes((100_000 + r).ToString(CultureInfo.InvariantCulture)),
                        Encoding.UTF8.GetBytes((9_000_000_000L + r).ToString(CultureInfo.InvariantCulture)),
                        Encoding.UTF8.GetBytes((1.5f + r).ToString(CultureInfo.InvariantCulture)),
                        Encoding.UTF8.GetBytes((2.25d + r).ToString(CultureInfo.InvariantCulture)),
                        "123.4500"u8.ToArray(),
                        Encoding.UTF8.GetBytes($"2025-06-{(15 + r).ToString(CultureInfo.InvariantCulture)} 10:20:30"),
                        "12345678-1234-1234-1234-123456789abc"u8.ToArray(),
                        Encoding.UTF8.GetBytes(charStr),
                        blobData,
                        nullStr ? null : Encoding.UTF8.GetBytes(strData),
                        nullBlob ? null : optBlobData,
                        Encoding.UTF8.GetBytes($"2025-06-{(15 + r).ToString(CultureInfo.InvariantCulture)}"),
                        "01:02:03"u8.ToArray(),
                    ]));
            }
        }

        EnqueueResultTerminator(seq++, status, 0);
    }

    private void EmitMultiResult2(ref byte seq, bool binary, int rowCount, byte variant)
    {
        var r1 = Math.Clamp(rowCount, 1, 4);
        var r2 = Math.Clamp((rowCount ^ 3) & 0x03, 1, 3);
        switch (variant & 0x03)
        {
            case 0:
                EmitResultSet(ref seq, binary, r1, 2, variant, moreResults: true);
                EmitResultSet(ref seq, binary, r2, 1, (byte)(variant + 1), moreResults: false);
                break;
            case 1:
                EmitResultSet(ref seq, binary, r1, 1, variant, moreResults: true);
                EnqueueFrame(seq++, BuildOk(3, 99, CurrentStatus, 1, "done"));
                break;
            case 2:
                EnqueueFrame(seq++, BuildOk(2, 7, CurrentStatus | MySqlServerStatus.MoreResultsExist, 0, string.Empty));
                EmitResultSet(ref seq, binary, r2, 2, variant, moreResults: false);
                break;
            default:
                EmitResultSet(ref seq, binary, 0, 2, variant, moreResults: true);
                EmitResultSet(ref seq, binary, r1, 2, variant, moreResults: false);
                break;
        }
    }

    private void EmitResultSet(
        ref byte seq,
        bool binary,
        int rowCount,
        int colCount,
        byte variant,
        bool moreResults)
    {
        var status = moreResults
            ? CurrentStatus | MySqlServerStatus.MoreResultsExist
            : CurrentStatus;

        EnqueueFrame(seq++, [(byte)colCount]);
        for (var c = 0; c < colCount; c++)
        {
            var (name, type, flags, charset, decimals) = c switch
            {
                0 => ("id", MySqlType.Long, MySqlColumnFlags.None, (ushort)MySqlProtocol.Utf8Mb4Collation, (byte)0),
                1 => ("name", MySqlType.VarString, MySqlColumnFlags.None, (ushort)MySqlProtocol.Utf8Mb4Collation, (byte)0),
                _ => ("amount", MySqlType.NewDecimal, MySqlColumnFlags.None, (ushort)MySqlProtocol.Utf8Mb4Collation, (byte)2),
            };
            EnqueueFrame(seq++, BuildColumnDef(name, type, flags, charset, 64, decimals));
        }

        if (!_deprecateEof)
        {
            EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
        }

        for (var r = 0; r < rowCount; r++)
        {
            var nullSecond = colCount >= 2 && ((variant + r) & 0x03) == 3;
            if (binary)
            {
                EnqueueFrame(seq++, BuildSimpleBinaryRow(colCount, r + 1 + variant, nullSecond));
            }
            else
            {
                var cells = new byte[]?[colCount];
                cells[0] = Encoding.UTF8.GetBytes((r + 1 + variant).ToString(CultureInfo.InvariantCulture));
                if (colCount >= 2)
                {
                    cells[1] = nullSecond ? null : Encoding.UTF8.GetBytes($"row-{r.ToString(CultureInfo.InvariantCulture)}");
                }

                if (colCount >= 3)
                {
                    cells[2] = Encoding.UTF8.GetBytes($"{(r + 1).ToString(CultureInfo.InvariantCulture)}.25");
                }

                EnqueueFrame(seq++, BuildTextRow(cells));
            }
        }

        EnqueueResultTerminator(seq++, status, 0);
    }

    private void EmitRichResultSet(ref byte seq, bool binary, int rowCount, byte variant)
    {
        const int colCount = 5;
        EnqueueFrame(seq++, [colCount]);
        EnqueueFrame(seq++, BuildColumnDef("id", MySqlType.Long));
        EnqueueFrame(seq++, BuildColumnDef("txt", MySqlType.VarString));
        EnqueueFrame(seq++, BuildColumnDef("dec", MySqlType.NewDecimal, MySqlColumnFlags.None, MySqlProtocol.Utf8Mb4Collation, 16, 4));
        EnqueueFrame(seq++, BuildColumnDef("dt", MySqlType.DateTime));
        EnqueueFrame(seq++, BuildColumnDef("tm", MySqlType.Time));
        if (!_deprecateEof)
        {
            EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
        }

        var longText = new string((char)('a' + (variant % 26)), 180);
        for (var r = 0; r < rowCount; r++)
        {
            var isNullTxt = (r & 1) == 1;
            if (binary)
            {
                var w = new MySqlPayloadWriter();
                try
                {
                    w.WriteByte(0x00);
                    byte bitmap = isNullTxt ? (byte)(1 << (1 + 2)) : (byte)0;
                    w.WriteByte(bitmap);
                    w.WriteInt32(1000 + r);
                    if (!isNullTxt)
                    {
                        w.WriteLengthEncodedString(longText);
                    }

                    w.WriteLengthEncodedString("12345.6789");
                    w.WriteByte(7);
                    w.WriteUInt16(2025);
                    w.WriteByte(6);
                    w.WriteByte(15);
                    w.WriteByte(10);
                    w.WriteByte(20);
                    w.WriteByte(30);
                    w.WriteByte(8);
                    w.WriteByte(0);
                    w.WriteUInt32(0);
                    w.WriteByte(1);
                    w.WriteByte(2);
                    w.WriteByte(3);
                    EnqueueFrame(seq++, w.WrittenSpan);
                }
                finally
                {
                    w.Release();
                }
            }
            else
            {
                EnqueueFrame(
                    seq++,
                    BuildTextRow(
                    [
                        Encoding.UTF8.GetBytes((1000 + r).ToString(CultureInfo.InvariantCulture)),
                        isNullTxt ? null : Encoding.UTF8.GetBytes(longText),
                        "12345.6789"u8.ToArray(),
                        "2025-06-15 10:20:30"u8.ToArray(),
                        "01:02:03"u8.ToArray(),
                    ]));
            }
        }

        EnqueueResultTerminator(seq++, CurrentStatus, 0);
    }

    private void EmitMidResultError(ref byte seq, bool binary, byte variant)
    {
        EnqueueFrame(seq++, [1]);
        EnqueueFrame(seq++, BuildColumnDef("id", MySqlType.Long));
        if (!_deprecateEof)
        {
            EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
        }

        if (binary)
        {
            EnqueueFrame(seq++, BuildSimpleBinaryRow(1, 1, nullSecond: false));
        }
        else
        {
            EnqueueFrame(seq++, BuildTextRow(["1"u8.ToArray()]));
        }

        var code = (variant & 1) == 0 ? (ushort)1317 : (ushort)1062;
        var state = code == 1317 ? "70100" : "23000";
        EnqueueFrame(seq++, BuildError(code, state, "Simulated mid-result error"));
    }

    private void EmitNonFatalError(byte variant)
    {
        var (code, state, msg) = (variant & 0x03) switch
        {
            0 => ((ushort)1064, "42000", "SQL syntax error"),
            1 => ((ushort)1062, "23000", "Duplicate entry"),
            2 => ((ushort)1317, "70100", "Query execution was interrupted"),
            _ => ((ushort)1213, "40001", "Deadlock found"),
        };
        EnqueueFrame(1, BuildError(code, state, msg));
    }

    private void EmitFatalError(byte variant)
    {
        var (code, msg) = (variant & 0x03) switch
        {
            0 => ((ushort)2006, "MySQL server has gone away"),
            1 => ((ushort)2013, "Lost connection to MySQL server"),
            _ => ((ushort)1053, "Server shutdown in progress"),
        };
        EnqueueFrame(1, BuildError(code, "08S01", msg));
    }

    private void EmitTruncatedHeader()
    {
        _txBuffer.Add(0x05);
        _txBuffer.Add(0x00);
        _abortOnDrain = true;
    }

    private void EmitTruncatedMidRow(ref byte seq, bool binary)
    {
        EnqueueFrame(seq++, [1]);
        EnqueueFrame(seq++, BuildColumnDef("id", MySqlType.Long));
        if (!_deprecateEof)
        {
            EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
        }

        Span<byte> hdr = stackalloc byte[4];
        MySqlPacketReader.WriteHeader(hdr, 12, seq++);
        _txBuffer.AddRange(hdr);
        _txBuffer.Add(binary ? (byte)0x00 : (byte)0x05);
        _txBuffer.Add(0x00);
        _txBuffer.Add(0x41);
        _abortOnDrain = true;
    }

    private void EmitCorruptPacket(ref byte seq, bool binary, byte variant)
    {
        switch (variant & 0x03)
        {
            case 0:
                EnqueueFrame(seq++, [0xFC, 0x00, 0x00]);
                break;
            case 1:
                EnqueueFrame(seq++, [1]);
                EnqueueFrame(seq++, [0x03, (byte)'d', (byte)'e', (byte)'f']);
                break;
            default:
                EnqueueFrame(seq++, [1]);
                EnqueueFrame(seq++, BuildColumnDef("id", MySqlType.Long));
                if (!_deprecateEof)
                {
                    EnqueueFrame(seq++, BuildEof(CurrentStatus, 0));
                }

                EnqueueFrame(seq++, binary ? [0x99, 0x00] : [0x09, (byte)'a', (byte)'b']);
                break;
        }
    }

    private void EnqueueResultTerminator(byte seq, MySqlServerStatus status, ushort warnings)
    {
        if (_deprecateEof)
        {
            var payload = BuildOk(0, 0, status, warnings, string.Empty);
            payload[0] = MySqlProtocol.EofHeader;
            EnqueueFrame(seq, payload);
        }
        else
        {
            EnqueueFrame(seq, BuildEof(status, warnings));
        }
    }

    private void EnqueueFrame(byte sequence, ReadOnlySpan<byte> payload)
    {
        Span<byte> header = stackalloc byte[MySqlProtocol.PacketHeaderLength];
        MySqlPacketReader.WriteHeader(header, payload.Length, sequence);
        _txBuffer.AddRange(header);
        if (!payload.IsEmpty)
        {
            _txBuffer.AddRange(payload);
        }
    }

    private static bool TryParseSentinel(string sql, out int nonce, out bool isString)
    {
        nonce = 0;
        isString = false;
        if (!sql.StartsWith(SentinelPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        var rest = sql.AsSpan(SentinelPrefix.Length);
        var colon = rest.IndexOf(':');
        if (colon <= 0)
        {
            return false;
        }

        if (!int.TryParse(rest[..colon], NumberStyles.Integer, CultureInfo.InvariantCulture, out nonce))
        {
            return false;
        }

        var afterColon = rest[(colon + 1)..];
        var end = afterColon.IndexOf("*/", StringComparison.Ordinal);
        if (end <= 0)
        {
            return false;
        }

        isString = afterColon[..end].SequenceEqual("1");
        return true;
    }

    private static byte[] BuildSimpleBinaryRow(int colCount, int idValue, bool nullSecond)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            w.WriteByte(0x00);
            var bitmapLen = (colCount + 9) / 8;
            Span<byte> bitmap = stackalloc byte[4];
            var slice = bitmap[..bitmapLen];
            slice.Clear();
            if (nullSecond && colCount >= 2)
            {
                slice[(1 + 2) >> 3] |= (byte)(1 << ((1 + 2) & 7));
            }

            w.WriteBytes(slice);
            w.WriteInt32(idValue);
            if (colCount >= 2 && !nullSecond)
            {
                w.WriteLengthEncodedString($"bin-{idValue.ToString(CultureInfo.InvariantCulture)}");
            }

            if (colCount >= 3)
            {
                w.WriteLengthEncodedString($"{idValue.ToString(CultureInfo.InvariantCulture)}.50");
            }

            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildOk(
        ulong affected,
        ulong lastId,
        MySqlServerStatus status,
        ushort warnings,
        string info)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            w.WriteByte(MySqlProtocol.OkHeader);
            w.WriteLengthEncodedInteger(affected);
            w.WriteLengthEncodedInteger(lastId);
            w.WriteUInt16((ushort)status);
            w.WriteUInt16(warnings);
            if (info.Length > 0)
            {
                w.WriteUtf8(info);
            }

            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildEof(MySqlServerStatus status, ushort warnings)
    {
        var buf = new byte[5];
        buf[0] = MySqlProtocol.EofHeader;
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(1), warnings);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(3), (ushort)status);
        return buf;
    }

    private static byte[] BuildError(ushort code, string sqlState, string message)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            w.WriteByte(MySqlProtocol.ErrorHeader);
            w.WriteUInt16(code);
            w.WriteByte((byte)'#');
            w.WriteUtf8(sqlState);
            w.WriteUtf8(message);
            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildColumnDef(
        string name,
        MySqlType type,
        MySqlColumnFlags flags = MySqlColumnFlags.None,
        ushort charset = MySqlProtocol.Utf8Mb4Collation,
        uint columnLength = 11,
        byte decimals = 0)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            w.WriteLengthEncodedString("def");
            w.WriteLengthEncodedString("test");
            w.WriteLengthEncodedString("t");
            w.WriteLengthEncodedString("t");
            w.WriteLengthEncodedString(name);
            w.WriteLengthEncodedString(name);
            w.WriteLengthEncodedInteger(12);
            w.WriteUInt16(charset);
            w.WriteUInt32(columnLength);
            w.WriteByte((byte)type);
            w.WriteUInt16((ushort)flags);
            w.WriteByte(decimals);
            w.WriteUInt16(0);
            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildPrepareOk(uint stmtId, ushort columnCount, ushort parameterCount)
    {
        var payload = new byte[12];
        payload[0] = MySqlProtocol.OkHeader;
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(1), stmtId);
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(5), columnCount);
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(7), parameterCount);
        payload[9] = 0;
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(10), 0);
        return payload;
    }

    private static byte[] BuildTextRow(byte[]?[] values)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            foreach (var v in values)
            {
                if (v is null)
                {
                    w.WriteByte(MySqlProtocol.NullHeader);
                }
                else
                {
                    w.WriteLengthEncodedBytes(v);
                }
            }

            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }
}
