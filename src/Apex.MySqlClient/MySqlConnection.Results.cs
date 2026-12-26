using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MySqlClient;

public sealed partial class MySqlConnection
{
    /// <summary>
    /// Reads every result set produced by one command. MySQL chains additional result sets with
    /// the <see cref="MySqlServerStatus.MoreResultsExist"/> flag, which maps onto
    /// <see cref="SqlRowSet.Next"/>.
    /// </summary>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ReadResultsAsync(
        bool binary,
        CancellationToken cancellationToken)
    {
        var first = await ReadResultSetRowSetAsync(binary, cancellationToken).ConfigureAwait(false);
        if ((_status & MySqlServerStatus.MoreResultsExist) == 0)
        {
            return first;
        }

        List<SqlRowSet> results = [first];
        while (true)
        {
            results.Add(await ReadResultSetRowSetAsync(binary, cancellationToken).ConfigureAwait(false));
            if ((_status & MySqlServerStatus.MoreResultsExist) == 0)
            {
                break;
            }
        }

        return BuildRowSetChain(results);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlRowSet> ReadResultSetRowSetAsync(
        bool binary,
        CancellationToken cancellationToken)
    {
        int columnCount;
        using (var packet =
          await _reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var header = ReadResultHeader(packet.Span);
            if (header.IsLocalInfile)
            {
                await HandleLocalInfilePacketAsync(packet.Span, packet.Sequence, cancellationToken)
                  .ConfigureAwait(false);
                var affected = _lastCommandInfo.AffectedRows;
                var info = _lastCommandInfo.Info;
                return affected == 0 && info.Length == 0
                  ? SqlRowSet.Empty
                  : new SqlRowSet([], Array.Empty<SqlRow>(), affected, info);
            }

            if (header.IsCompletion)
            {
                _lastColumns = Array.Empty<MySqlColumnMetadata>();
                return header.AffectedRows == 0 && header.Info.Length == 0
                  ? SqlRowSet.Empty
                  : new SqlRowSet([], Array.Empty<SqlRow>(), header.AffectedRows, header.Info);
            }

            columnCount = header.ColumnCount;
        }

        var decoder = await ReadColumnDefinitionsAsync(
          columnCount,
          binary,
          cancellationToken).ConfigureAwait(false);
        _rowBuilder.Reset();
        try
        {
            while (true)
            {
                using var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                if (TryCompleteResultSet(packet.Span))
                {
                    break;
                }

                decoder.ValidateRow(packet.Span);
                _rowBuilder.Add(packet.Span);
            }

            var rowSet = _rowBuilder.BuildRowSet(decoder.Context, 0, string.Empty);
            _rowBuilder.Reset();
            return rowSet;
        }
        catch
        {
            _rowBuilder.Reset();
            throw;
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<SqlCommandResult> ReadNonQueryResultsAsync(
        bool binary,
        CancellationToken cancellationToken)
    {
        var (firstAffected, firstInfo) = await ReadSingleNonQueryResultAsync(binary, cancellationToken)
            .ConfigureAwait(false);
        while ((_status & MySqlServerStatus.MoreResultsExist) != 0)
        {
            _ = await ReadSingleNonQueryResultAsync(binary, cancellationToken).ConfigureAwait(false);
        }

        return new SqlCommandResult(
            firstAffected,
            firstInfo,
            _lastCommandInfo.LastInsertId,
            (uint)_lastCommandInfo.Status,
            _lastCommandInfo.WarningCount);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<(long AffectedRows, string Info)> ReadSingleNonQueryResultAsync(
        bool binary,
        CancellationToken cancellationToken)
    {
        int columnCount;
        using (var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var header = ReadResultHeader(packet.Span);
            if (header.IsLocalInfile)
            {
                await HandleLocalInfilePacketAsync(packet.Span, packet.Sequence, cancellationToken)
                  .ConfigureAwait(false);
                return (_lastCommandInfo.AffectedRows, _lastCommandInfo.Info);
            }

            if (header.IsCompletion)
            {
                _lastColumns = Array.Empty<MySqlColumnMetadata>();
                return (header.AffectedRows, header.Info);
            }

            columnCount = header.ColumnCount;
        }

        var decoder = await ReadColumnDefinitionsAsync(
          columnCount,
          binary,
          cancellationToken).ConfigureAwait(false);
        while (true)
        {
            using var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (TryCompleteResultSet(packet.Span))
            {
                break;
            }

            decoder.ValidateRow(packet.Span);
        }

        return (0, string.Empty);
    }

    private async ValueTask<TState> ReadCollectedResultsAsync<TState>(
        TState state,
        Action<TState, SqlRow> collector,
        CancellationToken cancellationToken)
    {
        var collect = true;
        ExceptionDispatchInfo? collectorError = null;
        while (true)
        {
            collectorError = await ReadCollectedResultSetAsync(
                state,
                collector,
                collect,
                collectorError,
                cancellationToken).ConfigureAwait(false);
            if ((_status & MySqlServerStatus.MoreResultsExist) == 0)
            {
                collectorError?.Throw();
                return state;
            }

            collect = false;
        }
    }

    private async ValueTask<ExceptionDispatchInfo?> ReadCollectedResultSetAsync<TState>(
        TState state,
        Action<TState, SqlRow> collector,
        bool collect,
        ExceptionDispatchInfo? collectorError,
        CancellationToken cancellationToken)
    {
        int columnCount;
        using (var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var header = ReadResultHeader(packet.Span);
            if (header.IsLocalInfile)
            {
                await HandleLocalInfilePacketAsync(packet.Span, packet.Sequence, cancellationToken)
                    .ConfigureAwait(false);
                return collectorError;
            }

            if (header.IsCompletion)
            {
                _lastColumns = Array.Empty<MySqlColumnMetadata>();
                return collectorError;
            }

            columnCount = header.ColumnCount;
        }

        var decoder = await ReadColumnDefinitionsAsync(
            columnCount,
            binary: true,
            cancellationToken).ConfigureAwait(false);
        var context = decoder.Context;
        while (true)
        {
            using var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (TryCompleteResultSet(packet.Span))
            {
                return collectorError;
            }

            decoder.ValidateRow(packet.Span);
            if (collect && collectorError is null)
            {
                try
                {
                    collector(
                        state,
                        new SqlRow(context, packet.Memory));
                }
                catch (Exception exception)
                {
                    collectorError = ExceptionDispatchInfo.Capture(exception);
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ValueTask<MySqlRowDecoder> ReadColumnDefinitionsAsync(
        int columnCount,
        bool binary,
        CancellationToken cancellationToken)
    {
        var shapes = _resultShapes ??= new MySqlResultShapeCache(_strings, _options.ZeroDateBehavior);
        shapes.Begin();
        var i = 0;
        while (i < columnCount && _reader.TryPeek(out var packet, out var totalLength))
        {
            var span = packet.Span;
            if (MySqlPackets.IsError(span))
            {
                _reader.Consume(totalLength);
                throw ReadCommandError(span);
            }

            shapes.Append(span);
            _reader.Consume(totalLength);
            i++;
        }

        if (i == columnCount)
        {
            if (columnCount == 0 || DeprecateEof)
            {
                var decoder = shapes.Complete(columnCount, binary);
                _lastColumns = decoder.Metadata;
                return new ValueTask<MySqlRowDecoder>(decoder);
            }

            if (_reader.TryPeek(out var eofPacket, out var eofTotalLength))
            {
                var eofSpan = eofPacket.Span;
                _reader.Consume(eofTotalLength);
                EnsureEndOfMetadata(eofSpan);
                var decoder = shapes.Complete(columnCount, binary);
                _lastColumns = decoder.Metadata;
                return new ValueTask<MySqlRowDecoder>(decoder);
            }
        }

        return ReadColumnDefinitionsRemainingAsync(shapes, i, columnCount, binary, cancellationToken);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<MySqlRowDecoder> ReadColumnDefinitionsRemainingAsync(
        MySqlResultShapeCache shapes,
        int startIndex,
        int columnCount,
        bool binary,
        CancellationToken cancellationToken)
    {
        for (var i = startIndex; i < columnCount; i++)
        {
            using var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (MySqlPackets.IsError(packet.Span))
            {
                throw ReadCommandError(packet.Span);
            }

            shapes.Append(packet.Span);
        }

        if (columnCount > 0 && !DeprecateEof)
        {
            using var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            EnsureEndOfMetadata(packet.Span);
        }

        var decoder = shapes.Complete(columnCount, binary);
        _lastColumns = decoder.Metadata;
        return decoder;
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask SkipMetadataPacketsAsync(
        int count,
        CancellationToken cancellationToken)
    {
        for (var i = 0; i < count; i++)
        {
            if (_reader.TryPeek(out var peeked, out var totalLength))
            {
                var span = peeked.Span;
                _reader.Consume(totalLength);
                if (MySqlPackets.IsError(span))
                {
                    throw ReadCommandError(span);
                }

                continue;
            }

            using var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (MySqlPackets.IsError(packet.Span))
            {
                throw ReadCommandError(packet.Span);
            }
        }

        if (count > 0 && !DeprecateEof)
        {
            using var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            EnsureEndOfMetadata(packet.Span);
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<MySqlStatement> ReadPrepareResponseAsync(
        string sql,
        CancellationToken cancellationToken)
    {
        uint statementId;
        int columnCount;
        int parameterCount;
        using (var packet =
          await _reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            (statementId, columnCount, parameterCount) = ReadPrepareOk(packet.Span);
        }

        if (parameterCount > 0)
        {
            await SkipMetadataPacketsAsync(parameterCount, cancellationToken).ConfigureAwait(false);
        }

        if (columnCount > 0)
        {
            await SkipMetadataPacketsAsync(columnCount, cancellationToken).ConfigureAwait(false);
        }

        return new MySqlStatement(statementId, sql, parameterCount, []);
    }

    private ValueTask HandleLocalInfilePacketAsync(
        ReadOnlySpan<byte> payload,
        byte sequence,
        CancellationToken cancellationToken)
    {
        if (!_options.AllowLoadLocalInfile)
        {
            // The client did not advertise CLIENT_LOCAL_FILES, so a 0xFB reply violates the
            // negotiated protocol. Never write onto _writer from the receive path (which would
            // race with pipelined sends and corrupt wire framing); invalidate and fail instead.
            NotSupportedException error = new(
              "The MySQL server requested LOCAL INFILE, but AllowLoadLocalInfile is disabled.");
            Invalidate(error);
            throw error;
        }

        var fileName = s_utf8.GetString(payload[1..]);
        return HandleLocalInfileAsync(fileName, sequence, cancellationToken);
    }

    private async ValueTask HandleLocalInfileAsync(
        string fileName,
        byte sequence,
        CancellationToken cancellationToken)
    {
        Exception? fileError = null;
        var buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            FileStream? file = null;
            try
            {
                file = new(
                  fileName,
                  new FileStreamOptions
                  {
                      Mode = FileMode.Open,
                      Access = FileAccess.Read,
                      Share = FileShare.Read,
                      BufferSize = buffer.Length,
                      Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
                  });
            }
            catch (Exception exception) when (IsLocalInfileFileError(exception))
            {
                fileError = exception;
            }

            if (file is not null)
            {
                await using var _ = file.ConfigureAwait(false);
                while (true)
                {
                    int read;
                    try
                    {
                        read = await file.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception exception) when (IsLocalInfileFileError(exception))
                    {
                        fileError = exception;
                        break;
                    }

                    if (read == 0)
                    {
                        break;
                    }

                    // Stream each chunk instead of buffering the whole file in the connection's
                    // writer. Socket failures here are connection errors, not file errors.
                    _writer.WritePacket(++sequence, buffer.AsSpan(0, read));
                    await _writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        _writer.WritePacket(++sequence, ReadOnlySpan<byte>.Empty);
        await _writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
        using (var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            HandleCompletionPacket(packet.Span);
        }

        if (fileError is not null)
        {
            if ((_status & MySqlServerStatus.MoreResultsExist) != 0)
            {
                await DrainRemainingResultsAsync(cancellationToken).ConfigureAwait(false);
            }

            if (fileError is IOException)
            {
                throw new LocalInfileFileException(fileError);
            }

            ExceptionDispatchInfo.Capture(fileError).Throw();
        }
    }

    private async ValueTask DrainRemainingResultsAsync(CancellationToken cancellationToken)
    {
        while ((_status & MySqlServerStatus.MoreResultsExist) != 0)
        {
            int columnCount;
            using (var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                var header = ReadResultHeader(packet.Span);
                if (header.IsCompletion)
                {
                    continue;
                }

                if (header.IsLocalInfile)
                {
                    _writer.WritePacket((byte)(packet.Sequence + 1), ReadOnlySpan<byte>.Empty);
                    await _writer.FlushAsync(CancellationToken.None).ConfigureAwait(false);
                    using var completion = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                    HandleCompletionPacket(completion.Span);
                    continue;
                }

                columnCount = header.ColumnCount;
            }

            _ = await ReadColumnDefinitionsAsync(columnCount, binary: false, cancellationToken).ConfigureAwait(false);
            while (true)
            {
                using var packet = await _reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                if (TryCompleteResultSet(packet.Span))
                {
                    break;
                }
            }
        }
    }

    private sealed class LocalInfileFileException(Exception inner) : Exception(inner.Message, inner);

    private static bool IsLocalInfileFileError(Exception exception) =>
      exception is IOException or
        UnauthorizedAccessException or
        NotSupportedException or
        ArgumentException;

    private ResultHeader ReadResultHeader(ReadOnlySpan<byte> payload)
    {
        if (MySqlPackets.IsError(payload))
        {
            throw ReadCommandError(payload);
        }

        if (payload.Length > 0 && payload[0] == MySqlProtocol.OkHeader)
        {
            var completion = MySqlPackets.ReadOk(payload, _capabilities);
            _status = completion.Status;
            _lastCommandInfo = completion.ToCommandInfo();
            return ResultHeader.Completion(completion.AffectedRows, completion.Info);
        }

        if (payload.Length > 0 && payload[0] == MySqlProtocol.LocalInfileHeader)
        {
            return ResultHeader.LocalInfile();
        }

        MySqlPayloadReader reader = new(payload);
        var count = reader.ReadRequiredLengthEncodedInteger();
        if (count == 0 || count > 4096)
        {
            throw new InvalidDataException($"MySQL reported an invalid column count of {count}.");
        }

        return ResultHeader.Columns((int)count);
    }

    private bool TryCompleteResultSet(ReadOnlySpan<byte> payload)
    {
        if (MySqlPackets.IsError(payload))
        {
            throw ReadCommandError(payload);
        }

        if (!MySqlPackets.IsEof(payload, DeprecateEof))
        {
            return false;
        }

        var completion = DeprecateEof
          ? MySqlPackets.ReadOk(payload, _capabilities)
          : MySqlPackets.ReadEof(payload, _capabilities);
        _status = completion.Status;
        _lastCommandInfo = completion.ToCommandInfo();
        return true;
    }

    private void EnsureEndOfMetadata(ReadOnlySpan<byte> payload)
    {
        if (MySqlPackets.IsError(payload))
        {
            throw ReadCommandError(payload);
        }

        if (payload.Length == 0 || payload[0] != MySqlProtocol.EofHeader)
        {
            throw new InvalidDataException("MySQL did not terminate the column definitions.");
        }

        var completion = MySqlPackets.ReadEof(payload, _capabilities);
        _status = completion.Status;
    }

    private (uint StatementId, int ColumnCount, int ParameterCount) ReadPrepareOk(
        ReadOnlySpan<byte> payload)
    {
        if (MySqlPackets.IsError(payload))
        {
            throw ReadCommandError(payload);
        }

        MySqlPayloadReader reader = new(payload);
        if (reader.ReadByte() != MySqlProtocol.OkHeader)
        {
            throw new InvalidDataException("MySQL did not acknowledge the prepared statement.");
        }

        var statementId = reader.ReadUInt32();
        int columnCount = reader.ReadUInt16();
        int parameterCount = reader.ReadUInt16();
        reader.Skip(1);
        if (reader.Remaining >= 2)
        {
            _ = reader.ReadUInt16();
        }

        return (statementId, columnCount, parameterCount);
    }

    private MySqlException ReadCommandError(ReadOnlySpan<byte> payload)
    {
        _status &= ~MySqlServerStatus.MoreResultsExist;
        return MySqlPackets.ReadError(payload);
    }

    private static SqlRowSet BuildRowSetChain(List<SqlRowSet> results)
    {
        if (results.Count == 0)
        {
            return SqlRowSet.Empty;
        }

        SqlRowSet? next = null;
        for (var i = results.Count - 1; i >= 0; i--)
        {
            var current = results[i];
            if (next is null)
            {
                next = current;
            }
            else
            {
                SqlRow[] copied = current.Count == 0 ? [] : new SqlRow[current.Count];
                for (var r = 0; r < copied.Length; r++)
                {
                    copied[r] = current[r];
                }

                next = new SqlRowSet(current.Columns, copied, current.AffectedRows, current.CommandTag, next);
            }
        }

        return next!;
    }

    private readonly struct ResultHeader
    {
        private ResultHeader(
            bool isCompletion,
            bool isLocalInfile,
            int columnCount,
            long affectedRows,
            string info)
        {
            IsCompletion = isCompletion;
            IsLocalInfile = isLocalInfile;
            ColumnCount = columnCount;
            AffectedRows = affectedRows;
            Info = info;
        }

        internal bool IsCompletion { get; }

        internal bool IsLocalInfile { get; }

        internal int ColumnCount { get; }

        internal long AffectedRows { get; }

        internal string Info { get; }

        internal static ResultHeader Completion(long affectedRows, string info) =>
          new(true, false, 0, affectedRows, info);

        internal static ResultHeader LocalInfile() => new(false, true, 0, 0, string.Empty);

        internal static ResultHeader Columns(int count) => new(false, false, count, 0, string.Empty);
    }
}
