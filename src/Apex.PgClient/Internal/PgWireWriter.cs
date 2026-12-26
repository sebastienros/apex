using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Apex.SqlClient;

namespace Apex.PgClient.Internal;

internal sealed class PgWireWriter
{
    private static readonly Encoding s_utf8 = new UTF8Encoding(false, true);

    // Execute("", 0) + Sync: 'E' len=9 "" int32(0) + 'S' len=4
    private static ReadOnlySpan<byte> ExecuteUnnamedAndSyncBytes =>
        [(byte)'E', 0, 0, 0, 9, 0, 0, 0, 0, 0, (byte)'S', 0, 0, 0, 4];

    // DescribePortal("") + Execute("", 0) + Sync
    private static ReadOnlySpan<byte> DescribePortalExecuteUnnamedAndSyncBytes =>
        [(byte)'D', 0, 0, 0, 6, (byte)'P', 0, (byte)'E', 0, 0, 0, 9, 0, 0, 0, 0, 0, (byte)'S', 0, 0, 0, 4];

    // Unnamed Bind(0 params, binary result) + DescribePortal("") + Execute("", 0) + Sync
    private static ReadOnlySpan<byte> UnnamedBindDescribeExecuteSyncNoParamsBytes =>
    [
        (byte)'B', 0, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1,
        (byte)'D', 0, 0, 0, 6, (byte)'P', 0,
        (byte)'E', 0, 0, 0, 9, 0, 0, 0, 0, 0,
        (byte)'S', 0, 0, 0, 4,
    ];

    private const int InitialCapacity = 16 * 1024;
    internal const int RetainedBufferLimit = 1024 * 1024;

    private readonly Stream _stream;
    private ArrayBufferWriter<byte> _writer = new(InitialCapacity);
    private readonly PgTypeRegistry _typeRegistry;

    public PgWireWriter(Stream stream, PgTypeRegistry typeRegistry)
    {
        _stream = stream;
        _typeRegistry = typeRegistry;
    }

    internal int RetainedCapacity => _writer.Capacity;

    internal int WrittenCount => _writer.WrittenCount;

    public ValueTask WriteStartupAsync(
        PgConnectOptions options,
        CancellationToken cancellationToken)
    {
        var start = _writer.WrittenCount;
        try
        {
            _writer.GetSpan(sizeof(int));
            _writer.Advance(sizeof(int));
            _writer.WriteInt32(196608);
            _writer.WriteCString("user");
            _writer.WriteCString(options.Username);
            _writer.WriteCString("database");
            _writer.WriteCString(options.Database);
            foreach ((var key, var value) in options.Properties)
            {
                _writer.WriteCString(key);
                _writer.WriteCString(value);
            }

            _writer.WriteByte(0);
            var length = checked(_writer.WrittenCount - start);
            var written = MemoryMarshal.AsMemory(_writer.WrittenMemory).Span;
            BinaryPrimitives.WriteInt32BigEndian(written.Slice(start, sizeof(int)), length);
        }
        catch
        {
            RollbackTo(start);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WritePasswordAsync(
        string password,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var msg = BeginMessage((byte)'p');
            _writer.WriteCString(password);
            EndMessage(msg);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteSaslInitialAsync(
        string mechanism,
        string message,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var msg = BeginMessage((byte)'p');
            _writer.WriteCString(mechanism);
            var byteCount = s_utf8.GetByteCount(message);
            _writer.WriteInt32(byteCount);
            _writer.WriteUtf8(message);
            EndMessage(msg);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteSaslResponseAsync(
        string message,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var msg = BeginMessage((byte)'p');
            _writer.WriteUtf8(message);
            EndMessage(msg);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void WriteQuery(string sql)
    {
        PgBufferWriterExtensions.ThrowIfContainsNull(sql);
        if (sql.Length <= 2048)
        {
            var maxBytes = s_utf8.GetMaxByteCount(sql.Length);
            var span = _writer.GetSpan(6 + maxBytes);
            span[0] = (byte)'Q';
            var written = s_utf8.GetBytes(sql, span[5..]);
            span[5 + written] = 0;
            BinaryPrimitives.WriteInt32BigEndian(span[1..], sizeof(int) + written + 1);
            _writer.Advance(6 + written);
            return;
        }

        var byteCount = s_utf8.GetByteCount(sql);
        var messageLength = checked(sizeof(int) + byteCount + 1);
        var totalLength = checked(1 + messageLength);
        var message = _writer.GetSpan(totalLength);
        message[0] = (byte)'Q';
        BinaryPrimitives.WriteInt32BigEndian(
          message[1..],
          messageLength);
        var actual = s_utf8.GetBytes(sql, message[5..]);
        message[5 + actual] = 0;
        _writer.Advance(totalLength);
    }

    public ValueTask WriteQueryAsync(
        string sql,
        CancellationToken cancellationToken,
        bool flush = true)
    {
        WriteQuery(sql);
        return flush ? FlushAsync(cancellationToken) : ValueTask.CompletedTask;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void WriteExtendedQuery(string sql, SqlParameters parameters)
    {
        if (parameters.Count == 0)
        {
            WriteParseUnnamed(sql);
            var tail = _writer.GetSpan(UnnamedBindDescribeExecuteSyncNoParamsBytes.Length);
            UnnamedBindDescribeExecuteSyncNoParamsBytes.CopyTo(tail);
            _writer.Advance(UnnamedBindDescribeExecuteSyncNoParamsBytes.Length);
            return;
        }

        var mark = _writer.WrittenCount;
        try
        {
            WriteParseUnnamed(sql);
            WriteBindDescribeExecuteUnnamedPortal(ReadOnlySpan<byte>.Empty, parameters, describePortal: true);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }
    }

    public ValueTask WriteExtendedQueryAsync(
        string sql,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        bool flush = true)
    {
        WriteExtendedQuery(sql, parameters);
        return flush ? FlushAsync(cancellationToken) : ValueTask.CompletedTask;
    }

    public ValueTask WriteExtendedQueryAsync(
        string sql,
        PgParameters parameters,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            WriteTypedParse(sql, parameters);
            WriteBindDescribeExecute(string.Empty, string.Empty, parameters, 0);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteBatchAsync(
        PgBatch batch,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            for (var i = 0; i < batch.Count; i++)
            {
                var command = batch[i];
                WriteTypedParse(command.Sql, command.Parameters);
                WriteBindDescribeExecute(
                    string.Empty,
                    string.Empty,
                    command.Parameters,
                    fetchSize: 0,
                    sync: false);
            }

            WriteTyped((byte)'S', ReadOnlySpan<byte>.Empty);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WritePrepareAsync(
        string name,
        string sql,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var parse = BeginMessage((byte)'P');
            _writer.WriteCString(name);
            _writer.WriteCString(sql);
            _writer.WriteInt16(0);
            EndMessage(parse);
            WriteDescribeStatement(name);
            WriteTyped((byte)'S', ReadOnlySpan<byte>.Empty);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void WriteRawBytes(ReadOnlySpan<byte> wireBytes)
    {
        var dest = _writer.GetSpan(wireBytes.Length);
        wireBytes.CopyTo(dest);
        _writer.Advance(wireBytes.Length);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void WritePreparedQueryCString(
        ReadOnlySpan<byte> statementNameCString,
        SqlParameters parameters,
        bool describePortal = false)
    {
        // Strip trailing NUL when passing to helper that writes statementNameBytes + NUL.
        var nameWithoutNull = statementNameCString.Length > 0 && statementNameCString[^1] == 0
            ? statementNameCString[..^1]
            : statementNameCString;
        if (parameters.Count == 0)
        {
            WriteBindDescribeExecuteUnnamedPortalNoParameters(nameWithoutNull, describePortal);
        }
        else
        {
            WriteBindDescribeExecuteUnnamedPortal(nameWithoutNull, parameters, describePortal);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void WritePreparedQuery(
        string name,
        SqlParameters parameters,
        bool describePortal = true)
    {
        if (parameters.Count == 0)
        {
            WriteBindDescribeExecuteNoParameters(
                string.Empty,
                name,
                fetchSize: 0,
                describePortal);
        }
        else
        {
            WriteBindDescribeExecute(
                string.Empty,
                name,
                parameters,
                fetchSize: 0,
                describePortal);
        }
    }

    public ValueTask WritePreparedQueryAsync(
        string name,
        SqlParameters parameters,
        CancellationToken cancellationToken,
        bool describePortal = true,
        bool flush = true)
    {
        WritePreparedQuery(name, parameters, describePortal);
        return flush ? FlushAsync(cancellationToken) : ValueTask.CompletedTask;
    }

    // Drops messages appended after mark when building a command fails (for example a
    // parameter that cannot be encoded), so no half-written command reaches the server with the
    // next flush. Earlier unflushed pipelined messages before mark are kept: ResetWrittenCount
    // leaves the buffer contents in place, so re-advancing restores exactly that prefix.
    private void RollbackTo(int mark)
    {
        if (mark == 0 && _writer.Capacity > RetainedBufferLimit)
        {
            _writer = new ArrayBufferWriter<byte>(InitialCapacity);
            return;
        }

        if (_writer.WrittenCount == mark)
        {
            return;
        }

        _writer.ResetWrittenCount();
        _writer.Advance(mark);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ValueTask FlushAsync(CancellationToken cancellationToken)
    {
        if (_writer.WrittenCount == 0)
        {
            return ValueTask.CompletedTask;
        }

        ValueTask write;
        try
        {
            write = _stream.WriteAsync(_writer.WrittenMemory, cancellationToken);
        }
        catch
        {
            ResetBuffer();
            throw;
        }

        if (write.IsCompletedSuccessfully)
        {
            try
            {
                write.GetAwaiter().GetResult();
            }
            finally
            {
                ResetBuffer();
            }

            return ValueTask.CompletedTask;
        }

        return AwaitFlushAsync(write);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask AwaitFlushAsync(ValueTask write)
    {
        try
        {
            await write.ConfigureAwait(false);
        }
        finally
        {
            ResetBuffer();
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ResetBuffer()
    {
        if (_writer.Capacity > RetainedBufferLimit)
        {
            // Do not keep a huge payload's buffer alive for the life of the connection.
            _writer = new ArrayBufferWriter<byte>(InitialCapacity);
            return;
        }

        // Clear() would zero every written byte on each flush; the bytes are overwritten anyway.
        _writer.ResetWrittenCount();
    }

    public ValueTask WriteCopyDataAsync(
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken)
    {
        WriteTyped((byte)'d', payload.Span);
        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteCopyDoneAsync(CancellationToken cancellationToken)
    {
        WriteTyped((byte)'c', ReadOnlySpan<byte>.Empty);
        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteCopyFailAsync(
        string message,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var fail = BeginMessage((byte)'f');
            _writer.WriteCString(message);
            EndMessage(fail);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteOpenPortalAsync(
        string portalName,
        string statementName,
        SqlParameters parameters,
        int fetchSize,
        CancellationToken cancellationToken)
    {
        WriteBindDescribeExecute(portalName, statementName, parameters, fetchSize);
        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteExecutePortalAsync(
        string portalName,
        int fetchSize,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            WriteExecute(portalName, fetchSize);
            WriteTyped((byte)'S', ReadOnlySpan<byte>.Empty);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteClosePortalAsync(
        string portalName,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var close = BeginMessage((byte)'C');
            _writer.WriteByte((byte)'P');
            _writer.WriteCString(portalName);
            EndMessage(close);
            WriteTyped((byte)'S', ReadOnlySpan<byte>.Empty);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteCloseStatementAsync(
        string name,
        CancellationToken cancellationToken)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var close = BeginMessage((byte)'C');
            _writer.WriteByte((byte)'S');
            _writer.WriteCString(name);
            EndMessage(close);
            WriteTyped((byte)'S', ReadOnlySpan<byte>.Empty);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }

        return FlushAsync(cancellationToken);
    }

    public ValueTask WriteTerminateAsync(CancellationToken cancellationToken) =>
        WriteTypedAsync((byte)'X', ReadOnlyMemory<byte>.Empty, cancellationToken);

    public static string Md5Password(string password, string username, ReadOnlySpan<byte> salt)
    {
        var firstInput = s_utf8.GetBytes(password + username);
        Span<byte> firstHash = stackalloc byte[MD5.HashSizeInBytes];
        MD5.HashData(firstInput, firstHash);

        var firstHex = Convert.ToHexStringLower(firstHash);
        var secondPrefix = s_utf8.GetBytes(firstHex);
        var secondInput = GC.AllocateUninitializedArray<byte>(secondPrefix.Length + salt.Length);
        secondPrefix.CopyTo(secondInput, 0);
        salt.CopyTo(secondInput.AsSpan(secondPrefix.Length));

        Span<byte> secondHash = stackalloc byte[MD5.HashSizeInBytes];
        MD5.HashData(secondInput, secondHash);
        return "md5" + Convert.ToHexStringLower(secondHash);
    }

    private ValueTask WriteTypedAsync(
        byte type,
        ReadOnlyMemory<byte> payload,
        CancellationToken cancellationToken)
    {
        WriteTyped(type, payload.Span);
        return FlushAsync(cancellationToken);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void WriteTyped(byte type, ReadOnlySpan<byte> payload)
    {
        var header = _writer.GetSpan(5 + payload.Length);
        header[0] = type;
        BinaryPrimitives.WriteInt32BigEndian(header[1..], checked(payload.Length + sizeof(int)));
        payload.CopyTo(header[5..]);
        _writer.Advance(5 + payload.Length);
    }

    private void WriteBindDescribeExecuteUnnamedPortalNoParameters(
        ReadOnlySpan<byte> statementNameUtf8,
        bool describePortal)
    {
        var trailer = describePortal ? DescribePortalExecuteUnnamedAndSyncBytes : ExecuteUnnamedAndSyncBytes;
        // 'B' (1) + len (4) + portal "" (1) + stmt (N) + NUL (1) + 4x int16 (8) = 15 + N
        var bindTotal = 15 + statementNameUtf8.Length;
        var span = _writer.GetSpan(bindTotal + trailer.Length);
        span[0] = (byte)'B';
        BinaryPrimitives.WriteInt32BigEndian(span[1..], bindTotal - 1);
        span[5] = 0; // unnamed portal
        statementNameUtf8.CopyTo(span[6..]);
        var pos = 6 + statementNameUtf8.Length;
        span[pos] = 0;
        span[pos + 1] = 0;
        span[pos + 2] = 0;
        span[pos + 3] = 0;
        span[pos + 4] = 0;
        span[pos + 5] = 0;
        span[pos + 6] = 1;
        span[pos + 7] = 0;
        span[pos + 8] = 1;
        trailer.CopyTo(span[bindTotal..]);
        _writer.Advance(bindTotal + trailer.Length);
    }

    private void WriteBindDescribeExecuteUnnamedPortal(
        ReadOnlySpan<byte> statementNameUtf8,
        SqlParameters parameters,
        bool describePortal)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var paramSpan = parameters.Span;
            var count = paramSpan.Length;
            // 'B' (1) + len (4) + portal "" (1) + stmt (N) + NUL (1) + formatsCount=0 (2) + paramCount (2) = 11 + N
            var prefixLen = 11 + statementNameUtf8.Length;
            var head = _writer.GetSpan(prefixLen);
            head[0] = (byte)'B';
            head[5] = 0; // unnamed portal
            statementNameUtf8.CopyTo(head[6..]);
            var p = 6 + statementNameUtf8.Length;
            head[p] = 0;
            head[p + 1] = 0;
            head[p + 2] = 0;
            BinaryPrimitives.WriteInt16BigEndian(head[(p + 3)..], checked((short)count));
            _writer.Advance(prefixLen);

            for (var i = 0; i < count; i++)
            {
                ref readonly var value = ref paramSpan[i];
                if (value.IsNull)
                {
                    _writer.WriteInt32(-1);
                    continue;
                }

                WriteTextParameter(in value);
            }

            var trailer = describePortal ? DescribePortalExecuteUnnamedAndSyncBytes : ExecuteUnnamedAndSyncBytes;
            var tail = _writer.GetSpan(4 + trailer.Length);
            tail[0] = 0;
            tail[1] = 1;
            tail[2] = 0;
            tail[3] = 1;
            trailer.CopyTo(tail[4..]);
            _writer.Advance(4 + trailer.Length);

            var bindPayloadLen = checked(_writer.WrittenCount - trailer.Length - mark - 1);
            var written = MemoryMarshal.AsMemory(_writer.WrittenMemory).Span;
            BinaryPrimitives.WriteInt32BigEndian(written.Slice(mark + 1, sizeof(int)), bindPayloadLen);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }
    }

    private void WriteBindDescribeExecute(
        string portalName,
        string statementName,
        SqlParameters parameters,
        int fetchSize,
        bool describePortal = true)
    {
        if (portalName.Length == 0 && fetchSize == 0 && statementName.Length <= 64)
        {
            PgBufferWriterExtensions.ThrowIfContainsNull(statementName);
            Span<byte> nameUtf8 = stackalloc byte[256];
            var nameLen = statementName.Length == 0 ? 0 : s_utf8.GetBytes(statementName, nameUtf8);
            WriteBindDescribeExecuteUnnamedPortal(nameUtf8[..nameLen], parameters, describePortal);
            return;
        }

        var mark = _writer.WrittenCount;
        try
        {
            var paramSpan = parameters.Span;
            var bind = BeginMessage((byte)'B');
            _writer.WriteCString(portalName);
            _writer.WriteCString(statementName);
            _writer.WriteInt16(0);
            _writer.WriteInt16(checked((short)paramSpan.Length));
            for (var i = 0; i < paramSpan.Length; i++)
            {
                ref readonly var value = ref paramSpan[i];
                if (value.IsNull)
                {
                    _writer.WriteInt32(-1);
                    continue;
                }

                WriteTextParameter(in value);
            }

            _writer.WriteInt16(1);
            _writer.WriteInt16(1);
            EndMessage(bind);

            if (describePortal)
            {
                WriteDescribePortal(portalName);
            }

            WriteExecute(portalName, fetchSize);
            WriteTyped((byte)'S', ReadOnlySpan<byte>.Empty);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }
    }

    // Writes a length-prefixed text parameter. Scalars format straight into the buffer with the
    // same invariant formatting PgTextCodec.FormatParameter uses; other kinds go through it.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void WriteTextParameter(in SqlValue value)
    {
        switch (value.Kind)
        {
            case SqlValueKind.Boolean:
                WriteParameterBytes(value.Get<bool>() ? "true"u8 : "false"u8);
                return;
            case SqlValueKind.Int16 when WriteFormatted(value.Get<short>(), 6):
                return;
            case SqlValueKind.Int32 when WriteFormatted(value.Get<int>(), 11):
                return;
            case SqlValueKind.Int64 when WriteFormatted(value.Get<long>(), 20):
                return;
            case SqlValueKind.Single when WriteFormatted(value.Get<float>(), 32):
                return;
            case SqlValueKind.Double when WriteFormatted(value.Get<double>(), 32):
                return;
            case SqlValueKind.Decimal when WriteFormatted(value.Get<decimal>(), 64):
                return;
            case SqlValueKind.Guid when WriteFormatted(value.Get<Guid>(), 36, "D"):
                return;
            case SqlValueKind.DateOnly when WriteFormatted(value.Get<DateOnly>(), 16, "yyyy-MM-dd"):
                return;
            case SqlValueKind.TimeOnly when WriteFormatted(value.Get<TimeOnly>(), 20, "HH:mm:ss.fffffff"):
                return;
            case SqlValueKind.DateTimeOffset when WriteFormatted(value.Get<DateTimeOffset>(), 40, "yyyy-MM-dd HH:mm:ss.fffffffzzz"):
                return;
            case SqlValueKind.Bytes:
                WriteHexBytesParameter(value.GetRequired<byte[]>());
                return;
            case SqlValueKind.ReadOnlyMemory:
                WriteHexBytesParameter(value.Get<ReadOnlyMemory<byte>>().Span);
                return;
            case SqlValueKind.String:
                WriteParameterText(value.GetRequired<string>());
                return;
            default:
                WriteParameterText(PgTextCodec.FormatParameter(value));
                return;
        }
    }

    private void WriteHexBytesParameter(ReadOnlySpan<byte> bytes)
    {
        var textLength = checked(2 + (bytes.Length * 2));
        var destination = _writer.GetSpan(sizeof(int) + textLength);
        BinaryPrimitives.WriteInt32BigEndian(destination, textLength);
        destination[4] = (byte)'\\';
        destination[5] = (byte)'x';
        _ = Convert.TryToHexStringLower(bytes, destination.Slice(6, bytes.Length * 2), out _);
        _writer.Advance(sizeof(int) + textLength);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool WriteFormatted<T>(T value, int maximumLength, ReadOnlySpan<char> format = default)
        where T : IUtf8SpanFormattable
    {
        var destination = _writer.GetSpan(sizeof(int) + maximumLength);
        if (!value.TryFormat(destination[sizeof(int)..], out var written, format, CultureInfo.InvariantCulture))
        {
            return false;
        }

        BinaryPrimitives.WriteInt32BigEndian(destination, written);
        _writer.Advance(sizeof(int) + written);
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void WriteParameterBytes(ReadOnlySpan<byte> value)
    {
        var dest = _writer.GetSpan(sizeof(int) + value.Length);
        BinaryPrimitives.WriteInt32BigEndian(dest, value.Length);
        value.CopyTo(dest[sizeof(int)..]);
        _writer.Advance(sizeof(int) + value.Length);
    }

    private void WriteParameterText(string text)
    {
        // Short strings encode in one pass into a worst-case reservation; long ones are measured
        // first so the reservation does not triple their size.
        var byteCount = text.Length <= 1024
          ? s_utf8.GetMaxByteCount(text.Length)
          : s_utf8.GetByteCount(text);
        var destination = _writer.GetSpan(checked(sizeof(int) + byteCount));
        var written = s_utf8.GetBytes(text, destination[sizeof(int)..]);
        BinaryPrimitives.WriteInt32BigEndian(destination, written);
        _writer.Advance(checked(sizeof(int) + written));
    }

    private void WriteBindDescribeExecute(
        string portalName,
        string statementName,
        PgParameters parameters,
        int fetchSize,
        bool describePortal = true,
        bool sync = true)
    {
        var mark = _writer.WrittenCount;
        try
        {
            var count = parameters.Count;
            Span<PgParameterFormat> formats = count <= 64
              ? stackalloc PgParameterFormat[count]
              : new PgParameterFormat[count];
            var bind = BeginMessage((byte)'B');
            _writer.WriteCString(portalName);
            _writer.WriteCString(statementName);
            _writer.WriteInt16(checked((short)count));
            for (var i = 0; i < count; i++)
            {
                var format = PgParameterEncoder.ResolveFormat(parameters[i], _typeRegistry);
                formats[i] = format;
                _writer.WriteInt16(format == PgParameterFormat.Binary ? (short)1 : (short)0);
            }

            _writer.WriteInt16(checked((short)count));
            for (var i = 0; i < count; i++)
            {
                var parameter = parameters[i];
                if (parameter.Value.IsNull)
                {
                    _writer.WriteInt32(-1);
                    continue;
                }

                WriteParameterBytes(PgParameterEncoder.Encode(parameter, formats[i], _typeRegistry));
            }

            _writer.WriteInt16(1);
            _writer.WriteInt16(1);
            EndMessage(bind);

            if (describePortal)
            {
                WriteDescribePortal(portalName);
            }

            WriteExecute(portalName, fetchSize);
            if (sync)
            {
                WriteTyped((byte)'S', ReadOnlySpan<byte>.Empty);
            }
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }
    }

    private void WriteTypedParse(string sql, PgParameters parameters)
    {
        var parse = BeginMessage((byte)'P');
        _writer.WriteByte(0);
        _writer.WriteCString(sql);
        _writer.WriteInt16(checked((short)parameters.Count));
        for (var i = 0; i < parameters.Count; i++)
        {
            _writer.WriteInt32(unchecked((int)parameters[i].Type.Oid));
        }

        EndMessage(parse);
    }

    private int BeginMessage(byte type)
    {
        var start = _writer.WrittenCount;
        var header = _writer.GetSpan(5);
        header[0] = type;
        _writer.Advance(5);
        return start;
    }

    private void EndMessage(int start)
    {
        var length = checked(_writer.WrittenCount - start - 1);
        var written = MemoryMarshal.AsMemory(_writer.WrittenMemory).Span;
        BinaryPrimitives.WriteInt32BigEndian(written.Slice(start + 1, sizeof(int)), length);
    }

    private void WriteDescribePortal(string portalName)
    {
        var describe = BeginMessage((byte)'D');
        _writer.WriteByte((byte)'P');
        _writer.WriteCString(portalName);
        EndMessage(describe);
    }

    private void WriteDescribeStatement(string statementName)
    {
        var describe = BeginMessage((byte)'D');
        _writer.WriteByte((byte)'S');
        _writer.WriteCString(statementName);
        EndMessage(describe);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void WriteParseUnnamed(string sql)
    {
        PgBufferWriterExtensions.ThrowIfContainsNull(sql);
        if (sql.Length <= 2048)
        {
            var maxBytes = s_utf8.GetMaxByteCount(sql.Length);
            var span = _writer.GetSpan(9 + maxBytes);
            span[0] = (byte)'P';
            span[5] = 0; // unnamed statement
            var written = s_utf8.GetBytes(sql, span[6..]);
            var pos = 6 + written;
            span[pos] = 0;
            span[pos + 1] = 0;
            span[pos + 2] = 0;
            var payloadLength = 1 + written + 1 + sizeof(short);
            BinaryPrimitives.WriteInt32BigEndian(span[1..], payloadLength + sizeof(int));
            _writer.Advance(5 + payloadLength);
            return;
        }

        var sqlLength = s_utf8.GetByteCount(sql);
        var fullPayloadLength = checked(1 + sqlLength + 1 + sizeof(short));
        var totalLength = checked(5 + fullPayloadLength);
        var messageLength = checked(fullPayloadLength + sizeof(int));
        var message = _writer.GetSpan(totalLength);
        message[0] = (byte)'P';
        BinaryPrimitives.WriteInt32BigEndian(
          message[1..],
          messageLength);
        var position = 5;
        message[position++] = 0;
        position += s_utf8.GetBytes(sql, message[position..]);
        message[position++] = 0;
        BinaryPrimitives.WriteInt16BigEndian(message[position..], 0);
        _writer.Advance(totalLength);
    }

    private void WriteBindDescribeExecuteNoParameters(
        string portalName,
        string statementName,
        int fetchSize,
        bool describePortal = true)
    {
        if (portalName.Length == 0 && fetchSize == 0 && statementName.Length <= 64)
        {
            PgBufferWriterExtensions.ThrowIfContainsNull(statementName);
            Span<byte> nameUtf8 = stackalloc byte[256];
            var nameLen = statementName.Length == 0 ? 0 : s_utf8.GetBytes(statementName, nameUtf8);
            WriteBindDescribeExecuteUnnamedPortalNoParameters(nameUtf8[..nameLen], describePortal);
            return;
        }

        var mark = _writer.WrittenCount;
        try
        {
            var bind = BeginMessage((byte)'B');
            _writer.WriteCString(portalName);
            _writer.WriteCString(statementName);
            _writer.WriteInt16(0);
            _writer.WriteInt16(0);
            _writer.WriteInt16(1);
            _writer.WriteInt16(1);
            EndMessage(bind);

            if (describePortal)
            {
                WriteDescribePortal(portalName);
            }

            WriteExecute(portalName, fetchSize);
            WriteTyped((byte)'S', ReadOnlySpan<byte>.Empty);
        }
        catch
        {
            RollbackTo(mark);
            throw;
        }
    }

    private void WriteExecute(string portalName, int fetchSize)
    {
        var execute = BeginMessage((byte)'E');
        _writer.WriteCString(portalName);
        _writer.WriteInt32(fetchSize);
        EndMessage(execute);
    }
}

internal static class PgBufferWriterExtensions
{
    private static readonly Encoding s_utf8 = new UTF8Encoding(false, true);

    public static void WriteByte(this IBufferWriter<byte> writer, byte value)
    {
        writer.GetSpan(1)[0] = value;
        writer.Advance(1);
    }

    public static void WriteInt16(this IBufferWriter<byte> writer, short value)
    {
        var destination = writer.GetSpan(sizeof(short));
        BinaryPrimitives.WriteInt16BigEndian(destination, value);
        writer.Advance(sizeof(short));
    }

    public static void WriteInt32(this IBufferWriter<byte> writer, int value)
    {
        var destination = writer.GetSpan(sizeof(int));
        BinaryPrimitives.WriteInt32BigEndian(destination, value);
        writer.Advance(sizeof(int));
    }

    public static void WriteCString(this IBufferWriter<byte> writer, string value)
    {
        ThrowIfContainsNull(value);
        if (value.Length <= 256)
        {
            var max = s_utf8.GetMaxByteCount(value.Length);
            var span = writer.GetSpan(max + 1);
            var written = s_utf8.GetBytes(value, span);
            span[written] = 0;
            writer.Advance(written + 1);
            return;
        }

        writer.WriteUtf8(value);
        writer.WriteByte(0);
    }

    internal static void ThrowIfContainsNull(string value)
    {
        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("PostgreSQL protocol strings cannot contain NUL characters.", nameof(value));
        }
    }

    public static void WriteUtf8(this IBufferWriter<byte> writer, string value)
    {
        if (value.Length <= 256)
        {
            var max = s_utf8.GetMaxByteCount(value.Length);
            var span = writer.GetSpan(max);
            var written = s_utf8.GetBytes(value, span);
            writer.Advance(written);
            return;
        }

        var byteCount = s_utf8.GetByteCount(value);
        var destination = writer.GetSpan(byteCount);
        var actual = s_utf8.GetBytes(value, destination);
        writer.Advance(actual);
    }
}
