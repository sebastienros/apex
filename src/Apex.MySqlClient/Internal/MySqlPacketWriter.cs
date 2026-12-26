using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;
using System.Text;

namespace Apex.MySqlClient.Internal;

/// <summary>
/// Frames MySQL payloads onto a pipe, splitting anything at or above the 16 MiB frame limit
/// into the chunk sequence the protocol requires.
/// </summary>
internal sealed class MySqlPacketWriter
{
    private static readonly Encoding s_utf8 = new UTF8Encoding(false, true);
    private readonly Stream _stream;
    private const int InitialCapacity = 16 * 1024;
    private const int RetainedBufferLimit = 1024 * 1024;
    private ArrayBufferWriter<byte> _writer = new(InitialCapacity);

    internal MySqlPacketWriter(Stream stream)
    {
        _stream = stream;
    }

    internal MySqlPacketWriter(PipeWriter writer)
        : this(writer.AsStream(leaveOpen: true))
    {
    }

    internal void WritePacket(byte sequence, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MySqlProtocol.MaximumPayloadLength)
        {
            throw new InvalidOperationException(
              $"MySQL payload exceeds {MySqlProtocol.MaximumPayloadLength} bytes.");
        }

        if (payload.Length < MySqlProtocol.MaximumFramePayloadLength)
        {
            WriteFrame(sequence, payload);
            return;
        }

        while (payload.Length >= MySqlProtocol.MaximumFramePayloadLength)
        {
            WriteFrame(sequence++, payload[..MySqlProtocol.MaximumFramePayloadLength]);
            payload = payload[MySqlProtocol.MaximumFramePayloadLength..];
        }

        WriteFrame(sequence, payload);
    }

    /// <summary>Writes a single byte command such as COM_QUIT or COM_PING.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void WriteCommand(MySqlCommand command)
    {
        var destination = _writer.GetSpan(MySqlProtocol.PacketHeaderLength + 1);
        MySqlPacketReader.WriteHeader(destination, 1, 0);
        destination[MySqlProtocol.PacketHeaderLength] = (byte)command;
        _writer.Advance(MySqlProtocol.PacketHeaderLength + 1);
    }

    /// <summary>Writes a 5-byte COM_STMT_CLOSE packet directly into the output buffer.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void WriteStatementClose(uint statementId)
    {
        var destination = _writer.GetSpan(MySqlProtocol.PacketHeaderLength + 5);
        MySqlPacketReader.WriteHeader(destination, 5, 0);
        destination[MySqlProtocol.PacketHeaderLength] = (byte)MySqlCommand.StatementClose;
        BinaryPrimitives.WriteUInt32LittleEndian(destination[(MySqlProtocol.PacketHeaderLength + 1)..], statementId);
        _writer.Advance(MySqlProtocol.PacketHeaderLength + 5);
    }

    /// <summary>Writes a text command such as COM_QUERY without staging the payload twice.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void WriteTextCommand(MySqlCommand command, string text)
    {
        if (text.Length <= 4096)
        {
            var maxBytes = s_utf8.GetMaxByteCount(text.Length);
            var destination = _writer.GetSpan(MySqlProtocol.PacketHeaderLength + 1 + maxBytes);
            destination[MySqlProtocol.PacketHeaderLength] = (byte)command;
            var written = s_utf8.GetBytes(text, destination[(MySqlProtocol.PacketHeaderLength + 1)..]);
            var payloadLen = written + 1;
            MySqlPacketReader.WriteHeader(destination, payloadLen, 0);
            _writer.Advance(MySqlProtocol.PacketHeaderLength + payloadLen);
            return;
        }

        WriteTextCommandLarge(command, text);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WriteTextCommandLarge(MySqlCommand command, string text)
    {
        var byteCount = s_utf8.GetByteCount(text);
        var payloadLength = checked(byteCount + 1);
        if (payloadLength > MySqlProtocol.MaximumPayloadLength)
        {
            throw new InvalidOperationException(
              $"MySQL payload exceeds {MySqlProtocol.MaximumPayloadLength} bytes.");
        }

        if (payloadLength >= MySqlProtocol.MaximumFramePayloadLength)
        {
            MySqlPayloadWriter payload = new(payloadLength);
            try
            {
                payload.WriteByte((byte)command);
                payload.WriteUtf8(text);
                WritePacket(0, payload.WrittenSpan);
            }
            finally
            {
                payload.Release();
            }

            return;
        }

        var destination = _writer.GetSpan(MySqlProtocol.PacketHeaderLength + payloadLength);
        MySqlPacketReader.WriteHeader(destination, payloadLength, 0);
        destination[MySqlProtocol.PacketHeaderLength] = (byte)command;
        s_utf8.GetBytes(text, destination[(MySqlProtocol.PacketHeaderLength + 1)..]);
        _writer.Advance(MySqlProtocol.PacketHeaderLength + payloadLength);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal ValueTask FlushAsync(CancellationToken cancellationToken)
    {
        if (_writer.WrittenCount == 0)
        {
            return ValueTask.CompletedTask;
        }

        ValueTask writeTask;
        try
        {
            writeTask = _stream.WriteAsync(_writer.WrittenMemory, cancellationToken);
        }
        catch
        {
            ResetBuffer();
            throw;
        }

        if (!writeTask.IsCompletedSuccessfully)
        {
            return AwaitFlushAsync(writeTask);
        }

        try
        {
            writeTask.GetAwaiter().GetResult();
        }
        finally
        {
            ResetBuffer();
        }

        return ValueTask.CompletedTask;
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask AwaitFlushAsync(ValueTask writeTask)
    {
        try
        {
            await writeTask.ConfigureAwait(false);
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

    /// <summary>Gets the capacity the writer currently retains, for tests.</summary>
    internal int RetainedCapacity => _writer.Capacity;

    private void WriteFrame(byte sequence, ReadOnlySpan<byte> payload)
    {
        var header = _writer.GetSpan(MySqlProtocol.PacketHeaderLength + payload.Length);
        MySqlPacketReader.WriteHeader(header, payload.Length, sequence);
        if (!payload.IsEmpty)
        {
            payload.CopyTo(header[MySqlProtocol.PacketHeaderLength..]);
        }

        _writer.Advance(MySqlProtocol.PacketHeaderLength + payload.Length);
    }
}
