using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Apex.MsSqlClient.Internal;

internal sealed class TdsRowBuffer : IBufferWriter<byte>
{
    internal const int NullDirectoryFlag = unchecked((int)0x8000_0000);
    internal const int DirectoryOffsetMask = 0x7FFF_FFFF;

    private byte[] _buffer;
    private int _length;
    private int _payloadBase;
    private int _dirOffset;

    internal TdsRowBuffer(int capacity = 256)
    {
        _buffer = new byte[capacity];
    }

    internal int WrittenCount => _length;

    internal int Capacity => _buffer.Length;

    internal ReadOnlyMemory<byte> WrittenMemory => new(_buffer, 0, _length);

    internal ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, _length);

    internal void Clear() => _length = 0;

    /// <summary>
    /// Initializes the buffer for an O(1)-indexed row: [ushort columnCount][int32 endOffset_0..C-1][payload...].
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void BeginRow(int columnCount)
    {
        var headerLength = checked(sizeof(ushort) + (columnCount << 2));
        _length = 0;
        if (headerLength > _buffer.Length)
        {
            Grow(headerLength);
        }

        BinaryPrimitives.WriteUInt16LittleEndian(_buffer, checked((ushort)columnCount));
        _length = headerLength;
        _payloadBase = headerLength;
        _dirOffset = sizeof(ushort);
    }

    /// <summary>Records a NULL field in the current row's offset directory.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void WriteRowNull()
    {
        var relEnd = _length - _payloadBase;
        BinaryPrimitives.WriteInt32LittleEndian(_buffer.AsSpan(_dirOffset), relEnd | NullDirectoryFlag);
        _dirOffset += sizeof(int);
    }

    /// <summary>Appends a non-NULL field's bytes and records its end offset in the row directory.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void WriteRowValue(ReadOnlySpan<byte> value)
    {
        if (!value.IsEmpty)
        {
            var required = _length + value.Length;
            if (required > _buffer.Length)
            {
                Grow(required);
            }

            value.CopyTo(_buffer.AsSpan(_length));
            _length = required;
        }

        var relEnd = _length - _payloadBase;
        BinaryPrimitives.WriteInt32LittleEndian(_buffer.AsSpan(_dirOffset), relEnd);
        _dirOffset += sizeof(int);
    }

    /// <summary>Finalizes a variable-length row field whose payload bytes were already appended.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void CompleteRowVariableField()
    {
        var relEnd = _length - _payloadBase;
        BinaryPrimitives.WriteInt32LittleEndian(_buffer.AsSpan(_dirOffset), relEnd);
        _dirOffset += sizeof(int);
    }

    internal void WriteUInt16LittleEndian(ushort value)
    {
        EnsureCapacity(sizeof(ushort));
        BinaryPrimitives.WriteUInt16LittleEndian(_buffer.AsSpan(_length), value);
        _length += sizeof(ushort);
    }

    internal void WriteInt32LittleEndian(int value)
    {
        EnsureCapacity(sizeof(int));
        BinaryPrimitives.WriteInt32LittleEndian(_buffer.AsSpan(_length), value);
        _length += sizeof(int);
    }

    /// <summary>Appends a standalone null value (used by RETURNVALUE): a length of -1 and no value.</summary>
    internal void WriteNull() => WriteInt32LittleEndian(-1);

    /// <summary>Appends a standalone value (used by RETURNVALUE): its 4-byte length, then the value.</summary>
    internal void WriteValue(ReadOnlySpan<byte> value)
    {
        EnsureCapacity(sizeof(int) + value.Length);
        BinaryPrimitives.WriteInt32LittleEndian(_buffer.AsSpan(_length), value.Length);
        value.CopyTo(_buffer.AsSpan(_length + sizeof(int)));
        _length += sizeof(int) + value.Length;
    }

    /// <summary>Appends raw bytes.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void Write(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return;
        }

        var required = _length + value.Length;
        if (required > _buffer.Length)
        {
            Grow(required);
        }

        value.CopyTo(_buffer.AsSpan(_length));
        _length = required;
    }

    internal void PatchInt32LittleEndian(int offset, int value)
    {
        if ((uint)offset > (uint)(_length - sizeof(int)))
        {
            throw new ArgumentOutOfRangeException(nameof(offset));
        }

        BinaryPrimitives.WriteInt32LittleEndian(_buffer.AsSpan(offset), value);
    }

    public void Advance(int count)
    {
        if (count < 0 || count > _buffer.Length - _length)
        {
            throw new ArgumentOutOfRangeException(nameof(count));
        }

        _length += count;
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        EnsureCapacity(sizeHint);
        return _buffer.AsMemory(_length);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        EnsureCapacity(sizeHint);
        return _buffer.AsSpan(_length);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void EnsureCapacity(int sizeHint)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(sizeHint);

        var required = checked(_length + Math.Max(sizeHint, 1));
        if (required <= _buffer.Length)
        {
            return;
        }

        Grow(required);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Grow(int required) =>
        Array.Resize(ref _buffer, Math.Max(required, checked(_buffer.Length * 2)));
}
