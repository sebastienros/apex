using Apex.PgClient.Internal;
using Apex.SqlClient;

namespace Apex.PgClient.Fuzz.Targets;

internal static class WireReaderTarget
{
    public static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var chunkMode = data[0] & 7;
        var flags = data[1];
        var useTryPeek = (flags & 1) != 0;
        var maxLen = (flags & 6) switch
        {
            0 => PgWireReader.MaximumPreAuthMessageLength,
            2 => 64 * 1024,
            4 => 4 * 1024,
            _ => 64 * 1024 * 1024,
        };

        var wireBytes = data[2..];
        using var stream = new FuzzDuplexStream(wireBytes, chunkMode);
        var reader = new PgWireReader(stream);
        try
        {
            var messageCount = 0;
            while (messageCount < 4096)
            {
                PgWireMessage message;
                if (useTryPeek && reader.TryPeek(out var peeked, out var totalLength, maxLen))
                {
                    reader.Consume(totalLength);
                    message = peeked;
                }
                else
                {
                    message = reader.ReadAsync(CancellationToken.None, maxLen).AsTask().GetAwaiter().GetResult();
                }

                using (message)
                {
                    messageCount++;
                    ParseBackendMessage(message.Type, message.Payload.Span);
                }

                _ = reader.HasBufferedData;
                _ = reader.BufferLength;
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
        finally
        {
            reader.CompleteAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static void ParseBackendMessage(byte type, ReadOnlySpan<byte> payload)
    {
        PgPayloadReader r = new(payload);
        switch (type)
        {
            case (byte)'R': // Authentication
                var authType = r.ReadInt32();
                switch (authType)
                {
                    case 5:
                        _ = r.ReadSpan(4);
                        break;
                    case 10:
                        while (r.Remaining > 0)
                        {
                            var mech = r.ReadCString();
                            if (mech.Length == 0)
                            {
                                break;
                            }
                        }

                        break;
                    case 11:
                    case 12:
                        _ = r.ReadString(r.Remaining);
                        break;
                }

                break;

            case (byte)'E': // ErrorResponse
            case (byte)'N': // NoticeResponse
                var pgEx = PgInternals.ParseError(payload);
                _ = pgEx.IsTransient;
                _ = pgEx.IsFatal;
                _ = pgEx.IsTransactionAbort;
                break;

            case (byte)'T': // RowDescription
                _ = PgInternals.ParseColumnsArray(payload, null);
                _ = PgInternals.ParseColumnsArray(payload, SqlDataFormat.Binary);
                break;

            case (byte)'D': // DataRow
                var fieldCount = PgRowDecoder.GetFieldCount(payload);
                _ = r.ReadInt16();
                for (var i = 0; i < fieldCount && r.Remaining > 0; i++)
                {
                    var len = r.ReadInt32();
                    if (len >= 0)
                    {
                        _ = r.ReadSpan(len);
                    }
                }

                break;

            case (byte)'C': // CommandComplete
                _ = PgInternals.ParseCommandCompletion(payload);
                break;

            case (byte)'Z': // ReadyForQuery
                if (r.Remaining >= 1)
                {
                    _ = r.ReadByte();
                }

                break;

            case (byte)'K': // BackendKeyData
                _ = r.ReadInt32();
                _ = r.ReadInt32();
                break;

            case (byte)'S': // ParameterStatus
                _ = r.ReadCString();
                _ = r.ReadCString();
                break;

            case (byte)'A': // NotificationResponse
                _ = r.ReadInt32();
                _ = r.ReadCString();
                _ = r.ReadCString();
                break;

            case (byte)'t': // ParameterDescription
                var paramCount = r.ReadInt16();
                for (var i = 0; i < paramCount; i++)
                {
                    _ = r.ReadInt32();
                }

                break;

            case (byte)'G': // CopyInResponse
            case (byte)'H': // CopyOutResponse
                _ = r.ReadByte();
                var copyCols = r.ReadInt16();
                for (var i = 0; i < copyCols; i++)
                {
                    _ = r.ReadInt16();
                }

                break;

            case (byte)'d': // CopyData
            case (byte)'c': // CopyDone
            case (byte)'1': // ParseComplete
            case (byte)'2': // BindComplete
            case (byte)'3': // CloseComplete
            case (byte)'n': // NoData
            case (byte)'s': // PortalSuspended
            case (byte)'I': // EmptyQueryResponse
                _ = r.ReadSpan(r.Remaining);
                break;

            case (byte)'v': // NegotiateProtocolVersion
                _ = r.ReadInt32();
                var unrecognized = r.ReadInt32();
                for (var i = 0; i < unrecognized && r.Remaining > 0; i++)
                {
                    _ = r.ReadCString();
                }

                break;

            default:
                if (r.Remaining >= 4)
                {
                    _ = r.ReadInt32();
                }

                if (r.Remaining > 0)
                {
                    _ = r.ReadBytes(r.Remaining);
                }

                break;
        }
    }
}
