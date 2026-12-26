using Apex.MsSqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class StreamingTokenReaderTarget
{
    private static readonly int[] s_chunkSizes = [1, 2, 3, 7, 17, 64, 512, int.MaxValue];
    private static readonly int[] s_packetSizes = [9, 11, 16, 64, 512, 4096];

    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
        {
            return;
        }

        var control = data[0];
        var body = data[1..];
        var chunkSize = s_chunkSizes[control & 0x07];
        var packetSize = s_packetSizes[(control >> 3) % s_packetSizes.Length];
        var rawPackets = (control & 0x20) != 0;
        var receiveBufferSize = (control & 0x40) != 0 ? 512 : 4096;
        var mode = (control >> 7) & 0x01;

        var wireBytes = rawPackets
            ? body.ToArray()
            : TdsPacketFramer.Frame(body, TdsMessageType.TabularResult, packetSize);

        if (mode == 0)
        {
            RunQueryParser(wireBytes, chunkSize, receiveBufferSize, nonQuery: (control & 0x10) != 0);
        }
        else
        {
            RunDirectStreamingTokens(wireBytes, chunkSize, receiveBufferSize);
        }
    }

    private static void RunQueryParser(
        byte[] wireBytes,
        int chunkSize,
        int receiveBufferSize,
        bool nonQuery)
    {
        using ChunkedMemoryStream stream = new(wireBytes, chunkSize);
        var packetReader = TdsPacketReader.CreateBuffered(stream, receiveBufferSize);
        MsSqlRowDecoder decoder = new(stringCacheCapacity: 16, stringCacheMaximumByteLength: 64);
        TdsResultShapeCache shapes = new();
        TdsQueryParser parser = new(decoder, shapes);

        try
        {
            TdsStreamingTokenReader tokens = new(packetReader, CancellationToken.None);
            for (var msg = 0; msg < 4; msg++)
            {
                var messageType = packetReader.BeginMessageAsync(CancellationToken.None)
                    .AsTask().GetAwaiter().GetResult();
                if (messageType != TdsMessageType.TabularResult)
                {
                    return;
                }

                if (nonQuery)
                {
                    var response = parser.ParseNonQueryMessageAsync(
                        tokens,
                        infoHandler: static _ => { },
                        environmentHandler: static _ => { },
                        returnValueHandler: static _ => { }).AsTask().GetAwaiter().GetResult();
                    if (response.IsFinal)
                    {
                        break;
                    }
                }
                else
                {
                    var response = parser.ParseMessageAsync(
                        tokens,
                        infoHandler: static _ => { },
                        environmentHandler: static _ => { },
                        returnValueHandler: static rv =>
                        {
                            try
                            {
                                _ = rv.GetPreparedHandle();
                            }
                            catch (InvalidDataException)
                            {
                            }
                        }).AsTask().GetAwaiter().GetResult();

                    if (response.IsFinal)
                    {
                        var current = response.Rows;
                        var rsCount = 0;
                        while (current is not null && rsCount++ < 16)
                        {
                            _ = current.Count;
                            _ = current.Columns.Count;
                            _ = current.AffectedRows;
                            current = current.Next;
                        }

                        break;
                    }
                }
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
        catch (NotSupportedException)
        {
        }
        finally
        {
            parser.Release();
            packetReader.Release();
        }
    }

    private static void RunDirectStreamingTokens(
        byte[] wireBytes,
        int chunkSize,
        int receiveBufferSize)
    {
        using ChunkedMemoryStream stream = new(wireBytes, chunkSize);
        var packetReader = TdsPacketReader.CreateBuffered(stream, receiveBufferSize);
        TdsResultShapeCache shapes = new();
        TdsRowBuffer rowBuffer = new();
        int[] fieldOffsets = new int[16];
        int[] fieldLengths = new int[16];

        try
        {
            TdsStreamingTokenReader tokens = new(packetReader, CancellationToken.None);
            _ = packetReader.BeginMessageAsync(CancellationToken.None)
                .AsTask().GetAwaiter().GetResult();

            TdsColumn[]? columns = null;
            var tokenCount = 0;
            while (tokens.HasRemaining && tokenCount++ < 256)
            {
                if (columns is not null && columns.Length > 0)
                {
                    if (columns.Length > fieldOffsets.Length)
                    {
                        fieldOffsets = new int[columns.Length];
                        fieldLengths = new int[columns.Length];
                    }

                    var scanned = 0;
                    while (scanned++ < 16 &&
                           TdsStreamingTokenReader.TryScanBufferedRow(
                               packetReader,
                               columns,
                               fieldOffsets,
                               fieldLengths))
                    {
                    }

                    if (!tokens.HasRemaining)
                    {
                        break;
                    }
                }

                var token = tokens.ReadTokenTypeAsync().AsTask().GetAwaiter().GetResult();
                switch (token)
                {
                    case TdsTokenType.ColumnMetadata:
                        var shape = tokens.ReadColumnMetadataAsync(shapes)
                            .AsTask().GetAwaiter().GetResult();
                        columns = shape.Columns;
                        break;
                    case TdsTokenType.Row:
                    case TdsTokenType.NbcRow:
                        if (columns is null)
                        {
                            return;
                        }

                        tokens.ReadRowAsync(columns, token == TdsTokenType.NbcRow, rowBuffer)
                            .AsTask().GetAwaiter().GetResult();
                        break;
                    case TdsTokenType.Done:
                    case TdsTokenType.DoneProc:
                    case TdsTokenType.DoneInProc:
                        _ = tokens.ReadDoneAsync().AsTask().GetAwaiter().GetResult();
                        columns = null;
                        break;
                    case TdsTokenType.Error:
                    case TdsTokenType.Info:
                        _ = tokens.ReadMessageAsync().AsTask().GetAwaiter().GetResult();
                        break;
                    case TdsTokenType.EnvironmentChange:
                        _ = tokens.ReadEnvironmentChangeAsync().AsTask().GetAwaiter().GetResult();
                        break;
                    case TdsTokenType.ReturnValue:
                        if ((tokenCount & 1) == 0)
                        {
                            _ = tokens.ReadReturnValueAsync().AsTask().GetAwaiter().GetResult();
                        }
                        else
                        {
                            tokens.SkipReturnValueAsync().AsTask().GetAwaiter().GetResult();
                        }

                        break;
                    default:
                        if (!tokens.TrySkipTokenAsync(token).AsTask().GetAwaiter().GetResult())
                        {
                            return;
                        }

                        break;
                }
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (EndOfStreamException)
        {
        }
        catch (NotSupportedException)
        {
        }
        finally
        {
            packetReader.Release();
        }
    }
}
