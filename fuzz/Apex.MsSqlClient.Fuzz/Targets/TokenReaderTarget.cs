using Apex.MsSqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz.Targets;

internal static class TokenReaderTarget
{
    internal static void Run(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        var control = data[0];
        var body = data[1..];
        switch (control & 0x03)
        {
            case 0:
            case 1:
                RunTokenStream(body);
                break;
            case 2:
                RunParseMessage(body);
                break;
            default:
                RunParseEnvironmentChange(body);
                break;
        }
    }

    private static void RunTokenStream(ReadOnlySpan<byte> body)
    {
        var memory = body.ToArray();
        TdsTokenReader reader = new(memory);
        IReadOnlyList<TdsColumn>? columns = null;
        TdsRowBuffer row = new();

        try
        {
            var tokenCount = 0;
            while (reader.HasRemaining && tokenCount++ < 256)
            {
                var token = reader.ReadTokenType();
                switch (token)
                {
                    case TdsTokenType.ColumnMetadata:
                        columns = reader.ReadColumns();
                        break;
                    case TdsTokenType.Row:
                    case TdsTokenType.NbcRow:
                        if (columns is null)
                        {
                            return;
                        }

                        reader.ReadRow(columns, token == TdsTokenType.NbcRow, row);
                        break;
                    case TdsTokenType.Done:
                    case TdsTokenType.DoneProc:
                    case TdsTokenType.DoneInProc:
                        _ = reader.ReadDone();
                        break;
                    case TdsTokenType.Error:
                    case TdsTokenType.Info:
                        _ = reader.ReadMessage();
                        break;
                    case TdsTokenType.LoginAck:
                        _ = reader.ReadLoginAck();
                        break;
                    case TdsTokenType.EnvironmentChange:
                        _ = reader.ReadEnvironmentChange();
                        break;
                    case TdsTokenType.ReturnStatus:
                        reader.SkipReturnStatus();
                        break;
                    case TdsTokenType.ReturnValue:
                        var rv = reader.ReadReturnValue();
                        try
                        {
                            _ = rv.GetPreparedHandle();
                        }
                        catch (InvalidDataException)
                        {
                        }

                        break;
                    case TdsTokenType.FeatureExtAck:
                        _ = reader.ReadFeatureExtAck();
                        break;
                    case TdsTokenType.FedAuthInfo:
                        _ = reader.ReadFedAuthInfo();
                        break;
                    case TdsTokenType.Order:
                    case TdsTokenType.TableName:
                    case TdsTokenType.ColumnInfo:
                    case TdsTokenType.Sspi:
                        reader.SkipUShortLengthToken();
                        break;
                    case TdsTokenType.SessionState:
                        reader.SkipUIntLengthToken();
                        break;
                    default:
                        return;
                }
            }
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
    }

    private static void RunParseMessage(ReadOnlySpan<byte> body)
    {
        try
        {
            var info = TdsTokenReader.ParseMessage(body);
            _ = info.Number;
            _ = info.Message.Length;
        }
        catch (InvalidDataException)
        {
        }
    }

    private static void RunParseEnvironmentChange(ReadOnlySpan<byte> body)
    {
        try
        {
            var change = TdsTokenReader.ParseEnvironmentChange(body);
            _ = change.Database;
            _ = change.PacketSize;
            _ = change.TransactionDescriptor;
            _ = change.Routing;
        }
        catch (InvalidDataException)
        {
        }
        catch (NotSupportedException)
        {
        }
    }
}
