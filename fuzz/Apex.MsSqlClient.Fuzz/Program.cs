using System.Globalization;
using System.Text;
using Apex.MsSqlClient.Fuzz.Targets;
using SharpFuzz;

namespace Apex.MsSqlClient.Fuzz;

internal static class Program
{
    private static readonly (string Name, ReadOnlySpanAction Action)[] s_targets =
    [
        ("connection-string", ConnectionStringTarget.Run),
        ("packet-io", PacketIoTarget.Run),
        ("prelogin-fedauth", PreLoginFedAuthTarget.Run),
        ("token-reader", TokenReaderTarget.Run),
        ("streaming-token-reader", StreamingTokenReaderTarget.Run),
        ("type-row-codec", TypeRowCodecTarget.Run),
        ("query-parser", QueryParserTarget.Run),
        ("wire-session", WireSessionTarget.Run),
        ("stateful-pool", StatefulPoolTarget.Run),
        ("differential", DifferentialTarget.Run),
        ("adonet", AdoNetTarget.Run),
        ("submachines", SubmachinesTarget.Run),
        ("pool-chaos", PoolChaosTarget.Run),
        ("tls-framing-writer", TlsFramingWriterTarget.Run),
        ("pipeline-pool-azure", PipelinePoolAzureTarget.Run),
    ];

    public static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            switch (args[0])
            {
                case "--list":
                    foreach (var (name, _) in s_targets)
                    {
                        Console.WriteLine(name);
                    }

                    return 0;

                case "--generate-seeds":
                    if (args.Length < 2)
                    {
                        Console.Error.WriteLine("Usage: --generate-seeds <output-dir>");
                        return 2;
                    }

                    SeedGenerator.GenerateAll(args[1]);
                    return 0;

                case "--replay":
                    if (args.Length < 3)
                    {
                        Console.Error.WriteLine("Usage: --replay <target> <file-or-dir>");
                        return 2;
                    }

                    return Replay(args[1], args[2]);
            }
        }

        var targetName = Environment.GetEnvironmentVariable("APEX_FUZZ_TARGET");
        if (string.IsNullOrWhiteSpace(targetName) && args.Length > 0)
        {
            targetName = args[0];
        }

        if (string.IsNullOrWhiteSpace(targetName))
        {
            Console.Error.WriteLine(
                "Missing fuzz target. Set APEX_FUZZ_TARGET or pass a target name, --list, --generate-seeds, or --replay.");
            return 2;
        }

        var action = FindTarget(targetName);
        if (action is null)
        {
            Console.Error.WriteLine($"Unknown fuzz target '{targetName}'.");
            return 2;
        }

        Fuzzer.LibFuzzer.Run(action);
        return 0;
    }

    private static ReadOnlySpanAction? FindTarget(string name)
    {
        foreach (var (targetName, action) in s_targets)
        {
            if (string.Equals(targetName, name, StringComparison.Ordinal))
            {
                return action;
            }
        }

        return null;
    }

    private static int Replay(string targetName, string path)
    {
        var action = FindTarget(targetName);
        if (action is null)
        {
            Console.Error.WriteLine($"Unknown fuzz target '{targetName}'.");
            return 2;
        }

        List<string> files = [];
        if (File.Exists(path))
        {
            files.Add(path);
        }
        else if (Directory.Exists(path))
        {
            files.AddRange(Directory.EnumerateFiles(path, "*", SearchOption.TopDirectoryOnly)
                .OrderBy(static f => f, StringComparer.Ordinal));
        }
        else
        {
            Console.Error.WriteLine($"Replay path not found: {path}");
            return 2;
        }

        var failures = 0;
        foreach (var file in files)
        {
            var data = File.ReadAllBytes(file);
            try
            {
                action(data);
            }
            catch (Exception ex)
            {
                failures++;
                Console.Error.WriteLine($"=== REPLAY FAILURE [{targetName}] {file} ({data.Length} bytes) ===");
                Console.Error.WriteLine($"Exception: {ex.GetType().FullName}: {ex.Message}");
                Console.Error.WriteLine(ex.ToString());
                Console.Error.WriteLine($"Base64 ({data.Length} bytes): {Convert.ToBase64String(data)}");
                Console.Error.WriteLine($"Hex: {FormatHex(data)}");
            }
        }

        if (failures > 0)
        {
            Console.Error.WriteLine($"Replay finished with {failures}/{files.Count} failure(s).");
            return 1;
        }

        Console.WriteLine($"Replay OK [{targetName}]: {files.Count} file(s) passed.");
        return 0;
    }

    private static string FormatHex(ReadOnlySpan<byte> data)
    {
        var previewLen = Math.Min(data.Length, 512);
        StringBuilder sb = new(previewLen * 3 + 32);
        for (var i = 0; i < previewLen; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }

            sb.Append(data[i].ToString("x2", CultureInfo.InvariantCulture));
        }

        if (data.Length > previewLen)
        {
            sb.Append(CultureInfo.InvariantCulture, $" ... (+{data.Length - previewLen} bytes)");
        }

        return sb.ToString();
    }
}
