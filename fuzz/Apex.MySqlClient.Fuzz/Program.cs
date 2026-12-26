using System.Globalization;
using Apex.MySqlClient.Fuzz.Targets;
using SharpFuzz;

namespace Apex.MySqlClient.Fuzz;

internal static class Program
{
    private static readonly (string Name, ReadOnlySpanAction Action)[] s_targets =
    [
        ("connection-string", ConnectionStringTarget.Run),
        ("packet-reader", PacketReaderTarget.Run),
        ("packets", PacketsTarget.Run),
        ("text-codec", TextCodecTarget.Run),
        ("binary-codec", BinaryCodecTarget.Run),
        ("auth-handshake", AuthHandshakeTarget.Run),
        ("wire-session", WireSessionTarget.Run),
        ("stateful-pool", StatefulPoolTarget.Run),
        ("differential", DifferentialTarget.Run),
        ("adonet", AdoNetTarget.Run),
        ("submachines", SubmachinesTarget.Run),
        ("pool-chaos", PoolChaosTarget.Run),
        ("handshake-security", HandshakeSecurityTarget.Run),
        ("writer-pool-stress", WriterPoolStressTarget.Run),
    ];

    internal static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            if (string.Equals(args[0], "--list", StringComparison.Ordinal))
            {
                foreach (var (name, _) in s_targets)
                {
                    Console.WriteLine(name);
                }

                return 0;
            }

            if (string.Equals(args[0], "--generate-seeds", StringComparison.Ordinal))
            {
                if (args.Length < 2)
                {
                    Console.Error.WriteLine("Usage: --generate-seeds <dir>");
                    return 2;
                }

                SeedGenerator.GenerateAll(args[1]);
                return 0;
            }

            if (string.Equals(args[0], "--replay", StringComparison.Ordinal))
            {
                if (args.Length < 3)
                {
                    Console.Error.WriteLine("Usage: --replay <target> <file-or-dir>");
                    return 2;
                }

                return Replay(args[1], args[2]);
            }
        }

        var targetName = Environment.GetEnvironmentVariable("APEX_FUZZ_TARGET");
        if (string.IsNullOrWhiteSpace(targetName) && args.Length > 0 && !args[0].StartsWith('-'))
        {
            targetName = args[0];
        }

        if (string.IsNullOrWhiteSpace(targetName))
        {
            Console.Error.WriteLine("Specify target via APEX_FUZZ_TARGET or first argument, or use --list / --generate-seeds / --replay.");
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

        string[] files;
        if (File.Exists(path))
        {
            files = [path];
        }
        else if (Directory.Exists(path))
        {
            files = Directory.GetFiles(path);
            Array.Sort(files, StringComparer.Ordinal);
        }
        else
        {
            Console.Error.WriteLine($"Path not found: {path}");
            return 2;
        }

        var failures = 0;
        foreach (var file in files)
        {
            var bytes = File.ReadAllBytes(file);
            try
            {
                action(bytes);
            }
            catch (Exception ex)
            {
                failures++;
                Console.Error.WriteLine($"=== REPLAY FAILURE [{targetName}] {file} ({bytes.Length.ToString(CultureInfo.InvariantCulture)} bytes) ===");
                Console.Error.WriteLine(ex.ToString());
                Console.Error.WriteLine($"BASE64: {Convert.ToBase64String(bytes)}");
                var hexLimit = Math.Min(bytes.Length, 256);
                Console.Error.WriteLine($"HEX (first {hexLimit.ToString(CultureInfo.InvariantCulture)}/{bytes.Length.ToString(CultureInfo.InvariantCulture)} bytes): {Convert.ToHexString(bytes.AsSpan(0, hexLimit))}");
            }
        }

        if (failures == 0)
        {
            Console.WriteLine($"Replayed {files.Length.ToString(CultureInfo.InvariantCulture)} file(s) for '{targetName}': OK");
            return 0;
        }

        Console.Error.WriteLine($"Replayed {files.Length.ToString(CultureInfo.InvariantCulture)} file(s) for '{targetName}': {failures.ToString(CultureInfo.InvariantCulture)} FAILED");
        return 1;
    }
}
