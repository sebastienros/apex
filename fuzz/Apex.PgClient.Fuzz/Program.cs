using System.Globalization;
using System.Text;
using Apex.PgClient.Fuzz.Targets;
using SharpFuzz;

namespace Apex.PgClient.Fuzz;

internal static class Program
{
    private static readonly (string Name, ReadOnlySpanAction Action)[] s_targets =
    [
        ("connection-string", ConnectionStringTarget.Run),
        ("wire-reader", WireReaderTarget.Run),
        ("text-codec", TextCodecTarget.Run),
        ("binary-codec", BinaryCodecTarget.Run),
        ("array-parser", ArrayParserTarget.Run),
        ("row-decoder", RowDecoderTarget.Run),
        ("scram-auth", ScramAuthTarget.Run),
        ("sql-text", SqlTextTarget.Run),
        ("wire-session", WireSessionTarget.Run),
        ("stateful-pool", StatefulPoolTarget.Run),
        ("differential", DifferentialTarget.Run),
        ("adonet", AdoNetTarget.Run),
        ("submachines", SubmachinesTarget.Run),
        ("pool-chaos", PoolChaosTarget.Run),
        ("scheduler-chaos", SchedulerChaosTarget.Run),
        ("ambient-tx-subscriber", AmbientTxSubscriberTarget.Run),
        ("wire-proxy-security", WireProxySecurityTarget.Run),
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
            Console.Error.WriteLine("No fuzz target specified. Set APEX_FUZZ_TARGET or pass target name / --list / --generate-seeds / --replay.");
            return 2;
        }

        var action = FindTarget(targetName);
        if (action is null)
        {
            Console.Error.WriteLine(string.Format(CultureInfo.InvariantCulture, "Unknown fuzz target '{0}'.", targetName));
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
            Console.Error.WriteLine(string.Format(CultureInfo.InvariantCulture, "Unknown fuzz target '{0}'.", targetName));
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
            Console.Error.WriteLine(string.Format(CultureInfo.InvariantCulture, "Path not found: '{0}'.", path));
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
                ReportCrash(targetName, file, data, ex);
            }
        }

        if (failures > 0)
        {
            Console.Error.WriteLine(string.Format(
                CultureInfo.InvariantCulture,
                "Replay finished with {0} failure(s) out of {1} input(s).",
                failures,
                files.Length));
            return 1;
        }

        Console.WriteLine(string.Format(
            CultureInfo.InvariantCulture,
            "Replay OK: {0} input(s) passed for target '{1}'.",
            files.Length,
            targetName));
        return 0;
    }

    private static void ReportCrash(string targetName, string file, byte[] data, Exception ex)
    {
        var sb = new StringBuilder();
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "=== CRASH REPLAY: target={0} file={1} len={2} ===", targetName, file, data.Length));
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "Exception: {0}: {1}", ex.GetType().FullName, ex.Message));
        sb.AppendLine(ex.ToString());
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "Input Base64: {0}", Convert.ToBase64String(data)));
        var hexLen = Math.Min(data.Length, 512);
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "Input Hex ({0}/{1} bytes): {2}", hexLen, data.Length, Convert.ToHexStringLower(data.AsSpan(0, hexLen))));
        Console.Error.WriteLine(sb.ToString());
    }
}
