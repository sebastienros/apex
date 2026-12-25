using System.Diagnostics.CodeAnalysis;

namespace Apex.SqlClient.Internal;

internal static class SqlClientFeatures
{
    [FeatureSwitchDefinition("Apex.SqlClient.EnableTls")]
    internal static bool EnableTls =>
      !AppContext.TryGetSwitch("Apex.SqlClient.EnableTls", out var enabled) || enabled;

    [FeatureSwitchDefinition("Apex.SqlClient.EnableDiagnostics")]
    internal static bool EnableDiagnostics =>
      !AppContext.TryGetSwitch("Apex.SqlClient.EnableDiagnostics", out var enabled) || enabled;

    [FeatureSwitchDefinition("Apex.SqlClient.EnableExperimentalLowLevelTls")]
    internal static bool EnableExperimentalLowLevelTls =>
      !AppContext.TryGetSwitch("Apex.SqlClient.EnableExperimentalLowLevelTls", out var enabled) ||
      enabled;
}
