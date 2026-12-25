using System.Diagnostics.CodeAnalysis;

namespace Apex.MsSqlClient.Internal;

internal static class MsSqlClientFeatures
{
    [FeatureSwitchDefinition("Apex.MsSqlClient.EnableCodePages")]
    internal static bool EnableCodePages =>
      !AppContext.TryGetSwitch("Apex.MsSqlClient.EnableCodePages", out var enabled) || enabled;
}
