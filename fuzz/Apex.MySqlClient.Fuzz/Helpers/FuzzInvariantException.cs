namespace Apex.MySqlClient.Fuzz.Helpers;

/// <summary>
/// Dedicated exception type thrown when a fuzz harness invariant is violated (security leak,
/// exception translation leak, deadlock, slot leak, pool poisoning, protocol desync, etc.),
/// so it is never accidentally caught by expected-exception filters.
/// </summary>
internal sealed class FuzzInvariantException : Exception
{
    internal FuzzInvariantException(string message)
        : base(message)
    {
    }

    internal FuzzInvariantException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
