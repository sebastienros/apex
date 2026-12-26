using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Apex.MySqlClient.Internal;
using Apex.SqlClient;

namespace Apex.MySqlClient.Fuzz.Helpers;

/// <summary>
/// Zero-overhead accessors for <see cref="MySqlConnection"/> private protocol entry points so
/// the wire-session and auth-handshake fuzz targets can drive real connection instances over an
/// in-memory stream without modifying <c>src/</c>.
/// </summary>
internal static class MySqlWireAccessors
{
    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_isConnected")]
    internal static extern ref bool SocketIsConnected(Socket socket);

    [UnsafeAccessor(UnsafeAccessorKind.Constructor)]
    internal static extern MySqlConnection CreateConnection(
        MySqlConnectOptions options,
        Socket socket,
        Stream stream,
        bool secure,
        MySqlCapabilities capabilities,
        SqlAuthenticationMethod authenticationMethod);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "AuthenticateAsync")]
    internal static extern ValueTask AuthenticateAsync(
        MySqlConnection connection,
        MySqlHandshake handshake,
        byte sequence,
        CancellationToken cancellationToken);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "ApplySessionVariablesAsync")]
    internal static extern ValueTask ApplySessionVariablesAsync(
        MySqlConnection connection,
        CancellationToken cancellationToken);

    [UnsafeAccessor(UnsafeAccessorKind.StaticMethod, Name = "ComputeCapabilities")]
    internal static extern MySqlCapabilities ComputeCapabilities(
        MySqlConnection? ignored,
        MySqlConnectOptions options,
        MySqlHandshake handshake,
        bool upgradeToTls);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "SetServerVersion")]
    internal static extern void SetServerVersion(
        MySqlConnection connection,
        MySqlServerVersion version);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "ReadPrepareOk")]
    internal static extern (uint StatementId, int ColumnCount, int ParameterCount) ReadPrepareOk(
        MySqlConnection connection,
        ReadOnlySpan<byte> payload);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "HandleCompletionPacket")]
    internal static extern void HandleCompletionPacket(
        MySqlConnection connection,
        ReadOnlySpan<byte> payload);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "EnsureEndOfMetadata")]
    internal static extern void EnsureEndOfMetadata(
        MySqlConnection connection,
        ReadOnlySpan<byte> payload);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "TryCompleteResultSet")]
    internal static extern bool TryCompleteResultSet(
        MySqlConnection connection,
        ReadOnlySpan<byte> payload);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "InitializeAsync")]
    internal static extern ValueTask InitializeAdoReaderAsync(
        ApexDbDataReader reader,
        CancellationToken cancellationToken);

    [UnsafeAccessor(UnsafeAccessorKind.StaticMethod, Name = "ValidateOptions")]
    internal static extern void ValidateOptions(
        MySqlConnection? ignored,
        MySqlConnectOptions options);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "ToSqlValue")]
    internal static extern SqlValue ParameterToSqlValue(ApexDbParameter parameter);
}
