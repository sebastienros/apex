using Apex.MsSqlClient.Internal;
using Apex.SqlClient;
using Apex.SqlClient.Internal;

namespace Apex.MsSqlClient.Tests;

[TestClass]
[DoNotParallelize]
public sealed class MsSqlFeatureSwitchTests
{
    [TestMethod]
    public void FeatureSwitchesDefaultToEnabled()
    {
        Assert.IsTrue(SqlClientFeatures.EnableTls);
        Assert.IsTrue(SqlClientFeatures.EnableDiagnostics);
        Assert.IsTrue(SqlClientFeatures.EnableExperimentalLowLevelTls);
        Assert.IsTrue(MsSqlClientFeatures.EnableCodePages);
    }

    [TestMethod]
    public void DisablingTlsRejectsRequiredEncryptionModesAndAllowsDisable()
    {
        AppContext.SetSwitch("Apex.SqlClient.EnableTls", false);
        try
        {
            Assert.IsFalse(SqlClientFeatures.EnableTls);
            Assert.ThrowsExactly<NotSupportedException>(() =>
              MsSqlConnection.ValidateOptions(new MsSqlConnectOptions
              {
                  Host = "localhost",
                  EncryptionMode = MsSqlEncryptionMode.Require,
              }));
            Assert.ThrowsExactly<NotSupportedException>(() =>
              MsSqlConnection.ValidateOptions(new MsSqlConnectOptions
              {
                  Host = "localhost",
                  EncryptionMode = MsSqlEncryptionMode.Strict,
              }));

            MsSqlConnection.ValidateOptions(new MsSqlConnectOptions
            {
                Host = "localhost",
                EncryptionMode = MsSqlEncryptionMode.Disable,
            });
        }
        finally
        {
            AppContext.SetSwitch("Apex.SqlClient.EnableTls", true);
        }
    }

    [TestMethod]
    public void DisablingDiagnosticsShortCircuitsDiagnosticsHelpers()
    {
        AppContext.SetSwitch("Apex.SqlClient.EnableDiagnostics", false);
        try
        {
            Assert.IsFalse(SqlClientFeatures.EnableDiagnostics);
            Assert.IsFalse(SqlClientDiagnostics.IsEnabled);
            var activity = SqlClientDiagnostics.StartQuery(
              "sqlserver",
              "app",
              "localhost",
              1433,
              "SELECT");
            Assert.IsNull(activity);
            SqlClientDiagnostics.SetTag(activity, "k", "v");
            SqlClientDiagnostics.SetError(activity, "err");
            SqlClientDiagnostics.FinishQuery(activity, TimeSpan.FromMilliseconds(1), "sqlserver", "SELECT", null);
        }
        finally
        {
            AppContext.SetSwitch("Apex.SqlClient.EnableDiagnostics", true);
        }
    }

    [TestMethod]
    public void DisablingCodePagesKeepsSingleByteCollationsAndAsciiDbcsWorking()
    {
        AppContext.SetSwitch("Apex.MsSqlClient.EnableCodePages", false);
        try
        {
            Assert.IsFalse(MsSqlClientFeatures.EnableCodePages);
            // Embedded single-byte code pages (e.g. cp1252) decode without CodePagesEncodingProvider.
            Assert.AreEqual("€“”", TdsCollationCodec.Decode([0x80, 0x93, 0x94], 1252));
            // DBCS collations decode pure ASCII via the fast path without CodePagesEncodingProvider.
            Assert.AreEqual("ascii-936", TdsCollationCodec.Decode("ascii-936"u8, 936));
        }
        finally
        {
            AppContext.SetSwitch("Apex.MsSqlClient.EnableCodePages", true);
        }
    }
}
