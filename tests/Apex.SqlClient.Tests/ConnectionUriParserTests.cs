using Apex.SqlClient.Internal;

namespace Apex.SqlClient.Tests;

[TestClass]
public sealed class ConnectionUriParserTests
{
    [TestMethod]
    public void ParsesStandardDatabaseConnectionUris()
    {
        Assert.IsTrue(ConnectionUriParser.TryParse(
          "SQLSERVER://app%20user:s%40cret@DB.EXAMPLE:1444/app%20db?encrypt=strict#ignored",
          out var uri));

        Assert.AreEqual("sqlserver", uri.Scheme);
        Assert.AreEqual("db.example", uri.Host);
        Assert.AreEqual(1444, uri.Port);
        Assert.AreEqual("/app%20db", uri.Path);
        Assert.AreEqual("app%20user:s%40cret", uri.UserInfo);
        Assert.AreEqual("?encrypt=strict", uri.Query);
    }

    [TestMethod]
    public void ParsesIpv6AndOptionalParts()
    {
        Assert.IsTrue(ConnectionUriParser.TryParse("sqlserver://sa:pw@[::1]:14330/app", out var ipv6WithPort));
        Assert.AreEqual("::1", ipv6WithPort.Host);
        Assert.AreEqual(14330, ipv6WithPort.Port);
        Assert.AreEqual("/app", ipv6WithPort.Path);
        Assert.AreEqual("sa:pw", ipv6WithPort.UserInfo);

        Assert.IsTrue(ConnectionUriParser.TryParse("postgres://[2001:db8::1]/db", out var ipv6NoPort));
        Assert.AreEqual("2001:db8::1", ipv6NoPort.Host);
        Assert.IsNull(ipv6NoPort.Port);
        Assert.AreEqual("/db", ipv6NoPort.Path);

        Assert.IsTrue(ConnectionUriParser.TryParse("mysql://localhost:/app", out var emptyPort));
        Assert.AreEqual("localhost", emptyPort.Host);
        Assert.IsNull(emptyPort.Port);

        Assert.IsTrue(ConnectionUriParser.TryParse("mysql:///app", out var emptyHost));
        Assert.AreEqual(string.Empty, emptyHost.Host);
        Assert.IsNull(emptyHost.Port);
        Assert.AreEqual("/app", emptyHost.Path);

        Assert.IsTrue(ConnectionUriParser.TryParse("postgresql://host/app;ignored", out var semicolonPath));
        Assert.AreEqual("/app;ignored", semicolonPath.Path);
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("   ")]
    [DataRow("host=localhost;database=app")]
    [DataRow("1bad://host/db")]
    [DataRow("bad!scheme://host/db")]
    [DataRow("sqlserver://a@b@host/db")]
    [DataRow("sqlserver://host:70000/db")]
    [DataRow("sqlserver://host:abc/db")]
    [DataRow("sqlserver://::1:1433/db")]
    [DataRow("sqlserver://[::1/db")]
    [DataRow("sqlserver://[not-ipv6]/db")]
    [DataRow("sqlserver://[::1]extra/db")]
    [DataRow("sqlserver://bad host/db")]
    public void RejectsMalformedUris(string value)
    {
        Assert.IsFalse(ConnectionUriParser.TryParse(value, out _));
    }

    [TestMethod]
    public void UnescapesUtf8PlusAndLongPercentEncodedSequences()
    {
        Assert.AreEqual("plain", ConnectionUriParser.UnescapeDataString("plain"));
        Assert.AreEqual("a+b", ConnectionUriParser.UnescapeDataString("a+b", plusAsSpace: false));
        Assert.AreEqual("a b", ConnectionUriParser.UnescapeDataString("a+b", plusAsSpace: true));
        Assert.AreEqual("é/中/%ZZ/%2/%", ConnectionUriParser.UnescapeDataString("%C3%A9/%E4%B8%AD/%ZZ/%2/%"));
        Assert.AreEqual("a b+c", ConnectionUriParser.UnescapeDataString("a+b%2Bc", plusAsSpace: true));

        // Exceeds stackalloc buffer (128 bytes) to exercise ArrayPool growth.
        var repeatedEncoded = string.Concat(Enumerable.Repeat("%C3%A9", 100));
        var expected = new string('é', 100);
        Assert.AreEqual(expected, ConnectionUriParser.UnescapeDataString(repeatedEncoded));
    }
}
