using Apex.PgClient;

namespace Apex.SqlClient.AdoNet.Tests;

[TestClass]
public sealed class PgAdoConnectionStringTests
{
    [TestMethod]
    public void ParsesAdoNetSemicolonConnectionString()
    {
        var options = PgAdoConnectionString.Parse(
            "Host=db.example;Port=5544;Username=app;Pass" +
            "word=\"secret value;with \"\"quotes\"\" and \\ 'single'\";Database=app;sslmode=disable;");

        Assert.AreEqual("db.example", options.Host);
        Assert.AreEqual(5544, options.Port);
        Assert.AreEqual("app", options.Username);
        Assert.AreEqual("secret value;with \"quotes\" and \\ 'single'", options.Password);
        Assert.AreEqual("app", options.Database);
        Assert.AreEqual(PgSslMode.Disable, options.SslMode);
    }

    [TestMethod]
    public void ParsesSingleQuotedAndUnquotedAdoNetValues()
    {
        var options = PgAdoConnectionString.Parse(" Host = db ; Password='it''s' ; Database=app");

        Assert.AreEqual("db", options.Host);
        Assert.AreEqual("it's", options.Password);
        Assert.AreEqual("app", options.Database);
    }

    [TestMethod]
    [DataRow("host=db password=secret dbname=app")]
    [DataRow("postgresql://app:secret@db/app;ignored")]
    public void PassesLibpqKeywordStringsAndUrisToTheNativeParser(string connectionString) =>
        Assert.AreEqual(connectionString, PgAdoConnectionString.ToNative(connectionString));

    [TestMethod]
    public void EmptyConnectionStringUsesDefaults() =>
        Assert.AreEqual(new PgConnectOptions().Host, PgAdoConnectionString.Parse(string.Empty).Host);

    [TestMethod]
    [DataRow("Host=db;Password=\"unterminated")]
    [DataRow("Host=db;=value")]
    [DataRow("Host=db;Database")]
    [DataRow("Host=db;Password=\"a\"b")]
    public void RejectsMalformedAdoNetStrings(string connectionString) =>
        Assert.ThrowsExactly<FormatException>(() => PgAdoConnectionString.Parse(connectionString));

    [TestMethod]
    public void ConnectionKeepsTheOriginalConnectionString()
    {
        const string connectionString = "Host=db.example;Database=app";
        using PgDbConnection connection = new(connectionString);

        Assert.AreEqual(connectionString, connection.ConnectionString);
        Assert.AreEqual("db.example", connection.DataSource);
        Assert.AreEqual("app", connection.Database);
    }

    [TestMethod]
    public void LibpqSingleQuotedSemicolonAndSingleEntryDoubleQuotedAdoStringsParseCleanly()
    {
        using PgDbConnection libpq = new("host=localhost password='a;b' dbname=app");
        Assert.AreEqual("localhost", libpq.DataSource);
        Assert.AreEqual("app", libpq.Database);

        using PgDbConnection singleDoubleQuoted = new("Host=\"my host\"");
        Assert.AreEqual("my host", singleDoubleQuoted.DataSource);
    }

    [TestMethod]
    public void ParsesAdoNetUnquotedQuotesAndTrailingBackslashes()
    {
        var withApostrophe = PgAdoConnectionString.Parse(
            "Host=a'b;Port=5433;Username=u;Password=it's;Database=app");
        Assert.AreEqual("a'b", withApostrophe.Host);
        Assert.AreEqual(5433, withApostrophe.Port);
        Assert.AreEqual("u", withApostrophe.Username);
        Assert.AreEqual("it's", withApostrophe.Password);
        Assert.AreEqual("app", withApostrophe.Database);

        var withDoubleQuote = PgAdoConnectionString.Parse("Host=db;Password=a\"b;Database=app");
        Assert.AreEqual("db", withDoubleQuote.Host);
        Assert.AreEqual("a\"b", withDoubleQuote.Password);
        Assert.AreEqual("app", withDoubleQuote.Database);

        var singleQuotedTrailingBackslash = PgAdoConnectionString.Parse(@"Password='\';Host=db;Port=5433");
        Assert.AreEqual(@"\", singleQuotedTrailingBackslash.Password);
        Assert.AreEqual("db", singleQuotedTrailingBackslash.Host);
        Assert.AreEqual(5433, singleQuotedTrailingBackslash.Port);

        var singleQuotedDoubleBackslash = PgAdoConnectionString.Parse(@"Password='\\';Host=db");
        Assert.AreEqual(@"\\", singleQuotedDoubleBackslash.Password);
        Assert.AreEqual("db", singleQuotedDoubleBackslash.Host);

        var unquotedTrailingBackslash = PgAdoConnectionString.Parse(@"Host=db\;Port=5433");
        Assert.AreEqual(@"db\", unquotedTrailingBackslash.Host);
        Assert.AreEqual(5433, unquotedTrailingBackslash.Port);
    }

    [TestMethod]
    public void PreservesLibpqStringsWithMidValueQuotesAndEscapedQuotesBeforeSemicolon()
    {
        const string unquotedDoubleQuote = "host=db password=a\"b dbname=app";
        Assert.AreEqual(unquotedDoubleQuote, PgAdoConnectionString.ToNative(unquotedDoubleQuote));
        var unquotedOptions = PgAdoConnectionString.Parse(unquotedDoubleQuote);
        Assert.AreEqual("a\"b", unquotedOptions.Password);
        Assert.AreEqual("app", unquotedOptions.Database);

        const string escapedQuoteBeforeSemicolon = @"host=db password='a\';b' dbname=app";
        Assert.AreEqual(escapedQuoteBeforeSemicolon, PgAdoConnectionString.ToNative(escapedQuoteBeforeSemicolon));
        var escapedQuoteOptions = PgAdoConnectionString.Parse(escapedQuoteBeforeSemicolon);
        Assert.AreEqual("a';b", escapedQuoteOptions.Password);
        Assert.AreEqual("app", escapedQuoteOptions.Database);

        const string escapedBackslashBeforeQuotedSemicolon = @"host=db password=a\\ dbname='x;y'";
        Assert.AreEqual(
            escapedBackslashBeforeQuotedSemicolon,
            PgAdoConnectionString.ToNative(escapedBackslashBeforeQuotedSemicolon));
        var escapedBackslashOptions = PgAdoConnectionString.Parse(escapedBackslashBeforeQuotedSemicolon);
        Assert.AreEqual(@"a\", escapedBackslashOptions.Password);
        Assert.AreEqual("x;y", escapedBackslashOptions.Database);
    }

    [TestMethod]
    public void PreservesLastWriterWinsAcrossMixedAliasesInAdoNetConnectionStrings()
    {
        var options = PgAdoConnectionString.Parse(
            "Host=db;User=a;Username=b;User=c;Database=x;DbName=y;Database=z;" +
            "Channel_Binding=disable;ChannelBinding=require;Channel_Binding=prefer");

        Assert.AreEqual("c", options.Username);
        Assert.AreEqual("z", options.Database);
        Assert.AreEqual(PgChannelBinding.Prefer, options.ChannelBinding);
    }
}
