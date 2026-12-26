using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Apex.PgClient.Fuzz;

internal static class SeedGenerator
{
    public static void GenerateAll(string rootDir)
    {
        GenerateConnectionStringSeeds(Path.Combine(rootDir, "connection-string"));
        GenerateWireReaderSeeds(Path.Combine(rootDir, "wire-reader"));
        GenerateTextCodecSeeds(Path.Combine(rootDir, "text-codec"));
        GenerateBinaryCodecSeeds(Path.Combine(rootDir, "binary-codec"));
        GenerateArrayParserSeeds(Path.Combine(rootDir, "array-parser"));
        GenerateRowDecoderSeeds(Path.Combine(rootDir, "row-decoder"));
        GenerateScramAuthSeeds(Path.Combine(rootDir, "scram-auth"));
        GenerateSqlTextSeeds(Path.Combine(rootDir, "sql-text"));
        GenerateWireSessionSeeds(Path.Combine(rootDir, "wire-session"));
    }

    private static void WriteSeeds(string dir, IReadOnlyList<byte[]> seeds)
    {
        Directory.CreateDirectory(dir);
        for (var i = 0; i < seeds.Count; i++)
        {
            var path = Path.Combine(dir, string.Format(CultureInfo.InvariantCulture, "seed_{0:D3}.bin", i));
            File.WriteAllBytes(path, seeds[i]);
        }
    }

    private static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    private static void GenerateConnectionStringSeeds(string dir)
    {
        string[] texts =
        [
            "host=localhost port=5432 user=postgres password=secret dbname=mydb",
            "host=db.example port=5544 user='app user' password='s\\'ecret\\\\x' database='app db' sslmode=require",
            "host=localhost username=u\\ name password=ab;cd\"ef pipelininglimit=64 cachepreparedstatements=true",
            "host=db sslmode=verify-full sslnegotiation=direct channel_binding=require application_name=fuzz",
            "host=db search_path=public TimeZone=UTC DateStyle='ISO, MDY' IntervalStyle=iso_8601 extra_float_digits=2",
            "host=db options='-c statement_timeout=5000' useexperimentallowleveltls=false client_encoding=UTF8",
            "postgres://alice:s%40cret@db.example:5432/app%20db?sslmode=prefer&channel_binding=prefer",
            "postgresql://[::1]:5432/mydb?application_name=test+app&options=-c%20search_path%3Dpublic",
            "postgresql://user@localhost/db?sslmode=disable#fragment",
            "postgres://user:pass@127.0.0.1:/db",
            "Host=localhost;Port=5432;Username=postgres;Password=\"my\"\"pass;1\";Database=app;SslMode=require",
            "Host=db;Password='it''s;secret';Application_Name=ado",
            "host=db pasword=hunter2",
            "host=db sslrootcert=/ca.pem",
            "host=db sslmode=99",
            "host=db port=99999",
            "host='unterminated",
            "host=val\\",
            "postgresql://user@bad@@host/db",
            "   ",
        ];

        WriteSeeds(dir, [.. texts.Select(Utf8)]);
    }

    private static void GenerateWireReaderSeeds(string dir)
    {
        var F = FuzzHelpers.Frame;
        var J = FuzzHelpers.Join;

        List<byte[]> seeds =
        [
            J([0, 0], F((byte)'R', FuzzHelpers.Int32BE(0))),
            J([1, 1], F((byte)'R', FuzzHelpers.Int32BE(3))),
            J([2, 0], F((byte)'R', J(FuzzHelpers.Int32BE(5), [1, 2, 3, 4]))),
            J([3, 1], F((byte)'R', J(FuzzHelpers.Int32BE(10), Utf8("SCRAM-SHA-256\0SCRAM-SHA-256-PLUS\0\0")))),
            J([4, 0], F((byte)'R', J(FuzzHelpers.Int32BE(11), Utf8("r=abc,s=AAAA,i=4096")))),
            J([5, 1], F((byte)'R', J(FuzzHelpers.Int32BE(12), Utf8("v=AAAA")))),
            J([0, 2], F((byte)'E', Utf8("SERROR\0VERROR\0C23505\0Mduplicate key\0Dkey exists\0Hhint\0P12\0p3\0qSELECT 1\0Wwhere\0spublic\0tusers\0cid\0dint4\0npk\0Ffile.c\0L42\0Rexec\0\0"))),
            J([1, 3], F((byte)'N', Utf8("SNOTICE\0C00000\0Mhello notice\0\0"))),
            J([6, 1], F((byte)'T', J(FuzzHelpers.Int16BE(2), FuzzHelpers.ColumnDesc("id", 23, 4, -1, 0), FuzzHelpers.ColumnDesc("name", 25, -1, -1, 1)))),
            J([7, 1], F((byte)'D', FuzzHelpers.DataRowPayload(Utf8("42"), null, Utf8("hello")))),
            J([0, 0], F((byte)'C', FuzzHelpers.CString("SELECT 1"))),
            J([0, 1], F((byte)'C', FuzzHelpers.CString("INSERT 0 123"))),
            J([1, 0], F((byte)'Z', [(byte)'I'])),
            J([2, 1], F((byte)'K', J(FuzzHelpers.Int32BE(1234), FuzzHelpers.Int32BE(5678)))),
            J([3, 0], F((byte)'S', J(FuzzHelpers.CString("server_version"), FuzzHelpers.CString("16.4 (Debian)")))),
            J([4, 1], F((byte)'A', J(FuzzHelpers.Int32BE(99), FuzzHelpers.CString("events"), FuzzHelpers.CString("payload")))),
            J([5, 0], F((byte)'t', J(FuzzHelpers.Int16BE(2), FuzzHelpers.Int32BE(23), FuzzHelpers.Int32BE(25)))),
            J([6, 1], F((byte)'G', J([1], FuzzHelpers.Int16BE(2), FuzzHelpers.Int16BE(1), FuzzHelpers.Int16BE(1)))),
            J([0, 1], J(
                F((byte)'1', []),
                F((byte)'2', []),
                F((byte)'3', []),
                F((byte)'n', []),
                F((byte)'s', []),
                F((byte)'I', []),
                F((byte)'d', [1, 2, 3]),
                F((byte)'c', []),
                F((byte)'v', J(FuzzHelpers.Int32BE(196608), FuzzHelpers.Int32BE(1), FuzzHelpers.CString("opt"))),
                F((byte)'Z', [(byte)'T']))),
            J([1, 0], [(byte)'D', 0, 0, 0, 3]), // invalid length < 4
        ];

        WriteSeeds(dir, seeds);
    }

    private static byte OidIndex(uint oid)
    {
        var idx = Array.IndexOf(FuzzHelpers.AllOids, oid);
        return checked((byte)(idx >= 0 ? idx : 0));
    }

    private static void GenerateTextCodecSeeds(string dir)
    {
        static byte[] Seed(uint oid, string text) => [OidIndex(oid), .. Utf8(text)];

        var baseDirect = (byte)FuzzHelpers.AllOids.Length;
        List<byte[]> seeds =
        [
            Seed(16, "t"),
            Seed(16, "f"),
            Seed(17, "\\x0001feff"),
            Seed(20, "9223372036854775807"),
            Seed(21, "-32768"),
            Seed(23, "42"),
            Seed(25, "hello world"),
            Seed(114, "{\"a\":1,\"b\":[true,null]}"),
            Seed(3802, "[1,2,3]"),
            Seed(600, "(1.5,-2.25)"),
            Seed(601, "[(1,2),(3,4)]"),
            Seed(602, "((0,0),(1,1),(2,0))"),
            Seed(603, "(3,4),(1,2)"),
            Seed(604, "((0,0),(1,0),(0,1))"),
            Seed(628, "{1.5,-2.5,3.5}"),
            Seed(650, "2001:db8::/64"),
            Seed(700, "NaN"),
            Seed(701, "-Infinity"),
            Seed(718, "<(1,2),3.5>"),
            Seed(790, "$1,234.56"),
            Seed(829, "08:00:2b:01:02:03"),
            Seed(869, "192.0.2.1/24"),
            Seed(1082, "2026-12-25"),
            Seed(1082, "infinity"),
            Seed(1083, "12:34:56.123456"),
            Seed(1114, "2026-12-25 12:34:56.123456"),
            Seed(1184, "2026-12-25 12:34:56+02:00"),
            Seed(1186, "P1Y2M3DT4H5M6.123456S"),
            Seed(1266, "12:34:56+05:30:15"),
            Seed(1560, "101100111000111100001111100000111111"), // > 16 bytes triggers SIMD path
            Seed(1700, "12345678901234567890.12345"),
            Seed(1700, "1.25e-5"),
            Seed(1700, "NaN"),
            Seed(2950, "12345678-1234-5678-9012-123456789abc"),
            Seed(1007, "{1,2,NULL,4}"),
            Seed(1020, "{(3,4),(1,2);(7,8),(5,6)}"),
            [(byte)(baseDirect + 35), .. Utf8("987654321.012345e+3")],
            [(byte)(baseDirect + 36), .. Utf8("{1.25,NULL,-99.99}")],
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateBinaryCodecSeeds(string dir)
    {
        var J = FuzzHelpers.Join;
        var I16 = FuzzHelpers.Int16BE;
        var I32 = FuzzHelpers.Int32BE;
        var I64 = FuzzHelpers.Int64BE;
        static byte[] Dbl(double v) => FuzzHelpers.Int64BE(BitConverter.DoubleToInt64Bits(v));
        static byte[] Flt(float v) => FuzzHelpers.Int32BE(BitConverter.SingleToInt32Bits(v));

        static byte[] Seed(uint oid, byte[] payload) => [OidIndex(oid), .. payload];

        var numeric12345 = J(I16(3), I16(1), I16(0), I16(2), I16(1), I16(2345), I16(6700));
        var numericNeg = J(I16(2), I16(0), I16(0x4000), I16(4), I16(42), I16(5000));
        var numericNaN = J(I16(0), I16(0), I16(unchecked((short)0xC000)), I16(0));
        var numericInf = J(I16(0), I16(0), I16(unchecked((short)0xD000)), I16(0));
        var binIntArray = J(I32(1), I32(1), I32(23), I32(3), I32(1), I32(4), I32(1), I32(-1), I32(4), I32(3));
        var binEmptyArray = J(I32(0), I32(0), I32(23));
        var binNumericArray = J(I32(1), I32(0), I32(1700), I32(1), I32(1), I32(numeric12345.Length), numeric12345);
        var baseDirect = (byte)FuzzHelpers.AllOids.Length;

        List<byte[]> seeds =
        [
            Seed(16, [1]),
            Seed(17, [0xDE, 0xAD, 0xBE, 0xEF]),
            Seed(20, I64(123456789012345L)),
            Seed(21, I16(-1234)),
            Seed(23, I32(42)),
            Seed(25, Utf8("hello binary text")),
            Seed(114, Utf8("{\"k\":1}")),
            Seed(3802, [1, .. Utf8("{\"jsonb\":true}")]),
            Seed(600, J(Dbl(1.5), Dbl(-2.5))),
            Seed(601, J(Dbl(0), Dbl(0), Dbl(3), Dbl(4))),
            Seed(602, J([1], I32(2), Dbl(0), Dbl(0), Dbl(1), Dbl(1))),
            Seed(603, J(Dbl(3), Dbl(4), Dbl(1), Dbl(2))),
            Seed(604, J(I32(3), Dbl(0), Dbl(0), Dbl(1), Dbl(0), Dbl(0), Dbl(1))),
            Seed(628, J(Dbl(1), Dbl(2), Dbl(3))),
            Seed(650, [2, 24, 1, 4, 192, 168, 1, 0]),
            Seed(869, [3, 64, 0, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            Seed(700, Flt(3.14f)),
            Seed(701, Dbl(2.718281828)),
            Seed(718, J(Dbl(1), Dbl(2), Dbl(5))),
            Seed(790, I64(123456)),
            Seed(829, [0x08, 0x00, 0x2b, 0x01, 0x02, 0x03]),
            Seed(774, [0x08, 0x00, 0x2b, 0xff, 0xfe, 0x01, 0x02, 0x03]),
            Seed(1082, I32(9500)),
            Seed(1082, I32(int.MaxValue)),
            Seed(1083, I64(36_000_000_000L)),
            Seed(1114, I64(1_000_000_000L)),
            Seed(1184, I64(long.MinValue)),
            Seed(1186, J(I64(2_000_003), I32(5), I32(14))),
            Seed(1266, J(I64(36_000_000_000L), I32(-7200))),
            Seed(1560, J(I32(10), [0b10110100, 0b11000000])),
            Seed(1700, numeric12345),
            Seed(1700, numericNeg),
            Seed(1700, numericNaN),
            Seed(1700, numericInf),
            Seed(2950, Guid.Parse("12345678-1234-5678-9012-123456789abc").ToByteArray(bigEndian: true)),
            Seed(1007, binIntArray),
            Seed(1007, binEmptyArray),
            Seed(1231, binNumericArray),
            // Differential DecodeDecimal vs DecodeNumeric().ToDecimal()
            [baseDirect, .. numeric12345],
            [baseDirect, .. numericNeg],
            [(byte)(baseDirect + 7), .. binNumericArray],
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateArrayParserSeeds(string dir)
    {
        string[] texts =
        [
            "{}",
            "{1,2,3}",
            "{a,b,c}",
            "{\"hello, world\",\"a\\\"b\",\"c\\\\d\",\"\"}",
            "{NULL,null,\"NULL\",x}",
            "[1:3]={one,two,three}",
            "[-5:-3]={a=b,c=d,e=f}",
            "{(1,2),(3,4);(5,6),(7,8)}",
            "{{1,2},{3,4}}",
            "{a,}",
            "{,a}",
            "{a,,b}",
            "{\"unterminated",
            "{a\\}",
            "{\"a\"b}",
            "{123.45,NaN,-Infinity,0.0001}",
            "{\"{\\\"k\\\":1}\",\"[1,2]\"}",
            "{\\x0001,\\xff}",
        ];

        List<byte[]> seeds = [.. texts.Select(Utf8)];
        // Add OID-prefixed seeds for typed Decode path
        seeds.Add([5, .. Utf8("{10,20,NULL,-30}")]);
        seeds.Add([13, .. Utf8("{(1,2),(3,4);(5,6),(7,8)}")]);
        WriteSeeds(dir, seeds);
    }

    private static void GenerateRowDecoderSeeds(string dir)
    {
        var J = FuzzHelpers.Join;
        var I16 = FuzzHelpers.Int16BE;
        var I32 = FuzzHelpers.Int32BE;
        var Col = FuzzHelpers.ColumnDesc;
        var Row = FuzzHelpers.DataRowPayload;

        static byte[] MakeSeed(byte flags, byte[] desc, byte[] row)
        {
            var len = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(len, checked((ushort)desc.Length));
            return FuzzHelpers.Join([flags], len, desc, row);
        }

        var desc1 = J(I16(1), Col("id", 23, 4, -1, 0));
        var desc2 = J(I16(2), Col("id", 23, 4, -1, 1), Col("name", 25, -1, -1, 0));
        var desc5 = J(
            I16(5),
            Col("b", 16, 1, -1, 1),
            Col("i", 23, 4, -1, 1),
            Col("s", 25, -1, -1, 0),
            Col("u", 2950, 16, -1, 1),
            Col("j", 3802, -1, -1, 1));
        var descGeom = J(
            I16(4),
            Col("pt", 600, 16, -1, 0),
            Col("net", 869, -1, -1, 0),
            Col("num", 1700, -1, -1, 0),
            Col("arr", 1007, -1, -1, 0));
        var descTypes = J(
            I16(4),
            Col("dt", 1082, 4, -1, 0),
            Col("ts", 1114, 8, -1, 0),
            Col("iv", 1186, 16, -1, 0),
            Col("ba", 17, -1, -1, 1));
        var descZero = I16(0);
        var descInvalidFmt = J(I16(1), Col("x", 23, 4, -1, 99));
        var descDupNames = J(I16(3), Col("a", 25, -1, -1, 0), Col("a", 23, 4, -1, 0), Col("a", 16, 1, -1, 0));

        List<byte[]> seeds =
        [
            MakeSeed(0, desc1, Row(Utf8("42"))),
            MakeSeed(4, desc2, Row(I32(7), Utf8("alice"))),
            MakeSeed(4, desc2, Row(null, null)),
            MakeSeed(0, desc5, Row([1], I32(99), Utf8("cached_text"), Guid.NewGuid().ToByteArray(bigEndian: true), [1, .. Utf8("{\"ok\":true}")])),
            MakeSeed(4, desc5, Row([0], null, Utf8(""), null, [1, .. Utf8("[1,2]")])),
            MakeSeed(0, descGeom, Row(Utf8("(1.5,2.5)"), Utf8("10.0.0.1/8"), Utf8("123.456"), Utf8("{1,2,3}"))),
            MakeSeed(1, descTypes, Row(Utf8("2026-01-02"), Utf8("2026-01-02 03:04:05"), Utf8("P1DT2H"), [1, 2, 3])),
            MakeSeed(2, desc2, Row(I32(-1), Utf8("binstr"))),
            MakeSeed(0, descZero, Row()),
            MakeSeed(0, descInvalidFmt, Row(Utf8("1"))),
            MakeSeed(4, descDupNames, Row(Utf8("hi"), Utf8("10"), Utf8("t"))),
            MakeSeed(0, desc1, [0, 1]), // truncated row
            MakeSeed(0, desc1, [0, 5, 0, 0, 0, 1, (byte)'a']), // mismatched field count
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateScramAuthSeeds(string dir)
    {
        var J = FuzzHelpers.Join;

        List<byte[]> seeds =
        [
            // Mode 0: raw SCRAM
            J([0, 0], Utf8("r=nonce123456,s=QSXCR+Q6sek8bf92,i=4096\0v=rmF9pqV8S7suAoZWja4dJRkFsKQ=")),
            J([0, 3], Utf8("r=bad,s=!!!,i=0\0e=invalid-proof")),
            // Mode 1: nonce-prefixed SCRAM (passes nonce check immediately!)
            J([1, 0], Utf8("servernonce,s=QSXCR+Q6sek8bf92,i=4096\0v=AAAAAAAAAAAAAAAAAAAAAAAAAAA=")),
            J([1, 1], Utf8("srv,s=AAAA,i=1\0e=other-error")),
            J([1, 2], Utf8("srv,s=AAAA,i=1000001\0v=AAAA")),
            J([1, 3], Utf8("srv,s=AAAA,i=+4096\0v=AAAA")),
            J([1, 0], Utf8("srv,r=dup,s=AAAA,i=1\0v=AAAA")),
            // Mode 2: SelectSaslMechanism
            J([2, 0], Utf8("SCRAM-SHA-256\0\0")),
            J([2, 13], Utf8("SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0")),
            J([2, 1], Utf8("SCRAM-SHA-256-PLUS\0\0")),
            J([2, 2], Utf8("SCRAM-SHA-256\0\0")),
            J([2, 0], Utf8("PLAIN\0MD5\0\0")),
            // Mode 3: ValidateHttpConnectHost
            J([3, 0], Utf8("db.internal")),
            J([3, 0], Utf8("db.internal\r\nX-Injected: 1")),
            J([3, 0], Utf8("::1")),
            // Mode 4: HTTP CONNECT proxy response
            J([4, 0], Utf8("HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n")),
            J([4, 9], Utf8("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")),
            J([4, 17], Utf8("HTTP/1.0 200 OK\r\n\r\n")),
            // Mode 5: SOCKS4a response
            J([5, 0], [0, 90, 0x15, 0x38, 127, 0, 0, 1]),
            J([5, 9], [0, 91, 0, 0, 0, 0, 0, 0]),
            // Mode 6: SOCKS5 response (no-auth IPv4, auth IPv6, domain)
            J([6, 0], [5, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0x15, 0x38]),
            J([6, 25], [5, 2, 1, 0, 5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x15, 0x38]),
            J([6, 40], [5, 2, 1, 0, 5, 0, 0, 3, 4, (byte)'t', (byte)'e', (byte)'s', (byte)'t', 0x15, 0x38]),
            J([6, 8], [5, 0xFF]),
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateSqlTextSeeds(string dir)
    {
        string[] sqls =
        [
            "SELECT 1",
            "SELECT 1; SELECT 2",
            "INSERT INTO users(name) VALUES ('a;b''c')",
            "INSERT INTO users(name) VALUES ('x') RETURNING id",
            "UPDATE t SET s = E'foo\\';bar' WHERE id = $1",
            "/* outer /* nested ; */ comment */ DELETE FROM t WHERE \"a;b\" = 1",
            "-- line comment ; SELECT 2\nSELECT $$dollar;quoted$$",
            "DO $tag$ BEGIN PERFORM 1; PERFORM 2; END $tag$;",
            "SELECT $1, foo$bar, E'\\\\';",
            "CREATE TABLE t (id int); DROP TABLE t;",
            "SET search_path TO public",
            "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE",
            "WITH cte AS (SELECT 1) SELECT * FROM cte",
            "   ; ; ;  ",
            "SELECT 'unterminated",
            "SELECT /* unterminated /* comment",
            "SELECT $unclosed$ body",
            "SELECT 1\0; DROP TABLE users;",
            "COPY t FROM STDIN BINARY",
            "BEGIN; COMMIT; ROLLBACK;",
        ];

        List<byte[]> seeds = [.. sqls.Select(Utf8)];
        // Also add parameter-encoder oriented binary prefixes
        seeds.Add([3, 2, 3, 0, 0, 0, 42]);
        seeds.Add([18, 2, 7, .. Utf8("{\"a\":1}")]);
        seeds.Add([19, 2, 7, .. Utf8("{\"b\":2}")]);
        seeds.Add([20, 0, 13, .. Utf8("elem")]);
        seeds.Add([15, 1, 12, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4]);
        WriteSeeds(dir, seeds);
    }

    private static void GenerateWireSessionSeeds(string dir)
    {
        var F = FuzzHelpers.Frame;
        var J = FuzzHelpers.Join;
        var I16 = FuzzHelpers.Int16BE;
        var I32 = FuzzHelpers.Int32BE;
        var Col = FuzzHelpers.ColumnDesc;
        var Row = FuzzHelpers.DataRowPayload;

        var readyIdle = F((byte)'Z', [(byte)'I']);
        var readyTx = F((byte)'Z', [(byte)'T']);
        var rowDesc1 = F((byte)'T', J(I16(1), Col("id", 23, 4, -1, 0)));
        var rowDesc2Bin = F((byte)'T', J(I16(2), Col("id", 23, 4, -1, 1), Col("msg", 25, -1, -1, 0)));
        var dataRow1 = F((byte)'D', Row(Utf8("1")));
        var dataRow2 = F((byte)'D', Row(Utf8("2")));
        var dataRowBin = F((byte)'D', Row(I32(42), Utf8("hello")));
        var cmdSelect1 = F((byte)'C', FuzzHelpers.CString("SELECT 1"));
        var cmdUpdate3 = F((byte)'C', FuzzHelpers.CString("UPDATE 3"));
        var notice = F((byte)'N', Utf8("SNOTICE\0C00000\0Mhi\0\0"));
        var errorResp = F((byte)'E', Utf8("SERROR\0VERROR\0C42601\0Msyntax error\0\0"));
        var paramStatus = F((byte)'S', J(FuzzHelpers.CString("server_version"), FuzzHelpers.CString("16.4")));
        var backendKey = F((byte)'K', J(I32(100), I32(200)));

        List<byte[]> seeds =
        [
            // Mode 0: Startup AuthOK + ParameterStatus + BackendKeyData + Ready + Simple Query
            J([0, 0], F((byte)'R', I32(0)), paramStatus, backendKey, notice, readyIdle, rowDesc1, dataRow1, cmdSelect1, readyIdle),
            // Mode 0: Startup MD5
            J([0, 1], F((byte)'R', J(I32(5), [1, 2, 3, 4])), F((byte)'R', I32(0)), readyIdle),
            // Mode 0: Startup Cleartext
            J([0, 8], F((byte)'R', I32(3)), F((byte)'R', I32(0)), readyIdle),
            // Mode 0: Startup SASL
            J([0, 0], F((byte)'R', J(I32(10), Utf8("SCRAM-SHA-256\0\0"))), errorResp),
            // Mode 1: Simple Query single & multi-result
            J([1, 0], rowDesc1, dataRow1, dataRow2, cmdSelect1, readyIdle),
            J([1, 2], rowDesc1, dataRow1, cmdSelect1, rowDesc2Bin, dataRowBin, cmdSelect1, F((byte)'I', []), readyIdle),
            J([1, 3], notice, errorResp, readyIdle),
            // Mode 2: Extended Query (uncached & cached)
            J([2, 0], F((byte)'1', []), F((byte)'2', []), rowDesc2Bin, dataRowBin, cmdSelect1, readyIdle),
            J([2, 32], F((byte)'1', []), F((byte)'t', J(I16(1), I32(23))), rowDesc1, readyIdle, F((byte)'2', []), rowDesc1, dataRow1, cmdSelect1, readyIdle),
            // Mode 3: Typed Extended Query
            J([3, 1], F((byte)'1', []), F((byte)'2', []), rowDesc2Bin, dataRowBin, cmdSelect1, readyIdle),
            // Mode 4: Non-query ExecuteAsync
            J([4, 0], cmdUpdate3, readyIdle),
            // Mode 5: Streaming PgRowReader (multiple coalesced rows -> TryReadBufferedRow)
            J([5, 0], F((byte)'1', []), F((byte)'2', []), rowDesc1, dataRow1, dataRow2, dataRow1, cmdSelect1, readyIdle),
            J([5, 1], F((byte)'1', []), F((byte)'2', []), rowDesc2Bin, dataRowBin, cmdSelect1, readyIdle),
            // Mode 6: Multi-result PgResultReader
            J([6, 0], rowDesc1, dataRow1, cmdSelect1, cmdUpdate3, rowDesc2Bin, dataRowBin, cmdSelect1, readyIdle),
            // Mode 7: PrepareAsync + Execute + Close
            J([7, 0], F((byte)'1', []), F((byte)'t', J(I16(1), I32(23))), rowDesc1, readyIdle, F((byte)'2', []), dataRow1, cmdSelect1, readyIdle, F((byte)'3', []), readyIdle),
            // Mode 8: Batch execution
            J([8, 0], F((byte)'1', []), F((byte)'2', []), rowDesc1, dataRow1, cmdSelect1, F((byte)'1', []), F((byte)'2', []), rowDesc1, dataRow2, cmdSelect1, readyIdle),
            // Mode 9: Binary COPY IN
            J([9, 0], F((byte)'G', J([1], I16(1), I16(1))), F((byte)'C', FuzzHelpers.CString("COPY 0")), readyIdle),
            // Mode 10: WaitForNotificationAsync
            J([10, 0], notice, F((byte)'A', J(I32(42), FuzzHelpers.CString("chan"), FuzzHelpers.CString("msg")))),
            // Mode 11: BeginTransaction + Commit
            J([11, 0], F((byte)'C', FuzzHelpers.CString("BEGIN")), readyTx, F((byte)'C', FuzzHelpers.CString("COMMIT")), readyIdle),
        ];

        WriteSeeds(dir, seeds);
    }
}
