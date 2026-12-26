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
        GenerateStatefulPoolSeeds(Path.Combine(rootDir, "stateful-pool"));
        GenerateDifferentialSeeds(Path.Combine(rootDir, "differential"));
        GenerateAdoNetSeeds(Path.Combine(rootDir, "adonet"));
        GenerateSubmachinesSeeds(Path.Combine(rootDir, "submachines"));
        GeneratePoolChaosSeeds(Path.Combine(rootDir, "pool-chaos"));
        GenerateSchedulerChaosSeeds(Path.Combine(rootDir, "scheduler-chaos"));
        GenerateAmbientTxSubscriberSeeds(Path.Combine(rootDir, "ambient-tx-subscriber"));
        GenerateWireProxySecuritySeeds(Path.Combine(rootDir, "wire-proxy-security"));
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

    private static void GenerateStatefulPoolSeeds(string dir)
    {
        var J = FuzzHelpers.Join;

        // Format: [mode (0..3), flags, opCountByte (4 + b%9), (opCode, opArg)*opCount, scriptBytes...]
        List<byte[]> seeds =
        [
            // 0: Pool mode 0, startup + cached prepared + query/execute/early-reader dispose
            J([0, 24, 2], [0, 1, 1, 0, 2, 0, 3, 0, 3, 1, 3, 2], [3, 4, 5, 34, 67, 1, 2]),
            // 1: Pool mode 0, maxSize=2, 1-byte chunking, ExecuteResultReaderAsync + StreamAsync early break
            J([0, 33, 2], [4, 0, 4, 5, 5, 0, 5, 2, 6, 6, 0, 0], [3, 18, 4, 35, 1, 2, 12]),
            // 2: Pool mode 0, prepared statement LRU eviction (cacheSize=2, 4 SQLs) + 26000 retry
            J([0, 14, 4], [1, 0, 1, 1, 1, 2, 1, 3, 1, 0, 1, 1, 1, 2, 1, 3], [0, 14, 1, 0, 14, 2, 0, 1, 0, 2, 0, 14, 1]),
            // 3: Pool mode 0, lease child pinning (dispose lease before prepared statement / reader)
            J([0, 32, 1], [6, 3, 6, 7, 6, 1, 6, 5, 0, 2], [3, 4, 5, 1, 2, 12]),
            // 4: Pool mode 0, transactions: commit, rollback, uncommitted auto-rollback, tx error -> rollback
            J([0, 16, 2], [7, 1, 7, 3, 7, 5, 7, 5, 7, 1, 0, 0], [0, 1, 0, 2, 0, 7, 0, 7, 0, 15, 0]),
            // 5: Pool mode 0, raw BEGIN left open on lease -> pool MUST discard & never recycle 'T'
            J([0, 0, 1], [8, 0, 0, 1, 8, 1, 0, 2, 8, 0], [0, 1, 0, 7, 1, 0]),
            // 6: Pool mode 0, cancellations: pre-canceled, waiter-queue cancel & handoff, mid-read cancel
            J([0, 32, 2], [9, 0, 9, 1, 9, 9, 9, 2, 0, 0, 9, 2], [3, 4, 5, 1, 2]),
            // 7: Pool mode 1 (waitQueueLimit=0), concurrent pipelined bursts + FIFO tag verification
            J([1, 192, 1], [10, 0, 10, 1, 10, 2, 9, 1, 0, 0], [1, 2, 3, 4, 34, 67, 129]),
            // 8: Pool mode 0, virtual clock advance + CleanAsync (IdleTimeout & MaximumLifetime eviction)
            J([0, 32, 2], [0, 0, 11, 0, 0, 1, 11, 1, 0, 2, 11, 2], [1, 1, 1, 1]),
            // 9: Pool mode 0, recoverable errors & mid-stream errors + Notice/Notification/ParamStatus noise
            J([0, 3, 2], [0, 0, 3, 2, 4, 6, 5, 1, 1, 1, 0, 0], [7 | 32, 8 | 64, 5 | 128, 7, 6 | 32, 1]),
            // 10: Pool mode 0, fatal faults (FATAL disconnect, truncated EOF, corrupt frame) -> eviction + probe recovery
            J([0, 34, 2], [0, 0, 3, 1, 4, 4, 1, 2, 5, 2, 0, 0], [9, 10, 6, 8, 11, 1, 2]),
            // 11: Pool mode 1, 12-op marathon across all pool operations with pipeliningLimit=8
            J([1, 253, 8], [0, 1, 1, 2, 2, 1, 3, 2, 4, 9, 5, 2, 6, 7, 7, 5, 8, 1, 9, 0, 10, 2, 11, 1], [3, 7, 34, 67, 8, 14, 1, 2, 4, 12]),
            // 12: Direct mode 2, startup + cached prepared + simple/param/typed/prepared ops
            J([2, 152, 2], [0, 1, 1, 0, 1, 1, 2, 0, 2, 1, 7, 1], [1, 2, 3, 4, 34, 67, 1]),
            // 13: Direct mode 2, ExecuteBatchAsync normal + mid-batch recoverable error + follow-up query
            J([2, 2, 1], [3, 0, 3, 1, 3, 2, 0, 0, 1, 0], [0, 1, 0, 6, 0, 1, 0, 7, 1, 2]),
            // 14: Direct mode 2, ExecuteReaderAsync + ExecuteResultReaderAsync + StreamAsync early dispose
            J([2, 6, 2], [4, 0, 4, 1, 4, 3, 5, 1, 5, 10, 6, 2], [3, 4, 5, 18, 4, 35, 2]),
            // 15: Direct mode 2, BeginPgTransactionAsync + savepoints + error rollback-to-savepoint + auto-rollback
            J([2, 0, 2], [8, 8, 8, 24, 8, 41, 8, 10, 8, 40, 0, 0], [0, 7, 0, 1, 0, 7, 0, 1, 0, 2]),
            // 16: Direct mode 2, queued cancellation behind active reader + concurrent pipelined burst
            J([2, 192, 1], [9, 0, 10, 2, 9, 1, 10, 1, 0, 0], [3, 1, 2, 3, 4, 5, 1]),
            // 17: Direct mode 2, concurrent pipelined burst with mid-burst cancel hook
            J([2, 128, 0], [10, 16, 0, 0, 1, 0, 4, 1], [1, 2, 3, 4]),
            // 18: PipelinePool mode 3, round-robin concurrent queries, StreamAsync, pool-wide PrepareAsync
            J([3, 144, 3], [0, 2, 4, 0, 5, 0, 5, 1, 1, 1, 3, 2, 2, 0], [1, 2, 3, 4, 5, 34, 67, 1]),
            // 19: PipelinePool mode 3, fatal fault triggering background slot replacement + re-prepare recovery
            J([3, 131, 3], [4, 0, 0, 1, 5, 0, 0, 2, 5, 1, 3, 1, 0, 0], [0, 9, 1, 2, 10, 3, 4, 1, 1]),
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateDifferentialSeeds(string dir)
    {
        var J = FuzzHelpers.Join;
        var I16 = FuzzHelpers.Int16BE;
        var I32 = FuzzHelpers.Int32BE;
        var I64 = FuzzHelpers.Int64BE;

        var numericPos = J(I16(3), I16(1), I16(0), I16(4), I16(1), I16(2345), I16(6700));
        var numericNeg = J(I16(2), I16(2), I16(0x4000), I16(4), I16(42), I16(5000));
        var numericTrunc = J(I16(3), I16(0), I16(0), I16(2), I16(99), I16(1234), I16(5678));
        var numericNaN = J(I16(0), I16(0), I16(unchecked((short)0xC000)), I16(0));

        List<byte[]> seeds =
        [
            // Mode 0: Raw connection string differential (ADO.NET, single-KV, URI)
            J([0], Utf8("Host=localhost;Port=5432;Username=alice;Password=secret;Database=mydb;SslMode=Require")),
            J([0], Utf8(" Host = db.local ; Port = 5433 ; Username = 'a''b' ; Password = \"x\"\"y;z\" ; Database = 'app db' ; SslMode = VerifyFull ")),
            J([0], Utf8(";;Host=first;Host=second;Port=6432;Username=u;Password='';Database=d;")),
            J([0], Utf8("Host=db.example")),
            J([0], Utf8("postgresql://alice:s%40cret%20pw@db.example:5432/app%20db?sslmode=require")),
            J([0], Utf8("postgres://user:pass@[::1]:5433/mydb?sslmode=prefer")),

            // Mode 1: Structured KV + URI cross-format differential
            [1, 0x05, 3, 0x15, 0x38, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38],
            [1, 0x5B, 5, 0x19, 0x20, 15, 250, 251, 252, 253, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            [1, 0xA2, 4, 0x00, 0x50, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],

            // Mode 2: Text numeric / decimal differential
            J([2], Utf8("1234567890.0123456789")),
            J([2], Utf8("-9.87654321e-12")),
            J([2], Utf8("79228162514264337593543950335")),
            J([2], Utf8("1.23456789012345678901234567895")),
            J([2], Utf8("NaN")),
            J([2], Utf8("-0.000")),

            // Mode 3: Binary / text numeric 4-way differential
            J([3], numericPos),
            J([3], numericNeg),
            J([3], numericTrunc),
            J([3], numericNaN),

            // Mode 4: Scalar parameter encode -> wire decode round-trip differential
            J([4, 0], I16(-32768)),
            J([4, 1], I32(int.MinValue)),
            J([4, 2], I64(long.MaxValue)),
            J([4, 3], I32(BitConverter.SingleToInt32Bits(float.NaN))),
            J([4, 4], I64(BitConverter.DoubleToInt64Bits(-3.141592653589793))),
            J([4, 5], I32(123456), I32(789), I32(12), [9]),
            J([4, 6], [2, 8, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 6]),
            J([4, 7], [1]),
            J([4, 8], Guid.Parse("12345678-1234-5678-9012-123456789abc").ToByteArray()),
            J([4, 9], I32(739_600)),
            J([4, 10], I64(452_961_234_567L)),
            J([4, 11], I64(820_000_000_000_000L)),
            J([4, 12], I64(820_000_000_000_000L), I16(1200)),
            J([4, 13], I16(102), [5], I16(510), [30], [70], [80], I32(1_500_000)),
            J([4, 14], I64(432_001_234_560L), I32(100_000)),
            J([4, 15], [1, 1, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 64]),
            J([4, 16], [0, 192, 168, 10, 0, 24]),
            J([4, 17], [40, 1, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 1, 0]),
            J([4, 18], Utf8("hello \"quoted\" \\ backslash é中Ω")),
            J([4, 19], [0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF]),
            J([4, 20], I64(123_456_789L), [1, 0x08, 0x00, 0x2b, 0xff, 0xfe, 0x01, 0x02, 0x03]),
            J([4, 21], I64(BitConverter.DoubleToInt64Bits(1.5)), I64(BitConverter.DoubleToInt64Bits(-2.25)), I64(BitConverter.DoubleToInt64Bits(3.5)), I64(BitConverter.DoubleToInt64Bits(4.75)), I64(BitConverter.DoubleToInt64Bits(5.5))),

            // Mode 5: Array parameter encode -> wire decode round-trip differential
            [5, 0, 4, 0, 5, 1, 7],
            J([5, 2, 4], [1], I32(-1), [0], [1], I32(42), [1], I32(int.MaxValue)),
            J([5, 4, 3], [1], I32(BitConverter.SingleToInt32Bits(float.NaN)), [0], [1], I32(BitConverter.SingleToInt32Bits(-1.5f))),
            J([5, 6, 3], [1], I32(100), I32(0), I32(0), [4], [0], [1], I32(999), I32(0), I32(0), [7]),
            [5, 7, 7, 0, 1, 2, 3, 4, 5, 6],
            [5, 8, 4, 0, 1, 5, 0xAA, 13, 1, 2, 3, 9, 0xDE, 0xAD],
            J([5, 12, 3], [1], I64(820_000_000_000_000L), I64(820_000_000_000_000L), I16(900), [0], [1], I64(100_000_000_000_000L), I64(100_000_000_000_000L), I16(300)),
            J([5, 13, 2], [1], I64(BitConverter.DoubleToInt64Bits(1)), I64(BitConverter.DoubleToInt64Bits(2)), I64(BitConverter.DoubleToInt64Bits(3)), I64(BitConverter.DoubleToInt64Bits(4)), [0]),
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateAdoNetSeeds(string dir)
    {
        var J = FuzzHelpers.Join;

        List<byte[]> seeds =
        [
            // Mode 0-2: Full ADO.NET pool mode: [selector(0..2), flags, opCountByte, (op, arg1, arg2)*, script...]
            // 0: Explicit open/close, rich text reader + scalar + non-query + metadata + schema
            J([0, 0x40, 2], [0, 0x10, 0x0f, 1, 0x00, 0x02, 2, 0x00, 0x00, 2, 0x03, 0x00, 10, 0x00, 0x00], [1, 2, 3, 0]),
            // 1: autoOpenForCommands=true, binary rich reader, CloseConnection / SingleRow / SingleResult
            J([0, 0x68, 2], [0, 0x11, 0x0e, 0, 0x15, 0x0d, 0, 0x17, 0x0f, 1, 0x01, 0x00, 11, 0x00, 0x03], [2, 3, 1, 4]),
            // 2: PrepareAsync + reuse + invalidation + close with open reader (explicit & autoOpen)
            J([0, 0x50, 2], [3, 0x00, 0x00, 3, 0x04, 0x00, 3, 0x08, 0x80, 3, 0x12, 0x80, 3, 0x02, 0x00], [1, 2, 3, 4]),
            // 3: Cancel() + CommandTimeout (idle, mid-read hook, pre-canceled)
            J([0, 0x41, 1], [4, 0x01, 0x00, 4, 0x05, 0x00, 4, 0x09, 0x00, 4, 0x14, 0x00], [3, 3, 3, 3]),
            // 4: PgDbBatch PrepareAsync + mutation invalidation + ExecuteReaderAsync (multi-command, SingleResult, early close)
            J([0, 0x40, 2], [5, 0x02, 0x00, 5, 0x1a, 0x18, 5, 0x2b, 0x22, 5, 0x3b, 0x04, 6, 0x0b, 0x00], [1, 2, 7, 1, 2]),
            // 5: PgDbBatch ExecuteNonQueryAsync & ExecuteScalarAsync (empty, multi-command, prepared, autoOpen)
            J([0, 0x48, 2], [6, 0x00, 0x00, 6, 0x0a, 0x00, 6, 0x0e, 0x00, 6, 0x03, 0x00, 5, 0x09, 0x00], [1, 1, 1, 7]),
            // 6: PgDbTransaction (Unspecified, ReadCommitted, Serializable unsupported, Commit, Rollback, uncommitted Dispose)
            J([0, 0x00, 2], [7, 0x00, 0x00, 7, 0x15, 0x00, 7, 0x29, 0x00, 7, 0x03, 0x00, 7, 0x0d, 0x80], [1, 1, 7, 1]),
            // 7: ExecuteNonQueryAsync routing: DML, DDL, RETURNING, multi-stmt, DO $$, and large AffectedRows!
            J([0, 0x00, 3], [2, 0x00, 0x00, 2, 0x03, 0x00, 2, 0x06, 0x00, 2, 0x08, 0x00, 2, 0x0a, 0x00, 2, 0x00, 0x01], [0, 1, 0, 1]),
            // 8: PgDbParameter + PgDbParameterCollection + ApexDbTypeConverter through PgDbCommand
            J([0, 0x10, 2], [8, 0x02, 0x03, 8, 0x07, 0x07, 8, 0x10, 0x05, 8, 0x15, 0x03, 8, 0x18, 0x01], [1, 2, 3, 4, 5, 6, 7, 8]),
            // 9: GetBytes & GetChars boundary/offset/overflow probes (text & binary)
            J([0, 0x60, 1], [9, 0x00, 0x00, 9, 0x03, 0x00, 9, 0x07, 0x80, 9, 0x09, 0x00], [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 128, 255]),
            // 10: Startup + errors (recoverable, mid-stream, FATAL, EOF) -> exception translation + pool probe recovery
            J([0, 0xc2, 2], [0, 0x10, 0x0f, 1, 0x00, 0x00, 2, 0x01, 0x00, 5, 0x02, 0x00, 7, 0x05, 0x00], [7, 8, 9, 10, 7, 1]),
            // 11: Multi-statement simple query + SingleResult + NextResultAsync + GetSchemaTable
            J([0, 0x40, 1], [11, 0x00, 0x03, 11, 0x02, 0x02, 11, 0x01, 0x01, 0, 0x40, 0x00], [0, 1, 13, 16]),
            // Mode 1 (selector=3): Intensive PgDbParameter / ApexDbTypeConverter matrix
            J([3], [3, 2, 0x20, 1, 2, 3, 4, 11, 7, 0x20, 0, 0, 0, 42, 16, 16, 0x20, 65, 66, 67, 68, 1, 17, 0x20, 1, 2, 3, 4]),
            J([3], [9, 21, 0x21, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 26, 24, 0x20, 0, 0, 0, 1, 5, 22, 0x60, 0, 0, 0, 2]),
            J([3], [27, 29, 0xa2, 0, 0, 0, 3, 13, 30, 0x20, 0, 0, 0, 9, 1, 20, 0x20, 1, 2, 12, 10, 0x20, 0x7f, 0xff, 0xff, 0xff]),
            // Mode 2 (selector=4): Direct rich PgDbDataReader GetBytes/GetChars/typed getters (text & binary)
            J([4, 0x00], [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 128, 130, 255]),
            J([4, 0x09], [1, 4, 7, 9, 0, 2, 5, 8, 129, 135, 254]),
            J([4, 0x98], [7, 8, 2, 3, 0, 1, 9, 132]),
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateSubmachinesSeeds(string dir)
    {
        var F = FuzzHelpers.Frame;
        var J = FuzzHelpers.Join;

        List<byte[]> seeds =
        [
            // Mode 0: PgCursor & LeaseCursor: [0, flags, openFetchIdx, readSteps, readCountIdxs..., script...]
            // 0: Normal multi-page cursor with fetchSize=2, PortalSuspended -> CommandComplete -> Commit
            J([0, 0x00, 3, 3], [2, 3, 3], [5, 0, 0, 0]),
            // 1: Early cursor dispose while HasMore=true + lease-before-cursor pinning + startup + 1-byte chunk
            J([0, 0x51, 2, 1], [2], [6, 0, 0]),
            // 2: Invalid fetchSize (0 / -1) + int.MaxValue + no-transaction guard
            J([0, 0x08, 1, 2], [0, 6], [4, 0]),
            // 3: Cursor with recoverable error, EmptyQueryResponse, malformed missing 'C'/'s', FATAL, EOF
            J([0, 0x20, 3, 3], [2, 3, 4], [5, 10, 14, 12, 11, 15]),
            // 4: Cursor with uncommitted tx auto-rollback (flags bits 6-7 = 2)
            J([0, 0x80, 2, 2], [2, 2], [4, 0, 0]),

            // Mode 1: PgSubscriber & WaitForNotificationAsync
            // 5: Direct WaitForNotificationAsync with Notice + ParamStatus + NotificationResponse
            J([1, 0x08],
                F((byte)'N', Utf8("SNOTICE\0C00000\0Mhi\0\0")),
                F((byte)'S', J(FuzzHelpers.CString("TimeZone"), FuzzHelpers.CString("UTC"))),
                F((byte)'A', J(FuzzHelpers.Int32BE(42), FuzzHelpers.CString("events"), FuzzHelpers.CString("hello")))),
            // 6: Direct WaitForNotificationAsync with ErrorResponse & pre-canceled token
            J([1, 0x19], F((byte)'E', Utf8("SERROR\0VERROR\0C42601\0Mbad\0\0"))),
            // 7: PgSubscriber full lifecycle: Subscribe, push Notification/Notice/ParamStatus, Unsubscribe, Dispose
            J([1, 0x00, 4], [0, 0, 2, 1, 3, 0, 0, 1, 1, 0, 2, 2], [0x20, 0x00, 0x00]),
            // 8: PgSubscriber edge channels (quotes, 62B/64B UTF-8, empty, NUL) + error + EOF + concurrent Dispose
            J([1, 0x02, 5], [0, 1, 0, 3, 0, 4, 0, 6, 0, 8, 4, 0, 7, 0], [0x0d, 0x00, 0x0e]),
            // 9: PgSubscriber fatal error + unexpected frame + concurrent Dispose
            J([1, 0x01, 3], [0, 0, 2, 0, 4, 1, 5, 0, 7, 0], [0x00, 0x00]),

            // Mode 2: PgBinaryImporter (COPY FROM STDIN BINARY): [2, flags, rowCount, script/paramBytes...]
            // 10: Clean binary COPY 3 cols, 2 rows, CompleteAsync + post-COPY sentinel probe
            J([2, 0x50, 2], [3, 0, 2, 7, 8, 1, 6, 9, 0]),
            // 11: Binary COPY 0 cols, 1 row, CompleteAsync
            J([2, 0x10, 1], [0, 0, 0]),
            // 12: Early DisposeAsync (AbortCopyAsync) without CompleteAsync + mid-COPY guard
            J([2, 0x41, 1], [2, 2, 3, 0, 0]),
            // 13: CompleteAsync receives recoverable ErrorResponse + ReadyForQuery, followed by DisposeAsync!
            J([2, 0x10, 1], [2, 2, 3, 3, 0]),
            // 14: CompleteAsync receives FATAL ErrorResponse + ReadyForQuery + EOF!
            J([2, 0x10, 1], [2, 2, 3, 4, 0]),
            // 15: COPY inside transaction + incomplete row + unsupported type (Money / custom OID) + canceled CompleteAsync
            J([2, 0x38, 2], [3, 17, 18, 14, 0, 1]),
            // 16: Malformed CopyInResponse (format=0, negative cols, non-binary col, truncated 32767 cols, ErrorResponse, EOF)
            J([2, 0x10, 0], [7]),
            J([2, 0x10, 0], [8]),
            J([2, 0x10, 0], [9]),
            J([2, 0x10, 0], [10]),
            J([2, 0x10, 0], [11]),
            J([2, 0x10, 0], [13]),

            // Mode 3: PgSqlText & PgAdoReaderFactory.CanExecuteNonQuery lexer
            // 22..26: Raw + structured SQL oracle inputs
            J([3, 0x01, 0, 2, 1, 2, 0, 1, 4, 5, 6, 7]),
            J([3, 0x07, 1, 3, 0, 1, 2, 3, 8, 9, 10]),
            J([3, 0x00, 0, 1, 2, 4, 5, 6, 1, 2]),
            J([3], Utf8("/* outer /* nested ; */ */ UPDATE t SET s = $tag$ a;b; $$ c $tag$ WHERE e = E'x\\';y'")),
            J([3], Utf8("INSERT INTO t VALUES ('a;b') RETURNING id")),
            J([3], Utf8("UPDATE t SET v = 1; SELECT 2")),
            J([3], Utf8("DO $$ BEGIN PERFORM 1; PERFORM 2; END $$;")),
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GeneratePoolChaosSeeds(string dir)
    {
        var J = FuzzHelpers.Join;

        List<byte[]> seeds =
        [
            // Mode 0: SqlConnectionPool<PgConnection> concurrent chaos: [0, cfg0, cfg1, cfg2, acqMs, opData...]
            // 0: maxSize=1, 4 workers, asyncYield=true, pipelining=4, mixed queries/readers/leases/pinning
            J([0, 0x00, 0x98, 0x12, 0x05], [0, 1, 3, 2, 6, 1, 6, 3, 7, 5, 8, 2, 9, 0, 10, 2, 1, 1, 4, 3]),
            // 1: maxSize=2, waitQueue=2, AcquisitionTimeout=5ms, ChaosTimeProvider expiration + CleanAsync
            J([0, 0x6d, 0x19, 0x1a, 0x05], [0, 0, 11, 10, 6, 3, 9, 1, 7, 1, 5, 2, 11, 20, 3, 1, 8, 1, 2, 1]),
            // 2: maxSize=1, waitQueue=0 (rejects waiters!), factory failures + fatal faults + slot recovery
            J([0, 0x04, 0x2a, 0x19, 0x05], [0, 0, 3, 2, 6, 1, 7, 5, 9, 0, 0, 8, 1, 9, 2, 10, 8, 2, 6, 3]),
            // 3: maxSize=3, real TimeProvider.System with short 5ms AcquisitionTimeout + expiration + 5 workers
            J([0, 0x62, 0x48, 0x53, 0x05], [0, 1, 1, 2, 3, 2, 4, 3, 5, 2, 6, 3, 7, 5, 8, 2, 9, 1, 11, 5]),
            // 4: Mid-storm pool.DisposeAsync() racing against 5 concurrent workers + active leases & waiters!
            J([0, 0xe1, 0x38, 0x14, 0x05], [6, 3, 7, 1, 8, 2, 9, 1, 3, 2, 5, 2, 0, 1, 11, 10]),
            // 5: Heavy fatal/EOF/corrupt fault storm on maxSize=2 pool -> post-storm full slot acquisition + probe
            J([0, 0x01, 0x29, 0x1a, 0x05], [7, 8, 8, 9, 9, 10, 0, 8, 3, 9, 6, 7, 1, 8, 4, 10, 5, 7, 2, 9]),

            // Mode 1: SqlPipelinePool concurrent chaos: [1, cfg0, cfg1, cfg2, opData...]
            // 6: 2 slots, 4 workers, concurrent tagged queries + shared PipelinePreparedStatement + StreamAsync
            J([1, 0x19, 0x18, 0x12], [0, 1, 4, 0, 5, 0, 5, 4, 5, 8, 5, 12, 5, 16, 5, 20, 3, 2, 1, 1]),
            // 7: 3 slots, asyncYield=true, fatal slot death + factory failure + background ReplaceAsync + statement hole RepairAsync
            J([1, 0x32, 0x11, 0x16], [4, 8, 0, 8, 5, 0, 5, 4, 1, 9, 4, 9, 5, 8, 6, 0, 0, 7, 7, 0]),
            // 8: 1 slot, heavy faults + prepared statement disposal racing with execution and replacement
            J([1, 0x30, 0x09, 0x11], [4, 0, 5, 0, 0, 8, 5, 12, 6, 0, 4, 8, 5, 16, 3, 2, 7, 0, 0, 9]),
            // 9: Mid-storm SqlPipelinePool.DisposeAsync() racing with PrepareAsync, ReplaceAsync, RepairAsync, and workers!
            J([1, 0x71, 0x18, 0x10], [4, 8, 5, 0, 0, 8, 5, 4, 3, 2, 6, 0, 4, 0, 5, 12, 7, 0]),
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateSchedulerChaosSeeds(string dir)
    {
        var J = FuzzHelpers.Join;

        List<byte[]> seeds =
        [
            // Mode 0: BoundedOrderedCommandScheduler chaos: [0, cfg0, cfg1, cfg2, cfg3, (opByte, timingByte)*]
            // 0: Tiny inFlight=2, queue=1, flushBatch + abortTransport + CloseAsync, mixed sync/async + barrier + flushBatch
            J([0, 0x71, 0x25, 0x16, 0x10], [0x02, 0x00, 0x06, 0x07, 0x23, 0x04, 0x02, 0x00, 0x00, 0x05, 0x24, 0x06]),
            // 1: Tiny inFlight=4, queue=2, sync fatal flush failure + queued/mid-send/mid-receive cancel + concurrent DisposeAsync
            J([0, 0xf7, 0x15, 0x28, 0x23], [0x02, 0x04, 0x02, 0x03, 0x06, 0x05, 0x22, 0x06, 0x0a, 0x07, 0x42, 0x00]),
            // 2: Stalling send/receive & stalling goodbye rescued by closeTimeout + abortGracePeriod + abortTransport!
            J([0, 0x35, 0x15, 0x64, 0x1d], [0x1e, 0x07, 0xe2, 0x00, 0x02, 0x04, 0x01, 0x03]),
            // 3: Async fatal flush failure + mid-enqueue Fault() + 4 producers hammering queueCapacity=1
            J([0, 0x30, 0x15, 0x38, 0x32], [0x02, 0x84, 0x02, 0x05, 0x12, 0x06, 0x06, 0x07, 0x02, 0x00, 0x03, 0x04]),
            // 4: Non-fatal send/receive errors interleaved with valid pipelined commands + strict FIFO verification
            J([0, 0x57, 0x25, 0x86, 0x00], [0x00, 0x00, 0x08, 0x07, 0x04, 0x00, 0x40, 0x07, 0x0c, 0x00, 0x60, 0x00]),
            // 5: Direct DisposeAsync racing with concurrent DisposeAsync and pre-cancelled / queued-cancelled tokens
            J([0, 0xb2, 0x05, 0x1a, 0x23], [0x00, 0x03, 0x02, 0x04, 0x01, 0x05, 0x22, 0x06, 0x10, 0x07, 0x04, 0x04]),

            // Mode 1: LruCache<int, string> differential oracle + AsyncAutoResetEvent stress
            // 6: capacity=1, default comparer, add/evict/tryget/remove/drain
            J([1, 0x00], [0, 4, 8, 1, 5, 2, 12, 0, 4, 15, 0, 8]),
            // 7: capacity=4, custom ModuloIntComparer (colliding keys!), initialSignaled=true, inline Set
            J([1, 0x7b], [0, 64, 4, 68, 8, 72, 12, 76, 1, 65, 2, 66, 15, 16, 80, 3]),
            // 8: capacity=8, full lifecycle with repeated DrainValues and concurrent event ping-pong
            J([1, 0x57], [0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 1, 5, 9, 2, 6, 15, 40, 44, 48]),

            // Mode 2: SqlRowPageCollectionBuilder / SqlRowPageBuilder / SqlRowSet / SqlColumnOrdinalMap oracle
            // 9: retainScratch=false, 2 cycles, 256-row uniform boundary burst + GetScratchSpan + 0-byte rows
            J([2, 0x02], [1, 0, 5, 0, 3, 2, 16, 3, 2, 128, 1, 8, 0]),
            // 10: retainScratch=true, 3 cycles, 64 KiB byte boundary + 32 KiB oversized DedicatedPageBytes + Reset/Release
            J([2, 0x05], [2, 1, 7, 4, 5, 6, 2, 240, 7, 3, 1, 0, 1]),
            // 11: Multi-cycle Build(columns) vs BuildRowSet + default(SqlColumn) / duplicate / case-sensitive ordinal map
            J([2, 0x07], [0, 1, 2, 3, 4, 5, 6, 7, 8, 5, 3, 4, 5, 2, 200, 1]),
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateAmbientTxSubscriberSeeds(string dir)
    {
        var J = FuzzHelpers.Join;

        List<byte[]> seeds =
        [
            // Mode 0: Ambient Tx 1PC & 2PC: [0, cfg0, scenario(0..10), cfg2, cfg3]
            // 0: Clean 1PC Commit + sentinel probe
            [0, 0x00, 0, 0x00, 0x0f],
            // 1: Pipelined failing SQL right before Commit() -> PG returns ROLLBACK tag -> MUST throw TransactionAbortedException!
            [0, 0x00, 1, 0x00, 0x0f],
            // 2: 2PC (second Prepared) + direct COMMIT returning ROLLBACK tag
            [0, 0x01, 2, 0x00, 0x0f],
            // 3: 1PC deferred constraint error on COMMIT -> Aborted (not InDoubt) + pool-ready
            [0, 0x00, 3, 0x00, 0x00],
            // 4: 2PC (second ForceRollback) + concurrent rollback race
            [0, 0x05, 0, 0x40, 0x0f],
            // 5: Active PgBinaryImporter (COPY) + ambient timeout rollback + commit
            [0, 0x00, 4, 0x03, 0x0f],
            [0, 0x00, 4, 0x00, 0x0f],
            // 6: Open PgRowReader + commit & rollback
            [0, 0x00, 5, 0x00, 0x0f],
            [0, 0x00, 5, 0x02, 0x0f],
            // 7: Pre-wire connection drop (disposed & dead) -> MUST be Aborted (NEVER InDoubt)
            [0, 0x00, 6, 0x00, 0x00],
            [0, 0x00, 6, 0x00, 0x01],
            // 8: Post-wire connection drop after COMMIT -> 1PC InDoubt vs 2PC Aborted
            [0, 0x00, 7, 0x00, 0x0f],
            [0, 0x01, 7, 0x00, 0x0f],
            // 9: Hanging ROLLBACK with bounded 15ms rollbackTimeout -> aborts transport cleanly
            [0, 0x00, 8, 0x02, 0x05],
            // 10: Enlistment failure race (tx.Rollback during BEGIN + dead socket cleanup) -> TransactionException not masked!
            [0, 0x00, 9, 0x00, 0x01],
            // 11: Guard checks (aborted tx, double enlist, IsolationLevel.Chaos)
            [0, 0xc0, 10, 0x00, 0x00],

            // Mode 1: PgSubscriber reconnect chaos: [1, cfg0, cfg1, cfg2, ops...]
            // 12: Real Unix socket connect + Subscribe + push + drop -> ReconnectAsync + re-subscribe + Unsubscribe
            J([1, 0x02, 0x08, 0x03], [0, 0, 3, 0, 4, 0, 7, 0, 0, 1, 3, 1, 1, 0]),
            // 13: Exhausted reconnects against nonexistent Unix path -> real SocketException preserved (never ObjectDisposedException!)
            J([1, 0x31, 0x04, 0x00], [0, 0, 4, 0, 2, 0, 7, 0]),
            // 14: Concurrent Subscribe/Unsubscribe racing with mid-storm DisposeAsync -> zero SemaphoreSlim ODE!
            J([1, 0xa2, 0x09, 0x04], [0, 0, 0, 1, 1, 0, 6, 1, 5, 0, 0, 2, 3, 0, 4, 0]),
            // 15: Throwing reconnectPolicy + FATAL error + reconnect to non-fatal 28P01 server
            J([1, 0x62, 0x00, 0x02], [0, 0, 5, 0, 7, 0, 0, 1, 2, 0]),

            // Mode 2: PgBinaryImporter mid-write faults + PgTypeRegistry & exotic 1D arrays
            // 16: Sync IO fault on CopyData #2 + custom codecs + non-zero lower-bound arrays
            J([2, 0x10, 0x10, 0x03], [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]),
            // 17: Async IO fault on CopyData #1 (header) + null-returning custom codec
            J([2, 0x0a, 0x11, 0x03], [0x02, 0x03, 0x04, 0x05, 0x06, 0x07]),
            // 18: Pre-canceled StartRowAsync/CompleteAsync + built-in OID override + throwing custom codec
            J([2, 0x15, 0x12, 0x03], [0x05, 0x07, 0x02, 0x03, 0x04]),
            // 19: Async cancel on CopyData + server recoverable/FATAL/EOF on CompleteAsync
            J([2, 0x18, 0x13, 0x03], [0x00, 0x01, 0x02, 0x03, 0x04]),
            J([2, 0x00, 0x14, 0x01], [0x03, 0x04, 0x05, 0x06]),
            J([2, 0x00, 0x17, 0x03], [0x00, 0x01, 0x02, 0x03, 0x04, 0x05]),
        ];

        WriteSeeds(dir, seeds);
    }

    private static void GenerateWireProxySecuritySeeds(string dir)
    {
        var J = FuzzHelpers.Join;

        List<byte[]> seeds =
        [
            // Mode 0: PgWireWriter fault-injection & rollback invariants: [0, cfg, (op, strA, strB, fault)...]
            // 0: Seed clean prefix + all control writers failing on NUL & unpaired surrogates -> exact rollback!
            J([0, 0x3d], [3, 2, 1, 0, 4, 5, 1, 0, 5, 9, 1, 16, 9, 2, 0, 0, 10, 5, 0, 0, 11, 2, 0, 0, 12, 6, 0, 0]),
            // 1: Batch & ExtendedQuery failing on bad params/codecs + sync/async FlushAsync IO faults -> buffer reset!
            J([0, 0x2d], [6, 1, 4, 0, 2, 1, 5, 0, 1, 1, 7, 0, 7, 10, 0, 3, 9, 1, 0, 0, 7, 10, 0, 4]),
            // 2: Huge >1 MiB payload CopyData + huge invalid Prepare -> retained buffer shrinks back <= 1 MiB!
            J([0, 0x97], [7, 0, 0, 0, 7, 0, 0, 4, 3, 1, 13, 0]),
            // 3: StartupMessage + Password + SASL + long >64/>256/>2048 strings + pre-canceled/async-canceled flush
            J([0, 0x3c], [14, 1, 1, 0, 13, 7, 8, 0, 0, 12, 1, 5, 5, 8, 1, 6, 15, 0, 0, 0]),

            // Mode 1: PgProxyConnector request-smuggling & adversarial replies: [1, cfg0, port, vPort, vProxyPort, hostSel, pHostSel, (userSel), (passSel), reply...]
            // 4: HTTP CONNECT valid host + 200 OK
            J([1, 0x80, 0, 0, 0, 0, 0], Utf8("HTTP/1.1 200 Connection Established\r\n\r\n")),
            // 5: HTTP CONNECT with Basic Auth + IPv6 host + 200 OK
            J([1, 0x8c, 0, 0, 0, 2, 0, 0, 1], Utf8("HTTP/1.1 200 OK\r\nProxy-Agent: test\r\n\r\n")),
            // 6: HTTP CONNECT CRLF/NUL/space smuggling attempts -> must reject with 0 written bytes!
            J([1, 0x00, 0, 0, 0, 4, 0], Utf8("HTTP/1.1 200 OK\r\n\r\n")),
            J([1, 0x00, 0, 0, 0, 6, 0], Utf8("HTTP/1.1 200 OK\r\n\r\n")),
            J([1, 0x00, 0, 0, 0, 7, 0], Utf8("HTTP/1.1 200 OK\r\n\r\n")),
            // 7: SOCKS4a valid + embedded NUL in host/user + invalid reply VN != 0
            J([1, 0x01, 0, 0, 0, 0, 0], [0, 90, 0x15, 0x38, 127, 0, 0, 1]),
            J([1, 0x05, 0, 0, 0, 6, 0, 6], [0, 90, 0, 0, 0, 0, 0, 0]),
            J([1, 0x01, 0, 0, 0, 0, 0], [1, 90, 0, 0, 0, 0, 0, 0]),
            // 8: SOCKS5 no-auth (Username=null) with rogue proxy picking method 2 -> MUST NOT send auth!
            J([1, 0x0a, 0, 0, 0, 0, 0, 15], [5, 2]),
            // 9: SOCKS5 with auth + valid RFC 1929 [1,0] + IPv6 reply
            J([1, 0x0e, 0, 0, 0, 1, 0, 0, 1], [5, 2, 1, 0, 5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x15, 0x38]),
            // 10: SOCKS5 with auth + invalid RFC 1929 VER=2 -> MUST reject!
            J([1, 0x0e, 0, 0, 0, 0, 0, 0, 1], [5, 2, 2, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0x15, 0x38]),
            // 11: ValidateOptions invalid proxy port >65535 + Unix socket with proxy
            J([1, 0x82, 0, 3, 4, 14, 0], [5, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0x15, 0x38]),
        ];

        WriteSeeds(dir, seeds);
    }
}
