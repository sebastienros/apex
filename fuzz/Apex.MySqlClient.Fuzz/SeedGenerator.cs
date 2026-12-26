using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Apex.MySqlClient.Internal;

namespace Apex.MySqlClient.Fuzz;

internal static class SeedGenerator
{
    private static readonly byte[] s_nonce =
    [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    ];

    private const uint StandardCaps =
        (uint)(MySqlCapabilities.LongPassword | MySqlCapabilities.LongFlag | MySqlCapabilities.Protocol41 |
               MySqlCapabilities.Transactions | MySqlCapabilities.SecureConnection |
               MySqlCapabilities.PluginAuth | MySqlCapabilities.PluginAuthLengthEncodedClientData |
               MySqlCapabilities.MultiResults | MySqlCapabilities.PreparedStatementMultiResults |
               MySqlCapabilities.DeprecateEof | MySqlCapabilities.ConnectWithDatabase |
               MySqlCapabilities.FoundRows);

    internal static void GenerateAll(string rootDir)
    {
        GenerateConnectionStringSeeds(Path.Combine(rootDir, "connection-string"));
        GeneratePacketReaderSeeds(Path.Combine(rootDir, "packet-reader"));
        GeneratePacketsSeeds(Path.Combine(rootDir, "packets"));
        GenerateTextCodecSeeds(Path.Combine(rootDir, "text-codec"));
        GenerateBinaryCodecSeeds(Path.Combine(rootDir, "binary-codec"));
        GenerateAuthHandshakeSeeds(Path.Combine(rootDir, "auth-handshake"));
        GenerateWireSessionSeeds(Path.Combine(rootDir, "wire-session"));
        GenerateStatefulPoolSeeds(Path.Combine(rootDir, "stateful-pool"));
        GenerateDifferentialSeeds(Path.Combine(rootDir, "differential"));
        GenerateAdoNetSeeds(Path.Combine(rootDir, "adonet"));
        GenerateSubmachinesSeeds(Path.Combine(rootDir, "submachines"));
        GeneratePoolChaosSeeds(Path.Combine(rootDir, "pool-chaos"));
        GenerateHandshakeSecuritySeeds(Path.Combine(rootDir, "handshake-security"));
        GenerateWriterPoolStressSeeds(Path.Combine(rootDir, "writer-pool-stress"));
    }

    private static void WriteSeed(string dir, string name, ReadOnlySpan<byte> data)
    {
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, name), data.ToArray());
    }

    private static void WriteUtf8Seed(string dir, string name, string text) =>
        WriteSeed(dir, name, Encoding.UTF8.GetBytes(text));

    private static void GenerateConnectionStringSeeds(string dir)
    {
        WriteUtf8Seed(dir, "01_kv_basic", "Server=localhost;Port=3306;User ID=root;Password=secret;Database=test");
        WriteUtf8Seed(dir, "02_kv_quoted", "Server='db.example';Port=3316;Uid='app''user';Pwd=\"p\"\"w;d\";Initial Catalog=appdb");
        WriteUtf8Seed(dir, "03_kv_ssl_auth", "Host=127.0.0.1;SslMode=VerifyIdentity;AuthenticationPlugin=caching_sha2_password;AllowPublicKeyRetrieval=true");
        WriteUtf8Seed(dir, "04_kv_all_opts", "DataSource=db;ZeroDateBehavior=MinValue;QueryCancellation=CloseConnection;PipeliningLimit=8;CachePreparedStatements=true;PreparedStatementCacheSize=128;StringCacheCapacity=512;StringCacheMaximumByteLength=128;UseAffectedRows=true;AllowMultiStatements=true;AllowLoadLocalInfile=false;Collation=utf8mb4_0900_ai_ci;Charset=utf8mb4;ConnectTimeout=15");
        WriteUtf8Seed(dir, "05_kv_attrs", "Server=db;Application Name=billing;ConnectionAttributes=team:payments,region:eu-west:1,flag:");
        WriteUtf8Seed(dir, "06_kv_unix_socket", "UnixSocket=/var/run/mysqld/mysqld.sock;User=root;SslMode=Disabled");
        WriteUtf8Seed(dir, "07_kv_found_rows", "Address=db.local;UseFoundRows=true;Collation=224;UseExperimentalLowLevelTls=false");
        WriteUtf8Seed(dir, "08_uri_mysql", "mysql://app%20user:s%40cret@db.example:3316/app%20db?sslmode=verifyca&authenticationplugin=cachingsha2password&pipelininglimit=16");
        WriteUtf8Seed(dir, "09_uri_mariadb", "mariadb://root:pass@localhost/test?usefoundrows=true&application+name=Apex%20MySQL");
        WriteUtf8Seed(dir, "10_uri_ipv6", "mysql://root@[::1]:3306/app?sslmode=prefer&zerodatebehavior=null");
        WriteUtf8Seed(dir, "11_uri_minimal", "mysql://localhost");
        WriteUtf8Seed(dir, "12_uri_fragment", "mysql://user@host:3306/db?charset=utf8#ignored");
        WriteUtf8Seed(dir, "13_err_unknown_key", "Server=db;Passwd=hunter2");
        WriteUtf8Seed(dir, "14_err_missing_eq", "Server=db;Password=part1;part2");
        WriteUtf8Seed(dir, "15_err_unterminated_quote", "Server='unterminated");
        WriteUtf8Seed(dir, "16_err_bad_port", "Server=db;Port=70000");
        WriteUtf8Seed(dir, "17_err_bad_enum", "Server=db;SslMode=999");
        WriteUtf8Seed(dir, "18_err_bad_attrs", "Server=db;ConnectionAttributes=team=payments");
        WriteUtf8Seed(dir, "19_err_bad_scheme", "postgres://user@host/db");
        WriteUtf8Seed(dir, "20_empty", "");
    }

    private static void GeneratePacketReaderSeeds(string dir)
    {
        WriteSeed(dir, "01_single_peek", [0x00, .. Frame(0, [1, 2, 3, 4, 5])]);
        WriteSeed(dir, "02_multi_frame", [0x01, .. Frame(0, [0x00, 1, 2, 3]), .. Frame(1, [0xFE, 0, 0, 2, 0]), .. Frame(2, [0xFF, 0x19, 0x04])]);
        WriteSeed(dir, "03_zero_length", [0x02, .. Frame(0, []), .. Frame(1, []), .. Frame(2, [42])]);
        WriteSeed(dir, "04_read_from_stream", [0x08, .. Frame(3, [9, 8, 7, 6, 5, 4, 3, 2, 1])]);
        WriteSeed(dir, "05_pipe_reader", [0x0C, .. Frame(0, [0x0A, (byte)'8', (byte)'.', (byte)'4', 0]), .. Frame(1, [0x00, 0, 0, 2, 0, 0, 0])]);
        WriteSeed(dir, "06_chunked_1byte", [0x10, .. Frame(0, [0xFC, 0x05, 0x00, 1, 2, 3, 4, 5])]);
        WriteSeed(dir, "07_truncated_header", [0x20, 0x05, 0x00]);
        WriteSeed(dir, "08_truncated_body", [0x30, 0x10, 0x00, 0x00, 0x00, 1, 2, 3]);
        WriteSeed(dir, "09_oversized_limit", [0x00, 0xFF, 0xFF, 0x00, 0x00, 1, 2, 3]);
        WriteSeed(dir, "10_max_frame_header", [0x10, 0xFF, 0xFF, 0xFF, 0x00, 1, 2]);
        WriteSeed(dir, "11_payload_lenenc_fb", [0x00, 0x06, 0xFB, 0x07, 0xFA, 0x08, 0x03, (byte)'a', (byte)'b', (byte)'c']);
        WriteSeed(dir, "12_payload_lenenc_fc_fd_fe", [0x00, 0x06, 0xFC, 0x01, 0x02, 0x06, 0xFD, 0x01, 0x02, 0x03, 0x06, 0xFE, 1, 2, 3, 4, 0, 0, 0, 0]);
        WriteSeed(dir, "13_payload_strings", [0x04, 0x09, 0x05, (byte)'h', (byte)'e', (byte)'l', (byte)'l', (byte)'o', 0x0A, (byte)'n', (byte)'u', (byte)'l', 0x00, 0x0B, (byte)'e', (byte)'o', (byte)'f']);
        WriteSeed(dir, "14_payload_fixed_ints", [0x04, 0x00, 1, 0x01, 2, 3, 0x02, 4, 5, 6, 0x03, 7, 8, 9, 10, 0x04, 1, 2, 3, 4, 5, 6, 7, 8]);
        WriteSeed(dir, "15_large_33k_frame", [0x90, .. Frame(0, new byte[33000])]);
        WriteSeed(dir, "16_empty", []);
    }

    private static void GeneratePacketsSeeds(string dir)
    {
        WriteSeed(dir, "01_handshake_mysql8", BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.CachingSha2PasswordPlugin));
        WriteSeed(dir, "02_handshake_mariadb", BuildHandshake("5.5.5-11.8.2-MariaDB", StandardCaps, MySqlProtocol.NativePasswordPlugin));
        WriteSeed(dir, "03_handshake_sha256", BuildHandshake("8.0.36-log", StandardCaps, MySqlProtocol.Sha256PasswordPlugin));
        WriteSeed(dir, "04_handshake_minimal_pre41", [10, (byte)'5', (byte)'.', (byte)'0', 0, 1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0x00, 0x02]);
        WriteSeed(dir, "05_ok_p41", BuildOk(5, 42, MySqlServerStatus.AutoCommit, 2, "Rows matched: 5"));
        WriteSeed(dir, "06_ok_large_lenenc", [0x00, 0xFC, 0x00, 0x01, 0xFD, 0x01, 0x02, 0x03, 0x02, 0x00, 0x00, 0x00]);
        WriteSeed(dir, "07_ok_more_results", BuildOk(0, 0, MySqlServerStatus.AutoCommit | MySqlServerStatus.MoreResultsExist, 0, ""));
        WriteSeed(dir, "08_err_sqlstate", BuildError(1049, "42000", "Unknown database 'missing'"));
        WriteSeed(dir, "09_err_fatal", BuildError(2006, "08S01", "MySQL server has gone away"));
        WriteSeed(dir, "10_err_no_sqlstate", [0xFF, 0x01, 0x00, (byte)'e', (byte)'r', (byte)'r']);
        WriteSeed(dir, "11_eof_p41", [0xFE, 0x01, 0x00, 0x02, 0x00]);
        WriteSeed(dir, "12_eof_short", [0xFE]);
        WriteSeed(dir, "13_coldef_int", BuildColumnDef("id", MySqlType.Long, MySqlColumnFlags.PrimaryKey | MySqlColumnFlags.NotNull, 63, 11, 0));
        WriteSeed(dir, "14_coldef_varchar", BuildColumnDef("name", MySqlType.VarString, MySqlColumnFlags.None, 45, 255, 0));
        WriteSeed(dir, "15_coldef_decimal", BuildColumnDef("price", MySqlType.NewDecimal, MySqlColumnFlags.Unsigned, 63, 12, 2));
        WriteSeed(dir, "16_coldef_json", BuildColumnDef("doc", MySqlType.Json, MySqlColumnFlags.Binary, 45, 65535, 0));
        WriteSeed(dir, "17_coldef_enum", BuildColumnDef("status", MySqlType.String, MySqlColumnFlags.Enum, 45, 16, 0));
        WriteSeed(dir, "18_coldef_bit", BuildColumnDef("flags", MySqlType.Bit, MySqlColumnFlags.Unsigned, 63, 8, 0));
        WriteSeed(dir, "19_prepare_ok", BuildPrepareOk(7, columnCount: 2, parameterCount: 1));
        WriteSeed(dir, "20_auth_switch", [0xFE, .. Encoding.ASCII.GetBytes("mysql_native_password\0"), .. s_nonce]);
        WriteSeed(dir, "21_auth_more_fast", [0x01, MySqlProtocol.AuthFastSuccess]);
        WriteSeed(dir, "22_auth_more_full", [0x01, MySqlProtocol.AuthFullAuthentication]);

        // Shape cache multi-column batch
        var c1 = BuildColumnDef("a", MySqlType.Long);
        var c2 = BuildColumnDef("b", MySqlType.VarString);
        WriteSeed(dir, "23_shape_batch",
            [(byte)(c1.Length & 0xFF), (byte)(c1.Length >> 8), .. c1, (byte)(c2.Length & 0xFF), (byte)(c2.Length >> 8), .. c2]);
        WriteSeed(dir, "24_empty", []);
    }

    private static void GenerateTextCodecSeeds(string dir)
    {
        // Mode 2 (direct scalar & MySqlDecimal): control bits 6..7 = 2 => 0x80
        WriteSeed(dir, "01_dec_simple", [0x80, .. "-12345.6789"u8]);
        WriteSeed(dir, "02_dec_large_65d", [0x80, .. "12345678901234567890123456789012345.123456789012345678901234567890"u8]);
        WriteSeed(dir, "03_dec_u128_edge", [0x80, .. "340282366920938463463374607431768211455"u8]);
        WriteSeed(dir, "04_dec_u128_over", [0x80, .. "-340282366920938463463374607431768211456.000001"u8]);
        WriteSeed(dir, "05_dec_leading_zeros", [0x80, .. "-0.000000000000000000000000000000001"u8]);
        WriteSeed(dir, "06_dec_zero", [0x80, .. "-0.00"u8]);
        WriteSeed(dir, "07_date_valid", [0x80, .. "2024-02-29"u8]);
        WriteSeed(dir, "08_datetime_micros", [0x80, .. "2024-03-15 13:45:30.123456"u8]);
        WriteSeed(dir, "09_time_neg", [0x80, .. "-838:59:59.999999"u8]);
        WriteSeed(dir, "10_zero_date", [0x80, .. "0000-00-00 00:00:00"u8]);
        WriteSeed(dir, "11_int64_min", [0x80, .. "-9223372036854775808"u8]);
        WriteSeed(dir, "12_uint64_max", [0x80, .. "18446744073709551615"u8]);
        WriteSeed(dir, "13_double_sci", [0x80, .. "1.7976931348623157e+308"u8]);

        // Mode 0 (compact 2 bytes per col + text row): control = (colCount << 2) | zeroBehavior
        WriteSeed(dir, "14_row_signed_ints",
            [
                (byte)(4 << 2),
                TypeIdx(MySqlType.Tiny), 0,
                TypeIdx(MySqlType.Short), 0,
                TypeIdx(MySqlType.Long), 0,
                TypeIdx(MySqlType.LongLong), 0,
                .. TextRow("-128", "-32768", "-2147483648", "-9223372036854775808"),
            ]);
        WriteSeed(dir, "15_row_unsigned_ints",
            [
                (byte)(4 << 2),
                TypeIdx(MySqlType.Tiny), 0x01,
                TypeIdx(MySqlType.Short), 0x01,
                TypeIdx(MySqlType.Long), 0x01,
                TypeIdx(MySqlType.LongLong), 0x01,
                .. TextRow("255", "65535", "4294967295", "18446744073709551615"),
            ]);
        WriteSeed(dir, "16_row_floats_dec_bit",
            [
                (byte)(4 << 2),
                TypeIdx(MySqlType.Float), 0,
                TypeIdx(MySqlType.Double), 0,
                TypeIdx(MySqlType.NewDecimal), 0,
                TypeIdx(MySqlType.Bit), 0,
                .. TextRowRaw(["1.5"u8.ToArray(), "2.25"u8.ToArray(), "9876543210.12345"u8.ToArray(), [0x01, 0xFF]]),
            ]);
        WriteSeed(dir, "17_row_temporals_err",
            [
                (byte)(4 << 2),
                TypeIdx(MySqlType.Date), 0,
                TypeIdx(MySqlType.DateTime), 0,
                TypeIdx(MySqlType.Timestamp), 0,
                TypeIdx(MySqlType.Time), 0,
                .. TextRow("2024-03-15", "2024-03-15 13:45:30.654321", "2024-03-15 00:00:00", "101:20:30.5"),
            ]);
        WriteSeed(dir, "18_row_zero_dates_null",
            [
                (byte)((2 << 2) | 1),
                TypeIdx(MySqlType.Date), 0,
                TypeIdx(MySqlType.DateTime), 0,
                .. TextRow("0000-00-00", "0000-00-00 00:00:00"),
            ]);
        WriteSeed(dir, "19_row_zero_dates_min",
            [
                (byte)((2 << 2) | 2),
                TypeIdx(MySqlType.Date), 0,
                TypeIdx(MySqlType.DateTime), 0,
                .. TextRow("0000-00-00", "0000-00-00 00:00:00"),
            ]);
        WriteSeed(dir, "20_row_json_strings_guid",
            [
                (byte)(5 << 2),
                TypeIdx(MySqlType.Json), 0,
                TypeIdx(MySqlType.VarString), 0,
                TypeIdx(MySqlType.String), 0x22, // binary
                TypeIdx(MySqlType.VarChar), 0,
                TypeIdx(MySqlType.Geometry), 0x22,
                .. TextRowRaw([
                    "123"u8.ToArray(),
                    "12345678-1234-1234-1234-123456789abc"u8.ToArray(),
                    new byte[16] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 },
                    "192.0.2.1"u8.ToArray(),
                    [0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
                ]),
            ]);
        WriteSeed(dir, "21_row_nulls",
            [
                (byte)(3 << 2),
                TypeIdx(MySqlType.Long), 0,
                TypeIdx(MySqlType.VarString), 0,
                TypeIdx(MySqlType.Null), 0,
                .. TextRowRaw([null, "ok"u8.ToArray(), null]),
            ]);

        // Mode 3: ColumnDefinition41-prefixed row
        var col = BuildColumnDef("v", MySqlType.NewDecimal);
        WriteSeed(dir, "22_row_coldef_mode",
            [0xC0, 1, (byte)(col.Length & 0xFF), (byte)(col.Length >> 8), .. col, .. TextRow("42.50")]);

        // Compact 1-col JSON seed and Mode-1 BIT seed for faster mutation reach
        WriteSeed(dir, "23_row_json_1col", [0x04, TypeIdx(MySqlType.Json), 0, 4, (byte)'1', (byte)'2', (byte)'3', (byte)'4']);
        WriteSeed(dir, "24_row_bit_mode1", [0x44, TypeIdx(MySqlType.Bit), 0, 8, 1, 0x05]);
    }

    private static void GenerateBinaryCodecSeeds(string dir)
    {
        // Mode 2 (direct ReadBinaryDateTime / ReadBinaryTime / ParseBit / MySqlDecimal): 0x80
        WriteSeed(dir, "01_bin_dt_empty", [0x80]);
        WriteSeed(dir, "02_bin_dt_4", [0x80, 0xE8, 0x07, 3, 15]);
        WriteSeed(dir, "03_bin_dt_7", [0x80, 0xE8, 0x07, 3, 15, 13, 45, 30]);
        WriteSeed(dir, "04_bin_dt_11", [0x80, 0xE8, 0x07, 3, 15, 13, 45, 30, 0x40, 0xE2, 0x01, 0x00]);
        WriteSeed(dir, "05_bin_dt_zero", [0x80, 0, 0, 0, 0]);
        WriteSeed(dir, "06_bin_time_8", [0x80, 0, 1, 0, 0, 0, 10, 20, 30]);
        WriteSeed(dir, "07_bin_time_12_neg", [0x80, 1, 2, 0, 0, 0, 10, 20, 30, 0x40, 0xE2, 0x01, 0x00]);
        WriteSeed(dir, "08_bin_bit_7", [0x80, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD]);

        // Mode 0: compact schema + binary row
        WriteSeed(dir, "09_bin_signed_ints",
            [
                (byte)(4 << 2),
                TypeIdx(MySqlType.Tiny), 0,
                TypeIdx(MySqlType.Short), 0,
                TypeIdx(MySqlType.Long), 0,
                TypeIdx(MySqlType.LongLong), 0,
                0x00, 0x00, // ok header + 1-byte null bitmap
                0x80, // -128
                0x00, 0x80, // -32768
                0x00, 0x00, 0x00, 0x80, // int.MinValue
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, // long.MinValue
            ]);
        WriteSeed(dir, "10_bin_unsigned_ints",
            [
                (byte)(4 << 2),
                TypeIdx(MySqlType.Tiny), 0x01,
                TypeIdx(MySqlType.Short), 0x01,
                TypeIdx(MySqlType.Long), 0x01,
                TypeIdx(MySqlType.LongLong), 0x01,
                0x00, 0x00,
                0xFF,
                0xFF, 0xFF,
                0xFF, 0xFF, 0xFF, 0xFF,
                0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            ]);
        WriteSeed(dir, "11_bin_floats_dec",
            [
                (byte)(3 << 2),
                TypeIdx(MySqlType.Float), 0,
                TypeIdx(MySqlType.Double), 0,
                TypeIdx(MySqlType.NewDecimal), 0,
                0x00, 0x00,
                .. BitConverter.GetBytes(1.5f),
                .. BitConverter.GetBytes(2.25d),
                6, (byte)'1', (byte)'2', (byte)'.', (byte)'3', (byte)'4', (byte)'5',
            ]);
        WriteSeed(dir, "12_bin_temporals",
            [
                (byte)(3 << 2),
                TypeIdx(MySqlType.Date), 0,
                TypeIdx(MySqlType.DateTime), 0,
                TypeIdx(MySqlType.Time), 0,
                0x00, 0x00,
                4, 0xE8, 0x07, 2, 29,
                11, 0xE8, 0x07, 3, 15, 13, 45, 30, 0x40, 0xE2, 0x01, 0x00,
                8, 0, 1, 0, 0, 0, 2, 3, 4,
            ]);
        WriteSeed(dir, "13_bin_zero_dates_null",
            [
                (byte)((2 << 2) | 1),
                TypeIdx(MySqlType.Date), 0,
                TypeIdx(MySqlType.DateTime), 0,
                0x00, 0x00,
                0,
                4, 0, 0, 0, 0,
            ]);
        WriteSeed(dir, "14_bin_with_null_bitmap",
            [
                (byte)(3 << 2),
                TypeIdx(MySqlType.Long), 0,
                TypeIdx(MySqlType.VarString), 0,
                TypeIdx(MySqlType.Double), 0,
                0x00, (byte)(1 << (1 + 2)), // col 1 is NULL (2-bit offset!)
                1, 0, 0, 0,
                .. BitConverter.GetBytes(3.14),
            ]);
        WriteSeed(dir, "15_bin_bit_json_blob",
            [
                (byte)(3 << 2),
                TypeIdx(MySqlType.Bit), 0,
                TypeIdx(MySqlType.Json), 0,
                TypeIdx(MySqlType.Blob), 0x22,
                0x00, 0x00,
                2, 0x01, 0x02,
                2, (byte)'4', (byte)'2',
                4, 0xDE, 0xAD, 0xBE, 0xEF,
            ]);

        // Mode 0 with 10 columns (2-byte null bitmap: (10+9)/8 = 2)
        var tenColsSchema = new List<byte> { (byte)(10 << 2) };
        var tenColsBody = new List<byte> { 0x00, 0x00, 0x00 };
        for (var i = 0; i < 10; i++)
        {
            tenColsSchema.Add(TypeIdx(MySqlType.Tiny));
            tenColsSchema.Add(0);
            tenColsBody.Add((byte)i);
        }

        tenColsSchema.AddRange(tenColsBody);
        WriteSeed(dir, "16_bin_10cols_2byte_bitmap", [.. tenColsSchema]);

        // Mode 1: 3-byte schema with explicit column length (tests BitArray)
        WriteSeed(dir, "17_bin_mode1_bitarray",
            [0x40 | (1 << 2), TypeIdx(MySqlType.Bit), 0, 8, 0x00, 0x00, 1, 0xAA]);

        // Mode 3: ColumnDefinition41 + binary row
        var col = BuildColumnDef("n", MySqlType.Long);
        WriteSeed(dir, "18_bin_mode3_coldef",
            [0xC0, 1, (byte)(col.Length & 0xFF), (byte)(col.Length >> 8), .. col, 0x00, 0x00, 42, 0, 0, 0]);
    }

    private static void GenerateAuthHandshakeSeeds(string dir)
    {
        using var rsa = RSA.Create(2048);
        var pemBytes = Encoding.ASCII.GetBytes(rsa.ExportSubjectPublicKeyInfoPem());

        // Mode 0: MySqlAuthentication primitives
        WriteSeed(dir, "01_prim_native_and_pem", [0x00, 6, .. "secret"u8, 20, .. s_nonce, .. pemBytes]);
        WriteSeed(dir, "02_prim_empty_pwd", [0x00, 0, 20, .. s_nonce, .. "not a pem"u8]);
        WriteSeed(dir, "03_prim_empty_nonce", [0x00, 4, .. "pass"u8, 0, .. pemBytes]);
        WriteSeed(dir, "04_prim_invalid_pem", [0x00, 4, .. "pass"u8, 20, .. s_nonce, .. "invalid"u8]);

        // Mode 1: Handshake state machine
        WriteSeed(dir, "05_hs_native_ok",
            [
                0x01, 0x00,
                .. Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.NativePasswordPlugin)),
                .. Frame(2, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);
        WriteSeed(dir, "06_hs_caching_sha2_fast_ok",
            [
                0x01, 0x00,
                .. Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.CachingSha2PasswordPlugin)),
                .. Frame(2, [0x01, MySqlProtocol.AuthFastSuccess]),
                .. Frame(3, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);
        WriteSeed(dir, "07_hs_caching_sha2_full_pem",
            [
                0x01, 0x10, // AllowPublicKeyRetrieval=true
                .. Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.CachingSha2PasswordPlugin)),
                .. Frame(2, [0x01, MySqlProtocol.AuthFullAuthentication]),
                .. Frame(4, [0x01, .. pemBytes, 0x00]),
                .. Frame(6, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);
        WriteSeed(dir, "08_hs_auth_switch",
            [
                0x01, 0x00,
                .. Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.CachingSha2PasswordPlugin)),
                .. Frame(2, [0xFE, .. "mysql_native_password\0"u8, .. s_nonce]),
                .. Frame(4, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);
        WriteSeed(dir, "09_hs_clear_tls_ok",
            [
                0x01, (byte)(0x04 | 0x08 | 0x20), // ClearPassword + secure + AllowCleartext
                .. Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.ClearPasswordPlugin)),
                .. Frame(2, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);
        WriteSeed(dir, "10_hs_sha256_preset_key",
            [
                0x01, (byte)(0x03 | 0x80), // Sha256Password + preset valid RSA key
                .. Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.Sha256PasswordPlugin)),
                .. Frame(2, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);
        WriteSeed(dir, "11_hs_access_denied",
            [
                0x01, 0x00,
                .. Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.NativePasswordPlugin)),
                .. Frame(2, BuildError(1045, "28000", "Access denied")),
            ]);

        // Mode 2: MySqlOperationName + ApexSqlText
        WriteSeed(dir, "12_sql_select", [0x02, .. "SELECT 1 FROM `users` WHERE name = 'a\\'b'"u8]);
        WriteSeed(dir, "13_sql_insert_comments", [0x02, .. "/* lead */ # hash\n-- line\nINSERT INTO t VALUES (1, ';')"u8]);
        WriteSeed(dir, "14_sql_multi", [0x02, .. "UPDATE t SET a = 1; DELETE FROM t"u8]);
        WriteSeed(dir, "15_sql_returning", [0x02, .. "DELETE FROM t WHERE id = 1 RETURNING id"u8]);

        // Mode 3: MySqlParameterEncoder
        WriteSeed(dir, "16_params_scalar_mix", [0x03, 0x00, 8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]);
        WriteSeed(dir, "17_params_temporal_and_bcl", [0x03, 0x01, 6, 24, 1, 2, 3, 4, 5, 6, 7, 8, 25, 1, 2, 3, 4, 5, 6, 7, 8, 26, 1, 2, 3, 4, 5, 6, 7, 8, 27, 1, 2, 3, 4, 5, 6, 7, 8, 28, 100, 0, 0, 0, 0, 0, 0, 0, 29, 0, 1, 2, 3, 4, 5, 6, 7]);
        WriteSeed(dir, "18_params_empty", [0x03, 0x00, 0]);
        WriteSeed(dir, "19_params_timespan", [0x03, 0x00, 1, 28, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    private static void GenerateWireSessionSeeds(string dir)
    {
        var hs = Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.NativePasswordPlugin));
        var authOk = Frame(2, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, ""));
        var colId = Frame(2, BuildColumnDef("id", MySqlType.Long));
        var colMsg = Frame(3, BuildColumnDef("msg", MySqlType.VarString));
        var textRow = Frame(4, TextRow("42", "hello"));
        var finalOk = Frame(5, [0xFE, 0, 0, 0x02, 0x00, 0, 0]);
        var legacyEof = Frame(4, [0xFE, 0, 0, 0x02, 0x00]);
        var moreOk = Frame(5, [0xFE, 0, 0, (byte)(MySqlServerStatus.AutoCommit | MySqlServerStatus.MoreResultsExist), 0x00, 0, 0]);

        // Scenario 0: Simple text query + full handshake (cfg0=0x0C chunk=4096, cfg1=0x00 authMode=0)
        WriteSeed(dir, "01_full_text_query",
            [
                0x0C, 0x00,
                .. hs, .. authOk,
                .. Frame(1, [2]), .. colId, .. colMsg, .. textRow, .. finalOk,
                .. Frame(1, BuildOk(1, 99, MySqlServerStatus.AutoCommit, 0, "updated")),
            ]);

        // Scenario 0: Pre-auth text query with multi-result sets (cfg1=0x24 authMode=1, allowMulti=true)
        WriteSeed(dir, "02_preauth_multi_result",
            [
                0x0C, 0x24,
                .. Frame(1, [1]), .. Frame(2, BuildColumnDef("v", MySqlType.Long)), .. Frame(3, TextRow("1")), .. moreOk,
                .. Frame(1, [1]), .. Frame(2, BuildColumnDef("v", MySqlType.VarString)), .. Frame(3, TextRow("two")), .. finalOk,
                .. Frame(1, BuildOk(2, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);

        // Scenario 0: Legacy EOF mode (authMode=2 => DeprecateEof=false)
        WriteSeed(dir, "03_preauth_legacy_eof",
            [
                0x04, 0x08, // chunk=3, authMode=2
                .. Frame(1, [1]), .. Frame(2, BuildColumnDef("v", MySqlType.Long)), .. legacyEof,
                .. Frame(4, TextRow("7")), .. legacyEof,
                .. Frame(1, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);

        // Scenario 1: Prepared statement + binary row (cfg0=0x0D scenario=1 chunk=4096, cfg1=0x04 authMode=1)
        WriteSeed(dir, "04_prepared_binary_query",
            [
                0x0D, 0x04,
                .. Frame(1, BuildPrepareOk(7, columnCount: 1, parameterCount: 1)),
                .. Frame(2, BuildColumnDef("?", MySqlType.Long)),
                .. Frame(3, BuildColumnDef("v", MySqlType.Long)),
                .. Frame(1, [1]),
                .. Frame(2, BuildColumnDef("v", MySqlType.Long)),
                .. Frame(3, [0x00, 0x00, 99, 0, 0, 0]),
                .. finalOk,
            ]);

        // Scenario 1: Full handshake + prepared statement + error 1615
        WriteSeed(dir, "05_full_prepared_err",
            [
                0x09, 0x40, // scenario=1, chunk=17, authMode=0, cachePrepared=true
                .. hs, .. authOk,
                .. Frame(1, BuildPrepareOk(10, columnCount: 1, parameterCount: 1)),
                .. Frame(2, BuildColumnDef("?", MySqlType.Long)),
                .. Frame(3, BuildColumnDef("v", MySqlType.Long)),
                .. Frame(1, BuildError(1615, "HY000", "Needs reprepare")),
            ]);

        // Scenario 2: Streaming reader (native) with multi-result (cfg0=0x0E scenario=2, cfg1=0x04 authMode=1)
        WriteSeed(dir, "06_streaming_reader_native",
            [
                0x0E, 0x04,
                .. Frame(1, [1]), .. Frame(2, BuildColumnDef("a", MySqlType.Long)), .. Frame(3, TextRow("1")), .. Frame(4, TextRow("2")), .. moreOk,
                .. Frame(1, [1]), .. Frame(2, BuildColumnDef("b", MySqlType.VarString)), .. Frame(3, TextRow("three")), .. finalOk,
            ]);

        // Scenario 2: Streaming reader via ADO.NET MySqlDbDataReader (cfg1=0x14 authMode=1, useAdoReader=true)
        WriteSeed(dir, "07_streaming_reader_adonet",
            [
                0x0E, 0x14,
                .. Frame(1, [2]),
                .. Frame(2, BuildColumnDef("id", MySqlType.Long)),
                .. Frame(3, BuildColumnDef("name", MySqlType.VarString)),
                .. Frame(4, TextRow("1", "alice")),
                .. Frame(5, TextRow("2", "bob")),
                .. finalOk,
            ]);

        // Scenario 2: Empty result set in ADO.NET reader
        WriteSeed(dir, "08_streaming_reader_empty",
            [
                0x06, 0x14, // scenario=2, chunk=3, useAdoReader=true
                .. Frame(1, [1]), .. Frame(2, BuildColumnDef("v", MySqlType.Long)), .. finalOk,
            ]);

        // Scenario 3: StreamAsync + Ping + Reset + Prepare + OpenCursorAsync (cfg0=0x0F scenario=3, cfg1=0x04)
        WriteSeed(dir, "09_multi_cmd_cursor",
            [
                0x0F, 0x04,
                // StreamAsync result
                .. Frame(1, [1]), .. Frame(2, BuildColumnDef("x", MySqlType.Long)), .. Frame(3, TextRow("10")), .. finalOk,
                // Ping OK
                .. Frame(1, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
                // Reset OK
                .. Frame(1, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
                // Prepare OK
                .. Frame(1, BuildPrepareOk(3, columnCount: 1, parameterCount: 1)),
                .. Frame(2, BuildColumnDef("?", MySqlType.Long)),
                .. Frame(3, BuildColumnDef("y", MySqlType.Long)),
                // Cursor binary rows
                .. Frame(1, [1]), .. Frame(2, BuildColumnDef("y", MySqlType.Long)),
                .. Frame(3, [0x00, 0x00, 1, 0, 0, 0]),
                .. Frame(4, [0x00, 0x00, 2, 0, 0, 0]),
                .. finalOk,
            ]);

        // Scenario 0: LOCAL INFILE rejection path (0xFB + filename, then OK)
        WriteSeed(dir, "10_local_infile_rejected",
            [
                0x0C, 0x04,
                .. Frame(1, [0xFB, .. "/etc/passwd"u8]),
                .. Frame(3, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
            ]);

        // Scenario 0: Full handshake + session variables (authMode=3 => cfg1=0x0C)
        WriteSeed(dir, "11_full_session_vars",
            [
                0x0C, 0x0C,
                .. hs, .. authOk,
                .. Frame(1, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")), // SET SESSION reply
                .. Frame(1, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")), // SELECT reply
            ]);

        // Scenario 0: Server ERR packet
        WriteSeed(dir, "12_server_error",
            [
                0x00, 0x04, // chunk=1!
                .. Frame(1, BuildError(1064, "42000", "You have an error in your SQL syntax")),
            ]);

        // Scenario 0: All column types text row
        WriteSeed(dir, "13_rich_types_text",
            [
                0x0C, 0x06, // zeroDates=MinValue, authMode=1
                .. Frame(1, [5]),
                .. Frame(2, BuildColumnDef("d", MySqlType.NewDecimal)),
                .. Frame(3, BuildColumnDef("dt", MySqlType.DateTime)),
                .. Frame(4, BuildColumnDef("t", MySqlType.Time)),
                .. Frame(5, BuildColumnDef("j", MySqlType.Json)),
                .. Frame(6, BuildColumnDef("b", MySqlType.Bit)),
                .. Frame(7, TextRowRaw(["12.34"u8.ToArray(), "0000-00-00 00:00:00"u8.ToArray(), "01:02:03"u8.ToArray(), "[1,2]"u8.ToArray(), [0x0F]])),
                .. finalOk,
            ]);

        // Scenario 1: Prepared statement with binary DateTime + Time + Decimal row
        WriteSeed(dir, "14_prepared_binary_temporals",
            [
                0x0D, 0x04,
                .. Frame(1, BuildPrepareOk(8, columnCount: 2, parameterCount: 1)),
                .. Frame(2, BuildColumnDef("?", MySqlType.Long)),
                .. Frame(3, BuildColumnDef("dt", MySqlType.DateTime)),
                .. Frame(4, BuildColumnDef("t", MySqlType.Time)),
                .. Frame(1, [2]),
                .. Frame(2, BuildColumnDef("dt", MySqlType.DateTime)),
                .. Frame(3, BuildColumnDef("t", MySqlType.Time)),
                .. Frame(4, [0x00, 0x00, 11, 0xE8, 0x07, 3, 15, 13, 45, 30, 0x40, 0xE2, 0x01, 0x00, 8, 0, 1, 0, 0, 0, 2, 3, 4]),
                .. finalOk,
            ]);

        // Scenario 0: Full caching_sha2_password RSA PEM auth flow (authMode=3 => AllowPublicKeyRetrieval=true)
        using var rsa = RSA.Create(2048);
        var pemBytes = Encoding.ASCII.GetBytes(rsa.ExportSubjectPublicKeyInfoPem());
        WriteSeed(dir, "15_full_caching_sha2_pem",
            [
                0x0C, 0x0C,
                .. Frame(0, BuildHandshake("8.4.2", StandardCaps, MySqlProtocol.CachingSha2PasswordPlugin)),
                .. Frame(2, [0x01, MySqlProtocol.AuthFullAuthentication]),
                .. Frame(4, [0x01, .. pemBytes, 0x00]),
                .. Frame(6, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")),
                .. Frame(1, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")), // SET SESSION reply
                .. Frame(1, BuildOk(0, 0, MySqlServerStatus.AutoCommit, 0, "")), // SELECT reply
            ]);
    }

    private static void GenerateStatefulPoolSeeds(string dir)
    {
        // Format: [cfg0, cfg1, (opByte, respByte, argByte)*]
        // 01: Basic text query & execute pool reuse (maxSize=1, DeprecateEof, sentinel every step)
        WriteSeed(dir, "01_basic_text_reuse",
            [0x04, 0x00, 0x00, 0x20, 0x01, 0x02, 0x04, 0x41, 0x00, 0x30, 0x02, 0x02, 0x04, 0x03]);

        // 02: Classic EOF (DeprecateEof=false) with 1-byte fragmented reads
        WriteSeed(dir, "02_classic_eof_chunk1",
            [0x01, 0x10, 0x00, 0x30, 0x02, 0x04, 0x50, 0x01, 0x06, 0x40, 0x11, 0x0A, 0x04, 0x00]);

        // 03: Early-dispose streaming readers & StreamAsync draining unread rows
        WriteSeed(dir, "03_early_dispose_readers",
            [0x06, 0x10, 0x04, 0x60, 0x00, 0x04, 0x60, 0x01, 0x05, 0x32, 0x51, 0x06, 0x50, 0x11]);

        // 04: ExecuteResultReaderAsync with ADO.NET MySqlDbDataReader + multi-result sets
        WriteSeed(dir, "04_ado_result_reader_multi",
            [0x84, 0x18, 0x05, 0x32, 0x51, 0x05, 0x33, 0xC1, 0x05, 0x01, 0x90, 0x05, 0x27, 0x82]);

        // 05: Prepared statement LRU cache (capacity 2) rotation + eviction COM_STMT_CLOSE
        WriteSeed(dir, "05_prepared_cache_lru_evict",
            [0x0C, 0x00, 0x01, 0x20, 0x00, 0x01, 0x20, 0x01, 0x01, 0x20, 0x02, 0x01, 0x20, 0x00, 0x03, 0x04, 0x01]);

        // 06: Cached prepared statement re-prepare recovery on ERR 1243 and 1615
        WriteSeed(dir, "06_prepared_reprepare_1243_1615",
            [0x0C, 0x00, 0x01, 0x20, 0x00, 0x01, 0x08, 0x00, 0x01, 0x08, 0x01, 0x03, 0x08, 0x00, 0x01, 0x20, 0x00]);

        // 07: Explicit PrepareAsync reuse, CollectAsync, pipelined ExecuteBatchAsync, lease-first dispose
        WriteSeed(dir, "07_prepared_stmt_batch_pipelined",
            [0x1C, 0x10, 0x07, 0x20, 0x00, 0x07, 0x04, 0x41, 0x07, 0x30, 0x02, 0x07, 0x04, 0x03, 0x07, 0x06, 0x47]);

        // 08: OpenCursorAsync partial fetches (0, 1, all pages) & early dispose + lease-first dispose
        WriteSeed(dir, "08_cursors_partial_dispose",
            [0x07, 0x10, 0x08, 0x60, 0x00, 0x08, 0x60, 0x05, 0x08, 0x60, 0x45, 0x08, 0x40, 0x0F]);

        // 09: Transactions: commit, rollback, uncommitted auto-rollback, dispose-lease-before-tx
        WriteSeed(dir, "09_tx_commit_rollback_autorollback",
            [0x04, 0x00, 0x09, 0x10, 0x00, 0x09, 0x10, 0x01, 0x09, 0x10, 0x02, 0x09, 0x10, 0x42]);

        // 10: Raw SQL START TRANSACTION eviction, OkNoAutoCommit eviction, commit error, nested reader in tx
        WriteSeed(dir, "10_tx_raw_leak_and_no_autocommit",
            [0x04, 0x10, 0x09, 0x04, 0x23, 0x02, 0x05, 0x00, 0x09, 0x10, 0x10, 0x0E, 0x40, 0x03]);

        // 11: PingAsync + ResetAsync with SessionVariables re-applied & prepared cache cleared
        WriteSeed(dir, "11_ping_reset_session_vars",
            [0x4C, 0x00, 0x01, 0x20, 0x00, 0x0A, 0x04, 0x00, 0x0B, 0x04, 0x00, 0x01, 0x20, 0x00]);

        // 12: Mid-read cancellation with QueryCancellation=Disabled (drains cleanly & reuses)
        WriteSeed(dir, "12_mid_read_cancel_disabled",
            [0x05, 0x10, 0x00, 0x3D, 0x01, 0x04, 0x3D, 0x02, 0x06, 0x3D, 0x11, 0x85, 0x32, 0x51]);

        // 13: Mid-read cancellation with QueryCancellation=CloseConnection (evicts & recovers)
        WriteSeed(dir, "13_mid_read_cancel_close_conn",
            [0x26, 0x10, 0x00, 0x3D, 0x05, 0x04, 0x3D, 0x02, 0x88, 0x50, 0x05, 0x00, 0x20, 0x01]);

        // 14: Pre-canceled operations across all APIs (zero protocol desync)
        WriteSeed(dir, "14_pre_canceled_ops",
            [0x04, 0x10, 0x00, 0x0E, 0x00, 0x02, 0x0E, 0x00, 0x04, 0x0E, 0x01, 0x07, 0x0E, 0x00, 0x09, 0x0E, 0x00, 0x0A, 0x0E, 0x00]);

        // 15: Fatal errors, header/row truncation, and corrupt packet recovery
        WriteSeed(dir, "15_fatal_and_truncation_recovery",
            [0x04, 0x10, 0x00, 0x09, 0x00, 0x00, 0x0A, 0x00, 0x04, 0x0B, 0x02, 0x01, 0x0C, 0x02, 0x00, 0x20, 0x01]);

        // 16: Non-fatal SQL errors and mid-result-set errors (connection remains healthy & reusable)
        WriteSeed(dir, "16_nonfatal_and_mid_result_errors",
            [0x06, 0x00, 0x00, 0x06, 0x00, 0x00, 0x07, 0x01, 0x04, 0x07, 0x02, 0x06, 0x07, 0x11, 0x00, 0x20, 0x01]);

        // 17: Pool slot contention, waiter cancel, healthy waiter handoff, broken-slot waiter handoff, wait queue limit
        WriteSeed(dir, "17_pool_contention_waiters",
            [0x04, 0x14, 0x0C, 0x00, 0x00, 0x0C, 0x00, 0x01, 0x0C, 0x00, 0x02, 0x0C, 0x00, 0x05]);

        // 18: Pipelined bursts on a single lease (healthy, non-fatal error, fatal error, truncation)
        WriteSeed(dir, "18_pipelined_burst_mixed",
            [0x14, 0x10, 0x0D, 0x10, 0x02, 0x0D, 0x06, 0x06, 0x0D, 0x09, 0x06, 0x0D, 0x0B, 0x02]);

        // 19: Rich typed rows (text + binary + stream) and pool CleanAsync
        WriteSeed(dir, "19_rich_typed_rows_and_clean",
            [0x0E, 0x11, 0x00, 0x2F, 0x03, 0x01, 0x2F, 0x04, 0x06, 0x2F, 0x22, 0x0F, 0x00, 0x00]);

        // 20: 12-step chaos mix across every opcode with all features enabled
        WriteSeed(dir, "20_chaos_all_ops_12steps",
            [
                0xFF, 0x5D,
                0x00, 0x22, 0x01,
                0x01, 0x20, 0x00,
                0x04, 0x50, 0x01,
                0x05, 0x33, 0xD1,
                0x06, 0x40, 0x19,
                0x07, 0x04, 0x43,
                0x08, 0x60, 0x45,
                0x09, 0x10, 0x42,
                0x0B, 0x04, 0x00,
                0x0C, 0x00, 0x05,
                0x0D, 0x06, 0x07,
                0x0E, 0x30, 0x01,
            ]);
    }

    private static void GenerateDifferentialSeeds(string dir)
    {
        // Mode 0: Raw UTF-8 connection string differential (prefix 0x00)
        WriteSeed(dir, "01_cs_raw_basic", [0x00, .. "Server=localhost;Port=3306;User ID=root;Password=secret;Database=test"u8]);
        WriteSeed(dir, "02_cs_raw_quoted", [0x00, .. "Server='db.example';Port=3316;Uid='app''user';Pwd=\"p\"\"w;d=1\";Initial Catalog=appdb"u8]);
        WriteSeed(dir, "03_cs_raw_ssl_timeout", [0x00, .. "Host=127.0.0.1;SslMode=VerifyFull;ConnectionTimeout=25;UseAffectedRows=true;AllowPublicKeyRetrieval=true"u8]);
        WriteSeed(dir, "04_cs_raw_whitespace_semis", [0x00, .. "  Server = 10.0.0.1 ;; Port = 3307 ; ; Database = \" my db \" ; Pwd = ' a;b=c ' ; "u8]);
        WriteSeed(dir, "05_cs_raw_uri", [0x00, .. "mysql://app%20user:s%40cret@db.example:3316/app%20db?sslmode=verifyca"u8]);
        WriteSeed(dir, "06_cs_raw_invalid", [0x00, .. "Server='unterminated;Port=99999"u8]);

        // Mode 1: Structured KV connection string differential (prefix 0x01)
        WriteSeed(dir, "07_cs_struct_unquoted", [0x01, 0xFF, 0x00, 0, 5, 1, 2, 3, 4, 5, 0xEA, 0x0C, 1, 4, 6, 7, 8, 9, 2, 4, 10, 11, 12, 13, 0, 6, 14, 15, 16, 17, 18, 19, 2, 30, 0, 0x01]);
        WriteSeed(dir, "08_cs_struct_single_quoted", [0x01, 0xFF, 0x55, 1, 8, 35, 36, 37, 38, 39, 40, 41, 42, 0x01, 0x00, 0, 6, 36, 37, 38, 39, 40, 41, 3, 5, 37, 38, 39, 40, 41, 1, 10, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 4, 10, 0, 0x10]);
        WriteSeed(dir, "09_cs_struct_double_quoted", [0x01, 0xFF, 0xAA, 2, 7, 38, 39, 40, 41, 42, 43, 44, 0xFF, 0xFF, 1, 7, 38, 39, 40, 41, 42, 43, 44, 1, 6, 38, 39, 40, 41, 42, 43, 0, 8, 38, 39, 40, 41, 42, 43, 44, 45, 3, 60, 0, 0x21]);
        WriteSeed(dir, "10_cs_struct_spaces_semis", [0x01, 0xFF, 0xE9, 3, 6, 40, 41, 42, 43, 44, 45, 0xEA, 0x0C, 0, 4, 41, 42, 43, 44, 0, 4, 41, 42, 43, 44, 1, 6, 37, 38, 39, 40, 41, 42, 1, 15, 0, 0x33]);
        WriteSeed(dir, "11_cs_struct_minimal", [0x01, 0x11, 0x01, 0, 4, 1, 2, 3, 4, 1, 5, 36, 37, 38, 39, 40]);

        // Mode 2: MySqlDecimal differential (prefix 0x02)
        WriteSeed(dir, "12_dec_simple_neg", [0x02, .. "-12345.6789"u8]);
        WriteSeed(dir, "13_dec_decimal_max", [0x02, .. "79228162514264337593543950335"u8]);
        WriteSeed(dir, "14_dec_decimal_min", [0x02, .. "-79228162514264337593543950335"u8]);
        WriteSeed(dir, "15_dec_u128_max", [0x02, .. "340282366920938463463374607431768211455"u8]);
        WriteSeed(dir, "16_dec_u128_over", [0x02, .. "-340282366920938463463374607431768211456.000001"u8]);
        WriteSeed(dir, "17_dec_high_scale", [0x02, .. "0.000000000000000000000000000000000000000000000000000000000000000000000000000000000001"u8]);
        WriteSeed(dir, "18_dec_neg_zero", [0x02, .. "-0.00"u8]);
        WriteSeed(dir, "19_dec_leading_dot", [0x02, .. "+.500"u8]);

        // Mode 3: Parameter encode -> binary wire decode round-trip differential (prefix 0x03)
        // 20: 10 columns covering Null + all signed/unsigned integer types + bool
        WriteSeed(dir, "20_rt_all_ints_nulls",
            [
                0x03, 9, // count = 10
                0, // Null
                1, 0x80, // sbyte -128
                2, 0xFF, // byte 255
                3, 0x00, 0x80, // short.MinValue
                4, 0xFF, 0xFF, // ushort.MaxValue
                5, 0x00, 0x00, 0x00, 0x80, // int.MinValue
                6, 0xFF, 0xFF, 0xFF, 0xFF, // uint.MaxValue
                7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, // long.MinValue
                8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // ulong.MaxValue
                13, 1, // bool true
            ]);

        // 21: Floats (including -0.0, Inf, NaN), Doubles, Decimals, MySqlDecimals
        WriteSeed(dir, "21_rt_floats_decimals",
            [
                0x03, 7, // count = 8
                9, 0x00, 0x00, 0x00, 0x80, // -0.0f
                9, 0x00, 0x00, 0xC0, 0x7F, // NaN float
                10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0xFF, // -Infinity double
                10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // smallest positive subnormal double
                11, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x80, // -decimal.MaxValue
                11, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 28, // 1e-28m
                12, 0x09, // MySqlDecimal UInt128 boundary
                12, 0x11, // MySqlDecimal high scale (>80)
            ]);

        // 22: Temporals (DateOnly, TimeOnly, DateTime 4/7/11-byte, TimeSpan 0/8/12-byte)
        WriteSeed(dir, "22_rt_temporals",
            [
                0x03, 7, // count = 8
                15, 0xE8, 0x07, 1, 28, // DateOnly
                16, 0, 0, 0, 0, 0, 0, 0, 0, // TimeOnly 00:00:00
                17, 0, 0xE8, 0x07, 2, 14, // DateTime midnight (4-byte)
                17, 1, 0xE8, 0x07, 2, 14, 13, 45, 30, // DateTime hms (7-byte)
                17, 2, 0xE8, 0x07, 2, 14, 13, 45, 30, 0x40, 0xE2, 0x01, 0x00, // DateTime micros (11-byte)
                18, 0, // TimeSpan.Zero (0-byte)
                18, 1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, // Negative large TimeSpan (8-byte)
                18, 2, 0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56, 0x78, 0x80, // Negative TimeSpan with micros (12-byte)
            ]);

        // 23: Strings (UTF-8, >250B), Bytes (empty, >250B), Guid, IPAddress, PhysicalAddress
        WriteSeed(dir, "23_rt_strings_blobs_net",
            [
                0x03, 7, // count = 8
                19, 0, // empty string
                19, 3, // 260-char multi-byte UTF-8 string (>250 bytes lenenc!)
                20, 0, // empty byte[]
                20, 3, // 260-byte blob (>250 bytes lenenc!)
                14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, // Guid
                21, 192, 0, 2, 1, // IPAddress
                22, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, // PhysicalAddress
                0, // Null
            ]);

        // 24: 16-column row crossing 2-byte null bitmap boundary with alternating NULLs and all types
        WriteSeed(dir, "24_rt_16col_bitmap_boundary",
            [
                0x03, 15, // count = 16!
                0, 1, 42, 0, 5, 1, 2, 3, 4, 0, 9, 0, 0, 0x80, 0x3F,
                0, 13, 1, 0, 15, 0xE8, 0x07, 5, 10, 0, 18, 0, 0, 19, 4, 65, 66, 67, 68,
                0, 20, 4, 1, 2, 3, 4, 14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            ]);
    }

    private static void GenerateAdoNetSeeds(string dir)
    {
        // Format: [cfg0, cfg1, (opByte, respByte, argByte, extraByte)*]
        // 01: ExecuteReaderAsync across Default, SingleRow, SingleResult, SequentialAccess, CloseConnection
        WriteSeed(dir, "01_reader_behaviors_all_types",
            [0x04, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x20, 0x01, 0x01, 0x00, 0x23, 0x02, 0x02, 0x00, 0x20, 0x04, 0x03]);

        // 02: ExecuteReaderAsync with autoOpenForCommands=true and parameterized binary rows
        WriteSeed(dir, "02_reader_autoopen_binary",
            [0x2C, 0x04, 0x00, 0x20, 0x10, 0x00, 0x00, 0x25, 0x14, 0x01, 0x00, 0x23, 0x51, 0x02]);

        // 03: ExecuteReaderAsync early close + mid-read Cancel() + classic EOF (DeprecateEof=false) + 1-byte chunks
        WriteSeed(dir, "03_reader_cancel_early_close_eof",
            [0x81, 0x08, 0x00, 0x31, 0x60, 0x01, 0x00, 0x33, 0x20, 0x00, 0x00, 0x20, 0x09, 0x00]);

        // 04: ExecuteScalarAsync across rows, empty, multi-result mixed OK+rows, non-fatal error
        WriteSeed(dir, "04_scalar_variants",
            [0x04, 0x04, 0x01, 0x20, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x01, 0x25, 0x00, 0x01, 0x01, 0x09, 0x01, 0x00]);

        // 05: ExecuteNonQueryAsync across CanExecuteNonQuery routing (DML, DDL, RETURNING, multi-stmt, SELECT)
        WriteSeed(dir, "05_nonquery_routing",
            [0x44, 0x00, 0x02, 0x06, 0x00, 0x01, 0x02, 0x06, 0x01, 0x01, 0x02, 0x21, 0x02, 0x01, 0x02, 0x23, 0x03, 0x01, 0x02, 0x06, 0x04, 0x01]);

        // 06: ExecuteNonQueryAsync with OK.AffectedRows > int.MaxValue (fast native path & reader path!)
        WriteSeed(dir, "06_nonquery_large_affected",
            [0x04, 0x00, 0x02, 0x07, 0x00, 0x00, 0x02, 0x07, 0x02, 0x00, 0x02, 0x07, 0x03, 0x01]);

        // 07: Command PrepareAsync + reuse + CommandText invalidation + Connection swap + CloseAsync with open reader
        WriteSeed(dir, "07_prepare_lifecycle_invalidation",
            [0x04, 0x44, 0x03, 0x20, 0x10, 0x00, 0x03, 0x20, 0x11, 0x04, 0x03, 0x20, 0x02, 0x08, 0x03, 0x20, 0x00, 0x18]);

        // 08: Command PrepareAsync with autoOpenForCommands=true + prepare fault
        WriteSeed(dir, "08_prepare_autoopen_and_fault",
            [0x24, 0x08, 0x03, 0x20, 0x10, 0x00, 0x03, 0x09, 0x08, 0x00, 0x03, 0x0B, 0x08, 0x00]);

        // 09: MySqlDbBatch ExecuteReaderAsync multi-command NextResultAsync, SingleResult, CloseConnection, early close
        WriteSeed(dir, "09_batch_reader_multi_cmd",
            [0x04, 0x04, 0x04, 0x20, 0x02, 0x00, 0x04, 0x23, 0x23, 0x01, 0x04, 0x20, 0x42, 0x02, 0x04, 0x09, 0x06, 0x00]);

        // 10: MySqlDbBatch PrepareAsync + PreparedBatchState mutation invalidation (text, params, collection, conn)
        WriteSeed(dir, "10_batch_prepare_invalidation",
            [0x04, 0x04, 0x05, 0x20, 0x00, 0x00, 0x05, 0x20, 0x00, 0x01, 0x05, 0x20, 0x00, 0x02, 0x05, 0x20, 0x00, 0x03]);

        // 11: MySqlDbBatch ExecuteNonQueryAsync (including cumulative overflow) & ExecuteScalarAsync & empty batch
        WriteSeed(dir, "11_batch_nonquery_scalar",
            [0x04, 0x04, 0x06, 0x06, 0x01, 0x01, 0x06, 0x06, 0x01, 0x00, 0x06, 0x20, 0x11, 0x01, 0x06, 0x06, 0x0F, 0x00]);

        // 12: MySqlDbTransaction across all isolation levels (Unspecified, ReadUncommitted, ReadCommitted, RepeatableRead, Serializable, Chaos, Snapshot)
        WriteSeed(dir, "12_transactions_isolation_levels",
            [0x04, 0x44, 0x07, 0x06, 0x00, 0x00, 0x07, 0x06, 0x01, 0x01, 0x07, 0x06, 0x02, 0x02, 0x07, 0x06, 0x03, 0x10, 0x07, 0x06, 0x04, 0x04, 0x07, 0x06, 0x05, 0x00]);

        // 13: MySqlDbParameter & ApexDbTypeConverter matrix across diverse DbTypes and CLR types
        WriteSeed(dir, "13_parameters_type_converter",
            [0x04, 0x00, 0x08, 0x00, 0x01, 0x12, 0x08, 0x00, 0x0B, 0x07, 0x08, 0x00, 0x10, 0x10, 0x08, 0x00, 0x1A, 0x19, 0x08, 0x00, 0x1B, 0x1D]);

        // 14: GetBytes & GetChars intensive boundary, null-buffer, cached read, and NULL-column prober
        WriteSeed(dir, "14_getbytes_getchars_probe",
            [0x04, 0x00, 0x09, 0x20, 0x00, 0x00, 0x09, 0x20, 0x01, 0x01, 0x09, 0x20, 0x06, 0x02, 0x09, 0x20, 0x07, 0x03]);

        // 15: Connection lifecycle, Cancel(), pre-canceled, mid-read cancel, fatal errors, and provider factory schema
        WriteSeed(dir, "15_lifecycle_cancel_faults_schema",
            [0x86, 0x4C, 0x0A, 0x21, 0x07, 0x01, 0x0B, 0x20, 0x00, 0x00, 0x0B, 0x02, 0x01, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00]);
    }

    private static void GenerateSubmachinesSeeds(string dir)
    {
        // Mode 0: MySqlCursor & LeaseCursor (prefix 0x00, cfg0, cfg1, (fetchByte, respByte, argByte, extraByte)*)
        WriteSeed(dir, "01_cursor_multiresult_binary",
            [0x00, 0x04, 0x00, 0x02, 0x20, 0x51, 0x40, 0x03, 0x31, 0x62, 0x20]);
        WriteSeed(dir, "02_cursor_multiresult_text",
            [0x00, 0x04, 0x00, 0x43, 0x20, 0x50, 0x40, 0x44, 0x25, 0x41, 0x00]);
        WriteSeed(dir, "03_cursor_fetchsize_edges",
            [0x00, 0x04, 0x00, 0x00, 0x20, 0x30, 0x20, 0x01, 0x20, 0x30, 0x00, 0x06, 0x20, 0x30, 0x40]);
        WriteSeed(dir, "04_cursor_empty_and_early_dispose",
            [0x00, 0x06, 0x00, 0x02, 0x04, 0x00, 0x40, 0x82, 0x20, 0x11, 0x00, 0x83, 0x32, 0x00, 0x00]);
        WriteSeed(dir, "05_cursor_faults_and_cancel",
            [0x00, 0x15, 0x00, 0x02, 0x2A, 0x31, 0x01, 0x03, 0x2D, 0x31, 0x11, 0x02, 0x2B, 0x21, 0x02]);

        // Mode 1: LOCAL INFILE (prefix 0x01, cfg0, cfg1, cfg2, fuzzTail*)
        // Disabled mode (allow=0) against canary file across Query, Execute, Reader, ResultReader, Stream, Param, Collect
        WriteSeed(dir, "06_infile_disabled_query_canary", [0x01, 0x02, 0x00, 0x00]);
        WriteSeed(dir, "07_infile_disabled_execute_nested_fb", [0x01, 0x12, 0x30, 0x00]);
        WriteSeed(dir, "08_infile_disabled_reader_more_rows", [0x01, 0x22, 0x10, 0x00]);
        WriteSeed(dir, "09_infile_disabled_resultreader_ado", [0x01, 0x32, 0xB0, 0x00]);
        WriteSeed(dir, "10_infile_disabled_stream_err", [0x01, 0x42, 0x50, 0x00]);
        WriteSeed(dir, "11_infile_disabled_param_nul_path", [0x01, 0x52, 0x07, 0x00]);
        WriteSeed(dir, "12_infile_disabled_invalid_utf8", [0x01, 0x02, 0x08, 0x00, 0xFF, 0xFE, 0x80]);

        // Enabled mode (allow=1) with canary file, nonexistent file, directory, empty, NUL, nested 0xFB, across APIs
        WriteSeed(dir, "13_infile_enabled_canary_ok", [0x01, 0x03, 0x00, 0x00]);
        WriteSeed(dir, "14_infile_enabled_missing_query", [0x01, 0x03, 0x02, 0x00]);
        WriteSeed(dir, "15_infile_enabled_missing_reader_nested_fb", [0x01, 0x23, 0x32, 0x00]);
        WriteSeed(dir, "16_infile_enabled_dir_resultreader", [0x01, 0x33, 0x14, 0x00]);
        WriteSeed(dir, "17_infile_enabled_empty_path_stream", [0x01, 0x43, 0x05, 0x00]);
        WriteSeed(dir, "18_infile_enabled_nul_path_execute", [0x01, 0x13, 0x06, 0x00]);
        WriteSeed(dir, "19_infile_enabled_missing_tx", [0x01, 0x73, 0x02, 0x00]);
        WriteSeed(dir, "20_infile_enabled_malformed_followup", [0x01, 0x03, 0x70, 0x01, 0xFE, 0x00, 0x01]);

        // Mode 2: CanExecuteNonQuery / ApexSqlText SQL Lexer (prefix 0x02, subMode, body...)
        WriteSeed(dir, "21_lexer_raw_basic", [0x02, 0x00, .. "UPDATE t SET a = 'x\\'y'; DELETE FROM t"u8]);
        WriteSeed(dir, "22_lexer_raw_comments", [0x02, 0x00, .. "# hash\n-- dash\n/* block */ INSERT INTO `t;1` VALUES (1)"u8]);
        WriteSeed(dir, "23_lexer_raw_returning", [0x02, 0x00, .. "DELETE FROM t WHERE id = 1 RETURNING *"u8]);
        WriteSeed(dir, "24_lexer_struct_single", [0x02, 0x01, 0x02, 0x01, 0x02, 0x04]);
        WriteSeed(dir, "25_lexer_struct_multi_escaped", [0x02, 0x01, 0x05, 0x01, 0x04, 0x02]);
        WriteSeed(dir, "26_lexer_struct_multi_unary_minus", [0x02, 0x01, 0x00, 0x01, 0x0B, 0x02]);
        WriteSeed(dir, "27_lexer_struct_returning", [0x02, 0x01, 0x03, 0x02, 0x00, 0x01]);
        WriteSeed(dir, "28_infile_disabled_pipelined_desync", [0x01, 0x82, 0x00, 0x80]);
        WriteSeed(dir, "29_lexer_struct_exec_comment", [0x02, 0x01, 0x00, 0x01, 0x00, 0x22]);
    }

    private static void GeneratePoolChaosSeeds(string dir)
    {
        // Format: [cfg0, cfg1, cfg2, (opByte, respByte, argByte)*]
        // 01: High contention maxSize=1, 4 workers, unlimited queue, yieldOnAsyncIo=true, KillQuery
        WriteSeed(dir, "01_high_contention_max1_killquery",
            [0x68, 0x40, 0x23, 0x00, 0x20, 0x01, 0x03, 0x20, 0x02, 0x06, 0x20, 0x40, 0x07, 0x2E, 0x45, 0x08, 0x05, 0x42]);

        // 02: Small wait queue (maxWaitQueue=1) + short AcquisitionTimeout + expirations + cleaner + FuzzTimeProvider
        WriteSeed(dir, "02_wait_queue_timers_cleaner",
            [0x71, 0xBA, 0x21, 0x00, 0x20, 0x00, 0x01, 0x20, 0x01, 0x04, 0x23, 0x02, 0x0B, 0x00, 0x08, 0x20, 0x20, 0x02]);

        // 03: Early lease dispose with active child readers, cursors, prepared statements, transactions
        WriteSeed(dir, "03_early_lease_dispose_children",
            [0x50, 0xC0, 0x23, 0x06, 0x20, 0x40, 0x07, 0x2E, 0x45, 0x08, 0x05, 0x42, 0x09, 0x20, 0x01]);

        // 04: Mid-wait and mid-IO concurrent cancellation storm (QueryCancellation=Disabled & KillQuery)
        WriteSeed(dir, "04_cancel_storm_disabled",
            [0x6C, 0x48, 0x21, 0x20, 0x20, 0x01, 0x23, 0x30, 0x02, 0x35, 0x30, 0x02, 0x11, 0x20, 0x00, 0x28, 0x05, 0x02]);
        WriteSeed(dir, "05_cancel_storm_killquery",
            [0x6C, 0x48, 0x23, 0x20, 0x20, 0x01, 0x23, 0x30, 0x02, 0x37, 0x3E, 0x45, 0x2A, 0x20, 0x03]);

        // 06: Fatal errors, truncated headers, corrupt packets under multi-task contention
        WriteSeed(dir, "06_fatal_wire_faults_storm",
            [0x69, 0x43, 0x25, 0x00, 0x0A, 0x00, 0x03, 0x0B, 0x01, 0x06, 0x0C, 0x40, 0x0A, 0x0A, 0x06, 0x01, 0x0D, 0x02]);

        // 07: Pipelined bursts + LRU prepared cache eviction + classic EOF (DeprecateEof=false)
        WriteSeed(dir, "07_pipelined_lru_classic_eof",
            [0x72, 0xC0, 0x28, 0x0A, 0x20, 0x03, 0x01, 0x09, 0x00, 0x01, 0x20, 0x01, 0x01, 0x20, 0x02, 0x0A, 0x07, 0x06]);

        // 08: Concurrent pool.DisposeAsync() during active storm (cfg2 bits 6 & 7 set = 0xC0)
        WriteSeed(dir, "08_concurrent_dispose_storm",
            [0x70, 0xBA, 0xE3, 0x00, 0x20, 0x01, 0x03, 0x30, 0x02, 0x07, 0x2E, 0x45, 0x08, 0x05, 0x42, 0x0A, 0x20, 0x03]);

        // 09: Zero-wait-queue rejection (MaximumWaitQueueSize=0) + maxPoolSize=1 + 6 workers
        WriteSeed(dir, "09_zero_wait_queue_6workers",
            [0x90, 0x89, 0x23, 0x00, 0x20, 0x01, 0x02, 0x05, 0x01, 0x05, 0x20, 0x02, 0x09, 0x20, 0x01]);

        // 10: MaxSize=3, all 12 ops mixed with cleaners, timers, cancellations, and faults
        WriteSeed(dir, "10_full_chaos_mix",
            [0xFA, 0xFC, 0x37, 0x00, 0x20, 0x01, 0x21, 0x09, 0x02, 0x33, 0x28, 0x03, 0x04, 0x24, 0x05, 0x25, 0x2C, 0x02, 0x06, 0x20, 0x41, 0x07, 0x2E, 0x45, 0x08, 0x05, 0x42, 0x09, 0x20, 0x01, 0x0A, 0x07, 0x06, 0x0B, 0x00, 0x05]);
    }

    private static void GenerateHandshakeSecuritySeeds(string dir)
    {
        // Mode 0 (prefix 0x00): Scripted/repeating adversarial auth streams
        // 01: Endless AuthSwitchRequest (0xFE) loop hitting MaxAuthenticationRounds=8 cap
        WriteSeed(dir, "01_m0_endless_auth_switch_loop", [0x00, 0x00, 0xC0, 0x81, 0x0C, 0x00]);
        // 02: Endless AuthFastSuccess (0x01 0x03) loop on caching_sha2_password
        WriteSeed(dir, "02_m0_endless_fast_success_loop", [0x00, 0x00, 0xC1, 0x81, 0x0D, 0x00]);
        // 03: Endless AuthFullAuthentication (0x01 0x04) over TLS on caching_sha2_password
        WriteSeed(dir, "03_m0_endless_full_auth_tls_loop", [0x00, 0x08, 0xC1, 0x81, 0x0E, 0x00]);
        // 04: Endless 0x01 0x04 + valid RSA PEM loop without TLS (AllowPublicKeyRetrieval=true)
        WriteSeed(dir, "04_m0_endless_rsa_pem_loop", [0x00, 0x20, 0xC1, 0x81, 0x0F, 0x00]);
        // 05: Multi-step AuthSwitch + FastSuccess + OK (succeeds cleanly)
        WriteSeed(dir, "05_m0_switch_to_sha2_fast_ok", [0x00, 0x00, 0xC0, 0x03, 0x01, 0x00, 0x05, 0x00, 0x09, 0x00]);
        // 06: BearerToken + ClearPassword over TLS + switch attempt to native (must reject!)
        WriteSeed(dir, "06_m0_bearer_token_downgrade_reject", [0x00, 0x9C, 0xC3, 0x02, 0x00, 0x00, 0x09, 0x00]);
        // 07: Unencrypted ClearPassword switch attempt (must reject with AuthenticationException & zero canary leak!)
        WriteSeed(dir, "07_m0_plain_clear_switch_reject", [0x00, 0x10, 0xC0, 0x02, 0x03, 0x00, 0x09, 0x00]);
        // 08: sha256_password without TLS + preset RSA key + AuthSwitch + unsolicited 0x01 0x04
        WriteSeed(dir, "08_m0_sha256_preset_rsa_unsolicited", [0x00, 0x43, 0x42, 0x02, 0x06, 0x00, 0x09, 0x00]);

        // Mode 1 (prefix 0x01): Dedicated unsolicited 0x01 0x04 & pinned AuthSwitchRequest matrix
        // 09: Unsolicited 0x01 0x04 over TLS (!AllowCleartextPassword) on mysql_native_password
        WriteSeed(dir, "09_m1_unsolicited_0104_native_tls", [0x01, 0x08, 0x00, 0x00]);
        // 10: Unsolicited 0x01 0x04 over TLS (!AllowCleartextPassword) on sha256_password
        WriteSeed(dir, "10_m1_unsolicited_0104_sha256_tls", [0x01, 0x09, 0x01, 0x00]);
        // 11: caching_sha2_password over TLS with 0x01 0x03 -> 0x01 0x04 -> OK
        WriteSeed(dir, "11_m1_caching_sha2_tls_full_ok", [0x01, 0x0A, 0x16, 0x00]);
        // 12: Pinned CachingSha2Password + AuthSwitchRequest to mysql_native_password (MUST reject!)
        WriteSeed(dir, "12_m1_pinned_sha2_downgrade_native", [0x01, 0x03, 0x01, 0x00]);
        // 13: Pinned Sha256Password + legacy 1-byte [0xFE] switch (defaults to native -> MUST reject!)
        WriteSeed(dir, "13_m1_pinned_sha256_legacy_fe_switch", [0x01, 0x23, 0x82, 0x00]);
        // 14: Pinned NativePassword over TLS + AllowCleartext=true + switch to mysql_clear_password (MUST reject!)
        WriteSeed(dir, "14_m1_pinned_native_clear_switch", [0x01, 0x1B, 0x30, 0x00]);
        // 15: Pinned CachingSha2Password + AuthSwitchRequest to SAME plugin + OK (MUST succeed!)
        WriteSeed(dir, "15_m1_pinned_same_plugin_ok", [0x01, 0x03, 0x11, 0x00]);
        // 16: AuthSwitchRequest to mysql_native_password followed by unsolicited 0x01 0x04 over TLS
        WriteSeed(dir, "16_m1_switch_native_then_0104_tls", [0x01, 0x0C, 0x00, 0x00]);
        // 17: Unsolicited 0x01 <valid RSA PEM> when not awaiting public key
        WriteSeed(dir, "17_m1_unsolicited_pem_reply", [0x01, 0x25, 0x08, 0x00]);
        // 18: Endless pinned AuthSwitchRequest loop to same plugin
        WriteSeed(dir, "18_m1_endless_pinned_switch_loop", [0x01, 0x86, 0x02, 0x00]);

        // Mode 2 (prefix 0x02): SessionVariables SQLi/validation & HandleCompletionPacket strict headers
        // 19: Valid multi-entry SessionVariables + valid OK completion
        WriteSeed(dir, "19_m2_session_vars_valid_ok", [0x02, 0x01, 0x01, 0x00, 0x00, 0x04]);
        // 20: SessionVariables SQLi attacks (; SELECT 1, , GLOBAL ..., --, /*, \0, \r\n, \')
        WriteSeed(dir, "20_m2_session_vars_sqli_attacks", [0x02, 0x01, 0x03, 0x00, 0x10, 0x00, 0x14, 0x02, 0x18, 0x05, 0x1C, 0x0D]);
        // 21: SessionVariables invalid names + raw fuzzed strings
        WriteSeed(dir, "21_m2_session_vars_bad_names", [0x02, 0x01, 0x02, 0x01, 0x01, 0x11, 0x01, 0x22, 0x05, (byte)'a', (byte)';', (byte)'b', (byte)'=', (byte)'1', 0x08, (byte)'1', (byte)';', (byte)' ', (byte)'S', (byte)'E', (byte)'L', (byte)'E', (byte)'C']);
        // 22: HandleCompletionPacket forbidden headers: 0x01, 0x05, 0xFB, empty, 9-byte 0xFE, truncated OK/ERR
        WriteSeed(dir, "22_m2_completion_bad_header_01", [0x02, 0x01, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00]);
        WriteSeed(dir, "23_m2_completion_bad_header_05", [0x02, 0x02, 0x00, 0x07, 0x00, 0x05, 0x00, 0x00, 0x02, 0x00]);
        WriteSeed(dir, "24_m2_completion_long_fe_9bytes", [0x02, 0x01, 0x00, 0x03, 0x00, 0xFE, 0, 0, 2, 0, 0, 0, 0, 0]);
        WriteSeed(dir, "25_m2_completion_empty_and_fb", [0x02, 0x00, 0x00, 0x05, 0x00, 0xFB, (byte)'/', (byte)'e', (byte)'t', (byte)'c']);

        // Mode 3 (prefix 0x03): End-to-end SslMode.Preferred fallback & AuthenticationProvider once-only oracle
        // 26: SslMode.Preferred + AllowCleartext=false + AuthProvider + TLS drop -> plaintext fallback (providerCalls MUST == 1!)
        WriteSeed(dir, "26_m3_preferred_fallback_provider_once", [0x03, 0x10, 0x21]);
        // 27: SslMode.Preferred + AllowCleartext=true + AuthProvider + TLS garbage -> MUST fail AuthenticationException without fallback!
        WriteSeed(dir, "27_m3_preferred_cleartext_tls_fail_reject", [0x03, 0x18, 0x02]);
        // 28: SslMode.Preferred + AllowCleartext=true + AuthProvider + server lacks TLS -> MUST fail AuthenticationException!
        WriteSeed(dir, "28_m3_preferred_cleartext_no_tls_reject", [0x03, 0x18, 0x00]);
        // 29: SslMode.Preferred + real TLS handshake + cert callback rejected -> fallback (providerCalls MUST == 1!)
        WriteSeed(dir, "29_m3_preferred_real_tls_reject_fallback", [0x03, 0x10, 0x53]);
        // 30: SslMode.Required + real TLS handshake + unsolicited 0x01 0x04 on mysql_native_password
        WriteSeed(dir, "30_m3_required_real_tls_unsolicited_0104", [0x03, 0x04, 0x1B]);
    }

    private static void GenerateWriterPoolStressSeeds(string dir)
    {
        // Mode 0A (prefix 0x00): MySqlPacketWriter IValueTaskSource contract + sync/async fault/cancel + shrink
        WriteSeed(dir, "01_m0a_vts_sync_and_async_ok", [0x00, 0x06, 0x00, 0x80, 0x01, 0x04, 1, 2, 3, 4, 0x89, 0x00, 0x8B, 0x02, 0x05, 65, 66, 67, 68, 69, 0x82, 7, 0, 0, 0, 0x05, 0x87, 0x09, 0x03, 1, 2, 3]);
        WriteSeed(dir, "02_m0a_sync_async_faults_no_stale_leak", [0x00, 0x07, 0x01, 0x90, 0x01, 0x05, 11, 22, 33, 44, 55, 0x98, 0x02, 0x03, 66, 77, 88, 0xA0, 0x03, 0x04, 1, 2, 3, 4, 0xA8, 0x04, 0x02, 9, 8, 0xB0, 0x05, 0x03, 7, 6, 5, 0xC0, 0x06, 0x03, 4, 3, 2]);
        WriteSeed(dir, "03_m0a_oversized_1mb_shrink_on_ok_and_fail", [0x00, 0x04, 0x01, 0x86, 0x01, 0x96, 0x02, 0xA4, 0x00, 0x83, 0x00, 0x08, 65, 66, 67, 68, 69, 70, 71, 72]);

        // Mode 0B (prefix 0x02): PipeWriter.AsStream() + 0xFFFFFF (16 MiB) split boundary framing
        WriteSeed(dir, "04_m0b_pipe_writer_backpressure", [0x02, 0x10, 0x04, 0x00, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x01, 0x02, 42, 0, 0, 0, 0x03, 0x01, 0x05, 65, 66, 67, 68, 69]);
        WriteSeed(dir, "05_m0b_split_0xFFFFFF_minus_1", [0x02, 0x0F, 0x01, 0x00, 0x00, 0x02, 1, 2, 0x05, 0x00]);
        WriteSeed(dir, "06_m0b_split_0xFFFFFF_exact_zero_term", [0x02, 0x2F, 0x01, 0x00, 0x00, 0x02, 1, 2, 0xFE, 0x00]);
        WriteSeed(dir, "07_m0b_split_0xFFFFFF_plus_k_seq_wrap", [0x02, 0x4F, 0x01, 0x00, 0x00, 0x02, 1, 2, 0xFF, 0x10]);
        WriteSeed(dir, "08_m0b_split_text_cmd_over_16mib", [0x02, 0x6F, 0x01, 0x00, 0x00, 0x02, 1, 2, 0x00, 0x00]);
        WriteSeed(dir, "09_m0b_split_16mib_fail_shrinks_buffer", [0x02, 0xAF, 0x01, 0x00, 0x00, 0x02, 1, 2, 0x03, 0x00]);

        // Mode 0C (prefix 0x04): Full MySqlParameterEncoder -> Writer -> Reader -> RowDecoder round-trips
        // 10: Zero parameters + mismatch + invalid BitArray(65) + unsupported object checks
        WriteSeed(dir, "10_m0c_params_zero_and_errors", [0x04, 0x38]);
        // 11: All 33 parameter kinds (including Half, BigInteger, Int128, UInt128, ReadOnlyMemory, DateTimeOffset, char, char[], IPv6, BitArray, JsonDocument/JsonElement, MySqlDecimal >128B)
        var allTypes = new List<byte> { 0x04, 0x18, 31 }; // 32 params!
        for (byte k = 0; k < 32; k++)
        {
            allTypes.Add(k);
            allTypes.Add((byte)(k * 17 + 3));
            allTypes.Add((byte)(k * 31 + 7));
            allTypes.Add((byte)(k * 7 + 1));
            allTypes.Add((byte)(k + 11));
        }

        WriteSeed(dir, "11_m0c_params_all_types_roundtrip", [.. allTypes]);
        // 12: > 512 parameters crossing the 64-byte stackalloc null bitmap boundary!
        WriteSeed(dir, "12_m0c_params_513_heap_bitmap", [0x04, 0xC0, 0x03, 0, 1, 2, 3, 4, 5, 6, 7]);
        // 13: Boundary temporals (TimeSpan.MinValue microsecond-aligned) + MySqlDecimal >128B + Half/Float/Double NaN & -0
        WriteSeed(dir, "13_m0c_params_edge_boundaries", [0x04, 0x00, 0x05, 12, 0x00, 0x7E, 14, 0x03, 0x02, 27, 0xD0, 0x07, 5, 10, 12, 30, 45, 100, 0, 0, 0, 10, 28, 0x03, 0x00, 31, 64, 1, 0, 1, 1, 32, 1, 42, 0, 0, 0]);

        // Mode 1 (prefix odd: (scenario << 1) | 1): Synthetic SqlConnectionPool<FakeSqlConnection> chaos
        // 14: Scenario 0 (0x01): Tight inline cancellation around RentAsync (maxWaitQueue=1) + _liveWaiters leak oracle
        WriteSeed(dir, "14_m1_s0_inline_cancel_live_waiters_q1", [0x01, 0x3C, 0x03, 0x18, 0x20, 0x30, 0x08, 0x10]);
        WriteSeed(dir, "15_m1_s0_inline_cancel_live_waiters_q2", [0x01, 0x47, 0x02, 0x38, 0x12, 0x24, 0x18]);
        // 16: Scenario 1 (0x03): Repeated burst enqueue + cancel while slots held busy (head/mid/tail + timeout + unhealthy release)
        WriteSeed(dir, "16_m1_s1_burst_enqueue_cancel_waves", [0x03, 0x4B, 0x86, 0x00, 0x01, 0x02, 0x03, 0x0B, 0x00, 0x02]);
        // 17: Scenario 2 (0x05): Concurrent LeasePreparedStatement ops racing stmt.DisposeAsync() after early lease.DisposeAsync()
        WriteSeed(dir, "17_m1_s2_prepared_stmt_dispose_race", [0x05, 0xFC, 0x40, 0x40, 0x49, 0x52, 0x5B, 0x64, 0x6D, 0x76, 0x7F]);
        WriteSeed(dir, "18_m1_s2_prepared_stmt_race_max1_sync", [0x05, 0xC8, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47]);
        // 19: Scenario 3 (0x07): Faulting _reusePredicate across RentAsync, RentAfterSlotAsync, CleanAsync, ReturnFastOrAsync
        WriteSeed(dir, "19_m1_s3_faulting_reuse_predicate_all4", [0x07, 0x1C, 0x55]);
        WriteSeed(dir, "20_m1_s3_faulting_reuse_pred_first_clean", [0x07, 0x08, 0xAA]);
        // 21: Scenario 4 (0x09): Overlapping ScheduleClean / CleanAsync + concurrent pool.DisposeAsync() (immediate Size==0!)
        WriteSeed(dir, "21_m1_s4_overlap_clean_concurrent_dispose", [0x09, 0x7D, 0x00]);
        WriteSeed(dir, "22_m1_s4_overlap_clean_pred_throw_dispose", [0x09, 0x3B, 0x01]);
        // 23: Scenario 5 (0x0B): Combined all-in-one synthetic pool chaos (with concurrent DisposeAsync!)
        WriteSeed(dir, "23_m1_s5_combined_chaos_concurrent_dispose", [0x0B, 0xFF, 0xFA, 0x00, 0x24, 0x14, 0x25, 0x06, 0x27, 0x04, 0x12]);
        // 24: Scenario 6 (0x0D): Combined all-in-one synthetic pool chaos (no concurrent dispose, faults + wait queue cap)
        WriteSeed(dir, "24_m1_s6_combined_chaos_faults_q2", [0x0D, 0xDD, 0x3B, 0x24, 0x25, 0x07, 0x20, 0x11, 0x26, 0x04, 0x27]);
    }

    private static byte TypeIdx(MySqlType type)
    {
        var all = Enum.GetValues<MySqlType>();
        var idx = Array.IndexOf(all, type);
        return (byte)(idx >= 0 ? idx : 0);
    }

    private static byte[] Frame(byte sequence, ReadOnlySpan<byte> payload)
    {
        var result = new byte[4 + payload.Length];
        MySqlPacketReader.WriteHeader(result, payload.Length, sequence);
        payload.CopyTo(result.AsSpan(4));
        return result;
    }

    private static byte[] BuildHandshake(string serverVersion, uint capabilities, string plugin)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            w.WriteByte(10);
            w.WriteNullTerminatedString(serverVersion);
            w.WriteUInt32(42);
            w.WriteBytes(s_nonce.AsSpan(0, 8));
            w.WriteByte(0);
            w.WriteUInt16((ushort)(capabilities & 0xFFFF));
            w.WriteByte(MySqlProtocol.Utf8Mb4Collation);
            w.WriteUInt16((ushort)MySqlServerStatus.AutoCommit);
            w.WriteUInt16((ushort)(capabilities >> 16));
            w.WriteByte(21);
            w.WriteZero(10);
            w.WriteBytes(s_nonce.AsSpan(8, 12));
            w.WriteByte(0);
            w.WriteNullTerminatedString(plugin);
            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildOk(ulong affected, ulong lastId, MySqlServerStatus status, ushort warnings, string info)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            w.WriteByte(0x00);
            w.WriteLengthEncodedInteger(affected);
            w.WriteLengthEncodedInteger(lastId);
            w.WriteUInt16((ushort)status);
            w.WriteUInt16(warnings);
            if (info.Length > 0)
            {
                w.WriteUtf8(info);
            }

            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildError(ushort code, string sqlState, string message)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            w.WriteByte(0xFF);
            w.WriteUInt16(code);
            w.WriteByte((byte)'#');
            w.WriteUtf8(sqlState);
            w.WriteUtf8(message);
            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildColumnDef(
        string name,
        MySqlType type,
        MySqlColumnFlags flags = MySqlColumnFlags.None,
        ushort charset = MySqlProtocol.Utf8Mb4Collation,
        uint columnLength = 11,
        byte decimals = 0)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            w.WriteLengthEncodedString("def");
            w.WriteLengthEncodedString("test");
            w.WriteLengthEncodedString("t");
            w.WriteLengthEncodedString("t");
            w.WriteLengthEncodedString(name);
            w.WriteLengthEncodedString(name);
            w.WriteLengthEncodedInteger(12);
            w.WriteUInt16(charset);
            w.WriteUInt32(columnLength);
            w.WriteByte((byte)type);
            w.WriteUInt16((ushort)flags);
            w.WriteByte(decimals);
            w.WriteUInt16(0);
            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }

    private static byte[] BuildPrepareOk(uint stmtId, ushort columnCount, ushort parameterCount)
    {
        var payload = new byte[12];
        payload[0] = 0x00;
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(1), stmtId);
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(5), columnCount);
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(7), parameterCount);
        payload[9] = 0;
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(10), 0);
        return payload;
    }

    private static byte[] TextRow(params string[] values)
    {
        var raw = new byte[]?[values.Length];
        for (var i = 0; i < values.Length; i++)
        {
            raw[i] = Encoding.UTF8.GetBytes(values[i]);
        }

        return TextRowRaw(raw);
    }

    private static byte[] TextRowRaw(byte[]?[] values)
    {
        var w = new MySqlPayloadWriter();
        try
        {
            foreach (var v in values)
            {
                if (v is null)
                {
                    w.WriteByte(0xFB);
                }
                else
                {
                    w.WriteLengthEncodedBytes(v);
                }
            }

            return w.WrittenSpan.ToArray();
        }
        finally
        {
            w.Release();
        }
    }
}
