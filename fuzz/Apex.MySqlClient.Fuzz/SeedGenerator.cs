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
