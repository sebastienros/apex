using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using Apex.MsSqlClient.Internal;

namespace Apex.MsSqlClient.Fuzz;

internal static class SeedGenerator
{
    internal static void GenerateAll(string rootDir)
    {
        GenerateConnectionStringSeeds(Path.Combine(rootDir, "connection-string"));
        GeneratePacketIoSeeds(Path.Combine(rootDir, "packet-io"));
        GeneratePreLoginFedAuthSeeds(Path.Combine(rootDir, "prelogin-fedauth"));
        GenerateTokenReaderSeeds(Path.Combine(rootDir, "token-reader"));
        GenerateStreamingTokenReaderSeeds(Path.Combine(rootDir, "streaming-token-reader"));
        GenerateTypeRowCodecSeeds(Path.Combine(rootDir, "type-row-codec"));
        GenerateQueryParserSeeds(Path.Combine(rootDir, "query-parser"));
        GenerateWireSessionSeeds(Path.Combine(rootDir, "wire-session"));
        GenerateStatefulPoolSeeds(Path.Combine(rootDir, "stateful-pool"));
        GenerateDifferentialSeeds(Path.Combine(rootDir, "differential"));
        GenerateAdoNetSeeds(Path.Combine(rootDir, "adonet"));
        GenerateSubmachinesSeeds(Path.Combine(rootDir, "submachines"));
        GeneratePoolChaosSeeds(Path.Combine(rootDir, "pool-chaos"));
        GenerateTlsFramingWriterSeeds(Path.Combine(rootDir, "tls-framing-writer"));
        GeneratePipelinePoolAzureSeeds(Path.Combine(rootDir, "pipeline-pool-azure"));
    }

    private static void WriteSeed(string dir, string name, ReadOnlySpan<byte> content)
    {
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, name), content.ToArray());
    }

    private static void WriteTextSeed(string dir, string name, string text) =>
        WriteSeed(dir, name, Encoding.UTF8.GetBytes(text));

    private static void GenerateConnectionStringSeeds(string dir)
    {
        string[] seeds =
        [
            "Server=localhost;Database=master;User Id=sa;Password=TestPass123!;Encrypt=false",
            "Server=tcp:db.example.com,1433;Initial Catalog=app;UID=user;PWD=pass;Encrypt=true;TrustServerCertificate=false",
            "Data Source=[::1],14330;Initial Catalog={my;db};User ID='app''s user';Password=\"p\"\"w\";Encrypt=strict",
            "Address=127.0.0.1,1433;Application Name=apex;Workstation ID=ws01;Packet Size=8192;Connect Timeout=15",
            "Network Address=tcp:sql.internal;Encrypt=optional;Trust Server Certificate=yes;String Cache Capacity=128;String Cache Maximum Byte Length=512",
            "Addr=host;HostNameInCertificate=cert.example.com;TLS HostName=tls.example.com;Use Experimental Low Level Tls=false",
            "sqlserver://sa:p%40ss%3Aword@localhost:1433/mydb?encrypt=require&trustServerCertificate=false&applicationName=my+app",
            "sqlserver://user:pass@[::1]:1444/app%20db?encrypt=strict&packetSize=4096&connectTimeout=10",
            "sqlserver://localhost/master?encrypt=disable&workstationId=node%2B1",
            "sqlserver://useronly@db.local",
            "Server=localhost;Password={a}}b;c};Database=db",
            "Server=tcp:localhost,65535;Packet Size=32767;Connect Timeout=0",
            "Server=localhost;Packet Size=512;String Cache Capacity=0;String Cache Maximum Byte Length=0",
            "   ; ; Server = localhost ; ; ",
            "Server;Database=app",
            "Server=[],1433;User ID=sa",
            "Server=localhost,99999",
            "Server=localhost;Password='unterminated",
            "Server=localhost;Password='abc'trailing",
            "sqlserver://user:pass@host1@host2:1433/db",
            "sqlserver://[::1]/db?unknownKey=1",
            "",
        ];

        for (var i = 0; i < seeds.Length; i++)
        {
            WriteTextSeed(dir, $"seed_{i:D2}.txt", seeds[i]);
        }
    }

    private static void GeneratePacketIoSeeds(string dir)
    {
        var simpleDone = BuildDoneOnly();
        var multiResult = BuildRichTokenStream();
        var singlePacket = TdsPacketFramer.Frame(simpleDone, TdsMessageType.TabularResult, 4096);
        var multiPacket = TdsPacketFramer.Frame(multiResult, TdsMessageType.TabularResult, 16);
        var tinyPackets = TdsPacketFramer.Frame(multiResult, TdsMessageType.TabularResult, 9);
        var preLoginTls = TdsPacketFramer.Frame("hello-tls-handshake-record-data"u8, TdsMessageType.PreLogin, 16);
        var emptyPreLogin = TdsPacketFramer.Frame([], TdsMessageType.PreLogin, 512);

        WriteSeed(dir, "exact_single.bin", Prepend(0x07, singlePacket));
        WriteSeed(dir, "exact_multi_1byte.bin", Prepend(0x00, multiPacket));
        WriteSeed(dir, "exact_tiny_limit.bin", Prepend(0x01, tinyPackets));
        WriteSeed(dir, "exact_two_msgs.bin", Prepend(0x37, [.. singlePacket, .. multiPacket]));
        WriteSeed(dir, "buffered_single.bin", Prepend(0x47, singlePacket));
        WriteSeed(dir, "buffered_multi_3byte.bin", Prepend(0x42, multiPacket));
        WriteSeed(dir, "buffered_smallbuf_tiny.bin", Prepend(0x48, tinyPackets));
        WriteSeed(dir, "buffered_two_msgs.bin", Prepend(0x77, [.. singlePacket, .. multiPacket]));
        WriteSeed(dir, "incremental_multi.bin", Prepend(0x82, multiPacket));
        WriteSeed(dir, "incremental_tiny_512.bin", Prepend(0x88, tinyPackets));
        WriteSeed(dir, "incremental_coalesce.bin", Prepend(0x87, [.. tinyPackets, .. singlePacket]));
        WriteSeed(dir, "tls_valid.bin", Prepend(0xC2, preLoginTls));
        WriteSeed(dir, "tls_empty_then_data.bin", Prepend(0xC0, [.. emptyPreLogin, .. emptyPreLogin, .. preLoginTls]));
        WriteSeed(dir, "tls_many_empty.bin", Prepend(0xC7, Repeat(emptyPreLogin, 12)));
        WriteSeed(dir, "bad_header_len.bin", Prepend(0x47, [0x04, 0x01, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00]));
        WriteSeed(dir, "type_change.bin", Prepend(0x07, [0x04, 0x00, 0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0xAA, 0x01, 0x01, 0x00, 0x09, 0x00, 0x00, 0x02, 0x00, 0xBB]));
        WriteSeed(dir, "truncated_header.bin", Prepend(0x40, [0x04, 0x01, 0x00]));
    }

    private static void GeneratePreLoginFedAuthSeeds(string dir)
    {
        WriteSeed(dir, "prelogin_on.bin", Prepend(0x00, TdsPreLogin.Encode(TdsEncryptionLevel.On)));
        WriteSeed(dir, "prelogin_off.bin", Prepend(0x00, TdsPreLogin.Encode(TdsEncryptionLevel.Off)));
        WriteSeed(dir, "prelogin_notsup.bin", Prepend(0x00, TdsPreLogin.Encode(TdsEncryptionLevel.NotSupported)));
        WriteSeed(dir, "prelogin_fedauth.bin", Prepend(0x00, TdsPreLogin.Encode(TdsEncryptionLevel.Required, requestFederatedAuthentication: true)));
        WriteSeed(dir, "prelogin_with_nonce.bin", Prepend(0x00, BuildPreLoginWithNonce()));
        WriteSeed(dir, "prelogin_truncated.bin", Prepend(0x00, [0x00, 0x00, 0x06, 0x00, 0x06, 0xFF]));

        WriteSeed(dir, "fedauth_valid.bin", Prepend(0x01, BuildFedAuthInfo("https://login.microsoftonline.com/tenant", "https://database.windows.net/")));
        WriteSeed(dir, "fedauth_empty.bin", Prepend(0x01, [0x00, 0x00, 0x00, 0x00]));
        WriteSeed(dir, "fedauth_huge_count.bin", Prepend(0x01, [0xFF, 0xFF, 0xFF, 0x7F, 0x01, 0x00, 0x00, 0x00, 0x00]));

        // Collation mode (control = 0x02 non-unicode, 0x06 unicode)
        WriteSeed(dir, "coll_utf16.bin", Prepend(0x06, [0x09, 0x04, 0xD0, 0x00, 0x34, .. Encoding.Unicode.GetBytes("Hello SQL Server")]));
        WriteSeed(dir, "coll_cp1252.bin", Prepend(0x02, [0x09, 0x04, 0x00, 0x00, 0x00, 0x41, 0x80, 0x93, 0x94, 0xFF]));
        WriteSeed(dir, "coll_utf8.bin", Prepend(0x02, [0x09, 0x04, 0x00, 0x04, 0x00, .. Encoding.UTF8.GetBytes("Hello € UTF-8")]));
        WriteSeed(dir, "coll_sortid_437.bin", Prepend(0x02, [0x00, 0x00, 0x00, 0x00, 32, 0x41, 0x80, 0x9C, 0xFE]));
        WriteSeed(dir, "coll_sortid_850.bin", Prepend(0x02, [0x00, 0x00, 0x00, 0x00, 42, 0x41, 0x80, 0xA5]));
        WriteSeed(dir, "coll_lcid_1251.bin", Prepend(0x02, [0x19, 0x04, 0x00, 0x00, 0x00, 0xC0, 0xC1, 0xD0]));
        WriteSeed(dir, "coll_lcid_932.bin", Prepend(0x02, [0x11, 0x04, 0x00, 0x00, 0x00, 0x41, 0x42, 0x43]));
        WriteSeed(dir, "coll_unknown_lcid.bin", Prepend(0x02, [0xFF, 0x0F, 0x00, 0x00, 0x00, 0x41]));

        // Direct code page decode (control & 3 == 3)
        WriteSeed(dir, "cp_utf16_valid.bin", Prepend(0x03, Encoding.Unicode.GetBytes("Unicode text")));
        WriteSeed(dir, "cp_utf8_valid.bin", Prepend(0x07, Encoding.UTF8.GetBytes("UTF-8 café")));
        WriteSeed(dir, "cp_1252_long.bin", Prepend(0x1B, Repeat([0x41, 0x80, 0xE9, 0xFF], 80)));
    }

    private static void GenerateTokenReaderSeeds(string dir)
    {
        WriteSeed(dir, "rich_stream.bin", Prepend(0x00, BuildRichTokenStream()));
        WriteSeed(dir, "login_ack_stream.bin", Prepend(0x00, BuildLoginResponseStream(includeRouting: false, includeFedAuthAck: false)));
        WriteSeed(dir, "login_routing_stream.bin", Prepend(0x00, BuildLoginResponseStream(includeRouting: true, includeFedAuthAck: true)));
        WriteSeed(dir, "nbc_plp_stream.bin", Prepend(0x00, BuildNbcAndPlpStream()));
        WriteSeed(dir, "all_types_stream.bin", Prepend(0x00, BuildAllScalarTypesStream()));
        WriteSeed(dir, "return_value_stream.bin", Prepend(0x00, BuildPreparedReturnValueStream(73)));
        WriteSeed(dir, "error_info_stream.bin", Prepend(0x00, BuildErrorAndInfoStream()));
        WriteSeed(dir, "fedauth_info_token.bin", Prepend(0x00, BuildFedAuthInfoToken()));
        WriteSeed(dir, "skip_tokens_stream.bin", Prepend(0x00, BuildSkippableTokensStream()));
        WriteSeed(dir, "done_proc_inproc.bin", Prepend(0x01, BuildMultiDoneStream()));
        WriteSeed(dir, "tx_envchanges.bin", Prepend(0x01, BuildTransactionEnvChangeStream()));

        // Mode 2: raw ERROR/INFO message body
        WriteSeed(dir, "raw_msg_32bit_line.bin", Prepend(0x02, BuildInfoBody(5701, 1, 10, "Changed database", "srv", "proc", line32: true)));
        WriteSeed(dir, "raw_msg_16bit_line.bin", Prepend(0x02, BuildInfoBody(102, 1, 15, "Syntax error", "srv", "", line32: false)));

        // Mode 3: raw ENVCHANGE body
        WriteSeed(dir, "raw_env_db.bin", Prepend(0x03, BuildEnvChangeBody(TdsEnvironmentChange.Database, "appdb", "master")));
        WriteSeed(dir, "raw_env_pktsize.bin", Prepend(0x03, BuildEnvChangeBody(TdsEnvironmentChange.PacketSize, "8192", "4096")));
        WriteSeed(dir, "raw_env_begintx.bin", Prepend(0x03, [TdsEnvironmentChange.BeginTransaction, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0]));
        WriteSeed(dir, "raw_env_committx.bin", Prepend(0x03, [TdsEnvironmentChange.CommitTransaction, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]));
        WriteSeed(dir, "raw_env_routing.bin", Prepend(0x03, BuildRoutingEnvChangeBody("sql2.example.com", 1433)));
    }

    private static void GenerateStreamingTokenReaderSeeds(string dir)
    {
        var rich = BuildRichTokenStream();
        var allTypes = BuildAllScalarTypesStream();
        var nbcPlp = BuildNbcAndPlpStream();
        var retVal = BuildPreparedReturnValueStream(42);
        var skippable = BuildSkippableTokensStream();
        var errInfo = BuildErrorAndInfoStream();

        WriteSeed(dir, "query_rich_full.bin", Prepend(0x07, rich));
        WriteSeed(dir, "query_rich_1byte_pkt9.bin", Prepend(0x00, rich));
        WriteSeed(dir, "query_rich_7byte_smallbuf.bin", Prepend(0x43, rich));
        WriteSeed(dir, "query_alltypes_pkt11.bin", Prepend(0x0A, allTypes));
        WriteSeed(dir, "query_nbc_plp_1byte.bin", Prepend(0x00, nbcPlp));
        WriteSeed(dir, "query_nbc_plp_pkt16.bin", Prepend(0x12, nbcPlp));
        WriteSeed(dir, "query_retval.bin", Prepend(0x05, retVal));
        WriteSeed(dir, "query_skippable.bin", Prepend(0x03, skippable));
        WriteSeed(dir, "query_error_info.bin", Prepend(0x04, errInfo));
        WriteSeed(dir, "nonquery_rich.bin", Prepend(0x12, rich));
        WriteSeed(dir, "nonquery_nbc_plp.bin", Prepend(0x10, nbcPlp));
        WriteSeed(dir, "direct_rich_1byte.bin", Prepend(0x80, rich));
        WriteSeed(dir, "direct_nbc_plp.bin", Prepend(0x82, nbcPlp));
        WriteSeed(dir, "direct_alltypes_full.bin", Prepend(0x87, allTypes));
        WriteSeed(dir, "direct_retval.bin", Prepend(0x83, retVal));
        WriteSeed(dir, "raw_framed_rich.bin", Prepend(0x22, TdsPacketFramer.Frame(rich, TdsMessageType.TabularResult, 16)));
        WriteSeed(dir, "raw_framed_direct.bin", Prepend(0xA1, TdsPacketFramer.Frame(nbcPlp, TdsMessageType.TabularResult, 11)));
    }

    private static void GenerateTypeRowCodecSeeds(string dir)
    {
        // Mode 0: COLMETADATA + ROW (or NBCROW if bit 2 set)
        WriteSeed(dir, "meta_row_all_scalars.bin", Prepend(0x00, BuildAllScalarMetadataAndRow()));
        WriteSeed(dir, "meta_nbcrow_plp.bin", Prepend(0x04, BuildNbcPlpMetadataAndRow()));
        WriteSeed(dir, "meta_row_legacy_lobs.bin", Prepend(0x00, BuildLegacyLobMetadataAndRow()));
        WriteSeed(dir, "meta_row_xml_json_udt.bin", Prepend(0x00, BuildXmlJsonUdtMetadataAndRow()));
        WriteSeed(dir, "meta_row_nullable_nums.bin", Prepend(0x00, BuildNullableNumsMetadataAndRow()));
        WriteSeed(dir, "meta_row_money_dates.bin", Prepend(0x00, BuildMoneyAndLegacyDatesMetadataAndRow()));
        WriteSeed(dir, "meta_row_strings_collations.bin", Prepend(0x00, BuildCollatedStringsMetadataAndRow()));

        // Mode 1: Single TdsTypeInfo + value
        WriteSeed(dir, "single_int4.bin", Prepend(0x01, [TdsDataType.Int4, 0x2A, 0x00, 0x00, 0x00]));
        WriteSeed(dir, "single_intn_null.bin", Prepend(0x01, [TdsDataType.IntN, 4, 0]));
        WriteSeed(dir, "single_decimaln.bin", Prepend(0x01, [TdsDataType.DecimalN, 17, 38, 2, 13, 1, 0x39, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        WriteSeed(dir, "single_guid.bin", Prepend(0x01, [TdsDataType.Guid, 16, 16, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]));
        WriteSeed(dir, "single_date.bin", Prepend(0x01, [TdsDataType.Date, 3, 0x01, 0x02, 0x03]));
        WriteSeed(dir, "single_time.bin", Prepend(0x01, [TdsDataType.Time, 7, 5, 0x00, 0x10, 0x20, 0x00, 0x00]));
        WriteSeed(dir, "single_datetime2.bin", Prepend(0x01, [TdsDataType.DateTime2, 7, 8, 0, 0, 0, 0, 0, 0x01, 0x02, 0x03]));
        WriteSeed(dir, "single_dto.bin", Prepend(0x01, [TdsDataType.DateTimeOffset, 7, 10, 0, 0, 0, 0, 0, 0x01, 0x02, 0x03, 0x00, 0x00]));
        WriteSeed(dir, "single_datetime.bin", Prepend(0x01, [TdsDataType.DateTime, 0, 0, 0, 0, 0x2B, 0x01, 0, 0]));
        WriteSeed(dir, "single_smalldatetime.bin", Prepend(0x01, [TdsDataType.DateTime4, 100, 0, 60, 0]));
        WriteSeed(dir, "single_money.bin", Prepend(0x01, [TdsDataType.Money, 0, 0, 0, 0, 0x10, 0x27, 0, 0]));
        WriteSeed(dir, "single_json_plp.bin", Prepend(0x01, [TdsDataType.Json, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, (byte)'{', (byte)'}', 0, 0, 0, 0]));
        WriteSeed(dir, "single_nulltype.bin", Prepend(0x01, [TdsDataType.Null]));

        // Mode 2: Raw row memory directly into MsSqlRowDecoder
        WriteSeed(dir, "raw_decoder_int4.bin", Prepend(0x02, [TdsDataType.Int4, 4, 0, 0, 0, 0, 0, 0, 1, 0, 4, 0, 0, 0, 42, 0, 0, 0]));
        WriteSeed(dir, "raw_decoder_null.bin", Prepend(0x02, [TdsDataType.Int4, 4, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x80]));

        // Mode 3: Shape cache + RETURNVALUE
        WriteSeed(dir, "shape_cache.bin", Prepend(0x03, BuildAllScalarMetadataAndRow()));
        WriteSeed(dir, "return_value.bin", Prepend(0x03, BuildRawReturnValueBody(99)));
    }

    private static void GenerateQueryParserSeeds(string dir)
    {
        string[] seeds =
        [
            "SELECT 1",
            "SELECT @P1, @P2 FROM [dbo].[Users] WHERE [Name] = N'O''Brien' -- comment",
            "/* leading block comment */ INSERT INTO [t] ([a;b]) VALUES ('x;y')",
            "-- line comment\nUPDATE [orders] SET [status] = 'done' WHERE id = @id",
            "DELETE FROM [items] OUTPUT deleted.id WHERE id = @P1",
            "MERGE INTO target USING source ON target.id = source.id WHEN MATCHED THEN DELETE;",
            "SELECT 1; SELECT 2",
            "INSERT INTO t VALUES (1); DELETE FROM t",
            "SELECT \"quoted \"\"ident\"\"\", [bracket ]] ident] FROM t",
            "/* unterminated block comment",
            "SELECT 'unterminated string",
            "SELECT [unterminated bracket",
            "@P1 int,@P2 nvarchar(4000),@P3 numeric(38,2)",
            "@P1 varbinary(8000),@P2 varbinary(max),@P3 int",
            "@user_name",
            "@@invalid_or_valid",
            "@123invalid",
            "  \t\r\n  ",
            "",
        ];

        for (var i = 0; i < seeds.Length; i++)
        {
            WriteTextSeed(dir, $"seed_{i:D2}.sql", seeds[i]);
        }
    }

    private static void GenerateWireSessionSeeds(string dir)
    {
        var preLoginPkt = TdsPacketFramer.Frame(TdsPreLogin.Encode(TdsEncryptionLevel.NotSupported), TdsMessageType.TabularResult, 512);
        var preLoginFedAuthPkt = TdsPacketFramer.Frame(TdsPreLogin.Encode(TdsEncryptionLevel.NotSupported, requestFederatedAuthentication: true), TdsMessageType.TabularResult, 512);
        var loginAckPkt = TdsPacketFramer.Frame(BuildLoginResponseStream(includeRouting: false, includeFedAuthAck: false), TdsMessageType.TabularResult, 512);
        var loginRoutingPkt = TdsPacketFramer.Frame(BuildLoginResponseStream(includeRouting: true, includeFedAuthAck: false), TdsMessageType.TabularResult, 512);
        var fedAuthInfoPkt = TdsPacketFramer.Frame(BuildFedAuthInfoToken(), TdsMessageType.TabularResult, 512);
        var loginFedAuthAckPkt = TdsPacketFramer.Frame(BuildLoginResponseStream(includeRouting: false, includeFedAuthAck: true), TdsMessageType.TabularResult, 512);

        var richTokens = BuildRichTokenStream();
        var richPkt = TdsPacketFramer.Frame(richTokens, TdsMessageType.TabularResult, 512);
        var allTypesTokens = BuildAllScalarTypesStream();
        var nbcPlpTokens = BuildNbcAndPlpStream();
        var prepTokens = BuildPreparedReturnValueStream(7);
        var txBeginTokens = BuildTransactionEnvChangeStream();
        var errTokens = BuildErrorAndInfoStream();

        // Scenario 0 (bits 3..5 == 0): Full PreLogin + Login7 + QueryAsync
        WriteSeed(dir, "s0_full_handshake_query.bin", Prepend(0x07, [.. preLoginPkt, .. loginAckPkt, .. richPkt]));
        WriteSeed(dir, "s0_handshake_routing.bin", Prepend(0x03, [.. preLoginPkt, .. loginRoutingPkt]));
        WriteSeed(dir, "s0_handshake_chunked1.bin", Prepend(0x00, [.. preLoginPkt, .. loginAckPkt, .. richPkt]));

        // Scenario 1 (bits 3..5 == 1 => 0x08): PreLogin + FedAuth Login7 + RPC QueryAsync
        WriteSeed(dir, "s1_fedauth_flow.bin", Prepend(0x0F, [.. preLoginFedAuthPkt, .. fedAuthInfoPkt, .. loginFedAuthAckPkt, .. richPkt]));

        // Scenario 2 (0x10 raw, 0x50 auto-framed): SqlBatch QueryAsync
        WriteSeed(dir, "s2_batch_auto_rich.bin", Prepend(0x57, richTokens));
        WriteSeed(dir, "s2_batch_auto_alltypes.bin", Prepend(0x52, allTypesTokens));
        WriteSeed(dir, "s2_batch_auto_nbcplp.bin", Prepend(0x50, nbcPlpTokens));
        WriteSeed(dir, "s2_batch_auto_error.bin", Prepend(0x57, errTokens));

        // Scenario 3 (0x18 raw, 0x58 auto-framed): ExecuteAsync + RPC QueryAsync
        WriteSeed(dir, "s3_exec_rpc.bin", Prepend(0x1F, [.. TdsPacketFramer.Frame(BuildDoneOnly(rowCount: 3), TdsMessageType.TabularResult, 512), .. richPkt]));

        // Scenario 4 (0x20 raw, 0x60 auto-framed): ExecuteReaderAsync (zero-copy MsSqlRowReader)
        WriteSeed(dir, "s4_reader_rich.bin", Prepend(0x67, richTokens));
        WriteSeed(dir, "s4_reader_nbcplp_chunk2.bin", Prepend(0x61, nbcPlpTokens));
        WriteSeed(dir, "s4_reader_alltypes.bin", Prepend(0x65, allTypesTokens));

        // Scenario 5 (0x28 raw, 0x68 auto-framed): ExecuteResultReaderAsync (multi-result boundaries)
        WriteSeed(dir, "s5_result_reader_multi.bin", Prepend(0x6F, richTokens));
        WriteSeed(dir, "s5_result_reader_error.bin", Prepend(0x6F, errTokens));

        // Scenario 6 (0x30 raw, 0x70 auto-framed): PreparedStatement (sp_prepexec + sp_execute + sp_unprepare)
        WriteSeed(dir, "s6_prepared_cycle.bin", Prepend(0x37, [.. TdsPacketFramer.Frame(prepTokens, TdsMessageType.TabularResult, 512), .. richPkt, .. TdsPacketFramer.Frame(BuildDoneOnly(), TdsMessageType.TabularResult, 512)]));

        // Scenario 7 (0x38 raw, 0x78 auto-framed): StreamAsync + BeginTransactionAsync
        WriteSeed(dir, "s7_stream_and_tx.bin", Prepend(0x3F, [.. richPkt, .. TdsPacketFramer.Frame(txBeginTokens, TdsMessageType.TabularResult, 512), .. TdsPacketFramer.Frame(BuildDoneOnly(), TdsMessageType.TabularResult, 512)]));
        WriteSeed(dir, "s7_stream_auto_nbc.bin", Prepend(0x7A, nbcPlpTokens));
    }

    private static void GenerateStatefulPoolSeeds(string dir)
    {
        // Format: [header][opCountMod9][op, profile, arg]...
        // header: bits0..2=chunkIdx(0..7), bits3..4=cliPkt(0..3), bits5..6=srvPkt(0..3)
        // op % 12: 0=Query, 1=RpcQuery, 2=Execute, 3=RowReader, 4=ResultReader, 5=Stream,
        //          6=Prepared, 7=Tx, 8=Cancel, 9=DualSlot, 10=CommandGate, 11=DeferredLease+Clean

        // 01: Batch + RPC + Execute pool reuse across normal/empty/multi/NBC+PLP
        WriteSeed(dir, "01_batch_rpc_execute_reuse.bin",
            [0x77, 0x00, 0, 0, 2, 1, 2, 1, 2, 1, 0, 0, 3, 4]);

        // 02: ExecuteReaderAsync early dispose after 0 rows (Attention drain) with 17B chunks
        WriteSeed(dir, "02_reader_early_dispose_zero.bin",
            [0x53, 0x00, 3, 0, 0, 3, 2, 0, 3, 3, 0, 3, 11, 0]);

        // 03: ExecuteReaderAsync partial reads (1, 2, 3, all) with 1B chunks and 16B server packets
        WriteSeed(dir, "03_reader_partial_1byte_pkt16.bin",
            [0x00, 0x00, 3, 11, 1, 3, 11, 2, 3, 3, 9, 3, 2, 7]);

        // 04: ExecuteResultReaderAsync multi-result partial & early dispose + non-fatal error after metadata
        WriteSeed(dir, "04_result_reader_multi_early.bin",
            [0x44, 0x00, 4, 2, 0, 4, 2, 5, 4, 7, 1, 4, 3, 15]);

        // 05: StreamAsync early break after 0, 1, 2, all rows across fetchSizes 1..4
        WriteSeed(dir, "05_stream_early_break.bin",
            [0x22, 0x00, 5, 11, 0x00, 5, 11, 0x05, 5, 3, 0x0A, 5, 2, 0x1F]);

        // 06: Prepared statement full lifecycle (Query, Execute, Reader, Batch, type-mismatch fallback)
        WriteSeed(dir, "06_prepared_full_lifecycle.bin",
            [0x65, 0x00, 6, 0, 0x00, 6, 1, 0x01, 6, 2, 0x06, 6, 0, 0x13]);

        // 07: Prepared statement unexecuted dispose, lease-before-stmt dispose, missing handle fault
        WriteSeed(dir, "07_prepared_edge_cases.bin",
            [0x54, 0x00, 6, 0, 0x80, 6, 0, 0x20, 6, 0, 0xC0, 0, 0, 0]);

        // 08: Transaction commit, rollback, uncommitted auto-rollback, lease-before-tx deferred return
        WriteSeed(dir, "08_tx_commit_rollback_autodispose.bin",
            [0x67, 0x00, 7, 0, 0x00, 7, 2, 0x01, 7, 3, 0x02, 7, 11, 0x07]);

        // 09: Transaction server-side rollback (deadlock 1205 + ENVCHANGE Rollback/TransactionEnded)
        WriteSeed(dir, "09_tx_server_abort_deadlock.bin",
            [0x53, 0x00, 7, 8, 0x00, 7, 8, 0x01, 7, 8, 0x02, 7, 8, 0x05]);

        // 10: BEGIN TRANSACTION faults (sev 16, omitted ENVCHANGE descriptor, sev 20 fatal)
        WriteSeed(dir, "10_tx_begin_faults.bin",
            [0x77, 0x00, 7, 0, 0xE0, 7, 0, 0xE8, 7, 0, 0xF0, 7, 0, 0x00]);

        // 11: Cancellation: pre-canceled Query/Execute/Reader + mid-read CTS firing (Attention ack)
        WriteSeed(dir, "11_cancel_precanceled_and_midread.bin",
            [0x11, 0x01, 8, 0, 0x00, 8, 0, 0x04, 8, 0, 0x08, 8, 11, 0x05, 8, 11, 0x25]);

        // 12: Cancellation: ExecuteReaderAsync 2nd ReadAsync canceled + StreamAsync mid-read cancel
        WriteSeed(dir, "12_cancel_reader_and_stream.bin",
            [0x12, 0x00, 8, 11, 0x02, 8, 3, 0x02, 8, 11, 0x07, 8, 2, 0x0B]);

        // 13: Dual-slot pool contention (MaxSize=2), PoolWaiter cancellation & handoff
        WriteSeed(dir, "13_dual_slot_pool_contention.bin",
            [0x64, 0x00, 9, 0, 0, 9, 2, 1, 9, 6, 2, 9, 12, 0]);

        // 14: MsSqlCommandGate contention (open reader + canceled waiter + queued waiter handoff)
        WriteSeed(dir, "14_command_gate_contention.bin",
            [0x43, 0x00, 10, 11, 0, 10, 2, 1, 10, 6, 0, 10, 13, 0]);

        // 15: Non-fatal sev 16 errors across all ops + fatal sev 20 on QueryAsync/ExecuteAsync
        WriteSeed(dir, "15_errors_sev16_and_sev20.bin",
            [0x55, 0x02, 0, 6, 0, 1, 6, 1, 2, 6, 0, 3, 6, 1, 0, 9, 0, 2, 9, 1]);

        // 16: ENVCHANGE Database, dynamic PacketSize (1024/4096), unexpected BeginTransaction eviction
        WriteSeed(dir, "16_envchange_db_pktsize_unexpected_tx.bin",
            [0x42, 0x01, 4, 4, 0, 0, 5, 0, 1, 5, 1, 0, 15, 0, 1, 15, 2]);

        // 17: Protocol faults: mid-message truncation (12), corrupt token (13), bad type & header len (14)
        WriteSeed(dir, "17_protocol_faults_eviction.bin",
            [0x33, 0x00, 0, 12, 0, 0, 13, 0, 0, 14, 0, 3, 14, 1]);

        // 18: Attention faults on early reader dispose (trailing token after ack, dropped ack)
        WriteSeed(dir, "18_attention_faults.bin",
            [0x32, 0x00, 3, 11, 0xD0, 3, 11, 0xE0, 3, 2, 0xD1, 3, 11, 0x01]);

        // 19: Deferred lease disposal + CleanAsync + skippable tokens (ORDER/TABNAME/COLINFO/INFO)
        WriteSeed(dir, "19_deferred_lease_clean_skippable.bin",
            [0x43, 0x00, 11, 10, 0, 11, 3, 1, 11, 11, 0, 0, 10, 0]);

        // 20: Mega 12-operation sequence exercising all 12 ops under 3B chunking & 16B server packets
        WriteSeed(dir, "20_mega_12ops_tiny_framing.bin",
            [
                0x01, 0x08,
                0, 0, 1,
                1, 3, 2,
                2, 4, 1,
                3, 11, 2,
                4, 2, 1,
                5, 11, 0x06,
                6, 0, 0x00,
                7, 0, 0x02,
                8, 11, 0x05,
                9, 0, 0,
                10, 11, 0,
                11, 10, 0,
            ]);
    }

    private static void GenerateDifferentialSeeds(string dir)
    {
        // Mode 0 (0x00): Raw UTF-8 KV connection strings
        WriteSeed(dir, "cs_raw_basic.bin",
            Prepend(0x00, "Server=localhost;Database=master;User ID=sa;Password=Secret123!;Encrypt=true;TrustServerCertificate=false"u8));
        WriteSeed(dir, "cs_raw_tcp_ipv6_port.bin",
            Prepend(0x00, "Data Source=tcp:[::1],14330;Initial Catalog=appdb;UID=admin;PWD=p@ss;Encrypt=strict"u8));
        WriteSeed(dir, "cs_raw_single_quotes.bin",
            Prepend(0x00, "Server='db.example.com,1434';Database='my;db=1';User ID='o''brien';Password='a''b;c=d';Application Name='app ''1'''"u8));
        WriteSeed(dir, "cs_raw_double_quotes.bin",
            Prepend(0x00, "Address=\"127.0.0.1,1433\";Initial Catalog=\"db\"\"name;x\";UID=\"user \"\"1\"\"\";PWD=\"p\"\"w=1;2\";Encrypt=optional"u8));
        WriteSeed(dir, "cs_raw_spaces_aliases.bin",
            Prepend(0x00, "  Network Address = tcp:sql.internal , 5000 ; Database = prod ; User ID = sa ; PWD = pass ; Trust Server Certificate = yes ; App = apex-test ; Connect Timeout = 30 "u8));
        WriteSeed(dir, "cs_raw_empty_values.bin",
            Prepend(0x00, "Server=localhost;Database=;User ID=sa;Password=;Application Name="u8));
        WriteSeed(dir, "cs_raw_brace_quoted.bin",
            Prepend(0x00, "Server=localhost;Password={a}}b;c};Database=db"u8));
        WriteSeed(dir, "cs_raw_named_instance.bin",
            Prepend(0x00, "Server=localhost\\SQLEXPRESS;Database=test;User ID=sa;Password=pw"u8));

        // Mode 1 (0x01): Structured KV connection string generator
        WriteSeed(dir, "cs_struct_mixed1.bin", [0x01, 4, 0, 0, 0x11, 0x05, 0x99, 1, 1, 1, 4, 0, 1, 2, 3, 0, 2, 2, 5, 4, 5, 6, 7, 8, 1, 3, 2, 6, 9, 10, 11, 12, 13, 14]);
        WriteSeed(dir, "cs_struct_mixed2.bin", [0x01, 5, 0, 0, 0x19, 0x38, 0x06, 0, 4, 0, 0, 6, 1, 5, 0, 1, 2, 0, 6, 1, 0, 3, 1, 2, 3, 1, 7, 0, 0x00, 0x04, 0, 8, 0, 0, 15]);
        WriteSeed(dir, "cs_struct_quotes.bin", [0x01, 3, 1, 1, 0, 1, 8, 11, 12, 13, 14, 15, 16, 17, 18, 0, 2, 2, 0, 7, 13, 14, 15, 16, 17, 18, 19, 1, 3, 1, 1, 6, 12, 13, 14, 15, 16, 17]);
        WriteSeed(dir, "cs_struct_tcp_ipv6.bin", [0x01, 2, 0, 1, 0x19, 0x55, 0x05, 1, 1, 0, 0, 3, 0, 1, 2, 0, 4, 0, 6]);

        // Mode 2 (0x02 / 0x06): DecimalN & NumericN vs System.Data.SqlTypes.SqlDecimal
        // Layout: [control][rawPrec-1][scale][flags(bit0=pos, bits1..2=magWords-1)][d1..d4 LE]
        WriteSeed(dir, "dec_small_pos.bin", [0x02, 8, 2, 0x01, 0x39, 0x30, 0x00, 0x00]);
        WriteSeed(dir, "dec_neg_96bit.bin", [0x06, 27, 6, 0x04, 0x78, 0x56, 0x34, 0x12, 0xF0, 0xDE, 0xBC, 0x9A, 0x11, 0x22, 0x33, 0x00]);
        WriteSeed(dir, "dec_max_decimal_p29.bin", [0x02, 28, 0, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        WriteSeed(dir, "dec_overflow_16byte.bin", [0x02, 37, 0, 0x07, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
        WriteSeed(dir, "dec_scale_over28.bin", [0x06, 37, 30, 0x01, 0x2A, 0x00, 0x00, 0x00]);

        // Mode 2 sub-mode 2 (0x0A): Money8 (swapped hi/lo) & Money4 vs SqlMoney
        WriteSeed(dir, "money_extremes.bin", [0x0A, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80]);
        WriteSeed(dir, "money_typical.bin", [0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xF0, 0xD8, 0xFF, 0xFF, 0x10, 0x27, 0x00, 0x00]);

        // Mode 2 sub-mode 3 (0x0E): Temporal (DateTime vs SqlDateTime, SmallDateTime, Date, Time, DateTime2, DateTimeOffset) + Guid
        WriteSeed(dir, "temporal_guid_all.bin",
            [
                0x0E,
                0x10, 0x27, 0x00, 0x00, 0xFF, 0x87, 0x8B, 0x01, // legacy DateTime
                0x64, 0x00, 0x90, 0x01, // SmallDateTime
                0x50, 0xC3, 0x0B, 0x00, // Date
                0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x00, 0x00, 0x00, // Time scale=7 + units
                0x50, 0xC3, 0x0B, 0x00, 0x2C, 0x01, // DateTime2 day + DTO offset
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, // Guid
            ]);

        // Mode 3 (0x07 / 0x03): TdsRequestWriter -> MsSqlRowDecoder round-trip across ALL CLR types
        var sweep1 = new byte[128];
        sweep1[0] = 0x07;
        for (var i = 1; i < sweep1.Length; i++)
        {
            sweep1[i] = (byte)(i * 37 + 11);
        }

        WriteSeed(dir, "rt_all16_sweep1.bin", sweep1);

        var sweep2 = new byte[128];
        Array.Fill(sweep2, (byte)0xFF);
        sweep2[0] = 0x07;
        WriteSeed(dir, "rt_all16_sweep2_extremes.bin", sweep2);

        // PLP large string (16), large byte[] (17), sbyte (18), TimeSpan (19)
        WriteSeed(dir, "rt_plp_and_extra_types.bin",
            [0x03, 3, 16, 17, 5, 17, 23, 0x5A, 18, 0x80, 19, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00]);

        // Int128 (20), decimal (7), DateTimeOffset (12), Unicode string w/ surrogates (13)
        WriteSeed(dir, "rt_int128_dec_dto_unicode.bin",
            [
                0x03, 3,
                20, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 1,
                7, 0x39, 0x30, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D,
                12, 0x10, 0x27, 0x00, 0x00, 0x00, 0x10, 0x20, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
                13, 10, 65, 130, 210, 245, 246, 20, 150, 220, 250, 10,
            ]);
    }

    private static void GenerateAdoNetSeeds(string dir)
    {
        // Format: [header][opCountMod7][op, profile, arg1, arg2]...
        // op % 10: 0=CmdReader, 1=CmdScalar, 2=CmdNonQuery, 3=Prepared, 4=BatchReader,
        //          5=BatchNonQuery/Scalar, 6=BatchPrepared, 7=Tx, 8=CancelTimeout, 9=Params+TypeConv

        // 01: Reader across all behaviors & multi-result sets (explicit open)
        WriteSeed(dir, "01_reader_behaviors_multi.bin",
            [0x77, 0x02, 0, 2, 0x18, 0x00, 0, 2, 0x19, 0x41, 0, 2, 0x1A, 0x00, 0, 2, 0x1C, 0x00]);

        // 02: Reader over all 24 TDS types (IntN, FloatN, MoneyN, DateTimeN, DecimalN, Xml, Json, Udt) + NBC+PLP
        WriteSeed(dir, "02_reader_all_types_and_plp.bin",
            [0x67, 0x01, 0, 3, 0x18, 0x00, 0, 16, 0x18, 0x00, 0, 19, 0x18, 0x00]);

        // 03: Command ExecuteScalar & ExecuteNonQuery (DML fast path, OUTPUT, multi-stmt, named params)
        WriteSeed(dir, "03_scalar_and_nonquery_routing.bin",
            [0x57, 0x03, 1, 0, 0x00, 0x00, 2, 4, 0x00, 0x00, 2, 4, 0x01, 0x00, 2, 17, 0x02, 0x00, 2, 17, 0x03, 0x40]);

        // 04: Auto-open connections (autoOpenForCommands: true) across Reader/Scalar/NonQuery/Batch
        WriteSeed(dir, "04_auto_open_commands.bin",
            [0xF7, 0x02, 0, 0, 0x18, 0x00, 1, 3, 0x01, 0x00, 2, 4, 0x00, 0x00, 4, 2, 0x02, 0x00]);

        // 05: Prepared command lifecycle: prepare, reuse, CommandText invalidation, type fallback, early conn close
        WriteSeed(dir, "05_prepared_command_lifecycle.bin",
            [0x65, 0x02, 3, 0, 0x00, 0x00, 3, 0, 0x0A, 0x40, 3, 0, 0x14, 0x00, 3, 0, 0x20, 0x00]);

        // 06: MsSqlDbBatch ExecuteReaderAsync: multi-command NextResult, mid-batch error, early close, SingleResult
        WriteSeed(dir, "06_batch_reader_multi_and_err.bin",
            [0x53, 0x02, 4, 0, 0x62, 0x00, 4, 2, 0x62, 0x05, 4, 0, 0x6B, 0x01, 4, 0, 0x72, 0x42]);

        // 07: MsSqlDbBatch ExecuteNonQueryAsync, ExecuteScalarAsync, empty batch
        WriteSeed(dir, "07_batch_nonquery_scalar.bin",
            [0x77, 0x02, 5, 17, 0x00, 0x00, 5, 17, 0x02, 0x00, 5, 0, 0x12, 0x00, 5, 2, 0x13, 0x00]);

        // 08: MsSqlDbBatch PrepareAsync + PreparedBatchState reuse & mutations
        WriteSeed(dir, "08_batch_prepared_mutations.bin",
            [0x67, 0x02, 6, 0, 0x00, 0x00, 6, 0, 0x01, 0x00, 6, 0, 0x02, 0x00, 6, 0, 0x03, 0x00]);

        // 09: MsSqlDbTransaction commit, rollback, uncommitted dispose, batch in tx, unsupported isolation
        WriteSeed(dir, "09_transaction_lifecycle.bin",
            [0x67, 0x03, 7, 0, 0x00, 0x00, 7, 0, 0x05, 0x00, 7, 0, 0x09, 0x00, 7, 0, 0x0D, 0x00, 7, 6, 0x02, 0x00]);

        // 10: Command Cancel(), Batch Cancel(), CommandTimeout, mid-read attention
        WriteSeed(dir, "10_cancel_timeout_attention.bin",
            [0x12, 0x02, 8, 11, 0x00, 0x00, 8, 11, 0x05, 0x02, 8, 11, 0x0A, 0x00, 8, 0, 0x0F, 0x00]);

        // 11: Parameters & ApexDbTypeConverter & ExtractParameterNames (named, Unicode, >128, mixed)
        WriteSeed(dir, "11_parameters_type_converter.bin",
            [0x77, 0x03, 9, 0, 0x43, 0x04, 9, 0, 0x45, 0x0C, 9, 0, 0x46, 0x16, 9, 0, 0x47, 0x0F, 9, 0, 0x48, 0x14, (byte)'@', (byte)'p']);

        // 12: Server errors (non-fatal sev 16, mid-result error, deadlock, fatal sev 20, truncation, bad header)
        WriteSeed(dir, "12_error_translation_and_eviction.bin",
            [0x44, 0x04, 0, 6, 0x18, 0x00, 0, 7, 0x18, 0x00, 1, 9, 0x00, 0x00, 2, 12, 0x00, 0x00, 0, 14, 0x18, 0x00, 1, 15, 0x00, 0x00]);

        // 13: Small 1-byte chunking + 16-byte server packets across mixed ADO.NET ops
        WriteSeed(dir, "13_tiny_framing_mixed_ops.bin",
            [0x00, 0x02, 0, 3, 0x18, 0x00, 3, 16, 0x02, 0x40, 4, 18, 0x62, 0x00, 7, 10, 0x01, 0x00]);

        // 14: Unpooled named parameters + prepared named parameters + GetBytes/GetChars boundaries
        WriteSeed(dir, "14_unpooled_named_and_getbytes.bin",
            [0x77, 0x02, 0, 19, 0x19, 0x41, 0, 19, 0x1A, 0x45, 3, 0, 0x02, 0x40, 4, 19, 0x62, 0x42]);
    }

    private static void GenerateSubmachinesSeeds(string dir)
    {
        // Mode 0 (control % 3 == 0): MsSqlCursor & LeaseCursor
        WriteSeed(dir, "m0_cursor_basic_multipage.bin",
            [0x00, 0x77, 0x02, 1, 2, 0x05, 2, 3, 4, 0, 3, 0x00, 3, 4, 5, 2, 4, 0x01, 0, 1, 7]);
        WriteSeed(dir, "m0_cursor_edge_fetch_and_counts.bin",
            [0x03, 0x11, 0x02, 1, 0, 0x08, 0, 1, 7, 1, 1, 0x03, 2, 3, 7, 1, 6, 0x02, 7, 2, 0]);
        WriteSeed(dir, "m0_cursor_early_lease_stmt_dispose.bin",
            [0x06, 0x55, 0x02, 1, 2, 0x20, 3, 3, 3, 1, 2, 0x60, 3, 3, 3, 1, 2, 0xE0, 3, 3, 3]);
        WriteSeed(dir, "m0_cursor_empty_nbc_errors.bin",
            [0x00, 0x44, 0x03, 0, 2, 0x00, 3, 3, 3, 4, 3, 0x00, 3, 3, 3, 6, 2, 0x00, 3, 3, 3, 7, 2, 0x00, 3, 3, 3]);

        // Mode 1 (control % 3 == 1): Routing, ResultReader, RETURNVALUE/ENVCHANGE
        // subMode = (control >> 2) & 3 => control=0x01 (sub0), 0x05 (sub1), 0x09 (sub2), 0x0D (sub3)
        WriteSeed(dir, "m1_routing_structured_valid.bin",
            [0x71, 0x63, 0x01, 0x99, 0x05, 11, (byte)'s', (byte)'q', (byte)'l', (byte)'2', (byte)'.', (byte)'d', (byte)'b', (byte)'.', (byte)'l', (byte)'o', (byte)'c']);
        WriteSeed(dir, "m1_routing_structured_edge.bin",
            [0x71, 0x7B, 0x08, 0x00, 0x00, 4, (byte)'h', (byte)'o', (byte)'s', (byte)'t', 0x31, 0x99, 0x05, 5, 0x41, 0x00, 0x42, 0x00, 0x43]);
        WriteSeed(dir, "m1_routing_raw_login.bin",
            Prepend(0x75, BuildLoginResponseStream(includeRouting: true, includeFedAuthAck: true)));
        WriteSeed(dir, "m1_result_reader_rich.bin",
            Prepend(0x79, Prepend(0x07, BuildRichTokenStream())));
        WriteSeed(dir, "m1_result_reader_nbc_plp.bin",
            Prepend(0x09, Prepend(0x11, BuildNbcAndPlpStream())));
        WriteSeed(dir, "m1_result_reader_error_info.bin",
            Prepend(0x49, Prepend(0x03, BuildErrorAndInfoStream())));
        WriteSeed(dir, "m1_result_reader_multi_done.bin",
            Prepend(0x79, Prepend(0x0F, BuildMultiDoneStream())));
        WriteSeed(dir, "m1_direct_envchange_routing.bin",
            Prepend(0x0D, BuildRoutingEnvChangeBody("route.sql.internal", 1434).AsSpan(1)));
        WriteSeed(dir, "m1_direct_returnvalue_handle.bin",
            Prepend(0x0D, BuildRawReturnValueBody(42)));

        // Mode 2 (control % 3 == 2): TdsQueryParser reuse + SQL Lexer
        // bit 2 set (0x06, 0x07) => TdsQueryParser reuse; bit 2 clear (0x02) => SQL Lexer
        WriteSeed(dir, "m2_query_parser_reuse_rich.bin",
            Prepend(0x3E, [.. BuildRichTokenStream(), .. BuildNbcAndPlpStream()]));
        WriteSeed(dir, "m2_query_parser_reuse_nonquery.bin",
            Prepend(0x7F, [.. BuildMultiDoneStream(), .. BuildErrorAndInfoStream()]));
        WriteSeed(dir, "m2_query_parser_reuse_alltypes.bin",
            Prepend(0x0E, [.. BuildAllScalarTypesStream(), .. BuildPreparedReturnValueStream(19)]));

        WriteSeed(dir, "m2_lexer_basic_dml.bin",
            Prepend(0x02, "INSERT INTO [dbo].[t]]1] ([a;b]) VALUES (N'O''Brien; -- not comment')"u8));
        WriteSeed(dir, "m2_lexer_multi_statement.bin",
            Prepend(0x02, "UPDATE [t] SET [v] = 1; DELETE FROM [t]"u8));
        WriteSeed(dir, "m2_lexer_output_and_comments.bin",
            Prepend(0x02, "-- lead\n/* block */ DELETE FROM [t] OUTPUT deleted.id WHERE id = @id"u8));
        WriteSeed(dir, "m2_lexer_structured_clean.bin",
            [0x02, 0x00, 0x00, 0x01, 0x02, 0x01]);
        WriteSeed(dir, "m2_lexer_structured_single.bin",
            [0x02, 0x02, 0x01, 0x02, 0x00, 0x01]);
    }

    private static void GeneratePoolChaosSeeds(string dir)
    {
        // Format: [header][poolCfg][workerCountMod5][opsMod6][timeoutMsMod21][workerScripts: workerCount * ops * 3]
        // 01: 3 workers, MaxSize=1, unlimited queue, mixed queries/readers/streams/leases
        WriteSeed(dir, "01_high_contention_max1.bin",
            [
                0xF7, 0x00, 0x01, 0x02, 0x05,
                0, 0, 0, 2, 11, 1, 4, 11, 5, 5, 0, 0, 7, 11, 0,
                1, 5, 1, 3, 2, 1, 6, 0, 0, 8, 11, 1, 9, 11, 2,
                2, 11, 0, 5, 11, 9, 6, 8, 3, 7, 0, 1, 10, 0, 1,
            ]);

        // 02: 4 workers, MaxSize=2, WaitQueue=2, AcquisitionTimeout enabled, async yields
        WriteSeed(dir, "02_waitqueue_and_acq_timeout.bin",
            [
                0xC4, 0x19, 0x02, 0x01, 0x00,
                0, 11, 0, 2, 11, 0, 9, 11, 1, 8, 11, 1,
                1, 6, 0, 3, 2, 0, 6, 0, 2, 5, 11, 8,
                2, 9, 0, 4, 11, 1, 7, 11, 3, 0, 0, 1,
                3, 12, 0, 2, 13, 0, 11, 11, 0, 10, 0, 1,
            ]);

        // 03: 4 workers, MaxSize=2, Expiration + CleanerTimer + TimeProvider advance + CleanAsync
        WriteSeed(dir, "03_expiration_cleaner_storm.bin",
            [
                0xA3, 0x61, 0x02, 0x01, 0x05,
                10, 0, 1, 0, 0, 0, 10, 0, 1, 5, 11, 0,
                2, 11, 1, 10, 0, 1, 6, 0, 1, 7, 11, 1,
                4, 2, 5, 8, 11, 0, 10, 0, 1, 3, 2, 1,
                9, 11, 2, 1, 5, 1, 11, 11, 0, 10, 0, 1,
            ]);

        // 04: Fatal errors (sev 20, truncation, corrupt token, bad header, unexpected tx) under contention
        WriteSeed(dir, "04_fatal_faults_and_eviction.bin",
            [
                0x92, 0x01, 0x02, 0x02, 0x05,
                0, 9, 0, 2, 12, 0, 3, 13, 0, 4, 14, 0, 0, 15, 0,
                1, 9, 1, 5, 9, 0, 6, 8, 0, 7, 12, 0, 8, 9, 1,
                2, 14, 1, 9, 11, 2, 6, 6, 0x81, 0, 0, 0, 10, 0, 0,
                3, 15, 0, 2, 11, 0xD0, 11, 11, 0, 5, 11, 9, 1, 0, 0,
            ]);

        // 05: Shared-lease MsSqlCommandGate + early lease disposal with active child readers/cursors/tx
        WriteSeed(dir, "05_command_gate_and_early_lease_dispose.bin",
            [
                0xB5, 0x02, 0x01, 0x02, 0x05,
                8, 11, 1, 7, 11, 0, 7, 11, 1, 8, 9, 1, 6, 0, 3,
                8, 2, 0, 5, 11, 8, 7, 2, 2, 11, 11, 0, 8, 12, 1,
                7, 11, 3, 8, 6, 1, 6, 8, 3, 5, 0, 9, 9, 11, 3,
            ]);

        // 06: Concurrent pool.DisposeAsync() mid-storm!
        WriteSeed(dir, "06_concurrent_dispose_mid_storm.bin",
            [
                0xD3, 0xB9, 0x03, 0x02, 0x02,
                0, 11, 0, 2, 11, 1, 8, 11, 1, 5, 11, 0, 6, 0, 0,
                1, 9, 0, 3, 2, 0, 7, 11, 1, 9, 11, 2, 10, 0, 1,
                4, 11, 5, 6, 8, 3, 11, 11, 0, 2, 12, 0, 0, 0, 0,
                5, 11, 8, 8, 2, 0, 7, 0, 3, 9, 11, 1, 3, 13, 0,
                2, 14, 0, 4, 2, 1, 6, 0, 2, 0, 15, 0, 1, 5, 1,
            ]);

        // 07: MaximumWaitQueueSize = 0 (immediate wait-queue full rejection under 6 workers, MaxSize=1)
        WriteSeed(dir, "07_zero_waitqueue_6workers.bin",
            [
                0x80, 0x04, 0x04, 0x00, 0x05,
                0, 0, 0, 2, 11, 0, 5, 0, 0,
                1, 0, 1, 3, 2, 1, 6, 0, 0,
                4, 11, 1, 7, 11, 0, 8, 11, 1,
                9, 11, 2, 10, 0, 1, 11, 11, 0,
                0, 9, 0, 2, 6, 0, 5, 11, 8,
                1, 12, 0, 6, 8, 3, 7, 11, 1,
            ]);
    }

    private static void GenerateTlsFramingWriterSeeds(string dir)
    {
        // Mode 0 (bit 0 == 0): TdsTlsHandshakeStream
        // subMode 0/1: Happy-path round-trip (empty & mid-buffer SwitchToRaw, multi-packet, sync/async, leaveInnerOpen, dispose sync/async)
        WriteSeed(dir, "m0_rt_sync_empty_switch.bin",
            [0x00, 0x00, 0x00, 0x01, 0x02, 0x06, 0x02, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46]);
        WriteSeed(dir, "m0_rt_async_midbuf_multipkt.bin",
            [0xF8, 0x04, 0x05, 0x00, 0x01, 0x17, 0x03, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
        WriteSeed(dir, "m0_rt_max_pkt32767_async_dispose.bin",
            [0x70, 0x08, 0x08, 0x07, 0x07, 0x08, 0x01, 0xDE, 0xAD, 0xBE, 0xEF]);
        WriteSeed(dir, "m0_rt_arbitrary_pktsize_1byte_chunks.bin",
            [0xCE, 0x80, 0x35, 0x02, 0x80, 0x01, 0x02, 0x00, 0x00, 0x07, 0x02, 0xAA, 0xBB, 0xCC]);

        // subMode 2 (control = 0x04 | flags): Fault-injection (EOF, IO, Cancel, BadType, BadLen, TooManyEmpty)
        WriteSeed(dir, "m0_fault_eof_midpayload_sync.bin",
            [0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x20, 0x05, 0xAA, 0xBB, 0xCC]);
        WriteSeed(dir, "m0_fault_eof_midheader_async.bin",
            [0x5C, 0x04, 0x01, 0x00, 0x01, 0x01, 0x10, 0x20, 0x03, 0x11, 0x22, 0x33]);
        WriteSeed(dir, "m0_fault_io_midpayload_async.bin",
            [0x4C, 0x02, 0x02, 0x01, 0x00, 0x01, 0x20, 0x30, 0x07, 0x99, 0x88, 0x77]);
        WriteSeed(dir, "m0_fault_cancel_midpayload.bin",
            [0x54, 0x03, 0x00, 0x02, 0x00, 0x01, 0x18, 0x28, 0x04, 0x55, 0x66]);
        WriteSeed(dir, "m0_fault_bad_type_and_len.bin",
            [0x14, 0x00, 0x07, 0x03, 0x00, 0x00, 0x10, 0x10, 0x03]);
        WriteSeed(dir, "m0_fault_len_32768.bin",
            [0x44, 0x00, 0x03, 0x04, 0x00, 0x00, 0x10, 0x10, 0x03]);
        WriteSeed(dir, "m0_fault_too_many_empty.bin",
            [0x5C, 0x00, 0x07, 0x05, 0x00, 0x01, 0x10, 0x10, 0x00]);

        // subMode 3 (control = 0x06 | flags): Adversarial raw wire + packetSize 32768
        var preLoginWire = TdsPacketFramer.Frame("hello-tls-raw-wire"u8, TdsMessageType.PreLogin, 16);
        WriteSeed(dir, "m0_raw_wire_scripted_ops.bin",
            [0x06, 0x0F, 0x01, 0x01, 0x06, 0, 12, 2, 8, 4, 16, 6, 16, 7, 0, 8, 0, 9, 1, 0, 4, .. preLoginWire]);
        WriteSeed(dir, "m0_raw_wire_leaveopen_async.bin",
            [0x1E, 0x00, 0x00, 0x00, 0x05, 1, 5, 3, 7, 8, 0, 5, 4, 9, 0, .. preLoginWire]);

        // Mode 1 (bit 0 == 1): TdsPacketWriter IValueTaskSource & TdsRequestWriter
        // subMode 0 (control = 0x01 | flags): TdsPacketWriter IValueTaskSource contract + contention
        WriteSeed(dir, "m1_writer_sync_vts_flush.bin",
            [0x11, 0x00, 0x05, 0x00, 0x00, 0x10, 0x08, 0x01, 0x85, 0x10, 0x02, 0x00, 0x01, 0x03, 0x20, 0x18, 0x04, 0x02, 0x41, 0x42]);
        WriteSeed(dir, "m1_writer_sync_vts_skipflush.bin",
            [0x19, 0x04, 0x04, 0x01, 0x00, 0x40, 0x09, 0x00, 0x80, 0x12, 0x03, 0x00, 0x02, 0x04, 0x10, 0xDE, 0xAD]);

        // subMode 1..3 (control = 0x03 | flags): TdsRequestWriter adversarial encoding
        // 1) Named parameters via ExtractParameterNames (Unicode, missing @, duplicates) + JsonDocument/JsonElement + extremes
        WriteSeed(dir, "m1_req_named_json_extremes.bin",
            [
                0xA3, 0xFF, 0x0A, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0B,
                .. "SELECT @dup"u8,
                9, 0, 9, 1, 10, 1, 11, 1, 16, 1, 17, 1, 18, 2, 18, 3, 21, 1, 22, 3, 0, 0,
            ]);
        // 2) > 64 parameters (up to 128!) unnamed + ArrayPool definitions + stackalloc @P65..@P128
        WriteSeed(dir, "m1_req_over64_params_unnamed.bin",
            [0x0B, 0x60, 0x20, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, .. "SELECT 1"u8, 5, 1, 9, 4, 10, 0, 18, 2, 21, 0, 22, 2]);
        // 3) > 64 parameters with direct weird Unicode & duplicate names + PLP strings/bytes
        WriteSeed(dir, "m1_req_over64_weird_unicode_plp.bin",
            [0x0F, 0xE5, 0x3F, 0x02, 0x00, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0x0A, .. "SELECT @P1"u8, 10, 0x0F, 11, 0x01, 12, 0x01, 21, 0x01, 22, 0x01]);
        // 4) Extra-length parameterNames + mismatched definitions + 0 parameters
        WriteSeed(dir, "m1_req_zero_params_mismatch.bin",
            [0x13, 0xA2, 0x00, 0x04, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, .. "SELECT 1"u8]);
        WriteSeed(dir, "m1_req_extra_names_varbinary_nulls.bin",
            [0x05, 0x23, 0x05, 0x04, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, .. "SELECT 1"u8, 0, 0, 0, 1, 0, 2, 9, 5, 19, 1, 20, 1]);
    }

    private static void GeneratePipelinePoolAzureSeeds(string dir)
    {
        // Mode 0 (bit 0 == 0): Synthetic SqlPipelinePool adversarial chaos
        // scenario = (control >> 1) & 0x07
        // 0: Partial startup failure + leak verification (with & without ignoreCancel / throwOnDispose)
        WriteSeed(dir, "m0_s0_startup_fail_basic.bin",
            [0x00, 0xFF, 0xFF, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x00, 0x02, 0x01, 0x01]);
        WriteSeed(dir, "m0_s0_startup_fail_ignorecancel_throw.bin",
            [0x70, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x03, 0x02, 0x00]);

        // 1: Stalled PrepareAsync + concurrent pool.DisposeAsync()
        WriteSeed(dir, "m0_s1_stalled_prepare_dispose.bin",
            [0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x02, 0x01, 0x01]);
        WriteSeed(dir, "m0_s1_stalled_prepare_all_slots.bin",
            [0x72, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x03, 0x00, 0x00]);

        // 2: Slow unusable.DisposeAsync() while newly installed replacement immediately dies
        WriteSeed(dir, "m0_s2_slow_dispose_replacement_dies.bin",
            [0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        WriteSeed(dir, "m0_s2_slow_dispose_single_slot_hole.bin",
            [0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        // 3+: Full concurrent chaos storm (all 14 ops, prepared holes/repair, kills, mid-storm dispose)
        WriteSeed(dir, "m0_s3_chaos_storm_full_ops.bin",
            [
                0x66,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0x02, 0x02, 0x03, // 3 conns, 4 workers, 6 ops/worker
                3, 2, 0, 0, 1, 1, 2, 2, 4, 0, 5, 1,
                3, 0, 6, 1, 7, 2, 8, 2, 9, 2, 10, 2,
                11, 0, 12, 4, 12, 1, 6, 0, 11, 1, 13, 0,
                0, 0xC0, 3, 2, 12, 2, 11, 2, 8, 1, 13, 1,
            ]);
        WriteSeed(dir, "m0_s4_chaos_midstorm_dispose_throws.bin",
            [
                0xF8,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0x01, 0x03, 0x02, // 2 conns, 5 workers, 5 ops/worker
                3, 0, 11, 0, 4, 0, 8, 1, 13, 0,
                3, 2, 12, 1, 6, 2, 9, 1, 10, 1,
                0, 1, 1, 2, 2, 2, 11, 1, 7, 0,
                12, 2, 3, 1, 5, 1, 8, 2, 13, 0,
                11, 0, 12, 0, 6, 0, 4, 1, 2, 1,
            ]);

        // Mode 1 (bit 0 == 1): AzureTokenAuthenticationProvider (MsSql / Pg / MySql)
        // 1) All 3 drivers, default(AccessToken) & whitespace tokens
        WriteSeed(dir, "m1_az_default_empty_tokens.bin", [0x97, 0x00, 0x00, 0x01, 0x00, 0x02]);
        // 2) Pg + MySql whitespace claims & percent-encoded %20 xms_mirid fallback to management token
        WriteSeed(dir, "m1_az_whitespace_xms_fallback.bin", [0xDF, 0x00, 0x04, 0x06, 0x00, 0x01, 0x01, 0x0C, .. "ok@contoso.com"u8]);
        // 3) > 1024 byte JSON payload + concurrent callers + async yield + management token
        WriteSeed(dir, "m1_az_large_jwt_over1024_concurrent.bin", [0x9B, 0x00, 0x05, 0x03, 0x00, 0x40, 0x04]);
        // 4) Malformed JWT '.' splits & invalid Base64Url & deep JSON nesting
        WriteSeed(dir, "m1_az_malformed_jwt_deep_nesting.bin", [0x1F, 0x00, 0x02, 0x03, 0x00, 0x0A, 0x03]);
        // 5) Throwing GetTokenAsync + cancellation + explicit whitespace Username validation
        WriteSeed(dir, "m1_az_throwing_cancel_explicit_user.bin", [0xFF, 0x01, 0x06, 0x04, 0x03, 0x00, 0x05, .. "user@contoso.com"u8]);
        // 6) Raw fuzz JWT token string
        WriteSeed(dir, "m1_az_raw_fuzz_token.bin", [0x8B, 0x00, 0x02, 0x02, 0x00, 0x80, 0x18, .. "a.eyJ1cG4iOiJ4In0.b"u8]);
    }

    // --- Wire payload builders ---

    private static byte[] Prepend(byte control, ReadOnlySpan<byte> payload)
    {
        var result = new byte[1 + payload.Length];
        result[0] = control;
        payload.CopyTo(result.AsSpan(1));
        return result;
    }

    private static byte[] Repeat(byte[] chunk, int count)
    {
        var result = new byte[chunk.Length * count];
        for (var i = 0; i < count; i++)
        {
            chunk.CopyTo(result, i * chunk.Length);
        }

        return result;
    }

    private static byte[] BuildDoneOnly(ushort status = 0, long rowCount = 0)
    {
        ArrayBufferWriter<byte> w = new();
        WriteDone(w, status, 0xC1, rowCount);
        return w.WrittenSpan.ToArray();
    }

    private static void WriteDone(ArrayBufferWriter<byte> w, ushort status, ushort cmd, long count, byte token = TdsTokenType.Done)
    {
        w.WriteByte(token);
        w.WriteUInt16LittleEndian(status);
        w.WriteUInt16LittleEndian(cmd);
        w.WriteInt64LittleEndian(count);
    }

    private static void WriteColumn(ArrayBufferWriter<byte> w, string name, byte type, ReadOnlySpan<byte> typeInfo = default)
    {
        w.WriteUInt32LittleEndian(0);
        w.WriteUInt16LittleEndian(1);
        w.WriteByte(type);
        w.Write(typeInfo);
        w.WriteBVarChar(name);
    }

    private static byte[] CharInfo(ushort maxLen, uint collationInfo = 0x00D0_0409, byte sortId = 0x34)
    {
        var b = new byte[7];
        BinaryPrimitives.WriteUInt16LittleEndian(b, maxLen);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(2), collationInfo);
        b[6] = sortId;
        return b;
    }

    private static byte[] BuildInfoBody(int number, byte state, byte severity, string message, string server, string proc, bool line32)
    {
        ArrayBufferWriter<byte> b = new();
        b.WriteInt32LittleEndian(number);
        b.WriteByte(state);
        b.WriteByte(severity);
        b.WriteUInt16LittleEndian(checked((ushort)message.Length));
        b.WriteUtf16(message);
        b.WriteBVarChar(server);
        b.WriteBVarChar(proc);
        if (line32)
        {
            b.WriteInt32LittleEndian(12);
        }
        else
        {
            b.WriteUInt16LittleEndian(12);
        }

        return b.WrittenSpan.ToArray();
    }

    private static byte[] BuildEnvChangeBody(byte type, string newVal, string oldVal)
    {
        ArrayBufferWriter<byte> b = new();
        b.WriteByte(type);
        b.WriteBVarChar(newVal);
        b.WriteBVarChar(oldVal);
        return b.WrittenSpan.ToArray();
    }

    private static byte[] BuildRoutingEnvChangeBody(string host, ushort port)
    {
        ArrayBufferWriter<byte> routing = new();
        routing.WriteByte(0); // TCP
        routing.WriteUInt16LittleEndian(port);
        routing.WriteUInt16LittleEndian(checked((ushort)host.Length));
        routing.WriteUtf16(host);

        ArrayBufferWriter<byte> b = new();
        b.WriteByte(TdsEnvironmentChange.Routing);
        b.WriteUInt16LittleEndian(checked((ushort)routing.WrittenCount));
        b.Write(routing.WrittenSpan);
        b.WriteUInt16LittleEndian(0);
        return b.WrittenSpan.ToArray();
    }

    private static byte[] BuildRichTokenStream()
    {
        ArrayBufferWriter<byte> w = new();
        var infoBody = BuildInfoBody(5701, 2, 0, "Changed database context to 'app'.", "sql1", "", line32: true);
        w.WriteByte(TdsTokenType.Info);
        w.WriteUInt16LittleEndian(checked((ushort)infoBody.Length));
        w.Write(infoBody);

        var envBody = BuildEnvChangeBody(TdsEnvironmentChange.Database, "app", "master");
        w.WriteByte(TdsTokenType.EnvironmentChange);
        w.WriteUInt16LittleEndian(checked((ushort)envBody.Length));
        w.Write(envBody);

        // Result set 1: 2 columns, 3 rows
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.WriteUInt16LittleEndian(2);
        WriteColumn(w, "id", TdsDataType.Int4);
        WriteColumn(w, "name", TdsDataType.NVarChar, CharInfo(200));

        for (var i = 1; i <= 3; i++)
        {
            w.WriteByte(TdsTokenType.Row);
            w.WriteInt32LittleEndian(i);
            var s = Encoding.Unicode.GetBytes($"row_{i}");
            w.WriteUInt16LittleEndian(checked((ushort)s.Length));
            w.Write(s);
        }

        WriteDone(w, (ushort)(TdsDoneStatus.More | TdsDoneStatus.Count), 0xC1, 3);

        // Result set 2: 1 column, 1 row
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.WriteUInt16LittleEndian(1);
        WriteColumn(w, "flag", TdsDataType.BitN, [1]);
        w.WriteByte(TdsTokenType.Row);
        w.WriteByte(1);
        w.WriteByte(1);
        WriteDone(w, (ushort)TdsDoneStatus.Count, 0xC1, 1);

        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildNbcAndPlpStream()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteByte(TdsTokenType.ColumnMetadata);
        w.Write(BuildNbcPlpMetadataAndRow(includeRowToken: true));
        WriteDone(w, (ushort)TdsDoneStatus.Count, 0xC1, 1);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildNbcPlpMetadataAndRow(bool includeRowToken = false)
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteUInt16LittleEndian(3);
        WriteColumn(w, "c0", TdsDataType.IntN, [4]);
        WriteColumn(w, "c1", TdsDataType.NVarChar, CharInfo(ushort.MaxValue));
        WriteColumn(w, "c2", TdsDataType.BigVarBinary, [0xFF, 0xFF]);

        if (includeRowToken)
        {
            w.WriteByte(TdsTokenType.NbcRow);
        }

        // NBCROW body: bitmap = 0x01 (c0 is NULL)
        w.WriteByte(0x01);
        // c1: known-length 2-chunk PLP
        var p1 = Encoding.Unicode.GetBytes("hello ");
        var p2 = Encoding.Unicode.GetBytes("world");
        w.WriteUInt64LittleEndian(checked((ulong)(p1.Length + p2.Length)));
        w.WriteUInt32LittleEndian(checked((uint)p1.Length));
        w.Write(p1);
        w.WriteUInt32LittleEndian(checked((uint)p2.Length));
        w.Write(p2);
        w.WriteUInt32LittleEndian(0);
        // c2: unknown-length PLP
        w.WriteUInt64LittleEndian(TdsRowCodec.UnknownPlpLength);
        w.WriteUInt32LittleEndian(4);
        w.Write((ReadOnlySpan<byte>)[0xDE, 0xAD, 0xBE, 0xEF]);
        w.WriteUInt32LittleEndian(0);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildAllScalarTypesStream()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteByte(TdsTokenType.ColumnMetadata);
        var metaAndRow = BuildAllScalarMetadataAndRow();
        // BuildAllScalarMetadataAndRow has COLMETADATA body followed directly by raw ROW body (without 0xD1 token)
        TdsPayloadReader r = new(metaAndRow);
        _ = TdsTypeCodec.ReadColumns(ref r);
        w.Write(metaAndRow.AsSpan(0, r.Position));
        w.WriteByte(TdsTokenType.Row);
        w.Write(metaAndRow.AsSpan(r.Position));
        WriteDone(w, (ushort)TdsDoneStatus.Count, 0xC1, 1);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildAllScalarMetadataAndRow()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteUInt16LittleEndian(15);
        WriteColumn(w, "b", TdsDataType.BitN, [1]);
        WriteColumn(w, "i1", TdsDataType.Int1);
        WriteColumn(w, "i2", TdsDataType.Int2);
        WriteColumn(w, "i4", TdsDataType.Int4);
        WriteColumn(w, "i8", TdsDataType.Int8);
        WriteColumn(w, "f4", TdsDataType.Float4);
        WriteColumn(w, "f8", TdsDataType.Float8);
        WriteColumn(w, "dec", TdsDataType.DecimalN, [17, 38, 2]);
        WriteColumn(w, "str", TdsDataType.NVarChar, CharInfo(8000));
        WriteColumn(w, "bin", TdsDataType.BigVarBinary, [0x40, 0x1F]);
        WriteColumn(w, "gid", TdsDataType.Guid, [16]);
        WriteColumn(w, "dt", TdsDataType.Date);
        WriteColumn(w, "tm", TdsDataType.Time, [7]);
        WriteColumn(w, "dt2", TdsDataType.DateTime2, [7]);
        WriteColumn(w, "dto", TdsDataType.DateTimeOffset, [7]);

        // Row body (no 0xD1 prefix)
        w.WriteByte(1);
        w.WriteByte(1);
        w.WriteByte(200);
        w.WriteInt16LittleEndian(-42);
        w.WriteInt32LittleEndian(12345);
        w.WriteInt64LittleEndian(9876543210L);
        w.WriteInt32LittleEndian(BitConverter.SingleToInt32Bits(1.5f));
        w.WriteInt64LittleEndian(BitConverter.DoubleToInt64Bits(-3.25));
        w.WriteByte(13);
        w.WriteByte(1);
        w.WriteInt32LittleEndian(12345);
        w.WriteInt32LittleEndian(0);
        w.WriteInt32LittleEndian(0);
        var txt = Encoding.Unicode.GetBytes("abc");
        w.WriteUInt16LittleEndian(checked((ushort)txt.Length));
        w.Write(txt);
        w.WriteUInt16LittleEndian(3);
        w.Write((ReadOnlySpan<byte>)[1, 2, 3]);
        w.WriteByte(16);
        w.Write((ReadOnlySpan<byte>)[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        w.WriteByte(3);
        w.WriteUInt24LittleEndian(new DateOnly(2026, 12, 26).DayNumber);
        w.WriteByte(5);
        w.WriteUInt40LittleEndian(new TimeOnly(12, 30, 0).Ticks);
        w.WriteByte(8);
        w.WriteUInt40LittleEndian(new TimeOnly(12, 30, 0).Ticks);
        w.WriteUInt24LittleEndian(new DateOnly(2026, 12, 26).DayNumber);
        w.WriteByte(10);
        w.WriteUInt40LittleEndian(new TimeOnly(12, 30, 0).Ticks);
        w.WriteUInt24LittleEndian(new DateOnly(2026, 12, 26).DayNumber);
        w.WriteInt16LittleEndian(-300);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildLegacyLobMetadataAndRow()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteUInt16LittleEndian(3);
        // TEXT: maxLen(4) + collation(5) + tableName(1 part)
        ArrayBufferWriter<byte> textInfo = new();
        textInfo.WriteInt32LittleEndian(1000);
        textInfo.Write((ReadOnlySpan<byte>)[0x09, 0x04, 0x00, 0x00, 0x00]);
        textInfo.WriteByte(1);
        textInfo.WriteUInt16LittleEndian(1);
        textInfo.WriteUtf16("t");
        WriteColumn(w, "txt", TdsDataType.Text, textInfo.WrittenSpan);

        // NTEXT
        WriteColumn(w, "ntxt", TdsDataType.NText, textInfo.WrittenSpan);

        // IMAGE: maxLen(4) + tableName(1 part)
        ArrayBufferWriter<byte> imgInfo = new();
        imgInfo.WriteInt32LittleEndian(1000);
        imgInfo.WriteByte(1);
        imgInfo.WriteUInt16LittleEndian(1);
        imgInfo.WriteUtf16("t");
        WriteColumn(w, "img", TdsDataType.Image, imgInfo.WrittenSpan);

        // Row body
        w.WriteByte(16); // pointer length
        w.Write(new byte[16]); // pointer
        w.Write(new byte[8]); // timestamp
        w.WriteInt32LittleEndian(4);
        w.Write("test"u8);

        w.WriteByte(0); // null ntext

        w.WriteByte(16);
        w.Write(new byte[16]);
        w.Write(new byte[8]);
        w.WriteInt32LittleEndian(3);
        w.Write((ReadOnlySpan<byte>)[0xAA, 0xBB, 0xCC]);

        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildXmlJsonUdtMetadataAndRow()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteUInt16LittleEndian(3);
        WriteColumn(w, "x", TdsDataType.Xml, [0]);
        WriteColumn(w, "j", TdsDataType.Json);

        ArrayBufferWriter<byte> udtInfo = new();
        udtInfo.WriteUInt16LittleEndian(100);
        udtInfo.WriteBVarChar("db");
        udtInfo.WriteBVarChar("dbo");
        udtInfo.WriteBVarChar("MyType");
        udtInfo.WriteUInt16LittleEndian(4);
        udtInfo.WriteUtf16("Asm1");
        WriteColumn(w, "u", TdsDataType.Udt, udtInfo.WrittenSpan);

        // XML PLP
        var xml = Encoding.Unicode.GetBytes("<a/>");
        w.WriteUInt64LittleEndian((ulong)xml.Length);
        w.WriteUInt32LittleEndian((uint)xml.Length);
        w.Write(xml);
        w.WriteUInt32LittleEndian(0);

        // JSON PLP
        var json = "{\"k\":1}"u8;
        w.WriteUInt64LittleEndian((ulong)json.Length);
        w.WriteUInt32LittleEndian((uint)json.Length);
        w.Write(json);
        w.WriteUInt32LittleEndian(0);

        // UDT PLP NULL
        w.WriteUInt64LittleEndian(ulong.MaxValue);

        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildNullableNumsMetadataAndRow()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteUInt16LittleEndian(6);
        WriteColumn(w, "i1", TdsDataType.IntN, [1]);
        WriteColumn(w, "i2", TdsDataType.IntN, [2]);
        WriteColumn(w, "i4", TdsDataType.IntN, [4]);
        WriteColumn(w, "i8", TdsDataType.IntN, [8]);
        WriteColumn(w, "f4", TdsDataType.FloatN, [4]);
        WriteColumn(w, "f8", TdsDataType.FloatN, [8]);

        w.WriteByte(1);
        w.WriteByte(7);
        w.WriteByte(2);
        w.WriteInt16LittleEndian(-7);
        w.WriteByte(4);
        w.WriteInt32LittleEndian(70000);
        w.WriteByte(8);
        w.WriteInt64LittleEndian(-7000000000L);
        w.WriteByte(4);
        w.WriteInt32LittleEndian(BitConverter.SingleToInt32Bits(3.5f));
        w.WriteByte(8);
        w.WriteInt64LittleEndian(BitConverter.DoubleToInt64Bits(9.25));
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildMoneyAndLegacyDatesMetadataAndRow()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteUInt16LittleEndian(6);
        WriteColumn(w, "m8", TdsDataType.Money);
        WriteColumn(w, "m4", TdsDataType.Money4);
        WriteColumn(w, "mn", TdsDataType.MoneyN, [8]);
        WriteColumn(w, "d8", TdsDataType.DateTime);
        WriteColumn(w, "d4", TdsDataType.DateTime4);
        WriteColumn(w, "dn", TdsDataType.DateTimeN, [4]);

        w.WriteInt32LittleEndian(0);
        w.WriteUInt32LittleEndian(10000);
        w.WriteInt32LittleEndian(50000);
        w.WriteByte(8);
        w.WriteInt32LittleEndian(0);
        w.WriteUInt32LittleEndian(25000);
        w.WriteInt32LittleEndian(100);
        w.WriteUInt32LittleEndian(300);
        w.WriteUInt16LittleEndian(100);
        w.WriteUInt16LittleEndian(90);
        w.WriteByte(4);
        w.WriteUInt16LittleEndian(200);
        w.WriteUInt16LittleEndian(120);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildCollatedStringsMetadataAndRow()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteUInt16LittleEndian(3);
        WriteColumn(w, "v1", TdsDataType.BigVarChar, CharInfo(50, 0x0409, 0));
        WriteColumn(w, "v2", TdsDataType.BigVarChar, CharInfo(50, TdsCollation.Utf8Flag | 0x0409, 0));
        WriteColumn(w, "v3", TdsDataType.NChar, CharInfo(10));

        w.WriteUInt16LittleEndian(3);
        w.Write((ReadOnlySpan<byte>)[0x80, 0x93, 0x94]);
        var u8 = Encoding.UTF8.GetBytes("hello €");
        w.WriteUInt16LittleEndian(checked((ushort)u8.Length));
        w.Write(u8);
        var u16 = Encoding.Unicode.GetBytes("hi");
        w.WriteUInt16LittleEndian(checked((ushort)u16.Length));
        w.Write(u16);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildLoginResponseStream(bool includeRouting, bool includeFedAuthAck)
    {
        ArrayBufferWriter<byte> w = new();

        var envDb = BuildEnvChangeBody(TdsEnvironmentChange.Database, "master", "master");
        w.WriteByte(TdsTokenType.EnvironmentChange);
        w.WriteUInt16LittleEndian(checked((ushort)envDb.Length));
        w.Write(envDb);

        var envPkt = BuildEnvChangeBody(TdsEnvironmentChange.PacketSize, "4096", "4096");
        w.WriteByte(TdsTokenType.EnvironmentChange);
        w.WriteUInt16LittleEndian(checked((ushort)envPkt.Length));
        w.Write(envPkt);

        if (includeRouting)
        {
            var route = BuildRoutingEnvChangeBody("redirect.example.com", 1434);
            w.WriteByte(TdsTokenType.EnvironmentChange);
            w.WriteUInt16LittleEndian(checked((ushort)route.Length));
            w.Write(route);
        }

        // LOGINACK
        ArrayBufferWriter<byte> ack = new();
        ack.WriteByte(1); // interface = TSQL
        ack.Write((ReadOnlySpan<byte>)[0x74, 0x00, 0x00, 0x04]); // TDS 7.4
        ack.WriteBVarChar("Microsoft SQL Server");
        ack.WriteByte(16);
        ack.WriteByte(0);
        ack.WriteUInt16BigEndian(1000);
        w.WriteByte(TdsTokenType.LoginAck);
        w.WriteUInt16LittleEndian(checked((ushort)ack.WrittenCount));
        w.Write(ack.WrittenSpan);

        if (includeFedAuthAck)
        {
            w.WriteByte(TdsTokenType.FeatureExtAck);
            w.WriteByte(TdsFeatureId.FedAuth);
            w.WriteUInt32LittleEndian(0);
            w.WriteByte(TdsFeatureId.JsonSupport);
            w.WriteUInt32LittleEndian(1);
            w.WriteByte(1);
            w.WriteByte(TdsFeatureId.Terminator);
        }

        WriteDone(w, 0, 0, 0);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildPreparedReturnValueStream(int handle)
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteByte(TdsTokenType.ReturnStatus);
        w.WriteInt32LittleEndian(0);
        w.WriteByte(TdsTokenType.ReturnValue);
        w.Write(BuildRawReturnValueBody(handle));
        WriteDone(w, 0, 0xE0, 0, TdsTokenType.DoneProc);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildRawReturnValueBody(int handle)
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteUInt16LittleEndian(0); // ordinal
        w.WriteBVarChar(string.Empty); // unnamed handle output param
        w.WriteByte(1); // output
        w.WriteUInt32LittleEndian(0);
        w.WriteUInt16LittleEndian(0);
        w.WriteByte(TdsDataType.IntN);
        w.WriteByte(4);
        w.WriteByte(4);
        w.WriteInt32LittleEndian(handle);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildErrorAndInfoStream()
    {
        ArrayBufferWriter<byte> w = new();
        var info = BuildInfoBody(50000, 1, 0, "Diagnostic info", "srv", "sp_test", line32: true);
        w.WriteByte(TdsTokenType.Info);
        w.WriteUInt16LittleEndian(checked((ushort)info.Length));
        w.Write(info);

        var err = BuildInfoBody(208, 1, 16, "Invalid object name 'missing'.", "srv", "sp_test", line32: true);
        w.WriteByte(TdsTokenType.Error);
        w.WriteUInt16LittleEndian(checked((ushort)err.Length));
        w.Write(err);

        WriteDone(w, (ushort)TdsDoneStatus.Error, 0xC1, 0);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildFedAuthInfo(string stsUrl, string spn)
    {
        var stsBytes = Encoding.Unicode.GetBytes(stsUrl);
        var spnBytes = Encoding.Unicode.GetBytes(spn);
        const uint headerSize = 4 + (2 * 9);
        ArrayBufferWriter<byte> b = new();
        b.WriteUInt32LittleEndian(2);
        b.WriteByte(0x01);
        b.WriteUInt32LittleEndian((uint)stsBytes.Length);
        b.WriteUInt32LittleEndian(headerSize);
        b.WriteByte(0x02);
        b.WriteUInt32LittleEndian((uint)spnBytes.Length);
        b.WriteUInt32LittleEndian(headerSize + (uint)stsBytes.Length);
        b.Write(stsBytes);
        b.Write(spnBytes);
        return b.WrittenSpan.ToArray();
    }

    private static byte[] BuildFedAuthInfoToken()
    {
        var body = BuildFedAuthInfo("https://login.microsoftonline.com/common", "https://database.windows.net/");
        ArrayBufferWriter<byte> w = new();
        w.WriteByte(TdsTokenType.FedAuthInfo);
        w.WriteUInt32LittleEndian((uint)body.Length);
        w.Write(body);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildSkippableTokensStream()
    {
        ArrayBufferWriter<byte> w = new();
        w.WriteByte(TdsTokenType.Order);
        w.WriteUInt16LittleEndian(2);
        w.WriteUInt16LittleEndian(1);

        w.WriteByte(TdsTokenType.TableName);
        w.WriteUInt16LittleEndian(3);
        w.Write((ReadOnlySpan<byte>)[1, 2, 3]);

        w.WriteByte(TdsTokenType.ColumnInfo);
        w.WriteUInt16LittleEndian(2);
        w.Write((ReadOnlySpan<byte>)[0, 0]);

        w.WriteByte(TdsTokenType.SessionState);
        w.WriteUInt32LittleEndian(4);
        w.Write((ReadOnlySpan<byte>)[1, 2, 3, 4]);

        w.WriteByte(TdsTokenType.FeatureExtAck);
        w.WriteByte(TdsFeatureId.JsonSupport);
        w.WriteUInt32LittleEndian(1);
        w.WriteByte(1);
        w.WriteByte(TdsFeatureId.Terminator);

        WriteDone(w, 0, 0, 0);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildMultiDoneStream()
    {
        ArrayBufferWriter<byte> w = new();
        WriteDone(w, (ushort)(TdsDoneStatus.More | TdsDoneStatus.Count), 0xC1, 1, TdsTokenType.DoneInProc);
        WriteDone(w, (ushort)(TdsDoneStatus.More | TdsDoneStatus.Count), 0xC5, 5, TdsTokenType.DoneProc);
        WriteDone(w, (ushort)TdsDoneStatus.Count, 0xC4, 2, TdsTokenType.Done);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildTransactionEnvChangeStream()
    {
        ArrayBufferWriter<byte> w = new();
        byte[] beginBody = [TdsEnvironmentChange.BeginTransaction, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
        w.WriteByte(TdsTokenType.EnvironmentChange);
        w.WriteUInt16LittleEndian((ushort)beginBody.Length);
        w.Write(beginBody);
        WriteDone(w, (ushort)TdsDoneStatus.InTransaction, 0xD4, 0);
        return w.WrittenSpan.ToArray();
    }

    private static byte[] BuildPreLoginWithNonce()
    {
        const int optionCount = 5;
        const int tableLen = optionCount * 5 + 1;
        var payload = new byte[tableLen + 6 + 1 + 1 + 1 + 32];
        var t = 0;
        var d = tableLen;

        void WriteOpt(byte id, int len)
        {
            payload[t++] = id;
            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(t), (ushort)d);
            t += 2;
            BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(t), (ushort)len);
            t += 2;
            d += len;
        }

        var vPos = d;
        WriteOpt(0x00, 6);
        payload[vPos] = 16;

        var ePos = d;
        WriteOpt(0x01, 1);
        payload[ePos] = (byte)TdsEncryptionLevel.On;

        var mPos = d;
        WriteOpt(0x04, 1);
        payload[mPos] = 1;

        var fPos = d;
        WriteOpt(0x06, 1);
        payload[fPos] = 1;

        var nPos = d;
        WriteOpt(0x07, 32);
        for (var i = 0; i < 32; i++)
        {
            payload[nPos + i] = (byte)i;
        }

        payload[t] = 0xFF;
        return payload;
    }
}
