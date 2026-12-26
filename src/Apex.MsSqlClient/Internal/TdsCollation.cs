using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;

namespace Apex.MsSqlClient.Internal;

internal readonly record struct TdsCollation(uint Info, byte SortId, int CodePage)
{
    internal const uint Utf8Flag = 0x0400_0000;

    internal int Lcid => checked((int)(Info & 0x000F_FFFF));

    internal bool IsUtf8 => (Info & Utf8Flag) != 0;
}

internal static class TdsCollationCodec
{
    private static readonly Encoding s_utf16 = new UnicodeEncoding(false, false, true);
    private static readonly Encoding s_utf8 = new UTF8Encoding(false, true);
    private static Encoding? s_cp932;
    private static Encoding? s_cp936;
    private static Encoding? s_cp949;
    private static Encoding? s_cp950;
    private static int s_codePagesRegistered;

    private const string Cp437 =
      "\u00C7\u00FC\u00E9\u00E2\u00E4\u00E0\u00E5\u00E7\u00EA\u00EB\u00E8\u00EF\u00EE\u00EC\u00C4\u00C5" +
      "\u00C9\u00E6\u00C6\u00F4\u00F6\u00F2\u00FB\u00F9\u00FF\u00D6\u00DC\u00A2\u00A3\u00A5\u20A7\u0192" +
      "\u00E1\u00ED\u00F3\u00FA\u00F1\u00D1\u00AA\u00BA\u00BF\u2310\u00AC\u00BD\u00BC\u00A1\u00AB\u00BB" +
      "\u2591\u2592\u2593\u2502\u2524\u2561\u2562\u2556\u2555\u2563\u2551\u2557\u255D\u255C\u255B\u2510" +
      "\u2514\u2534\u252C\u251C\u2500\u253C\u255E\u255F\u255A\u2554\u2569\u2566\u2560\u2550\u256C\u2567" +
      "\u2568\u2564\u2565\u2559\u2558\u2552\u2553\u256B\u256A\u2518\u250C\u2588\u2584\u258C\u2590\u2580" +
      "\u03B1\u00DF\u0393\u03C0\u03A3\u03C3\u00B5\u03C4\u03A6\u0398\u03A9\u03B4\u221E\u03C6\u03B5\u2229" +
      "\u2261\u00B1\u2265\u2264\u2320\u2321\u00F7\u2248\u00B0\u2219\u00B7\u221A\u207F\u00B2\u25A0\u00A0";

    private const string Cp850 =
      "\u00C7\u00FC\u00E9\u00E2\u00E4\u00E0\u00E5\u00E7\u00EA\u00EB\u00E8\u00EF\u00EE\u00EC\u00C4\u00C5" +
      "\u00C9\u00E6\u00C6\u00F4\u00F6\u00F2\u00FB\u00F9\u00FF\u00D6\u00DC\u00F8\u00A3\u00D8\u00D7\u0192" +
      "\u00E1\u00ED\u00F3\u00FA\u00F1\u00D1\u00AA\u00BA\u00BF\u00AE\u00AC\u00BD\u00BC\u00A1\u00AB\u00BB" +
      "\u2591\u2592\u2593\u2502\u2524\u00C1\u00C2\u00C0\u00A9\u2563\u2551\u2557\u255D\u00A2\u00A5\u2510" +
      "\u2514\u2534\u252C\u251C\u2500\u253C\u00E3\u00C3\u255A\u2554\u2569\u2566\u2560\u2550\u256C\u00A4" +
      "\u00F0\u00D0\u00CA\u00CB\u00C8\u0131\u00CD\u00CE\u00CF\u2518\u250C\u2588\u2584\u00A6\u00CC\u2580" +
      "\u00D3\u00DF\u00D4\u00D2\u00F5\u00D5\u00B5\u00FE\u00DE\u00DA\u00DB\u00D9\u00FD\u00DD\u00AF\u00B4" +
      "\u00AD\u00B1\u2017\u00BE\u00B6\u00A7\u00F7\u00B8\u00B0\u00A8\u00B7\u00B9\u00B3\u00B2\u25A0\u00A0";

    private const string Cp874 =
      "\u20AC\u0081\u0082\u0083\u0084\u2026\u0086\u0087\u0088\u0089\u008A\u008B\u008C\u008D\u008E\u008F" +
      "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u0098\u0099\u009A\u009B\u009C\u009D\u009E\u009F" +
      "\u00A0\u0E01\u0E02\u0E03\u0E04\u0E05\u0E06\u0E07\u0E08\u0E09\u0E0A\u0E0B\u0E0C\u0E0D\u0E0E\u0E0F" +
      "\u0E10\u0E11\u0E12\u0E13\u0E14\u0E15\u0E16\u0E17\u0E18\u0E19\u0E1A\u0E1B\u0E1C\u0E1D\u0E1E\u0E1F" +
      "\u0E20\u0E21\u0E22\u0E23\u0E24\u0E25\u0E26\u0E27\u0E28\u0E29\u0E2A\u0E2B\u0E2C\u0E2D\u0E2E\u0E2F" +
      "\u0E30\u0E31\u0E32\u0E33\u0E34\u0E35\u0E36\u0E37\u0E38\u0E39\u0E3A\uF8C1\uF8C2\uF8C3\uF8C4\u0E3F" +
      "\u0E40\u0E41\u0E42\u0E43\u0E44\u0E45\u0E46\u0E47\u0E48\u0E49\u0E4A\u0E4B\u0E4C\u0E4D\u0E4E\u0E4F" +
      "\u0E50\u0E51\u0E52\u0E53\u0E54\u0E55\u0E56\u0E57\u0E58\u0E59\u0E5A\u0E5B\uF8C5\uF8C6\uF8C7\uF8C8";

    private const string Cp1250 =
      "\u20AC\u0081\u201A\u0083\u201E\u2026\u2020\u2021\u0088\u2030\u0160\u2039\u015A\u0164\u017D\u0179" +
      "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u0098\u2122\u0161\u203A\u015B\u0165\u017E\u017A" +
      "\u00A0\u02C7\u02D8\u0141\u00A4\u0104\u00A6\u00A7\u00A8\u00A9\u015E\u00AB\u00AC\u00AD\u00AE\u017B" +
      "\u00B0\u00B1\u02DB\u0142\u00B4\u00B5\u00B6\u00B7\u00B8\u0105\u015F\u00BB\u013D\u02DD\u013E\u017C" +
      "\u0154\u00C1\u00C2\u0102\u00C4\u0139\u0106\u00C7\u010C\u00C9\u0118\u00CB\u011A\u00CD\u00CE\u010E" +
      "\u0110\u0143\u0147\u00D3\u00D4\u0150\u00D6\u00D7\u0158\u016E\u00DA\u0170\u00DC\u00DD\u0162\u00DF" +
      "\u0155\u00E1\u00E2\u0103\u00E4\u013A\u0107\u00E7\u010D\u00E9\u0119\u00EB\u011B\u00ED\u00EE\u010F" +
      "\u0111\u0144\u0148\u00F3\u00F4\u0151\u00F6\u00F7\u0159\u016F\u00FA\u0171\u00FC\u00FD\u0163\u02D9";

    private const string Cp1251 =
      "\u0402\u0403\u201A\u0453\u201E\u2026\u2020\u2021\u20AC\u2030\u0409\u2039\u040A\u040C\u040B\u040F" +
      "\u0452\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u0098\u2122\u0459\u203A\u045A\u045C\u045B\u045F" +
      "\u00A0\u040E\u045E\u0408\u00A4\u0490\u00A6\u00A7\u0401\u00A9\u0404\u00AB\u00AC\u00AD\u00AE\u0407" +
      "\u00B0\u00B1\u0406\u0456\u0491\u00B5\u00B6\u00B7\u0451\u2116\u0454\u00BB\u0458\u0405\u0455\u0457" +
      "\u0410\u0411\u0412\u0413\u0414\u0415\u0416\u0417\u0418\u0419\u041A\u041B\u041C\u041D\u041E\u041F" +
      "\u0420\u0421\u0422\u0423\u0424\u0425\u0426\u0427\u0428\u0429\u042A\u042B\u042C\u042D\u042E\u042F" +
      "\u0430\u0431\u0432\u0433\u0434\u0435\u0436\u0437\u0438\u0439\u043A\u043B\u043C\u043D\u043E\u043F" +
      "\u0440\u0441\u0442\u0443\u0444\u0445\u0446\u0447\u0448\u0449\u044A\u044B\u044C\u044D\u044E\u044F";

    private const string Cp1252 =
      "\u20AC\u0081\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\u008D\u017D\u008F" +
      "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\u009D\u017E\u0178" +
      "\u00A0\u00A1\u00A2\u00A3\u00A4\u00A5\u00A6\u00A7\u00A8\u00A9\u00AA\u00AB\u00AC\u00AD\u00AE\u00AF" +
      "\u00B0\u00B1\u00B2\u00B3\u00B4\u00B5\u00B6\u00B7\u00B8\u00B9\u00BA\u00BB\u00BC\u00BD\u00BE\u00BF" +
      "\u00C0\u00C1\u00C2\u00C3\u00C4\u00C5\u00C6\u00C7\u00C8\u00C9\u00CA\u00CB\u00CC\u00CD\u00CE\u00CF" +
      "\u00D0\u00D1\u00D2\u00D3\u00D4\u00D5\u00D6\u00D7\u00D8\u00D9\u00DA\u00DB\u00DC\u00DD\u00DE\u00DF" +
      "\u00E0\u00E1\u00E2\u00E3\u00E4\u00E5\u00E6\u00E7\u00E8\u00E9\u00EA\u00EB\u00EC\u00ED\u00EE\u00EF" +
      "\u00F0\u00F1\u00F2\u00F3\u00F4\u00F5\u00F6\u00F7\u00F8\u00F9\u00FA\u00FB\u00FC\u00FD\u00FE\u00FF";

    private const string Cp1253 =
      "\u20AC\u0081\u201A\u0192\u201E\u2026\u2020\u2021\u0088\u2030\u008A\u2039\u008C\u008D\u008E\u008F" +
      "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u0098\u2122\u009A\u203A\u009C\u009D\u009E\u009F" +
      "\u00A0\u0385\u0386\u00A3\u00A4\u00A5\u00A6\u00A7\u00A8\u00A9\uF8F9\u00AB\u00AC\u00AD\u00AE\u2015" +
      "\u00B0\u00B1\u00B2\u00B3\u0384\u00B5\u00B6\u00B7\u0388\u0389\u038A\u00BB\u038C\u00BD\u038E\u038F" +
      "\u0390\u0391\u0392\u0393\u0394\u0395\u0396\u0397\u0398\u0399\u039A\u039B\u039C\u039D\u039E\u039F" +
      "\u03A0\u03A1\uF8FA\u03A3\u03A4\u03A5\u03A6\u03A7\u03A8\u03A9\u03AA\u03AB\u03AC\u03AD\u03AE\u03AF" +
      "\u03B0\u03B1\u03B2\u03B3\u03B4\u03B5\u03B6\u03B7\u03B8\u03B9\u03BA\u03BB\u03BC\u03BD\u03BE\u03BF" +
      "\u03C0\u03C1\u03C2\u03C3\u03C4\u03C5\u03C6\u03C7\u03C8\u03C9\u03CA\u03CB\u03CC\u03CD\u03CE\uF8FB";

    private const string Cp1254 =
      "\u20AC\u0081\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\u008D\u008E\u008F" +
      "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\u009D\u009E\u0178" +
      "\u00A0\u00A1\u00A2\u00A3\u00A4\u00A5\u00A6\u00A7\u00A8\u00A9\u00AA\u00AB\u00AC\u00AD\u00AE\u00AF" +
      "\u00B0\u00B1\u00B2\u00B3\u00B4\u00B5\u00B6\u00B7\u00B8\u00B9\u00BA\u00BB\u00BC\u00BD\u00BE\u00BF" +
      "\u00C0\u00C1\u00C2\u00C3\u00C4\u00C5\u00C6\u00C7\u00C8\u00C9\u00CA\u00CB\u00CC\u00CD\u00CE\u00CF" +
      "\u011E\u00D1\u00D2\u00D3\u00D4\u00D5\u00D6\u00D7\u00D8\u00D9\u00DA\u00DB\u00DC\u0130\u015E\u00DF" +
      "\u00E0\u00E1\u00E2\u00E3\u00E4\u00E5\u00E6\u00E7\u00E8\u00E9\u00EA\u00EB\u00EC\u00ED\u00EE\u00EF" +
      "\u011F\u00F1\u00F2\u00F3\u00F4\u00F5\u00F6\u00F7\u00F8\u00F9\u00FA\u00FB\u00FC\u0131\u015F\u00FF";

    private const string Cp1255 =
      "\u20AC\u0081\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u008A\u2039\u008C\u008D\u008E\u008F" +
      "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u009A\u203A\u009C\u009D\u009E\u009F" +
      "\u00A0\u00A1\u00A2\u00A3\u20AA\u00A5\u00A6\u00A7\u00A8\u00A9\u00D7\u00AB\u00AC\u00AD\u00AE\u00AF" +
      "\u00B0\u00B1\u00B2\u00B3\u00B4\u00B5\u00B6\u00B7\u00B8\u00B9\u00F7\u00BB\u00BC\u00BD\u00BE\u00BF" +
      "\u05B0\u05B1\u05B2\u05B3\u05B4\u05B5\u05B6\u05B7\u05B8\u05B9\u05BA\u05BB\u05BC\u05BD\u05BE\u05BF" +
      "\u05C0\u05C1\u05C2\u05C3\u05F0\u05F1\u05F2\u05F3\u05F4\uF88D\uF88E\uF88F\uF890\uF891\uF892\uF893" +
      "\u05D0\u05D1\u05D2\u05D3\u05D4\u05D5\u05D6\u05D7\u05D8\u05D9\u05DA\u05DB\u05DC\u05DD\u05DE\u05DF" +
      "\u05E0\u05E1\u05E2\u05E3\u05E4\u05E5\u05E6\u05E7\u05E8\u05E9\u05EA\uF894\uF895\u200E\u200F\uF896";

    private const string Cp1256 =
      "\u20AC\u067E\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0679\u2039\u0152\u0686\u0698\u0688" +
      "\u06AF\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u06A9\u2122\u0691\u203A\u0153\u200C\u200D\u06BA" +
      "\u00A0\u060C\u00A2\u00A3\u00A4\u00A5\u00A6\u00A7\u00A8\u00A9\u06BE\u00AB\u00AC\u00AD\u00AE\u00AF" +
      "\u00B0\u00B1\u00B2\u00B3\u00B4\u00B5\u00B6\u00B7\u00B8\u00B9\u061B\u00BB\u00BC\u00BD\u00BE\u061F" +
      "\u06C1\u0621\u0622\u0623\u0624\u0625\u0626\u0627\u0628\u0629\u062A\u062B\u062C\u062D\u062E\u062F" +
      "\u0630\u0631\u0632\u0633\u0634\u0635\u0636\u00D7\u0637\u0638\u0639\u063A\u0640\u0641\u0642\u0643" +
      "\u00E0\u0644\u00E2\u0645\u0646\u0647\u0648\u00E7\u00E8\u00E9\u00EA\u00EB\u0649\u064A\u00EE\u00EF" +
      "\u064B\u064C\u064D\u064E\u00F4\u064F\u0650\u00F7\u0651\u00F9\u0652\u00FB\u00FC\u200E\u200F\u06D2";

    private const string Cp1257 =
      "\u20AC\u0081\u201A\u0083\u201E\u2026\u2020\u2021\u0088\u2030\u008A\u2039\u008C\u00A8\u02C7\u00B8" +
      "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u0098\u2122\u009A\u203A\u009C\u00AF\u02DB\u009F" +
      "\u00A0\uF8FC\u00A2\u00A3\u00A4\uF8FD\u00A6\u00A7\u00D8\u00A9\u0156\u00AB\u00AC\u00AD\u00AE\u00C6" +
      "\u00B0\u00B1\u00B2\u00B3\u00B4\u00B5\u00B6\u00B7\u00F8\u00B9\u0157\u00BB\u00BC\u00BD\u00BE\u00E6" +
      "\u0104\u012E\u0100\u0106\u00C4\u00C5\u0118\u0112\u010C\u00C9\u0179\u0116\u0122\u0136\u012A\u013B" +
      "\u0160\u0143\u0145\u00D3\u014C\u00D5\u00D6\u00D7\u0172\u0141\u015A\u016A\u00DC\u017B\u017D\u00DF" +
      "\u0105\u012F\u0101\u0107\u00E4\u00E5\u0119\u0113\u010D\u00E9\u017A\u0117\u0123\u0137\u012B\u013C" +
      "\u0161\u0144\u0146\u00F3\u014D\u00F5\u00F6\u00F7\u0173\u0142\u015B\u016B\u00FC\u017C\u017E\u02D9";

    private const string Cp1258 =
      "\u20AC\u0081\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u008A\u2039\u0152\u008D\u008E\u008F" +
      "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u009A\u203A\u0153\u009D\u009E\u0178" +
      "\u00A0\u00A1\u00A2\u00A3\u00A4\u00A5\u00A6\u00A7\u00A8\u00A9\u00AA\u00AB\u00AC\u00AD\u00AE\u00AF" +
      "\u00B0\u00B1\u00B2\u00B3\u00B4\u00B5\u00B6\u00B7\u00B8\u00B9\u00BA\u00BB\u00BC\u00BD\u00BE\u00BF" +
      "\u00C0\u00C1\u00C2\u0102\u00C4\u00C5\u00C6\u00C7\u00C8\u00C9\u00CA\u00CB\u0300\u00CD\u00CE\u00CF" +
      "\u0110\u00D1\u0309\u00D3\u00D4\u01A0\u00D6\u00D7\u00D8\u00D9\u00DA\u00DB\u00DC\u01AF\u0303\u00DF" +
      "\u00E0\u00E1\u00E2\u0103\u00E4\u00E5\u00E6\u00E7\u00E8\u00E9\u00EA\u00EB\u0301\u00ED\u00EE\u00EF" +
      "\u0111\u00F1\u0323\u00F3\u00F4\u01A1\u00F6\u00F7\u00F8\u00F9\u00FA\u00FB\u00FC\u01B0\u20AB\u00FF";

    internal static TdsCollation Read(ref TdsPayloadReader reader, bool unicode)
    {
        var info = reader.ReadUInt32LittleEndian();
        var sortId = reader.ReadByte();
        var codePage = unicode ? 1200 : ResolveCodePage(info, sortId);
        return new TdsCollation(info, sortId, codePage);
    }

    internal static int ResolveCodePage(uint info, byte sortId)
    {
        if ((info & TdsCollation.Utf8Flag) != 0)
        {
            return 65001;
        }

        // Bits 16-19 of the collation LCID select a sort-order variant (for example
        // German_PhoneBook or Chinese_PRC_Stroke); the code page depends only on the low 16 bits.
        return sortId == 0
          ? ResolveLcid(checked((int)(info & 0x0000_FFFF)))
          : ResolveSortId(sortId);
    }

    // UTF-16 values are copied code unit by code unit, like SqlClient: SQL Server stores UCS-2
    // under non-_SC collations, so a truncated value can legitimately end with a lone surrogate.
    internal static string Decode(ReadOnlySpan<byte> value, int codePage)
    {
        if (codePage == 1200)
        {
            if ((value.Length & 1) != 0)
            {
                throw new InvalidDataException("SQL Server sent a UTF-16 value with an odd byte length.");
            }

            if (value.IsEmpty)
            {
                return string.Empty;
            }

            if (BitConverter.IsLittleEndian)
            {
                return new string(MemoryMarshal.Cast<byte, char>(value));
            }

            try
            {
                return s_utf16.GetString(value);
            }
            catch (DecoderFallbackException exception)
            {
                throw new InvalidDataException(
                  "SQL Server sent an invalid UTF-16 string value.",
                  exception);
            }
        }

        if (codePage == 65001)
        {
            if (value.IsEmpty)
            {
                return string.Empty;
            }

            try
            {
                return s_utf8.GetString(value);
            }
            catch (DecoderFallbackException exception)
            {
                throw new InvalidDataException(
                  "SQL Server sent an invalid UTF-8 string value.",
                  exception);
            }
        }

        if (TryGetSingleByteTable(codePage) is { } table)
        {
            return DecodeSingleByte(value, table);
        }

        if (codePage is 932 or 936 or 949 or 950)
        {
            if (value.IsEmpty)
            {
                return string.Empty;
            }

            if (Ascii.IsValid(value))
            {
                return Encoding.ASCII.GetString(value);
            }

            try
            {
                return GetDbcsEncoding(codePage).GetString(value);
            }
            catch (DecoderFallbackException exception)
            {
                throw new InvalidDataException(
                  $"SQL Server sent an invalid code page {codePage} string value.",
                  exception);
            }
        }

        throw new InvalidDataException(
          $"SQL Server collation resolved unsupported code page {codePage}.");
    }

    private static string? TryGetSingleByteTable(int codePage) =>
      codePage switch
      {
          437 => Cp437,
          850 => Cp850,
          874 => Cp874,
          1250 => Cp1250,
          1251 => Cp1251,
          1252 => Cp1252,
          1253 => Cp1253,
          1254 => Cp1254,
          1255 => Cp1255,
          1256 => Cp1256,
          1257 => Cp1257,
          1258 => Cp1258,
          _ => null,
      };

    private static string DecodeSingleByte(ReadOnlySpan<byte> value, string table)
    {
        if (value.IsEmpty)
        {
            return string.Empty;
        }

        if (Ascii.IsValid(value))
        {
            return Encoding.ASCII.GetString(value);
        }

        char[]? rented = null;
        Span<char> chars = value.Length <= 256
          ? stackalloc char[value.Length]
          : (rented = ArrayPool<char>.Shared.Rent(value.Length)).AsSpan(0, value.Length);
        try
        {
            for (var i = 0; i < value.Length; i++)
            {
                var b = value[i];
                chars[i] = b < 0x80 ? (char)b : table[b & 0x7F];
            }

            return new string(chars);
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<char>.Shared.Return(rented);
            }
        }
    }

    private static Encoding GetDbcsEncoding(int codePage)
    {
        ref Encoding? slot = ref GetDbcsSlot(codePage);
        var cached = Volatile.Read(ref slot);
        if (cached is not null)
        {
            return cached;
        }

        var created = CreateDbcsEncoding(codePage);
        Volatile.Write(ref slot, created);
        return created;
    }

    private static ref Encoding? GetDbcsSlot(int codePage)
    {
        switch (codePage)
        {
            case 932:
                return ref s_cp932;
            case 936:
                return ref s_cp936;
            case 949:
                return ref s_cp949;
            case 950:
                return ref s_cp950;
            default:
                throw new InvalidDataException(
                  $"SQL Server collation resolved unsupported code page {codePage}.");
        }
    }

    private static Encoding CreateDbcsEncoding(int codePage)
    {
        if (MsSqlClientFeatures.EnableCodePages &&
            Interlocked.CompareExchange(ref s_codePagesRegistered, 1, 0) == 0)
        {
            RegisterCodePagesProvider();
        }

        try
        {
            return Encoding.GetEncoding(
              codePage,
              EncoderFallback.ExceptionFallback,
              DecoderFallback.ExceptionFallback);
        }
        catch (Exception exception) when (
          !MsSqlClientFeatures.EnableCodePages &&
          exception is NotSupportedException or ArgumentException)
        {
            throw new NotSupportedException(
              $"SQL Server collation code page {codePage} requires multi-byte code-page support, " +
              "which was disabled via Apex.MsSqlClient.EnableCodePages. Enable " +
              "ApexMsSqlEnableCodePages or register CodePagesEncodingProvider.",
              exception);
        }
    }

    private static void RegisterCodePagesProvider() =>
      Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    private static int ResolveLcid(int lcid) =>
      lcid switch
      {
          0x0401 or 0x0420 or 0x0429 or 0x0480 or 0x048C or
        0x0801 or 0x0C01 or 0x1001 or 0x1401 or 0x1801 or
        0x1C01 or 0x2001 or 0x2401 or 0x2801 or 0x2C01 or
        0x3001 or 0x3401 or 0x3801 or 0x3C01 or 0x4001 => 1256,

          0x0402 or 0x0419 or 0x0422 or 0x0423 or 0x0428 or
        0x042F or 0x043F or 0x0440 or 0x0444 or 0x0450 or
        0x046D or 0x0485 or 0x082C or 0x0843 or 0x0850 or
        0x0C1A or 0x1C1A or 0x201A => 1251,

          0x0403 or 0x0406 or 0x0407 or 0x0409 or 0x040A or
        0x040B or 0x040C or 0x040F or 0x0410 or 0x0413 or
        0x0414 or 0x0416 or 0x0417 or 0x041D or 0x0421 or
        0x042B or 0x042D or 0x042E or 0x0432 or 0x0434 or
        0x0435 or 0x0436 or 0x0437 or 0x0438 or 0x043B or
        0x043E or 0x0441 or 0x0452 or 0x0456 or 0x045D or
        0x045E or 0x0462 or 0x0464 or 0x0468 or 0x046A or
        0x046B or 0x046C or 0x046E or 0x046F or 0x0470 or
        0x0478 or 0x047A or 0x047C or 0x047E or 0x0482 or
        0x0483 or 0x0484 or 0x0486 or 0x0487 or 0x0488 or
        0x0807 or 0x0809 or 0x080A or 0x080C or 0x0810 or
        0x0813 or 0x0814 or 0x0816 or 0x081D or 0x082E or
        0x083B or 0x083C or 0x083E or 0x085D or 0x085F or
        0x086B or 0x0C07 or 0x0C09 or 0x0C0A or 0x0C0C or
        0x0C3B or 0x0C6B or 0x1007 or 0x1009 or 0x100A or
        0x100C or 0x103B or 0x1407 or 0x1409 or 0x140A or
        0x140C or 0x143B or 0x1809 or 0x180A or 0x180C or
        0x183B or 0x1C09 or 0x1C0A or 0x1C3B or 0x2009 or
        0x200A or 0x203B or 0x2409 or 0x240A or 0x243B or
        0x2809 or 0x280A or 0x2C09 or 0x2C0A or 0x3009 or
        0x300A or 0x3409 or 0x340A or 0x380A or 0x3C0A or
        0x4009 or 0x400A or 0x4409 or 0x440A or 0x4809 or
        0x480A or 0x4C0A or 0x500A or 0x540A => 1252,

          0x0404 or 0x0C04 or 0x1404 => 950,
          0x0405 or 0x040E or 0x0415 or 0x0418 or 0x041A or
        0x041B or 0x041C or 0x0424 or 0x0442 or 0x081A or
        0x101A or 0x141A or 0x181A => 1250,
          0x0408 => 1253,
          0x040D => 1255,
          0x0411 => 932,
          0x0412 => 949,
          0x041E => 874,
          0x041F or 0x042C or 0x0443 => 1254,
          0x0425 or 0x0426 or 0x0427 or 0x0827 => 1257,
          0x042A => 1258,
          0x0439 or 0x043A or 0x0445 or 0x0446 or 0x0447 or
        0x0448 or 0x0449 or 0x044A or 0x044B or 0x044C or
        0x044D or 0x044E or 0x044F or 0x0451 or 0x0453 or
        0x0454 or 0x0457 or 0x045A or 0x045B or 0x0461 or
        0x0463 or 0x0465 or 0x0481 or 0x0845 => 1200,
          0x0804 or 0x1004 => 936,
          // Unknown LCIDs fail only if a value is decoded (Decode throws InvalidDataException), not
          // while column metadata is parsed, so NULLs and unread columns don't break the connection.
          _ => 0,
      };

    private static int ResolveSortId(byte sortId) =>
      sortId switch
      {
          >= 30 and <= 35 => 437,
          >= 40 and <= 45 or 49 or >= 55 and <= 61 => 850,
          >= 50 and <= 54 or >= 71 and <= 75 or >= 183 and <= 186 or
        >= 210 and <= 217 => 1252,
          >= 80 and <= 98 => 1250,
          >= 104 and <= 108 => 1251,
          >= 112 and <= 114 or >= 120 and <= 122 or 124 => 1253,
          >= 128 and <= 130 => 1254,
          >= 136 and <= 138 => 1255,
          >= 144 and <= 146 => 1256,
          >= 152 and <= 160 => 1257,
          192 or 193 or 200 => 932,
          194 or 195 or 201 => 949,
          196 or 197 or 202 => 950,
          198 or 199 or 203 => 936,
          >= 204 and <= 206 => 874,
          _ => throw new InvalidDataException(
          $"SQL Server collation has unknown sort ID {sortId}."),
      };
}
