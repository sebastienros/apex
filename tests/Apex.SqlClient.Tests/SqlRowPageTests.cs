using Apex.SqlClient.Internal;

namespace Apex.SqlClient.Tests;

[TestClass]
public sealed class SqlRowPageTests
{
    [TestMethod]
    public void DecodesPageValuesLazily()
    {
        TestRowDecoder decoder = new();
        SqlColumn[] columns = [new("value", 23, 4, -1, SqlDataFormat.Binary)];
        SqlRowPageBuilder builder = new(decoder, rowCapacity: 2, byteCapacity: 8);
        builder.Add(TestRowDecoder.Encode(1));
        builder.Add(TestRowDecoder.Encode(2));

        var rows = builder.Build(columns);

        Assert.AreEqual(0, decoder.DecodeCount);
        Assert.AreEqual(1, rows[0].GetInt32(0));
        Assert.AreEqual(1, decoder.DecodeCount);
        Assert.AreEqual(2, rows[1].Get<int>(0));
        Assert.AreEqual(2, decoder.DecodeCount);
    }

    [TestMethod]
    public void BuildsLargeResultsAcrossBoundedPages()
    {
        TestRowDecoder decoder = new();
        SqlColumn[] columns = [new("value", 23, 4, -1, SqlDataFormat.Binary)];
        SqlRowPageCollectionBuilder builder = new(decoder);
        for (var i = 0; i < 300; i++)
        {
            builder.Add(TestRowDecoder.Encode(i & 0xff));
        }

        var rows = builder.Build(columns);

        Assert.HasCount(300, rows);
        Assert.AreEqual(0, rows[0].GetInt32(0));
        Assert.AreEqual(43, rows[299].GetInt32(0));
    }

    [TestMethod]
    public void BuildsEmptyAndSingleRowResults()
    {
        TestRowDecoder decoder = new();
        SqlColumn[] columns = [new("value", 23, 4, -1, SqlDataFormat.Binary)];
        SqlRowPageCollectionBuilder empty = new(decoder);
        SqlRowPageCollectionBuilder single = new(decoder);
        single.Add(TestRowDecoder.Encode(42));

        Assert.HasCount(0, empty.Build(columns));
        var rows = single.Build(columns);
        Assert.HasCount(1, rows);
        Assert.AreEqual(42, rows[0].GetInt32(0));
    }

    [TestMethod]
    public void BuiltRowsDoNotAliasScratchBuffersReusedByLaterResults()
    {
        TestRowDecoder decoder = new();
        SqlColumn[] columns = [new("value", 23, 4, -1, SqlDataFormat.Binary)];
        SqlRowPageCollectionBuilder first = new(decoder);
        for (var i = 0; i < 600; i++)
        {
            first.Add(TestRowDecoder.Encode(i));
        }

        var rows = first.Build(columns);
        for (var round = 0; round < 4; round++)
        {
            SqlRowPageCollectionBuilder later = new(decoder);
            for (var i = 0; i < 600; i++)
            {
                later.Add(TestRowDecoder.Encode(-1 - i));
            }

            _ = later.Build(columns);
        }

        for (var i = 0; i < rows.Length; i++)
        {
            Assert.AreEqual(i, rows[i].GetInt32(0));
        }

        Assert.AreSame(rows, first.Build(columns));
        Assert.ThrowsExactly<InvalidOperationException>(
            () => first.Add(TestRowDecoder.Encode(1)));
    }

    [TestMethod]
    public void SplitsPagesAtTheByteLimitAndKeepsOversizedRowsWhole()
    {
        TestRowDecoder decoder = new();
        SqlColumn[] columns = [new("value", 17, -1, -1, SqlDataFormat.Binary)];
        SqlRowPageCollectionBuilder builder = new(decoder);
        byte[][] payloads =
        [
            Filled(10, 9),
            Filled(40_000, 1),
            Filled(40_000, 2),
            Filled(100_000, 3),
            Filled(10, 4),
            [],
            Filled(20_000, 5),
            Filled(30_000, 6),
        ];
        foreach (var payload in payloads)
        {
            builder.Add(TestRowDecoder.Encode(payload));
        }

        var rows = builder.Build(columns);

        Assert.HasCount(payloads.Length, rows);
        for (var i = 0; i < payloads.Length; i++)
        {
            CollectionAssert.AreEqual(payloads[i], rows[i].GetBytes(0));
        }
    }

    [TestMethod]
    public void RowPageBuilderValidatesCapacitiesAndCapsDoublingAtArrayMaxLength()
    {
        TestRowDecoder decoder = new();
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new SqlRowPageBuilder(decoder, rowCapacity: 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new SqlRowPageBuilder(decoder, rowCapacity: -1));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new SqlRowPageBuilder(decoder, rowCapacity: 1, byteCapacity: -1));

        // byteCapacity == 0 grows cleanly on Add.
        SqlRowPageBuilder zeroBytes = new(decoder, rowCapacity: 1, byteCapacity: 0);
        SqlColumn[] columns = [new("value", 23, 4, -1, SqlDataFormat.Binary)];
        zeroBytes.Add(TestRowDecoder.Encode(7));
        zeroBytes.Add(TestRowDecoder.Encode(9));
        var rows = zeroBytes.Build(columns);
        Assert.HasCount(2, rows);
        Assert.AreEqual(7, rows[0].GetInt32(0));
        Assert.AreEqual(9, rows[1].GetInt32(0));

        // Doubling past int.MaxValue / 2 caps at Array.MaxLength without OverflowException.
        Assert.AreEqual(
            Array.MaxLength,
            SqlRowPageBuilder.ComputeNextCapacity(1_200_000_000, 1_300_000_000));
        Assert.AreEqual(
            Array.MaxLength,
            SqlRowPageBuilder.ComputeNextCapacity(Array.MaxLength, Array.MaxLength));
        Assert.ThrowsExactly<InvalidOperationException>(
            () => SqlRowPageBuilder.ComputeNextCapacity(Array.MaxLength, Array.MaxLength + 1));
    }

    [TestMethod]
    public void RowPageCollectionBuilderGetScratchSpanAndReleaseEnforceBoundaries()
    {
        TestRowDecoder decoder = new();
        SqlColumn[] columns = [new("value", 23, 4, -1, SqlDataFormat.Binary)];
        SqlRowPageCollectionBuilder builder = new(decoder);

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => builder.GetScratchSpan(-1));

        builder.Add(TestRowDecoder.Encode(10));
        builder.Add(TestRowDecoder.Encode(20));
        Assert.AreEqual(2, builder.Count);

        builder.Release();
        Assert.AreEqual(0, builder.Count);

        // After Release, builder can be reused cleanly without stale counts or offsets.
        builder.Add(TestRowDecoder.Encode(99));
        var rows = builder.Build(columns);
        Assert.HasCount(1, rows);
        Assert.AreEqual(99, rows[0].GetInt32(0));

        Assert.ThrowsExactly<InvalidOperationException>(() => builder.GetScratchSpan(4));
    }

    [TestMethod]
    public void SqlColumnOrdinalMapHandlesNullColumnNamesSafely()
    {
        SqlColumn[] withNull =
        [
            new(null!, 23, 4, -1, SqlDataFormat.Binary),
            new("id", 23, 4, -1, SqlDataFormat.Binary),
        ];
        SqlColumn[] withEmpty =
        [
            new(string.Empty, 23, 4, -1, SqlDataFormat.Binary),
            new("id", 23, 4, -1, SqlDataFormat.Binary),
        ];

        SqlColumnOrdinalMap arrayMap = new(withNull);
        SqlColumnOrdinalMap listMap = new((IReadOnlyList<SqlColumn>)new List<SqlColumn>(withNull));

        Assert.IsTrue(arrayMap.TryGetValue("id", out var ordinal));
        Assert.AreEqual(1, ordinal);
        Assert.IsFalse(arrayMap.TryGetValue(null, out _));
        Assert.IsFalse(arrayMap.TryGetValue(string.Empty, out _));
        Assert.IsTrue(arrayMap.Matches(withNull));
        Assert.IsFalse(arrayMap.Matches(withEmpty));
        Assert.IsTrue(listMap.TryGetValue("id", out ordinal));
        Assert.AreEqual(1, ordinal);

        var cachedNull = SqlColumnOrdinalMapCache.GetOrAdd(withNull);
        var cachedNullAgain = SqlColumnOrdinalMapCache.GetOrAdd((IReadOnlyList<SqlColumn>)new List<SqlColumn>(withNull));
        var cachedEmpty = SqlColumnOrdinalMapCache.GetOrAdd(withEmpty);
        Assert.AreSame(cachedNull, cachedNullAgain);
        Assert.AreNotSame(cachedNull, cachedEmpty);
    }

    private static byte[] Filled(int length, byte value)
    {
        var bytes = new byte[length];
        bytes.AsSpan().Fill(value);
        return bytes;
    }
}
