using System.Data;
using System.Data.Common;
using Apex.MsSqlClient;
using Apex.MySqlClient;
using Apex.PgClient;

namespace Apex.SqlClient.AdoNet.Tests;

[TestClass]
public sealed class AdoNetWave3RegressionTests
{
    [TestMethod]
    public async Task ReaderGetBytesGetCharsAndGetStringThrowInvalidCastOnSqlNull()
    {
        var columns = new SqlColumn[]
        {
            new("bin", 17, -1, -1, SqlDataFormat.Binary),
            new("txt", 25, -1, -1, SqlDataFormat.Text),
        };
        var source = new NullReturningRowReader(
            columns,
            [
                [null, null],
                [new byte[] { 10, 20, 30 }, "hello"],
            ]);
        await using var reader = new ApexDbDataReader(source, CommandBehavior.Default, null);

        Assert.IsTrue(await reader.ReadAsync(CancellationToken.None));
        Assert.IsTrue(reader.IsDBNull(0));
        Assert.IsTrue(reader.IsDBNull(1));
        Assert.AreSame(DBNull.Value, reader.GetValue(0));
        Assert.AreSame(DBNull.Value, reader.GetValue(1));

        // SQL NULL must throw InvalidCastException (never NullReferenceException or return null).
        Assert.ThrowsExactly<InvalidCastException>(() => reader.GetString(1));
        Assert.ThrowsExactly<InvalidCastException>(() => reader.GetBytes(0, 0, null, 0, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => reader.GetBytes(0, 0, new byte[4], 0, 4));
        Assert.ThrowsExactly<InvalidCastException>(() => reader.GetChars(1, 0, null, 0, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => reader.GetChars(1, 0, new char[4], 0, 4));

        // Repeated calls on the same NULL row must continue throwing cleanly without caching null.
        Assert.ThrowsExactly<InvalidCastException>(() => reader.GetBytes(0, 0, null, 0, 0));
        Assert.ThrowsExactly<InvalidCastException>(() => reader.GetChars(1, 0, null, 0, 0));

        // Subsequent non-null row decodes and slices normally.
        Assert.IsTrue(await reader.ReadAsync(CancellationToken.None));
        Assert.IsFalse(reader.IsDBNull(0));
        Assert.IsFalse(reader.IsDBNull(1));
        Assert.AreEqual("hello", reader.GetString(1));
        Assert.AreEqual(3L, reader.GetBytes(0, 0, null, 0, 0));
        var byteBuffer = new byte[2];
        Assert.AreEqual(2L, reader.GetBytes(0, 1, byteBuffer, 0, byteBuffer.Length));
        CollectionAssert.AreEqual(new byte[] { 20, 30 }, byteBuffer);
        Assert.AreEqual(5L, reader.GetChars(1, 0, null, 0, 0));
        var charBuffer = new char[3];
        Assert.AreEqual(3L, reader.GetChars(1, 1, charBuffer, 0, charBuffer.Length));
        CollectionAssert.AreEqual(new[] { 'e', 'l', 'l' }, charBuffer);
    }

    [TestMethod]
    public async Task BatchDataReaderDelegatesGetFieldValueToUnderlyingReader()
    {
        var native = new CustomTypedRowReader();
        await using var connection = new ScriptedDbConnection(new ScriptedNativeConnection(
            executeResultReader: _ => native));
        await connection.OpenAsync(CancellationToken.None);

        await using var batch = new ScriptedDbBatch { Connection = connection };
        var bc = batch.CreateBatchCommand();
        bc.CommandText = "SELECT nullable_col, numeric_col, tinyint_col, mem_col";
        batch.BatchCommands.Add(bc);

        await using var reader = await batch.ExecuteReaderAsync(CancellationToken.None);
        Assert.IsTrue(await reader.ReadAsync(CancellationToken.None));

        // Base DbDataReader.GetFieldValue<T> would run (T)GetValue(ordinal) and fail on all four:
        // DBNull -> int?, PgNumeric -> decimal, sbyte -> bool, byte[] -> ReadOnlyMemory<byte>.
        Assert.IsNull(reader.GetFieldValue<int?>(0));
        Assert.IsNull(await reader.GetFieldValueAsync<int?>(0, CancellationToken.None));

        Assert.AreEqual(123.45m, reader.GetFieldValue<decimal>(1));
        Assert.AreEqual(123.45m, await reader.GetFieldValueAsync<decimal>(1, CancellationToken.None));

        Assert.IsTrue(reader.GetFieldValue<bool>(2));
        Assert.IsTrue(await reader.GetFieldValueAsync<bool>(2, CancellationToken.None));

        ReadOnlyMemory<byte> expectedBytes = new byte[] { 1, 2, 3, 4 };
        CollectionAssert.AreEqual(expectedBytes.ToArray(), reader.GetFieldValue<ReadOnlyMemory<byte>>(3).ToArray());
        CollectionAssert.AreEqual(
            expectedBytes.ToArray(),
            (await reader.GetFieldValueAsync<ReadOnlyMemory<byte>>(3, CancellationToken.None)).ToArray());
    }

    [TestMethod]
    [DataRow("PostgreSql")]
    [DataRow("MySql")]
    [DataRow("SqlServer")]
    [DataRow("Default")]
    public async Task NativeNonQueryReturnsMinusOneWhenAffectedRowsExceedsIntMaxValue(string provider)
    {
        long currentAffectedRows = int.MaxValue;
        string currentTag = "UPDATE 2147483647";

        var native = new ScriptedNativeConnection(
            executeNonQuery: _ => new SqlCommandResult(currentAffectedRows, currentTag));
        await using DbConnection connection = CreateProviderConnection(provider, native);
        await connection.OpenAsync(CancellationToken.None);

        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE t SET x = 1";

        Assert.AreEqual(int.MaxValue, await command.ExecuteNonQueryAsync(CancellationToken.None));

        currentAffectedRows = (long)int.MaxValue + 1L;
        currentTag = $"UPDATE {currentAffectedRows}";
        Assert.AreEqual(-1, await command.ExecuteNonQueryAsync(CancellationToken.None));

        currentAffectedRows = long.MaxValue;
        currentTag = $"UPDATE {currentAffectedRows}";
        Assert.AreEqual(-1, await command.ExecuteNonQueryAsync(CancellationToken.None));

        currentAffectedRows = -1;
        currentTag = "UPDATE -1";
        Assert.AreEqual(-1, await command.ExecuteNonQueryAsync(CancellationToken.None));

        // Verify prepared native non-query fast path too.
        await command.PrepareAsync(CancellationToken.None);
        currentAffectedRows = (long)int.MaxValue + 42L;
        currentTag = $"UPDATE {currentAffectedRows}";
        Assert.AreEqual(-1, await command.ExecuteNonQueryAsync(CancellationToken.None));
    }

    [TestMethod]
    public async Task BatchExecuteNonQueryDoesNotOverflowOnCumulativeRecordsAffected()
    {
        var counts = new Queue<long>([int.MaxValue, 1, 5]);
        var native = new ScriptedNativeConnection(
            executeNonQuery: _ => new SqlCommandResult(counts.Dequeue(), "UPDATE"));
        await using var connection = new ScriptedDbConnection(native);
        await connection.OpenAsync(CancellationToken.None);

        await using var batch = new ScriptedDbBatch { Connection = connection };
        var c1 = AddBatchCommand(batch, "UPDATE a SET x = 1");
        var c2 = AddBatchCommand(batch, "UPDATE b SET x = 1");
        var c3 = AddBatchCommand(batch, "UPDATE c SET x = 1");

        // Cumulative sum exceeds int.MaxValue; must return -1 (not throw OverflowException, and must
        // stay -1 after c3 rather than resetting to c3's count).
        Assert.AreEqual(-1, await batch.ExecuteNonQueryAsync(CancellationToken.None));
        Assert.AreEqual(int.MaxValue, c1.RecordsAffected);
        Assert.AreEqual(1, c2.RecordsAffected);
        Assert.AreEqual(5, c3.RecordsAffected);

        // Exact int.MaxValue + 0 stays int.MaxValue.
        counts.Enqueue(int.MaxValue);
        counts.Enqueue(0);
        await using var exactBatch = new ScriptedDbBatch { Connection = connection };
        AddBatchCommand(exactBatch, "UPDATE a SET x = 1");
        AddBatchCommand(exactBatch, "UPDATE b SET x = 1");
        Assert.AreEqual(int.MaxValue, await exactBatch.ExecuteNonQueryAsync(CancellationToken.None));

        // Saturating long helper stays bounded at long.MaxValue and projects to -1.
        var saturated = ApexResultReaderFactory.AccumulateRecordsAffected(long.MaxValue - 2, 10);
        Assert.AreEqual(long.MaxValue, saturated);
        Assert.AreEqual(-1, ApexResultReaderFactory.ToRecordsAffected(saturated));
    }

    [TestMethod]
    public async Task BatchDataReaderDoesNotOverflowAcrossNextResultOrDisposeAsync()
    {
        var executed = new List<string>();
        var native = new ScriptedNativeConnection(
            executeResultReader: sql =>
            {
                executed.Add(sql);
                var count = sql switch
                {
                    "cmd1" => int.MaxValue,
                    "cmd2" => 1,
                    "cmd3" => 5,
                    _ => -1,
                };
                return new RecordsAffectedMultiResultReader(count);
            });
        await using var connection = new ScriptedDbConnection(native);
        await connection.OpenAsync(CancellationToken.None);

        // 1. Stepping through NextResultAsync across cumulative overflow.
        await using (var batch = new ScriptedDbBatch { Connection = connection })
        {
            var c1 = AddBatchCommand(batch, "cmd1");
            var c2 = AddBatchCommand(batch, "cmd2");
            var c3 = AddBatchCommand(batch, "cmd3");

            await using var reader = await batch.ExecuteReaderAsync(CancellationToken.None);
            Assert.AreEqual(int.MaxValue, reader.RecordsAffected);

            Assert.IsTrue(await reader.NextResultAsync(CancellationToken.None));
            Assert.AreEqual(-1, reader.RecordsAffected);

            Assert.IsTrue(await reader.NextResultAsync(CancellationToken.None));
            Assert.AreEqual(-1, reader.RecordsAffected);

            Assert.IsFalse(await reader.NextResultAsync(CancellationToken.None));
            await reader.CloseAsync();

            Assert.AreEqual(-1, reader.RecordsAffected);
            Assert.AreEqual(int.MaxValue, c1.RecordsAffected);
            Assert.AreEqual(1, c2.RecordsAffected);
            Assert.AreEqual(5, c3.RecordsAffected);
        }

        // 2. Disposing early triggers DrainRemainingAsync; must not throw OverflowException in DisposeAsync
        //    and must drain every remaining command cleanly.
        executed.Clear();
        await using (var batch = new ScriptedDbBatch { Connection = connection })
        {
            var c1 = AddBatchCommand(batch, "cmd1");
            var c2 = AddBatchCommand(batch, "cmd2");
            var c3 = AddBatchCommand(batch, "cmd3");

            var reader = await batch.ExecuteReaderAsync(CancellationToken.None);
            Assert.AreEqual(int.MaxValue, reader.RecordsAffected);
            await reader.DisposeAsync();

            CollectionAssert.AreEqual(new[] { "cmd1", "cmd2", "cmd3" }, executed);
            Assert.AreEqual(-1, reader.RecordsAffected);
            Assert.AreEqual(int.MaxValue, c1.RecordsAffected);
            Assert.AreEqual(1, c2.RecordsAffected);
            Assert.AreEqual(5, c3.RecordsAffected);
        }

        // 3. CommandBehavior.SingleResult drains remaining commands in NextResultAsync without overflowing.
        executed.Clear();
        await using (var batch = new ScriptedDbBatch { Connection = connection })
        {
            AddBatchCommand(batch, "cmd1");
            AddBatchCommand(batch, "cmd2");
            AddBatchCommand(batch, "cmd3");

            await using var reader = await batch.ExecuteReaderAsync(
                CommandBehavior.SingleResult,
                CancellationToken.None);
            Assert.IsFalse(await reader.NextResultAsync(CancellationToken.None));
            CollectionAssert.AreEqual(new[] { "cmd1", "cmd2", "cmd3" }, executed);
            Assert.AreEqual(-1, reader.RecordsAffected);
        }
    }

    [TestMethod]
    public async Task SqlServerLexerHandlesNestedBlockCommentsCorrectly()
    {
        var emptyParams = new MsSqlDbParameterCollection();

        // Legitimate nested block comments around a single DML statement still use fast non-query path.
        foreach (var singleDml in new[]
        {
            "/* outer /* inner */ still comment */ INSERT INTO t VALUES (1)",
            "/* a /* b /* c */ b */ a */ UPDATE t SET x = 1",
            "INSERT INTO t VALUES (1) /* outer /* inner */ ; still comment */",
        })
        {
            Assert.IsTrue(
                MsSqlAdoReaderFactory.Instance.CanExecuteNonQuery(singleDml, emptyParams),
                singleDml);
        }

        // Nested block comment hiding a fake DML keyword or fake quote before a second statement MUST route to reader.
        foreach (var mustUseReader in new[]
        {
            "/* outer /* inner */ INSERT INTO t VALUES (1) */ SELECT 1",
            "INSERT INTO t VALUES (/* outer /* inner */ ' */ 1); SELECT 1",
            "/* outer /* inner */ UPDATE t SET x = 1",
        })
        {
            Assert.IsFalse(
                MsSqlAdoReaderFactory.Instance.CanExecuteNonQuery(mustUseReader, emptyParams),
                mustUseReader);
        }

        // End-to-end check on MsSqlDbCommand routing.
        var native = new ScriptedNativeConnection();
        await using var connection = new MsSqlDbConnection(
            "Server=localhost;Database=test",
            _ => ValueTask.FromResult<ISqlConnection>(native));
        await connection.OpenAsync(CancellationToken.None);
        await using var command = connection.CreateCommand();

        command.CommandText = "/* outer /* inner */ INSERT INTO t VALUES (1) */ SELECT 1";
        await command.ExecuteNonQueryAsync(CancellationToken.None);
        Assert.AreEqual("reader", native.LastOperation);

        command.CommandText = "INSERT INTO t VALUES (/* outer /* inner */ ' */ 1); SELECT 1";
        await command.ExecuteNonQueryAsync(CancellationToken.None);
        Assert.AreEqual("reader", native.LastOperation);

        command.CommandText = "/* outer /* inner */ still comment */ INSERT INTO t VALUES (1)";
        await command.ExecuteNonQueryAsync(CancellationToken.None);
        Assert.AreEqual("execute", native.LastOperation);
    }

    [TestMethod]
    public async Task MySqlLexerEnforcesDashCommentWhitespaceAndRejectsExecutableComments()
    {
        var emptyParams = new MySqlDbParameterCollection();

        // Valid MySQL single non-query statements.
        foreach (var singleNonQuery in new[]
        {
            "-- comment\nINSERT INTO t VALUES (1)",
            "--\tcomment\nINSERT INTO t VALUES (1)",
            "--\nINSERT INTO t VALUES (1)",
            "INSERT INTO t VALUES (1) --",
            "INSERT INTO t VALUES (1) -- ; trailing comment",
            "INSERT INTO t VALUES ('/*!50000 ; SELECT 1 */')",
            "INSERT /*+ MAX_EXECUTION_TIME(1000) */ INTO t VALUES (1)",
        })
        {
            Assert.IsTrue(
                MySqlAdoReaderFactory.Instance.CanExecuteNonQuery(singleNonQuery, emptyParams),
                singleNonQuery);
        }

        // MySQL -- without whitespace and executable comments MUST route to safe reader path.
        foreach (var mustUseReader in new[]
        {
            "INSERT INTO t VALUES (1--2); SELECT 1",
            "UPDATE t SET x = 1---2; SELECT 1",
            "--comment\nINSERT INTO t VALUES (1)",
            "/*!50000 SELECT 1 */ INSERT INTO t VALUES (1)",
            "/*!50000 INSERT INTO t VALUES (1) */",
            "INSERT INTO t VALUES (1) /*!50000 ; SELECT 1 */",
            "INSERT INTO t VALUES (1) /*! ; SELECT 1 */",
            "INSERT INTO t VALUES (1) /*M!100500 ; SELECT 1 */",
            "/*M! SELECT 1 */ INSERT INTO t VALUES (1)",
        })
        {
            Assert.IsFalse(
                MySqlAdoReaderFactory.Instance.CanExecuteNonQuery(mustUseReader, emptyParams),
                mustUseReader);
        }

        // End-to-end check on MySqlDbCommand routing.
        var native = new ScriptedNativeConnection();
        await using var connection = new MySqlDbConnection(
            "Server=localhost;Database=test",
            _ => ValueTask.FromResult<ISqlConnection>(native));
        await connection.OpenAsync(CancellationToken.None);
        await using var command = connection.CreateCommand();

        command.CommandText = "INSERT INTO t VALUES (1--2); SELECT 1";
        await command.ExecuteNonQueryAsync(CancellationToken.None);
        Assert.AreEqual("reader", native.LastOperation);

        command.CommandText = "INSERT INTO t VALUES (1) /*!50000 ; SELECT 1 */";
        await command.ExecuteNonQueryAsync(CancellationToken.None);
        Assert.AreEqual("reader", native.LastOperation);

        command.CommandText = "/*!50000 SELECT 1 */ INSERT INTO t VALUES (1)";
        await command.ExecuteNonQueryAsync(CancellationToken.None);
        Assert.AreEqual("reader", native.LastOperation);

        command.CommandText = "-- comment\nINSERT INTO t VALUES (1)";
        await command.ExecuteNonQueryAsync(CancellationToken.None);
        Assert.AreEqual("execute", native.LastOperation);
    }

    private static DbConnection CreateProviderConnection(string provider, ISqlConnection native) => provider switch
    {
        "PostgreSql" => new PgDbConnection("Host=localhost;Database=test", _ => ValueTask.FromResult(native)),
        "MySql" => new MySqlDbConnection("Server=localhost;Database=test", _ => ValueTask.FromResult(native)),
        "SqlServer" => new MsSqlDbConnection("Server=localhost;Database=test", _ => ValueTask.FromResult(native)),
        "Default" => new ScriptedDbConnection(native),
        _ => throw new ArgumentOutOfRangeException(nameof(provider)),
    };

    private static DbBatchCommand AddBatchCommand(DbBatch batch, string sql)
    {
        var command = batch.CreateBatchCommand();
        command.CommandText = sql;
        batch.BatchCommands.Add(command);
        return command;
    }

    private sealed class NullReturningRowReader(IReadOnlyList<SqlColumn> columns, object?[][] rows) : ISqlRowReader
    {
        private int _index = -1;
        public IReadOnlyList<SqlColumn> Columns => columns;
        public int FieldCount => columns.Count;
        public ValueTask<bool> ReadAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(++_index < rows.Length);
        public bool IsNull(int ordinal) => rows[_index][ordinal] is null;
        public int GetOrdinal(string name) => 0;
        public T Get<T>(int ordinal) => (T)rows[_index][ordinal]!;
        public bool GetBoolean(int ordinal) => (bool)rows[_index][ordinal]!;
        public short GetInt16(int ordinal) => (short)rows[_index][ordinal]!;
        public int GetInt32(int ordinal) => (int)rows[_index][ordinal]!;
        public long GetInt64(int ordinal) => (long)rows[_index][ordinal]!;
        public float GetFloat(int ordinal) => (float)rows[_index][ordinal]!;
        public double GetDouble(int ordinal) => (double)rows[_index][ordinal]!;
        public decimal GetDecimal(int ordinal) => (decimal)rows[_index][ordinal]!;
        public string GetString(int ordinal) => (string)rows[_index][ordinal]!;
        public Guid GetGuid(int ordinal) => (Guid)rows[_index][ordinal]!;
        public DateOnly GetDateOnly(int ordinal) => (DateOnly)rows[_index][ordinal]!;
        public TimeOnly GetTimeOnly(int ordinal) => (TimeOnly)rows[_index][ordinal]!;
        public DateTime GetDateTime(int ordinal) => (DateTime)rows[_index][ordinal]!;
        public DateTimeOffset GetDateTimeOffset(int ordinal) => (DateTimeOffset)rows[_index][ordinal]!;
        public byte[] GetBytes(int ordinal) => (byte[])rows[_index][ordinal]!;
        public TElement[]? GetArray<TElement>(int ordinal) => (TElement[]?)rows[_index][ordinal];
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class CustomTypedRowReader : ISqlResultBoundaryReader, ISqlRecordsAffectedReader
    {
        private static readonly SqlColumn[] s_columns =
        [
            new("nullable_col", 23, 4, -1, SqlDataFormat.Binary),
            new("numeric_col", 1700, -1, -1, SqlDataFormat.Binary),
            new("tinyint_col", 1, 1, 0, SqlDataFormat.Binary),
            new("mem_col", 17, -1, -1, SqlDataFormat.Binary),
        ];
        private static readonly byte[] s_bytes = [1, 2, 3, 4];
        private int _row = -1;

        public IReadOnlyList<SqlColumn> Columns => s_columns;
        public int FieldCount => s_columns.Length;
        public int RecordsAffected => -1;
        public ValueTask<bool> InitializeAsync(CancellationToken cancellationToken = default)
        {
            _row = 0;
            return ValueTask.FromResult(true);
        }
        public ValueTask<bool> NextResultAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(false);
        public ValueTask<bool> ReadAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(++_row == 0);
        public bool IsNull(int ordinal) => ordinal == 0;
        public int GetOrdinal(string name) => 0;

        public T Get<T>(int ordinal)
        {
            if (typeof(T) == typeof(object))
            {
                return ordinal switch
                {
                    0 => default!,
                    1 => (T)(object)PgNumeric.Parse("123.45"),
                    2 => (T)(object)(sbyte)1,
                    3 => (T)(object)s_bytes,
                    _ => throw new ArgumentOutOfRangeException(nameof(ordinal)),
                };
            }

            if (ordinal == 0 && typeof(T) == typeof(int?))
            {
                return default!;
            }

            if (ordinal == 1 && typeof(T) == typeof(decimal))
            {
                return (T)(object)123.45m;
            }

            if (ordinal == 2 && typeof(T) == typeof(bool))
            {
                return (T)(object)true;
            }

            if (ordinal == 3 && typeof(T) == typeof(ReadOnlyMemory<byte>))
            {
                return (T)(object)new ReadOnlyMemory<byte>(s_bytes);
            }

            throw new InvalidCastException($"Unexpected conversion for ordinal {ordinal} to {typeof(T)}.");
        }

        public bool GetBoolean(int ordinal) => Get<bool>(ordinal);
        public short GetInt16(int ordinal) => Get<short>(ordinal);
        public int GetInt32(int ordinal) => Get<int>(ordinal);
        public long GetInt64(int ordinal) => Get<long>(ordinal);
        public float GetFloat(int ordinal) => Get<float>(ordinal);
        public double GetDouble(int ordinal) => Get<double>(ordinal);
        public decimal GetDecimal(int ordinal) => Get<decimal>(ordinal);
        public string GetString(int ordinal) => Get<string>(ordinal);
        public Guid GetGuid(int ordinal) => Get<Guid>(ordinal);
        public DateOnly GetDateOnly(int ordinal) => Get<DateOnly>(ordinal);
        public TimeOnly GetTimeOnly(int ordinal) => Get<TimeOnly>(ordinal);
        public DateTime GetDateTime(int ordinal) => Get<DateTime>(ordinal);
        public DateTimeOffset GetDateTimeOffset(int ordinal) => Get<DateTimeOffset>(ordinal);
        public byte[] GetBytes(int ordinal) => Get<byte[]>(ordinal);
        public TElement[]? GetArray<TElement>(int ordinal) => Get<TElement[]>(ordinal);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class RecordsAffectedMultiResultReader(int recordsAffected)
        : ISqlResultBoundaryReader, ISqlRecordsAffectedReader
    {
        private static readonly SqlColumn[] s_columns = [new("v", 23, 4, -1, SqlDataFormat.Binary)];
        private bool _read;

        public IReadOnlyList<SqlColumn> Columns => s_columns;
        public int FieldCount => s_columns.Length;
        public int RecordsAffected => recordsAffected;
        public ValueTask<bool> InitializeAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(true);
        public ValueTask<bool> NextResultAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(false);
        public ValueTask<bool> ReadAsync(CancellationToken cancellationToken = default)
        {
            if (_read) return ValueTask.FromResult(false);
            _read = true;
            return ValueTask.FromResult(true);
        }
        public bool IsNull(int ordinal) => false;
        public int GetOrdinal(string name) => 0;
        public T Get<T>(int ordinal) => (T)(object)1;
        public bool GetBoolean(int ordinal) => true;
        public short GetInt16(int ordinal) => 1;
        public int GetInt32(int ordinal) => 1;
        public long GetInt64(int ordinal) => 1;
        public float GetFloat(int ordinal) => 1;
        public double GetDouble(int ordinal) => 1;
        public decimal GetDecimal(int ordinal) => 1;
        public string GetString(int ordinal) => "1";
        public Guid GetGuid(int ordinal) => Guid.Empty;
        public DateOnly GetDateOnly(int ordinal) => default;
        public TimeOnly GetTimeOnly(int ordinal) => default;
        public DateTime GetDateTime(int ordinal) => default;
        public DateTimeOffset GetDateTimeOffset(int ordinal) => default;
        public byte[] GetBytes(int ordinal) => [];
        public TElement[]? GetArray<TElement>(int ordinal) => [];
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class ScriptedNativeConnection(
        Func<string, SqlCommandResult>? executeNonQuery = null,
        Func<string, ISqlRowReader>? executeResultReader = null)
        : ISqlConnection, ISqlResultReaderConnection
    {
        public string LastOperation { get; private set; } = string.Empty;
        public bool IsSecure => false;
        public DatabaseMetadata DatabaseMetadata => new("scripted", "1.0", 1, 0);

        public ValueTask<ISqlPreparedStatement> PrepareAsync(string sql, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<ISqlPreparedStatement>(new ScriptedPreparedStatement(this, sql));

        public ValueTask<ISqlRowReader> ExecuteReaderAsync(
            string sql,
            SqlParameters parameters = default,
            CancellationToken cancellationToken = default) =>
            ExecuteResultReaderAsync(sql, parameters, cancellationToken);

        public ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken)
        {
            LastOperation = "reader";
            return ValueTask.FromResult(
                executeResultReader?.Invoke(sql) ?? new RecordsAffectedMultiResultReader(1));
        }

        public ValueTask<SqlCommandResult> ExecuteAsync(string sql, CancellationToken cancellationToken = default) =>
            ExecuteAsync(sql, SqlParameters.Empty, cancellationToken);

        public ValueTask<SqlCommandResult> ExecuteAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken = default)
        {
            LastOperation = "execute";
            return ValueTask.FromResult(
                executeNonQuery?.Invoke(sql) ?? new SqlCommandResult(1, "UPDATE 1"));
        }

        public ValueTask<ISqlTransaction> BeginTransactionAsync(CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public ValueTask<SqlRowSet> QueryAsync(string sql, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public ValueTask<SqlRowSet> QueryAsync(
            string sql,
            SqlParameters parameters,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public IAsyncEnumerable<SqlRow> StreamAsync(
            string sql,
            SqlParameters parameters = default,
            int fetchSize = 50,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;

        private sealed class ScriptedPreparedStatement(ScriptedNativeConnection owner, string sql)
            : ISqlPreparedStatement, ISqlResultPreparedStatement
        {
            public string Sql => sql;

            public ValueTask<SqlCommandResult> ExecuteAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default) =>
                owner.ExecuteAsync(sql, parameters, cancellationToken);

            public ValueTask<ISqlRowReader> ExecuteReaderAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default) =>
                owner.ExecuteResultReaderAsync(sql, parameters, cancellationToken);

            public ValueTask<ISqlRowReader> ExecuteResultReaderAsync(
                SqlParameters parameters,
                CancellationToken cancellationToken) =>
                owner.ExecuteResultReaderAsync(sql, parameters, cancellationToken);

            public ValueTask<SqlRowSet> QueryAsync(
                SqlParameters parameters = default,
                CancellationToken cancellationToken = default) =>
                throw new NotSupportedException();
            public ValueTask<IReadOnlyList<SqlCommandResult>> ExecuteBatchAsync(
                IReadOnlyList<SqlParameters> batch,
                CancellationToken cancellationToken = default) =>
                throw new NotSupportedException();
            public ValueTask<ISqlCursor> OpenCursorAsync(
                SqlParameters parameters = default,
                int fetchSize = 50,
                CancellationToken cancellationToken = default) =>
                throw new NotSupportedException();
            public IAsyncEnumerable<SqlRow> StreamAsync(
                SqlParameters parameters = default,
                int fetchSize = 50,
                CancellationToken cancellationToken = default) =>
                throw new NotSupportedException();
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class ScriptedDbConnection(ISqlConnection native)
        : ApexDbConnection(string.Empty, string.Empty, string.Empty, TimeSpan.Zero)
    {
        internal ISqlConnection GetNativeConnection() => NativeConnection;
        protected override Task<ISqlConnection> OpenCoreAsync(CancellationToken cancellationToken) =>
            Task.FromResult(native);
        protected override DbCommand CreateCommandCore() => new ScriptedDbCommand(this);
        protected override void SetConnectionStringCore(string connectionString) { }
    }

    private sealed class ScriptedDbCommand : ApexDbCommand
    {
        public ScriptedDbCommand(ScriptedDbConnection connection) : base(new ScriptedParameterCollection())
        {
            Connection = connection;
        }

        protected override ApexDbParameter CreateParameterCore() => new ScriptedParameter();
        protected override ISqlConnection GetConnection() =>
            Connection is ScriptedDbConnection connection && connection.State == ConnectionState.Open
                ? connection.GetNativeConnection()
                : throw new InvalidOperationException("The scripted connection must be open.");
    }

    private sealed class ScriptedParameter : ApexDbParameter { }
    private sealed class ScriptedParameterCollection : ApexDbParameterCollection { }

    private sealed class ScriptedDbBatch : ApexDbBatch
    {
        public ScriptedDbBatch() : base(new ScriptedDbBatchCommandCollection()) { }
        protected override ApexDbBatchCommand CreateBatchCommandCore() => new ScriptedDbBatchCommand();
        protected override ApexDbCommand CreateCommandCore(ApexDbBatchCommand command, DbConnection connection)
        {
            var result = new ScriptedDbCommand((ScriptedDbConnection)connection)
            {
                CommandText = command.CommandText,
            };
            foreach (DbParameter parameter in command.Parameters) result.Parameters.Add(parameter);
            return result;
        }
    }

    private sealed class ScriptedDbBatchCommand : ApexDbBatchCommand
    {
        public ScriptedDbBatchCommand() : base(new ScriptedParameterCollection()) { }
        protected override ApexDbParameter CreateParameterCore() => new ScriptedParameter();
    }

    private sealed class ScriptedDbBatchCommandCollection : ApexDbBatchCommandCollection { }
}
