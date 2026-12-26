# Apex Driver Fuzzing Campaigns

Coverage-guided fuzzing campaigns for all three Apex database wire drivers using [SharpFuzz](https://github.com/Metalnem/sharpfuzz) and [libfuzzer-dotnet](https://github.com/Metalnem/libfuzzer-dotnet).

## Projects & Targets

| Driver | Project | Targets |
| --- | --- | --- |
| **PostgreSQL** (`pg`) | `fuzz/Apex.PgClient.Fuzz` | `connection-string`, `wire-reader`, `text-codec`, `binary-codec`, `array-parser`, `row-decoder`, `scram-auth`, `sql-text`, `wire-session`, `stateful-pool`, `differential`, `adonet`, `submachines`, `pool-chaos`, `scheduler-chaos`, `ambient-tx-subscriber`, `wire-proxy-security` |
| **MySQL / MariaDB** (`mysql`) | `fuzz/Apex.MySqlClient.Fuzz` | `connection-string`, `packet-reader`, `packets`, `text-codec`, `binary-codec`, `auth-handshake`, `wire-session`, `stateful-pool`, `differential`, `adonet`, `submachines`, `pool-chaos`, `handshake-security`, `writer-pool-stress` |
| **Microsoft SQL Server** (`mssql`) | `fuzz/Apex.MsSqlClient.Fuzz` | `connection-string`, `packet-io`, `prelogin-fedauth`, `token-reader`, `streaming-token-reader`, `type-row-codec`, `query-parser`, `wire-session`, `stateful-pool`, `differential`, `adonet`, `submachines`, `pool-chaos`, `tls-framing-writer`, `pipeline-pool-azure` |

Each project includes:
- Programmatic seed generation (`--generate-seeds <dir>`) covering valid wire frames, edge cases, and boundary values
- Protocol-specific libFuzzer dictionaries (`dicts/*.dict`)
- Standalone crash/corpus replay (`--replay <target> <file-or-dir>`) with uninstrumented IL for clean stack traces
- Security invariants (password redaction checks across `ToString()` and thrown exceptions, HTTP CONNECT/SOCKS4a/SOCKS5 anti-smuggling invariants, MySQL auth-downgrade & cleartext-password leak prevention, and MySQL `LOCAL INFILE` zero-exfiltration canary checks when `AllowLoadLocalInfile=false`)
- Stateful multi-command / cancellation / early-dispose / pool-reuse / protocol-sync sentinel targets (`stateful-pool`)
- Differential targets (`differential`) comparing connection-string parsers, numeric/decimal codecs, and wire round-trips against `Npgsql`, `MySqlConnector`, and `Microsoft.Data.SqlClient`
- Full ADO.NET runtime targets (`adonet`) driving `DbConnection`, `DbCommand`, `DbBatch`, `DbDataReader`, `DbTransaction`, and `DbParameter` / `DbType` conversion over synthetic wire streams
- Protocol sub-machine targets (`submachines`) covering server/streaming cursors (`PgCursor`, `MySqlCursor`, `MsSqlCursor`, `LeaseCursor`), `PgSubscriber` (`LISTEN`/`NOTIFY`), `PgBinaryImporter` (`COPY FROM STDIN BINARY`), MySQL `LOCAL INFILE` (`0xFB`), SQL Server `ENVCHANGE` routing & multi-result tokens, and ADO.NET SQL lexers
- Multi-task concurrent contention chaos targets (`pool-chaos`, `scheduler-chaos`, `writer-pool-stress`, `pipeline-pool-azure`) stressing `SqlConnectionPool`, `SqlPipelinePool`, `BoundedOrderedCommandScheduler`, `MsSqlCommandGate`, `SqlRowPage`/`SqlColumnOrdinalMap`, and `AzureTokenAuthenticationProvider` with deadlock watchdogs, `IValueTaskSource` contract verification, and full-capacity slot-leak checks
- Wire-writer fault/rollback, TLS/framing, ambient transaction, subscriber reconnect, and protocol security targets (`ambient-tx-subscriber`, `wire-proxy-security`, `handshake-security`, `tls-framing-writer`)

## Prerequisites

1. .NET SDK matching `global.json` (plus `.NET 10.0` runtime for the `net10.0` fuzz binaries)
2. SharpFuzz IL instrumentation CLI:
   ```bash
   dotnet tool install --global SharpFuzz.CommandLine --version 2.3.0
   ```
3. `libfuzzer-dotnet` binary from [Metalnem/libfuzzer-dotnet](https://github.com/Metalnem/libfuzzer-dotnet/releases) on `PATH` (or pointed to via `LIBFUZZER_DOTNET`)

## Running Campaigns

```bash
# Run all three drivers (30 seconds per target)
./fuzz/run-fuzz.sh all 30

# Run a single driver (pg, mysql, or mssql)
./fuzz/run-fuzz.sh pg 60
./fuzz/run-fuzz.sh mysql 60
./fuzz/run-fuzz.sh mssql 60

# Run a single target within a driver
./fuzz/run-fuzz.sh mssql 120 stateful-pool
./fuzz/run-fuzz.sh pg 120 differential
```

### CI / Scheduled Fuzzing

`.github/workflows/fuzz.yml` runs a weekly scheduled campaign (Sunday 03:00 UTC, 60s/target across `pg`, `mysql`, and `mssql` in parallel) and supports manual `workflow_dispatch` runs with configurable driver, duration, and target filter. Logs, `summary.tsv`, and any crash/timeout artifacts are uploaded as workflow artifacts.

### Environment Variables

- `LIBFUZZER_DOTNET`: explicit path to `libfuzzer-dotnet`
- `APEX_FUZZ_TIMEOUT`: per-input timeout in seconds (default: `5`)
- `APEX_FUZZ_RSS_MB`: RSS memory limit in MB (default: `2048`)
- `APEX_FUZZ_MAX_LEN`: maximum input length in bytes (default: `65536`)
- `APEX_FUZZ_EXTRA_ARGS`: additional flags passed directly to `libfuzzer-dotnet`

### Standalone Replay & Inspection

```bash
# List targets
dotnet run --project fuzz/Apex.PgClient.Fuzz -c Release -- --list

# Replay a crash/timeout artifact or directory
dotnet run --project fuzz/Apex.PgClient.Fuzz -c Release -- --replay stateful-pool path/to/crash-file
```

## Outputs (Git-Ignored)

- `fuzz/out/<driver>/raw/`: uninstrumented publish used for `--list`, `--generate-seeds`, and `--replay`
- `fuzz/out/<driver>/instrumented/`: SharpFuzz-instrumented driver assemblies (`Apex.*Client.dll`, `Apex.*Client.AdoNet.dll`, `Apex.SqlClient.dll`, `Apex.SqlClient.AdoNet.dll`, `Apex.SqlClient.AzureIdentity.dll`)
- `fuzz/work/<driver>/corpus/<target>/`: evolving coverage-guided corpus
- `fuzz/results/<driver>/`: per-target libFuzzer logs, `summary.tsv`, and any crash/timeout/OOM artifacts
