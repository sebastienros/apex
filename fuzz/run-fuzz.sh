#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -d "/home/antigravity/.dotnet" ]]; then
  export DOTNET_ROOT="/home/antigravity/.dotnet"
  export PATH="/home/antigravity/.dotnet:/home/antigravity/.dotnet/tools:/home/antigravity/.local/bin:$PATH"
fi

DOTNET_BIN="$(command -v dotnet)"
SHARPFUZZ_BIN="$(command -v sharpfuzz)"
LIBFUZZER_BIN="${LIBFUZZER_DOTNET:-$(command -v libfuzzer-dotnet)}"

DRIVER="${1:-all}"
SECONDS_PER_TARGET="${2:-30}"
TARGET_FILTER="${3:-}"
EXTRA_FUZZ_ARGS="${APEX_FUZZ_EXTRA_ARGS:-}"

if [[ "$DRIVER" == "-h" || "$DRIVER" == "--help" ]]; then
  cat << 'USAGE'
Usage: ./fuzz/run-fuzz.sh <pg|mysql|mssql|all> [seconds_per_target=30] [target_filter]

Environment overrides:
  LIBFUZZER_DOTNET      Path to libfuzzer-dotnet binary
  APEX_FUZZ_EXTRA_ARGS  Additional libFuzzer flags (e.g. "-max_len=16384 -jobs=2")
  APEX_FUZZ_TIMEOUT     Per-input timeout in seconds (default: 5)
  APEX_FUZZ_RSS_MB      RSS limit in MB (default: 2048)
  APEX_FUZZ_MAX_LEN     Max input size in bytes (default: 65536)
USAGE
  exit 0
fi

TIMEOUT_SEC="${APEX_FUZZ_TIMEOUT:-5}"
RSS_LIMIT_MB="${APEX_FUZZ_RSS_MB:-2048}"
MAX_LEN="${APEX_FUZZ_MAX_LEN:-65536}"

run_driver() {
  local drv="$1"
  local project=""
  local -a instrument_dlls=()

  case "$drv" in
    pg|postgres|postgresql)
      drv="pg"
      project="Apex.PgClient.Fuzz"
      instrument_dlls=(
        "Apex.PgClient.dll"
        "Apex.PgClient.AdoNet.dll"
        "Apex.SqlClient.dll"
        "Apex.SqlClient.AdoNet.dll"
      )
      ;;
    mysql|mariadb)
      drv="mysql"
      project="Apex.MySqlClient.Fuzz"
      instrument_dlls=(
        "Apex.MySqlClient.dll"
        "Apex.MySqlClient.AdoNet.dll"
        "Apex.SqlClient.dll"
        "Apex.SqlClient.AdoNet.dll"
      )
      ;;
    mssql|sqlserver|tds)
      drv="mssql"
      project="Apex.MsSqlClient.Fuzz"
      instrument_dlls=(
        "Apex.MsSqlClient.dll"
        "Apex.MsSqlClient.AdoNet.dll"
        "Apex.SqlClient.dll"
        "Apex.SqlClient.AdoNet.dll"
        "Apex.SqlClient.AzureIdentity.dll"
      )
      ;;
    *)
      echo "Unknown driver: $drv (expected pg, mysql, mssql, or all)" >&2
      exit 2
      ;;
  esac

  local project_dir="$REPO_ROOT/fuzz/$project"
  local csproj="$project_dir/$project.csproj"
  local raw_dir="$REPO_ROOT/fuzz/out/$drv/raw"
  local inst_dir="$REPO_ROOT/fuzz/out/$drv/instrumented"
  local work_dir="$REPO_ROOT/fuzz/work/$drv"
  local result_dir="$REPO_ROOT/fuzz/results/$drv"

  mkdir -p "$raw_dir" "$inst_dir" "$work_dir/corpus" "$result_dir"

  echo "=== [$drv] Publishing $project ==="
  rm -rf "$raw_dir" "$inst_dir"
  mkdir -p "$raw_dir" "$inst_dir"
  flock /tmp/apex-dotnet-build.lock \
    "$DOTNET_BIN" publish "$csproj" -c Release -o "$raw_dir" --nologo -p:UseSharedCompilation=false -nodeReuse:false

  cp -a "$raw_dir/." "$inst_dir/"

  echo "=== [$drv] Instrumenting target assemblies with SharpFuzz ==="
  for dll in "${instrument_dlls[@]}"; do
    if [[ -f "$inst_dir/$dll" ]]; then
      "$SHARPFUZZ_BIN" "$inst_dir/$dll"
      echo "  instrumented $dll"
    fi
  done

  echo "=== [$drv] Generating seed corpora ==="
  "$DOTNET_BIN" "$raw_dir/$project.dll" --generate-seeds "$work_dir/corpus"

  # Merge any checked-in static seeds into working corpus
  if [[ -d "$project_dir/seeds" ]]; then
    for seed_subdir in "$project_dir/seeds"/*; do
      if [[ -d "$seed_subdir" ]]; then
        local tname
        tname="$(basename "$seed_subdir")"
        mkdir -p "$work_dir/corpus/$tname"
        cp -n "$seed_subdir"/* "$work_dir/corpus/$tname/" 2>/dev/null || true
      fi
    done
  fi

  mapfile -t targets < <("$DOTNET_BIN" "$raw_dir/$project.dll" --list)
  local summary_file="$result_dir/summary.tsv"
  printf "target\tstatus\texecs\texec_per_s\tcov\tft\tcorpus\tartifacts\n" > "$summary_file"

  local any_finding=0

  for target in "${targets[@]}"; do
    target="${target//$'\r'/}"
    [[ -z "$target" ]] && continue
    if [[ -n "$TARGET_FILTER" && "$target" != "$TARGET_FILTER" ]]; then
      continue
    fi

    local corpus_dir="$work_dir/corpus/$target"
    local artifact_dir="$result_dir/$target"
    local log_file="$result_dir/$target.log"
    mkdir -p "$corpus_dir" "$artifact_dir"
    rm -f "$artifact_dir"/crash-* "$artifact_dir"/timeout-* "$artifact_dir"/oom-* "$artifact_dir"/slow-unit-*

    local -a fuzzer_args=(
      "--target_path=$DOTNET_BIN"
      "--target_arg=$inst_dir/$project.dll"
      "-max_total_time=$SECONDS_PER_TARGET"
      "-timeout=$TIMEOUT_SEC"
      "-rss_limit_mb=$RSS_LIMIT_MB"
      "-max_len=$MAX_LEN"
      "-print_final_stats=1"
      "-artifact_prefix=$artifact_dir/"
    )

    if [[ -f "$project_dir/dicts/$target.dict" ]]; then
      fuzzer_args+=("-dict=$project_dir/dicts/$target.dict")
    elif [[ -f "$project_dir/dicts/common.dict" ]]; then
      fuzzer_args+=("-dict=$project_dir/dicts/common.dict")
    fi

    if [[ -n "$EXTRA_FUZZ_ARGS" ]]; then
      # shellcheck disable=SC2206
      local -a extra_arr=($EXTRA_FUZZ_ARGS)
      fuzzer_args+=("${extra_arr[@]}")
    fi

    fuzzer_args+=("$corpus_dir")

    echo ""
    echo ">>> [$drv/$target] Running libFuzzer for ${SECONDS_PER_TARGET}s (seeds: $(find "$corpus_dir" -maxdepth 1 -type f | wc -l))"
    set +e
    APEX_FUZZ_TARGET="$target" "$LIBFUZZER_BIN" "${fuzzer_args[@]}" > "$log_file" 2>&1
    local rc=$?
    set -e

    local execs exec_s cov ft corp_cnt artifacts_cnt status
    execs="$(grep -aE '^stat::number_of_executed_units:' "$log_file" | tail -n1 | awk '{print $2}' || true)"
    exec_s="$(grep -aE '^stat::average_exec_per_sec:' "$log_file" | tail -n1 | awk '{print $2}' || true)"
    local last_status
    last_status="$(grep -aE '^#[0-9]+' "$log_file" | tail -n1 || true)"
    cov="$(echo "$last_status" | sed -n 's/.*cov: \([0-9]*\).*/\1/p')"
    ft="$(echo "$last_status" | sed -n 's/.*ft: \([0-9]*\).*/\1/p')"
    corp_cnt="$(find "$corpus_dir" -maxdepth 1 -type f | wc -l)"
    artifacts_cnt="$(find "$artifact_dir" -maxdepth 1 -type f \( -name 'crash-*' -o -name 'timeout-*' -o -name 'oom-*' \) | wc -l)"

    if [[ "$artifacts_cnt" -gt 0 || "$rc" -ne 0 ]]; then
      status="FINDING(rc=$rc)"
      any_finding=1
      echo "!!! [$drv/$target] FINDING detected (rc=$rc, artifacts=$artifacts_cnt)!"
      for art in "$artifact_dir"/crash-* "$artifact_dir"/timeout-* "$artifact_dir"/oom-*; do
        [[ -f "$art" ]] || continue
        echo "    Replaying artifact: $art"
        set +e
        "$DOTNET_BIN" "$raw_dir/$project.dll" --replay "$target" "$art" > "$result_dir/$target.repro.log" 2>&1
        set -e
        head -n 25 "$result_dir/$target.repro.log" | sed 's/^/    | /'
      done
    else
      status="OK"
    fi

    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" \
      "$target" "$status" "${execs:-0}" "${exec_s:-0}" "${cov:-0}" "${ft:-0}" "$corp_cnt" "$artifacts_cnt" \
      >> "$summary_file"
    echo "    [$drv/$target] status=$status execs=${execs:-0} exec/s=${exec_s:-0} cov=${cov:-0} ft=${ft:-0} corpus=$corp_cnt artifacts=$artifacts_cnt"
  done

  echo ""
  echo "=== [$drv] Summary ($summary_file) ==="
  if command -v column >/dev/null 2>&1; then
    column -t -s $'\t' "$summary_file"
  else
    cat "$summary_file"
  fi
  return $any_finding
}

overall_rc=0
if [[ "$DRIVER" == "all" ]]; then
  for d in pg mysql mssql; do
    run_driver "$d" || overall_rc=1
  done
else
  run_driver "$DRIVER" || overall_rc=1
fi

exit $overall_rc
