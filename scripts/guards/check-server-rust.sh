#!/usr/bin/env bash
# check-server-rust.sh — the Rust server tests gate the build (#211).
#
# Checks workspace family isolation, licence exceptions, cargo-deny policy and
# native test evidence (Python 3.11+, cargo-deny 0.19.0 and llvm-tools).
# Runs every server-rust Cargo root with `cargo test --locked`:
#   1. server/                        — workspace: bins/setjoind (front door,
#                                            fake-upstream proxy tests), authz, contracts,
#                                            db, domains/jmap, domains/recording, pg, push, schema,
#                                            sql-catalog (#541), tests/conformance (DB-backed native
#                                            fixtures), tests/sql-contracts (#541 verifier)
#      Includes shared HTTP Problem and escaping regressions in crates/http-wire (#681).
#      Includes shared certificate/PEM/trust foundation in crates/certificates (#526).
#      Includes shared spam model and inbound scoring in crates/spam (#526).
#      Includes edge-only plain serde DTOs in crates/edge-contract (#561).
#      Includes shared auth runtime/protocol admission in crates/threat (#420).
#      Includes the CI-only setjoin-release and shared release-format crate (#357),
#      and the standalone setjoin-updater process/installer oracles (#358).
#   2. server/tools/bench-mark-read   — #217 Rust-vs-Go mark-read harness (own package, std only)
# The workspace runs `--no-fail-fast`, so one red binary no longer skips every later suite
# (the lane is still red; the full list of failing targets is reported once, #421).
# A failing, ignored, or non-compiling test, a stale lockfile, or a root that
# runs zero tests is red. bench-mark-read has no external
# dependencies and always runs --offline. The workspace (setjoin-pg: tokio-postgres + SetjoinPool;
# setjoind: hyper + hyper-util + tokio) runs --offline when its locked dependencies are already in the
# cargo cache; otherwise it fetches the exact locked versions once
# (`cargo fetch --locked`) and then tests --offline. setjoin-pg's DB-backed
# tests read TEST_DB_DSN/DB_DSN (+ DB_APP_DSN): absent → each prints
# `SETJOIN-PG-DB-SKIP (reason=no-dsn)`; REQUIRE_DB=1 turns that into a failure.
# Every `<NAME>-SKIP (reason=` marker a root prints is counted per marker in a
# `DB-SKIP (marker=… count=… root=…)` line; under REQUIRE_DB=1 any skip is red.
#
# SERVER_RUST_NEXTEST=1 (the parallel full lane, #550) runs the workspace root with
# `cargo nextest run --profile lane` (one cloned database per test, serial groups for host
# state, see server/.config/nextest.toml and scripts/ci/server-rust-parallel-lane.sh)
# plus `cargo test --doc`, and keeps every check below: zero tests, ignored (nextest
# "skipped") and DB-skip markers stay red. Needs LANE_ADMIN_DSN/LANE_TEMPLATE_DB/LANE_BASE_DB.
# SERVER_RUST_NEXTEST_SELECT (the PR pre-check, pr-precheck.yml job `integration`) replaces
# `--workspace` in that run with the cargo selection scripts/ci/precheck-integration.py printed
# (`-p PKG ... --test NAME ...`) and skips `cargo test --doc`; SERVER_RUST_NEXTEST_FILTER passes
# its `-E` expression (so consolidated `suite_*` binaries run only the matched submodules, while
# still rejecting any ignored test inside the filter); every check above still applies.
#
# No cargo on PATH → prints `SERVER-RUST-SKIP (reason=cargo-not-found)` and
# exits 0: greppable, never a silent pass. CI's toolchain image ships Rust, so
# the skip only appears on a bare laptop.
#
# Env: SERVER_RUST_CARGO (cargo binary, default `cargo`); CARGO_TARGET_DIR is
# honoured (default: each root's own target/, gitignored).
#
# --self-test proves the guard fires: a throwaway temp crate with a failing
# test must go red, the same crate fixed must go green, ignored and zero-test
# crates must go red, and a missing cargo must print the SKIP line. The real tree is
# never touched by the self-test.
set -euo pipefail
# shellcheck disable=SC1091
source "$(dirname "$0")/../_base.sh"

CARGO="${SERVER_RUST_CARGO:-cargo}"

# leak_guard on|off: on the parallel lane every test owns a cloned database and the base
# database is only for the serial stages (doc tests, bench-mark-read). While the
# nextest run is in progress the base refuses connections, so a test whose
# connection the wrapper did not re-point (a DSN assembled from parts, a scrubbed child env)
# fails with "not currently accepting connections" instead of silently sharing the base.
# LANE_LEAK_GUARD=0 turns it off. Always restored.
leak_guard() {
  [[ -n "${LANE_ADMIN_DSN:-}" && -n "${LANE_BASE_DB:-}" && "${LANE_LEAK_GUARD:-1}" != 0 ]] || return 0
  local allow=false
  [[ "$1" == off ]] && allow=true
  psql "$LANE_ADMIN_DSN" -X -q -v ON_ERROR_STOP=1 \
    -c "ALTER DATABASE \"$LANE_BASE_DB\" WITH ALLOW_CONNECTIONS $allow" >/dev/null || {
    echo "✗ server-rust: could not set the base database leak guard ($1)" >&2
    return 1
  }
  [[ "$1" == on ]] && echo "leak guard: $LANE_BASE_DB refuses connections while the per-test clones run"
  return 0
}

# lane_disk_sampler start|stop: every two minutes print the free space of the lane Postgres
# data disk and its largest directories (a gate run filled the 8 GB tmpfs while the databases
# summed to 110 MB, so the space went somewhere pg_database_size does not show: pg_wal,
# temp files, deleted-but-open files). A no-op without LANE_PG_CONTAINER.
LANE_DISK_SAMPLER_PID=""
lane_disk_sampler() {
  [[ -n "${LANE_PG_CONTAINER:-}" ]] && command -v docker >/dev/null 2>&1 || return 0
  if [[ "$1" == start ]]; then
    (
      while true; do
        sleep 120
        echo "lane disk $(date -u +%T): $(docker exec "$LANE_PG_CONTAINER" df -h /var/lib/postgresql/data 2>&1 | tail -1)"
        psql "${LANE_ADMIN_DSN:-}" -X -q -At -c "SELECT 'lane disk   db '||datname||' '||pg_size_pretty(pg_database_size(datname)) FROM pg_database ORDER BY pg_database_size(datname) DESC LIMIT 4" 2>/dev/null || true
        docker exec "$LANE_PG_CONTAINER" du -x -d 2 /var/lib/postgresql/data 2>/dev/null | sort -rn | head -6 | sed 's/^/lane disk   /'
        docker exec "$LANE_PG_CONTAINER" bash -c 'ls /proc/[0-9]*/fd 2>/dev/null >/dev/null; n=0; for l in /proc/[0-9]*/fd/*; do case "$(readlink "$l" 2>/dev/null)" in *"(deleted)") n=$((n+1));; esac; done; echo "lane disk   deleted-but-open files: $n"' 2>/dev/null
      done
    ) &
    LANE_DISK_SAMPLER_PID=$!
  elif [[ -n "$LANE_DISK_SAMPLER_PID" ]]; then
    kill "$LANE_DISK_SAMPLER_PID" 2>/dev/null || true
    wait "$LANE_DISK_SAMPLER_PID" 2>/dev/null || true
    LANE_DISK_SAMPLER_PID=""
  fi
}

# run_workspace DIR WORK: use the build's unfiltered list for archived shards.
# Local and PR runs list the same Cargo targets, profile and expressions they run.
run_workspace() {
  local dir="$1" work="$2" rc=0 path
  local build=(--workspace --locked --offline)
  local selection=(--profile lane --tool-config-file "lane:$work/groups.toml" --color never)
  local verify=() candidates=("$dir/target/nextest/lane/junit.xml")
  python3 "$ROOT/scripts/ci/server-rust-lane-groups.py" --root "$dir" >"$work/groups.toml" || return 1
  if [[ -n "${SERVER_RUST_NEXTEST_ARCHIVE:-}" ]]; then
    if [[ -n "${SERVER_RUST_NEXTEST_SELECT:-}${SERVER_RUST_NEXTEST_FILTER:-}${SERVER_RUST_NEXTEST_PARTITION:-}" ]]; then
      echo "✗ server-rust: an archive requires the complete build selection" >&2
      return 1
    fi
    build=(--archive-file "$SERVER_RUST_NEXTEST_ARCHIVE" --workspace-remap "$dir"
           --extract-to "${SERVER_RUST_NEXTEST_EXTRACT_TO:?}" --extract-overwrite)
    candidates+=("$SERVER_RUST_NEXTEST_EXTRACT_TO/target/nextest/lane/junit.xml")
    verify+=(--list "${LANE_LIST:?}" --shard "${LANE_SHARD:?}" --filter "${SERVER_RUST_NEXTEST_FILTER_FILE:?}")
    : "${LANE_SHARD_COVERAGE_PROF_DIR:?}"
  elif [[ -n "${SERVER_RUST_NEXTEST_SELECT:-}" ]]; then
    read -r -a build <<<"--locked --offline $SERVER_RUST_NEXTEST_SELECT"
  fi
  [[ -n "${SERVER_RUST_NEXTEST_PARTITION:-}" ]] && selection+=(--partition "$SERVER_RUST_NEXTEST_PARTITION")
  [[ -n "${SERVER_RUST_NEXTEST_FILTER:-}" ]] && selection+=(-E "$SERVER_RUST_NEXTEST_FILTER")
  [[ -n "${SERVER_RUST_NEXTEST_FILTER_FILE:-}" ]] && selection+=(--tool-config-file "shard:$SERVER_RUST_NEXTEST_FILTER_FILE")
  if [[ -z "${SERVER_RUST_NEXTEST_ARCHIVE:-}" ]]; then
    (cd "$dir" && "$CARGO" nextest list "${build[@]}" "${selection[@]}" --run-ignored all --message-format json) >"$work/list.json" || return 1
    verify+=(--list "$work/list.json")
    if [[ -n "${SERVER_RUST_NEXTEST_PARTITION:-}${SERVER_RUST_NEXTEST_FILTER:-}${SERVER_RUST_NEXTEST_FILTER_FILE:-}" ]]; then
      verify+=(--filtered)
    fi
  fi
  if [[ -n "${LANE_SHARD_COVERAGE_PROF_DIR:-}" ]]; then
    # A previously populated directory must never supply a missing profile.
    mkdir "$LANE_SHARD_COVERAGE_PROF_DIR" || return 1
    if [[ -z "${LANE_LLVM_PROFDATA:-}" ]]; then
      local host
      host="$(rustc -vV | sed -n 's/^host: //p')" || return 1
      LANE_LLVM_PROFDATA="$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-profdata" || return 1
      export LANE_LLVM_PROFDATA
    fi
  fi
  [[ -n "${CARGO_TARGET_DIR:-}" ]] && candidates+=("$CARGO_TARGET_DIR/nextest/lane/junit.xml")
  for path in "${candidates[@]}"; do
    rm -f "$path" || return 1
    verify+=(--junit "$path")
  done
  if [[ -n "${LANE_ARTIFACT_DIR:-}" ]]; then
    rm -f "$LANE_ARTIFACT_DIR/junit.xml" || return 1
    verify+=(--output "$LANE_ARTIFACT_DIR/junit.xml")
  fi
  leak_guard on || return 1
  lane_disk_sampler start
  (cd "$dir" && "$CARGO" nextest run "${build[@]}" "${selection[@]}" --no-fail-fast -j "${LANE_JOBS:-5}" \
    --success-output immediate --failure-output immediate-final) 2>&1 | tee "$work/nextest.log" || rc=1
  lane_disk_sampler stop
  leak_guard off || rc=1
  python3 "$ROOT/scripts/ci/lane_evidence.py" "${verify[@]}" --log "$work/nextest.log" || rc=1
  return "$rc"
}

nextest_tests() {
  local dir="$1" label="$2" work rc=0
  if [[ "$label" == workspace ]]; then
    work="$(mktemp -d)" || return 1
    run_workspace "$dir" "$work" || rc=1
    rm -rf "$work"
  else
    (cd "$dir" && "$CARGO" nextest run --workspace --locked --offline --no-fail-fast --success-output immediate \
      --failure-output immediate-final --color never 2>&1) || rc=1
  fi
  if [[ -z "${SERVER_RUST_NEXTEST_ARCHIVE:-}" && -z "${SERVER_RUST_NEXTEST_SELECT:-}" && "${LANE_QUICK:-}" != 1 ]]; then
    (cd "$dir" && "$CARGO" test --doc --locked --offline --workspace --no-fail-fast --color never 2>&1) || rc=1
  fi
  return "$rc"
}

# run_root DIR LABEL [offline|auto]: cargo test --locked in DIR; red on a test
# failure or when no test ran at all.
run_root() {
  local dir="$1" label="$2" mode="${3:-offline}" log passed skipped ignored
  [[ -f "$dir/Cargo.toml" ]] || {
    echo "✗ server-rust: $label missing ($dir/Cargo.toml)" >&2
    return 1
  }
  # an archive run has no registry cache and compiles nothing: skip the fetch
  if [[ "$mode" == auto && -z "${SERVER_RUST_NEXTEST_ARCHIVE:-}" ]] && ! (cd "$dir" && "$CARGO" fetch --locked --offline >/dev/null 2>&1); then
    echo "server-rust: $label dependencies not cached; fetching the locked versions"
    (cd "$dir" && "$CARGO" fetch --locked) || {
      echo "✗ server-rust: $label cargo fetch --locked failed" >&2
      return 1
    }
  fi
  log="$(mktemp)"
  if [[ "$label" == workspace-doc ]]; then
    nextest=0
    if ! (cd "$dir" && "$CARGO" test --doc --locked --offline --workspace --no-fail-fast 2>&1) | tee "$log"; then
      rm -f "$log"
      echo "✗ server-rust: $label cargo test --doc failed" >&2
      return 1
    fi
  elif [[ "${SERVER_RUST_NEXTEST:-}" == 1 && ( "$label" == workspace || "${SERVER_RUST_NEXTEST_FIXTURE:-}" == 1 ) ]]; then
    nextest=1
    if ! nextest_tests "$dir" "$label" 2>&1 | tee "$log"; then
      rm -f "$log"
      echo "✗ server-rust: $label cargo nextest failed" >&2
      return 1
    fi
  else
    nextest=0
    if ! (cd "$dir" && "$CARGO" test --locked --offline --workspace --no-fail-fast 2>&1) | tee "$log"; then
      rm -f "$log"
      echo "✗ server-rust: $label cargo test failed" >&2
      return 1
    fi
  fi
  # libtest result lines start at column 0; nextest indents the per-test copies, so in
  # nextest mode these awk sums cover only the `cargo test --doc` part.
  passed="$(awk '/^test result: ok\./ { n += $4 } END { print n + 0 }' "$log")"
  ignored="$(awk '/^test result: / { n += $8 } END { print n + 0 }' "$log")"
  if [[ "$nextest" == 1 ]]; then
    # "Summary [ 12.3s] 12983 tests run: 12983 passed (3 slow), 0 skipped": a test nextest
    # did not run (ignored, filtered) counts as skipped. No summary line is red.
    local summary np nk
    summary="$(grep -E '^ *Summary \[' "$log" | tail -1 || true)"
    if [[ -z "$summary" ]]; then
      rm -f "$log"
      echo "✗ server-rust: $label nextest printed no summary line" >&2
      return 1
    fi
    np="$(sed -nE 's/.* ([0-9]+) passed.*/\1/p' <<<"$summary")"
    nk="$(sed -nE 's/.* ([0-9]+) skipped.*/\1/p' <<<"$summary")"
    # a partition shard, -E filter, or shard filter file counts non-selected tests as skipped (ignored tests are rejected separately)
    [[ -n "${SERVER_RUST_NEXTEST_PARTITION:-}" || -n "${SERVER_RUST_NEXTEST_FILTER:-}" || -n "${SERVER_RUST_NEXTEST_FILTER_FILE:-}" ]] && nk=0
    passed=$((passed + ${np:-0}))
    ignored=$((ignored + ${nk:-0}))
  fi
  skipped="$(grep -cE '^ *CONFORMANCE-SKIP ' "$log" || true)"
  # Every DB skip marker (`<NAME>-SKIP (reason=…`: CONFORMANCE-SKIP,
  # SETJOIN-PG-DB-SKIP, any later one), counted per marker.
  # Unanchored: libtest can print a "test name ... " prefix on the same line.
  db_skips="$(grep -oE '[A-Z][A-Z0-9-]*-SKIP \(reason=' "$log" | sed 's/ (reason=$//' | sort | uniq -c || true)"
  rm -f "$log"
  if [[ "$passed" -eq 0 ]]; then
    echo "✗ server-rust: $label ran zero tests" >&2
    return 1
  fi
  if [[ "$ignored" -gt 0 ]]; then
    echo "✗ server-rust: $label ignored $ignored test(s)" >&2
    return 1
  fi
  echo "✓ server-rust: $label $passed tests passed"
  if [[ "$skipped" -gt 0 ]]; then
    echo "CONFORMANCE-SKIP (reason=no-db count=$skipped root=$label) — DB-backed cases counted above did NOT run"
  fi
  if [[ -n "$db_skips" ]]; then
    local total=0 count marker
    while read -r count marker; do
      echo "DB-SKIP (marker=$marker count=$count root=$label) — counted as ok above, did NOT run"
      total=$((total + count))
    done <<<"$db_skips"
    if [[ "${REQUIRE_DB:-}" == 1 ]]; then
      echo "✗ server-rust: $label skipped $total DB-backed test(s) under REQUIRE_DB=1" >&2
      return 1
    fi
  fi
}

# cargo deny with a live advisory fetch: retry (3 tries, 30 s apart) only when the output shows a
# fetch/network failure; a real advisory, ban, licence or source finding fails at once.
cargo_deny_retry() {
  local dir="$1" attempt out rc
  for attempt in 1 2 3; do
    out="$(mktemp)"
    if (cd "$dir" && "$CARGO" deny --locked check) >"$out" 2>&1; then rc=0; else rc=$?; fi
    cat "$out"
    if [[ "$rc" -eq 0 ]]; then rm -f "$out"; return 0; fi
    if [[ "$attempt" -lt 3 ]] && grep -qiE 'EAI_AGAIN|failed to (fetch|resolve)|could not resolve|Temporary failure in name resolution|(connection|operation) (reset|refused|timed out)|unable to (fetch|update)|network (error|failure)|failed to fetch advisory' "$out"; then
      echo "cargo deny: fetch/network error (attempt $attempt/3), retrying in 30 s" >&2
      rm -f "$out"
      sleep 30
      continue
    fi
    rm -f "$out"
    return "$rc"
  done
}

check_tree() {
  local base="$ROOT/server" rc=0
  local stages="${SERVER_RUST_STAGES-static,workspace,roots}"
  if [[ "${LANE_JOB_TAG:-}" == roots && ( ",$stages," != *,static,* || ",$stages," != *,roots,* ) ]]; then
    echo "✗ server-rust: roots job requires static and roots stages" >&2
    return 1
  fi
  if ! command -v "$CARGO" >/dev/null 2>&1; then
    if [[ "${LANE_JOB_TAG:-}" == roots ]]; then
      echo "✗ server-rust: roots job requires cargo" >&2
      return 1
    fi
    echo "SERVER-RUST-SKIP (reason=cargo-not-found cargo=$CARGO) — Rust server tests NOT run"
    return 0
  fi
  if [[ ! "$stages" =~ ^(static|workspace|roots)(,(static|workspace|roots))*$ ]]; then
    echo "✗ server-rust: invalid SERVER_RUST_STAGES: $stages" >&2
    return 1
  fi
  if [[ ",$stages," == *,static,* ]]; then
    python3 "$ROOT/scripts/ci/test-lane-shard-plan.py" || return 1
    python3 "$ROOT/scripts/ci/test-merge-lane-shards.py" || return 1
    python3 "$ROOT/scripts/ci/test-lane-coverage.py" || return 1
    python3 "$ROOT/scripts/guards/check-rust-family-isolation.py" "$base" || return 1
    python3 "$base/tests/family-isolation/test_guard.py" || return 1
    python3 "$ROOT/scripts/guards/check-rust-license-exceptions.py" "$base" || return 1
    cargo_deny_retry "$base" || return 1
    python3 "$base/tests/license-policy/test_policy.py" || return 1
  fi
  if [[ ",$stages," == *,workspace,* ]]; then
    run_root "$base" "workspace" auto || rc=1
  fi
  if [[ ",$stages," == *,roots,* ]]; then
    if [[ "${LANE_JOB_TAG:-}" == roots ]]; then
      python3 "$ROOT/scripts/ci/test-lane-nextest.py" || rc=1
    fi
    if [[ ",$stages," != *,workspace,* ]]; then
      run_root "$base" "workspace-doc" auto || rc=1
    fi
    run_root "$base/tools/bench-mark-read" "bench-mark-read" offline || rc=1
  fi
  return "$rc"
}

# make_crate DIR BODY: a dependency-free throwaway crate whose lib.rs is BODY.
make_crate() {
  mkdir -p "$1/src"
  printf '[package]\nname = "guard-fixture"\nversion = "0.0.0"\nedition = "2021"\n\n[workspace]\n' >"$1/Cargo.toml"
  printf '%s\n' "$2" >"$1/src/lib.rs"
  (cd "$1" && "$CARGO" generate-lockfile --offline >/dev/null 2>&1)
}

self_test() {
  local tmp out ok=1
  if ! command -v "$CARGO" >/dev/null 2>&1; then
    echo "SERVER-RUST-SKIP (reason=cargo-not-found cargo=$CARGO) — self-test NOT run"
    return 0
  fi
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" RETURN
  export CARGO_TARGET_DIR="$tmp/target"

  make_crate "$tmp/red" '#[test] fn broken() { assert_eq!(1 + 1, 3); }'
  if run_root "$tmp/red" "fixture-failing-test" >/dev/null 2>&1; then
    echo "✗ self-test: a failing Rust test did not turn the guard red" >&2
    ok=0
  fi

  make_crate "$tmp/green" '#[test] fn fixed() { assert_eq!(1 + 1, 2); }'
  if ! run_root "$tmp/green" "fixture-passing-test" >/dev/null 2>&1; then
    echo "✗ self-test: a passing Rust test turned the guard red" >&2
    ok=0
  fi

  make_crate "$tmp/ignored" '#[test] fn passing() {} #[test] #[ignore] fn ignored() {}'
  if REQUIRE_DB=1 run_root "$tmp/ignored" "fixture-ignored-test" >/dev/null 2>&1; then
    echo "✗ self-test: an ignored Rust test passed under REQUIRE_DB=1" >&2
    ok=0
  fi

  make_crate "$tmp/empty" 'pub fn untested() {}'
  if run_root "$tmp/empty" "fixture-no-tests" >/dev/null 2>&1; then
    echo "✗ self-test: a root with zero tests passed" >&2
    ok=0
  fi

  # A DB skip marker written past libtest's capture (as every DB-backed
  # test does): counted in the summary, and red under REQUIRE_DB=1.
  make_crate "$tmp/skip" '#[test] fn db_case() { use std::io::Write; let _ = std::io::stderr().lock().write_all(b"SETJOIN-PG-DB-SKIP (reason=no-dsn) test=db_case\n"); }'
  out="$(REQUIRE_DB='' run_root "$tmp/skip" "fixture-db-skip" 2>&1)" || {
    echo "✗ self-test: a DB skip without REQUIRE_DB turned the guard red" >&2
    ok=0
  }
  if ! grep -q '^DB-SKIP (marker=SETJOIN-PG-DB-SKIP count=1 root=fixture-db-skip)' <<<"$out"; then
    echo "✗ self-test: a SETJOIN-PG-DB-SKIP line was not counted in the summary" >&2
    ok=0
  fi
  if REQUIRE_DB=1 run_root "$tmp/skip" "fixture-db-skip-required" >/dev/null 2>&1; then
    echo "✗ self-test: a DB skip under REQUIRE_DB=1 passed" >&2
    ok=0
  fi

  # The same guards through the nextest path (parallel lane, #550).
  # Identical fixture package names collide in one target dir (cargo hashes the package, not
  # its path), so each nextest fixture gets its own.
  nx_root() { CARGO_TARGET_DIR="$tmp/target-$2" run_root "$@"; }
  if "$CARGO" nextest --version >/dev/null 2>&1; then
    export SERVER_RUST_NEXTEST=1 SERVER_RUST_NEXTEST_FIXTURE=1
    if nx_root "$tmp/red" "fixture-nextest-failing" >/dev/null 2>&1; then
      echo "✗ self-test: a failing test did not turn the nextest path red" >&2
      ok=0
    fi
    if ! nx_root "$tmp/green" "fixture-nextest-passing" >/dev/null 2>&1; then
      echo "✗ self-test: a passing test turned the nextest path red" >&2
      ok=0
    fi
    if REQUIRE_DB=1 nx_root "$tmp/ignored" "fixture-nextest-ignored" >/dev/null 2>&1; then
      echo "✗ self-test: an ignored test passed the nextest path" >&2
      ok=0
    fi
    if nx_root "$tmp/empty" "fixture-nextest-no-tests" >/dev/null 2>&1; then
      echo "✗ self-test: zero tests passed the nextest path" >&2
      ok=0
    fi
    out="$(REQUIRE_DB='' nx_root "$tmp/skip" "fixture-nextest-db-skip" 2>&1)" || {
      echo "✗ self-test: a DB skip without REQUIRE_DB turned the nextest path red" >&2
      ok=0
    }
    if ! grep -q '^DB-SKIP (marker=SETJOIN-PG-DB-SKIP count=1 root=fixture-nextest-db-skip)' <<<"$out"; then
      echo "✗ self-test: the nextest path did not count a SETJOIN-PG-DB-SKIP line" >&2
      ok=0
    fi
    if REQUIRE_DB=1 nx_root "$tmp/skip" "fixture-nextest-db-skip-required" >/dev/null 2>&1; then
      echo "✗ self-test: a DB skip under REQUIRE_DB=1 passed the nextest path" >&2
      ok=0
    fi
    unset SERVER_RUST_NEXTEST SERVER_RUST_NEXTEST_FIXTURE
  else
    echo "SERVER-RUST-SKIP (reason=nextest-not-found) — nextest guard self-test NOT run"
  fi

  if run_root "$tmp/absent" "fixture-missing-root" >/dev/null 2>&1; then
    echo "✗ self-test: a missing Cargo root passed" >&2
    ok=0
  fi

  if out="$(SERVER_RUST_STAGES=bogus bash "${BASH_SOURCE[0]}" 2>&1)" || [[ "$out" != *"invalid SERVER_RUST_STAGES"* ]]; then
    echo "✗ self-test: an unknown test stage was not rejected" >&2
    ok=0
  fi
  local incomplete
  for incomplete in static roots workspace; do
    if out="$(LANE_JOB_TAG=roots SERVER_RUST_CARGO="$tmp/no-such-cargo" SERVER_RUST_STAGES="$incomplete" bash "${BASH_SOURCE[0]}" 2>&1)" || [[ "$out" != *"roots job requires"* ]]; then
      echo "✗ self-test: incomplete roots job ($incomplete) was not rejected" >&2
      ok=0
    fi
  done
  if out="$(LANE_JOB_TAG=roots SERVER_RUST_CARGO="$tmp/no-such-cargo" SERVER_RUST_STAGES=static,roots bash "${BASH_SOURCE[0]}" 2>&1)"; then
    echo "✗ self-test: roots job certified a missing toolchain" >&2
    ok=0
  fi
  out="$(SERVER_RUST_CARGO="$tmp/no-such-cargo" bash "${BASH_SOURCE[0]}" 2>&1)" || {
    echo "✗ self-test: missing cargo exited non-zero" >&2
    ok=0
  }
  if ! grep -q '^SERVER-RUST-SKIP (reason=cargo-not-found' <<<"$out"; then
    echo "✗ self-test: missing cargo did not print the SERVER-RUST-SKIP line" >&2
    ok=0
  fi

  [[ "$ok" == 1 ]] || return 1
  echo "✓ check-server-rust self-test: failing or ignored test → red, passing → green, zero tests → red, DB skip → counted (red under REQUIRE_DB=1), missing root → red, no cargo → SKIP"
}

case "${1:-}" in
  --self-test) self_test ;;
  "") check_tree ;;
  *)
    echo "usage: check-server-rust.sh [--self-test]" >&2
    exit 2
    ;;
esac

# Workspace includes calendar-format, shared Go ICS bytes (#526); floor remains 1.97.1.
