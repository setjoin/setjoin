#!/usr/bin/env bash
# Lightweight coverage-only nextest wrapper for pure in-memory unit tests.
# Captures per-case sparse .profdata into $LANE_SHARD_COVERAGE_PROF_DIR without
# touching Postgres (leak_guard stays enforced on the base test database).
set -u

if [ -z "${LANE_SHARD_COVERAGE_PROF_DIR:-}" ] || [ -z "${NEXTEST_RUN_ID:-}" ]; then
  exec "$@"
fi

hash256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | cut -d' ' -f1
  else
    shasum -a 256 | cut -d' ' -f1
  fi
}

resolve_profdata() {
  if [ -n "${LANE_LLVM_PROFDATA:-}" ] && [ -x "$LANE_LLVM_PROFDATA" ]; then
    printf '%s\n' "$LANE_LLVM_PROFDATA"
    return 0
  fi
  local sysroot host cand
  sysroot="$(rustc --print sysroot 2>/dev/null || true)"
  host="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
  cand="$sysroot/lib/rustlib/$host/bin/llvm-profdata"
  if [ -n "$sysroot" ] && [ -n "$host" ] && [ -x "$cand" ]; then
    printf '%s\n' "$cand"
    return 0
  fi
  command -v llvm-profdata 2>/dev/null || return 1
}

prof_tmp="$(mktemp -d)"
trap 'rm -rf "$prof_tmp"' EXIT
trap 'exit 143' TERM INT HUP
rc=0
LLVM_PROFILE_FILE="$prof_tmp/%p-%m.profraw" "$@" || rc=$?
rm -f default_*.profraw 2>/dev/null || true

if [ "$rc" -eq 0 ]; then
  raws=()
  for f in "$prof_tmp"/*.profraw; do
    [ -s "$f" ] && raws+=("$f")
  done
  if [ "${#raws[@]}" -eq 0 ]; then
    echo "LANE-COVERAGE-FAIL: coverage case ${NEXTEST_BINARY_ID:-?}::${NEXTEST_TEST_NAME:-?} produced no non-empty .profraw" >&2
    exit 98
  fi
  profdata_bin="$(resolve_profdata)" || {
    echo "LANE-COVERAGE-FAIL: llvm-profdata not found for ${NEXTEST_BINARY_ID:-?}::${NEXTEST_TEST_NAME:-?}" >&2
    exit 98
  }
  if ! "$profdata_bin" merge -sparse -o "$prof_tmp/case.profdata" "${raws[@]}"; then
    echo "LANE-COVERAGE-FAIL: llvm-profdata merge failed for ${NEXTEST_BINARY_ID:-?}::${NEXTEST_TEST_NAME:-?}" >&2
    exit 98
  fi
  rm -f "${raws[@]}"

  case_key="$(printf '%s|%s' "${NEXTEST_BINARY_ID:-?}" "${NEXTEST_TEST_NAME:-?}" | hash256 | cut -c1-32)"
  if ! mkdir -p "$LANE_SHARD_COVERAGE_PROF_DIR"; then
    echo "LANE-COVERAGE-FAIL: failed creating $LANE_SHARD_COVERAGE_PROF_DIR" >&2
    exit 98
  fi
  shard_tmp="$LANE_SHARD_COVERAGE_PROF_DIR/$case_key.profdata.tmp.$$"
  if ln "$prof_tmp/case.profdata" "$shard_tmp" 2>/dev/null || cp "$prof_tmp/case.profdata" "$shard_tmp"; then
    if ! mv -f "$shard_tmp" "$LANE_SHARD_COVERAGE_PROF_DIR/$case_key.profdata"; then
      rm -f "$shard_tmp" 2>/dev/null || true
      echo "LANE-COVERAGE-FAIL: failed publishing shard profdata for ${NEXTEST_BINARY_ID:-?}::${NEXTEST_TEST_NAME:-?}" >&2
      exit 98
    fi
  else
    rm -f "$shard_tmp" 2>/dev/null || true
    echo "LANE-COVERAGE-FAIL: failed staging shard profdata for ${NEXTEST_BINARY_ID:-?}::${NEXTEST_TEST_NAME:-?}" >&2
    exit 98
  fi
fi

exit "$rc"
