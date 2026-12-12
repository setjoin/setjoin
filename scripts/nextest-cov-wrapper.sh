#!/usr/bin/env bash
# One sparse LLVM profile per successful nextest invocation. Both the pure
# wrapper and the DB wrapper use this path, including instrumented children.
set -euo pipefail

if [[ -z "${LANE_SHARD_COVERAGE_PROF_DIR:-}" ]]; then
  exec "$@"
fi
: "${NEXTEST_RUN_ID:?}" "${NEXTEST_BINARY_ID:?}" "${NEXTEST_TEST_NAME:?}"

fail() {
  echo "LANE-COVERAGE-FAIL: $NEXTEST_BINARY_ID::$NEXTEST_TEST_NAME: $*" >&2
  exit 98
}

[[ "${NEXTEST_ATTEMPT:-1}" == 1 ]] || fail "refusing retry attempt $NEXTEST_ATTEMPT"
prof_tmp="$(mktemp -d "$LANE_SHARD_COVERAGE_PROF_DIR/.case-XXXXXXXX")"
trap 'rm -rf "$prof_tmp"' EXIT
trap 'exit 143' TERM INT HUP
LLVM_PROFILE_FILE="$prof_tmp/%p-%m.profraw" "$@" || exit $?

raws=("$prof_tmp"/*.profraw)
for file in "${raws[@]}"; do
  [[ -s "$file" ]] || fail "missing or empty .profraw"
done

profdata="${LANE_LLVM_PROFDATA:-}"
if [[ -z "$profdata" ]]; then
  host="$(rustc -vV | sed -n 's/^host: //p')"
  profdata="$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-profdata"
fi
[[ -x "$profdata" ]] || fail "missing Rust llvm-profdata"
"$profdata" merge --sparse -o "$prof_tmp/case.profdata" "${raws[@]}" || fail "llvm-profdata merge failed"
[[ -s "$prof_tmp/case.profdata" ]] || fail "empty llvm-profdata output"

hash256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum
  else
    shasum -a 256
  fi
}
case_key="$(printf '%s|%s' "$NEXTEST_BINARY_ID" "$NEXTEST_TEST_NAME" | hash256 | cut -c1-32)"
# A direct link on the shard volume publishes atomically without replacement.
ln "$prof_tmp/case.profdata" "$LANE_SHARD_COVERAGE_PROF_DIR/$case_key.profdata" ||
  fail "duplicate or unpublished profile for $case_key"
