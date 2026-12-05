#!/usr/bin/env bash
# Exercise the guard manifest's known-red contract and verify each guard runs exactly once.
source "$(dirname "$0")/_base.sh"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/scripts/guards"
cp "$ROOT/scripts/_base.sh" "$ROOT/scripts/run-guards.sh" "$tmp/scripts/"
export GUARD_TEST_CALLS="$tmp/calls"
cat > "$tmp/scripts/guards/check-green.sh" <<'GUARD'
echo green >> "$GUARD_TEST_CALLS"
GUARD
cat > "$tmp/scripts/guards/check-red.sh" <<'GUARD'
echo red >> "$GUARD_TEST_CALLS"
exit 1
GUARD

fail=0
expect() {
  local want="$1" label="$2" reason="$3" calls="$4" rc=0
  shift 4
  : > "$GUARD_TEST_CALLS"
  bash "$tmp/scripts/run-guards.sh" "$@" > "$tmp/result" 2>&1 || rc=$?
  if [[ "$rc" != "$want" || "$(sort "$GUARD_TEST_CALLS")" != "$calls" ]] || ! grep -Fq -- "$reason" "$tmp/result"; then
    echo "run-guards self-test FAILED: $label (rc=$rc, jobs=$RUN_GUARDS_JOBS)" >&2
    cat "$tmp/result" "$GUARD_TEST_CALLS" >&2
    fail=1
  else
    echo "  ✓ $label"
  fi
}
printf 'check-red # #1\n' > "$tmp/red.txt"
printf 'check-red # #1\ncheck-green # #1\n' > "$tmp/stale.txt"
printf 'check-nope # #1\n' > "$tmp/unknown.txt"
both=$'green\nred'
for RUN_GUARDS_JOBS in 1 4; do
  export RUN_GUARDS_JOBS
  expect 1 "unlisted red guard fails" "FAILED:  check-red" "$both"
  expect 0 "listed red guard is tolerated" "KNOWN RED (tolerated via $tmp/red.txt): check-red" "$both" --known-red "$tmp/red.txt"
  expect 1 "listed guard that passes fails the run (ratchet)" "stale known-red: check-green" "$both" --known-red "$tmp/stale.txt"
  expect 2 "unknown known-red name is rejected" "known-red entry has no guard: check-nope" "" --known-red "$tmp/unknown.txt"
done
exit "$fail"
