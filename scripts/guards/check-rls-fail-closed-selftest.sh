#!/usr/bin/env bash
# Self-test for scripts/guards/check-rls-fail-closed.sh.
# Plants WarnReleaseN, BootPosture::bare(), install.sh permissive/exit-2,
# upgrade.sh exit-2, and missing DB_WORKER_DSN regressions in temp copies and
# proves the guard fires on every one before passing on HEAD.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-rls-fail-closed.sh"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/check-rls-fail-closed-selftest.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# Copy only the small subset of files the guard inspects.
mkdir -p "$tmp/server/crates/boot/src" \
  "$tmp/server/crates/pg/src" \
  "$tmp/server/bins/auth/src" \
  "$tmp/server/bins/setjoind/src" \
  "$tmp/server/bins/mailctl/src/direct"
cp "$ROOT/server/crates/boot/src/lib.rs" "$tmp/server/crates/boot/src/lib.rs"
cp "$ROOT/server/crates/pg/src/rls_preflight.rs" "$tmp/server/crates/pg/src/rls_preflight.rs"
cp "$ROOT/server/bins/auth/src/lib.rs" "$tmp/server/bins/auth/src/lib.rs"
cp "$ROOT/server/bins/setjoind/src/"{main,lib}.rs "$tmp/server/bins/setjoind/src/"
cp "$ROOT/server/bins/mailctl/src/direct/rls.rs" "$tmp/server/bins/mailctl/src/direct/rls.rs"
cp "$ROOT/server/bins/mailctl/src/direct/migration.rs" "$tmp/server/bins/mailctl/src/direct/migration.rs"
cp "$ROOT/deploy/scripts/install.sh" "$tmp/install.sh"
cp "$ROOT/deploy/scripts/upgrade.sh" "$tmp/upgrade.sh"
cp "$ROOT/scripts/ci/server-rust-parallel-lane.sh" "$tmp/parallel-lane.sh"

run_guard() {
  SERVER_RUST_DIR="$tmp/server" \
    INSTALL_SH="$tmp/install.sh" \
    UPGRADE_SH="$tmp/upgrade.sh" \
    PARALLEL_LANE_SH="$tmp/parallel-lane.sh" \
    bash "$GUARD"
}

expect_fire() {
  local label="$1" needle="$2" out="" status=0
  out="$(run_guard 2>&1)" || status=$?
  if [[ "$status" != 1 ]]; then
    echo "selftest FAIL: expected exit 1 for $label, got $status" >&2
    exit 1
  fi
  if ! grep -Fq -- "$needle" <<<"$out"; then
    echo "selftest FAIL ($label): missing expected diagnostic '$needle' in:" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
}

# Baseline on clean copy must pass.
run_guard >/dev/null

# A failed recursive search must not be mistaken for zero matches.
(
  grep() {
    if [[ "$1" == -rn ]]; then
      return 2
    fi
    command grep "$@"
  }
  export -f grep
  expect_fire "entrypoint scan error" "production entrypoint scan for WarnReleaseN failed (grep exit 2)"
)

# Mutant 1: a production entry point opts out of enforcement.
printf 'let _ = EnforcementMode::WarnReleaseN;\n' >>"$tmp/server/bins/setjoind/src/main.rs"
expect_fire "WarnReleaseN in bins/setjoind/src" "production entrypoint references WarnReleaseN"
cp "$ROOT/server/bins/setjoind/src/main.rs" "$tmp/server/bins/setjoind/src/main.rs"

# Mutant 2: BootPosture::bare() reverted to WarnReleaseN.
cp "$ROOT/server/crates/pg/src/rls_preflight.rs" "$tmp/rls_preflight.orig"
awk '/pub fn bare\(\) -> Self/,/^[[:space:]]*\}/ { gsub(/FailClosedReleaseNPlus1/, "WarnReleaseN") } { print }' \
  "$tmp/rls_preflight.orig" >"$tmp/server/crates/pg/src/rls_preflight.rs"
expect_fire "BootPosture::bare() WarnReleaseN" "BootPosture::bare() in rls_preflight.rs uses WarnReleaseN"
mv "$tmp/rls_preflight.orig" "$tmp/server/crates/pg/src/rls_preflight.rs"

# Package apply and owner provisioning are both production entrypoints.
for module in rls migration; do
  printf 'let _ = EnforcementMode::WarnReleaseN;\n' >>"$tmp/server/bins/mailctl/src/direct/$module.rs"
  expect_fire "mailctl $module" "production entrypoint references WarnReleaseN"
  cp "$ROOT/server/bins/mailctl/src/direct/$module.rs" "$tmp/server/bins/mailctl/src/direct/$module.rs"
done

# Mutant 3: install.sh exit-2 advisory branch planted.
cp "$tmp/install.sh" "$tmp/install.orig"
printf 'if [ "$_preflight_rc" -eq 2 ]; then info warn; fi\n' >>"$tmp/install.sh"
expect_fire "install.sh exit-2 advisory" "install.sh still treats mailctl schema preflight exit 2 as advisory"
mv "$tmp/install.orig" "$tmp/install.sh"

# Mutant 4: upgrade.sh exit-2 advisory branch planted.
cp "$tmp/upgrade.sh" "$tmp/upgrade.orig"
printf 'if [ "${_preflight_rc}" -eq 20 ]; then echo warn; fi\n' >>"$tmp/upgrade.sh"
printf 'if [ "$_preflight_rc" -eq 20 ]; then echo warn; fi\n' >>"$tmp/upgrade.sh"
run_guard >/dev/null
printf 'if [ "${_preflight_rc}" -eq 2 ]; then echo warn; fi\n' >>"$tmp/upgrade.sh"
expect_fire "upgrade.sh exit-2 advisory" "upgrade.sh still treats mailctl schema preflight exit 2 as advisory"
mv "$tmp/upgrade.orig" "$tmp/upgrade.sh"

# A comment, a late check, or a function without the CLI call cannot satisfy the gate.
cp "$tmp/upgrade.sh" "$tmp/upgrade.orig"
for edit in 's/^preflight$/# preflight/' '/^preflight$/d; /^close_listeners$/a preflight' 's|/mailctl" schema preflight|/mailctl" schema status|'; do
  sed "$edit" "$tmp/upgrade.orig" >"$tmp/upgrade.sh"
  expect_fire "invalid refresh preflight" "upgrade.sh must run schema preflight before closing listeners on refresh"
done
mv "$tmp/upgrade.orig" "$tmp/upgrade.sh"

# Mutant 8: parallel lane drops DB_WORKER_DSN export.
cp "$tmp/parallel-lane.sh" "$tmp/parallel-lane.orig"
grep -v '^export DB_WORKER_DSN=' "$tmp/parallel-lane.orig" >"$tmp/parallel-lane.sh"
expect_fire "missing DB_WORKER_DSN in parallel lane" "server-rust-parallel-lane.sh does not export DB_WORKER_DSN"
mv "$tmp/parallel-lane.orig" "$tmp/parallel-lane.sh"

# Real repository HEAD must pass.
bash "$GUARD" >/dev/null
printf 'check-rls-fail-closed selftest: PASS (all planted mutants caught + HEAD clean).\n'
