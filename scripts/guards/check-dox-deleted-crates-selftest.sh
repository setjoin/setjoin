#!/usr/bin/env bash
# Negative and positive self-test for check-dox-deleted-crates.sh.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-dox-deleted-crates.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail=0
pass() { echo "    ok   $1"; }
bad() {
  echo "    FAIL $1"
  fail=1
}

init_repo() {
  rm -rf "$TMP/repo"
  mkdir -p "$TMP/repo/server/crates/demo/src"
  cat >"$TMP/repo/server/AGENTS.md" <<'MD'
# server

- `crates/demo` (`demo`)
MD
  cat >"$TMP/repo/server/DOX.md" <<'MD'
# Server workspace

Root DOX note.
MD
  cat >"$TMP/repo/server/Cargo.lock" <<'LOCK'
version = 3

[[package]]
name = "old-crate"
version = "0.1.0"
LOCK
  cat >"$TMP/repo/server/crates/demo/Cargo.toml" <<'TOML'
[package]
name = "demo"
version = "0.0.0"

[dependencies]
old-crate = "=0.1.0"
TOML
  cat >"$TMP/repo/server/crates/demo/DOX.md" <<'MD'
# Demo

Uses `old-crate` for XML signing.
MD
  git -C "$TMP/repo" init -q
  git -C "$TMP/repo" config user.email "test@example.invalid"
  git -C "$TMP/repo" config user.name "Test"
  git -C "$TMP/repo" add -A
  git -C "$TMP/repo" commit -q -m "base"
}

run_guard() {
  bash "$GUARD" --root "$TMP/repo" --base HEAD >"$TMP/out" 2>&1
}

expect_pass() {
  local name="$1"
  if run_guard; then
    pass "$name"
  else
    bad "$name — expected PASS"
    sed 's/^/        /' "$TMP/out"
  fi
}

expect_fail() {
  local name="$1" needle="$2"
  if run_guard; then
    bad "$name — expected FAIL ($needle)"
  elif grep -qF "$needle" "$TMP/out"; then
    pass "$name"
  else
    bad "$name — failed without '$needle'"
    sed 's/^/        /' "$TMP/out"
  fi
}

echo "==> check-dox-deleted-crates self-test"

init_repo
expect_pass "baseline clean"

# Remove old-crate without updating DOX.md -> must fail.
cat >"$TMP/repo/server/Cargo.lock" <<'LOCK'
version = 3
LOCK
cat >"$TMP/repo/server/crates/demo/Cargo.toml" <<'TOML'
[package]
name = "demo"
version = "0.0.0"

[dependencies]
TOML
expect_fail "unmodified stale DOX caught" "old-crate"

# Touch DOX.md without a retirement cue -> still must fail.
printf '\nExtra note.\n' >>"$TMP/repo/server/crates/demo/DOX.md"
expect_fail "modified DOX without retirement cue caught" "old-crate"

# Explicit replacement cue in modified DOX.md -> passes.
cat >"$TMP/repo/server/crates/demo/DOX.md" <<'MD'
# Demo

Direct XML signer (replacing `old-crate` in #999).
MD
expect_pass "explicit replacement note passes"

# Removing the deleted crate name entirely -> passes.
cat >"$TMP/repo/server/crates/demo/DOX.md" <<'MD'
# Demo

Direct XML signer.
MD
expect_pass "deleted mention removed passes"

# Stale mention in root-level server/DOX.md -> must fail.
printf '\nStill uses `old-crate`.\n' >>"$TMP/repo/server/DOX.md"
expect_fail "root-level server/DOX.md stale crate caught" "server/DOX.md"
cat >"$TMP/repo/server/DOX.md" <<'MD'
# Server workspace

Root DOX note.
MD

# Missing path bullet in server/AGENTS.md -> fails even without dependency change.
printf '\n- `crates/ghost` (`ghost`)\n' >>"$TMP/repo/server/AGENTS.md"
expect_fail "missing server/AGENTS.md crate bullet caught" "crates/ghost"

if [ "$fail" -ne 0 ]; then
  echo "check-dox-deleted-crates self-test: FAILED"
  exit 1
fi
echo "check-dox-deleted-crates self-test: PASS"
