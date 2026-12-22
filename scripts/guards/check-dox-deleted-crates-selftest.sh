#!/usr/bin/env bash
# Negative and positive self-test for check-dox-deleted-crates.sh.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-dox-deleted-crates.sh"

TMP="$(mktemp -d)" || exit 1
trap 'rm -rf "$TMP"' EXIT

fail=0
pass() { echo "    ok   $1"; }
bad() {
  echo "    FAIL $1"
  fail=1
}

init_repo() {
  mkdir -p "$TMP/repo/server/crates/demo/src" "$TMP/repo/docs/standards" || exit 1
  printf '# Getting started\n\nUses `old-crate`.\n' >"$TMP/repo/README.md"
  printf 'Build with `old_crate`.\n' >"$TMP/repo/CONTRIBUTING.md"
  printf 'Use `old-crate`.\n' >"$TMP/repo/docs/standards/BUILD.md"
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
# HL-16 (#756). A surviving dependency was valid in these three files at
# baseline. Dropping it requires cleaning each active reference separately.
expect_fail "tracked README still names the deleted crate" "README.md:3: stale reference to deleted crate \`old-crate\`"
printf 'Replaced `old-crate` in #999.\n' >"$TMP/repo/README.md"
expect_fail "contributor instructions still use the underscore alias" "CONTRIBUTING.md:1: stale reference to deleted crate \`old-crate\`"
printf 'See the build standard.\n' >"$TMP/repo/CONTRIBUTING.md"
expect_fail "tracked standard still names the deleted crate" "docs/standards/BUILD.md:1: stale reference to deleted crate \`old-crate\`"
printf 'Use the direct signer.\n' >"$TMP/repo/docs/standards/BUILD.md"

expect_fail "unmodified stale DOX caught" "server/crates/demo/DOX.md:3: stale reference to deleted crate \`old-crate\`"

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

mkdir -p "$TMP/repo/docs/archive" || exit 1
printf 'Previously used `old-crate`.\n' >"$TMP/repo/docs/archive/BUILD.md"
expect_pass "updated retirement cue and archived history are valid"
standard="docs/standards/Build policy.md"
printf 'Removed `old-crate`.\nBuild with `old_crate`.\n' >"$TMP/repo/$standard"
expect_fail "new standard needs a cue on the actual line" "$standard:2: stale reference"
printf 'Removed `old-crate`.\n' >"$TMP/repo/$standard"
expect_pass "explicit retirement in a new standard passes"

# A Markdown symlink must never pull unrelated content into diagnostics.
printf 'Private fixture `old-crate`.\n' >"$TMP/outside.md"
ln -s "$TMP/outside.md" "$TMP/repo/docs/standards/linked.md" || exit 1
expect_fail "external standard symlink rejected" "docs/standards/linked.md: unsafe"
rm "$TMP/repo/docs/standards/linked.md" || exit 1
expect_pass "removing the link restores the valid fixture"

# Missing path bullet in server/AGENTS.md -> fails even without dependency change.
printf '\n- `crates/ghost` (`ghost`)\n' >>"$TMP/repo/server/AGENTS.md"
expect_fail "missing server/AGENTS.md crate bullet caught" "crates/ghost"

# A source export still checks local layout without Git history.
mkdir -p "$TMP/export/server/crates/demo" || exit 1
cp "$TMP/repo/server/AGENTS.md" "$TMP/export/server/" || exit 1
if bash "$GUARD" --root "$TMP/export" >"$TMP/out" 2>&1; then
  bad "missing crate in an export was accepted"
elif grep -Fq 'crates/ghost' "$TMP/out"; then
  pass "missing crate caught without a Git base"
else
  bad "unexpected failure in an export"
fi

if [ "$fail" -ne 0 ]; then
  echo "check-dox-deleted-crates self-test: FAILED"
  exit 1
fi
echo "check-dox-deleted-crates self-test: PASS"
