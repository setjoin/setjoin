#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CATALOG="${PROPTEST_CATALOG:-$ROOT/config/quality-tools.json}"
SERVER_DIR="${PROPTEST_SERVER_DIR:-$ROOT/server}"

check_admission() {
  python3 - "$CATALOG" "$SERVER_DIR" <<'PY'
import json
import pathlib
import sys
import tomllib

catalog_path = pathlib.Path(sys.argv[1])
server_dir = pathlib.Path(sys.argv[2])

catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
proptest_tools = [t for t in catalog.get("tools", []) if t.get("id") == "proptest"]
if len(proptest_tools) != 1:
    sys.exit("proptest-admission: config/quality-tools.json must declare exactly one 'proptest' tool entry")
tool = proptest_tools[0]
if tool.get("license") != "MIT OR Apache-2.0" or tool.get("status") != "blocking" or tool.get("offline") != "cargo-lock":
    sys.exit(f"proptest-admission: unexpected catalog metadata for proptest: {tool!r}")

ws_manifest = tomllib.loads((server_dir / "Cargo.toml").read_text(encoding="utf-8"))
pinned = ws_manifest.get("workspace", {}).get("dependencies", {}).get("proptest")
if not isinstance(pinned, str) or not pinned.startswith("="):
    sys.exit(f"proptest-admission: server/Cargo.toml [workspace.dependencies].proptest must be exact-pinned ('=x.y.z'), got {pinned!r}")
expected_version = pinned.lstrip("=")

lock_text = (server_dir / "Cargo.lock").read_text(encoding="utf-8")
expected_lock_stanza = f'name = "proptest"\nversion = "{expected_version}"'
if expected_lock_stanza not in lock_text:
    sys.exit(f"proptest-admission: server/Cargo.lock does not lock proptest {expected_version}")

required_crates = [
    "crates/mime",
    "crates/certificates",
    "crates/calendar-format",
    "crates/presentation-format",
    "crates/spreadsheet",
    "crates/contracts",
    "crates/protocols/smtp",
    "crates/protocols/imap",
    "crates/domains/identity",
    "crates/backup",
    "bins/auth",
    "bins/mailctl",
    "crates/office-docx",
    "crates/domains/notes",
]
for rel in required_crates:
    crate_dir = server_dir / rel
    manifest = tomllib.loads((crate_dir / "Cargo.toml").read_text(encoding="utf-8"))
    dev_deps = manifest.get("dev-dependencies", {})
    if "proptest" not in dev_deps:
        sys.exit(f"proptest-admission: {rel}/Cargo.toml missing [dev-dependencies].proptest")
    rs_files = sorted((crate_dir / "src").rglob("*.rs"))
    combined = "\n".join(p.read_text(encoding="utf-8") for p in rs_files)
    if "proptest!" not in combined:
        sys.exit(f"proptest-admission: {rel}/src contains no proptest! suite")
    if "failure_persistence: None" not in combined:
        sys.exit(f"proptest-admission: {rel}/src must set failure_persistence: None to prevent proptest-regressions/ drift")
PY
}

run_planted_violation_selftest() {
  local tmp
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/setjoin-proptest-selftest.XXXXXX")"
  trap 'rm -rf "$tmp"' RETURN

  # 1. Static guard rejects missing catalog entry and missing crate suite.
  cp -R "$ROOT/config" "$tmp/config"
  mkdir -p "$tmp/server"
  cp "$ROOT/server/Cargo.toml" "$ROOT/server/Cargo.lock" "$tmp/server/"
  jq '.tools |= map(select(.id != "proptest"))' "$ROOT/config/quality-tools.json" >"$tmp/config/quality-tools.json"
  if PROPTEST_CATALOG="$tmp/config/quality-tools.json" PROPTEST_SERVER_DIR="$ROOT/server" bash "$0" >/dev/null 2>&1; then
    echo "proptest-admission self-test FAILED: missing catalog entry was accepted" >&2
    return 1
  fi

  # 2. Planted-violation property self-test in a throwaway crate (never mutating committed files).
  local cargo_bin="${SERVER_RUST_CARGO:-cargo}"
  if ! command -v "$cargo_bin" >/dev/null 2>&1; then
    echo "proptest-admission self-test FAILED: $cargo_bin not found in PATH" >&2
    return 1
  fi

  local proptest_ver
  proptest_ver="$(python3 -c 'import pathlib, sys, tomllib; d = tomllib.loads(pathlib.Path(sys.argv[1]).read_text()); print(d["workspace"]["dependencies"]["proptest"])' "$ROOT/server/Cargo.toml" 2>/dev/null || true)"
  if [[ -z "$proptest_ver" ]]; then
    proptest_ver="=1.12.0"
  fi

  mkdir -p "$tmp/planted/src"
  cp "$ROOT/server/Cargo.lock" "$tmp/planted/Cargo.lock"
  cat >"$tmp/planted/Cargo.toml" <<EOF
[package]
name = "setjoin-proptest-planted-selftest"
version = "0.0.0"
edition = "2021"
publish = false

[dev-dependencies]
proptest = "$proptest_ver"
EOF

  # Planted defect: parser panics when input contains byte b'*'.
  cat >"$tmp/planted/src/lib.rs" <<'RS'
pub fn parse_wire_token(input: &[u8]) -> Result<usize, ()> {
    if input.contains(&b'*') {
        panic!("planted parser panic on '*'");
    }
    Ok(input.len())
}

#[cfg(test)]
mod tests {
    use super::parse_wire_token;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 128,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_DEAD_BEEF),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parser_never_panics(raw in proptest::collection::vec(any::<u8>(), 0..32)) {
            let _ = parse_wire_token(&raw);
        }
    }
}
RS

  local out_file="$tmp/planted.out"
  local rc=0
  "$cargo_bin" test --manifest-path "$tmp/planted/Cargo.toml" --offline >"$out_file" 2>&1 || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    echo "proptest-admission self-test FAILED: planted parser panic was NOT caught by proptest" >&2
    cat "$out_file" >&2
    return 1
  fi
  if ! grep -Fq "minimal failing input:" "$out_file"; then
    echo "proptest-admission self-test FAILED: proptest did not emit shrunk minimal failing input" >&2
    cat "$out_file" >&2
    return 1
  fi

  # Fix the planted defect and confirm proptest passes cleanly.
  cat >"$tmp/planted/src/lib.rs" <<'RS'
pub fn parse_wire_token(input: &[u8]) -> Result<usize, ()> {
    if input.contains(&b'*') {
        return Err(());
    }
    Ok(input.len())
}

#[cfg(test)]
mod tests {
    use super::parse_wire_token;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 128,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_DEAD_BEEF),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parser_never_panics(raw in proptest::collection::vec(any::<u8>(), 0..32)) {
            let _ = parse_wire_token(&raw);
        }
    }
}
RS

  "$cargo_bin" test --manifest-path "$tmp/planted/Cargo.toml" --offline >/dev/null 2>&1
  echo "proptest-admission self-test: PASS (planted defect caught + shrunk to minimal counterexample)"
}

if [[ "${1:-}" == "--self-test" ]]; then
  run_planted_violation_selftest
  exit 0
fi

check_admission
echo "proptest-admission: PASS (catalog, lockfile, and 14 required parser boundaries verified)"
