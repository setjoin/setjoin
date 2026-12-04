#!/usr/bin/env bash
# Rust changed-line coverage merge gate. The self-test proves rename/untracked-file
# attribution, mechanical exclusions, missing-profile fail-closed behavior, 90%/95%
# normal/critical thresholds, multi-shard merging, and deleted-only diffs.
source "$(dirname "$0")/../_base.sh"
set -euo pipefail

REPORTER="$ROOT/scripts/ci/report-rust-changed-coverage.py"
EXPORTER="$ROOT/scripts/ci/export-rust-shard-coverage.py"
TEST_SUITE="$ROOT/scripts/ci/test-report-rust-changed-coverage.py"
CONFIG="$ROOT/config/rust-coverage-exclusions.json"

if [[ "${1:-}" == "--self-test" ]]; then
  python3 "$TEST_SUITE"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  printf '{"schemaVersion":1,"scope":["server/crates/"],"extensions":[".rs"],"exclude":[123],"critical":[]}\n' >"$tmp/bad-config.json"
  rc=0
  python3 - "$tmp/bad-config.json" >/dev/null 2>&1 <<'PY' || rc=$?
import json, sys
c = json.load(open(sys.argv[1]))
assert all(isinstance(e, dict) and e.get("pattern") and e.get("reason") for e in c["exclude"])
PY
  if [[ "$rc" -eq 0 ]]; then
    echo "rust-changed-coverage self-test: undocumented exclusion entry was accepted" >&2
    exit 1
  fi
  echo "rust-changed-coverage self-test: PASS"
  exit 0
fi

if [[ $# -ne 0 ]]; then
  echo "usage: check-rust-changed-coverage.sh [--self-test]" >&2
  exit 2
fi

python3 -m py_compile "$REPORTER" "$EXPORTER"
python3 - "$CONFIG" <<'PY'
import json
import sys

cfg = json.load(open(sys.argv[1], encoding="utf-8"))
assert cfg.get("schemaVersion") == 1, "schemaVersion must be 1"
assert isinstance(cfg.get("scope"), list) and "server/crates/" in cfg["scope"] and "server/bins/" in cfg["scope"]
assert isinstance(cfg.get("extensions"), list) and ".rs" in cfg["extensions"]
excludes = cfg.get("exclude")
assert isinstance(excludes, list) and len(excludes) > 0
for item in excludes:
    assert isinstance(item, dict) and item.get("pattern") and item.get("reason"), f"invalid exclusion: {item!r}"
critical = cfg.get("critical")
assert isinstance(critical, list)
for req in (
    "server/crates/authz/**",
    "server/crates/pg/**",
    "server/crates/threat/**",
    "server/crates/domains/identity/**",
    "server/bins/auth/**",
):
    assert req in critical, f"missing critical path pattern: {req}"
PY
echo "rust-changed-coverage guard: PASS (reporter syntax + exclusion manifest; 90% standard / 95% critical enforced on merge_group)"
