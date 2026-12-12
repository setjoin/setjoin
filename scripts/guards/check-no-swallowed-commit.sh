#!/usr/bin/env bash
# Shrink-only ratchet preventing swallowed `let _ = tx.commit().await;` calls in server crates/bins.
# Usage:
#   scripts/guards/check-no-swallowed-commit.sh [--root PATH]
#   scripts/guards/check-no-swallowed-commit.sh --self-test
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

run_scan() {
  local target_root="$1"
  python3 - "$target_root" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
files = sorted(
    list((root / "server" / "bins").glob("*/src/**/*.rs"))
    + list((root / "server" / "crates").glob("*/src/**/*.rs"))
    + list((root / "server" / "crates").glob("domains/*/src/**/*.rs"))
)
# Deduplicate in case globs overlap.
seen = set()
uniq_files = []
for f in files:
    if f not in seen:
        seen.add(f)
        uniq_files.append(f)

if not uniq_files and not (root / "server").exists():
    print(f"missing server/ under {root}", file=sys.stderr)
    sys.exit(2)

swallow_re = re.compile(r"\blet\s+_\s*=\s*[^;\n]*\.commit\s*\(\s*\)\s*\.await\s*;")
locations = []

for path in uniq_files:
    rel = path.relative_to(root).as_posix()
    text = path.read_text(encoding="utf-8", errors="replace")
    depth = 0
    in_cfg_test = False
    cfg_test_depth = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not in_cfg_test and stripped == "#[cfg(test)]":
            in_cfg_test = True
            cfg_test_depth = depth
        if in_cfg_test:
            depth += raw.count("{") - raw.count("}")
            if depth <= cfg_test_depth and "}" in raw:
                in_cfg_test = False
            continue
        depth += raw.count("{") - raw.count("}")
        if stripped.startswith("//"):
            continue
        if swallow_re.search(raw):
            locations.append(f"{rel}:{lineno}")

if locations:
    for site in locations:
        print(f"FAIL: swallowed commit result at {site}", file=sys.stderr)
    sys.exit(1)

print(f"no-swallowed-commit guard: PASS ({len(uniq_files)} files scanned)")
PY
}

if [ "${1:-}" = "--self-test" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  mkdir -p "$tmp/pos/server/bins/setjoind/src" "$tmp/neg/server/bins/setjoind/src/runtime"
  cat >"$tmp/pos/server/bins/setjoind/src/good.rs" <<'EOF'
//! Example doc: let _ = tx.commit().await;
pub async fn ok(tx: Tx) -> Result<(), E> {
    tx.commit().await?;
    Ok(())
}
#[cfg(test)]
mod tests {
    async fn test_ok(tx: Tx) { let _ = tx.commit().await; }
}
EOF
  cat >"$tmp/neg/server/bins/setjoind/src/runtime/workers.rs" <<'EOF'
pub async fn bad(tx: Tx) {
    let _ = tx.commit().await;
}
EOF
  run_scan "$tmp/pos" >/dev/null
  if run_scan "$tmp/neg" >/dev/null 2>&1; then
    echo "check-no-swallowed-commit --self-test: FAILED (did not reject planted violation)" >&2
    exit 1
  fi
  echo "check-no-swallowed-commit --self-test: PASS"
  exit 0
fi

if [ "${1:-}" = "--root" ]; then
  ROOT="${2:?--root requires path}"
fi

run_scan "$ROOT"
