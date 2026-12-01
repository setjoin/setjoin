#!/usr/bin/env bash
# Reject GroupResolver::new(...) inside `.with_*()` route builders (must preserve self.tx_factory.group_resolver()).
# Usage:
#   scripts/guards/check-group-resolver-overwrite.sh [--root PATH]
#   scripts/guards/check-group-resolver-overwrite.sh --self-test
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

run_scan() {
  local target_root="$1"
  python3 - "$target_root" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
files = sorted((root / "server" / "bins").glob("*/src/**/*.rs"))
if not files and not (root / "server" / "bins").exists():
    print(f"missing server/bins under {root}", file=sys.stderr)
    sys.exit(2)

fn_with_re = re.compile(r"\bfn\s+(with_[A-Za-z0-9_]+)\s*(?:<|\()")
call_re = re.compile(r"\bGroupResolver\s*::\s*new\s*\(")
violations = []

for path in files:
    rel = path.relative_to(root).as_posix()
    text = path.read_text(encoding="utf-8", errors="replace")
    # Strip line comments and string literals while keeping line numbers aligned.
    cleaned_lines = []
    in_block_comment = False
    for raw in text.splitlines():
        out = []
        i = 0
        n = len(raw)
        in_str = False
        while i < n:
            if in_block_comment:
                if raw[i:i+2] == "*/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_str:
                if raw[i] == "\\":
                    i += 2
                    continue
                if raw[i] == '"':
                    in_str = False
                i += 1
                continue
            if raw[i:i+2] == "//":
                break
            if raw[i:i+2] == "/*":
                in_block_comment = True
                i += 2
                continue
            if raw[i] == '"':
                in_str = True
                out.append('"')
                i += 1
                continue
            out.append(raw[i])
            i += 1
        cleaned_lines.append("".join(out))

    depth = 0
    in_with_fn = None
    in_with_entry_depth = 0
    fn_sig_pending = None
    in_cfg_test = False
    cfg_test_depth = 0

    for lineno, line in enumerate(cleaned_lines, start=1):
        stripped = line.strip()
        if not in_cfg_test and stripped == "#[cfg(test)]":
            in_cfg_test = True
            cfg_test_depth = depth
        if in_cfg_test:
            depth += line.count("{") - line.count("}")
            if depth <= cfg_test_depth and "}" in line:
                in_cfg_test = False
            continue

        if fn_sig_pending is None and in_with_fn is None:
            m = fn_with_re.search(line)
            if m:
                fn_sig_pending = m.group(1)

        if fn_sig_pending is not None:
            if "{" in line:
                in_with_fn = fn_sig_pending
                in_with_entry_depth = depth
                fn_sig_pending = None
            elif ";" in line and line.find(";") < (line.find("{") if "{" in line else 10**9):
                fn_sig_pending = None

        if in_with_fn is not None and call_re.search(line):
            violations.append(f"{rel}:{lineno}: `{in_with_fn}` constructs `GroupResolver::new(...)` instead of preserving `self.tx_factory.group_resolver()`")

        depth += line.count("{") - line.count("}")
        if in_with_fn is not None and depth <= in_with_entry_depth:
            in_with_fn = None

if violations:
    for v in violations:
        print(f"FAIL: {v}", file=sys.stderr)
    sys.exit(1)

print(f"group-resolver-overwrite guard: PASS ({len(files)} file(s) scanned)")
PY
}

if [ "${1:-}" = "--self-test" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  mkdir -p "$tmp/pos/server/bins/setjoind/src" "$tmp/neg/server/bins/setjoind/src"
  cat >"$tmp/pos/server/bins/setjoind/src/route.rs" <<'EOF'
impl MyRoute {
    pub fn new(app: AppPool) -> Self {
        let g = Arc::new(GroupResolver::new(app));
        Self { g }
    }
    pub fn with_worker(mut self, worker: WorkerPool) -> Self {
        let g = Arc::clone(self.tx_factory.group_resolver());
        self.worker = Some((worker, g));
        self
    }
}
EOF
  cat >"$tmp/neg/server/bins/setjoind/src/route.rs" <<'EOF'
impl MyRoute {
    pub fn with_worker(mut self, worker: WorkerPool) -> Self {
        let g = Arc::new(GroupResolver::new(self.tx_factory.app_pool().clone()));
        self
    }
}
EOF
  run_scan "$tmp/pos" >/dev/null
  if run_scan "$tmp/neg" >/dev/null 2>&1; then
    echo "check-group-resolver-overwrite --self-test: FAILED (did not reject planted violation)" >&2
    exit 1
  fi
  echo "check-group-resolver-overwrite --self-test: PASS"
  exit 0
fi

if [ "${1:-}" = "--root" ]; then
  ROOT="${2:?--root requires path}"
fi

run_scan "$ROOT"
