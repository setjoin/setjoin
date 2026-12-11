#!/usr/bin/env bash
# Python -O drops assertions and any side effects in their expressions.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

check_asserts() {
  python3 - "$1" <<'PY'
import ast
import sys
import tokenize
from pathlib import Path

ACTIONS = set(
    "apply run execute commit migrate write delete drop create update insert start stop "
    "swap promote rollback restore install upgrade cleanup pop".split()
)


def action_call(node):
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            name = node.func.attr
        else:
            return None
        if name.lstrip("_").split("_", 1)[0] in ACTIONS:
            return name
    return None


root = Path(sys.argv[1])
paths = sorted(root.glob("**/tests/*.py"))
if not paths:
    sys.exit(f"check-python-test-asserts: no Python test files found in {root}")

failed = False
for path in paths:
    with tokenize.open(path) as source:
        tree = ast.parse(source.read(), filename=str(path))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assert):
            continue
        if "upgrade" in path.name.lower():
            reason = "assert in upgrade harness"
        else:
            calls = sorted({name for expr in ast.walk(node.test) if (name := action_call(expr))})
            if not calls:
                continue
            reason = f"assert calls {', '.join(calls)}"
        print(f"{path.relative_to(root)}:{node.lineno}: {reason}. Use an explicit check that runs under python -O.",
              file=sys.stderr)
        failed = True

if failed:
    sys.exit(1)
print(f"check-python-test-asserts: PASS ({len(paths)} Python test files)")
PY
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  mkdir -p "$tmp/fixture/tests"
  fixture="$tmp/fixture/tests/probe.py"
  printf '%s\n' 'assert self.apply() == 0' >"$fixture"
  if output="$(check_asserts "$tmp" 2>&1)" || [[ "$output" != *'probe.py:1: assert calls apply'* ]]; then
    echo "check-python-test-asserts self-test: expected side-effecting assert failure: $output" >&2
    exit 1
  fi
  printf '%s\n' 'if self.apply() != 0:' '    raise RuntimeError("apply failed")' 'assert result == 0' >"$fixture"
  check_asserts "$tmp"
  mv "$fixture" "$tmp/fixture/tests/probe_upgrade.py"
  if output="$(check_asserts "$tmp" 2>&1)" || [[ "$output" != *'probe_upgrade.py:3: assert in upgrade harness'* ]]; then
    echo "check-python-test-asserts self-test: expected upgrade assert failure: $output" >&2
    exit 1
  fi
  echo "check-python-test-asserts self-test: PASS"
  exit 0
fi

check_asserts "$ROOT/server/bins"
