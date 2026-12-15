#!/usr/bin/env bash
# Front door for agent-instruction checks: context budget and active rail/DOX
# links and anchors.
# Usage: bash scripts/guards/check-agent-docs.sh [--self-test] [--base REV | --no-base] [--show-preexisting]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHIM_DIR=""

cleanup_shim() {
  if [ -n "${SHIM_DIR:-}" ] && [ -d "$SHIM_DIR" ]; then
    rm -rf "$SHIM_DIR"
  fi
  SHIM_DIR=""
}

trap cleanup_shim EXIT
trap 'cleanup_shim; exit 130' INT
trap 'cleanup_shim; exit 143' TERM

resolve_python() {
  local cand
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
        PYTHON_CMD=("$cand")
        return 0
      fi
    fi
  done
  if command -v py >/dev/null 2>&1; then
    if py -3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      PYTHON_CMD=(py -3)
      return 0
    fi
  fi
  echo "AGENT-DOCS-FAIL: python 3.9+ is required (checked python3, python, py -3)" >&2
  return 1
}

run_budget_check() {
  if command -v python3 >/dev/null 2>&1 &&
    python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
    bash "$SCRIPT_DIR/check-agent-context-budget.sh"
    return
  fi

  # Windows Git Bash may resolve `python3` to the Microsoft Store stub while `python` or `py -3` works.
  local rc=0
  SHIM_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sj-agent-docs-pyshim.XXXXXX")"
  {
    printf '#!/usr/bin/env bash\nexec'
    printf ' %q' "${PYTHON_CMD[@]}"
    printf ' "$@"\n'
  } >"$SHIM_DIR/python3"
  chmod +x "$SHIM_DIR/python3"
  PATH="$SHIM_DIR:$PATH" bash "$SCRIPT_DIR/check-agent-context-budget.sh" || rc=$?
  cleanup_shim
  return "$rc"
}

resolve_python

if [ "${1:-}" = "--self-test" ]; then
  if [ "$#" -ne 1 ]; then
    echo "usage: check-agent-docs.sh [--self-test | [--base REV | --no-base] [--show-preexisting]]" >&2
    exit 2
  fi
  "${PYTHON_CMD[@]}" -I "$SCRIPT_DIR/check-agent-docs.py" --self-test
  exit
fi

cd "$ROOT"
echo "==> agent-docs: context budget"
run_budget_check

echo "==> agent-docs: rail links and anchors"
"${PYTHON_CMD[@]}" -I "$SCRIPT_DIR/check-agent-docs.py" --root "$ROOT" "$@"

echo "agent-docs: PASS"
