#!/usr/bin/env bash
# Quick check for agent branches (.github/workflows/quick-check.yml); CI-side, so nobody compiles Rust locally.
#   quick-check.sh plan   write the changed workspace packages to $LANE_QC_OUT/packages.txt
#   quick-check.sh run    cargo clippy --all-targets (-D clippy::disallowed_methods; compiler errors & banned methods fail, other lints warn) + cargo test --lib per package, cheap guards, rustfmt on added files
# Env: LANE_QC_PACKAGES (space-separated override), LANE_QC_TESTS (extra test name filters; option-like args rejected, zero executed tests = FAIL), LANE_QC_OUT (artifact dir).
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)" || exit 2
cd "$ROOT" || exit 2
OUT="${LANE_QC_OUT:-$ROOT/lane-artifacts}"
mkdir -p "$OUT" || exit 1
BASE="${LANE_QC_BASE:-origin/main}"

plan() {
  if [ -n "${LANE_QC_PACKAGES:-}" ]; then
    printf '%s\n' $LANE_QC_PACKAGES > "$OUT/packages.txt" || return 1
    return 0
  fi
  git diff --name-only -z "$BASE...HEAD" > "$OUT/changed.z" || { echo "quick-check plan: git diff failed" >&2; exit 1; }
  tr '\0' '\n' < "$OUT/changed.z" > "$OUT/changed.txt" || return 1
  cargo metadata --locked --no-deps --format-version 1 --manifest-path server/Cargo.toml |
    python3 -c '
import json, os, sys
meta = json.load(sys.stdin)
root = os.getcwd()
dirs = {p["name"]: os.path.relpath(os.path.dirname(p["manifest_path"]), root) for p in meta["packages"]}
changed = open(sys.argv[1], "rb").read().decode(errors="surrogateescape").split("\0")
if any(f in ("server/Cargo.toml", "server/Cargo.lock") or f.startswith("server/rust-toolchain") for f in changed):
    hit = set(dirs)
else:
    hit = {n for n, d in dirs.items() if any(f == d or f.startswith(d + "/") for f in changed)}
if hit:
    print("\n".join(sorted(hit)))
' "$OUT/changed.z" > "$OUT/packages.txt" || { echo "quick-check plan: cargo metadata failed" >&2; exit 1; }
}

SUMMARY="$OUT/summary.md"
FAILED=0
: > "$SUMMARY" || exit 1
step() { # name cmd...
  local name="$1"; shift
  local log
  log="$OUT/log-$(printf '%s' "$name" | tr -c 'A-Za-z0-9' '_').txt" || {
    FAILED=1
    echo "- FAIL: cannot name log for $name" >> "$SUMMARY"
    return 1
  }
  if "$@" > "$log" 2>&1; then
    echo "- PASS: $name" >> "$SUMMARY"
  else
    FAILED=1
    echo "- FAIL: $name" >> "$SUMMARY"
    { echo; echo "First 40 error lines of $name:"; echo '```'
      { grep -E '^error|error(\[|:)|FAILED|panicked|^FAIL|FAIL:|Diff in|ERROR|WORKFLOW-HYGIENE-FAIL' "$log" || tail -n 40 "$log"; } | head -n 40
      echo '```'; echo; } >> "$SUMMARY"
  fi
}
skip() { echo "- SKIP: $1 ($2)" >> "$SUMMARY"; }

run() {
  plan || return 1
  mapfile -t pkgs < "$OUT/packages.txt" || return 1
  if [ "${#pkgs[@]}" -eq 0 ]; then
    skip "cargo check/test" "no Rust workspace package changed"
  else
    echo "packages: ${pkgs[*]}"
    clippy_args=()
    for p in "${pkgs[@]}"; do
      clippy_args+=(-p "$p")
    done
    step "cargo clippy --all-targets (${#pkgs[@]} pkgs)" bash -c 'cd server && cargo clippy --locked --all-targets "$@" -- -D clippy::disallowed_methods' _ "${clippy_args[@]}"
    for p in "${pkgs[@]}"; do
      # shellcheck disable=SC2086
      step "cargo test --lib -p $p ${LANE_QC_TESTS:-}" bash scripts/ci/quick-check-tests.sh run "$p" ${LANE_QC_TESTS:-}
    done
  fi
  step "check-agent-context-budget" bash scripts/guards/check-agent-context-budget.sh
  step "check-agent-docs" bash scripts/guards/check-agent-docs.sh
  step "check-workflow-log-hygiene" bash scripts/guards/check-workflow-log-hygiene.sh
  step "check-table-ownership-manifest" bash scripts/guards/check-table-ownership-manifest.sh
  step "check-dox-deleted-crates" bash scripts/guards/check-dox-deleted-crates.sh
  step "check-rust-family-isolation" python3 scripts/guards/check-rust-family-isolation.py
  step "check-rust-sql-contracts" python3 scripts/guards/check-rust-sql-contracts.py --root "$ROOT"
  step "check-group-resolver-overwrite" bash scripts/guards/check-group-resolver-overwrite.sh
  step "check-no-swallowed-commit" bash scripts/guards/check-no-swallowed-commit.sh
  step "check-bz-code-coverage" bash scripts/guards/check-bz-code-coverage.sh
  step "check-bz-codes" bash scripts/guards/check-bz-codes.sh
  step "check-reducer-upgrade-delivery" env REDUCER_UPGRADE_BASE="$BASE" bash scripts/guards/check-reducer-upgrade-delivery.sh
  step "check-rust-unwrap-ratchet" bash scripts/guards/check-rust-unwrap-ratchet.sh
  git -c diff.renameLimit=0 diff -M --name-only -z --diff-filter=A "$BASE...HEAD" -- '*.rs' > "$OUT/added-rust.z" || {
    echo "quick-check: git diff for added Rust files failed" >&2
    return 1
  }
  mapfile -d '' -t added < "$OUT/added-rust.z" || return 1
  if [ "${#added[@]}" -eq 0 ]; then
    skip "rustfmt added files" "no Rust file added"
  else
    step "rustfmt --check added files (${#added[@]})" bash scripts/ci/quick-check-tests.sh fmt "${added[@]}"
  fi
  cat "$SUMMARY"
  return "$FAILED"
}

case "${1:-run}" in
  plan) plan && cat "$OUT/packages.txt" ;;
  run) run ;;
  *) echo "usage: $0 plan|run" >&2; exit 2 ;;
esac
