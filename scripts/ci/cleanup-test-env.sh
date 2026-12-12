#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# Cleanup test environment — kills all services, drops test DB, removes files
#
# Usage:
#   bash scripts/ci/cleanup-test-env.sh              # full cleanup
#   bash scripts/ci/cleanup-test-env.sh --keep-db    # keep the test database
#   bash scripts/ci/cleanup-test-env.sh --keep-dir   # keep logs and setup state
#
# TEST_DIR lives on a shared /tmp, so its state is treated as hostile data,
# never code: .pids is parsed with a strict KEY=<digits> grammar after an
# owner/mode/type check instead of being sourced, so a planted file cannot
# execute shell as the invoking account; kills and rm -rf are confined to
# paths this environment owns. SETJOIN_TEST_ENV_DIR overrides TEST_DIR for
# sandboxed runs (tests).
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

TEST_DIR="${SETJOIN_TEST_ENV_DIR:-/tmp/setjoin-test}"
source "$(dirname "$0")/e2e-test-db-guard.sh"
DB_NAME=mailserver_test
KEEP_DB=false
KEEP_DIR=false

for arg in "$@"; do
  case "$arg" in
    --keep-db) KEEP_DB=true ;;
    --keep-dir) KEEP_DIR=true ;;
    *)
      echo "unknown cleanup option" >&2
      exit 2
      ;;
  esac
done

echo "==> Cleaning up test environment..."

# ── 1. Kill services ──────────────────────────────────────────────────────
PIDS_FILE="$TEST_DIR/.pids"
pids_usable=false
if [ -L "$PIDS_FILE" ]; then
  echo "  WARNING: refusing symlinked $PIDS_FILE (possible /tmp plant)" >&2
elif [ -f "$PIDS_FILE" ]; then
  # find exits 0 regardless of matches, so test for matched output itself.
  if [ -n "$(find "$PIDS_FILE" -maxdepth 0 -type f -user "$(id -u)" ! -perm -0020 ! -perm -0002 2>/dev/null)" ]; then
    pids_usable=true
  else
    echo "  WARNING: refusing $PIDS_FILE (not owned by uid $(id -u), or group/world-writable)" >&2
  fi
fi

unset STACK_PID
if $pids_usable; then
  grammar_ok=true
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    key="${line%%=*}"
    value="${line#*=}"
    case "$key" in
      STACK_PID) ;;
      *)
        grammar_ok=false
        break
        ;;
    esac
    if [ "$value" = "$line" ] || [ -z "$value" ]; then
      grammar_ok=false
      break
    fi
    case "$value" in
      *[!0-9]*)
        grammar_ok=false
        break
        ;;
    esac
    printf -v "$key" '%s' "$value"
  done <"$PIDS_FILE"
  if ! $grammar_ok; then
    echo "  WARNING: refusing $PIDS_FILE content (expected KEY=<pid> lines only)" >&2
    pids_usable=false
    unset STACK_PID
  fi
fi

if $pids_usable && [[ -n "${STACK_PID:-}" ]]; then
  # Only the supervisor started by setup-test-env owns cleanup of its children.
  stack_running() {
    local cmd
    cmd="$(ps -ww -p "$STACK_PID" -o args= 2>/dev/null)" || return 1
    [[ "$cmd" == "$TEST_DIR/setjoin-stack "* ]]
  }
  if stack_running; then
    kill -TERM "$STACK_PID"
    for _ in {1..150}; do
      stack_running || break
      sleep 0.2
    done
    if stack_running; then
      echo "Supervisor still stopping. Preserving test state." >&2
      exit 1
    fi
    echo "  Killed STACK_PID ($STACK_PID)"
  fi
fi

if ! $KEEP_DB; then
  export PGPASSWORD="${E2E_PGPASSWORD:-${PGPASSWORD:-mail}}"
  e2e_validate_test_db_cluster
  dropdb --if-exists -h "$_E2E_GUARD_HOST" -p "$_E2E_GUARD_PORT" -U "$_E2E_GUARD_USER" "$DB_NAME"
  echo "  Database dropped."
else
  echo "  Database kept: $DB_NAME"
fi
if ! $KEEP_DIR; then
  if [ -L "$TEST_DIR" ]; then
    echo "  WARNING: $TEST_DIR is a symlink — not removing" >&2
  elif [ -d "$TEST_DIR" ] && [ -n "$(find "$TEST_DIR" -maxdepth 0 -type d -user "$(id -u)" 2>/dev/null)" ]; then
    rm -rf "$TEST_DIR"
    echo "  Removed $TEST_DIR"
  elif [ -e "$TEST_DIR" ]; then
    echo "  WARNING: $TEST_DIR is not owned by uid $(id -u) — not removing" >&2
  else
    echo "  Nothing to remove at $TEST_DIR"
  fi
else
  echo "  Directory kept: $TEST_DIR"
fi

echo "==> Cleanup complete."
