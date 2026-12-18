#!/usr/bin/env bash
# Apply all reducer SQL files to the local PostgreSQL instance via FIXED-POINT
# iteration: load every file (deterministic path order); anything that fails
# is retried in the next iteration (a forward reference resolves once its
# target has loaded); repeat until an iteration adds ZERO new successes. What
# remains at that fixed point is fatal — a genuine SQL error or a real
# dependency cycle (the two are indistinguishable by exit code and don't need
# to be: both are "still broken after every legitimate retry", named and
# reported the same way).
# Usage: bash scripts/reload-reducers.sh
#        bash scripts/reload-reducers.sh --preflight-only   # no DB contact
# REDUCERS_ROOT points at the verified SQL tree in a packaged installation.
#
# FAIL-LOUD CONTRACT (do not weaken):
# the apply loops classify each `psql` by exit code and NEVER silently drop a
# reducer. A file that never loads clean after fixed point is reached is
# recorded and the script exits NON-ZERO naming the file. A transient
# connection blip (psql exit 2 — "too many clients" / "connection refused"
# under parallel builds) is retried inline with backoff, PER ATTEMPT — this is
# orthogonal to the fixed-point retry (a same-file backoff, not a cross-file
# convergence loop). Any unclassified non-zero (e.g. exit 1: cannot open -f
# file) is still eligible for fixed-point retry — harmless, since a genuine
# non-forward-ref failure just keeps failing every iteration and is reported
# as a survivor once nothing more resolves it. ON_ERROR_STOP=1 (PG_OPTS) is a
# PRECONDITION — without it a SQL error never raises exit 3 and the
# classification breaks.
#
# There is no separate "sort" step and no `-- deps:` header vocabulary to
# maintain: file order no longer matters for correctness (fixed-point
# convergence tolerates ANY dependency depth), only for determinism, which a
# plain `LC_ALL=C` glob on the path gives for free. This is what killed the
# self-cycle bug class: a malformed/prose-leaking header can no longer affect
# the load, because nothing reads header comments anymore.
#
# This single invocation is a complete, self-contained fixed-point build —
# the caller (load-test-schema.sh) needs exactly ONE call, not a manual
# two-pass wrapper: this script's own first iteration tolerates forward refs
# exactly like the old "pass 1"; its own final (converged) iteration is the
# gate exactly like the old "pass 2".
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REDUCERS_ROOT="${REDUCERS_ROOT:-$ROOT}"

DB="${DB_NAME:-mailserver}"
DB_HOST="${DB_HOST:-${PGHOST:-127.0.0.1}}"
DB_PORT="${DB_PORT:-${PGPORT:-5432}}"
DB_USER="${DB_USER:-mail}"

export PGCONNECT_TIMEOUT="${PGCONNECT_TIMEOUT:-15}"
PG_NO_PROMPT=""
[ "${PG_ALLOW_PROMPT:-0}" = "1" ] || PG_NO_PROMPT="-w"

# ON_ERROR_STOP=1 is load-bearing: it makes a SQL error in a -f file exit 3 (vs a
# silent 0), which the classification below depends on. Do not remove it.
PG_OPTS="-h $DB_HOST -p $DB_PORT -U $DB_USER${PG_NO_PROMPT:+ $PG_NO_PROMPT} -d $DB -v ON_ERROR_STOP=1"

# Retry tuning for the connection-blip (exit 2) path under parallel-build contention.
RETRY_MAX="${REDUCER_RETRY_MAX:-3}"           # attempts beyond the first for a conn blip
RETRY_BASE_MS="${REDUCER_RETRY_BASE_MS:-200}" # linear backoff: attempt * base

# Accumulators (loud summary at end).
FAILED_FILES=()  # files that never loaded clean even at the fixed point
RETRIED_NOTES=() # "<file>: retried N time(s)" — chronic contention is visible, not absorbed

# Set by apply_reducer on failure — the caller (load_reducer_set) snapshots
# these per file so the FINAL fixed-point survivor report can name each
# file's own last-seen reason, not just the last file attempted overall.
LAST_WHY=""
LAST_OUTPUT=""

# ── Apply ONE reducer with exit-code classification + bounded retry ─────
# Args: <absolute-path> <display-label>
# Returns 0 on a clean load. Returns 1 on failure and sets LAST_WHY/LAST_OUTPUT
# (does NOT append to FAILED_FILES — that only happens once the caller's
# fixed-point loop confirms the file never converges).
# Classification (psql exit under ON_ERROR_STOP=1):
#   0       → loaded clean.
#   2       → connection blip → retry up to RETRY_MAX with linear backoff,
#             SAME attempt, before giving up on this call.
#   3       → SQL/parse error — commonly an unresolved forward reference this
#             early in fixed-point convergence; may resolve once its target
#             loads in a later iteration, may be a genuine error/cycle if it
#             never does. Either way: recorded, no per-call retry (that's the
#             caller's job).
#   other   → unclassified (e.g. 1: cannot open -f file) → recorded, no
#             per-call retry.
apply_reducer() {
  local path="$1" label="$2"
  local attempt=0 rc out
  while :; do
    out="$(psql -X $PG_OPTS -f "$path" -q 2>&1)"
    rc=$?
    if [ "$rc" -eq 0 ]; then
      [ -n "$out" ] && printf '%s\n' "$out"
      [ "$attempt" -gt 0 ] && RETRIED_NOTES+=("$label: retried $attempt time(s) (connection blip)")
      return 0
    fi
    if [ "$rc" -eq 2 ] && [ "$attempt" -lt "$RETRY_MAX" ]; then
      attempt=$((attempt + 1))
      local sleep_ms=$((RETRY_BASE_MS * attempt))
      echo "    ! $label: connection blip (psql exit 2), retry $attempt/$RETRY_MAX after ${sleep_ms}ms" >&2
      # bash printf supports fractional sleep on macOS/Linux coreutils
      sleep "$(awk "BEGIN{print $sleep_ms/1000}")"
      continue
    fi
    case "$rc" in
      2) LAST_WHY="connection failure after $RETRY_MAX retries (psql exit 2)" ;;
      3) LAST_WHY="SQL/parse error (psql exit 3 under ON_ERROR_STOP=1)" ;;
      *) LAST_WHY="unclassified psql exit $rc (e.g. cannot open file)" ;;
    esac
    LAST_OUTPUT="$out"
    return 1
  done
}

# ── Load a set of reducer files to a fixed point ────────────────────────
# Loads the files checked by reducer_preflight in LC_ALL=C path order. Anything
# that fails is retried next iteration; the loop stops the instant an
# iteration adds zero new successes (a fixed point — nothing left pending can
# ever resolve, since resolving would require a file not-yet-loaded that
# itself isn't stuck, and there is none). Whatever is still pending at that
# point is fatal: appended to FAILED_FILES with its own last-seen reason.
load_reducer_set() {
  local f
  local -A why_by_file=()
  local -A out_by_file=()
  local -a pending=("${REDUCER_FILES[@]}")

  local total=${#pending[@]}
  local loaded=0 iteration=0

  while [ "${#pending[@]}" -gt 0 ]; do
    iteration=$((iteration + 1))
    local -a next_pending=()
    local progressed=0
    for f in "${pending[@]}"; do
      echo "    $f"
      if apply_reducer "$REDUCERS_ROOT/sql/reducers/$f" "$f"; then
        loaded=$((loaded + 1))
        progressed=1
      else
        why_by_file["$f"]="$LAST_WHY"
        out_by_file["$f"]="$LAST_OUTPUT"
        next_pending+=("$f")
      fi
    done
    if [ "$progressed" -eq 0 ]; then
      # Fixed point: this iteration resolved nothing new. Whatever is
      # still in next_pending is a permanent failure.
      break
    fi
    pending=("${next_pending[@]}")
  done

  if [ "${#pending[@]}" -gt 0 ]; then
    echo "    ==> fixed point reached after $iteration iteration(s) — ${#pending[@]} reducer(s) never loaded clean:" >&2
    for f in "${pending[@]}"; do
      echo "    ✗ $f: ${why_by_file[$f]}" >&2
      if [ -n "${out_by_file[$f]:-}" ]; then
        printf '%s\n' "${out_by_file[$f]}" | sed 's/^/        /' >&2
      fi
      FAILED_FILES+=("$f — ${why_by_file[$f]}")
    done
  fi

  echo "    Done: $loaded / $total files applied clean ($iteration iteration(s))."
}

# Validate the same list we will execute before opening a connection.
reducer_preflight() {
  local LC_ALL=C f
  local dir="$REDUCERS_ROOT/sql/reducers"
  if [[ ! -d "$dir" || -L "$REDUCERS_ROOT/sql" || -L "$dir" ]]; then
    echo "Missing or linked reducer directory: $dir" >&2
    exit 1
  fi
  REDUCER_FILES=()
  for f in "$dir"/*.sql; do
    if [[ ! -f "$f" || -L "$f" ]]; then
      echo "Expected a regular reducer file: $f" >&2
      exit 1
    fi
    REDUCER_FILES+=("${f##*/}")
  done
  if ((${#REDUCER_FILES[@]} == 0)); then
    echo "Missing reducer SQL in $dir" >&2
    exit 1
  fi
}

reducer_preflight
if [[ "${1:-}" == --preflight-only ]]; then
  echo "==> Reducer inputs checked (no database contact made)."
  exit 0
fi

echo "==> Reloading reducers (fixed-point order)..."
load_reducer_set

# ── Loud, propagated verdict ───────────────────────────────────────────
if [ ${#RETRIED_NOTES[@]} -gt 0 ]; then
  echo "==> NOTE: reducers needed connection-blip retries (suspect parallel-build contention / max_connections):" >&2
  for n in "${RETRIED_NOTES[@]}"; do
    echo "      - $n" >&2
  done
fi

if [ ${#FAILED_FILES[@]} -gt 0 ]; then
  echo "==> REDUCER LOAD FAILED — ${#FAILED_FILES[@]} file(s) never loaded clean (fixed point reached):" >&2
  for ff in "${FAILED_FILES[@]}"; do
    echo "      - $ff" >&2
  done
  echo "    (a survivor at fixed point is either a genuine SQL error or a real" >&2
  echo "     dependency cycle — fix the reducer. A connection failure past retries" >&2
  echo "     is infrastructure — re-run or raise max_connections.)" >&2
  exit 1
fi

echo "==> All reducers reloaded."
