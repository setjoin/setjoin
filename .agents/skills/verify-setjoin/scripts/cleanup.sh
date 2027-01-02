#!/usr/bin/env bash
set -euo pipefail

DB_NAME=""
PID_FILE=""
EVIDENCE_DIR=""
RUN_DIR=""
PGHOST="${E2E_PGHOST:-127.0.0.1}"
PGPORT="${E2E_PGPORT:-5432}"
PGUSER="${E2E_PGUSER:-mail}"
export PGPASSWORD="${E2E_PGPASSWORD:-${PGPASSWORD:-mail}}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --db)
      DB_NAME="$2"
      shift 2
      ;;
    --pid-file)
      PID_FILE="$2"
      shift 2
      ;;
    --evidence-dir)
      EVIDENCE_DIR="$2"
      shift 2
      ;;
    --run-dir)
      RUN_DIR="$2"
      shift 2
      ;;
    *)
      echo "Usage: cleanup.sh --db DB_NAME [--pid-file PATH] [--evidence-dir PATH] [--run-dir PATH]" >&2
      exit 2
      ;;
  esac
done

[ -n "$DB_NAME" ] || {
  echo "ERROR: --db required" >&2
  exit 2
}
if [[ ! "$DB_NAME" =~ ^mailserver_vskill_[a-z0-9_]+$ ]]; then
  echo "CLEANUP REFUSED: database '$DB_NAME' does not match ^mailserver_vskill_[a-z0-9_]+\$" >&2
  exit 2
fi

if [ -n "$EVIDENCE_DIR" ]; then
  if [ -e "$EVIDENCE_DIR" ] && [ ! -d "$EVIDENCE_DIR" ]; then
    echo "CLEANUP REFUSED: evidence dir '$EVIDENCE_DIR' is not a directory" >&2
    exit 2
  fi
fi

if [ -n "$RUN_DIR" ]; then
  if [[ "$RUN_DIR" != /tmp/setjoin-e2e-mailserver_vskill_* ]]; then
    echo "CLEANUP REFUSED: run dir '$RUN_DIR' is outside /tmp/setjoin-e2e-mailserver_vskill_*" >&2
    exit 2
  fi
  if [ -n "$EVIDENCE_DIR" ] && [ "$(realpath -m "$RUN_DIR")" = "$(realpath -m "$EVIDENCE_DIR")" ]; then
    echo "CLEANUP REFUSED: run dir must not equal evidence dir" >&2
    exit 2
  fi
fi

if [ -n "$PID_FILE" ]; then
  if [ ! -f "$PID_FILE" ]; then
    echo "CLEANUP REFUSED: pid file '$PID_FILE' does not exist" >&2
    exit 2
  fi
  SUP_PID="$(tr -d '[:space:]' <"$PID_FILE")"
  if [[ ! "$SUP_PID" =~ ^[1-9][0-9]*$ ]] || [ "$SUP_PID" -eq 1 ]; then
    echo "CLEANUP REFUSED: invalid or protected PID '$SUP_PID'" >&2
    exit 2
  fi
  if kill -0 "$SUP_PID" 2>/dev/null; then
    CMDLINE="$(tr '\0' ' ' <"/proc/${SUP_PID}/cmdline" 2>/dev/null || true)"
    if [[ "$CMDLINE" != *"start-test-stack.sh"* ]]; then
      echo "CLEANUP REFUSED: PID $SUP_PID cmdline does not belong to start-test-stack.sh" >&2
      exit 2
    fi
    kill -TERM "$SUP_PID" 2>/dev/null || true
    for _ in $(seq 1 30); do
      kill -0 "$SUP_PID" 2>/dev/null || break
      sleep 0.5
    done
    if kill -0 "$SUP_PID" 2>/dev/null; then
      kill -KILL "$SUP_PID" 2>/dev/null || true
    fi
    echo "OK stopped_supervisor_pid=$SUP_PID"
  else
    echo "CLEANUP REFUSED: stale PID $SUP_PID is not running" >&2
    exit 2
  fi
fi

psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d postgres -X -v ON_ERROR_STOP=1 -v db_name="$DB_NAME" <<'SQL'
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'db_name' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS :"db_name" WITH (FORCE);
SQL
echo "OK dropped_db=$DB_NAME"

if [ -n "$RUN_DIR" ] && [ -d "$RUN_DIR" ]; then
  rm -rf -- "$RUN_DIR"
  echo "OK removed_run_dir=$RUN_DIR"
fi

if [ -n "$EVIDENCE_DIR" ] && [ -d "$EVIDENCE_DIR" ]; then
  echo "OK evidence_preserved=$EVIDENCE_DIR"
  ls -lh "$EVIDENCE_DIR"
fi

echo "CLEANUP PASS"
