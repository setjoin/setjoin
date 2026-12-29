#!/usr/bin/env bash
set -euo pipefail

BASE=""
DB_NAME=""
PID_FILE=""
PGHOST="${E2E_PGHOST:-127.0.0.1}"
PGPORT="${E2E_PGPORT:-5432}"
PGUSER="${E2E_PGUSER:-mail}"
export PGPASSWORD="${E2E_PGPASSWORD:-${PGPASSWORD:-mail}}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --base) BASE="$2"; shift 2 ;;
    --db) DB_NAME="$2"; shift 2 ;;
    --pid-file) PID_FILE="$2"; shift 2 ;;
    *) echo "Usage: doctor.sh --base URL --db DB_NAME [--pid-file PATH]" >&2; exit 2 ;;
  esac
done

[ -n "$BASE" ] || { echo "ERROR: --base required" >&2; exit 2; }
[ -n "$DB_NAME" ] || { echo "ERROR: --db required" >&2; exit 2; }

PORT="$(python3 -c 'import sys, urllib.parse; u = urllib.parse.urlparse(sys.argv[1]); print(u.port or (443 if u.scheme=="https" else 80))' "$BASE")"

if [ -n "$PID_FILE" ]; then
  [ -f "$PID_FILE" ] || { echo "DOCTOR FAIL: missing pid file $PID_FILE" >&2; exit 1; }
  SUP_PID="$(cat "$PID_FILE")"
  kill -0 "$SUP_PID" 2>/dev/null || { echo "DOCTOR FAIL: supervisor PID $SUP_PID not running" >&2; exit 1; }
  echo "OK supervisor_pid=$SUP_PID"
fi

HEALTH_BODY="$(curl --noproxy '*' -fsS --max-time 5 "${BASE%/}/health")"
echo "OK health=$(printf '%s' "$HEALTH_BODY" | tr -d '\n' | head -c 160)"

JWKS_BODY="$(curl --noproxy '*' -fsS --max-time 5 "${BASE%/}/.well-known/jwks.json")"
KEYS_COUNT="$(printf '%s' "$JWKS_BODY" | python3 -c 'import json, sys; d = json.load(sys.stdin); print(len(d.get("keys", [])))')"
[ "$KEYS_COUNT" -ge 1 ] || { echo "DOCTOR FAIL: JWKS returned 0 keys" >&2; exit 1; }
echo "OK jwks_keys=$KEYS_COUNT"

lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1 || { echo "DOCTOR FAIL: no TCP listener on port $PORT" >&2; exit 1; }
echo "OK listener_port=$PORT"

SCHEMA_VER="$(psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -X -v ON_ERROR_STOP=1 -tAc 'SELECT MAX(version) FROM schema_migrations' | tr -d '[:space:]')"
[ -n "$SCHEMA_VER" ] || { echo "DOCTOR FAIL: schema_migrations empty in $DB_NAME" >&2; exit 1; }
echo "OK schema_version=$SCHEMA_VER db=$DB_NAME"

echo "DOCTOR PASS"
