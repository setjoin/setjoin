#!/usr/bin/env bash
set -euo pipefail

BASE=""
DB_NAME=""
PID_FILE=""
PROOF_FILE=""
PGHOST="${E2E_PGHOST:-127.0.0.1}"
PGPORT="${E2E_PGPORT:-5432}"
PGUSER="${E2E_PGUSER:-mail}"
export PGPASSWORD="${E2E_PGPASSWORD:-${PGPASSWORD:-mail}}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --base)
      BASE="$2"
      shift 2
      ;;
    --db)
      DB_NAME="$2"
      shift 2
      ;;
    --pid-file)
      PID_FILE="$2"
      shift 2
      ;;
    --proof)
      PROOF_FILE="$2"
      shift 2
      ;;
    *)
      echo "Usage: doctor.sh --base URL --db DB_NAME [--pid-file PATH] [--proof PATH]" >&2
      exit 2
      ;;
  esac
done

[ -n "$BASE" ] || {
  echo "ERROR: --base required" >&2
  exit 2
}
[ -n "$DB_NAME" ] || {
  echo "ERROR: --db required" >&2
  exit 2
}

write_proof() {
  local ok="$1"
  local error_msg="$2"
  local sup_pid="$3"
  local jwks_keys="$4"
  local schema_ver="$5"
  local port="$6"
  if [ -z "$PROOF_FILE" ]; then
    return 0
  fi
  mkdir -p "$(dirname "$PROOF_FILE")"
  python3 - "$PROOF_FILE" "$ok" "$error_msg" "$BASE" "$DB_NAME" "$port" "$sup_pid" "$jwks_keys" "$schema_ver" <<'PY'
import datetime, json, sys
path, ok_s, err, base, db, port, sup_pid, jwks_keys, schema_ver = sys.argv[1:]
payload = {
    "ok": ok_s == "true",
    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "base": base,
    "db": db,
    "port": int(port) if port.isdigit() else None,
    "supervisor_pid": int(sup_pid) if sup_pid.isdigit() else None,
    "jwks_keys": int(jwks_keys) if jwks_keys.isdigit() else None,
    "schema_version": schema_ver or None,
    "error": err or None,
}
with open(path, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
PY
}

SUP_PID=""
JWKS_KEYS=""
SCHEMA_VER=""
PORT="$(python3 -c 'import sys, urllib.parse; u = urllib.parse.urlparse(sys.argv[1]); print(u.port or (443 if u.scheme=="https" else 80))' "$BASE")"

fail_doctor() {
  local msg="$1"
  write_proof "false" "$msg" "$SUP_PID" "$JWKS_KEYS" "$SCHEMA_VER" "$PORT"
  echo "DOCTOR FAIL: $msg" >&2
  exit 1
}

if [ -n "$PID_FILE" ]; then
  [ -f "$PID_FILE" ] || fail_doctor "missing pid file $PID_FILE"
  SUP_PID="$(tr -d '[:space:]' <"$PID_FILE")"
  [[ "$SUP_PID" =~ ^[1-9][0-9]*$ ]] || fail_doctor "invalid supervisor PID in $PID_FILE"
  kill -0 "$SUP_PID" 2>/dev/null || fail_doctor "supervisor PID $SUP_PID not running"
  echo "OK supervisor_pid=$SUP_PID"
fi

HEALTH_BODY="$(curl --noproxy '*' -fsS --max-time 5 "${BASE%/}/health" 2>/dev/null)" ||
  fail_doctor "health check failed for ${BASE%/}/health"
echo "OK health=$(printf '%s' "$HEALTH_BODY" | tr -d '\n' | head -c 160)"

JWKS_BODY="$(curl --noproxy '*' -fsS --max-time 5 "${BASE%/}/.well-known/jwks.json" 2>/dev/null)" ||
  fail_doctor "JWKS fetch failed for ${BASE%/}/.well-known/jwks.json"
JWKS_KEYS="$(printf '%s' "$JWKS_BODY" | python3 -c 'import json, sys; d = json.load(sys.stdin); print(len(d.get("keys", [])))' 2>/dev/null || true)"
[[ "$JWKS_KEYS" =~ ^[1-9][0-9]*$ ]] || fail_doctor "JWKS returned 0 keys or invalid JSON"
echo "OK jwks_keys=$JWKS_KEYS"

lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1 || fail_doctor "no TCP listener on port $PORT"
echo "OK listener_port=$PORT"

SCHEMA_VER="$(psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$DB_NAME" -X -v ON_ERROR_STOP=1 -tAc 'SELECT MAX(version) FROM schema_migrations' 2>/dev/null | tr -d '[:space:]' || true)"
[ -n "$SCHEMA_VER" ] || fail_doctor "schema_migrations empty or unreachable in $DB_NAME"
echo "OK schema_version=$SCHEMA_VER db=$DB_NAME"

write_proof "true" "" "$SUP_PID" "$JWKS_KEYS" "$SCHEMA_VER" "$PORT"
echo "DOCTOR PASS"
