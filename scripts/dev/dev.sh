#!/usr/bin/env bash
# Run against a provisioned local development database and PgBouncer.
source "$(dirname "$0")/../_base.sh"

echo "Building setjoind..."
(cd "$ROOT/server" && cargo build --locked -p setjoind --bin setjoind)
rust_target="${CARGO_TARGET_DIR:-$ROOT/server/target}"

if ! pg_isready -h 127.0.0.1 -p 5433 -U setjoin_app >/dev/null 2>&1; then
  echo "Start PostgreSQL and PgBouncer at 127.0.0.1:5433 before running dev.sh" >&2
  exit 1
fi

echo "Loading reducers..."
bash "$ROOT/scripts/reload-reducers.sh"
unset DB_OWNER_DSN DB_DIRECT_OWNER_DSN PGPASSWORD POSTGRES_PASSWORD

children=()
cleanup() {
  local pid
  for pid in "${children[@]}"; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  wait || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Reuse existing services. Own and stop only children launched here.
start_storage() {
  local url=$1 pid
  shift
  if curl --max-time 2 -s "$url" >/dev/null; then return; fi
  weed "$@" -ip=127.0.0.1 &
  pid=$!
  children+=("$pid")
  for _ in {1..30}; do
    kill -0 "$pid" 2>/dev/null || break
    if curl --max-time 2 -s "$url" >/dev/null; then return; fi
    sleep 1
  done
  echo "Local SeaweedFS did not start at $url" >&2
  exit 1
}
if [[ -z "${S3_ENDPOINT:-}" ]]; then
  start_storage http://127.0.0.1:9333/cluster/status master -mdir=/tmp/seaweedfs/master -port=9333
  start_storage http://127.0.0.1:8888/ filer -master=127.0.0.1:9333 -port=8888 -dir=/tmp/seaweedfs/filer
fi

export GATEWAY_LISTEN="${GATEWAY_LISTEN:-127.0.0.1:8090}"
echo "Starting setjoind at http://$GATEWAY_LISTEN. Press Ctrl+C to stop."
"$rust_target/debug/setjoind" --subsystems=all &
host=$!
children+=("$host")
wait "$host"
