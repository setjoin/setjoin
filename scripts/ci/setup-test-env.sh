#!/usr/bin/env bash
# First-boot UI on the same disposable cluster and unified server as browser CI.
# Use --keep-running to leave it up for manual testing. Stop it with
# scripts/ci/cleanup-test-env.sh using the same DB and directory settings.
source "$(dirname "$0")/../_base.sh"
umask 077

case "${1:-}" in
  --keep-running | "") ;;
  *) echo "usage: $0 [--keep-running]" >&2; exit 2 ;;
esac
test "$#" -le 1 || exit 2
TEST_DIR="${SETJOIN_TEST_ENV_DIR:-/tmp/setjoin-test}"
export E2E_DB_NAME=mailserver_test E2E_SKIP_SEED=1 E2E_MEET_LIVE=0
export E2E_PGHOST="${E2E_PGHOST:-${DB_HOST:-${PGHOST:-127.0.0.1}}}"
export E2E_PGPORT="${E2E_PGPORT:-${DB_PORT:-${PGPORT:-5432}}}"
export E2E_PGUSER="${E2E_PGUSER:-${DB_USER:-${PGUSER:-mail}}}"
export E2E_PGPASSWORD="${E2E_PGPASSWORD:-${PGPASSWORD:-mail}}"
export E2E_GATEWAY_PORT="${E2E_GATEWAY_PORT:-8443}"
unset E2E_GATEWAY_FLIP_DIR
if [[ "$TEST_DIR" != /* ]] || ! mkdir -m 700 -- "$TEST_DIR"; then
  echo "Need a fresh absolute test directory. Stop any existing instance with scripts/ci/cleanup-test-env.sh first." >&2
  exit 1
fi
export TMPDIR="$TEST_DIR"
SETJOIN_SETUP_TOKEN="$(openssl rand -hex 32)"
export SETJOIN_SETUP_TOKEN
printf '%s\n' "$SETJOIN_SETUP_TOKEN" > "$TEST_DIR/setup-token"
export E2E_CONTROL_SOCKET="$TEST_DIR/control.sock"

# The browser supervisor owns setjoind and storage. Its private argv[0] lets
# cleanup reject a recycled PID, even when several instances are running.
(
  trap '' HUP
  exec -a "$TEST_DIR/setjoin-stack" bash "$ROOT/webmail/e2e/scripts/start-test-stack.sh"
) </dev/null > "$TEST_DIR/stack.log" 2>&1 &
stack=$!
stop_stack() {
  kill -TERM "$stack" 2>/dev/null || true
  wait "$stack" 2>/dev/null || true
}
trap stop_stack EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'STACK_PID=%s\n' "$stack" > "$TEST_DIR/.pids"
echo "Loading $E2E_DB_NAME and starting setjoind. See $TEST_DIR/stack.log"
until grep -qF '[e2e] All services ready' "$TEST_DIR/stack.log"; do
  if ! kill -0 "$stack" 2>/dev/null; then
    echo "Startup failed. See $TEST_DIR/stack.log" >&2
    exit 1
  fi
  sleep 1
done
url="http://127.0.0.1:$E2E_GATEWAY_PORT"
curl -fsS --max-time 10 "$url/health" >/dev/null
echo "Open $url/setup with the token in $TEST_DIR/setup-token"
if [[ "${1:-}" == --keep-running ]]; then
  trap - EXIT
  echo "Stop with bash scripts/ci/cleanup-test-env.sh"
else
  echo "Press Ctrl+C to stop. The database and logs will be retained."
  wait "$stack"
fi
