#!/usr/bin/env bash
# e2e/scripts/start-test-stack.sh
# Starts all services needed for E2E testing: a fresh mailserver_e2e DB, a
# SeaweedFS S3 backend and setjoind serving
# a freshly built SPA. Set E2E_SKIP_WEBMAIL_BUILD=1 only when the caller has
# already produced and verified e2e/../build in the same run.
set -e

GATEWAY_PORT="${E2E_GATEWAY_PORT:-8080}"
AUTH_PORT="${E2E_AUTH_PORT:-8443}"
S3_PORT="${E2E_S3_PORT:-9000}"
SMTP_INBOUND_PORT="${E2E_SMTP_INBOUND_PORT:-1025}"
SMTP_SUBMISSION_PORT="${E2E_SMTP_SUBMISSION_PORT:-1587}"
IMAP_PORT="${E2E_IMAP_PORT:-1143}"
LIVEKIT_PORT="${E2E_LIVEKIT_PORT:-7880}"
LIVEKIT_TCP_PORT="${E2E_LIVEKIT_TCP_PORT:-7881}"
LIVEKIT_RTC_PORT_START="${E2E_LIVEKIT_RTC_PORT_START:-50000}"
LIVEKIT_RTC_PORT_END="${E2E_LIVEKIT_RTC_PORT_END:-50010}"
DB_NAME="${E2E_DB_NAME:-mailserver_e2e}"
# Opt-in rehearsal seam (E2E_GATEWAY_FLIP_DIR): when set to a directory, the
# stack watches it for flip-request.json ({"websiteDir": "..."} ) after initial
# readiness and restarts ONLY the gateway against that web root, keeping the
# database/SeaweedFS/authserver session state alive so a retained-prior-artifact
# update rehearsal can observe a real artifact update inside one browser
# session. Ordinary e2e runs leave it unset and get the unchanged behavior.
FLIP_DIR="${E2E_GATEWAY_FLIP_DIR:-}"
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
# ── L2-C9 target guard: pure checks (name allowlist, loopback host,
# constructed-DSN cross-check) BEFORE INSTANCE_DIR derivation below — the
# instance dir path embeds DB_NAME, so nothing filesystem- or network-visible
# may happen for an unvalidated target. Always-on, fail-closed: there is NO
# opt-in kill switch (the arch-r2 guard's opt-in being disabled on this lane
# IS the triage defect). The connected cluster-identity + disposable-marker
# gate runs further below, after pg_isready and before the destructive load,
# the loader's cluster-global role provisioning, and the ALTER ROLE password
# resets.
source "$ROOT/scripts/ci/e2e-test-db-guard.sh"
e2e_validate_test_db || exit $?
LIVEKIT_MODE="${E2E_MEET_LIVE:-0}"
if [ "${E2E_BROWSER_COMPLETE:-0}" = "1" ]; then
    # The ordinary matrix exercises the Meet page with its feature switch
    # enabled only by the owning test. Guest admission stays off.
    LIVEKIT_MODE=1
fi
GATEWAY_LIVEKIT_API_KEY=""
GATEWAY_LIVEKIT_API_SECRET=""
GATEWAY_LIVEKIT_URL=""
if [ "$LIVEKIT_MODE" = "1" ]; then
    GATEWAY_LIVEKIT_API_KEY="${LIVEKIT_API_KEY:-setjoin}"
    GATEWAY_LIVEKIT_API_SECRET="${LIVEKIT_API_SECRET:-e2e-livekit-secret-at-least-32-characters}"
    GATEWAY_LIVEKIT_URL="${LIVEKIT_URL:-ws://127.0.0.1:${LIVEKIT_PORT}}"
fi
# The storage service binds four HTTP ports and four matching gRPC ports.
# Check every address before arithmetic on overrides or a destructive DB load.
if ! [[ "$S3_PORT" =~ ^[1-9][0-9]{3,4}$ ]]; then
    echo "ERROR: invalid S3 port" >&2
    exit 2
fi
S3_MASTER_PORT="${E2E_S3_MASTER_PORT:-$((S3_PORT + 533))}"
S3_VOLUME_PORT="${E2E_S3_VOLUME_PORT:-$((S3_PORT + 540))}"
S3_FILER_PORT="${E2E_S3_FILER_PORT:-$((S3_PORT + 550))}"
tcp=("$GATEWAY_PORT" "$SMTP_INBOUND_PORT" "$SMTP_SUBMISSION_PORT" "$IMAP_PORT")
rtc=()
if [ -n "$FLIP_DIR" ]; then tcp+=("$AUTH_PORT"); fi
if [ "$LIVEKIT_MODE" = "1" ]; then
    tcp+=("$LIVEKIT_PORT" "$LIVEKIT_TCP_PORT")
    rtc=(--rtc "$LIVEKIT_RTC_PORT_START" "$LIVEKIT_RTC_PORT_END")
fi
python3 "$ROOT/webmail/e2e/scripts/check-stack-ports.py" \
    --storage "$S3_PORT" "$S3_MASTER_PORT" "$S3_VOLUME_PORT" "$S3_FILER_PORT" \
    --tcp "${tcp[@]}" "${rtc[@]}"
command -v lsof >/dev/null || { echo "ERROR: lsof required to verify E2E listener ownership" >&2; exit 1; }

INSTANCE_DIR="${TMPDIR:-/tmp}/setjoin-e2e-${DB_NAME}-${GATEWAY_PORT}"
CONTROL_SOCKET="${E2E_CONTROL_SOCKET:-$INSTANCE_DIR/control.sock}"
GATEWAY_BIN="${INSTANCE_DIR}/setjoind"
MAILCTL_BIN="${INSTANCE_DIR}/mailctl"
LIVEKIT_CONTAINER="setjoin-e2e-livekit-${GATEWAY_PORT}"
# The instance dir sits at a predictable shared-/tmp path, so it is proven
# ours before anything (built binaries, control socket, logs) is written into
# it or executed from it: never a symlink, always a directory owned by the
# invoking account with no group/other write access, tightened to 0700. A
# pre-created or planted dir fails loud instead of being used.
#
# Creation is atomic-exclusive: mkdir(2) WITHOUT -p either creates the
# directory with the requested 0700 mode or fails with EEXIST — there is no
# check-then-create window in which an attacker can plant a path that is then
# silently adopted (mkdir -p accepts a planted dir or dir-symlink without
# enforcing the requested mode, which was the Astra wave12-14 med-shard2-005
# finding). On EEXIST the full hostility checks below re-run and the path is
# adopted only if it is provably ours; anything else fails loud.
if ! mkdir -m 0700 "$INSTANCE_DIR" 2>/dev/null; then
    if [ -L "$INSTANCE_DIR" ]; then
        echo "ERROR: $INSTANCE_DIR is a symlink — refusing (possible temp-dir plant)"; exit 1
    fi
    if [ ! -d "$INSTANCE_DIR" ]; then
        if [ ! -e "$INSTANCE_DIR" ]; then
            echo "ERROR: could not create $INSTANCE_DIR (mkdir failed) — check TMPDIR"; exit 1
        fi
        echo "ERROR: $INSTANCE_DIR exists and is not a directory — refusing (possible temp-dir plant)"; exit 1
    fi
    # find exits 0 regardless of matches, so test for matched output itself.
    if [ -z "$(find "$INSTANCE_DIR" -maxdepth 0 -type d -user "$(id -u)" ! -perm -0020 ! -perm -0002 2>/dev/null)" ]; then
        echo "ERROR: $INSTANCE_DIR exists but is not owned by uid $(id -u) or is group/world-writable — refusing; remove it and retry"; exit 1
    fi
    chmod 0700 "$INSTANCE_DIR"
fi

if [ "$LIVEKIT_MODE" = "1" ]; then
    command -v docker >/dev/null 2>&1 || { echo "ERROR: The complete browser and live Meet stacks require Docker"; exit 1; }
    if docker container inspect "$LIVEKIT_CONTAINER" >/dev/null 2>&1; then
        echo "ERROR: LiveKit container name already in use: $LIVEKIT_CONTAINER" >&2
        exit 1
    fi
fi

# Block a second launch for this instance before any database reset. The
# private run directory and immutable container ID also identify our cleanup.
RUN_DIR="$INSTANCE_DIR/running"
if ! mkdir -m 0700 "$RUN_DIR"; then
    echo "ERROR: E2E instance busy or interrupted. Inspect $RUN_DIR before retrying." >&2
    exit 1
fi
file_id() { stat -c '%d:%i' "$1" 2>/dev/null || stat -f '%d:%i' "$1"; }
RUN_ID=$(file_id "$RUN_DIR")
WEED_PID=""
AUTH_PID=""
GW_PID=""
LIVEKIT_ID=""
SOCKET_ID=""

own_child() {
    local parent
    [ -n "$1" ] && parent=$(ps -o ppid= -p "$1" 2>/dev/null) &&
        [ "${parent// /}" = "$$" ] && jobs -p | grep -Fxq "$1"
}

# Onboarding may use a custom Unix socket outside the private run directory.
# Record the file identity while the new gateway owns the listener.
remember_control_socket() {
    if [ "${E2E_SKIP_SEED:-0}" != 1 ] || [ "${E2E_STACK_NOTIFY:-0}" != 1 ] ||
        [ -z "${E2E_CONTROL_SOCKET:-}" ] || [ ! -S "$CONTROL_SOCKET" ]; then return 0; fi
    [ ! -L "$CONTROL_SOCKET" ] && [ -O "$CONTROL_SOCKET" ] && own_child "$GW_PID" || return 1
    local identity
    identity=$(file_id "$CONTROL_SOCKET") || return 1
    lsof -nP -a -p "$GW_PID" -U -Fn 2>/dev/null |
        grep -Fx -e "n$CONTROL_SOCKET" -e "n$CONTROL_SOCKET type=STREAM" >/dev/null || return 1
    SOCKET_ID=$identity
}

stop_livekit() {
    # A failed docker run may still have created a container and written its ID.
    if [ ! -e "$RUN_DIR/livekit.cid" ]; then
        # Bash 5.2 can carry the original EXIT status through a bare return.
        [ -z "$LIVEKIT_ID" ] || return 1
        return 0
    fi
    local id
    id=$(cat "$RUN_DIR/livekit.cid") || return 1
    [[ "$id" =~ ^[a-f0-9]{64}$ && "${LIVEKIT_ID:-$id}" = "$id" ]] || return 1
    python3 - "$id" "$RUN_ID" <<'PY'
import subprocess, sys

cid, owner = sys.argv[1:]
label = '{{index .Config.Labels "org.setjoin.instance"}}'
actual = subprocess.check_output(["docker", "inspect", "--format", label, cid], text=True, timeout=3)
if actual.strip() != owner:
    sys.exit("LiveKit ownership mismatch")
subprocess.run(["docker", "stop", "-t", "2", cid], check=True, timeout=6, stdout=subprocess.DEVNULL)
PY
}

cleanup() {
    local status=$? pid failed=0
    trap - EXIT
    trap '' INT TERM
    echo "[e2e] Shutting down services..."
    if [ -z "$SOCKET_ID" ] && [ -n "$GW_PID" ]; then remember_control_socket || failed=1; fi
    for pid in "$GW_PID" "$AUTH_PID" "$WEED_PID"; do
        if own_child "$pid"; then kill -TERM "$pid" 2>/dev/null || true; fi
    done
    for _ in {1..20}; do
        if ! own_child "$GW_PID" && ! own_child "$AUTH_PID" && ! own_child "$WEED_PID"; then break; fi
        sleep 0.25
    done
    for pid in "$GW_PID" "$AUTH_PID" "$WEED_PID"; do
        if own_child "$pid"; then kill -KILL "$pid" 2>/dev/null || true; fi
        if [ -n "$pid" ]; then wait "$pid" 2>/dev/null || true; fi
    done
    if [ -n "$SOCKET_ID" ] && { [ -e "$CONTROL_SOCKET" ] || [ -L "$CONTROL_SOCKET" ]; }; then
        if [ -S "$CONTROL_SOCKET" ] && [ ! -L "$CONTROL_SOCKET" ] &&
            [ "$(file_id "$CONTROL_SOCKET")" = "$SOCKET_ID" ]; then
            rm -- "$CONTROL_SOCKET" || failed=1
        else
            echo "ERROR: control socket replaced during shutdown, leaving it intact" >&2
            failed=1
        fi
    fi
    if [ -L "$RUN_DIR" ] || [ "$(file_id "$RUN_DIR")" != "$RUN_ID" ]; then
        failed=1
    else
        stop_livekit || failed=1
        if [ "$failed" = 0 ]; then rm -rf -- "$RUN_DIR" || failed=1; fi
    fi
    if [ "$failed" != 0 ]; then
        echo "ERROR: cleanup incomplete. Inspect $RUN_DIR." >&2
        if [ "$status" = 0 ]; then status=1; fi
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 0' TERM
WEED_DIR=$(mktemp -d "$RUN_DIR/weed.XXXXXX")
printf '%s\n' "$$" >"$RUN_DIR/supervisor.pid"

export PGHOST="${E2E_PGHOST:-127.0.0.1}"
export PGPORT="${E2E_PGPORT:-5432}"
export PGUSER="${E2E_PGUSER:-mail}"
export PGPASSWORD="${E2E_PGPASSWORD:-mail}"
# load-test-schema.sh uses its own DB_* names rather than libpq's PG* names.
export DB_HOST="$PGHOST" DB_PORT="$PGPORT" DB_USER="$PGUSER"

E2E_DIR="$(cd "$(dirname "$0")/.." && pwd)"

# Build before resetting the disposable DB. A stale build can otherwise make a
# source fix look ineffective while the stack and HTTP health checks stay green.
if [ "${E2E_SKIP_WEBMAIL_BUILD:-0}" = "1" ]; then
    if [ ! -f "$E2E_DIR/../build/index.html" ]; then
        echo "ERROR: E2E_SKIP_WEBMAIL_BUILD=1 but webmail/build/index.html is missing"
        exit 1
    fi
    echo "[e2e] Webmail build: caller-verified existing output"
else
    echo "[e2e] Building webmail..."
    (cd "$E2E_DIR/.." && npm run build)
    echo "[e2e] Webmail build: OK"
fi

# Loader/psql identity (schema owner) — loads baseline+migrations+reducers.
# PGPASSWORD (exported above) supplies the credential to child psql processes;
# the URI handed to psql ARGV carries no password (R-SECRET-IN-ARGV hardening:
# argv is world-readable via `ps` for the life of the invocation). The full
# credentialed DSN stays a shell/env variable for the servers below, where env
# is not argv.
DB_PSQL_URL="postgres://${PGUSER}@${PGHOST}:${PGPORT}/${DB_NAME}?sslmode=disable"
# RUNTIME identities (native-RLS, permanent since the 2026-07-03 flip): the
# gateway/authserver connect as the NON-OWNER app role so FORCE'd policies are
# live in every test run — the production credential shape. provision-roles.sql
# (loader step 4) creates the roles; the ALTER ROLE below gives them local dev
# passwords (production operators set real secrets per the deploy runbook).
APP_DSN="postgres://setjoin_app:e2e-app@${PGHOST}:${PGPORT}/${DB_NAME}?sslmode=disable"
WORKER_DSN="postgres://setjoin_worker:e2e-worker@${PGHOST}:${PGPORT}/${DB_NAME}?sslmode=disable"
# A fixed key so authserver + gateway share encryption-at-rest within a run.
# authserver requires EXACTLY 32 chars; gateway requires >=32 — so use exactly 32.
# Scope containment (R-SECRET-SCOPE-CONTAINMENT): the disposable stack adopts
# ONLY E2E_-prefixed overrides. A production-named DB_ENCRYPTION_KEY /
# S3_ACCESS_KEY / S3_SECRET_KEY in the operator's environment must never be
# silently imported into this stack (and its bootstrap/log files).
ENC_KEY="${E2E_DB_ENCRYPTION_KEY:-e2e-encryption-key-32-characters}"
# ── PostgreSQL check (must be running already) ──
if ! pg_isready -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" >/dev/null 2>&1; then
    echo "ERROR: PostgreSQL not reachable at ${PGHOST}:${PGPORT}"; exit 1
fi
echo "[e2e] PostgreSQL: OK"

# ── L2-C9 connected gate: cluster identity FIRST (system_identifier re-read
# from the connected cluster and matched against the endpoint-keyed ownership
# marker, so a replaced cluster at a known endpoint is refused), then the
# additive disposable-DB marker. MUST precede the destructive load below
# (which also provisions cluster-global roles via provision-roles.sql) and
# the cluster-global ALTER ROLE password resets — the self-test source pin
# enforces this ordering.
e2e_validate_test_db_cluster || exit $?

# ── Fresh schema into the dedicated e2e DB (baseline + forward migrations + reducers) ──
DBLOAD_LOG="${INSTANCE_DIR}/dbload.log"
echo "[e2e] Loading schema into ${DB_NAME} ..."
DB_NAME="$DB_NAME" bash "$ROOT/scripts/load-test-schema.sh" >"$DBLOAD_LOG" 2>&1 \
    || { echo "[e2e] schema load FAILED"; tail -20 "$DBLOAD_LOG"; exit 1; }
echo "[e2e] Schema: OK (v$(psql -d "$DB_NAME" -tAc 'SELECT MAX(version) FROM schema_migrations' | tr -d ' '))"

# Create the current and next monthly partitions before fixtures insert any
# current-month message_tags rows. If seed data lands in the DEFAULT partition
# first, PostgreSQL correctly refuses to attach the overlapping named
# partition; the gateway still works, but /health remains WARN for the entire
# run and the E2E stack no longer matches a fresh-install startup.
psql "$DB_PSQL_URL" -X -v ON_ERROR_STOP=1 -q -c 'SELECT create_monthly_partitions(1)'
echo "[e2e] Monthly partitions: OK (current + next)"

# Runtime-role dev passwords (cluster-global roles; re-asserted every run).
# Statement goes over stdin (not -c ARGV) so the literal dev passwords are not
# world-readable in `ps` for the life of the psql invocation.
psql "$DB_PSQL_URL" -X -q <<'SQL'
ALTER ROLE setjoin_app WITH LOGIN PASSWORD 'e2e-app';
ALTER ROLE setjoin_worker WITH LOGIN PASSWORD 'e2e-worker';
SQL

# ── Seed test data (users, mailboxes, MFA-exempt flags) ──
# The onboarding lane deliberately starts from a schema with zero users. Keep
# that opt-out explicit and fail-closed; every ordinary E2E run remains seeded.
if [ "${E2E_SKIP_SEED:-0}" = "1" ]; then
    echo "[e2e] Seed: SKIPPED (explicit first-boot/onboarding mode)"
else
    echo "[e2e] Seeding test data..."
    switch_snapshot() {
        psql -XqAt -d "$DB_NAME" -v ON_ERROR_STOP=1 -c 'SELECT jsonb_object_agg(key, enabled) FROM feature_toggles'
    }
    installed_switches="$(switch_snapshot)"
    psql -d "$DB_NAME" -v ON_ERROR_STOP=1 -f "$E2E_DIR/fixtures/seed.sql" >/dev/null
    seeded_switches="$(switch_snapshot)"
    if [ -z "$installed_switches" ] || [ "$seeded_switches" != "$installed_switches" ]; then
        echo "[e2e] Seed changed the installed switch defaults or the registry is empty" >&2
        exit 1
    fi
    echo "[e2e] Seed: OK"
fi
if [ "${E2E_MEET_LIVE:-0}" = "1" ]; then
    # Only the disposable live-SFU fixture exercises public guest admission.
    psql -d "$DB_NAME" -v ON_ERROR_STOP=1 -q <<'SQL'
DO $$
DECLARE
    updated integer;
BEGIN
    UPDATE feature_toggles SET enabled=TRUE WHERE key IN ('feature.meet', 'meet.guest_access');
    GET DIAGNOSTICS updated = ROW_COUNT;
    IF updated <> 2 THEN
        RAISE EXCEPTION 'Expected both Meet and guest admission fixture switches';
    END IF;
END;
$$;
SQL
    echo "[e2e] Meet and guest admission: ON (explicit live-SFU fixture)"
fi
# The baseline keeps the default origin readable, while an isolated-port run
# must issue links/cookies for the browser-visible gateway selected above.
psql -d "$DB_NAME" -v ON_ERROR_STOP=1 -q -c \
    "UPDATE system_config SET value = to_jsonb('http://localhost:${GATEWAY_PORT}'::text) WHERE key = 'authserver.public_url'"

# ── Start SeaweedFS S3 (drop-in for MinIO at :9000) ──
# S3 identity config so signed requests are accepted: without it SeaweedFS runs
# anonymous and rejects every SigV4-signed PUT/GET the gateway sends (it sets
# S3_ACCESS_KEY/S3_SECRET_KEY below), 500ing real blob uploads. The keys MUST match
# the gateway's creds (any / anysecret).
S3_CONFIG="${WEED_DIR}/s3.json"
cat > "$S3_CONFIG" <<'JSON'
{ "identities": [ {
    "name": "e2e",
    "credentials": [ { "accessKey": "any", "secretKey": "anysecret" } ],
    "actions": [ "Admin", "Read", "Write", "List", "Tagging" ]
} ] }
JSON
echo "[e2e] Starting SeaweedFS S3 on :${S3_PORT}..."
weed server -dir="$WEED_DIR" -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3 -s3.port="$S3_PORT" -s3.config="$S3_CONFIG" \
    -s3.port.iceberg=0 -s3.port.lance=0 \
    -master.port="$S3_MASTER_PORT" -volume.port="$S3_VOLUME_PORT" -filer.port="$S3_FILER_PORT" -metricsPort=0 \
    >"${INSTANCE_DIR}/weed.log" 2>&1 &
WEED_PID=$!
owns_listener() {
    own_child "$1" && lsof -nP -a -p "$1" -iTCP:"$2" -sTCP:LISTEN -t 2>/dev/null | grep -Fxq "$1"
}
for _ in {1..30}; do
    if ! own_child "$WEED_PID"; then
        echo "ERROR: SeaweedFS exited during startup. Inspect $INSTANCE_DIR/weed.log." >&2
        exit 1
    fi
    if curl --noproxy '*' -s --max-time 1 "http://127.0.0.1:$S3_PORT" >/dev/null; then break; fi
    sleep 1
done
for port in "$S3_PORT" "$S3_MASTER_PORT" "$S3_VOLUME_PORT" "$S3_FILER_PORT"; do
    for listener in "$port" "$((port + 10000))"; do
        if ! owns_listener "$WEED_PID" "$listener"; then
            echo "ERROR: SeaweedFS did not bind TCP $listener. Inspect $INSTANCE_DIR/weed.log." >&2
            exit 1
        fi
    done
done
curl --noproxy '*' -s --max-time 2 "http://127.0.0.1:$S3_PORT" >/dev/null || {
    echo "ERROR: SeaweedFS S3 readiness timed out" >&2
    exit 1
}
# The default S3 base can return HTTP 403 before bucket creation.
python3 - "$S3_MASTER_PORT" <<'PY'
import subprocess, sys
subprocess.run(
    ["weed", "shell", "-master=127.0.0.1:" + sys.argv[1]],
    input=b"s3.bucket.create -name mailblobs\n",
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=True,
)
PY
echo "[e2e] SeaweedFS PID: $WEED_PID"

if [ "$LIVEKIT_MODE" = "1" ]; then
    echo "[e2e] Starting LiveKit SFU on :${LIVEKIT_PORT}..."
    LIVEKIT_ID="$(docker run --rm -d --name "$LIVEKIT_CONTAINER" \
        --cidfile "$RUN_DIR/livekit.cid" --label "org.setjoin.instance=$RUN_ID" \
        --label "org.setjoin.task=${E2E_TASK_ID:-$LIVEKIT_CONTAINER}" \
        -p "127.0.0.1:${LIVEKIT_PORT}:7880" \
        -p "127.0.0.1:${LIVEKIT_TCP_PORT}:7881" \
        -p "127.0.0.1:${LIVEKIT_RTC_PORT_START}-${LIVEKIT_RTC_PORT_END}:50000-50010/udp" \
        -v "$E2E_DIR/fixtures/livekit.e2e.yaml:/livekit.yaml:ro" \
        livekit/livekit-server:v1.13.5 --config /livekit.yaml)"
    for _ in $(seq 1 60); do
        curl -fsS "http://127.0.0.1:${LIVEKIT_PORT}" >/dev/null 2>&1 && break
        docker inspect "$LIVEKIT_ID" >/dev/null 2>&1 || {
            echo "ERROR: LiveKit container exited during startup"; exit 1;
        }
        sleep 1
    done
    curl -fsS "http://127.0.0.1:${LIVEKIT_PORT}" >/dev/null 2>&1 || {
        echo "ERROR: LiveKit did not become ready"; exit 1;
    }
    echo "[e2e] LiveKit: OK"
fi

# ── Build or stage Rust binaries ──
RUST_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/server/target}"
RUST_PROFILE="${E2E_CARGO_PROFILE:-debug}"
RUST_BIN_DIR="${RUST_TARGET_DIR}/${RUST_PROFILE}"
CARGO_PROFILE_ARGS=()
if [ "$RUST_PROFILE" = "release" ]; then
    CARGO_PROFILE_ARGS+=(--release)
fi
if [ "${E2E_SKIP_RUST_BUILD:-0}" = "1" ] && \
   [ -x "$RUST_BIN_DIR/setjoind" ] && \
   [ -x "$RUST_BIN_DIR/mailctl" ]; then
    echo "[e2e] Using prebuilt Rust binaries from $RUST_BIN_DIR"
else
    RUST_PKGS=(-p setjoind -p setjoin-mailctl)
    echo "[e2e] Building Rust binaries (${RUST_PROFILE})..."
    (cd "$ROOT/server" && cargo build --locked "${CARGO_PROFILE_ARGS[@]}" "${RUST_PKGS[@]}")
fi
install -m 0755 "$RUST_BIN_DIR/setjoind" "$GATEWAY_BIN"
install -m 0755 "$RUST_BIN_DIR/mailctl" "$MAILCTL_BIN"
echo "[e2e] mailctl: $MAILCTL_BIN (point specs at it via MAILCTL_BIN)"

# Normal browser coverage runs in one host. The retained-web-root rehearsal
# keeps an independent auth node alive while replacing only the HTTP process.
INTERNAL_KEY="$(openssl rand -hex 32)"
HOST_SUBSYSTEMS=all
run_host() {
    local selection=$1
    unset DB_OWNER_DSN DB_DIRECT_OWNER_DSN PGPASSWORD POSTGRES_PASSWORD E2E_PGPASSWORD
    unset JWT_SECRET APPROVAL_LINK_SECRET SM2_PRIVATE_KEY_FILE AUTHSERVER_URL AUTHSERVER_JWKS_URL
    export DB_DSN="$APP_DSN" DB_DIRECT_DSN="$APP_DSN" DB_WORKER_DSN="$WORKER_DSN"
    export DB_ENCRYPTION_KEY="$ENC_KEY" HOSTNAME=localhost INTERNAL_API_KEY="$INTERNAL_KEY"
    export CONFIG_PATH="$INSTANCE_DIR/$selection.env" WORM_MODE=""
    export TRUSTED_PROXY_IP=127.0.0.1
    export AUDIT_HMAC_KEY="e2e-audit-hmac-key-32-bytes-fixed"
    export THREAT_RATE_LIMIT_PER_MIN="${THREAT_RATE_LIMIT_PER_MIN:-100000}"
    export THREAT_CAPTCHA_THRESHOLD="${THREAT_CAPTCHA_THRESHOLD:-100000}"
    export THREAT_TARPIT_THRESHOLD="${THREAT_TARPIT_THRESHOLD:-100000}"
    case "$selection" in
        auth|all)
            export JWT_SIGNING_ALG=ES256
            export JWT_SECRET="test-e2e-secret-key-at-least-32-chars!!"
            ;;
        http,protocols,workers)
            export AUTHSERVER_URL="http://127.0.0.1:${AUTH_PORT}"
            export AUTHSERVER_JWKS_URL="${AUTHSERVER_URL}/.well-known/jwks.json"
            ;;
        *) return 2 ;;
    esac
    if [ "$selection" = auth ]; then
        export LISTEN_ADDR="127.0.0.1:${AUTH_PORT}"
    else
        # Synthetic root shared only with approve-by-email.spec.ts on this disposable stack.
        export APPROVAL_LINK_SECRET="4242424242424242424242424242424242424242424242424242424242424242"
        export S3_ENDPOINT="127.0.0.1:${S3_PORT}"
        export S3_ACCESS_KEY="${E2E_S3_ACCESS_KEY:-any}"
        export S3_SECRET_KEY="${E2E_S3_SECRET_KEY:-anysecret}"
        export S3_BUCKET="mailblobs"
        export S3_SECURE="false"
        export SETJOIN_CONTROL_SOCKET="$CONTROL_SOCKET"
        if [ "${E2E_BROWSER_COMPLETE:-0}" = "1" ]; then
            # Compose schedules delivery until the undo window expires.
            export RUST_WORKERS_ON=email-address-policy-jobs,migration-runner,calendar-subscription-sync,work-queue
        fi
        export GATEWAY_LISTEN="127.0.0.1:${GATEWAY_PORT}"
        export GATEWAY_TRUSTED_PROXIES="127.0.0.1"
        export LISTEN_ADDR=":${GATEWAY_PORT}"
        export SMTP_INBOUND_ADDR="127.0.0.1:${SMTP_INBOUND_PORT}"
        export SMTP_SUBMISSION_ADDR="127.0.0.1:${SMTP_SUBMISSION_PORT}"
        export IMAP_ADDR="127.0.0.1:${IMAP_PORT}"
        export CORE_RATE_LIMIT="${CORE_RATE_LIMIT:-100000}"
        export AUTH_RATE_LIMIT="${AUTH_RATE_LIMIT:-100000}"
        export ADMIN_RATE_LIMIT="${ADMIN_RATE_LIMIT:-100000}"
        export BOOKING_READ_RATE_LIMIT="${BOOKING_READ_RATE_LIMIT:-100000}"
        export BOOKING_WRITE_RATE_LIMIT="${BOOKING_WRITE_RATE_LIMIT:-100000}"
        export WEBSITE_DIR="$GATEWAY_WEBSITE_DIR"
        export LIVEKIT_API_KEY="$GATEWAY_LIVEKIT_API_KEY"
        export LIVEKIT_API_SECRET="$GATEWAY_LIVEKIT_API_SECRET"
        export LIVEKIT_URL="$GATEWAY_LIVEKIT_URL"
    fi
    exec "$GATEWAY_BIN" "--subsystems=$selection"
}

prepare_config() {
    (umask 077; printf '%s\n' 'HOSTNAME=localhost' > "$INSTANCE_DIR/$1.env")
}

if [ -n "$FLIP_DIR" ]; then
    HOST_SUBSYSTEMS=http,protocols,workers
    prepare_config auth
    run_host auth &
    AUTH_PID=$!
    echo "[e2e] setjoind auth PID: $AUTH_PID"
fi
prepare_config "$HOST_SUBSYSTEMS"

launch_gateway() {
    run_host "$HOST_SUBSYSTEMS" &
    GW_PID=$!
    echo "[e2e] setjoind PID: $GW_PID (web root: $GATEWAY_WEBSITE_DIR)"
}

echo "[e2e] Starting gateway on :${GATEWAY_PORT}..."
GATEWAY_WEBSITE_DIR="${WEBSITE_DIR:-$E2E_DIR/../build}"
launch_gateway

# ── Wait for services ──
echo "[e2e] Waiting for services to be ready..."
ready=0
for i in $(seq 1 60); do
    if { [ -z "$AUTH_PID" ] || curl -fsS --max-time 2 "http://127.0.0.1:${AUTH_PORT}/ready" >/dev/null 2>&1; } && \
       curl -fsS --max-time 2 "http://127.0.0.1:${GATEWAY_PORT}/.well-known/jwks.json" >/dev/null 2>&1 && \
       curl -fsS --max-time 2 "http://127.0.0.1:${GATEWAY_PORT}/health" >/dev/null 2>&1; then
        if ! owns_listener "$WEED_PID" "$S3_PORT" || ! owns_listener "$GW_PID" "$GATEWAY_PORT" ||
            { [ -n "$AUTH_PID" ] && ! owns_listener "$AUTH_PID" "$AUTH_PORT"; }; then
            echo "ERROR: expected E2E listener is not owned by the launched process" >&2
            exit 1
        fi
        remember_control_socket || { echo "ERROR: cannot confirm control socket ownership" >&2; exit 1; }
        echo "[e2e] All services ready after ${i}s"
        ready=1
        break
    fi
    if { [ -n "$AUTH_PID" ] && ! kill -0 "$AUTH_PID" 2>/dev/null; } || ! kill -0 "$GW_PID" 2>/dev/null; then
        echo "ERROR: an E2E service exited before readiness" >&2
        exit 1
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "ERROR: E2E services did not become ready within 60 seconds" >&2
    exit 1
fi

if [ "${E2E_STACK_NOTIFY:-0}" = 1 ]; then
    printf '%s\n' "$$" >&3
fi
echo "[e2e] Services running. Press Ctrl+C to stop."
watch_gateway_flips() {
    while true; do
        request="$FLIP_DIR/flip-request.json"
        if [ -f "$request" ]; then
            target="$(node -e '
                const value = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
                if (typeof value.websiteDir !== "string" || !value.websiteDir) process.exit(2);
                process.stdout.write(value.websiteDir);
            ' "$request" 2>/dev/null || true)"
            if [ -z "$target" ] || [ "${target#/}" = "$target" ]; then
                echo '{"error":"websiteDir must be a non-empty absolute path"}' >"$FLIP_DIR/flip-failed.json"
                echo "ERROR: invalid flip request (websiteDir must be absolute)" >&2
                exit 1
            fi
            if [ ! -f "$target/index.html" ] || [ ! -f "$target/_app/version.json" ]; then
                echo '{"error":"flip target lacks index.html or _app/version.json"}' >"$FLIP_DIR/flip-failed.json"
                echo "ERROR: flip target $target is not a complete web root" >&2
                exit 1
            fi
            echo "[e2e] Flipping gateway web root: $GATEWAY_WEBSITE_DIR -> $target"
            kill "$GW_PID" 2>/dev/null || true
            released=0
            for _ in $(seq 1 20); do
                if ! kill -0 "$GW_PID" 2>/dev/null && ! lsof -tiTCP:"$GATEWAY_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
                    released=1
                    break
                fi
                sleep 0.5
            done
            if [ "$released" -ne 1 ]; then
                kill -9 "$GW_PID" 2>/dev/null || true
                wait "$GW_PID" 2>/dev/null || true
            fi
            GATEWAY_WEBSITE_DIR="$target"
            launch_gateway
            ready=0
            for _ in $(seq 1 60); do
                if curl -fsS "http://localhost:${GATEWAY_PORT}/health" >/dev/null 2>&1; then
                    ready=1
                    break
                fi
                if ! kill -0 "$GW_PID" 2>/dev/null; then
                    echo '{"error":"gateway exited after flip"}' >"$FLIP_DIR/flip-failed.json"
                    echo "ERROR: gateway exited after flip" >&2
                    exit 1
                fi
                sleep 1
            done
            if [ "$ready" -ne 1 ]; then
                echo '{"error":"gateway not ready after flip"}' >"$FLIP_DIR/flip-failed.json"
                echo "ERROR: gateway did not become ready after flip" >&2
                exit 1
            fi
            rm -f "$request"
            node -e '
                process.stdout.write(JSON.stringify({
                    websiteDir: process.argv[1],
                    gatewayPid: Number(process.argv[2]),
                }, null, 2) + "\n");
            ' "$target" "$GW_PID" >"$FLIP_DIR/flip-done.json"
            echo "[e2e] Gateway flip complete: serving $target"
        fi
        sleep 1
    done
}
if [ -n "$FLIP_DIR" ]; then
    mkdir -p "$FLIP_DIR"
    echo "[e2e] Gateway flip control armed at $FLIP_DIR"
    watch_gateway_flips
else
    while true; do sleep 5; done
fi
