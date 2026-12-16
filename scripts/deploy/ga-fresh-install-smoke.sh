#!/usr/bin/env bash
# Verify a fresh single-node installation in a privileged, disposable systemd
# container. Require the constrained DB roles, real application readiness,
# published keys, first admin login, immutable current and socket ownership.
# Force an occupied required HTTP bind during configuration refresh and prove
# automatic recovery of the previously working generation, including its PID 1
# registrations. Signed cross-version upgrades are exercised by
# test-package-server-release.py, test-package-upgrade.sh and test-socket-handoff.py.
#
# USAGE.
#   Local (on a Linux host with Docker, e.g. the self-hosted CI runner):
#     bash scripts/deploy/ga-fresh-install-smoke.sh
#   From a Mac (no local Docker) via the self-hosted Linux box:
#     rsync -a --exclude .git "$PWD"/ <host>:~/ga-smoke-src/ && \
#       ssh <host> 'cd ~/ga-smoke-src && bash scripts/deploy/ga-fresh-install-smoke.sh'
#   Env overrides:
#     REBUILD_BASE=1     force-rebuild the cached base image (Dockerfile changed)
#     PRELOAD_HOST_EGRESS=0 disable exact-digest Egress cache import from the
#                         Docker host into the nested Podman store (default: 1)
#     KEEP_ON_FAIL=1     leave the containers running on failure for `docker exec -it`
#     KEEP_ON_SUCCESS=1  retain a passing stack for a later integration phase
#     SMOKE_PREFIX=name  isolate container names (default: ga-fresh-install-smoke)
#     SMOKE_NETWORK=name attach the systemd container to an existing Docker network
#     SMOKE_IPV4=address request a stable address on SMOKE_NETWORK
#     SMOKE_DNS=address  use an isolated DNS resolver inside the systemd container
#     SMOKE_HOSTNAME=fqdn set the systemd container hostname
#     REPLACE_EXISTING=1 remove exact-name stale containers before starting
#     RESUME_PREINSTALL=1 reuse exact-name running containers only when the
#                         installer has not installed Setjoin yet
#     RESUME_INSTALL=1    reuse exact-name running containers after a failed
#                         idempotent install/start probe; reruns the real
#                         installer and every subsequent assertion
#
# EXIT CODE IS THE GATE: 0 only if install + upgrade + rollback all assert
# healthy; any failure prints "FAIL at step: <name>" and exits non-zero.
# ──────────────────────────────────────────────────────────────────────────
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMG_TAG="setjoin-ga-smoke-base:v10" # bump the tag whenever the Dockerfile below changes
SMOKE_PREFIX="${SMOKE_PREFIX:-ga-fresh-install-smoke}"
C="$SMOKE_PREFIX"
C_MINIO="${SMOKE_PREFIX}-minio"
KEEP_ON_FAIL="${KEEP_ON_FAIL:-0}"
KEEP_ON_SUCCESS="${KEEP_ON_SUCCESS:-0}"
REBUILD_BASE="${REBUILD_BASE:-0}"
PRELOAD_HOST_EGRESS="${PRELOAD_HOST_EGRESS:-0}"
REPLACE_EXISTING="${REPLACE_EXISTING:-0}"
RESUME_PREINSTALL="${RESUME_PREINSTALL:-0}"
RESUME_INSTALL="${RESUME_INSTALL:-0}"
SMOKE_NETWORK="${SMOKE_NETWORK:-}"
SMOKE_IPV4="${SMOKE_IPV4:-}"
SMOKE_DNS="${SMOKE_DNS:-}"
SMOKE_HOSTNAME="${SMOKE_HOSTNAME:-}"
SMOKE_FAILED=0

say() { printf '\n=== %s ===\n' "$1"; }
die() {
  printf '\nFAIL at step: %s\n' "$1" >&2
  printf 'RESULT: FAIL\n'
  SMOKE_FAILED=1
  exit 1
}

# Per-run S3 credentials for the disposable MinIO sidecar. Generated, never the
# vendor defaults: install.sh's well-known-default-credential guard refuses any
# pair containing minioadmin/changeme/..., so the previous literal
# minioadmin/minioadmin12345 failed the install step on every run. The sidecar
# env, the in-container config.env and the installer env must all carry the
# SAME pair (one mismatch and /ready hides an unusable object store).
command -v openssl >/dev/null 2>&1 || die "openssl is required to generate the smoke S3 credentials"
if [ "$RESUME_PREINSTALL" = "1" ] || [ "$RESUME_INSTALL" = "1" ]; then
  # A kept sidecar still runs with the original run's pair — recover it so a
  # resumed install pins the same credentials the surviving containers use.
  SMOKE_S3_USER="$(docker exec "$C_MINIO" printenv MINIO_ROOT_USER)" || die "resume: cannot read sidecar S3 user"
  SMOKE_S3_PASS="$(docker exec "$C_MINIO" printenv MINIO_ROOT_PASSWORD)" || die "resume: cannot read sidecar S3 password"
else
  SMOKE_S3_USER="smoke-$(openssl rand -hex 8)"
  SMOKE_S3_PASS="smoke-$(openssl rand -hex 16)"
fi

# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
  if [ "$SMOKE_FAILED" = "1" ] && [ "$KEEP_ON_FAIL" = "1" ]; then
    echo "KEEP_ON_FAIL=1 — leaving $C / $C_MINIO running (docker exec -it $C bash)."
    return
  fi
  if [ "$SMOKE_FAILED" = "0" ] && [ "$KEEP_ON_SUCCESS" = "1" ]; then
    echo "KEEP_ON_SUCCESS=1 — leaving $C / $C_MINIO running for later integration phases."
    return
  fi
  docker rm -f "$C_MINIO" "$C" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ── 0. Preconditions ────────────────────────────────────────────────────────
say "Preconditions"
case "$SMOKE_PREFIX" in
  *[!a-z0-9_.-]* | '') die "SMOKE_PREFIX must contain only lowercase a-z, 0-9, dot, underscore, or hyphen" ;;
esac
[ "${#SMOKE_PREFIX}" -le 48 ] || die "SMOKE_PREFIX must be at most 48 characters"
case "$KEEP_ON_FAIL:$KEEP_ON_SUCCESS:$REBUILD_BASE:$PRELOAD_HOST_EGRESS:$REPLACE_EXISTING:$RESUME_PREINSTALL:$RESUME_INSTALL" in
  *[!01:]* | *::* | :* | *:) die "boolean overrides must be exactly 0 or 1" ;;
esac
[ "$RESUME_PREINSTALL:$RESUME_INSTALL" != "1:1" ] ||
  die "choose only one resume mode"
if [ -n "$SMOKE_IPV4" ] && [ -z "$SMOKE_NETWORK" ]; then
  die "SMOKE_IPV4 requires SMOKE_NETWORK"
fi
command -v docker >/dev/null 2>&1 || die "docker not found on this host"
docker info >/dev/null 2>&1 || die "docker daemon unreachable (add your user to the 'docker' group, no sudo needed for this script)"
container_exists=0
minio_exists=0
docker container inspect "$C" >/dev/null 2>&1 && container_exists=1
docker container inspect "$C_MINIO" >/dev/null 2>&1 && minio_exists=1
if [ "$container_exists" = "1" ] || [ "$minio_exists" = "1" ]; then
  if [ "$RESUME_PREINSTALL" = "1" ] || [ "$RESUME_INSTALL" = "1" ]; then
    [ "$container_exists:$minio_exists" = "1:1" ] ||
      die "resume requires both exact-name containers"
    [ "$(docker inspect -f '{{.State.Running}}' "$C")" = "true" ] ||
      die "resume requires a running $C"
    [ "$(docker inspect -f '{{.State.Running}}' "$C_MINIO")" = "true" ] ||
      die "resume requires a running $C_MINIO"
    if [ "$RESUME_PREINSTALL" = "1" ]; then
      if docker exec "$C" sh -c \
        'test -e /opt/setjoin/current || test -e /etc/systemd/system/setjoind.service'; then
        die "RESUME_PREINSTALL refuses a partially or fully installed environment"
      fi
    elif ! docker exec "$C" sh -c \
      'test -f /etc/setjoin/config.env && test -L /opt/setjoin/current && test -x /opt/setjoin/current/setjoind && test -f /etc/systemd/system/setjoind.service && test -f /etc/systemd/system/setjoind.socket'; then
      die "RESUME_INSTALL requires the exact install/config/unit boundary"
    fi
  elif [ "$REPLACE_EXISTING" != "1" ]; then
    die "container collision for $C or $C_MINIO (set REPLACE_EXISTING=1 only for these exact names)"
  else
    docker rm -f "$C_MINIO" "$C" >/dev/null 2>&1 || die "remove exact-name stale containers"
    container_exists=0
    minio_exists=0
  fi
fi
if [ -n "$SMOKE_NETWORK" ]; then
  docker network inspect "$SMOKE_NETWORK" >/dev/null 2>&1 ||
    die "SMOKE_NETWORK does not exist: $SMOKE_NETWORK"
fi

# ── 1. Base: systemd + Postgres 18 (+pgtap) + Valkey + Podman + Rust + Node ──
# No COPY/ADD in this Dockerfile — the repo is bind-mounted at container-run
# time (below), so the base image build has no repo dependency and is cached
# across runs (only rebuilt when this script's embedded Dockerfile changes).
say "Base image ($IMG_TAG)"
if [ "$REBUILD_BASE" = "1" ] || ! docker image inspect "$IMG_TAG" >/dev/null 2>&1; then
  docker build -t "$IMG_TAG" - <<'DOCKERFILE' || die "base image build"
FROM rust:1.97.1-bookworm AS toolchain
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    systemd systemd-sysv \
    curl ca-certificates gnupg lsb-release \
    build-essential git openssl python3 pkg-config libssl-dev cmake clang util-linux \
  && rm -rf /var/lib/apt/lists/*
# PostgreSQL 18 via the PGDG apt repo (Ubuntu 24.04 "noble" default apt only
# ships PG16). postgresql-18 itself bundles pg_stat_statements/pg_trgm/
# pgcrypto (confirmed: no separate -contrib package needed for PG18 on PGDG —
# the generic "postgresql-contrib" meta-package actually pulls in PG16, which
# would be wrong here). pgtap is its own package: V001__baseline.sql does
# CREATE EXTENSION pgtap and fails without it.
RUN install -d /usr/share/postgresql-common/pgdg \
  && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
  && echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt noble-pgdg main" \
     > /etc/apt/sources.list.d/pgdg.list \
  && apt-get update && apt-get install -y --no-install-recommends \
       postgresql-18 postgresql-18-pgtap \
  && rm -rf /var/lib/apt/lists/*
# The real single-node installer requires both valkey-server and valkey-cli,
# plus a container runtime for the digest-pinned Egress sidecar. Podman is the
# documented daemonless preference for this privileged systemd container.
# Ubuntu 24.04 ships valkey-cli through valkey-tools, pulled by the
# valkey-server package (there is no package named merely "valkey").
# Keep both in the throwaway image so the smoke exercises the installer instead
# of stopping at missing host prerequisites.
RUN apt-get update && apt-get install -y --no-install-recommends valkey-server podman \
  && rm -rf /var/lib/apt/lists/*
# Nested-container storage pin (GA smoke only — real deployments are native
# hosts). Docker Desktop's containerd-snapshotter layout makes the container
# root itself a kernel overlayfs, so an overlayfs upperdir CANNOT be stacked
# inside ("filesystem on upperdir not supported"); podman silently falls back
# to fuse-overlayfs, and the linuxkit 7.x FUSE path returns EINVAL on execve
# of any binary on it — every nested container dies at entrypoint exec. Pin
# podman's store to vfs BEFORE it ever initializes (a fuse-initialized store
# then refuses driver changes). vfs copies layers (slower) but the smoke runs
# three small containers.
RUN mkdir -p /etc/containers \
  && printf '[storage]\ndriver = "vfs"\nrunroot = "/run/containers/storage"\ngraphroot = "/var/lib/containers/storage"\n' > /etc/containers/storage.conf
COPY --from=toolchain /usr/local/rustup /usr/local/rustup
COPY --from=toolchain /usr/local/cargo /usr/local/cargo
ENV PATH="/usr/local/cargo/bin:${PATH}" RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo
RUN rustc --version && cargo --version
# Node (webmail build): 26.x matches the xinchuang-ci.yml webmail steps
# (actions/setup-node node-version: '26'). Older npm re-resolves transitive
# ranges (e.g. picomatch ^3 || ^4) differently and fails `npm ci` against the
# committed lock — keep the container's node in lockstep with CI.
RUN curl -fsSL https://deb.nodesource.com/setup_26.x | bash - \
  && apt-get install -y --no-install-recommends nodejs \
  && rm -rf /var/lib/apt/lists/*
# Nested Podman runs on Docker's overlayfs-backed filesystem in this smoke.
# fuse-overlayfs is the supported mount program for that overlay-on-overlay
# case; /dev/fuse is exposed by the privileged container. Podman's systemd
# cgroup manager also talks to the system bus, so this deliberately minimal
# systemd image must install dbus before it can launch the Egress container.
RUN apt-get update && apt-get install -y --no-install-recommends dbus fuse-overlayfs \
  && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE
else
  echo "reusing cached $IMG_TAG (set REBUILD_BASE=1 to force a rebuild)"
fi

# ── 2. Start the throwaway container (systemd, privileged) + blob store ────
say "Starting fresh throwaway container"
if [ "$RESUME_PREINSTALL" = "1" ] || [ "$RESUME_INSTALL" = "1" ]; then
  if [ "$RESUME_INSTALL" = "1" ]; then
    echo "RESUME_INSTALL=1 — reusing $C / $C_MINIO after an install/start-probe failure."
  else
    echo "RESUME_PREINSTALL=1 — reusing $C / $C_MINIO after a pre-install failure."
  fi
else
  run_args=(
    -d --name "$C"
    --privileged --cgroupns=host
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw
    --tmpfs /run --tmpfs /run/lock
    -v "$ROOT":/mnt/repo-src:ro
    -v ga-smoke-gomodcache:/root/go/pkg/mod
    -v ga-smoke-gobuildcache:/root/.cache/go-build
    -v ga-smoke-npmcache:/root/.npm
  )
  [ -n "$SMOKE_NETWORK" ] && run_args+=(--network "$SMOKE_NETWORK")
  [ -n "$SMOKE_IPV4" ] && run_args+=(--ip "$SMOKE_IPV4")
  [ -n "$SMOKE_DNS" ] && run_args+=(--dns "$SMOKE_DNS")
  [ -n "$SMOKE_HOSTNAME" ] && run_args+=(--hostname "$SMOKE_HOSTNAME")
  run_args+=("$IMG_TAG")
  docker run "${run_args[@]}" >/dev/null || die "container start"

  # Blob store: MinIO sharing the smoke container's network namespace, so it's
  # reachable at the installer's default S3_ENDPOINT (127.0.0.1:9000) with zero
  # config-file surgery. The gateway treats S3 as non-fatal at boot (G1 fix), so
  # this isn't required for /ready to pass — provided anyway per the task's
  # "provide the deps the installer needs".
  # Pinned by digest: MinIO's Docker Hub publishing now requires
  # authentication (2026-10-01), and the digest is the last multi-arch
  # manifest a CI host cached before that. Pull once per host and keep it; unpinned `latest` would
  # break every fresh runner the same way.
  #   minio/minio@sha256:14cea493d9a34af32f524e538b8346cf79f3321eff8e708c1e2960462bd8936e
  docker run -d --name "$C_MINIO" --network "container:$C" \
    -e MINIO_ROOT_USER="$SMOKE_S3_USER" -e MINIO_ROOT_PASSWORD="$SMOKE_S3_PASS" \
    minio/minio@sha256:14cea493d9a34af32f524e538b8346cf79f3321eff8e708c1e2960462bd8936e \
    server /data --console-address :9001 >/dev/null || die "minio sidecar start"
fi

say "Waiting for systemd to come up inside the container"
ok=0
for _ in $(seq 1 30); do
  docker exec "$C" test -d /run/systemd/system >/dev/null 2>&1 && {
    ok=1
    break
  }
  sleep 1
done
[ "$ok" = "1" ] || die "systemd did not come up in the container within 30s"

# ── 3. Stage an isolated copy of the repo INSIDE the container ─────────────
# Bind mount is read-only on purpose: everything the installer writes (build
# artifacts, /etc/setjoin, /opt/setjoin) stays inside the throwaway container,
# never leaking root-owned files back onto the host checkout.
say "Staging repo into the container"
# Fixture builds use a private source tree without checkout metadata.
docker exec "$C" bash -c 'rm -rf /root/setjoin && cp -a /mnt/repo-src /root/setjoin && rm -rf /root/setjoin/.git' ||
  die "repo stage"

# The 4+ GB Egress image is reconstructible but expensive to pull repeatedly.
# When the Docker host already has the exact manifest-list digest selected for
# its architecture, stream that verified image into the nested Podman store.
# The installer still addresses it by digest and performs its normal presence
# check; a missing host cache simply falls back to the registry. This cache
# contains no configuration, credentials, or customer data.
if [ "$PRELOAD_HOST_EGRESS" = "1" ]; then
  EGRESS_IMAGE="$(
    # shellcheck disable=SC1091 # ROOT is resolved from this checked-out script.
    source "$ROOT/deploy/scripts/lib-livekit.sh"
    printf '%s' "$EGRESS_IMAGE"
  )"
  if docker image inspect "$EGRESS_IMAGE" >/dev/null 2>&1; then
    if docker exec "$C" podman image inspect "$EGRESS_IMAGE" >/dev/null 2>&1; then
      echo "exact-digest Egress image already present in nested Podman store."
    else
      say "Preloading exact-digest Egress image from Docker host cache"
      # podman >=5 loads a digest-saved archive UNNAMED (<none>:<none>), so the
      # by-digest inspect below would never resolve. Capture the loaded ID and
      # re-tag it to the Egress repository first.
      LOAD_OUT="$(docker save "$EGRESS_IMAGE" | docker exec -i "$C" podman load 2>&1 || true)"
      LOADED_ID="$(printf '%s' "$LOAD_OUT" | sed -n 's/^Loaded image: sha256://p' | tail -1)"
      [ -n "$LOADED_ID" ] || die "exact-digest Egress cache import (load output: $(printf '%s' "$LOAD_OUT" | tail -2))"
      EGRESS_REPO="${EGRESS_IMAGE%%@*}"
      docker exec "$C" podman tag "$LOADED_ID" "$EGRESS_REPO" ||
        die "exact-digest Egress cache import"
      if ! docker exec "$C" podman image inspect "$EGRESS_IMAGE" >/dev/null 2>&1; then
        die "imported Egress digest is not addressable in nested Podman (tagged $LOADED_ID as $EGRESS_REPO; nested store: $(docker exec "$C" podman images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | tr '\n' ' '))"
      fi
      echo "exact-digest Egress host cache imported."
    fi
  else
    echo "exact-digest Egress image is not cached on the Docker host; installer will pull it normally."
  fi
fi

# ── 4. INSTALL smoke: build → provision DB → install.sh → assert /ready ────
say "Install smoke"
docker exec -e RESUME_INSTALL="$RESUME_INSTALL" \
  -e SMOKE_S3_USER="$SMOKE_S3_USER" -e SMOKE_S3_PASS="$SMOKE_S3_PASS" \
  -i "$C" bash -s <<'INNER'
set -euo pipefail
cd /root/setjoin

echo ">> build setjoind, matching mailctl, updater and webmail"
( cd webmail && npm ci --no-audit --no-fund )
bash scripts/ci/build.sh
test -s webmail/build/index.html

echo ">> start postgres, provision the password-authenticated 'mail' superuser role"
service postgresql start
su postgres -c "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='mail'\"" | grep -q 1 \
  || su postgres -c "createuser -s mail"
DB_OWNER_PASSWORD='Sm0keDbPassw0rd2026'
su postgres -c "psql -v ON_ERROR_STOP=1 -c \"ALTER ROLE mail PASSWORD '$DB_OWNER_PASSWORD'\"" >/dev/null
install -d -m 0755 /etc/setjoin
if [ "$RESUME_INSTALL" != "1" ]; then
  cat > /etc/setjoin/config.env <<EOF
DB_OWNER_DSN=postgres://mail:${DB_OWNER_PASSWORD}@127.0.0.1:5432/mailserver?sslmode=disable
DB_DIRECT_OWNER_DSN=postgres://mail:${DB_OWNER_PASSWORD}@127.0.0.1:5432/mailserver?sslmode=disable
S3_ACCESS_KEY=$SMOKE_S3_USER
S3_SECRET_KEY=$SMOKE_S3_PASS
EOF
  chmod 0600 /etc/setjoin/config.env
else
  # A resumed idempotent install must preserve every generated encryption and
  # signing secret. Replacing config.env with the two bootstrap DSNs here used
  # to rotate DB_ENCRYPTION_KEY underneath existing encrypted signing_keys.
  # Post-dsn-split, config.env no longer carries the privileged tiers: the
  # owner DSN lives in the credential file.
  grep -q '^DB_ENCRYPTION_KEY=' /etc/setjoin/config.env
  previous_approval_key=$(sed -n 's/^APPROVAL_LINK_SECRET=//p' /etc/setjoin/config.env)
  grep -q '^DB_DIRECT_OWNER_DSN=' /etc/setjoin/db-credentials.d/db-credentials.env
  echo ">> preserve existing config.env for install resume"
fi

echo ">> verify stock SCRAM loopback authentication as 'mail'"
PGPASSWORD="$DB_OWNER_PASSWORD" psql -h 127.0.0.1 -p 5432 -U mail -d postgres -tAc 'SELECT 1' >/dev/null

echo ">> run install.sh (NONINTERACTIVE, all defaults)"
export NONINTERACTIVE=1
export ADMIN_PASSWORD='Sm0ke-Test-Passw0rd!1'
# The disposable MinIO sidecar was started with the per-run generated
# credentials passed in via docker exec -e. config.env is the operative pin:
# the installer's gen_or_keep always overwrites these two keys from it (the
# ambient environment is not read), so the exports below are inert today —
# they document the three-site agreement and pin the values should install.sh
# ever honor ambient env.
export S3_ACCESS_KEY="$SMOKE_S3_USER"
export S3_SECRET_KEY="$SMOKE_S3_PASS"
bash deploy/scripts/install.sh

source deploy/scripts/lib-livekit.sh
approval_key=$(config_env_value /etc/setjoin/config.env APPROVAL_LINK_SECRET)
[[ "$approval_key" =~ ^[0-9a-f]{64}$ ]]
[[ "$approval_key" != "$(config_env_value /etc/setjoin/config.env JWT_SECRET)" ]]
[[ "$approval_key" = "$(config_env_value /etc/setjoin/setjoind-auth.env APPROVAL_LINK_SECRET)" ]]
if [ -n "${previous_approval_key:-}" ]; then
  [[ "$approval_key" = "$previous_approval_key" ]]
fi
unset approval_key previous_approval_key
systemctl is-active --quiet setjoind.service
systemctl is-active --quiet setjoind.socket
test -L /opt/setjoin/current
cmp server/setjoind /opt/setjoin/current/setjoind
cmp server/mailctl /opt/setjoin/current/mailctl
http=$(config_env_value /etc/setjoin/setjoind.env GATEWAY_LISTEN)
verify_setjoind_readiness /etc/setjoin/config.env "$http"
curl -skf --max-time 5 https://127.0.0.1/ready >/dev/null
curl -skf --max-time 5 https://127.0.0.1/ | cmp - /opt/setjoin/current/webmail/index.html

echo ">> assert the constrained native-RLS DSN shape shipped (install default)"
# dsn-split contract (install.sh header): config.env carries only the
# app-tier surface; the privileged tiers live in db-credentials.d/ (0600,
# root only) and must not leak back into the runtime-account-readable file.
grep -q '^DB_DSN=postgres://setjoin_app:' /etc/setjoin/config.env
grep -q '^USE_EXTERNAL_IP=true$'          /etc/setjoin/config.env
if grep -qE '^DB_(WORKER|OWNER|DIRECT_OWNER)_DSN=' /etc/setjoin/config.env; then exit 1; fi
CRED_ENV=/etc/setjoin/db-credentials.d/db-credentials.env
[ -f "$CRED_ENV" ]
grep -q '^DB_WORKER_DSN=postgres://setjoin_worker:' "$CRED_ENV"
grep -q '^DB_OWNER_DSN='                            "$CRED_ENV"
grep -q '^DB_DIRECT_OWNER_DSN='                     "$CRED_ENV"
echo "constrained DSN shape: OK"

echo ">> assert first-boot authority + Guest invitation public origin"
source /etc/setjoin/config.env
source "$CRED_ENV"
psql "$DB_WORKER_DSN" -X -v ON_ERROR_STOP=1 -tAc "
  SELECT count(*) = 1
    FROM admin_role_assignments ara
    JOIN admin_role_groups arg ON arg.id=ara.role_group_id
    JOIN users u ON u.id=ara.user_id
   WHERE u.email='admin@example.com'
     AND arg.name='Super Admin'
     AND 'system.config'=ANY(arg.permissions)
" | grep -qx t
psql "$DB_DIRECT_OWNER_DSN" -X -v ON_ERROR_STOP=1 -tAc "
  SELECT value #>> '{}'
    FROM system_config
   WHERE key='authserver.public_url'
" | grep -qx 'https://mail.example.com'
echo "bootstrap authority + Guest public origin: OK"

echo ">> verify admin credentials through setjoind"
login_ok=0
for _ in $(seq 1 10); do
  login_resp="$(curl -sk --max-time 10 -X POST https://127.0.0.1/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"email":"admin@example.com","password":"Sm0ke-Test-Passw0rd!1"}')" || true
  if printf '%s' "$login_resp" | grep -Eq '"access_token":"|"status":"mfa_enrollment_required"'; then login_ok=1; break; fi
  sleep 2
done
if [ "$login_ok" != "1" ]; then
  echo "LOGIN round-trip FAILED"
  systemctl status setjoind --no-pager || true
  journalctl -u setjoind --no-pager -n 100 || true
  exit 1
fi
echo "LOGIN round-trip verified"
echo "INSTALL_SMOKE_PASS"
INNER
rc=$?
[ "$rc" -eq 0 ] || die "install smoke (build / DB provision / install.sh / ready-probe / auth login round-trip)"

say "Configuration refresh and rollback"
docker exec -i "$C" bash -s <<'INNER'
set -euo pipefail
cd /root/setjoin
before=$(readlink /opt/setjoin/current)
if bash deploy/scripts/upgrade.sh /opt/setjoin/current/setjoind; then
  echo 'Retired positional upgrade unexpectedly passed' >&2
  exit 1
fi
test "$(readlink /opt/setjoin/current)" = "$before"
bash deploy/scripts/upgrade.sh refresh-setjoind-env
echo "UPGRADE_SMOKE_PASS"

# Keep the replacement HTTP listener occupied until the real refresh fails.
# The original HTTP listener must become ready again without operator action.
python3 - <<'PY'
from pathlib import Path
import socket
import subprocess

cfg = Path("/etc/setjoin/config.env")
source = cfg.read_bytes()
paths = [Path("/etc/setjoin") / f"{name}.env" for name in ("setjoind", "setjoind-auth", "smtp", "federation", "storage", "tls")]
paths += [Path("/etc/systemd/system") / f"setjoind.{suffix}" for suffix in ("service", "socket")]
before = {path: (path.read_bytes(), path.stat().st_mode) for path in paths}
with socket.socket() as occupied:
    occupied.bind(("127.0.0.1", 0))
    occupied.listen()
    try:
        cfg.write_bytes(source + f"\nGATEWAY_LISTEN=127.0.0.1:{occupied.getsockname()[1]}\n".encode())
        result = subprocess.run(["bash", "deploy/scripts/upgrade.sh", "refresh-setjoind-env"], capture_output=True)
        if result.returncode == 0 or b"Restored previous unified configuration." not in result.stdout:
            raise RuntimeError("refresh did not prove automatic rollback after the occupied listener")
    finally:
        cfg.write_bytes(source)
if any((path.read_bytes(), path.stat().st_mode) != expected for path, expected in before.items()):
    raise RuntimeError("rollback left a changed projection or unit")
PY
test "$(readlink /opt/setjoin/current)" = "$before"
test ! -e /opt/setjoin/.refresh-pending
systemctl is-active --quiet setjoind.service
systemctl is-active --quiet setjoind.socket
source deploy/scripts/lib-livekit.sh
http=$(config_env_value /etc/setjoin/setjoind.env GATEWAY_LISTEN)
verify_setjoind_readiness /etc/setjoin/config.env "$http"
curl -skf --max-time 5 https://127.0.0.1/ready >/dev/null
echo "ROLLBACK_SMOKE_PASS"
INNER
rc=$?
[ "$rc" -eq 0 ] || die "immutable-layout refresh and automatic rollback"
say "RESULT: PASS"
echo "Fresh install, constrained login, configuration refresh and rollback verified."
echo "Signed cross-version upgrades are exercised by test-package-server-release.py, test-package-upgrade.sh and test-socket-handoff.py."
