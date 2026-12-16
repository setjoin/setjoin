#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/refresh-fixture.sh"
cat >> "$C/config.env" <<'EOF'
FEDERATION_ENABLED=true
FEDERATION_LOCAL_DOMAIN=fixture.test
FEDERATION_LISTEN_ADDR=127.0.0.1:17443
FEDERATION_CERT=/fixture/leaf.crt
FEDERATION_KEY=/fixture/leaf.key
RUST_WORKERS_ON=notify-intent-drain,federation-residue-reap
S3_SECRET_KEY=must-not-reach
EOF
snapshot > "$FX/prior"
FAIL_AT='enable setjoin-federation.socket' refuse refresh-setjoind-env
expect_prior
refresh
grep -Fxq 'FileDescriptorName=federation' "$U/setjoin-federation.socket"
grep -Fxq 'ListenStream=127.0.0.1:17443' "$U/setjoin-federation.socket"
grep -Fxq 'Wants=setjoin-federation.socket' "$U/setjoind.service"
grep -Fxq "EnvironmentFile=-$C/federation.env" "$U/setjoind.service"
grep -Fxq 'RUST_WORKERS_ON="notify-intent-drain,federation-residue-reap"' "$C/setjoind.env"
grep -Fxq 'RUST_WORKERS_ON=federation-residue-reap' "$C/federation.env"
if grep -Eq 'OWNER_DSN|S3_SECRET|must-not-reach' "$C/federation.env"; then exit 1; fi
[ "$(stat -c %a "$C/federation.env")" = 640 ]
grep -Fxq 'daemon-reload' "$A"
grep -Fxq 'enable setjoin-federation.socket' "$A"
echo enabled-runtime > "$S/setjoin-federation.socket.enabled"
touch "$S/setjoin-federation.socket.active"
echo 'FEDERATION_ENABLED=false' >> "$C/config.env"
snapshot > "$FX/prior"
refresh
[ ! -e "$U/setjoin-federation.socket" ]
operator rollback
expect_prior
grep -Fxq 'enable --runtime setjoin-federation.socket' "$A"
echo 'Unified federation refresh, disabling and runtime enablement rollback: PASS'
