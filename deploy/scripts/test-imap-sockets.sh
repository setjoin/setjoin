#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
source "$ROOT/deploy/scripts/lib-livekit.sh"
tmp=$(mktemp -d /tmp/gofree-authrt-render.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
INSTALL_DIR="$tmp/runtime" SETJOIND_ENV="$tmp/setjoind.env" CONFIG_ENV="$tmp/config.env"
SETJOIND_AUTH_ENV="$tmp/setjoind-auth.env"
cat > "$CONFIG_ENV" <<'ENV'
TLS_CERT=/fixture/cert.pem
TLS_KEY=/fixture/key.pem
IMAP_ADDR=127.0.0.1:1143
IMAP_TLS_ADDR=127.0.0.1:1993
THREAT_RATE_LIMIT_PER_MIN=17
GEO_BLOCK_ENABLED=false
THREAT_TARPIT_THRESHOLD=9
DB_OWNER_DSN=must-not-leak
ENV
render_setjoind_unit "$ROOT/deploy/setjoind.service.template" "$tmp/setjoind.service"
for kind in imap imaps; do
 test -s "$tmp/setjoin-$kind.socket"
 grep -qx "FileDescriptorName=$kind" "$tmp/setjoin-$kind.socket"
 grep -qx 'Service=setjoind.service' "$tmp/setjoin-$kind.socket"
 grep -qx "Wants=setjoin-$kind.socket" "$tmp/setjoind.service"
done
grep -qx 'ListenStream=127.0.0.1:1143' "$tmp/setjoin-imap.socket"
grep -qx 'ListenStream=127.0.0.1:1993' "$tmp/setjoin-imaps.socket"
grep -qx 'CapabilityBoundingSet=' "$tmp/setjoind.service"
render_setjoind_env "$SETJOIND_ENV"
grep -qx 'FileDescriptorName=http' "$tmp/setjoind.socket"
grep -qx 'Service=setjoind.service' "$tmp/setjoind.socket"
grep -qx 'Requires=setjoind.socket' "$tmp/setjoind.service"
grep -qx 'Type=notify' "$tmp/setjoind.service"
grep -qx "ExecStart=$INSTALL_DIR/current/setjoind --subsystems=all" "$tmp/setjoind.service"
grep -qx "EnvironmentFile=$SETJOIND_ENV" "$tmp/setjoind.service"
if grep -Eq '^EnvironmentFile=.*(config.env|db-credentials.env)' "$tmp/setjoind.service"; then exit 1; fi
grep -qx 'THREAT_RATE_LIMIT_PER_MIN=17' "$SETJOIND_ENV"
grep -qx 'GEO_BLOCK_ENABLED=false' "$SETJOIND_ENV"
grep -qx 'THREAT_TARPIT_THRESHOLD=9' "$SETJOIND_ENV"
! grep -q 'DB_OWNER_DSN' "$SETJOIND_ENV"
printf 'IMAP_TLS_ADDR=\n' >> "$CONFIG_ENV"
rm "$tmp/setjoin-imap.socket" "$tmp/setjoin-imaps.socket"
render_setjoind_unit "$ROOT/deploy/setjoind.service.template" "$tmp/setjoind.service"
test -s "$tmp/setjoin-imap.socket"
test ! -f "$tmp/setjoin-imaps.socket"
# Re-running install must preserve the operator's explicit disabled listener.
tls_front_preserve_settings "$CONFIG_ENV" > "$tmp/preserved.env"
grep -qx 'IMAP_TLS_ADDR=' "$tmp/preserved.env"
echo 'IMAP socket installation: PASS'
