#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/refresh-fixture.sh"
cat >> "$C/config.env" <<'EOF'
TLS_CERT=/fixture/leaf.crt
TLS_KEY=/fixture/leaf.key
GATEWAY_HTTPS_LISTEN=:18443
IMAP_ADDR=:1143
IMAP_TLS_ADDR=:1993
WORM_MODE=compliance
WORM_RETENTION_DAYS=3650
WORM_LEGAL_HOLD_ENABLED=true
EOF
echo 'ACME_EMAIL=retired@example.test' >> "$C/config.env"
refuse refresh-setjoind-env
grep -q 'Built-in ACME' "$FX/out"
sed -i '/ACME_EMAIL=/d' "$C/config.env"
echo WORM_RETENTION_DAYS= >> "$C/config.env"
refuse refresh-setjoind-env
sed -i '/^WORM_RETENTION_DAYS=$/d' "$C/config.env"
# A sibling directory is outside the narrow temporary autocert allowance.
printf 'TLS_AUTOCERT_CACHE_DIR=%s/unrelated\n' "$FX" >> "$C/config.env"
snapshot > "$FX/prior"
refuse refresh-setjoind-env
grep -Fq 'ACME cache resolved target must be a dedicated setjoin/mailserver directory' "$FX/out"
expect_prior
[ ! -e "$FX/unrelated" ]
sed -i '$d' "$C/config.env"
[ ! -s "$A" ]
snapshot > "$FX/prior"
FAIL_AT=jwks FILL_CACHE="$FX/autocert" refuse refresh-setjoind-env
grep -q 'Incomplete rollback' "$FX/out"
[ -f "$FX/autocert/not-empty" ]
rm "$FX/autocert/not-empty"
operator recover
expect_prior
[ ! -e "$FX/autocert" ]
mkdir -m 0751 "$FX/autocert"
cache_identity=$(stat -c '%u:%g %d:%i' "$FX/autocert")
for error in 'enable setjoin-https.socket' 'daemon-reload' jwks tls-transfer; do
  : > "$A"
  FAIL_AT="$error" refuse refresh-setjoind-env
  [ -f "$S/once" ]
  [ "$(grep -Fxc 'daemon-reload' "$A")" = 2 ]
  expect_prior
  [ "$(stat -c '%a %u:%g %d:%i' "$FX/autocert")" = "751 $cache_identity" ]
done
: > "$A"
refresh
grep -Fxq 'daemon-reload' "$A"
for fd in https imap imaps; do
  grep -Fxq "FileDescriptorName=$fd" "$U/setjoin-$fd.socket"
  grep -Fxq "enable setjoin-$fd.socket" "$A"
done
grep -Fxq 'RUST_WORKERS_ON="notify-intent-drain,cert-monitor,http-tls,http-h2c"' "$C/setjoind.env"
grep -Fxq 'LISTEN_ADDR=127.0.0.1:0' "$C/setjoind.env"
grep -Fxq "ReadWritePaths=-$FX/autocert" "$U/setjoind.service"
grep -Fxq "TLS_AUTOCERT_CACHE_DIR=$FX/autocert" "$C/setjoind.env"
grep -Fxq 'WORM_MODE=compliance' "$C/setjoind.env"
grep -Fxq 'WORM_RETENTION_DAYS=3650' "$C/setjoind.env"
grep -Fxq 'WORM_LEGAL_HOLD_ENABLED=true' "$C/setjoind.env"
grep -Fxq "EnvironmentFile=-$C/storage.env" "$U/setjoind.service"
grep -Fxq 'S3_BUCKET=mailblobs' "$C/storage.env"
if grep -Eq 'OWNER_DSN|JWT_SECRET|DB_DSN' "$C/storage.env"; then exit 1; fi
grep -Fxq 'TLS_CERT=/fixture/leaf.crt' "$C/tls.env"
[ "$(stat -c '%a %u:%g %d:%i' "$FX/autocert")" = "700 $cache_identity" ]
grep -Fxq 'GET https://127.0.0.1:18443/_gateway/healthz' "$A"
echo 'TLS_EDGE_PROXY=true' >> "$C/config.env"
printf 'TLS_AUTOCERT_CACHE_DIR=%s/nested/autocert\n' "$FX" >> "$C/config.env"
: > "$A"
refresh
[ "$(stat -c %a "$FX/nested")" = 755 ]
[ "$(stat -c %a "$FX/nested/autocert")" = 700 ]
if grep -Eq 'https://|enable setjoin-https|start setjoin-https' "$A"; then exit 1; fi
grep -Fxq 'stop setjoin-https.socket' "$A"
[ ! -f "$U/setjoin-https.socket" ]
if grep -Eq 'cert-monitor|http-tls' "$C/setjoind.env"; then exit 1; fi
[ -f "$U/setjoin-imaps.socket" ]
# Quoted empty addresses disable sockets just like bare empty assignments.
cat >> "$C/config.env" <<'EOF'
TLS_EDGE_PROXY=false
GATEWAY_HTTPS_LISTEN=":18443"
IMAP_ADDR=':1143'
IMAP_TLS_ADDR=""
SMTP_INBOUND_ADDR=":9025"
SMTP_SUBMISSION_ADDR=''
EOF
: > "$A"
refresh
grep -Fxq 'ListenStream=18443' "$U/setjoin-https.socket"
grep -Fxq 'GET https://127.0.0.1:18443/_gateway/healthz' "$A"
grep -Fxq 'ListenStream=1143' "$U/setjoin-imap.socket"
grep -Fxq 'ListenStream=9025' "$U/setjoin-smtp.socket"
[ ! -e "$U/setjoin-imaps.socket" ]
[ ! -e "$U/setjoin-submission.socket" ]
echo 'Unified TLS refresh, cache ownership, recovery and edge exclusion: PASS'
