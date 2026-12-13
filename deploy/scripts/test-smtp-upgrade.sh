#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/refresh-fixture.sh"
cat >> "$C/config.env" <<'EOF'
SMTP_INBOUND_ADDR=:9025
JWT_LINK_PROTECT_TOKEN_VERSION=2
JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET=previous-fixture
SMTP_SUBMISSION_ADDR=:9587
DB_BACKUP_DSN=must-not-reach
JWT_PRIVATE_KEY=must-not-reach
EOF
# A bad signing key must fail staging before any projection is published.
cp -p "$C/config.env" "$FX/original-source"
reject_key() {
  cp -p "$FX/original-source" "$C/config.env"
  printf 'APPROVAL_LINK_SECRET=%s\nJWT_SECRET=%s\n' "$1" "$2" >>"$C/config.env"
  snapshot > "$FX/prior"
  refuse refresh-setjoind-env
  grep -Fq 'invalid approval link signing key' "$FX/out"
  expect_prior
}
reject_key "$(printf '%064d' 0)" independent-jwt
reject_key "$(printf 'ab%.0s' {1..32})" "$(printf 'AB%.0s' {1..32})"
reject_key "$(printf '41%.0s' {1..32})" "$(printf 'A%.0s' {1..32})"
cp -p "$FX/original-source" "$C/config.env"
snapshot > "$FX/prior"
FAIL_AT=jwks refuse refresh-setjoind-env
expect_prior
refresh
approval_key=$(grep -Ex 'APPROVAL_LINK_SECRET=[0-9a-f]{64}' "$C/setjoind-auth.env")
[ "$(stat -c %a "$C/setjoind-auth.env")" = 600 ]
if grep -Fq APPROVAL_LINK_SECRET "$C"/{config,setjoind,smtp,storage,federation,tls}.env; then exit 1; fi
for kind in smtp submission; do
  grep -Fxq "FileDescriptorName=$kind" "$U/setjoin-$kind.socket"
  grep -Fxq "Wants=setjoin-$kind.socket" "$U/setjoind.service"
  grep -Fxq "enable setjoin-$kind.socket" "$A"
done
[ ! -e "$U/setjoin-smtps.socket" ]
if grep -Eq '^Requires=.*(smtp|submission)|^EnvironmentFile=.*(config.env|db-credentials.env)$' "$U/setjoind.service"; then exit 1; fi
grep -Fxq "EnvironmentFile=-$C/smtp.env" "$U/setjoind.service"
grep -Fxq 'DB_WORKER_DSN="fixture/worker?x=1"' "$C/smtp.env"
grep -Fxq "DB_DSN='fixture/app?x=1'" "$C/smtp.env"
if grep -Eq 'OWNER|DB_BACKUP_DSN|JWT_PRIVATE_KEY|JWT_SECRET|must-not-reach|fixture-jwt' "$C/smtp.env"; then exit 1; fi
grep -Eqx 'SMTP_LINK_PROTECT_KEY=[0-9a-f]{64}' "$C/smtp.env"
[ "$(stat -c %a "$C/smtp.env")" = 640 ]
printf 'SMTP_INBOUND_ADDR=\nSMTP_SUBMISSION_ADDR=\n' >> "$C/config.env"
grep -Fxq 'JWT_LINK_PROTECT_TOKEN_VERSION=2' "$C/setjoind-auth.env"
grep -Fxq 'JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET=previous-fixture' "$C/setjoind-auth.env"
grep -Fxq 'SMTP_LINK_PROTECT_VERSION=2' "$C/smtp.env"
if grep -Fq 'previous-fixture' "$C/smtp.env"; then exit 1; fi
# An active server brings up every Wanted socket at startup. Refuse a
# partial set before publication, since rollback cannot recreate it.
rm -f "$S/setjoin-submission.socket.active"
snapshot > "$FX/prior"
: > "$A"
refuse refresh-setjoind-env
grep -Fq 'inactive setjoin-submission.socket' "$FX/out"
expect_prior
if grep -E '^(stop|disable|start|enable) ' "$A"; then exit 1; fi
touch "$S/setjoin-submission.socket.active"
snapshot > "$FX/prior"
: > "$A"
refresh
grep -Fxq "$approval_key" "$C/setjoind-auth.env"
first_http=$(grep -nFx 'stop setjoind.socket' "$A" | head -1 | cut -d: -f1)
for kind in smtp submission; do
  test "$(grep -nFx "stop setjoin-$kind.socket" "$A" | head -1 | cut -d: -f1)" -lt "$first_http"
done
[ ! -s "$C/smtp.env" ]
for kind in smtp submission; do
  [ ! -e "$S/setjoin-$kind.socket.active" ] && [ ! -e "$S/setjoin-$kind.socket.enabled" ]
  [ ! -e "$U/setjoin-$kind.socket" ]
done
operator rollback
expect_prior
echo 'Unified SMTP refresh, disabled listeners and failed readiness rollback: PASS'
