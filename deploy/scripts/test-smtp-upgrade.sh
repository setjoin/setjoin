#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/refresh-fixture.sh"
cat >> "$C/config.env" <<'EOF'
SMTP_INBOUND_ADDR=:9025
SMTP_SUBMISSION_ADDR=:9587
UPDATER_DSN=must-not-reach
JWT_PRIVATE_KEY=must-not-reach
EOF
snapshot > "$FX/prior"
FAIL_AT=jwks refuse refresh-setjoind-env
expect_prior
refresh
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
if grep -Eq 'OWNER|UPDATER|JWT_PRIVATE_KEY|JWT_SECRET|must-not-reach|fixture-jwt' "$C/smtp.env"; then exit 1; fi
grep -Eqx 'SMTP_LINK_PROTECT_KEY=[0-9a-f]{64}' "$C/smtp.env"
[ "$(stat -c %a "$C/smtp.env")" = 640 ]
printf 'SMTP_INBOUND_ADDR=\nSMTP_SUBMISSION_ADDR=\n' >> "$C/config.env"
touch "$S/setjoin-smtp.socket.active"
refresh
[ ! -s "$C/smtp.env" ]
for kind in smtp submission; do
  [ ! -e "$S/setjoin-$kind.socket.active" ] && [ ! -e "$S/setjoin-$kind.socket.enabled" ]
  [ ! -e "$U/setjoin-$kind.socket" ]
done
echo 'Unified SMTP refresh, disabled listeners and failed readiness rollback: PASS'
