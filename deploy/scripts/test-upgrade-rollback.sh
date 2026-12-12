#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/refresh-fixture.sh"
snapshot >"$FX/prior"
refresh
grep -Fx "ExecStart=$I/current/setjoind --subsystems=all" "$U/setjoind.service"
grep -Fx 'GET http://127.0.0.1:18090/.well-known/jwks.json' "$A"
grep -Fx 'preflight' "$A"
[ "$(stat -c %a "$C/setjoind-auth.env")" = 600 ]
if grep -Eq 'OWNER_DSN|fixture/owner' "$C"/{setjoind,setjoind-auth,storage,smtp,tls,federation}.env; then exit 1; fi
# A missing marker, added marker, altered mode or changed enablement
# invalidates the complete receipt before any controller state changes.
receipt="$I/.refresh-previous"
mv "$receipt/setjoind.socket.active" "$FX/hold"
refuse rollback
mv "$FX/hold" "$receipt/setjoind.socket.active"
touch "$receipt/setjoin-smtp.socket.active"
refuse rollback
rm "$receipt/setjoin-smtp.socket.active"
echo enabled-runtime >"$receipt/setjoind.socket.enabled"
refuse rollback
echo enabled >"$receipt/setjoind.socket.enabled"
chmod 0644 "$receipt/config/setjoind-auth.env"
refuse rollback
chmod 0600 "$receipt/config/setjoind-auth.env"
# Retain the receipt when the service manager reports success without applying the change.
IGNORE_AT='enable setjoind.socket' refuse rollback
[ -d "$I/.refresh-pending" ]
IGNORE_AT='start setjoind.service' refuse recover
[ -d "$I/.refresh-pending" ]
operator recover
expect_prior
refresh
rm "$S/setjoind.service.enabled"
operator rollback
expect_prior

: >"$A"
for cmd in migrate-to-setjoind rollback-to-split-units refresh-gateway-env "$I/current/setjoind"; do
  refuse "$cmd"
done
for bad in "$U/setjoin.service" "$U/setjoin-gateway.service" "$I/current/setjoin-server" "$I/setjoin-auth"; do
  ln -s missing "$bad"
  refuse refresh-setjoind-env
  rm "$bad"
done
for bad in "$I/current/mailctl" "$I/current/webmail/index.html" "$I/current/setjoind" "$U/setjoind.service" "$U/setjoind.socket"; do
  mv "$bad" "$FX/hold"
  refuse refresh-setjoind-env
  mv "$FX/hold" "$bad"
done
for bad in 'Type=simple' 'EnvironmentFile=/etc/setjoin/config.env' 'ExecStart=/old/server' 'Requires=another.socket'; do
  cp "$U/setjoind.service" "$FX/hold"
  echo "$bad" >>"$U/setjoind.service"
  refuse refresh-setjoind-env
  mv "$FX/hold" "$U/setjoind.service"
done
for file in events.jsonl snapshot.json; do
  : >"$S/journal/$file"
  refuse refresh-setjoind-env
  [ ! -s "$S/journal/$file" ]
  rm "$S/journal/$file"
done
JOURNAL_STATE=activating refuse refresh-setjoind-env
RECONCILE=true refuse refresh-setjoind-env
for path in "$S/journal/executor.lock" "$S/install.lock"; do
  (
    exec 7>>"$path"
    flock -n 7
    refuse refresh-setjoind-env
  )
done
chmod 0644 "$C/db-credentials.d/db-credentials.env"
refuse refresh-setjoind-env
chmod 0600 "$C/db-credentials.d/db-credentials.env"
[ ! -s "$A" ]
PREFLIGHT_RC=2 refuse refresh-setjoind-env
[ "$(cat "$A")" = preflight ]
expect_prior

# Simulate a full volume after the first new projection has been published.
cat >"$B/cp" <<'SH'
#!/usr/bin/env bash
set -eu
if [[ "${!#}" = "$FX/config/setjoind-auth.env."?????? ]] && [ ! -e "$S/once" ]; then
  : > "$S/once"
  echo "write error: No space left on device" >&2
  exit 1
fi
exec /bin/cp "$@"
SH
chmod +x "$B/cp"
refuse refresh-setjoind-env
grep -Fq 'No space left on device' "$FX/out"
expect_prior
rm "$B/cp"

for point in 'daemon-reload' 'enable setjoind.socket' 'start setjoind.service' jwks; do
  FAIL_AT="$point" refuse refresh-setjoind-env
  [ -f "$S/once" ]
  expect_prior
done
KILL_AT='daemon-reload' refuse refresh-setjoind-env
[ -d "$I/.refresh-pending" ]
refuse refresh-setjoind-env
operator recover
expect_prior
refresh
mv "$I/releases/a" "$I/releases/b"
ln -sfn releases/b "$I/current"
refuse rollback
grep -Fx 'ListenStream=127.0.0.1:18090' "$U/setjoind.socket"
echo 'Unified refresh, preflight, atomic rollback and interrupted recovery: PASS'
