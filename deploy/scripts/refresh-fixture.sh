#!/usr/bin/env bash
# Private systemctl, preflight and HTTP peers for operator tests.
# Every invocation starts from a complete prior unified installation.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FX=$(mktemp -d)
trap 'rm -rf -- "$FX"' EXIT
FX=$(cd "$FX" && pwd -P)
if ((EUID == 0)); then
  # Native HTTPS (#413) forbids root from managing a temporary TLS cache.
  # Exercise that refusal before dropping privileges for the refresh tests.
  (
    source "$ROOT/deploy/scripts/lib-livekit.sh"
    if validate_tls_cache_target "$FX/autocert" 2>"$FX/refusal"; then
      echo 'root accepted a temporary TLS cache' >&2
      exit 1
    fi
    grep -Fq 'ACME cache resolved target must be a dedicated setjoin/mailserver directory' "$FX/refusal"
  )

  # The checkout itself may be private to root. Stage unchanged inputs so
  # both the shell and Python filesystem checks see the same unprivileged user.
  stage="$FX/deploy"
  install -d -m 0755 "$stage" "$stage/scripts" "$stage/generated"
  install -m 0644 "$ROOT"/deploy/{setjoind.service,*.socket}.template "$stage/"
  install -m 0644 "$ROOT/deploy/generated/unit-catalog.sh" "$stage/generated/"
  install -m 0644 "$0" "$ROOT"/deploy/scripts/{refresh-fixture.sh,lib-livekit.sh,yaml-config.py} "$stage/scripts/"
  install -m 0644 "${UPGRADE_SCRIPT:-$ROOT/deploy/scripts/upgrade.sh}" "$stage/scripts/upgrade.sh"
  install -d -o nobody -m 0700 "$FX/tmp"
  # Descriptor-relative traversal opens each ancestor read-only.
  fixture_gid=$(id -g nobody)
  chgrp "$fixture_gid" "$FX"
  chmod 0750 "$FX"
  cd "$FX"
  unset UPGRADE_SCRIPT
  HOME="$FX/tmp" TMPDIR="$FX/tmp" setpriv --reuid=nobody --regid="$fixture_gid" \
    --clear-groups --no-new-privs bash "$stage/scripts/${0##*/}" "$@"
  exit 0
fi
U="$FX/units"
C="$FX/config"
I="$FX/install"
B="$FX/bin"
S="$FX/state"
A="$FX/actions"
export FX A S
mkdir -p "$U" "$C/db-credentials.d" "$I/releases/a/webmail" "$B" "$S"
ln -s releases/a "$I/current"
printf '<html>previous</html>\n' >"$I/current/webmail/index.html"
mkdir -p "$I/current/webmail/_app"
echo '{"schemaVersion":1,"buildId":"suite","assets":[]}' >"$I/current/webmail/static-representations.v1.json"
echo '{"version":"suite"}' >"$I/current/webmail/_app/version.json"
printf '#!/bin/bash\nexit 33\n' >"$I/current/setjoind"
cat >"$I/current/mailctl" <<'SH'
#!/usr/bin/env bash
set -eu
[ "$*" = 'schema preflight' ]
[ "$DB_OWNER_DSN" = "fixture/owner?x=1" ]
[ "$DB_DIRECT_OWNER_DSN" = "$DB_OWNER_DSN" ]
[ "$DB_DSN" = 'fixture/app?x=1' ]
[ "$DB_WORKER_DSN" = 'fixture/worker?x=1' ]
echo preflight >> "$A"
exit "${PREFLIGHT_RC:-0}"
SH
cat >"$B/chown" <<'SH'
#!/usr/bin/env bash
case "$1" in root:root|root:setjoin) exit 0;; *) exit 97;; esac
SH
cat >"$B/systemctl" <<'SH'
#!/usr/bin/env bash
set -eu
name="${!#}"
case "$1" in
  is-active) [ -e "$S/$name.active" ] || exit 3; exit 0;;
  is-enabled) if [ -f "$S/$name.enabled" ]; then cat "$S/$name.enabled"; else echo disabled; exit 1; fi; exit 0;;
esac
echo "$*" >> "$A"
if [ "${IGNORE_AT:-}" = "$*" ]; then exit 0; fi
if [ "${KILL_AT:-}" = "$*" ]; then
  kill -KILL "$PPID"
  exit 66
fi
if [ "${FAIL_AT:-}" = "$*" ] && [ ! -f "$S/once" ]; then
  touch "$S/once"
  exit 17
fi
case "$1" in
  stop) rm -f "$S/$name.active";;
  start|restart)
    touch "$S/$name.active"
    if [ "$name" = setjoind.service ]; then
      while IFS= read -r socket; do
        touch "$S/$socket.active"
      done < <(sed -n 's/^\(Wants\|Requires\)=\(setjoin[^ ]*\.socket\)$/\2/p' "$FX/units/setjoind.service")
    fi;;
  enable) if [[ "$*" = *--runtime* ]]; then echo enabled-runtime; else echo enabled; fi > "$S/$name.enabled";;
  disable) rm -f "$S/$name.enabled";;
  daemon-reload) ;;
  *) exit 61;;
esac
SH
cat >"$B/curl" <<'SH'
#!/usr/bin/env bash
set -eu
url="${!#}"
echo "GET $url" >> "$A"
case "$url" in
  */_gateway/healthz) echo ok;;
  */ready) echo 200;;
  */.well-known/jwks.json)
    if [[ "${FAIL_AT:-}" = jwks ]] && [ ! -f "$S/once" ]; then
      touch "$S/once"
      [ -z "${FILL_CACHE:-}" ] || touch "$FILL_CACHE/not-empty"
      echo '<html>not ready</html>'
    else
      echo '{"keys":[{"kty":"EC"}]}'
    fi;;
  *) exit 94;;
esac
# curl can emit an expected body or status before detecting a short transfer.
case "${FAIL_AT:-}:$url" in
  http-transfer:http://*/_gateway/healthz|ready-transfer:*/ready|tls-transfer:https://*/_gateway/healthz)
    touch "$S/once"
    exit 18;;
esac
SH
chmod +x "$B"/* "$I/current/mailctl" "$I/current/setjoind"
cat >"$C/config.env" <<EOF
DB_DSN='fixture/app?x=1'
DB_DIRECT_DSN=fixture/direct
JWT_SECRET=fixture-jwt
GATEWAY_LISTEN=127.0.0.1:18090
TLS_AUTOCERT_CACHE_DIR=$FX/autocert
IMAP_ADDR=
IMAP_TLS_ADDR=
SMTP_INBOUND_ADDR=
SMTP_INBOUND_TLS_ADDR=
SMTP_SUBMISSION_ADDR=
S3_BUCKET=mailblobs
RUST_WORKERS_ON=notify-intent-drain
EOF
cat >"$C/db-credentials.d/db-credentials.env" <<'EOF'
DB_WORKER_DSN="fixture/worker?x=1"
DB_OWNER_DSN="fixture/owner?x=1"
EOF
chmod 0755 "$C"
chmod 0750 "$C/db-credentials.d"
chmod 0600 "$C/config.env" "$C/db-credentials.d/db-credentials.env"
printf 'GATEWAY_LISTEN=127.0.0.1:18089\nWORM_MODE=\n' >"$C/setjoind.env"
for name in setjoind-auth federation storage tls smtp; do
  echo "# prior $name" >"$C/$name.env"
done
chmod 0600 "$C/setjoind-auth.env"
chmod 0640 "$C"/{smtp,storage,tls,federation}.env
cat >"$U/setjoind.service" <<EOF
[Unit]
Requires=setjoind.socket
ConditionPathExists=$I/current/setjoind
[Service]
Type=notify
TimeoutStopSec=40
Environment=SETJOIND_SOCKET_HTTP=127.0.0.1:18089
ExecStart=$I/current/setjoind --subsystems=all
EOF
cat >"$U/setjoind.socket" <<EOF
[Unit]
ConditionPathExists=$I/current/setjoind
[Socket]
ListenStream=127.0.0.1:18089
Accept=no
Service=setjoind.service
FileDescriptorName=http
EOF
for name in setjoind.service setjoind.socket; do
  touch "$S/$name.active"
  echo enabled >"$S/$name.enabled"
done
: >"$A"
operator() {
  env PATH="$B:$PATH" TMPDIR="${FX%/*}" INSTALL_DIR="$I" SETJOIN_CONFIG_DIR="$C" SYSTEMD_DIR="$U" \
    SETJOIN_INSTALL_LOCK="$S/install.lock" \
    bash "${UPGRADE_SCRIPT:-$ROOT/deploy/scripts/upgrade.sh}" "$@"
}
refuse() {
  rm -f "$S/once"
  if operator "$@" >"$FX/out" 2>&1; then
    echo "unexpected success: $*" >&2
    exit 1
  fi
  if grep -Eq 'fixture/(worker|owner|app)|fixture-jwt' "$FX/out"; then
    echo 'credential leaked' >&2
    exit 1
  fi
}
refresh() { operator refresh-setjoind-env; }
snapshot() {
  (cd "$FX" && find units config -type f -printf '%p %m %u %g\n' | sort &&
    find units config -type f -print0 | sort -z | xargs -0 sha256sum &&
    find state -maxdepth 1 -type f \( -name '*.active' -o -name '*.enabled' \) -print0 | sort -z | xargs -0 sha256sum)
}
expect_prior() {
  snapshot >"$FX/after"
  diff -u "$FX/prior" "$FX/after"
  [ ! -e "$I/.refresh-pending" ]
}
