#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$ROOT/deploy/scripts/setjoin-lifecycle.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/systemd" "$tmp/etc" "$tmp/data"
log="$tmp/systemctl.log"

cat > "$tmp/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$SETJOINCTL_TEST_LOG"
case "${1:-}" in
  is-active) printf 'active\n' ;;
esac
EOF
chmod 0755 "$tmp/bin/systemctl"

base=(setjoin-valkey setjoin-sfu setjoin-egress setjoind)
optional=(setjoin-funasr setjoin-asr-bot)
for unit in "${base[@]}" "${optional[@]}"; do
  : > "$tmp/systemd/$unit.service"
done
root="$tmp/install"
mkdir -p "$root/releases/test/webmail"
ln -s releases/test "$root/current"
touch "$root/current/setjoind" "$root/current/mailctl"
chmod 0755 "$root/current/setjoind" "$root/current/mailctl"
echo 'webmail' > "$root/current/webmail/index.html"
mkdir -p "$root/current/webmail/_app"
echo '{"schemaVersion":1,"buildId":"suite","assets":[]}' > "$root/current/webmail/static-representations.v1.json"
echo '{"version":"suite"}' > "$root/current/webmail/_app/version.json"
cat > "$tmp/systemd/setjoind.service" <<EOF
[Unit]
Requires=setjoind.socket
ConditionPathExists=$root/current/setjoind
[Service]
Type=notify
TimeoutStopSec=40
ExecStart=$root/current/setjoind --subsystems=all
EOF
port=8090
for fd in http https imap imaps smtp smtps submission federation; do
  socket="setjoin-$fd.socket"
  if [ "$fd" = http ]; then socket=setjoind.socket; fi
  printf '\n[Service]\nEnvironment=SETJOIND_SOCKET_%s=127.0.0.1:%s\n' "${fd^^}" "$port" >> "$tmp/systemd/setjoind.service"
  cat > "$tmp/systemd/$socket" <<EOF
[Unit]
ConditionPathExists=$root/current/setjoind
[Socket]
Service=setjoind.service
FileDescriptorName=$fd
ListenStream=127.0.0.1:$port
Accept=no
EOF
  if [ "$fd" = http ]; then cp "$tmp/systemd"/setjoind.{service,socket} "$tmp/etc/"; fi
  port=$((port + 1))
done

cp "$ROOT/deploy/generated/unit-catalog.sh" "$tmp/unit-catalog.sh"
cat > "$tmp/package-postinstall.sh" <<'SH'
package_locked() {
  case "$1" in
    status) echo "package: blocked draining"; return 1 ;;
    manual)
      # The dispatcher already owns the host lock on entry.
      if flock -n "$SETJOIN_INSTALL_LOCK" true; then return 1; fi
      echo manual
      ;;
    *) return 2 ;;
  esac
}
SH
run_lifecycle() {
  SETJOINCTL_ALLOW_NON_ROOT=1 \
    SETJOINCTL_TEST_LOG="$log" \
    SYSTEMCTL_BIN="$tmp/bin/systemctl" \
    INSTALL_DIR="$root" \
    SYSTEMD_DIR="$tmp/systemd" \
    SETJOIN_UNIT_CATALOG="$tmp/unit-catalog.sh" \
    SETJOIN_INSTALL_LOCK="$tmp/install.lock" \
    bash "$SCRIPT" "$@"
}

run_lifecycle start
expected_start=$'start setjoin-valkey\nstart setjoin-sfu\nstart setjoin-egress\nstart setjoin-funasr\nstart setjoin-asr-bot\nstart setjoind'
[ "$(cat "$log")" = "$expected_start" ] || {
  echo "unexpected start order" >&2; cat "$log" >&2; exit 1;
}

# Only the old-layout adoption preflight recognizes the unpinned predecessor.
(
  source "$ROOT/deploy/generated/unit-catalog.sh"
  cp -r "$tmp/systemd" "$tmp/legacy"
  if check_legacy_setjoind_registration "$tmp/legacy" "$root/current" 2>/dev/null; then exit 1; fi
  sed '/^Environment=SETJOIND_SOCKET_/d' "$tmp/systemd/setjoind.service" > "$tmp/legacy/setjoind.service"
  check_legacy_setjoind_registration "$tmp/legacy" "$root/current"
  if check_setjoind_registration "$tmp/legacy" "$root/current" 2>/dev/null; then exit 1; fi
)

: > "$log"
run_lifecycle restart
expected_restart=$'restart setjoin-valkey\nrestart setjoin-sfu\nrestart setjoin-egress\nrestart setjoin-funasr\nrestart setjoin-asr-bot\nrestart setjoind'
[ "$(cat "$log")" = "$expected_restart" ] || {
  echo "unexpected restart order" >&2; cat "$log" >&2; exit 1;
}

reject_start() {
  : > "$log"
  for op in start restart; do
    if run_lifecycle "$op" >/dev/null 2>&1; then echo "accepted $op for $1" >&2; exit 1; fi
    test ! -s "$log"
  done
}
mkdir "$root/.refresh-pending"
reject_start 'pending refresh'
if run_lifecycle uninstall --confirm-preserve-data >/dev/null 2>&1; then exit 1; fi
run_lifecycle stop
test -s "$log"
rmdir "$root/.refresh-pending"
for bad in setjoin-auth current/setjoin-server; do
  touch "$root/$bad"
  reject_start "mixed release $bad"
  rm "$root/$bad"
done
echo '{"version":"other"}' > "$root/current/webmail/_app/version.json"
reject_start 'webmail metadata from a different build'
echo '{"version":"suite"}' > "$root/current/webmail/_app/version.json"
site=webmail
for file in setjoind mailctl "$site/index.html" "$site/_app/version.json" "$site/static-representations.v1.json"; do
  mv "$root/current/$file" "$tmp/hold"
  reject_start "missing $file"
  mv "$tmp/hold" "$root/current/$file"
done
mv "$root/current" "$tmp/hold"
reject_start 'missing current release'
mv "$tmp/hold" "$root/current"
mv "$root" "$tmp/wrong-install"
root="$tmp/wrong-install"
reject_start 'unrelated registration'
mv "$root" "$tmp/install"
root="$tmp/install"
for conflict in setjoin-auth.service setjoin-gateway.service setjoin.service setjoin-gateway.socket; do
  : > "$log"
  : > "$tmp/systemd/$conflict"
  if run_lifecycle restart >/dev/null 2>&1; then echo "accepted $conflict" >&2; exit 1; fi
  test ! -s "$log"
  rm "$tmp/systemd/$conflict"
done
for bad in 'ExecStart=/old/server' 'Type=simple' 'EnvironmentFile=/etc/setjoin/config.env' \
  'Environment=' 'UnsetEnvironment=SETJOIND_SOCKET_HTTP' \
  'Environment=SETJOIND_SOCKET_HTTP=127.0.0.1:8090' 'Environment=SETJOIND_SOCKET_AUTH=127.0.0.1:8100'; do
  : > "$log"
  cp "$tmp/systemd/setjoind.service" "$tmp/prior"
  echo "$bad" >> "$tmp/systemd/setjoind.service"
  if run_lifecycle restart >/dev/null 2>&1; then echo "accepted $bad" >&2; exit 1; fi
  test ! -s "$log"
  mv "$tmp/prior" "$tmp/systemd/setjoind.service"
done
for bad in 's/TimeoutStopSec=40/TimeoutStopSec=10/' '/^Environment=SETJOIND_SOCKET_HTTP=/d' \
  '/^Environment=SETJOIND_SOCKET_SMTP=/d' '/^Environment=SETJOIND_SOCKET_/d'; do
  cp "$tmp/systemd/setjoind.service" "$tmp/prior"
  sed "$bad" "$tmp/prior" > "$tmp/systemd/setjoind.service"
  reject_start "invalid service registration $bad"
  mv "$tmp/prior" "$tmp/systemd/setjoind.service"
done
for bad in 's/Accept=no/Accept=yes/' 's/^ListenStream=.*/ListenStream=127.0.0.1:9191/'; do
  cp "$tmp/systemd/setjoin-imaps.socket" "$tmp/prior"
  sed "$bad" "$tmp/prior" > "$tmp/systemd/setjoin-imaps.socket"
  reject_start "invalid socket registration $bad"
  mv "$tmp/prior" "$tmp/systemd/setjoin-imaps.socket"
done
mv "$tmp/systemd/setjoin-imap.socket" "$tmp/prior"
reject_start 'missing configured IMAP socket'
mv "$tmp/prior" "$tmp/systemd/setjoin-imap.socket"
cp "$tmp/systemd/setjoind.socket" "$tmp/prior"
echo FileDescriptorName=auth >> "$tmp/systemd/setjoind.socket"
if run_lifecycle start >/dev/null 2>&1; then echo "accepted duplicate socket FD" >&2; exit 1; fi
test ! -s "$log"
mv "$tmp/prior" "$tmp/systemd/setjoind.socket"
for missing in setjoind.service setjoind.socket; do
  : > "$log"
  mv "$tmp/systemd/$missing" "$tmp/$missing"
  if run_lifecycle restart >/dev/null 2>&1; then echo "accepted missing $missing" >&2; exit 1; fi
  test ! -s "$log"
  mv "$tmp/$missing" "$tmp/systemd/$missing"
done

for args in 'stop --allow-updater-stop' 'upgrade --package' 'upgrade setjoind' 'restart --confirm-preserve-data'; do
  read -ra argv <<< "$args"
  if run_lifecycle "${argv[@]}" >/dev/null 2>&1; then echo "accepted $args" >&2; exit 1; fi
done
(
  exec 7>>"$tmp/install.lock"
  flock -n 7
  for verb in start restart stop upgrade; do
    if run_lifecycle "$verb" >"$tmp/locked" 2>&1; then exit 1; fi
    grep -q 'in progress' "$tmp/locked"
  done
)
touch "$root/.package-pending"
reject_start 'unresolved package'
if run_lifecycle status >"$tmp/status"; then exit 1; fi
grep -Fxq 'package: blocked draining' "$tmp/status"
[ "$(run_lifecycle upgrade)" = manual ]
if run_lifecycle uninstall --confirm-preserve-data >/dev/null 2>&1; then exit 1; fi
rm "$root/.package-pending"

# Even a crash after the pending receipt is retired must leave an orphan
# visible to status and block all normal mutations, including stop.
dropins="$tmp/systemd/setjoind.service.d"
mkdir "$dropins"
for marker in "$root/.package-shutdown" "$root/.package-shutdown-gate" "$dropins/90-setjoin-shutdown.conf"; do
  for kind in regular dangling; do
    if [ "$kind" = regular ]; then touch "$marker"; else ln -s missing "$marker"; fi
    if run_lifecycle status >"$tmp/status"; then echo "accepted orphan $marker" >&2; exit 1; fi
    grep -Fxq 'package: blocked draining' "$tmp/status"
    reject_start "$kind $marker"
    if run_lifecycle stop >/dev/null 2>&1; then exit 1; fi
    if run_lifecycle uninstall --confirm-preserve-data >/dev/null 2>&1; then exit 1; fi
    test ! -s "$log"
    rm "$marker"
  done
done
touch "$dropins/90-operator.conf"
run_lifecycle status >/dev/null
run_lifecycle restart
test -f "$dropins/90-operator.conf"

# A stopped front door must not be reactivated by its still-listening socket.
: > "$log"
run_lifecycle stop >/dev/null
for socket in setjoin-smtp.socket setjoin-smtps.socket setjoin-submission.socket setjoin-https.socket setjoin-imap.socket setjoin-imaps.socket; do
  grep -qx "stop $socket" "$log" || { echo "stop retained $socket" >&2; exit 1; }
  [ "$(grep -n "^stop $socket$" "$log" | cut -d: -f1)" -lt "$(grep -n '^stop setjoind$' "$log" | cut -d: -f1)" ] || exit 1
done
grep -qx 'stop setjoin-federation.socket' "$log" || { echo 'stop retained federation socket' >&2; exit 1; }
grep -qx 'stop setjoind.socket' "$log" || {
  echo "stop retained the activating front-door socket" >&2; exit 1;
}
[ "$(grep -n '^stop setjoind.socket$' "$log" | cut -d: -f1)" -lt \
  "$(grep -n '^stop setjoind$' "$log" | cut -d: -f1)" ] || {
  echo "front-door socket stopped after its service" >&2; exit 1;
}

if run_lifecycle uninstall >/dev/null 2>&1; then
  echo "uninstall without preserve-data confirmation succeeded" >&2
  exit 1
fi
preserved="$tmp/data/mail-object"
: > "$preserved"
: > "$tmp/systemd/setjoin-valkey.socket"
run_lifecycle uninstall --confirm-preserve-data >/dev/null
test -f "$tmp/systemd/setjoin-valkey.socket"
[ -f "$preserved" ] || { echo "uninstall removed preserved data" >&2; exit 1; }
[ ! -e "$tmp/systemd/setjoin-federation.socket" ] || { echo "uninstall retained federation socket" >&2; exit 1; }
[ ! -e "$tmp/systemd/setjoind.socket" ] || { echo "uninstall retained the front-door socket" >&2; exit 1; }
for socket in setjoin-smtp.socket setjoin-smtps.socket setjoin-submission.socket setjoin-https.socket setjoin-imap.socket setjoin-imaps.socket; do
  [ ! -e "$tmp/systemd/$socket" ] || { echo "uninstall retained $socket" >&2; exit 1; }
done
for unit in "${base[@]}" "${optional[@]}"; do
  [ ! -e "$tmp/systemd/$unit.service" ] || {
    echo "uninstall retained unit $unit" >&2; exit 1;
  }
done

if run_lifecycle start >/dev/null 2>&1; then
  echo "start accepted a missing required unit" >&2
  exit 1
fi

# Without Meet, only the server is required.
cp "$tmp/etc"/setjoind.{service,socket} "$tmp/systemd/"
: > "$log"
run_lifecycle start
[ "$(cat "$log")" = $'start setjoind' ] || exit 1
echo "setjoin lifecycle: PASS"
