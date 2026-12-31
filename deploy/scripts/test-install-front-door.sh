#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Test the public installer rendering path and, with a built setjoind, native HTTP.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL="$ROOT/deploy/scripts/install.sh"
SETJOIND_BIN="${1:-${SETJOIND_BIN:-}}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/gofree-t13-front-door.XXXXXX")"
helper_pid=
cancelled=0
stop_helper() {
  if [[ -n $helper_pid ]] && jobs -pr | grep -Fxq -- "$helper_pid"; then
    kill -TERM -- "$helper_pid" 2>/dev/null || true
  fi
}
cancel() {
  cancelled=$1
  stop_helper
}
cleanup() {
  local status=$? stopped=0
  trap '' INT TERM
  if [[ -n $helper_pid ]]; then
    stop_helper
    wait "$helper_pid" || stopped=$?
    if ((status == 0)); then status=$stopped; fi
  fi
  if ! rm -rf -- "$tmp" && ((status == 0)); then status=1; fi
  if ((cancelled)); then status=$cancelled; fi
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "install front door: $*" >&2
  if [ -n "${name:-}" ]; then journalctl -u "$name.service" -u "$name.socket" -n 20 --no-pager >&2 || true; fi
  exit 1
}
require_text() { # require_text <desc> <pattern> <file>
  grep -Fq -- "$2" "$3" || fail "missing ($1): $2 in $3"
}

source "$ROOT/deploy/generated/unit-catalog.sh"
source "$ROOT/deploy/scripts/lib-livekit.sh"
for unit in setjoin-valkey setjoin-sfu setjoin-egress setjoin-funasr setjoin-asr-bot setjoind; do
  [ "${SETJOIN_UNIT_DESTINATION[$unit]:-}" = "/etc/systemd/system/$unit.service" ] ||
    fail "unit $unit lost its name or destination"
done
[ "${#SETJOIN_ALL_UNITS[@]}" = 6 ] || fail "unexpected service count"
[ "${SETJOIN_DEFAULT_ENABLE[*]}" = "setjoind" ] || fail "default install must be sidecar free"
[ "${SETJOIN_REQUIRED_START_ORDER[*]}" = "setjoind" ] || fail "incorrect dependency order"
[ "${SETJOIN_STOP_ORDER[0]}" = "setjoind" ] || fail "stop the core before dependencies"

# Exercise the installer's own generation and config line, starting without a file.
(
  CONFIG_ENV="$tmp/link.env"
  SETJOIND_AUTH_ENV="$tmp/prior-private.env"
  FORCE=false
  NONINTERACTIVE=1
  info() { :; }
  die() { fail "$@"; }
  # shellcheck source=install.sh
  source <(sed -n '/^get_env_from() {/,/^get_env() /p; /^gen_or_keep() {/,/^}$/p' "$INSTALL")
  render_keys() {
    # shellcheck source=install.sh
    source <(sed -n '/^gen_or_keep JWT_SECRET /,/^validate_approval_link_secret /p' "$INSTALL")
    [[ "$APPROVAL_LINK_SECRET" =~ ^[0-9a-f]{64}$ && "$APPROVAL_LINK_SECRET" != "$JWT_SECRET" ]] || fail "approval key generation"
    printf 'JWT_SECRET=%s\nAPPROVAL_LINK_SECRET=%s\n' "$JWT_SECRET" "$APPROVAL_LINK_SECRET" >"$CONFIG_ENV"
  }
  require_text 'approval key template' 'APPROVAL_LINK_SECRET=$APPROVAL_LINK_SECRET' "$INSTALL"
  render_keys
  first="$APPROVAL_LINK_SECRET"
  unset APPROVAL_LINK_SECRET
  render_keys
  [ "$APPROVAL_LINK_SECRET" = "$first" ] || fail "rerun rotated approval key"
  printf 'JWT_SECRET="%s"\nAPPROVAL_LINK_SECRET="%s"\n' "$JWT_SECRET" "$first" >"$CONFIG_ENV"
  render_keys
  [ "$APPROVAL_LINK_SECRET" = "$first" ] || fail "rerun rotated quoted approval key"
  printf 'JWT_SECRET=%s\n' "$JWT_SECRET" >"$CONFIG_ENV"
  unset APPROVAL_LINK_SECRET
  render_keys
  [ "$APPROVAL_LINK_SECRET" != "$first" ] || fail "upgrade did not generate a missing key"
  printf 'APPROVAL_LINK_SECRET=%s\n' "$first" >"$SETJOIND_AUTH_ENV"
  printf 'JWT_SECRET=%s\n' "$JWT_SECRET" >"$CONFIG_ENV"
  render_keys
  [ "$APPROVAL_LINK_SECRET" = "$first" ] || fail "reinstall rotated refresh key"
)

cat >"$tmp/config.env" <<'ENV'
DB_DSN=postgres://app@example/db
DB_DIRECT_DSN=postgres://listener@example/db
DB_ENCRYPTION_KEY=enc-key
AUDIT_HMAC_KEY=audit-key
JWT_SECRET="auth secret"
JWT_MAIL_ATTACHMENT_SECRET=mail-key
JWT_MAIL_ATTACHMENT_PREVIOUS_SECRET=rotation-key
METRICS_TOKEN=metrics-key
DNSSEC_ENABLED=false
AD_SYNC_ENABLED=false
KERBEROS_ENABLED=false
SM2_PRIVATE_KEY_FILE=/etc/setjoin/keys/sm2.pem
BACKUP_ACCESS_KEY=backup-access
BACKUP_BUCKET=backup-bucket
BACKUP_SECRET_KEY=backup-key
BACKUP_SIGNING_KEY=must-not-leak
BACKUP_ALLOW_UNSIGNED_LEGACY=true
SETJOIN_SETUP_TOKEN=setup-key
WEBAUTHN_RP_ID=mail.test
LIVEKIT_API_SECRET=must-not-leak
DB_DIRECT_OWNER_DSN=must-not-leak
DB_BACKUP_DSN=must-not-leak
ENV
# Backup DOX requires independent, unpadded pins. Exercise both widths in
# the installer's private candidate before it replaces the operator file.
ed_pin='11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo'
ml_pin=$(python3 -c 'import base64; print(base64.b64encode(b"\xfb\xff" * 976).decode().rstrip("="))')
printf 'BACKUP_TRUSTED_PUBLIC_KEY="%s"\nBACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY=%s\n' "$ml_pin" "$ed_pin" >>"$tmp/config.env"
(
  target="$tmp/config.env"
  CONFIG_ENV="$tmp/reinstall.env"
  _TLS_PRESERVED=''
  die() { fail "$@"; }
  sed -n '/^chmod 600 "\$CONFIG_ENV"$/,/^configure_tls_front /{ /^configure_tls_front /!p; }' "$INSTALL" >"$tmp/reinstall-step"
  for pass in first second; do
    : >"$CONFIG_ENV"
    # shellcheck source=install.sh
    source "$tmp/reinstall-step"
    [ "$(config_env_value "$CONFIG_ENV" BACKUP_TRUSTED_PUBLIC_KEY)" = "$ml_pin" ] || fail "$pass reinstall changed restore pin"
    [ "$(config_env_value "$CONFIG_ENV" BACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY)" = "$ed_pin" ] || fail "$pass reinstall changed previous pin"
    if grep -Eq '^BACKUP_(SIGNING_KEY|ALLOW_UNSIGNED_LEGACY)=' "$CONFIG_ENV"; then fail "unsafe backup setting preserved"; fi
    target="$tmp/prior.env"
    cp "$CONFIG_ENV" "$target"
  done
)
printf '%s\n' DB_OWNER_DSN=must-not-leak DB_WORKER_DSN=postgres://worker@example/db >"$tmp/credentials"
grep '^APPROVAL_LINK_SECRET=' "$tmp/link.env" >>"$tmp/config.env"
render_setjoind_auth_env "$tmp/private" "$tmp/config.env" "$tmp/credentials"
[ "$(config_env_value "$tmp/private" BACKUP_TRUSTED_PUBLIC_KEY)" = "$ml_pin" ] || fail "restore pin projection"
[ "$(config_env_value "$tmp/private" BACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY)" = "$ed_pin" ] || fail "previous pin projection"
if grep -q '^BACKUP_ALLOW_UNSIGNED_LEGACY=' "$tmp/private"; then fail "legacy unsigned override projected"; fi
grep -Fxf <(grep '^APPROVAL_LINK_SECRET=' "$tmp/link.env") "$tmp/private" >/dev/null || fail "approval key projection"
for key in DB_ENCRYPTION_KEY AUDIT_HMAC_KEY JWT_SECRET JWT_MAIL_ATTACHMENT_SECRET JWT_MAIL_ATTACHMENT_PREVIOUS_SECRET METRICS_TOKEN SM2_PRIVATE_KEY_FILE BACKUP_ACCESS_KEY BACKUP_BUCKET BACKUP_SECRET_KEY SETJOIN_SETUP_TOKEN WEBAUTHN_RP_ID DB_WORKER_DSN; do
  grep -q "^$key=" "$tmp/private" || fail "missing private setting $key"
done
if grep -q 'must-not-leak' "$tmp/private"; then fail "unexpected privileged or unrelated credential"; fi
[ "$(stat -c %a "$tmp/private" 2>/dev/null || stat -f %Lp "$tmp/private")" = 600 ] || fail "private projection mode"
ln -s "$tmp/credentials" "$tmp/linked"
if render_setjoind_auth_env "$tmp/rejected" "$tmp/config.env" "$tmp/linked" 2>/dev/null; then fail "accepted linked credentials"; fi
[ ! -e "$tmp/rejected" ] || fail "credential rejection mutated destination"

FX="$tmp/fx"
mkdir -p "$FX/units"
sed "s#/etc/systemd/system#$FX/units#g" "$ROOT/deploy/generated/unit-catalog.sh" >"$tmp/catalog.sh"
{
  echo 'set -euo pipefail'
  echo 'die() { printf "ERROR: %s\n" "$1" >&2; exit 1; }'
  echo 'info() { printf "    %s\n" "$1"; }'
  echo "ROOT='$ROOT'"
  echo 'source "$ROOT/deploy/scripts/lib-livekit.sh"'
  echo "source '$tmp/catalog.sh'"
  sed -n '/^render_runtime_units() {/,/^}$/p' "$INSTALL"
} >"$tmp/harness.sh"
grep -q '^render_runtime_units() {' "$tmp/harness.sh" || fail "could not extract render_runtime_units from install.sh"

cat >>"$tmp/harness.sh" <<HARNESS
INSTALL_DIR='$FX/opt'
RUNTIME_DIR='$FX/opt/current'
DATA_DIR='$FX/var'
CONFIG_ENV='$FX/etc/config.env'
SETJOIND_AUTH_ENV='$FX/etc/setjoind-auth.env'
SETJOIND_ENV='$FX/etc/setjoind.env'
DB_CREDENTIALS_FILE='$FX/etc/db-credentials.d/db-credentials.env'
CONTAINER_BIN=/bin/echo
mkdir -p '$FX/etc'
cp '$tmp/config.env' '$FX/etc/config.env'
render_runtime_units
render_setjoind_env '$FX/etc/setjoind.env'
HARNESS
bash "$tmp/harness.sh" || fail "render_runtime_units/render_setjoind_env failed"

for unit in "${SETJOIN_REQUIRED_START_ORDER[@]}"; do
  [ -s "$FX/units/$unit.service" ] || fail "required unit $unit was not rendered"
done
for optional in "${SETJOIN_OPTIONAL_START_ORDER[@]}"; do
  [ ! -e "$FX/units/$optional.service" ] || fail "sidecar installed by default: $optional"
done
svc="$FX/units/setjoind.service"
sock="$FX/units/setjoind.socket"
[ -s "$sock" ] || fail "the front-door socket was not rendered beside its service"
require_text 'runs the active release' "ExecStart=$FX/opt/current/setjoind" "$svc"
require_text 'reads its own env overrides' "EnvironmentFile=$FX/etc/setjoind.env" "$svc"
! grep -Eq '^EnvironmentFile=.*(config.env|db-credentials.env)$' "$svc" || fail "gateway received the broad secret files"
require_text 'dedicated federation credentials' "EnvironmentFile=-$FX/etc/federation.env" "$svc"
require_text 'socket activated' 'Requires=setjoind.socket' "$svc"
require_text 'enable pulls the socket' 'Also=setjoind.socket' "$svc"
require_text 'unprivileged account' 'User=setjoin' "$svc"
require_text 'empty bounding set' 'CapabilityBoundingSet=' "$svc"
grep -Eq '^CapabilityBoundingSet=$' "$svc" || fail "gateway bounding set is not empty"
grep -Eq '^AmbientCapabilities=$' "$svc" || fail "gateway ambient set is not empty"
! grep -q 'CAP_' "$svc" || fail "gateway unit names a capability"
require_text 'notify service' 'Type=notify' "$svc"
require_text 'private bootstrap file' "Environment=CONFIG_PATH=$FX/etc/setjoind-auth.env" "$svc"
require_text 'UI from immutable release' "Environment=WEBSITE_DIR=$FX/opt/current/webmail" "$svc"
require_text 'service identity' 'Service=setjoind.service' "$sock"
require_text 'descriptor identity' 'FileDescriptorName=http' "$sock"
require_text 'loopback plaintext listener' 'ListenStream=127.0.0.1:8090' "$sock"
require_text 'one shared listener' 'Accept=no' "$sock"
for unit_file in "$svc" "$sock"; do
  require_text 'inactive until a release carries the binary' "ConditionPathExists=$FX/opt/current/setjoind" "$unit_file"
  ! grep -q '{{' "$unit_file" || fail "unresolved placeholder in $unit_file"
done
if command -v systemd-analyze >/dev/null 2>&1; then
  # Units reference fixture paths; verify syntax only (no man-page lookups).
  out="$(systemd-analyze verify --man=no "$svc" "$sock" 2>&1 || true)"
  if grep -Ei 'unknown (key|section)|failed to parse|invalid' <<<"$out" | grep -v 'Command .* is not executable' | grep -q .; then
    fail "systemd-analyze rejected the rendered front door: $out"
  fi
fi

gw_env="$FX/etc/setjoind.env"
if grep -Eq '^(GO_.*_OFF|GATEWAY_.*UPSTREAM|GATEWAY_ENABLED)=' "$gw_env"; then fail "retired settings emitted"; fi
require_text 'trusts only the local TLS terminator' 'GATEWAY_TRUSTED_PROXIES=127.0.0.1' "$gw_env"
require_text 'WORM explicitly disabled' 'WORM_MODE=' "$gw_env"
for key in DNSSEC_ENABLED AD_SYNC_ENABLED KERBEROS_ENABLED; do
  require_text "$key projected" "$key=false" "$gw_env"
done
if grep -Eq 'metrics-key|mail-key|rotation-key|auth secret|must-not-leak|^BACKUP_' "$gw_env"; then fail "private settings in public projection"; fi
render_federation_env "$tmp/federation.env" "$tmp/config.env" "$tmp/credentials"
render_smtp_env "$tmp/smtp.env" "$tmp/config.env" "$tmp/credentials"
render_storage_env "$tmp/storage.env" "$tmp/config.env"
render_tls_front_env "$tmp/tls.env" "$tmp/config.env"
for projection in "$gw_env" "$tmp/federation.env" "$tmp/smtp.env" "$tmp/storage.env" "$tmp/tls.env"; do
  if grep -Fq -e 'BACKUP_' -e "$ml_pin" -e "$ed_pin" "$projection"; then fail "backup data in $projection"; fi
done
for bad in 10.0.0.5:8443 localhost:8443 '[::2]:8443' 127.0.0.1:0 127.0.0.1:65536 127.0.0.1:1x; do
  if INSTALL_DIR="$FX/opt" SETJOIND_ENV="$gw_env" SETJOIND_AUTH_ENV="$tmp/private" CONFIG_ENV="$tmp/config.env" \
    GATEWAY_LISTEN="$bad" render_setjoind_unit "$ROOT/deploy/setjoind.service.template" "$tmp/bad.service" 2>/dev/null; then
    fail "accepted invalid listener $bad"
  fi
  test ! -e "$tmp/bad.service"
done

require_text 'runtime settings' 'render_setjoind_env "$SETJOIND_ENV"' "$INSTALL"
require_text 'private settings' 'render_setjoind_auth_env "$SETJOIND_AUTH_ENV" "$CONFIG_ENV" "$DB_CRED_FILE"' "$INSTALL"
require_text 'server adopted' 'install -o root -g root -m 0755 "$SETJOIND_SOURCE" "$generation/setjoind"' "$INSTALL"
if grep -Eq 'curl .*-X POST.*auth/login' "$INSTALL"; then fail "installer probes with credentials"; fi
require_text 'installer checks readiness' 'verify_setjoind_readiness' "$INSTALL"
require_text 'installer enables the default set' 'systemctl enable "${SETJOIN_DEFAULT_ENABLE[@]}"' "$INSTALL"
require_text 'installer starts through setjoinctl' 'start_or_restart_unlocked restart' "$INSTALL"
mkdir -p "$tmp/bin"
cat >"$tmp/bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FRONT_DOOR_LOG"
MOCK
chmod 0755 "$tmp/bin/systemctl"
mkdir -p "$FX/opt/releases/test/webmail"
ln -s releases/test "$FX/opt/current"
touch "$FX/opt/current/setjoind" "$FX/opt/current/mailctl"
chmod 0755 "$FX/opt/current/setjoind" "$FX/opt/current/mailctl"
echo 'webmail' >"$FX/opt/current/webmail/index.html"
mkdir -p "$FX/opt/current/webmail/_app"
echo '{"schemaVersion":1,"buildId":"suite","assets":[]}' >"$FX/opt/current/webmail/static-representations.v1.json"
echo '{"version":"suite"}' >"$FX/opt/current/webmail/_app/version.json"
INSTALL_DIR="$FX/opt" SETJOINCTL_ALLOW_NON_ROOT=1 FRONT_DOOR_LOG="$tmp/systemctl.log" SYSTEMCTL_BIN="$tmp/bin/systemctl" \
  SYSTEMD_DIR="$FX/units" SETJOIN_UNIT_CATALOG="$ROOT/deploy/generated/unit-catalog.sh" \
  SETJOIN_INSTALL_LOCK="$tmp/install.lock" \
  bash "$ROOT/deploy/scripts/setjoin-lifecycle.sh" restart >/dev/null
grep -qx 'restart setjoind' "$tmp/systemctl.log" || fail "restart did not preserve socket handover"
if grep -q '\.socket$' "$tmp/systemctl.log"; then fail "restart interrupted sockets"; fi
if [ -n "$SETJOIND_BIN" ]; then
  [[ $(uname -s) == Linux ]] || fail "native HTTP check requires Linux procfs"
  SETJOIND_BIN="$(realpath -e -- "$SETJOIND_BIN")" || fail "missing server binary"
  [[ -f $SETJOIND_BIN && -x $SETJOIND_BIN ]] || fail "server is not an executable file"
  proxies="$(config_env_value "$gw_env" GATEWAY_TRUSTED_PROXIES)"
  trap 'cancel 130' INT
  trap 'cancel 143' TERM
  env -i PATH="$PATH" GATEWAY_TRUSTED_PROXIES="$proxies" WORM_MODE= LLVM_PROFILE_FILE="$tmp/door-%p.profraw" \
    python3 -B "$ROOT/scripts/deploy/test-install-http.py" --binary="$SETJOIND_BIN" &
  helper_pid=$!
  # A signal may have arrived between launching the helper and recording $!.
  if ((cancelled)); then exit "$cancelled"; fi
  helper_status=0
  wait "$helper_pid" || helper_status=$?
  # A trapped signal interrupts wait before it reaps the job. Leave that
  # outstanding wait to EXIT, which masks further signals during cleanup.
  if ((cancelled && helper_status > 128)); then exit "$cancelled"; fi
  helper_pid=
  trap - INT TERM
  if ((cancelled)); then exit "$cancelled"; fi
  if ((helper_status)); then exit "$helper_status"; fi
fi
if [ "${REQUIRE_SYSTEMD:-0}" = 1 ]; then
  [ -n "$SETJOIND_BIN" ] || fail "REQUIRE_SYSTEMD=1 needs setjoind"
  python3 "$ROOT/scripts/deploy/test-gateway-systemd.py" "$SETJOIND_BIN"
fi
echo "install front door: PASS"
