#!/usr/bin/env bash
# Fixed-scope lifecycle controller for a single-node Setjoin installation.
# It deliberately has no caller-supplied unit or path arguments.
set -euo pipefail

if [[ ${BASH_SOURCE[0]} == /usr/local/sbin/setjoinctl && ${BASH_SOURCE[0]} == "$0" ]]; then
  unset INSTALL_DIR SYSTEMCTL_BIN SYSTEMD_DIR SETJOIN_UNIT_CATALOG SETJOIN_INSTALL_LOCK SETJOINCTL_ALLOW_NON_ROOT
fi
INSTALL_DIR="${INSTALL_DIR:-/opt/setjoin}"
SYSTEMCTL_BIN="${SYSTEMCTL_BIN:-systemctl}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
# When sourced by install.sh the caller has loaded the catalog and holds the lock.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  CATALOG_SH="${SETJOIN_UNIT_CATALOG:-/usr/local/lib/setjoin/unit-catalog.sh}"
  [ -r "$CATALOG_SH" ] || {
    printf 'setjoinctl: fixed unit catalog is missing: %s\n' "$CATALOG_SH" >&2
    exit 1
  }
  # shellcheck source=../generated/unit-catalog.sh
  source "$CATALOG_SH"
fi

die() {
  printf 'setjoinctl: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: setjoinctl <start|stop|restart|status|upgrade|uninstall> [options]

Required for uninstall:
  --confirm-preserve-data   remove only Setjoin systemd unit registrations;
                            preserve config, mail data, recovery sets, releases,
                            PostgreSQL, and object storage

The command accepts no service names or filesystem paths.
EOF
}

require_root() {
  [ "${SETJOINCTL_ALLOW_NON_ROOT:-0}" = "1" ] || [ "$(id -u)" = "0" ] ||
    die "must run as root"
  command -v "$SYSTEMCTL_BIN" >/dev/null 2>&1 || die "required service-manager binary is unavailable"
}

unit_file() {
  printf '%s/%s.service\n' "$SYSTEMD_DIR" "$1"
}

unit_installed() {
  [ -f "$(unit_file "$1")" ]
}

require_base_units() {
  local unit root="$1" runtime=""
  if [ -n "$root" ]; then
    runtime="$root/current"
    [ -L "$runtime" ] || die "immutable current release required"
    [ ! -e "$root/.refresh-pending" ] && [ ! -L "$root/.refresh-pending" ] ||
      die "finish the interrupted configuration refresh with upgrade.sh recover"
  fi
  check_setjoind_layout "$SYSTEMD_DIR" "$root" || die "incompatible service registration or release"
  for unit in "${SETJOIN_REQUIRED_START_ORDER[@]}"; do
    unit_installed "$unit" || die "required unit $(unit_file "$unit") is missing"
  done
  check_setjoind_registration "$SYSTEMD_DIR" "$runtime" || die "invalid setjoind registration"
}

start_or_restart_unlocked() {
  local verb="$1" unit
  require_base_units "$INSTALL_DIR"
  for unit in "${SETJOIN_ALL_UNITS[@]}"; do
    if unit_installed "$unit"; then
      "$SYSTEMCTL_BIN" "$verb" "$unit"
    fi
  done
}

stop_all() {
  local unit socket
  require_base_units ""
  for unit in "${SETJOIN_STOP_ORDER[@]}"; do
    if unit_installed "$unit"; then
      # Stopping the required HTTP socket also stops its service. Close the
      # optional sockets first so none can reactivate a stopped server.
      if [ "$unit" = setjoind ]; then
        for socket in "${SETJOIN_SOCKETS[@]:1}" setjoind.socket; do
          if [ -f "$SYSTEMD_DIR/$socket" ]; then "$SYSTEMCTL_BIN" stop "$socket"; fi
        done
      fi
      "$SYSTEMCTL_BIN" stop "$unit"
    fi
  done
}

status_all() {
  local unit failed=0
  if [ -e "$INSTALL_DIR/.package-pending" ] || [ -L "$INSTALL_DIR/.package-pending" ] ||
     [ -e "$INSTALL_DIR/.package-maintenance" ] || [ -L "$INSTALL_DIR/.package-maintenance" ]; then
    package_operation status || failed=1
  fi
  require_base_units ""
  for unit in "${SETJOIN_ALL_UNITS[@]}"; do
    if unit_installed "$unit"; then
      "$SYSTEMCTL_BIN" is-active "$unit" || failed=1
    fi
  done
  return "$failed"
}

uninstall_units() {
  local unit
  stop_all
  for unit in "${SETJOIN_ALL_UNITS[@]/%/.service}" "${SETJOIN_SOCKETS[@]}"; do
    if [ -f "$SYSTEMD_DIR/$unit" ]; then
      "$SYSTEMCTL_BIN" disable "$unit"
      rm -f -- "$SYSTEMD_DIR/$unit"
    fi
  done
  "$SYSTEMCTL_BIN" daemon-reload
  cat <<'EOF'
Setjoin service registrations were removed.
Preserved: /etc/setjoin, /var/lib/setjoin, /opt/setjoin, PostgreSQL and object storage.
Data purge is intentionally not implemented by this command.
EOF
}

package_operation() {
  # shellcheck source=package-postinstall.sh
  source "$(dirname "$CATALOG_SH")/package-postinstall.sh"
  package_locked "$1"
}

main() {
  local command="${1:-}"
  case "$command" in
    start|stop|restart|status|upgrade) [ "$#" = 1 ] || die "$command accepts no arguments" ;;
    uninstall)
      [ "$#" = 2 ] && [ "$2" = --confirm-preserve-data ] || die 'uninstall requires --confirm-preserve-data'
      ;;
    *) usage >&2; exit 2 ;;
  esac
  require_root
  if [ "$command" = status ]; then
    status_all
    return
  fi
  lock_installation
  if [ "$command" = upgrade ]; then
    package_operation manual
    return
  fi
  refuse_pending_package "$INSTALL_DIR"
  case "$command" in
    start|restart) start_or_restart_unlocked "$command" ;;
    stop) stop_all ;;
    uninstall)
      [ ! -e "$INSTALL_DIR/.refresh-pending" ] && [ ! -L "$INSTALL_DIR/.refresh-pending" ] ||
        die "finish the interrupted configuration refresh with upgrade.sh recover"
      uninstall_units
      ;;
  esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
