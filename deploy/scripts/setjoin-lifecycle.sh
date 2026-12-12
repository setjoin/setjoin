#!/usr/bin/env bash
# Fixed-scope lifecycle controller for a single-node Setjoin installation.
# It deliberately has no caller-supplied unit or path arguments.
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/setjoin}"
SYSTEMCTL_BIN="${SYSTEMCTL_BIN:-systemctl}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
UPDATER_EXECUTION_CONFIG="${UPDATER_EXECUTION_CONFIG:-/etc/setjoin-updater/execution.json}"
CATALOG_SH="${SETJOIN_UNIT_CATALOG:-/usr/local/lib/setjoin/unit-catalog.sh}"
[ -r "$CATALOG_SH" ] || {
  printf 'setjoinctl: fixed unit catalog is missing: %s\n' "$CATALOG_SH" >&2
  exit 1
}
# shellcheck source=../generated/unit-catalog.sh
source "$CATALOG_SH"

die() {
  printf 'setjoinctl: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: setjoinctl <start|stop|restart|status|uninstall> [options]

Options for stop, restart, and uninstall:
  --allow-updater-stop      confirm that no upgrade is active before stopping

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

updater_execution_enabled() {
  [ -f "$UPDATER_EXECUTION_CONFIG" ] &&
    grep -Eq '"enabled"[[:space:]]*:[[:space:]]*true([[:space:],}]|$)' "$UPDATER_EXECUTION_CONFIG"
}

require_updater_stop_confirmation() {
  local confirmed="$1"
  if updater_execution_enabled && [ "$confirmed" != "1" ]; then
    die "transactional upgrade execution is enabled; verify no upgrade is active, then retry with --allow-updater-stop"
  fi
}

start_or_restart() {
  local verb="$1" unit
  require_base_units "$INSTALL_DIR"
  if [ "$verb" = restart ]; then
    "$SYSTEMCTL_BIN" stop setjoin-updater
  fi
  for unit in "${SETJOIN_ALL_UNITS[@]}"; do
    if unit_installed "$unit"; then
      if [ "$unit" = setjoin-updater ]; then
        "$SYSTEMCTL_BIN" start "$unit"
      else
        "$SYSTEMCTL_BIN" "$verb" "$unit"
      fi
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
Preserved: /etc/setjoin, /etc/setjoin-updater, /var/lib/setjoin,
/var/lib/setjoin-updater, /opt/setjoin, PostgreSQL, and object storage.
Data purge is intentionally not implemented by this command.
EOF
}

main() {
  [ "$#" -ge 1 ] || {
    usage >&2
    exit 2
  }
  local command="$1" allow_updater_stop=0 confirm_preserve_data=0
  shift
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --allow-updater-stop) allow_updater_stop=1 ;;
      --confirm-preserve-data) confirm_preserve_data=1 ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        usage >&2
        die "unsupported option: $1"
        ;;
    esac
    shift
  done

  require_root
  case "$command" in
    start)
      [ "$allow_updater_stop" = "0" ] && [ "$confirm_preserve_data" = "0" ] ||
        die "start accepts no options"
      start_or_restart start
      ;;
    stop)
      [ "$confirm_preserve_data" = "0" ] || die "--confirm-preserve-data is only valid with uninstall"
      require_updater_stop_confirmation "$allow_updater_stop"
      stop_all
      ;;
    restart)
      [ "$confirm_preserve_data" = "0" ] || die "--confirm-preserve-data is only valid with uninstall"
      require_updater_stop_confirmation "$allow_updater_stop"
      start_or_restart restart
      ;;
    status)
      [ "$allow_updater_stop" = "0" ] && [ "$confirm_preserve_data" = "0" ] ||
        die "status accepts no options"
      status_all
      ;;
    uninstall)
      [ "$confirm_preserve_data" = "1" ] ||
        die "uninstall requires --confirm-preserve-data"
      require_updater_stop_confirmation "$allow_updater_stop"
      uninstall_units
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
}

main "$@"
