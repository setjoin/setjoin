#!/usr/bin/env bash
# One authoritative process. Optional sidecars start first when installed.
readonly -a SETJOIN_REQUIRED_START_ORDER=( 'setjoind' )
readonly -a SETJOIN_OPTIONAL_START_ORDER=( 'setjoin-valkey' 'setjoin-sfu' 'setjoin-egress' 'setjoin-funasr' 'setjoin-asr-bot' )
readonly -a SETJOIN_STOP_ORDER=( 'setjoind' 'setjoin-asr-bot' 'setjoin-funasr' 'setjoin-egress' 'setjoin-sfu' 'setjoin-valkey' )
readonly -a SETJOIN_ALL_UNITS=( "${SETJOIN_OPTIONAL_START_ORDER[@]}" "${SETJOIN_REQUIRED_START_ORDER[@]}" )
readonly -a SETJOIN_DEFAULT_ENABLE=( "${SETJOIN_REQUIRED_START_ORDER[@]}" )
readonly -a SETJOIN_SOCKETS=( setjoind.socket setjoin-https.socket setjoin-imap.socket setjoin-imaps.socket setjoin-smtp.socket setjoin-smtps.socket setjoin-submission.socket setjoin-federation.socket )
declare -Ar SETJOIN_UNIT_TEMPLATE=(
  ['setjoin-valkey']='setjoin-valkey.service.template'
  ['setjoin-sfu']='setjoin-sfu.service.template'
  ['setjoin-egress']='setjoin-egress.service.template'
  ['setjoin-funasr']='setjoin-funasr.service.template'
  ['setjoin-asr-bot']='setjoin-asr-bot.service.template'
  ['setjoind']='setjoind.service.template'
)
declare -Ar SETJOIN_UNIT_DESTINATION=(
  ['setjoin-valkey']='/etc/systemd/system/setjoin-valkey.service'
  ['setjoin-sfu']='/etc/systemd/system/setjoin-sfu.service'
  ['setjoin-egress']='/etc/systemd/system/setjoin-egress.service'
  ['setjoin-funasr']='/etc/systemd/system/setjoin-funasr.service'
  ['setjoin-asr-bot']='/etc/systemd/system/setjoin-asr-bot.service'
  ['setjoind']='/etc/systemd/system/setjoind.service'
)
declare -Ar SETJOIN_UNIT_RENDERER=(
  ['setjoin-valkey']='render_valkey_unit'
  ['setjoin-sfu']='render_sfu_unit'
  ['setjoin-egress']='render_egress_unit'
  ['setjoin-funasr']='render_funasr_unit'
  ['setjoin-asr-bot']='render_asrbot_unit'
  ['setjoind']='render_setjoind_unit'
)
declare -Ar SETJOIN_UNIT_FEATURE=(
  ['setjoin-valkey']='meet'
  ['setjoin-sfu']='meet'
  ['setjoin-egress']='meet'
  ['setjoin-funasr']='captions'
  ['setjoin-asr-bot']='captions'
  ['setjoind']=''
)
declare -Ar SETJOIN_UNIT_REQUIRED=(
  ['setjoin-valkey']='false'
  ['setjoin-sfu']='false'
  ['setjoin-egress']='false'
  ['setjoin-funasr']='false'
  ['setjoin-asr-bot']='false'
  ['setjoind']='true'
)
readonly -a SETJOIN_RENDITION_ARTIFACTS=( 'lo-bundled-font-pack:font_pack:darwin/arm64' 'pdfium:renderer:darwin/arm64' )
declare -Ar SETJOIN_RENDITION_ARTIFACT_KIND=(
  ['lo-bundled-font-pack:font_pack:darwin/arm64']='font_pack'
  ['pdfium:renderer:darwin/arm64']='renderer'
)
declare -Ar SETJOIN_RENDITION_ARTIFACT_OS_ARCH=(
  ['lo-bundled-font-pack:font_pack:darwin/arm64']='darwin/arm64'
  ['pdfium:renderer:darwin/arm64']='darwin/arm64'
)
declare -Ar SETJOIN_RENDITION_ARTIFACT_SHA256=(
  ['lo-bundled-font-pack:font_pack:darwin/arm64']='89e2b42f0254e3e96767f42b7802de00077b0bc4ec2930276ed61e87fc9c16a2'
  ['pdfium:renderer:darwin/arm64']='818c96da82396168b6dd6e79e2a28065f3ac1d97e0f72d214b41be9decb7075a'
)
declare -Ar SETJOIN_RENDITION_ARTIFACT_FORMAT=(
  ['lo-bundled-font-pack:font_pack:darwin/arm64']='font-dir-with-sorted-sha256-manifest'
  ['pdfium:renderer:darwin/arm64']='mach-o-arm64-dylib-in-signed-release-tgz'
)
declare -Ar SETJOIN_RENDITION_ARTIFACT_INSTALL_PATH=(
  ['lo-bundled-font-pack:font_pack:darwin/arm64']='/opt/setjoin-rendition/share/fonts/truetype'
  ['pdfium:renderer:darwin/arm64']='/opt/setjoin-rendition/lib/libpdfium.dylib'
)
declare -Ar SETJOIN_RENDITION_ARTIFACT_LICENSE=(
  ['lo-bundled-font-pack:font_pack:darwin/arm64']='OFL-1.1-dominant-composite (SIL-OFL-1.1; Apache-2.0; GPL+font-exception; Bitstream-Vera)'
  ['pdfium:renderer:darwin/arm64']='BSD-3-Clause'
)
declare -Ar SETJOIN_RENDITION_ARTIFACT_SANDBOX_POLICY=(
  ['lo-bundled-font-pack:font_pack:darwin/arm64']='net-deny-namespace/v1'
  ['pdfium:renderer:darwin/arm64']='net-deny-namespace/v1'
)
declare -Ar SETJOIN_RENDITION_ARTIFACT_EVIDENCE_REF=(
  ['lo-bundled-font-pack:font_pack:darwin/arm64']='docs/verification/2026-09-20-meet-renderer-qualification.md'
  ['pdfium:renderer:darwin/arm64']='docs/verification/2026-09-20-meet-renderer-qualification.md'
)

# Startup requires a matching static representation manifest and build.
# The server verifies the individual representations when it opens the site.
check_setjoind_webmail() {
  python3 - "$1" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
index = root / "index.html"
manifest = root / "static-representations.v1.json"
version = root / "_app" / "version.json"
if root.is_symlink() or version.parent.is_symlink() or any(
    f.is_symlink() or not f.is_file() or not f.stat().st_size
    for f in (index, manifest, version)
):
    sys.exit("incomplete webmail build")
try:
    assets = json.loads(manifest.read_bytes())
    build = json.loads(version.read_bytes())
except (OSError, ValueError):
    sys.exit("unreadable webmail build metadata")
if not (
    isinstance(assets, dict)
    and type(assets.get("schemaVersion")) is int
    and assets["schemaVersion"] == 1
    and isinstance(assets.get("buildId"), str)
    and assets["buildId"]
    and isinstance(assets.get("assets"), list)
    and isinstance(build, dict)
    and build.get("version") == assets["buildId"]
):
    sys.exit("static representation manifest does not match the webmail build")
PY
}

# Refuse incompatible layouts before touching any file or service. This is
# shared by the installer, refresh and fixed-scope lifecycle controller.
check_setjoind_layout() {
  local dir="$1" root="${2:-}" path release
  for path in setjoin.service setjoin-auth.service authserver.service setjoin-gateway.service setjoin-gateway.socket setjoin-acme.socket; do
    if [ -e "$dir/$path" ] || [ -L "$dir/$path" ]; then
      echo "conflicting service registration: $dir/$path" >&2
      return 1
    fi
  done
  for path in "${SETJOIN_ALL_UNITS[@]/%/.service}" "${SETJOIN_SOCKETS[@]}"; do
    if [ -L "$dir/$path" ] || { [ -e "$dir/$path" ] && [ ! -f "$dir/$path" ]; }; then
      echo "invalid service registration: $dir/$path" >&2
      return 1
    fi
  done
  [ -n "$root" ] || return 0
  for path in setjoin-server setjoin-gateway setjoin-auth mailserverd authserverd; do
    if [ -e "$root/$path" ] || [ -L "$root/$path" ] || [ -e "$root/current/$path" ] || [ -L "$root/current/$path" ]; then
      echo "conflicting server layout at $root ($path)" >&2
      return 1
    fi
  done
  if [ -e "$root/current" ] || [ -L "$root/current" ] || [ -f "$dir/setjoind.service" ]; then
    release=$(readlink "$root/current") || { echo 'immutable current link required' >&2; return 1; }
    [[ "$release" =~ ^releases/[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] &&
      [ ! -L "$root/releases" ] && [ ! -L "$root/$release" ] &&
      [ -f "$root/current/setjoind" ] && [ -x "$root/current/setjoind" ] &&
      [ ! -L "$root/current/setjoind" ] && [ -f "$root/current/mailctl" ] &&
      [ -x "$root/current/mailctl" ] && [ ! -L "$root/current/mailctl" ] &&
      check_setjoind_webmail "$root/current/webmail" || {
      echo "incomplete current release at $root" >&2
      return 1
    }
  fi
}

# Check installed and staged unit identities without touching the service
# manager. Accept only the directives emitted for a unified release.
check_setjoind_registration() {
  _check_setjoind_registration pinned "$1" "${2:-}"
}

# Only for the explicit first adoption of an authenticated pre-package layout.
# The installed service and all newly staged registrations use the pinned check.
check_legacy_setjoind_registration() {
  _check_setjoind_registration legacy "$1" "${2:-}"
}

_check_setjoind_registration() {
  python3 - "$1" "$2" "$3" "${SETJOIN_SOCKETS[@]}" <<'PY'
import ipaddress
from pathlib import Path
import sys

layout, directory, runtime, *sockets = sys.argv[1:]
directory = Path(directory)


def directives(name):
    path = directory / name
    if path.is_symlink() or not path.is_file():
        sys.exit(f"missing or invalid registration {path}")
    values = {}
    section = ""
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            section = line
            continue
        key, separator, value = line.partition("=")
        if not separator or line.endswith("\\"):
            sys.exit(f"invalid registration {path}")
        values.setdefault((section, key.strip()), []).append(value.strip())
    return values


def require(values, section, key, value=None):
    rows = values.get((section, key), [])
    if any(k == key and group != section for group, k in values):
        sys.exit(f"misplaced {key} registration")
    if len(rows) != 1 or not rows[0] or (value is not None and rows[0] != value):
        sys.exit(f"invalid {section} {key} registration")
    return rows[0]


service = directives("setjoind.service")
program = require(service, "[Unit]", "ConditionPathExists")
if (not program.startswith("/") or not program.endswith("/current/setjoind") or
        (runtime and program != f"{runtime}/setjoind")):
    sys.exit("invalid current release registration")
require(service, "[Unit]", "Requires", "setjoind.socket")
require(service, "[Service]", "Type", "notify")
require(service, "[Service]", "TimeoutStopSec", "40")
require(service, "[Service]", "ExecStart", f"{program} --subsystems=all")
for file in service.get(("[Service]", "EnvironmentFile"), []):
    if Path(file.removeprefix("-").strip('"\'')).name in {"config.env", "db-credentials.env", "auth.env", "gateway.env"}:
        sys.exit("broad or obsolete environment file")
pins = []
if any("SETJOIND_SOCKET_" in value for value in service.get(("[Service]", "UnsetEnvironment"), [])):
    sys.exit("listener settings cannot be unset")
for value in service.get(("[Service]", "Environment"), []):
    if not value:
        sys.exit("service environment cannot be reset")
    if "DB_OWNER_DSN=" in value or "DB_DIRECT_OWNER_DSN=" in value:
        sys.exit("privileged credential in service")
    if "SETJOIND_SOCKET_" in value:
        pins.append(value)
expected = []
for name in sockets:
    path = directory / name
    if name != "setjoind.socket" and not (path.exists() or path.is_symlink()):
        continue
    socket = directives(name)
    fd = "http" if name == "setjoind.socket" else name.removeprefix("setjoin-").removesuffix(".socket")
    require(socket, "[Unit]", "ConditionPathExists", program)
    require(socket, "[Socket]", "Service", "setjoind.service")
    require(socket, "[Socket]", "Accept", "no")
    require(socket, "[Socket]", "FileDescriptorName", fd)
    listener = require(socket, "[Socket]", "ListenStream")
    if layout != "legacy":
        expected.append(f"SETJOIND_SOCKET_{fd.upper()}={listener}")
    if fd == "http":
        host, _, port = listener.rpartition(":")
        try:
            if not ipaddress.ip_address(host.strip("[]")).is_loopback or not 1 <= int(port) <= 65535:
                raise ValueError
        except ValueError:
            sys.exit("invalid primary HTTP listener")
if sorted(pins) != sorted(expected):
    sys.exit("service listener configuration does not match registered sockets")
PY
}

# Every host mutation takes this lock before inspecting a generation or
# entering the mailctl owner session. Only the installer calls nested helpers.
lock_installation() {
  local lock=/run/lock/setjoin-install.lock
  if [ "${INSTALL_DIR:-/opt/setjoin}" != /opt/setjoin ]; then
    lock="${SETJOIN_INSTALL_LOCK:-$lock}"
  fi
  exec 8>>"$lock"
  flock -n 8 || { echo 'another Setjoin lifecycle operation is in progress' >&2; exit 1; }
}

# The host must reconcile even an orphan left by interrupted terminal cleanup.
package_transition_pending() {
  local path units=/etc/systemd/system
  if [ "$1" != /opt/setjoin ]; then units="${SYSTEMD_DIR:-$units}"; fi
  for path in "$1/.package-pending" "$1/.package-maintenance" \
    "$1/.package-shutdown" "$1/.package-shutdown-gate" \
    "$units/setjoind.service.d/90-setjoin-shutdown.conf"; do
    if [ -e "$path" ] || [ -L "$path" ]; then return 0; fi
  done
  return 1
}

refuse_pending_package() {
  if package_transition_pending "$1"; then
    echo 'package transition pending. Run setjoinctl status and setjoinctl upgrade.' >&2
    exit 1
  fi
}
