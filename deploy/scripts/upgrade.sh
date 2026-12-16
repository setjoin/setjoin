#!/usr/bin/env bash
# Refresh only the service configuration of an immutable unified installation.
# Binary changes belong to the package hook and setjoinctl upgrade.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
source "$ROOT/deploy/generated/unit-catalog.sh"
source "$ROOT/deploy/scripts/lib-livekit.sh"
INSTALL_DIR="${INSTALL_DIR:-/opt/setjoin}"
RUNTIME_DIR="$INSTALL_DIR/current"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
CONFIG_DIR="${SETJOIN_CONFIG_DIR:-/etc/setjoin}"
CONFIG_ENV="$CONFIG_DIR/config.env"
DB_CRED_FILE="${SETJOIN_CONFIG_DIR:-/etc/setjoin}/db-credentials.d/db-credentials.env"
SETJOIND_ENV="$CONFIG_DIR/setjoind.env"
SETJOIND_AUTH_ENV="$CONFIG_DIR/setjoind-auth.env"
PENDING="$INSTALL_DIR/.refresh-pending"
PREVIOUS="$INSTALL_DIR/.refresh-previous"
UNITS=(setjoind.service "${SETJOIN_SOCKETS[@]}")
PROJECTIONS=(setjoind.env setjoind-auth.env storage.env federation.env smtp.env tls.env)

die() { echo "$*" >&2; exit 1; }

restore_tls_cache_meta() {
    [ -f "$PENDING/tls-cache.meta" ] || return 0
    local prev_path="" prev_exists="" prev_mode="" prev_owner="" prev_devino="" created_devino="" line k v
    while IFS= read -r line || [ -n "$line" ]; do
        k="${line%%=*}"
        v="${line#*=}"
        case "$k" in
            path) prev_path="$v" ;;
            exists) prev_exists="$v" ;;
            mode) prev_mode="$v" ;;
            owner) prev_owner="$v" ;;
            devino) prev_devino="$v" ;;
            created_devino) created_devino="$v" ;;
        esac
    done < "$PENDING/tls-cache.meta"
    if [ -n "$prev_path" ] && [ "$prev_path" != "/" ] && [ ! -L "$prev_path" ] && [ -d "$prev_path" ]; then
        if [ "$prev_exists" = 1 ]; then
            [ -n "$prev_devino" ] || return 0
            python3 - "$prev_path" "$prev_devino" "$prev_mode" "$prev_owner" <<'PY' || return 1
import os, stat, sys
path, exp_devino, mode_str, owner_str = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3], sys.argv[4]
if hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parts = [p for p in path.split("/") if p]
    if not path.startswith("/") or not parts:
        sys.exit(0)
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    allowed_owners = {0}
    if is_root:
        try:
            import pwd
            allowed_owners.add(pwd.getpwnam("setjoin").pw_uid)
        except KeyError:
            pass
    fd = os.open("/", flags)
    try:
        for seg in parts:
            if is_root:
                pst = os.fstat(fd)
                if pst.st_uid not in allowed_owners or (pst.st_mode & 0o002) != 0:
                    sys.exit(0)
            nxt = os.open(seg, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or f"{st.st_dev}:{st.st_ino}" != exp_devino:
            sys.stderr.write(f"   ! skipping tls-cache rollback for {path}: directory identity changed ({st.st_dev}:{st.st_ino} != {exp_devino})\n")
            sys.exit(0)
        if mode_str and hasattr(os, "fchmod"):
            os.fchmod(fd, int(mode_str, 8))
        if owner_str and ":" in owner_str and hasattr(os, "fchown"):
            uid, gid = (int(x) for x in owner_str.split(":", 1))
            try:
                os.fchown(fd, uid, gid)
            except PermissionError:
                if is_root:
                    raise
    except OSError as exc:
        sys.stderr.write(f"   ✗ tls-cache rollback failed for {path}: {exc}\n")
        sys.exit(1)
    finally:
        os.close(fd)
PY
        elif [ "$prev_exists" = 0 ] && [ -n "$created_devino" ]; then
            python3 - "$prev_path" "$created_devino" <<'PY' || return 1
import os, stat, sys
path, exp_devino = sys.argv[1].rstrip("/"), sys.argv[2]
if hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
    parts = [p for p in path.split("/") if p]
    if not path.startswith("/") or not parts:
        sys.exit(0)
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    allowed_owners = {0}
    if is_root:
        try:
            import pwd
            allowed_owners.add(pwd.getpwnam("setjoin").pw_uid)
        except KeyError:
            pass
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    pfd = os.open("/", flags)
    try:
        for seg in parts[:-1]:
            if is_root:
                pst = os.fstat(pfd)
                if pst.st_uid not in allowed_owners or (pst.st_mode & 0o002) != 0:
                    sys.exit(0)
            nxt = os.open(seg, flags, dir_fd=pfd)
            os.close(pfd)
            pfd = nxt
        if is_root:
            pst = os.fstat(pfd)
            if pst.st_uid not in allowed_owners or (pst.st_mode & 0o002) != 0:
                sys.exit(0)
        name = parts[-1]
        st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode) or f"{st.st_dev}:{st.st_ino}" != exp_devino:
            sys.exit(0)
        os.rmdir(name, dir_fd=pfd)
    except FileNotFoundError:
        sys.exit(0)
    except OSError as exc:
        sys.stderr.write(f"   ✗ tls-cache removal rollback failed for {path}: {exc}\n")
        sys.exit(1)
    finally:
        os.close(pfd)
else:
    try:
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode) and f"{st.st_dev}:{st.st_ino}" == exp_devino:
            os.rmdir(path)
    except FileNotFoundError:
        sys.exit(0)
    except OSError as exc:
        sys.stderr.write(f"   ✗ tls-cache removal rollback failed for {path}: {exc}\n")
        sys.exit(1)
PY
        fi
    fi
}

resolve_schema_dsn() {
    local config_env="$1" cred_file="$2"
    local want_owner="${3:-root}" want_group="${4:-root}" runtime_group="${5:-setjoin}"
    local cred_dir val key st want
    cred_dir="$(dirname "$cred_file")"
    if [ -L "$cred_file" ] || [ -e "$cred_file" ]; then
        if [ -L "$cred_file" ] || [ ! -f "$cred_file" ]; then
            echo "privileged credential file $cred_file is a symlink or not a regular file — possible plant" >&2
            return 1
        fi
        st="$(stat -c '%U %G %a' "$cred_file" 2>/dev/null)" \
          || st="$(stat -f '%Su %Sg %Lp' "$cred_file" 2>/dev/null)" \
          || { echo "cannot stat $cred_file" >&2; return 1; }
        want="$want_owner $want_group 600"
        if [ "$st" != "$want" ]; then
            echo "privileged credential file $cred_file is '$st', want '$want' — posture does not match the installed store" >&2
            return 1
        fi
        st="$(stat -c '%U %G %a' "$cred_dir" 2>/dev/null)" \
          || st="$(stat -f '%Su %Sg %Lp' "$cred_dir" 2>/dev/null)" \
          || { echo "cannot stat $cred_dir" >&2; return 1; }
        want="$want_owner $runtime_group 750"
        if [ -L "$cred_dir" ] || [ ! -d "$cred_dir" ] || [ "$st" != "$want" ]; then
            echo "credential directory $cred_dir is '${st:-missing}', want '$want' — possible whole-directory replacement (the real directory was renamed aside and a substitute planted); refusing the substitute" >&2
            return 1
        fi
        st="$(stat -c '%U %G %a' "$(dirname "$cred_dir")" 2>/dev/null)" \
          || st="$(stat -f '%Su %Sg %Lp' "$(dirname "$cred_dir")" 2>/dev/null)" \
          || { echo "cannot stat the credential ancestor" >&2; return 1; }
        want="$want_owner $want_group 755"
        if [ "$st" != "$want" ]; then
            echo "credential ancestor $(dirname "$cred_dir") is '$st', want '$want' — a runtime-writable ancestor permits whole-directory replacement; refusing" >&2
            return 1
        fi
        for key in DB_DIRECT_OWNER_DSN DB_OWNER_DSN; do
            val="$(grep -E "^$key=" "$cred_file" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
            val="$(strip_env_quotes "$val")"
            if [ -n "$val" ]; then
                printf '%s\n' "$val"
                return 0
            fi
        done
    fi
    echo "missing schema credential in $cred_file (runtime source $config_env is ineligible)" >&2
    return 1
}

preflight() {
    local owner=root group=root runtime_group=setjoin dsn app worker
    if (( EUID != 0 )); then
        owner=$(id -un)
        group=$(id -gn)
        runtime_group="$group"
    fi
    dsn=$(resolve_schema_dsn "$CONFIG_ENV" "$DB_CRED_FILE" "$owner" "$group" "$runtime_group")
    app=$(config_env_value "$CONFIG_ENV" DB_DSN)
    worker=$(config_env_value "$DB_CRED_FILE" DB_WORKER_DSN)
    [ -n "$dsn" ] && [ -n "$app" ] && [ -n "$worker" ] || die 'incomplete database credential tiers'
    DB_DIRECT_OWNER_DSN="$dsn" DB_OWNER_DSN="$dsn" DB_DSN="$app" DB_WORKER_DSN="$worker" \
        "$RUNTIME_DIR/mailctl" schema preflight
}

check_units() {
    check_setjoind_registration "$1" "$RUNTIME_DIR" || die 'invalid setjoind registration'
}

# Recreate the file list as well as its checksums, so a missing or added
# activation marker cannot silently change rollback. The TLS cache journal
# records a newly created inode separately during publication.
receipt_manifest() (
    cd "$1"
    export LC_ALL=C
    shopt -s nullglob
    local entries=(release units/* config/* *.active *.enabled)
    stat -c '%n %a %u:%g' "${entries[@]}"
    sha256sum "${entries[@]}"
)

record_state() {
    local destination="$1" name state rc
    mkdir "$destination/units" "$destination/config"
    readlink -f "$RUNTIME_DIR" > "$destination/release"
    for name in "${UNITS[@]}"; do
        [ -f "$SYSTEMD_DIR/$name" ] || continue
        cp -p "$SYSTEMD_DIR/$name" "$destination/units/"
        if systemctl is-active --quiet "$name"; then
            touch "$destination/$name.active"
        else
            rc=$?
            [ "$rc" = 3 ] || die "cannot determine active state for $name"
        fi
        if state=$(systemctl is-enabled "$name"); then
            case "$state" in
                enabled|enabled-runtime) printf '%s\n' "$state" > "$destination/$name.enabled";;
                *) die "unsupported enablement for $name";;
            esac
        else
            [ "$state" = disabled ] || die "cannot determine enablement for $name"
        fi
    done
    for name in "${PROJECTIONS[@]}"; do
        [ -f "$CONFIG_DIR/$name" ] && [ ! -L "$CONFIG_DIR/$name" ] || die "invalid $name"
        cp -p "$CONFIG_DIR/$name" "$destination/config/"
    done
    if [ "${2:-}" = verify ]; then
        receipt_manifest "$destination" > "$destination/receipt"
        return
    fi
    if [ -d "$cache" ]; then
        printf 'path=%s\nexists=1\n' "$cache" > "$destination/tls-cache.meta"
        stat -c $'mode=%a\nowner=%u:%g\ndevino=%d:%i' "$cache" >> "$destination/tls-cache.meta"
    else
        printf 'path=%s\nexists=0\n' "$cache" > "$destination/tls-cache.meta"
    fi
    if [ -f "$destination/setjoind.service.active" ]; then
        # Starting the service activates every Wanted socket, regardless
        # of enablement. An incomplete active set cannot be restored.
        for name in "${SETJOIN_SOCKETS[@]}"; do
            if [ -f "$destination/units/$name" ] && [ ! -f "$destination/$name.active" ]; then
                die "cannot restore active setjoind with inactive $name. Start the socket or stop the service before refresh."
            fi
        done
    fi
    receipt_manifest "$destination" > "$destination/receipt"
}

preserve_legacy_control_projection() {
    local source_env="$1" prior_env="$2" rendered="$3"
    [ -f "$prior_env" ] && [ ! -L "$prior_env" ] || return 0
    python3 - "$source_env" "$prior_env" "$rendered" <<'PY'
import sys
from pathlib import Path

source_path, prior_path, rendered_path = (Path(p) for p in sys.argv[1:4])

def read_env_map(path: Path) -> dict[str, str]:
    out = {}
    if not path.is_file() or path.is_symlink():
        return out
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out

def unquote(val: str) -> tuple[str, str]:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[1:-1], val[0]
    return val, '"'

prior = read_env_map(prior_path)
prior_workers_raw, _ = unquote(prior.get("RUST_WORKERS_ON", ""))
prior_workers = [w.strip() for w in prior_workers_raw.split(",") if w.strip()]
has_setup_control = "setup-control" in prior_workers
prior_socket_raw = prior.get("SETJOIN_CONTROL_SOCKET", "")
prior_socket, _ = unquote(prior_socket_raw)
if not has_setup_control and not prior_socket:
    sys.exit(0)

source = read_env_map(source_path)
source_socket, _ = unquote(source.get("SETJOIN_CONTROL_SOCKET", ""))
lines = rendered_path.read_text(encoding="utf-8").splitlines()
out = []
saw_workers = False
saw_socket = False
changed = False

for line in lines:
    stripped = line.strip()
    if stripped and not stripped.startswith("#") and line.startswith("RUST_WORKERS_ON="):
        saw_workers = True
        if has_setup_control:
            val, quote = unquote(line.split("=", 1)[1].strip())
            workers = [w.strip() for w in val.split(",") if w.strip()]
            if "setup-control" not in workers:
                workers.append("setup-control")
                out.append(f"RUST_WORKERS_ON={quote}{','.join(workers)}{quote}")
                changed = True
                continue
    elif stripped and not stripped.startswith("#") and line.startswith("SETJOIN_CONTROL_SOCKET="):
        saw_socket = True
        if prior_socket and not source_socket:
            val, _ = unquote(line.split("=", 1)[1].strip())
            if not val:
                out.append(f"SETJOIN_CONTROL_SOCKET={prior_socket_raw}")
                changed = True
                continue
    out.append(line)

if has_setup_control and not saw_workers:
    out.append('RUST_WORKERS_ON="setup-control"')
    changed = True
if prior_socket and not source_socket and not saw_socket:
    out.append(f"SETJOIN_CONTROL_SOCKET={prior_socket_raw}")
    changed = True
if changed:
    rendered_path.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
}

stage_refresh() {
    local next="$1" CONFIG_ENV="$1/source" name
    mkdir "$next" "$next/config" "$next/units"
    cp -p "$CONFIG_DIR/config.env" "$CONFIG_ENV"
    configure_tls_front "$CONFIG_ENV"
    configure_smtp_front "$CONFIG_ENV"
    if ! env_file_try GATEWAY_LISTEN "$CONFIG_ENV" GATEWAY_LISTEN; then
        GATEWAY_LISTEN=$(config_env_value "$SETJOIND_ENV" GATEWAY_LISTEN)
    fi
    [ -n "$GATEWAY_LISTEN" ] || die 'missing HTTP listener'
    if ! env_file_try GATEWAY_TRUSTED_PROXIES "$CONFIG_ENV" GATEWAY_TRUSTED_PROXIES; then
        env_file_try GATEWAY_TRUSTED_PROXIES "$SETJOIND_ENV" GATEWAY_TRUSTED_PROXIES || GATEWAY_TRUSTED_PROXIES=127.0.0.1
    fi
    local FEDERATION_ENABLED=false FEDERATION_LISTEN_ADDR=
    env_file_try FEDERATION_ENABLED "$CONFIG_ENV" FEDERATION_ENABLED || FEDERATION_ENABLED=false
    env_file_try FEDERATION_LISTEN_ADDR "$CONFIG_ENV" FEDERATION_LISTEN_ADDR || FEDERATION_LISTEN_ADDR=:7443
    cache=$(tls_import_cache_dir "$CONFIG_ENV")
    validate_tls_cache_target "$cache"
    render_setjoind_env "$next/config/setjoind.env"
    preserve_legacy_control_projection "$CONFIG_ENV" "$SETJOIND_ENV" "$next/config/setjoind.env"
    render_setjoind_auth_env "$next/config/setjoind-auth.env" "$CONFIG_ENV" "$DB_CRED_FILE"
    # Adopt older installations without editing the operator's source. The
    # private projection is already included in refresh receipts and rollback.
    local private="$next/config/setjoind-auth.env" key jwt=""
    key=$(config_env_value "$private" APPROVAL_LINK_SECRET)
    if [ -z "$key" ]; then
        [ ! -L "$SETJOIND_AUTH_ENV" ] || die 'unsafe private settings projection'
        key=$(config_env_value "$SETJOIND_AUTH_ENV" APPROVAL_LINK_SECRET)
        [ -n "$key" ] || key=$(openssl rand -hex 32)
        printf 'APPROVAL_LINK_SECRET=%s\n' "$key" >> "$private"
    fi
    env_file_try jwt "$private" JWT_SECRET || [ "$?" = 1 ] || die 'invalid JWT setting'
    validate_approval_link_secret "$key" "$jwt" ||
        die 'invalid approval link signing key'
    render_tls_front_env "$next/config/tls.env" "$CONFIG_ENV"
    render_federation_env "$next/config/federation.env" "$CONFIG_ENV" "$DB_CRED_FILE"
    render_smtp_env "$next/config/smtp.env" "$CONFIG_ENV" "$DB_CRED_FILE"
    render_storage_env "$next/config/storage.env" "$CONFIG_ENV"
    chown root:root "$next/config"/{setjoind,setjoind-auth}.env
    chown root:setjoin "$next/config"/{storage,federation,smtp,tls}.env
    render_setjoind_unit "$ROOT/deploy/setjoind.service.template" "$next/units/setjoind.service"
    chmod 0644 "$next/units"/*
    check_units "$next/units"
    for name in "${PROJECTIONS[@]}"; do
        [ -f "$next/config/$name" ] || die "incomplete $name"
    done
}

# Preserve the prior files even if a later replacement, service restart or
# readiness check fails. Every destination is replaced on its own filesystem.
replace_file() {
    local source="$1" target="$2" temp
    if [ ! -e "$source" ]; then
        rm -f -- "$target"
        return
    fi
    temp=$(mktemp "${target}.XXXXXX")
    if ! cp -p "$source" "$temp" || ! mv -fT "$temp" "$target"; then
        rm -f -- "$temp"
        die "cannot publish $target"
    fi
}
apply_files() {
    local src="$1" name
    for name in "${PROJECTIONS[@]}"; do
        replace_file "$src/config/$name" "$CONFIG_DIR/$name"
    done
    for name in "${UNITS[@]}"; do
        replace_file "$src/units/$name" "$SYSTEMD_DIR/$name"
    done
    systemctl daemon-reload
}

# Refresh changes listener ownership and may add/remove descriptors. Ordinary
# lifecycle restarts keep sockets open. Never disable a service with Also= here.
close_listeners() {
    local name
    for name in "${SETJOIN_SOCKETS[@]:1}" setjoind.socket; do
        [ -f "$SYSTEMD_DIR/$name" ] || continue
        systemctl stop "$name"
        systemctl disable "$name"
    done
    systemctl stop setjoind.service
}

validate_receipt() {
    local receipt="$1"
    [ -d "$receipt" ] && [ ! -L "$receipt" ] && [ -f "$receipt/receipt" ] || die 'no complete refresh receipt'
    [ "$(cat "$receipt/release")" = "$(readlink -f "$RUNTIME_DIR")" ] || die 'refresh receipt belongs to another release'
    receipt_manifest "$receipt" | cmp -s - "$receipt/receipt" || die 'invalid refresh receipt contents or activation state'
    check_units "$receipt/units"
}

# Restore service enablement first. Its Also= directives can update linked
# sockets. Reconcile their individual settings only after the service.
restore_enablement() {
    local name="$1" actual wanted=disabled
    [ -f "$PENDING/units/$name" ] || return 0
    if [ -f "$PENDING/$name.enabled" ]; then wanted=$(cat "$PENDING/$name.enabled"); fi
    actual=$(systemctl is-enabled "$name") || [ "$actual" = disabled ] || die "cannot read enablement for $name"
    [ "$actual" != "$wanted" ] || return 0
    case "$actual" in
        enabled) systemctl disable "$name";;
        enabled-runtime) systemctl disable --runtime "$name";;
        disabled) ;;
        *) die "unsupported enablement for $name";;
    esac
    case "$wanted" in
        enabled-runtime) systemctl enable --runtime "$name";;
        enabled) systemctl enable "$name";;
        disabled) ;;
        *) die "invalid recorded enablement for $name";;
    esac
}

restore() {
    local name
    validate_receipt "$PENDING"
    close_listeners
    apply_files "$PENDING"
    restore_tls_cache_meta
    restore_enablement setjoind.service
    for name in "${SETJOIN_SOCKETS[@]}"; do
        restore_enablement "$name"
        if [ -f "$PENDING/$name.active" ]; then systemctl start "$name"; fi
    done
    if [ -f "$PENDING/setjoind.service.active" ]; then systemctl start setjoind.service; fi
    mkdir "$scratch/observed"
    record_state "$scratch/observed" verify
    cmp -s "$PENDING/receipt" "$scratch/observed/receipt" || die 'restored configuration or activation state differs from receipt'
    mv -T "$PENDING" "$scratch/restored"
    echo 'Restored previous unified configuration.'
}

finish() {
    local rc=$?
    trap - EXIT INT TERM
    if [ "$changed" = yes ] && [ -d "$PENDING" ]; then
        echo 'Refresh failed. Attempting rollback.' >&2
        set +e
        (set -e; restore)
        local restored=$?
        set -e
        if (( restored != 0 )); then
            echo 'Incomplete rollback. Correct the fault and run upgrade.sh recover.' >&2
            rc=1
        fi
    fi
    rm -rf -- "$scratch"
    exit "$rc"
}

case "${1:-}" in
    recover|rollback|refresh-setjoind-env) [ "$#" = 1 ] || exit 2;;
    *) echo "Usage: $0 refresh-setjoind-env | rollback | recover" >&2; exit 2;;
esac
lock_installation
refuse_pending_package "$INSTALL_DIR"
check_setjoind_layout "$SYSTEMD_DIR" "$INSTALL_DIR"
[ -L "$RUNTIME_DIR" ] || die 'immutable current release required'
[ ! -L "$PENDING" ] && [ ! -L "$PREVIOUS" ] || die 'invalid refresh receipt path'
if [ "$1" != recover ]; then
    [ ! -e "$PENDING" ] || die 'run upgrade.sh recover first'
    check_units "$SYSTEMD_DIR"
fi
changed=no
scratch=$(mktemp -d "$INSTALL_DIR/.refresh.XXXXXXXX")
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
case "$1" in
    recover) restore; exit 0;;
    rollback)
        validate_receipt "$PREVIOUS"
        mv -T "$PREVIOUS" "$PENDING"
        restore
        exit 0;;
esac
[ -f "$CONFIG_ENV" ] && [ ! -L "$CONFIG_ENV" ] || die 'invalid configuration file'
if grep -Eq '^[[:space:]]*(DB_OWNER_DSN|DB_DIRECT_OWNER_DSN)=' "$CONFIG_ENV"; then die 'privileged settings in config.env'; fi
check_no_retired_acme_config "$CONFIG_ENV"
stage_refresh "$scratch/next"
preflight
mkdir "$scratch/prior"
record_state "$scratch/prior"
validate_receipt "$scratch/prior"
sync -f "$scratch"
mv -T "$scratch/prior" "$PENDING"
changed=yes
sync -f "$INSTALL_DIR"
ensure_tls_cache_dir "$cache" "$PENDING/tls-cache.meta"
close_listeners
apply_files "$scratch/next"
for socket in "${SETJOIN_SOCKETS[@]}"; do
    [ -f "$SYSTEMD_DIR/$socket" ] || continue
    systemctl enable "$socket"
    if [ "$socket" = setjoind.socket ]; then systemctl start "$socket"; fi
done
systemctl start setjoind.service
verify_setjoind_readiness "$scratch/next/source" "$GATEWAY_LISTEN"
sync -f "$CONFIG_DIR" "$SYSTEMD_DIR"
if [ -d "$PREVIOUS" ]; then mv -T "$PREVIOUS" "$scratch/superseded"; fi
mv -T "$PENDING" "$PREVIOUS"
changed=no
echo 'Refreshed setjoind configuration.'
