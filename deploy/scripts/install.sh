#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# install.sh — first-class SINGLE-NODE production installer for setjoin.
#
# Scope: a single host serving <100 users. For 100+ users or HA (zero SPOF,
# automatic failover) use the 3-node guide: docs/guides/HA_OVERVIEW.md.
#
# Builds or consumes the matching unified release, migrates the schema with the
# owner credential, then installs a single socket-activated setjoind.service.
# Meet sidecars are opt-in (MEET_ENABLED=true).
# Federation and captions must be provisioned before enabling their product gates.
# Usage:
#   sudo bash install.sh                 # interactive, idempotent
#   sudo bash install.sh --force         # re-prompt + rotate secrets (asks first)
#   sudo NONINTERACTIVE=1 bash install.sh  # use env vars / existing config, no prompts
#
# Re-run safety: an existing /etc/setjoin/config.env is the source of truth;
# its secrets and settings are preserved unless --force is given (and even then
# you are asked before any secret is rotated). The privileged-DSN split is a
# ONE-WAY migration: a pre-split config.env is backed up once and its
# DB_WORKER_DSN/DB_OWNER_DSN/DB_DIRECT_OWNER_DSN values are carried verbatim
# into the credential file — never regenerated, never re-merged.
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

# Repo root: this script lives at deploy/scripts/install.sh.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

# Meet B1 Task 14: install_livekit_binary + render_livekit_yaml. It defines
# its own info()/die() fallbacks (for standalone use by
# test-livekit-render.sh), but bash resolves a function name at CALL time —
# this script's say()/info()/die(), defined below, are the last definition
# in the shell by the time anything actually calls them, so they win.
# shellcheck source=lib-livekit.sh
source "$ROOT/deploy/scripts/lib-livekit.sh"

# S3 admin-identity admission: whole-weak-value, repeated-pattern and length
# rules. Sourced (not inlined) so test-install-provision-render.sh can exercise
# the real predicate behaviourally instead of grepping its source text.
# shellcheck source=lib-s3-identity.sh
source "$ROOT/deploy/scripts/lib-s3-identity.sh"

# The compiled unit catalog (pure readonly definitions — safe to source early).
# It lives here, not in the systemd step, because the privileged-DSN migration
# below re-renders the units via render_runtime_units BEFORE the systemd step
# runs; the step itself only adds daemon-reload/enable/start on top.
# shellcheck source=../generated/unit-catalog.sh
source "$ROOT/deploy/generated/unit-catalog.sh"

CONFIG_DIR="${SETJOIN_CONFIG_DIR:-/etc/setjoin}"
CONFIG_ENV="$CONFIG_DIR/config.env"
# Privileged DB credential namespace (DEPLOY-004, r3): the credential file
# lives in a dedicated directory directly below CONFIG_DIR, and CONFIG_DIR
# itself is the root-controlled ANCESTOR of that namespace (it defaults to
# /etc/setjoin). Because CONFIG_DIR was historically chown'ed setjoin:setjoin,
# directory write permission there would let the runtime account rename the
# credential directory aside and plant a substitute — so the installer owns
# CONFIG_DIR root:root (0755, traverse-only for the runtime account) and the
# credential directory 0750 root:setjoin (traverse/list, no write). The
# conversion happens at ENTRY (prepare_credential_migration — a legacy
# pre-split install's setjoin-owned CONFIG_DIR is the migration input and is
# accepted there, then converted BEFORE anything is written below it); the
# posture block near the end of this script re-asserts the final posture.
DB_CRED_DIR="$CONFIG_DIR/db-credentials.d"
DB_CRED_FILE="$DB_CRED_DIR/db-credentials.env"
# The unit renderers substitute this token (lib-livekit.sh); keep the shell
# variable in lockstep with DB_CRED_FILE.
# shellcheck disable=SC2034  # consumed by render_mailserver_unit/render_setjoind_unit in lib-livekit.sh
DB_CREDENTIALS_FILE="$DB_CRED_FILE"
BACKUP_SIGNING_KEY_FILE="$CONFIG_DIR/backup-signing-key"
INSTALL_DIR="${INSTALL_DIR:-/opt/setjoin}"
RUNTIME_DIR="$INSTALL_DIR/current"
DATA_DIR="${DATA_DIR:-/var/lib/setjoin}"
CERT_DIR="$CONFIG_DIR/tls"

say()  { printf '==> %s\n' "$1"; }
info() { printf '    %s\n' "$1"; }
die()  { printf 'ERROR: %s\n' "$1" >&2; exit 1; }

FORCE=false
NONINTERACTIVE="${NONINTERACTIVE:-0}"
PERMISSIVE_DSN="${PERMISSIVE_DSN:-0}"
SETJOIN_IMAGE_REGISTRY="${SETJOIN_IMAGE_REGISTRY:-}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --force) FORCE=true ;;
    --non-interactive|--noninteractive) NONINTERACTIVE=1 ;;
    --image-registry)
      shift
      [ "$#" -gt 0 ] || die "--image-registry requires a registry prefix (host[:port][/path])"
      SETJOIN_IMAGE_REGISTRY="$1"
      ;;
    --image-registry=*)
      SETJOIN_IMAGE_REGISTRY="${1#--image-registry=}"
      ;;
    --permissive-dsn)
      die "--permissive-dsn was retired in Release N+1 (#547): Setjoin enforces unconditional fail-closed FORCE RLS with least-privilege roles (setjoin_app / setjoin_worker / setjoin_owner). Remove --permissive-dsn and re-run."
      ;;
  esac
  shift
done

if [ -n "$SETJOIN_IMAGE_REGISTRY" ]; then
  rewrite_pinned_image_registry "$EGRESS_IMAGE" "$SETJOIN_IMAGE_REGISTRY" >/dev/null \
    || die "invalid SETJOIN_IMAGE_REGISTRY / --image-registry value '$SETJOIN_IMAGE_REGISTRY' — expected host[:port][/path] (digest-pinned images only, never a URL-rewriting proxy)."
fi

if [ "$PERMISSIVE_DSN" != "0" ]; then
  die "PERMISSIVE_DSN was retired in Release N+1 (#547): Setjoin enforces unconditional fail-closed FORCE RLS with least-privilege roles (setjoin_app / setjoin_worker / setjoin_owner). Unset PERMISSIVE_DSN and re-run."
fi

# ask <var> <prompt> <default> [redact-default]
#   4th arg "1" marks the default as a RECOVERED SECRET (e.g. the owner DSN on
#   a re-run): the default is never echoed — the prompt shows no value and only
#   hints "(configured — Enter to keep)". An empty answer keeps the configured
#   value; typing a new one replaces it. Without the marker (or with an empty
#   default) ask behaves exactly as before — non-secret defaults (hostname,
#   listen addr, S3 endpoint) stay visible.
ask() {
  local __var="$1" __prompt="$2" __default="${3:-}" __ans="" __redact="${4:-0}"
  if [ "$NONINTERACTIVE" = "1" ]; then
    printf -v "$__var" '%s' "$__default"
    return
  fi
  if [ -n "$__default" ] && [ "$__redact" != "1" ]; then
    read -r -p "  $__prompt [$__default]: " __ans
    printf -v "$__var" '%s' "${__ans:-$__default}"
  elif [ -n "$__default" ]; then
    read -r -p "  $__prompt (configured — Enter to keep): " __ans
    printf -v "$__var" '%s' "${__ans:-$__default}"
  else
    read -r -p "  $__prompt: " __ans
    printf -v "$__var" '%s' "$__ans"
  fi
}

ask_secret() { # ask_secret <var> <prompt> — no echo, no default
  local __var="$1" __prompt="$2" __ans=""
  if [ "$NONINTERACTIVE" = "1" ]; then
    printf -v "$__var" '%s' "${!__var:-}"
    return
  fi
  read -r -s -p "  $__prompt: " __ans; echo
  printf -v "$__var" '%s' "$__ans"
}

# ── Privileged-DB-credential namespace guard (DEPLOY-004, r2-1/r3-1) ──────────
# The credential file's OWN mode/owner cannot defend it: write permission on a
# directory permits rename and unlink of its entries regardless of each entry's
# owner or mode, so the whole chain (ancestor → credential directory →
# credential file) is validated, and a renamed-aside real directory can be
# restored from the documented `$cred_dir.old` repair convention. These
# functions are sourced/tested: test-install-provision-render.sh extracts them
# (the validate_known_hosts_file pattern) and drives them over sandboxed
# fixture trees, passing ITS OWN identity as the expected owner/group; the
# production literals (root/root/setjoin) live at this installer's call sites,
# where the lane pins them by pattern.
#
# verify_db_credentials_namespace ANCESTOR CRED_DIR CRED_FILE ROOT_OWNER ROOT_GROUP RUNTIME_GROUP
#   Validates every EXISTING member of the chain (existence, type, no symlinks,
#   exact ownership, exact mode: ancestor 0755 root:root with no group/other
#   write; directory 0750 root:"runtime group"; file 0600 root:"root group") —
#   a fully-absent chain (fresh/old-layout install) validates as 0. On any
#   posture failure it prints a reason naming whole-directory replacement and
#   returns 1.
verify_db_credentials_namespace() {
  local ancestor="$1" cred_dir="$2" cred_file="$3"
  local root_owner="$4" root_group="$5" runtime_group="$6"
  local p want st
  for p in "$ancestor" "$cred_dir" "$cred_file"; do
    if [ -L "$p" ]; then
      echo "privileged-credential namespace broken: $p is a symlink — symlink plants are never trusted" >&2
      return 1
    fi
  done
  # Full-chain existence: anything below implies everything above.
  if [ -e "$cred_file" ] && [ ! -d "$cred_dir" ]; then
    echo "privileged-credential namespace broken: $cred_file exists but $cred_dir is not a directory" >&2
    return 1
  fi
  if [ -e "$cred_dir" ] && [ ! -d "$ancestor" ]; then
    echo "privileged-credential namespace broken: $cred_dir exists but ancestor $ancestor is missing or not a directory" >&2
    return 1
  fi
  # Ancestor: root-owned, 0755 — writable by root only; the runtime account may
  # traverse, never write/rename/replace. This is the property that closes the
  # whole-directory-replacement vector by construction.
  if [ -e "$ancestor" ]; then
    want="$root_owner $root_group 755"
    st="$(stat -c '%U %G %a' "$ancestor" 2>/dev/null)" \
      || st="$(stat -f '%Su %Sg %Lp' "$ancestor" 2>/dev/null)" \
      || { echo "privileged-credential namespace broken: cannot stat ancestor $ancestor" >&2; return 1; }
    if [ ! -d "$ancestor" ] || [ "$st" != "$want" ]; then
      echo "privileged-credential namespace broken: ancestor $ancestor is '$st', want '$want' — a runtime-account-writable ancestor permits whole-directory replacement of the credential store" >&2
      return 1
    fi
  fi
  if [ -e "$cred_dir" ]; then
    want="$root_owner $runtime_group 750"
    st="$(stat -c '%U %G %a' "$cred_dir" 2>/dev/null)" \
      || st="$(stat -f '%Su %Sg %Lp' "$cred_dir" 2>/dev/null)" \
      || { echo "privileged-credential namespace broken: cannot stat $cred_dir" >&2; return 1; }
    if [ ! -d "$cred_dir" ] || [ "$st" != "$want" ]; then
      echo "privileged-credential namespace broken: credential directory $cred_dir is '$st', want '$want' — its posture does not match the installed store, which names a possible whole-directory replacement (the real directory was renamed aside and a substitute planted); refuse the substitute and restore the real directory" >&2
      return 1
    fi
  fi
  if [ -e "$cred_file" ]; then
    want="$root_owner $root_group 600"
    st="$(stat -c '%U %G %a' "$cred_file" 2>/dev/null)" \
      || st="$(stat -f '%Su %Sg %Lp' "$cred_file" 2>/dev/null)" \
      || { echo "privileged-credential namespace broken: cannot stat $cred_file" >&2; return 1; }
    if [ ! -f "$cred_file" ] || [ "$st" != "$want" ]; then
      echo "privileged-credential namespace broken: credential file $cred_file is '$st', want '$want' — refusing to trust it" >&2
      return 1
    fi
  fi
  return 0
}

# restore_db_credentials_namespace ANCESTOR CRED_DIR CRED_FILE ROOT_OWNER ROOT_GROUP RUNTIME_GROUP
#   Whole-directory-replacement recovery: when the credential directory at the
#   installed pathname fails validation, a real directory moved aside to
#   `$cred_dir.old` by the disruption (or by a root repair following the
#   printed guidance) is restored: the substitute at the live pathname is
#   quarantined (never trusted, never silently deleted), the real directory is
#   moved back, and the chain is re-validated. Returns 1 when no restorable
#   `.old` exists — the caller must refuse loud.
restore_db_credentials_namespace() {
  local ancestor="$1" cred_dir="$2" cred_file="$3"
  local root_owner="$4" root_group="$5" runtime_group="$6"
  local old="$cred_dir.old" quarantine
  if [ -L "$old" ] || [ ! -d "$old" ]; then
    echo "no restorable $old directory found — cannot undo the replacement" >&2
    return 1
  fi
  verify_db_credentials_namespace "$ancestor" "$old" "$old/db-credentials.env" \
    "$root_owner" "$root_group" "$runtime_group" || {
      echo "$old exists but does not carry the installed credential-store posture — refusing to restore it" >&2
      return 1
    }
  quarantine="${cred_dir}.planted.$(date -u +%Y%m%dT%H%M%SZ)"
  mv "$cred_dir" "$quarantine" || {
    echo "could not quarantine the substitute at $cred_dir — refusing to overwrite it in place" >&2
    return 1
  }
  mv "$old" "$cred_dir" || {
    echo "restore failed mid-recovery: the real directory is at $quarantine — repair by hand" >&2
    return 1
  }
  verify_db_credentials_namespace "$ancestor" "$cred_dir" "$cred_file" \
    "$root_owner" "$root_group" "$runtime_group"
}

# ensure_db_credentials_namespace ANCESTOR CRED_DIR CRED_FILE ROOT_OWNER ROOT_GROUP RUNTIME_GROUP
#   Installer entry posture: accept an absent chain or a fully valid one;
#   on a broken one, attempt the documented restore and re-validate.
#   Returns 1 (reason already printed) when the caller must refuse.
ensure_db_credentials_namespace() {
  verify_db_credentials_namespace "$@" && return 0
  echo "attempting whole-directory-replacement restore from $2.old…" >&2
  restore_db_credentials_namespace "$@"
}

# migrate_privileged_dsn_split CONFIG_ENV CRED_DIR CRED_FILE RERENDER_FN RUNTIME_GROUP
#   One-way, exactly-once migration of the privileged DB tiers out of a
#   pre-split config.env (DEPLOY-004 WP-1.5):
#     - credential file exists AND keys still in config.env → partial state:
#       refuse loud with the named repair (returns 1; caller dies);
#     - no keys in config.env → nothing to do (fresh or already split);
#     - otherwise: for installed sites, a timestamped 0600 backup INSIDE the
#       root-controlled credential directory, credential file written from the
#       SAME values (never regenerated — rotation stays gen_or_keep and
#       --force-asked), the three lines stripped from config.env (other bytes
#       untouched), and RERENDER_FN invoked so the units immediately address
#       the new file. No automatic re-merge exists; rollback is runbook §4.6.
#   Ownership of the NAMESPACE ANCESTOR is converted to root-controlled by
#   prepare_credential_migration BEFORE this function runs, and the final
#   root:root / root:setjoin pins are re-asserted by the installer's posture
#   block: this function only asserts modes, so it stays executable by the
#   unprivileged hermetic lane.
migrate_privileged_dsn_split() {
  local config_env="$1" cred_dir="$2" cred_file="$3" rerender="$4"
  local pattern='^(DB_WORKER_DSN|DB_OWNER_DSN|DB_DIRECT_OWNER_DSN)=' tmp stripped backup
  [ -f "$config_env" ] || return 0
  grep -E "$pattern" "$config_env" >/dev/null || {
    [ "$?" = 1 ] && return 0
    return 1
  }
  if [ -e "$cred_file" ]; then
    echo "partial privileged-DSN split state: $cred_file exists AND one of DB_WORKER_DSN/DB_OWNER_DSN/DB_DIRECT_OWNER_DSN is still present in $config_env" >&2
    echo "repair (pick one):" >&2
    echo "  (a) confirm $cred_file carries the values from the newest $cred_dir/config.env.pre-dsn-split.* backup, then strip the three lines: sed '/^DB_WORKER_DSN=/d;/^DB_OWNER_DSN=/d;/^DB_DIRECT_OWNER_DSN=/d' $config_env > ${config_env}.repaired && cat ${config_env}.repaired > $config_env && rm ${config_env}.repaired" >&2
    echo "  (b) or restore $config_env from that backup, remove $cred_file, and re-run install.sh to redo the migration" >&2
    return 1
  fi
  mkdir -p "$cred_dir" || return 1
  chgrp "$5" "$cred_dir" || return 1
  chmod 0750 "$cred_dir" || return 1
  # The caller tests our status, so errexit is suppressed. Stage both files
  # beside their targets and publish credentials before removing any keys.
  (
    umask 077
    tmp=$(mktemp "${cred_file}.XXXXXX") || exit 1
    stripped=
    trap 'rm -f -- "$tmp" "$stripped"' EXIT
    stripped=$(mktemp "${config_env}.XXXXXX") || exit 1
    printf '# setjoin privileged DB credential tier — migrated verbatim from %s by deploy/scripts/install.sh.\n' "$config_env" > "$tmp" || exit 1
    grep -E "$pattern" "$config_env" >> "$tmp" || exit 1
    sed -E "/$pattern/d" "$config_env" > "$stripped" || exit 1
    chmod 0600 "$tmp" "$stripped" || exit 1
    # Never archive the temporary administrator supplied for a pristine bootstrap.
    if [ -L "$INSTALL_DIR/current" ]; then
      backup="$cred_dir/config.env.pre-dsn-split.$(date -u +%Y%m%dT%H%M%SZ)" || exit 1
      backup=$(mktemp "$backup.XXXXXX") || exit 1
      cat "$config_env" > "$backup" && chmod 0600 "$backup" || { rm -f -- "$backup"; exit 1; }
    fi
    mv -fT "$tmp" "$cred_file" || exit 1
    mv -fT "$stripped" "$config_env" || exit 1
  ) || return 1
  # A fresh preseed has no installed consumers. Publishing a service
  # before first adoption would make an interrupted install unrepeatable.
  if [ -L "$INSTALL_DIR/current" ]; then
    "$rerender" migration || return 1
  fi
  if command -v info >/dev/null 2>&1; then
    info "Migrated privileged DB tiers to $cred_file (0600)."
  fi
  return 0
}

# render_runtime_units — render every enabled unit from its template through
# the compiled catalog's typed renderer (arch review #A11 seam). Called by the
# systemd step on every install and by an existing release's migration after
# it strips config.env, so a migrated install never keeps unit files that point
# consumers at config.env alone. MEET_CAPTIONS_ENABLED may be unset at
# migration time (the prompts have not run yet) — it defaults to false there;
# the systemd step always re-renders with the final value.
render_runtime_units() {
  local unit feature template destination renderer directory
  if [ "${1:-}" = migration ]; then
    directory="${SETJOIN_UNIT_DESTINATION[setjoind]}"
    if [ -L "$INSTALL_DIR/current" ] || [ -f "$directory" ]; then
      # Migration precedes prompting. Compare against the existing binding
      # before it can be overwritten by an early render.
      local GATEWAY_LISTEN="${GATEWAY_LISTEN:-$(config_env_value "$CONFIG_ENV" GATEWAY_LISTEN)}"
      check_reinstall_listeners "${directory%/*}" "$CONFIG_ENV" "$ROOT/deploy/setjoind.service.template" || return 1
    fi
  fi
  for unit in "${SETJOIN_ALL_UNITS[@]}"; do
    feature="${SETJOIN_UNIT_FEATURE[$unit]}"
    if [ "$feature" = "meet" ] && [ "${MEET_ENABLED:-false}" != true ]; then
      continue
    fi
    if [ "$feature" = "captions" ] && [ "${MEET_CAPTIONS_ENABLED:-false}" != "true" ]; then
      continue
    fi
    template="$ROOT/deploy/${SETJOIN_UNIT_TEMPLATE[$unit]}"
    destination="${SETJOIN_UNIT_DESTINATION[$unit]}"
    renderer="${SETJOIN_UNIT_RENDERER[$unit]}"
    [ -f "$template" ] || die "required fixed unit template is missing: $template"
    "$renderer" "$template" "$destination" \
      || die "failed to render $destination — see the error above."
  done
}

# prepare_credential_migration ANCESTOR CRED_DIR CRED_FILE CONFIG_ENV RERENDER_FN ROOT_OWNER ROOT_GROUP RUNTIME_GROUP
#   The REAL legacy-migration ordering (DEPLOY-004; Astra L2-C8 impl HOLD fix).
#   The old ordering could never migrate a real legacy install: entry
#   validation demanded a root-owned ANCESTOR before the migration that
#   CREATES the credential chain, the ownership conversion only ran in the
#   late posture block, and the migration's unit re-render fired while
#   renderer inputs (SETJOIND_AUTH_ENV) were still unassigned — the real renderer
#   refuses that state. The ordering here is:
#     1. Entry validation. A credential chain that ALREADY exists must carry
#        the full root-controlled posture (validate-or-restore). A chain that
#        does NOT exist beneath a not-yet-root-controlled ancestor is the
#        PRE-SPLIT legacy state — that state IS the migration input — and is
#        accepted here (only the symlink sanity applies); the conversion in
#        step 2 re-owns the ancestor before anything is written below it.
#     2. Privileged-dir conversion FIRST: ANCESTOR → root-controlled posture,
#        so the credential file is born inside a directory the runtime
#        account cannot rename/replace.
#     3. Only then the one-way credential migration; its $rerender hook fires
#        with every renderer input already assigned by the caller (SETJOIND_AUTH_ENV
#        included — see the entry block).
#   The production literals (root/root/setjoin) live at the call sites; like
#   the guard functions above, the parameters keep this executable by the
#   unprivileged hermetic lane, which passes its own identity.
prepare_credential_migration() {
  local ancestor="$1" cred_dir="$2" cred_file="$3" config_env="$4" rerender="$5"
  local root_owner="$6" root_group="$7" runtime_group="$8" st
  if [ -e "$cred_dir" ] || [ -e "$cred_file" ]; then
    ensure_db_credentials_namespace "$ancestor" "$cred_dir" "$cred_file" \
      "$root_owner" "$root_group" "$runtime_group" || return 1
  else
    if [ -L "$ancestor" ]; then
      echo "privileged-credential namespace broken: $ancestor is a symlink — symlink plants are never trusted" >&2
      return 1
    fi
    st="$(stat -c '%U' "$ancestor" 2>/dev/null || stat -f '%Su' "$ancestor" 2>/dev/null || true)"
    if [ -d "$ancestor" ] && [ "$st" != "$root_owner" ]; then
      echo "legacy pre-split install: $ancestor is '$st'-owned — that state IS the migration input; converting it to the root-controlled credential-ancestor posture before the migration writes anything below it" >&2
    fi
  fi
  # Privileged-dir conversion — idempotent: also pins the fresh-install path
  # and re-asserts the posture the final block checks at the end of the run.
  if [ -d "$ancestor" ]; then
    chown "$root_owner:$root_group" "$ancestor" || return 1
    chmod 0755 "$ancestor" || return 1
  fi
  migrate_privileged_dsn_split "$config_env" "$cred_dir" "$cred_file" "$rerender" "$runtime_group" || return 1
}

# get_env_from FILE KEY — read a value from an arbitrary env file (empty if
# absent). get_env stays the config.env reader; get_cred_env reads the
# privileged DB credential file the same way.
get_env_from() {
  local file="$1"
  [ -f "$file" ] || { echo ""; return; }
  grep -E "^$2=" "$file" 2>/dev/null | tail -1 | cut -d= -f2- || echo ""
}
get_env() { get_env_from "$CONFIG_ENV" "$1"; }

# get_cred_env KEY — read a privileged DB tier from the credential file.
# Used ONLY for re-run recovery (owner/worker DSN defaults, worker password
# reuse); first-install generation renders the file directly, and rotation
# stays gen_or_keep/--force-asked. The namespace posture is validated at
# installer entry before any of these reads trust the file.
get_cred_env() { get_env_from "$DB_CRED_FILE" "$1"; }

# ── 0. Preconditions ────────────────────────────────────────────────────────
say "setjoin single-node install (scope: <100 users; 100+/HA → docs/guides/HA_OVERVIEW.md)"

[ "$(id -u)" = "0" ] || die "must run as root (sudo). It installs to $INSTALL_DIR and writes a systemd unit."

for tool in psql openssl curl python3 flock systemctl; do
  command -v "$tool" >/dev/null 2>&1 || die "'$tool' not found — install it first (see docs/guides/SINGLE_NODE_SETUP.md prereqs)."
done

# Serialize before looking at the installed service, credentials or ledger.
lock_installation
refuse_pending_package "$INSTALL_DIR"
[ ! -e "$INSTALL_DIR/.refresh-pending" ] && [ ! -L "$INSTALL_DIR/.refresh-pending" ] ||
  die "finish interrupted refresh with upgrade.sh recover"
[ ! -e /etc/systemd/system/setjoin-updater.service ] && [ ! -L /etc/systemd/system/setjoin-updater.service ] ||
  die "the historical updater installation is outside the supported schema lineage"
# shellcheck source=package-postinstall.sh
source "$ROOT/deploy/scripts/package-postinstall.sh"
WEB_BUILD="$ROOT/webmail/build"
MAILCTL="$ROOT/server/mailctl"
ASRBOT="$ROOT/server/asrbotd"
PACKAGE_RELEASE=""
if [ -e "$ROOT/release.json" ] || [ -L "$ROOT/release.json" ]; then
  [ "$INSTALL_DIR" = /opt/setjoin ] && [ "$DATA_DIR" = /var/lib/setjoin ] || die "package requires standard paths"
  install -d -o root -g root -m 0755 "$INSTALL_DIR" "$INSTALL_DIR/releases"
  PACKAGE_RELEASE="$(package_locked bootstrap "$ROOT")"
  ROOT="$PACKAGE_RELEASE"
  WEB_BUILD="$PACKAGE_RELEASE/webmail"
  MAILCTL="$PACKAGE_RELEASE/mailctl"
  ASRBOT="$PACKAGE_RELEASE/asrbotd"
fi
check_setjoind_layout /etc/systemd/system "$INSTALL_DIR" || die "refusing incompatible service or release layout"
check_setjoind_layout "$ROOT/deploy" "$ROOT/server" || die "refusing obsolete server inputs"
if [ -e /etc/systemd/system/setjoind.service ] || [ -e /etc/systemd/system/setjoind.socket ]; then
  check_setjoind_registration /etc/systemd/system "$INSTALL_DIR/current" || die "invalid setjoind registration"
fi
check_no_retired_acme_config "$CONFIG_ENV" || die "retired built-in ACME configuration detected"
check_setjoind_webmail "$WEB_BUILD" || die "build webmail before installing"

# Source an existing config so re-runs preserve settings/secrets.
if [ -f "$CONFIG_ENV" ]; then
  info "Found existing $CONFIG_ENV — preserving its settings and secrets (use --force to change)."
fi

# Every possible migration-time renderer input is assigned before credentials move.
SETJOIND_AUTH_ENV="$CONFIG_DIR/setjoind-auth.env"
SETJOIND_ENV="$CONFIG_DIR/setjoind.env"
MEET_ENABLED="${MEET_ENABLED:-$(get_env MEET_ENABLED)}"
MEET_ENABLED="${MEET_ENABLED:-false}"
MEET_CAPTIONS_ENABLED="${MEET_CAPTIONS_ENABLED:-$(get_env MEET_CAPTIONS_ENABLED)}"
MEET_CAPTIONS_ENABLED="${MEET_CAPTIONS_ENABLED:-false}"
case "$MEET_ENABLED:$MEET_CAPTIONS_ENABLED" in
  true:true|true:false|false:false) ;;
  *) die "Meet settings must be true or false and captions require MEET_ENABLED=true." ;;
esac
if [ "$MEET_ENABLED" != true ] && [ -e /etc/systemd/system/setjoin-sfu.service ]; then
  die "Meet units already installed. Preserve MEET_ENABLED=true or unregister the existing installation before removing sidecars."
fi
FEDERATION_ENV="$CONFIG_DIR/federation.env"
STORAGE_ENV="$CONFIG_DIR/storage.env"
TLS_ENV="$CONFIG_DIR/tls.env"
SMTP_ENV="$CONFIG_DIR/smtp.env"
if [ "$MEET_ENABLED" = true ]; then
  CONTAINER_BIN="$(detect_container_runtime)"
fi
getent group setjoin >/dev/null 2>&1 || groupadd -r setjoin
if ! prepare_credential_migration "$CONFIG_DIR" "$DB_CRED_DIR" "$DB_CRED_FILE" "$CONFIG_ENV" render_runtime_units root root setjoin; then
  die "privileged-credential entry posture/migration failed — refusing to continue (reason above). Restore the real $DB_CRED_DIR (see the .old repair convention printed above) or apply the printed split repair, then re-run."
fi

# ── 1. Core settings (prompt; default to existing config when present) ───────
say "Core settings"
DEF_HOSTNAME="$(get_env HOSTNAME)"; DEF_HOSTNAME="${DEF_HOSTNAME:-mail.example.com}"
DEF_LISTEN="$(get_env LISTEN_ADDR)"; DEF_LISTEN="${DEF_LISTEN:-:443}"
# A fresh installation uses a temporary administrator only to bootstrap a
# dedicated database. Persist the direct setjoin_owner login for later DDL.
# The RUNTIME always connects as the constrained setjoin_app /
# setjoin_worker roles derived below (native-RLS fail-closed credential shape;
# docs/guides/NATIVE_RLS_FLIP_RUNBOOK.md).
# On a re-run, prefer the persisted owner DSN (credential file first, then a
# pre-split config.env) over DB_DSN (which is the app role's DSN in the
# constrained shape).
# A recovered default IS a secret (the persisted owner DSNs carry passwords):
# DEF_*_RECOVERED marks it so the ask below redacts the default-value prompt
# (it must never echo the DSN back). A first install recovers nothing and
# shows its non-secret stock suggestion plainly.
DEF_DBDSN_RECOVERED=0
DEF_DBDSN="$(get_cred_env DB_OWNER_DSN)"
[ -n "$DEF_DBDSN" ] || DEF_DBDSN="$(get_env DB_OWNER_DSN)"
[ -n "$DEF_DBDSN" ] || DEF_DBDSN="$(get_env DB_DSN)"
if [ -n "$DEF_DBDSN" ]; then
  DEF_DBDSN_RECOVERED=1
else
  DEF_DBDSN="postgres://mail@127.0.0.1:5432/mailserver?sslmode=disable"
fi
DEF_DIRECT_RECOVERED=0
DEF_DIRECT="$(get_cred_env DB_DIRECT_OWNER_DSN)"
[ -n "$DEF_DIRECT" ] || DEF_DIRECT="$(get_env DB_DIRECT_OWNER_DSN)"
# Legacy (pre-flip) config compat: its DB_DIRECT_DSN is the owner's direct DSN
# (in the constrained shape that key holds the app role's, so skip it there).
if [ -z "$DEF_DIRECT" ]; then
  case "$(get_env DB_DIRECT_DSN)" in
    postgres://setjoin_app:*|postgres://setjoin_worker:*) : ;;
    *) DEF_DIRECT="$(get_env DB_DIRECT_DSN)" ;;
  esac
fi
if [ -n "$DEF_DIRECT" ]; then
  DEF_DIRECT_RECOVERED=1
else
  DEF_DIRECT="$DEF_DBDSN"
  DEF_DIRECT_RECOVERED="$DEF_DBDSN_RECOVERED"
fi
DEF_S3="$(get_env S3_ENDPOINT)"; DEF_S3="${DEF_S3:-127.0.0.1:9000}"

ask HOSTNAME      "Public hostname / mail domain" "$DEF_HOSTNAME"
ask LISTEN_ADDR   "HTTPS listen address"          "$DEF_LISTEN"
ask DB_DSN        "Owner/admin DB DSN (schema owner; loads + migrates the schema)" "$DEF_DBDSN" "$DEF_DBDSN_RECOVERED"
ask DB_DIRECT_DSN "Direct owner DB DSN (non-pooled; LISTEN/NOTIFY host)" "$DEF_DIRECT" "$DEF_DIRECT_RECOVERED"
ask S3_ENDPOINT   "S3 / SeaweedFS endpoint"       "$DEF_S3"

ADMIN_EMAIL="$(get_env SETJOIN_ADMIN_EMAIL)"
if [ -z "$ADMIN_EMAIL" ]; then
  ask ADMIN_EMAIL "Initial admin email" "admin@${HOSTNAME#mail.}"
  ask_secret ADMIN_PASSWORD "Initial admin password (min 12 chars)"
fi

# Parse the DB name/host/port/user out of the direct DSN for the load steps.
# Strip scheme + query; tolerate user[:pass]@host[:port]/db.
_dsn="${DB_DIRECT_DSN#postgres://}"; _dsn="${_dsn#postgresql://}"; _dsn="${_dsn%%\?*}"
DB_USERHOST="${_dsn%/*}"; DB_NAME="${_dsn##*/}"
DB_USER="${DB_USERHOST%@*}"; DB_HOSTPORT="${DB_USERHOST##*@}"
DB_USER="${DB_USER%%:*}"; [ "$DB_USER" = "$DB_HOSTPORT" ] && DB_USER="mail"
DB_HOST="${DB_HOSTPORT%%:*}"; DB_PORT="${DB_HOSTPORT##*:}"
[ "$DB_PORT" = "$DB_HOST" ] && DB_PORT="5432"
DB_HOST="${DB_HOST:-127.0.0.1}"; DB_NAME="${DB_NAME:-mailserver}"

# ── Runtime credential shape (native-RLS three-role model) ───────────────────
# Unconditional Release N+1 (#547) fail-closed posture: the gateway/authserver
# RUNTIME connects as setjoin_app (constrained by FORCE'd RLS), cross-tenant
# background jobs as setjoin_worker (BYPASSRLS), and only migrations/partition
# DDL as the owner DSN prompted above (docs/guides/NATIVE_RLS_FLIP_RUNBOOK.md).
# dsn_password <dsn> — extract the password from a user:pw@host DSN (empty if none).
dsn_password() {
  local d="${1#postgres://}"; d="${d#postgresql://}"
  case "$d" in
    *@*) d="${d%%@*}"; case "$d" in *:*) printf '%s' "${d#*:}";; esac ;;
  esac
}

# Stock Debian/Ubuntu loopback TCP uses SCRAM. When the owner DSN carries a
# password, make it available to every explicit -h/-U psql call below. Keep
# an operator-supplied PGPASSWORD when the DSN is intentionally passwordless
# (for example, a local environment that manages credentials externally).
OWNER_DB_PASSWORD="$(dsn_password "$DB_DIRECT_DSN")"
if [ -n "$OWNER_DB_PASSWORD" ]; then
  PGPASSWORD="$OWNER_DB_PASSWORD"
fi
# Re-run idempotency: reuse the app/worker passwords already persisted in the
# existing DSNs (app-role DB_DSN in config.env; the privileged worker tier in
# the credential file, preferring it over any pre-split config.env copy);
# generate fresh ones only on first install.
APP_PW=""; WORKER_PW=""
case "$(get_env DB_DSN)" in postgres://setjoin_app:*) APP_PW="$(dsn_password "$(get_env DB_DSN)")" ;; esac
_worker_dsn="$(get_cred_env DB_WORKER_DSN)"
[ -n "$_worker_dsn" ] || _worker_dsn="$(get_env DB_WORKER_DSN)"
case "$_worker_dsn" in postgres://setjoin_worker:*) WORKER_PW="$(dsn_password "$_worker_dsn")" ;; esac
[ -n "$APP_PW" ]    || { APP_PW="$(openssl rand -hex 24)";    info "setjoin_app password: generated"; }
[ -n "$WORKER_PW" ] || { WORKER_PW="$(openssl rand -hex 24)"; info "setjoin_worker password: generated"; }
# Rebuild host[:port]/db[?query] from the owner DSNs, swapping in role creds.
_pq=""; case "$DB_DSN" in *\?*) _pq="?${DB_DSN#*\?}";; esac
_ph="${DB_DSN#postgres://}"; _ph="${_ph#postgresql://}"; _ph="${_ph%%\?*}"
case "$_ph" in *@*) _ph="${_ph#*@}";; esac
_dq=""; case "$DB_DIRECT_DSN" in *\?*) _dq="?${DB_DIRECT_DSN#*\?}";; esac
RUNTIME_DB_DSN="postgres://setjoin_app:${APP_PW}@${_ph}${_pq}"
RUNTIME_WORKER_DSN="postgres://setjoin_worker:${WORKER_PW}@${_ph}${_pq}"
RUNTIME_DIRECT_DSN="postgres://setjoin_app:${APP_PW}@${DB_HOST}:${DB_PORT}/${DB_NAME}${_dq}"

[[ "$DB_NAME" =~ ^[a-zA-Z_][a-zA-Z_0-9]*$ ]] || die "invalid database name"
if [ ! -L "$INSTALL_DIR/current" ]; then
  [ "$DB_USER" != setjoin_owner ] || die "initial setup requires a temporary bootstrap administrator"
  [[ "$APP_PW" =~ ^[A-Za-z0-9._~-]+$ && "$WORKER_PW" =~ ^[A-Za-z0-9._~-]+$ ]] ||
    die "initial role passwords require URL-safe unreserved characters"
  OWNER_PW=$(openssl rand -hex 24)
  DB_DIRECT_DSN="postgres://setjoin_owner:${OWNER_PW}@${DB_HOST}:${DB_PORT}/${DB_NAME}${_dq}"
  DB_DSN="$DB_DIRECT_DSN"
else
  [ "$DB_USER" = setjoin_owner ] || die "reinstall requires the dedicated direct owner login"
fi
# Keep the bootstrap administrator out of all child environments except psql.
export -n DB_DSN DB_DIRECT_DSN
# ── 2. Build binaries if missing ─────────────────────────────────────────────
say "Binaries"
# Use the Rust artifact's canonical path. Release archives provide these
# executables directly under server/.
if [ -z "$PACKAGE_RELEASE" ] && [ ! -x "$ROOT/server/mailctl" ]; then
  command -v cargo >/dev/null 2>&1 || die "Rust mailctl missing and 'cargo' not found — use a release archive or install the Rust toolchain."
  ( cd "$ROOT/server" && cargo build --release --locked -p setjoin-mailctl )
  install -m 0755 "${CARGO_TARGET_DIR:-$ROOT/server/target}/release/mailctl" "$ROOT/server/mailctl"
fi
SETJOIND_SOURCE="$ROOT/server/setjoind"
if [ -n "$PACKAGE_RELEASE" ]; then
  SETJOIND_SOURCE="$PACKAGE_RELEASE/setjoind"
elif [ ! -x "$SETJOIND_SOURCE" ]; then
  command -v cargo >/dev/null 2>&1 || die "setjoind missing: use a release archive or install cargo"
  ( cd "$ROOT/server" && cargo build --release --locked -p setjoind )
  install -m 0755 "${CARGO_TARGET_DIR:-$ROOT/server/target}/release/setjoind" "$SETJOIND_SOURCE"
fi
if [ -L "$INSTALL_DIR/current" ]; then
  cmp -s "$RUNTIME_DIR/setjoind" "$SETJOIND_SOURCE" &&
    cmp -s "$RUNTIME_DIR/mailctl" "$MAILCTL" &&
    diff -qr "$RUNTIME_DIR/webmail" "$WEB_BUILD" >/dev/null ||
    die "reinstall requires the active release. Use a verified whole-release upgrade to replace it."
fi
if [ "$MEET_ENABLED" = true ]; then
# setjoin-sfu (LiveKit) — pinned v1.13.5 release binary, sha256-verified
# against the hard-coded checksums in lib-livekit.sh (Meet B1 Task 14 / spike
# §6.1-§6.2). Re-run safe: skipped once the version stamp matches.
command -v curl >/dev/null 2>&1 || die "'curl' not found — needed to download the LiveKit SFU binary."
install_livekit_binary "$INSTALL_DIR/bin/livekit-server"

# Meet B2 (Task 9): Valkey (the SFU<->Egress message bus, D7) + the pinned
# Egress container. Provisioned unconditionally, same posture as the SFU
# itself — feature.meet_recording (DB toggle, seeded OFF) gates actual use,
# never deploy-time provisioning.
command -v valkey-server >/dev/null 2>&1 || die "valkey-server not found — install the distro package (apt install valkey-server / dnf install valkey) and re-run."
command -v valkey-cli >/dev/null 2>&1 || die "valkey-cli not found — install the distro package (apt install valkey-server / dnf install valkey) and re-run (needed for the post-start PING health probe)."
# CONTAINER_BIN was detected once at the entry block (the migration's unit
# re-render needs it for the egress unit) — reported here, where the SFU/Egress
# provisioning that depends on it begins.
info "Container runtime: $CONTAINER_BIN"
# Digest-pinned = content-addressed: an image already present locally IS the
# pinned image, so a re-run must not depend on registry availability (on-prem
# re-runs behind flaky/offline egress — a live aliyuncs manifest 404 killed a
# re-run on the 2026-07-16 fresh-VM gate while the image sat locally).
EGRESS_IMAGE_REF="$(rewrite_pinned_image_registry "$EGRESS_IMAGE" "${SETJOIN_IMAGE_REGISTRY:-}")" \
  || die "EGRESS_IMAGE must remain digest-pinned (@sha256:...) when resolving registry override."
# shellcheck disable=SC2034  # consumed by render_egress_unit in lib-livekit.sh
EGRESS_IMAGE_REGISTRY="${SETJOIN_IMAGE_REGISTRY:-}"
if "$CONTAINER_BIN" image inspect "$EGRESS_IMAGE_REF" >/dev/null 2>&1; then
  info "Pinned Egress image already present locally (digest-addressed) — skipping pull."
else
  info "Pulling pinned Egress image $EGRESS_IMAGE_REF (digest-verified — a MITM'd registry cannot satisfy the digest)…"
  if ! "$CONTAINER_BIN" pull "$EGRESS_IMAGE_REF" >/dev/null; then
    if [ -n "$SETJOIN_IMAGE_REGISTRY" ] && "$CONTAINER_BIN" pull "$EGRESS_IMAGE" >/dev/null; then
      info "Mirror registry pull failed for $EGRESS_IMAGE_REF; fell back to canonical digest-pinned origin $EGRESS_IMAGE."
      EGRESS_IMAGE_REF="$EGRESS_IMAGE"
      # shellcheck disable=SC2034  # consumed by render_egress_unit in lib-livekit.sh
      EGRESS_IMAGE_REGISTRY=""
    else
      die "failed to pull $EGRESS_IMAGE_REF — check network access / registry credentials."
    fi
  fi
fi
fi

# Captions are optional even on installations with Meet enabled.
# Hardcoded to match setjoin-funasr.service.template's own mount source
# EXACTLY (that template does not parameterize it — the plan's own file
# spec hardcodes it too) — deliberately NOT "$DATA_DIR/funasr-models": a
# customized DATA_DIR would otherwise silently diverge from the unit's own
# unparameterized bind mount, downloading models to one path while the
# container reads from another.
FUNASR_MODELS_DIR="/var/lib/setjoin/funasr-models"
if [ "$MEET_ENABLED" = true ]; then
  ask MEET_CAPTIONS_ENABLED "Enable Meet live captions (additional pinned model and runtime)?" "$MEET_CAPTIONS_ENABLED"
fi
if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
  case "$FUNASR_IMAGE" in
    ""|*CHANGEME*) die "FUNASR_IMAGE is unpinned (CHANGEME-pin-at-deploy sentinel) in lib-livekit.sh — refusing to enable Meet captions. Pin it first, or re-run and answer 'false' to this prompt (MEET_CAPTIONS_ENABLED=false)." ;;
  esac
  # The Rust captions bot (#356; pure Rust, no libopus): staged by the release archive at
  # server/asrbotd, built from a source checkout otherwise.
  if [ ! -x "$ASRBOT" ]; then
    [ -z "$PACKAGE_RELEASE" ] || die "package does not include captions"
    command -v cargo >/dev/null 2>&1 || die "MEET_CAPTIONS_ENABLED=true but $ROOT/server/asrbotd is missing and 'cargo' not found — use a release archive or install the Rust toolchain."
    info "Building asrbotd (cargo build --release)…"
    ( cd "$ROOT/server" && CARGO_TARGET_DIR="$ROOT/server/target" cargo build --release --locked -p setjoin-asrbot )
    install -m 0755 "$ROOT/server/target/release/asrbotd" "$ROOT/server/asrbotd"
  fi
  FUNASR_IMAGE_REF="$(rewrite_pinned_image_registry "$FUNASR_IMAGE" "${SETJOIN_IMAGE_REGISTRY:-}")" \
    || die "FUNASR_IMAGE must remain digest-pinned (@sha256:...) when resolving registry override."
  # shellcheck disable=SC2034  # consumed by render_funasr_unit in lib-livekit.sh
  FUNASR_IMAGE_REGISTRY="${SETJOIN_IMAGE_REGISTRY:-}"
  if "$CONTAINER_BIN" image inspect "$FUNASR_IMAGE_REF" >/dev/null 2>&1; then
    info "Pinned FunASR image already present locally (digest-addressed) — skipping pull."
  else
    info "Pulling pinned FunASR image $FUNASR_IMAGE_REF (digest-verified)…"
    if ! "$CONTAINER_BIN" pull "$FUNASR_IMAGE_REF" >/dev/null; then
      if [ -n "$SETJOIN_IMAGE_REGISTRY" ] && "$CONTAINER_BIN" pull "$FUNASR_IMAGE" >/dev/null; then
        info "Mirror registry pull failed for $FUNASR_IMAGE_REF; fell back to canonical digest-pinned origin $FUNASR_IMAGE."
        FUNASR_IMAGE_REF="$FUNASR_IMAGE"
        # shellcheck disable=SC2034  # consumed by render_funasr_unit in lib-livekit.sh
        FUNASR_IMAGE_REGISTRY=""
      else
        die "failed to pull $FUNASR_IMAGE_REF — check network access / registry credentials."
      fi
    fi
  fi
  info "Installing the pinned FunASR streaming model (see lib-livekit.sh's honesty-ledger note — companion models are NOT pinned by this leg)…"
  install_funasr_models "$FUNASR_MODELS_DIR"
fi

# ── 3. Generate + persist secrets (idempotent: never clobber without --force) ─
say "Secrets"
gen_or_keep() { # gen_or_keep VAR generator-cmd
  local var="$1" gen="$2" existing generated
  if [ "$var" = APPROVAL_LINK_SECRET ]; then
    # Only canonical hex is rendered, so a quoted key can be kept verbatim
    # after parsing its EnvironmentFile value.
    existing=""
    env_file_try existing "$CONFIG_ENV" "$var" || [ "$?" = 1 ] || die "invalid approval link setting"
  else
    existing="$(get_env "$var")"
  fi
  # A refresh of an older install can have provisioned this key privately.
  if [ "$var" = APPROVAL_LINK_SECRET ] && [ -z "$existing" ] && [ -f "${SETJOIND_AUTH_ENV:-}" ]; then
    [ ! -L "$SETJOIND_AUTH_ENV" ] || die "unsafe private settings projection"
    existing=$(config_env_value "$SETJOIND_AUTH_ENV" "$var")
  fi
  if [ -n "$existing" ] && ! $FORCE; then
    printf -v "$var" '%s' "$existing"
    info "$var: kept existing"
  elif [ -n "$existing" ] && $FORCE; then
    if [ "$NONINTERACTIVE" = "1" ]; then
      printf -v "$var" '%s' "$existing"; info "$var: kept (non-interactive --force won't rotate silently)"
    else
      read -r -p "  Rotate $var? Existing data may become unreadable. (yes/no) [no]: " yn
      if [ "$yn" = "yes" ]; then
        generated=$(eval "$gen") && [ -n "$generated" ] || die "$var generation failed"
        printf -v "$var" '%s' "$generated"
        info "$var: ROTATED"
      else printf -v "$var" '%s' "$existing"; info "$var: kept"; fi
    fi
  else
    generated=$(eval "$gen") && [ -n "$generated" ] || die "$var generation failed"
    printf -v "$var" '%s' "$generated"
    info "$var: generated"
  fi
}
gen_or_keep DB_ENCRYPTION_KEY "openssl rand -hex 16"     # 32 hex = 16 bytes (standard profile)
gen_or_keep JWT_SECRET        "openssl rand -hex 32"
gen_or_keep APPROVAL_LINK_SECRET "openssl rand -hex 32"
# Keep the original quoting in config.env, but compare the bytes that
# env-copy will actually project into the runtime environment.
jwt_for_validation="$JWT_SECRET"
if [ "$JWT_SECRET" = "$(get_env JWT_SECRET)" ]; then
  env_file_try jwt_for_validation "$CONFIG_ENV" JWT_SECRET || die "invalid JWT setting"
fi
validate_approval_link_secret "$APPROVAL_LINK_SECRET" "$jwt_for_validation" || die "APPROVAL_LINK_SECRET must be an independent 32-byte lowercase hex key"
gen_or_keep AUDIT_HMAC_KEY     "openssl rand -hex 32"
gen_or_keep INTERNAL_API_KEY  "openssl rand -hex 32"
# One-time setup token (owner decision A3): required by the setup calls on the
# local control socket (X-Setup-Token on /setup/preflight, /setup/restore) and
# PRINTED in the end-of-install summary below. Effectively one-time: both
# endpoints refuse once the system is initialized, and the completion-state
# endpoint 404s after that. gen_or_keep keys re-run recovery off the SAME
# config.env name (SETJOIN_SETUP_TOKEN), so a re-run keeps the existing token —
# no silent rotation.
gen_or_keep SETJOIN_SETUP_TOKEN "openssl rand -hex 32"
gen_or_keep S3_ACCESS_KEY     "openssl rand -hex 16"
gen_or_keep S3_SECRET_KEY     "openssl rand -hex 24"
mkdir -p "$CONFIG_DIR"
if [ ! -f "$BACKUP_SIGNING_KEY_FILE" ]; then
  ( umask 077; key_tmp=$(mktemp "${BACKUP_SIGNING_KEY_FILE}.XXXXXX") || exit 1
    trap 'rm -f -- "$key_tmp"' EXIT
    openssl rand -hex 32 > "$key_tmp" || exit 1
    [ -s "$key_tmp" ] || exit 1
    mv -fT "$key_tmp" "$BACKUP_SIGNING_KEY_FILE" || exit 1
  ) || die "backup signing key generation failed"
  info "backup signing key: generated"
else
  [ -s "$BACKUP_SIGNING_KEY_FILE" ] || die "existing backup signing key is empty"
  info "backup signing key: kept existing"
fi
chmod 600 "$BACKUP_SIGNING_KEY_FILE"

# Privileged DB credential tier (DEPLOY-004 split, law 3): unconditionally
# renders the three privileged tiers (DB_WORKER_DSN, DB_OWNER_DSN,
# DB_DIRECT_OWNER_DSN) into $DB_CRED_FILE (0600 root:root below $DB_CRED_DIR),
# never into config.env (the account-readable config surface). A re-run lands
# here only after the entry migration has already carried any pre-split values
# over; the rebuild uses the recovered passwords, so the file's values are
# byte-stable across re-runs and --force never rotates them silently.
persist_db_credentials() {
  if [ -L "$DB_CRED_DIR" ] || [ -L "$DB_CRED_FILE" ]; then
    die "$DB_CRED_DIR or $DB_CRED_FILE is a symlink — refusing to write through it."
  fi
  [ -n "${RUNTIME_WORKER_DSN:-}" ] || die "RUNTIME_WORKER_DSN missing — refusing to render the privileged DB credential file."
  ( umask 077
    install -d -o root -g setjoin -m 0750 "$DB_CRED_DIR" || exit 1
    cred_tmp=$(mktemp "${DB_CRED_FILE}.XXXXXX") || exit 1
    trap 'rm -f -- "$cred_tmp"' EXIT
    cat > "$cred_tmp" <<ENV || exit 1
# setjoin privileged DB credential tier — generated $(date -u +%Y-%m-%dT%H:%M:%SZ) by deploy/scripts/install.sh.
# Mode 0600 root:root below the root-owned $DB_CRED_DIR — NEVER merged back
# into config.env. Renderers copy only the worker DSN into the runtime
# projections. Schema changes and reinstallation read owner credentials here.
#   - install.sh re-runs (owner/worker DSN + password recovery)
DB_WORKER_DSN=$RUNTIME_WORKER_DSN
DB_OWNER_DSN=$DB_DSN
DB_DIRECT_OWNER_DSN=$DB_DIRECT_DSN
ENV
    chmod 600 "$cred_tmp" || exit 1
    mv -fT "$cred_tmp" "$DB_CRED_FILE" || exit 1
  ) || die "failed to publish privileged DB credentials"
  chmod 0750 "$DB_CRED_DIR"
  info "Privileged DB tiers written to $DB_CRED_FILE (0600 root:root) — config.env no longer carries them."
}

# S3 admin identity — INSTALL-TIME GENERATION (med-deploy-s3-credentials-b1r2-001,
# D-MAILSERVER-DEPLOY-001). The SAME S3_ACCESS_KEY/S3_SECRET_KEY generated above
# (law 3: one secret, one generation step) are rendered into the server-side S3
# identity config the SeaweedFS deployment loads via -s3.config:
#   - single-node: $CONFIG_DIR/seaweedfs-s3.json, bind-mounted read-only into
#     the pinned container (SINGLE_NODE_SETUP.md step 3 previously made the
#     operator hand-write this file pointing at the installer keys — the
#     installer now renders it itself);
#   - HA: the deploy wizard seeds the same generated-identity contract into
#     each node's /etc/mail/seaweedfs-s3.json (internal/deploy).
# Deployment-time rejection runs BEFORE the file a deployment loads can exist:
# a well-known pair (minioadmin/minioadmin — the vendor default, which a
# pre-seeded config.env could carry in) or empty credential material refuses
# the install loud instead of booting an authenticatable-as-anyone S3 gateway.
# ROTATION: --force rotating S3_ACCESS_KEY/S3_SECRET_KEY (each asked
# individually above) rewrites this file with the new pair in the same run;
# restart the SeaweedFS container/service afterwards.
# Whole-weak-value, repeated-pattern and length admission (lib-s3-identity.sh;
# see its header for why each rule exists and how to rotate).
_s3_reason="$(s3_identity_admit "$S3_ACCESS_KEY" "$S3_SECRET_KEY")" \
  || die "$_s3_reason"
S3_IAM_FILE="$CONFIG_DIR/seaweedfs-s3.json"
( umask 077
  cat > "$S3_IAM_FILE" <<JSON
{
  "identities": [
    {
      "name": "admin",
      "credentials": [
        {"accessKey": "$S3_ACCESS_KEY", "secretKey": "$S3_SECRET_KEY"}
      ],
      "actions": ["Admin", "Read", "Write", "List", "Tagging"]
    }
  ]
}
JSON
)
chmod 600 "$S3_IAM_FILE"
info "S3 identity config: $S3_IAM_FILE (0600) — point the SeaweedFS container's -s3.config at it (SINGLE_NODE_SETUP.md step 3)."
MEET_BLOCK=""
if [ "$MEET_ENABLED" = true ]; then
  gen_or_keep LIVEKIT_API_SECRET "openssl rand -hex 32"
  LIVEKIT_API_KEY="setjoin"
  LIVEKIT_URL="ws://127.0.0.1:7880"
  gen_or_keep VALKEY_PASSWORD "openssl rand -hex 32"
  MEET_BLOCK="LIVEKIT_API_KEY=$LIVEKIT_API_KEY
LIVEKIT_API_SECRET=$LIVEKIT_API_SECRET
LIVEKIT_URL=$LIVEKIT_URL
MEET_EGRESS_ENABLED=true
VALKEY_PASSWORD=$VALKEY_PASSWORD"
fi
# Meet B3 (Task 18 pipeline-review finding 1, law 3): the asrbot control-API
# bearer secret — ONE value, generated once, written into BOTH config.env's
# ASR_TOKEN (below) and asrbot.env's ASR_TOKEN (render_asrbot_env, further
# down) in this same install run. Only generated when the optional captions
# leg is actually enabled (MEET_CAPTIONS_ENABLED, prompted in step 2 above,
# already known by this point) — an unused secret for a sidecar that was
# never installed would just be dead config.env clutter.
if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
  gen_or_keep ASR_TOKEN "openssl rand -hex 32"
fi

# ── 4. TLS: self-signed unless a cert is already present ─────────────────────
say "TLS certificate"
mkdir -p "$CERT_DIR"
TLS_CERT="$CERT_DIR/server.pem"
TLS_KEY="$CERT_DIR/server-key.pem"
if [ -f "$TLS_CERT" ] && [ -f "$TLS_KEY" ] && ! $FORCE; then
  info "Existing cert kept ($TLS_CERT)."
else
  info "Generating self-signed cert for $HOSTNAME (valid 825 days)."
  # CA:FALSE is load-bearing security, not cosmetic: `openssl req -x509` defaults
  # to CA:TRUE, and this cert gets anchored in the SYSTEM trust store below (so
  # the on-box SFU can verify the gateway's webhook TLS). A CA:TRUE anchor is a
  # box-wide sign-anything CA — a leaked $TLS_KEY (the serving key of the
  # internet-facing gateway, the most-exposed key on the host) would then be a
  # working CA trusted by every system-root verifier on the box (outbound SMTP
  # STARTTLS, LDAP/AD sync, curl/apt, egress registry pulls), turning a gateway
  # key-read into full TLS-MITM of all egress. A CA:FALSE self-signed LEAF still
  # validates when trusted directly (chain length 1; the anchor itself is not
  # subject to the CA:TRUE basic-constraints check) — the webhook plane is
  # unaffected, but a leaked key can no longer mint certs for other hosts.
  openssl req -x509 -newkey rsa:2048 -keyout "$TLS_KEY" -out "$TLS_CERT" \
    -days 825 -nodes -subj "/CN=$HOSTNAME" \
    -addext "subjectAltName=DNS:$HOSTNAME" \
    -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null
  chmod 600 "$TLS_KEY"
fi
info "For a PUBLICLY-TRUSTED cert: terminate TLS/ACME at an edge proxy (Caddy or certbot)"
info "and export PEM files via deploy/scripts/export-edge-pem.sh into /etc/mail/tls"
info "(see docs/guides/EDGE_TLS_ACME_MIGRATION.md), or drop a real cert at $TLS_CERT / $TLS_KEY."

if [ "$MEET_ENABLED" = true ]; then
# Self-signed trust for ON-BOX sidecars (Meet B1/B2): livekit-server delivers
# every webhook to https://$HOSTNAME/api/meet/webhook and verifies the cert
# against the SYSTEM trust store — an untrusted self-signed gateway cert
# silently kills the whole webhook plane (meetings never flip 'live',
# room_finished is lost to the GC belt, recording start 409s BZ200). Found
# live by the 2026-07-16 fresh-VM gate; every earlier live run was plain
# HTTP. Only a SELF-SIGNED cert (issuer == subject) is anchored — a real/
# private-CA cert must be trusted via its own CA, not pinned here. Runs
# BEFORE the systemd step so the SFU process starts with the anchor visible.
_iss="$(openssl x509 -in "$TLS_CERT" -noout -issuer 2>/dev/null)"
_sub="$(openssl x509 -in "$TLS_CERT" -noout -subject 2>/dev/null)"
if [ -n "$_sub" ] && [ "${_iss#issuer=}" = "${_sub#subject=}" ]; then
  if command -v update-ca-certificates >/dev/null 2>&1; then
    install -m 0644 "$TLS_CERT" /usr/local/share/ca-certificates/setjoind.crt
    update-ca-certificates >/dev/null 2>&1 || true
    info "Self-signed gateway cert anchored in the system trust store (the SFU's webhook sender verifies against it)."
  elif command -v update-ca-trust >/dev/null 2>&1; then
    install -m 0644 "$TLS_CERT" /etc/pki/ca-trust/source/anchors/setjoind.crt
    update-ca-trust extract >/dev/null 2>&1 || true
    info "Self-signed gateway cert anchored in the system trust store (the SFU's webhook sender verifies against it)."
  else
    info "WARN: no update-ca-certificates/update-ca-trust found — the SFU cannot verify the self-signed cert and Meet webhooks WILL fail (meetings never flip live) until the cert is trusted system-wide."
  fi
fi
fi

# ── Federation (optional, Pillar C1 Task 9 — DM federation) ─────────────────
# A configured peer listener belongs to setjoind. Peering remains gated.
say "Federation (Pillar C1 DM federation, optional)"
FEDERATION_ENABLED="$(get_env FEDERATION_ENABLED)"; FEDERATION_ENABLED="${FEDERATION_ENABLED:-false}"
ask FEDERATION_ENABLED "Enable Pillar C1 DM federation (generates s2s cert material + wires config.env — feature.federation and the admin allow-list console still separately gate actual peering)?" "$FEDERATION_ENABLED"
FEDERATION_DIR="$CONFIG_DIR/federation"
if [ "$FEDERATION_ENABLED" = "true" ]; then
  FEDERATION_LOCAL_DOMAIN="$(get_env FEDERATION_LOCAL_DOMAIN)"; FEDERATION_LOCAL_DOMAIN="${FEDERATION_LOCAL_DOMAIN:-$HOSTNAME}"
  ask FEDERATION_LOCAL_DOMAIN "Federation local domain (this org's s2s identity — the name peers dial via DNS SRV)" "$FEDERATION_LOCAL_DOMAIN"
  [ -n "$FEDERATION_LOCAL_DOMAIN" ] || die "FEDERATION_ENABLED=true requires a non-empty FEDERATION_LOCAL_DOMAIN."
  FEDERATION_LISTEN_ADDR="$(get_env FEDERATION_LISTEN_ADDR)"; FEDERATION_LISTEN_ADDR="${FEDERATION_LISTEN_ADDR:-:7443}"

  # Accept pre-supplied paths (env, or persisted from a prior run) — an
  # admin with their own CA/leaf need never touch our generator.
  FEDERATION_CERT="${FEDERATION_CERT:-$(get_env FEDERATION_CERT)}"
  FEDERATION_KEY="${FEDERATION_KEY:-$(get_env FEDERATION_KEY)}"
  if [ -n "$FEDERATION_CERT" ] && [ -n "$FEDERATION_KEY" ]; then
    info "FEDERATION_CERT/FEDERATION_KEY already set — using them as-is, skipping CA/leaf generation."
  else
    mkdir -p "$FEDERATION_DIR"
    FED_CA_CERT="$FEDERATION_DIR/ca.crt"; FED_CA_KEY="$FEDERATION_DIR/ca.key"
    FED_LEAF_CERT="$FEDERATION_DIR/leaf.crt"; FED_LEAF_KEY="$FEDERATION_DIR/leaf.key"
    if [ -f "$FED_CA_CERT" ] && [ -f "$FED_CA_KEY" ] && [ -f "$FED_LEAF_CERT" ] && [ -f "$FED_LEAF_KEY" ] && ! $FORCE; then
      info "Existing federation CA + leaf cert kept ($FEDERATION_DIR)."
    else
      # ONE step (law 3): a long-lived org CA (3650 days, CA:TRUE, never
      # leaves this host) signs an 825-day leaf for FEDERATION_LOCAL_DOMAIN.
      # The leaf is what a peer's Dial/Listen actually validates on the
      # wire; the CA cert alone (ca.crt — public, no key material) is the
      # ONLY thing ever handed to a peer org, pasted into ITS admin
      # Federation console as this org's federation_allowlist.peer_anchor
      # (Task 8) — never ca.key, never leaf.key.
      info "Generating federation CA + leaf cert for $FEDERATION_LOCAL_DOMAIN (CA 3650 days, leaf 825 days)."
      openssl req -x509 -newkey rsa:2048 -keyout "$FED_CA_KEY" -out "$FED_CA_CERT" \
        -days 3650 -nodes -subj "/CN=setjoin-federation-ca-$FEDERATION_LOCAL_DOMAIN" \
        -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
      chmod 600 "$FED_CA_KEY"
      openssl req -newkey rsa:2048 -keyout "$FED_LEAF_KEY" -out "$FEDERATION_DIR/leaf.csr" \
        -nodes -subj "/CN=$FEDERATION_LOCAL_DOMAIN" 2>/dev/null
      openssl x509 -req -in "$FEDERATION_DIR/leaf.csr" -CA "$FED_CA_CERT" -CAkey "$FED_CA_KEY" -CAcreateserial \
        -out "$FED_LEAF_CERT" -days 825 \
        -extfile <(printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE' "$FEDERATION_LOCAL_DOMAIN") 2>/dev/null
      rm -f "$FEDERATION_DIR/leaf.csr" "$FEDERATION_DIR/ca.srl"
      chmod 600 "$FED_LEAF_KEY"
    fi
    FEDERATION_CERT="$FED_LEAF_CERT"
    FEDERATION_KEY="$FED_LEAF_KEY"
  fi

  info "Anchor for peer orgs: $FEDERATION_DIR/ca.crt — paste its contents into the PEER org's admin Federation console (federation_allowlist.peer_anchor). Never share ca.key or leaf.key."
  info "Publish DNS SRV _setjoin-im._tcp.$FEDERATION_LOCAL_DOMAIN -> this host on port ${FEDERATION_LISTEN_ADDR#:} (peers discover you this way; no central directory)."
  info "Air-gapped / no-DNS peers: federation discovery is DNS SRV ONLY today (no per-peer endpoint override exists) — an air-gapped pair needs a private DNS zone (or /etc/hosts + a stub resolver) serving that SRV record for each peer."
  info "Open ${FEDERATION_LISTEN_ADDR#:}/tcp on this host's firewall for inbound s2s (peer-to-peer only — never expose it the way :443 is exposed)."
  info "feature.federation ships seeded OFF and the allow-list starts empty — nothing federates until an admin flips the toggle AND allow-lists a peer (admin Federation console, federation.manage permission)."
fi

# ── Pgpool-II failover leg (optional — the 3-node HA track) ─────────────────
# UNLIKE the single-node services above, remote PostgreSQL failover belongs to
# the HA track: pgpool's failover_command delegates to /etc/pgpool2/failover.sh
# (deploy/failover.sh.template — reviewed, strict host-identity policy: pinned
# known_hosts, no interactive prompts) and that script's SSH client trusts ONLY
# peer host keys pre-provisioned in /etc/pgpool2/known_hosts. This installer
# has NO HA node inventory (it is the single-node installer; the wizard's
# DeploymentState.Nodes is the HA inventory and provisions the same files from
# its pinned host key), so the trust anchor is built ONLY from operator-verified
# input, and everything fails closed:
#   - peer keys supplied as a pre-verified known_hosts file (PGPOOL_KNOWN_HOSTS)
#     are validated strictly (line shape, key type, no wildcards/markers, and a
#     whole-file ssh-keygen parse) before anything is installed;
#   - peer hostnames (PGPOOL_PEERS / interactive) are ssh-keyscan'd, their
#     fingerprints DISPLAYED for out-of-band verification, and installed only
#     after an explicit interactive confirmation — NONINTERACTIVE runs refuse
#     to install scan output no human verified;
#   - no verified input → no known_hosts → remote failover fails closed (by
#     the script's own StrictHostKeyChecking=yes policy) until it exists.
# Install-contract decision that stays open: scanning is provisioning-time
# trust establishment with operator verification; TOFU at FAILOVER time remains
# deliberately rejected.
say "Pgpool-II failover (HA, optional)"
HA_FAILOVER_ENABLED="$(get_env HA_FAILOVER_ENABLED)"; HA_FAILOVER_ENABLED="${HA_FAILOVER_ENABLED:-false}"
ask HA_FAILOVER_ENABLED "Provision the Pgpool-II failover leg (installs /etc/pgpool2/failover.sh 0700 + /etc/pgpool2/known_hosts from operator-verified peer host keys; for the 3-node HA track)?" "$HA_FAILOVER_ENABLED"
PGPOOL_DIR="/etc/pgpool2"

# validate_known_hosts_file <candidate-file> — fail-closed gate for candidate
# known_hosts content. Rejects (loudly, naming the reason): empty input,
# @cert-authority/@revoked marker lines, wildcard/negated host patterns, host
# fields with empty comma-elements, unsupported key types, malformed key
# blobs, and any input ssh-keygen cannot fully parse. Only strict
# host-pattern public-key entries survive.
validate_known_hosts_file() {
  local f="$1" line host rest keytype blob elem
  [ -s "$f" ] || { echo "candidate known_hosts is empty" >&2; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    case "$line" in \#*) continue ;; esac
    case "$line" in
      @*) echo "marker lines (@cert-authority/@revoked) are not accepted: $line" >&2; return 1 ;;
    esac
    host="${line%% *}"; rest="${line#* }"; blob="${rest#* }"
    keytype="${rest%% *}"
    [ -n "$rest" ] && [ "$rest" != "$line" ] || { echo "entry is not a 'host keytype blob' line: $line" >&2; return 1; }
    case "$host" in
      *\**|*\?*) echo "wildcard host patterns are not accepted: $host" >&2; return 1 ;;
      !*|*,!*) echo "negated host patterns are not accepted: $host" >&2; return 1 ;;
    esac
    IFS=',' read -r -a _kh_hosts <<< "$host"
    for elem in "${_kh_hosts[@]}"; do
      case "$elem" in
        ""|*\**|*\?*|!*) echo "wildcard/empty host pattern element is not accepted: $elem (in $host)" >&2; return 1 ;;
      esac
    done
    case "$keytype" in
      ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) ;;
      *) echo "unsupported key type: $keytype" >&2; return 1 ;;
    esac
    blob="${blob%% *}"
    case "$blob" in
      ""|*[!A-Za-z0-9+/=]*) echo "malformed key blob for host $host" >&2; return 1 ;;
    esac
  done < "$f"
  # Whole-file parse: ssh-keygen must validate EVERY entry (bit lengths out)
  # or the candidate is not known_hosts content.
  ssh-keygen -lf "$f" >/dev/null 2>&1 || { echo "ssh-keygen cannot validate the candidate known_hosts content" >&2; return 1; }
  return 0
}

if [ "$HA_FAILOVER_ENABLED" = "true" ]; then
  # 1. The reviewed failover script itself — installed from the repository
  #    template (0700, root-owned), never a hand-edit. It is static (no
  #    {{ PLACEHOLDER }} render), but a syntax-broken template must refuse
  #    the install instead of shipping a failover path that cannot run.
  FAILOVER_TEMPLATE="$ROOT/deploy/failover.sh.template"
  [ -f "$FAILOVER_TEMPLATE" ] || die "failover.sh template missing: $FAILOVER_TEMPLATE"
  bash -n "$FAILOVER_TEMPLATE" || die "$FAILOVER_TEMPLATE is not bash-clean — refusing to install it."
  install -d -o root -g root -m 0755 "$PGPOOL_DIR"
  install -o root -g root -m 0700 "$FAILOVER_TEMPLATE" "$PGPOOL_DIR/failover.sh"
  info "Installed $PGPOOL_DIR/failover.sh (0700 root:root) from the reviewed template."

  # 2. The trust anchor — ONLY from operator-verified input (fail closed).
  PGPOOL_KNOWN_HOSTS_INPUT="${PGPOOL_KNOWN_HOSTS:-}"
  if [ -n "$PGPOOL_KNOWN_HOSTS_INPUT" ]; then
    [ -f "$PGPOOL_KNOWN_HOSTS_INPUT" ] || die "PGPOOL_KNOWN_HOSTS=$PGPOOL_KNOWN_HOSTS_INPUT does not exist."
    validate_known_hosts_file "$PGPOOL_KNOWN_HOSTS_INPUT" \
      || die "PGPOOL_KNOWN_HOSTS failed strict validation — refusing to write $PGPOOL_DIR/known_hosts from unverified input (fix the file and re-run)."
    install -o root -g root -m 0644 "$PGPOOL_KNOWN_HOSTS_INPUT" "$PGPOOL_DIR/known_hosts"
    info "Installed $PGPOOL_DIR/known_hosts (0644 root:root) from operator-verified input."
  else
    PGPOOL_PEERS="${PGPOOL_PEERS:-$(get_env PGPOOL_PEERS)}"
    ask PGPOOL_PEERS "HA peer node hostnames (comma/space separated; keys are scanned and their fingerprints shown for YOUR out-of-band verification)" "$PGPOOL_PEERS"
    if [ -n "$PGPOOL_PEERS" ]; then
      command -v ssh-keyscan >/dev/null 2>&1 || die "ssh-keyscan not found — install the openssh-client tools, or pre-verify keys and re-run with PGPOOL_KNOWN_HOSTS=<file>."
      _kh_scan="$(mktemp "${TMPDIR:-/tmp}/setjoin-pgpool-kh.XXXXXX")"
      for _peer in $(printf '%s' "$PGPOOL_PEERS" | tr ',' ' '); do
        [ -n "$_peer" ] || continue
        case "$_peer" in
          -*|*[!A-Za-z0-9._-]*)
            rm -f "$_kh_scan"
            die "peer token '$_peer' is not a hostname/address — refusing to scan (fail closed)." ;;
        esac
        ssh-keyscan -t ed25519,ecdsa,rsa "$_peer" >> "$_kh_scan" 2>/dev/null \
          || die "ssh-keyscan failed for $_peer — verify the hostname, or pre-verify keys and re-run with PGPOOL_KNOWN_HOSTS=<file>."
      done
      validate_known_hosts_file "$_kh_scan" \
        || { rm -f "$_kh_scan"; die "scanned peer keys failed strict validation — refusing to write $PGPOOL_DIR/known_hosts from unverified input."; }
      if [ "$NONINTERACTIVE" = "1" ]; then
        rm -f "$_kh_scan"
        die "NONINTERACTIVE runs cannot verify scanned host keys — no human saw these fingerprints. Pre-verify the keys out-of-band and re-run with PGPOOL_KNOWN_HOSTS=<file> (fail closed)."
      fi
      info "Scanned peer host key fingerprints (verify these out-of-band — phone/video/panic-channel — before confirming):"
      ssh-keygen -lf "$_kh_scan" || true
      read -r -p "  Are ALL of these fingerprints verified as the real peers' keys? Type 'verified': " _kh_confirm
      if [ "$_kh_confirm" != "verified" ]; then
        rm -f "$_kh_scan"
        die "host keys not verified — refusing to write $PGPOOL_DIR/known_hosts (fail closed). Re-run after verifying, or pass PGPOOL_KNOWN_HOSTS=<file>."
      fi
      install -o root -g root -m 0644 "$_kh_scan" "$PGPOOL_DIR/known_hosts"
      rm -f "$_kh_scan"
      info "Installed $PGPOOL_DIR/known_hosts (0644 root:root) from fingerprint-verified scan input."
    else
      info "No peer host keys supplied — $PGPOOL_DIR/known_hosts NOT written."
      info "Remote failover FAILS CLOSED (the script pins StrictHostKeyChecking=yes to that anchor) until it exists."
      info "Provide it: re-run and answer with peers, or PGPOOL_KNOWN_HOSTS=<verified known_hosts file> sudo bash $0."
    fi
  fi
  info "The failover script logs to /var/log/pgpool/failover.log; pgpool invokes it via failover_command = '/etc/pgpool2/failover.sh %d %P %H %R'."
else
  info "Pgpool-II failover leg not enabled (re-run and answer yes to the HA_FAILOVER_ENABLED prompt, HA guide: docs/guides/HA_OVERVIEW.md)."
fi

# ── 5. Database: create + load baseline + forward migrations + reducers ──────
say "Database ($DB_NAME on $DB_HOST:$DB_PORT as $DB_USER)"
export PGCONNECT_TIMEOUT=5 PGPASSWORD
psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d postgres -tAc 'SELECT 1' >/dev/null 2>&1 \
  || die "cannot reach Postgres at $DB_HOST:$DB_PORT as $DB_USER. Start it and create the role first. (Stock Debian/Ubuntu pg_hba.conf uses scram-sha-256 on 127.0.0.1 — a passwordless role/DSN cannot authenticate; see SINGLE_NODE_SETUP.md step 2 for the password or loopback-trust options.)"

# Wave 1.9 (#547): fail-closed CVE-2026-14666 PostgreSQL version floor preflight
# (requires >= 17.11 or >= 18.6; refuses < 17.11 and 18.0-18.5).
PG_VER_NUM="$(psql -X -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d postgres -tAc 'SHOW server_version_num')"
[[ "$PG_VER_NUM" =~ ^[0-9]+$ ]] || die "cannot determine PostgreSQL version"
if [ -n "$PG_VER_NUM" ]; then
  if ! { { [ "$PG_VER_NUM" -ge 170011 ] && [ "$PG_VER_NUM" -lt 180000 ]; } || [ "$PG_VER_NUM" -ge 180006 ]; }; then
    die "PostgreSQL server_version_num=$PG_VER_NUM is vulnerable to CVE-2026-14666 (RLS + prepared statements); upgrade PostgreSQL to >= 17.11 or >= 18.6 before installing."
  fi
fi

bootstrap_expected=()
if [ ! -L "$INSTALL_DIR/current" ]; then
  if [ -n "$PACKAGE_RELEASE" ]; then
    package_locked verify-files "$PACKAGE_RELEASE"
  fi
  # The SQL is a matched tree because V001 includes canonical reducer files.
  # Reject indirection before either script-relative bootstrap or full replay.
  python3 -I - "$ROOT" <<'PYSQL'
import os
from pathlib import Path
import re
import stat
import sys

root = Path(sys.argv[1])
sql = root / "sql"
baseline = sql / "dbschema/V001__baseline.sql"
reducers = sql / "reducers"


def fail(path):
    raise SystemExit(f"unsafe schema or reducer input: {path}")


def checked(path, directory=False):
    try:
        info = path.lstat()
    except OSError:
        fail(path)
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            fail(path)
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        fail(path)


for tree in (sql, baseline.parent, reducers):
    checked(tree, directory=True)
if root.resolve() != root:
    fail(root)
for tree in (baseline.parent, reducers):
    for directory, folders, files in os.walk(tree):
        for folder in folders:
            checked(Path(directory) / folder, directory=True)
        for name in files:
            checked(Path(directory) / name)
checked(baseline)
for line in baseline.read_text(encoding="utf-8").splitlines():
    if not line.lstrip().startswith("\\"):
        continue
    if line == r"\." or re.fullmatch(r"\\(?:un)?restrict [A-Za-z0-9]+", line):
        continue
    match = re.fullmatch(r"\\ir \.\./reducers/([A-Za-z0-9_]+\.sql)", line)
    if match is None:
        fail(baseline)
    checked(reducers / match[1])
PYSQL
  bootstrap_args=()
  version=0
  migration_files="$(find "$ROOT/sql/dbschema" -maxdepth 1 -name 'V*.sql' -printf '%f\n' | LC_ALL=C sort -V)"
  [ -n "$migration_files" ] || die "missing canonical baseline"
  while IFS= read -r sql; do
    [[ "$sql" =~ ^V([0-9]{1,10})__[A-Za-z0-9_]+\.sql$ ]] || die "invalid migration filename"
    number=$((10#${BASH_REMATCH[1]}))
    ((number == ++version)) || die "migration catalog is not contiguous"
    if ((number == 1)); then
      [ "$sql" = V001__baseline.sql ] || die "missing canonical baseline"
    else
      bootstrap_args+=(-c 'BEGIN;')
    fi
    bootstrap_args+=(-f "$ROOT/sql/dbschema/$sql" -c 'RESET ALL;')
    if ((number == 1)); then
      bootstrap_args+=(-c "DO \$\$ BEGIN
        IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class') IS DISTINCT FROM 'setjoin.schema.v1.771'
        THEN RAISE EXCEPTION 'unsupported bootstrap schema generation'; END IF;
      END \$\$;")
    fi
    if [ -n "$PACKAGE_RELEASE" ]; then
      release="${PACKAGE_RELEASE##*/}"
      hash=$(sha256sum "$ROOT/sql/dbschema/$sql")
      bootstrap_args+=(-c "INSERT INTO public.schema_migration_evidence
        (schema_version, release_id, manifest_digest, migration_id, migration_sha256)
        VALUES ($number, '${release%-*}', '${release##*-}', '$sql', '${hash%% *}');")
      printf -v row '%s\t%s\t%s\t%s\t%s' "$number" "${release%-*}" "${release##*-}" "$sql" "${hash%% *}"
      bootstrap_expected+=("$row")
    fi
    bootstrap_args+=(-c 'COMMIT;')
  done <<<"$migration_files"

  admin=(psql -Xw -v ON_ERROR_STOP=1 -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER")
  exists="$("${admin[@]}" -d postgres -tAc "SELECT count(*) FROM pg_database WHERE datname='$DB_NAME'")"
  if [ "$exists" = 0 ]; then
    "${admin[@]}" -d postgres -c "CREATE DATABASE \"$DB_NAME\" TEMPLATE template0"
  fi
  [ "$("${admin[@]}" -d "$DB_NAME" -tAc "SELECT count(*) FROM pg_roles WHERE rolname IN ('setjoin_owner','setjoin_app','setjoin_worker')")" = 0 ] ||
    die "fresh installation requires a dedicated cluster without existing Setjoin roles"
  # The development and release baseline both need the pgtap extension.
  # Install the version-matched package where apt is available.
  if ! psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -tAc \
       "SELECT 1 FROM pg_available_extensions WHERE name='pgtap'" | grep -q 1; then
    PG_MAJOR="$(psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -tAc 'SHOW server_version_num' | tr -d '[:space:]')"
    PG_MAJOR=$((PG_MAJOR / 10000))
    if command -v apt-get >/dev/null 2>&1; then
      info "pgtap extension not available — installing postgresql-$PG_MAJOR-pgtap via apt."
      DEBIAN_FRONTEND=noninteractive apt-get install -y "postgresql-$PG_MAJOR-pgtap" \
        || die "could not install postgresql-$PG_MAJOR-pgtap. Install the pgTAP package for PostgreSQL $PG_MAJOR on this host, then re-run (the schema baseline does CREATE EXTENSION pgtap)."
      psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -tAc \
        "SELECT 1 FROM pg_available_extensions WHERE name='pgtap'" | grep -q 1 \
        || die "postgresql-$PG_MAJOR-pgtap installed but the 'pgtap' extension is still not visible to the server — is the DSN pointing at a different Postgres host than this machine?"
    else
      die "the 'pgtap' extension is not available on the PostgreSQL server (needed by V001__baseline.sql). Install the pgTAP package for PostgreSQL $PG_MAJOR (Debian/Ubuntu: postgresql-$PG_MAJOR-pgtap; RHEL: pgtap_$PG_MAJOR; or from source: https://pgtap.org), then re-run."
    fi
  fi
  # Preserve the newly generated owner before the first role DDL. A failed
  # connection, role check or extension check leaves the preseed usable.
  persist_db_credentials
  info "Loading the pristine database catalog from its verified SQL files"
  # The session gate spans all files. The baseline, owner roles and V001
  # evidence commit together. Forward migrations each use a caller transaction.
  "${admin[@]}" -d "$DB_NAME" -q \
    -f <(cat <<'SQL'
DO $fresh$
BEGIN
    IF NOT pg_try_advisory_lock(21322,21840)
       OR EXISTS (SELECT FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname NOT IN ('public','information_schema'))
       OR EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
       OR EXISTS (SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
       OR EXISTS (SELECT FROM pg_type WHERE typnamespace='public'::regnamespace)
       OR EXISTS (SELECT FROM pg_extension WHERE extname <> 'plpgsql')
    THEN RAISE EXCEPTION 'bootstrap requires a pristine, dedicated database'; END IF;
END
$fresh$;
SQL
    ) \
    -c 'BEGIN;' -f "$ROOT/scripts/provision-roles.sql" \
    -f <(cat <<SQL
ALTER ROLE setjoin_owner WITH LOGIN PASSWORD '$OWNER_PW';
ALTER ROLE setjoin_app WITH LOGIN PASSWORD '$APP_PW';
ALTER ROLE setjoin_worker WITH LOGIN PASSWORD '$WORKER_PW';
ALTER DATABASE "$DB_NAME" OWNER TO setjoin_owner;
SQL
    ) \
    "${bootstrap_args[@]}" \
    -f "$ROOT/scripts/provision-roles.sql" -f <(cat <<'SQL'
DO $bootstrap$
DECLARE
    object record;
BEGIN
    IF EXISTS (SELECT FROM public.users)
       OR NOT EXISTS (SELECT FROM pg_database WHERE datname=current_database()
          AND datdba='setjoin_owner'::regrole)
    THEN RAISE EXCEPTION 'bootstrap must be a fresh owner database';
    END IF;
    FOR object IN
        SELECT c.oid::regclass AS name,
          CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'
              WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END AS kind
        FROM pg_catalog.pg_class c
        WHERE c.relnamespace='public'::regnamespace
          AND c.relowner=current_user::regrole
          AND c.relkind IN ('p','r','v','m','S')
          AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid='pg_class'::regclass
               AND d.objid=c.oid AND (d.deptype='e' OR (c.relkind='S' AND d.deptype IN ('a','i'))))
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO setjoin_owner', object.kind, object.name);
    END LOOP;
    FOR object IN
        SELECT p.oid::regprocedure AS name FROM pg_catalog.pg_proc p
        WHERE p.pronamespace='public'::regnamespace
          AND p.proowner=current_user::regrole
          AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid='pg_proc'::regclass
               AND d.objid=p.oid AND d.deptype='e')
    LOOP
        EXECUTE format('ALTER ROUTINE %s OWNER TO setjoin_owner', object.name);
    END LOOP;
    FOR object IN
        SELECT t.oid::regtype AS name FROM pg_catalog.pg_type t
        WHERE t.typnamespace='public'::regnamespace AND t.typowner=current_user::regrole
          AND (t.typtype IN ('e','d','r') OR t.typrelid IN (SELECT oid FROM pg_class WHERE relkind='c'))
          AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid='pg_type'::regclass
               AND d.objid=t.oid AND d.deptype='e')
    LOOP
        EXECUTE format('ALTER TYPE %s OWNER TO setjoin_owner', object.name);
    END LOOP;
END
$bootstrap$;
SQL
    ) >/dev/null
  DB_USER=setjoin_owner
  export PGPASSWORD="$OWNER_PW"
  unset OWNER_PW OWNER_DB_PASSWORD DEF_DBDSN DEF_DIRECT
fi

# The CLI checks the exact embedded ledger and repairs grants before reload.
# Reinstalls never run an unsigned migration against an older database.
export DB_DIRECT_OWNER_DSN="$DB_DIRECT_DSN" DB_OWNER_DSN="$DB_DIRECT_DSN"
if [ -n "$PACKAGE_RELEASE" ]; then
  "$MAILCTL" schema apply --yes
else
  "$ROOT/server/mailctl" schema apply --yes
fi
unset DB_DIRECT_OWNER_DSN DB_OWNER_DSN
if [[ -v 'bootstrap_expected[0]' ]]; then
  bootstrap_observed="$(psql -Xw -v ON_ERROR_STOP=1 -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
    -At -F $'\t' -c 'SELECT schema_version, release_id, manifest_digest, migration_id, migration_sha256
      FROM public.schema_migration_evidence ORDER BY schema_version')"
  [ "$bootstrap_observed" = "$(printf '%s\n' "${bootstrap_expected[@]}")" ] ||
    die "fresh release migration evidence differs from the verified package"
fi

# One call: the loader iterates to a fixed point internally, so forward refs
# resolve without a second invocation. (The old double-run also happened to
# resolve a mailserver→authserver cross-set forward ref; none exist, and one
# would now fail loudly here instead — the loud failure is the intent.)
info "Loading PL/pgSQL reducers (fixed-point iteration resolves forward refs)."
(
  # Give the worker CREATE only for each reducer ownership handoff. Restore
  # its original privilege in the same transaction, even on a failed pass.
  psql() {
    command psql -X -1 -c "SELECT set_config('setjoin.had_create',has_schema_privilege('setjoin_worker','public','CREATE')::text,true)" \
      -c 'GRANT CREATE ON SCHEMA public TO setjoin_worker' "$@" \
      -c "DO \$\$ BEGIN IF NOT current_setting('setjoin.had_create')::boolean THEN REVOKE CREATE ON SCHEMA public FROM setjoin_worker; END IF; END \$\$"
  }
  export -f psql
  REDUCERS_ROOT="$ROOT" DB_NAME="$DB_NAME" DB_HOST="$DB_HOST" DB_PORT="$DB_PORT" DB_USER="$DB_USER" \
    bash "$ROOT/scripts/reload-reducers.sh" >/dev/null
) || die "reducer load failed"

# Wave 1.9 (#547): verify/repair ARCH-018 scope-helper ownership and run
# fail-closed native-RLS + CVE-2026-14666 preflight via the matching mailctl binary.
info "Verifying native-RLS roles, grants, and ARCH-018 scope helpers via mailctl."
DB_DIRECT_OWNER_DSN="$DB_DIRECT_DSN" DB_OWNER_DSN="$DB_DIRECT_DSN" \
  "$MAILCTL" schema provision-roles --yes >/dev/null \
  || die "mailctl schema provision-roles failed — inspect role/grant posture and re-run."
_preflight_rc=0
_preflight_owner_dsn="$DB_DIRECT_DSN"
DB_DIRECT_OWNER_DSN="$DB_DIRECT_DSN" DB_OWNER_DSN="$_preflight_owner_dsn" \
  DB_DSN="$RUNTIME_DB_DSN" DB_WORKER_DSN="$RUNTIME_WORKER_DSN" \
  "$MAILCTL" schema preflight || _preflight_rc=$?
unset _preflight_owner_dsn
if [ "$_preflight_rc" -ne 0 ]; then
  die "mailctl schema preflight failed (exit $_preflight_rc) — refusing to continue."
fi

if [ -L "$INSTALL_DIR/current" ]; then persist_db_credentials; fi

# Dedicated Ed25519 continuity key. It is deliberately separate from JWT,
# release, entitlement, organization, and recovery-set keys. Re-runs preserve
# it so native rollback witnesses remain verifiable across ordinary upgrades.
# Create the runtime identity before the first file is assigned to its group.
# Keep the group explicit: relying on distro-specific user-private-group
# defaults made clean Ubuntu installs fail at the chown below.
id -u setjoin >/dev/null 2>&1 || useradd -r -g setjoin -s /bin/false -d "$INSTALL_DIR" setjoin
CONTINUITY_SIGNING_KEY_FILE="${CONTINUITY_SIGNING_KEY_FILE:-$CONFIG_DIR/continuity-signing-key.pem}"
if [ ! -e "$CONTINUITY_SIGNING_KEY_FILE" ]; then
  ( umask 077; openssl genpkey -algorithm ED25519 -out "$CONTINUITY_SIGNING_KEY_FILE" )
fi
chown root:setjoin "$CONTINUITY_SIGNING_KEY_FILE"
chmod 0640 "$CONTINUITY_SIGNING_KEY_FILE"

# Invitation links always use the external HTTPS origin.
# hostname on first install and preserve any explicit operator override on
# re-runs. Without this row Guest provisioning commits nothing and returns 500
# at the invite-preparation boundary.
psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
  -v ON_ERROR_STOP=1 -v public_url="https://$HOSTNAME" <<'SQL' >/dev/null
INSERT INTO public.system_config (key, value, encrypted, updated_at)
VALUES ('authserver.public_url', to_jsonb(:'public_url'::text), FALSE, now())
ON CONFLICT (key) DO NOTHING;
SQL
unset PGPASSWORD
info "Database ready."

# ── 6. Write config.env + install binaries/webmail ───────────────────────────
say "Config + install"
# Meet may be disabled. The service must traverse this root even when no
# sidecar staged a binary here and the caller has a private umask.
install -d -o root -g root -m 0755 "$INSTALL_DIR"
install -d -o root -g root -m 0755 "$DATA_DIR" "$INSTALL_DIR/releases"
install -d -o setjoin -g setjoin -m 0700 "$DATA_DIR/backups" "$DATA_DIR/updates"
install -d -o root -g root -m 0755 /usr/local/sbin /usr/local/lib/setjoin
install -o root -g root -m 0755 \
  "$ROOT/deploy/scripts/setjoin-lifecycle.sh" /usr/local/sbin/setjoinctl
install -o root -g root -m 0644 \
  "$ROOT/deploy/generated/unit-catalog.sh" /usr/local/lib/setjoin/unit-catalog.sh
install -o root -g root -m 0755 "$ROOT/deploy/scripts/package-postinstall.sh" /usr/local/lib/setjoin/package-postinstall.sh
install -o root -g root -m 0644 "$ROOT/deploy/scripts/lib-activation.py" /usr/local/lib/setjoin/lib-activation.py
if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
  mkdir -p "$INSTALL_DIR/bin"
  install -m 0755 "$ASRBOT" "$INSTALL_DIR/bin/asrbotd"
fi
if [ ! -L "$INSTALL_DIR/current" ]; then
  if [ -z "$PACKAGE_RELEASE" ]; then
    # Development builds have no signed release metadata. Write bootstrap.json
    # for development recovery with this schema generation.
    (
      generation=$(mktemp -d "$INSTALL_DIR/releases/.bootstrap.XXXXXXXX")
      trap 'rm -rf -- "$generation"' EXIT
      install -m 0755 "$ROOT/server/mailctl" "$generation/mailctl"
      install -o root -g root -m 0755 "$SETJOIND_SOURCE" "$generation/setjoind"
      cp -R "$WEB_BUILD" "$generation/webmail"
      bootstrap_schema=$(printf '%s\n' "$ROOT"/sql/dbschema/V*__*.sql | sed -n 's#.*/V0*\([0-9][0-9]*\)__.*#\1#p' | sort -n | tail -n 1)
      [[ "$bootstrap_schema" =~ ^[1-9][0-9]*$ ]] || die "cannot determine bootstrap schema version"
      printf '{"format":"setjoin.bootstrap.v2","schemaVersion":%s}\n' "$bootstrap_schema" >"$generation/bootstrap.json"
      ! find "$generation" -type l -print -quit | grep -q . || die "symlink in development build"
      chown -R root:root "$generation"
      chmod -R u=rwX,go=rX "$generation"
      id=$(cd "$generation" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
      dest="$INSTALL_DIR/releases/bootstrap-${id%% *}"
      sync -f "$generation"
      mv -T "$generation" "$dest"
      ln -s "releases/${dest##*/}" "$INSTALL_DIR/current"
      sync -f "$INSTALL_DIR"
    )
  else
    ln -s "releases/${PACKAGE_RELEASE##*/}" "$INSTALL_DIR/current"
    sync -f "$INSTALL_DIR"
  fi
fi

if [ ! -e /usr/local/bin/mailctl ] && [ ! -L /usr/local/bin/mailctl ]; then
  install -d -o root -g root -m 0755 /usr/local/bin
  ln -s "$RUNTIME_DIR/mailctl" /usr/local/bin/mailctl
fi

# ASR block for config.env: ASR_URL is written ONLY when the (optional)
# captions leg was actually provisioned — an unconditional ASR_URL would
# point the gateway's CaptionsController/health probe at a sidecar pair
# that was never installed, misreporting "asr" as persistently down instead
# of correctly absent (config.go's Configured()-by-non-empty-string gate).
if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
  ASR_BLOCK="
# setjoin Meet B3 (captions — setjoin-asr-bot + setjoin-funasr, Task 16).
# feature.meet_captions (DB toggle, seeded OFF) still separately gates the
# start route; this just wires the sidecar the same way LIVEKIT_URL does
# for the SFU. ASR_TOKEN is the SAME value rendered into asrbot.env below
# (law 3) — the gateway sends it as an Authorization: Bearer header on
# every /start, /stop and /status call (mailserver/internal/meet/
# captions.go's newRequest, the B3 Task 18 pipeline-review finding-1
# follow-up, landed).
ASR_URL=http://127.0.0.1:7890
ASR_TOKEN=$ASR_TOKEN"
else
  ASR_BLOCK=""
fi

# Federation block for config.env (Pillar C1 Task 9): written ONLY when the
# optional leg was actually enabled — an unconditional (empty) block would
# be harmless to the static gate (all three must be non-empty to construct
# federation.Service) but would clutter every install's config.env with
# dead FEDERATION_* lines for a feature almost nobody turns on.
if [ "$FEDERATION_ENABLED" = "true" ]; then
  FEDERATION_BLOCK="
# setjoin Pillar C1 DM federation (feature.federation DB toggle, seeded OFF,
# gates actual peering; the admin allow-list console gates per-peer — this
# just wires the box to be ABLE to federate). FEDERATION_LOCAL_DOMAIN/_CERT/
# _KEY gate the native federation listener. All three non-empty
# constructs+starts federation.Service, absent means no Service at all.
FEDERATION_LOCAL_DOMAIN=$FEDERATION_LOCAL_DOMAIN
FEDERATION_LISTEN_ADDR=$FEDERATION_LISTEN_ADDR
FEDERATION_CERT=$FEDERATION_CERT
FEDERATION_KEY=$FEDERATION_KEY"
else
  FEDERATION_BLOCK=""
fi

# DSN block for config.env: unconditionally constrained three-role shape
# (Release N+1 #547). The PRIVILEGED tiers are NOT rendered here: they live
# only in the root-owned credential file (DEPLOY-004) and reach the units
# through their own EnvironmentFile=.
DSN_BLOCK="# Native-RLS constrained runtime (docs/guides/NATIVE_RLS_FLIP_RUNBOOK.md):
# app role for tenant traffic; worker (BYPASSRLS) for cross-tenant jobs and
# owner for migrations/partition DDL — ONLY the app-role DSN is rendered here:
# DB_WORKER_DSN / DB_OWNER_DSN / DB_DIRECT_OWNER_DSN live exclusively in
# $DB_CRED_FILE (0600 root:root, below the root-owned $DB_CRED_DIR) and reach
# the units through their own EnvironmentFile= line.
DB_DSN=$RUNTIME_DB_DSN
DB_DIRECT_DSN=$RUNTIME_DIRECT_DSN"

# Persist SFU network-discovery choices so an idempotent re-run does not
# silently revert a private/LAN deployment from use_external_ip=false back to
# the internet-facing default. Environment values win on an intentional
# change; otherwise reuse config.env, then fall back to documented defaults.
RTC_PORT_START="${RTC_PORT_START:-$(get_env RTC_PORT_START)}"
RTC_PORT_START="${RTC_PORT_START:-50000}"
RTC_PORT_END="${RTC_PORT_END:-$(get_env RTC_PORT_END)}"
RTC_PORT_END="${RTC_PORT_END:-60000}"
USE_EXTERNAL_IP="${USE_EXTERNAL_IP:-$(get_env USE_EXTERNAL_IP)}"
USE_EXTERNAL_IP="${USE_EXTERNAL_IP:-true}"
case "$USE_EXTERNAL_IP" in
  true|false) ;;
  *) die "USE_EXTERNAL_IP must be true or false (got '$USE_EXTERNAL_IP')." ;;
esac

# The federation reaper and local setup control socket run independently of peering.
RUST_WORKERS_ON="${RUST_WORKERS_ON:-$(config_env_value "$CONFIG_ENV" RUST_WORKERS_ON)}"
case ",$RUST_WORKERS_ON," in
  *,federation-residue-reap,*) ;;
  *) RUST_WORKERS_ON="${RUST_WORKERS_ON:+$RUST_WORKERS_ON,}federation-residue-reap" ;;
esac
case ",$RUST_WORKERS_ON," in
  *,setup-control,*) ;;
  *) RUST_WORKERS_ON="${RUST_WORKERS_ON:+$RUST_WORKERS_ON,}setup-control" ;;
esac

# Preserve configured loopback and trusted-proxy settings on reinstall.
GATEWAY_LISTEN="${GATEWAY_LISTEN:-$(config_env_value "$CONFIG_ENV" GATEWAY_LISTEN)}"
GATEWAY_LISTEN="${GATEWAY_LISTEN:-$(config_env_value "$SETJOIND_ENV" GATEWAY_LISTEN)}"
GATEWAY_LISTEN="${GATEWAY_LISTEN:-127.0.0.1:8090}"
GATEWAY_TRUSTED_PROXIES="${GATEWAY_TRUSTED_PROXIES:-$(config_env_value "$CONFIG_ENV" GATEWAY_TRUSTED_PROXIES)}"
GATEWAY_TRUSTED_PROXIES="${GATEWAY_TRUSTED_PROXIES:-$(config_env_value "$SETJOIND_ENV" GATEWAY_TRUSTED_PROXIES)}"
GATEWAY_TRUSTED_PROXIES="${GATEWAY_TRUSTED_PROXIES:-127.0.0.1}"
GATEWAY_HTTPS_LISTEN="${GATEWAY_HTTPS_LISTEN:-$(config_env_value "$CONFIG_ENV" GATEWAY_HTTPS_LISTEN)}"
GATEWAY_HTTPS_LISTEN="${GATEWAY_HTTPS_LISTEN:-$LISTEN_ADDR}"
_TLS_PRESERVED=$(tls_front_preserve_settings "$CONFIG_ENV") || die "invalid managed TLS setting"
_INSTALL_UMASK="$(umask)"
umask 077
# Render the complete candidate privately. Even a same-release reinstall
# must not publish a socket shape different from the open descriptors.
(
target="$CONFIG_ENV"
CONFIG_ENV=$(mktemp "$CONFIG_DIR/.install-env.XXXXXXXX")
trap 'rm -f -- "$CONFIG_ENV"' EXIT
cat > "$CONFIG_ENV" <<ENV
# setjoin single-node config — generated $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Managed by deploy/scripts/install.sh. Secrets are persisted here (mode 0600);
# the privileged DB tiers live separately in $DB_CRED_FILE (0600 root:root).
HOSTNAME=$HOSTNAME
LISTEN_ADDR=$LISTEN_ADDR
GATEWAY_LISTEN=$GATEWAY_LISTEN
GATEWAY_TRUSTED_PROXIES=$GATEWAY_TRUSTED_PROXIES
TLS_CERT=$TLS_CERT
TLS_KEY=$TLS_KEY

TRUSTED_PROXY_IP=127.0.0.1
SETJOIN_CONTROL_SOCKET=/run/setjoin/control.sock

RUST_WORKERS_ON=$RUST_WORKERS_ON

$DSN_BLOCK
DB_MAX_CONNS=10
DB_ENCRYPTION_KEY=$DB_ENCRYPTION_KEY
CRYPTO_ALGORITHM_PROFILE=standard


S3_ENDPOINT=$S3_ENDPOINT
S3_ACCESS_KEY=$S3_ACCESS_KEY
S3_SECRET_KEY=$S3_SECRET_KEY
S3_BUCKET=mailblobs
S3_SECURE=false

JWT_SECRET=$JWT_SECRET
APPROVAL_LINK_SECRET=$APPROVAL_LINK_SECRET
AUDIT_HMAC_KEY=$AUDIT_HMAC_KEY
BACKUP_SIGNING_KEY_FILE=$BACKUP_SIGNING_KEY_FILE
JWT_ISSUER=mailserver
JWT_EXPIRY=1h
INTERNAL_API_KEY=$INTERNAL_API_KEY

# One-time setup token (owner decision A3) — setjoind requires it (as the
# X-Setup-Token header) on every setup call to the local control socket.
SETJOIN_SETUP_TOKEN=$SETJOIN_SETUP_TOKEN

WEBAUTHN_RP_ID=$HOSTNAME
WEBAUTHN_RP_NAME=setjoin
WEBAUTHN_RP_ORIGIN=https://$HOSTNAME

MEET_ENABLED=$MEET_ENABLED
$MEET_BLOCK
RTC_PORT_START=$RTC_PORT_START
RTC_PORT_END=$RTC_PORT_END
USE_EXTERNAL_IP=$USE_EXTERNAL_IP


$ASR_BLOCK
$FEDERATION_BLOCK

# Installer-only settings let a re-run's
# \`ask MEET_CAPTIONS_ENABLED\`/\`ask FEDERATION_ENABLED\` default to the
# prior answer instead of re-prompting "false" every time.
MEET_CAPTIONS_ENABLED=$MEET_CAPTIONS_ENABLED
FEDERATION_ENABLED=$FEDERATION_ENABLED
HA_FAILOVER_ENABLED=$HA_FAILOVER_ENABLED

LOG_LEVEL=info
SETJOIN_DEV=false
# Stash the admin email so a re-run knows setup was attempted.
SETJOIN_ADMIN_EMAIL=$ADMIN_EMAIL
ENV
chmod 600 "$CONFIG_ENV"

if [ -e "$target" ] || [ -L "$target" ]; then
  render_backup_trust_pins "$target" >> "$CONFIG_ENV" || die "invalid backup trust settings"
fi
printf '%s\n' "$_TLS_PRESERVED" >> "$CONFIG_ENV"
configure_tls_front "$CONFIG_ENV" || die "failed to transfer native TLS ownership"
configure_smtp_front "$CONFIG_ENV" || die "failed to transfer native SMTP ownership"
if [ -L "$INSTALL_DIR/current" ]; then
  check_reinstall_listeners /etc/systemd/system "$CONFIG_ENV" "$ROOT/deploy/setjoind.service.template" || die "listener refresh required"
fi
mv -T "$CONFIG_ENV" "$target"
trap - EXIT
)
unset _TLS_PRESERVED
render_setjoind_auth_env "$SETJOIND_AUTH_ENV" "$CONFIG_ENV" "$DB_CRED_FILE" || die "private settings projection failed"
render_tls_front_env "$TLS_ENV" "$CONFIG_ENV" || die "failed to render TLS settings"
chown root:setjoin "$TLS_ENV"
_tls_cache=$(tls_import_cache_dir "$CONFIG_ENV")
validate_tls_cache_target "$_tls_cache" || die "invalid TLS cache directory: $_tls_cache"
ensure_tls_cache_dir "$_tls_cache" || die "failed to prepare TLS cache directory: $_tls_cache"
render_setjoind_env "$SETJOIND_ENV" || die "failed to render $SETJOIND_ENV — see the error above."
render_federation_env "$FEDERATION_ENV" "$CONFIG_ENV" "$DB_CRED_FILE" \
  || die "failed to render $FEDERATION_ENV — see the error above."
chown root:setjoin "$FEDERATION_ENV"
render_storage_env "$STORAGE_ENV" "$CONFIG_ENV" \
  || die "failed to render $STORAGE_ENV — see the error above."
chown root:setjoin "$STORAGE_ENV"
render_smtp_env "$SMTP_ENV" "$CONFIG_ENV" "$DB_CRED_FILE" \
  || die "failed to render $SMTP_ENV — see the error above."
chown root:setjoin "$SMTP_ENV"

if [ "$MEET_ENABLED" = true ]; then
# livekit.yaml — the SFU's own config file (Meet B1 Task 14). Rendered from
# the same LIVEKIT_API_SECRET just written into $CONFIG_ENV above; TURN is
# enabled only if a cert pair already exists at TURN_CERT/TURN_KEY (defaults
# below — a fresh install's self-signed mail cert does NOT satisfy this, so
# TURN starts disabled until an admin provisions a turn.$HOSTNAME cert; see
# docs/guides/SINGLE_NODE_SETUP.md). RTC_PORT_START/END/USE_EXTERNAL_IP are
# environment-overridable and persisted in config.env above so re-runs retain
# the deployment choice; TURN_CERT/TURN_KEY remain environment overrides.
LIVEKIT_YAML="$CONFIG_DIR/livekit.yaml"
mkdir -p "$CONFIG_DIR/certs"
TURN_CERT="${TURN_CERT:-$CONFIG_DIR/certs/fullchain.pem}"
TURN_KEY="${TURN_KEY:-$CONFIG_DIR/certs/privkey.pem}"
render_livekit_yaml "$ROOT/deploy/livekit.yaml.template" "$LIVEKIT_YAML" \
  || die "failed to render $LIVEKIT_YAML — see the error above."
chmod 600 "$LIVEKIT_YAML"

# valkey.conf + egress.yaml — Meet B2 (Task 9). Same VALKEY_PASSWORD just
# rendered into $LIVEKIT_YAML's redis: block above (law 3).
VALKEY_CONF="$CONFIG_DIR/valkey.conf"
provision_valkey_conf "$VALKEY_CONF" \
  || die "failed to write $VALKEY_CONF — see the error above."
EGRESS_YAML="$CONFIG_DIR/egress.yaml"
render_egress_yaml "$ROOT/deploy/egress.yaml.template" "$EGRESS_YAML" \
  || die "failed to render $EGRESS_YAML — see the error above."
chmod 600 "$EGRESS_YAML"
fi

# asrbot.env — Meet B3 (Task 16), OPTIONAL leg only. LIVEKIT_URL is the SAME
# value just written into $CONFIG_ENV above (the SFU URL every sidecar
# shares); ASR_LISTEN/FUNASR_URL/ASR_MAX_MEETINGS/ASR_MAX_ACTIVE_TRACKS are
# all overridable via the environment before running this installer, the
# template defaults otherwise (asrbot/AGENTS.md).
if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
  ASRBOT_ENV="$CONFIG_DIR/asrbot.env"
  render_asrbot_env "$ROOT/deploy/asrbot.env.template" "$ASRBOT_ENV" \
    || die "failed to render $ASRBOT_ENV — see the error above."
  chmod 600 "$ASRBOT_ENV"
  info "Wrote $ASRBOT_ENV (0600)."
fi

# Secret/config outputs above are explicitly mode-pinned. Restore the caller's
# umask before creating the immutable runtime namespace: the unprivileged
# unified service must be able to traverse its root-owned releases
# directory while remaining unable to mutate it.
umask "$_INSTALL_UMASK"

# Own only installer-managed paths. CONFIG_DIR may also contain operator-
# managed sidecar credentials (for example SeaweedFS S3 identities); a blanket
# recursive chown silently breaks their deliberately narrow container-readable
# group and only surfaces after that sidecar restarts.
# State metadata is root-owned. Only dedicated data subdirectories are writable.
install -d -o setjoin -g setjoin -m 0750 /run/setjoin
# CONFIG_DIR itself is the root-controlled ANCESTOR of the privileged DB
# credential namespace (it defaults to /etc/setjoin — r3 binding). The
# historical runtime-account ownership of this directory is deliberately GONE:
# directory write permission would let the runtime account rename
# $DB_CRED_DIR aside and plant a substitute at the live pathname, and every
# consumer (systemd EnvironmentFile=, upgrade.sh's schema probe, this
# installer's re-run reads) would then read attacker-chosen DSNs from a path
# that looks installed. The conversion happens at ENTRY (inside
# prepare_credential_migration, before the migration writes anything below
# the ancestor); this re-assertion pins the posture at the end of the run and
# covers the fresh-install mkdir path. Residual honesty: root, as the file's
# owner, can still edit the credential file in place — what root-ownership of
# the ancestor and the directory closes is the runtime account's
# whole-directory-replacement vector. The runtime account keeps traverse
# (0755/0750) and nothing more.
chown root:root "$CONFIG_DIR"
chmod 0755 "$CONFIG_DIR"
chown root:root "$CONFIG_ENV" "$SETJOIND_AUTH_ENV"
chmod 0600 "$SETJOIND_AUTH_ENV"
chown setjoin:setjoin "$BACKUP_SIGNING_KEY_FILE"
if [ "$MEET_ENABLED" = true ]; then
  chown setjoin:setjoin "$LIVEKIT_YAML" "$VALKEY_CONF"
fi
# Only root may change schema credentials or their parent directory.
chown root:root "$DB_CRED_DIR" "$DB_CRED_FILE"
chgrp setjoin "$DB_CRED_DIR"
chmod 0750 "$DB_CRED_DIR"
chmod 0600 "$DB_CRED_FILE"
# Migration backups landed in the same root-controlled directory (0600).
for _backup in "$DB_CRED_DIR"/config.env.pre-dsn-split.*; do
  [ -e "$_backup" ] || continue
  chown root:root "$_backup"
  chmod 0600 "$_backup"
done
# Live-tree ancestor assertion: the FULL chain must hold before the install
# can report success — this is what makes the posture above load-bearing even
# on hosts where something else has been tampering with /etc/setjoin.
verify_db_credentials_namespace "$CONFIG_DIR" "$DB_CRED_DIR" "$DB_CRED_FILE" root root setjoin \
  || die "privileged-credential namespace failed its final posture check — refusing to complete the install (reason above)."
check_setjoind_layout /etc/systemd/system "$INSTALL_DIR" || die "incomplete active release"
[ -x "$RUNTIME_DIR/setjoind" ] || die "no active setjoind"
# Repair installations created by the short-lived U2 preview whose restrictive
# config umask made this root 0700. Release cohorts stay root-controlled and
# the namespace root is traversable by the setjoin runtime account.
chmod 0755 "$INSTALL_DIR/releases"
info "Immutable runtime layout ready at $RUNTIME_DIR."
chown -R setjoin:setjoin "$CERT_DIR"
if [ "$MEET_ENABLED" = true ]; then chown -R setjoin:setjoin "$CONFIG_DIR/certs"; fi
if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
  chown setjoin:setjoin "$ASRBOT_ENV"
fi
if [ "$FEDERATION_ENABLED" = "true" ]; then
  chown -R setjoin:setjoin "$FEDERATION_DIR"
fi
if [ "$MEET_ENABLED" = true ]; then
# egress.yaml is read INSIDE the pinned egress container, which runs as
# uid 1001 gid 0 (USER egress) — setjoin:setjoin 0600 is unreadable there and
# the unit exits at boot ("open /etc/egress.yaml: permission denied"; running
# the container as root instead is NOT a fix — its entrypoint's pulseaudio
# dies as root). root:0 0640 keeps the Valkey password host-private (root +
# gid 0 only) while the container user reads via its gid-0 membership.
# Live-proven on the B2 linux-ci-host gate run (2026-07-16).
chown root:0 "$EGRESS_YAML"
chmod 640 "$EGRESS_YAML"
fi
info "Installed immutable release at $RUNTIME_DIR."
say "systemd"
if command -v systemctl >/dev/null 2>&1; then
  render_runtime_units install
  systemctl daemon-reload
  for _socket in "${SETJOIN_SOCKETS[@]}"; do
    if [ -f "/etc/systemd/system/$_socket" ]; then systemctl enable "$_socket"; fi
  done
  for _service in "${SETJOIN_OPTIONAL_START_ORDER[@]}"; do
    if [ -f "/etc/systemd/system/$_service.service" ]; then systemctl enable "$_service"; fi
  done
  systemctl enable "${SETJOIN_DEFAULT_ENABLE[@]}"
  # The installer already holds the host lock. Do not recursively flock.
  (
    # Use setjoinctl's fixed defaults even when the caller exported overrides.
    unset SYSTEMCTL_BIN SYSTEMD_DIR
    source /usr/local/sbin/setjoinctl
    start_or_restart_unlocked restart
  )
if [ "$MEET_ENABLED" = true ]; then
  # A mis-keyed/dead SFU must fail the INSTALL, not the first meeting (spike
  # §6.8) — checked before the gateway's own health check further down.
  sfu_ok=0
  for _ in $(seq 1 15); do
    curl -sf --max-time 3 "http://127.0.0.1:7880/" >/dev/null 2>&1 && { sfu_ok=1; break; }
    sleep 2
  done
  [ "$sfu_ok" = "1" ] || die "setjoin-sfu did not answer http://127.0.0.1:7880/ — check: journalctl -u setjoin-sfu -n 50"
  info "LiveKit SFU healthy at http://127.0.0.1:7880/ (signal port, loopback-only)."
  # Valkey must answer PONG before recording can ever work — fail the
  # INSTALL loud, not the first recording attempt (Meet B2 Task 9).
  valkey_ok=0
  for _ in $(seq 1 15); do
    # REDISCLI_AUTH (env), not -a: a command-line -a flag is visible to any
    # local user via `ps`/`/proc/<pid>/cmdline` for the process's whole
    # lifetime — REDISCLI_AUTH is read once at valkey-cli startup and never
    # appears in argv (B3 Task 18 pipeline-review finding 4).
    [ "$(REDISCLI_AUTH="$VALKEY_PASSWORD" valkey-cli -p 6390 --no-auth-warning ping 2>/dev/null)" = "PONG" ] && { valkey_ok=1; break; }
    sleep 2
  done
  [ "$valkey_ok" = "1" ] || die "setjoin-valkey did not answer PING on 127.0.0.1:6390 — check: journalctl -u setjoin-valkey -n 50"
  info "Valkey healthy at 127.0.0.1:6390 (loopback-only, SFU<->Egress bus)."
  # Egress runs as a detached container, not a plain process — confirm the
  # container runtime actually has it up (the systemd unit can report
  # 'active' immediately after a container start races the pull).
  egress_ok=0
  for _ in $(seq 1 15); do
    "$CONTAINER_BIN" ps --filter "name=setjoin-egress" --filter "status=running" --format '{{.Names}}' 2>/dev/null \
      | grep -q '^setjoin-egress$' && { egress_ok=1; break; }
    sleep 2
  done
  [ "$egress_ok" = "1" ] || die "setjoin-egress container is not running — check: journalctl -u setjoin-egress -n 50 && $CONTAINER_BIN ps -a"
  info "Meet Egress container healthy ($CONTAINER_BIN ps: setjoin-egress running)."
fi
  # Meet B3 (Task 16): a mis-keyed/dead ASR sidecar pair must fail the
  # INSTALL, not the first captioned meeting (the spike §6.8 posture,
  # extended to the third sidecar pair).
  if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
    # funasr's ONNX model load is a slower cold start than the SFU/Egress
    # containers — a TCP-connect probe (no HTTP health endpoint on the raw
    # WS server) with a longer budget than the other probes here.
    funasr_ok=0
    for _ in $(seq 1 60); do
      (exec 3<>/dev/tcp/127.0.0.1/10096) 2>/dev/null && { exec 3<&- 3>&-; funasr_ok=1; break; }
      sleep 2
    done
    [ "$funasr_ok" = "1" ] || die "setjoin-funasr did not open a TCP listener on 127.0.0.1:10096 — check: journalctl -u setjoin-funasr -n 50 && $CONTAINER_BIN ps -a"
    info "FunASR runtime healthy (TCP listener at 127.0.0.1:10096)."
    asrbot_ok=0
    for _ in $(seq 1 15); do
      curl -sf --max-time 3 "http://127.0.0.1:7890/healthz" >/dev/null 2>&1 && { asrbot_ok=1; break; }
      sleep 2
    done
    [ "$asrbot_ok" = "1" ] || die "setjoin-asr-bot did not answer http://127.0.0.1:7890/healthz — check: journalctl -u setjoin-asr-bot -n 50"
    info "Captions bot healthy at http://127.0.0.1:7890/healthz (loopback-only)."
  fi
  verify_setjoind_readiness "$CONFIG_ENV" "$GATEWAY_LISTEN" || die "setjoind readiness or JWKS failed"
  if [ -n "$PACKAGE_RELEASE" ]; then package_locked installed "$PACKAGE_RELEASE"; fi
  info "Unified HTTP and auth ready."
else
  die "systemd is required for socket activation"
fi

if [ "$MEET_ENABLED" = true ]; then
# ── Firewall + TURN guidance (Meet B1 Task 14, spike §6.5-§6.7) ─────────────
# 7880 (signal) is loopback-only by design and must never be opened. The rest
# is a fallback ladder: direct UDP is best; ICE/TCP 7881 and TURN/UDP 3478
# are progressively worse; TURN/TLS 5349 is last-resort (TCP head-of-line
# blocking degrades video) and needs the cert pair at TURN_CERT/TURN_KEY.
say "Firewall + TURN"
info "Open on this host's firewall: 7881/tcp, ${RTC_PORT_START:-50000}-${RTC_PORT_END:-60000}/udp, 3478/udp, 5349/tcp."
info "Do NOT expose 7880/tcp (the SFU signal port) — the gateway reverse-proxies it via /rtc."
info "NAT fallback ladder: direct UDP -> ICE/TCP 7881 -> TURN/UDP 3478 -> TURN/TLS 5349."
info "A 443-only-egress firewall on the GUEST side is not served in v1 (roadmap: TURN/TLS on 443)."
if grep -q '^  enabled: true' "$LIVEKIT_YAML" 2>/dev/null; then
  info "TURN is ENABLED (cert pair found at $TURN_CERT / $TURN_KEY)."
else
  info "TURN is DISABLED — no cert pair at $TURN_CERT / $TURN_KEY yet."
  info "For TURN, point DNS turn.$HOSTNAME at this host and drop a cert there (the gateway cert works if its SAN covers turn.$HOSTNAME), then re-run this installer."
fi
fi

# ── 8. Provision the first admin through the local database authority ───────
say "First admin"
if [ -n "${ADMIN_PASSWORD:-}" ]; then
  bootstrap_output="$(printf '%s\n' "$ADMIN_PASSWORD" | \
      DB_DIRECT_OWNER_DSN="$DB_DIRECT_DSN" DB_OWNER_DSN="$DB_DSN" \
      CRYPTO_PROFILE="${CRYPTO_PROFILE:-standard}" \
      "$MAILCTL" bootstrap-admin --email "$ADMIN_EMAIL" --password-stdin 2>&1)" && bootstrap_status=0 || bootstrap_status=$?
  if [ "$bootstrap_status" -eq 0 ]; then
    info "Admin $ADMIN_EMAIL created through the local database authority."
  elif printf '%s' "$bootstrap_output" | grep -Fq 'bootstrap refused: setup already completed'; then
    info "Admin bootstrap skipped because this installation is already initialized."
  else
    die "Admin bootstrap failed: $bootstrap_output"
  fi
else
  info "No admin password supplied — run mailctl bootstrap-admin locally before first login."
fi

# ── 9. Health check + summary ────────────────────────────────────────────────
say "Health check"
LOCAL_BASE="http://$GATEWAY_LISTEN"
health_body="$(curl --noproxy '*' -sf --max-time 5 "$LOCAL_BASE/health" || true)"
if printf '%s' "$health_body" | grep -q .; then
  info "Server healthy at $LOCAL_BASE/health"
else
  info "WARN: health check did not respond yet — check: journalctl -u setjoind -f"
fi
if [ "$MEET_ENABLED" = true ]; then
# Confirm the server actually picked up the LIVEKIT_* env (a wiring check,
# not a feature-toggle check — feature.meet ships seeded OFF, so this only
# proves the sidecar config took, not that it's in active use). Meet B1 Task
# 14, spike §6.8: a mis-keyed/dead SFU must be loud at install time.
if printf '%s' "$health_body" | grep -q '"sfu"'; then
  info "Server /health reports the sfu component — LIVEKIT_* config was picked up."
else
  info "WARN: server /health has no 'sfu' component — restart if this persists: systemctl restart setjoind"
fi
# Meet B2: same wiring check for the egress component.
if printf '%s' "$health_body" | grep -q '"egress"'; then
  info "Server /health reports the egress component — MEET_EGRESS_ENABLED config was picked up."
else
  info "WARN: server /health has no 'egress' component — restart if this persists: systemctl restart setjoind"
fi
# Meet B3 (Task 16): same wiring check for the asr component, and ONLY when
# this OPTIONAL leg was actually enabled — an unconditional check here would
# WARN on every install that correctly never wired ASR_URL at all.
if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
  if printf '%s' "$health_body" | grep -q '"asr"'; then
    info "Server /health reports the asr component — ASR_URL config was picked up."
  else
    info "WARN: server /health has no 'asr' component — restart if this persists: systemctl restart setjoind"
  fi
fi
fi

MEET_SUMMARY_LINE="  Meet sidecars disabled (MEET_ENABLED=false)."
if [ "$MEET_ENABLED" = true ]; then
  MEET_SUMMARY_LINE="  Meet SFU, bus and recording: systemctl status setjoin-sfu setjoin-valkey setjoin-egress"
fi
CAPTIONS_SUMMARY_LINE="  Meet Captions: not enabled (re-run and answer yes to the MEET_CAPTIONS_ENABLED prompt to add it)"
CAPTIONS_LOG_LINES=""
if [ "$MEET_CAPTIONS_ENABLED" = "true" ]; then
  CAPTIONS_SUMMARY_LINE="  Meet Captions: $CONFIG_DIR/asrbot.env (mode 0600); systemctl status setjoin-asr-bot setjoin-funasr"
  CAPTIONS_LOG_LINES="             journalctl -u setjoin-asr-bot -f  (Meet Captions — room-bot)
             journalctl -u setjoin-funasr -f   (Meet Captions — ASR runtime)"
fi

# Pillar C1 Task 9: same one-line summary genre, no unit/log line — federation
# runs inside the setjoind server process itself (journalctl -u setjoind
# already covers it).
FEDERATION_SUMMARY_LINE="  Federation:  not enabled (re-run and answer yes to the FEDERATION_ENABLED prompt to add it)"
if [ "$FEDERATION_ENABLED" = "true" ]; then
  FEDERATION_SUMMARY_LINE="  Federation:  $FEDERATION_DIR/ca.crt is this org's anchor for peers; feature.federation + the admin allow-list still gate actual peering"
fi

PGPOOL_SUMMARY_LINE="  Pgpool HA:   not enabled (re-run and answer yes to the HA_FAILOVER_ENABLED prompt to add it)"
if [ "$HA_FAILOVER_ENABLED" = "true" ]; then
  if [ -f "$PGPOOL_DIR/known_hosts" ]; then
    PGPOOL_SUMMARY_LINE="  Pgpool HA:   $PGPOOL_DIR/failover.sh (0700) + $PGPOOL_DIR/known_hosts (0644) installed; remote failover is armed"
  else
    PGPOOL_SUMMARY_LINE="  Pgpool HA:   $PGPOOL_DIR/failover.sh (0700) installed; known_hosts NOT provisioned — remote failover fails closed until peer keys are installed"
  fi
fi

cat <<DONE

═══════════════════════════════════════════════════════════════
  setjoin single-node install complete.

  Web UI:    https://$HOSTNAME/
  Setup:     local only — mailctl bootstrap-admin --email <address>
  Setup token: stored in $CONFIG_ENV. Use X-Setup-Token on the local control socket only.
  Health:    https://$HOSTNAME/health
  Front door: setjoind.service and setjoind.socket (HTTP $GATEWAY_LISTEN).
             Settings: $SETJOIND_ENV and $TLS_ENV. Recovery restores a complete release.
  Config:    $CONFIG_ENV   (mode 0600 — back this up; it holds your app-tier secrets)
  DB creds:  $DB_CRED_FILE (mode 0600 root:root — privileged DB tiers; back this up too)
  S3 IAM:    $S3_IAM_FILE (mode 0600 — the SeaweedFS -s3.config admin identity)
$MEET_SUMMARY_LINE
$CAPTIONS_SUMMARY_LINE
$FEDERATION_SUMMARY_LINE
$PGPOOL_SUMMARY_LINE
  Logs:      journalctl -u setjoind -f
$CAPTIONS_LOG_LINES
  Users:     mailctl login https://$HOSTNAME  →  mailctl user create ...

  Scope: single-node, <100 users. For 100+ users or HA: docs/guides/HA_OVERVIEW.md
═══════════════════════════════════════════════════════════════
DONE
