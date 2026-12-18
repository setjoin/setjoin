#!/usr/bin/env bash
# Package admission, lifecycle, recovery, and historical rollout holds (#778).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUIDE="${UPGRADE_GUIDE:-$ROOT/docs/guides/UPGRADE.md}"
RECOVERY_GUIDE="${UPGRADE_RECOVERY_GUIDE:-$ROOT/docs/guides/UPGRADE_RECOVERY.md}"
RESTORE_GUIDE="${RESTORE_REHEARSAL_GUIDE:-$ROOT/docs/guides/RESTORE_REHEARSAL.md}"
HOOK="$ROOT/deploy/scripts/package-postinstall.sh"
CONTINUITY_VERIFICATION="${CONTINUITY_VERIFICATION:-$ROOT/docs/verification/2026-08-02-transactional-continuity-u5-u8.md}"
REHEARSAL_CHARACTERIZATION="${REHEARSAL_CHARACTERIZATION:-$ROOT/docs/audit/architecture-r2-rehearsal-characterization.md}"

check_units() {
  local dir="$1" unit="$1/setjoind.service.template" name fd path
  for name in setjoin-updater.service authserver.service setjoin.service setjoin-auth.service setjoin-gateway.service setjoin-gateway.socket; do
    [ ! -e "$dir/$name.template" ] && [ ! -L "$dir/$name.template" ] || {
      echo "[upgrade-contract] obsolete unit $name" >&2; return 1;
    }
  done
  for name in 'ExecStart={{RUNTIME_DIR}}/setjoind --subsystems=all' 'Requires=setjoind.socket' \
    'TimeoutStopSec=40' 'Type=notify' 'EnvironmentFile={{SETJOIND_AUTH_ENV}}' 'Environment=WEBSITE_DIR={{RUNTIME_DIR}}/webmail' \
    'CapabilityBoundingSet=' 'AmbientCapabilities='; do
    grep -Fxq "$name" "$unit" || { echo "[upgrade-contract] missing $name" >&2; return 1; }
  done
  if grep -Ev '^[[:space:]]*#' "$unit" |
    grep -E 'DB_(DIRECT_)?OWNER_DSN|UPDATER_DSN|DB_CREDENTIALS_FILE|db-credentials\.env|CONFIG_ENV|/config\.env|/auth\.env|\{\{AUTH_ENV\}\}|auth/login' >/dev/null; then
    echo "[upgrade-contract] broad configuration, owner credential or login probe in $unit" >&2
    return 1
  fi
  for fd in http https imap imaps smtp smtps submission federation; do
    path="$dir/setjoin-$fd.socket.template"
    if [ "$fd" = http ]; then path="$dir/setjoind.socket.template"; fi
    [ "$(grep '^Service=' "$path")" = 'Service=setjoind.service' ] &&
      [ "$(grep '^FileDescriptorName=' "$path")" = "FileDescriptorName=$fd" ] &&
      [ "$(grep '^ConditionPathExists=' "$path")" = 'ConditionPathExists={{RUNTIME_DIR}}/setjoind' ] || {
      echo "[upgrade-contract] invalid $fd socket template" >&2; return 1;
    }
  done
}

check_retired_routes() {
  local spec="$1"
  [ -s "$spec" ] || { echo "[upgrade-contract] missing API catalog" >&2; return 1; }
  if grep -Eq '^[[:space:]]*/api/admin/system/upgrades(/|:)|^[[:space:]]*/api/(admin/system/)?recovery/(incidents|signals|uploads|artifacts)(/|:)' "$spec"; then
    echo "[upgrade-contract] retired MIME intake is still registered in $spec" >&2
    return 1
  fi
}

contains_all() {
  local path="$1" phrase
  shift
  for phrase in "$@"; do
    grep -Fq -- "$phrase" "$path" || {
      echo "[upgrade-contract] $path lacks $phrase" >&2
      return 1
    }
  done
}

check_guide() {
  contains_all "$1" 'mailctl backup create' 'mailctl backup verify' \
    'AUTO_RESTART_ON_UPGRADE=false' 'mailctl backup create && setjoinctl upgrade' \
    'sudo ./deploy/scripts/upgrade.sh refresh-setjoind-env' 'setjoinctl status' \
    'Unsynchronized hypervisor DB VM snapshot rollback is unsupported' 'WAL/PITR'
}

check_recovery_guide() {
  contains_all "$1" '.package-pending' 'setjoinctl upgrade' 'upgrade.sh recover' \
    '.package-shutdown' 'same authenticated' 'WAL/PITR'
}

check_restore_guide() {
  contains_all "$1" 'Recovery point created' 'Restore proven' 'Platform snapshot' \
    'mailctl backup verify' 'mailctl backup record-restore-proof' 'pg_restore' '90 days' \
    'system_identifier' 'production endpoints'
}

check_activation_lib() {
  contains_all "$1" 'LIMIT = 16 * 1024' 'def receive(' 'def send(' 'def activation_lock(' \
    'fcntl.flock(' 'O_NOFOLLOW' 'def activate_locked(' \
    'ExecStopPost=' 'ExecMainExitTimestampMonotonic' 'ExecMainStatus' 'restart_checked(' \
    'recv(child, "prepared"' 'snd(child, "continue"' \
    'recv(child, "schemaReady"' 'snd(child, "activated"' 'check_proof(' \
    'def source_catalog(' 'data["schemaFloor"] == 1' 'data.get("legacySources") == []' \
    'catalog[1][0] == "sql/dbschema/V001__baseline.sql"' || return 1
  python3 - "$1" <<'PY' || return 1
import re
import sys
from pathlib import Path

src = Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(
    r'def activate_locked\(.*?(?=^\S|\Z)',
    src,
    re.S | re.M,
)
if not m:
    sys.exit("[upgrade-contract] missing activate_locked()")
body = m.group(0)
if not re.search(
    r'pending\["phase"\] = "applying".*?check_proof\(plan\)\s+snd\(child, "continue", sha\)',
    body,
    re.S,
):
    sys.exit("[upgrade-contract] activate_locked missing final check_proof(plan) before continue")
if not re.search(
    r'shutdown\.bind\(.*?snd\(child, "continue".*?shutdown\.restart\(.*?'
    r'shutdown\.confirm\(.*?snd\(child, "activated"',
    body,
    re.S,
):
    sys.exit("[upgrade-contract] activation must prove source shutdown before acknowledging the target")
PY
}

check_signed_source() {
  contains_all "$1" '{"release.json", "release.json.sig"} <= files.keys()' \
    'old = manifest(active)' 'source_catalog(old, require)' \
    'installed == catalog[:len(installed)]' \
    'files.pop(record["path"], None)' 'record["sha256"]' 'changed active release'
}

check_hook() {
  contains_all "$1" 'lock_installation' 'AUTO_RESTART_ON_UPGRADE=false' \
    'shutdown.recover(pending)' '"shutdown": shutdown' \
    'os.fsync(' 'os.replace(' 'release-status.json' '.package-pending' \
    'lib-activation.py' \
    '"package", "verify", "--package"' '"schema", "apply", "--yes", "--handoff", "--package"' \
    'mailctl backup create && setjoinctl upgrade' \
    'ConditionPathExists=!' 'socket_ids(names)' 'check_proof' \
    '"/.well-known/jwks.json"' || return 1
  check_signed_source "$1" || return 1
  if grep -Eq 'setjoinctl restart|source .*upgrade\.env|shell=True|os\.link\(' "$1"; then
    echo '[upgrade-contract] package hook bypasses lifecycle isolation' >&2
    return 1
  fi
}

check_oci_compose() {
  local script="$1"
  [ -x "$script" ] || {
    echo "[upgrade-contract] $script must be executable" >&2
    return 1
  }
  contains_all "$script" 'lock_installation' '.package-pending' '.package-maintenance' \
    'shutdown.recover(pending)' '"shutdown": shutdown' \
    'os.fsync(' 'os.replace(' 'release-status.json' '"--profile"' '"upgrade"' \
    'lib-activation.py' 'ConditionPathExists=!' \
    'socket_ids(names)' 'check_proof' '"/.well-known/jwks.json"' \
    'systemctl' || return 1
  check_signed_source "$script"
}

check_rehearsal_u8_eligibility() {
  local gate row status open=""
  for gate in \
    "Physical iOS device" \
    "Physical Android device" \
    "First-use operator timing drill"; do
    row="$(grep -E "^\| $gate \| (OPEN|CLOSED) \|" "$CONTINUITY_VERIFICATION" || true)"
    if [ -z "$row" ]; then
      open="${open}${open:+, }$gate (missing)"
      continue
    fi
    status="$(printf '%s\n' "$row" | awk -F'|' '{gsub(/^ +| +$/, "", $3); print $3}')"
    if [ "$status" != "CLOSED" ]; then
      open="${open}${open:+, }$gate ($status)"
    fi
  done
  if [ -n "$open" ]; then
    echo "rehearsal_u8_hold_open: $open" >&2
    return 1
  fi
  echo "rehearsal_u8_hold_closed: physical iOS, physical Android, and independent-operator timing evidence are CLOSED"
}

check_rehearsal_characterization() {
  local phrase failed=0
  for phrase in \
    '## Duplication and authority matrix' \
    'Prefix validation' \
    'Resource naming' \
    'Subnet and port allocation' \
    'Remote execution/copy' \
    'Evidence roots' \
    'Resume markers' \
    'Receipt encoding' \
    'Cleanup' \
    'Secrets/redaction' \
    'scripts/deploy/unified-deployment-readiness.sh' \
    'scripts/deploy/transactional-updater-rehearsal.sh' \
    'scripts/deploy/transactional-upgrade-rehearsal.sh' \
    'scripts/deploy/transactional-continuity-rewind.sh' \
    'No generic SSH/SCP or arbitrary-command abstraction'; do
    if ! grep -Fq "$phrase" "$REHEARSAL_CHARACTERIZATION"; then
      echo "[upgrade-contract] rehearsal characterization is missing: $phrase" >&2
      failed=1
    fi
  done
  return "$failed"
}

if [ "${1:-}" = "--rehearsal-extraction-eligible" ]; then
  [ "$#" -eq 1 ] || { echo "usage: scripts/guards/check-upgrade-contracts.sh [--self-test|--rehearsal-extraction-eligible]" >&2; exit 2; }
  check_rehearsal_u8_eligibility
  exit
fi

if [ "${1:-}" = "--self-test" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  cp "$ROOT"/deploy/*.socket.template "$ROOT/deploy/setjoind.service.template" "$tmp/"
  check_units "$tmp"
  touch "$tmp/setjoin-gateway.service.template"
  if check_units "$tmp" 2>/dev/null; then echo 'accepted obsolete service' >&2; exit 1; fi
  rm "$tmp/setjoin-gateway.service.template"
  printf '\nFileDescriptorName=auth\n' >> "$tmp/setjoind.socket.template"
  if check_units "$tmp" 2>/dev/null; then echo 'accepted duplicate HTTP descriptor' >&2; exit 1; fi
  cp "$ROOT/deploy/setjoind.socket.template" "$tmp/"
  printf '\nEnvironmentFile=/etc/setjoin/config.env\n' >> "$tmp/setjoind.service.template"
  if check_units "$tmp" 2>/dev/null; then echo 'accepted broad configuration' >&2; exit 1; fi
  printf '%s\n' '# deliberately incomplete upgrade guide' > "$tmp/UPGRADE.md"
  printf '%s\n' '# deliberately incomplete recovery guide' > "$tmp/UPGRADE_RECOVERY.md"
  printf '%s\n' '# deliberately incomplete restore guide' > "$tmp/RESTORE_REHEARSAL.md"
  printf '%s\n' '# deliberately incomplete rehearsal characterization' > "$tmp/REHEARSAL.md"
  if check_guide "$tmp/UPGRADE.md" >/dev/null 2>&1; then
    echo "upgrade contract self-test failed: incomplete guide passed" >&2
    exit 1
  fi
  if check_recovery_guide "$tmp/UPGRADE_RECOVERY.md" >/dev/null 2>&1; then
    echo "upgrade contract self-test failed: incomplete recovery guide passed" >&2
    exit 1
  fi
  if check_restore_guide "$tmp/RESTORE_REHEARSAL.md" >/dev/null 2>&1; then
    echo "upgrade contract self-test failed: incomplete restore guide passed" >&2
    exit 1
  fi
  printf '%s\n' '  /api/admin/system/upgrades/restore-proofs:' > "$tmp/api.yaml"
  if check_retired_routes "$tmp/api.yaml" 2>/dev/null; then exit 1; fi
  ACT_LIB="$ROOT/deploy/scripts/lib-activation.py"
  OCI_SH="$ROOT/deploy/oci/compose-upgrade.sh"
  check_hook "$HOOK"
  check_activation_lib "$ACT_LIB"
  check_oci_compose "$OCI_SH"
  for edit in 's/source_catalog(old, require)/skip_catalog(old, require)/' 's/lib-activation\.py/other.py/' 's/lock_installation/no_lock/'; do
    sed "$edit" "$HOOK" >"$tmp/hook"
    if check_hook "$tmp/hook" 2>/dev/null; then echo "accepted $edit in hook" >&2; exit 1; fi
  done
  for edit in 's/O_NOFOLLOW/O_RDONLY/g' 's/activated/swapped/g' 's/16 \* 1024/32 * 1024/' \
    's/shutdown\.confirm(.*/pass/' 's/shutdown\.restart(.*/pass/' \
    's/schemaFloor"] == 1/schemaFloor"] == 0/' 's/legacySources") == \[\]/legacySources") is None/'; do
    sed "$edit" "$ACT_LIB" >"$tmp/lib-activation.py"
    if check_activation_lib "$tmp/lib-activation.py" 2>/dev/null; then echo "accepted $edit in activation lib" >&2; exit 1; fi
  done
  python3 - "$ACT_LIB" "$tmp/lib-activation.py" <<'PY'
import re, sys
from pathlib import Path
src = Path(sys.argv[1]).read_text(encoding="utf-8")
mutated, count = re.subn(r'check_proof\(plan\)(\s+snd\(child, "continue", sha\))', r'pass\1', src, count=1)
assert count == 1, count
Path(sys.argv[2]).write_text(mutated, encoding="utf-8")
PY
  if check_activation_lib "$tmp/lib-activation.py" 2>/dev/null; then echo "accepted removed final check_proof(plan) in activation lib" >&2; exit 1; fi
  for edit in 's/"release.json", "release.json.sig"} <= files.keys()/"release.json"} <= files.keys()/' \
    's/lib-activation\.py/other.py/' 's/"upgrade"/"other"/'; do
    sed "$edit" "$OCI_SH" >"$tmp/compose-upgrade.sh"
    chmod +x "$tmp/compose-upgrade.sh"
    if check_oci_compose "$tmp/compose-upgrade.sh" 2>/dev/null; then echo "accepted $edit in oci" >&2; exit 1; fi
  done
  chmod -x "$tmp/compose-upgrade.sh"
  if check_oci_compose "$tmp/compose-upgrade.sh" 2>/dev/null; then echo "accepted non-executable oci" >&2; exit 1; fi
  cp "$HOOK" "$tmp/hook"
  echo 'source /etc/setjoin/upgrade.env' >>"$tmp/hook"
  if check_hook "$tmp/hook" 2>/dev/null; then echo 'accepted shell policy' >&2; exit 1; fi
  for retired in 'admin/system/recovery/incidents/{id}/approve' 'recovery/uploads'; do
    printf '  /api/%s:\n' "$retired" > "$tmp/api.yaml"
    if check_retired_routes "$tmp/api.yaml" >/dev/null 2>&1; then
      echo "upgrade contract self-test failed: retired route passed" >&2
      exit 1
    fi
  done
  original_characterization="$REHEARSAL_CHARACTERIZATION"
  REHEARSAL_CHARACTERIZATION="$tmp/REHEARSAL.md"
  if check_rehearsal_characterization >/dev/null 2>&1; then
    echo "upgrade contract self-test failed: incomplete rehearsal characterization passed" >&2
    exit 1
  fi
  REHEARSAL_CHARACTERIZATION="$original_characterization"
  printf '%s\n' \
    '| Physical iOS device | OPEN | fixture |' \
    '| Physical Android device | OPEN | fixture |' \
    '| First-use operator timing drill | OPEN | fixture |' > "$tmp/u8-open.md"
  CONTINUITY_VERIFICATION="$tmp/u8-open.md"
  hold_output="$(check_rehearsal_u8_eligibility 2>&1 || true)"
  for gate in "Physical iOS device" "Physical Android device" "First-use operator timing drill"; do
    grep -Fq "$gate (OPEN)" <<<"$hold_output" || {
      echo "upgrade contract self-test failed: open hold omitted $gate" >&2
      exit 1
    }
  done
  printf '%s\n' \
    '| Physical iOS device | CLOSED | fixture |' \
    '| Physical Android device | CLOSED | fixture |' \
    '| First-use operator timing drill | CLOSED | fixture |' > "$tmp/u8-closed.md"
  CONTINUITY_VERIFICATION="$tmp/u8-closed.md"
  check_rehearsal_u8_eligibility >/dev/null || {
    echo "upgrade contract self-test failed: closed U8 fixture remained held" >&2
    exit 1
  }
  printf '%s\n' '| Physical iOS device | CLOSED | fixture |' > "$tmp/u8-missing.md"
  CONTINUITY_VERIFICATION="$tmp/u8-missing.md"
  if check_rehearsal_u8_eligibility >/dev/null 2>&1; then
    echo "upgrade contract self-test failed: missing U8 rows passed" >&2
    exit 1
  fi
  printf "%s\n" "INSERT INTO public.feature_toggles (key, enabled) VALUES ('feature.active', false);" >"$tmp/seed.sql"
  python3 "$ROOT/scripts/guards/check-baseline-seed.py" "$tmp/seed.sql" upgrade
  printf "%s\n" "INSERT INTO public.feature_toggles (key, enabled) VALUES ('feature.client_recovery_ingest', false);" >>"$tmp/seed.sql"
  if output="$(python3 "$ROOT/scripts/guards/check-baseline-seed.py" "$tmp/seed.sql" upgrade 2>&1)" ||
    [[ "$output" != *'retired feature toggle seeded: feature.client_recovery_ingest'* ]]; then
    echo "upgrade contract self-test failed: retired seed was not refused: $output" >&2
    exit 1
  fi
  echo "E_UPGRADE_CONTRACT_DRIFT problem=planted_incomplete_contract cause=required_U8_or_recovery_evidence_missing value=self-test-fixture fix='restore every named contract row and recovery instruction' rerun='bash scripts/guards/check-upgrade-contracts.sh'" >&2
  echo "upgrade contract self-test passed"
  exit 0
fi

if [ "$#" -ne 0 ]; then
  echo "usage: scripts/guards/check-upgrade-contracts.sh [--self-test|--rehearsal-extraction-eligible]" >&2
  exit 2
fi

check_guide "$GUIDE"
check_recovery_guide "$RECOVERY_GUIDE"
check_restore_guide "$RESTORE_GUIDE"
check_rehearsal_characterization

check_hook "$HOOK"
check_activation_lib "$ROOT/deploy/scripts/lib-activation.py"
check_oci_compose "$ROOT/deploy/oci/compose-upgrade.sh"
check_units "$ROOT/deploy"
contains_all "$ROOT/server/crates/domains/static/assets/openapi.full.yaml" '/api/admin/system/version:'
contains_all "$ROOT/deploy/scripts/install.sh" 'lock_installation' 'refuse_pending_package' \
  'source /usr/local/sbin/setjoinctl' 'start_or_restart_unlocked restart' \
  'install -d -o root -g root -m 0755 "$INSTALL_DIR"' 'chmod 0755 "$INSTALL_DIR/releases"'
contains_all "$ROOT/deploy/generated/unit-catalog.sh" 'flock -n 8' '/run/lock/setjoin-install.lock' \
  'package_transition_pending' '.package-shutdown-gate' '90-setjoin-shutdown.conf'
contains_all "$ROOT/deploy/scripts/setjoin-lifecycle.sh" 'lock_installation' 'package_operation manual' \
  'package_operation status' 'package_transition_pending' '--confirm-preserve-data'
contains_all "$ROOT/server/bins/mailctl/src/direct/migration.rs" 'lock_owner()' \
  'db.provision_and_verify()' 'db.verify_target()' 'handoff::exchange('
contains_all "$ROOT/server/crates/pg/src/rls_preflight.rs" 'FailClosedReleaseNPlus1'
if grep -Eq 'setjoin-updater|allow-updater-stop|render_updater_unit' \
  "$ROOT/deploy/generated/unit-catalog.sh" "$ROOT/deploy/scripts/"{setjoin-lifecycle,lib-livekit}.sh \
  "$ROOT/scripts/ci/build.sh"; then
  echo 'retired service still in lifecycle or build' >&2
  exit 1
fi
if grep -Eq 'activate-previous|setjoin-recovery' "$ROOT/deploy/scripts/upgrade.sh"; then exit 1; fi
bash "$ROOT/scripts/guards/check-installer-migration-order.sh"
python3 "$ROOT/scripts/guards/check-baseline-seed.py" "$ROOT/sql/dbschema/V001__baseline.sql" upgrade
verification="$ROOT/docs/verification/2026-08-01-transactional-updater-u3-u4-local.md"
for gate in \
  "Ubuntu same-set isolated restore" \
  "Ubuntu updater switch and rollback" \
  "Browser dangerous-state matrix" \
  "Final independent review"; do
  grep -Eq "^\\| $gate \\| (OPEN|CLOSED) \\|" "$verification" || {
    echo "[upgrade-contract] structured U3/U4 gate is missing: $gate" >&2; exit 1;
  }
done
check_retired_routes "$ROOT/server/crates/domains/static/assets/openapi.full.yaml"
deploy_test_tmp="$(mktemp -d)"
trap 'rm -rf "$deploy_test_tmp"' EXIT
deploy_test_names=(
  test-deploy-hardening.sh
  test-edge-tls-export.sh
  test-failover-render.sh
  test-federation-socket.sh
  test-federation-upgrade.sh
  test-imap-sockets.sh
  test-install-front-door.sh
  test-install-provision-render.sh
  test-livekit-render.sh
  test-setjoin-lifecycle.sh
  test-smtp-sockets.sh
  test-smtp-upgrade.sh
  test-tls-front-socket.sh
  test-tls-front-upgrade.sh
  test-package-upgrade.sh
  test-upgrade-rollback.sh
)
python3 "$ROOT/scripts/deploy/test-systemd-render.py"
deploy_test_pids=()
for idx in "${!deploy_test_names[@]}"; do
  script_name="${deploy_test_names[$idx]}"
  bash "$ROOT/deploy/scripts/$script_name" >"$deploy_test_tmp/$idx.log" 2>&1 &
  deploy_test_pids+=("$!")
done
deploy_test_failed=0
for idx in "${!deploy_test_pids[@]}"; do
  if ! wait "${deploy_test_pids[$idx]}"; then
    echo "[upgrade-contract] deploy/scripts/${deploy_test_names[$idx]} failed:" >&2
    cat "$deploy_test_tmp/$idx.log" >&2
    deploy_test_failed=1
  fi
done
if [ "$deploy_test_failed" -ne 0 ]; then
  exit 1
fi
grep -Fq 'Data purge is intentionally not implemented by this command.' \
  "$ROOT/deploy/scripts/setjoin-lifecycle.sh" || {
  echo "[upgrade-contract] lifecycle uninstall no longer fails closed around customer data" >&2
  exit 1
}
continuity_verification="$CONTINUITY_VERIFICATION"
for gate in \
  "Physical iOS device" \
  "Physical Android device" \
  "U8 full-program gate"; do
  grep -Eq "^\\| $gate \\| (OPEN|CLOSED) \\|" "$continuity_verification" || {
    echo "[upgrade-contract] structured U5/U8 gate is missing: $gate" >&2; exit 1;
  }
done
check_rehearsal_u8_eligibility || true
bash "$ROOT/deploy/oci/test-compose-upgrade.sh"
bash "$ROOT/scripts/guards/check-unified-deployment-contracts.sh"
echo 'Upgrade contracts passed for package lifecycle, listener handoff, recovery and historical holds.'
