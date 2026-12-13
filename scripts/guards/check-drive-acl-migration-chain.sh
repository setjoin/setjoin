#!/usr/bin/env bash
# Drive ACL migrations start at V184. The chain was a contiguous suffix
# V184..V193. Later phases include V255 (drive-space-update RLS backstop),
# V269 (Meet Drive-History ledger), V319 (shadow reducer retirement),
# V330 (version saves under an editor checkout) and V332 (conflict retries).
# The pinned sequence rejects unlisted, missing, duplicate, or out-of-order
# phases. Append new Drive ACL phases here after review.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DBSCHEMA_DIR="${DBSCHEMA_DIR:-$ROOT/sql/dbschema}"

# Reviewed drive-ACL chain, in order.
PINNED_CHAIN=(184 185 186 187 188 189 190 191 192 193 255 269 319 330 332)

check_chain() {
  local dir="$1" found expected v seen
  found="$({
    find "$dir" -maxdepth 1 -type f \( -name 'V[0-9]*__drive_*.sql' \
      -o -name 'V[0-9]*__directory_group_authority.sql' \
      -o -name 'V[0-9]*__drop_drive_acl_shadow_reducers.sql' \) -print
  } | sed -E 's#^.*/V([0-9]+)__.*#\1#' | awk '$1 >= 184' | sort -n)"
  if [ -z "$found" ]; then
    echo "drive ACL migration chain: missing V184 foundation" >&2
    return 1
  fi
  while IFS= read -r v; do
    if [[ " ${PINNED_CHAIN[*]} " != *" $v "* ]]; then
      echo "drive ACL migration chain: unplanned drive migration V$(printf '%03d' "$v") — review it before appending to PINNED_CHAIN (scripts/guards/check-drive-acl-migration-chain.sh)" >&2
      return 1
    fi
  done <<<"$found"
  for expected in "${PINNED_CHAIN[@]}"; do
    seen="$(printf '%s\n' "$found" | grep -cx "$expected" || true)"
    case "$seen" in
      0 | 1) ;;
      *)
        echo "drive ACL migration chain: duplicate drive migration V$(printf '%03d' "$expected")" >&2
        return 1
        ;;
    esac
  done
  local i=0
  for expected in "${PINNED_CHAIN[@]}"; do
    v="$(printf '%s\n' "$found" | sed -n "$((i + 1))p")"
    if [ -z "$v" ]; then
      echo "drive ACL migration chain: pinned phase V$(printf '%03d' "$expected") missing" >&2
      return 1
    fi
    if [ "$v" -ne "$expected" ]; then
      echo "drive ACL migration chain: expected V$(printf '%03d' "$expected") at position $((i + 1)), found V$(printf '%03d' "$v")" >&2
      return 1
    fi
    i=$((i + 1))
  done
}

if [ "${1:-}" = "--self-test" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  local_test() {
    local dir="$1" want="$2" out
    if out="$(check_chain "$dir" 2>&1)"; then
      [ "$want" = "pass" ] && return 0
      echo "check-drive-acl-migration-chain SELF-TEST FAILED: $3 was accepted" >&2
      return 1
    fi
    if [ "$want" = "fail" ]; then
      [[ "$out" == *"$4"* ]] && return 0
      echo "check-drive-acl-migration-chain SELF-TEST FAILED: $3 expected '$4', got: $out" >&2
      return 1
    fi
    echo "check-drive-acl-migration-chain SELF-TEST FAILED: $3 rejected unexpectedly: $out" >&2
    return 1
  }
  full_fixture() {
    local dir="$1" v
    mkdir -p "$dir"
    for v in "${PINNED_CHAIN[@]}"; do
      : >"$dir/V${v}__drive_phase.sql"
    done
    mv "$dir/V319__drive_phase.sql" "$dir/V319__drop_drive_acl_shadow_reducers.sql"
  }
  # Missing pinned phase: fail.
  rm -rf "$tmp/gap"
  full_fixture "$tmp/gap"
  rm "$tmp/gap/V185__drive_phase.sql"
  local_test "$tmp/gap" fail "pinned-phase gap" "expected V185"
  # Full pinned chain in order: pass.
  rm -rf "$tmp/full"
  full_fixture "$tmp/full"
  local_test "$tmp/full" pass "full pinned chain"
  # Unplanned phase: fail.
  : >"$tmp/full/V999__drive_unplanned.sql"
  local_test "$tmp/full" fail "unplanned phase" "unplanned drive migration V999"
  rm "$tmp/full/V999__drive_unplanned.sql"
  # Duplicate phase: fail.
  : >"$tmp/full/V188__drive_duplicate.sql"
  local_test "$tmp/full" fail "duplicate phase" "duplicate drive migration V188"
  rm "$tmp/full/V188__drive_duplicate.sql"
  rm "$tmp/full/V332__drive_phase.sql"
  local_test "$tmp/full" fail "missing conflict retry upgrade" "pinned phase V332 missing"
  rm "$tmp/full/V330__drive_phase.sql"
  local_test "$tmp/full" fail "missing checkout upgrade" "pinned phase V330 missing"
  : >"$tmp/full/V330__drive_version_checkout.sql"
  : >"$tmp/full/V332__drive_conflict_retry.sql"
  local_test "$tmp/full" pass "checkout and conflict retry upgrades"
  # Out-of-order file names cannot reorder the numeric sort, so a stale-number
  # rebase collision surfaces as unplanned/duplicate — covered above.
  echo "check-drive-acl-migration-chain: SELF-TEST OK — gap, unplanned, duplicate rejected; full pinned chain accepted"
  exit 0
fi

echo "==> Drive ACL migration chain (pinned sequence, V184..V193 + V255, V269, V319, V330, V332)"
check_chain "$DBSCHEMA_DIR"
echo "    pinned chain complete and in order."
