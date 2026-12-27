#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  baseline="$tmp/V001__baseline.sql"
  check_seed() {
    python3 scripts/guards/check-baseline-seed.py "$baseline" mailbox
  }
  cat >"$baseline" <<'SQL'
CREATE FUNCTION public.mailbox_lifecycle_mailbox_delete_guard() RETURNS trigger
  LANGUAGE plpgsql AS $$
DECLARE
  v_binding text;
BEGIN
  IF v_binding = 'retained' AND (SELECT enabled FROM public.feature_toggles
                                  WHERE key = 'feature.mailbox_lifecycle_retention') THEN
    RAISE EXCEPTION 'retained mailbox requires approved purge' USING ERRCODE = 'BZ313';
  END IF;
END;
$$;
INSERT INTO public.feature_toggles (key, enabled, description)
  VALUES ('feature.mailbox_lifecycle_retention', false, 'retention');
SQL
  check_seed
  sed 's/false/true/' "$baseline" >"$tmp/enabled.sql"
  mv "$tmp/enabled.sql" "$baseline"
  if output="$(check_seed 2>&1)" || [[ "$output" != *'must be seeded off'* ]]; then
    echo "mailbox lifecycle self-test: enabled seed was not refused: $output" >&2
    exit 1
  fi
  sed -e 's/true/false/' -e "s/v_binding = 'retained'/v_binding = 'active'/" "$baseline" >"$tmp/wrong-trigger.sql"
  mv "$tmp/wrong-trigger.sql" "$baseline"
  if output="$(check_seed 2>&1)" || [[ "$output" != *'missing retained-mailbox refusal'* ]]; then
    echo "mailbox lifecycle self-test: missing retained-mailbox refusal was accepted: $output" >&2
    exit 1
  fi
  echo "mailbox lifecycle self-test: PASS"
  exit 0
fi

# Direct destructive SQL is intentionally centralized in reviewed reducers.
expected_reducers=$'sql/reducers/content_purge.sql\nsql/reducers/jmap_email.sql\nsql/reducers/mailbox_purge_execute.sql\nsql/reducers/notes_purge_user.sql\nsql/reducers/retention.sql\nsql/reducers/rust_admin_mailbox_delete.sql\nsql/reducers/rust_admin_user_delete.sql\nsql/reducers/rust_mailsec_quarantine.sql\nsql/reducers/scim_delete_group.sql\nsql/reducers/scim_delete_user.sql\nsql/reducers/transition_message_location.sql'
actual_reducers="$(grep -rliE 'DELETE[[:space:]]+FROM[[:space:]]+(users|mailboxes|messages|aliases)\b' \
  --include='*.sql' sql/reducers | sort || true)"
if [[ "$actual_reducers" != "$expected_reducers" ]]; then
  echo "mailbox lifecycle guard: unexpected destructive reducer" >&2
  diff -u <(printf '%s\n' "$expected_reducers") <(printf '%s\n' "$actual_reducers") || true
  exit 1
fi

grep -q 'direct user deletion is disabled' server/crates/admin-adapters/src/admin_users_lifecycle.rs
grep -q 'direct mailbox deletion is disabled' server/crates/http-adapters/src/mailboxes.rs
python3 scripts/guards/check-baseline-seed.py sql/dbschema/V001__baseline.sql mailbox

echo "mailbox lifecycle contracts: ok"
