#!/usr/bin/env bash
# Check each reducer, policy and migration statement for a JIT activation gate.
source "$(dirname "$0")/../_base.sh"

if [ "${1:-}" = "-selftest" ]; then
  SELF_GUARD="$(cd "$(dirname "$0")" && pwd)/check-jit-coverage.sh"
  SELF_WORK="$(mktemp -d)"
  trap 'rm -rf "$SELF_WORK"' EXIT

  # Wrapped site: admin_role_assignments + active-filter + admin_assignment_active → PASS.
  cat > "$SELF_WORK/wrapped.sql" <<'SQL'
-- test fixture: WRAPPED — has admin_assignment_active; guard must pass.
CREATE OR REPLACE FUNCTION admin_test_wrapped(p_user_id bigint)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS(
    SELECT 1 FROM admin_role_assignments ra
     WHERE ra.user_id = p_user_id
       AND (ra.expires_at IS NULL OR ra.expires_at > now())
       AND admin_assignment_active(ra.eligible, ra.activated_until)
  );
$$;
SQL

  # Unwrapped site: admin_role_assignments + active-filter, NO admin_assignment_active → FAIL.
  cat > "$SELF_WORK/unwrapped.sql" <<'SQL'
-- test fixture: UNWRAPPED — missing admin_assignment_active; guard must fire.
CREATE OR REPLACE FUNCTION admin_test_unwrapped(p_user_id bigint)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS(
    SELECT 1 FROM admin_role_assignments ra
     WHERE ra.user_id = p_user_id
       AND (ra.expires_at IS NULL OR ra.expires_at > now())
  );
$$;
SQL

  ALLOW_EMPTY="$SELF_WORK/allow-empty.txt"
  : > "$ALLOW_EMPTY"

  ALLOW_CLASSIFIED="$SELF_WORK/allow-classified.txt"
  printf 'unwrapped.sql\tPOTENTIAL\tadmin_test_unwrapped\tselftest: classified site\n' \
    > "$ALLOW_CLASSIFIED"

  pass=0; sfail=0
  ok()  { echo "  ok: $1";   pass=$((pass+1)); }
  bad() { echo "  FAIL: $1"; sfail=$((sfail+1)); }

  echo "==> JIT-coverage guard self-test"

  # (A) Only the wrapped SQL file, empty allowlist → guard PASSES.
  rc_wrapped=0
  out_wrapped="$(JIT_SCAN_SQL_FILES="$SELF_WORK/wrapped.sql" \
    JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD" 2>&1)" || rc_wrapped=$?
  if [ "$rc_wrapped" -eq 0 ]; then
    ok "(A) wrapped SQL — guard passes"
  else
    bad "(A) wrapped SQL — guard FAILED (false-negative on wrapped site):"
    printf '%s\n' "$out_wrapped" | sed 's/^/        /'
  fi

  # (B) Only the unwrapped SQL file, empty allowlist → guard FAILS naming it.
  rc_unwrapped=0
  out_unwrapped="$(JIT_SCAN_SQL_FILES="$SELF_WORK/unwrapped.sql" \
    JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD" 2>&1)" || rc_unwrapped=$?
  if [ "$rc_unwrapped" -ne 0 ]; then
    ok "(B) unwrapped SQL — guard fires (exit $rc_unwrapped)"
  else
    bad "(B) unwrapped SQL — guard DID NOT fire (false-negative!)"
  fi
  if printf '%s' "$out_unwrapped" | grep -qi 'unwrapped.sql'; then
    ok "(B) unwrapped SQL — named in output"
  else
    bad "(B) unwrapped SQL — NOT named in output"
  fi

  # (C) Unwrapped SQL + classified allowlist → guard PASSES.
  rc_classified=0
  out_classified="$(JIT_SCAN_SQL_FILES="$SELF_WORK/unwrapped.sql" \
    JIT_ALLOWLIST_FILE="$ALLOW_CLASSIFIED" bash "$SELF_GUARD" 2>&1)" || rc_classified=$?
  if [ "$rc_classified" -eq 0 ]; then
    ok "(C) unwrapped + classified allowlist — guard passes"
  else
    bad "(C) unwrapped + classified allowlist — guard FAILED:"
    printf '%s\n' "$out_classified" | sed 's/^/        /'
  fi

  # (D) Both files + empty allowlist → guard fires on unwrapped, not on wrapped.
  rc_both=0
  out_both="$(JIT_SCAN_SQL_FILES="$SELF_WORK/wrapped.sql $SELF_WORK/unwrapped.sql" \
    JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD" 2>&1)" \
    || rc_both=$?
  if [ "$rc_both" -ne 0 ]; then
    ok "(D) both files, empty allowlist — guard fires"
  else
    bad "(D) both files, empty allowlist — guard DID NOT fire"
  fi
  if printf '%s' "$out_both" | grep -qi 'unwrapped.sql'; then
    ok "(D) unwrapped.sql named; wrapped.sql not named"
  else
    bad "(D) unwrapped.sql not named in output"
  fi

  echo ""
  # A wrapped function in a migration cannot cover a second, unwrapped function.
  mkdir -p "$SELF_WORK/dbschema" "$SELF_WORK/reducers"
  printf '%s\n' '-- baseline fixture' > "$SELF_WORK/dbschema/V001__baseline.sql"
  cp "$SELF_WORK/wrapped.sql" "$SELF_WORK/reducers/wrapped.sql"
  cat "$SELF_WORK/wrapped.sql" "$SELF_WORK/unwrapped.sql" > "$SELF_WORK/dbschema/V100__two_sites.sql"
  if out_mixed="$(JIT_SCHEMA_DIR="$SELF_WORK/dbschema" JIT_REDUCERS_DIR="$SELF_WORK/reducers" \
      JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD" 2>&1)" ||
    [[ "$out_mixed" != *'V100__two_sites.sql'* || "$out_mixed" != *'admin_test_unwrapped'* ]]; then
    bad "(E) mixed migration did not flag the unwrapped site: $out_mixed"
  else
    ok "(E) V100 migration flags the unwrapped site"
  fi

  cat > "$SELF_WORK/policy.sql" <<'SQL'
CREATE POLICY approval_policies_admin_only ON public.approval_policies
  USING (EXISTS (SELECT FROM public.admin_role_assignments ara
    WHERE ((ara.expires_at IS NULL) OR (ara.expires_at > now()))
      AND (NOT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'rbac.jit'), false)
           OR ara.eligible = false
           OR ara.activated_until > now())));
SQL
  if ! JIT_SCAN_SQL_FILES="$SELF_WORK/policy.sql" JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD"; then
    bad "(F) reviewed inline JIT policy was refused"
  fi
  sed 's/OR ara.activated_until > now()//' "$SELF_WORK/policy.sql" > "$SELF_WORK/weak_policy.sql"
  if out_policy="$(JIT_SCAN_SQL_FILES="$SELF_WORK/weak_policy.sql" \
      JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD" 2>&1)" ||
    [[ "$out_policy" != *'approval_policies_admin_only'* ]]; then
    bad "(F) weakened inline JIT policy was accepted: $out_policy"
  else
    ok "(F) weakened inline JIT policy was refused"
  fi

  sed 's/OR ara.activated_until > now())));/OR false) OR (false AND ara.activated_until > now())));/' \
    "$SELF_WORK/policy.sql" > "$SELF_WORK/unrelated_activation.sql"
  if out_policy="$(JIT_SCAN_SQL_FILES="$SELF_WORK/unrelated_activation.sql" \
      JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD" 2>&1)" ||
    [[ "$out_policy" != *'approval_policies_admin_only'* ]]; then
    bad "(G) unrelated activation was accepted as a JIT gate: $out_policy"
  else
    ok "(G) unrelated activation does not cover the expiry predicate"
  fi

  cat > "$SELF_WORK/unwrapped_do.sql" <<'SQL'
DO LANGUAGE /* option comment */ "plpgsql" $jit$
BEGIN
  -- A mention of admin_assignment_active(eligible, activated_until) is not a gate.
  PERFORM 1 FROM admin_role_assignments
    WHERE (expires_at IS NULL OR expires_at > now());
END;
$jit$;
DO LANGUAGE 'plpgsql' 'BEGIN
  PERFORM 1 FROM admin_role_assignments WHERE (expires_at IS NULL OR expires_at > now());
END;';
DO $jit$BEGIN
  PERFORM 1 FROM admin_role_assignments WHERE (expires_at IS NULL OR expires_at > now());
END;$jit$ LANGUAGE plpgsql;
SQL
  if out_do="$(JIT_SCAN_SQL_FILES="$SELF_WORK/unwrapped_do.sql" \
      JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD" 2>&1)" ||
    [[ "$out_do" != *'unwrapped_do.sql:1:'* || "$out_do" != *'unwrapped_do.sql:8:'* ||
      "$out_do" != *'unwrapped_do.sql:11:'* ]]; then
    bad "(H) unwrapped DO site was missed: $out_do"
  else
    ok "(H) both LANGUAGE positions and both body quote forms are checked"
  fi

  cat > "$SELF_WORK/safe_do.sql" <<'SQL'
DO LANGUAGE plpgsql $jit$
BEGIN
  PERFORM 1 FROM admin_role_assignments
    WHERE (expires_at IS NULL OR expires_at > now())
      AND admin_assignment_active(eligible, activated_until);
END;
$jit$;
DO LANGUAGE /* option comment */ plpgsql $jit$
BEGIN
  -- SELECT FROM admin_role_assignments WHERE expires_at is null or expires_at > now ( );
  RAISE NOTICE 'DO LANGUAGE plpgsql';
END;
$jit$;
SQL
  if out_do="$(JIT_SCAN_SQL_FILES="$SELF_WORK/safe_do.sql" \
      JIT_ALLOWLIST_FILE="$ALLOW_EMPTY" bash "$SELF_GUARD" 2>&1)"; then
    ok "(I) wrapped DO and comment-only filter pass"
  else
    bad "(I) wrapped DO or comment-only filter was rejected: $out_do"
  fi

  if [ "$sfail" -ne 0 ]; then
    echo "JIT-coverage guard self-test FAILED ($sfail/$((pass+sfail)) checks failed)."
    exit 1
  fi
  echo "JIT-coverage guard self-test: all $pass checks passed (guard fires and is precise)."
  exit 0
fi

python3 "$ROOT/scripts/guards/check-jit-coverage.py"
