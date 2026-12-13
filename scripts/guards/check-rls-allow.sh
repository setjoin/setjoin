#!/usr/bin/env bash
# Reconcile live FORCE tables with reducer writers and effective write
# policies. A missing policy once blocked meeting creation in V125, and the
# V135 chunk checks blocked derived members. Denial tests alone could pass
# in both cases. Each COVERED flow must exercise the real app role.
#
# A paired setjoin_owner predicate in USING and WITH CHECK is excluded.
# Worker-only policies still qualify. Record a PENDING reason when there
# is no legitimate setjoin_app write. See rls-allow-allowlist.txt.
# Test overrides: RLS_ALLOW_{SCHEMA_DIR,REDUCERS_DIR,TESTS_DIR,ALLOWLIST_FILE}.
set -euo pipefail

exec python3 -B "$(dirname "$0")/rls_coverage.py" allow
