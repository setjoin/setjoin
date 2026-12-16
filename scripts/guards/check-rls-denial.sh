#!/usr/bin/env bash
# Every live FORCE target requires a foreign-row denial proof or a visible
# PENDING gap in rls-denial-allowlist.txt. Seed real rows before switching to
# setjoin_app. A worker can confirm the fixtures but bypasses RLS.
# Test overrides: RLS_DENIAL_{SCHEMA_DIR,TESTS_DIR,ALLOWLIST_FILE}.
set -euo pipefail

exec python3 -B "$(dirname "$0")/rls_coverage.py" denial
