#!/usr/bin/env bash
# Self-test for scripts/guards/check-edge-contract-drift.sh (#561).
# Proves generated operation drift and Serde/OpenAPI disagreement are caught.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-edge-contract-drift.sh"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/edge-drift-selftest.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

rust="$ROOT/server/crates/edge-contract/src/generated.rs"
openapi="$ROOT/contracts/edge/openapi/edge.v1.yaml"
run_static() {
  EDGE_CONTRACT_REQUIRE_TOOLS=0 EDGE_CONTRACT_DIR="$tmp" \
    EDGE_COMMITTED_OPENAPI="$1" EDGE_COMMITTED_RS="$2" bash "$GUARD"
}

# Exercise the generator's wrapped form independently of the current catalog.
cat >"$tmp/wrapped.yaml" <<'YAML'
openapi: 3.1.0
paths:
  /api/notes/imports/{batchId}/items/{itemId}/resolve:
    post: {}
YAML
cat >"$tmp/wrapped.d.ts" <<'TS'
export interface paths {
    "/api/notes/imports/{batchId}/items/{itemId}/resolve": {};
}
TS
cat >"$tmp/wrapped.rs" <<'RS'
pub const CONTRACTED_OPERATIONS: &[(&str, &str)] = &[
    (
        "POST",
        "/api/notes/imports/{batchId}/items/{itemId}/resolve",
    ),
];
RS
EDGE_COMMITTED_TS="$tmp/wrapped.d.ts" run_static "$tmp/wrapped.yaml" "$tmp/wrapped.rs"

# The same path under another method must not satisfy the missing POST.
sed 's/"POST"/"GET"/' "$tmp/wrapped.rs" >"$tmp/missing.rs"
expected='EDGE-CONTRACT-DRIFT-FAIL: generated.rs missing operation ("POST", "/api/notes/imports/{batchId}/items/{itemId}/resolve")'
if output="$(EDGE_COMMITTED_TS="$tmp/wrapped.d.ts" run_static "$tmp/wrapped.yaml" "$tmp/missing.rs" 2>&1)" || [[ "$output" != "$expected" ]]; then
  echo "edge-contract-drift self-test: expected missing wrapped POST: $output" >&2
  exit 1
fi

grep -v '"/api/user/quota"' "$rust" >"$tmp/drifted.rs"
if output="$(run_static "$openapi" "$tmp/drifted.rs" 2>&1)" || [[ "$output" != *'generated.rs missing operation ("GET", "/api/user/quota")'* ]]; then
  echo "edge-contract-drift self-test: expected missing operation: $output" >&2
  exit 1
fi

awk '/^pub struct ProblemDetails / { print "#[serde(deny_unknown_fields)]" } { print }' "$rust" >"$tmp/strict.rs"
if output="$(run_static "$openapi" "$tmp/strict.rs" 2>&1)" || [[ "$output" != *'ProblemDetails uses deny_unknown_fields'* ]]; then
  echo "edge-contract-drift self-test: expected mismatched ProblemDetails schema: $output" >&2
  exit 1
fi
awk '{ print } /^    Common\.ProblemDetails:$/ { print "      additionalProperties: false" }' "$openapi" >"$tmp/strict.yaml"
run_static "$tmp/strict.yaml" "$tmp/strict.rs"

echo "check-edge-contract-drift self-test: PASS (operation drift and Serde mismatch caught)"
