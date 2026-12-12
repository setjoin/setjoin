#!/usr/bin/env bash
# Self-test for scripts/guards/check-edge-contract-ratchet.sh (#561).
# Proves:
#   1. Adding an uncovered non-JMAP/non-DAV route FAILS.
#   2. Unrelated prefix-sharing routes (`/david`, `/jmap-admin`) are NOT excluded and FAIL.
#   3. Excluded protocol routes (`/jmap/...`, `/dav/...`) PASS.
#   4. Dropping a covered route FAILS.
#   5. Raw `fetch('/api/settings/view')` in a `.svelte` route (with all 12 bindings intact) FAILS.
#   6. Raw interpolated template-literal ``fetch(`/api/messages/${id}/trace`)`` FAILS.
#   7. Invalid `--diff-base` fails closed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-edge-contract-ratchet.sh"
CATALOG="$ROOT/server/crates/edge-contract/src/route_catalog.rs"
SPEC="$ROOT/contracts/edge/openapi/edge.v1.yaml"
RATCHET="$ROOT/config/edge-contract-ratchet.json"
WEBMAIL_SRC="$ROOT/webmail/src"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/edge-ratchet-selftest.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# Exercise the same compiled registrations as setjoind. Each negative case
# requires the intended diagnostic so a build error cannot satisfy it.
python3 - "$CATALOG" "$tmp" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text()
out = Path(sys.argv[2])
anchor = '("GET", "/user/quota"),'
assert source.count(anchor) == 1
for case, addition in {
    "added": '("POST", "/settings/brand-new-uncovered-route"),',
    "prefix": '("GET", "/david/profile"), ("POST", "/jmap-admin"),',
    "protocol": '("POST", "/jmap/example"), ("GET", "/dav/contacts"),',
    "duplicate": anchor,
    "removed": "",
}.items():
    (out / (case + ".rs")).write_text(source.replace(anchor, (anchor if addition else "") + addition))
PY

reject() {
  local example="$1" reason="$2" output
  shift 2
  if output="$(bash "$GUARD" --catalog "$tmp/$example.rs" "$@" 2>&1)" ||
      ! grep -Fq "$reason" <<<"$output"; then
    printf 'SELF-TEST FAIL: %s expected %s, got %s\n' "$example" "$reason" "$output" >&2
    exit 1
  fi
}

reject added 'entry: POST /settings/brand-new-uncovered-route'
reject prefix 'entry: GET /david/profile'
reject prefix 'entry: POST /jmap-admin'
reject duplicate 'duplicate registration'
reject removed 'GET /user/quota'
bash "$GUARD" --catalog "$tmp/protocol.rs" >/dev/null

# A pre-existing uncovered route still needs a contract if the only change is
# its owner or admission policy. Use an isolated Git base so this remains a
# live test after all currently uncovered production routes have migrated.
(
  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
  base="$tmp/base"
  git init -q "$base"
  export GIT_DIR="$base/.git" GIT_WORK_TREE="$base"
  export GIT_AUTHOR_NAME='Fixture' GIT_AUTHOR_EMAIL='fixture@example.invalid'
  export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
  empty="$(git commit-tree "$(git mktree </dev/null)" -m empty)"
  reject protocol 'cannot read server/crates/edge-contract/src/route_catalog.rs' --diff-base "$empty"
  python3 - "$CATALOG" "$RATCHET" "$tmp" <<'PY'
import json
from pathlib import Path
import sys

catalog, ratchet, out = map(Path, sys.argv[1:])
marker = "pub static ROUTE_GROUPS: &[RouteGroup] = &["
source = catalog.read_text()
assert source.count(marker) == 1
group = """
    RouteGroup {
        scope: Scope::Outer,
        family: 2,
        target: Target::LocalRust,
        mount: Mount::Api,
        middleware: Some(Middleware { session: true, limiter: Some(RouteLimit::Admin) }),
        registrations: &[("GET", "/selftest/ownership")],
    },"""
for name, before, after in [
    ("original", "", ""),
    ("owner", "family: 2", "family: 3"),
    ("admission", "session: true", "session: false"),
    ("budget", "RouteLimit::Admin", "RouteLimit::Auth"),
    ("mount", "Mount::Api", "Mount::Root"),
    ("scope", "Scope::Outer", "Scope::Endpoint"),
    ("target", "Target::LocalRust", "Target::RustAuth"),
]:
    changed = group.replace(before, after)
    assert changed != group or name == "original"
    (out / (name + ".rs")).write_text(source.replace(marker, marker + changed))
policy = json.loads(ratchet.read_text())
policy["legacy_uncovered_routes"].append("GET /selftest/ownership")
(out / "policy.json").write_text(json.dumps(policy))
PY
  cd "$base"
  mkdir -p server/crates/edge-contract/src config
  cp "$tmp/original.rs" server/crates/edge-contract/src/route_catalog.rs
  cp "$tmp/policy.json" config/edge-contract-ratchet.json
  git add -- server/crates/edge-contract/src/route_catalog.rs config/edge-contract-ratchet.json
  revision="$(git commit-tree "$(git write-tree)" -m registrations)"
  bash "$GUARD" --catalog "$tmp/original.rs" --ratchet "$tmp/policy.json" --diff-base "$revision" >/dev/null
  for example in owner admission budget mount scope target; do
    reject "$example" 'entry: GET /selftest/ownership' --ratchet "$tmp/policy.json" --diff-base "$revision"
  done
)

# Drop a covered route from a copy of edge.v1.yaml
python3 - "$SPEC" "$tmp/spec_dropped.json" "$ROOT/scripts/guards/check-edge-contract-breaking.py" <<'PY'
import importlib.util, json, pathlib, sys
spec = importlib.util.spec_from_file_location("b", sys.argv[3])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
doc = mod.load_openapi(pathlib.Path(sys.argv[1]))
del doc["paths"]["/api/user/quota"]
pathlib.Path(sys.argv[2]).write_text(json.dumps(doc), encoding="utf-8")
PY

if bash "$GUARD" --openapi "$tmp/spec_dropped.json" --webmail-src "$WEBMAIL_SRC" --ratchet "$RATCHET" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: dropping a covered route was NOT caught" >&2
  exit 1
fi

# Build a clean copy of the bound webmail files (all current bindings intact!) so
# the raw-fetch regression tests isolate the raw-fetch check from the binding floor.
setup_bound_webmail() {
  local dir="$1"
  rm -rf "$dir"
  mkdir -p "$dir/routes/settings"
  python3 - "$WEBMAIL_SRC" "$dir" <<'PY'
import pathlib, shutil, sys
src_root = pathlib.Path(sys.argv[1])
dst_root = pathlib.Path(sys.argv[2])
for sub in ("lib", "routes"):
    base = src_root / sub
    if not base.is_dir():
        continue
    for p in base.rglob("*"):
        if not p.is_file() or p.suffix not in (".ts", ".svelte"):
            continue
        rel = p.relative_to(src_root).as_posix()
        if rel.endswith(".test.ts") or rel.endswith(".spec.ts") or rel.endswith("edge/schema.d.ts") or rel.endswith("edge/client.ts"):
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        if "$lib/edge/client" in text:
            target = dst_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, target)
PY
}

# Sanity: clean isolated webmail fixture with all bound files MUST PASS
setup_bound_webmail "$tmp/webmail_clean"
if ! bash "$GUARD" --openapi "$SPEC" --webmail-src "$tmp/webmail_clean" --ratchet "$RATCHET" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: clean isolated webmail fixture with all current bindings failed" >&2
  exit 1
fi

# Plant a raw fetch regression inside a .svelte route file (with all 12 bindings intact)
setup_bound_webmail "$tmp/webmail_raw_svelte"
cat >"$tmp/webmail_raw_svelte/routes/settings/+page.svelte" <<'EOF'
<script lang="ts">
async function bad() {
  await fetch('/api/settings/view', { method: 'PUT', body: '{}' });
}
</script>
EOF

out_raw_svelte="$(bash "$GUARD" --openapi "$SPEC" --webmail-src "$tmp/webmail_raw_svelte" --ratchet "$RATCHET" 2>&1 || true)"
if ! grep -q "raw fetch/httpRequest/typedFetch call to contracted path \`/api/settings/view\`" <<<"$out_raw_svelte"; then
  echo "SELF-TEST FAIL: raw fetch() in .svelte route did not trigger raw-fetch violation: $out_raw_svelte" >&2
  exit 1
fi

# Plant an interpolated template-literal raw fetch `/api/messages/${id}/trace`
setup_bound_webmail "$tmp/webmail_raw_tpl"
cat >"$tmp/webmail_raw_tpl/routes/settings/+page.svelte" <<'EOF'
<script lang="ts">
async function badTemplate(id: string) {
  await fetch(`/api/messages/${id}/trace`);
}
</script>
EOF

out_raw_tpl="$(bash "$GUARD" --openapi "$SPEC" --webmail-src "$tmp/webmail_raw_tpl" --ratchet "$RATCHET" 2>&1 || true)"
if ! grep -q "raw fetch/httpRequest/typedFetch call to contracted path \`/api/messages/\${id}/trace\`" <<<"$out_raw_tpl"; then
  echo "SELF-TEST FAIL: interpolated template-literal raw fetch was NOT caught: $out_raw_tpl" >&2
  exit 1
fi

# Invalid --diff-base MUST fail closed
if bash "$GUARD" --openapi "$SPEC" --webmail-src "$WEBMAIL_SRC" --ratchet "$RATCHET" --diff-base "nonexistent-ref-selftest-561" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: invalid --diff-base did not fail closed" >&2
  exit 1
fi

# Verify shared adminEdgeClient preset counts as a valid binding
mkdir -p "$tmp/webmail_admin_preset/lib/admin"
cat >"$tmp/webmail_admin_preset/lib/admin/sample.ts" <<'EOF'
import { adminEdgeClient } from '$lib/edge/client';
export const probe = () => adminEdgeClient.GET('/api/admin/roles');
EOF
python3 - "$RATCHET" "$tmp/ratchet_one.json" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
data["webmail_bound_routes_floor"] = 1
pathlib.Path(sys.argv[2]).write_text(json.dumps(data), encoding="utf-8")
PY
if ! bash "$GUARD" --openapi "$SPEC" --webmail-src "$tmp/webmail_admin_preset" --ratchet "$tmp/ratchet_one.json" >/dev/null 2>&1; then
  echo "SELF-TEST FAIL: adminEdgeClient preset binding was NOT recognized" >&2
  exit 1
fi

echo "check-edge-contract-ratchet self-test: PASS (uncovered route, /david prefix trap, dropped route, isolated .svelte raw fetch, interpolated \${id} fetch, adminEdgeClient preset, and bad --diff-base caught; JMAP excluded)"
