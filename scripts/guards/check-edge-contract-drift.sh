#!/usr/bin/env bash
# EdgeContract drift check (#561).
# Recompiles TypeSpec -> OpenAPI 3.1 -> TypeScript schema -> Rust plain serde
# DTOs into a temp directory and asserts byte-identical match against committed
# artifacts:
#   - contracts/edge/openapi/edge.v1.yaml
#   - webmail/src/lib/edge/schema.d.ts
#   - server/crates/edge-contract/src/generated.rs
#
# Set EDGE_CONTRACT_REQUIRE_TOOLS=1 (as in CI) to require full tsp/node
# regeneration; without node_modules installed, falls back to static structural
# parity validation across all three committed artifacts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
EDGE_DIR="${EDGE_CONTRACT_DIR:-$ROOT/contracts/edge}"
COMMITTED_OPENAPI="${EDGE_COMMITTED_OPENAPI:-$EDGE_DIR/openapi/edge.v1.yaml}"
COMMITTED_TS="${EDGE_COMMITTED_TS:-$ROOT/webmail/src/lib/edge/schema.d.ts}"
COMMITTED_RS="${EDGE_COMMITTED_RS:-$ROOT/server/crates/edge-contract/src/generated.rs}"

for f in "$COMMITTED_OPENAPI" "$COMMITTED_TS" "$COMMITTED_RS"; do
  if [ ! -f "$f" ]; then
    echo "EDGE-CONTRACT-DRIFT-FAIL: missing committed artifact $f" >&2
    exit 1
  fi
done

# Prefer user-local node under $HOME if present and not already on PATH.
if ! command -v node >/dev/null 2>&1 && [ -n "${HOME:-}" ] && [ -x "${HOME}/.local/node/bin/node" ]; then
  export PATH="${HOME}/.local/node/bin:$PATH"
fi

if command -v node >/dev/null 2>&1 && [ -x "$EDGE_DIR/node_modules/.bin/tsp" ] && [ -x "$EDGE_DIR/node_modules/.bin/openapi-typescript" ]; then
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/edge-contract-drift.XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT

  (
    cd "$EDGE_DIR"
    node --test scripts/gen-rust-dtos.test.mjs
    ./node_modules/.bin/tsp compile main.tsp \
      --option "@typespec/openapi3.emitter-output-dir=$tmp/openapi" \
      --option "@typespec/openapi3.output-file=edge.v1.yaml" >/dev/null
    ./node_modules/.bin/openapi-typescript "$tmp/openapi/edge.v1.yaml" -o "$tmp/schema.d.ts" >/dev/null 2>&1
    node scripts/gen-rust-dtos.mjs "$tmp/openapi/edge.v1.yaml" "$tmp/generated.rs" >/dev/null
  )

  fail=0
  if ! diff -u "$COMMITTED_OPENAPI" "$tmp/openapi/edge.v1.yaml"; then
    echo "EDGE-CONTRACT-DRIFT-FAIL: contracts/edge/openapi/edge.v1.yaml drifted from TypeSpec sources (run npm run build in contracts/edge/)" >&2
    fail=1
  fi
  if ! diff -u "$COMMITTED_TS" "$tmp/schema.d.ts"; then
    echo "EDGE-CONTRACT-DRIFT-FAIL: webmail/src/lib/edge/schema.d.ts drifted from OpenAPI 3.1 baseline (run npm run build in contracts/edge/)" >&2
    fail=1
  fi
  if ! diff -u "$COMMITTED_RS" "$tmp/generated.rs"; then
    echo "EDGE-CONTRACT-DRIFT-FAIL: server/crates/edge-contract/src/generated.rs drifted from OpenAPI 3.1 baseline (run npm run build in contracts/edge/)" >&2
    fail=1
  fi
  if [ "$fail" != 0 ]; then
    exit 1
  fi

  # Verify deny_unknown_fields <-> additionalProperties: false parity in Node (no python3 dependency).
  abs_openapi="$(cd "$(dirname "$COMMITTED_OPENAPI")" && pwd)/$(basename "$COMMITTED_OPENAPI")"
  abs_rs="$(cd "$(dirname "$COMMITTED_RS")" && pwd)/$(basename "$COMMITTED_RS")"
  (
    cd "$EDGE_DIR"
    node --input-type=module - "$abs_openapi" "$abs_rs" <<'JS'
import fs from 'node:fs';
import yaml from 'js-yaml';

const [, , openapiPath, rsPath] = process.argv;
const doc = yaml.load(fs.readFileSync(openapiPath, 'utf8'));
const rsText = fs.readFileSync(rsPath, 'utf8');
const schemas = (doc && doc.components && doc.components.schemas) || {};

function rustName(schemaKey) {
  const shortName = schemaKey.includes('.') ? schemaKey.split('.').pop() : schemaKey;
  const parts = shortName.match(/[a-zA-Z0-9]+/g) || [];
  return parts
    .map((p) => (/^[0-9]/.test(p) ? `V${p}` : p.charAt(0).toUpperCase() + p.slice(1)))
    .join('');
}

const byRustName = new Map();
for (const [key, schema] of Object.entries(schemas)) {
  const name = rustName(key);
  if (!byRustName.has(name)) byRustName.set(name, []);
  byRustName.get(name).push(schema);
}

function isClosedObjectSchema(schema) {
  if (typeof schema !== 'object' || schema === null) return false;
  if (schema.additionalProperties === false) return true;
  if (schema.unevaluatedProperties === false) return true;
  const u = schema.unevaluatedProperties;
  if (
    typeof u === 'object' &&
    u !== null &&
    Object.keys(u).length === 1 &&
    typeof u.not === 'object' &&
    u.not !== null &&
    !Array.isArray(u.not) &&
    Object.keys(u.not).length === 0
  ) {
    return true;
  }
  return false;
}

const errors = [];
const structRe = /^((?:[ \t]*#\[[^\n]*\][ \t]*\r?\n)+)[ \t]*pub struct (\w+)/gm;
for (const m of rsText.matchAll(structRe)) {
  const attrs = m[1];
  const name = m[2];
  if (!/#\[serde\(\s*deny_unknown_fields\s*\)\]/.test(attrs)) continue;
  const matches = byRustName.get(name) || [];
  if (matches.length !== 1 || !isClosedObjectSchema(matches[0])) {
    errors.push(
      `generated.rs ${name} uses deny_unknown_fields and requires a matching closed OpenAPI schema (additionalProperties: false or unevaluatedProperties: false / { not: {} })`
    );
  }
}

if (errors.length > 0) {
  for (const e of errors) console.error(`EDGE-CONTRACT-DRIFT-FAIL: ${e}`);
  process.exit(1);
}
JS
  )

  echo "edge-contract-drift: PASS (byte-identical OpenAPI 3.1, webmail schema.d.ts, and Rust generated.rs)"
  exit 0
fi

if [ "${EDGE_CONTRACT_REQUIRE_TOOLS:-0}" = "1" ]; then
  echo "EDGE-CONTRACT-DRIFT-FAIL: node + contracts/edge/node_modules required when EDGE_CONTRACT_REQUIRE_TOOLS=1" >&2
  exit 1
fi

# Static structural and Serde parity fallback when running inside a Rust-only container without node_modules.
python3 -B - "$COMMITTED_OPENAPI" "$COMMITTED_TS" "$COMMITTED_RS" "$ROOT/scripts/guards/check-edge-contract-breaking.py" <<'PY'
import importlib.util, pathlib, re, sys

openapi_path, ts_path, rs_path, helper_path = [pathlib.Path(p) for p in sys.argv[1:5]]
spec = importlib.util.spec_from_file_location("breaking", str(helper_path))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

doc = mod.load_openapi(openapi_path)
if not str(doc.get("openapi", "")).startswith("3.1."):
    print("EDGE-CONTRACT-DRIFT-FAIL: openapi version must be 3.1.x", file=sys.stderr)
    sys.exit(1)

ts_text = ts_path.read_text(encoding="utf-8")
rs_text = rs_path.read_text(encoding="utf-8")
# gen-rust-dtos.mjs wraps long tuples and adds a comma after the path.
rs_operations = set(re.findall(
    r'(?m)^[ \t]*\(\s*"([A-Z]+)"\s*,\s*"([^"\n]+)"\s*,?\s*\),',
    rs_text,
))
errors = []
for p, item in sorted((doc.get("paths") or {}).items()):
    if f'"{p}":' not in ts_text:
        errors.append(f"schema.d.ts missing path {p}")
    for m in ("get", "post", "put", "delete", "patch", "head", "options"):
        if isinstance(item, dict) and m in item:
            if (m.upper(), p) not in rs_operations:
                errors.append(f'generated.rs missing operation ("{m.upper()}", "{p}")')


def rust_name(schema_key):
    # Mirrors schemaRustName/toPascalCase in gen-rust-dtos.mjs.
    parts = re.findall(r"[a-zA-Z0-9]+", schema_key.rsplit(".", 1)[-1])
    return "".join("V" + part if part[0].isdigit() else part[0].upper() + part[1:] for part in parts)


schemas = (doc.get("components") or {}).get("schemas") or {}
schemas_by_rust_name = {}
for key, schema in schemas.items():
    schemas_by_rust_name.setdefault(rust_name(key), []).append(schema)

def is_closed_object_schema(schema):
    if not isinstance(schema, dict):
        return False
    if schema.get("additionalProperties") is False:
        return True
    un = schema.get("unevaluatedProperties")
    return un is False or un == {"not": {}}


structs = re.finditer(r"(?m)^((?:[ \t]*#\[[^\n]*\][ \t]*\n)+)[ \t]*pub struct (\w+)", rs_text)
for attrs, name in (struct.groups() for struct in structs):
    if not re.search(r"#\[serde\(\s*deny_unknown_fields\s*\)\]", attrs):
        continue
    matches = schemas_by_rust_name.get(name, [])
    if len(matches) != 1 or not is_closed_object_schema(matches[0]):
        errors.append(
            f"generated.rs {name} uses deny_unknown_fields and requires a matching closed OpenAPI schema (additionalProperties: false or unevaluatedProperties: false / {{ not: {{}} }})"
        )

if errors:
    for error in errors:
        print(f"EDGE-CONTRACT-DRIFT-FAIL: {error}", file=sys.stderr)
    sys.exit(1)
PY

echo "edge-contract-drift: PASS (static structural and Serde parity checks)"
