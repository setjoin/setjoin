#!/usr/bin/env bash
# check-clients-licenses.sh — third-party licence policy for the clients Rust
# workspace (clients/Cargo.toml).
#
# 1. Policy drift (Python 3.11+ tomllib): clients/deny.toml [licenses] allow
#    must equal server/deny.toml's allow plus CDLA-Permissive-2.0
#    (webpki-roots / webpki-root-certs), [licenses.private] ignore must be
#    true, and every first-party client crate must set publish = false so
#    cargo-deny skips it as private (Setjoin's own licence is the root LICENSE).
# 2. Check the locked clients workspace against clients/deny.toml.
#    --require-tools fails without Python tomllib or the pinned cargo-deny.
#    Without arguments, report missing optional local tools as before.
#
# --self-test: the drift check must go red on a deny.toml whose allow-list
# lost an entry and on one with private.ignore = false.
set -euo pipefail
# shellcheck disable=SC1091
source "$(dirname "$0")/../_base.sh"

CLIENT_DENY="$ROOT/clients/deny.toml"
SERVER_DENY="$ROOT/server/deny.toml"
MANIFESTS=(
  "$ROOT/clients/Cargo.toml"
)
FIRST_PARTY=(
  "$ROOT/clients/rust/capability-session/Cargo.toml"
  "$ROOT/clients/rust/guard-core/Cargo.toml"
  "$ROOT/clients/rust/offline-core/Cargo.toml"
  "$ROOT/clients/rust/desktop-native/Cargo.toml"
  "$ROOT/clients/rust/native-shared/Cargo.toml"
  "$ROOT/clients/rust/setjoin-agent/Cargo.toml"
)

have_tomllib() { python3 -c 'import tomllib' >/dev/null 2>&1; }

policy_check() {
  python3 - "$1" "$SERVER_DENY" "${FIRST_PARTY[@]}" <<'PY'
import sys
import tomllib

client_path, server_path, *crates = sys.argv[1:]


def load(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


client, server = load(client_path), load(server_path)
errors = []
server_allow = set(server.get("licenses", {}).get("allow", []))
if not server_allow:
    errors.append(f"{server_path}: [licenses] allow is missing or empty")
want = server_allow | {"CDLA-Permissive-2.0"}
have = set(client.get("licenses", {}).get("allow", []))
if have != want:
    errors.append(
        f"{client_path}: [licenses] allow drifted from server-rust + CDLA-Permissive-2.0 "
        f"(missing {sorted(want - have)}, extra {sorted(have - want)})"
    )
if client.get("licenses", {}).get("private", {}).get("ignore") is not True:
    errors.append(f"{client_path}: [licenses.private] ignore must be true")
for crate in crates:
    if load(crate).get("package", {}).get("publish") is not False:
        errors.append(f"{crate}: [package] publish = false is required (first-party crate)")
for error in errors:
    print("✗ clients-licenses: " + error, file=sys.stderr)
sys.exit(1 if errors else 0)
PY
}

# Exercise the CLI rather than the local PATH. A successful drift check never
# substitutes for the actual Cargo policy command in the hosted job.
strict_mode_cases() (
  local dir="$1" guard="${BASH_SOURCE[0]}"
  export CARGO_BIN="$dir/cargo"
  cat >"$CARGO_BIN" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == "deny --version" ]]; then
  echo "cargo-deny ${TEST_DENY_VERSION:-0.19.0}"
  exit 0
fi
[[ $# == 9 && $1 == deny && $2 == --manifest-path && $3 == "$TEST_CLIENT_MANIFEST" &&
  $4 == --locked && $5 == check && $6 == --config && $7 == "$TEST_CLIENT_POLICY" &&
  $8 == licenses && $9 == sources ]] || exit 4
echo "checked exact policy"
exit "${TEST_DENY_RESULT:-0}"
SH
  chmod 0755 "$CARGO_BIN"
  export TEST_CLIENT_MANIFEST="$ROOT/clients/Cargo.toml" TEST_CLIENT_POLICY="$CLIENT_DENY"
  if ! bash "$guard" --require-tools >"$dir/report" 2>&1 ||
    ! grep -Fxq 'checked exact policy' "$dir/report" ||
    grep -Fq 'CLIENTS-LICENSES-SKIP' "$dir/report"; then
    echo "self-test: FAIL — strict mode did not check the locked manifest" >&2
    return 1
  fi
  if TEST_DENY_RESULT=1 bash "$guard" --require-tools >"$dir/report" 2>&1 ||
    ! grep -Fxq 'checked exact policy' "$dir/report"; then
    echo "self-test: FAIL — strict mode lost a policy failure" >&2
    return 1
  fi
  if TEST_DENY_VERSION=0.19.01 bash "$guard" --require-tools >"$dir/report" 2>&1 ||
    grep -Fq 'checked exact policy' "$dir/report"; then
    echo "self-test: FAIL — a different tool version was used" >&2
    return 1
  fi
  if CARGO_BIN="$dir/missing" bash "$guard" --require-tools >"$dir/report" 2>&1 ||
    ! grep -Fq 'cargo-deny 0.19.0' "$dir/report"; then
    echo "self-test: FAIL — missing cargo-deny was not diagnosed" >&2
    return 1
  fi
  if ! CARGO_BIN="$dir/missing" bash "$guard" >"$dir/report" 2>&1 ||
    ! grep -Fq 'CLIENTS-LICENSES-SKIP (reason=cargo-deny-not-found)' "$dir/report"; then
    echo "self-test: FAIL — local optional-tool behavior changed" >&2
    return 1
  fi
  printf '#!/usr/bin/env bash\nexit 1\n' >"$dir/python3"
  chmod 0755 "$dir/python3"
  if PATH="$dir:$PATH" bash "$guard" --require-tools >"$dir/report" 2>&1 ||
    ! grep -Fq 'tomllib' "$dir/report" || grep -Fq 'checked exact policy' "$dir/report"; then
    echo "self-test: FAIL — missing tomllib did not stop the policy run" >&2
    return 1
  fi
  echo "self-test: PASS (strict checks and local compatibility)"
)

selftest() {
  if ! have_tomllib; then
    echo "CLIENTS-LICENSES-SKIP (reason=python-without-tomllib) — self-test NOT run"
    return 0
  fi
  st_tmp="$(mktemp -d)"
  st_rc=0
  if ! policy_check "$CLIENT_DENY"; then
    echo "self-test: FAIL — the real clients/deny.toml is not green" >&2
    st_rc=1
  fi
  sed '/^  "MPL-2.0",$/d' "$CLIENT_DENY" >"$st_tmp/weak-allow.toml"
  sed 's/^ignore = true$/ignore = false/' "$CLIENT_DENY" >"$st_tmp/no-private.toml"
  for mutant in weak-allow no-private; do
    if cmp -s "$CLIENT_DENY" "$st_tmp/$mutant.toml"; then
      echo "self-test: FAIL — mutation $mutant did not apply" >&2
      st_rc=1
      continue
    fi
    if policy_check "$st_tmp/$mutant.toml" 2>/dev/null; then
      echo "self-test: FAIL — mutation $mutant stayed green" >&2
      st_rc=1
    fi
  done
  strict_mode_cases "$st_tmp" || st_rc=1
  rm -rf "$st_tmp"
  if [ "$st_rc" -eq 0 ]; then
    echo "self-test: PASS (real policy green, 2 injected violations fired)"
  fi
  return "$st_rc"
}

usage() {
  echo "usage: $0 [--self-test | --require-tools]" >&2
  exit 2
}

(($# <= 1)) || usage
required=0
case "${1:-}" in
  --require-tools) required=1 ;;
  --self-test)
    selftest
    exit $?
    ;;
  "") ;;
  *) usage ;;
esac

rc=0
if have_tomllib; then
  policy_check "$CLIENT_DENY" || rc=1
elif ((required)); then
  echo "clients-licenses: install Python 3.11+ with tomllib for the policy check" >&2
  exit 1
else
  echo "CLIENTS-LICENSES-SKIP (reason=python-without-tomllib) — policy drift check NOT run"
fi

CARGO_BIN="${CARGO_BIN:-cargo}"
if ! version="$("$CARGO_BIN" deny --version 2>/dev/null)"; then
  if ((!required)); then
    echo "CLIENTS-LICENSES-SKIP (reason=cargo-deny-not-found) — clients cargo-deny licences/sources NOT run"
    exit "$rc"
  fi
  version=
fi
if ((required)) && [[ "$version" != "cargo-deny 0.19.0" ]]; then
  echo "clients-licenses: install cargo-deny 0.19.0 using scripts/server-rust-lane-tools.sh --cargo-deny-only and add its directory to PATH" >&2
  exit 1
fi
if ((required)); then echo "$version"; fi
for manifest in "${MANIFESTS[@]}"; do
  echo "cargo deny (licenses, sources): ${manifest#"$ROOT"/}"
  "$CARGO_BIN" deny --manifest-path "$manifest" --locked check --config "$CLIENT_DENY" licenses sources || rc=1
done
exit "$rc"
