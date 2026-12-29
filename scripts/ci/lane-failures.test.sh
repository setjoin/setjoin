#!/usr/bin/env bash
# Exercise the real lane entrypoints in an isolated tree with inert dependencies.
set -euo pipefail
ci="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
tmp="$(cd "$tmp" && pwd)"
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
mkdir -p bin scripts/{ci,guards} server/sample/tests webmail clients/desktop/electron
: > server/sample/tests/cases.rs
cp "$ci"/{quick-check.sh,precheck-integration.py,server-rust-parallel-lane.sh,verify-architecture-r2.sh} scripts/ci/
printf '%s\n' 'set -euo pipefail' 'ROOT="$PWD"' > scripts/_base.sh
while IFS= read -r guard; do
  : > "$guard"
done < <(grep -hoE 'scripts/guards/check-[a-z0-9-]+\.(sh|py)' scripts/ci/*.sh)

cat > bin/git <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *rev-parse*) printf '%040d\n' 1 ;;
  *--diff-filter=A*)
    if [[ -n "${ADDED:-}" ]]; then printf '%s\0' "$ADDED"; fi
    exit "${ADDED_RC:-0}" ;;
  *--name-only*)
    [[ -n "${CHANGED:-}" ]] || exit 0
    if [[ " $* " == *" -z "* ]]; then printf '%s\0' "$CHANGED"; else printf '"%s"\n' "$CHANGED"; fi ;;
  *) exit 2 ;;
esac
EOF
cat > bin/cargo <<'EOF'
#!/usr/bin/env bash
case "$1" in
  metadata) echo '{"packages":[{"name":"sample","manifest_path":"server/sample/Cargo.toml","targets":[{"kind":["test"],"name":"cases","src_path":"server/sample/tests/cases.rs"}]}]}' ;;
  deny) exit 0 ;;
  *) exit 2 ;;
esac
EOF
cat > bin/psql <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *"SELECT datname"*)
    if [[ ! -e checked ]]; then exit "${START_RC:-0}"; fi
    printf '%sslot_0\n%sslot_1\n' "$LANE_DB_PREFIX" "$LANE_DB_PREFIX" ;;
  *slot_0*) echo first >> drops; exit "${DROP_RC:-0}" ;;
  *slot_1*) echo second >> drops ;;
esac
EOF
cat > bin/tee <<'EOF'
#!/usr/bin/env bash
"$REAL_TEE" "$@" || exit $?
exit "${TEE_RC:-0}"
EOF
for tool in go npm rustc npx docker openssl; do
  printf '%s\n' '#!/usr/bin/env bash' 'echo fixture' > "bin/$tool"
done
chmod +x bin/*

expect_rc() {
  local expected="$1" rc=0
  shift
  env -i PATH="$PWD/bin:$PATH" REAL_TEE="$(command -v tee)" "$@" > output 2>&1 || rc=$?
  if [[ "$rc" != "$expected" ]]; then
    cat output >&2
    echo "expected exit $expected, got $rc" >&2
    exit 1
  fi
}

# Git quotes non-ASCII paths in line-oriented output. Both planners must see the owner.
changed="server/sample/src/café.rs"
expect_rc 0 CHANGED="$changed" bash scripts/ci/quick-check.sh plan
[[ "$(<lane-artifacts/packages.txt)" == sample ]]
expect_rc 0 CHANGED="$changed" python3 scripts/ci/precheck-integration.py plan plan
[[ "$(<plan/integration-select.txt)" == '-p sample --test cases' ]]
expect_rc 0 bash scripts/ci/quick-check.sh run
grep -Fq 'no Rust file added' output
expect_rc 1 ADDED_RC=19 bash scripts/ci/quick-check.sh run
grep -Fq 'git diff for added Rust files failed' output
cat > scripts/ci/quick-check-tests.sh <<'EOF'
[[ $# == 2 && "$1" == fmt && "$2" == "$ADDED" ]]
EOF
expect_rc 0 ADDED=$'example file\nname.rs' bash scripts/ci/quick-check.sh run
grep -Fq 'PASS: rustfmt --check added files (1)' output

# A failing first check must survive the second check, quick aggregation and logging.
echo 'exit "${DRIFT_RC:-0}"' > scripts/guards/check-edge-contract-drift.sh
arch=(bash scripts/ci/verify-architecture-r2.sh)
route_status() {
  python3 - "$1" <<'PY'
import json, sys
from pathlib import Path
pointer = json.loads(Path("test-results/architecture-r2/route/latest.json").read_text())
manifest = json.loads(Path(pointer["manifest"]).read_text())
if manifest["status"] != sys.argv[1] or manifest["verdict"] != sys.argv[1]:
    sys.exit("incorrect route verdict")
PY
}
expect_rc 0 "${arch[@]}" route
route_status pass
expect_rc 23 DRIFT_RC=23 "${arch[@]}" route
route_status failed
expect_rc 1 DRIFT_RC=23 "${arch[@]}" quick
grep -Fxq 'verify-architecture-r2: quick failed lanes: route' output
expect_rc 27 TEE_RC=27 "${arch[@]}" route
route_status failed

# Startup must stop before checks. At exit try both drops and preserve prior failures.
printf '%s\n' 'touch checked' 'exit "${CHECK_RC:-0}"' > scripts/guards/check-server-rust.sh
lane=(LANE_MODE=serial LANE_SKIP_SCHEMA=1 LANE_PG_PORT=1 PGPASSWORD="$RANDOM"
  LANE_ARTIFACT_DIR="$PWD/results" bash scripts/ci/server-rust-parallel-lane.sh)
for prefix in 'job_e2e_.' "job_e2e_$(printf '%032d' 0)"; do
  expect_rc 2 LANE_DB_PREFIX="$prefix" "${lane[@]}"
  grep -Fq 'invalid LANE_DB_PREFIX' output
done
expect_rc 1 START_RC=17 "${lane[@]}"
[[ ! -e checked && ! -e results/lane-complete.txt ]]
grep -Fq 'cannot list clone/slot databases (startup)' output
for pair in 0:0 0:1 29:1; do
  : > drops
  want=${pair%:*}
  if [[ "$pair" == 0:1 ]]; then want=1; fi
  expect_rc "$want" CHECK_RC="${pair%:*}" DROP_RC="${pair#*:}" "${lane[@]}"
  [[ "$(<drops)" == $'first\nsecond' ]]
  [[ "$(<results/lane-complete.txt)" == "rc=$want" ]]
  rm -f checked
done
echo 'CI lane failure tests passed'
