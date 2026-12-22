#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# check-deploy-doc-currency.sh — packaging/install doc-vs-code currency guard
# (GA-readiness G1, retired-docs:superpowers/plans/archive/2026-07-04-ga-readiness-program-index.md).
#
# WHY. The G0 readiness sweep found upgrade.sh pointing `systemctl stop
# mailserver` at a unit install.sh never creates (it creates `setjoind.service`)
# — every real upgrade would have failed at step 1. The same G1 pass then
# found upgrade.sh/backup.sh hardcoding `/opt/mailserver` + `chown
# mailserver:mailserver` while install.sh actually installs to `/opt/setjoin`
# under a `setjoin` system user, and DNSSEC_DANE_SETUP.md linking a doc path
# (`docs/specs/SECURITY.md`) that was renamed to `docs/ref/SECURITY.md`. Three
# instances of one class of bug: an operator-facing doc or script names an env
# var, config key, script path, or systemd unit that no longer resolves
# against the actual installer/config contract. This guard mechanizes that
# class so it fails at commit time instead of at a customer's 3am upgrade.
#
# HL-16 (#756). Check the guides and deployment scripts recursively, the
# OCI operator README and the service template. Keep generated builds,
# dependency trees, dev fixtures and monitoring dashboards out of the scan.
#
#   1. Backticked variables must resolve to a sample setting, an exact Rust
#      environment name, a known harness input or a named source below.
#   2. Repo-relative script and documentation paths must exist under ROOT.
#      Absolute deployment paths and API routes are outside that namespace.
#
#   3. Compare systemctl and journalctl references to the generated service
#      and socket catalog, template paths and documented dependencies below.
#
# Usage: scripts/guards/check-deploy-doc-currency.sh
#   DOCS_DIR=<dir>            isolated fixture guide tree (replaces the default guides and OCI README)
#   DEPLOY_SCRIPTS_DIR=<dir>  script tree (selftest)
#   CONFIG_ENV_SAMPLE=<file>  override config.env.sample (selftest)
#   SERVICE_FILE=<file>       override setjoind.service.template (selftest)
# Self-test: scripts/guards/check-deploy-doc-currency-selftest.sh — plants a dangling
# env var, a dangling script path, and a dead systemd unit; asserts each FIRES
# naming the offending line, then asserts the real repo passes clean.
# ──────────────────────────────────────────────────────────────────────────
source "$(dirname "$0")/../_base.sh"
set +e  # every fallible step below is checked explicitly

DOCS_DIR="${DOCS_DIR:-$ROOT/docs/guides}"
DEPLOY_SCRIPTS_DIR="${DEPLOY_SCRIPTS_DIR:-$ROOT/deploy/scripts}"
CONFIG_ENV_SAMPLE="${CONFIG_ENV_SAMPLE:-$ROOT/deploy/config.env.sample}"
SERVICE_FILE="${SERVICE_FILE:-$ROOT/deploy/setjoind.service.template}"
CONFIG_RUST_FILES=(
  "$ROOT/server/bins/setjoind/src/main.rs"
  "$ROOT/server/bins/setjoind/src/router.rs"
  "$ROOT/server/bins/setjoind/src/runtime/mod.rs"
  "$ROOT/server/bins/setjoind/src/runtime/routes.rs"
  "$ROOT/server/bins/setjoind/src/runtime/workers.rs"
  "$ROOT/server/crates/domains/platform/src/acme.rs"
  "$ROOT/server/crates/http-adapters/src/configuration/mod.rs"
  "$ROOT/server/crates/boot/src/host_config.rs"
  "$ROOT/server/bins/auth/src/config.rs"
  "$ROOT/server/bins/setjoind/src/lib.rs"
  "$ROOT/server/crates/domains/platform/src/config.rs"
)

echo "==> Deploy-doc currency guard"
echo "    docs: $DOCS_DIR/**/*.md"
echo "    deploy scripts: $DEPLOY_SCRIPTS_DIR/**/*.sh"

# Do not descend through directory links. A final empty record distinguishes
# a successful empty search from a failed or incomplete find.
collect_inputs() {
  local directory="$1" pattern="$2" input
  INPUTS=()
  [[ -d "$directory" && ! -L "$directory" ]] || return 1
  while IFS= read -r -d '' input; do
    [[ -n "$input" ]] || return 0
    # The diagnostics below use grep's file:line:match format.
    if [[ -L "$input" || ! -f "$input" || ! -r "$input" || "$input" == *:* || "$input" == *$'\n'* ]]; then
      echo "  [DEPLOY-DOC] unsafe scan input $input" >&2
      return 1
    fi
    INPUTS+=("$input")
  done < <(
    find -P "$directory" \
      -type d \( -name node_modules -o -name build -o -name .git \) -prune -o \
      ! -type d -name "$pattern" -print0 && printf '\0'
  )
  return 1
}

if [[ -L "$ROOT/docs" || -L "$ROOT/deploy" ]]; then
  echo "  [DEPLOY-DOC] missing or unsafe operator input under $ROOT" >&2
  exit 1
fi
if ! collect_inputs "$DOCS_DIR" '*.md' || [[ ${#INPUTS[@]} -eq 0 ]]; then
  echo "  [DEPLOY-DOC] could not collect *.md guides under $DOCS_DIR" >&2
  exit 1
fi
DOC_FILES=("${INPUTS[@]}")
# The real operator guide tree also owns the OCI README. Keep custom test
# inputs independent of ambient documentation and its sample configuration.
if [[ "$DOCS_DIR" -ef "$ROOT/docs/guides" ]]; then
  OCI_README="$ROOT/deploy/oci/README.md"
  if [[ -L "$ROOT/deploy/oci" || -L "$OCI_README" || ! -f "$OCI_README" || ! -r "$OCI_README" ]]; then
    echo "  [DEPLOY-DOC] missing or unsafe OCI README under $ROOT" >&2
    exit 1
  fi
  echo "    OCI: $OCI_README"
  DOC_FILES+=("$OCI_README")
fi
if ! collect_inputs "$DEPLOY_SCRIPTS_DIR" '*.sh'; then
  echo "  [DEPLOY-DOC] could not collect *.sh scripts under $DEPLOY_SCRIPTS_DIR" >&2
  exit 1
fi
SCRIPT_FILES=("${INPUTS[@]}")
fail=0

# Installer prompts, DNS provider inputs, sidecar settings and verification
# identities are independent of the server configuration schema.
declare -A AUXILIARY_ALLOW=(
  [SETJOIN_CONFIG_DIR]=1 [SETJOIN_ADMIN_EMAIL]=1 [NONINTERACTIVE]=1
  [INSTALL_DIR]=1 [DATA_DIR]=1 [ADMIN_PASSWORD]=1
  [CF_API_TOKEN]=1 [TEST_CF_API_TOKEN]=1 [TEST_ACME_DOMAIN]=1 [TEST_ACME_EMAIL]=1
  [TEST_EWS_CONFIG]=1 [DB_DIRECT_OWNER_DSN]=1
  [RTC_PORT_START]=1 [RTC_PORT_END]=1 [USE_EXTERNAL_IP]=1 [TURN_CERT]=1 [TURN_KEY]=1
  [EGRESS_ROOM_COMPOSITE_CPU_COST]=1 [EGRESS_CPUQUOTA]=1
  [FEDERATION_ENABLED]=1
  [RUN_PREFIX]=1 [REWIND_ATTEMPT]=1 [RUN_ID]=1
  [CARGO_BUILD_JOBS]=1 [CARGO_TARGET_DIR]=1
)

# Backticked uppercase identifiers in operator guides are not always
# configuration. Keep the exception narrow and self-verifying: each symbol is
# accepted only while its canonical implementation source still contains it.
declare -A DOCUMENTED_SYMBOL_SOURCE=(
  [SYS_ADMIN]="$ROOT/deploy/oci/compose.yml"
  [RUNTIME_SHA256]="$ROOT/deploy/oci/compose.yml"
  [CANDIDATE_SHA256]="$ROOT/deploy/oci/compose.yml"
  [RECOVERY_PROTECTED_KEY_ID]="$ROOT/deploy/oci/compose-upgrade.sh"
  [MAILCTL_SERVER]="$ROOT/server/bins/mailctl/src/client.rs"
  [MAILCTL_TOKEN]="$ROOT/server/bins/mailctl/src/client.rs"
  [MAILCTL_API_KEY]="$ROOT/server/bins/mailctl/src/client.rs"
  [E_OFFICE_EXTERNAL_GATE]="$ROOT/scripts/ci/verify-office-foundation.sh"
  [SETJOIN_CONNECTIVITY_PROFILE]="$ROOT/server/bins/mailctl/src/direct/sources.rs"
  [AUTO_RESTART_ON_UPGRADE]="$ROOT/deploy/scripts/package-postinstall.sh"
  [DB_BACKUP_DSN]="$ROOT/server/bins/mailctl/src/backup/recovery.rs"
  [RECOVERY_SET_HMAC_KEY_FILE]="$ROOT/server/bins/mailctl/src/backup/recovery.rs"
  [DB_ENCRYPTION_KEY_FILE]="$ROOT/server/bins/mailctl/src/backup/recovery.rs"
  [BACKUP_ACCESS_KEY_FILE]="$ROOT/server/bins/mailctl/src/backup/recovery.rs"
  [BACKUP_SECRET_KEY_FILE]="$ROOT/server/bins/mailctl/src/backup/recovery.rs"
  [TEST_DB_DSN]="$ROOT/scripts/verify-all.sh"
  [REWIND_ATTEMPT]="$ROOT/scripts/deploy/transactional-upgrade-rehearsal.sh"
  [RUN_PREFIX]="$ROOT/scripts/deploy/unified-deployment-readiness.sh"
  [RAIL_APPS]="$ROOT/webmail/src/lib/nav/navConfig.ts"
  [E_ARCH_R2_METRICS]="$ROOT/scripts/guards/check-architecture-r2-dx-metrics.sh"
  # TRUSTED_PROXY_IP (TRUSTED_PROXY_DEPLOYMENT.md): exact peer trust boundary read
  # via std::env::var in server/bins/auth/src/config.rs.
  [TRUSTED_PROXY_IP]="$ROOT/server/bins/auth/src/config.rs"
  # E2E_GATEWAY_FLIP_DIR (WEBMAIL_PERFORMANCE_VERIFICATION.md): the opt-in
  # webmail rehearsal seam — restarts ONLY the gateway against a validated
  # web root (start-test-stack.sh), keeping DB/SeaweedFS/authserver sessions
  # alive. Test-harness-only variable, never daemon config; accepted only
  # while its canonical implementation source still contains it.
  [E2E_GATEWAY_FLIP_DIR]="$ROOT/webmail/e2e/scripts/start-test-stack.sh"
  # Native test concurrency belongs to the runner, outside daemon configuration.
  [LANE_JOBS]="$ROOT/scripts/ci/server-rust-parallel-lane.sh"
  # Edge TLS/ACME PEM exporter and certbot deploy hook variables (#559,
  # EDGE_TLS_ACME_MIGRATION.md / DNSSEC_DANE_SETUP.md).
  [DANE_ENFORCE_KEY_PIN]="$ROOT/deploy/scripts/export-edge-pem.sh"
  [ALLOW_KEY_ROTATION]="$ROOT/deploy/scripts/export-edge-pem.sh"
  [DEST_DIR]="$ROOT/deploy/scripts/export-edge-pem.sh"
  [TLS_OWNER]="$ROOT/deploy/scripts/export-edge-pem.sh"
  [SOURCE_CERT]="$ROOT/deploy/scripts/export-edge-pem.sh"
  [SOURCE_KEY]="$ROOT/deploy/scripts/export-edge-pem.sh"
  [LOCK_FILE]="$ROOT/deploy/scripts/export-edge-pem.sh"
  [RENEWED_LINEAGE]="$ROOT/deploy/certbot-deploy-hook.sh.template"
  [EXPECTED_LINEAGE]="$ROOT/deploy/certbot-deploy-hook.sh.template"
  [TLS_EDGE_PROXY]="$ROOT/deploy/scripts/lib-livekit.sh"
)

# The installed catalog owns the service and socket allowlist.
source "$ROOT/deploy/generated/unit-catalog.sh"
declare -A OUR_UNIT_ALLOW=()
for unit in "${SETJOIN_ALL_UNITS[@]}"; do
  OUR_UNIT_ALLOW["$unit"]=1
  OUR_UNIT_ALLOW["$unit.service"]=1
done
for socket in "${SETJOIN_SOCKETS[@]}"; do
  [[ -f "$ROOT/deploy/$socket.template" ]] || { echo "missing socket template for $socket" >&2; exit 1; }
  OUR_UNIT_ALLOW["$socket"]=1
done
for path_tmpl in "$ROOT"/deploy/*.path.template; do
  [ -e "$path_tmpl" ] || continue
  OUR_UNIT_ALLOW["$(basename "$path_tmpl" .template)"]=1
done
if [ -f "$ROOT/deploy/setjoin-tls-export.service.template" ]; then
  OUR_UNIT_ALLOW["setjoin-tls-export"]=1
  OUR_UNIT_ALLOW["setjoin-tls-export.service"]=1
fi
declare -A INFRA_UNIT_ALLOW=(
  [postgresql]=1 [minio]=1 ["clamav@scan"]=1 [pgpool]=1 [pgbouncer]=1
  [caddy]=1 [angie]=1 ["certbot.timer"]=1 ["certbot.service"]=1
)
# Retired units that migration docs/scripts may explicitly `stop` or `disable`
# during upgrade cleanup (#560), but never `enable` or `start`.
declare -A RETIRED_CLEANUP_UNIT_ALLOW=(
  ["setjoin-acme.socket"]=1
)

# NOTE: all three checks below feed `IFS=: read -r file line ...`, so grep MUST
# print the filename. `-H` forces it: GNU grep OMITS the filename when given a
# single file (BSD grep always prints it), which shifted the fields and silently
# skipped every match on Linux for a lone doc file. Do not drop -H.
#
# ── Check 1: env vars / config keys ─────────────────────────────────────────
echo "-- env vars / config keys --"
n1=0
while IFS=: read -r file line rawtok; do
  [ -z "$rawtok" ] && continue
  var="${rawtok//\`/}"
  n1=$((n1 + 1))
  [ -n "${AUXILIARY_ALLOW[$var]:-}" ] && continue
  symbol_source="${DOCUMENTED_SYMBOL_SOURCE[$var]:-}"
  if [[ -n "$symbol_source" && -f "$symbol_source" && ! -L "$symbol_source" ]] &&
    grep -qwF "$var" "$symbol_source"; then continue; fi
  if [ -f "$CONFIG_ENV_SAMPLE" ] && grep -qE "^$var=" "$CONFIG_ENV_SAMPLE"; then continue; fi
  if grep -qF "\"$var\"" "${CONFIG_RUST_FILES[@]}" 2>/dev/null; then continue; fi
  echo "  [DEPLOY-DOC] $file:$line: \`$var\` has no sample setting, Rust environment name or owning declaration" >&2
  fail=1
done < <(grep -rHnoE '`[A-Z][A-Z0-9]*(_[A-Z0-9]+)+`' "${DOC_FILES[@]}")
echo "   $n1 token(s) checked."

# ── Check 2: script/doc paths ───────────────────────────────────────────────
# Known repo top-level dirs (+ "deploy" as the deploy shorthand
# docs commonly write) a real reference's first path segment must start
# with — this rejects noise picked up by the character class below (e.g. a
# `$ROOT/mailserver/...` bash-variable expansion in install.sh: since `$` is
# not a path char, the leftmost match starts at `ROOT/mailserver/...`, whose
# first segment `ROOT` isn't a real top-level dir, so it's correctly ignored
# rather than reported as a dangling path).
TOP_LEVEL_ALLOW=(server sql webmail api deploy clients docs scripts)
is_top_level_allowed() {
  local seg="$1" t
  for t in "${TOP_LEVEL_ALLOW[@]}"; do [ "$seg" = "$t" ] && return 0; done
  return 1
}

# `template` is a recognized path extension. Scripts and docs refer to source
# templates by repo path — e.g. install.sh's HA leg pins
# `deploy/failover.sh.template` and the render tests pin `setjoind.service.template`
# — and without `template` in the alternation the greedy regex truncated those
# references at the inner `.sh`/`.service` dot, manufacturing dangling paths
# (`deploy/failover.sh`) out of references that actually resolve. Recognizing the
# extension makes the guard check the WHOLE referenced path instead.

echo "-- script/doc paths --"
n2=0
while IFS=: read -r file line rawpath; do
  [ -z "$rawpath" ] && continue
  p="${rawpath//\`/}"
  [[ "$p" == /* ]] && continue  # deployment-target path or API route, not a repo file
  while [[ "$p" == ../* ]]; do p="${p#../}"; done
  seg="${p%%/*}"
  is_top_level_allowed "$seg" || continue  # not a repo-relative reference (e.g. a $VAR expansion)
  n2=$((n2 + 1))
  if [ -e "$ROOT/$p" ]; then continue; fi
  # Evidence guides intentionally name atomically published, ignored runtime
  # manifests. Accept only paths under a real test-results parent that Git
  # confirms is ignored; a typo outside that evidence boundary still fails.
  if [[ "$p" == */test-results/* ]]; then
    candidate="$ROOT/$p"
    parent="$candidate"
    while [ ! -d "$parent" ] && [ "$parent" != "$ROOT" ]; do parent="$(dirname "$parent")"; done
    if [ -d "$parent" ] && git -C "$ROOT" check-ignore -q "$candidate"; then continue; fi
  fi
  echo "  [DEPLOY-DOC] $file:$line: path '$p' does not resolve at \$ROOT/$p" >&2
  fail=1
done < <(grep -rHnoE '`?[A-Za-z0-9_./-]*/[A-Za-z0-9_./-]+\.(sh|md|go|service|sql|yml|yaml|json|template)`?' \
           "${DOC_FILES[@]}" "${SCRIPT_FILES[@]}" "$SERVICE_FILE" 2>/dev/null | sort -u)
echo "   $n2 path(s) checked."

# ── Check 3: systemd units ──────────────────────────────────────────────────
echo "-- systemd units --"
n3=0
while IFS=: read -r file line match; do
  [ -z "$match" ] && continue
  verb="$(printf '%s' "$match" | awk '{print $2}')"
  unit="$(printf '%s' "$match" | awk '{print $NF}')"
  n3=$((n3 + 1))
  [ -n "${OUR_UNIT_ALLOW[$unit]:-}" ] && continue
  [ -n "${INFRA_UNIT_ALLOW[$unit]:-}" ] && continue
  if [ -n "${RETIRED_CLEANUP_UNIT_ALLOW[$unit]:-}" ] && { [ "$verb" = "disable" ] || [ "$verb" = "stop" ]; }; then
    continue
  fi
  echo "  [DEPLOY-DOC] $file:$line: systemd reference names unit '$unit' — it is not in the generated Setjoin unit catalog or the known infrastructure list" >&2
  fail=1
done < <(grep -rHnoE '(^|[[:space:];|&(!])systemctl [a-z-]+( --?[A-Za-z0-9@._=-]+)* [A-Za-z0-9_][A-Za-z0-9@._-]*|(^|[[:space:];|&(!])journalctl -u [A-Za-z0-9_][A-Za-z0-9@._-]*' "${DOC_FILES[@]}" "${SCRIPT_FILES[@]}" 2>/dev/null)
echo "   $n3 systemd reference(s) checked."

if [ "$fail" -ne 0 ]; then
  echo ""
  echo "Deploy-doc currency guard FAILED (see above)." >&2
  exit 1
fi

echo ""
echo "Deploy-doc currency guard: clean."
