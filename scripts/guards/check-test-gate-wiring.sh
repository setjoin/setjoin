#!/usr/bin/env bash
# CONTRACT: future-code-test-gates
# Guard the Webmail, client policy and server test gates and their CI wiring.
source "$(dirname "$0")/../_base.sh"
set -euo pipefail

TEST_SH="${TEST_GATE_TEST_SH:-$ROOT/scripts/test.sh}"
VERIFY_ALL="${TEST_GATE_VERIFY_ALL:-$ROOT/scripts/verify-all.sh}"
ONBOARDING="${TEST_GATE_ONBOARDING:-$ROOT/scripts/dev/e2e-onboarding.sh}"
PLAYWRIGHT_RUNNER="${TEST_GATE_PLAYWRIGHT_RUNNER:-$ROOT/scripts/ci/playwright-supported.sh}"
WORKFLOW="${TEST_GATE_WORKFLOW:-$ROOT/.github/workflows/webmail.yml}"
PR_WORKFLOW="$ROOT/.github/workflows/pr-precheck.yml"
BROWSER_WORKFLOW="$ROOT/.github/workflows/browser-complete.yml"
CLIENTS_WORKFLOW="${TEST_GATE_CLIENTS_WORKFLOW:-$ROOT/.github/workflows/clients.yml}"
PACKAGE_JSON="${TEST_GATE_PACKAGE:-$ROOT/webmail/package.json}"
VITE_CONFIG="${TEST_GATE_VITE:-$ROOT/webmail/vite.config.js}"
PLAYWRIGHT_CONFIG="${TEST_GATE_PLAYWRIGHT:-$ROOT/webmail/playwright.config.ts}"
CSP_CONFIG="${TEST_GATE_PLAYWRIGHT_CSP:-$ROOT/webmail/playwright.csp.config.ts}"
E2E_STACK="${TEST_GATE_E2E_STACK:-$ROOT/webmail/e2e/scripts/start-test-stack.sh}"
ARCHITECTURE_R2="${TEST_GATE_ARCHITECTURE_R2:-$ROOT/scripts/ci/verify-architecture-r2.sh}"
ARCHITECTURE_R2_METRICS="${TEST_GATE_ARCHITECTURE_R2_METRICS:-$ROOT/scripts/guards/check-architecture-r2-dx-metrics.sh}"
LANE_WORKFLOW="${TEST_GATE_LANE_WORKFLOW:-$ROOT/.github/workflows/server-rust-lane.yml}"
RUN_GUARDS="${TEST_GATE_RUN_GUARDS:-$ROOT/scripts/run-guards.sh}"
RUST_GUARD="${TEST_GATE_RUST_GUARD:-$ROOT/scripts/guards/check-server-rust.sh}"
RUST_RUNNER="${TEST_GATE_RUST_RUNNER:-$ROOT/scripts/ci/server-rust-parallel-lane.sh}"
CI_TEST_DIR="${TEST_GATE_CI_TEST_DIR:-$ROOT/scripts/ci}"
GUARDS_DIR="${TEST_GATE_GUARDS_DIR:-$ROOT/scripts/guards}"

require_literal() {
  local file="$1" literal="$2" label="$3"
  if [[ ! -f "$file" ]]; then
    echo "test-gate-wiring: missing $label: $file" >&2
    return 1
  fi
  if ! grep -Fq -- "$literal" "$file"; then
    echo "test-gate-wiring: $label is missing required wiring: $literal" >&2
    return 1
  fi
}

require_job_literal() {
  local file="$1" job="$2" literal="$3" label="$4"
  if [[ ! -f "$file" ]]; then
    echo "test-gate-wiring: missing $label: $file" >&2
    return 1
  fi
  if ! awk -v header="  ${job}:" -v literal="$literal" -v command_step="${5:-}" '
    $0 == header { in_job = 1; next }
    in_job && $0 ~ /^  [[:alnum:]_-]+:$/ { exit }
    in_job && command_step == "command-step" {
      if (/^      - /) { step++; run = ($2 == "run:" && $3 ~ /^[|]/) }
      if (/^        [^[:space:]#]/) run = ($1 == "run:" && $2 ~ /^[|]/)
      if (!step || !run || !sub(/^          +/, "")) next
      sub(/[[:space:]]+#.*$/, "")
      sub(/[[:space:]]+$/, "")
      if ($0 == literal) { found = 1; print step; exit }
      next
    }
    in_job && $0 !~ /^[[:space:]]*#/ && index($0, literal) { found = 1 }
    END { exit(found ? 0 : 1) }
  ' "$file"; then
    echo "test-gate-wiring: $label is missing required wiring in job $job: $literal" >&2
    return 1
  fi
}

# GitHub couples admission and merge-group status names (#707). Keep the
# trigger blocks unfiltered and check the commands inside the reporting job.
browser_policy() {
  local name group kind file
  name="\${{ github.event_name == 'merge_group' && 'browser-complete' || 'Full-stack browser-complete (ubuntu-24.04)' }}"
  group='browser-complete-${{ github.event_name }}-${{ github.event.merge_group.head_sha || github.run_id }}'
  for kind in pr full; do
    file="$1"
    shift
    if ! awk -v kind="$kind" -v name="$name" -v group="$group" '
      function exact_ver(s) {
        if (length(s) >= 2 &&
            ((substr(s, 1, 1) == sq && substr(s, length(s), 1) == sq) ||
             (substr(s, 1, 1) == "\"" && substr(s, length(s), 1) == "\"")))
          s = substr(s, 2, length(s) - 2)
        return s ~ /^[0-9]+\.[0-9]+\.[0-9]+$/
      }
      BEGIN { pr = kind == "pr"; sq = sprintf("%c", 39) }
      /^[[:space:]]*(#|$)/ { next }
      { sub(/[[:space:]]+#.*$/, "") }
      /^[^[:space:]]/ { section = $0; job = 0 }
      section == "on:" && $0 != "on:" { events = events $0 "|" }
      section == "concurrency:" {
        if ($0 == "  group: " group) isolated = 1
        if ($0 == "  cancel-in-progress: false") keep = 1
      }
      section == "jobs:" && /^  [^[:space:]]/ { job = ($0 == "  browser-complete:") }
      !job { next }
      /^    (if|needs|continue-on-error|strategy):/ || /^        continue-on-error:/ { bad = 1 }
      /^    name:/ { if (pr || $0 != "    name: " name) bad = 1; named = 1 }
      /^    runs-on: ubuntu-24.04$/ { hosted = 1 }
      /^    permissions:$/ { perms = 1; next }
      perms && /^    [^[:space:]]/ { perms = 0 }
      perms { if ($0 == "      contents: read") readonly = 1; else bad = 1 }
      /^      - (if|continue-on-error):/ { bad = 1 }
      /^      - / { step++; always = 0; checkout = 0; node = 0; rust = 0; run = 0 }
      /^      (- |  )uses:/ {
        ref = $0
        sub(/^      (- |  )uses:[[:space:]]*/, "", ref)
        sub(/[[:space:]]+$/, "", ref)
        if (ref !~ /^[^@[:space:]]+@[0-9a-f]+$/) bad = 1
        else {
          sub(/^.*@/, "", ref)
          if (length(ref) != 40) bad = 1
        }
      }
      /^        if:/ { if (pr || $0 != "        if: always()") bad = 1; always = 1 }
      /^        uses: actions\/checkout@/ { checkout = 1 }
      checkout && /^          ref:/ { bad = 1 }
      checkout && /^          persist-credentials: false$/ { head = 1 }
      /^      (- |  )uses: actions\/setup-node@/ { node = step; node_steps++ }
      node == step && /^          node-version:/ {
        val = $0
        sub(/^          node-version:[[:space:]]*/, "", val)
        sub(/[[:space:]]+$/, "", val)
        if (!exact_ver(val)) bad = 1
        node_pinned++
      }
      /^      (- |  )uses: dtolnay\/rust-toolchain@/ { rust = step; rust_steps++ }
      rust == step && /^          toolchain:/ {
        val = $0
        sub(/^          toolchain:[[:space:]]*/, "", val)
        sub(/[[:space:]]+$/, "", val)
        if (!exact_ver(val)) bad = 1
        rust_pinned++
      }
      /^        working-directory: webmail$/ { web = step }
      /^        run: npm run test:e2e:tools$/ && web == step { tools = 1 }
      /^        run: \|$/ { run = 1 }
      run && /^          bash scripts\/dev\/e2e-browser-complete.sh$/ && !always { matrix = step }
      /^        run: node webmail\/e2e\/scripts\/summarize-browser-complete.mjs --gate webmail\/test-results\/browser-complete$/ && always { summary = step }
      /^        uses: actions\/upload-artifact@/ && always { upload = step }
      /^          if-no-files-found: error$/ && upload == step { required = 1 }
      /^          retention-days: 14$/ && upload == step { retained = 1 }
      /^        run: docker rm -f setjoin-e2e-pg17 / && always { cleanup = step }
      END {
        if (bad || !hosted || !head || !node_steps || node_pinned != node_steps || rust_pinned != rust_steps) exit 1
        if (pr) exit !(events == "  pull_request:|" && readonly && tools && !named)
        exit !(events == "  merge_group:|    types: [checks_requested]|  schedule:|    - cron: \0470 4 * * *\047|  workflow_dispatch:|" &&
          isolated && keep && named && rust_steps && matrix && summary > matrix && upload > summary && required && retained && cleanup > upload)
      }
    ' "$file"; then
      echo "test-gate-wiring: invalid browser-complete $kind event, job, pins or evidence steps in $file" >&2
      return 1
    fi
  done
}

# #797: GITHUB_PATH takes effect only in subsequent steps of the same job.
# Require actual commands, not a mention in a step name or an optional scan.
client_commands=(
  'bash scripts/server-rust-lane-tools.sh --cargo-deny-only'
  'echo "$LANE_BIN_DIR" >> "$GITHUB_PATH"'
  'bash scripts/guards/check-clients-licenses.sh --self-test'
  'bash scripts/guards/check-clients-licenses.sh --require-tools'
)
client_inputs=('scripts/server-rust-lane-tools.sh' 'server/deny.toml')

require_clients_policy() {
  local workflow="$1" event path required step
  local -a steps=()
  for required in "${client_commands[@]}"; do
    step="$(require_job_literal "$workflow" clients-guards "$required" 'client licence policy' command-step)" || return 1
    steps+=("$step")
  done
  if ((steps[0] != steps[1] || steps[1] >= steps[2] || steps[2] != steps[3])); then
    echo 'test-gate-wiring: clients-guards must prepare cargo-deny and PATH in a step before both licence checks' >&2
    return 1
  fi
  for event in push pull_request; do
    for path in "${client_inputs[@]}"; do
      if ! awk -v event="  $event:" -v path="$path" '
        /^[^[:space:]#]/ { triggers = ($1 == "on:") }
        /^  [^[:space:]#]/ { selected = ($0 == event); paths = 0 }
        /^    [^[:space:]#]/ { paths = ($1 == "paths:") }
        triggers && selected && paths && $1 == "-" {
          gsub(/["\047]/, "", $2)
          if ($2 == path) found = 1
        }
        END { exit(found ? 0 : 1) }
      ' "$workflow"; then
        echo "test-gate-wiring: clients $event paths missing $path" >&2
        return 1
      fi
    done
  done
}

forbid_unittest_skip_in_dir() {
  local dir="$1" label="$2" f bad=0
  for f in "$dir"/test-*.py; do
    [[ -f "$f" ]] || continue
    if grep -nE '^[[:space:]]*[^#].*(self\.skipTest\(|@unittest\.skip)' "$f" >&2; then
      echo "test-gate-wiring: forbidden unittest skip in $label ($f)" >&2
      bad=1
    fi
  done
  return "$bad"
}

forbid_silent_selftest_skip() {
  local dir="$1" f bad=0
  for f in "$dir"/check-*.sh; do
    [[ -f "$f" ]] || continue
    if awk '
      /^[[:space:]]*#/ { next }
      /SELFTEST[-]SKIP/ { seen = NR }
      seen && (NR - seen) <= 10 && /(^|[[:space:];])return[[:space:]]+0([[:space:];]|$)/ { found = 1; exit }
      END { exit(found ? 0 : 1) }
    ' "$f"; then
      echo "test-gate-wiring: forbidden silent SELFTEST""-SKIP + return 0 in $f" >&2
      bad=1
    fi
  done
  return "$bad"
}

run_check() {
  local failed=0
  browser_policy "$PR_WORKFLOW" "$BROWSER_WORKFLOW" || failed=1
  require_clients_policy "$CLIENTS_WORKFLOW" || failed=1
  require_literal "$TEST_SH" 'npm run test:coverage' 'scripts/test.sh' || failed=1
  require_literal "$TEST_SH" 'run-guards.sh' 'scripts/test.sh structural guard manifest' || failed=1
  require_literal "$RUN_GUARDS" 'for g in "$ROOT"/scripts/guards/check-*.sh' 'run-guards filesystem manifest' || failed=1
  require_literal "$ARCHITECTURE_R2" 'check-native-contract-conformance.sh' 'Architecture R2 native static gate' || failed=1
  require_literal "$ARCHITECTURE_R2" 'native-contract-conformance.test.ts' 'Architecture R2 Electron recorder gate' || failed=1
  require_literal "$ARCHITECTURE_R2" 'local classification=warm samples=20 warmups=2' 'Architecture R2 scheduled p95 defaults' || failed=1
  require_literal "$ARCHITECTURE_R2" 'node "$METRICS" validate "$final_dir/aggregate.json"' 'Architecture R2 shared metrics validator' || failed=1
  require_literal "$ARCHITECTURE_R2" "src/routes/admin/(system)/features/features.test.ts" 'Architecture R2 registry UI reconciliation gate' || failed=1
  require_literal "$ARCHITECTURE_R2_METRICS" 'node "$METRICS" validate "$aggregate"' 'Architecture R2 local metrics consumer' || failed=1
  require_literal "$TEST_SH" 'bash "$ROOT/scripts/load-test-schema.sh"' 'scripts/test.sh schema reload' || failed=1
  require_literal "$TEST_SH" 'run-pgtap-evidence.sh" test-results/pgtap/sql.tap' 'scripts/test.sh pgTAP evidence' || failed=1
  require_literal "$TEST_SH" '"$ROOT/sql/tests/"*.pg' 'scripts/test.sh complete pgTAP selection' || failed=1
  require_literal "$TEST_SH" 'report-changed-coverage.mjs" --mode enforce' 'scripts/test.sh changed-coverage enforcement' || failed=1
  require_literal "$VERIFY_ALL" 'bash "$ROOT/scripts/test.sh"' 'scripts/verify-all.sh canonical core gate' || failed=1
  require_literal "$VERIFY_ALL" 'bash "$ROOT/scripts/ci/playwright-supported.sh" -- npm run test:e2e' 'scripts/verify-all.sh supported browser runner' || failed=1
  require_literal "$VERIFY_ALL" 'e2e-browser-complete.sh' 'scripts/verify-all.sh complete browser matrix' || failed=1
  require_literal "$ROOT/scripts/dev/e2e-browser-complete.sh" 'check-complete-browser-evidence.mjs' 'complete browser cross-phase evidence verifier' || failed=1
  require_literal "$ONBOARDING" 'bash "$ROOT/scripts/ci/playwright-supported.sh" --' 'onboarding supported browser runner' || failed=1
  require_literal "$PLAYWRIGHT_RUNNER" 'PLAYWRIGHT_CONNECT_WS_ENDPOINT' 'supported browser endpoint input' || failed=1
  require_literal "$PLAYWRIGHT_RUNNER" 'this Linux host is outside the supported browser matrix' 'unsupported Linux fail-closed gate' || failed=1
  require_literal "$WORKFLOW" 'run: npm run test:coverage' 'Webmail CI' || failed=1
  require_job_literal "$WORKFLOW" 'webmail-tests' 'run: npm run test:e2e:selftest' 'Webmail browser selftest' || failed=1
  require_literal "$PACKAGE_JSON" '"test:e2e:selftest": "npm run test:e2e:tools && npm run test:e2e:discovery && node e2e/scripts/selftest-fail-closed-fixture.mjs"' 'browser tools before discovery and fixture controls' || failed=1
  # With several paths in one invocation Node can silently ignore a missing file.
  require_literal "$PACKAGE_JSON" '"test:e2e:tools": "node --test scripts/check-browser-nightlies.test.mjs && node --test e2e/scripts/check-complete-browser-evidence.test.mjs && node --test e2e/scripts/summarize-browser-complete.test.mjs"' 'required browser evidence tests' || failed=1
  require_job_literal "$WORKFLOW" 'webmail-tests' "COVERAGE_BASE: \${{ github.event.pull_request.base.sha || github.event.before || (github.ref == 'refs/heads/main' && 'HEAD^' || 'refs/remotes/origin/main') }}" 'Webmail merge-base coverage input' || failed=1
  require_job_literal "$WORKFLOW" 'webmail-tests' 'fetch-depth: 0' 'Webmail merge-base checkout history' || failed=1
  require_literal "$WORKFLOW" 'run: node scripts/ci/report-changed-coverage.mjs --mode enforce' 'Webmail changed-coverage enforcement' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'pgtap' 'bash scripts/ci/run-pgtap-lane.sh scripts/pgtap-known-red.txt' 'server-rust lane pgTAP execution through the known-red runner' || failed=1
  require_literal "$ROOT/scripts/ci/run-pgtap-lane.sh" 'for suite in sql/tests/*.pg' 'pgTAP lane complete selection' || failed=1
  require_literal "$ROOT/scripts/ci/run-pgtap-lane.sh" 'scripts/ci/run-pgtap-evidence.sh test-results/pgtap/sql.tap' 'pgTAP lane unified evidence' || failed=1
  require_literal "$ROOT/scripts/ci/run-pgtap-lane.sh" 'STALE known-red pgTAP' 'pgTAP known-red ratchet' || failed=1
  require_literal "$LANE_WORKFLOW" 'needs: [plan, debug, build, roots, pgtap, guards,' 'server-rust lane aggregate gates on pgTAP and guards' || failed=1
  require_literal "$LANE_WORKFLOW" 'shard, queue]' 'server-rust lane aggregate gates on the merge-queue decision (queue appended last)' || failed=1
  require_literal "$LANE_WORKFLOW" 'python3 scripts/ci/lane-job-gate.py queue-role' 'server-rust lane queue job runs the queue-role decision' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'queue' 'actions: read' 'server-rust lane queue job reads Actions runs for failed later refs' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'queue' 'GH_TOKEN: ${{ github.token }}' 'server-rust lane queue step passes the token for the failed-run lookup' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'plan' 'needs: queue' 'server-rust lane plan waits for the queue decision' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'build' "needs.plan.outputs.mode != 'gone'" 'server-rust lane build does not run for a queue entry that left the queue' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'build' 'cargo nextest list --workspace --locked --message-format json' 'complete nextest selection' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'build' 'scripts/ci/lane-shard-plan.py --validate' 'validate unfiltered build selection' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'roots' 'bash scripts/ci/check-schema-fixture.sh --self-test' 'forward schema fixture staging verification' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'roots' 'bash scripts/ci/check-schema-fixture.sh 2>&1' 'forward schema fixture execution' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'shard' 'scripts/ci/lane-shard-plan.py --lane-list "$LANE_LIST"' 'native shard planner' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'shard' 'SERVER_RUST_NEXTEST_FILTER_FILE="$PLAN_DIR/shard-filter.toml"' 'apply planned selector filter' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'shard' 'LANE_SHARD: ${{ matrix.shard }}/${{ needs.plan.outputs.shard_count }}' 'shard assignment' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'shard' 'SERVER_RUST_STAGES: workspace' 'shard executes the workspace tests' || failed=1
  require_literal "$RUST_GUARD" 'scripts/ci/lane_evidence.py' 'validate actual nextest JUnit' || failed=1
  require_literal "$RUST_GUARD" 'scripts/ci/test-lane-nextest.py' 'pinned archive smoke in roots' || failed=1
  require_literal "$RUST_RUNNER" 'scripts/ci/export-rust-shard-coverage.py' 'shard profile reconciliation and LLVM export' || failed=1
  require_literal "$RUST_RUNNER" 'scripts/ci/merge-lane-shards.py --record "$LANE_SHARD"' 'bind shard proof to this run' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'shard' 'LANE_SHARD_COVERAGE_PROF_DIR=' 'server-rust lane shard job captures shard-wide coverage profiles' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'aggregate' 'fetch-depth: 0' 'server-rust lane aggregate merge-base checkout history' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'aggregate' 'scripts/ci/merge-lane-shards.py --list results/lane-list/lane-list.json' 'verify each shard against the build list and coverage' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'aggregate' '--fail-missing' 'Rust coverage rejects missing evidence' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'aggregate' 'steps.verified.outcome ==' 'require valid shard exports before reporting coverage' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'aggregate' 'report-rust-changed-coverage.py' 'server-rust lane aggregate runs Rust changed-line coverage gate' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'aggregate' "RUST_COVERAGE_MODE: \${{ github.event_name == 'merge_group' && 'enforce' || 'report' }}" 'server-rust lane aggregate enforces Rust changed-line coverage on merge_group' || failed=1
  require_literal "$ROOT/scripts/ci/lane-job-gate.py" '"roots", "pgtap", "guards", "shard"' 'server-rust lane aggregate requires the guards job' || failed=1
  require_literal "$LANE_WORKFLOW" 'python3 scripts/ci/lane-job-gate.py verdict' 'server-rust lane aggregate runs the gate verdict' || failed=1
  require_literal "$LANE_WORKFLOW" 'python3 scripts/ci/test-lane-job-gate.py' 'server-rust lane aggregate runs the gate tests first' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'guards' 'bash scripts/run-guards.sh --known-red scripts/guards-known-red.txt' 'server-rust lane runs every guard through run-guards.sh' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'guards' 'bash scripts/run-guards-selftest.sh' 'server-rust lane proves the known-red ratchet before the guards' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'guards' 'run: npm ci' 'server-rust lane guards job installs webmail dependencies' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'guards' 'docker cp "$cid:/usr/local/bin/cargo-deny"' 'server-rust lane guards job installs pinned cargo-deny from LANE_IMAGE' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'guards' 'cargo-deny 0.19.0' 'server-rust lane guards job verifies cargo-deny 0.19.0' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'guards' 'echo "DB_DSN=' 'server-rust lane guards job exports DB_DSN' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'guards' 'SERVER_RUST_STAGES: static' 'server-rust lane guards job runs check-server-rust static stage only' || failed=1
  require_job_literal "$LANE_WORKFLOW" 'guards' "needs.plan.outputs.debug != 'true'" 'server-rust lane guards job runs on every non-debug lane run (merge queue, main, dispatch)' || failed=1
  require_literal "$PACKAGE_JSON" '"test:coverage": "vitest run --coverage --reporter=default --reporter=json --outputFile.json=test-results/vitest.json"' 'Webmail package script' || failed=1
  require_literal "$VITE_CONFIG" "reporter: ['text', 'json', 'json-summary']" 'Webmail coverage reporters' || failed=1
  require_literal "$VITE_CONFIG" "include: ['src/**/*.{js,ts,svelte}']" 'Webmail whole-source denominator' || failed=1
  require_literal "$VITE_CONFIG" 'thresholds: { statements: 80, branches: 70, functions: 80, lines: 82 }' 'Webmail coverage thresholds' || failed=1
  require_literal "$PLAYWRIGHT_CONFIG" "outputFile: './test-results/playwright.json'" 'Playwright JSON reporter' || failed=1
  require_literal "$CSP_CONFIG" "?? './test-results/playwright-csp.json'" 'CSP Playwright JSON reporter default' || failed=1
  require_literal "$CSP_CONFIG" 'outputFile: JSON_REPORT' 'CSP Playwright JSON reporter wiring' || failed=1
  require_literal "$E2E_STACK" 'SMTP_INBOUND_ADDR="127.0.0.1:${SMTP_INBOUND_PORT}"' 'E2E loopback SMTP inbound listener' || failed=1
  require_literal "$E2E_STACK" 'SMTP_SUBMISSION_ADDR="127.0.0.1:${SMTP_SUBMISSION_PORT}"' 'E2E loopback SMTP submission listener' || failed=1
  require_literal "$E2E_STACK" 'IMAP_ADDR="127.0.0.1:${IMAP_PORT}"' 'E2E loopback IMAP listener' || failed=1
  require_literal "$E2E_STACK" 'if { [ -n "$AUTH_PID" ] && ! kill -0 "$AUTH_PID" 2>/dev/null; } || ! kill -0 "$GW_PID"' 'E2E unified host and optional auth child-exit readiness fence' || failed=1
  require_literal "$E2E_STACK" 'if [ "$ready" -ne 1 ]' 'E2E readiness timeout fence' || failed=1
  forbid_unittest_skip_in_dir "$CI_TEST_DIR" 'scripts/ci/test-*.py' || failed=1
  forbid_unittest_skip_in_dir "$GUARDS_DIR" 'scripts/guards/test-*.py' || failed=1
  forbid_silent_selftest_skip "$GUARDS_DIR" || failed=1
  [[ "$failed" -eq 0 ]]
}

if [[ "${1:-}" == "--self-test" ]]; then
  run_check >/dev/null
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  # Plant each violation in a private copy. A no-op substitution must fail.
  browser_mutant() {
    local source="$1" change="$2" pr="$PR_WORKFLOW" full="$BROWSER_WORKFLOW"
    sed "$change" "$source" >"$tmp/browser.yml"
    if [[ "$source" == "$pr" ]]; then pr="$tmp/browser.yml"; else full="$tmp/browser.yml"; fi
    if cmp -s "$source" "$tmp/browser.yml" || browser_policy "$pr" "$full" >/dev/null 2>&1; then
      echo "test-gate-wiring self-test: missed browser mutation $change in $source" >&2
      exit 1
    fi
  }
  browser_mutant "$PR_WORKFLOW" 's/^  pull_request:$/  pull_request: {paths: [webmail]}/'
  browser_mutant "$PR_WORKFLOW" 's/^  browser-complete:$/  other:/'
  browser_mutant "$PR_WORKFLOW" 's/^      contents: read$/      contents: write/'
  browser_mutant "$PR_WORKFLOW" 's/npm run test:e2e:tools/true/'
  browser_mutant "$BROWSER_WORKFLOW" '/^  merge_group:/d'
  browser_mutant "$BROWSER_WORKFLOW" '/^  workflow_dispatch:/d'
  browser_mutant "$BROWSER_WORKFLOW" '/cron:/d'
  browser_mutant "$BROWSER_WORKFLOW" 's/head_sha/base_sha/'
  browser_mutant "$BROWSER_WORKFLOW" 's/cancel-in-progress: false/cancel-in-progress: true/'
  browser_mutant "$BROWSER_WORKFLOW" 's/^    name:.*/    name: renamed/'
  browser_mutant "$BROWSER_WORKFLOW" '/bash scripts\/dev\/e2e-browser-complete.sh/d'
  browser_mutant "$BROWSER_WORKFLOW" 's/--gate/--require-verdict/'
  browser_mutant "$BROWSER_WORKFLOW" 's/if-no-files-found: error/if-no-files-found: warn/'
  browser_mutant "$BROWSER_WORKFLOW" '/if: always()/d'
  browser_mutant "$BROWSER_WORKFLOW" 's|uses: actions/cache@[0-9a-f]\{40\}|uses: actions/cache@v4|'
  browser_mutant "$BROWSER_WORKFLOW" 's|uses: dtolnay/rust-toolchain@[0-9a-f]\{40\}|uses: dtolnay/rust-toolchain@stable|'
  browser_mutant "$BROWSER_WORKFLOW" "s/toolchain: '[0-9][0-9]*\\.[0-9][0-9]*\\.[0-9][0-9]*'/toolchain: 'stable'/"
  browser_mutant "$BROWSER_WORKFLOW" '/^          toolchain:/d'
  for source in "$PR_WORKFLOW" "$BROWSER_WORKFLOW"; do
    browser_mutant "$source" 's/persist-credentials: false/persist-credentials: true/'
    browser_mutant "$source" 's|uses: actions/checkout@[0-9a-f]\{40\}|uses: actions/checkout@v7|'
    browser_mutant "$source" 's|uses: actions/setup-node@[0-9a-f]\{40\}|uses: actions/setup-node@v7|'
    browser_mutant "$source" "s/node-version: '[0-9][0-9]*\\.[0-9][0-9]*\\.[0-9][0-9]*'/node-version: '26'/"
    browser_mutant "$source" '/^  browser-complete:$/a\
    if: false'
    browser_mutant "$source" '/^  browser-complete:$/a\
    continue-on-error: true'
  done
  for required in "${client_commands[@]}"; do
    # Retain the literal in a different job. Downgrade strict mode in place.
    awk -v required="$required" '
      index($0, required) { if (sub(/ --require-tools/, "")) print; next }
      { print }
      END { print "  other-job:\n    steps:\n      - name: Moved\n        run: |\n          " required }
    ' "$CLIENTS_WORKFLOW" >"$tmp/clients.yml"
    if require_clients_policy "$tmp/clients.yml" >/dev/null 2>&1; then
      echo "test-gate-wiring self-test: accepted moved client command $required" >&2
      exit 1
    fi
  done
  # All four commands still exist in the right job, but PATH is exported too late.
  awk -v publish="${client_commands[1]}" -v scan="${client_commands[2]}" '
    index($0, publish) { delayed = $0; next }
    index($0, scan) { print delayed }
    { print }
  ' "$CLIENTS_WORKFLOW" >"$tmp/clients.yml"
  if require_clients_policy "$tmp/clients.yml" >/dev/null 2>&1; then
    echo 'test-gate-wiring self-test: accepted late client PATH export' >&2
    exit 1
  fi
  for event in push pull_request; do
    for path in "${client_inputs[@]}"; do
      awk -v event="  $event:" -v path="$path" '
        /^  [^[:space:]#]/ { selected = ($0 == event) }
        !(selected && index($0, path))
      ' "$CLIENTS_WORKFLOW" >"$tmp/clients.yml"
      if require_clients_policy "$tmp/clients.yml" >/dev/null 2>&1; then
        echo "test-gate-wiring self-test: accepted missing clients $event path $path" >&2
        exit 1
      fi
    done
  done
  printf '#!/usr/bin/env bash\nnpm test\n' >"$tmp/test.sh"
  original_test_sh="$TEST_SH"
  TEST_SH="$tmp/test.sh"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: plain npm test was accepted" >&2
    exit 1
  fi
  TEST_SH="$original_test_sh"
  printf 'name: fixture\nrun: npm test\n' >"$tmp/workflow.yml"
  original_package="$PACKAGE_JSON"
  for required in 'npm run test:e2e:tools' 'check-browser-nightlies.test.mjs' 'check-complete-browser-evidence.test.mjs' 'summarize-browser-complete.test.mjs'; do
    sed "s/$required/removed/" "$original_package" >"$tmp/unwired-browser.json"
    PACKAGE_JSON="$tmp/unwired-browser.json"
    if run_check >/dev/null 2>&1; then
      echo "test-gate-wiring self-test: browser selftest lost $required" >&2
      exit 1
    fi
  done
  PACKAGE_JSON="$original_package"
  original_workflow="$WORKFLOW"
  grep -Fv 'run: npm run test:e2e:selftest' "$original_workflow" >"$tmp/no-browser-selftest.yml"
  WORKFLOW="$tmp/no-browser-selftest.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: browser selftest missing from the Webmail job" >&2
    exit 1
  fi
  WORKFLOW="$original_workflow"
  WORKFLOW="$tmp/workflow.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: workflow without coverage was accepted" >&2
    exit 1
  fi
  WORKFLOW="$original_workflow"
  awk '
    $0 == "  webmail-tests:" { in_job = 1 }
    in_job && !removed && /fetch-depth: 0/ { removed = 1; next }
    { print }
  ' "$original_workflow" >"$tmp/workflow-shallow-webmail.yml"
  WORKFLOW="$tmp/workflow-shallow-webmail.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: shallow webmail checkout was accepted" >&2
    exit 1
  fi
  sed '/COVERAGE_BASE:/s/github.event.before .*/github.event.before }}/' "$original_workflow" >"$tmp/workflow-no-dispatch-base.yml"
  WORKFLOW="$tmp/workflow-no-dispatch-base.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: missing manual Webmail coverage base was accepted" >&2
    exit 1
  fi
  WORKFLOW="$original_workflow"
  original_lane="$LANE_WORKFLOW"
  sed 's/pgtap, guards,/pgtap,/; s/"pgtap", "guards"/"pgtap"/' "$original_lane" >"$tmp/lane-no-guards-gate.yml"
  LANE_WORKFLOW="$tmp/lane-no-guards-gate.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: lane aggregate without the guards job was accepted" >&2
    exit 1
  fi
  sed 's#bash scripts/run-guards.sh --known-red#true --known-red#' "$original_lane" >"$tmp/lane-no-guards-run.yml"
  LANE_WORKFLOW="$tmp/lane-no-guards-run.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: lane guards job that does not run run-guards.sh was accepted" >&2
    exit 1
  fi
  sed 's#bash scripts/ci/run-pgtap-lane.sh#true#' "$original_lane" >"$tmp/lane-no-pgtap-run.yml"
  LANE_WORKFLOW="$tmp/lane-no-pgtap-run.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: lane pgtap job that does not run run-pgtap-lane.sh was accepted" >&2
    exit 1
  fi
  sed '/^      actions: read$/d' "$original_lane" >"$tmp/lane-queue-no-actions-read.yml"
  LANE_WORKFLOW="$tmp/lane-queue-no-actions-read.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: lane queue job without actions: read was accepted" >&2
    exit 1
  fi
  LANE_WORKFLOW="$original_lane"
  sed 's#bash scripts/ci/check-schema-fixture.sh 2>\&1#true 2>\&1#' "$original_lane" >"$tmp/lane-no-schema-fixture.yml"
  LANE_WORKFLOW="$tmp/lane-no-schema-fixture.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: lane roots without the forward schema fixture was accepted" >&2
    exit 1
  fi
  LANE_WORKFLOW="$original_lane"
  sed '/report-rust-changed-coverage.py/d' "$original_lane" >"$tmp/lane-no-rust-changed-cov.yml"
  LANE_WORKFLOW="$tmp/lane-no-rust-changed-cov.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: lane aggregate without Rust changed-line coverage was accepted" >&2
    exit 1
  fi
  LANE_WORKFLOW="$original_lane"
  sed 's/RUST_COVERAGE_MODE:.*/RUST_COVERAGE_MODE: report/' "$original_lane" >"$tmp/lane-rust-cov-report-only.yml"
  LANE_WORKFLOW="$tmp/lane-rust-cov-report-only.yml"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: lane aggregate with report-only Rust coverage was accepted" >&2
    exit 1
  fi
  LANE_WORKFLOW="$original_lane"
  for required in 'lane-shard-plan.py --validate' 'lane-shard-plan.py --lane-list' 'SERVER_RUST_NEXTEST_FILTER_FILE=' \
    'LANE_SHARD_COVERAGE_PROF_DIR=' 'merge-lane-shards.py --list' '--fail-missing' 'steps.verified.outcome =='; do
    grep -Fv -- "$required" "$original_lane" >"$tmp/lane-missing-step.yml"
    LANE_WORKFLOW="$tmp/lane-missing-step.yml"
    if run_check >/dev/null 2>&1; then
      echo "test-gate-wiring self-test: accepted missing lane wiring $required" >&2
      exit 1
    fi
  done
  LANE_WORKFLOW="$original_lane"
  original_guard="$RUST_GUARD"
  grep -Fv 'scripts/ci/lane_evidence.py' "$original_guard" >"$tmp/no-junit.sh"
  RUST_GUARD="$tmp/no-junit.sh"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: accepted nextest without JUnit verification" >&2
    exit 1
  fi
  RUST_GUARD="$original_guard"
  original_runner="$RUST_RUNNER"
  grep -Fv 'scripts/ci/export-rust-shard-coverage.py' "$original_runner" >"$tmp/no-export.sh"
  RUST_RUNNER="$tmp/no-export.sh"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: accepted shard without coverage export" >&2
    exit 1
  fi
  RUST_RUNNER="$original_runner"
  printf 'export default {}\n' >"$tmp/playwright.config.ts"
  original_playwright_config="$PLAYWRIGHT_CONFIG"
  PLAYWRIGHT_CONFIG="$tmp/playwright.config.ts"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: Playwright config without JSON reporter was accepted" >&2
    exit 1
  fi
  PLAYWRIGHT_CONFIG="$original_playwright_config"
  sed "/?? '\.\/test-results\/playwright-csp.json'/d" "$CSP_CONFIG" >"$tmp/playwright.csp.config.ts"
  original_csp_config="$CSP_CONFIG"
  CSP_CONFIG="$tmp/playwright.csp.config.ts"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: CSP reporter without the retained default evidence path was accepted" >&2
    exit 1
  fi
  CSP_CONFIG="$original_csp_config"
  sed '/playwright-supported.sh.*npm run test:e2e/d' "$VERIFY_ALL" >"$tmp/verify-all-host-browser.sh"
  original_verify_all="$VERIFY_ALL"
  VERIFY_ALL="$tmp/verify-all-host-browser.sh"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: browser lane bypassed supported runner" >&2
    exit 1
  fi
  VERIFY_ALL="$original_verify_all"
  sed '/IMAP_ADDR="127.0.0.1:${IMAP_PORT}"/d' "$E2E_STACK" >"$tmp/e2e-stack-exposed-imap.sh"
  original_e2e_stack="$E2E_STACK"
  E2E_STACK="$tmp/e2e-stack-exposed-imap.sh"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: E2E stack without loopback IMAP was accepted" >&2
    exit 1
  fi
  for child in AUTH_PID GW_PID; do
    sed "/kill -0 .*\$$child/d" "$original_e2e_stack" >"$tmp/e2e-no-child-check.sh"
    E2E_STACK="$tmp/e2e-no-child-check.sh"
    if run_check >/dev/null 2>&1; then
      echo "test-gate-wiring self-test: accepted missing liveness check for $child" >&2
      exit 1
    fi
  done
  E2E_STACK="$original_e2e_stack"

  mkdir -p "$tmp/ci-skip"
  printf 'import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.%s("no")\n' 'skipTest' >"$tmp/ci-skip/test-demo.py"
  original_ci_test_dir="$CI_TEST_DIR"
  CI_TEST_DIR="$tmp/ci-skip"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: unittest skipTest in scripts/ci/test-*.py was accepted" >&2
    exit 1
  fi
  CI_TEST_DIR="$original_ci_test_dir"

  mkdir -p "$tmp/guards-skip"
  printf 'import unittest\nclass T(unittest.TestCase):\n    @unittest.%s("no")\n    def test_x(self):\n        pass\n' 'skip' >"$tmp/guards-skip/test-demo.py"
  original_guards_dir="$GUARDS_DIR"
  GUARDS_DIR="$tmp/guards-skip"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: @unittest.skip in scripts/guards/test-*.py was accepted" >&2
    exit 1
  fi

  mkdir -p "$tmp/guards-selftest-skip"
  printf '#!/usr/bin/env bash\necho "SELFTEST-%s (reason=missing)"\nreturn %s\n' 'SKIP' '0' >"$tmp/guards-selftest-skip/check-demo.sh"
  GUARDS_DIR="$tmp/guards-selftest-skip"
  if run_check >/dev/null 2>&1; then
    echo "test-gate-wiring self-test: silent SELFTEST""-SKIP + return 0 in check-*.sh was accepted" >&2
    exit 1
  fi
  GUARDS_DIR="$original_guards_dir"

  python3 "$ROOT/webmail/e2e/scripts/test-stack-lifecycle.py"
  echo "test-gate-wiring self-test: PASS"
  exit 0
fi

if [[ $# -ne 0 ]]; then
  echo "usage: check-test-gate-wiring.sh [--self-test]" >&2
  exit 2
fi

run_check
echo "test-gate-wiring: PASS"
