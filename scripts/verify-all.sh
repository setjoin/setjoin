#!/usr/bin/env bash
# Complete, fail-closed verification matrix for Setjoin.
#
# Every lane declares its inputs and side effects in `list`. No lane deploys,
# changes production state, or chooses an implicit remote origin. The browser
# lane accepts exactly one explicit http(s) origin through E2E_SERVER. Database
# lanes are limited to the disposable mailserver_test database owned by the
# existing test harness. Runtime artifacts stay in the documented project-local
# output directories.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-all}"

usage() {
  cat <<'EOF'
Usage: bash scripts/verify-all.sh <mode>

Modes and boundaries:
  list      Print this matrix; reads no project state and writes nothing.
  static    Lint, build, injection/structure guards, and Rust/Webmail static checks.
            Writes only normal compiler/package-manager caches and project build outputs.
  core      Rust server workspace, Webmail unit+coverage, DB-backed tests, pgTAP, and
            integrity checks. Recreates ONLY the disposable local database mailserver_test.
  clients   Host-runnable Rust workspace, Electron, and desktop-native.
            Writes only package caches and project build outputs; no network service.
  security  npm audits and RustSec / cargo-deny audits. The shipped desktop is Electron.
  protocol  Docker-backed IMAP connector E2E plus SMTP/LDAP Rust surface suites
            and the explicit local protocol contract. The external
            link-protect Safe Browsing lane is not part of `all`; run it only
            with its credentials/services through `scripts/dev/e2e.sh link-protect`.
  browser   Full Playwright against exactly E2E_SERVER, followed by the
            self-contained strict-CSP suite against its static-build loopback
            server. E2E_SERVER must be an exact http(s) origin. The full suite
            mutates only the explicitly named *_e2e or *_test database and its
            matching test service, then writes Playwright artifacts below
  browser-complete  Build disposable loopback ordinary + LiveKit stacks and run
            the default, CA/device, CSP, onboarding, and real-meeting matrices.
            E2E_SERVER, E2E_GATEWAY_PORT, and E2E_DB_NAME must identify that
            exact local stack; remote origins are rejected.
            webmail/test-results/.
  onboarding Disposable uninitialized-stack browser journey. Uses loopback
            ports 18081/18444/19001 and database mailserver_onboarding_e2e by
            default; never targets an external origin.
  backup    Run the backup library, serial mailctl backup/restore process
            suite and upgrade contracts. Requires an explicit disposable
            loopback TEST_DB_DSN with max_locks_per_transaction >= 256.
  performance
            Real Rust-gateway Webmail readiness/compression/cache browser lane.
            Uses the disposable mailserver_performance_e2e database and loopback
            ports; defaults to the five-sample CI surrogate.
  all       static + core + clients + protocol + backup. Does not silently
            select a URL.
  extended  all + browser. Requires explicit E2E_SERVER; fails closed when unavailable.

Inputs:
  DB_DSN / TEST_DB_DSN    Local test PostgreSQL; defaults target mailserver_test.
  E2E_SERVER              Exact browser-test origin, required by browser/extended.
  E2E_DB_DSN              Disposable *_e2e or *_test database used by browser tests.
  E2E_ALLOW_REMOTE_MUTATION=1
                          Required when E2E_SERVER is not a loopback origin.
  PLAYWRIGHT_BROWSER_RUNTIME
                          auto (default), host, connect, or container. Auto
                          fails closed outside the supported host matrix unless
                          PLAYWRIGHT_CONNECT_WS_ENDPOINT is supplied.
  PLAYWRIGHT_CONNECT_WS_ENDPOINT
                          Loopback ws(s) endpoint for a supported browser host.

Outputs:
  webmail/test-results/ and playwright-report/
  ordinary language/package build caches and project build directories
EOF
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "verify-all: required command not found: $1" >&2
    exit 1
  }
}

validate_origin() {
  : "${E2E_SERVER:?E2E_SERVER is required for the browser lane (for example http://127.0.0.1:4173)}"
  E2E_DB_DSN="${E2E_DB_DSN:-postgres://mail:mail@127.0.0.1:5432/mailserver_e2e}"
  export E2E_DB_DSN
  E2E_SERVER_VALUE="$E2E_SERVER" E2E_DB_DSN_VALUE="$E2E_DB_DSN" node -e '
    try {
      const origin = process.env.E2E_SERVER_VALUE;
      const dsn = process.env.E2E_DB_DSN_VALUE;
      let url;
      let db;
      try { url = new URL(origin); } catch { throw new Error("E2E_SERVER must be a valid URL"); }
      if (!["http:", "https:"].includes(url.protocol) || url.origin !== origin || url.username || url.password) {
        throw new Error("E2E_SERVER must be one exact http(s) origin without credentials, path, query, or fragment");
      }
      try { db = new URL(dsn); } catch { throw new Error("E2E_DB_DSN must be a valid PostgreSQL URL"); }
      if (!["postgres:", "postgresql:"].includes(db.protocol) || !/^\/(?:[^/]*_e2e|[^/]*_test)$/.test(db.pathname)) {
        throw new Error("E2E_DB_DSN must name a disposable *_e2e or *_test database");
      }
      if (!["127.0.0.1", "localhost", "[::1]"].includes(url.hostname) && process.env.E2E_ALLOW_REMOTE_MUTATION !== "1") {
        throw new Error("non-loopback E2E_SERVER requires E2E_ALLOW_REMOTE_MUTATION=1");
      }
    } catch (error) {
      console.error(`verify-all: ${error.message}`);
      process.exit(2);
    }
  '
}

run_static() {
  echo "==> [static] build"
  bash "$ROOT/scripts/ci/build.sh"
  echo "==> [static] local CI without database"
  bash "$ROOT/scripts/ci/ci-local.sh" --no-db
}

run_core() {
  echo "==> [core] canonical tests"
  bash "$ROOT/scripts/test.sh"
  echo "==> [core] Webmail dependency audit"
  (cd "$ROOT/webmail" && npm audit --audit-level=moderate)
}

run_clients() {
  require_command cargo
  require_command npm

  echo "==> [clients] Rust workspace tests"
  (cd "$ROOT/clients" && cargo test --workspace --all-targets --exclude native-shared)
  (cd "$ROOT/clients" && cargo test -p native-shared --lib)
  echo "==> [clients] Rust workspace clippy"
  (cd "$ROOT/clients" && cargo clippy --workspace --all-targets -- -D warnings)

  echo "==> [clients] RustSec workspace audit"
  require_command cargo-audit
  (cd "$ROOT/clients" && cargo audit -D unsound)

  echo "==> [clients] Electron unit, type, build, and patch-cadence gates"
  (cd "$ROOT/clients/desktop/electron" && npm test && npm run typecheck && npm run build && npm run check:patch-cadence && npm audit --audit-level=moderate)

  echo "==> [clients] desktop native-addon tests and export guard"
  (cd "$ROOT/clients/rust/desktop-native" && npm run build && npm test && npm audit --audit-level=moderate)
}

run_security() {
  require_command cargo-audit

  for dir in webmail clients/desktop/electron clients/rust/desktop-native; do
    echo "==> [security] npm audit $dir"
    (cd "$ROOT/$dir" && npm audit --audit-level=moderate)
  done

  echo "==> [security] RustSec server-rust workspace"
  (cd "$ROOT/server" && cargo deny --locked check)
  echo "==> [security] RustSec workspace"
  (cd "$ROOT/clients" && cargo audit -D unsound)
}

run_protocol() {
  require_command docker
  echo "==> [protocol] Docker IMAP connector E2E + SMTP/LDAP Rust surface suites"
  bash "$ROOT/scripts/dev/e2e.sh" all
}

run_browser() {
  require_command npm
  validate_origin
  echo "==> [browser] origin=$E2E_SERVER"
  (cd "$ROOT/webmail" &&
    E2E_SERVER="$E2E_SERVER" E2E_CSP_REQUIRE_GATEWAY_HEADER=1 \
      GUEST_E2E_EVIDENCE="$ROOT/webmail/test-results/guest-e2e-evidence" \
      bash "$ROOT/scripts/ci/playwright-supported.sh" -- npm run test:e2e)
  echo "==> [browser] strict CSP static-build origin=http://127.0.0.1:8199"
  (cd "$ROOT/webmail" &&
    E2E_CSP_REQUIRE_GATEWAY_HEADER=0 \
      bash "$ROOT/scripts/ci/playwright-supported.sh" -- npm run test:e2e:csp)
}

run_onboarding() {
  require_command curl
  require_command npm
  echo "==> [onboarding] disposable first-boot browser journey"
  bash "$ROOT/scripts/dev/e2e-onboarding.sh"
}

run_browser_complete() {
  require_command curl
  require_command docker
  require_command npm
  echo "==> [browser-complete] isolated complete browser matrix"
  bash "$ROOT/scripts/dev/e2e-browser-complete.sh"
}

run_backup() {
  : "${TEST_DB_DSN:?backup requires a dedicated disposable loopback TEST_DB_DSN}"
  echo "==> [backup] backup, restore and upgrade contracts"
  (
    cd "$ROOT/server"
    REQUIRE_DB=1 cargo test --locked -p setjoin-backup
    REQUIRE_DB=1 cargo test --locked -p setjoin-mailctl --test suite_misc --test direct_db --test suite_serial_mailctl -- --test-threads=1
  )
  bash "$ROOT/scripts/guards/check-upgrade-contracts.sh" --self-test
  bash "$ROOT/scripts/guards/check-rls-fail-closed-selftest.sh"
  bash "$ROOT/scripts/guards/check-upgrade-contracts.sh"
  bash "$ROOT/scripts/guards/check-agent-context-budget.sh"
}

run_performance() {
  echo "==> [performance] real Rust-gateway Webmail CI surrogate"
  bash "$ROOT/scripts/ci/verify-webmail-performance.sh" ci
}

run_all() {
  run_static
  run_core
  run_clients
  run_protocol
  run_backup
}

case "$MODE" in
  list | -h | --help) usage ;;
  static) run_static ;;
  core) run_core ;;
  clients) run_clients ;;
  security) run_security ;;
  protocol) run_protocol ;;
  browser) run_browser ;;
  browser-complete) run_browser_complete ;;
  onboarding) run_onboarding ;;
  backup) run_backup ;;
  performance) run_performance ;;
  all) run_all ;;
  extended)
    run_all
    run_browser
    ;;
  *)
    echo "verify-all: unknown mode: $MODE" >&2
    usage >&2
    exit 2
    ;;
esac
