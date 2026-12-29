---
name: verify-setjoin
description: Drive a live disposable Setjoin stack end-to-end like a user (Playwright Chromium + HTTP + mailctl) across Mail compose, Admin provisioning, Drive/Office versions, and Meet lobby authority. Use to prove UI/service behavior with surviving evidence artifacts.
---

# Verify Setjoin (End-to-End Stack Control)

Drives the real Setjoin stack (`setjoind`, `mailctl`, PostgreSQL 17, SeaweedFS S3, optional LiveKit SFU) through headless Chromium Playwright specs and strict read-only verification checks.

## Prerequisites

- Linux host with PostgreSQL 17 (`pg_isready`), `psql`, `weed` (SeaweedFS 4.56), `lsof`, `curl`, `openssl`, `python3`, Node 26, Rust/Cargo, and Playwright Chromium installed (`webmail/node_modules` populated).
- Disposable PostgreSQL cluster marked once with `bash scripts/ci/e2e-test-db-guard.sh --bootstrap`.
- Isolated ports so concurrent runs never collide:
  - `E2E_DB_NAME=mailserver_vskill_e2e`
  - `E2E_GATEWAY_PORT=18080`
  - `E2E_S3_PORT=19000` (derives master `19533`, volume `19540`, filer `19550`)
  - `E2E_SMTP_INBOUND_PORT=11025`, `E2E_SMTP_SUBMISSION_PORT=11587`, `E2E_IMAP_PORT=11143`
- Persistent evidence directory **outside** `$INSTANCE_DIR` so cleanup never deletes proofs: `EVIDENCE_DIR="/tmp/setjoin-verify-evidence-${RUN_ID}"`.

## Launch

Run from repository root. Ready means `start-test-stack.sh` prints `[e2e] All services ready` AND confirms listener ownership on every port (not just DB reachability).

```bash
export RUN_ID="vskill-$(date +%s)"
export EVIDENCE_DIR="/tmp/setjoin-verify-evidence-${RUN_ID}"
mkdir -p "$EVIDENCE_DIR"

export E2E_PGHOST=127.0.0.1 E2E_PGPORT=5432 E2E_PGUSER=mail E2E_PGPASSWORD=mail PGPASSWORD=mail
export E2E_DB_NAME=mailserver_vskill_e2e
export E2E_GATEWAY_PORT=18080 E2E_S3_PORT=19000
export E2E_SMTP_INBOUND_PORT=11025 E2E_SMTP_SUBMISSION_PORT=11587 E2E_IMAP_PORT=11143
export E2E_SKIP_WEBMAIL_BUILD=0 E2E_SKIP_RUST_BUILD=0

bash webmail/e2e/scripts/start-test-stack.sh >"$EVIDENCE_DIR/stack.log" 2>&1 &
STACK_PID=$!
echo "$STACK_PID" >"$EVIDENCE_DIR/stack.pid"

for _ in $(seq 1 180); do
  if grep -q '\[e2e\] All services ready' "$EVIDENCE_DIR/stack.log" 2>/dev/null; then break; fi
  if ! kill -0 "$STACK_PID" 2>/dev/null; then tail -40 "$EVIDENCE_DIR/stack.log"; exit 1; fi
  sleep 1
done
grep -q '\[e2e\] All services ready' "$EVIDENCE_DIR/stack.log"
```

## Doctor

Run the read-only health check before driving any feature or when anything looks off:

```bash
bash .agents/skills/verify-setjoin/scripts/doctor.sh \
  --base "http://127.0.0.1:${E2E_GATEWAY_PORT}" \
  --db "${E2E_DB_NAME}" \
  --pid-file "${EVIDENCE_DIR}/stack.pid"
```

Checks: supervisor PID alive, `GET /health` returns 200, `GET /.well-known/jwks.json` returns valid JSON keys, TCP listener on `E2E_GATEWAY_PORT` is active, and PostgreSQL reports a loaded `schema_migrations` version in `E2E_DB_NAME`. Zero mutations.

## Drive

Read [features/README.md](features/README.md) first, then open the target feature file:

- [Mail compose round-trip](features/mail-compose.md) (`webmail/e2e/compose-roundtrip.spec.ts`)
- [Admin provisioning](features/admin-provisioning.md) (`webmail/e2e/admin-crud.spec.ts`)
- [Drive & Office versions](features/drive-office-versions.md) (`webmail/e2e/office-foundation.spec.ts`)
- [Meet lobby authority](features/meet-lobby-authority.md) (`webmail/e2e/meet-live-ui.spec.ts` — requires `E2E_MEET_LIVE=1` + LiveKit Docker)

Standard invocation (from `webmail/`):

```bash
E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT}" \
E2E_DB_DSN="postgres://mail:mail@127.0.0.1:5432/${E2E_DB_NAME}" \
PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/playwright-report.json" \
npx playwright test e2e/admin-crud.spec.ts --project=admin-chromium \
  --output="$EVIDENCE_DIR/playwright-artifacts"
```

## Evidence

Store all proofs in `$EVIDENCE_DIR` (survives cleanup):

- Action & result: Playwright JSON report (`playwright-report.json`), screenshots/traces in `playwright-artifacts/`, and command stdout/exit code.
- Second-view verification: read back persisted state via product API or read-only `psql` query (never trust a toast or save button alone).
- Real user paths only: `e2e/fixtures/test` fails closed on `pageerror`, 5xx responses, asset 404s, and `console.error`.
- Record which feature ID and entry point were run; report skipped/gated features (such as LiveKit-gated Meet) explicitly rather than claiming coverage through another path.

## Cleanup

Stop only the supervisor PID recorded in `$EVIDENCE_DIR/stack.pid` (never kill by process name) and drop the disposable DB. Leave `$EVIDENCE_DIR` intact.

```bash
if [ -f "$EVIDENCE_DIR/stack.pid" ]; then
  STACK_PID="$(cat "$EVIDENCE_DIR/stack.pid")"
  kill -TERM "$STACK_PID" 2>/dev/null || true
  for _ in $(seq 1 30); do
    kill -0 "$STACK_PID" 2>/dev/null || break
    sleep 0.5
  done
  kill -KILL "$STACK_PID" 2>/dev/null || true
fi
PGPASSWORD=mail psql -h 127.0.0.1 -p 5432 -U mail -d postgres -v ON_ERROR_STOP=1 \
  -c "DROP DATABASE IF EXISTS ${E2E_DB_NAME} WITH (FORCE);"
ls -lh "$EVIDENCE_DIR"
```

## Helpers

- `scripts/doctor.sh` — read-only liveness, JWKS, listener, and schema version check:
  `bash .agents/skills/verify-setjoin/scripts/doctor.sh --base http://127.0.0.1:18080 --db mailserver_vskill_e2e --pid-file "$EVIDENCE_DIR/stack.pid"`
