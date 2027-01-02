---
name: verify-setjoin
description: Drive a live disposable Setjoin stack end-to-end like a user (Playwright Chromium + HTTP + mailctl) across 20 feature maps covering Mail, Calendar, Contacts/Tasks/Notes, Chat/Approvals/Compliance, Drive/Git/Office 10-app suite, Meet, Auth/CA/Agent OAuth, User Settings, ERP, Admin, Migration, and mailctl CLI. Use to prove UI/service behavior with surviving evidence artifacts.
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
# Activates RUST_WORKERS_ON (including work-queue) required for compose undo-send delivery.
export E2E_BROWSER_COMPLETE=1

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
  --pid-file "${EVIDENCE_DIR}/stack.pid" \
  --proof "${EVIDENCE_DIR}/doctor-pass.json"
```

Checks: supervisor PID alive, `GET /health` returns 200, `GET /.well-known/jwks.json` returns valid JSON keys, TCP listener on `E2E_GATEWAY_PORT` is active, and PostgreSQL reports a loaded `schema_migrations` version in `E2E_DB_NAME`. Zero mutations. When `--proof` is supplied, writes a JSON receipt (`"ok": true` on pass, `"ok": false` with `"error"` on failure) even when exiting non-zero.

## Drive

Read [features/README.md](features/README.md) first (20/20 user-facing feature maps), then open the target feature file. Core Playwright specs include:

- [Mail compose round-trip](features/mail-compose.md) (`webmail/e2e/compose-roundtrip.spec.ts`)
- [Admin provisioning](features/admin-provisioning.md) (`webmail/e2e/admin-crud.spec.ts`)
- [Drive & Office versions](features/drive-office-versions.md) (`webmail/e2e/office-foundation.spec.ts`)
- [Meet lobby authority](features/meet-lobby-authority.md) (`webmail/e2e/meet-live-ui.spec.ts` — requires `MEET_LIVE_UI=1` + LiveKit Docker)
- Plus 16 additional maps indexed in [features/README.md](features/README.md) covering reading/search/rules, sharing/delegation/S/MIME, calendar/booking/webcal, contacts/tasks/notes, 10-app Office suite, chat/approvals/compliance, auth/sessions/MFA/guest, CA/MAM/risk, agent OAuth, identity v2/SCIM/roles/scope sets, migration/Exchange, mail security ops, user settings/offline/storage, ERP multi-company, Drive Git collaboration, and `mailctl` CLI.

Standard invocation (from `webmail/`):

```bash
env -u DISPLAY -u WAYLAND_DISPLAY \
E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT}" \
E2E_DB_DSN="postgres://mail:mail@127.0.0.1:5432/${E2E_DB_NAME}" \
PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/playwright-report.json" \
npx playwright test e2e/admin-crud.spec.ts --project=admin-chromium \
  --output="$EVIDENCE_DIR/playwright-artifacts"
```

> **WSL2 note:** Always unset `DISPLAY` and `WAYLAND_DISPLAY` for headless Playwright. WSL2 SSH shells that inherit WSLg display variables can stall Chromium `requestAnimationFrame` and hang actionability checks (`waiting for element to be visible, enabled and stable`).

## Evidence

Store all proofs in `$EVIDENCE_DIR` (survives cleanup):

- Action & result: Playwright JSON report (`playwright-report.json`), screenshots/traces in `playwright-artifacts/`, and command stdout/exit code.
- Second-view verification: read back persisted state via product API or read-only `psql` query (never trust a toast or save button alone).
- Real user paths only: `e2e/fixtures/test` fails closed on `pageerror`, 5xx responses, asset 404s, and `console.error`.
- Record which feature ID and entry point were run; report skipped/gated features (such as LiveKit-gated Meet) explicitly rather than claiming coverage through another path.

## Cleanup

Use `scripts/cleanup.sh`, which enforces strict safety boundaries: refuses DB names outside `^mailserver_vskill_[a-z0-9_]+$`, refuses `--run-dir` outside `/tmp/setjoin-e2e-mailserver_vskill_*`, refuses PID 1 or stale/foreign PIDs whose `/proc/<pid>/cmdline` does not contain `start-test-stack.sh`, and never deletes `$EVIDENCE_DIR`.

```bash
bash .agents/skills/verify-setjoin/scripts/cleanup.sh \
  --db "${E2E_DB_NAME}" \
  --pid-file "${EVIDENCE_DIR}/stack.pid" \
  --evidence-dir "${EVIDENCE_DIR}"
```

## Helpers

- `scripts/doctor.sh` — read-only liveness, JWKS, listener, and schema version check with optional `--proof <json>` receipt:
  `bash .agents/skills/verify-setjoin/scripts/doctor.sh --base http://127.0.0.1:18080 --db mailserver_vskill_e2e --pid-file "$EVIDENCE_DIR/stack.pid" --proof "$EVIDENCE_DIR/doctor-pass.json"`
- `scripts/cleanup.sh` — safety-checked teardown of only the verified supervisor PID, disposable `mailserver_vskill_*` database, and optional run dir while preserving `$EVIDENCE_DIR`:
  `bash .agents/skills/verify-setjoin/scripts/cleanup.sh --db mailserver_vskill_e2e --pid-file "$EVIDENCE_DIR/stack.pid" --evidence-dir "$EVIDENCE_DIR"`

## Negative-control recipes

Prove the safety guards fail closed before trusting a green run:

1. **`doctor.sh` failure receipt:** target a closed port (e.g. `18999`) with `--proof "$EVIDENCE_DIR/doctor-fail.json"`; confirm non-zero exit and JSON receipt contains `"ok": false` and a non-null `"error"`.
2. **`cleanup.sh` safety refusal (non-owned DB):** pass `--db mailserver` or `--db postgres`; confirm exit `2` with `CLEANUP REFUSED: database ...` and zero DB mutation.
3. **`cleanup.sh` safety refusal (protected/stale PID):** pass a pid file containing `1` or a dead PID; confirm exit `2` with `CLEANUP REFUSED:`.
4. **`cleanup.sh` safety refusal (run dir collision):** pass `--run-dir "$EVIDENCE_DIR"`; confirm exit `2` with `CLEANUP REFUSED:`.
