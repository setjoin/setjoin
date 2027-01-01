# Mail migration and Exchange replacement

Members can review their mailbox migration, and administrators can manage jobs, check Exchange protocols and compare assessment runs before cutover.

## Sub-features

- `migration-personal` sets up IMAP with optional calendar and contact files or Exchange EWS, and directs Microsoft 365 users to an administrator.
- `migration-receipts` shows the latest job, category totals, pause, resume, cancellation and recovery after a failed read.
- `migration-admin` configures IMAP, EWS and Microsoft 365 sources, validates CSV targets and tracks accepted jobs, stale reads and batch cancellations.
- `migration-preflight` previews OneDrive sharing, Teams history, identity conflicts and custody decisions using local samples.
- `exchange-migration` shows registry outcomes and previews connectors, migration batches, cutover, shadow sync and address book policies.
- `exchange-replacement` reviews projects, runs, outcomes, mappings, attestations, claims, publications and deletion requests.
- `assessment-history` reads the selected run's audit and clears its evidence when the project or run changes.
- `exchange-protocols` reports route configuration, implementation limits and health for Autodiscover, EWS, ActiveSync, MAPI/HTTP, OAB v4 and Drive-Git.
- `hybrid-coexistence` previews migration waves and MX cutover without changing mail routing.
- `autodiscover-srv`, `public-folders` and `abq-quarantine` show when DNS records, folder mappings and ActiveSync device status are unavailable.

## How to get to it (user POV)

- Sign in as `alice@test.local` with a mailbox and Mail enabled. Open `Migration settings` from `/settings` or go to `/settings/migration`.
- Sign in directly as the seeded organization-wide administrator `admin@test.local`. In `Mail admin`, choose `Migration` (`/admin/migration`). Source changes and job actions require `mail.pipeline`.
- Choose `Exchange replacement` (`/admin/exchange-replacement`) with `exchange.assessment.read`. The same permission prefix has separate grants for `run`, `decide`, `attest`, `audit`, `publish` and `delete`.
- Open `/admin/exchange-migration` directly with both Mail and System consoles and `exchange.assessment.read`. Readiness requires `feature.exchange_replacement_assessment` enabled and effective at the gateway. The other tabs require `mail.pipeline`.
- Choose `Exchange Protocols` (`/admin/exchange-protocols`) with `reports.read` or `mail.security`. Both global grants provide the same read-only view. Neither displays a revoke action.
- With Mail admin and `mail.pipeline`, open `/admin/migration/preflight`, `/admin/hybrid-coexistence`, `/admin/autodiscover-srv` and `/admin/public-folders` directly. Use `mam.read` for `/admin/abq-quarantine`. SRV and quarantine also require explicit Mail enablement.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable stack with `webmail/e2e/fixtures/seed.sql` loaded. Keep the skill's exported connection variables and an absolute `EVIDENCE_DIR` outside `INSTANCE_DIR`.
- Use the same revision's `webmail/build/index.html` for the synthetic specs. Their static server needs a free loopback port (`E2E_PR_PORT`, default `8198`).

- **Open personal setup.** On the fresh stack, expect `getByText(/data migration/i).first()`, `getByRole('button', { name: /imap/i })` and `getByRole('button', { name: /test connection/i })`. The live spec stops before connecting.
- **Check synthetic receipts.** Expect `Calendar` with 8 imported and 2 skipped for the ICS-only job. After a failed read, `Retry` must succeed before `getByLabel('IMAP server')` appears. Reload paused job 77, open `Cancel migration` and press Escape from `[data-keep-job]`. Confirm no POST. In the confirmation case, `Cancel job` sends one POST and focus returns to `#migration-progress-heading`.
- **Check the synthetic console.** Click `Set up source configuration` and verify focus on `#migration-source-tab-imap`. Check rejection in `#source-save-receipt-imap` and an unconfirmed save in `#source-save-receipt-ews`. Failed Microsoft 365 disconnect keeps `Connected` and offers `Recheck`. A failed refresh retains rows until keyboard `Retry`.
- **Import and cancel.** Load the spec's three-row CSV through `input[type="file"][accept=".csv"]`. Check `getByRole('table', { name: 'CSV rows' })`, one correction and `Import valid (2)`. Select all cancellable jobs, open `Cancel Selected (3)` and verify no POST before `Confirm cancel (3)`. After mixed results, `Retry remaining (2)` must reread jobs and reconfirm only jobs 2 and 3.
- **Review replacement.** In the Chinese fixture, check all six buttons in `getByRole('navigation', { name: '评估视图' })` and 31 outcomes under `功能结果`. The full journey simulates eight writes through the deletion request. With read access alone, `新建运行`, `创建项目` and `记录证明` must be absent.
- **Read history.** In the English fixture, use `getByLabel('Run').selectOption({ label: '#17 · partial' })`, then `Documents` and `View audit`. Expect `GET /api/admin/exchange-replacement/runs/17/audit` and `1 claim snapshot(s) · 2 evidence row(s)`. Switch to run 18 or project 12 and verify those counts disappear. Back on project 9, run 17, open `Mappings`, select `EX-CAP-01` under `Capability` and fill `Reason`. Press Enter on `Record decision`, then on `Cancel`. Verify focus returns without a write.
- **Check preflight separately.** Select `cloud`, `edited` and `retained` under `File and sharing settings`, `Private channel history` and `Owner decision for A1`. Expect zero blockers and two warnings. Choosing `shared` under `Accounts with the same name` restores blocking and clears custody.
- **Check Exchange migration separately.** In `getByRole('tablist', { name: 'Exchange migration' })`, start on `Readiness` and check the `Exchange replacement assessment` link. With pipeline access, use ArrowRight through `Send connector`, `Migration batches`, `Cutover & Shadow` and `ABP & Connectors`. The batches panel links to `Manage mailbox migration jobs` and offers no batch actions.
- **Check status separately.** On Exchange protocols, click `Refresh` and compare the six articles in `getByRole('region', { name: 'Protocol surfaces' })` with `GET /api/admin/exchange-protocols`. Check route selection, implementation and health independently. Missing readings remain unknown. Verify that refresh never sends a write. On hybrid, SRV, public folders and quarantine respectively, expect `Migration batches are unavailable.`, `DNS status unavailable.`, `Public folder mappings are unavailable.` and `ActiveSync status is unavailable.`
- **Commands and second view.** From `webmail/` in Bash, run the live member spec, read Alice's latest receipt independently using its setup session, then run the four synthetic specs. The fresh seed must have no job.

```bash
set -eu
unset DISPLAY WAYLAND_DISPLAY
export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}"
export E2E_DB_DSN="postgres://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}"
PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/migration-live.json" \
  npx playwright test e2e/migration.spec.ts --project=chromium --retries=0 \
  --output="$EVIDENCE_DIR/pw-migration-live"

node --input-type=module <<'JS' >"$EVIDENCE_DIR/migration-latest.json"
import assert from 'node:assert/strict'
import { request } from '@playwright/test'
const api = await request.newContext({ baseURL: process.env.E2E_SERVER, storageState: 'playwright/.auth/user.json' })
try {
  const response = await api.get('/auth/me/migration?projection=latest', { maxRedirects: 0 })
  assert.equal(response.status(), 200)
  const receipt = await response.json()
  assert.deepEqual(receipt, { projection: 'latest', status: 'none' })
  console.log(JSON.stringify(receipt))
} finally {
  await api.dispose()
}
JS

PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/migration-synthetic.json" \
  npx playwright test --config=playwright.pr-browser.config.ts \
  e2e/migration-receipts.spec.ts e2e/migration-admin.spec.ts \
  e2e/exchange-replacement.spec.ts e2e/assessment-history.spec.ts \
  --project=chromium --project=admin-chromium --trace on --output="$EVIDENCE_DIR/pw-migration-synthetic"
```

## Gotchas

- On WSL2, unset both display variables for headless Chromium. Keep the 320 px forced-colors, 390 px touch, 640×360 landscape and desktop checks. Watch for clipped job IDs and lost keyboard focus.
- The seed supplies accounts but lacks external sources and historical runs. A 404 from `GET /api/admin/migration/source/imap` means unconfigured. A failed jobs read cannot establish an empty queue. For a separately authorized live start, compare `[data-testid="start-receipt"]` IDs with `GET /api/admin/migration/jobs`. Use `Check tasks` before retrying an uncertain start.
- The five specs leave preflight, readiness, protocol status and the four preview pages to separate checks. Local samples and unavailable inventories cannot establish DNS health, device counts, folder mappings or MX cutover. The assessment switch defaults off. Audit counts and simulated publications cannot establish replacement readiness.
- `SETJOIN_EXCHANGE_PROTOCOLS` defaults to all off. Disabled endpoints return 404. EAS and OAB additionally require HTTPS and their respective `SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS=1` and `SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB=1` gates. Bound, authenticated requests still return 501. Drive-Git lacks a production binding. The report only supports GET. On the built-in backend, MAPI Connect and NSPI report no support. Partial EWS support excludes SendItem. An absent probe leaves health unknown.
- Report real IMAP, EWS and Microsoft 365 transfers and physical Outlook/Active Directory cross-protocol acceptance as gated until separately verified in an authorized lab. Preserve failures and report missing or skipped cases explicitly.
