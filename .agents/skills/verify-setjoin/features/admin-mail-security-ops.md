# Admin mail security, transport, audit and platform operations

Lets an administrator check mail defenses, trace delivery, review evidence and assess update and deployment readiness.

## Sub-features

- `admin-mail-domains` manages domains, generates DNS records and compares accepted-domain routing modes.
- `admin-mail-security` reviews DMARC failures, TLS policy and certificates, S/MIME trust anchors, spam models and quarantine decisions.
- `admin-mail-guards` checks availability of transport security, spam verdict and loop prevention reports.
- `admin-mail-forwarding` saves and reopens the incoming mailbox forwarding preference with both original-message dispositions.
- `admin-policy-replay` previews transport rules and DLP patterns, then distinguishes saved criteria from unsaved edits.
- `admin-mail-operations` reviews the queue, failed jobs, flow totals, delivery timelines and storage scans.
- `admin-logs-audit` filters authentication events and threats, acknowledges alerts and verifies audit integrity and export permissions.
- `admin-evidence` reviews holds, selected-message exports and content deletion receipts.
- `admin-updates-deploy` checks client versions, server release lineage and three-node HA deployment status.
- `admin-platform-ops` reviews health, backups, recovery receipts, configuration, welcome email, feature switches, apps, Office providers, sidecars, workloads and webhooks.

## How to get to it (user POV)

- Sign in as seeded Super Admin `admin@test.local` and open `/admin`. Use `limited-admin@test.local` (`system.config` only) for forwarding and replay denials.
- In `Mail admin`, open `/admin/domains`, `/admin/dns`, `/admin/dmarc`, `/admin/tls`, `/admin/smime-trust`, `/admin/spam` or `/admin/quarantine`. Choose `Rules` (`/admin/rules`) for forwarding and transport (`mail.pipeline`) or DLP (`mail.security`).
- Open the `mail.pipeline` deep links `/admin/mail/accepted-domains`, `/admin/mailflow-loop-depth` and `/admin/oof-loop-guard`. With `mail.security`, open `/admin/dane-tlsa`, `/admin/dkim-rotation`, `/admin/mta-sts-cache`, `/admin/require-tls` and `/admin/spam-verdict-floor`.
- Follow delivery through `/admin/queue`, `/admin/background-jobs`, `/admin/reports`, `/admin/trace` and `/admin/storage`. For evidence, choose `eDiscovery` (`/admin/ediscovery`) or `Content Search` (`/admin/content-search`).
- In `Logs & threats` with `audit.read`, use `/admin/auth-log`, `/admin/threats`, `/admin/alerts` and `/admin/audit`. Audit export needs `audit.export`. The separate `/admin/security/audit-log` shows sample metadata. The `Authentication` tab in `System` → `Logs` (`/admin/logs`) needs both consoles and `audit.read`.
- In `System`, open `Updates` (`/admin/updates`), `/admin/updates/server`, `/admin/system/release-lineage` or `Deploy` (`/admin/deploy`, `system.upgrade`). Check `/admin/system` for health and backups and `/admin/system/recovery-status` with `backup.read`.
- Use `/admin/system/welcome-email`, `/admin/features`, `/admin/webhooks` and the `/admin/system/workloads` preview with `system.config`. Compare `/admin/apps` and `/admin/office` with `/admin/system/sidecars` and `/admin/extensions/governance` (both deep links require `apps.manage`).

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable verify-setjoin stack with `E2E_BROWSER_COMPLETE=1` and `webmail/e2e/fixtures/seed.sql` loaded. Keep the launch shell's PostgreSQL environment, including `PGPASSWORD`, and a private `EVIDENCE_DIR` outside `INSTANCE_DIR`.
- From `webmail/`, set `export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}" E2E_DB_DSN="postgresql://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}"`.

- **Check mail configuration.** Find `test.local` in `getByRole('region', { name: 'Configured domains' })`. In DNS fill `getByLabel('Domain', { exact: true })` and click `Generate Records`. Check DMARC's `Domain` column after the live, failures and trend reads succeed. Check `TLS certificate management` and `S/MIME Trust Anchors` separately.
- **Review filtering.** Check `Total Training Samples` on Spam. Filter quarantine with `Search sender or subject` and `Quarantine status`. Active rows require `mail.export` for `Preview` and `security.write` for `Release` or `Reject`.
- **Review mail flow.** Select `14` in `getByLabel('Report period')`. Compare the `data-range` on `getByTestId('report-range')` with the period from `GET /api/admin/reports/summary?days=14`. With `queue.write`, open `Bounce` on a deferred row or a pending row with at least ten attempts. Check `getByTestId('queue-confirm-bounce')` and dismiss without submitting.
- **Forward incoming mail.** Click `Forward incoming mail`, fill `Forward to` with the spec's unique address and check that `getByRole('checkbox', { name: 'Keep the original message' })` starts checked. Exercise both choices. Wait for POST 201 on `Save`, reload, choose `Edit forwarding` in the matching row, invert the choice and wait for PATCH 204 before reloading. Require stale edit 409, invalid mailbox 400 and limited-admin 403.
- **Replay policies.** Choose `New transport rule`, fill `Rule name` and `Match text` with the spec's rule name and worker subject, select `archive` in `Rule action` and click `Preview matches`. Expect six matches and five collisions. Click `Save rule`, then `Edit transport rule` and preview a changed match without saving. Under `DLP patterns` → `Add pattern`, narrowing the blocking regex from six matches to two reduces collisions from five to one. Check the counts-only response and both limited-admin replay denials.
- **Verify saved state.** Before cleanup, `admin-policy-replay.spec.ts` runs `const saved = await page.request.get('/api/admin/rules')`. Require HTTP 200 and the captured rule ID with `enabled: false` and the original subject condition. Compare `await page.request.get('/api/admin/dlp/patterns')` before and after preview cancellation. After an explicit DLP save and reload, `Edit pattern` must retain the regex while `Minimum confidence (%)` resets to 100. Keep the API cleanup and the forwarding spec's rolled-back delivery and historical sweep checks.
- **Check updates and deploy.** Compare `Client Versions` and `Total devices` with `GET /api/admin/updates/summary` and `GET /api/admin/updates/devices?limit=50&offset=0`. Expect `No devices registered.` for zero devices or `Version Distribution` otherwise. Compare `Server version` and `Signed release lineage` with `GET /api/admin/system/version`. In `HA Deployment Wizard`, use `Refresh status` when a deployment state is present and check `GET /api/admin/deploy/status`. Leave deployment actions untouched.
- **Check platform settings.** On the default stack expect `getByLabel('Listen address')` to show `:80` and `getByLabel('HTTP port mode')` to show `redirect`. Fill `Search features by name or key` with `feature.link_protect` and compare saved and effective values. In Apps follow `Open Office configuration`. For an existing webhook, choose `Log` to inspect deliveries.
- **Check platform previews.** Use `Reset preview` in Workloads and check that all switches are off. In the sidecar catalog fill `Domain ID` with the ID for `test.local` from `GET /api/admin/domains` and click `Load catalog` before reading state. In Recovery status, `Clear review` returns the recovery point to `No receipt`.
- **Review logs with fixtures.** In `Authentication`, select `threat` for `Provider` and `login_failed` for `Event`, then click `Search`. In Audit, fill `Filter events` with `Batch 7`. After `Verify integrity` returns 403 the list must survive. `Retry` reports invalid row 6 and `Export evidence (CSV)` stays disabled. Switch the threat radios `High` and `Medium`. On a writable alert, `Acknowledge` shows `Suppressed` and `Undo`.
- **Inspect jobs and trace with fixtures.** Under `Journal`, distinguish 702 total jobs from 100 loaded rows and tap `Show full Last error`. Check `td[data-label="Time"]`, open the message ID button with Enter or touch and require exactly one `getByRole('list', { name: 'Delivery timeline' })`.
- **Review evidence with fixtures.** In `January evidence`, search for `sample` from `2026-11-01` through `2026-11-30`. Select `Archive plan` and `Second brief`, then exercise `Hold (2)` and `Export (2)`. Verify the downloaded MBOX contains custody IDs 14 and 18 only. In Content Search, search `Keywords` for `sample`, select all visible messages and click `Delete selected (3)`. Fill `Reason` with `Synthetic review only`. `Confirm delete` reports one deleted, one held and one missing. Only the held message remains after reload.
- **Review the German welcome draft.** Select `getByRole('tab', { name: /^Deutsch/ })`. Edit `#we-subject-de`. Verify `Testnachricht an mich senden` and a rejected save preserve the dirty draft. After successful `Speichern`, confirm `Änderungen verwerfen` restores that save.
- **Live command.** `env -u DISPLAY -u WAYLAND_DISPLAY PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/admin-live.json" npx playwright test e2e/admin-route-matrix.spec.ts e2e/admin-mail-forwarding.spec.ts e2e/admin-policy-replay.spec.ts --project=admin-chromium --workers=1 --retries=0 --trace on --output="$EVIDENCE_DIR/pw-admin-live"`
- **Fixture command.** `env -u DISPLAY -u WAYLAND_DISPLAY PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/admin-review.json" npx playwright test e2e/admin-evidence.spec.ts e2e/admin-logs-review.spec.ts e2e/settings-editors-review.spec.ts --project=admin-chromium --workers=1 --retries=0 --trace on --output="$EVIDENCE_DIR/pw-admin-review"`

## Gotchas

- The route matrix visits sidebar items only. Record manual checks and deep links separately. Missing rows for jobs, quarantine or trace leave those actions unverified. The review specs intercept requests and prove UI behavior only. Keep their 320/390/768 px checks and the 1280 px welcome editor check. Unset both display variables on WSL2 to avoid stalled Chromium frames.
- The default matrix requires 503 specifically from `GET /api/admin/storage/status` with `Service temporarily unavailable`. On `/admin/logs`, `System` is selected, `Search messages` is disabled and no request to `/api/admin/system/logs` is allowed.
- DANE, DKIM rotation, MTA-STS cache, REQUIRETLS, spam verdict and both loop panels receive null data. Expect unavailable states. Accepted domains, extension approval, workload switches and recovery receipt review are local previews. Workloads and sidecars default off. Loaded sidecar changes last until restart and do not start engines.
- The registry defaults link rewriting, Safe Browsing, Spamhaus and strict mode on. The external `bash scripts/dev/e2e.sh link-protect` lane requires `SAFEBROWSING_API_KEY`, `TEST_ADMIN_TOKEN` and `TEST_GATEWAY_URL`. Its current `deploy/test.sh` filter selects `secfix_inbound`, which shows no Safe Browsing lookup. Record external verification as outstanding without an observed lookup. `link-protect-local` covers the in-process token flow only.
