# Chat, Approvals and compliance

Members can catch up on conversations and decide requests, while administrators can review evidence and check how policies protect messages.

## Sub-features

- `chat-reconnect` recovers missed private channel messages in order without duplicates.
- `chat-compliance` reviews channel retention, legal holds and case-scoped message searches.
- `chat-federation` previews mutual approval, pinned anchors and room access.
- `approvals-decide` approves held group mail or denies a request with a reason.
- `approvals-email` previews a signed request, confirms it once and checks replay and invalid links.
- `approvals-delegate` assigns a colleague for a bounded absence and revokes delegation.
- `approvals-policies` edits a disabled guest policy and checks the audit view.
- `ediscovery-mail` selects active-case messages for hold and mailbox export.
- `content-search` reconciles a deletion receipt with the remaining held message.
- `retention-mail` reviews policy duration, log retention, auto-purge and mailbox protections.
- `dlp-precedence` compares matching actions and inspects local quarantine bytes.
- `journaling` previews journal routing, failure handling and dead-letter alerts.

## How to get to it (user POV)

- Sign in as `alice@test.local`. In `Main navigation`, open `Chat` (`/chat`) or `Approvals` (`/approvals`) with the respective `effectiveCapabilities.apps.chat` or `effectiveCapabilities.apps.approvals` grant. In `/settings`, follow `Sharing and scheduling` → `Approval delegation` (`/settings/approval-delegation`).
- As the seeded moderator and administrator `admin@test.local`, open `Access` → `Approval policies` (`/admin/approvals`, `approvals.view` to see it and `approvals.manage` to edit) or `Chat compliance` (`/admin/chat-compliance`, `chat.compliance_view` or `chat.compliance_manage`). Changes require the manage grant. The eDiscovery tab also requires `chat.ediscovery`.
- With Chat enabled, open the Access deep links `/admin/webhook-security` with `chat.compliance_view`, or `/admin/guest-federation` and `/admin/federation-policy` with `federation.manage`. The latter grant also admits `/admin/chat/federation-allowlist`.
- In `Mail admin`, open `eDiscovery` (`/admin/ediscovery`), `Content Search` (`/admin/content-search`) or `Retention` (`/admin/retention`). Use `compliance.write` for content review, policy and log edits. eDiscovery search also needs `mail.export` and a mail read grant such as `reports.read`. Auto-purge edits require `system.config`.
- Open the mail previews below by direct URL with `compliance.write`. The exceptions are `/admin/transport-dlp` (`mail.security`) and `/admin/journal-envelope` (`mail.pipeline`).

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable verify-setjoin stack. Keep the launch environment and an absolute `EVIDENCE_DIR` outside `INSTANCE_DIR`. Use English labels and the default seed from `webmail/e2e/fixtures/seed.sql`.
- The seed supplies the moderated group `review@moderation.test` and recipient `member@moderation.test`. Neither can sign in. `e2e/fixtures/approvals.ts` creates a fresh hold per case with `holdPost()`.

- **Reconnect Chat.** The live test creates a private channel through the API. Open it with `getByText(channelName, { exact: true })`. Require `getByTestId('message-list-scroll').getByTestId(/^msg-/)` to show exactly `Before disconnect`, `During disconnect`, `After reconnect` in order. Check the replay cursor advances without a page reload. The test archives its channel.
- **Check Chat compliance.** On the default stack require HTTP 404 from `GET /api/admin/chat-compliance/overview` and visible `Feature disabled`. On a separately enabled stack inspect the `Retention policies`, `Channels` and `Holds` tabs. Click `getByRole('tab', { name: 'eDiscovery' })`, select an active `Case`, fill `Terms`, click `Search` and open the matching message.
- **Preview federation.** On the allowlist page enable `Simulate federation`. Verify `Both organizations must opt in.` With both approvals and matching peer anchors, switch from `Active` to `Parked` (send only) to `Revoked` (neither direction). Click `Reset preview`.
- **Decide as moderator.** In `/approvals` select `getByRole('listbox').getByRole('option').filter({ hasText: post.subject })` and check `Group Mail`. Require `getByRole('button', { name: 'Deny: ' + post.subject })` to stay disabled until `locator('#ad-comment-input')` has a reason. Focus Deny and press Enter. For a separate hold click `getByRole('button', { name: 'Approve: ' + post.subject })`. Require HTTP 200 and removal of each option. The fixture's independent `moderationState(post)` read must show revision 2, zero holds and exactly one delivery for `applied` or zero for `denied`.
- **Confirm by email.** With empty browser storage, the spec opens `emailPath(post)`. Require `Approval Request` and an intact hold before clicking `getByRole('button', { name: 'Approve this request' })`. The bodyless POST shows `Decision recorded`. Replay returns `This approval is no longer active`, zero forms and still one delivery. `/approvals/email/not-a-valid-token.deadbeef` must return 400 with `Invalid or expired link` and no buttons.
- **Delegate as Alice.** Record the initial `GET /api/user/approval-delegation` state. On a fresh disabled account toggle `Delegate my approvals while I am away`, search `#ad-delegate-search` for Bob and select his directory result. Fill `#ad-start` and a later `#ad-end`. Click `getByTestId('ad-save')`, verify the delegate and window by GET, then disable, save and verify the cleared state.
- **Edit policy.** Select `getByRole('tab', { name: 'Guest invitation', exact: true })`, then `getByRole('button', { name: 'Add policy' }).first()`. In the dialog enter a unique `Name`, press Space on the `Enabled` switch to turn it off, fill `Conditions (JSON)` with `{"invited_domain":"outside.test"}` and click `Save`. Capture the created ID, rename the row and reload.
- **Second view.** Reselecting the tab issues `GET /api/admin/approval-policies?consumer_type=guest.invite`. Require HTTP 200 and the captured ID, revised name, conditions and `enabled: false` in the response. Delete only that row via `Confirm delete`, reload and repeat the same GET. Require the ID to be absent. Check `Audit log` shows `All approval requests` with no `Add policy` button.
- **Review synthetic mail evidence.** In `admin-evidence.spec.ts` select case `7`, fill the searchbox with `sample` and search November 2026. Select `Archive plan` and `Second brief`, leaving `Restricted sample` unchecked. Check `Hold (2)`, `Place on hold`, `Export (2)` and the downloaded MBOX bytes. In Content Search fill `getByLabel('Keywords', { exact: true })` with `sample`. Use `Select all visible messages`, `Delete selected (3)`, a reason and `Confirm delete`. Require one deleted, one held and one missing, then only the held row after refresh.
- **Review retention.** Open `New policy`, inspect `Retention (days)` and `Keep forever`, then cancel. Compare `Log retention` and `Retention policies` with `GET /api/admin/retention/logs` and `GET /api/admin/retention/policies`. In `/admin/compliance/recoverable-quotas`, toggle the sample `Litigation Hold` off and verify `No hold blocks permanent deletion.` Click `Reset sample` and require `Permanent deletion blocked`.
- **Compare DLP rules.** In `/admin/compliance/dlp-policies`, press Space on `getByRole('checkbox', { name: 'Rule 4 matches' })`. The effective action changes from Quarantine to Block. Duplicate a priority and require an alert. Use `Reset example`. Load a synthetic file through `getByLabel('Quarantined message file')` and inspect `getByRole('region', { name: 'Raw bytes' })` for at most the first 4096 bytes.
- **Preview journaling.** In `/admin/compliance/journaling`, fill `getByLabel('Simulated report count')` with `10` then `50` and check Warning then Critical. Set `On journal failure` to `Defer journal delivery`. Require confirmation before `Use as comparison rule` becomes available. Check `Comparison rule updated for this preview only.` after applying.
- **Check missing reports.** Require `Hold counts are unavailable. Please try again later.` on `/admin/ediscovery-hold`, `The DLP priority report is unavailable.` on `/admin/dlp-rule-priority`, `The DLP report is unavailable.` on `/admin/transport-dlp` and `Journal capture status is unavailable.` on `/admin/journal-envelope`. On `/admin/retention-holds` and `/admin/supervision-review` require the read-only preview notice.
- **Commands.** From `webmail/` in the launch shell, run the live Chat case, the three approval specs, the default admin route checks and the synthetic evidence tests separately.

```bash
(
  set -eu
  : "${EVIDENCE_DIR:?}" "${PGPASSWORD:?}"
  export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}"
  export E2E_DB_DSN="postgresql://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}"
  unset DISPLAY WAYLAND_DISPLAY E2E_RESTART_CMD
  PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/chat.json" \
    npx playwright test e2e/restart-continuity.spec.ts --project=chromium \
    --grep 'Live server SyncCoordinator continuity' --retries=0 --output="$EVIDENCE_DIR/pw-chat"
  PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/approvals.json" \
    npx playwright test e2e/approvals-app.spec.ts e2e/approval-policies.spec.ts \
    e2e/approve-by-email.spec.ts --project=admin-chromium --retries=0 --output="$EVIDENCE_DIR/pw-approvals"
  PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/compliance-routes.json" \
    npx playwright test e2e/admin-route-matrix.spec.ts --project=admin-chromium \
    --grep '/admin/(chat-compliance|approvals|ediscovery|content-search|retention) loads' \
    --retries=0 --output="$EVIDENCE_DIR/pw-compliance-routes"
  PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/mail-evidence.json" \
    npx playwright test e2e/admin-evidence.spec.ts --project=admin-chromium \
    --retries=0 --output="$EVIDENCE_DIR/pw-mail-evidence"
)
```

## Gotchas

- The installed registry enables `feature.chat`, `chat.channel_creation`, `feature.dlp`, `feature.retention` and `feature.journaling`. It disables `feature.chat_compliance` and `feature.federation`. The ordinary seed preserves those defaults and supplies no active evidence case. Record missing fixtures and gated journeys separately.
- `approval.group_moderation`, `approval.guest_invite`, `approval.mail_external` and `approval.rbac` default off. The specs arrange held posts and a JIT request directly. Their decisions leave the automatic routing paths untested.
- Leave `E2E_RESTART_CMD` unset for a socket disconnect. A real restart needs a separately provisioned restart command. Unset both display variables under WSL2 to avoid stalled Chromium actionability checks.
- Keep the 390×844 policy dialog and touch eDiscovery checks and the 320×640 Content Search check. The evidence spec intercepts requests. Its fixtures prove browser behavior only. The route matrix checks initial loads. Run delegation, enabled Chat compliance and preview controls separately and retain scoped screenshots and redacted readbacks in `EVIDENCE_DIR`.
- The email spec uses a synthetic signed link. Keep tracing off for it and exclude signed URLs from evidence. Live notifier delivery belongs to the Rust mail suite.
- Federation, quota, DLP and journaling examples run locally. The guest, federation policy and webhook pages render unavailable states. Missing reports cannot establish zero holds, successful capture or live enforcement.
