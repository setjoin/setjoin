# Agent OAuth authorization, human confirmation, and admin grants

Members choose what an agent can access and approve individual actions, while administrators set limits and revoke grants.

## Sub-features

- `agent-oauth-consent` previews the client and scopes, then approves with step-up verification or denies consent.
- `agent-connected-grants` creates, widens and revokes personal grants and shows read-only audit history.
- `agent-human-confirmation` links pending badges to immutable action previews, decisions and receipts.
- `agent-admin-access` controls access, scope and lifetime limits, OAuth clients, emergency revocation and audit export.
- `agent-admin-grants` searches active grants and verifies the effect of revoking one grant on pending actions.

## How to get to it (user POV)

- Sign in as a member (`alice@test.local`). Follow the client's full `/agent/oauth/authorize` link with its registered redirect, resource and S256 PKCE challenge.
- With `feature.agent_access` enabled, open the `Security` card in `/settings` and choose `Connected Agents` at `/settings/connected-agents`. Click `Review & Decide` on a pending request.
- As `admin@test.local`, open `Access` → `Agent Access` at `/admin/agent-access`. The switch requires `system.config` and export requires `audit.export`.
- Open `/admin/security/agent-grants` directly as a non-impersonating member admin with the `access` console. Reading requires `roles.manage`, `access.policy_read` or `users.read`. Revoking also requires `roles.manage`, `access.policy_write` or `users.suspend`.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable stack. Inherit the skill's PostgreSQL variables including `PGPASSWORD`. Keep `EVIDENCE_DIR` outside `INSTANCE_DIR`. Global setup uses the accounts from `webmail/e2e/fixtures/seed.sql`.
- All four specs intercept agent requests. The member specs simulate `alice@example.test`. Use `getByTestId` for the test IDs below.

- **Authorize or deny.** Open the consent spec's `VALID_QUERY` on `/agent/oauth/authorize`. Check `agent-oauth-client-id` for `test-mcp-cli` and `agent-oauth-scopes` for `mail:read` and `calendar:read`. Click `agent-oauth-approve-btn`. After the initial 403, complete `mfa-reauth-password` and click `mfa-reauth-confirm`. Expect a callback with a code and unchanged state. On a fresh request, `agent-oauth-deny-btn` returns `error=access_denied` with the same state.
- **Manage a grant.** Fill `agent-grant-name-input` and click `agent-grant-create-submit` with read scopes and delegation off. Complete `mfa-reauth-code` and `mfa-reauth-confirm`. Check `agent-grant-token-reveal` without recording its value. In `agent-grant-edit-dialog`, enable `agent-grant-edit-scope-mail:act` and `agent-grant-edit-delegated`, save with `agent-grant-edit-save` and repeat step-up. Check `agent-audit-row-901` and absence of deletion controls. Confirm revocation with `agent-grant-revoke-confirm`.
- **Find a request.** After the simulated `AgentPending` wakeup, expect `settings-rail-badge` to show 1. Click `settings-connected-agents-link` and check that the review link points to `/agent/confirm/92000200-0000-4000-8000-00000000b726`.
- **Decide.** The confirmation spec opens `/agent/confirm/91000100-0000-4000-8000-00000000e101`. Inspect `agent-confirm-digest`, `agent-confirm-countdown` and `agent-confirm-mail-body`. Click `agent-confirm-approve-btn` and require `Executed` in `agent-confirm-status-badge` and `900123` in `agent-confirm-result-summary`. For trash, fill `agent-confirm-reason-input` with `Keep this receipt`, click `agent-confirm-reject-btn` and require `Rejected`. Both buttons must be disabled after either decision.
- **Check other targets.** Require `Requires organization approval` in `agent-confirm-drive-share`, `Move to Trash` in `agent-confirm-drive-delete` and `[EXTERNAL FEDERATED]` in `agent-confirm-federated-badge` before approving the chat post.
- **Govern access.** On `[data-agent-admin-page]`, turn on `getByRole('switch', { name: 'Agent Access' })` in the mock. Deselect `[data-agent-scope="mail:act"] label.aa-scope-text` and click `[data-agent-policy-save]`. Under `OAuth Clients`, click `[data-agent-client-add]`, fill `Client ID` with `cli-e2e-727` and `Client name` with `E2E Test CLI`, then click `Save client`. Check `[data-agent-client-row="cli-e2e-727"]`.
- **Emergency revoke and export.** Under `User Grants`, click `[data-agent-grant-revoke="91000100-0000-4000-8000-000000000001"]`, type `REVOKE` in `getByRole('textbox', { name: /Type REVOKE to confirm/i })` and confirm `Emergency revoke`. Expect `Revoked` in the mocked row. Under `Audit & Export`, click `[data-agent-export-csv]` without a reason and require the error. Fill `getByPlaceholder('Ticket or audit purpose')` with `SOC2-727` and repeat. Require `format=csv` and `reason=SOC2-727` in the export request.
- **Command.** From `webmail/` run `env -u DISPLAY -u WAYLAND_DISPLAY E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT}" E2E_DB_DSN="postgresql://${E2E_PGUSER}@${E2E_PGHOST}:${E2E_PGPORT}/${E2E_DB_NAME}" PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/agent-oauth-governance.json" npx playwright test e2e/agent-oauth-authorize.spec.ts e2e/agent-confirm.spec.ts e2e/connected-agents.spec.ts e2e/admin-agent-access.spec.ts --project=chromium --project=admin-chromium --retries=0 --output="$EVIDENCE_DIR/pw-agent-oauth-governance"`. Require all 11 feature tests to pass.
- **Live grant review.** Outside the mocks, create a disposable grant as Alice and keep it active. As admin on `/admin/security/agent-grants`, fill `getByLabel('Agent, client or account')` with `alice@test.local` and click `Search`. Match the grant ID, client, scopes and pending count. A read-only viewer must have no revoke button. With revoke permission, click the matching row's `Revoke` button. Verify the account and ID in `getByRole('dialog', { name: 'Revoke this grant now?' })`, select `Audit reason` if required and click `Revoke now`. Check the receipt's grant ID and cancellation count and the row's removal from active results.
- **Read back.** In the live admin session, request `GET /api/admin/agent/grants?status=revoked&q=alice%40test.local&limit=20&offset=0`. Require HTTP 200 and the same `id` with non-null `revokedAt` and `pendingActionCount` zero. Save only those fields in `$EVIDENCE_DIR/agent-grant-revoked.json`. An empty result fails the check.

## Gotchas

- Fresh installs enable `feature.agent_access`. The admin mock starts off. When disabled, expect no Settings link, badges or agent API calls from Settings, and `connected-agents-disabled` on direct navigation. Disabling live access cancels pending requests.
- The seed supplies no agent client, grant or pending action. Live consent needs an allowed client and callback. Live confirmation needs a fresh request from a granted agent. Report missing prerequisites as unrun. The four specs cover neither persistence nor the separate security page.
- Require disabled decisions with `agent-confirm-revoked-alert` and `agent-confirm-disabled` for the disabled feature's 403. A 503 from the admin overview must offer `getByRole('button', { name: /retry|try again/i })`.
- If `agent-confirm-outcome-unknown` appears, use `agent-confirm-refresh-btn` before deciding again. For `agent-oauth-outcome-unknown`, check Connected Agents or reopen the original link. For uncertain admin revocation, click `Refresh` before retrying.
- Keep the desktop viewport for rail badges. Below 768px the rail is hidden. On WSL2 unset `DISPLAY` and `WAYLAND_DISPLAY` to avoid stalled Chromium actionability checks.
