# Sign-in, onboarding, sessions, MFA and guest invitations

Lets users sign in, learn the app, protect their accounts and accept invitations, while administrators manage guest access.

## Sub-features

- `auth-first-boot` guides a local administrator through first setup and returns to sign-in.
- `auth-login` accepts valid credentials and rejects bad credentials and anonymous API access.
- `auth-welcome-tour` introduces the inbox in four steps with skip, resume and replay.
- `auth-sessions` shows devices and sign-ins, revokes sessions and secures a compromised account.
- `auth-mfa` enrolls, verifies, replaces and removes an authenticator and regenerates recovery codes.
- `auth-recovery` explains device blocks, policy decisions and remote wipes.
- `guest-invite-lifecycle` tracks pending, superseded and revoked invitations by ID.
- `guest-invite-accept` checks disclosure, consent and password policy before activation.
- `auth-continuity` checks Chat catch-up after reconnect.
- `admin-server-version` shows installed and staged versions and advisory status.
- `auth-security-headers` checks browser script policy, hydration and SAML handoff headers.
- `auth-a11y` checks accessible names, focus, contrast, touch targets and responsive dialogs.
- `auth-readiness` measures cold and warm login and inbox readiness and audits browser caches.

## How to get to it (user POV)

- Open `/`. A fresh instance sends you to `/setup`. On a seeded instance sign in as `alice@test.local`, then choose `Mail` in `Main navigation` for `/inbox`. Replay from `/settings/appearance` with `Replay welcome tour`.
- Choose `Settings` → `Review account security` for `/settings/security`. Switch from `Login devices` to `Login history` or `Authenticator`. The separate `/settings/sessions` preview requires a non-impersonating member with a matching mailbox session and Mail enabled.
- As `admin@test.local`, open `Access` → `Guests` (`/admin/guests`). Viewing requires `guests.view` or `guests.manage`, changes require `guests.manage`. The same viewing grants cover the sample at `/admin/directory/guests`. Invitees open the delivered link to `/guest-invite/accept` signed out.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable verify-setjoin gateway. Keep the launcher's exported database settings, `PGPASSWORD` and absolute `EVIDENCE_DIR` outside the instance directory. Use the production webmail build and `webmail/e2e/fixtures/seed.sql` for the ordinary run.
- Reserve a separate disposable member and two independent sign-ins for live MFA and revocation. The seeded login and guest UI specs supply neither an enrolled factor nor a usable invitation.

- **First boot.** Separately, from the repository root, run `env -u DISPLAY -u WAYLAND_DISPLAY PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/onboarding.json" bash scripts/verify-all.sh onboarding`. The launcher runs `npx playwright test --config playwright.onboarding.config.ts` for `onboarding.spec.ts`. Require the `Setjoin setup` heading, no inputs or buttons, and 404 on POST to `/setup/create-admin`, `/setup/preflight` and `/setup/restore`. Wait for `Waiting for local setup to complete` before local bootstrap. The retired `/setup/status` probe returns 404, then the new administrator signs in at `/`.
- **Sign in.** Start with empty cookies and origins. Fill `getByLabel(/email/i)` and `getByLabel(/password/i)`, then click `getByRole('button', { name: /continue/i })`. Require `Main navigation` and no password field. Bad credentials must produce a 401 and `getByRole('alert')`. Anonymous GETs to `/auth/me` and `/.well-known/jmap` must return 401, while `/health` and `/ready` return 200.
- **Tour.** Wait for `[role="region"][data-tour-step]` with `data-tour-state="settled"`. Check apps → compose → search → organize. Open `[data-tour="compose"]:visible`, close `New message` and verify resumption at search. Check `Skip` persists in a new tab and replay focuses `Next`.
- **History.** Under `getByRole('tab', { name: 'Login history' })`, check `getByTestId('failed-summary')` on the seeded account and the accessible names on `[data-testid^="signin-row-"]`.
- **MFA (additional live check).** Choose `Set up authenticator`, complete the requested fresh proof, fill `Verification code` and click `Verify & enable`. On the second login use `getByLabel('000 000')` and `Sign in`. A required first-login enrollment instead offers `Enable and sign in`.
- **Sessions (additional live check).** With exactly two active sessions, open `Login history` → `Active sessions`. Select the other session's `[data-testid^="session-revoke-"]` button and confirm `Sign out` in `Sign out this session?`. Require the DELETE response to report `revoked` and the list to refresh.
- **Second view.** In the surviving Playwright page after enrollment and single-session revocation, read the product APIs independently. Require the other browser's `/auth/me` to return 401. Save only the checks' outcomes alongside the report.

  ```ts
  const me = await page.request.get('/auth/me')
  const sessions = await page.request.get('/api/user/sessions')
  expect(me.status()).toBe(200)
  expect((await me.json()).totp_enabled).toBe(true)
  expect(sessions.status()).toBe(200)
  expect((await sessions.json()).sessions).toEqual([expect.objectContaining({ current: true })])
  ```

- **Recovery (additional live checks).** A device denial opens `/blocked`. Check `getByTestId('blocked-install-btn')` on web and `blocked-copy-ref` with a valid reference. Native approval uses `blocked-request-btn` and `blocked-check-again`. A policy payload selects `Verify now` for step-up, `Continue` for report-only or `Access blocked by policy` for hard and unknown modes. After a wipe, check the polite `security-event-body` status on `/security-event?reason=remote-wipe` and use `security-event-sign-in` to return to `/`.
- **Guest history.** The admin spec allowlists a unique domain and creates the guest by API. Open the guest by display name. Compare the `Current invitation` and `Invitation history` regions. Choose `Re-invite` → `Send replacement invitation`. Require a new pending ID and the old ID marked Superseded. Confirm `Revoke invitation` against the replacement ID, require DELETE 200, Revoked history and at least four matching audit rows across both IDs.
- **Guest acceptance.** Require one nonblank token and its removal from the address bar. Check `Password requirements`, `Create password`, `Confirm password` and `getByRole('checkbox', { name: /understand and accept/ })`. The mocked UI checks stop at enabling `Activate guest account`. For live proof use a separate delivered invitation and require POST `/auth/guest-invite/accept` to return 200 for the disclosed address and show `Guest account activated`. Stop on `Check your activation`.
- **Headers and accessibility.** Require a SHA-256 script hash in the HTML policy, the gateway CSP header and entry module 200s. The SAML fixture checks `Referrer-Policy: no-referrer` with JavaScript on and off. Check light/dark axe results and forced-colors focus, 44px touch targets and keyboard dismissal. The mocked `/admin/features` dialog `Remove unrecognized setting?` must resist Escape during reconciliation. Check `[data-server-version]` on `/admin/system` and `/admin/updates/server` for read-only mocked advisories.
- **Commands.** From `webmail/` with the seeded stack running, run each command serially in Bash. Retain exit codes, JSON reports, failure screenshots/traces, guest screenshots and performance attachments including `cache-audit.json`. Record additional live checks separately. Report any missing, skipped or failed journey.

  ```bash
  unset DISPLAY WAYLAND_DISPLAY
  export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}"
  export E2E_DB_DSN="user=${E2E_PGUSER:?} host=${E2E_PGHOST:?} port=${E2E_PGPORT:?} dbname=${E2E_DB_NAME:?} sslmode=disable"
  E2E_CSP_REQUIRE_GATEWAY_HEADER=1 GUEST_E2E_EVIDENCE="${EVIDENCE_DIR:?}/guest" \
  PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/auth.json" \
  npx playwright test e2e/smoke.spec.ts e2e/restart-continuity.spec.ts e2e/server-version.spec.ts \
    e2e/csp.spec.ts e2e/welcome-tour.spec.ts e2e/welcome-tour.visual.spec.ts e2e/a11y.spec.ts \
    e2e/design-system-patterns.spec.ts e2e/feature-registry.visual.spec.ts e2e/webmail-performance.spec.ts \
    e2e/guest-invite-lifecycle.spec.ts e2e/guest-invite-accept-ui.spec.ts \
    --project=chromium --project=admin-chromium --workers=1 --retries=0 --output="$EVIDENCE_DIR/pw-auth"
  E2E_CA_LIVE=1 PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/history.json" \
  npx playwright test e2e/signin-activity-enduser.spec.ts --project=chromium --workers=1 \
    --retries=0 --output="$EVIDENCE_DIR/pw-history"
  ```

## Gotchas

- First boot consumes one fresh unseeded database with zero retries. The launcher supplies `E2E_ONBOARDING`, `E2E_BASE_URL`, `MAILCTL_BIN` and `DB_DIRECT_OWNER_DSN`. Stop the ordinary stack first to release shared mail ports. The live history run requires a marked disposable database and fresh policy defaults.
- `/settings/sessions` simulates session and device sign-out. Use `Reset preview` after eviction. In `/admin/directory/guests`, vary expiry and consent, check the status and choose `Reset example`. Neither preview changes live accounts.
- Live `revoke-all-confirm` signs out the current browser too. `Re-enroll` replaces the authenticator and `recovery-regenerate` replaces all codes. To remove the test factor, choose `Disable`, supply the password and an authenticator or recovery code, type `REMOVE` and click `getByTestId('totp-remove-confirm')`. Keep passwords, factors, codes and invitation links out of evidence.
- `feature.guest_accounts` defaults off. The lifecycle spec enables it temporarily. Verify domain cleanup and the return to 404 on authenticated GET `/api/admin/guests`. A 503 with an invite ID means delivery is unconfirmed. Never count it as receipt or activation.
- The continuity harness simulates member WebSocket and guest SSE drops. The live `/chat` case needs Chat access and checks ordered cursor replay without duplicates. Without an authorized `E2E_RESTART_CMD` it drops the socket only. Static CSP checks alone cannot prove gateway headers.
- Unset both display variables under WSL2 to prevent stalled Chromium actions. Keep the guest UI's 375×812 Chinese and 1440×1000 English layouts. The tour uses seeded `visual@test.local` at widths 360, 768, 1024 and 1440. Three reported top-bar snapshot differences in `welcome-tour.visual.spec.ts` await a reviewed refresh decision. Retain the diffs and original tolerances.
- The reported `loginJs` overage is **+1103B** against the 204800-byte Brotli limit in `webmail/performance-budgets.json`. The readiness spec checks marks, compression and cache contents. Passing it cannot clear the separate size gate. `PERF_REQUIRE_SYSTEM_CJK_ZERO=1` additionally requires zero fallback font requests on a host with system CJK fonts.
