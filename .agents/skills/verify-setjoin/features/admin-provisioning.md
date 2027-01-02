# Admin provisioning

Verify domain and user creation, password-policy feedback, isolated login and cleanup. Check switch permissions and distinguish audit UI behavior from persisted provisioning evidence.

## Sub-features

- `admin-create-domain` creates a uniquely named local domain.
- `admin-user-policy-alert` exposes a rejected password inside the open dialog.
- `admin-create-user-login` checks both sessions after the new user reaches `/apps`.
- `admin-api-cleanup` deletes the user before the domain and restores welcome-email settings.
- `admin-switches` checks registration, live Drive access and ordinary-user denial.
- `admin-audit` covers the audit page, restricted export and verification errors.

## How to get to it (user POV)

As admin, open `/admin/domains` → **Add domain**, then `/admin/users` → **Add user**. Correct the password in place. Sign in as the new user in a separate browser context. Use `/admin/features` for switches and `/admin/audit` for the audit log.

## Driving it with Playwright

Require `DOCTOR PASS` on a seeded disposable stack. `requireDisposableStack` checks for one worker, a credential-free loopback HTTP(S) origin and the `setjoin-disposable-test-db` database marker. From `webmail/`, export `E2E_SERVER` and `E2E_DB_DSN` for that stack and a fresh, restricted `EVIDENCE_DIR` outside it. Keep traces private because they contain login and provisioning traffic.

```bash
set -eu
: "${E2E_SERVER:?}" "${E2E_DB_DSN:?}" "${EVIDENCE_DIR:?}"
env -u DISPLAY -u WAYLAND_DISPLAY PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/admin-provisioning.json" \
  npx playwright test e2e/admin-crud.spec.ts e2e/admin-switches.spec.ts \
  --project=chromium --project=admin-chromium --workers=1 --retries=0 \
  --trace on --output="$EVIDENCE_DIR/pw-admin"
env -u DISPLAY -u WAYLAND_DISPLAY PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/admin-audit.json" \
  npx playwright test e2e/admin-logs-review.spec.ts e2e/a11y.spec.ts \
  --project=admin-chromium -g 'audit explains read-only export|Admin Audit log' \
  --workers=1 --retries=0 --output="$EVIDENCE_DIR/pw-audit"
```

Require four provisioning and switch cases plus three audit cases, excluding setup and teardown.

1. **Domain.** Fill `getByLabel('Domain name')` with `e2e-admin-<timestamp>.test`. Submit the dialog button matching `/^(save|add|create)/i`. Capture the positive ID from `POST /api/admin/domains` (201) and verify the exact domain cell.
2. **User.** In `getByRole('dialog')` fill **Email** and **Password**, then click exact **Create**. Allow only the deliberate `POST /api/admin/users` 400. Require `dialog.getByRole('alert')` containing `/uppercase/i`. Retry in the same dialog with a compliant password, capture the 201 ID, then use `getByPlaceholder(/filter by name/i)` and verify the email cell after the filtered response.
3. **Login and cleanup.** Start with empty cookies and origins. Verify `/apps` and separate `GET /.well-known/jmap` responses (200) with the new and admin usernames respectively. Require user DELETE 204, user GET 404, then domain DELETE 204. A separate hook restores the saved welcome-email configuration if changed.
4. **Switches.** Under `admin-chromium` the unknown key returns 404 and stays absent. Toggle the exact **Drive** switch in **Workloads**, supply **Audit reason** and confirm both directions. Require PUT 204, the rail to update without reload and `GET /api/drive/spaces` to return 200 when enabled and 404 when disabled. Restore the original value. Under `chromium` require PUT 403, redirect to `/apps` and no Drive switch.
5. **Audit.** `admin-logs-review.spec.ts` intercepts requests at 390 px. **Export CSV** is disabled without `audit.export`. Set **Filter events** to **Batch 7**. **Verify integrity** returns 403 and preserves the table and filter. **Retry** reports a full range with row 6 invalid. `a11y.spec.ts` checks the live audit route in light and dark themes.

**Read-only second view.** After teardown, take `PROBE_EMAIL` and the positive `USER_ID` and `DOMAIN_ID` from this run's successful creation exchanges in the private trace. Require one matching `account_provision` audit row from the seeded admin and no remaining user or domain. The mocked audit case cannot establish this.

```bash
set -eu
psql -X -qAt -v ON_ERROR_STOP=1 -d "${E2E_DB_DSN:?}" \
  -v email="${PROBE_EMAIL:?}" -v uid="${USER_ID:?}" -v did="${DOMAIN_ID:?}" \
  >"${EVIDENCE_DIR:?}/admin-cleanup.txt" <<'SQL'
BEGIN READ ONLY;
SELECT count(*),
       NOT EXISTS (SELECT 1 FROM users WHERE id = :'uid'::bigint),
       NOT EXISTS (SELECT 1 FROM domains WHERE id = :'did'::bigint)
FROM admin_audit_log a JOIN users actor ON actor.id = a.user_id
WHERE actor.email = 'admin@test.local' AND a.action = 'account_provision'
  AND a.target_type = 'user' AND a.target_id = :'uid'::bigint
  AND a.after_state->>'email' = :'email'
  AND a.after_state->>'domain_id' = :'did';
COMMIT;
SQL
test "$(cat "$EVIDENCE_DIR/admin-cleanup.txt")" = '1|t|t'
```

## Gotchas

- The provisioning hook disables welcome email only when enabled. It reads back each PUT to `/api/admin/system/welcome-email` so retention can stay intact while the new mailbox remains empty.
- Only the deleted user gets an HTTP re-read. Check domain absence in the second view. Treat missing cases, a failed restore or an unexpected response as failure.
