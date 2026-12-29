# Admin provisioning

Lets an administrator create a domain and a user inside it, surfaces server-side password-policy rejections inside the active dialog (`role="alert"`), verifies the newly created user can sign in and reach `/apps`, and cleans up strictly through admin APIs.

## Sub-features

- `admin-create-domain` creates an isolated domain and renders it in the domains table.
- `admin-user-policy-alert` rejects weak passwords inside the Create dialog with HTTP 400 and visible `role="alert"`.
- `admin-create-user-login` creates a compliant user who signs in and reaches `/apps`.
- `admin-api-cleanup` deletes user then domain via `DELETE /api/admin/...` and confirms `404` on re-read.

## How to get to it (user POV)

- Sign in as admin, visit `/admin/domains` to add a domain, then `/admin/users` to add a user.

## Driving it with Playwright

Preconditions:

- `doctor.sh` reports `DOCTOR PASS` on a disposable stack (`requireDisposableStack` enforces single-worker isolation).
- Welcome-email automation is temporarily captured and restored in `afterEach` via `GET/PUT /api/admin/system/welcome-email`.

- **Add domain.** Navigate to `/admin/domains`, click `getByRole('button', { name: 'Add domain' })`, fill `getByLabel('Domain name')`, click dialog `Save`/`Add`/`Create`, capture `POST /api/admin/domains` `201` ID, assert table cell visible.
- **Weak-password sad path.** Navigate to `/admin/users`, click `Add user`, fill `Email` and weak password `'weakpassword1'`, click `Create` (exact), assert `POST /api/admin/users` returns `400` and `dialog.getByRole('alert')` is visible inside the dialog.
- **Create valid user & sign in.** Retry with policy-compliant password, capture `201` user ID, open fresh browser context for new user, sign in, verify `/apps` loads.
- **Proof & cleanup.** `afterEach` deletes user then domain and verifies `GET /api/admin/users/${id}` returns `404`.
- **Command.** From `webmail/`: `E2E_SERVER=http://localhost:18080 E2E_DB_DSN=postgres://mail:mail@127.0.0.1:5432/mailserver_vskill_e2e PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/admin-crud.json" npx playwright test e2e/admin-crud.spec.ts --project=admin-chromium --output="$EVIDENCE_DIR/pw-admin"`.

## Gotchas

- `requireDisposableStack` rejects non-disposable URLs or `workers > 1`.
- Welcome-email retention protects newly delivered mail; disabling welcome email during the journey keeps the disposable mailbox deletable without relaxing retention.
- Allow expected errors narrowly (`allowExpectedErrors`) only for the intentional HTTP 400 weak-password probe.
