# Identity v2, directory sync, roles, scope sets and address book policies

As an administrator, I can trace a directory account to its source, review delegated access and check which address book entries a mailbox can see.

## Sub-features

- `admin-identity-v2` reviews sources, people, authentication links, conflicts, transitions and audit events.
- `admin-identity-preview` checks that an invalid transition stops before authorization.
- `admin-ldap-sync` saves a custom LDAP configuration, tests connectivity and checks password redaction and the sync log.
- `admin-ad-sync` reviews Active Directory mappings, health and local versus remote conflicts.
- `admin-scim-sync` checks provisioned users and groups and identifies SCIM groups available for delegation.
- `admin-roles` compares permissions, previews a user's access and reviews time-limited role activation.
- `admin-scope-sets` combines departments, directory groups and people into a named administrative scope.
- `admin-directory-membership` reviews department assignments and LDAP organizational units.
- `admin-email-address-policies` previews a template, confirms one apply job and deletes the policy.
- `admin-mailbox-targeting` checks which mailbox receives a transfer or folder action.
- `admin-abp` previews address book policy isolation across two sample offices.

## How to get to it (user POV)

- Sign in as seeded Super Admin `admin@test.local`. Under `Auth admin`, open `Identity` (`/admin/identity`, `identity.write`) or `Users` (`/admin/users`, `users.read`).
- Identity opens on `Auth methods`. Choose `Identity model` (`/admin/identity?section=overview`), `Active directory`, `Custom LDAP` or `Groups`. The Groups tab maps SAML/OIDC groups. SCIM provisioning uses the API.
- Under `Access`, open `Roles & Permissions` (`/admin/roles`, `roles.manage`) or `Scope sets` (`/admin/scope-sets`, `scope_sets.manage`). Signed-in members can reach `My roles` at `/admin/my-roles` even without an active admin console.
- Under `Mail admin`, open `Departments` (`/admin/departments`), `Mailboxes` (`/admin/mailboxes`) or `Email Address Policies` (`/admin/email-address-policies`). Department writes require `users.create` and policy writes require `identity.write`.
- Open `/admin/directory/address-book-policies` directly with the Auth admin console and `identity.write`.

## Driving it with Playwright

Preconditions

- Require `DOCTOR PASS` on the disposable verify-setjoin stack. Start it with `E2E_BROWSER_COMPLETE=1` for the `email-address-policy-jobs` worker. Keep the launch environment, including `PGPASSWORD`, and an absolute `EVIDENCE_DIR` outside `INSTANCE_DIR`.
- Use a fresh `webmail/e2e/fixtures/seed.sql` seed with Admin Test and Alice Test. The LDAP tests overwrite configuration. Keep the refusal test and redaction test together.

- **Command.** Run the four specs from `webmail/` in the skill's Bash shell.

  ```bash
  export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}"
  export E2E_DB_DSN="postgresql://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}"
  env -u DISPLAY -u WAYLAND_DISPLAY \
    IDENTITY_E2E_EVIDENCE="${EVIDENCE_DIR:?}/identity" \
    PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/admin-directory.json" \
    npx playwright test e2e/identity-model.spec.ts e2e/ldap-console.spec.ts \
      e2e/email-address-policies.spec.ts e2e/mailbox-scopes.spec.ts \
      --project=admin-chromium --workers=1 --retries=0 --output="$EVIDENCE_DIR/pw-admin-directory"
  ```

- **Identity inventory.** Click `getByRole('tab', { name: 'Identity model' })`. Require HTTP 200 for the five v2 lists and `getByRole('status', { name: 'Identity feature and read-path status' })` showing `Identity model ON`, `Normalized reads ON` and `Transitions ON`. At `/admin/identity/sources` follow `Legacy Active Directory` to `Source authority`. At `/admin/identity/people` follow `Alice Test` to `Authentication links`. Check `/admin/identity/conflicts` for `No unresolved identity conflicts` and `/admin/identity/audit` for `Audit inventory`.
- **Transition denial.** At `/admin/identity/transitions`, fill `getByLabel('Person ID for new preview')` with Alice's seeded ID and `getByLabel('Audited reason')` with the test reason. Click `Preview`. Require HTTP 409 from `POST /api/admin/identity/v2/transitions/preview`, `retryable: false`, an alert containing `BZ234` and zero `Authorize exact preview` buttons. Alice lacks source ownership.
- **LDAP.** In `Custom LDAP`, the spec sets `Host` to loopback, `Port` to `1`, fills `Bind DN` and `Base DN`, clears `Filter` and selects `15` for `Sync interval (min)`. Require `Save config` to return 204. Only `POST /api/admin/ldap/test-connection` after `Test connection` should return 500. Require both the response detail and `getByRole('status').filter({ hasText: /reach the directory server/i })` to read “Could not reach the directory server. Check the host, port, and network path.” After saving a generated password, require `GET /api/admin/ldap/config` to return `ldap_sync_password_enc` as `[ENCRYPTED]` and the sync log to render.
- **Email address policy.** Use `getByRole('button', { name: /new policy/i }).first()`, a unique name, `{user_name}@{domain}` and `personal`. Save, reopen `Edit Policy` and preview `admin@test.local` with no collision. Cancel `Apply Now` once and require zero apply requests. Repeat and click `Confirm apply`. Require one 202, poll the returned job ID to `done` or `completed` within 30 seconds, then require DELETE 204 and disappearance from the table.
- **Mailbox targeting.** In the synthetic mailbox spec, search `Shared Support`. Select value `8` in `getByRole('combobox', { name: 'Mailbox', exact: true })` and verify the full address before export or import. Check the mbox contents and cleared `Import file`. In `Folders`, cancel deletion of `Projects/Work/Nested` with Escape and require restored focus and zero mutations.
- **Second view.** Read the canonical status independently and retain the result. Require `true|true|true` in the same order as the three UI indicators. Keep the LDAP GET and job status assertions above for persisted changes.

  ```bash
  PGOPTIONS='-c default_transaction_read_only=on' psql "${E2E_DB_DSN:?}" -X -v ON_ERROR_STOP=1 -At \
    -c "SELECT s->>'masterEnabled', s->>'normalizedReadsEnabled', s->>'transitionsEnabled' FROM identity_upgrade_status() AS flags(s)" \
    > "${EVIDENCE_DIR:?}/identity-status.txt" &&
    test "$(cat "$EVIDENCE_DIR/identity-status.txt")" = 'true|true|true'
  ```

Additional checks outside the four specs

- **Source setup and sync.** At `/admin/identity/sources/new`, use `Source document`, `Audited reason` and `Plan source`. Editing the document invalidates the plan. `Save draft` requires a changed plan and leaves activation separate. With an isolated AD fixture, check `Domain`, `Bind DN` and `Attribute mapping`, test connectivity, then compare `AD health` after `Sync now` with `GET /api/admin/ad/health`. For live LDAP, review `Preview` before confirming `Enable sync`.
- **SCIM and scope sets.** With an active SCIM source and its authorized client, compare `GET /scim/v2/Users` and `GET /scim/v2/Groups` with the fixture. Click `getByRole('button', { name: 'Create scope-set' }).first()`. Enter a unique `Name` and any required reason. Verify `Save scope-set` stays disabled with no members. Check `Directory groups` for the static group marked `SCIM` and verify dynamic groups cannot be added. Under `People`, use `Search people` to find Alice, click `Add` on her row and verify the reach summary changes. Cancel and discard the draft.
- **Departments and access.** Open `New department`, inspect `Department name` and `LDAP OU`, then cancel. In Users, choose `Preview access` on Alice's row. Verify `Access preview` targets Alice. On the Roles tab use `getByRole('searchbox', { name: 'Search roles or permissions' })`, pin two roles and check the `Compare` group. In My roles inspect `locator('[data-role-id]')` against `GET /api/admin/me/roles`. A 202 pending approval grants no new activation window.
- **ABP.** Switch `getByLabel('Sample mailbox')` from `North office` to `South office`. Under `Separate policies` check `abp-north` and `abp-south` with distinct GAL, room list and offline address book entries. In `getByLabel('Isolation check')`, try `Missing assignment`, `Duplicate policy ID`, `Different tenant`, `GAL leak`, `Room list leak` and `OAB leak`. Each must show `Preview blocked` and hide the lists.

## Gotchas

- The current `identity_upgrade_status()` reports all three indicators ON. Keep the canonical cutover assertions. The seed lacks a source-owned Alice, an eligible JIT assignment and a synced SCIM group. `rbac.jit` defaults OFF. Exercise `Activate`, `Extend` and `Deactivate` only with an eligible fixture and the appropriate window.
- AD sync, LDAP sync and SCIM default OFF. Live AD requires `AD_SYNC_ENABLED=true`, SCIM requires `SCIM_ENABLED=true`, and scheduled pulls need their respective `ad-sync` or `ldap-sync` worker. The browser stack supplies neither a live directory nor a provisioning client. Record unavailable journeys as unrun. A network refusal proves only error handling.
- `setjoin-admin-adapters:ad_lifecycle_interop` exercises synthetic AD lifecycle replay, including stable IDs and disable/re-enable. Committed replay needs PostgreSQL 17+, `DB_WORKER_DSN`, `LANE_DB_PREFIX` and an idle `LANE_TEMPLATE_DB`. Live AD transport remains unverified by replay.
- The atomic scope-set reducer is deferred (#2122). Metadata and membership changes use separate requests. After any interrupted save, reopen the set and verify each member before retrying. Reach is an estimate. Mailbox fixtures intercept requests and ABP uses fictional data. Neither proves live access enforcement.
- On WSL2 unset `DISPLAY` and `WAYLAND_DISPLAY` to avoid headless actionability stalls. Keep the 1440×1000 desktop and 375×812 mobile identity screenshots under `$EVIDENCE_DIR/identity`. On mobile select `Identity model` from `Identity sections` and require no horizontal overflow. Keep the 375×720 policy sheet and 320×568 mailbox checks.
