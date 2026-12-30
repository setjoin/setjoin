# Setjoin verification map

Maintained index for verifying user-facing Setjoin behavior against a live disposable stack. Read this index before driving a journey, then follow the matching feature file.

## Baseline preconditions

- Launch Setjoin on isolated ports (`E2E_GATEWAY_PORT=18080`, `E2E_S3_PORT=19000`, `E2E_DB_NAME=mailserver_vskill_e2e`) using `webmail/e2e/scripts/start-test-stack.sh`.
- Run `bash .agents/skills/verify-setjoin/scripts/doctor.sh` and require `DOCTOR PASS`.
- Never drive a shared or production instance. Set `EVIDENCE_DIR` outside the stack's `$INSTANCE_DIR` so cleanup preserves proofs.
- Seeded fixtures come from `webmail/e2e/fixtures/seed.sql` (loaded automatically by `start-test-stack.sh` unless `E2E_SKIP_SEED=1`).

## Driving conventions

- Prefer Playwright ARIA role/label handles and repo `data-*` selectors over CSS layout selectors.
- Import `test`/`expect` from `./fixtures/test` (fail-closed `pageerror`, 5xx, asset-404, `console.error` guard).
- Restore mutations through strict product APIs (never leave created domains/users/providers behind).
- Do not skip, relax, or retry-mask failing assertions.

## Proof and skip reporting

- Capture action + resulting state (Playwright JSON report + screenshot/trace in `$EVIDENCE_DIR`).
- Verify persisted side effects with a second read-only view (API GET or read-only `psql`).
- Report gated/unrun paths (e.g., LiveKit SFU Meet) explicitly rather than claiming coverage via another route.

## Features

### Mail & Collaboration
- [Mail compose round-trip](./mail-compose.md) — compose, undo-send window, delivery to Sent.
- [Mail reading, search, labels, rules, and message lifecycle](./mail-reading-search-rules.md) — reading pane, search, Gmail-style labels/tags, filters/rules, snooze, archive, trash lifecycle.
- [Shared mailbox, delegation, S/MIME, quarantine, and recovery](./mail-sharing-delegation-smime.md) — shared mailboxes, delegate send-as/on-behalf, S/MIME, quarantine release, recoverable items.
- [Calendar, scheduling, resource booking, public booking and Webcal](./calendar-booking-webcal.md) — events, recurrence, iTIP, resources, public booking pages, Webcal subscriptions.
- [Contacts, directory, Tasks, and Notes (default-OFF)](./contacts-tasks-notes.md) — address books, directory lookup, tasks, and default-OFF Notes.
- [Chat, Approvals and compliance](./chat-approvals-compliance.md) — channels/DMs, approvals workflow, legal holds, retention, audit exports.
- [Meet lobby authority](./meet-lobby-authority.md) — two-browser + guest LiveKit SFU lobby, lock, kick/re-admit, end-for-all (gated on LiveKit).

### Drive, Office & ERP
- [Drive & Office versions](./drive-office-versions.md) — Drive chunk upload, version history, Office admin switches, WOPI save/replay/branch, provider cleanup.
- [Drive Git repositories, conflicts, shared spaces and version views](./drive-git-collaboration.md) — Drive Git repos, conflict handling, shared spaces, version comparisons.
- [10-app Office suite](./office-suite-10apps.md) — WordSet/SheetSet/SlideSet/PdfSet and full 10-app suite launch, routing, and capability flags.
- [Multi-company ERP on one database](./erp-core-multicompany.md) — company switching, ledger/accounting, trade/inventory, CN governance under single-DB FORCE RLS.

### Identity, Security & User Controls
- [Sign-in, onboarding, sessions, MFA and guest invitations](./auth-sessions-mfa-guest.md) — password/MFA sign-in, default-OFF onboarding, sessions, guest invites.
- [Conditional Access, Device Lockdown, Cert Status, Risk, Terms, Sign-in Activity, and MAM](./conditional-access-mam-risk.md) — policy eval, device lockdown, cert status, risk, terms acceptance, sign-in logs, MAM.
- [Agent OAuth authorization, human confirmation, and admin grants](./agent-oauth-governance.md) — OAuth 2.1 code exchange, staged action human approval, admin grant revocation.
- [User settings, mobile devices, offline policy and storage](./user-settings-offline-storage.md) — preferences, EAS/mobile devices, offline policy, storage quotas.

### Admin & Operator
- [Admin provisioning](./admin-provisioning.md) — create domain, create user (weak-password sad path in dialog), new user login to `/apps`, strict API cleanup.
- [Identity v2, directory sync, roles, scope sets and address book policies](./admin-directory-sync-identity.md) — Identity v2 transitions, SCIM sync, RBAC roles, scope sets, ABPs.
- [Admin mail security, transport, audit and platform operations](./admin-mail-security-ops.md) — transport/DLP/DKIM, quarantine ops, audit logs, platform status.
- [Mail migration and Exchange replacement](./admin-migration-exchange.md) — migration jobs, checkpoints, Exchange cutover and parity surfaces.
- [mailctl CLI operator](./mailctl-cli-operator.md) — `mailctl` direct DB, bootstrap, schema, S/MIME, push, SCIM, and sources diagnostics.
