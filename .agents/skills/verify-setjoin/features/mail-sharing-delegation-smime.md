# Shared mailbox, delegation, S/MIME, quarantine, and recovery

Lets you share a mailbox, send as a delegate, review encrypted or quarantined mail and recover deleted messages.

## Sub-features

- `mail-delegation` grants, reviews and revokes a person's mailbox permissions.
- `mail-sharing-defaults` checks inherited calendar visibility through the admin console.
- `mail-shared-mailbox` opens shared mail, downloads an attachment, sends as the owner and checks Sent placement, read-only access and revocation.
- `mail-shared-sendas` shows the delegate's permissions and each sending mode's shared Sent copy setting.
- `mail-smime` checks encrypted rows, decrypted and missing-key views, recipient certificates and compose switches.
- `mail-quarantine` reviews active messages, undoes a pending release, releases or rejects.
- `mail-recovery` restores deleted mail or reviews permanent deletion subject to retention holds.
- `mail-policy-archive` checks unavailable sharing, impersonation and archive settings.

## How to get to it (user POV)

- Sign in as `alice@test.local`, a member with Mail enabled. In `/settings`, follow `Sharing and scheduling` → `Sharing and delegation` (`/settings/sharing`). Grant access to `bob@test.local`.
- For the shared workspace journey, Alice grants `admin@test.local` access separately. Sign in as that delegate, click `Mail` in `Main navigation` and choose Alice under `Shared mailboxes` in `/inbox`. Open `/settings/shared-sendas` while the grant is active.
- As administrator, open `/admin/sharing` for domain defaults. Viewing requires `sharing.read` or `sharing.manage`, editing requires `sharing.manage`. The admin spec temporarily enables `sharing.defaults` (off by default).
- As Alice, use `/inbox` and `Compose` → `More` for S/MIME, and `/settings/security` for certificates. Open `/quarantine` directly. In personal, unfiltered `Trash`, click `Recover deleted mail` (`/recover`).
- Use a non-guest member's own session with a personal mailbox for `/settings/mail-sharing`, `/settings/impersonation-policy`, `/settings/archive-mailbox` and `/settings/online-archive-search`. Impersonation blocks the policy, shared delegation and online search views.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable verify-setjoin stack. Launch with `E2E_BROWSER_COMPLETE=1` for the `work-queue` worker and keep SeaweedFS available for the attachment. Load `webmail/e2e/fixtures/seed.sql`.
- Use the skill's exported PostgreSQL variables including `PGPASSWORD`. Keep `EVIDENCE_DIR` outside `INSTANCE_DIR`. Run from `webmail/` in the launch shell.

```bash
env -u DISPLAY -u WAYLAND_DISPLAY \
  E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}" \
  E2E_DB_DSN="postgres://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}" \
  PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/mail-sharing-delegation-smime.json" \
  npx playwright test e2e/shared-mailbox.spec.ts e2e/sharing-delegation.spec.ts e2e/smime-encryption.spec.ts \
    --project=chromium --project=admin-chromium --workers=1 --retries=0 \
    --output="$EVIDENCE_DIR/pw-mail-sharing"
```

- **Grant and revoke.** Click `Delegate access`. In the dialog fill `getByLabel('Person (email)')` with Bob's address, select `send_on_behalf` in `getByLabel('Access level')` and click `Grant access`. Require POST `/api/me/sharing/delegates` → 201. Close the dialog, verify `Send on behalf` on Bob's row, then click `Remove access` there and confirm in the dialog. Require DELETE → 204, `.sj-sharing-announce` reading `Access removed` and no Bob row.
- **Read back the grant.** The spec reads Alice's overview after granting. For a second view at both steps, run `const response = await page.request.get('/api/me/sharing')` as Alice after granting and again after revoking. Require HTTP 200 and an array at `(await response.json()).delegates`. Match Bob's email, positive `userId` and `permission === 'send_on_behalf'` before removal. No permissions for that user ID may remain afterward. Save both filtered results under `$EVIDENCE_DIR`.
- **Check inheritance.** In `admin-chromium`, click `Add default`, select `test.local` for both `Domain` and `Audience domain`, choose `Free-busy` and `Save`. Under `Per-user`, search for Alice in `Find a user` and select her. Check `.shc-oversight` for `Whole domain` and `Free-busy`. Return to `Defaults`, use `Delete default` → `Confirm removal`, verify `No sharing defaults` and restore the toggle to off.
- **Use Alice's mailbox.** With separate `full_access` and `send_as` grants, check the URL's `mbx` against Alice's mailbox ID, the `Shared` badge and `.sj-inbox__shared-strip` for Alice and `Full access`. Open Alice's test message in `Sent` and verify the download filename. In `getByTestId('compose-screen')`, check the selected `From` identity, send to Alice and verify `EmailSubmission/set` uses her account and `delegateMode: 'send_as'`. With shared Send As copies off, require delivery to Alice's Inbox and a Sent copy only in the delegate's mailbox.
- **Check loss of access.** Revoke while the shared view is open. Require `You no longer have access to this mailbox` and removal of the message without interaction. Click `Back to my mail` and check personal `Sent`. The separate missed-push case blocks `/jmap/ws` and requires `Refresh` to surface `accountNotFound` from `Email/query`. With only `read`, check disabled `Compose`, the read-only tooltip and disabled inline reply.
- **Check S/MIME UI.** In `getByRole('grid', { name: 'Messages' })`, require two `Encrypted message` rows with `S/MIME Encrypted` and no clear subjects. Open Bank A, then Bank B. Require A's decrypted body to disappear and B's missing-key message and `Go to Settings` to appear. Check `Signing only`, `Expiring soon` and `Expired` in security settings and remove the expired certificate. In compose, enter `nocert@ext.example`, press Enter, open `More` and click the `Encrypt (S/MIME)` and `Sign (S/MIME)` labels. Both switches must report `aria-checked="true"`.

The following live checks are outside these three specs. Save screenshots and readbacks in `$EVIDENCE_DIR`.

- **Review delegated rights.** Compare `Your permissions`, `Copy for Send As` and `Copy for Send on Behalf` with `delegateGrants`, `messageCopyForSentAsEnabled` and `messageCopyForSendOnBehalfEnabled` on the delegated account in `GET /.well-known/jmap`. Each missing or non-boolean copy flag must show `Unknown`.
- **Check unavailable settings.** Expect alerts reading `Mailbox sharing settings are unavailable.` on `/settings/mail-sharing`, `Impersonation scopes are unavailable.` on `/settings/impersonation-policy` and `Archive status is unavailable. Please try again later.` on `/settings/archive-mailbox`. No live archive provider is connected. On `/settings/online-archive-search`, require a disabled `Search` button in `getByRole('search', { name: 'Online archive' })`.
- **Decide quarantine items.** On an active first-page row click `Release`, then its inline `getByRole('button', { name: /^Undo / })` within six seconds. Verify no release POST. Release again and wait for dispatch. On another active row click `Reject`, review the ID and confirm `Reject message`. Require HTTP 200 with the matching `released` or `rejected` status, then check `getByRole('status', { name: 'Quarantine actions' })` and re-read `GET /api/quarantine?limit=50&offset=0` for the matching IDs and `releasedAt` or `rejectedAt`.
- **Recover or purge.** Check `Email/deletedQuery` uses the personal primary account and pages of 100. Click `Recover` and verify the message returns to Inbox. For a separate disposable item, review the ID in `getByRole('dialog', { name: 'Purge deleted mail' })` before confirming `Purge`. A selection containing `Retention hold` must disable `Purge selected`. Match each ID in `Mail action result` to the `Email/recover` or `Email/purge` receipt and refresh the deleted list. Treat contradictory or missing results as unconfirmed.

## Gotchas

- Keep the shared spec's `1280x2000` viewport and five-second undo preference. Scope `Send` to the composer to avoid the reading pane's button. On WSL2 unset both display variables as above to prevent headless actionability stalls.
- The untagged S/MIME spec runs in both projects with mocked auth, JMAP and certificates. It proves UI behavior only. The default-on `feature.smime_verify` switch supplies no evidence of live signing, encryption, decryption or delivery. Click encrypted row buttons at `{ x: 8, y: 8 }` to avoid hover actions.
- The seed supplies no active quarantine or soft-deleted recovery cases. Arrange disposable messages first, including a held item for the denial check. Moving mail to Trash alone is insufficient. Report missing fixtures or skipped journeys explicitly. Member preview can be unavailable. Never substitute the admin queue.
- Read retention from `purgeConfig.deletedPurgeDays`. Zero disables automatic purge and an absent value means unknown. A failed list read cannot prove an empty queue or successful deletion.
