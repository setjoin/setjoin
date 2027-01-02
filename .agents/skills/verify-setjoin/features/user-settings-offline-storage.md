# User settings, mobile devices, offline policy and storage

Members can personalize mail, review mobile devices and manage local storage within the limits their administrator sets.

## Sub-features

- `settings-profile` edits the display name, manages passkeys and authenticator setup, and sets local undo-send, snooze and keyboard preferences.
- `settings-display` changes theme, density and language, previews regional formats and shows account and server status.
- `settings-writing` manages per-alias signatures, new-mail and reply defaults, and reusable templates.
- `settings-notifications` separates push registration from account preferences, reminders and quiet hours.
- `settings-privacy` controls read receipts, external labels and trusted image senders.
- `settings-replies` schedules internal and external replies and exposes separate schedule and forwarding safeguards.
- `settings-mobile-devices` reviews ActiveSync partnerships, policy status, last sync and available wipe or revoke confirmations.
- `offline-policy` manages global, group and user limits, previews effective policy and reviews pending devices.
- `offline-preferences` requests approval and compares requested background sync, network and attachment settings with effective limits.
- `offline-storage` shows cloud quota and, on supported devices, cache size, free space, sync window, refresh and cache clearing.
- `offline-mail` checks network-based sync resumption and the native inbox, unlock and sync-issue controls.

## How to get to it (user POV)

- Sign in as `alice` with Mail enabled. Choose `Settings` in `Main navigation` to open `/settings`. Follow `Appearance and density` to `/settings/appearance`, `Regional format` to `/settings/language` or open `/settings/about`.
- The Mail card links to `/settings/notifications`, `/settings/signatures`, `/settings/templates`, `/settings/automatic-replies`, `/settings/privacy` and `/settings/storage`.
- As a directly signed-in Mail member, open `/settings/mobile-devices`, `/settings/auto-forward-loop` and `/settings/oof-schedule` by URL. Guests lack Settings. Impersonation blocks the device and forwarding pages.
- As `admin`, choose `System` then `Offline mail` at `/admin/offline`. The `Policies` tab requires `mail.offline_policy`. The `Devices` tab requires `mam.read` and approval or denial also requires `mam.write`.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the marked disposable stack. Keep the launch environment, including `PGPASSWORD`, and an exported `EVIDENCE_DIR` outside the instance directory.
- Use the English UI and seeded `alice`, `admin` and worker accounts from `webmail/e2e/fixtures/seed.sql`.

- **Create a template.** `settings-features.spec.ts` uses `workerUser` under `user-parallel`. Click `New template`, fill `Name` with a unique value, `Subject` and `Body`, then click `getByRole('button', { name: 'Save', exact: true })`. Require the exact name and subject in the same `.sj-tpl-list` list item.
- **Verify policy persistence.** In `admin-offline-policy.spec.ts`, read `GET /api/admin/offline/policies`, find the global row with null scope ID and click `Edit` within its `.sj-ope__row`. Set `getByRole('combobox', { name: 'Automatic refresh network limit' })` to `never` if currently `unmetered`, otherwise `unmetered`. Wait for the policy PUT on Save, read back all input fields, reload and reopen. The spec restores and rechecks the original through the API in `finally`.
- **Check browser boundaries.** The same spec's `@user` case requires `Offline mail requires the setjoin desktop or mobile app.` on `/settings` and zero matches for the `Cache mail on this device` switch and `getByTestId('e5-network-prefs')`. On `/settings/storage`, `offline-storage.spec.ts` requires `Cloud (mailbox)` within 15 seconds and no `Offline (this device)` or `Offline mail window`. On `/inbox`, both browser cases in `offline-mail.spec.ts` require `Compose` and check absence of `getByTestId('work-offline-toggle')` and the `Unlock your offline mail` dialog respectively.
- **Check cursor resumption.** `offline-policy.spec.ts` simulates bridge v2 and intercepts discovery and JMAP on `/apps`. Require no cursor write or sync call on a metered link. After switching to unmetered and dispatching focus, require `Email/changes` for account `42` from state `10` with `maxChanges: 64`, schema `3` and cursor `days:30:delta:state:11`.
- **Commands and independent readback.** From `webmail/` in Bash, compare the global policy before and after restoration. Expect four feature cases in the first report and three plain-browser cases per authenticated project in the second, excluding setup and teardown. Keep both reports and traces.

```bash
(
set -euo pipefail
unset DISPLAY WAYLAND_DISPLAY SETJOIN_NATIVE_E2E E2E_CA_LIVE E2E_DEVICE_LOCKDOWN
export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT}"
export E2E_DB_DSN="postgresql://${E2E_PGUSER}@${E2E_PGHOST}:${E2E_PGPORT}/${E2E_DB_NAME}"
read_global_policy() {
  psql "$E2E_DB_DSN" -XAt -v ON_ERROR_STOP=1 -c "
    SELECT id, name, enabled, max_offline_days, require_approval, wipe_on_logout,
           priority, background_sync_allowed, automatic_network_max, attachment_prefetch_max
    FROM public.offline_policies
    WHERE scope_type = 'global' AND scope_id IS NULL ORDER BY id"
}
read_global_policy > "$EVIDENCE_DIR/policy-before.txt"
test -s "$EVIDENCE_DIR/policy-before.txt"
PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/settings.json" \
  npx playwright test e2e/settings-features.spec.ts e2e/admin-offline-policy.spec.ts \
  e2e/offline-policy.spec.ts --project=user-parallel --project=admin-chromium --project=chromium \
  --workers=1 --retries=0 --trace=on --output="$EVIDENCE_DIR/pw-settings"
read_global_policy > "$EVIDENCE_DIR/policy-after.txt"
diff -u "$EVIDENCE_DIR/policy-before.txt" "$EVIDENCE_DIR/policy-after.txt"
E2E_CA_LIVE=1 PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/offline-browser.json" \
  npx playwright test e2e/offline-storage.spec.ts e2e/offline-mail.spec.ts \
  --project=chromium --project=admin-chromium --grep 'plain browser' \
  --workers=1 --retries=0 --trace=on --output="$EVIDENCE_DIR/pw-offline-browser"
)
```

Check the remaining routes separately on disposable accounts. Capture each save response before reloading and restore the initial state after verification.

- **Personalize the account.** Edit `Display name`, click `Save changes` and verify the name after reload. Choose `[data-value="dark"]` and `[data-value="compact"]` and check `aria-pressed`. Switch to `Deutsch`, verify the date, time and number samples, then restore `English`. On About, compare `data-health-tone` within `[data-health-result="verdict"]` with the status from `GET /health`.
- **Check mail settings.** Use `getByTestId('sig-new-btn')`, fill `Alias` and `Signature`, then use `sig-save-btn` and check the row's `New mail` and `Reply` checkboxes. Compare `push-account-state` with `push-device-state`, change quiet hours and use `notif-save`. Check `#sj-read-receipt-policy`, `Show External labels and warnings` and any `[data-trusted-remove]` rows. Reload to verify saves and restore original preferences.
- **Review replies and forwarding.** On the read-only schedule page expect `Automatic reply settings are unavailable.` Follow `Manage automatic replies by calendar date`, enable `Send automatic replies`, select `During a date range` and fill `#auto-reply-start-date` and `#auto-reply-end-date`. Supply the internal reply and any required external reply, check `ar-summary` and click `ar-save`. Verify with `GET /api/user/automatic-replies` and restore the original. The forwarding page has no personal transport endpoint. Expect `Loop check unavailable` without a report.
- **Review devices.** Under `ActiveSync devices`, require `ActiveSync devices are unavailable.` when the partnership snapshot is missing. With verified rows and commands, review `Remote wipe` or `Revoke` and cancel the dialog after checking the target. A wipe acknowledgement alone cannot prove erasure.
- **Preview policy.** On `Policies`, fill `e5-preview-user` and `e5-preview-device` by test ID with the enrolled user's and device's numeric IDs. Click `getByTestId('e5-preview-run')`. Require `e5-preview-loaded` and compare `e5-preview-facts` with the server response. On `Devices`, compare the pending list with `GET /api/admin/offline/devices/pending`.
- **Check an admitted native device.** Use `Request approval` if pending. After approval and opt-in, change `Background sync`, click `getByTestId('e5-save-prefs')` and compare `e5-effective-prefs` with the response to `PUT /api/user/offline/sync-preferences`. Follow `e5-storage-link`, adjust `getByRole('slider', { name: 'Offline mail window' })` and read `offlineWindow` from `GET /api/settings/view`. Check `Fit to available space`, `Sync now` and the `Clear offline cache?` confirmation with a populated disposable cache.

## Gotchas

- The seeded `Default (global)` policy starts disabled with a 30-day limit, approval required, network limit `unmetered` and prefetch `never`. Editing the limit grants no device access. The seed supplies neither a verified ActiveSync snapshot nor a pending approval. The admin queue lists pending devices only.
- `offline-storage.spec.ts` skips without `E2E_CA_LIVE=1`. The Chromium fixture requires one worker, loopback and fresh off defaults for `feature.user_risk`, `feature.conditional_access` and `feature.device_lockdown`. It temporarily enables and restores the first two. Browser storage reads `GET /api/user/quota`. Only native storage also loads `/api/offline/size-estimate` and `/api/settings/view`.
- **Native Electron bridge gate.** The active `native-shell offline flow` in `offline-mail.spec.ts` requires the Electron harness with `SETJOIN_NATIVE_E2E=1`, `window.setjoinNative` v2, `mailDb` and `db`. Device preferences also need a bound device and matching session policy. Report this flow as gated until run in that harness. It checks enrollment text, the offline toggle, unlock dialog, `sync-issues-badge` and `Sync issues`. Body search, queued send and reconnect drain are described in comments and require separate native evidence.
- Use a desktop viewport for the rail. Below 768 px use the drawer. Unset both display variables on headless WSL2 to avoid stalled actionability checks. The browser projects block service workers, so push delivery needs a separate registration check. Preserve first failures and report missing or skipped cases explicitly.
