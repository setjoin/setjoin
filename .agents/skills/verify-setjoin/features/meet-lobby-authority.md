# Meet lobby authority

Verify host, member and public guest behavior against a live LiveKit SFU. The journey uses one headless Chromium process with three isolated contexts and synthetic camera and microphone input.

## Sub-features

- `meet-join-media` covers form login, PreJoin and mutual participant visibility.
- `meet-kick-readmit` checks lock changes, member removal, refused re-entry and re-admission.
- `meet-guest-lobby` covers guest requests, admission, removal and a fresh request.
- `meet-end-for-all` checks terminal views and the ended meeting link.

## How to get to it (user POV)

Alice and Bob each sign in at `/` with **Email**, **Password** and **Continue**. At `/meet` Alice fills **Meeting title** and clicks **New meeting**. Bob fills **Paste a meeting link or code** and clicks **Join by link**. The member deep link is `/meet?slug=<slug>`.

Open `/meet/join/<slug>` in a signed-out context for the public lobby. The route in `webmail/src/routes/meet/join/[slug]/+page.svelte` waits for auth resolution and redirects a signed-in visitor with a valid code to the member link. A guest enters **Your name**, chooses **Ask to join** and can prepare devices while waiting.

## Driving it with Playwright

**LiveKit SFU gate.** Launch a dedicated seeded disposable stack with `E2E_MEET_LIVE=1` before running the spec. `webmail/e2e/scripts/start-test-stack.sh` starts Docker image `livekit/livekit-server:v1.13.5` and enables both `feature.meet` and `meet.guest_access`. Require a reachable SFU through `/rtc`, `DOCTOR PASS` and `psql` access to this stack. `E2E_BROWSER_COMPLETE=1` alone can start the SFU but leaves guest admission off.

From `webmail/`, export `E2E_SERVER` and `E2E_DB_DSN` for the same stack used by Playwright setup. Use a fresh, restricted `EVIDENCE_DIR` outside the stack. Set the spec gate separately.

```bash
set -eu
: "${E2E_SERVER:?}" "${E2E_DB_DSN:?}" "${EVIDENCE_DIR:?}"
env -u DISPLAY -u WAYLAND_DISPLAY MEET_LIVE_UI=1 \
  MEET_LIVE_UI_BASE="$E2E_SERVER" MEET_LIVE_UI_DSN="$E2E_DB_DSN" \
  MEET_LIVE_UI_EVIDENCE="$EVIDENCE_DIR/meet" \
  PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/meet-live-ui.json" \
  npx playwright test e2e/meet-live-ui.spec.ts --project=chromium \
  --workers=1 --retries=0 --output="$EVIDENCE_DIR/pw-meet"
```

Run the entire serial `B1 webmail-UI authority flow @user`. Require all ten cases to pass.

1. **A and B.** Start A, B and G with `storageState: { cookies: [], origins: [] }`. Wait for the device result and `getByTestId('prejoin-codec')` to finish checking, then click exact **Join**. Require `getByRole('toolbar', { name: 'Meeting controls' })` in both rooms and the other member's name on each page. The ledger records video states.
2. **Member authority.** Click **Lock meeting**, wait for **Unlock meeting**, unlock and verify the button changes back. In **Participants**, choose **Remove** on Bob's list item and click `getByTestId('kick-confirm')`. Require a successful kick POST and Bob under **Removed from this meeting**. Reopening the member link and joining must return HTTP 403 and show **Close**. The expected ban code is `BZ186`, but the spec asserts the status and UI only. **Re-admit** clears the removed section and Bob must rejoin.
3. **Guest authority.** A opens the `/Waiting to join/` button and clicks **Allow guests to request to join**. Require a successful settings POST and `meetings.settings->>'guestAllowed'` equal to `true`. G asks as **Guest Gina** and sees **Waiting for the host to let you in**. A clicks exact **Admit**. Require G's meeting toolbar. Remove Gina through **Participants** and confirm. Require **You were removed from the meeting.** Reload the public link and submit a fresh request. Leave it waiting.
4. **Blur and end.** If the blur button appears, require `aria-pressed` to flip and the toolbar to stay visible. Otherwise record the probe fallback. Click `getByTestId('end-for-all')` then `getByTestId('end-for-all-confirm')`. A and B see **This meeting has ended**. G sees `/expired|ended/i`. Reopening Bob's member link must resolve via `/api/meet/by-slug/` with 200, show the ended view and expose zero exact **Join** buttons.

**Read-only second view.** The spec logs the guest request state after removal. Take `MEETING_ID` from this run's `meet/ledger.txt` and verify both guest rows after end-for-all. Require the original request to remain denied and the fresh one to have expired.

```bash
set -eu
psql -X -qAt -v ON_ERROR_STOP=1 -d "${E2E_DB_DSN:?}" -v meeting="${MEETING_ID:?}" \
  >"${EVIDENCE_DIR:?}/meet-lobby.txt" <<'SQL'
BEGIN READ ONLY;
SELECT m.state, string_agg(r.state, ',' ORDER BY r.id)
FROM meetings m JOIN users host ON host.id = m.owner_user_id
JOIN meeting_join_requests r ON r.meeting_id = m.id
WHERE host.email = 'alice@test.local' AND m.id = :'meeting'::bigint
  AND r.user_id IS NULL AND r.display_name = 'Guest Gina'
GROUP BY m.id, m.state;
COMMIT;
SQL
test "$(cat "$EVIDENCE_DIR/meet-lobby.txt")" = 'ended|denied,expired'
```

## Gotchas

- Report missing SFU prerequisites or a skipped suite as **gated / unverified**. Leave `MEET_LIVE_UI` unset to disable the spec. Even `0` is a nonempty string and enables it.
- Run alone because the spec reads the newest meeting to obtain its ID and slug. Preserve the JSON report, `ledger.txt`, `console-A.log`, `console-B.log`, `console-G.log` and screenshots from the evidence directory. Check screenshot presence separately because capture errors are caught.
