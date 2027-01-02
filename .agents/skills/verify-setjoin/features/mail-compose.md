# Mail compose round-trip

Verify submission, filing in Sent, rich text, inline images and recovery after a quota rejection on a seeded disposable stack.

## Sub-features

- `mail-open-compose` opens Alice's editor from the inbox.
- `mail-send-undo` checks that Send offers Undo. The test lets the window close.
- `mail-lands-in-sent` finds the same subject in Alice's Sent view.
- `mail-compose-features` covers mentions, tables and voting.
- `mail-inline-image` checks both copies of a self-addressed PNG.
- `mail-send-quota` checks Bob's rejected submission and retry for orphaned messages.

## How to get to it (user POV)

As Alice, choose **Mail** in **Main navigation**, then **Compose**. Address Bob, add a unique subject and body, and choose **Send**. Leave **Undo** alone and open **Sent**. For the quota case, sign in as Bob and send to Alice.

## Driving it with Playwright

Require `DOCTOR PASS`, the seeded inbox and blob storage. Start with `E2E_BROWSER_COMPLETE=1` for the `work-queue` worker that dispatches deferred sends. This launcher mode also starts LiveKit via Docker. From `webmail/`, export `E2E_SERVER` and `E2E_DB_DSN` for that same disposable stack and use a fresh, restricted `EVIDENCE_DIR` outside the stack.

```bash
set -eu
: "${E2E_SERVER:?}" "${E2E_DB_DSN:?}" "${EVIDENCE_DIR:?}"
env -u DISPLAY -u WAYLAND_DISPLAY PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/mail-compose.json" \
  npx playwright test e2e/compose-roundtrip.spec.ts e2e/compose-features.spec.ts \
  e2e/inline-image.spec.ts e2e/send-quota.spec.ts --project=chromium \
  --workers=1 --retries=0 --output="$EVIDENCE_DIR/pw-mail"
```

Require all six `@user` cases to pass on the first attempt.

1. **Round-trip.** Click the **Mail** button in `getByRole('navigation', { name: 'Main navigation' })`. Wait for `/inbox/` and click `getByRole('button', { name: 'Compose' })`.
   Fill `getByRole('combobox', { name: 'To' })` and `getByRole('textbox', { name: 'Subject' })`, then type in `.ProseMirror`. Click `getByRole('button', { name: 'Send', exact: true })`.
   Expect `getByRole('button', { name: /undo/i })` within 10 seconds. Click `getByRole('button', { name: /^sent/i })` and require `getByText(subject)` within 35 seconds.
2. **Editor.** Wait for `E2E seeded message 1` before opening `getByTestId('compose-screen')`. Type `@bob` and select the Bob directory option. Require `.mention` containing Bob. **Insert table** → **Insert** creates `.ProseMirror table`. Under **More**, click `.sj-switch` with text **Voting buttons**, fill **Voting option 1**, send to Alice and check Undo.
3. **Image.** Paste `e2e/fixtures/inline-image.png` into the body. Require a successful `PUT /api/blobs/<sha>`, visible `img[data-upload-id]` and enabled Send. Open the self-send from Sent and Inbox. Require a matching PNG GET and at least two `.sj-msg-card` elements. Expand every card and choose **Show HTML**. Each sandboxed `.sj-reading-body__html-frame` must decode the exact PNG bytes with positive image width.
4. **Quota.** Bob's first send must reach Sent before the second. Set **Save sent copy in** to **Inbox** for immediate submission. Both attempts must return `EmailSubmission/set` → `notCreated['sub-1'].type` = `overQuota`. Require `getByRole('alert')` to mention the daily sending limit and the subject to survive. At most one live row may remain after failure, and retry must not increase that count.

**Read-only second view.** Before cleanup, set `SUBJECT` to the full `E2E round-trip chromium <timestamp>` from Alice's Sent view. Require exactly one live, non-draft message tagged Sent in her primary mailbox.

```bash
set -eu
psql -X -qAt -v ON_ERROR_STOP=1 -d "${E2E_DB_DSN:?}" -v subject="${SUBJECT:?}" \
  >"${EVIDENCE_DIR:?}/mail-sent.txt" <<'SQL'
BEGIN READ ONLY;
SELECT count(*)
FROM users u
JOIN mailboxes mb ON mb.user_id = u.id AND mb.is_primary
JOIN messages m ON m.mailbox_id = mb.id
JOIN message_tags mt ON (mt.message_id, mt.received_at) = (m.id, m.received_at)
JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = mb.id
WHERE u.email = 'alice@test.local' AND mb.email = u.email AND t.name = 'Sent'
  AND m.subject = :'subject' AND m.deleted_at IS NULL AND NOT m.is_draft;
COMMIT;
SQL
test "$(cat "$EVIDENCE_DIR/mail-sent.txt")" = 1
```

## Gotchas

- Keep the 1280 × 2000 editor viewport so autocomplete leaves Send reachable. The 35-second Sent assertion accommodates the 30-second undo window.
- The image spec allows service workers. A single expanded card can hide a broken copy when both messages have the same timestamp.
- The quota spec sets Bob's daily limit to one, then resets it to 500 and clears the sent count. Keep it isolated from other senders using Bob.
