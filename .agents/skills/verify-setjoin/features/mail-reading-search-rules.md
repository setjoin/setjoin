# Mail reading, search, labels, rules, and message lifecycle

Lets a mailbox owner read conversations, find and organize mail, automate filing, and check what happens to messages after each action.

## Sub-features

- `mail-read-thread` opens plain text and HTML, expands quotes and marks expanded messages read.
- `mail-image-trust` allows remote images for one sender and revokes that choice.
- `mail-focused-other` moves a message between inbox tabs and remembers the choice.
- `mail-search-saved` filters by sender, saves and restores searches, highlights text and changes sort order.
- `mail-labels` applies multiple colored tags to one message.
- `mail-all-mail` pages through archives and labelled mail while excluding Trash and Spam.
- `mail-triage` archives, mutes and snoozes messages.
- `mail-rules` previews personal rules, protects exceptions and applies rules to existing or incoming mail.
- `mail-quick-steps` runs a saved sequence of actions on a selected message.
- `mail-templates` saves reusable subjects and bodies.
- `mail-reply-forward-draft` checks reply and forward defaults, autosaved drafts and Sent copies.
- `mail-attachments` checks upload, Sent attachments, bulk download links and recipient bytes.
- `mail-recipient-sync` catches up on new mail and read changes after reconnect.

## How to get to it (user POV)

- Sign in as a member with a personal mailbox and `mail` in the session's `enabledApps`. Choose `Mail` in `Main navigation` to open `/inbox`. Use `Mail folders` for `All Mail`, `Drafts`, `Sent`, `Snoozed` and `Trash`.
- In `/settings` under `Mail`, open `Receiving` links `Rules` (`/settings/rules`), `Quick Steps` (`/settings/quick-steps`) or `Privacy` (`/settings/privacy`). Under `Writing`, choose `Manage templates` (`/settings/templates`). The reading pane's `Create rule` prefills sender and subject when available.
- Use the unfiltered personal Inbox with an Other tag for `Focused` and `Other`. Quick Steps requires a matching signed-in mailbox session without impersonation. Shared mail hides both the tabs and the quick-step bar.

## Driving it with Playwright

**Preconditions**

- Launch the skill's fresh disposable stack with `E2E_BROWSER_COMPLETE=1` (default off) for the `work-queue` worker. Require `DOCTOR PASS`, running SeaweedFS and the exported database settings including `PGPASSWORD`.
- Load `webmail/e2e/fixtures/seed.sql`. The `chromium` cases use Alice and local recipient Bob. The `user-parallel` cases use `workerUser` from `e2e-w0` through `e2e-w3`. Recipient sync requires a loopback gateway and the `setjoin-disposable-test-db` database marker.

- **Read a conversation.** In `getByRole('grid', { name: 'Messages' })`, find three numbered messages. Open `E2E seeded message 1` and check `.sj-reading-body__text` for `Body of seeded message 1`. On the quote fixture, `Show quoted text` reveals `Old line one`. In the two-message thread, only the newest message becomes read until clicking `.sj-msg-card__summary`.
- **Check image privacy.** Choose `Show HTML` on the image fixture. Require zero image loads before `Always load images from this sender`, then loads after reload. Remove the sender under `Trusted senders` in Privacy and reopen in HTML mode to verify blocking returns.
- **Move to Other.** Hover `E2E pile probe`, click `Move to Other` in its gridcell and reload. Verify it disappears from `Focused` and appears under `getByRole('tab', { name: /^Other/ })`.
- **Search and sort.** Enter `from:partner1` in `getByRole('textbox', { name: 'Search mail' })` (`[data-mail-search]`) and press Enter. Choose `Save search`, fill `Name this saved search` and press Enter. Reload and reopen the saved search. Require message 1 and exclude message 2. Select `subject` in `Sort by` and reverse direction, checking `Email/query` after each change.
- **Apply labels.** Use `New tag`, `Tag name` and the `Color` group to create rose and teal labels. On `E2E seeded message 2`, click `+ tag` and choose each label in `getByRole('region', { name: 'Tags' })`. Await each `Email/set` response before reloading. Check both removal buttons and the pressed rose swatch under `Edit label`.
- **Check All Mail.** Expect 53 of 55 deliveries, counting each tagless or multi-label archive once. Archiving the labelled Inbox row preserves its label and the total. Search for the fixture marker and click `getByRole('button', { name: /Load more.*1 remaining/i })` to reach `1–51 of 51`. The first label alone yields three rows and adding the marker leaves two. Choosing `Trash` clears search and restores the `Recover deleted mail` link to `/recover`.
- **Triage separate deliveries.** Scope `Archive` and `Snooze` to `.sj-reading-pane__toolbar`. Choose `Tomorrow, 8:00` and find the message in `Snoozed`. Check that `Archive` and `Mute` remove their rows from Inbox. For the rejected delivery fixture, `More actions` → `Inspect delivery` exposes `Resend`.
- **Create a rule.** Click `New rule`, give it a unique `Name`, enter a subject token in `getByPlaceholder('Value', { exact: true })` and enter `Trash` in `Folder or tag name`. Click `Save rule` and verify the condition and action after reload.
- **Replay a rule.** Select `archive` in `Action`. Check `POST /api/settings/rules/replay` and the `Preview` region for eight matches, seven protected. `Exclude protected` leaves one. Save the exception before reopening `Apply to existing mail` and choosing `Apply now`. Require status `done` and only the ordinary message in the sweep's application records. Separately, `mute_thread` must mute only matching new delivery.
- **Save a template.** Under `New template`, fill `Name`, `Subject` and `Body`, then click `Save`. Verify the name and subject in `.sj-tpl-list`.
- **Check Quick Steps separately.** Click `New quick step`, give it a unique name, keep `Mark read`, click `Add action` and select `flag` in `Action 2: Mark read`. Click `getByTestId('qs-save-btn')`. Reopen Mail, select an unstarred personal test delivery and click the saved name in the `Quick steps` group. Await `QuickStep/apply`, reload and hover the row to verify `Unstar`.
- **Follow the message.** `Reply` prefills `bob@test.local` and `Re:`. `Forward` leaves `To` empty, prefixes `Fwd:` and includes the original in `getByTestId('compose-screen').locator('.ProseMirror')`. Address the forward to Bob, send and check `Undo` then `Sent`. For a draft, type a subject and body, wait for `Draft saved`, reload and find the subject in `Drafts`.
- **Check attachments.** Set files on `input[type="file"][multiple]` inside the composer. Check `.att-name`, then `.sj-reading-body__attachment-name` in Sent. Two attachments expose a `Save all` link ending in `/attachments.zip`.
- **Check recipient sync.** In the worker's Inbox, `Download recipient.bin` must return all nine original bytes. Verify opening the message clears `data-unread` to `false` in both sessions. Choose `Mark unread`, disconnect the observer, then choose `Mark read` in the writer. On reconnect require the Inbox ID in `Email/changes` and both rows read without reloading.

**Command.** Run in Bash from `webmail/` with a fresh `EVIDENCE_DIR` outside `INSTANCE_DIR`. Require all 24 `chromium` and seven `user-parallel` cases in the JSON report, excluding setup and teardown.

```bash
set -euo pipefail
export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}"
export E2E_DB_DSN="postgresql://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}"
export PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/mail-reading-search-rules.json"
status=0
env -u DISPLAY -u WAYLAND_DISPLAY npx playwright test \
  e2e/all-mail.spec.ts e2e/focused-other.spec.ts e2e/labels-apply.spec.ts \
  e2e/search-operators.spec.ts e2e/filter-rules.spec.ts e2e/rule-replay.spec.ts \
  e2e/mail-features.spec.ts e2e/settings-features.spec.ts \
  e2e/specs/mail/{inbox-read,reply,forward,draft-autosave,attachment}.spec.ts \
  e2e/specs/mail/{image-trust,quoted-collapse,recipient-sync,snooze}.spec.ts \
  --project=chromium --project=user-parallel --workers=1 --retries=0 \
  --trace=on --output="$EVIDENCE_DIR/pw-mail-reading" 2>&1 | tee "$EVIDENCE_DIR/mail-reading.log" || status=$?
printf '%s\n' "$status" > "$EVIDENCE_DIR/mail-reading.exit"
test "$status" -eq 0
test -s "$PLAYWRIGHT_JSON_OUTPUT_FILE"
```

**Second view.** Before another setup clears generated labels, require both stored colors on Alice's second message for the same run.

```bash
PGOPTIONS='-c default_transaction_read_only=on' psql -X -w -At -v ON_ERROR_STOP=1 \
  "$E2E_DB_DSN" > "$EVIDENCE_DIR/mail-labels.txt" <<'SQL'
SELECT string_agg(split_part(t.name, '-', 3) || '=' || t.color, ',' ORDER BY t.name)
FROM mailboxes mb
JOIN messages m ON m.mailbox_id = mb.id
JOIN message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = mb.id
WHERE mb.email = 'alice@test.local' AND mb.is_primary AND NOT m.is_deleted
  AND m.subject = 'E2E seeded message 2' AND t.name ~ '^e2e-label-[ab]-[0-9]+$'
GROUP BY m.id, m.received_at, split_part(t.name, '-', 4);
SQL
test "$(cat "$EVIDENCE_DIR/mail-labels.txt")" = 'a=rose,b=teal'
```

## Gotchas

- Keep `E2E_SKIP_SEED=0`. The specs create their own replay, quote, image, bounce and attachment fixtures. All Mail needs an initially empty worker mailbox. Leave the three numbered messages in place.
- Use `1280x2000` for compose and All Mail and `1920x1200` for snooze. Below 1280 CSS pixels folders move into a drawer. Unset both display variables on WSL2 to avoid stalled headless Chromium actions.
- Allow 35 seconds for Sent across the undo window. The snooze case verifies filing only. The image case enables service workers and serves a local pixel fixture.
- Only claim `.sj-mailrow__subject mark` highlighting with `pg_search` installed. The default stack has no external AI provider. `Assist` → `Summarize` must return 503 from `/api/assist/complete` and show the error in `Summary`.
- `settings-editors-review.spec.ts` mocks Quick Steps. Record the separate live check or report it unrun. Missing, skipped or failed journeys do not count as passes.
