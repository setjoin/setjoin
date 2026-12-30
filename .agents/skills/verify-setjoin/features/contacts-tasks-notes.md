# Contacts, directory, Tasks, and Notes (default-OFF)

Lets a member find colleagues, manage personal contacts, turn mail into tasks, and organize notes when enabled.

## Sub-features

- `contacts-vcard` imports two cards, reloads the address book and checks birthdays on export.
- `contacts-photo` saves an avatar, preserves it across a rename and keeps the draft if the card disappears.
- `directory-browse` filters departments, lists members and follows reporting lines.
- `tasks-schedule` sets dates, a reminder, an assignee and recurrence, then completes a subtask.
- `tasks-from-mail` creates a linked task and reopens the original message.
- `tasks-keyboard` checks date validation, checklist entry, focus and completion.
- `tasks-retry` preserves failed saves and prevents duplicate submissions.
- `tasks-my-day` previews personal tasks for the current UTC day.
- `notes-pages` creates and searches notebook pages and private notes.
- `notes-tools` previews a local canvas, reviews Outlook imports and checks index and section lock availability.

## How to get to it (user POV)

- Sign in as a member. In `Main navigation`, choose `Contacts` (`/contacts`), `Tasks` (`/tasks`) or `Mail` (`/inbox`). Contacts and Tasks require effective access through `feature.carddav` and `feature.tasks` respectively.
- Contacts opens in `Directory` by default. In the `Browse` navigation choose `Contacts` for personal books or switch to `Global address list`. For the standalone `/directory` page, follow `View profile` on a matched person card.
- Leave `feature.notes` OFF by default. Expect no `Notes` button and a redirect from `/notes` to the first enabled app. Only run positive checks on an already enabled stack with an explicit `notes` entitlement, `effectiveCapabilities.apps.notes` true and a JMAP username matching the signed-in member's email. Use a direct member session without impersonation.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` on the disposable verify-setjoin stack with the skill's exported environment, working blob storage and `EVIDENCE_DIR` outside `INSTANCE_DIR`.
- Keep automatic seeding from `webmail/e2e/fixtures/seed.sql` enabled. Use English labels, worker accounts for personal cards and tasks, `bob@test.local` for assignment and `alice@test.local` for the mail journey.

- **Import and export.** The specs set `localStorage.setItem('directoryMode', 'false')` before clicking `Contacts` in `getByRole('navigation', { name: 'Main navigation' })`. Click `Import CSV`. In `Import contacts`, set `#csv-file-input` to `e2e/fixtures/sample.vcf`. Click exact `Import` and require HTTP 200 from `POST /api/contacts/import/vcf`, `errors === null` and `imported + skipped === 2`. Reload and check the addresses on both `.contact-card` entries. Click `Export vCard` and verify Alice Test has `BDAY:20000229` and Bob Test has no birthday.
- **Save a photo.** In `New contact`, upload `e2e/fixtures/inline-image.png` via `#contact-photo`. Check the successful blob PUT and decoded `img.preview`. Set `Address Book` to `Contacts`, fill `Display Name` and click `Create`. Verify the image uses the uploaded path after reload and rename. The spec deletes its own card during the next save. Require `notUpdated` with `notFound`, an alert and the pending name intact.
- **Schedule and complete.** Click `getByRole('button', { name: 'New task' })`. Save a unique `Title` and `Start date`, then verify the date in `Edit task`. For the recurring parent, fill `Title`, `input[name="dueAt"]` and `input[name="reminderAt"]`. Type `bob` in `Assignee`, pick `getByRole('option', { name: /bob@test\.local/ })`, select `WEEKLY` under `Repeat` and click `Save`. Create a child via `Parent task`. In `List view`, check the child's checkbox and await `Task/set` before reloading. Return to `List view` and verify Bob, `1/1 done`, the checked child, both times in `Edit task` and `Weekly` in parent details.
- **Follow the mail link.** Open `E2E seeded message 1` in Alice's personal inbox and click `Create task`. Open the matching task in `/tasks`. In the dialog containing `Linked email`, click `Open email`. Require the URL to match `/\/inbox\?t=/` and the original subject heading to reappear.
- **Use the keyboard.** In `List view`, set `Filter by status` to `needs-action`. An incomplete due date must block Save. After correction, Space on `Mark task done — 核对周报` moves focus to `Mark task done — Next`. In the second case Enter in `Add an item` adds a checklist item locally. Enter in `Title` submits. Verify clearing `Due date` preserves `Reminder`.
- **Retry a save.** Abort one `Task/set`. Require a dialog alert and unchanged title, description and reminder. Retry, reload and check the saved description. Pressing Enter during a slow save must issue only one `Task/set` and yield one `.task-card` with the returned `data-task-id` in `.kanban[aria-busy="false"]`.
- **Command.** From `webmail/`, run all six specs together. `user-parallel` owns contacts, task CRUD and resilience, `chromium` owns mail linkage and `admin-chromium` owns the simulated keyboard tests.

```bash
set -e
test "${E2E_DB_NAME:?}" = mailserver_vskill_e2e
export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}"
export E2E_DB_DSN="postgres://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME}"
export PLAYWRIGHT_JSON_OUTPUT_FILE="${EVIDENCE_DIR:?}/contacts-tasks-notes.json"
env -u DISPLAY -u WAYLAND_DISPLAY npx playwright test \
  e2e/contacts-vcard-import.spec.ts e2e/tasks-contacts-features.spec.ts \
  e2e/tasks-crud.spec.ts e2e/email-to-task.spec.ts \
  e2e/tasks-u09.spec.ts e2e/network-resilience.spec.ts \
  --project=user-parallel --project=chromium --project=admin-chromium \
  --workers=1 --retries=0 --trace=on --output="$EVIDENCE_DIR/pw-contacts-tasks-notes"
```

- **Read back before another Playwright setup clears the rows.** In the same shell, require one copy of each worker card and one Alice task joined to the original message by mailbox, ID and receive time. The mail spec also requires the linked count to increase by exactly one.

```bash
PGOPTIONS='-c default_transaction_read_only=on' psql "$E2E_DB_DSN" -X -At -v ON_ERROR_STOP=1 \
  > "$EVIDENCE_DIR/contacts-tasks-readback.txt" <<'SQL'
SELECT count(*) FILTER (WHERE c.vcard_uid = 'test-contact-001@migration'),
       count(*) FILTER (WHERE c.vcard_uid = 'test-contact-002@migration')
FROM contacts c JOIN addressbooks ab ON ab.id = c.addressbook_id
JOIN mailboxes mb ON mb.id = ab.mailbox_id
WHERE mb.is_primary AND mb.email = 'e2e-w0@test.local';
SELECT count(*) FROM tasks t JOIN mailboxes mb ON mb.id = t.mailbox_id
JOIN messages m ON m.mailbox_id = t.mailbox_id AND m.id = t.linked_message_id
  AND m.received_at = t.linked_message_received_at
WHERE mb.is_primary AND mb.email = 'alice@test.local'
  AND t.title = 'E2E seeded message 1' AND m.subject = t.title;
SQL
test "$(cat "$EVIDENCE_DIR/contacts-tasks-readback.txt")" = $'1|1\n1'
```

- **Check additional routes separately.** Require all ten spec cases to pass on the first attempt, including the separate draft recovery case. The following journeys need additional Playwright checks. Save screenshots under `$EVIDENCE_DIR` by sub-feature ID and record any gated paths.
- **Directory.** In `Directory browser`, fill `Search departments` and click a department name in `getByRole('tree', { name: 'Company directory' })`. Check the focused heading and member list. Use `Back to departments`, then `getByRole('tab', { name: 'Organization chart' })`. Compare the user and reports with `GET /auth/me/org-chart`.
- **My Day.** Load unfiltered personal tasks before navigating to `/tasks/my-day-planner` without a full reload. Check the read-only UTC snapshot and `Back to Tasks`. A cold load can show `My Day is unavailable.`
- **Notes when enabled.** In `/notes`, use `New notebook` then `New section`, saving each `Title`. Click `New page`, fill `Title` and `Page text`, then `Save`. Reopen the unique title via `Search notes` and `Search` and verify the text. Check `New private note` through `Show private notes`. Compare the notebook with authenticated `GET /api/notes/notebooks`.
- **Notes tools.** In `/notes/canvas`, fill `Note text` and click `Add private page`. Pages disappear on leaving. In `/notes/imports`, compare `Refresh` results with `GET /api/notes/imports` and open `Review import 1` if a batch exists. Expect `Search index status is unavailable.` at `/notes/search-index` and `Section lock status is unavailable.` at `/notes/section-locks`. Both routes pass null data.

## Gotchas

- The seed lacks worker address books. Both contact specs arrange an owned default book. One worker fixes the readback account to `e2e-w0@test.local`. The photo and network specs remove their temporary records.
- The seed supplies no department hierarchy or Outlook import batch. Record empty states separately from populated journeys. Missing or disabled `feature.notes` returns HTTP 404 on Notes APIs. Never enable it for this run.
- Complete the child only. Completing the recurring parent creates a same-title occurrence. The keyboard spec intercepts JMAP and proves UI behavior only.
- Keep the resilience viewport at `1280x2000` and the forced-colors keyboard case at `740x900`. At directory widths up to 767px the member view hides the tree. On WSL2 unset both display variables as above to avoid stalled Chromium actionability checks.
