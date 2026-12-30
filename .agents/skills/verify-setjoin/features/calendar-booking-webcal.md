# Calendar, scheduling, resource booking, public booking and Webcal

Lets you plan meetings, invite a room, share appointment times with visitors and follow an external calendar.

## Sub-features

- `calendar-views` switches to Work Week, saves working hours and a second time zone, and prints an agenda.
- `calendar-event-fields` saves color, availability, privacy and reminders, invites optional attendees and sends counterproposals.
- `calendar-availability` resolves a directory alias and rechecks a suggested meeting time before changing the draft.
- `calendar-freebusy` previews which event details different viewers can see.
- `calendar-resource-booking` filters rooms by capacity, adds a resource attendee and displays directory, booking limit and conflict states.
- `calendar-ics-import` imports a file into a writable calendar and reports duplicate skips.
- `booking-owner` creates, edits, disables, shares and deletes booking pages with weekly hours, limits and questions.
- `booking-public` collects answers for a local time slot and recovers from failed reads and competing requests.
- `booking-confirm` verifies a pending request, reviews cancellation and rejects reused links.
- `webcal-subscribe` displays sync failures and subscribed events, then removes the subscription and calendar.

## How to get to it (user POV)

- Sign in as Alice. Choose `Calendar` in `Main navigation` to open `/calendar`. Use `New event` for scheduling and room invitations, or the sidebar for Webcal.
- Open `/settings/calendar-freebusy` directly as a member with Calendar enabled, outside guest or impersonation sessions. The same restrictions apply to `/calendar/resources`, `/calendar/resource-booking` and `/calendar/room-conflicts`, which also require an explicit Calendar app grant and a personal primary JMAP calendar account.
- Under `Settings` → `Sharing and scheduling` → `Booking pages` (`/settings/booking`), use `Copy public link` on a live page. `feature.booking_pages` defaults on. When disabled, the owner list returns 404 and the page shows the administrator notice.
- Visitors open the copied `/book/[slug]` link without signing in. The email link lands on `/book/confirm` with a single `token` for verification or `cancel` for cancellation review.

## Driving it with Playwright

Preconditions:

- Require `DOCTOR PASS` from `doctor.sh` on the disposable skill stack. Keep its exported connection variables and a fresh, private `EVIDENCE_DIR` outside `INSTANCE_DIR`.
- Launch with `E2E_BROWSER_COMPLETE=1` for `calendar-subscription-sync`. This launch mode also starts LiveKit via Docker. Load `webmail/e2e/fixtures/seed.sql` through normal stack startup. The booking fixtures use admin to enable the switch and poll Alice's `GET /api/booking/pages` for 200.

- **Views and event fields.** Click `Calendar` within `getByRole('navigation', { name: 'Main navigation' })`. Select `Work Week`, set the first time under `Working hours` to `08:00` and select `America/New_York` in `#cal-tz2`. Check `sj-cal-work-start` and `sj-cal-tz2` in local storage. `Print` opens a popup. In the `New event` dialog fill `Title`, set `input[type="color"]` to `#aa3366` with a bubbling `input` event, select `free` under `Show as` and click the `Private` label. Click `Create`, reload, open the matching `button.event-pill` and verify all three values through `Edit`.
- **Invitations and reminders.** Add `bob@test.local` under `Optional attendees`. Reopen and check `.attendee-role` and one outbound envelope for Bob. Organizer details expose `[data-testid="rsvp-roster"]`. For the counterproposal case add Alice herself under `Attendees (comma-separated emails)`, then choose `Propose new time` → `Send proposal` and await `CalendarEvent/counter` on `/jmap`. Reopen the reminder case via `Agenda` → `Edit` and check `Remind me` is `15`.
- **Scheduling Assistant.** Enter `riley.chen@example.test` as attendee. Click `Add Scheduling Assistant`, search for the alias in the `Find a meeting time` dialog and select `Riley Chen`. On June 17, 2026 use 09:00–16:00 in `Asia/Shanghai` and click `Find slots`. Selecting the 10:00–10:30 suggestion triggers a second `CalendarEvent/queryAvailability`. Require an alert, `Unknown` for Riley, removal of the suggestion, unchanged draft times and attendees, and no write.
- **Room invitation (manual).** In a new event choose `Add room` → `Find a room`, set `Minimum capacity` and click `Select` on a matching room. Check `.resource-chip` before creation and `Resource` in the reopened attendee list.
- **Resource previews (manual).** On `/calendar/resources` check `CalendarEvent/resourceList` and either the preview or `No rooms or equipment listed.` The limits and conflict routes currently show `Booking limits are unavailable.` and `Room booking details are unavailable. Please try again.`
- **Free/busy (manual).** On `/settings/calendar-freebusy` expect `Your calendar sharing policy is unavailable.` In `Preview visibility` select `Full details` and confirm `Show sample details`. Only the authorized example shows the attendee list.
- **ICS import.** In `Import calendar (.ics)` wait for `Into calendar` to have a value, load `e2e/fixtures/sample.ics` through `#ics-import-file` and click `Import`. Match the `CalendarEvent/import` account, call ID, target and `skip` strategy. Require no errors and the same imported and skipped counts in the receipt and dialog, totaling four.
- **Owner schedule.** Click `New booking page`, fill `Page title` and `Link name`, set a 45-minute meeting, 10-minute buffer, daily cap of three, 60-minute notice and 14-day horizon. Enable `Sunday`, disable `Monday` and verify equal times focus `getByLabel(/Sunday.*end time/i)`. Correct to 10:00–11:00, use `Add question` and `Required`, then `Save`. Capture the ID from `PUT /api/booking/pages`.
- **Owner edits and access.** Click `Edit` in the matching `.sj-booking-row`, change the length to 60 and turn off `Page is live`. Save and require the same ID. Reload and check the hours, zone and disabled state. Confirm `Delete page` in the dialog and require public 404. Also require 400 for an invalid slug, 401 for anonymous owner reads and 404 for Bob's cross-owner update.
- **Visitor.** Select `button.sj-book-slot` and retain its `aria-label`. Fill `Name` and `Email`. `Book` stays on `Your details` until `Purpose of the meeting` is answered. After submission match `.sj-book-selected` to the interval and check one request by slug and email. A direct API submission missing the required answer returns 400. Filling `#booking-website` in the honeypot case yields the same receipt with zero rows.
- **Competing visitors.** Race two contexts for the same interval and require 200 then 409, focus on `.sj-book-live` and retained details on reselection. A failed slots read must hide slots until `Retry` succeeds. Unknown and disabled pages share the same 404 state.
- **Confirm and cancel.** Require `POST /api/public/booking/confirm` to return 200 and the URL to lose its query. Click `Cancel this booking`. In `Cancel this booking?`, `Go back` sends nothing. Reopen and click `Confirm cancellation`. Require one `POST /api/public/booking/cancel` and stored status `cancelled`. Reloading the clean URL repeats neither write. Reusing the original verification link returns 409.
- **Webcal.** Click `Subscribe to calendar`, fill `Calendar URL` and `Name` in `Subscribe to a calendar` and click `Subscribe`. For the unreachable feed, poll `GET /api/calendar/subscriptions` by the returned ID for `lastStatus` equal to `error` within 20 seconds. Reload and check `.cal-sub-icon` and `.cal-sub-dot--error` in the matching `.calendar-list li`. In the synced case verify the event in `Agenda` and one persisted UID. Confirm `Unsubscribe`, require DELETE 204 and verify removal.
- **Command.** From `webmail/` in Bash, run the six `@user` specs under `chromium` and the event fields spec under `user-parallel` in one invocation. Require all 22 cases to pass on the first attempt (21 plus one, excluding setup and teardown). Keep the report, traces and log private.

```bash
set -euo pipefail
: "${EVIDENCE_DIR:?}" "${PGPASSWORD:?}"
export E2E_SERVER="http://localhost:${E2E_GATEWAY_PORT:?}"
export E2E_DB_DSN="postgresql://${E2E_PGUSER:?}@${E2E_PGHOST:?}:${E2E_PGPORT:?}/${E2E_DB_NAME:?}"
export PLAYWRIGHT_JSON_OUTPUT_FILE="$EVIDENCE_DIR/calendar-booking-webcal.json"
env -u DISPLAY -u WAYLAND_DISPLAY npx playwright test \
  e2e/calendar-features.spec.ts e2e/calendar-event-fields.spec.ts \
  e2e/calendar-availability.spec.ts e2e/booking-owner.spec.ts \
  e2e/booking-public.spec.ts e2e/booking-confirm.spec.ts e2e/webcal.spec.ts \
  --project=chromium --project=user-parallel --workers=1 --retries=0 \
  --trace=on --output="$EVIDENCE_DIR/pw-calendar-booking-webcal" \
  2>&1 | tee "$EVIDENCE_DIR/calendar-booking-webcal.log"
```

- **Read-only second view.** In the same shell before another setup clears generated events, require exactly one matching event for worker zero with the saved color, free status and private classification.

```bash
PGOPTIONS='-c default_transaction_read_only=on' psql "$E2E_DB_DSN" -XAt -v ON_ERROR_STOP=1 \
  > "$EVIDENCE_DIR/calendar-event-fields.txt" <<'SQL'
SELECT e.color, e.transp, e.classification
FROM calendar_events e
JOIN calendars c ON c.id = e.calendar_id
JOIN mailboxes m ON m.id = c.mailbox_id
WHERE m.is_primary AND m.email = 'e2e-w0@test.local'
  AND e.title LIKE 'E2E event fields %';
SQL
test "$(cat "$EVIDENCE_DIR/calendar-event-fields.txt")" = '#aa3366|TRANSPARENT|PRIVATE'
```

## Gotchas

- The seed lacks default calendars for Alice and the workers. The fixtures create them when no calendar exists. Booking needs a default calendar to offer slots. The seed supplies no room. Record room selection as unverified without a provisioned room.
- The seven specs omit the manual checks. The resource directory supplies no live slots. The limits and conflicts panels receive no data. The sharing preview leaves policy unchanged. A resource invitation alone cannot prove room acceptance.
- The availability spec stubs directory and JMAP reads. Confirmation uses `booking_create` to arrange a pending request. Email delivery and invite egress remain unverified. Webcal uses a reserved `.invalid` host for failure and `calendar_subscription_refresh` for rendering because the harness hosts no live feed.
- Use `1920x1200` for sidebar controls. Month cells collapse after three events, so use `Agenda` for crowded days. On WSL2 unset `DISPLAY` and `WAYLAND_DISPLAY` to avoid stalled headless actionability checks. Missing, skipped or failed cases fail verification.
