# Webmail browser E2E coverage contract

“Complete browser E2E” is bounded and testable; it is not an unbounded global
Cartesian product.

- Within a feature, enumerate every user-visible discriminator and materially
  distinct transition: success, validation error, authorization error,
  network/semantic failure, persistence/reload, and teardown.
- Across orthogonal dimensions, use equivalence classes and pairwise coverage:
  user/admin/limited-admin/public guest; English/Chinese; light/dark;
  360/768/1024/1440 CSS pixels; fresh/existing state; OFF/ON/report-only;
  keyboard/pointer; online/error/retry.
- A new option is incomplete until its visible selection, emitted request or
  persisted value, reopened state, invalid input, and permission boundary are
  asserted. Merely clicking a control is not coverage.
- Peripherals are real in their phase: LiveKit is container-backed, CA uses the
  built mailctl and live gateway, and onboarding uses an uninitialized DB.

## Canonical phases

| Phase           | Authority exercised                               | Main contracts                                                                                     |
| --------------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `main`          | Seeded gateway, authserver, PostgreSQL, SeaweedFS | Serial user/admin CRUD, persistence, errors, authorization, a11y, responsive/visual states, health |
| `user-parallel` | Disposable stack, three workers by default | Four isolated worker identities (`e2e-w0`..`e2e-w3`), self-seeding CRUD and network resilience |
| `ca`            | Live CA/device reducers + built mailctl           | OFF/report-only/enforced, proof/no-proof, cert, risk/terms remediation, sign-in evidence           |
| `csp`           | Production static build                           | Hash-only script CSP, boot and isolated POST continuation                                                               |
| `onboarding`    | Dedicated uninitialized DB and ports              | Read-only browser setup, public-mutation 404s, local CLI bootstrap, login, terminal initialized state |
| `meet`          | Pinned real LiveKit SFU                           | Two members/media, lock/unlock, kick/BZ186, re-admit, guest lobby/kick/re-knock, end/terminal view |

Run all phases and verify their cross-phase skip ledger:

```bash
bash scripts/verify-all.sh browser-complete
```

Reports and logs live under `webmail/test-results/browser-complete/`.

## CI tiers & graduation criteria

- **PR gate (`.github/workflows/webmail.yml`):** static checks (`svelte-check`, ESLint, Stylelint, Vitest coverage ratchet) plus `test:e2e:csp`, `test:e2e:pr`, and `test:e2e:selftest` against the static build.
- **Nightly / manual full-stack gate (`.github/workflows/browser-complete.yml`):** executes all 6 `browser-complete` phases against disposable PostgreSQL 17, SeaweedFS, Rust services, and LiveKit on GitHub-hosted `ubuntu-24.04` (`0 4 * * *` and `workflow_dispatch`; no `pull_request` or `merge_group`), publishing per-phase runtime/flake telemetry (`summarize-browser-complete.mjs`) and 14-day retained artifacts.
- **Merge-queue graduation criteria (`#707`):** (1) `>= 7` consecutive green nightly runs on `main`, (2) zero retry-flakes across all 6 phases, (3) total wall-clock runtime `<= 35` minutes, and (4) explicit human repository-administrator approval and ruleset update (`#707`).

[Local stack checks](DOX.md#local-stack-checks) cover runner startup, shutdown and evidence tooling. The Node-only cases receive no browser credit.

[Offline nightly review](DOX.md#offline-nightly-review) recomputes the qualifying streak from retained first attempts. Only a human administrator can promote the workflow.

[Evidence review](DOX.md#evidence-review) covers two static admin journeys with intercepted services. Count them as browser checks. They do not establish server retention enforcement or a real evidence export.

[Conditional-access why and simulator](conditional-access-why-simulate.spec.ts) covers the why-blocked trace and What-If simulator UI with intercepted services: real evaluated trace fields, report-only and legacy row shapes, default allow, unknown decisions, 30-day limit and Clear, retries and late responses, seeding, keyboard focus, and 390/320-pixel axe checks. Count it as a UI browser check; it does not establish the live conditional-access backend or real sign-in data.

## Feature-option ownership

[Recipient mail](DOX.md#recipient-mail-and-read-synchronization) covers
the Inbox attachment bytes, invalid read rejection, and automatic read
convergence between two independent contexts online and after a missed push.
The comparison controls run separately from the live browser journey.

| Surface           | Dimensions pinned by specs                                                                                                                                                                                                                                                                                             |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Login/security    | valid/invalid login, unauthenticated API, CA report/enforce, device proof/no-proof, risk, terms, certificate/no-certificate                                                                                                                                                                                            |
| Mail list/read    | focused/other, flat/threaded, sort property/direction, filter/search/highlight, HTML/plain/quoted, read/archive/snooze/mute/tags, one inbox socket and Email/changes catch-up after interrupted delivery; All Mail scope (tagless and multi-label archives, markerless controls for label/text narrowing, filtered total and page two, Trash/Spam exclusion, archive from the reading pane, Trash `/recover`) in `all-mail.spec.ts`                                                                                                                                                                                       |
| Personal rules | `rule-replay.spec.ts` verifies unsaved preview, warning and advisory save, keyboard exclusion, reload and edit, and a completed sweep that preserves flagged mail. |
| Compose/send      | mention/table/voting, inline/file attachments, autosave/reload, reply/forward, quota error, NDR resend, S/MIME                                                                                                                                                                                                         |
| Delegation/shared | full-access/read-only/send-on-behalf, shared Sent, live revocation of an open mailbox, denied manual refresh after a missed push, limited-admin 403 and console absence                                                                                                                                                                                                               |
| Calendar          | color/show-as/private, work week/hours, dual timezone, attendee role, counterproposal, reminder, print, ICS/webcal success/failure, [directory alias and withdrawn time](calendar-availability.spec.ts) |
| Contacts/tasks    | vCard/photo, start date, assignee/recurrence/subtask persistence, email-to-task                                                                                                                                                                                                                                        |
| Booking           | owner create/edit/reload/delete, numeric and weekly availability options, required questions, live/disabled state, unauthenticated 401 and cross-owner denial, public unknown/disabled parity, slot selection, required-answer UX, honeypot, success, stale-slot 409, confirmation/cancellation/reload, invalid tokens |
| Drive/Office/guest | read-only Admin Apps boundary (retired managed installation notice, history readable, `/admin/office` link, no Install controls). Also covers secure-original/export/office fallback; Office/History OFF and mixed-toggle states; web/electron choice projection; viewer denial; WOPI info/get/lock/conflict/save/idempotent replay/stale branch; signed history pagination/tamper rejection; provider ready/draining/removed fencing with Drive bytes/history preserved; guest exclusion, member grant/revoke, invite disclosure/lifecycle |
| MAM admin         | real `device_registry` + `mdm_device_state` list wire (platform/name/compliance/last check-in), registry-only fallback, platform/compliance filters, detail projection                                                                                                                                                 |
| Admin             | Drive switch updates the live Webmail rail and Drive API admission, domain/user sad path, approval CRUD/decisions, policy apply job, LDAP network/redaction, identity states and read-only server advisories. PR static `admin-logs-review.spec.ts` covers dashboard 390/768 + 320 jump, real auth-event options, audit 403 verify preservation/read-only export, restricted alerts, jobs total/disclosure, trace seconds + keyboard/touch timeline at 320/390/768, and threats 320 summary/risk filters; route matrix pins `/admin/logs` unavailable without the retired system-log call. |
| Layout/a11y       | login structure, app routes, [inbox navigation and draft checks](DOX.md#inbox-and-draft-checks-902), tour focus/Escape/replay, EN/ZH × light/dark × 360/768/1024/1440, narrow sheets, `forced-colors: active` high-contrast axe checks (`a11y.spec.ts`), and mocked Design System pattern checks (`design-system-patterns.spec.ts`: compact density/44px touch floor, `forced-colors`, 3-tier collapse + `Drawer`/`Dialog` Escape stack, batch `Table`, `FilterBar`/`FilterDrawer`, `CommandBar`/`SplitButton`) |
| Runtime           | cold/warm/compressed, CacheStorage boundary, `/health`, `/ready`, CSP, isolated cleanup/repeatability, `restart-continuity.spec.ts` browser-harness (`pr-browser`/`main`) + live `setjoind` `SyncCoordinator` WS continuity (`main`, executes `E2E_RESTART_CMD` for real server restart when set or drops the live WS when unset) |
| Network resilience | `network-resilience.spec.ts` (`@user-parallel`): mid-save `internetdisconnected` drop + input preservation + retry/reload persistence, slow-network deferred-Promise duplicate-submit locking (single POST), mid-compose `401` session expiration redirect + same-user `sj-401-draft-recovery` restore + cross-user purge |

`admin-route-matrix.spec.ts` derives its cases from the canonical admin console
catalog and opens every registered admin route. DMARC, MAM, Terms, Drive
and System require HTTP 200 and rendered data or an explicit empty state.
Each case requires a visible heading, the canonical URL, no unexpected
HTTP failure, and no unexpected console error. Default-stack dependencies and
OFF-gated surfaces are accepted only through an exact endpoint/status/visible-
state ledger in that spec; a generic 404/503 allow-list is not sufficient. This
route inventory complements the deeper per-feature option tests—it catches
missing SPA aliases, phantom client endpoints, stale schema reads, and pages
that render while their initial data requests fail.

### Mobile device management

[Device selection](DOX.md#device-selection) uses intercepted registry reads on the PR lane. Its fixtures never contact or control actual devices. The component suite checks exact command receipts with isolated mocks.

### Booking honesty ledger

`booking-owner.spec.ts`, `booking-public.spec.ts`, and
`booking-confirm.spec.ts` use the disposable stack, real owner/public API
responses, reducer-backed DB arrange/assert, and product API teardown. The
browser evidence is intentionally separated from lower-layer coverage:

- Missing required answers are browser-tested through native form validation;
  the same semantic BZ135/HTTP 400 path is asserted through the real public API
  because the current form cannot submit an invalid required control. The
  reducer contract remains covered by `sql/tests/booking_pages.pg`.
- The owner route has no 403 contract. Unauthenticated access is HTTP 401 and
  a cross-owner ID is BZ134/HTTP 404 (enumeration-safe); the owner spec asserts
  those actual boundaries rather than inventing a 403.
- Public slot transport failure is fault-injected at the browser boundary. The
  page renders a localized alert with a Retry action, emits no slot controls
  while failed, and recovers through the real public metadata/slot endpoints
  without a full-page reload.
- Verification-email delivery and invite egress are lower-layer/sidecar
  concerns. Confirmation browser coverage arranges a pending request through
  `booking_create`, then exercises the real confirm/cancel HTTP and persisted
  state without reading retained email artifacts.
- Both cancellation entries check that dismissing review sends no request.
  The final action sends one cancellation. Reloading the cleaned page repeats
  neither write. Reopening the original verification link still returns 409.
  A conflict moves focus to the visible notice and preserves contact details
  when the booker selects another slot.

## Offline policy and device settings

`admin-offline-policy.spec.ts` edits the seeded global policy through the admin form,
checks the persisted network limit and sibling fields, reopens the form, and restores
the policy through the admin API. Its user case verifies the signed-in browser sees
the native-app requirement without device cache controls.

## Honest non-browser gate

`offline-mail.spec.ts` runs browser-negative checks for absence of native controls.
Its active sync/draft/drain/relock/conflict journey requires
`SETJOIN_NATIVE_E2E` and a real native bridge. Client and mobile release
evidence must cover those native cases.
