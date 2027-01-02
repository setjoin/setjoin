<!-- Detailed DOX reference, moved from AGENTS.md on 2026-09-11. -->
This is a task-selected reference, not an always-loaded rail. Root and local
AGENTS.md govern agent workflows. Domain contracts below remain binding for their
scope; historical status is not permission to implement or enable flags.

# e2e — Playwright suite (DOX rail)

The spec-writing contract for `webmail/e2e/`. Parent: `webmail/AGENTS.md`. Reference implementation: `admin-crud.spec.ts` (tag routing, network ACKs, dedicated fixtures, strict API teardown — read it before writing a new spec).

## Stack

By default one `setjoind --subsystems=all` process hosts HTTP, auth, mail protocols and workers. Readiness checks both `/health` and `/.well-known/jwks.json`. Only the web-root swap rehearsal uses two processes. It keeps `--subsystems=auth` running and replaces `--subsystems=http,protocols,workers` while verifying ES256 sessions with the same loopback JWKS endpoint.

`scripts/start-test-stack.sh` builds the Webmail SPA first, then builds instance-scoped `setjoind` and `mailctl` binaries below `${TMPDIR}/setjoin-e2e-<db>-<gateway-port>`, reloads `mailserver_e2e` from the collapsed baseline + forward migrations + reducers, creates the catalog-derived current/next monthly partitions **before** `fixtures/seed.sql` can place current-month rows in a DEFAULT partition, starts SeaweedFS S3, and supervises the server in the foreground. Building before the database reset prevents stale `build/` output from testing an older product; `E2E_SKIP_WEBMAIL_BUILD=1` is allowed only when the caller already built and verified the same output, and the script refuses that override when `build/index.html` is absent. The default HTTP/S3 ports are `8080`/`9000`. The swap rehearsal also uses port `8443` for auth; the disposable SMTP inbound/submission/IMAP listeners bind only `127.0.0.1` on `1025`/`1587`/`1143`, preserving the production IMAP TLS fence without exposing test authentication. Each has a matching `E2E_*_PORT` override. Use [local stack checks](#local-stack-checks) to verify ports, startup and cleanup. Pass the matching `E2E_SERVER=http://localhost:<gateway-port>` to Playwright; config, setup, helpers, and seeded `authserver.public_url` then share that browser-visible origin. A standalone ordinary stack clears inherited `LIVEKIT_*` values. The complete ordinary matrix (`E2E_BROWSER_COMPLETE=1`) and live meeting stack (`E2E_MEET_LIVE=1`) each start a pinned disposable SFU. Poll `/health` for HTTP 200 — never a blind sleep or body-agnostic curl; child exit, degraded health, or timeout fails and cleans every sibling.

The complete browser run starts a disposable LiveKit instance and the email address policy, migration and calendar subscription workers. Ordinary phases leave the organization Meet and guest access toggles at their seeded values. Only the live Meet fixture enables both. The stack passes connection details for its own disposable database to the test helpers, including when it uses a nondefault port. The Meet phase passes the same validated gateway origin to Playwright login setup (`E2E_SERVER`) and the live UI (`MEET_LIVE_UI_BASE`), even when only `E2E_GATEWAY_PORT` is set.

The local core request budget defaults to 100,000 per minute so serial browser journeys can load the SPA assets. Specs that exercise throttling can set `CORE_RATE_LIMIT` explicitly.

Every new run clears prior phase reports after validating its arguments. A test failure marks the run failed while the other phases continue collecting results. Stack startup failures stop the run. Every phase must supply fresh evidence. The ordinary, parallel, CA and Meet invocations keep independent traces and screenshots under `test-results/browser-complete/artifacts/<phase>/` because Playwright clears each output directory when it starts. The CSP and onboarding configurations use dedicated output directories.

The complete front door is `bash scripts/verify-all.sh browser-complete` (or `bash scripts/dev/e2e-browser-complete.sh`). It runs default serial user/admin (`main`), worker-isolated `user-parallel`, live CA/device (`ca`), strict CSP (`csp`), uninitialized onboarding (`onboarding`), and real LiveKit (`meet`) phases with separate JSON reports below `test-results/browser-complete/`. `check-complete-browser-evidence.mjs` rejects failures, retry-flakes, skips in dedicated phases, and any unmatched default skip. The manifest identifies project-specific duplicates and the two separate client and Docker gates described below. Coverage policy and the feature/dimension ledger live in `COVERAGE.md`.

`admin-route-matrix.spec.ts` is the catalog-derived admin shell/readiness gate:
every canonical route must render its heading and either complete all initial
requests or match one exact default-state failure with visible explanatory UI.
Keep dependency/OFF-gate exceptions endpoint- and status-specific; never turn
the matrix into a broad console-error or 404 allow-list.

`browser-complete-coverage.json` is the machine contract for those six phases.
The evidence checker runs each phase's Playwright `--list --reporter=json`
selector and compares every listed case by exact source file, source line,
project, and title with the retained result report. The canonical Playwright
config excludes individual Node unit files and keeps Playwright's default
browser test matching. `npm run test:e2e:discovery` runs the six manifest
selectors with a `node:test` import guard and requires clean JSON. The PR
self-test includes this source-only check before its browser fixtures.

The [verifier](scripts/check-complete-browser-evidence.mjs) and
[step summary](scripts/summarize-browser-complete.mjs) require exactly one
result with numeric `retry: 0` for each selected case, including declared
main skips. Discovery lists cases without running them. A missing result
or a single result without a valid first attempt counts as a failure in the
summary. Multiple results count once per case in the retry column, even if
the final attempt passed. Either condition fails the matrix.

Each executed phase needs at least one pass and an empty report-level
`errors` array. Playwright must report zero flaky and unexpected cases.
Its `expected` and `skipped` counts must match the individual passes and
skips respectively. When a verdict accompanies the reports, the summary
reconciles its total inventory, pass and skip counts with each phase.
It reports inconsistencies without copying runner errors into the summary.
Discovery lists still require no execution statistics.

A non-empty narrowed report,
an extra project, or a same-title pass in another project fails closed. Every
main-phase skip must match the manifest. Native and not-applicable exclusions
carry a reason. A separately run installer must match one file, project, title
and Playwright skip reason, with its own command and prerequisites under
`externalGates`. It stays in the source inventory and skipped count. Its
installation result must come from that dedicated lane. The live gateway browser
run sets `E2E_CSP_REQUIRE_GATEWAY_HEADER=1` so `csp.spec.ts` checks the actual
`Content-Security-Policy` response header; the standalone static CSP run checks
the meta policy and the standalone response matrix using a fresh loopback server through
`scripts/ci/playwright-supported.sh`.

### Browser navigation checks

[Public API reference](csp.spec.ts) keeps the selected group expanded
through keyboard focus and verifies the operation heading after activation.
[Forced colors](a11y.spec.ts) checks the visible Mail compose button.
[Contact photo](tasks-contacts-features.spec.ts) requires the actual
contact creation response after the preview loads. For the last edit the
test removes its own synthetic contact after dispatch and forwards the
unchanged request to observe the service rejection. The component test
separately checks that a removal already known to the editor blocks Save.

## Continuation document

For the [auth compatibility check](../../server/bins/auth/DOX.md#continuation-compatibility),
run `npm run build` then `npm run test:e2e:csp -- --retries=0` from `webmail/`.
The [spec](csp.spec.ts) loads the [checked template](fixtures/handoffDocument.ts)
from the same checkout and intercepts the entire loopback origin. No provider
receives a request. Test the form and a blank document separately, each with
script execution on and off. Only the historical controls must report the
two old directive errors. The current documents must be clean. Require one
automatic submission with scripting, one keyboard submission without it,
the same two inert fields and no Referer. An unregistered inline marker must
remain inert in its own negative control. The compiled HTTP suite checks
the actual responses separately. Preserve the original failed results.

## CI posture & graduation criteria

The [administrator decision](https://github.com/setjoin/setjoin/issues/707#issuecomment-8082802261)
approves the `browser-complete` check alongside `aggregate`. The
[runner guide](../../.github/CI-RUNNERS.md#browser-complete) explains how to
verify the required contexts on GitHub.

- On every PR, [PR pre-check](../../.github/workflows/pr-precheck.yml) runs
  `npm run test:e2e:tools` in `webmail/` under the name `browser-complete`.
  These synthetic cases test the evidence tools and earn no browser credit.
  [Webmail](../../.github/workflows/webmail.yml) separately checks matching
  changes with svelte-check, ESLint, Stylelint, Vitest coverage, the static
  SPA server, CSP, mocked browser journeys and fixture self-tests.
- On `merge_group` with `checks_requested`, [Browser Complete E2E](../../.github/workflows/browser-complete.yml)
  reports `browser-complete` for the queue SHA. It runs all six phases, including
  on documentation changes. Scheduled runs at 04:00 UTC and manual dispatches
  run the same matrix under their original full-stack name. Run IDs separate
  those invocations from one another and from queue work.
- Each full run uses GitHub-hosted Ubuntu 24.04 with a 90-minute job timeout,
  a disposable PostgreSQL 17 database checked by `e2e-test-db-guard.sh`,
  pinned SeaweedFS, prebuilt Rust services and LiveKit. The matrix checks
  the source inventory. The hosted summary uses `--gate` to fail on incomplete
  or inconsistent evidence, including missing timing or a missing verdict.
  The summary and 14-day artifact upload also run after failures. Local
  `--require-verdict` remains a diagnostic report.

The administrator reviewed the following graduation criteria in [#707](https://github.com/setjoin/setjoin/issues/707).

1. Seven consecutive qualifying nights on `main` or [three consecutive full dispatches on one revision](#same-revision-candidate-review), all on their first attempt.
2. Zero retry-flakes across all six phases, checked by `check-complete-browser-evidence.mjs`.
3. At most 35 minutes per completed qualifying workflow.
4. Explicit human administrator approval followed by a verified ruleset update.

The step summary runs before artifact upload. Its total covers the browser
matrix. A recorded matrix time over 35 minutes already exceeds the workflow
budget. With no valid matrix time, the summary labels the supplied duration,
`BROWSER_COMPLETE_WALL_SECONDS` or the sum of phase durations as an estimate.
Estimates cannot establish a pass or an overrun. The workflow checkbox stays
open in the step summary. Use [offline nightly review](#offline-nightly-review)
to measure the completed run. A passing matrix alone earns no scheduled credit.

The full link-protect SMTP/Safe Browsing flow is an external credential/service
gate and is intentionally absent from the default protocol `all` lane. Use
`scripts/dev/e2e.sh link-protect` only with its explicit credentials; the local
`scripts/dev/e2e.sh link-protect-local` lane covers the in-process token contract.

### Team actions (#901)

Keep the width, height and language in the individual title of each repeated
interaction. The full-stack evidence check compares the source position
and test title within each project. Each of the six profiles must remain
distinct even without its parent suite name.

The Webmail Tasks, Approvals and Chat owners run `design-system-patterns.spec.ts`, group `Team actions (#901) @admin`, with `fixtures/team-actions.ts`. The tag selects admin-chromium in the existing PR browser project. The fixture supplies a synthetic ordinary member or guest, empty storage, blocked service workers, intercepted HTTP and local mock sockets. Use the loopback production build. No external request, live delivery or privilege change is part of this check.

| Owner and route | Setup and observable result |
| --- | --- |
| Tasks · `/tasks` | Two personal tasks plus an assigned task and a shared list. Verify independent board and table keyboard actions, the two suggestion popups, draft recovery, cancellation and focus, one confirmed deletion and a new copy. Verify scope and status at the compact boundary with the rail present and status-only assigned rows. |
| Approvals · `/approvals` | Two eligible rows, ID-only self control and an own request. Hold an older 60-second poll across a decision and selection switch. Check the named receipt, retained second draft, tab and rail pending-count badges and no restored action. On mobile verify Back before removing a selection by polling, then check the notice and surviving focus target. |
| Chat · `/chat` | Chat members with and without Contacts, same-name directory entries, a guest and two public channels. Check the reviewed target, mixed-ID refusal, isolated external address, denial, failed read, retry, verified empty and independent 204 joins. |

Merge checks include `npm run check`, `npm run lint`, `npm run lint:css`, `npm run test:coverage`, changed-line enforcement, production build, static server tests and `test:e2e:csp`, `test:e2e:pr` and `test:e2e:selftest`. Reproduce the group with `npm run test:e2e:pr -- --project admin-chromium --grep 'Team actions'`. Keep the full gates intact.

Additional release-blocking checks belong to each feature owner on isolated GitHub-hosted Ubuntu 24.04 Chromium. Use the same candidate and fixture at 1440×900, 768×1024, 390×844, 320×720, 640×360 landscape and 1024×768 forced colors. Check long labels, status-only roles, visible priority, keyboard order, live English/Chinese/German changes, focus outlines, overflow, scrolling, contrast, center hit testing, 44 CSS pixel coarse-pointer controls and scoped axe findings. Exercise denied, uncertain, partial-refresh and same-user re-login paths including Drive approval narrowing, restricted mail references, refused federation and no stale navigation. A second write requires a supported fresh read after an uncertain result. Restoration never reuses the old ID or repeats a copy attempt.

Retain the revision and fixture hashes, selector, first-attempt counts, environment, visible outcomes, request counts, synthetic screenshots and measured results with `vitest.json`, `changed-coverage.json`, coverage summary, `playwright-pr-browser.json`, CSP report and failure artifacts. Missing, skipped, flaky or stale evidence leaves the affected release on hold. These checks do not authorize promotion.

## Offline nightly review

Use the [nightly checker](../scripts/check-browser-nightlies.mjs) to
recount the seven UTC dates ending on the date you supply. Use
`YYYY-MM-DD` with a four-digit year throughout the window. Run from
`webmail/` with Node 26. The command reads local files and prints JSON.
It never starts a browser, contacts a service, changes branch protection
or records an administrator decision.

```sh
npm run --silent test:e2e:nightlies -- 2026-12-20 /private/archive/runs.json
```

Use a **trusted index** recorded when the original artifacts were verified.
The checker rechecks extracted files. It cannot authenticate an arbitrary
index or recreate the source inventory from summaries. Keep the index
independent of the reports. Before indexing, verify the ZIP digest against
its published metadata and bind the artifact, revision and first attempt
to the same run. Keep the source-bound verdict from that revision.

- Store `runs.json` as an array of the original run records. Retain `id`,
  `html_url`, `path`, `event`, `head_branch`, `head_sha`, `run_attempt`,
  `status`, `conclusion`, `created_at`, `run_started_at` and `updated_at`.
  Include failures and incomplete runs. Group by UTC creation date even
  when execution finishes after midnight.
- For each success retain numeric `artifact_id`, `zip_sha256` in
  `sha256:<64 lowercase hex digits>` form and a `files` object. Its keys
  are the six phase names, `verdict` and `timing`. Each value is the
  lowercase SHA-256 of that exact JSON member, without a prefix.
- Put those eight files in `<id>/` next to `runs.json`, such as
  `50609923462/main.json`. Keep original bytes and filenames. Omit
  traces, credentials and screenshots. Keep the archive private.

Only the first attempt of the scheduled `browser-complete.yml` workflow
on Setjoin's `main` can count toward the nightly streak. The budget applies to the entire workflow,
from `run_started_at` to the completed attempt's `updated_at`. The
matrix time in `timing.json` is a separate value. A gap, ambiguous night,
failed run, missing or mismatched report, retry or overrun resets the
streak. Declared main skips remain separate from passes.

The six browser invocations run in order. The checker rejects overlapping
or reordered phases, allowing for sub-millisecond differences in recorded
start times. Both the combined durations and the span from first start to
last finish must fit the recorded matrix time, with less than one extra
second for the runner's whole-second timestamps. This rounding margin
does not extend the 35-minute workflow budget.

Exit 1 means hold. Exit 2 means invalid arguments or an unreadable index.
Exit 0 means seven qualifying nights are ready for administrator review.
The [dated W0 record](../../docs/verification/2026-12-20-browser-complete-w0.md)
shows a week with a broken streak. The [local checks](#local-stack-checks)
exercise the positive and negative cases before browser discovery.

### Same-revision candidate review

For [#707](https://github.com/setjoin/setjoin/issues/707), either a verified
scheduled week or a batch of three consecutive full manual dispatches can
go to a human administrator. The second route measures repeatability of a
single revision. It contributes **zero nights** to the separate scheduled
series. Keep the nightly trigger and continue collecting that evidence.

Before starting a batch, record the candidate branch, full SHA and start
time. Dispatch the existing hosted workflow on that branch once at a time.
Wait for completion before starting the next run. Stop on any failure,
retry, incomplete artifact, overrun or revision change. Preserve the failed
attempt. A corrected revision starts its own batch. Never re-run a failed
job for credit. A branch change after the batch requires fresh evidence for
the new revision.

From GitHub, export the **entire** batch in creation order, including
unsuccessful runs. Check the workflow history for intervening runs on the
candidate and account for gaps in workflow run numbers, which are shared
across branches. Preserve the original numeric `run_number` as well as the
index fields and verified files above. The offline tool cannot detect an
omission from a hand-picked export. Use a trusted index and retain the links
for independent verification.

```sh
npm run --silent test:e2e:nightlies -- --candidate "$FULL_SHA" /private/archive/candidate.json
```

The batch must contain exactly three distinct first attempts of
`workflow_dispatch` for one branch and revision. Each must pass the same
six-phase evidence checks and entire-workflow budget as a scheduled night.
The output has `mode: candidate` and a list of runs, never a nightly streak.
Only exit 0 permits administrator review. Record the human decision in
[#707](https://github.com/setjoin/setjoin/issues/707) before any trigger
or ruleset change. The checker cannot grant promotion.

## Project routing — tags, not skips

Tag the top-level describe: `@user` runs only under `chromium` (alice storageState, serial), `@user-parallel` runs only under `user-parallel` (`fullyParallel: true`, per-worker `e2e-w0`..`e2e-w3` storageState via `workerUser`), `@admin` only under `admin-chromium` (admin storageState); untagged runs under BOTH `chromium` and `admin-chromium` (shared surfaces: smoke, a11y, csp, welcome-tour). Routing is `grep` / `grepInvert` in `playwright.config.ts`. Do NOT use body-level `test.skip(project…)` — a skipped test still executes `beforeEach` (logins, psql arranges) and that concurrency corrupted shared fixtures for months. Keep specs that depend on Alice's fixed seeded inbox rows, `setFeature()` global toggles, shared/delegated state, or `*-chromium.png` snapshot baselines on `@user` (`chromium`); migrate only stateless or self-seeding worker-isolated specs to `@user-parallel`.

## Fail-closed browser guard & ESLint rules

Every spec MUST import `test`, `expect`, and Playwright types from `./fixtures/test` (enforced by ESLint `no-restricted-imports`). `fixtures/test.ts` wraps every page and popup with `fixtures/error-guard.ts`, failing closed on uncaught `pageerror`, HTTP `>= 500`, static asset `404` (`/_app/` or `.js`/`.css`/`.woff2`), unexpected `requestfailed`, and `console.error`. Tests that intentionally inject transport faults (`route.abort('internetdisconnected')`) or HTTP 4xx/401 responses MUST declare narrow `allowExpectedErrors(...)` matchers with a non-empty `reason`; unused rules also fail closed. `eslint-plugin-playwright` enforces zero `waitForTimeout`, zero `force: true`, zero `networkidle`, zero `elementHandle`, `missing-playwright-await`, and no unconditional `test.skip`.

When Chromium reports `net::ERR_NETWORK_CHANGED`, the guard counts unexpected
static asset failures and lists each fault. Compare request times with host
interface or address changes. A loopback server can also be affected. A reset
or a missing chunk warrants separate investigation. Preserve the first failed
report and the original retry policy.

To isolate the local static fixture on Linux with user namespaces enabled,
run `unshare -Urn sh -ec 'ip link set lo up && npm run test:e2e:selftest'`
from `webmail/` after installing dependencies, building the SPA and provisioning
Chromium. The new namespace has its own loopback device. Use the normal
supported runner for live stack checks and qualification.

## Scoped Agent audit

The [Agent Access browser tests](admin-agent-access.spec.ts) use mocked
discovery and responses. Open Admin from Apps and confirm a scoped reader
lands on Audit without fetching governance data. The exporter case checks
the Unicode reason in the query, omission of an invalid header and the
downloaded CSV bytes. Live [gateway checks](../../server/bins/setjoind/tests/agent_admin_governance.rs)
verify scope and role enforcement separately.

## Evidence review

[Two admin cases](admin-evidence.spec.ts) run against the local SPA with empty storage and intercepted requests. Test selection, cancellation, a partial hold and the exact downloaded bytes at 390 pixels. At 320 pixels check the three purge outcomes and the refreshed held row. The cases use synthetic data, block live actions and leave server policy unchanged. The PR browser project runs both cases without a seeded login.

Webmail owns the release check for these two routes. On an isolated GitHub-hosted Ubuntu 24.04 Chromium build with empty storage and local fixtures, repeat the actions on /admin/content-search and /admin/ediscovery at 320, 390, 768, 1024 and 1440 pixels and at 640 by 360. Check keyboard, touch, dark and forced colors. Include a long case name, no active cases, a failed read followed by retry, denied search, empty results and a partial action. Confirm the filter gets focus after Adjust search, no action button is obscured, and no result survives a lost grant. Compare the selected IDs and the entire synthetic download. Keep revision, test script, component and browser reports, screenshots and accessibility findings with the review. Missing evidence blocks release.

## Seeded fixtures (fixtures/seed.sql)

The ordinary stack compares the switch map before and after seeding.
[Live policy tests](fixtures/live-policies.ts) require a marked disposable
database, loopback gateway and one Chromium worker. `E2E_CA_LIVE=1` enables
risk and conditional access through the admin API. `E2E_DEVICE_LOCKDOWN=1`
alone enables conditional access for device checks. Restore the earlier
defaults even on a failed setup response. The separate opt-in Meet stack
keeps its own LiveKit fixture.

alice/bob/admin (+ terms/risky/device for CA specs and `e2e-w0`..`e2e-w3` for `user-parallel` workers), passwords and `WORKER_USERS` / `workerAuthFile` in `fixtures/test-data.ts`. The seed also carries the active, enabled, mailbox-less `e2e-drive-guest@external.test` identity used only to prove that employee directory search does not disclose guest principals. alice has 3 numbered inbound messages (`E2E seeded message 1..3` — 1 belongs to email-to-task, 2 to labels-apply, 3 to inbox-read's exact count), one HTML message, and `E2E pile probe` (focused-other's pile-move fixture). Do not repurpose another spec's message; seed your own (via the `deliver()` reducer in seed.sql) or create data through the UI/API with `Date.now()`-unique names.

### Recipient mail and read synchronization

[Recipient mail](specs/mail/recipient-sync.spec.ts) uses one isolated
`@user-parallel` mailbox on the marked disposable stack. The complete runner
defaults to three workers. Four worker identities are available. This test
rejects a worker count that would reuse an identity concurrently.

The [fixture](specs/mail/recipient-mail.ts) delivers a fixed binary attachment
through authenticated JMAP. It checks the distinct Inbox and Sent IDs against
the [local delivery contract](../../sql/tests/local_delivery_attachments.pg)
and removes Sent before opening the conversation. Both clients use the exact
Inbox ID and unique subject. The second client signs in independently with
service workers blocked. Its pages and popups use a separate error guard.

An empty-string `$seen` must return `invalidArguments` without advancing the
mail state. The [existing oracle](../../server/bins/setjoind/tests/jmap_mail.rs)
defines this rejection. Opening the Inbox copy must mark it read online and
its download must match all nine input bytes. After resetting both clients to
unread, the test holds the observer's replacement socket until the next read
commits. The observer must report that ID in `Email/changes` and show it as read
without a document reload. Cleanup removes only verified fixture messages
through the two-step JMAP destroy path and checks that the IDs are absent.

The two cases disable retries. For [#8](https://github.com/setjoin/setjoin/issues/8)
compare first attempts on two fresh stacks. The comparison controls reject
a Sent ID, a single changed byte and stale online or reconnected rows.
These synthetic observations cover ordinary personal Webmail. Shared
mailboxes retain their manual refresh contract.

### Approval workflows

`fixtures/seed.sql` creates a static moderated group and a recipient under `moderation.test`. Both mailboxes are hidden and have no login. The seed refreshes the moderator reference to `admin@test.local`. Each `fixtures/approvals.ts` arrangement calls `group_moderation_hold` with a fresh message reference and sender. Look up state by the captured request, assigned user and recipient. Keep terminal requests, delivery evidence and audits in the disposable database. Avoid cleanup by subject or queue-wide counts.

- `approvals-app.spec.ts` exercises decisions, keyboard access and the required denial reason. The group cases assert a consumed hold, the new revision and exactly one or zero recipient deliveries.
- `approve-by-email.spec.ts` uses empty browser storage and a synthetic v1 signing vector for the isolated HTTP host. `start-test-stack.sh` supplies the dedicated approval root only to the combined or HTTP/worker process. The standard browser stack runs without an approval notifier. The Rust mail suite checks actual notification delivery. GET leaves the hold intact. A bodyless confirmation POST delivers it once. Replay cannot deliver again. Keep signed actions out of diagnostics. This file turns off trace recording because both network URLs and the confirmation form carry the signed action. The browser fault guard still records every failure and redacts the action from summaries.
- `approval-policies.spec.ts` checks six policy tabs and the scoped audit view. It creates a disabled guest policy, verifies the update through a fresh read and deletes only the captured ID through the product API. At a 390px viewport the editor must fit the named manager fallback and the rest of its controls inside the dialog.

## Assessment and mailbox operations

The static PR build runs the six-view [assessment flow](exchange-replacement.spec.ts),
[historical run checks](assessment-history.spec.ts) and
[mailbox operations](mailbox-scopes.spec.ts). Each uses an empty storage state
and synthetic HTTP replies. The tests verify scope, keyboard confirmation,
localized headings, compact layout and the selected mailbox in a synthetic
download. No external Exchange instance, provider login, real message
transfer or publication is involved.

T54 adds [admin migration visibility](migration-admin.spec.ts) on the same
static build: synthetic admin jobs, source-config and start routes at 320, 390
and 768 px. It checks the 320 px empty-list CTA scroll/focus, rejected and
network-failed source saves, a failed M365 disconnect retaining Connected and
the tenant id, and a failed jobs refresh retaining rows with keyboard Retry.
No external migration source, real credentials or real job data are used.
T55 extends the same synthetic file with CSV validation/confirmation and
cancellable batches: IMAP rows with quoted commas in the source address and password, an invalid-row count, 44 px select-all
and confirm controls, a snapshot dialog that sends nothing before confirm,
Escape/Keep jobs preserving selection, a keyboard-opened confirmation with
per-item results, and a 390 px mixed 204/409/aborted run whose results stay in
the dialog and the results panel; `Retry remaining` re-reads the job list
before a new confirmation and never re-posts a confirmed id. Permission-loss
retry gating, stale-list confirmed-id fencing, the retry checking state and
keyboard-focus restoration are covered by the T55 Vitest state-machine/page
suites; they are not yet separate static-browser cases. The spec is registered
in the `admin-chromium` PR project roster alongside the other shared
browser-config entries.

## Migration receipts

Include the viewport in each parameterized test title. The complete browser
check identifies a case by project, source location and test title. A parent
suite name alone does not distinguish the six setup sizes.

[Personal migration](migration-receipts.spec.ts) uses a mocked member on the
static PR build. Only reads of the latest receipt are expected. Cover calendar
counts, recovery after a failed read, a paused job after reload, keyboard
dismissal of cancellation and editing source settings on compact and wide
screens. The fixture sends no credentials or files to another service.

## Calendar availability

[Calendar directory availability](calendar-availability.spec.ts) runs in the
PR Chromium project and the serial member project. It opens a fresh context
with a synthetic calendar, directory and JMAP responses. Pick a known alias,
then let the next read withhold availability for the exact selected window.
The picker must keep the draft unchanged and withdraw the recommendation.
One dispatcher checks origin and method before serving any fixture. An unexpected
method, update or request fails the test. No account setup,
event creation or invitation is needed.

## Calendar import receipts

The serial [calendar smoke test](calendar-features.spec.ts) waits for a writable
target before submitting [sample.ics](fixtures/sample.ics). It starts listening
for the `CalendarEvent/import` response before clicking. The destination and
skip strategy must match the request, and the reply must match the account and
call ID. The four event UIDs can already exist on a reused stack. Imported and
skipped counts must account for all four, with no errors. The dialog must show
the exact counts. [Component tests](../src/lib/components/CalendarApp.test.ts)
hold list loading and file reading open to exercise early clicks and cancellation.

## The rules that keep the suite deterministic

`rule-replay.spec.ts` delivers eight messages to the current `@user-parallel`
worker. The preview must count seven protected messages, including separate
examples for each signal, a rescued sender's next message, a flagged safe
sender and a message with all four signals. Each overlap counts once.
Check keyboard narrowing, advisory saves and reopening. The completed sweep
reports all inspected messages and archives only the ordinary match. Restore
the sender list, delete the acknowledged rule and remove the test messages
through the JMAP Trash and destroy steps.

`admin-policy-replay.spec.ts` uses six worker messages for each preview
journey. Transport and blocking DLP previews find six matches and five
protected messages. Narrowing the DLP regex to the ordinary and flagged
subjects must report two matches and one collision in both the total and
the regex breakdown. Check limited-admin denials, cancellation of preview-only
criteria and persisted values after editing. A separate save test reloads
the same disabled DLP pattern and verifies that preview-only fields reset.
The list replacement assigns fresh IDs. Check their uniqueness separately
from the ordering, names, regexes, severities and enabled states.
Remove only the captured transport rule and uniquely named pattern through
the product APIs.

1. **Await the network ACK for persistence.** Optimistic UI renders before the write commits; `page.reload()` aborts in-flight POSTs and silently loses the mutation. Capture `page.waitForResponse(...Email/set|Task/set|your call...)` BEFORE the triggering click, await it after, then reload. Never `networkidle`, never `waitForTimeout` as synchronization.
2. **Dedicated users for destructive arranges.** Quota/toggle/pref mutations use a NON-alice account (send-quota uses bob) and restore in `afterEach` — alice is the shared protagonist and parallel specs read her state.
3. **Tear down through the product API, strictly.** Raw SQL teardown fights product invariants (primary-mailbox trigger, FK webs). Capture created ids from the create ACK response and `request.delete(...)` in `afterEach`, asserting 204 — a broken delete path is a product bug the spec must surface (admin-crud found three). In the provisioning journey, keep the administrator signed in. Use an empty second browser context with its own error guard for the new user. Verify both current identities and close the new user context before deleting the account.
4. **psql for arrange/assert, not teardown.** `helpers.psql(sql)` hits the live DB synchronously — great for seeding preconditions and asserting persisted rows (remember: JMAP destroy is trash-first, then tombstone via `deleted_at`; count live rows with `deleted_at IS NULL`).
5. **Run-generated data is hygiene-cleaned per run** (`global.setup.ts` deletes `E2E %`/`e2e-%`/`dbg-%`-named reminders/events/tasks/tags/contacts, cleans `reminders`, `calendar_events`, `tasks`, user `tags`, `contacts`, `rules`, `rule_applications`, `user_sender_list`, `booking_pages`, and `email_templates` owned by `e2e-w0`..`e2e-w3`, resets only `@test.local` login events, immediately restores one deterministic success + failure per seeded test user, and removes only the Alice→Bob/Admin delegation rows owned by this suite). Reminders are removed before their source events so an interrupted prior run cannot leave a fixed overlay over the next run; login-history assertions must retain their seeded failure evidence; delegation reset likewise makes an interrupted grant/revoke journey rerunnable. Name artifacts with those prefixes + `Date.now()`.
6. **Toasts pause on hover.** Playwright's cursor rests where it last clicked; a toast under it never auto-dismisses (and interrupts clicks through it). `page.mouse.move(0, 0)` before waiting a toast out.
7. **Unique per-project fixtures.** Untagged specs run in BOTH projects concurrently as the same account — include `testInfo.project.name` in generated names or tag the spec.
8. **Async jobs: poll the job-status endpoint, don't race the worker.** A background worker's tick interval (eapjobs = 3s, slower on a cold stack) beats any fixed-timeout UI assertion. Capture the enqueue ACK's job id, `expect.poll` the same status endpoint the page itself polls until the job settles, then assert the UI's done state (`email-address-policies.spec.ts` is the reference).
9. **Do not bypass append-only evidence for cosmetic cleanup.** If a product has no delete endpoint and its audit FK intentionally prevents raw space deletion, use a unique run name and retain the bounded test artifact. Drive's member-picker journey revokes the added member through the product API, but retains its empty space because `drive_audit_log` is immutable.
10. **Serial main vs worker-isolated `user-parallel`.** The `chromium`/`admin-chromium` projects share seeded Alice/Admin identities, feature toggles, and visual baselines; `playwright.config.ts` therefore keeps `workers: 1` as default. Stateless/self-seeding specs tagged `@user-parallel` run in the `user-parallel` project with `fullyParallel: true` and per-worker `e2e-w0`..`e2e-w3` accounts (`workerUser` fixture). Do not raise `chromium`/`admin-chromium` workers or move specs that mutate shared state (`setFeature()`, Alice inbox rows, delegations, or `*-chromium.png` snapshots) into `@user-parallel`. A test that creates an active reminder must dismiss it through the product UI before returning.
    Inbox reading and reconnect tests scroll the Messages grid to the seeded rows. New mail from earlier cases can put older rows outside the virtualized window.

11. **Visual baselines protect layout, not host rasterization.** `guest-invite-accept-ui.spec.ts` is the first release-gated pixel baseline. It uses the production build, self-hosted fonts, fixed locale/timezone/viewport/theme, disabled animation, and mocked pre-auth disclosure/policy responses. `playwright.config.ts` deliberately omits the host OS from the snapshot path and allows only a small antialiasing delta; do not raise that tolerance to hide real spacing, wrapping, overflow, focus, or hierarchy drift. Regenerate a baseline only after a reviewed intentional UI change, then inspect the new PNG before accepting it.
12. **Install first-document state before the first navigation.** Specs that control local/session storage for first-run behavior authenticate with `apiLogin`, register `page.addInitScript`, and then navigate once. The canonical `chromium` and `admin-chromium` feature projects block service workers so unrelated product journeys cannot race the first-install `clients.claim()` handoff. The public-login and authenticated Inbox timing journeys in `webmail-performance.spec.ts` explicitly allow service workers. They collect the cold sample before waiting for the first registered worker to activate, then use `reloadAfterServiceWorkerControl` for the full warm reload and require an activated controller on the loaded page. The Inbox still audits CacheStorage for public data only. Persistence journeys still use `page = await reloadAfterServiceWorkerControl(page)`; it preserves page-scoped routes, init scripts, viewport/emulation, cookies, origin storage, and server state and also fences the handoff when a caller deliberately enables service workers. Neither helper retries a journey or assertion.

The two `@admin` cases in `admin-mail-forwarding.spec.ts` save a checked or unchecked forwarding rule through the browser, reload and edit the saved preference, and verify delivery and both historical sweeps in a rolled-back transaction. Each case deletes its captured rule through the product API.

The serial `admin-switches.spec.ts` toggles the seeded Drive switch through the portal. It checks the same document's navigation rail and the authenticated Drive spaces endpoint after each change, then restores the original value through the typed API if interrupted. Its unknown-key case asserts absence by the rendered switch label and the key-addressed action container so a present switch cannot hide behind a technical-key name search.

## Single task submit (#945)

The [Tasks keyboard checks](tasks-u09.spec.ts) use intercepted JMAP in UTC.
A partial due date blocks Save and returns focus to the field. Enter on a
blank title shows the required error without submitting. Enter in the
checklist adds an item locally. Enter on a valid title submits
the due date and reminder. Clear the saved due date and submit again.
Check `dueAt: null`, the unchanged `reminderAt`, focus return and both
fields after reopening.

The slow-network case in [network-resilience.spec.ts](network-resilience.spec.ts)
holds the real create while Enter exercises the duplicate-submit guard. Keep
the route installed through the receipt and board refresh. Verify one create
both before and after the matching card appears. Record the created ID before
checking the UI so teardown can remove the synthetic task on failure. When
isolating this case, count the selected user scenario separately from setup
and teardown and require all three project reports to pass on the first attempt.

## Inbox and draft checks (#902)

The Webmail team owns these checks before release. Use isolated GitHub-hosted
Ubuntu 24.04 Chromium, the pinned production build and synthetic mail only.
Keep the source SHA, selected cases, first-attempt Playwright JSON, measured
rectangles and screenshots. Missing, skipped or flaky cases keep the affected
release on hold.

- Run `npm run test:e2e:pr` with the static server. The inbox group in
  [design-system-patterns.spec.ts](design-system-patterns.spec.ts) opens
  `/inbox` with local JMAP responses and a read-only delegated account.
  At 320, 360, 390, 768 and 1279 pixels use the mail drawer. At 1280 use
  the fixed sidebar. Select Drafts, a tag, a saved search and the allowed
  shared mailbox. Check the current location, empty results, filter reset,
  scrollable work choices, sort direction, view and attached selector arrow.
  Check 44 × 44 CSS pixel targets without overlap for quick filters and Skip.
  Resize during every tour step and confirm that the active ring, pointer
  and keyboard description follow the visible menu, Compose, search or
  message subject.
- After a search with no results, switch between personal and shared mail
  using the sidebar, Back and Forward. Check that the search box clears,
  the next query omits `subject` and `hasKeyword`, and no write occurs.
  Quick filters reset on return to personal mail and hide in shared mail.
- In Flat view, constrain the Messages grid to 40 CSS pixels high while
  keeping the sender target at least 44 pixels tall. ArrowDown must scroll
  the focused subject fully into view. Repeated End must keep that row
  selected and the scroll position unchanged.
- Edit two synthetic messages before autosave. Escape and Close must preserve
  edits until explicit discard or confirmed save. Minimize and restore one,
  discard the other, save and read the confirmed draft from Drafts. Check
  the original From address, subject and text after Undo in the mounted
  `ComposeScreen.test.ts` suite. Use the existing JMAP test doubles for
  quota rejection, unknown receipts, late responses and missing grants.
  Never send mail or invoke a real push service for this check.
- On the ordinary disposable browser stack run `welcome-tour.spec.ts` and
  `welcome-tour.visual.spec.ts`. Retain all four steps, the 360, 768, 1024
  and 1440 pixel English and Chinese matrix, both themes and the approved
  screenshots. Inspect any differences before changing a reference. Confirm
  keyboard focus and a visible forced-colors outline. Check required search
  help against its painted surface in both themes at 4.5 to 1 or better,
  including after typing. Verify navigation and labels in German as well.

## All Mail (#924)

[all-mail.spec.ts](all-mail.spec.ts) runs under `@user-parallel` against the real
disposable stack (PostgreSQL, `setjoind`, gateway and Webmail) for one worker
mailbox. It arranges messages through the product `deliver()` reducer and the
JMAP `Email/set`/`Mailbox/set` endpoints, then drives the browser: All Mail
contains a tagless archive and a two-label archive once, text and ordinary
label searches stay in All Mail with the filtered total and page two, Trash and
Spam stay excluded, archiving from the reading pane keeps the row and count,
and choosing Trash replaces the cleared query and restores `/recover`. Two
non-marker Inbox controls keep unfiltered All Mail at 53 against 51 for the
marker search and label-only at 3 against 2 for label plus text, so each
narrowing must remove rows. Teardown destroys only IDs still live before each
pass, so the initially-Trash row is tombstoned once.

## Browser coverage details

- `conditional-access-why-simulate.spec.ts` runs in the PR browser project with empty storage, a mocked admin session and local fixtures. It covers the why-lookup trace (real `evaluated` fields, report-only and old oracle shapes, default allow, unknown decisions, 30-day limit, Clear and late responses), the simulate request/response contract (numeric-only user ID, report-only would-hit versus `would_allow`, incomplete evidence, HTTP 503 retry, stale responses, `from_signin` seeding and drop-on-edit), and keyboard/narrow-screen axe checks at 390/320 pixels. It does not prove the live conditional-access backend or real sign-in data.
- `server-version.spec.ts` checks both System and the read-only server deep link on the PR static build, including nullable metadata, staged guidance, and the absence of server upgrade controls and requests.
- `restart-continuity.spec.ts` covers two distinct layers in an unchanged document: (1) a mocked browser-harness continuity check (`Restart continuity (browser harness)`) using a local loopback SPA/SSE server and Playwright `routeWebSocket` for both member WS and guest SSE stream drops (used in `pr-browser` and `main`, not live server proof), and (2) a live `setjoind` `SyncCoordinator` WebSocket continuity test (`Live server SyncCoordinator continuity`, `main` only) proxied to real `setjoind` via `socket.connectToServer()` that verifies `ScopeAttachResponse`, gap message catch-up by cursor across a reconnect, and subsequent live `SyncWakeup` delivery. When `E2E_RESTART_CMD` is set, the live test executes that command to perform a real `setjoind` restart while the browser holds active `SyncCoordinator` subscriptions and waits for `/health` before reconnection; when `E2E_RESTART_CMD` is unset, it drops the live WebSocket connection to exercise browser-level disconnect/reconnect against `setjoind`. Real process and socket ownership checks belong to the deployment rehearsal.


The contact photo journey checks both a confirmed edit and a rejected edit after concurrent deletion. The draft must remain visible on rejection. Forced-colors checks cover thread headers, composer fields and reveal buttons, and Drive folder rows and controls under keyboard focus.

- The CA phase registers a fresh desktop for the dedicated device member. The test administrator enrolls and approves that device through the console API, then revokes it in teardown. The member sends one authenticated Core/echo. Plain-browser rejection, report-only success and the visible banner remain separate checks. This exercises the server contract using a test client. Packaged native client qualification is separate.
- [admin-logs-review.spec.ts](admin-logs-review.spec.ts) runs in the PR static browser gate under `@admin` with empty storage and intercepted admin envelopes (no database). It covers dashboard live metrics at 390/768 and the 320 jump to `#health-problems`; the real `auth_event_log` provider/event vocabulary, touch Details and 320 layout; audit read-only export disclosure, 403 verify list preservation/retry and complete-invalid classification; restricted alerts; `summary.total` vs the 100-row jobs page and touch error disclosure; trace seconds, labels, keyboard/touch timeline at 320/390/768 and no page overflow; a Chinese trace pass for shared Pagination, sending status and nested OutboundTimeline recipient copy; threats 320 summary, real outcome risk filters and zoned time; and touch acknowledge. Computed styles assert caption/primary tokens in light and dark and 44px coarse targets; targeted axe-core WCAG scans cover each reviewed page/state. It does not prove live gateway/data authorization.
- [settings-editors-review.spec.ts](settings-editors-review.spec.ts) runs in the PR static browser gate under `@admin` with empty storage and route-mocked settings envelopes (no database). It covers T65 German welcome-email long copy at 320/390/768/1280: unchanged and edited overflow, focused-body placeholder insertion at the caret with focus/caret restored to the German body only, forward Tab order through chips/preview/test/save/discard, disjoint in-viewport actions, and test-send success (dirty draft not saved), rejected test and save failures preserving edits, explicit save and discard receipts. It also covers T34/T35: named quick-step/template save and delete feedback with drafts/rows kept on failure or un-saved-switch "Keep editing"; read-only rule reasons linked to switches by `aria-describedby`, wrapped raw details at 320, keyboard toggle and delete 409 recovery; signatures `role=status` loading before empty, read-failure vs empty with retry, save-failure draft preservation and unique delete names. Long-content 320px checks require no page/scroll-container overflow and 44px touch targets; axe-core runs with serious/critical impact as the gate. The matching layout fixes wrap German welcome tabs and long template/signature names, make the scrollable welcome HTML preview focusable and wrap rule JSON inside the row. It does not prove live authorization, delivery or database state.
- With no external Assist provider, the summary test requires the specific unconfigured-provider response and the visible failure message in the Summary panel.
- The admin route matrix derives the list from the console catalog. DMARC, MAM, Terms, Drive and System require successful initial reads and matching rendered content after loading.
- The [parallel vCard journey](contacts-vcard-import.spec.ts) checks that the
  import receipt accounts for both [sample cards](fixtures/sample.vcf) with
  no errors. After reload, read the downloaded vCard by UID. Alice must have
  exactly one `BDAY:20000229` and Bob none. Delete the download on exit.
- The parallel contact journey checks the local photo preview, the save response and the decoded photo after reload. It removes the created contact with `ContactCard/set`. The 401 recovery case starts in a separate browser session and expires only that context. A slow mutation stays intercepted through its response.
- The inline-image spec checks the uploaded path, authenticated download, exact PNG bytes and decoded width in both copies of a self-send. The inline-image and trusted-sender specs use the real service worker. Both assert an empty iframe sandbox. When tracing, only Chromium's exact refusal to execute the Playwright DOM snapshot in that opaque frame is expected. A local PNG responds at the test sender's image URL. The test counts requests before consent, after consent, after reload and after removal.

## Device selection

The offline policy scenarios use the system console and a synthetic
policy list. Check the exact target ID, separate policy and preview
labels, blocked writes after access loss and keyboard recovery after
a failed reload. A simulated HTTP rejection must match the exact call
and console report. At compact widths check row labels and distinct
touch targets without clipping or overlap.

[The static registry fixtures](mam-selection.spec.ts) run with empty browser storage and blocked service workers. Check equal-size filter changes, one named link per registry entry, read-only users, keyboard selection and cancellation. Also verify clearing a global value keeps the key, and that an approval names the pending device and reloads the correct queue. Both cases inspect the acknowledgement and the next read. No device command leaves the test. Keep the [real registry smoke](mam-devices.spec.ts) for authorized wire data and navigation in the disposable stack. The Webmail owner also checks narrow and landscape layouts, mixed simulated receipts and interrupted reads before release. Keep the fixture source, revision, screenshots, recorded actions and focus observations.

## Helpers (helpers.ts)

`psql(sql)` · `loginAs(page, email, pw)` / `loginAsUser` / `loginAsAdmin` (cookie via real `/auth/login`; reuses a matching cookie — rate-limit friendly; installs fresh cookies against the configured `E2E_SERVER` origin, never a hard-coded hostname) · `apiToken(request, email, pw)` (Bearer for direct API calls) · `setFeature(request, adminToken, key, enabled)` (real toggle flip + hot reload; settle ~1s).

`mam-devices.spec.ts` is the minimal MAM admin smoke: on the disposable E2E
stack it arranges unique `device_registry` rows plus four authoritative
`mdm_device_state` statuses and one registry-only row, then asserts the real
list wire fields, platform/status filters, and detail projection. The MAM
surface has no product enrollment-delete endpoint, so these run-scoped rows
are retained only inside the disposable database rather than torn down with
raw SQL.

## Live-stack gated specs

`meet-live-ui.spec.ts` (Meet B1 standing gate — the full webmail-UI
authority flow: two headless Chromium members + a guest context, fake
media, against a live SFU-provisioned stack) is `MEET_LIVE_UI=1`-gated and
SKIPS in an ordinary run — the default e2e stack has no LiveKit sidecar.
It launches its own Chromium instances (fake-media flags), needs
both `feature.meet` and `meet.guest_access` enabled, seeded users and a reachable `psql`. It takes
`MEET_LIVE_UI_BASE`/`MEET_LIVE_UI_DSN`/`MEET_LIVE_UI_EVIDENCE` overrides.
Only the disposable `E2E_MEET_LIVE=1` stack enables both switches. It rejects
an occupied container name and stops only the container ID it started.
The complete front door provisions `livekit/livekit-server:v1.13.5` using
`fixtures/livekit.e2e.yaml`; callers do not pre-provision an SFU.
First run 2026-07-16 (linux-ci-host) found 7 real product bugs — see
`mailserver/internal/meet/AGENTS.md`'s honesty section.

`guest-invite-lifecycle.spec.ts` is the Guest Accounts release gate over the ordinary local stack. It enables `feature.guest_accounts` only in `mailserver_e2e`, creates a uniquely allowlisted external identity through the real admin API, and proves the browser-visible Pending → Superseded replacement → exact-ID Revoked history plus invite-level audit evidence. Screenshots default to `/tmp/setjoin-guest-e2e-evidence`; the test restores the feature toggle and its temporary allowlist entry.

`drive-secure.spec.ts` includes the authenticated Drive member-picker journey. It temporarily enables `feature.drive`, creates a regular space as Alice, proves the seeded guest is absent from the real JMAP directory response/UI, proves close/reopen clears pending person + role, grants Bob as editor through the UI, asserts reducer-persisted SQL state, revokes Bob through the product API, and restores the toggle OFF.

`office-foundation.spec.ts` is the default-OFF Office/Drive History integration
gate over the ordinary local stack. It exercises OFF and mixed flag states,
web/electron choice projection, viewer denial, WOPI CheckFileInfo/GetFile/lock
conflict/save/idempotent replay, a stale-base Drive branch, signed History
pagination/tamper rejection, and provider ready/draining/removed transitions.
With two independent editors on the same file, the V013 save contract
rejects a write while the other editor holds a live lock (409 BZ325).
The test checks the original head, version count and zero receipts, then
releases the competing lock. The primary save and its replay must produce
one new version and one receipt. After the primary unlocks, the second
editor locks its original base again. Its stale save must branch without
moving the accepted head. Recheck both version and receipt totals.

The same journey proves that removal fences active WOPI launches while Drive
bytes, versions, and History remain available, then restores every feature OFF.
It uses a test-only proof-disabled provider solely inside the disposable DB;
renderer fidelity remains the separately declared live Collabora/corpus gate.

`office-managed-install.spec.ts` verifies that the real `GET /api/admin/apps` endpoint reports `managedDeliveryEnabled: false` without `install` in `allowedActions`, and that `/admin/apps` renders the read-only retired managed-installation notice, keeps revisions and operations history readable without any Install button or dialog, and navigates cleanly to `/admin/office`.

`identity-model.spec.ts` is the live-stack Identity Model release-evidence lane. It requires all three identity behavior flags to remain OFF, renders the source/person/conflict/transition/audit console from normalized shadow evidence, proves preview fails closed with actionable BZ234 remediation while admission is off, checks mobile overflow, and retains desktop/mobile screenshots. Source generation and link-count assertions must tolerate legitimate evidence retained by earlier isolated canary/rollback drills; the test may not weaken the OFF-toggle assertion or mutate a production database.

The stack defaults to PostgreSQL at `127.0.0.1:5432` as `mail`/`mail`, but
`E2E_PGHOST`, `E2E_PGPORT`, `E2E_PGUSER`, and `E2E_PGPASSWORD` may point it at
a disposable cluster. Use that isolation when a verification host already runs
a deployed Setjoin database: the E2E stack resets its database and rotates the
cluster-global `setjoin_app`/`setjoin_worker` test passwords.

## Local stack checks

Choose distinct loopback ports outside the host's ephemeral range where
possible. The [preflight](scripts/check-stack-ports.py) checks the gateway,
SMTP, submission, IMAP and the optional flip auth listener. SeaweedFS
uses the S3 base plus offsets 533, 540 and 550 for master, volume and
filer unless overridden. Each of the four also uses its own port plus
10,000 for gRPC. LiveKit needs two TCP ports and exactly eleven consecutive
UDP ports. Choose a different range if a listener is busy. No port owner is
signalled during startup.

The [controller](../../scripts/dev/e2e-stack.sh) requires the current
supervisor's PID on a fresh private descriptor before it probes HTTP.
The supervisor checks the new processes own their listeners with
`lsof`. It keeps the current PID, storage and LiveKit container ID below
the instance's exclusive `running/` directory. On exit it stops its
children and checks the container ID and label before stopping LiveKit.
An early startup failure before LiveKit runs releases the lock and preserves
the startup exit code. If Docker reported an ID but the ID file is missing,
cleanup fails and keeps the lock for inspection.
For onboarding, an existing control socket is refused. If a gateway
opens a custom `E2E_ONBOARDING_CONTROL_SOCKET`, cleanup checks the
listener owner and removes only that socket. A replacement survives
and fails the run. The controller waits up to 25 seconds.
If shutdown times out, or a previous run left `running/`, inspect the recorded process, container and
paths using the [cleanup guide](../../docs/guides/TASK_EXECUTION_AND_CLEANUP.md#terminal-cleanup-on-every-outcome).
A failed cleanup fails the lane.

From `webmail/`, run `npm run test:e2e:tools` for the offline nightly,
six-phase runner and summary tests. Each required file runs separately
because Node can ignore a missing path in a multi-file invocation.
`npm run test:e2e:selftest` runs those tests before Playwright discovery
and the Chromium fault controls. The shell fixture needs Bash on Linux
or macOS and Git Bash on Windows. It never starts the product stack.
The [wiring guard](../../scripts/guards/check-test-gate-wiring.sh)
checks the entry points. Its `--self-test` also exercises the
[local lifecycle controls](scripts/test-stack-lifecycle.py) on Linux.

## Local repeat-runs

The authserver tarpits repeated failed logins in memory (by design); the deliberate bad-login smoke test runs once per run and carries a tolerant timeout. If a local stack has absorbed many runs, restart it rather than loosening assertions.
# First-boot onboarding

The onboarding spec consumes one disposable uninitialized database in source
order. Run it only through `bash scripts/verify-all.sh onboarding`, which uses
`playwright.onboarding.config.ts` without the ordinary seeded login setup
projects. It first proves that the browser surface is read-only and every former
public setup mutation is 404, then invokes the built local `mailctl
bootstrap-admin` against the owner DSN with the password on stdin. The test waits for the open status probe before invoking the CLI, then checks
the retired probe's GET 404 and the login form at the root URL. After
atomic local bootstrap, the instance is intentionally terminally initialized
for the rest of the login journey.

The onboarding project runs once per fresh database on every host. Playwright
restarts a serial group at its first test on retry. After the local bootstrap,
that test would wait for a setup page the instance must never show again.
Keep the first failure and its trace. For another diagnostic run, use the
onboarding front door to create a fresh instance. Discovery checks the project
has zero retries. A later diagnostic pass cannot replace the original result.

## Supported Linux browser runtime

`scripts/ci/playwright-supported.sh` keeps the Playwright test process, database
helpers, and artifacts on the controller host. `auto` uses the host on macOS or
supported Ubuntu 22.04/24.04, accepts an explicit loopback-only
`PLAYWRIGHT_CONNECT_WS_ENDPOINT` for a separate supported browser host, and
fails closed on other Linux kernels. `host` and `container` are explicit
diagnostic overrides; the exact-version Noble/Jammy container binds loopback,
uses `--init`, `--ipc=host`, and host networking, and is removed on every exit,
but it shares the host kernel and is not a release-gate workaround for a kernel
compatibility crash. `verify-all.sh browser` and onboarding route through this
seam. A retry-pass on an unsupported host is not a compatibility proof; the
supported runner must pass with retries set to zero when validating a
browser-process crash.
