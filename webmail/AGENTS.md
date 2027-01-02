# Webmail — AGENTS.md (DOX child)

Owns SvelteKit presentation, routes/stores/clients/i18n/tokens; reducers/gateway own authority. Native mail storage requires bridge v2 with managed migration. Attachment prefetch commits through the enrolled gateway and native cache. Preserve accessibility, focus-stack ownership, and async loading/error/success/duplicate-submit behavior (`ListSkeleton`, `ErrorFallback`, `AdminUnavailableState`, lazy capability-gated rail badges, zero native `alert`/`confirm`/`prompt`, `useUnsavedGuard`, identity-fenced 401 draft recovery).

## Navigation Triggers

- **Editing any UI or component**: read [DESIGN.md](DESIGN.md) for flat/indigo token, contrast, and interaction contracts, [DESIGN_PATTERNS.md](DESIGN_PATTERNS.md) for token layering, `forced-colors`, `DataTable` batch actions, `Drawer` vs. `Dialog`, 3-pane breakpoints, `Local presence`, and density rules, and [ui/AGENTS.md](src/lib/components/ui/AGENTS.md) before adding/modifying shared primitives. Use Svelte 5 runes, strict TS, `onclick`, UI barrel, and semantic tokens.
- **Calling backend/edge APIs**: route JSON calls through `$lib/http.ts`, `$lib/admin/client.ts`, `$lib/jmap/client.ts`, `$lib/composables/settings-resource.svelte.ts`, or schema-first `$lib/edge/client.ts` (generated from `contracts/edge/openapi/edge.v1.yaml`; guarded by `scripts/guards/check-edge-contract-drift.sh` and `check-edge-contract-ratchet.sh`); preserve mailbox selection and auth-generation fencing ([DOX.md](DOX.md)). When editing `$lib/admin/client.ts`, run `npx vitest run src/lib/admin/` (includes pinned export-surface check `transport.test.ts`).
- **Changing capability visibility, Guest mode, i18n, CSP, offline, or native bridge**: capability checks control visibility only (never authorization); preserve Guest secrecy, bounded OIDC continuation, `$lib/native` version gating, native mail cache policy and SyncCoordinator revocation fences, SW public-asset scope, and lazy EN/ZH/DE catalog loading ([DOX.md](DOX.md)); run `npx vitest run src/lib/i18n/` whenever changing or referencing i18n keys.
- **Reviewing acceptance evidence** — Keep synthetic models and fixtures separate from live qualification. Follow [scenario requests](DOX.md#controlled-acceptance-requests-by-scenario-j06-1056) for current runs and independent sign-off. Rollout stays OFF.
- **Children**: [src/lib/components/ui/AGENTS.md](src/lib/components/ui/AGENTS.md) and [e2e/AGENTS.md](e2e/AGENTS.md).

[Scoped Agent audit](DOX.md#scoped-agent-audit) uses a typed session hint
for navigation. Check that a scoped-only reader cannot enter unrelated
Access pages or export data without the separate export permission.

## DOX sections

For [personal compose](src/lib/components/ComposeScreen.svelte), show the staged sender and attachment names and sizes only on a queued submission. Keep the summary in its originating editor. A queued draft has no send receipt. The hosted command queue and [native A02 store](../clients/AGENTS.md#a02-offline-send) remain separate.

- [1. Purpose](DOX.md#1-purpose)
- [2. Ownership](DOX.md#2-ownership)
- [3. Local Contracts](DOX.md#3-local-contracts)
  - [Svelte 5 runes (all files)](DOX.md#svelte-5-runes-all-files)
  - [TypeScript](DOX.md#typescript)
  - [Accessibility](DOX.md#accessibility) covers visible filter labels, status text and forced colors.
  - [Design system — setjoin flat/indigo](DOX.md#design-system--setjoin-flatindigo)
  - [Keyboard and touch](DOX.md#accessibility), [UI primitive library (`src/lib/components/ui/`)](DOX.md#ui-primitive-library-srclibcomponentsui) and [input descriptions](src/lib/components/ui/DOX.md#forms)
  - [JMAP client pattern](DOX.md#jmap-client-pattern)
  - [e2e suite](DOX.md#e2e-suite), [continuation checks](e2e/DOX.md#continuation-document), [local stack checks](e2e/DOX.md#local-stack-checks) and [browser queue](e2e/DOX.md#ci-posture--graduation-criteria) and [nightly and candidate evidence](e2e/DOX.md#offline-nightly-review)
  - [API paths — everything under `/api`](DOX.md#api-paths--everything-under-api) and [guest invitation acceptance](src/routes/guest-invite/accept/+page.svelte) — disclosure, policy checks and activation outcomes
  - [Public booking](DOX.md#public-booking) — local weeks, conflict recovery, verification and cancellation receipts
  - [Booking availability](DOX.md#booking-availability) — owner schedules, save checks and public links
  - [i18n and calendar date formatting](DOX.md#i18n)
  - [App/feature gating](DOX.md#appfeature-gating)
  - [Native bridge (C0)](DOX.md#native-bridge-c0)
  - [Dependency policy](DOX.md#dependency-policy)
  - [Commit discipline](DOX.md#commit-discipline)
- [4. Features / Capabilities](DOX.md#4-features--capabilities)
  - [App shell (`src/routes/+layout.svelte`)](DOX.md#app-shell-srcrouteslayoutsvelte) — deferred views, local retry, [app and console menus](DOX.md#global-navigation-and-admin-menus-w03-893), focus return, Assist and guest Meet discovery
  - [Login and first-boot setup](DOX.md#login-srcroutespagesvelte) — hints, verification, support and readiness
  - [Inbox (`src/routes/inbox/+page.svelte`)](DOX.md#inbox-srcroutesinboxpagesvelte) covers [session and mailbox isolation](DOX.md#mail-session-isolation-989), All Mail scope, virtual list keyboard navigation and sender actions, [navigation, search, scheduled cancellation, draft exit and notification archive](DOX.md#inbox-workflows-902)
  - [Deleted mail recovery](DOX.md#deleted-mail-recovery), [quarantine decisions](DOX.md#quarantine-decisions) and [retention settings](DOX.md#retention-settings) — mailbox scope, permissions, confirmation and receipts
  - [Compose (`src/lib/components/ComposeScreen.svelte`)](DOX.md#compose-srclibcomponentscomposescreensvelte), [mail sensitivity](DOX.md#mail-sensitivity), [protected mail](DOX.md#protected-and-encrypted-mail-1022), [sent copy](src/lib/mail/sentCopy.svelte.ts), [organization templates](DOX.md#organization-templates) and [draft exit checks](e2e/DOX.md#inbox-and-draft-checks-902)
  - [Calendar (`src/routes/calendar/+page.svelte`)](DOX.md#calendar-srcroutescalendarpagesvelte) covers local time, [directory availability](../server/crates/domains/jmap/DOX.md#personal-calendar-availability), session changes, narrow controls, partial saves, agenda printing, [picker regression](e2e/DOX.md#calendar-availability) and [ICS import receipts](e2e/DOX.md#calendar-import-receipts)
  - [Contacts & GAL (`src/routes/contacts/+page.svelte`)](DOX.md#contacts--gal-srcroutescontactspagesvelte) — initial address book selection, contact editing, merge and deletion receipts
  - [Opening notes from Mail](DOX.md#notes) covers private quick notes, mail link status and retries.
  - [Notes pages and sharing](DOX.md#notes-sharing) covers page order, rich text, capability gating, ephemeral editor state, independent attachments and live revocation.
  - [Native notes round trip](DOX.md#native-notes-round-trip-e12-1149) covers original lookup, copy identity and object comparisons.
  - [Tasks (`src/routes/tasks/+page.svelte`)](DOX.md#tasks-srcroutestaskspagesvelte) — scope filters, editor guards, confirmed reads, exact receipts, [single-submit board refresh](DOX.md#single-submit-board-refresh-945) and restore copy
  - [Directory (`src/routes/directory/+page.svelte`)](DOX.md#directory-srcroutesdirectorypagesvelte)
  - [Reminders (`src/lib/components/RemindersWindow.svelte`, A6)](DOX.md#reminders-srclibcomponentsreminderswindowsvelte-a6) — vault lock across reconnect and [U09 reader checks](e2e/tasks-u09.report.md)
  - [Approvals](DOX.md#approvals-srcroutesapprovalspagesvelte) — request drafts, queue checks, decision receipts and mail delivery references
  - [Drive (`src/routes/drive/+page.svelte`, P1)](DOX.md#drive-srcroutesdrivepagesvelte-p1) — [Selection, access and sharing](DOX.md#webmail-13-drive-operations-and-sharing-903), [Version history, restore receipts, Office keyboard access and XLSX tab restoration](DOX.md#office-editor-entry-points)
    - [Version protection](DOX.md#drive-srcroutesdrivepagesvelte-p1) shows server-authorized tag controls, Legal Hold and WORM status.
    - [Windows sync roots](../clients/DOX.md#drive-roots) use the shared visibility and capacity policy.
    - [Windows inventory comparison](DOX.md#two-windows-file-inventories-f07-1150) covers per-device and gateway path conflicts.
    - [Excel function names and aliases](DOX.md#excel-ltsc-2024-function-catalog-c10-995), [cross-host actions](DOX.md#cross-host-action-sign-off-i14-1157) and [Office.js sign-off](DOX.md#officejs-original-add-in-sign-off-1170)
  - [PdfSet](DOX.md#pdfset) covers the Phase A page commands and redaction verification badge.
  - [Guest G4 Drive view-only behavior](DOX.md#guest-g4-drive-view-only-behavior)
  - [Chat (`src/routes/chat/+page.svelte`, A1 Task 13 — shell only)](DOX.md#chat-srcrouteschatpagesvelte-a1-task-13--shell-only) — verified DM participants and channel membership
  - [Meet (`src/routes/meet/+page.svelte`, B1 core + B2 recording)](DOX.md#meet-srcroutesmeetpagesvelte-b1-core--b2-recording) — joining by link, checking creation receipts and leaving the public wait
    - [Media quality and capacity](DOX.md#media-quality-and-capacity-g14-1193) binds review to the registration and both observations.
  - [Apps launcher](DOX.md#apps-launcher-srcroutesappspagesvelte) — current capabilities, retry and guest limits
  - [Installation and restricted devices](DOX.md#installation-and-restricted-devices) — platform choices, contact and reference feedback
  - [User settings and live personal rule previews](DOX.md#user-settings)
    - [Personal migration](DOX.md#personal-migration) covers setup, status and file receipts.
    - [Personal preferences, delegation and replies](DOX.md#personal-preferences-delegation-and-automatic-replies-904) covers shared mailbox Sent copy settings by sending mode.
    - [Account security](DOX.md#account-security-settings) — independent reads, factor state, session receipts and confirmation
  - [Directory administration](DOX.md#directory-administration-w18-908) covers account and role reviews, guest invitations and chat retention.
  - [Agent consent, delegation and approval policy](DOX.md#agent-authorization-and-approval-policy-w06-896) covers return targets, receipts and revocation scope.
  - [Personal role activation](DOX.md#admin-console-srcroutesadmin) covers eligibility, pending requests and expiry.
  - [Role activation and conditional access](DOX.md#admin-console-srcroutesadmin) cover eligibility, risk reset receipts, coverage drafts, restores and sign-in evidence.
  - [Admin evidence review](e2e/DOX.md#evidence-review) covers selection and custody receipts
  - Candidate reviews cover the [first round](DOX.md#first-round-candidate-review-j01-1010), [twelve rounds](DOX.md#twelve-round-family-review-j02-1011) and [rolling audit](DOX.md#rolling-audit-adjudication-j03-1012). Check [cross-app evidence](DOX.md#cross-app-applicability-evidence-j04-1013) for receipt conflicts.
  - [Device registry and command confirmations](e2e/DOX.md#device-selection) and [offline policy authority](DOX.md#offline-policies-and-pending-approvals)
  - [Identity review](DOX.md#identity-review) covers selection, plan validity and verification.
  - [Admin console, user and mailbox edits, configuration import and Mail Rules / DLP previews (`src/routes/admin/`)](DOX.md#admin-console-srcroutesadmin)
  - [Admin console, user and mailbox edits, configuration import, Mail Rules / DLP, S/MIME and TLS (`src/routes/admin/`)](DOX.md#admin-console-srcroutesadmin)
    - [Assessment scope](DOX.md#exchange-replacement-assessment) and [mailbox transfers](DOX.md#mailbox-transfers-and-folders) cover receipts and confirmations.
    - [Exchange protocols](DOX.md#exchange-protocols) shows route configuration, implementation limits and health in a read-only report.
    - [Admin migration](DOX.md#admin-console-srcroutesadmin) covers source credentials, CSV validation and cancellation receipts.
    - [Health, deployment and backups](DOX.md#recovery-912) covers job tracking and branding confirmation.
    - [Outbound queue](DOX.md#admin-console-srcroutesadmin) covers retry, confirmed bounce and uncertain receipts.
  - [Shared / library (`src/lib/`)](DOX.md#shared--library-srclib)
    - [Personal sync issues](DOX.md#personal-sync-issues-and-retries-756), [delegated mail writes](DOX.md#delegated-offline-writes), [device cleanup](DOX.md#device-cleanup-and-sign-in) and [draft ownership](DOX.md#draft-and-message-ownership)
- [5. Work Guidance](DOX.md#5-work-guidance)
  - [Architecture review (2026-06-19) — decisions & deferred candidates](DOX.md#architecture-review-2026-06-19--decisions--deferred-candidates)
- [6. Verification](DOX.md#6-verification)
- [7. Child DOX Index](DOX.md#7-child-dox-index) — keyboard regions, approval workflows, [team actions](e2e/DOX.md#team-actions-901) and browser evidence
