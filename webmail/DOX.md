# Webmail

Use [AGENTS.md](AGENTS.md) for local instructions. The headings below link to
the corresponding sections of the [Webmail reference](REFERENCE.md). Its
contracts apply to the areas they cover. Feature rollout requires a separate
decision.

## [1. Purpose](REFERENCE.md#1-purpose)

Webmail presents the SvelteKit user and admin interfaces. The Rust gateway and database reducers enforce authorization and business rules.

## [2. Ownership](REFERENCE.md#2-ownership)

## [3. Local Contracts](REFERENCE.md#3-local-contracts)

### [Svelte 5 runes (all files)](REFERENCE.md#svelte-5-runes-all-files)

### [TypeScript](REFERENCE.md#typescript)

### [Accessibility](REFERENCE.md#accessibility)

[Browser titles](src/lib/nav/pageTitle.ts) use localized catalog labels. Keep account data, route parameters and user content out of browser history.

### [Design system — setjoin flat/indigo](REFERENCE.md#design-system--setjoin-flatindigo)

### [UI primitive library (`src/lib/components/ui/`)](REFERENCE.md#ui-primitive-library-srclibcomponentsui)

### [JMAP client pattern](REFERENCE.md#jmap-client-pattern)

### [e2e suite](REFERENCE.md#e2e-suite)

### [API paths — everything under `/api`](REFERENCE.md#api-paths--everything-under-api)

### [Public booking](REFERENCE.md#public-booking)

### [Booking availability](REFERENCE.md#booking-availability)

### [i18n](REFERENCE.md#i18n)

Keep `shell.page.*` keys in sync across [English](src/lib/i18n/en.ts), [Chinese](src/lib/i18n/zh.ts) and [German](src/lib/i18n/de.ts). Load only the active catalog.

### [App/feature gating](REFERENCE.md#appfeature-gating)

### [Native bridge (C0)](REFERENCE.md#native-bridge-c0)

### [Dependency policy](REFERENCE.md#dependency-policy)

### [Commit discipline](REFERENCE.md#commit-discipline)

## [4. Features / Capabilities](REFERENCE.md#4-features--capabilities)

### [App shell (`src/routes/+layout.svelte`)](REFERENCE.md#app-shell-srcrouteslayoutsvelte)

#### [Global navigation and admin menus (W03, #893)](REFERENCE.md#global-navigation-and-admin-menus-w03-893)

The [admin guard](src/lib/admin/guard.ts) checks the console and page permission for each exact deep link. A list of permissions accepts any one grant. Deep links stay out of the sidebar and cannot become landing pages.

### [Login (`src/routes/+page.svelte`)](REFERENCE.md#login-srcroutespagesvelte)

### [Inbox (`src/routes/inbox/+page.svelte`)](REFERENCE.md#inbox-srcroutesinboxpagesvelte)

#### [Mail session isolation (#989)](REFERENCE.md#mail-session-isolation-989)

#### [Inbox workflows (#902)](REFERENCE.md#inbox-workflows-902)

### [Cross-terminal notifications and accessibility (#984)](REFERENCE.md#cross-terminal-notifications-and-accessibility-984)

### [Deleted mail recovery](REFERENCE.md#deleted-mail-recovery)

### [Quarantine decisions](REFERENCE.md#quarantine-decisions)

### [Retention settings](REFERENCE.md#retention-settings)

### [Compose (`src/lib/components/ComposeScreen.svelte`)](REFERENCE.md#compose-srclibcomponentscomposescreensvelte)

#### [Mail sensitivity](REFERENCE.md#mail-sensitivity)

#### [Protected and encrypted mail (#1022)](REFERENCE.md#protected-and-encrypted-mail-1022)

#### [Organization templates](REFERENCE.md#organization-templates)

### [Calendar (`src/routes/calendar/+page.svelte`)](REFERENCE.md#calendar-srcroutescalendarpagesvelte)

### [Contacts & GAL (`src/routes/contacts/+page.svelte`)](REFERENCE.md#contacts--gal-srcroutescontactspagesvelte)

#### [Organization address maps (#1019)](REFERENCE.md#organization-address-maps-1019)

### [Notes](REFERENCE.md#notes)

### [Notes sharing](REFERENCE.md#notes-sharing)

### [Tasks (`src/routes/tasks/+page.svelte`)](REFERENCE.md#tasks-srcroutestaskspagesvelte)

### [Directory (`src/routes/directory/+page.svelte`)](REFERENCE.md#directory-srcroutesdirectorypagesvelte)

### [Reminders (`src/lib/components/RemindersWindow.svelte`, A6)](REFERENCE.md#reminders-srclibcomponentsreminderswindowsvelte-a6)

### [Approvals (`src/routes/approvals/+page.svelte`)](REFERENCE.md#approvals-srcroutesapprovalspagesvelte)

### [PdfSet](REFERENCE.md#pdfset)

### [Drive (`src/routes/drive/+page.svelte`, P1)](REFERENCE.md#drive-srcroutesdrivepagesvelte-p1)

#### [Webmail 13 Drive operations and sharing (#903)](REFERENCE.md#webmail-13-drive-operations-and-sharing-903)

### [Office editor entry points](REFERENCE.md#office-editor-entry-points)

### [Guest G4 Drive view-only behavior](REFERENCE.md#guest-g4-drive-view-only-behavior)

### [Chat (`src/routes/chat/+page.svelte`, A1 Task 13 — shell only)](REFERENCE.md#chat-srcrouteschatpagesvelte-a1-task-13--shell-only)

### [Meet (`src/routes/meet/+page.svelte`, B1 core + B2 recording)](REFERENCE.md#meet-srcroutesmeetpagesvelte-b1-core--b2-recording)

### [Apps launcher (`src/routes/apps/+page.svelte`)](REFERENCE.md#apps-launcher-srcroutesappspagesvelte)

### [Installation and restricted devices](REFERENCE.md#installation-and-restricted-devices)

### [Personal migration](REFERENCE.md#personal-migration)

### [User settings](REFERENCE.md#user-settings)

#### [Personal preferences, delegation and automatic replies (#904)](REFERENCE.md#personal-preferences-delegation-and-automatic-replies-904)

#### [Account security settings](REFERENCE.md#account-security-settings)

### [Admin console (`src/routes/admin/`)](REFERENCE.md#admin-console-srcroutesadmin)

### [Directory administration (W18, #908)](REFERENCE.md#directory-administration-w18-908)

### [First-round candidate review (J01, #1010)](REFERENCE.md#first-round-candidate-review-j01-1010)

### [Exchange replacement assessment](REFERENCE.md#exchange-replacement-assessment)

### [Mailbox transfers and folders](REFERENCE.md#mailbox-transfers-and-folders)

### [Recovery (#912)](REFERENCE.md#recovery-912)

### [Shared / library (`src/lib/`)](REFERENCE.md#shared--library-srclib)

#### [Offline policies and pending approvals](REFERENCE.md#offline-policies-and-pending-approvals)

#### [Personal sync issues and retries (#756)](REFERENCE.md#personal-sync-issues-and-retries-756)

##### [Delegated offline writes](REFERENCE.md#delegated-offline-writes)

##### [Device cleanup and sign-in](REFERENCE.md#device-cleanup-and-sign-in)

##### [Draft and message ownership](REFERENCE.md#draft-and-message-ownership)

#### [Agent authorization and approval policy (W06, #896)](REFERENCE.md#agent-authorization-and-approval-policy-w06-896)

#### [Identity review](REFERENCE.md#identity-review)

## [5. Work Guidance](REFERENCE.md#5-work-guidance)

### [Architecture review (2026-06-19) — decisions & deferred candidates](REFERENCE.md#architecture-review-2026-06-19--decisions--deferred-candidates)

## [6. Verification](REFERENCE.md#6-verification)

The [guard tests](src/lib/admin/guard.test.ts) cover console membership and page grants. The [title tests](src/lib/nav/pageTitle.test.ts) check route coverage in all three languages. See the [verification guide](../docs/guides/VERIFICATION_COMMANDS.md) for the available checks.

## 7. Child DOX Index

- [`src/lib/erp/`](src/lib/erp/) contains default-OFF ERP preview components under [ARCH-049](../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md). The [Stage 0 models](REFERENCE.md#erp-custom-field-lifecycle-t09) use synthetic data and perform no live operations.

- [Notes pages and sharing](#notes-sharing) covers the editor, page hierarchy and live access changes.

- `DESIGN.md` — the **design contract** for this area: ratifies the M0–M9 decisions (flat-over-glass, indigo-only accent `#4A50D0`, the 4px grid, IBM Plex Sans plus system-first CJK and physically sharded self-hosted Noto fallback, the dot+colour+icon status convention, the AA `--text-caption` rule, the documented inline-style exceptions, and the token-only contract extended to spacing). The "why" behind `src/lib/theme/`.
- [Browser evidence](e2e/DOX.md#same-revision-candidate-review) separates repeatability on one candidate from scheduled stability.
- [Office history verification](e2e/DOX.md#live-stack-gated-specs) covers cross-editor lock exclusion and recovery.
- [Browser checks](e2e/DOX.md) cover [All Mail](e2e/DOX.md#all-mail-924), [inbox navigation and drafts](e2e/DOX.md#inbox-and-draft-checks-902), [team actions](e2e/DOX.md#team-actions-901), [continuation documents](e2e/DOX.md#continuation-document), [calendar import receipts](e2e/DOX.md#calendar-import-receipts), [migration receipts](e2e/DOX.md#migration-receipts), [assessment and mailbox operations](e2e/DOX.md#assessment-and-mailbox-operations), isolated user sessions, [recipient downloads and two-client read synchronization](e2e/DOX.md#recipient-mail-and-read-synchronization), the admin route catalog, [personal and admin rule previews](e2e/DOX.md#the-rules-that-keep-the-suite-deterministic), approval workflows, live worker phases, [source discovery, first attempts and report counts](e2e/DOX.md#stack), [stack cleanup and self-tests](e2e/DOX.md#local-stack-checks), [static asset failure diagnostics](e2e/DOX.md#fail-closed-browser-guard--eslint-rules), [single-attempt onboarding](e2e/DOX.md#first-boot-onboarding), [merge queue and matrix timing](e2e/DOX.md#ci-posture--graduation-criteria), [offline nightly review](e2e/DOX.md#offline-nightly-review), [service-worker warm reloads](e2e/DOX.md#the-rules-that-keep-the-suite-deterministic), and gated evidence.
- [UI primitives](src/lib/components/ui/DOX.md) define keyboard regions, focus behavior, [input descriptions](src/lib/components/ui/DOX.md#forms) and dialog contrast during entry. Mail rows keep their independent controls inside the gridcell.
- `src/lib/components/ui/AGENTS.md` — the setjoin UI primitive library (`src/lib/components/ui/`): Button, IconButton, Input, Select, Checkbox, Switch, Radio, Textarea, Tag, Badge, Avatar, Card, Tabs, SidebarItem, Menu, Tooltip, Resizer, SplitPane, Dialog, ConfirmDestructive, Toast/toast service, Spinner, ListSkeleton, Progress, EmptyState, Pagination, DateTimePicker, Table, Slider, plus helper modules (avatarHash, tag colors, table sort, pagination math, splitMath, datetime utils, tooltipPosition, toasts service). Token-only styling, scoped styles, Vitest tests.
- `src/lib/components/mail/` — M3 mail-kit presentational components: `MailRow` (3-line row + hover action cluster), `MailSidebar` (7 fixed views + tag tree), `MessageList` (threaded/flat list shell), `ReadingPane` (toolbar + body + inline reply), `MessageCard` (one collapsible conversation card; owns body render + attachment preview dialog), `SenderCard` (sender people-pane popover). Built on M1 primitives; emit intent via callbacks; receive all data via props.
