# Mail preferences

## Quick commands

[U13 Stage A (#991)](src/quick_commands.rs) runs in memory as
[`setjoin_user_settings::quick_commands`](../user-settings/src/lib.rs).
Supply the saved tenant, user and primary mailbox separately from current
personal member access. The [Webmail catalog](../../../../webmail/src/lib/stores/quickCommands.svelte.ts)
allows ten distinct pins. Missing preferences and reset use Compose then
Calendar. An empty order stays empty.

Moves swap visible neighbors and preserve hidden slots. The editor covers
overflow and returns a focus target. Refresh stale editors before editing.
Recheck current pins and grants on every activation, including overflow.
Compose requires Mail and a writable personal mailbox.

The module has no route, persistence or dispatch. Browser keyboard, narrow
screen and zoom behavior, sign-in persistence and Outlook Classic comparison
remain unverified.

## Account switch isolation

[U10 Stage A (#989)](../mailboxes/src/account_switch_guard.rs) runs in memory
in `setjoin-mailboxes`. A switch immediately retires the previous view. Only
the latest selection can activate with matching tenant, owner, generation,
mailbox, primary or alias sender, and folder. Check the original ticket and
fresh evidence together before showing results, reading or writing cache,
applying autocomplete, or sending. Logout permanently closes the guard.

Synthetic unit cases cover colliding IDs, late replies and logout. Client
integration, persistent cache removal and Outlook Classic comparison remain
unverified. This models session switching and imports no Outlook profiles.

## Organization templates (U02 Stage A #986)

[`setjoin_jmap::org_templates`](src/org_templates.rs) plans saves for a verified
organization editor. Insert and reply previews require live membership, a matching
draft owner and the current approved template revision from the caller's catalog.
Only generic fonts at 12–36 pt and solid black/white pairs are admitted.
Render the blocks as literal text in reading order. Plain text preserves their
contents with one LF between blocks and fails above 128 KiB.

The module performs no I/O, HTML rendering or stationery import. Existing
`EmailTemplate/*` handlers are unchanged. Synthetic unit tests cover the planner.
Outlook Classic comparison and assistive technology checks remain pending.

## Cross-terminal notifications and accessibility

The [A18 Stage A verifier](../jmap/src/notification_a11y.rs) (#984) lives in
`setjoin-jmap` after the mail crate rename (#252). For each reader in the
[Webmail matrix](../../../../webmail/DOX.md#cross-terminal-notifications-and-accessibility-984),
it checks nine zh/en/de paths for reading, sending and meeting responses,
including keyboard exit, focus, announcements, contrast and reflow at 200%.
Missing paths stay pending. A synthetic pass covers only that reader.

Share one in-memory guard per tenant, actor, mailbox and generation. Supply a
fresh scoped check with an increasing sequence on receive, reconnect and click.
Do Not Disturb suppresses alerts. Locked, shared or uncertain surfaces withhold
visual and spoken details. Up to 256 receipts suppress duplicates across devices.
Only the original terminal can open once with a fresh grant on a private surface.

[Unit tests](../jmap/src/notification_a11y/tests.rs) use synthetic data only.
Live delivery, second-device replay, revocation and isolated Outlook Classic
and Windows screen reader comparisons remain pending. No runtime wiring.

## Mail retention review

[A17 Stage A](../compliance/src/mail_retention_review.rs) (#983) runs in
`setjoin-compliance`. It compares observed mailbox state and the ordinary
recovery window with [retention and archive policies](../compliance/src/retention_label_cascade.rs)
and holds. An empty client view or elapsed deadline cannot prove destruction.

Direct global administrators need a Mail console permission for review.
Export separately requires `mail.export` and a current grant for each record
in one mailbox, active case and completed search. The verifier
checks ordered versions, sizes and SHA-256 against an independently committed
[export audit](../compliance/DOX.md#export) and original inventory. Keep the
receipt with the case. Log only counts, byte totals and error codes. Missing
or conflicting integrity evidence leaves the result uncertain and originals
untouched. [Synthetic tests](../compliance/src/mail_retention_review/tests.rs)
cover the in-memory checks. Live enforcement, receipt storage and isolated
Outlook Classic comparison remain unverified.

## Attachments and receipts

[A16 Stage A (#982)](../mail-security/src/attachment_receipt_guard.rs) lives in
`setjoin-mail-security`. For one message generation and recipient, `plan` checks
current access and scan results, decoded sizes, SHA-256, forwarded copies,
filenames and inline image bindings. Any denial withholds the entire preview.
The caller supplies the outer S/MIME verdict and authenticated reports.
Delivery and read requests never establish display. Recipient policy and consent
only determine eligibility for the existing receipt reducer.

[Synthetic unit tests](../mail-security/src/attachment_receipt_guard/tests.rs)
cover this offline plan. No runtime wiring or delivery. Isolated Outlook Classic
comparison with test certificates and inboxes remains unverified.

## Standard client mail

[A14 Stage A (#981)](src/standard_client_mail.rs) runs in memory under
[`setjoin-mailboxes`](../mailboxes/src/lib.rs). It checks effective IMAP,
POP3 and SMTP submission settings and compares one redacted operation across
independent copies of the same scoped synthetic sample. POP3 has no flag or
folder sync. Its delete count requires a committed QUIT. SMTP submission
and mailbox bounce retrieval are separate steps.

The IMAP reconnect case compares 2–8 clients per copy against the reference
flags, folder and subscription digest, counts and one owner Sent copy.
Authentication and quota failures require corrective action. An uncertain
commit requires reconciliation before retry. Missing evidence stays pending.
Live clients, server delivery and Outlook Classic comparison remain unverified.

Remote unit lane from `server/` runs
`cargo test --locked -p setjoin-mailboxes --lib standard_client_mail`.

## Mail follow-up tasks

Stage A (#979, A08) lives in [setjoin-jmap](../jmap/src/mail_task.rs), the
mail crate renamed in #252. One in-memory plan represents a single linked
task. Completion or cancellation clears its flag and reminder. The task and
calendar keep the deadline. Fresh task access governs the body, calendar
access gates the agenda, and only the owner with a live message ID and
matching received instant sees the reference.

The plan accepts titles up to 512 bytes and bodies up to 16 KiB. Initial
reminders may precede or equal the deadline. A snooze can pass it. Reconnects
reuse the plan and each task fires once per absolute microsecond timestamp.
[V020](../../../../sql/DOX.md#mail-tasks-and-reminders-v020) owns durable
delivery and reconciliation across multiple linked tasks.

Run the [synthetic tests](../jmap/src/mail_task/tests.rs) from `server/` with
`cargo test --locked -p setjoin-jmap --lib mail_task::`. Live integration,
second-device delivery and Outlook Classic comparison remain unverified.

## Server rule delivery

The [A07 Stage A planner (#978)](../rules/src/server_delivery.rs) belongs to
`setjoin-rules`. It orders up to 100 personal rules by priority and ID for
1–64 synthetic attempts in one tenant and mailbox. Literal ASCII subject
matches and exceptions determine categories, flags, read state and stops.
Review all client-only IDs, including disabled rules. Missing classification
blocks the plan. See the [migration contract](../rules/DOX.md#offline-a07-contract-checks).

Within a batch, exact retries preserve classification without another stored
forward, vacation reply or `rule.match` event. Audit details contain only
`rule_id`. Eligible new mail shares a 24-hour reply window per sender.
[Unit cases](../rules/src/server_delivery/tests.rs) mirror the
[synthetic fixture](../../../../sql/tests/rules_a07.pg). No runtime wiring,
persistence or delivery. Outlook Classic comparison remains unverified.

## Feature flags and external integrations

[`setjoin_platform::feature_flags`](src/feature_flags/mod.rs) (#913, W23 Stage A)
checks bounded, decoded snapshots in memory. Supply trusted tenant, actor,
session generation and current permissions. Dropping a review cancels it.

- [Switches](src/feature_flags/switches.rs) require a complete registry, separate
  stored and gateway values, and verify confirmed changes against readback.
- [Office](src/feature_flags/office.rs) keeps drafts editable, checks the saved
  revision and unexpired qualification, then verifies activation and routing.
- [Webhooks](src/feature_flags/webhooks.rs) bind requests to one console, guard
  creator-only changes and release successful secrets once. Reload after create
  to confirm status. Use synthetic data in the [unit tests](src/feature_flags/tests.rs).

This module adds no route, persistence, UI change or rollout.

## Webmail 15 Stage A (#905)

[webmail15](src/lib.rs) is a source module of [setjoin-user-settings](../user-settings/src/lib.rs).
It consumes decoded fixtures with positive tenant, user, mailbox and unique
editor session IDs. Supply current grants independently of the rows.
[Editor](src/editor.rs) retains cached rows and drafts across failed reads
and matches receipts by scope, sequence, operation, kind and target. Lists
hold up to 256 rows or 100 signatures. Name and alias upserts require a new
synthetic ID for a new key.

[Item checks](src/items.rs) separate flat rule editing from verified recovery,
preserve opaque programs, filter organizing previews and check signature HTML
against edited text. [Welcome mail](src/welcome.rs) checks locale and revision,
UTF-16 selections, inert previews, simulated receipts and measured control edges.
Only a matching save can clear edits. [Unit tests](src/tests.rs) use synthetic
data. No routes, database calls, browser measurements, rule execution or delivery.

## Rule Health cleanup

The [Stage A planner for #804](../rules/src/health/cleanup.rs) extends
[personal rule diagnostics](../rules/DOX.md#personal-rule-diagnostics) in
`setjoin-rules`. It proposes narrowing a High-Regret rule or excluding
protected messages, disabling or deleting a Dead rule, and reordering or
merging a Shadowed rule. Confirmation must match the live tenant, owner,
mailbox, revision, finding, blocker and action. Reloading a scoped dismissal
hides that rule's findings while preserving its stop. Plans are in memory
only. Storage, rule edits, HTTP and Webmail integration remain pending.

## Smart Rules agent bridge

[SR6 Stage A (#770)](../agent/src/mail/smart_rules.rs) lives in `setjoin_agent::mail`.
Supply fresh PolicyGate and `agent_access` decisions for the grant and primary
mailbox. `rules_list` and `rules_preview` require `mail:read`. Replay verifies
up to 1,000 eligible Inbox rows over 90 days. Each hiding match counts at
most once toward HURT, even when several protection reasons apply.

`rules_propose` requires `mail:act` and stages a single-use in-memory ticket
(`-32042`, URL mode). The owner reviews the exact conditions, actions and
counts over interactive HTTP. The planner accepts a flat conjunction of sender,
subject or attachment checks and archive, mute-thread or mark-read actions.
Approval rechecks policy and the 100-rule cap.
The caller owns unique action IDs and atomic claims.

The [advisor](../agent/src/mail/smart_rules/advisor.rs) uses [14-day grant
evidence](../agent/DOX.md#grant-review-evidence). Two distinct scope denials
or human rejections prompt review. Only unused scopes qualify for removal
after step-up and revision checks. [Unit tests](../agent/src/mail/smart_rules/tests.rs)
use fixed inputs. No routes, UI, storage or mutations are enabled.

## Shared mailbox offline access

[A13 Stage A #1015](../mailboxes/src/shared_offline.rs) runs in memory in
`setjoin-mailboxes`. Each message part needs a separate offline grant matching
the tenant, actor, device, mailbox and generation of the shared read. Reconnect
before either right expires or the approved interval since the last live check
ends. Offline opens never extend that interval.

The plan reports remaining seconds and local copy count. A denial closes the
entry and directs the host to hide and purge residual copies. Reconnect requires
a fresh check before display and separate approval of every unsent action.
The guard performs no deletion or submission. Runtime integration and isolated
Outlook Classic comparison remain unverified.

Remote verification from `server/` uses `cargo test --locked -p setjoin-mailboxes --lib shared_offline::tests`.

## Personal address book and calendar sync

[A15 Stage A (#1016)](src/personal_sync.rs) runs in memory as
`setjoin_calendar::personal_sync`. Local comparisons report display and export
differences separately for up to 64 contact groups, recurrence, one reminder
and the original named time zone. Ambiguous or nonexistent starts fail closed.

Supply a fresh scoped device grant and matching protocol for each sync operation.
Removal closes the enrollment session. Divergent stale edits and deletes require
review. A committed tombstone permanently blocks replacement of that item.

The caller owns grant lookup, enrollment rotation and durable state. Remote unit
lane from `server/` runs `cargo test --locked -p setjoin-calendar --lib personal_sync::`.
Live Outlook Classic, native client and server comparisons remain unverified.

## vCard exchange (U05 Stage A #1018)

[Calendar’s in-memory planner](../calendar/src/vcard_exchange.rs) checks one
tenant, mailbox, address book and contact. A public UID and selected name,
company, title, phone list and caller-verified photo reference round-trip
through the [contacts reader](../calendar/src/http/contacts_vcard.rs).
Chinese and English previews supply empty labels and photo descriptions.
Private notes stay out. Replacements and clears require per-field choices.

No uploads, image fetches, writes or delivery. Outlook Classic comparison
remains unverified. Focused lane from `server/` is
`cargo test --locked -p setjoin-calendar --lib vcard_exchange::tests`.

## Organization address maps

[U06 Stage A (#1019)](../calendar/src/org_address_map.rs) lives in
`setjoin-calendar`, the [Contacts owner](../calendar/DOX.md#contacts-slice-contacts-297).
The in-memory planner names the approved HTTPS host and discloses whether
it receives the selected postal address or coordinates. Open rechecks the
tenant, member, selection, approved template, connectivity and availability.
Change the selection ID on edits or reselection. Cancellation, offline use
and missing, disabled or unavailable services leave a valid address copyable.

Synthetic unit cases follow the [Webmail contract](../../../../webmail/DOX.md#organization-address-maps-1019).
Live policy, navigation, isolated provider calls and Outlook Classic comparison
remain unverified.

## Native My Day (U07 Stage A #1020)

[my_day](src/my_day.rs) runs in memory under [setjoin-jmap](../jmap/src/lib.rs).
Each day holds up to 256 ordered task IDs for one tenant, user and mailbox.
Reordering requires a permutation. Removal only changes membership. Completion
targets the original task and leaves status and timestamps to its native writer.
At the next local date in the user's IANA zone, open tasks carry forward in
order. Missing originals, mixed scopes and backward dates reject the plan.

The synthetic unit cases cover up to 4,096 input tasks and local midnight
across DST. No persistence, cloud dependency or Microsoft To Do sync claim.
Outlook Classic and separately authorized To Do comparisons remain unverified.

## Online archive (U12 Stage A, #1021)

[`setjoin_mailboxes::online_archive`](../mailboxes/src/online_archive.rs)
plans one owner-scoped search in the primary or an active, independent archive.
It checks the exact query (up to 512 bytes) and complete results (up to 256
distinct messages) before exposing a source and count. Refresh access on each
display, open and restore. Revocation or a changed binding discards cached
results. Restore requires the current revision and permission to copy to the
bound primary. Storage tiers and Archive tags cannot supply the archive entry.

Synthetic unit coverage only. UI, live search, writes and isolated Outlook
Classic and Exchange protocol comparison remain unverified.

## Protected mail (U14 Stage A #1022)

[`protected_mail_guard`](../mail-security/src/protected_mail_guard.rs) lives in
[`setjoin-mail-security`](../mail-security/DOX.md) and reuses its
[outbound preflight](../mail-security/src/exchange_smime_facade.rs).
A plan checks S/MIME or exact OME rights. Release requires a current grant
and verified output for the same tenant, actor, mailbox, message, input,
credential revision and operation. Preview, body, individual attachments and
export require separate grants. Do-Not-Forward blocks plaintext export.
Failures stop sending or leave ciphertext opaque.

Synthetic checks model provider evidence only. Live encryption, decryption,
delivery and isolated Outlook Classic comparison remain unverified.

## Classic incremental sync (A10 #1014)

[`setjoin_mailboxes::classic_sync`](src/classic_sync.rs) checks 13 observations
per isolated copy in memory. Server, Classic and Setjoin views must agree on
folder and message identities, read state and attachment digests. Classic keeps
its saved position during outages and catches up on reconnect. An expired
session cannot replay a send. Retries must preserve one receipt, submission
and delivery even after deletion. Positions are normalized within each copy.
[MAPI checkpoints](../../http-wire/DOX.md#mapi-ics-checkpoints) remain separate.

Compare independent copies of one synthetic sample and settings manifest.
Retain redacted steps, builds, client results and differences with the run.
Only approved direct Windows Classic observations can support a verdict.
Record profile changes separately from full cache downloads. Native comparison
remains pending. Remote unit filter in `server/` is
`cargo test --locked -p setjoin-mailboxes --lib classic_sync::tests`.

## Classic directory, delegation and calendar

The [A11 verifier](src/classic_directory_calendar.rs) (#1057, Stage A) builds
as `setjoin_mailboxes::classic_directory_calendar`. It checks two same-name
directory entries, shared folder access and one synthetic series with moved
and cancelled instances. The attendee exposes limited details and the room
or equipment exposes only free/busy. SendAs and SendOnBehalf require
per-attempt recipient `From` and `Sender` checks, then an old-session rejection
and confirmed non-delivery after revocation. A missing `GetUserAvailability`
operation must have a trace for the exact query. Nothing registers a service,
grants rights or sends mail.

[Unit tests](src/classic_directory_calendar_tests.rs) cover offline evidence
only. Approved isolated Windows Classic comparison remains pending. Record
direct access, profile reuse and cache redownload separately. IMAP, EWS alone
and proxy fallback cannot establish direct access.
