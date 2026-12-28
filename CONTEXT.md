# CONTEXT.md — setjoin domain language

Use these terms consistently. The [decision index](docs/README.md#decisions) explains the architecture and historical issue numbers. Follow the [program directory](docs/agents/PROGRAM_STATUS.md#first-core-ga) for the implementation status of a particular revision and the owning GitHub issues for acceptance.

## Product name

The company and product share the English name **setjoin** / **Setjoin** (/ˈsɛt dʒɔɪn/) and the Chinese name **合集集** (*Hé Jí Jí*). The user chose 合集集 as a playful nod to Microsoft. **集合** (*Jí Hé*) is the historical form. The primary domain is **setjoin.com**. Self-hosting customers handle their own ICP filings. There is no `.cn` domain.

The reverse domain **`com.setjoin`** is **frozen**: it is the root prefix every client identifier derives from — iOS/Android bundle IDs & package names (`com.setjoin.mail`, `com.setjoin.guard`), the iOS Keychain access group (`com.setjoin.shared`) and App Group (`group.com.setjoin.shared`), the JMAP capability URN prefix (`urn:setjoin:`), and the deep-link scheme (`setjoin://`). These are embedded in App Store records, Keychain, APNs topics, and installer GUIDs — changing them after first release forces an uninstall/reinstall (local cache loss).

- _Avoid_: the superseded codenames **Prism** (2025 dev codename), **Lumio** / **聚办**, and **Atlumio** / `atlumio.com` / `com.atlumio` (all retired 2026-05-31).

### 10-App Naming Table (Scheme B)

The English app family uses the `*Set` suffix. Formal Chinese names use the shorter prefix 合集. In the UI and sidebar, pair two-character labels (or `PDF`) with Microsoft Office/Fluent-style icons depicting the content. Never use a single Hanzi as a logo. See [ARCH-048](docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md).

| English (`*Set`) | Formal Chinese (Scheme B) | Normal UI / Sidebar label |
| --- | --- | --- |
| `MailSet` | 合集邮件 | 邮件 |
| `WordSet` | 合集文档 | 文档 |
| `GridSet` | 合集表格 | 表格 |
| `SlideSet` | 合集演示 | 演示 |
| `PdfSet` | 合集 PDF | PDF |
| `NoteSet` | 合集笔记 | 笔记 |
| `DriveSet` | 合集云盘 | 云盘 |
| `MeetSet` | 合集会议 | 会议 |
| `MigrateSet` | 合集迁移 | 迁移 |
| `FlowSet` | 合集流程 | 流程 |

## PdfSet

The suite's tenth app. P01 fails closed with three outcomes — `SafeEditable`, `ReadOnly` or `Rejected`. Only `SafeEditable` permits editing. Signed, encrypted, scripted, XFA and `/ObjStm` PDFs downgrade to `ReadOnly`. Saving a redacted copy requires a successful `audit` with zero faux redactions (covered content that remains recoverable).

## Envelope Encryption

An outer encryption layer around an already-signed PDF. Decryption restores the exact signed bytes, preserving the validity of the original signature.

## Delete-Protected Version

A Drive version tagged by its owner or a space admin to prevent deletion. Protection applies if **any** of the tag, Legal Hold or WORM is active. Clearing the tag cannot override either retention rule. Deleting the file removes only unprotected versions. Protected versions retain strong SHA-256 references tracked by [the blob reference manifest](config/blob-reference-manifest.json).

## Third-Party Sidecar App

An isolated, headless real app carrying **`MIT OR Apache-2.0` dual licensing (MIT required)** registered default-OFF in the [Office catalog](server/crates/domains/office/src/craft_sidecar_catalog.rs). Its dependency graph must contain zero account, cloud, GUI or HTTP-server crates. `Apache-2.0`-only, `AGPL-3.0-only` apps, and non-app repositories are excluded.

## ScheduledAction

A unit of work with a **deferred execution time** (`fire_at`) and a **declared kind** (`action_kind`), dispatched by a polling cron and run by a **kind-specific handler**. The thing modeled is *intent deferred to a future moment*, not a clock.

- _Avoid_: **timer** (a mechanism, not the thing modeled), **job** (overloaded), **cron entry**.
- Table: `scheduled_actions`. Audit trail: `scheduled_action_log` (append-only).
- Kinds (extensible, additive): `send` (scheduled + undo), `snooze`, `remind`, `dsn` (the bounce Delivery Status Notification — WAVE 9 relocated it out of the synchronous `outbound_queue` AFTER UPDATE trigger into this infra; `action_kind` has no CHECK so a new kind needs no column migration); future `ooo_toggle`, `digest`, `retention_sweep`.
- The **dispatcher** routes by `action_kind` and never inspects `payload`; **handlers** own their own failure contract and never inspect each other's payloads.
- Exactly-once: optimistic claim (`UPDATE … WHERE status='pending' RETURNING`) + `locked_until` for crash recovery + a per-kind dedup key for egress kinds.
- Spec: `retired-docs:superpowers/specs/2026-06-16-scheduled-actions-design.md`. Supersedes the "timer" framing in architecture-review candidate #3 / Track A6.

## Channel (chat)

A named, persistent chat conversation space with explicit **membership**. Two visibilities: **public** (discoverable by any org user — name/topic/member-count listable — and self-joinable; the default) and **private** (invite-only, undiscoverable). **Membership gates reading in all cases** — there is no "preview without joining"; visibility controls *discovery and joining*, never *content access*. A **DM / group DM** is a special channel whose identity *is* its exact member set (same set ⇒ same conversation; member set immutable).

- _Avoid_: **room** (Matrix connotation), **conversation** as the storage term (UI word only), **group** (collides with distribution groups).

## Chat-bound space

A **Drive space auto-provisioned per [[Channel (chat)]]** to hold that channel's file attachments (org-governed, never a personal space — the fix for Teams' orphan-on-offboarding flaw). Its membership is **derived** from the channel's membership (not mirrored), so file access follows channel membership live. It is a **governed, not a general-purpose, space**: no ad-hoc member grants, the owner column grants nothing, and its file nodes are **immutable via the Drive app** (a chat attachment is a point-in-time record, changed only through the chat message). Hidden from the Drive space list — reached only through chat. See [ADR DES-009](docs/adr/DES-009-chat-bound-drive-space-governance.md).

- _Avoid_: **channel folder** (it is a full space, not a folder), **shared drive** (M365 term with different semantics).

## Federated DM

A [[Channel (chat)]] `kind='dm'` row **bound to a peer org's domain and one remote identity** (`federated_peer_domain` + `federated_remote_id`): the local user is the channel's **sole member**; the remote party is **identity metadata, never a local account, member, or directory row** (no ghost users — the §4A "Model 1" posture). Inbound federated messages carry `author_id NULL` + `federated_sender_addr` (honest attribution for eDiscovery/retention: the record says who at which org, not a fake local user). Which orgs may federate at all is the **bilateral allow-list** (`federation_allowlist`, default-off, mutual opt-in, anchor-pinned per XEP-0178); delivery over the wire is exactly-once on a per-peer seq rail; the transport ack doubles as the XEP-0184 delivered tick.

- _Avoid_: **guest DM** (a guest is a provisioned local constraint, a federated party is never local), **external contact** (implies a directory row; federation deliberately creates none).

## Federated room

A [[Channel (chat)]] `kind='channel'` row spanning **N member orgs** on the **hub-per-room relay model**: exactly one org — the **hub** — owns the room's real channel and streams to every other member; every other member org holds a **spoke mirror** (its own local channel, live-mirrored, never a read-only cache). Distinct from [[Federated DM]] (two parties, no relay, no hub) — a room's `roomId` is `<uuid>@<hub domain>`, globally unique and self-describing. **Parked** describes a member the hub has stopped enqueueing to (backpressure only, when its unacked outbox backlog crosses the org-configured cap) — still a valid message origin, not removed. **Revoked** describes a member whose room-scope allow-list entry was withdrawn — a visible state, not a silent parking: the member leaves the roster and its mirror goes read-only with a banner, never a quiet loss. Residency (ADR [DES-012](docs/adr/DES-012-hub-relay-authority-and-room-residency.md)): each member org archives every message it accepted **while actively receiving** (join-forward from invite; parking and re-invite gaps are recorded, never silently dropped or backfilled) — the hub additionally holds the hub's record of every message it accepted and relayed. **Federated typing** (never "presence") rides the room the same way: ephemeral, non-attributed signals with no identity beyond room-scope routing, unarchived and excluded from 会话存档/eDiscovery by design — a distinct, lesser claim than presence (online/offline status), which C2 does not federate.

Disambiguate from **Meet's SFU room** ([ADR DES-011](docs/adr/DES-011-sfu-peripheral-reducers-are-authority.md)): that "room" is a LiveKit media session, unrelated to chat or federation. Also distinguish the **roster** (`federation_room_members`, ORG-level — which member organizations are in the room) from the **chat member list** (`chat_channel_members`, USER-level — which local users at each org can read that org's copy of the room).

- _Avoid_: **presence** for federated typing (product/compliance name is "federated typing" — no online/offline status crosses orgs), **anonymous** for typing frames (they are *non-attributed*: no identity is carried in the payload, but origin org + timing can still narrow who in a small room is typing), **room** alone without "federated"/"Meet SFU" qualifier (ambiguous between the two senses above), **full stream** / **authoritative** without the "while actively receiving" / "accepted and relayed" qualifier (falsified by parking + no-backfill — see DES-012).

## Pin (chat)

A **channel-scoped curation act**: an authorized member elevating a message to channel-official status. A pin is an **org record** — it travels with the [[Channel (chat)]] in compliance exports, and pinning/unpinning are auditable acts. Unpinning is **collective** (any authorized member may unpin anyone's pin — curation belongs to the channel, not the pinner).

- _Avoid_: **bookmark**, **favorite** (those are personal — see [[Saved message (chat)]]).

## Saved message (chat)

A **personal bookmark** on a chat message, visible only to the saving user. A save is a **user record** — it never appears in channel exports and carries no organizational meaning; it surfaces only in user-scoped discovery.

- _Avoid_: **pin** (a pin is an org-visible curation act — see [[Pin (chat)]]), **star** (legacy mail term).

## Org-default channel

A [[Channel (chat)]] every org member belongs to **by policy**. Membership is **system-maintained** — auto-joined at provisioning, backfilled when a channel is marked org-default — and **non-revocable by the member**: muting, not leaving, is the escape valve (the Slack #general / Teams org-wide / DingTalk 企业群 posture). Unmarking makes the channel ordinary again; existing memberships persist. The only exits: unmark the channel, or deactivate the user.

- _Avoid_: **mandatory channel** (membership is mandatory; reading is not), **broadcast channel** (that's a posting-permission concept, orthogonal).

## Meeting

A real-time media session (scheduled or ad-hoc) bound 1:1 to an SFU room, and optionally to a [[Channel (chat)]] for its text lane (a huddle binds the *origin* channel; a scheduled meeting gets a bound channel that **persists after the meeting ends** — meeting chat is a compliance record, not ephemera). Meetings are **org-open by design**: any authenticated org user may join or knock at an unlocked meeting (the Teams intra-org model); `locked` and the guest double-opt-in are the barriers. A meeting **ends**; it is never deleted — the row and its participant records persist.

- _Avoid_: **call** (UI word for the huddle affordance only), **room** (that's the SFU-side object a meeting is bound to, never the domain term).

## Knock (meeting)

A join **request** from someone without direct entry: always for a guest; for a member only when the meeting is locked. The **poll is the completion contract** (admitted → token; denied/expired → terminal) — pushes are a latency bonus, never the contract, so a knocker can never dead-end.

- _Avoid_: **lobby** as the request itself (the lobby is the host-side queue surface; the knock is the request).

## Meeting guest

A name-only, single-meeting external participant: media + reactions tier, **no chat** (guests have no user row; forging guest authorship into chat would poison the retention/eDiscovery rails). Double-opt-in (org `meet.guest_access` AND per-meeting `guestAllowed`); admitted through a [[Knock (meeting)]]; revocation is server-side **eviction**, never token expiry (see [ADR DES-011](docs/adr/DES-011-sfu-peripheral-reducers-are-authority.md)). Distinct from the future **guest account** (a provisioned constrained user) and from **federation** (org↔org).

- _Avoid_: **external user** (that's the guest-account concept), **anonymous** (display name is required and badged).

## Guest account

A **constrained external user inside our tenant**: a real, mailbox-less `users` row plus a `guest_accounts` satellite (invited by email, local credentials, time-boxed, profile-constrained, fail-closed). One of THREE external models — distinct from [[Meeting guest]] (model ③, ephemeral name-only) and from **federation** (model ①, org↔org). Members see guests badged **"External" / 外部** on every people surface (user-ratified 2026-07-18); the Meet lobby's 访客 wording stays reserved for meeting guests. A guest's authored content is archived/eDiscoverable exactly like a member's (real `author_id`); the guest accepts an archival/monitoring disclosure at invite-accept. Spec: `retired-docs:superpowers/specs/2026-07-18-guest-accounts-design.md`.

- _Avoid_: **guest** unqualified in UI copy (collides with the Meet lobby's 访客); **guest user** for model ③ (that's a [[Meeting guest]]).

## Reducer

A PL/pgSQL function that owns business logic. Rust handles protocols and orchestration. A mutating Reducer commits data, state bumps, audit and `pg_notify` together. [ARCH-031](docs/adr/ARCH-031-go-is-deleted.md) retained Reducers when Go was removed. [#780](https://github.com/setjoin/setjoin/issues/780) tracks the single `sql/reducers/` tree for authentication, threat and mail. See [runtime and release evidence](docs/agents/PROGRAM_STATUS.md#runtime-and-release-evidence) for the layout on each revision.
- _Avoid_: "service", "stored proc" (it's the architecture's load-bearing unit, not an incidental DB detail).

## Location / Snooze tag groups

`message_tags` enforces two **exclusive groups**: `location` ∈ {Inbox, Sent, Drafts, Trash, Spam} and `snooze` ∈ {Snoozed, Scheduled}. Archive = remove the `location` tag; All Mail = no Trash/Spam tag. A snooze is **two facts**: a `snooze`-group tag *and* a `ScheduledAction` (kind `snooze`) — two rows, two tables.

- **A folder is a tag, not a mailbox; `messages.mailbox_id` is immutable.** What IMAP/JMAP call a "folder" (Inbox/Sent/a custom label) is a `tags` row (`imap_expose=TRUE`); selecting/moving between folders is a `message_tags` swap (`transition_message_location`, `jmap_email` mailboxIds) — it **never** changes `messages.mailbox_id`. The `mailbox_id` is set at delivery and fixed for life: it is the **mailstore = tenant unit** (the RLS/ADR-003 currency), *not* the folder. So folder navigation is an **application predicate** (`tag_id`); the **security principal** (`mailbox_id`) is a separate, immutable axis. This is why a single immutable `mailbox_id` is the right RLS key and why `message_tags` (which has no `mailbox_id` column) derives its tenant from the underlying *message*, not its tag.

## Account scope (`parseAccountID`) / `p_mailbox_id`

The gateway resolves a JMAP `accountId` to the authenticated user's **own** mailbox and forbids cross-account access at that boundary. **`parseAccountID` returns the user's PRIMARY MAILBOX id, not their `users.id`** — and validates `accountId == (SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary)`. So a reducer's `p_account_id` **is a `mailbox_id`**. `mailboxes.id` and `mailboxes.user_id` are independent sequences that diverge for shared/resource/SCIM mailboxes; they only coincide for the very first user.

- **Canonical name: `p_mailbox_id`** (decided in [ADR-003](docs/adr/ARCH-003-account-scope-currency.md); `p_account_id` is retired). The account-slot argument is **always a `mailbox_id`** — one currency, no exceptions. Reducer ownership joins scope by the mailbox: `mailboxes.id = p_mailbox_id` (or `mailbox_id = p_mailbox_id`), **NEVER `mailboxes.user_id = p_…`**. A `user_id = <mailbox arg>` predicate is a type-confusion bug: in production it matches zero rows, silently breaking the feature (RSVP fails, the GAL returns empty, a destroy reports success but leaves the row).
- **Need the user or domain behind a mailbox? Call the resolver `account_scope(p_mailbox_id) → (mailbox_id, user_id, domain_id)`** — never hand-join `mailboxes` to derive them (it re-introduces the confusion and the `user_id IS NULL` shared-mailbox edge). `account_scope` owns that mapping in one tested place.
- **`p_viewer_id` is a different concept, not a different currency.** The shared-calendar *viewer* (`jmap_calendar_*_get_shared`) is keyed on the authenticated person (a `users.id`) because "who is looking" is genuinely not "which mailbox". It keeps a distinct name so it reads as deliberate. `send_read_receipt`, formerly user-keyed, **converts to `p_mailbox_id`** and resolves the sender via `account_scope` — so on **mailbox-domain** reducers the only user-keyed parameter is `p_viewer_id`. (Genuinely **user-scoped domains** — approvals per [ARCH-012 on approval principals](docs/adr/ARCH-012-approval-native-rls-user-principal.md), Drive spaces — key on `p_user_id` / the `app.current_user_id` RLS principal by design; that is a different domain, not a relaxation of this rule.) *(Until the ADR-003 rename wave runs — sequenced after the Track-A feature work — legacy `p_account_id` and the old `send_read_receipt` signature may still appear in the tree; the rule above is the target the rename converges on.)*
- **Rule (do not relax): shared calendar reducers get a new `getShared` path keyed off the authenticated viewer; `parseAccountID`'s same-mailbox guard is never relaxed.** Sharing is additive — an explicit ACL-checked read path — never a loosening of the identity guard. The wire term stays: `parseAccountID` and the Go `accountID` var keep their names (`accountId` is the correct JMAP word); the rename is only at the reducer seam.
- **pgTAP fixtures MUST use divergent `user_id != mailbox_id`** — create accounts via the `mk_account(label) → mailbox_id` / `mk_shared_mailbox(...)` helpers (disjoint id ranges), never hand-rolled coincident ids. Coincident ids mask this exact confusion class — a buggy `user_id = <mailbox arg>` predicate passes by accident. A suite **grep guard** fails on any such predicate (outside the `p_viewer_id` exception) and on any new `p_account_id` reducer parameter — the invariant is self-enforcing, not just documented.
- _Avoid_: "just pass the other user's `accountId`" — that's the exact bug the same-mailbox guard prevents; and "scope ownership by `user_id = <the mailbox arg>`" — that's the reducer-side version of the same confusion.

## Directory scope / identity resolution

A setjoin **deployment is one organization** (each client gets its own deployment; setjoin is **not** multi-tenant). **Domains and AD forests are mail-routing + AD-sync boundaries within the one org, not tenant boundaries.** So the directory/GAL is **org-wide** — `directory_tree`/`directory_members`/`directory_search`/`gal_search` span the whole deployment; scoping any of them by the caller's home `domain_id` is a bug that fragments one org.

A directory entry is a **person**: one identity with a **full address set** (`users.email` ∪ `aliases.email` ∪ `ad_upn`). A single **`resolve_identity(address) → person`** seam (lookup by any of those) is the matching key for the directory/GAL (search + return all addresses), federated login in **SP mode** (match an external IdP's assertion subject/UPN/alias before JIT-provisioning — never just the primary email), and mail (already alias-aware). **IdP mode** asserts the canonical person.
- **Resolve by the handle you have; never hand-roll the match.** A rule keyed on an **address** (the only handle is an email/UPN — e.g. a bounce's `from_addr`) resolves through **`resolve_identity`**; a rule keyed on a **mailbox or a message** (the handle is a `mailbox_id`, or a `message_id` that joins to one — e.g. a read-receipt's governing reader) resolves through **`account_scope`**, which never touches an address and is therefore alias-proof by construction. A raw `lower(addr)` match inside a rule is a **new twin of the predicate** — forbidden. Picking the wrong resolver (address-matching when you actually hold a mailbox, or vice-versa) re-introduces the alias-miss bug class ADR-004 fixed. Directory-sync address inputs are trimmed, ASCII-folded and stripped of a display name when they parse as a single RFC 5322 mailbox. Bare UPN and Kerberos principals retain the folded input. Provisioning and lookup must derive the same key. Extending folding to Unicode or IDN requires a writer-first migration. Archived V089 normalized stored email, alias and UPN values using whitespace trimming and ASCII folding. V317 retires its one-time SQL helper without updating those values.
- _Avoid_: treating a domain as a tenant; scoping the GAL by `u.domain_id`; matching a federated identity by primary email only (duplicates the user). See [ADR-004](docs/adr/ARCH-004-directory-org-scope.md).

## Dispatch privilege boundary (the cron worker's connection)

The ScheduledAction dispatcher and the outbound-queue drain run as **plain `plpgsql` reducers with no `SECURITY DEFINER` / `BYPASSRLS`** — they rely entirely on the **Rust cron worker's privileged connection** (`DB_WORKER_DSN`) for the access they need (same model as `drain_outbound_queue`, V068). **That connection IS the intentional privilege boundary for all dispatch operations.** Keeping the reducers definer-less means there is no privilege-escalation surface and the dispatch path is immediately legible.
- _Do not_ "fix" a dispatch reducer by adding `SECURITY DEFINER` to make a test pass or to grant it RLS bypass — that silently moves the privilege boundary off the worker connection and into the function body. If a test needs dispatcher privileges, run it through the worker connection, not by elevating the reducer. See `retired-docs:superpowers/specs/2026-06-16-scheduled-actions-design.md` §3.
- **Native-RLS amendment (decided 2026-06-19, native-rls-backstop B2):** when native RLS lands, the legitimately-cross-mailbox paths (the dispatcher, `deliver()`/inbound MTA delivery, journaling, admin reads) bypass FORCE'd RLS via a **dedicated `BYPASSRLS` *role*** that those connections use — **still the connection, not the reducer body**, as the boundary. The definer-less rule above is preserved: the escape is a role on the worker/delivery/admin *connection*, never a `SECURITY DEFINER` reducer. **Both SMTP paths run on the BYPASSRLS (worker) role** — corrected by the W4 audit (2026-06-20). *Delivery* (inbound `:25`) is cross-tenant by nature: `deliver()` resolves the recipient **server-side** and writes into THAT mailbox. *Submission* (`:587`, and JMAP `EmailSubmission/set`) is **also** cross-tenant: `send()` does local-recipient delivery — it calls `deliver()` into OTHER mailboxes (the option-1 fan-out), which a sender-pinned tenant GUC cannot satisfy (the WITH CHECK on the recipient row would deny it, 42501). The earlier "submission = tenant-scoped, runs on the app role under the tenant wrapper" framing was wrong: submission self-authenticates at the SMTP AUTH layer and `send()` self-authorizes the sender (send-as/delegation gates) *before* any write, so it needs no tenant GUC. send()/deliver() already explicitly scope every user-data read by the auth-resolved mailbox (R1/R4), so dropping the RLS backstop on the bypass pool opens no hole inside them. See `retired-docs:superpowers/plans/archive/2026-06-18-native-rls-backstop.md` (W4).

## User-parameterized bypass (the recall risk class)

Existing bypass paths (dispatcher, `deliver()`, journaling, admin reads) are all **system/worker-triggered with a scope the user does not control** — the connection runs only trusted tasks, so "the connection is trusted" is sufficient. **Recall is different: it is the first end-user-driven action that writes mailboxes the caller doesn't own, parameterized by user input (the message to recall).** That is a distinct, higher-risk class. For it, "the connection is privileged" is *not* enough — the authorization must be **internalized into the write predicate** so the statement is structurally incapable of overreach, not gated by a skippable/raceable pre-check. Concretely: the bypass `UPDATE`/reducer pins its `WHERE` to the **authenticated sender's identity** (recall touches only copies of a message the caller provably sent — a sent copy exists in `p_recaller_mailbox_id`), so even on the BYPASSRLS connection, even if the server pre-gate is bypassed or has a TOCTOU, the write can only reach "messages I sent." Cross-tenant writes stay on the **visible** BYPASSRLS role (never smuggled onto the tenant-facing app pool by setting a foreign GUC — that is impersonation, which RLS does *not* catch: RLS verifies scope-consistency, never the authorization to choose that scope). Audit is **forensics, not control**; prefer a soft/recoverable effect (recall → Trash tag + a visible stub) over a silent hard delete.
- _Avoid_: treating a user-parameterized bypass like a worker bypass ("the connection is trusted, so the raw cross-mailbox `UPDATE` is fine"); relying on an app-code pre-check as the sole gate when the write itself could be reached another way; "impersonating" each recipient by setting the app-role GUC to a foreign mailbox to make the write look RLS-policed. See `retired-docs:superpowers/plans/archive/2026-06-18-native-rls-backstop.md` fork 4.

## Send failure classification

A send attempt fails either **transient** (retry) or **permanent** (terminal, no retry). The distinction is load-bearing and must live in an **explicit, named classifier with tests** — never ad-hoc inference, or it drifts. Examples: SMTP **421** / connection timeout → transient; SMTP **550** (bad recipient) / a `BZ` validation error → permanent. See `retired-docs:superpowers/specs/2026-06-16-scheduled-actions-design.md` §5.
- _Avoid_: treating all failures as retryable (double-sends) or all as terminal (drops a recoverable send).

## Sound guard vs cheap guard

A guard must hold in the ways that *matter*, not merely pass "better than nothing." For each guard, ask precisely what bypasses it — and where the **sound** form costs about the same as the **cheap** form, take the sound one:
- a **grep** misses variable-laundered writes (`x := u.UPN; bind(x)`), a newly-added address-like field, and query-builder paths → a **compile-time newtype** (only `CanonicalizeAddress` mints a `CanonicalAddress`; a raw string fails to *compile* at every write site, enumerated or not) cannot be bypassed.
- a **count-floor** passes a *partial* load where one reducer silently fails above the floor → assert **expected-set ⊆ actual** (the manifest exists: it's the `reducers/*.sql` function names).
- a **golden-capture** test that asserts what the code *emits* passes by construction and catches nothing → anchor the oracle to the **external spec** (the RFC clause + a citing comment) so it fails on drift-*from-spec*, not merely on output-change. (The author-fiat-test class: V089 corpus, the calendar byte-proof. The scope-agreement `mintedScope` USED to be in this class — its oracle was a hand-copied fiction of the mint query — but is now single-sourced through `shared/permissions.MintDomainScope` (the issuer's real code path), so deleting the mint's `expires_at` clause turns it red; the cure for that class is to make the oracle *be* the code under test, not a copy of it.)
- _Avoid_: shipping the cheap form where the sound form is available at similar cost — it builds a layer that *looks* like enforcement but is bypassable exactly where it matters (partial load, laundered write, code-drift-that-isn't-a-change). Generalizes ARCH-006's positive-guard posture.
- _Sequencing is part of the decision, not just the "what."_ A guard/fix with an ordering dependency (e.g. an input-canonical-vs-*stored* match that's only safe *after* the writer/backfill is canonical) must state *when* it lands, or it trades one bug for another on the path nobody's watching.

## State invariant vs transition invariant

A data rule is either a property of **one row's state** — true of the row in isolation (e.g. `used_bytes ≥ 0`, an enum membership, a NOT-NULL pair) — or a property of a **transition between states** — only meaningful across a change (e.g. `used_bytes ≤ quota_bytes`, which an admin legitimately violates by *lowering* a quota under current usage, and which reconciliation overwrites). A `CHECK` constraint enforces only the former: it fires on every row unconditionally, so pointing it at a transition rule rejects legitimate states. **State invariants → `CHECK` (free, un-bypassable). Transition invariants → the reducer/trigger that owns the transition.** Floors and non-negativity are state invariants (take the CHECK); ceilings and quotas are transition invariants (keep them in the reducer that already guards the increment).
- _Avoid_: "add a CHECK for every invariant" — a ceiling CHECK rejects the admin-oversubscribe and reconciliation-overwrite states that are legitimately over the line. Ask first: am I protecting one row's state, or a transition? Only the first is a CHECK.

## Schema artifact vs schema authority

[ARCH-002](docs/adr/ARCH-002-shared-db-architecture.md) places authentication and mail in one database. Both reference `users`, so migrations have to respect one dependency graph. The schema artifact comprises the baseline and forward migrations. Schema authority determines who reviews and owns changes to each table.

The [single-maintainer decision of 2026-06-18](docs/adr/ARCH-007-schema-baseline-collapse.md) assigns both to one owner. If independent teams form, use module ownership and joint review for shared tables within the same ordered artifact. Two delivery steps remain distinct. [#780](https://github.com/setjoin/setjoin/issues/780) unifies the source directories. [#771](https://github.com/setjoin/setjoin/issues/771) separately verifies and collapses the final pre-GA baseline.
- _The same move as predicate-vs-projection._ Merging a shared artifact must not silently transfer ownership of its parts — but neither should you split ownership that has only one owner.
- _Avoid_: "one baseline ⇒ one tree owns all migrations" (smuggles authority into an artifact decision); paying the per-module-authority cost (CODEOWNERS, split dirs, timestamp versions) when there is only one maintainer.

## Package/OCI upgrade and recovery evidence

[ARCH-042](docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) sets the target for named Debian/RPM packages, signed offline bundles and OCI images. [#778](https://github.com/setjoin/setjoin/issues/778) owns updater retirement and release-owner verification. Check [runtime and release evidence](docs/agents/PROGRAM_STATUS.md#runtime-and-release-evidence) before applying a procedure to a particular revision.

On the single-node package path, `setjoinctl` and package hooks orchestrate migrations through `mailctl` with `DB_OWNER_DSN`. `setjoind` verifies the exact schema at startup and fails closed on mismatch. For online upgrades, `setjoind.socket` retains listeners through a restart. The handoff must support `READY=1`, `STOPPING=1` and a 30-second drain with zero refused connections. `AUTO_RESTART_ON_UPGRADE=false` stages activation for a maintenance window. Flagged major or destructive changes require a verified recovery point less than 24 hours old before stopping the service. The Admin Portal displays read-only version and advisory status.

- **Recovery point created** means the application-level `mailctl backup` (`setjoin-backup`) database dump, blob/config manifest, and required protected-config evidence completed their declared integrity checks. It does not mean a restore has been proven.
- **Restore proven** records a separate, bounded isolated restore drill and its evidence timestamp. The UI must not collapse it into "backup succeeded."
- **Platform snapshot** means an external Proxmox/VMware/cloud or host LVM/ZFS/Btrfs snapshot. Unless an explicit provider integration can query and validate its state, Setjoin records only operator attestation and never claims the snapshot is verified.
- _Avoid_: Web-Portal-triggered root binary updaters (`setjoin-updater`, `upgrade_intent_*`), treating unsynchronized hypervisor DB VM snapshot rollback as recoverable via client raw-MIME re-ingestion (`mail_recovery_*`), self-migrating `setjoind` startup, or calling an inaccessible hypervisor snapshot "verified."

## Community and Enterprise release channels

Under [ARCH-042](docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md), **Community** and **Enterprise** share one signed release lineage with named versions such as `2027.1.0`, a common customer-data format and one codebase. The release policy gives Community the latest signed release after automated gates pass. Enterprise receives soaked/certified releases, signed offline mirrors, LTS security backports, and contracted support without an unnamed 90-day drift cliff or multi-epoch automatic bridge solver. Critical security fixes are never intentionally withheld from Community. Switching eligibility never requires reinstalling or migrating customer content. Entitlement expiry must never stop mail delivery, login, ordinary data access, export, or restore, and never delete customer data.
- _Avoid_: using authentication JWT signing keys for commercial entitlement; making Community artifacts unsigned; unnamed rolling-only versionless artifacts with 90-day support cliffs; or remotely disabling an expired on-premise deployment.

## KeySet / signing keystore (token signing currency)

First-party tokens (access/refresh/MFA/reset/impersonation) are signed through **one seam** — `JWTProvider.sign()` — and verified through **one seam** — `JWTProvider.Validate()`. The signing key is **asymmetric (ES256, P-256)**, held in a **DB-backed encrypted keystore** (`signing_keys`: kid, alg, public_jwk, private_key_enc, status ∈ active/retiring/retired), and the public keys are published by `kid` in a **first-party JWKS** the resource server (the mailserver gateway) verifies against — **no shared secret**. A `kid` binds to exactly one `alg` (RFC 8725); the gateway trusts only the configured JWKS URL (no `jku`/`x5u`). The **`KeySet`** module owns generate/load, the active signer, the kid→public-key verifier map, JWKS marshaling, and rotation.
- _The migration invariant_: the gateway **dual-verifies** (HS256 legacy secret **and** ES256 via JWKS) during rollout; issuance flips to ES256 only after the gateway can verify it; HS256 acceptance is removed only after one access-token lifetime drains. Never a flag day.
- _Avoid_: giving a resource server the symmetric `JWT_SECRET` so it can verify (that hands it minting power); matching a token by a public key used as an HMAC secret (alg confusion); trusting a `kid`/`jku` from the token header. See [ADR-005](docs/adr/ARCH-005-asymmetric-jwt-jwks.md).

## Latent vs live defect

A defect reachable only through a **transient or unreachable path** — a route A→B transition window, an unwired frame, a branch no user action hits — is **latent**, not **live**. Name it as latent: it still justifies a fix (it bites the moment the path becomes reachable, or it blocks dependent work), but **not** with the urgency of a defect users hit today. **Verify reachability before claiming a "live bug"**: are the colliding consumers actually mounted at the same instant? does the frame render? does any action reach the branch? (The webmail push singleton's inbox↔calendar callback-drop is real but **latent** — the split-view dock is an unwired M2 frame, so inbox is the sole live push registrant; the collision is reachable only on a route transition. The fix — a multi-listener hub — is still required, as Phase 0 of `wire-task-contact-push-reactivity`, because it unblocks Task/Contact consumers and closes the transition window.)
- _Avoid_: overclaiming urgency ("a live two-pane bug") for a latent collision — it costs reviewer trust, and the honest justification (unblocks dependent work + closes a transition window) is load-bearing on its own.

## Layered containment for untrusted HTML

Rendering untrusted email HTML (a reading pane, a quarantine preview) needs **three independent layers**, each covering the others' blind spots: **markup** — client `sanitizeHTML` (DOMPurify) strips scripts/handlers/`javascript:`; **scripts** — the iframe `sandbox=""` (with `srcdoc`, never a navigable `src`) contains anything sanitize missed; **resources** — a CSP (`default-src 'none'`) blocks resource loads (incl. CSS-triggered fetches). Close the directives that **don't** fall back to `default-src` — `base-uri`, `form-action` — explicitly; and know the delivery gotcha: a `<meta>`/srcdoc CSP silently *ignores* `frame-ancestors`/`sandbox`/`report-uri` (deliver via a response **header** when the content is served from an endpoint; for an inline `srcdoc`, `<meta>` is forced and `frame-ancestors` is a parent-page concern instead). Blocking `data:` images is a **decoder-surface / don't-render-the-lure** call, not a beacon one (`data:` issues no request). A single barrier that is **silently the sole defense on a routine action** is fragile; layer it, and **pin each layer** (a dropped `sandbox` or a `srcdoc`→`src` swap renders identically and fails only on a malicious message — exactly what grep/review miss). **Quarantine is suspected-malicious mail**, so its preview must also block **resource loads**: `sandbox=""` stops scripts but not `<img src>`, and sanitizers keep images by default, so opening a quarantined phish auto-fires its **tracking beacons** (confirming a live, monitored address) — only the resource layer (CSP) closes that, and the XSS framing alone misses it. Quarantine **stores raw bytes** (forensic fidelity) and **sanitizes at render**, never mutating stored content server-side; the "see the exact payload" need is met by **escaped text in a `<pre>`**, not a raw render (text shows the real `<script>`, encoding tricks, true URLs a render hides). A server-side tag **blocklist** that string-replaces is **false safety** — *delete* it (don't trust it; don't replace it with a server sanitizer that corrupts the record). **But when the thing you're tightening (a render, an endpoint) is *also* the de-facto byte/inspection path, the inspection need does not vanish with it** — verify a replacement exists (a download, or an inert escaped-text view), or **bank one in the same change**; never delete the only byte path on an unverified "loses nothing." That vacuum is exactly what gets filled later by someone re-adding the unsafe path, re-opening the hole you closed. (Sanitizing the admin quarantine render removed the sole way to see raw bytes → bank an escaped-text "view source" in the same PR; the full `.eml` download is the forensic upgrade.)
- _Avoid_: one barrier doing silent double duty; trusting a server tag-blocklist; adding an unsanitized *render* path for "forensics" when escaped text is safer and more useful; deleting a render/endpoint that doubles as the byte path without confirming or banking a replacement; applying quarantine's resource-blocking CSP to normal mail (legitimate newsletters carry remote images — that's a separate user "block remote images" setting).

## Measured duplication vs assumed duplication

Before extracting a "shared" abstraction from N call sites, **measure the actual overlap** — don't trust a "~70% is copy-pasted" eyeball. Count the **byte-identical** surface vs the divergent bodies. *One* instance is not a pattern (*one adapter = a hypothetical seam*); superficially-similar code with divergent bodies (different form fields, a two-phase save, array validation) yields a **shallow** factory that *moves* complexity into per-call callbacks rather than concentrating it — failing the deletion test. Extract only the surface that is genuinely identical, at the layer where it actually repeats (often the components, not the already-thin stores). (The PIM "collection-store factory": claimed ~70% shared lifecycle; measured ~12 identical lines, everything else intrinsically divergent → [ADR-009](docs/adr/ARCH-009-no-pim-collection-store-factory.md), no factory.)
- _Avoid_: DRY-ing on a narrative ("these three look the same") instead of a measurement; pointing the abstraction at the wrong layer (a "store factory" when the stores are already thin and the repeat lives in the components).

---

## Architecture vocabulary (for deepening reviews)

- **Module** = interface + implementation. **Interface** = everything a caller must know. **Depth** = much behaviour behind a small interface (good). **Shallow** = interface ≈ implementation (bad). **Seam** = where an interface lives. **Adapter** = a concrete thing satisfying a seam. **Locality** = change/bugs/knowledge concentrated in one place.
- **Deletion test**: if a module vanished, does complexity disappear (pass-through) or reappear across N callers (earns its keep)?

## Drive — space, node capability, classification, chunk/manifest, export grant (2026-08-03)

- **Space** — Drive's storage, policy, audit, and isolation unit. Existing membership (`manager`/`editor`/`viewer`) is the ordinary-space root/default grant source; node capabilities may narrow or extend access below it. RLS keys on the **user principal** `app.current_user_id` (the [ARCH-012 on approval principals](docs/adr/ARCH-012-approval-native-rls-user-principal.md) precedent — Drive data is user-scoped, not mailbox-scoped, so the ADR-003 `p_mailbox_id` currency does not apply).
- **Node capability / grant / inheritance break** — a capability is one typed action fact (`traverse`, `list_children`, `read_metadata`, `preview`, `download`, `create_child`, `modify_content`, `rename`, `move`, `delete`, `manage_acl`, or `view_audit`). A grant binds a stable Setjoin user/group principal to a node with `self|children|subtree` propagation and optional time/use bounds. An inheritance break stops ordinary inherited grants; node-local grants and the minimum traverse-only ancestor projection still apply. There is no arbitrary ordered deny rule in the first release.
- **Path-only ancestor** — a node synthesized with `traverse` only so a principal can reach a deeper grant. It reveals that exact ancestor's identity/name but never permits sibling enumeration. “Can traverse A/B to C” does not mean “can list A or B.”
- **Effective access** — the database-owned intersection of source/binding eligibility, root/direct/group grants and inheritance, node/operation preconditions, classification/export/retention/WORM policy, and Guest/app/device entitlement. An outer policy may narrow but never widen a grant. Web/native capability projection is an affordance; reducers remain authoritative.
- **Classification** is ONE monotonic axis: `regular → secure → gxp`, upgrade-only, never downgraded. Not three independent knobs. "Secure space" = classification `secure` (client-side SQLCipher vault sync, in-app render only, no plaintext on endpoint disk). "**Compliance mode**" / "gxp space" = classification `gxp` = everything `secure` implies PLUS WORM/Object-Lock, retention, approval-gated export/share, audit-all. `feature.drive` gates Drive; `feature.drive_compliance` gates only creating/upgrading to `gxp`.
- **Node / version / manifest / chunk** — a node is a tree entry (folder or file); a file's history is a metadata-only version DAG (concurrent writes yield a **conflict branch** (`drive_file_branches`), never last-writer-wins; a sibling file (**Keep-Both Copy**) is created only on explicit `keep_both` resolution or non-branch desktop mirror projection); a version's bytes are an ordered **manifest** of content-addressed **chunks** (fixed 4 MiB in v1). **Dedup scope**: regular spaces share one global pool (`'g'`); secure/gxp chunks are per-space (`'s<space_id>'`) — no cross-boundary existence signal.
- **Export grant** — a single-use, TTL'd, token-hash record minted only by policy short-circuit or approval-apply; the ONLY path by which bytes leave a secure/gxp space (download/print).
- **Approval-as-e-signature** — the Part-11 e-signature record IS the existing `approval_requests` row plus the space's chained audit rows; no new signature mechanism. Product copy says **"Part-11-CAPABLE"**, never "compliant" (customer runs IQ/OQ/PQ).
- **Scope-containment for mirror tokens** — a native-client token minted with a non-empty `Scp` (the Drive P1 native-token bridge) is a **mirror credential** for the one HTTP surface it names, never a full-session credential. REST applies **path-prefix** containment (`chain.AuthenticateRequest` — reject unless the request path is under `/`+`Scp`); the WS/SSE **push** channels **blanket-reject** any non-empty `Scp` (no push surface is scoped). Both go through a **named acceptance seam** (`AuthenticateRequest` / `AuthenticatePushToken`), never a leaked `JWT().Validate()` — the push seam also holds the `Type==access` guard, so a refresh token can't open a stream. Machine-checked by `scripts/check-scope-containment.sh` + `TestAuthenticatePushToken_Guards`.
- _Avoid_: treating space membership as a bypass around node capabilities; treating `traverse` as list/read authority; using email/UPN/DN/display name as an ACL principal; “WORM space” as a synonym for gxp (WORM is one gxp control among several); calling the server store a “vault” (the **vault** is the client-side SQLCipher store keyed per ARCH-016 Model M; the server side is chunks + manifests).
- Drive side-panels own their own server read (self-fetch, e.g. MembersSheet/FolderAdminsSheet); DriveApp owns layout + routing, not panel state.

## Chat records lifecycle — retention ceiling vs WORM floor, legal hold, chain notary (Chat A4a, 2026-07-13)

- **Retention (chat)** is the SAME field name (`chat_channels.retention_days`)
  meaning **two opposite things** depending on [[Channel (chat)]] classification —
  never conflate them in copy or code comments. On a **regular** channel it is a
  **destroy ceiling**: the nightly purge sweep permanently deletes messages
  older than it. On a **gxp** channel it is a **WORM keep-floor**: messages
  are immutable (cannot be edited or deleted) for at least that long, and the
  purge sweep never touches the channel at all. "Retain for N days" / 保留 N
  天 / 保存期限 is banned as a REGULAR-channel label — the CN compliance
  reading of 保存期限 is a mandatory floor, the exact opposite of a destroy
  ceiling, and this mistranslation destroys customer data.
- **gxp channel (chat)** = a [[Channel (chat)]] upgraded (never downgraded)
  to WORM/compliance classification — the chat sibling of Drive's
  `classification='gxp'`. Never rendered as "gxp" in any UI string (a pharma
  term inherited from Drive); the product word is "Records (WORM)" / 合规存证
  （不可篡改）.
- **Legal hold (chat) beats retention/WORM by construction** — a BEFORE
  DELETE trigger (`trg_chat_message_hold`), not a query predicate that could
  be forgotten in one read path. The single-homed predicate `chat_hold_active`
  is the only thing the trigger, the purge sweep, and the admin channel list
  ever call — since A4b it has TWO arms: the A4a per-channel boolean and
  active [[Case hold (chat)]] coverage. **One matter per channel** is the
  BOOLEAN arm's law only: a second, different matter cannot be set on an
  already-held channel (rejected, not silently overwritten); a release is
  **reason-scoped** (releasing one matter can never drop another). Case
  holds layer freely — many cases may hold one channel as separate rows.
  A held channel must be **invisible as held to the custodians it targets**
  (tipping-off) — the audit chain, `legalHold` state, and case-hold state
  are never projected to an end user, only to compliance admins.
- **Chain-head notary** — a single row a nightly audit-chain anchor writes to
  a SEPARATE, already-append-only HMAC chain (`admin_audit_log`), recording
  the CURRENT head `(id, checksum)` of every per-conversation chain it just
  digested. A pure hash chain detects forgery/edits/mid-chain deletion but
  not a contiguous TAIL truncation (the surviving prefix still verifies) —
  the notary closes exactly that gap: the next anchor refuses to re-anchor a
  channel whose live head is below/differs from its notarized floor, and a
  verifier reports it as truncation, never a silent pass.
- **`destroyedElems`** — the per-id digest elements (`id:author_id:epoch:
  sha256(original_body)`) a purge act carries for every record it destroys,
  so an audit-chain verifier can RECONCILE an anchor spanning a lawfully
  purged range to a hard TRUE instead of excusing a permanent mismatch (the
  "was a purge involved?" escape hatch this design deliberately does NOT
  have — that would make lawful destruction and tampering indistinguishable).
  It proves WHICH records were destroyed; it never lets anyone reconstruct
  destroyed content, and it cannot prove a negative ("this record was never
  destroyed") about content that never existed.
- _Avoid_: "retain for N days" as a regular-channel label (see above);
  "gxp" in any user-facing string; a hold-visibility exception for the
  custodian "so they know why they can't delete something" (tipping-off);
  a purge "excuse" field instead of a reconciling digest.

## Chat oversight — case hold, record floor, the read/destroy SoD split (Chat A4b, 2026-07-15)

- **Case hold (chat)** — a durable hold row (`chat_case_holds`) belonging to
  exactly ONE `ediscovery_cases` matter, scoped to a custodian (user) or a
  channel. Coverage is **materialized** (memberships ∪ channels the
  custodian ever authored in — pre-hold departures covered), **grown** by a
  join trigger, and **NEVER pruned on leave** (leave-can't-expose: a
  custodian leaving a channel must not lift its protection). Release is
  case-scoped by construction — a hold row belongs to one case, so releasing
  it can never drop another case's coverage (the reason-string workaround the
  boolean arm needed is dissolved).
- **Record floor** — the honest framing of `last_purged_seq` + the purge
  acts' id-ranges on every eDiscovery reader/export surface: "this channel's
  record begins above a purge floor." Never a replayable cursor (`seq` is
  re-stamped on edit), and never a negative proof — the record proves what
  the `destroyedElems` leaves say and nothing more; it cannot prove a
  specific held message was NOT destroyed. The disclaimer sentence is
  verbatim in console i18n AND the export manifest.
- **The read/destroy SoD split** — `chat.ediscovery` (search/read/export
  every employee's chat — the most privileged read in the product) is its
  own sensitive permission, deliberately NOT fused into
  `chat.compliance_manage` ("may destroy" ≠ "may read") and NOT granted via
  `compliance.write` (which would silently grant chat-content read to every
  existing holder the day the toggle flips).
- _Avoid_: presenting `last_purged_seq` as a cursor; any "proves X was not
  destroyed" claim; a member-read policy on any hold/oversight table (the
  tables are FORCE-RLS deny-all — tipping-off); reusing `compliance.write`
  for chat-content read.

## Offline vault / biometric unlock (ARCH-016, 2026-07-08)
- **Offline vault key** — the random 32-byte key that encrypts the local SQLCipher mail cache. Held WRAPPED in the OS keystore/TPM (Model M), NOT derived from a user passphrase. Distinct from the account password.
- **Account password / login** — the credential (or WebAuthn/Kerberos SSO) that authenticates to the mail server. The auth subsystem of `setjoind` handles login and self-service password reset. The offline vault key is separate.
- **Device-unlock tier** — offline key released automatically while the OS user is logged in / device unlocked (Outlook-style, default, no prompt).
- **Biometric app-lock tier** — offline key gated behind a biometric gesture (opt-in; `feature.biometric_unlock`).
- **Vault passphrase** — DEPRECATED; Model M has no user passphrase anywhere on the client. guard-core's `self.key` (the single key behind TOTP seeds, the ECDH push key, AND the offline store key) is now **born random and held wrapped in the OS keystore** (`new_with_keystore()`), not derived from a passphrase. An optional passphrase tier is a future add for zero-knowledge customers, not the default.

## Subsystem (setjoind)

A selectable runtime unit of the unified `setjoind` server binary (`--subsystems=...`, default `all`). The four coarse subsystems are **`http`** (webmail/JMAP/DAV/Drive/Chat/Meet/Admin HTTP surface), **`auth`** (identity/IdP/OIDC/SAML/MFA/SCIM routes and JWT signing-key custody), **`protocols`** (SMTP, IMAP, LDAP, and Federation listeners), and **`workers`** (background cron, outbox, and drain execution). `mailctl` and optional `asrbotd` remain separate binaries under [ARCH-037](docs/adr/ARCH-037-setjoind-modular-monolith-topology.md). [#759](https://github.com/setjoin/setjoin/issues/759) owns retirement of the split launchers. Check [runtime and release evidence](docs/agents/PROGRAM_STATUS.md#runtime-and-release-evidence) for a specific build.

- _Avoid_: **role** (collides with RBAC `admin_roles`, `role_groups`, and `mailbox_roles`), **service** or **microservice** (implies separate deployments by default).

## PolicyGate

The single fail-closed request and connection admission seam across all interactive protocols (`HTTP`, `JMAP`, `DAV`, `WS`/`SSE`, `IMAP`, `SMTP` submission, `LDAP`, `Agent`), parameterized by `ProtocolSurface`. Evaluates all cross-cutting outer caps — session revocation/CAE, Conditional Access, Device Trust, Guest constraints, app entitlements, and live admin JIT/SoD — before any domain code runs; no domain ACL may ever widen an outer cap.

- _Avoid_: per-listener ad-hoc auth checks, **ReBAC** for outer session/device/conditional-access caps.

## ScopedTx (capability transactions)

The four unforgeable transaction capability types minted at the `authz`/`setjoind` seam so domain modules never hold a raw database pool: **`MailboxTx<ReadOnly | ReadWrite>`** (target `app.current_mailbox_id` + acting `app.current_user_id`, covering owned and grant-verified delegated/shared mailboxes), **`UserTx`** (`app.current_user_id` for mailbox-less domains and guests), **`AdminReadTx` / `AdminWriteTx`** (live governed roles + org/OU/domain scope reach, with compile-time mandatory `AuditEvent` on `AdminWriteTx` commits and sensitive eDiscovery/content reads), and **`WorkerTx`** (`DB_WORKER_DSN` `BYPASSRLS`, unreachable from HTTP handlers).

- _Avoid_: passing raw pools to domain handlers, **generic `DB` handle**.

## SyncWakeup

A content-free, scope-keyed realtime notification (`{scopeKind, scopeId, seq}`) emitted once per mutated scope (`mailbox`, `space`, `channel`) and fanned out to authorized subscribers by `setjoind`'s in-process push hub. Strictly a latency hint — never carries entity bodies or replaces durable delta pulls. Paired with a `user:<id>` `scope_revoked` event that detaches hub subscriptions and triggers immediate local cache purge on access loss.

- _Avoid_: carrying message/document payloads over `pg_notify`, per-member write-transaction fan-out loops.

## SyncCoordinator

The single thin, always-on TypeScript delta-sync substrate shared by online webmail (in-memory stores) and Electron desktop ([ARCH-012 on offline-core](docs/adr/ARCH-012-offline-core-app-agnostic-store.md), SQLCipher stores). Multiplexes one WS/SSE connection across subscribed scopes, applies server-returned `created`/`updated`/`destroyed` IDs and revocation reconciles as pure cache coordination (never re-deriving server filters/sorts), enforces bounded pages (`64` records / `2 MiB` / `5 s`), `CriticalActivity` preemption, and plain MDM `background_sync_allowed` / `attachment_prefetch_max` policy (superseding `ARCH-023`'s `off`/`observe`/`execute` modes and `8/4/1` deficit scheduler per [ARCH-042](docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)), and falls back to full resync on `cannotCalculateChanges` (`BZ011`).

- _Avoid_: **sync ledger** (retired `ARCH-008` name), **collection-store factory** (prohibited by `ARCH-009` — per-app CRUD/forms stay per-app).

## WorkQueue

The unified durable PostgreSQL transactional outbox and async execution queue (`work_items` + `work_dead_letters`, claimed via `FOR UPDATE SKIP LOCKED`) for internal side-effects, retries (including S3 WORM Object Lock arming), indexing, and background jobs. Guarantees at-least-once delivery with mandatory idempotent handlers, active-row `idempotency_key` deduplication, jittered backoff, and `mailctl`-replayable dead letters. Distinct from **`ScheduledAction`** (`scheduled_actions`), which models cancelable user-facing deferred intent (`send`, `snooze`, `remind`, `dsn`) and enqueues onto `WorkQueue` when `fire_at` arrives.

- _Avoid_: conflating internal async side-effects with `ScheduledAction`, process-local in-memory retry ledgers (lost on restart).

## WorkerSupervisor

The single background runtime inside `setjoind`'s `workers` subsystem (`ARCH-037`) that drives `WorkQueue` consumers, protocol-specific queue drains (`outbound_queue`, federation outbox), and periodic cron schedules over `WorkerTx` (`ARCH-038`, `DB_WORKER_DSN` `BYPASSRLS`). Verifies `rolbypassrls OR rolsuper` once at boot (fail-closed), replaces single-host session-affine cron locks with Postgres `SKIP LOCKED` schedule leases for multi-node HA, and enforces uniform cancellation and join within `setjoind`'s 30 s graceful drain.

- _Avoid_: ad-hoc per-domain ticker goroutines/tasks without supervisor drain bounds, single-host `cron:scheduler-single-flight` session locks.

## SearchEngine

The two-tier full-text and eDiscovery search seam (`ARCH-034`): **Tier 1** is PostgreSQL authority (built-in `tsvector`/`ILIKE` plus optional `pg_bigm`, always available as 信创-safe and rebuild fallback); **Tier 2** is an embedded MIT `tantivy` peripheral fed asynchronously from `WorkQueue` (in-process local SSD `MmapDirectory` on single-node installs; single-writer leader RPC on multi-node HA). Strictly a rebuildable derived index — never an authorization or compliance authority; every candidate ID is re-authorized inside PostgreSQL, and eDiscovery guarantees deterministic completeness via an `indexed_outbox_seq` watermark + Postgres tail scan and honest `extraction_status` reporting.

- _Avoid_: trusting index ACL metadata without Postgres re-authorization, treating the search index as authoritative backup state, embedding `CC-BY-SA` dictionaries (`lindera-cc-cedict`).

## EdgeContract

The schema-first HTTP API contract for Setjoin's non-JMAP/non-DAV routes (`ARCH-035`): authored in modular per-family TypeSpec (`@typespec/openapi3`), compiled to OpenAPI 3.1 baselines gated by `oasdiff` (enforcing the 12-month compatibility window), consumed in webmail via `openapi-typescript` + `openapi-fetch` over `src/lib/http.ts`, and bound strictly at the `bins/setjoind` HTTP edge (plain generated `serde` DTOs + conformance tests; zero OpenAPI proc-macros inside domain crates).

- _Avoid_: spreading OpenAPI proc-macros (`utoipa`/`aide`) into `crates/domains/*`, using ConnectRPC or type-only exporters (`ts-rs`/`specta`) as the HTTP contract layer.

## AgentGrant

A single-user, revocable delegated credential binding an AI assistant or CLI client to one human user (`sub` = user, `act` = `{ grant_id, client_id }` per RFC 8693) under `ProtocolSurface::Agent` ([ARCH-039](docs/adr/ARCH-039-agent-access-door.md)). Effective rights are bounded live through [[PolicyGate]] by `user_permissions ∩ grant_scopes ∩ org_policy`, minted only by human step-up auth, defaulting to `read`-only, and excluding [[Guest account]]s and Org Admin in v1.

[Agent Access Door delivery](docs/agents/PROGRAM_STATUS.md#agent-access-door-and-rules) links the original decision, merged implementation and subsequent administrator switch policy. The `feature.agent_access` switch controls protocol availability. Each agent still needs an explicit grant.

- _Avoid_: **user impersonation** (masks agent vs. human attribution), **cross-user service accounts**, conflating with Drive `drive_acl_grants` / `drive_export_grants` or `identity_entitlement_grants`, or storing **free-form agent memory / unconfirmed standing instructions** on `ProtocolSurface::Agent` (the proposal flow planned in [#770](https://github.com/setjoin/setjoin/issues/770) requires [[PendingAgentAction]] human confirmation).

## PendingAgentAction

A server-enforced, out-of-band human confirmation checkpoint created when an agent invokes any high-impact `*:act` tool (`send`, `delete`/`trash`, shared calendar mutation, Drive share/delete, Chat post/edit/delete). Holds an immutable canonical payload, SHA-256 digest, human preview, and short TTL, surfaced via MCP URL-mode elicitation (`-32042`) or `confirm_url` and resolvable only by Approve/Reject in a real human Setjoin UI session, which re-checks [[PolicyGate]] and executes at most once (`ARCH-039`).

- _Avoid_: client-side or LLM-trusted confirmation prompts, or conflating with [[ScheduledAction]] (user-scheduled deferred intent).

## Harness ledger

The cold, off-context rationale record (`docs/agents/harness-ledger.md`) tracking why non-obvious prompt heuristics exist in `AGENTS.md`, `subagent-workflow.md`, or `SKILL.md`, which model family exhibited the failure class, and what compile-time capability or `scripts/guards/check-*.sh` guard owns or retires each rule. Consulted only when editing DOX rails, skills, or guards so hot `AGENTS.md` context budgets stay lean without cross-model amnesia.

- _Avoid_: **autonomous harness self-editing** (all DOX, skill, and guard changes remain human/root-curated), stuffing historical model-quirk rationales into hot `AGENTS.md` rails, or adding harness skills / keeping the ledger if periodic retro-to-guard graduation proves sufficient on its own (apply the deletion test after 1–2 retro cycles).

## Design contract

Binding visual, token, accessibility, and interaction specification owned by Setjoin (`webmail/DESIGN.md` and `webmail/DESIGN_PATTERNS.md`) for the single UI shared across web and Electron desktop (native mobile shells deferred out of `main` pre-GA per [ARCH-042](docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md) / `#336`). Always takes precedence over any upstream [[Reference spec]] (see [ADR DES-013](docs/adr/DES-013-setjoin-design-system-and-reference-authority.md)).

- _Avoid_: **style guide** or **guideline** when referring to binding rules.

## Reference spec

Curated, license-attributed external design-system documentation (`docs/ref/design-systems/`) consulted by domain (Primer, Fluent 2, Carbon) for interaction patterns, token discipline, and accessibility mechanics. Informative input only — never overrides the [[Design contract]] and never authorizes importing external UI component frameworks.

- _Avoid_: **upstream standard**, **adopted design system**.

## Local presence

Same-organization user availability status (`available`, `busy`, `dnd`, `away`, `offline`) displayed on intra-org Directory, local Chat, and Meet surfaces using color plus a distinct shape/glyph. Strictly intra-org: presence UI is structurally omitted (never rendered even as "offline" or "unknown") on [[Federated DM]]s, [[Federated room]]s, and external email identities; cross-org activity remains [[Federated room]]'s non-attributed federated typing only.

- _Avoid_: bare **presence** in federated/cross-org contexts, **federated presence**.

## HURT collision

A candidate Mail Rule or Admin DLP/Transport Rule replay match where a hiding or destructive action (`archive`, `move_to` outside `Inbox`, `delete`→`Trash`, `discard`, `mute_thread`, or DLP `block`/`quarantine`) hits a protected message (replied-to thread, flagged/pinned message, Safe Sender or Personal Contact, or a message or sender protected by [[Rule rescue]]). Read-only previews count each collision once, even with overlapping signals. Personal rules offer **Exclude protected** as a one-click exception. A warning still permits an intentional save.

- _Avoid_: treating every historical dry-run match as benign, silently blocking intentional human rule edits.

## Rule rescue

A user moving a rule-organized message back to `Inbox` or submitting a reply within 168 hours of the rule acting on it. Delivery and each historical sweep have separate application times. One rescue per application protects the message and its sender in that mailbox for the rest of the window.

- _Avoid_: **silent rule auto-editing** or disabling user rules in the background without confirmation.

## Admin surface switch

An organization-level administrative control governing an external protocol (`imap`, `caldav`, `agent_access`), an optional workload or sidecar (`drive`, `chat`, `meet`, `office`), or a security/compliance policy (`device_lockdown`, `disable_basic_auth`, `dengbao.sod_mode`).

- _Avoid_: **SaaS dark-launch feature flags** or developer rollout toggles (`feature_toggles` micro-flags) for internal UX sub-features, code migrations, or per-handler debug logging.

## 2026-12-25 Domain & Architecture Terms (ARCH-044..047)

### Release & Qualification

- **Core GA** — the first formally supported production release boundary covering core mail, calendar, contacts, Drive, identity, administration, security/audit, backup/restore, and standard package upgrades for the qualified server and client matrix. Certifies those named capabilities only, never optional workloads or Exchange feature parity. _Avoid_: full suite GA, complete product GA.
- **First-Wave Parity** — the bounded initial capability set for an optional application or workload that makes it genuinely useful inside its target profile without claiming exhaustive parity with Microsoft 365 or Exchange. _Avoid_: feature complete, 100% parity.
- **Exchange Replacement** — an independent, evidence-backed claim that Setjoin replaces a specific Microsoft Exchange source estate, client set, workflow set, and migration or coexistence profile. Core GA never implies Exchange Replacement. _Avoid_: drop-in Exchange, Exchange compatible (as a blanket claim).
- **Reference Lab Qualification** — validation executed against Setjoin's controlled interoperability lab matrix rather than live customer data. Verifies protocol and client behavior before customer engagement, and never substitutes for customer production sign-off. _Avoid_: production sign-off, customer acceptance.

### Mail & Organization

- **Mailbox** — the single authoritative mail container primitive holding messages, quotas, retention policy, delegation rules, and optional mailbox categorization labels (distinct from message tags). Purpose variations are expressed through binding state, delegates, and those labels rather than distinct mailbox types. _Avoid_: personal mailbox type, shared mailbox type, room mailbox type.
- **Bound Mailbox** — a [[Mailbox]] associated with one primary user identity, occupying that user's seat and serving as their primary login mail context when designated primary. _Avoid_: user-owned mailbox (when referring to lifecycle state).
- **Unbound Mailbox** — an active [[Mailbox]] with no primary user identity attached, accessed and administered through explicit delegates for team, departmental, or role-based mail handling. _Avoid_: shared mailbox type, orphan mailbox, userless mailbox.
- **Retained Mailbox** — a [[Mailbox]] detached from its former user identity and frozen under explicit retention custody while preserving its identifier, messages, addresses, aliases, and audit evidence until formal reconnect or dual-controlled permanent purge. _Avoid_: soft-deleted mailbox, disabled mailbox.
- **Delegate** — a user explicitly granted scoped permission (such as read, full access, send-as, send-on-behalf, or calendar management) to act on a [[Mailbox]] they are not bound to. _Avoid_: shared member, mailbox owner.
- **Send-As** — a delegated send attribution in which the outgoing message presents only the target [[Mailbox]] address as sender, with no visible delegate attribution to recipients. _Avoid_: impersonation, alias send.
- **Send-on-Behalf** — a delegated send attribution in which the outgoing message explicitly identifies both the acting [[Delegate]] and the target [[Mailbox]] to recipients. _Avoid_: Send-As, proxy send.
- **Distribution Group** — a mail-routing and fan-out policy attached to a [[Directory Group]] that governs SMTP expansion, sender moderation, external-sender rules, and delivery reporting. _Avoid_: mailing list membership store.
- **Directory Group** — the single authoritative organization-wide membership list for users, referenced by mail fan-out policies, access governance, and conditional access rules. Distinct from administrator role groups and personal contact lists. _Avoid_: user group, mailing list (for membership truth).
- **Outbox Item** — a locally queued outgoing message awaiting transmission when the client is offline or awaiting a confirmed server submission receipt. _Avoid_: draft (once the user has explicitly triggered Send).
- **Unconfirmed Send** — the fail-closed terminal state of an [[Outbox Item]] whose submission request lost its connection or response without a verifiable server receipt. Waits for explicit user confirmation to resend or return to draft and is never silently re-sent. _Avoid_: auto-retry send, failed draft.

### Calendar, Tasks & Notes

- **Resource Booking Policy** — the calendar-owned policy defining whether a room or equipment resource auto-accepts requests, requires manual review, or declines conflicts, along with its resource kind and capacity. _Avoid_: mailbox resource policy, mailbox auto-accept.
- **Free/Busy Unknown** — the distinct fourth availability state returned when the caller is not authorized to view a target's schedule. Renders visually distinct from free time and warns without blocking invitation creation. _Avoid_: free (when unauthorized), busy (as a fallback mask).
- **Task** — the single authoritative user to-do item across web, desktop, and standard calendar task clients. _Avoid_: calendar-event todo, split VTODO.
- **Note Page** — a structured document-style note owned by the user within Setjoin Notes, serving as the sole backing model for both full pages and lightweight quick notes. _Avoid_: journal entry, separate note store.
- **Quick Note** — a lightweight presentation and capture workflow over a [[Note Page]] rather than a distinct record type or storage model. _Avoid_: sticky note entity, scratchpad store.
- **Source Reference Tombstone** — an opaque placeholder shown on a user-owned [[Task]] or [[Note Page]] when its linked source email has been revoked or deleted. Communicates that the associated email is inaccessible without leaking subject, sender, or identifier metadata. _Avoid_: dead link with cached subject, copied mail snippet.

### Drive, Office & Meet

- **Office Space** — a collaborative document workspace in Drive that tracks per-file version trees, lock enforcement, and automatic conflict branches rather than flat overwrites. _Avoid_: flat file folder, sibling-copy workspace.
- **Git Repository Space** — a planned post-GA Drive space mode governed strictly by space-level permissions and exposing standard Git Smart HTTP transport over shared content-addressed storage for native Git CLI workflows. _Avoid_: subfolder-ACL Git repo, GitHub clone.
- **Version Tree** — the immutable directed history graph of versions and branches belonging to a single file inside an [[Office Space]]. _Avoid_: linear revision list.
- **Conflict Branch** — an automatically created branch within a file's [[Version Tree]] that preserves a concurrent or soft-locked save without silently overwriting the main head or creating an uninvited sibling file. _Avoid_: conflict copy file, silent overwrite.
- **Keep-Both Copy** — a new sibling file explicitly materialized inside an [[Office Space]] only when a user or administrator chooses the keep-both resolution verb on a [[Conflict Branch]] (or when projecting to a non-branch external desktop mirror). _Avoid_: automatic conflict copy.
- **Native Office Engine** — Setjoin's own pure-Rust document, spreadsheet, and presentation format and calculation engines that own core semantics independently of external office sidecars. _Avoid_: embedded external office fork.
- **Document Presentation** — a low-bandwidth Meet mode that synchronizes document pages and annotations directly across participants instead of encoding a full-motion video stream of the document. _Avoid_: document screen share.
- **Semantic Recording** — a structured, compact meeting recording format capturing discrete presentation, annotation, transcript, and state events alongside or independently of full MP4 video egress. _Avoid_: video-only recording.

## 2026-12-28 ERP (Single-DB Native) (ARCH-049)

- **CompanyTx** — the explicit active-company transaction context enforced by PL/pgSQL reducers and `FORCE RLS(tenant_id, company_id)` so one user can hold distinct roles across companies in a single PostgreSQL database. See [ARCH-049](docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md). _Avoid_: separate per-company ERP databases, global cross-company admin session.
- **JurisdictionPack** — a pluggable, clean-room country tax, chart-of-accounts, invoicing, and statutory-reporting pack implemented from public standards (US/EU baselines plus default enhanced CN pack). _Avoid_: vendored LGPL `l10n_*` modules.
- **Native Suite Binding** — mandatory ERP reuse of MailSet, DriveSet, Calendar, PdfSet, Approvals, Chat, and NoteSet with synchronous revocation propagation. _Avoid_: duplicated ERP-only mail, file, calendar, or approval stores.
- **Clean-Room ERP Oracle** — an offline black-box reference (such as Odoo 20.0 or authorized domestic specifications) used solely to validate behavioral parity without copying code, schemas, or LGPL assets. _Avoid_: embedded Odoo runtime, LGPL vendoring.
