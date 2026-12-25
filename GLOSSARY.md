# Setjoin

Setjoin is a self-hosted enterprise productivity suite covering mail, calendar, contacts, tasks, notes, file storage, document editing, chat, and conferencing. This glossary defines the canonical domain vocabulary shared across product design, engineering decisions, and release qualification.

## Language

### Release & Qualification

**Core GA**:
The first formally supported production release boundary covering core mail, calendar, contacts, Drive, identity, administration, security/audit, backup/restore, and standard package upgrades for the qualified server and client matrix. It certifies those named capabilities only, never optional workloads or Exchange feature parity.
_Avoid_: Full suite GA, complete product GA

**First-Wave Parity**:
The bounded initial capability set for an optional application or workload that makes it genuinely useful inside its target profile without claiming exhaustive parity with Microsoft 365 or Exchange.
_Avoid_: Feature complete, 100% parity

**Exchange Replacement**:
An independent, evidence-backed claim that Setjoin replaces a specific Microsoft Exchange source estate, client set, workflow set, and migration or coexistence profile. Core GA never implies Exchange Replacement.
_Avoid_: Drop-in Exchange, Exchange compatible (as a blanket claim)

**Reference Lab Qualification**:
Validation executed against Setjoin's controlled interoperability lab matrix rather than live customer data. It verifies protocol and client behavior before customer engagement, and never substitutes for customer production sign-off.
_Avoid_: Production sign-off, customer acceptance

### Mail & Organization

**Mailbox**:
The single authoritative mail container primitive holding messages, tags, quotas, retention policy, and delegation rules. Purpose variations are expressed through binding state, delegates, and labels rather than distinct mailbox types.
_Avoid_: Personal mailbox type, shared mailbox type, room mailbox type

**Bound Mailbox**:
A Mailbox permanently or currently associated with one primary user identity, occupying that user's seat and serving as their primary login mail context when designated primary.
_Avoid_: User-owned mailbox (when referring to lifecycle state)

**Unbound Mailbox**:
An active Mailbox with no primary user identity attached, accessed and administered through explicit delegates for team, departmental, or role-based mail handling.
_Avoid_: Shared mailbox type, orphan mailbox, userless mailbox

**Retained Mailbox**:
A Mailbox detached from its former user identity and frozen under explicit retention custody while preserving its identifier, messages, addresses, aliases, and audit evidence until formal reconnect or dual-controlled permanent purge.
_Avoid_: Soft-deleted mailbox, disabled mailbox

**Delegate**:
A user explicitly granted scoped permission—such as read, full access, send-as, send-on-behalf, or calendar management—to act on a Mailbox they are not bound to.
_Avoid_: Shared member, mailbox owner

**Send-As**:
A delegated send attribution in which the outgoing message presents only the target Mailbox address as sender, with no visible delegate attribution to recipients.
_Avoid_: Impersonation, alias send

**Send-on-Behalf**:
A delegated send attribution in which the outgoing message explicitly identifies both the acting Delegate and the target Mailbox to recipients.
_Avoid_: Send-As, proxy send

**Distribution Group**:
A mail-routing and fan-out policy attached to a Directory Group that governs SMTP expansion, sender moderation, external-sender rules, and delivery reporting.
_Avoid_: Mailing list membership store, separate group table

**Directory Group**:
The single authoritative organization-wide membership list for users, referenced by mail fan-out policies, access governance, and conditional access rules. It is distinct from administrator role groups and personal contact lists.
_Avoid_: User group, mailing list (for membership truth)

**Outbox Item**:
A locally queued outgoing message awaiting transmission when the client is offline or awaiting a confirmed server submission receipt.
_Avoid_: Draft (once the user has explicitly triggered Send)

**Unconfirmed Send**:
The fail-closed terminal state of an Outbox Item whose submission request lost its connection or response without a verifiable server receipt. It waits for explicit user confirmation to resend or return to draft and is never silently re-sent.
_Avoid_: Auto-retry send, failed draft

### Calendar, Tasks & Notes

**Resource Booking Policy**:
The calendar-owned policy defining whether a room or equipment resource auto-accepts requests, requires manual review, or declines conflicts, along with its resource kind and capacity.
_Avoid_: Mailbox resource policy, mailbox auto-accept

**Free/Busy Unknown**:
The distinct fourth availability state returned when the caller is not authorized to view a target's schedule. It renders visually distinct from free time and warns without blocking invitation creation.
_Avoid_: Free (when unauthorized), busy (as a fallback mask)

**Task**:
The single authoritative user to-do item across web, desktop, and standard calendar task clients.
_Avoid_: Calendar-event todo, split VTODO

**Note Page**:
A structured document-style note owned by the user within Setjoin Notes, serving as the sole backing model for both full pages and lightweight quick notes.
_Avoid_: Journal entry, separate note store

**Quick Note**:
A lightweight presentation and capture workflow over a Note Page rather than a distinct record type or storage model.
_Avoid_: Sticky note entity, scratchpad store

**Source Reference Tombstone**:
An opaque placeholder shown on a user-owned Task or Note Page when its linked source email has been revoked or deleted. It communicates that the associated email is inaccessible without leaking subject, sender, or identifier metadata.
_Avoid_: Dead link with cached subject, copied mail snippet

### Drive, Office & Meet

**Office Space**:
A collaborative document workspace in Drive that tracks per-file version trees, lock enforcement, and automatic conflict branches rather than flat overwrites.
_Avoid_: Flat file folder, sibling-copy workspace

**Git Repository Space**:
A planned post-GA Drive space mode governed strictly by space-level permissions and exposing standard Git Smart HTTP transport over shared content-addressed storage for native Git CLI workflows.
_Avoid_: Subfolder-ACL Git repo, GitHub clone

**Version Tree**:
The immutable directed history graph of versions and branches belonging to a single file inside an Office Space.
_Avoid_: Linear revision list

**Conflict Branch**:
An automatically created branch within a file's Version Tree that preserves a concurrent or soft-locked save without silently overwriting the main head or creating an uninvited sibling file.
_Avoid_: Conflict copy file, silent overwrite

**Keep-Both Copy**:
A new sibling file explicitly materialized inside an Office Space only when a user or administrator chooses the keep-both resolution verb on a Conflict Branch (or when projecting to a non-branch external desktop mirror).
_Avoid_: Automatic conflict copy

**Native Office Engine**:
Setjoin's own pure-Rust document, spreadsheet, and presentation format and calculation engines that own core semantics independently of external office sidecars.
_Avoid_: Embedded Collabora fork

**Document Presentation**:
A low-bandwidth Meet mode that synchronizes document pages and annotations directly across participants instead of encoding a full-motion video stream of the document.
_Avoid_: Document screen share

**Semantic Recording**:
A structured, compact meeting recording format capturing discrete presentation, annotation, transcript, and state events alongside or independently of full MP4 video egress.
_Avoid_: Video-only recording
