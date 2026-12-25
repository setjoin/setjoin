# Rules and rule templates (F09, #329, #833, #834)

Family 9 has 24 EdgeContract operations mounted at API paths from the compiled
route catalog. The gateway decodes generated DTOs and returns RFC 9457 errors.
The [HTTP adapter](../../admin-adapters/src/rules.rs) checks the entire UTF-8
JSON document, including ignored fields, and rejects duplicate keys. Command
fields, condition nodes, actions and template parameters require named
properties. DELETE accepts an empty body or a JSON object. Malformed bodies
return 400 `invalid-json` before a mutation. The
[rule cases](../../../bins/setjoind/tests/rules_oracle/cases.rs) exercise these
requests against the gateway and verify stored state, audit and notifications.

Rule and template writes, including retroactive apply, have a 64 KiB streaming body cap. Overflow returns a 413 Problem Details response. Personal programs
have a separate 16 KiB per-program cap, 20 conditions and 20 actions, and
200-byte names. JSON condition programs support a root leaf, a flat conjunction,
and nested AND/OR/NOT groups of up to eight levels. PostgreSQL checks operands
with the same casts and POSIX regex engine used by delivery.

Personal rule reads use the authenticated user scope and exclude transport rules.
The personal CRUD reducers bind the authenticated actor and primary mailbox.
Create counts and inserts while holding the mailbox row lock at the 100-rule
cap. Updates merge supplied fields and check the effective program under the
mailbox and rule row locks whenever a program is supplied or the resulting rule
is enabled for server execution. Send-time actions
are reserved for admin rules. Each personal mutation writes a mailbox audit row,
bumps the Rule token and enqueues one owner-only sync bell in the same transaction.
Retroactive apply calls `rules_apply_retroactive` in a mailbox write transaction.
The reducer authenticates the mailbox owner and
deduplicates before enforcing the three-active-sweep limit across current and
legacy sweeps. A duplicate returns 202 with its existing handle. A new request at
the limit returns 429. Status reads prefer `rules_retro_sweeps` and include the
initial bounded `totalEstimate`. Legacy scheduled actions keep their handles,
and their `enqueued` state is exposed as `pending`. Invalid or invisible handles
return 404. Read failures return a 503 Problem Details response.

Admin rule routes require a global live MAIL_CONSOLE or PIPELINE grant. Domain,
OU and scope-set assignments cannot authorize these routes. The rule_config
reducers recheck the global pipeline grant for transport writes and retain actor containment
and audit in the write transaction. Admin PUT merges supplied values and a null
mailbox clears the binding when the effective rule is a transport rule.

## Personal rule preview

`POST /api/settings/rules/replay` admits members through PolicyGate and
requires the live primary mailbox owner. The strict generated input accepts
only conditions and actions. Apply the same 64 KiB streaming and personal
program limits as writes. `replay_personal` uses `MailboxTx<ReadOnly>` and
`rules.personal_replay` under the app role. Its local statement cap can only
shorten the existing PostgreSQL deadline. The authenticated dispatcher
also bounds the complete operation to two seconds. Failure returns a
Problem Details response without program content or partial results.

The [personal preview contract](../../../../docs/ref/RULES.md#preview-a-personal-rule)
describes header limits and the protected condition. Use the generated
`RuleReplayResult` to project the SQL output. No write receipt, rule
notification or audit mutation is part of the personal preview.
See [SQL protection](../../../../sql/DOX.md#policy-replay-and-protection)
and the [two-account HTTP test](../../../bins/setjoind/tests/rule_replay.rs).

## Personal rule diagnostics

The [health](src/health.rs) and [hygiene](src/hygiene.rs) modules evaluate
already scoped evidence in memory for #804 and #768. Crate tests cover
thresholds and ordering. The [setjoind tests](../../../bins/setjoind/DOX.md#verification)
also check committed rescue counts and individual HTTP previews using
synthetic manual filing events. No route, worker, storage or feature switch
invokes either module. The post-GA work still needs authoritative history, persistent
dismissals and explicit human confirmation for every change.

Health orders enabled personal server rules by priority then ID. A high
regret finding requires three rescues and at least one rescue per ten
matches. A dead rule needs a verified 60 days of continuous enablement and
zero matches. To prove a shadow, the earlier stop must use only stable
equalities joined by AND. The later conjunction must require every one of
those equalities. It may also include the [preview exception](../../../../docs/ref/RULES.md#preview-a-personal-rule)
that excludes protected messages. A rule with this exception cannot prove
an earlier stop because protection can change during delivery. Other operators
supply no proof. Dismissed rules still stop later rules.

Triage counts three distinct messages filed the same way within 14 days
for one List-ID or sender. Probe the triggering List-ID, address and domain
in that order when present. Omit the domain probe if it would include any
address dismissed in this mailbox, even one absent from the filing history.
A suggestion requires a matching 90-day replay with at least one hit and
zero HURT collisions. The reducer selects recent messages before filtering,
so every report in the ordered prefix must have the same total scanned.
Equal counts alone cannot establish a shared snapshot.
An invalid report rejects the entire prefix, including any earlier candidate.
Low engagement requires five distinct list or bulk messages
within 30 days. Any open, read, reply, Safe Sender, contact, VIP or matching
opt-out excludes the group. Provide complete history and normalized sender
keys from one mailbox snapshot.

## Admin policy replay

`POST /api/admin/rules/replay` accepts unsaved conditions and actions with a
global `mail.pipeline` grant. `POST /api/admin/dlp/replay` accepts an unsaved
DLP candidate with global `mail.security`. The saved-ID test route was retired
in #769. Both requests have a 64 KiB cap and a two-second deadline.

After PolicyGate admission, resolve live grants and obtain a global permission
proof. `TxFactory.run_admin_sensitive_read_with` first commits a core audit
(`rules.admin_replay` or `dlp.admin_replay`, target `mail_policy`, actor and IP).
Only then may `AdminSensitiveRead` issue one AdminRead contract in a separate
worker READ ONLY transaction. Limit the statement to two seconds even on
widened pools. A timeout returns 503 without partial counts. No policy, message
text, file name or matched value belongs in diagnostics or audit.

V323 evaluates at most the newest 1,000 nondeleted, nondraft messages from the
past 90 days before filtering. Only transport responses contain header samples.
DLP returns aggregate first-reason counts. See the [wire contract](../../../../docs/ref/RULES.md#preview-an-unsaved-policy).
The live test in `bins/setjoind/tests/admin_policy_replay.rs` checks real HTTP,
audit failures, blocked reads, revocation and recovery.

## Admin forwarding and templates

The forwarding list returns forwardingKeepOriginal only for losslessly editable
programs. The x-setjoin-manage-forwarding header requires an unrestricted
mail.pipeline assignment and a primary mailbox. Forwarding POST accepts
address and optional keepOriginal (true by default), and is mutually exclusive
with from_template. PATCH compares the exact observed actions with the stored
actions under lock. Stale or unsupported programs return 409. The forwarding
writer calls the existing admin audit reducer once.

Admin template reads require a global MAIL_CONSOLE grant. Template and visibility
writes require a global PIPELINE proof and an audited reducer transaction. System
template metadata and programs are immutable, while enabled and sort order remain
editable. Personal listing applies availability and per-user before global
visibility. Admin templates preserve nullable descriptions in storage and render
them as empty strings on read. Template instantiation binds declared placeholders
into JSON string values, checks the expanded program and assigns it to the
authenticated primary mailbox through rule_config_template_create. Instantiation
takes the same mailbox lock and applies the same 100-rule cap as personal create.
The transaction records core admin audit, mailbox audit, the Rule token increment
and the owner's sync bell. V320 enforces
the persisted personal and transport scope shape and repairs the built-in programs.

For protected replay, call `public.rule_was_rescued(mailbox_id, message_id, received_at, from_addr)`
inside the authenticated mailbox transaction. It matches the exact local message
or a normalized sender for 168 hours from each application. A program with
only suppressed actions leaves no attribution. Each match and
rescue advances Rule state, sync intent and mailbox audit with its own data.
The [SQL contract](../../../../sql/DOX.md#rule-attribution-and-rescue) describes
retention after deletion, retries and cleanup. The unapplied configuration fixtures
require zero match and rescue counts and NULL last-match times.

The `rules::` cases in `suite_calendar_mail` submit personal, administrator
and template requests through the gateway. They check complete wire and
enqueue effects (#833, #834), both actors' persisted rows, journal and audit,
notifications, repeat operations and transport cuts. EdgeContract scenarios
decode the generated DTOs for all three unsaved rule previews. `suite_misc`
covers concurrent admission, duplicate requests at the cap and compatibility
with legacy handles.
SQL contracts are collected in SQL_CONTRACTS. The pgTAP suite
sql/tests/rule_personal_and_template_crud.pg checks partial writes, rollback of
audit/state/notify, template scope, and FORCE RLS.

## Offline A07 delivery oracle

`tests/delivery_oracle.rs` carries a DB-free executable model for #978 / A07:
ordered server rules (transport first, priority then ID), `stop_processing`,
disabled and client-only rules, AND/OR/NOT condition groups including personal
`protected` and exception predicates, action ordering, `rule_applications`
replay claims (`v_claim_id`), and vacation window, one-day cooldown, RFC 3834
guards, internal/external audience and body selection. Inline synthetic
fixtures mirror `samples/A07.json` (rule IDs R01-R09, mailboxes U01-U04,
messages M01-M04, jobs J03/J04) without reading an external path. Sample reply
templates T01/T02/T04 use isolated `forward_to` sinks because server personal
rules have no `reply` action; vacation `send()` is modeled separately.
The same suite asserts exact predicate fragments in
`sql/reducers/rule_engine_or.sql`, `rule_apply_action.sql`,
`deliver_internal.sql`, `rule_personal_crud.sql`, `rule_config_create.sql` and
`rule_config_update.sql`, plus the V001 `rules_run_on_check` and
`rule_applications` unique key.

Client-only capability inventory: `input::RUN_ON_VALUES`, `server_executes` and
`client_executes` classify every persisted `run_on`. Reducers persist `client`
unchanged, personal list returns it, and server delivery explicitly filters
`run_on IN ('server','both')`. The offline inventory oracle models a preflight
that surfaces client-only rules with a `run_on=client` reason and marks the
batch incomplete instead of silently dropping them; no production migration
preflight or client engine is wired or verified here.

Scope: these tests prove Rust oracle behavior and SQL source shape only. They
do not execute PL/pgSQL, PostgreSQL 17 transactions, real SMTP/outbound sending
or migration tools; those remain in Linux + PostgreSQL 17 CI lanes
(`rule_engine_or.pg`, `rule_engine.pg`, `deliver_rules.pg`,
`auto_reply_internal_external.pg`, `rule_applications.pg`,
`rule_personal_and_template_crud.pg`). No migration or DDL is added by this
offline slice; merged V011 remains the only rule-audit migration.
