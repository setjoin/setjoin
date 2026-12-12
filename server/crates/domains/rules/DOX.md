# Rules and rule templates (F09, #329, #833, #834)

Family 9 has 22 EdgeContract operations mounted at API paths from the compiled
route catalog. The gateway decodes generated DTOs and returns RFC 9457 errors.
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
Retroactive apply calls `rules_apply_retroactive` in a mailbox write transaction
with an operation receipt. The reducer authenticates the mailbox owner and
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
mailbox clears the binding when the effective rule is a transport rule. Admin
dry-run uses the worker transaction and tests up to 20 recent messages from the
last seven days under a five-second statement timeout.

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
retention after deletion, retries and cleanup. The legacy rule oracle also
requires zero match and rescue counts and NULL last-match times on its
unapplied configuration fixtures.

Gateway tests include the legacy oracle with explicit #833 wire and #834
enqueue-effect expectations,
transaction cut checks, and the EdgeContract cutover scenarios in the
suite_calendar_mail target. The suite_misc target covers concurrent admission,
duplicate requests at the cap, and status compatibility with legacy handles.
SQL contracts are collected in SQL_CONTRACTS. The pgTAP suite
sql/tests/rule_personal_and_template_crud.pg checks partial writes, rollback of
audit/state/notify, template scope, and FORCE RLS.
