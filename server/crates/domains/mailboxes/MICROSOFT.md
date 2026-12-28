# Microsoft migration sources (#446)

`crates/admin-adapters/src/migration_runner/{ews,m365,auxiliary}.rs` run the Microsoft and upload phases.
EWS uses HTTP/1.1, verified TLS (or the administrator's explicit skip-verify),
per-resolution private-network policy and a 16 MiB SOAP ceiling. Redirects are
not followed. NTLMv2 uses unmodified `negotiate-auth` with RustCrypto.
The global EWS origin, private-network exceptions and TLS
settings are administrator-owned. Credential provenance follows the
`self_service` marker.

Graph uses the global/China OAuth and Graph origins, cached client-credentials
tokens, immutable IDs, bounded pages and bodies, five attempts for network or
429/503/504 failures, and Retry-After capped at 30 s. A job selects one source
mailbox. Durable EWS/Graph checkpoints restore provider state and are committed
only after their closed page's items commit. The existing IMAP connector is also
used for pipe-delimited `imap|ics|vcf` jobs. Uploaded phases read
`migration/upload/{job}/{ics,vcf}` and preserve per-item statement boundaries.
On an existing UID, `skip` retains the original, `overwrite` replaces it, and
`rename` appends `-migrated` until a new UID is available.

All runner SQL stays on `DB_WORKER_DSN`. Source-identity auxiliary projection
calls `rust_migration_apply_aux_object` once. Its decision, removal, projection
(`jmap_calendar_event_set_create` or `jmap_contact_set_create`) and operation
completion share one transaction using the persisted target mailbox and user.
Legacy ICS/VCF imports (`import_ics`, `import_vcf` and uploaded phases) atomically bump parent `calendars.jmap_state` / `addressbooks.jmap_state`
and emit `calendar:{mailbox}` / `contact:{mailbox}` notifications via
`notify_calendar_state` / `notify_contact_state` (#317). The source profile and
target job remain installation-wide, organization-admin resources. Provider IDs
never authorize local targets.

The callback consumes the actor-bound consent state before verifying OAuth
and Graph. A verification failure leaves it spent. `m365_consent_complete`
saves the verified tenant binding and calls `audit_write` in one transaction.
The routine completion audit is recorded at `full` and suppressed at `lean`.
Both commands use durable operation receipts and preserve unknown outcomes.
The callback clears the state cookie for every state and consent outcome.
All 16 admin migration routes run in Rust. Missing dependencies fail locally.
F21 owns self-service `/auth/me/migration*` (#494).

## Provider behavior and checks

Graph contact vCards carry the immutable contact ID as their UID. Calendar
events use the ID returned by `jmap_calendar_event_set_create`. EWS supports
HTTPS Basic authentication when the server offers it, directly or after a
Negotiate or NTLM challenge. Discovery skips only missing optional folders
and propagates other provider errors (#317). EWS walks the folder hierarchy
with `FindFolder` and resolves distinguished names for legacy cursors. Within
each folder the connector tracks fingerprints of consumed SyncState tokens,
including the restored token. Non-final pages stop on a repeated token or
when the history reaches 100,000 entries. A final page may echo its input.
Imported mail stores the sender
address and display name in their respective columns (#638, #221).

An EWS calendar item must have one `t:UID` matching its iCalendar master.
Validate unfolded event lines outside alarms. Reject RDATE, invalid zones,
quoted start/end TZIDs and unsupported time parameters. Keep the original
slot for detached events and exclusions. A UTC exception retains the master
display zone and its projected sequence is at least the master's sequence.
Project exceptions in the same transaction as the master receipt.

Run `migration_providers::` and `migration_runner::` in `suite_serial_platform`
with the assigned PostgreSQL fixture. The runner uses a TLS client pinned to
an ephemeral loopback peer for SOAP, Graph and OAuth, plus local object storage.
No external provider, host file change or privileged DNS listener is required.
The tests verify provider calls, cloud-specific checkpoints, target objects,
parent state, notifications, callback cookies and audit effects. The second
EWS import checks that a conflicting calendar UID rolls back that page and
retains the committed inbox checkpoint. The transaction pgTAP test is
`sql/tests/rust_migration_apply_aux_object.pg`.

## Ownership and cloud boundaries (#536)

The calendar path resolves the target mailbox's default calendar and fails
closed if none exists. Conflict probes, deletion and insertion retain the
calendar ownership predicate. A failed conflict probe fails the row without
inserting an object. `M365Connector::pinned` restricts requests, continuation
links and restored checkpoints to HTTPS on the selected cloud's Graph host
using its default port and no userinfo. The three auxiliary reducers are
worker-only. `provision-roles.sql` re-denies `setjoin_app` after its broad
grant. Related tests live in `bins/setjoind/tests/secfix9.rs`, including
`the_two_graph_clouds_refuse_each_others_links` and
`a_failed_conflict_probe_fails_the_row_and_inserts_nothing`.
