---
name: verify-rls-tenant-isolation
description: Check Setjoin row security, tenant scope, delegate revocation and user/mailbox lock order when changing pool admission, scoped queries, folder permissions or the listed reducers.
---

# Verify tenant isolation and delegation

Last confirmed sync commit: `4bb53b4d7`

Use the pstack `/statechart` skill with `model/RlsTenantIsolation.tla`, `model/RlsTenantIsolation.cfg` and `model/RlsTenantIsolation.view.mjs`. Keep deadlock checking enabled. Inspect all five invariant results, the reachable states and the shortest failing trace. Record the revision, state count and runtime with the central verification result.

## Source map

Paths start at the repository root. The model selects one of four independent cases per trace.

- **Connection admission.** `server/crates/db/src/pool_guard.rs:8-41,57-105,107-155,157-182,237-239` covers `PoolGuard::new`, `valid_direct_login`, `PoolGuard::check_query` and the role-control subset of `admit_statement`. The request login is `setjoin_app` with NOBYPASSRLS. The worker login is `setjoin_worker` with BYPASSRLS. Both reject role switching. See `server/crates/db/src/pool_guard/tests.rs:42-218` for the input classes.
- **Restricted administrator.** `server/crates/domains/admin-identity/src/lib.rs:330-342` binds `user` to `USER_GET` in `server/crates/domains/admin-identity/src/sql.rs:72-78`. `server/crates/domains/mailboxes/src/mailboxes.rs:76-90,184-192` covers `get` and `parse_updated`. `server/crates/domains/mailboxes/src/sql.rs:6-16,101-113,183-205` supplies `mailboxes_select!`, `MAILBOX_GET` and the worker-side `MAILBOX_UPDATE`. The stored domain must match even when the id matches.
- **Queued inbox work.** `server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:1-8,48-101,107-132,148-166,173-224,361-376,381-484` covers `Scope::valid`, `evaluate` and `LiveGrant::check` for a reviewer or editor reading or editing a non-private item. A new grant cannot revive work pinned to the old generation.
- **Competing transactions.** `sql/reducers/mailbox_delegate_grant.sql:14-77` and `sql/reducers/mailbox_delegate_revoke.sql:9-57` implement `mailbox_delegate_grant` and `mailbox_delegate_revoke`. The owner locks the user for share, then the mailbox for update. Ownership is repeated in the write. One rival runs either `USER_DELETE` from `server/crates/domains/admin-identity/src/sql.rs:462-469` via `rust_admin_user_delete` in `sql/reducers/rust_admin_user_delete.sql:6-40`, or `jmap_calendar_event_rsvp` in `sql/reducers/calendar_itip.sql:5-73`. Deletion locks the user then the owned mailboxes for update. A reply takes key share on the mailbox and share on the matching grant through the attendee write.

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Every recorded value stays within its declared domain. | A missing or misclassified decision could hide unauthorized access during review. |
| `NoCrossTenantReadOrWrite` | A scoped administrator reaches only the authorized domain. A delegate must match the principal, folder and item. Only the mailbox holder can alter the modeled grant. | Someone could see another tenant's mail, change its settings or give away access. |
| `NoRevokedDelegateMutation` | Inbox use needs the original active grant and sufficient rights. Revocation removes permission immediately on commit. A calendar response needs permission at the write. | A former delegate could change a message or answer an invitation for someone else. |
| `NoAppPoolBypassRls` | Only the worker may have the row-security exemption. Both shared pools require the expected identities, distinct credentials, correct posture and a permitted command. | A request could inherit privileged access and expose other accounts. |
| `NoLockOrderCycle` | Neither transaction can hold a row needed by the other while waiting for a row that the other holds. | PostgreSQL could abort a revocation or account deletion with `40P01`, delaying removal of access. |

## Bounds and assumptions

- Two positive domain ids (`Home = 1`, `Other = 2`), one matched target id and a verified positive domain restriction. Global administrators are outside this case. The view uses the same domain numbering.
- One static read or role-switch attempt on a freshly observed pinned connection. Vary the exemption bit independently of one other failed check. Missing and incorrect settings share a rejection class. The listener participates in credential separation only. Pool admission is a driver contract. It does not mediate the modeled worker write.
- One folder, one item, one queued operation and two grant generations. The caller serializes reevaluation with use as required by the Rust guard. Missing, suspended, revoked and reissued permissions are distinct. The folder guard and SQL calendar permission are independent authorities.
- Two concurrent transactions, one contested user row and one mailbox row. One resolved grantee and one possible `manage_calendar` row, initially absent or present. Assume valid inputs, enabled accounts, an accessible owned mailbox, matching calendar, event and attendee, and authorized legacy deletion with lifecycle disabled. Non-owners fail without locking the target pair. Duplicate grant and empty revoke preserve the row state.
- Model successful statements at commit and refusals at transaction exit. A successful reply holds its mailbox lock across the separate check and write. The grant lock adds no further conflict against these owner commands. The deletion fence has no competing acquirer in this pair. A reply committed before revocation remains valid. A missing target after deletion cannot be managed.
- **Not covered** are runtime wiring, PostgreSQL policy definitions or enforcement, general SQL parsing, other permission levels, private items, other delegate writers, event delivery, implicit foreign-key or trigger locks, additional rows, larger wait cycles, retries and liveness. The calendar case checks authority on one mailbox. It assumes a resolved grantee and does not decide which domains may share calendars. A bounded pass cannot certify deployment isolation.

## Review and maintenance

Check for successful request and worker reads, refused role switches, local and foreign records, successful edits, refused stale edits, both orders of response and revocation, idempotent changes and each side waiting for the other in different traces. A pass without the expected positive and negative cases needs investigation.

Replay each failing step against the cited lines. Check which transaction still holds each row, the authenticated scope, the generation and the moment permission was sampled. An impossible interleaving or misrepresented predicate is a modeling error. Correct the transition and its citation. If the code permits the trace, preserve the invariant, record a plain-English sequence and user impact in `model/FINDINGS.md`, and request a regression covering the same ordering. Distinguish a caller obligation from evidence that every caller fulfills it.

After source changes, update the affected actions, citations, bounds, view labels and configuration together. In disposable copies, make one change at a time and require the named invariant to fail.

| Selector | Scratch change |
| --- | --- |
| `TypeOK` | Assign an out-of-domain result in the refusal branch of `ApplyScope`. |
| `NoCrossTenantReadOrWrite` | Let `ApplyScope` accept a matching id regardless of domain, or drop the foreign-item check in `UseItem`. |
| `NoRevokedDelegateMutation` | Allow a replacement generation in `UseItem`, or make `CheckResponse` approve an absent grant. |
| `NoAppPoolBypassRls` | Remove the exemption comparison in `CheckPool`. Separately allow a role-switch attempt. |
| `NoLockOrderCycle` | Swap the two row requests in `PeerWants` for deletion. Let the owner lock the user and deletion lock the mailbox. |

Discard each mutation. Recheck the unchanged model and review the chart before advancing the sync commit.
