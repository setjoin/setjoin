---
name: verify-rls-tenant-isolation
description: Check Setjoin row security, tenant scope, delegate revocation and user/mailbox lock order when changing pool admission, scoped queries, folder permissions or the listed reducers.
---

# Verify tenant isolation and delegation

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with `model/RlsTenantIsolation.tla`, `model/RlsTenantIsolation.cfg` and `model/RlsTenantIsolation.view.mjs`. Keep deadlock checking enabled. Inspect all five invariant results, the reachable states and the shortest failing trace. Record the revision, state count and runtime with the central verification result.

## Source map

Paths start at the repository root. Each trace selects one case. The sync marker records source review. See `model/FINDINGS.md` for execution status and historical fixes.

- **Connection admission.** `server/crates/db/src/pool_guard.rs:8-41,57-105,107-155,157-182,237-239` covers `PoolGuard::new`, `valid_direct_login`, `PoolGuard::check_query` and the role-control subset of `admit_statement`. The request login is `setjoin_app` with NOBYPASSRLS. The worker login is `setjoin_worker` with BYPASSRLS. Both reject role switching. See `server/crates/db/src/pool_guard/tests.rs:15-39,42-218` for the input classes.
- **Restricted administrator.** `server/crates/domains/admin-identity/src/lib.rs:330-342` binds `user` to `USER_GET` in `server/crates/domains/admin-identity/src/sql.rs:72-78`. `server/crates/domains/mailboxes/src/mailboxes.rs:76-90,184-192` covers `get` and `parse_updated`. `server/crates/domains/mailboxes/src/sql.rs:6-16,101-113,183-205` supplies `mailboxes_select!`, `MAILBOX_GET` and the worker-side `MAILBOX_UPDATE`. The stored domain must match even when the id matches.
- **Platform admission.** `server/crates/domains/platform/src/http/admission.rs:22-44,79-116,127-149` defines `AdminScope::require`, applies it in `admit_admin` and tests the proof choice. `AdminScope::Global` requires no enforced domain and a global proof. `Domain` may use ordinary permission with a positive domain filter. Absent scope requires global permission and a supplied nonpositive scope fails. See `server/crates/authz/src/principals.rs:1085-1136` and the route choice in `server/crates/admin-adapters/src/platform_terms.rs:133-144`. This gate is independent of the three SQL predicates above.
- **Queued inbox work.** `server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:1-8,48-101,107-132,148-166,173-224,361-376,381-484` covers `Scope::valid`, `evaluate` and `LiveGrant::check` for a reviewer or editor reading or editing a non-private item. A new grant cannot revive work pinned to the old generation.
- **Competing transactions.** `sql/reducers/mailbox_delegate_grant.sql:14-77` and `sql/reducers/mailbox_delegate_revoke.sql:9-57` implement `mailbox_delegate_grant` and `mailbox_delegate_revoke`. The owner locks the user for share, then the mailbox for update. Ownership is repeated in the write. One rival runs either `USER_DELETE` from `server/crates/domains/admin-identity/src/sql.rs:462-469` via `rust_admin_user_delete` in `sql/reducers/rust_admin_user_delete.sql:6-40`, or `jmap_calendar_event_rsvp` in `sql/reducers/calendar_itip.sql:42-100`. Deletion locks the user then the owned mailboxes in id order for update.
- **Delegated reply.** `sql/reducers/calendar_itip.sql:5-33,58-69,71-100,115-127` takes `FOR KEY SHARE` on the primary mailbox matching the attendee address case-insensitively. Only `calendar_lock_rsvp_grant` runs as the worker. For an ordinary caller it checks mailbox scope and actor identity, then locks matching `full_access` or `manage_calendar` rows in permission order `FOR SHARE`. Calendar and event locks follow, then attendee and event writes under caller authority. `server/crates/domains/jmap/src/http/family/seam/call.rs:776-819,835-854` and `server/crates/domains/jmap/src/sql.rs:1093-1106` bind the manager mailbox and authenticated actor.
- **Calendar sharing.** `sql/reducers/calendar_sharing.sql:274-310,312-349,352-398,401-419` implements `jmap_calendar_share_set`. It resolves targets once, takes ordered user then mailbox locks `FOR KEY SHARE`, requires both mailboxes, locks the calendar under its original mailbox `FOR NO KEY UPDATE` and checks owner or calendar-admin authority. Only locked users enter the ACL loop.

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Values stay within their domains. Evidence and transaction results belong to the selected operation. | A missing or misclassified decision could hide unauthorized access during review. |
| `NoCrossTenantReadOrWrite` | Scoped SQL matches the authorized domain. Platform routes require the correct proof. Inbox access matches principal, folder and item. Only the holder changes mailbox grants. A reply binds mailbox, attendee and actor. ACL changes require authority and locked targets. | Someone could see another tenant's mail, change its settings or give away access. |
| `NoRevokedDelegateMutation` | Inbox use needs the original active grant and sufficient rights. Revocation removes permission immediately on commit. A calendar response needs permission at the write. | A former delegate could change a message or answer an invitation for someone else. |
| `NoAppPoolBypassRls` | Only the worker may have the row-security exemption. Both shared pools require the expected identities, distinct credentials, correct posture and a permitted command. | A request could inherit privileged access and expose other accounts. |
| `NoLockOrderCycle` | Neither transaction can hold a row needed by the other while waiting for a row that the other holds. | PostgreSQL could abort a revocation or account deletion with `40P01`, delaying removal of access. |

## Bounds and assumptions

- Two positive domain ids (`Home = 1`, `Other = 2`), one matched target id and a verified positive domain restriction. The view uses the same numbering. SQL scope zero admits any domain and is outside this case. Platform admission separately varies a global proof, positive filter, object-only grant and invalid domain. Assume ordinary permission, with `Any` routes outside the model.
- One static read or role-switch attempt on a freshly observed pinned connection. Vary the exemption bit independently of one other failed check. Missing and incorrect settings share a rejection class. The listener participates in credential separation only. Pool admission is a driver contract. It does not mediate the modeled worker write.
- One folder, one item, one queued operation and two grant generations. The caller serializes reevaluation with use as required by the Rust guard. Missing, suspended, revoked and reissued permissions are distinct. The folder guard and SQL calendar permission are independent authorities.
- Two concurrent transactions, one contested user row and one mailbox row. One resolved grantee and one possible qualifying grant, initially absent or present. Assume valid status, enabled accounts, accessible mailbox, matching event and calendar, and authorized legacy deletion with lifecycle disabled. Non-owners fail without locking the target pair. Duplicate grant and empty revoke preserve the row state.
- A nonprivileged reply normally has a matching primary mailbox, attendee, scope and actor. Vary each mismatch alone against an owner revoking a present grant. A failed mailbox match acquires no row. A failed helper check cannot reach the writes. The privileged helper branch and self replies are outside this bound.
- A separate share case samples one resolved target at lock time. A vanished user skips that ACL change, even if the outer call bumps calendar state. Other failures reject the request. This case abstracts lock results and does not schedule a third transaction.
- Model successful statements at commit and refusals at transaction exit. A successful reply holds its mailbox lock across the separate check and write. The grant lock adds no further conflict against these owner commands. The deletion fence has no competing acquirer in this pair. A reply committed before revocation remains valid. A missing target after deletion cannot be managed.
- **Not covered** are runtime wiring, PostgreSQL policy definitions or enforcement, general SQL parsing, other permission levels, private items, other delegate writers, event delivery, implicit foreign-key or trigger locks, additional rows, larger wait cycles, retries and liveness. The calendar cases do not decide which domains may share calendars. A bounded pass cannot certify deployment isolation.

## Review and maintenance

Check for successful request and worker reads, refused role switches, local and foreign records, global proof versus confined permission, positive and invalid filters, applied and skipped shares, refused replies for each mismatch, successful edits, refused stale edits, both orders of response and revocation, idempotent changes and each side waiting for the other in different traces. A pass without the expected positive and negative cases needs investigation.

Replay each failing step against the cited lines. Check which transaction still holds each row, the authenticated scope, the generation and the moment permission was sampled. An impossible interleaving or misrepresented predicate is a modeling error. Correct the transition and its citation. If the code permits the trace, preserve the invariant, record a plain-English sequence and user impact in `model/FINDINGS.md`, and request a regression covering the same ordering. Distinguish a caller obligation from evidence that every caller fulfills it.

After source changes, update the affected actions, citations, bounds, view labels and configuration together. In disposable copies, make one change at a time and require the named invariant to fail.

| Selector | Remove one guard in a scratch copy | Expected witness |
| --- | --- | --- |
| `TypeOK` | Drop `job = "respond"` from `CheckResponse`. | Deletion locks user then mailbox and records a reply result. |
| `NoCrossTenantReadOrWrite` | Replace the `target = Home` test in `ApplyScope` with `TRUE`. | `updateBox` changes an `Other` row. |
| `NoCrossTenantReadOrWrite` | Remove `job = "domainGate"` from the filtered arm of `CheckPlatform`. | A filtered principal passes the global gate. |
| `NoCrossTenantReadOrWrite` | Drop `evidence # "lostUser"` from `ApplyShare`. | A resolved but deleted user enters the ACL write. |
| `NoCrossTenantReadOrWrite` | Drop `evidence # "wrongActor"` from `CheckResponse`. | A present grant for a different actor reaches `checked`. |
| `NoRevokedDelegateMutation` | Remove `live = "original"` from `UseItem`. | An editor uses a revoked grant on a matching item. |
| `NoRevokedDelegateMutation` | Drop `present` from the condition in `CheckResponse`. | An absent grant reaches `checked`. |
| `NoAppPoolBypassRls` | Remove `bypass = (job = "worker")` from `CheckPool`. | A clean app read passes with the exemption on. |
| `NoLockOrderCycle` | In `PeerLocksMailbox` remove the `PeerWants = "box"` prerequisite for deletion only. | The manager locks the user and deletion locks the mailbox. Each waits on the other. |

Discard each mutation. Recheck the unchanged model and review the chart before recording execution evidence.
