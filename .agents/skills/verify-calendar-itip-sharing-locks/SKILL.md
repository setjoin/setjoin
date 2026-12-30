---
name: verify-calendar-itip-sharing-locks
description: Check delegated calendar RSVP, owner revocation and calendar sharing against concurrent mailbox and user deletion when changing iTIP reducers or row locks.
---

# Verify calendar replies and sharing under deletion

Last confirmed sync commit: `9c6074047`

Use the pstack `/statechart` skill with [CalendarItipSharingLocks.tla](model/CalendarItipSharingLocks.tla),
[its configuration](model/CalendarItipSharingLocks.cfg) and [the English view](model/CalendarItipSharingLocks.view.mjs).
Read [FINDINGS.md](model/FINDINGS.md) before interpreting a trace.

## Source map

| Path and symbol | Lock or decision |
| --- | --- |
| `server/crates/domains/jmap/src/http/family/seam/call.rs:776-854` `rsvp_on_behalf` and `server/crates/domains/jmap/src/sql.rs:1093-1097` `SEAM_DELEGATE_RSVP` | The caller resolves the manager, requires calendar authority and binds the authenticated actor separately from the manager mailbox. |
| `sql/reducers/calendar_itip.sql:7-33` `calendar_lock_rsvp_grant` | W151 limits elevated access to the lock. Check scope and actor for ordinary callers, then lock matching `full_access` or `manage_calendar` rows in permission order with `FOR SHARE`. Return `FOUND`. |
| `sql/reducers/calendar_itip.sql:42-100` `jmap_calendar_event_rsvp` | Primary mailbox matching the attendee email `FOR KEY SHARE`, delegate helper, calendar `FOR SHARE`, event `FOR NO KEY UPDATE`, attendee update, event update. Missing mailbox or grant denies delegation. |
| `sql/reducers/mailbox_delegate_revoke.sql:9-56` `mailbox_delegate_revoke` | Lock the owner user `FOR SHARE`, owned mailbox `FOR UPDATE`, then delete matching delegation rows with ownership checked again. A missing grant is a no-op. |
| `sql/reducers/calendar_sharing.sql:306-352` and `sql/reducers/calendar_sharing.sql:368-410` `jmap_calendar_share_set` | Resolve once. Lock existing target users, then caller and owner mailboxes, each in ID order with `FOR KEY SHARE`. Require both mailboxes, take the owned calendar `FOR NO KEY UPDATE` and check authority. Only `v_locked_uids` feed the ACL loop. |
| `sql/reducers/jmap_calendar.sql:54-102` `calendar_lock_delegate_grants`, `sql/reducers/jmap_calendar.sql:336-369` `jmap_calendar_event_set_create_with_replace` and `sql/reducers/jmap_calendar.sql:1042-1079` `jmap_calendar_event_set_update` | Cross-check the common order. Delegated create takes sorted mailbox and grant locks before calendars and ACLs. Update takes the mailbox before calendars and events. RSVP has its own narrower helper. |
| `sql/reducers/rust_admin_user_delete.sql:12-40` `rust_admin_user_delete` and `sql/reducers/rust_admin_mailbox_delete.sql:10-22` `rust_admin_mailbox_delete` | User deletion locks the user then their mailboxes in ID order for update, deletes mailboxes and finally deletes the user. Standalone deletion locks the scoped mailbox first. |
| `sql/dbschema/V001__baseline.sql:51972-52007` and `sql/dbschema/V001__baseline.sql:54450-54457` | The `calendar_acls`, `calendar_events`, `calendars` and `mailbox_delegates` foreign keys cascade deletes. `trg_mailbox_primary_enforce_delete` at `sql/dbschema/V001__baseline.sql:4440-4454` is deferred by `mailbox_primary_enforce_delete` at `sql/dbschema/V001__baseline.sql:51109`. |

## What must hold

| Invariant | Property | User harm if broken |
| --- | --- | --- |
| `TypeOK` | Every transaction stays in a known phase and a reply makes at most two updates. | A missing phase or extra update can hide a duplicate change. |
| `NoRevokedDelegateRsvp` | Permission is live at both updates and protected through commit. A later revocation leaves the earlier reply valid. | A former delegate could change the owner's attendance. |
| `NoSurvivingUserFkViolation` | Only a recipient still present under lock can reach the access grant write. The mailbox and user remain protected during the write. | One stale address could cause a foreign key error and roll back sharing. |
| `NoLockOrderCycle` | Every nonempty group of transactions has a member able to proceed without waiting on that group. | A deadlock could abort a reply, revocation, share or deletion. |
| `GrantRequiredBeforeWrite` | The delegate must acquire the grant lock before the first update and retain it with the mailbox and calendar locks through both updates. | A stale permission lookup could authorize a change during removal. |

## Bounds and assumptions

- `WriteCount = 2` is the only configured constant. Zero, one and two writes mean untouched, attendee updated and event version updated. Each update is private until commit.
- The primary case has one owner and one delegate, one primary mailbox each, one owner calendar, one event, one matching attendee and one qualifying mailbox grant. Four transactions run once each. The owner requests a new calendar share for that same delegate and separately revokes mailbox delegation. One administrator deletes either user. The delegate's own mailbox differs from the calendar mailbox.
- The second initial state has only the share and a standalone deletion of a secondary calendar mailbox. Its owner retains a primary mailbox. The delegated reply and revoke are off. In both cases the owner is the sharing caller, so the two mailbox IDs in the sharing query coincide.
- Start after address resolution with valid inputs and authenticated scope. Assume ordinary read-committed row rechecks, transaction-duration locks and successful unrelated work. A blocked request becomes eligible after release and rechecks existence. One row per ordered set removes within-set permutations. A missing user leaves an empty recipient list. A missing mailbox ends the request.
- The model projects out private cleanup, audit, journal and notification work with no additional contested lock. A refusal or empty revoke ends its transaction immediately. Commit releases all locks together. `pinned` and `survivor` preserve the lookup results after release. Only active phases hold locks.

**Not covered** are multi-recipient or multi-grant batches, regrant, mailbox reassignment, self replies, calendar admin changes, identity or policy changes, concurrent event edits, other cascading tables, queue fairness, timeouts, retries and liveness. The JMAP create and update paths are order references only.

## Review and maintenance

1. Check the cited predicates and lock modes at the candidate revision. Record both initial states, distinct state count, elapsed time, all five results and deadlock status. Require the full graph within 500 states. Inspect every action, every phase in `TypeOK` and all three write counts. Only fully finished requests can take `Done`.
2. Follow a reply through both updates while the owner waits on the mailbox and recipient deletion waits on the grant. Reverse the winner and require denial with zero updates. Confirm a successful calendar share cannot substitute for revoked mailbox delegation. Exercise both directions of calendar contention.
3. Let recipient deletion finish between resolution and the user lock. Require an empty share commit. Then let sharing lock first and require deletion to wait. Check owner deletion before mailbox lookup, both outcomes of secondary deletion, and an idempotent revoke after recipient deletion.
4. Make one guard change per disposable copy. Keep the original invariants and deadlock checking enabled. Require the named failure and review its shortest trace. A missed branch, unexpected deadlock or surviving mutation leaves verification incomplete.

| Invariant | Exact scratch mutation | Witness to look for |
| --- | --- | --- |
| `TypeOK` | In `WriteReply` replace `writes < WriteCount` with `writes <= WriteCount`. | A third update occurs before commit. |
| `NoRevokedDelegateRsvp` | In `LockGrant` replace `GrantWriters = {} /\ GrantLive` with `GrantWriters = {}`. | The owner commits revocation first. A false lock success permits an attendee update without live authority. |
| `NoSurvivingUserFkViolation` | In `WriteAcl` remove `/\ survivor`. | Recipient deletion wins, the lock returns no user and the empty list still reaches insertion. |
| `NoLockOrderCycle` | In `LockGrant` replace `reply = "mailbox"` with `reply \in {"start", "mailbox"}`. | `LockOwner`, `RevokeMailbox`, `LockGrant` leave the owner waiting on the grant and the delegate waiting on the mailbox. |
| `GrantRequiredBeforeWrite` | In `ReplyLockCalendar` remove `/\ pinned`. | With the grant still live, skip the helper, lock the calendar and event and update the attendee. |

Preserve genuine failures in the findings with revision, shortest transaction sequence and source lines. Update the model, view, bounds and citations together when lock behavior changes.
