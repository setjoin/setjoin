# Calendar lock review

Source revision `9c6074047`. Static inspection found no violation of the four
safety properties within the stated bounds. TLC, trace rendering and mutation
runs remain pending. No execution result is claimed.

## Why the races serialize

- The caller's manager lookup can precede revocation. The decisive check is
  `calendar_lock_rsvp_grant` at `sql/reducers/calendar_itip.sql:13-26`.
  `jmap_calendar_event_rsvp` checks the primary mailbox first, requires a
  positive lock result and holds it over the two separate updates
  (`sql/reducers/calendar_itip.sql:58-100`). The owner revoke already conflicts
  at the mailbox (`sql/reducers/mailbox_delegate_revoke.sql:17-33`).
  Deleting the delegate locks a different mailbox and can reach the grant
  through the user cascade (`sql/reducers/rust_admin_user_delete.sql:28-39`,
  `sql/dbschema/V001__baseline.sql:54457`). That race exercises the grant lock
  independently of the owner's mailbox lock.
- A calendar share changes `calendar_acls`. It cannot restore the mailbox
  delegation. The critical gap is between `resolve_identity` and the ordered
  user lock at `sql/reducers/calendar_sharing.sql:315-335`. If deletion wins,
  the absent ID never enters `v_locked_uids`. The loop at
  `sql/reducers/calendar_sharing.sql:376-397` therefore skips that user.
  If sharing wins, deletion waits until the share commits and may then remove
  the ACL by cascade (`sql/dbschema/V001__baseline.sql:51979`). The invariant
  checks the insert attempt so a database rejection cannot mask a stale ID.
- Sharing and reply can both protect the mailbox. Their calendar locks
  conflict, and neither path requests a new parent after taking the calendar.
  A mailbox delete must first exclude both readers
  (`sql/reducers/rust_admin_mailbox_delete.sql:11-21`). An owner who survives
  must retain a primary mailbox (`sql/dbschema/V001__baseline.sql:4444-4450`).
  The independent mailbox race therefore uses a secondary mailbox.

## Caller obligations

Bind the verified actor and manager mailbox as in `rsvp_on_behalf` at
`server/crates/domains/jmap/src/http/family/seam/call.rs:805-854`. Supply
the delegate ID on every delegated call. A null delegate selects the
self path. Keep the mailbox scope, primary address and target event stable
and pass the authenticated owner to revocation. Run each reducer in one
transaction without prelocking children. Propagate errors and roll back
failed requests. The review assumes no extra waits from surrounding work.

## State budget for the integrator

A manual upper bound is **478 states**. Each row counts compatible reply,
revocation and sharing phases for the indicated deletion phases. The lock
results and update history follow from these phases, counting a locked and an
unlocked grant separately and distinguishing a skipped share from a saved one.

| Deletion progress | Upper bound |
| --- | ---: |
| Primary case before the administrator chooses a user | 116 |
| Recipient user locked, then recipient mailbox locked | 2 × 48 |
| Recipient cascade pending commit | 24 |
| Recipient gone | 96 |
| Owner user locked | 64 |
| Owner mailbox locked, then mailbox cascade pending commit | 2 × 15 |
| Owner gone | 36 |
| Secondary mailbox case across all four phases | 6 + 3 + 3 + 4 |

For example, before deletion starts there are eight successful-path reply
positions and six sharing positions. Four reply positions hold the calendar
and exclude two sharing positions. Each of the first two revoke positions
therefore permits at most 40 pairs. Each of the two exclusive mailbox
positions permits only two reply and three sharing positions. A completed
revoke permits four reply and six sharing positions. This gives
`2 × 40 + 2 × 6 + 24 = 116`. Compare the full graph with the bound before
promotion. A smaller count alone does not establish coverage.

## Existing regression selectors

- `sql/tests/calendar_delegate_respond.pg:29-77` covers positive delegation,
  lock intent, revoked access and a stranger. The relation lock observation
  alone cannot establish row conflict ordering.
- `sql/tests/calendar_sharing.pg:196-240` checks grant and removal of a
  calendar ACL.
- `server/crates/domains/calendar/tests/mailbox_delete_deadlock_db.rs:451-503`
  `rsvp_and_calendar_update_vs_admin_mailbox_delete` exercises self RSVP on
  a deletable mailbox. `users_to_mailboxes_calendar_share_and_subscribe_vs_admin_user_delete`
  at `server/crates/domains/calendar/tests/mailbox_delete_deadlock_db.rs:505-568`
  races sharing against recipient deletion. The staged model adds the
  delegated interleavings and independent owner revoke.
