# Tenant isolation findings at `9c6074047`

Source review against `4bb53b4d7` found no current code violation of the five bounded invariants. There is no current failure trace to report. The previous model treated a present grant as sufficient for a delegated reply and cited the old grant lock after the event lock. It could not distinguish a matching caller from a mismatched one. The staged model separates those outcomes and adds the platform and calendar-sharing decisions below.

This review did not run TLC, render the chart, execute mutations or run database tests. The sequences below are reconstructed from source. Record measured state counts, runtime and deadlock results separately when executing the skill.

The manual estimate is 491 distinct states. The start and single-decision cases contribute 305 (one start, 104 pool, 12 scoped SQL, 16 platform, 12 sharing and 160 inbox). The two-transaction cases contribute 68 deletion and 80 matching reply states. The four extra reply mismatches add 38 states, with eight per mailbox mismatch and eleven per helper rejection. The terminal self-loop adds no states.

## FIXED at HEAD

### Delegated RSVP grant lock — W151, `46bf1094d`

An ordinary delegate with a valid grant selected the manager mailbox and event, then tried to lock the grant under caller RLS. The owner-only update policy could hide the row from the locking read, so the delegate received a forbidden result before the attendee write. See the old `sql/reducers/calendar_itip.sql:28-59` at `4bb53b4d7` and `sql/dbschema/V017__a03_shared_send.sql:62-78`.

At `sql/reducers/calendar_itip.sql:5-33,58-69`, the primary mailbox and attendee must match before a delegated response proceeds. The worker-owned `calendar_lock_rsvp_grant` checks ordinary caller scope and actor binding, then takes ordered share locks on qualifying grants. The caller locks the calendar and event and performs both writes at `sql/reducers/calendar_itip.sql:71-100`. A revoke that commits first leaves no qualifying row. A reply that locks first retains authority through its write. The mailbox lock alone serializes the two modeled commands, so this race cannot independently establish that the grant lock works against other writers.

### Calendar share target deletion — W147, `a75ea6a8c`

Resolve a target user, let deletion commit, then acquire no user lock for that id. The prior ACL loop still used the resolved changes and could attempt an insert for a vanished user, aborting with `23503`. See `sql/reducers/calendar_sharing.sql:326-335,365-367,383-385` at `4bb53b4d7`.

At `sql/reducers/calendar_sharing.sql:331-349,374-398`, the reducer retains the ids returned by ordered `FOR KEY SHARE` reads, checks both mailboxes, rechecks calendar ownership under lock and iterates only `v_locked_uids`. The missing user gets no ACL write. The calendar update and notification can still occur at `sql/reducers/calendar_sharing.sql:401-410`.

### Platform route scope — `0b5831f54`

A confined assignment could satisfy an ordinary permission check with no domain id. The previous platform admission converted absent domain to zero and relied on the permission list for global restrictions at `server/crates/domains/platform/src/http/admission.rs:69-92` in `4bb53b4d7`. That path lacked a route-specific global proof check.

At `server/crates/domains/platform/src/http/admission.rs:37-42,95-116,127-149`, `AdminScope::Global` rejects an enforced domain and requires unrestricted permission. A domain route with no filter requires the same proof. Only a positive filter permits the ordinary proof on that route. This finding concerns platform admission only.

## Caller obligations

- Rebuild the guard after rotation. Supply distinct nonzero tags derived consistently from resolved credentials and fresh facts from the same pinned backend. Review static statements and ownership predicates independently. `server/crates/db/src/pool_guard.rs:1-3,17-41,70-105,107-155,157-240` and `server/crates/db/src/pool_guard/tests.rs:15-218` are unchanged since the prior sync.
- Bind a verified positive restriction for the modeled SQL operations. Zero removes the domain predicate. Establish unfiltered authority separately and preserve any narrower object restrictions. The identity and mailbox adapters derive their own scope at `server/crates/admin-adapters/src/admin_identity.rs:222-239,328-335` and `server/crates/http-adapters/src/mailboxes.rs:493-516,593-601,686-702`. Platform admission does not prove these callers satisfy that obligation.
- Resolve the actor, folder and item from trusted sources. Pin and rotate grant generations, supply no grant on ambiguous reads and serialize every evaluation and effect with revocation, including retries and delivery. See `server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:1-8,60-76,148-166`.
- Use trusted transaction-local user and mailbox settings. A privileged caller must bind the actor and mailbox itself. The helper still requires a matching grant. See `sql/dbschema/V001__baseline.sql:2997-3014,3059-3078` and `sql/reducers/calendar_itip.sql:13-26`. Keep grant checks and writes in one transaction. The bounded cases omit other writers, extra rows, implicit locks and deployment policy enforcement.

## Regression selectors

- Platform scope tests at `server/crates/domains/platform/src/http/admission.rs:127-149` and inbox generation tests at `server/crates/domains/mailboxes/src/delegate_inbox_guard.rs:361-378`.
- `rsvp_on_behalf_requires_a_calendar_grant` at `server/crates/domains/jmap/src/http/family/seam/call.rs:3961-3999,4056-4072` checks that valid grants reach event lookup. `sql/tests/calendar_delegate_respond.pg:28-78` covers a successful reply, relation lock evidence, revoked grant and stranger. A relation lock observation alone cannot establish row-level contention.
- `users_to_mailboxes_calendar_share_and_subscribe_vs_admin_user_delete` at `server/crates/domains/calendar/tests/mailbox_delete_deadlock_db.rs:505-543` exercises the competing share and deletion. The model's `lostUser` case isolates the ordering where deletion wins before the target lock.
