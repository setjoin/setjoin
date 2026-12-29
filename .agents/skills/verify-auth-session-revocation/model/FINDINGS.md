# Auth session revocation findings

These are source-derived counterexamples at `c14fa3552226c11af28ec7e4c3f9b3d6994879e9`.
They await central model checking and product confirmation.

## Fresh pairs can be returned twice for one input

**Affected property** — `NoRefreshReplayAccepted`.

1. Two eligible requests present the same original refresh token. The first reads its proposal and commits a rotation. It receives a new pair.
2. Within the inclusive 30-second window the second request presents the original. The reducer sees a rotated, unexpired and unrevoked parent. It selects the current unrotated family member and proposes that member as the next parent.
3. The second write still matches that proposal. The server rotates the replacement and returns a second fresh pair. If both requests prepared the original first, the stale write instead retries and can reach the same outcome.

The person and row locks serialize writes. The input can still authorize two successive writes because grace redirects it to the newest family member. A second holder could keep access after the first holder renews.

- `sql/reducers/rust_identity_refresh.sql:16-17,33-54,66-73` selects and locks the tip, compares the proposal and advances the chain.
- `server/bins/auth/src/lib.rs:1519-1534,1567-1576,1592-1614` creates a fresh pair on each successful write.
- `sql/tests/rust_identity_refresh.pg:15-23` explicitly expects grace to extend the tip. `server/bins/auth/tests/oracle.rs:603,742` and `server/bins/auth/tests/oracle/reply.rs:92-96` distinguish repeat success from late, revoked and expired reuse.

This conflicts with the ticket's strict single-use requirement. The existing tests suggest intentional grace. Confirm that policy before changing the product. A regression should count fresh pairs for one original input, including overlapping proposals, the grace boundary and late denial.

## A reload can forget a still-active cutoff

**Affected properties** — `NoInvertedDenylistSuppression` and `NoRevokedTokenAccepted`.

1. Transaction A begins first and pauses before its revocation statement. Transaction B begins later, revokes the same account and commits. B has the later cutoff and the earlier expiry.
2. A now executes its statement and obtains the person lock. Its cutoff still reflects the earlier transaction start. Its expiry reflects the later statement start. It deletes B's row and inserts its own. Both notifications reach the same loaded process.
3. Local compaction initially retains both incomparable rows. A successful snapshot begun after both notifications reads only A. No generation change triggers a merge of prior token rows. The protocol index retains B while the token list loses it.
4. Before either expiry, consider a valid access credential issued after A began and at or before B began. B covered it. Neither the refreshed token list nor the durable revocation query now sees B. This revocation check can pass despite B's original decision.

The person lock orders writes but does not order transaction starts. Replacing every account row assumes that the last writer dominates all preceding rows on both dimensions. A user who revoked access could see a previously blocked credential pass this check again.

- `server/crates/authz/src/principals.rs:2666-2686` separates transaction opening from the reducer call. `sql/dbschema/V001__baseline.sql:16989-16999` defaults the cutoff to transaction time.
- `sql/reducers/revoke_user_sessions.sql:27,49,83-86,132-150` derives expiry from statement time and replaces the account row under the person fence.
- `server/crates/authz/src/session_denylist.rs:166-198,241-255,437-468` distinguishes snapshot replacement from notification compaction. `server/crates/pg/src/capability.rs:4518-4543` loads only surviving active rows.
- `server/crates/authz/src/policy_gate.rs:2775-2817` checks both sources. Other authorization checks may independently deny a request.

A regression should use two distinct transaction start times spanning an issue instant, reverse the order of the revocation statements, deliver both notices and perform a quiet reload. Check coverage before and after the reload in both mirrors and in the durable read. The existing notification test at `server/crates/authz/src/session_denylist.rs:562-618` does not exercise database replacement.

## W129B Remediation (`cee7f7a6b`)

- `fvh-p1-auth-denylist` updates `DenylistState::merge_snapshot` (`server/crates/authz/src/session_denylist.rs:59-70`) to unconditionally merge incoming DB rows with live process-local rows via `compact_rows`.
- Model `Reload` synced (`tokens' = Insert(tokens, r)`). Live OpenJDK 21 TLC:
  - Remediated invariants (`NoRevokedTokenAccepted`, `NoInvertedDenylistSuppression`): **`RC=0`**, 366 generated / 188 distinct states.
  - Full `AuthSessionRevocation.cfg` (retaining unweakened `NoRefreshReplayAccepted`): **`RC=12`** (299 generated / 171 distinct states) due to the open 30-second refresh-grace policy question.
  - Scratch mutation reverting `tokens' = Live(durable)` caught **`RC=12`** (`NoInvertedDenylistSuppression`, 6 states).
- Residual note: `sql/reducers/revoke_user_sessions.sql:85` still deletes prior `scope='all'` rows in PostgreSQL, so a cold-starting replica without prior `NOTIFY` can still miss an overwritten row.
