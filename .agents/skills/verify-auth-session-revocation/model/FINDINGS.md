# Auth session revocation findings

Source review at `9c6074047`. Traces below follow the model by inspection.
No checker, mutation or product test was run for this sync.

## OPEN — refresh grace conflicts with strict single use

`NoRefreshReplayAccepted` requires `Wins <= 1`. The shortest violating trace
from `Init` in `rotate` takes four actions. Each grant requires a proposal
and a separate committed write.

| Step | Action | Result |
| --- | --- | --- |
| 1 | `FirstCall` | Request A prepares the original parent. |
| 2 | `FirstCall` | A commits the rotation and receives a pair. |
| 3 | `SecondCall` | Within the inclusive grace window, B presents the same input and prepares the current successor. |
| 4 | `SecondCall` | B commits against that successor and receives a distinct pair. `Wins = 2`. |

The person and row locks serialize rotations. During grace the reducer
selects the live family tip for an unexpired, unrevoked rotated parent.
It compares the write proposal with that tip. A stale proposal retries.
Each matching write can therefore extend the chain, despite both requests
presenting the same input.

- `sql/reducers/rust_identity_refresh.sql:16-17,33-57,66-73` locks the parent, selects the tip within 30 seconds and rotates it. Late reuse with an otherwise eligible parent revokes all anchors.
- `server/bins/auth/src/lib.rs:1597-1629,1662-1673,1683-1706` reuses the presented hash, signs a fresh pair and releases it only on committed mint.
- `sql/tests/rust_identity_refresh.pg:12-23` expects retry, grace extension and denial at 31 seconds. `server/bins/auth/tests/oracle.rs:444-445,462,515-529,584-592,744,883-890` and `server/bins/auth/tests/oracle/reply.rs:95-99` expect repeat success and reject late, revoked and expired reuse.

The product tests encode grace. The strict invariant remains enabled pending
a policy decision. Regression coverage should count distinct committed pairs
for one input, including overlapping proposals, the inclusive boundary and
the first late sample.

## FIXED — quiet gateway reload lost live coverage

`cee7f7a6b` changed `DenylistState::merge_snapshot` at
`server/crates/authz/src/session_denylist.rs:87-97,206-232`. It now retains
live local rows in both indexes, even when a quiet snapshot omits a cutoff.
`quiet_reload_preserves_inverted_cutoffs_until_their_own_expiry` at
`server/crates/authz/src/session_denylist.rs:645-683` exercises the fix.

The historical shortest loss from `mirror` with `inverted = TRUE` was
`Publish(2) → Publish(1) → Reload`, where the number denotes the chosen
cutoff. Replacing the token list with the surviving row broke
`NoInvertedDenylistSuppression`. A subsequent `CheckAccess` at issue rank 2
before either expiry could also break `NoRevokedTokenAccepted`. At HEAD
`Reload` merges both lists and the probe is denied.

The W129B record at `cee7f7a6b` reported 188 distinct states when checking
the remediated properties separately from strict replay. The new independent
admission case adds 33 states by construction. The resulting estimate of 221
is for full exploration, before any early stop on a violation.

## FIXED — auth snapshot misses and invalid owners

W133 (`16d2cbe32`) replaced snapshot-only admission with a scoped durable
check. `server/bins/auth/src/revocations.rs:67-118` requires a loaded
snapshot, a positive actor and integer issue time. A miss requires a timely
explicit negative. `server/bins/auth/src/lib.rs:964-969` prepares access
before dispatch. `server/bins/auth/src/dpop.rs:107-147,171-222` records
permitted token digests for this request and checks membership before DPoP.
The regression selectors at `server/bins/auth/src/revocations.rs:134-179` are
`stale_snapshot_and_unavailable_store_deny_access` and
`snapshot_miss_requires_an_explicit_durable_negative`.

`ActorId::new(uid)` rejects `uid <= 0` at `server/crates/contracts/src/ids.rs:15-16,23-24`
and `server/bins/auth/src/revocations.rs:71-76`. With `zero` or `negative`,
`PrepareAccess → VerifyAccess` goes through `unlisted` to `denied`.
The unlink route at `server/bins/auth/src/lib.rs:1012-1014` uses
`server/bins/auth/src/saml.rs:212-216` and `server/bins/auth/src/totp.rs:5-25`
to reject the candidate before processing the link.

W152 (`91ad29679`) corrected the expected response for `unlink_floor_invalid_owner`
at `server/bins/auth/tests/saml_oracle.rs:393` and
`server/bins/auth/tests/saml_oracle/unlink.rs:43-49,68-81`. The signed zero-ID
fixture now expects HTTP 401 (`server/bins/auth/tests/common/factors.rs:103-107`).
The production guard dates to W133.

## Remaining caller obligations and coverage limits

- **Durable history.** The gateway guarantee assumes delivery of both notices. `server/crates/authz/src/principals.rs:2666-2686` opens the transaction before the reducer. `sql/dbschema/V001__baseline.sql:16995` uses transaction time for the cutoff. `sql/reducers/revoke_user_sessions.sql:52,74,108-111,157-175` uses statement time for expiry and replaces the prior account row. With reverse transaction-start order, `Publish(2) → Publish(1)` leaves only rank 1 in storage. A fresh process cannot reconstruct rank 2 from that row. The auth snapshot also replaces its rows (`server/crates/threat/src/denylist.rs:7-24`). A fresh scoped read cannot recover overwritten history. Cross-process coverage remains outside the loaded gateway proof.
- **Request boundary.** Callers must run preparation on the same request, verify the exact candidate, enforce binding where required and recheck authority at sensitive writes. The model assumes verified inputs, stable claims and correct user scoping. Each fallback credential needs its own decision. Refresh uses its own locked reducer.
- **Rotation.** The two calls must use the same verified input hash and actor. Return credentials only after a matching committed write. The model assumes an enabled account, successful signing and risk lookup, and an eligible family tip.
- **Eviction.** Supply the actual authentication time and retain the registry handle. Route media grants through the person fence. The worker must own the claim, record target success only after polling through the deadline and complete the effect only after all targets succeed. Delivery, lease recovery and physical disconnection remain caller or operational responsibilities.
