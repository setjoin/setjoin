# Meet lobby and recording findings

Source review at `9c6074047`. The sequences below are the shortest paths
by inspection in the bounded model. They are not measured TLC results or
evidence from a deployment. See the [source map](../SKILL.md#source-map)
for path prefixes.

## Open — committed revocation precedes remote disconnection

`NoRevokedLiveMedia` applies at commit. For visitors, losing current
approval also implicates `NoUnadmittedGuestMedia`.

| Subject | Shortest trace with a still-valid token | Shortest trace with active media |
| --- | --- | --- |
| Public visitor | `Admit → IssueToken → Revoke` | `Admit → IssueToken → Connect → Revoke` |
| Member or signed-in guest | `ReadGrant → IssueToken → Revoke` | `ReadGrant → IssueToken → Connect → Revoke` |

The active-media traces assume an established connection continues until
removed. Insert `ExpireToken` immediately before `Revoke` to isolate this
failure from any assumption about token reuse. Expiry does not disconnect a
participant (`M/rtc_session_policy.rs:6-8`). At the last step, `connected`
is true and `eviction` is pending. A subsequent `RemovalFails` can prolong
the gap. Even immediate success on the next step leaves the gap at commit.

- **Kick.** `sql/reducers/meeting_control.sql:247-264,278-290,352-353`
  resolves the current room, stamps the ban and denies a public request.
  `server/crates/domains/meet/src/http/mod.rs:941-946` commits the kick
  before awaiting `M/livekit.rs:479-491`. Failure returns 502. The breakout
  reconciliation at `M/worker.rs:810-823,868-893` uses active assignments
  that exclude banned participants (`C/worker-adapters/src/meet_worker.rs:710-721`).
  This path alone cannot establish the retry promised by the error text.
- **Account disable.** `G/lib.rs:236-270`, `G/sql.rs:192-201` and
  `S/rust_guest_status.sql:3-15` enter the lifecycle reducer.
  `sql/reducers/guest_account.sql:561-621` disables the user, snapshots
  exact eviction targets and closes requests and participant rows.
  `server/crates/admin-adapters/src/guests.rs:726-736` attempts an optional
  five-second drain after commit and returns 204 even if that attempt fails.
  `C/worker-adapters/src/guest_worker.rs:62-102,173-210` claims work before
  the remote call and schedules further attempts, including after success
  or absence before the horizon. The app session revocation change in
  `9255d4695` at `S/guest_account.sql:607-609` leaves this ordering intact.

**Conditional token outcome.** The shorter token-only traces assume the SFU
still accepts the signed grant. For possible re-entry append
`RemoveParticipant → Connect` to the active-media trace before expiry.
`M/rtc.rs:230-260,271-306` proxies eligible signaling. Its cookie and TLS
checks provide no evidence of token invalidation. Check the deployed SFU
and any independent admission fence before classifying re-entry.

## Open under the stop assumption — caption delivery can precede cancellation

The shortest `NoUnconsentedCaptionExposure` traces are
`QueueResult → StopCaptions → PublishResult` for previously permitted audio
and `StopCaptions → QueueResult → PublishResult` for later intake.
Assume withdrawal coincides with a committed caption stop, a subscribed
track and a connected publisher. Delay delivery of the stop to the bot.

`server/crates/domains/meet/src/http/b.rs:364-381` commits before the room
lookup and stop call. `server/bins/asrbot/src/registry.rs:109-115` cancels
when the call arrives. `A/session.rs:119-139` propagates cancellation.
`A/worker.rs:207-246,264-279,317-354` checks cancellation and result quality.
The publisher at `server/bins/asrbot/src/session.rs:97-116` can still send
without a fresh consent decision in this interval. Once cancellation is
visible it wins a tie. `QueueResult → StopCaptions → CancelWorker` discards
the queued result.

The permission contracts at `M/live_caption_policy.rs:247-301,643-664` and
`A/consent_gate.rs:126-159` require authorization through publication. The
trace assumes no independent delivery fence. It does not establish how
every withdrawal reaches the bot or a defect in the recording planner.

## FIXED at `9c6074047`

- **Late mint after revocation — `251023b16`.** The old authenticated
  sequence `ReadGrant → Revoke → IssueToken` now ends in `RefuseLateMint`.
  `M/http/mod.rs:894-923,1104-1131` prepares the room outside the transaction.
  `M/lib.rs:549-614` reacquires authority through `S/meeting_breakout.sql:188-260`,
  checks `M/sql.rs:274-293` and signs the recomposed grant before commit.
  Explicit breakout rejoin can tolerate a prior departure, never a ban.
  A public poll formerly could read approval, lose it, then sign.
  `M/http/mod.rs:1448-1464,1482-1518` now signs inside the poll transaction
  (`C/pg/src/capability.rs:3772-3776,3805-3809`) under the meeting lock
  (`S/meeting_lobby.sql:132-147`, `S/meeting_activity_lock.sql:7-20`).
  After `Admit → Revoke`, the denied request returns no grant. Bare denied
  or expired replies remain HTTP 200. Guest lifecycle refusal BZ219 maps
  to 403 (`M/http/mod.rs:709,1474-1477,1660-1678`).
- **Shared pending cap — `9255d4695`.** Previously 100 public knocks could
  block creation of a signed-in request. Expired pending rows also counted.
  `sql/reducers/meeting_lobby.sql:92-104` counts live pending rows with the
  same user-ID nullness. `CreateKnock` checks both directions. The separate
  library at `M/lobby_guest_policy.rs:147-151,283-288` still uses a single
  list. Do not substitute its capacity check for the reducer.
- **Signaling transport and cookies — `16d2cbe32`.** The old proxy rebuilt
  secure upstreams as HTTP and passed cookie headers. `ProxySignal` now
  models rejection of remote plaintext, TLS preservation and filtering
  on ordinary and upgraded responses. See `M/livekit.rs:61-77` and
  `M/rtc.rs:30-56,146-150,180-207,256-277`. The follow-up `58dd32da0`
  kept the transport choice and error handling at `M/rtc.rs:180-207,271-274`.

## Caller obligations and verification limits

- Feed verified identities and committed facts in order. Bind each poll to
  its meeting, request and secret. Keep the durable and local mint windows
  distinct from token expiry. Assume no intervening re-admission.
- Dispatch returned actions for every affected room, including connecting
  seats. Retain failed work and reconcile through the stale-token horizon.
  The single retry represents a possible success, with no progress guarantee.
- Serialize consent and roster changes with capture and delivery, discard
  queued work on stop and use a fresh generation for restart. Keep authority,
  version, consent and hold stable through use of a recording plan. Withhold
  the original on redaction and quarantine held copies without editing them.
- The previous skill described a dedicated late-mint run while its shipped
  configuration omitted that selector and `IssueToken` always cleared
  `lateIssue`. The staged model records the actual revocation flag at signing
  and checks `NoLateMintAfterRevoke` independently. Prior counts do not
  qualify this revision. Run all selectors and scratch mutations centrally.
