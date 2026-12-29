----------------------- MODULE AuthSessionRevocation -----------------------
EXTENDS Naturals

\* File names below resolve through the source map in SKILL.md.
\* Independent projections of the same account, not three successive phases.
\* session_denylist.rs:562-618 supplies two issue/cutoff ranks and two expiries.
\* rust_identity_refresh.sql:34-54,66-73 supplies one parent and two callers.
CONSTANT GraceSeconds
Marks == 1..2
Phases == {"ready", "original", "successor", "granted", "refused"}

VARIABLES
    scenario,
    \* V001__baseline.sql:16989-16999 and revoke_user_sessions.sql:27,83-86,132-150
    \* Order of expiries, notification history (oracle), surviving database rows.
    inverted, history, durable,
    \* session_denylist.rs:49-56,107-113,166-198,241-254,593-603
    \* Two mirrors, one quiescent reload and the current expiry boundary.
    tokens, protocols, reloaded, clock,
    \* policy_gate.rs:2768-2817, final issue rank checked and decision.
    probe, accepted,
    \* lib.rs:1519-1534,1592-1614 and rust_identity_refresh.sql:33-55,66-73
    \* Two requests present the SAME input. Age is sampled at grace and just after.
    first, second, age,
    \* revoke_user_sessions.sql:49-62, lib.rs:1604-1611
    \* Record the response count at revocation to distinguish earlier success.
    revoked, prior,
    \* identity_transition_execute.sql:321-329,362-409, admin_job_workers.rs:895-912,1043-1075
    effect, horizon, removal,
    \* session_denylist.rs:241-261 and registry.rs:76-115,117-160
    delivery, connection

cache == <<inverted, history, durable, tokens, protocols, reloaded, clock, probe, accepted>>
rotation == <<first, second, age, revoked, prior>>
eviction == <<effect, horizon, removal, delivery, connection>>
vars == <<scenario, cache, rotation, eviction>>

TypeOK ==
    /\ scenario \in {"mirror", "rotate", "evict"}
    /\ inverted \in BOOLEAN
    /\ history \in SUBSET Marks
    /\ durable \in {{}, {1}, {2}}
    /\ tokens \in SUBSET Marks
    /\ protocols \in SUBSET Marks
    /\ reloaded \in BOOLEAN
    /\ clock \in 0..1
    /\ probe \in 0..2
    /\ accepted \in BOOLEAN
    /\ first \in Phases
    /\ second \in Phases
    /\ age \in {0, GraceSeconds, GraceSeconds + 1}
    /\ revoked \in BOOLEAN
    /\ prior \in 0..1
    /\ effect \in {"idle", "queued", "running", "failed", "completed"}
    /\ horizon \in BOOLEAN
    /\ removal \in {"none", "early", "final"}
    /\ delivery \in 0..2
    /\ connection \in {"waiting", "open", "closed"}

\* Loaded empty mirror, two verified requests or one existing media admission
\* and an authenticated connection awaiting registration. See session_denylist.rs:69-76,187-188,
\* session.rs:11-52, lib.rs:1498-1513, identity_media_mint_fence.sql:41-50, registry.rs:74-90.
Init ==
    /\ scenario \in {"mirror", "rotate", "evict"}
    /\ inverted \in (IF scenario = "mirror" THEN BOOLEAN ELSE {FALSE})
    /\ history = {} /\ durable = {} /\ tokens = {} /\ protocols = {}
    /\ reloaded = FALSE /\ clock = 0 /\ probe = 0 /\ accepted = FALSE
    /\ first = "ready" /\ second = "ready" /\ age = 0
    /\ revoked = FALSE /\ prior = 0
    /\ effect = "idle" /\ horizon = FALSE /\ removal = "none"
    /\ delivery = 0 /\ connection = "waiting"

\* Cutoff is the rank itself. Expiry is ordered independently.
\* session_denylist.rs:430-468,487-493,562-578. Valid positive all-scope rows only.
Expiry(r) == IF inverted THEN 3 - r ELSE r
Live(rows) == {r \in rows : Expiry(r) > clock}
Dominates(a,b) == a >= b /\ Expiry(a) >= Expiry(b)
Insert(rows,r) ==
    IF Expiry(r) <= clock \/ (\E old \in Live(rows) : Dominates(old,r))
    THEN Live(rows)
    ELSE {old \in Live(rows) : ~Dominates(r,old)} \cup {r}

\* console.rs:264-281 -> conditional-access/src/sql.rs:644-649 -> rust_ca_admin_ops.sql:224-239.
\* Either person-lock order (identity_auth_local_mint_fence.sql:20-22).
\* revoke_user_sessions.sql:27,49,83-86,132-150 deletes the old all row unconditionally.
\* Observe after each commit and notification under the state mutex
\* (session_denylist.rs:241-255,578-590). No intervening observer in this slice.
Publish ==
    /\ scenario = "mirror" /\ probe = 0
    /\ \E r \in Marks \ history :
        /\ durable' = {r}
        /\ history' = history \cup {r}
        /\ tokens' = Insert(tokens,r)
        /\ protocols' = Insert(protocols,r)
    /\ UNCHANGED <<scenario, inverted, reloaded, clock, probe, accepted, rotation, eviction>>

\* One successful read after both deliveries, no racing generation change.
\* capability.rs:4518-4544, session_denylist.rs:59-70,166-201. The refresh mutex
\* serializes reads. DenylistState::merge_snapshot unconditionally merges both
\* token and protocol indexes with existing live process-local rows.
Reload ==
    /\ scenario = "mirror" /\ probe = 0 /\ history = Marks /\ ~reloaded
    /\ reloaded' = TRUE
    /\ \E r \in durable :
        /\ tokens' = Insert(tokens,r)
        /\ protocols' = Insert(protocols,r)
    /\ UNCHANGED <<scenario, inverted, history, durable, clock, probe, accepted, rotation, eviction>>

\* session_denylist.rs:107-113,593-603. Stale stored rows cease to match at equality.
ReachExpiry ==
    /\ scenario = "mirror" /\ probe = 0 /\ history = Marks /\ clock = 0
    /\ clock' = 1
    /\ UNCHANGED <<scenario, inverted, history, durable, tokens, protocols,
                   reloaded, probe, accepted, rotation, eviction>>

\* session_denylist.rs:107-113,471-484 and policy_gate.rs:2775-2817.
\* Loaded mirror, successful database lookup, no other denial.
CheckAccess ==
    /\ scenario = "mirror" /\ probe = 0
    /\ probe' \in Marks
    /\ accepted' = ~(\E r \in Live(tokens \cup durable) : probe' <= r)
    /\ UNCHANGED <<scenario, inverted, history, durable, tokens, protocols,
                   reloaded, clock, rotation, eviction>>

\* lib.rs:1519-1534,1567-1576,1592-1614, session.rs:111-157, identity/src/sql.rs:2048-2055.
\* Each call independently takes the person fence and locks the parent and,
\* during grace, the live family tip (rust_identity_refresh.sql:16-17,33-55).
\* The first success advances the tip. The second ends this two-request experiment.
Wins == (IF first = "granted" THEN 1 ELSE 0) + (IF second = "granted" THEN 1 ELSE 0)
Tip == IF Wins = 0 THEN "original" ELSE "successor"
Finished(p) == p \in {"granted", "refused"}
LateReuse == Wins > 0 /\ age > GraceSeconds

\* rust_identity_refresh.sql:34-57,66-73. Re-derive on both calls.
\* A changed proposal retries without writing. A read alone never grants.
Result(p) ==
    IF revoked \/ LateReuse THEN "refused"
    ELSE IF p = "ready" THEN Tip
    ELSE IF p # Tip THEN "ready"
    ELSE "granted"

\* rust_identity_refresh.sql:51-54, revoke_user_sessions.sql:49-62.
\* Late reuse also invalidates every anchor under the same lock.
Call(p) ==
    /\ scenario = "rotate" /\ ~Finished(p)
    /\ revoked' = (revoked \/ LateReuse)
    /\ prior' = (IF LateReuse /\ ~revoked THEN Wins ELSE prior)
    /\ age' = (IF Result(p) = "granted" /\ Wins = 0 THEN GraceSeconds ELSE age)
    /\ UNCHANGED <<scenario, cache, eviction>>

\* Two instances of AuthServer::refresh_admitted, lib.rs:1519-1534,1592-1614.
FirstCall == Call(first) /\ first' = Result(first) /\ UNCHANGED second
SecondCall == Call(second) /\ second' = Result(second) /\ UNCHANGED first

\* rust_identity_refresh.sql:40-54 and rust_identity_refresh.pg:20-23.
EndGrace ==
    /\ scenario = "rotate" /\ Wins = 1 /\ ~revoked /\ age = GraceSeconds
    /\ ~(Finished(first) /\ Finished(second))
    /\ age' = GraceSeconds + 1
    /\ UNCHANGED <<scenario, first, second, revoked, prior, cache, eviction>>

\* rust_ca_admin_ops.sql:234-239, revoke_user_sessions.sql:49-62.
\* An administrator can win the person fence between the read and the write.
RevokeFamilyAnchors ==
    /\ scenario = "rotate" /\ ~revoked
    /\ ~(Finished(first) /\ Finished(second))
    /\ revoked' = TRUE /\ prior' = Wins
    /\ UNCHANGED <<scenario, first, second, age, cache, eviction>>

\* identity_transition_execute.sql:125-127,321-329,362-409. One forward
\* transition with one unexpired media target. The person lock covers enqueue.
CommitTransition ==
    /\ scenario = "evict" /\ effect = "idle"
    /\ effect' = "queued"
    /\ UNCHANGED <<scenario, cache, rotation, horizon, removal, delivery, connection>>

\* session_denylist.rs:241-261,400-410. First all row, attached sink.
\* Dispatch occurs after releasing the mirror mutex.
Dispatch ==
    /\ scenario = "evict" /\ effect # "idle" /\ delivery = 0
    /\ delivery' = 1
    /\ UNCHANGED <<scenario, cache, rotation, effect, horizon, removal, connection>>

\* registry.rs:63-71,117-160,190-198. Apply under registry mutex, then signal close.
\* The connection authenticated exactly at the cutoff. Model return from apply.
ApplyToProtocol ==
    /\ scenario = "evict" /\ delivery = 1
    /\ delivery' = 2
    /\ connection' = (IF connection = "open" THEN "closed" ELSE connection)
    /\ UNCHANGED <<scenario, cache, rotation, effect, horizon, removal>>

\* registry.rs:74-115. The same mutex orders registration against apply.
Register ==
    /\ scenario = "evict" /\ connection = "waiting"
    /\ connection' = (IF delivery = 2 THEN "closed" ELSE "open")
    /\ UNCHANGED <<scenario, cache, rotation, effect, horizon, removal, delivery>>

\* identity_transition_effect_claim.sql:20-63, admin_job_workers.rs:962-995.
\* One due target, uncontested row lock, current worker owns the claim.
Claim ==
    /\ scenario = "evict" /\ effect = "queued"
    /\ effect' = "running"
    /\ UNCHANGED <<scenario, cache, rotation, horizon, removal, delivery, connection>>

\* admin_job_workers.rs:895-912,1043-1075. One representative early poll.
Remove ==
    /\ scenario = "evict" /\ effect = "running"
    /\ (removal = "none" \/ (removal = "early" /\ horizon))
    /\ removal' = (IF horizon THEN "final" ELSE "early")
    /\ UNCHANGED <<scenario, cache, rotation, effect, horizon, delivery, connection>>

\* identity_transition_execute.sql:378-391, admin_job_workers.rs:904-910.
ReachHorizon ==
    /\ scenario = "evict" /\ effect \in {"queued", "running"} /\ ~horizon
    /\ horizon' = TRUE
    /\ UNCHANGED <<scenario, cache, rotation, effect, removal, delivery, connection>>

\* admin_job_workers.rs:970-973,1053-1065,1096-1105, identity_transition_effect_fail.sql:58-78.
FailRemoval ==
    /\ scenario = "evict" /\ effect = "running" /\ removal # "final"
    /\ effect' = "failed"
    /\ UNCHANGED <<scenario, cache, rotation, horizon, removal, delivery, connection>>

\* admin_job_workers.rs:970-973,1062-1089, identity_transition_effect_complete.sql:23-62.
\* Successful target update and completion by the current owner, no lease loss.
Complete ==
    /\ scenario = "evict" /\ effect = "running" /\ removal = "final"
    /\ effect' = "completed"
    /\ UNCHANGED <<scenario, cache, rotation, horizon, removal, delivery, connection>>

\* identity_media_mint_fence.sql:29-39 and identity_transition_admission_allowed.sql:21-38.
\* Enabled user, auth effect already complete. Failed security effects still block mint.
MediaAllowed == effect \notin {"queued", "running", "failed"}

\* Oracle uses every delivered row, never the surviving database or cache alone.
\* session_denylist.rs:562-618, policy_gate.rs:2788-2792. Check all remaining
\* time ranks including the current instant, independently of Dominates.
Covers(rows) ==
    \A r \in history, t \in clock..1 :
        Expiry(r) > t => (\E kept \in rows : kept >= r /\ Expiry(kept) > t)

NoInvertedDenylistSuppression == Covers(tokens) /\ Covers(protocols)

\* policy_gate.rs:2775-2817, rust_identity_refresh.sql:37-39,55-57,
\* registry.rs:92-99,143-159, admin_job_workers.rs:903-910,1062-1065.
NoRevokedTokenAccepted ==
    /\ (accepted => ~(\E r \in history : probe <= r /\ clock < Expiry(r)))
    /\ (revoked => Wins <= prior)
    /\ (delivery = 2 => connection # "open")
    /\ (MediaAllowed => effect = "idle" \/ (horizon /\ removal = "final"))
    /\ (effect = "completed" => horizon /\ removal = "final")

\* Strict single use of the presented token, even inside the documented
\* grace window (rust_identity_refresh.sql:34-54, rust_identity_refresh.pg:20).
NoRefreshReplayAccepted == Wins <= 1

\* Harness bounds only. Failed media work stays fenced pending operator retry.
\* lib.rs:1604-1614, policy_gate.rs:2806-2817, identity_transition_effect_fail.sql:71-78.
Done ==
    /\ \/ scenario = "mirror" /\ probe # 0
       \/ scenario = "rotate" /\ Finished(first) /\ Finished(second)
       \/ /\ scenario = "evict" /\ delivery = 2 /\ connection # "waiting"
          /\ effect \in {"completed", "failed"}
    /\ UNCHANGED vars

Next ==
    \/ Publish
    \/ Reload
    \/ ReachExpiry
    \/ CheckAccess
    \/ FirstCall
    \/ SecondCall
    \/ EndGrace
    \/ RevokeFamilyAnchors
    \/ CommitTransition
    \/ Dispatch
    \/ ApplyToProtocol
    \/ Register
    \/ Claim
    \/ Remove
    \/ ReachHorizon
    \/ FailRemoval
    \/ Complete
    \/ Done
=============================================================================
