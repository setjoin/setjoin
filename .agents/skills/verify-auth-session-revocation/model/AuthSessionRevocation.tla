----------------------- MODULE AuthSessionRevocation -----------------------
EXTENDS Integers

\* File names below resolve through the source map in SKILL.md.
\* Independent projections of account state and request admission.
\* session_denylist.rs:645-735 supplies two issue/cutoff ranks and two expiries.
\* rust_identity_refresh.sql:34-54,66-73 supplies one parent and two callers.
CONSTANT GraceSeconds
Marks == 1..2
Phases == {"ready", "original", "successor", "granted", "refused"}

Scenarios == {"mirror", "rotate", "evict", "auth"}
\* One fault per candidate. Other checks succeed unless sampled here.
Samples == {"clean", "unloaded", "missingUid", "zero", "negative", "badIat",
            "snapshot", "revoked", "unavailable", "different", "badProof"}

VARIABLES
    scenario,
    \* revocations.rs:67-118, dpop.rs:105-148,168-222. Request-local decision.
    sample, admission,
    \* V001__baseline.sql:16989-16999 and revoke_user_sessions.sql:52,108-111,157-175
    \* Order of expiries, notification history (oracle), surviving database rows.
    inverted, history, durable,
    \* session_denylist.rs:76-97,147-154,206-232,267-283,645-683
    \* Two mirrors, one quiescent reload and the current expiry boundary.
    tokens, protocols, reloaded, clock,
    \* policy_gate.rs:2766-2816, final issue rank checked and decision.
    probe, accepted,
    \* lib.rs:1614-1629,1687-1709 and rust_identity_refresh.sql:33-55,66-73
    \* Two requests present the SAME input. Age is sampled at grace and just after.
    first, second, age,
    \* revoke_user_sessions.sql:74-87, lib.rs:1699-1706
    \* Record the response count at revocation to distinguish earlier success.
    revoked, prior,
    \* identity_transition_execute.sql:321-329,362-409, admin_job_workers.rs:895-912,1043-1075
    effect, horizon, removal,
    \* session_denylist.rs:267-283 and registry.rs:76-115,117-160
    delivery, connection

cache == <<inverted, history, durable, tokens, protocols, reloaded, clock, probe, accepted>>
rotation == <<first, second, age, revoked, prior>>
eviction == <<effect, horizon, removal, delivery, connection>>
context == <<scenario, sample, admission>>
vars == <<context, cache, rotation, eviction>>

TypeOK ==
    /\ scenario \in Scenarios
    /\ sample \in Samples
    /\ admission \in {"pending", "listed", "unlisted", "admitted", "denied"}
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

\* One access candidate, a loaded empty mirror, two refresh requests, or one
\* media admission and a pending registration. See session_denylist.rs:76-97,206-214,
\* session.rs:11-52, lib.rs:1597-1606, identity_media_mint_fence.sql:41-50, registry.rs:74-90.
Init ==
    /\ scenario \in Scenarios
    /\ sample \in (IF scenario = "auth" THEN Samples ELSE {"clean"})
    /\ admission = "pending"
    /\ inverted \in (IF scenario = "mirror" THEN BOOLEAN ELSE {FALSE})
    /\ history = {} /\ durable = {} /\ tokens = {} /\ protocols = {}
    /\ reloaded = FALSE /\ clock = 0 /\ probe = 0 /\ accepted = FALSE
    /\ first = "ready" /\ second = "ready" /\ age = 0
    /\ revoked = FALSE /\ prior = 0
    /\ effect = "idle" /\ horizon = FALSE /\ removal = "none"
    /\ delivery = 0 /\ connection = "waiting"

\* lib.rs:964-969, dpop.rs:107-147. Start with cleared request extensions.
\* revocations.rs:67-118 and ids.rs:15-16,23-24. Test presence separately
\* from ActorId positivity. Only a timely, explicit durable negative passes.
CandidateUid == CASE sample = "zero" -> 0
                  [] sample = "negative" -> -1
                  [] OTHER -> 1
Allows ==
    /\ sample # "unloaded"
    /\ sample # "missingUid"
    /\ CandidateUid > 0
    /\ sample # "badIat"
    /\ sample # "snapshot"
    /\ sample # "revoked"
    /\ sample # "unavailable"

PrepareAccess ==
    /\ scenario = "auth" /\ admission = "pending"
    /\ admission' = (IF Allows THEN "listed" ELSE "unlisted")
    /\ UNCHANGED <<scenario, sample, cache, rotation, eviction>>

\* dpop.rs:11-14,171-222. A listed digest only authorizes its own token.
\* Assume a verified access type. Abstract proof verification as one result.
VerifyAccess ==
    /\ scenario = "auth" /\ admission \in {"listed", "unlisted"}
    /\ admission' = (IF admission = "listed" /\ sample # "different" /\ sample # "badProof"
                     THEN "admitted" ELSE "denied")
    /\ UNCHANGED <<scenario, sample, cache, rotation, eviction>>

\* Cutoff is the rank itself. Expiry is ordered independently.
\* session_denylist.rs:453-492,510-516,687-705. Valid positive all-scope rows only.
Expiry(r) == IF inverted THEN 3 - r ELSE r
Live(rows) == {r \in rows : Expiry(r) > clock}
Dominates(a,b) == a >= b /\ Expiry(a) >= Expiry(b)
Insert(rows,r) ==
    IF Expiry(r) <= clock \/ (\E old \in Live(rows) : Dominates(old,r))
    THEN Live(rows)
    ELSE {old \in Live(rows) : ~Dominates(r,old)} \cup {r}

\* console.rs:264-281 -> conditional-access/src/sql.rs:644-649 -> rust_ca_admin_ops.sql:224-239.
\* Either person-lock order (identity_auth_local_mint_fence.sql:20-22).
\* revoke_user_sessions.sql:27-34,52,74,108-111,157-175 replaces the all row.
\* Observe after each commit and notification under the state mutex
\* (session_denylist.rs:267-283,694-707). No intervening observer in this slice.
Publish ==
    /\ scenario = "mirror" /\ probe = 0
    /\ \E r \in Marks \ history :
        /\ durable' = {r}
        /\ history' = history \cup {r}
        /\ tokens' = Insert(tokens,r)
        /\ protocols' = Insert(protocols,r)
    /\ UNCHANGED <<context, inverted, reloaded, clock, probe, accepted, rotation, eviction>>

\* One successful read after both deliveries, no concurrent notification.
\* capability.rs:4518-4543, session_denylist.rs:87-97,206-232. The refresh mutex
\* serializes reads. DenylistState::merge_snapshot unconditionally merges both
\* token and protocol indexes with existing live process-local rows.
Reload ==
    /\ scenario = "mirror" /\ probe = 0 /\ history = Marks /\ ~reloaded
    /\ reloaded' = TRUE
    /\ \E r \in durable :
        /\ tokens' = Insert(tokens,r)
        /\ protocols' = Insert(protocols,r)
    /\ UNCHANGED <<context, inverted, history, durable, clock, probe, accepted, rotation, eviction>>

\* session_denylist.rs:147-154,679-683. Stale stored rows cease to match at equality.
ReachExpiry ==
    /\ scenario = "mirror" /\ probe = 0 /\ history = Marks /\ clock = 0
    /\ clock' = 1
    /\ UNCHANGED <<context, inverted, history, durable, tokens, protocols,
                   reloaded, probe, accepted, rotation, eviction>>

\* session_denylist.rs:147-154,494-508 and policy_gate.rs:2773-2815.
\* Loaded mirror, successful database lookup, no other denial.
CheckAccess ==
    /\ scenario = "mirror" /\ probe = 0
    /\ probe' \in Marks
    /\ accepted' = ~(\E r \in Live(tokens \cup durable) : probe' <= r)
    /\ UNCHANGED <<context, inverted, history, durable, tokens, protocols,
                   reloaded, clock, rotation, eviction>>

\* lib.rs:1614-1629,1662-1673,1683-1709, session.rs:111-157, identity/src/sql.rs:2081-2098.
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

\* rust_identity_refresh.sql:51-54, revoke_user_sessions.sql:74-87.
\* Late reuse also invalidates every anchor under the same lock.
Call(p) ==
    /\ scenario = "rotate" /\ ~Finished(p)
    /\ revoked' = (revoked \/ LateReuse)
    /\ prior' = (IF LateReuse /\ ~revoked THEN Wins ELSE prior)
    /\ age' = (IF Result(p) = "granted" /\ Wins = 0 THEN GraceSeconds ELSE age)
    /\ UNCHANGED <<context, cache, eviction>>

\* Two instances of AuthServer::refresh_admitted, lib.rs:1614-1629,1687-1709.
FirstCall == Call(first) /\ first' = Result(first) /\ UNCHANGED second
SecondCall == Call(second) /\ second' = Result(second) /\ UNCHANGED first

\* rust_identity_refresh.sql:40-54 and rust_identity_refresh.pg:20-23.
EndGrace ==
    /\ scenario = "rotate" /\ Wins = 1 /\ ~revoked /\ age = GraceSeconds
    /\ ~(Finished(first) /\ Finished(second))
    /\ age' = GraceSeconds + 1
    /\ UNCHANGED <<context, first, second, revoked, prior, cache, eviction>>

\* rust_ca_admin_ops.sql:234-239, revoke_user_sessions.sql:74-87.
\* An administrator can win the person fence between the read and the write.
RevokeFamilyAnchors ==
    /\ scenario = "rotate" /\ ~revoked
    /\ ~(Finished(first) /\ Finished(second))
    /\ revoked' = TRUE /\ prior' = Wins
    /\ UNCHANGED <<context, first, second, age, cache, eviction>>

\* identity_transition_execute.sql:125-127,321-329,362-409. One forward
\* transition with one unexpired media target. The person lock covers enqueue.
CommitTransition ==
    /\ scenario = "evict" /\ effect = "idle"
    /\ effect' = "queued"
    /\ UNCHANGED <<context, cache, rotation, horizon, removal, delivery, connection>>

\* session_denylist.rs:267-283,423-434. First all row, attached sink.
\* Dispatch occurs after releasing the mirror mutex.
Dispatch ==
    /\ scenario = "evict" /\ effect # "idle" /\ delivery = 0
    /\ delivery' = 1
    /\ UNCHANGED <<context, cache, rotation, effect, horizon, removal, connection>>

\* registry.rs:63-71,117-160,190-198. Apply under registry mutex, then signal close.
\* The connection authenticated exactly at the cutoff. Model return from apply.
ApplyToProtocol ==
    /\ scenario = "evict" /\ delivery = 1
    /\ delivery' = 2
    /\ connection' = (IF connection = "open" THEN "closed" ELSE connection)
    /\ UNCHANGED <<context, cache, rotation, effect, horizon, removal>>

\* registry.rs:74-115. The same mutex orders registration against apply.
Register ==
    /\ scenario = "evict" /\ connection = "waiting"
    /\ connection' = (IF delivery = 2 THEN "closed" ELSE "open")
    /\ UNCHANGED <<context, cache, rotation, effect, horizon, removal, delivery>>

\* identity_transition_effect_claim.sql:20-63, admin_job_workers.rs:962-995.
\* One due target, uncontested row lock, current worker owns the claim.
Claim ==
    /\ scenario = "evict" /\ effect = "queued"
    /\ effect' = "running"
    /\ UNCHANGED <<context, cache, rotation, horizon, removal, delivery, connection>>

\* admin_job_workers.rs:895-912,1043-1075. One representative early poll.
Remove ==
    /\ scenario = "evict" /\ effect = "running"
    /\ (removal = "none" \/ (removal = "early" /\ horizon))
    /\ removal' = (IF horizon THEN "final" ELSE "early")
    /\ UNCHANGED <<context, cache, rotation, effect, horizon, delivery, connection>>

\* identity_transition_execute.sql:378-391, admin_job_workers.rs:904-910.
ReachHorizon ==
    /\ scenario = "evict" /\ effect \in {"queued", "running"} /\ ~horizon
    /\ horizon' = TRUE
    /\ UNCHANGED <<context, cache, rotation, effect, removal, delivery, connection>>

\* admin_job_workers.rs:970-973,1053-1065,1096-1105, identity_transition_effect_fail.sql:58-79.
FailRemoval ==
    /\ scenario = "evict" /\ effect = "running" /\ removal # "final"
    /\ effect' = "failed"
    /\ UNCHANGED <<context, cache, rotation, horizon, removal, delivery, connection>>

\* admin_job_workers.rs:970-973,1062-1089, identity_transition_effect_complete.sql:24-62.
\* Successful target update and completion by the current owner, no lease loss.
Complete ==
    /\ scenario = "evict" /\ effect = "running" /\ removal = "final"
    /\ effect' = "completed"
    /\ UNCHANGED <<context, cache, rotation, horizon, removal, delivery, connection>>

\* identity_media_mint_fence.sql:29-39 and identity_transition_admission_allowed.sql:21-38.
\* Enabled user, auth effect already complete. Failed security effects still block mint.
MediaAllowed == effect \notin {"queued", "running", "failed"}

\* Oracle uses every delivered row, never the surviving database or cache alone.
\* session_denylist.rs:645-735, policy_gate.rs:2786-2790. Check all remaining
\* time ranks including the current instant, independently of Dominates.
Covers(rows) ==
    \A r \in history, t \in clock..1 :
        Expiry(r) > t => (\E kept \in rows : kept >= r /\ Expiry(kept) > t)

NoInvertedDenylistSuppression == Covers(tokens) /\ Covers(protocols)

\* policy_gate.rs:2773-2815, rust_identity_refresh.sql:37-39,55-57,
\* registry.rs:92-99,143-159, admin_job_workers.rs:903-910,1062-1065.
\* revocations.rs:67-118 and dpop.rs:134-147,184-221. Only the clean
\* candidate, a later token mismatch or a proof failure can reach the list.
NoRevokedTokenAccepted ==
    /\ (admission = "listed" => sample \in {"clean", "different", "badProof"})
    /\ (admission = "admitted" => sample = "clean")
    /\ (accepted => ~(\E r \in history : probe <= r /\ clock < Expiry(r)))
    /\ (revoked => Wins <= prior)
    /\ (delivery = 2 => connection # "open")
    /\ (MediaAllowed => effect = "idle" \/ (horizon /\ removal = "final"))
    /\ (effect = "completed" => horizon /\ removal = "final")

\* Strict single use of the presented token, even inside the documented
\* grace window (rust_identity_refresh.sql:34-54, rust_identity_refresh.pg:20).
NoRefreshReplayAccepted == Wins <= 1

\* Harness bounds only. Failed media work stays fenced pending operator retry.
\* lib.rs:1699-1709, policy_gate.rs:2804-2816, identity_transition_effect_fail.sql:72-79.
Done ==
    /\ \/ scenario = "auth" /\ admission \in {"admitted", "denied"}
       \/ scenario = "mirror" /\ probe # 0
       \/ scenario = "rotate" /\ Finished(first) /\ Finished(second)
       \/ /\ scenario = "evict" /\ delivery = 2 /\ connection # "waiting"
          /\ effect \in {"completed", "failed"}
    /\ UNCHANGED vars

Next ==
    \/ PrepareAccess
    \/ VerifyAccess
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
