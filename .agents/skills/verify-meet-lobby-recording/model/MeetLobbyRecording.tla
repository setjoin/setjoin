----------------------- MODULE MeetLobbyRecording -----------------------
EXTENDS Naturals

\* One independent projection per initial state. No implied call from a
\* production handler to a policy library. See SKILL.md for fixed inputs.

\* server/crates/domains/recording/src/hls_segment_manifest.rs:31-38,109-126,
\* server/crates/domains/recording/src/consent_withdrawal_plan.rs:164-172
CONSTANT FirstPTS

\* server/crates/domains/meet/src/rtc_session_policy.rs:24-45,
\* server/crates/domains/meet/src/caption_redact_guard.rs:83-88,
\* server/bins/asrbot/src/session.rs:89-122,
\* server/crates/domains/recording/src/consent_withdrawal_plan.rs:88-102
MediaPaths == {"visitor", "member", "account"}
QueuePaths == {"publicQueue", "userQueue"}
SignalPaths == {"http", "upgrade"}
Origins == {"loopback", "remotePlain", "secure", "tlsFailure"}
Paths == MediaPaths \cup QueuePaths \cup SignalPaths \cup {"buffer", "bot", "archive"}

VARIABLES
    path,
    scenario, pending, outcome, sentCookie, setCookie,
    \* server/crates/domains/meet/src/lobby_guest_policy.rs:147-161,231-235,322-338
    \* Preserve the decision as history when revocation clears the knock or admission.
    decision, locked,
    \* server/crates/domains/meet/src/rtc_session_policy.rs:244-248,488-511,
    \* server/crates/domains/meet/src/lobby_guest_policy.rs:349-379
    revoked, eviction,
    \* server/crates/domains/meet/src/http/mod.rs:894-924,1448-1464,1482-1518,
    \* server/crates/domains/meet/src/livekit.rs:288-322.
    \* lateIssue records the authority at signing, even after expiry.
    ticket, lateIssue,
    \* Remote presence, distinct from a local seat. server/crates/domains/meet/src/rtc.rs:271-306,
    \* server/crates/domains/meet/src/rtc_session_policy.rs:6-8,321-330,
    \* server/crates/domains/meet/src/livekit.rs:479-491
    connected,
    \* Speaker facts and first attempted cue in this grant period.
    \* server/crates/domains/meet/src/caption_redact_guard.rs:26-46,62-88,103-125,146-187,
    \* server/crates/domains/meet/src/live_caption_policy.rs:247-275,
    \* server/crates/domains/recording/src/transcript_retention_plan.rs:26-41
    consent, cue, stored,
    \* Current delivery observation, cleared on a buffer permission change.
    \* server/crates/domains/meet/src/caption_redact_guard.rs:69-80,175-187,
    \* server/bins/asrbot/src/session.rs:97-116
    delivered,
    \* server/bins/asrbot/src/registry.rs:86-93,109-115,
    \* server/bins/asrbot/src/worker.rs:207-246,264-279,309-353
    \* capture remembers permission at audio intake for the one result.
    capture, queued, cancelled,
    \* server/crates/domains/recording/src/transcript_retention_plan.rs:42-54,152-163,195-219,
    \* server/crates/domains/recording/src/consent_withdrawal_plan.rs:54-73,123-146,179-199
    hold, offset, planned, textVisible, firstVisible, secondVisible

media == <<decision, locked, revoked, eviction, ticket, lateIssue, connected>>
captions == <<cue, stored, delivered, capture, queued, cancelled>>
recording == <<hold, offset, planned, textVisible, firstVisible, secondVisible>>
context == <<path, scenario, pending, outcome, sentCookie, setCookie>>
vars == <<context, media, consent, captions, recording>>

TypeOK ==
    /\ scenario \in (QueuePaths \cup Origins \cup {"none"})
    /\ pending \in 0..100
    /\ outcome \in {"idle", "created", "full", "blocked", "plain", "tls", "failed"}
    /\ sentCookie \in BOOLEAN
    /\ setCookie \in BOOLEAN
    /\ path \in Paths
    /\ decision \in {"waiting", "accepted", "refused", "direct"}
    /\ locked \in BOOLEAN
    /\ revoked \in BOOLEAN
    /\ eviction \in {"none", "pending", "failed", "removed"}
    /\ ticket \in {"none", "grant", "valid", "expired"}
    /\ lateIssue \in BOOLEAN
    /\ connected \in BOOLEAN
    /\ consent \in {"full", "withdrawn", "renewed", "liveOnly"}
    /\ cue \in {0, 1, 19, 20}
    /\ stored \in BOOLEAN
    /\ delivered \in BOOLEAN
    /\ capture \in {"none", "permitted", "withoutPermission"}
    /\ queued \in BOOLEAN
    /\ cancelled \in BOOLEAN
    /\ hold \in BOOLEAN
    /\ offset \in {9, 10}
    /\ planned \in BOOLEAN
    /\ textVisible \in BOOLEAN
    /\ firstVisible \in BOOLEAN
    /\ secondVisible \in BOOLEAN

\* Media cases start after public creation or before direct user admission.
\* server/crates/domains/meet/src/http/mod.rs:1394-1438,
\* server/crates/domains/meet/src/lobby_guest_policy.rs:256-299,
\* server/crates/domains/meet/src/rtc_session_policy.rs:91-113
\* Other projections start with a consenting host and speaker, an enabled bot
\* or a complete recording, before withdrawal.
\* server/crates/domains/meet/src/caption_redact_guard.rs:91-101,290-295,
\* server/crates/domains/meet/src/http/b.rs:318-344,
\* server/bins/asrbot/src/registry.rs:86-93,
\* server/crates/domains/recording/src/consent_withdrawal_plan.rs:321-345,355-365
Init ==
    /\ path \in Paths
    /\ scenario \in (CASE path \in QueuePaths -> QueuePaths
                       [] path \in SignalPaths -> Origins
                       [] OTHER -> {"none"})
    /\ pending = 0
    /\ outcome = "idle"
    /\ sentCookie = FALSE
    /\ setCookie = FALSE
    /\ decision = IF path = "visitor" THEN "waiting" ELSE "direct"
    /\ locked = FALSE
    /\ revoked = FALSE
    /\ eviction = "none"
    /\ ticket = "none"
    /\ lateIssue = FALSE
    /\ connected = FALSE
    /\ consent = "full"
    /\ cue = 0
    /\ stored = FALSE
    /\ delivered = FALSE
    /\ capture = "none"
    /\ queued = FALSE
    /\ cancelled = FALSE
    /\ hold \in (IF path = "archive" THEN BOOLEAN ELSE {FALSE})
    /\ offset \in (IF path = "archive" THEN {9, 10} ELSE {10})
    /\ planned = FALSE
    /\ textVisible = FALSE
    /\ firstVisible = FALSE
    /\ secondVisible = FALSE

\* sql/reducers/meeting_lobby.sql:65-104. Each bucket has 99 live rows.
\* The last row is live in the bucket named by scenario and expired in
\* the other. Count only live rows in the caller's bucket.
LivePending(bucket) == 99 + (IF bucket = scenario THEN 1 ELSE 0)
Counted(bucket) == IF bucket = path THEN LivePending(bucket) ELSE 0

CreateKnock ==
    /\ path \in QueuePaths /\ outcome = "idle"
    /\ LET count == Counted("publicQueue") + Counted("userQueue")
       IN IF count < 100
          THEN pending' = LivePending(path) + 1 /\ outcome' = "created"
          ELSE pending' = LivePending(path) /\ outcome' = "full"
    /\ UNCHANGED <<path, scenario, sentCookie, setCookie, media, consent, captions, recording>>

\* server/crates/domains/meet/src/rtc.rs:30-56,146-150,180-207,230-235,249-277,309-322
\* The same filters precede both HTTP and upgrade responses.
RequestHeaders(h) == h \ {"Cookie"}
ResponseHeaders(h) == h \ {"Set-Cookie"}

ProxySignal ==
    /\ path \in SignalPaths /\ outcome = "idle"
    /\ LET tls == scenario \in {"secure", "tlsFailure"}
           allowed == tls \/ scenario = "loopback"
       IN /\ outcome' = IF ~allowed THEN "blocked"
                        ELSE IF ~tls THEN "plain"
                        ELSE IF scenario = "tlsFailure" THEN "failed" ELSE "tls"
          /\ sentCookie' = (outcome' \in {"plain", "tls"} /\
                            "Cookie" \in RequestHeaders({"Cookie"}))
          /\ setCookie' = (outcome' \in {"plain", "tls"} /\
                           "Set-Cookie" \in ResponseHeaders({"Set-Cookie"}))
    /\ UNCHANGED <<path, scenario, pending, media, consent, captions, recording>>

\* Verified moderator, one fresh matching knock.
\* server/crates/domains/meet/src/lobby_guest_policy.rs:213-234,313-336
Waiting == path = "visitor" /\ decision = "waiting" /\ ~revoked
ChangeLock ==
    /\ Waiting
    /\ locked' = ~locked
    /\ UNCHANGED <<context, decision, revoked, eviction, ticket, lateIssue,
                   connected, consent, captions, recording>>

\* server/crates/domains/meet/src/lobby_guest_policy.rs:155-161,322-336,
\* server/crates/domains/meet/src/http/mod.rs:996-1009
Admit ==
    /\ Waiting /\ ~locked
    /\ decision' = "accepted"
    /\ UNCHANGED <<context, locked, revoked, eviction, ticket, lateIssue,
                   connected, consent, captions, recording>>

\* server/crates/domains/meet/src/lobby_guest_policy.rs:322-337,
\* server/crates/domains/meet/src/http/mod.rs:1010-1013
Deny ==
    /\ Waiting
    /\ decision' = "refused"
    /\ UNCHANGED <<context, locked, revoked, eviction, ticket, lateIssue,
                   connected, consent, captions, recording>>

\* Room preparation runs outside the DB tx for authed join/breakout only.
\* Public lobby poll (`handle_public`) holds the authority lock in one tx
\* across in-memory minting and has no unlocked gap.
\* server/crates/domains/meet/src/http/mod.rs:894-934,1104-1141,1448-1464
\* server/crates/domains/meet/src/lib.rs:549-614, server/crates/domains/meet/src/sql.rs:277-293
ReadGrant ==
    /\ path \in {"member", "account"} /\ ~revoked /\ ticket = "none"
    /\ decision \in {"accepted", "direct"}
    /\ ticket' = "grant"
    /\ UNCHANGED <<context, decision, locked, revoked, eviction, lateIssue,
                   connected, consent, captions, recording>>

\* Both paths sign under the meeting lock. Direct joins also check
\* MINT_AUTHORITY. The visitor poll requires the current admitted request.
\* sql/reducers/meeting_lobby.sql:132-147,189-208,237-258
IssueToken ==
    /\ ~revoked
    /\ \/ (path = "visitor" /\ decision = "accepted" /\ ticket = "none")
       \/ (path \in {"member", "account"} /\ ticket = "grant")
    /\ ticket' = "valid"
    /\ lateIssue' = revoked
    /\ UNCHANGED <<context, decision, locked, revoked, eviction, connected,
                   consent, captions, recording>>

\* If Revoke committed during room prep, the locked re-check refuses minting.
RefuseLateMint ==
    /\ path \in {"member", "account"} /\ ticket = "grant" /\ revoked
    /\ ticket' = "none"
    /\ UNCHANGED <<context, decision, locked, revoked, eviction, lateIssue,
                   connected, consent, captions, recording>>

\* Environment accepts the signed room grant, including possible re-entry.
\* server/crates/domains/meet/src/livekit.rs:288-322,
\* server/crates/domains/meet/src/rtc.rs:230-260,271-306,
\* server/crates/domains/meet/src/lobby_guest_policy.rs:349-352
Connect ==
    /\ ticket = "valid" /\ ~connected
    /\ connected' = TRUE
    /\ UNCHANGED <<context, decision, locked, revoked, eviction, ticket,
                   lateIssue, consent, captions, recording>>

\* server/crates/domains/meet/src/livekit.rs:17-18,268-297,
\* server/crates/domains/meet/src/rtc_session_policy.rs:6-8
ExpireToken ==
    /\ ticket = "valid"
    /\ ticket' = "expired"
    /\ UNCHANGED <<context, decision, locked, revoked, eviction, lateIssue,
                   connected, consent, captions, recording>>

\* server/crates/domains/meet/src/lib.rs:315-334, server/crates/domains/meet/src/http/mod.rs:936-947
\* (kick), server/crates/domains/guests/src/lib.rs:236-270,
\* server/crates/domains/guests/src/sql.rs:192-201 (account disable).
\* server/crates/domains/meet/src/lobby_guest_policy.rs:349-379
\* fences under the lobby lock, then returns work for execution outside it.
\* sql/reducers/guest_account.sql:575-621, server/crates/admin-adapters/src/guests.rs:726-736
\* Account disable records durable targets before the post-commit drain.
\* server/crates/domains/meet/src/rtc_session_policy.rs:488-511 includes connecting seats.
Revoke ==
    /\ path \in MediaPaths /\ ~revoked
    /\ IF path = "visitor" THEN decision \in {"waiting", "accepted"}
                            ELSE ticket # "none"
    /\ revoked' = TRUE
    /\ eviction' = IF decision = "waiting" THEN "none" ELSE "pending"
    /\ UNCHANGED <<context, decision, locked, ticket, lateIssue, connected,
                   consent, captions, recording>>

\* server/crates/domains/meet/src/http/mod.rs:941-946,
\* server/crates/domains/meet/src/livekit.rs:479-491. Failure may leave media up.
RemovalFails ==
    /\ eviction = "pending"
    /\ eviction' = "failed"
    /\ UNCHANGED <<context, decision, locked, revoked, ticket, lateIssue,
                   connected, consent, captions, recording>>

\* Successful first attempt or possible retry. No progress guarantee.
\* server/crates/worker-adapters/src/guest_worker.rs:62-102,173-210
\* server/crates/domains/meet/src/lobby_guest_policy.rs:349-352,
\* server/crates/domains/meet/src/rtc_session_policy.rs:6-8,
\* server/crates/domains/meet/src/livekit.rs:479-491
RemoveParticipant ==
    /\ eviction \in {"pending", "failed"}
    /\ eviction' = "removed"
    /\ connected' = FALSE
    /\ UNCHANGED <<context, decision, locked, revoked, ticket, lateIssue,
                   consent, captions, recording>>

\* server/crates/domains/meet/src/caption_redact_guard.rs:103-125,290-322. One speaker, no other rows.
WithdrawPermission ==
    /\ path = "buffer" /\ consent = "full"
    /\ consent' = "withdrawn"
    /\ stored' = FALSE
    /\ cue' = 0 /\ delivered' = FALSE
    /\ UNCHANGED <<context, media, capture, queued, cancelled, recording>>

\* New grant starts at 20 ms.
\* server/crates/domains/meet/src/caption_redact_guard.rs:29-46,106-125,328-365
RenewPermission ==
    /\ path = "buffer" /\ consent = "withdrawn"
    /\ consent' \in {"renewed", "liveOnly"}
    /\ cue' = 0 /\ delivered' = FALSE
    /\ UNCHANGED <<context, media, stored, capture, queued, cancelled, recording>>

\* server/crates/domains/meet/src/caption_redact_guard.rs:39-46,146-187,194-206,328-346. Valid ends
\* are 5 or 21 ms. A host with export permission sees every retained row.
OfferCaption ==
    /\ path = "buffer" /\ cue = 0
    /\ cue' \in (IF consent = "full" THEN {1} ELSE {19, 20})
    /\ delivered' = (consent # "withdrawn" /\
                      cue' >= (IF consent = "full" THEN 0 ELSE 20))
    /\ stored' = (delivered' /\ consent # "liveOnly")
    /\ UNCHANGED <<context, media, consent, capture, queued, cancelled, recording>>

\* Withdrawal stops permission. Assume a simultaneous committed caption stop.
\* server/crates/domains/meet/src/live_caption_policy.rs:247-275,
\* server/crates/domains/meet/src/http/b.rs:364-381. The HTTP call to
\* the running bot may still be pending or fail.
\* server/bins/asrbot/src/consent_gate.rs:126-152 describes the separate library gate.
StopCaptions ==
    /\ path = "bot" /\ consent = "full" /\ ~delivered
    /\ consent' = "withdrawn"
    /\ UNCHANGED <<context, media, captions, recording>>

\* server/bins/asrbot/src/registry.rs:109-115 takes the registry and session locks to cancel.
\* server/bins/asrbot/src/session.rs:119-139, server/bins/asrbot/src/worker.rs:207-218,317-322
\* propagate the stop.
CancelWorker ==
    /\ path = "bot" /\ consent = "withdrawn" /\ ~cancelled /\ ~delivered
    /\ cancelled' = TRUE
    /\ queued' = FALSE
    /\ UNCHANGED <<context, media, consent, cue, stored, delivered, capture, recording>>

\* One subscribed track, active speech, healthy recognizer and nonempty result.
\* server/bins/asrbot/src/worker.rs:207-246,264-279,309-334
QueueResult ==
    /\ path = "bot" /\ ~cancelled /\ ~queued /\ ~delivered
    /\ capture' = IF consent = "full" THEN "permitted" ELSE "withoutPermission"
    /\ queued' = TRUE
    /\ UNCHANGED <<context, media, consent, cue, stored, delivered, cancelled, recording>>

\* Cancellation wins a tie. The connected publisher receives no consent facts.
\* server/bins/asrbot/src/worker.rs:334-353, server/bins/asrbot/src/session.rs:97-116
PublishResult ==
    /\ path = "bot" /\ queued /\ ~cancelled
    /\ delivered' = TRUE /\ queued' = FALSE
    /\ UNCHANGED <<context, media, consent, cue, stored, capture, cancelled, recording>>

\* server/crates/domains/recording/src/transcript_retention_plan.rs:187-215,
\* server/crates/domains/recording/src/consent_withdrawal_plan.rs:1-5
WithdrawRecording ==
    /\ path = "archive" /\ ~planned /\ consent = "full"
    /\ consent' = "withdrawn"
    /\ UNCHANGED <<context, media, captions, recording>>

\* One withdrawn row [offset,11) and two consecutive 10 us fragments.
\* server/crates/domains/recording/src/consent_withdrawal_plan.rs:157-199
\* Shift by the first PTS, skip finished windows and omit any overlapping fragment.
DropFragment(start) ==
    /\ consent = "withdrawn"
    /\ FirstPTS + 11 > start
    /\ FirstPTS + offset < start + 10

\* Trusted matching authority and hold through use.
\* server/crates/domains/recording/src/hls_segment_manifest.rs:6-8,71-98,
\* server/crates/domains/recording/src/transcript_retention_plan.rs:76-80,144-163,187-219,
\* server/crates/domains/recording/src/consent_withdrawal_plan.rs:22-30,65-73,101-133
\* Visibility means eligibility for the filtered output. The plan grants no playback.
PlanOutput ==
    /\ path = "archive" /\ ~planned
    /\ planned' = TRUE
    /\ textVisible' = (~hold /\ consent # "withdrawn")
    /\ firstVisible' = (~hold /\ ~DropFragment(FirstPTS))
    /\ secondVisible' = (~hold /\ ~DropFragment(FirstPTS + 10))
    /\ UNCHANGED <<context, media, consent, captions, hold, offset>>

\* Terminal observations in the one-request bound.
\* server/crates/domains/meet/src/http/mod.rs:1010-1013,
\* server/crates/domains/meet/src/lobby_guest_policy.rs:363-379,
\* server/crates/domains/meet/src/caption_redact_guard.rs:146-187,
\* server/bins/asrbot/src/worker.rs:317-353,
\* server/crates/domains/recording/src/consent_withdrawal_plan.rs:139-146
Done ==
    /\ CASE path \in (QueuePaths \cup SignalPaths) -> outcome # "idle"
         [] path \in MediaPaths ->
               (decision = "refused" \/
                (revoked /\ eviction \in {"none", "removed"} /\
                 ticket \in {"none", "expired"}))
         [] path = "buffer" -> consent \in {"renewed", "liveOnly"} /\ cue # 0
         [] path = "bot" -> cancelled \/ delivered
         [] path = "archive" -> planned
    /\ UNCHANGED vars

Next ==
    \/ CreateKnock
    \/ ProxySignal
    \/ ChangeLock
    \/ Admit
    \/ Deny
    \/ ReadGrant
    \/ IssueToken
    \/ RefuseLateMint
    \/ Connect
    \/ ExpireToken
    \/ Revoke
    \/ RemovalFails
    \/ RemoveParticipant
    \/ WithdrawPermission
    \/ RenewPermission
    \/ OfferCaption
    \/ StopCaptions
    \/ CancelWorker
    \/ QueueResult
    \/ PublishResult
    \/ WithdrawRecording
    \/ PlanOutput
    \/ Done

\* A full queue must neither overflow nor block the other queue's last slot.
IndependentLobbyCaps ==
    (path \in QueuePaths /\ outcome # "idle") =>
        (pending = 100 /\ outcome = (IF path = scenario THEN "full" ELSE "created"))

SafeRtcForwarding ==
    (path \in SignalPaths /\ outcome # "idle") =>
        (~sentCookie /\ ~setCookie /\
         outcome = (CASE scenario = "loopback" -> "plain"
                      [] scenario = "remotePlain" -> "blocked"
                      [] scenario = "secure" -> "tls"
                      [] scenario = "tlsFailure" -> "failed"))

\* Isolate signing from continued use of credentials issued before revocation.
NoLateMintAfterRevoke == ~lateIssue

\* server/crates/domains/meet/src/rtc_session_policy.rs:81-114,282-286,
\* server/crates/domains/meet/src/lobby_guest_policy.rs:341-369
NoUnadmittedGuestMedia ==
    (path = "visitor" /\ (connected \/ ticket = "valid")) =>
        (decision = "accepted" /\ ~revoked)

\* Strict from commitment, including still usable grants and pending removals.
\* server/crates/domains/meet/src/rtc_session_policy.rs:6-8,488-511,
\* server/crates/domains/meet/src/lobby_guest_policy.rs:349-352
NoRevokedLiveMedia ==
    /\ ~lateIssue
    /\ (revoked => (~connected /\ ticket # "valid"))

\* Independent expected outcomes for the bounded examples.
\* server/crates/domains/meet/src/caption_redact_guard.rs:290-365,
\* server/crates/domains/meet/src/live_caption_policy.rs:643-664,
\* server/bins/asrbot/src/consent_gate.rs:144-152,
\* server/crates/domains/recording/src/consent_withdrawal_plan.rs:321-365
NoUnconsentedCaptionExposure ==
    /\ (path = "buffer" /\ delivered =>
          ((consent = "full" /\ cue = 1) \/
           (consent \in {"renewed", "liveOnly"} /\ cue = 20)))
    /\ (stored => (delivered /\ consent \in {"full", "renewed"}))
    /\ (path = "bot" /\ delivered =>
          (capture = "permitted" /\ consent = "full"))
    /\ (hold => ~(textVisible \/ firstVisible \/ secondVisible))
    /\ (path = "archive" /\ consent = "withdrawn" =>
          (~textVisible /\ ~secondVisible /\ (offset = 9 => ~firstVisible)))
=============================================================================
