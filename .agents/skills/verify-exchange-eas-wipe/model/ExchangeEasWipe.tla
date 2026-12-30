---------------------------- MODULE ExchangeEasWipe ----------------------------
EXTENDS Naturals

\* References below use server/crates/domains/devices/src/ for Rust and
\* webmail/src/lib/components/settings/eas-devices/ for the settings panel.
\* Two actors share one enrollment. The host serializes each server step,
\* compares the whole row and rechecks the live grant through publication
\* (eas_partnership_wipe_engine.rs:1-5,14-54,106-137). No lock spans a UI wait.
CONSTANT MaxKey  \* Bound on eas_partnership_wipe_engine.rs:208-215,236-246

VARIABLES
    phase, issued, wasActive, \* Checkpoint, eas_partnership_wipe_engine.rs:56-65
    version, revoked,         \* Live vs saved, eas_partnership_wipe_engine.rs:48-61,113-139
    progress,                 \* Count of committed milestones, eas_partnership_wipe_engine.rs:141-156,195-205
    row, flow, fence,         \* One entry of State, partnership.ts:15-24,96-114,210-225
    request,                  \* Host call across await, partnership.ts:28-33, EasDevicesPanel.svelte:69-88
    strongest, retired        \* History of evidence and lost results, partnership.ts:96-97,134-141,195-205

server == <<phase, issued, wasActive, version, revoked, progress>>
panel == <<row, flow, fence, strongest, retired>>
vars == <<server, panel, request>>

\* "sent" is WipePending with wipe_delivered, not proof of receipt.
\* eas_partnership_wipe_engine.rs:178-205,218-274
Rank(p) == CASE p = "pending" -> 1
             [] p = "sent" -> 2
             [] p = "ack" -> 3
             [] p = "wiped" -> 4
             [] OTHER -> 0

\* Fence indices in partnership.ts:96-98, offset by one for absence.
\* 0 none, 1 uncertain, 2 accepted, 3 pending, 4 acknowledged, 5 wiped, 6 revoked.
TypeOK ==
    /\ phase \in {"new", "offer", "active", "blocked", "quarantined",
                  "pending", "sent", "ack", "wiped"}
    /\ issued \in 0..MaxKey
    /\ wasActive \in BOOLEAN
    /\ version \in {"first", "behind", "second"}
    /\ revoked \in BOOLEAN
    /\ progress \in 0..4
    /\ row \in {"absent", "new", "offer", "renew", "renewOffer", "current",
               "stale", "blocked", "quarantined", "denied"}
    /\ flow \in {"idle", "review", "sending"}
    /\ fence \in 0..6
    /\ request \in {"none", "waiting", "recorded"}
    /\ strongest \in {0, 2, 3, 4, 5, 6}
    /\ retired \in BOOLEAN

\* Fresh successful Enroll with floor zero (eas_partnership_wipe_engine.rs:117-131).
\* No list or prior state yet (partnership.ts:72-75,116-121,210-225).
Init ==
    /\ phase = "new" /\ issued = 0 /\ wasActive = FALSE
    /\ version = "first" /\ revoked = FALSE /\ progress = 0
    /\ row = "absent" /\ flow = "idle" /\ fence = 0
    /\ request = "none" /\ strongest = 0 /\ retired = FALSE

\* eas_partnership_wipe_engine.rs:113-115,137-150,166-171,232-235
Open == ~revoked /\ Rank(phase) = 0
DeviceOK == Open /\ version # "behind" /\ phase \notin {"blocked", "quarantined"}

\* The live policy can advance before ReplacePolicy commits the new version.
\* eas_partnership_wipe_engine.rs:137-139,158-170,542-580
AdvancePolicy ==
    /\ version = "first"
    /\ version' = "behind"
    /\ UNCHANGED <<phase, issued, wasActive, revoked, progress, panel, request>>

\* eas_partnership_wipe_engine.rs:148-150,158-165. Keep prior issuance and activation.
ReplacePolicy ==
    /\ Open /\ version = "behind"
    /\ phase' = "new" /\ version' = "second"
    /\ UNCHANGED <<issued, wasActive, revoked, progress, panel, request>>

\* eas_partnership_wipe_engine.rs:208-215,236-246. Repeating an offer stutters.
OfferPolicy ==
    /\ DeviceOK /\ phase \in {"new", "active"} /\ issued + 2 <= MaxKey
    /\ phase' = "offer" /\ issued' = issued + 1
    /\ UNCHANGED <<wasActive, version, revoked, progress, panel, request>>

\* Matching temporary key, Applied and Allow. Other keys leave the row intact.
\* eas_partnership_wipe_engine.rs:248-256,264-274,499-529
ApplyPolicy ==
    /\ DeviceOK /\ phase = "offer"
    /\ phase' = "active" /\ issued' = issued + 1 /\ wasActive' = TRUE
    /\ UNCHANGED <<version, revoked, progress, panel, request>>

\* Failed application or live denial on a matching ACK or data key.
\* eas_partnership_wipe_engine.rs:228-234,248-267,591-618
DenyDevice ==
    /\ DeviceOK /\ phase \in {"offer", "active"}
    /\ phase' \in {"blocked", "quarantined"}
    /\ UNCHANGED <<issued, wasActive, version, revoked, progress, panel, request>>

\* Read-only Authorize with Allow, evaluated for every possible presented key
\* at every state. Zero represents a missing key. No UI verdict grants access.
\* eas_partnership_wipe_engine.rs:88-93,113-115,148-150,166-171,257-270
Admits(k) == DeviceOK /\ phase = "active" /\ k = issued

\* Host rechecks even after losing the caller (partnership.ts:28-33).
\* eas_partnership_wipe_engine.rs:148-157. Commit and response are separate.
CommitWipe ==
    /\ request = "waiting" /\ Open
    /\ wasActive \/ phase \in {"blocked", "quarantined"}
    /\ phase' = "pending" /\ progress' = progress + 1
    /\ request' = "recorded"
    /\ UNCHANGED <<issued, wasActive, version, revoked, panel>>

\* Trusted retry-limit disposition on Authorize, even without a valid key.
\* eas_partnership_wipe_engine.rs:166-171,218-232,622-632
ForceWipe ==
    /\ Open /\ version # "behind"
    /\ phase' = "pending" /\ progress' = progress + 1
    /\ UNCHANGED <<issued, wasActive, version, revoked, panel, request>>

\* Provision while pending, including an early ACK. A subsequent negative ACK
\* repeats the same directive without changing state. No version equality here.
\* eas_partnership_wipe_engine.rs:113-115,141-150,195-205,641-655
DeliverWipe ==
    /\ ~revoked /\ phase = "pending"
    /\ phase' = "sent" /\ progress' = progress + 1
    /\ UNCHANGED <<issued, wasActive, version, revoked, panel, request>>

\* Successful ACK after committed delivery (eas_partnership_wipe_engine.rs:195-201).
AcknowledgeWipe ==
    /\ ~revoked /\ phase = "sent"
    /\ phase' = "ack" /\ progress' = progress + 1
    /\ UNCHANGED <<issued, wasActive, version, revoked, panel, request>>

\* Independent ConfirmExecution grant (eas_partnership_wipe_engine.rs:141-144).
ConfirmExecution ==
    /\ ~revoked /\ phase = "ack"
    /\ phase' = "wiped" /\ progress' = progress + 1
    /\ UNCHANGED <<issued, wasActive, version, revoked, panel, request>>

\* Live revocation is orthogonal to the committed row and survives remounts.
\* eas_partnership_wipe_engine.rs:48-54,113-115 and partnership.ts:28-31,50-55
Revoke ==
    /\ ~revoked /\ revoked' = TRUE
    /\ UNCHANGED <<phase, issued, wasActive, version, progress, panel, request>>

\* One complete target with a wipe grant. Preserve changes between wipeable
\* rows that invalidate the original confirmation (partnership.ts:12-24,50-65,
\* 122-141,144-159). Denial evidence always retires a live flow.
Snapshot ==
    CASE revoked \/ Rank(phase) > 0 -> "denied"
      [] phase = "active" -> IF version = "behind" THEN "stale" ELSE "current"
      [] phase = "new" /\ wasActive -> "renew"
      [] phase = "offer" /\ wasActive -> "renewOffer"
      [] OTHER -> phase

\* partnership.ts:50-56,96-98,138-140. Delivery is still reported as pending.
Evidence ==
    CASE revoked -> 6
      [] phase \in {"pending", "sent"} -> 3
      [] phase = "ack" -> 4
      [] phase = "wiped" -> 5
      [] OTHER -> 0

\* advance on the shared enrollment entry (partnership.ts:100-103,218-225).
AdvanceFence(value) == IF value > fence THEN value ELSE fence

\* Retire a changed request, then take stronger evidence.
\* Separate history records what arrived, independent of the map update.
\* partnership.ts:116-142. Equal projected rows with changed identity or handler
\* also have the LoseContext path below.
Reconcile(nextRow, evidence, changed) ==
    LET lost == changed /\ flow = "sending"
        prior == IF lost THEN AdvanceFence(1) ELSE fence
    IN  /\ row' = nextRow
        /\ flow' = IF changed THEN "idle" ELSE flow
        /\ fence' = IF evidence > prior THEN evidence ELSE prior
        /\ strongest' = IF evidence > strongest THEN evidence ELSE strongest
        /\ retired' = (retired \/ lost)
        /\ UNCHANGED <<server, request>>

\* partnership.ts:43-65,116-142
Refresh ==
    Reconcile(Snapshot, Evidence, row # Snapshot \/ Evidence > 0)

\* Older complete snapshots for the same enrollment (partnership.ts:96-97,
\* 134-159 and partnership.test.ts:175-185). They need not reflect live access.
ReplayActive ==
    /\ wasActive
    /\ Reconcile("current", 0, row # "current")

ReplayPending ==
    /\ Rank(phase) > 0
    /\ Reconcile("denied", 3, TRUE)

\* Handler replacement with the same list (partnership.ts:116-137).
LoseContext ==
    /\ flow # "idle"
    /\ Reconcile(row, 0, TRUE)

\* Withdrawing the list removes all targets, but retains the map by enrollment.
\* partnership.ts:72-75,116-122,134-141 and partnership.test.ts:175-181
WithdrawList ==
    /\ row # "absent"
    /\ Reconcile("absent", 0, TRUE)

\* The observed partnership determines eligibility even if its key is stale
\* (partnership.ts:144-159). Neither check reads the live server state.
Eligible ==
    /\ row \in {"renew", "renewOffer", "current", "stale", "blocked", "quarantined"}
    /\ fence = 0 /\ flow # "sending"
Compliant == row = "current" /\ fence = 0 /\ flow # "sending"

\* partnership.ts:181-184,199-202. A refusal also requires a new review.
Review ==
    /\ flow = "idle" /\ Eligible
    /\ flow' = "review"
    /\ UNCHANGED <<server, row, fence, strongest, retired, request>>

\* Exact input for this reviewed row. Set the session fence before awaiting
\* the host (partnership.ts:162-170,185-194,218-225, EasDevicesPanel.svelte:61-79).
Submit ==
    /\ flow = "review" /\ Eligible
    /\ flow' = "sending" /\ request' = "waiting" /\ fence' = 1
    /\ UNCHANGED <<server, row, strongest, retired>>

\* Only the current sending flow can consume a result. Late replies stutter.
\* partnership.ts:195-202, EasDevicesPanel.svelte:83-88. Only clear uncertainty.
Refusal ==
    /\ flow = "sending" /\ request = "waiting"
    /\ flow' = "idle" /\ request' = "none"
    /\ fence' = IF fence = 1 THEN 0 ELSE fence
    /\ UNCHANGED <<server, row, strongest, retired>>

\* partnership.ts:195-205. Acknowledging the host call is not device receipt.
AcceptResult ==
    /\ flow = "sending" /\ request = "recorded"
    /\ flow' = "idle" /\ request' = "none"
    /\ fence' = AdvanceFence(2) /\ strongest' = 2
    /\ UNCHANGED <<server, row, retired>>

\* Revocation returned directly by the handler (partnership.ts:27-33,195-205).
RevokedResult ==
    /\ flow = "sending" /\ request = "waiting" /\ revoked
    /\ flow' = "idle" /\ request' = "none"
    /\ fence' = 6 /\ strongest' = 6
    /\ UNCHANGED <<server, row, retired>>

\* A host timeout throws. The original call may still commit.
\* partnership.ts:28-33,195-205 and EasDevicesPanel.svelte:77-88
Timeout ==
    /\ flow = "sending"
    /\ flow' = "idle" /\ fence' = AdvanceFence(1) /\ retired' = TRUE
    /\ UNCHANGED <<server, row, strongest, request>>

\* Reopen on a current or replayed active row with no new denial evidence.
\* Destruction aborts even while sending. The new panel has no prior flow
\* to reconcile, so only the session map can carry the submit-time fence.
\* partnership.ts:190-194,210-225, EasDevicesPanel.svelte:22-23,45,83-88,103-112
\* EasDevicesPanel.test.ts:308-371
Remount ==
    /\ wasActive /\ (request # "none" \/ fence > 0)
    /\ row' = "current" /\ flow' = "idle"
    /\ retired' = (retired \/ flow = "sending")
    /\ UNCHANGED <<server, fence, strongest, request>>

\* No more partnership work is required at either terminal stop.
\* eas_partnership_wipe_engine.rs:113-115,141-150
Done ==
    /\ revoked \/ phase = "wiped"
    /\ UNCHANGED vars

Next ==
    \/ AdvancePolicy
    \/ ReplacePolicy
    \/ OfferPolicy
    \/ ApplyPolicy
    \/ DenyDevice
    \/ CommitWipe
    \/ ForceWipe
    \/ DeliverWipe
    \/ AcknowledgeWipe
    \/ ConfirmExecution
    \/ Revoke
    \/ Refresh
    \/ ReplayActive
    \/ ReplayPending
    \/ LoseContext
    \/ WithdrawList
    \/ Review
    \/ Submit
    \/ Refusal
    \/ AcceptResult
    \/ RevokedResult
    \/ Timeout
    \/ Remount
    \/ Done

\* History is never a guard on a product decision. The server must preserve
\* every milestone, and the UI must retain the strongest confirmed denial.
NoWipeRewind ==
    /\ Rank(phase) = progress
    /\ fence >= strongest
    /\ (strongest > 0 => ~Eligible)

NoRevokedAccessWithCurrentKey ==
    /\ \A k \in 0..MaxKey :
         Admits(k) => (~revoked /\ progress = 0 /\ wasActive /\ phase = "active"
                       /\ version # "behind" /\ k > 0 /\ k = issued)
    /\ (strongest = 6 => ~Compliant /\ ~Eligible)

NoBlindRetryOnUncertainOutcome ==
    retired => (fence > 0 /\ flow = "idle" /\ ~Eligible /\ ~Compliant)
=============================================================================
