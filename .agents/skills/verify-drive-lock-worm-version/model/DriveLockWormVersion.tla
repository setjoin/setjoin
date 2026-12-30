------------------------- MODULE DriveLockWormVersion -------------------------
EXTENDS Naturals

\* Paths below are relative to server/crates/domains/drive/src (D),
\* server/crates/domains/office/src (O), webmail/src/routes/office/word (W),
\* webmail/src/lib/office (C), sql/reducers (R) and sql/dbschema (S).
\* One node, two writers, one request each. The Word-to-Drive composition
\* is conditional, see C/nativeOfficeApi.ts:55-69 and FINDINGS.md.
\* Numbers stand for distinct IDs and opaque token values, never token math.

VARIABLES
    aliceLock, bobLock,   \* D/sql.rs:443-456, R/drive_file_lock.sql:79-88,109-119
    tagged, held, worm,   \* D/sync_restore_history.rs:46-68, R/drive_version_protection_state.sql:8-25
    head,                 \* R/drive_file_put_version.sql:98-99,328-330, R/drive_node_destroy_hard.sql:82-83
    versionToken,         \* W/+page.svelte:254-261, C/nativeOfficeApi.ts:182-186,198-213
    alice, bob,           \* W/+page.svelte:316-351, R/drive_file_put_version.sql:108-118,298-330
    cleanup               \* R/drive_node_destroy_hard.sql:20-31,63-82,125-143

locks == <<aliceLock, bobLock>>
pins == <<tagged, held, worm>>
file == <<head, versionToken>>
editors == <<alice, bob>>
vars == <<locks, pins, file, editors, cleanup>>

\* W/+page.svelte:249-261,328-345 and C/nativeOfficeApi.ts:198-205.
\* Both requests carry the same immutable opening pair. An in-flight
\* request never adopts a peer's receipt. There is no second open.
Opened == [baseVersionId |-> 1, versionToken |-> 1]
Stages == {"idle", "review", "sent", "stopped", "unknown", "locked", "branch", "saved"}

TypeOK ==
    /\ aliceLock \in BOOLEAN /\ bobLock \in BOOLEAN
    /\ tagged \in BOOLEAN /\ held \in BOOLEAN /\ worm \in BOOLEAN
    /\ head \in 0..2
    /\ versionToken \in 1..2
    /\ alice \in Stages /\ bob \in Stages
    /\ cleanup \in {"live", "pending", "kept", "removed"}

\* W/+page.svelte:235-261 and R/drive_file_versions_list.sql:38-53.
\* Alternatively start maintenance on an already purged single-version
\* leaf, no other references (R/drive_node_destroy_hard.sql:14-49,55-60).
\* All three inputs may independently pin that exact original version.
Init ==
    /\ aliceLock = FALSE /\ bobLock = FALSE
    /\ tagged \in BOOLEAN /\ held \in BOOLEAN /\ worm \in BOOLEAN
    /\ head = Opened.baseVersionId
    /\ versionToken = Opened.versionToken
    /\ \/ /\ cleanup = "live"
          /\ alice = "review" /\ bob = "review"
       \/ /\ cleanup = "pending"
          /\ alice = "idle" /\ bob = "idle"

\* W/+page.svelte:316-319,345-355. Stop after both one-shot attempts.
Busy == alice \in {"review", "sent"} \/ bob \in {"review", "sent"}
\* W/wordCompatibility.ts:32-42 and R/drive_version_protection_state.sql:25.
Clear == ~tagged /\ ~held /\ ~worm

\* S/V001__baseline.sql:42348-42349 keys the row by node, not by editor.
\* D/sql.rs:1520-1523 -> R/drive_file_lock.sql:35-88,109-128.
\* Lines 53-68 check branch first, then explicit version, file and space.
\* BZ141 leaves the row untouched. An older same-file version is valid.
\* The tree and file row serialize test and insert. A held response or
\* same-user renewal leaves the live hard checkout unchanged.
AcquireAlice ==
    /\ Busy /\ ~aliceLock /\ ~bobLock
    /\ aliceLock' = TRUE
    /\ UNCHANGED <<bobLock, pins, file, editors, cleanup>>

\* Same node and serialization for the competing request
\* (R/drive_file_lock.sql:42-48,79-88,109-119).
AcquireBob ==
    /\ Busy /\ ~bobLock /\ ~aliceLock
    /\ bobLock' = TRUE
    /\ UNCHANGED <<aliceLock, pins, file, editors, cleanup>>

\* D/sql.rs:1539-1542 -> R/drive_file_unlock.sql:16-31 rechecks the owner
\* under the tree and row locks. Expiry has the same live projection
\* (D/sql.rs:456, R/drive_file_lock.sql:79-89). Either editor can then win.
EndCheckout ==
    /\ Busy /\ (aliceLock \/ bobLock)
    /\ aliceLock' = FALSE /\ bobLock' = FALSE
    /\ UNCHANGED <<pins, file, editors, cleanup>>

\* D/part_b.rs:186-200 -> R/drive_version_delete_protection_write.sql:51-111.
\* A permitted manager tags an ordinary file under the tree and version
\* locks. Holds are fixed inputs (R/drive_version_protection_state.sql:8-13).
\* Freeze pin evidence at the first head change to avoid retroactive violations.
TagOriginal ==
    /\ Busy /\ head = Opened.baseVersionId /\ ~held /\ ~tagged
    /\ tagged' = TRUE
    /\ UNCHANGED <<held, worm, locks, file, editors, cleanup>>

\* R/drive_space_set_classification.sql:15-38, R/drive_version_protection_state.sql:14-15.
\* Eligible space with retention configured, original still inside the window.
StartRetention ==
    /\ Busy /\ head = Opened.baseVersionId /\ ~held /\ ~worm
    /\ worm' = TRUE
    /\ UNCHANGED <<tagged, held, locks, file, editors, cleanup>>

\* W/+page.svelte:206-209,316-319,345-354. Each editor owns one workspace.
\* The booleans select Alice (TRUE) or Bob (FALSE), not stored identities.
Stage(a) == IF a THEN alice ELSE bob
SetStage(a, s) ==
    /\ alice' = IF a THEN s ELSE alice
    /\ bob' = IF a THEN bob ELSE s

\* W/+page.svelte:328-345, W/wordCompatibility.ts:32-42, C/nativeOfficeApi.ts:198-205.
\* Both refreshes return clear/current. The server transaction comes later.
Submit ==
    /\ head = Opened.baseVersionId /\ Clear
    /\ \E a \in BOOLEAN : Stage(a) = "review" /\ SetStage(a, "sent")
    /\ UNCHANGED <<locks, pins, file, cleanup>>

\* W/+page.svelte:206-209,337-344,350-351. Changed head or protection.
StopUpload ==
    /\ (head # Opened.baseVersionId \/ ~Clear)
    /\ \E a \in BOOLEAN : Stage(a) = "review" /\ SetStage(a, "stopped")
    /\ UNCHANGED <<locks, pins, file, cleanup>>

\* W/wordCompatibility.ts:35-42, W/+page.svelte:330-344. A failed
\* refresh can withhold evidence even when the underlying file is clear.
MissingEvidence ==
    /\ \E a \in BOOLEAN : Stage(a) = "review" /\ SetStage(a, "unknown")
    /\ UNCHANGED <<locks, pins, file, cleanup>>

\* D/sql.rs:1114-1117, O/docx_handoff.rs:411-443, O/sql.rs:111-121,189-192,
\* R/office_save_accept.sql:34-42,116-121. Model a fresh main write.
\* R/drive_tree_lock.sql:4-9, R/drive_file_put_version.sql:47-60,98-118
\* make the locked head read, peer hard-lock check and write indivisible.
PeerLock(a) == IF a THEN bobLock ELSE aliceLock

\* R/drive_file_put_version.sql:108-116 rejects the other writer on main.
RejectLocked ==
    /\ \E a \in BOOLEAN :
          /\ Stage(a) = "sent" /\ PeerLock(a)
          /\ SetStage(a, "locked")
    /\ UNCHANGED <<locks, pins, file, cleanup>>

\* R/drive_file_put_version.sql:121-130,258-270,298-319. Stale main
\* saves fork. R/trg_drive_version_worm_fn.sql:54-71 permits the first
\* branch link with unchanged core and preview. C/nativeOfficeApi.ts:158-165
\* rejects a conflict response.
ForkConflict ==
    /\ head # Opened.baseVersionId
    /\ \E a \in BOOLEAN :
          /\ Stage(a) = "sent" /\ ~PeerLock(a)
          /\ SetStage(a, "branch")
    /\ UNCHANGED <<locks, pins, file, cleanup>>

\* R/drive_file_put_version.sql:258-270,325-330 compares the base ID,
\* inserts a version and advances main. R/trg_drive_version_worm_fn.sql:7-12
\* checks the new tag fields only. No protection predicate on the old head.
\* O/docx_drive_handoff_guard.rs:50-74,94-96 agrees on current-base CAS.
\* C/nativeOfficeApi.ts:206-213 requires a fresh token on a valid receipt.
\* This is a client observation, not a server check of the opaque token.
AdvanceMain ==
    /\ head = Opened.baseVersionId
    /\ \E a \in BOOLEAN :
          /\ Stage(a) = "sent" /\ ~PeerLock(a)
          /\ SetStage(a, "saved")
    /\ head' = 2 /\ versionToken' = 2
    /\ UNCHANGED <<locks, pins, cleanup>>

\* R/drive_node_destroy_hard.sql:24-31,46-60,63-83,125-143 locks holds,
\* tree, file and versions, verifies hold coverage and rechecks at delete.
\* R/trg_drive_version_worm_fn.sql:14-36 rejects protected deletion too.
\* D/dpv_or_precedence_guard.rs:125-144 preserves the exact retained ref.
\* No client is open here. The opening token is inert in this scenario.
DestroyVersion ==
    /\ cleanup = "pending" /\ Clear
    /\ head' = 0 /\ cleanup' = "removed"
    /\ UNCHANGED <<locks, pins, versionToken, editors>>

\* R/drive_node_destroy_hard.sql:51-63,80 returns with the sole pinned
\* version still present when there are no candidates to remove.
RetainVersion ==
    /\ cleanup = "pending" /\ ~Clear
    /\ cleanup' = "kept"
    /\ UNCHANGED <<locks, pins, file, editors>>

\* Terminal observation only, after W/+page.svelte:345-355 or
\* R/drive_node_destroy_hard.sql:80,135-143. No new product operation.
Done ==
    /\ ~Busy /\ cleanup # "pending"
    /\ UNCHANGED vars

Next ==
    \/ AcquireAlice
    \/ AcquireBob
    \/ EndCheckout
    \/ TagOriginal
    \/ StartRetention
    \/ Submit
    \/ StopUpload
    \/ MissingEvidence
    \/ RejectLocked
    \/ ForkConflict
    \/ AdvanceMain
    \/ DestroyVersion
    \/ RetainVersion
    \/ Done

\* Independent ticket oracles. Keep the original evidence through each
\* outcome. A main replacement counts even when the old row survives.
AtMostOneLockOwner == ~(aliceLock /\ bobLock)

NoProtectedVersionMutation ==
    (tagged \/ held \/ worm) =>
        (head = Opened.baseVersionId /\ cleanup # "removed"
         /\ alice # "saved" /\ bob # "saved")

\* Two requests can both pass preflight. A second win from the frozen
\* pair is observable even if the bounded successor ID is reused.
NoLostUpdateOnCasSave ==
    /\ ~(alice = "saved" /\ bob = "saved")
    /\ ((head = 2) <=> (alice = "saved" \/ bob = "saved"))
    /\ ((versionToken # Opened.versionToken) <=> (head = 2))

=============================================================================
