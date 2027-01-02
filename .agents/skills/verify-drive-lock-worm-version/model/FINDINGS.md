# Drive checkout and retention findings

Source review at `9c6074047` against `4bb53b4d7`. The covered reducer and
trigger behavior is unchanged. The Drive SQL contract lines moved, and the
concurrency suite gained a checkout assertion. The traces below come from
source inspection. No TLC or database run is claimed.

## Open under the strict replacement rule

`NoProtectedVersionMutation` also forbids switching main away from a protected
version. The shortest modeled counterexample is
`Submit → TagOriginal → AdvanceMain`.

1. Start live with no checkout, all pins clear and the opening head and token
   both 1. Alice refreshes and dispatches her frozen pair
   (`webmail/src/routes/office/word/+page.svelte:249-261,328-345`).
2. Before the save locks the tree, an authorized manager tags version 1.
   The tag writer locks the tree, space and version, checks the manifest,
   then changes protection metadata without moving main
   (`sql/reducers/drive_version_delete_protection_write.sql:51-113`).
3. A fresh valid main write locks the tree and file. The base still matches
   and there is no peer checkout. The conflict decision compares the base
   with the locked head and considers forced branching. It never rechecks
   the original's protection. The insert and head update succeed
   (`sql/reducers/drive_file_put_version.sql:47-73,98-130,258-270,325-330`).
   The model now has `tagged = TRUE`, `head = 2` and `alice = "saved"`.

A protected initial state cannot submit. A clear request needs a later pin
and a separate write, so three transitions are necessary. `StartRetention`
can replace the middle step for an eligible space with compliance enabled,
retention configured and the original still in window
(`sql/reducers/drive_space_set_classification.sql:15-38`,
`sql/reducers/drive_version_protection_state.sql:14-15`). The save must
have valid chunk evidence in the resulting scope
(`sql/reducers/drive_file_put_version.sql:47-54,203-227`).

This changes which row is current. The original and its manifest survive.
`docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md:37`
requires per-version retention and live strong references.
`sql/tests/drive_worm_immortal.pg:21-30,48-58` explicitly exercises a second
save during retention alongside refusal of edits and deletion of the old row.
The stricter Word rule remains conditional on the native write boundary.

## FIXED before the previous sync

An explicit checkout could record a revision of another file. The version
foreign key checked only existence (`sql/dbschema/V001__baseline.sql:52853-52854`).
Shortest historical trace from a free file A with a visible revision of B
was a single acquisition on A supplying B's revision. The checkout then
recorded B's ID. This affected provenance even with a unique owner.

`cb22608cf` added the file and space check at
`sql/reducers/drive_file_lock.sql:59-68`. `68c13ff3a` included it in
`sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:3561-3570`.
Both precede `4bb53b4d7`. At HEAD an absent or foreign explicit ID raises
BZ141 before acquire, renewal or escalation can change the row, write audit
or notify. `sql/tests/drive_file_lock.pg:125-184` covers these refusals,
branch error precedence, an older valid revision and implicit head renewal.

## Retention and concurrency evidence

- `sql/reducers/trg_drive_version_worm_fn.sql:7-36` rejects pre-tagged inserts,
  checks hold coverage for deletion and refuses missing state or protected
  deletion. It locks the parent before attempting manifest locks without
  waiting. Lines 39-73 restrict tag changes and file moves. During WORM the
  compared core must stay equal. The branch may stay fixed or change once
  from null with unchanged preview fields. A fresh untagged successor does
  not update the old version.
- `sql/reducers/trg_drive_protected_chunk_fn.sql:8-24` locks the live parent
  and requires explicit clearance for content unlink.
  `sql/tests/drive_delete_protected_version.pg:58-67,206-225` covers direct
  deletion, unlink, clearing a tag under WORM and preserving ancestry.
- In `server/crates/domains/drive/tests/drive_delete_protected_concurrency.rs`,
  `pg17_drive_and_chat_lock_order` exercises the cases at lines 1737-1755.
  `hold_races` (271-398) checks both cleanup orders and surviving references.
  `manifest_races` (1016-1043) expects BZ145 for the losing tag or unlink.
  `restore_and_worm_races` (1411-1432) checks pending compliance evidence
  after contention. `10f5fc0e9` added lines 600-618 in
  `lock_watch_requires_the_nodes_space`. They check one row with the expected
  holder and mode after soft then hard checkout by the same user. Competing
  owners and explicit version scope need separate checks.

## Caller obligations

- Bind the authenticated actor, file, live permission and immutable opening
  pair to the save. The provisional POST and rotated receipt check are at
  `webmail/src/lib/office/nativeOfficeApi.ts:55-70,198-214`.
  `server/crates/domains/office/src/docx_handoff.rs:411-444` and
  `sql/reducers/office_save_accept.sql:34-68,116-136` pass the expected base
  and validate a launch. The native route binding and a server comparison
  of the Word token remain unconfirmed.
- For the strict rule, recheck protection for the exact base under the write
  lock and refuse missing evidence. A regression should pause after the clear
  refresh, commit a tag or retention upgrade, then resume and require refusal
  with unchanged main and manifest. The existing refresh test at
  `webmail/src/routes/office/word/word-office-page.test.ts:387-396` changes
  protection before the refresh completes. Also race two clear submissions
  from one base and require only one main win.
- Use privileged READ COMMITTED cleanup, reserve hold keys before the tree,
  recheck scope and hold coverage after waits, and retry serialization
  failures in a fresh transaction
  (`sql/reducers/drive_node_destroy_hard.sql:14-60,125-143`,
  `sql/reducers/drive_version_lock_holds.sql:22-60`). Supply complete,
  per-version protection and strong-reference evidence to the purge planner.
  The model assumes those checks and excludes physical object retention.
