# Backup, restore and caller obligations at `9c6074047`

Source review only. The traces below come from control flow. No model or
runtime test was executed for this sync.

## OPEN — full restore continues after reported blob errors

A failed blob job can return HTTP 200 with a nonempty `errors` array.
`mailctl` checks that array after the database phase. A full restore can
therefore load a database whose referenced blobs failed verification.
This crosses the boundary between the modeled setup job and the CLI.

The shortest source trace starts with an empty target and a valid dump and sidecar.

1. Full restore requests blobs (`server/bins/mailctl/src/backup.rs:589-601`).
   A trusted manifest names a missing primary blob with corrupt backup bytes.
   `restore_checked` reports a digest error before copying
   (`server/crates/backup/src/restore.rs:509-512,521-523,546-555`).
2. `server/crates/domains/platform/src/setup_control.rs:261-270,284-316`
   records the error in the job outcome. Finalization succeeds. With no
   hard error the response is still 200, labeled completed, with errors.
3. `control` accepts that response (`server/bins/mailctl/src/backup.rs:543-549`).
   `restore` resets the empty schema at `server/bins/mailctl/src/backup.rs:609`,
   authenticates the dump at line 615 and starts `pg_restore` at line 617.
   Only lines 638-644 turn the blob errors into command failure.

For a CLI regression, return the corrupt-source response from
`server/bins/setjoind/tests/setup_control_recorded.rs:377-389,1072-1089`
to a full restore. Require failure before schema reset, dump download or
`pg_restore`. The existing fixture at `server/bins/mailctl/tests/backup.py:170-177,265-318`
uses a clean response. A bad dump binding already prevents `pg_restore`,
but the documented reset occurs before download and authentication.

## FIXED — overlapping startup reclaimed a live run (`251023b16`)

Previously A started, scanned and claimed. B started, reset A's running row
to pending, scanned and claimed the same run. At this revision A acquires a
dedicated session lock before startup. B waits at acquisition while A holds
it (`server/crates/backup/src/worker/publisher.rs:33-43`,
`server/crates/backup/src/worker.rs:245-252,276-287,303-323,375-398`).
The first drain can still recover interrupted work. A listener reconnect
preserves the initialization flag. Failed probes cancel the publisher
(`server/crates/backup/src/worker/publisher.rs:75-104`). The original
six-step trace omitted acquisition. Its first conflicting step is now blocked.

## FIXED — manifest trust and previous-index fallback (`9255d4695`)

- A self-consistent index signed by a different key previously supplied
  its own trust anchor. Fully unsigned v0 also passed by default. Restore
  now checks the independent pin and requires explicit legacy opt-in
  (`server/crates/backup/src/restore.rs:86-149,151-158,210-221,391-407`).
  An invalid signed index never falls back to legacy.
- Previously a failed prior-index read could look like absence on a verified
  blob skip. The worker now supplies its own signer's public key. Only a
  recognized missing object permits inference. Other errors fail the run
  before publishing metadata (`server/crates/backup/src/restore.rs:160-194`,
  `server/crates/backup/src/worker.rs:460-495,551-554`).

## Remaining caller obligations

- Serialize full operator restores and isolate the target through database
  loading. The setup job ends before the CLI resets the schema. The exclusive
  users lock covers only the empty-target check and reset transaction
  (`server/crates/pg/src/operator.rs:181-210`). Keep the dump HMAC key,
  manifest pin and recovery-set evidence independently trusted. Supply
  trusted hashes for explicit repairs. Keep the chosen backup stable across
  reads. Successful authentication alone cannot establish a common snapshot.
- Route all engines to the same database with a dedicated direct session.
  The model treats observed lock loss and local cancellation as one step.
  A probe immediately precedes a separate store write
  (`server/crates/backup/src/worker.rs:652-657,994-999`,
  `server/crates/backup/src/store.rs:416-437`). Exclude or fence delayed
  effects of already submitted writes across takeover. The lock model
  does not prove storage-level exclusion.
- Supply live operator authority, trusted registration and a fresh clock
  under the upgrade lock. Keep the ledger stable during boot. A guard
  decision alone gives no evidence of a successful recovery rehearsal.
- Serialize memory admission with storage per tenant, enforce expiry and
  revocation durably, and restore accounting or retire the generation.
  Require atomic peer sequencing and durable serialized ticket spending,
  verified identity proofs and trusted prior-use reports before local use.
