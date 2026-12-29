# A second backup engine can claim a live run

**Suspected product defect under overlapping worker lifetimes.** The predicted
failure is `NoDualBackupPublisher`. This is a source-derived trace pending
central verification. It concerns two publishers of one backup. The restore
slot uses a separate table and lock.

1. The first engine starts, scans pending work and changes one row from
   pending to running. It commits the claim before reading the inventory
   (`server/crates/backup/src/worker.rs:245-258,297-319,342-374`).
2. While the first engine still has work to publish, a second engine starts
   against the same database. Its own initialization flag starts false. It
   resets every running row to pending and commits. The update checks neither
   ownership nor whether the first engine stopped
   (`server/crates/backup/src/worker.rs:247,277-296,328`).
3. The second engine scans and claims the same row. Its pending check now
   succeeds. Both engines can write the latest configuration and manifest
   (`server/crates/backup/src/worker.rs:304-319,347-365,598-638`).

The six model steps are startup, scan and claim by the first worker, then
the same three steps by the second. The row says running in the final state.
The first worker never lost its ability to publish.

If the snapshots differ, one worker could publish configuration, the other
could publish both files, and the first could then publish its manifest.
A restore would reject that mismatched pair
(`server/crates/backup/src/restore.rs:141-151`). Terminal updates also match
only the run identifier (`server/crates/backup/src/worker.rs:646,700`).
The model checks publication rights. Confirming the possible file mismatch
requires a separate storage test.

Check whether deployment enforces exclusive engine lifetimes across hosts
and rolling restarts. A guaranteed external exclusion would rule out this
schedule for that deployment. To reproduce in an isolated regression test,
pause the first engine just after claim commit, start the second and verify
it cannot publish the same run. Separately confirm recovery after a real
stop. Any ownership fix must cover object writes as well as terminal updates.

## W130 Remediation (`251023b16`)

- `fvh2-p5-backup-engine` adds `server/crates/backup/src/worker/publisher.rs`:
  - Acquires `setjoin:backup:publisher` strictly on `DB_DIRECT_DSN` (bypassing PgBouncer transaction pooling) with TCP keepalives enabled (`keepalives=1`, `keepalives_idle=30`).
  - Runs 10s-bounded `ensure_connected()` liveness probes before `drain_pending` reset, run claim, terminal updates, and every S3 metadata/pointer write (`config.json`, `backup-manifest.json`), failing closed across primary and replica tasks on loss.
  - Handles simultaneous `stop` + `connection_lost` cleanly without returning `Err`.
- Model synced (`backupLock`, `AcquireBackupLock`, `LoseBackupLock`). Live OpenJDK 21 TLC (`BackupClusterAgent.cfg`, `Expiry = 2`): **`RC=0`**, 429 generated / 122 distinct states, 0 errors.
- Scratch mutation dropping the `backupLock` guards caught **`RC=12`** (`NoDualBackupPublisher`, 535 generated / 184 distinct states).
- `BackupClusterAgent.view.mjs` passed Node 26 import + strict `/statechart` color palette (`VIEW_MISSING=0`, `BAD_COLORS=0`).
