# Office lock and save findings

Source inspection at `9c6074047` predicts two violations under the ticket's
strict file-wide lock and commit-time write rules. Neither trace is a TLC
result or a database reproduction. Both start with two live, authorized
launches in distinct cohorts on the same file, with no locks or receipts.
`sql/reducers/office_launch_begin.sql:75-102` permits these sessions.

## Two successful lock grants

Shortest trace for `SingleWinnerPerLockEpoch`, two lock transactions.

1. Alice requests a lock with the first value. `office_wopi_lock_apply`
   locks her session, finds no row and inserts a lock at epoch 1. It returns
   success (`sql/reducers/office_wopi_lock_apply.sql:34-35,46-64,88`).
2. Before expiry Bob requests a different lock. The same lookup searches
   only Bob's session. It also inserts at epoch 1 and returns success.
   `sql/dbschema/V001__baseline.sql:44141,48775` keys the table by session
   and supplies a non-unique file index. Both grants can coexist.

One grant alone cannot create two holders. This case needs no concurrency.
The numeric epochs are local to each session. The violation is the overlap
of live grants on one file. A later fresh save by either holder sees the
other's live row and fails with `BZ325`
(`sql/reducers/office_save_accept.sql:85-106`). Two grants therefore do
not imply two successful writes.

A regression should acquire both locks in order, assert a refusal on the
second grant without disclosing a foreign lock value, then verify acquisition
after release. `server/bins/setjoind/tests/office_recorded.rs:1496-1588`
instead exercises Bob's unlocked save against an existing Alice lock.

## A peer lock can arrive after the save check

Shortest trace for `CrossCohortWriteBlocked`, three observations across
two transactions. This schedule assumes independent requests, ordinary
read-committed visibility and no additional caller serialization.

1. Bob submits a fresh save without a lock header. `office_save_accept`
   takes the Drive tree and Bob's launch and session locks. It finds no
   receipt, local lock or active peer lock. Pause after the peer scan,
   before the call to Drive (`sql/reducers/office_save_accept.sql:34-42,69-106,118`).
   Bob's transaction remains open.
2. Alice acquires and commits her lock. `office_wopi_lock_apply` takes
   Alice's session lock and inserts her row without taking the Drive tree
   lock (`sql/reducers/office_wopi_lock_apply.sql:27-64`). The foreign key
   references the file (`sql/dbschema/V001__baseline.sql:55129`). Bob has
   yet to take the main file row for update.
3. Bob resumes. `drive_file_put_version` locks main and checks Drive
   checkouts (`sql/reducers/drive_file_put_version.sql:98-111`). With a
   matching base and no checkout it advances main
   (`sql/reducers/drive_file_put_version.sql:258-268,325-330`).
   `office_save_accept` commits the version, receipt and session advance
   without another WOPI peer check (`sql/reducers/office_save_accept.sql:116-141`).

A grant before the scan would block Bob. A grant after commit would leave
his write valid. This ordering matters specifically for exclusion at commit.
A policy that orders overlapping requests by the earlier scan would have
different semantics. Verify with two database connections and a barrier
after the scan. Require either refusal of the save or serialization of the
grant behind the save, and inspect both main and receipts.

## Aligned paths and caller obligations

- `sql/reducers/office_wopi_lock_apply.sql:46-86` discards expired rows on
  lock operations and advances both epochs only on atomic replacement.
  `sql/reducers/office_save_accept.sql:85-97` checks expiry, lock hash and
  fence generation. It receives no independent lock epoch. A client must
  avoid reusing a lock value if old callbacks need to remain distinguishable.
- Use a stable provider operation key across attempts. The fallback in
  `server/crates/http-adapters/src/office.rs:402-412` includes the projected
  version, which can change on success. With a stable key, authority is
  rechecked and a matching digest returns the stored version and branch
  before fresh lock checks. Changed bytes fail with `BZ326`
  (`sql/reducers/office_save_accept.sql:43-84`). The receipt key is scoped
  to provider and session (`sql/dbschema/V001__baseline.sql:44127`).
- For distinct fresh content, a stale projected base forks in
  `sql/reducers/drive_file_put_version.sql:258-268,298-329`. The receipt
  persists while the cohort remains on main
  (`sql/reducers/office_save_accept.sql:123-136`).
  `sql/tests/office_version_handoff.pg:179-215` checks this and replays
  the conflict. Chunk staging has its own transaction, so a refused save
  need not imply zero upload claims
  (`server/bins/setjoind/tests/office_recorded.rs:1219`).
