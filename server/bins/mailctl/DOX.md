# mailctl

`main.rs` dispatches to the standalone CLI library. This binary uses setjoin-pg
for operator database access. Server-family dependencies belong in the server.

## Commands

- Part A (#352), 12 groups, all actions `user`, `domain`, `health`, `webhook`,
  `config`, `migration`, `system`, `tls`, `spam`, `storage`, `ad`,
  `ldap`. Also the argv/help/version shell and shared REST/config reader.
- Part B (#353), 12 groups, all actions `mailbox`, `ca`, `eap`,
  `device`, `policy`, `quarantine`, `identity`, `feature`, `office`, `audit`,
  `approval`, `role`, plus `login` and `logout` (credential configuration).
- #354: direct DB (`schema`, `bootstrap-admin`, `scim`, `smime`, `push`, `sources`).
- #355: `backup`, `backup-db`, `restore`, backup worker and release replacement.
- #355 also owns offline tools: `dane`, `entitlement`, `exchange-a0`, `exchange`.

## API and operator configuration

REST requests use `/api` except for explicit absolute route prefixes.
Bearer precedence is `MAILCTL_TOKEN`, `MAILCTL_API_KEY`, config token, then
config API key. Requests do not accept credentials in argv. The client retains
bounded RFC 9457 problem details for command-specific exit codes. Responses
that require JSON must contain a single valid UTF-8 document with unique object
keys. Ordinary JSON uses serde_json and keeps wide integer IDs exact. Unicode,
`<`, `>` and `&` print literally in ordinary JSON. Human output uses unquoted
strings and JSON for structured values. Signed artifacts have their own byte
contracts described below.

`~/.mailctl/config.yaml` uses the OS account home and falls back to `HOME`.
Login disables terminal echo for the password and writes mode 0600. Logout
clears auth fields. The serde-saphyr decoder maps YAML null to empty fields.
See `client::tests` for multiple documents, tab placement and version directives.
Global flags consume the leading post-action prefix. A command-local flag
ends that prefix and preserves any applied global flags. Command flags stop
at the first positional argument except that `user password` allows flags
after the email. Some commands require `--yes -- <local flags>`.

`src/part_b.rs` dispatches Part B, including the identity commands owned by
`src/identity.rs`. Generation checks, idempotency keys, step-up challenges,
polling, structured problem exits and bounded downloads run through the API.
`identity_checks.rs` and `identity_source_doc.rs` validate identity documents.
Exports and diagnostics verify checksums and refuse non-regular destinations
and symlinks. Publication uses a same-directory temporary file, chmod 0600,
fsync, atomic publication and cleanup.

`wire_b.rs` defines typed output fields, null defaults, omissions and raw JSON
slots. Edit it and the runtime flag declarations directly. `flags_b.json`
defines 91 local flag sets. Keep flag type, help, exit code and stream behavior
covered for each command. `ca_schema.rs` owns offline CA validation and
`ca_errors.json` supplies the operator diagnostics. The `ca promote` preflight
reports blocked sign-ins. It requires `--yes` for a positive count. A zero
count proceeds to confirmation without `--yes`. The first promotion receipt
counts distinct blocked people.

## User commands

`user create` maps `--display` to `displayName`. Read the password from
`--password-file` (a regular 0600 file) or `--password-stdin`. The
`user password` command uses the corresponding `--new-password-file` and
`--new-password-stdin` options.

`src/users.rs` resolves the email supplied to `user delete`, `user password` and
`user quota` using the caller's scoped `GET /api/admin/users` directory.
Directory access and the requested operation each require their own grants.
The search includes display names and partial matches, so the CLI checks every
page for exactly one complete email match ignoring ASCII case. Missing,
ambiguous and invalid IDs stop the command before a write.

`user bulk-create` reads [UTF-8 CSV records](../../crates/contracts/DOX.md#csv-records).
The first column is `email`. Include `password` and optionally `display_name`,
`is_local_admin` or `quota_bytes`. The matching camelCase column names
`displayName`, `isLocalAdmin` and `quotaBytes` are also accepted. The CLI
sends one user creation request per valid row. Positive quota bytes require
a separate PUT to the quota endpoint using the new user ID. A failed quota
update leaves that account in place. Correct its quota with `user quota set`.
The summary counts the created account and reports its failed quota update
separately. Row failures go to stderr. The CLI continues with subsequent rows
and exits unsuccessfully if any row failed.

## Process tests

Run the server workspace checks including `cargo fmt --check` and
`cargo clippy -p setjoin-mailctl --all-targets -- -D warnings`.
`cargo test -p setjoin-mailctl --test suite_misc -- --test-threads=1` launches
the compiled CLI and the search, work-queue and Exchange database cases.
The [Exchange migration tests](tests/ex13_15_16_migration_fence_pg_e2e.rs)
require a direct `setjoin_worker` login via `DB_WORKER_DSN` and use rollback-only
transactions. They verify send denial after revocation and check that the
[EWS lock query](../../crates/admin-adapters/src/migration_runner/ews_cutover_lock.sql)
rejects pending or superseded jobs, foreign tenants, wrong or disabled holders
and suspended mailboxes. The lifecycle toggle change stays inside a savepoint.
Use the assigned disposable database and Linux verification image. Tests use
only synthetic credentials. Do not run against an existing operator config.

`tests/process.py` accepts `commands`, `accounts`, `wire` and `self-test`
followed by the absolute binary path. The three input files `cases.json`,
`cases-b.json` and `cases-c.json` supply 274, 984 and 31 cases.
The A0 report case also runs in Simplified Chinese with the same collector
input and timestamp in a fresh directory. Both languages check the exact
warning, HTML, report JSON and manifest digests.
The command checks use loopback HTTP peers and verify the method, route,
authorization, content type, audit and idempotency headers, exact request
bytes, exit code, streams and file effects. Host, port and HTTP transport
headers are outside the command contract. Check UUIDv4 values and matching
header/body use before substituting generated values in diagnostics.
`tests/operator_help.py` checks option inventories independently from
shipped help descriptions. Denials must make no unexpected requests or writes.

The eight account and PTY cases require Linux root in an isolated image and
a free UID 65532 without a passwd entry. Use a private directory under `/tmp`
so that UID can open it. Exercise both account-home precedence and the HOME
fallback. Missing prerequisites fail the run. The self-test alters fresh
observations to ensure an incorrect request, stream, status or mode fails.
`wire_checks.py` covers malformed JSON and wide IDs in addition to those inputs.

## Direct database commands (#354)

Operator credentials are command-specific. Keep these operations outside
authenticated HTTP request adapters. Run
`cargo test -p setjoin-mailctl --test direct_db -- --test-threads=1` with
`REQUIRE_DB=1` and an explicit disposable `TEST_DB_DSN`. Use Python 3,
PostgreSQL 17 client tools, OpenSSL, libcrypto and libnghttp2. Run all DB
lanes serially on the assigned database. `tests/direct_db.py verify <mailctl>`
runs the applicable inputs in `direct_cases.py`. The baseline runs 116 inputs.
The forward rehearsal runs the five transition inputs with the V002/V003 fixture.
The self-test rejects altered database effects, stdout, stderr and exit status.

The ordinary direct database test also runs the [V003 product checks](tests/mailbox_entitlement.py).
It restores the [V002 mailbox wrapper](tests/v002_mailbox_entitlement.sql)
only in the disposable predecessor. It checks role-specific execution rights,
catalog drift, stored callers and lock conflicts. A fault at ledger insertion
must restore the original routine and grants. The next apply removes the
wrapper without replacing the supported resolver. A second predecessor
already lacks the wrapper. Keep these checks separate from the isolated
fixture migrations. See the [entitlement contract](../../../sql/DOX.md#app-entitlements-b8).

The [V004 checks](tests/compliance_hold.py) exercise an installed V003 with
and without the [four-argument predecessor](tests/v003_compliance_hold.sql).
Both V002 profiles also advance through V003 and V004 using the real CLI.
Each version commits separately. A refused step must leave its predecessor,
routine identity, grants and evidence intact. A successful step keeps the
five-argument function and records only the expected new ledger entries.
The [hold contract](../../../sql/DOX.md#rust-compliance-ediscovery-289)
covers audit failures and partitioned references.

The [V005 checks](tests/retired_adapters.py) exercise the real CLI from V001
through V004. Earlier inputs restore both [retired adapters](tests/v004_retired_adapters.sql).
V004 also runs with just the backfill from V001. Before a forced failure on
the version 5 ledger insert, every targeted routine must already be absent.
After rollback the same routines, privileges and test data must still exist.
Retry on the same database. Compare current writers and stored checkpoints,
device preferences, tags and scheduled work on every path. See the
[V005 contract](../../../sql/DOX.md#v005-retired-entry-points).

The [V006 checks](tests/retired_identity.py) exercise the same CLI from V001
through V005. V005 runs with and without the [old SCIM writer](tests/v005_identity_predecessor.sql).
Only rolled-back predecessor checks exercise historical guest collisions and
overlap reports. A normal upgrade must preserve the [synthetic claims and
quarantine](tests/v005_identity_sentinels.sql), address resolution, triggers,
current writers and their grants. Force a failure after both drops, verify
rollback and retry on the same database. See the [V006 contract](../../../sql/DOX.md#v006-identity-entry-points).

SCIM uses `scim_token_create` and `scim_token_list` under `DB_DSN`.
The 32-byte token appears as lowercase hex only on stdout. Check both printed
copies, the cost-10 bcrypt verifier, the SHA-256 lookup, source, policy and
expiry against the database. Listings distinguish paused, revoked and expired
tokens.

Bootstrap uses `ensure_default_admin` under owner-first credentials, retaining
its advisory lock and governed Super Admin grant. Interactive input is hidden.
Stdin accepts one bounded line. Tests require an empty disposable database
and verify the stored password, grant, sender control, lifecycle, mailbox,
address, folders, tag groups and quota reset date against `CURRENT_DATE`.
Compare raw row multisets before inspecting generated IDs and timestamps.
Refusal and rollback must leave every root table unchanged.

`sources status|doctor` inventories Ubuntu, APT, Docker and connectivity
profiles without writing files or configuration. Report only credential
presence and redacted locations. `get_system_config` uses `DB_DSN`. Missing
assist posture warns and doctor fails on blocking checks. Repository
selection never picks a public accelerator automatically. Bound host file
sizes and report leaf symlinks without following them.

S/MIME import commits the upsert independently of the optional set-default
update. A failed update warns after the certificate has committed. Bind
`DB_ENCRYPTION_KEY` to `pgp_sym_encrypt`. The tests decrypt synthetic private
keys, derive certificate validity dates with OpenSSL, and ensure the other
user's certificate and default remain unchanged. Dry-run validates files
without opening the database or resolving users.

Push resolves unrevoked devices for the selected user in a transaction
with transaction-local `app.encryption_key`. Commit before outbound I/O.
Log counts of unreadable devices without exposing tokens. The push command
never changes stored devices. Local peers independently check OAuth JWT
signatures, APNs HTTP/2 client certificates, connection reuse and RFC 8291
Web Push authentication and decryption. Join peer handlers before checking
errors and captured requests. The dev-only `test-loopback` feature routes
APNs and Web Push to those peers. Ordinary builds ignore both fixture
environment variables. Verify that Web Push advertises the signing public key and adds `mailto:`
exactly once for a bare contact address. Test refusal of a URL override
without the loopback feature.

## Office copy inspection (#992)

Run `mailctl office inspect facts.json copy.docx` before opening an approved
synthetic copy. Supply an independent snapshot of the original version and
current permissions. The command never retrieves credentials, launches an
editor or writes a file. The snapshot is advisory and cannot authorize a save.

The UTF-8 JSON file (16 KiB maximum) must use the named objects shown below.
Positional arrays, duplicate keys and unknown fields are rejected at every level.
Both inputs must be regular files. Inspection rejects symlinks at the final
path component and checks the opened file against the original device and inode.
Replace the digest placeholder with the original's recorded 64 hex digits
and use its actual size in bytes.

```json
{
  "original": {"spaceId": 7, "nodeId": 42, "versionId": 9, "contentSha256": "<recorded SHA-256>"},
  "displayName": "synthetic.docx",
  "declaredMime": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "declaredSize": 1234,
  "permissions": {"read": "allowed", "edit": "denied", "download": "unknown"}
}
```

Use `allowed`, `denied` or `unknown` for each permission. Without confirmed
read access the copy is never opened. JSON output identifies the original,
detected format and generation, [package support](../../crates/mime/DOX.md#office-package-preflight-992),
reasons and permitted fallback suggestions. Exit 0 means package-level
`editable`. The selected editor may further restrict support. Exit 2 means
`read_only`, `external_required` or `blocked`. Exit 1 means inspection failed,
including nonregular inputs and copies over 20 MiB. Never treat an error as
approval. Preserve the original and save edits only to a new version after
checking live authority and the base again.

Run `cargo test --locked -p setjoin-mailctl --test suite_misc strict_json_responses_and_requests`
on a GitHub-hosted Linux runner. The process fixture checks all four outcomes,
byte preservation and rejection of symlinks and oversized files for both inputs.
Native Office LTSC 2024 comparison remains pending.

## Offline tools (#355)

Offline dispatch creates no API client or database connection. DANE uses the
8-bit certificate and SPKI selectors, matching algorithms and DNS zone-name
grammar. Entitlements bind purpose-specific Ed25519 roots, installation,
channel and time. Keep canonical signed JSON separate from console rendering.
Replacement checks the displaced inode before deletion and restores an
intervening target on a race. Preserve that entry on rollback failure.

Exchange HTML reports are self-contained. A0 uses English or Simplified
Chinese and V1 uses Simplified Chinese. Keep one main region and a device
viewport. Wrap long fields and confine horizontal scrolling to the named,
keyboard-focusable results area. Preserve row order, displayed values,
assessment decisions and the digest of the input evidence.

Exchange A0 reports cannot be imported. V1 validates registry, catalog,
support cell, collector, artifact digests and probe denominator before
explicit authenticated import. A0 raw JSON facts retain lexical order and
explicit nulls. V1 fact hashing retains its historical binary64 conversion.
Receipts and reports retain their byte, HTML, digest, mode and create-only
publication contracts. Validate the UUIDv4 header-only import key.

### Exchange V1A inventory checks

Keep Exchange replacement OFF by default. From a private working directory,
convert an approved local V1 collector file and inspect the resulting bundle.
Use a new output path for each command that writes files.

```bash
mailctl exchange assess collect --input collector.json --output collection
mailctl exchange assess inspect collection/bundle.sja --json
mailctl exchange assess diagnose collection/bundle.sja --output diagnostics.json
```

`collect` accepts up to 16 MiB of `setjoin.exchange.collector-output/v1`,
writes and reopens `bundle.sja`, then renders the initial report. It has no
live collector or resume path. The initial report, `inspect` state counts and
`diagnose` diagnostic counts all use the bundle alone.

For a separate local report, copy the verified `originDigest` from `inspect`
into an [independent inventory](src/exchange/inventory.rs). Enter only
successful, independently measured counts for this collection. Omit unknown
counts. Save the file as `independent-counts.json`. This example uses a
synthetic zero.

```json
{
  "schemaVersion": "setjoin.exchange.inventory-check/v1",
  "originDigest": "<replace with this bundle's originDigest>",
  "counts": {"EX-PUBLIC-FOLDERS": 0}
}
```

```bash
mailctl exchange assess report collection/bundle.sja --output checked --inventory independent-counts.json
```

Only `report` accepts `--inventory`. Supply one strict JSON object up to
16 KiB with a nonempty map from observed capability IDs to unsigned integer
counts. A stale digest, unknown ID, malformed file or unsupported schema
fails with `COLLECT-004` before output creation.

| Collector observation | Local assessment |
| --- | --- |
| `complete_zero`, or `complete` with `safeFacts.count` zero | `complete_zero` only when both counts are numeric zero for that ID. Otherwise `unassessed` with `COLLECT-004`. |
| Other `complete` | A missing or invalid count or a conflicting independent count yields `partial` with `COLLECT-003`. Otherwise keep `complete`. |
| `partial`, `failed` or `unassessed` | Keep the original state and diagnostic. |

With an inventory, `report.json`, `manifest.json`, `receipt.json` and
`report.html` include its SHA-256 digest over the exact file bytes. The
bundle, its origin digest and import eligibility stay unchanged. Even a
complete report across all 31 capabilities keeps `replacementReady` false.
See [the process checks](tests/exchange.py) in the `wire` group for repeat
reports, missing proof and conflicting counts.

### Customer facts questionnaire (#2)

Use the [offline questionnaire](../../../scripts/exchange-assessment/README.md)
separately for each proposed source, client and pilot combination. Its
`template` starts with all facts unknown. Only the customer administrator
can confirm the source CU and build, Windows and Mac builds and channels,
AD topology, authentication, mailbox mix and capacity, dependencies and
maintenance window. Cite a dated administrator record for each `confirmed`
or `not_applicable` field and give a reason for each exclusion. Keep these
references locally. Never enter credentials, identities or mail content.

`check` reads the form from stdin. Unknowns list affected issues and return
`needs_info` (2). Invalid input returns 1. Supplying a prior `input_sha256`
detects byte changes as `STALE` (3). A complete form including documented
exclusions returns `review_only` (0). It cannot verify customer facts, supply
inventory counts or authorize access. Issue #2 remains `needs-info`.

### Exchange migration previews (#1563, #1564, #1569)

[exchange_migration_ops](src/exchange_migration_ops.rs) provides a library
planner for one mailbox. It adds no command, live writer or grant path. The
host imports the [identity guard](../../crates/domains/admin-identity/DOX.md#exchange-estate-and-delegate-migration-ex13-15-1563)
and passes its module name to the macro. This keeps domain dependencies in
the host and binds collection and live verification to the same guard.

```rust
use setjoin_admin_identity::estate_delegate_collector_guard as guard;
use setjoin_mailctl::exchange_migration_preflight;

let preview = exchange_migration_preflight!(guard, scope, inventory, now_utc, source)?;
let manifest = preview.manifest();
let freeze = preview.plan_freeze(source_checkpoint, drained_head, freeze_utc)?;
let plan = preview.plan_cutover(frozen_checkpoint, approval, observed, cutover_utc, live, grants)?;
```

Supply positive UTC Unix seconds and independently resolved tenant, company,
mailbox, run, holder and mapping generation. Register the manifest digest in
trusted storage. Keep the PST version count separate from the journal head.
After the actual freeze and final drain, reload protected fence metadata and
checkpoint bytes. Verify the signed approval for that exact version, scope,
manifest and grant proposal before planning cutover. Supply fresh target
measurements and live rights. Only the summaries are intended for CLI output.
A preview never persists a checkpoint or authorizes dispatch.

Run the `exchange_migration_ops::tests` filter in the `setjoin-mailctl`
library lane. The tests use an in-memory journal and a stand-in identity
guard. The identity crate owns permission semantics.

## Database backups and restore (#355)

Unsynchronized rollback of a hypervisor database VM snapshot is unsupported.
Use `mailctl backup` and `mailctl restore`, or use PostgreSQL WAL/PITR with
coordinated blobs, configuration and keys. Verify the result on an isolated
target. See the [evidence definitions](../../crates/backup/DOX.md#application-recovery).

`backup-db` preserves owner-first DSN precedence, refuses argv secrets,
separates URL/keyword conninfo passwords and sets only the child's PGPASSWORD.
It validates a complete custom-format dump, uploads canonical and archival copies
with individually bound HMAC sidecars, and removes private temporary files on
all exits. `restore` uses only the local Unix control socket. Preview is read-only and
execution requires --yes or typed RESTORE. Full restore first requests blob
recovery, atomically rechecks empty users under an exclusive lock and replaces
public, verifies the published dump binding, then runs external pg_restore with
ownership and grants retained. Authenticated dump verification precedes pg_restore.
See the [backup crate](../../crates/backup/DOX.md) for
the separate disposable DSN, capacity preflight and real pg_dump tests.
Other CLI database checks retain `TEST_DB_DSN`.

Use `backup create [--json]` and `backup verify [--json] <uuid>`. Both still
accept `--pre-upgrade`. Create requires a separate direct `DB_BACKUP_DSN` for
a read-only `setjoin_worker` snapshot. It compares the gateway backup with
the exported snapshot, runs pg_dump and pg_restore --list and verifies the
uploaded components before publishing the signed manifest. Verify needs no
PostgreSQL tools or DSNs. It can register a fully verified set after interrupted
publication. Check the registration acknowledgement and read back the tuple.

Use an authenticated operator account with unconfined `system.upgrade` and
the private `/operator/backup/` API on `/run/setjoin/control.sock`. Override
the socket with `--unix-socket` or `SETJOIN_CONTROL_SOCKET`. A development
installation can use this API with the `setjoin.bootstrap.v2` marker. The
worker snapshot requires the current database generation and ordered ledger.
Transport and authorization errors fail the command.
`backup record-restore-proof --file FILE [--json]` submits an operator's
isolated rehearsal evidence. Include proofId, recoverySetId, targetId,
provedAt, reason and true checks for isolated, schema, login, mail, blob,
protectedConfig and productionEndpointsAbsent. Recording evidence does
not perform a rehearsal. See [the process cases](tests/recovery.py).

Keep `BACKUP_ENDPOINT`, `BACKUP_REGION`, `BACKUP_BUCKET`, `BACKUP_ACCESS_KEY_FILE`,
`BACKUP_SECRET_KEY_FILE`, `RECOVERY_SET_HMAC_KEY_FILE` and `DB_ENCRYPTION_KEY_FILE`
in the operator profile. Set `RECOVERY_PROTECTED_KEY_ID` there if the key ID
differs from `db-encryption-key`. Keep private files mode 0600. PostgreSQL clients can
use PGPASSFILE or the operator's default .pgpass. Keep passwords out of argv.

## Package verification and schema handoff (#778)

`version` prints the shared build version. Run the candidate's
`package verify [--package DIR] --json` under the host install lock.
The default inventory is adjacent to the CLI. The verifier needs no account
or database. It verifies two independent Ed25519 signatures with
`/etc/setjoin/release-roots.json`, the exact release inventory, webmail build,
the exact embedded V001 and forward SQL bytes, migration classifications and
compiled registry. A separately signed
advisory is optional. Discard invalid or rolled-back advisory metadata and
retain authenticated expired dates for the stale status. The root-controlled
`/var/lib/setjoin` holds the durable release-high-water.json and private
quarantine directories. Keep signed release metadata in digest-keyed
`release-<sha256>` directories there even after payload pruning. Verify one
evidence row per installed version, including V001, against its authenticated
source manifest. A signed predecessor is required. Rejections retain safe
metadata and copy regular
payloads from `/usr/lib/setjoin/packages/<generation>` without execute bits.
The host owns staging, the pending receipt and switching `/opt/setjoin/current`
to a relative `releases/<generation>` target.

The [locked registry check](../../crates/pg/DOX.md#package-registry-checks)
refuses unknown switch rows before package handoff and at target verification,
including in observe mode. Use the audited cleanup path before retrying.

`schema preflight` retains the RLS report. With `--package DIR --json` it
prints the locked migration plan. Exit 0 means ready, 1 means a validation
or operational failure and 2 means missing or unusable recovery evidence.
For exit 2 run `mailctl backup create && setjoinctl upgrade`. The migration
job reads registered evidence directly without an admin token.

Use direct `DB_OWNER_DSN` for DDL. A legacy split store must provide its
direct `DB_DIRECT_OWNER_DSN` when the owner URL is pooled. The login must
be the database owner setjoin_owner without superuser or RLS bypass.
Managed changes use `schema apply --yes --handoff --package DIR`. One session
holds advisory lock (21322, 21840) through provisioning and activation.
Each NDJSON line is limited to 16 KiB. Match manifestSha256 on prepared,
continue, schemaReady and activated, in that order. Diagnostics go to stderr.
Major or destructive SQL and crossed major releases require a verified
recovery point, including a release boundary without pending DDL. Recheck the registration and clocks after
drain. Apply the protected range atomically. Independent additive steps can
resume only with exact package evidence. Retry provisioning after a committed
range without repeating its SQL.

## Schema and upgrade rehearsals

The [embedded catalog](../../crates/schema/DOX.md) starts at V001.
Direct schema tests require the current generation, exact ledger, owner checks,
and repeatable apply without new stamps. Use `TEST_OWNER_DSN` for a provisioned
login. A dormant owner with no password is enabled temporarily under the same
advisory lock (21322, 545) used by the pg role tests. The fixture restores the
prior database ownership and dormant login on cleanup.

For the forward rehearsal, copy the two
[fixture migrations](../../crates/schema/tests/fixtures/) into `sql/dbschema`
in an isolated source checkout. Build mailctl from that checkout and load its
full test schema on a disposable loopback `TEST_DB_DSN`. Run
`python3 server/bins/mailctl/tests/direct_db.py schema-fixture <mailctl>` from
that checkout. The harness rebuilds the exact predecessor using the
[numbered files and canonical reducers](tests/schema_preimage.py), checks refusal
and rollback, then verifies one committed apply and a repeatable no-op.

### V037 upgrade

Run the [V037 rehearsal](tests/v037_upgrade.py) on a disposable PostgreSQL
17 database with pgTAP and the current cluster grants. Set `REDUCERS_ROOT`
to the absolute path of the pinned V036 tree at `52b8a38a3d`. Use the same
app, worker and direct owner setup as for V036. The test compares the
original message keys, rows, function identity and grants across rollback
and retry. It exercises authenticated COPY before and after reducer reload.
See the [operator sequence](../../../docs/guides/UPGRADE.md#imap-dates-in-v037).

### V036 upgrade

The [V036 rehearsal](tests/v036_upgrade.py) requires the pinned V035 tree
in `REDUCERS_ROOT`, including `sql/` and the unmodified
`scripts/provision-roles.sql` from `88bc6c9f`. Its digest is checked before
fixture reset. The three V035 database-local grant passes finish the old
installation before V036 inspects privileges. Keep the current cluster
bootstrap. Use app, worker and direct owner logins on the same
disposable database with [current cluster grants](../../../docs/guides/UPGRADE.md#function-settings-before-v036).
It verifies that repeated parameter grants leave existing ACLs unchanged
and uses the non-superuser owner for apply and repair. A historical APPEND
fixture retains its stored identity, raw CRLF MIME, flags and UID with an
empty projection. The rehearsal rejects a colliding column, partition
defaults, unique expression indexes and a stale COPY body. The historical
recovery probe keeps old Inbox locators and exact UID retirement records.
It checks both UID modes, a later update and purge, absent evidence, a
new Sent recovery and replay after role repair. It checks rejected
hot rows, both sequence states, failure at ledger insert, legacy delivery
quarantine, Webcal owner matching, stable contact pages and a durable
in-flight checkpoint across repeated provisioning. Inspect the target
without repairing it first. Exercise extra direct grants and grant options
on invokers and definers. Compare the ledger, data, definitions, grants and
queue state after rejected upgrades, standalone grants and operator retries.
Exercise SMTP recipient case and delegated blind copies on the worker.

Check that V035 DMARC rows, TLS counts and a null MX IP survive the
upgrade. Historical TLS sessions acquire `{}` as `policy_evidence`.
New sessions with different policies must remain separate on the same day.

The [DMARC race](tests/report_settlement_race.py) waits for one worker
to block on another. If the first publisher commits, the second cannot
queue a duplicate. If the first rolls back, the second queues one report.
A concurrent rewrite invalidates the snapshot and leaves the queue
unchanged. Each case preserves a later arrival. The rehearsal also checks
application denial and rollback on queue refusal.

Verify that the journal transport key, report bytes, initial attempt
and redacted alert survive. A renamed digest constraint or a foreign key
that depends on it must block the upgrade. Identical reports on different
transports create separate incidents. Reusing a transport at the same
tenant and journal mailbox fails even if the bytes change.

For conditional access, check the read-only `ca_runtime_policies` view
and denial of direct application access to the policy and sign-in
history tables. Verify worker promotion, sign-in logging and pruning.
Check each policy's lockout guard on promotion and after deferred
membership changes. Repeat the role and data checks after grant repair
and canonical reducer reload.

The [identity fixture](tests/identity_transition_race.py) exercises a
V035 source rebind and a same-value SCIM write on a second backend. Its
commit invalidates the review and preserves the proof. Rollback permits
one authorized transition. The retention probe requires an observed lock
wait before resolving a competing edit. Both historical Exchange receipt
types survive before and after role repair. Check UTC partition bounds
with an owner in Asia/Kathmandu and require both runtime callers to fail
on a missing child. The [ownership guard](../../../scripts/guards/check-identity-owner-migrations.sh)
pins V019 and V020, verifies their CREATE windows and checks the actual
helper denial, transfer, direct grants and rollback on PostgreSQL.
The ERP fixture demonstrates that the owner cannot see historical duplicates
under forced RLS. The unique index build refuses both attempts and the
fixture restores its independently verified invoice link before retrying.
Check migration fences, scoped parties and counterparty group currency with
CompanyTx in a separate rollback transaction. Keep ERP disabled on commit.
The rehearsal waits for a concurrent worker acknowledgement on a shared
Drive key and checks the restored deadline, newly pending compliance locks,
untouched controls and rejected trigger changes. Later provisioning must
preserve the worker's new receipt and the independent evidence for another
revision of the same Chat file. The V035 fixture includes active, offered,
revoked and wiped devices. It commits delivery before ACK and compares every
partnership field across rollback, upgrade and repeated provisioning. Run
the candidate mailctl binary before any current reducer reload. Use normal
Python because the shared disposable database helpers refuse optimized mode.

The [calendar fixture](tests/calendar_schedule_upgrade.py) also compares V007
and V008 predecessors against the [canonical window and availability functions](../../../sql/DOX.md#scheduling-windows).
The historical path restores the V007 slot body only for that prefix and
removes the newer reader from these two empty disposable predecessors.
For prefixes before V019 the replay path installs the exact V008 and V009
definitions admitted by the historical digest checks. After V019 the same
checks compare installed bodies with current reducer sources. Both paths
check the function identities, bodies and execution privileges before
ledger insertion, after rollback, after apply and on the next no-op.

The PG owner test on the same fixture checks authenticated evidence, expiry and
atomic rollback of a two-step batch.

Use `mailctl backup`, [restore proof](../../../docs/guides/RESTORE_REHEARSAL.md)
and coordinated PostgreSQL WAL/PITR for a destructive change. Operator backup,
restore and platform attestation are separate evidence.

Bootstrap teardown uses the bounded fixture reset from `tests/backup_support.py`.
Each generated drop runs in its own psql autocommit to release locks before
recreating the schema (#266). Restore all rows, sequences and grants from the
saved dump. Plain `pg_restore --clean` cannot remove inherited partition
constraints here. Keep the product's exclusive-lock atomic schema reset.
The direct database harness retains its private dump on cleanup failure
and reports `MCTL3_RETAINED_SNAPSHOT`.

### All Mail rehearsal

The V009 preimage checks the [V010 All Mail query](../../../sql/DOX.md#all-mail-v010)
against both the [pinned predecessor](tests/v009_email_query_predecessor.sql) and
the current body. [The upgrade fixture](tests/all_mail_upgrade.py) compares
routine identity and grants, keeps the legacy reader intact and exercises
[scoped mail examples](tests/v010_all_mail_probes.sql). It checks the
pre-ledger failure, rollback, successful apply and subsequent no-op.
[Admission probes](tests/all_mail_admission.py) use a disposable database and
roll back each case. Each negative case must reach the migration and match
its expected refusal. A failed setup or changed catalog fails the test.

### Rule audit rehearsal

The V010 preimage checks [V011 rule audit metadata](../../../sql/DOX.md#rule-audit-metadata-v011)
against both the [pinned predecessor](tests/v010_rule_audit_predecessor.sql) and
the current reducer bodies. [The upgrade fixture](tests/rule_audit_upgrade.py)
verifies OID invariance, descriptors, and grants across all 7 routines and tests
pre-ledger failure, rollback, apply, and replay no-op. [Admission probes](tests/rule_audit_admission.py)
exercise fresh-bootstrap and installed-owner negative refusals (including
prosrc hash drift) on a disposable database. Metadata leak coverage lives in
`sql/tests/rules_wave4c.pg` (canary scan and 20-event chain check).
