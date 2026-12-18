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
- #355 also owns all offline tools: `dane`, `entitlement`, `exchange-a0`, `exchange`.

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
`ca_errors.json` supplies the operator diagnostics.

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
the compiled CLI and the independent search and work-queue database cases.
Use the assigned disposable database and Linux verification image. Tests use
only synthetic credentials. Do not run against an existing operator config.

`tests/process.py` accepts `commands`, `accounts`, `wire` and `self-test`
followed by the absolute binary path. The three input files `cases.json`,
`cases-b.json` and `cases-c.json` supply 274, 984 and 31 invocations.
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
runs all 121 inputs in `direct_cases.py`. The self-test rejects altered database
effects, stdout, stderr and exit status.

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
environment variables. Keep the no-override URL refusal, empty VAPID public
key parameter and existing `mailto:` prefix behavior covered.

## Offline tools (#355)

Offline dispatch creates no API client or database connection. DANE uses the
8-bit certificate and SPKI selectors, matching algorithms and DNS zone-name
grammar. Entitlements bind purpose-specific Ed25519 roots, installation,
channel and time. Keep canonical signed JSON separate from console rendering.
Replacement checks the displaced inode before deletion and restores an
intervening target on a race. Preserve that entry on rollback failure.

Exchange A0 reports cannot be imported. V1 validates registry, catalog,
support cell, collector, artifact digests and probe denominator before
explicit authenticated import. A0 raw JSON facts retain lexical order and
explicit nulls. V1 fact hashing retains its historical binary64 conversion.
Receipts and reports retain their byte, HTML, digest, mode and create-only
publication contracts. Validate the UUIDv4 header-only import key.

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
the socket with `--unix-socket` or `SETJOIN_CONTROL_SOCKET`. Only an adjacent
signed candidate matching the complete pre-V336 installation tree selects
the legacy API. The predecessor command is
`mailctl backup create --pre-upgrade --json --reason "create pre-upgrade recovery point"`.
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
embedded SQL classifications and compiled registry. A separately signed
advisory is optional. Discard invalid or rolled-back advisory metadata and
retain authenticated expired dates for the stale status. The root-controlled
`/var/lib/setjoin` holds the durable release-high-water.json and private
quarantine directories. Keep signed release metadata in digest-keyed
`release-<sha256>` directories there even after payload pruning. V336 and
later migration rows are checked against their original manifests. Rejections retain safe metadata and copy regular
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
job reads registered evidence directly without an admin token. Legacy
selection additionally needs the isolated backup worker connection.

Use direct `DB_OWNER_DSN` for DDL. A legacy split store must provide its
direct `DB_DIRECT_OWNER_DSN` when the owner URL is pooled. The login must
be the database owner setjoin_owner without superuser or RLS bypass.
Managed changes use `schema apply --yes --handoff --package DIR`. One session
holds advisory lock (21322, 21840) through provisioning and activation.
Each NDJSON line is limited to 16 KiB. Match manifestSha256 on prepared,
continue, schemaReady and activated, in that order. Diagnostics go to stderr.
The first legacy cutover, major or destructive SQL and crossed major releases
require a verified recovery point. Recheck the registration and clocks after
drain. Apply the protected range atomically. Independent additive steps can
resume only with exact package evidence. Retry provisioning after a committed
range without repeating its SQL.

## Schema and upgrade rehearsals

The setjoin-schema crate embeds migrations from `sql/dbschema`. Direct schema
tests derive the current and previous migrations from that catalog, check CLI
output, preflight diagnostics and committed versions, and require rollback.
Use `TEST_OWNER_DSN` for a provisioned login. A dormant owner with no password
is enabled temporarily under the same advisory lock (21322, 545) used by
the pg role tests. The fixture restores its prior database ownership and
dormant login on cleanup. The direct suite rebuilds the actual predecessor from the numbered files in
[an isolated fixture](tests/schema_preimage.py) on the assigned loopback
`TEST_DB_DSN`. It checks the database name, test marker and complete versions,
preserves and restores the fixture, and requires eight client tables at V332
and zero at V333. Never simulate an older schema by deleting its latest stamp.
For the historical V314 rehearsal, verify both worker-owned Office shims,
their OIDs and the ledger across rollback and success.

Unsynchronized hypervisor DB VM snapshot rollback is unsupported. Use
`mailctl backup`, [restore proof](../../../docs/guides/RESTORE_REHEARSAL.md)
and coordinated PostgreSQL WAL/PITR. Check [V333 disposition](../../../docs/guides/UPGRADE_RECOVERY.md#before-crossing-v333)
before destructive migration. Operator backup, restore and platform attestation
are separate evidence. No client MIME upload participates in recovery.

For the V313 upgrade rehearsal, run `python3 tests/direct_db.py v314-upgrade <mailctl>`
from the mailctl crate with the V314 binary and an explicit `TEST_DB_DSN` for
the provisioned `setjoin_owner` role on a disposable V313 database. The rehearsal
checks that the connected database matches the decoded database name in the URL.
A view dependency must cause `schema apply --yes` to return SQLSTATE 2BP01 and preserve
the view, both functions and the V313 ledger row. After the fixture removes the
view, the same command must retire both functions and record V314 exactly once.
Another apply must report the database is current and preserve both ledger rows.

Run `python3 tests/v321_upgrade.py <mailctl> --database <db>` from the mailctl
crate against a disposable V318 test database provisioned with its original
reducers and test fixtures. Set `TEST_DB_DSN` to its non-superuser, NOBYPASSRLS
owner connection and supply the same database's `DB_APP_DSN` and `DB_WORKER_DSN`.
The rehearsal verifies the V319 shadow and dependency rollbacks, V320 ownership
rollbacks, and both replay consistency checks. It applies the embedded
migrations and creates a personal rule, enqueues a sweep and executes its first
chunk before replaying the migrations. It checks V322 match counters, a real
app-role Inbox return and sender replay. A second mailbox receives a message
whose missing move target must earn no match. The archive rule earns one
match and one rescue across two app-role Quick Step calls. The V323 rehearsal
seeds a completed reply with a second schedule and a retracted copy with
a stale action. Both remain unchanged. Only the completed reply counts.
Two real pending submissions lose their draft keyword on opposite sides
of upgrade. Both remain pending and outside replay. Submitting an older
draft with a success patch that retains the source counts just its new Sent
copy. The app and both worker previews recheck these outcomes after migration
replay. V324 also previews the flagged and rescued message as its owner in a
read-only transaction and applies its returned exception before and after
replay. A leased sweep must leave a pending draft untouched. A transport
conversion that retains the personal exception must fail, even with a global
pipeline grant. Check all six V324 reducer blocks. The final ledger must
reach the highest contiguous migration and remain unchanged on replay.
Digests pin V321 and V322 history. Each current reducer is compared
byte-for-byte with its latest `-- Source:` block in the forward migrations,
including each function in a partial-file delivery. A direct replay of V328
must refuse to recreate the existing table and preserve its OID and the
ledger. V333 must reject an unwrapped replay. Use one transaction so its
opening lock protects all disposition checks.

Bootstrap teardown uses the bounded fixture reset from `tests/backup_support.py`.
Each generated drop runs in its own psql autocommit to release locks before
recreating the schema (#266). Restore all rows, sequences and grants from the
saved dump. Plain `pg_restore --clean` cannot remove inherited partition
constraints here. Keep the product's exclusive-lock atomic schema reset.
The direct database harness retains its private dump on cleanup failure
and reports `MCTL3_RETAINED_SNAPSHOT`.
