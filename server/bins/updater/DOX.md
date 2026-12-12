# Updater/recovery process (#358–#359)

`setjoin-updater` is a separate privileged service. Core execution stays off
by default. It observes release intents unless the operator enables execution
with the required private inputs. Keep this interim contract until #778.
Never replace the executor during an active or unreconciled update.

## Signed metadata and immutable cohorts

`verify` uses `setjoin-release-format` for canonical Ed25519 verification.
Production requires at least two signatures. Only test builds accept explicit
fixture roots or a test clock. The root-owned publisher store must already
have passed trust policy. `run` binds the reducer-authorized release ID and
canonical digest, rechecks freshness, and verifies artifact bytes. Keep
signing keys out of the updater.

A generation has exactly one `setjoind`, `mailctl` and webmail build plus
the required recovery guide, provenance and SBOM. Only explicitly supported
migrations and compatible sidecars may accompany this core. Reject obsolete
classes, aliases, incomplete releases and mixed layouts. The release store,
directory and inventory must be root-owned. Require bounded regular inputs,
single links and no group or world writes. Check migration digests, validate
archive paths, modes, entry kinds and expansion bounds, check free space and
record a content digest in the immutable staging tree. Fsync before rename.
Revalidate a repeated installation. Activation persists `previous` before
atomically changing `current`. Validate the complete target before switching
a release during recovery.

## Run and authority

`run` accepts the following flags — state-dir, release-store, dsn-file, execution-config,
owner-dsn-file, recovery-access-key-file, recovery-secret-key-file,
recovery-hmac-key-file, probe-credential-file, executor-id, poll-interval and once.
Configuration paths/defaults and camelCase version-1 execution JSON remain versioned.
Absent/disabled config observes without claiming. Enabled execution requires the
`setjoin_updater` credential and a distinct migration owner; secrets are private
LoadCredential files. Recovery HMAC key bytes are never trimmed. Cleartext S3 is
restricted to explicit loopback hosts. `setjoin-backup` supplies authenticated
recovery-set/component verification; intent identity, timeline, digest and
freshness must agree. No backup is created or restored by run.

`control.rs` owns a dedicated session and installation advisory lock, never a
request pool or SET ROLE. Claim/progress/complete/recovery-identity calls are
single existing security-definer reducers. They own state, audit and notify
atomically. No user-data query or new business reducer is introduced. Owner-only
signed DDL preserves the one-transaction-per-migration schema/evidence contract;
ambiguous completion requires exact durable checksum evidence before success.
Feature-registry contracts bind preflight, commit and rollback to live mode,
catalog digest and the previous binary's compatibility evidence.

`host::preflight` obtains the registered `setjoind.service` and
`setjoind.socket` fragments from the service manager. Require a shared unit
directory, enabled units, `Type=notify`, the exact `current/setjoind
--subsystems=all` command for this installation, a loopback HTTP socket
with FD `http`, and matching conditions. Fail closed on broad config files,
conflicting registrations or aliases. Resolve configuration across system
service drop-ins in `/lib`, `/usr/lib`, `/usr/local/lib`, `/run` and `/etc`,
respecting same-name overrides, environment-file resets and unset directives.
Unreadable required inputs and ambiguous settings fail preflight.

DB-backed hosts require explicit `WORM_MODE=` in `setjoind.env` when disabled.
When enabled, the effective mode, canonical retention, legal hold and storage
projection must match the host settings, including supported YAML. Configured
LiveKit values must match `federation.env`. After editing the source run
`deploy/scripts/upgrade.sh refresh-setjoind-env` before activation.

The Rust-only versioned hash-chain journal uses `rust-events.jsonl`,
`rust-tip.json` and `rust-last-terminal.json` with a private `executor.lock`.
Completed boundaries are fsynced before reducer acknowledgment. Restart reconciles
local evidence to the DB before the next host action. Torn/corrupt logs,
authority drift, ahead-of-journal generations and foreign journals fail closed.
Terminal state is compacted only after DB reconciliation; only reconciled terminal
journals rotate for a later approved intent. Polling is bounded; SIGTERM/SIGINT
cancels active work, closes dedicated DB sessions and lets restart reconcile.

`stop_core` stops the single authority service for maintenance. After switching,
restart it even if traffic reactivated a socket during maintenance. Capture
the active executable target and require a fresh nonzero systemd `MainPID`
after restart, then the same PID and target after readiness. Require HTTP
200 on `/ready` and `/.well-known/jwks.json`, with a bounded JSON response and
nonempty public key array. The application probes also cover HTTPS login,
SMTP STARTTLS and IMAP TLS on fixed loopback endpoints. The operator-controlled
PATH resolves systemctl before its environment is cleared. There is no
request-selected shell or executable. The loopback TLS verifier continues to
check handshake signatures.

Before maintenance, a failed step fails its intent. After maintenance attempt
the complete prior unified generation using the same restart and probe
contract. If restoration cannot be verified, record `recovery_required`.

## Verification and recordings

From `server` run `cargo test --locked -p setjoin-release-format -p setjoin-release -- --test-threads=1`
and `cargo test --locked -p setjoin-updater --bin setjoin-updater -- --test-threads=1`.
The updater `suite_misc` integration tests require root on disposable Linux
with ownership changes to UID/GID 65534 available. The serial suite uses the
disposable CI Linux image and a private PostgreSQL 17 cluster. Never run the
installer fixture against a shared database.

`tests/installer.py` uses real reducer transitions, signed synthetic manifests,
loopback peers and isolated systemd registrations. Validate claim refusal for
an obsolete artifact class, successful install, interrupted replay, tampered
input, nested migration comment handling and automatic rollback. Check the
native state sequence, file inventory and service calls against
`tests/goldens/installer*.json`. The recovery cases cover authorization,
unavailable units, stale or changing process identity, forced activation,
authored recovery, response loss, one audit and one notification across
replay. `tests/swap_flow.py` covers outstanding database work and foreign
journal refusal followed by a valid idle install.

`tests/setjoind_rehearsal.py` builds a pair of test-only signed generations
for `scripts/deploy/transactional-updater-rehearsal.sh` using the native
publisher and an ephemeral Ed25519 key. The second generation exercises
failed-start rollback on the disposable stack. `--self-test --publisher
/path/to/setjoin-release` verifies the fixture independently. These inputs
must remain outside production publishing and trust policy.

## Operator recovery (#359)

`recover [--install-root PATH --state-dir PATH --evidence-dir PATH --dsn-file PATH]
status [--json] | evidence [--reason TEXT] | activate-previous --reason TEXT [--force]`
uses the installed paths by default. Status/evidence inspect without owning the
executor lock. Activation requires root and an authored recovery state or explicit
force with a real terminal on stdin (`isatty(0)`; see SECURITY.md). Reasons
are 8..1024 trimmed bytes without control characters. Evidence is mode 0600,
exclusive-created, content-addressed with a UTC timestamp, and file/directory fsynced.
It observes exactly `setjoind` and `setjoin-updater`.

Activation snapshots, stops the updater, locks and rechecks the local tip, then
holds the DB installation lock for authored recovery. Core stop/start/readiness
and complete-cohort validation reuse run's fixed adapters. A failure before target
activation reconciles the unchanged current cohort. The rolled_back journal event
precedes upgrade_intent_recover; a lost DB result remains visibly pending until
recovery replays that same event and compacts only after confirmation. Repeat
restarts the updater and returns the prior evidence path without switching again.
Updater restart is attempted on every exit after a successful stop.

## Installer handover and release inputs (#359)

`install.sh` builds/reuses `server/setjoin-updater`, runs `check-swap` before
schema or runtime changes, renders the unchanged `setjoin-updater.service` name
with `ExecStart=/usr/libexec/setjoin-updater run ...`, and invokes the native
`install` command before copying the core binaries. `check-swap` is an early
admission check without changing transaction evidence or executables; `install` repeats admission while holding the executor
file lock and DB installation advisory lock. The idle updater is stopped before
acquiring its DB lock. Active/queued/recovery-required DB states, active or
unreconciled journals, torn/checksum-invalid/foreign/mixed journal data and missing
existing-install credentials refuse with an operator reason. A first-ever install
may omit the DB credential only when no updater or transaction evidence exists.

`events.jsonl`, `snapshot.json` or `last-terminal.json` indicate foreign
state. Refuse these files, including empty inputs and dangling links, without
parsing, archiving or modifying them. Reconciled native terminal records must
match the database identity, release, digest, generation and state. An idle
installation has no transaction, or a verified, rolled-back, failed, cancelled
or expired transaction.

Stage fixed updater, wrapper and unit destinations together. Validate every
existing destination before replacement. Each write uses a private temporary
file and a synced atomic rename. On ordinary I/O failure restore the previous
bytes and modes from memory. A host interruption during replacement requires
checking all matching files before restarting. `/usr/libexec/setjoin-recovery`
executes the absolute `/usr/libexec/setjoin-updater recover` command.

The optional office execution adapter passes only its dedicated flags,
worker connection, manifest and state directory to its fixed runner. Its
lifetime is supervised and its core arguments remain separate.

`adopt-current-layout` records the supplied complete unified inventory with
its config digest and embedded schema version. First adoption writes a
self-hashed immutable generation and advances `current`. Existing adopted
content must match the recorded inventory. Managed adoption requires trusted
vendor roots and matching signed artifacts and installed evidence. The
installer stages `server/setjoind`, `server/mailctl`, the captions bot, the
interim updater and the webmail build. See the
[deployment contract](../../../deploy/DOX.md#rust-operator-cli-and-backup-transfer-355).

## Security divergences from frozen Go

Owner-approved security fixes (2026-11-05, tickets #506, #505, #507) live in
[SECURITY.md](SECURITY.md): managed adoption authenticity, recovery tty guard,
recovery wrapper path, ownership checks, `sslmode`, debug-only verify flags and the
raise-only `--minimum-threshold`. `scripts/dev/test-updater-secfix-mutants.py` restores
each gap and requires its test to fail.

## Mirror-agnostic fetching and manifest anti-replay (#147)

- `stage::verify_tree_for_upgrade` (used across `run.rs` upgrade steps and `stage::stage`) enforces
  `validate_manifest_freshness` against `published_at`, `expires_at`, optional `not_after`, and the
  currently installed managed release's version and `published_at` (refusing expired or older-than-installed
  manifests on forward upgrades while leaving automatic `run::rollback` and operator `recovery::activate`
  unaffected). `verify` also accepts optional `--installed-version`, `--installed-published-at`, and `--rollback`.
- `mirrors.rs` and `setjoin-updater fetch` implement ordered mirror lists (`--mirrors`,
  `SETJOIN_RELEASE_MIRRORS`, or `--execution-config` loading `releaseOrigin`/`releaseMirrors`
  with precedence `--mirrors` > `SETJOIN_RELEASE_MIRRORS` > `execution.json`) with canonical
  origin fallback: every candidate URL requires `https://` (or loopback `http://`), rejects
  embedded credentials, queries/fragments, backslashes, and URL-rewriting proxy patterns,
  disables HTTP redirects (no SSRF or cross-host credential leakage), uses streaming-safe
  connect/read timeouts (15s connect, 30s idle read, configurable via `--read-timeout-seconds`),
  refuses symlink destinations, and verifies Ed25519 signatures, expiry/anti-replay, and
  per-artifact SHA-256 locally identically regardless of source. Tampered mirror responses are
  logged, rejected, and fall back cleanly to the next mirror or canonical origin.
