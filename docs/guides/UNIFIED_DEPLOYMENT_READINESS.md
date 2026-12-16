# Unified deployment-readiness rehearsal

This guide runs Setjoin's Guest Accounts, Identity Model, Federation,
Native-RLS, backup/restore, browser, and cross-feature gates against three
disposable production-shaped Ubuntu stacks. It is a release rehearsal, not a
production installer and not authorization to enable gated features in
production.

The July 2026 execution record is historical. Its results apply only to
the earlier build. For this revision, use [single-node setup](SINGLE_NODE_SETUP.md)
and the [upgrade runbook](UPGRADE.md) with the selected media. Record
[package activation](#package-activation) and [application recovery](#application-recovery)
separately for [#803](https://github.com/setjoin/setjoin/issues/803).

The original execution record is
`retired-docs:superpowers/plans/archive/2026-07-29-unified-deployment-readiness.md`;
terminal evidence is
`retired-docs:verification/2026-07-29-unified-deployment-readiness.md`.

## Safety boundary

- Apply [task execution and cleanup](TASK_EXECUTION_AND_CLEANUP.md) first. Local Mac
  checks and Docker are preferred where valid; this systemd/native Linux rehearsal
  retains its dedicated Ubuntu platform requirement and is not a blanket remote default.
- Use a dedicated Ubuntu verification host with at least 12 GiB free memory,
  25 GiB free disk, four CPUs, Docker, and an unused private `/24`.
- Pick a unique lowercase RUN_PREFIX of at most 32 characters. Every
  container, network, evidence path, certificate, and cleanup action is scoped
  to that prefix.
- Never use a production subnet, DNS zone, certificate, credential, database,
  SMTP route, or private key.
- Private Federation and LDAP keys are generated inside their owning
  disposable environment. Only public CA certificates may enter the ignored
  evidence directory.
- The scripts preserve environments on failure for active diagnosis/resume. Record
  that temporary retention and its next checkpoint. On terminal success, failure or
  cancellation, the root runs the ordered cleanup below for all unneeded owned resources,
  including remote resources, retaining sanitized evidence and documented useful caches.

Example values:

```bash
export RUN_PREFIX=sj-ready-$(date -u +%Y%m%d)-1
export TEST_SUBNET=172.30.241.0/24
```

## Before the remote run

Run the local contracts first:

```bash
bash scripts/guards/check-unified-deployment-contracts-selftest.sh
bash scripts/guards/check-unified-deployment-contracts.sh
python3 scripts/deploy/test-systemd-render.py
```

Follow the [development build](VERIFICATION_COMMANDS.md#development-build)
and [focused protocol checks](VERIFICATION_COMMANDS.md#focused-protocol-checks).
Use the [full server lane](VERIFICATION_COMMANDS.md#build-and-verification)
with its disposable database for `setjoind`, `mailctl`, federation, admin and
directory sync. The focused checks alone do not exercise the three-stack
journeys or the elapsed-time gates below.

The structural guard prevents recurrent rehearsal failures from regressing:

- `docker exec ... bash -s` without `-i`, which exits successfully without
  executing the heredoc;
- Federation SRV records drifting from the production port `7443`;
- journal assertions reading old successes instead of a cursor-bounded phase;
- weakening the real Identity requirement below seven completed syncs spanning
  at least 24 hours;
- replacing the authentication-only OIDC window with synthetic observations or
  a compressed timer.

## Provision A/B/C

Copy or clone the exact candidate tree onto the authorized Ubuntu host, then:

```bash
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-readiness.sh preflight
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-readiness.sh provision
```

The owned topology is:

| Resource | Address/purpose |
|---|---|
| `${RUN_PREFIX}-a` | full stack A, subnet `.11` |
| `${RUN_PREFIX}-b` | full stack B, subnet `.12` |
| `${RUN_PREFIX}-c` | full stack C, subnet `.13` |
| `${RUN_PREFIX}-dns` | authoritative private test DNS, subnet `.53` |
| `${RUN_PREFIX}-smtp-sink` | isolated Guest invite sink, subnet `.60` |
| `${RUN_PREFIX}-ldap` | isolated TLS LDAP directory, subnet `.61` |

`resume-provision` repairs missing owned peripherals without deleting healthy
retained A/B/C state:

```bash
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-readiness.sh resume-provision
```

## Execute phases

Run phases serially because later phases intentionally compose earlier state:

```bash
# Native-RLS, database/blob backup, isolated restore and rollback posture.
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d2.sh prepare

# Guest OFF baseline, real MIME invite URL, terminal-token cases and browser.
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d3.sh prepare
# Follow the phase's browser-ready/verify/supersede actions as reported.

# Real TLS LDAP source, model-v2 shadow rail and resumable 24-hour observer.
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d4.sh prepare
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d4.sh status

# Authentication-only sources have a separate real-login observation rail.
# After D4 has configured A as RP and C as Setjoin OP, store the dedicated
# disposable C administrator login in the ignored private evidence directory,
# then start the resumable four-hour observer.
install -d -m 0700 \
  "test-results/deployment-readiness/$RUN_PREFIX/d4/oidc/private"
install -m 0600 /path/to/test-admin-email \
  "test-results/deployment-readiness/$RUN_PREFIX/d4/oidc/private/admin-email"
install -m 0600 /path/to/test-admin-password \
  "test-results/deployment-readiness/$RUN_PREFIX/d4/oidc/private/admin-password"
RUN_PREFIX="$RUN_PREFIX" \
  bash scripts/deploy/unified-deployment-d4-auth-observer.sh observe
RUN_PREFIX="$RUN_PREFIX" \
  bash scripts/deploy/unified-deployment-d4-auth-observer.sh status

# Three-stack mTLS, wrong anchor, hub/spoke DM+room, partition/dedup and rotation.
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d5.sh prepare
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d5.sh journey
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d5.sh rotate
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d5.sh adversarial
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d5.sh peer-reset
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d5.sh pressure

# Guest + Identity canary + Federation composition during the 24-hour window.
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d6.sh prepare
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d6.sh status
```

Each action is idempotent at its named checkpoint. Resume the failed action;
do not rerun provisioning or erase the evidence directory. D4's observer PID,
sync timestamps, and phase checkpoints are durable below:

```text
test-results/deployment-readiness/${RUN_PREFIX}/
```

### Package activation

Use disposable systemd guests for [package handoff](../../deploy/DOX.md#disposable-guest-verification).
Record each delivery digest, schema, PID and listener identity. Exercise
automatic, deferred and manual activation under traffic. Check opt-out with
`--staged` and repeat around `setjoinctl upgrade` without that flag. For a
major or destructive boundary verify missing proof blocks before the drain.
Keep OCI, offline delivery and browser reconnect results distinct.

### Application recovery

D2 recreates the disposable target database. Reapply database-local grants
as its object creator before loading migrations, then again after loading
reducers. The first pass establishes default privileges. The final pass
restricts installed objects. Keep the cluster-wide role setup separate.

Unsynchronized hypervisor DB VM snapshot rollback is unsupported. Record
the evidence from an [isolated restore](RESTORE_REHEARSAL.md). Verify
`mailctl backup` separately from a PostgreSQL WAL/PITR rehearsal, and
coordinate the object and configuration cutoff. Keep any platform snapshot
attestation separate. Historical client rewind exercises do not qualify
a build for recovery or hardware approval.

### Directory and authentication evidence

`d4 verify-window` must not pass until the database itself proves seven
completed directory batches with no nonterminal batch and at least 24 hours
between the first and last completion. An OIDC/SAML authentication-only source
uses a distinct gate: at least seven matching real authentications spanning
24 hours, exact per-link evidence, and no open divergence. Directory elapsed
time cannot satisfy the authentication gate. Verify the latter with:

```bash
RUN_PREFIX="$RUN_PREFIX" \
  bash scripts/deploy/unified-deployment-d4-auth-observer.sh verify-window
```

The observer resets only the dedicated disposable C test administrator between
flows so mandatory first-login TOTP is exercised each time. It never alters
timestamps, inserts comparison evidence directly, or retains credentials in
committed evidence. A fixture clock or compressed timer is not accepted.

## Candidate binary upgrade order

1. Record the source revision and authenticate the whole delivery, including
   the matching `setjoind`, `mailctl`, Webmail assets and migration inventory.
2. Verify the recovery point, schema impact and package identity using the
   [upgrade runbook](UPGRADE.md). For deferred activation, stage the
   authenticated package with automatic restart disabled.
3. Exercise the package hook or `setjoinctl upgrade` on one stack at a time.
   The candidate CLI applies the schema before activation. Keep the package
   receipt and previous generation available for [recovery](UPGRADE_RECOVERY.md).
4. Confirm the service PID, systemd sockets, `/health`, `/ready`, key discovery
   and client synchronization before continuing. A timeout or schema
   mismatch blocks the rehearsal. Use [the handoff probe](../../deploy/DOX.md#disposable-guest-verification)
   for the listener and drain evidence.

`upgrade.sh refresh-setjoind-env` refreshes installed configuration for
the same binary version. Do not use it to replace a release.

## Evidence rules

- Use journal cursors captured immediately before a negative/positive phase.
  Do not use a broad `--since "5 minutes ago"` assertion for a state transition.
- Poll database state and cursors; do not replace convergence checks with fixed
  sleeps.
- A wrong-anchor test must first disable the peer and prove the old stream was
  actively evicted. Only then capture a new cursor and enable the wrong anchor.
- A partition test must prove unacknowledged durable outbox state, absence of a
  B-to-C bypass, post-reconnect ACK convergence, exact-once landing, and zero
  inbox sequence gaps.
- Never retain invite tokens, TOTP secrets, bind passwords, private keys, raw
  customer data, or production artifacts in evidence.

## Status and cleanup

Inspect without mutation:

```bash
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-readiness.sh status
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d4.sh status
RUN_PREFIX="$RUN_PREFIX" \
  bash scripts/deploy/unified-deployment-d4-auth-observer.sh status
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d5.sh status
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d6.sh status
```

On terminal success, failure or cancellation, run feature-phase cleanup first, confirm toggles and
allow-lists match the pre-run snapshot, then delete only the exact prefix:

```bash
RUN_PREFIX="$RUN_PREFIX" \
  bash scripts/deploy/unified-deployment-d4-auth-observer.sh stop
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d6.sh cleanup
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d5.sh cleanup
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d4.sh cleanup
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-d3.sh cleanup
RUN_PREFIX="$RUN_PREFIX" TEST_SUBNET="$TEST_SUBNET" \
  bash scripts/deploy/unified-deployment-readiness.sh cleanup
```

Cleanup is intentionally ordered from the most composed phase back to the
controller. The terminal probe must find no exact-prefix container, network,
locally built LDAP/OIDC image, temporary/private evidence file, observer, or
phase process. Do not remove shared caches or base images merely because they
were used by the run.

Before declaring the run complete, verify that all pre-existing host
containers/services are unchanged and record the single-host limitations:
physical failure-domain independence, adversarial independent administration,
public/enterprise DNS, external CA and credentials, non-Ubuntu portability,
legal approval, physical devices, and network-level database isolation remain
outside this rehearsal.

## Fast repeat

A later rehearsal reuses this source tree and command sequence; it does not
reuse certificates, databases, credentials, or retained containers. Choose a
fresh prefix/subnet, run `preflight`, then execute D2 through D6 serially. On a
failed phase, preserve the exact prefixed environment, repair the cause, and
use that phase's `status`/`resume` path instead of reprovisioning successful
earlier state while the run is actively being resumed. On any terminal outcome, use
the terminal cleanup order above and rerun
`preflight` to prove the namespace is reusable.

When transferring a checkout to a disposable host, exclude generated and private
state so an old build cannot turn a small source sync into a multi-gigabyte copy:

```text
.git node_modules target test-results .claude .svelte-kit coverage
/build/ /clients/desktop/electron/release/
/webmail/build/ /server/setjoind /server/mailctl /server/asrbotd
```

The installer now creates the `setjoin` group and user before the first
continuity-key chown. Do not rely on distro-specific private-group behavior;
the clean-install order guard is the regression gate.
