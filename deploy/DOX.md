# deploy — module DOX

Owns systemd unit/socket/path templates, single-node installer and package and configuration scripts
(`deploy/scripts/`), lifecycle controller (`setjoinctl`), sidecar templates,
HAProxy/PgBouncer/Pgpool templates, and Grafana/Zabbix monitoring assets.
Server runtime and protocol behavioral contracts live in [`server/DOX.md`](../server/DOX.md).

## Operator references

The [currency guard](../scripts/guards/check-deploy-doc-currency.sh) checks
guides under `docs/guides/`, shell scripts under `deploy/scripts/`, the
[OCI README](oci/README.md) and the service template. Keep documented
environment names, repository paths and systemd units aligned with the
implementation. The [regression checks](../scripts/guards/check-deploy-doc-currency-selftest.sh)
include nested paths and a removed declaration.

## Ownership and installer contracts

ARCH-037 and ARCH-041 select one authority executable. The installer stages
`setjoind`, `mailctl` and the webmail build together. The active path is a relative
`current` link to an immutable `releases/<id>` under the installation root.
`setjoind.service` launches `current/setjoind --subsystems=all`. Auth, HTTP, mail
protocols and workers run in that process. `WEBSITE_DIR` is `current/webmail`.
The service uses `Type=notify`, no capabilities, a private runtime directory
for the control socket and persistent search state. `TimeoutStopSec=40` leaves
room for the concurrent 30-second drain.

On fresh installs and reruns the installer pins the installation root to
`root:root` mode `0755`. The service account must be able to traverse it even
when Meet is off. Backup signing keys stay private at mode `0600`, and their
creation leaves the caller's umask unchanged. Migrating a fresh preseed
creates the credential directory with its final group and mode. The installer
publishes units only after the first release exists. A same-release reinstall
checks the proposed socket files against the installed listeners before
publishing the candidate environment. Use a staged refresh for changes.

`setjoind.socket` is the required HTTP listener. `GATEWAY_LISTEN` defaults to
`127.0.0.1:8090` and must name an explicit loopback address and port. PID 1 passes
FD `http`. Public HTTP and auth share this listener. Optional sockets target
`setjoind.service` with `Wants`, `After` and `Also` on the service. A disabled
address omits that listener. Occupied optional protocol addresses leave
HTTP available. Explicitly selecting native TLS requires a live HTTPS
descriptor. Operators provisioning separate nodes use explicit subsystem
selection on the same executable and isolate the auth signing material.

`generated/unit-catalog.sh` defines the fixed launch order and the unit
validators shared by install, lifecycle and refresh. Reject missing or mixed
registrations, retired names including dangling links, wrong executables,
duplicate descriptor directives and broad environment files before starting
a generation. `scripts/install.sh` serializes against configuration refresh
and rejects an incomplete refresh receipt. Install a fresh release or rerun
the same build. A changed server release needs the signed activation path.

The operator maintains `/etc/setjoin/config.env` as a private source file.
PID 1 passes only the projections below to the service.

| File | Contents |
| --- | --- |
| `setjoind.env` | HTTP settings, protocol knobs, worker selection, control socket, WORM, TLS cache, trace identity and feature switches |
| `setjoind-auth.env` | Root-owned mode 0600 signing (including `APPROVAL_LINK_SECRET`), auth, setup, worker, audit, encryption, metrics and backup settings |
| `federation.env` | Application, direct listener and worker connections, federation settings and configured LiveKit connection |
| `storage.env` | S3 or MinIO endpoint and credentials independent of SMTP |
| `smtp.env` | Mail policies, derived link-protection keys, TLS paths and credential tiers needed for SMTP |
| `tls.env` | Hostname and static certificate paths |

For signed backups, keep `BACKUP_TRUSTED_PUBLIC_KEY` and, during rotation,
`BACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY` in the operator's regular `config.env`.
Reinstall and refresh copy these optional public pins to `setjoind-auth.env`
only. Empty values and all-zero keys are invalid. Remove a retired setting from the operator
file, refresh, then restart the service. Use canonical unpadded standard
base64 for the 32-byte Ed25519 or 1952-byte ML-DSA-65 public key. Malformed
pins fail rendering before publication. The signing key stays in its own
mode 0600 file. The installer never projects an unsigned-restore override.
See [backup signing and rotation](../server/crates/backup/DOX.md#manifest-signing-and-key-rotation).
Run `bash deploy/scripts/test-install-front-door.sh` and
`bash deploy/scripts/test-livekit-render.sh` for repeat installation,
private projection, retirement and failure cases.

`CONFIG_PATH` names the private nonempty auth projection. The restricted
service must be able to stat it, including traversal of its parents. The
service manager reads the values. Never pass `db-credentials.env`, owner
DSNs, recovery credentials or broad operator configuration to the server.
`DB_DSN` and `DB_DIRECT_DSN` identify the constrained app, and
`DB_WORKER_DSN` identifies the cross-tenant worker. The schema owner is
reserved for explicit operator and migration work.

The single-node installer supports stock Ubuntu/PostgreSQL SCRAM loopback
authentication: when `DB_DIRECT_OWNER_DSN` contains an owner password it
exports that password only to its child `psql` calls. The fresh-install smoke
must exercise this password-bearing DSN path; do not mask it with a temporary
`pg_hba.conf` trust rule.

Fresh provisioning uses a temporary administrator on a dedicated cluster.
Under the host and schema locks, check the pristine database before loading
the authenticated `V001__baseline.sql` by absolute file path. Its reviewed
relative includes resolve to canonical reducer files in the same verified
tree. The package hook checks the activation helper against the manifest
and loads those bytes directly. Neither bootstrap nor the pre-DDL check may
load or create Python bytecode in the signed tree.
The new catalog is marked `setjoin.schema.v1.771` on
`public.schema_migrations`. Each subsequent migration starting at V002 runs
in a caller-owned transaction. A signed install records the exact migration
filename, raw SHA-256, release and manifest identity with each migration,
including V001. A development install writes the `setjoin.bootstrap.v2`
generation marker. Transfer only bootstrap-owned public
objects, excluding extension members and worker definers. Refuse partial
bootstrap or an existing Setjoin role inventory on that path. The direct
`setjoin_owner` login performs `mailctl schema apply --yes` before fixed-point
reducer reload and verifies grants and RLS before publishing units. Worker
CREATE for reducer ownership transfer is transaction-local. Retain the
matching CLI in the release. Reinstalls require the same generation.

The default single-node install keeps Meet and captions off. Enable Meet with
`MEET_ENABLED=true`. Valkey is loopback-only on 6390 with persistence disabled.
The SFU reads `livekit.yaml`. Its TURN listener is conditional on installed
certificates. Egress uses a digest-pinned container and CPU limits to bound
recording concurrency. Pin downloads by checksum and share one generated
LiveKit secret and Valkey password across the corresponding sidecar files.
Use `REDISCLI_AUTH` for the local PING probe.

`MEET_CAPTIONS_ENABLED=true` also requires Meet. The native ASR bot receives
only `asrbot.env`. Its control API requires `ASR_TOKEN` shared with the server.
FunASR publishes the container port 10095 only at `127.0.0.1:10096`. Run its
server in the foreground with five verified models mounted read-only and
the unused language model disabled. Its standard output may contain speech
and stays out of journald. Verify transcript absence before rollout. The
database feature flags remain independent of unit installation.

Single-node Valkey packaging is distro-specific: Ubuntu 24.04+ provides both
`valkey-server` and `valkey-cli` through `apt install valkey-server`; the
RHEL/信创 package remains `valkey`. The installer preflight and the GA
fresh-install smoke must keep those operator hints and prerequisites aligned.

SFU network-discovery settings (`RTC_PORT_START`, `RTC_PORT_END`, and
`USE_EXTERNAL_IP`) are persisted in `config.env`; an explicit environment
override changes them, while an ordinary re-run preserves them. Private/LAN
verification hosts use `USE_EXTERNAL_IP=false`; internet-facing NAT hosts keep
the `true` default or provide their explicit mapping.

`install.sh` owns its named config files and certificate/federation directories,
not every file under `/etc/setjoin`. Never restore a recursive `chown` of the
whole config directory: operator-managed sidecar credentials can require a
different narrow group and otherwise fail only after the sidecar restarts.

The installer installs `scripts/setjoin-lifecycle.sh` as
`/usr/local/sbin/setjoinctl`. Start and restart require matching units, a complete
current release and no pending refresh. Stop remains available during configuration recovery.
Start dependencies before the server. Ordinary restart retains sockets.
Stop and uninstall close optional sockets before HTTP and the server.
`uninstall --confirm-preserve-data` removes catalog registrations while
preserving configuration, databases, objects, backups and releases.

### Socket identity during package upgrades (#778)

Each rendered `Accept=no` socket has one `FileDescriptorName` and one
`ListenStream`. The renderer writes the same endpoint into the service as
`SETJOIND_SOCKET_<NAME>`, with an uppercase descriptor name. For example,
`SETJOIND_SOCKET_IMAP=143` denotes a wildcard port and
`SETJOIND_SOCKET_HTTP=127.0.0.1:8090` denotes an explicit loopback endpoint.
The [host](../server/bins/setjoind/DOX.md#contract) checks the actual named TCP
listeners independently of file descriptor order. Standalone and split hosts
can still launch without the package settings.

Before an additive restart verify **every** configured socket is active.
Keep PID 1's listeners open. Replace only the service and verify its new PID
and readiness with the same sockets. A degraded initial start with an occupied
optional port cannot qualify as a successful package handoff. Use
`check_setjoind_registration` for every staged and newly installed unit set.

## Rust operator CLI and backup transfer (#355)

Use `scripts/deploy/package-server-release.sh` and the
[signed package contract](../docs/ref/TRANSACTIONAL_RELEASE.md). Keep operator
recovery credentials and client update keys separate from package trust.
The matching CLI owns package verification, recovery verification and schema
planning on amd64, arm64 and loong64.

## Native federation deployment (#347)

Provision `FEDERATION_LOCAL_DOMAIN`, `FEDERATION_CERT` and `FEDERATION_KEY`
together. `FEDERATION_ENABLED=true` selects `setjoin-federation.socket`,
FD `federation`, on `FEDERATION_LISTEN_ADDR` (default `:7443`). The feature
toggle and peer allowlist separately gate peering. The residue reaper can
run with peering disabled. See the
[protocol contract](../server/crates/protocols/federation/DOX.md#native-activation-and-delivery-347).

## Native HTTPS deployment (#413)

`configure_tls_front` selects `http-tls`, `http-h2c` and `cert-monitor` when
the host has a static PEM pair and owns HTTPS. `setjoin-https.socket` passes
FD `https` on `GATEWAY_HTTPS_LISTEN`, normally port 443. `TLS_EDGE_PROXY=true`
leaves HTTPS to the edge proxy and preserves the PEM paths for other protocols.
Refresh removes disabled sockets. Reject retired ACME settings, workers and
registrations. Only `TLS_AUTOCERT_CACHE_DIR` remains as the managed TLS cache.
Validate its path before filesystem changes, reject unexpected symlinks,
grant a narrow writable path and use mode 0700 owned by the service. Rollback
checks the recorded device and inode before undoing cache metadata changes.
Keep static certificates read-only.

Install and refresh run [the retired ACME check](scripts/lib-livekit.sh)
against the configuration file and process environment. Load the shipped
environment parser directly from source with bytecode writes disabled.
The [signed inventory](packages/README.md#configuration-preflight) must
survive both acceptance and refusal.

`scripts/yaml-config.py` resolves storage under the existing YAML, `S3_*` and
`MINIO_*` precedence and handles systemd environment quoting. Keep the same
storage values in `smtp.env` when enabled. Always emit `WORM_MODE` explicitly,
including the empty value when disabled. Project effective retention, legal
hold, hostname and internal domains. Preserve explicit operator settings on
refresh and require matching WORM and storage values before activation.

## Package activation (#778)

The [Debian builder and delivery verifier](packages/README.md#package-directory-modes)
set new package directories and freshly created delivery state to `0755`
even under umask `077`. The verifier prepares the state directory before
locking and preserves existing safe private modes. Keep the incoming media
and signing material private.

Install `scripts/setjoin-lifecycle.sh` as `/usr/local/sbin/setjoinctl` and
`generated/unit-catalog.sh`, `scripts/package-postinstall.sh` and
`scripts/lib-activation.py` under `/usr/local/lib/setjoin/`. Authenticate the
delivery before running any candidate code. Use the explicit installer for a new host. The private
Debian/RPM hook takes one fixed package path under `/usr/lib/setjoin/packages/`.
Only `setjoinctl upgrade` consumes the independently staged target manually.
The installer, hook, refresh and lifecycle mutations take a nonblocking
`/run/lock/setjoin-install.lock` once before state inspection or DB access.
The installer calls the internal start helper under that lock.

The root-owned data file `/etc/setjoin/upgrade.env` accepts only
`AUTO_RESTART_ON_UPGRADE=true` (default) or `AUTO_RESTART_ON_UPGRADE=false`.
False defers all owner and service work. Verification and rehashing precede
durable publication of `releases/<version>-<manifestSha256>` by rename.
Keep all six projections and sidecars. Store a private phase receipt in
`/opt/setjoin/.package-pending` and publish only non-secret version metadata
in root-owned `/var/lib/setjoin/release-status.json` (0644). The service can
write only its dedicated state subdirectories.

During activation the matching CLI holds a single owner session. Require
the exact bounded handoff and the [socket checks](#socket-identity-during-package-upgrades-778).
The active source must be a signed release in the V001 lineage. Match its
complete installed migration prefix and raw V001 bytes to the candidate.
Historical catalogs and unsigned development generations are ineligible.
Only a verified fresh recovery set permits maintenance. Persist a conditional
systemd interlock, drain and stop before DDL, restore the same listeners
after the switch and verify process identity, health, readiness and keys.
Follow the [operator runbook](../docs/guides/UPGRADE.md)
and [phase recovery guide](../docs/guides/UPGRADE_RECOVERY.md).

### Additive shutdown evidence (#778)

Install the reviewed native hook and shared activation library before the
first upgrade. Debian and RPM invoke the already installed hook. Compose
uses the host controller and its adjacent library to query the resident
runtime manager. A staged release cannot update the controller that admits it.

Under both locks, first persist the applying phase so another candidate
cannot advance package admission. Bind the original release, invocation, execution PID,
start time and socket invocation IDs to the pending target before allowing
additive DDL. Keep this record in root-only mode 0600 at
`/opt/setjoin/.package-shutdown`, separate from the v1 pending receipt.
The host temporarily installs `90-setjoin-shutdown.conf` only in
`setjoind.service.d`, validates the effective command and keeps all sockets
open. Its unprivileged stop-post hook waits up to twenty 200 ms intervals
for the host to remove `/opt/setjoin/.package-shutdown-gate`. Runtime only
checks existence. Installation, proof writes and cleanup remain host operations.

Read the old manager fields together during stop-post. Require the same
invocation, PID and positive start time, ordered monotonic timestamps, a
normal zero exit within 30 seconds of leaving active state and service success.
Record the observation before releasing the gate. Require command success,
verified hook removal, a new invocation serving the target, unchanged original
listener identities and the usual health checks before acknowledging activation.

Preserve the pending, blocked and shutdown records on failure. A retry
cleans only matching owned temporary files before checking registration.
Before restart it must find the same live source. After restart it requires
durable clean shutdown and command evidence. Starting an inactive target on
retry also requires prior health confirmation. A missing or failed observation,
an inconsistent record, a changed socket or orphaned evidence requires
operator reconciliation even if the target is healthy. Status and normal
lifecycle operations also reject orphaned gate, proof or managed drop-in
paths, including dangling links. An unrelated operator drop-in alone does
not mark an interrupted upgrade. Retain both release
directories, manager logs and recovery evidence. Follow the recovery guide
for verified forward repair or coordinated restore. Never delete evidence,
replace links or restart listeners to clear a blocked transition.

### Configuration recovery

After changing configuration, run `./deploy/scripts/upgrade.sh refresh-setjoind-env`
from the matching extracted release.
The command holds the host lock, rejects pending packages, checks the current
layout and schema preflight, and renders the complete generation
privately. Install, start, restart and refresh require nonempty Webmail
metadata from the same build. Reinstall may recreate an absent service and
socket set after uninstall or interrupted adoption. An orphaned listener
blocks registration. Before changing sockets or projections it records a checksummed
receipt in `.refresh-pending` with the resolved release, files, ownership,
modes and socket activation state. Refuse an active service with inactive
configured sockets because starting it would pull those listeners back in.
Close optional listeners before HTTP. File publication uses same-directory
temporary files. Reload and start the selected listeners and verify HTTP
health, `/ready`, a nonempty `/.well-known/jwks.json` and native TLS when
configured. Successful refresh retains `.refresh-previous`. On failure the
script attempts restoration, keeping the pending receipt if interrupted or
restoration fails. Recovery compares the resulting files, service, socket
activation and enablement with the receipt before retiring it.
Use `upgrade.sh recover` to complete restoration and
`upgrade.sh rollback` to undo a completed refresh of the same binary release.
The source config remains operator-owned. If it lacks `APPROVAL_LINK_SECRET`,
refresh reuses the private projection's signing key or generates one on first
adoption. Reinstall preserves that key. Install and refresh apply the
[boot rules](../server/crates/boot/DOX.md#host-configuration) before publication.
The key must contain 64 lowercase hex digits, decode to a nonzero value and
differ from both the case-insensitive JWT hex and the raw JWT secret bytes.


## Native SMTP deployment (#501 / #526)

The installed SMTP pipeline uses `setjoin-smtp.socket` (FD `smtp`, default 25),
`setjoin-smtps.socket` (FD `smtps`, default off) and
`setjoin-submission.socket` (FD `submission`, default 587). Explicit empty
addresses disable individual listeners. `render_smtp_env` projects mail,
threat, TLS and storage settings plus versioned link-protection keys derived
at render time. Keep the JWT master and prior secret in the private
`setjoind-auth.env` projection. Preserve the same link token version there
and in the derived SMTP settings across refresh and reinstall. Refresh snapshots
the named sockets and removes disabled listener files.

## Native IMAP deployment (#202)

With a PEM pair, render `setjoin-imap.socket` and `setjoin-imaps.socket`
as FDs `imap` and `imaps` on configured addresses (defaults 143 and 993).
An explicitly empty address disables the respective listener. Activation
uses the shared threat gate and webhook dispatcher. Full stop closes both
listeners. Ordinary restart retains them.

## Mirror-agnostic image registry & release mirrors (#147)

`deploy/scripts/lib-livekit.sh` and `deploy/scripts/install.sh` support optional
`SETJOIN_IMAGE_REGISTRY` / `--image-registry <host[:port][/path]>` to rewrite the registry
prefix of digest-pinned sidecar images (`EGRESS_IMAGE`, `FUNASR_IMAGE`) via
`rewrite_pinned_image_registry` while strictly requiring and preserving their immutable
`@sha256:<64-hex>` digest pins (unpinned images and scheme-bearing/URL-rewriting prefixes are
refused fail-closed; failed mirror pulls fall back to canonical digest-pinned origin images).
Optional `SETJOIN_RELEASE_MIRRORS` (comma-separated HTTPS or loopback HTTP base URLs, validated
by `validate_release_mirror_url` with no redirects on mirrors and local SHA-256 verification via
`download_pinned_asset`) accelerates pinned binary downloads with automatic origin fallback; no
third-party proxy is shipped or recommended by default. Verification: `deploy/scripts/test-livekit-render.sh` (Cases 17–18).

## OCI Compose deployment and recovery (#778)

Follow the [resident startup checks](oci/README.md#start-and-verify-the-resident-service)
on a dedicated guest. The [runtime preflight](oci/runtime_preflight.py) pins
`deploy/oci/compose.yml` via `docker compose config --no-interpolate --no-env-resolution`
(image templates, ordered `env_file` references and fixed environments), checks
[env files](oci/README.md#prepare-the-unit-and-credential-projections) separately
and binds the [AppArmor profile](oci/setjoin-runtime.apparmor) to one release without
logging rendered config. It rejects concurrent native listeners, unsafe projections and a
mismatched or non-delegated runtime before shutdown recovery. Control
operations use the admitted container ID and recheck PID and start time
before mutations and acknowledgement. Only the
resident systemd manager gets a writable private cgroup. Image, policy
and operator qualification remain separate release gates.

`deploy/oci/compose.yml` separates the long-lived systemd `runtime` container from
the one-shot `migrate` (`upgrade` profile) and `backup` (`setjoin:setjoin`)
services. Under `/etc/setjoin/oci/projections`, keep the
six credential-separated environment projections plus the `0600` `setjoin:setjoin`
`backup-signing-key` (`BACKUP_SIGNING_KEY_FILE=/etc/setjoin/backup-signing-key`);
runtime `BACKUP_*` worker credentials and configuration belong exclusively in the
private `0600` `setjoind-auth.env` projection, never in `setjoind.env`. Non-secret
shared recovery-store metadata (only `BACKUP_ENDPOINT`, `BACKUP_REGION`,
`BACKUP_BUCKET` and optional `RECOVERY_PROTECTED_KEY_ID`, no passwords) lives in
`/etc/setjoin/oci/recovery-store.env` and is loaded via `env_file` by `migrate` and
`backup` without competing `environment` overrides. Only `backup` loads
`0600` `root:root` `/etc/setjoin/oci/backup/backup.env` (only `DB_BACKUP_DSN`,
explicit `MAILCTL_SERVER` with fallback to `/var/lib/setjoin/.mailctl/config.yaml`
and optional `MAILCTL_TOKEN` / `MAILCTL_API_KEY` when not in `config.yaml`),
`/etc/setjoin/oci/backup/mailctl/config.yaml` and
`/etc/setjoin/oci/backup/recovery/{access,secret,hmac,encryption}`.
`deploy/oci/compose-upgrade.sh` passes explicit `-e KEY=VAL` overrides to `migrate`
only when those four non-secret backup variables are non-empty in the controller
environment, letting `/etc/setjoin/oci/recovery-store.env` supply unset values.

## Disposable guest verification

Run `bash scripts/guards/check-upgrade-contracts.sh` for the shell behavior
tests and `python3 scripts/deploy/test-systemd-render.py` for isolated
template rendering. Run `python3 scripts/deploy/test-package-server-release.py`
against the assembled commit because templates come from Git.

`bash deploy/scripts/test-install-front-door.sh` exercises installer rendering.
Supply a built `setjoind` path or set `SETJOIND_BIN` to run its standalone
HTTP check. This live path requires Linux with readable procfs and fails on
unsupported hosts. The child binds an ephemeral loopback port. The
[observer](../scripts/deploy/test-install-http.py) verifies that the same
child owns the listening socket before sending each request. It requires
`/_gateway/healthz` to return 200 with `ok` and a newline, and `/not-a-route`
to return 404. Discovery and both replies share a 14-second deadline.
The test then requests graceful shutdown and reaps its child.
The installed socket still requires a configured nonzero port.

Run `python3 -B scripts/deploy/test-install-http.py --self-test` for listener
ownership, response and timeout controls, and
`python3 -B scripts/deploy/test_install_http_controls.py --check-shell /path/to/setjoind`
for caller cancellation and cleanup. Reserve `REQUIRE_SYSTEMD=1` for the
separate systemd guest check.

On a disposable Linux guest with root, systemd, Python 3, Bash, the checkout
and a built server, run the following from the checkout. The HTTP, HTTPS,
SMTP and federation tests create private fixture directories under
`/opt` and remove them on exit. Use a guest where root can write there
and the service account can run the copied binary. Leave `/run` mounted
with its normal options, including `noexec` where configured.

```sh
python3 scripts/deploy/test-gateway-systemd.py /path/to/setjoind
python3 scripts/deploy/test-tls-front-systemd.py /path/to/setjoind
```

Both tests create temporary units under `/run/systemd/system` and clean up
only those units. They render the real service, restrict it to DB-free HTTP,
use a private static website and verify a request queued while the old
process is gone. Require a new non-root PID with no capabilities and unchanged
socket invocation IDs. The TLS variant exercises HTTPS and an unavailable
optional listener. Certificate monitoring stays on full database nodes.
The SMTP and federation systemd tests need their separately assigned test
databases. Keep them in disposable guests.

The [additive handoff test](../scripts/deploy/test-socket-handoff.py) needs a
disposable Linux guest with the real installed service. Run it around a single
package operation. Supply every enabled loopback port. The example exercises
the same restart independently of a package manager.

```sh
python3 scripts/deploy/test-socket-handoff.py --disposable-guest \
  --ports http=8090,https=18443,imap=1143,imaps=1993,smtp=1025,smtps=1465,submission=1587,federation=17443 \
  -- systemctl restart setjoind.service
```

For package evidence replace the command after `--` with the actual
installation command. Add `--staged` before `--` to require the same PID for
an opted-out upgrade. Both `--disposable-guest` and `--local-binary` run live
`SyncContinuity` WebSocket and SSE checks by default (`--disposable-guest` reads
`--sync-worker-dsn`, `DB_WORKER_DSN`, `/etc/setjoin/db-credentials.d/`, or
`/etc/setjoin/config.env`; pass `--skip-sync` only when continuity DB seeding is
unavailable). Enable
`feature.device_telemetry` on the disposable database. The probe holds a telemetry
request body after HTTP 100 Continue
and sends incomplete JSON to verify the request finishes with the expected
400 response before any device verification or storage. It also completes a
protocol exchange on every port before, during and after the transaction.
Fresh connections continue during unpacking. Every attempt must complete.
Keep successive full runs on independent fixtures to respect the inbound
SMTP connection budget. Supply the fixture's trusted localhost certificate with
`--tls-ca` if it differs from `server/tests/conformance/tlsfront/cert.pem`.
The full fixture needs IMAP, inbound SMTP, submission and federation enabled
on its private database, with the `zulu.test` server certificate and
`alpha.test` allowlist anchor from the
[federation fixture](../server/crates/protocols/federation/oracle/certs).
Keep these test identities out of real installations.

For Linux development, run the same test with
`--local-binary /path/to/setjoind` and optional `--listeners http,imap,submission`
on a private loopback `_e2e_` clone with `DB_APP_DSN` and `DB_WORKER_DSN`.
This mode owns the sockets in the parent process, observes both
`READY=1` and `STOPPING=1`, and reverses descriptor order on restart.
Add `--stalled-drain` to hold a request through the 25-second cooperative
deadline and verify clean exit before 30 seconds.
It tests the binary independently of the package and systemd release gates.

For a local full-stack smoke, supply an empty loopback PG17 test clone named
with `test_` or `e2e_` and a unique suffix. Export `TEST_DB_DSN`, `DB_APP_DSN`,
`DB_WORKER_DSN`, `E2E_S3_ENDPOINT` (`127.0.0.1:PORT`), `E2E_S3_ACCESS_KEY`
and `E2E_S3_SECRET_KEY` for the assigned test bucket. Run
`bash scripts/deploy/deploy-and-test.sh`. `--prebuilt` reuses debug binaries
and `webmail/build`. The script bootstraps a disposable admin via `mailctl`,
checks real login and stops its own PID. The clone owner cleans up that DB
and bucket. The direct app pool uses the clone helper's application URL.
The clone helper exports an owner connection as `DB_DIRECT_DSN`, which must
never enter this server.

The Zabbix template preserves existing item keys. Point its health and metrics
URLs at the actual `setjoind.socket` address. The default is `127.0.0.1:8090`.
Keep the metrics bearer header in the private curl config.
