# deploy — module DOX

Owns systemd unit/socket/path templates, single-node installer and upgrader scripts
(`deploy/scripts/`), lifecycle controller (`setjoinctl`), sidecar templates,
HAProxy/PgBouncer/Pgpool templates, and Grafana/Zabbix monitoring assets.
Server runtime and protocol behavioral contracts live in [`server/DOX.md`](../server/DOX.md).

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

`CONFIG_PATH` names the private nonempty auth projection. The restricted
service must be able to stat it, including traversal of its parents. The
service manager reads the values. Never pass `db-credentials.env`, owner
DSNs, updater credentials or broad operator configuration to the server.
`DB_DSN` and `DB_DIRECT_DSN` identify the constrained app, and
`DB_WORKER_DSN` identifies the cross-tenant worker. The schema owner is
reserved for explicit operator and migration work.

The single-node installer supports stock Ubuntu/PostgreSQL SCRAM loopback
authentication: when `DB_DIRECT_OWNER_DSN` contains an owner password it
exports that password only to its child `psql` calls. The fresh-install smoke
must exercise this password-bearing DSN path; do not mask it with a temporary
`pg_hba.conf` trust rule.

Both fresh installs and idempotent re-runs use the matching, just-built
`mailctl schema apply --yes` over the owner DSN before loading current reducers.
This order is mandatory for upgrades from an older schema: reducers may name
tables created by pending migrations. The installer builds and installs that
same `mailctl`; `scripts/guards/check-installer-migration-order.sh` guards the artifact
set and migration-before-reducer order.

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
current release and no pending refresh. Stop remains available during
recovery. Start dependencies before the server and the
updater last. Restart stops the updater, restarts installed dependencies
and the server while retaining systemd sockets, then starts the updater.
Stop and uninstall close the optional sockets and HTTP socket before stopping
the service. Confirm stopping an execution-enabled updater with
`--allow-updater-stop`. `uninstall --confirm-preserve-data` removes exactly
the catalog registrations. Config, data, PostgreSQL, object storage, recovery
sets and release trees stay in place.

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
`check_legacy_setjoind_registration` only for a separately authenticated
pre-package installation without these settings. Use
`check_setjoind_registration` for every staged and newly installed unit set.

## Rust operator CLI and backup transfer (#355)

Package from a committed checkout using
`scripts/deploy/package-server-release.sh <arch> <setjoind> <mailctl> <asrbotd> <setjoin-updater> <webmail-build> <output>`.
The supported Linux ELF architectures are amd64, arm64 and loong64. The
packager validates inputs, archives the committed templates, adds matching
binaries and webmail, and publishes the finished archive atomically. Use the
operator's verified release roots for managed adoption. Keep backup signing
material private. `mailctl` owns local bootstrap and schema operations.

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

`scripts/yaml-config.py` resolves storage under the existing YAML, `S3_*` and
`MINIO_*` precedence and handles systemd environment quoting. Keep the same
storage values in `smtp.env` when enabled. Always emit `WORM_MODE` explicitly,
including the empty value when disabled. Project effective retention, legal
hold, hostname and internal domains. Preserve explicit operator settings on
refresh and require matching WORM and storage values before activation.

## Native updater/recovery installation (#359)

The native updater remains an observer by default. Its execution rail is
independently gated. `install` and `check-swap` refuse outstanding work and
foreign journals. Managed adoption requires trusted roots, signed bytes and
matching installed evidence. First adoption records a complete self-hashed
generation. See the [updater contract](../server/bins/updater/DOX.md#installer-handover-and-release-inputs-359).

After changing configuration, run `./deploy/scripts/upgrade.sh refresh-setjoind-env`
from the matching extracted release.
The command holds the install and executor locks, verifies current layout,
updater state and schema preflight, and renders the complete generation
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
For signed binary recovery use
`status`, `evidence` and `activate-previous --reason TEXT`.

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

## Disposable guest verification

Run `bash scripts/guards/check-upgrade-contracts.sh` for the shell behavior
tests and `python3 scripts/deploy/test-systemd-render.py` for isolated
template rendering. Run `python3 scripts/deploy/test-package-server-release.py`
against the assembled commit because templates come from Git.

On a disposable Linux guest with root, systemd, Python 3, Bash, the checkout
and a built server, run the following from the checkout.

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
an opted-out upgrade. Enable `feature.device_telemetry` on the disposable
database. The probe holds a telemetry request body after HTTP 100 Continue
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
