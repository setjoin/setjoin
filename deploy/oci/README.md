# Socket-preserving Compose deployment

**HOLD** pending approved digests, policy review on the target and final release-media qualification. The resident runtime and application image have separate digests.
Supply the approved Ubuntu 24.04 SHA-256 hex digest at build time. No image
reference falls back to a mutable tag.

```sh
docker build -f deploy/oci/runtime.Dockerfile --build-arg UBUNTU_SHA256="$UBUNTU_SHA256" deploy/oci
# Resolve the approved published runtime manifest before building the candidate.
docker build -f deploy/oci/candidate.Dockerfile --build-arg RUNTIME_SHA256="$RUNTIME_SHA256" signed
```

Use only the [signed payload](../packages/README.md) as the candidate build
context. Compare the application files exported from the candidate with the
signed inventory before admitting the OCI digest for indexing. On the target,
verify **both** OCI references with the independent delivery verifier before
using either image. Supply those exact hex digests to Compose.

## Prepare a dedicated Linux guest

The isolated rehearsal used Ubuntu 24.04 x86_64, systemd 255, Docker 29.1.3
and Compose 2.40.3. It used disposable test packages. Other combinations
require their own checks.

- Use the local Docker socket, host networking and delegated cgroup v2.
  Only the resident `runtime` uses `SYS_ADMIN` for systemd, a private cgroup
  namespace and [writable control groups](https://docs.docker.com/engine/release-notes/28/).
  The application unit has an empty capability bounding set and sees the
  cgroup hierarchy read-only.
- Have the operator review and preload [the versioned AppArmor profile](setjoin-runtime.apparmor)
  in enforce mode through the host's [policy management](https://docs.docker.com/engine/security/apparmor/).
  Keep Docker's seccomp policy. Never enable privileged mode, share the daemon
  socket, mount the host cgroup tree writable or disable mandatory access controls.
  The controller never changes the host policy.
- Keep [the preflight](runtime_preflight.py), [Compose definition](compose.yml)
  and profile unmodified in the same root-controlled directory. Use the
  externally verified runtime and candidate digests. Keep the same project
  directory throughout, without overrides or a separate project name.
- Match the numeric service UID and GID in the verified runtime image. The
  projections directory must belong to root and that group with mode
  `0710` or `0750`. PID 1 reads the root-only auth file. The service needs
  directory search permission to inspect its metadata. Do not make the
  auth file group-readable. Ensure the service identity can use the search
  directory, `/run/setjoin` and the projected certificates.

## Prepare the unit and credential projections

* Under `/etc/setjoin/oci/units` install the host-rendered, enabled units and
  target links from the unified catalog. Keep the required `setjoind.socket`
  and the configured subset of `https`, `imap`, `imaps`, `smtp`, `smtps`,
  `submission` and `federation` targeting the same notify service. Use the
  runtime paths in the rendered service.
* Place the six runtime environment projections, referenced runtime
  certificates, and `backup-signing-key` (`0600` `setjoin:setjoin` regular
  non-symlink file containing one 64-hex-character / 32-byte Ed25519 seed,
  mounted inside `runtime` at `/etc/setjoin/backup-signing-key`) in
  `/etc/setjoin/oci/projections`. Configure the embedded runtime backup worker
  in the private root-owned `0600` `/etc/setjoin/oci/projections/setjoind-auth.env`
  projection against the same recovery store (`BACKUP_PROVIDER`,
  `BACKUP_ENDPOINT`, `BACKUP_REGION`, `BACKUP_BUCKET`, `BACKUP_ACCESS_KEY`,
  `BACKUP_SECRET_KEY`, `BACKUP_SIGNING_KEY_FILE=/etc/setjoin/backup-signing-key`,
  and `RUST_BACKUP_ENGINE_ENABLED=true`) alongside `storage.env` and the
  runtime DB credentials (`BACKUP_*` credentials belong in `setjoind-auth.env`,
  never in `setjoind.env`). Place only the four non-secret recovery-store names
  (`BACKUP_ENDPOINT`, `BACKUP_REGION`, `BACKUP_BUCKET` and optional
  `RECOVERY_PROTECTED_KEY_ID`, no passwords) in
  `/etc/setjoin/oci/recovery-store.env` (`0644` or `0640 root:setjoin`), loaded
  by `migrate`, `backup` and `legacy-backup`. Private `owner/db-credentials.env`
  holds direct `DB_OWNER_DSN` mounted read-only during migration. Omit
  `/etc/setjoin/oci/legacy-backup.env` on fresh installs. For pre-V336 Compose
  adoptions, place only read-only `setjoin_worker` `DB_BACKUP_DSN` in `0600`
  `root:root` `/etc/setjoin/oci/legacy-backup.env` loaded only by `migrate` and
  remove it after `compose-upgrade.sh` confirms `package: idle`. For a pre-V336
  source without a modern
  package CLI, take the pre-upgrade recovery point with the authenticated
  candidate profile (`--profile legacy-backup` invoking `/candidate/mailctl`
  with its adjacent package manifest and `/etc/setjoin/release-roots.json`)
  before running `compose-upgrade.sh` (which fails closed if a pre-V336
  adoption in `staged`/`draining` lacks a `0600` `legacy-backup.env`). Provide root-only recovery files
  named `access`, `secret`, `hmac` and `encryption` under
  `/etc/setjoin/oci/recovery` for `migrate`. Keep `/etc/setjoin/oci/backup`
  separate for `backup` and `legacy-backup` (both run as `setjoin:setjoin` to
  match `0600` `/run/setjoin/control.sock` owned by `setjoin` in `runtime` and
  mount the same private recovery files and `mailctl` config):
  - `/etc/setjoin/oci/backup/backup.env`: host-private `0600` `root:root` env
    file containing only the direct read-only `setjoin_worker` `DB_BACKUP_DSN`,
    explicit `MAILCTL_SERVER`
    (for example `http://127.0.0.1:8090` or the deployment's non-default
    gateway URL; Compose defines no `MAILCTL_SERVER` override or fallback, and
    when omitted `mailctl` falls back to the active account's `server` entry in
    `/var/lib/setjoin/.mailctl/config.yaml`, failing if neither is set), and
    optional `MAILCTL_TOKEN` / `MAILCTL_API_KEY` when not supplied by `config.yaml`.
  - `/etc/setjoin/oci/backup/mailctl/config.yaml`: `0600` `setjoin:setjoin`
    operator `mailctl` config, mounted read-only at `/var/lib/setjoin/.mailctl`.
  - `/etc/setjoin/oci/backup/recovery/{access,secret,hmac,encryption}`: `0600`
    `setjoin:setjoin` recovery credential files, mounted read-only at `/run/recovery`.
  - `/etc/setjoin/oci/backup/proofs/`: directory mounted read-only at
    `/run/proofs` for `record-restore-proof`.
  Mount `/run/setjoin` between `runtime` and `backup` for the operator control
  socket.
* Optional env files may be absent on fresh installs. Existing files must be
  small regular `root`-owned files with no links or writable ancestors except
  `root`, using one literal `KEY=value` per line with no duplicates, imports,
  interpolation, ambiguous quoting, escapes, extra overrides or unlisted names.

## Start and verify the resident service

Before initial adoption, stop the native service and its listener units
through the approved maintenance procedure. From `deploy/oci` on the guest
as the operator with root access, export `RUNTIME_SHA256` and `CANDIDATE_SHA256`
after verifying each image. The pre-start check uses two disposable,
network-isolated, read-only containers to compare the image's service UID
and GID with the projected owner and group. It requires the image locally.
Admission uses `docker compose config --no-interpolate --no-env-resolution` to
pin exact image templates, ordered `env_file` entries and fixed environments,
then validates env files separately. Use preflight diagnostics and never print
or log rendered config because `--no-env-resolution` alone can expose values.
Run the following in order. Stop on any error.

```sh
set -eu
export COMPOSE_DISABLE_ENV_FILE=1 DOCKER_HOST=unix:///var/run/docker.sock
unset COMPOSE_FILE COMPOSE_PROJECT_NAME DOCKER_CONTEXT
python3 -IB runtime_preflight.py --before-start
docker compose -f compose.yml up -d --pull never --no-deps runtime
```

Once systemd is running, check the actual image, PID 1, AppArmor confinement
and delegated cgroup with `python3 -IB runtime_preflight.py`. Then verify the
notify service, enabled sockets, control socket, health, readiness and JWKS.
The preflight alone cannot prove application readiness. If a check fails,
keep the node out of rotation. Do not run both native and resident listeners.

The upgrade controller repeats live admission before shutdown recovery.
It binds the exact container ID, manager PID and start time. It checks the
service executable as the service user and refuses activation or
acknowledgement if the binding changes. Replacing the resident manager
or its policy requires a separate maintenance window. Retain the previous
approved policy, definition, helper and corresponding runtime image as one
rollback set. Resume a pending transaction using its original verified
inputs before changing this set.

## Recovery and upgrades

Run these commands from the repository root with the same explicit image
digests and local Docker settings as above. The command paths point back
to the same Compose file.

* Take pre-upgrade recovery points and record restore proofs using the
  `backup` Compose profile against the running `runtime` control socket:

```sh
docker compose -f deploy/oci/compose.yml --profile backup run --rm backup \
  backup create --pre-upgrade --json --reason "create pre-upgrade recovery point"
# For a pre-V336 source whose current CLI lacks candidate legacy admission:
docker compose -f deploy/oci/compose.yml --profile legacy-backup run --rm legacy-backup \
  backup create --pre-upgrade --json --reason "create pre-upgrade recovery point"
docker compose -f deploy/oci/compose.yml --profile backup run --rm backup \
  backup verify --json "$RECOVERY_SET_ID"
docker compose -f deploy/oci/compose.yml --profile backup run --rm backup \
  backup record-restore-proof --file /run/proofs/restore-proof.json --json
```
* Stage the verified candidate under `/opt/setjoin/releases` using the host
  controller. The runtime sees the parent mount so relative symlink changes
  appear without a new container. Preserve its existing systemd PID 1.
* With the host lock and pending receipt held, the host controller connects
  dedicated pipes to `docker compose -f deploy/oci/compose.yml --profile upgrade run --rm -T --no-deps migrate`.
  Use the same bounded digest-correlated prepared, continue, schemaReady and
  activated exchange as the native hook. The job has no activation authority.
  Do not enable the profile during normal startup.
* On additive schema readiness, the host atomically replaces the relative
  current link and restarts `setjoind.service` inside the admitted container.
  Confirm new executable, PID, readiness, JWKS, schema and unchanged socket
  invocation IDs before acknowledgement. Maintenance transitions require the
  same backup proof, drain and activation fence as the host lifecycle.

Compose provides the resident manager and isolated one-shot helpers. Use `deploy/oci/compose-upgrade.sh`
(as root with verified `RUNTIME_SHA256` and `CANDIDATE_SHA256`) to orchestrate
the host lock, candidate staging, bounded `migrate` handoff, maintenance
interlock, atomic `current` swap, service restart/start, socket and health
verification, and interrupted-activation resume (`status` inspects pending or
blocked state). Exercise additive, recovery-gated/maintenance, and
interrupted-resume transitions in isolation with
`bash deploy/oci/test-compose-upgrade.sh`. For each supported release, keep rollout disabled until a
disposable guest demonstrates the handoff with concurrent connections on
every enabled listener. Runtime image replacement requires separate maintenance.
