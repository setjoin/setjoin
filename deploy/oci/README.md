# Socket-preserving Compose deployment

**HOLD** pending reviewed base and release digests and a live systemd/cgroup
rehearsal. The resident runtime and application image have separate digests.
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

Use a dedicated Linux guest with host networking and writable, delegated
private cgroups for systemd. Confirm the runtime PID 1 can create service
cgroups and mount namespaces under the host policy. The runtime needs
SYS_ADMIN for systemd isolation. Never mount the host cgroup tree writable
or share the daemon socket. Keep the host application service stopped on
this topology. Provide a matching service UID and writable search directory.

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
  never in `setjoind.env`). Place non-secret shared recovery-store metadata
  (`BACKUP_ENDPOINT`, `BACKUP_REGION`, `BACKUP_BUCKET`, and optional
  `RECOVERY_PROTECTED_KEY_ID` in operator/recovery configuration) in
  `/etc/setjoin/oci/recovery-store.env` (`0644` or `0640 root:setjoin`),
  loaded by both `migrate` and `backup`. The separate private
  `owner/db-credentials.env` contains the direct `DB_OWNER_DSN` and is
  mounted read-only only during migration. When adopting a pre-V336
  installation in Compose, place the read-only `setjoin_worker` `DB_BACKUP_DSN`
  in a private `0600` `root:root` `/etc/setjoin/oci/legacy-backup.env` file loaded
  only by `migrate`, and remove that file only after `compose-upgrade.sh` completes
  confirmed activation (`package: idle`). For a pre-V336 source without a modern
  package CLI, take the pre-upgrade recovery point with the authenticated
  candidate profile (`--profile legacy-backup` invoking `/candidate/mailctl`
  with its adjacent package manifest and `/etc/setjoin/release-roots.json`)
  before running `compose-upgrade.sh` (which fails closed if a pre-V336
  adoption in `staged`/`draining` lacks a `0600` `legacy-backup.env`). Provide root-only recovery files
  named `access`, `secret`, `hmac` and `encryption` under
  `/etc/setjoin/oci/recovery` for `migrate`. Keep `/etc/setjoin/oci/backup`
  separate for the `backup` profile service (which runs as `setjoin:setjoin` to
  match the `0600` `/run/setjoin/control.sock` owned by `setjoin` inside
  `runtime`):
  - `/etc/setjoin/oci/backup/backup.env`: host-private env file containing the
    direct read-only `setjoin_worker` `DB_BACKUP_DSN`, explicit `MAILCTL_SERVER`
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
  current link and runs `docker compose -f deploy/oci/compose.yml exec -T runtime systemctl restart setjoind.service`.
  Confirm new executable, PID, readiness, JWKS, schema and unchanged socket
  invocation IDs before acknowledgement. Maintenance transitions require the
  same backup proof, drain and activation fence as the host lifecycle.

Compose provides the two processes and mounts. Use `deploy/oci/compose-upgrade.sh`
(as root with verified `RUNTIME_SHA256` and `CANDIDATE_SHA256`) to orchestrate
the host lock, candidate staging, bounded `migrate` handoff, maintenance
interlock, atomic `current` swap, service restart/start, socket and health
verification, and interrupted-activation resume (`status` inspects pending or
blocked state). Exercise additive, recovery-gated/maintenance, and
interrupted-resume transitions in isolation with
`bash deploy/oci/test-compose-upgrade.sh`. Keep rollout disabled until a
disposable guest demonstrates the handoff with concurrent connections on
every enabled listener. Runtime image replacement requires separate maintenance.
