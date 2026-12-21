# Single-node setup

Use this runbook for a fresh, dedicated Linux host with systemd. The installer
targets fewer than 100 users on one machine without failover. For other
topologies see [HA planning](HA_OVERVIEW.md). For an existing installation
use [the upgrade runbook](UPGRADE.md).

The [first Core GA profile](../design/release-maturity-and-first-ga-boundary.md#server-platform-profiles)
targets **Ubuntu 24.04 LTS x86_64, PostgreSQL 18, PgBouncer and local SeaweedFS**.
[Release qualification #803](https://github.com/setjoin/setjoin/issues/803)
requires a clean install, first patch, socket handoff and isolated restore
against the final signed artifacts. Check [delivery evidence](../agents/PROGRAM_STATUS.md)
before planning production deployment. For local development use
[the build and protocol checks](VERIFICATION_COMMANDS.md#development-build).
A PostgreSQL 17 test run establishes development coverage only.

## What runs on the box

| Component | Role and default endpoint |
|---|---|
| PostgreSQL | Authoritative data and PL/pgSQL Reducers on loopback port 5432 |
| [PgBouncer](../../deploy/pgbouncer.ini) | Transaction pooling for application and worker credentials on loopback port 5433 in the example |
| SeaweedFS | Local S3 storage for message and attachment bytes on loopback port 9000 |
| [setjoind.service](../../deploy/setjoind.service.template) | Runs `setjoind --subsystems=all` for HTTP, authentication, mail protocols and workers. Systemd owns `setjoind.socket` (HTTP, default `127.0.0.1:8090`) and [configured sockets](../../deploy/generated/unit-catalog.sh). |
| Webmail | SvelteKit assets served at the same HTTPS origin as login, MFA and SSO |
| `mailctl` | Operator CLI for setup, schema operations and backup |

Release-N split launchers belong to older revisions. There is no separate
auth service to start here. Meet and captions default to off. See
[optional workloads](#optional-workloads) before adding sidecars.

## 1. Select one complete build

For a release installation, authenticate the package or offline delivery and
its inventory **before executing anything from it**. Provision approved
release roots independently in `/etc/setjoin/release-roots.json`. Use the
extracted payload containing `release.json`, `setjoind`, `mailctl`, Webmail
and the matching installer. Check [the release contract](../ref/TRANSACTIONAL_RELEASE.md)
and retain the version and digest. Stop if the authenticated media are missing.

For source evaluation only, use a clean checkout of the intended revision and
the [project toolchains](../standards/DEPENDENCIES.md). Run as an unprivileged
build user from the repository root. The [build script](../../scripts/ci/build.sh)
expects Webmail dependencies to be installed first.

```bash
set -eu
git rev-parse HEAD
(cd webmail && npm ci)
bash scripts/ci/build.sh
for binary in server/setjoind server/mailctl server/asrbotd; do
  test -x "$binary"
done
(source deploy/generated/unit-catalog.sh && check_setjoind_webmail webmail/build)
```

Building the optional `asrbotd` binary does not activate captions. A source
installation needs explicit legacy qualification before later admission to
the package path.

## 2. Provision PostgreSQL and PgBouncer

Install PostgreSQL 18 (at least 18.6), its client, contrib modules and matching
pgTAP package. The [baseline](../../sql/dbschema/V001__baseline.sql) creates
`pg_stat_statements`, `pg_trgm`, `pgcrypto` and `pgtap`. Leave the target
database absent or pristine and ensure there are no existing Setjoin roles
in the cluster. The installer also needs Bash, OpenSSL, curl, Python 3,
`flock` and `systemctl`.

Use a temporary bootstrap administrator with direct access to the dedicated
cluster and its `postgres` database. On a fresh local cluster the following
prompts for a password without putting it in command arguments.

```bash
sudo -u postgres createuser --superuser --pwprompt mail
```

Keep loopback SCRAM authentication. Prepare PgBouncer separately using the
[example](../../deploy/pgbouncer.ini) for the database mapping, transaction
mode and listener. The installer derives **both** application and worker
endpoints from its first database prompt. It uses the **second** prompt for
direct bootstrap, DDL and the address of the notification listener connection.
Both must name the same database.

For a pool with a static authentication file, arrange matching credentials
**before** the installer checks the roles. Have the host's secret manager
generate independent random URL-safe passwords, for example 24 random bytes
encoded as hex. Configure both `setjoin_app` and `setjoin_worker` in the
protected PgBouncer authentication file. Preserve each PostgreSQL role through
the pool. Keep the temporary administrator and schema owner out of the pool.
Start PgBouncer.

On this fresh host only, preseed the following files with literal unquoted
`KEY=value` lines using the same passwords. Replace angle-bracket fields
privately. Use root-owned mode `0600` files under root-owned
`/etc/setjoin` (0755). For the credential directory use
`root:setjoin` mode `0750`, provisioning the system group first if necessary.
The [installer](../../deploy/scripts/install.sh) reads these files directly.
Never source them in a login shell or include them in evidence.

`/etc/setjoin/config.env`

```text
DB_DSN=postgres://setjoin_app:<app-password>@127.0.0.1:5433/mailserver?sslmode=disable
S3_ACCESS_KEY=<random-access-key>
S3_SECRET_KEY=<independent-random-secret>
```

`/etc/setjoin/db-credentials.d/db-credentials.env`

```text
DB_WORKER_DSN=postgres://setjoin_worker:<worker-password>@127.0.0.1:5433/mailserver?sslmode=disable
DB_DIRECT_OWNER_DSN=postgres://mail:<temporary-password>@127.0.0.1:5432/mailserver?sslmode=disable
```

The installer creates the roles and replaces the temporary direct credential
with a dedicated owner login. Record the bootstrap role name for
[restore](RESTORE_REHEARSAL.md#match-the-bootstrap-role). Retire its login
and temporary privileges after setup. Keep the role while default grants
reference it. On a reinstall check the first prompt still points at
PgBouncer, because the saved owner credentials point directly at PostgreSQL.

## 3. Provision local SeaweedFS

Generate the S3 access key and secret from 16 and 24 random bytes respectively,
encoded as hex. Use the same pair in the file above and in the root-only
`/etc/setjoin/seaweedfs-s3.json` (0600) **before** mounting it. The installer
will regenerate the same identity from the preseed. Docker would create a
directory for a missing bind-mount source.

```json
{"identities":[{"name":"admin","credentials":[{"accessKey":"<random-access-key>","secretKey":"<independent-random-secret>"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
```

Use a persistent local data directory and the [pinned image](../standards/DEPENDENCIES.md).
The example uses Docker.

```bash
SEAWEEDFS_IMAGE='chrislusf/seaweedfs@sha256:52194fba4fecd0083c842158b3a902ba6e04a63619b2b0efcd08007bdb6a4602'

sudo install -d -m 0750 /var/lib/seaweedfs
sudo docker pull "$SEAWEEDFS_IMAGE"
sudo docker run -d \
  --name setjoin-seaweedfs \
  --restart unless-stopped \
  -p 127.0.0.1:9000:9000 \
  -v /var/lib/seaweedfs:/data \
  -v /etc/setjoin/seaweedfs-s3.json:/etc/seaweedfs-s3.json:ro \
  "$SEAWEEDFS_IMAGE" \
  server -dir=/data -s3 -s3.port=9000 \
  -s3.config=/etc/seaweedfs-s3.json
```

Wait for the S3 endpoint. Anonymous access should return 403. Use an
authenticated S3 client with the matching private profile to create the
`mailblobs` bucket if absent and verify write and read access. A 403 alone
cannot confirm that the application credentials work.

## 4. Run the installer

From the authenticated payload root, or the prepared source root for a
disposable evaluation, run

```bash
sudo bash deploy/scripts/install.sh
```

Enter the public hostname and HTTPS address. Keep the two preseeded defaults
for the pooled and direct database prompts and use `127.0.0.1:9000` for S3.
Supply the initial admin address and password privately. Leave federation
and HA failover disabled for this profile. Protect the terminal output.
For unattended installation verify every input first. The installer accepts
`--non-interactive` and uses stored values or defaults.

### Schema and role checks

The installer checks pgTAP availability and creates the dedicated database
if needed. Fresh setup requires a dedicated cluster with no existing
Setjoin roles. It checks for a pristine database under lock, provisions three
roles, loads V001 and the complete initial migration catalog, then transfers
application objects to the dedicated DDL owner. It preserves extension
members and worker-owned definers. The matching `mailctl schema apply --yes`
verifies the schema and repairs grants before the fixed-point reducer reload.
An interrupted fresh load requires reconciliation. Never treat a missing
ledger as permission to initialize an existing site.

The installer provisions three database identities. The application DSNs
live in `config.env`. Worker and schema-owner DSNs live in
`/etc/setjoin/db-credentials.d/db-credentials.env`. Systemd receives only
the projections needed by the service. See [native RLS](NATIVE_RLS_FLIP_RUNBOOK.md).

- `DB_DSN` / `DB_DIRECT_DSN` → `setjoin_app` (tenant traffic, constrained by
  FORCE'd RLS),
- `DB_WORKER_DSN` → `setjoin_worker` (cross-tenant background jobs,
  `BYPASSRLS`),
- `DB_OWNER_DSN` (+ `DB_DIRECT_OWNER_DSN`) → the dedicated direct `setjoin_owner` login
  for migrations and partition DDL. Never load the owner file into a runtime unit.

Since Release N+1 (#547), single-DSN permissive mode is
retired (`--permissive-dsn` and `PERMISSIVE_DSN=1` are refused by `install.sh`).
`setjoind` unconditionally refuses to start if
`DB_DSN` connects as a superuser/owner/BYPASSRLS role, if `DB_WORKER_DSN` is
missing or shares a role with `DB_DSN`, or if PostgreSQL is older than `17.11`
(or in `18.0–18.5`). Run `mailctl schema preflight` to inspect host readiness.

### Configuration and services

The installer renders `setjoind.env`, the private `setjoind-auth.env` and
the configured protocol, storage and TLS settings. The service runs the
`setjoind` executable and Webmail assets from the same release under
`/opt/setjoin/current`. Its authentication settings file is root-owned and
mode `0600`. Systemd reads the explicit projections. Keep the broad
configuration and owner credentials out of the unit.

Install a trusted certificate and matching key at
`/etc/setjoin/tls/server.pem` and `/etc/setjoin/tls/server-key.pem`.
A fresh host without an existing pair gets a self-signed certificate.
See [edge TLS and PEM renewal](EDGE_TLS_ACME_MIGRATION.md) and
[configuration refresh](UPGRADE.md#refresh-installed-settings).

### First administrator

The installer invokes `mailctl bootstrap-admin` locally with the owner database
credential. The password is read from standard input (or a root-readable 0600
secret file for unattended installation), never placed in a process argument
or sent to a public HTTP endpoint. `ensure_default_admin` serializes bootstrap
with a transaction advisory lock and atomically refuses once any user exists.
If you skip the password prompt, use the protected owner profile locally and run

```bash
/opt/setjoin/current/mailctl bootstrap-admin --email admin@example.com
```

The browser at `https://<host>/setup` only reports status and these local
instructions. It cannot create an administrator or accept restore credentials.

Stop on any bootstrap failure. Preserve the exact failing stage and a
sanitized installer log. Do not rerun a partial schema load or bypass an
already-initialized response. An active service alone cannot prove that
the administrator was created.

## 5. Verify the installation

Use the configured origin with a trusted certificate. Substitute your hostname
for the example. The systemd commands apply to the installed host only.

```bash
sudo setjoinctl status
systemctl status setjoind.service setjoind.socket
journalctl -u setjoind.service --since "5 min ago"
origin=https://mail.example.com
curl --fail --silent --show-error "$origin/health"
curl --fail --silent --show-error "$origin/ready"
curl --fail --silent --show-error "$origin/.well-known/jwks.json"
```

Require healthy replies, a nonempty key set and the expected enabled listeners.
Confirm the server and Webmail come from the same release. Sign in as the
administrator and create a test mailbox in a configured domain. Use Webmail
or the matching CLI with a private mode-0600 initial password file. Replace
both example values before use.

```bash
mailctl login "$origin"
mailctl user create --email user@example.com --display "Example User" --password-file /path/to/initial-password
```

Verify delivery, attachment retrieval and synchronization. Record version,
artifact digests, host profile and results. Leave traffic closed on failure.

## Operations

Use `sudo setjoinctl status` to inspect the installed units. The controller's
`start`, `stop` and `restart` commands handle dependency order. Use
[the package procedure](UPGRADE.md) for a version change. Reinstallation
requires the active release and consistent socket registrations. Avoid
`--force` for routine maintenance. Changing the encryption key can make
existing data unreadable.

`setjoinctl` operates a compiled-in service allowlist. It accepts no unit or
path from the caller. Resolve any incomplete package transition before
changing service registrations. To uninstall while preserving data, run

```bash
sudo setjoinctl uninstall --confirm-preserve-data
```

This disables and removes only Setjoin's systemd unit registrations. It
deliberately preserves `/etc/setjoin`, `/var/lib/setjoin`, `/opt/setjoin`, PostgreSQL, and
object storage. There is no automated purge-data option. Export and verify a
recovery set before handling customer data as a separate, explicit operation.

Preserve failed-upgrade evidence and customer data by default.
Unsynchronized hypervisor DB VM snapshot rollback is unsupported.
Use [application recovery](UPGRADE_RECOVERY.md), `mailctl backup` and a
tested restore with coordinated PostgreSQL WAL/PITR.

Protect `config.env`, the separate database credentials, encryption
and signing keys and the mode-0600 `BACKUP_SIGNING_KEY_FILE`. The
installer links `/usr/local/bin/mailctl` to the active CLI if the path is
unused. Check any operator-managed command on PATH before backup.

### Database disaster-recovery drill

Follow [the isolated restore rehearsal](RESTORE_REHEARSAL.md). A
`mailctl backup-db` dump alone omits blob and configuration recovery.
Verify the restored server, permissions, representative data and mail
delivery before relying on the recovery set.

## Optional workloads

Meet is opt-in. Only when enabled does the installer provision LiveKit
(`setjoin-sfu`), Valkey (`setjoin-valkey`) and Egress (`setjoin-egress`).
Captions additionally require FunASR and `setjoin-asr-bot`. Provisioning
software and admitting users are separate decisions. Check the
[installer contract](../../deploy/DOX.md#ownership-and-installer-contracts)
for prerequisites, secret sharing and activation.

Federation runs inside `setjoind` on a
[separate socket](../../deploy/DOX.md#native-federation-deployment-347).
The certificate, allowlist and feature settings must agree at both peers.
Use `journalctl -u setjoind.service` for its logs.
