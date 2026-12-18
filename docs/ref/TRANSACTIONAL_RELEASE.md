# Signed server package and entitlement documents

## Release manifest v1

The authenticated transport delivers a Linux amd64, arm64 or loong64 payload.
Validate the repository or offline archive before unpacking. For OCI require
a signed pinned digest. Release engineering retains independent delivery,
trust-root provenance and tamper rejection evidence. A local fixture cannot
close that gate.

`release.json` uses `setjoin.package.v1`. Its SHA-256 covers the exact UTF-8
bytes. Detached `release.json.sig` contains an array of key IDs and unpadded
base64 Ed25519 signatures over those same bytes. Require two distinct
approved release signers from the independently provisioned host roots.
`mailctl package verify --package DIR --json` checks build identity, channels,
source commit, lifetime, reserve, schema floor and head, migration digests
and impact, explicit major boundaries, feature registry digest and the exact
regular file inventory with modes and sizes. The release pairs `setjoind`,
`mailctl`, webmail and its matching static manifest. An optional ASR bot
and install assets belong to the inventory. The schema floor is 1 and `legacySources` must be empty.
The [baseline](../guides/SCHEMA_BASELINE.md) is authenticated in the regular
file inventory. Only forward migrations have separate impact records.
Each signed installation needs migration evidence starting at V001.

Versions are numeric `YYYY.M.P` with unpadded month and patch. Reserve
`0.0.0` for development. Reject downgrades and different bytes at an admitted
version. Optional `advisory.json` uses `setjoin.advisory.v1` and independent
signatures. Only its channel, latest version and publication and expiry
timestamps may enter the public projection. Admin evaluates freshness per
read. Unknown or stale advisories confer no upgrade authority.

## Entitlement v1

An entitlement is an offline, signed authorization for Enterprise artifact
access. It is scoped to one installation, Enterprise channel, version ranges,
valid/grace times, and optional non-production rights. Community never requires
a local entitlement. Import verifies the document before atomically replacing
`/etc/setjoin/entitlement.json`; `show` emits only sanitized identity, channel,
scope, dates, state, and digest.

Billing is an annual active-internal-human-seat contract with a 300-seat
Enterprise floor. Mailbox-less guests, shared/resource mailboxes, aliases, and
service principals are excluded. Entitlement expiry pauses new Enterprise
artifacts and support after grace; it never locks mail, data, sign-in, export,
or the running release.

## Artifact and startup contract

The package hook copies the inventory into an independent release directory.
The root-only receipt records format, phase, source version and schema,
target version, manifest digest and nullable recovery-set ID. It grants no
authority. The active version and staged version, digest, expiry and optional
advisory form the separate public projection.

During additive activation the host also keeps private
[shutdown evidence](../guides/UPGRADE_RECOVERY.md#additive-restart-failures).
The original invocation, execution PID, start time and listener identities
are bound to both releases before migration. This record is separate
from the seven-field receipt and the four handoff messages.

The host takes the installation lock before the CLI takes the database lock.
Each line of the private NDJSON exchange is limited to 16 KiB including LF
and bound to the manifest digest.

| Sender | Event | Meaning |
| --- | --- | --- |
| Candidate | prepared | Current and expected schema, maintenance decision, recovery ID and expiry verified |
| Host | continue | Old service still serving for additive work, or maintenance drain complete |
| Candidate | schemaReady | Expected ledger, grants and provisioning verified |
| Host | activated | For an additive restart, the outgoing invocation exited cleanly within 30 seconds and the restart succeeded. The host verified the target executable, readiness, sockets, health and JWKS. |

Require the CLI's final locked target check and zero exit before retiring
the receipt. Startup only reads and checks schema. See [package activation](../../deploy/DOX.md#package-activation-778).

## Recovery evidence terminology

An application recovery point covers PostgreSQL, blobs, and protected
configuration and is the portable upgrade gate. An isolated restore proof says
that a recovery point was restored and validated elsewhere. A Proxmox/VMware/
cloud/LVM/ZFS/Btrfs snapshot is optional platform evidence and is machine-
verified only when a provider adapter can query the exact identity. The three
terms are never interchangeable.
