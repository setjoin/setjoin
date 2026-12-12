# Release Maturity and First GA Boundary

**Date:** 2026-09-01  
**Status:** APPROVED PRODUCT DIRECTION — target boundary only; no current GA,
production enablement, implementation completion, or release evidence is claimed

2026-09-06: [Composable workplace positioning](../product-positioning.md) and the
refactor program
use this same capability-level maturity model. Being modular, installable or
API-addressable does not imply stable public contracts, third-party replacement,
hot reload or GA. Marketing must distinguish existing foundations from planned
platform capabilities; Core GA does not depend on generic marketplace completion.

## Decision

Setjoin uses capability-level maturity inside a product release. A Setjoin release
may be generally available while optional modules remain Beta or Experimental, but
the installer, administrator UI, documentation, support matrix and release notes must
show that distinction consistently. Product-level GA never promotes an individual
capability past its own implementation, security, compatibility, operations, load,
rollback and external-evidence gates.

The target boundary for the first formal public release is:

| Product area | Target maturity in first formal release |
|---|---|
| Mail, Calendar, Contacts and Drive core | Core GA |
| Identity/authentication, administration, security/audit, `mailctl` backup/restore, and socket-activated package/OCI upgrades ([ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)) | Core GA |
| Agent Access Door (MCP + `setjoin-agent`, [ARCH-039](../adr/ARCH-039-agent-access-door.md)) and Smart Rules (`#754`) | Core GA / gated by Admin Protocol Switch (`agent_access`) |
| Office editing and Drive History | Beta, optional behind Admin Workload Switch (`office*` default OFF per [ARCH-041](../adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md)) |
| Meet | Beta or Experimental, optional behind Admin Workload Switch (`meet*` default OFF); absence or immaturity does not block Core GA |

Third-party Public Marketplace and Extension Control Plane work is deferred post-GA per [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md); First-GA extensibility uses Open Protocols, MCP (`ARCH-039`), Webhooks, and Admin Surface Switches (`ARCH-041`).

This table is a target release contract, not a statement that those areas currently
meet the named maturity. Existing default-OFF flags and release-evidence gates remain
authoritative until separately promoted.

## Maturity semantics

- **Experimental:** contract and behavior may change; no production-support or
  compatibility promise. It is opt-in and visibly marked.
- **Beta:** intended workflow is usable in the named topology and support matrix, but
  compatibility, scale, platform, operational or customer evidence remains bounded.
  Limitations and rollback paths are explicit.
- **GA:** supported production behavior for an exact topology, scale, platform and
  compatibility range with retained upgrade, rollback, backup/restore, security and
  operator evidence.
- **Deprecated:** still within its published compatibility window, with replacement,
  migration and removal dates disclosed.

`implemented`, `test passed`, `default ON`, `Beta`, `GA`, `supported`, `certified`, and
`compliant` are independent facts. No UI or document may infer one from another.

## Release and UI rules

1. Every installable or configurable capability exposes its maturity, default state,
   supported topology/platform range, known limitations and owning evidence link.
2. A Core GA release can package Beta/Experimental modules, but they remain separately
   opt-in and cannot weaken Core readiness, upgrade, backup or security behavior.
3. Failure or removal of Office, Meet or an extension cannot strand Mail, Calendar,
   Contacts, Drive originals, identity, audit, backup or updater authority.
4. Release notes carry a machine-derived capability matrix. Marketing and comparison
   documents consume the same source rather than describing the whole suite as one
   undifferentiated maturity level.
5. A security issue may fence an unsafe optional capability under its governed policy
   without changing unrelated Core maturity. A compromised Core invariant blocks the
   affected Core GA claim.

## Sequencing

Mandatory security remediation remains a horizontal prerequisite. The next product
vertical is the real Office/Drive Collabora workflow; Meet M0-M3 follows it. The
Extension Control Plane remains at paper-reference-extension validation until the
Office vertical supplies real requirements. This implementation order does not make
Office a prerequisite for the eventual Core GA boundary.

## Deployment profiles

The first Core GA formally supports a single-node production profile only within
the capacity, durability, maintenance interruption, backup/restore time and recovery
objectives proved by retained evidence. The supported upper user/data/workload bound
is derived from that evidence rather than selected as a marketing number. Installation
and administration must display the shared failure domains and planned-maintenance
contract of the actual topology.

HA remains Beta until an exact supported topology passes real multi-node quorum and
failure tests, rolling update and rollback, storage/database failover, network
partition, backup/restore, load/soak and independent-operator drills. Community users
are not technically prevented from constructing or testing HA, but that does not
create an official HA support claim. Enterprise HA becomes a separate GA profile only
after those gates pass; architecture diagrams and simulators cannot substitute.

## Client profiles

The first Core GA includes Webmail, Electron Desktop (`clients/desktop/electron/`), `setjoin-agent` CLI (`clients/rust/setjoin-agent/`), and standards-based SMTP/IMAP/CalDAV/CardDAV access (supporting Apple Mail, Thunderbird, and native iOS/Android mail, calendar, and contacts clients out of the box plus mobile web). Each shipped desktop OS cell requires its own install, authentication, synchronization, offline/reconnect (`SyncCoordinator` + `offline-core`), local-key, update/rollback, and removal evidence.

Native iOS/Android (Tauri Mobile) and HarmonyOS shells are removed from `main` pre-GA (`#336`, [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)) and deferred to clean post-GA native mobile development so First Core GA does not carry mobile device-matrix bloat.

## Exchange-replacement claims

Core GA and Exchange Replacement are independent claims. Core GA certifies only the
named Setjoin services, deployment profile, clients and standards contracts. It does
not imply MAPI, EWS server, Exchange ActiveSync, Outlook feature, hybrid coexistence,
migration, delegated-permission or operational parity.

An Exchange Replacement claim is issued for an exact source estate, client/workflow,
deployment and migration/coexistence profile only after the canonical outcome matrix,
controlled source execution, retained compatibility/load/rollback evidence and real
customer decision-use gates pass. A documented Setjoin-native or standards-based
alternative may satisfy an outcome when the comparison contract says so, but it must
be named as an alternative rather than protocol compatibility. EWS used as a migration
client never establishes that Setjoin is an EWS server. No umbrella “complete Exchange
replacement” statement may be derived from Core GA or from a partial matrix.

## Migration baseline

First Core GA requires a supported migration floor for existing standards-based
estates: resumable and idempotent IMAP mail migration plus standard calendar,
contact and directory import/export using applicable ICS, vCard and CSV contracts.
Every supported path provides dry-run or inventory, bounded credentials, progress,
retry/resume, duplicate handling, per-item or aggregate failure accounting, audit,
cancel/restart and an explicit source-preservation/rollback story. A one-shot importer
without recovery or truthful partial-result reporting does not satisfy this gate.

Exchange EWS, Microsoft 365 Graph, PST, hybrid coexistence, transport/rule conversion,
delegated permissions and other proprietary migrations retain independent Beta and
Exchange Replacement qualification. Existing connector code does not promote a path;
each claim needs its exact source versions, data classes, limits, credentials,
compatibility and retained migration/reconciliation evidence.

## Server platform profiles

The first Core GA server profile is Ubuntu 24.04 LTS on x86_64. Its claim requires
native install, service management, filesystem/storage, cryptographic dependency,
upgrade/rollback, backup/restore, load/soak and operator evidence on that exact profile.

Ubuntu arm64, Kylin, UOS, openEuler, Anolis and LoongArch profiles remain independently
labeled Beta until their exact operating-system release and architecture pass the
same applicable real-machine evidence. Cross-compilation, QEMU, a CI build, a FAQ or
success on another distribution cannot promote them. They may advance independently
without blocking Ubuntu x86_64 Core GA. macOS and Windows may host development,
clients, runners or interoperability tests but are not first-release server GA
profiles.

## Data-service profiles

The complete first Core GA default stack uses standard OS-packaged or container-pinned
PostgreSQL 18, PgBouncer and local SeaweedFS profiles, with schema migrations and backups
managed cleanly through `mailctl` (`mailctl schema apply --yes`, `mailctl backup`; no
custom PostgreSQL/SeaweedFS/Collabora binary package manager per [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)).
Setjoin owns its database schema, required extensions and roles, startup schema check,
backup/restore integration and supported rollback boundary. “Managed” does not permit
silent destructive database or filesystem operations.

External PostgreSQL remains Beta until an exact service/product and version proves
extension availability, owner/worker roles, RLS and SECURITY DEFINER behavior,
transaction/listen semantics, PgBouncer mode, backup/restore, upgrade, latency and
failure handling. A successful DSN connection is not qualification.

External object storage may independently reach GA for an exact provider, version,
topology and capability profile after the Storage Provider conformance, durability,
consistency, range, checksum, retry, Object Lock where claimed, load, migration and
recovery gates pass. The phrase `S3-compatible` describes an API family only and is
never a blanket support promise. An unqualified custom endpoint remains available
only with an honest Beta/unsupported profile and cannot inherit another provider's
evidence.

## Named releases and package/OCI upgrades

Per [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md), Setjoin retires unnamed rolling builds, the 90-day drift cliff, Web-UI click-to-upgrade (`setjoin-updater`), VM-snapshot client raw-MIME re-ingestion (`mail_recovery_*`), and *Managed Dependency Coordination*:

- **Named releases:** Community and Enterprise consume one forward-only signed lineage versioned with explicit **`YYYY.MM.PATCH`** names (e.g., `2027.1.0`). Community receives the latest signed release after automated gates pass; Enterprise receives soaked/certified releases, signed offline mirrors, LTS security backports, and contracted support without an arbitrary 90-day support cliff. Critical security fixes are never intentionally withheld from Community. Entitlement expiry never stops mail flow, login, access, export, or restore, and never deletes customer data.
- **Standard delivery (`.deb`/`.rpm` + OCI/Compose + offline bundle):** Standard OS packages and OCI images deliver `setjoind`, `mailctl`, optional `asrbotd`, Webmail, and migrations—plus standard OS/container PostgreSQL 18, PgBouncer, and SeaweedFS profiles without a custom binary dependency manager.
- **Zero-`Connection-refused` `apt`/`dnf` upgrades:** On single-node `.deb`/`.rpm` installs, `postinst` unpacks new artifacts while the running `setjoind` keeps serving. For online/additive migrations, `postinst` runs `mailctl schema apply --yes` (advisory-locked over `DB_OWNER_DSN`) and `systemctl restart setjoind.service`. Because `systemd` (`setjoind.socket`) holds all listening TCP FDs across the ~`100–300 ms` binary handoff (`sd_notify` `READY=1`/`STOPPING=1` + 30 s drain), TCP handshakes queue cleanly and `SyncCoordinator` clients reconnect automatically.
- **Major-boundary safety & opt-out windows:** Explicitly flagged major/destructive migrations verify a recent `mailctl backup` (`Recovery point created` within 24 h) and abort cleanly before stopping `setjoind` if absent. `/etc/setjoin/upgrade.env` exposes `AUTO_RESTART_ON_UPGRADE=true` (default `true`; set `false` for scheduled manual restarts via `setjoinctl upgrade`).
- **Fail-closed startup & honest DR:** `setjoind` refuses schema mismatch on startup and never auto-migrates; the Admin Portal shows read-only version and release-advisory status only. Unsynchronized DB VM snapshot rollback is unsupported—operators use `mailctl backup create/verify/restore` and PostgreSQL WAL/PITR.

### Confirmed pre-release baseline reset (2026-09-05, extended by ARCH-041/042)

With zero production deployments prior to First GA ([ARCH-041](../adr/ARCH-041-pre-ga-zero-legacy-and-admin-surface-switches.md), [ARCH-042](../adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)), authentication and mail now share one `sql/` tree. This directory change preserves the current baseline and forward migrations. A separate pre-GA step will collapse them into one canonical `V001__baseline.sql` for the initial `YYYY.MM.0` supported release without preserving pre-GA bridge paths or migration compatibility shims. Before calling the initial baseline GA, prove clean `.deb`/`.rpm` + OCI installation, initial-to-patch upgrade, `mailctl schema apply` idempotency, socket-activated `setjoind` restart handoff, and `mailctl backup`/`restore` rehearsal.
