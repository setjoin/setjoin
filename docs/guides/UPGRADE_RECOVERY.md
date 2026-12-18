# Package upgrade recovery

Preserve `/opt/setjoin/.package-pending`, `/var/lib/setjoin/.activation-lock`
coordination, the package-manager result, active and
previous link targets, signed inventories, protected recovery evidence and
`journalctl -u setjoind.service`. Record the phase, release IDs, manifest
digest, schema version, PID and listener state. Redact credentials, tokens
and customer data. An unpacked package or a healthy process alone does not
prove successful activation.

## Resume a package transition

Run `setjoinctl status` as root. A blocked or incomplete activation exits
nonzero. Never delete a receipt, remove maintenance conditions, rewrite
the migration ledger or change links to clear an error.

| Phase | Operator action |
| --- | --- |
| staged | Check the signature, clock, space and backup profile. Run `mailctl backup create && setjoinctl upgrade` for missing or stale proof. A newer authenticated package can replace an expired one only before activation begins and while there is no shutdown evidence. |
| draining | Keep the maintenance fence. Check drain logs and the original recovery set before retrying. If proof expired while stopped, arrange verified operator recovery. |
| applying | The controller has reserved this candidate. SQL may already have committed. Keep the exact release and database evidence. Retry `setjoinctl upgrade` for locked reconciliation. For an additive upgrade, stop for operator review if shutdown evidence is missing. |
| activating | Preserve both generations and listener registrations. Resolve storage or systemd faults, then retry the same release. |
| confirming | Check the running executable, readiness, JWKS, schema and each socket. Retry to complete the acknowledgement. A healthy target can finish without a second restart when the controller can prove the previous shutdown and restart. |

If proof expires during the drain, the hook can restore the source only
before authorizing SQL and while the locked source identity still matches.
After that point preserve the fence until locked reconciliation succeeds.

For an interrupted config change run `upgrade.sh recover` from the matching
release. `upgrade.sh rollback` restores the prior configuration of that binary.
Preserve conflicting receipts for investigation. Free space outside the
protected generation and backup directories before retrying a failed write.

Only consider an earlier complete release after independently proving its
schema, registry and signed provenance match the database. A previous link
alone supplies no authorization. Prefer forward repair. For an incompatible
schema coordinate a verified restore of the database, WAL, blobs, configuration
and keys. Account for mail and external deliveries after the chosen cutoff.

### Additive restart failures

Keep `/opt/setjoin/.package-shutdown` with the pending receipt. It binds the
original process and listener identities to the exact source and target.
If present, preserve `/opt/setjoin/.package-shutdown-gate` and the
`90-setjoin-shutdown.conf` file in `setjoind.service.d`. Leave cleanup to
the controller. For Compose, inspect the runtime manager and the host's
mounted unit directory.

A nonzero exit, an unproven exit or an exit after 30 seconds prevents
acknowledgement even if the replacement is answering requests. Check
`setjoinctl status` and the service journal. Use the same authenticated
candidate for a retry. Before the restart, the controller must still find
the original source process and sockets. Afterward, it needs a recorded
clean exit and a successful restart command. Starting a stopped target
on retry also requires a previous successful health check.

If a shutdown record survives without a pending receipt, if a staged
receipt already has shutdown evidence, or if the recorded identities
disagree, preserve the records and both releases. Do not verify a newer
candidate to clear the condition. Have the operator reconcile the
service, database and release records before any forward repair or
coordinated restore. A healthy status from the service manager alone
cannot resolve the discrepancy.

### Schema lineage

Only packages from the [current V001](SCHEMA_BASELINE.md) can share a
transition. The signed release must match the baseline bytes, installed
migration prefix and release evidence. A version number of 1 is ambiguous
without the owner-controlled catalog marker. Old test installations and
unverified bootstrap trees have no signed upgrade path. Stop before changing
the running generation, and keep the original media and records intact.

If you must investigate a historical installation, use its own
[pre-cut recovery instructions](https://github.com/setjoin/setjoin/blob/2d008a3638f2397aa47d4c6f0a70f0ddad461797/docs/guides/UPGRADE_RECOVERY.md).
These cover client staging, HR receipts, legal holds and pending updater
decisions. Never replay a historical retirement migration against the new
schema or manually relabel an old backup.

### Application data recovery

Application recovery is a separate, destructive incident. It requires a
complete recovery-set manifest covering PostgreSQL, blobs, and protected
configuration, plus isolated restore evidence when available. Establish the
cutoff and account for mail accepted after that point before any restore.

Hypervisor, Proxmox, VMware, cloud, LVM, ZFS, and Btrfs snapshots are optional
platform evidence. They do not substitute for the application recovery set and
must not be reported as verified unless a provider adapter queried the exact
snapshot identity. A manual operator attestation is displayed as an attestation,
not machine verification.

## Recovering mail after a storage incident

Unsynchronized hypervisor DB VM snapshot rollback is unsupported. Rewinding
PostgreSQL alone can disagree with objects, protected configuration, the audit
timeline and changes already observed by clients. Keep traffic stopped and
preserve the original media. A desktop cache cannot reconcile those changes.

Use a verified `mailctl backup` recovery set and follow the
[isolated restore rehearsal](RESTORE_REHEARSAL.md) before a controlled
cutover. Use PostgreSQL WAL/PITR with a tested base backup and a continuous
WAL archive when the database needs a specific recovery time. Restore the
corresponding object versions and protected configuration at the same cutoff.
Reconcile accepted mail and external delivery after that cutoff before opening
traffic. `mailctl restore` operates on its supported backup format. The
pre-upgrade manifest binds a custom database dump for `pg_restore` and
separate objects and keys. Verify all components.

For an installation from before the cut, keep the database, blob store,
configuration, audit evidence and prior binaries together. Any recovery
must use the matching catalog and the original authorized tools.

## Verification before leaving recovery

Verify release identity, exact schema, registry, readiness, the JWKS,
listener set, mail send/receive/fetch, required workers and preserved audit
records. Record the cutoff and whether recovery used a forward retry or
a coordinated restore.
