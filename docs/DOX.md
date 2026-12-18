# Operator documentation

## Package operations

Verify [the database generation and migration catalog](guides/SCHEMA_BASELINE.md)
before an installation, upgrade or isolated restore.

Check [switch registry admission](guides/FEATURE_REGISTRY_DEVELOPMENT.md#authority-and-rollout-model)
when reconciling the installed switch catalog with a named build.

The [release reference](ref/TRANSACTIONAL_RELEASE.md) describes signed inputs
and host receipts. For an interrupted restart, preserve the
[original process and socket evidence](guides/UPGRADE_RECOVERY.md#additive-restart-failures).
Use [single-node setup](guides/SINGLE_NODE_SETUP.md) for
bootstrap and [the upgrade runbook](guides/UPGRADE.md) for package changes.
Keep [incident recovery](guides/UPGRADE_RECOVERY.md) and the
[isolated restore rehearsal](guides/RESTORE_REHEARSAL.md) separate from
configuration rollback. [Verification commands](guides/VERIFICATION_COMMANDS.md)
distinguish local fixtures and real systemd package delivery evidence.
