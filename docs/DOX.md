# Operator documentation

## Release decisions

The [parent acceptance record](verification/2026-12-21-parent-acceptance.md)
maps browser coverage, pre-GA cleanup and delivery evidence to the original
stories. The [branch results](verification/2026-12-21-parent-acceptance.md#additional-branch-evidence)
separate technical verification from operator and administrator decisions.

## Package operations

Verify [the database generation and migration catalog](guides/SCHEMA_BASELINE.md)
before an installation, upgrade or isolated restore. The
[W6 qualification record](verification/2026-12-20-first-core-ga-w6.md)
identifies the tested revisions, artifact digests and outstanding release gates.

Check [switch registry admission](guides/FEATURE_REGISTRY_DEVELOPMENT.md#authority-and-rollout-model)
when reconciling the installed switch catalog with a named build.

The [release reference](ref/TRANSACTIONAL_RELEASE.md) describes signed inputs
and host receipts. For an interrupted restart, preserve the
[original process and socket evidence](guides/UPGRADE_RECOVERY.md#additive-restart-failures).
Use [single-node setup](guides/SINGLE_NODE_SETUP.md) for
bootstrap and [the upgrade runbook](guides/UPGRADE.md) for package changes.
Keep [incident recovery](guides/UPGRADE_RECOVERY.md) and the
[isolated restore rehearsal](guides/RESTORE_REHEARSAL.md) separate from
configuration rollback. Match the [bootstrap role](guides/RESTORE_REHEARSAL.md#match-the-bootstrap-role)
before restoring default grants. [Verification commands](guides/VERIFICATION_COMMANDS.md)
distinguish local fixtures and real systemd package delivery evidence.

## Documentation checks

The [operator reference guard](../deploy/DOX.md#operator-references)
covers nested guides and OCI instructions. When the server drops a Rust
dependency, the [removed crate check](../scripts/guards/check-dox-deleted-crates.py)
also checks the root README, CONTRIBUTING and Markdown standards. Remove
stale references. If the change documents retirement, state that on the
line that names the old crate. See [HL-16](agents/harness-ledger.md#ledger-entries).

## Local verification

[PowerShell checks](guides/TASK_EXECUTION_AND_CLEANUP.md#choose-the-execution-environment)
cover nested scripts and fail when the input tree is empty.

For [browser stack checks](../webmail/e2e/DOX.md#local-stack-checks),
use the [WSL launcher](guides/TASK_EXECUTION_AND_CLEANUP.md#local-wsl-checks)
when running from PowerShell. Follow the [review preflight](guides/TASK_EXECUTION_AND_CLEANUP.md#prepare-a-review-brief)
when preparing authorized evidence.

## Nightly browser evidence

The [W0 record](verification/2026-12-20-browser-complete-w0.md) separates
scheduled first attempts from manual and local checks. Use the
[offline review](../webmail/e2e/DOX.md#offline-nightly-review) to verify a
retained week. Alternatively, verify [three consecutive full dispatches on one revision](../webmail/e2e/DOX.md#same-revision-candidate-review). Neither path grants automatic promotion. Keep the scheduled streak separate and record the human administrator decision in [#707](https://github.com/setjoin/setjoin/issues/707).
