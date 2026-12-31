# deploy — deployment templates and scripts (DOX child)

Owns systemd unit/socket/path templates, single-node installer (`scripts/install.sh`), configuration recovery (`scripts/upgrade.sh`), package hook (`scripts/package-postinstall.sh`), lifecycle controller (`scripts/setjoin-lifecycle.sh` → `/usr/local/sbin/setjoinctl`), sidecar templates (LiveKit SFU, Valkey, Egress, FunASR, ASR bot), HAProxy/PgBouncer/Pgpool templates, and monitoring dashboards (`grafana/`, `zabbix/`).

Preserve credential-separated allowlist env files (`setjoind.env`, `setjoind-auth.env`, `federation.env`, `storage.env`, `smtp.env`, `tls.env`) for `setjoind --subsystems=all`. Keep broad config and schema credentials out of the server. Install and refresh validate and preserve the independent `APPROVAL_LINK_SECRET` in the private auth projection. Keep optional backup public pins in that projection. Follow the [rotation procedure](../server/crates/backup/DOX.md#manifest-signing-and-key-rotation) when the signer changes. Preserve migration-before-reducer ordering (`mailctl schema apply --yes` before reducer reload), and rollback to a complete prior unified release or configuration. The primary HTTP socket is `setjoind.socket`. Optional listener names and descriptors are fixed by the catalog.

## DOX sections

- [Ownership and installer contracts](DOX.md#ownership-and-installer-contracts)
- [Named sockets and package handoff](DOX.md#socket-identity-during-package-upgrades-778)
- [Rust operator CLI and backup transfer (#355)](DOX.md#rust-operator-cli-and-backup-transfer-355)
- [Native federation deployment (#347)](DOX.md#native-federation-deployment-347)
- [Native HTTPS deployment (#413)](DOX.md#native-https-deployment-413) and [configuration preflight](packages/README.md#configuration-preflight)
- [Signed package activation and maintenance recovery (#778, #771)](DOX.md#package-activation-778) and [package directory modes](packages/README.md#package-directory-modes)
- [Additive shutdown evidence and interrupted restart recovery](DOX.md#additive-shutdown-evidence-778)
- [Native SMTP deployment (#501 / #526)](DOX.md#native-smtp-deployment-501--526)
- [Native IMAP deployment (#202)](DOX.md#native-imap-deployment-202)
- [Mirror-agnostic image registry & release mirrors (#147)](DOX.md#mirror-agnostic-image-registry--release-mirrors-147)
- [OCI Compose deployment and recovery (#778)](DOX.md#oci-compose-deployment-and-recovery-778) and [resident preflight](oci/README.md#start-and-verify-the-resident-service)

## Verification

- Run `bash scripts/guards/check-deploy-doc-currency-selftest.sh` and `bash scripts/guards/check-deploy-doc-currency.sh` for [operator references](DOX.md#operator-references).
- `bash scripts/guards/check-upgrade-contracts.sh` and `--self-test`
- `bash deploy/scripts/test-package-upgrade.sh`
- `bash scripts/guards/check-installer-migration-order.sh`
- `bash deploy/scripts/test-livekit-render.sh`
- `python3 scripts/deploy/test-systemd-render.py`
- [Disposable guest verification](DOX.md#disposable-guest-verification)

## Child DOX Index

None.
