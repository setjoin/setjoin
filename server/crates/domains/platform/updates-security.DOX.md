# Deploy wizard and airgap security fixes (#542)

See [Platform](DOX.md) for the gateway and store contracts. Check the
owner-approved fixes of 2026-11-05 with `setjoind` target
`suite_serial_platform`, including [secfix11](../../../bins/setjoind/tests/secfix11.rs).

- Require an organization-wide `system.upgrade` grant for deploy start,
  cancel and status and for airgap upload. A scoped grant receives 403
  and a `console.denied` audit. Verify denials using a separate authorized
  probe. Storage status, DR scans and migration reads require an
  organization-wide grant as well as the Mail console gate.
- Read one deployment object up to 1 MiB. A larger request returns
  400 `invalid JSON body`. Validate hostnames, IPv4, bracketed IPv6,
  optional ports and POSIX usernames. Quote hosts in generated commands.
  Accept inline key material only. Limit each SSH output stream to 256 KiB
  while reading and the displayed prefix to 4096 bytes.
- V280 stores unresolved remote command termination in the singleton
  `deploy_remote_fence` row. Restore it at startup. An unreadable table
  fails closed. If persistence fails, retain the in-process fence, log
  the failure and retry persistence before admitting another run.
  After resolving the remote state, the table owner can clear the fence.
  App and worker roles cannot delete it. The next start sees the change.
- Authenticate client targets against the configured `OFFLINE_UPDATE_TRUST_ROOTS`
  file, default `/etc/setjoin/offline-update-roots.json`. Check root schema 1,
  purpose `offline-update`, key IDs and the Ed25519 or ML-DSA-65 key selected
  by the [target format](operations.DOX.md#airgap-updates-455). Reject test
  roots, other purposes and mismatched algorithms. Verify signed size,
  digest and expiry before publication in `/var/lib/setjoin/updates`.
- Persist the per-slug rollback floor atomically in `<store dir>.floor`
  before exposing an upload. On startup use the maximum of the durable
  floor and surviving sidecars. Pruning never lowers it. Disable the
  store if the floor is unreadable.

[Deployment tests](../../../bins/setjoind/tests/platform_deploy.rs)
check step persistence as `done`, authentication, remote failures,
invalid UTF-8 and redaction. Verify that database hosts exclude their
ports and standby checks use the corresponding credentials. The
[airgap cases](../../../bins/setjoind/tests/platform_airgap.rs) check
backslash rejection and recovery of the previous bundle on a failed
publish.
Cases that run the wizard delete `deploy_remote_fence` before and after (the fence is durable).
