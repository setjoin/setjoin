# Stage B release manifest guard

[`manifest::verify`](src/manifest.rs) checks a single package acquisition under
[ARCH-042](../../../docs/adr/ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md).
The [signed package contract](../../../docs/ref/TRANSACTIONAL_RELEASE.md) defines
`setjoin.package.v1`. The guard performs no I/O and grants no activation or runtime rights.

## Trust boundary

The host holds the installation lock and supplies independent production release keys,
the current UTC second, the authenticated tenant, owner, installation and generation,
and an authorized target version, architecture, channel and exact manifest SHA-256.
Load the durable high-water mark for that scope across both channels. A missing mark
cannot authorize an upgrade. Initial provisioning is separate.

Pass the original UTF-8 release.json bytes, detached release.json.sig and a complete
snapshot of regular payload files excluding release and advisory metadata. Two
distinct approved Ed25519 keys must authenticate the original bytes. Every supplied
signature must verify. Numeric `YYYY.M.P` ordering rejects downgrades, including
across channel changes. An equal version requires the identical manifest digest.
Inventory checks cover unique paths, modes, sizes, exact SHA-256, the V001 baseline
and forward migration records.

Community requires no entitlement. For Enterprise the host authenticates the signed
entitlement separately, checks ownership and version ranges, and supplies a scoped
grant for the exact version. Never construct a plan or grant from request fields.
Validity starts at `valid_from`, grace starts at `valid_until` and access ends at
`grace_until`. Expiry pauses new Enterprise artifacts and support only. Keep the
running release, mail, login, data access, export and restore available. Never delete
data or switch channels automatically.

Keep the [preflight](../../bins/mailctl/DOX.md#package-verification-and-schema-handoff-778)
for filesystem safety, executable identity, webmail, compiled schema and registry checks.
The host owns immutable staging and durable high-water updates under the same lock.

## Integration and verification

This source directory has no Cargo manifest or workspace registration in this checkout.
The module uses `base64`, `ring`, `serde` with derive, `sha2`, `setjoin-contracts` with
`json`, and `setjoin-schema`. [Unit tests](src/manifest/tests.rs) also use `serde_json`
and ephemeral Ed25519 key pairs. Run the module tests once the consuming package is wired.
