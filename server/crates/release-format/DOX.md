# Release format (#357)

Shared, database-free manifest wire authority for the Rust publisher and the
updater (#358–#359). No runtime family dependencies. `Manifest` owns the frozen
Go v1 schema, validation, marshaling, canonical unsigned bytes and `sign_with`;
`TrustStore` enforces purpose-separated Ed25519 signatures, test-root policy,
freshness, metadata rollback/equivocation and caller-supplied threshold floors.
Production consumers must pass `MIN_VERIFICATION_THRESHOLD` (2). Test callers
may explicitly accept the unified fixture's single test key.

Signed bytes preserve Go struct field order, HTML/JavaScript escaping, nil vs
empty arrays and omitempty. Canonical bytes contain `"signatures":null` (the Go
field has no omitempty); manifest digest is SHA-256 of these canonical bytes.
`verify_artifact` streams and proves exact byte count plus SHA-256. Crypto uses
ring, never custom primitives. Documents are bounded at 1 MiB with strict fields.

`tests/goldens.rs` and `tests/policy.rs` verify unified canonical bytes,
Ed25519 signatures, whitespace and JSON field semantics, tampering, expiry,
thresholds and equivocation. Run `cargo test --locked -p setjoin-release-format
-- --test-threads=1`. The publisher and updater consume the same inputs under
`tests/fixtures/`. Keep the explicit negative cases for obsolete classes.

JSON fields match ASCII-insensitive keys and the legacy Unicode SimpleFold
equivalents for long-s and Kelvin. Reject duplicate exact keys before folding.
Case-distinct later scalars win, null leaves value fields unchanged and
case-distinct struct objects merge. Preserve the v1 wire format and compare
arbitrarily large numeric prerelease identifiers without saturating at u64.

#759 requires exactly one `setjoind` → `core_setjoind`, `mailctl` →
`core_mailctl` and `webmail` → `core_webmail` in the core cohort. Require one
recovery guide, SBOM and provenance document. Migrations and compatible sidecars
retain their own validation rules. Reject unknown artifact classes, obsolete
or mixed layouts, class/target disagreements and duplicate fixed targets.

Issue #147 adds backward-compatible optional manifest fields (`omitempty` when absent so existing Go goldens stay byte-identical):
- `not_after` (canonical UTC RFC 3339 seconds, validated `> published_at`): enforced in `TrustStore::verify_manifest` (`now <= not_after`) and `validate_manifest_freshness(manifest, now, installed, transition)` alongside anti-replay checks refusing manifests whose version or `published_at` is older than the installed release on `ReleaseTransition::Upgrade` (while `ReleaseTransition::Rollback` remains allowed).
- `images` (`Vec<ContainerImage>` with `id`, `reference`, optional `digest` validated as `sha256:<64-hex>`) plus `is_oci_digest`, `validate_registry_prefix`, and `rewrite_image_registry` which rewrite only the registry host/prefix while strictly requiring and preserving the immutable `@sha256:...` digest pin.
