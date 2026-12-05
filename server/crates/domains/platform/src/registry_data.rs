// Re-export the canonical typed Admin surface switch registry (V311, ARCH-041)
// from `setjoin-schema` so `setjoin-platform`, `setjoin-boot`, and `setjoin-updater`
// share a single cycle-free source of truth.
#[allow(unused_imports)]
pub use setjoin_schema::feature_registry::{
    lookup, metadata, registry_digest_payload, Sidecar, SwitchCategory, SwitchMetadata,
    COMPILED_REGISTRY_DIGEST, DEFINITIONS, SWITCHES,
};
