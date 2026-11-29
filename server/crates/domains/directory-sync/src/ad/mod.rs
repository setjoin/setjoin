//! AD sync runtime (#381): wire client, normalized engine connector, worker
//! state and the route bodies of `admin.ADHandler`.
//!
//! Go's handler-built worker always runs the generation-fenced identity-source
//! pipeline (`SetIdentitySourceStore` binds `legacy:ad` to every worker), so the
//! legacy `ad/sync.go` upsert path is unreachable through the handler and is not
//! ported; the cursor is the source row's committed `{"usn":"<n>"}`.
pub mod client;
pub mod config;
pub use client::{
    escape_binary_filter, guid_from_string, guid_to_string, AdClient, AdUser, ClientConfig,
    NameServerResolver, SrvResolver, SystemResolver,
};
pub use config::{
    decode_prefixed_rows, decrypt_env_password, enabled_from_env, escape_like_prefix,
    load_env_codec_from_auth_db, read_prefixed_auth_db, resolve_ad_config, AdPasswordWriteback,
    AdWriteback, EnvConfig, ResolvedAdConfig,
};
