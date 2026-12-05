//! Production LDAPS TLS configuration (#559, #750): delegates directly to
//! `setjoin_tls::reloading_server_config*` for centralized `aws-lc-rs` TLS
//! 1.2/1.3 cipher/curve/PQC policy and non-blocking PEM hot-reload.
use std::{path::Path, sync::Arc};
use tokio_rustls::rustls::ServerConfig;

/// Load a PEM certificate chain and private key with hot-reload support and
/// an explicit PQC toggle.
pub fn server_config_with_pqc(
    cert: &Path,
    key: &Path,
    pqc: bool,
) -> Result<Arc<ServerConfig>, String> {
    setjoin_tls::reloading_server_config_with_pqc(cert, key, pqc)
}

/// Load a PEM certificate chain and private key with hot-reload support,
/// honoring `TLS_PQC`.
pub fn server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    setjoin_tls::reloading_server_config(cert, key)
}
