//! Production TLS configuration (#345, #559, #750): delegates directly to
//! `setjoin_tls::reloading_server_config*` for centralized `aws-lc-rs`
//! cipher/curve/PQC policy and non-blocking PEM hot-reload across IMAPS and
//! STARTTLS.
use std::{path::Path, sync::Arc};
use tokio_rustls::rustls::ServerConfig;

/// Load one certificate chain and key into Setjoin's centralized TLS policy
/// with an explicit PQC toggle, backed by [`setjoin_tls::ReloadingPem`].
/// Errors name the failing file but never its content.
pub fn server_config_with_pqc(
    cert: &Path,
    key: &Path,
    pqc: bool,
) -> Result<Arc<ServerConfig>, String> {
    setjoin_tls::reloading_server_config_with_pqc(cert, key, pqc)
}

/// Load one certificate chain and key into Setjoin's centralized TLS policy
/// honoring `TLS_PQC`, backed by [`setjoin_tls::ReloadingPem`]. Errors name
/// the failing file but never its content.
pub fn server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    setjoin_tls::reloading_server_config(cert, key)
}
