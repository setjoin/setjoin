//! Production TLS configuration (#345, #559, #750): centralized `aws-lc-rs`
//! cipher/curve/PQC policy from `setjoin_tls::standard_server_provider()`,
//! backed by [`setjoin_tls::ReloadingPem`] for non-blocking PEM hot-reload
//! across both implicit IMAPS and STARTTLS.
use std::{path::Path, sync::Arc};
use tokio_rustls::rustls::{
    version::{TLS12, TLS13},
    ServerConfig,
};

/// Load one certificate chain and key into Setjoin's centralized TLS policy
/// with an explicit PQC toggle, backed by [`setjoin_tls::ReloadingPem`].
/// Errors name the failing file but never its content.
pub fn server_config_with_pqc(
    cert: &Path,
    key: &Path,
    pqc: bool,
) -> Result<Arc<ServerConfig>, String> {
    let resolver = Arc::new(setjoin_tls::ReloadingPem::load(cert, key)?);
    let config =
        ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider_with_pqc(pqc))
            .with_protocol_versions(&[&TLS12, &TLS13])
            .map_err(|e| format!("TLS protocol versions: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
    Ok(Arc::new(config))
}

/// Load one certificate chain and key into Setjoin's centralized TLS policy
/// honoring `TLS_PQC`, backed by [`setjoin_tls::ReloadingPem`]. Errors name
/// the failing file but never its content.
pub fn server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    server_config_with_pqc(cert, key, setjoin_tls::pqc_enabled())
}
