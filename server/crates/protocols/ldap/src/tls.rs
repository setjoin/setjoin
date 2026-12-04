//! Production LDAPS TLS configuration (#559, #750): centralized `aws-lc-rs`
//! TLS 1.2/1.3 cipher/curve/PQC policy from `setjoin_tls`, backed by
//! [`setjoin_tls::ReloadingPem`] for non-blocking PEM hot-reload.
use std::{path::Path, sync::Arc};
use tokio_rustls::rustls::{
    version::{TLS12, TLS13},
    ServerConfig,
};

/// Load a PEM certificate chain and private key with hot-reload support and
/// an explicit PQC toggle.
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

/// Load a PEM certificate chain and private key with hot-reload support,
/// honoring `TLS_PQC`.
pub fn server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    server_config_with_pqc(cert, key, setjoin_tls::pqc_enabled())
}
