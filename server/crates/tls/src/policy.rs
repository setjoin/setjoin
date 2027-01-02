//! Centralized `aws-lc-rs` TLS policy: hybrid PQC key exchange (`TLS_PQC`),
//! TLS 1.2 suite/curve floor, and TLS 1.3 cipher ordering.
use rustls::{
    crypto::{
        aws_lc_rs::{cipher_suite as cs, kx_group as kx},
        CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms,
    },
    version::{TLS12, TLS13},
    CipherSuite, ServerConfig, SupportedCipherSuite,
};
use std::{
    path::Path,
    sync::{Arc, Once},
};
/// AES-GCM hardware detection for the three release architectures.
pub fn aes_gcm_hardware() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Evaluate whether hybrid post-quantum TLS key exchange is enabled from an
/// environment lookup closure (`TLS_PQC`). Defaults to `true`; `"0"` or
/// `"false"` (case-insensitive after trimming) disables PQC; `""`, `"1"`, and
/// `"true"` enable it; unrecognized non-empty values log a warning to stderr
/// and default to enabled.
pub fn pqc_enabled_from(get: &dyn Fn(&str) -> Option<String>) -> bool {
    let Some(raw) = get("TLS_PQC") else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "0" | "false" => false,
        "1" | "true" => true,
        _ => {
            eprintln!(
                "setjoin-tls: unrecognized TLS_PQC value {trimmed:?}; defaulting to enabled (set 0 or false to disable)"
            );
            true
        }
    }
}

/// Evaluate whether hybrid post-quantum TLS key exchange is enabled from
/// process environment variable `TLS_PQC` (defaults to `true`).
pub fn pqc_enabled() -> bool {
    pqc_enabled_from(&|key| std::env::var(key).ok())
}
fn kx_groups(pqc: bool) -> Vec<&'static dyn SupportedKxGroup> {
    if pqc {
        vec![kx::X25519MLKEM768, kx::SECP384R1, kx::X25519, kx::SECP256R1]
    } else {
        vec![kx::SECP384R1, kx::X25519, kx::SECP256R1]
    }
}

fn tls13_suites(chacha: bool) -> Vec<SupportedCipherSuite> {
    if chacha {
        vec![
            cs::TLS13_CHACHA20_POLY1305_SHA256,
            cs::TLS13_AES_256_GCM_SHA384,
            cs::TLS13_AES_128_GCM_SHA256,
        ]
    } else {
        vec![
            cs::TLS13_AES_256_GCM_SHA384,
            cs::TLS13_AES_128_GCM_SHA256,
            cs::TLS13_CHACHA20_POLY1305_SHA256,
        ]
    }
}

pub(crate) fn base_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

fn client_provider_raw(pqc: bool) -> CryptoProvider {
    let mut provider = base_provider();
    provider.kx_groups = kx_groups(pqc);
    provider
}

/// Build the server `CryptoProvider` enforcing Setjoin's cipher suite policy
/// (TLS 1.3 ordered by `chacha`, plus strictly the four TLS 1.2 ECDHE-AES-GCM
/// suites). Both versions prefer AES-256 over AES-128. Rustls selects the
/// first compatible group in the client's supported_groups list. Disabling
/// `pqc` removes only `X25519MLKEM768`.
pub fn server_provider_with_pqc(chacha: bool, pqc: bool) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups(pqc);
    provider.cipher_suites = tls13_suites(chacha);
    provider.cipher_suites.extend([
        cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ]);
    Arc::new(provider)
}

/// Build the server `CryptoProvider` using `TLS_PQC` from process environment.
pub fn server_provider(chacha: bool) -> Arc<CryptoProvider> {
    server_provider_with_pqc(chacha, pqc_enabled())
}

/// Build the standard listener `CryptoProvider` with explicit PQC toggle and
/// host hardware AES-GCM cipher ordering.
pub fn standard_server_provider_with_pqc(pqc: bool) -> Arc<CryptoProvider> {
    server_provider_with_pqc(!aes_gcm_hardware(), pqc)
}

/// Build the standard listener `CryptoProvider` honoring `TLS_PQC` and host
/// hardware AES-GCM cipher ordering.
pub fn standard_server_provider() -> Arc<CryptoProvider> {
    standard_server_provider_with_pqc(pqc_enabled())
}

/// Build the Federation TLS 1.3-only `CryptoProvider` with explicit PQC toggle.
pub fn federation_provider_with_pqc(pqc: bool) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups(pqc);
    provider.cipher_suites = tls13_suites(!aes_gcm_hardware());
    Arc::new(provider)
}

/// Build the Federation TLS 1.3-only `CryptoProvider` honoring `TLS_PQC`.
pub fn federation_provider() -> Arc<CryptoProvider> {
    federation_provider_with_pqc(pqc_enabled())
}

/// Build the hybrid post-quantum client `CryptoProvider` offering
/// `[X25519MLKEM768, secp384r1, X25519, secp256r1]`.
pub fn hybrid_client_provider() -> Arc<CryptoProvider> {
    Arc::new(client_provider_raw(true))
}

/// Build the classical-only client `CryptoProvider` offering
/// `[secp384r1, X25519, secp256r1]`.
pub fn classical_client_provider() -> Arc<CryptoProvider> {
    Arc::new(client_provider_raw(false))
}

/// Build the client `CryptoProvider` with explicit PQC toggle.
pub fn client_provider_with_pqc(pqc: bool) -> Arc<CryptoProvider> {
    if pqc {
        hybrid_client_provider()
    } else {
        classical_client_provider()
    }
}

/// Build the client `CryptoProvider` honoring `TLS_PQC`.
pub fn client_provider() -> Arc<CryptoProvider> {
    client_provider_with_pqc(pqc_enabled())
}

/// Build a hot-reloading `ServerConfig` backed by [`crate::ReloadingPem`]
/// and Setjoin's centralized standard listener policy with explicit PQC toggle
/// so callers such as HTTP/ALPN listeners can customize ALPN before wrapping
/// in `Arc`.
pub fn reloading_server_config_raw(
    cert: &Path,
    key: &Path,
    pqc: bool,
) -> Result<ServerConfig, String> {
    let resolver = Arc::new(crate::ReloadingPem::load(cert, key)?);
    let mut config = ServerConfig::builder_with_provider(standard_server_provider_with_pqc(pqc))
        .with_protocol_versions(&[&TLS12, &TLS13])
        .map_err(|e| format!("TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.ignore_client_order = true;
    config.send_tls13_tickets = 1;
    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().map_err(|e| e.to_string())?;
    Ok(config)
}

/// Build a hot-reloading `ServerConfig` backed by [`crate::ReloadingPem`]
/// and Setjoin's centralized standard listener policy with explicit PQC toggle.
pub fn reloading_server_config_with_pqc(
    cert: &Path,
    key: &Path,
    pqc: bool,
) -> Result<Arc<ServerConfig>, String> {
    reloading_server_config_raw(cert, key, pqc).map(Arc::new)
}

/// Build a hot-reloading `ServerConfig` backed by [`crate::ReloadingPem`]
/// and Setjoin's centralized standard listener policy honoring `TLS_PQC`.
pub fn reloading_server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    reloading_server_config_with_pqc(cert, key, pqc_enabled())
}

/// Supported WebPKI certificate signature verification algorithms from
/// `aws-lc-rs`.
pub fn signature_verification_algorithms() -> WebPkiSupportedAlgorithms {
    base_provider().signature_verification_algorithms
}

/// Idempotently install the centralized `aws-lc-rs` `CryptoProvider` as the
/// process default for callers such as `reqwest`.
pub fn install_default_provider() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let _ = client_provider_raw(pqc_enabled()).install_default();
    });
}
pub(crate) fn client_prefers_aes(ciphers: &[CipherSuite]) -> bool {
    use CipherSuite::*;
    for cipher in ciphers {
        match cipher {
            TLS13_AES_128_GCM_SHA256 | TLS13_AES_256_GCM_SHA384 => return true,
            TLS13_CHACHA20_POLY1305_SHA256 => return false,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::client_prefers_aes;
    use rustls::CipherSuite::*;

    #[test]
    fn tls12_suites_do_not_override_tls13_cipher_preference() {
        assert!(client_prefers_aes(&[
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS13_AES_256_GCM_SHA384,
            TLS13_CHACHA20_POLY1305_SHA256,
        ]));
        assert!(!client_prefers_aes(&[
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            TLS13_CHACHA20_POLY1305_SHA256,
            TLS13_AES_128_GCM_SHA256,
        ]));
    }
}
