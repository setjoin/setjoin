//! Frozen tlsutil's TLS 1.2 suite/curve floor and crypto/tls' TLS 1.3 ordering.
use rustls::{
    crypto::{
        aws_lc_rs::{cipher_suite as cs, kx_group as kx},
        CryptoProvider,
    },
    CipherSuite,
};
/// Go's AES-GCM hardware predicate for the three release architectures.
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
pub(crate) fn provider(chacha: bool) -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx::X25519, kx::SECP256R1];
    provider.cipher_suites = if chacha {
        vec![
            cs::TLS13_CHACHA20_POLY1305_SHA256,
            cs::TLS13_AES_128_GCM_SHA256,
            cs::TLS13_AES_256_GCM_SHA384,
        ]
    } else {
        vec![
            cs::TLS13_AES_128_GCM_SHA256,
            cs::TLS13_AES_256_GCM_SHA384,
            cs::TLS13_CHACHA20_POLY1305_SHA256,
        ]
    };
    provider.cipher_suites.extend([
        cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ]);
    provider
}
pub(crate) fn client_prefers_aes(ciphers: &[CipherSuite]) -> bool {
    use CipherSuite::*;
    for cipher in ciphers {
        match cipher {
            TLS13_AES_128_GCM_SHA256
            | TLS13_AES_256_GCM_SHA384
            | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            | TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => return true,
            TLS13_CHACHA20_POLY1305_SHA256
            | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            | TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => return false,
            _ => {}
        }
    }
    false
}
