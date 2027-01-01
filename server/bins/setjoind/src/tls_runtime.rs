//! Native HTTPS listener and certificate expiry monitoring (#413, #560).
pub const CERT_MONITOR: &str = "cert-monitor";
pub const HTTP_TLS: &str = "http-tls";
pub const HTTP_H2C: &str = "http-h2c";

fn listed(get: &dyn Fn(&str) -> Option<String>, key: &str, name: &str) -> bool {
    get(key)
        .unwrap_or_default()
        .split(',')
        .any(|part| part.trim() == name)
}

use crate::cert_monitor::{CertMonitor, Certificate};
use setjoin_pg::cert_monitor::CertMonitorDatabase;
use std::{sync::Arc, time::Duration};
use tokio_rustls::rustls::{self, server::danger::ClientCertVerifier};
use tokio_util::sync::CancellationToken;

/// Owned TLS background worker lifetime. Explicit shutdown cancels and joins `CertMonitor`.
pub struct Running {
    stop: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<Result<(), String>>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.cancel();
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Running {
    pub async fn failed(&mut self) -> String {
        if self.tasks.is_empty() {
            return std::future::pending().await;
        }
        let (result, index, remaining) =
            futures_util::future::select_all(self.tasks.iter_mut()).await;
        drop(remaining);
        drop(self.tasks.swap_remove(index));
        match result {
            Ok(Err(error)) => error,
            Err(error) => error.to_string(),
            Ok(Ok(())) => "TLS worker ended unexpectedly".into(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_tasks_for_test(
        stop: CancellationToken,
        tasks: Vec<tokio::task::JoinHandle<Result<(), String>>>,
    ) -> Self {
        Self { stop, tasks }
    }

    pub async fn shutdown(mut self) -> Result<(), String> {
        self.stop.cancel();
        let mut failure = None;
        while let Some(task) = self.tasks.first_mut() {
            let result = tokio::time::timeout(Duration::from_secs(15), &mut *task).await;
            let error = match result {
                Ok(Ok(Ok(()))) => None,
                Ok(Ok(Err(error))) => Some(error),
                Ok(Err(error)) => Some(error.to_string()),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    Some("TLS worker shutdown timeout".into())
                }
            };
            drop(self.tasks.remove(0));
            if failure.is_none() {
                failure = error;
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// Start immediate + 24h certificate expiry monitoring over the live
/// `ReloadingPem`-backed TLS frontend.
pub async fn start(
    frontend: Arc<setjoin_tls::Frontend>,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Running, String> {
    let mut running = Running {
        stop: CancellationToken::new(),
        tasks: Vec::new(),
    };
    let monitor = listed(get, "RUST_WORKERS_ON", CERT_MONITOR);
    if !monitor {
        return Ok(running);
    }
    let request = get("DB_DSN")
        .filter(|s| !s.trim().is_empty())
        .ok_or("DB_DSN is required for TLS workers")?;
    let dsn = get("DB_WORKER_DSN")
        .filter(|s| !s.trim().is_empty() && s.trim() != request.trim())
        .ok_or("cert-monitor requires DB_WORKER_DSN distinct from DB_DSN")?;
    let monitor = CertMonitor::new(CertMonitorDatabase::new(&dsn).map_err(|e| e.to_string())?);
    let stop = running.stop.clone();
    running.tasks.push(tokio::spawn(async move {
        monitor
            .run_until(
                move || monitored_chain(&frontend),
                Duration::from_secs(86400),
                stop.cancelled_owned(),
            )
            .await;
        Ok(())
    }));
    Ok(running)
}

fn monitored_chain(frontend: &setjoin_tls::Frontend) -> Vec<Certificate> {
    frontend
        .served_chain()
        .iter()
        .filter_map(|der| {
            let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
            let not_after =
                jiff::Timestamp::from_second(cert.validity().not_after.timestamp()).ok()?;
            let common_name = cert
                .subject()
                .iter_common_name()
                .find_map(|cn| cn.as_str().ok())
                .unwrap_or_default()
                .to_owned();
            let dns_names = cert
                .subject_alternative_name()
                .ok()
                .flatten()
                .map(|san| {
                    san.value
                        .general_names
                        .iter()
                        .filter_map(|name| match name {
                            x509_parser::extensions::GeneralName::DNSName(name) => {
                                Some((*name).to_owned())
                            }
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(Certificate {
                not_after,
                common_name,
                dns_names,
            })
        })
        .collect()
}

/// Ensure the `https` socket-activated listener and `cert-monitor` worker are
/// wired unambiguously.
pub fn guard_activation(
    get: &dyn Fn(&str) -> Option<String>,
    has_https: bool,
) -> Result<(), String> {
    if has_https && !listed(get, "RUST_WORKERS_ON", HTTP_TLS) {
        return Err("the https descriptor requires RUST_WORKERS_ON=http-tls".into());
    }
    if listed(get, "RUST_WORKERS_ON", HTTP_TLS) && !has_https {
        return Err("http-tls requires the socket-activated descriptor named `https`".into());
    }
    if !has_https && listed(get, "RUST_WORKERS_ON", CERT_MONITOR) {
        return Err("TLS workers require the activated https listener".into());
    }
    Ok(())
}

/// Optional HTTP mTLS client certificate verifier (VerifyClientCertIfGiven).
/// Only the configured enterprise CA can authorize a presented certificate.
pub async fn client_verifier(
    exec: Option<&setjoin_pg::AppPool>,
) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let Some(exec) = exec else {
        return Ok(Arc::new(NoClientRoots));
    };
    let raw = exec
        .run_public_read_pipelined(
            "SELECT config_json::text FROM auth_methods WHERE enabled AND slug='certificate' ORDER BY priority",
            &[],
        )
        .await
        .ok()
        .and_then(|rows| rows.first()?.try_get::<_, String>(0).ok());
    Ok(verifier_for_method(raw.as_deref()).await)
}

async fn verifier_for_method(raw: Option<&str>) -> Arc<dyn ClientCertVerifier> {
    load_client_verifier(raw)
        .await
        .unwrap_or_else(|| Arc::new(NoClientRoots))
}

async fn load_client_verifier(raw: Option<&str>) -> Option<Arc<dyn ClientCertVerifier>> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, CertificateRevocationListDer};

    #[derive(serde::Deserialize)]
    struct CertificateMethod {
        ca_bundle_path: String,
        #[serde(default)]
        crl_paths: Vec<String>,
    }
    let method: CertificateMethod = serde_json::from_str(raw?).ok()?;
    let pem = tokio::fs::read(method.ca_bundle_path).await.ok()?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.ok()?;
        if !setjoin_mail_security::certificate::accepts_der(cert.as_ref()) {
            return None;
        }
        roots.add(cert).ok()?;
    }
    if roots.is_empty() {
        return None;
    }
    let mut crls = Vec::new();
    for path in method.crl_paths {
        let der = tokio::fs::read(path).await.ok()?;
        let (remaining, _) = x509_parser::parse_x509_crl(&der).ok()?;
        if !remaining.is_empty() {
            return None;
        }
        crls.push(CertificateRevocationListDer::from(der));
    }
    rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        setjoin_tls::standard_server_provider(),
    )
    .with_crls(crls)
    .allow_unauthenticated()
    .build()
    .ok()
}

/// Empty trust is a rejection policy, never a cryptographic verifier. No path
/// returns a verification assertion or performs any signature operation.
#[derive(Debug)]
struct NoClientRoots;
impl tokio_rustls::rustls::server::danger::ClientCertVerifier for NoClientRoots {
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn root_hint_subjects(&self) -> &[tokio_rustls::rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _leaf: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _chain: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::server::danger::ClientCertVerified, tokio_rustls::rustls::Error>
    {
        Err(tokio_rustls::rustls::Error::InvalidCertificate(
            tokio_rustls::rustls::CertificateError::UnknownIssuer,
        ))
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _signature: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Err(tokio_rustls::rustls::Error::InvalidCertificate(
            tokio_rustls::rustls::CertificateError::UnknownIssuer,
        ))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        signature: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        self.verify_tls12_signature(message, cert, signature)
    }
    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        setjoin_tls::signature_verification_algorithms().supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{date_time_ymd, CertificateParams, KeyPair};
    use rustls::pki_types::{CertificateDer, UnixTime};

    #[tokio::test]
    async fn shutdown_joins_remaining_workers_and_returns_the_first_error() {
        let stop = CancellationToken::new();
        let cancelled = stop.clone();
        let (finished, mut completion) = tokio::sync::oneshot::channel();
        let first = tokio::spawn(async { Err("first".to_owned()) });
        let second = tokio::spawn(async move {
            cancelled.cancelled().await;
            tokio::task::yield_now().await;
            assert!(finished.send(()).is_ok());
            Err("second".to_owned())
        });
        let running = Running::from_tasks_for_test(stop, vec![first, second]);
        assert_eq!(running.shutdown().await, Err("first".to_owned()));
        assert_eq!(completion.try_recv(), Ok(()));
    }

    fn verification_time() -> UnixTime {
        // 2025-01-01, inside the test CRL's validity window.
        UnixTime::since_unix_epoch(Duration::from_secs(1_735_689_600))
    }

    fn assert_no_client_roots(verifier: &dyn ClientCertVerifier) {
        assert!(!verifier.client_auth_mandatory());
        assert!(verifier.root_hint_subjects().is_empty());
        // A WebPKI verifier with hidden system roots would try to decode the leaf.
        let leaf = CertificateDer::from(vec![0]);
        assert!(matches!(
            verifier.verify_client_cert(&leaf, &[], verification_time()),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            ))
        ));
    }

    #[tokio::test]
    async fn missing_or_invalid_client_trust_rejects_presented_certificates() {
        assert_no_client_roots(client_verifier(None).await.unwrap().as_ref());
        for raw in [
            None,
            Some("{"),
            Some("{}"),
            Some(r#"{"ca_bundle_path":""}"#),
        ] {
            assert_no_client_roots(verifier_for_method(raw).await.as_ref());
        }
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let crl = dir.path().join("issuer.crl");
        let raw = serde_json::json!({"ca_bundle_path": ca}).to_string();
        assert_no_client_roots(verifier_for_method(Some(&raw)).await.as_ref());
        std::fs::write(&ca, b"").unwrap();
        assert_no_client_roots(verifier_for_method(Some(&raw)).await.as_ref());

        let cert = CertificateParams::default()
            .self_signed(&KeyPair::generate().unwrap())
            .unwrap();
        std::fs::write(&ca, cert.pem()).unwrap();
        assert!(!verifier_for_method(Some(&raw))
            .await
            .root_hint_subjects()
            .is_empty());
        let raw = serde_json::json!({"ca_bundle_path": ca, "crl_paths": [crl]}).to_string();
        assert_no_client_roots(verifier_for_method(Some(&raw)).await.as_ref());
        std::fs::write(&crl, b"invalid DER").unwrap();
        assert_no_client_roots(verifier_for_method(Some(&raw)).await.as_ref());
    }

    #[tokio::test]
    async fn configured_crl_revokes_only_the_listed_client() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let crl = dir.path().join("issuer.crl");
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test client CA");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        std::fs::write(&ca, params.self_signed(&key).unwrap().pem()).unwrap();
        let issuer = rcgen::Issuer::new(params, key);
        let client = |serial: u64| {
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Test client");
            params.serial_number = Some(serial.into());
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            params
                .signed_by(&KeyPair::generate().unwrap(), &issuer)
                .unwrap()
        };
        let revoked = client(1);
        let current = client(2);
        let list = rcgen::CertificateRevocationListParams {
            this_update: date_time_ymd(2024, 1, 1),
            next_update: date_time_ymd(2026, 1, 1),
            crl_number: 1_u64.into(),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: 1_u64.into(),
                revocation_time: date_time_ymd(2024, 1, 1),
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap();
        std::fs::write(&crl, list.der()).unwrap();
        let raw = serde_json::json!({"ca_bundle_path": ca, "crl_paths": [crl]}).to_string();
        let verifier = verifier_for_method(Some(&raw)).await;
        assert!(!verifier.client_auth_mandatory());
        let verify = |cert: &rcgen::Certificate| {
            verifier.verify_client_cert(cert.der(), &[], verification_time())
        };
        assert!(verify(&current).is_ok());
        assert!(matches!(
            verify(&revoked),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Revoked
            ))
        ));

        let missing = dir.path().join("missing.crl");
        let raw = serde_json::json!({"ca_bundle_path": ca, "crl_paths": [crl, missing]});
        assert_no_client_roots(verifier_for_method(Some(&raw.to_string())).await.as_ref());
    }
}
