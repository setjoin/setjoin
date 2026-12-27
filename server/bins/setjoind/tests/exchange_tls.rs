//! Local certificate pair for Exchange listener tests.
#![forbid(unsafe_code)]

use std::sync::Arc;

pub fn frontend() -> (Arc<setjoin_tls::Frontend>, reqwest::Certificate) {
    setjoin_tls::install_default_provider();
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("TLS_CERT"), pair.cert.pem()).unwrap();
    std::fs::write(dir.path().join("TLS_KEY"), pair.signing_key.serialize_pem()).unwrap();
    let frontend = setjoin_tls::Frontend::from_env(&|name| match name {
        "TLS_CERT" | "TLS_KEY" => Some(dir.path().join(name).display().to_string()),
        _ => None,
    })
    .unwrap()
    .unwrap();
    let root = reqwest::Certificate::from_der(pair.cert.der().as_ref()).unwrap();
    (frontend, root)
}
