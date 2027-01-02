// Shared OP HTTP harness; synthetic keys only.
use crate::common;
use crate::common::{
    factors,
    listener::{auth_server, Server},
};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check, harness::Db};
use std::sync::Arc;
pub(crate) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub(crate) type Err = Box<dyn std::error::Error + Send + Sync>;
type Reply = (u16, Value, String);
type Expected = (u16, Value, Value);
pub(crate) const ISSUER: &str = "https://auth.idfed1.test";

pub(crate) async fn gateway(auth: std::net::SocketAddr, public: bool) -> Server {
    let routes = setjoind::RouteTable::default().with(setjoind::oidc_namespace::Namespace);
    crate::common::listener::routed_gateway(auth, public, routes).await
}
pub(crate) async fn request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    payload: String,
    headers: &[(&str, &str)],
) -> Result<(u16, Value, String), Err> {
    let client: hyper_util::client::legacy::Client<_, setjoin_auth::Body> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("host", "auth.idfed1.test")
        .header("x-request-id", "auth-contract")
        .header("user-agent", "IDFED1 oracle");
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        req = req.header("content-type", "application/json");
    }
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = client.request(req.body(body(payload))?).await?;
    crate::common::http::receive(resp, method).await
}

pub(crate) fn corpus() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/identity-oidc")
}

/// The synthetic 2048-bit SPKI has a 33-byte RSA header and exponent 65537.
/// Derive the identifier and modulus from the independent public-key input.
pub(crate) fn public_key() -> Result<Value, Err> {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine,
    };
    use sha2::{Digest, Sha256};
    let pem = std::fs::read_to_string(corpus().join("op-public.pem"))?;
    let der = STANDARD.decode(
        pem.lines()
            .filter(|v| !v.starts_with('-'))
            .collect::<String>(),
    )?;
    if der.len() != 294
        || !der.starts_with(&[
            0x30, 0x82, 1, 0x22, 0x30, 0x0d, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 3,
            0x82, 1, 0x0f, 0, 0x30, 0x82, 1, 0x0a, 2, 0x82, 1, 1, 0,
        ])
        || !der.ends_with(&[2, 3, 1, 0, 1])
    {
        return Err("unexpected OP public-key fixture".into());
    }
    Ok(
        json!({"kid":URL_SAFE_NO_PAD.encode(Sha256::digest(&der)),"n":URL_SAFE_NO_PAD.encode(&der[33..289]),
        "e":"AQAB","use":"sig","kty":"RSA","alg":"RS256"}),
    )
}

#[path = "grants.rs"]
pub(crate) mod grants;
#[path = "tokens.rs"]
pub(crate) mod tokens;
