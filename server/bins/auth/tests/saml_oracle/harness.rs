//! Loopback service provider for the public routes, live listener and COMMIT tests.
pub(crate) use crate::common;
pub(crate) use common::{factors::{problem,verify},listener::{auth_server,gateway,Server}};
pub(crate) use setjoin_conformance::check;
pub(crate) use hyper::Request;
pub(crate) use serde_json::{json, Value};
pub(crate) use setjoin_auth::{body, AuthServer, Config};
pub(crate) use setjoin_conformance::harness::Db;
pub(crate) use std::sync::Arc;
pub(crate) use tokio::net::TcpListener;
pub(crate) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub(crate) type Err = Box<dyn std::error::Error + Send + Sync>;

pub(crate) type Reply = (u16, Value, String);
pub(crate) type Expected = (u16, Value, Value);
pub(crate) fn not_found()->Expected {
    (404,json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"}),json!("404 page not found\n"))
}

pub(crate) async fn request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    payload: String,
    headers: &[(&str, &str)],
) -> Result<Reply, Err> {
    let client: hyper_util::client::legacy::Client<_, setjoin_auth::Body> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("host", "auth.idfed3.test")
        .header("x-request-id","auth-contract")
        .header("user-agent", "IDFED3 oracle");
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
    common::http::receive(resp,method).await
}

pub(crate) fn corpus() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/identity-saml")
}

#[path="flows.rs"]
pub(crate) mod flows;
#[path="tracking.rs"]
pub(crate) mod tracking;
#[path="observation.rs"]
pub(crate) mod observation;
#[path="links.rs"]
pub(crate) mod links;
