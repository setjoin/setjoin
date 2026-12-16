//! Shared loopback harness for RP and lifecycle tests.
pub(crate) use crate::common;
pub(crate) use crate::common::listener::{Server,auth_server,gateway};
pub(crate) use http_body_util::BodyExt;
pub(crate) use hyper::Request;
pub(crate) use serde_json::{json,Value};
pub(crate) use setjoin_auth::{body,AuthServer,Config};
pub(crate) use setjoin_conformance::{check,harness::Db};
pub(crate) use std::sync::Arc;
pub(crate) use tokio::net::TcpListener;
pub(crate) use tokio::sync::oneshot;
pub(crate) static SERIAL:tokio::sync::Mutex<()>=tokio::sync::Mutex::const_new(());
pub(crate) type Err=Box<dyn std::error::Error+Send+Sync>;
pub(crate) type Reply=(u16,Value,String);
pub(crate) type Expected=(u16,Value,Value);

pub(crate) fn fixture()->Value{
 serde_json::from_str(include_str!("../../../../tests/conformance/identity-login/keys.json")).unwrap()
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
        .header("host","auth.idfed2.test")
        .header("x-request-id","auth-contract")
        .header("user-agent", "IDFED2 oracle");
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
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/identity-rp")
}

#[path="flows.rs"]
pub(crate) mod flows;

#[path="idp.rs"]
pub(crate) mod idp;

#[path="link.rs"]
pub(crate) mod link;

#[path="mux.rs"]
pub(crate) mod mux;

#[path="observation.rs"]
pub(crate) mod observation;

#[path="settlement.rs"]
pub(crate) mod settlement;
