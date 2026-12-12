//! Loopback service provider for the public routes, live listener and COMMIT tests.
pub(crate) use crate::common;
pub(crate) use common::{factors::{problem,verify},listener::{auth_server,gateway,Server}};
pub(crate) use setjoin_conformance::check;
pub(crate) use serde_json::{json, Value};
pub(crate) use setjoin_auth::AuthServer;
pub(crate) use setjoin_conformance::harness::Db;
pub(crate) use std::sync::Arc;
pub(crate) use tokio::net::TcpListener;
pub(crate) static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[path="service.rs"]
pub(crate) mod service;
pub(crate) use service::{request,Err,Reply};
pub(crate) type Expected = (u16, Value, Value);
pub(crate) fn not_found()->Expected {
    (404,json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"}),json!("404 page not found\n"))
}

#[path="flows.rs"]
pub(crate) mod flows;
#[path="tracking.rs"]
pub(crate) mod tracking;
#[path="observation.rs"]
pub(crate) mod observation;
#[path="links.rs"]
pub(crate) mod links;
