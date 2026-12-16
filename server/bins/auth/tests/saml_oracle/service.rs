//! Configuration and loopback requests shared by the SAML suites.
use crate::common;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, Config};

pub(crate) type Err = Box<dyn std::error::Error + Send + Sync>;

pub(crate) type Reply = (u16, Value, String);
pub(crate) async fn request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    payload: String,
    headers: &[(&str, &str)],
) -> Result<Reply, Err> {
    request_bytes(addr, method, path, payload.into_bytes(), headers).await
}

pub(crate) async fn request_bytes(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    payload: Vec<u8>,
    headers: &[(&str, &str)],
) -> Result<Reply, Err> {
    let client: hyper_util::client::legacy::Client<_, setjoin_auth::Body> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("host", "auth.idfed3.test")
        .header("x-request-id", "auth-contract")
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
    common::http::receive(resp, method).await
}

pub(crate) fn corpus() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/identity-saml")
}

pub const ENC: &str = "idfed3-test-encryption-key-at-least-32-bytes";
pub fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap()
}
pub fn config() -> Result<Config, Err> {
    let path = corpus();
    let fields = vec![
        ("SETJOIN_CONFIG", None),
        (
            "JWT_SECRET",
            Some(fixture()["secret"].as_str().unwrap().to_owned()),
        ),
        ("JWT_SIGNING_ALG", Some("ES256".into())),
        ("CRYPTO_ALGORITHM_PROFILE", Some("standard".into())),
        ("SAML_ENABLED", Some("true".into())),
        (
            "SAML_CERT_FILE",
            Some(path.join("sp-cert.pem").display().to_string()),
        ),
        (
            "SAML_KEY_FILE",
            Some(path.join("sp-key.pem").display().to_string()),
        ),
        ("DB_ENCRYPTION_KEY", Some(ENC.into())),
    ];
    let before: Vec<_> = fields
        .iter()
        .map(|(k, _)| (*k, std::env::var_os(k)))
        .collect();
    for (k, v) in &fields {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    let result = Config::from_env();
    for (k, v) in before {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    result.map_err(Into::into)
}
pub async fn access_age(
    c: &tokio_postgres::Client,
    user: i64,
    acr: &str,
    jti: &str,
    age: u64,
) -> Result<String, Err> {
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&user])
        .await?
        .get(0);
    let exec = setjoin_pg::AppPool::from_dsn(&std::env::var("DB_APP_DSN")?, 4).unwrap();
    let keys = setjoin_authz::signing_keys::KeySet::load(
        &exec,
        fixture()["secret"].as_str().unwrap().as_bytes(),
        setjoin_config_secret::CryptoProfile::Standard,
    )
    .await?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    keys.sign(&json!({"uid":user,"email":email,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-age,"nbf":now-age,"exp":now+3600,"jti":jti,"fam":"idfed3-family","acr":acr,"amr":["pwd","otp"]}).to_string()).map_err(Into::into)
}

pub async fn access(
    c: &tokio_postgres::Client,
    user: i64,
    acr: &str,
    jti: &str,
) -> Result<String, Err> {
    access_age(c, user, acr, jti, 60).await
}

pub async fn cleanup_identity(c: &tokio_postgres::Client, user: i64) -> Result<(), Err> {
    c.batch_execute(
        "BEGIN;ALTER TABLE identity_link_events DISABLE TRIGGER identity_link_events_append_only",
    )
    .await?;
    for sql in [
        "DELETE FROM identity_auth_shadow_link_evidence WHERE user_id=$1",
        "DELETE FROM identity_shadow_divergences WHERE user_id=$1",
        "DELETE FROM identity_read_cohort WHERE user_id=$1",
        "DELETE FROM identity_entitlement_grants WHERE user_id=$1",
        "DELETE FROM identity_attribute_authority WHERE user_id=$1",
        "DELETE FROM user_lifecycle_authorities WHERE user_id=$1",
        "DELETE FROM identity_link_events WHERE user_id=$1",
        "DELETE FROM user_identity_links WHERE user_id=$1",
    ] {
        c.execute(sql, &[&user]).await?;
    }
    c.batch_execute(
        "ALTER TABLE identity_link_events ENABLE TRIGGER identity_link_events_append_only;COMMIT",
    )
    .await?;
    Ok(())
}
