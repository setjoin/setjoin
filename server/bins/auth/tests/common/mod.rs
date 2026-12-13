//! Use the same synthetic signing key for every fresh test account.
//! Caller holds the family owner-connection advisory lock for the whole case.
pub mod dpop;
pub mod factors;
pub mod http;
pub mod listener;
pub mod oidc;
pub use setjoin_conformance::identity::signing_key;

#[allow(dead_code)]
pub fn fixture_keyset() -> setjoin_authz::signing_keys::KeySet {
    let f: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let raw = f["envelope"].as_str().unwrap();
    let envelope: Vec<u8> = (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect();
    setjoin_authz::signing_keys::KeySet::from_sealed(
        f["kid"].as_str().unwrap(),
        &envelope,
        f["secret"].as_str().unwrap().as_bytes(),
    )
    .expect("fixture ES256 KeySet")
}

#[allow(dead_code)]
pub fn sign_es256_fixture(claims_json: &str) -> String {
    fixture_keyset().sign(claims_json).expect("ES256 sign")
}

pub async fn receipt_ids(c: &tokio_postgres::Client) -> Vec<String> {
    c.query(
        "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F21'",
        &[],
    )
    .await
    .unwrap()
    .iter()
    .map(|r| r.get(0))
    .collect()
}
pub async fn restore_receipts(c: &tokio_postgres::Client, before: &[String]) {
    c.execute("DELETE FROM rust_operation_receipts WHERE family='F21' AND operation_id::text<>ALL($1::text[])",&[&before]).await.unwrap();
}
