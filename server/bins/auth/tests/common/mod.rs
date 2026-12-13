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
    read_receipt_ids(c).await.unwrap()
}

async fn read_receipt_ids(
    c: &tokio_postgres::Client,
) -> Result<Vec<String>, tokio_postgres::Error> {
    c.query(
        "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F21' ORDER BY operation_id",
        &[],
    )
    .await?
    .iter()
    .map(|r| r.try_get(0))
    .collect()
}

// A fixture may start with historical rows. Ordinary commands must leave them
// untouched and cannot add rows, even when the client lost the COMMIT reply.
pub async fn check_receipts(
    c: &tokio_postgres::Client,
    before: &[String],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if read_receipt_ids(c).await? != before {
        return Err("unexpected change in authentication operation receipts".into());
    }
    Ok(())
}

pub async fn assert_receipts_unchanged(c: &tokio_postgres::Client, before: &[String]) {
    check_receipts(c, before).await.unwrap()
}

// Reverify the signed user and the durable revocation state on a clean pool.
// Read the live account through the app role with that same principal.
pub async fn active_session(
    pool: &setjoin_pg::AppPool,
    raw: &str,
    expected_user: i64,
) -> setjoin_authz::push::PushIdentity {
    let actor =
        setjoin_authz::push::authenticate_detailed(pool, &fixture_keyset(), "mailserver", raw)
            .await
            .expect("valid signed fixture access");
    assert_eq!(actor.user_id(), expected_user);
    assert!(!setjoin_authz::push::revocation(pool, &actor).await.unwrap());
    actor
}

pub async fn assert_disabled(
    c: &tokio_postgres::Client,
    pool: &setjoin_pg::AppPool,
    actor: &setjoin_authz::push::PushIdentity,
) {
    let db = setjoin_pg::AuthDb::app_only(pool.clone());
    let user = actor.user_id();
    let before = setjoin_identity::webauthn::factors_for_user(&db, user)
        .await
        .unwrap();
    assert_eq!(
        c.execute("UPDATE users SET enabled=false WHERE id=$1", &[&user])
            .await
            .unwrap(),
        1
    );
    let disabled = setjoin_identity::webauthn::factors_for_user(&db, user).await;
    assert_eq!(
        c.execute("UPDATE users SET enabled=true WHERE id=$1", &[&user])
            .await
            .unwrap(),
        1
    );
    assert!(
        disabled.is_err(),
        "disabled user retained access to factor state"
    );
    assert_eq!(
        setjoin_identity::webauthn::factors_for_user(&db, user)
            .await
            .unwrap(),
        before
    );
}

pub async fn assert_unavailable(
    response: hyper::Response<setjoin_auth::Body>,
    path: &str,
    detail: &str,
) -> String {
    use http_body_util::BodyExt;
    use setjoin_conformance::check;

    assert_eq!(response.status(), 503);
    check::header(response.headers(), "x-operation-id", None).unwrap();
    check::header(response.headers(), "set-cookie", None).unwrap();
    check::header(response.headers(), "location", None).unwrap();
    check::header(
        response.headers(),
        "content-type",
        Some("application/problem+json"),
    )
    .unwrap();
    check::header(response.headers(), "cache-control", Some("no-store")).unwrap();
    let raw = response.into_body().collect().await.unwrap().to_bytes();
    let expected = check::problem(503, path, detail);
    check::same(
        "lost commit refusal",
        &expected,
        &serde_json::from_slice(&raw).unwrap(),
    )
    .unwrap();
    String::from_utf8(raw.to_vec()).unwrap()
}
