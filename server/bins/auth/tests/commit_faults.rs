//! Authentication is user-scoped, including people without a mailbox. A lost
//! COMMIT never releases bearer credentials; lookup requires current password proof.
use crate::common;
use crate::webauthn_commit as commit;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{fixture, harness::Db};
struct Wire(tokio::task::JoinHandle<std::io::Result<commit::CommitCut>>);
impl Drop for Wire {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn check(cut: commit::CommitCut) {
    let db = Db::for_case("IDLOGIN1-commit").unwrap();
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let receipt_ids = common::receipt_ids(&c).await;
    let actor = fixture::account(&c, "idlogin1-fault").await.unwrap();
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true WHERE id=$2",
        &[&bcrypt::hash("Password1!", 4).unwrap(), &actor.user],
    )
    .await
    .unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&actor.user])
        .await
        .unwrap()
        .get(0);
    let old = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",&[]).await.unwrap();
    let worker_base = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| db.dsn.clone());
    let app_base = db.app.as_deref().unwrap_or(&db.dsn);
    let (dsn, task) =
        commit::multiplex_commit_cut_proxy(&worker_base, cut, "rust_identity_login_mint").await;
    let mut wire = Wire(task);
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let exec = setjoin_pg::AppPool::from_dsn(app_base, 1).unwrap();
    let mut cfg = Config::for_secret(f["secret"].as_str().unwrap().into());
    cfg.worker_dsn = Some(dsn);
    let server = AuthServer::load(exec, cfg)
        .await
        .unwrap()
        .with_threat_gate(&db.dsn)
        .await
        .unwrap();
    let response = server
        .handle(
            Request::post("/auth/login")
                .body(body(
                    json!({"email":email,"password":"Password1!"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
    let raw = common::assert_unavailable(
        response,
        "/auth/login",
        "Token issuance outcome unavailable.",
    )
    .await;
    drop(server);
    let observed = tokio::time::timeout(std::time::Duration::from_secs(10), &mut wire.0)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        observed, cut,
        "fault did not reach the intended COMMIT boundary"
    );
    let fresh = db.connect().await.unwrap();
    assert_eq!(common::receipt_ids(&fresh).await, receipt_ids);
    let families = fresh
        .query(
            "SELECT family_id::text FROM oauth_tokens WHERE user_id=$1",
            &[&actor.user],
        )
        .await
        .unwrap();
    let committed = cut == commit::CommitCut::AfterCommit;
    assert_eq!(families.len(), usize::from(committed));
    assert!(!raw.contains("access_token") && !raw.contains("refresh_token"));
    // This identifier comes from durable login state, never the failed response.
    let family = families
        .first()
        .map(|row| row.get::<_, String>(0))
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    assert_eq!(uuid::Uuid::parse_str(&family).unwrap().get_version_num(), 4);
    assert!(!raw.contains(&family));
    let clean_app = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).unwrap();
    let clean_worker = setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2).unwrap();
    let clean = setjoin_pg::AuthDb::from_pools(clean_app, clean_worker);
    let proof = setjoin_identity::login::verify(
        &clean,
        &email,
        "Password1!",
        setjoin_config_secret::CryptoProfile::Standard,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        setjoin_identity::login::lookup_mint(&clean, &proof, &family)
            .await
            .unwrap(),
        committed
    );
    c.execute(
        "UPDATE users SET password_hash=$1 WHERE id=$2",
        &[&bcrypt::hash("Changed1!", 4).unwrap(), &actor.user],
    )
    .await
    .unwrap();
    assert!(
        !setjoin_identity::login::lookup_mint(&clean, &proof, &family)
            .await
            .unwrap(),
        "old password proof could still access the mint after credential replacement"
    );
    assert_eq!(common::receipt_ids(&fresh).await, receipt_ids);
    c.execute("DELETE FROM auth_event_log WHERE email=$1", &[&email])
        .await
        .unwrap();
    fixture::remove(&c, &actor).await.unwrap();
    if let Some(v) = old {
        c.execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.rate_limit'",
            &[&v],
        )
        .await
        .unwrap();
    } else {
        c.execute(
            "DELETE FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await
        .unwrap();
    }
}
#[tokio::test]
async fn lost_commit_before_write_has_no_credentials_and_lookup_is_absent() {
    check(commit::CommitCut::BeforeCommit).await;
}
#[tokio::test]
async fn lost_commit_after_write_has_no_credentials_and_lookup_finds_one_anchor() {
    check(commit::CommitCut::AfterCommit).await;
}
