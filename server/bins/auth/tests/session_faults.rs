use crate::common;
use crate::wire;
use http_body_util::BodyExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check,fixture, harness::Db};
struct Wire(tokio::task::JoinHandle<std::io::Result<wire::Cut>>);
impl Drop for Wire {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn refresh(cut: wire::Cut) {
    let db = Db::for_case("IDLOGIN2-refresh-commit").unwrap();
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let receipts = common::receipt_ids(&c).await;
    let a = fixture::account(&c, "idlogin2-commit").await.unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true WHERE id=$2",
        &[&bcrypt::hash("Password1!", 4).unwrap(), &a.user],
    )
    .await
    .unwrap();
    let flags:String=c.query_one("SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM feature_toggles t WHERE key='feature.rate_limit'",&[]).await.unwrap().get(0);
    c.batch_execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false").await.unwrap();
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let clean = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let server = AuthServer::load(
        clean,
        Config::for_secret(f["secret"].as_str().unwrap().into()),
    )
    .await
    .unwrap()
    .with_threat_gate(db.worker_dsn())
    .await
    .unwrap();
    let resp = server
        .handle(
            Request::post("/auth/login")
                .body(body(
                    json!({"email":email,"password":"Password1!"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(resp.status(), 200);
    let login: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    drop(server);
    c.execute("DELETE FROM auth_event_log WHERE user_id=$1", &[&a.user])
        .await
        .unwrap();
    let app_base=db.app_dsn();
    let (dsn,task,active)=wire::armable(db.worker_dsn(),cut,2).await;
    let mut wire=Wire(task);
        let exec = setjoin_pg::AppPool::from_dsn(app_base, 4).unwrap();
        let mut cfg = Config::for_secret(f["secret"].as_str().unwrap().into());
        cfg.worker_dsn = Some(dsn);
        let server = AuthServer::load(exec, cfg)
            .await
            .unwrap()
            .with_threat_gate(db.worker_dsn())
            .await
            .unwrap();
        active.store(true, std::sync::atomic::Ordering::SeqCst);
        let response = server
            .handle(
                Request::post("/auth/refresh")
                    .body(body(
                        json!({"refresh_token":login["refresh_token"]}).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
    let resp=response;
    let status=resp.status();
    check::header(resp.headers(),"content-type",Some("application/problem+json")).unwrap();
    check::header(resp.headers(),"cache-control",Some("no-store")).unwrap();
    let operation = resp.headers().get("x-operation-id").cloned();
    let cookie = resp.headers().contains_key("set-cookie");
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    drop(server);
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(10), &mut wire.0)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        cut
    );
    // ARCH-042 §4: the signed refresh family and parent hash bind the actual
    // rotation. Inspect them through a fresh client after the wire cut.
    let refresh = login["refresh_token"].as_str().unwrap();
    let keys = common::fixture_keyset();
    let proof =
        setjoin_identity::session::Session::verify(refresh, Some(&keys), None, "mailserver")
            .unwrap();
    assert_eq!(proof.user(), a.user);
    let fresh = db.connect().await.unwrap();
    let anchors = fresh
        .query_one(
            "SELECT count(*),
                count(*) FILTER (WHERE token_hash=sha256(convert_to($3,'UTF8'))
                    AND family_id::text=$2 AND token_type='refresh' AND revoked_at IS NULL
                    AND (rotated_at IS NOT NULL)=$4),
                count(*) FILTER (WHERE previous_token_hash=sha256(convert_to($3,'UTF8'))
                    AND family_id::text=$2 AND token_type='refresh' AND revoked_at IS NULL
                    AND rotated_at IS NULL)
           FROM oauth_tokens WHERE user_id=$1",
            &[
                &proof.user(),
                &proof.text("fam"),
                &refresh,
                &(cut == wire::Cut::After),
            ],
        )
        .await
        .unwrap();
    let rows: i64 = anchors.get(0);
    assert_eq!(anchors.get::<_, i64>(1), 1);
    assert_eq!(anchors.get::<_, i64>(2), i64::from(cut == wire::Cut::After));
    let audit:i64=fresh.query_one("SELECT count(*) FROM auth_event_log WHERE user_id=$1 AND event='login' AND provider='jwt'",&[&a.user]).await.unwrap().get(0);
    let after_receipts = common::receipt_ids(&fresh).await;
    c.execute("DELETE FROM auth_event_log WHERE user_id=$1", &[&a.user])
        .await
        .unwrap();
    fixture::remove(&c, &a).await.unwrap();
    c.batch_execute("DELETE FROM feature_toggles WHERE key='feature.rate_limit'")
        .await
        .unwrap();
    c.execute("INSERT INTO feature_toggles SELECT * FROM jsonb_populate_recordset(NULL::feature_toggles,$1::text::jsonb)",&[&flags]).await.unwrap();
    let raw = std::str::from_utf8(&raw).unwrap();
    assert!(!raw.contains("access_token") && !raw.contains("refresh_token"));
    assert_eq!(status,401);
    check::same("refresh commit refusal",&check::problem(401,"/auth/refresh","invalid or revoked refresh token"),&serde_json::from_str(raw).unwrap()).unwrap();
    assert!(operation.is_none());
    assert_eq!(receipts, after_receipts);
    assert!(!cookie);
    assert_eq!(rows, if cut == wire::Cut::After { 2 } else { 1 });
    assert_eq!(audit,1,"the independent auth event precedes COMMIT, including a lost acknowledgement");
}
#[tokio::test]
async fn refresh_lost_commit_before_never_releases_credentials() {
    refresh(wire::Cut::Before).await;
}
#[tokio::test]
async fn refresh_lost_commit_after_never_releases_credentials() {
    refresh(wire::Cut::After).await;
}

// Credential publish is a separate transaction shape from token rotation. The
// reset proof is deliberately consumed before the intercepted publish COMMIT.
async fn credential_commit(cut: wire::Cut, path: &str) {
    let reset = path == "/auth/forgot-password/reset";
    let logout = path == "/auth/logout";
    let db = Db::for_case("IDLOGIN2-credential-commit").unwrap();
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let receipts = common::receipt_ids(&c).await;
    let a = fixture::account(&c, "idlogin2-credential-commit")
        .await
        .unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);
    let old = bcrypt::hash("Password1!", 4).unwrap();
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true WHERE id=$2",
        &[&old, &a.user],
    )
    .await
    .unwrap();
    let flags:String=c.query_one("SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM feature_toggles t WHERE key='feature.rate_limit'",&[]).await.unwrap().get(0);
    c.batch_execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false").await.unwrap();
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    // #349: the always-mounted reset tail escalates the handle() peer key.
    c.execute("DELETE FROM auth_lockouts WHERE lockout_key='ip:127.0.0.1' OR lockout_key LIKE 'ip_user:127.0.0.1:%'", &[]).await.unwrap();
    let cfg = || Config::for_secret(f["secret"].as_str().unwrap().into());
    let server = AuthServer::load(
        setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap(),
        cfg(),
    )
    .await
    .unwrap()
    .with_threat_gate(db.worker_dsn())
    .await
    .unwrap();
    let r = server
        .handle(
            Request::post("/auth/login")
                .body(body(
                    json!({"email":email,"password":"Password1!"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(r.status(), 200);
    let login: Value =
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    drop(server);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let proof=common::sign_es256_fixture(&json!({"uid":a.user,"email":email,"typ":"password_reset","jti":uuid::Uuid::new_v4().to_string(),"iss":"mailserver","sub":a.user.to_string(),"aud":["mailserver-gateway"],"iat":now,"nbf":now,"exp":now+300}).to_string());
    use sha2::{Digest, Sha256};
    let proof_hash = Sha256::digest(proof.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    // Logout publishes through the user-bound worker contract.
    let target = if logout {
        db.worker_dsn()
    } else {
        db.app_dsn()
    };
    let (dsn, task, active) = wire::armable(target, cut, 1).await;
    let mut wire = Wire(task);
    let method = if reset || logout { "POST" } else { "PUT" };
    let input = if logout {
        json!({})
    } else if reset {
        json!({"email":email,"reset_token":proof,"new_password":"NewPassword2!"})
    } else {
        json!({"old_password":"Password1!","new_password":"NewPassword2!"})
    };
    let mut config = cfg();
    let app = if logout {
        config.worker_dsn = Some(dsn.clone());
        db.app_dsn()
    } else {
        &dsn
    };
    let server = AuthServer::load(setjoin_pg::AppPool::from_dsn(app, 4).unwrap(), config)
        .await
        .unwrap()
        .with_threat_gate(db.worker_dsn())
        .await
        .unwrap();
    active.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = server
        .handle(
            Request::builder()
                .method(method)
                .uri(path)
                .header(
                    "authorization",
                    format!("Bearer {}", login["access_token"].as_str().unwrap()),
                )
                .body(body(input.to_string()))
                .unwrap(),
        )
        .await;
    check::header(
        r.headers(),
        "content-type",
        Some(if reset {
            "application/json"
        } else {
            "application/problem+json"
        }),
    )
    .unwrap();
    check::header(r.headers(), "cache-control", Some("no-store")).unwrap();
    let status = r.status().as_u16();
    let operation = r.headers().get("x-operation-id").cloned();
    let cookie = r.headers().contains_key("set-cookie");
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    let raw = std::str::from_utf8(&bytes).unwrap();
    drop(server);
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(10), &mut wire.0)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        cut
    );
    let fresh = db.connect().await.unwrap();
    let stored: String = fresh
        .query_one("SELECT password_hash FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);
    let revoked: i64 = fresh
        .query_one(
            "SELECT count(*) FROM oauth_tokens WHERE user_id=$1 AND revoked_at IS NOT NULL",
            &[&a.user],
        )
        .await
        .unwrap()
        .get(0);
    let audit:i64= fresh.query_one("SELECT count(*) FROM admin_audit_log WHERE target_type='user' AND target_id=$1 AND action='revoke_user_sessions'",&[&a.user]).await.unwrap().get(0);
    let consumed: bool = fresh
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM used_password_reset_tokens WHERE token_hash=$1)",
            &[&proof_hash],
        )
        .await
        .unwrap()
        .get(0);
    let changed = stored != old;
    assert_eq!(changed, !logout && cut == wire::Cut::After);
    assert_eq!(revoked, i64::from(cut == wire::Cut::After));
    assert_eq!(audit, revoked);
    assert_eq!(consumed, reset);
    if changed {
        assert!(setjoin_authz::password::verify(&stored, "NewPassword2!"));
    }
    assert_eq!(common::receipt_ids(&fresh).await, receipts);
    let expected = if logout {
        check::problem(503, path, "session revocation failed")
    } else if reset {
        json!({"error":"internal error"})
    } else {
        check::problem(500, path, "internal error")
    };
    check::same(
        "credential commit refusal",
        &expected,
        &serde_json::from_str(raw).unwrap(),
    )
    .unwrap();
    c.execute(
        "DELETE FROM used_password_reset_tokens WHERE token_hash=$1",
        &[&proof_hash],
    )
    .await
    .unwrap();
    c.batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await
        .unwrap();
    c.execute(
        "DELETE FROM admin_audit_log WHERE target_type='user' AND target_id=$1",
        &[&a.user],
    )
    .await
    .unwrap();
    c.batch_execute("COMMIT")
        .await
        .unwrap();
    c.execute("DELETE FROM auth_event_log WHERE user_id=$1", &[&a.user])
        .await
        .unwrap();
    c.execute("DELETE FROM login_events WHERE user_id=$1", &[&a.user])
        .await
        .unwrap();
    fixture::remove(&c, &a).await.unwrap();
    c.batch_execute("DELETE FROM feature_toggles WHERE key='feature.rate_limit'")
        .await
        .unwrap();
    c.execute("INSERT INTO feature_toggles SELECT * FROM jsonb_populate_recordset(NULL::feature_toggles,$1::text::jsonb)",&[&flags]).await.unwrap();
    assert_eq!(status, if logout { 503 } else { 500 });
    assert!(!cookie);
    assert!(operation.is_none());
}
#[tokio::test]
async fn password_publish_commit_before() {
    credential_commit(wire::Cut::Before, "/auth/password").await;
}
#[tokio::test]
async fn password_publish_commit_after() {
    credential_commit(wire::Cut::After, "/auth/password").await;
}
#[tokio::test]
async fn reset_publish_commit_before() {
    credential_commit(wire::Cut::Before, "/auth/forgot-password/reset").await;
}
#[tokio::test]
async fn reset_publish_commit_after() {
    credential_commit(wire::Cut::After, "/auth/forgot-password/reset").await;
}
#[tokio::test]
async fn logout_publish_commit_before() {
    credential_commit(wire::Cut::Before, "/auth/logout").await;
}
#[tokio::test]
async fn logout_publish_commit_after() {
    credential_commit(wire::Cut::After, "/auth/logout").await;
}
