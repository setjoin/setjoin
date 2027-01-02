//! TOTP enrollment, factor replacement, verification and authenticated removal.
#[path = "mfa_oracle/outcome.rs"]
mod outcome;
use crate::commit::{CommitCut, Publication};
use crate::common;
use crate::revoke;
use common::{
    factors,
    listener::{auth_server, gateway},
};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check, fixture, harness::Db};
use std::sync::Arc;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Err = Box<dyn std::error::Error + Send + Sync>;

/// Recover the original fixture function after an interrupted fault test.
async fn guest_function_pristine(c: &tokio_postgres::Client) -> Result<(), Err> {
    async fn def(c: &tokio_postgres::Client) -> Result<String, tokio_postgres::Error> {
        c.query_one(
            "SELECT pg_get_functiondef('is_guest_account(bigint)'::regprocedure)",
            &[],
        )
        .await
        .map(|r| r.get::<_, String>(0))
    }
    let ok = |d: &str| {
        d.contains("SECURITY DEFINER")
            && d.contains("public.guest_accounts")
            && !d.contains("gofree_")
    };
    if ok(&def(c).await?) {
        return Ok(());
    }
    c.batch_execute(include_str!("../../../../sql/reducers/guest_account.sql"))
        .await?;
    c.batch_execute("DROP SEQUENCE IF EXISTS gofree_idmfa1_guest_calls; DROP SEQUENCE IF EXISTS gofree_guest353_calls").await?;
    if ok(&def(c).await?) {
        Ok(())
    } else {
        Err("is_guest_account is not pristine after restore; refusing to run".into())
    }
}
async fn request(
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
        .header("host", "auth.idmfa1.test")
        .header("user-agent", "IDMFA1 oracle");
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

const ENC: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const STAGED: &str = "JBSWY3DPEHPK3PXP";
const ENROLLMENT: &str = "00000000-0000-4000-8000-000000000334";
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
async fn run(route: &str, kind: &str) -> Result<(), Err> {
    exercise(route, kind, None).await
}

// Admission checks the committed revocations before TOTP management. Keep
// this JTI invisible until the reducer waits on the actor's identity fence.
async fn publish_revocation(c: &tokio_postgres::Client) -> Result<(), Err> {
    let wait = async {
        while !c
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted
                 AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                &[],
            )
            .await?
            .get::<_, bool>(0)
        {
            tokio::task::yield_now().await;
        }
        c.batch_execute("COMMIT").await
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), wait)
        .await
        .map_err(|_| "TOTP reducer did not reach the identity fence")??;
    Ok(())
}

async fn exercise(
    route: &str,
    kind: &str,
    loss: Option<(&'static str, &'static str, CommitCut)>,
) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA1-remove").expect("assigned DB required");
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    guest_function_pristine(&c).await?;
    common::signing_key(&c).await;
    let receipt_ids = common::receipt_ids(&c).await;
    let saved_rate = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await?
        .map(|r| r.get::<_, bool>(0));
    let saved_require_mfa = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.require_mfa'",
            &[],
        )
        .await?
        .map(|r| r.get::<_, bool>(0));
    c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.require_mfa',true) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",&[]).await?;
    let a = fixture::account(&c, "idmfa1-actor").await?;
    let b = fixture::account(&c, "idmfa1-foreign").await?;
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;
    if route == "begin" || route.starts_with("login-") {
        for (uid, password) in [(a.user, "Password1!"), (b.user, "Foreign1!")] {
            c.execute(
                "UPDATE users SET password_hash=$2 WHERE id=$1",
                &[&uid, &bcrypt::hash(password, 4)?],
            )
            .await?;
        }
    }
    for uid in [a.user, b.user] {
        c.execute("UPDATE users SET totp_enabled=true,totp_secret_enc=pgp_sym_encrypt($2,$3),totp_enabled_at=now(),totp_backup_codes_enc=ARRAY['fixture-backup'],factor_generation=2 WHERE id=$1",&[&uid,&SECRET,&ENC]).await?;
    }
    if route == "login-bootstrap" || route.starts_with("bootstrap-") {
        c.execute("UPDATE users SET totp_enabled=false,totp_secret_enc=NULL,totp_enabled_at=NULL,mfa_exempt=false,push_mfa_enabled=false WHERE id=ANY($1::bigint[])",&[&vec![a.user,b.user]]).await?;
    }
    use sha2::{Digest, Sha256};
    let hash = format!("{:x}", Sha256::digest(b"idmfa1-removal-token"));
    c.execute("INSERT INTO totp_removal_step_ups(token_hash,user_id,session_jti,expires_at) VALUES($1,$2,'idmfa1-actor',now()+interval '5 minutes')",&[&hash,&a.user]).await?;
    if matches!(route, "setup" | "confirm") {
        let grant_hash = format!("{:x}", Sha256::digest(b"idmfa1-reauth"));
        c.execute("INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,bound_factor_generation,token_scope,expires_at) VALUES($1,$2,'idmfa1-actor','totp.replace','totp',2,'session',now()+interval '5 minutes')",&[&grant_hash,&a.user]).await?;
    }
    if route == "confirm" {
        c.execute("INSERT INTO totp_pending_enrollments(id,user_id,secret_enc,staged_by_jti,staged_via,expires_at) VALUES($1::text::uuid,$2,pgp_sym_encrypt($3,$4),'idmfa1-actor','totp_setup',now()+interval '15 minutes')",&[&ENROLLMENT,&a.user,&STAGED,&ENC]).await?;
        c.execute(
            "UPDATE mfa_reauth_step_ups SET target_ref=$2 WHERE user_id=$1",
            &[&a.user, &ENROLLMENT],
        )
        .await?;
    }
    let mut cfg = Config::for_secret(keys["secret"].as_str().unwrap().into());
    cfg.db_encryption_key = ENC.into();
    if route.starts_with("login-") || matches!(route, "verify" | "bootstrap-confirm") {
        cfg.signing_alg = "ES256".into();
    }
    let (exec, mut publication) = if let Some((sql, action, cut)) = loss {
        let (pool, proxy) =
            Publication::pool(&db, &mut cfg, sql, route == "login-bootstrap", cut).await?;
        (pool, Some((sql, action, proxy)))
    } else {
        (
            setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?,
            None,
        )
    };
    let auth = auth_server(Arc::new(
        AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate(db.worker_dsn())
            .await?,
    ))
    .await;
    let gw = gateway(auth.addr, route == "subtree").await;
    let fault = fault_plan(route, kind, a.user);
    let guest_body = match kind {
        "guest-scope-unavailable" => Some("RAISE EXCEPTION 'gofree-idmfa1 guest scope fault';"),
        "guest-account-type-unavailable" => Some("IF nextval('gofree_idmfa1_guest_calls')>1 THEN RAISE EXCEPTION 'gofree-idmfa1 account type fault'; END IF; RETURN true;"),
        _ => None,
    };
    let guest_original: Option<String> = match guest_body {
        Some(branch) => {
            let original: String = c
                .query_one(
                    "SELECT pg_get_functiondef('is_guest_account(bigint)'::regprocedure)",
                    &[],
                )
                .await?
                .get(0);
            c.batch_execute("DROP SEQUENCE IF EXISTS gofree_idmfa1_guest_calls;CREATE SEQUENCE gofree_idmfa1_guest_calls;GRANT USAGE ON SEQUENCE gofree_idmfa1_guest_calls TO setjoin_app").await?;
            c.batch_execute(&format!("CREATE OR REPLACE FUNCTION is_guest_account(p_user_id bigint) RETURNS boolean LANGUAGE plpgsql AS $$BEGIN {branch} END$$")).await?;
            Some(original)
        }
        None => None,
    };
    let result=async {
  let actor_email:String=c.query_one("SELECT email FROM users WHERE id=$1",&[&a.user]).await?.get(0);
  if kind=="rolling-replay" {
    let second=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()%30;
    if second>=20 {tokio::time::sleep(std::time::Duration::from_secs(31-second)).await;}
  }
  let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
  let uid=if kind=="cross-tenant" {b.user} else {a.user};
  let mut claims=json!({"uid":uid,"email":"actor@idmfa1.test","typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"exp":now+3600,"jti":"idmfa1-actor"});
  if route=="verify"||route.starts_with("bootstrap-"){claims["typ"]=json!("mfa_pending");claims["amr"]=json!(["pwd"]);}
  match kind {
    "wrong-type"=>claims["typ"]=json!(if route.starts_with("bootstrap-")||route=="verify"{"access"}else{"refresh"}),
    "expired-token"=>claims["exp"]=json!(now-1),
    "impersonated"=>claims["act"]=json!(b.user),
    _=>{}
  }
  if kind=="legacy-amr"{claims.as_object_mut().unwrap().remove("amr");}
  if kind=="stale-credential"{claims["credential_fence"]=json!("stale");}
  if kind=="malformed-amr"{claims["amr"]=json!(["pwd",42]);}
  if kind=="malformed-fence"{claims["identity_fence"]=json!(42);}
  if kind=="identity-stale"{claims["identity_fence"]=json!({"source_id":999999,"source_generation":1,"link_id":999999,"link_generation":1});}
  let mut actor_claims=claims.clone();actor_claims["uid"]=json!(a.user);actor_claims["jti"]=json!("idmfa1-actor");
  let token_str=crate::common::sign_es256_fixture(&claims.to_string());
  let actor_token=if actor_claims==claims {token_str.clone()} else {crate::common::sign_es256_fixture(&actor_claims.to_string())};
  if route.starts_with("bootstrap-") {
    let token_hash=format!("{:x}",Sha256::digest(actor_token.as_bytes()));
    c.execute("INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,bound_factor_generation,token_scope,expires_at) VALUES($1,$2,'idmfa1-actor','bootstrap.totp.enroll','password',2,'mfa_pending',now()+interval '5 minutes')",&[&token_hash,&a.user]).await?;
  }
  if route=="bootstrap-confirm" {
    c.execute("INSERT INTO totp_pending_enrollments(id,user_id,secret_enc,staged_by_jti,staged_via,expires_at) VALUES($1::text::uuid,$2,pgp_sym_encrypt($3,$4),'idmfa1-actor','enroll_setup',now()+interval '15 minutes')",&[&ENROLLMENT,&a.user,&STAGED,&ENC]).await?;
    c.execute("UPDATE mfa_reauth_step_ups SET target_ref=$2 WHERE user_id=$1",&[&a.user,&ENROLLMENT]).await?;
  }
  let bearer=format!("Bearer {token_str}");
  if route=="verify"&&kind=="cross-tenant" {
    let code=setjoin_identity::totp::code(SECRET,now as i64).unwrap();let mut secret=STAGED.to_owned();
    while [0,30,60].iter().any(|offset|setjoin_identity::totp::validate(&code,&secret,now as i64+offset)){secret.push_str("ABCD2345");}
    c.execute("UPDATE users SET totp_secret_enc=pgp_sym_encrypt($2,$3) WHERE id=$1",&[&b.user,&secret,&ENC]).await?;
  }
  let revocation = if kind == "revoked-challenge" && matches!(route, "setup" | "confirm") {
      let blocker = db.connect().await?;
      blocker.batch_execute("BEGIN").await?;
      blocker
          .query_one("SELECT identity_auth_person_fence($1)", &[&a.user])
          .await?;
      Some(blocker)
  } else {
      None
  };
  let fixture = revocation.as_ref().unwrap_or(&c);
  seed_mode(fixture, &a, route, kind, &claims).await?;
  let path=match route{"subtree"=>if kind=="invalid-input"{"/auth/totp/verify"}else{"/auth/totp/unknown"},"begin"=>"/auth/totp/remove/begin","setup"=>"/auth/totp/setup","confirm"=>"/auth/totp/confirm","bootstrap-setup"=>"/auth/totp/enroll/setup","verify"=>"/auth/totp/verify","bootstrap-confirm"=>"/auth/totp/enroll/confirm","login-totp"|"login-bootstrap"=>"/auth/login",_=>"/auth/totp/remove"};let method=if route=="subtree"{if kind=="invalid-input"{"DELETE"}else{"GET"}}else if route=="setup"{"GET"}else{"POST"};
  let mut payload=if kind=="invalid-input" {"{}".into()}else if route.starts_with("login-"){json!({"email":actor_email,"password":"Password1!"}).to_string()}else if route=="bootstrap-confirm"{json!({"mfa_token":bearer.strip_prefix("Bearer ").unwrap(),"code":setjoin_identity::totp::code(STAGED,now as i64).unwrap(),"enrollment_id":ENROLLMENT}).to_string()}else if route=="verify"{json!({"mfa_token":bearer.strip_prefix("Bearer ").unwrap(),"code":setjoin_identity::totp::code(SECRET,now as i64).unwrap()}).to_string()}else if route=="bootstrap-setup"{json!({"mfa_token":bearer.strip_prefix("Bearer ").unwrap()}).to_string()}else if route=="confirm"{json!({"code":setjoin_identity::totp::code(STAGED,now as i64).unwrap(),"enrollment_id":ENROLLMENT,"reauth_token":"idmfa1-reauth"}).to_string()}else if route=="begin"{json!({"password":"Password1!","code":setjoin_identity::totp::code(SECRET,now as i64).unwrap()}).to_string()}else{json!({"step_up_token":"idmfa1-removal-token","confirm":"REMOVE"}).to_string()};
  payload=case_input(payload,route,kind,now as i64);
  // The login DTO is closed. Factor handlers project their own fields,
  // and must use the verified principal even with an unrelated body member.
  if kind=="unknown-owner" || (!route.starts_with("login-") && !matches!(kind,
      "invalid-input"|"oversized"|"trailing"|"malformed")) {
      let mut value: Value=serde_json::from_str(&payload)?;
      value["user_id"]=json!(b.user);
      payload=value.to_string();
  }
  let auth_header=if matches!(kind,"unauthenticated"|"cookie"|"csrf"){String::new()}else{bearer.clone()};
  let reauth=if kind=="missing-proof"||(route=="setup"&&matches!(kind,"invalid-input"|"malformed")){""}else{"idmfa1-reauth"};
  let cookie=if matches!(kind,"cookie"|"csrf"){format!("access_token={}",bearer.strip_prefix("Bearer ").unwrap())}else{String::new()};
  let origin=if kind=="csrf"{"https://foreign.idmfa1.test"}else{""};
  let headers_in=[("authorization",auth_header.as_str()),("x-mfa-reauth",reauth),("cookie",cookie.as_str()),("origin",origin)];
  if let Some(fault)=&fault{install_fault(&c,fault).await?;}
  let mut revocations=db.listen("session_revoke").await?;
  let mut actor_notifications=db.listen(&format!("tag:{}",a.mailbox)).await?;
  let mut foreign_notifications=db.listen(&format!("tag:{}",b.mailbox)).await?;
  let since:String=c.query_one("SELECT clock_timestamp()::text",&[]).await?.get(0);
  let repeat=matches!(kind,"repeat"|"elapsed-code-replay"|"guest-scope-unavailable"|"guest-account-type-unavailable");
  let mut first_body=None;
  for step in 0..=usize::from(repeat) {
      if step==1 && kind=="elapsed-code-replay" {
          c.execute("UPDATE users SET last_totp_used_at=now()-interval '31 seconds' WHERE id=$1",&[&a.user]).await?;
      }
      let before=factors::snapshot(fixture,&a,&b,&since).await?;
      let started=jiff::Timestamp::now().as_second();
      let call = request(gw.addr, method, path, payload.clone(), &headers_in);
      let reply = if let Some(blocker) = &revocation {
          tokio::try_join!(call, publish_revocation(blocker))?.0
      } else {
          call.await?
      };
      let lost = match publication.take() {
          Some((sql, action, proxy)) => Some((sql, action, proxy.committed().await?, db.connect().await?)),
          None => None,
      };
      let reader = lost.as_ref().map(|(_,_,_,fresh)|fresh).unwrap_or(&c);
      let after=factors::snapshot(reader,&a,&b,&since).await?;
      if repeat && matches!(route,"setup"|"bootstrap-setup"){
          if step==0{first_body=Some(reply.2.clone());}
          else if first_body.as_ref()!=Some(&reply.2){return Err("resume returned a different enrollment".into())}
      }
      let ceremony=outcome::Ceremony{route,kind,path,step,owner:uid,code_time:now as i64,c:reader,
          sign_in:factors::SignIn{user:a.user,email:&actor_email,agent:"IDMFA1 oracle",started}};
      if let Some((sql,action,committed,_))=&lost {
          let minted = *sql == "rust_identity_mfa_mint(";
          ceremony.expect_lost(action,*committed,minted,before,&after,reply).await
              .map_err(|e|format!("{route} {action} committed={committed}: {e}"))?;
      } else {
          ceremony.expect(before,&after,reply).await.map_err(|e|format!("{route}/{kind} step {step}: {e}"))?;
      }
      if revocation.is_some() {
          let retry = request(gw.addr, method, path, payload.clone(), &headers_in).await?;
          factors::verify(path, retry, factors::unauthorized())?;
          let retried = factors::snapshot(&c, &a, &b, &since).await?;
          check::same("revoked session left factor and session rows unchanged", &after, &retried)?;
      }
      for notices in [&mut revocations,&mut actor_notifications,&mut foreign_notifications] {
          if !notices.drain(&c).await?.is_empty(){return Err("unexpected session or mailbox notification".into())}
      }
  }
  let(_,_,metrics)=request(gw.addr,"GET","/_gateway/metrics",String::new(),&[]).await?;
  assert!(setjoin_conformance::active_metrics(&metrics));
  Ok::<(),Err>(())
}.await;
    gw.close().await;
    auth.close().await;
    if let Some(fault) = &fault {
        remove_fault(&c, fault).await?;
    }
    if let Some(original) = &guest_original {
        c.batch_execute(original).await?;
        c.batch_execute("DROP SEQUENCE IF EXISTS gofree_idmfa1_guest_calls")
            .await?;
    }
    guest_function_pristine(&c).await?;
    for uid in [a.user, b.user] {
        c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE user_id={uid};COMMIT")).await?;
        c.execute(
            "DELETE FROM totp_removal_step_ups WHERE user_id=$1",
            &[&uid],
        )
        .await?;
        c.execute("DELETE FROM mfa_reauth_step_ups WHERE user_id=$1", &[&uid])
            .await?;
        c.execute(
            "DELETE FROM totp_pending_enrollments WHERE user_id=$1",
            &[&uid],
        )
        .await?;
    }
    for uid in [a.user, b.user] {
        c.execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&uid])
            .await?;
        c.execute("DELETE FROM auth_event_log WHERE user_id=$1", &[&uid])
            .await?;
        c.execute("DELETE FROM login_events WHERE user_id=$1", &[&uid])
            .await?;
        c.execute("DELETE FROM sessions WHERE user_id=$1", &[&uid])
            .await?;
        c.execute("DELETE FROM oauth_tokens WHERE user_id=$1", &[&uid])
            .await?;
    }
    c.execute(
        "DELETE FROM session_revocations WHERE user_id=ANY($1::bigint[])",
        &[&vec![a.user, b.user]],
    )
    .await?;
    common::assert_receipts_unchanged(&c, &receipt_ids).await;
    fixture::remove(&c, &a).await?;
    fixture::remove(&c, &b).await?;
    for (key, saved) in [
        ("feature.rate_limit", saved_rate),
        ("feature.require_mfa", saved_require_mfa),
    ] {
        if let Some(enabled) = saved {
            c.execute(
                "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                &[&key, &enabled],
            )
            .await?;
        } else {
            c.execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                .await?;
        }
    }
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    result
}
#[tokio::test]
async fn login_rejects_an_explicit_owner_before_any_factor_change() {
    for route in ["login-totp", "login-bootstrap"] {
        run(route, "unknown-owner").await.unwrap();
    }
}

#[tokio::test]
async fn remove_success() {
    run("remove", "success").await.unwrap();
}

#[tokio::test]
async fn begin_success() {
    run("begin", "success").await.unwrap();
}

#[tokio::test]
async fn setup_success() {
    run("setup", "success").await.unwrap();
}

#[tokio::test]
async fn confirm_success() {
    run("confirm", "success").await.unwrap();
}

#[tokio::test]
async fn bootstrap_setup_success() {
    run("bootstrap-setup", "success").await.unwrap();
}

#[tokio::test]
async fn verify_success() {
    run("verify", "success").await.unwrap();
}

#[tokio::test]
async fn bootstrap_confirm_success() {
    run("bootstrap-confirm", "success").await.unwrap();
}

#[tokio::test]
async fn login_totp_success() {
    run("login-totp", "success").await.unwrap();
}
#[tokio::test]
async fn login_bootstrap_success() {
    run("login-bootstrap", "success").await.unwrap();
}

async fn seed_mode(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    route: &str,
    kind: &str,
    claims: &Value,
) -> Result<(), Err> {
    let uid = a.user;
    match kind {
        "disabled" => {
            c.execute("UPDATE users SET enabled=false WHERE id=$1", &[&uid])
                .await?;
        }
        "not-enabled" => {
            c.execute("UPDATE users SET totp_enabled=false WHERE id=$1", &[&uid])
                .await?;
        }
        "locked" => {
            c.execute("UPDATE users SET totp_failed_attempts=5,totp_locked_until=now()+interval '15 minutes' WHERE id=$1",&[&uid]).await?;
        }
        "fault-reset" => {
            c.execute(
                "UPDATE users SET totp_failed_attempts=2 WHERE id=$1",
                &[&uid],
            )
            .await?;
        }
        "near-lock" => {
            c.execute(
                "UPDATE users SET totp_failed_attempts=4 WHERE id=$1",
                &[&uid],
            )
            .await?;
        }
        "replayed" => {
            c.execute(
                "UPDATE users SET last_totp_used_at=now() WHERE id=$1",
                &[&uid],
            )
            .await?;
        }
        "rolling-replay" => {
            c.execute(
                "UPDATE users SET last_totp_used_at=now()-interval '31 seconds' WHERE id=$1",
                &[&uid],
            )
            .await?;
        }
        "corrupt-secret" => {
            c.execute(
                "UPDATE users SET totp_secret_enc=decode('deadbeef','hex') WHERE id=$1",
                &[&uid],
            )
            .await?;
        }
        "secret-whitespace" => {
            c.execute(
                "UPDATE users SET totp_secret_enc=pgp_sym_encrypt($2,$3) WHERE id=$1",
                &[&uid, &format!("  {}  ", SECRET.to_lowercase()), &ENC],
            )
            .await?;
        }
        "no-grant" => {
            c.execute("DELETE FROM mfa_reauth_step_ups WHERE user_id=$1", &[&uid])
                .await?;
        }
        "proof-session" => {
            c.execute(
                "UPDATE mfa_reauth_step_ups SET session_jti='another-session' WHERE user_id=$1",
                &[&uid],
            )
            .await?;
        }
        "proof-expired" => {
            c.execute("UPDATE mfa_reauth_step_ups SET expires_at=now()-interval '1 minute' WHERE user_id=$1",&[&uid]).await?;
        }
        "proof-generation" => {
            c.execute(
                "UPDATE mfa_reauth_step_ups SET bound_factor_generation=3 WHERE user_id=$1",
                &[&uid],
            )
            .await?;
        }
        "proof-operation" => {
            c.execute(
                "UPDATE mfa_reauth_step_ups SET operation='recovery.regenerate' WHERE user_id=$1",
                &[&uid],
            )
            .await?;
        }
        "proof-family" => {
            c.execute("UPDATE mfa_reauth_step_ups SET refresh_family_id='another-family' WHERE user_id=$1",&[&uid]).await?;
        }
        "bound-dead" => {
            c.execute(
                "UPDATE mfa_reauth_step_ups SET target_ref=$2 WHERE user_id=$1",
                &[&uid, &ENROLLMENT],
            )
            .await?;
        }
        "pending-expired" => {
            c.execute("UPDATE totp_pending_enrollments SET expires_at=now()-interval '1 minute' WHERE user_id=$1",&[&uid]).await?;
        }
        "pending-session" => {
            c.execute("UPDATE totp_pending_enrollments SET staged_by_jti='another-session' WHERE user_id=$1",&[&uid]).await?;
        }
        "pending-missing" => {
            c.execute(
                "DELETE FROM totp_pending_enrollments WHERE user_id=$1",
                &[&uid],
            )
            .await?;
        }
        "pending-corrupt" => {
            c.execute("UPDATE totp_pending_enrollments SET secret_enc=decode('deadbeef','hex') WHERE user_id=$1",&[&uid]).await?;
        }
        "revoked-challenge" => {
            let sid = claims["jti"].as_str().unwrap();
            c.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES($1,'jti',$2,'fixture',now(),now()+interval '1 hour')",&[&uid,&sid]).await?;
        }
        "guest" | "guest-scope-unavailable" | "guest-account-type-unavailable" => {
            c.execute("INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) SELECT id,email,'inviter@idmfa1.test',$2,'active' FROM users WHERE id=$1",&[&uid,&a.domain]).await?;
        }
        "optional-policy" => {
            c.execute("UPDATE users SET mfa_exempt=true WHERE id=$1", &[&uid])
                .await?;
        }
        _ => {}
    }
    let _ = route;
    Ok(())
}
fn case_input(normal: String, route: &str, kind: &str, now: i64) -> String {
    if kind == "malformed" {
        return "{bad-json".into();
    }
    if kind == "null" {
        return "null".into();
    }
    if kind == "oversized" {
        return json!({"ignored":"a".repeat((1<<20)+100)}).to_string();
    }
    if kind == "trailing" {
        return normal + " trailing invalid bytes";
    }
    if kind == "folded" {
        return normal
            .replace("\"mfa_token\"", "\"MFA_TOKEN\"")
            .replace("\"code\"", "\"CoDe\"")
            .replace("\"enrollment_id\"", "\"ENROLLMENT_ID\"");
    }
    let mut v: Value = serde_json::from_str(&normal).unwrap_or(json!({}));
    match kind {
        "bad-code" | "near-lock" | "fault-counter" => v["code"] = json!("invalid"),
        "rolling-replay" => {
            v["code"] = json!(setjoin_identity::totp::code(SECRET, now - 30).unwrap())
        }
        "missing-proof" => {
            v.as_object_mut().unwrap().remove("reauth_token");
        }
        "json-type" => {
            if route.starts_with("bootstrap-") {
                v["mfa_token"] = json!(42);
            } else {
                v["code"] = json!(42);
            }
        }
        _ => {}
    }
    v.to_string()
}

#[tokio::test]
async fn remove_cross_tenant() {
    run("remove", "cross-tenant").await.unwrap();
}

#[tokio::test]
async fn remove_invalid_input() {
    run("remove", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn remove_repeat() {
    run("remove", "repeat").await.unwrap();
}

#[tokio::test]
async fn begin_cross_tenant() {
    run("begin", "cross-tenant").await.unwrap();
}

#[tokio::test]
async fn begin_invalid_input() {
    run("begin", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn begin_repeat() {
    run("begin", "repeat").await.unwrap();
}

#[tokio::test]
async fn setup_cross_tenant() {
    run("setup", "cross-tenant").await.unwrap();
}

#[tokio::test]
async fn setup_invalid_input() {
    run("setup", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn setup_repeat() {
    run("setup", "repeat").await.unwrap();
}

#[tokio::test]
async fn confirm_cross_tenant() {
    run("confirm", "cross-tenant").await.unwrap();
}

#[tokio::test]
async fn confirm_invalid_input() {
    run("confirm", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn confirm_repeat() {
    run("confirm", "repeat").await.unwrap();
}

#[tokio::test]
async fn verify_cross_tenant() {
    run("verify", "cross-tenant").await.unwrap();
}

#[tokio::test]
async fn verify_invalid_input() {
    run("verify", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn verify_repeat() {
    run("verify", "repeat").await.unwrap();
}

#[tokio::test]
async fn bootstrap_setup_cross_tenant() {
    run("bootstrap-setup", "cross-tenant").await.unwrap();
}

#[tokio::test]
async fn bootstrap_setup_invalid_input() {
    run("bootstrap-setup", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn bootstrap_setup_repeat() {
    run("bootstrap-setup", "repeat").await.unwrap();
}

#[tokio::test]
async fn bootstrap_confirm_cross_tenant() {
    run("bootstrap-confirm", "cross-tenant").await.unwrap();
}

#[tokio::test]
async fn bootstrap_confirm_invalid_input() {
    run("bootstrap-confirm", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn bootstrap_confirm_repeat() {
    run("bootstrap-confirm", "repeat").await.unwrap();
}

struct Fault {
    table: &'static str,
    event: &'static str,
    predicate: String,
}
fn fault_plan(route: &str, kind: &str, user: i64) -> Option<Fault> {
    let (table, event, predicate) = match kind {
        "fault-staging" => (
            "totp_pending_enrollments",
            "INSERT OR UPDATE",
            format!("NEW.user_id={user}"),
        ),
        "fault-binding" => (
            "mfa_reauth_step_ups",
            "UPDATE",
            format!("NEW.user_id={user} AND NEW.target_ref IS NOT NULL"),
        ),
        "fault-audit" => ("admin_audit_log", "INSERT", format!("NEW.user_id={user}")),
        "fault-counter" => (
            "users",
            "UPDATE",
            format!("NEW.id={user} AND NEW.totp_failed_attempts>OLD.totp_failed_attempts"),
        ),
        "fault-reset" => (
            "users",
            "UPDATE",
            format!("NEW.id={user} AND OLD.totp_failed_attempts=2 AND NEW.totp_failed_attempts=0"),
        ),
        "fault-anchor" => ("oauth_tokens", "INSERT", format!("NEW.user_id={user}")),
        "fault-stepup-store" => (
            "totp_removal_step_ups",
            "INSERT",
            format!("NEW.user_id={user}"),
        ),
        "fault-stepup-clear" => (
            "totp_removal_step_ups",
            "DELETE",
            format!("OLD.user_id={user}"),
        ),
        _ => return None,
    };
    let _ = route;
    Some(Fault {
        table,
        event,
        predicate,
    })
}
async fn install_fault(c: &tokio_postgres::Client, fault: &Fault) -> Result<(), Err> {
    c.batch_execute(&format!("CREATE FUNCTION gofree_idmfa1_fault() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF {} THEN RAISE EXCEPTION 'gofree-idmfa1 injected statement failure'; END IF; IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF; END$$;CREATE TRIGGER gofree_idmfa1_fault BEFORE {} ON {} FOR EACH ROW EXECUTE FUNCTION gofree_idmfa1_fault()",fault.predicate,fault.event,fault.table)).await?;
    Ok(())
}
async fn remove_fault(c: &tokio_postgres::Client, fault: &Fault) -> Result<(), Err> {
    c.batch_execute(&format!("DROP TRIGGER IF EXISTS gofree_idmfa1_fault ON {};DROP FUNCTION IF EXISTS gofree_idmfa1_fault()",fault.table)).await?;
    Ok(())
}

#[tokio::test]
async fn edge_verify_wrong_type() {
    run("verify", "wrong-type").await.unwrap();
}

#[tokio::test]
async fn edge_verify_expired_token() {
    run("verify", "expired-token").await.unwrap();
}

#[tokio::test]
async fn edge_verify_bad_code() {
    run("verify", "bad-code").await.unwrap();
}

#[tokio::test]
async fn edge_verify_near_lock() {
    run("verify", "near-lock").await.unwrap();
}

#[tokio::test]
async fn edge_verify_locked() {
    run("verify", "locked").await.unwrap();
}

#[tokio::test]
async fn edge_verify_replayed() {
    run("verify", "replayed").await.unwrap();
}

#[tokio::test]
async fn edge_verify_rolling_replay() {
    run("verify", "rolling-replay").await.unwrap();
}

#[tokio::test]
async fn edge_verify_corrupt_secret() {
    run("verify", "corrupt-secret").await.unwrap();
}

#[tokio::test]
async fn edge_verify_secret_whitespace() {
    run("verify", "secret-whitespace").await.unwrap();
}

#[tokio::test]
async fn edge_verify_revoked_challenge() {
    run("verify", "revoked-challenge").await.unwrap();
}

#[tokio::test]
async fn edge_verify_not_enabled() {
    run("verify", "not-enabled").await.unwrap();
}

#[tokio::test]
async fn edge_verify_disabled() {
    run("verify", "disabled").await.unwrap();
}

#[tokio::test]
async fn edge_verify_json_type() {
    run("verify", "json-type").await.unwrap();
}

#[tokio::test]
async fn edge_verify_malformed() {
    run("verify", "malformed").await.unwrap();
}

#[tokio::test]
async fn edge_verify_oversized() {
    run("verify", "oversized").await.unwrap();
}

#[tokio::test]
async fn edge_verify_trailing() {
    run("verify", "trailing").await.unwrap();
}

#[tokio::test]
async fn edge_verify_folded() {
    run("verify", "folded").await.unwrap();
}

#[tokio::test]
async fn edge_verify_fault_counter() {
    run("verify", "fault-counter").await.unwrap();
}

#[tokio::test]
async fn edge_verify_fault_reset() {
    run("verify", "fault-reset").await.unwrap();
}

#[tokio::test]
async fn edge_verify_fault_anchor() {
    run("verify", "fault-anchor").await.unwrap();
}

#[tokio::test]
async fn edge_verify_legacy_amr() {
    run("verify", "legacy-amr").await.unwrap();
}

#[tokio::test]
async fn edge_verify_stale_credential() {
    run("verify", "stale-credential").await.unwrap();
}

#[tokio::test]
async fn edge_verify_malformed_amr() {
    run("verify", "malformed-amr").await.unwrap();
}

#[tokio::test]
async fn edge_verify_malformed_fence() {
    run("verify", "malformed-fence").await.unwrap();
}

#[tokio::test]
async fn edge_verify_identity_stale() {
    run("verify", "identity-stale").await.unwrap();
}

#[tokio::test]
async fn edge_setup_no_grant() {
    run("setup", "no-grant").await.unwrap();
}

#[tokio::test]
async fn edge_setup_proof_session() {
    run("setup", "proof-session").await.unwrap();
}

#[tokio::test]
async fn edge_setup_proof_expired() {
    run("setup", "proof-expired").await.unwrap();
}

#[tokio::test]
async fn edge_setup_proof_generation() {
    run("setup", "proof-generation").await.unwrap();
}

#[tokio::test]
async fn edge_setup_proof_operation() {
    run("setup", "proof-operation").await.unwrap();
}

#[tokio::test]
async fn edge_setup_proof_family() {
    run("setup", "proof-family").await.unwrap();
}

#[tokio::test]
async fn edge_setup_bound_dead() {
    run("setup", "bound-dead").await.unwrap();
}

#[tokio::test]
async fn edge_setup_revoked_challenge() {
    run("setup", "revoked-challenge").await.unwrap();
}

#[tokio::test]
async fn edge_setup_impersonated() {
    run("setup", "impersonated").await.unwrap();
}

#[tokio::test]
async fn edge_setup_unauthenticated() {
    run("setup", "unauthenticated").await.unwrap();
}

#[tokio::test]
async fn edge_setup_fault_staging() {
    run("setup", "fault-staging").await.unwrap();
}

#[tokio::test]
async fn edge_setup_fault_binding() {
    run("setup", "fault-binding").await.unwrap();
}

#[tokio::test]
async fn edge_setup_fault_audit() {
    run("setup", "fault-audit").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_bad_code() {
    run("confirm", "bad-code").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_no_grant() {
    run("confirm", "no-grant").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_proof_session() {
    run("confirm", "proof-session").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_proof_expired() {
    run("confirm", "proof-expired").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_proof_generation() {
    run("confirm", "proof-generation").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_proof_operation() {
    run("confirm", "proof-operation").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_proof_family() {
    run("confirm", "proof-family").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_pending_expired() {
    run("confirm", "pending-expired").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_pending_session() {
    run("confirm", "pending-session").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_pending_missing() {
    run("confirm", "pending-missing").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_pending_corrupt() {
    run("confirm", "pending-corrupt").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_revoked_challenge() {
    run("confirm", "revoked-challenge").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_impersonated() {
    run("confirm", "impersonated").await.unwrap();
}

#[tokio::test]
async fn edge_confirm_fault_audit() {
    run("confirm", "fault-audit").await.unwrap();
}

#[tokio::test]
async fn subtree_success() {
    run("subtree", "success").await.unwrap();
}
#[tokio::test]
async fn subtree_cross_tenant() {
    run("subtree", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn subtree_invalid_input() {
    run("subtree", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_wrong_type() {
    run("bootstrap-setup", "wrong-type").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_expired_token() {
    run("bootstrap-setup", "expired-token").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_no_grant() {
    run("bootstrap-setup", "no-grant").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_proof_generation() {
    run("bootstrap-setup", "proof-generation").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_bound_dead() {
    run("bootstrap-setup", "bound-dead").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_revoked_challenge() {
    run("bootstrap-setup", "revoked-challenge").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_optional_policy() {
    run("bootstrap-setup", "optional-policy").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_disabled() {
    run("bootstrap-setup", "disabled").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_impersonated() {
    run("bootstrap-setup", "impersonated").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_stale_credential() {
    run("bootstrap-setup", "stale-credential").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_identity_stale() {
    run("bootstrap-setup", "identity-stale").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_fault_staging() {
    run("bootstrap-setup", "fault-staging").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_setup_fault_binding() {
    run("bootstrap-setup", "fault-binding").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_bad_code() {
    run("bootstrap-confirm", "bad-code").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_near_lock() {
    run("bootstrap-confirm", "near-lock").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_locked() {
    run("bootstrap-confirm", "locked").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_no_grant() {
    run("bootstrap-confirm", "no-grant").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_proof_session() {
    run("bootstrap-confirm", "proof-session").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_proof_generation() {
    run("bootstrap-confirm", "proof-generation").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_proof_operation() {
    run("bootstrap-confirm", "proof-operation").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_pending_expired() {
    run("bootstrap-confirm", "pending-expired").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_pending_session() {
    run("bootstrap-confirm", "pending-session").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_pending_missing() {
    run("bootstrap-confirm", "pending-missing").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_pending_corrupt() {
    run("bootstrap-confirm", "pending-corrupt").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_revoked_challenge() {
    run("bootstrap-confirm", "revoked-challenge").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_optional_policy() {
    run("bootstrap-confirm", "optional-policy").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_disabled() {
    run("bootstrap-confirm", "disabled").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_impersonated() {
    run("bootstrap-confirm", "impersonated").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_stale_credential() {
    run("bootstrap-confirm", "stale-credential").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_identity_stale() {
    run("bootstrap-confirm", "identity-stale").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_fault_audit() {
    run("bootstrap-confirm", "fault-audit").await.unwrap();
}

#[tokio::test]
async fn edge_bootstrap_confirm_fault_anchor() {
    run("bootstrap-confirm", "fault-anchor").await.unwrap();
}

#[tokio::test]
async fn edge_setup_oversized() {
    run("setup", "oversized").await.unwrap();
}
#[tokio::test]
async fn edge_confirm_oversized() {
    run("confirm", "oversized").await.unwrap();
}
#[tokio::test]
async fn edge_bootstrap_setup_oversized() {
    run("bootstrap-setup", "oversized").await.unwrap();
}

#[tokio::test]
async fn edge_verify_elapsed_code_replay() {
    run("verify", "elapsed-code-replay").await.unwrap();
}

#[tokio::test]
async fn guest_verify_ok() {
    run("verify", "guest").await.unwrap();
}
#[tokio::test]
async fn guest_verify_scope_503() {
    run("verify", "guest-scope-unavailable").await.unwrap();
}
#[tokio::test]
async fn guest_verify_acct_500() {
    run("verify", "guest-account-type-unavailable")
        .await
        .unwrap();
}
#[tokio::test]
async fn guest_bootstrap_confirm_ok() {
    run("bootstrap-confirm", "guest").await.unwrap();
}
#[tokio::test]
async fn guest_login_totp_challenge() {
    run("login-totp", "guest").await.unwrap();
}

#[tokio::test]
async fn dpop_totp_bound_sessions_and_verify_issuance() {
    use sha2::{Digest, Sha256};
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA1-dpop").expect("assigned DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let receipt_ids = common::receipt_ids(&c).await;
    let saved_rate = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    let saved_tb = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.token_binding'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    let saved_require_mfa = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.require_mfa'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    c.execute(
        "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.token_binding',false),('feature.require_mfa',true) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
        &[],
    )
    .await
    .unwrap();
    let a = fixture::account(&c, "idmfa1-dpop-actor").await.unwrap();
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let secret = keys["secret"].as_str().unwrap();

    let result: Result<(), Err> = async {
        c.execute(
            "UPDATE users SET password_hash=$2,totp_enabled=true,totp_secret_enc=pgp_sym_encrypt($3,$4),totp_enabled_at=now(),factor_generation=2 WHERE id=$1",
            &[&a.user, &bcrypt::hash("Password1!", 4)?, &SECRET, &ENC],
        )
        .await?;
        let mut cfg = Config::for_secret(secret.into());
        cfg.db_encryption_key = ENC.into();
        cfg.signing_alg = "ES256".into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?;
        let srv = auth_server(
            Arc::new(
                AuthServer::load(exec.clone(), cfg)
                    .await?
                    .with_threat_gate(db.worker_dsn())
                    .await?,
            ),
        )
        .await;

        let dkey = common::dpop::key(41);
        let (jwk, jkt) = common::dpop::jwk_and_jkt(&dkey);
        let email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);

        // 1. Bound session on /auth/totp/setup, /auth/totp/confirm, /auth/totp/remove/begin, /auth/totp/remove.
        let tok1 = common::dpop::bound_access_jwt(secret, a.user, &email, "idmfa1-dpop-1", &jkt);
        let auth1 = format!("Bearer {tok1}");
        let grant_hash = format!("{:x}", Sha256::digest(b"idmfa1-dpop-reauth"));
        c.execute(
            "INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,bound_factor_generation,token_scope,expires_at) VALUES($1,$2,'idmfa1-dpop-1','totp.replace','totp',2,'session',now()+interval '5 minutes')",
            &[&grant_hash, &a.user],
        )
        .await?;

        let (st, hs, raw) = request(
            srv.addr,
            "GET",
            "/auth/totp/setup",
            String::new(),
            &[("authorization", &auth1), ("x-mfa-reauth", "idmfa1-dpop-reauth")],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "GET",
            "http://auth.idmfa1.test/auth/totp/setup",
            Some(&tok1),
            "j-totp-setup",
        );
        let (st, _, raw) = request(
            srv.addr,
            "GET",
            "/auth/totp/setup",
            String::new(),
            &[
                ("authorization", &auth1),
                ("x-mfa-reauth", "idmfa1-dpop-reauth"),
                ("dpop", &p),
            ],
        )
        .await?;
        assert_eq!(st, 200, "totp/setup with DPoP: {raw}");
        let setup_v: Value = serde_json::from_str(&raw)?;
        let eid = setup_v["enrollment_id"].as_str().ok_or("enrollment_id")?;
        let uri = setup_v["provisioning_uri"].as_str().ok_or("provisioning_uri")?;
        let pending_secret = uri.split("secret=").nth(1).unwrap().split('&').next().unwrap();
        let confirm_code = setjoin_identity::totp::code(pending_secret, common::dpop::now()).unwrap();
        let confirm_body = json!({"code": confirm_code, "enrollment_id": eid, "reauth_token": "idmfa1-dpop-reauth"}).to_string();

        let (st, hs, raw) = request(
            srv.addr,
            "POST",
            "/auth/totp/confirm",
            confirm_body.clone(),
            &[("authorization", &auth1), ("x-mfa-reauth", "idmfa1-dpop-reauth")],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa1.test/auth/totp/confirm",
            Some(&tok1),
            "j-totp-confirm",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/totp/confirm",
            confirm_body,
            &[
                ("authorization", &auth1),
                ("x-mfa-reauth", "idmfa1-dpop-reauth"),
                ("dpop", &p),
            ],
        )
        .await?;
        assert_eq!(st, 204, "totp/confirm with DPoP: {raw}");

        // Restore SECRET and test remove/begin + remove with fresh JTI.
        c.execute(
            "UPDATE users SET totp_enabled=true,totp_secret_enc=pgp_sym_encrypt($2,$3),last_totp_used_at=NULL WHERE id=$1",
            &[&a.user, &SECRET, &ENC],
        )
        .await?;
        c.execute("DELETE FROM totp_counter_claims WHERE user_id=$1", &[&a.user])
            .await?;
        let tok2 = common::dpop::bound_access_jwt(secret, a.user, &email, "idmfa1-dpop-2", &jkt);
        let auth2 = format!("Bearer {tok2}");
        let remove_code = setjoin_identity::totp::code(SECRET, common::dpop::now()).unwrap();
        let begin_body = json!({"password": "Password1!", "code": remove_code}).to_string();

        let (st, hs, raw) = request(
            srv.addr,
            "POST",
            "/auth/totp/remove/begin",
            begin_body.clone(),
            &[("authorization", &auth2)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa1.test/auth/totp/remove/begin",
            Some(&tok2),
            "j-totp-rem-begin",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/totp/remove/begin",
            begin_body,
            &[("authorization", &auth2), ("dpop", &p)],
        )
        .await?;
        assert_eq!(st, 200, "totp/remove/begin with DPoP: {raw}");
        let step_up = serde_json::from_str::<Value>(&raw)?["step_up_token"]
            .as_str()
            .ok_or("step_up_token")?
            .to_owned();

        let rem_body = json!({"step_up_token": step_up, "confirm": "REMOVE"}).to_string();
        let (st, hs, raw) = request(
            srv.addr,
            "POST",
            "/auth/totp/remove",
            rem_body.clone(),
            &[("authorization", &auth2)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa1.test/auth/totp/remove",
            Some(&tok2),
            "j-totp-rem",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/totp/remove",
            rem_body,
            &[("authorization", &auth2), ("dpop", &p)],
        )
        .await?;
        assert_eq!(st, 204, "totp/remove with DPoP: {raw}");

        // 2. POST /auth/totp/verify token binding: OFF / ON / malformed / DB fault.
        c.execute(
            "UPDATE users SET totp_enabled=true,totp_secret_enc=pgp_sym_encrypt($2,$3),last_totp_used_at=NULL WHERE id=$1",
            &[&a.user, &SECRET, &ENC],
        )
        .await?;
        c.execute("DELETE FROM totp_counter_claims WHERE user_id=$1", &[&a.user])
            .await?;

        let mfa_tok = common::dpop::mfa_pending_jwt(secret, a.user, &email, "idmfa1-dpop-mfa");
        let verify_code = setjoin_identity::totp::code(SECRET, common::dpop::now()).unwrap();
        let v_valid = json!({"mfa_token": mfa_tok, "code": verify_code, "dpop_jwk": jwk}).to_string();

        // Toggle OFF -> unbound.
        let (st, _, raw) = request(srv.addr, "POST", "/auth/totp/verify", v_valid.clone(), &[]).await?;
        assert_eq!(st, 200, "totp/verify toggle OFF: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        // Toggle ON -> bound access + refresh.
        c.execute("UPDATE users SET last_totp_used_at=NULL WHERE id=$1", &[&a.user])
            .await?;
        c.execute("DELETE FROM totp_counter_claims WHERE user_id=$1", &[&a.user])
            .await?;
        c.execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.token_binding'",
            &[],
        )
        .await?;
        let (st, _, raw) = request(srv.addr, "POST", "/auth/totp/verify", v_valid.clone(), &[]).await?;
        assert_eq!(st, 200, "totp/verify toggle ON: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(
            common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );
        assert_eq!(
            common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );

        // Toggle ON + malformed dpop_jwk -> unbound.
        c.execute("UPDATE users SET last_totp_used_at=NULL WHERE id=$1", &[&a.user])
            .await?;
        c.execute("DELETE FROM totp_counter_claims WHERE user_id=$1", &[&a.user])
            .await?;
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/totp/verify",
            json!({"mfa_token": mfa_tok, "code": verify_code, "dpop_jwk": {"kty": "RSA"}}).to_string(),
            &[],
        )
        .await?;
        assert_eq!(st, 200, "totp/verify malformed dpop_jwk: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        // DB fault reading feature.token_binding returns 500 BEFORE totp_counter_claims consumption.
        if db.app.is_some() {
            c.execute("UPDATE users SET last_totp_used_at=NULL WHERE id=$1", &[&a.user])
                .await?;
            c.execute("DELETE FROM totp_counter_claims WHERE user_id=$1", &[&a.user])
                .await?;
            let guard = revoke::table(&db.dsn, &c, &exec, "feature_toggles").await?;
            let call = request(srv.addr, "POST", "/auth/totp/verify", v_valid, &[]).await;
            guard.restore(&c).await?;
            let (st, _, raw) = call?;
            assert_eq!(st, 500, "totp/verify token_binding DB fault: {raw}");
            let claims_rows: i64 = c
                .query_one(
                    "SELECT count(*) FROM totp_counter_claims WHERE user_id=$1",
                    &[&a.user],
                )
                .await?
                .get(0);
            assert_eq!(claims_rows, 0, "DB fault must abort before TOTP consumption");
        }

        srv.close().await;
        Ok(())
    }
    .await;

    for tbl in [
        "totp_counter_claims",
        "totp_removal_step_ups",
        "mfa_reauth_step_ups",
        "totp_pending_enrollments",
        "session_revocations",
        "auth_event_log",
        "login_events",
        "sessions",
        "oauth_tokens",
    ] {
        let _ = c
            .execute(&format!("DELETE FROM {tbl} WHERE user_id=$1"), &[&a.user])
            .await;
    }
    common::assert_receipts_unchanged(&c, &receipt_ids).await;
    let _ = fixture::remove(&c, &a).await;
    for (key, saved) in [
        ("feature.rate_limit", saved_rate),
        ("feature.token_binding", saved_tb),
        ("feature.require_mfa", saved_require_mfa),
    ] {
        if let Some(prev) = saved {
            let _ = c
                .execute(
                    "INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
                    &[&key, &prev],
                )
                .await;
        } else {
            let _ = c
                .execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                .await;
        }
    }
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn dpop_totp_bootstrap_confirm_issuance() {
    use sha2::{Digest, Sha256};
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA1-dpop-boot").expect("assigned DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let receipt_ids = common::receipt_ids(&c).await;
    let saved_rate = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    let saved_tb = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.token_binding'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    let saved_require_mfa = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.require_mfa'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    c.execute(
        "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.token_binding',false),('feature.require_mfa',true) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
        &[],
    )
    .await
    .unwrap();
    let a = fixture::account(&c, "idmfa1-dpop-boot").await.unwrap();
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let secret = keys["secret"].as_str().unwrap();

    let result: Result<(), Err> = async {
        let email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let mfa_tok = common::dpop::mfa_pending_jwt(secret, a.user, &email, "idmfa1-dpop-boot");
        let tok_hash = format!("{:x}", Sha256::digest(mfa_tok.as_bytes()));

        let mut cfg = Config::for_secret(secret.into());
        cfg.db_encryption_key = ENC.into();
        cfg.signing_alg = "ES256".into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?;
        let srv = auth_server(
            Arc::new(
                AuthServer::load(exec.clone(), cfg)
                    .await?
                    .with_threat_gate(db.worker_dsn())
                    .await?,
            ),
        )
        .await;

        let dkey = common::dpop::key(42);
        let (jwk, jkt) = common::dpop::jwk_and_jkt(&dkey);

        let reseed = || async {
            c.execute("UPDATE users SET totp_enabled=false,totp_secret_enc=NULL,totp_enabled_at=NULL,mfa_exempt=false,push_mfa_enabled=false,last_totp_used_at=NULL,factor_generation=2 WHERE id=$1", &[&a.user]).await?;
            c.execute("DELETE FROM totp_counter_claims WHERE user_id=$1", &[&a.user]).await?;
            c.execute("DELETE FROM mfa_reauth_step_ups WHERE user_id=$1", &[&a.user]).await?;
            c.execute("DELETE FROM totp_pending_enrollments WHERE user_id=$1", &[&a.user]).await?;
            c.execute(
                "INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,bound_factor_generation,token_scope,target_ref,expires_at) VALUES($1,$2,'idmfa1-dpop-boot','bootstrap.totp.enroll','password',2,'mfa_pending',$3,now()+interval '5 minutes')",
                &[&tok_hash, &a.user, &ENROLLMENT],
            ).await?;
            c.execute(
                "INSERT INTO totp_pending_enrollments(id,user_id,secret_enc,staged_by_jti,staged_via,expires_at) VALUES($1::text::uuid,$2,pgp_sym_encrypt($3,$4),'idmfa1-dpop-boot','enroll_setup',now()+interval '15 minutes')",
                &[&ENROLLMENT, &a.user, &STAGED, &ENC],
            ).await?;
            Ok::<_, Err>(())
        };

        let code = setjoin_identity::totp::code(STAGED, common::dpop::now()).unwrap();
        let valid_body =
            json!({"mfa_token": mfa_tok, "code": code, "enrollment_id": ENROLLMENT, "dpop_jwk": jwk})
                .to_string();

        // 1. Toggle OFF -> unbound.
        reseed().await?;
        let (st, _, raw) =
            request(srv.addr, "POST", "/auth/totp/enroll/confirm", valid_body.clone(), &[]).await?;
        assert_eq!(st, 200, "bootstrap/confirm toggle OFF: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        // 2. Toggle ON -> bound access + refresh.
        reseed().await?;
        c.execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.token_binding'",
            &[],
        )
        .await?;
        let (st, _, raw) =
            request(srv.addr, "POST", "/auth/totp/enroll/confirm", valid_body.clone(), &[]).await?;
        assert_eq!(st, 200, "bootstrap/confirm toggle ON: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(
            common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );
        assert_eq!(
            common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );

        // 3. Toggle ON + malformed dpop_jwk -> unbound.
        reseed().await?;
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/totp/enroll/confirm",
            json!({"mfa_token": mfa_tok, "code": code, "enrollment_id": ENROLLMENT, "dpop_jwk": {"kty": "EC"}}).to_string(),
            &[],
        )
        .await?;
        assert_eq!(st, 200, "bootstrap/confirm malformed dpop_jwk: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        // 4. DB fault reading feature.token_binding returns 500 BEFORE factor promotion.
        if db.app.is_some() {
            reseed().await?;
            let guard = revoke::table(&db.dsn, &c, &exec, "feature_toggles").await?;
            let call = request(srv.addr, "POST", "/auth/totp/enroll/confirm", valid_body, &[]).await;
            guard.restore(&c).await?;
            let (st, _, raw) = call?;
            assert_eq!(st, 500, "bootstrap/confirm token_binding DB fault: {raw}");
            let enabled: bool = c
                .query_one("SELECT totp_enabled FROM users WHERE id=$1", &[&a.user])
                .await?
                .get(0);
            assert!(!enabled, "DB fault must abort before promoting TOTP");
        }

        srv.close().await;
        Ok(())
    }
    .await;

    for tbl in [
        "totp_counter_claims",
        "totp_removal_step_ups",
        "mfa_reauth_step_ups",
        "totp_pending_enrollments",
        "session_revocations",
        "auth_event_log",
        "login_events",
        "sessions",
        "oauth_tokens",
    ] {
        let _ = c
            .execute(&format!("DELETE FROM {tbl} WHERE user_id=$1"), &[&a.user])
            .await;
    }
    common::assert_receipts_unchanged(&c, &receipt_ids).await;
    let _ = fixture::remove(&c, &a).await;
    for (key, saved) in [
        ("feature.rate_limit", saved_rate),
        ("feature.token_binding", saved_tb),
        ("feature.require_mfa", saved_require_mfa),
    ] {
        if let Some(prev) = saved {
            let _ = c
                .execute(
                    "INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
                    &[&key, &prev],
                )
                .await;
        } else {
            let _ = c
                .execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                .await;
        }
    }
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    result.unwrap();
}

macro_rules! lost_mfa_commit {
    ($test:ident, $route:literal, $sql:literal, $action:literal) => {
        #[tokio::test]
        async fn $test() -> Result<(), Err> {
            for cut in [CommitCut::BeforeCommit, CommitCut::AfterCommit] {
                exercise($route, "success", Some(($sql, $action, cut))).await?;
            }
            Ok(())
        }
    };
}

lost_mfa_commit!(
    lost_step_up,
    "begin",
    "rust_identity_totp_cycle(",
    "TOTP step-up"
);
lost_mfa_commit!(
    lost_setup,
    "setup",
    "rust_identity_totp_setup(",
    "TOTP setup"
);
lost_mfa_commit!(
    lost_confirm,
    "confirm",
    "rust_identity_totp_confirm(",
    "TOTP confirmation"
);
lost_mfa_commit!(
    lost_enrollment_setup,
    "bootstrap-setup",
    "rust_identity_totp_bootstrap_setup(",
    "TOTP setup"
);
lost_mfa_commit!(
    lost_verification,
    "verify",
    "rust_identity_totp_cycle(",
    "TOTP verification"
);
lost_mfa_commit!(
    lost_verification_mint,
    "verify",
    "rust_identity_mfa_mint(",
    "Token issuance"
);
lost_mfa_commit!(
    lost_bootstrap_grant,
    "login-bootstrap",
    "rust_identity_mfa_bootstrap_grant(",
    "MFA challenge"
);
