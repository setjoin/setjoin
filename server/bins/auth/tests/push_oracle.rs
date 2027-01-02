//! Push, recovery and possession contracts through independently mounted HTTP
//! listeners, with two committed principals and per-request state checks.
use crate::{commit, common, revoke};
use common::{
    factors,
    http::{digest, fresh_id, timestamp},
    listener::{auth_server, gateway},
};
use factors::{audit, problem};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check, fixture, harness::Db};
use std::sync::Arc;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Err = Box<dyn std::error::Error + Send + Sync>;

use tokio_postgres::Client;
type Expected = (u16, Value, Value);

#[path = "push_oracle/action.rs"]
mod action;
#[path = "push_oracle/management.rs"]
mod management;
#[path = "push_oracle/recovery.rs"]
mod recovery;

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
        .header("host", "auth.idmfa3.test")
        .header("user-agent", "IDMFA3 oracle");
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

const VAPID: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
fn device_key_hex() -> String {
    use base64::Engine;
    let bytes=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode("BG_wO5SSQc4drdQ1GeaWDgqFtBppoFwygQOqK84VlMoWPE91OlW_AdxT9sCwx-7ni0DG_30lqW4igrmJzvccFEo").unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn config(db: &Db) -> Result<Config, Err> {
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;
    let mut cfg = Config::for_secret(keys["secret"].as_str().unwrap().into());
    cfg.dsn = db.app_dsn().to_owned();
    cfg.worker_dsn = Some(db.worker_dsn().to_owned());
    cfg.signing_alg = "ES256".into();
    cfg.db_encryption_key = "2".repeat(64);
    cfg.vapid_private_key = VAPID.into();
    Ok(cfg)
}

fn wire(status: u16, body: Value) -> Expected {
    (
        status,
        json!({"content-type":"application/json","cache-control":"no-store"}),
        body,
    )
}

async fn get(route: &str, kind: &str) -> Result<(), Err> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA3").expect("assigned DB required");
    let c = db.connect().await?;
    common::signing_key(&c).await;
    let mut cfg = config(&db)?;
    if kind == "absent-key" {
        cfg.vapid_private_key.clear()
    }
    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?;
    let server = auth_server(Arc::new(
        AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate(db.worker_dsn())
            .await?,
    ))
    .await;
    let gw = gateway(server.addr, route.ends_with("-subtree")).await;
    let result=async{
    let path = match route {
        "vapid" => "/auth/push/vapid-key",
        "push-subtree" => {
            if kind == "invalid-input" {
                "/auth/push/vapid-key"
            } else {
                "/auth/push/unknown"
            }
        }
        "backup-subtree" => {
            if kind == "invalid-input" {
                "/auth/backup-codes/verify"
            } else {
                "/auth/backup-codes/unknown"
            }
        }
        _ => unreachable!(),
    };
    let method = if kind == "head" {
        "HEAD"
    } else if route.ends_with("-subtree") && kind == "invalid-input" {
        "DELETE"
    } else {
        "GET"
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let foreign=format!("Bearer {}",crate::common::sign_es256_fixture(&json!({"uid":336999,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"exp":now+3600}).to_string()));
    let payload = if kind == "invalid-input" { "{" } else { "" };
    let headers = match kind {
        "cross-tenant" => vec![("authorization", foreign.as_str())],
        "invalid-input" => vec![("authorization", "Bearer broken")],
        _ => vec![],
    };
    let response = request(gw.addr, method, path, payload.into(), &headers).await?;

    let mut expected=match (route,kind) {
      ("vapid","absent-key")=>{
          let mut err=problem(404,path,"push not configured");
          err.2["type"]=json!("https://setjoin.com/errors/not-found");
          err
      }
      ("vapid",_)=>{
          let signing=p256::ecdsa::SigningKey::from_slice(&URL_SAFE_NO_PAD.decode(VAPID)?)?;
          let key=URL_SAFE_NO_PAD.encode(signing.verifying_key().to_sec1_point(false).as_bytes());
          let text=json!({"vapid_public_key":key}).to_string()+"\n";
          wire(200,json!(text))
      }
      (_,"invalid-input")=>(405,json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff",
         "allow":if route=="push-subtree"{"GET, HEAD"}else{"POST"}}),json!("Method Not Allowed\n")),
      _=>(404,json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"}),json!("404 page not found\n"))
    };
    if method=="HEAD"{
        expected.1["content-length"]=json!(expected.2.as_str().unwrap().len().to_string());
        expected.2=json!("");
    }
    factors::verify(path,response,expected)?;
    let (_,_,metrics)=request(gw.addr,"GET","/_gateway/metrics",String::new(),&[]).await?;
    assert!(setjoin_conformance::active_metrics(&metrics));
    Ok(())
    }.await;
    gw.close().await;
    server.close().await;
    result
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum Action {
    Password,
    Totp,
    Generate,
    Backup,
    Register,
    Verify,
    Status,
    Approve,
    SendPush,
    Login,
    RecoveryBegin,
    RecoveryVerify,
    ManagementBegin,
    ManagementFinish,
}

use Action::*;

async fn lock_http_fixture(c: &Client) -> Result<(), Err> {
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('identity-http-fixtures',0)),
                pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    // The gateway peer is shared even when each account is fresh. The gate
    // checks its lockout independently of feature.rate_limit.
    c.execute(
        "DELETE FROM auth_lockouts WHERE lockout_key=$1",
        &[&format!("ip:{}", std::net::Ipv4Addr::LOCALHOST)],
    )
    .await?;
    Ok(())
}

impl Action {
    fn path(self) -> &'static str {
        match self {
            Password => "/auth/mfa/reauth",
            Totp => "/auth/mfa/possession/totp",
            Generate => "/auth/backup-codes/generate",
            Backup => "/auth/backup-codes/verify",
            Register => "/auth/device/register",
            Verify => "/auth/push/verify",
            Status => "/auth/push/status",
            Approve => "/auth/mfa/approve",
            SendPush => "/auth/mfa/push/send",
            Login => "/auth/login",
            RecoveryBegin => "/auth/forgot-password/begin",
            RecoveryVerify => "/auth/forgot-password/verify",
            ManagementBegin => "/auth/mfa/possession/webauthn/begin",
            ManagementFinish => "/auth/mfa/possession/webauthn/finish",
        }
    }

    async fn run(self, kind: &str) -> Result<(), Err> {
        let _serial = SERIAL.lock().await;
        // A new pair of fixtures for each registration proves the operation
        // actually runs on each listener, including retries and commit cuts.
        self.at(kind, false).await?;
        if matches!(self, Register | Login) {
            self.at(kind, true).await?
        }
        Ok(())
    }

    async fn at(self, kind: &str, public: bool) -> Result<(), Err> {
        let db = Db::for_case("IDMFA3").unwrap();
        let c = db.connect().await?;
        lock_http_fixture(&c).await?;
        common::signing_key(&c).await;
        let receipts = common::receipt_ids(&c).await;
        let a = fixture::account(&c, "idmfa3-actor").await?;
        let b = fixture::account(&c, "idmfa3-foreign").await?;
        let rate = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
                &[],
            )
            .await?
            .map(|r| r.get::<_, bool>(0));
        c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",&[]).await?;
        for (uid, password) in [(a.user, "Password1!"), (b.user, "Foreign1!")] {
            c.execute(
                "UPDATE users SET password_hash=$2,factor_generation=2 WHERE id=$1",
                &[&uid, &bcrypt::hash(password, 4)?],
            )
            .await?;
            c.execute("INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,bound_factor_generation,token_scope,expires_at) VALUES(encode(digest(($1::bigint)::text,'sha256'),'hex'),$1,'prior','totp.enroll','password',2,'session',now()+interval '5 minutes')",&[&uid]).await?;
        }
        let actor_email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let foreign_email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&b.user])
            .await?
            .get(0);

        let recovery = matches!(self, RecoveryBegin | RecoveryVerify);
        let threat_flags = if recovery {
            let threat_flags=c.query("SELECT key,enabled FROM feature_toggles WHERE key IN ('feature.threat_feed','feature.geo_block','feature.spray_detect','feature.captcha','feature.tarpit')",&[]).await?;
            c.execute("UPDATE feature_toggles SET enabled=false WHERE key IN ('feature.threat_feed','feature.geo_block','feature.spray_detect','feature.captcha','feature.tarpit')",&[]).await?;

            threat_flags
        } else {
            vec![]
        };
        let result=async{
        if !matches!(self,Password|Totp){
    for (uid, code) in [(a.user, "fixture-backup"), (b.user, "foreign-backup")] {
        c.execute(
            "UPDATE users SET totp_backup_codes_enc=$2 WHERE id=$1",
            &[&uid, &vec![bcrypt::hash(code, 4)?]],
        )
        .await?;
    }

            let operation=if self==Register{"device.register.native"}else{"recovery.regenerate"};
            c.execute("UPDATE mfa_reauth_step_ups SET token_hash=encode(digest('idmfa3-backup-proof','sha256'),'hex'),session_jti='idmfa3-actor',operation=$2 WHERE user_id=$1",&[&a.user,&operation]).await?;
    if kind == "unused-target" {
        c.execute(
            "UPDATE mfa_reauth_step_ups SET target_ref='unused-target' WHERE user_id=$1",
            &[&a.user],
        )
        .await?;
    }

        }
        if matches!(self,Login|RecoveryBegin|RecoveryVerify|ManagementBegin|ManagementFinish){
    c.execute(
        "UPDATE users SET push_mfa_enabled=true,totp_enabled=$2 WHERE id=$1",
        &[&a.user, &(!kind.starts_with("push-only"))],
    )
    .await?;

        }
        let mut trial=Trial{
            c:&c, a:&a,b:&b, actor_email:&actor_email, foreign_email:&foreign_email,kind, action:self,
            user:if kind=="cross-tenant"{b.user}else{a.user},
            now:jiff::Timestamp::now().as_second(), token:String::new(),payload:String::new(),headers:vec![],
        };
        trial.prepare().await?;
        trial.exercise(&db,public).await
    }.await;
        if kind == "fault-budget" {
            c.batch_execute("DROP TRIGGER IF EXISTS idmfa3_budget_fault ON auth_lockouts;DROP FUNCTION IF EXISTS idmfa3_budget_fault()").await?;
        }
        if let Some(table) = management::fault_table(kind) {
            c.batch_execute(&format!("DROP TRIGGER IF EXISTS idmfa3_possession_fault ON {table};DROP FUNCTION IF EXISTS idmfa3_possession_fault()")).await?;
        }
        for uid in [a.user, b.user] {
            c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE user_id={uid};COMMIT")).await?;
            for table in [
                "mfa_reauth_step_ups",
                "push_mfa_challenges",
                "push_devices",
                "auth_event_log",
                "login_events",
                "sessions",
                "oauth_tokens",
                "webauthn_ceremonies",
                "passkey_credentials",
                "totp_counter_claims",
            ] {
                c.execute(&format!("DELETE FROM {table} WHERE user_id=$1"), &[&uid])
                    .await?;
            }
        }
        let peer = std::net::Ipv4Addr::LOCALHOST;
        c.execute(
            "DELETE FROM auth_lockouts WHERE lockout_key=ANY($1::text[])",
            &[&vec![
                format!("ip:{peer}"),
                format!("user:{actor_email}"),
                format!("user:{foreign_email}"),
                format!("ip_user:{peer}:{actor_email}"),
                format!("ip_user:{peer}:{foreign_email}"),
                format!("recovery_user:{}", a.user),
                format!("recovery_user:{}", b.user),
                format!("push_user:{}", a.user),
                format!("push_user:{}", b.user),
            ]],
        )
        .await?;
        c.execute(
            "DELETE FROM auth_event_log WHERE email=ANY($1::text[])",
            &[&vec![actor_email, foreign_email]],
        )
        .await?;
        common::assert_receipts_unchanged(&c, &receipts).await;
        fixture::remove(&c, &a).await?;
        fixture::remove(&c, &b).await?;
        if let Some(rate) = rate {
            c.execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.rate_limit'",
                &[&rate],
            )
            .await?;
        } else {
            c.execute(
                "DELETE FROM feature_toggles WHERE key='feature.rate_limit'",
                &[],
            )
            .await?;
        }
        for row in threat_flags {
            let key: String = row.get(0);
            let enabled: bool = row.get(1);
            c.execute(
                "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                &[&key, &enabled],
            )
            .await?;
        }
        result
    }
}

struct Trial<'a> {
    c: &'a Client,
    a: &'a fixture::Account,
    b: &'a fixture::Account,
    actor_email: &'a str,
    foreign_email: &'a str,
    action: Action,
    kind: &'a str,
    user: i64,
    now: i64,
    token: String,
    payload: String,
    headers: Vec<(&'static str, String)>,
}

impl Trial<'_> {
    fn account(&self) -> factors::SignIn<'_> {
        factors::SignIn {
            user: self.a.user,
            email: self.actor_email,
            agent: "IDMFA3 oracle",
            started: self.now,
        }
    }
    fn cut(&self) -> &str {
        self.kind.strip_prefix("push-").unwrap_or(self.kind)
    }
    fn committed_only(&self) -> bool {
        self.cut() == "commit-after"
    }

    async fn prepare(&mut self) -> Result<(), Err> {
        match self.action {
            RecoveryBegin | RecoveryVerify => self.prepare_recovery().await,
            ManagementBegin | ManagementFinish => self.prepare_management().await,
            _ => self.prepare_action().await,
        }
    }

    fn command(&self) -> (&'static str, &'static str) {
        match self.action {
            Password => ("rust_identity_possession_issue(", "Re-authentication"),
            Totp => ("rust_identity_possession_totp_issue(", "TOTP possession"),
            Generate => ("rust_identity_backup_generate(", "Recovery-code"),
            Backup => (
                "UPDATE users SET totp_backup_codes_enc=array_remove",
                "Backup-code verification",
            ),
            Register => (
                "rust_identity_native_register(",
                "Native device registration",
            ),
            Status => (
                "UPDATE push_mfa_challenges SET session_id=NULL",
                "Push harvest",
            ),
            Approve => ("rust_identity_push_approval_finish(", "Push approval"),
            SendPush => ("INSERT INTO push_mfa_challenges(", "Push challenge"),
            RecoveryVerify if self.kind.starts_with("push-") => {
                ("rust_identity_recovery_push_finish(", "")
            }
            RecoveryVerify => ("rust_identity_totp_cycle(", ""),
            ManagementBegin => (
                "rust_identity_possession_webauthn_begin(",
                "Management ceremony",
            ),
            ManagementFinish => (
                "rust_identity_possession_webauthn_finish(",
                "Management proof",
            ),
            RecoveryBegin | Login | Verify => unreachable!(),
        }
    }

    async fn setup(
        &self,
        db: &Db,
        cfg: &mut Config,
    ) -> Result<(setjoin_pg::AppPool, Option<FaultWire>), Err> {
        let pool = |dsn: &str, size| setjoin_pg::AppPool::from_dsn(dsn, size).map_err(|e| e.0);
        if !self.cut().starts_with("commit-") {
            return Ok((pool(db.app_dsn(), 4)?, None));
        }
        let cut = if self.cut() == "commit-before" {
            commit::CommitCut::BeforeCommit
        } else {
            commit::CommitCut::AfterCommit
        };
        let (command, _) = self.command();
        if self.action == SendPush || self.kind.starts_with("push-commit-") {
            let (dsn, task) =
                commit::multiplex_commit_cut_proxy(db.worker_dsn(), cut, command).await;
            cfg.worker_dsn = Some(dsn);
            Ok((pool(db.app_dsn(), 4)?, Some(FaultWire(task))))
        } else {
            let (dsn, task) = commit::commit_cut_proxy(db.app_dsn(), cut, command).await;
            Ok((pool(&dsn, 1)?, Some(FaultWire(task))))
        }
    }

    async fn exercise(&self, db: &Db, public: bool) -> Result<(), Err> {
        let mut cfg = config(db)?;
        let (exec, mut wire) = self.setup(db, &mut cfg).await?;
        let server = auth_server(Arc::new(
            AuthServer::load(exec, cfg)
                .await?
                .with_threat_gate(db.worker_dsn())
                .await?,
        ))
        .await;
        // The management CSRF case first exercises the auth handler, then the
        // public gateway's own refusal and its full API header profile.
        let gw = if !public && self.kind == "csrf" {
            common::listener::routed_gateway(server.addr, true, setjoind::RouteTable::default())
                .await
        } else {
            gateway(server.addr, public).await
        };
        let result = async {
            let path = self.action.path();
            let headers = self
                .headers
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect::<Vec<_>>();
            let mut listener = db.listen("session_revoke").await?;
            let since: String = self
                .c
                .query_one("SELECT clock_timestamp()::text", &[])
                .await?
                .get(0);
            let mut before = self.snapshot(self.c, &since).await?;
            let count = match self.kind {
                "ip-limit" => 11,
                "repeat" | "lockout" | "push-lockout" | "push-replay" | "budget-refused"
                | "near-lock" | "csrf" => 2,
                _ => 1,
            };
            for step in 0..count {
                let payload = match (self.kind, step) {
                    ("push-lockout", 1) => {
                        let mut v: Value = serde_json::from_str(&self.payload)?;
                        v["answer"] = json!("42");
                        v.to_string()
                    }
                    ("near-lock", 1) => management::valid_assertion()?,
                    _ => self.payload.clone(),
                };
                let addr = if step == 0 && self.kind == "csrf" {
                    server.addr
                } else {
                    gw.addr
                };
                let started = std::time::Instant::now();
                let reply = request(addr, "POST", path, payload, &headers).await?;
                if self.action == RecoveryBegin
                    && self.kind != "invalid-input"
                    && started.elapsed() < std::time::Duration::from_millis(90)
                {
                    return Err("recovery begin returned before the response floor".into());
                }
                let after = if let Some(mut fault) = wire.take() {
                    let cut =
                        tokio::time::timeout(std::time::Duration::from_secs(10), &mut fault.0)
                            .await???;
                    assert_eq!(
                        cut,
                        if self.committed_only() {
                            commit::CommitCut::AfterCommit
                        } else {
                            commit::CommitCut::BeforeCommit
                        }
                    );
                    self.snapshot(&db.connect().await?, &since).await?
                } else {
                    self.snapshot(self.c, &since).await?
                };
                let mut wanted = before;
                let expected = match self.action {
                    RecoveryBegin | RecoveryVerify => {
                        self.recovery(step, &reply.2, &mut wanted, &after)?
                    }
                    _ if self.cut() == "commit-before" => self.indeterminate(),
                    ManagementBegin | ManagementFinish => {
                        self.management(step, &reply.2, &mut wanted, &after)?
                    }
                    _ => self.outcome(step, &reply.2, &mut wanted, &after).await?,
                };
                if self.cut().starts_with("commit-") {
                    fault_probe(db, self.c, self.a, self.b).await?;
                }
                factors::verify(path, reply, expected)?;
                check::same("account, proof, audit and receipts", &wanted, &after)?;
                assert!(
                    listener.drain(self.c).await?.is_empty(),
                    "unexpected revocation"
                );
                before = after;
            }
            let (_, _, metrics) =
                request(gw.addr, "GET", "/_gateway/metrics", String::new(), &[]).await?;
            assert!(setjoin_conformance::active_metrics(&metrics));
            Ok::<(), Err>(())
        }
        .await;
        gw.close().await;
        server.close().await;
        result
    }
}

struct FaultWire(tokio::task::JoinHandle<std::io::Result<commit::CommitCut>>);
impl Drop for FaultWire {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn fault_probe(
    db: &Db,
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
) -> Result<(), Err> {
    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).map_err(|e| e.0)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let proof = |uid| {
        let claims = json!({"uid":uid,"typ":"access","jti":"idmfa3-fresh-lookup","iat":now,"exp":now+3600,"iss":"mailserver","aud":["mailserver-gateway"]});
        common::sign_es256_fixture(&claims.to_string())
    };
    let actor = common::active_session(&exec, &proof(a.user), a.user).await;
    let foreign = common::active_session(&exec, &proof(b.user), b.user).await;
    assert_ne!(actor.user_id(), foreign.user_id());
    common::assert_disabled(c, &exec, &actor).await;
    c.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,expires_at) VALUES($1,'jti','idmfa3-fresh-lookup','fixture',now()+interval '1 hour')",&[&a.user]).await?;
    let revoked = setjoin_authz::push::revocation(&exec, &actor).await;
    let other = setjoin_authz::push::revocation(&exec, &foreign).await;
    c.execute(
        "DELETE FROM session_revocations WHERE user_id=$1 AND jti='idmfa3-fresh-lookup'",
        &[&a.user],
    )
    .await?;
    assert!(revoked.unwrap());
    assert!(!other.unwrap());
    Ok(())
}

#[tokio::test]
async fn vapid_success() {
    get("vapid", "success").await.unwrap();
}
#[tokio::test]
async fn vapid_cross_tenant() {
    get("vapid", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn vapid_invalid_input() {
    get("vapid", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn reauth_success() {
    Password.run("success").await.unwrap();
}
#[tokio::test]
async fn reauth_cross_tenant() {
    Password.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn reauth_invalid_input() {
    Password.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn reauth_repeat() {
    Password.run("repeat").await.unwrap();
}
#[tokio::test]
async fn possession_totp_success() {
    Totp.run("success").await.unwrap();
}
#[tokio::test]
async fn possession_totp_invalid_input() {
    Totp.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn possession_totp_cross_tenant() {
    Totp.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn possession_totp_repeat() {
    Totp.run("repeat").await.unwrap();
}
#[tokio::test]
async fn possession_totp_lockout() {
    Totp.run("lockout").await.unwrap();
}
#[tokio::test]
async fn backup_generate_success() {
    Generate.run("success").await.unwrap();
}
#[tokio::test]
async fn backup_generate_cross_tenant() {
    Generate.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn backup_generate_invalid_input() {
    Generate.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn backup_generate_repeat() {
    Generate.run("repeat").await.unwrap();
}
#[tokio::test]
async fn backup_generate_unused_target() {
    Generate.run("unused-target").await.unwrap();
}
#[tokio::test]
async fn backup_verify_success() {
    Backup.run("success").await.unwrap();
}
#[tokio::test]
async fn backup_verify_cross_tenant() {
    Backup.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn backup_verify_invalid_input() {
    Backup.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn backup_verify_repeat() {
    Backup.run("repeat").await.unwrap();
}
#[tokio::test]
async fn native_register_success() {
    Register.run("success").await.unwrap();
}
#[tokio::test]
async fn native_register_cross_tenant() {
    Register.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn native_register_invalid_input() {
    Register.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn native_register_repeat() {
    Register.run("repeat").await.unwrap();
}
#[tokio::test]
async fn push_verify_success() {
    Verify.run("success").await.unwrap();
}
#[tokio::test]
async fn push_verify_cross_tenant() {
    Verify.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn push_verify_invalid_input() {
    Verify.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn push_verify_repeat() {
    Verify.run("repeat").await.unwrap();
}
#[tokio::test]
async fn push_status_success() {
    Status.run("success").await.unwrap();
}
#[tokio::test]
async fn push_status_cross_tenant() {
    Status.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn push_status_invalid_input() {
    Status.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn push_status_repeat() {
    Status.run("repeat").await.unwrap();
}
#[tokio::test]
async fn push_status_expired() {
    Status.run("expired").await.unwrap();
}
#[tokio::test]
async fn push_status_foreign_session() {
    Status.run("foreign-session").await.unwrap();
}
#[tokio::test]
async fn push_status_unapproved() {
    Status.run("unapproved").await.unwrap();
}
#[tokio::test]
async fn push_status_legacy() {
    Status.run("legacy").await.unwrap();
}
#[tokio::test]
async fn push_approve_success() {
    Approve.run("success").await.unwrap();
}
#[tokio::test]
async fn push_approve_cross_tenant() {
    Approve.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn push_approve_invalid_input() {
    Approve.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn push_approve_repeat() {
    Approve.run("repeat").await.unwrap();
}
#[tokio::test]
async fn push_approve_wrong_code() {
    Approve.run("wrong-code").await.unwrap();
}
#[tokio::test]
async fn push_approve_lockout() {
    Approve.run("lockout").await.unwrap();
}
#[tokio::test]
async fn push_approve_stale() {
    Approve.run("stale").await.unwrap();
}
#[tokio::test]
async fn push_approve_bad_signature() {
    Approve.run("bad-signature").await.unwrap();
}
#[tokio::test]
async fn push_approve_unknown_field() {
    Approve.run("unknown-field").await.unwrap();
}
#[tokio::test]
async fn push_send_success() {
    SendPush.run("success").await.unwrap();
}
#[tokio::test]
async fn push_send_cross_tenant() {
    SendPush.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn push_send_invalid_input() {
    SendPush.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn push_send_repeat() {
    SendPush.run("repeat").await.unwrap();
}
#[tokio::test]
async fn push_send_user_limit() {
    SendPush.run("user-limit").await.unwrap();
}
#[tokio::test]
async fn push_send_ip_limit() {
    SendPush.run("ip-limit").await.unwrap();
}
#[tokio::test]
async fn push_login_success() {
    Login.run("success").await.unwrap();
}
#[tokio::test]
async fn push_login_push_only() {
    Login.run("push-only").await.unwrap();
}
#[tokio::test]
async fn push_login_fallback_user_limit() {
    Login.run("fallback-user-limit").await.unwrap();
}
#[tokio::test]
async fn push_login_cross_tenant() {
    Login.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn push_login_invalid_input() {
    Login.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn push_login_push_only_user_limit() {
    Login.run("push-only-user-limit").await.unwrap();
}
#[tokio::test]
async fn recovery_begin_success() {
    RecoveryBegin.run("success").await.unwrap();
}
#[tokio::test]
async fn recovery_begin_cross_tenant() {
    RecoveryBegin.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn recovery_begin_invalid_input() {
    RecoveryBegin.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn recovery_begin_repeat() {
    RecoveryBegin.run("repeat").await.unwrap();
}
#[tokio::test]
async fn recovery_verify_success() {
    RecoveryVerify.run("success").await.unwrap();
}
#[tokio::test]
async fn recovery_verify_cross_tenant() {
    RecoveryVerify.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn recovery_verify_invalid_input() {
    RecoveryVerify.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn recovery_verify_repeat() {
    RecoveryVerify.run("repeat").await.unwrap();
}
#[tokio::test]
async fn recovery_verify_push_success() {
    RecoveryVerify.run("push-success").await.unwrap();
}
#[tokio::test]
async fn recovery_verify_push_wrong() {
    RecoveryVerify.run("push-wrong").await.unwrap();
}
#[tokio::test]
async fn recovery_verify_push_lockout() {
    RecoveryVerify.run("push-lockout").await.unwrap();
}
#[tokio::test]
async fn possession_webauthn_begin_success() {
    ManagementBegin.run("success").await.unwrap();
}
#[tokio::test]
async fn possession_webauthn_begin_cross_tenant() {
    ManagementBegin.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn possession_webauthn_begin_invalid_input() {
    ManagementBegin.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn possession_webauthn_begin_repeat() {
    ManagementBegin.run("repeat").await.unwrap();
}
#[tokio::test]
async fn possession_webauthn_finish_success() {
    ManagementFinish.run("success").await.unwrap();
}
#[tokio::test]
async fn possession_webauthn_finish_cross_tenant() {
    ManagementFinish.run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn possession_webauthn_finish_invalid_input() {
    ManagementFinish.run("invalid-input").await.unwrap();
}
#[tokio::test]
async fn possession_webauthn_finish_repeat() {
    ManagementFinish.run("repeat").await.unwrap();
}
#[tokio::test]
async fn push_subtree_success() {
    get("push-subtree", "success").await.unwrap();
}
#[tokio::test]
async fn push_subtree_invalid_input() {
    get("push-subtree", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn push_subtree_cross_tenant() {
    get("push-subtree", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn push_subtree_head() {
    get("push-subtree", "head").await.unwrap();
}
#[tokio::test]
async fn backup_subtree_success() {
    get("backup-subtree", "success").await.unwrap();
}
#[tokio::test]
async fn backup_subtree_cross_tenant() {
    get("backup-subtree", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn backup_subtree_invalid_input() {
    get("backup-subtree", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn backup_subtree_head() {
    get("backup-subtree", "head").await.unwrap();
}
#[tokio::test]
async fn vapid_head() {
    get("vapid", "head").await.unwrap();
}
#[tokio::test]
async fn vapid_absent_key() {
    get("vapid", "absent-key").await.unwrap();
}
#[tokio::test]
async fn commit_grant() {
    for kind in ["commit-before", "commit-after"] {
        Password.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_totp_grant() {
    for kind in ["commit-before", "commit-after"] {
        Totp.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_generate() {
    for kind in ["commit-before", "commit-after"] {
        Generate.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_backup_verify() {
    for kind in ["commit-before", "commit-after"] {
        Backup.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_native_register() {
    for kind in ["commit-before", "commit-after"] {
        Register.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_push_status() {
    for kind in ["commit-before", "commit-after"] {
        Status.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_push_approve() {
    for kind in ["commit-before", "commit-after"] {
        Approve.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_push_send() {
    for kind in ["commit-before", "commit-after"] {
        SendPush.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_webauthn_possession_begin() {
    for kind in ["commit-before", "commit-after"] {
        ManagementBegin.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_webauthn_possession_finish() {
    for kind in ["commit-before", "commit-after"] {
        ManagementFinish.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn recovery_edge_begin_unknown() {
    RecoveryBegin.run("unknown").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_begin_disabled() {
    RecoveryBegin.run("disabled").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_begin_no_factor() {
    RecoveryBegin.run("no-factor").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_begin_push_only() {
    RecoveryBegin.run("push-only").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_begin_budget_refused() {
    RecoveryBegin.run("budget-refused").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_begin_budget_expired() {
    RecoveryBegin.run("budget-expired").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_begin_fault_budget() {
    RecoveryBegin.run("fault-budget").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_totp_wrong() {
    RecoveryVerify.run("totp-wrong").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_totp_locked() {
    RecoveryVerify.run("totp-locked").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_totp_corrupt() {
    RecoveryVerify.run("totp-corrupt").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_budget_refused() {
    RecoveryVerify.run("budget-refused").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_budget_expired() {
    RecoveryVerify.run("budget-expired").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_push_replay() {
    RecoveryVerify.run("push-replay").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_push_foreign() {
    RecoveryVerify.run("push-foreign").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_push_purpose() {
    RecoveryVerify.run("push-purpose").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_push_expired() {
    RecoveryVerify.run("push-expired").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_push_burn() {
    RecoveryVerify.run("push-burn").await.unwrap();
}
#[tokio::test]
async fn recovery_edge_verify_push_spent() {
    RecoveryVerify.run("push-spent").await.unwrap();
}
#[tokio::test]
async fn possession_edge_begin_pending() {
    ManagementBegin.run("pending").await.unwrap();
}
#[tokio::test]
async fn possession_edge_begin_access_wins() {
    ManagementBegin.run("access-wins").await.unwrap();
}
#[tokio::test]
async fn possession_edge_begin_cookie() {
    ManagementBegin.run("cookie").await.unwrap();
}
#[tokio::test]
async fn possession_edge_begin_csrf() {
    ManagementBegin.run("csrf").await.unwrap();
}
#[tokio::test]
async fn possession_edge_begin_media() {
    ManagementBegin.run("media").await.unwrap();
}
#[tokio::test]
async fn possession_edge_begin_locked() {
    ManagementBegin.run("locked").await.unwrap();
}
#[tokio::test]
async fn possession_edge_begin_fault_ceremony() {
    ManagementBegin.run("fault-ceremony").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_pending() {
    ManagementFinish.run("pending").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_access_wins() {
    ManagementFinish.run("access-wins").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_cookie() {
    ManagementFinish.run("cookie").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_operation() {
    ManagementFinish.run("operation").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_locked() {
    ManagementFinish.run("locked").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_near_lock() {
    ManagementFinish.run("near-lock").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_non_uv() {
    ManagementFinish.run("non-uv").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_malformed_assertion() {
    ManagementFinish.run("malformed-assertion").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_expired_ceremony() {
    ManagementFinish.run("expired-ceremony").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_wrong_jti() {
    ManagementFinish.run("wrong-jti").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_wrong_scope() {
    ManagementFinish.run("wrong-scope").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_target_revoked() {
    ManagementFinish.run("target-revoked").await.unwrap();
}
#[tokio::test]
async fn possession_edge_finish_fault_grant() {
    ManagementFinish.run("fault-grant").await.unwrap();
}
#[tokio::test]
async fn commit_recovery_totp() {
    for kind in ["commit-before", "commit-after"] {
        RecoveryVerify.run(kind).await.unwrap();
    }
}
#[tokio::test]
async fn commit_recovery_push() {
    for kind in ["push-commit-before", "push-commit-after"] {
        RecoveryVerify.run(kind).await.unwrap();
    }
}

#[tokio::test]
async fn push_login_rejects_an_explicit_owner() {
    Login.run("unknown-owner").await.unwrap();
}

async fn check_bound_proof(
    c: &Client,
    user: i64,
    raw: &str,
    method: &str,
    operation: &str,
) -> Result<(), Err> {
    let body: Value = serde_json::from_str(raw)?;
    let token = body["reauth_token"]
        .as_str()
        .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("missing grant")?;
    check::same(
        "grant reply",
        &json!({"expires_in":300,"reauth_token":token}),
        &body,
    )?;
    c.query_one("SELECT 1 FROM mfa_reauth_step_ups WHERE user_id=$1 AND token_hash=$2 AND session_jti='idmfa3-dpop-actor'
        AND token_scope='session' AND proof_method=$3 AND operation=$4 AND expires_at=created_at+interval '5 minutes'",
        &[&user,&digest(token),&method,&operation]).await?;
    Ok(())
}

async fn check_bound_ceremony(c: &Client, user: i64, raw: &str, pending: bool) -> Result<(), Err> {
    let body: Value = serde_json::from_str(raw)?;
    let options = &body["publicKey"];
    let challenge = options["challenge"]
        .as_str()
        .ok_or("pending challenge missing")?;
    let (scope, operation) = if pending {
        ("mfa_pending", "bootstrap.totp.enroll")
    } else {
        ("session", "recovery.regenerate")
    };
    c.query_one("SELECT 1 FROM webauthn_ceremonies WHERE user_id=$1 AND challenge_hash=$2 AND session_jti='idmfa3-dpop-actor'
        AND kind='management_assertion' AND token_scope=$3 AND operation=$4 AND expires_at=created_at+interval '5 minutes'",
        &[&user,&digest(challenge),&scope,&operation]).await?;
    Ok(())
}

#[tokio::test]
async fn dpop_push_bound_routes_and_possession_fallthrough() {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA3-dpop-poss").expect("assigned DB required");
    let c = db.connect().await.unwrap();
    lock_http_fixture(&c).await.unwrap();
    common::signing_key(&c).await;
    let receipts = common::receipt_ids(&c).await;
    let a = fixture::account(&c, "idmfa3-dpop-actor").await.unwrap();
    let b = fixture::account(&c, "idmfa3-dpop-foreign").await.unwrap();
    let rate = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    c.execute(
        "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",
        &[],
    )
    .await
    .unwrap();
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let secret = keys["secret"].as_str().unwrap();

    let result: Result<(), Err> = async {
        let actor_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        c.execute(
            "UPDATE users SET password_hash=$2,factor_generation=2,totp_enabled=false,push_mfa_enabled=false WHERE id=$1",
            &[&a.user, &bcrypt::hash("Password1!", 4)?],
        )
        .await?;

        let mut cfg = Config::for_secret(secret.into());
        cfg.dsn = db.app_dsn().to_owned();
            cfg.worker_dsn = Some(db.worker_dsn().to_owned());
    cfg.signing_alg = "ES256".into();
        cfg.db_encryption_key = "2".repeat(64);
        cfg.vapid_private_key = VAPID.into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?;
        let srv = auth_server(
            Arc::new(
                AuthServer::load(exec, cfg)
                    .await?
                    .with_threat_gate(db.worker_dsn())
                    .await?,
            ),
        )
        .await;

        let dkey = common::dpop::key(61);
        let (_, jkt) = common::dpop::jwk_and_jkt(&dkey);
        let email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let bound_tok =
            common::dpop::bound_access_jwt(secret, a.user, &email, "idmfa3-dpop-actor", &jkt);
        let bound_auth = format!("Bearer {bound_tok}");
        let unbound_tok =
            common::dpop::unbound_access_jwt(secret, a.user, &email, "idmfa3-dpop-actor");
        let unbound_cookie = format!("access_token={unbound_tok}");
        let bound_cookie = format!("access_token={bound_tok}");

        // 1. Bound totp_session routes in push.rs: /auth/mfa/reauth, /auth/mfa/possession/totp, /auth/backup-codes/generate.
        let reauth_body = json!({"password": "Password1!", "operation": "totp.enroll"}).to_string();
        let (st, hs, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/reauth",
            reauth_body.clone(),
            &[("authorization", &bound_auth)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa3.test/auth/mfa/reauth",
            Some(&bound_tok),
            "j-reauth",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/reauth",
            reauth_body,
            &[("authorization", &bound_auth), ("dpop", &p)],
        )
        .await?;
        assert_eq!(st, 200, "mfa/reauth with DPoP");
        check_bound_proof(&c,a.user,&raw,"password","totp.enroll").await?;

        // Enable TOTP + passkey now that password-only /auth/mfa/reauth ran cleanly.
        c.execute(
            "UPDATE users SET totp_enabled=true,totp_secret_enc=pgp_sym_encrypt($2,$3) WHERE id=$1",
            &[&a.user, &actor_secret, &"2".repeat(64)],
        )
        .await?;
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-webauthn/vectors.json"
        ))?;
        let vector = &vectors["cases"][0];
        let cred_id = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(vector["id"].as_str().unwrap())?;
        let handle = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(vector["handle"].as_str().unwrap())?;
        let hex = vector["key"].as_str().unwrap();
        let cred_key: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        c.execute(
            "UPDATE users SET webauthn_user_handle=$2 WHERE id=$1",
            &[&a.user, &handle],
        )
        .await?;
        c.execute(
            "INSERT INTO passkey_credentials(id,user_id,public_key,attestation_type,sign_count,uv_capable) VALUES($1,$2,$3,'none',7,true)",
            &[&cred_id, &a.user, &cred_key],
        )
        .await?;

        let totp_code = setjoin_identity::totp::code(actor_secret, common::dpop::now()).unwrap();
        let poss_totp_body = json!({"code": totp_code, "operation": "recovery.regenerate"}).to_string();
        let (st, hs, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/possession/totp",
            poss_totp_body.clone(),
            &[("authorization", &bound_auth)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa3.test/auth/mfa/possession/totp",
            Some(&bound_tok),
            "j-poss-totp",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/possession/totp",
            poss_totp_body,
            &[("authorization", &bound_auth), ("dpop", &p)],
        )
        .await?;
        assert_eq!(st, 200, "mfa/possession/totp with DPoP");
        check_bound_proof(&c,a.user,&raw,"totp","recovery.regenerate").await?;

        c.execute(
            "INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,bound_factor_generation,token_scope,expires_at) VALUES(encode(digest('idmfa3-dpop-backup-proof','sha256'),'hex'),$1,'idmfa3-dpop-actor','recovery.regenerate','totp',2,'session',now()+interval '5 minutes')",
            &[&a.user],
        )
        .await?;
        let gen_body = json!({"reauth_token": "idmfa3-dpop-backup-proof"}).to_string();
        let (st, hs, raw) = request(
            srv.addr,
            "POST",
            "/auth/backup-codes/generate",
            gen_body.clone(),
            &[("authorization", &bound_auth)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa3.test/auth/backup-codes/generate",
            Some(&bound_tok),
            "j-gen-backup",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/backup-codes/generate",
            gen_body,
            &[("authorization", &bound_auth), ("dpop", &p)],
        )
        .await?;
        assert_eq!(st, 200, "backup-codes/generate with DPoP");
        let body:Value=serde_json::from_str(&raw)?;
        let codes=body["backup_codes"].as_array().filter(|v|v.len()==10).ok_or("expected backup codes")?;
        let hashes:Vec<String>=c.query_one("SELECT totp_backup_codes_enc FROM users WHERE id=$1",&[&a.user]).await?.get(0);
        assert_eq!(hashes.len(),codes.len());
        for(code,hash) in codes.iter().zip(hashes){assert!(bcrypt::verify(code.as_str().unwrap(),&hash)?);}


        // 2. possession.rs fallthrough on /auth/mfa/possession/webauthn/begin:
        // Case A: Bound Bearer failing DPoP falls through to ambient unbound cookie -> 200.
        let begin_body = json!({"operation": "recovery.regenerate"}).to_string();
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/possession/webauthn/begin",
            begin_body.clone(),
            &[
                ("authorization", &bound_auth),
                ("cookie", &unbound_cookie),
                ("origin", "http://auth.idmfa3.test"),
            ],
        )
        .await?;
        assert_eq!(st, 200, "possession fallthrough Bearer->cookie");
        check_bound_ceremony(&c,a.user,&raw,false).await?;

        // Case B: Bound Bearer + bound Cookie both failing DPoP fall through to body mfa_token -> 200.
        let mfa_tok =
            common::dpop::mfa_pending_jwt(secret, a.user, &email, "idmfa3-dpop-actor");
        let begin_pending =
            json!({"operation": "bootstrap.totp.enroll", "mfa_token": mfa_tok}).to_string();
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/possession/webauthn/begin",
            begin_pending,
            &[
                ("authorization", &bound_auth),
                ("cookie", &bound_cookie),
                ("origin", "http://auth.idmfa3.test"),
            ],
        )
        .await?;
        assert_eq!(st, 200, "possession fallthrough Bearer->cookie->mfa_token");
        check_bound_ceremony(&c,a.user,&raw,true).await?;

        // Case C: Valid Bound Bearer WITH DPoP wins over body foreign mfa_token -> 200.
        let foreign_mfa =
            common::dpop::mfa_pending_jwt(secret, b.user, "foreign@idmfa3.test", "foreign-jti");
        let begin_access_wins =
            json!({"operation": "recovery.regenerate", "mfa_token": foreign_mfa}).to_string();
        let (p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa3.test/auth/mfa/possession/webauthn/begin",
            Some(&bound_tok),
            "j-poss-begin-ok",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/possession/webauthn/begin",
            begin_access_wins,
            &[("authorization", &bound_auth), ("dpop", &p)],
        )
        .await?;
        assert_eq!(st, 200, "possession valid bound Bearer wins over mfa_token");
        check_bound_ceremony(&c,a.user,&raw,false).await?;

        // Case D: Bound Bearer failing DPoP with no valid fallback -> 401 dpop_admission "invalid MFA token".
        let (bad_p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa3.test/auth/mfa/possession/webauthn/begin",
            Some("wrong-access-token"),
            "j-poss-begin-badath",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/possession/webauthn/begin",
            begin_body,
            &[("authorization", &bound_auth), ("dpop", &bad_p)],
        )
        .await?;
        assert_eq!(st, 401, "possession all-fail");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(v["code"], "dpop_admission");
        assert_eq!(v["detail"], "invalid MFA token");

        // 3. possession.rs /auth/mfa/possession/webauthn/finish: Bearer DPoP fail -> cookie succeeds, all fail -> 401 dpop_admission.
        c.execute("DELETE FROM webauthn_ceremonies WHERE user_id=$1", &[&a.user])
            .await?;
        let ch_hash = format!(
            "{:x}",
            Sha256::digest(vector["challenge"].as_str().unwrap().as_bytes())
        );
        c.execute(
            "INSERT INTO webauthn_ceremonies(challenge_hash,user_id,kind,operation,session_jti,token_scope,expires_at) VALUES($1,$2,'management_assertion','recovery.regenerate','idmfa3-dpop-actor','session',now()+interval '5 minutes')",
            &[&ch_hash, &a.user],
        )
        .await?;
        let mut finish_val = vector["assertions"]["success"]["request"].clone();
        finish_val["operation"] = json!("recovery.regenerate");
        let finish_body = finish_val.to_string();

        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/possession/webauthn/finish",
            finish_body.clone(),
            &[("authorization", &bound_auth)],
        )
        .await?;
        assert_eq!(st, 401, "possession finish all-fail");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(v["code"], "dpop_admission");
        assert_eq!(v["detail"], "invalid MFA token");

        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/mfa/possession/webauthn/finish",
            finish_body,
            &[
                ("authorization", &bound_auth),
                ("cookie", &unbound_cookie),
                ("origin", "http://auth.idmfa3.test"),
            ],
        )
        .await?;
        assert_eq!(st, 200, "possession finish Bearer->cookie fallthrough");
        check_bound_proof(&c,a.user,&raw,"webauthn_uv","recovery.regenerate").await?;

        srv.close().await;
        Ok(())
    }
    .await;

    for uid in [a.user, b.user] {
        let _ = c
            .batch_execute(&format!(
                "BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE user_id={uid};COMMIT"
            ))
            .await;
        for tbl in [
            "webauthn_ceremonies",
            "passkey_credentials",
            "mfa_reauth_step_ups",
            "auth_event_log",
            "login_events",
            "sessions",
            "oauth_tokens",
            "session_revocations",
        ] {
            let _ = c
                .execute(&format!("DELETE FROM {tbl} WHERE user_id=$1"), &[&uid])
                .await;
        }
    }
    common::assert_receipts_unchanged(&c, &receipts).await;
    let _ = fixture::remove(&c, &a).await;
    let _ = fixture::remove(&c, &b).await;
    if let Some(prev) = rate {
        let _ = c
            .execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',$1) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
                &[&prev],
            )
            .await;
    } else {
        let _ = c
            .execute(
                "DELETE FROM feature_toggles WHERE key='feature.rate_limit'",
                &[],
            )
            .await;
    }
    result.unwrap();
}

#[tokio::test]
async fn dpop_backup_verify_and_push_status_issuance() {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA3-dpop-issue").expect("assigned DB required");
    let c = db.connect().await.unwrap();
    lock_http_fixture(&c).await.unwrap();
    common::signing_key(&c).await;
    let receipts = common::receipt_ids(&c).await;
    let a = fixture::account(&c, "idmfa3-dpop-issue").await.unwrap();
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
    c.execute(
        "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.token_binding',false) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
        &[],
    )
    .await
    .unwrap();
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
        let mut cfg = Config::for_secret(secret.into());
        cfg.dsn = db.app_dsn().to_owned();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
    cfg.signing_alg = "ES256".into();
        cfg.db_encryption_key = "2".repeat(64);
        cfg.vapid_private_key = VAPID.into();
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

        let dkey = common::dpop::key(62);
        let (jwk, jkt) = common::dpop::jwk_and_jkt(&dkey);
        let mfa_tok =
            common::dpop::mfa_pending_jwt(secret, a.user, &email, "idmfa3-dpop-issue");
        let backup_hash = bcrypt::hash("fixture-backup", 4)?;

        // 1. POST /auth/backup-codes/verify: OFF / ON / malformed / DB fault.
        let reseed_backup = || async {
            c.execute(
                "UPDATE users SET totp_backup_codes_enc=$2 WHERE id=$1",
                &[&a.user, &vec![backup_hash.clone()]],
            )
            .await?;
            Ok::<_, Err>(())
        };
        let bv_valid =
            json!({"mfa_token": mfa_tok, "code": "fixture-backup", "dpop_jwk": jwk}).to_string();

        reseed_backup().await?;
        let (st, _, raw) =
            request(srv.addr, "POST", "/auth/backup-codes/verify", bv_valid.clone(), &[]).await?;
        assert_eq!(st, 200, "backup-codes/verify toggle OFF");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        c.execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.token_binding'",
            &[],
        )
        .await?;
        reseed_backup().await?;
        let (st, _, raw) =
            request(srv.addr, "POST", "/auth/backup-codes/verify", bv_valid.clone(), &[]).await?;
        assert_eq!(st, 200, "backup-codes/verify toggle ON");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(
            common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );
        assert_eq!(
            common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );

        reseed_backup().await?;
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/backup-codes/verify",
            json!({"mfa_token": mfa_tok, "code": "fixture-backup", "dpop_jwk": {"kty": "EC"}})
                .to_string(),
            &[],
        )
        .await?;
        assert_eq!(st, 200, "backup-codes/verify malformed dpop_jwk");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        {
            reseed_backup().await?;
            let guard = revoke::table(&db.dsn, &c, &exec, "feature_toggles").await?;
            let call =
                request(srv.addr, "POST", "/auth/backup-codes/verify", bv_valid, &[]).await;
            guard.restore(&c).await?;
            let path="/auth/backup-codes/verify";
            factors::verify(path,call?,problem(500,path,"internal error"))?;
            let codes: Vec<String> = c
                .query_one(
                    "SELECT totp_backup_codes_enc FROM users WHERE id=$1",
                    &[&a.user],
                )
                .await?
                .get(0);
            assert_eq!(codes.len(), 1, "DB fault must abort before consume_backup");
        }

        // 2. POST /auth/push/status: OFF / ON / malformed / DB fault.
        let nonce_hex = "11".repeat(32);
        let reseed_push = || async {
            c.execute(
                "DELETE FROM push_mfa_challenges WHERE user_id=$1",
                &[&a.user],
            )
            .await?;
            c.execute(
                "INSERT INTO push_mfa_challenges(user_id,challenge_code,nonce,session_id,expires_at,verified_at,approved_at) VALUES($1,'42',decode($2,'hex'),$3,now()+interval '120 seconds',now(),now())",
                &[&a.user, &nonce_hex, &mfa_tok],
            )
            .await?;
            Ok::<_, Err>(())
        };
        let ps_valid =
            json!({"mfa_token": mfa_tok, "nonce": nonce_hex, "dpop_jwk": jwk}).to_string();

        c.execute(
            "UPDATE feature_toggles SET enabled=false WHERE key='feature.token_binding'",
            &[],
        )
        .await?;
        reseed_push().await?;
        let (st, _, raw) =
            request(srv.addr, "POST", "/auth/push/status", ps_valid.clone(), &[]).await?;
        assert_eq!(st, 200, "push/status toggle OFF");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        c.execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.token_binding'",
            &[],
        )
        .await?;
        reseed_push().await?;
        let (st, _, raw) =
            request(srv.addr, "POST", "/auth/push/status", ps_valid.clone(), &[]).await?;
        assert_eq!(st, 200, "push/status toggle ON");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(
            common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );
        assert_eq!(
            common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );

        reseed_push().await?;
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/push/status",
            json!({"mfa_token": mfa_tok, "nonce": nonce_hex, "dpop_jwk": {"kty": "RSA"}})
                .to_string(),
            &[],
        )
        .await?;
        assert_eq!(st, 200, "push/status malformed dpop_jwk");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        {
            reseed_push().await?;
            let snap_before: String = c
                .query_one(
                    "SELECT to_jsonb(p)::text FROM push_mfa_challenges p WHERE user_id=$1",
                    &[&a.user],
                )
                .await?
                .get(0);
            let guard = revoke::table(&db.dsn, &c, &exec, "feature_toggles").await?;
            let call = request(srv.addr, "POST", "/auth/push/status", ps_valid, &[]).await;
            guard.restore(&c).await?;
            let path="/auth/push/status";
            factors::verify(path,call?,problem(500,path,"internal error"))?;
            let snap_after: String = c
                .query_one(
                    "SELECT to_jsonb(p)::text FROM push_mfa_challenges p WHERE user_id=$1",
                    &[&a.user],
                )
                .await?
                .get(0);
            assert_eq!(snap_after, snap_before, "DB fault must abort before push::harvest");
        }

        srv.close().await;
        Ok(())
    }
    .await;

    let _ = c
        .batch_execute(&format!(
            "BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE user_id={};COMMIT",
            a.user
        ))
        .await;
    for tbl in [
        "push_mfa_challenges",
        "mfa_reauth_step_ups",
        "auth_event_log",
        "login_events",
        "sessions",
        "oauth_tokens",
        "session_revocations",
    ] {
        let _ = c
            .execute(&format!("DELETE FROM {tbl} WHERE user_id=$1"), &[&a.user])
            .await;
    }
    common::assert_receipts_unchanged(&c, &receipts).await;
    let _ = fixture::remove(&c, &a).await;
    for (key, saved) in [
        ("feature.rate_limit", saved_rate),
        ("feature.token_binding", saved_tb),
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
    result.unwrap();
}
