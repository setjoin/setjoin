//! Guest-invite acceptance on both listeners, with independent fixtures.
//! Includes timing, lock, deadline, threat and upgrade tests.
use crate::common;
use base64::Engine as _;
use common::listener::{auth_server, gateway, Server};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check, fixture, harness::Db};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_postgres::Client;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Err = Box<dyn std::error::Error + Send + Sync>;

const PATH: &str = "/auth/guest-invite/accept";
const PASSWORD: &str = "ValidGuestPass1!";
const DELAY: Duration = Duration::from_millis(100);
const TERMINAL: &str = "{\"error\":\"invite link is invalid or has expired\"}\n";
const INVALID_JSON: &str = "{\"error\":\"invalid JSON body\"}\n";
const RATE: &str = "{\"error\":\"too many requests, please wait and try again\"}\n";
const INTERNAL: &str = "{\"error\":\"internal error\"}\n";
const IP_BLOCKED: &str =
    "{\"captcha_prompt\":\"Access denied by security policy\",\"error\":\"ip_blocked\"}\n";
const TOGGLES: [&str; 3] = [
    "feature.rate_limit",
    "feature.conditional_access",
    "feature.device_trust_enforcement",
];
const CONFIG_KEYS: [&str; 2] = ["installation.locality", "guest.disclosure_addendum"];
/// Give each case a separate source IP for the enumeration budget.
const CASES: [&str; 50] = [
    "guest-get-success",
    "guest-get-repeat",
    "guest-get-cross-tenant",
    "guest-get-invalid-input",
    "guest-get-expired",
    "guest-get-lifecycle-expired",
    "guest-get-used",
    "guest-get-revoked",
    "guest-get-unknown",
    "guest-get-federated",
    "guest-get-localized",
    "guest-get-head",
    "guest-get-rate-limited",
    "guest-get-ip-rule-ignored",
    "guest-get-gateway-guest-bearer",
    "guest-post-success",
    "guest-post-repeat",
    "guest-post-cross-tenant",
    "guest-post-invalid-input",
    "guest-post-expired",
    "guest-post-lifecycle-expired",
    "guest-post-used",
    "guest-post-revoked",
    "guest-post-unknown",
    "guest-post-federated",
    "guest-post-missing-token",
    "guest-post-disclosure-false",
    "guest-post-password-empty",
    "guest-post-password-policy",
    "guest-post-password-72",
    "guest-post-password-too-long",
    "guest-post-password-1mib",
    "guest-post-password-multibyte",
    "guest-post-password-nul",
    "guest-post-password-nul-used",
    "guest-post-password-nul-expired",
    "guest-post-password-nul-revoked",
    "guest-post-password-nul-federated",
    "guest-post-password-too-long-used",
    "guest-post-unknown-field",
    "guest-post-trailing-data",
    "guest-post-oversize",
    "guest-post-concurrent",
    "guest-post-rate-limited",
    "guest-post-ip-blocked",
    "guest-post-fault-users-update",
    "guest-post-fault-audit-write",
    "guest-post-gateway-cross-site-origin",
    "guest-post-gateway-guest-bearer",
    "guest-post-gateway-spoofed-xff",
];
const FIXTURE_RESET: &str = "
DROP TRIGGER IF EXISTS guestaccept_fault ON users;
DROP TRIGGER IF EXISTS guestaccept_fault ON admin_audit_log;
DROP FUNCTION IF EXISTS guestaccept_fault();
DELETE FROM ip_rules WHERE description = 'GUESTACCEPT';
DO $$
BEGIN
  IF to_regprocedure('rust_guest_invite_disclosure_absent_342(bigint,text)') IS NOT NULL THEN
    ALTER FUNCTION rust_guest_invite_disclosure_absent_342(bigint, text)
      RENAME TO rust_guest_invite_disclosure;
  END IF;
  IF to_regprocedure('rust_guest_invite_accept_read_absent_342(bigint,text,text,boolean,boolean,bytea)') IS NOT NULL THEN
    ALTER FUNCTION rust_guest_invite_accept_read_absent_342(bigint, text, text, boolean, boolean, bytea)
      RENAME TO rust_guest_invite_accept_read;
  END IF;
  IF to_regprocedure('rust_guest_invite_accept_finish_absent_342(bigint,bigint,text,text,inet)') IS NOT NULL THEN
    ALTER FUNCTION rust_guest_invite_accept_finish_absent_342(bigint, bigint, text, text, inet)
      RENAME TO rust_guest_invite_accept_finish;
  END IF;
END $$;";
const HIDE_REDUCERS: &str = "
ALTER FUNCTION rust_guest_invite_disclosure(bigint, text)
  RENAME TO rust_guest_invite_disclosure_absent_342;
ALTER FUNCTION rust_guest_invite_accept_read(bigint, text, text, boolean, boolean, bytea)
  RENAME TO rust_guest_invite_accept_read_absent_342;
ALTER FUNCTION rust_guest_invite_accept_finish(bigint, bigint, text, text, inet)
  RENAME TO rust_guest_invite_accept_finish_absent_342;";
const FAULT_FN: &str = "
CREATE OR REPLACE FUNCTION guestaccept_fault() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_TABLE_NAME = 'users' THEN
    IF NEW.email LIKE 'guest-%@guestaccept-partner.test' THEN
      RAISE EXCEPTION 'injected failure';
    END IF;
  ELSIF NEW.target_type = 'guest_invite' THEN
    RAISE EXCEPTION 'injected failure';
  END IF;
  RETURN NEW;
END $$;";

struct Reply {
    status: u16,
    headers: Value,
    body: String,
    elapsed: Duration,
}

async fn request(
    addr: SocketAddr,
    from: Ipv4Addr,
    method: &str,
    target: &str,
    payload: Vec<u8>,
    headers: &[(&str, String)],
) -> Result<Reply, Err> {
    let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
    http.set_local_address(Some(IpAddr::V4(from)));
    let client: hyper_util::client::legacy::Client<_, setjoin_auth::Body> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(http);
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{target}"))
        .header("host", "auth.guestaccept.test")
        .header("user-agent", "GUESTACCEPT oracle")
        .header("x-request-id", "auth-contract");
    if method == "POST" {
        req = req.header("content-type", "application/json");
    }
    for (k, v) in headers {
        req = req.header(*k, v.as_str());
    }
    let started = Instant::now();
    let resp = client.request(req.body(body(payload))?).await?;
    let (status, headers, body) = common::http::receive(resp, method).await?;
    Ok(Reply {
        status,
        headers,
        body,
        elapsed: started.elapsed(),
    })
}

async fn set_toggle(c: &Client, key: &str, value: Option<bool>) -> Result<(), Err> {
    match value {
        Some(v) => {
            c.execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET enabled=$2",
                &[&key, &v],
            )
            .await?;
        }
        None => {
            c.execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                .await?;
        }
    }
    Ok(())
}

async fn now_text(c: &Client) -> Result<String, Err> {
    Ok(c.query_one("SELECT clock_timestamp()::text", &[])
        .await?
        .get(0))
}

struct Ctx {
    db: Db,
    c: Client,
    keys: Value,
    receipts: Vec<String>,
    toggles: Vec<(String, Option<bool>)>,
    config: Vec<(String, Option<String>)>,
    invited_users: tokio::sync::Mutex<Vec<i64>>,
}

impl Ctx {
    async fn open(case: &str) -> Result<Option<Ctx>, Err> {
        let Some(db) = Db::for_case(case) else {
            return Ok(None);
        };
        let c = db.connect().await?;
        c.query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await?;
        common::signing_key(&c).await;
        let receipts = common::receipt_ids(&c).await;
        let mut toggles = Vec::new();
        for key in TOGGLES {
            let prior = c
                .query_opt("SELECT enabled FROM feature_toggles WHERE key=$1", &[&key])
                .await?
                .map(|r| r.get::<_, bool>(0));
            toggles.push((key.to_owned(), prior));
            set_toggle(&c, key, Some(false)).await?;
        }
        let mut config = Vec::new();
        for key in CONFIG_KEYS {
            let prior = c
                .query_opt(
                    "SELECT value::text FROM system_config WHERE key=$1",
                    &[&key],
                )
                .await?
                .map(|r| r.get::<_, String>(0));
            config.push((key.to_owned(), prior));
        }
        c.batch_execute(FIXTURE_RESET).await?;
        let keys = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-login/keys.json"
        ))?;
        Ok(Some(Ctx {
            db,
            c,
            keys,
            receipts,
            toggles,
            config,
            invited_users: tokio::sync::Mutex::new(Vec::new()),
        }))
    }

    async fn close(self) -> Result<(), Err> {
        // Audit-protected user fixtures may outlive the case. Remove their history by ID.
        let invited_users = self.invited_users.into_inner();
        let history_removed = self
            .c
            .execute(
                "DELETE FROM password_history WHERE user_id = ANY($1::bigint[])",
                &[&invited_users],
            )
            .await;
        for (key, prior) in &self.toggles {
            set_toggle(&self.c, key, *prior).await?;
        }
        for (key, prior) in &self.config {
            match prior {
                Some(v) => {
                    self.c
                        .execute(
                            "UPDATE system_config SET value=$2::text::jsonb WHERE key=$1",
                            &[key, v],
                        )
                        .await?
                }
                None => {
                    self.c
                        .execute("DELETE FROM system_config WHERE key=$1", &[key])
                        .await?
                }
            };
        }
        self.c.batch_execute(FIXTURE_RESET).await?;
        common::assert_receipts_unchanged(&self.c, &self.receipts).await;
        history_removed?;
        Ok(())
    }

    fn secret(&self) -> &str {
        self.keys["secret"].as_str().unwrap_or("")
    }
}

async fn load(ctx: &Ctx, client_proxy: bool, default_deadlines: bool) -> Result<AuthServer, Err> {
    let mut cfg = Config::for_secret(ctx.secret().into());
    cfg.signing_alg = "ES256".into();
    cfg.dsn = ctx.db.dsn.clone();
    if client_proxy {
        cfg.client_proxy = "127.0.0.1".into();
    }
    let exec = setjoin_pg::AppPool::from_dsn(
        ctx.db
            .app
            .as_deref()
            .ok_or("guest request pool requires DB_APP_DSN")?,
        4,
    )
    .unwrap();
    let server = AuthServer::load(exec, cfg).await?;
    let server = if default_deadlines {
        server.with_guest_worker(
            setjoin_pg::AdminWorkerPool::from_dsn_with(
                &ctx.db.dsn,
                2,
                setjoin_pg::Timeouts::default(),
            )
            .unwrap(),
        )
    } else {
        server
    };
    server.with_threat_gate(&ctx.db.dsn).await
}

struct Fx {
    guest: i64,
    guest_email: String,
    invite: i64,
    foreign: i64,
    foreign_invite: i64,
    token: String,
    member: i64,
    active: i64,
}

async fn invited(
    ctx: &Ctx,
    email: &str,
    host: &str,
    token: &str,
    state: &str,
) -> Result<(i64, i64), Err> {
    let c = &ctx.c;
    let user: i64 = c
        .query_one(
            "INSERT INTO users(username,domain_id,email,display_name,enabled) SELECT $1,id,$1,'GUESTACCEPT Guest',FALSE FROM domains WHERE name='guest.invalid' RETURNING id",
            &[&email],
        )
        .await?
        .get(0);
    ctx.invited_users.lock().await.push(user);
    let lifecycle = state == "lifecycle-expired";
    c.execute(
        "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status,expires_at) SELECT $1,$2,'inviter@guestaccept-host.test',id,'invited',CASE WHEN $4 THEN now()-interval '1 minute' END FROM domains WHERE name=$3",
        &[&user, &email, &host, &lifecycle],
    )
    .await?;
    let invite: i64 = c
        .query_one(
            "INSERT INTO guest_invites(guest_user_id,token_hash,host_domain_id,created_by_email,expires_at,used_at,terminal_reason) SELECT $1,encode(sha256(convert_to($2,'UTF8')),'hex'),id,'inviter@guestaccept-host.test',CASE WHEN $3='expired' THEN now()-interval '1 hour' ELSE now()+interval '1 hour' END,CASE WHEN $3 IN ('used','revoked') THEN now()-interval '1 minute' END,CASE $3 WHEN 'used' THEN 'legacy_unknown' WHEN 'revoked' THEN 'revoked' END FROM domains WHERE name=$4 RETURNING id",
            &[&user, &token, &state, &host],
        )
        .await?
        .get(0);
    Ok((user, invite))
}

/// Users with audit rows are append-only-protected, so every seed is uniquely named.
async fn seed(ctx: &Ctx, state: &str) -> Result<Fx, Err> {
    let c = &ctx.c;
    let unique: String = c
        .query_one("SELECT replace(gen_random_uuid()::text,'-','')", &[])
        .await?
        .get(0);
    c.batch_execute(
        "INSERT INTO domains(name,is_local) VALUES('guestaccept-host.test',true),('guestaccept-foreign.test',true) ON CONFLICT(name) DO NOTHING",
    )
    .await?;
    let guest_email = format!("guest-{unique}@guestaccept-partner.test");
    let token = format!("guest-invite-token-{unique}");
    let (guest, invite) =
        invited(ctx, &guest_email, "guestaccept-host.test", &token, state).await?;
    let (foreign, foreign_invite) = invited(
        ctx,
        &format!("foreign-{unique}@guestaccept-partner.test"),
        "guestaccept-foreign.test",
        &format!("guest-invite-foreign-{unique}"),
        "valid",
    )
    .await?;
    let active: i64 = c
        .query_one(
            "INSERT INTO users(username,domain_id,email,display_name,enabled) SELECT $1,id,$1,'GUESTACCEPT Active',TRUE FROM domains WHERE name='guest.invalid' RETURNING id",
            &[&format!("active-{unique}@guestaccept-partner.test")],
        )
        .await?
        .get(0);
    c.execute(
        "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) SELECT $1,'active@guestaccept-partner.test','inviter@guestaccept-host.test',id,'active' FROM domains WHERE name='guestaccept-host.test'",
        &[&active],
    )
    .await?;
    let member = fixture::account(c, "guestaccept-member").await?.user;
    match state {
        "federated" => {
            c.execute(
                "UPDATE users SET saml_name_id='guestaccept-fed-'||$2, saml_idp_entity_id='https://idp.guest.invalid' WHERE id=$1",
                &[&guest, &unique],
            )
            .await?;
        }
        "localized" => {
            for (key, value) in [
                ("installation.locality", "在示例园区"),
                ("guest.disclosure_addendum", "Addendum & <terms>"),
            ] {
                c.execute(
                    "INSERT INTO system_config(key,value) VALUES($1,to_jsonb($2::text)) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
                    &[&key, &value],
                )
                .await?;
            }
            let channel: i64 = c
                .query_one(
                    "INSERT INTO chat_channels(kind,name,visibility,created_by) VALUES('channel','GUESTACCEPT Launch','private',$1) RETURNING id",
                    &[&guest],
                )
                .await?
                .get(0);
            c.execute(
                "INSERT INTO chat_channel_members(channel_id,user_id) VALUES($1,$2)",
                &[&channel, &guest],
            )
            .await?;
        }
        _ => {}
    }
    Ok(Fx {
        guest,
        guest_email,
        invite,
        foreign,
        foreign_invite,
        token,
        member,
        active,
    })
}

async fn rows(c: &Client, fx: &Fx, since: &str, password: &str) -> Result<Value, Err> {
    let mut guests = Vec::new();
    for id in [fx.guest, fx.foreign] {
        let r = c
            .query_one(
                "SELECT ga.status, ga.expires_at IS NOT NULL, u.enabled, u.must_change_password, u.password_hash, gi.used_at IS NOT NULL, COALESCE(gi.used_at = gi.expires_at, false), gi.terminal_reason, gi.disclosure_version, gi.disclosure_accepted_at IS NOT NULL, gi.expires_at > now() FROM guest_accounts ga JOIN users u ON u.id = ga.user_id JOIN guest_invites gi ON gi.guest_user_id = ga.user_id WHERE ga.user_id = $1",
                &[&id],
            )
            .await?;
        let hash: Option<String> = r.get(4);
        let verdict = match hash {
            None => "absent",
            Some(h) if bcrypt::verify(password, &h).unwrap_or(false) => "verifies",
            Some(_) => "other",
        };
        guests.push(json!({
            "owner": id,
            "status": r.get::<_, String>(0),
            "lifecycle_expiry": r.get::<_, bool>(1),
            "enabled": r.get::<_, Option<bool>>(2),
            "must_change_password": r.get::<_, Option<bool>>(3),
            "password": verdict,
            "invite": {
                "used": r.get::<_, bool>(5),
                "used_at_is_expiry": r.get::<_, bool>(6),
                "terminal_reason": r.get::<_, Option<String>>(7),
                "disclosure_version": r.get::<_, Option<String>>(8),
                "disclosure_accepted": r.get::<_, bool>(9),
                "live": r.get::<_, bool>(10),
            },
        }));
    }
    let mut audit = Vec::new();
    for r in c
        .query(
            "SELECT user_id, action, target_type, target_id, after_state::text, host(ip), notes FROM admin_audit_log WHERE target_type = 'guest_invite' AND target_id = ANY($1) ORDER BY id",
            &[&vec![fx.invite, fx.foreign_invite]],
        )
        .await?
    {
        let after: Value = serde_json::from_str(
            &r.get::<_, Option<String>>(4).unwrap_or_else(|| "null".into()),
        )?;
        audit.push(json!({
            "user": r.get::<_,Option<i64>>(0),
            "action": r.get::<_, String>(1),
            "target_type": r.get::<_, Option<String>>(2),
            "target": r.get::<_,Option<i64>>(3),
            "after": after,
            "ip": r.get::<_, Option<String>>(5),
            "notes": r.get::<_, Option<String>>(6),
        }));
    }
    let mut attempts = Vec::new();
    for r in c
        .query(
            "SELECT host(source_ip), target_username, protocol, outcome, geo_country, device_fingerprint FROM auth_attempts WHERE source_ip <<= '127.0.0.0/8'::inet AND occurred_at >= $1::text::timestamptz ORDER BY host(source_ip), outcome, occurred_at",
            &[&since],
        )
        .await?
    {
        attempts.push(json!({
            "ip": r.get::<_, Option<String>>(0),
            "target_username": r.get::<_, String>(1),
            "protocol": r.get::<_, String>(2),
            "outcome": r.get::<_, String>(3),
            "geo_country": r.get::<_, Option<String>>(4),
            "device_fingerprint": r.get::<_, Option<String>>(5),
        }));
    }
    Ok(json!({ "guests": guests, "audit": audit, "attempts": attempts }))
}

fn state(method: &str, kind: &str) -> &'static str {
    match kind {
        "expired" | "password-nul-expired" => "expired",
        "lifecycle-expired" => "lifecycle-expired",
        "used" | "password-too-long-used" | "password-nul-used" => "used",
        "rate-limited" if method == "POST" => "used",
        "revoked" | "password-nul-revoked" => "revoked",
        "federated" | "password-nul-federated" => "federated",
        "localized" => "localized",
        _ => "valid",
    }
}

fn password_of(kind: &str) -> String {
    match kind {
        "password-empty" => String::new(),
        "password-policy" => "short".to_owned(),
        "password-72" => format!("Aa1!{}Wx9$", "Kq7#mZ2p".repeat(8)),
        "password-too-long" | "password-too-long-used" => {
            format!("Aa1!{}Wx9$y", "Kq7#mZ2p".repeat(8))
        }
        "password-1mib" => "a".repeat((1 << 20) - 200),
        "password-multibyte" => format!("Aa1!{}", "é".repeat(35)),
        "password-nul"
        | "password-nul-used"
        | "password-nul-expired"
        | "password-nul-revoked"
        | "password-nul-federated" => "Aa1!\u{0}bcdefgh".to_owned(),
        _ => PASSWORD.to_owned(),
    }
}

fn shape(method: &str, kind: &str, token: &str) -> (String, Vec<u8>) {
    if method == "GET" {
        let target = if token.is_empty() {
            PATH.to_owned()
        } else {
            format!("{PATH}?token={token}")
        };
        return (target, Vec::new());
    }
    let password = password_of(kind);
    let good = json!({ "token": token, "disclosure_accepted": true, "new_password": password });
    let body = match kind {
        "invalid-input" => "{".to_owned(),
        "missing-token" => {
            json!({ "disclosure_accepted": true, "new_password": password }).to_string()
        }
        "disclosure-false" => {
            json!({ "token": token, "disclosure_accepted": false, "new_password": password })
                .to_string()
        }
        "unknown-field" => json!({
            "token": token,
            "disclosure_accepted": true,
            "new_password": password,
            "extra": 1,
        })
        .to_string(),
        "trailing-data" => format!("{good} {{}}"),
        "oversize" => format!("{{\"token\":\"{}\"}}", "a".repeat(1 << 20)),
        _ => good.to_string(),
    };
    (PATH.to_owned(), body.into_bytes())
}

fn bearer(_secret: &str, uid: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    crate::common::sign_es256_fixture(
        &json!({
            "uid": uid,
            "typ": "access",
            "iss": "mailserver",
            "aud": ["mailserver-gateway"],
            "iat": now,
            "exp": now + 3600,
        })
        .to_string(),
    )
}

enum ReplyKind {
    Disclosure,
    Accepted,
    Terminal,
    Invalid(&'static str),
    TooLarge,
    Refused,
    Limit,
    Failed,
    CrossSite,
}
fn guest_result(method: &str, kind: &str) -> ReplyKind {
    use ReplyKind::*;
    match (method, kind) {
        (
            "GET",
            "success"
            | "repeat"
            | "cross-tenant"
            | "localized"
            | "ip-rule-ignored"
            | "gateway-guest-bearer"
            | "head",
        ) => Disclosure,
        (
            "POST",
            "success"
            | "repeat"
            | "cross-tenant"
            | "concurrent"
            | "password-72"
            | "gateway-guest-bearer"
            | "gateway-spoofed-xff",
        ) => Accepted,
        (_, "rate-limited") => Limit,
        ("POST", "gateway-cross-site-origin") => CrossSite,
        ("POST", "invalid-input" | "unknown-field" | "trailing-data") => {
            Invalid("invalid JSON body")
        }
        ("POST", "disclosure-false") => Invalid("disclosure acceptance is required"),
        ("POST", "password-empty") => Invalid("new password is required"),
        ("POST", "password-policy") => Invalid("Password must be at least 8 characters"),
        ("POST", "password-too-long" | "password-1mib" | "password-multibyte") => {
            Invalid("password exceeds the 72-byte limit")
        }
        ("POST", "password-nul" | "fault-users-update" | "fault-audit-write") => Failed,
        ("POST", "oversize") => TooLarge,
        ("POST", "ip-blocked") => Refused,
        ("GET", "invalid-input")
        | (
            _,
            "expired"
            | "lifecycle-expired"
            | "used"
            | "revoked"
            | "unknown"
            | "federated"
            | "missing-token"
            | "password-nul-used"
            | "password-nul-expired"
            | "password-nul-revoked"
            | "password-nul-federated"
            | "password-too-long-used",
        ) => Terminal,
        _ => panic!("missing guest expectation {method} {kind}"),
    }
}
fn disclosure(fx: &Fx, kind: &str, expires: &str) -> Value {
    let org = "guestaccept-host.test";
    let localized = kind == "localized";
    let text = if localized {
        format!("你将以外部来宾身份加入 {org}，并可访问{org} 中的以下聊天频道：GUESTACCEPT Launch。你的消息、文件和活动将依照组织的数据保留政策保存。授权管理员可以使用组织的合规工具访问、导出和审查你的内容。你的内容将在示例园区归档。继续即表示你同意此归档和监控。 Addendum & <terms>")
    } else {
        format!("You are being onboarded as an external guest user in {org} and will be able to access chat channels in {org}. Your messages, files, and activity will be retained under the organization's data retention policies. Authorized administrators may access, export, and review your content using the organization's compliance tooling. Your content is archived on-premise at your organization's location. By proceeding you consent to this archival and monitoring.")
    };
    let channels = if localized {
        vec!["GUESTACCEPT Launch"]
    } else {
        vec![]
    };
    json!({"org_name":org,"invited_email":fx.guest_email,"expires_at":expires,
           "disclosure_version":"v1","disclosure_text":text,"channels":channels})
}

fn check_reply(
    reply: &Reply,
    expected: &ReplyKind,
    fx: &Fx,
    kind: &str,
    expires: &str,
) -> Result<(), Err> {
    use ReplyKind::*;
    let mut headers = json!({"content-type":"application/json","cache-control":"no-store"});
    let (status, body) = match expected {
        Disclosure => {
            headers["content-language"] = json!(if kind == "localized" { "zh" } else { "en" });
            let doc = disclosure(fx, kind, expires);
            if kind == "head" {
                headers["content-length"] = json!((doc.to_string().len() + 1).to_string());
            }
            (200, doc)
        }
        Accepted => (
            200,
            json!({"invited_email":fx.guest_email,"message":"Account activated. You may now sign in."}),
        ),
        Invalid(message) => (400, json!({"error":message})),
        Terminal => (401, serde_json::from_str(TERMINAL)?),
        Limit => (429, serde_json::from_str(RATE)?),
        Failed => (500, serde_json::from_str(INTERNAL)?),
        Refused => {
            headers = json!({"content-type":"application/json","x-threat-reason":"ip_blocked"});
            (403, serde_json::from_str(IP_BLOCKED)?)
        }
        TooLarge => {
            headers = json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"});
            (413, Value::Null)
        }
        CrossSite => {
            let (outer, doc) = common::http::csrf(true);
            headers = outer;
            (403, doc)
        }
    };
    if reply.status != status {
        return Err(format!("expected guest status {status}, got {}", reply.status).into());
    }
    check::same("guest headers", &headers, &reply.headers)?;
    if status == 401 && reply.elapsed < DELAY {
        return Err("terminal refusal bypassed the delay".into());
    }
    if status == 429 && reply.elapsed >= DELAY {
        return Err("rate refusal was delayed".into());
    }
    match (status, kind) {
        (413, _) if reply.body != "request body too large\n" => {
            return Err("wrong oversized guest reply".into())
        }
        (413, _) => {}
        (_, "head") => {
            if !reply.body.is_empty() {
                return Err("guest HEAD carried a body".into());
            }
        }
        _ => check::same("guest reply", &body, &serde_json::from_str(&reply.body)?)?,
    }
    Ok(())
}

async fn guest_state(c: &Client, fx: &Fx, since: &str, password: &str) -> Result<Value, Err> {
    let ids = vec![fx.guest, fx.foreign, fx.active, fx.member];
    let mut doc = rows(c, fx, since, password).await?;
    let raw:String=c.query_one("SELECT jsonb_build_object(
      'users',(SELECT jsonb_agg(u ORDER BY u.id) FROM users u WHERE u.id=ANY($1)),
      'accounts',(SELECT jsonb_agg(a ORDER BY a.user_id) FROM guest_accounts a WHERE a.user_id=ANY($1)),
      'invites',(SELECT jsonb_agg(i ORDER BY i.id) FROM guest_invites i WHERE i.guest_user_id=ANY($1)),
      'history',(SELECT COALESCE(jsonb_agg(jsonb_build_object('user_id',h.user_id,'hash',h.password_hash,'created_at',h.created_at) ORDER BY h.user_id,h.created_at),'[]') FROM password_history h WHERE h.user_id=ANY($1)),
      'sessions',(SELECT COALESCE(jsonb_agg(s ORDER BY s.user_id),'[]') FROM sessions s WHERE s.user_id=ANY($1)),
      'intents',(SELECT COALESCE(jsonb_agg(i ORDER BY i.id),'[]') FROM notify_intents i),
      'receipts',(SELECT COALESCE(jsonb_agg(command ORDER BY operation_id),'[]') FROM rust_operation_receipts WHERE family='F21' AND committed_at >= $2::text::timestamptz))::text",
      &[&ids,&since]).await?.get(0);
    doc["live"] = serde_json::from_str(&raw)?;
    Ok(doc)
}

#[allow(clippy::too_many_arguments)]
fn check_effects(
    fx: &Fx,
    mut wanted: Value,
    after: &Value,
    expected: &ReplyKind,
    kind: &str,
    method: &str,
    source: &str,
    other: Option<&str>,
) -> Result<(), Err> {
    use ReplyKind::*;
    let user = json!(fx.guest);
    let mut actor = wanted["guests"][0].clone();
    let invite = &mut wanted["live"]["invites"][0];
    if invite["guest_user_id"] != user || invite["id"] != fx.invite {
        return Err("missing guest invite".into());
    }
    let expiry = method == "POST"
        && matches!(
            kind,
            "expired" | "lifecycle-expired" | "password-nul-expired"
        );
    match expected {
        Disclosure => {
            actor["invite"]["disclosure_version"] = json!("v1");
            invite["disclosure_version"] = json!("v1");
        }
        Accepted => {
            actor["status"] = json!("active");
            actor["enabled"] = json!(true);
            actor["must_change_password"] = json!(false);
            actor["password"] = json!("verifies");
            actor["invite"]["terminal_reason"] = json!("accepted");
            actor["invite"]["used"] = json!(true);
            actor["invite"]["disclosure_version"] = json!("v1");
            actor["invite"]["disclosure_accepted"] = json!(true);
            let activated = &after["live"]["invites"][0]["used_at"];
            let at = activated
                .as_str()
                .ok_or("invite not consumed")?
                .parse::<jiff::Timestamp>()?;
            if (at.as_second() - jiff::Timestamp::now().as_second()).abs() > 60 {
                return Err("stale activation".into());
            }
            invite["used_at"] = activated.clone();
            invite["disclosure_accepted_at"] = activated.clone();
            invite["disclosure_version"] = json!("v1");
            invite["terminal_reason"] = json!("accepted");
            let account = check::row_mut(&mut wanted["live"]["accounts"], "user_id", &user)?;
            account["status"] = json!("active");
            account["updated_at"] = activated.clone();
            let local = check::row_mut(&mut wanted["live"]["users"], "id", &user)?;
            let hash = &after["live"]["history"][0]["hash"];
            local["enabled"] = json!(true);
            local["password_hash"] = hash.clone();
            local["updated_at"] = activated.clone();
            local["must_change_password"] = json!(false);
            wanted["live"]["history"] =
                json!([{"user_id":fx.guest,"hash":hash,"created_at":activated}]);
            wanted["audit"] = json!([{"user":fx.guest,"action":"guest.invite_accept","target_type":"guest_invite","target":fx.invite,
             "after":{"status":"active","guestUserId":fx.guest.to_string()},"ip":source,"notes":"guest invite accepted"}]);
        }
        Terminal if expiry => {
            actor["invite"]["terminal_reason"] = json!("expired");
            actor["invite"]["used"] = json!(true);
            actor["invite"]["used_at_is_expiry"] = json!(true);
            invite["terminal_reason"] = json!("expired");
            invite["used_at"] = invite["expires_at"].clone();
        }
        _ => {}
    }
    wanted["guests"][0] = actor;
    if method == "POST" && matches!(expected, Accepted | Invalid(_) | Terminal) {
        let attempts = wanted["attempts"].as_array_mut().ok_or("guest attempts")?;
        let attempt = |ip: &str, ok: bool| {
            json!({"ip":ip,"target_username":"","protocol":"http","outcome":if ok{"success"}else{"failure"},
            "geo_country":"","device_fingerprint":"GUESTACCEPT oracle|127.0.0.0"})
        };
        attempts.push(attempt(source, matches!(expected, Accepted)));
        if let Some(ip) = other {
            attempts.push(attempt(ip, false));
        }
        attempts.sort_by(|a, b| {
            (a["ip"].as_str(), a["outcome"].as_str())
                .cmp(&(b["ip"].as_str(), b["outcome"].as_str()))
        });
    }
    check::same("guest effects", &wanted, after)?;
    Ok(())
}

async fn run(method: &str, kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    for public in [false, true] {
        if kind == "gateway-cross-site-origin" && !public {
            continue;
        }
        let Some(ctx) = Ctx::open("GUESTACCEPT").await? else {
            return Ok(());
        };
        let result = run_in(&ctx, method, kind, public).await;
        let cleanup = ctx.close().await;
        result.map_err(|e| format!("{method} {kind} public={public}: {e}"))?;
        cleanup?;
    }
    Ok(())
}

async fn run_in(ctx: &Ctx, method: &str, kind: &str, public: bool) -> Result<(), Err> {
    let name = format!("guest-{}-{kind}", method.to_ascii_lowercase());
    let idx = CASES
        .iter()
        .position(|c| *c == name)
        .ok_or("case missing from CASES")?;
    let from = Ipv4Addr::new(127, 0, 0, 10 + idx as u8);
    let c = &ctx.c;
    let fx = seed(ctx, state(method, kind)).await?;
    match kind {
        "fault-users-update" => {
            c.batch_execute(FAULT_FN).await?;
            c.batch_execute(
                "CREATE TRIGGER guestaccept_fault BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION guestaccept_fault()",
            )
            .await?;
        }
        "fault-audit-write" => {
            c.batch_execute(FAULT_FN).await?;
            c.batch_execute(
                "CREATE TRIGGER guestaccept_fault BEFORE INSERT ON admin_audit_log FOR EACH ROW EXECUTE FUNCTION guestaccept_fault()",
            )
            .await?;
        }
        "ip-blocked" | "ip-rule-ignored" => {
            c.execute(
                "INSERT INTO ip_rules(cidr,action,description) VALUES($1::text::inet,'block','GUESTACCEPT')",
                &[&format!("{from}/32")],
            )
            .await?;
        }
        _ => {}
    }
    let server = auth_server(Arc::new(load(ctx, true, kind == "concurrent").await?)).await;
    let gw = gateway(server.addr, public).await;
    let outcome = exercise(ctx, &fx, from, method, kind, gw.addr).await;
    let hops = request(
        gw.addr,
        Ipv4Addr::LOCALHOST,
        "GET",
        "/_gateway/metrics",
        Vec::new(),
        &[],
    )
    .await
    .map(|r| r.status == 200 && setjoin_conformance::active_metrics(&r.body));
    gw.close().await;
    server.close().await;
    outcome?;
    if !hops? {
        return Err("missing host metrics".into());
    }
    Ok(())
}

async fn exercise(
    ctx: &Ctx,
    fx: &Fx,
    from: Ipv4Addr,
    method: &str,
    kind: &str,
    gw: SocketAddr,
) -> Result<(), Err> {
    let c = &ctx.c;
    let token = match (method, kind) {
        (_, "unknown") | ("GET", "rate-limited") => "guest-invite-token-unknown-absent".to_owned(),
        ("GET", "invalid-input") => String::new(),
        _ => fx.token.clone(),
    };
    let (target, payload) = shape(method, kind, &token);
    let mut headers: Vec<(&str, String)> = Vec::new();
    match kind {
        "cross-tenant" => headers.push((
            "authorization",
            format!("Bearer {}", bearer(ctx.secret(), fx.member)),
        )),
        "gateway-guest-bearer" => headers.push((
            "authorization",
            format!("Bearer {}", bearer(ctx.secret(), fx.active)),
        )),
        "localized" => headers.push(("accept-language", "zh-CN,zh;q=0.9".to_owned())),
        "gateway-cross-site-origin" => {
            headers.push(("origin", "https://evil.example".to_owned()));
            headers.push(("sec-fetch-site", "cross-site".to_owned()));
        }
        "gateway-spoofed-xff" => headers.push(("x-forwarded-for", "203.0.113.9".to_owned())),
        _ => {}
    }
    let wire = if kind == "head" { "HEAD" } else { method };
    let password = password_of(kind);
    let since = now_text(c).await?;
    let expires:String=c.query_one("SELECT to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM guest_invites WHERE id=$1 AND guest_user_id=$2",&[&fx.invite,&fx.guest]).await?.get(0);
    let mut listener = ctx.db.listen("session_revoke").await?;
    let mut before = guest_state(c, fx, &since, &password).await?;
    let count = match kind {
        "rate-limited" => 11,
        "repeat" => 2,
        _ => 1,
    };
    for index in 0..count {
        let expected = match kind {
            "rate-limited" if index < 10 => ReplyKind::Terminal,
            "repeat" if index == 1 && method == "POST" => ReplyKind::Terminal,
            _ => guest_result(method, kind),
        };
        let send = |ip| request(gw, ip, wire, &target, payload.clone(), &headers);
        let (reply, source, other) = if kind == "concurrent" {
            let first = Ipv4Addr::new(127, 0, 0, 200);
            let second = Ipv4Addr::new(127, 0, 0, 201);
            let (a, b) = tokio::join!(send(first), send(second));
            let (a, b) = (a?, b?);
            let (won, lost, success, failure) = if a.status == 200 {
                (a, b, first, second)
            } else {
                (b, a, second, first)
            };
            check_reply(&lost, &ReplyKind::Terminal, fx, kind, &expires)?;
            (won, success, Some(failure.to_string()))
        } else {
            (send(from).await?, from, None)
        };
        check_reply(&reply, &expected, fx, kind, &expires)?;
        let after = guest_state(c, fx, &since, &password).await?;
        check_effects(
            fx,
            before,
            &after,
            &expected,
            kind,
            method,
            &source.to_string(),
            other.as_deref(),
        )?;
        if !listener.drain(c).await?.is_empty() {
            return Err("unexpected guest session revocation".into());
        }
        before = after;
    }
    Ok(())
}

macro_rules! cases {
    ($($name:ident => $method:literal, $kind:literal;)*) => {
        $(
            #[tokio::test]
            async fn $name() {
                run($method, $kind).await.unwrap();
            }
        )*
    };
}

cases! {
    guest_get_success => "GET", "success";
    guest_get_repeat => "GET", "repeat";
    guest_get_cross_tenant => "GET", "cross-tenant";
    guest_get_invalid_input => "GET", "invalid-input";
    guest_get_expired => "GET", "expired";
    guest_get_lifecycle_expired => "GET", "lifecycle-expired";
    guest_get_used => "GET", "used";
    guest_get_revoked => "GET", "revoked";
    guest_get_unknown => "GET", "unknown";
    guest_get_federated => "GET", "federated";
    guest_get_localized => "GET", "localized";
    guest_get_head => "GET", "head";
    guest_get_rate_limited => "GET", "rate-limited";
    guest_get_ip_rule_ignored => "GET", "ip-rule-ignored";
    guest_get_gateway_guest_bearer => "GET", "gateway-guest-bearer";
    guest_post_success => "POST", "success";
    guest_post_repeat => "POST", "repeat";
    guest_post_cross_tenant => "POST", "cross-tenant";
    guest_post_invalid_input => "POST", "invalid-input";
    guest_post_expired => "POST", "expired";
    guest_post_lifecycle_expired => "POST", "lifecycle-expired";
    guest_post_used => "POST", "used";
    guest_post_revoked => "POST", "revoked";
    guest_post_unknown => "POST", "unknown";
    guest_post_federated => "POST", "federated";
    guest_post_missing_token => "POST", "missing-token";
    guest_post_disclosure_false => "POST", "disclosure-false";
    guest_post_password_empty => "POST", "password-empty";
    guest_post_password_policy => "POST", "password-policy";
    guest_post_password_72 => "POST", "password-72";
    guest_post_password_too_long => "POST", "password-too-long";
    guest_post_password_1mib => "POST", "password-1mib";
    guest_post_password_multibyte => "POST", "password-multibyte";
    guest_post_password_nul => "POST", "password-nul";
    guest_post_password_nul_used => "POST", "password-nul-used";
    guest_post_password_nul_expired => "POST", "password-nul-expired";
    guest_post_password_nul_revoked => "POST", "password-nul-revoked";
    guest_post_password_nul_federated => "POST", "password-nul-federated";
    guest_post_password_too_long_used => "POST", "password-too-long-used";
    guest_post_unknown_field => "POST", "unknown-field";
    guest_post_trailing_data => "POST", "trailing-data";
    guest_post_oversize => "POST", "oversize";
    guest_post_concurrent => "POST", "concurrent";
    guest_post_rate_limited => "POST", "rate-limited";
    guest_post_ip_blocked => "POST", "ip-blocked";
    guest_post_fault_users_update => "POST", "fault-users-update";
    guest_post_fault_audit_write => "POST", "fault-audit-write";
    guest_post_gateway_cross_site_origin => "POST", "gateway-cross-site-origin";
    guest_post_gateway_guest_bearer => "POST", "gateway-guest-bearer";
    guest_post_gateway_spoofed_xff => "POST", "gateway-spoofed-xff";
}

macro_rules! native {
    ($name:ident, $body:ident) => {
        #[tokio::test]
        async fn $name() {
            let _serial = SERIAL.lock().await;
            let Some(ctx) = Ctx::open(stringify!($name)).await.unwrap() else {
                return;
            };
            let result = $body(&ctx).await;
            ctx.close().await.unwrap();
            result.unwrap();
        }
    };
}

native!(guest_terminal_delay_is_bounded, delay_bounded);
native!(
    guest_terminal_reject_releases_locks_before_delay,
    locks_released
);
native!(guest_get_post_wins_race, post_wins);
native!(guest_get_expiry_sampled_after_read, expiry_after_read);
native!(guest_post_deadline_rolls_back, deadline);
native!(guest_post_checks_and_records_credentials, credential_policy);
native!(
    guest_post_ca_and_threat_toggles_follow_login,
    toggles_follow_login
);
native!(guest_post_captcha_header_native, captcha_header);
native!(
    guest_post_failed_captcha_rows_are_bounded,
    failed_captcha_flood
);
native!(guest_post_threat_username_keys, username_keys);
native!(guest_upgrade_reducers_absent, reducers_absent);

/// Divergence `http-refusal-rows-bounded`: 35 failed tokens from one source answer 35 `captcha`
/// refusals, and the rows they write stop at the 30-row budget.
/// Every row this test's guest source owns, whatever its time: its attempt rows and its audit
/// rows (the audit delete runs in one replica-mode transaction, rolled back on any error).
async fn purge_guest_source(c: &Client, ip: &str) -> Result<(), Err> {
    c.execute(
        "DELETE FROM auth_attempts WHERE source_ip=$1::text::inet",
        &[&ip],
    )
    .await?;
    c.batch_execute("BEGIN").await?;
    if let Err(error) = c
        .batch_execute("SET LOCAL session_replication_role=replica")
        .await
    {
        c.batch_execute("ROLLBACK").await?;
        return Err(error.into());
    }
    match c
        .execute(
            "DELETE FROM audit_log WHERE source_ip=$1::text::inet",
            &[&ip],
        )
        .await
    {
        Ok(_) => {
            c.batch_execute("COMMIT").await?;
            Ok(())
        }
        Err(error) => {
            c.batch_execute("ROLLBACK").await?;
            Err(error.into())
        }
    }
}

/// `native_server` with the threat tarpit window set. The replenishment gap follows the window
/// (window/(2*budget)), so a day-long window keeps the exact 30-row count below.
async fn native_server_with_tarpit_window(ctx: &Ctx, minutes: i32) -> Result<Server, Err> {
    let mut cfg = Config::for_secret(ctx.secret().into());
    cfg.signing_alg = "ES256".into();
    cfg.dsn = ctx.db.dsn.clone();
    cfg.threat.tarpit_window_mins = minutes;
    let exec = setjoin_pg::AppPool::from_dsn(
        ctx.db
            .app
            .as_deref()
            .ok_or("guest request pool requires DB_APP_DSN")?,
        4,
    )
    .unwrap();
    let server = AuthServer::load(exec, cfg)
        .await?
        .with_threat_gate(&ctx.db.dsn)
        .await?;
    Ok(auth_server(Arc::new(server)).await)
}

async fn failed_captcha_flood(ctx: &Ctx) -> Result<(), Err> {
    purge_guest_source(&ctx.c, "127.0.0.143").await?;
    let fx = seed(ctx, "valid").await?;
    let server = native_server_with_tarpit_window(ctx, 1440).await?;
    let (target, payload) = shape("POST", "success", &fx.token);
    let since: String = ctx
        .c
        .query_one("SELECT (now() - interval '1 hour')::text", &[])
        .await?
        .get(0);
    let source = "127.0.0.143";
    let want = "{\"captcha_prompt\":\"CAPTCHA verification failed\",\"error\":\"captcha\"}\n";
    let mut replies = Vec::new();
    for _ in 0..35 {
        replies.push(
            request(
                server.addr,
                Ipv4Addr::new(127, 0, 0, 143),
                "POST",
                &target,
                payload.clone(),
                &[("x-captcha-token", "bogus".to_owned())],
            )
            .await,
        );
    }
    server.close().await;
    let replies: Result<Vec<Reply>, _> = replies.into_iter().collect();
    let rows = ctx
        .c
        .query_one(
            "SELECT count(*) FROM auth_attempts WHERE source_ip=$1::text::inet AND outcome='captcha_needed' AND occurred_at>=$2::text::timestamptz",
            &[&source, &since],
        )
        .await;
    // Purge before propagating any error so a failed run leaves no rows for this source.
    let purged = purge_guest_source(&ctx.c, source).await;
    let (replies, rows): (Vec<Reply>, i64) = (replies?, rows?.get(0));
    purged?;
    if replies.iter().any(|r| r.status != 403 || r.body != want) || rows != 30 {
        let statuses: Vec<u16> = replies.iter().map(|r| r.status).collect();
        return Err(format!("failed-token flood: {rows} rows, replies {statuses:?}").into());
    }
    Ok(())
}
native!(guest_upgrade_worker_without_bypassrls, without_bypassrls);
native!(guest_other_methods_are_405, other_methods);
native!(
    guest_post_production_profiles_under_default_timeouts,
    production_profiles_under_default_timeouts
);

async fn native_server(ctx: &Ctx) -> Result<Server, Err> {
    Ok(auth_server(Arc::new(load(ctx, false, false).await?)).await)
}

async fn credential_state(c: &Client, guest: i64) -> Result<String, Err> {
    let row = c
        .query_one(
            "SELECT jsonb_build_array(to_jsonb(u),to_jsonb(ga),to_jsonb(gi),
                 (SELECT jsonb_agg(to_jsonb(h) ORDER BY h.id) FROM password_history h WHERE h.user_id=u.id),
                 (SELECT count(*) FROM admin_audit_log a WHERE a.target_type='guest_invite' AND a.target_id=gi.id))::text
             FROM users u JOIN guest_accounts ga ON ga.user_id=u.id
             JOIN guest_invites gi ON gi.guest_user_id=u.id WHERE u.id=$1",
            &[&guest],
        )
        .await?;
    Ok(row.get(0))
}

async fn credential_policy(ctx: &Ctx) -> Result<(), Err> {
    const COMMON: &str = "  ListedGuestPass1!  ";
    const REUSED: &str = "OldGuestPass2!";
    let digest = Sha256::digest(b"listedguestpass1!").to_vec();
    let from = Ipv4Addr::new(127, 0, 0, 191);
    let c = &ctx.c;
    let unique = uuid::Uuid::new_v4();
    let email = format!("guest-{unique}@guestaccept-partner.test");
    let token = format!("guest-invite-token-{unique}");
    let mut inserted_common = false;
    let observed = async {
        let (guest, _) = invited(ctx, &email, "guest.invalid", &token, "valid").await?;
        inserted_common = c
            .execute(
                "INSERT INTO common_passwords(password_hash) VALUES($1) ON CONFLICT DO NOTHING",
                &[&digest],
            )
            .await?
            == 1;
        let server = native_server(ctx).await?;
        let post = |password| {
            request(
                server.addr,
                from,
                "POST",
                PATH,
                json!({ "token": token, "disclosure_accepted": true, "new_password": password })
                    .to_string()
                    .into_bytes(),
                &[],
            )
        };

        let before = credential_state(c, guest).await?;
        let common = post(COMMON).await?;
        let common_unchanged = credential_state(c, guest).await? == before;
        let old_hash = bcrypt::hash(REUSED, 4)?;
        c.execute(
            "INSERT INTO password_history(user_id,password_hash) VALUES($1,$2)",
            &[&guest, &old_hash],
        )
        .await?;
        let before = credential_state(c, guest).await?;
        let reused = post(REUSED).await?;
        let reused_unchanged = credential_state(c, guest).await? == before;
        c.execute(
            "DELETE FROM password_history WHERE user_id=$1 AND password_hash=$2",
            &[&guest, &old_hash],
        )
        .await?;
        let accepted = post(PASSWORD).await?;
        server.close().await;

        let history = c
            .query(
                "SELECT h.password_hash, h.password_hash = u.password_hash
                 FROM password_history h JOIN users u ON u.id=h.user_id WHERE h.user_id=$1",
                &[&guest],
            )
            .await?;
        let recorded = history.len() == 1
            && history[0].get::<_, bool>(1)
            && setjoin_authz::password::verify(history[0].get(0), PASSWORD);
        Ok::<_, Err>((
            common,
            common_unchanged,
            reused,
            reused_unchanged,
            accepted.status,
            recorded,
        ))
    }
    .await;

    let cleaned = async {
        if inserted_common {
            c.execute(
                "DELETE FROM common_passwords WHERE password_hash=$1",
                &[&digest],
            )
            .await?;
        }
        c.batch_execute("BEGIN").await?;
        let removed = async {
            c.batch_execute("SET LOCAL session_replication_role=replica")
                .await?;
            c.execute(
                "DELETE FROM admin_audit_log WHERE target_type='guest_invite'
                 AND user_id=(SELECT id FROM users WHERE email=$1)",
                &[&email],
            )
            .await?;
            c.batch_execute("SET LOCAL session_replication_role=origin")
                .await?;
            c.execute("DELETE FROM users WHERE email=$1", &[&email])
                .await?;
            Ok::<_, Err>(())
        }
        .await;
        if let Err(error) = removed {
            c.batch_execute("ROLLBACK").await?;
            return Err(error);
        }
        c.batch_execute("COMMIT").await?;
        Ok::<_, Err>(())
    }
    .await;
    let purged = purge_guest_source(c, &from.to_string()).await;
    cleaned?;
    purged?;
    let (common, common_unchanged, reused, reused_unchanged, accepted_status, recorded) = observed?;
    assert_eq!(common.status, 400);
    assert_eq!(
        common.body,
        "{\"error\":\"This password is too common and easily guessed. Please choose a stronger password.\"}\n"
    );
    assert!(common_unchanged, "common password changed guest state");
    assert_eq!(reused.status, 400);
    assert_eq!(
        reused.body,
        "{\"error\":\"This password was used recently. Please choose a new one.\"}\n"
    );
    assert!(reused_unchanged, "reused password changed guest state");
    assert_eq!(accepted_status, 200);
    assert!(
        recorded,
        "accepted password must be the first history entry"
    );
    Ok(())
}

async fn wait_for_lock(c: &Client, fragment: &str) -> Result<(), Err> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let waiting: bool = c
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND pid <> pg_backend_pid() AND query LIKE '%' || $1 || '%')",
                &[&fragment],
            )
            .await?
            .get(0);
        if waiting {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("no backend waited on a lock for {fragment}").into());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn delay_bounded(ctx: &Ctx) -> Result<(), Err> {
    let server = native_server(ctx).await?;
    let cases = [
        ("GET", "unknown"),
        ("GET", "missing"),
        ("GET", "used"),
        ("GET", "expired"),
        ("GET", "revoked"),
        ("GET", "lifecycle-expired"),
        ("GET", "federated"),
        ("POST", "unknown"),
        ("POST", "missing"),
        ("POST", "used"),
        ("POST", "expired"),
        ("POST", "revoked"),
        ("POST", "lifecycle-expired"),
        ("POST", "federated"),
    ];
    let mut result = Ok(());
    for (i, (method, kind)) in cases.into_iter().enumerate() {
        let fx = seed(ctx, state(method, kind)).await?;
        let token = match kind {
            "unknown" => "guest-invite-token-unknown-absent".to_owned(),
            "missing" => String::new(),
            _ => fx.token.clone(),
        };
        let (target, payload) = if method == "POST" && kind == "missing" {
            shape("POST", "missing-token", "")
        } else {
            shape(method, "terminal", &token)
        };
        let reply = request(
            server.addr,
            Ipv4Addr::new(127, 0, 0, 100 + i as u8),
            method,
            &target,
            payload,
            &[],
        )
        .await?;
        if reply.status != 401
            || reply.body != TERMINAL
            || reply.elapsed < DELAY
            || reply.elapsed >= Duration::from_millis(1600)
        {
            result = Err(format!(
                "{method} {kind}: {} after {:?}: {}",
                reply.status, reply.elapsed, reply.body
            )
            .into());
            break;
        }
    }
    server.close().await;
    result
}

async fn locks_released(ctx: &Ctx) -> Result<(), Err> {
    let fx = seed(ctx, "used").await?;
    let server = native_server(ctx).await?;
    let probe_a = ctx.db.connect().await?;
    let probe_b = ctx.db.connect().await?;
    probe_a.batch_execute("BEGIN").await?;
    probe_a
        .execute(
            "SELECT 1 FROM guest_accounts WHERE user_id=$1 FOR UPDATE",
            &[&fx.guest],
        )
        .await?;
    let (target, payload) = shape("POST", "terminal", &fx.token);
    let addr = server.addr;
    let post = tokio::spawn(async move {
        request(
            addr,
            Ipv4Addr::new(127, 0, 0, 150),
            "POST",
            &target,
            payload,
            &[],
        )
        .await
    });
    wait_for_lock(&ctx.c, "rust_guest_invite_accept_read").await?;
    let guest = fx.guest;
    let waiter = tokio::spawn(async move {
        probe_b
            .execute(
                "UPDATE guest_accounts SET updated_at=updated_at WHERE user_id=$1",
                &[&guest],
            )
            .await
            .map(|_| ())
    });
    wait_for_lock(&ctx.c, "UPDATE guest_accounts SET updated_at=updated_at").await?;
    probe_a.batch_execute("ROLLBACK").await?;
    tokio::time::timeout(Duration::from_secs(5), waiter).await???;
    let held_through_delay = post.is_finished();
    let reply = post.await??;
    server.close().await;
    if held_through_delay {
        return Err("terminal reject held its row locks through the response delay".into());
    }
    if reply.status != 401 || reply.body != TERMINAL {
        return Err(format!("used token: {} {}", reply.status, reply.body).into());
    }
    Ok(())
}

async fn post_wins(ctx: &Ctx) -> Result<(), Err> {
    let fx = seed(ctx, "valid").await?;
    let server = native_server(ctx).await?;
    let probe = ctx.db.connect().await?;
    probe.batch_execute("BEGIN").await?;
    probe
        .execute(
            "UPDATE guest_invites SET used_at=now(), disclosure_accepted_at=now(), terminal_reason='accepted' WHERE id=$1",
            &[&fx.invite],
        )
        .await?;
    probe
        .execute(
            "UPDATE guest_accounts SET status='active' WHERE user_id=$1",
            &[&fx.guest],
        )
        .await?;
    let addr = server.addr;
    let target = format!("{PATH}?token={}", fx.token);
    let get = tokio::spawn(async move {
        request(
            addr,
            Ipv4Addr::new(127, 0, 0, 151),
            "GET",
            &target,
            Vec::new(),
            &[],
        )
        .await
    });
    wait_for_lock(&ctx.c, "rust_guest_invite_disclosure").await?;
    probe.batch_execute("COMMIT").await?;
    let reply = get.await??;
    let version: Option<String> = ctx
        .c
        .query_one(
            "SELECT disclosure_version FROM guest_invites WHERE id=$1",
            &[&fx.invite],
        )
        .await?
        .get(0);
    server.close().await;
    if reply.status != 401 || reply.body != TERMINAL || reply.elapsed < DELAY {
        return Err(format!("stamp-lost GET: {} after {:?}", reply.status, reply.elapsed).into());
    }
    if version.is_some() {
        return Err("a GET that lost the race still stamped the disclosure".into());
    }
    Ok(())
}

async fn deadline(ctx: &Ctx) -> Result<(), Err> {
    let fx = seed(ctx, "valid").await?;
    let worker =
        setjoin_pg::AdminWorkerPool::from_dsn_with(&ctx.db.dsn, 2, setjoin_pg::Timeouts::default())
            .unwrap();
    let server = auth_server(Arc::new(
        load(ctx, false, false).await?.with_guest_worker(worker),
    ))
    .await;
    let receipts = common::receipt_ids(&ctx.c).await;
    let probe = ctx.db.connect().await?;
    probe.batch_execute("BEGIN").await?;
    probe
        .execute(
            "SELECT 1 FROM guest_accounts WHERE user_id=$1 FOR UPDATE",
            &[&fx.guest],
        )
        .await?;
    let (target, payload) = shape("POST", "success", &fx.token);
    let first = request(
        server.addr,
        Ipv4Addr::new(127, 0, 0, 152),
        "POST",
        &target,
        payload.clone(),
        &[],
    )
    .await?;
    probe.batch_execute("ROLLBACK").await?;
    let state = rows(&ctx.c, &fx, "-infinity", PASSWORD).await?;
    let receipts_unchanged = common::receipt_ids(&ctx.c).await.len() == receipts.len();
    let second = request(
        server.addr,
        Ipv4Addr::new(127, 0, 0, 153),
        "POST",
        &target,
        payload,
        &[],
    )
    .await?;
    server.close().await;
    if first.status != 500
        || first.body != INTERNAL
        || first.headers.get("x-operation-id").is_some()
    {
        return Err(format!("deadline: {} {}", first.status, first.body).into());
    }
    if state["guests"][0]["status"] != "invited"
        || state["guests"][0]["invite"]["used"] != false
        || state["audit"].as_array().map_or(1, Vec::len) != 0
        || !receipts_unchanged
    {
        return Err(format!("deadline left a partial write: {state}").into());
    }
    if second.status != 200 {
        return Err(format!(
            "retry after the deadline: {} {}",
            second.status, second.body
        )
        .into());
    }
    Ok(())
}

async fn toggles_follow_login(ctx: &Ctx) -> Result<(), Err> {
    let since = now_text(&ctx.c).await?;
    let mut result: Result<(), Err> = Ok(());
    for (i, key) in TOGGLES.into_iter().enumerate() {
        let fx = seed(ctx, "valid").await?;
        // Each failed login also increments the peer's mandatory lockout.
        let [.., high, low] = fx.guest.to_be_bytes();
        let from = Ipv4Addr::new(127, 160 + i as u8, high, low);
        set_toggle(&ctx.c, key, Some(true)).await?;
        // Both guest-invite POST (#349b) and /auth/login (#350/#351/#357) handle
        // all three toggles natively without forwarding to Go.
        let server = auth_server(Arc::new(load(ctx, false, false).await?)).await;
        let get = request(
            server.addr,
            from,
            "GET",
            &format!("{PATH}?token={}", fx.token),
            Vec::new(),
            &[],
        )
        .await?;
        let (target, payload) = shape("POST", "success", &fx.token);
        let guest = request(server.addr, from, "POST", &target, payload, &[]).await?;
        // Keep failed-login lockout keys separate across cases and repeated runs.
        let unknown = format!("nobody-{}@guestaccept.test", fx.guest);
        let login_body = json!({ "email": unknown, "password": "x" });
        let login = request(
            server.addr,
            from,
            "POST",
            "/auth/login",
            login_body.to_string().into_bytes(),
            &[],
        )
        .await?;
        set_toggle(&ctx.c, key, Some(false)).await?;
        server.close().await;
        // Login always records a failed attempt, even with rate limiting disabled.
        let login_rows: i64 = ctx
            .c
            .query_one(
                "SELECT count(*) FROM auth_attempts WHERE source_ip=$1::text::inet AND target_username=$3 AND protocol='http' AND outcome='failure' AND occurred_at >= $2::text::timestamptz",
                &[&from.to_string(), &since, &unknown],
            )
            .await?
            .get(0);
        let login_ok = login.status == 401 && login_rows == 1;
        let guest_rows: i64 = ctx
            .c
            .query_one(
                "SELECT count(*) FROM auth_attempts WHERE source_ip=$1::text::inet AND target_username='' AND protocol='http' AND outcome='success' AND occurred_at >= $2::text::timestamptz",
                &[&from.to_string(), &since],
            )
            .await?
            .get(0);
        let state = rows(&ctx.c, &fx, "-infinity", PASSWORD).await?;
        if guest.status != 200
            || guest_rows != 1
            || state["guests"][0]["status"] != "active"
            || !login_ok
            || get.status != 200
        {
            result = Err(format!(
                "{key}: guest {} (rows {guest_rows}, status {}) login {} (rows {login_rows}) get {}",
                guest.status, state["guests"][0]["status"], login.status, get.status
            )
            .into());
            break;
        }
    }
    result
}

async fn captcha_header(ctx: &Ctx) -> Result<(), Err> {
    let fx = seed(ctx, "valid").await?;
    let server = native_server(ctx).await?;
    let (target, payload) = shape("POST", "success", &fx.token);
    let reply = request(
        server.addr,
        Ipv4Addr::new(127, 0, 0, 165),
        "POST",
        &target,
        payload,
        &[("x-captcha-token", "bogus".to_owned())],
    )
    .await?;
    // Go's always-mounted middleware (interceptor.go:412-418) rejects a token that
    // fails verification with 403 before the handler, so the invite stays unused.
    let want = "{\"captcha_prompt\":\"CAPTCHA verification failed\",\"error\":\"captcha\"}\n";
    if reply.status != 403 || reply.body != want {
        server.close().await;
        return Err(format!("bogus captcha header: {} {:?}", reply.status, reply.body).into());
    }
    let rows: i64 = ctx
        .c
        .query_one(
            "SELECT count(*) FROM auth_attempts WHERE source_ip='127.0.0.165'::inet AND outcome='captcha_needed'",
            &[],
        )
        .await?
        .get(0);
    let (target, payload) = shape("POST", "success", &fx.token);
    let again = request(
        server.addr,
        Ipv4Addr::new(127, 0, 0, 166),
        "POST",
        &target,
        payload,
        &[],
    )
    .await?;
    server.close().await;
    if rows < 1 || again.status != 200 {
        return Err(format!(
            "captcha_needed rows {rows}; later request without the header: {}",
            again.status
        )
        .into());
    }
    Ok(())
}

async fn username_keys(ctx: &Ctx) -> Result<(), Err> {
    let fx = seed(ctx, "valid").await?;
    let server = native_server(ctx).await?;
    let since = now_text(&ctx.c).await?;
    let lockouts = "SELECT count(*) FROM auth_lockouts WHERE lockout_key LIKE '%probe@x.test%' OR lockout_key LIKE '%victim@x.test%' OR lockout_key LIKE '%jwt@x.test%'";
    let before: i64 = ctx.c.query_one(lockouts, &[]).await?.get(0);
    let jwt = format!(
        "h.{}.s",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"email":"jwt@x.test"}"#)
    );
    let bodies = [
        json!({ "token": fx.token, "disclosure_accepted": true, "new_password": PASSWORD, "Email": "Probe@X.test" }),
        json!({ "token": fx.token, "disclosure_accepted": true, "new_password": PASSWORD, "REFRESH_TOKEN": jwt }),
        json!({ "token": fx.token, "disclosure_accepted": true, "new_password": PASSWORD, "email": "victim@x.test" }),
    ];
    let mut result: Result<(), Err> = Ok(());
    for (i, body) in bodies.iter().enumerate() {
        let reply = request(
            server.addr,
            Ipv4Addr::new(127, 0, 0, 170 + i as u8),
            "POST",
            PATH,
            body.to_string().into_bytes(),
            &[],
        )
        .await?;
        if reply.status != 400 || reply.body != INVALID_JSON {
            result = Err(format!("username key body {i}: {} {}", reply.status, reply.body).into());
            break;
        }
    }
    server.close().await;
    result?;
    let names: Vec<String> = ctx
        .c
        .query(
            "SELECT target_username FROM auth_attempts WHERE occurred_at >= $1::text::timestamptz AND source_ip IN ('127.0.0.170'::inet, '127.0.0.171'::inet, '127.0.0.172'::inet) ORDER BY host(source_ip)",
            &[&since],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    // Guest-invite's threat username is always "" (divergence
    // threat-username-handler-decode): no body, injected email included, can choose it.
    if names != ["", "", ""] {
        return Err(format!("attempt usernames {names:?}").into());
    }
    let after: i64 = ctx.c.query_one(lockouts, &[]).await?.get(0);
    if after != before {
        return Err("native lockout escalation appeared; update residual #346".into());
    }
    Ok(())
}

async fn reducers_absent(ctx: &Ctx) -> Result<(), Err> {
    let fx = seed(ctx, "valid").await?;
    let server = native_server(ctx).await?;
    let probe_app = setjoin_pg::AppPool::from_dsn(&ctx.db.dsn, 1).unwrap();
    let probe_worker = setjoin_pg::AdminWorkerPool::from_dsn(&ctx.db.dsn, 1).unwrap();
    let probe = setjoin_pg::AuthDb::from_pools(probe_app, probe_worker);
    ctx.c.batch_execute(HIDE_REDUCERS).await?;
    let outcome = async {
        let ready = setjoin_identity::guest_invite::readiness(&probe).await;
        let get = request(
            server.addr,
            Ipv4Addr::new(127, 0, 0, 180),
            "GET",
            &format!("{PATH}?token={}", fx.token),
            Vec::new(),
            &[],
        )
        .await?;
        let (target, payload) = shape("POST", "success", &fx.token);
        let post = request(
            server.addr,
            Ipv4Addr::new(127, 0, 0, 181),
            "POST",
            &target,
            payload,
            &[],
        )
        .await?;
        Ok::<_, Err>((ready, get, post))
    }
    .await;
    ctx.c.batch_execute(FIXTURE_RESET).await?;
    server.close().await;
    let (ready, get, post) = outcome?;
    let state = rows(&ctx.c, &fx, "-infinity", PASSWORD).await?;
    if !ready.as_ref().is_err_and(|e| e.contains("reducers")) {
        return Err(format!("readiness did not report missing reducers: {ready:?}").into());
    }
    if get.status != 500 || get.body != INTERNAL || post.status != 500 || post.body != INTERNAL {
        return Err(format!("absent reducers: get {} post {}", get.status, post.status).into());
    }
    if state["guests"][0]["status"] != "invited"
        || state["guests"][0]["invite"]["disclosure_version"] != Value::Null
    {
        return Err("absent reducers left a write".into());
    }
    Ok(())
}

async fn without_bypassrls(ctx: &Ctx) -> Result<(), Err> {
    let Some(app) = ctx.db.app.clone() else {
        eprintln!("CONFORMANCE-SKIP guest_upgrade_worker_without_bypassrls: DB_APP_DSN unset");
        return Ok(());
    };
    let fx = seed(ctx, "valid").await?;
    let worker_app = setjoin_pg::AppPool::from_dsn(&app, 2).unwrap();
    let worker = setjoin_pg::AdminWorkerPool::from_dsn(&app, 2).unwrap();
    let worker_db = setjoin_pg::AuthDb::from_pools(worker_app, worker.clone());
    let ready = setjoin_identity::guest_invite::readiness(&worker_db).await;
    let server = auth_server(Arc::new(
        load(ctx, false, false).await?.with_guest_worker(worker),
    ))
    .await;
    let get = request(
        server.addr,
        Ipv4Addr::new(127, 0, 0, 185),
        "GET",
        &format!("{PATH}?token={}", fx.token),
        Vec::new(),
        &[],
    )
    .await?;
    let (target, payload) = shape("POST", "success", &fx.token);
    let post = request(
        server.addr,
        Ipv4Addr::new(127, 0, 0, 186),
        "POST",
        &target,
        payload,
        &[],
    )
    .await?;
    server.close().await;
    if !ready.as_ref().is_err_and(|e| e.contains("BYPASSRLS")) {
        return Err(
            format!("DB_APP_DSN must be the non-bypass app role; readiness: {ready:?}").into(),
        );
    }
    if get.status != 401 || get.body != TERMINAL || post.status != 401 || post.body != TERMINAL {
        return Err(format!("no BYPASSRLS: get {} post {}", get.status, post.status).into());
    }
    Ok(())
}

/// Blocks the disclosure reducer's join (not Go's unlocked id discovery) across the
/// invite's expiry. With time sampled before the read the old reducer stamped and
/// disclosed; Go (time.Now after the read) rejects.
async fn expiry_after_read(ctx: &Ctx) -> Result<(), Err> {
    let fx = seed(ctx, "valid").await?;
    let server = native_server(ctx).await?;
    let probe = ctx.db.connect().await?;
    ctx.c
        .execute(
            "UPDATE guest_invites SET expires_at = clock_timestamp() + interval '700 milliseconds' WHERE id=$1",
            &[&fx.invite],
        )
        .await?;
    probe
        .batch_execute("BEGIN; LOCK TABLE guest_accounts IN ACCESS EXCLUSIVE MODE")
        .await?;
    let addr = server.addr;
    let target = format!("{PATH}?token={}", fx.token);
    let get = tokio::spawn(async move {
        request(
            addr,
            Ipv4Addr::new(127, 0, 0, 154),
            "GET",
            &target,
            Vec::new(),
            &[],
        )
        .await
    });
    wait_for_lock(&ctx.c, "rust_guest_invite_disclosure").await?;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    probe.batch_execute("ROLLBACK").await?;
    let reply = get.await??;
    let version: Option<String> = ctx
        .c
        .query_one(
            "SELECT disclosure_version FROM guest_invites WHERE id=$1",
            &[&fx.invite],
        )
        .await?
        .get(0);
    server.close().await;
    if reply.status != 401 || reply.body != TERMINAL {
        return Err(format!(
            "expiry crossed while blocked: {} {}",
            reply.status, reply.body
        )
        .into());
    }
    if version.is_some() {
        return Err("an expired invite was stamped after a blocked read".into());
    }
    Ok(())
}

async fn other_methods(ctx: &Ctx) -> Result<(), Err> {
    let server = native_server(ctx).await?;
    let reply = request(
        server.addr,
        Ipv4Addr::new(127, 0, 0, 190),
        "PUT",
        PATH,
        Vec::new(),
        &[],
    )
    .await?;
    server.close().await;
    if reply.status != 405
        || reply.headers["allow"] != "GET, HEAD, POST"
        || reply.body != "Method Not Allowed\n"
    {
        return Err(format!("PUT: {} {}", reply.status, reply.body).into());
    }
    Ok(())
}

/// #383: Guest invite acceptance with production CryptoProfiles (`Standard` bcrypt
/// cost 10, `Smx` / `Hybrid` PBKDF2-HMAC-SM3 100,000 rounds) and existing password
/// history entries completes under the real 2 s `Timeouts::default()` SQL bound
/// because CPU hashing runs under `guest_invite::PROOF_TIMEOUT`.
async fn production_profiles_under_default_timeouts(ctx: &Ctx) -> Result<(), Err> {
    use setjoin_config_secret::CryptoProfile;

    let worker =
        setjoin_pg::AdminWorkerPool::from_dsn_with(&ctx.db.dsn, 2, setjoin_pg::Timeouts::default())
            .unwrap();
    let worker_app =
        setjoin_pg::AppPool::from_dsn_with(&ctx.db.dsn, 2, setjoin_pg::Timeouts::default())
            .unwrap();
    let worker_db = setjoin_pg::AuthDb::from_pools(worker_app, worker);

    for (idx, (profile, prefix)) in [
        (CryptoProfile::Standard, "$2a$10$"),
        (CryptoProfile::Smx, "$sm3$100000$"),
        (CryptoProfile::Hybrid, "$sm3$100000$"),
    ]
    .into_iter()
    .enumerate()
    {
        let fx = seed(ctx, "valid").await?;
        let prior = setjoin_authz::password::hash("PriorGuestPass1!", profile)
            .map_err(|e| format!("prior hash: {e}"))?;
        ctx.c
            .execute(
                "INSERT INTO password_history(user_id, password_hash) VALUES($1, $2)",
                &[&fx.guest, &prior],
            )
            .await?;
        let op = setjoin_contracts::ids::OperationId(*uuid::Uuid::new_v4().as_bytes());
        let outcome = setjoin_identity::guest_invite::accept(
            &worker_db,
            &fx.token,
            PASSWORD,
            profile,
            Some(format!("127.0.0.{}", 191 + idx)),
            op,
        )
        .await;
        let accepted = match outcome {
            setjoin_identity::guest_invite::Outcome::Done(a) => a,
            other => {
                return Err(format!("{profile:?}: expected Done, got {other:?}").into());
            }
        };
        assert_eq!(accepted.invited_email, fx.guest_email);
        let stored: String = ctx
            .c
            .query_one("SELECT password_hash FROM users WHERE id=$1", &[&fx.guest])
            .await?
            .get(0);
        if !stored.starts_with(prefix) {
            return Err(format!("{profile:?}: expected prefix {prefix}, got {stored}").into());
        }
        if !setjoin_authz::password::verify(&stored, PASSWORD) {
            return Err(format!("{profile:?}: stored hash failed verification").into());
        }
    }
    Ok(())
}
