//! Login, credential changes and refresh rotation on live HTTP listeners.
use crate::common;
use crate::revoke;
use common::http::{digest, fresh_id, timestamp};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check, fixture, harness::Db};
use std::sync::Arc;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Err = Box<dyn std::error::Error + Send + Sync>;

// Fault cases temporarily replace a reducer in this case’s isolated database.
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
use common::listener::{auth_server, gateway};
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
        .header("host", "auth.idlogin1.test")
        .header("x-request-id", "auth-contract")
        .header("content-type", "application/json")
        .header("user-agent", "IDLOGIN1 oracle");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = client.request(req.body(body(payload))?).await?;
    common::http::receive(resp, method).await
}
struct Seed {
    a: fixture::Account,
    b: fixture::Account,
    email: String,
    foreign: String,
    flags: String,
    since: String,
}
async fn seed(c: &tokio_postgres::Client, id: &str) -> Result<Seed, Err> {
    common::signing_key(c).await;
    let since: String = c
        .query_one("SELECT clock_timestamp()::text", &[])
        .await?
        .get(0);
    let flags:String=c.query_one("SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM feature_toggles t WHERE key='feature.rate_limit'",&[]).await?.get(0);
    c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",&[]).await?;
    // Only the gateway peer and unknown login address are reused across runs.
    c.execute(
        "DELETE FROM auth_lockouts WHERE lockout_key=ANY($1::text[])",
        &[&lockout_keys(&["nobody@idlogin1.test"])],
    )
    .await?;
    let a = fixture::account(c, "idlogin1-actor").await?;
    let b = fixture::account(c, "idlogin1-foreign").await?;
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true WHERE id=$2",
        &[&bcrypt::hash("Password1!", 4)?, &a.user],
    )
    .await?;
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true WHERE id=$2",
        &[&bcrypt::hash("Foreign1!", 4)?, &b.user],
    )
    .await?;
    c.execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&a.user])
        .await?;
    if id.starts_with("login-guest") {
        c.execute(
            "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status,expires_at) SELECT id,email,'inviter@idlogin1.test',$2,'active',CASE WHEN $3 THEN now()-interval '1 minute' END FROM users WHERE id=$1",
            &[&a.user, &a.domain, &(id == "login-guest-expired")],
        )
        .await?;
    }
    if id.starts_with("password-connector-") {
        // Frozen authserver warms only the local connector. An AD source row
        // still changes its local credential; CachedGet("ad") is empty.
        c.execute(
            "UPDATE users SET sync_source='ad',ad_object_guid='00000000-0000-0000-0000-000000000337' WHERE id=$1",
            &[&a.user],
        )
        .await?;
    }
    if id == "reset-unicode-email" {
        c.execute(
            "UPDATE users SET email=replace(email,'@','-k@') WHERE id=$1",
            &[&a.user],
        )
        .await?;
    }
    let email = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await?
        .get(0);
    let foreign = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&b.user])
        .await?
        .get(0);
    Ok(Seed {
        a,
        b,
        email,
        foreign,
        flags,
        since,
    })
}

fn lockout_keys(emails: &[&str]) -> Vec<String> {
    let mut keys = vec!["ip:127.0.0.1".to_owned()];
    for email in emails {
        keys.push(format!("user:{email}"));
        keys.push(format!("ip_user:127.0.0.1:{email}"));
    }
    keys
}

async fn cleanup(c: &tokio_postgres::Client, s: &Seed) -> Result<(), Err> {
    let keys = lockout_keys(&[&s.email, &s.foreign, "nobody@idlogin1.test"]);
    c.execute(
        "DELETE FROM auth_lockouts WHERE lockout_key=ANY($1::text[])",
        &[&keys],
    )
    .await?;
    c.execute(
        "DELETE FROM auth_event_log WHERE email=ANY($1::text[])",
        &[&vec![
            s.email.clone(),
            s.foreign.clone(),
            "nobody@idlogin1.test".into(),
            "�".into(),
        ]],
    )
    .await?;
    c.execute("DELETE FROM login_events WHERE user_id=ANY($1::bigint[]) OR (user_id IS NULL AND source_ip='127.0.0.1' AND occurred_at >= $2::text::timestamptz)",&[&vec![s.a.user,s.b.user],&s.since]).await?;
    c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE target_type='user' AND target_id IN ({},{});COMMIT;",s.a.user,s.b.user)).await?;
    fixture::remove(c, &s.a).await?;
    fixture::remove(c, &s.b).await?;
    c.execute(
        "DELETE FROM feature_toggles WHERE key='feature.rate_limit'",
        &[],
    )
    .await?;
    c.execute("INSERT INTO feature_toggles SELECT * FROM jsonb_populate_recordset(NULL::feature_toggles,$1::text::jsonb)",&[&s.flags]).await?;
    Ok(())
}
#[path = "oracle/account.rs"]
mod account;
#[path = "oracle/reply.rs"]
mod reply;

async fn run(id: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let mounts: &[bool] = if id.starts_with("change-password-") {
        &[true]
    } else if ["password-", "reset-", "health-", "ready-"]
        .iter()
        .any(|prefix| id.starts_with(prefix))
    {
        &[false]
    } else {
        &[false, true]
    };
    for &public in mounts {
        run_on(id, public)
            .await
            .map_err(|e| format!("{id} public={public}: {e}"))?;
    }
    Ok(())
}
async fn run_on(id: &str, public: bool) -> Result<(), Err> {
    let db = Db::for_case(id).unwrap();
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    guest_function_pristine(&c).await?;
    let reset_markers: Vec<String> = c
        .query("SELECT token_hash FROM used_password_reset_tokens", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let receipts = common::receipt_ids(&c).await;
    let s = seed(&c, id).await?;
    let saved_policy:String=c.query_one("SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM system_config t WHERE key='password_min_length'",&[]).await?.get(0);
    let mut mfa_function = None;
    let mut fault_function = None;
    let mut role = None;
    let fault = match id {
        "login-mint-fenced" => Some((
            "identity_auth_local_mint_fence(bigint)",
            "identity_auth_local_mint_fence(p_user_id bigint)",
        )),
        "login-admission-fenced" | "login-admission-unavailable" => Some((
            "identity_transition_admission_allowed(bigint)",
            "identity_transition_admission_allowed(p_user_id bigint)",
        )),
        "login-account-type-mint-unavailable" | "login-account-type-unavailable" => Some((
            "is_guest_account(bigint)",
            "is_guest_account(p_user_id bigint)",
        )),
        "login-scope-unavailable" => Some((
            "admin_assignment_active(boolean,timestamp with time zone)",
            "admin_assignment_active(p_eligible boolean,p_activated_until timestamptz)",
        )),
        _ => None,
    };
    if let Some((signature, definition)) = fault {
        if id == "login-scope-unavailable" {
            let id: i64 = c
                .query_one(
                    "INSERT INTO admin_role_groups(name,domain_scope) VALUES($1,$2) RETURNING id",
                    &[&format!("gofree-idlogin1-{}", s.a.user), &s.a.domain],
                )
                .await?
                .get(0);
            c.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",&[&s.a.user,&id]).await?;
            role = Some(id);
        }
        let original: String = c
            .query_one(
                "SELECT pg_get_functiondef($1::text::regprocedure)",
                &[&signature],
            )
            .await?
            .get(0);
        if id == "login-account-type-mint-unavailable" {
            c.batch_execute("CREATE SEQUENCE gofree_idlogin1_guest_calls;GRANT USAGE ON SEQUENCE gofree_idlogin1_guest_calls TO setjoin_app").await?;
        }
        let branch = if id == "login-mint-fenced" {
            r#"RAISE EXCEPTION 'identity transition security effects are unfinished' USING ERRCODE='BZ235',HINT='{"type":"identity_transition_in_progress","remediation":"wait for mandatory authentication and media revocation effects to converge"}';"#
        } else if id == "login-admission-fenced" {
            "RETURN false;"
        } else if id == "login-account-type-mint-unavailable" {
            "IF nextval('gofree_idlogin1_guest_calls')>1 THEN RAISE EXCEPTION 'gofree-idlogin1 mint guest fault'; END IF; RETURN false;"
        } else {
            "RAISE EXCEPTION 'gofree-idlogin1 admission fault';"
        };
        let returns = if id == "login-mint-fenced" {
            "void"
        } else {
            "boolean"
        };
        c.batch_execute(&format!("CREATE OR REPLACE FUNCTION {definition} RETURNS {returns} LANGUAGE plpgsql AS $$BEGIN {branch} END$$")).await?;
        fault_function = Some(original);
    }

    if id == "policy-bad-config" {
        c.execute("INSERT INTO system_config(key,value) VALUES('password_min_length','\"bad\"'::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",&[]).await?;
    }
    if matches!(id, "login-mfa-unavailable" | "login-credential-changed") {
        let original: String = c
            .query_one(
                "SELECT pg_get_functiondef('mfa_status(bigint)'::regprocedure)",
                &[],
            )
            .await?
            .get(0);
        mfa_function = Some(original);
        if id == "login-credential-changed" {
            let hash = bcrypt::hash("Changed1!", 4)?;
            c.batch_execute(&format!(r#"CREATE OR REPLACE FUNCTION mfa_status(p_user_id bigint) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$BEGIN UPDATE users SET password_hash='{hash}' WHERE id=p_user_id; RETURN '{{"status":"exempt"}}'::jsonb; END$$"#)).await?;
        } else {
            c.batch_execute("CREATE OR REPLACE FUNCTION mfa_status(p_user_id bigint) RETURNS jsonb LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'gofree-idlogin1 MFA fault'; END$$").await?;
        }
    }
    if id == "login-store-fault" {
        c.batch_execute(&format!("CREATE FUNCTION gofree_idlogin1_reject_mint() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'gofree-idlogin1 store fault' USING ERRCODE='23514'; END$$; CREATE TRIGGER gofree_idlogin1_reject_mint BEFORE INSERT ON oauth_tokens FOR EACH ROW WHEN (NEW.user_id={}) EXECUTE FUNCTION gofree_idlogin1_reject_mint()",s.a.user)).await?;
    }
    let result = run_case(id, &db, &c, &s, public).await;
    c.execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&s.a.user])
        .await?;
    guest_function_pristine(&c).await?;
    if let Some(original) = fault_function {
        c.batch_execute(&original).await?;
    }
    if id == "login-account-type-mint-unavailable" {
        c.batch_execute("DROP SEQUENCE gofree_idlogin1_guest_calls")
            .await?;
    }
    if let Some(role) = role {
        c.execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
        c.execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
            .await?;
    }
    if let Some(original) = mfa_function {
        c.batch_execute(&original).await?;
    }
    if id == "login-store-fault" {
        c.batch_execute("DROP TRIGGER gofree_idlogin1_reject_mint ON oauth_tokens;DROP FUNCTION gofree_idlogin1_reject_mint()").await?;
    }
    if id == "policy-bad-config" {
        c.execute(
            "DELETE FROM system_config WHERE key='password_min_length'",
            &[],
        )
        .await?;
        c.execute("INSERT INTO system_config SELECT * FROM jsonb_populate_recordset(NULL::system_config,$1::text::jsonb)",&[&saved_policy]).await?;
    }
    c.execute(
        "DELETE FROM used_password_reset_tokens WHERE token_hash<>ALL($1::text[])",
        &[&reset_markers],
    )
    .await?;
    common::assert_receipts_unchanged(&c, &receipts).await;
    let cleanup = cleanup(&c, &s).await;
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    result?;
    cleanup?;
    Ok(())
}
async fn run_case(
    id: &str,
    db: &Db,
    c: &tokio_postgres::Client,
    s: &Seed,
    public: bool,
) -> Result<(), Err> {
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;
    let mut cfg = Config::for_secret(f["secret"].as_str().unwrap().into());
    if id == "login-hybrid" {
        cfg.profile = setjoin_config_secret::CryptoProfile::Hybrid;
        cfg.sm2_pem = Some(f["sm2_pem"].as_str().unwrap().into());
    }
    let exec =
        setjoin_pg::AppPool::from_dsn(db.app.as_deref().ok_or("DB_APP_DSN required for login")?, 4)
            .map_err(|e| e.0)?;
    let auth = auth_server(Arc::new(
        AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate(&db.dsn)
            .await?,
    ))
    .await;
    let gw = gateway(auth.addr, public).await;
    let mut scenario = Scenario {
        id,
        public,
        c,
        s,
        db,
        gw: gw.addr,
        revocations: db.listen("session_revoke").await?,
        keys: &f,
        presented: None,
        reset_hash: None,
    };
    let result = scenario.exercise().await;
    gw.close().await;
    auth.close().await;
    result
}

struct Scenario<'a> {
    id: &'a str,
    public: bool,
    c: &'a tokio_postgres::Client,
    s: &'a Seed,
    gw: std::net::SocketAddr,
    db: &'a Db,
    revocations: setjoin_conformance::harness::Listener,
    keys: &'a Value,
    presented: Option<String>,
    reset_hash: Option<String>,
}

impl Scenario<'_> {
    async fn exercise(&mut self) -> Result<(), Err> {
        let (id, s, c) = (self.id, self.s, self.c);
        let (route, uri, mut payload, headers, count) = case(id, s);
        let mut headers_owned: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        if id.starts_with("me-")
            || id.starts_with("session-token-")
            || id.starts_with("logout-")
            || id.starts_with("refresh-")
            || id.starts_with("password-")
            || id.starts_with("reset-")
        {
            let v = self.login("Password1!", reply::Expected::Login).await?;
            let mut access = v["access_token"].as_str().unwrap().to_owned();
            if id == "password-legacy-email" {
                let keys = common::fixture_keyset();
                let mut claims = Value::Object(
                    keys.validate(
                        &access,
                        "mailserver",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)?
                            .as_secs_f64(),
                    )
                    .ok_or("fixture access token")?,
                );
                claims["email"] = json!(format!("\"Display\" <{}>", s.email.to_uppercase()));
                access = common::sign_es256_fixture(&claims.to_string());
            }
            if id.starts_with("refresh-") {
                let token = &v["refresh_token"];
                if id == "refresh-success" {
                    // Both rejected requests must preserve the session for the valid rotation below.
                    for malformed in [
                        json!({"refresh_token":token,"user_id":s.b.user}).to_string(),
                        format!(r#"{{"refresh_token":{token},"refresh_token":{token}}}"#),
                    ] {
                        self.send(
                            "POST",
                            "/auth/refresh",
                            malformed,
                            &[],
                            reply::Expected::InvalidJson,
                        )
                        .await?;
                    }
                }
                payload = json!({"refresh_token":token}).to_string();
            }
            self.presented = Some(access.clone());
            if id.starts_with("reset-") {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs() as i64;
                let mut claims = json!({"uid":s.a.user,"email":s.email,"typ":"password_reset","jti":format!("{}{}",setjoin_identity::login::random_jti()?,setjoin_identity::login::random_jti()?),"iss":"mailserver","sub":s.a.user.to_string(),"aud":["mailserver-gateway"],"iat":now,"nbf":now,"exp":now+300});
                if id == "reset-wrong-type" {
                    claims["typ"] = json!("refresh");
                }
                if id == "reset-expired" {
                    claims["iat"] = json!(now - 1000);
                    claims["nbf"] = json!(now - 1000);
                    claims["exp"] = json!(now - 1);
                }
                let reset = common::sign_es256_fixture(&claims.to_string());
                payload=json!({"email":s.email,"reset_token":reset,"new_password":"NewPassword2!","user_id":s.b.user}).to_string();
                self.reset_hash = Some(digest(&reset));
                if id == "reset-cross-tenant" {
                    let mut input: Value = serde_json::from_str(&payload)?;
                    input["email"] = json!(s.foreign);
                    payload = input.to_string();
                }
                if id == "reset-invalid-input" {
                    payload = "{".into();
                }
                if id == "reset-policy-consumes-token" {
                    let mut input: Value = serde_json::from_str(&payload)?;
                    input["new_password"] = json!("short");
                    payload = input.to_string();
                }
                if id == "reset-unicode-email" {
                    let mut input: Value = serde_json::from_str(&payload)?;
                    input["email"] = json!(s.email.replace("-k@", "-K@"));
                    payload = input.to_string();
                }
            }
            if id == "refresh-cross-tenant" {
                c.execute(
                    "UPDATE oauth_tokens SET user_id=$1 WHERE user_id=$2",
                    &[&s.b.user, &s.a.user],
                )
                .await?;
            }
            if id == "refresh-cross-tenant" {
                // A mismatched anchor belongs to the signed token. A different
                // token in that same tenant must remain usable.
                c.execute("INSERT INTO oauth_tokens(user_id,token_hash,token_type,expires_at,family_id) VALUES($1,sha256('unrelated'::bytea),'refresh',now()+interval '1 hour',gen_random_uuid())",&[&s.b.user]).await?;
            }
            if id == "refresh-invalid-input" {
                payload = "{".into();
            }
            if matches!(
                id,
                "refresh-late-reuse" | "refresh-revoked-grace" | "refresh-expired-grace"
            ) {
                self.send(
                    "POST",
                    "/auth/refresh",
                    json!({"refresh_token":v["refresh_token"]}).to_string(),
                    &[],
                    reply::Expected::Refresh,
                )
                .await?;
                let sql=match id {"refresh-late-reuse"=>"UPDATE oauth_tokens SET rotated_at=now()-interval '31 seconds' WHERE user_id=$1 AND previous_token_hash IS NULL","refresh-revoked-grace"=>"UPDATE oauth_tokens SET revoked_at=now() WHERE user_id=$1 AND previous_token_hash IS NULL",_=>"UPDATE oauth_tokens SET expires_at=now()-interval '1 second' WHERE user_id=$1 AND previous_token_hash IS NULL"};
                c.execute(sql, &[&s.a.user]).await?;
            }
            headers_owned.push((
                "authorization".into(),
                format!(
                    "Bearer {}",
                    if (id.starts_with("me-")
                        || id.starts_with("session-token-")
                        || id.starts_with("logout-"))
                        && id.ends_with("-invalid-input")
                    {
                        "invalid"
                    } else {
                        access.as_str()
                    }
                ),
            ));
        }
        if matches!(
            id,
            "session-token-cookie"
                | "session-token-empty-cookie"
                | "session-token-invalid-quote"
                | "session-token-bearer-precedence"
                | "session-token-space-before-equals"
        ) {
            let access = self.presented.as_deref().ok_or("fixture access")?;
            headers_owned.retain(|(k, _)| k != "authorization");
            let cookie = match id {
                "session-token-cookie" => format!("before=x; access_token=\"{access}\"; after=y"),
                "session-token-space-before-equals" => format!("access_token =\"{access}\""),
                "session-token-empty-cookie" => format!("access_token=; access_token={access}"),
                "session-token-invalid-quote" => format!("access_token=\"{access}"),
                _ => format!("access_token={access}"),
            };
            headers_owned.push(("cookie".into(), cookie));
            if id == "session-token-bearer-precedence" {
                headers_owned.push(("authorization".into(), "Bearer invalid".into()));
            }
        }
        let headers: Vec<(&str, &str)> = headers_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if id == "login-disabled" {
            c.execute("UPDATE users SET enabled=false WHERE id=$1", &[&s.a.user])
                .await?;
        }
        if id == "login-force-change" {
            c.execute(
                "UPDATE users SET must_change_password=true WHERE id=$1",
                &[&s.a.user],
            )
            .await?;
        }

        let method = route.split_once(' ').ok_or("method")?.0;
        for index in 0..count {
            let sent = if id == "login-lockout-disabled" && index < count - 1 {
                json!({"email":s.email,"password":"wrong"}).to_string()
            } else {
                payload.clone()
            };
            self.send(method, &uri, sent, &headers, reply::expected(id, index))
                .await?;
            // Disabling the minute limit leaves mandatory lockout active. Check
            // both five-failure windows before starting the next login attempt.
            if id == "login-lockout-disabled" && matches!(index, 4 | 9) {
                let keys = lockout_keys(&[&s.email]);
                let armed = c
                    .execute(
                        "DELETE FROM auth_lockouts WHERE lockout_key=ANY($1::text[])
                     AND failed_count=5 AND locked_until>now() AND escalation_level=1",
                        &[&keys],
                    )
                    .await?;
                if armed != 3 {
                    return Err(
                        format!("expected three active login lockouts, found {armed}").into(),
                    );
                }
            }
        }
        // The closed login object rejects supplied identity fields. Also exercise
        // the ordinary wrong password against the other tenant’s actual address.
        if id == "login-cross-tenant" {
            self.send(
                "POST",
                "/auth/login",
                json!({"email":s.foreign,"password":"Password1!"}).to_string(),
                &[],
                reply::Expected::BadPassword,
            )
            .await?;
        }
        if id.starts_with("password-") || id.starts_with("reset-") {
            let changed = matches!(
                id,
                "password-success"
                    | "password-repeat"
                    | "password-connector-success"
                    | "password-legacy-email"
                    | "password-connector-repeat"
                    | "reset-success"
                    | "reset-repeat"
                    | "reset-unicode-email"
            );
            use reply::Expected::{BadPassword, Login};
            self.login("Password1!", if changed { BadPassword } else { Login })
                .await?;
            self.login("NewPassword2!", if changed { Login } else { BadPassword })
                .await?;
        }
        let (status, _, metrics) = request(
            self.gw,
            "GET",
            setjoin_http_adapters::metrics::PATH,
            String::new(),
            &[],
        )
        .await?;
        if status != 200 || !setjoin_conformance::active_metrics(&metrics) {
            return Err("missing host metrics".into());
        }
        Ok(())
    }
    async fn login(&mut self, password: &str, want: reply::Expected) -> Result<Value, Err> {
        self.send(
            "POST",
            "/auth/login",
            json!({"email":self.s.email,"password":password}).to_string(),
            &[],
            want,
        )
        .await
    }
    async fn send(
        &mut self,
        method: &str,
        path: &str,
        payload: String,
        headers: &[(&str, &str)],
        expected: reply::Expected,
    ) -> Result<Value, Err> {
        let mut tokens = self
            .db
            .listen(&format!("token_revoked:{}", self.s.a.user))
            .await?;
        let mut foreign = self
            .db
            .listen(&format!("token_revoked:{}", self.s.b.user))
            .await?;
        let before = account::snapshot(self.c, self.s).await?;
        let started = jiff::Timestamp::now().as_second();
        let reply = request(self.gw, method, path, payload.clone(), headers).await?;
        let uri = path.split('?').next().ok_or("path")?;
        let response = self.verify(method, uri, reply, expected, started)?;
        let notices = self
            .revocations
            .drain(self.c)
            .await?
            .into_iter()
            .map(|s| serde_json::from_str(&s))
            .collect::<Result<Vec<Value>, _>>()?;
        let after = account::snapshot(self.c, self.s).await?;
        let notifications = tokens
            .drain(self.c)
            .await?
            .into_iter()
            .map(|s| serde_json::from_str(&s))
            .collect::<Result<Vec<Value>, _>>()?;
        let foreign = foreign
            .drain(self.c)
            .await?
            .into_iter()
            .map(|s| serde_json::from_str(&s))
            .collect::<Result<Vec<Value>, _>>()?;
        self.effects(
            before,
            &after,
            expected,
            &response,
            started,
            &payload,
            &notices,
            &notifications,
            &foreign,
        )?;
        Ok(response)
    }
}

#[tokio::test]
async fn login_success() {
    run("login-success").await.unwrap();
}

fn case<'a>(
    id: &str,
    s: &'a Seed,
) -> (
    String,
    String,
    String,
    Vec<(&'static str, &'static str)>,
    usize,
) {
    let mut route = "POST /auth/login".to_owned();
    let mut uri = "/auth/login".to_owned();
    let mut payload = json!({"email":s.email,"password":"Password1!"}).to_string();
    let mut headers = Vec::new();
    let mut count = 1;
    match id {
        "change-password-success"|"change-password-cross-tenant"|"change-password-invalid-input"|"change-password-repeat"=>{route="POST /auth/change-password".into();uri="/auth/change-password".into();payload=if id.ends_with("invalid-input"){"{".into()}else{json!({"user_id":s.b.user}).to_string()};if id.ends_with("repeat"){count=2;}},
        "reset-wrong-type" | "reset-expired" | "reset-success" | "reset-cross-tenant" | "reset-invalid-input" | "reset-unicode-email" | "reset-repeat" | "reset-policy-consumes-token" => {if matches!(id,"reset-repeat"|"reset-policy-consumes-token"){count=2;}route="POST /auth/forgot-password/reset".into();uri="/auth/forgot-password/reset".into();},
        "password-success" | "password-cross-tenant" | "password-invalid-input" | "password-legacy-email" | "password-repeat" | "password-connector-success" | "password-connector-invalid-input" | "password-connector-cross-tenant" | "password-connector-repeat" => {if id.ends_with("repeat"){count=2;}route="PUT /auth/password".into();uri="/auth/password".into();payload=json!({"old_password":if id.ends_with("cross-tenant"){"Foreign1!"}else{"Password1!"},"new_password":"NewPassword2!","user_id":s.b.user}).to_string();if id.ends_with("invalid-input"){payload="{".into();}},
        "refresh-success" | "refresh-repeat" | "refresh-cross-tenant" | "refresh-invalid-input" | "refresh-late-reuse" | "refresh-revoked-grace" | "refresh-expired-grace" => {if id=="refresh-repeat"{count=2;}route="POST /auth/refresh".into();uri="/auth/refresh".into();},
        "logout-success" | "logout-repeat" | "logout-cross-tenant" | "logout-invalid-input" => {if id=="logout-repeat" {count=2;}route="POST /auth/logout".into();uri="/auth/logout".into();payload=json!({"user_id":s.b.user}).to_string();},
        "session-token-success" | "session-token-cross-tenant" | "session-token-invalid-input" | "session-token-cookie" | "session-token-empty-cookie" | "session-token-invalid-quote" | "session-token-bearer-precedence" | "session-token-space-before-equals" => {route="GET /auth/session/token".into();uri=format!("/auth/session/token?user_id={}",s.b.user);payload=String::new();},
        "me-success" | "me-cross-tenant" | "me-invalid-input" => {route="GET /auth/me".into();uri=format!("/auth/me?user_id={}&mailbox_id={}",s.b.user,s.b.mailbox);payload=String::new();},
        "login-cross-tenant"=>payload=json!({"email":s.foreign,"password":"Password1!","uid":s.a.user,"mailbox_id":s.a.mailbox}).to_string(),
        "login-unicode-fold"=>payload=json!({"email":s.email,"paſſword":"Password1!"}).to_string(),
        "login-invalid-json"=>payload="{".into(),
        "login-invalid-type"=>payload=r#"{"email":7,"password":"Password1!"}"#.into(),
        "login-null"=>payload="null".into(),
        "login-unicode-replacement"=>payload=r#"{"email":"\ud800","password":"Password1!"}"#.into(),
        "login-ignored-large-number"=>payload=format!(r#"{{"email":{},"password":"Password1!","huge":1e400}}"#,serde_json::to_string(&s.email).unwrap()),
        "login-unknown-user"=>payload=json!({"email":"nobody@idlogin1.test","password":"Password1!"}).to_string(),
        "login-wrong-password"=>payload=json!({"email":s.email,"password":"wrong"}).to_string(),
        "login-case-fold"=>payload=json!({"EMAIL":s.email.to_uppercase(),"PASSWORD":"Password1!","uid":s.b.user,"mailbox_id":s.b.mailbox}).to_string(),
        "login-trailing-value"=>payload += " {}trailing ignored by first Decode",
        "login-repeat"=>count=2,
        "login-guest-repeat"=>count=2,
        "login-lockout-disabled"=>count=11,
        "login-csrf-origin"=>headers.push(("origin","https://evil.idlogin1.test")),
        "login-csrf-fetch"=>headers.push(("sec-fetch-site","cross-site")),
        "login-secure-cookie"=>headers.push(("origin","http://auth.idlogin1.test")),
        _=>{}
    }
    for (prefix, path) in [
        ("policy-", "/auth/password-policy"),
        ("jwks-", "/.well-known/jwks.json"),
        ("health-", "/health"),
        ("ready-", "/ready"),
    ] {
        if id.starts_with(prefix) {
            route = format!(
                "{} {path}",
                if id.ends_with("-head") { "HEAD" } else { "GET" }
            );
            uri = path.into();
            payload = String::new();
            if id.ends_with("cross-tenant") {
                headers.push(("x-user-id", "forged-other-user"));
                headers.push(("x-mailbox-id", "forged-other-mailbox"));
            }
            if id.ends_with("invalid-input") {
                uri += "?uid=not-an-id&minLength=invalid";
                payload = "{".into();
            }
        }
    }
    (route, uri, payload, headers, count)
}
macro_rules! case_test {
    ($name:ident,$id:literal) => {
        #[tokio::test]
        async fn $name() {
            run($id).await.unwrap();
        }
    };
}
case_test!(login_cross_tenant, "login-cross-tenant");
case_test!(login_invalid_json, "login-invalid-json");
case_test!(login_invalid_type, "login-invalid-type");
case_test!(login_null, "login-null");
case_test!(login_unknown_user, "login-unknown-user");
case_test!(login_wrong_password, "login-wrong-password");
case_test!(login_case_fold, "login-case-fold");
case_test!(login_trailing_value, "login-trailing-value");
case_test!(login_repeat, "login-repeat");
case_test!(login_csrf_origin, "login-csrf-origin");
case_test!(login_csrf_fetch, "login-csrf-fetch");
case_test!(login_disabled, "login-disabled");
case_test!(login_force_change, "login-force-change");
case_test!(guest_login_ok, "login-guest-success");
case_test!(guest_login_repeat, "login-guest-repeat");
case_test!(guest_login_expired, "login-guest-expired");
case_test!(policy_success, "policy-success");
case_test!(policy_cross_tenant, "policy-cross-tenant");
case_test!(policy_invalid_input, "policy-invalid-input");
case_test!(jwks_success, "jwks-success");
case_test!(jwks_cross_tenant, "jwks-cross-tenant");
case_test!(jwks_invalid_input, "jwks-invalid-input");
case_test!(health_success, "health-success");
case_test!(health_cross_tenant, "health-cross-tenant");
case_test!(health_invalid_input, "health-invalid-input");
case_test!(ready_success, "ready-success");
case_test!(ready_cross_tenant, "ready-cross-tenant");
case_test!(ready_invalid_input, "ready-invalid-input");

case_test!(login_unicode_replacement, "login-unicode-replacement");
case_test!(login_ignored_large_number, "login-ignored-large-number");

case_test!(login_hybrid, "login-hybrid");

case_test!(login_lockout_disabled, "login-lockout-disabled");
case_test!(login_mfa_unavailable, "login-mfa-unavailable");
case_test!(login_store_fault, "login-store-fault");
case_test!(policy_bad_config, "policy-bad-config");

#[tokio::test]
async fn public_head_routes_preserve_representation_lengths() {
    for id in ["policy-head", "jwks-head", "health-head", "ready-head"] {
        run(id).await.unwrap();
    }
}

case_test!(login_unicode_fold, "login-unicode-fold");

case_test!(login_admission_unavailable, "login-admission-unavailable");
case_test!(
    login_account_type_unavailable,
    "login-account-type-unavailable"
);
case_test!(login_scope_unavailable, "login-scope-unavailable");

case_test!(login_admission_fenced, "login-admission-fenced");

case_test!(
    login_account_type_mint_unavailable,
    "login-account-type-mint-unavailable"
);

case_test!(login_mint_fenced, "login-mint-fenced");

case_test!(login_credential_changed, "login-credential-changed");

case_test!(me_success, "me-success");

case_test!(me_cross_tenant, "me-cross-tenant");
case_test!(me_invalid_input, "me-invalid-input");
case_test!(session_token_success, "session-token-success");

case_test!(logout_success, "logout-success");
case_test!(session_token_cross_tenant, "session-token-cross-tenant");
case_test!(session_token_invalid_input, "session-token-invalid-input");

case_test!(logout_repeat, "logout-repeat");

case_test!(logout_cross_tenant, "logout-cross-tenant");
case_test!(logout_invalid_input, "logout-invalid-input");

case_test!(refresh_success, "refresh-success");

case_test!(refresh_repeat, "refresh-repeat");

case_test!(refresh_cross_tenant, "refresh-cross-tenant");
case_test!(refresh_invalid_input, "refresh-invalid-input");

case_test!(refresh_late_reuse, "refresh-late-reuse");
case_test!(refresh_revoked_grace, "refresh-revoked-grace");
case_test!(refresh_expired_grace, "refresh-expired-grace");

case_test!(password_success, "password-success");
case_test!(password_connector_success, "password-connector-success");
case_test!(
    password_connector_invalid_input,
    "password-connector-invalid-input"
);
case_test!(
    password_connector_cross_tenant,
    "password-connector-cross-tenant"
);
case_test!(password_connector_repeat, "password-connector-repeat");

case_test!(reset_success, "reset-success");

case_test!(password_cross_tenant, "password-cross-tenant");
case_test!(password_invalid_input, "password-invalid-input");
case_test!(reset_cross_tenant, "reset-cross-tenant");
case_test!(reset_invalid_input, "reset-invalid-input");

case_test!(password_legacy_email, "password-legacy-email");
case_test!(reset_unicode_email, "reset-unicode-email");

case_test!(password_repeat, "password-repeat");
case_test!(reset_repeat, "reset-repeat");
case_test!(reset_policy_consumes_token, "reset-policy-consumes-token");

case_test!(change_password_success, "change-password-success");
case_test!(change_password_cross_tenant, "change-password-cross-tenant");
case_test!(
    change_password_invalid_input,
    "change-password-invalid-input"
);
case_test!(change_password_repeat, "change-password-repeat");

case_test!(session_token_cookie, "session-token-cookie");
case_test!(session_token_empty_cookie, "session-token-empty-cookie");
case_test!(session_token_invalid_quote, "session-token-invalid-quote");
case_test!(
    session_token_bearer_precedence,
    "session-token-bearer-precedence"
);

case_test!(
    session_token_space_before_equals,
    "session-token-space-before-equals"
);

case_test!(reset_wrong_type, "reset-wrong-type");
case_test!(reset_expired, "reset-expired");
#[tokio::test]
async fn dpop_session_routes_and_session_token_recovery() {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDLOGIN1-dpop-session").expect("database required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    let s = seed(&c, "dpop-session").await.unwrap();
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let secret = keys["secret"].as_str().unwrap();

    let result: Result<(), Err> = async {
        let mut cfg = Config::for_secret(secret.into());
        cfg.signing_alg = "ES256".into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
            .map_err(|e| e.0)?;
        let srv = auth_server(Arc::new(
            AuthServer::load(exec, cfg)
                .await?
                .with_threat_gate(&db.dsn)
                .await?,
        ))
        .await;

        let key = common::dpop::key(31);
        let (_, jkt) = common::dpop::jwk_and_jkt(&key);
        let other_key = common::dpop::key(32);
        let tok1 = common::dpop::bound_access_jwt(secret, s.a.user, &s.email, "dpop-sess-1", &jkt);
        let stale = common::dpop::bound_access_jwt(secret, s.a.user, &s.email, "dpop-stale", &jkt);
        let cookie1 = format!("access_token={tok1}");
        let auth1 = format!("Bearer {tok1}");

        // #281: GET/HEAD /auth/session/token omit WWW-Authenticate & dpop_admission on 401 and accept proofs without ath.
        for (method, path) in [
            ("GET", "/auth/session/token"),
            ("HEAD", "/auth/session/token"),
        ] {
            let (st, hs, raw) = request(
                srv.addr,
                method,
                path,
                String::new(),
                &[("cookie", &cookie1)],
            )
            .await?;
            assert_eq!(st, 401, "{method} {path} missing DPoP: {raw}");
            assert!(
                hs.get("www-authenticate").is_none(),
                "session/token must omit WWW-Authenticate: {hs}"
            );
            if method == "GET" {
                let v: Value = serde_json::from_str(&raw)?;
                assert_ne!(
                    v["code"], "dpop_admission",
                    "session/token must omit dpop_admission: {v}"
                );
            }
        }

        let (bad_key_p, _) = common::dpop::proof(
            &other_key,
            "GET",
            &format!("http://{}/auth/session/token", "auth.idlogin1.test"),
            None,
            "j-st-badkey",
        );
        let (st, hs, raw) = request(
            srv.addr,
            "GET",
            "/auth/session/token",
            String::new(),
            &[("cookie", &cookie1), ("dpop", &bad_key_p)],
        )
        .await?;
        assert_eq!(st, 401, "{raw}");
        assert!(hs.get("www-authenticate").is_none());
        let v: Value = serde_json::from_str(&raw)?;
        assert_ne!(v["code"], "dpop_admission");

        let (no_ath_get, _) = common::dpop::proof(
            &key,
            "GET",
            "http://auth.idlogin1.test/auth/session/token",
            None,
            "j-st-get",
        );
        let (st, _, raw) = request(
            srv.addr,
            "GET",
            "/auth/session/token",
            String::new(),
            &[("cookie", &cookie1), ("dpop", &no_ath_get)],
        )
        .await?;
        assert_eq!(st, 200, "GET /auth/session/token without ath: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(v["access_token"], tok1);

        let (no_ath_head, _) = common::dpop::proof(
            &key,
            "HEAD",
            "http://auth.idlogin1.test/auth/session/token",
            None,
            "j-st-head",
        );
        let (st, _, raw) = request(
            srv.addr,
            "HEAD",
            "/auth/session/token",
            String::new(),
            &[("cookie", &cookie1), ("dpop", &no_ath_head)],
        )
        .await?;
        assert_eq!(st, 200, "HEAD /auth/session/token without ath: {raw}");
        assert!(raw.is_empty());

        // GET /auth/me requires ath.
        let (st, hs, raw) = request(
            srv.addr,
            "GET",
            "/auth/me",
            String::new(),
            &[("authorization", &auth1)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (me_no_ath, _) = common::dpop::proof(
            &key,
            "GET",
            "http://auth.idlogin1.test/auth/me",
            None,
            "j-me-noath",
        );
        let (st, hs, raw) = request(
            srv.addr,
            "GET",
            "/auth/me",
            String::new(),
            &[("authorization", &auth1), ("dpop", &me_no_ath)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (me_ok, _) = common::dpop::proof(
            &key,
            "GET",
            "http://auth.idlogin1.test/auth/me",
            Some(&tok1),
            "j-me-ok",
        );
        let (st, _, raw) = request(
            srv.addr,
            "GET",
            "/auth/me",
            String::new(),
            &[("authorization", &auth1), ("dpop", &me_ok)],
        )
        .await?;
        assert_eq!(st, 200, "GET /auth/me with DPoP: {raw}");

        // POST /auth/logout requires DPoP with ath.
        let (st, hs, raw) = request(
            srv.addr,
            "POST",
            "/auth/logout",
            "{}".into(),
            &[("authorization", &auth1)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (logout_ok, _) = common::dpop::proof(
            &key,
            "POST",
            "http://auth.idlogin1.test/auth/logout",
            Some(&tok1),
            "j-logout-ok",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/logout",
            "{}".into(),
            &[("authorization", &auth1), ("dpop", &logout_ok)],
        )
        .await?;
        assert_eq!(st, 204, "POST /auth/logout with DPoP: {raw}");

        // Logout revokes every prior session for this account, even with a different JTI.
        let rejected = request(
            srv.addr,
            "PUT",
            "/auth/password",
            "{}".into(),
            &[("authorization", &format!("Bearer {stale}"))],
        )
        .await?;
        common::factors::verify("/auth/password", rejected, common::factors::unauthorized())?;

        // Exercise DPoP with ath on the second account's live session.
        let tok2 =
            common::dpop::bound_access_jwt(secret, s.b.user, &s.foreign, "dpop-sess-2", &jkt);
        let auth2 = format!("Bearer {tok2}");
        let pw_body =
            json!({"old_password": "Foreign1!", "new_password": "NewPassword2!"}).to_string();
        let (st, hs, raw) = request(
            srv.addr,
            "PUT",
            "/auth/password",
            pw_body.clone(),
            &[("authorization", &auth2)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (pw_ok, _) = common::dpop::proof(
            &key,
            "PUT",
            "http://auth.idlogin1.test/auth/password",
            Some(&tok2),
            "j-pw-ok",
        );
        let (st, _, raw) = request(
            srv.addr,
            "PUT",
            "/auth/password",
            pw_body,
            &[("authorization", &auth2), ("dpop", &pw_ok)],
        )
        .await?;
        assert_eq!(st, 204, "PUT /auth/password with DPoP: {raw}");

        srv.close().await;
        Ok(())
    }
    .await;

    let _ = c
        .execute(
            "DELETE FROM session_revocations WHERE user_id IN ($1, $2)",
            &[&s.a.user, &s.b.user],
        )
        .await;
    let _ = c
        .execute("DELETE FROM oauth_tokens WHERE user_id=$1", &[&s.a.user])
        .await;
    let _ = c
        .execute("DELETE FROM sessions WHERE user_id=$1", &[&s.a.user])
        .await;
    cleanup(&c, &s).await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn dpop_login_binding_and_refresh_preservation() {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDLOGIN1-dpop-login").expect("database required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    let saved_tb = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.token_binding'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    let s = seed(&c, "dpop-login").await.unwrap();
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let secret = keys["secret"].as_str().unwrap();

    let result: Result<(), Err> = async {
        let mut cfg = Config::for_secret(secret.into());
        cfg.signing_alg = "ES256".into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
            .map_err(|e| e.0)?;
        let srv = auth_server(Arc::new(
            AuthServer::load(exec.clone(), cfg)
                .await?
                .with_threat_gate(&db.dsn)
                .await?,
        ))
        .await;

        let key = common::dpop::key(33);
        let (jwk, jkt) = common::dpop::jwk_and_jkt(&key);

        // 1. Toggle OFF: login ignores valid dpop_jwk and leaves both JWTs unbound.
        c.execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.token_binding',false) ON CONFLICT(key) DO UPDATE SET enabled=false",
            &[],
        )
        .await?;
        let body_valid = json!({"email": s.email, "password": "Password1!", "dpop_jwk": jwk}).to_string();
        let (st, _, raw) = request(srv.addr, "POST", "/auth/login", body_valid.clone(), &[]).await?;
        assert_eq!(st, 200, "login toggle OFF: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        // 2. Toggle ON + valid dpop_jwk: binds BOTH access_token and refresh_token, refresh preserves cnf.jkt.
        c.execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.token_binding'",
            &[],
        )
        .await?;
        let (st, _, raw) = request(srv.addr, "POST", "/auth/login", body_valid.clone(), &[]).await?;
        assert_eq!(st, 200, "login toggle ON: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        let acc1 = v["access_token"].as_str().unwrap().to_owned();
        let ref1 = v["refresh_token"].as_str().unwrap().to_owned();
        assert_eq!(common::dpop::cnf_jkt(&acc1).as_deref(), Some(jkt.as_str()));
        assert_eq!(common::dpop::cnf_jkt(&ref1).as_deref(), Some(jkt.as_str()));

        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/refresh",
            json!({"refresh_token": ref1}).to_string(),
            &[],
        )
        .await?;
        assert_eq!(st, 200, "refresh preserving cnf: {raw}");
        let rv: Value = serde_json::from_str(&raw)?;
        let acc2 = rv["access_token"].as_str().unwrap().to_owned();
        let ref2 = rv["refresh_token"].as_str().unwrap().to_owned();
        assert_eq!(common::dpop::cnf_jkt(&acc2).as_deref(), Some(jkt.as_str()));
        assert_eq!(common::dpop::cnf_jkt(&ref2).as_deref(), Some(jkt.as_str()));

        // Rotated bound access token requires ath matching acc2 (rejects acc1's ath).
        let (stale_ath, _) = common::dpop::proof(
            &key,
            "GET",
            "http://auth.idlogin1.test/auth/me",
            Some(&acc1),
            "j-ref-stale-ath",
        );
        let auth2 = format!("Bearer {acc2}");
        let (st, hs, raw) = request(
            srv.addr,
            "GET",
            "/auth/me",
            String::new(),
            &[("authorization", &auth2), ("dpop", &stale_ath)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (fresh_ath, _) = common::dpop::proof(
            &key,
            "GET",
            "http://auth.idlogin1.test/auth/me",
            Some(&acc2),
            "j-ref-fresh-ath",
        );
        let (st, _, raw) = request(
            srv.addr,
            "GET",
            "/auth/me",
            String::new(),
            &[("authorization", &auth2), ("dpop", &fresh_ath)],
        )
        .await?;
        assert_eq!(st, 200, "GET /auth/me with refreshed bound access token: {raw}");

        // 3. Toggle ON + malformed/unsupported dpop_jwk degrades to unbound.
        for bad_jwk in [json!({"kty": "EC"}), json!({"kty": "RSA"})] {
            let (st, _, raw) = request(
                srv.addr,
                "POST",
                "/auth/login",
                json!({"email": s.email, "password": "Password1!", "dpop_jwk": bad_jwk}).to_string(),
                &[],
            )
            .await?;
            assert_eq!(st, 200, "malformed dpop_jwk degrades: {raw}");
            let mv: Value = serde_json::from_str(&raw)?;
            assert_eq!(common::dpop::cnf_jkt(mv["access_token"].as_str().unwrap()), None);
            assert_eq!(common::dpop::cnf_jkt(mv["refresh_token"].as_str().unwrap()), None);
        }

        // 4. DB fault reading feature.token_binding returns 500 BEFORE minting.
        if db.app.is_some() {
            let sessions_before: i64 = c
                .query_one("SELECT count(*) FROM sessions WHERE user_id=$1", &[&s.a.user])
                .await?
                .get(0);
            let oauth_before: i64 = c
                .query_one("SELECT count(*) FROM oauth_tokens WHERE user_id=$1", &[&s.a.user])
                .await?
                .get(0);
            let guard = revoke::table(&db.dsn, &c, &exec, "feature_toggles").await?;
            let call = request(srv.addr, "POST", "/auth/login", body_valid, &[]).await;
            guard.restore(&c).await?;
            let (st, _, raw) = call?;
            assert_eq!(st, 500, "token_binding DB fault must 500: {raw}");
            let sessions_after: i64 = c
                .query_one("SELECT count(*) FROM sessions WHERE user_id=$1", &[&s.a.user])
                .await?
                .get(0);
            let oauth_after: i64 = c
                .query_one("SELECT count(*) FROM oauth_tokens WHERE user_id=$1", &[&s.a.user])
                .await?
                .get(0);
            assert_eq!(sessions_after, sessions_before, "fault must not mint session");
            assert_eq!(oauth_after, oauth_before, "fault must not mint refresh token");
        }

        srv.close().await;
        Ok(())
    }
    .await;

    let _ = c
        .execute("DELETE FROM oauth_tokens WHERE user_id=$1", &[&s.a.user])
        .await;
    let _ = c
        .execute("DELETE FROM sessions WHERE user_id=$1", &[&s.a.user])
        .await;
    if let Some(prev) = saved_tb {
        let _ = c
            .execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES('feature.token_binding',$1) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
                &[&prev],
            )
            .await;
    } else {
        let _ = c
            .execute(
                "DELETE FROM feature_toggles WHERE key='feature.token_binding'",
                &[],
            )
            .await;
    }
    cleanup(&c, &s).await.unwrap();
    result.unwrap();
}
