//! HTTP capabilities and complete owned store observations for OP grants.
use super::*;
use setjoin_conformance::fixture::{self, Account};
pub(crate) const CLIENT: &str = "idfed1-client";
pub(crate) const OTHER: &str = "idfed1-other";
pub(crate) const REDIRECT: &str = "https://rp.idfed1.test/callback";
pub(crate) const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
pub(crate) struct Env {
    pub(crate) c: tokio_postgres::Client,
    pub(crate) a: Account,
    pub(crate) b: Account,
    pub(crate) old_rate: Option<bool>,
    pub(crate) gw: Server,
    pub(crate) auth: Server,
    db: Db,
    public: bool,
    since: String,
    pub(crate) attempts: i64,
    pub(crate) receipts: Vec<String>,
    pub(crate) listeners: Vec<tokio::sync::Mutex<setjoin_conformance::harness::Listener>>,
    pub(crate) audit_watermark: i64,
}
impl Env {
    pub(crate) async fn start(public: bool) -> Result<Self, Err> {
        let db = Db::for_case("IDFED1-grants").expect("assigned DB required");
        let c = db.connect().await?;
        c.query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await?;
        common::signing_key(&c).await;
        // Scope stale fixture cleanup to the two reserved OP client IDs.
        for table in [
            "DELETE FROM oidc_tokens WHERE client_id=ANY($1::text[])",
            "DELETE FROM oidc_auth_requests WHERE client_id=ANY($1::text[])",
            "DELETE FROM oidc_clients WHERE id=ANY($1::text[])",
        ] {
            c.execute(table, &[&vec![CLIENT, OTHER]]).await?;
        }
        let old_rate = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
                &[],
            )
            .await?
            .map(|r| r.get(0));
        c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",&[]).await?;
        let a = fixture::account(&c, "idfed1-actor").await?;
        let b = fixture::account(&c, "idfed1-foreign").await?;
        let mut listeners = Vec::new();
        for channel in [
            "session_revoke".to_owned(),
            format!("tag:{}", a.mailbox),
            format!("tag:{}", b.mailbox),
        ] {
            listeners.push(tokio::sync::Mutex::new(db.listen(&channel).await?));
        }
        let audit_watermark = c
            .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
            .await?
            .get(0);
        let hash = bcrypt::hash("client-secret-339", 4)?;
        for id in [CLIENT, OTHER] {
            c.execute("INSERT INTO oidc_clients(id,name,secret,redirect_uris,grant_types,scopes,client_type) VALUES($1,$1,$2,$3,ARRAY['authorization_code','refresh_token'],ARRAY['openid','email','profile','offline_access'],'public')",&[&id,&hash,&vec![REDIRECT]]).await?;
        }
        let receipts = common::receipt_ids(&c).await;
        let attempts = c
            .query_one("SELECT coalesce(max(id),0) FROM auth_attempts", &[])
            .await?
            .get(0);
        let since = c
            .query_one("SELECT clock_timestamp()::text", &[])
            .await?
            .get(0);
        let (auth, gw) = Self::serve(&db, public).await?;
        Ok(Self {
            c,
            a,
            b,
            old_rate,
            listeners,
            audit_watermark,
            gw,
            auth,
            db,
            public,
            since,
            attempts,
            receipts,
        })
    }
    async fn serve(db: &Db, public: bool) -> Result<(Server, Server), Err> {
        let keys: Value = serde_json::from_str(include_str!(
            "../../../../tests/conformance/identity-login/keys.json"
        ))?;
        let mut cfg = Config::for_secret(keys["secret"].as_str().unwrap().into());
        cfg.dsn = db.app_dsn().to_owned();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
        cfg.oidc_enabled = true;
        cfg.oidc_hostname = "auth.idfed1.test".into();
        let _op_dir = crate::common::oidc::configure(&mut cfg);
        let pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?;
        let auth = auth_server(Arc::new(
            AuthServer::load(pool, cfg)
                .await?
                .with_threat_gate(db.worker_dsn())
                .await?,
        ))
        .await;
        let gw = gateway(auth.addr, public).await;
        Ok((auth, gw))
    }

    pub(crate) async fn restart(&mut self) -> Result<(), Err> {
        let (auth, gw) = Self::serve(&self.db, self.public).await?;
        std::mem::replace(&mut self.gw, gw).close().await;
        std::mem::replace(&mut self.auth, auth).close().await;
        Ok(())
    }
    pub(crate) async fn fail_writes(&self, mode: &str) -> Result<(), Err> {
        let clause=match mode{"insert"=>"BEFORE INSERT ON oidc_tokens FOR EACH ROW", "attach"=>"BEFORE UPDATE ON oidc_tokens FOR EACH ROW WHEN (NEW.refresh_token_hash IS NOT NULL AND OLD.refresh_token_hash IS NULL)","revoke"=>"BEFORE UPDATE ON oidc_tokens FOR EACH ROW WHEN (NEW.revoked_at IS NOT NULL)","statement"=>"BEFORE UPDATE ON oidc_tokens FOR EACH STATEMENT",_=>return Err("unknown test fault".into())};
        self.c.batch_execute(&format!("CREATE FUNCTION idfed1_statement_failure() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF TG_LEVEL='STATEMENT' OR NEW.client_id='idfed1-client' THEN RAISE EXCEPTION 'injected OP {mode} failure'; END IF; RETURN NEW; END;$$;CREATE TRIGGER idfed1_statement_failure {clause} EXECUTE FUNCTION idfed1_statement_failure();")).await?;
        Ok(())
    }
    pub(crate) async fn close(self) -> Result<(), Err> {
        let metrics = request(self.gw.addr, "GET", "/_gateway/metrics", String::new(), &[]).await;
        self.gw.close().await;
        self.auth.close().await;
        self.c.batch_execute("DROP TRIGGER IF EXISTS idfed1_statement_failure ON oidc_tokens;DROP FUNCTION IF EXISTS idfed1_statement_failure()").await?;
        self.c
            .execute(
                "DELETE FROM oidc_auth_requests WHERE client_id=ANY($1::text[])",
                &[&vec![CLIENT, OTHER]],
            )
            .await?;
        self.c
            .execute(
                "DELETE FROM oidc_tokens WHERE client_id=ANY($1::text[])",
                &[&vec![CLIENT, OTHER]],
            )
            .await?;
        self.c
            .execute(
                "DELETE FROM oidc_clients WHERE id=ANY($1::text[])",
                &[&vec![CLIENT, OTHER]],
            )
            .await?;
        self.c.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM auth_attempts WHERE id>{} AND protocol='http' AND source_ip='127.0.0.1'::inet;COMMIT",self.attempts)).await?;
        if let Some(old) = self.old_rate {
            self.c
                .execute(
                    "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.rate_limit'",
                    &[&old],
                )
                .await?;
        } else {
            self.c
                .execute(
                    "DELETE FROM feature_toggles WHERE key='feature.rate_limit'",
                    &[],
                )
                .await?;
        }
        common::assert_receipts_unchanged(&self.c, &self.receipts).await;
        fixture::remove(&self.c, &self.a).await?;
        fixture::remove(&self.c, &self.b).await?;
        if !setjoin_conformance::active_metrics(&metrics?.2) {
            return Err("invalid host metrics".into());
        }
        Ok(())
    }
    async fn stores(&self) -> Result<Value, Err> {
        let mut rows = factors::snapshot(&self.c, &self.a, &self.b, &self.since).await?;
        let owned:String=self.c.query_one("SELECT jsonb_build_object(
            'clients',(SELECT jsonb_agg(r ORDER BY id) FROM oidc_clients r WHERE id=ANY($1)),
            'requests',(SELECT coalesce(jsonb_agg(r ORDER BY created_at,id),'[]') FROM oidc_auth_requests r WHERE client_id=ANY($1)),
            'tokens',(SELECT coalesce(jsonb_agg(r ORDER BY created_at,id),'[]') FROM oidc_tokens r WHERE client_id=ANY($1)),
            'attempts',(SELECT coalesce(jsonb_agg(r ORDER BY id),'[]') FROM auth_attempts r
                WHERE id>$2 AND protocol='http' AND source_ip='127.0.0.1'::inet),
            'ops_audit',(SELECT coalesce(jsonb_agg(r ORDER BY id),'[]') FROM admin_audit_log r WHERE id>$3)
            )::text",&[&vec![CLIENT,OTHER],&self.attempts,&self.audit_watermark]).await?.get(0);
        rows.as_object_mut().unwrap().extend(
            serde_json::from_str::<serde_json::Map<String, Value>>(&owned)?,
        );
        Ok(rows)
    }
    pub(crate) async fn send(
        &self,
        method: &str,
        path: &str,
        payload: String,
        headers: &[(&str, &str)],
    ) -> Result<Exchange, Err> {
        let wanted = self.stores().await?;
        let started = jiff::Timestamp::now().as_second();
        let reply = request(self.gw.addr, method, path, payload, headers).await?;
        let after = self.stores().await?;
        for listener in &self.listeners {
            if !listener.lock().await.drain(&self.c).await?.is_empty() {
                return Err("unexpected OP notification".into());
            }
        }
        let route = path.split('?').next().unwrap();
        let attempted = matches!(
            route,
            "/authorize"
                | "/authorize/callback"
                | "/oauth/token"
                | "/oauth/introspect"
                | "/end_session"
                | "/userinfo"
                | "/revoke"
        ) || (route == "/oauth/unknown" && !self.public);
        Ok(Exchange {
            wanted,
            after,
            reply,
            started,
            attempted,
            route: route.to_owned(),
        })
    }
}

pub(crate) struct Exchange {
    pub(crate) wanted: Value,
    pub(crate) after: Value,
    pub(crate) reply: Reply,
    pub(crate) started: i64,
    attempted: bool,
    route: String,
}

impl Exchange {
    pub(crate) fn verify(mut self, expected: Expected) -> Result<(), Err> {
        let status = expected.0;
        factors::verify(&self.route, self.reply, expected)?;
        if self.attempted && status < 500 {
            let attempts = self.wanted["attempts"]
                .as_array_mut()
                .ok_or("attempt list")?;
            let attempt = &self.after["attempts"][attempts.len()];
            let id = crate::common::http::fresh_id(attempt, attempts.last())?;
            crate::common::http::timestamp(&attempt["occurred_at"], self.started)?;
            let outcome = if matches!(status, 200 | 204) {
                "success"
            } else {
                "failure"
            };
            attempts.push(json!({"id":id,"source_ip":"127.0.0.1","target_username":"","protocol":"http","outcome":outcome,
                "failure_reason":null,"geo_country":"","device_fingerprint":"IDFED1 oracle|127.0.0.0","occurred_at":attempt["occurred_at"]}));
        }
        check::same("provider stores", &self.wanted, &self.after)?;
        Ok(())
    }
}

pub(crate) async fn both(
    kind: &str,
    run: impl AsyncFn(&Env, &str) -> Result<(), Err>,
) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    for public in [false, true] {
        let env = Env::start(public).await?;
        let result = run(&env, kind).await;
        env.close().await?;
        result?;
    }
    Ok(())
}

pub(crate) fn plain(status: u16, message: &str) -> Expected {
    (
        status,
        json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff","vary":"Origin"}),
        json!(format!("{message}\n")),
    )
}

fn redirect(location: &str, cors: bool) -> Expected {
    let mut headers = json!({"content-type":"text/html; charset=utf-8","location":location});
    if cors {
        headers["vary"] = json!("Origin")
    }
    let uri = location.replace('&', "&amp;");
    (
        302,
        headers,
        json!(format!("<a href=\"{uri}\">Found</a>.\n\n")),
    )
}

fn rejection(kind: &str, message: &str) -> Expected {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair("error", kind);
    if !message.is_empty() {
        query.append_pair("error_description", message);
    }
    query.append_pair("state", "state-339");
    redirect(&format!("{REDIRECT}?{}", query.finish()), true)
}

pub(crate) async fn authorize(kind: &str) -> Result<(), Err> {
    both(kind, authorize_case).await
}

async fn authorize_case(env: &Env, kind: &str) -> Result<(), Err> {
    let mut query=format!("client_id={CLIENT}&redirect_uri=https%3A%2F%2Frp.idfed1.test%2Fcallback&response_type=code&scope=openid+email+profile+offline_access&state=state-339&nonce=nonce-339&code_challenge={CHALLENGE}&code_challenge_method=S256");
    if kind == "unknown-scope" {
        query = query.replace(
            "scope=openid+email+profile+offline_access",
            "scope=openid+unregistered",
        );
    }
    if kind == "invalid-input" {
        query.clear();
    }
    if kind == "cross-tenant" {
        query = query.replace("rp.idfed1.test", "foreign.idfed1.test");
    }
    if kind == "absent-scope" {
        query = query.replace("&scope=openid+email+profile+offline_access", "");
    }
    if kind == "missing-scope" {
        query = query.replace("scope=openid+email+profile+offline_access", "scope=");
    }
    if kind == "bad-response-type" {
        query = query.replace("response_type=code", "response_type=token");
    }
    if kind == "malformed-form" {
        query.push_str("&bad=%ZZ");
    }
    if kind == "duplicate-client" {
        query = format!("client_id=wrong&{query}");
    }
    if kind == "prompt-mixed" {
        query.push_str("&prompt=none+login");
    }
    if kind == "prompt-none" {
        query.push_str("&prompt=none");
    }
    if kind == "max-age-invalid" {
        query.push_str("&max_age=-1");
    }
    if kind == "invalid-hint" {
        query.push_str("&id_token_hint=bad-hint");
    }
    if kind == "request-object" {
        query.push_str("&request=unsupported-object");
    }
    if kind == "request-uri" {
        query.push_str("&request_uri=https%3A%2F%2Frp.idfed1.test%2Frequest.jwt");
    }
    if kind == "loopback" {
        env.c.execute("UPDATE oidc_clients SET redirect_uris=ARRAY['http://127.0.0.1:9999/callback'] WHERE id=$1",&[&CLIENT]).await?;
        query = query.replace(
            "https%3A%2F%2Frp.idfed1.test%2Fcallback",
            "http%3A%2F%2Flocalhost%3A47113%2Fcallback",
        );
    }

    if kind == "public-remote-http" {
        env.c.execute("UPDATE oidc_clients SET redirect_uris=ARRAY['http://remote.idfed1.test/callback'] WHERE id=$1",&[&CLIENT]).await?;
        query = query.replace(
            "https%3A%2F%2Frp.idfed1.test%2Fcallback",
            "http%3A%2F%2Fremote.idfed1.test%2Fcallback",
        );
    }
    if kind == "confidential-custom" {
        env.c.execute("UPDATE oidc_clients SET client_type='confidential',redirect_uris=ARRAY['com.idfed1:/callback'] WHERE id=$1",&[&CLIENT]).await?;
        query = query.replace(
            "https%3A%2F%2Frp.idfed1.test%2Fcallback",
            "com.idfed1%3A%2Fcallback",
        );
    }
    let path = format!("/authorize?{query}");
    if kind == "repeat" {
        pending(env).await?;
    }
    let exchange = env.send("GET", &path, String::new(), &[]).await?;
    let expected=match kind{
        "success"|"repeat"|"unknown-scope"|"missing-scope"|"loopback"=>{
            let scopes: &[&str] = match kind {
                "missing-scope" => &[],
                "unknown-scope" => &["openid"],
                _ => &SCOPES,
            };
            expect_pending(exchange, kind, "S256", scopes)?;
            return Ok(())
        }
        "invalid-input"=>plain(400,"auth request is missing client_id"),
        "cross-tenant"=>plain(400,"The requested redirect_uri is missing in the client configuration. If you have any questions, you may contact the administrator of the application."),
        "public-remote-http"=>plain(400,"This client's redirect_uri is http and is not allowed. If you have any questions, you may contact the administrator of the application."),
        "confidential-custom"=>plain(400,"This client's redirect_uri is using a custom schema and is not allowed. If you have any questions, you may contact the administrator of the application."),
        "max-age-invalid"=>plain(400,"ErrorType=invalid_request Description=cannot parse auth request Parent=schema: error converting value for \"max_age\""),
        "duplicate-client"=>plain(400,"ErrorType=invalid_request Description=cannot parse form Parent=duplicate parameter"),
        "malformed-form"=>plain(400,"ErrorType=invalid_request Description=cannot parse form Parent=invalid request body"),
        "absent-scope"=>rejection("invalid_request","The scope of your request is missing. Please ensure some scopes are requested. If you have any questions, you may contact the administrator of the application."),
        "bad-response-type"=>rejection("unauthorized_client","The requested response type is missing in the client configuration. If you have any questions, you may contact the administrator of the application."),
        "prompt-mixed"=>rejection("invalid_request","The prompt parameter \x60none\x60 must only be used as a single value"),
        "prompt-none"=>rejection("login_required","user is not authenticated"),
        "invalid-hint"=>rejection("login_required","The id_token_hint is invalid. If you have any questions, you may contact the administrator of the application."),
        "request-object"=>rejection("request_not_supported",""),
        "request-uri"=>rejection("request_uri_not_supported",""),
        _=>return Err("unknown authorization case".into()),
    };
    exchange.verify(expected)
}

pub(crate) const SCOPES: [&str; 4] = ["openid", "email", "profile", "offline_access"];
pub(crate) const AUTH_TIME: &str = "2023-11-14T22:13:20+00:00";

fn expect_pending(
    mut x: Exchange,
    kind: &str,
    method: &str,
    scopes: &[&str],
) -> Result<String, Err> {
    let rows = x.wanted["requests"].as_array_mut().unwrap();
    let row = &x.after["requests"][rows.len()];
    let id = row["id"]
        .as_str()
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("missing provider request ID")?
        .to_owned();
    if rows.iter().any(|r| r["id"] == id) {
        return Err("request ID reused".into());
    }
    let created = crate::common::http::timestamp(&row["created_at"], x.started)?;
    let expires = row["expires_at"]
        .as_str()
        .ok_or("request expiry")?
        .parse::<jiff::Timestamp>()?;
    let deadline = expires.checked_sub(jiff::SignedDuration::from_secs(600))?;
    if deadline.as_second() < x.started || deadline > jiff::Timestamp::now() || deadline > created {
        return Err("request lifetime outside the ten-minute window".into());
    }
    let uri = if kind == "loopback" {
        "http://localhost:47113/callback"
    } else {
        REDIRECT
    };
    let (challenge, method) = if method == "none" {
        ("", "")
    } else {
        (CHALLENGE, method)
    };
    rows.push(json!({"id":id,"client_id":CLIENT,"redirect_uri":uri,"state":"state-339","nonce":"nonce-339",
        "code_challenge":challenge,"code_challenge_method":method,"scopes":scopes,"user_id":null,"prompt":"","max_age":null,
        "created_at":row["created_at"],"expires_at":row["expires_at"],"done":false,"auth_time":null,"acr":null,"amr":[],"code_hash":null}));
    x.verify(redirect(&format!("/auth/oidc/op/complete?id={id}"), true))?;
    Ok(id)
}
pub(crate) async fn pending(env: &Env) -> Result<String, Err> {
    pending_method(env, "S256").await
}
pub(crate) async fn pending_method(env: &Env, method: &str) -> Result<String, Err> {
    pending_scopes(env, method, &SCOPES).await
}
pub(crate) async fn pending_scopes(
    env: &Env,
    method: &str,
    scopes: &[&str],
) -> Result<String, Err> {
    let scope = scopes.join("+");
    let mut query=format!("client_id={CLIENT}&redirect_uri=https%3A%2F%2Frp.idfed1.test%2Fcallback&response_type=code&scope={scope}&state=state-339&nonce=nonce-339&code_challenge={CHALLENGE}&code_challenge_method=S256");
    if method == "none" {
        query = query.replace(
            &format!("&code_challenge={CHALLENGE}&code_challenge_method=S256"),
            "",
        );
    } else {
        query = query.replace(
            "code_challenge_method=S256",
            &format!("code_challenge_method={method}"),
        );
    }
    expect_pending(
        env.send("GET", &format!("/authorize?{query}"), String::new(), &[])
            .await?,
        "success",
        method,
        scopes,
    )
}
pub(crate) async fn session(env: &Env, foreign: bool) -> Result<String, Err> {
    let uid = if foreign { env.b.user } else { env.a.user };
    let email: String = env
        .c
        .query_one("SELECT email FROM users WHERE id=$1", &[&uid])
        .await?
        .get(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let claims = json!({"uid":uid,"email":email,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-60,"exp":now+3600,"jti":if foreign{"foreign-session-339"}else{"actor-session-339"},"fam":"family-339","auth_time":1700000000,"acr":"aal2","amr":["pwd","user","swk"]});
    Ok(format!(
        "Bearer {}",
        crate::common::sign_es256_fixture(&claims.to_string())
    ))
}
pub(crate) fn csrf_of(page: &str) -> Option<String> {
    let rest = page.split("name=\"csrf\" value=\"").nth(1)?;
    Some(rest.split('"').next()?.to_owned())
}

fn fixture_key(info: &[u8]) -> Result<[u8; 32], Err> {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/identity-login/keys.json"
    ))?;
    struct Len;
    impl ring::hkdf::KeyType for Len {
        fn len(&self) -> usize {
            32
        }
    }
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"mailserver-oidc-cryptokey-v1");
    let prk = salt.extract(fixture["secret"].as_str().unwrap().as_bytes());
    let mut kek = [0; 32];
    prk.expand(&[info], Len)
        .map_err(|_| "HKDF")?
        .fill(&mut kek)
        .map_err(|_| "HKDF")?;
    Ok(kek)
}

async fn consent(env: &Env, id: &str, head: bool) -> Result<Expected, Err> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ring::hmac;
    let binding = format!("op-complete|{}|family-339|{id}", env.a.user);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &fixture_key(b"op-complete-csrf-v1")?);
    let csrf = URL_SAFE_NO_PAD.encode(hmac::sign(&key, binding.as_bytes()).as_ref());
    let email: String = env
        .c
        .query_one("SELECT email FROM users WHERE id=$1", &[&env.a.user])
        .await?
        .get(0);
    let page = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize sign-in</title>
<style>
body {{ margin: 0; font: 1rem/1.5 system-ui, sans-serif; color: #20212a; background: #fff; }}
main {{ max-width: 32rem; margin: 8vh auto; padding: 0 20px; overflow-wrap: anywhere; }}
h1 {{ font-size: 1.5rem; line-height: 1.25; margin: 0 0 16px; }}
p {{ margin: 0 0 24px; }}
button {{
    background: #4f46e5;
    color: #fff;
    font: inherit;
    font-weight: 600;
    border: 2px solid #4f46e5;
    border-radius: 8px;
    padding: 10px 24px;
    cursor: pointer;
}}
button:hover {{ background: #4338ca; }}
button:active {{ background: #3730a3; }}
button:focus-visible {{ outline: 3px solid #4338ca; outline-offset: 4px; }}
@media (forced-colors: active) {{
    button {{ border-color: ButtonText; }}
    button:focus-visible {{ outline-color: Highlight; }}
}}
</style>
</head>
<body>
<main>
<h1>Authorize sign-in</h1>
<form method="post" action="/auth/oidc/op/complete">
<p>Allow <b dir="auto">{CLIENT}</b> to sign you in as <bdi>{email}</bdi>?</p>
<input type="hidden" name="id" value="{id}">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit">Continue</button>
</form>
</main>
</body>
</html>
"#
    );
    Ok((
        200,
        json!({"content-type":"text/html; charset=utf-8","cache-control":"no-store","x-frame-options":"DENY",
        "content-security-policy":"frame-ancestors 'none'; form-action 'self'","x-content-type-options":"nosniff"}),
        json!(if head { "" } else { &page }),
    ))
}
pub(crate) async fn complete_flow(env: &Env, id: &str, auth: &str) -> Result<Reply, Err> {
    let pending = env
        .send(
            "GET",
            &format!("/auth/oidc/op/complete?id={id}"),
            String::new(),
            &[("authorization", auth)],
        )
        .await?;
    let csrf = csrf_of(&pending.reply.2).ok_or("completion page has no synchronizer")?;
    pending.verify(consent(env, id, false).await?)?;
    let mut post = env
        .send(
            "POST",
            "/auth/oidc/op/complete",
            format!("id={id}&csrf={csrf}"),
            &[
                ("authorization", auth),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
        )
        .await?;
    let row = check::row_mut(&mut post.wanted["requests"], "id", &json!(id))?;
    row["done"] = json!(true);
    row["user_id"] = json!(env.a.user);
    row["auth_time"] = json!(AUTH_TIME);
    row["acr"] = json!("aal2");
    row["amr"] = json!(["pwd", "user", "swk"]);
    let reply = post.reply.clone();
    post.verify((
        302,
        json!({"location":format!("/authorize/callback?id={id}")}),
        json!(""),
    ))?;
    Ok(reply)
}

pub(crate) async fn complete(kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let env = Env::start(false).await?;
    let result = async {
        let id = pending(&env).await?;
        let actor = session(&env, false).await?;
        if matches!(kind, "cross-tenant" | "repeat") {
            let r = complete_flow(&env, &id, &actor).await?;
            if r.0 != 302 {
                return Err("initial completion failed".into());
            }
        }
        let auth = if kind == "cross-tenant" {
            session(&env, true).await?
        } else {
            actor
        };
        let path = if kind == "anonymous" {
            format!("/auth/oidc/op/complete?id={id}")
        } else if kind == "invalid-input" {
            format!("/auth/oidc/op/complete?user_id={}", env.b.user)
        } else {
            format!("/auth/oidc/op/complete?id={id}&user_id={}", env.b.user)
        };
        let hs = if kind == "anonymous" {
            vec![]
        } else {
            vec![("authorization", auth.as_str())]
        };
        let method = if kind == "head" { "HEAD" } else { "GET" };
        let exchange = env.send(method, &path, String::new(), &hs).await?;
        let expected = match kind {
            "cross-tenant" | "repeat" | "invalid-input" => {
                factors::problem(400, "", "Invalid authorization request")
            }
            "success" | "head" => consent(&env, &id, kind == "head").await?,
            "anonymous" => redirect(
                &format!("/?continue=%2Fauth%2Foidc%2Fop%2Fcomplete%3Fid%3D{id}"),
                false,
            ),
            _ => return Err("unknown completion case".into()),
        };
        exchange.verify(expected)
    }
    .await;
    env.close().await?;
    result
}

pub(crate) fn check_code(code: &str, id: &str) -> Result<(), Err> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    let parts: Vec<_> = code.split('.').collect();
    if parts.len() != 5 {
        return Err("authorization code is not compact JWE".into());
    }
    let h: Value = serde_json::from_slice(&B64.decode(parts[0])?)?;
    if h["alg"] != "A256GCMKW" || h["enc"] != "A256GCM" || h["kid"] != "authserver-enc-1" {
        return Err("authorization JWE profile".into());
    }
    let kek = fixture_key(b"")?;
    let open = |key: &[u8], iv: Vec<u8>, aad: &[u8], mut data: Vec<u8>| -> Result<Vec<u8>, Err> {
        let key = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key).map_err(|_| "AES key")?,
        );
        Ok(key
            .open_in_place(
                ring::aead::Nonce::try_assume_unique_for_key(&iv).map_err(|_| "AES nonce")?,
                ring::aead::Aad::from(aad),
                &mut data,
            )
            .map_err(|_| "JWE authentication")?
            .to_vec())
    };
    let mut wrapped = B64.decode(parts[1])?;
    wrapped.extend(B64.decode(h["tag"].as_str().ok_or("wrap tag")?)?);
    let cek = open(
        &kek,
        B64.decode(h["iv"].as_str().ok_or("wrap IV")?)?,
        b"",
        wrapped,
    )?;
    let mut cipher = B64.decode(parts[3])?;
    cipher.extend(B64.decode(parts[4])?);
    if open(&cek, B64.decode(parts[2])?, parts[0].as_bytes(), cipher)? != id.as_bytes() {
        return Err("code encrypts another request".into());
    }
    Ok(())
}

pub(crate) async fn publish_code(env: &Env, id: &str, auth: &str) -> Result<String, Err> {
    let mut x = env
        .send(
            "GET",
            &format!("/authorize/callback?id={id}"),
            String::new(),
            &[("authorization", auth)],
        )
        .await?;
    let code = x.reply.1["location"]
        .as_str()
        .and_then(|s| s.split_once("?code="))
        .and_then(|(_, s)| s.strip_suffix("&state=state-339"))
        .ok_or("missing callback code")?
        .to_owned();
    check_code(&code, id)?;
    let row = check::row_mut(&mut x.wanted["requests"], "id", &json!(id))?;
    row["code_hash"] = json!(format!("\\x{}", crate::common::http::digest(&code)));
    x.verify(redirect(
        &format!("{REDIRECT}?code={code}&state=state-339"),
        true,
    ))?;
    Ok(code)
}
pub(crate) async fn callback(kind: &str) -> Result<(), Err> {
    both(kind, callback_case).await
}
async fn callback_case(env: &Env, kind: &str) -> Result<(), Err> {
    let id = pending(env).await?;
    let auth = session(env, false).await?;
    if kind != "cross-tenant" {
        complete_flow(env, &id, &auth).await?;
    }
    if matches!(kind, "success" | "repeat") {
        publish_code(env, &id, &auth).await?;
        if kind == "success" {
            return Ok(());
        }
    }
    let mut path = format!("/authorize/callback?id={id}");
    let expected = match kind {
        "invalid-input" => {
            path = "/authorize/callback".into();
            plain(400, "auth request callback is missing id")
        }
        "cross-tenant" => plain(400, "auth request not found"),
        "repeat" => rejection(
            "server_error",
            "authorization request is missing, expired, incomplete, or already has a code",
        ),
        _ => return Err("unknown callback case".into()),
    };
    env.send("GET", &path, String::new(), &[("authorization", &auth)])
        .await?
        .verify(expected)
}
