use super::observation::Watch;
use super::*;
use common::factors::{problem, verify};
pub(crate) struct Env {
    pub c: tokio_postgres::Client,
    pub gw: Server,
    auth: Server,
    pub idp: idp::Idp,
    old: Option<String>,
    old_rate: Option<bool>,
    old_sentinel: Option<(String, bool)>,
}
const CONFIG: &str = "oidc_provider_idfed2_config";
impl Env {
    pub async fn start(outer: bool) -> Result<Self, Err> {
        Self::issuer(outer, idp::ISSUER).await
    }
    pub async fn issuer(outer: bool, issuer: &str) -> Result<Self, Err> {
        Self::configured(outer, issuer, json!({})).await
    }
    pub async fn worker_test() -> Result<Self, Err> {
        Self::start(true).await
    }
    pub async fn configured(outer: bool, issuer: &str, extra: Value) -> Result<Self, Err> {
        let db = Db::for_case("IDFED2-rp").expect("assigned DB required");
        let c = db.connect().await?;
        c.query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await?;
        common::signing_key(&c).await;
        let old_rate = c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
                &[],
            )
            .await?
            .map(|r| r.get(0));
        c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",&[]).await?;
        let idp = idp::Idp::start().await?;
        let old = c
            .query_opt(
                "SELECT to_jsonb(cfg)::text FROM system_config cfg WHERE key=$1",
                &[&CONFIG],
            )
            .await?
            .map(|r| r.get(0));
        let mut doc = json!({"name":"idfed2","provider_url":issuer,"client_id":idp::CLIENT,"client_secret":"","redirect_url":idp::REDIRECT,"enabled":true,"jit_enabled":false,"group_claim":"groups","group_mappings":[]});
        if let Some(extra) = extra.as_object() {
            for (k, v) in extra {
                doc[k] = v.clone();
            }
        }
        let doc = doc.to_string();
        c.execute("INSERT INTO system_config(key,value,encrypted) VALUES($1,$2::text::jsonb,false) ON CONFLICT(key) DO UPDATE SET value=excluded.value,encrypted=false",&[&CONFIG,&doc]).await?;
        let sentinel_key = "oidc_provider_zz_idfed2_ready_config";
        let old_sentinel = c
            .query_opt(
                "SELECT value::text,encrypted FROM system_config WHERE key=$1",
                &[&sentinel_key],
            )
            .await?
            .map(|r| (r.get(0), r.get(1)));
        let sentinel_name = format!("idfed2-ready-{}", uuid::Uuid::new_v4());
        let mut sentinel: Value = serde_json::from_str(&doc)?;
        sentinel["name"] = json!(sentinel_name);
        sentinel["provider_url"] = json!(idp::ISSUER);
        c.execute("INSERT INTO system_config(key,value,encrypted) VALUES($1,$2::text::jsonb,false) ON CONFLICT(key) DO UPDATE SET value=excluded.value,encrypted=false",&[&sentinel_key,&sentinel.to_string()]).await?;
        let mut cfg = Config::for_secret(fixture()["secret"].as_str().unwrap().into());
        cfg.signing_alg = "ES256".into();
        cfg.dsn = db.app_dsn().to_owned();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
        cfg.direct_dsn = db.direct.clone();
        cfg.oidc_rp_enabled = true;
        let native = Arc::new(
            AuthServer::load_with_rp_http(
                setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap(),
                cfg,
                idp::http()?,
            )
            .await?
            .with_threat_gate_dsns(db.app_dsn(), db.worker_dsn())
            .await?,
        );
        let auth = auth_server(native).await;
        let gw = gateway(auth.addr, outer).await;
        Ok(Self {
            c,
            gw,
            auth,
            idp,
            old,
            old_rate,
            old_sentinel,
        })
    }
    pub async fn configure(&self, extra: Value) -> Result<(), Err> {
        self.c.execute("UPDATE system_config SET value=value||$1::text::jsonb WHERE key='oidc_provider_idfed2_config'",&[&extra.to_string()]).await?;
        let name = format!("idfed2-ready-{}", uuid::Uuid::new_v4());
        self.c.execute("UPDATE system_config SET value=jsonb_set(value,'{name}',to_jsonb($1::text)) WHERE key='oidc_provider_zz_idfed2_ready_config'",&[&name]).await?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if request(
                self.gw.addr,
                "GET",
                &format!("/auth/oidc/login?provider={name}"),
                String::new(),
                &[],
            )
            .await?
            .0 == 302
            {
                return Ok(());
            }
            if tokio::time::Instant::now() > deadline {
                return Err("provider reconfigure did not settle".into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    pub async fn close(self) -> Result<(), Err> {
        let metrics = request(self.gw.addr, "GET", "/_gateway/metrics", String::new(), &[]).await;
        self.gw.close().await;
        self.auth.close().await;
        self.idp.close().await;
        match self.old {
            Some(row) => {
                // Extract value as JSONB so a JSON null survives row restoration.
                self.c
                    .execute(
                        "INSERT INTO system_config(key,value,encrypted,description,updated_at,updated_by)
                         SELECT saved.key,$1::text::jsonb -> 'value',saved.encrypted,saved.description,saved.updated_at,saved.updated_by
                         FROM jsonb_populate_record(NULL::system_config,$1::text::jsonb) AS saved
                         ON CONFLICT(key) DO UPDATE SET value=excluded.value,encrypted=excluded.encrypted,
                           description=excluded.description,updated_by=excluded.updated_by,updated_at=excluded.updated_at",
                        &[&row],
                    )
                    .await?;
            }
            None => {
                self.c
                    .execute("DELETE FROM system_config WHERE key=$1", &[&CONFIG])
                    .await?;
            }
        }
        let sentinel_key = "oidc_provider_zz_idfed2_ready_config";
        match self.old_sentinel {
            Some((value, encrypted)) => {
                self.c
                    .execute(
                        "UPDATE system_config SET value=$2::text::jsonb,encrypted=$3 WHERE key=$1",
                        &[&sentinel_key, &value, &encrypted],
                    )
                    .await?;
            }
            None => {
                self.c
                    .execute("DELETE FROM system_config WHERE key=$1", &[&sentinel_key])
                    .await?;
            }
        }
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
        let metrics = metrics?;
        if !setjoin_conformance::active_metrics(&metrics.2) {
            return Err("invalid host metrics".into());
        }
        Ok(())
    }
}

pub(crate) const LOGIN: &str = "/auth/oidc/login";
pub(crate) const CALLBACK: &str = "/auth/oidc/callback";
pub(crate) type Flow = std::collections::BTreeMap<String, String>;

pub(crate) async fn both(
    kind: &str,
    extra: Value,
    run: impl AsyncFn(&Env, &str) -> Result<(), Err>,
) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    for outer in [false, true] {
        let env = Env::configured(outer, idp::ISSUER, extra.clone()).await?;
        let result = run(&env, kind).await;
        // A failed fixture transaction can leave the owner connection aborted.
        // Recover it before restoring config and keep the original case error.
        if let Err(error) = result {
            let rollback = env.c.batch_execute("ROLLBACK").await;
            let cleanup = env.close().await;
            if let Err(rollback) = rollback {
                return Err(format!("{error:?}; fixture rollback failed: {rollback}").into());
            }
            if let Err(cleanup) = cleanup {
                return Err(format!("{error:?}; fixture cleanup failed: {cleanup}").into());
            }
            return Err(error);
        }
        env.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn aborted_fixture_preserves_the_first_database_error() {
    let error = both("aborted-fixture", json!({}), async |env, _| {
        env.c.batch_execute("BEGIN; SELECT 1 / 0").await?;
        Ok(())
    })
    .await
    .unwrap_err();
    let cause = error.downcast_ref::<tokio_postgres::Error>().unwrap();
    assert_eq!(cause.code().map(|code| code.code()), Some("22012"));
}

pub(crate) fn cookies(headers: &Value) -> std::collections::BTreeMap<String, String> {
    headers["set-cookie"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| {
            let (key, value) = v.as_str()?.split(';').next()?.split_once('=')?;
            Some((key.into(), value.into()))
        })
        .collect()
}

pub(crate) fn linked_flow(reply: Reply) -> Result<Flow, Err> {
    let fields = cookies(&reply.1);
    let seal = fields.get("identity_link_flow").ok_or("no sealed link")?;
    flow(reply, "POST", Some(seal))
}

pub(crate) fn flow(reply: Reply, method: &str, link: Option<&str>) -> Result<Flow, Err> {
    use base64::{
        engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
        Engine,
    };
    use sha2::{Digest, Sha256};
    let values = cookies(&reply.1);
    let get = |name: &str| values.get(name).ok_or("missing flow cookie");
    let state = get("oidc_state")?;
    let nonce = get("oidc_nonce")?;
    let verifier = get("oidc_verifier")?;
    if URL_SAFE.decode(state)?.len() != 16
        || URL_SAFE.decode(nonce)?.len() != 16
        || URL_SAFE_NO_PAD.decode(verifier)?.len() != 32
        || state == nonce
    {
        return Err("wrong RP state, nonce or verifier".into());
    }
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", idp::CLIENT),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("nonce", nonce),
            ("redirect_uri", idp::REDIRECT),
            ("response_type", "code"),
            ("scope", "openid email profile groups"),
            ("state", state),
        ])
        .finish();
    let location = format!("{}/authorize?{query}", idp::ISSUER);
    let mut set = Vec::new();
    if let Some(seal) = link {
        set.push(format!(
            "identity_link_flow={seal}; Path=/; Max-Age=600; HttpOnly; SameSite=Lax"
        ));
    }
    for (name, value) in [
        ("oidc_state", state.as_str()),
        ("oidc_nonce", nonce.as_str()),
        ("oidc_provider", "idfed2"),
        ("oidc_verifier", verifier.as_str()),
    ] {
        set.push(format!(
            "{name}={value}; Max-Age=600; HttpOnly; SameSite=Lax"
        ));
    }
    let mut headers = json!({"location":location,"set-cookie":set});
    if method != "POST" {
        headers["content-type"] = json!("text/html; charset=utf-8");
    }
    let body = if method == "GET" {
        format!(
            "<a href=\"{}\">Found</a>.\n\n",
            location.replace('&', "&amp;")
        )
    } else {
        String::new()
    };
    verify(
        if link.is_some() {
            "/auth/oidc/link"
        } else {
            LOGIN
        },
        reply,
        (302, headers, json!(body)),
    )?;
    Ok(values)
}

pub(crate) fn cleared(mut expected: Expected, full: bool) -> Expected {
    let names = ["oidc_state", "oidc_verifier", "oidc_nonce", "oidc_provider"];
    let mut cookies = names[..if full { 4 } else { 2 }]
        .iter()
        .map(|name| json!(format!("{name}=; Max-Age=0; HttpOnly; SameSite=Lax")))
        .collect::<Vec<_>>();
    if let Some(rest) = expected.1["set-cookie"].as_array() {
        cookies.extend(rest.iter().cloned());
    }
    expected.1["set-cookie"] = json!(cookies);
    expected
}

pub(crate) async fn unavailable(env: &Env) -> Result<(), Err> {
    let watch = Watch::public(env).await?;
    let reply = request(
        env.gw.addr,
        "GET",
        "/auth/oidc/login?provider=idfed2",
        String::new(),
        &[],
    )
    .await?;
    verify(LOGIN, reply, problem(400, LOGIN, "unknown OIDC provider"))?;
    watch.unchanged(env).await
}

pub(crate) async fn login_flow(env: &Env) -> Result<Flow, Err> {
    let watch = Watch::public(env).await?;
    let reply = request(
        env.gw.addr,
        "GET",
        "/auth/oidc/login?provider=idfed2",
        String::new(),
        &[],
    )
    .await?;
    let values = flow(reply, "GET", None)?;
    watch.unchanged(env).await?;
    Ok(values)
}

#[tokio::test]
async fn providers_are_public_on_both_listeners() {
    both("providers", json!({}), async |env, _| {
        let watch = Watch::public(env).await?;
        let path = "/auth/oidc/providers";
        let headers = [("cookie", "access_token=unused")];
        let (status, fields, raw) =
            request(env.gw.addr, "GET", path, String::new(), &headers).await?;
        assert_eq!(status, 200);
        assert_eq!(fields["cache-control"], "no-store");
        assert_eq!(fields["content-type"], "application/json");
        let length = raw.len();
        let body: Value = serde_json::from_str(&raw)?;
        let entries = body["providers"].as_array().ok_or("missing providers")?;
        assert_eq!(entries.len(), 2);
        assert!(entries.contains(&json!({"name":"idfed2"})));
        assert!(entries
            .iter()
            .all(|p| p.as_object().is_some_and(|o| o.len() == 1)
                && p["name"].as_str().is_some_and(|name| !name.is_empty())));
        let (status, fields, raw) =
            request(env.gw.addr, "HEAD", path, String::new(), &headers).await?;
        assert_eq!(status, 200);
        assert_eq!(fields["cache-control"], "no-store");
        assert_eq!(fields["content-length"], length.to_string());
        assert!(raw.is_empty());
        watch.unchanged(env).await
    })
    .await
    .unwrap();
}

pub(crate) async fn login(kind: &str) -> Result<(), Err> {
    both(kind, json!({}), async |env, kind| {
        let watch = Watch::public(env).await?;
        let method = if kind == "head" { "HEAD" } else { "GET" };
        let query = if kind == "invalid-input" {
            "provider=missing"
        } else {
            "provider=idfed2"
        };
        let headers = if kind == "cross-tenant" {
            vec![("authorization", "Bearer foreign"), ("x-user-id", "9999")]
        } else {
            vec![]
        };
        let response = request(
            env.gw.addr,
            method,
            &format!("/auth/oidc/login?{query}"),
            if kind == "invalid-input" {
                "{".into()
            } else {
                String::new()
            },
            &headers,
        )
        .await?;
        match kind {
            "invalid-input" => verify(
                LOGIN,
                response,
                problem(400, LOGIN, "unknown OIDC provider"),
            )?,
            "head" | "success" | "cross-tenant" => {
                flow(response, method, None)?;
            }
            _ => return Err("unknown login check".into()),
        }
        watch.unchanged(env).await
    })
    .await
}

pub(crate) async fn callback_guard(kind: &str) -> Result<(), Err> {
    both(kind,json!({}),async|env,kind|{
        let watch=Watch::public(env).await?;
        let query=if kind=="redirect-mismatch"{"state=foreign-flow&code=invalid&redirect_uri=https%3A%2F%2Fforeign.test%2Fcallback"}else{"state=foreign-flow&code=invalid"};
        let cookie=match kind{
            "missing-verifier"=>"oidc_state=foreign-flow",
            "bad-verifier"=>"oidc_state=foreign-flow; oidc_verifier=short",
            "missing-provider"=>"oidc_state=foreign-flow; oidc_verifier=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
            "unknown-provider"=>"oidc_state=foreign-flow; oidc_verifier=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG; oidc_provider=missing",
            "redirect-mismatch"=>"oidc_state=foreign-flow; oidc_verifier=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG; oidc_provider=idfed2",
            _=>""};
        let headers=if cookie.is_empty(){vec![]}else{vec![("cookie",cookie)]};
        let response=request(env.gw.addr,"GET",&format!("/auth/oidc/callback?{query}"),String::new(),&headers).await?;
        let detail=match kind{
            "invalid-input"=>"invalid state",
            "missing-verifier"=>"missing code verifier",
            "bad-verifier"=>"invalid code verifier",
            "missing-provider"=>"missing provider",
            "unknown-provider"=>"unknown OIDC provider",
            "redirect-mismatch"=>"redirect_uri mismatch",
            _=>return Err("unknown callback guard".into())
        };
        verify(CALLBACK,response,problem(400,CALLBACK,detail))?;
        watch.unchanged(env).await
    }).await
}

pub(crate) async fn token_claims(kind: &str) -> Result<(), Err> {
    // Configuration that changes provider rows must be written before the registry loads and the
    // listener starts: a live `configure()` queues reloads that can still be running (each one
    // fetching discovery) after the observation below clears the IdP call log.
    let extra = if kind == "client-secret" {
        use base64::Engine;
        let sealed = setjoin_config_secret::seal_column(
            b"rp secret+&/340",
            fixture()["secret"].as_str().unwrap().as_bytes(),
            setjoin_config_secret::CryptoProfile::Standard,
        )?;
        json!({"client_secret":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sealed)})
    } else {
        json!({})
    };
    both(kind, extra, async |env, kind| {
        let flow = login_flow(env).await?;
        let mut sent = flow.clone();
        if kind == "pkce-mismatch" {
            sent.insert("oidc_verifier".into(), "b".repeat(43));
        }
        if kind == "missing-nonce-cookie" {
            sent.remove("oidc_nonce");
        }
        let cookie = sent
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut extra = json!({"email_verified":false});
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        match kind {
            "no-email" => {
                extra["email_verified"] = json!(true);
                extra["email"] = json!("");
            }
            "unknown-user" => extra["email_verified"] = json!(true),
            "invalid-groups" => {
                extra["email_verified"] = json!(true);
                extra["groups"] = json!([1]);
            }
            "bad-nonce" => extra["nonce"] = json!("foreign-nonce"),
            "bad-signature" => extra["_oracle_bad_signature"] = json!(true),
            "bad-issuer" => extra["iss"] = json!("https://foreign.idfed2.test"),
            "bad-audience" => extra["aud"] = json!("foreign-client"),
            "multi-audience-no-azp" => extra["aud"] = json!([idp::CLIENT, "foreign-client"]),
            "multi-audience-azp" => {
                extra["aud"] = json!([idp::CLIENT, "foreign-client"]);
                extra["azp"] = json!(idp::CLIENT);
            }
            "bad-azp" => extra["azp"] = json!("foreign-client"),
            "expired" => extra["exp"] = json!(1),
            "future-iat" => {
                extra["iat"] = json!(now + 3600);
                extra["exp"] = json!(now + 7200);
            }
            "bad-at-hash" => extra["at_hash"] = json!("incorrect"),
            "valid-at-hash" => {
                use base64::Engine;
                use sha2::{Digest, Sha256};
                extra["at_hash"] = json!(base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(&Sha256::digest(b"upstream-access")[..16]));
            }
            _ => {}
        }
        let code = env
            .idp
            .state
            .code(&flow["oidc_verifier"], &flow["oidc_nonce"], extra);
        let watch = Watch::public(env).await?;
        let path = callback_path(&flow["oidc_state"], &code);
        let response = request(
            env.gw.addr,
            "GET",
            &path,
            String::new(),
            &[("cookie", &cookie)],
        )
        .await?;
        let (status, detail, full) = match kind {
            "pkce-mismatch"
            | "bad-signature"
            | "bad-issuer"
            | "bad-audience"
            | "multi-audience-no-azp"
            | "bad-azp"
            | "expired"
            | "future-iat"
            | "bad-at-hash" => (401, "token exchange failed", false),
            "missing-nonce-cookie" | "bad-nonce" => (400, "invalid nonce", false),
            "unverified-email" | "valid-at-hash" | "multi-audience-azp" | "client-secret" => {
                (403, "email not verified by provider", true)
            }
            "no-email" => (400, "no email in ID token", true),
            "invalid-groups" => (401, "invalid OIDC group assertion", true),
            "unknown-user" => (401, "user not found", true),
            _ => return Err("unknown assertion outcome".into()),
        };
        verify(
            CALLBACK,
            response,
            cleared(problem(status, CALLBACK, detail), full),
        )?;
        let observation = watch.finish(env).await?;
        observation.calls(&code, &sent["oidc_verifier"], kind)?;
        observation.verify(&[])
    })
    .await
}
pub(crate) fn callback_path(state: &str, code: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("code", code), ("state", state)])
        .finish();
    format!("{CALLBACK}?{query}")
}
