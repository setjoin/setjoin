//! Authenticated explicit linking, including the one-use live-session elevation.
use super::observation::{Observed, Watch};
use super::*;
use common::{
    factors::{problem, verify},
    http::{digest, timestamp},
};
use setjoin_conformance::fixture;
use sha2::{Digest, Sha256};
pub(crate) struct Env {
    pub base: flows::Env,
    pub a: fixture::Account,
    pub b: fixture::Account,
    pub token: String,
    old: Option<bool>,
    receipts: Vec<String>,
}
impl Env {
    pub(crate) async fn start() -> Result<Self, Err> {
        Self::start_with(false, json!({})).await
    }
    // Provider config that a case needs goes in here, before the registry loads: a live
    // `configure()` leaves queued reloads (discovery fetches) that can outlive the IdP call-log clear.
    pub(crate) async fn start_with(outer: bool, extra: Value) -> Result<Self, Err> {
        let base = flows::Env::configured(outer, idp::ISSUER, extra).await?;
        settlement::cleanup_leftovers(&base.c).await?;
        base.c
            .execute("DELETE FROM sessions WHERE id='idfed2-session'", &[])
            .await?;
        let a = fixture::account(&base.c, "idfed2-actor").await?;
        let b = fixture::account(&base.c, "idfed2-foreign").await?;
        let old = base
            .c
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.identity_model_v2'",
                &[],
            )
            .await?
            .map(|r| r.get(0));
        base.c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.identity_model_v2',true) ON CONFLICT(key) DO UPDATE SET enabled=true",&[]).await?;
        let email: String = base
            .c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let token = settlement::session_token(a.user, &email, "aal2").await?;
        let hash = Sha256::digest(token.as_bytes()).to_vec();
        base.c.execute("INSERT INTO sessions(id,user_id,token_hash,expires_at,auth_method) VALUES('idfed2-session',$1,$2,now()+interval '1 hour','totp')",&[&a.user,&hash]).await?;
        let watch = Watch::start(&base, &[&a, &b]).await?;
        let warm = request(
            base.gw.addr,
            "POST",
            "/auth/oidc/link?provider=missing",
            String::new(),
            &[("cookie", &format!("access_token={token}"))],
        )
        .await?;
        verify(
            "/auth/oidc/link",
            warm,
            problem(400, "", "unknown OIDC provider"),
        )?;
        watch.unchanged(&base).await?;
        let receipts = common::receipt_ids(&base.c).await;
        Ok(Self {
            base,
            a,
            b,
            token,
            old,
            receipts,
        })
    }
    pub(crate) async fn close(self) -> Result<(), Err> {
        self.base
            .c
            .execute(
                "DELETE FROM oidc_link_completions WHERE provider_key='oidc:idfed2' AND flow_id IN
            (SELECT flow_id FROM identity_auth_link_elevations WHERE user_id=$1)",
                &[&self.a.user],
            )
            .await?;
        self.base
            .c
            .execute("DELETE FROM sessions WHERE id='idfed2-session'", &[])
            .await?;
        common::assert_receipts_unchanged(&self.base.c, &self.receipts).await;
        match self.old {
            Some(old) => {
                self.base.c.execute("UPDATE feature_toggles SET enabled=$1 WHERE key='feature.identity_model_v2'",&[&old]).await?;
            }
            None => {
                self.base
                    .c
                    .execute(
                        "DELETE FROM feature_toggles WHERE key='feature.identity_model_v2'",
                        &[],
                    )
                    .await?;
            }
        }
        settlement::cleanup_identity(&self.base.c, self.a.user).await?;
        settlement::cleanup_identity(&self.base.c, self.b.user).await?;
        fixture::remove(&self.base.c, &self.a).await?;
        fixture::remove(&self.base.c, &self.b).await?;
        self.base.close().await
    }
    pub(crate) async fn effects(&self) -> Result<Value, Err> {
        let row=self.base.c.query_one("SELECT jsonb_build_object('actor_elevations',(SELECT coalesce(jsonb_agg(consumed_at IS NOT NULL ORDER BY created_at),'[]') FROM identity_auth_link_elevations WHERE user_id=$1),'foreign_elevations',(SELECT count(*) FROM identity_auth_link_elevations WHERE user_id=$2),'actor_sessions',(SELECT count(*) FROM sessions WHERE user_id=$1),'actor_anchors',(SELECT count(*) FROM oauth_tokens WHERE user_id=$1),'foreign_anchors',(SELECT count(*) FROM oauth_tokens WHERE user_id=$2))::text",&[&self.a.user,&self.b.user]).await?;
        Ok(
            json!({"store":serde_json::from_str::<Value>(&row.get::<_,String>(0))?,"actor_identity":settlement::identity_effects(&self.base.c,self.a.user).await?,"foreign_identity":settlement::identity_effects(&self.base.c,self.b.user).await?}),
        )
    }
}

#[tokio::test]
async fn rp_queries_require_one_valid_value_per_decoded_name() {
    let _serial = SERIAL.lock().await;
    for outer in [false, true] {
        let env = Env::start_with(outer, json!({})).await.unwrap();
        let result = async {
            let access = format!("access_token={}", env.token);
            for (method, path, fields) in [
                ("GET", flows::LOGIN, "provider=idfed2"),
                ("POST", LINK, "provider=idfed2"),
                ("GET", flows::CALLBACK, "state=flow&code=example"),
                (
                    "GET",
                    "/auth/oidc/link/complete",
                    "provider=idfed2&token=example",
                ),
            ] {
                let duplicate = if path == flows::CALLBACK {
                    "%63ode=other"
                } else if path.ends_with("/complete") {
                    "%74oken=other"
                } else {
                    "%70rovider=other"
                };
                for suffix in [duplicate, "return_to=%FF", "bad%2=ignored"] {
                    let watch = Watch::start(&env.base, &[&env.a, &env.b]).await?;
                    let reply = request(
                        env.base.gw.addr,
                        method,
                        &format!("{path}?{fields}&{suffix}"),
                        String::new(),
                        &[("cookie", &access)],
                    )
                    .await?;
                    verify(path, reply, problem(400, path, "invalid OIDC query"))?;
                    watch.unchanged(&env.base).await?;
                }
            }
            Ok::<(), Err>(())
        }
        .await;
        env.close().await.unwrap();
        result.unwrap();
    }
}

pub(crate) async fn begin(kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    for outer in [false, true] {
        let env = Env::start_with(outer, json!({})).await?;
        let result = async {
            if kind == "repeat" {
                start_link(&env, "setup").await?;
            }
            start_link(&env, kind).await?;
            Ok::<(), Err>(())
        }
        .await;
        env.close().await?;
        result?;
    }
    Ok(())
}

const LINK: &str = "/auth/oidc/link";

async fn start_link(env: &Env, kind: &str) -> Result<Option<(flows::Flow, Value)>, Err> {
    let watch = Watch::start(&env.base, &[&env.a, &env.b]).await?;
    let query = if kind == "invalid-input" {
        "provider=missing"
    } else {
        "provider=idfed2"
    };
    let cookie = format!("access_token={}", env.token);
    let headers = if kind == "no-session" {
        vec![]
    } else {
        vec![("cookie", cookie.as_str())]
    };
    let payload = if kind == "cross-tenant" {
        json!({"user_id":env.b.user}).to_string()
    } else {
        "{".into()
    };
    let payload = if kind == "setup" {
        String::new()
    } else {
        payload
    };
    let reply = request(
        env.base.gw.addr,
        "POST",
        &format!("{LINK}?{query}"),
        payload,
        &headers,
    )
    .await?;
    let mut x = watch.finish(&env.base).await?;
    x.no_calls()?;
    let result = match kind {
        "invalid-input" => {
            verify(LINK, reply, problem(400, "", "unknown OIDC provider"))?;
            None
        }
        "no-session" => {
            verify(LINK, reply, common::factors::unauthorized())?;
            None
        }
        "success" | "setup" | "cross-tenant" | "repeat" => {
            let values = flows::linked_flow(reply)?;
            let flow = elevation(env, &mut x, &values["identity_link_flow"])?;
            Some((values, flow))
        }
        _ => return Err("unknown link entry".into()),
    };
    x.verify(&[])?;
    Ok(result)
}

fn elevation(env: &Env, x: &mut Observed, sealed: &str) -> Result<Value, Err> {
    let grant = common::factors::Elevation {
        user: env.a.user,
        access: &env.token,
        jti: "idfed2-session",
        kind: "oidc",
        provider: "oidc:idfed2",
    };
    grant.verify(
        sealed,
        fixture()["secret"].as_str().unwrap().as_bytes(),
        x.started,
        &mut x.wanted,
        &x.after,
    )
}

pub(crate) async fn callback(kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    for outer in [false, true] {
        let extra = if kind == "mapping-failure" {
            json!({"group_mappings":[{"idp_group":"engineering","department_id":-1}]})
        } else {
            json!({})
        };
        let env = Env::start_with(outer, extra).await?;
        let result = do_callback(&env, kind).await;
        env.close().await?;
        result?;
    }
    Ok(())
}

async fn do_callback(env: &Env, kind: &str) -> Result<(), Err> {
    let (mut flow, grant) = start_link(env, "setup")
        .await?
        .ok_or("link did not start")?;
    if kind == "foreign-subject" {
        env.base.c.query_one("SELECT identity_auth_link($1,$1,'oidc',$2,'linked-subject','oidc:idfed2','IDFED2 foreign fixture')",&[&env.b.user,&idp::ISSUER]).await?;
    }
    if kind == "revoked-elevation" {
        env.base.c.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES($1,'jti','idfed2-session','IDFED2 fixture',now(),now()+interval '1 hour')",&[&env.a.user]).await?;
    }
    if kind == "bad-flow" {
        flow.insert("identity_link_flow".into(), "invalid".into());
    }
    if kind == "inactive-session" {
        env.base
            .c
            .execute("DELETE FROM sessions WHERE id='idfed2-session'", &[])
            .await?;
    }
    if kind != "no-session" {
        let token = if kind == "cross-session" {
            let email: String = env
                .base
                .c
                .query_one("SELECT email FROM users WHERE id=$1", &[&env.b.user])
                .await?
                .get(0);
            settlement::session_token(env.b.user, &email, "aal2").await?
        } else {
            env.token.clone()
        };
        flow.insert("access_token".into(), token);
    }
    let cookie = flow
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    if kind == "replay" {
        callback_step(env, &flow, &grant, &cookie, "success").await?;
    }
    callback_step(env, &flow, &grant, &cookie, kind).await
}

async fn callback_step(
    env: &Env,
    flow: &flows::Flow,
    grant: &Value,
    cookie: &str,
    kind: &str,
) -> Result<(), Err> {
    let code = env.base.idp.state.code(
        &flow["oidc_verifier"],
        &flow["oidc_nonce"],
        json!({"sub":"linked-subject","email_verified":true}),
    );
    let path = flows::callback_path(&flow["oidc_state"], &code);
    let watch = Watch::start(&env.base, &[&env.a, &env.b]).await?;
    let response = request(
        env.base.gw.addr,
        "GET",
        &path,
        String::new(),
        &[("cookie", cookie)],
    )
    .await?;
    let mut x = watch.finish(&env.base).await?;
    x.calls(&code, &flow["oidc_verifier"], kind)?;
    let mut notice = Vec::new();
    let mut expected = match kind {
        "success" => {
            notice.push(activate(&env.base.c, &mut x, env.a.user, grant).await?);
            (
                303,
                json!({"location":"/settings?identity=linked","content-type":"text/html; charset=utf-8"}),
                json!("<a href=\"/settings?identity=linked\">See Other</a>.\n\n"),
            )
        }
        "no-session" => hold(&mut x, &response.2, grant)?,
        "bad-flow" => problem(400, "", "invalid identity link flow"),
        "inactive-session" => problem(401, "", "linking session is no longer active"),
        "cross-session" => problem(403, "", "linking session changed"),
        "mapping-failure" => problem(409, "", "identity link entitlement reconciliation failed"),
        "replay" | "revoked-elevation" => conflict("BZ234"),
        "foreign-subject" => conflict("BZ230"),
        _ => return Err("unknown explicit link callback".into()),
    };
    if kind != "no-session" {
        expected.1["set-cookie"] =
            json!(["identity_link_flow=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"]);
    }
    verify(flows::CALLBACK, response, flows::cleared(expected, true))?;
    x.verify(&notice)
}

fn conflict(code: &str) -> Expected {
    let (status, headers, mut body) = problem(409, flows::CALLBACK, "conflict");
    body["type"] = json!(format!(
        "https://setjoin.com/problems/reducer/{}",
        code.to_ascii_lowercase()
    ));
    body["remediation"] = json!("Refresh current state, resolve the conflict, and retry.");
    body["code"] = json!(code);
    body["retryable"] = json!(false);
    (status, headers, body)
}

fn hold(x: &mut Observed, raw: &str, grant: &Value) -> Result<Expected, Err> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let token = raw
        .split_once("&token=")
        .and_then(|(_, v)| v.split_once('"'))
        .map(|(t, _)| t)
        .ok_or("no continuation")?;
    if URL_SAFE_NO_PAD.decode(token)?.len() != 32 {
        return Err("invalid link continuation".into());
    }
    let next = format!("/auth/oidc/link/complete?provider=idfed2&token={token}");
    let page = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="0;url={next}">
<title>Continue linking your account</title>
</head>
<body>
<main>
<h1>Continue linking your account</h1>
<p>If this page does not continue automatically, use the link below.</p>
<svg width="9em" height="4em">
<a href="{next}" aria-label="Continue">
<rect x=".5em" y=".5em" width="8em" height="3em" rx=".375em" fill="Canvas" stroke="LinkText" stroke-width="2"/>
<text x="50%" y="50%" dy=".35em" text-anchor="middle" fill="LinkText">Continue</text>
</a>
</svg>
</main>
</body>
</html>"#
    );
    let row = &x.after["held"][0];
    let expires = row["expires_at"]
        .as_str()
        .ok_or("missing held assertion deadline")?
        .parse::<jiff::Timestamp>()?;
    if !(x.started..=jiff::Timestamp::now().as_second()).contains(&(expires.as_second() - 120)) {
        return Err("held assertion deadline".into());
    }
    x.wanted["held"].as_array_mut().unwrap().push(json!({"token_hash":format!("\\x{}",digest(token)),"provider_key":"oidc:idfed2",
        "flow_id":grant["flowId"],"issuer":idp::ISSUER,"subject":"linked-subject","groups":["engineering"],"expires_at":row["expires_at"]}));
    Ok((
        200,
        json!({"content-type":"text/html; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer",
        "content-security-policy":"default-src 'none'"}),
        json!(page),
    ))
}

async fn activate(
    c: &tokio_postgres::Client,
    x: &mut Observed,
    user: i64,
    grant: &Value,
) -> Result<Value, Err> {
    let actual = check::row_mut(&mut x.after["elevations"], "flow_id", &grant["flowId"])?;
    timestamp(&actual["consumed_at"], x.started)?;
    check::row_mut(&mut x.wanted["elevations"], "flow_id", &grant["flowId"])?["consumed_at"] =
        actual["consumed_at"].clone();
    let actor = check::row_mut(&mut x.wanted["users"], "id", &json!(user))?;
    actor["oidc_subject"] = json!("linked-subject");
    actor["oidc_issuer"] = json!(idp::ISSUER);
    let row = check::row_mut(&mut x.after["users"], "id", &json!(user))?;
    timestamp(&row["updated_at"], x.started)?;
    actor["updated_at"] = row["updated_at"].clone();
    let source: i64 = c
        .query_one(
            "SELECT id FROM identity_sources WHERE provider_key='oidc:idfed2'",
            &[],
        )
        .await?
        .get(0);
    let link = settlement::add_link(
        x,
        user,
        source,
        "linked-subject",
        "operator",
        json!({"proof":"federated_callback","providerKey":"oidc:idfed2"}),
    )?;
    let mut event = settlement::event(
        x,
        user,
        &link,
        "auth_linked",
        "authenticated federated account linking",
        json!({"kind":"oidc","providerKey":"oidc:idfed2"}),
    )?;
    event["actor_user_id"] = json!(user);
    event["after_digest"] = json!(format!("\\x{}", digest(&format!("{}:1", link["id"]))));
    x.wanted["events"].as_array_mut().unwrap().push(event);
    settlement::reconciled(x, user, &link)?;
    Ok(json!({"userId":user.to_string(),"action":"linked"}))
}
