//! Begin a SAML link and bind the signed protocol message to the stored authorization.
use crate::saml::*;

pub async fn run(kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    for outer in [false, true] {
        let env = links::Env::start(outer).await?;
        let result = async {
            if kind == "repeat" {
                begin(&env, "setup").await?;
            }
            begin(&env, kind).await
        }
        .await;
        env.close().await?;
        result?;
    }
    Ok(())
}

pub async fn post_handoff(route: flows::LoginRoute) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let base = flows::Env::routed(false, "POST", flows::ENTITY, route).await?;
    let env = links::Env::with_base(base).await?;
    let result = begin(&env, "post-handoff").await;
    env.close().await?;
    result
}

async fn begin(env: &links::Env, kind: &str) -> Result<(), Err> {
    if kind == "inactive-session" {
        env.base
            .c
            .execute("DELETE FROM sessions WHERE user_id=$1", &[&env.a.user])
            .await?;
    }
    let path = if kind == "invalid-input" {
        "/auth/saml/missing/link"
    } else {
        "/auth/saml/idfed3/link"
    };
    let token = match kind {
        "aal1" => flows::access(&env.base.c, env.a.user, "aal1", "gofree-idfed3-session-a").await?,
        "stale" => {
            flows::access_age(
                &env.base.c,
                env.a.user,
                "aal2",
                "gofree-idfed3-session-a",
                600,
            )
            .await?
        }
        _ => env.token.clone(),
    };
    let mut cookie = format!("access_token={token}");
    if kind == "sp-session" {
        cookie.push_str(&format!(
            "; token={}",
            flows::sp_session("https://auth.idfed3.test")?
        ));
    }
    let bearer = format!(
        "Bearer {}",
        if kind == "cross-session" {
            &env.other
        } else {
            &token
        }
    );
    let mut headers = if matches!(kind, "no-session" | "bearer-only") {
        Vec::new()
    } else {
        vec![("cookie", cookie.as_str())]
    };
    if matches!(kind, "cross-session" | "bearer-only") {
        headers.push(("authorization", bearer.as_str()));
    }
    if kind == "csrf" {
        headers.push(("origin", "https://foreign.idfed3.test"));
        headers.push(("sec-fetch-site", "cross-site"));
    }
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
    let watch = env.watch().await?;
    let response = request(env.base.login_addr(), "POST", path, payload, &headers).await?;
    let mut x = watch.finish(&env.base).await?;
    match kind {
        "invalid-input" => verify(path, response, not_found())?,
        "no-session" => verify(path, response, common::factors::unauthorized())?,
        "csrf" => {
            let (headers, body) = common::http::csrf(env.base.outer);
            verify(path, response, (403, headers, body))?;
        }
        "aal1" | "stale" | "bearer-only" => verify(
            path,
            response,
            problem(403, "", "fresh AAL2 step-up is required before linking"),
        )?,
        "inactive-session" | "cross-session" => verify(
            path,
            response,
            problem(503, "", "identity link authorization could not start"),
        )?,
        "success" | "cross-tenant" | "setup" | "repeat" | "sp-session" | "post-handoff" => {
            let sealed = response.1["set-cookie"][0]
                .as_str()
                .and_then(|s| s.strip_prefix("identity_link_flow="))
                .and_then(|s| s.split(';').next())
                .ok_or("missing link authorization cookie")?;
            let grant = common::factors::Elevation {
                user: env.a.user,
                access: &env.token,
                jti: "gofree-idfed3-session-a",
                kind: "saml",
                provider: "saml:34101",
            };
            let flow = grant.verify(
                sealed,
                flows::fixture()["secret"].as_str().unwrap().as_bytes(),
                x.started,
                &mut x.wanted,
                &x.after,
            )?;
            let cookie = format!(
                "identity_link_flow={sealed}; Path=/; Max-Age=600; HttpOnly; SameSite=Strict"
            );
            if kind == "sp-session" {
                verify(path, response, tracking::session("POST", Some(&cookie)))?;
            } else {
                let id = flow["flowId"].as_str().ok_or("missing link flow")?;
                tracking::link(response, x.started, id, &cookie, kind == "post-handoff")?;
            }
        }
        _ => return Err("unknown SAML link case".into()),
    }
    x.verify(&[])
}
