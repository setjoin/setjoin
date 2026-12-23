//! SP sign-in, metadata, alias and malformed ACS paths.
use crate::saml::*;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use flows::{access, encoded_idp, sp_session, ENTITY};
use observation::Watch;

pub async fn handoff(route: flows::LoginRoute, method: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let env = flows::Env::routed(false, "POST", ENTITY, route).await?;
    let path = format!("/auth/saml/{}/login", encoded_idp(ENTITY));
    let result: Result<(), Err> = async {
        let watch = Watch::start(&env, &[]).await?;
        let response = request(env.login_addr(), method, &path, String::new(), &[]).await?;
        match method {
            "GET" => tracking::login(response, watch.started, ENTITY, &path, true, false)?,
            "HEAD" => tracking::head(response, watch.started, &path)?,
            _ => return Err("unexpected handoff method".into()),
        }
        watch.unchanged(&env).await
    }
    .await;
    env.close().await?;
    result
}

pub async fn login(kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let entity = if kind == "encoded" {
        "https://idp.idfed3.test/path"
    } else {
        ENTITY
    };
    let path = format!(
        "/auth/saml/{}/login",
        encoded_idp(if kind == "invalid-input" {
            "missing"
        } else {
            entity
        })
    );
    for outer in [false, true] {
        let binding = if kind == "post" { "POST" } else { "Redirect" };
        let env = flows::Env::configured(outer, binding, entity).await?;
        let foreign = if kind == "cross-tenant" {
            Some(setjoin_conformance::fixture::account(&env.c, "idfed3-foreign-public").await?)
        } else {
            None
        };
        let result = async {
            let cookie = if kind == "session" {
                format!("token={}", sp_session("https://auth.idfed3.test")?)
            } else if kind == "foreign-session" {
                format!("token={}", sp_session("https://foreign.idfed3.test")?)
            } else if kind == "invalid-session" {
                let token = sp_session("https://auth.idfed3.test")?;
                let p: Vec<_> = token.split('.').collect();
                let mut sig = URL_SAFE_NO_PAD.decode(p[2])?;
                sig[0] ^= 1;
                format!("token={}.{}.{}", p[0], p[1], URL_SAFE_NO_PAD.encode(sig))
            } else if let Some(foreign) = &foreign {
                format!(
                    "access_token={}",
                    access(&env.c, foreign.user, "aal2", "idfed3-public").await?
                )
            } else {
                String::new()
            };
            let headers = if cookie.is_empty() {
                Vec::new()
            } else {
                vec![("cookie", cookie.as_str())]
            };
            let owners = foreign.iter().collect::<Vec<_>>();
            let watch = Watch::start(&env, &owners).await?;
            let response = request(env.gw.addr, "GET", &path, String::new(), &headers).await?;
            match kind {
                "invalid-input" => verify(&path, response, not_found())?,
                "session" => verify(&path, response, tracking::session("GET", None))?,
                _ => tracking::login(
                    response,
                    watch.started,
                    entity,
                    &path,
                    kind == "post",
                    false,
                )?,
            }
            watch.unchanged(&env).await
        }
        .await;
        if let Some(foreign) = foreign {
            setjoin_conformance::fixture::remove(&env.c, &foreign).await?;
        }
        env.close().await?;
        result?;
    }
    Ok(())
}

fn wrong_method(allow: &str) -> Expected {
    (
        405,
        json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff","allow":allow}),
        json!("Method Not Allowed\n"),
    )
}

pub async fn route(group: &str, kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    // The mux and GET-link alias are gateway registrations only.
    let mounts: &[bool] = if matches!(group, "mux" | "alias") {
        &[true]
    } else {
        &[false, true]
    };
    for &outer in mounts {
        let env = flows::Env::start(outer).await?;
        let foreign = if kind == "cross-tenant" {
            Some(setjoin_conformance::fixture::account(&env.c, "idfed3-foreign-public").await?)
        } else {
            None
        };
        let result=async{
        let entity=if kind=="invalid-input"{"missing"}else{ENTITY};
        let (method,path)=match group {
            "acs"=>("POST",format!("/auth/saml/{entity}/acs")),
            "metadata"=>("GET",format!("/auth/saml/{entity}/metadata")),
            "alias"=>("GET",format!("/auth/saml/{entity}/link")),
            "mux"=>("PATCH",if kind=="invalid-input"{"/auth/saml/idfed3/missing".into()}else{flows::LOGIN.into()}),
            _=>return Err("unknown SAML route".into())
        };
        let xml=if kind=="wrapping"{"<Response xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\"><Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"idfed3-repeated\"/><Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"idfed3-repeated\"/></Response>"}else{"<Response xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"idfed3-response\"><Assertion xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"idfed3-repeated\"><Issuer>https://idp.idfed3.test</Issuer><Subject><NameID>actor@idfed3.test</NameID></Subject></Assertion></Response>"};
        let payload=if group=="acs" {format!("SAMLResponse={}",percent_encoding::utf8_percent_encode(&STANDARD.encode(xml),percent_encoding::NON_ALPHANUMERIC))}else{String::new()};
        let cookie=if let Some(f)=&foreign {format!("access_token={}",access(&env.c,f.user,"aal2","idfed3-public").await?)}else{String::new()};
        let mut headers=vec![("content-type","application/x-www-form-urlencoded")];if !cookie.is_empty(){headers.push(("cookie",cookie.as_str()));}
        let owners=foreign.iter().collect::<Vec<_>>();
        for _ in 0..if kind=="repeat"{2}else{1}{
            let watch=Watch::start(&env,&owners).await?;
            let reply=request(env.gw.addr,method,&path,payload.clone(),&headers).await?;
            let mut observed=watch.finish(&env).await?;
            let expected=match (group,kind){
                ("alias",_)=>wrong_method("POST"),
                (_,"invalid-input")=>not_found(),
                ("mux",_)=>wrong_method("GET, HEAD"),
                ("metadata",_)=>tracking::metadata()?,
                ("acs",_)=>{
                    observed.audit(&env,json!({"actor":null,"type":"saml_registration","target":34101,
                        "action":"saml.acs.idp_initiated_refused","ip":"127.0.0.1","before":null,"after":null,
                        "notes":"IdP-initiated SSO is not enabled"})).await?;
                    problem(401,&path,"SAML authentication failed")
                }
                _=>unreachable!()
            };
            verify(&path,reply,expected)?;
            observed.verify(&[])?;
        }
        Ok::<(),Err>(())
    }.await;
        if let Some(foreign) = foreign {
            setjoin_conformance::fixture::remove(&env.c, &foreign).await?;
        }
        env.close().await?;
        result?;
    }
    Ok(())
}
