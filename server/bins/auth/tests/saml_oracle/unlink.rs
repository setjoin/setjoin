//! Check the durable effects of removing an identity, including the first
//! successful command in a retry case and preservation of the other owner.
use crate::saml::*;
use common::http::{digest, fresh_id, timestamp};
use observation::Observed;

pub async fn run(kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    for outer in [false, true] {
        let mut env = links::Env::start(outer).await?;
        let result=async {
        // Additional live first-party anchors and source grants make the owned
        // revocation and foreign preservation observable at the effect seam.
        for (user,link,label) in [(env.a.user,env.link,"actor"),(env.b.user,env.foreign_link,"foreign")] {
            env.base.c.execute("INSERT INTO oauth_tokens(user_id,token_hash,token_type,expires_at) VALUES($1,digest($2,'sha256'),'refresh',now()+interval '1 hour')",&[&user,&format!("idfed3-{label}-refresh")]).await?;
            env.base.c.execute("INSERT INTO identity_entitlement_grants(user_id,target_kind,target_id,entitlement_kind,entitlement_id,provenance_kind,source_id,link_id,source_object) SELECT $1,'person',$1,'admin_role_group',8,'source',source_id,id,'IDFED3 source grant' FROM user_identity_links WHERE id=$2 AND user_id=$1",&[&user,&link]).await?;
            if kind=="realtime"{
                let session=if user==env.a.user{"gofree-idfed3-session-a"}else{"gofree-idfed3-session-b"};
                env.base.c.execute("INSERT INTO ws_subscriptions(connection_id,session_id,user_id) VALUES($1,$2,$3)",
                    &[&format!("idfed3-{label}"),&session,&user]).await?;
                env.base.c.execute("INSERT INTO identity_media_admissions(user_id,room_name,identity,expires_at)
                    VALUES($1,'idfed3-meeting','u:'||$1::bigint::text,statement_timestamp()+interval '1 minute')",&[&user]).await?;
            }
        }
        if kind=="repeat"{
            unlink(&env,"success").await?;
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            env.token=flows::access_age(&env.base.c,env.a.user,"aal2","gofree-idfed3-retry",0).await?;
            use sha2::{Digest,Sha256};
            env.base.c.execute("INSERT INTO sessions(id,user_id,token_hash,expires_at,auth_method) VALUES('gofree-idfed3-retry',$1,$2,now()+interval '1 hour','totp')",&[&env.a.user,&Sha256::digest(env.token.as_bytes()).to_vec()]).await?;
        }
        unlink(&env,kind).await
        }.await;
        env.close().await?;
        result?;
    }
    Ok(())
}

async fn unlink(env: &links::Env, kind: &str) -> Result<(), Err> {
    let id = if kind == "cross-tenant" {
        env.foreign_link.to_string()
    } else if kind == "invalid-input" {
        "not-an-id".into()
    } else {
        env.link.to_string()
    };
    let path = format!("/auth/identity-links/{id}");
    let token = if kind == "invalid-owner" {
        let exec =
            setjoin_pg::AppPool::from_dsn(&std::env::var("DB_APP_DSN")?, 4).map_err(|e| e.0)?;
        let keys = setjoin_authz::signing_keys::KeySet::load(
            &exec,
            flows::fixture()["secret"].as_str().unwrap().as_bytes(),
            setjoin_config_secret::CryptoProfile::Standard,
        )
        .await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        keys.sign(&json!({"uid":0,"email":"invalid-owner@idfed3.test","typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-60,"nbf":now-60,"exp":now+3600,"jti":"gofree-idfed3-invalid-owner","fam":"idfed3-family","acr":"aal2","amr":["pwd","otp"]}).to_string())?
    } else if kind == "aal1" {
        flows::access(&env.base.c, env.a.user, "aal1", "gofree-idfed3-session-a").await?
    } else {
        env.token.clone()
    };
    let cookie = format!("access_token={token}");
    let mut headers = if kind == "no-session" {
        Vec::new()
    } else {
        vec![("cookie", cookie.as_str())]
    };
    if kind == "csrf" {
        headers.push(("origin", "https://foreign.idfed3.test"));
        headers.push(("sec-fetch-site", "cross-site"));
    }
    let valid = r#"{"reason":"IDFED3 unlink"}"#;
    let payload = match kind {
        "malformed" => "{bad".into(),
        "empty-reason" => r#"{"reason":""}"#.into(),
        "oversized" => json!({"reason":"x".repeat(17 << 10)}).to_string(),
        "trailing-large" => format!(r#"{{"ReAsOn":"IDFED3 unlink"}}{}"#, "x".repeat(20 << 10)),
        "extra-field" => r#"{"reason":"IDFED3 unlink","ignored":true}"#.into(),
        "duplicate-reason" => r#"{"reason":"IDFED3 unlink","re\u0061son":"other"}"#.into(),
        "trailing-value" => format!("{valid} {{}}"),
        "at-limit" => format!("{valid:<16384}"),
        "past-limit" => format!("{valid:<16385}"),
        _ => valid.into(),
    };
    let watch = env.watch().await?;
    let reply = request(env.base.gw.addr, "DELETE", &path, payload, &headers).await?;
    let mut observed = watch.finish(&env.base).await?;
    let mut notices = vec![];
    let expected = match kind {
        "cross-tenant" => {
            let (status, headers, mut body) = problem(409, &path, "conflict");
            body["type"] = json!("https://setjoin.com/problems/reducer/bz234");
            body["remediation"] = json!("Refresh current state, resolve the conflict, and retry.");
            body["code"] = json!("BZ234");
            body["retryable"] = json!(false);
            (status, headers, body)
        }
        "invalid-input" | "malformed" | "empty-reason" | "oversized" | "trailing-large"
        | "extra-field" | "duplicate-reason" | "trailing-value" | "past-limit" => {
            problem(400, "", "invalid identity unlink")
        }
        "no-session" | "invalid-owner" => common::factors::unauthorized(),
        "aal1" => problem(403, "", "fresh AAL2 step-up is required"),
        "csrf" => {
            let (headers, body) = common::http::csrf(env.base.outer);
            (403, headers, body)
        }
        "success" | "realtime" | "repeat" | "at-limit" => {
            let mut body =
                json!({"unlinked":true,"replayed":kind=="repeat","linkId":env.link.to_string()});
            if kind != "repeat" {
                let response: Value = serde_json::from_str(&reply.2)?;
                let event = uuid::Uuid::parse_str(
                    response["evictionEventId"]
                        .as_str()
                        .ok_or("no eviction event")?,
                )?;
                if event.get_version_num() != 4 {
                    return Err("unexpected eviction ID".into());
                }
                body["sessionsRevoked"] = json!(true);
                body["evictionEventId"] = json!(event.to_string());
                notices = detach(env, &mut observed).await?;
                if kind == "realtime" {
                    eviction(env, &mut observed, event)?;
                }
            }
            (200, json!({"content-type":"application/json"}), body)
        }
        _ => return Err("unknown SAML unlink case".into()),
    };
    verify(&path, reply, expected)?;
    observed.verify(&notices)
}

async fn detach(env: &links::Env, x: &mut Observed) -> Result<Vec<Value>, Err> {
    let user = env.a.user;
    let id = json!(user);
    let link_id = json!(env.link);
    let row = x.after["links"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == link_id)
        .ok_or("lost detached link")?;
    let time = &row["detached_at"];
    timestamp(time, x.started)?;
    let link = check::row_mut(&mut x.wanted["links"], "id", &link_id)?;
    let generation = link["generation"].as_i64().ok_or("missing generation")? + 1;
    link["generation"] = json!(generation);
    link["state"] = json!("detached");
    link["detached_at"] = time.clone();
    link["updated_at"] = time.clone();
    link["detached_by"] = id.clone();
    link["detached_reason"] = json!("IDFED3 unlink");
    let source = link["source_id"].clone();

    let owner = check::row_mut(&mut x.wanted["users"], "id", &id)?;
    owner["saml_name_id"] = Value::Null;
    owner["saml_idp_entity_id"] = Value::Null;
    owner["updated_at"] = time.clone();
    let entitlement = check::row_mut(&mut x.wanted["entitlements"], "link_id", &link_id)?;
    entitlement["revoked_at"] = time.clone();
    entitlement["updated_at"] = time.clone();
    let refresh = check::row_mut(&mut x.wanted["oauth"], "user_id", &id)?;
    refresh["revoked_at"] = time.clone();
    refresh["revoked_by"] = id.clone();
    for key in ["sessions", "ws"] {
        x.wanted[key]
            .as_array_mut()
            .unwrap()
            .retain(|row| row["user_id"] != id);
    }

    let events = x.wanted["events"].as_array_mut().unwrap();
    let event = &x.after["events"][events.len()];
    let event_id = fresh_id(event, events.last())?;
    timestamp(&event["occurred_at"], x.started)?;
    uuid::Uuid::parse_str(
        event["correlation_id"]
            .as_str()
            .ok_or("missing event correlation")?,
    )?;
    let hash = digest(&format!("{}:{generation}", env.link));
    events.push(json!({"id":event_id,"occurred_at":event["occurred_at"],"actor_user_id":user,"user_id":user,"source_id":source,
        "link_id":env.link,"transition_id":null,"action":"auth_unlinked","reason":"IDFED3 unlink","correlation_id":event["correlation_id"],
        "before_digest":null,"after_digest":format!("\\x{hash}"),"metadata":{"kind":"saml"}}));

    let rows = x.wanted["revocations"].as_array_mut().unwrap();
    let r = &x.after["revocations"][rows.len()];
    let revocation = fresh_id(r, rows.last())?;
    timestamp(&r["not_before"], x.started)?;
    let expiry = r["expires_at"]
        .as_str()
        .ok_or("missing expiry")?
        .parse::<jiff::Timestamp>()?;
    if expiry
        != timestamp(time, x.started)?.checked_add(jiff::SignedDuration::from_secs(31 * 86400))?
    {
        return Err("incorrect session revocation retention".into());
    }
    rows.push(json!({"id":revocation,"user_id":user,"scope":"all","jti":null,"family_id":null,"reason":"identity_auth_unlink",
        "created_by":user,"created_at":r["not_before"],"not_before":r["not_before"],"expires_at":r["expires_at"]}));
    let payload = json!({"user_id":user,"scope":"all","jti":null,"family_id":null,"not_before":r["not_before"],"expires_at":r["expires_at"]});
    let notices = vec![
        json!(["session_revoke", payload]),
        json!(["identity_link",{"userId":user.to_string(),"action":"unlinked"}]),
        json!([format!("token_revoked:{user}"),{"token_type":"refresh","revoked_at":time}]),
    ];
    x.audit(
        &env.base,
        json!({"actor":user,"target":user,"type":"user","action":"revoke_user_sessions",
        "before":null,"after":payload,"ip":null,"notes":null}),
    )
    .await?;
    Ok(notices)
}

fn eviction(env: &links::Env, x: &mut Observed, event: uuid::Uuid) -> Result<(), Err> {
    let row = &x.after["evictions"][0];
    let id = fresh_id(row, None)?;
    let user = env.a.user;
    let time = &check::row_mut(&mut x.wanted["links"], "id", &json!(env.link))?["detached_at"];
    let expected = timestamp(time, x.started)?.checked_add(jiff::SignedDuration::from_secs(300))?;
    let expiry = row["retry_until"]
        .as_str()
        .ok_or("missing retry deadline")?
        .parse::<jiff::Timestamp>()?;
    if expiry != expected {
        return Err("incorrect eviction retry deadline".into());
    }
    x.wanted["evictions"] = json!([{"id":id,"event_id":event.to_string(),"user_id":user,"reason":"identity_auth_unlink",
        "room_name":"idfed3-meeting","identity":format!("u:{user}"),"transition_at":time,"retry_until":row["retry_until"],
        "attempt_count":0,"next_attempt_at":time,"last_attempt_at":null,"last_error":null,"completed_at":null}]);
    Ok(())
}
