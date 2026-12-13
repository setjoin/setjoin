//! Guest expiry and live participant removal using the worker pool.
use super::mutations::snapshot;
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use std::sync::{Arc, Mutex};
pub async fn run(kind: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("guests-worker") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let a = fixture::account(&c, "guests1-worker").await?;
    let b = fixture::account(&c, "guests1-foreign").await?;
    let (guest, _) = super::seed_guest(&c, &a).await?;
    let expiry = kind == "expiry";
    if expiry {
        c.execute(
            "UPDATE guest_accounts SET expires_at='2020-01-01T00:00:00Z' WHERE user_id=$1",
            &[&guest],
        )
        .await?;
    }
    let enabled: bool = c
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    c.execute(
        "UPDATE feature_toggles SET enabled=false WHERE key='feature.guest_accounts'",
        &[],
    )
    .await?;
    let intent = if expiry {
        0
    } else {
        c.query_one("INSERT INTO guest_live_eviction_intents(transition_id,guest_user_id,action,room_name,identity,transition_at,retry_until,next_attempt_at,attempt_count) VALUES(gen_random_uuid(),$1::bigint,'disable','11111111-1111-4111-8111-111111111111','u:'||($1::bigint)::text,now()-make_interval(secs=>$2::integer),now()+make_interval(secs=>$3::integer),now()-interval '1 second',$4) RETURNING id",&[&guest,&if kind=="early"{60}else{600},&if kind=="complete"{-1}else{3600},&if kind=="deadletter"{59}else{0}]).await?.get::<_,i64>(0)
    };
    let last: i64 = c
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);

    let result=async{
        let calls = Arc::new(Mutex::new(vec![]));
        let capture = calls.clone();
        let case = kind.to_owned();
        let endpoint=common::fake_upstream(move|r|{let capture=capture.clone();let case=case.clone();async move{
       use http_body_util::BodyExt;use base64::{engine::general_purpose::URL_SAFE_NO_PAD,Engine};use hmac::{Hmac,Mac};
       assert_eq!(r.method(),hyper::Method::POST);assert_eq!(r.uri().path(),"/twirp/livekit.RoomService/RemoveParticipant");assert_eq!(r.headers()["content-type"],"application/protobuf");
       let token=r.headers()["authorization"].to_str().unwrap().strip_prefix("Bearer ").unwrap();let parts=token.split('.').collect::<Vec<_>>();assert_eq!(parts.len(),3);let mut mac=Hmac::<sha2::Sha256>::new_from_slice(b"test-secret").unwrap();mac.update(format!("{}.{}",parts[0],parts[1]).as_bytes());mac.verify_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
       let claims:Value=serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();assert_eq!(claims["iss"],"test-key");assert_eq!(claims["exp"].as_i64().unwrap()-claims["iat"].as_i64().unwrap(),21600);assert_eq!(claims["iat"],claims["nbf"]);let now=jiff::Timestamp::now().as_second();assert!((claims["iat"].as_i64().unwrap()-now).abs()<5);
    let issued=&claims["iat"];
    assert_eq!(claims,json!({"iat":issued,"nbf":issued,"exp":issued.as_i64().unwrap()+21600,"iss":"test-key","video":{"room":"11111111-1111-4111-8111-111111111111","roomAdmin":true}}));
       let bytes=r.into_body().collect().await.unwrap().to_bytes();let mut rest=bytes.as_ref();let mut fields=vec![];while !rest.is_empty(){let tag=rest[0];let length=rest[1]as usize;let text=std::str::from_utf8(&rest[2..2+length]).unwrap().to_owned();fields.push((tag,text));rest=&rest[2+length..];}assert_eq!(fields.len(),2);assert_eq!(fields[0],(10,"11111111-1111-4111-8111-111111111111".into()));assert_eq!(fields[1],(18,format!("u:{guest}")));capture.lock().unwrap().push(guest);
       if matches!(case.as_str(),"failure"|"deadletter"){hyper::Response::builder().status(503).header("content-type","application/json").body(common::full("{\"code\":\"unavailable\",\"msg\":\"SFU unavailable\"}")).unwrap()}else if case=="absent"{hyper::Response::builder().status(404).header("content-type","application/json").body(common::full("{\"code\":\"not_found\",\"msg\":\"participant missing\"}")).unwrap()}else{hyper::Response::builder().header("content-type","application/protobuf").body(common::full("")).unwrap()}
      }}).await;

        let mut expected = json!(snapshot(&c, guest).await?);
        let peer = json!(snapshot(&c, b.user).await?);
        let mut revoked = db.listen("session_revoke").await?;
        let window = admin::Window::open(&db, &c).await?;
        {
            let worker = setjoin_worker_adapters::guest_worker::GuestLifecycle {
                pool: setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2)?
                    .with_audit_keys("22".repeat(32), String::new()),
                endpoint: Some(format!("http://{endpoint}")),
                key: "test-key".into(),
                secret: "test-secret".into(),
            };
            if expiry {
                worker.expire().await?
            } else {
                worker.drain(Some(guest)).await?
            }
        }

        let window = window.collect().await?;
        let after = json!(snapshot(&c, guest).await?);
        let mut audits = vec![];
        let mut notices = vec![];
        let mut removals = vec![];
        if expiry {
            let (entry, audit, payload) =
                super::revocation(&window, &after, guest, None, "guest.expire").await?;
            let expires = expected["guest_accounts"][0]["expires_at"].clone();
            let account = &mut expected["guest_accounts"][0];
            account["status"] = json!("expired");
            account["updated_at"] = window
                .timestamp(&after["guest_accounts"][0]["updated_at"])
                .await?;
            let updated = account["updated_at"].clone();
            expected["users"][0]["enabled"] = json!(false);
            expected["users"][0]["updated_at"] = updated;
            expected["session_revocations"] = json!([entry]);
            let mut event = admin::audit(0, "guest.expire", "user", guest);
            event["user_id"] = Value::Null;
            event["before_state"] = json!({"status":"active","expiresAt":expires});
            event["after_state"] = json!({"status":"expired","expiresAt":expires,"liveEvictionTargets":0,"sessionRevocationId":entry["id"],"system":true});
            audits.extend([audit, event]);
            notices.push(payload);
        } else {
            removals.push(guest);
            let row = &mut expected["guest_live_eviction_intents"][0];
            if row["id"] != intent {
                return Err("eviction intent missing".into());
            }
            let finished = &after["guest_live_eviction_intents"][0];
            row["last_attempt_at"] = window.timestamp(&finished["last_attempt_at"]).await?;
            row["attempt_count"] = json!(if kind == "deadletter" { 60 } else { 1 });
            if matches!(kind, "failure" | "deadletter") {
                row["last_error"] = json!("twirp error unavailable: SFU unavailable");
            }
            let next = match kind {
                "complete" => {
                    row["completed_at"] = window.timestamp(&finished["completed_at"]).await?;
                    row["completed_at"].clone()
                }
                "deadletter" => json!("infinity"),
                _ => {
                    let delay = match kind {
                        "early" => 10,
                        "failure" => 1,
                        "absent" => 60,
                        _ => return Err("unknown guest tick".into()),
                    };
                    if !c.query_one("SELECT next_attempt_at-make_interval(secs=>$2::integer) BETWEEN last_attempt_at AND clock_timestamp() FROM guest_live_eviction_intents WHERE id=$1",&[&intent,&delay]).await?.get::<_,bool>(0){return Err("failed retry delay".into());}
                    finished["next_attempt_at"].clone()
                }
            };
            row["next_attempt_at"] = next;
        }
        let messages = revoked
            .drain(&c)
            .await?
            .iter()
            .map(|s| serde_json::from_str::<Value>(s))
            .collect::<Result<Vec<_>, _>>()?;
        check::same("session messages", &json!(notices), &json!(messages))?;
        check::same(
            "participant removals",
            &json!(removals),
            &json!(*calls.lock().unwrap()),
        )?;
        check::same("guest expiry and eviction", &expected, &after)?;
        check::same(
            "foreign account",
            &peer,
            &json!(snapshot(&c, b.user).await?),
        )?;
        window.verify(&audits, &[])?;
        Ok::<_, BoxError>(())
 }.await;
    c.batch_execute("BEGIN;SET LOCAL session_replication_role=replica")
        .await?;
    c.execute("DELETE FROM admin_audit_log WHERE id>$1", &[&last])
        .await?;
    c.batch_execute("COMMIT").await?;
    c.execute("DELETE FROM users WHERE id=$1", &[&guest])
        .await?;
    c.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
        &[&enabled],
    )
    .await?;
    common::remove_blob_account(&c, &b).await?;
    common::remove_blob_account(&c, &a).await?;
    result
}
