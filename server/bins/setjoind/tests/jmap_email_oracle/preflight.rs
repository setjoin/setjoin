//! Exercise the production mounts with real refresh generations under setjoin_app.
use super::{cases, common, storage, BoxError, Db, Fx, SERIAL};
use futures_util::{FutureExt, SinkExt, StreamExt};
use http_body_util::BodyExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_authz::policy_gate::PolicyGate;
use setjoin_http_adapters::http_gate::{GatewayGuestAllowlist, PolicyGateHttpAdapter};
use setjoin_http_adapters::jmap::{JmapCommands, JmapServices};
use setjoin_worker_adapters::blob_store::S3Store;
use setjoind::{jmap_admission_hook, RouteTable};
use std::{net::SocketAddr, panic::AssertUnwindSafe, sync::Arc};
use tokio_postgres::Client;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Error, Message};

const ECHO: &str = r#"{"@type":"Request","id":"r","using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{},"a"]]}"#;

async fn http(
    addr: SocketAddr,
    token: &str,
    method: &str,
    path: &str,
    body: &str,
    status: u16,
) -> Result<Value, BoxError> {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "mail.test")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(common::full(body.to_owned()))?;
    let response = common::send(addr, request).await;
    assert_eq!(response.status().as_u16(), status, "{method} {path}");
    let bytes = response.into_body().collect().await?.to_bytes();
    if method == "HEAD" {
        assert!(bytes.is_empty());
        return Ok(Value::Null);
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    if status == 403 {
        assert_eq!(
            value["type"], "urn:ietf:params:jmap:error:forbidden",
            "{path}"
        );
    }
    Ok(value)
}

fn upgrade(addr: SocketAddr, token: &str) -> Result<Request<()>, BoxError> {
    let mut request = format!("ws://{addr}/jmap/ws").into_client_request()?;
    request
        .headers_mut()
        .insert("cookie", format!("access_token={token}").parse()?);
    Ok(request)
}

async fn denied(addr: SocketAddr, token: &str, fx: &Fx) -> Result<(), BoxError> {
    let message = fx.a.inbox_only;
    let upload = format!("/jmap/upload/{}", fx.a.mailbox);
    let download = format!("/jmap/download/{}/{}/file", fx.a.mailbox, cases::OWN_BLOB);
    for (method, path) in [
        ("POST", "/jmap"),
        ("POST", &upload),
        ("GET", &download),
        ("HEAD", &download),
        ("POST", "/api/mail/attachment-transfer-token"),
    ] {
        http(addr, token, method, path, "", 403).await?;
    }
    for (method, action) in [
        ("POST", "undo"),
        ("POST", "recall"),
        ("POST", "focus"),
        ("POST", "unsubscribe"),
        ("GET", "download"),
        ("GET", "attachments.zip"),
    ] {
        let path = format!("/api/messages/{message}/{action}");
        http(addr, token, method, &path, "", 403).await?;
    }
    let result = tokio_tungstenite::connect_async(upgrade(addr, token)?).await;
    assert!(matches!(result, Err(Error::Http(reply)) if reply.status() == 403));
    Ok(())
}

async fn exercise(db: &Db, owner: &Client, fx: &Fx) -> Result<(), BoxError> {
    let a = &fx.a;
    let foreign = fx.f.as_ref().unwrap();
    let storage = storage::Storage::start().await;
    storage.put(cases::OWN_BLOB, storage::BODY);
    storage.put(cases::FOREIGN_BLOB, storage::FOREIGN);
    let exec = common::patient_exec(db.app_dsn(), 4)?;
    let worker = common::patient_worker(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 4)?;
    let mut services = JmapServices::new(worker.clone(), "mail.test".into(), 1 << 20);
    services.store = Some(Arc::new(S3Store::new(
        &format!("http://{}", storage.addr),
        "mailblobs",
        "test-access",
        "test-secret",
    )?));
    let tx_factory = common::tx_factory_with(&exec, &worker);
    let keys = Arc::new(common::recovery_keys());
    let denylist = common::loaded_denylist(db).await?;
    let gate = Arc::new(
        PolicyGate::from_tx_factory(tx_factory.clone(), keys.clone(), "mailserver")
            .with_denylist(denylist.clone())
            .with_guest_allowlist(Arc::new(GatewayGuestAllowlist)),
    );
    gate.engine().initialize().await;
    let commands = Arc::new(JmapCommands {
        tx_factory,
        exec,
        worker: Some(worker.clone()),
        services: Some(Arc::new(services)),
        keys,
        issuer: "mailserver".into(),
        denylist: Some(denylist),
    });
    let ws = jmap_admission_hook::websocket_route(commands.clone(), db.direct.clone())
        .with_policy_gate(gate.clone())
        .with_worker(worker)
        .without_sync_hub();
    let routes = RouteTable::default()
        .with_policy_gate(PolicyGateHttpAdapter::new(gate))
        .with(ws)
        .with(jmap_admission_hook::route(commands));
    let addr = common::gateway("127.0.0.1:1".parse()?, "", routes).await;
    let issue = |claims| common::recovery_token_with(a.user, claims);
    let row = owner.query_one(
        "INSERT INTO oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
         VALUES ($1, 'refresh', sha256(uuid_send(gen_random_uuid())), gen_random_uuid(), now()+interval '1 hour')
         RETURNING family_id::text, left(encode(sha256(token_hash),'hex'),32)",
        &[&a.user],
    ).await?;
    let family: String = row.get(0);
    let token = issue(json!({"fam":family, "jti":row.get::<_, String>(1)}));
    assert_eq!(
        http(addr, &token, "POST", "/jmap", ECHO, 200).await?["methodResponses"][0][0],
        "Core/echo"
    );
    assert_eq!(
        http(addr, &token, "POST", "/jmap", "{", 400).await?["type"],
        "urn:ietf:params:jmap:error:notJSON"
    );
    for claims in [
        json!({"fam":""}),
        json!({"fam":"opaque"}),
        json!({"fam":"opaque","act":foreign.user}),
        json!({"fam":family,"jti":"wrong"}),
    ] {
        http(addr, &issue(claims), "POST", "/jmap", ECHO, 403).await?;
    }
    let impersonated = issue(json!({"fam":"", "act":foreign.user}));
    let mut batch = json!({
        "using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
        "methodCalls":[["Core/echo",{},"a"],["Email/query",{"accountId":a.mailbox.to_string(),"filter":{"inMailbox":a.inbox.to_string()},"limit":10},"b"]]
    });
    let reply = http(
        addr,
        &impersonated,
        "POST",
        "/jmap",
        &batch.to_string(),
        200,
    )
    .await?;
    assert_eq!(reply["methodResponses"][1][0], "Email/query");
    batch["methodCalls"]
        .as_array_mut()
        .unwrap()
        .push(json!(["Email/set", {}, "c"]));
    http(
        addr,
        &impersonated,
        "POST",
        "/jmap",
        &batch.to_string(),
        403,
    )
    .await?;
    let upload = format!("/jmap/upload/{}", a.mailbox);
    let body = std::str::from_utf8(storage::UPLOAD)?;
    http(addr, &impersonated, "POST", &upload, body, 403).await?;
    let result = http(addr, &token, "POST", &upload, body, 201).await?;
    assert_eq!(result["blobId"], cases::UPLOAD_BLOB);
    storage.verify(&cases::spec("jmap-upload"))?;
    let download = format!("/jmap/download/{}/{}/file", a.mailbox, cases::OWN_BLOB);
    http(addr, &token, "HEAD", &download, "", 200).await?;
    let focus = format!("/api/messages/{}/focus", a.inbox_only);
    http(addr, &impersonated, "POST", &focus, "{", 403).await?;
    http(addr, &token, "POST", &focus, "{", 400).await?;

    let (mut socket, _) = tokio_tungstenite::connect_async(upgrade(addr, &token)?).await?;
    for rotated in [false, true] {
        if rotated {
            assert_eq!(owner.execute(
                "UPDATE oauth_tokens SET rotated_at=now() WHERE user_id=$1 AND family_id=$2::text::uuid",
                &[&a.user, &family],
            ).await?, 1);
        }
        socket.send(Message::Text(ECHO.into())).await?;
        let reply = loop {
            match socket.next().await.ok_or("socket closed")?? {
                Message::Ping(_) => socket.flush().await?,
                Message::Text(text) => break serde_json::from_str::<Value>(&text)?,
                _ => return Err("unexpected WebSocket frame".into()),
            }
        };
        assert_eq!(reply["requestId"], "r");
        if rotated {
            assert_eq!(reply["status"], 403);
        } else {
            assert_eq!(reply["methodResponses"][0][0], "Core/echo");
        }
    }
    socket.close(None).await?;
    denied(addr, &token, fx).await?;
    // A fresh generation in the same family must not revive the first JTI.
    let next = owner.query_one(
        "INSERT INTO oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
         VALUES ($1, 'refresh', sha256(uuid_send(gen_random_uuid())), $2::text::uuid, now()+interval '1 hour')
         RETURNING id, left(encode(sha256(token_hash),'hex'),32)",
        &[&a.user, &family],
    ).await?;
    http(addr, &token, "POST", "/jmap", ECHO, 403).await?;
    let token = issue(json!({"fam":family, "jti":next.get::<_, String>(1)}));
    http(addr, &token, "POST", "/jmap", ECHO, 200).await?;
    assert_eq!(
        owner
            .execute(
                "UPDATE mailboxes SET domain_id=$3 WHERE id=$1 AND user_id=$2",
                &[&a.mailbox, &a.user, &foreign.domain],
            )
            .await?,
        1
    );
    denied(addr, &token, fx).await?;
    owner
        .execute(
            "UPDATE mailboxes SET domain_id=$3 WHERE id=$1 AND user_id=$2",
            &[&a.mailbox, &a.user, &a.domain],
        )
        .await?;
    http(addr, &token, "POST", "/jmap", ECHO, 200).await?;
    assert_eq!(
        owner
            .execute(
                "UPDATE oauth_tokens SET revoked_at=now() WHERE user_id=$1 AND id=$2",
                &[&a.user, &next.get::<_, i64>(0)],
            )
            .await?,
        1
    );
    http(addr, &token, "POST", "/jmap", ECHO, 403).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mounted_jmap_preflight_pg17() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("mounted-jmap-preflight").ok_or("database required")?;
    let owner = db.connect().await?;
    let spec = cases::spec("jmap-download-cross-tenant");
    let mut fx = cases::fixture(&owner, &spec).await?;
    let outcome = AssertUnwindSafe(async {
        cases::seed(&owner, &mut fx, spec.seed).await?;
        common::within(exercise(&db, &owner, &fx)).await
    })
    .catch_unwind()
    .await;
    cases::remove(&owner, &fx).await?;
    outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}
