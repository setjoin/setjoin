//! Public WebSocket lifetime behavior with the existing connection fixtures.
//! Advance Tokio's interval clock while keeping real wall-clock expiry.
use super::{mail, push, Failure, Socket, REQUEST_ID};
use crate::common::{self, BoxError};
use futures_util::{FutureExt, SinkExt, StreamExt};
use push::ready;
use serde_json::json;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::{
    jmap::{push::WebSocketRoute, JmapCommands},
    TrustedProxies,
};
use setjoind::{Config, Gateway, RouteTable};
use std::{sync::Arc, time::Duration};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest, error::ProtocolError, Error as WsError, Message,
};
struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn connect(address: std::net::SocketAddr, token: &str) -> Result<Socket, BoxError> {
    let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
    request
        .headers_mut()
        .insert("cookie", format!("access_token={token}").parse()?);

    let (socket, reply) = tokio_tungstenite::connect_async(request).await?;
    push::upgrade(&reply)?;
    Ok(socket)
}

async fn ready_or_close(socket: &mut Socket) -> Result<bool, BoxError> {
    let _ = socket
        .send(Message::Text(r#"{"@type":"ready"}"#.into()))
        .await;
    loop {
        match tokio::time::timeout(Duration::from_secs(10), socket.next())
            .await?
            .ok_or("socket lost before policy close")??
        {
            Message::Ping(_) => {
                let _ = socket.flush().await;
            }
            Message::Text(text) => {
                check::same(
                    "before policy close",
                    &push::unsupported(),
                    &serde_json::from_str(&text)?,
                )?;
                return Ok(false);
            }
            Message::Close(Some(frame))
                if u16::from(frame.code) == 1008 && frame.reason == "authorization changed" =>
            {
                return Ok(true)
            }
            _ => return Err("expected an open socket or policy close".into()),
        }
    }
}

#[derive(Clone, Copy)]
enum Terminal {
    Revoked,
    Idle,
    TooLarge,
    Device,
}

/// Revocation notice delivery is best-effort. An abrupt end is permitted
/// only on paths that tear down the transport without a policy close.
async fn terminal(socket: &mut Socket, expected: Terminal) -> Result<(), BoxError> {
    let mut notice = false;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Ping(_))) => {
                    let _ = socket.flush().await;
                }
                Some(Ok(Message::Text(text)))
                    if matches!(expected, Terminal::Revoked) && !notice =>
                {
                    check::same(
                        "revocation",
                        &json!({"@type":"SessionRevoked"}),
                        &serde_json::from_str(&text)?,
                    )?;
                    notice = true;
                }
                Some(Ok(Message::Close(frame))) => {
                    match expected {
                        Terminal::Device | Terminal::TooLarge => {
                            let frame = frame.ok_or("missing close code")?;
                            let (code, reason) = if matches!(expected, Terminal::Device) {
                                (1008, "device access revoked")
                            } else {
                                (1009, "")
                            };
                            if u16::from(frame.code) != code || frame.reason != reason {
                                return Err(
                                    format!("expected close {code} with matching reason").into()
                                );
                            }
                        }
                        Terminal::Idle | Terminal::Revoked => (),
                    }
                    return Ok::<(), BoxError>(());
                }
                None
                | Some(Err(
                    WsError::ConnectionClosed
                    | WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake),
                )) if !matches!(expected, Terminal::Device) => return Ok(()),
                Some(Err(WsError::Io(error)))
                    if !matches!(expected, Terminal::Device)
                        && matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::BrokenPipe
                        ) =>
                {
                    return Ok(())
                }
                _ => return Err("unexpected terminal frame".into()),
            }
        }
    })
    .await?
}

async fn advance(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

async fn periodic_policy_close(socket: &mut Socket, mut elapsed: u64) -> Result<(), BoxError> {
    // Straddle the allowed 240-360 second revalidation interval without going idle.
    for delta in [50, 50, 50, 50, 20, 45, 45, 45, 45] {
        advance(delta).await;
        elapsed += delta;
        if elapsed < 235 {
            ready(socket).await?;
        } else if ready_or_close(socket).await? {
            return Ok(());
        }
    }
    Err("WebSocket missed periodic revalidation".into())
}

async fn capacity(
    address: std::net::SocketAddr,
    token: &str,
    first: Socket,
) -> Result<(), BoxError> {
    let (stop, receive) = tokio::sync::watch::channel(false);
    let mut clients = tokio::task::JoinSet::new();
    let mut initial = Some(first);
    for _ in 0..1000 {
        let mut client = if let Some(socket) = initial.take() {
            socket
        } else {
            let mut socket = connect(address, token).await?;
            ready(&mut socket).await?;
            socket
        };
        let mut receive = receive.clone();
        clients.spawn(async move {
            loop {
                tokio::select! {
                    _=receive.changed()=>{client.close(None).await?;return Ok::<(),BoxError>(());},
                    message=client.next()=>match message{
                        Some(Ok(Message::Ping(_)))=>client.flush().await?,
                        _=>return Err("capacity test lost a registered socket".into()),
                    },
                }
            }
        });
    }
    let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
    request
        .headers_mut()
        .insert("cookie", format!("access_token={token}").parse()?);
    request
        .headers_mut()
        .insert("x-request-id", REQUEST_ID.parse()?);
    let denied = tokio_tungstenite::connect_async(request).await;
    stop.send(true)?;
    while let Some(result) = clients.join_next().await {
        result??;
    }
    let Err(WsError::Http(response)) = denied else {
        return Err("expected rejection of connection 1001".into());
    };
    Failure::Plain(503, "too many connections\n").check(
        response.status().as_u16(),
        response.headers(),
        response.body().as_deref().unwrap_or_default(),
    )
}

pub async fn run(case: &str) -> Result<(), BoxError> {
    let _serial = super::SERIAL.lock().await;
    let db = Db::for_case(case).ok_or("JMAP lifetime tests require a database")?;
    let owner = db.connect().await?;
    let a = if case == "guest-no-mailbox" {
        super::mailboxless_fixture(&owner).await?
    } else {
        fixture::account(&owner, "jmap4-lifetime").await?
    };
    let b = fixture::account(&owner, "jmap4-lifetime-foreign").await?;
    let keys = vec![
        "feature.chat".to_owned(),
        "feature.guest_accounts".to_owned(),
        "feature.device_trust_enforcement".to_owned(),
    ];
    let saved: Vec<(String, bool)> = owner
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key=ANY($1)",
            &[&keys],
        )
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    let result = std::panic::AssertUnwindSafe(async {
        owner.execute("UPDATE feature_toggles SET enabled=(key='feature.chat') WHERE key=ANY($1)", &[&keys]).await?;
        if case.starts_with("guest-") {
            owner.execute("INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,'guest@test','inviter@test',$2,'active')", &[&a.user, &a.domain]).await?;
            owner.execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.guest_accounts'", &[]).await?;
        }
        if case == "device" {
            use sha2::Digest;
            let fingerprint = sha2::Sha256::digest(b"jmap4-device").to_vec();
            owner.execute("INSERT INTO user_devices(user_id,device_name,platform,fingerprint_hash,wipe_requested) VALUES($1,'JMAP4','web',$2,true)", &[&a.user, &fingerprint]).await?;
            owner.execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.device_trust_enforcement'", &[]).await?;
        }

        let routes = {
            let denylist = common::loaded_denylist(&db).await?;
            let commands = Arc::new({
                let __tx_app = common::patient_exec(db.app.as_deref().ok_or("DB_APP_DSN required")?, 4)?;
                let __tx_worker = Some(common::patient_worker(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 4)?);
                JmapCommands {
                    tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                    services: None,
                    worker: __tx_worker,
                    exec: __tx_app,
                    keys: common::recovery_keys(),
                    issuer: "mailserver".into(),
                    denylist: Some(denylist),
                }
            });
            let mut ws = WebSocketRoute::new(commands, db.direct.clone());
            ws.production = case.starts_with("prod-");
            ws.allowed_host = if ws.production {
                "mail.test".into()
            } else {
                String::new()
            };
            ws = ws.with_worker(setjoin_pg::WorkerPool::from_dsn(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 2).map_err(|e| e.0)?);
            RouteTable::default().with(ws)
        };
        crate::common::assert_native_route(18, "GET", "/jmap/ws");
        crate::common::assert_native_route(12, "GET", "/chat/presence");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(30),
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let _server = Server(tokio::spawn(gateway.serve(listener)));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let extra = match case {
            "device" => json!({"device":{"id":"jmap4-device"}}),
            "expiry" => json!({"exp":now+10}),
            _ => json!({}),
        };
        let token = common::recovery_token_with(a.user, extra);
        let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
        request.headers_mut().insert("cookie", format!("access_token={token}").parse()?);
        if case == "bad-key" {
            request.headers_mut().insert("sec-websocket-key", "invalid".parse()?);
        }
        if case == "prod-pin" {
            request.headers_mut().insert("origin", "https://mail.test".parse()?);
        }

        let mut scope = mail::scope(&a, &b);
        scope.include("users", "id=ANY($2)");
        scope.include("rust_operation_receipts", "family='jmap'");
        let watch = scope.watch(&db, &owner, &mail::channels(&a, &b)).await?;
        let rejection = match case {
            "guest-no-mailbox" => Some(Failure::Plain(403, "no primary mailbox\n")),
            "prod-empty" => Some(Failure::Plain(403, "origin not allowed\n")),
            "bad-key" => Some(Failure::Version),
            _ => None,
        };
        request.headers_mut().insert("x-request-id", REQUEST_ID.parse()?);
        match (rejection, tokio_tungstenite::connect_async(request).await) {
            (Some(failure), Err(WsError::Http(response))) => {
                failure.check(response.status().as_u16(), response.headers(), response.body().as_deref().unwrap_or_default())?;
            }
            (None, Ok((mut socket, reply))) => {
                push::upgrade(&reply)?;
                if case != "device" {
                    ready(&mut socket).await?;
                }
                match case {
                    "device" => {
                        let _ = socket.send(Message::Text(r#"{"@type":"ready"}"#.into())).await;
                        terminal(&mut socket, Terminal::Device).await?;
                    }
                    "guest-topology" => {
                        let request = json!({
                            "@type":"Request","id":"guest",
                            "using":["urn:ietf:params:jmap:mail"],
                            "methodCalls":[["Email/get",{"accountId":a.mailbox.to_string()},"mail"]]
                        });
                        socket.send(Message::Text(request.to_string().into())).await?;
                        let reply: serde_json::Value = serde_json::from_str(&push::text(&mut socket).await?)?;
                        assert_eq!(reply["methodResponses"][0][0], "error");
                        assert_eq!(reply["methodResponses"][0][1]["type"], "urn:ietf:params:jmap:error:forbidden");
                        owner.query("SELECT pg_notify($1,$2)", &[&format!("tag:{}", a.mailbox), &r#"{"type":"capsChanged"}"#]).await?;
                        owner.query("SELECT pg_notify($1,$2)", &[&format!("chat:{}", a.user), &r#"{"secret":"denied"}"#]).await?;
                        let quiet = tokio::time::timeout(Duration::from_millis(500), socket.next()).await.is_err();

                        if !quiet {
                            return Err("unexpected guest channel event".into());
                        }
                        ready(&mut socket).await?;
                    }
                    c if c.starts_with("revoke-") => {
                        let scope = &c[7..];
                        let second_user = if scope == "all" {
                            b.user
                        } else {
                            a.user
                        };
                        let mut other = connect(address, &common::recovery_token_with(second_user, json!({"jti":"untargeted","fam":"untargeted"}))).await?;
                        ready(&mut other).await?;
                        let bait = json!({"user_id":b.user,"scope":"jti","jti":"blobs1-test"}).to_string();
                        owner.query("SELECT pg_notify('session_revoke',$1)", &[&bait]).await?;
                        ready(&mut socket).await?;
                        let jti = (scope == "jti").then_some("blobs1-test");
                        let family = (scope == "family").then_some("blobs1-test");
                        owner.execute("INSERT INTO session_revocations(user_id,scope,reason,jti,family_id,not_before,expires_at) VALUES($1,$2,'jmap4',$3,$4,now(),now()+interval '10 minutes')", &[&a.user, &scope, &jti, &family]).await?;
                        let before: String = owner.query_one("SELECT to_jsonb(now())::text", &[]).await?.get(0);
                        let payload = json!({"user_id":a.user,"scope":scope,"jti":"blobs1-test","family_id":"blobs1-test","not_before":serde_json::from_str::<String>(&before)?}).to_string();
                        owner.query("SELECT pg_notify('session_revoke',$1)", &[&payload]).await?;

                        terminal(&mut socket, Terminal::Revoked).await?;
                        ready(&mut other).await?;
                        other.close(None).await?;
                    }
                    "size" => {
                        let _ = socket.send(Message::Binary(vec![0; 10 * 1024 * 1024 + 1].into())).await;
                        terminal(&mut socket, Terminal::TooLarge).await?;
                    }
                    "ping" => {
                        advance(31).await;
                        let frame = tokio::time::timeout(Duration::from_secs(5), socket.next()).await?.ok_or("missing keepalive")??;
                        if !matches!(frame,Message::Ping(payload) if payload.is_empty()) {
                            return Err("expected keepalive ping with no payload".into());
                        }
                        socket.flush().await?;
                        ready(&mut socket).await?;
                    }
                    "idle" => {
                        advance(73).await;
                        terminal(&mut socket, Terminal::Idle).await?;
                    }
                    "expiry" => {
                        tokio::time::sleep(Duration::from_secs(11)).await;
                        periodic_policy_close(&mut socket, 11).await?;
                    }
                    "mail-revoked" => {
                        owner.execute(
                            "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'mail',false) \
                             ON CONFLICT(user_id,app) DO UPDATE SET enabled=false",
                            &[&a.user],
                        ).await?;
                        // A non-mail update before the periodic check must already omit mail.
                        let mailbox = a.mailbox.to_string();
                        owner.query(
                            "SELECT pg_notify($1,$2)",
                            &[&format!("calendar:{mailbox}"), &r#"{"event":"rsvp","event_id":9}"#],
                        ).await?;
                        push::frame(
                            &mut socket,
                            &json!({"@type":"StateChange","changed":{mailbox:{"Calendar":"0","CalendarEvent":"0"}}}),
                        ).await?;
                        periodic_policy_close(&mut socket, 0).await?;
                    }
                    "limit" => capacity(address, &token, socket).await?,
                    "prod-pin" => ready(&mut socket).await?,
                    _ => return Err(format!("uncovered lifetime case {case}").into()),
                }
            }
            (_, Err(WsError::Http(response))) => return Err(format!("unexpected HTTP {} for {case}", response.status()).into()),
            _ => return Err(format!("unexpected handshake outcome for {case}").into()),
        }
        let mut effects = watch.finish(&scope, &owner).await?;
        if case == "guest-topology" {
            effects.notify(format!("tag:{}", a.mailbox), json!({"type":"capsChanged"}));
        }
        effects.verify()?;
        push::active(address).await?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    for (key, value) in saved {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                &[&key, &value],
            )
            .await?;
    }
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &b).await?;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
