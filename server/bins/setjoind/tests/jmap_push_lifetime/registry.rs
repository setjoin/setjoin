use super::*;
use crate::common::boot::CommandBootExt;
use http_body_util::BodyExt;
use hyper::Response;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
fn upgrade_request(
    address: std::net::SocketAddr,
    token: &str,
) -> Result<hyper::Request<()>, BoxError> {
    let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
    request
        .headers_mut()
        .insert("cookie", format!("access_token={token}").parse()?);
    Ok(request)
}
async fn connect(address: std::net::SocketAddr, user: i64) -> Result<Socket, BoxError> {
    let request = upgrade_request(address, &common::recovery_token(user))?;
    let mut socket = tokio_tungstenite::connect_async(request).await?.0;
    ready(&mut socket).await?;
    Ok(socket)
}
async fn ready(socket: &mut Socket) -> Result<(), BoxError> {
    socket
        .send(Message::Text(r#"{"@type":"ready"}"#.into()))
        .await?;
    loop {
        match tokio::time::timeout(Duration::from_secs(10), socket.next())
            .await?
            .ok_or("closed socket")??
        {
            Message::Text(text) if text.contains("unknownType") => return Ok(()),
            Message::Ping(_) => socket.flush().await?,
            other => return Err(format!("unexpected ready {other:?}").into()),
        }
    }
}
async fn closed(socket: &mut Socket) -> Result<(), BoxError> {
    match tokio::time::timeout(Duration::from_secs(5), socket.next()).await? {
        None | Some(Err(_)) | Some(Ok(Message::Close(_))) => Ok(()),
        other => Err(format!("connection remained open {other:?}").into()),
    }
}
async fn routes(
    db: &Db,
) -> Result<(RouteTable, setjoin_jmap::connections::ConnectionRegistry), BoxError> {
    let denylist = common::loaded_denylist(db).await?;
    let commands = Arc::new({
        let __tx_app = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
        let __tx_worker = Some(common::patient_worker(&db.dsn, 4)?);
        JmapCommands {
            tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
            services: Some(Arc::new(setjoin_http_adapters::jmap::JmapServices::new(
                common::patient_worker(&db.dsn, 4)?,
                "localhost".into(),
                52428800,
            ))),
            worker: __tx_worker,
            exec: __tx_app,
            keys: common::recovery_keys(),
            issuer: "mailserver".into(),
            denylist: Some(denylist),
        }
    });
    let ws = WebSocketRoute::new(commands.clone(), db.direct.clone());
    let registry = ws.registry.clone();
    Ok((
        RouteTable::default().with(ws).with(
            setjoin_http_adapters::jmap::presence::PresenceRoute::new(commands, registry.clone()),
        ),
        registry,
    ))
}

#[tokio::test]
async fn deferred_batch_forwards_whole_before_any_native_write() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("push-deferred") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "jmap4-deferred").await?;
    let result=async {
        let batch=json!({"@type":"Request","id":"deferred","using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail","urn:ietf:params:jmap:submission"],"methodCalls":[["Email/set",{"accountId":a.mailbox.to_string(),"update":{a.two_labels.to_string():{"keywords":{"$seen":true}}}},"write"],["EmailSubmission/set",{"accountId":a.mailbox.to_string(),"#create":{"resultOf":"write","name":"Email/set","path":"/created"}},"later"]]}).to_string();
        let (routes,_)=routes(&db).await?;
        crate::common::assert_native_route(18, "GET", "/jmap/ws");
        crate::common::assert_native_route(12, "GET", "/chat/presence");
        let gateway=Gateway::new(Config{trusted_proxies:TrustedProxies::parse("")?,upstream_header_timeout:Duration::from_secs(10),edge_limit:None},routes)?;
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;let address=listener.local_addr()?;
        let (stop,stopped)=tokio::sync::oneshot::channel();let server=tokio::spawn(gateway.serve_until(listener,async{let _=stopped.await;}));
        let result=async {
            let mut socket=connect(address,a.user).await?;socket.send(Message::Text(batch.into())).await?;
            let frame=tokio::time::timeout(Duration::from_secs(10),socket.next()).await?.ok_or("no native response")??;
            let reply: Value = serde_json::from_str(frame.to_text()?)?;
            if reply["@type"] != "Response" || reply["requestId"] != "deferred" || reply["methodResponses"][0][0] != "Email/set" || reply["methodResponses"][1][0] != "error" || reply["methodResponses"][1][1]["type"] != "urn:ietf:params:jmap:error:invalidResultReference" {
                return Err(format!("unexpected WS batch reply: {reply}").into());
            }
            let is_read: bool = owner.query_one("SELECT is_read FROM messages WHERE id=$1 AND mailbox_id=$2", &[&a.two_labels, &a.mailbox]).await?.get(0);
            if !is_read { return Err("native Email/set did not execute".into()); }
            ready(&mut socket).await?;
            let response=common::send(address,hyper::Request::builder().uri(format!("http://{address}/_gateway/metrics")).body(common::full(""))?).await;
            let metrics=String::from_utf8(response.into_body().collect().await?.to_bytes().to_vec())?;
            if !setjoin_conformance::active_metrics(&metrics){return Err(format!("invalid host metrics {metrics}").into())}
            socket.close(None).await?;Ok::<_,BoxError>(())
        }.await;
        let _=stop.send(());server.await?;
        result
    }.await;
    fixture::remove(&owner, &a).await?;
    result
}
#[tokio::test]
async fn merged_mailbox_and_submission_batch_keeps_created_ids() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("push-merged-methods") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "jmap4-merged-methods").await?;
    let result = async {
        let (routes, _) = routes(&db).await?;
        crate::common::assert_native_route(18, "GET", "/jmap/ws");
        crate::common::assert_native_route(12, "GET", "/chat/presence");
        let gateway = Gateway::new(Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: Duration::from_secs(10),
            edge_limit: None,
        }, routes)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(gateway.serve_until(listener, async { let _ = stopped.await; }));
        let result = async {
            let mut socket = connect(address, a.user).await?;
            socket.send(Message::Text(json!({
                "@type":"Request", "id":"merged",
                "using":["urn:ietf:params:jmap:mail","urn:ietf:params:jmap:submission"],
                "methodCalls":[
                    ["Mailbox/set",{"accountId":a.mailbox.to_string(),"create":{"work":{"name":"Work"}}},"create"],
                    ["Mailbox/get",{"accountId":a.mailbox.to_string()},"read"],
                    ["EmailSubmission/query",{"accountId":a.mailbox.to_string()},"submission"]
                ]
            }).to_string().into())).await?;
            let response: Value = loop {
                match tokio::time::timeout(Duration::from_secs(10), socket.next()).await?
                    .ok_or("closed merged-method socket")?? {
                    Message::Ping(_) => socket.flush().await?,
                    Message::Text(text) => {
                        let frame: Value = serde_json::from_str(&text)?;
                        if frame["@type"] == "Response" { break frame; }
                        if frame["@type"] != "StateChange" { return Err(format!("unexpected frame {frame}").into()); }
                    }
                    other => return Err(format!("unexpected frame {other:?}").into()),
                }
            };
            let calls = response["methodResponses"].as_array().ok_or("missing responses")?;
            let id = calls[0][1]["created"]["work"]["id"].as_str().ok_or("missing created mailbox")?;
            // The outer response carries IDs created by earlier methods in this batch.
            if response["createdIds"] != json!({"work":id}) {
                return Err(format!("createdIds missing from WebSocket response: {response}").into());
            }
            if calls[1][0] != "Mailbox/get" || !calls[1][1]["list"].as_array()
                .is_some_and(|list| list.iter().any(|mailbox| mailbox["id"] == id))
                || calls[2][0] != "EmailSubmission/query" {
                return Err(format!("merged methods did not execute in order: {response}").into());
            }
            let metrics = common::send(address, hyper::Request::builder()
                .uri(format!("http://{address}/_gateway/metrics")).body(common::full(""))?).await;
            let metrics = String::from_utf8(metrics.into_body().collect().await?.to_bytes().to_vec())?;
            if !setjoin_conformance::active_metrics(&metrics) {
                return Err(format!("invalid host metrics {metrics}").into());
            }
            socket.close(None).await?;
            Ok::<_, BoxError>(())
        }.await;
        let _ = stop.send(());
        server.await?;
        result
    }.await;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn shared_registry_evicts_only_matching_sockets_and_shutdown_closes_all(
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("push-registry") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "jmap4-registry").await?;
    let b = fixture::account(&owner, "jmap4-registry-other").await?;
    let result = async {
        let (routes, registry) = routes(&db).await?;
        crate::common::assert_native_route(18, "GET", "/jmap/ws");
        crate::common::assert_native_route(12, "GET", "/chat/presence");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(10),
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(gateway.serve_until(listener, async {
            let _ = stopped.await;
        }));
        let result = async {
            let mut first = connect(address, a.user).await?;
            let mut second = connect(address, a.user).await?;
            let mut other = connect(address, b.user).await?;
            registry.evict_user(a.user);
            closed(&mut first).await?;
            closed(&mut second).await?;
            ready(&mut other).await?;
            let mut again = connect(address, a.user).await?;
            registry.evict_mailbox(a.mailbox);
            closed(&mut again).await?;
            ready(&mut other).await?;
            Ok::<_, BoxError>(other)
        }
        .await;
        let _ = stop.send(());
        server.await?;
        let mut other = result?;
        closed(&mut other).await?;
        if registry.is_online(a.user) || registry.is_online(b.user) {
            return Err("shutdown left online registry entries".into());
        }
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        let tx = std::sync::Mutex::new(Some(closed_tx));
        let _late = registry.register(
            a.user,
            Some(a.mailbox),
            true,
            Arc::new(move || {
                if let Some(tx) = tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
            }),
        );
        tokio::time::timeout(Duration::from_secs(1), closed_rx).await??;
        Ok::<_, BoxError>(())
    }
    .await;
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &b).await?;
    result
}

#[tokio::test]
async fn legacy_algorithm_shapes_are_verified_natively_never_forwarded() -> Result<(), BoxError> {
    use base64::Engine;
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("push-identity-owner") else {
        return Ok(());
    };
    // #356a: a forward would surface this marker status.
    let marker = common::fake_upstream(|_| async {
        Response::builder()
            .status(218)
            .body(common::full("Go must not be reached"))
            .unwrap()
    })
    .await;
    let (routes, _) = routes(&db).await?;
    crate::common::assert_native_route(18, "GET", "/jmap/ws");
    crate::common::assert_native_route(12, "GET", "/chat/presence");
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: Duration::from_secs(10),
            edge_limit: None,
        },
        routes,
    )?;
    let gateway = crate::common::with_auth_probe(gateway, Some(marker));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let result = async {
        for alg in ["HS256", "SM2"] {
            let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(json!({"alg":alg,"kid":"unported-key"}).to_string());
            let token = format!("{header}.e30.c2lnbmF0dXJl");
            let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
            request
                .headers_mut()
                .insert("cookie", format!("access_token={token}").parse()?);
            match tokio_tungstenite::connect_async(request).await {
                Err(tokio_tungstenite::tungstenite::Error::Http(response))
                    if response.status().as_u16() == 401
                        && response.body().as_deref() == Some(b"invalid token\n".as_slice()) => {}
                result => {
                    return Err(format!(
                        "{alg} push credential was not refused natively: {result:?}"
                    )
                    .into())
                }
            }
            let response = common::send(
                address,
                hyper::Request::builder()
                    .uri(format!("http://{address}/api/chat/presence?userIds=1"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(""))?,
            )
            .await;
            if response.status().as_u16() != 401 {
                return Err(format!(
                    "{alg} presence credential was not refused natively: {}",
                    response.status()
                )
                .into());
            }
        }
        let response = common::send(
            address,
            hyper::Request::builder()
                .uri(format!("http://{address}/_gateway/metrics"))
                .body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err(format!("invalid host metrics {metrics}").into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    server.abort();
    let _ = server.await;
    result
}

#[tokio::test]
async fn executable_installs_native_push_and_the_same_presence_registry() -> Result<(), BoxError> {
    use std::os::unix::process::CommandExt;
    struct Process(crate::common::boot::Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("push-main") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "jmap4-executable").await?;
    let chat: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .get(0);
    let result=async{
        owner.execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.chat'",&[]).await?;
        let keys=common::fake_upstream(|_|async{Response::builder().header("content-type","application/json").body(common::full(include_str!("../../../../tests/conformance/jmap/test-jwks.json"))).unwrap()}).await;
        let listener = setjoin_conformance::ports::listener().await;let address=listener.local_addr()?;drop(listener);
        if let Ok(path)=std::env::var("GOFREE_RESOURCE_LEDGER"){
            use std::io::Write;
            writeln!(std::fs::OpenOptions::new().create(true).append(true).open(path)?,"Planned owned gofree-jmap4-gateway-test process, address {address}, assigned DB only; Drop kills/reaps")?;
        }
        let mut command=std::process::Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=http");
        command.arg0("gofree-jmap4-gateway-test").env_clear()
            .env("GATEWAY_LISTEN",address.to_string()).env("AUTHSERVER_URL",format!("http://{keys}"))
            .env("AUTHSERVER_JWKS_URL",format!("http://{keys}/jwks")).env("DB_DSN", db.app_dsn())
            .env("DB_WORKER_DSN", db.worker_dsn()).env("DB_DIRECT_DSN",&db.direct).env("JWT_ISSUER","mailserver")
            .env("CORE_RATE_LIMIT","10000").env("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS","15000").env("SETJOIN_PG_DEADLINE_MS","30000")
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        if let Some(path)=std::env::var_os("LLVM_PROFILE_FILE"){
    command.env("LLVM_PROFILE_FILE",path);
}
let mut process=Process(command.spawn_boot()?);
        let deadline=tokio::time::Instant::now()+Duration::from_secs(15);
        loop {
            if process.0.try_wait()?.is_some(){return Err("native gateway exited before listening".into())}
            if tokio::net::TcpStream::connect(address).await.is_ok(){break}
            if tokio::time::Instant::now()>=deadline{return Err("native gateway never listened".into())}
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The executable binds the upgrade to the user's live refresh generation.
        let row = owner
            .query_one(
                "INSERT INTO oauth_tokens (user_id, token_type, token_hash, family_id, expires_at)
                 VALUES ($1, 'refresh', sha256(uuid_send(gen_random_uuid())), gen_random_uuid(),
                         now() + interval '1 hour')
                 RETURNING family_id::text, left(encode(sha256(token_hash), 'hex'), 32)",
                &[&a.user],
            )
            .await?;
        let family: &str = row.try_get(0)?;
        let jti: &str = row.try_get(1)?;
        let request = |id: &str| {
            let token = common::recovery_token_with(a.user, json!({"fam": family, "jti": id}));
            upgrade_request(address, &token)
        };
        match tokio_tungstenite::connect_async(request("wrong")?).await {
            Err(tokio_tungstenite::tungstenite::Error::Http(reply)) if reply.status() == 403 => {}
            _ => return Err("expected HTTP 403 for a mismatched WebSocket JTI".into()),
        }
        let (mut socket, _) = tokio_tungstenite::connect_async(request(jti)?).await?;
        ready(&mut socket).await?;
        if !super::online::presence(address,a.user).await?{return Err("executable presence did not share the websocket registry".into())}
        let response=common::send(address,hyper::Request::builder().uri(format!("http://{address}/_gateway/metrics")).body(common::full(""))?).await;
        let metrics=String::from_utf8(common::body_bytes(response).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics){return Err(format!("invalid host metrics {metrics}").into())}
        socket.close(None).await?;
        Ok::<_,BoxError>(())
    }.await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
            &[&chat],
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn per_frame_revocation_closes_websocket_with_policy_instead_of_dropping(
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("push-frame-revoke-policy") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "jmap-ws-frame-rev").await?;
    let result = async {
        let commands = Arc::new({
            let __tx_app = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
            JmapCommands {
                tx_factory: crate::common::tx_factory(&__tx_app, None),
                services: None,
                worker: None,
                exec: __tx_app,
                keys: common::recovery_keys(),
                issuer: "mailserver".into(),
                denylist: Some(common::loaded_denylist(&db).await?),
            }
        });
        // Direct table INSERT does not send `session_revoke` NOTIFY, isolating per-frame revocation.
        let ws = WebSocketRoute::new(commands, db.direct.clone()).without_sync_hub();
        let routes = RouteTable::default().with(ws);
        crate::common::assert_native_route(18, "GET", "/jmap/ws");
        crate::common::assert_native_route(12, "GET", "/chat/presence");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(10),
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let observed = async {
            let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
            request.headers_mut().insert(
                "cookie",
                format!(
                    "access_token={}",
                    common::recovery_token_with(a.user, json!({"jti": "t679-ws-frame-rev"}))
                )
                .parse()?,
            );
            let mut socket = tokio_tungstenite::connect_async(request).await?.0;
            ready(&mut socket).await?;
            owner
                .execute(
                    "INSERT INTO session_revocations(user_id, scope, jti, not_before, expires_at, reason) \
                     VALUES($1, 'jti', 't679-ws-frame-rev', now(), now() + interval '1 hour', 'test-revoke')",
                    &[&a.user],
                )
                .await?;
            socket
                .send(Message::Text(r#"{"@type":"ready"}"#.into()))
                .await?;
            let reply = tokio::time::timeout(Duration::from_secs(3), socket.next())
                .await
                .map_err(|_| "socket stayed open instead of closing with CloseCode::Policy")?;
            match reply {
                Some(Ok(Message::Close(Some(frame))))
                    if frame.code
                        == tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy =>
                {
                    Ok::<_, BoxError>(())
                }
                other => Err(format!("expected CloseCode::Policy frame, got {other:?}").into()),
            }
        }
        .await;
        server.abort();
        let _ = server.await;
        observed
    }
    .await;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn non_guest_chat_entitlement_denial_blocks_ws_presence() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("push-member-app-entitlement") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "jmap-ws-member-chat").await?;
    let viewer = fixture::account(&owner, "jmap-ws-member-view").await?;
    let chat: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .get(0);
    let result = async {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=true WHERE key='feature.chat'",
                &[],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES($1, 'chat', false) \
                 ON CONFLICT(user_id, app) DO UPDATE SET enabled=false",
                &[&a.user],
            )
            .await?;
        let (routes, _registry) = routes(&db).await?;
        crate::common::assert_native_route(18, "GET", "/jmap/ws");
        crate::common::assert_native_route(12, "GET", "/chat/presence");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(10),
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let observed = async {
            let mut socket = connect(address, a.user).await?;
            let response = common::send(
                address,
                hyper::Request::builder()
                    .uri(format!("http://{address}/api/chat/presence?userIds={}", a.user))
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(viewer.user)),
                    )
                    .body(common::full(""))?,
            )
            .await;
            let status = response.status();
            let body: Value = serde_json::from_slice(&common::body_bytes(response).await)?;
            if !status.is_success() {
                return Err(format!("presence {status}: {body}").into());
            }
            let present = body.get(a.user.to_string()).and_then(Value::as_bool) == Some(true);
            let _ = socket.close(None).await;
            if present {
                return Err("member with chat entitlement denied must not become chat-present".into());
            }
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        let _ = server.await;
        observed
    }
    .await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
            &[&chat],
        )
        .await?;
    fixture::remove(&owner, &viewer).await?;
    fixture::remove(&owner, &a).await?;
    result
}
