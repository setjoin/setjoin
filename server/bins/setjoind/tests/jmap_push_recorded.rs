//! JMAP WebSocket requests, live mailbox and user pushes, and shared presence.
use crate::{
    jmap_checks::{
        self as wire,
        push::{self, Failure, Socket, REQUEST_ID},
    },
    jmap_effects::{generated_id, Effects, Scope},
    jmap_mail as mail,
};
use futures_util::FutureExt;
use std::panic::AssertUnwindSafe;
use tokio_postgres::Client;
#[path = "jmap_push_lifetime/calls.rs"]
mod calls;
#[path = "jmap_push_lifetime/presence.rs"]
mod online;
use crate::common;
#[path = "jmap_push_lifetime/mod.rs"]
mod lifetime;
#[path = "jmap_push_lifetime/registry.rs"]
mod registry_tests;
use common::BoxError;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::jmap::{push::WebSocketRoute, JmapCommands};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{sync::Arc, time::Duration};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

macro_rules! lifetime_cases { ($($name:ident=$case:literal;)*)=>{$(
    #[tokio::test] async fn $name()->Result<(),BoxError> {lifetime::run($case).await}
)*} }
lifetime_cases! {
    security_revocation_jti="revoke-jti";
    security_revocation_family="revoke-family";
    security_revocation_all="revoke-all";
    security_device_revoked="device";
    security_guest_subscription_belts="guest-topology";
    security_guest_without_mailbox="guest-no-mailbox";
    security_production_empty_origin="prod-empty";
    security_production_pinned_origin="prod-pin";
    security_invalid_handshake_key="bad-key";
    security_connection_limit="limit";
    security_message_limit="size";
    security_keepalive_ping="ping";
    security_idle_timeout="idle";
    security_token_expiry="expiry";
    security_mail_subscription_revoked="mail-revoked";
}

#[tokio::test]
async fn websocket_controls() -> Result<(), BoxError> {
    run("controls").await
}

#[tokio::test]
async fn websocket_scope_errors_preserve_correlation_and_allow_empty_detach() -> Result<(), BoxError>
{
    run("scope-controls").await
}

#[tokio::test]
async fn websocket_user_notifications() -> Result<(), BoxError> {
    run("user-notifications").await
}

#[tokio::test]
async fn websocket_state_batches() -> Result<(), BoxError> {
    run("state-batches").await
}

#[tokio::test]
async fn websocket_without_mail_keeps_reminders_and_calendar() -> Result<(), BoxError> {
    run("mail-denied").await
}

#[tokio::test]
async fn websocket_request_envelopes() -> Result<(), BoxError> {
    run("requests").await
}

#[tokio::test]
async fn websocket_reference_formats() -> Result<(), BoxError> {
    run("reference-formats").await
}

#[tokio::test]
async fn websocket_native_email_batch() -> Result<(), BoxError> {
    run("native-email").await
}

#[tokio::test]
async fn websocket_repeated_write_effects() -> Result<(), BoxError> {
    run("write-repeat-v2").await
}

#[tokio::test]
async fn presence_tracks_multiple_connections() -> Result<(), BoxError> {
    run("presence-connections").await
}

macro_rules! auth_cases { ($($name:ident = $case:literal;)*) => { $(
    #[tokio::test] async fn $name() -> Result<(),BoxError> { run($case).await }
)* } }
auth_cases! {
    handshake_invalid_cookie = "auth-invalid-cookie";
    handshake_bearer_is_not_cookie = "auth-bearer-only";
    handshake_query_is_not_cookie = "auth-query-only";
    handshake_refresh_denied = "auth-refresh";
    handshake_scoped_denied = "auth-scoped";
    handshake_missing_iat_denied = "auth-no-iat";
    handshake_expired_denied = "auth-expired";
    handshake_foreign_origin_denied = "auth-origin";
    handshake_invalid_version = "auth-version";
    handshake_active_guest = "auth-guest";
    handshake_inactive_guest = "auth-guest-inactive";
    presence_app_denial = "presence-app-denied";
    presence_invalid_ids = "presence-invalid";
    presence_raw_id_keys = "presence-keys";
    presence_bad_query_escape = "presence-bad-query";
    presence_bad_query_semicolon = "presence-semicolon";
    presence_guest_denies_nonmember = "presence-guest-denied";
    presence_guest_sees_comember = "presence-guest-comember";
}

async fn mailboxless_fixture(owner: &tokio_postgres::Client) -> Result<fixture::Account, BoxError> {
    let domain: i64 = owner.query_one("INSERT INTO domains(name,is_local) VALUES('guest-'||gen_random_uuid()::text||'.test',false) RETURNING id", &[]).await?.get(0);
    let user: i64 = owner.query_one("INSERT INTO users(username,domain_id,email,display_name,password_hash) SELECT 'jmap4@'||name,id,'jmap4@'||name,'JMAP4 Guest','x' FROM domains WHERE id=$1 RETURNING id", &[&domain]).await?.get(0);
    Ok(fixture::Account {
        domain,
        user,
        mailbox: 0,
        inbox: 0,
        label: 0,
        two_labels: 0,
        inbox_only: 0,
    })
}

async fn run(case: &str) -> Result<(), BoxError> {
    let _lock = SERIAL.lock().await;
    let db = Db::for_case(case).ok_or("JMAP push tests require a database")?;
    let owner = db.connect().await?;
    let account = if case.starts_with("presence-guest") {
        mailboxless_fixture(&owner).await?
    } else {
        fixture::account(&owner, "jmap4").await?
    };
    let foreign = fixture::account(&owner, "jmap4-foreign").await?;
    if case == "state-batches" {
        owner.execute("UPDATE mailboxes SET jmap_email_state=11,jmap_mailbox_state=12,jmap_thread_state=13 WHERE id=$1 AND user_id=$2", &[&account.mailbox, &account.user]).await?;
    }
    let guest = case.starts_with("presence-guest") || case.starts_with("auth-guest");
    if guest {
        let status = if case == "auth-guest-inactive" {
            "disabled"
        } else {
            "active"
        };
        owner.execute("INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,'guest@test','inviter@test',$2,$3)", &[&account.user, &account.domain, &status]).await?;
    }
    let old_guests: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    if case.starts_with("presence-guest") || case == "auth-guest-inactive" {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=true WHERE key='feature.guest_accounts'",
                &[],
            )
            .await?;
        owner.execute("INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'chat',true) ON CONFLICT(user_id,app) DO UPDATE SET enabled=true", &[&account.user]).await?;
    }
    let channel = if case == "presence-guest-comember" {
        let channel: i64 = owner.query_one("INSERT INTO chat_channels(kind,name,created_by,visibility) VALUES('channel','jmap4-presence',$1,'private') RETURNING id", &[&foreign.user]).await?.get(0);
        owner
            .execute(
                "INSERT INTO chat_channel_members(channel_id,user_id) VALUES($1,$2),($1,$3)",
                &[&channel, &account.user, &foreign.user],
            )
            .await?;
        Some(channel)
    } else {
        None
    };
    let old_chat: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.chat'",
            &[],
        )
        .await?;
    let audit_level: Option<String> = if case == "presence-app-denied" {
        Some(
            owner
                .query_one("SELECT level FROM audit_policy WHERE id=1", &[])
                .await?
                .get(0),
        )
    } else {
        None
    };
    let result = AssertUnwindSafe(async {
        if case == "mail-denied" {
            owner.execute(
                "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'mail',false) \
                 ON CONFLICT(user_id,app) DO UPDATE SET enabled=false",
                &[&account.user],
            ).await?;
        }
        if case == "presence-app-denied" {
            owner.execute("UPDATE audit_policy SET level='full' WHERE id=1", &[]).await?;
            owner.execute("INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'chat',false) ON CONFLICT(user_id,app) DO UPDATE SET enabled=false", &[&account.user]).await?;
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
            let ws = WebSocketRoute::new(commands.clone(), db.direct.clone());
            let registry = ws.registry.clone();
            let presence = setjoin_http_adapters::jmap::presence::PresenceRoute::new(commands, registry);
            RouteTable::default().with(ws).with(presence)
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
        let server = tokio::spawn(gateway.serve(listener));
        let (drain_stop_tx, drain_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let drain_task = if case == "write-repeat-v2" {
            let worker = setjoin_worker_adapters::notify_drain::NotifyIntentDrain::new(setjoin_pg::WorkerPool::from_dsn(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 4).map_err(|e| e.0)?);
            Some(tokio::spawn(async move {
                worker
                    .run_until(async move {
                        let _ = drain_stop_rx.await;
                    })
                    .await;
            }))
        } else {
            None
        };
        let session = Session {
            db: &db,
            owner: &owner,
            a: &account,
            b: &foreign,
            address,
        };
        let run = AssertUnwindSafe(session.exercise(case)).catch_unwind().await;
        let active = push::active(address).await;
        let _ = drain_stop_tx.send(());
        let stopped = if let Some(task) = drain_task {
            task.await
        } else {
            Ok(())
        };
        server.abort();
        let _ = server.await;
        stopped?;
        active?;
        match run {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
    .catch_unwind()
    .await;
    if let Some(level) = audit_level {
        owner
            .execute("UPDATE audit_policy SET level=$1 WHERE id=1", &[&level])
            .await?;
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
            .await?;
        owner
            .execute(
                "DELETE FROM admin_audit_log WHERE user_id=$1",
                &[&account.user],
            )
            .await?;
        owner.batch_execute("COMMIT").await?;
    }
    if let Some(channel) = channel {
        owner
            .execute(
                "DELETE FROM chat_channels WHERE id=$1 AND created_by=$2",
                &[&channel, &foreign.user],
            )
            .await?;
    }
    fixture::remove(&owner, &account).await?;
    fixture::remove(&owner, &foreign).await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
            &[&old_chat],
        )
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
            &[&old_guests],
        )
        .await?;
    drop(owner);

    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

struct Session<'a> {
    db: &'a Db,
    owner: &'a Client,
    a: &'a fixture::Account,
    b: &'a fixture::Account,
    address: std::net::SocketAddr,
}

fn refusal(case: &str) -> Option<Failure> {
    match case {
        // The baseline leaves guest support disabled. Only the inactive
        // guest and presence fixtures opt in above.
        "auth-guest" => Some(Failure::Plain(404, "404 page not found\n")),
        "auth-bearer-only" | "auth-query-only" => {
            Some(Failure::Plain(401, "missing access_token\n"))
        }
        "auth-invalid-cookie" | "auth-refresh" | "auth-scoped" | "auth-no-iat" | "auth-expired" => {
            Some(Failure::Plain(401, "invalid token\n"))
        }
        "auth-origin" => Some(Failure::Plain(403, "origin not allowed\n")),
        "auth-version" => Some(Failure::Version),
        "auth-guest-inactive" => Some(Failure::Unauthorized),
        _ => None,
    }
}

impl Session<'_> {
    fn scope(&self) -> Scope {
        mail::push_scope(&[self.a, self.b])
    }

    async fn exercise(&self, case: &str) -> Result<(), BoxError> {
        let (address, account, foreign) = (self.address, self.a, self.b);
        let scope = self.scope();
        let channels = mail::channels(account, foreign);
        let watch = scope.watch(self.db, self.owner, &channels).await?;
        if case == "presence-connections" && online::presence(address, account.user).await? {
            return Err("presence must begin offline".into());
        }
        let ws_user = if case.starts_with("presence-guest") {
            foreign.user
        } else {
            account.user
        };
        let mut request = format!("ws://{address}/jmap/ws").into_client_request()?;
        let extra = match case {
            "auth-refresh" => json!({"typ":"refresh"}),
            "auth-scoped" => json!({"scp":"drive"}),
            "auth-no-iat" => json!({"iat":null}),
            "auth-expired" => json!({"exp":1}),
            "auth-guest" => json!({"acct":"guest"}),
            _ => json!({}),
        };
        let token = common::recovery_token_with(ws_user, extra);
        match case {
            "auth-bearer-only" => {
                request
                    .headers_mut()
                    .insert("authorization", format!("Bearer {token}").parse()?);
            }
            "auth-query-only" => {
                *request.uri_mut() =
                    format!("ws://{address}/jmap/ws?access_token={token}").parse()?;
            }
            "auth-invalid-cookie" => {
                request
                    .headers_mut()
                    .insert("cookie", "access_token=%%%bad".parse()?);
            }
            _ => {
                request
                    .headers_mut()
                    .insert("cookie", format!("access_token={token}").parse()?);
            }
        }
        if case == "auth-origin" {
            request
                .headers_mut()
                .insert("origin", "https://evil.test".parse()?);
        }
        if case == "auth-version" {
            request
                .headers_mut()
                .insert("sec-websocket-version", "12".parse()?);
        }

        request
            .headers_mut()
            .insert("x-request-id", REQUEST_ID.parse()?);
        let expected = refusal(case);
        let (mut socket, response) =
            match (expected, tokio_tungstenite::connect_async(request).await) {
                (None, Ok(pair)) => pair,
                (Some(failure), Err(tokio_tungstenite::tungstenite::Error::Http(response))) => {
                    failure.check(
                        response.status().as_u16(),
                        response.headers(),
                        response.body().as_deref().unwrap_or_default(),
                    )?;
                    return watch.finish(&scope, self.owner).await?.verify();
                }
                (Some(_), Ok(_)) => return Err(format!("unexpected upgrade in {case}").into()),
                (_, Err(tokio_tungstenite::tungstenite::Error::Http(response))) => {
                    return Err(format!("unexpected HTTP {} in {case}", response.status()).into())
                }
                (_, Err(_)) => return Err(format!("connection failed in {case}").into()),
            };
        push::upgrade(&response)?;
        if case == "scope-controls" {
            for (kind, id) in [("ScopeAttach", "attach"), ("ScopeDetach", "detach")] {
                let request = json!({"@type":kind,"id":id});
                socket
                    .send(Message::Text(request.to_string().into()))
                    .await?;
                push::frame(
                    &mut socket,
                    &json!({
                        "@type":"RequestError","requestId":id,
                        "type":"urn:ietf:params:jmap:error:invalidArguments",
                        "status":400,"detail":"scopes array is required"
                    }),
                )
                .await?;
            }
            let empty = json!({"@type":"ScopeDetach","id":"empty","scopes":[]});
            socket
                .send(Message::Binary(serde_json::to_vec(&empty)?.into()))
                .await?;
            push::frame(
                &mut socket,
                &json!({"@type":"ScopeDetachResponse","requestId":"empty","detached":[]}),
            )
            .await?;
            push::ready(&mut socket).await?;
        } else if case == "controls" {
            socket
                .send(Message::Text(r#"{"@type":"WebSocketPushEnable"}"#.into()))
                .await?;
            socket
                .send(Message::Text(r#"{"@type":"WebSocketPushDisable"}"#.into()))
                .await?;
            push::frame(&mut socket, &json!({"@type":"error"})).await?;
            socket
                .send(Message::Text(r#"{"@type":"invented"}"#.into()))
                .await?;
            push::frame(&mut socket, &push::unsupported()).await?;
        } else {
            push::ready(&mut socket).await?;
        }
        watch.finish(&scope, self.owner).await?.verify()?;
        match case {
            "controls" | "scope-controls" => (),
            "requests" | "reference-formats" | "native-email" => {
                self.calls(&mut socket, case).await?
            }
            "write-repeat-v2" => self.writes(&mut socket).await?,
            "user-notifications" => self.user_events(&mut socket).await?,
            "state-batches" => self.state_batches(&mut socket).await?,
            "mail-denied" => self.without_mail(&mut socket).await?,
            "presence-connections" => return self.connections(socket).await,
            case if case.starts_with("presence-") => self.presence_case(case).await?,
            other => return Err(format!("uncovered push scenario {other}").into()),
        }
        socket.close(None).await?;
        Ok(())
    }

    async fn user_events(&self, socket: &mut Socket) -> Result<(), BoxError> {
        let (owner, account, foreign) = (self.owner, self.a, self.b);
        let scope = self.scope();
        for (channel, kind) in [
            ("chat", "ChatEvent"),
            ("meet", "MeetEvent"),
            ("drive-watch", "DriveWatch"),
        ] {
            let watch = scope
                .watch(self.db, owner, &mail::channels(account, foreign))
                .await?;
            let other = format!("{channel}:{}", foreign.user);
            owner
                .query(
                    "SELECT pg_notify($1,$2)",
                    &[&other, &r#"{"secret":"foreign"}"#],
                )
                .await?;
            let own = format!("{channel}:{}", account.user);
            // Invalid JSON on a raw rail is ignored, without closing the connection.
            owner
                .query("SELECT pg_notify($1,$2)", &[&own, &"malformed"])
                .await?;
            owner
                .query("SELECT pg_notify($1,$2)", &[&own, &r#"{"marker":"own"}"#])
                .await?;

            push::frame(socket, &json!({"@type":kind,"event":{"marker":"own"}})).await?;
            watch.finish(&scope, owner).await?.verify()?;
        }
        push::ready(socket).await
    }

    async fn without_mail(&self, socket: &mut Socket) -> Result<(), BoxError> {
        let account = self.a.mailbox.to_string();
        let request = json!({
            "@type":"Request", "id":"mixed",
            "using":["urn:ietf:params:jmap:mail","urn:setjoin:params:jmap:reminders",
                     "urn:ietf:params:jmap:calendars"],
            "methodCalls":[
                ["Email/get",{"accountId":account,"ids":[]},"mail"],
                ["Reminder/get",{"accountId":account},"reminders"],
                ["CalendarEvent/get",{"accountId":account,"ids":[]},"calendar"]
            ]
        });
        socket
            .send(Message::Text(request.to_string().into()))
            .await?;
        let response: Value = serde_json::from_str(&push::text(socket).await?)?;
        assert_eq!(response["@type"], "Response");
        assert_eq!(response["requestId"], "mixed");
        let calls = response["methodResponses"]
            .as_array()
            .ok_or("missing calls")?;
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0][0], "error");
        assert_eq!(calls[0][1]["type"], "urn:ietf:params:jmap:error:forbidden");
        assert_eq!(calls[0][2], "mail");
        assert_eq!(calls[1][0], "Reminder/get");
        assert_eq!(calls[1][1]["list"], json!([]));
        assert_eq!(calls[1][2], "reminders");
        assert_eq!(calls[2][0], "CalendarEvent/get");
        assert_eq!(calls[2][1]["list"], json!([]));
        assert_eq!(calls[2][2], "calendar");

        // Tag controls precede state in a batch. The calendar notification gives
        // a positive delivery barrier even if the tag channel is absent.
        self.owner
            .query(
                "SELECT pg_notify($1,$2), pg_notify($3,$4)",
                &[
                    &format!("tag:{account}"),
                    &r#"{"type":"capsChanged"}"#,
                    &format!("calendar:{account}"),
                    &r#"{"event":"rsvp","event_id":9,"state":999}"#,
                ],
            )
            .await?;
        push::frame(
            socket,
            &json!({"@type":"StateChange","changed":{account:{"Calendar":"0","CalendarEvent":"0"}}}),
        )
        .await?;
        push::ready(socket).await
    }

    async fn state_batches(&self, socket: &mut Socket) -> Result<(), BoxError> {
        let (owner, account, foreign) = (self.owner, self.a, self.b);
        let scope = self.scope();
        let channels = mail::channels(account, foreign);
        let watch = scope.watch(self.db, owner, &channels).await?;
        let own = format!("tag:{}", account.mailbox);
        let other = format!("tag:{}", foreign.mailbox);
        owner
            .query("SELECT pg_notify($1,$2)", &[&other, &r#"{"state":999999}"#])
            .await?;
        owner.batch_execute("BEGIN").await?;
        for (name, payload) in [
            ("tag", r#"{"state":999}"#),
            ("calendar", r#"{"event":"rsvp","event_id":9}"#),
            ("contact", r#"{"contact_id":null}"#),
            ("task", r#"{"task_id":null}"#),
        ] {
            let channel = format!("{name}:{}", account.mailbox);
            owner
                .query("SELECT pg_notify($1,$2)", &[&channel, &payload])
                .await?;
        }
        owner.batch_execute("COMMIT").await?;

        push::frame(socket, &push::change(account.mailbox, 11, 12, 13, true)).await?;
        let mut effects = watch.finish(&scope, owner).await?;
        effects.notify(&own, json!({"state":999}));
        effects.notify(&other, json!({"state":999999}));
        effects.verify()?;
        let watch = scope.watch(self.db, owner, &channels).await?;
        owner.batch_execute("BEGIN").await?;
        for payload in [
            r#"{"type":"offline.wipe","why":"fixture"}"#,
            r#"{"state":1000}"#,
        ] {
            owner
                .query("SELECT pg_notify($1,$2)", &[&own, &payload])
                .await?;
        }
        owner.batch_execute("COMMIT").await?;

        let control = json!({"type":"offline.wipe","why":"fixture"});
        push::frame(socket, &control).await?;
        push::frame(socket, &push::change(account.mailbox, 11, 12, 13, false)).await?;
        let mut effects = watch.finish(&scope, owner).await?;
        effects.notify(own.clone(), control);
        effects.notify(own, json!({"state":1000}));
        effects.verify()?;
        push::ready(socket).await
    }
}
