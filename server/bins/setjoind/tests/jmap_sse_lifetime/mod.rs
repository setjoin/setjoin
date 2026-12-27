pub mod registry;
pub mod resources;

use super::{
    common, expect_frame, initial_state, mail, mailboxless, push, stream_headers, BoxError, Frames,
    REQUEST_ID, SERIAL,
};
use futures_util::FutureExt;
use hyper::Request;
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{
    jmap::{push::WebSocketRoute, sse::EventSourceRoute, JmapCommands},
    TrustedProxies,
};
use setjoind::{Config, Gateway, RouteTable};
use std::panic::AssertUnwindSafe;
use std::{sync::Arc, time::Duration};

pub async fn run() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("sse-periodic-authorization")
        .ok_or("SSE lifetime tests require a database")?;
    let owner = db.connect().await?;
    let member = fixture::account(&owner, "sse-expiry").await?;
    let admin = fixture::account(&owner, "sse-admin").await?;
    let guest = mailboxless(&owner).await?;
    let saved_chat: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .get(0);
    let saved: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    let group: i64 = owner.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['drive.view']) RETURNING id", &[&format!("jmap5-drive-{}", admin.user)]).await?.get(0);
    let result = AssertUnwindSafe(async {
        owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)", &[&admin.user, &group]).await?;
        owner.execute("INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,'guest@test','inviter@test',$2,'active')", &[&guest.user, &guest.domain]).await?;
        owner.execute("INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'chat',true)", &[&guest.user]).await?;
        owner.execute("UPDATE feature_toggles SET enabled=true WHERE key=ANY($1)", &[&vec!["feature.guest_accounts", "feature.chat"]]).await?;
        let routes = {
            let denylist = common::loaded_denylist(&db).await?;
            let commands = Arc::new({
                let __tx_app = common::patient_exec(db.app.as_deref().ok_or("DB_APP_DSN required")?, 4)?;
                let __tx_worker = Some(common::patient_worker(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 4)?);
                JmapCommands {
                    tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                    services: None,
                    exec: __tx_app,
                    worker: __tx_worker,
                    keys: common::recovery_keys(),
                    issuer: "mailserver".into(),
                    denylist: Some(denylist),
                }
            });
            let ws = WebSocketRoute::new(commands, db.direct.clone());
            let presence = setjoin_http_adapters::jmap::presence::PresenceRoute::new(ws.commands.clone(), ws.registry.clone());

            // Exercise periodic revalidation with a whole-stream deadline and no keepalives.
            let sse = EventSourceRoute::new(&ws).with_keepalive_interval(None).with_stream_write_deadline(Some(Duration::from_secs(120)));
            RouteTable::default().with(sse).with(presence)
        };
        crate::common::assert_native_route(18, "GET", "/jmap/eventsource");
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

        let observed = AssertUnwindSafe(async {
            let scope = mail::push_scope(&[&member, &admin, &guest]);
            let channels = mail::channels(&member, &admin);
            let watch = scope.watch(&db, &owner, &channels).await?;
            let mut streams = Vec::new();
            for (account, extra, query) in [(&member, json!({"exp":jiff::Timestamp::now().as_second()+3}), ""), (&admin, json!({}), ""), (&guest, json!({"acct":"guest"}), "")] {
                let response = common::send(address, Request::builder().header("x-request-id", REQUEST_ID).uri(format!("http://{address}/jmap/eventsource?{query}")).header("authorization", format!("Bearer {}", common::recovery_token_with(account.user, extra))).body(common::full(""))?).await;
                stream_headers(&response, false)?;
                let mut stream = Frames {
                    body: response.into_body(),
                    buffer: Vec::new(),
                };
                if account.user == guest.user {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    while !resources::presence_of(address, member.user, guest.user).await? {
                        if tokio::time::Instant::now() >= deadline {
                            return Err("guest did not become present".into());
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                } else {
                    expect_frame(&initial_state(account), &stream.next().await?)?;
                }
                streams.push(stream);
            }
            watch.finish(&scope, &owner).await?.verify()?;
            // Each transport proved its subscription ready. These are fixture inputs,
            // not effects of an HTTP request. No session-revocation row is inserted.
            owner.execute("UPDATE admin_role_groups SET permissions='{}' WHERE id=$1", &[&group]).await?;
            owner.execute("UPDATE user_app_entitlements SET enabled=false WHERE user_id=$1 AND app='chat'", &[&guest.user]).await?;
            let watch = scope.watch(&db, &owner, &channels).await?;
            tokio::time::sleep(Duration::from_secs(4)).await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(361)).await;
            tokio::time::resume();

            for stream in &mut streams {
                if stream.terminal_kind(Duration::from_secs(5)).await? != "abrupt" {
                    return Err("the write deadline must interrupt the expired SSE stream".into());
                }
            }
            watch.finish(&scope, &owner).await?.verify()?;
            push::active(address).await
        })
        .catch_unwind()
        .await;
        server.abort();
        let _ = server.await;
        match observed {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
    .catch_unwind()
    .await;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&group],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&group])
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
            &[&saved],
        )
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
            &[&saved_chat],
        )
        .await?;
    fixture::remove(&owner, &member).await?;
    fixture::remove(&owner, &admin).await?;
    fixture::remove(&owner, &guest).await?;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
