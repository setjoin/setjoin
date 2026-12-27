//! Live EventSource framing, state filters, subscriptions and lifetimes.
use crate::common;
use crate::{
    jmap_checks::{
        self as wire,
        push::{self, event, expect_frame, initial_state, stream_headers, Failure, REQUEST_ID},
    },
    jmap_mail as mail,
};
use futures_util::FutureExt;
use setjoin_conformance::check;
use std::panic::AssertUnwindSafe;
#[path = "jmap_sse_lifetime/mod.rs"]
mod jmap_sse_lifetime;
#[tokio::test]
async fn sse_periodic_authorization() -> Result<(), common::BoxError> {
    jmap_sse_lifetime::run().await
}
use common::BoxError;
use http_body_util::BodyExt;
use hyper::{body::Incoming, Request, Response};
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::time::Duration;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn sse_initial_state() -> Result<(), BoxError> {
    run("initial-state").await
}

#[tokio::test]
async fn sse_cookie_same_origin() -> Result<(), BoxError> {
    run("cookie-same-origin").await
}
#[tokio::test]
async fn sse_cookie_matching_authority() -> Result<(), BoxError> {
    run("cookie-matching-authority").await
}

macro_rules! sse_cases { ($($name:ident=$case:literal;)*) => { $(#[tokio::test] async fn $name()->Result<(),BoxError>{run($case).await})* } }
sse_cases! {
 sse_initial_state_without_mail="mail-denied";
 sse_auth_missing="auth-missing";
 sse_auth_query_only="auth-query-only";
 sse_auth_invalid="auth-invalid";
 sse_auth_refresh="auth-refresh";
 sse_auth_scoped="auth-scoped";
 sse_auth_no_iat="auth-no-iat";
 sse_auth_expired="auth-expired";
 sse_auth_foreign_cookie="auth-foreign-cookie";
 sse_auth_foreign_bearer="auth-foreign-bearer";
 sse_auth_quoted_cookie="auth-quoted-cookie";
 sse_auth_first_cookie="auth-first-cookie";
 sse_auth_bearer_precedence="auth-bearer-precedence";
 sse_auth_empty_bearer="auth-empty-bearer";
 sse_auth_lower_bearer="auth-lower-bearer";
 sse_auth_invalid_cookie_origin="auth-invalid-cookie-origin";
 sse_auth_no_mailbox="auth-no-mailbox";
}

#[tokio::test]
async fn sse_streamed_notifications() -> Result<(), BoxError> {
    run("streamed-notifications").await
}

sse_cases! {
 sse_params_email="params-email";
 sse_params_unknown="params-unknown";
 sse_params_comma="params-comma";
 sse_params_wildcard="params-wildcard";
 sse_params_duplicate="params-duplicate";
 sse_params_bad_escape="params-bad-escape";
 sse_params_semicolon="params-semicolon";
 sse_params_ping="params-ping";
 sse_params_unknown_live="params-unknown-live";
 sse_params_bad_ping="params-bad-ping";
 sse_params_negative_ping="params-negative-ping";
 sse_params_last_event_id="params-last-event-id";
 sse_cross_tenant="cross-tenant";
}

sse_cases! {
 sse_prod_empty_origin="prod-empty";
 sse_prod_pinned_origin="prod-pinned";
 sse_prod_foreign_origin="prod-foreign";
 sse_raw_json="raw-json";
}

sse_cases! {
 sse_guest_state="guest-state";
 sse_guest_topology="guest-topology";
sse_guest_topology_with_meet_enabled="guest-topology-meet";
 sse_guest_disabled="guest-disabled";
 sse_guest_expired="guest-expired";
 sse_guest_feature_off="guest-feature-off";
 sse_guest_without_claim="guest-without-claim";
 sse_guest_claim_only="guest-claim-only";
 sse_revoke_all="revoke-all";
 sse_revoke_jti="revoke-jti";
 sse_revoke_family="revoke-family";
 sse_revoked_handshake="revoked-handshake";
}

sse_cases! {
 sse_resource_presence="resource-presence";
 sse_resource_budget="resource-budget";
 sse_write_deadline="write-deadline";
 sse_head="head";
}

async fn run(case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case(case).ok_or("SSE tests require a database")?;
    let owner = db.connect().await?;
    let foreign = fixture::account(&owner, "jmap5-foreign").await?;
    let account = if case.starts_with("guest-") && case != "guest-claim-only" {
        mailboxless(&owner).await?
    } else {
        fixture::account(&owner, "jmap5").await?
    };
    let saved_chat: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.chat'",
            &[],
        )
        .await?
        .get(0);
    let saved_guest: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    let topology = case.starts_with("guest-topology");
    let mut saved_apps = Vec::new();
    if topology {
        for app in ["feature.drive", "feature.meet"] {
            let enabled: bool = owner
                .query_one("SELECT enabled FROM feature_toggles WHERE key=$1", &[&app])
                .await?
                .try_get(0)?;
            saved_apps.push((app, enabled));
        }
    }
    let result = AssertUnwindSafe(async {
        if case == "mail-denied" {
            owner.execute(
                "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,'mail',false) \
                 ON CONFLICT(user_id,app) DO UPDATE SET enabled=false",
                &[&account.user],
            ).await?;
        }
        if topology {
            owner.execute("UPDATE feature_toggles SET enabled=true WHERE key IN ('feature.chat','feature.drive')", &[]).await?;
            owner.execute("UPDATE feature_toggles SET enabled=$1 WHERE key='feature.meet'", &[&(case == "guest-topology-meet")]).await?;
        }
        if case.starts_with("resource-") {
            owner.execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.chat'", &[]).await?;
        }
        if case.starts_with("guest-") && case != "guest-claim-only" {
            let status = if case == "guest-disabled" {
                "disabled"
            } else {
                "active"
            };
            owner.execute("INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status,expires_at) VALUES($1,'guest@test','inviter@test',$2,$3,CASE WHEN $4 THEN now()-interval '1 hour' ELSE NULL END)", &[&account.user, &account.domain, &status, &(case == "guest-expired")]).await?;
            owner.execute("UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'", &[&(case != "guest-feature-off")]).await?;
            for (app, enabled) in [("drive", true), ("meet", true), ("chat", false)] {
                owner.execute("INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,$2,$3) ON CONFLICT(user_id,app) DO UPDATE SET enabled=excluded.enabled", &[&account.user, &app, &enabled]).await?;
            }
        }
        if case == "revoked-handshake" {
            owner.execute("INSERT INTO session_revocations(user_id,scope,reason,not_before,expires_at) VALUES($1,'all','jmap5',now(),now()+interval '10 minutes')", &[&account.user]).await?;
        }
        if case == "cross-tenant" {
            owner.execute("UPDATE mailboxes SET jmap_email_state=999,jmap_mailbox_state=888,jmap_thread_state=777 WHERE id=$1 AND user_id=$2", &[&foreign.mailbox, &foreign.user]).await?;
        }
        let routes = {
            let denylist = common::loaded_denylist(&db).await?;
            let commands = std::sync::Arc::new({
                let __tx_app = common::patient_exec(db.app.as_deref().ok_or("DB_APP_DSN required")?, 4)?;
                let __tx_worker = Some(common::patient_worker(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 4)?);
                setjoin_http_adapters::jmap::JmapCommands {
                    tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                    services: None,
                    exec: __tx_app,
                    worker: __tx_worker,
                    keys: common::recovery_keys(),
                    issuer: "mailserver".into(),
                    denylist: Some(denylist),
                }
            });
            let mut ws = setjoin_http_adapters::jmap::push::WebSocketRoute::new(commands, db.direct.clone());
            if case.starts_with("prod-") {
                ws.production = true;
                ws.allowed_host = "mail.test".into();
            }
            let presence = setjoin_http_adapters::jmap::presence::PresenceRoute::new(ws.commands.clone(), ws.registry.clone());
            let mut sse = setjoin_http_adapters::jmap::sse::EventSourceRoute::new(&ws);
            if case == "write-deadline" {
                sse = sse.with_stream_write_deadline(Some(Duration::from_secs(120)));
            }
            RouteTable::default().with(sse).with(ws).with(presence)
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
        let observation = AssertUnwindSafe(async {
            let before_presence = if case == "resource-presence" {
                Some(jmap_sse_lifetime::resources::presence(address, account.user).await?)
            } else {
                None
            };

            let scope = mail::push_scope(&[&account, &foreign]);
            let watch = scope.watch(&db, &owner, &mail::channels(&account, &foreign)).await?;
            let extra = match case {
                c if c.starts_with("guest-") && c != "guest-without-claim" => json!({"acct":"guest"}),
                "auth-refresh" => json!({"typ":"refresh"}),
                "auth-scoped" => json!({"scp":"drive"}),
                "auth-no-iat" => json!({"iat":null}),
                "auth-expired" => json!({"exp":1}),
                _ => json!({}),
            };
            let token = common::recovery_token_with(
                if case == "auth-no-mailbox" {
                    i64::MAX
                } else {
                    account.user
                },
                extra,
            );
            let query = match case {
                "streamed-notifications" | "raw-json" | "resource-presence" | "resource-budget" => "closeafter=no".into(),
                "write-deadline" => "ping=1".into(),
                "auth-query-only" => format!("closeafter=state&access_token={token}"),
                "params-email" => "closeafter=state&types=Email".into(),
                "params-unknown" => "closeafter=state&types=Unknown".into(),
                "params-comma" => "closeafter=state&types=,,".into(),
                "params-wildcard" => "closeafter=state&types=%20*%20".into(),
                "params-duplicate" => "closeafter=state&types=Email&types=Task".into(),
                "params-bad-escape" => "closeafter=state&types=%ZZ&types=Email".into(),
                "params-semicolon" => "closeafter=state&types=Task;ignored=x&types=Email".into(),
                "params-ping" | "guest-topology" | "guest-topology-meet" => "ping=1".into(),
                c if c.starts_with("revoke-") => "closeafter=no".into(),
                "params-unknown-live" => "types=Unknown&ping=1".into(),
                "params-bad-ping" => "closeafter=state&ping=not-an-integer".into(),
                "params-negative-ping" => "closeafter=no&ping=-1".into(),
                "cross-tenant" => format!("closeafter=state&accountId={}&user_id={}&mailbox_id={}", foreign.mailbox, foreign.user, foreign.mailbox),
                _ => "closeafter=state".into(),
            };
            let mut request = Request::builder()
                .method(if case == "head" {
                    "HEAD"
                } else {
                    "GET"
                })
                .uri(format!("http://{address}/jmap/eventsource?{query}"));
            match case {
                "auth-missing" | "auth-query-only" => {}
                "prod-empty" | "prod-pinned" | "prod-foreign" => {
                    request = request.header("cookie", format!("access_token={token}"));
                    if case != "prod-empty" {
                        request = request.header(
                            "origin",
                            if case == "prod-pinned" {
                                "https://mail.test"
                            } else {
                                "https://foreign.test"
                            },
                        );
                    }
                }
                "auth-invalid" => {
                    request = request.header("authorization", "Bearer invalid");
                }
                // This fixture deliberately pairs a different Host with the socket origin.
                "cookie-same-origin" => {
                    request = request.header("host", "legacy-upstream.test").header("cookie", format!("access_token={token}")).header("origin", format!("http://{address}"));
                }
                "cookie-matching-authority" => {
                    request = request.header("host", "mail.test").header("cookie", format!("access_token={token}")).header("origin", "http://mail.test");
                }
                "auth-quoted-cookie" => {
                    request = request.header("cookie", format!("access_token=\"{token}\""));
                }
                "auth-first-cookie" => {
                    request = request.header("cookie", format!("access_token=bad; access_token={token}"));
                }
                "auth-foreign-cookie" | "auth-invalid-cookie-origin" => {
                    request = request
                        .header(
                            "cookie",
                            format!(
                                "access_token={}",
                                if case == "auth-foreign-cookie" {
                                    token.as_str()
                                } else {
                                    "bad"
                                }
                            ),
                        )
                        .header("origin", "https://foreign.test");
                }
                "auth-bearer-precedence" => {
                    request = request.header("authorization", format!("Bearer {token}")).header("cookie", "access_token=bad");
                }
                "auth-empty-bearer" => {
                    request = request.header("authorization", "Bearer ").header("cookie", format!("access_token={token}"));
                }
                "auth-lower-bearer" => {
                    request = request.header("authorization", "bearer bad").header("cookie", format!("access_token={token}"));
                }
                _ => {
                    request = request.header("authorization", format!("Bearer {token}"));
                }
            }
            if case == "params-last-event-id" {
                request = request.header("last-event-id", "999999");
            }
            if case == "auth-foreign-bearer" {
                request = request.header("origin", "https://foreign.test");
            }

            let response = common::send(address, request.header("x-request-id", REQUEST_ID).body(common::full(""))?).await;
            if case == "params-bad-escape" {
                let (head, body) = response.into_parts();
                let bytes = body.collect().await?.to_bytes();
                wire::framed(head.status.as_u16(), &head.headers, &bytes, 400, "application/problem+json", REQUEST_ID, &[])?;
                check::same("SSE URL", &check::problem(400, "", "invalid URL encoding"), &serde_json::from_slice(&bytes)?)?;
            } else if let Some(failure) = refusal(case) {
                let (head, body) = response.into_parts();
                let bytes = body.collect().await?.to_bytes();
                failure.check(head.status.as_u16(), &head.headers, &bytes)?;
            } else {
                stream_headers(&response, case == "head")?;
                exercise(case, &owner, address, &account, &foreign, response, before_presence).await?;
            }
            let mut effects = watch.finish(&scope, &owner).await?;
            if case == "streamed-notifications" {
                let own = format!("tag:{}", account.mailbox);
                effects.notify(format!("tag:{}", foreign.mailbox), json!({"secret":"foreign"}));
                effects.notify(&own, json!("broken"));
                effects.notify(&own, serde_json::from_str(WIPE)?);
                effects.notify(&own, json!({"state":999999}));
            } else if case.starts_with("guest-topology") {
                effects.notify("tag:0", json!({"secret":"denied"}));
            }
            effects.verify()?;
            push::active(address).await
        })
        .catch_unwind()
        .await;
        server.abort();
        let _ = server.await;
        match observation {
            Ok(result) => result,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
    .catch_unwind()
    .await;
    owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id=$1",
            &[&account.user],
        )
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
            &[&saved_guest],
        )
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.chat'",
            &[&saved_chat],
        )
        .await?;
    for (key, enabled) in saved_apps {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key=$2",
                &[&enabled, &key],
            )
            .await?;
    }
    fixture::remove(&owner, &account).await?;
    fixture::remove(&owner, &foreign).await?;

    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn refusal(case: &str) -> Option<Failure> {
    use Failure::Plain;
    match case {
        "auth-missing" | "auth-query-only" => Some(Plain(401, "missing access_token\n")),
        "auth-invalid" | "auth-refresh" | "auth-scoped" | "auth-no-iat" | "auth-expired"
        | "auth-first-cookie" | "revoked-handshake" => Some(Plain(401, "invalid token\n")),
        "auth-foreign-cookie"
        | "auth-invalid-cookie-origin"
        | "prod-empty"
        | "prod-foreign"
        | "cookie-same-origin" => Some(Plain(403, "origin not allowed\n")),
        "auth-no-mailbox" => Some(Plain(403, "no primary mailbox\n")),
        "guest-feature-off" => Some(Plain(404, "404 page not found\n")),
        "guest-disabled" | "guest-expired" | "guest-claim-only" => Some(Failure::Unauthorized),
        _ => None,
    }
}

fn initial(case: &str, account: &fixture::Account) -> String {
    match case {
        "mail-denied" => event(
            "state",
            &json!({"@type":"StateChange","changed":{account.mailbox.to_string():{
                "Calendar":"0","CalendarEvent":"0","Contact":"0","Task":"0"
            }}})
            .to_string(),
        ),
        "params-email" | "params-duplicate" | "params-semicolon" => event(
            "state",
            &json!({
            "@type":"StateChange","changed":{account.mailbox.to_string():{"Email":"0"}}
            })
            .to_string(),
        ),
        "params-unknown" | "params-comma" | "head" | "guest-state" | "guest-without-claim" => {
            String::new()
        }
        "guest-topology" | "guest-topology-meet" | "params-unknown-live" => ping(),
        _ => initial_state(account),
    }
}

fn ping() -> String {
    event("ping", r#"{"interval":1}"#)
}

const WIPE: &str = r#"{"type":"offline.wipe","why":"SSE Go drops controls"}"#;

async fn exercise(
    case: &str,
    owner: &tokio_postgres::Client,
    address: std::net::SocketAddr,
    account: &fixture::Account,
    foreign: &fixture::Account,
    response: Response<Incoming>,
    before_presence: Option<bool>,
) -> Result<(), BoxError> {
    let expected = initial(case, account);
    let mut stream = Frames {
        body: response.into_body(),
        buffer: Vec::new(),
    };
    if !expected.is_empty() {
        expect_frame(&expected, &stream.next().await?)?;
    }
    match case {
        "resource-presence" | "resource-budget" => {
            jmap_sse_lifetime::resources::observe(case, address, account, stream, before_presence)
                .await?;
        }
        "write-deadline" => {
            expect_frame(&ping(), &stream.next().await?)?;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(121)).await;
            tokio::time::resume();
            if stream.terminal_kind(Duration::from_secs(5)).await? != "abrupt" {
                return Err(
                    "the whole-stream write deadline must interrupt the chunked body".into(),
                );
            }
        }
        "revoke-all" | "revoke-family" | "revoke-jti" => {
            for payload in [
                "malformed".to_owned(),
                json!({"user_id":foreign.user,"scope":"jti","jti":"blobs1-test"}).to_string(),
                json!({"user_id":account.user,"scope":"jti","jti":"other"}).to_string(),
                json!({"user_id":account.user,"scope":"all","not_before":"bad"}).to_string(),
            ] {
                owner
                    .query("SELECT pg_notify('session_revoke',$1)", &[&payload])
                    .await?;
            }
            owner
                .query(
                    "SELECT pg_notify($1,$2)",
                    &[
                        &format!("chat:{}", account.user),
                        &r#"{"marker":"not-revoked"}"#,
                    ],
                )
                .await?;
            expect_frame(
                &event("chat", r#"{"marker":"not-revoked"}"#),
                &stream.next().await?,
            )?;
            let scope = &case[7..];
            let jti = (scope == "jti").then_some("blobs1-test");
            let family = (scope == "family").then_some("blobs1-test");
            owner.execute("INSERT INTO session_revocations(user_id,scope,reason,jti,family_id,not_before,expires_at) VALUES($1,$2,'jmap5',$3,$4,now(),now()+interval '10 minutes')",&[&account.user,&scope,&jti,&family]).await?;
            let before: String = owner
                .query_one("SELECT to_jsonb(now())::text", &[])
                .await?
                .get(0);
            let payload=json!({"user_id":account.user,"scope":scope,"jti":"blobs1-test","family_id":"blobs1-test","not_before":serde_json::from_str::<String>(&before)?}).to_string();
            owner
                .query("SELECT pg_notify('session_revoke',$1)", &[&payload])
                .await?;
            stream.ended(Duration::from_secs(10)).await?;
        }
        "guest-topology" | "guest-topology-meet" => {
            for prefix in ["chat", "tag", "calendar", "contact", "task"] {
                owner
                    .query(
                        "SELECT pg_notify($1,$2)",
                        &[
                            &format!(
                                "{prefix}:{}",
                                if prefix == "chat" { account.user } else { 0 }
                            ),
                            &r#"{"secret":"denied"}"#,
                        ],
                    )
                    .await?;
            }
            for prefix in ["drive-watch", "meet"] {
                owner
                    .query(
                        "SELECT pg_notify($1,$2)",
                        &[
                            &format!("{prefix}:{}", account.user),
                            &r#"{"marker":"guest"}"#,
                        ],
                    )
                    .await?; // A grant cannot override a disabled application. Observe a full
                             // heartbeat interval when Meet is disabled and its event when enabled.
                let wanted = if prefix == "meet" && case == "guest-topology" {
                    ping()
                } else {
                    event(prefix, r#"{"marker":"guest"}"#)
                };
                expect_frame(&wanted, &stream.next().await?)?;
            }
        }
        "params-ping" => expect_frame(&ping(), &stream.next().await?)?,
        "params-unknown-live" | "params-negative-ping" => {
            if case == "params-negative-ping" {
                tokio::time::sleep(Duration::from_millis(1100)).await;
            }
            owner
                .query(
                    "SELECT pg_notify($1,$2)",
                    &[&format!("chat:{}", account.user), &r#"{"marker":"alive"}"#],
                )
                .await?;

            expect_frame(
                &event("chat", r#"{"marker":"alive"}"#),
                &stream.next().await?,
            )?;
        }
        "raw-json" => {
            for payload in [
                "null",
                "[1,true]",
                " {\n  \"marker\": \"<>&雪\"\n}",
                "1e999",
            ] {
                owner
                    .query(
                        "SELECT pg_notify($1,$2)",
                        &[&format!("chat:{}", account.user), &payload],
                    )
                    .await?;

                // Raw notifications keep their JSON spelling and emit one data field per line.
                let data = payload.trim().replace('\n', "\ndata: ");
                expect_frame(&event("chat", &data), &stream.next().await?)?;
            }
        }
        "streamed-notifications" => {
            for channel in [
                "tag",
                "calendar",
                "contact",
                "task",
                "chat",
                "meet",
                "drive-watch",
            ] {
                owner
                    .query(
                        "SELECT pg_notify($1,$2)",
                        &[
                            &format!(
                                "{channel}:{}",
                                if ["tag", "calendar", "contact", "task"].contains(&channel) {
                                    foreign.mailbox
                                } else {
                                    foreign.user
                                }
                            ),
                            &r#"{"secret":"foreign"}"#,
                        ],
                    )
                    .await?;
            }
            let own = format!("tag:{}", account.mailbox);
            for payload in ["broken", WIPE, r#"{"state":999999}"#] {
                owner
                    .query("SELECT pg_notify($1,$2)", &[&own, &payload])
                    .await?;
            }

            expect_frame(&event("offline.wipe", WIPE), &stream.next().await?)?;
            let mail_state = push::change(account.mailbox, 0, 0, 0, false);
            expect_frame(
                &event("state", &mail_state.to_string()),
                &stream.next().await?,
            )?;
            owner.batch_execute("BEGIN").await?;
            for (prefix, payload) in [
                ("calendar", r#"{"event":"rsvp","event_id":9}"#),
                ("contact", r#"{"contact_id":null}"#),
                ("task", r#"{"task_id":null}"#),
            ] {
                owner
                    .query(
                        "SELECT pg_notify($1,$2)",
                        &[&format!("{prefix}:{}", account.mailbox), &payload],
                    )
                    .await?;
            }
            owner.batch_execute("COMMIT").await?;
            expect_frame(&initial_state(account), &stream.next().await?)?;
            for prefix in ["chat", "meet", "drive-watch"] {
                owner
                    .query(
                        "SELECT pg_notify($1,$2)",
                        &[&format!("{prefix}:{}", account.user), &"not json"],
                    )
                    .await?;
                owner
                    .query(
                        "SELECT pg_notify($1,$2)",
                        &[
                            &format!("{prefix}:{}", account.user),
                            &" { \"marker\" : \"own\" } ",
                        ],
                    )
                    .await?;

                expect_frame(
                    &event(prefix, r#"{ "marker" : "own" }"#),
                    &stream.next().await?,
                )?;
            }
        }
        _ => stream.finished().await?,
    }
    Ok(())
}
struct Frames {
    body: hyper::body::Incoming,
    buffer: Vec<u8>,
}
impl Frames {
    // closeafter=state and HEAD must end with no queued events or trailing bytes.
    async fn finished(&mut self) -> Result<(), BoxError> {
        if !self.buffer.is_empty() {
            return Err("unexpected bytes after SSE response".into());
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(frame) = self.body.frame().await {
                if !frame?
                    .into_data()
                    .map_err(|_| "unexpected SSE trailer")?
                    .is_empty()
                {
                    return Err("unexpected bytes after SSE response".into());
                }
            }
            Ok::<_, BoxError>(())
        })
        .await?
    }
    async fn ended(&mut self, duration: Duration) -> Result<(), BoxError> {
        let kind = self.terminal_kind(duration).await?;
        if kind != "clean" {
            return Err(format!("expected clean close, got {kind}").into());
        }
        Ok(())
    }
    async fn terminal_kind(&mut self, duration: Duration) -> Result<String, BoxError> {
        tokio::time::timeout(duration, async {
            loop {
                if let Some(end) = self.buffer.windows(2).position(|b| b == b"\n\n") {
                    let frame = String::from_utf8(self.buffer.drain(..end + 2).collect())?;
                    if frame != ping() && frame != ": keepalive\n\n" {
                        return Err(format!("unexpected frame before close: {frame}").into());
                    }
                } else {
                    match self.body.frame().await {
                        None if self.buffer.is_empty() => {
                            return Ok::<_, BoxError>("clean".to_owned())
                        }
                        None => return Err("partial SSE event at close".into()),
                        Some(Err(error)) => {
                            let mut cause: Option<&(dyn std::error::Error + 'static)> =
                                Some(&error);
                            let mut truncated = error.is_incomplete_message();
                            while let Some(err) = cause {
                                truncated |= err
                                    .downcast_ref::<std::io::Error>()
                                    .is_some_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof);
                                cause = err.source();
                            }
                            if truncated && self.buffer.is_empty() {
                                return Ok("abrupt".to_owned());
                            }
                            return Err(error.into());
                        }
                        Some(Ok(frame)) => {
                            if let Ok(data) = frame.into_data() {
                                self.buffer.extend_from_slice(&data)
                            }
                        }
                    }
                }
            }
        })
        .await?
    }
    async fn next(&mut self) -> Result<String, BoxError> {
        loop {
            if let Some(end) = self.buffer.windows(2).position(|b| b == b"\n\n") {
                return Ok(String::from_utf8(self.buffer.drain(..end + 2).collect())?);
            }
            let frame = tokio::time::timeout(Duration::from_secs(15), self.body.frame())
                .await?
                .ok_or("SSE stream ended before expected frame")??;
            if let Ok(data) = frame.into_data() {
                self.buffer.extend_from_slice(&data);
            }
        }
    }
}

async fn mailboxless(owner: &tokio_postgres::Client) -> Result<fixture::Account, BoxError> {
    let domain:i64=owner.query_one("INSERT INTO domains(name,is_local) VALUES('guest-'||gen_random_uuid()::text||'.test',false) RETURNING id",&[]).await?.get(0);
    let user:i64=owner.query_one("INSERT INTO users(username,domain_id,email,display_name,password_hash) SELECT 'jmap5@'||name,id,'jmap5@'||name,'JMAP5 Guest','x' FROM domains WHERE id=$1 RETURNING id",&[&domain]).await?.get(0);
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

#[tokio::test]
async fn sse_public_registry_evicts_targets_and_releases_budget() -> Result<(), BoxError> {
    jmap_sse_lifetime::registry::eviction().await
}
#[tokio::test]
async fn sse_legacy_profile_shape_is_verified_natively() -> Result<(), BoxError> {
    jmap_sse_lifetime::registry::legacy().await
}

#[tokio::test]
async fn sse_executable_serves_initial_state() -> Result<(), BoxError> {
    jmap_sse_lifetime::registry::executable().await
}
#[tokio::test]
async fn sse_idle_without_ping_receives_keepalive_and_closes_on_revocation() -> Result<(), BoxError>
{
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("sse-server-keepalive") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "jmap5-keepalive").await?;
    let result = async {
        let denylist = common::loaded_denylist(&db).await?;
        let commands = std::sync::Arc::new({
            let __tx_app = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
            let __tx_worker = Some(common::patient_worker(
                db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
                4,
            )?);
            setjoin_http_adapters::jmap::JmapCommands {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                services: None,
                exec: __tx_app,
                worker: __tx_worker,
                keys: common::recovery_keys(),
                issuer: "mailserver".into(),
                denylist: Some(denylist),
            }
        });
        let ws =
            setjoin_http_adapters::jmap::push::WebSocketRoute::new(commands, db.direct.clone());
        let sse = setjoin_http_adapters::jmap::sse::EventSourceRoute::new(&ws)
            .with_keepalive_interval(Some(Duration::from_millis(50)));
        crate::common::assert_native_route(18, "GET", "/jmap/eventsource");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(30),
                edge_limit: None,
            },
            RouteTable::default().with(sse),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let observed = async {
            let token = common::recovery_token(account.user);
            // 1. Idle stream with NO `ping` parameter receives server-side `: keepalive\n\n`.
            let resp = common::send(
                address,
                Request::builder()
                    .uri(format!("http://{address}/jmap/eventsource"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(""))?,
            )
            .await;
            if resp.status() != 200 {
                return Err(format!("SSE idle connect failed: {}", resp.status()).into());
            }
            let mut stream = Frames {
                body: resp.into_body(),
                buffer: Vec::new(),
            };
            let initial = stream.next().await?;
            if !initial.starts_with("event: state\n") {
                return Err(format!("expected initial state event, got: {initial}").into());
            }
            let ka1 = stream.next().await?;
            let ka2 = stream.next().await?;
            if ka1 != ": keepalive\n\n" || ka2 != ": keepalive\n\n" {
                return Err(format!("expected keepalive comments, got {ka1:?} and {ka2:?}").into());
            }
            // 2. Client with a larger `ping=60` also receives server-side `: keepalive\n\n`
            //    without waiting 60 s.
            let resp_large = common::send(
                address,
                Request::builder()
                    .uri(format!("http://{address}/jmap/eventsource?ping=60"))
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(""))?,
            )
            .await;
            if resp_large.status() != 200 {
                return Err(format!("SSE ping=60 connect failed: {}", resp_large.status()).into());
            }
            let mut stream_large = Frames {
                body: resp_large.into_body(),
                buffer: Vec::new(),
            };
            let _ = stream_large.next().await?;
            let ka_large = stream_large.next().await?;
            if ka_large != ": keepalive\n\n" {
                return Err(format!("expected keepalive on ping=60, got {ka_large:?}").into());
            }
            // 3. Session revocation still closes both streams promptly.
            let payload = json!({
                "user_id": account.user,
                "scope": "jti",
                "jti": "blobs1-test"
            })
            .to_string();
            owner
                .query("SELECT pg_notify('session_revoke',$1)", &[&payload])
                .await?;
            stream.ended(Duration::from_secs(5)).await?;
            stream_large.ended(Duration::from_secs(5)).await?;
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        let _ = server.await;
        observed
    }
    .await;
    fixture::remove(&owner, &account).await?;
    result
}

#[tokio::test]
async fn sse_idle_keepalive_survives_past_120s_and_revalidates_within_jitter_bound(
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("sse-keepalive-past-120s") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "jmap5-keepalive-long").await?;
    let result = async {
        let denylist = common::loaded_denylist(&db).await?;
        let commands = std::sync::Arc::new({
            let __tx_app = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
            let __tx_worker = Some(common::patient_worker(
                db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
                4,
            )?);
            setjoin_http_adapters::jmap::JmapCommands {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                services: None,
                exec: __tx_app,
                worker: __tx_worker,
                keys: common::recovery_keys(),
                issuer: "mailserver".into(),
                denylist: Some(denylist),
            }
        });
        let ws = setjoin_http_adapters::jmap::push::WebSocketRoute::new(commands, db.direct.clone());
        // Production defaults: 30s server keepalive, per-write 120s timeout (NO whole-stream
        // 120s cutoff), and jittered [240s, 360s] periodic re-validation (#390).
        let sse = setjoin_http_adapters::jmap::sse::EventSourceRoute::new(&ws);
        crate::common::assert_native_route(18, "GET", "/jmap/eventsource");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(30),
                edge_limit: None,
            },
            RouteTable::default().with(sse),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let observed = async {
            let live_token = common::recovery_token(account.user);
            let expiring_token = common::recovery_token_with(
                account.user,
                json!({"exp": jiff::Timestamp::now().as_second() + 2}),
            );
            let open_idle = |tok: String| async move {
                let resp = common::send(
                    address,
                    Request::builder()
                        .uri(format!("http://{address}/jmap/eventsource"))
                        .header("authorization", format!("Bearer {tok}"))
                        .body(common::full(""))?,
                )
                .await;
                if resp.status() != 200 {
                    return Err::<Frames, BoxError>(
                        format!("SSE idle connect failed: {}", resp.status()).into(),
                    );
                }
                let mut s = Frames {
                    body: resp.into_body(),
                    buffer: Vec::new(),
                };
                let initial = s.next().await?;
                if !initial.starts_with("event: state\n") {
                    return Err(format!("expected initial state, got {initial:?}").into());
                }
                Ok(s)
            };
            let mut live = open_idle(live_token).await?;
            let mut expiring = open_idle(expiring_token).await?;
            // Let `expiring`'s wall-clock JWT `exp` pass before advancing the Tokio clock.
            tokio::time::sleep(Duration::from_secs(3)).await;

            // Advance across 7 × 30s = 210s (+3s = 213s): well past 120s, safely below the
            // 240s lower revalidation jitter bound. Both idle streams MUST receive `: keepalive\n\n`
            // on every tick and MUST NOT abort at 120s.
            for tick in 1..=7 {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(30)).await;
                tokio::time::resume();
                let f_live = live.next().await?;
                let f_exp = expiring.next().await?;
                if f_live != ": keepalive\n\n" || f_exp != ": keepalive\n\n" {
                    return Err(format!(
                        "tick {tick}: expected `: keepalive\\n\\n`, got live={f_live:?} expiring={f_exp:?}"
                    )
                    .into());
                }
            }

            // Advance across ticks 8..=13 (to ~393s > 360s upper revalidation jitter bound)
            // in 30s steps so `live` receives keepalives (never hitting the 120s per-write
            // budget) while `expiring` closes cleanly once jittered re-validation fires
            // inside [240s, 360s].
            let mut expiring_closed = false;
            for tick in 8..=13 {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(30)).await;
                tokio::time::resume();
                let f_live = live.next().await?;
                if f_live != ": keepalive\n\n" {
                    return Err(
                        format!("tick {tick}: expected `: keepalive\\n\\n` on live, got {f_live:?}")
                            .into(),
                    );
                }
                if !expiring_closed {
                    match expiring.next().await {
                        Ok(f) if f == ": keepalive\n\n" => {}
                        Ok(other) => {
                            return Err(format!(
                                "tick {tick}: unexpected frame on expiring stream: {other:?}"
                            )
                            .into());
                        }
                        Err(err) if err.to_string().contains("SSE stream ended before expected frame") => {
                            // Stream ended cleanly after revalidation closed it.
                            expiring_closed = true;
                        }
                        Err(err) => {
                            return Err(format!(
                                "tick {tick}: expiring stream ended abruptly instead of cleanly: {err}"
                            )
                            .into());
                        }
                    }
                }
            }
            if !expiring_closed {
                expiring.ended(Duration::from_secs(5)).await?;
            }

            // `live` MUST STILL be open past 360s, deliver new events, and then close cleanly
            // upon `session_revoke`.
            owner
                .query(
                    "SELECT pg_notify($1,$2)",
                    &[
                        &format!("chat:{}", account.user),
                        &r#"{"marker":"alive-past-360s"}"#,
                    ],
                )
                .await?;
            loop {
                let frame = live.next().await?;
                if frame == ": keepalive\n\n" {
                    continue;
                }
                if !frame.contains("alive-past-360s") {
                    return Err(format!("unexpected frame after 360s: {frame:?}").into());
                }
                break;
            }
            let payload = json!({
                "user_id": account.user,
                "scope": "jti",
                "jti": "blobs1-test"
            })
            .to_string();
            owner
                .query("SELECT pg_notify('session_revoke',$1)", &[&payload])
                .await?;
            live.ended(Duration::from_secs(5)).await?;
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        let _ = server.await;
        observed
    }
    .await;
    fixture::remove(&owner, &account).await?;
    result
}

#[tokio::test]
async fn sse_huge_ping_does_not_overflow_or_abort_and_delivers_controls() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("sse-huge-ping-and-controls") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "jmap264").await?;
    let result = async {
        let denylist = common::loaded_denylist(&db).await?;
        let commands = std::sync::Arc::new({
            let __tx_app = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
            let __tx_worker = Some(common::patient_worker(
                db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
                4,
            )?);
            setjoin_http_adapters::jmap::JmapCommands {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                services: None,
                exec: __tx_app,
                worker: __tx_worker,
                keys: common::recovery_keys(),
                issuer: "mailserver".into(),
                denylist: Some(denylist),
            }
        });
        let ws =
            setjoin_http_adapters::jmap::push::WebSocketRoute::new(commands, db.direct.clone());
        let sse = setjoin_http_adapters::jmap::sse::EventSourceRoute::new(&ws);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: Duration::from_secs(30),
                edge_limit: None,
            },
            RouteTable::default().with(sse),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let token = common::recovery_token(account.user);
        let req = Request::builder()
            .method("GET")
            .uri(format!(
                "http://{address}/jmap/eventsource?closeafter=no&ping=9223372036854775807"
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let response = common::send(address, req).await;
        assert_eq!(response.status().as_u16(), 200);
        let mut stream = Frames {
            body: response.into_body(),
            buffer: Vec::new(),
        };
        let initial = stream.next().await?;
        assert!(initial.starts_with("event: state\n"), "got {initial:?}");
        // Control notifications on tag:<mailbox> must be delivered (not discarded).
        let chan = format!("tag:{}", account.mailbox);
        for ctrl in [
            r#"{"type":"offline.wipe","why":"test"}"#,
            r#"{"type":"capsChanged","caps":["mail"]}"#,
            r#"{"type":"MailWorkEvent","job":1}"#,
        ] {
            owner
                .query("SELECT pg_notify($1,$2)", &[&chan, &ctrl])
                .await?;
        }
        let mut got = String::new();
        for _ in 0..3 {
            got.push_str(&stream.next().await?);
        }
        assert!(
            got.contains("event: offline.wipe\n"),
            "missing offline.wipe: {got:?}"
        );
        assert!(
            got.contains("event: capsChanged\n"),
            "missing capsChanged: {got:?}"
        );
        assert!(
            got.contains("event: MailWorkEvent\n"),
            "missing MailWorkEvent: {got:?}"
        );
        server.abort();
        let _ = server.await;
        Ok::<_, BoxError>(())
    }
    .await;
    fixture::remove(&owner, &account).await?;
    result
}
