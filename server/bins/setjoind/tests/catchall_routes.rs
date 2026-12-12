//! Root mux, application gates and negotiated webmail resources through the host.
use crate::common;
use crate::reply::Expected;
use common::BoxError;
use futures_util::FutureExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{path::PathBuf, sync::Arc};
#[path = "catchall_oracle/assets.rs"]
mod assets;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Native-only faults injected through a shadowing schema on the catch-all's executor
/// (the verifier reads the real tables): T9 toggle read, T8 entitlement read.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Toggle,
    Entitlement,
}
#[derive(Clone)]
struct Case {
    website: bool,
    headers: Vec<(&'static str, String)>,
    auth: bool,
    foreign: bool,
    enabled: bool,
    configured: bool,
    entitled: bool,
    fault: Fault,
    name: &'static str,
    method: &'static str,
    uri: &'static str,
}
fn cases() -> Vec<Case> {
    use sha2::{Digest, Sha256};
    let script_tag = || {
        format!(
            "\"sha256-{:x}\"",
            Sha256::digest(assets::application_script())
        )
    };
    let c = |name, method, uri| Case {
        name,
        method,
        uri,
        website: false,
        headers: vec![],
        auth: false,
        foreign: false,
        enabled: true,
        configured: false,
        entitled: true,
        fault: Fault::None,
    };
    vec![
        c("root_unknown", "GET", "/catchall-unknown"),
        c("mux_clean_get", "GET", "/a//b/../c?x=1&y=%20"),
        c("mux_clean_post", "POST", "/a/./b"),
        c("mux_clean_reserved", "GET", "/a//b;c,d"),
        c("mux_inner_encoded_slash", "GET", "/api/%63hat"),
        c("mux_clean_head", "HEAD", "/api//phantom"),
        c("mux_encoded_clean", "GET", "/a//%2e/%2f"),
        c("mux_encoded_dot", "GET", "/%2e%2e/phantom"),
        c("mux_api_slash", "GET", "/api?q=1"),
        c("mux_api_slash_post", "POST", "/api"),
        c("mux_inner_slash", "GET", "/api/chat?q=2"),
        c("mux_legacy_post", "POST", "/chat/phantom?a=1"),
        c(
            "mux_legacy_absolute",
            "POST",
            "http://mail.test/chat/phantom?x=%26",
        ),
        c("mux_legacy_options", "OPTIONS", "/drive/phantom"),
        c("mux_legacy_unknown", "POST", "/unknown"),
        c("mux_api_unknown", "GET", "/api/unknown"),
        c("mux_api_literal_wrong_method", "POST", "/api/docs"),
        c("mux_api_wrong_method", "PATCH", "/api/admin/users"),
        c("mux_api_unknown_head", "HEAD", "/api/unknown"),
        c("mux_root_head", "HEAD", "/unknown"),
        c("mux_bare_get", "GET", "/chat/phantom"),
        c("mux_bare_meet", "GET", "/meet"),
        c("mux_alias_body", "PUT", "/meet?x=%26"),
        c("mux_connect", "CONNECT", "/a//b"),
        Case {
            auth: true,
            foreign: true,
            ..c("root_foreign", "GET", "/catchall-unknown")
        },
        c("api_unknown", "GET", "/api/phantom"),
        Case {
            headers: vec![("authorization", "Basic Zm9vOmJhcg==".into())],
            ..c("api_basic", "GET", "/api/phantom")
        },
        Case {
            headers: vec![("cookie", "access_token=".into())],
            ..c("api_empty_cookie", "GET", "/api/phantom")
        },
        Case {
            headers: vec![("authorization", "Basic Zm9vOmJhcg==".into())],
            ..c("mux_legacy_basic", "POST", "/chat/phantom")
        },
        c("mux_connect_authority", "CONNECT", "mail.test:443"),
        Case {
            auth: true,
            foreign: true,
            ..c("api_foreign", "GET", "/api/phantom")
        },
        c("api_invalid", "PATCH", "/api/phantom"),
        c("chat_anonymous", "GET", "/api/chat/phantom"),
        Case {
            auth: true,
            ..c("chat_unknown", "GET", "/api/chat/phantom")
        },
        Case {
            auth: true,
            foreign: true,
            ..c("chat_foreign", "GET", "/api/chat/phantom")
        },
        Case {
            auth: true,
            ..c("chat_invalid", "POST", "/api/chat/channels/123")
        },
        Case {
            auth: true,
            enabled: false,
            ..c("chat_disabled", "GET", "/api/chat/phantom")
        },
        Case {
            auth: true,
            ..c("chat_encoded_mount", "GET", "/%61pi/chat/phantom")
        },
        c("drive_anonymous", "GET", "/api/drive/phantom"),
        Case {
            auth: true,
            ..c("drive_unknown", "GET", "/api/drive/phantom")
        },
        Case {
            auth: true,
            foreign: true,
            ..c("drive_foreign", "GET", "/api/drive/phantom")
        },
        Case {
            auth: true,
            ..c("drive_invalid", "PATCH", "/api/drive/spaces")
        },
        Case {
            auth: true,
            enabled: false,
            ..c("drive_disabled", "GET", "/api/drive/phantom")
        },
        c("meet_anonymous", "GET", "/api/meet/phantom/path"),
        Case {
            auth: true,
            configured: true,
            ..c("meet_unknown", "GET", "/api/meet/phantom/path")
        },
        Case {
            auth: true,
            foreign: true,
            configured: true,
            ..c("meet_foreign", "GET", "/api/meet/phantom/path")
        },
        Case {
            auth: true,
            configured: true,
            ..c("meet_invalid", "PATCH", "/api/meet/phantom/path")
        },
        Case {
            auth: true,
            enabled: false,
            ..c("meet_disabled", "GET", "/api/meet/phantom/path")
        },
        Case {
            auth: true,
            ..c("meet_unconfigured", "GET", "/api/meet/phantom/path")
        },
        Case {
            auth: true,
            entitled: false,
            ..c("chat_not_entitled", "GET", "/api/chat/phantom")
        },
        Case {
            auth: true,
            entitled: false,
            ..c("drive_not_entitled", "GET", "/api/drive/phantom")
        },
        Case {
            auth: true,
            configured: true,
            entitled: false,
            ..c("meet_not_entitled", "GET", "/api/meet/phantom/path")
        },
        Case {
            auth: true,
            entitled: false,
            fault: Fault::Entitlement,
            ..c("chat_not_entitled_read_fault", "GET", "/api/chat/phantom")
        },
        Case {
            auth: true,
            fault: Fault::Toggle,
            ..c("chat_toggle_read_fault", "GET", "/api/chat/phantom")
        },
        c("meet_exact_anonymous", "PATCH", "/api/meet"),
        Case {
            auth: true,
            configured: true,
            ..c("meet_exact_unknown", "PATCH", "/api/meet")
        },
        Case {
            auth: true,
            foreign: true,
            configured: true,
            ..c("meet_exact_foreign", "PATCH", "/api/meet")
        },
        Case {
            auth: true,
            configured: true,
            ..c("meet_exact_invalid", "DELETE", "/api/meet")
        },
        Case {
            website: true,
            ..c("spa_root", "GET", "/")
        },
        Case {
            website: true,
            ..c("spa_setup", "GET", "/")
        },
        Case {
            website: true,
            ..c("spa_setup_head", "HEAD", "/")
        },
        Case {
            website: true,
            ..c("spa_page", "GET", "/settings/mail")
        },
        Case {
            website: true,
            ..c("spa_directory", "GET", "/meet")
        },
        Case {
            website: true,
            ..c("spa_missing_asset", "GET", "/_app/immutable/missing.js")
        },
        Case {
            website: true,
            ..c("spa_missing_other", "GET", "/missing.js")
        },
        Case {
            website: true,
            ..c("spa_asset", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            ..c("spa_head", "HEAD", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            ..c("spa_json", "GET", "/_app/version.json")
        },
        Case {
            website: true,
            ..c("spa_css", "GET", "/style.css")
        },
        Case {
            website: true,
            ..c("spa_xml", "GET", "/feed.xml")
        },
        Case {
            website: true,
            ..c("spa_model", "GET", "/meet/mediapipe/model.tflite")
        },
        Case {
            website: true,
            headers: vec![("accept-encoding", "gzip".into())],
            ..c("spa_gzip", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("accept-encoding", "gzip;q=0.2, br;q=0.5".into())],
            ..c("spa_brotli", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("accept-encoding", "identity;q=1, br;q=.3".into())],
            ..c("spa_identity_preferred", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("accept-encoding", "*;q=.4".into())],
            ..c("spa_wildcard", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("accept-encoding", "*;q=0".into())],
            ..c("spa_refused", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![
                ("range", "bytes=2-8".into()),
                ("accept-encoding", "br".into()),
            ],
            ..c("spa_range", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("range", "bytes=-8".into())],
            ..c("spa_suffix", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("range", "bytes=99999-".into())],
            ..c("spa_bad_range", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![
                ("range", "bytes=0-5".into()),
                ("accept-encoding", "identity;q=0,gzip".into()),
            ],
            ..c("spa_range_refused", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("if-none-match", script_tag())],
            ..c("spa_etag", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("if-none-match", format!("W/{}", script_tag()))],
            ..c("spa_weak_etag", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("if-modified-since", "Tue, 14 Nov 2023 22:13:20 GMT".into())],
            ..c("spa_since", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("if-match", "\"wrong\"".into())],
            ..c("spa_if_match", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            ..c("spa_post", "POST", "/unknown")
        },
        Case {
            website: true,
            ..c("spa_manifest", "GET", "/static-representations.v1.json")
        },
        Case {
            website: true,
            ..c("spa_direct_sidecar", "GET", "/_app/immutable/app.js.gz")
        },
        Case {
            website: true,
            ..c("spa_encoded_parent", "GET", "/%2e%2e/secret")
        },
        Case {
            website: true,
            ..c("spa_encoded_slash", "GET", "/settings%2fmail")
        },
        Case {
            website: true,
            headers: vec![("range", "bytes=0-2,8-10".into())],
            ..c("spa_extra_multipart", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("range", "bytes=0-2499,0-2499".into())],
            ..c("spa_extra_range_oversize", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("range", "bytes=99999-,0-5".into())],
            ..c("spa_extra_range_partial", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("range", "bytes=wrong".into())],
            ..c("spa_extra_range_invalid", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![
                ("range", "bytes=0-5".into()),
                ("if-range", "\"wrong\"".into()),
            ],
            ..c("spa_extra_if_range", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![(
                "if-unmodified-since",
                "Tue, 14 Nov 2000 22:13:20 GMT".into(),
            )],
            ..c("spa_extra_unmodified", "GET", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            headers: vec![("accept-encoding", "gzip".into())],
            ..c("spa_extra_head_gzip", "HEAD", "/_app/immutable/app.js")
        },
        Case {
            website: true,
            ..c(
                "spa_extra_legacy_cache",
                "GET",
                "/chat/unfurl/image/phantom",
            )
        },
        Case {
            website: true,
            ..c("spa_extra_admin_cache", "GET", "/admin/identity/v2/people")
        },
    ]
}
async fn run(name: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case(name).ok_or("missing disposable test database")?;
    let owner = db.connect().await?;
    let actor = if name.starts_with("spa_setup") {
        None
    } else {
        Some(setjoin_conformance::fixture::account(&owner, "catchall").await?)
    };
    let foreign = if name.starts_with("spa_setup") {
        None
    } else {
        Some(setjoin_conformance::fixture::account(&owner, "catchall-foreign").await?)
    };
    let original_level: String = owner
        .query_one("SELECT level FROM audit_policy WHERE id=1", &[])
        .await?
        .get(0);
    let result = std::panic::AssertUnwindSafe(async {
        let case = cases().into_iter().find(|c| c.name == name).ok_or("missing route case")?;
        let users: Vec<_> = actor.iter().chain(foreign.iter()).map(|x| x.user).collect();
        let mailboxes: Vec<_> = actor.iter().chain(foreign.iter()).map(|x| x.mailbox).collect();
        {
            let base = db.app.as_deref().unwrap_or(&db.dsn).to_owned();
            if case.fault != Fault::None && base.contains("options=") {
                return Err("fault DSN already has options".into());
            }
            let app = if case.name.starts_with("chat_") {
                Some("chat")
            } else if case.name.starts_with("drive_") {
                Some("drive")
            } else if case.name.starts_with("meet_") {
                Some("meet")
            } else {
                None
            };
            let old = if let Some(app) = app {
                let key = format!("feature.{app}");
                let old = owner.query_opt("SELECT enabled FROM feature_toggles WHERE key=$1", &[&key]).await?.map(|r| r.get::<_, bool>(0));
                owner.execute("INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET enabled=$2", &[&key, &case.enabled]).await?;
                Some((key, old))
            } else {
                None
            };
            let user = if case.foreign { foreign.as_ref().map_or(1, |a| a.user) } else { actor.as_ref().map_or(1, |a| a.user) };
            let blocked = if case.entitled { None } else { Some(app.ok_or("an entitlement case needs an app")?) };
            if let Some(name) = blocked {
                owner.execute("INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES($1,$2,false)", &[&user, &name]).await?;
            }
            let mut fault_schema = None;
            let observe_result: Result<(), BoxError> = std::panic::AssertUnwindSafe(async {
                if case.fault != Fault::None {
                    let id: String = owner.query_one("SELECT replace(gen_random_uuid()::text,'-','')", &[]).await?.get(0);
                    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err("invalid fault schema ID".into());
                    }
                    let schema = format!("setjoin_catchall_fault_{id}");
                    let body = match case.fault {
                        Fault::Toggle => {
                            format!("CREATE VIEW {schema}.feature_toggles AS SELECT key, CASE WHEN key='feature.chat' THEN (1/(length(key)-length(key)))::boolean ELSE enabled END AS enabled FROM public.feature_toggles; GRANT SELECT ON {schema}.feature_toggles TO PUBLIC;")
                        }
                        _ => format!(
                            "CREATE FUNCTION {schema}.check_user_app_entitlement(bigint,text) RETURNS boolean LANGUAGE plpgsql AS $f$BEGIN RAISE EXCEPTION 'catchall entitlement fault'; END$f$; GRANT EXECUTE ON FUNCTION {schema}.check_user_app_entitlement(bigint,text) TO PUBLIC;"
                        ),
                    };
                    owner.batch_execute(&format!("CREATE SCHEMA {schema}; GRANT USAGE ON SCHEMA {schema} TO PUBLIC; {body}")).await?;
                    fault_schema = Some(schema);
                }
                let dsn = match &fault_schema {
                    Some(schema) => format!("{base}{}options=-csearch_path%3D{schema}%2Cpublic", if base.contains('?') { '&' } else { '?' }),
                    None => base,
                };
                let state = Accounts { user, users: &users, mailboxes: &mailboxes };
                if blocked.is_some() {
                    for level in ["lean", "full"] {
                        owner.execute("UPDATE audit_policy SET level=$1 WHERE id=1", &[&level]).await?;
                        observe(&case, &db, &owner, &dsn, &state, level == "full").await?;
                    }
                    Ok(())
                } else {
                    observe(&case, &db, &owner, &dsn, &state, false).await
                }
            })
            .catch_unwind()
            .await
            .unwrap_or_else(|_| Err("observe panicked".into()));
            if let Some(schema) = fault_schema {
                owner.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).await?;
            }
            if let Some(name) = blocked {
                owner.execute("UPDATE audit_policy SET level=$1 WHERE id=1", &[&original_level]).await?;
                owner.execute("DELETE FROM user_app_entitlements WHERE user_id=$1 AND app=$2", &[&user, &name]).await?;
                owner
                    .batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE user_id={user} AND action='app_blocked';COMMIT;"))
                    .await?;
            }
            if let Some((key, old)) = old {
                match old {
                    Some(v) => {
                        owner.execute("UPDATE feature_toggles SET enabled=$2 WHERE key=$1", &[&key, &v]).await?;
                    }
                    None => {
                        owner.execute("DELETE FROM feature_toggles WHERE key=$1", &[&key]).await?;
                    }
                }
            }
            observe_result?;
        }
        Ok(())
    })
    .catch_unwind()
    .await;
    if let Some(actor) = actor {
        setjoin_conformance::fixture::remove(&owner, &actor).await?;
    }
    if let Some(foreign) = foreign {
        setjoin_conformance::fixture::remove(&owner, &foreign).await?;
    }
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
struct Accounts<'a> {
    user: i64,
    users: &'a [i64],
    mailboxes: &'a [i64],
}

async fn observe(
    c: &Case,
    db: &Db,
    owner: &tokio_postgres::Client,
    dsn: &str,
    accounts: &Accounts<'_>,
    expect_audit: bool,
) -> Result<(), BoxError> {
    let Accounts {
        user,
        users,
        mailboxes,
    } = *accounts;
    let website = if c.website {
        Some(assets::website(c.name)?)
    } else {
        None
    };
    let exec = setjoin_pg::AppPool::from_dsn(dsn, 2).map_err(|e| e.0)?;
    let mut catchall = setjoin_http_adapters::catchall::CatchallRoute::new().with_auth(
        exec,
        Arc::new(common::recovery_keys()),
        "mailserver".into(),
    );
    catchall.meet_configured = c.configured;
    if let Some(site) = &website {
        catchall.website = Some(Arc::new(setjoin_static::website::Website::load(&site.0)?));
    }
    let table = RouteTable::default().with_catchall(catchall);
    let gateway = Gateway::new(
        Config {
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            edge_limit: None,
        },
        table,
    )?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(gateway.serve_until(listener, async {
        let _ = stopped.await;
    }));
    let audit_floor: i64 = owner
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let before = account_state(owner, users, mailboxes).await?;
    let mut alerts = db.listen("admin:alert").await?;
    let mut changes = Vec::new();
    for mailbox in mailboxes {
        changes.push(db.listen(&format!("tag:{mailbox}")).await?);
    }
    let mut request = Request::builder()
        .method(c.method)
        .uri(c.uri)
        .header("host", "mail.test")
        .header("x-request-id", "catchall-test");
    if c.auth {
        request = request.header(
            "authorization",
            format!("Bearer {}", common::recovery_token(user)),
        );
    }
    for (name, value) in &c.headers {
        request = request.header(*name, value);
    }
    let response = common::send(addr, request.body(common::full(""))?).await;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = common::body_bytes_unchecked(response).await;
    let response = common::send(
        addr,
        Request::get("/_gateway/metrics").body(common::full(""))?,
    )
    .await;
    let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
    let _ = stop.send(());
    task.await?;
    if !setjoin_conformance::active_metrics(&metrics) {
        return Err("gateway metrics missing".into());
    }
    let expected = expected_reply(c, website.as_ref(), &headers)?;
    expected.verify("catchall-test", status, &headers, &bytes)?;
    check::same(
        "account state",
        &before,
        &account_state(owner, users, mailboxes).await?,
    )?;
    let rows = owner
        .query(
            "SELECT jsonb_build_object('user',user_id,'action',action,'app',notes,'target',target_type,'target_id',target_id,'before',before_state,'after',after_state,'ip',host(ip))::text FROM admin_audit_log WHERE id>$1 AND (user_id=ANY($2) OR user_id IS NULL) ORDER BY id",
            &[&audit_floor, &users],
        )
        .await?;
    let events = rows
        .iter()
        .map(|r| serde_json::from_str::<Value>(r.get(0)))
        .collect::<Result<Vec<_>, _>>()?;
    let audit = if !expect_audit {
        json!([])
    } else {
        let app = c.uri.split('/').nth(2).ok_or("no application")?;
        json!([{"user":user,"action":"app_blocked","target":"app","target_id":null,"app":app,"before":null,"after":null,"ip":"127.0.0.1"}])
    };
    check::same("entitlement audit", &audit, &Value::Array(events))?;
    if !alerts.drain(owner).await?.is_empty() {
        return Err("unexpected admin alert".into());
    }
    for mut listener in changes {
        if !listener.drain(owner).await?.is_empty() {
            return Err("unexpected mailbox change".into());
        }
    }
    Ok(())
}

async fn account_state(
    owner: &tokio_postgres::Client,
    users: &[i64],
    mailboxes: &[i64],
) -> Result<Value, BoxError> {
    let mut state = json!({});
    for (key, sql) in [
        ("users", "SELECT to_jsonb(u)::text FROM users u WHERE id=ANY($1) ORDER BY id"),
        ("grants", "SELECT to_jsonb(e)::text FROM user_app_entitlements e WHERE user_id=ANY($1) ORDER BY user_id,app"),
        ("mailboxes", "SELECT to_jsonb(m)::text FROM mailboxes m WHERE id=ANY($1) ORDER BY id"),
    ] {
        let ids = if key == "mailboxes" { mailboxes } else { users };
        let rows = owner.query(sql, &[&ids]).await?;
        state[key] = Value::Array(rows.iter().map(|r| serde_json::from_str::<Value>(r.get(0))).collect::<Result<Vec<_>, _>>()?);
    }
    Ok(state)
}

#[tokio::test]
async fn root_unknown() -> Result<(), BoxError> {
    run("root_unknown").await
}

macro_rules! case_test { ($($name:ident),+ $(,)?) => { $(#[tokio::test] async fn $name() -> Result<(),BoxError> { run(stringify!($name)).await })+ }; }
case_test!(
    mux_clean_get,
    mux_clean_post,
    mux_clean_head,
    mux_encoded_clean,
    mux_encoded_dot,
    mux_api_slash,
    mux_api_slash_post,
    mux_inner_slash,
    mux_legacy_post,
    mux_legacy_options,
    mux_legacy_unknown,
    mux_api_unknown,
    mux_api_literal_wrong_method,
    mux_api_wrong_method,
    mux_api_unknown_head,
    mux_root_head,
    mux_bare_get,
    mux_bare_meet,
    mux_alias_body,
    mux_connect
);

case_test!(
    root_foreign,
    api_unknown,
    api_foreign,
    api_invalid,
    chat_anonymous,
    chat_unknown,
    chat_foreign,
    chat_invalid,
    chat_disabled,
    chat_encoded_mount,
    drive_anonymous,
    drive_unknown,
    drive_foreign,
    drive_invalid,
    drive_disabled,
    meet_anonymous,
    meet_unknown,
    meet_foreign,
    meet_invalid,
    meet_disabled,
    meet_unconfigured,
    meet_exact_anonymous,
    meet_exact_unknown,
    meet_exact_foreign,
    meet_exact_invalid
);

case_test!(
    spa_root,
    spa_page,
    spa_directory,
    spa_missing_asset,
    spa_missing_other,
    spa_asset,
    spa_head,
    spa_json,
    spa_css,
    spa_model,
    spa_gzip,
    spa_brotli,
    spa_identity_preferred,
    spa_wildcard,
    spa_refused,
    spa_range,
    spa_suffix,
    spa_bad_range,
    spa_range_refused,
    spa_etag,
    spa_weak_etag,
    spa_since,
    spa_if_match,
    spa_post,
    spa_manifest,
    spa_direct_sidecar,
    spa_encoded_parent,
    spa_encoded_slash
);

case_test!(spa_setup, spa_setup_head);

case_test!(
    spa_extra_multipart,
    spa_extra_range_oversize,
    spa_extra_range_partial,
    spa_extra_range_invalid,
    spa_extra_if_range,
    spa_extra_unmodified,
    spa_extra_head_gzip,
    spa_extra_legacy_cache,
    spa_extra_admin_cache
);

case_test!(
    api_basic,
    api_empty_cookie,
    mux_legacy_basic,
    mux_connect_authority
);

case_test!(spa_xml);

case_test!(mux_legacy_absolute);

case_test!(mux_clean_reserved, mux_inner_encoded_slash);

#[tokio::test]
async fn chat_not_entitled() -> Result<(), BoxError> {
    run("chat_not_entitled").await
}
#[tokio::test]
async fn drive_not_entitled() -> Result<(), BoxError> {
    run("drive_not_entitled").await
}
#[tokio::test]
async fn meet_not_entitled() -> Result<(), BoxError> {
    run("meet_not_entitled").await
}
#[tokio::test]
async fn chat_not_entitled_read_fault() -> Result<(), BoxError> {
    run("chat_not_entitled_read_fault").await
}
#[tokio::test]
async fn chat_toggle_read_fault() -> Result<(), BoxError> {
    run("chat_toggle_read_fault").await
}

#[tokio::test]
async fn catchall_enforces_credential_scopes() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("catchall-native-auth").ok_or("missing disposable test database")?;
    let owner = db.connect().await?;
    let actor = setjoin_conformance::fixture::account(&owner, "catchall-native").await?;
    let no_mb_email: String = owner
        .query_one(
            "SELECT 'catchall-nomb-'||replace(gen_random_uuid()::text,'-','')||'@example.test'",
            &[],
        )
        .await?
        .get(0);
    let no_mb_user: i64 = owner
        .query_one("INSERT INTO users(username,domain_id,email,display_name,password_hash) VALUES($1,$2,$1,'No Mailbox','x') RETURNING id", &[&no_mb_email, &actor.domain])
        .await?
        .get(0);
    let saved_toggles: Vec<(String, Option<bool>)> = {
        let mut v = Vec::new();
        for key in ["feature.chat", "feature.drive", "feature.meet"] {
            let old = owner
                .query_opt("SELECT enabled FROM feature_toggles WHERE key=$1", &[&key])
                .await?
                .map(|r| r.get(0));
            owner.execute("INSERT INTO feature_toggles(key,enabled) VALUES($1,true) ON CONFLICT(key) DO UPDATE SET enabled=true", &[&key]).await?;
            v.push((key.to_owned(), old));
        }
        v
    };
    let result = std::panic::AssertUnwindSafe(async {
        let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2)
            .map_err(|e| e.0)?;
        let mut catchall = setjoin_http_adapters::catchall::CatchallRoute::new().with_auth(
            exec,
            Arc::new(common::recovery_keys()),
            "mailserver".into(),
        );
        catchall.meet_configured = true;
        let gateway = Gateway::new(
            Config {
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                trusted_proxies: TrustedProxies::parse("").unwrap(),
                edge_limit: None,
            },
            RouteTable::default().with_catchall(catchall),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(gateway.serve_until(listener, async {
            let _ = stopped.await;
        }));
        let drive_tok = format!(
            "Bearer {}",
            common::recovery_token_with(actor.user, json!({"scp": "drive"}))
        );
        let act_tok = format!(
            "Bearer {}",
            common::recovery_token_with(actor.user, json!({"act": actor.user}))
        );
        let bad_act_tok = format!(
            "Bearer {}",
            common::recovery_token_with(actor.user, json!({"act": 0}))
        );
        let no_mb_tok = format!(
            "Bearer {}",
            common::recovery_token_with(no_mb_user, json!({"email": &no_mb_email}))
        );
        for (label, path, auth, want_status) in [
            (
                "basic chat",
                "/api/chat/phantom",
                "Basic Zm9vOmJhcg==",
                401u16,
            ),
            (
                "negotiate drive",
                "/api/drive/phantom",
                "Negotiate YII=",
                401,
            ),
            (
                "invalid jwt meet",
                "/api/meet/phantom/path",
                "Bearer not-a-jwt",
                401,
            ),
            (
                "drive scp on drive",
                "/api/drive/phantom",
                drive_tok.as_str(),
                404,
            ),
            (
                "drive scp on chat",
                "/api/chat/phantom",
                drive_tok.as_str(),
                401,
            ),
            (
                "drive scp on meet",
                "/api/meet/phantom/path",
                drive_tok.as_str(),
                401,
            ),
            (
                "valid act on chat",
                "/api/chat/phantom",
                act_tok.as_str(),
                404,
            ),
            (
                "bad act=0 on chat",
                "/api/chat/phantom",
                bad_act_tok.as_str(),
                401,
            ),
            (
                "no-mailbox on chat",
                "/api/chat/phantom",
                no_mb_tok.as_str(),
                404,
            ),
        ] {
            let resp = common::send(
                addr,
                Request::get(path)
                    .header("host", "mail.test")
                    .header("authorization", auth)
                    .body(common::full(""))?,
            )
            .await;
            let status = resp.status().as_u16();
            let body = common::body_bytes(resp).await;
            assert_eq!(
                status,
                want_status,
                "{label} ({path}): body={}",
                String::from_utf8_lossy(&body)
            );
        }
        let metrics = common::send(
            addr,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        assert!(
            setjoin_conformance::active_metrics(&text),
            "missing host metrics"
        );
        let _ = stop.send(());
        task.await?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    for (key, old) in saved_toggles {
        match old {
            Some(v) => {
                owner
                    .execute(
                        "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                        &[&key, &v],
                    )
                    .await?;
            }
            None => {
                owner
                    .execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                    .await?;
            }
        }
    }
    owner
        .execute("DELETE FROM users WHERE id=$1", &[&no_mb_user])
        .await?;
    setjoin_conformance::fixture::remove(&owner, &actor).await?;
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

fn expected_reply(
    c: &Case,
    site: Option<&assets::Website>,
    headers: &hyper::HeaderMap,
) -> Result<Expected, BoxError> {
    let text = |status, body: &str| {
        Expected::bytes(status, Some("text/plain; charset=utf-8"), body.as_bytes())
    };
    let missing = || text(404, "404 page not found\n");
    let method = |allow: &'static str| text(405, "Method Not Allowed\n").with("allow", allow);
    let redirect = |status, location: &'static str| {
        let reply = if matches!(c.method, "GET" | "HEAD") {
            let title = if status == 302 {
                "Found"
            } else {
                "Temporary Redirect"
            };
            let html = format!(
                "<a href=\"{}\">{title}</a>.\n\n",
                location.replace('&', "&amp;")
            );
            Expected::bytes(status, Some("text/html; charset=utf-8"), html)
        } else {
            Expected::empty(status)
        };
        reply.with("location", location)
    };
    let localized = |status, kind: &str, detail: &str| {
        let mut doc = check::problem(
            status,
            c.uri.strip_prefix("/api").expect("API path"),
            detail,
        );
        doc["type"] = json!(format!("https://setjoin.com/errors/{kind}"));
        Expected::json(status, doc).with("content-language", "en")
    };
    let result = match c.name {
        "mux_clean_get" => redirect(307, "/a/c?x=1&y=%20"),
        "mux_clean_post" => redirect(307, "/a/b"),
        "mux_clean_reserved" => redirect(307, "/a/b;c,d"),
        "mux_inner_encoded_slash" => redirect(307, "/api/chat/"),
        "mux_clean_head" => redirect(307, "/api/phantom").head(None),
        "mux_encoded_clean" => redirect(307, "/a/%252e/%252f"),
        "mux_api_slash" => redirect(307, "/api/?q=1"),
        "mux_api_slash_post" => redirect(307, "/api/"),
        "mux_inner_slash" => redirect(307, "/api/chat/?q=2"),
        "mux_legacy_post" => redirect(308, "/api/chat/phantom?a=1"),
        "mux_legacy_absolute" => redirect(308, "/api/chat/phantom?x=%26"),
        "mux_legacy_basic" => redirect(308, "/api/chat/phantom"),
        "mux_legacy_options" => redirect(308, "/api/drive/phantom"),
        "mux_alias_body" => redirect(308, "/api/meet?x=%26"),
        "mux_api_unknown_head" | "mux_root_head" => {
            missing().head(Some("404 page not found\n".len()))
        }
        "mux_api_wrong_method"
        | "drive_invalid"
        | "meet_exact_unknown"
        | "meet_exact_foreign"
        | "meet_exact_invalid" => method("GET, HEAD, POST"),
        "chat_invalid" => method("PATCH"),
        "chat_anonymous" | "drive_anonymous" | "meet_anonymous" | "meet_exact_anonymous" => {
            Expected::problem(401, "Unauthorized").with(
                "www-authenticate",
                r#"Negotiate, Bearer realm="mailserver""#,
            )
        }
        "chat_disabled" | "drive_disabled" | "meet_disabled" => Expected::problem(404, "not found"),
        "chat_toggle_read_fault" => Expected::problem(503, "service unavailable"),
        "chat_not_entitled"
        | "chat_not_entitled_read_fault"
        | "drive_not_entitled"
        | "meet_not_entitled" => localized(
            403,
            "forbidden",
            "Access to this application is not permitted for your account.",
        ),
        "meet_unconfigured" => localized(
            503,
            "service-unavailable",
            "meet is not configured (LIVEKIT_* missing)",
        ),
        "root_unknown"
        | "root_foreign"
        | "mux_encoded_dot"
        | "mux_legacy_unknown"
        | "mux_api_unknown"
        | "mux_api_literal_wrong_method"
        | "mux_bare_get"
        | "mux_bare_meet"
        | "mux_connect"
        | "mux_connect_authority"
        | "api_unknown"
        | "api_basic"
        | "api_empty_cookie"
        | "api_foreign"
        | "api_invalid"
        | "chat_unknown"
        | "chat_foreign"
        | "chat_encoded_mount"
        | "drive_unknown"
        | "drive_foreign"
        | "meet_unknown"
        | "meet_foreign"
        | "meet_invalid"
        | "spa_missing_asset"
        | "spa_post"
        | "spa_encoded_parent" => missing(),
        "spa_setup" => redirect(302, "/setup"),
        "spa_setup_head" => redirect(302, "/setup").head(None),
        "spa_refused" | "spa_range_refused" => Expected::empty(406),
        "spa_bad_range" => text(416, "invalid range: failed to overlap\n")
            .with("vary", "Accept-Encoding")
            .with(
                "content-range",
                format!(
                    "bytes */{}",
                    std::fs::metadata(site.ok_or("no build")?.0.join("_app/immutable/app.js"))?
                        .len()
                ),
            ),
        "spa_extra_range_invalid" => text(416, "invalid range\n").with("vary", "Accept-Encoding"),
        _ => website_reply(c.name, site.ok_or("missing route expectation")?, headers)?,
    };
    Ok(result)
}

fn website_reply(
    name: &str,
    site: &assets::Website,
    headers: &hyper::HeaderMap,
) -> Result<Expected, BoxError> {
    use sha2::{Digest, Sha256};
    const JS: &str = "text/javascript; charset=utf-8";
    const APP: &str = "_app/immutable/app.js";
    const GZIP: &str = "_app/immutable/app.js.gz";
    const IMMUTABLE: &str = "public, max-age=31536000, immutable";
    const SHORT: &str = "public, max-age=3600";
    let (path, mime, cache) = match name {
        "spa_root"
        | "spa_page"
        | "spa_directory"
        | "spa_missing_other"
        | "spa_encoded_slash"
        | "spa_extra_legacy_cache" => ("index.html", "text/html; charset=utf-8", "no-cache"),
        "spa_extra_admin_cache" => (
            "index.html",
            "text/html; charset=utf-8",
            "private, no-cache",
        ),
        "spa_json" => ("_app/version.json", "application/json", "no-cache"),
        "spa_manifest" => (
            "static-representations.v1.json",
            "application/json",
            "no-cache",
        ),
        "spa_css" => ("style.css", "text/css; charset=utf-8", SHORT),
        "spa_xml" => ("feed.xml", "text/xml; charset=utf-8", SHORT),
        "spa_model" => (
            "meet/mediapipe/model.tflite",
            "application/octet-stream",
            SHORT,
        ),
        "spa_direct_sidecar" => (GZIP, "application/gzip", IMMUTABLE),
        "spa_gzip" | "spa_extra_head_gzip" => (GZIP, JS, IMMUTABLE),
        "spa_brotli" | "spa_wildcard" => ("_app/immutable/app.js.br", JS, IMMUTABLE),
        "spa_asset"
        | "spa_head"
        | "spa_identity_preferred"
        | "spa_range"
        | "spa_suffix"
        | "spa_etag"
        | "spa_weak_etag"
        | "spa_since"
        | "spa_if_match"
        | "spa_extra_multipart"
        | "spa_extra_range_oversize"
        | "spa_extra_range_partial"
        | "spa_extra_if_range"
        | "spa_extra_unmodified" => (APP, JS, IMMUTABLE),
        _ => return Err(format!("missing website expectation for {name}").into()),
    };
    let source = std::fs::read(site.0.join(path))?;
    let len = source.len();
    let etag = format!("\"sha256-{:x}\"", Sha256::digest(&source));
    let vary = |r: Expected| r.with("vary", "Accept-Encoding");
    if matches!(name, "spa_etag" | "spa_weak_etag" | "spa_since") {
        return Ok(vary(Expected::empty(304).cache(cache).with("etag", etag)));
    }
    let validate = |r: Expected| {
        let r = vary(r).with("last-modified", "Tue, 14 Nov 2023 22:13:20 GMT");
        if matches!(name, "spa_manifest" | "spa_direct_sidecar") {
            r
        } else {
            r.with("etag", etag)
        }
    };
    if matches!(name, "spa_if_match" | "spa_extra_unmodified") {
        return Ok(validate(Expected::bytes(412, Some(JS), vec![])));
    }
    let part = |first, last| {
        Expected::bytes(206, Some(JS), &source[first..=last])
            .with("content-range", format!("bytes {first}-{last}/{len}"))
    };
    let reply = match name {
        "spa_range" => part(2, 8),
        "spa_suffix" => part(len - 8, len - 1),
        "spa_extra_range_partial" => part(0, 5),
        "spa_extra_multipart" => {
            let media = headers
                .get("content-type")
                .ok_or("missing content type")?
                .to_str()?;
            let boundary = media
                .strip_prefix("multipart/byteranges; boundary=")
                .ok_or("not multipart")?;
            if boundary.len() != 60 || !boundary.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("malformed MIME boundary".into());
            }
            let mut body = vec![];
            for (first, last) in [(0, 2), (8, 10)] {
                body.extend(format!("--{boundary}\r\nContent-Range: bytes {first}-{last}/{len}\r\nContent-Type: {JS}\r\n\r\n").bytes());
                body.extend_from_slice(&source[first..=last]);
                body.extend_from_slice(b"\r\n");
            }
            body.extend(format!("--{boundary}--\r\n").bytes());
            Expected::bytes(206, Some(media), body)
        }
        "spa_head" => Expected::bytes(200, Some(JS), vec![]).head(Some(len)),
        "spa_extra_head_gzip" => Expected::bytes(200, Some(JS), vec![])
            .head(None)
            .with("content-encoding", "gzip"),
        "spa_gzip" => Expected::bytes(200, Some(JS), source).with("content-encoding", "gzip"),
        "spa_brotli" | "spa_wildcard" => {
            Expected::bytes(200, Some(JS), source).with("content-encoding", "br")
        }
        _ => Expected::bytes(200, Some(mime), source),
    };
    Ok(validate(reply.with("accept-ranges", "bytes").cache(cache)))
}
