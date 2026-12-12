//! Platform administration through the native host. Each request checks
//! its HTTP contract, state, audit, receipts, notifications and object writes.
use super::{commands, Effects, SERIAL};
use crate::common::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use hyper::Response;
use serde_json::{json, Value};
use setjoin_admin_adapters::platform_terms::PlatformTermsRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::Body;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;
/// One request and what it must observe.
pub struct Case {
    pub method: &'static str,
    pub pattern: &'static str,
    /// Values for `{id}` style placeholders, in order.
    pub fill: Vec<String>,
    pub query: String,
    pub perm: &'static str,
    pub body: String,
    pub headers: Vec<(&'static str, String)>,
    /// Fixture rows installed before the request.
    pub seed: Vec<String>,
    /// SQL executed afterwards on every path.
    pub cleanup: Vec<String>,
    /// SQL returning one `jsonb::text` row per observed effect row.
    pub effects: &'static str,
    pub table: &'static str,
    pub channels: Vec<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    Terms,
    Domains,
    Apps,
    Alerts,
    Branding,
    Dns,
    Federation,
    Monitor,
    Setup,
}
fn group(action: &str) -> Group {
    match action.split_once('-').map(|(prefix, _)| prefix) {
        Some("domains") => Group::Domains,
        Some("apps") => Group::Apps,
        Some("alerts") => Group::Alerts,
        Some("branding") => Group::Branding,
        Some("dns") => Group::Dns,
        Some("federation") => Group::Federation,
        Some("monitor" | "reports") => Group::Monitor,
        Some("setup") => Group::Setup,
        _ => Group::Terms,
    }
}
/// The run's own rows, for the `{a_user}` style placeholders a table may use.
pub struct Ids {
    pub a_user: i64,
    pub b_user: i64,
    pub a_domain: i64,
    pub b_domain: i64,
    pub a_mailbox: i64,
    pub b_mailbox: i64,
    pub a_msg1: i64,
    pub a_msg2: i64,
}
impl Ids {
    pub fn subst(&self, text: &str) -> String {
        text.replace("{a_user}", &self.a_user.to_string())
            .replace("{b_user}", &self.b_user.to_string())
            .replace("{a_domain}", &self.a_domain.to_string())
            .replace("{b_domain}", &self.b_domain.to_string())
            .replace("{a_mailbox}", &self.a_mailbox.to_string())
            .replace("{b_mailbox}", &self.b_mailbox.to_string())
            .replace("{a_msg1}", &self.a_msg1.to_string())
            .replace("{a_msg2}", &self.a_msg2.to_string())
    }
}

const EFFECTS: &str = "SELECT j FROM (SELECT 1 k, id, to_jsonb(t)::text j FROM terms_of_use t UNION ALL SELECT 2, tou_id, to_jsonb(a)::text FROM terms_of_use_acceptance a) x ORDER BY k, id";
const FIRST: i64 = 9101;
/// Reserve a deterministic ID for the first create in this isolated database.
const NEXT_ID: &str = "SELECT setval(pg_get_serial_sequence('terms_of_use','id'), 9200, false)";
const DOC: &str = "INSERT INTO terms_of_use(id,name,version,body_md,lang,require_scroll,enabled,created_at) OVERRIDING SYSTEM VALUE VALUES ";

fn docs(rows: &[(&str, i32, &str, &str)]) -> String {
    let values = rows
        .iter()
        .enumerate()
        .map(|(i, (name, version, body, lang))| {
            format!(
                "({},'{name}',{version},'{body}','{lang}',true,true,'2026-10-01 10:00:00+00')",
                FIRST + i as i64
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{DOC}{values}")
}

fn specs(action: &str, label: &str, user: i64) -> Option<Case> {
    let base = |method, pattern, perm| Case {
        method,
        pattern,
        fill: vec![],
        query: String::new(),
        perm,
        body: String::new(),
        headers: vec![],
        seed: vec![NEXT_ID.into()],
        cleanup: vec!["DELETE FROM terms_of_use WHERE id>=9000".into()],
        effects: EFFECTS,
        table: "terms_of_use",
        channels: vec![],
    };
    let mut c = match action {
        "terms-list" => base("GET", "/admin/terms-of-use", "access.policy_read"),
        "terms-create" => base("POST", "/admin/terms-of-use", "access.policy_write"),
        "terms-update" => base("PUT", "/admin/terms-of-use/{id}", "access.policy_write"),
        "terms-delete" => base("DELETE", "/admin/terms-of-use/{id}", "access.policy_write"),
        _ => return None,
    };
    let three = docs(&[
        ("zeta", 1, "z body", "en"),
        ("Alpha", 2, "a body", "fr"),
        ("beta", 1, "b body", "en"),
    ]);
    match action {
        "terms-list" => {
            if label != "empty" {
                c.seed.push(three.clone());
            }
            match label {
                "limit-two" => c.query = "?limit=2".into(),
                "limit-big" => c.query = "?limit=99999".into(),
                "limit-bad" => c.query = "?limit=abc".into(),
                "limit-zero" => c.query = "?limit=0".into(),
                "limit-negative" => c.query = "?limit=-3".into(),
                "limit-one" => c.query = "?limit=1".into(),
                "limit-padded" => c.query = "?limit=%2B2".into(),
                "ignored-query" => c.query = "?q=%00&x=%zz&offset=5".into(),
                "escaping" => c.seed.push(format!(
                    "{DOC}({},'a<b>&c',1,'<script>&amp; \u{2028} é \u{1F600}','en',false,false,'2026-10-02 10:00:00+00')",
                    FIRST + 10
                )),
                _ => {}
            }
        }
        "terms-create" => {
            let ok = r#"{"name":"Acceptable use","version":3,"body_md":"Rules","lang":"fr","require_scroll":true,"enabled":true}"#;
            c.body = ok.into();
            match label {
                "repeat" => {}
                "default-lang" => c.body = r#"{"name":"Acceptable use","version":1,"body_md":"x"}"#.into(),
                "flags-off" => c.body = r#"{"name":"n","version":1,"body_md":"x","require_scroll":false,"enabled":false}"#.into(),
                "bad-json" => c.body = "{\"name\":".into(),
                "empty-body" => c.body = String::new(),
                "null-body" => c.body = "null".into(),
                "array-body" => c.body = "[1]".into(),
                "string-body" => c.body = "\"x\"".into(),
                "missing-name" => c.body = r#"{"version":1,"body_md":"x"}"#.into(),
                "missing-body" => c.body = r#"{"name":"n","version":1}"#.into(),
                "empty-name" => c.body = r#"{"name":"","version":1,"body_md":"x"}"#.into(),
                "version-zero" => c.body = r#"{"name":"n","version":0,"body_md":"x"}"#.into(),
                "version-missing" => c.body = r#"{"name":"n","body_md":"x"}"#.into(),
                "version-negative" => c.body = r#"{"name":"n","version":-1,"body_md":"x"}"#.into(),
                "version-float" => c.body = r#"{"name":"n","version":1.5,"body_md":"x"}"#.into(),
                "version-whole-float" => c.body = r#"{"name":"n","version":1.0,"body_md":"x"}"#.into(),
                "version-exponent" => c.body = r#"{"name":"n","version":1e2,"body_md":"x"}"#.into(),
                "version-string" => c.body = r#"{"name":"n","version":"1","body_md":"x"}"#.into(),
                "version-null" => c.body = r#"{"name":"n","version":null,"body_md":"x"}"#.into(),
                "version-overflow" => c.body = r#"{"name":"n","version":3000000000,"body_md":"x"}"#.into(),
                "version-max-int" => c.body = r#"{"name":"n","version":2147483647,"body_md":"x"}"#.into(),
                "version-huge" => c.body = r#"{"name":"n","version":99999999999999999999,"body_md":"x"}"#.into(),
                "unknown-key" => c.body = r#"{"name":"n","version":1,"body_md":"x","extra":{"a":[1,2]}}"#.into(),
                "folded" => c.body = r#"{"NAME":"n","Version":2,"BODY_MD":"x","Lang":"de","REQUIRE_SCROLL":true,"Enabled":true}"#.into(),
                "duplicate-key" => c.body = r#"{"name":"first","name":"second","version":1,"body_md":"x"}"#.into(),
                "null-field-keeps" => c.body = r#"{"name":"n","name":null,"version":1,"body_md":"x","lang":null}"#.into(),
                "flag-string" => c.body = r#"{"name":"n","version":1,"body_md":"x","enabled":"yes"}"#.into(),
                "name-number" => c.body = r#"{"name":5,"version":1,"body_md":"x"}"#.into(),
                "nul-name" => c.body = r#"{"name":"a\u0000b","version":1,"body_md":"x"}"#.into(),
                "escaped" => c.body = r#"{"name":"a<b>&c","version":1,"body_md":"  😀 é"}"#.into(),
                "bad-utf8" => c.body = "{\"name\":\"a\u{FFFD}b\",\"version\":1,\"body_md\":\"x\"}".into(),
                "trailing-data" => c.body = format!("{ok} {{\"x\":1}}"),
                "trailing-junk" => c.body = format!("{ok} garbage"),
                "duplicate" => {
                    c.seed.push(docs(&[("Acceptable use", 3, "old", "fr")]));
                }
                "same-name-other-lang" => {
                    c.seed.push(docs(&[("Acceptable use", 3, "old", "en")]));
                }
                "oversize" => {
                    c.body = format!("{{\"name\":\"n\",\"version\":1,\"body_md\":\"{}\"}}", "a".repeat((1 << 20) + 16));
                }
                "denied" | "scoped" | "success" => {}
                _ => return None,
            }
        }
        "terms-update" | "terms-delete" => {
            let target = (FIRST + 1).to_string();
            c.fill = vec![target.clone()];
            c.seed.push(three.clone());
            // A cascading acceptance row for the document that is deleted or edited.
            c.seed.push(format!(
                "INSERT INTO terms_of_use_acceptance(user_id,tou_id,version,accepted_at,source_ip) VALUES ({user},{target},2,'2026-10-01 11:00:00+00','10.0.0.1')"
            ));
            let ok = r#"{"name":"Renamed","version":5,"body_md":"new body","lang":"de","require_scroll":false,"enabled":false}"#;
            if action == "terms-update" {
                c.body = ok.into();
            }
            match label {
                "success" | "denied" | "scoped" | "repeat" => {}
                "missing" => c.fill = vec!["999999".into()],
                "zero-id" => c.fill = vec!["0".into()],
                "negative-id" => c.fill = vec!["-5".into()],
                "plus-id" => c.fill = vec![format!("%2B{target}")],
                "padded-id" => c.fill = vec![format!("0{target}")],
                "bad-id" => c.fill = vec!["abc".into()],
                "float-id" => c.fill = vec!["1.5".into()],
                "huge-id" => c.fill = vec!["99999999999999999999".into()],
                "bad-id-bad-json" if action == "terms-update" => {
                    c.fill = vec!["abc".into()];
                    c.body = "{".into();
                }
                "missing-bad-body" if action == "terms-update" => {
                    c.fill = vec!["999999".into()];
                    c.body = r#"{"name":"n"}"#.into();
                }
                "missing-version-overflow" if action == "terms-update" => {
                    c.fill = vec!["999999".into()];
                    c.body = r#"{"name":"n","version":3000000000,"body_md":"x"}"#.into();
                }
                "bad-json" if action == "terms-update" => c.body = "{\"name\":".into(),
                "null-body" if action == "terms-update" => c.body = "null".into(),
                "array-body" if action == "terms-update" => c.body = "[1]".into(),
                "empty-body" if action == "terms-update" => c.body = String::new(),
                "missing-body" if action == "terms-update" => {
                    c.body = r#"{"name":"n","version":1}"#.into()
                }
                "version-zero" if action == "terms-update" => {
                    c.body = r#"{"name":"n","version":0,"body_md":"x"}"#.into()
                }
                "version-float" if action == "terms-update" => {
                    c.body = r#"{"name":"n","version":2.5,"body_md":"x"}"#.into()
                }
                "version-overflow" if action == "terms-update" => {
                    c.body = r#"{"name":"n","version":3000000000,"body_md":"x"}"#.into()
                }
                "default-lang" if action == "terms-update" => {
                    c.body = r#"{"name":"n","version":1,"body_md":"x"}"#.into()
                }
                "folded" if action == "terms-update" => {
                    c.body = r#"{"NAME":"n","VERSION":4,"Body_Md":"x","LANG":"it"}"#.into()
                }
                "unknown-key" if action == "terms-update" => {
                    c.body = r#"{"name":"n","version":1,"body_md":"x","zzz":null}"#.into()
                }
                "null-field-keeps" if action == "terms-update" => {
                    c.body = r#"{"name":"n","version":1,"body_md":"x","lang":null,"enabled":null}"#
                        .into()
                }
                "duplicate" if action == "terms-update" => {
                    // Rename onto another document's (name, version, lang).
                    c.body = r#"{"name":"zeta","version":1,"body_md":"x","lang":"en"}"#.into();
                }
                "same-values" if action == "terms-update" => {
                    c.body = r#"{"name":"Alpha","version":2,"body_md":"a body","lang":"fr","require_scroll":true,"enabled":true}"#.into();
                }
                "others-untouched" => {}
                _ => return None,
            }
        }
        _ => {}
    }
    if label == "ignored-query" && action != "terms-list" {
        c.query = "?limit=-1&q=%00&x=%zz".into();
    }
    Some(c)
}

/// An admin token (the governed grants are the only authority).
fn token(user: i64) -> String {
    super::admin_token(user)
}
pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("plat5-http") else {
        return Err("dedicated test DB required".into());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "plat5-admin").await?;
    let b = fixture::account(&owner, "plat5-other").await?;
    if label.starts_with("self-domain") {
        std::env::set_var("FEDERATION_LOCAL_DOMAIN", "self.test");
    }
    let group = group(action);
    let zone = if group == Group::Dns {
        Some(super::dns::Zone::start().await?)
    } else {
        None
    };
    let ids = Ids {
        a_user: a.user,
        b_user: b.user,
        a_domain: a.domain,
        b_domain: b.domain,
        a_mailbox: a.mailbox,
        b_mailbox: b.mailbox,
        a_msg1: a.two_labels,
        a_msg2: a.inbox_only,
    };
    let case = match group {
        Group::Domains => super::domains::specs(action, label),
        Group::Alerts => super::alerts::specs(action, label),
        Group::Apps => super::apps::specs(action, label),
        Group::Branding => super::branding::specs(action, label),
        Group::Dns => super::dns::specs(action, label),
        Group::Federation => super::federation::specs(action, label),
        Group::Monitor => super::monitor::specs(action, label),
        Group::Setup => super::setup::specs(action, label),
        Group::Terms => specs(action, label, a.user),
    }
    .ok_or(());
    let Ok(case) = case else {
        // An unknown case still created its fixtures: do not leak them.
        for account in [&a, &b] {
            common::remove_blob_account(&owner, account).await?;
        }
        return Err("unknown platform action".into());
    };
    let case = Case {
        fill: case.fill.iter().map(|v| ids.subst(v)).collect(),
        query: ids.subst(&case.query),
        body: ids.subst(&case.body),
        seed: case.seed.iter().map(|v| ids.subst(v)).collect(),
        cleanup: case.cleanup.iter().map(|v| ids.subst(v)).collect(),
        ..case
    };
    let sent_body = case.body.clone();
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec!["users.read"], None),
        "scoped" => (vec![case.perm], Some(b.domain)),
        "scoped-own" => (vec![case.perm], Some(a.domain)),
        "scoped-other" => (vec![case.perm], Some(b.domain)),
        _ => (vec![case.perm], None),
    };
    let role = format!("plat5-role-{}", a.user);
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3)",
            &[&role, &permissions, &scope],
        )
        .await?;
    owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2", &[&a.user, &role]).await?;
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F08'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let result = async {
        let uploads: Arc<std::sync::Mutex<Vec<Value>>> = Arc::new(std::sync::Mutex::new(vec![]));
        let seen = uploads.clone();
        let s3 = common::fake_upstream(move |request| {
            let seen = seen.clone();
            async move {
                use http_body_util::BodyExt;
                let (parts, body) = request.into_parts();
                let raw = body.collect().await.map(|b| b.to_bytes().to_vec()).unwrap_or_default();
                if parts.method == hyper::Method::PUT {
                    seen.lock().expect("uploads").push(super::branding::upload(&parts, &raw));
                }
                // minio asks for the bucket region before a PUT.
                if parts.method == hyper::Method::GET && parts.uri.query().is_some_and(|q| q.contains("location")) {
                    return Response::new(common::full("<?xml version=\"1.0\" encoding=\"UTF-8\"?><LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></LocationConstraint>"));
                }
                let mut response = Response::new(common::full(""));
                response.headers_mut().insert("etag", "\"d41d8cd98f00b204e9800998ecf8427e\"".parse().expect("etag"));
                response
            }
        })
        .await;
        let patient = std::time::Duration::from_secs(30);
        let exec = setjoin_pg::AppPool::from_dsn_with(
            db.app.as_deref().unwrap_or(&db.dsn),
            4,
            setjoin_pg::Timeouts { pool_wait: patient, create: patient, statement: patient },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let adapter = PlatformTermsRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into())
                .with_store(Arc::new(setjoin_worker_adapters::recovery_worker::S3Store::new(&format!("http://{s3}"), "mailblobs", "test-access", "test-secret")?))
                .with_resolver(zone.as_ref().map(|dns|setjoin_platform::dns::Resolver::Server(dns.address)).unwrap_or(setjoin_platform::dns::Resolver::System))
                .with_worker(setjoin_pg::WorkerPool::from_dsn_with(&db.dsn, 4, setjoin_pg::Timeouts { pool_wait: patient, create: patient, statement: patient }).map_err(|e| e.0)?);

        let edge_limit = (group==Group::Setup && label=="rate-limit").then(|| {
            setjoin_http_adapters::jmap::limit::EdgeLimit::new(
                setjoin_http_adapters::jmap::limit::Limiter::new(100_000, 60),
            )
        });
        let table = RouteTable::default().with(adapter);
        let table = if group==Group::Setup {
            table.with_catchall(setjoin_http_adapters::catchall::CatchallRoute::new())
        } else {
            table
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit,
            },
            table,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
let response = async {
            for statement in &case.seed {
                owner.batch_execute(statement).await?;
            }
            let mut concrete = case.pattern.to_owned();
            let mut verbatim = false;
            for value in &case.fill {
                if let Some(raw) = value.strip_prefix('!') {
                    // A verbatim request path (escaped or unclean spellings).
                    concrete = raw.to_owned();
                    verbatim = true;
                } else if let (Some(open), Some(close)) = (concrete.find('{'), concrete.find('}')) {
                    // The first remaining `{placeholder}` of the route pattern takes the value.
                    concrete.replace_range(open..=close, value);
                } else if concrete.ends_with('/') {
                    // A subtree registration (`/auth/admin/`) takes the rest of the path.
                    concrete.push_str(value);
                }
            }
            let external = external_path(&concrete, label, verbatim);
            let effects = async |c: &tokio_postgres::Client| -> Result<Value, BoxError> {
                Ok(json!(super::rows(c, case.effects).await?))
            };

            let mut listeners = vec![];
            for channel in &case.channels {
                listeners.push((*channel, db.listen(channel).await?));
            }
            let uri = format!("{external}{}", case.query);
            let build = || request(&case, &uri, a.user, sent_body.clone());
            if group == Group::Setup && label == "rate-limit" {
                whole_window(60).await?;
                for _ in 0..60 {
                    let spent = common::send(address, build()?).await;
                    let spent_status = spent.status().as_u16();
                    let _ = common::body_bytes(spent).await;
                    if spent_status != 404 {
                        return Err(format!("{action}/{label}: expected unavailable status before rate limit, got {spent_status}").into());
                    }
                }
            }

            for turn in 0..=usize::from(label == "repeat") {
                let before = effects(&owner).await?;
                let prior = commands(&owner).await?;
                let started = admin::Window::open(&db, &owner).await?;
                let reply = admin::Reply::read(common::send(address, build()?).await).await?;
                let window = started.collect().await?;
                let after = effects(&owner).await?;
                let mut notify = vec![];
                for (channel, listener) in &mut listeners {
                    for event in listener.drain(&owner).await? {
                        let payload = serde_json::from_str::<Value>(&event).unwrap_or(json!(event));
                        notify.push(json!({"channel":channel,"payload":payload}));
                    }
                }
                let mut expected = Effects::default();
                let mut state = before;
                let mut wanted_uploads: Vec<Value> = vec![];
                let events = std::mem::take(&mut *uploads.lock().expect("uploads"));
                let check = RequestCheck {
                    action,
                    label,
                    again: turn == 1,
                    case: &case,
                    actor: &ids,
                    path: &concrete,
                    external: &external,
                    window: &window,
                    reply: &reply,
                    after: &after,
                };
                if label == "denied" {
                    reply.problem(&check::problem(403, "", "Forbidden"))?;
                    let permission = match action {
                        "reports-summary" | "monitor-live" | "dns-records" | "dns-verify"
                        | "branding-get" | "domains-list" | "domains-get" => {
                            "domains.read|queue.read|reports.read|mail.pipeline|mail.security"
                        }
                        "apps-list" => "apps.view|apps.manage",
                        _ => case.perm,
                    };
                    expected.denied(&concrete, permission);
                } else if case.query.contains("%zz") {
                    check.fail(400, "invalid URL encoding")?;
                } else {
                    match group {
                        Group::Terms => check.terms(&mut state, &mut expected).await?,
                        Group::Domains => check.domains(&mut state, &mut expected).await?,
                        Group::Apps => check.apps(&mut state, &mut expected).await?,
                        Group::Alerts => check.alerts(&mut state, &mut expected).await?,
                        Group::Branding => {
                            check
                                .branding(&mut state, &mut expected, &mut wanted_uploads)
                                .await?
                        }
                        Group::Dns => check.dns(&state).await?,
                        Group::Federation => check.federation(&mut state, &mut expected).await?,
                        Group::Monitor => check.monitor().await?,
                        Group::Setup => check.setup()?,
                    }
                }
                if let Some(zone) = &zone {
                    zone.queries(action, label, &state)?;
                }
                check::same(case.table, &state, &after)?;
                check::same("object writes", &json!(wanted_uploads), &json!(events))?;
                window.verify(&expected.audit, &expected.alerts)?;
                check::same("notifications", &json!(expected.notify), &json!(notify))?;
                let now = commands(&owner).await?;
                let mut added: Vec<_> = now
                    .iter()
                    .filter(|(k, _)| !prior.contains_key(*k))
                    .map(|(_, v)| v.as_str())
                    .collect();
                added.sort();
                expected.commands.sort();
                if added != expected.commands || prior.iter().any(|(k, v)| now.get(k) != Some(v)) {
                    return Err(format!("expected {:?}, got {added:?}", expected.commands).into());
                }
            }
            let metrics = common::send(
                address,
                Request::get("/_gateway/metrics").body(common::full(""))?,
            )
            .await;
            if !setjoin_conformance::active_metrics(&String::from_utf8(
                common::body_bytes(metrics).await.to_vec(),
            )?) {
                return Err("invalid host metrics".into());
            }
            Ok::<_, BoxError>(())
        }.await;
 server.abort();
 let _=server.await;
 response
    }
    .await;
    std::env::remove_var("FEDERATION_LOCAL_DOMAIN");
    drop(zone);
    for statement in &case.cleanup {
        owner.batch_execute(statement).await?;
    }
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F08' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
/// Pinned routes accept a root path. Exercise literal aliases and explicit malformed paths separately.
fn external_path(concrete: &str, label: &str, verbatim: bool) -> String {
    let pinned = include_str!("../../../../../scripts/api-pinned-prefixes.txt")
        .lines()
        .filter_map(|line| line.split('#').next())
        .map(str::trim)
        .filter(|prefix| prefix.starts_with('/'))
        .any(|prefix| {
            concrete == prefix
                || concrete
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        });
    if verbatim || (pinned && !label.contains("api-alias")) {
        concrete.to_owned()
    } else {
        format!("/api{concrete}")
    }
}

fn request(case: &Case, uri: &str, user: i64, body: String) -> Result<Request<Body>, BoxError> {
    let named = |wanted: &str| case.headers.iter().find(|(name, _)| *name == wanted);
    let mut request = Request::builder()
        .method(case.method)
        .uri(uri)
        .header("host", "mail.test");
    let origin = named("origin").map_or("http://mail.test".to_owned(), |(_, v)| v.clone());
    if !origin.is_empty() {
        request = request.header("origin", origin);
    }
    request = request.header("x-request-id", admin::REQUEST);
    let authorization =
        named("authorization").map_or(format!("Bearer {}", token(user)), |(_, v)| expand(v, user));
    if !authorization.is_empty() {
        request = request.header("authorization", authorization);
    }
    if named("content-type").is_none() {
        request = request.header("content-type", "application/json");
    }
    for (name, value) in &case.headers {
        if !matches!(*name, "origin" | "authorization") {
            request = request.header(*name, value.as_str());
        }
    }
    Ok(request.body(common::full(body))?)
}

/// or claims it must ignore.
pub(super) fn expand(value: &str, user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let signed = |edit: &dyn Fn(&mut Value)| {
        format!(
            "Bearer {}",
            super::admin_token_with(user, &[0x11; 32], edit)
        )
    };
    match value {
        "Bearer {token}" => format!("Bearer {}", token(user)),
        "Bearer {token-bad-signature}" => {
            format!(
                "Bearer {}",
                super::admin_token_with(user, &[0x12; 32], |_| {})
            )
        }
        "Bearer {token-expired}" => signed(&|claims| claims["exp"] = json!(1)),
        "Bearer {token-claims-identity-write}" => {
            signed(&|claims| claims["perms"] = json!(["identity.write"]))
        }
        "Bearer {token-act}" => signed(&|claims| claims["act"] = json!({"sub": "1"})),
        "Bearer {token-guest}" => signed(&|claims| {
            claims["acct"] = json!("guest");
            claims["admin"] = json!(false);
            claims["perms"] = json!([]);
        }),
        "Bearer {token-alg-none}" => {
            let payload = token(user).split('.').nth(1).unwrap_or_default().to_owned();
            let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
            format!("Bearer {header}.{payload}.")
        }
        other => other.to_owned(),
    }
}

pub(super) async fn whole_window(window_secs: u64) -> Result<(), BoxError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let remaining = window_secs - now % window_secs;
    if remaining <= 30 {
        tokio::time::sleep(std::time::Duration::from_secs(remaining + 1)).await;
    }
    Ok(())
}

pub(super) struct RequestCheck<'a> {
    pub(super) action: &'a str,
    pub(super) label: &'a str,
    pub(super) again: bool,
    pub(super) actor: &'a Ids,
    pub(super) path: &'a str,
    pub(super) external: &'a str,
    pub(super) case: &'a Case,
    pub(super) window: &'a admin::Window<'a>,
    pub(super) reply: &'a admin::Reply,
    pub(super) after: &'a Value,
}
impl RequestCheck<'_> {
    pub(super) fn fail(&self, status: u16, detail: &str) -> Result<(), BoxError> {
        self.reply.problem(&check::problem(status, "", detail))
    }

    async fn terms(&self, state: &mut Value, e: &mut Effects) -> Result<(), BoxError> {
        let Self {
            action,
            label,
            actor,
            reply,
            ..
        } = self;
        let (action, label) = (*action, *label);
        let rows = state.as_array_mut().ok_or("terms rows")?;
        if action == "terms-list" {
            let mut list = rows.clone();
            // ORDER BY name follows the cluster collation, which varies between CI and local PostgreSQL.
            let names: Vec<String> = self
                .window
                .db
                .query("SELECT name FROM terms_of_use ORDER BY name", &[])
                .await?
                .into_iter()
                .map(|r| r.get(0))
                .collect();
            list.sort_by_key(|v| names.iter().position(|n| &v["name"] == n));
            list.truncate(match label {
                "limit-one" => 1,
                "limit-two" | "limit-padded" => 2,
                _ => list.len(),
            });
            for term in &mut list {
                let date = term["created_at"].as_str().ok_or("creation time")?;
                term["created_at"] = json!(date.replace("T", " ").replace("+00:00", "+00"));
            }
            return reply.expect(200, &json!(list));
        }
        match label {
            "bad-id" | "float-id" | "huge-id" | "bad-id-bad-json" => {
                return self.fail(400, "invalid ToU ID")
            }
            "missing-name" | "missing-body" | "empty-name" | "version-zero" | "version-missing"
            | "version-negative" | "missing-bad-body" | "nul-name" => {
                return self.fail(400, "name, body_md, and version >= 1 are required")
            }
            "bad-json"
            | "empty-body"
            | "null-body"
            | "array-body"
            | "string-body"
            | "version-float"
            | "version-whole-float"
            | "version-exponent"
            | "version-string"
            | "version-null"
            | "version-huge"
            | "flag-string"
            | "name-number"
            | "oversize"
            | "folded"
            | "unknown-key"
            | "duplicate-key"
            | "null-field-keeps"
            | "trailing-junk"
            | "trailing-data"
            | "version-overflow"
            | "missing-version-overflow" => return self.fail(400, "invalid JSON"),
            "duplicate" => return self.fail(500, "request failed"),
            "repeat" if action == "terms-create" && self.again => {
                return self.fail(500, "request failed")
            }
            _ => {}
        }
        let create = action == "terms-create";
        let delete = action == "terms-delete";
        let id = if create { 9200 } else { 9102 };
        if matches!(label, "missing" | "zero-id" | "negative-id") || delete && self.again {
            return self.fail(404, "terms_of_use not found");
        }
        let (event, command) = match action {
            "terms-create" => ("tou.create", "tou_create"),
            "terms-update" => ("tou.update", "tou_update"),
            "terms-delete" => ("tou.delete", "tou_delete"),
            _ => return Err("unknown policy operation".into()),
        };
        let mut audit = admin::audit(actor.a_user, event, "terms_of_use", id);
        audit["ip"] = json!("127.0.0.1");
        audit["notes"] = json!("");
        if delete {
            audit["before_state"] = json!({"name":"Alpha","version":2});
            rows.retain(|r| r["id"] != id && r["tou_id"] != id);
            reply.empty(204)?;
        } else {
            let input: Value = serde_json::from_str(&self.case.body)?;
            let created_at = if create {
                reply.expect(201, &json!({"id":id}))?;
                let actual = self
                    .after
                    .as_array()
                    .and_then(|r| r.iter().find(|row| row["id"] == id))
                    .ok_or("no new policy")?;
                self.window.timestamp(&actual["created_at"]).await?
            } else {
                reply.empty(204)?;
                rows.iter()
                    .find(|t| t["id"] == id)
                    .ok_or("no seed policy")?["created_at"]
                    .clone()
            };
            let document = json!({"id":id,"name":input["name"],"version":input["version"],"body_md":input["body_md"],
      "lang":input.get("lang").and_then(Value::as_str).filter(|s|!s.is_empty()).unwrap_or("en"),
      "require_scroll":input.get("require_scroll").and_then(Value::as_bool).unwrap_or(false),
      "enabled":input.get("enabled").and_then(Value::as_bool).unwrap_or(false),"created_at":created_at});
            audit["after_state"] = json!({"name":input["name"],"version":input["version"]});
            if create {
                rows.push(document)
            } else {
                *rows
                    .iter_mut()
                    .find(|t| t["id"] == id)
                    .ok_or("policy missing")? = document;
            }
        }
        e.commands.push(command);
        e.audit.push(audit);
        Ok(())
    }
}
