//! Drive sharing, approvals, lock presence, watches and point-in-time views.
//! Each HTTP attempt has its own transaction and notification assertions.
use crate::drive_checks::{appended, clock, notices, patch, push, Window};
use crate::drive_effects::{new_id, one, problem, same_rows, utc, Effects};
use setjoin_conformance::check;
use sha2::{Digest, Sha256};
#[path = "common/drive_c_checks.rs"]
mod expect;
use crate::common;
use crate::fixture;
use common::BoxError;
use futures_util::FutureExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{fixture as accounts, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};

const REQUEST_ID: &str = "drive-access-test";
const IDEMPOTENCY_KEY: &str = "6a6c6f4d-5d83-4a4c-9f36-2f5a9f3c1d11";
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Route {
    name: &'static str,
    method: &'static str,
    ok: u16,
}
const fn r(name: &'static str, method: &'static str, ok: u16) -> Route {
    Route { name, method, ok }
}
const ROUTES: &[Route] = &[
    r("node_access", "GET", 200),
    r("acl_subjects", "GET", 200),
    r("grant_preview", "POST", 200),
    r("grant", "POST", 200),
    r("revoke", "DELETE", 200),
    r("inheritance_preview", "POST", 200),
    r("inheritance_set", "PUT", 200),
    r("quick_views", "GET", 200),
    r("request_preview", "POST", 200),
    r("request_create", "POST", 200),
    r("folder_admins", "GET", 200),
    r("folder_admin_put", "PUT", 204),
    r("folder_admin_delete", "DELETE", 204),
    r("lock_put", "PUT", 200),
    r("lock_delete", "DELETE", 204),
    r("lock_list", "GET", 200),
    r("watch_put", "PUT", 204),
    r("watch_delete", "DELETE", 204),
    r("asof", "GET", 200),
    r("watches", "GET", 200),
];

macro_rules! cases {
    ($($name:ident => ($route:expr, $case:expr)),* $(,)?) => {
        $(#[tokio::test] async fn $name() -> Result<(), BoxError> { run($route, $case).await })*
    };
}
cases! {
    node_access_success => ("node_access", "success"), node_access_foreign => ("node_access", "foreign"), node_access_invalid => ("node_access", "invalid"),
    acl_subjects_success => ("acl_subjects", "success"), acl_subjects_foreign => ("acl_subjects", "foreign"), acl_subjects_invalid => ("acl_subjects", "invalid"),
    acl_subjects_groups => ("acl_subjects", "groups"),
    grant_preview_success => ("grant_preview", "success"), grant_preview_foreign => ("grant_preview", "foreign"), grant_preview_invalid => ("grant_preview", "invalid"),
    grant_preview_advanced_off => ("grant_preview", "advanced_off"),
    grant_success => ("grant", "success"), grant_foreign => ("grant", "foreign"), grant_invalid => ("grant", "invalid"), grant_repeat => ("grant", "repeat"),
    grant_trailer => ("grant", "trailer"), grant_unknown_field => ("grant", "unknown_field"), grant_bad_key => ("grant", "bad_key"), grant_rate_limited => ("grant", "rate_limited"),
    grant_folded_keys => ("grant", "folded_keys"),
    revoke_success => ("revoke", "success"), revoke_foreign => ("revoke", "foreign"), revoke_invalid => ("revoke", "invalid"), revoke_repeat => ("revoke", "repeat"),
    revoke_bad_reason => ("revoke", "bad_reason"), revoke_stale_epoch => ("revoke", "stale_epoch"),
    inheritance_preview_success => ("inheritance_preview", "success"), inheritance_preview_foreign => ("inheritance_preview", "foreign"), inheritance_preview_invalid => ("inheritance_preview", "invalid"),
    inheritance_preview_null_body => ("inheritance_preview", "null_body"),
    inheritance_set_success => ("inheritance_set", "success"), inheritance_set_foreign => ("inheritance_set", "foreign"), inheritance_set_invalid => ("inheritance_set", "invalid"), inheritance_set_repeat => ("inheritance_set", "repeat"),
    quick_views_success => ("quick_views", "success"), quick_views_foreign => ("quick_views", "foreign"), quick_views_invalid => ("quick_views", "invalid"),
    quick_views_bad_max => ("quick_views", "bad_max"), quick_views_shared => ("quick_views", "shared"), quick_views_requests => ("quick_views", "requests"),
    request_preview_success => ("request_preview", "success"), request_preview_foreign => ("request_preview", "foreign"), request_preview_invalid => ("request_preview", "invalid"),
    request_create_success => ("request_create", "success"), request_create_foreign => ("request_create", "foreign"), request_create_invalid => ("request_create", "invalid"), request_create_repeat => ("request_create", "repeat"),
    folder_admins_success => ("folder_admins", "success"), folder_admins_foreign => ("folder_admins", "foreign"), folder_admins_invalid => ("folder_admins", "invalid"),
    folder_admin_put_success => ("folder_admin_put", "success"), folder_admin_put_foreign => ("folder_admin_put", "foreign"), folder_admin_put_invalid => ("folder_admin_put", "invalid"), folder_admin_put_repeat => ("folder_admin_put", "repeat"),
    folder_admin_delete_success => ("folder_admin_delete", "success"), folder_admin_delete_foreign => ("folder_admin_delete", "foreign"), folder_admin_delete_invalid => ("folder_admin_delete", "invalid"), folder_admin_delete_repeat => ("folder_admin_delete", "repeat"),
    lock_put_success => ("lock_put", "success"), lock_put_foreign => ("lock_put", "foreign"), lock_put_invalid => ("lock_put", "invalid"), lock_put_repeat => ("lock_put", "repeat"),
    lock_put_empty_body => ("lock_put", "empty_body"), lock_put_bad_type => ("lock_put", "bad_type"), lock_put_hard => ("lock_put", "hard"), lock_put_unknown_field => ("lock_put", "unknown_field"),
    lock_delete_success => ("lock_delete", "success"), lock_delete_foreign => ("lock_delete", "foreign"), lock_delete_invalid => ("lock_delete", "invalid"), lock_delete_repeat => ("lock_delete", "repeat"),
    lock_delete_break => ("lock_delete", "break"),
    lock_list_success => ("lock_list", "success"), lock_list_foreign => ("lock_list", "foreign"), lock_list_invalid => ("lock_list", "invalid"),
    watch_put_success => ("watch_put", "success"), watch_put_foreign => ("watch_put", "foreign"), watch_put_invalid => ("watch_put", "invalid"), watch_put_repeat => ("watch_put", "repeat"),
    watch_put_bad_op => ("watch_put", "bad_op"), watch_put_empty_body => ("watch_put", "empty_body"), watch_put_empty_ops => ("watch_put", "empty_ops"),
    watch_delete_success => ("watch_delete", "success"), watch_delete_foreign => ("watch_delete", "foreign"), watch_delete_invalid => ("watch_delete", "invalid"), watch_delete_repeat => ("watch_delete", "repeat"),
    asof_success => ("asof", "success"), asof_foreign => ("asof", "foreign"), asof_invalid => ("asof", "invalid"), asof_offset_time => ("asof", "offset_time"),
    watches_success => ("watches", "success"), watches_foreign => ("watches", "foreign"), watches_invalid => ("watches", "invalid"),
    inheritance_preview_current => ("inheritance_preview", "current"),
    quick_views_received => ("quick_views", "received"),
    lock_put_null_body => ("lock_put", "null_body"),
    watch_put_null_body => ("watch_put", "null_body"),
    lock_put_trailing_document => ("lock_put", "trailer"),
    lock_put_duplicate_mode => ("lock_put", "duplicate"),
    lock_put_watch_fields => ("lock_put", "cross_fields"),
    watch_put_lock_fields => ("watch_put", "cross_fields"),
    watch_put_duplicate_ops => ("watch_put", "duplicate"),
    watch_put_trailing_document => ("watch_put", "trailer"),
    feature_off_node_access => ("node_access", "feature_off"),
}
struct World {
    c: tokio_postgres::Client,
    owner: accounts::Account,
    peer: accounts::Account,
    foreign: accounts::Account,
    extra: Vec<accounts::Account>,
    space: i64,
    root: i64,
    folder: i64,
    file: i64,
    policy: Option<i64>,
}
fn acl_route(route: &str) -> bool {
    matches!(
        route,
        "node_access"
            | "grant_preview"
            | "grant"
            | "revoke"
            | "inheritance_preview"
            | "inheritance_set"
            | "quick_views"
            | "request_preview"
            | "request_create"
    )
}

async fn account_in(
    c: &tokio_postgres::Client,
    label: &str,
    domain: i64,
) -> Result<accounts::Account, BoxError> {
    let a = accounts::account(c, label).await?;
    c.execute(
        "UPDATE users SET domain_id=$2 WHERE id=$1",
        &[&a.user, &domain],
    )
    .await?;
    c.execute(
        "UPDATE mailboxes SET domain_id=$2 WHERE id=$1",
        &[&a.mailbox, &domain],
    )
    .await?;
    Ok(a)
}

async fn world(db: &Db, route: &str, case: &str) -> Result<World, BoxError> {
    let c = db.connect().await?;
    let governed =
        matches!(route, "request_preview" | "request_create") || matches!(case, "groups");
    let acl = acl_route(route);
    c.batch_execute(&format!(
        "UPDATE feature_toggles SET enabled={} WHERE key = 'feature.directory_group_authority'; \
         UPDATE feature_toggles SET enabled={governed} WHERE key='feature.drive_access_governance'; \
         UPDATE feature_toggles SET enabled={} WHERE key='feature.drive'",
        acl || case == "groups",
        case != "feature_off",
    ))
    .await?;
    let owner = accounts::account(&c, "drive4-owner").await?;
    let peer = account_in(&c, "drive4-peer", owner.domain).await?;
    let foreign = accounts::account(&c, "drive4-foreign").await?;
    let mut extra = vec![];
    if matches!(route, "request_preview" | "request_create") {
        extra.push(account_in(&c, "drive4-requester", owner.domain).await?);
        extra.push(account_in(&c, "drive4-approver", owner.domain).await?);
    }
    let space: i64 = c
        .query_one(
            "SELECT drive_space_create($1,'Drive4','regular')",
            &[&owner.user],
        )
        .await?
        .get(0);
    let root: i64 = c
        .query_one(
            "SELECT drive_node_create($1,$2,NULL,'folder','Root')",
            &[&owner.user, &space],
        )
        .await?
        .get(0);
    let folder: i64 = c
        .query_one(
            "SELECT drive_node_create($1,$2,$3,'folder','Restricted')",
            &[&owner.user, &space, &root],
        )
        .await?
        .get(0);
    let file: i64 = c
        .query_one(
            "SELECT drive_node_create($1,$2,$3,'file','Budget.txt')",
            &[&owner.user, &space, &folder],
        )
        .await?
        .get(0);
    if matches!(route, "lock_put" | "lock_delete" | "lock_list") {
        c.query_one(
            "SELECT drive_chunk_register($1,$2,'84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882',10)",
            &[&owner.user, &space],
        )
        .await?;
        c.query_one(
            "SELECT drive_file_put_version($1,$2,repeat('a',64),10,'application/octet-stream',NULL,('[{\"sha256\":\"'||'84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882'||'\",\"size\":10}]')::jsonb,'v1','test')::text",
            &[&owner.user, &file],
        )
        .await?;
    }
    let mut w = World {
        c,
        owner,
        peer,
        foreign,
        extra,
        space,
        root,
        folder,
        file,
        policy: None,
    };
    seed(&mut w, route).await?;
    if acl {
        w.c.execute(
            "UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1",
            &[&w.space],
        )
        .await?;
    }
    Ok(w)
}

async fn epoch(w: &World) -> Result<i64, BoxError> {
    Ok(w.c
        .query_one("SELECT drive_acl_epoch($1)", &[&w.space])
        .await?
        .get(0))
}

async fn seed(w: &mut World, route: &str) -> Result<(), BoxError> {
    let (o, p, s, f, fi) = (w.owner.user, w.peer.user, w.space, w.folder, w.file);
    match route {
        "revoke" | "quick_views" => {
            w.c.execute("UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1", &[&s])
                .await?;
            let e = epoch(w).await?;
            w.c.query_one(
                "SELECT drive_acl_grant($1,$2,'user',$3,'viewer',NULL,'subtree',NULL,NULL,NULL,'seed grant',$4,'drive4-seed-grant-0001')",
                &[&o, &f, &p, &e],
            )
            .await?;
        }
        "folder_admin_put" | "folder_admin_delete" => {
            w.c.query_one(
                "SELECT drive_member_grant($1,$2,$3,'editor')",
                &[&o, &s, &p],
            )
            .await?;
            if route == "folder_admin_delete" {
                w.c.query_one("SELECT drive_folder_admin_grant($1,$2,$3)", &[&o, &f, &p])
                    .await?;
            }
        }
        "folder_admins" => {
            w.c.query_one(
                "SELECT drive_member_grant($1,$2,$3,'editor')",
                &[&o, &s, &p],
            )
            .await?;
            w.c.query_one("SELECT drive_folder_admin_grant($1,$2,$3)", &[&o, &f, &p])
                .await?;
        }
        "lock_delete" | "lock_list" => {
            w.c.query_one(
                "SELECT drive_file_lock($1,$2,'soft',NULL,NULL,'drive4-device',60)",
                &[&o, &fi],
            )
            .await?;
        }
        "watch_delete" | "watches" => {
            w.c.query_one("SELECT drive_watch_set($1,$2,NULL)", &[&o, &f])
                .await?;
        }
        "request_preview" | "request_create" => {
            let (requester, approver) = (w.extra[0].user, w.extra[1].user);
            w.c.execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,1,$1)",
                &[&o],
            )
            .await?;
            w.c.query_one(
                "SELECT drive_member_grant($1,$2,$3,'viewer')",
                &[&o, &s, &requester],
            )
            .await?;
            let policy: i64 =
                w.c.query_one(
                    "INSERT INTO approval_policies(consumer_type,name,priority,conditions,requires_approval,approver_spec) VALUES('drive.access','Drive4 governed subtree',10,'{}',true,jsonb_build_object('kind','named','user_id',$1::bigint)) RETURNING id",
                    &[&approver],
                )
                .await?
                .get(0);
            w.policy = Some(policy);
            w.c.execute("UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1", &[&s])
                .await?;
            w.c.query_one(
                "SELECT drive_access_request_policy_set($1,NULL,$2,$3,$4,'user',ARRAY['modify_content','rename','preview','download'],'self',120,2,true,true)",
                &[&o, &policy, &s, &f],
            )
            .await?;
        }
        _ => {}
    }
    Ok(())
}

struct Req {
    method: &'static str,
    path: String,
    body: String,
    headers: Vec<(&'static str, String)>,
    actor: i64,
}

async fn build(w: &World, spec: &Route, case: &str) -> Result<Req, BoxError> {
    let (o, p, fo) = (w.owner.user, w.peer.user, w.foreign.user);
    let (s, f, fi) = (w.space, w.folder, w.file);
    let e = epoch(w).await?;
    let key = IDEMPOTENCY_KEY.to_owned();
    let mut headers = vec![];
    let mut actor = if case == "foreign" { fo } else { o };
    let path = |tail: &str| format!("/api{tail}");
    let (mut p_, mut body) = match spec.name {
        "node_access" => (path(&format!("/drive/nodes/{f}/access")), String::new()),
        "acl_subjects" => (path(&format!("/drive/acl-subjects?node={f}&q=drive4-pe")), String::new()),
        "grant_preview" => (
            path(&format!("/drive/nodes/{f}/acl/preview")),
            json!({"subjectKind":"user","subjectId":p.to_string(),"preset":"viewer","scope":"subtree"}).to_string(),
        ),
        "grant" => {
            headers.push(("idempotency-key", key.clone()));
            (
                path(&format!("/drive/nodes/{f}/acl")),
                json!({"subjectKind":"user","subjectId":p.to_string(),"preset":"viewer","scope":"subtree","reason":"quarterly review","expectedEpoch":e.to_string(),"idempotencyKey":key}).to_string(),
            )
        }
        "revoke" => {
            let grant: i64 =
                w.c.query_one("SELECT id FROM drive_acl_grants WHERE space_id=$1 ORDER BY id LIMIT 1", &[&s])
                    .await?
                    .get(0);
            (
                path(&format!("/drive/acl-grants/{grant}")),
                json!({"expectedEpoch":e.to_string(),"reason":"cleanup"}).to_string(),
            )
        }
        "inheritance_preview" => (path(&format!("/drive/nodes/{f}/inheritance/preview")), json!({"break":true}).to_string()),
        "inheritance_set" => (
            path(&format!("/drive/nodes/{f}/inheritance")),
            json!({"break":true,"expectedEpoch":e.to_string()}).to_string(),
        ),
        "quick_views" => {
            if matches!(case, "shared" | "received") {
                actor = p;
            }
            (path("/drive/quick-views?view=shares"), String::new())
        }
        "request_preview" | "request_create" => {
            let requester = w.extra[0].user;
            actor = if case == "foreign" { fo } else { requester };
            let mut b = json!({"subjectKind":"user","subjectId":requester.to_string(),"capabilities":["modify_content","rename"],"propagation":"self","durationMinutes":60,"maxUses":2,"emergency":false,"reason":"Need to update the quarterly forecast"});
            let tail = if spec.name == "request_preview" {
                "access-requests/preview"
            } else {
                b["idempotencyKey"] = json!(key);
                headers.push(("idempotency-key", key.clone()));
                "access-requests"
            };
            (path(&format!("/drive/nodes/{fi}/{tail}")), b.to_string())
        }
        "folder_admins" => (path(&format!("/drive/nodes/{f}/folder-admins")), String::new()),
        "folder_admin_put" | "folder_admin_delete" => (path(&format!("/drive/nodes/{f}/folder-admins/{p}")), String::new()),
        "lock_put" => (
            path(&format!("/drive/files/{fi}/lock")),
            json!({"mode":"soft","deviceLabel":"drive4-device","ttlMinutes":60}).to_string(),
        ),
        "lock_delete" => (path(&format!("/drive/files/{fi}/lock")), String::new()),
        "lock_list" => (path(&format!("/drive/spaces/{s}/locks")), String::new()),
        "watch_put" => (path(&format!("/drive/nodes/{f}/watch")), json!({"ops":["create","rename"]}).to_string()),
        "watch_delete" => (path(&format!("/drive/nodes/{f}/watch")), String::new()),
        "asof" => (
            path(&format!("/drive/spaces/{s}/asof?at=AT")).replace(
                "AT",
                &jiff::Timestamp::now()
                    .to_zoned(jiff::tz::TimeZone::UTC)
                    .strftime("%Y-%m-%dT%H:%M:%S%.6fZ")
                    .to_string(),
            ),
            String::new(),
        ),
        "watches" => (path("/drive/watches"), String::new()),
        _ => return Err("unregistered Drive route".into()),
    };
    let set = |b: &mut String, edit: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_str(b).unwrap();
        edit(&mut v);
        *b = v.to_string();
    };
    match (spec.name, case) {
        (_, "success" | "foreign" | "repeat" | "feature_off") | ("quick_views", "shared") => {}
        (
            "node_access"
            | "folder_admins"
            | "folder_admin_put"
            | "folder_admin_delete"
            | "lock_list"
            | "lock_put"
            | "lock_delete"
            | "watch_put"
            | "watch_delete"
            | "revoke"
            | "grant"
            | "grant_preview"
            | "inheritance_preview"
            | "inheritance_set"
            | "request_preview"
            | "request_create"
            | "asof",
            "invalid",
        ) => {
            if spec.name == "grant" || spec.name == "inheritance_set" {
                // Missing epoch is the wire-validation failure after a good id.
                set(&mut body, &|v| {
                    v.as_object_mut().unwrap().remove("expectedEpoch");
                });
                if spec.name == "grant" {
                    set(&mut body, &|v| {
                        v["idempotencyKey"] = json!("not-a-uuid");
                    });
                }
            } else if spec.name == "asof" {
                p_ = p_.split("at=").next().unwrap().to_owned() + "at=yesterday";
            } else if matches!(
                spec.name,
                "grant_preview"
                    | "inheritance_preview"
                    | "request_preview"
                    | "request_create"
                    | "revoke"
            ) {
                body = "{".into();
            } else {
                let mut parts: Vec<String> = p_.split('/').map(str::to_owned).collect();
                parts[4] = "bad".into();
                p_ = parts.join("/");
            }
        }
        ("acl_subjects", "invalid") => p_ = p_.replace("q=drive4-pe", "q=a"),
        ("quick_views", "invalid") => p_ = p_.replace("view=shares", "view=bad"),
        ("watches", "invalid") => p_.push_str("?invalid=bad"),
        ("acl_subjects", "groups") => p_ = p_.replace("q=drive4-pe", "q=zz"),
        ("grant_preview", "advanced_off") => set(&mut body, &|v| {
            v["expiresAt"] = json!("2099-01-01T00:00:00Z")
        }),
        ("grant", "trailer") => body.push_str(" {}"),
        ("grant", "unknown_field") => set(&mut body, &|v| v["extra"] = json!(1)),
        ("grant", "bad_key") => headers = vec![("idempotency-key", "other".into())],
        ("grant", "folded_keys") => {
            body = body
                .replace("\"subjectKind\"", "\"SUBJECTKIND\"")
                .replace("\"preset\"", "\"Preset\"")
        }
        ("grant", "rate_limited") => {
            w.c.execute(
                "INSERT INTO rate_limit_counters(key,count,window_start,blocked_until) VALUES($1,99,now(),now()+interval '1 hour')",
                &[&format!("drive:acl-mutation:{o}")],
            )
            .await?;
        }
        ("revoke", "bad_reason") => set(&mut body, &|v| v["reason"] = json!(" padded ")),
        ("revoke", "stale_epoch") => set(&mut body, &|v| v["expectedEpoch"] = json!("999")),
        ("inheritance_preview", "current") => body = json!({"break":false}).to_string(),
        ("inheritance_preview" | "watch_put" | "lock_put", "null_body") => body = "null".into(),
        ("quick_views", "bad_max") => p_.push_str("&max=500"),
        ("quick_views", "received") => p_ = p_.replace("view=shares", "view=shared"),
        ("quick_views", "requests") => p_ = p_.replace("view=shares", "view=requests"),
        ("lock_put" | "watch_put", "trailer") => body.push_str(" {}"),
        ("lock_put", "duplicate") => body = r#"{"mode":"soft","mode":"hard"}"#.into(),
        ("watch_put", "duplicate") => body = r#"{"ops":["create"],"ops":["move"]}"#.into(),
        ("lock_put", "cross_fields") => body = json!({"ops":["create"]}).to_string(),
        ("watch_put", "cross_fields") => body = json!({"mode":"soft"}).to_string(),
        ("lock_put", "empty_body") => body.clear(),
        ("lock_put", "bad_type") => body = json!({"ttlMinutes":"soon"}).to_string(),
        ("lock_put", "hard") => body = json!({"mode":"hard"}).to_string(),
        ("lock_put", "unknown_field") => {
            body = json!({"mode":"soft","unexpected":true}).to_string()
        }
        ("lock_delete", "break") => p_.push_str("?break=1"),
        ("watch_put", "bad_op") => body = json!({"ops":["nonsense"]}).to_string(),
        ("watch_put", "empty_body") => body.clear(),
        ("watch_put", "empty_ops") => body = json!({"ops":[]}).to_string(),
        ("asof", "offset_time") => {
            p_ = p_.split("at=").next().unwrap().to_owned() + "at=2020-01-01T05:30:00%2B05:30"
        }
        _ => return Err(format!("unregistered case {} {case}", spec.name).into()),
    }
    Ok(Req {
        method: spec.method,
        path: p_,
        body,
        headers,
        actor,
    })
}

fn table_specs(w: &World) -> Vec<(&'static str, String)> {
    let space = w.space;
    let users = [w.owner.user, w.peer.user, w.foreign.user]
        .into_iter()
        .chain(w.extra.iter().map(|a| a.user))
        .map(|u| u.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let keys = [w.owner.user, w.peer.user, w.foreign.user]
        .into_iter()
        .chain(w.extra.iter().map(|a| a.user))
        .map(|u| format!("'drive:acl-mutation:{u}'"))
        .collect::<Vec<_>>()
        .join(",");
    vec![
        ("spaces", format!("SELECT to_jsonb(t)::text FROM drive_spaces t WHERE id={space} ORDER BY id")),
        ("nodes", format!("SELECT to_jsonb(t)::text FROM drive_nodes t WHERE space_id={space} ORDER BY id")),
        ("files", format!("SELECT to_jsonb(t)::text FROM drive_files t WHERE space_id={space} ORDER BY node_id")),
        ("members", format!("SELECT to_jsonb(t)::text FROM drive_space_members t WHERE space_id={space} ORDER BY user_id")),
        ("changes", format!("SELECT to_jsonb(t)::text FROM drive_changes t WHERE space_id={space} ORDER BY seq")),
        (
            "audit",
            format!("SELECT (to_jsonb(t)#-'{{after_state,_checksum}}')::text FROM drive_audit_log t WHERE space_id={space} ORDER BY id"),
        ),
        ("core_audit", format!("SELECT (to_jsonb(t)-'checksum')::text FROM admin_audit_log t WHERE user_id IN({users}) ORDER BY id")),
        (
            "users",
            format!("SELECT jsonb_build_object('id',id,'domain_id',domain_id,'email',email,'display_name',display_name)::text FROM users WHERE id IN({users}) ORDER BY id"),
        ),
        ("grants", format!("SELECT to_jsonb(t)::text FROM drive_acl_grants t WHERE space_id={space} ORDER BY id")),
        ("generations", format!("SELECT to_jsonb(t)::text FROM drive_acl_generations t WHERE space_id={space}")),
        ("breaks", format!("SELECT to_jsonb(t)::text FROM drive_acl_breaks t WHERE space_id={space} ORDER BY node_id")),
        ("invalidations", format!("SELECT to_jsonb(t)::text FROM drive_access_invalidations t WHERE space_id={space} ORDER BY cursor")),
        ("policies", format!("SELECT to_jsonb(t)::text FROM drive_access_request_policies t WHERE space_id={space} ORDER BY id")),
        (
            "request_details",
            format!("SELECT to_jsonb(t)::text FROM drive_access_request_details t WHERE space_id={space} ORDER BY request_id"),
        ),
        ("approvals", format!("SELECT to_jsonb(t)::text FROM approval_requests t WHERE requester_user_id IN({users}) ORDER BY id")),
        ("locks", format!("SELECT to_jsonb(t)::text FROM drive_file_locks t WHERE space_id={space} ORDER BY node_id")),
        ("folder_admins", format!("SELECT to_jsonb(t)::text FROM drive_folder_admins t WHERE space_id={space} ORDER BY node_id,user_id")),
        (
            "watches",
            format!("SELECT to_jsonb(t)::text FROM drive_watches t WHERE node_id IN(SELECT id FROM drive_nodes WHERE space_id={space}) ORDER BY node_id,user_id"),
        ),
        ("rate", format!("SELECT to_jsonb(t)::text FROM rate_limit_counters t WHERE key IN({keys}) ORDER BY key")),
    ]
}

async fn snapshot(w: &World) -> Result<Value, BoxError> {
    let invalid: i64 =
        w.c.query_one(
            "SELECT count(*) FROM verify_drive_audit_chain($1) WHERE NOT valid",
            &[&w.space],
        )
        .await?
        .get(0);
    if invalid != 0 {
        return Err("invalid Drive audit chain".into());
    }
    let mut out = serde_json::Map::new();
    for (name, sql) in table_specs(w) {
        let rows = w.c.query(sql.as_str(), &[]).await?;
        let rows = rows
            .iter()
            .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
            .collect::<Result<Vec<_>, _>>()?;
        out.insert(name.into(), Value::Array(rows));
    }
    let ids: Vec<i64> = [w.owner.user, w.peer.user, w.foreign.user]
        .into_iter()
        .chain(w.extra.iter().map(|a| a.user))
        .collect();
    let invalid: i64 =
        w.c.query_one(
            "SELECT count(*) FROM admin_audit_log a CROSS JOIN LATERAL verify_audit_chain(a.id,a.id) v WHERE a.user_id=ANY($1) AND NOT v.valid",
            &[&ids],
        )
        .await?
        .get(0);
    assert_eq!(invalid, 0, "core audit chain");
    Ok(Value::Object(out))
}
async fn capture(
    addr: std::net::SocketAddr,
    req: &Req,
    token: &str,
) -> Result<hyper::Response<hyper::body::Incoming>, BoxError> {
    let mut b = Request::builder()
        .method(req.method)
        .uri(&req.path)
        .header("authorization", format!("Bearer {token}"))
        .header("x-request-id", REQUEST_ID);
    if !req.body.is_empty() {
        b = b.header("content-type", "application/json");
    }
    for (k, v) in &req.headers {
        b = b.header(*k, v);
    }
    Ok(common::send(addr, b.body(common::full(req.body.clone()))?).await)
}
fn ledger(line: &str) -> Result<(), BoxError> {
    use std::io::Write;
    if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
        writeln!(
            std::fs::OpenOptions::new().append(true).open(path)?,
            "{line}"
        )?;
    }
    Ok(())
}

async fn cleanup(w: &World) -> Result<(), BoxError> {
    let c = &w.c;
    let users: Vec<i64> = [w.owner.user, w.peer.user, w.foreign.user]
        .into_iter()
        .chain(w.extra.iter().map(|a| a.user))
        .collect();
    let space = w.space;
    c.execute(
        "DELETE FROM drive_access_use_leases WHERE grant_id IN(SELECT id FROM drive_acl_grants WHERE space_id=$1)",
        &[&space],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_access_request_details WHERE space_id=$1",
        &[&space],
    )
    .await?;
    // Released ACL grants reference their approval with ON DELETE RESTRICT.
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; \
         DELETE FROM drive_acl_grants WHERE space_id={space}; DELETE FROM drive_acl_breaks WHERE space_id={space}; \
         DELETE FROM drive_access_invalidations WHERE space_id={space}; DELETE FROM drive_acl_generations WHERE space_id={space}; COMMIT;"
    ))
    .await?;
    c.execute(
        "DELETE FROM approval_requests WHERE requester_user_id=ANY($1) AND consumer_type='drive.access'",
        &[&users],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_access_request_policies WHERE space_id=$1",
        &[&space],
    )
    .await?;
    if let Some(policy) = w.policy {
        c.execute("DELETE FROM approval_policies WHERE id=$1", &[&policy])
            .await?;
    }
    fixture::cleanup_drive_nodes(c, w.owner.user, space).await?;
    c.execute(
        "DELETE FROM drive_upload_authorizations WHERE user_id=$1",
        &[&w.owner.user],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_upload_claims WHERE user_id=$1",
        &[&w.owner.user],
    )
    .await?;
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM drive_chunks WHERE scope_key='s{space}'; DELETE FROM drive_audit_log WHERE space_id={space}; COMMIT;"
    ))
    .await?;
    c.execute(
        "DELETE FROM drive_spaces WHERE owner_user_id=$1",
        &[&w.owner.user],
    )
    .await?;
    c.execute(
        "DELETE FROM rate_limit_counters WHERE key LIKE 'drive:acl-mutation:%' AND key = ANY(SELECT 'drive:acl-mutation:'||u FROM unnest($1::bigint[]) u)",
        &[&users],
    )
    .await?;
    let list = users
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_role_assignments WHERE user_id IN({list}); \
         DELETE FROM admin_audit_log WHERE user_id IN({list}); COMMIT;"
    ))
    .await?;
    for a in w.extra.iter().chain([&w.peer, &w.owner, &w.foreign]) {
        accounts::remove(c, a).await?;
    }
    Ok(())
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("drive4-http") else {
        return Ok(());
    };
    let spec = ROUTES
        .iter()
        .find(|r| r.name == route)
        .ok_or("unknown route")?;
    let original = db.connect().await?;
    let toggles = original
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key IN('feature.drive','feature.directory_group_authority','feature.drive_access_governance')",
            &[],
        )
        .await?;
    let w = world(&db, route, case).await?;
    let result = std::panic::AssertUnwindSafe(execute(&db, &w, spec, case))
        .catch_unwind()
        .await;
    let cleaned = cleanup(&w).await;
    for t in toggles {
        original
            .execute(
                "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                &[&t.get::<_, String>(0), &t.get::<_, bool>(1)],
            )
            .await?;
    }
    cleaned?;
    if matches!(route, "lock_put" | "lock_delete" | "lock_list") {
        let leftovers = original
            .query(
                "SELECT id FROM drive_file_versions
                  WHERE space_id=$1 AND file_node_id=$2 AND author_user_id=$3",
                &[&w.space, &w.file, &w.owner.user],
            )
            .await?;
        assert!(leftovers.is_empty(), "lock fixture left a file version");
    }
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

async fn execute(db: &Db, w: &World, spec: &Route, case: &str) -> Result<(), BoxError> {
    let req = build(w, spec, case).await?;
    let app =
        common::patient_exec(db.app_dsn(), 2)?.with_audit_keys("22".repeat(32), String::new());
    let worker =
        common::patient_worker(db.worker_dsn(), 2)?.with_audit_keys("22".repeat(32), String::new());
    let adapter = setjoin_http_adapters::drive::DriveRoute {
        tx_factory: common::tx_factory_with(&app, &worker),
        exec: app,
        worker,
        store: None,
        keys: std::sync::Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
    };
    let routes = RouteTable::default().with(adapter);
    ledger("Plan Drive access gateway on an ephemeral loopback port")?;
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        routes,
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(gateway.serve(listener));
    let exercise = async {
        let mut drive = db.listen("drive").await?;
        let mut access = db.listen("drive_access").await?;
        let mut requests = db.listen("drive_access_request").await?;
        let mut approvals = db.listen("approval_created").await?;
        let token = fixture::token(req.actor, false);
        let path = req
            .path
            .split('?')
            .next()
            .unwrap()
            .strip_prefix("/api")
            .unwrap();
        for attempt in 0..if case == "repeat" { 2 } else { 1 } {
            let before = snapshot(w).await?;
            let start = clock(&w.c).await?;
            let response = capture(addr, &req, &token).await?;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let bytes = common::body_bytes(response).await;
            let end = clock(&w.c).await?;
            let after = snapshot(w).await?;
            let mut e = Effects::new(&before, &after, Window { start, end });
            let mut expected = expect::AccessRequest::new(w, spec, case, path, req.actor, attempt);
            expected.verify(&mut e, status, &headers, &bytes).await?;
            same_rows(&e.wanted, &after)?;
            for (channel, listener, events) in [
                ("drive", &mut drive, &e.drive),
                ("drive_access", &mut access, &e.access),
                ("drive_access_request", &mut requests, &expected.requests),
                ("approval_created", &mut approvals, &expected.approvals),
            ] {
                check::same(
                    channel,
                    &json!(events),
                    &notices(&listener.drain(&w.c).await?)?,
                )?;
            }
        }
        if spec.name == "request_create" && matches!(case, "success" | "repeat") {
            review_access(db, w, case == "success").await?;
        }
        let metrics = common::send(
            addr,
            Request::builder()
                .uri("/_gateway/metrics")
                .body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err::<(), BoxError>("invalid host metrics".into());
        }

        Ok(())
    };
    let outcome = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    task.abort();
    let _ = task.await;
    ledger("Reaped Drive access gateway")?;
    match outcome {
        Ok(v) => v,
        Err(p) => std::panic::resume_unwind(p),
    }
}

/// Follow the actual HTTP-created request through the F10 reviewer route.
/// Both decisions are idempotent, including the grant and ACL epoch bump.
async fn review_access(db: &Db, w: &World, approve: bool) -> Result<(), BoxError> {
    use common::{admin_cases as admin, approval_admin};
    let reviewer = w.extra[1].user;
    let (address, server) = approval_admin::serve(db).await?;
    let review = async {
        let call = async |method: &str, path: &str, body: &str| -> Result<admin::Reply, BoxError> {
            admin::Reply::read(
                common::send(
                    address,
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header(
                            "authorization",
                            format!("Bearer {}", common::recovery_token(reviewer)),
                        )
                        .header("content-type", "application/json")
                        .header("x-request-id", admin::REQUEST)
                        .body(common::full(body.to_owned()))?,
                )
                .await,
            )
            .await
        };
        let list = call("GET", "/api/me/approvals", "").await?;
        assert_eq!(list.status, 200);
        let list = list.json()?;
        let pending = list["pendingForMe"]
            .as_array()
            .ok_or("expected pending approvals")?;
        assert_eq!(pending.len(), 1);
        let request = &pending[0];
        assert_eq!(request["consumerType"], "drive.access");
        assert_eq!(request["requesterUserId"], w.extra[0].user);
        assert_eq!(request["payload"]["nodeId"], w.file.to_string());
        assert_eq!(
            request["payload"]["requestedCapabilities"],
            json!(["modify_content", "rename"])
        );
        let id = request["id"].as_i64().ok_or("missing Drive approval id")?;
        let expected = request["payload"]["expectedEpoch"]
            .as_str()
            .ok_or("missing expected epoch")?
            .parse::<i64>()?;
        let path = format!("/api/me/approvals/{id}/decide");
        let receipts = approval_admin::receipt_ids(&w.c).await?;
        let mut decisions = db.listen("approval_decided").await?;
        let mut access = db.listen("drive_access_request").await?;
        let audit = admin::Window::open(db, &w.c).await?;
        let status = if approve { "applied" } else { "denied" };
        let decision = if approve { "approved" } else { "denied" };
        let action = if approve { "acl.approve" } else { "acl.deny" };
        let body = if approve {
            let mut vote = json!({"decision":"approve","comment":"Reviewed","expectedEpoch":(expected+1).to_string(),
                "capabilities":["modify_content"],"propagation":"self","maxUses":1});
            assert_eq!(call("POST", &path, &vote.to_string()).await?.status, 409);
            vote["expectedEpoch"] = json!(expected.to_string());
            vote["capabilities"] = json!(["manage_acl"]);
            assert_eq!(call("POST", &path, &vote.to_string()).await?.status, 400);
            vote["capabilities"] = json!(["modify_content"]);
            vote
        } else {
            json!({"decision":"deny","comment":"Reviewed"})
        };
        for _ in 0..2 {
            let reply = call("POST", &path, &body.to_string()).await?;
            reply.expect(200, &json!({"status":status}))?;
            assert!(!reply.headers.contains_key("x-operation-id"));
        }
        assert_eq!(approval_admin::receipt_ids(&w.c).await?, receipts);
        let row=w.c.query_one("SELECT status,revision,decided_by_user_id FROM approval_requests WHERE id=$1 AND requester_user_id=$2",&[&id,&w.extra[0].user]).await?;
        assert_eq!(row.get::<_, String>(0), status);
        assert_eq!(row.get::<_, i64>(1), 2);
        assert_eq!(row.get::<_, i64>(2), reviewer);
        let grants=w.c.query("SELECT g.capabilities,g.max_uses,g.subject_user_id FROM drive_acl_grants g JOIN drive_access_request_details d ON d.grant_id=g.id
            WHERE g.approval_request_id=$1 AND g.space_id=$2 AND g.source='approval' AND d.request_id=$1",&[&id,&w.space]).await?;
        assert_eq!(grants.len(), usize::from(approve));
        if let Some(grant) = grants.first() {
            assert_eq!(grant.get::<_, Vec<String>>(0), ["modify_content"]);
            assert_eq!(grant.get::<_, i32>(1), 1);
            assert_eq!(grant.get::<_, i64>(2), w.extra[0].user);
        }
        let mut event = admin::audit(
            reviewer,
            &format!("approval_{decision}"),
            "approval_request",
            id,
        );
        event["notes"] = json!("Reviewed");
        audit.collect().await?.verify(&[event], &[])?;
        assert_eq!(
            w.c.query(
                "SELECT id FROM drive_audit_log WHERE space_id=$1 AND user_id=$2 AND action=$3",
                &[&w.space, &reviewer, &action]
            )
            .await?
            .len(),
            1
        );
        assert_eq!(
            notices(&decisions.drain(&w.c).await?)?,
            json!([{"request_id":id,"status":decision}])
        );
        let mut state = json!({"requestId":id.to_string(),"status":status});
        if approve {
            state["epoch"] = json!((expected + 1).to_string())
        }
        assert_eq!(notices(&access.drain(&w.c).await?)?, json!([state]));
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(review).catch_unwind().await;
    server.abort();
    let _ = server.await;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
