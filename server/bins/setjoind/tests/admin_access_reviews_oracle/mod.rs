//! Scoped admin reviews from the HTTP request through commit.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::admin_access_reviews::AdminAccessReviewsRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoin_pg::AppPool;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "list" => ("GET", "/admin/access-reviews"),
        "start" => ("POST", "/admin/access-reviews"),
        "get" => ("GET", "/admin/access-reviews/{id}"),
        "decide" => ("PUT", "/admin/access-reviews/{id}/items/{itemId}"),
        "bulk" => ("PUT", "/admin/access-reviews/{id}/items"),
        "close" => ("POST", "/admin/access-reviews/{id}/close"),
        _ => panic!("unknown F01 access-reviews action {action}"),
    }
}

const C1: i64 = 940001; // open, global
const C2: i64 = 940002; // closed, scoped to the target's domain
const C3: i64 = 940003; // open, global, revoke decisions
const C4: i64 = 940004; // open, scoped to the other domain
const C5: i64 = 940005; // open, one item whose user is gone
const C6: i64 = 940006; // open, no items
const ORPHAN: i64 = 999999991;

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
async fn snapshot(c: &tokio_postgres::Client) -> Result<Value, BoxError> {
    Ok(json!({

    "campaigns":rows(c,"SELECT to_jsonb(c)::text FROM access_review_campaigns c ORDER BY id").await?,
    "items":rows(c,"SELECT to_jsonb(i)::text FROM access_review_items i ORDER BY id").await?,
    "assignments":rows(c,"SELECT to_jsonb(a)::text FROM admin_role_assignments a JOIN admin_role_groups g ON g.id=a.role_group_id WHERE g.name LIKE 'admin4-%' ORDER BY a.id").await?,
    }))
}
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The adapter's default 1 s pool and 2 s statement waits turn into a Go forward
/// on a loaded host; only the deadlines are widened, never an assertion.
fn loaded_host_exec(dsn: &str) -> Result<AppPool, BoxError> {
    let patient = std::time::Duration::from_secs(30);
    Ok(setjoin_pg::AppPool::from_dsn_with(
        dsn,
        4,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map_err(|e| e.0)?)
}

fn refusal(action: &str, label: &str, path: &str, index: usize) -> Option<Value> {
    let bad = |message| check::problem(400, path, message);
    let problem = |status, code, detail| admin::reducer(status, path, code, detail);
    Some(match (action, label) {
        (_, "denied") => check::problem(403, "", "Forbidden"),
        ("start", "invalid" | "empty" | "typed" | "folded") => bad("name required"),
        (_, "invalid" | "bad-item") => bad("invalid id"),
        ("get", "foreign" | "missing") => check::problem(404, path, "no such campaign"),
        ("decide" | "bulk" | "close", "foreign") => problem(403, "BZ061", "campaign out of scope"),
        (_, "foreign-item") => problem(403, "BZ061", "item out of scope"),
        (_, "missing") => problem(404, "BZ060", "no such campaign"),
        (_, "missing-item" | "wrong-campaign") => problem(404, "BZ060", "no such item"),
        ("decide", "self") => problem(
            403,
            "BZ069",
            "cannot review your own access (separation of duties)",
        ),
        ("decide", "sso-revoke") => problem(
            409,
            "BZ063",
            "revoke won't persist — remove the IdP group mapping in Auth settings",
        ),
        ("decide", "bad-json" | "bad-decision" | "typed-note" | "folded") => {
            bad("decision must be keep or revoke")
        }
        ("bulk", "empty" | "bad-decision" | "null-element" | "bad-json") => {
            bad("itemIds + keep/revoke required")
        }
        ("decide" | "bulk" | "close", "closed") => problem(409, "BZ062", "campaign is closed"),
        ("close", "repeat") if index == 1 => problem(409, "BZ062", "campaign is closed"),
        _ => return None,
    })
}

fn pg_text(at: &Value) -> Value {
    if let Some(s) = at.as_str() {
        json!(s.trim_end_matches(":00").replace('T', " "))
    } else {
        Value::Null
    }
}

async fn listing(
    c: &tokio_postgres::Client,
    state: &Value,
    campaign: Option<i64>,
    scope: Option<i64>,
    actor: i64,
) -> Result<Value, BoxError> {
    let mut results = vec![];
    let mut records = vec![];
    let mut campaigns = state["campaigns"]
        .as_array()
        .ok_or("campaigns")?
        .iter()
        .collect::<Vec<_>>();
    campaigns.sort_by_key(|r| std::cmp::Reverse((r["status"] == "open", r["created_at"].as_str())));
    let users = c
        .query("SELECT id,email FROM users", &[])
        .await?
        .into_iter()
        .map(|r| (r.get::<_, i64>(0), r.get::<_, String>(1)))
        .collect::<std::collections::BTreeMap<_, _>>();
    let names = c
        .query("SELECT id,name FROM admin_role_groups", &[])
        .await?
        .into_iter()
        .map(|r| (r.get::<_, i64>(0), r.get::<_, String>(1)))
        .collect::<std::collections::BTreeMap<_, _>>();
    let email = |key: &Value| {
        key.as_i64()
            .and_then(|id| users.get(&id))
            .map(String::as_str)
            .unwrap_or("")
    };
    for row in campaigns {
        if campaign.is_some_and(|id| id != row["id"])
            || scope.is_some_and(|id| id != row["domain_scope"])
        {
            continue;
        }
        let mut items = state["items"]
            .as_array()
            .ok_or("review items")?
            .iter()
            .filter(|i| i["campaign_id"] == row["id"])
            .collect::<Vec<_>>();
        let reviewed = items
            .iter()
            .filter(|i| i["decision"] != "undecided")
            .count();
        let mut summary = json!({"id":row["id"],"name":row["name"],"status":row["status"],
           "reviewed":reviewed,"total":items.len(),"createdBy":email(&row["created_by"]),"createdAt":pg_text(&row["created_at"])});
        if row["status"] == "closed" {
            summary["closedBy"] = json!(email(&row["closed_by"]));
            summary["closedAt"] = pg_text(&row["closed_at"]);
        }
        results.push(summary);
        if campaign.is_none() {
            continue;
        }
        items.sort_by_key(|i| {
            (
                i["decision"] != "undecided",
                email(&i["user_id"]),
                i["id"].as_i64(),
            )
        });
        for item in items {
            let mut it = json!({"id":item["id"],"userEmail":email(&item["user_id"]),"roleName":names.get(&item["role_group_id"].as_i64().ok_or("role")?).ok_or("missing role name")?,
                "scope":item["domain_override"],"grantedAt":pg_text(&item["granted_at"]),"isSso":item["is_sso"],"isSelf":item["user_id"]==actor,
                "decision":item["decision"],"appliedAt":pg_text(&item["applied_at"])});
            if !item["granted_by"].is_null() {
                it["grantedBy"] = json!(email(&item["granted_by"]));
            }
            records.push(it)
        }
    }
    if campaign.is_some() {
        Ok(json!({"campaign":results.pop().ok_or("missing campaign")?,"items":records}))
    } else {
        Ok(json!(results))
    }
}

async fn decide(
    expected: &mut Value,
    after: &Value,
    window: &admin::Window<'_>,
    actor: i64,
    item: i64,
    input: &Value,
    bulk: bool,
) -> Result<(), BoxError> {
    let row = check::row_mut(&mut expected["items"], "id", &json!(item))?;
    let changed = after["items"]
        .as_array()
        .ok_or("items")?
        .iter()
        .find(|r| r["id"] == item)
        .ok_or("lost item")?;
    row["decision"] = input["decision"].clone();
    row["decided_by"] = json!(actor);
    row["decided_at"] = window.timestamp(&changed["decided_at"]).await?;
    if !bulk {
        row["note"] = input["note"].clone();
    }
    Ok(())
}
pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("admin4-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    // Leftovers of an interrupted run would collide with the fixed ids.
    owner
        .execute(
            "DELETE FROM access_review_campaigns WHERE id BETWEEN 940001 AND 940099",
            &[],
        )
        .await?;
    let a = fixture::account(&owner, "admin4-admin").await?;
    let b = fixture::account(&owner, "admin4-other").await?;
    let t = fixture::account(&owner, "admin4-target").await?;
    let s = fixture::account(&owner, "admin4-sso").await?;
    // Grant shapes: global admin, scoped to the other domain, or no permission.
    let scoped = matches!(label, "foreign" | "foreign-item" | "scoped" | "scoped-skip");
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec!["users.read"], None),
        _ if scoped => (vec!["roles.manage"], Some(b.domain)),
        _ => (vec!["roles.manage"], None),
    };
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",
            &[&format!("admin4-{}", a.user), &permissions, &scope],
        )
        .await?
        .get(0);
    let reviewed_role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions) VALUES($1,'{users.read}') RETURNING id",
            &[&format!("admin4-reviewed-{}", a.user)],
        )
        .await?
        .get(0);
    let mut assignment = std::collections::BTreeMap::new();
    for (name, user, role_id, by, at) in [
        ("admin", a.user, role, Some(a.user), "2026-10-01T10:00:00Z"),
        (
            "target",
            t.user,
            reviewed_role,
            Some(a.user),
            "2026-10-01T10:00:01.5Z",
        ),
        ("sso", s.user, reviewed_role, None, "2026-10-01T10:00:02Z"),
    ] {
        let id: i64 = owner
            .query_one(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,granted_at) VALUES($1,$2,$3,$4::text::timestamptz) RETURNING id",
                &[&user, &role_id, &by, &at],
            )
            .await?
            .get(0);
        assignment.insert(name, id);
    }
    // Campaigns and items with fixed ids and times.
    for (id, name, status, scope, by, created, closed_by, closed_at) in [
        (
            C1,
            "admin4-q1",
            "open",
            None,
            a.user,
            "2026-10-01T12:00:00Z",
            None,
            None,
        ),
        (
            C2,
            "admin4-closed",
            "closed",
            Some(t.domain),
            b.user,
            "2026-10-01T12:00:01.25Z",
            Some(a.user),
            Some("2026-10-01T12:30:00Z"),
        ),
        (
            C3,
            "admin4-revokes",
            "open",
            None,
            a.user,
            "2026-10-01T12:00:02Z",
            None,
            None,
        ),
        (
            C4,
            "admin4-scoped",
            "open",
            Some(b.domain),
            b.user,
            "2026-10-01T12:00:03Z",
            None,
            None,
        ),
        (
            C5,
            "admin4-orphan",
            "open",
            None,
            a.user,
            "2026-10-01T12:00:04Z",
            None,
            None,
        ),
        (
            C6,
            "admin4-empty <&>",
            "open",
            None,
            a.user,
            "2026-10-01T12:00:05Z",
            None,
            None,
        ),
    ] {
        owner
            .execute(
                "INSERT INTO access_review_campaigns(id,name,status,domain_scope,created_by,created_at,closed_by,closed_at) OVERRIDING SYSTEM VALUE VALUES($1,$2,$3,$4,$5,$6::text::timestamptz,$7,$8::text::timestamptz)",
                &[&id, &name, &status, &scope, &by, &created, &closed_by, &closed_at],
            )
            .await?;
    }
    let (aa, at, asso) = (assignment["admin"], assignment["target"], assignment["sso"]);
    for (id, campaign, asg, user, role_id, by, sso, decision, applied, note) in [
        (
            950001_i64,
            C1,
            Some(at),
            t.user,
            reviewed_role,
            Some(a.user),
            false,
            "undecided",
            None,
            None,
        ),
        (
            950002,
            C1,
            Some(asso),
            s.user,
            reviewed_role,
            None,
            true,
            "undecided",
            None,
            None,
        ),
        (
            950003,
            C1,
            Some(aa),
            a.user,
            role,
            Some(a.user),
            false,
            "keep",
            None,
            Some("mine <&>"),
        ),
        (
            950006,
            C3,
            Some(at),
            t.user,
            reviewed_role,
            Some(a.user),
            false,
            "revoke",
            None,
            None,
        ),
        (
            950007,
            C3,
            Some(asso),
            s.user,
            reviewed_role,
            None,
            true,
            "revoke",
            None,
            None,
        ),
        (
            950008,
            C3,
            Some(aa),
            a.user,
            role,
            Some(a.user),
            false,
            "keep",
            None,
            None,
        ),
        (
            950009,
            C2,
            Some(at),
            t.user,
            reviewed_role,
            Some(a.user),
            false,
            "keep",
            None,
            None,
        ),
        // Go orders items by email only: two items of one user would tie in the get body.
        (
            950011,
            C2,
            None,
            if action == "get" && label == "closed" {
                s.user
            } else {
                t.user
            },
            reviewed_role,
            Some(a.user),
            false,
            "revoke",
            Some("2026-10-01T12:30:00Z"),
            Some("done"),
        ),
        (
            950010,
            C4,
            Some(at),
            t.user,
            reviewed_role,
            Some(a.user),
            false,
            "revoke",
            None,
            None,
        ),
        (
            950013,
            C5,
            None,
            ORPHAN,
            reviewed_role,
            None,
            true,
            "undecided",
            None,
            None,
        ),
    ] {
        owner
            .execute(
                "INSERT INTO access_review_items(id,campaign_id,assignment_id,user_id,role_group_id,granted_by,granted_at,is_sso,decision,decided_by,decided_at,applied_at,note) OVERRIDING SYSTEM VALUE VALUES($1,$2,$3,$4,$5,$6,'2026-10-01T10:00:00Z'::timestamptz,$7,$8,CASE WHEN $8<>'undecided' THEN $9::bigint END,CASE WHEN $8<>'undecided' THEN '2026-10-01T12:10:00Z'::timestamptz END,$10::text::timestamptz,$11)",
                &[&id, &campaign, &asg, &user, &role_id, &by, &sso, &decision, &a.user, &applied, &note],
            )
            .await?;
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F01'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();

    let result = async {
        let exec = loaded_host_exec(db.app.as_deref().unwrap_or(&db.dsn))?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(
            db.worker_dsn(),
            4,
            setjoin_pg::Timeouts {
                pool_wait: std::time::Duration::from_secs(30),
                create: std::time::Duration::from_secs(30),
                statement: std::time::Duration::from_secs(30),
            },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let adapter = AdminAccessReviewsRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker)),
            exec,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
        };

        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let (method, pattern) = route(action);
        // Request shape per case; mutators repeat the committed request once first.
        let campaign_part = match (action, label) {
            (_, "invalid") => "bad".to_string(),
            (_, "missing") => "99999999".to_string(),
            (_, "closed") => C2.to_string(),
            ("get", "empty") => C6.to_string(),
            ("get", "orphan") => C5.to_string(),
            ("close", "success" | "repeat") => C3.to_string(),
            ("decide" | "bulk" | "close", "foreign-item" | "scoped-skip" | "scoped") => C4.to_string(),
            ("decide", "sso-revoke" | "wrong-campaign") if label == "wrong-campaign" => C1.to_string(),
            _ => C1.to_string(),
        };
        let item_part = match label {
            "bad-item" => "bad".to_string(),
            "missing-item" => "99999999".to_string(),
            "self" => "950003".to_string(),
            "sso-revoke" | "sso-keep" => "950002".to_string(),
            "wrong-campaign" => "950006".to_string(),
            "closed" => "950009".to_string(),
            "foreign-item" => "950010".to_string(),
            _ => "950001".to_string(),
        };
        let path = pattern
            .replace("{id}", &campaign_part)
            .replace("{itemId}", &item_part);

        let same = |text: &str| text.to_string();
        let body = match (action, label) {
            ("start", l) => match l {
                "invalid" => same("{\"name\":"),
                "empty" => same("{\"name\":\"\"}"),
                "typed" => same("{\"name\":7}"),
                "folded" => same("{\"NAME\":\"admin4-folded <&>\",\"extra\":1} trailing"),
                "repeat" => same("{\"name\":\"admin4-again\"}"),
                _ => same("{\"name\":\"admin4-new\"}"),
            },
            ("decide", l) => match l {
                "bad-json" => same("{\"decision\":"),
                "bad-decision" => same("{\"decision\":\"maybe\"}"),
                "typed-note" => same("{\"decision\":\"keep\",\"note\":5}"),
                "folded" => same("{\"DECISION\":\"keep\",\"Note\":null} trailing"),
                "keep" | "sso-keep" => same("{\"decision\":\"keep\"}"),
                "success" => same("{\"decision\":\"revoke\",\"note\":\"stale <access> & more\"}"),
                _ => same("{\"decision\":\"revoke\"}"),
            },
            ("bulk", l) => match l {
                "invalid" | "bad-json" => same("{\"itemIds\":"),
                "empty" => same("{\"itemIds\":[],\"decision\":\"keep\"}"),
                "bad-decision" => same("{\"itemIds\":[950001],\"decision\":\"maybe\"}"),
                "missing-items" => same("{\"itemIds\":[99999998,99999999],\"decision\":\"keep\"}"),
                "null-element" => same("{\"itemIds\":[null,950001],\"decision\":\"keep\"}"),
                "revoke" => same("{\"itemIds\":[950001,950002,950003],\"decision\":\"revoke\"}"),
                "scoped-skip" => same("{\"itemIds\":[950010],\"decision\":\"revoke\"}"),
                _ => same("{\"itemIds\":[950001,950002,950003],\"decision\":\"keep\"}"),
            },
            _ => String::new(),
        };
        let send = |body: String| {
            let uri = format!("/api{path}");
            let token = admin_token(a.user);
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {token}"));
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };

        let campaign = campaign_part.parse::<i64>().unwrap_or(0);
        let item = item_part.parse::<i64>().unwrap_or(0);
        for index in 0..if label == "repeat" { 2 } else { 1 } {
            let mut expected = snapshot(&owner).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let reply = admin::Reply::read(send(body.clone()).await?).await?;
            let after = snapshot(&owner).await?;
            let window = window.collect().await?;
            let mut audits = vec![];
            if let Some(problem) = refusal(action, label, &path, index) {
                reply.problem(&problem)?;
                if label == "denied" {
                    audits.push(admin::denied(&path, "roles.manage"));
                }
            } else {
                match action {
                    "get" | "list" => {
                        let id = (action == "get").then_some(campaign);
                        reply.expect(200, &listing(&owner, &expected, id, scope, a.user).await?)?;
                    }
                    "start" => {
                        let input: Value = serde_json::from_str(&body)?;
                        let previous = expected["campaigns"].as_array_mut().ok_or("campaigns")?;
                        let row = after["campaigns"]
                            .as_array()
                            .ok_or("new campaign")?
                            .iter()
                            .find(|r| !previous.iter().any(|p| p["id"] == r["id"]))
                            .ok_or("campaign was not created")?;
                        let id = row["id"].as_i64().filter(|n| *n > 0).ok_or("campaign id")?;
                        let created = window.timestamp(&row["created_at"]).await?;
                        previous.push(json!({"id":id,"name":input["name"],"created_by":a.user,"created_at":created,"domain_scope":scope,"status":"open","closed_at":null,"closed_by":null}));
                        previous.sort_by_key(|r| r["id"].as_i64());
                        reply.expect(201, &json!({"id":id}))?;
                        let assignments = expected["assignments"]
                            .as_array()
                            .ok_or("assignments")?
                            .clone();
                        let items = expected["items"].as_array_mut().ok_or("items")?;
                        let mut count = 0;
                        if !scoped {
                            for assignment in &assignments {
                                let found = after["items"]
                                    .as_array()
                                    .ok_or("items")?
                                    .iter()
                                    .find(|i| {
                                        i["campaign_id"] == id && i["assignment_id"] == assignment["id"]
                                    })
                                    .ok_or("missing review assignment")?;
                                let item_id = found["id"]
                                    .as_i64()
                                    .filter(|v| *v > 0)
                                    .ok_or("review item id")?;
                                let mut new = json!({"id":item_id,"campaign_id":id,"assignment_id":assignment["id"],
                              "is_sso":assignment["granted_by"].is_null(),"decision":"undecided","decided_by":null,
                              "decided_at":null,"applied_at":null,"note":null});
                                for k in [
                                    "user_id",
                                    "role_group_id",
                                    "domain_override",
                                    "granted_by",
                                    "granted_at",
                                    "eligible",
                                    "activated_until",
                                ] {
                                    new[k] = assignment[k].clone();
                                }
                                items.push(new);
                                count += 1;
                            }
                            items.sort_by_key(|r| r["id"].as_i64());
                        }
                        let mut rec =
                            admin::audit(a.user, "access_review_start", "access_review_campaign", id);
                        rec["after_state"] =
                            json!({"domain_scope":scope,"item_count":count,"name":input["name"]});
                        rec["notes"] = input["name"].clone();
                        audits.push(rec);
                    }
                    "decide" => {
                        let input: Value = serde_json::from_str(&body)?;
                        decide(&mut expected, &after, &window, a.user, item, &input, false).await?;
                        reply.expect(204, &Value::Null)?;
                        let mut rec =
                            admin::audit(a.user, "access_review_decide", "access_review_item", item);
                        rec["after_state"] =
                            json!({"campaign_id":campaign,"decision":input["decision"]});
                        audits.push(rec);
                    }
                    "bulk" => {
                        let input: Value = serde_json::from_str(&body)?;
                        let mut applied = 0;
                        let ids = input["itemIds"].as_array().ok_or("item ids")?;
                        for id in ids {
                            if id == 950001 || (id == 950002 && input["decision"] == "keep") {
                                decide(
                                    &mut expected,
                                    &after,
                                    &window,
                                    a.user,
                                    id.as_i64().ok_or("ID")?,
                                    &input,
                                    true,
                                )
                                .await?;
                                applied += 1;
                            }
                        }
                        let mut counts = json!({"applied":applied,"skipped":ids.len()-applied});
                        reply.expect(200, &counts)?;
                        counts["decision"] = input["decision"].clone();
                        let mut rec = admin::audit(
                            a.user,
                            "access_review_decide_bulk",
                            "access_review_campaign",
                            campaign,
                        );
                        rec["after_state"] = counts;
                        audits.push(rec);
                    }
                    "close" => {
                        reply.expect(204, &Value::Null)?;
                        let changed = after["campaigns"]
                            .as_array()
                            .ok_or("campaigns")?
                            .iter()
                            .find(|r| r["id"] == campaign)
                            .ok_or("lost campaign")?;
                        let now = window.timestamp(&changed["closed_at"]).await?;
                        let row = check::row_mut(&mut expected["campaigns"], "id", &json!(campaign))?;
                        row["closed_by"] = json!(a.user);
                        row["closed_at"] = now.clone();
                        row["status"] = json!("closed");
                        if campaign == C3 {
                            let id = assignment["target"];
                            let entries = expected["assignments"]
                                .as_array_mut()
                                .ok_or("assignments")?;
                            let at = entries
                                .iter()
                                .position(|r| r["id"] == id)
                                .ok_or("missing grant")?;
                            let removed = entries.remove(at);
                            for row in expected["items"].as_array_mut().ok_or("items")? {
                                if row["assignment_id"] == id {
                                    row["assignment_id"] = Value::Null;
                                }
                                if row["id"] == 950006 {
                                    row["applied_at"] = now.clone();
                                }
                            }
                            let mut rec = admin::audit(
                                a.user,
                                "access_review_revoke",
                                "admin_role_assignment",
                                id,
                            );
                            rec["before_state"] = removed;
                            rec["ip"] = json!("127.0.0.1");
                            rec["notes"] = json!(format!("access review #{campaign} item #950006"));
                            audits.push(rec);
                        }
                        let mut rec = admin::audit(
                            a.user,
                            "access_review_close",
                            "access_review_campaign",
                            campaign,
                        );
                        rec["after_state"] = json!({"status":"closed"});
                        rec["ip"] = json!("127.0.0.1");
                        audits.push(rec);
                    }
                    _ => return Err("unexpected review action".into()),
                }
            }
            check::same("access review state", &expected, &after)?;
            window.verify(&audits, &[])?;
        }

        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&text) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F01' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    owner
        .execute("DELETE FROM access_review_campaigns WHERE id BETWEEN 940001 AND 940099 OR created_by=ANY($1)", &[&vec![a.user, b.user, t.user, s.user]])
        .await?;
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=ANY($1)", &[&vec![role, reviewed_role]]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=ANY($1)",
            &[&vec![role, reviewed_role]],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_groups WHERE id=ANY($1)",
            &[&vec![role, reviewed_role]],
        )
        .await?;
    for account in [&a, &b, &t, &s] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
