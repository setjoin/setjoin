//! Named admin scopes and their memberships.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::admin_scope_sets::AdminScopeSetsRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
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
        "list" => ("GET", "/admin/scope-sets"),
        "create" => ("POST", "/admin/scope-sets"),
        "get" => ("GET", "/admin/scope-sets/{id}"),
        "update" => ("PUT", "/admin/scope-sets/{id}"),
        "delete" => ("DELETE", "/admin/scope-sets/{id}"),
        "member-add" => ("POST", "/admin/scope-sets/{id}/members"),
        "member-remove" => (
            "DELETE",
            "/admin/scope-sets/{id}/members/{memberType}/{memberId}",
        ),
        _ => panic!("unknown F01 scope-sets action {action}"),
    }
}

const ALPHA: i64 = 930001;
const BETA: i64 = 930002;
const USED: i64 = 930003;
const QUOTED: i64 = 930004;
const DEPT: i64 = 910001;
const DEPT2: i64 = 910002;
const GROUP: i64 = 920001;
const DYNAMIC: i64 = 920002;
const PLAIN: i64 = 920003;
const ORPHAN: i64 = 999999991;
const QUOTED_NAME: &str = "admin3-\"q\"\\é\u{200b}\t<&>";

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
async fn snapshot(c: &tokio_postgres::Client) -> Result<Value, BoxError> {
    Ok(json!({
        "sets": rows(c, "SELECT jsonb_build_object('id',id,'name',name,'domain_id',domain_id,'description',description,'created_by',created_by,'created_at',created_at::text,'updated_at',updated_at::text)::text FROM admin_scope_sets WHERE name LIKE 'admin3-%' OR id BETWEEN 930001 AND 930009 ORDER BY id").await?,

    "members": rows(c, "SELECT jsonb_build_object('set_id',set_id,'member_type',member_type,'member_id',member_id,'added_by',added_by,'added_at',added_at::text)::text FROM admin_scope_set_members ORDER BY set_id,member_type,member_id").await?,
    "grants":rows(c,"SELECT to_jsonb(a)::text FROM admin_role_assignments a ORDER BY id").await?,
    }))
}

/// Cases share fixed fixture keys and global windows (audit id, receipts), so they run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn set_view(row: &Value) -> Value {
    let mut doc = json!({"id":row["id"],"name":row["name"],"description":row["description"].as_str().unwrap_or(""),
        "createdAt":row["created_at"],"updatedAt":row["updated_at"]});
    for (field, column) in [("domainId", "domain_id"), ("createdBy", "created_by")] {
        if !row[column].is_null() {
            doc[field] = row[column].clone();
        }
    }
    doc
}
fn member_view(row: &Value, email: &str) -> Value {
    let mut doc = json!({"memberType":row["member_type"],"memberId":row["member_id"],"addedAt":row["added_at"]});
    if !row["added_by"].is_null() {
        doc["addedBy"] = row["added_by"].clone();
    }
    if row["member_id"] != ORPHAN {
        doc["label"] = json!(match row["member_type"].as_str() {
            Some("ou") => "admin3-dept",
            Some("group") => "admin3-group",
            _ => email,
        });
    }
    doc
}
fn refusal(action: &str, case: &str, path: &str, input: &Value) -> Option<Value> {
    let bad = |detail| check::problem(400, path, detail);
    let missing = |detail| check::problem(404, path, detail);
    let conflict = |detail: &str| admin::typed(409, path, "conflict", "Conflict", detail);
    Some(match (action, case) {
        ("list", "foreign") => return None,
        (_, "denied") => check::problem(403, "", "Forbidden"),
        (_, "reason") => check::problem(400, "", "reason_required"),
        ("create", "foreign") => check::problem(
            403,
            path,
            "scope set domain is outside your administrative scope",
        ),
        ("create", "invalid") | (_, "folded" | "bad-json" | "typed") => bad("invalid JSON"),
        ("create", "empty") => bad("name is required"),
        ("create", "bad-domain") => bad("domain not found"),
        ("create", "dup" | "dup-global" | "dup-quoted" | "repeat") => conflict(&format!(
            "a set named {} already exists in this domain",
            input["name"]
        )),
        ("update", "dup") => conflict("a set with that name already exists in this domain"),
        ("update", "empty-name") => bad("name must not be empty"),
        ("delete", "in-use") => {
            conflict("1 admin grant(s) are scoped to this set; reassign them first")
        }
        ("member-add", "required" | "zero") => bad("memberType and memberId are required"),
        ("member-add", "bad-type") => bad("memberType must be ou, group, or user"),
        ("member-add", "group-missing") => missing("group not found"),
        ("member-add", "group-dynamic") => {
            bad("dynamic groups cannot be used as admin scope members")
        }
        ("member-add", "group-plain") => bad(
            "group is not usable as admin scope (set usable_as_admin_scope or provision via SCIM)",
        ),
        ("member-remove", "bad-type") => bad("invalid memberType"),
        ("member-remove", "bad-member") => bad("invalid member id"),
        ("member-remove", "foreign" | "repeat" | "missing") => missing("member not found"),
        ("delete", "repeat")
        | (_, "missing" | "missing-set" | "foreign" | "foreign-ou" | "foreign-group") => {
            missing("scope set not found")
        }
        (_, "invalid") => bad("invalid scope set id"),
        _ => return None,
    })
}
fn record(user: i64, action: &str, id: i64, state: Value) -> Value {
    let mut row = admin::audit(user, action, "admin_scope_set", id);
    row["after_state"] = state;
    row["ip"] = json!("127.0.0.1");
    row["notes"] = json!("");
    row
}
pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, label).await
}

async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("admin3-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "admin3-admin").await?;
    let b = fixture::account(&owner, "admin3-other").await?;
    let t = fixture::account(&owner, "admin3-target").await?;
    let g1 = fixture::account(&owner, "admin3-group").await?;
    let g2 = fixture::account(&owner, "admin3-dynamic").await?;
    let g3 = fixture::account(&owner, "admin3-plain").await?;
    // Grant shapes: global admin, scoped to the other domain, or no permission.
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec!["users.read"], None),
        "foreign" | "foreign-user" | "foreign-ou" | "foreign-group" => {
            (vec!["scope_sets.manage"], Some(b.domain))
        }
        _ => (vec!["scope_sets.manage"], None),
    };
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",
            &[&format!("admin3-{}", a.user), &permissions, &scope],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    // A role assignment scoped to the "used" set blocks its deletion.
    let used_role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions) VALUES($1,'{users.read}') RETURNING id",
            &[&format!("admin3-used-{}", a.user)],
        )
        .await?
        .get(0);
    // Departments, distribution groups and sets, with fixed ids and times.
    for (id, name) in [(DEPT, "admin3-dept"), (DEPT2, "admin3-dept2")] {
        owner
            .execute(
                "INSERT INTO departments(id,name,path,ldap_ou) VALUES($1,$2,'/'||$2,'ou='||$2)",
                &[&id, &name],
            )
            .await?;
    }
    for (id, mailbox, dynamic, usable) in [
        (GROUP, g1.mailbox, false, true),
        (DYNAMIC, g2.mailbox, true, true),
        (PLAIN, g3.mailbox, false, false),
    ] {
        owner
            .execute(
                "INSERT INTO distribution_groups(id,mailbox_id,is_dynamic,usable_as_admin_scope) VALUES($1,$2,$3,$4)",
                &[&id, &mailbox, &dynamic, &usable],
            )
            .await?;
    }
    owner
        .execute(
            "INSERT INTO distribution_group_members(group_id,mailbox_id) VALUES($1,$2)",
            &[&GROUP, &t.mailbox],
        )
        .await?;
    for (id, name, domain, description, by, created, updated) in [
        (
            ALPHA,
            "admin3-alpha".to_string(),
            None,
            Some("Alpha <set> & co"),
            Some(a.user),
            "2026-10-01T12:00:00Z",
            "2026-10-01T12:00:00.5Z",
        ),
        (
            BETA,
            "admin3-beta".to_string(),
            Some(t.domain),
            None,
            None,
            "2026-10-01T12:00:01.25Z",
            "2026-10-01T12:00:01.25Z",
        ),
        (
            USED,
            "admin3-used".to_string(),
            None,
            Some(""),
            Some(b.user),
            "2026-10-01T12:00:02Z",
            "2026-10-01T12:00:02Z",
        ),
        (
            QUOTED,
            QUOTED_NAME.to_string(),
            None,
            None,
            None,
            "2026-10-01T12:00:03Z",
            "2026-10-01T12:00:03Z",
        ),
    ] {
        owner
            .execute(
                "INSERT INTO admin_scope_sets(id,name,domain_id,description,created_by,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6::text::timestamptz,$7::text::timestamptz)",
                &[&id, &name, &domain, &description, &by, &created, &updated],
            )
            .await?;
    }
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,scope_type,scope_id) VALUES($1,$2,$1,'set',$3)",
            &[&t.user, &used_role, &USED],
        )
        .await?;
    for (ty, id, by, at) in [
        ("ou", DEPT, Some(a.user), "2026-10-01T13:00:00Z"),
        ("group", GROUP, None, "2026-10-01T13:00:01.5Z"),
        ("user", t.user, Some(a.user), "2026-10-01T13:00:02Z"),
        ("user", ORPHAN, None, "2026-10-01T13:00:03Z"),
    ] {
        owner
            .execute(
                "INSERT INTO admin_scope_set_members(set_id,member_type,member_id,added_by,added_at) VALUES($1,$2,$3,$4,$5::text::timestamptz)",
                &[&ALPHA, &ty, &id, &by, &at],
            )
            .await?;
    }
    let policy: Vec<String> = owner
        .query_one(
            "SELECT reason_required_areas FROM audit_policy WHERE id=1",
            &[],
        )
        .await?
        .get(0);
    if label.starts_with("reason") {
        owner
            .execute(
                "UPDATE audit_policy SET reason_required_areas=array_append(reason_required_areas,'scope_sets') WHERE id=1",
                &[],
            )
            .await?;
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = crate::common::operation_receipts(&owner).await?;

    let result = async {
        let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = AdminScopeSetsRoute {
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
        let set_part = match (action, label) {
            ("get", "empty") => BETA.to_string(),
            ("get" | "update" | "delete" | "member-add" | "member-remove", "invalid") => {
                "bad".to_string()
            }
            (_, "missing" | "missing-set") => "99999999".to_string(),
            ("delete", "in-use") => USED.to_string(),
            ("delete", _) => BETA.to_string(),
            ("member-add", _) => BETA.to_string(),
            _ => ALPHA.to_string(),
        };
        let (member_type, member_part) = match (action, label) {
            ("member-remove", "bad-type") => ("team".to_string(), t.user.to_string()),
            ("member-remove", "bad-member") => ("user".to_string(), "bad".to_string()),
            ("member-remove", "missing") => ("user".to_string(), "424242".to_string()),
            ("member-remove", "ou") => ("ou".to_string(), DEPT.to_string()),
            ("member-remove", "group") => ("group".to_string(), GROUP.to_string()),
            ("member-remove", "orphan") => ("user".to_string(), ORPHAN.to_string()),
            _ => ("user".to_string(), t.user.to_string()),
        };
        let path = pattern
            .replace("{id}", &set_part)
            .replace("{memberType}", &member_type)
            .replace("{memberId}", &member_part);

        let same = |text: &str| text.to_owned();
        let header_reason = label == "reasoned";
        let body = match (action, label) {
            ("create", l) => match l {
                "invalid" => same("{\"name\":"),
                "empty" => same("{\"name\":\"\"}"),

                "dup" => json!({"name":"admin3-beta","domainId":t.domain}).to_string(),
                "dup-quoted" => json!({"name":QUOTED_NAME}).to_string(),
                "dup-global" => same("{\"name\":\"admin3-alpha\"}"),
                "bad-domain" => same("{\"name\":\"admin3-fk\",\"domainId\":99999999}"),
                "folded" => {
                    same("{\"NAME\":\"admin3-folded\",\"DESCRIPTION\":null,\"domainid\":null} trailing")
                }

                "reasoned" => json!({"name":"admin3-reasoned"}).to_string(),
                "reason" => same("{\"name\":\"admin3-unreasoned\"}"),
                _ => json!({"name":"admin3-new","domainId":t.domain,"description":"made <here> & now"})
                    .to_string(),
            },
            ("update", l) => match l {
                "invalid" | "bad-json" => same("{\"name\":"),
                "dup" => same("{\"name\":\"admin3-used\"}"),
                "empty" => same("{}"),
                "empty-name" => same("{\"name\":\"\"}"),
                "partial" => same("{\"description\":\"\"}"),
                "typed" => same("{\"name\":7}"),
                "folded" => same("{\"NAME\":\"admin3-folded\",\"Description\":null} trailing"),
                _ => same("{\"name\":\"admin3-renamed\",\"description\":\"new <desc> & more\"}"),
            },
            ("member-add", l) => match l {
                "invalid" | "bad-json" => same("{\"memberType\":"),
                "required" => same("{}"),
                "zero" => same("{\"memberType\":\"user\",\"memberId\":0}"),
                "bad-type" => same("{\"memberType\":\"team\",\"memberId\":5}"),
                "ou" | "foreign-ou" => same(&format!("{{\"memberType\":\"ou\",\"memberId\":{DEPT2}}}")),
                "group" | "foreign-group" => same(&format!(
                    "{{\"memberType\":\"group\",\"memberId\":{GROUP}}}"
                )),
                "group-missing" => same("{\"memberType\":\"group\",\"memberId\":99999999}"),
                "group-dynamic" => same(&format!(
                    "{{\"memberType\":\"group\",\"memberId\":{DYNAMIC}}}"
                )),
                "group-plain" => same(&format!(
                    "{{\"memberType\":\"group\",\"memberId\":{PLAIN}}}"
                )),
                "folded" => json!({"MEMBERTYPE":"user","memberid":t.user}).to_string() + " trailing",
                _ => json!({"memberType":"user","memberId":t.user}).to_string(),
            },
            _ => String::new(),
        };
        let send = |body: String| {
            let uri = format!("/api{path}");
            let token = admin_token(a.user);
            async move {
                let mut request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {token}"));
                if header_reason {
                    request = request.header("x-audit-reason", "requested grant");
                }
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };

        let input: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let set = set_part.parse::<i64>().unwrap_or(0);
        for attempt in 0..if label == "repeat" { 2 } else { 1 } {
            let case = if attempt == 0 && label == "repeat" {
                "success"
            } else {
                label
            };
            let mut expected = snapshot(&owner).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let reply = admin::Reply::read(send(body.clone()).await?).await?;
            let after = snapshot(&owner).await?;
            let window = window.collect().await?;
            let mut audits = vec![];
            if let Some(problem) = refusal(action, case, &path, &input) {
                reply.problem(&problem)?;
                if case == "denied" {
                    audits.push(admin::denied(&path, "scope_sets.manage"));
                }
                if case == "reason" {
                    let mut row = admin::audit(a.user, "sensitive_action.reason_missing", "", 0);
                    row["target_id"] = Value::Null;
                    row["notes"] = json!("scope_sets.manage");
                    row["ip"] = json!("127.0.0.1");
                    audits.push(row);
                }
            } else {
                match action {
                    "list" => {
                        // The database collation determines where the leading quote sorts.
                        let ids = vec![ALPHA, BETA, QUOTED, USED];
                        let ordered = owner
                            .query(
                                "SELECT id FROM admin_scope_sets WHERE id = ANY($1) ORDER BY name",
                                &[&ids],
                            )
                            .await?;
                        if ordered.len() != ids.len() {
                            return Err("missing scope set fixture".into());
                        }
                        let mut sets = vec![];
                        for fixture in ordered {
                            let id: i64 = fixture.try_get(0)?;
                            let row = check::row_mut(&mut expected["sets"], "id", &json!(id))?;
                            if scope.is_none_or(|domain| row["domain_id"] == domain) {
                                sets.push(set_view(row));
                            }
                        }
                        reply.expect(200, &json!(sets))?;
                    }
                    "get" => {
                        let email: String = owner
                            .query_one("SELECT email FROM users WHERE id=$1", &[&t.user])
                            .await?
                            .get(0);
                        let group = set_view(check::row_mut(&mut expected["sets"], "id", &json!(set))?);
                        let members = expected["members"]
                            .as_array()
                            .ok_or("members")?
                            .iter()
                            .filter(|r| r["set_id"] == set)
                            .map(|r| member_view(r, &email))
                            .collect::<Vec<_>>();
                        reply.expect(200, &json!({"members":members,"set":group}))?;
                    }
                    "create" => {
                        let row = after["sets"]
                            .as_array()
                            .ok_or("sets")?
                            .iter()
                            .find(|r| r["name"] == input["name"] && r["created_by"] == a.user)
                            .ok_or("missing created scope")?;
                        let id = row["id"]
                            .as_i64()
                            .filter(|v| *v > 0)
                            .ok_or("new scope ID")?;
                        reply.expect(201, &json!({"id":id}))?;
                        let at = window.timestamp(&row["created_at"]).await?;
                        let values = expected["sets"].as_array_mut().ok_or("sets")?;
                        values.push(json!({"id":id,"name":input["name"],"domain_id":input["domainId"],"created_by":a.user,
                        "description":input["description"].as_str().unwrap_or(""),"created_at":at,"updated_at":at}));
                        values.sort_by_key(|r| r["id"].as_i64());
                        audits.push(record(
                            a.user,
                            "scope_set_create",
                            id,
                            json!({"name":input["name"],"domainId":input["domainId"]}),
                        ));
                    }
                    "update" => {
                        reply.empty(204)?;
                        let changed = after["sets"]
                            .as_array()
                            .ok_or("sets")?
                            .iter()
                            .find(|r| r["id"] == set)
                            .ok_or("scope disappeared")?;
                        let row = check::row_mut(&mut expected["sets"], "id", &json!(set))?;
                        for key in ["name", "description"] {
                            if let Some(v) = input.get(key) {
                                row[key] = v.clone();
                            }
                        }
                        row["updated_at"] = window.timestamp(&changed["updated_at"]).await?;
                        expected["sets"]
                            .as_array_mut()
                            .ok_or("sets")?
                            .sort_by_key(|r| r["id"].as_i64());
                        audits.push(record(
                            a.user,
                            "scope_set_update",
                            set,
                            json!({"id":set,"name":input["name"],"description":input["description"]}),
                        ));
                    }
                    "delete" => {
                        reply.empty(204)?;
                        expected["sets"]
                            .as_array_mut()
                            .ok_or("sets")?
                            .retain(|r| r["id"] != set);
                        audits.push(record(a.user, "scope_set_delete", set, Value::Null));
                    }
                    "member-add" if case == "repeat" => reply.empty(200)?,
                    "member-add" => {
                        reply.empty(201)?;
                        let added = after["members"]
                            .as_array()
                            .ok_or("members")?
                            .iter()
                            .find(|r| {
                                r["set_id"] == set
                                    && r["member_type"] == input["memberType"]
                                    && r["member_id"] == input["memberId"]
                            })
                            .ok_or("missing member")?;
                        let at = window.timestamp(&added["added_at"]).await?;
                        expected["members"].as_array_mut().ok_or("members")?.push(json!({"set_id":set,"member_id":input["memberId"],"member_type":input["memberType"],"added_at":at,"added_by":a.user}));
                        audits.push(record(a.user,"scope_set_member_add",set,json!({"setId":set,"memberId":input["memberId"],"memberType":input["memberType"]})));
                    }
                    "member-remove" => {
                        reply.empty(204)?;
                        let id = member_part.parse::<i64>()?;
                        let values = expected["members"].as_array_mut().ok_or("members")?;
                        let i = values
                            .iter()
                            .position(|v| {
                                v["set_id"] == set
                                    && v["member_type"] == member_type
                                    && v["member_id"] == id
                            })
                            .ok_or("seeded member")?;
                        values.remove(i);
                        audits.push(record(
                            a.user,
                            "scope_set_member_remove",
                            set,
                            json!({"setId":set,"memberId":id,"memberType":member_type}),
                        ));
                    }
                    _ => return Err("unspecified set action".into()),
                }
            }
            check::same("scope and grant state", &expected, &after)?;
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
    owner
        .execute(
            "UPDATE audit_policy SET reason_required_areas=$1 WHERE id=1",
            &[&policy],
        )
        .await?;
    assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE scope_type='set' AND scope_id=ANY($1)",
            &[&vec![ALPHA, BETA, USED, QUOTED]],
        )
        .await?;
    owner.execute("DELETE FROM admin_scope_sets WHERE name LIKE 'admin3-%' OR id BETWEEN 930001 AND 930009", &[]).await?;
    owner
        .execute(
            "DELETE FROM distribution_group_members WHERE group_id=ANY($1)",
            &[&vec![GROUP, DYNAMIC, PLAIN]],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM distribution_groups WHERE id=ANY($1)",
            &[&vec![GROUP, DYNAMIC, PLAIN]],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM departments WHERE id=ANY($1)",
            &[&vec![DEPT, DEPT2]],
        )
        .await?;
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=ANY($1)", &[&vec![role, used_role]]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=ANY($1)",
            &[&vec![role, used_role]],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_groups WHERE id=ANY($1)",
            &[&vec![role, used_role]],
        )
        .await?;
    for account in [&a, &b, &t, &g1, &g2, &g3] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
