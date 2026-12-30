//! Role administration through live HTTP and PostgreSQL.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::admin_identity::AdminIdentityRoute;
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
        "roles" => ("GET", "/admin/roles"),
        "role" => ("GET", "/admin/roles/{id}"),
        "role-create" => ("POST", "/admin/roles"),
        "role-update" => ("PUT", "/admin/roles/{id}"),
        "role-delete" => ("DELETE", "/admin/roles/{id}"),
        "member-assign" => ("POST", "/admin/roles/{id}/members"),
        "member-remove" => ("DELETE", "/admin/roles/{id}/members/{userId}"),
        "bulk-assign" => ("POST", "/admin/roles/{id}/members:bulk"),
        "bulk-revoke" => ("DELETE", "/admin/roles/{id}/members:bulk"),
        "effective" => ("GET", "/admin/users/{id}/effective-permissions"),
        "permissions" => ("GET", "/admin/permissions"),
        _ => panic!("unknown F01 roles action {action}"),
    }
}

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
async fn snapshot(c: &tokio_postgres::Client, users: &[i64]) -> Result<Value, BoxError> {
    let list = users
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    Ok(json!({

        "roles":rows(c,"SELECT jsonb_build_object('id',id,'name',name,'description',description,'permissions',permissions,'scope',domain_scope,'builtin',is_builtin,'class',sod_class,'created',created_at::text,'updated',updated_at::text)::text FROM admin_role_groups ORDER BY id").await?,
        "assignments":rows(c,&format!("SELECT jsonb_build_object('id',id,'user',user_id,'role',role_group_id,'override',domain_override,'by',granted_by,'at',granted_at::text,'expires',expires_at::text,'scope_type',scope_type,'scope_id',scope_id,'eligible',eligible)::text FROM admin_role_assignments WHERE user_id IN ({list}) ORDER BY id")).await?,
        "jobs":rows(c,&format!("SELECT jsonb_build_object('id',id,'op',op,'role',role_id,'actor',actor_id,'user_ids',user_ids,'expires',expires_at::text,'total',total,'status',status,'processed',processed,'scope_type',scope_type,'scope_id',scope_id,'eligible',eligible)::text FROM bulk_role_jobs WHERE actor_id IN ({list}) ORDER BY id")).await?,
    }))
}
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, label).await
}

fn refusal(action: &str, label: &str, path: &str, again: bool) -> Option<Value> {
    let bad = |detail| check::problem(400, path, detail);
    let forbid = |detail| check::problem(403, path, detail);
    let missing = |detail| check::problem(404, path, detail);
    let conflict = |detail| admin::typed(409, path, "conflict", "Conflict", detail);
    Some(match (action,label){
        (_,"denied")=>check::problem(403,"","Forbidden"),
        ("roles","bad-role-row")=>check::problem(500,path,"database error"),
        ("role-create","foreign"|"scoped-wrong")=>forbid("scoped admin cannot create a role outside their domain"),
        ("role-create","invalid")|(_,"bad-json"|"folded")=>bad("invalid JSON"),
        ("role-create","empty")=>bad("role name is required"),
        (_,"bad-name")=>bad("resource name contains forbidden character"),
        (_,"no-perms")=>bad("at least one permission is required"),
        (_,"unknown-perm")=>bad("unknown permission: nope.nope"),
        ("role-create"|"role-update","not-held")=>forbid("cannot grant a permission you do not hold: domains.write"),
        (_,"not-held")=>forbid("cannot assign a role granting a permission you do not hold: domains.write"),
        (_,"dup")=>check::problem(500,path,"database error"),
        ("role-create","repeat") if again=>check::problem(500,path,"database error"),
        (_,"reason")=>check::problem(400,"","reason_required"),
        ("role"|"role-update"|"role-delete","foreign"|"missing")=>missing("role not found"),
        ("role-delete","repeat") if again=>missing("role not found"),
        ("member-remove","invalid")=>bad("invalid role id or user id"),
        ("effective","invalid")=>bad("invalid user id"),
        ("roles"|"permissions","invalid")=>check::problem(400,"","invalid URL encoding"),
        (_,"invalid")=>bad("invalid role id"),
        ("role-update","builtin")=>conflict("cannot modify a built-in role"),
        ("role-delete","builtin")=>conflict("cannot delete a built-in role"),
        ("role-update","empty")=>bad("no fields to update"),
        (_,"empty-name")=>bad("role name must not be empty"),
        (_,"scoped-global"|"scoped-move")=>forbid("scoped admin cannot move a role outside their domain"),
        (_,"sod-violation")=>conflict("SoD class violation: permissions not allowed in class 'audit': roles.manage"),
        (_,"sod-collision")=>conflict("SoD class conflict: changing this role's class would cause existing assignees to span multiple 等保 classes"),
        ("member-assign"|"effective","foreign")=>missing("user not found"),
        (_,"no-user")=>bad("userId is required"),
        (_,"scope-retired")=>bad("group/user scope is retired; use a scope-set"),
        (_,"scope-bad")=>bad("invalid scopeType"),
        (_,"scope-noid")=>bad("scopeId is required when scopeType is 'ou'"),
        (_,"scope-orphan")=>bad("scopeId requires scopeType"),
        (_,"set-missing")=>bad("scope-set not found"),
        ("member-assign","expires-bad")=>bad("invalid expiresAt: must be RFC3339"),
        (_,"protected")=>admin::reducer(403,path,"BZ065","target holds privileges beyond your own"),
        (_,"sod")=>conflict("SoD class conflict: this assignment would give the principal roles spanning multiple 等保 classes"),
        (_,"scoped-override-wrong")|("bulk-assign","foreign")=>forbid("cannot assign a role outside your domain"),
        ("member-remove","foreign"|"missing")=>missing("assignment not found"),
        ("member-remove","repeat") if again=>missing("assignment not found"),
        ("member-assign"|"bulk-assign"|"bulk-revoke","missing")=>missing("role not found"),
        (_,"empty"|"too-many")=>bad("userIds must have 1–1000 entries"),
        (_,"expires-bad"|"expires-empty")=>bad("expiresAt must be RFC3339"),
        (_,"expires-past")=>bad("expiresAt must be in the future"),
        ("bulk-revoke","foreign")=>forbid("cannot target users outside your domain"),
        _=>return None,
    })
}

fn elements(rows: &Value) -> Result<&[Value], BoxError> {
    rows.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| "expected array".into())
}

fn saved(rows: &Value, id: i64) -> Result<&Value, BoxError> {
    elements(rows)?
        .iter()
        .find(|r| r["id"] == id)
        .ok_or_else(|| format!("missing row {id}").into())
}

fn role(row: &Value, assignments: &[Value]) -> Value {
    let count = assignments
        .iter()
        .filter(|a| a["role"] == row["id"])
        .count();
    let mut result = json!({"id":row["id"],"name":row["name"],"description":row["description"],"permissions":row["permissions"],
        "isBuiltin":row["builtin"],"memberCount":count,"createdAt":row["created"],"updatedAt":row["updated"]});
    if !row["scope"].is_null() {
        result["domainScope"] = row["scope"].clone();
    }
    result
}
fn identifier(body: &Value, key: &str) -> Result<i64, BoxError> {
    body[key]
        .as_i64()
        .filter(|id| *id > 0)
        .ok_or_else(|| format!("missing positive {key}").into())
}
async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("admin2-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    cleanup_leftovers(&owner).await?;
    let a = fixture::account(&owner, "admin2-admin").await?;
    let b = fixture::account(&owner, "admin2-other").await?;
    let t = fixture::account(&owner, "admin2-target").await?;
    for (user, at) in [
        (a.user, "2026-10-01T12:00:00Z"),
        (b.user, "2026-10-01T12:00:01.5Z"),
        (t.user, "2026-10-01T12:00:02.25Z"),
    ] {
        owner
            .execute(
                "UPDATE users SET created_at=$2::text::timestamptz WHERE id=$1",
                &[&user, &at],
            )
            .await?;
    }
    // Grant shapes: global admin, scoped to the other (or the target's) domain, or none.
    // Under dengbao.sod_mode=TRUE, PolicyGate strictly refuses actors holding unclassified
    // mixed-class roles (#542), so `sod*` cases seed a clean `security`-class acting admin.
    let sod_case = label.starts_with("sod");
    let granted = if sod_case {
        vec!["roles.manage", "users.read"]
    } else {
        vec!["roles.manage", "users.read", "users.create"]
    };
    let grant_class: Option<&str> = sod_case.then_some("security");
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec![], None),
        "foreign" => (granted, Some(b.domain)),
        l if l.starts_with("scoped") => (granted, Some(t.domain)),
        _ => (granted, None),
    };
    let insert_role = |name: &'static str,
                       perms: Vec<&'static str>,
                       scope: Option<i64>,
                       class: Option<&'static str>| {
        let owner = &owner;
        async move {
            Ok::<i64, BoxError>(
                owner
                    .query_one(
                        "INSERT INTO admin_role_groups(name,description,permissions,domain_scope,sod_class) VALUES($1,'',$2,$3,$4) RETURNING id",
                        &[&name, &perms, &scope, &class],
                    )
                    .await?
                    .get(0),
            )
        }
    };
    let grant: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope,sod_class) VALUES('admin2-grant',$1,$2,$3) RETURNING id",
            &[&permissions, &scope, &grant_class],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &grant],
        )
        .await?;
    let in_domain = if label.starts_with("scoped") {
        Some(t.domain)
    } else {
        None
    };
    let target_role =
        insert_role("admin2-target-role", vec!["users.read"], in_domain, None).await?;
    let high = insert_role(
        "admin2-high",
        vec![
            "roles.manage",
            "users.read",
            "users.create",
            "domains.write",
        ],
        in_domain,
        None,
    )
    .await?;
    let sec = insert_role(
        "admin2-sec",
        vec!["users.read"],
        in_domain,
        Some("security"),
    )
    .await?;
    let sys = insert_role("admin2-sys", vec!["queue.read"], in_domain, Some("system")).await?;
    let scoped_role = insert_role(
        "admin2-domain-role",
        vec!["queue.read"],
        Some(t.domain),
        None,
    )
    .await?;
    let set: i64 = owner
        .query_one(
            "INSERT INTO admin_scope_sets(name,domain_id,created_by) VALUES('admin2-set',NULL,$1) RETURNING id",
            &[&a.user],
        )
        .await?
        .get(0);
    // Pre-existing memberships per case.
    let plain_member = (action != "member-assign" || label == "update")
        && (action != "effective" || label != "none")
        && !matches!(
            (action, label),
            ("role-create", _)
                | ("roles", _)
                | ("permissions", _)
                | ("bulk-assign", _)
                | ("bulk-revoke", _)
        );
    if plain_member {
        if action == "role" && matches!(label, "success" | "scoped" | "sso-member") {
            let grantor = (label != "sso-member").then_some(a.user);
            owner
                .execute(
                    "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,domain_override,expires_at,scope_type,scope_id) VALUES($1,$2,$3,$4,'2100-01-01T00:00:00Z','set',$5)",
                    &[&t.user, &target_role, &grantor, &in_domain, &set],
                )
                .await?;
            owner
                .execute(
                    "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
                    &[&a.user, &target_role],
                )
                .await?;
        } else {
            owner
                .execute(
                    "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$3)",
                    &[&t.user, &target_role, &a.user],
                )
                .await?;
        }
    }
    if action == "effective" && label != "none" {
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$3)",
                &[&t.user, &scoped_role, &a.user],
            )
            .await?;
    }
    if matches!(label, "protected") {
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$3)",
                &[&t.user, &high, &a.user],
            )
            .await?;
    }
    if matches!(label, "sod" | "sod-collision") {
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$3)",
                &[&t.user, &sys, &a.user],
            )
            .await?;
    }
    for mailbox in [a.mailbox, b.mailbox, t.mailbox] {
        owner
            .execute("DELETE FROM messages WHERE mailbox_id=$1", &[&mailbox])
            .await?;
        owner
            .execute("UPDATE mailboxes SET used_bytes=0 WHERE id=$1", &[&mailbox])
            .await?;
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = crate::common::operation_receipts(&owner).await?;
    // Policy and toggle state the case needs, restored in cleanup.
    if label.starts_with("sod") {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=true WHERE key='dengbao.sod_mode'",
                &[],
            )
            .await?;
    }
    if label == "reason" {
        owner
            .execute(
                "UPDATE audit_policy SET reason_required_areas='{roles,office}' WHERE id=1",
                &[],
            )
            .await?;
    }

    let result = async {
        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker =
            common::patient_worker(&db.dsn, 4)?.with_audit_keys("22".repeat(32), String::new());
        let adapter = AdminIdentityRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker)),
            exec,
            worker: Some(worker),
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
        let role_part = match label {
            "invalid" if action != "effective" => "bad".to_string(),
            "missing" if action != "effective" && action != "member-remove" => "99999999".to_string(),
            "builtin" => "1".to_string(),
            "not-held" => high.to_string(),
            "sod" => sec.to_string(),
            _ => target_role.to_string(),
        };
        let user_part = match label {
            "invalid" if matches!(action, "effective" | "member-remove") => "bad".to_string(),
            "missing" if matches!(action, "effective" | "member-remove") => "99999999".to_string(),
            "none" => b.user.to_string(),
            _ => t.user.to_string(),
        };
        let mut path = if action == "effective" {
            pattern.replace("{id}", &user_part)
        } else {
            pattern
                .replace("{id}", &role_part)
                .replace("{userId}", &user_part)
        };
        let mut query = String::new();
        let mut body = String::new();
        let users = |ids: &[i64]| ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
        match (action, label) {
            ("roles" | "permissions", "invalid") => query = "limit=abc&q=%zz&x=1;2".into(),
            ("role-create", l) => body = match l {
                "invalid" => "{\"name\":".into(),
                "empty" => json!({"name":""}).to_string(),
                "bad-name" => json!({"name":"a/b","permissions":["users.read"]}).to_string(),
                "no-perms" => json!({"name":"admin2-np","permissions":[]}).to_string(),
                "unknown-perm" => json!({"name":"admin2-up","permissions":["users.read","nope.nope"]}).to_string(),
                "not-held" => json!({"name":"admin2-nh","permissions":["users.read","domains.write"]}).to_string(),
                "dup" => json!({"name":"admin2-target-role","permissions":["users.read"]}).to_string(),
                "folded" => json!({"NAME":" admin2-folded ","Permissions":["users.read"],"description":null}).to_string() + " trailing",
                "scoped" => json!({"name":"admin2-created","description":"scoped","permissions":["users.read"],"domainScope":t.domain}).to_string(),
                "scoped-wrong" => json!({"name":"admin2-created","permissions":["users.read"],"domainScope":b.domain}).to_string(),
                _ => json!({"name":"admin2-created","description":"made <by> admin2 & co","permissions":["users.read","roles.manage"]}).to_string(),
            },
            ("role-update", l) => body = match l {
                "bad-json" => "{".into(),
                "empty" => "{}".into(),
                "empty-name" => json!({"name":""}).to_string(),
                "bad-name" => json!({"name":"x\\y"}).to_string(),
                "unknown-perm" => json!({"permissions":["nope.nope"]}).to_string(),
                "not-held" => json!({"permissions":["domains.write"]}).to_string(),
                "partial" => json!({"description":"only <this>"}).to_string(),
                "scoped-move" => json!({"domainScope":b.domain}).to_string(),
                "scoped-global" => json!({"domainScope":-1}).to_string(),
                "sod-violation" => json!({"sodClass":"audit","permissions":["users.read","roles.manage"]}).to_string(),
                "sod-collision" => json!({"sodClass":"audit"}).to_string(),
                "folded" => json!({"NAME":"admin2-folded","sodClass":null}).to_string() + " trailing",
                _ => json!({"name":"admin2-renamed","description":"new","permissions":["users.read","roles.manage"],"sodClass":""}).to_string(),
            },
            ("member-assign", l) => body = match l {
                "bad-json" => "{".into(),
                "no-user" => json!({"userId":0}).to_string(),
                "scope-retired" => json!({"userId":t.user,"scopeType":"group","scopeId":424242}).to_string(),
                "scope-bad" => json!({"userId":t.user,"scopeType":"x"}).to_string(),
                "scope-noid" => json!({"userId":t.user,"scopeType":"ou"}).to_string(),
                "scope-orphan" => json!({"userId":t.user,"scopeId":424243}).to_string(),
                "set-missing" => json!({"userId":t.user,"scopeType":"set","scopeId":99999999}).to_string(),
                "set" => json!({"userId":t.user,"scopeType":"set","scopeId":set}).to_string(),
                "expires-bad" => json!({"userId":t.user,"expiresAt":"tomorrow"}).to_string(),
                "scoped-override" => json!({"userId":t.user,"domainOverride":t.domain}).to_string(),
                "scoped-override-wrong" => json!({"userId":t.user,"domainOverride":b.domain}).to_string(),
                "folded" => json!({"USERID":t.user,"ExpiresAt":""}).to_string() + " trailing",
                "success" => json!({"userId":t.user,"expiresAt":"2100-01-01T00:00:00+02:00","eligible":true}).to_string(),
                _ => json!({"userId":t.user}).to_string(),
            },
            ("bulk-assign", l) => body = match l {
                "bad-json" => "{".into(),
                "empty" => json!({"userIds":[]}).to_string(),
                "too-many" => json!({"userIds":(1..=1001).collect::<Vec<i64>>()}).to_string(),
                "expires-bad" => json!({"userIds":[t.user],"expiresAt":"x"}).to_string(),
                "expires-empty" => json!({"userIds":[t.user],"expiresAt":""}).to_string(),
                "expires-past" => json!({"userIds":[t.user],"expiresAt":"2001-01-01T00:00:00Z"}).to_string(),
                "scope-bad" => json!({"userIds":[t.user],"scopeType":"x"}).to_string(),
                "scope-ou" => json!({"userIds":[t.user],"scopeType":"ou","scopeId":424244}).to_string(),
                "folded" => format!("{{\"USERIDS\":[{}],\"Eligible\":null}} trailing", t.user),
                _ => format!("{{\"userIds\":[{}],\"expiresAt\":\"2100-01-01T00:00:00Z\",\"eligible\":true}}", users(&[t.user, b.user, t.user])),
            },
            ("bulk-revoke", l) => body = match l {
                "bad-json" => "{".into(),
                "empty" => json!({"userIds":[]}).to_string(),
                "folded" => format!("{{\"USERIDS\":[{}]}} trailing", t.user),
                _ => format!("{{\"userIds\":[{}],\"scopeType\":\"x\",\"eligible\":true,\"expiresAt\":\"bogus\"}}", users(&[t.user, t.user, b.user])),
            },
            _ => {}
        }
        if !query.is_empty() {
            path = format!("{path}?{query}");
        }
        let reason = label != "reason";
        let send = |body: String, with_reason: bool| {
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
                if with_reason {
                    request = request.header("x-audit-reason", "role administration");
                }
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };

        let users = [a.user, t.user, b.user];
        let actor = |operation, entity, id| {
            let mut entry = admin::audit(a.user, operation, entity, id);
            entry["notes"] = json!("");
            entry["ip"] = json!("127.0.0.1");
            entry
        };
        for attempt in 0..=usize::from(label == "repeat") {
            let mut expected = snapshot(&owner, &users).await?;
            let catalog=rows(&owner,r#"SELECT jsonb_build_object('key',permission_key,'category',category,'description',description,'isSensitive',is_sensitive)::text FROM admin_permissions ORDER BY category COLLATE "C", permission_key COLLATE "C""#).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let change = (label == "bad-role-row").then_some((
                "ALTER TABLE admin_role_groups RENAME COLUMN description TO saved_description; \
                 ALTER TABLE admin_role_groups ADD COLUMN description integer DEFAULT 1",
                "ALTER TABLE admin_role_groups DROP COLUMN description; \
                 ALTER TABLE admin_role_groups RENAME COLUMN saved_description TO description",
            ));
            let response = common::with_read_fixture(&owner, change, send(body.clone(), reason)).await??;
            let reply = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let after = snapshot(&owner, &users).await?;
            let mut audits = Vec::new();
            if let Some(error) = refusal(action, label, &path, attempt > 0) {
                reply.problem(&error)?;
                match label {
                    "denied" => audits.push(admin::denied(&path, "roles.manage")),
                    "reason" => {
                        let mut rec = actor("sensitive_action.reason_missing", "", 0);
                        rec["target_id"] = Value::Null;
                        rec["notes"] = json!("roles.manage");
                        audits.push(rec);
                    }
                    "protected" => {
                        let mut rec = actor("admin_protection.denied", "user", t.user);
                        rec["after_state"] =
                            json!({"actor_id":a.user,"code":"BZ065","target_id":t.user});
                        audits.push(rec);
                    }
                    _ => {}
                }
            } else {
                let request = if body.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&body)?
                };
                match action {
                    "permissions" => {
                        if catalog.is_empty() {
                            return Err("no permissions seeded".into());
                        }
                        reply.expect(200, &json!(catalog))?;
                    }
                    "roles" => {
                        let grants = elements(&expected["assignments"])?;
                        let mut roles = elements(&expected["roles"])?
                            .iter()
                            .filter(|row| scope.is_none_or(|id| row["scope"] == id))
                            .map(|row| role(row, grants))
                            .collect::<Vec<_>>();
                        roles.sort_by(|x, y| {
                            y["isBuiltin"]
                                .as_bool()
                                .cmp(&x["isBuiltin"].as_bool())
                                .then_with(|| x["name"].as_str().cmp(&y["name"].as_str()))
                        });
                        reply.expect(200, &json!(roles))?;
                    }
                    "role" => {
                        let grants = elements(&expected["assignments"])?;
                        let info = role(saved(&expected["roles"], target_role)?, grants);
                        let mut members = Vec::new();
                        for (user, name, manageable) in [
                            (a.user, "admin2-admin", scope.is_none()),
                            (t.user, "admin2-target", true),
                        ] {
                            let email: String = owner
                                .query_one("SELECT email FROM users WHERE id=$1", &[&user])
                                .await?
                                .get(0);
                            let grant = grants
                                .iter()
                                .find(|r| r["role"] == target_role && r["user"] == user)
                                .ok_or("seeded member")?;
                            let mut member = json!({"userId":user,"userEmail":email,"displayName":name,"grantedBy":a.user,"grantedAt":grant["at"],"manageable":manageable});
                            if user == t.user {
                                if label == "sso-member" {
                                    member["grantedBy"] = Value::Null;
                                }
                                member["expiresAt"] = json!("2100-01-01 00:00:00+00");
                                member["scopeType"] = json!("set");
                                member["scopeId"] = json!(set);
                                member["setName"] = json!("admin2-set");
                                if scope.is_some() {
                                    member["domainOverride"] = json!(t.domain);
                                }
                            }
                            members.push(member);
                        }
                        reply.expect(200, &json!({"role":info,"members":members}))?;
                    }
                    "effective" => {
                        let outcome = if matches!(label, "missing" | "none") {
                            json!({"permissions":[],"sources":[],"consoles":null})
                        } else {
                            let mut group = json!({"roleGroupId":target_role,"roleName":"admin2-target-role","permissions":["users.read"]});
                            if scope.is_some() {
                                group["effectiveScope"] = json!(t.domain);
                            }
                            // Permissions follow first occurrence in role-name order.
                            json!({
                                "permissions": ["queue.read", "users.read"],
                                "domainScope": t.domain,
                                "sources": [{
                                    "roleGroupId": scoped_role,
                                    "roleName": "admin2-domain-role",
                                    "permissions": ["queue.read"],
                                    "effectiveScope": t.domain
                                }, group],
                                "consoles": ["mail", "auth"]
                            })
                        };
                        reply.expect(200, &outcome)?;
                    }
                    "role-create" => {
                        let id = identifier(&reply.json()?, "id")?;
                        reply.expect(201, &json!({"id":id}))?;
                        let now = window
                            .timestamp(&saved(&after["roles"], id)?["created"])
                            .await?;
                        let new = json!({"id":id,"name":request["name"],"description":request["description"],"permissions":request["permissions"],
                        "builtin":false,"class":null,"scope":request["domainScope"],"created":now,"updated":now});
                        expected["roles"].as_array_mut().ok_or("roles")?.push(new);
                        let mut entry = actor("role_create", "role_group", id);
                        entry["after_state"] =
                            json!({"name":request["name"],"permissions":request["permissions"]});
                        audits.push(entry);
                    }
                    "role-update" => {
                        reply.empty(204)?;
                        let row = check::row_mut(&mut expected["roles"], "id", &json!(target_role))?;
                        for key in ["name", "description", "permissions"] {
                            if let Some(v) = request.get(key) {
                                row[key] = v.clone();
                            }
                        }
                        row["updated"] = window
                            .timestamp(&saved(&after["roles"], target_role)?["updated"])
                            .await?;
                        let mut rec = actor("role_update", "role_group", target_role);
                        rec["after_state"] = json!({});
                        for key in ["name", "permissions", "sodClass"] {
                            if let Some(v) = request.get(key) {
                                rec["after_state"][key] = v.clone();
                            }
                        }
                        audits.push(rec);
                    }
                    "role-delete" => {
                        reply.empty(204)?;
                        expected["roles"]
                            .as_array_mut()
                            .ok_or("roles")?
                            .retain(|r| r["id"] != target_role);
                        expected["assignments"]
                            .as_array_mut()
                            .ok_or("assignments")?
                            .retain(|r| r["role"] != target_role);
                        let mut rec = actor("role_delete", "role_group", target_role);
                        rec["before_state"] =
                            json!({"name":"admin2-target-role","permissions":["users.read"]});
                        audits.push(rec);
                    }
                    "member-assign" => {
                        let id = identifier(&reply.json()?, "id")?;
                        reply.expect(201, &json!({"id":id}))?;
                        let at = window
                            .timestamp(&saved(&after["assignments"], id)?["at"])
                            .await?;
                        let expiry = if label == "success" {
                            json!("2099-12-31 22:00:00+00")
                        } else {
                            Value::Null
                        };
                        let grant = json!({"id":id,"user":t.user,"role":target_role,"by":a.user,"override":request["domainOverride"],
                        "expires":expiry,"at":at,"eligible":label=="success","scope_type":request["scopeType"],"scope_id":request["scopeId"]});
                        let assignments = expected["assignments"]
                            .as_array_mut()
                            .ok_or("assignments")?;
                        if let Some(row) = assignments
                            .iter_mut()
                            .find(|r| r["user"] == t.user && r["role"] == target_role)
                        {
                            if row["id"] != id {
                                return Err("grant identity changed".into());
                            }
                            *row = grant;
                        } else {
                            assignments.push(grant);
                        }
                        let mut rec = actor("role_assign", "role_assignment", id);
                        rec["after_state"] = json!({"roleId":target_role,"scopeId":request["scopeId"],"scopeType":request["scopeType"],"targetUserId":t.user});
                        audits.push(rec);
                    }
                    "member-remove" => {
                        reply.empty(204)?;
                        let assignments = expected["assignments"]
                            .as_array_mut()
                            .ok_or("assignments")?;
                        let index = assignments
                            .iter()
                            .position(|r| r["user"] == t.user && r["role"] == target_role)
                            .ok_or("grant")?;
                        let id = identifier(&assignments.remove(index), "id")?;
                        let mut rec = actor("role_revoke", "role_assignment", id);
                        rec["before_state"] = json!({"roleId":target_role,"targetUserId":t.user});
                        audits.push(rec);
                    }
                    "bulk-assign" | "bulk-revoke" => {
                        let id = identifier(&reply.json()?, "jobId")?;
                        reply.expect(202, &json!({"jobId":id}))?;
                        let revoke = action == "bulk-revoke";
                        let eligible = !revoke && label != "scope-ou";
                        let users = if label == "scope-ou" {
                            vec![t.user]
                        } else {
                            vec![t.user, b.user]
                        };
                        let job = json!({"id":id,"actor":a.user,"role":target_role,"op":if revoke{"revoke"}else{"assign"},
                        "total":users.len(),"user_ids":users,"status":"queued","processed":0,"eligible":eligible,
                        "expires":eligible.then_some("2100-01-01 00:00:00+00"),
                        "scope_type":(label=="scope-ou").then_some("ou"),"scope_id":(label=="scope-ou").then_some(424244)});
                        expected["jobs"].as_array_mut().ok_or("jobs")?.push(job);
                    }
                    _ => return Err("unknown role action".into()),
                }
            }
            check::same("roles, assignments and pending jobs", &expected, &after)?;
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
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=false WHERE key='dengbao.sod_mode'",
            &[],
        )
        .await?;
    owner
        .execute(
            "UPDATE audit_policy SET reason_required_areas='{office}' WHERE id=1",
            &[],
        )
        .await?;
    assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
    cleanup_leftovers(&owner).await?;
    for account in [&a, &b, &t] {
        common::remove_blob_account(&owner, account).await?;
    }
    result
}

async fn cleanup_leftovers(owner: &tokio_postgres::Client) -> Result<(), BoxError> {
    owner.batch_execute(
        "DELETE FROM bulk_role_jobs WHERE actor_id IN (SELECT id FROM users WHERE email LIKE 'admin2-%');\
         UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id IN (SELECT id FROM admin_role_groups WHERE name LIKE 'admin2-%' OR name LIKE ' admin2-%');\
         DELETE FROM admin_role_assignments WHERE role_group_id IN (SELECT id FROM admin_role_groups WHERE name LIKE 'admin2-%' OR name LIKE ' admin2-%');\
         DELETE FROM admin_role_assignments WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'admin2-%');\
         DELETE FROM admin_role_groups WHERE name LIKE 'admin2-%' OR name LIKE ' admin2-%';\
         DELETE FROM admin_scope_sets WHERE name='admin2-set';",
    ).await?;
    Ok(())
}
