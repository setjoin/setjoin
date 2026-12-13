//! Exercise organization policy HTTP, scoped grants and commit effects.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::admin_org_policies::AdminOrgPoliciesRoute;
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
        "dept-list" => ("GET", "/admin/departments"),
        "dept-tree" => ("GET", "/admin/departments/tree"),
        "dept-create" => ("POST", "/admin/departments"),
        "dept-update" => ("PUT", "/admin/departments/{id}"),
        "dept-delete" => ("DELETE", "/admin/departments/{id}"),
        "dept-assign" => ("POST", "/admin/departments/assign-user"),
        "policy-list" => ("GET", "/admin/email-address-policies-list"),
        "policy-create" => ("POST", "/admin/email-address-policies"),
        "policy-update" => ("PUT", "/admin/email-address-policies/{id}"),
        "policy-delete" => ("DELETE", "/admin/email-address-policies/{id}"),
        "policy-reorder" => ("POST", "/admin/email-address-policies/reorder"),
        "policy-preview" => ("POST", "/admin/email-address-policies/{id}/preview"),
        "policy-match-count" => ("POST", "/admin/email-address-policies/match-count"),
        "policy-apply" => ("POST", "/admin/email-address-policies/apply"),
        "policy-apply-status" => ("GET", "/admin/email-address-policies/apply/{jobId}"),
        "groups" => ("GET", "/admin/distribution-groups"),
        _ => panic!("unknown F01 org-policies action {action}"),
    }
}

const ROOT: i64 = 940001;
const CHILD: i64 = 940002;
const OPS: i64 = 940003;
const EMPTY: i64 = 940004;
const USED: i64 = 940005;
const P1: i64 = 950001;
const P2: i64 = 950002;
const P3: i64 = 950003;
const JOB_DONE: i64 = 960001;
const JOB_ERROR: i64 = 960002;
const JOB_QUEUED: i64 = 960003;
const GROUP: i64 = 970001;
const DYNAMIC: i64 = 970002;
const PLAIN: i64 = 970003;
const MISSING: i64 = 99999999;

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
async fn snapshot(
    c: &tokio_postgres::Client,
    job_floor: i64,
    target: i64,
    other: i64,
) -> Result<Value, BoxError> {
    Ok(json!({
        "departments": rows(c, "SELECT jsonb_build_object('id',id,'name',name,'parent_id',parent_id,'path',path,'ldap_ou',ldap_ou,'sort_order',sort_order,'created_at',created_at::text,'updated_at',updated_at::text)::text FROM departments WHERE name LIKE 'admin10-%' OR id BETWEEN 940001 AND 940009 ORDER BY id").await?,
        "assignments": rows(c, &format!("SELECT jsonb_build_object('user',id,'department',department_id)::text FROM users u WHERE id IN ({target},{other}) ORDER BY id")).await?,
        "policies": rows(c, "SELECT jsonb_build_object('id',id,'priority',priority,'name',name,'enabled',enabled,'overwrite_directory_address',overwrite_directory_address,'cond_department',cond_department,'cond_domain_ids',cond_domain_ids,'cond_mailbox_type',cond_mailbox_type,'cond_ad_ou',cond_ad_ou,'primary_template',primary_template,'additional_templates',additional_templates,'duplicate_resolution',duplicate_resolution,'created_at',created_at::text,'updated_at',updated_at::text)::text FROM email_address_policies WHERE name LIKE 'admin10-%' OR id BETWEEN 950001 AND 950009 ORDER BY id").await?,
        "jobs": rows(c, &format!("SELECT jsonb_build_object('id',id,'policy_id',policy_id,'status',status,'total',total,'applied',applied,'error',error,'created_at',created_at::text,'updated_at',updated_at::text)::text FROM eap_apply_jobs WHERE id > {job_floor} OR id BETWEEN 960001 AND 960009 ORDER BY id")).await?,
    }))
}
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn policies_rejects_bad_row() -> Result<(), BoxError> {
    run("policy-list", "bad-policy-row").await
}

#[tokio::test]
async fn departments_rejects_bad_row() -> Result<(), BoxError> {
    run("dept-list", "bad-department-row").await
}

#[tokio::test]
async fn department_tree_rejects_bad_row() -> Result<(), BoxError> {
    run("dept-tree", "bad-department-row").await
}

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, label).await
}

fn needed(action: &str) -> &'static str {
    match action {
        "dept-create" | "dept-update" | "dept-delete" | "dept-assign" => "users.create",
        "policy-create" | "policy-update" | "policy-delete" | "policy-reorder" | "policy-apply" => {
            "identity.write"
        }
        "groups" => "scope_sets.manage",
        _ => "domains.read",
    }
}
/// A permission that is not any route's gate for `action`.
fn lacking(action: &str) -> &'static str {
    match action {
        "dept-list"
        | "dept-tree"
        | "policy-list"
        | "policy-preview"
        | "policy-match-count"
        | "policy-apply-status" => "users.create",
        _ => "queue.read",
    }
}

fn refusal(action: &str, label: &str, path: &str, again: bool) -> Option<Value> {
    let loc = if action.starts_with("dept-") {
        path
    } else {
        ""
    };
    let bad = |detail| check::problem(400, loc, detail);
    let conflict = |detail| admin::typed(409, path, "conflict", "Conflict", detail);
    let denied = || check::problem(403, "", "Forbidden");
    let priority = || {
        check::problem(
            409,
            "",
            "a policy with this priority already exists (unique enabled-priority)",
        )
    };
    Some(match (action, label) {
        (_, "denied") => denied(),
        (_, "bad-policy-row" | "bad-department-row") => check::problem(500, loc, "database error"),
        ("dept-assign", "foreign" | "foreign-ou") => check::problem(
            403,
            path,
            "target user not within your administrative scope",
        ),
        (
            "dept-create" | "dept-update" | "dept-delete",
            "foreign" | "foreign-parent" | "foreign-ou",
        ) => check::problem(403, path, "department not within your administrative scope"),
        (
            "policy-create" | "policy-update" | "policy-delete" | "policy-apply" | "policy-reorder",
            "foreign",
        ) => denied(),
        ("policy-apply-status", "invalid") => bad("invalid job ID"),
        ("policy-apply-status", "missing") => check::problem(404, "", "job not found"),
        ("policy-reorder", "invalid" | "null-body" | "null-entry") => {
            bad("invalid JSON: expected {\"order\":[ids]}")
        }
        ("policy-reorder", "empty") => bad("at least one policy ID required"),
        (
            _,
            "invalid" | "typed" | "folded" | "null-body" | "typed-array" | "float-priority"
            | "nulls" | "null-entry" | "null-list",
        ) => bad("invalid JSON"),
        ("dept-create", "empty-name") => bad("name required"),
        ("dept-create", "bad-name") => bad("resource name contains forbidden character"),
        ("dept-create", "long-name") => bad("resource name exceeds 128 characters"),
        (_, "parent-missing") => bad("parent not found"),
        (_, "parent-negative" | "parent-zero") => bad("invalid parentId"),
        ("dept-create", "dup") | ("dept-update", "name-dup") => {
            check::problem(500, path, "database error")
        }
        ("dept-create", "repeat") if again => check::problem(500, path, "database error"),
        ("dept-update", "missing") => check::problem(404, path, "department not found"),
        ("dept-update", "empty") => bad("no fields to update"),
        ("dept-update", "big-sort") => bad("invalid sortOrder"),
        ("dept-delete", "children") => conflict("cannot delete department with sub-departments"),
        ("dept-delete", "users") => conflict("cannot delete department with assigned users"),
        ("dept-assign", "no-user" | "negative-user") => bad("userId required"),
        ("dept-assign", "dept-missing") => bad("department not found"),
        ("policy-create", "no-name") => bad("name is required"),
        (_, "no-template" | "template-at" | "bad-template") => {
            bad("primaryTemplate: template must contain @")
        }
        (_, "template-var") => bad("primaryTemplate: template must contain at least one {var}"),
        (_, "template-unknown") => bad("primaryTemplate: unknown variable {nope}"),
        ("policy-create", "dup") => priority(),
        ("policy-create", "repeat") if again => priority(),
        ("policy-create", "bad-dupres" | "big-priority") => {
            check::problem(500, "", "failed to create policy")
        }
        ("policy-update" | "policy-delete", "invalid-id") => bad("invalid policy ID"),
        (_, "invalid-id" | "zero-id") => bad("invalid id"),
        ("policy-update" | "policy-delete", "missing") => {
            check::problem(404, "", "policy not found")
        }
        ("policy-delete", "repeat") if again => check::problem(404, "", "policy not found"),
        ("policy-update", "dup") => check::problem(409, "", "priority already in use"),
        ("policy-update", "bad-dupres" | "empty-dupres") => {
            check::problem(500, "", "update failed")
        }
        ("policy-preview", "empty-local") => {
            check::problem(422, "", "email address policy rendered an empty local-part")
        }
        ("policy-preview", "no-user") => bad("policyId, userId, and mailboxId must be positive"),
        _ => return None,
    })
}

fn find(rows: &Value, id: i64) -> Result<&Value, BoxError> {
    rows.as_array()
        .ok_or("array")?
        .iter()
        .find(|r| r["id"] == id)
        .ok_or_else(|| format!("missing {id}").into())
}
fn push(rows: &mut Value, item: Value) -> Result<(), BoxError> {
    let entries = rows.as_array_mut().ok_or("array")?;
    entries.push(item);
    entries.sort_by_key(|r| r["id"].as_i64());
    Ok(())
}
fn department(row: &Value, tree: bool) -> Value {
    let mut out = json!({"id":row["id"],"name":row["name"],"path":row["path"],"ldapOu":row["ldap_ou"],"sortOrder":row["sort_order"],"userCount":i32::from(row["id"]==USED)});
    if !row["parent_id"].is_null() {
        out["parentId"] = row["parent_id"].clone();
    }
    if tree {
        out["children"] = Value::Null;
    }
    out
}

const POLICY_FIELDS: &[(&str, &str)] = &[
    ("id", "id"),
    ("name", "name"),
    ("priority", "priority"),
    ("enabled", "enabled"),
    ("overwriteDirectoryAddress", "overwrite_directory_address"),
    ("condDepartment", "cond_department"),
    ("condDomainIds", "cond_domain_ids"),
    ("condMailboxType", "cond_mailbox_type"),
    ("condAdOu", "cond_ad_ou"),
    ("additionalTemplates", "additional_templates"),
    ("primaryTemplate", "primary_template"),
    ("duplicateResolution", "duplicate_resolution"),
    ("createdAt", "created_at"),
    ("updatedAt", "updated_at"),
];
fn policy(row: &Value) -> Value {
    let mut value = json!({});
    for &(key, col) in POLICY_FIELDS {
        if !row[col].is_null() {
            value[key] = row[col].clone();
        }
    }
    value
}
fn edits(row: &mut Value, input: &Value) {
    for &(key, col) in POLICY_FIELDS {
        if let Some(value) = input.get(key) {
            row[col] = if value.as_array().is_some_and(Vec::is_empty) {
                Value::Null
            } else {
                value.clone()
            };
        }
    }
}
fn fresh(row: &Value) -> Result<i64, BoxError> {
    row["id"]
        .as_i64()
        .filter(|v| *v > 0)
        .ok_or_else(|| "expected positive id".into())
}
async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("admin10-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "admin10-admin").await?;
    let b = fixture::account(&owner, "admin10-other").await?;
    let t = fixture::account(&owner, "admin10-target").await?;
    let g1 = fixture::account(&owner, "admin10-group").await?;
    let g2 = fixture::account(&owner, "admin10-dynamic").await?;
    let g3 = fixture::account(&owner, "admin10-plain").await?;
    let domain_of = |id: i64| {
        let owner = &owner;
        async move {
            Ok::<String, BoxError>(
                owner
                    .query_one("SELECT name FROM domains WHERE id=$1", &[&id])
                    .await?
                    .get(0),
            )
        }
    };
    // Grant shapes: global admin, scoped to the other domain, or lacking the permission.
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec![lacking(action)], None),
        "foreign-ou" => (vec![needed(action)], None),
        l if l.starts_with("foreign") => (vec![needed(action)], Some(b.domain)),
        _ => (vec![needed(action)], None),
    };
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",
            &[&format!("admin10-{}", a.user), &permissions, &scope],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    owner
        .execute(
            "UPDATE users SET first_name='Ada', last_name='Lovelace' WHERE id=$1",
            &[&t.user],
        )
        .await?;
    // Departments (a small tree, one empty, one with a member), with fixed ids and times.
    for (id, name, parent, path, ou, sort) in [
        (ROOT, "admin10-eng", None, "admin10-eng", "ou=eng", 1),
        (
            CHILD,
            "admin10-sub",
            Some(ROOT),
            "admin10-eng/admin10-sub",
            "ou=sub",
            1,
        ),
        (OPS, "admin10-ops", None, "admin10-ops", "ou=ops", 2),
        (EMPTY, "admin10-empty", None, "admin10-empty", "ou=empty", 3),
        (USED, "admin10-used", None, "admin10-used", "ou=used", 4),
    ] {
        owner
            .execute(
                "INSERT INTO departments(id,name,parent_id,path,ldap_ou,sort_order,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z')",
                &[&id, &name, &parent, &path, &ou, &sort],
            )
            .await?;
    }
    owner
        .execute(
            "UPDATE users SET department_id=$1 WHERE id=$2",
            &[&USED, &t.user],
        )
        .await?;
    if label == "foreign-ou" {
        // Confined to the "ops" department subtree: the other departments are out of reach.
        owner
            .execute(
                "UPDATE admin_role_assignments SET scope_type='ou', scope_id=$1 WHERE user_id=$2",
                &[&OPS, &a.user],
            )
            .await?;
    }
    for (id, mailbox, dynamic, usable, external) in [
        (GROUP, g1.mailbox, false, true, None),
        (DYNAMIC, g2.mailbox, true, true, Some("ext-1")),
        (PLAIN, g3.mailbox, false, false, None),
    ] {
        owner
            .execute(
                "INSERT INTO distribution_groups(id,mailbox_id,is_dynamic,usable_as_admin_scope,scim_external_id,scim_source_id) VALUES($1,$2,$3,$4,$5,$6)",
                &[&id, &mailbox, &dynamic, &usable, &external, &external.map(|_| 1_i64)],
            )
            .await?;
    }
    owner
        .execute(
            "INSERT INTO distribution_group_members(group_id,mailbox_id) VALUES($1,$2)",
            &[&GROUP, &t.mailbox],
        )
        .await?;
    // Policies: two enabled (10, 20) and a disabled duplicate of 20.
    for (id, priority, name, enabled, template, additional, department) in [
        (
            P1,
            10,
            "admin10-policy-one",
            true,
            "{given_name}.{surname}@{domain}",
            Some(vec!["{first_initial}{surname}@{domain}".to_string()]),
            Some(vec!["admin10-eng".to_string()]),
        ),
        (
            P2,
            20,
            "admin10-policy-two",
            true,
            "{user_name}@{domain}",
            None,
            None,
        ),
        (
            P3,
            20,
            "admin10-policy-three",
            false,
            "{given_name}@{domain}",
            None,
            None,
        ),
    ] {
        owner
            .execute(
                "INSERT INTO email_address_policies(id,priority,name,enabled,primary_template,additional_templates,cond_department,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z')",
                &[&id, &priority, &name, &enabled, &template, &additional, &department],
            )
            .await?;
    }
    // Start PUT cases with populated lists so an omitted key, [], and a
    // replacement value are distinguishable in the reply and in PostgreSQL.
    if action == "policy-update" {
        owner
            .execute(
                "UPDATE email_address_policies SET cond_department=ARRAY['admin10-eng'],
                 cond_domain_ids=ARRAY[$2::bigint], cond_mailbox_type=ARRAY['personal'],
                 cond_ad_ou=ARRAY['ou=eng'], additional_templates=ARRAY['{user_name}@{domain}']
                 WHERE id=$1 AND name='admin10-policy-two'",
                &[&P2, &t.domain],
            )
            .await?;
    }
    if label == "bad-policy-row" {
        // The first policy decodes correctly. A NULL element is distinct from a NULL filter.
        owner
            .execute(
                "UPDATE email_address_policies SET cond_department=ARRAY[NULL]::text[] WHERE id=$1",
                &[&P2],
            )
            .await?;
    }
    let job_floor: i64 = owner
        .query_one(
            "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM eap_apply_jobs_id_seq",
            &[],
        )
        .await?
        .get(0);
    for (id, policy, status, total, applied, error) in [
        (JOB_DONE, Some(P1), "done", Some(5), 5, None),
        (
            JOB_ERROR,
            None,
            "error",
            Some(2),
            1,
            Some("boom <&> failed"),
        ),
        (JOB_QUEUED, Some(P2), "queued", None, 0, None),
    ] {
        owner
            .execute(
                "INSERT INTO eap_apply_jobs(id,policy_id,status,total,applied,error,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z')",
                &[&id, &policy, &status, &total, &applied, &error],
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
        let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = AdminOrgPoliciesRoute {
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
        let id_part = match (action, label) {
            (_, "invalid-id") => "bad".to_string(),
            (_, "zero-id") => "0".to_string(),
            (_, "missing") => MISSING.to_string(),
            ("dept-update", "move" | "parent-zero" | "parent-missing") => CHILD.to_string(),
            ("dept-update", _) => ROOT.to_string(),
            ("dept-delete", "success") => EMPTY.to_string(),
            ("dept-delete", "children") => ROOT.to_string(),
            ("dept-delete", "users") => USED.to_string(),
            ("dept-delete", _) => EMPTY.to_string(),
            ("policy-delete", _) => P3.to_string(),
            ("policy-preview", "empty-local") => P3.to_string(),
            ("policy-preview", _) => P1.to_string(),
            ("policy-update", _) => P2.to_string(),
            _ => "1".to_string(),
        };
        let job_part = match label {
            "invalid" => "bad".to_string(),
            "missing" => MISSING.to_string(),
            "error" => JOB_ERROR.to_string(),
            "queued" => JOB_QUEUED.to_string(),
            _ => JOB_DONE.to_string(),
        };
        let path = pattern
            .replace("{id}", &id_part)
            .replace("{jobId}", &job_part);

        let same = |s: &str| s.to_owned();
        let long_name = "x".repeat(129);
        let sent = match (action, label) {

        ("policy-match-count","null-entry")=>same(r#"{"condDomainIds":[null]}"#),
        ("policy-reorder","null-entry")=>same(r#"{"order":[null]}"#),
                ("dept-create", l) => match l {
                    "invalid" | "bad-json" => same("{\"name\":"),
                    "empty-name" => same("{\"name\":\"  \"}"),
                    "bad-name" => same("{\"name\":\"a/b\"}"),
                    "long-name" => same(&format!("{{\"name\":\"{long_name}\"}}")),
                    "parent-missing" => same("{\"name\":\"admin10-orphan\",\"parentId\":99999999}"),
                    "parent-zero" => same("{\"name\":\"admin10-zero\",\"parentId\":0}"),
                    "parent-negative" => same("{\"name\":\"admin10-negative\",\"parentId\":-5}"),
                    "dup" => same("{\"name\":\"admin10-eng\"}"),
                    "ldap-trim" => same("{\"name\":\"  admin10-trim  \",\"ldapOu\":\"  \"}"),
                    "folded" => same("{\"NAME\":\"admin10-folded\",\"LDAPOU\":null,\"ParentId\":null} trailing"),
                    "typed" => same("{\"name\":7}"),
                    "child" | "foreign-parent" => same(&format!("{{\"name\":\"admin10-kid\",\"parentId\":{ROOT},\"ldapOu\":\"ou=kid\"}}")),
                    _ => same("{\"name\":\"admin10-new\",\"ldapOu\":\"ou=new\"}"),
                },
                ("dept-update", l) => match l {
                    "invalid" | "bad-json" => same("{\"name\":"),
                    "typed" => same("{\"sortOrder\":\"x\"}"),
                    "empty" => same("{}"),
                    "move" => same(&format!("{{\"parentId\":{OPS}}}")),
                    "parent-zero" => same("{\"parentId\":0}"),
                    "parent-missing" => same("{\"parentId\":99999999}"),
                    "sort-only" => same("{\"sortOrder\":7}"),
                    "big-sort" => same("{\"sortOrder\":3000000000}"),
                    "ldap-only" => same("{\"ldapOu\":\"ou=renamed\"}"),
                    "name-dup" => same("{\"name\":\"admin10-ops\"}"),
                    "folded" => same("{\"NAME\":\"admin10-eng3\",\"SortOrder\":null} trailing"),
                    _ => same("{\"name\":\"admin10-eng2\",\"ldapOu\":\"ou=eng2\",\"sortOrder\":5}"),
                },
                ("dept-assign", l) => {
                    let user = |extra: &str| {
    format!("{{\"userId\":{}{extra}}}", t.user)
                    };
                    match l {
                        "invalid" | "bad-json" => same("{\"userId\":"),
                        "no-user" => same("{}"),
                        "negative-user" => same("{\"userId\":-1,\"departmentId\":1}"),
                        "missing-user" => same(&format!("{{\"userId\":{MISSING},\"departmentId\":{ROOT}}}")),
                        "clear" => user(",\"departmentId\":null"),
                        "zero-dept" => user(",\"departmentId\":0"),
                        "dept-missing" => user(",\"departmentId\":99999999"),
     "folded"=>format!("{{\"USERID\":{},\"DepartmentID\":{ROOT}}} trailing", t.user),
                        _ => user(&format!(",\"departmentId\":{ROOT}")),
                    }
                }
                ("policy-create", l) => match l {
                    "null-list" => same(r#"{"name":"admin10-null","primaryTemplate":"{given_name}@{domain}","condDomainIds":null}"#),
                    "invalid" | "bad-json" => same("{\"name\":"),
                    "no-name" => same("{\"primaryTemplate\":\"{given_name}@{domain}\"}"),
                    "no-template" => same("{\"name\":\"admin10-bare\"}"),
                    "template-at" => same("{\"name\":\"admin10-bare\",\"primaryTemplate\":\"{given_name}\"}"),
                    "template-var" => same("{\"name\":\"admin10-bare\",\"primaryTemplate\":\"first@example.test\"}"),
                    "template-unknown" => same("{\"name\":\"admin10-bare\",\"primaryTemplate\":\"{nope}@{domain}\"}"),
                    "dup" => same("{\"name\":\"admin10-dup\",\"priority\":10,\"primaryTemplate\":\"{given_name}@{domain}\"}"),
                    "bad-dupres" => same("{\"name\":\"admin10-dupres\",\"primaryTemplate\":\"{given_name}@{domain}\",\"duplicateResolution\":\"random\"}"),
                    "nulls" => same("{\"name\":\"admin10-nulls\",\"primaryTemplate\":\"{given_name}@{domain}\",\"condDepartment\":[null,\"x\"],\"condDomainIds\":[null],\"enabled\":null,\"priority\":null}"),
                    "typed-array" => same("{\"name\":\"admin10-typed\",\"primaryTemplate\":\"{given_name}@{domain}\",\"condDepartment\":\"x\"}"),
                    "float-priority" => same("{\"name\":\"admin10-float\",\"primaryTemplate\":\"{given_name}@{domain}\",\"priority\":1.5}"),
                    "big-priority" => same("{\"name\":\"admin10-big\",\"primaryTemplate\":\"{given_name}@{domain}\",\"priority\":3000000000}"),
                    "empty-arrays" => same("{\"name\":\"admin10-empties\",\"primaryTemplate\":\"{given_name}@{domain}\",\"condDepartment\":[],\"additionalTemplates\":[]}"),
                    "folded" => same("{\"NAME\":\"admin10-folded\",\"PrimaryTemplate\":\"{surname}@{domain}\",\"Enabled\":false} trailing"),
                    "minimal" => same("{\"name\":\"admin10-minimal\",\"primaryTemplate\":\"{surname}@{domain}\"}"),
     _=>                    json!({"name":"admin10-full <p> & co","priority":50,"enabled":true,"overwriteDirectoryAddress":true,"condDepartment":["admin10-eng","dept <x>"],"condDomainIds":[t.domain],"condMailboxType":["personal"],"condAdOu":["ou=eng"],"primaryTemplate":"{given_name}.{surname}@{domain}","additionalTemplates":["{first_initial}{surname}@{domain}","{user_name}@{domain}"],"duplicateResolution":"numeric_suffix"}).to_string(),
                },
                ("policy-update", l) => match l {
                    "empty-arrays" => same(r#"{"condDepartment":[],"condDomainIds":[],"condMailboxType":[],"condAdOu":[],"additionalTemplates":[]}"#),
                    "null-list" => same(r#"{"additionalTemplates":null}"#),
                    "invalid" | "bad-json" => same("{\"name\":"),
                    "dup" => same("{\"priority\":10}"),
                    "empty" => same("{}"),
                    "partial" => same("{\"enabled\":false}"),
                    "rename" => same("{\"name\":\"admin10-renamed\"}"),
                    "bad-template" => same("{\"primaryTemplate\":\"nothing\"}"),
                    "bad-dupres" => same("{\"duplicateResolution\":\"random\"}"),
                    "empty-dupres" => same("{\"duplicateResolution\":\"\"}"),
                    "arrays" => same("{\"condDepartment\":[\"admin10-used\"],\"additionalTemplates\":[\"{surname}@{domain}\"],\"condMailboxType\":[]}"),
                    "typed" => same("{\"enabled\":\"yes\"}"),
                    "folded" => same("{\"PRIORITY\":25,\"Name\":null} trailing"),
                    _ => same("{\"priority\":25,\"name\":\"admin10-policy-two-b\",\"enabled\":true,\"overwriteDirectoryAddress\":true,\"primaryTemplate\":\"{surname}.{given_name}@{domain}\"}"),
                },
                ("policy-reorder", l) => match l {
                    "invalid" | "bad-json" => same("{\"order\":"),
                    "empty" => same("{\"order\":[]}"),
                    "collision" => same(&format!("{{\"order\":[{P2},{P1}]}}")),
                    "unknown" => same(&format!("{{\"order\":[{P1},99999999,{P2}]}}")),
                    "dups" => same(&format!("{{\"order\":[{P1},{P1},{P2}]}}")),
                    "with-disabled" => same(&format!("{{\"order\":[{P1},{P3},{P2}]}}")),
                    "null-body" => same("null"),
                    _ => same(&format!("{{\"order\":[{P1},{P2}]}}")),
                },
                ("policy-preview", l) => match l {
                    "invalid" | "bad-json" => same("{\"policyId\":"),
     "empty-local"=>                    format!("{{\"policyId\":{P3},\"userId\":{},\"mailboxId\":{}}}", a.user, a.mailbox),
                    "no-user" => same(&format!("{{\"policyId\":{P1}}}")),
                    "missing" => same("{\"policyId\":99999999,\"userId\":1,\"mailboxId\":1}"),
     _=>                    format!("{{\"policyId\":{P1},\"userId\":{},\"mailboxId\":{}}}", t.user, t.mailbox),
                },
                ("policy-match-count", l) => match l {
                    "null-list" => same(r#"{"condMailboxType":null}"#),
                    "invalid" | "bad-json" => same("{\"condDepartment\":"),
                    "none" => same("{\"condDepartment\":[\"admin10-nowhere\"]}"),
     "domain"=>                    json!({"condDomainIds":[t.domain],"condMailboxType":["personal"]}).to_string(),
                    "ou" => same("{\"condAdOu\":[\"ou=used\"],\"condDepartment\":[]}"),
                    "typed" => same("{\"condDomainIds\":[\"x\"]}"),
                    _ => same("{\"condDepartment\":[\"admin10-used\"]}"),
                },
                ("policy-apply", l) => match l {
                    "invalid" | "bad-json" => same("{\"policyId\":"),
                    "all" => same("{}"),
                    "null-body" => same("null"),
                    "typed" => same("{\"policyId\":\"x\"}"),
                    "missing" => same("{\"policyId\":99999999}"),
                    _ => same(&format!("{{\"policyId\":{P1}}}")),
                },
                _ => String::new(),
            };
        let mut body = sent;
        if body.is_empty() && !matches!(method, "GET" | "DELETE") {
            body = "{}".into();
        }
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

        for attempt in 0..=usize::from(label == "repeat") {
            let mut expected = snapshot(&owner, job_floor, t.user, b.user).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let change = (label == "bad-department-row").then_some((
                "ALTER TABLE departments RENAME COLUMN sort_order TO saved_sort; \
                 ALTER TABLE departments ADD COLUMN sort_order text DEFAULT 'invalid'",
                "ALTER TABLE departments DROP COLUMN sort_order; \
                 ALTER TABLE departments RENAME COLUMN saved_sort TO sort_order",
            ));
            let response = common::with_read_fixture(&owner, change, send(body.clone())).await??;
            let reply = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let after = snapshot(&owner, job_floor, t.user, b.user).await?;
            let mut audits = Vec::new();
            if let Some(error) = refusal(action, label, &path, attempt > 0) {
                reply.problem(&error)?;
                if error["detail"] == "Forbidden" {
                    let perm = match needed(action) {
                        "domains.read" => {
                            "domains.read|queue.read|reports.read|mail.pipeline|mail.security"
                        }
                        "identity.write" if label == "foreign" => {
                            "identity.write (organization-wide grant required)"
                        }
                        need => need,
                    };
                    audits.push(admin::denied(&path, perm));
                }
            } else {
                let input = if body.is_empty() {
                    Value::Null
                } else {
                    serde_json::from_str(&body)?
                };
                match action {
                    "dept-list" | "dept-tree" => {
                        let tree = action == "dept-tree";
                        let show = |id| {
                            Ok::<_, BoxError>(department(find(&expected["departments"], id)?, tree))
                        };
                        let mut root = show(ROOT)?;
                        let child = show(CHILD)?;
                        let rows = if tree {
                            root["children"] = json!([child]);
                            json!([root, show(OPS)?, show(EMPTY)?, show(USED)?])
                        } else {
                            json!([show(EMPTY)?, root, child, show(OPS)?, show(USED)?])
                        };
                        reply.expect(200, &rows)?;
                    }
                    "dept-create" => {
                        let name = input["name"].as_str().ok_or("name")?.trim();
                        let ldap = input["ldapOu"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(name);
                        let (new_path, sort) = if label == "child" {
                            (format!("admin10-eng/{name}"), 2)
                        } else {
                            (name.to_owned(), 5)
                        };
                        let id = fresh(&reply.json()?)?;
                        let now = window
                            .timestamp(&find(&after["departments"], id)?["created_at"])
                            .await?;
                        reply.expect(200, &json!({"id":id}))?;
                        push(
                            &mut expected["departments"],
                            json!({"id":id,"name":name,"ldap_ou":ldap,"sort_order":sort,"parent_id":input["parentId"],"path":new_path,"created_at":now,"updated_at":now}),
                        )?;
                    }
                    "dept-update" => {
                        reply.empty(204)?;
                        let row = check::row_mut(
                            &mut expected["departments"],
                            "id",
                            &json!(id_part.parse::<i64>()?),
                        )?;
                        if let Some(value) = input.get("ldapOu") {
                            row["ldap_ou"] = value.clone();
                        }
                        if let Some(value) = input.get("sortOrder") {
                            row["sort_order"] = value.clone();
                        }
                        if label == "move" {
                            row["parent_id"] = json!(OPS);
                            row["path"] = json!("admin10-ops/admin10-sub");
                        } else if input.get("name").is_some() {
                            row["name"] = json!("admin10-eng2");
                            row["path"] = json!("admin10-eng2");
                            check::row_mut(&mut expected["departments"], "id", &json!(CHILD))?
                                ["path"] = json!("admin10-eng2/admin10-sub");
                        }
                    }
                    "dept-delete" => {
                        reply.empty(204)?;
                        let id = id_part.parse::<i64>()?;
                        expected["departments"]
                            .as_array_mut()
                            .ok_or("departments")?
                            .retain(|r| r["id"] != id);
                    }
                    "dept-assign" => {
                        reply.empty(204)?;
                        if label != "missing-user" {
                            check::row_mut(&mut expected["assignments"], "user", &json!(t.user))?
                                ["department"] = if matches!(label, "clear" | "zero-dept") {
                                Value::Null
                            } else {
                                json!(ROOT)
                            };
                        }
                    }
                    "policy-list" => {
                        let saved = &expected["policies"];
                        reply.expect(
                            200,
                            &json!([
                                policy(find(saved, P1)?),
                                policy(find(saved, P2)?),
                                policy(find(saved, P3)?)
                            ]),
                        )?;
                    }
                    "policy-create" => {
                        let id = fresh(&reply.json()?)?;
                        let now = window
                            .timestamp(&find(&after["policies"], id)?["created_at"])
                            .await?;
                        let mut row = json!({"id":id,"priority":30,"enabled":true,"overwrite_directory_address":false,
                        "cond_department":null,"cond_domain_ids":null,"cond_mailbox_type":null,"cond_ad_ou":null,
                        "additional_templates":null,"duplicate_resolution":"numeric_suffix","created_at":now,"updated_at":now});
                        edits(&mut row, &input);
                        reply.expect(201, &policy(&row))?;
                        push(&mut expected["policies"], row)?;
                    }
                    "policy-update" => {
                        let row = check::row_mut(&mut expected["policies"], "id", &json!(P2))?;
                        edits(row, &input);
                        row["updated_at"] = window
                            .timestamp(&find(&after["policies"], P2)?["updated_at"])
                            .await?;
                        reply.expect(200, &policy(row))?;
                    }
                    "policy-delete" => {
                        reply.empty(204)?;
                        expected["policies"]
                            .as_array_mut()
                            .ok_or("policies")?
                            .retain(|r| r["id"] != P3);
                    }
                    "policy-reorder" => {
                        reply.empty(204)?;
                        for (i, key) in input["order"].as_array().ok_or("order")?.iter().enumerate() {
                            if key == MISSING {
                                continue;
                            }
                            let row = check::row_mut(&mut expected["policies"], "id", key)?;
                            row["priority"] = json!(10 * (i + 1));
                            row["updated_at"] = window
                                .timestamp(&find(&after["policies"], fresh(row)?)?["updated_at"])
                                .await?;
                        }
                    }
                    "policy-preview" => {
                        let domain = domain_of(t.domain).await?;
                        let preview = if label == "missing" {
                            Value::Null
                        } else {
                            json!({"suffix":0,"collided":false,"primary":format!("ada.lovelace@{domain}"),"additionals":[format!("alovelace@{domain}")]})
                        };
                        reply.expect(200, &preview)?;
                    }
                    "policy-match-count" => {
                        reply.expect(200, &json!({"count":i32::from(label!="none")}))?
                    }
                    "policy-apply" => {
                        let id = reply.json()?["jobId"]
                            .as_i64()
                            .filter(|id| *id > job_floor)
                            .ok_or("expected new job")?;
                        let now = window
                            .timestamp(&find(&after["jobs"], id)?["created_at"])
                            .await?;
                        reply.expect(202, &json!({"jobId":id}))?;
                        push(
                            &mut expected["jobs"],
                            json!({"id":id,"policy_id":input["policyId"],"applied":0,"status":"queued","total":null,"error":null,"created_at":now,"updated_at":now}),
                        )?;
                    }
                    "policy-apply-status" => {
                        let row = find(&expected["jobs"], job_part.parse()?)?;
                        reply.expect(200,&json!({"applied":row["applied"],"status":row["status"],"total":row["total"],"error":row["error"]}))?;
                    }
                    "groups" => {
                        let group = |id, name: &str| json!({"id":id,"name":format!("admin10-{name}"),"isDynamic":id==DYNAMIC,"scimSynced":id==DYNAMIC,"usableAsAdminScope":id!=PLAIN,"memberCount":i32::from(id==GROUP)});
                        reply.expect(
                            200,
                            &json!([
                                group(DYNAMIC, "dynamic"),
                                group(GROUP, "group"),
                                group(PLAIN, "plain")
                            ]),
                        )?;
                    }
                    _ => return Err("unknown admin operation".into()),
                }
            }
            check::same("organization state", &expected, &after)?;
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
        .execute(
            "DELETE FROM eap_apply_jobs WHERE id > $1 OR id BETWEEN 960001 AND 960009",
            &[&job_floor],
        )
        .await?;
    owner.execute("DELETE FROM email_address_policies WHERE name LIKE 'admin10-%' OR id BETWEEN 950001 AND 950009", &[]).await?;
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
    owner.execute("UPDATE users SET department_id=NULL WHERE department_id IN (SELECT id FROM departments WHERE name LIKE 'admin10-%' OR id BETWEEN 940001 AND 940009)", &[]).await?;
    owner
        .execute(
            "DELETE FROM departments WHERE name LIKE 'admin10-%' OR id BETWEEN 940001 AND 940009",
            &[],
        )
        .await?;
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1", &[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    for account in [&a, &b, &t, &g1, &g2, &g3] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
