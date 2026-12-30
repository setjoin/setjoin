//! Sharing defaults, delegation and oversight through the running gateway.
use crate::common;
use crate::drive_checks::{appended, clock, patch, push, rows, uuid, Window};
use crate::drive_wire_2 as drive_wire;
use common::BoxError;
use futures_util::FutureExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::check;
use setjoin_conformance::harness::Db;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use tokio_postgres::Client;

#[tokio::test]
async fn overview_success() -> Result<(), BoxError> {
    run("overview", "success").await
}

#[tokio::test]
async fn grant_success() -> Result<(), BoxError> {
    run("grant", "success").await
}

#[tokio::test]
async fn revoke_success() -> Result<(), BoxError> {
    run("revoke", "success").await
}

#[tokio::test]
async fn set_default_success() -> Result<(), BoxError> {
    run("set_default", "success").await
}

#[tokio::test]
async fn clear_default_success() -> Result<(), BoxError> {
    run("clear_default", "success").await
}

#[tokio::test]
async fn list_defaults_success() -> Result<(), BoxError> {
    run("list_defaults", "success-clean").await
}

#[tokio::test]
async fn create_default_success() -> Result<(), BoxError> {
    run("create_default", "success").await
}

#[tokio::test]
async fn delete_default_success() -> Result<(), BoxError> {
    run("delete_default", "success").await
}

#[tokio::test]
async fn oversight_success() -> Result<(), BoxError> {
    run("oversight", "success").await
}

#[tokio::test]
async fn audit_success() -> Result<(), BoxError> {
    run("audit", "success").await
}

#[tokio::test]
async fn overview_foreign() -> Result<(), BoxError> {
    run("overview", "foreign").await
}

#[tokio::test]
async fn grant_wrong_type() -> Result<(), BoxError> {
    run("grant", "wrong-type").await
}

struct Principal {
    user: i64,
    mailbox: i64,
    domain: i64,
    calendar: i64,
    email: String,
}
async fn principal(c: &tokio_postgres::Client, name: &str) -> Result<Principal, BoxError> {
    let domain: i64 = c
        .query_one(
            "INSERT INTO domains(name,is_local) VALUES ('drive1-'||gen_random_uuid()||'.test',true) RETURNING id",
            &[],
        )
        .await?
        .get(0);
    let email = format!("{name}@drive1-{domain}.test");
    c.batch_execute("BEGIN").await?;
    let user: i64 = c
        .query_one(
            "INSERT INTO users(username,email,display_name,password_hash,domain_id) VALUES($1,$1,$2,'x',$3) RETURNING id",
            &[&email, &name, &domain],
        )
        .await?
        .get(0);
    let mut mailbox: i64 = c
        .query_one("SELECT nextval('mailboxes_id_seq')", &[])
        .await?
        .get(0);
    if mailbox == user {
        mailbox = c
            .query_one("SELECT nextval('mailboxes_id_seq')", &[])
            .await?
            .get(0);
    }
    // Pin the canonical DATE default too: complete snapshots must survive midnight.
    c.execute(
        "INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary,sending_quota_reset_at) VALUES($1,$2,$3,$4,$5,'personal',true,DATE '2026-10-31')",
        &[&mailbox, &user, &domain, &email, &name],
    )
    .await?;
    let calendar: i64 = c
        .query_one(
            "INSERT INTO calendars(mailbox_id,name,is_default) VALUES($1,'Drive1 calendar',true) RETURNING id",
            &[&mailbox],
        )
        .await?
        .get(0);
    c.batch_execute("COMMIT").await?;
    Ok(Principal {
        user,
        mailbox,
        domain,
        calendar,
        email,
    })
}
async fn cleanup(c: &tokio_postgres::Client, p: &Principal) -> Result<(), BoxError> {
    c.execute("DELETE FROM calendars WHERE mailbox_id=$1", &[&p.mailbox])
        .await?;
    c.execute(
        "DELETE FROM sharing_defaults WHERE created_by=$1 OR (owner_scope='user' AND owner_ref=$1)",
        &[&p.user],
    )
    .await?;
    c.batch_execute(&format!(
        "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE user_id={0} OR before_state->>'actor'='drive1@test'; DELETE FROM mailbox_audit_log WHERE mailbox_id={1}; COMMIT;",
        p.user, p.mailbox
    ))
    .await?;
    c.batch_execute(&format!(
        "BEGIN; DELETE FROM mailboxes WHERE id={0} AND user_id={1}; DELETE FROM users WHERE id={1}; COMMIT;",
        p.mailbox, p.user
    ))
    .await?;
    c.execute("DELETE FROM domains WHERE id=$1", &[&p.domain])
        .await?;
    Ok(())
}
fn token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let h = B.encode(json!({"alg":"ES256","kid":"test-es256-1","typ":"JWT"}).to_string());
    let b = B.encode(json!({"uid":user,"email":"drive1@test","admin":true,"perms":["sharing.read","sharing.manage"],"typ":"access","jti":"drive1-test","fam":"drive1-test","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600}).to_string());
    let s: p256::ecdsa::Signature = SigningKey::from_slice(&[0x11; 32])
        .unwrap()
        .sign(format!("{h}.{b}").as_bytes());
    format!("{h}.{b}.{}", B.encode(s.to_bytes()))
}
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let case = case.trim_end_matches("-state-v2");
    let db = Db::for_case("drive1").ok_or("sharing requires a disposable database")?;
    let c = db.connect().await?;
    let a = principal(&c, "owner").await?;
    let b = principal(&c, "foreign").await?;
    let mut secondary_mailbox = None;
    let mut created_role = None;
    let mut toggle_before = None;
    let mut jit_before = None;
    let mut reason_before: Option<Vec<String>> = None;
    let mut fault_schema = None;
    let mut worker_dsn = db.worker_dsn().to_owned();
    let mut partial_wire = None;
    let mut commit_wire = None;
    let mut partial_armed = None;
    let mut server = None;
    let operation = async {
        let (method, canonical, success) = match route {
            "overview" => ("GET", "/me/sharing", 200),
            "grant" => ("POST", "/me/sharing/delegates", 201),
            "revoke" => ("DELETE", "/me/sharing/delegates/{userId}", 204),
            "set_default" => ("PUT", "/me/sharing/default", 200),
            "clear_default" => ("DELETE", "/me/sharing/default/{id}", 204),
            "list_defaults" => ("GET", "/admin/sharing/defaults", 200),
            "create_default" => ("POST", "/admin/sharing/defaults", 200),
            "delete_default" => ("DELETE", "/admin/sharing/defaults/{id}", 204),
            "oversight" => ("GET", "/admin/sharing/users/{id}", 200),
            "audit" => ("GET", "/admin/sharing/audit", 200),
            _ => unreachable!(),
        };
        if canonical.starts_with("/admin/") {
            let role: i64 = c
                .query_one(
                    "INSERT INTO admin_role_groups(name,permissions) VALUES ('drive1-'||$1::bigint::text,ARRAY['sharing.read','sharing.manage']) RETURNING id",
                    &[&a.user],
                )
                .await?
                .get(0);
            c.execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id) VALUES($1,$2)",
                &[&a.user, &role],
            )
            .await?;
            created_role = Some(role);
            if matches!(case, "scoped-foreign" | "scoped-list") {
                c.execute(
                    "UPDATE admin_role_groups SET domain_scope=$2 WHERE id=$1",
                    &[&role, &a.domain],
                )
                .await?;
            }
            if case == "expired" {
                c.execute(
                    "UPDATE admin_role_assignments SET expires_at=now()-interval '1 second' WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            if case == "jit-dormant" {
                jit_before = Some(
                    c.query_one(
                        "SELECT enabled FROM feature_toggles WHERE key='rbac.jit'",
                        &[],
                    )
                    .await?
                    .get::<_, bool>(0),
                );
                c.execute(
                    "UPDATE feature_toggles SET enabled=true WHERE key='rbac.jit'",
                    &[],
                )
                .await?;
                c.execute(
                    "UPDATE admin_role_assignments SET eligible=true,activated_until=NULL WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
        }
        if route == "overview" && case == "success" {
            // The same grantee has a different permission outside the revoke target.
            let secondary: i64 = c
                .query_one(
                    "INSERT INTO mailboxes(user_id,domain_id,email,display_name,type,is_primary) VALUES($1,$2,$3,'Secondary','personal',false) RETURNING id",
                    &[&a.user, &a.domain, &format!("secondary-{}", a.email)],
                )
                .await?
                .get(0);
            secondary_mailbox = Some(secondary);
            c.execute(
                "INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by) VALUES($1,$2,'send_as',$3)",
                &[&secondary, &b.user, &a.user],
            )
            .await?;
        }
        if route != "grant" {
            c.execute(
                "INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by,granted_at) VALUES($1,$2,'read',$3,'2026-01-01T00:00:00Z')",
                &[&a.mailbox, &b.user, &a.user],
            )
            .await?;
        }
        c.execute(
            "INSERT INTO calendar_acls(calendar_id,user_id,permission) VALUES($1,$2,'read')",
            &[&a.calendar, &b.user],
        )
        .await?;
        let target_default: i64 = if matches!(
            route,
            "clear_default" | "list_defaults" | "delete_default" | "oversight"
        ) || case == "defaults"
            || case.starts_with("query-fault-")
            || case.starts_with("parse-fault-")
        {
            c.query_one(
                "INSERT INTO sharing_defaults(resource,owner_scope,owner_ref,audience,audience_ref,level,created_by) VALUES('calendar','user',$1,'everyone',$2,'read',$1) RETURNING id",
                &[&if case == "scoped-foreign" { b.user } else { a.user }, &if case == "scoped-foreign" { b.domain } else { a.domain }],
            )
            .await?
            .get(0)
        } else {
            0
        };
        if case == "defaults" {
            let enabled: bool = c
                .query_one(
                    "SELECT enabled FROM feature_toggles WHERE key='sharing.defaults'",
                    &[],
                )
                .await?
                .get(0);
            toggle_before = Some(enabled);
            c.execute(
                "UPDATE feature_toggles SET enabled=true WHERE key='sharing.defaults'",
                &[],
            )
            .await?;
            c.execute(
                "INSERT INTO sharing_defaults(resource,owner_scope,owner_ref,audience,audience_ref,level,created_by) VALUES('calendar','org',$1,'everyone',$1,'freebusy',$2)",
                &[&a.domain, &a.user],
            )
            .await?;
        }
        if case == "scoped-list" {
            c.execute(
                "INSERT INTO sharing_defaults(resource,owner_scope,owner_ref,audience,audience_ref,level,created_by) VALUES('calendar','user',$1,'everyone',$2,'read',$1)",
                &[&b.user, &b.domain],
            )
            .await?;
        }
        if matches!(case, "reason-required" | "reason-present") {
            reason_before = Some(
                c.query_one(
                    "SELECT reason_required_areas FROM audit_policy WHERE id=1",
                    &[],
                )
                .await?
                .get(0),
            );
            c.execute(
                "UPDATE audit_policy SET reason_required_areas=ARRAY['sharing'] WHERE id=1",
                &[],
            )
            .await?;
        }
        if case == "partial-rows" {
            c.execute(
                "INSERT INTO calendar_acls(calendar_id,user_id,permission) VALUES($1,$2,'freebusy')",
                &[&a.calendar, &a.user],
            )
            .await?;
        }
        if route == "audit" {
            c.execute(
                "SELECT mailbox_delegate_grant($1,$2,$3,'send_as')",
                &[&a.user, &a.mailbox, &b.email],
            )
            .await?;
        }
        if let Some(table) = case
            .strip_prefix("query-fault-")
            .or_else(|| case.strip_prefix("parse-fault-"))
            .or_else(|| (case == "audit-fault").then_some("audit-fault"))
        {
            let (dsn, schema) = plant_fault(&c, &db, table, a.user).await?;
            worker_dsn = dsn;
            fault_schema = Some(schema);
        }
        if matches!(case, "commit-before" | "commit-after") {
            ledger("Plan shared Drive COMMIT-loss proxy on assigned worker DB")?;
            let cut = if case == "commit-after" {
                common::commit::CommitCut::AfterCommit
            } else {
                common::commit::CommitCut::BeforeCommit
            };
            let (dsn, task) = common::commit::commit_cut_proxy(db.worker_dsn(), cut).await;
            worker_dsn = dsn;
            commit_wire = Some(task);
        }
        if case == "partial-rows" {
            ledger("Plan shared Drive partial-row PostgreSQL wire proxy on assigned DB")?;
            let (dsn, armed, task) = drive_wire::partial_rows(db.worker_dsn()).await;
            worker_dsn = dsn;
            partial_wire = Some(task);
            partial_armed = Some(armed);
        }
        if let Some(armed) = partial_armed.as_ref() {
            armed.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if case.starts_with("query-fault-") || case == "audit-fault" {
            let schema = fault_schema.as_ref().unwrap();
            c.batch_execute(&format!("UPDATE {schema}.control SET armed=true"))
                .await?;
        }
        if let Some(table) = case.strip_prefix("parse-fault-") {
            let schema = fault_schema.as_ref().unwrap();
            let column = match table {
                "mailbox_delegates" | "calendar_acls" => "permission",
                "sharing_defaults" => "level",
                "admin_audit_log" => "occurred_at",
                _ => return Err("unknown parse fault".into()),
            };
            let relation = format!("public.{table}");
            let columns: String = c
                .query_one(
                    "SELECT string_agg(quote_ident(attname),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid=$1::text::regclass AND attnum>0 AND NOT attisdropped AND attname<>$2",
                    &[&relation, &column],
                )
                .await?
                .get(0);
            c.batch_execute(&format!(
                "DROP VIEW {schema}.{table}; CREATE VIEW {schema}.{table} WITH (security_invoker=true) AS SELECT {columns} FROM public.{table}; GRANT SELECT ON {schema}.{table} TO setjoin_worker"
            ))
            .await?;
        }

        let mut listener = db.listen(&format!("calendar:{}", a.mailbox)).await?;
        let mut foreign_listener = db.listen(&format!("calendar:{}", b.mailbox)).await?;
        let app =
            common::patient_exec(db.app_dsn(), 1)?.with_audit_keys("22".repeat(32), String::new());
        let worker =
            common::patient_worker(&worker_dsn, 1)?.with_audit_keys("22".repeat(32), String::new());
        let adapter = setjoin_http_adapters::drive::DriveRoute {
            tx_factory: common::tx_factory_with(&app, &worker),
            exec: app,
            worker,
            store: None,
            keys: std::sync::Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
        };
        let routes = RouteTable::default().with(adapter);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )?;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        server = Some(tokio::spawn(gateway.serve(l)));
        let mut wire_body = if route == "create_default" {
            json!({"ownerScope":"org","ownerRef":a.domain,"audience":"everyone","audienceRef":a.domain,"level":"read"}).to_string()
        } else if route == "grant" {
            json!({"granteeEmail":b.email,"permission":"read"}).to_string()
        } else if route == "set_default" {
            json!({"audience":"everyone","level":"read"}).to_string()
        } else {
            String::new()
        };
        if case == "foreign" && route == "grant" {
            wire_body = json!({"granteeEmail":a.email,"permission":"read","mailboxId":a.mailbox,"userId":a.user}).to_string();
        }
        if case == "foreign" && route == "set_default" {
            wire_body = json!({"audience":"everyone","level":"read","ownerRef":a.user,"userId":a.user,"mailboxId":a.mailbox}).to_string();
        }
        if case == "invalid" && matches!(method, "POST" | "PUT") {
            wire_body = "{".into();
        }
        if case == "wrong-type" {
            wire_body = match route {
                "grant" => json!({"granteeEmail":b.email,"permission":23}).to_string(),
                "set_default" => {
                    r#"{"audience":"everyone","audienceRef":"bad","level":"read"}"#.into()
                }
                _ => r#"{"ownerScope":"org","ownerRef":"bad"}"#.into(),
            };
        }
        if case == "missing-fields" {
            wire_body = "{}".into();
        }
        if case == "null-body" {
            wire_body = "null".into();
        }
        if case == "bad-permission" {
            wire_body = json!({"granteeEmail":b.email,"permission":"invalid"}).to_string();
        }
        if case == "missing-grantee" {
            wire_body =
                json!({"granteeEmail":"missing@drive1.test","permission":"read"}).to_string();
        }
        if case == "bad-default" {
            wire_body =
                json!({"ownerScope":"org","ownerRef":a.domain,"audience":"everyone","audienceRef":a.domain,"level":"invalid"}).to_string();
        }
        if case == "explicit-audience" {
            wire_body =
                json!({"audience":"everyone","audienceRef":a.domain,"level":"read"}).to_string();
        }
        if case == "scoped-foreign" && route == "create_default" {
            wire_body = json!({"ownerScope":"org","ownerRef":b.domain,"audience":"everyone","audienceRef":b.domain,"level":"read"}).to_string();
        }
        if case == "language" {
            wire_body = "{".into();
        }
        if case == "large-trailer" {
            wire_body.push_str(&" ".repeat((1 << 20) + 128));
        }
        if case == "oversize-value" {
            let mut body: Value = serde_json::from_str(&wire_body)?;
            body["future"] = Value::String("x".repeat(1 << 20));
            wire_body = body.to_string();
        }
        if case == "trailing-json" {
            wire_body = match route {
                "grant" => format!(
                    r#"{{"granteeEmail":{},"permiſſion":"read","permission":null,"future":1e400,"future2":"\ud800"}} trailing"#,
                    serde_json::to_string(&b.email)?
                ),
                "set_default" => r#"{"AUDIENCE":"everyone","LeVeL":"read","level":null,"ownerRef":"ignored","future":1e400} []"#.into(),
                _ => format!(
                    r#"{{"ownerScope":"org","OWNERREF":{},"ownerRef":null,"audience":"everyone","audienceRef":{},"level":"read","future":1e400}} trailing"#,
                    a.domain, a.domain
                ),
            };
        }
        let mut request_path = format!(
            "/api{}",
            canonical.replace("{userId}", &b.user.to_string()).replace(
                "{id}",
                &if route == "oversight" {
                    if case == "scoped-foreign" {
                        b.user.to_string()
                    } else if case == "missing" {
                        i64::MAX.to_string()
                    } else {
                        a.user.to_string()
                    }
                } else {
                    target_default.to_string()
                }
            )
        ) + &if route == "audit" {
            format!("?user_id={}", a.user)
        } else {
            String::new()
        };
        if case == "invalid" {
            if canonical.contains('{') {
                request_path = request_path
                    .split('?')
                    .next()
                    .unwrap()
                    .rsplit_once('/')
                    .map(|(p, _)| format!("{p}/bad"))
                    .unwrap();
            } else {
                request_path.push_str(if request_path.contains('?') {
                    "&limit=bad&offset=bad"
                } else {
                    "?user_id=bad&limit=bad&offset=bad"
                });
            }
        }
        if case == "offset-overflow" {
            request_path.push_str("&offset=9999999999999999999999999999999999999");
        }
        if case == "malformed-filter" {
            request_path = format!(
                "/api/admin/sharing/audit?user_id={};bad=1&user_id={}",
                a.user, b.user
            );
        }
        let actual_path = request_path
            .split('?')
            .next()
            .unwrap()
            .strip_prefix("/api")
            .unwrap()
            .to_owned();

        let fixture = Sharing {
            owner: &a,
            foreign: &b,
            route,
            case,
            path: &actual_path,
        };
        for attempt in 0..if case == "repeat" { 2 } else { 1 } {
            let before = snapshot(&c, &a, &b).await?;
            let start = clock(&c).await?;
            let receipts = crate::common::operation_receipts(&c).await?;
            let response = common::send(
                addr,
                Request::builder()
                    .method(method)
                    .uri(request_path.clone())
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            token(if case == "foreign" { b.user } else { a.user })
                        ),
                    )
                    .header("content-type", "application/json")
                    .header("x-request-id", "drive1-sharing")
                    .header(
                        "x-audit-reason",
                        if case == "reason-required" {
                            ""
                        } else {
                            "drive1 justification"
                        },
                    )
                    .header(
                        "accept-language",
                        if case == "language" {
                            "zh-CN, en;q=0.8"
                        } else {
                            "en"
                        },
                    )
                    .body(common::full(wire_body.clone()))?,
            )
            .await;

            if let Some(armed) = partial_armed.as_ref() {
                assert!(
                    !armed.load(std::sync::atomic::Ordering::SeqCst),
                    "missing row then late error"
                );
            }
            let after = snapshot(&c, &a, &b).await?;
            let window = Window {
                start,
                end: clock(&c).await?,
            };
            let notifications = events(&mut listener, &mut foreign_listener, &c).await?;
            let mut expected = before.clone();
            let mut expected_events = json!([]);
            let (status, body) = if let Some((status, body)) = fixture.failure(attempt) {
                if case == "commit-after" {
                    fixture.apply(&mut expected, &after, &mut expected_events, window, attempt)?;
                } else if case == "reason-required" {
                    let mut audit = Audit::new(
                        "sensitive_action.reason_missing",
                        "",
                        json!(a.user),
                        Value::Null,
                    );
                    audit.ip = json!("127.0.0.1");
                    audit.notes = json!("sharing.manage");
                    audit.append(&mut expected, &after, window)?;
                } else if fixture.denied() {
                    let mut audit =
                        Audit::new("console.denied", "console", Value::Null, Value::Null);
                    let permission = if method == "GET" {
                        "sharing.read|sharing.manage"
                    } else {
                        "sharing.manage"
                    };
                    audit.before = json!({"actor":"drive1@test","target":actual_path,"missingPermission":permission});
                    audit.notes = json!(actual_path);
                    audit.append(&mut expected, &after, window)?;
                }
                (status, body)
            } else {
                let body = if method == "GET" {
                    fixture.read(&c, &before).await?
                } else {
                    fixture.apply(&mut expected, &after, &mut expected_events, window, attempt)?
                };
                (success, body)
            };
            let headers = response.headers().clone();
            let actual = response.status().as_u16();
            let bytes = common::body_bytes(response).await;
            let media = match status {
                201 | 204 => None,
                400.. => Some("application/problem+json"),
                _ => Some("application/json"),
            };
            check::reply(actual, &headers, &bytes, status, media)?;
            let mut extra = Vec::new();
            if body["instance"].as_str().is_some_and(|s| !s.is_empty()) {
                extra.push((
                    "content-language",
                    if case == "language" { "zh-CN" } else { "en" },
                ));
            }
            if let Some(task) = commit_wire.take() {
                let cut = tokio::time::timeout(std::time::Duration::from_secs(5), task).await???;
                let committed = case == "commit-after";
                assert_eq!(cut == common::commit::CommitCut::AfterCommit, committed);
                assert!(!headers.contains_key("x-operation-id"));
                ledger("Reaped sharing COMMIT-loss proxy")?;
            }
            assert_eq!(crate::common::operation_receipts(&c).await?, receipts);
            check::api_headers(&headers, "drive1-sharing", &extra)?;
            if media.is_none() {
                assert!(bytes.is_empty());
            } else {
                check::same("sharing response", &body, &serde_json::from_slice(&bytes)?)?;
            }
            check::same("sharing state", &expected, &after)?;
            check::same("calendar notices", &expected_events, &notifications)?;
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
            return Err(format!("invalid host metrics {metrics}").into());
        }
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(operation).catch_unwind().await;
    if let Some(task) = server {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = commit_wire {
        task.abort();
        let _ = task.await;
        ledger("Reaped failed shared Drive COMMIT proxy")?;
    }
    if let Some(task) = partial_wire {
        task.abort();
        let _ = task.await;
        ledger("Reaped shared Drive partial-row proxy and its owned connection tasks")?;
    }
    if let Some(enabled) = jit_before {
        c.execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='rbac.jit'",
            &[&enabled],
        )
        .await?;
    }
    if let Some(enabled) = toggle_before {
        c.execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='sharing.defaults'",
            &[&enabled],
        )
        .await?;
    }
    if let Some(areas) = reason_before {
        c.execute(
            "UPDATE audit_policy SET reason_required_areas=$1 WHERE id=1",
            &[&areas],
        )
        .await?;
    }
    if let Some(schema) = fault_schema {
        c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        ledger(&format!("Removed private fault schema {schema}"))?;
    }
    if let Some(role) = created_role {
        c.batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_role_assignments WHERE role_group_id={role}; COMMIT;"
        ))
        .await?;
        c.execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
            .await?;
    }
    if let Some(secondary) = secondary_mailbox {
        c.execute(
            "DELETE FROM mailboxes WHERE id=$1 AND user_id=$2 AND NOT is_primary",
            &[&secondary, &a.user],
        )
        .await?;
    }
    cleanup(&c, &a).await?;
    cleanup(&c, &b).await?;
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

async fn snapshot(c: &Client, a: &Principal, b: &Principal) -> Result<Value, BoxError> {
    let mut out = json!({});
    for (name, sql, (one, two)) in [
        (
            "delegates",
            "SELECT to_jsonb(t)::text FROM mailbox_delegates t WHERE mailbox_id IN($1,$2) ORDER BY mailbox_id,user_id,permission",
            (a.mailbox, b.mailbox),
        ),
        (
            "calendar_acls",
            "SELECT to_jsonb(t)::text FROM calendar_acls t WHERE calendar_id IN($1,$2) ORDER BY calendar_id,user_id",
            (a.calendar, b.calendar),
        ),
        ("defaults", "SELECT to_jsonb(t)::text FROM sharing_defaults t WHERE created_by IN($1,$2) ORDER BY id", (a.user, b.user)),
        ("calendars", "SELECT to_jsonb(t)::text FROM calendars t WHERE mailbox_id IN($1,$2) ORDER BY mailbox_id,id", (a.mailbox, b.mailbox)),
        ("mailboxes", "SELECT to_jsonb(t)::text FROM mailboxes t WHERE id IN($1,$2) ORDER BY id", (a.mailbox, b.mailbox)),
        (
            "entity_state",
            "SELECT to_jsonb(t)::text FROM jmap_entity_state t WHERE mailbox_id IN($1,$2) ORDER BY mailbox_id,datatype",
            (a.mailbox, b.mailbox),
        ),
        (
            "journal",
            "SELECT to_jsonb(t)::text FROM jmap_changes_journal t WHERE mailbox_id IN($1,$2) ORDER BY mailbox_id,datatype,state_seq,entity_id",
            (a.mailbox, b.mailbox),
        ),
        ("revocations", "SELECT to_jsonb(t)::text FROM scope_revocations t WHERE user_id IN($1,$2) ORDER BY id", (a.user, b.user)),
        (
            "audit",
            "SELECT (to_jsonb(t)-'checksum')::text FROM admin_audit_log t WHERE user_id IN($1,$2) OR (action='console.denied' AND before_state->>'actor'='drive1@test') ORDER BY id",
            (a.user, b.user),
        ),
    ] {
        let entries = c.query(sql, &[&one, &two]).await?;
        out[name] = json!(entries.iter().map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0))).collect::<Result<Vec<_>, _>>()?);
    }
    let invalid: i64 = c
        .query_one(
            "SELECT count(*) FROM admin_audit_log t CROSS JOIN LATERAL verify_audit_chain(t.id,t.id) v WHERE (t.user_id IN($1,$2) OR (t.action='console.denied' AND t.before_state->>'actor'='drive1@test')) AND NOT v.valid",
            &[&a.user, &b.user],
        )
        .await?
        .get(0);
    assert_eq!(invalid, 0, "core audit chain");
    Ok(out)
}

struct Audit<'a> {
    action: &'a str,
    kind: &'a str,
    actor: Value,
    target: Value,
    ip: Value,
    before: Value,
    after: Value,
    notes: Value,
}
impl<'a> Audit<'a> {
    fn new(action: &'a str, kind: &'a str, actor: Value, target: Value) -> Self {
        Self {
            action,
            kind,
            actor,
            target,
            ip: Value::Null,
            before: Value::Null,
            after: Value::Null,
            notes: Value::Null,
        }
    }
    fn append(self, wanted: &mut Value, actual: &Value, window: Window) -> Result<(), BoxError> {
        let new = appended(wanted, actual, "audit")?;
        let when = window.time(new, "occurred_at")?;
        push(
            wanted,
            "audit",
            json!({"id":new["id"],"occurred_at":when,"user_id":self.actor,"ip":self.ip,"action":self.action,"target_type":self.kind,"target_id":self.target,"before_state":self.before,"after_state":self.after,"notes":self.notes}),
        )
    }
}

struct Sharing<'a> {
    owner: &'a Principal,
    foreign: &'a Principal,
    route: &'a str,
    case: &'a str,
    path: &'a str,
}
impl Sharing<'_> {
    fn denied(&self) -> bool {
        self.path.starts_with("/admin/")
            && matches!(self.case, "foreign" | "expired" | "jit-dormant")
    }
    fn failure(&self, attempt: usize) -> Option<(u16, Value)> {
        let path = if self.path.starts_with("/admin/") {
            self.path
        } else {
            ""
        };
        let (status, detail, code) = match (self.route, self.case) {
            _ if self.denied() => return Some((403, check::problem(403, "", "Forbidden"))),
            (_, "reason-required") => {
                return Some((400, check::problem(400, "", "reason_required")))
            }
            (_, "commit-before" | "commit-after") => {
                return Some((503, check::problem(503, "", "commit outcome unknown")))
            }
            ("oversight", "missing" | "scoped-foreign") => (404, "user not found", ""),
            (_, "scoped-foreign") => (
                403,
                "Sharing default target is outside your domain scope",
                "BZ116",
            ),
            ("clear_default", "foreign") => (
                403,
                "sharing.manage required to clear a non-self sharing default",
                "BZ116",
            ),
            ("clear_default" | "delete_default", "repeat") if attempt > 0 => {
                (404, "notFound", "BZ114")
            }
            ("grant", "wrong-type" | "missing-fields" | "invalid" | "trailing-json") => {
                (400, "granteeEmail and permission are required", "")
            }
            ("grant", "missing-grantee") => (404, "notFound", "BZ114"),
            ("grant", "bad-permission") => (400, "Invalid delegate permission level", "BZ115"),
            ("revoke" | "oversight", "invalid") => (400, "invalid user id", ""),
            ("clear_default" | "delete_default", "invalid") => (400, "invalid id", ""),
            (
                "create_default" | "set_default",
                "invalid" | "language" | "trailing-json" | "wrong-type" | "oversize-value"
                | "large-trailer" | "null-body",
            ) => (400, "invalid JSON", ""),
            (_, "bad-default") => (400, "Invalid sharing-default scope/audience/level", "BZ117"),
            (_, "audit-fault") => (500, "request failed", ""),
            (_, "query-fault-mailboxes") => (500, "mailbox not found", ""),
            (_, name)
                if name.starts_with("query-fault-")
                    || name.starts_with("parse-fault-")
                    || name == "partial-rows" =>
            {
                (500, "database error", "")
            }
            _ => return None,
        };
        let mut p = check::problem(status, path, detail);
        if !path.is_empty() && !code.is_empty() {
            p["type"] = json!(format!(
                "https://setjoin.com/problems/reducer/{}",
                code.to_lowercase()
            ));
            p["code"] = json!(code);
            p["retryable"] = json!(false);
            p["remediation"] = json!(match code {
                "BZ114" => "Refresh the target identifier and retry only if the resource still exists.",
                "BZ116" => "Complete the required authorization, approval, or recovery step before retrying.",
                _ => "Correct the request fields and retry.",
            });
        }
        Some((status, p))
    }

    async fn read(&self, c: &Client, before: &Value) -> Result<Value, BoxError> {
        let (a, b) = (self.owner, self.foreign);
        if self.route == "audit" {
            if matches!(self.case, "offset-overflow" | "malformed-filter") {
                return Ok(json!([]));
            }
            let seed = rows(before, "audit")?
                .iter()
                .find(|r| r["action"] == "mailbox_delegate_granted" && r["user_id"] == a.user)
                .ok_or("missing delegate audit")?;
            let at = seed["occurred_at"]
                .as_str()
                .ok_or("missing seed timestamp")?
                .parse::<jiff::Timestamp>()?
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            return Ok(
                json!([{"id":seed["id"],"occurredAt":at,"userEmail":a.email,"userId":a.user,"action":"mailbox_delegate_granted","targetType":"mailbox_delegate","targetId":a.mailbox,"afterState":{"mailbox_id":a.mailbox,"grantee_user_id":b.user,"permission":"send_as"}}]),
            );
        }
        let delegates = json!([{"userId":b.user,"email":b.email,"name":"foreign","permission":"read","grantedAt":"2026-01-01 00:00:00+00"}]);
        let grants = json!([{"calendarId":a.calendar,"calendarName":"Drive1 calendar","userEmail":b.email,"userName":"foreign","level":"read"}]);
        let defaults = rows(before, "defaults")?;
        if self.route == "overview" {
            if self.case == "foreign" {
                return Ok(
                    json!({"delegates":[],"calendarGrants":[],"myDefaults":[],"inheritedDefaults":[],"defaultsEnabled":false}),
                );
            }
            let mut own = json!([]);
            let mut inherited = json!([]);
            if self.case == "defaults" {
                own = json!([{"id":defaults[0]["id"],"ownerScope":"user","audience":"everyone","audienceRef":a.domain,"level":"read"}]);
                inherited = json!([{"id":defaults[1]["id"],"ownerScope":"org","audience":"everyone","audienceRef":a.domain,"level":"freebusy"}]);
            }
            return Ok(
                json!({"delegates":delegates,"calendarGrants":grants,"myDefaults":own,"inheritedDefaults":inherited,"defaultsEnabled":self.case=="defaults"}),
            );
        }
        let (when, domain): (String, String) = {
            let r = c
                .query_one(
                    "SELECT sd.updated_at::text,d.name FROM sharing_defaults sd JOIN domains d ON d.id=sd.audience_ref WHERE sd.created_by=$1 AND sd.owner_ref=$1 AND sd.audience_ref=$2",
                    &[&a.user, &a.domain],
                )
                .await?;
            (r.get(0), r.get(1))
        };
        let list = self.route == "list_defaults";
        let visible = json!([{"id":defaults[0]["id"],"resource":"calendar","ownerScope":"user","ownerRef":a.user,"ownerLabel":if list {a.email.as_str()}else{""},"audience":"everyone","audienceRef":a.domain,"audienceLabel":if list{domain.as_str()}else{""},"level":"read","createdBy":a.user,"updatedAt":when}]);
        if list {
            return Ok(visible);
        }
        assert_eq!(self.route, "oversight");
        Ok(
            json!({"userId":a.user,"email":a.email,"displayName":"owner","delegates":delegates,"calendarGrants":grants,"defaults":visible}),
        )
    }

    fn apply(
        &self,
        wanted: &mut Value,
        after: &Value,
        events: &mut Value,
        window: Window,
        attempt: usize,
    ) -> Result<Value, BoxError> {
        let (actor, other) = if self.case == "foreign" {
            (self.foreign, self.owner)
        } else {
            (self.owner, self.foreign)
        };
        let mut body = Value::Null;
        let audit = match self.route {
            "grant" => {
                if attempt != 0 {
                    return Ok(body);
                }
                let new = appended(wanted, after, "delegates")?;
                let when = window.time(new, "granted_at")?;
                let grant = uuid(&new["grant_instance"])?;
                push(
                    wanted,
                    "delegates",
                    json!({
                        "mailbox_id": actor.mailbox,
                        "user_id": other.user,
                        "granted_by": actor.user,
                        "permission": "read",
                        "granted_at": when,
                        "grant_instance": grant,
                    }),
                )?;
                let mut audit = Audit::new(
                    "mailbox_delegate_granted",
                    "mailbox_delegate",
                    json!(actor.user),
                    json!(actor.mailbox),
                );
                audit.after = json!({"mailbox_id":actor.mailbox,"grantee_user_id":other.user,"permission":"read"});
                audit
            }
            "revoke" => {
                if self.case == "foreign" || attempt != 0 {
                    return Ok(body);
                }
                wanted["delegates"] = json!([]);
                let revocation = appended(wanted, after, "revocations")?;
                let when = window.time(revocation, "occurred_at")?;
                push(
                    wanted,
                    "revocations",
                    json!({
                        "id": revocation["id"],
                        "occurred_at": when,
                        "user_id": other.user,
                        "scope_kind": "mailbox",
                        "scope_id": actor.mailbox,
                        "subtree_anchor_id": null,
                        "reason": "delegate_revoked",
                        "notes_acl_version": null,
                    }),
                )?;
                let mut audit = Audit::new(
                    "mailbox_delegate_revoked",
                    "mailbox_delegate",
                    json!(actor.user),
                    json!(actor.mailbox),
                );
                audit.before = json!({"mailbox_id":actor.mailbox,"grantee_user_id":other.user,"permissions":["read"]});
                audit
            }
            "set_default" | "create_default" => {
                let is_user = self.route == "set_default";
                let mut fields = json!({"resource":"calendar","owner_scope":if is_user{"user"}else{"org"},"owner_ref":if is_user{actor.user}else{actor.domain},"audience":"everyone","audience_ref":actor.domain,"level":"read"});
                let row = if attempt == 0 {
                    appended(wanted, after, "defaults")?
                } else {
                    &after["defaults"][0]
                };
                let when = window.time(row, "updated_at")?;
                let id = if attempt == 0 {
                    row["id"].clone()
                } else {
                    wanted["defaults"][0]["id"].clone()
                };
                assert!(id.as_i64().is_some_and(|id| id > 0));
                let mut audit = Audit::new(
                    "sharing_default_set",
                    "sharing_default",
                    json!(actor.user),
                    id.clone(),
                );
                audit.after = fields.clone();
                if attempt == 0 {
                    fields["id"] = id.clone();
                    fields["created_at"] = when.clone();
                    fields["updated_at"] = when.clone();
                    fields["created_by"] = json!(actor.user);
                    push(wanted, "defaults", fields)?;
                } else {
                    audit.before = wanted["defaults"][0].clone();
                    wanted["defaults"][0]["updated_at"] = when.clone();
                }
                if is_user {
                    self.calendar(wanted, events, actor, when)?;
                }
                body = json!({"id":id});
                audit
            }
            "clear_default" | "delete_default" => {
                let mut audit = Audit::new(
                    "sharing_default_cleared",
                    "sharing_default",
                    json!(actor.user),
                    wanted["defaults"][0]["id"].clone(),
                );
                audit.before = wanted["defaults"][0].clone();
                wanted["defaults"] = json!([]);
                let when = window.time(&after["calendars"][0], "updated_at")?;
                self.calendar(wanted, events, actor, when)?;
                audit
            }
            _ => return Err("unknown sharing command".into()),
        };
        audit.append(wanted, after, window)?;
        Ok(body)
    }
    fn calendar(
        &self,
        wanted: &mut Value,
        events: &mut Value,
        actor: &Principal,
        when: Value,
    ) -> Result<(), BoxError> {
        let cal = wanted["calendars"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["id"] == actor.calendar)
            .ok_or("missing owner calendar")?;
        let bumped = cal["jmap_state"].as_i64().unwrap() + 1;
        patch(cal, json!({"updated_at":when,"jmap_state":bumped}))?;
        let state = wanted["entity_state"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["mailbox_id"] == actor.mailbox && r["datatype"] == "Calendar")
            .ok_or("missing Calendar state")?;
        let seq = state["seq"].as_i64().unwrap() + 1;
        state["seq"] = json!(seq);
        push(
            wanted,
            "journal",
            json!({"mailbox_id":actor.mailbox,"datatype":"Calendar","state_seq":seq,"entity_id":actor.calendar,"op":"updated","created_at":when,"collection_id":null,"resource_uid":null,"imap_uid":null}),
        )?;
        wanted["journal"].as_array_mut().unwrap().sort_by(|a, b| {
            let key = |r: &Value| {
                (
                    r["mailbox_id"].as_i64(),
                    r["datatype"].to_string(),
                    r["state_seq"].as_i64(),
                )
            };
            key(a).cmp(&key(b))
        });
        *events = json!([{"channel":if actor.user==self.owner.user{"owner"}else{"foreign"},"payload":{"event":"calendar_shared","calendar_id":actor.calendar,"event_id":null}}]);
        Ok(())
    }
}
#[tokio::test]
async fn overview_invalid() -> Result<(), BoxError> {
    run("overview", "invalid").await
}

#[tokio::test]
async fn grant_foreign() -> Result<(), BoxError> {
    run("grant", "foreign").await
}

#[tokio::test]
async fn grant_invalid() -> Result<(), BoxError> {
    run("grant", "invalid").await
}

#[tokio::test]
async fn revoke_foreign() -> Result<(), BoxError> {
    run("revoke", "foreign").await
}

#[tokio::test]
async fn revoke_invalid() -> Result<(), BoxError> {
    run("revoke", "invalid").await
}

#[tokio::test]
async fn set_default_foreign() -> Result<(), BoxError> {
    run("set_default", "foreign").await
}

#[tokio::test]
async fn set_default_invalid() -> Result<(), BoxError> {
    run("set_default", "invalid").await
}

#[tokio::test]
async fn clear_default_foreign() -> Result<(), BoxError> {
    run("clear_default", "foreign").await
}

#[tokio::test]
async fn clear_default_invalid() -> Result<(), BoxError> {
    run("clear_default", "invalid").await
}

#[tokio::test]
async fn list_defaults_foreign() -> Result<(), BoxError> {
    run("list_defaults", "foreign").await
}

#[tokio::test]
async fn list_defaults_invalid() -> Result<(), BoxError> {
    run("list_defaults", "invalid").await
}

#[tokio::test]
async fn create_default_foreign() -> Result<(), BoxError> {
    run("create_default", "foreign").await
}

#[tokio::test]
async fn create_default_invalid() -> Result<(), BoxError> {
    run("create_default", "invalid").await
}

#[tokio::test]
async fn delete_default_foreign() -> Result<(), BoxError> {
    run("delete_default", "foreign").await
}

#[tokio::test]
async fn delete_default_invalid() -> Result<(), BoxError> {
    run("delete_default", "invalid").await
}

#[tokio::test]
async fn oversight_foreign() -> Result<(), BoxError> {
    run("oversight", "foreign").await
}

#[tokio::test]
async fn oversight_invalid() -> Result<(), BoxError> {
    run("oversight", "invalid").await
}

#[tokio::test]
async fn audit_foreign() -> Result<(), BoxError> {
    run("audit", "foreign").await
}

#[tokio::test]
async fn audit_invalid() -> Result<(), BoxError> {
    run("audit", "invalid").await
}

async fn events(
    a: &mut setjoin_conformance::harness::Listener,
    b: &mut setjoin_conformance::harness::Listener,
    c: &tokio_postgres::Client,
) -> Result<Value, BoxError> {
    let mut out = Vec::new();
    for (channel, events) in [("owner", a.drain(c).await?), ("foreign", b.drain(c).await?)] {
        for event in events {
            out.push(json!({"channel":channel,"payload":serde_json::from_str::<Value>(&event)?}));
        }
    }
    Ok(json!(out))
}

#[tokio::test]
async fn grant_repeat() -> Result<(), BoxError> {
    run("grant", "repeat").await
}

#[tokio::test]
async fn revoke_repeat() -> Result<(), BoxError> {
    run("revoke", "repeat").await
}

#[tokio::test]
async fn set_default_repeat() -> Result<(), BoxError> {
    run("set_default", "repeat").await
}

#[tokio::test]
async fn clear_default_repeat() -> Result<(), BoxError> {
    run("clear_default", "repeat").await
}

#[tokio::test]
async fn create_default_repeat() -> Result<(), BoxError> {
    run("create_default", "repeat").await
}

#[tokio::test]
async fn delete_default_repeat() -> Result<(), BoxError> {
    run("delete_default", "repeat").await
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
#[tokio::test]
async fn overview_defaults() -> Result<(), BoxError> {
    run("overview", "defaults").await
}

#[tokio::test]
async fn grant_missing_fields() -> Result<(), BoxError> {
    run("grant", "missing-fields").await
}

#[tokio::test]
async fn grant_bad_permission() -> Result<(), BoxError> {
    run("grant", "bad-permission").await
}

#[tokio::test]
async fn grant_missing_grantee() -> Result<(), BoxError> {
    run("grant", "missing-grantee").await
}

#[tokio::test]
async fn grant_trailing_json() -> Result<(), BoxError> {
    run("grant", "trailing-json").await
}

#[tokio::test]
async fn set_default_wrong_type() -> Result<(), BoxError> {
    run("set_default", "wrong-type").await
}

#[tokio::test]
async fn set_default_bad_default() -> Result<(), BoxError> {
    run("set_default", "bad-default").await
}

#[tokio::test]
async fn set_default_explicit_audience() -> Result<(), BoxError> {
    run("set_default", "explicit-audience").await
}

#[tokio::test]
async fn set_default_trailing_json() -> Result<(), BoxError> {
    run("set_default", "trailing-json").await
}

#[tokio::test]
async fn create_default_wrong_type() -> Result<(), BoxError> {
    run("create_default", "wrong-type").await
}

#[tokio::test]
async fn create_default_bad_default() -> Result<(), BoxError> {
    run("create_default", "bad-default").await
}

#[tokio::test]
async fn create_default_trailing_json() -> Result<(), BoxError> {
    run("create_default", "trailing-json").await
}

#[tokio::test]
async fn create_default_scoped_foreign() -> Result<(), BoxError> {
    run("create_default", "scoped-foreign").await
}

#[tokio::test]
async fn delete_default_scoped_foreign() -> Result<(), BoxError> {
    run("delete_default", "scoped-foreign").await
}

#[tokio::test]
async fn oversight_scoped_foreign() -> Result<(), BoxError> {
    run("oversight", "scoped-foreign").await
}

#[tokio::test]
async fn list_defaults_scoped_list() -> Result<(), BoxError> {
    run("list_defaults", "scoped-list").await
}

#[tokio::test]
async fn list_defaults_expired() -> Result<(), BoxError> {
    run("list_defaults", "expired").await
}

#[tokio::test]
async fn list_defaults_jit_dormant() -> Result<(), BoxError> {
    run("list_defaults", "jit-dormant").await
}

#[tokio::test]
async fn oversight_missing() -> Result<(), BoxError> {
    run("oversight", "missing").await
}

#[tokio::test]
async fn create_default_language() -> Result<(), BoxError> {
    run("create_default", "language").await
}

#[tokio::test]
async fn create_default_reason_required() -> Result<(), BoxError> {
    run("create_default", "reason-required").await
}

#[tokio::test]
async fn create_default_reason_present() -> Result<(), BoxError> {
    run("create_default", "reason-present").await
}

#[tokio::test]
async fn delete_default_reason_required() -> Result<(), BoxError> {
    run("delete_default", "reason-required").await
}

#[tokio::test]
async fn delete_default_reason_present() -> Result<(), BoxError> {
    run("delete_default", "reason-present").await
}

async fn plant_fault(
    c: &tokio_postgres::Client,
    db: &Db,
    table: &str,
    user: i64,
) -> Result<(String, String), BoxError> {
    let schema = format!("sharing_fault_{user}");
    ledger(&format!(
        "Plan private query/audit fault schema {schema}, assigned DB only"
    ))?;
    if !matches!(
        table,
        "mailbox_delegates"
            | "calendar_acls"
            | "sharing_defaults"
            | "mailboxes"
            | "users"
            | "admin_audit_log"
            | "audit-fault"
    ) {
        return Err("unknown fault table".into());
    }
    c.batch_execute(&format!(
        "CREATE SCHEMA {schema}; GRANT USAGE ON SCHEMA {schema} TO setjoin_app,setjoin_worker;"
    ))
    .await?;
    c.batch_execute(&format!(
        "CREATE TABLE {schema}.control(armed boolean NOT NULL); INSERT INTO {schema}.control VALUES(false); GRANT SELECT ON {schema}.control TO setjoin_app,setjoin_worker"
    ))
    .await?;
    let sql = if table == "audit-fault" {
        format!("CREATE FUNCTION {schema}.fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.user_id={user} AND (SELECT armed FROM {schema}.control) THEN RAISE EXCEPTION 'drive1 audit fault'; END IF; RETURN NEW; END $$; CREATE TRIGGER sharing_fault_{user} BEFORE INSERT ON public.admin_audit_log FOR EACH ROW EXECUTE FUNCTION {schema}.fail()")
    } else {
        format!("CREATE FUNCTION {schema}.fail() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN IF (SELECT armed FROM {schema}.control) THEN RAISE EXCEPTION 'drive1 query fault'; END IF; RETURN true; END $$; CREATE VIEW {schema}.{table} WITH (security_invoker=true) AS SELECT t.* FROM public.{table} t WHERE {schema}.fail(); GRANT SELECT ON {schema}.{table} TO setjoin_worker")
    };
    if let Err(e) = c.batch_execute(&sql).await {
        c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        return Err(e.into());
    }
    let dsn = if table == "audit-fault" {
        db.worker_dsn().to_owned()
    } else {
        format!(
            "{}{}options=-csearch_path%3D{}%2Cpublic",
            db.worker_dsn(),
            if db.worker_dsn().contains('?') {
                "&"
            } else {
                "?"
            },
            schema
        )
    };
    Ok((dsn, schema))
}

#[tokio::test]
async fn overview_query_fault_mailbox_delegates() -> Result<(), BoxError> {
    run("overview", "query-fault-mailbox_delegates").await
}

#[tokio::test]
async fn overview_query_fault_calendar_acls() -> Result<(), BoxError> {
    run("overview", "query-fault-calendar_acls").await
}

#[tokio::test]
async fn overview_query_fault_sharing_defaults() -> Result<(), BoxError> {
    run("overview", "query-fault-sharing_defaults").await
}

#[tokio::test]
async fn grant_query_fault_mailboxes() -> Result<(), BoxError> {
    run("grant", "query-fault-mailboxes").await
}

#[tokio::test]
async fn revoke_query_fault_mailboxes() -> Result<(), BoxError> {
    run("revoke", "query-fault-mailboxes").await
}

#[tokio::test]
async fn set_default_query_fault_users() -> Result<(), BoxError> {
    run("set_default", "query-fault-users").await
}

#[tokio::test]
async fn list_defaults_query_fault_sharing_defaults() -> Result<(), BoxError> {
    run("list_defaults", "query-fault-sharing_defaults").await
}

#[tokio::test]
async fn oversight_query_fault_users() -> Result<(), BoxError> {
    run("oversight", "query-fault-users").await
}

#[tokio::test]
async fn oversight_query_fault_mailbox_delegates() -> Result<(), BoxError> {
    run("oversight", "query-fault-mailbox_delegates").await
}

#[tokio::test]
async fn oversight_query_fault_calendar_acls() -> Result<(), BoxError> {
    run("oversight", "query-fault-calendar_acls").await
}

#[tokio::test]
async fn oversight_query_fault_sharing_defaults() -> Result<(), BoxError> {
    run("oversight", "query-fault-sharing_defaults").await
}

#[tokio::test]
async fn audit_query_fault_admin_audit_log() -> Result<(), BoxError> {
    run("audit", "query-fault-admin_audit_log").await
}

#[tokio::test]
async fn grant_audit_fault() -> Result<(), BoxError> {
    run("grant", "audit-fault").await
}

#[tokio::test]
async fn revoke_audit_fault() -> Result<(), BoxError> {
    run("revoke", "audit-fault").await
}

#[tokio::test]
async fn set_default_audit_fault() -> Result<(), BoxError> {
    run("set_default", "audit-fault").await
}

#[tokio::test]
async fn clear_default_audit_fault() -> Result<(), BoxError> {
    run("clear_default", "audit-fault").await
}

#[tokio::test]
async fn create_default_audit_fault() -> Result<(), BoxError> {
    run("create_default", "audit-fault").await
}

#[tokio::test]
async fn delete_default_audit_fault() -> Result<(), BoxError> {
    run("delete_default", "audit-fault").await
}

#[tokio::test]
async fn overview_partial_rows() -> Result<(), BoxError> {
    run("overview", "partial-rows").await
}

#[tokio::test]
async fn overview_parse_fault_mailbox_delegates() -> Result<(), BoxError> {
    run("overview", "parse-fault-mailbox_delegates").await
}

#[tokio::test]
async fn overview_parse_fault_calendar_acls() -> Result<(), BoxError> {
    run("overview", "parse-fault-calendar_acls").await
}

#[tokio::test]
async fn overview_parse_fault_sharing_defaults() -> Result<(), BoxError> {
    run("overview", "parse-fault-sharing_defaults").await
}

#[tokio::test]
async fn list_defaults_parse_fault_sharing_defaults() -> Result<(), BoxError> {
    run("list_defaults", "parse-fault-sharing_defaults").await
}

#[tokio::test]
async fn oversight_parse_fault_mailbox_delegates() -> Result<(), BoxError> {
    run("oversight", "parse-fault-mailbox_delegates").await
}

#[tokio::test]
async fn oversight_parse_fault_calendar_acls() -> Result<(), BoxError> {
    run("oversight", "parse-fault-calendar_acls").await
}

#[tokio::test]
async fn oversight_parse_fault_sharing_defaults() -> Result<(), BoxError> {
    run("oversight", "parse-fault-sharing_defaults").await
}

#[tokio::test]
async fn audit_parse_fault_admin_audit_log() -> Result<(), BoxError> {
    run("audit", "parse-fault-admin_audit_log").await
}

#[tokio::test]
async fn grant_success_state_v2() -> Result<(), BoxError> {
    run("grant", "success-state-v2").await
}

#[tokio::test]
async fn grant_foreign_state_v2() -> Result<(), BoxError> {
    run("grant", "foreign-state-v2").await
}

#[tokio::test]
async fn grant_invalid_state_v2() -> Result<(), BoxError> {
    run("grant", "invalid-state-v2").await
}

#[tokio::test]
async fn grant_repeat_state_v2() -> Result<(), BoxError> {
    run("grant", "repeat-state-v2").await
}

#[tokio::test]
async fn revoke_success_state_v2() -> Result<(), BoxError> {
    run("revoke", "success-state-v2").await
}

#[tokio::test]
async fn revoke_foreign_state_v2() -> Result<(), BoxError> {
    run("revoke", "foreign-state-v2").await
}

#[tokio::test]
async fn revoke_invalid_state_v2() -> Result<(), BoxError> {
    run("revoke", "invalid-state-v2").await
}

#[tokio::test]
async fn revoke_repeat_state_v2() -> Result<(), BoxError> {
    run("revoke", "repeat-state-v2").await
}

#[tokio::test]
async fn set_default_success_state_v2() -> Result<(), BoxError> {
    run("set_default", "success-state-v2").await
}

#[tokio::test]
async fn set_default_foreign_state_v2() -> Result<(), BoxError> {
    run("set_default", "foreign-state-v2").await
}

#[tokio::test]
async fn set_default_invalid_state_v2() -> Result<(), BoxError> {
    run("set_default", "invalid-state-v2").await
}

#[tokio::test]
async fn set_default_repeat_state_v2() -> Result<(), BoxError> {
    run("set_default", "repeat-state-v2").await
}

#[tokio::test]
async fn clear_default_success_state_v2() -> Result<(), BoxError> {
    run("clear_default", "success-state-v2").await
}

#[tokio::test]
async fn clear_default_foreign_state_v2() -> Result<(), BoxError> {
    run("clear_default", "foreign-state-v2").await
}

#[tokio::test]
async fn clear_default_invalid_state_v2() -> Result<(), BoxError> {
    run("clear_default", "invalid-state-v2").await
}

#[tokio::test]
async fn clear_default_repeat_state_v2() -> Result<(), BoxError> {
    run("clear_default", "repeat-state-v2").await
}

#[tokio::test]
async fn create_default_success_state_v2() -> Result<(), BoxError> {
    run("create_default", "success-state-v2").await
}

#[tokio::test]
async fn create_default_foreign_state_v2() -> Result<(), BoxError> {
    run("create_default", "foreign-state-v2").await
}

#[tokio::test]
async fn create_default_invalid_state_v2() -> Result<(), BoxError> {
    run("create_default", "invalid-state-v2").await
}

#[tokio::test]
async fn create_default_repeat_state_v2() -> Result<(), BoxError> {
    run("create_default", "repeat-state-v2").await
}

#[tokio::test]
async fn delete_default_success_state_v2() -> Result<(), BoxError> {
    run("delete_default", "success-state-v2").await
}

#[tokio::test]
async fn delete_default_foreign_state_v2() -> Result<(), BoxError> {
    run("delete_default", "foreign-state-v2").await
}

#[tokio::test]
async fn delete_default_invalid_state_v2() -> Result<(), BoxError> {
    run("delete_default", "invalid-state-v2").await
}

#[tokio::test]
async fn delete_default_repeat_state_v2() -> Result<(), BoxError> {
    run("delete_default", "repeat-state-v2").await
}

#[tokio::test]
async fn commit_before_remains_unknown_and_resolves_absent() -> Result<(), BoxError> {
    run("set_default", "commit-before").await
}
#[tokio::test]
async fn commit_after_remains_unknown_and_resolves_committed() -> Result<(), BoxError> {
    run("set_default", "commit-after").await
}

#[tokio::test]
async fn audit_offset_overflow() -> Result<(), BoxError> {
    run("audit", "offset-overflow").await
}

#[tokio::test]
async fn audit_malformed_filter() -> Result<(), BoxError> {
    run("audit", "malformed-filter").await
}

#[tokio::test]
async fn create_default_large_trailer() -> Result<(), BoxError> {
    run("create_default", "large-trailer").await
}

#[tokio::test]
async fn create_default_oversize_value() -> Result<(), BoxError> {
    run("create_default", "oversize-value").await
}

#[tokio::test]
async fn create_default_null_body() -> Result<(), BoxError> {
    run("create_default", "null-body").await
}

#[tokio::test]
async fn set_default_null_body() -> Result<(), BoxError> {
    run("set_default", "null-body").await
}
