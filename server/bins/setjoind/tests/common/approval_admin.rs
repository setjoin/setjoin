//! Admin policy state and audit checks.
use super::{admin_cases as admin, full, send, BoxError};
use serde_json::{json, Value};
use setjoin_admin_adapters::approvals::ApprovalsRoute;
use setjoin_conformance::check;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoin_pg::{AppPool, WorkerPool};
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub async fn serve(
    db: &Db,
) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), BoxError> {
    let exec = AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let worker_exec = WorkerPool::from_dsn(&db.dsn, 4)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let tx_factory = super::tx_factory(&exec, Some(&worker_exec));
    let route = ApprovalsRoute {
        exec,
        worker_exec,
        keys: Arc::new(super::recovery_keys()),
        issuer: "mailserver".into(),
        secret: b"approval-example-domain".to_vec(),
        tx_factory,
    };

    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(route),
    )?;
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = socket.local_addr()?;
    let server = tokio::spawn(gateway.serve(socket));

    Ok((address, server))
}
pub async fn policies_list() -> Result<(), BoxError> {
    policies_case("list", "success").await
}
pub async fn policies_list_case(kind: &str) -> Result<(), BoxError> {
    policies_case("list", kind).await
}

pub async fn policies_case(action: &str, kind: &str) -> Result<(), BoxError> {
    let kind = kind.strip_suffix("-qualified").unwrap_or(kind);
    let Some(db) = Db::for_case("approval-admin") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "appr1-admin").await?;
    let b = fixture::account(&owner, "appr1-member").await?;
    let role: i64 = owner.query_one(
        "INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['approvals.view','approvals.manage']) RETURNING id",
        &[&format!("appr1-admin-{}", a.user)],
    ).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    let spec = json!({"kind":"named","user_id":b.user}).to_string();
    let policy: i64 = owner.query_one(
        "INSERT INTO approval_policies(consumer_type,name,enabled,priority,conditions,requires_approval,approver_spec,created_at,updated_at) VALUES('hr.leave','Policy <one>',true,1,'{}',true,$1::text::jsonb,'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z') RETURNING id", &[&spec],
    ).await?.get(0);
    let audit_request = if action == "audit" {
        owner
            .execute(
                "UPDATE admin_role_groups SET domain_scope=$2 WHERE id=$1",
                &[&role, &a.domain],
            )
            .await?;
        Some(owner.query_one("INSERT INTO approval_requests(consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,created_at,expires_at,domain_id) VALUES('hr.leave',$1,'Leave <audit>','{}','user',$2,'2026-10-01T12:00:00Z','2099-11-01T12:00:00Z',$3) RETURNING id",&[&a.user,&b.user,&a.domain]).await?.get::<_,i64>(0))
    } else {
        None
    };
    let caller = if kind == "foreign" { &b } else { &a };
    let query = if action == "audit" {
        if kind == "invalid" {
            "limit=bad&offset=-1"
        } else {
            "limit=50&offset=0"
        }
    } else if action != "list" {
        ""
    } else if kind == "invalid" {
        "consumer_type=identity.transition"
    } else {
        "consumer_type=hr.leave"
    };
    let method = match action {
        "create" | "reorder" => "POST",
        "update" => "PUT",
        "delete" => "DELETE",
        _ => "GET",
    };
    let pattern = if matches!(action, "update" | "delete") {
        "/admin/approval-policies/{id}"
    } else if action == "reorder" {
        "/admin/approval-policies/reorder"
    } else if action == "audit" {
        "/admin/approval-requests/audit"
    } else {
        "/admin/approval-policies"
    };
    let external_pattern = pattern.replace(
        "{id}",
        &if kind == "invalid" {
            "bad".into()
        } else {
            policy.to_string()
        },
    );
    let created_name = format!("Created <two> fixture-appr1-{}", a.user);
    let request_body = if action == "create" {
        json!({"consumerType":"hr.leave","name":created_name,"enabled":true,"conditions":{"leave_type":"annual"},"requiresApproval":true,"approverSpec":{"kind":"named","user_id":b.user}}).to_string()
    } else if action == "update" {
        json!({"name":"Policy <updated>","enabled":false}).to_string()
    } else if action == "reorder" {
        json!({"consumerType":if kind=="invalid"{"bad"}else{"hr.leave"},"orderedIds":[policy]})
            .to_string()
    } else {
        String::new()
    };
    let request_body = if action == "create" && kind == "invalid" {
        json!({"consumerType":"hr.leave","name":created_name,"conditions":[],"approverSpec":{}})
            .to_string()
    } else {
        request_body
    };

    let request_body = match kind {
        "trailing" => format!("{request_body} []"),
        "duplicate" | "unknown" | "other-operation" => {
            let mut value: Value = serde_json::from_str(&request_body)?;
            let extra = match kind {
                "duplicate" => {
                    if action == "reorder" {
                        "consumerType"
                    } else {
                        "name"
                    }
                }
                "other-operation" => {
                    if action == "reorder" {
                        "enabled"
                    } else {
                        "orderedIds"
                    }
                }
                _ => "notAField",
            };
            if kind == "duplicate" {
                format!("{{\"{extra}\":\"extra\",{}", &request_body[1..])
            } else {
                value[extra] = if extra == "enabled" {
                    json!(true)
                } else {
                    json!([policy])
                };
                value.to_string()
            }
        }
        _ => request_body,
    };
    let fault_schema = if action == "create" && kind == "priority-conflict" {
        let schema = format!("fixture_appr1_policy_fault_{}", a.user);
        owner.batch_execute(&format!("CREATE SCHEMA {schema}; CREATE FUNCTION {schema}.fail_insert() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN IF NEW.name=TG_ARGV[0] THEN RAISE EXCEPTION 'deterministic concurrent priority collision' USING ERRCODE='23505'; END IF; RETURN NEW; END; $fault$; CREATE TRIGGER {schema} BEFORE INSERT ON approval_policies FOR EACH ROW EXECUTE FUNCTION {schema}.fail_insert('{created_name}');")).await?;
        Some(schema)
    } else {
        None
    };
    let receipts_before = receipt_ids(&owner).await?;
    let mut audit_ids: Vec<i64> = vec![];
    let result = async {

        let (address, server) = serve(&db).await?;
        for step in 0..=usize::from(kind == "repeat") {
            let mut expected = policy_rows(&owner, policy, &created_name).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let mut created = db.listen("approval_created").await?;
            let mut decided = db.listen("approval_decided").await?;
            let uri = format!(
                "/api{external_pattern}{}{}",
                if query.is_empty() { "" } else { "?" },
                query
            );
            let mut builder = hyper::Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "mail.test")
                .header("x-request-id", admin::REQUEST)
                .header(
                    "authorization",
                    format!("Bearer {}", admin_token(caller.user)),
                );
            if method != "GET" {
                builder = builder
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json");
            }
            let response = send(address, builder.body(full(request_body.clone()))?).await;

            let reply = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let after = policy_rows(&owner, policy, &created_name).await?;
            audit_ids.extend(window.audits.iter().filter_map(|r| r["id"].as_i64()));
            let mut audits = vec![];
            let mut audit = admin::audit(
                a.user,
                &format!("approval_policy_{action}"),
                "approval_policy",
                policy,
            );
            audit["ip"] = json!("127.0.0.1");
            audit["notes"] = json!("");
            let path = &external_pattern;
            if kind == "foreign" {
                reply.problem(&check::problem(403, "", "Forbidden"))?;
                let perm = if method == "GET" {
                    "approvals.view|approvals.manage"
                } else {
                    "approvals.manage"
                };
                audits.push(admin::denied(path, perm));
            } else if matches!(
                kind,
                "trailing" | "duplicate" | "unknown" | "other-operation"
            ) {
                reply.problem(&check::problem(400, path, "invalid JSON"))?;
            } else if kind == "invalid" && action != "audit" {
                reply.problem(&check::problem(
                    400,
                    path,
                    match action {
                        "list" => "invalid consumer_type",
                        "create" => "conditions must be a JSON object",
                        "reorder" => "invalid consumerType",
                        _ => "invalid policy id",
                    },
                ))?;
            } else if kind == "priority-conflict" {
                reply.problem(&admin::typed(
                    409,
                    path,
                    "conflict",
                    "Conflict",
                    "priority conflict — try again",
                ))?;
            } else {
                match action{
                "audit"=>reply.expect(200,&json!([{"id":audit_request,"consumerType":"hr.leave","requesterUserId":a.user,"subject":"Leave <audit>",
                    "status":"pending","approverKind":"user","approverRef":b.user,"createdAt":"2026-10-01 12:00:00+00","expiresAt":"2099-11-01 12:00:00+00"}]))?,
                "list"=>reply.expect(200,&json!([{"id":policy,"consumerType":"hr.leave","name":"Policy <one>","enabled":true,"priority":1,"conditions":{},
                    "requiresApproval":true,"approverSpec":{"kind":"named","user_id":b.user},"createdAt":"2026-10-01 12:00:00+00","updatedAt":"2026-10-01 12:00:00+00"}]))?,
                "create"=>{
                    let id=reply.json()?["id"].as_i64().filter(|id|*id>policy).ok_or("missing policy id")?;
                    reply.expect(201,&json!({"id":id}))?;
                    let now=window.timestamp(&after.last().ok_or("new policy")?["created_at"]).await?;
                    expected.push(json!({"approver_spec":{"kind":"named","user_id":b.user},"conditions":{"leave_type":"annual"},"consumer_type":"hr.leave",
                        "created_at":now,"enabled":true,"id":id,"name":created_name,"priority":2+step,"requires_approval":true,"updated_at":now}));
                    audit["target_id"]=json!(id);
                    audit["after_state"]=json!({"consumerType":"hr.leave","id":id,"name":created_name});
                    audits.push(audit);
                }
                "update"|"reorder"=>{
                    reply.empty(204)?;
                    let row=expected.first_mut().ok_or("seeded policy")?;
                    row["updated_at"]=window.timestamp(&after.first().ok_or("updated policy")?["updated_at"]).await?;
                    if action=="update"{
                        row["enabled"]=json!(false);
                        row["name"]=json!("Policy <updated>");
                        audit["after_state"]=json!({"id":policy,"name":row["name"]});
                    }else{
                        audit["target_id"]=Value::Null;
                        audit["after_state"]=json!({"consumerType":"hr.leave","orderedIds":[policy]});
                    }
                    audits.push(audit);
                }
                "delete" if step>0=>reply.problem(&check::problem(404,path,"policy not found"))?,
                "delete"=>{
                    reply.empty(204)?;
                    expected.clear();
                    audits.push(audit);
                }
                _=>return Err("unknown approval admin action".into())
            }
            }
            check::same("policy rows", &json!(expected), &json!(after))?;
            window.verify(&audits, &[])?;
            if !created.drain(&owner).await?.is_empty() || !decided.drain(&owner).await?.is_empty() {
                return Err("policy changed an approval request".into());
            }
        }
        server.abort();
        Ok::<_, BoxError>(())
    }.await;
    if let Some(schema) = fault_schema {
        owner
            .batch_execute(&format!(
                "DROP TRIGGER {schema} ON approval_policies; DROP SCHEMA {schema} CASCADE"
            ))
            .await?;
    }
    if let Some(id) = audit_request {
        owner
            .execute("DELETE FROM approval_requests WHERE id=$1", &[&id])
            .await?;
    }
    let ids = policy_rows(&owner, policy, &created_name)
        .await?
        .iter()
        .filter_map(|r| r["id"].as_i64())
        .collect::<Vec<_>>();
    owner
        .execute("DELETE FROM approval_policies WHERE id=ANY($1)", &[&ids])
        .await?;
    if !audit_ids.is_empty() {
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
            .await?;
        owner
            .execute(
                "DELETE FROM admin_audit_log WHERE id=ANY($1)",
                &[&audit_ids],
            )
            .await?;
        owner.batch_execute("COMMIT").await?;
    }
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 second' WHERE role_group_id=$1",&[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    for id in receipt_ids(&owner).await?.difference(&receipts_before) {
        owner
            .execute(
                "DELETE FROM rust_operation_receipts WHERE operation_id=$1::text::uuid",
                &[&id],
            )
            .await?;
    }
    super::remove_blob_account(&owner, &a).await?;
    super::remove_blob_account(&owner, &b).await?;
    result
}
async fn receipt_ids(
    owner: &tokio_postgres::Client,
) -> Result<std::collections::BTreeSet<String>, BoxError> {
    Ok(owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F10'",
            &[],
        )
        .await?
        .into_iter()
        .map(|r| r.get(0))
        .collect())
}
async fn policy_rows(
    owner: &tokio_postgres::Client,
    policy: i64,
    name: &str,
) -> Result<Vec<Value>, BoxError> {
    owner
        .query(
            "SELECT to_jsonb(p)::text FROM approval_policies p WHERE id=$1 OR name=$2 ORDER BY id",
            &[&policy, &name],
        )
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = super::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["untrusted.claim"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let header = fields[0];
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{header}.{payload}").as_bytes());
    format!(
        "{header}.{payload}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}
