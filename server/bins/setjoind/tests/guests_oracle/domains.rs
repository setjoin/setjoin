//! Organization-wide guest allowlist, through authenticated HTTP and complete row effects.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::guests::GuestsRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("guests-domains") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "guests1-admin").await?;
    let b = fixture::account(&owner, "guests1-other").await?;
    let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['guests.view','guests.manage']) RETURNING id",&[&format!("guests1-{}",a.user)]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    let domain = format!("guests1-{}.outside.test", a.user);
    let email: String = owner
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await?
        .get(0);
    let enabled: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?;
    let last: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F11'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    if action == "remove" {
        owner.execute("INSERT INTO guest_invite_domains(domain,host_domain_id,added_by,added_by_email) VALUES($1,$2,$3,$4)",&[&domain,&a.domain,&a.user,&email]).await?;
    }
    if kind == "off" {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.guest_accounts'",
                &[],
            )
            .await?;
    }

    let result = async {
        let adapter = {
            let __tx_app = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
                .map_err(|e| e.0)?
                .with_audit_keys("22".repeat(32), String::new());
            let __tx_worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
                .map_err(|e| e.0)?
                .with_audit_keys("22".repeat(32), String::new());
            GuestsRoute {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                exec: __tx_app,
                worker: __tx_worker,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                lifecycle: None,
                delivery: None,
            }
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
        let method = if action == "remove" { "DELETE" } else { "POST" };
        let pattern = if action == "remove" {
            "/admin/guest-invite-domains/{domain}"
        } else {
            "/admin/guest-invite-domains"
        };
        let path = if action == "remove" {
            format!(
                "/admin/guest-invite-domains/{}",
                if kind == "invalid" {
                    "-bad.test"
                } else {
                    &domain
                }
            )
        } else {
            pattern.into()
        };
        let body = if kind == "invalid" {
            json!({"domain":"-bad.test"}).to_string()
        } else {
            json!({"domain":format!("  {}  ",domain.to_uppercase())}).to_string()
        };
        let body = if kind == "bad-json" { "{".into() } else { body };

        for step in 0..if kind == "repeat" { 2 } else { 1 } {
            let mut expected = rows(&owner, &domain).await?;
            let state = states(&owner, &[a.mailbox, b.mailbox]).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let response = common::send(
                address,
                Request::builder()
                    .method(method)
                    .uri(format!("/api{path}"))
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            super::admin_token(if kind == "foreign" { b.user } else { a.user })
                        ),
                    )
                    .body(common::full(body.clone()))?,
            )
            .await;

            let reply = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let result = rows(&owner, &domain).await?;
            let mut audit = vec![];
            match (action, kind) {
                (_, "foreign") => {
                    audit.push(admin::denied(&path, "guests.manage"));
                    reply.problem(&check::problem(403, "", "Forbidden"))?;
                }
                (_, "off") => reply.problem(&check::problem(404, &path, "not found"))?,
                (_, "bad-json") => reply.problem(&check::problem(400, &path, "domain is required"))?,
                ("add", "invalid") => reply.problem(&check::problem(
                    400,
                    &path,
                    "validation failed for domain: domain label starts with hyphen",
                ))?,
                ("remove", "invalid") => {
                    reply.problem(&check::problem(400, &path, "invalid domain"))?
                }
                ("add", _) => {
                    reply.expect(201, &json!({"domain":domain}))?;
                    if step == 0 {
                        let at = window
                            .timestamp(&result.first().ok_or("missing domain")?["created_at"])
                            .await?;
                        expected.push(json!({"added_by":a.user,"added_by_email":email,"created_at":at,"domain":domain,"host_domain_id":a.domain}));
                    }
                }
                ("remove", _) => {
                    reply.empty(204)?;
                    expected.clear();
                }
                _ => return Err("unexpected domain action".into()),
            }
            check::same("allowlist", &json!(expected), &json!(result))?;
            check::same(
                "mailbox state",
                &json!(state),
                &json!(states(&owner, &[a.mailbox, b.mailbox]).await?),
            )?;
            window.verify(&audit, &[])?;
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
        server.abort();
        Ok::<_, BoxError>(())
    }.await;
    owner
        .execute(
            "DELETE FROM guest_invite_domains WHERE domain=$1",
            &[&domain],
        )
        .await?;
    owner
        .batch_execute("BEGIN;SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute("DELETE FROM admin_audit_log WHERE id>$1", &[&last])
        .await?;
    owner.batch_execute("COMMIT").await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F11' AND operation_id::text<>ALL($1)",&[&receipts]).await?;
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1",&[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
            &[&enabled],
        )
        .await?;
    common::remove_blob_account(&owner, &b).await?;
    common::remove_blob_account(&owner, &a).await?;
    result
}
async fn rows(c: &tokio_postgres::Client, domain: &str) -> Result<Vec<Value>, BoxError> {
    c.query(
        "SELECT to_jsonb(t)::text FROM guest_invite_domains t WHERE domain=$1",
        &[&domain],
    )
    .await?
    .iter()
    .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
    .collect()
}
async fn states(c: &tokio_postgres::Client, ids: &[i64]) -> Result<Vec<Value>, BoxError> {
    c.query("SELECT jsonb_build_object('mailbox',id,'email',jmap_email_state,'tags',jmap_mailbox_state)::text FROM mailboxes WHERE id=ANY($1) ORDER BY id",&[&ids]).await?.iter().map(|r|serde_json::from_str(&r.get::<_,String>(0)).map_err(Into::into)).collect()
}
