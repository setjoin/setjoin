//! Member invitations require approval before issuing credentials.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::guests::GuestsRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;
pub async fn run(kind: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("guests-submit") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "guests1-member").await?;
    let b = fixture::account(&owner, "guests1-approver").await?;
    let flags = owner
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key=ANY($1)",
            &[&vec!["feature.guest_accounts", "approval.guest_invite"]],
        )
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=true WHERE key=ANY($1)",
            &[&vec!["feature.guest_accounts", "approval.guest_invite"]],
        )
        .await?;
    let policy:i64=owner.query_one("INSERT INTO approval_policies(consumer_type,name,priority,conditions,approver_spec) VALUES('guest.invite',$1,9999,jsonb_build_object('host_domain_id',$2::bigint),jsonb_build_object('kind','named','user_id',$3::bigint)) RETURNING id",&[&format!("guests1-{}",a.user),&a.domain,&b.user]).await?.get(0);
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
    if kind == "off" {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='approval.guest_invite'",
                &[],
            )
            .await?;
    }
    if kind == "no-policy" {
        owner
            .execute(
                "UPDATE approval_policies SET enabled=false WHERE id=$1",
                &[&policy],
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
        let foreign: String = owner
            .query_one("SELECT email FROM users WHERE id=$1", &[&b.user])
            .await?
            .get(0);
        let body = if kind == "invalid" {
            "{\"invitedEmail\":\"bad\"}".into()
        } else {
            json!({"invitedEmail":if kind=="foreign"{foreign.as_str()}else{"  New.Guest@Outside.Test  "},"message":"  Please review <guest>  "}).to_string()
        };
        let body = match kind {
            "bad-json" => "{".into(),
            "trailing" => format!("{body} {{}}"),
            _ => body,
        };

        let path = "/me/guest-invites";
        let guests = async || -> Result<Vec<i64>, BoxError> {
            Ok(owner.query("SELECT user_id FROM guest_accounts WHERE host_domain_id = ANY($1) ORDER BY user_id",&[&vec![a.domain,b.domain]]).await?.iter().map(|r|r.get(0)).collect())
        };
        for _ in 0..if kind == "repeat" { 2 } else { 1 } {
            let window = admin::Window::open(&db, &owner).await?;
            let accounts = guests().await?;
            let mut expected=owner.query("SELECT to_jsonb(t)::text FROM approval_requests t WHERE requester_user_id=$1 ORDER BY id",&[&a.user]).await?.iter().map(|r|serde_json::from_str::<Value>(&r.get::<_,String>(0))).collect::<Result<Vec<_>,_>>()?;
            let mut notifications = db.listen("approval_created").await?;
            let response = common::send(
                address,
                Request::builder()
                    .method("POST")
                    .uri("/api/me/guest-invites")
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(a.user)),
                    )
                    .body(common::full(body.clone()))?,
            )
            .await;
            let rows=owner.query("SELECT to_jsonb(t)::text FROM approval_requests t WHERE requester_user_id=$1 ORDER BY id",&[&a.user]).await?.iter().map(|r|serde_json::from_str::<Value>(&r.get::<_,String>(0))).collect::<Result<Vec<_>,_>>()?;
            let notify = notifications
                .drain(&owner)
                .await?
                .iter()
                .map(|s| serde_json::from_str::<Value>(s))
                .collect::<Result<Vec<_>, _>>()?;

            let reply = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let mut audit = vec![];
            let mut notices = vec![];
            let error = match kind {
                "invalid" => Some(check::problem(400, path, "invalid email")),
                "bad-json" | "trailing" => Some(check::problem(400, path, "invalid JSON")),
                "off" => Some(check::problem(404, path, "not found")),
                "foreign" => Some(admin::reducer(409, path, "BZ221", "conflict")),
                "no-policy" => Some(check::problem(
                    422,
                    path,
                    "no guest invite approval policy is configured",
                )),
                "success" | "repeat" => None,
                _ => return Err("unhandled member invitation".into()),
            };
            if let Some(problem) = error {
                reply.problem(&problem)?;
            } else {
                let id = reply.json()?["requestId"]
                    .as_i64()
                    .filter(|&id| id > 0)
                    .ok_or("missing request id")?;
                reply.expect(201, &json!({"requestId":id}))?;
                let subject = "Invite guest new.guest@outside.test";
                let request = rows.last().ok_or("missing approval")?;
                let created = window.timestamp(&request["created_at"]).await?;
                let expires:String=owner.query_one("SELECT to_jsonb($1::text::timestamptz+coalesce((SELECT value::int FROM system_config WHERE key='approval.request_ttl_minutes'),2880)*interval '1 minute')#>>'{}'",&[&created.as_str().ok_or("timestamp")?]).await?.get(0);
                expected.push(json!({"approver_kind":"user","approver_ref":b.user,"consumer_type":"guest.invite","created_at":created,"decided_at":null,"decided_by_user_id":null,"decision_comment":null,"domain_id":a.domain,"expires_at":expires,"id":id,"payload":{"invited_email":"new.guest@outside.test","message":"Please review <guest>","requester_name":"guests1-member"},"policy_id":policy,"requester_user_id":a.user,"revision":1,"status":"pending","subject":subject}));
                let mut event = admin::audit(a.user, "approval_created", "approval_request", id);
                event["after_state"] = json!({"consumer_type":"guest.invite","subject":subject});
                audit.push(event);
                notices.push(json!({"consumer_type":"guest.invite","request_id":id}));
            }
            check::same("created events", &json!(notices), &json!(notify))?;
            check::same("approval requests", &json!(expected), &json!(rows))?;
            check::same("guest accounts", &json!(accounts), &json!(guests().await?))?;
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
            "DELETE FROM approval_requests WHERE requester_user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM approval_policies WHERE id=$1", &[&policy])
        .await?;
    owner
        .batch_execute("BEGIN;SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_audit_log WHERE id>$1 AND user_id=$2",
            &[&last, &a.user],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F11' AND operation_id::text<>ALL($1)",&[&receipts]).await?;
    for row in flags {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                &[&row.get::<_, String>(0), &row.get::<_, bool>(1)],
            )
            .await?;
    }
    common::remove_blob_account(&owner, &b).await?;
    common::remove_blob_account(&owner, &a).await?;
    result
}
