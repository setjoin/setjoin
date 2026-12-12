//! Observe committed effects at the public HTTP seam, independently of the domain crate.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_admin_adapters::guests::GuestsRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let kind = kind.strip_suffix("-qualified").unwrap_or(kind);
    let Some(db) = Db::for_case("guests-write") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "guests1-admin").await?;
    let b = fixture::account(&owner, "guests1-other").await?;
    let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,ARRAY['guests.view','guests.manage'],$2) RETURNING id",&[&format!("guests1-{}",a.user),&a.domain]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    let profile:i64=owner.query_one("INSERT INTO guest_profiles(host_domain_id,name,apps,created_at,updated_at) VALUES($1,'Profile <one>',ARRAY['chat'],'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z') RETURNING id",&[&a.domain]).await?.get(0);
    if kind == "foreign" {
        owner
            .execute(
                "UPDATE admin_role_groups SET domain_scope=$2 WHERE id=$1",
                &[&role, &b.domain],
            )
            .await?;
    }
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
    let audit_start: i64 = owner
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
    let schema = format!("guest_read_failure_{}", a.user);
    if kind == "read-fault" {
        owner.batch_execute(&format!("CREATE SCHEMA {schema};CREATE FUNCTION {schema}.guest_profile_get(bigint,bigint) RETURNS jsonb LANGUAGE plpgsql AS $fault$ BEGIN RAISE EXCEPTION 'private fixture diagnostic' USING ERRCODE='P0001'; END $fault$;")).await?;

        owner
            .batch_execute(&format!(
                "GRANT USAGE ON SCHEMA {schema} TO setjoin_app,setjoin_worker"
            ))
            .await?;
    }
    let dsn = |value: &str| {
        if kind == "read-fault" {
            format!(
                "{value}{}options=-csearch_path%3D{schema}%2Cpublic",
                if value.contains('?') { "&" } else { "?" }
            )
        } else {
            value.to_owned()
        }
    };

    let result = async {
        let exec = setjoin_pg::AppPool::from_dsn(&dsn(db.app_dsn()), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn(&dsn(db.worker_dsn()), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = GuestsRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            exec,
            worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            lifecycle: None,
            delivery: None,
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
        let (method, pattern) = if action == "profile-delete" {
            ("DELETE", "/admin/guest-profiles/{id}")
        } else if action == "profile-update" {
            ("PUT", "/admin/guest-profiles/{id}")
        } else {
            ("POST", "/admin/guest-profiles")
        };
        let path = pattern.replace(
            "{id}",
            &if kind == "invalid" {
                "bad".into()
            } else {
                profile.to_string()
            },
        );
        let mut body=json!({"hostDomainId":a.domain,"name":"Created <one>","canPost":false,"historyFromJoin":true,"allowDownload":false,"allowMeetCreate":false,"allowMeetHost":false,"canInitiateDm":false,"allowNativeShell":true,"defaultExpiryDays":null,"apps":["chat","meet"]}).to_string();
        if action == "profile-delete" {
            body.clear();
        }
        if kind == "invalid" {
            body = "{}".into();
        }
        match kind {
            "missing-days" => body = body.replace("\"defaultExpiryDays\":null,", ""),
            "missing-apps" => body = body.replace("\"apps\":[\"chat\",\"meet\"],", ""),
            "null-apps" => body = body.replace("[\"chat\",\"meet\"]", "null"),
            "bad-host" => {
                body = body.replace(
                    &format!("\"hostDomainId\":{}", a.domain),
                    "\"hostDomainId\":0",
                )
            }
            "null-body" => body = "null".into(),
            "null-item" => body = body.replace("[\"chat\",\"meet\"]", "[\"chat\",null]"),
            "bad-apps" => body = body.replace("[\"chat\",\"meet\"]", "42"),
            "surrogate" => body = body.replace("Created <one>", r"Created \ud800"),
            "raw-days" => {
                body = body.replace("\"defaultExpiryDays\":null", "\"defaultExpiryDays\":1e400")
            }
            "folded" => {
                for key in [
                    "hostDomainId",
                    "name",
                    "canPost",
                    "historyFromJoin",
                    "allowDownload",
                    "allowMeetCreate",
                    "allowMeetHost",
                    "canInitiateDm",
                    "allowNativeShell",
                    "defaultExpiryDays",
                    "apps",
                ] {
                    body = body.replace(
                        &format!("\"{key}\""),
                        &format!("\"{}\"", key.to_uppercase()),
                    );
                }
            }
            "null-duplicate" => body = format!("{},\"canPost\":null}}", body.trim_end_matches('}')),
            "primitive-null" => {
                body = format!("{},\"hostDomainId\":null}}", body.trim_end_matches('}'))
            }
            "trailing" => body.push_str(" {}"),
            "unknown" => body = format!("{},\"actorUserId\":424242}}", body.trim_end_matches('}')),
            _ => {}
        }

        for step in 0..if kind == "repeat" { 2 } else { 1 } {
            let label = if kind == "repeat" && step == 0 {
                "success"
            } else {
                kind
            };
            let mut expected = profiles(&owner, a.domain).await?;
            let others = profiles(&owner, b.domain).await?;
            let state = states(&owner, &[a.mailbox, b.mailbox]).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let mut revoked = db.listen("session_revoke").await?;
            let reply =
                admin::Reply::read(request(address, method, &path, &body, a.user).await?).await?;
            let window = window.collect().await?;
            let result = profiles(&owner, a.domain).await?;
            let mut audit = vec![];
            let failure = match (action, label) {
                (_, "foreign") | ("profile-delete", "repeat") => {
                    Some(admin::reducer(404, &path, "BZ170", "notFound"))
                }
                ("profile-create", "repeat") => {
                    Some(admin::reducer(422, &path, "BZ224", "unprocessable"))
                }
                (_, "read-fault") => Some(check::problem(500, &path, "database error")),
                (_, "success" | "repeat") => None,
                _ => {
                    let error = match (action, label) {
                        ("profile-create", "invalid" | "bad-host") => "invalid hostDomainId",
                        (_, "invalid") => "invalid id",
                        (_, "null-item" | "bad-apps" | "null-apps") => "apps must be an array",
                        (_, "missing-apps") => "apps is required",
                        (_, "missing-days") => "defaultExpiryDays is required",
                        (
                            _,
                            "surrogate" | "raw-days" | "unknown" | "folded" | "null-body"
                            | "null-duplicate" | "primitive-null" | "trailing",
                        ) => "invalid JSON body",
                        _ => return Err(format!("unhandled fixture {label}").into()),
                    };
                    Some(check::problem(400, &path, error))
                }
            };
            if let Some(value) = failure {
                reply.problem(&value)?;
            } else if action == "profile-delete" {
                reply.empty(204)?;
                expected.retain(|r| r["id"] != profile);
                let mut event = admin::audit(a.user, "guest.profile_delete", "guest_profile", profile);
                event["before_state"] = super::settings(a.domain, false);
                audit.push(event);
            } else {
                let create = action == "profile-create";
                let (status, id, event_name) = if create {
                    let id = reply.json()?["id"]
                        .as_i64()
                        .filter(|&id| id > 0 && id != profile)
                        .ok_or("new profile id")?;
                    (201, id, "guest.profile_create")
                } else {
                    (200, profile, "guest.profile_update")
                };
                let saved = result
                    .iter()
                    .find(|item| item["id"] == id)
                    .ok_or("profile absent")?;
                let created = if create {
                    window.timestamp(&saved["created_at"]).await?
                } else {
                    json!(super::FIXED)
                };
                let updated = window.timestamp(&saved["updated_at"]).await?;
                reply.expect(
                    status,
                    &super::profile_body(a.domain, true, id, &created, &updated),
                )?;
                let mut event = admin::audit(a.user, event_name, "guest_profile", id);
                event["after_state"] = super::settings(a.domain, true);
                let row = json!({"id":id,"host_domain_id":a.domain,"apps":["chat","meet"],"name":"Created <one>","can_post":false,"history_from_join":true,"allow_download":false,"allow_meet_create":false,"allow_meet_host":false,"allow_native_shell":true,"can_initiate_dm":false,"default_expiry_days":null,"created_at":created,"updated_at":updated});
                if create {
                    expected.push(row);
                } else {
                    event["before_state"] = super::settings(a.domain, step != 0);
                    *expected
                        .iter_mut()
                        .find(|r| r["id"] == profile)
                        .ok_or("initial profile")? = row;
                }
                audit.push(event);
            }
            check::same("guest profiles", &json!(expected), &json!(result))?;
            check::same(
                "other profiles",
                &json!(others),
                &json!(profiles(&owner, b.domain).await?),
            )?;
            check::same(
                "mailbox state",
                &json!(state),
                &json!(states(&owner, &[a.mailbox, b.mailbox]).await?),
            )?;
            check::same(
                "session revocations",
                &json!([]),
                &json!(revoked.drain(&owner).await?),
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
    if kind == "read-fault" {
        owner
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
    }
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_audit_log WHERE id>$1 AND user_id=$2",
            &[&audit_start, &a.user],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    owner
        .execute(
            "DELETE FROM guest_profiles WHERE host_domain_id=$1",
            &[&a.domain],
        )
        .await?;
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
    common::remove_blob_account(&owner, &a).await?;
    common::remove_blob_account(&owner, &b).await?;
    result
}
async fn profiles(c: &tokio_postgres::Client, domain: i64) -> Result<Vec<Value>, BoxError> {
    c.query(
        "SELECT to_jsonb(p)::text FROM guest_profiles p WHERE host_domain_id=$1 ORDER BY id",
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
async fn request(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    user: i64,
) -> Result<Response<hyper::body::Incoming>, BoxError> {
    Ok(common::send(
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
                format!("Bearer {}", super::admin_token(user)),
            )
            .body(common::full(body.to_owned()))?,
    )
    .await)
}
