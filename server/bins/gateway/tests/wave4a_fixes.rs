//! Focused integration tests for Wave 4A Go-free bug fixes (#205, #206, #212, #216)
//! covering runtime paths not already exercised by the conformance suites:
//! - #205: omitted `answers` on a page with no required questions stores `{}` (not JSON `null`).
//! - #212: `DELETE /api/admin/migration/jobs/{id}` stops a running orchestrator job before deleting the row.
//! - #212: `GET /api/admin/migration/source/imap` decrypts validly encrypted `imap.defaults` instead of leaking `{"_enc": ...}`.
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_gateway::{
    calendar::{CalendarRoute, SubscriptionKick},
    migration::{MigrationRoute, Runner},
    migration_runner::{Config as RunnerConfig, Dialer, Orchestrator},
    recovery_worker::S3Store,
    Config, Gateway, RouteTable, TrustedProxies,
};
use setjoin_pg::AppPool;
use std::sync::Arc;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct NoKick;
impl SubscriptionKick for NoKick {
    fn kick(&self, _: i64, _: i64, _: String) {}
}

fn admin_token(user: i64) -> String {
    common::recovery_token_with(
        user,
        json!({"admin": true, "perms": ["forged.permission"], "auth_time": jiff::Timestamp::now().as_second()}),
    )
}

fn make_exec(dsn: &str) -> Result<AppPool, BoxError> {
    let patient = std::time::Duration::from_secs(30);
    setjoin_pg::AppPool::from_dsn_with(
        dsn,
        4,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map(|e| e.with_audit_keys("22".repeat(32), String::new()))
    .map_err(|e| e.0.into())
}

fn make_worker(dsn: &str) -> Result<setjoin_pg::WorkerPool, BoxError> {
    let patient = std::time::Duration::from_secs(30);
    setjoin_pg::WorkerPool::from_dsn_with(
        dsn,
        4,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map(|e| e.with_audit_keys("22".repeat(32), String::new()))
    .map_err(|e| e.0.into())
}

async fn send(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: &str,
) -> Result<(u16, String), BoxError> {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "mail.test")
        .header("origin", "http://mail.test")
        .header("content-type", "application/json");
    if let Some(tok) = auth {
        b = b.header("authorization", format!("Bearer {tok}"));
    }
    let resp = common::send(address, b.body(common::full(body.to_owned()))?).await;
    let status = resp.status().as_u16();
    let bytes = common::body_bytes(resp).await;
    Ok((status, String::from_utf8(bytes.to_vec())?))
}

/// #205: omitting `answers` on a booking page with no required questions must persist `{}` (never JSON `null`).
#[tokio::test]
async fn booking_omitted_answers_stores_empty_object() -> Result<(), BoxError> {
    let _g = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave4a-booking-answers") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let acc = fixture::account(&owner, "wave4a-bk").await?;
    let prev_toggle: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.booking_pages'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key,enabled) VALUES('feature.booking_pages',true) \
             ON CONFLICT(key) DO UPDATE SET enabled=true",
            &[],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO calendars(mailbox_id,name,is_default) VALUES($1,'Default',true)",
            &[&acc.mailbox],
        )
        .await?;
    let slug = format!("wave4a-noq-{}", acc.mailbox);
    let page_id: i64 = owner
        .query_one(
            "INSERT INTO booking_pages(mailbox_id,slug,title,description,duration_minutes,buffer_minutes,min_notice_minutes,max_advance_days,max_per_day,timezone,availability,questions,enabled) \
             VALUES($1,$2,'Quick chat','',30,0,0,365,8,'UTC',\
             '[{\"dow\":0,\"start\":\"00:00\",\"end\":\"23:30\"},{\"dow\":1,\"start\":\"00:00\",\"end\":\"23:30\"},{\"dow\":2,\"start\":\"00:00\",\"end\":\"23:30\"},{\"dow\":3,\"start\":\"00:00\",\"end\":\"23:30\"},{\"dow\":4,\"start\":\"00:00\",\"end\":\"23:30\"},{\"dow\":5,\"start\":\"00:00\",\"end\":\"23:30\"},{\"dow\":6,\"start\":\"00:00\",\"end\":\"23:30\"}]'::jsonb,\
             '[]'::jsonb,true) RETURNING id",
            &[&acc.mailbox, &slug],
        )
        .await?
        .get(0);

    let result = async {
        let exec = make_exec(db.app.as_deref().unwrap_or(&db.dsn))?;
        let worker = make_worker(&db.dsn)?;
        let route = CalendarRoute { tx_factory: crate::common::tx_factory_with(&exec, &worker),
            exec,
            worker,
            queue: Some(setjoin_pg::WorkerPool::from_dsn(&db.dsn, 2)?),
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            store: None,
            public_base: "https://mail.test".into(),
            kick: Some(Arc::new(NoKick)),
        };
        let gw = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(route),
        )?
        .with_inventory(include_str!("../route-inventory.json"))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gw.serve(listener));

        let slot = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(3 * 24))
            .to_zoned(jiff::tz::TimeZone::UTC)
            .date()
            .at(10, 0, 0, 0)
            .to_zoned(jiff::tz::TimeZone::UTC)
            .unwrap()
            .strftime("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string();
        let body = json!({
            "start": slot,
            "email": "guest@example.org",
            "name": "Guest"
        })
        .to_string();
        let (status, resp) = send(
            address,
            "POST",
            &format!("/api/public/booking/{slug}/book"),
            None,
            &body,
        )
        .await?;
        server.abort();
        assert_eq!(status, 200, "booking should succeed: {resp}");
        let stored: String = owner
            .query_one(
                "SELECT answers::text FROM booking_requests WHERE page_id=$1 AND booker_email='guest@example.org'",
                &[&page_id],
            )
            .await?
            .get(0);
        assert_eq!(stored, "{}", "omitted answers must be stored as '{{}}', not null");
        Ok::<(), BoxError>(())
    }
    .await;

    let _ = owner
        .execute("DELETE FROM booking_requests WHERE page_id=$1", &[&page_id])
        .await;
    let _ = owner
        .execute("DELETE FROM booking_pages WHERE id=$1", &[&page_id])
        .await;
    let _ = owner
        .execute("DELETE FROM calendars WHERE mailbox_id=$1", &[&acc.mailbox])
        .await;
    if let Some(enabled) = prev_toggle {
        let _ = owner
            .execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.booking_pages'",
                &[&enabled],
            )
            .await;
    } else {
        let _ = owner
            .execute(
                "DELETE FROM feature_toggles WHERE key='feature.booking_pages'",
                &[],
            )
            .await;
    }
    let _ = fixture::remove(&owner, &acc).await;
    result
}

/// #212: `DELETE /api/admin/migration/jobs/{id}` cancels an active running job in the orchestrator
/// before deleting the row, and `GET /api/admin/migration/source/imap` decrypts validly encrypted config.
#[tokio::test]
async fn migration_delete_stops_running_job_and_imap_source_decrypts() -> Result<(), BoxError> {
    let _g = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave4a-migration") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "wave4a-mig-adm").await?;
    let role_id: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,description,permissions) \
             VALUES($1,'wave4a',ARRAY['mail.pipeline','domains.read']) RETURNING id",
            &[&format!("wave4a-mig-{}", admin.user)],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id) VALUES($1,$2)",
            &[&admin.user, &role_id],
        )
        .await?;
    let prev_receipts: Vec<String> = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let prev_imap: Option<(String, bool)> = owner
        .query_opt(
            "SELECT value::text, encrypted FROM system_config WHERE key='imap.defaults'",
            &[],
        )
        .await?
        .map(|r| (r.get(0), r.get(1)));

    let root_key = "wave4a-test-encryption-key-0123456789abcdef";
    let sys_key = setjoin_mailboxes::migration::derive_key(root_key, "system").unwrap();
    let imap_plain = json!({"host":"imap.example.test","port":993,"tls_mode":"tls"});
    let sealed_imap = setjoin_mailboxes::migration::wrapper(
        &setjoin_mailboxes::migration::seal(imap_plain.to_string().as_bytes(), &sys_key).unwrap(),
    );
    owner
        .execute(
            "INSERT INTO system_config(key,value,encrypted) VALUES('imap.defaults',$1::text::jsonb,true) \
             ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, encrypted=true",
            &[&sealed_imap],
        )
        .await?;

    let mig_key = setjoin_mailboxes::migration::derive_key(root_key, "migration").unwrap();
    let job_cfg = json!({"host":"imap.stall.test","port":143,"tls_mode":"none","username":"u","password":"p"});
    let sealed_job =
        setjoin_mailboxes::migration::seal(job_cfg.to_string().as_bytes(), &mig_key).unwrap();
    let job_id: i64 = owner
        .query_one(
            "INSERT INTO migration_jobs(user_id,source_type,status,progress,error_log,target_mailbox_id,source_config_enc) \
             VALUES($1,'imap','pending','{}','[]',$2,$3) RETURNING id",
            &[&admin.user, &admin.mailbox, &sealed_job],
        )
        .await?
        .get(0);

    let result = async {
        let exec = make_exec(db.app.as_deref().unwrap_or(&db.dsn))?;
        let worker = make_worker(&db.dsn)?;
        // A dialer that blocks indefinitely until cancelled so the job stays actively running.
        let dialer = Dialer::custom(
            |_| {
                Box::pin(async {
                    Ok(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        93, 184, 216, 34,
                    ))])
                })
            },
            |_| Box::pin(std::future::pending()),
        );
        let orch = Orchestrator::new(RunnerConfig {
            db: setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
                .map_err(|e| e.0)?
                .with_audit_keys(root_key.into(), String::new()),
            store: Arc::new(S3Store::new("http://127.0.0.1:1", "mailblobs", "a", "b")?),
            root: root_key.into(),
            dialer,
            dispatcher: None,
        });
        let route = {
            let __tx_worker = worker.clone();
            MigrationRoute {
                tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
                exec,
                worker: __tx_worker,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                encryption_key: root_key.into(),
                public_host: "mail.test".into(),
                runner: Some(Runner {
                    orchestrator: orch.clone(),
                    worker,
                }),
            }
        };
        let gw = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(route),
        )?
        .with_inventory(include_str!("../route-inventory.json"))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gw.serve(listener));
        let tok = admin_token(admin.user);

        // 1. GET /api/admin/migration/source/imap decrypts validly encrypted config (never leaks _enc).
        let (status, body) = send(
            address,
            "GET",
            "/api/admin/migration/source/imap",
            Some(&tok),
            "",
        )
        .await?;
        assert_eq!(
            status, 200,
            "valid encrypted imap.defaults must decrypt: {body}"
        );
        let parsed: Value = serde_json::from_str(&body)?;
        assert!(
            parsed.get("_enc").is_none(),
            "must not leak _enc wrapper: {body}"
        );
        assert_eq!(parsed["host"], "imap.example.test");
        assert_eq!(parsed["port"], 993);

        // 2. Start the job so it is actively running in the orchestrator, then DELETE it.
        orch.start_job(job_id)?;
        assert!(orch.is_running(job_id), "job must be running before delete");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let (del_status, del_body) = send(
            address,
            "DELETE",
            &format!("/api/admin/migration/jobs/{job_id}"),
            Some(&tok),
            "",
        )
        .await?;
        server.abort();
        assert_eq!(
            del_status, 204,
            "delete running job must succeed 204: {del_body}"
        );

        // Wait briefly for the cancelled background task to unwind and remove itself from active map.
        for _ in 0..40 {
            if !orch.is_running(job_id) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            !orch.is_running(job_id),
            "DELETE must stop the running orchestrator task (#212)"
        );
        let count: i64 = owner
            .query_one(
                "SELECT count(*) FROM migration_jobs WHERE id=$1",
                &[&job_id],
            )
            .await?
            .get(0);
        assert_eq!(count, 0, "migration_jobs row must be deleted");
        Ok::<(), BoxError>(())
    }
    .await;

    let _ = owner
        .execute(
            "DELETE FROM rust_operation_receipts WHERE family='F05' AND NOT (operation_id::text = ANY($1))",
            &[&prev_receipts],
        )
        .await;
    let _ = owner
        .execute("DELETE FROM migration_jobs WHERE id=$1", &[&job_id])
        .await;
    let _ = owner
        .execute("DELETE FROM system_config WHERE key='imap.defaults'", &[])
        .await;
    if let Some((val, enc)) = prev_imap {
        let _ = owner
            .execute(
                "INSERT INTO system_config(key,value,encrypted) VALUES('imap.defaults',$1::text::jsonb,$2)",
                &[&val, &enc],
            )
            .await;
    }
    let _ = owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role_id],
        )
        .await;
    let _ = owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role_id])
        .await;
    let _ = fixture::remove(&owner, &admin).await;
    result
}
