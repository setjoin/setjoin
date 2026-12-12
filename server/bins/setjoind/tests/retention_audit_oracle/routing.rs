//! HTTP routing proofs use the real adapter and an authenticated governed actor.
use super::*;
use http_body_util::BodyExt;
async fn setup() -> Result<(Db, tokio_postgres::Client, fixture::Account, i64), BoxError> {
    let db = Db::for_case("compl2-routing").ok_or("DB required")?;
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "compl2-routing").await?;
    let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES('compl2-routing','{domains.read,compliance.write,audit.read,audit.export}') RETURNING id",&[]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(role_group_id,user_id) VALUES($1,$2)",
            &[&role, &a.user],
        )
        .await?;
    Ok((db, owner, a, role))
}
async fn cleanup(
    owner: &tokio_postgres::Client,
    a: &fixture::Account,
    role: i64,
) -> Result<(), BoxError> {
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    owner.batch_execute(&format!("BEGIN;SET LOCAL session_replication_role=replica;DELETE FROM admin_audit_log WHERE user_id={} OR (action='console.denied' AND notes LIKE '/admin/%');DELETE FROM rust_operation_receipts WHERE family='F04';COMMIT;",a.user)).await?;
    fixture::remove(owner, a).await?;
    Ok(())
}
fn adapter(
    db: &Db,
) -> Result<
    setjoin_http_adapters::retention_audit::RetentionAuditRoute<
        setjoin_http_adapters::jmap::jwks::Jwks,
    >,
    BoxError,
> {
    Ok({
        let __tx_app = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let __tx_worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        setjoin_http_adapters::retention_audit::RetentionAuditRoute {
            tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
            exec: __tx_app,
            worker: __tx_worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
        }
    })
}
async fn state(owner: &tokio_postgres::Client, a: &fixture::Account) -> Result<Value, BoxError> {
    Ok(
        json!({"logs":snapshot(owner,"log_set").await?,"audit":snapshot(owner,"audit_set").await?,"content":content_snapshot(owner,a,a).await?}),
    )
}
pub async fn switches() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let (db, owner, a, role) = setup().await?;
    let result = async {
        let before = state(&owner, &a).await?;
        for valid in [false, true] {
            let calls = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
            let capture = calls.clone();
            let upstream = common::fake_upstream(move |r| {
                let capture = capture.clone();
                async move {
                    let method = r.method().to_string();
                    let uri = r.uri().to_string();
                    let body = String::from_utf8(
                        r.into_body().collect().await.unwrap().to_bytes().to_vec(),
                    )
                    .unwrap();
                    capture
                        .lock()
                        .unwrap()
                        .push(json!({"method":method,"uri":uri,"body":body}));
                    Response::builder()
                        .status(299)
                        .body(common::full("kill switch\n"))
                        .unwrap()
                }
            })
            .await;
            let routes = crate::common::admin_routes(4, &["/admin/audit", "/admin/content-search", "/admin/retention"]).into_iter().map(|r| (r.method.to_owned(), format!("/api{}?probe=%2b", r.path.replace("{id}", "bad")))).collect::<Vec<_>>();
        if routes.len() != 14 {
                return Err("expected fourteen switch routes".into());
            }
            let gateway = Gateway::new(
                Config {
                    trusted_proxies: TrustedProxies::parse("")?,
                    upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                    edge_limit: None,
                },
                RouteTable::default().with(adapter(&db)?),
            )?;
            if !valid {
                assert!(gateway.with_rust_auth_upstream(format!("http://{upstream}/admin").parse()?).is_err());
                golden::compare(&json!([]), &json!(*calls.lock().unwrap()))?;
                continue;
            }
            let gateway = gateway.with_rust_auth_upstream(format!("http://{upstream}").parse()?)?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let server = tokio::spawn(gateway.serve(listener));
            let phase = async {
                let body = "invalid JSON\n";
                for (method, uri) in routes {
                    let response = common::send(
                        addr,
                        Request::builder()
                            .method(method.as_str())
                            .uri(&uri)
                            .header("host", "mail.test")
                            .header("origin", "http://mail.test")
                            .header("content-type", "application/json")
                            .header("x-audit-reason", "Switch proof")
                            .header("authorization", format!("Bearer {}", token(a.user)))
                            .body(common::full(body))?,
                    )
                    .await;
                    if response.status().as_u16() == 299 {
                        return Err(format!(
                            "delegated {method} {uri} to Go"
                        )
                        .into());
                    }
                }
                let response = common::send(
                    addr,
                    Request::get("/_gateway/metrics").body(common::full(""))?,
                )
                .await;
                let status = response.status().as_u16();
                let text = String::from_utf8(common::body_bytes(response).await.to_vec())?;
                if status != 200
                    || !setjoin_conformance::active_metrics(&text)
                {
                    return Err(format!("wrong switch metrics: {status} {text}").into());
                }
                golden::compare(&json!([]), &json!(*calls.lock().unwrap()))?;
                Ok::<_, BoxError>(())
            }
            .await;
            server.abort();
            let _ = server.await;
            phase?;
        }
        golden::compare(&before, &state(&owner, &a).await?)?;
        eprintln!(
            "SWITCHES: invalid auth base rejected and compiled routing kept all fourteen routes native"
        );
        Ok::<_, BoxError>(())
    }
    .await;
    cleanup(&owner, &a, role).await?;
    result
}
pub async fn forwarding() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let (db, owner, a, role) = setup().await?;
    let result = async {
        let before = state(&owner, &a).await?;
        let calls = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let capture = calls.clone();
        let upstream = common::fake_upstream(move |r| {
            let capture = capture.clone();
            async move {
                let method = r.method().to_string();
                let uri = r.uri().to_string();
                let body =
                    String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec())
                        .unwrap();
                capture
                    .lock()
                    .unwrap()
                    .push(json!({"method":method,"uri":uri,"body":body}));
                Response::builder()
                    .status(299)
                    .body(common::full("deferred\n"))
                    .unwrap()
            }
        })
        .await;

        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter(&db)?),
        )?;
        let gateway = crate::common::with_auth_probe(gateway, Some(upstream));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let phase = async {
            let uri = "/api/admin/content-search/search?keep=%2b";
            let body = r#" {"kql":"\"a\u0000b\"","keywords":"oracle","userId":-42} trailing"#;
            let response = common::send(
                addr,
                Request::post(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", token(a.user)))
                    .body(common::full(body))?,
            )
            .await;
            // Owner-approved security fix 2026-11-05 (#436): a NUL in the KQL is refused locally
            // (400) and never forwarded; frozen Go's parser hung on it.
            if response.status().as_u16() != 400 {
                return Err(format!("NUL KQL answered {}", response.status()).into());
            }
            let text = String::from_utf8(common::body_bytes(response).await.to_vec())?;
            if !text.contains("invalid KQL query: query contains a NUL character") {
                return Err(format!("NUL KQL body: {text}").into());
            }
            golden::compare(&json!([]), &json!(*calls.lock().unwrap()))?;
            golden::compare(&before, &state(&owner, &a).await?)?;
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        let _ = server.await;
        phase
    }
    .await;
    cleanup(&owner, &a, role).await?;
    result
}
