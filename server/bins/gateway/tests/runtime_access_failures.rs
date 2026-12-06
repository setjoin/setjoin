//! Runtime admission must enforce policy and refuse uncertainty before local dispatch.
use crate::common;
use futures_util::FutureExt;
use hyper::{Request, Response};
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_gateway::{
    http_gate::{GatewayGuestAllowlist, PolicyGateHttpAdapter},
    Body, BoxFuture, Config, Gateway, Intercept, RequestContext, RouteTable, TrustedProxies,
};
use std::sync::Arc;

struct HealthyAdapter;
impl Intercept for HealthyAdapter {
    fn matches(&self, r: &Request<Body>) -> bool {
        r.uri().path() == "/api/admin/conditional-access/break-glass"
    }
    fn handle(&self, _: Request<Body>, _: RequestContext) -> BoxFuture<Response<Body>> {
        Box::pin(async { Response::new(common::full("adapter ran")) })
    }
}

#[tokio::test]
async fn guest_status_lookup_failure_refuses_the_request() -> Result<(), common::BoxError> {
    run_fault("guest", "feature.device_trust_enforcement").await
}

#[tokio::test]
async fn toggle_lookup_failure_refuses_the_request() -> Result<(), common::BoxError> {
    run_fault("flags", "feature.device_trust_enforcement").await
}

#[tokio::test]
async fn unverifiable_credentials_cannot_skip_any_enabled_gate() -> Result<(), common::BoxError> {
    for flag in [
        "feature.cae_runtime",
        "feature.conditional_access",
        "feature.device_trust_enforcement",
        "feature.device_lockdown",
        "feature.token_binding",
    ] {
        for credential in [
            "unverified-bearer",
            "unverified-cookie",
            "unverified-basic",
            "unverified-empty-bearer",
            "unverified-scope",
        ] {
            run_fault(credential, flag).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn verified_member_still_reaches_a_healthy_adapter() -> Result<(), common::BoxError> {
    run_fault("allow", "feature.device_trust_enforcement").await
}

#[tokio::test]
async fn enabled_device_gate_survives_a_later_toggle_read_failure() -> Result<(), common::BoxError>
{
    run_fault("device-flags", "feature.device_trust_enforcement").await
}

#[tokio::test]
async fn cross_site_get_still_requires_lockdown_enrollment() -> Result<(), common::BoxError> {
    run_fault("cross-site-lockdown", "feature.device_lockdown").await
}

#[tokio::test]
async fn cross_site_get_still_requires_device_trust() -> Result<(), common::BoxError> {
    run_fault("cross-site-trust", "feature.device_trust_enforcement").await
}

/// Every case creates and drops the same fault schema: libtest's threads must take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn run_fault(fault: &str, flag: &str) -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("runtime-admission-fault") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    // A private search_path prevents public objects from masking either fault.
    owner.batch_execute("CREATE SCHEMA authzgates_runtime_fault; GRANT USAGE ON SCHEMA authzgates_runtime_fault TO setjoin_app;").await?;
    let account = if fault == "device-flags" {
        let account = fixture::account(&owner, "authzgates-toggle-fault").await?;
        owner.execute("INSERT INTO user_devices(user_id,device_name,platform,fingerprint_hash,offline_approval) VALUES($1,'Revoked device','desktop',sha256('runtime-fingerprint'::bytea),'revoked')", &[&account.user]).await?;
        // Model a lookup that succeeds once, then becomes unavailable. The
        // refusal is observed through HTTP; no query text or call count is asserted.
        owner.batch_execute("CREATE FUNCTION authzgates_runtime_fault.enabled() RETURNS boolean LANGUAGE plpgsql AS $$
            DECLARE n int := coalesce(nullif(current_setting('authzgates.flag_reads', true), ''), '0')::int + 1;
            BEGIN PERFORM set_config('authzgates.flag_reads', n::text, false); IF n>1 THEN RAISE EXCEPTION 'toggle lookup unavailable'; END IF; RETURN true; END $$;
            CREATE VIEW authzgates_runtime_fault.feature_toggle_registry_state AS SELECT true AS singleton, 'enforce'::text AS mode;
            GRANT SELECT ON authzgates_runtime_fault.feature_toggle_registry_state TO setjoin_app;
            CREATE VIEW authzgates_runtime_fault.feature_toggles AS SELECT 'feature.device_trust_enforcement'::text AS key,authzgates_runtime_fault.enabled() AS enabled;
            GRANT SELECT ON authzgates_runtime_fault.feature_toggles TO setjoin_app;").await?;
        Some(account)
    } else {
        None
    };
    let mut server = None;
    let result = std::panic::AssertUnwindSafe(async {
        if fault != "flags" && fault != "device-flags" {
            owner
                .batch_execute(
                    "CREATE VIEW authzgates_runtime_fault.feature_toggle_registry_state AS SELECT true AS singleton, 'enforce'::text AS mode;
                    GRANT SELECT ON authzgates_runtime_fault.feature_toggle_registry_state TO setjoin_app;
                    CREATE TABLE authzgates_runtime_fault.feature_toggles(key text,enabled boolean);
                    GRANT SELECT ON authzgates_runtime_fault.feature_toggles TO setjoin_app;",
                )
                .await?;
            owner
                .execute(
                    "INSERT INTO authzgates_runtime_fault.feature_toggles VALUES($1,true)",
                    &[&flag],
                )
                .await?;
        }
        if fault == "cross-site-lockdown" {
            // Keep another account on the break-glass list so lockdown is active for uid 42.
            owner.batch_execute("INSERT INTO authzgates_runtime_fault.feature_toggles VALUES('feature.conditional_access',true);
                CREATE VIEW authzgates_runtime_fault.system_config AS SELECT 'ca_break_glass_user_ids'::text AS key,'[43]'::jsonb AS value;
                GRANT SELECT ON authzgates_runtime_fault.system_config TO setjoin_app;").await?;
        }
        if fault != "guest" {
            owner.batch_execute("CREATE FUNCTION authzgates_runtime_fault.guest_account_status(bigint) RETURNS TABLE(status text, expires_at timestamptz) LANGUAGE sql AS 'SELECT ''active''::text, now() WHERE false';").await?;
        }
        let app = db.app.as_deref().ok_or("DB_APP_DSN required")?;
        let separator = if app.contains('?') { '&' } else { '?' };
        let include_public = matches!(
            fault,
            "allow" | "cross-site-lockdown" | "cross-site-trust" | "device-flags"
        );
        let dsn = if include_public {
            format!(
                "{app}{separator}options=-csearch_path%3Dauthzgates_runtime_fault%2Cpublic%2Cpg_catalog"
            )
        } else {
            format!(
                "{app}{separator}options=-csearch_path%3Dauthzgates_runtime_fault%2Cpg_catalog"
            )
        };
        let app_pool = setjoin_pg::AppPool::from_dsn(&dsn, if fault == "device-flags" { 1 } else { 2 })
            .map_err(|e| e.0)?;
        let mut gate = setjoin_authz::policy_gate::PolicyGate::new(
            app_pool.clone(),
            Arc::new(common::recovery_keys()),
            "mailserver",
        )
        .with_guest_allowlist(Arc::new(GatewayGuestAllowlist));
        if fault == "device-flags" {
            let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2).map_err(|e| e.0)?;
            let cache = Arc::new(setjoin_authz::device_cache::DeviceCache::default());
            gate = gate
                .with_tx_factory(setjoin_authz::principals::TxFactory::without_listener(app_pool.clone(), Some(worker.admin_pool())))
                .with_device_revocation(
                    cache.into_revocation_view(app_pool.clone(), Some(worker.admin_pool())),
                );
        }
        let gateway = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all()
                .with(HealthyAdapter)
                .with_policy_gate(PolicyGateHttpAdapter::new(Arc::new(gate))),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        server = Some(tokio::spawn(gateway.serve(listener)));
        let device_id = if fault == "device-flags" {
            "runtime-fingerprint"
        } else {
            ""
        };
        let trust_tier = if fault == "cross-site-trust" {
            "quarantined"
        } else {
            "compliant"
        };
        let token = common::recovery_token_with(
            account.as_ref().map_or(42, |a| a.user),
            json!({"device": {"id": device_id, "trust_tier": trust_tier}}),
        );
        let (header, credential) = match fault {
            "unverified-bearer" => ("authorization", "Bearer cannot-be-verified".into()),
            "unverified-cookie" => ("cookie", "access_token=cannot-be-verified".into()),
            "unverified-basic" => ("authorization", "Basic dXNlcjpwYXNz".into()),
            "unverified-empty-bearer" => ("authorization", "Bearer ".into()),
            "unverified-scope" => (
                "authorization",
                format!(
                    "Bearer {}",
                    common::recovery_token_with(42, json!({"scp":"mail-attachment"}))
                ),
            ),
            _ => ("authorization", format!("Bearer {token}")),
        };
        let mut request = Request::get("/api/admin/conditional-access/break-glass")
            .header(header, credential);
        if fault.starts_with("cross-site-") {
            request = request.header("sec-fetch-site", "cross-site");
        }
        let response = common::send(address, request.body(common::full(""))?).await;
        let status = response.status();
        let body = common::body_bytes(response).await;
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        Ok::<_, common::BoxError>((status, body, metrics))
    })
    .catch_unwind()
    .await;
    if let Some(server) = server {
        server.abort();
        let _ = server.await;
    }
    owner
        .batch_execute("DROP SCHEMA authzgates_runtime_fault CASCADE")
        .await?;
    if let Some(account) = account {
        fixture::remove(&owner, &account).await?;
    }
    let (status, body, metrics) = result.map_err(|_| "runtime HTTP probe panicked")??;
    let expected = match fault {
        "device-flags" | "cross-site-lockdown" | "cross-site-trust" => 403,
        "allow" => 200,
        _ if fault.starts_with("unverified-") => 401,
        _ => 503,
    };
    if status.as_u16() != expected {
        return Err(format!("{fault}/{flag} expected {expected}, got {status}").into());
    }
    if expected == 200 {
        if body.as_ref() != b"adapter ran" {
            return Err("healthy adapter response changed".into());
        }
    } else {
        let body: serde_json::Value = serde_json::from_slice(&body)?;
        let detail = match fault {
            "device-flags" => "This device's access has been revoked. Contact your administrator.",
            "cross-site-lockdown" => "device not enrolled — contact your administrator",
            "cross-site-trust" => {
                "Device is quarantined. Check compliance status in device settings."
            }
            _ if expected == 503 => "Runtime access verification unavailable.",
            _ => "Authentication required.",
        };
        if body["detail"] != detail {
            return Err(format!("{fault}/{flag} returned the wrong refusal detail").into());
        }
        if fault == "cross-site-lockdown" && body["code"] != "BZ095" {
            return Err("lockdown refusal is missing code BZ095".into());
        }
    }
    if !metrics
        .lines()
        .any(|l| l == "setjoin_gateway_proxied_to_go_total 0")
    {
        return Err(format!("{fault}/{flag} admission forwarded to Go").into());
    }
    Ok(())
}

/// #281 items 6 & 7:
/// - External `/api`-prefixed request URI is verified by device HMAC (stripped-`/api` proofs fail).
/// - Bound device state survives lockdown into Conditional Access evaluation (`require_compliant_device`).
#[tokio::test]
async fn lockdown_preserves_bound_device_for_conditional_access_and_verifies_external_api_uri(
) -> Result<(), common::BoxError> {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("runtime-access-lockdown-ca") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "authz-lockdown-ca").await?;
    let toggles = vec![
        "feature.cae_runtime",
        "feature.device_lockdown",
        "feature.conditional_access",
    ];
    let prev_toggles = owner
        .query(
            "SELECT key, enabled FROM feature_toggles WHERE key = ANY($1)",
            &[&toggles],
        )
        .await?;
    for key in &toggles {
        owner
            .execute(
                "INSERT INTO feature_toggles(key, enabled) VALUES($1, true) ON CONFLICT(key) DO UPDATE SET enabled=true",
                &[key],
            )
            .await?;
    }
    let prev_bg = owner
        .query_opt(
            "SELECT value::text, encrypted, description FROM system_config WHERE key='ca_break_glass_user_ids'",
            &[],
        )
        .await?;
    owner
        .batch_execute(
            "INSERT INTO system_config(key, value) VALUES('ca_break_glass_user_ids', '[99999999]'::jsonb) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        )
        .await?;
    let device_id: i64 = 946890;
    let policy_id: i64 = 946891;
    owner
        .execute("DELETE FROM devices WHERE id=$1", &[&device_id])
        .await?;
    let sealed_secret = setjoin_config_secret::seal_column(
        b"lockdown-ca-secret",
        b"blobs1-test-jwt-secret-for-recording",
        setjoin_config_secret::CryptoProfile::Standard,
    )?;
    owner
        .execute(
            "INSERT INTO devices(id, user_id, fingerprint, enroll_state, credential_kind, hmac_secret, hmac_secret_enc, hmac_secret_key_id) \
             VALUES($1, $2, 'lockdown-ca-fp', 'approved', 'hmac', NULL, $3, 'v1')",
            &[&device_id, &account.user, &sealed_secret],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id=$1",
            &[&policy_id],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, name, priority, scope_type, scope_target, state, conditions, actions) \
             VALUES($1, 'require-bound-device-281', 1, 'user', $2, 'on', '{\"device_bound\":false}'::jsonb, '{\"grants\":[{\"type\":\"block\"}]}'::jsonb)",
            &[&policy_id, &account.user.to_string()],
        )
        .await?;

    let mut server = None;
    let result = std::panic::AssertUnwindSafe(async {
        let app_pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).map_err(|e| e.0)?;
        let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 2).map_err(|e| e.0)?;
        let tx_factory = setjoin_authz::principals::TxFactory::without_listener(
            app_pool.clone(),
            Some(worker.admin_pool()),
        );
        let denylist = Arc::new(setjoin_authz::session_denylist::SessionDenylist::new(
            worker.admin_pool(),
        ));
        denylist.refresh_once().await?;
        let resolver = Arc::new(
            setjoin_authz::device::DeviceResolver::new(
                app_pool.clone(),
                b"blobs1-test-jwt-secret-for-recording".to_vec(),
                setjoin_config_secret::CryptoProfile::Standard,
            )
            .with_worker(worker.admin_pool()),
        );
        let gate = Arc::new(
            setjoin_authz::policy_gate::PolicyGate::from_tx_factory(
                tx_factory,
                Arc::new(common::recovery_keys()),
                "mailserver",
            )
            .with_denylist(denylist)
            .with_device_resolver(resolver)
            .with_guest_allowlist(Arc::new(GatewayGuestAllowlist)),
        );
        gate.engine().initialize().await;
        let gateway = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all()
                .with(HealthyAdapter)
                .with_policy_gate(PolicyGateHttpAdapter::new(gate)),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        server = Some(tokio::spawn(gateway.serve(listener)));

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;
        let token = common::recovery_token_with(account.user, json!({"jti": "lockdown-ca-jti"}));
        let sign = |uri: &str, nonce: &str| {
            let ts = now.to_string();
            let hash = format!("{:x}", Sha256::digest(b""));
            let challenge = format!("{device_id}:{ts}:GET:{uri}:{hash}:{nonce}");
            let mut mac = Hmac::<Sha256>::new_from_slice(b"lockdown-ca-secret").unwrap();
            mac.update(challenge.as_bytes());
            (ts, hash, format!("{:x}", mac.finalize().into_bytes()))
        };

        // 1. Stripped /api path must be rejected (403) because clients sign external /api URI.
        let (ts1, hash1, sig1) = sign(
            "/admin/conditional-access/break-glass",
            "nonce-stripped-281",
        );
        let req1 = Request::get("/api/admin/conditional-access/break-glass")
            .header("authorization", format!("Bearer {token}"))
            .header("x-device-id", device_id.to_string())
            .header("x-device-timestamp", ts1)
            .header("x-device-body-sha256", hash1)
            .header("x-device-nonce", "nonce-stripped-281")
            .header("x-device-hmac", sig1)
            .body(common::full(""))?;
        let resp1 = common::send(address, req1).await;
        assert_eq!(
            resp1.status().as_u16(),
            403,
            "stripped-/api proof must fail (#281)"
        );
        common::body_bytes(resp1).await;

        // 2. External /api URI must pass lockdown AND satisfy CA require_compliant_device (200).
        let (ts2, hash2, sig2) = sign(
            "/api/admin/conditional-access/break-glass",
            "nonce-external-281",
        );
        let req2 = Request::get("/api/admin/conditional-access/break-glass")
            .header("authorization", format!("Bearer {token}"))
            .header("x-device-id", device_id.to_string())
            .header("x-device-timestamp", ts2)
            .header("x-device-body-sha256", hash2)
            .header("x-device-nonce", "nonce-external-281")
            .header("x-device-hmac", sig2)
            .body(common::full(""))?;
        let resp2 = common::send(address, req2).await;
        let status2 = resp2.status().as_u16();
        let body2 = common::body_bytes(resp2).await;
        assert_eq!(
            status2,
            200,
            "external /api proof must pass lockdown and preserve device_bound for CA (#281): {:?}",
            String::from_utf8_lossy(&body2)
        );
        assert_eq!(body2.as_ref(), b"adapter ran");
        Ok::<_, common::BoxError>(())
    })
    .catch_unwind()
    .await;

    if let Some(server) = server {
        server.abort();
        let _ = server.await;
    }
    owner
        .execute(
            "DELETE FROM device_auth_nonces WHERE device_id=$1",
            &[&device_id],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id=$1",
            &[&policy_id],
        )
        .await?;
    owner
        .execute("DELETE FROM devices WHERE id=$1", &[&device_id])
        .await?;
    owner
        .execute(
            "DELETE FROM feature_toggles WHERE key = ANY($1)",
            &[&toggles],
        )
        .await?;
    for row in prev_toggles {
        owner
            .execute(
                "INSERT INTO feature_toggles(key, enabled) VALUES($1, $2)",
                &[&row.get::<_, String>(0), &row.get::<_, bool>(1)],
            )
            .await?;
    }
    owner
        .execute(
            "DELETE FROM system_config WHERE key='ca_break_glass_user_ids'",
            &[],
        )
        .await?;
    if let Some(row) = prev_bg {
        owner
            .execute(
                "INSERT INTO system_config(key, value, encrypted, description) VALUES('ca_break_glass_user_ids', $1::text::jsonb, $2, $3)",
                &[
                    &row.get::<_, String>(0),
                    &row.get::<_, bool>(1),
                    &row.get::<_, Option<String>>(2),
                ],
            )
            .await?;
    }
    fixture::remove(&owner, &account).await?;
    result.map_err(|_| "lockdown-ca test panicked")??;
    Ok(())
}

/// #281 item 8: Conditional Access `limited_web` grant projects `LimitedWeb(true)` onto
/// request extensions and invokes the configured `limited_web` hook before dispatch.
#[tokio::test]
async fn conditional_access_limited_web_projects_extension_and_invokes_hook(
) -> Result<(), common::BoxError> {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct LimitedWebProbe;
    impl Intercept for LimitedWebProbe {
        fn matches(&self, r: &Request<Body>) -> bool {
            r.uri().path() == "/api/admin/conditional-access/break-glass"
        }
        fn handle(&self, r: Request<Body>, _: RequestContext) -> BoxFuture<Response<Body>> {
            if r.extensions()
                .get::<setjoin_authz::policy_gate::GateAdmission>()
                .is_none()
            {
                return Box::pin(async { Response::new(common::full("missing admission")) });
            }
            let limited = setjoin_gateway::runtime_access::is_limited_web(&r);
            Box::pin(async move {
                Response::new(common::full(if limited { "limited" } else { "full" }))
            })
        }
    }

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("runtime-access-limited-web") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "authz-limited-web").await?;
    let toggles = vec!["feature.cae_runtime", "feature.conditional_access"];
    let prev_toggles = owner
        .query(
            "SELECT key, enabled FROM feature_toggles WHERE key = ANY($1)",
            &[&toggles],
        )
        .await?;
    for key in &toggles {
        owner
            .execute(
                "INSERT INTO feature_toggles(key, enabled) VALUES($1, true) ON CONFLICT(key) DO UPDATE SET enabled=true",
                &[key],
            )
            .await?;
    }
    let policy_id: i64 = 946892;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id=$1",
            &[&policy_id],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO conditional_access_policies(id, name, priority, scope_type, scope_target, state, conditions, actions) \
             VALUES($1, 'limited-web-281', 1, 'user', $2, 'on', '{}'::jsonb, '{\"grants\":[{\"type\":\"limited_web\"}]}'::jsonb)",
            &[&policy_id, &account.user.to_string()],
        )
        .await?;

    let hook_called = Arc::new(AtomicBool::new(false));
    let hook_flag = hook_called.clone();
    let mut server = None;
    let (drain, drained) = tokio::sync::oneshot::channel();
    let result = std::panic::AssertUnwindSafe(async {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let config = setjoin_authz::policy_runtime::PolicyRuntimeConfig::new(
            db.app_dsn(),
            db.worker_dsn(),
            "mailserver",
        )
        .with_pool_sizes(2, 2)
        .with_direct_dsn(&db.direct)
        .with_guest_allowlist(Arc::new(GatewayGuestAllowlist));
        let runtime = setjoin_authz::policy_runtime::PolicyRuntime::build(
            config,
            Arc::new(common::recovery_keys()),
            None,
            stop_rx,
        )
        .await?;
        runtime
            .listen_hub()
            .expect("direct listener configured")
            .wait_connected()
            .await?;
        let adapter = PolicyGateHttpAdapter::from_runtime(runtime, stop_tx).with_limited_web_hook(
            Arc::new(move |r, limited| {
                hook_flag.store(
                    limited && setjoin_gateway::runtime_access::is_limited_web(r),
                    Ordering::SeqCst,
                );
            }),
        );
        let gateway = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all()
                .with(LimitedWebProbe)
                .with_policy_gate(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        server = Some(tokio::spawn(gateway.serve_until(listener, async {
            let _ = drained.await;
        })));

        let token = common::recovery_token_with(account.user, json!({"jti": "limited-web-jti"}));
        let req = Request::get("/api/admin/conditional-access/break-glass")
            .header("authorization", format!("Bearer {token}"))
            .body(common::full(""))?;
        let resp = common::send(address, req).await;
        assert_eq!(resp.status().as_u16(), 200);
        let body = common::body_bytes(resp).await;
        assert_eq!(
            body.as_ref(),
            b"limited",
            "downstream handler must see LimitedWeb(true) (#281)"
        );
        assert!(
            hook_called.load(Ordering::SeqCst),
            "limited_web projection hook must be invoked (#281)"
        );
        owner
            .execute(
                "DELETE FROM conditional_access_policies WHERE id=$1",
                &[&policy_id],
            )
            .await?;
        owner
            .execute("SELECT pg_notify('conditional_access', '{}')", &[])
            .await?;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let req = Request::get("/api/admin/conditional-access/break-glass")
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(""))?;
                let resp = common::send(address, req).await;
                assert_eq!(resp.status().as_u16(), 200);
                match common::body_bytes(resp).await.as_ref() {
                    b"full" => return Ok::<_, common::BoxError>(()),
                    b"limited" => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
                    body => panic!("unexpected HTTP extension projection {body:?}"),
                }
            }
        })
        .await??;
        Ok::<_, common::BoxError>(())
    })
    .catch_unwind()
    .await;

    if let Some(server) = server {
        let _ = drain.send(());
        server.await?;
    }
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id=$1",
            &[&policy_id],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM feature_toggles WHERE key = ANY($1)",
            &[&toggles],
        )
        .await?;
    for row in prev_toggles {
        owner
            .execute(
                "INSERT INTO feature_toggles(key, enabled) VALUES($1, $2)",
                &[&row.get::<_, String>(0), &row.get::<_, bool>(1)],
            )
            .await?;
    }
    fixture::remove(&owner, &account).await?;
    result.map_err(|_| "limited-web test panicked")??;
    Ok(())
}
