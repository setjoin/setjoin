//! Verify the public auth administrator routes with the native listener and
//! real administrative audit writes. All fixtures are local to this database.
use super::terms::{expand, whole_window};
use super::{admin_token, commands};
use crate::common::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::json;
use setjoin_admin_adapters::auth_admin::AuthAdminRoute;
use setjoin_conformance::check;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{catchall::CatchallRoute, jmap::jwks::Jwks, Body, TrustedProxies};
use setjoin_pg::AppPool;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

struct Case {
    method: &'static str,
    external: &'static str,
    perm: &'static str,
    headers: Vec<(&'static str, &'static str)>,
    status: u16,
    burst: Option<usize>,
}
fn spec(label: &str) -> Option<Case> {
    let mut c = Case {
        method: "GET",
        external: "/auth/admin/unknown",
        perm: "identity.write",
        headers: vec![],
        status: 404,
        burst: None,
    };
    match label {
        "success" => {}
        "head" => c.method = "HEAD",
        "post" => c.method = "POST",
        "denied" => {
            c.perm = "users.read";
            c.headers
                .push(("authorization", "Bearer {token-claims-identity-write}"));
            c.status = 403;
        }
        "unauthenticated" => {
            c.headers.push(("authorization", ""));
            c.status = 401;
        }
        "bad-sig" => {
            c.headers
                .push(("authorization", "Bearer {token-bad-signature}"));
            c.status = 401;
        }
        "expired" => {
            c.headers.push(("authorization", "Bearer {token-expired}"));
            c.status = 401;
        }
        "alg-none" => {
            c.headers.push(("authorization", "Bearer {token-alg-none}"));
            c.status = 401;
        }
        "basic-auth" => {
            c.headers.push(("authorization", "Basic dXNlcjpwYXNz"));
            c.status = 401;
        }
        "guest" => {
            c.headers.push(("authorization", "Bearer {token-guest}"));
            c.status = 401;
        }
        "csrf" => {
            c.method = "POST";
            c.headers.push(("origin", "https://evil.test"));
            c.status = 403;
        }
        "rate-limit" => {
            c.burst = Some(20);
            c.status = 429;
        }
        "bare" => {
            c.external = "/auth/admin";
            c.headers.push(("authorization", ""));
            c.status = 307;
        }
        "bare-query" => {
            c.external = "/auth/admin?next=1";
            c.status = 307;
        }
        "bare-post" => {
            c.method = "POST";
            c.external = "/auth/admin";
            c.status = 307;
        }
        "bare-api" => {
            c.external = "/api/auth/admin";
            c.status = 307;
        }
        "api-alias" => {
            c.external = "/api/auth/admin/unknown";
        }
        "api-alias-denied" => {
            c.method = "POST";
            c.external = "/api/auth/admin/unknown";
            c.perm = "users.read";
            c.status = 403;
        }
        "escaped" => {
            c.external = "/auth/%61dmin/unknown";
        }
        "get-impersonate" => {
            c.external = "/auth/admin/users/1/impersonate";
        }
        "get-impersonate-denied" => {
            c.external = "/auth/admin/users/1/impersonate";
            c.perm = "users.read";
            c.status = 403;
        }
        "get-impersonate-unauth" => {
            c.external = "/auth/admin/users/1/impersonate";
            c.headers.push(("authorization", ""));
            c.status = 401;
        }
        _ => return None,
    }
    Some(c)
}

fn build_request(case: &Case, user: i64) -> Result<Request<Body>, BoxError> {
    let named = |wanted: &str| case.headers.iter().find(|(name, _)| *name == wanted);
    let mut request = Request::builder()
        .method(case.method)
        .uri(case.external)
        .header("host", "mail.test");
    let origin = named("origin").map_or("http://mail.test", |(_, v)| *v);
    if !origin.is_empty() {
        request = request.header("origin", origin);
    }
    request = request.header("x-request-id", admin::REQUEST);
    let auth = named("authorization").map_or_else(
        || format!("Bearer {}", admin_token(user)),
        |(_, v)| expand(v, user),
    );
    if !auth.is_empty() {
        request = request.header("authorization", auth);
    }
    Ok(request.body(common::full(""))?)
}

pub async fn run(label: &str) -> Result<(), BoxError> {
    let _serial = super::SERIAL.lock().await;
    let case = spec(label).ok_or_else(|| format!("unknown auth-admin case: {label}"))?;
    let db = Db::for_case("auth-admin-365").expect("database required");
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "authadmin-actor").await?;
    let role = format!("authadmin-role-{}", a.user);
    let permissions = vec![case.perm];
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,NULL)",
            &[&role, &permissions],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&a.user, &role],
        )
        .await?;
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts: Vec<String> = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F08'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect();

    let result = async {
        let patient = std::time::Duration::from_secs(30);
        let exec = setjoin_pg::AppPool::from_dsn_with(
            db.app.as_deref().unwrap_or(&db.dsn),
            4,
            setjoin_pg::Timeouts {
                pool_wait: patient,
                create: patient,
                statement: patient,
            },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let adapter = AuthAdminRoute::new(
            exec.clone(),
            Arc::new(common::recovery_keys()),
            "mailserver".into(),
        );
        let edge_limit = (case.burst.is_some()).then(|| {
            setjoin_http_adapters::jmap::limit::EdgeLimit::new(
                setjoin_http_adapters::jmap::limit::Limiter::new(100_000, 60),
            )
        });
        let denylist = common::loaded_denylist(&db).await?;
        let table = {
            let gate = Arc::new(
                setjoin_authz::policy_gate::PolicyGate::new(
                    exec,
                    Arc::new(common::recovery_keys()),
                    "mailserver",
                )
                .with_denylist(denylist)
                .with_guest_allowlist(Arc::new(
                    setjoin_http_adapters::http_gate::GatewayGuestAllowlist,
                )),
            );
            RouteTable::default()
                .with(adapter)
                .with_policy_gate(
                    setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::new(gate),
                )
                .with_catchall(CatchallRoute::new())
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit,
            },
            table,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));

        let outcome = async {
            let before = commands(&owner).await?;
            let started = admin::Window::open(&db, &owner).await?;
            if let Some(spend) = case.burst {
                whole_window(900).await?;
                for _ in 0..spend {
                    let spent = common::send(address, build_request(&case, a.user)?).await;
                    let st = spent.status().as_u16();
                    let _ = common::body_bytes(spent).await;
                    if st != 404 {
                        return Err(
                            "auth-admin/rate-limit: expected a miss before exhausting the budget"
                                .into(),
                        );
                    }
                }
            }
            let response = common::send(address, build_request(&case, a.user)?).await;

            let reply = admin::Reply::read(response).await?;
            let observed = started.collect().await?;
            let mut audits = vec![];
            match case.status {
                401 if label == "guest" => {
                    reply.problem(&check::problem(401, "", "Unauthorized"))?
                }
                401 => reply.with_headers(
                    401,
                    &check::problem(401, "", "Unauthorized"),
                    &[(
                        "www-authenticate",
                        r#"Negotiate, Bearer realm="mailserver""#,
                    )],
                )?,
                403 if label == "csrf" => reply
                    .problem(&json!({"status":403,"title":"csrf_failed",
                "detail":"CSRF validation failed","type":"about:blank","instance":""}))?,
                403 => {
                    let path = case.external.strip_prefix("/api").unwrap_or(case.external);
                    audits.push(admin::denied(path, "identity.write"));
                    reply.problem(&check::problem(403, "", "Forbidden"))?;
                }
                429 => reply.problem(&check::problem(429, "", "rate limit exceeded"))?,
                404 => {
                    let text = b"404 page not found\n";
                    check::reply(
                        reply.status,
                        &reply.headers,
                        text,
                        404,
                        Some("text/plain; charset=utf-8"),
                    )?;
                    check::api_headers(&reply.headers, admin::REQUEST, &[])?;
                    let wanted = if case.method == "HEAD" {
                        &[][..]
                    } else {
                        text.as_slice()
                    };
                    if reply.bytes != wanted {
                        return Err("unexpected admin miss response".into());
                    }
                }
                307 => {
                    let path = if label == "bare-query" {
                        "/auth/admin/?next=1"
                    } else {
                        "/auth/admin/"
                    };
                    let (media, body) = if case.method == "POST" {
                        (None, String::new())
                    } else {
                        (
                            Some("text/html; charset=utf-8"),
                            format!("<a href=\"{path}\">Temporary Redirect</a>.\n\n"),
                        )
                    };
                    check::reply(reply.status, &reply.headers, &reply.bytes, 307, media)?;
                    check::api_headers(&reply.headers, admin::REQUEST, &[("location", path)])?;
                    if reply.bytes != body.as_bytes() {
                        return Err("unexpected admin redirect response".into());
                    }
                }
                _ => return Err("unknown auth-admin assertion".into()),
            }
            observed.verify(&audits, &[])?;
            let after = commands(&owner).await?;
            let added: Vec<_> = after
                .iter()
                .filter(|(id, _)| !before.contains_key(*id))
                .map(|(_, v)| v.as_str())
                .collect();
            if added != vec!["console.denied"; audits.len()]
                || before.iter().any(|(id, cmd)| after.get(id) != Some(cmd))
            {
                return Err("unexpected administrative receipts".into());
            }
            let metrics = common::send(
                address,
                Request::get("/_gateway/metrics").body(common::full(""))?,
            )
            .await;
            let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
            assert!(setjoin_conformance::active_metrics(&metrics), "{metrics}");

            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        let _ = server.await;
        outcome
    }
    .await;

    owner
        .execute(
            "DELETE FROM rust_operation_receipts WHERE family='F08' AND operation_id::text<>ALL($1)",
            &[&receipts],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    common::remove_blob_account(&owner, &a).await?;
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;"
        ))
        .await?;
    result
}

/// Verifies `POST /api/auth/admin/users/1/impersonate` dispatches to `rust-auth`
/// with `/api` stripped instead of being captured by `* /auth/admin/`, and that an active guest
/// is rejected by `PolicyGateHttpAdapter` (`404`) before forwarding.
pub async fn verify_routing_and_guest() -> Result<(), BoxError> {
    let _serial = super::SERIAL.lock().await;
    let db = Db::for_case("auth-admin-routing-365").expect("database required");
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "authadmin-route").await?;
    let email: String = owner
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await?
        .get(0);
    let old_guest_flag = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .map(|r| r.get::<_, bool>(0));

    let seen_rust_auth = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let seen_clone = seen_rust_auth.clone();
    let rust_auth = common::fake_upstream(move |req| {
        let seen = seen_clone.clone();
        async move {
            let method = req.method().as_str().to_owned();
            let path = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("")
                .to_owned();
            seen.lock().unwrap().push((method, path));
            let mut resp = Response::new(common::full(r#"{"proxied":"rust-auth"}"#));
            resp.headers_mut()
                .insert("content-type", "application/json".parse().unwrap());
            resp
        }
    })
    .await;

    let result = async {
        let exec = common::patient_exec(db.app.as_deref().unwrap_or(&db.dsn), 4)?;
        let gate = Arc::new(
            setjoin_authz::policy_gate::PolicyGate::new(
                exec.clone(),
                Arc::new(common::recovery_keys()),
                "mailserver",
            )
            .with_guest_allowlist(Arc::new(setjoin_http_adapters::http_gate::GatewayGuestAllowlist)),
        );
        let table = RouteTable::default()
            .with(AuthAdminRoute::new(
                exec.clone(),
                Arc::new(common::recovery_keys()),
                "mailserver".into(),
            ))
            .with_policy_gate(setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::new(gate))
            .with_catchall(CatchallRoute::new());
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            table,
        )?
        .with_rust_auth_upstream(format!("http://{rust_auth}").parse()?)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));

        let resp = common::send(
            address,
            Request::post("/api/auth/admin/users/1/impersonate")
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("authorization", format!("Bearer {}", admin_token(a.user)))
                .body(common::full("{}"))?,
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200);
        let body = common::body_bytes(resp).await;
        assert_eq!(std::str::from_utf8(&body)?, r#"{"proxied":"rust-auth"}"#);
        assert_eq!(
            seen_rust_auth.lock().unwrap().as_slice(),
            &[(
                "POST".to_owned(),
                "/auth/admin/users/1/impersonate".to_owned()
            )]
        );

        owner
            .execute(
                "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,$2,'inviter@host.test',$3,'active')",
                &[&a.user, &email, &a.domain],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES('feature.guest_accounts',true) ON CONFLICT(key) DO UPDATE SET enabled=true",
                &[],
            )
            .await?;
        let guest_tok = super::admin_token_with(a.user, &[0x11; 32], |claims| {
            claims["acct"] = json!("guest");
            claims["admin"] = json!(false);
            claims["perms"] = json!([]);
        });
        let guest_resp = common::send(
            address,
            Request::get("/auth/admin/unknown")
                .header("host", "mail.test")
                .header("authorization", format!("Bearer {guest_tok}"))
                .body(common::full(""))?,
        )
        .await;
        assert_eq!(guest_resp.status().as_u16(), 404);
        let _ = common::body_bytes(guest_resp).await;

        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        assert!(setjoin_conformance::active_metrics(&metrics));
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;

    owner
        .execute("DELETE FROM guest_accounts WHERE user_id=$1", &[&a.user])
        .await?;
    if let Some(prev) = old_guest_flag {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
                &[&prev],
            )
            .await?;
    } else {
        owner
            .execute(
                "DELETE FROM feature_toggles WHERE key='feature.guest_accounts'",
                &[],
            )
            .await?;
    }
    common::remove_blob_account(&owner, &a).await?;
    result
}
