//! F02 HTTP adapter: the database-backed AD administration routes (slice 1) and
//! the two worker-independent LDAP reads (slice 2, #284).
//!
//! The LDAP runtime routes (#380) and the four AD runtime routes (#381) are served
//! here when the matching runtime is configured; otherwise they answer 503 "service unavailable".
use crate::directory_sync_input as input;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_directory_sync::Source;
use setjoin_pg::{AppPool, CommandOutcome, Rejection, WorkerPool};
use std::sync::Arc;

pub struct DirectorySyncRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    /// LDAP runtime (#380): present when Rust owns the LDAP routes and worker;
    /// without it the five runtime routes return 503 "service unavailable".
    pub ldap: Option<Arc<crate::directory_sync_workers::LdapRuntime>>,
    /// AD runtime (#381): present when Rust owns the four AD runtime routes and
    /// the `ad-sync` worker; without it they return 503 "service unavailable".
    pub ad: Option<Arc<crate::directory_sync_workers::AdRuntime>>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Config,
    SyncLog,
    LdapConfig,
    LdapSyncLog,
    Conflicts,
    Resolve,
    ResolveAll,
    FieldPolicyGet,
    FieldPolicySet,
    Principal,
    LdapPut,
    LdapTest,
    LdapPreview,
    LdapSync,
    LdapHealth,
    AdPut,
    AdTest,
    AdSync,
    AdHealth,
}

impl Action {
    fn authorize<T>(self, global: impl FnOnce() -> T, scoped: impl FnOnce() -> T) -> T {
        match self {
            // These handlers enforce user reach or filter the sync log by scope.
            Self::Conflicts
            | Self::Resolve
            | Self::ResolveAll
            | Self::FieldPolicyGet
            | Self::FieldPolicySet
            | Self::Principal
            | Self::SyncLog
            | Self::LdapSyncLog => scoped(),
            Self::Config
            | Self::LdapConfig
            | Self::LdapPut
            | Self::LdapTest
            | Self::LdapPreview
            | Self::LdapSync
            | Self::LdapHealth
            | Self::AdPut
            | Self::AdTest
            | Self::AdSync
            | Self::AdHealth => global(),
        }
    }
}

fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let table: [(bool, &str, Action); 19] = [
        (
            *method == Method::PUT,
            "/api/admin/ldap/config",
            Action::LdapPut,
        ),
        (
            *method == Method::POST,
            "/api/admin/ldap/test-connection",
            Action::LdapTest,
        ),
        (reads, "/api/admin/ldap/preview", Action::LdapPreview),
        (
            *method == Method::POST,
            "/api/admin/ldap/sync",
            Action::LdapSync,
        ),
        (reads, "/api/admin/ldap/health", Action::LdapHealth),
        (reads, "/api/admin/ldap/config", Action::LdapConfig),
        (reads, "/api/admin/ldap/sync-log", Action::LdapSyncLog),
        (reads, "/api/admin/ad/config", Action::Config),
        (
            *method == Method::PUT,
            "/api/admin/ad/config",
            Action::AdPut,
        ),
        (
            *method == Method::POST,
            "/api/admin/ad/test-connection",
            Action::AdTest,
        ),
        (
            *method == Method::POST,
            "/api/admin/ad/sync",
            Action::AdSync,
        ),
        (reads, "/api/admin/ad/health", Action::AdHealth),
        (reads, "/api/admin/ad/sync-log", Action::SyncLog),
        (reads, "/api/admin/ad/conflicts", Action::Conflicts),
        (
            *method == Method::POST,
            "/api/admin/ad/conflicts/{id}/resolve",
            Action::Resolve,
        ),
        (
            *method == Method::POST,
            "/api/admin/ad/conflicts/resolve-all",
            Action::ResolveAll,
        ),
        (reads, "/api/admin/ad/field-policy", Action::FieldPolicyGet),
        (
            *method == Method::PUT,
            "/api/admin/ad/field-policy",
            Action::FieldPolicySet,
        ),
        (
            *method == Method::POST,
            "/api/admin/ad/principal",
            Action::Principal,
        ),
    ];
    // Go's mux prefers the literal resolve-all over the {id} wildcard.
    table
        .iter()
        .filter(|(ok, pattern, _)| *ok && crate::routes::path_score(pattern, path).is_some())
        .max_by_key(|(_, pattern, _)| crate::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

impl<K: KeySource + 'static> Intercept for DirectorySyncRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path()).is_some()
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer, factory) = (
            self.exec.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.tx_factory.clone(),
        );
        let worker = self.worker.clone();
        let ldap_runtime = self.ldap.clone();
        let ad_runtime = self.ad.clone();
        Box::pin(async move {
            let Some(what) = action(r.method(), r.uri().path()) else {
                return fail(404, "not found", &c, "");
            };
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let Some(operation) = crate::jmap::random() else {
                return fail(503, "service unavailable", &c, "");
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            let ip = c.identity.client_ip.to_string();
            let Ok(user_principal) = factory.mint_user_from_authorized(&auth, &ip).await else {
                return fail(500, "database error", &c, &id);
            };
            let actor = auth.context();
            let writes = matches!(
                what,
                Action::Resolve
                    | Action::ResolveAll
                    | Action::FieldPolicySet
                    | Action::Principal
                    | Action::LdapPut
                    | Action::LdapTest
                    | Action::LdapPreview
                    | Action::LdapSync
                    | Action::AdPut
                    | Action::AdTest
                    | Action::AdSync
            );
            let required: &[&str] = if writes {
                &setjoin_directory_sync::IDENTITY_WRITE
            } else {
                &setjoin_directory_sync::AUTH_CONSOLE
            };
            let admin_opt = if actor.signed_admin() {
                factory.mint_admin_from_authorized(&auth, &ip).await.ok()
            } else {
                None
            };
            let deny_console = || async {
                let decoded = setjoin_http_wire::query::path_text(
                    r.uri()
                        .path()
                        .strip_prefix("/api")
                        .unwrap_or(r.uri().path()),
                );
                let _ = setjoin_directory_sync::console_denied(
                    &factory,
                    &user_principal,
                    &decoded,
                    &required.join("|"),
                    operation,
                )
                .await;
                fail(403, "Forbidden", &c, &id)
            };
            let Some(admin_principal) = admin_opt.filter(|a| a.allows_any(required)) else {
                return deny_console().await;
            };
            let Ok(admin) = what.authorize(
                || admin_principal.require_global_permission(required),
                || admin_principal.require_any_permission(required),
            ) else {
                return deny_console().await;
            };
            if ldap_runtime.is_none()
                && matches!(
                    what,
                    Action::LdapPut
                        | Action::LdapTest
                        | Action::LdapPreview
                        | Action::LdapSync
                        | Action::LdapHealth
                )
            {
                return fail(503, "service unavailable", &c, &id);
            }
            if ad_runtime.is_none()
                && matches!(
                    what,
                    Action::AdPut | Action::AdTest | Action::AdSync | Action::AdHealth
                )
            {
                return fail(503, "service unavailable", &c, &id);
            }
            let scope = admin_principal.enforced_domain_scope().unwrap_or(0);
            let reply =
                |body: String| crate::jmap::reply::response(body, c.identity.proto, id.clone());
            let db_error = |detail: &str| fail(500, detail, &c, &id);
            let unknown = || fail(503, "operation outcome unknown", &c, &id);
            match what {
                Action::Config | Action::LdapConfig => {
                    let source = if what == Action::Config {
                        Source::Ad
                    } else {
                        Source::Ldap
                    };
                    match setjoin_directory_sync::config(&factory, &admin, source).await {
                        Ok(body) => reply(body),
                        Err(_) => db_error("database error"),
                    }
                }
                Action::SyncLog | Action::LdapSyncLog => {
                    let source = if what == Action::SyncLog {
                        Source::Ad
                    } else {
                        Source::Ldap
                    };
                    let limit = match input::query(r.uri(), "limit") {
                        None => 20,
                        Some(v) if v.is_empty() => 20,
                        Some(v) => match v.parse::<i64>() {
                            Ok(n) if (1..=200).contains(&n) => n,
                            _ => return fail(400, "invalid limit", &c, &id),
                        },
                    };
                    match setjoin_directory_sync::sync_log(&factory, &admin, source, scope, limit)
                        .await
                    {
                        Ok(body) => reply(body),
                        Err(_) => db_error("database error"),
                    }
                }
                Action::Conflicts => {
                    match setjoin_directory_sync::conflicts(&factory, &admin).await {
                        Ok(body) => reply(body),
                        Err(_) => db_error("database error"),
                    }
                }
                Action::FieldPolicyGet => {
                    let user = match input::query(r.uri(), "user_id") {
                        None => return fail(400, "user_id required", &c, &id),
                        Some(v) if v.is_empty() => return fail(400, "user_id required", &c, &id),
                        Some(v) => match v.parse::<i64>() {
                            Ok(n) if n > 0 => n,
                            _ => return fail(400, "invalid user_id", &c, &id),
                        },
                    };
                    // Owner-approved security fix 2026-11-05 (#376): the target must be
                    // within the caller's administrative scope, as for the write.
                    {
                        match setjoin_directory_sync::reach_perm(
                            &factory,
                            &admin,
                            user,
                            &setjoin_directory_sync::AUTH_CONSOLE,
                        )
                        .await
                        {
                            Err(_) => return db_error("db error"),
                            Ok(false) => {
                                return fail(
                                    403,
                                    "target user not within your administrative scope",
                                    &c,
                                    &id,
                                )
                            }
                            Ok(true) => {}
                        }
                    }
                    match setjoin_directory_sync::field_policy(&factory, &admin, user).await {
                        Ok(body) => reply(body),
                        Err(_) => db_error("db error"),
                    }
                }
                Action::Resolve | Action::ResolveAll => {
                    let target = if what == Action::Resolve {
                        let segment = r.uri().path().split('/').nth(5).unwrap_or("");
                        let decoded = setjoin_http_wire::query::path_text(segment);
                        match decoded.parse::<i64>() {
                            Ok(n) if n > 0 => Some(n),
                            _ => return fail(400, "invalid conflict id", &c, &id),
                        }
                    } else {
                        None
                    };
                    let Ok(body) = input::first::<input::Resolution>(&mut r, 8 << 20).await else {
                        return fail(400, "invalid JSON", &c, &id);
                    };
                    let Some(resolution) = setjoin_directory_sync::resolution(&body.resolution)
                    else {
                        return fail(
                            400,
                            "resolution must be keep_local or accept_remote",
                            &c,
                            &id,
                        );
                    };
                    let outcome = match target {
                        Some(conflict) => {
                            setjoin_directory_sync::resolve_conflict(
                                &factory,
                                &user_principal,
                                &admin,
                                conflict,
                                resolution,
                                operation,
                            )
                            .await
                        }
                        None => {
                            setjoin_directory_sync::resolve_all(
                                &factory,
                                &user_principal,
                                &admin,
                                resolution,
                                operation,
                            )
                            .await
                        }
                    };
                    match outcome {
                        CommandOutcome::Committed(0) if target.is_some() => {
                            fail(404, "conflict not found", &c, &id)
                        }
                        CommandOutcome::Committed(_) => no_content(&c, &id),
                        CommandOutcome::RolledBack(_) => db_error("database error"),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::FieldPolicySet => {
                    let Ok(body) = input::first::<input::FieldPolicy>(&mut r, 8 << 20).await else {
                        return fail(400, "invalid JSON", &c, &id);
                    };
                    if body.policy != "local_only" && body.policy != "ad_managed" {
                        return fail(400, "policy must be local_only or ad_managed", &c, &id);
                    }
                    if body.policy == "ad_managed" && body.field == "krb5_principal" {
                        return fail(
                            400,
                            "krb5_principal is the SSO identity and is always local-only; directory sync can never manage it",
                            &c,
                            &id,
                        );
                    }
                    match setjoin_directory_sync::reach_perm(
                        &factory,
                        &admin,
                        body.user_id,
                        &setjoin_directory_sync::IDENTITY_WRITE,
                    )
                    .await
                    {
                        Err(_) => return db_error("database error"),
                        Ok(false) => {
                            return fail(
                                403,
                                "target user not within your administrative scope",
                                &c,
                                &id,
                            )
                        }
                        Ok(true) => {}
                    }
                    match setjoin_directory_sync::set_field_policy(
                        &factory,
                        &user_principal,
                        &admin,
                        body.user_id,
                        &body.field,
                        &body.policy,
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(_) => no_content(&c, &id),
                        CommandOutcome::RolledBack(_) => db_error("database error"),
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
                Action::LdapPut => {
                    use setjoin_directory_sync::ldap::admin as ldap_admin;
                    let Some(rt) = ldap_runtime.clone() else {
                        return fail(503, "service unavailable", &c, &id);
                    };
                    let Ok(body) =
                        input::first::<serde_json::Map<String, serde_json::Value>>(&mut r, 1 << 20)
                            .await
                    else {
                        return fail(400, "invalid JSON", &c, &id);
                    };
                    if !ldap_admin::validate_config(&body) {
                        return fail(400, "invalid LDAP config", &c, &id);
                    }
                    if let Err(msg) = ldap_admin::validate_ldap_settings(&body) {
                        return fail(400, msg, &c, &id);
                    }
                    let prepared = match ldap_admin::prepare_config(
                        rt.codec().await,
                        ldap_admin::Kind::Ldap,
                        &factory,
                        &admin,
                        &body,
                    )
                    .await
                    {
                        Ok(prepared) => prepared,
                        Err(error) if error == ldap_admin::BIND_PASSWORD_REQUIRED => {
                            return fail(400, ldap_admin::BIND_PASSWORD_REQUIRED, &c, &id);
                        }
                        Err(error) => {
                            eprintln!("setjoin-gateway: ldap config save failed: {error}");
                            return fail(500, "failed to save LDAP config", &c, &id);
                        }
                    };
                    let Some(worker_exec) = worker.as_ref() else {
                        return fail(500, "database error", &c, &id);
                    };
                    match save_prepared_config(worker_exec, &admin, &prepared, operation).await {
                        CommandOutcome::Committed(()) => {}
                        CommandOutcome::Unknown { .. } => return unknown(),
                        CommandOutcome::RolledBack(error) => {
                            eprintln!("setjoin-gateway: ldap config save failed: {error:?}");
                            return fail(500, "failed to save LDAP config", &c, &id);
                        }
                    }
                    match rt.reload().await {
                        Ok(_) => {
                            rt.wake.notify_one();
                            no_content(&c, &id)
                        }
                        Err(error) => {
                            eprintln!("setjoin-gateway: ldap config reload failed: {error}");
                            fail(500, "saved LDAP config but could not activate it", &c, &id)
                        }
                    }
                }
                Action::LdapTest | Action::LdapPreview | Action::LdapSync | Action::LdapHealth => {
                    use setjoin_directory_sync::ldap::admin as ldap_admin;
                    let Some(rt) = ldap_runtime.clone() else {
                        return fail(503, "service unavailable", &c, &id);
                    };
                    let loaded = rt.reload().await.unwrap_or(None);
                    let enabled = loaded.as_ref().is_some_and(|l| l.enabled);
                    if what == Action::LdapHealth {
                        return match ldap_admin::health_for(
                            &factory,
                            &admin,
                            loaded.is_some(),
                            "ldap",
                        )
                        .await
                        {
                            Ok(body) => reply(body),
                            Err(_) => db_error("database error"),
                        };
                    }
                    if what == Action::LdapSync && !enabled {
                        return fail(503, "LDAP sync not enabled", &c, &id);
                    }
                    let Some(loaded) = loaded else {
                        return fail(503, "LDAP sync not configured", &c, &id);
                    };
                    match what {
                        Action::LdapTest => match loaded.worker.dry_run(5).await {
                            Ok(checked) => reply(ldap_admin::dry_run_json(checked)),
                            Err(error) => {
                                eprintln!("setjoin-gateway: ldap test connection failed: {error}");
                                fail(
                                    500,
                                    ldap_admin::conn_error_message(Some(error.class)),
                                    &c,
                                    &id,
                                )
                            }
                        },
                        Action::LdapPreview => {
                            let limit = match input::query(r.uri(), "limit") {
                                None => 25,
                                Some(value) => match value.parse::<i64>() {
                                    Ok(n) if n > 0 => n,
                                    _ => return fail(400, "invalid limit", &c, &id),
                                },
                            };
                            match loaded.worker.preview(limit).await {
                                Ok((total, rows)) => reply(ldap_admin::preview_json(total, &rows)),
                                Err(error) => {
                                    eprintln!("setjoin-gateway: ldap preview failed: {error}");
                                    fail(
                                        500,
                                        ldap_admin::conn_error_message(Some(error.class)),
                                        &c,
                                        &id,
                                    )
                                }
                            }
                        }
                        _ => match loaded.worker.sync().await {
                            Ok(result) => reply(ldap_admin::sync_json(&result)),
                            Err(error) => {
                                eprintln!("setjoin-gateway: ldap sync failed: {error}");
                                fail(
                                    500,
                                    "Directory sync failed. Check the server logs for details.",
                                    &c,
                                    &id,
                                )
                            }
                        },
                    }
                }
                Action::AdPut => {
                    use setjoin_directory_sync::ldap::admin as ldap_admin;
                    let Some(rt) = ad_runtime.clone() else {
                        return fail(503, "service unavailable", &c, &id);
                    };
                    let Ok(body) =
                        input::first::<serde_json::Map<String, serde_json::Value>>(&mut r, 1 << 20)
                            .await
                    else {
                        return fail(400, "invalid JSON", &c, &id);
                    };
                    if !ldap_admin::validate_prefixed(&body, ldap_admin::Kind::Ad) {
                        return fail(400, "invalid AD config", &c, &id);
                    }
                    let prepared = match ldap_admin::prepare_config(
                        rt.codec().await,
                        ldap_admin::Kind::Ad,
                        &factory,
                        &admin,
                        &body,
                    )
                    .await
                    {
                        Ok(prepared) => prepared,
                        Err(error) if error == ldap_admin::BIND_PASSWORD_REQUIRED => {
                            return fail(400, ldap_admin::BIND_PASSWORD_REQUIRED, &c, &id);
                        }
                        Err(error) => {
                            eprintln!("setjoin-gateway: ad config save failed: {error}");
                            return fail(500, "failed to save AD config", &c, &id);
                        }
                    };
                    let Some(worker_exec) = worker.as_ref() else {
                        return fail(500, "database error", &c, &id);
                    };
                    match save_prepared_config(worker_exec, &admin, &prepared, operation).await {
                        CommandOutcome::Committed(()) => {}
                        CommandOutcome::Unknown { .. } => return unknown(),
                        CommandOutcome::RolledBack(error) => {
                            eprintln!("setjoin-gateway: ad config save failed: {error:?}");
                            return fail(500, "failed to save AD config", &c, &id);
                        }
                    }
                    match rt.reload().await {
                        Ok(_) => {
                            rt.wake.notify_one();
                            no_content(&c, &id)
                        }
                        Err(error) => {
                            eprintln!("setjoin-gateway: ad config reload failed: {error}");
                            fail(500, "saved AD config but could not activate it", &c, &id)
                        }
                    }
                }
                Action::AdTest | Action::AdSync | Action::AdHealth => {
                    use setjoin_directory_sync::ldap::admin as ldap_admin;
                    let Some(rt) = ad_runtime.clone() else {
                        return fail(503, "service unavailable", &c, &id);
                    };
                    let loaded = rt.reload().await.unwrap_or(None);
                    if what == Action::AdHealth {
                        return match ldap_admin::health_for(
                            &factory,
                            &admin,
                            loaded.is_some(),
                            "ad",
                        )
                        .await
                        {
                            Ok(body) => reply(body),
                            Err(_) => db_error("database error"),
                        };
                    }
                    let Some(loaded) = loaded else {
                        return fail(503, "AD sync not configured", &c, &id);
                    };
                    if what == Action::AdTest {
                        match loaded.worker.dry_run().await {
                            Ok(checked) => reply(ldap_admin::dry_run_json(checked)),
                            Err(error) => {
                                eprintln!("setjoin-gateway: ad test connection failed: {error}");
                                fail(
                                    500,
                                    "Could not connect to Active Directory. Verify the domain and credentials.",
                                    &c,
                                    &id,
                                )
                            }
                        }
                    } else {
                        match loaded.worker.sync().await {
                            Ok(result) => reply(ldap_admin::sync_json(&result)),
                            Err(error) => {
                                eprintln!("setjoin-gateway: ad sync failed: {error}");
                                fail(
                                    500,
                                    "AD sync failed. Check the server logs for details.",
                                    &c,
                                    &id,
                                )
                            }
                        }
                    }
                }
                Action::Principal => {
                    let Ok(body) = input::first::<input::Principal>(&mut r, 8 << 20).await else {
                        return fail(400, "invalid JSON", &c, &id);
                    };
                    if body.user_id <= 0 {
                        return fail(400, "userId required", &c, &id);
                    }
                    let principal = body.krb5_principal.trim();
                    if principal.is_empty() {
                        return fail(400, "krb5Principal required", &c, &id);
                    }
                    match setjoin_directory_sync::reach(&factory, &admin, body.user_id).await {
                        Err(_) => return db_error("database error"),
                        Ok(false) => {
                            return fail(
                                403,
                                "target user not within your administrative scope",
                                &c,
                                &id,
                            )
                        }
                        Ok(true) => {}
                    }
                    let old = match setjoin_directory_sync::principal_current(
                        &factory,
                        &admin,
                        body.user_id,
                    )
                    .await
                    {
                        Ok(Some(old)) => old,
                        Ok(None) => return fail(404, "user not found", &c, &id),
                        Err(_) => return db_error("database error"),
                    };
                    match setjoin_directory_sync::set_principal(
                        &factory,
                        &admin,
                        body.user_id,
                        principal,
                        old.as_deref(),
                        Some(ip.as_str()).filter(|v| !v.is_empty()),
                        operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(result) if result == "applied" => {
                            no_content(&c, &id)
                        }
                        CommandOutcome::Committed(_) => {
                            fail(409, "principal changed concurrently; retry", &c, &id)
                        }
                        CommandOutcome::RolledBack(error) => match code(&error) {
                            Some("BZ060") => fail(404, "user not found", &c, &id),
                            Some("BZ061") => fail(
                                403,
                                "target user not within your administrative scope",
                                &c,
                                &id,
                            ),
                            _ => db_error("database error"),
                        },
                        CommandOutcome::Unknown { .. } => unknown(),
                    }
                }
            }
        })
    }
}

async fn save_prepared_config(
    worker: &WorkerPool,
    admin: &setjoin_authz::principals::AdminPermissionProof,
    prepared: &setjoin_directory_sync::ldap::admin::PreparedConfig,
    operation: [u8; 16],
) -> CommandOutcome<(), setjoin_pg::StatementFailure> {
    if prepared.keys.is_empty() {
        return CommandOutcome::Committed(());
    }
    crate::mailboxes::worker_write_contract(
        worker,
        admin,
        &setjoin_directory_sync::sql::CONFIG_UPSERT_BATCH_ENCRYPTED,
        &[
            &prepared.keys,
            &prepared.texts,
            &prepared.flags,
            &prepared.description,
        ],
        operation,
        |rows| match rows {
            [row]
                if row
                    .try_get::<_, i64>(0)
                    .ok()
                    .and_then(|n| usize::try_from(n).ok())
                    == Some(prepared.keys.len()) =>
            {
                Ok(())
            }
            _ => Err(setjoin_pg::StatementFailure {
                sqlstate: None,
                hint: None,
                message: "unexpected directory configuration update count".into(),
            }),
        },
    )
    .await
}

fn code(error: &Rejection<setjoin_pg::StatementFailure>) -> Option<&str> {
    match error {
        Rejection::Statement(e) | Rejection::Body(e) => e.sqlstate.as_deref(),
        _ => None,
    }
}

/// Go's `WriteError`: a minimal problem document, empty instance, no language.
fn fail(status: u16, detail: &str, c: &RequestContext, id: &str) -> Response<Body> {
    let code =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    let body = crate::problem::Problem::new(code.as_u16(), detail).body();
    setjoin_http_wire::response::problem_response(body, code, None, c.identity.proto, id)
}
fn no_content(c: &RequestContext, id: &str) -> Response<Body> {
    setjoin_http_wire::response::no_content(c.identity.proto, id)
}

/// The identity-admin family's runtime projection of an AD/LDAP source as the
/// directory-sync catalog runtime takes it (the family crates cannot see each other).
pub fn source_config(
    c: setjoin_admin_identity::idv2_source::RuntimeConfig,
) -> crate::directory_sync_workers::SourceConfig {
    crate::directory_sync_workers::SourceConfig {
        source_key: c.source_key,
        kind: c.kind,
        host: c.host,
        port: c.port,
        transport: c.transport,
        base_dn: c.base_dn,
        bind_dn: c.bind_dn,
        subject_attribute: c.subject_attribute,
        user_filter: c.user_filter,
        group_filter: c.group_filter,
        password: c.password,
    }
}

/// Go's `probeIdentitySourceRuntime` for the identity source dry run (#400).
pub struct DirectoryProbe(pub setjoin_pg::WorkerPool);

impl crate::admin_identity_v2::SourceProbe for DirectoryProbe {
    fn probe<'a>(
        &'a self,
        config: &'a setjoin_admin_identity::idv2_source::RuntimeConfig,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), bool>> + Send + 'a>> {
        Box::pin(async move {
            crate::directory_sync_workers::catalog::probe(&self.0, &source_config(config.clone()))
                .await
                .map_err(|failure| failure.credential_rejected)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_admin_denied_on_organization_wide_routes() {
        // A domain, OU or scope-set grant satisfies only the scoped permission check.
        for (method, path) in [
            (Method::GET, "/api/admin/ad/config"),
            (Method::PUT, "/api/admin/ad/config"),
            (Method::POST, "/api/admin/ad/test-connection"),
            (Method::POST, "/api/admin/ad/sync"),
            (Method::GET, "/api/admin/ad/health"),
            (Method::GET, "/api/admin/ldap/config"),
            (Method::PUT, "/api/admin/ldap/config"),
            (Method::POST, "/api/admin/ldap/test-connection"),
            (Method::GET, "/api/admin/ldap/preview"),
            (Method::POST, "/api/admin/ldap/sync"),
            (Method::GET, "/api/admin/ldap/health"),
        ] {
            let route = action(&method, path).expect("registered route");
            assert_eq!(route.authorize(|| Err(()), || Ok(())), Err(()), "{path}");
            if method == Method::GET {
                let head = action(&Method::HEAD, path).expect("registered HEAD route");
                assert_eq!(head.authorize(|| Err(()), || Ok(())), Err(()), "{path}");
            }
        }
    }

    #[test]
    fn scoped_admin_reaches_user_and_log_scope_checks() {
        for route in [
            Action::Conflicts,
            Action::Resolve,
            Action::ResolveAll,
            Action::FieldPolicyGet,
            Action::FieldPolicySet,
            Action::Principal,
            Action::SyncLog,
            Action::LdapSyncLog,
        ] {
            assert_eq!(route.authorize(|| Err(()), || Ok(())), Ok(()));
        }
    }
}
