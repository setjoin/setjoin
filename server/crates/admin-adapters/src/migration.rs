//! F05 slice `migration` HTTP adapter (#293): job list/get/delete, the global
//! source profiles, job controls, provider connection tests and Microsoft consent
//! callback. All migration shapes are native (#446). Gates mirror Go's chain:
//! `requireMailPerm` (reads) or `requireMailPipeline` (writes and the consent
//! start), then `requireOrgWideSurface`, from the live governed grants.
use crate::admin_identity_input::query;
use crate::mailboxes::{json_body, segment, segment_path, unknown_outcome, worker_write_contract};
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, PrincipalError, TxFactory, UserPrincipal};
use setjoin_authz::token::KeySource;
use setjoin_http_wire::{input::Object, json_text_line};
use setjoin_mailboxes::migration as db;
use setjoin_mailboxes::private_policy;
use setjoin_pg::{AppPool, CommandOutcome, WorkerPool};
use std::sync::Arc;

pub struct MigrationRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub keys: Arc<K>,
    pub issuer: String,
    /// Raw `DB_ENCRYPTION_KEY`: the root Go derives the `system` key from.
    pub encryption_key: String,
    /// The job runner (#431) and the worker credential its routes read and write
    /// with. Without one the routes that drive it are not matched and stay with Go.
    pub runner: Option<Runner>,
    /// The configured public host (`HOSTNAME`): the only host the M365 consent
    /// `redirect_uri` is ever built from (owner-approved security fix 2026-11-05, #430).
    pub public_host: String,
    pub tx_factory: TxFactory,
}

/// Whether `HOSTNAME` names a real public host: set, non-empty and not loopback `localhost`.
pub fn public_host_usable(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    !host.is_empty() && !host.eq_ignore_ascii_case("localhost")
}

/// The Microsoft admin-consent URL. Owner-approved security fix 2026-11-05 (#430): `client_id` is
/// query-escaped and `redirect_uri` is built from the configured public host, never from the
/// client-supplied `Host` header (frozen Go concatenated the stored client id unescaped and
/// trusted the Host header, so a poisoned Host steered the consent to an attacker's host).
pub fn consent_url(auth_base: &str, client_id: &str, public_host: &str, token: &str) -> String {
    let client = query_escape(client_id);
    let redirect = format!("https://{public_host}/admin/migration/m365/callback");
    format!(
        "{auth_base}/organizations/adminconsent?client_id={client}&redirect_uri={}&state={}",
        query_escape(&redirect),
        query_escape(token)
    )
}

#[derive(Clone)]
pub struct Runner {
    pub orchestrator: crate::migration_runner::Orchestrator,
    pub worker: WorkerPool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Action {
    Jobs,
    Job,
    JobDelete,
    SourceGet,
    SourceDelete,
    PutImap,
    PutEws,
    PutM365,
    Connect,
    Callback,
    Start,
    TestConnection,
    Cancel,
    Retry,
    Pause,
    Resume,
}

pub(crate) fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let post = *method == Method::POST;
    let table: [(bool, &str, Action); 16] = [
        (reads, "/api/admin/migration/jobs", Action::Jobs),
        (reads, "/api/admin/migration/jobs/{id}", Action::Job),
        (
            *method == Method::DELETE,
            "/api/admin/migration/jobs/{id}",
            Action::JobDelete,
        ),
        (
            reads,
            "/api/admin/migration/source/{type}",
            Action::SourceGet,
        ),
        (
            *method == Method::DELETE,
            "/api/admin/migration/source/{type}",
            Action::SourceDelete,
        ),
        (
            *method == Method::PUT,
            "/api/admin/migration/source/imap",
            Action::PutImap,
        ),
        (
            *method == Method::PUT,
            "/api/admin/migration/source/ews",
            Action::PutEws,
        ),
        (
            *method == Method::PUT,
            "/api/admin/migration/source/m365",
            Action::PutM365,
        ),
        (reads, "/api/admin/migration/m365/connect", Action::Connect),
        (
            reads,
            "/api/admin/migration/m365/callback",
            Action::Callback,
        ),
        (post, "/api/admin/migration/start", Action::Start),
        (
            post,
            "/api/admin/migration/test-connection",
            Action::TestConnection,
        ),
        (
            post,
            "/api/admin/migration/jobs/{id}/cancel",
            Action::Cancel,
        ),
        (post, "/api/admin/migration/jobs/{id}/retry", Action::Retry),
        (post, "/api/admin/migration/jobs/{id}/pause", Action::Pause),
        (
            post,
            "/api/admin/migration/jobs/{id}/resume",
            Action::Resume,
        ),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| *ok && crate::routes::path_score(pattern, path).is_some())
        .max_by_key(|(_, pattern, _)| crate::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ImapBody {
    host: String,
    port: i64,
    tls_mode: String,
    private_hosts: Vec<Option<String>>,
    private_cidrs: Vec<Option<String>>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EwsBody {
    #[serde(rename = "serverURL")]
    url: String,
    username: String,
    password: String,
    #[serde(rename = "authMode")]
    auth_mode: String,
    #[serde(rename = "insecureSkipVerify")]
    insecure: bool,
    #[serde(rename = "privateHosts")]
    private_hosts: Vec<Option<String>>,
    #[serde(rename = "privateCIDRs")]
    private_cidrs: Vec<Option<String>>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StartTarget {
    source_email: String,
    target_email: String,
    password: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StartBody {
    source_type: String,
    auth_mode: String,
    targets: Vec<Object<StartTarget>>,
    imap_host: String,
    imap_port: i64,
    imap_ssl: Option<bool>,
    tls_mode: String,
    ews_url: String,
    ews_username: String,
    ews_password: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TestBody {
    source_type: String,
    host: String,
    port: i64,
    ssl: Option<bool>,
    tls_mode: String,
    url: String,
    username: String,
    password: String,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct M365Body {
    client_id: String,
    client_secret: String,
    tenant_id: String,
    cloud: String,
    source_email: String,
    source_user_id: String,
}

fn flat(items: Vec<Option<String>>) -> Vec<String> {
    items.into_iter().map(Option::unwrap_or_default).collect()
}

/// Go's `url.QueryEscape`.
fn query_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

use setjoin_http_wire::html_escape;

/// Go's `http.Error`: plain text with a newline.
fn text_error(status: u16, message: &str, c: &RequestContext, id: &str) -> Response<Body> {
    let mut response =
        crate::jmap::reply::response(format!("{message}\n"), c.identity.proto, id.to_owned());
    *response.status_mut() = hyper::StatusCode::from_u16(status).expect("status");
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

impl<K: KeySource + 'static> Intercept for MigrationRoute<K> {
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
        let (exec, worker, keys, issuer, root) = (
            self.exec.clone(),
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.encryption_key.clone(),
        );
        let runner = self.runner.clone();
        let public_host = self.public_host.clone();
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let Some(what) = action(r.method(), r.uri().path()) else {
                return c.problem(503, "service unavailable", "");
            };
            let Some(auth) = setjoin_authz::authorize_request(
                &exec,
                &keys,
                &issuer,
                r.headers(),
                c.identity.proto,
            )
            .await
            else {
                return c.problem(401, "Unauthorized", "");
            };
            let worker_pool_exec = runner.as_ref().map(|r| &r.worker).unwrap_or(&worker);
            let Some(operation) = crate::jmap::random() else {
                return c.problem(503, "service unavailable", "");
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            let client_ip = c.identity.client_ip.to_string();
            let Ok(user) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
                return c.problem(503, "service unavailable", "");
            };
            let path = r.uri().path().to_owned();
            let go_path = segment_path(&path);
            let required: &[&str] = match what {
                Action::Jobs | Action::Job | Action::SourceGet => &setjoin_mailboxes::MAIL_CONSOLE,
                _ => &db::PIPELINE,
            };
            let admin = if auth.context().signed_admin() {
                match factory.mint_admin_from_authorized(&auth, &client_ip).await {
                    Ok(admin) => Some(admin),
                    Err(PrincipalError::Unavailable(_)) => {
                        return c.problem(503, "service unavailable", "");
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            let Some((admin, proof)) = admin.and_then(|admin| {
                let proof = admin.require_any_permission(required).ok()?;
                Some((admin, proof))
            }) else {
                let _ = setjoin_mailboxes::console_denied(
                    &factory,
                    &user,
                    &go_path,
                    &required.join("|"),
                    operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            };
            // `requireOrgWideSurface`: a domain-scoped principal is refused, audited.
            let scope = admin.enforced_domain_scope().unwrap_or(0);
            if scope != 0 {
                let detail =
                    format!("org-wide-only surface (domain-scoped principal; domain={scope})");
                let _ = setjoin_mailboxes::console_denied(
                    &factory, &user, &go_path, &detail, operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            }
            let head = r.method() == Method::HEAD;
            let reply = |body: String| {
                // net/http buffers 2 KiB of a handler's output; a larger single
                // write is flushed before the handler returns and sent chunked.
                let chunked = body.len() > 2048 && !head;
                let mut response = crate::jmap::reply::response(body, c.identity.proto, id.clone());
                if chunked {
                    response.headers_mut().insert(
                        "transfer-encoding",
                        hyper::header::HeaderValue::from_static("chunked"),
                    );
                }
                response
            };
            let problem = |status: u16, detail: &str| c.problem(status, detail, &id);
            let status_only = |status: u16| {
                let mut response =
                    crate::jmap::reply::response(String::new(), c.identity.proto, id.clone());
                *response.status_mut() = hyper::StatusCode::from_u16(status).expect("status");
                response.headers_mut().remove("content-type");
                response
            };
            let job_id = || segment(&path, 5).parse::<i64>();
            match what {
                Action::Jobs => {
                    let status = query(r.uri(), "status").unwrap_or_default();
                    let user_q = query(r.uri(), "user_id").unwrap_or_default();
                    if !user_q.is_empty() && user_q.parse::<i64>().is_err() {
                        return problem(400, "invalid user_id");
                    }
                    match db::list(&factory, &proof, &status, &user_q).await {
                        Ok(body) => reply(body),
                        Err(_) => problem(500, "query failed"),
                    }
                }
                Action::Job => {
                    let Ok(job) = job_id() else {
                        return problem(400, "invalid job id");
                    };
                    match db::get(&factory, &proof, job).await {
                        Some(body) => reply(body),
                        None => problem(404, "job not found"),
                    }
                }
                Action::JobDelete => {
                    let Ok(job) = job_id() else {
                        return problem(400, "invalid job id");
                    };
                    // Stop any in-process running job before deleting its row (#212).
                    if let Some(runner) = &runner {
                        let _ = runner.orchestrator.cancel_job(job);
                    }
                    match worker_write_contract(
                        worker_pool_exec,
                        &proof,
                        &setjoin_mailboxes::sql::MIGRATION_JOB_DELETE,
                        &[&job],
                        operation,
                        db::affected_any,
                    )
                    .await
                    {
                        CommandOutcome::Committed(true) => status_only(204),
                        CommandOutcome::Committed(false) => problem(404, "job not found"),
                        CommandOutcome::RolledBack(_) => problem(500, "delete failed"),
                        CommandOutcome::Unknown { .. } => unknown_outcome(&c, &id),
                    }
                }
                Action::SourceGet => {
                    let source = segment(&path, 5);
                    let Some(key) = db::config_key(&source) else {
                        return problem(404, "unknown source type");
                    };
                    let Some((value, encrypted)) = db::config(&factory, &user, key).await else {
                        return problem(404, "config not found");
                    };
                    if source == "imap" && !encrypted && !value.is_empty() {
                        return reply(value);
                    }
                    if encrypted {
                        match db::unseal(&value, &root) {
                            db::Unsealed::BadWrapper => {
                                return problem(500, "invalid encrypted config")
                            }
                            db::Unsealed::BadBase64 => {
                                return problem(500, "invalid encrypted data")
                            }
                            db::Unsealed::Undecryptable => {}
                            db::Unsealed::Plain(plain) => {
                                if source == "imap" {
                                    return reply(json_text_line(plain.to_string()));
                                } else if source == "ews" {
                                    if let Ok(mut cfg) = db::Ews::from_value(&plain) {
                                        cfg.password.clear();
                                        return reply(json_text_line(cfg.json()));
                                    }
                                } else if source == "m365" {
                                    if let Ok(mut cfg) = db::M365::from_value(&plain) {
                                        cfg.client_secret.clear();
                                        return reply(json_text_line(cfg.json()));
                                    }
                                }
                            }
                        }
                    }
                    problem(404, "config not found")
                }
                Action::SourceDelete => {
                    let source = segment(&path, 5);
                    let Some(key) = db::config_key(&source) else {
                        return problem(404, "unknown source type");
                    };
                    match worker_write_contract(
                        worker_pool_exec,
                        &proof,
                        &setjoin_mailboxes::sql::MIGRATION_CONFIG_DELETE,
                        &[&key],
                        operation,
                        |rows| db::affected_any(rows).map(|_| ()),
                    )
                    .await
                    {
                        CommandOutcome::Committed(()) => status_only(204),
                        CommandOutcome::RolledBack(_) => problem(500, "delete failed"),
                        CommandOutcome::Unknown { .. } => unknown_outcome(&c, &id),
                    }
                }
                Action::PutImap => {
                    let Ok(body) = json_body::<ImapBody>(&mut r).await else {
                        return problem(400, "invalid JSON body");
                    };
                    if body.host.is_empty() {
                        return problem(400, "host is required");
                    }
                    let port = if body.port == 0 { 993 } else { body.port };
                    let tls = match normalize_imap_tls_mode(&body.tls_mode, None) {
                        Ok(tls) => tls,
                        Err(e) => return problem(400, &e),
                    };
                    let (hosts, cidrs) = (flat(body.private_hosts), flat(body.private_cidrs));
                    if let Err(e) = private_policy::compile_private_policy(&hosts, &cidrs) {
                        return problem(400, &format!("invalid private-network policy: {e}"));
                    }
                    let raw = db::imap_json(&body.host, port, tls, &hosts, &cidrs);
                    save(
                        worker_pool_exec,
                        &proof,
                        "imap.defaults",
                        &raw,
                        false,
                        operation,
                        &c,
                        &id,
                    )
                    .await
                    .unwrap_or_else(|| status_only(204))
                }
                Action::PutEws => {
                    let Ok(body) = json_body::<EwsBody>(&mut r).await else {
                        return problem(400, "invalid JSON body");
                    };
                    if body.url.is_empty() {
                        return problem(400, "serverURL is required");
                    }
                    if body.username.is_empty() {
                        return problem(400, "username is required");
                    }
                    if let Err(detail) = validate_ews_auth(&body.auth_mode, &[]) {
                        return problem(400, detail);
                    }
                    let (hosts, cidrs) = (flat(body.private_hosts), flat(body.private_cidrs));
                    let cfg = db::Ews {
                        url: body.url,
                        username: body.username,
                        password: body.password,
                        auth_mode: if body.auth_mode.is_empty() {
                            "per_user".into()
                        } else {
                            body.auth_mode
                        },
                        insecure: body.insecure,
                        hosts,
                        cidrs,
                    };
                    if let Err(e) = private_policy::compile_private_policy(&cfg.hosts, &cfg.cidrs) {
                        return problem(400, &format!("invalid private-network policy: {e}"));
                    }
                    if let Err(e) = private_policy::validate_ews_url(&cfg.url, &cfg.hosts) {
                        return problem(400, &format!("invalid serverURL: {e}"));
                    }
                    let Some(wrapped) = seal(&root, &cfg.json()) else {
                        return problem(500, "encryption failed");
                    };
                    save(
                        worker_pool_exec,
                        &proof,
                        "ews.global",
                        &wrapped,
                        true,
                        operation,
                        &c,
                        &id,
                    )
                    .await
                    .unwrap_or_else(|| status_only(204))
                }
                Action::PutM365 => {
                    let Ok(body) = json_body::<M365Body>(&mut r).await else {
                        return problem(400, "invalid JSON body");
                    };
                    if body.client_id.is_empty() {
                        return problem(400, "client_id is required");
                    }
                    if body.client_secret.is_empty() {
                        return problem(400, "client_secret is required");
                    }
                    let cfg = db::M365 {
                        client_id: body.client_id,
                        client_secret: body.client_secret,
                        tenant_id: body.tenant_id,
                        cloud: body.cloud,
                        source_email: body.source_email,
                        source_user_id: body.source_user_id,
                    };
                    let Some(wrapped) = seal(&root, &cfg.json()) else {
                        return problem(500, "encryption failed");
                    };
                    save(
                        worker_pool_exec,
                        &proof,
                        "m365.app",
                        &wrapped,
                        true,
                        operation,
                        &c,
                        &id,
                    )
                    .await
                    .unwrap_or_else(|| status_only(204))
                }
                Action::Cancel | Action::Retry | Action::Pause | Action::Resume => {
                    let Some(runner) = &runner else {
                        return c.problem(503, "service unavailable", "");
                    };
                    let Ok(job) = job_id() else {
                        return problem(400, "invalid job id");
                    };
                    let o = &runner.orchestrator;
                    let status = match db::job_status(&factory, &proof, job).await {
                        Ok(Some(s)) => s,
                        Ok(None) => return problem(404, "job not found"),
                        Err(_) => return problem(500, "query failed"),
                    };
                    match what {
                        Action::Retry => {
                            if matches!(status.as_str(), "completed" | "cancelled" | "failed") {
                                problem(409, "job is in terminal state and cannot be retried")
                            } else {
                                match o.start_job(job) {
                                    Ok(()) => status_only(202),
                                    Err(e) if e.contains("already running") => {
                                        problem(409, "job is already running")
                                    }
                                    Err(_) => problem(500, "failed to retry job"),
                                }
                            }
                        }
                        Action::Cancel => {
                            if o.cancel_job(job).is_ok() {
                                status_only(204)
                            } else if !matches!(
                                status.as_str(),
                                "completed" | "cancelled" | "failed"
                            ) {
                                match o.orchestrate(job, "cancel", None).await {
                                    Ok(_) => status_only(204),
                                    Err(_) => problem(409, "job is not running"),
                                }
                            } else {
                                problem(409, "job is not running")
                            }
                        }
                        Action::Pause => {
                            if o.pause_job(job).is_ok() {
                                status_only(202)
                            } else {
                                problem(409, "job is not running")
                            }
                        }
                        Action::Resume => {
                            if matches!(status.as_str(), "completed" | "cancelled" | "failed") {
                                problem(409, "job is not running or paused")
                            } else {
                                match o.resume_job(job) {
                                    Ok(()) => status_only(202),
                                    Err(_) => problem(409, "job cannot be resumed"),
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                Action::TestConnection => {
                    let Some(runner) = &runner else {
                        return c.problem(503, "service unavailable", "");
                    };
                    let Ok(body) = json_body::<TestBody>(&mut r).await else {
                        return problem(400, "invalid JSON body");
                    };
                    match body.source_type.as_str() {
                        "imap" => {
                            if body.host.is_empty() {
                                return problem(400, "host is required");
                            }
                            let tls = match normalize_imap_tls_mode(&body.tls_mode, body.ssl) {
                                Ok(tls) => tls,
                                Err(e) => return problem(400, &e),
                            };
                            let connector = crate::migration_runner::ImapConnector::new(
                                crate::migration_runner::ImapConfig {
                                    host: body.host.clone(),
                                    port: default_port(body.port),
                                    tls_mode: tls.to_owned(),
                                    username: body.username.clone(),
                                    password: body.password.clone(),
                                    ..Default::default()
                                },
                                runner.orchestrator.dialer(),
                            );
                            let check = async {
                                if body.username.is_empty() {
                                    connector.reachability().await
                                } else {
                                    connector.test_connection().await
                                }
                            };
                            match tokio::time::timeout(std::time::Duration::from_secs(10), check)
                                .await
                            {
                                Ok(Ok(())) => reply("{\"ok\":true}\n".to_owned()),
                                Ok(Err(e)) => problem(502, &format!("connection failed: {e}")),
                                Err(_) => problem(504, "connection test timed out after 10s"),
                            }
                        }
                        "ews" => {
                            if body.url.is_empty() {
                                return problem(400, "url is required");
                            }
                            if let Err(e) = private_policy::validate_ews_url(&body.url, &[]) {
                                return problem(400, e);
                            }
                            let connector = match runner.orchestrator.ews(
                                crate::migration_runner::ews::EwsConfig {
                                    server_url: body.url,
                                    username: body.username,
                                    password: body.password,
                                    ..Default::default()
                                },
                            ) {
                                Ok(c) => c,
                                Err(e) => return problem(502, &format!("connection failed: {e}")),
                            };
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                connector.test_connection(),
                            )
                            .await
                            {
                                Ok(Ok(())) => reply("{\"ok\":true}\n".into()),
                                Ok(Err(e)) => problem(502, &format!("connection failed: {e}")),
                                Err(_) => problem(504, "connection test timed out after 10s"),
                            }
                        }
                        "m365" => {
                            let cfg = match db::config(&factory, &user, "m365.app").await {
                                Some((value, true)) => match db::unseal(&value, &root) {
                                    db::Unsealed::Plain(v) => db::M365::from_value(&v).ok(),
                                    _ => None,
                                },
                                _ => None,
                            };
                            let Some(cfg) = cfg else {
                                return problem(
                                    400,
                                    "M365 config not found — save client ID and secret first",
                                );
                            };
                            let mut connector = match runner.orchestrator.m365(cfg) {
                                Ok(c) => c,
                                Err(e) => return problem(502, &format!("connection failed: {e}")),
                            };
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                connector.test_connection(),
                            )
                            .await
                            {
                                Ok(Ok(())) => reply("{\"ok\":true}\n".into()),
                                Ok(Err(e)) => problem(502, &format!("connection failed: {e}")),
                                Err(_) => problem(504, "connection test timed out after 10s"),
                            }
                        }
                        _ => problem(400, "source_type must be one of imap, ews, m365"),
                    }
                }
                Action::Start => {
                    let Some(runner) = &runner else {
                        return c.problem(503, "service unavailable", "");
                    };
                    let Ok(body) = json_body::<StartBody>(&mut r).await else {
                        return problem(400, "invalid JSON body");
                    };
                    start(&factory, &proof, runner, body, operation, &problem, &c, &id).await
                }
                Action::Callback => {
                    callback(
                        &factory,
                        runner.as_ref(),
                        &user,
                        &r,
                        &root,
                        operation,
                        &c,
                        &id,
                    )
                    .await
                }
                Action::Connect => {
                    // Owner-approved security fix #531 (2026-11-06): with HOSTNAME unset, empty or
                    // "localhost" the consent redirect would be https://localhost (frozen Go
                    // trusted the request Host instead); refuse rather than steer the consent.
                    if !public_host_usable(&public_host) {
                        return text_error(503, "public hostname is not configured", &c, &id);
                    }
                    let cloud = match query(r.uri(), "cloud").unwrap_or_default().as_str() {
                        "" => "global".to_owned(),
                        other => other.to_owned(),
                    };
                    if cloud != "global" && cloud != "china" {
                        return text_error(400, "unknown cloud", &c, &id);
                    }
                    let stored =
                        match db::config(&factory, &user, "m365.app").await {
                            Some((value, true)) => value,
                            _ => return text_error(
                                400,
                                "M365 config not found \u{2014} save client ID and secret first",
                                &c,
                                &id,
                            ),
                        };
                    let cfg = match db::unseal(&stored, &root) {
                        db::Unsealed::BadWrapper => {
                            return text_error(500, "failed to parse M365 config", &c, &id)
                        }
                        db::Unsealed::Plain(plain) => match db::M365::from_value(&plain) {
                            Ok(cfg) => cfg,
                            Err(_) => {
                                return text_error(500, "failed to read M365 config", &c, &id)
                            }
                        },
                        _ => return text_error(500, "failed to read M365 config", &c, &id),
                    };
                    let auth_base = if cloud == "china" {
                        "https://login.chinacloudapi.cn"
                    } else {
                        "https://login.microsoftonline.com"
                    };
                    let (Some(a), Some(b)) = (crate::jmap::random(), crate::jmap::random()) else {
                        return text_error(500, "failed to generate state token", &c, &id);
                    };
                    let token: String = a
                        .iter()
                        .chain(b.iter())
                        .map(|x| format!("{x:02x}"))
                        .collect();
                    let consent = consent_url(auth_base, &cfg.client_id, &public_host, &token);
                    // hexEscapeNonASCII
                    let mut location = String::new();
                    for b in consent.bytes() {
                        if b >= 0x80 {
                            location.push_str(&format!("%{b:x}"));
                        } else {
                            location.push(b as char);
                        }
                    }
                    let secure = if c.identity.proto == "https" {
                        "; Secure"
                    } else {
                        ""
                    };
                    let cookie = format!(
                        "m365_oauth_state={token}; Path=/admin/migration/m365; Max-Age=600; HttpOnly{secure}; SameSite=Lax"
                    );
                    let (Ok(location_value), Ok(cookie_value)) = (
                        hyper::header::HeaderValue::from_str(&location),
                        hyper::header::HeaderValue::from_str(&cookie),
                    ) else {
                        // A value the header writer would have rewritten: let Go answer.
                        return c.problem(503, "service unavailable", "");
                    };
                    match db::mint_consent(&factory, &user, &token, &cloud, 600, operation).await {
                        CommandOutcome::Committed(()) => {}
                        CommandOutcome::RolledBack(_) => {
                            return text_error(500, "failed to start consent flow", &c, &id)
                        }
                        CommandOutcome::Unknown { .. } => return unknown_outcome(&c, &id),
                    }
                    let body = if r.method() == Method::GET {
                        format!("<a href=\"{}\">Found</a>.\n\n", html_escape(&consent))
                    } else {
                        String::new()
                    };
                    let mut response =
                        crate::jmap::reply::response(body, c.identity.proto, id.clone());
                    *response.status_mut() = hyper::StatusCode::FOUND;
                    let headers = response.headers_mut();
                    headers.insert("location", location_value);
                    headers.append("set-cookie", cookie_value);
                    headers.insert(
                        "content-type",
                        hyper::header::HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    response
                }
            }
        })
    }
}

fn seal(root: &str, plaintext: &str) -> Option<String> {
    let key = db::derive_key(root, "system")?;
    Some(db::wrapper(&db::seal(plaintext.as_bytes(), &key)?))
}

#[allow(clippy::too_many_arguments)]
async fn save(
    worker: &WorkerPool,
    proof: &AdminPermissionProof,
    key: &str,
    value: &str,
    sealed: bool,
    operation: [u8; 16],
    c: &RequestContext,
    id: &str,
) -> Option<Response<Body>> {
    match worker_write_contract(
        worker,
        proof,
        &setjoin_mailboxes::sql::MIGRATION_CONFIG_UPSERT,
        &[&key, &value, &sealed],
        operation,
        db::affected_any,
    )
    .await
    {
        CommandOutcome::Committed(_) => None,
        CommandOutcome::RolledBack(_) => Some(c.problem(500, "save failed", id)),
        CommandOutcome::Unknown { .. } => Some(unknown_outcome(c, id)),
    }
}

/// Go's `defaultPort`.
fn default_port(p: i64) -> i64 {
    if p == 0 {
        993
    } else {
        p
    }
}

/// Normalize an IMAP `tls_mode` with the legacy `ssl` boolean fallback shared
/// by `PutImap`, `TestConnection` and `start()`. Matching is exact and
/// byte-for-byte: no trimming and no case folding (`"SSL"`, `" tls "` are
/// rejected). An empty string uses the legacy boolean (`Some(false)` yields
/// `"none"`, `Some(true)` and `None` yield `"tls"`), while a non-empty
/// `tls_mode` always wins over the legacy flag. The legacy `"ssl"` alias
/// normalizes to `"tls"`. `PutImap` has no legacy boolean and passes `None`.
fn normalize_imap_tls_mode(
    tls_mode: &str,
    legacy_ssl: Option<bool>,
) -> Result<&'static str, String> {
    let mode = if tls_mode.is_empty() {
        if legacy_ssl == Some(false) {
            "none"
        } else {
            "tls"
        }
    } else if tls_mode == "ssl" {
        "tls"
    } else {
        tls_mode
    };
    match mode {
        "tls" => Ok("tls"),
        "starttls" => Ok("starttls"),
        "none" => Ok("none"),
        _ => Err(format!(
            "unsupported tls_mode {} (must be tls, starttls, or none)",
            private_policy::quote(mode)
        )),
    }
}

fn validate_ews_auth(mode: &str, targets: &[Object<StartTarget>]) -> Result<(), &'static str> {
    match mode {
        "per_user" if targets.iter().any(|Object(t)| t.password.is_empty()) => {
            Err("per_user EWS migration requires a password for every target")
        }
        "" | "per_user" | "impersonation" => Ok(()),
        _ => Err("unsupported EWS authentication mode"),
    }
}

/// Preserve the first 256 IDs while distinguishing every target in a larger batch.
fn target_operation(mut operation: [u8; 16], index: usize) -> [u8; 16] {
    for (byte, part) in operation.iter_mut().rev().zip(index.to_le_bytes()) {
        *byte = byte.wrapping_add(part);
    }
    operation
}

/// Go's `AdminAPI.Start`: one job per target, keyed on the target user so
/// multi-target bulk starts succeed concurrently under `migration_one_active_per_user`
/// while preserving org-wide admin authorization and verified actor provenance (#229, #317).
#[allow(clippy::too_many_arguments)]
async fn start(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    runner: &Runner,
    body: StartBody,
    operation: [u8; 16],
    problem: &(impl Fn(u16, &str) -> Response<Body> + Sync),
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    let imap_tls = match body.source_type.as_str() {
        "imap" => {
            if body.imap_host.is_empty() {
                return problem(400, "imap_host is required");
            }
            match normalize_imap_tls_mode(&body.tls_mode, body.imap_ssl) {
                Ok(tls) => tls.to_owned(),
                Err(e) => return problem(400, &e),
            }
        }
        "ews" => {
            if body.ews_url.is_empty() {
                return problem(400, "ews_url is required");
            }
            if let Err(e) = private_policy::validate_ews_url(&body.ews_url, &[]) {
                return problem(400, e);
            }
            if let Err(detail) = validate_ews_auth(&body.auth_mode, &body.targets) {
                return problem(400, detail);
            }
            String::new()
        }
        "m365" => String::new(),
        _ => return problem(400, "source_type must be one of imap, ews, m365"),
    };
    if body.targets.is_empty() {
        return problem(
            400,
            "targets[] is required (at least one source/target pair)",
        );
    }
    if body
        .targets
        .iter()
        .any(|Object(t)| t.source_email.is_empty() || t.target_email.is_empty())
    {
        return problem(400, "every target needs source_email and target_email");
    }
    let use_global = db::has_global(factory, &body.source_type).await;
    if body.source_type == "m365" && !use_global {
        return problem(
            400,
            "M365 global config not found \u{2014} admin must configure it first",
        );
    }
    let Some(key) = runner.orchestrator.encryption_key() else {
        return problem(400, "failed to create any migration jobs");
    };
    let mut ids: Vec<i64> = vec![];
    let mut first_error = String::new();
    for (index, Object(target)) in body.targets.iter().enumerate() {
        let mut config = serde_json::json!({
            "use_global_auth": use_global,
            "source_type": body.source_type,
            "self_service": false,
        });
        match body.source_type.as_str() {
            "imap" => {
                config["imap"] = serde_json::json!({
                    "host": body.imap_host,
                    "port": default_port(body.imap_port),
                    "tls_mode": imap_tls.as_str(),
                    "credentials": {"username": target.source_email, "password": target.password},
                });
            }
            "ews" => {
                let (mut username, mut password, mut impersonate) = (
                    body.ews_username.clone(),
                    body.ews_password.clone(),
                    String::new(),
                );
                if body.auth_mode == "per_user" {
                    username = target.source_email.clone();
                    password = target.password.clone();
                } else {
                    impersonate = target.source_email.clone();
                }
                let mut ews = serde_json::json!({
                    "serverURL": body.ews_url, "username": username, "password": password,
                    "insecureSkipVerify": false, "includeMail": false,
                    "includeCalendar": false, "includeContacts": false,
                });
                if !impersonate.is_empty() {
                    ews["impersonateAs"] = impersonate.into();
                }
                config["ews"] = ews;
                config["use_global_auth"] = use_global.into();
            }
            _ => {
                config["use_global_auth"] = true.into();
                config["m365"] = serde_json::json!({
                    "client_id": "", "client_secret": "", "tenant_id": "", "cloud": "",
                    "source_email": target.source_email,
                });
            }
        }
        let Some(sealed) = db::seal(config.to_string().as_bytes(), &key) else {
            continue;
        };
        let Some((mailbox, target_user)) =
            db::mailbox_for_email(factory, proof, &target.target_email).await
        else {
            if first_error.is_empty() {
                first_error = format!("no mailbox found for {}", target.target_email);
            }
            continue;
        };
        let sealed_slice: &[u8] = &sealed;
        match worker_write_contract(
            &runner.worker,
            proof,
            &setjoin_mailboxes::sql::MIGRATION_INSERT_JOB,
            &[&target_user, &body.source_type, &sealed_slice, &mailbox],
            target_operation(operation, index),
            db::inserted_job_id,
        )
        .await
        {
            CommandOutcome::Committed(job) => ids.push(job),
            CommandOutcome::RolledBack(_) => {
                if first_error.is_empty() {
                    first_error = format!("failed to create job for {}", target.target_email);
                }
            }
            CommandOutcome::Unknown { .. } => return unknown_outcome(c, id),
        }
    }
    if ids.is_empty() {
        let mut message = "failed to create any migration jobs".to_owned();
        if !first_error.is_empty() {
            message.push_str(": ");
            message.push_str(&first_error);
        }
        return problem(400, &message);
    }
    for job in &ids {
        if let Err(e) = runner.orchestrator.start_job(*job) {
            eprintln!("start migration job job_id={job} error={e}");
        }
    }
    let list: Vec<String> = ids.iter().map(i64::to_string).collect();
    let mut response = crate::jmap::reply::response(
        format!("{{\"ids\":[{}],\"status\":\"pending\"}}\n", list.join(",")),
        c.identity.proto,
        id.to_owned(),
    );
    *response.status_mut() = hyper::StatusCode::CREATED;
    response
}

#[allow(clippy::too_many_arguments)]
async fn callback(
    factory: &TxFactory,
    runner: Option<&Runner>,
    user: &UserPrincipal,
    r: &Request<Body>,
    root: &str,
    operation: [u8; 16],
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    let secure = if c.identity.proto == "https" {
        "; Secure"
    } else {
        ""
    };
    let finish = |mut response: Response<Body>| {
        let cookie = if secure.is_empty() {
            hyper::header::HeaderValue::from_static(
                "m365_oauth_state=; Path=/admin/migration/m365; Max-Age=0; HttpOnly; SameSite=Lax",
            )
        } else {
            hyper::header::HeaderValue::from_static(
                "m365_oauth_state=; Path=/admin/migration/m365; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
            )
        };
        response.headers_mut().append("set-cookie", cookie);
        response
    };
    let error = |status, message: &str| finish(text_error(status, message, c, id));
    let state = query(r.uri(), "state").unwrap_or_default();
    let cookie = r
        .headers()
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|part| part.trim().strip_prefix("m365_oauth_state="))
        .unwrap_or("")
        .trim_matches('"');
    if state.is_empty() || cookie != state {
        return error(400, "invalid or expired state");
    }
    let tenant = query(r.uri(), "tenant").unwrap_or_default();
    if query(r.uri(), "admin_consent").as_deref() != Some("True") || tenant.is_empty() {
        let msg = query(r.uri(), "error_description")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Admin consent was not granted".into());
        return error(400, &msg);
    }
    let cloud = match db::consume_consent(factory, user, &state, operation).await {
        CommandOutcome::Committed(cloud) => cloud,
        CommandOutcome::RolledBack(_) => return error(400, "invalid or expired state"),
        CommandOutcome::Unknown { .. } => return finish(unknown_outcome(c, id)),
    };
    let stored = match db::config(factory, user, "m365.app").await {
        Some((v, true)) => v,
        _ => return error(400, "M365 config not found"),
    };
    let mut cfg = match db::unseal(&stored, root) {
        db::Unsealed::Plain(v) => match db::M365::from_value(&v) {
            Ok(cfg) => cfg,
            Err(_) => return error(500, "failed to read M365 config"),
        },
        _ => return error(500, "failed to read M365 config"),
    };
    cfg.tenant_id = tenant.clone();
    cfg.cloud = cloud.clone();
    let connector = match runner {
        Some(r) => r.orchestrator.m365(cfg.clone()),
        None => crate::migration_runner::m365::M365Connector::new(cfg.clone()),
    };
    let mut connector = match connector {
        Ok(c) => c,
        Err(e) => return error(500, &format!("M365 test connection failed: {e}")),
    };
    if let Err(e) = connector.test_connection().await {
        return error(500, &format!("M365 test connection failed: {e}"));
    }
    let Some(wrapped) = seal(root, &cfg.json()) else {
        return error(500, "failed to store tenant ID");
    };
    let Some(completion) = crate::jmap::random() else {
        return error(500, "failed to save config");
    };
    match db::complete_consent(
        factory,
        user,
        &wrapped,
        &format!("tenant={tenant} cloud={cloud}"),
        completion,
    )
    .await
    {
        CommandOutcome::Committed(()) => {}
        CommandOutcome::RolledBack(_) => return error(500, "failed to save config"),
        CommandOutcome::Unknown { .. } => return finish(unknown_outcome(c, id)),
    }
    let body = if r.method() == Method::GET {
        "<a href=\"/admin/migration?m365_connected=true\">Found</a>.\n\n"
    } else {
        ""
    };
    let mut response =
        crate::jmap::reply::response(body.to_owned(), c.identity.proto, id.to_owned());
    *response.status_mut() = hyper::StatusCode::FOUND;
    response.headers_mut().insert(
        "location",
        hyper::header::HeaderValue::from_static("/admin/migration?m365_connected=true"),
    );
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    finish(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ews_per_user_batch_cannot_fall_back_to_impersonation() {
        let targets = [
            Object(StartTarget {
                password: "fixture".into(),
                ..Default::default()
            }),
            Object(StartTarget::default()),
        ];
        assert!(validate_ews_auth("per_user", &targets[..1]).is_ok());
        assert!(validate_ews_auth("per_user", &targets).is_err());
        assert!(validate_ews_auth("impersonation", &targets).is_ok());
        assert!(validate_ews_auth("", &targets).is_ok());
        for invalid in ["unknown", "PER_USER", "per_user "] {
            assert!(validate_ews_auth(invalid, &targets).is_err());
            assert!(validate_ews_auth(invalid, &[]).is_err());
        }
    }

    #[test]
    fn target_operations_do_not_repeat_after_256_jobs() {
        let operation = [0xff; 16];
        let mut seen = std::collections::BTreeSet::new();
        for index in 0..=512 {
            let id = target_operation(operation, index);
            assert!(seen.insert(id), "duplicate operation at index {index}");
            if index < 256 {
                let mut original = operation;
                original[15] = original[15].wrapping_add(index as u8);
                assert_eq!(id, original);
            }
        }
        let mut next = operation;
        next[14] = 0;
        assert_eq!(target_operation(operation, 256), next);
    }

    fn normalize_start(json: &str) -> Result<&'static str, String> {
        let body: StartBody = serde_json::from_str(json).expect("StartBody JSON");
        normalize_imap_tls_mode(&body.tls_mode, body.imap_ssl)
    }

    fn normalize_test(json: &str) -> Result<&'static str, String> {
        let body: TestBody = serde_json::from_str(json).expect("TestBody JSON");
        normalize_imap_tls_mode(&body.tls_mode, body.ssl)
    }

    #[test]
    fn start_and_test_bodies_accept_omitted_tls_mode() {
        let start: StartBody =
            serde_json::from_str(r#"{"source_type":"imap"}"#).expect("StartBody");
        assert_eq!(start.source_type, "imap");
        assert!(start.tls_mode.is_empty());
        assert_eq!(start.imap_ssl, None);

        let test: TestBody = serde_json::from_str(r#"{"source_type":"imap"}"#).expect("TestBody");
        assert_eq!(test.source_type, "imap");
        assert!(test.tls_mode.is_empty());
        assert_eq!(test.ssl, None);
    }

    #[test]
    fn starttls_is_preserved() {
        assert_eq!(
            normalize_start(r#"{"tls_mode":"starttls"}"#),
            Ok("starttls")
        );
        assert_eq!(normalize_test(r#"{"tls_mode":"starttls"}"#), Ok("starttls"));
    }

    #[test]
    fn unsupported_tls_mode_is_rejected_verbatim() {
        for result in [
            normalize_start(r#"{"tls_mode":"future_tls"}"#),
            normalize_test(r#"{"tls_mode":"future_tls"}"#),
            normalize_imap_tls_mode("future_tls", None),
        ] {
            let error = result.expect_err("future_tls must be rejected");
            assert!(error.contains("future_tls"), "error was {error}");
            assert_eq!(
                error,
                r#"unsupported tls_mode "future_tls" (must be tls, starttls, or none)"#
            );
        }
    }

    #[test]
    fn ssl_alias_normalizes_to_tls() {
        for result in [
            normalize_start(r#"{"tls_mode":"ssl"}"#),
            normalize_test(r#"{"tls_mode":"ssl"}"#),
            normalize_imap_tls_mode("ssl", None),
        ] {
            assert_eq!(result, Ok("tls"));
        }
    }

    #[test]
    fn empty_or_missing_tls_mode_uses_legacy_ssl_bool() {
        for json in [
            r#"{"imap_ssl":false}"#,
            r#"{"imap_ssl":false,"tls_mode":""}"#,
        ] {
            assert_eq!(normalize_start(json), Ok("none"), "{json}");
        }
        for json in [
            r#"{"imap_ssl":true}"#,
            r#"{"imap_ssl":true,"tls_mode":""}"#,
            r#"{}"#,
            r#"{"tls_mode":""}"#,
        ] {
            assert_eq!(normalize_start(json), Ok("tls"), "{json}");
        }
        for json in [r#"{"ssl":false}"#, r#"{"ssl":false,"tls_mode":""}"#] {
            assert_eq!(normalize_test(json), Ok("none"), "{json}");
        }
        for json in [
            r#"{"ssl":true}"#,
            r#"{"ssl":true,"tls_mode":""}"#,
            r#"{}"#,
            r#"{"tls_mode":""}"#,
        ] {
            assert_eq!(normalize_test(json), Ok("tls"), "{json}");
        }
        // A non-empty tls_mode always wins over the legacy boolean.
        assert_eq!(
            normalize_start(r#"{"imap_ssl":false,"tls_mode":"starttls"}"#),
            Ok("starttls")
        );
        assert_eq!(
            normalize_test(r#"{"ssl":false,"tls_mode":"starttls"}"#),
            Ok("starttls")
        );
        // PutImap has no legacy boolean: an empty tls_mode means tls.
        assert_eq!(normalize_imap_tls_mode("", None), Ok("tls"));
    }

    #[test]
    fn tls_mode_is_not_trimmed_or_case_folded() {
        for invalid in [" ", " tls ", "TLS", "StartTLS", "NONE"] {
            let error = normalize_imap_tls_mode(invalid, None)
                .expect_err("non-exact spelling must be rejected");
            assert!(error.starts_with("unsupported tls_mode "), "{error}");
        }
        assert_eq!(normalize_imap_tls_mode("none", Some(true)), Ok("none"));
        assert_eq!(normalize_imap_tls_mode("tls", Some(false)), Ok("tls"));
    }
}
