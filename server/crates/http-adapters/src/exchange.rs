//! F05 Exchange replacement HTTP adapter (#294).
use crate::{Body, BoxFuture, Intercept, RequestContext};
#[path = "exchange_input.rs"]
mod input;
use hyper::{Method, Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_authz::token::KeySource;
use setjoin_pg::{AppPool, CommandOutcome, Rejection, WorkerPool};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub struct ExchangeRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub artifacts: Artifacts,
    pub tx_factory: TxFactory,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Registry,
    Projects,
    Runs,
    CreateProject,
    CreateRun,
    Transition,
    Attestation,
    Decision,
    Resolve,
    Delete,
    Audit,
    Bundle,
    Publish,
}
fn action(method: &Method, path: &str) -> Option<Action> {
    if *method == Method::POST && path == "/api/admin/exchange-replacement/projects" {
        return Some(Action::CreateProject);
    }
    if *method == Method::POST
        && crate::routes::path_score(
            "/api/admin/exchange-replacement/projects/{projectId}/runs",
            path,
        )
        .is_some()
    {
        return Some(Action::CreateRun);
    }
    if *method == Method::POST
        && crate::routes::path_score(
            "/api/admin/exchange-replacement/runs/{runId}/transition",
            path,
        )
        .is_some()
    {
        return Some(Action::Transition);
    }
    if *method == Method::POST
        && crate::routes::path_score(
            "/api/admin/exchange-replacement/runs/{runId}/attestations",
            path,
        )
        .is_some()
    {
        return Some(Action::Attestation);
    }
    if *method == Method::POST
        && crate::routes::path_score(
            "/api/admin/exchange-replacement/runs/{runId}/decisions",
            path,
        )
        .is_some()
    {
        return Some(Action::Decision);
    }
    if *method == Method::POST
        && crate::routes::path_score(
            "/api/admin/exchange-replacement/runs/{runId}/claims/resolve",
            path,
        )
        .is_some()
    {
        return Some(Action::Resolve);
    }
    if *method == Method::POST
        && crate::routes::path_score(
            "/api/admin/exchange-replacement/projects/{projectId}/deletions",
            path,
        )
        .is_some()
    {
        return Some(Action::Delete);
    }
    if *method == Method::POST
        && crate::routes::path_score(
            "/api/admin/exchange-replacement/runs/{runId}/publications",
            path,
        )
        .is_some()
    {
        return Some(Action::Publish);
    }
    if *method == Method::PUT
        && crate::routes::path_score("/api/admin/exchange-replacement/runs/{runId}/bundle", path)
            .is_some()
    {
        return Some(Action::Bundle);
    }
    if !matches!(*method, Method::GET | Method::HEAD) {
        return None;
    }
    [
        (
            "/api/admin/exchange-replacement/runs/{runId}/audit",
            Action::Audit,
        ),
        ("/api/admin/exchange-replacement/registry", Action::Registry),
        ("/api/admin/exchange-replacement/projects", Action::Projects),
        (
            "/api/admin/exchange-replacement/projects/{projectId}/runs",
            Action::Runs,
        ),
    ]
    .into_iter()
    .find(|(pattern, _)| crate::routes::path_score(pattern, path).is_some())
    .map(|(_, action)| action)
}
impl<K: KeySource + 'static> Intercept for ExchangeRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path()).is_some()
    }
    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &h, s)
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, _worker, keys, issuer, factory) = (
            self.exec.clone(),
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.tx_factory.clone(),
        );
        let artifacts = self.artifacts.clone();
        Box::pin(async move {
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let Some(operation) = crate::jmap::random() else {
                return c.problem(503, "service unavailable", "");
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            let client_ip = c.identity.client_ip.to_string();
            let Ok(user) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
                return c.problem(500, "database error", &id);
            };
            let what = action(r.method(), r.uri().path()).expect("matched route");
            let permission = if what == Action::Publish {
                "exchange.assessment.publish"
            } else if what == Action::Delete {
                "exchange.assessment.delete"
            } else if matches!(what, Action::Resolve | Action::Audit) {
                "exchange.assessment.audit"
            } else if what == Action::Decision {
                "exchange.assessment.decide"
            } else if what == Action::Attestation {
                "exchange.assessment.attest"
            } else if matches!(
                what,
                Action::CreateProject | Action::CreateRun | Action::Transition | Action::Bundle
            ) {
                "exchange.assessment.run"
            } else {
                "exchange.assessment.read"
            };
            let admin_and_proof = if auth.context().signed_admin() {
                factory
                    .mint_admin_from_authorized(&auth, &client_ip)
                    .await
                    .ok()
                    .and_then(|admin| {
                        let proof = admin.require_permission(permission).ok()?;
                        Some((admin, proof))
                    })
            } else {
                None
            };
            let Some((admin, proof)) = admin_and_proof else {
                let _ = setjoin_mailboxes::console_denied(
                    &factory,
                    &user,
                    r.uri()
                        .path()
                        .strip_prefix("/api")
                        .unwrap_or(r.uri().path()),
                    permission,
                    operation,
                )
                .await;
                return c.problem(403, "Forbidden", &id);
            };
            let scope = admin.enforced_domain_scope().unwrap_or(0);
            if !matches!(
                what,
                Action::Registry | Action::Projects | Action::Runs | Action::Audit
            ) && setjoin_mailboxes::exchange::reason_required(&factory).await
                && r.headers()
                    .get("x-audit-reason")
                    .is_none_or(|v| v.as_bytes().is_empty())
            {
                setjoin_mailboxes::exchange::missing_reason(
                    &factory, &user, &client_ip, permission, operation,
                )
                .await;
                return c.problem(400, "reason_required", &id);
            }
            let path = setjoin_http_wire::query::path_text(
                r.uri()
                    .path()
                    .strip_prefix("/api")
                    .unwrap_or(r.uri().path()),
            );
            let lang = language(r.headers());
            let problem = |status, detail: &str| {
                crate::mailboxes::render(
                    crate::problem::Problem::new(status, detail).instance(&path),
                    Some(&lang),
                    &c,
                    &id,
                )
            };
            if what == Action::Publish {
                if !fresh_aal2(&auth) {
                    return problem(403, "fresh AAL2 authority is required");
                }
                return publish(r, &factory, &proof, &artifacts, operation, &c, &id).await;
            }
            if what == Action::Bundle {
                if !fresh_aal2(&auth) {
                    return problem(403, "fresh AAL2 authority is required");
                }
                return bundle(r, &factory, &proof, &artifacts, operation, &c, &id).await;
            }
            if matches!(
                what,
                Action::CreateProject
                    | Action::CreateRun
                    | Action::Transition
                    | Action::Attestation
                    | Action::Decision
                    | Action::Resolve
                    | Action::Delete
            ) {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                let amr: std::collections::BTreeSet<_> = auth
                    .amr()
                    .iter()
                    .filter(|s| !s.is_empty())
                    .map(String::as_str)
                    .collect();
                if auth.acr() != "aal2"
                    || auth.token_id().is_empty()
                    || auth.issued_at() > now + 30
                    || now - auth.issued_at() > 300
                    || amr.len() > 16
                    || !amr.contains("mfa")
                    || amr
                        .iter()
                        .filter(|m| matches!(**m, "pwd" | "otp" | "hwk" | "swk"))
                        .count()
                        < 2
                {
                    return problem(403, "fresh AAL2 authority is required");
                }
                let project = if matches!(what, Action::CreateRun | Action::Delete) {
                    match crate::mailboxes::segment(r.uri().path(), 5).parse::<i64>() {
                        Ok(v) => v,
                        Err(_) => return problem(400, "invalid project id"),
                    }
                } else {
                    0
                };
                let run = if matches!(
                    what,
                    Action::Transition | Action::Attestation | Action::Decision | Action::Resolve
                ) {
                    match crate::mailboxes::segment(r.uri().path(), 5).parse::<i64>() {
                        Ok(v) => v,
                        Err(_) => return problem(400, "invalid run id"),
                    }
                } else {
                    0
                };
                let schema = if what == Action::CreateProject {
                    vec![
                        ("domainId", input::Kind::Int),
                        ("name", input::Kind::Text),
                        ("retentionUntil", input::Kind::OptionalText),
                    ]
                } else if what == Action::CreateRun {
                    vec![
                        ("supportCellId", input::Kind::Text),
                        ("supportCellDigest", input::Kind::Text),
                        ("registryVersion", input::Kind::Int),
                        ("registryDigest", input::Kind::Text),
                        ("catalogVersion", input::Kind::Int),
                        ("collectorVersion", input::Kind::Text),
                    ]
                } else if what == Action::Transition {
                    vec![
                        ("expectedGeneration", input::Kind::Int),
                        ("state", input::Kind::Text),
                        ("errorCode", input::Kind::OptionalText),
                    ]
                } else if what == Action::Attestation {
                    vec![
                        ("kind", input::Kind::Text),
                        ("subjectDigest", input::Kind::Text),
                        ("statement", input::Kind::Json),
                    ]
                } else if what == Action::Decision {
                    vec![
                        ("expectedGeneration", input::Kind::Int),
                        ("capabilityId", input::Kind::Text),
                        ("outcomeMapping", input::Kind::Text),
                        ("decision", input::Kind::Text),
                        ("reason", input::Kind::Text),
                        ("waiverExpiresAt", input::Kind::OptionalText),
                    ]
                } else if what == Action::Resolve {
                    vec![("expectedGeneration", input::Kind::Int)]
                } else {
                    vec![
                        ("scope", input::Kind::Text),
                        ("runId", input::Kind::OptionalInt),
                        ("artifactId", input::Kind::OptionalInt),
                        ("reason", input::Kind::Text),
                    ]
                };
                let fields = match input::read(&mut r, &schema).await {
                    Ok(v) => v,
                    Err(detail) => return problem(400, &detail),
                };
                let key = r
                    .headers()
                    .get("idempotency-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if matches!(what, Action::CreateProject | Action::CreateRun)
                    && (key.len() != 36
                        || key.bytes().enumerate().any(|(i, b)| {
                            if matches!(i, 8 | 13 | 18 | 23) {
                                b != b'-'
                            } else {
                                !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b)
                            }
                        }))
                {
                    return problem(400, "Idempotency-Key must be one canonical UUID");
                }
                let digest = format!("{:x}", Sha256::digest(fields.canonical().as_bytes()));
                let outcome = if what == Action::CreateProject {
                    setjoin_mailboxes::exchange::create_project(
                        &factory,
                        &proof,
                        key,
                        &digest,
                        fields.int("domainId"),
                        fields.text("name"),
                        fields.optional_text("retentionUntil"),
                        operation,
                    )
                    .await
                } else if what == Action::CreateRun {
                    setjoin_mailboxes::exchange::create_run(
                        &factory,
                        &proof,
                        &setjoin_mailboxes::exchange::CreateRun {
                            project,
                            key,
                            digest: &digest,
                            cell: fields.text("supportCellId"),
                            cell_digest: fields.text("supportCellDigest"),
                            registry: fields.int("registryVersion"),
                            registry_digest: fields.text("registryDigest"),
                            catalog: fields.int("catalogVersion"),
                            collector: fields.text("collectorVersion"),
                        },
                        operation,
                    )
                    .await
                } else if what == Action::Transition {
                    setjoin_mailboxes::exchange::transition(
                        &factory,
                        &proof,
                        run,
                        fields.int("expectedGeneration"),
                        fields.text("state"),
                        fields.optional_text("errorCode"),
                        operation,
                    )
                    .await
                } else if what == Action::Attestation {
                    setjoin_mailboxes::exchange::attest(
                        &factory,
                        &proof,
                        run,
                        fields.text("kind"),
                        fields.text("subjectDigest"),
                        fields.raw_json("statement"),
                        operation,
                    )
                    .await
                } else if what == Action::Decision {
                    let expires = match waiver_expiry(fields.optional_text("waiverExpiresAt")) {
                        Ok(value) => value,
                        Err(code) => return refusal_code(Some(code), &path, &c, &id, &lang),
                    };
                    setjoin_mailboxes::exchange::decide(
                        &factory,
                        &proof,
                        &setjoin_mailboxes::exchange::Decision {
                            run,
                            generation: fields.int("expectedGeneration"),
                            capability: fields.text("capabilityId"),
                            mapping: fields.text("outcomeMapping"),
                            decision: fields.text("decision"),
                            reason: fields.text("reason"),
                            expires,
                        },
                        operation,
                    )
                    .await
                } else if what == Action::Resolve {
                    setjoin_mailboxes::exchange::resolve(
                        &factory,
                        &proof,
                        run,
                        fields.int("expectedGeneration"),
                        operation,
                    )
                    .await
                } else {
                    setjoin_mailboxes::exchange::request_deletion(
                        &factory,
                        &proof,
                        &setjoin_mailboxes::exchange::Deletion {
                            project,
                            scope: fields.text("scope"),
                            run: fields.optional_int("runId"),
                            artifact: fields.optional_int("artifactId"),
                            reason: fields.text("reason"),
                        },
                        operation,
                    )
                    .await
                };
                match outcome {
                    CommandOutcome::Committed(raw) => {
                        let mut response = json_reply(&raw, r.method() == Method::HEAD, &c, id);
                        *response.status_mut() = if what == Action::Delete {
                            hyper::StatusCode::ACCEPTED
                        } else if matches!(what, Action::Transition | Action::Decision) {
                            hyper::StatusCode::OK
                        } else {
                            hyper::StatusCode::CREATED
                        };
                        return response;
                    }
                    CommandOutcome::Unknown { .. } => {
                        return crate::mailboxes::unknown_outcome(&c, &id)
                    }
                    CommandOutcome::RolledBack(error) => {
                        return refusal(&error, &path, &c, &id, &lang)
                    }
                }
            }
            if what == Action::Audit {
                if !fresh_aal2(&auth) {
                    return problem(403, "fresh AAL2 authority is required");
                }
                let Ok(run) = crate::mailboxes::segment(r.uri().path(), 5).parse::<i64>() else {
                    return problem(400, "invalid run id");
                };
                return match setjoin_mailboxes::exchange::audit(&factory, &proof, run, scope).await
                {
                    Ok(Some(raw)) => json_reply(&raw, r.method() == Method::HEAD, &c, id),
                    Ok(None) => problem(404, "assessment run not found"),
                    Err(_) => problem(500, "database error"),
                };
            }
            let result = match what {
                Action::Bundle | Action::Publish | Action::Audit => unreachable!(),
                Action::CreateProject
                | Action::CreateRun
                | Action::Transition
                | Action::Attestation
                | Action::Decision
                | Action::Resolve
                | Action::Delete => unreachable!(),
                Action::Registry => setjoin_mailboxes::exchange::registry(&factory, &proof).await,
                Action::Projects => {
                    setjoin_mailboxes::exchange::projects(&factory, &proof, scope).await
                }
                Action::Runs => {
                    let Ok(project) = crate::mailboxes::segment(r.uri().path(), 5).parse::<i64>()
                    else {
                        return crate::mailboxes::render(
                            crate::problem::Problem::new(400, "invalid project id").instance(
                                r.uri()
                                    .path()
                                    .strip_prefix("/api")
                                    .unwrap_or(r.uri().path()),
                            ),
                            Some(&lang),
                            &c,
                            &id,
                        );
                    };
                    setjoin_mailboxes::exchange::runs(&factory, &proof, project, scope).await
                }
            };
            match result {
                Ok(raw) => json_reply(&raw, r.method() == Method::HEAD, &c, id),
                Err(_) => crate::mailboxes::render(
                    crate::problem::Problem::new(500, "database error").instance(
                        r.uri()
                            .path()
                            .strip_prefix("/api")
                            .unwrap_or(r.uri().path()),
                    ),
                    Some(&lang),
                    &c,
                    &id,
                ),
            }
        })
    }
}

fn json_reply(raw: &str, head: bool, c: &RequestContext, id: String) -> Response<Body> {
    let body = setjoin_mailboxes::migration::compact(raw) + "\n";
    let large_head = body.len() > 2048 && head;
    let chunked = body.len() > 2048 && !head;
    let mut response = crate::jmap::reply::response(body, c.identity.proto, id);
    if large_head {
        use http_body_util::BodyExt;
        // Go's net/http only infers Content-Length for its small write buffer.
        // An unknown-length empty body keeps large HEAD responses header-identical.
        *response.body_mut() = http_body_util::StreamBody::new(futures_util::stream::empty::<
            Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>,
        >())
        .map_err(|never| match never {})
        .boxed();
    }
    if chunked {
        response.headers_mut().insert(
            "transfer-encoding",
            hyper::header::HeaderValue::from_static("chunked"),
        );
    }
    response
}
fn waiver_expiry(raw: Option<&str>) -> Result<Option<&str>, &'static str> {
    if raw.is_some_and(|s| setjoin_mailboxes::exchange_claim::parse_waiver_expiry(s).is_none()) {
        return Err("BZ316");
    }
    Ok(raw)
}

fn refusal(
    error: &Rejection<setjoin_pg::StatementFailure>,
    path: &str,
    c: &RequestContext,
    id: &str,
    lang: &str,
) -> Response<Body> {
    let code = match error {
        Rejection::Body(e) | Rejection::Statement(e) => e.sqlstate.as_deref(),
        _ => None,
    };
    refusal_code(code, path, c, id, lang)
}

fn refusal_code(
    code: Option<&str>,
    path: &str,
    c: &RequestContext,
    id: &str,
    lang: &str,
) -> Response<Body> {
    let (status, detail, remediation) = match code {
        Some("BZ316") => (
            400,
            "invalidArguments",
            "Correct the request fields and retry.",
        ),
        Some("BZ317") => (
            404,
            "notFound",
            "Refresh the target identifier and retry only if the resource still exists.",
        ),
        Some("BZ318" | "BZ319") => (
            409,
            "conflict",
            "Refresh current state, resolve the conflict, and retry.",
        ),
        Some("BZ320") => (
            422,
            "unprocessable",
            "Correct the requested operation using the documented runbook and retry.",
        ),
        _ => {
            return crate::mailboxes::render(
                crate::problem::Problem::new(500, "request failed").instance(path),
                Some(lang),
                c,
                id,
            )
        }
    };
    let mut p = crate::problem::Problem::new(status, detail)
        .instance(path)
        .retryable(false)
        .remediation(remediation);
    let kind;
    if let Some(code) = code {
        kind = format!(
            "https://setjoin.com/problems/reducer/{}",
            code.to_lowercase()
        );
        p = p.kind(&kind).code(code);
    }
    crate::mailboxes::render(p, Some(lang), c, id)
}

fn fresh_aal2(auth: &setjoin_authz::Authorized) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let amr: std::collections::BTreeSet<_> = auth
        .amr()
        .iter()
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .collect();
    auth.acr() == "aal2"
        && !auth.token_id().is_empty()
        && auth.issued_at() <= now + 30
        && now - auth.issued_at() <= 300
        && amr.len() <= 16
        && amr.contains("mfa")
        && amr
            .iter()
            .filter(|m| matches!(**m, "pwd" | "otp" | "hwk" | "swk"))
            .count()
            >= 2
}

fn language(headers: &hyper::HeaderMap) -> String {
    let tag = headers
        .get("accept-language")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split([',', ';'])
        .next()
        .unwrap_or("")
        .trim();
    let mut parts = tag.split('-');
    let first = parts.next().unwrap_or("");
    if (1..=8).contains(&first.len())
        && first.bytes().all(|b| b.is_ascii_alphabetic())
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        tag.into()
    } else {
        "en".into()
    }
}

#[derive(Clone)]
pub struct Artifacts {
    pub store: Option<Arc<dyn crate::blob_store::ObjectStore>>,
    pub signer: Option<Arc<setjoin_mailboxes::exchange_artifact::ReceiptSigner>>,
    pub master: String,
    pub profile: setjoin_mailboxes::exchange_artifact::Profile,
}
impl Default for Artifacts {
    fn default() -> Self {
        Self {
            signer: None,
            store: None,
            master: String::new(),
            profile: setjoin_mailboxes::exchange_artifact::Profile::Standard,
        }
    }
}
#[allow(clippy::too_many_arguments)]
async fn bundle(
    mut r: Request<Body>,
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    artifacts: &Artifacts,
    operation: [u8; 16],
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    use setjoin_mailboxes::{exchange as db, exchange_artifact as crypto};
    let path = setjoin_http_wire::query::path_text(
        r.uri()
            .path()
            .strip_prefix("/api")
            .unwrap_or(r.uri().path()),
    );
    let lang = language(r.headers());
    let problem = |status, detail: &str| {
        crate::mailboxes::render(
            crate::problem::Problem::new(status, detail).instance(&path),
            Some(&lang),
            c,
            id,
        )
    };
    let Some(store) = artifacts
        .store
        .as_ref()
        .filter(|_| artifacts.master.len() >= 32)
    else {
        return problem(503, "assessment artifact storage is unavailable");
    };
    let Ok(run) = crate::mailboxes::segment(r.uri().path(), 5).parse::<i64>() else {
        return problem(400, "invalid run id");
    };
    let Some(generation) = r
        .headers()
        .get("x-run-generation")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|g| *g > 0)
    else {
        return problem(400, "X-Run-Generation must be a positive integer");
    };
    let declared = r
        .headers()
        .get("x-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if declared.len() != 64 || !declared.bytes().all(|b| b.is_ascii_hexdigit()) {
        return problem(400, "X-Content-SHA256 is required");
    }
    let Some(ctx) = db::upload_context(factory, proof, run).await.ok().flatten() else {
        return problem(404, "assessment run not found");
    };
    match db::bundle_replay(factory, proof, run, &declared, ctx.generation).await {
        Ok(Some(raw)) => return json_reply(&raw, false, c, id.into()),
        Ok(None) => {}
        Err(_) => return problem(500, "database error"),
    }
    let bytes = match setjoin_http_wire::input::read_body(&mut r, 64 << 20).await {
        Ok(bytes) => bytes,
        Err(413) => return problem(413, "bundle exceeds 64 MiB"),
        Err(_) => return problem(400, "bundle could not be read"),
    };
    if bytes.is_empty() {
        return problem(400, "bundle is empty");
    }
    if format!("{:x}", Sha256::digest(&bytes)) != declared {
        return problem(400, "bundle digest mismatch");
    }
    let binding = crypto::Binding {
        installation_id: &ctx.installation,
        tenant_id: ctx.domain,
        project_id: ctx.project,
        kind: "exchange-assessment-bundle",
        plain_sha256: &declared,
    };
    let Ok(sealed) = crypto::seal(
        &bytes,
        artifacts.master.as_bytes(),
        artifacts.profile,
        binding,
    ) else {
        return problem(500, "artifact encryption failed");
    };
    let Some(mut uuid) = crate::jmap::random() else {
        return problem(500, "artifact encryption failed");
    };
    uuid[6] = (uuid[6] & 15) | 64;
    uuid[8] = (uuid[8] & 63) | 128;
    let hex = setjoin_pg::operation_hex(setjoin_contracts::ids::OperationId(uuid));
    let object_id = format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    );
    let key = format!(
        "exchange-assessment/{}/{}/{}/{object_id}.sjae",
        ctx.domain, ctx.project, run
    );
    if store
        .put(
            &key,
            &sealed.bytes,
            "application/vnd.setjoin.exchange-artifact+json",
        )
        .await
        .is_err()
    {
        return problem(503, "artifact storage write failed");
    }
    let commit = db::BundleCommit {
        run,
        generation,
        sha: &declared,
        key: &key,
        profile: artifacts.profile.name(),
        sealed: &sealed,
        retention: ctx.retention.as_deref(),
    };
    match db::commit_bundle(factory, proof, &commit, operation).await {
        CommandOutcome::Committed(raw) => {
            let mut response = json_reply(&raw, false, c, id.into());
            *response.status_mut() = hyper::StatusCode::CREATED;
            response
        }
        CommandOutcome::Unknown { .. } => crate::mailboxes::unknown_outcome(c, id),
        CommandOutcome::RolledBack(error) => {
            let _ = store.remove(&key).await;
            refusal(&error, &path, c, id, &lang)
        }
    }
}

/// Read one continuity PKCS#8 key for both publication and deletion receipts.
pub fn signer_from_env(
) -> Result<Option<Arc<setjoin_mailboxes::exchange_artifact::ReceiptSigner>>, String> {
    let Some(path) = std::env::var_os("CONTINUITY_SIGNING_KEY_FILE") else {
        return Ok(None);
    };
    let path = std::path::Path::new(&path);
    if !path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err("continuity key must be a clean absolute path".into());
    }
    let file = std::fs::File::open(path).map_err(|e| format!("continuity key: {e}"))?;
    let id = std::env::var("CONTINUITY_SIGNING_KEY_ID").unwrap_or_default();
    read_signer(file, &id).map(|key| Some(Arc::new(key)))
}

fn read_signer(
    reader: impl std::io::Read,
    id: &str,
) -> Result<setjoin_mailboxes::exchange_artifact::ReceiptSigner, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use setjoin_config_secret::artifact_signing::MAX_PKCS8_LEN;
    use setjoin_mailboxes::exchange_artifact::ReceiptSigner;
    use std::io::Read;
    use zeroize::Zeroizing;

    const MAX_PEM_LEN: usize = MAX_PKCS8_LEN * 2;
    let mut pem = Zeroizing::new(Vec::with_capacity(MAX_PEM_LEN + 1));
    reader
        .take((MAX_PEM_LEN + 1) as u64)
        .read_to_end(&mut pem)
        .map_err(|_| "cannot read continuity key")?;
    let encoded = pem
        .strip_prefix(b"-----BEGIN PRIVATE KEY-----\n")
        .and_then(|p| p.strip_suffix(b"-----END PRIVATE KEY-----\n"))
        .filter(|_| pem.len() <= MAX_PEM_LEN)
        .ok_or("continuity key must be one bounded PKCS#8 PEM block")?;
    let mut body = Zeroizing::new(Vec::with_capacity(encoded.len()));
    body.extend(encoded.iter().copied().filter(|b| !b.is_ascii_whitespace()));
    let mut der = Zeroizing::new(vec![0u8; MAX_PKCS8_LEN]);
    let len = STANDARD
        .decode_slice(body.as_slice(), der.as_mut_slice())
        .map_err(|_| "invalid continuity key")?;
    ReceiptSigner::from_pkcs8(&der[..len], id)
        .map_err(|_| "invalid continuity signing key or ID".into())
}

#[allow(clippy::too_many_arguments)]
async fn publish(
    mut r: Request<Body>,
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    artifacts: &Artifacts,
    operation: [u8; 16],
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    use setjoin_mailboxes::{exchange as db, exchange_artifact as crypto};
    let path = setjoin_http_wire::query::path_text(
        r.uri()
            .path()
            .strip_prefix("/api")
            .unwrap_or(r.uri().path()),
    );
    let lang = language(r.headers());
    let problem = |status, detail: &str| {
        crate::mailboxes::render(
            crate::problem::Problem::new(status, detail).instance(&path),
            Some(&lang),
            c,
            id,
        )
    };
    let Ok(run) = crate::mailboxes::segment(r.uri().path(), 5).parse::<i64>() else {
        return problem(400, "invalid run id");
    };
    let fields = match input::read(&mut r, &[("projectionDigest", input::Kind::Text)]).await {
        Ok(v) => v,
        Err(e) => return problem(400, &e),
    };
    let digest = fields.text("projectionDigest");
    let (Some(store), Some(signer)) = (
        artifacts
            .store
            .as_ref()
            .filter(|_| artifacts.master.len() >= 32),
        artifacts.signer.as_ref(),
    ) else {
        return problem(503, "signed publication storage is unavailable");
    };
    let Some(ctx) = db::publication_context(factory, proof, run)
        .await
        .ok()
        .flatten()
    else {
        return problem(404, "assessment run not found");
    };
    match db::publication_replay(factory, proof, run, digest).await {
        Ok(Some(raw)) => return json_reply(&raw, false, c, id.into()),
        Ok(None) => {}
        Err(_) => return problem(500, "database error"),
    }
    let issued_at = jiff::Timestamp::now()
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let subject = crypto::ReceiptSubject {
        kind: "publication",
        sha256: digest,
        installation: &ctx.installation,
        tenant: ctx.domain,
        project: ctx.project,
        disposition: "published_evidence_snapshot",
    };
    let Ok(receipt) = signer.sign(subject, &issued_at) else {
        return problem(503, "publication receipt signing is unavailable");
    };
    let sha = format!("{:x}", Sha256::digest(receipt.bytes.as_bytes()));
    let binding = crypto::Binding {
        installation_id: &ctx.installation,
        tenant_id: ctx.domain,
        project_id: ctx.project,
        kind: "exchange-assessment-receipt",
        plain_sha256: &sha,
    };
    let Ok(sealed) = crypto::seal(
        receipt.bytes.as_bytes(),
        artifacts.master.as_bytes(),
        artifacts.profile,
        binding,
    ) else {
        return problem(500, "publication receipt encryption failed");
    };
    let Some(mut uuid) = crate::jmap::random() else {
        return problem(500, "publication receipt encryption failed");
    };
    uuid[6] = (uuid[6] & 15) | 64;
    uuid[8] = (uuid[8] & 63) | 128;
    let hex = setjoin_pg::operation_hex(setjoin_contracts::ids::OperationId(uuid));
    let object_id = format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    );
    let key = format!(
        "exchange-assessment/{}/{}/{}/receipts/{object_id}.sjae",
        ctx.domain, ctx.project, run
    );
    if store
        .put(
            &key,
            &sealed.bytes,
            "application/vnd.setjoin.exchange-artifact+json",
        )
        .await
        .is_err()
    {
        return problem(503, "publication receipt storage failed");
    }
    let commit = db::BundleCommit {
        run,
        generation: ctx.generation,
        sha: &sha,
        key: &key,
        profile: artifacts.profile.name(),
        sealed: &sealed,
        retention: None,
    };
    match db::publish(factory, proof, &commit, digest, &receipt, operation).await {
        CommandOutcome::Committed(raw) => {
            let mut response = json_reply(&raw, false, c, id.into());
            *response.status_mut() = hyper::StatusCode::CREATED;
            response
        }
        CommandOutcome::Unknown { .. } => crate::mailboxes::unknown_outcome(c, id),
        CommandOutcome::RolledBack(error) => {
            let _ = store.remove(&key).await;
            refusal(&error, &path, c, id, &lang)
        }
    }
}

#[cfg(test)]
mod continuity_tests {
    use super::read_signer;
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use setjoin_config_secret::artifact_signing::{PublicKey, SigningAlgorithm, MAX_PKCS8_LEN};
    use setjoin_mailboxes::exchange_artifact::{verify_receipt, ReceiptSubject};

    #[test]
    fn continuity_pem_selects_ml_publication_without_an_algorithm_override() {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[3; 32]).unwrap();
        let encoded = STANDARD.encode(key.to_pkcs8v1().unwrap().as_ref());
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{encoded}\n-----END PRIVATE KEY-----\n");
        let signer = read_signer(pem.as_bytes(), "k2").unwrap();
        let digest = "1".repeat(64);
        let subject = ReceiptSubject {
            kind: "publication",
            sha256: &digest,
            installation: "test",
            tenant: 4,
            project: 5,
            disposition: "published_evidence_snapshot",
        };
        let issued = "2026-12-31T01:02:03Z";
        let signed = signer.sign(subject, issued).unwrap();
        assert_eq!(signed.algorithm, SigningAlgorithm::MlDsa65);
        assert_eq!(signed.key_id, "k2");
        let pin = PublicKey::new(SigningAlgorithm::MlDsa65, key.public_key().as_ref()).unwrap();
        verify_receipt(signed.bytes.as_bytes(), &pin, "k2", subject, issued).unwrap();
        assert!(read_signer(pem.repeat(2).as_bytes(), "k2").is_err());
        assert!(read_signer(pem.as_bytes(), "").is_err());
        assert!(read_signer(pem.replace(&encoded, "!").as_bytes(), "k2").is_err());
        let padded = pem.replace(
            &encoded,
            &format!("{}{encoded}", " ".repeat(MAX_PKCS8_LEN * 2)),
        );
        assert!(read_signer(padded.as_bytes(), "k2").is_err());
    }
}

#[cfg(test)]
mod response_projection {
    use super::{refusal, refusal_code, waiver_expiry};
    use crate::response_projection::*;
    use serde_json::json;
    use setjoin_pg::Rejection;

    #[tokio::test]
    async fn exchange_waiver_expiry_is_checked_before_the_database_cast() {
        assert_eq!(waiver_expiry(None), Ok(None));
        let valid = Some("2099-01-01T12:00:00+08:00");
        assert_eq!(waiver_expiry(valid), Ok(valid));
        for raw in ["2099-01-01", "tomorrow", ""] {
            let code = waiver_expiry(Some(raw)).unwrap_err();
            assert_problem(
                refusal_code(Some(code), "/exchange", &context(), REQUEST_ID, "en"),
                400,
                "invalidArguments",
                "/exchange",
                Some("en"),
                json!({
                    "type": "https://setjoin.com/problems/reducer/bz316",
                    "retryable": false,
                    "code": "BZ316",
                    "remediation": "Correct the request fields and retry."
                }),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn exchange_refusals_keep_classified_advice_and_drop_unclassified_details() {
        let path = "/exchange";
        let ctx = context();
        let render = |error| refusal(&error, path, &ctx, REQUEST_ID, "en");
        for (code, status, detail, advice) in [
            (
                "BZ316",
                400,
                "invalidArguments",
                "Correct the request fields and retry.",
            ),
            (
                "BZ317",
                404,
                "notFound",
                "Refresh the target identifier and retry only if the resource still exists.",
            ),
            (
                "BZ319",
                409,
                "conflict",
                "Refresh current state, resolve the conflict, and retry.",
            ),
            (
                "BZ320",
                422,
                "unprocessable",
                "Correct the requested operation using the documented runbook and retry.",
            ),
        ] {
            let response = render(Rejection::Body(failure(code)));
            assert_problem(
                response,
                status,
                detail,
                path,
                Some("en"),
                json!({
                    "type": format!("https://setjoin.com/problems/reducer/{}", code.to_ascii_lowercase()),
                    "retryable": false,
                    "code": code,
                    "remediation": advice
                })
            ).await;
        }
        for error in [
            Rejection::Unavailable,
            Rejection::Statement(failure("XX000")),
        ] {
            assert_problem(
                render(error),
                500,
                "request failed",
                path,
                Some("en"),
                json!({}),
            )
            .await;
        }
    }
}
