//! F10 HTTP boundary shared by executable and replay.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_approvals::{email::Capability, PolicyChange};
use setjoin_authz::token::KeySource;
use setjoin_http_wire::input::{read_body, read_json_object};
use setjoin_pg::CommandOutcome;
mod validation;
use setjoin_pg::{AppPool, WorkerPool};
use std::sync::Arc;
use validation::Decision;

pub struct ApprovalsRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker_exec: WorkerPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub link_key: Option<setjoin_approvals::email::LinkKey>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}
impl<K: KeySource + 'static> Intercept for ApprovalsRoute<K> {
    fn requires_session(&self, r: &Request<Body>) -> bool {
        email_target(r.uri().path()).is_none()
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        email_target(r.uri().path()).is_some()
            || r.uri().path() == "/api/me/approvals"
            || cancel_target(r.uri().path()).is_some()
            || decision_target(r.uri().path()).is_some()
            || r.uri().path() == "/api/admin/approval-requests/audit"
            || r.uri().path() == "/api/admin/approval-policies/reorder"
            || policy_target(r.uri().path()).is_some()
            || (r.uri().path() == "/api/admin/approval-policies"
                && matches!(
                    *r.method(),
                    hyper::Method::GET | hyper::Method::HEAD | hyper::Method::POST
                ))
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let exec = self.exec.clone();
        let keys = self.keys.clone();
        let issuer = self.issuer.clone();
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let exec = self.exec.clone();
        let keys = self.keys.clone();
        let issuer = self.issuer.clone();
        let link_key = self.link_key.clone();
        let worker_exec = self.worker_exec.clone();
        let tx = self.tx_factory.clone();
        Box::pin(async move {
            let client_ip = c.identity.client_ip.to_string();
            if let Some(token) = email_target(r.uri().path()) {
                let Some(operation) = crate::jmap::random() else {
                    return email_error(&c, String::new());
                };
                let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
                let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                else {
                    return email_error(&c, id);
                };
                let token = setjoin_http_wire::query::path_text(token);
                let post = r.method() == hyper::Method::POST;
                if post && (r.uri().query().is_some() || read_body(&mut r, 0).await.is_err()) {
                    return html(400, crate::approval_pages::BAD.into(), &c, id);
                }
                let Some(cap) = link_key
                    .as_ref()
                    .and_then(|key| Capability::verify(&token, key, now.as_secs() as i64))
                else {
                    return html(400, crate::approval_pages::BAD.into(), &c, id);
                };
                let Some(actor_id) = cap.actor_user_id() else {
                    return html(400, crate::approval_pages::BAD.into(), &c, id);
                };
                let principal = async {
                    tx.mint_capability_primary_mailbox(actor_id, "", &client_ip)
                        .await?;
                    tx.mint_capability_user(actor_id, "", &client_ip).await
                }
                .await;
                let cap_user = match principal {
                    Ok(user) => user,
                    Err(setjoin_authz::principals::PrincipalError::Unavailable(_)) => {
                        return email_error(&c, id)
                    }
                    Err(_) if post => {
                        return html(200, crate::approval_pages::INACTIVE.into(), &c, id)
                    }
                    Err(_) => return html(400, crate::approval_pages::BAD.into(), &c, id),
                };
                if post {
                    let mail = held_mail(cap.consumer());
                    let outcome = if mail {
                        worker_decide_mail(
                            &worker_exec,
                            cap_user.user().get(),
                            MailDecision::Link(&cap),
                            operation,
                        )
                        .await
                    } else {
                        cap.decide(&tx, &cap_user, operation).await
                    };
                    return match outcome {
                        CommandOutcome::Committed(status) => {
                            let verb = if status == "apply_failed" {
                                "approved, but sending authority is unavailable and delivery failed"
                            } else if cap.decision() == "approve" {
                                "approved"
                            } else {
                                "denied"
                            };
                            html(
                                200,
                                crate::approval_pages::RESULT
                                    .replace("%%", "%")
                                    .replace("%s", verb),
                                &c,
                                id,
                            )
                        }
                        CommandOutcome::RolledBack(e) => match rejection_code(&e) {
                            Some("BZ333") => setjoin_http_wire::response::plain_response(
                                "Group delivery failed. The message is still held. Please try again.\n".into(),
                                hyper::StatusCode::SERVICE_UNAVAILABLE,
                                c.identity.proto,
                                &id,
                            ),
                            Some("BZ106" | "BZ107" | "BZ108") => {
                                html(200, crate::approval_pages::INACTIVE.into(), &c, id)
                            }
                            _ => email_error(&c, id),
                        },
                        CommandOutcome::Unknown { operation } => unknown(
                            (mail && cap.decision() == "approve").then_some(operation),
                            "",
                            &c,
                            id,
                        ),
                    };
                }
                let subject = match cap.request(&tx, &cap_user).await {
                    Ok(Some(subject)) => subject,
                    Ok(None) => return html(400, crate::approval_pages::BAD.into(), &c, id),
                    Err(_) => return email_error(&c, id),
                };
                let label = if cap.decision() == "deny" {
                    "Deny"
                } else {
                    "Approve"
                };
                let class = if cap.decision() == "deny" {
                    "btn-deny"
                } else {
                    "btn-approve"
                };
                let template = crate::approval_pages::CONFIRM
                    .replace("%%", "%")
                    .replace("%[4]s", label);
                let mut parts = template.split("%s");
                let page = format!(
                    "{}{}{}{}{}{}{}",
                    parts.next().unwrap_or(""),
                    escape_html(&subject),
                    parts.next().unwrap_or(""),
                    format_args!("/approvals/email/{token}"),
                    parts.next().unwrap_or(""),
                    class,
                    parts.next().unwrap_or("")
                );
                return html(200, page, &c, id);
            }
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let Some(operation) = crate::jmap::random() else {
                return problem(
                    503,
                    "service unavailable",
                    r.uri().path(),
                    &c,
                    String::new(),
                );
            };
            let request_id =
                crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
                return problem(500, "database error", r.uri().path(), &c, request_id);
            };
            if r.uri().path() == "/api/admin/approval-requests/audit"
                || r.uri().path() == "/api/admin/approval-policies"
                || r.uri().path() == "/api/admin/approval-policies/reorder"
                || policy_target(r.uri().path()).is_some()
            {
                let actor = auth.context();
                let manage = !matches!(*r.method(), hyper::Method::GET | hyper::Method::HEAD);
                let Ok(authority) = setjoin_approvals::admin_authority(&tx, &user, actor).await
                else {
                    return problem(500, "database error", r.uri().path(), &c, request_id);
                };
                if (manage && !authority.can_manage()) || (!manage && !authority.can_view()) {
                    let path = r
                        .uri()
                        .path()
                        .strip_prefix("/api")
                        .unwrap_or(r.uri().path());
                    let denial = setjoin_approvals::console_denied(
                        &tx,
                        &user,
                        actor.email(),
                        path,
                        if manage {
                            "approvals.manage"
                        } else {
                            "approvals.view|approvals.manage"
                        },
                        operation,
                    )
                    .await;
                    match denial {
                        CommandOutcome::Committed(()) => {}
                        CommandOutcome::RolledBack(_) => {
                            return problem(500, "database error", r.uri().path(), &c, request_id)
                        }
                        CommandOutcome::Unknown { .. } => {
                            return unknown(None, r.uri().path(), &c, request_id)
                        }
                    }
                    let mut response = problem(403, "Forbidden", "", &c, request_id);
                    response.headers_mut().remove("content-language");
                    return response;
                };
                if r.uri().path() == "/api/admin/approval-requests/audit" {
                    let limit = query_value(r.uri(), "limit")
                        .and_then(|s| s.parse::<i64>().ok())
                        .filter(|n| *n > 0 && *n <= 500)
                        .unwrap_or(50);
                    let offset = query_value(r.uri(), "offset")
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0)
                        .clamp(0, 1_000_000);
                    return match setjoin_approvals::audit_requests(
                        &tx,
                        &user,
                        authority.domain_scope(),
                        limit,
                        offset,
                    )
                    .await
                    {
                        Ok(body) => {
                            crate::jmap::reply::response(body, c.identity.proto, request_id)
                        }
                        Err(_) => problem(500, "database error", r.uri().path(), &c, request_id),
                    };
                }
                if manage {
                    let change = match validation::change(&mut r).await {
                        Ok(change) => change,
                        Err(message) => {
                            return problem(400, message, r.uri().path(), &c, request_id)
                        }
                    };
                    let create = matches!(change, PolicyChange::Create(_));
                    let delete = matches!(change, PolicyChange::Delete(_));
                    let path = r.uri().path();
                    return match setjoin_approvals::change_policy(
                        &tx, &user, change, &client_ip, operation,
                    )
                    .await
                    {
                        CommandOutcome::Committed(0) => {
                            problem(404, "policy not found", path, &c, request_id)
                        }
                        CommandOutcome::Committed(id) if create => {
                            let mut response = crate::jmap::reply::response(
                                format!("{{\"id\":{id}}}\n"),
                                c.identity.proto,
                                request_id,
                            );
                            *response.status_mut() = hyper::StatusCode::CREATED;
                            response
                        }
                        CommandOutcome::Committed(_) => no_content(&c, request_id),
                        CommandOutcome::RolledBack(e) => match rejection_code(&e) {
                            Some("BZ040") => {
                                problem(400, "invalid approval policy", path, &c, request_id)
                            }
                            Some("42501") => problem(403, "Forbidden", path, &c, request_id),
                            Some("23503") if delete => conflict(
                                "policy is referenced by existing approval requests",
                                path,
                                &c,
                                request_id,
                            ),
                            Some("23505") => {
                                conflict("priority conflict — try again", path, &c, request_id)
                            }
                            _ => problem(500, "database error", path, &c, request_id),
                        },
                        CommandOutcome::Unknown { .. } => unknown(None, path, &c, request_id),
                    };
                }
                let consumer = query_value(r.uri(), "consumer_type").unwrap_or_default();
                if !consumer.is_empty() && !setjoin_approvals::valid_consumer(&consumer) {
                    return problem(400, "invalid consumer_type", r.uri().path(), &c, request_id);
                }
                return match setjoin_approvals::policies(&tx, &user, &consumer).await {
                    Ok(body) => crate::jmap::reply::response(body, c.identity.proto, request_id),
                    Err(_) => problem(500, "database error", r.uri().path(), &c, request_id),
                };
            }
            if let Some(target) = decision_target(r.uri().path()) {
                let Some(id) = parse_id(target) else {
                    return problem(400, "invalid id", r.uri().path(), &c, request_id);
                };
                let Ok(body) = read_json_object::<Decision>(&mut r, 4096).await else {
                    return problem(400, "invalid JSON", r.uri().path(), &c, request_id);
                };
                if !matches!(body.decision.as_str(), "approve" | "deny") {
                    return problem(
                        400,
                        "decision must be \"approve\" or \"deny\"",
                        r.uri().path(),
                        &c,
                        request_id,
                    );
                }
                let consumer = match setjoin_approvals::visible_consumer(&tx, &user, id).await {
                    Ok(Some(kind)) => kind,
                    Ok(None) => {
                        return problem(
                            404,
                            "approval request not found",
                            r.uri().path(),
                            &c,
                            request_id,
                        )
                    }
                    Err(_) => {
                        return problem(500, "database error", r.uri().path(), &c, request_id)
                    }
                };
                if (consumer != "drive.access" && body.drive_fields())
                    || body.comment.as_ref().is_some_and(|s| s.contains('\0'))
                {
                    return problem(400, "invalid JSON", r.uri().path(), &c, request_id);
                }
                if consumer == "guest.invite" {
                    let credential = if body.decision == "approve" {
                        crate::guest_mail::credential()
                    } else {
                        Some((String::new(), "0".repeat(64)))
                    };
                    let Some((token, hash)) = credential else {
                        return problem(500, "database error", r.uri().path(), &c, request_id);
                    };
                    let outcome = worker_decide_guest_invite(
                        &worker_exec,
                        user.user().get(),
                        id,
                        &body.decision,
                        body.comment.as_deref(),
                        &hash,
                        operation,
                    )
                    .await;
                    return match outcome {
                        setjoin_pg::CommandOutcome::Committed(prepared) => {
                            if prepared.status.as_deref() == Some("applied") {
                                let store = crate::blob_store::S3Store::from_env().ok();
                                let _ = crate::guest_mail::send(
                                    &worker_exec,
                                    store
                                        .as_ref()
                                        .map(|s| s as &dyn crate::blob_store::ObjectStore),
                                    &prepared,
                                    &token,
                                )
                                .await;
                            }
                            crate::jmap::reply::response(
                                serde_json::json!({"status":prepared.status}).to_string() + "\n",
                                c.identity.proto,
                                request_id,
                            )
                        }
                        setjoin_pg::CommandOutcome::RolledBack(e) => {
                            if matches!(
                                rejection_code(&e),
                                Some("BZ218" | "BZ221" | "BZ222" | "BZ223" | "BZ162" | "BZ170")
                            ) {
                                crate::guests::rejection(&e, r.uri().path(), &c, request_id)
                            } else {
                                rejection(&e, r.uri().path(), &c, request_id)
                            }
                        }
                        CommandOutcome::Unknown { .. } => {
                            unknown(None, r.uri().path(), &c, request_id)
                        }
                    };
                }
                let mail = held_mail(&consumer);
                let outcome = if consumer == "drive.access" {
                    let Some(limits) = body.drive() else {
                        return problem(
                            422,
                            "invalid Drive access decision payload",
                            r.uri().path(),
                            &c,
                            request_id,
                        );
                    };
                    setjoin_approvals::decide_drive_access(
                        &tx,
                        &user,
                        id,
                        &body.decision,
                        body.comment.as_deref(),
                        limits,
                        operation,
                    )
                    .await
                } else if mail {
                    worker_decide_mail(
                        &worker_exec,
                        user.user().get(),
                        MailDecision::Member {
                            consumer: &consumer,
                            request_id: id,
                            body: &body,
                        },
                        operation,
                    )
                    .await
                } else {
                    setjoin_approvals::decide_consumer(
                        &tx,
                        &user,
                        &consumer,
                        id,
                        &body.decision,
                        body.comment.as_deref(),
                        operation,
                    )
                    .await
                };
                return decision_response(
                    outcome,
                    mail && body.decision == "approve",
                    r.uri().path(),
                    &c,
                    request_id,
                );
            }
            if let Some(target) = cancel_target(r.uri().path()) {
                let Some(id) = parse_id(target) else {
                    return problem(400, "invalid id", r.uri().path(), &c, request_id);
                };
                if read_body(&mut r, 0).await.is_err() {
                    return problem(400, "unexpected body", r.uri().path(), &c, request_id);
                }
                let outcome = setjoin_approvals::cancel_request(&tx, &user, id, operation).await;
                return decision_response(outcome, false, r.uri().path(), &c, request_id);
            }
            match setjoin_approvals::my_approvals(&tx, &user).await {
                Ok(body) => crate::jmap::reply::response(body, c.identity.proto, request_id),
                Err(_) => problem(500, "database error", r.uri().path(), &c, request_id),
            }
        })
    }
}
fn cancel_target(path: &str) -> Option<&str> {
    path.strip_prefix("/api/me/approvals/")?
        .strip_suffix("/cancel")
        .filter(|s| !s.is_empty() && !s.contains('/'))
}
fn problem(
    status: u16,
    detail: &str,
    path: &str,
    ctx: &RequestContext,
    id: String,
) -> Response<Body> {
    crate::problems::problem(
        status,
        detail,
        path.strip_prefix("/api").unwrap_or(path),
        ctx,
        &id,
    )
}

fn rejection(
    error: &setjoin_pg::Rejection<setjoin_pg::StatementFailure>,
    path: &str,
    ctx: &RequestContext,
    id: String,
) -> Response<Body> {
    let failure = match error {
        setjoin_pg::Rejection::Statement(e) | setjoin_pg::Rejection::Body(e) => Some(e),
        _ => None,
    };
    if failure.and_then(|f| f.sqlstate.as_deref()) == Some("BZ333") {
        return setjoin_http_wire::response::render_problem(
            &crate::problem::Problem::new(503, "group delivery failed")
                .kind("https://setjoin.com/problems/reducer/bz333")
                .instance(path.strip_prefix("/api").unwrap_or(path))
                .code("BZ333")
                .remediation("Check group membership and member delivery limits, then retry the pending approval.")
                .retryable(true),
            Some("en"),
            ctx.identity.proto,
            &id,
        );
    }
    if failure.and_then(|f| f.sqlstate.as_deref()) == Some("BZ008") {
        let instance = path.strip_prefix("/api").unwrap_or(path);
        return setjoin_http_wire::response::render_problem(
            &crate::problem::Problem::new(500, "request failed")
                .instance(instance)
                .remediation("Retry after the service dependency or configuration has recovered.")
                .retryable(true),
            Some("en"),
            ctx.identity.proto,
            &id,
        );
    }
    let hint = failure
        .and_then(|f| f.hint.as_deref())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let (code, status, detail, remediation) = match failure.and_then(|f| f.sqlstate.as_deref()) {
        Some("BZ125") => (
            "BZ125",
            404,
            "notFound",
            "Refresh the target identifier and retry only if the resource still exists.",
        ),
        Some(code @ ("BZ106" | "BZ108" | "BZ110")) => (
            code,
            409,
            match code {
                "BZ106" => "requester cannot decide their own request",
                "BZ110" => "assignment no longer eligible at apply",
                _ => "approval request not found or not pending",
            },
            "Refresh current state, resolve the conflict, and retry.",
        ),
        Some("BZ109") => (
            "BZ109",
            422,
            "approval not applicable",
            "Correct the requested operation using the documented runbook and retry.",
        ),
        Some("BZ107") => (
            "BZ107",
            403,
            "actor is not authorized to decide this request",
            "Complete the required authorization, approval, or recovery step before retrying.",
        ),
        Some("BZ001") if hint.as_ref().and_then(|v| v["type"].as_str()) == Some("over_quota") => (
            "BZ001",
            507,
            "over quota",
            "Reduce usage or raise the applicable quota before retrying.",
        ),
        Some("BZ009") => (
            "BZ009",
            507,
            "over quota",
            "Reduce usage or raise the applicable quota before retrying.",
        ),
        Some("BZ004") => (
            "BZ004",
            507,
            "sending quota exceeded",
            "Reduce usage or raise the applicable quota before retrying.",
        ),
        Some("BZ002") => (
            "BZ002",
            403,
            "access denied",
            "Complete the required authorization, approval, or recovery step before retrying.",
        ),
        Some("BZ003") => (
            "BZ003",
            403,
            "not authorized to send from this address",
            "Complete the required authorization, approval, or recovery step before retrying.",
        ),
        Some("BZ005") => (
            "BZ005",
            403,
            "message blocked by policy",
            "Complete the required authorization, approval, or recovery step before retrying.",
        ),
        Some("BZ006") => (
            "BZ006",
            404,
            "accountId does not match an existing account",
            "Refresh the target identifier and retry only if the resource still exists.",
        ),
        Some("BZ007") => (
            "BZ007",
            404,
            "recipient not found",
            "Refresh the target identifier and retry only if the resource still exists.",
        ),
        Some(code @ "BZ139") => (
            code,
            404,
            "notFound",
            "Refresh the target identifier and retry only if the resource still exists.",
        ),
        Some(code @ ("BZ140" | "BZ253" | "BZ258")) => (
            code,
            403,
            "forbidden",
            "Complete the required authorization, approval, or recovery step before retrying.",
        ),
        Some(code @ ("BZ141" | "BZ144")) => (
            code,
            422,
            "unprocessable",
            "Correct the requested operation using the documented runbook and retry.",
        ),
        Some(
            code @ ("BZ142" | "BZ143" | "BZ145" | "BZ146" | "BZ147" | "BZ149" | "BZ150" | "BZ254"
            | "BZ255" | "BZ256" | "BZ259"),
        ) => (
            code,
            409,
            "conflict",
            "Refresh current state, resolve the conflict, and retry.",
        ),
        Some("BZ148") => (
            "BZ148",
            507,
            "overQuota",
            "Reduce usage or raise the applicable quota before retrying.",
        ),
        Some(code @ ("BZ252" | "BZ257")) => (
            code,
            400,
            "invalidArguments",
            "Correct the request fields and retry.",
        ),
        Some(code @ ("BZ104" | "BZ105")) => (
            code,
            400,
            "invalid approval",
            "Correct the request fields and retry.",
        ),
        _ => return problem(500, "database error", path, ctx, id),
    };
    let instance = path.strip_prefix("/api").unwrap_or(path);
    crate::problems::reducer(status, code, detail, remediation, instance, ctx, &id)
}

fn decision_target(path: &str) -> Option<&str> {
    path.strip_prefix("/api/me/approvals/")?
        .strip_suffix("/decide")
        .filter(|s| !s.is_empty() && !s.contains('/'))
}

fn query_value(uri: &hyper::Uri, name: &str) -> Option<String> {
    fn decode(value: &str) -> Option<String> {
        let input = value.as_bytes();
        let mut out = Vec::new();
        let mut index = 0;
        while index < input.len() {
            match input[index] {
                b'+' => out.push(b' '),
                b'%' => {
                    let a = (*input.get(index + 1)? as char).to_digit(16)?;
                    let b = (*input.get(index + 2)? as char).to_digit(16)?;
                    out.push((a * 16 + b) as u8);
                    index += 2;
                }
                b => out.push(b),
            }
            index += 1;
        }
        Some(String::from_utf8_lossy(&out).into_owned())
    }
    for pair in uri.query()?.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(key) = decode(key) else { continue };
        let Some(value) = decode(value) else { continue };
        if key == name {
            return Some(value);
        }
    }
    None
}

fn policy_target(path: &str) -> Option<&str> {
    path.strip_prefix("/api/admin/approval-policies/")
        .filter(|s| !s.is_empty() && !s.contains('/') && *s != "reorder")
}
fn no_content(c: &RequestContext, id: String) -> Response<Body> {
    setjoin_http_wire::response::no_content(c.identity.proto, &id)
}
fn parse_id(target: &str) -> Option<i64> {
    let s = String::from_utf8(crate::routes::unescape(target)).ok()?;
    let id = s.parse::<i64>().ok()?;
    (id > 0 && id.to_string() == s).then_some(id)
}

fn held_mail(consumer: &str) -> bool {
    matches!(consumer, "mail.external_send" | "mail.group_moderation")
}

fn decision_response(
    outcome: CommandOutcome<String, setjoin_pg::StatementFailure>,
    release: bool,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    match outcome {
        CommandOutcome::Committed(status) => crate::jmap::reply::response(
            serde_json::json!({"status":status}).to_string() + "\n",
            c.identity.proto,
            id,
        ),
        CommandOutcome::RolledBack(e) => rejection(&e, path, c, id),
        CommandOutcome::Unknown { operation } => unknown(release.then_some(operation), path, c, id),
    }
}

fn unknown(
    receipt: Option<setjoin_contracts::ids::OperationId>,
    path: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let mut r = problem(503, "approval outcome unknown", path, c, id);
    if let Some(value) =
        receipt.and_then(|operation| setjoin_pg::operation_hex(operation).parse().ok())
    {
        r.headers_mut().insert("x-operation-id", value);
    }
    r
}
fn rejection_code(e: &setjoin_pg::Rejection<setjoin_pg::StatementFailure>) -> Option<&str> {
    match e {
        setjoin_pg::Rejection::Statement(e) | setjoin_pg::Rejection::Body(e) => {
            e.sqlstate.as_deref()
        }
        _ => None,
    }
}
fn conflict(detail: &str, path: &str, c: &RequestContext, id: String) -> Response<Body> {
    crate::problems::conflict(detail, path.strip_prefix("/api").unwrap_or(path), c, &id)
}

fn email_target(path: &str) -> Option<&str> {
    path.strip_prefix("/approvals/email/")
        .filter(|s| !s.is_empty() && !s.contains('/'))
}
use setjoin_http_wire::html_escape as escape_html;
fn html(status: u16, body: String, c: &RequestContext, id: String) -> Response<Body> {
    let mut r = crate::jmap::reply::response(body, c.identity.proto, id);
    *r.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r
}

fn email_error(c: &RequestContext, id: String) -> Response<Body> {
    setjoin_http_wire::response::plain_response(
        "An error occurred. Please try again.\n".into(),
        hyper::StatusCode::INTERNAL_SERVER_ERROR,
        c.identity.proto,
        &id,
    )
}

enum MailDecision<'a> {
    Link(&'a Capability),
    Member {
        consumer: &'a str,
        request_id: i64,
        body: &'a Decision,
    },
}

/// Held mail releases write recipient mailboxes or the outbound queue. The
/// worker rechecks the signed actor and request in this exact transaction.
async fn worker_decide_mail(
    worker_exec: &WorkerPool,
    actor: i64,
    action: MailDecision<'_>,
    operation: [u8; 16],
) -> CommandOutcome<String, setjoin_pg::StatementFailure> {
    let op = setjoin_contracts::ids::OperationId(operation);
    let (consumer, request_id, decision, comment) = match action {
        MailDecision::Link(cap) if cap.actor_user_id().is_some_and(|id| id.get() == actor) => {
            (cap.consumer(), cap.request_id(), cap.decision(), None)
        }
        MailDecision::Link(_) => {
            return CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable)
        }
        MailDecision::Member {
            consumer,
            request_id,
            body,
        } => (
            consumer,
            request_id,
            body.decision.as_str(),
            body.comment.as_deref(),
        ),
    };
    let (effect, member_contract, email_contract) = match consumer {
        "mail.external_send" => (
            setjoin_pg::MailEffect::ExternalSendRelease,
            &setjoin_approvals::sql::DECIDE_MAIL_EXTERNAL,
            &setjoin_approvals::sql::EMAIL_DECIDE_MAIL_EXTERNAL,
        ),
        "mail.group_moderation" => (
            setjoin_pg::MailEffect::GroupModerationRelease,
            &setjoin_approvals::sql::DECIDE_GROUP_MODERATION,
            &setjoin_approvals::sql::EMAIL_DECIDE_GROUP_MODERATION,
        ),
        _ => {
            return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable);
        }
    };
    let mut tx = match worker_exec.begin_read_write().await {
        Ok(tx) => tx,
        Err(e) => {
            return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e));
        }
    };
    let body: Result<String, setjoin_pg::StatementFailure> = async {
        let rows = if let MailDecision::Link(cap) = action {
            for statement in [
                &setjoin_approvals::sql::EMAIL_WORKER_LOCK,
                &setjoin_approvals::sql::EMAIL_WORKER_REQUEST,
            ] {
                let rows = tx.query_contract(statement, &cap.bindings()).await?;
                setjoin_approvals::email::require_active(&rows)?;
            }
            tx.query_contract(email_contract, &cap.decision_bindings())
                .await?
        } else {
            tx.query_contract(member_contract, &[&request_id, &actor, &decision, &comment])
                .await?
        };
        let status = setjoin_approvals::validated_mail_status(
            consumer,
            setjoin_approvals::result_text(&rows)?,
            decision,
        )?;
        // Group release returns applied only after a member copy survives
        // delivery. A zero-delivery error must roll back the decision and hold.
        if status == "applied" {
            tx.record_effect(op, effect).await?;
        }
        Ok(status)
    }
    .await;
    match body {
        Ok(status) => tx.commit_outcome(op, status).await,
        Err(e) => {
            let _ = tx.rollback().await;
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e))
        }
    }
}

/// Cross-tenant `guest.invite` approval decision runs on `WorkerPool`
/// (`BYPASSRLS`) because approval provisions an external guest account and
/// invite record.
async fn worker_decide_guest_invite(
    worker_exec: &WorkerPool,
    actor: i64,
    request_id: i64,
    decision: &str,
    comment: Option<&str>,
    hash: &str,
    operation: [u8; 16],
) -> setjoin_pg::CommandOutcome<setjoin_guests::Prepared, setjoin_pg::StatementFailure> {
    let op = setjoin_contracts::ids::OperationId(operation);
    let mut tx = match worker_exec.begin_read_write().await {
        Ok(tx) => tx,
        Err(e) => {
            return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e));
        }
    };
    let body: Result<setjoin_guests::Prepared, setjoin_pg::StatementFailure> = async {
        let rows = tx
            .query_contract(
                &setjoin_guests::sql::INVITE_APPROVAL_DECIDE,
                &[&request_id, &actor, &decision, &comment, &hash],
            )
            .await?;
        let raw = setjoin_approvals::result_text(&rows)?;
        let prepared = setjoin_guests::Prepared::decode(raw)?;
        setjoin_approvals::validated_status(
            prepared
                .status
                .clone()
                .ok_or_else(|| setjoin_pg::StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "missing guest approval status".into(),
                })?,
            decision,
        )?;
        Ok(prepared)
    }
    .await;
    match body {
        Ok(prepared) => tx.commit_outcome(op, prepared).await,
        Err(e) => {
            let _ = tx.rollback().await;
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e))
        }
    }
}

#[cfg(test)]
mod response_projection {
    use super::rejection;
    use crate::problems::response_projection::*;
    use serde_json::json;
    use setjoin_pg::Rejection;

    const PATH: &str = "/me/approvals";
    const MISSING: &str =
        "Refresh the target identifier and retry only if the resource still exists.";
    const QUOTA: &str = "Reduce usage or raise the applicable quota before retrying.";

    #[tokio::test]
    async fn rollback_preserves_the_public_reason_and_recovery_advice() {
        // Approval decisions can also carry nested mail and Drive refusals.
        let ctx = context();
        for (code, status, detail, advice) in [
            (
                "BZ104",
                400,
                "invalid approval",
                "Correct the request fields and retry.",
            ),
            (
                "BZ109",
                422,
                "approval not applicable",
                "Correct the requested operation using the documented runbook and retry.",
            ),
            (
                "BZ003",
                403,
                "not authorized to send from this address",
                "Complete the required authorization, approval, or recovery step before retrying.",
            ),
            (
                "BZ006",
                404,
                "accountId does not match an existing account",
                MISSING,
            ),
            ("BZ007", 404, "recipient not found", MISSING),
            ("BZ139", 404, "notFound", MISSING),
            ("BZ009", 507, "over quota", QUOTA),
            ("BZ004", 507, "sending quota exceeded", QUOTA),
            ("BZ148", 507, "overQuota", QUOTA),
        ] {
            let reply = rejection(
                &Rejection::Statement(failure(code)),
                "/api/me/approvals",
                &ctx,
                REQUEST_ID.into(),
            );
            assert_reducer(reply, code, status, detail, PATH, advice).await;
        }
    }

    #[tokio::test]
    async fn only_retryable_delivery_failures_offer_a_retry() {
        let ctx = context();
        let render = |err| rejection(&err, PATH, &ctx, REQUEST_ID.into());
        assert_problem(
            render(Rejection::Body(failure("BZ333"))),
            503,
            "group delivery failed",
            PATH,
            Some("en"),
            json!({
                "type": "https://setjoin.com/problems/reducer/bz333",
                "code": "BZ333",
                "remediation": "Check group membership and member delivery limits, then retry the pending approval.",
                "retryable": true
            })
        ).await;
        assert_problem(
            render(Rejection::Body(failure("BZ008"))),
            500,
            "request failed",
            PATH,
            Some("en"),
            json!({
                "remediation":"Retry after the service dependency or configuration has recovered.",
                "retryable":true
            }),
        )
        .await;
        assert_problem(
            render(Rejection::Unavailable),
            500,
            "database error",
            PATH,
            Some("en"),
            json!({}),
        )
        .await;
    }
}
