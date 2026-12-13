//! F06 slice `spam`: HTTP side of the spam dashboard, sender lists,
//! trusted senders, sender control center and the user report (#684).

use super::{
    chunked_json_response, input, render_problem, segment, segment_path, unknown_outcome, Action,
    Body, MailSecurityWorkerPort, RequestContext,
};
use crate::spam as db;
use hyper::{Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::ids::parse_nonzero_uuid as real_uuid;
use setjoin_http_wire::problem::Problem;
use setjoin_http_wire::query::query_param;
use setjoin_http_wire::response::accept_language;
use setjoin_http_wire::response::status_problem;
use setjoin_pg::{CommandOutcome, StatementFailure};
use sha2::{Digest, Sha256};

struct Out<'a> {
    c: &'a RequestContext<'a>,
    id: &'a str,
    head: bool,
}
impl Out<'_> {
    fn send(&self, body: String, status: u16, etag: Option<&str>) -> Response<Body> {
        let mut response = chunked_json_response(body, status, self.head, self.c.scheme, self.id);
        if let Some(tag) = etag {
            if let Ok(v) = format!("\"{tag}\"").parse() {
                response.headers_mut().insert("etag", v);
            }
        }
        response
    }
    fn json(&self, body: String, status: u16) -> Response<Body> {
        self.send(body, status, None)
    }
    fn no_content(&self) -> Response<Body> {
        setjoin_http_wire::response::no_content(self.c.scheme, self.id)
    }
}

fn state(rejection: &setjoin_pg::Rejection<StatementFailure>) -> &str {
    match rejection {
        setjoin_pg::Rejection::Statement(f) | setjoin_pg::Rejection::Body(f) => {
            f.sqlstate.as_deref().unwrap_or("")
        }
        _ => "",
    }
}

fn classified(code: &str, fallback: &str, path: &str, lang: &str, out: &Out<'_>) -> Response<Body> {
    let (status, detail, remediation) = match code {
        "BZ300" | "BZ302" => (
            404,
            "notFound",
            "Refresh the target identifier and retry only if the resource still exists.",
        ),
        "BZ006" => (
            404,
            "accountId does not match an existing account",
            "Refresh the target identifier and retry only if the resource still exists.",
        ),
        "BZ301" => (
            400,
            "invalidArguments",
            "Correct the request fields and retry.",
        ),
        "BZ303" | "BZ304" => (
            409,
            "stateMismatch",
            "Refresh current state, resolve the conflict, and retry.",
        ),
        _ => return status_problem(500, fallback, out.c.scheme, out.id),
    };
    let kind = format!(
        "https://setjoin.com/problems/reducer/{}",
        code.to_ascii_lowercase()
    );
    render_problem(
        &Problem::new(status, detail)
            .kind(&kind)
            .instance(path)
            .remediation(remediation)
            .code(code)
            .retryable(false),
        Some(lang),
        out.c.scheme,
        out.id,
    )
}

use setjoin_http_wire::input::header_text as header;

fn sha_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn int(text: &str) -> Option<i64> {
    text.parse::<i64>().ok()
}

fn target(
    mailbox: &str,
    message: &str,
    received: &str,
) -> Result<(i64, i64, String), &'static str> {
    let mailbox = int(mailbox).filter(|n| *n > 0).ok_or("invalid mailboxId")?;
    let message = int(message).filter(|n| *n > 0).ok_or("invalid messageId")?;
    let at = input::rfc3339(received).ok_or("invalid receivedAt")?;
    Ok((mailbox, message, input::timestamptz(at)))
}

#[allow(clippy::too_many_arguments)]
pub async fn handle(
    what: Action,
    mut r: Request<Body>,
    c: &RequestContext<'_>,
    id: &str,
    operation: [u8; 16],
    factory: &TxFactory,
    user: &UserPrincipal,
    admin: Option<&AdminPermissionProof>,
    worker: &dyn MailSecurityWorkerPort,
) -> Response<Body> {
    use Action as A;
    let out = Out {
        c,
        id,
        head: r.method() == hyper::Method::HEAD,
    };
    let path = r.uri().path().to_owned();
    let stripped = segment_path(&path);
    let lang = accept_language(r.headers());
    let problem = |status: u16, detail: &str| {
        render_problem(
            &Problem::new(status, detail).instance(&stripped),
            Some(&lang),
            c.scheme,
            id,
        )
    };
    let unknown = |op| unknown_outcome(&setjoin_pg::operation_hex(op), c.scheme, id);
    match what {
        A::SpamDashboard => {
            let Some(admin) = admin else {
                return problem(403, "Forbidden");
            };
            match db::dashboard_with_stats(factory, admin, setjoin_spam::process_stats().snapshot())
                .await
            {
                Ok(body) => out.json(body, 200),
                Err(_) => problem(500, "database error"),
            }
        }
        A::SpamReset | A::SpamDisable | A::SpamEnable => {
            let Some(admin) = admin else {
                return problem(403, "Forbidden");
            };
            let switch = match what {
                A::SpamReset => db::Switch::Reset,
                A::SpamDisable => db::Switch::Disable,
                _ => db::Switch::Enable,
            };
            let Some(target) = int(&segment(&path, 5)).filter(|n| *n > 0) else {
                return problem(400, "invalid userId");
            };
            match worker
                .moderate(admin, super::Moderation::Spam(switch), target, operation)
                .await
            {
                CommandOutcome::Committed(true) => out.json(
                    crate::done(format!(
                        "{{\"status\":{}}}",
                        crate::s(match switch {
                            db::Switch::Reset => "reset",
                            db::Switch::Disable => "disabled",
                            db::Switch::Enable => "enabled",
                        })
                    )),
                    200,
                ),
                CommandOutcome::Committed(false) => {
                    problem(403, "target user not within your administrative scope")
                }
                CommandOutcome::RolledBack(_) => problem(500, "database error"),
                CommandOutcome::Unknown { operation } => unknown(operation),
            }
        }
        A::SendersGet => match db::sender_list_read(factory, user).await {
            Ok(raw) => out.send(raw.body, 200, Some(&raw.generation)),
            Err(e) => classified(
                e.sqlstate.as_deref().unwrap_or(""),
                "sender list read failed",
                &stripped,
                &lang,
                &out,
            ),
        },
        A::SendersPut => {
            let Ok(body) = input::request::<input::SenderList>(&mut r).await else {
                return status_problem(400, "invalid json", out.c.scheme, out.id);
            };
            let Some((operation_id, generation)) = real_uuid(&body.operation_id)
                .zip(int(&body.expected_generation))
                .filter(|(_, generation)| {
                    *generation > 0
                        && header(&r, "idempotency-key").trim() == body.operation_id
                        && header(&r, "if-match") == format!("\"{}\"", body.expected_generation)
                })
            else {
                return status_problem(
                    428,
                    "operationId/Idempotency-Key and expectedGeneration/If-Match are required",
                    out.c.scheme,
                    out.id,
                );
            };
            // json.Marshal(req): struct order, omitempty on the two trailing strings.
            let mut encoded = format!(
                "{{\"safe\":{},\"blocked\":{}",
                input::string_list_json(&body.safe),
                input::string_list_json(&body.blocked)
            );
            if !body.expected_generation.is_empty() {
                encoded += &format!(
                    ",\"expectedGeneration\":{}",
                    input::json_string(&body.expected_generation)
                );
            }
            if !body.operation_id.is_empty() {
                encoded += &format!(
                    ",\"operationId\":{}",
                    input::json_string(&body.operation_id)
                );
            }
            encoded.push('}');
            match db::sender_list_replace(
                factory,
                user,
                &operation_id,
                generation,
                &sha_hex(&encoded),
                &body.safe,
                &body.blocked,
                operation,
            )
            .await
            {
                CommandOutcome::Committed(raw) => out.send(raw.body, 200, Some(&raw.generation)),
                CommandOutcome::RolledBack(e) => classified(
                    state(&e),
                    "sender list replacement failed",
                    &stripped,
                    &lang,
                    &out,
                ),
                CommandOutcome::Unknown { operation } => unknown(operation),
            }
        }
        A::SendersNeverBlock => status_problem(
            409,
            "use the message-bound sender control action",
            out.c.scheme,
            out.id,
        ),
        A::ControlGet => {
            let value = |name: &str| query_param(r.uri().query(), name).unwrap_or_default();
            let (mailbox, message, at) = match target(
                &value("mailboxId"),
                &value("messageId"),
                &value("receivedAt"),
            ) {
                Ok(t) => t,
                Err(detail) => return status_problem(400, detail, out.c.scheme, out.id),
            };
            match db::sender_control_read(factory, user, mailbox, message, &at).await {
                Ok(raw) => control_write(&out, raw),
                Err(e) => classified(
                    e.sqlstate.as_deref().unwrap_or(""),
                    "sender control read failed",
                    &stripped,
                    &lang,
                    &out,
                ),
            }
        }
        A::ControlAction => {
            let body = match input::strict_one::<input::ControlAction>(&mut r).await {
                Ok(b) => b,
                Err(true) => {
                    return status_problem(
                        400,
                        "invalid sender control request",
                        out.c.scheme,
                        out.id,
                    )
                }
                Err(false) => {
                    return status_problem(
                        400,
                        "sender control request must contain one JSON object",
                        out.c.scheme,
                        out.id,
                    )
                }
            };
            let (mailbox, message, at) =
                match target(&body.mailbox_id, &body.message_id, &body.received_at) {
                    Ok(t) => t,
                    Err(detail) => return status_problem(400, detail, out.c.scheme, out.id),
                };
            let Some(operation_id) = real_uuid(&body.operation_id)
                .filter(|_| header(&r, "idempotency-key").trim() == body.operation_id)
            else {
                return status_problem(
                    400,
                    "operationId must exactly match Idempotency-Key",
                    out.c.scheme,
                    out.id,
                );
            };
            let Some(generation) = int(&body.expected_generation).filter(|g| {
                *g > 0 && header(&r, "if-match") == format!("\"{}\"", body.expected_generation)
            }) else {
                return status_problem(
                    428,
                    "expectedGeneration must exactly match If-Match",
                    out.c.scheme,
                    out.id,
                );
            };
            let target_operation = if body.target_operation_id.is_empty() {
                None
            } else {
                match real_uuid(&body.target_operation_id) {
                    Some(u) => Some(u),
                    None => {
                        return status_problem(
                            400,
                            "invalid targetOperationId",
                            out.c.scheme,
                            out.id,
                        )
                    }
                }
            };
            let encoded = format!(
                "{{\"MailboxID\":{},\"MessageID\":{},\"ReceivedAt\":{},\"OperationID\":{},\"Action\":{},\"ExpectedGeneration\":{},\"TargetOperationID\":{}}}",
                input::json_string(&body.mailbox_id),
                input::json_string(&body.message_id),
                input::json_string(&body.received_at),
                input::json_string(&body.operation_id),
                input::json_string(&body.action),
                input::json_string(&body.expected_generation),
                input::json_string(&body.target_operation_id),
            );
            let digest = sha_hex(&encoded);
            let action = db::ControlAction {
                mailbox,
                message,
                received_at: &at,
                operation_id: &operation_id,
                action: &body.action,
                generation,
                digest: &digest,
                target_operation: target_operation.as_deref(),
            };
            match db::sender_control_action(factory, user, &action, operation).await {
                CommandOutcome::Committed(raw) => control_write(&out, raw),
                CommandOutcome::RolledBack(e) => classified(
                    state(&e),
                    "sender control action failed",
                    &stripped,
                    &lang,
                    &out,
                ),
                CommandOutcome::Unknown { operation } => unknown(operation),
            }
        }
        A::TrustedList => match db::trusted_list(factory, user).await {
            Ok(body) => out.json(body, 200),
            Err(_) => status_problem(500, "database error", out.c.scheme, out.id),
        },
        A::TrustedAdd | A::TrustedRemove => {
            let add = what == A::TrustedAdd;
            let raw = if add {
                let Ok(body) = input::request::<input::Sender>(&mut r).await else {
                    return status_problem(400, "invalid request body", out.c.scheme, out.id);
                };
                body.sender
            } else {
                segment(&path, 4)
            };
            let sender = input::normalize_sender(&raw);
            if sender.is_empty() {
                return status_problem(400, "invalid sender address", out.c.scheme, out.id);
            }
            match db::trusted_write(factory, user, &sender, add, operation).await {
                CommandOutcome::Committed(_) if add => out.json(
                    crate::done(format!("{{\"sender\":{}}}", crate::s(&sender))),
                    200,
                ),
                CommandOutcome::Committed(_) => out.no_content(),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", out.c.scheme, out.id)
                }
                CommandOutcome::Unknown { operation } => unknown(operation),
            }
        }
        A::ExternalGet => match db::external_get(factory, user).await {
            Ok(body) => out.json(body, 200),
            Err(_) => status_problem(500, "database error", out.c.scheme, out.id),
        },
        A::ExternalPut => {
            let Ok(body) = input::request::<input::External>(&mut r).await else {
                return status_problem(400, "invalid json", out.c.scheme, out.id);
            };
            let Some(enabled) = body.enabled else {
                return status_problem(400, "enabled is required", out.c.scheme, out.id);
            };
            match db::external_put(factory, user, enabled, operation).await {
                CommandOutcome::Committed(_) => out.json("{\"status\":\"ok\"}\n".into(), 200),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", out.c.scheme, out.id)
                }
                CommandOutcome::Unknown { operation } => unknown(operation),
            }
        }
        A::Report => status_problem(
            409,
            "use the message-bound sender control report action",
            out.c.scheme,
            out.id,
        ),
        _ => unreachable!("not a spam action"),
    }
}

/// A complete control response always carries its generation as the ETag.
fn control_write(out: &Out<'_>, raw: db::Raw) -> Response<Body> {
    out.send(raw.body, 200, Some(&raw.generation))
}
