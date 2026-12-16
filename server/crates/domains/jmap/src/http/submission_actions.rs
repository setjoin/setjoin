//! The submission family's mounted REST actions (#317). The body has no
//! meaning to Go's handlers; identity and resource scope come from admission.
use super::{reply, JmapCommands};
use crate::ports::JmapScope;
use crate::{Body, RequestContext};
use hyper::{Request, Response};
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{ActorId, Digest, MailboxId, OperationId},
};
use setjoin_http_wire::response::status_problem;
use setjoin_pg::{CommandOutcome, Rejection};
use sha2::{Digest as _, Sha256};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Undo,
    Recall,
}
pub(super) fn target(path: &str) -> Option<(Action, String)> {
    let tail = path.strip_prefix("/api/messages/")?;
    let (action, id) = if let Some(id) = tail.strip_suffix("/undo") {
        (Action::Undo, id)
    } else {
        (Action::Recall, tail.strip_suffix("/recall")?)
    };
    if id.is_empty() || id.contains('/') {
        return None;
    }
    Some((action, setjoin_http_wire::query::path_text(id)))
}

impl JmapCommands {
    pub(super) async fn serve_action(
        &self,
        req: Request<Body>,
        ctx: RequestContext,
    ) -> Response<Body> {
        let (req, authorized) = match self
            .admission
            .admit_http(req, &ctx, crate::ports::AdmissionScope::Member)
            .await
        {
            Ok(ok) => ok,
            Err(response) => return response,
        };
        let (parts, _) = req.into_parts();
        self.try_action(&parts, &ctx, &authorized).await
    }
    async fn try_action(
        &self,
        parts: &hyper::http::request::Parts,
        ctx: &RequestContext,
        authorized: &setjoin_authz::Authorized,
    ) -> Response<Body> {
        let fallback_id = reply::request_id(parts.headers.get("x-request-id"), [0; 16]);
        let Some((action, raw)) = target(parts.uri.path()) else {
            return status_problem(404, "not found", ctx.identity.proto, &fallback_id);
        };
        let Ok(rand_bytes) = super::random_bytes() else {
            return status_problem(500, "internal error", ctx.identity.proto, &fallback_id);
        };
        let request_id = reply::request_id(parts.headers.get("x-request-id"), rand_bytes);
        let identity = authorized.context();
        let email_id = raw
            .parse::<i64>()
            .ok()
            .filter(|id| action == Action::Recall || *id > 0);
        let Some(email_id) = email_id else {
            return status_problem(400, "invalid message id", ctx.identity.proto, &request_id);
        };
        if ActorId::new(identity.user_id()).is_err() {
            return status_problem(500, "internal error", ctx.identity.proto, &request_id);
        }
        if action == Action::Undo && identity.mailbox_id() == 0 {
            return status_problem(404, "mailbox not found", ctx.identity.proto, &request_id);
        }
        let auth = JmapScope::from_session(identity.database_scope());
        let Ok(op_bytes) = super::random_bytes() else {
            return status_problem(500, "internal error", ctx.identity.proto, &request_id);
        };
        let envelope = CommandEnvelope {
            operation: OperationId(op_bytes),
            authority: auth.authority(),
            binding: setjoin_db::lifecycle::accepted_contract(),
            payload_digest: Digest(Sha256::digest(parts.uri.to_string().as_bytes()).into()),
            command: crate::submission::Submission,
        };
        if action == Action::Recall {
            return self
                .recall_action(
                    &auth,
                    authorized,
                    identity.email(),
                    email_id,
                    envelope,
                    ctx,
                    &request_id,
                )
                .await;
        }
        let tx = &self.tx_factory;
        let Ok(mb) = tx
            .mint_primary_mailbox_from_authorized(authorized, &ctx.identity.client_ip.to_string())
            .await
        else {
            return status_problem(404, "mailbox not found", ctx.identity.proto, &request_id);
        };
        let Ok(submit_cap) = mb.require_submit() else {
            return status_problem(403, "forbidden", ctx.identity.proto, &request_id);
        };
        match crate::submission::undo(
            tx,
            &submit_cap,
            &envelope,
            std::time::Instant::now() + super::COMMAND_DEADLINE,
            email_id,
        )
        .await
        {
            CommandOutcome::Committed(raw) => match reply::compact_json(&raw) {
                Some(raw) => reply::response(raw + "\n", ctx.identity.proto, request_id),
                None => status_problem(500, "undo failed", ctx.identity.proto, &request_id),
            },
            CommandOutcome::Unknown { .. } => {
                crate::http::errors::unknown_outcome(ctx, &request_id)
            }
            CommandOutcome::RolledBack(Rejection::Statement(failure)) => {
                let (status, detail) = match failure.sqlstate.as_deref() {
                    Some("BZ021") => (404, "message not found"),
                    Some("BZ022") => (410, "undo window has expired"),
                    other => (reducer_status(other), "undo failed"),
                };
                status_problem(status, detail, ctx.identity.proto, &request_id)
            }
            CommandOutcome::RolledBack(_) => {
                status_problem(500, "undo failed", ctx.identity.proto, &request_id)
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn recall_action(
        &self,
        primary: &JmapScope,
        authorized: &setjoin_authz::Authorized,
        email: &str,
        id: i64,
        mut envelope: CommandEnvelope<crate::submission::Submission>,
        ctx: &RequestContext,
        request_id: &str,
    ) -> Response<Body> {
        let Some(worker) = self.worker.as_ref() else {
            return status_problem(500, "database error", ctx.identity.proto, request_id);
        };
        let actor_id = primary.actor().get();
        let source = match super::worker_read_contract(
            worker,
            &crate::sql::SUBMISSION_RECALL_SOURCE,
            &[&id, &actor_id],
        )
        .await
        .and_then(|rows| crate::submission::decode_recall_source(&rows))
        {
            Ok(Some(source)) => source,
            _ => return status_problem(404, "message not found", ctx.identity.proto, request_id),
        };
        let tx = &self.tx_factory;
        let client_ip = ctx.identity.client_ip.to_string();
        let Ok(user) = tx.mint_user_from_authorized(authorized, &client_ip).await else {
            return status_problem(500, "database error", ctx.identity.proto, request_id);
        };
        if source.from != email && !crate::submission::sender_alias(tx, &user, &source.from).await {
            return status_problem(
                403,
                "only the sender can recall this message",
                ctx.identity.proto,
                request_id,
            );
        }
        if std::time::SystemTime::now()
            .duration_since(source.received_at)
            .is_ok_and(|age| age > std::time::Duration::from_secs(300))
        {
            return status_problem(
                410,
                "recall window has expired",
                ctx.identity.proto,
                request_id,
            );
        }
        let Ok(mailbox) = MailboxId::new(source.mailbox) else {
            return status_problem(500, "database error", ctx.identity.proto, request_id);
        };
        let Ok(mb) = tx
            .mint_mailbox_from_authorized(authorized, mailbox, &client_ip)
            .await
        else {
            return status_problem(404, "message not found", ctx.identity.proto, request_id);
        };
        let Ok(owner_cap) = mb.require_owner() else {
            return status_problem(
                403,
                "only the sender can recall this message",
                ctx.identity.proto,
                request_id,
            );
        };
        let recall_actor = owner_cap.actor().get();
        let recall_mailbox = owner_cap.mailbox().get();
        let op = envelope.operation;
        let _ = &mut envelope;
        let outcome: CommandOutcome<String, setjoin_pg::StatementFailure> =
            match worker.begin_submission().await {
                Ok(mut wtx) => {
                    let body: Result<String, setjoin_pg::StatementFailure> = async {
                        let rows = wtx
                            .query(crate::ports::BoundContract(
                                &crate::sql::SUBMISSION_RECALL,
                                &[&source.message_id, &recall_actor, &recall_mailbox],
                            ))
                            .await?;
                        let raw = rows
                            .first()
                            .and_then(|r| r.try_get::<_, String>(0).ok())
                            .ok_or_else(|| setjoin_pg::StatementFailure {
                                hint: None,
                                sqlstate: None,
                                message: "recall reducer returned no row".into(),
                            })?;
                        Ok(raw)
                    }
                    .await;
                    match body {
                        Ok(raw) => match wtx.commit().await {
                            Ok(()) => CommandOutcome::Committed(raw),
                            Err(_) => CommandOutcome::Unknown { operation: op },
                        },
                        Err(e) => {
                            let _ = wtx.rollback().await;
                            CommandOutcome::RolledBack(Rejection::Statement(e))
                        }
                    }
                }
                Err(e) => CommandOutcome::RolledBack(Rejection::Statement(e)),
            };
        match outcome {
            CommandOutcome::Committed(raw) => {
                #[derive(serde::Deserialize)]
                struct Verdict {
                    #[serde(rename = "type")]
                    kind: String,
                    #[serde(default)]
                    recalled: bool,
                }
                let Ok(verdict) = serde_json::from_str::<Verdict>(&raw) else {
                    return status_problem(500, "database error", ctx.identity.proto, request_id);
                };
                let status = match verdict.kind.as_str() {
                    "success" => 200,
                    "notFound" | "disabled" => 404,
                    "alreadyRecalled" => 409,
                    _ => {
                        return status_problem(
                            500,
                            "database error",
                            ctx.identity.proto,
                            request_id,
                        )
                    }
                };
                let body = format!(
                    "{{\"recalled\":{},\"status\":{}}}\n",
                    verdict.recalled,
                    setjoin_http_wire::json_string(&verdict.kind)
                );
                let mut response = reply::response(body, ctx.identity.proto, request_id.to_owned());
                *response.status_mut() =
                    hyper::StatusCode::from_u16(status).expect("static status");
                response
            }
            CommandOutcome::Unknown { .. } => crate::http::errors::unknown_outcome(ctx, request_id),
            CommandOutcome::RolledBack(Rejection::Statement(failure)) => status_problem(
                reducer_status(failure.sqlstate.as_deref()),
                "database error",
                ctx.identity.proto,
                request_id,
            ),
            CommandOutcome::RolledBack(_) => {
                status_problem(500, "database error", ctx.identity.proto, request_id)
            }
        }
    }
}

// Go's shared reducererr status projection for codes reachable through mail.
pub(super) fn reducer_status(code: Option<&str>) -> u16 {
    match code {
        Some("BZ001" | "BZ004" | "BZ009") => 507,
        Some("BZ002" | "BZ003" | "BZ005") => 403,
        Some("BZ006" | "BZ007" | "BZ020" | "BZ021") => 404,
        Some("BZ011" | "BZ022") => 409,
        _ => 500,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_path_identifies_one_message_and_a_supported_operation() {
        for (path, kind) in [
            ("/api/messages/42/undo", Action::Undo),
            ("/api/messages/42/recall", Action::Recall),
        ] {
            let (operation, id) = target(path).unwrap();
            assert!(operation == kind);
            assert_eq!(id, "42");
        }
        for path in [
            "/api/messages//undo",
            "/api/messages/42/extra/recall",
            "/api/messages/42/other",
        ] {
            assert!(target(path).is_none());
        }
    }

    #[test]
    fn message_action_failures_distinguish_permissions_quota_and_conflicts() {
        for (status, codes) in [
            (507, &["BZ001", "BZ004", "BZ009"][..]),
            (403, &["BZ002", "BZ003", "BZ005"]),
            (404, &["BZ006", "BZ007", "BZ020", "BZ021"]),
            (409, &["BZ011", "BZ022"]),
            (500, &["XX000", ""]),
        ] {
            for code in codes {
                assert_eq!(reducer_status(Some(code)), status);
            }
        }
        assert_eq!(reducer_status(None), 500);
    }
}
