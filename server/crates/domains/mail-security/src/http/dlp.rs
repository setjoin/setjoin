//! F06 slice `dlp`: HTTP side of the DLP pattern list/replace, anti-phishing
//! configuration and link-protect audit list routes (#684).

use setjoin_http_wire::response::status_problem;
use super::{
    chunked_json_response, input, unknown_outcome, Action, Body, MailSecurityWorkerPort,
    RequestContext,
};
use crate::dlp as db;
use hyper::{Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::ids::OperationId;
use setjoin_http_wire::input::Object;
use setjoin_http_wire::input::{read_bounded_json, JsonBodyError};
use setjoin_http_wire::query::{atoi, query_param};
use setjoin_pg::CommandOutcome;

fn local_rfc3339(epoch: i64) -> String {
    jiff::Timestamp::from_second(epoch)
        .ok()
        .map(|ts| {
            let z = ts.to_zoned(jiff::tz::TimeZone::system());
            if z.offset().seconds() == 0 {
                format!("{}Z", z.strftime("%Y-%m-%dT%H:%M:%S"))
            } else {
                z.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
            }
        })
        .unwrap_or_default()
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
    admin: &AdminPermissionProof,
    worker: &dyn MailSecurityWorkerPort,
) -> Response<Body> {
    let domain_scope = admin.enforced_domain_scope().unwrap_or(0);
    let head = r.method() == hyper::Method::HEAD;
    let reply = |body: String, status: u16| chunked_json_response(body, status, head, c.scheme, id);
    match what {
        Action::DlpGet => match db::patterns_get(factory, admin).await {
            Ok(body) => reply(body, 200),
            Err(_) => status_problem(500, "failed to load patterns", c.scheme, id),
        },
        Action::DlpPut => {
            if domain_scope > 0 {
                return status_problem(
                    403,
                    "scoped admins cannot modify global DLP patterns",
                    c.scheme,
                    id,
                );
            }
            let rows =
                match read_bounded_json::<Vec<Object<input::DlpPattern>>>(&mut r, 1 << 20).await {
                    Ok(rows) => rows,
                    Err(JsonBodyError::TooLarge) => {
                        return status_problem(413, "pattern list too large", c.scheme, id)
                    }
                    Err(_) => return status_problem(400, "invalid JSON", c.scheme, id),
                };
            // Only an explicit empty array clears the list. Validate every row
            // before starting the replacement and keep meaningful regex spaces.
            if rows.iter().any(|Object(p)| {
                p.name.trim().is_empty()
                    || p.regex.trim().is_empty()
                    || !matches!(p.severity.as_str(), "low" | "medium" | "high" | "critical")
            }) {
                return status_problem(400, "invalid DLP pattern", c.scheme, id);
            }
            let patterns: Vec<_> = rows
                .into_iter()
                .map(|Object(p)| db::Pattern {
                    name: p.name,
                    regex: p.regex,
                    severity: p.severity,
                    enabled: p.enabled,
                })
                .collect();
            match db::patterns_put(factory, user, &patterns, operation).await {
                Ok(()) => {
                    setjoin_http_wire::response::empty_response(hyper::StatusCode::OK, c.scheme, id)
                }
                Err(db::ReplaceError::Clear) => {
                    status_problem(500, "failed to clear patterns", c.scheme, id)
                }
                Err(db::ReplaceError::Save) => {
                    status_problem(500, "failed to save patterns", c.scheme, id)
                }
                Err(db::ReplaceError::Unknown(operation)) => unknown_outcome(
                    &setjoin_pg::operation_hex(OperationId(operation)),
                    c.scheme,
                    id,
                ),
            }
        }
        Action::AntiPhishGet => match db::antiphish_get(factory, admin).await {
            Ok(body) => reply(body, 200),
            Err(_) => status_problem(500, "database error", c.scheme, id),
        },
        Action::AntiPhishPut => {
            let body =
                match read_bounded_json::<Object<input::AntiPhishBody>>(&mut r, 1 << 20).await {
                    Ok(Object(body)) => body,
                    Err(JsonBodyError::TooLarge) => {
                        return status_problem(413, "configuration too large", c.scheme, id)
                    }
                    Err(_) => return status_problem(400, "invalid JSON", c.scheme, id),
                };
            let body = db::AntiPhish {
                display_name: body.display_name,
                lookalike: body.lookalike,
                contact_graph: body.contact_graph,
                strict_mode: body.strict_mode,
                domains: body.domains,
                users: body.users,
            };
            let (keys, values) = db::antiphish_put_args(&body);
            match worker.antiphish_put(&keys, &values, operation).await {
                CommandOutcome::Committed(()) => {
                    setjoin_http_wire::response::no_content(c.scheme, id)
                }
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::LinkAudit => {
            let get = |name: &str| query_param(r.uri().query(), name).unwrap_or_default();
            let mut limit = atoi(&get("limit"));
            if limit <= 0 || limit > 100 {
                limit = 50;
            }
            let since_text = get("since");
            let mut since = None;
            if !since_text.is_empty() {
                let Ok(parsed) = setjoin_contracts::go_time::parse_rfc3339(&since_text) else {
                    return status_problem(400, "invalid since format, use RFC 3339", c.scheme, id);
                };
                let utc = parsed.utc();
                if utc.as_second() != -62_135_596_800 || utc.subsec_nanosecond() != 0 {
                    since = Some(format!(
                        "{}.{:06}Z",
                        utc.to_zoned(jiff::tz::TimeZone::UTC)
                            .strftime("%Y-%m-%dT%H:%M:%S"),
                        utc.subsec_nanosecond() / 1000
                    ));
                }
            }
            let rows =
                match db::audit_list(factory, admin, since.as_deref(), &get("url_hash"), limit)
                    .await
                {
                    Ok(rows) => rows,
                    Err(_) => return status_problem(500, "database error", c.scheme, id),
                };
            let s = crate::s;
            let items = rows
                .iter()
                .map(|i| {
                    let message_id = i
                        .message_id
                        .map_or_else(|| "null".to_owned(), |id| id.to_string());
                    format!(
                        "{{\"id\":{},\"url_hash\":{},\"verdict\":{},\"scanner\":{},\"message_id\":{},\"mailbox_id\":{},\"client_ip\":{},\"created_at\":{}}}",
                        i.id,
                        s(&i.url_hash),
                        s(&i.verdict),
                        s(&i.scanner),
                        message_id,
                        i.mailbox_id,
                        s(i.client_ip.as_deref().unwrap_or_default()),
                        s(&local_rfc3339(i.epoch)),
                    )
                })
                .collect::<Vec<_>>();
            let list = if items.is_empty() {
                "null".to_owned()
            } else {
                format!("[{}]", items.join(","))
            };
            reply(
                crate::done(format!("{{\"count\":{},\"items\":{list}}}", items.len())),
                200,
            )
        }
        _ => unreachable!("only dlp actions are dispatched here"),
    }
}
