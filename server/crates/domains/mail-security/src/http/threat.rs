//! F06 slice `threat`: HTTP side of the four threat views and the IP-rule routes (#684).

use super::{
    chunked_json_response, input, render_problem, segment, segment_path, unknown_outcome, Action,
    Body, MailSecurityWorkerPort, RequestContext,
};
use crate::threat as db;
use hyper::{Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_http_wire::problem::Problem;
use setjoin_http_wire::query::{query_param, query_param_bytes};
use setjoin_http_wire::response::accept_language;
use setjoin_pg::CommandOutcome;

const NOT_FOUND: &str = "https://setjoin.com/errors/not-found";
const INTERNAL: &str = "https://setjoin.com/errors/internal-error";

#[allow(clippy::too_many_arguments)]
pub async fn handle(
    what: Action,
    mut r: Request<Body>,
    c: &RequestContext<'_>,
    id: &str,
    operation: [u8; 16],
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    worker: &dyn MailSecurityWorkerPort,
) -> Response<Body> {
    let head = r.method() == hyper::Method::HEAD;
    let path = r.uri().path().to_owned();
    let lang = accept_language(r.headers());
    let problem = |p: Problem<'_>| {
        render_problem(&p.instance(&segment_path(&path)), Some(&lang), c.scheme, id)
    };
    let simple = |status: u16, detail: &str| problem(Problem::new(status, detail));
    let internal = || {
        problem(
            Problem::new(500, db::INTERNAL_DETAIL)
                .kind(INTERNAL)
                .title("Internal Server Error"),
        )
    };
    let reply = |body: String, status: u16| chunked_json_response(body, status, head, c.scheme, id);
    let get = |name: &str| query_param(r.uri().query(), name).unwrap_or_default();
    match what {
        Action::ThreatView => {
            let name = segment(&path, 4);
            let Some(view) = db::View::named(&name) else {
                return problem(
                    Problem::new(404, &db::unknown_view_detail(&name))
                        .kind(NOT_FOUND)
                        .title("Not Found"),
                );
            };
            let raw_q = r.uri().query().unwrap_or("");
            let bad_text = |name: &str| {
                query_param_bytes(raw_q, name).is_some_and(|v| std::str::from_utf8(&v).is_err())
            };
            let (limit, offset) = db::page(&get("limit"), &get("offset"));
            let (since, q, sort, dir) = (get("since"), get("q"), get("sort"), get("dir"));
            if bad_text("q") || (view == db::View::Attempts && bad_text("since")) {
                return internal();
            }
            let spec = db::Query {
                limit,
                offset,
                since: &since,
                q: &q,
                sort: &sort,
                dir: &dir,
            };
            let fetched = if view == db::View::Lockouts {
                worker.lockouts(&spec).await
            } else {
                db::rows(factory, admin, view, &spec).await
            };
            let Ok((items, total)) = fetched else {
                return internal();
            };
            if get("format") == "csv" {
                let mut response = reply(db::view_csv(view, &items), 200);
                let headers = response.headers_mut();
                headers.insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("text/csv"),
                );
                let day = jiff::Timestamp::now()
                    .to_zoned(jiff::tz::TimeZone::system())
                    .strftime("%Y%m%d");
                if let Ok(value) = format!("attachment; filename=threat-{name}-{day}.csv").parse() {
                    headers.insert("content-disposition", value);
                }
                return response;
            }
            reply(db::view_json(&items, total, limit, offset), 200)
        }
        Action::IpRulesList => {
            let (limit, offset) = db::page(&get("limit"), &get("offset"));
            match db::ip_rules_list(factory, admin, limit, offset).await {
                Ok(body) => reply(body, 200),
                Err(_) => internal(),
            }
        }
        Action::IpRuleCreate => {
            let Ok(body) = input::lenient::<input::IpRule>(&mut r).await else {
                return simple(
                    400,
                    "request body must be JSON with cidr, action, and description fields",
                );
            };
            if let Err(error) = db::parse_prefix(&body.cidr) {
                return simple(
                    400,
                    &format!(
                        "invalid CIDR {}: {error}",
                        setjoin_contracts::go_quote::quote(body.cidr.as_bytes())
                    ),
                );
            }
            if body.action != "allow" && body.action != "block" {
                return simple(
                    400,
                    &format!(
                        "action must be 'allow' or 'block', got {}",
                        setjoin_contracts::go_quote::quote(body.action.as_bytes())
                    ),
                );
            }
            if body.description.is_empty() {
                return simple(400, "description is required");
            }
            let ip = c.client_ip.to_string();
            match db::ip_rule_create(
                factory,
                admin,
                &ip,
                &body.cidr,
                &body.action,
                &body.description,
                body.expires.as_deref(),
                operation,
            )
            .await
            {
                CommandOutcome::Committed(new) => reply(db::created_body(new), 201),
                CommandOutcome::RolledBack(_) => internal(),
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::IpRuleDelete => {
            let Some(target) = segment(&path, 5).parse::<i64>().ok().filter(|n| *n > 0) else {
                return simple(400, "id must be a positive integer");
            };
            let ip = c.client_ip.to_string();
            match db::ip_rule_delete(factory, admin, &ip, target, operation).await {
                CommandOutcome::Committed(true) => {
                    setjoin_http_wire::response::no_content(c.scheme, id)
                }
                CommandOutcome::Committed(false) => problem(
                    Problem::new(404, &format!("ip_rule {target} not found"))
                        .kind(NOT_FOUND)
                        .title("Not Found"),
                ),
                CommandOutcome::RolledBack(_) => internal(),
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        _ => unreachable!("only threat actions are dispatched here"),
    }
}
