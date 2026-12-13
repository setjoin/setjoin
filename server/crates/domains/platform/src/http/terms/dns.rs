//! Generate records or verify exactly one canonical domain in the actor's scope.
use super::super::Body;
use super::{Action, Env};
use crate::dns;
use hyper::Request;
use hyper::Response;
use setjoin_http_wire::response::status_problem;

pub(super) async fn run(what: Action, r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    let (pairs, invalid) = setjoin_http_wire::query::parse_query(r.uri().query());
    let mut domains = pairs
        .iter()
        .filter(|(k, _)| k == "domain")
        .map(|(_, v)| v.as_str());
    let raw = domains.next().unwrap_or_default();
    if invalid || domains.next().is_some() {
        return status_problem(400, "invalid domain", e.c.scheme, e.id);
    }
    if raw.trim_ascii().is_empty() {
        return status_problem(400, "domain required", e.c.scheme, e.id);
    }
    let Ok(domain) = super::domains::canonical(raw) else {
        return status_problem(400, "invalid domain", e.c.scheme, e.id);
    };
    if e.domain_scope > 0 {
        match dns::scope_name(e.factory, e.admin, e.domain_scope).await {
            Ok(Some(name)) if name.eq_ignore_ascii_case(&domain) => {}
            Ok(Some(_)) => {
                return status_problem(403, "access denied: domain not in scope", e.c.scheme, e.id)
            }
            Ok(None) => return status_problem(403, "domain not found", e.c.scheme, e.id),
            Err(_) => return status_problem(500, "database error", e.c.scheme, e.id),
        }
    }
    let body = if what == Action::DnsRecords {
        dns::records(e.factory, e.admin, &domain).await
    } else {
        dns::verify(e.factory, e.admin, e.resolver, &domain).await
    };
    match body {
        Ok(body) => e.reply(body, 200),
        Err(_) => status_problem(500, "database error", e.c.scheme, e.id),
    }
}
