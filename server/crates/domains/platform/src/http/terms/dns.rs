//! Group `dns`: Go's `DNSHandler` (`/admin/dns/records`, `/admin/dns/verify`), both behind
//! `requireMailPerm`. A domain-scoped principal may only ask about its own domain.
use super::super::Body;
use super::{Action, Env};
use crate::dns;
use hyper::Request;
use hyper::Response;

pub(super) async fn run(what: Action, r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    let raw = setjoin_http_wire::query::query_param(r.uri().query(), "domain").unwrap_or_default();
    let domain = raw.trim().to_owned();
    if domain.is_empty() {
        return e.bare(400, "domain required");
    }
    let scope = e.domain_scope;
    if scope > 0 {
        let Ok(Some(name)) = dns::scope_name(e.factory, e.admin, scope).await else {
            return e.bare(403, "domain not found");
        };
        if setjoin_http_wire::input::lower(&domain) != setjoin_http_wire::input::lower(&name) {
            return e.bare(403, "access denied: domain not in scope");
        }
    }
    let body = if what == Action::DnsRecords {
        dns::records(e.factory, e.admin, &domain).await
    } else {
        dns::verify(e.factory, e.admin, e.resolver, &domain).await
    };
    match body {
        Ok(body) => e.reply(body, 200),
        Err(_) => e.bare(500, "database error"),
    }
}
