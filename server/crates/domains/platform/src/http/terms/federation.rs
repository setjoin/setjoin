//! Administration of the federation allow-list under `federation.manage`.
use super::super::Body;
use super::{Action, Env};
use crate::federation;
use hyper::Request;
use hyper::Response;
use setjoin_pg::{CommandOutcome, Rejection};

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Peer {
    domain: String,
    #[serde(rename = "anchorPem")]
    anchor: String,
    scope: String,
    enabled: bool,
}

// Only one certificate is stored per peer. Check the complete input, including
// any data following the PEM block or the certificate inside it.
fn certificate_ok(text: &str) -> bool {
    use x509_parser::prelude::FromDer as _;
    let text = text.trim_end_matches(['\r', '\n']);
    if !text.starts_with("-----BEGIN CERTIFICATE-----")
        || !text.ends_with("-----END CERTIFICATE-----")
    {
        return false;
    }
    let Ok((remaining, block)) = x509_parser::pem::parse_x509_pem(text.as_bytes()) else {
        return false;
    };
    remaining.is_empty()
        && block.label == "CERTIFICATE"
        && matches!(
            x509_parser::certificate::X509Certificate::from_der(&block.contents),
            Ok(([], _))
        )
}

fn classified(e: &setjoin_pg::StatementFailure, env: &Env<'_>) -> Response<Body> {
    let (status, detail, remediation) = match e.sqlstate.as_deref() {
        Some("BZ207") => (
            400,
            "invalidArguments",
            "Correct the request fields and retry.",
        ),
        Some("BZ208") => (
            409,
            "conflict",
            "Refresh current state, resolve the conflict, and retry.",
        ),
        _ => return env.database(),
    };
    let code = e.sqlstate.as_deref().unwrap_or_default();
    let mut response = env.problem(status, detail);
    let text = setjoin_http_wire::problem::Problem::new(status, detail)
        .kind(&format!(
            "https://setjoin.com/problems/reducer/{}",
            code.to_ascii_lowercase()
        ))
        .instance(env.instance_path)
        .remediation(remediation)
        .code(code)
        .retryable(false)
        .body();
    setjoin_http_wire::problem::set_body(&mut response, text);
    response
}

pub(super) async fn run(what: Action, mut r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    match what {
        Action::PeerList => match crate::federation::list(e.factory, e.admin).await {
            Ok(body) => {
                match federation::audit_list(
                    e.factory,
                    e.user,
                    e.admin,
                    &e.c.client_ip.to_string(),
                    e.operation,
                )
                .await
                {
                    CommandOutcome::Committed(()) => e.reply(body, 200),
                    CommandOutcome::RolledBack(_) => e.database(),
                    CommandOutcome::Unknown { operation } => e.unknown(operation),
                }
            }
            Err(_) => e.database(),
        },
        Action::PeerUpsert => {
            let Ok(peer) = super::json_body::<Peer>(&mut r, 1 << 20).await else {
                return e.problem(400, "invalid JSON");
            };
            let domain = peer.domain.trim_ascii().to_ascii_lowercase();
            if domain.is_empty() {
                return e.problem(400, "domain is required");
            }
            if peer.scope != "dm" && peer.scope != "room" {
                return e.problem(400, "scope must be dm or room");
            }
            if !e.local_domain.is_empty() && domain == e.local_domain {
                return e.problem(400, "cannot allow-list this server's own domain");
            }
            let mut anchor = peer.anchor;
            if anchor.trim().is_empty() {
                match federation::anchor(e.factory, e.admin, &domain).await {
                    Ok(Some(stored)) => anchor = stored,
                    Ok(None) => return e.problem(400, "anchor is required for a new peer"),
                    Err(_) => return e.database(),
                }
            }
            if !certificate_ok(&anchor) {
                return e.problem(400, "anchor must be a valid PEM-encoded X.509 certificate");
            }
            match federation::set(
                e.factory,
                e.admin,
                &domain,
                &anchor,
                &peer.scope,
                peer.enabled,
                e.operation,
            )
            .await
            {
                CommandOutcome::Committed(()) => e.no_content(),
                CommandOutcome::RolledBack(Rejection::Statement(f) | Rejection::Body(f)) => {
                    classified(&f, e)
                }
                CommandOutcome::RolledBack(_) => e.database(),
                CommandOutcome::Unknown { operation } => e.unknown(operation),
            }
        }
        _ => {
            let domain = setjoin_http_wire::query::segment(r.uri().path(), 5);
            let domain = domain.trim_ascii().to_ascii_lowercase();
            if domain.is_empty() {
                return e.problem(400, "invalid domain");
            }
            match federation::delete(e.factory, e.admin, &domain, e.operation).await {
                CommandOutcome::Committed(true) => e.no_content(),
                CommandOutcome::Committed(false) => e.problem(404, "peer not found"),
                CommandOutcome::RolledBack(Rejection::Statement(f) | Rejection::Body(f)) => {
                    classified(&f, e)
                }
                CommandOutcome::RolledBack(_) => e.database(),
                CommandOutcome::Unknown { operation } => e.unknown(operation),
            }
        }
    }
}
