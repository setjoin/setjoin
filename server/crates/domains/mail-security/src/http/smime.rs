//! F06 slice `smime`: HTTP side of the admin S/MIME trust-anchor routes and
//! the user client-certificate status (#684).

use super::{chunked_json_response, segment, unknown_outcome, Action, Body, RequestContext};
use crate::smime as db;
use hyper::{Method, Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_http_wire::response::status_problem;
use setjoin_pg::CommandOutcome;

pub fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    match path {
        "/api/admin/smime/trust-anchors" if reads => Some(Action::SmimeList),
        "/api/admin/smime/trust-anchors" if *method == Method::POST => Some(Action::SmimeImport),
        "/api/user/cert-status" if reads => Some(Action::CertStatus),
        _ => {
            let id = path.strip_prefix("/api/admin/smime/trust-anchors/")?;
            (*method == Method::DELETE && !id.is_empty() && !id.contains('/'))
                .then_some(Action::SmimeDelete)
        }
    }
}

pub fn bad_query(raw: &str) -> bool {
    if raw.contains(';') {
        return true;
    }
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_hexdigit);
            if !(hex(i + 1) && hex(i + 2)) {
                return true;
            }
            i += 2;
        }
        i += 1;
    }
    false
}

struct Form {
    label: Option<String>,
    cert: Option<Vec<u8>>,
}

async fn parse_form(r: &mut Request<Body>) -> Result<Form, ()> {
    const CAP: usize = 1 << 20;
    let mut form = setjoin_http_wire::input::read_multipart(r, CAP).await?;
    let (mut label, mut cert) = (None, None);
    while let Some(field) = form.next_field().await.map_err(|_| ())? {
        let name = field.name().map(str::to_owned);
        let file = field.file_name().is_some_and(|n| !n.is_empty());
        let data = field.bytes().await.map_err(|_| ())?;
        match (name.as_deref(), file) {
            (Some("label"), false) => {
                let text = std::str::from_utf8(&data).map_err(|_| ())?;
                label.get_or_insert_with(|| text.to_owned());
            }
            (Some("cert"), true) if cert.is_none() => cert = Some(data.to_vec()),
            _ => {}
        }
    }
    if bad_query(r.uri().query().unwrap_or("")) {
        return Err(());
    }
    if label.is_none() {
        label = setjoin_http_wire::query::query_param(r.uri().query(), "label");
    }
    Ok(Form { label, cert })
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
) -> Response<Body> {
    let head = r.method() == Method::HEAD;
    let reply = |body: String| chunked_json_response(body, 200, head, c.scheme, id);
    match what {
        Action::CertStatus => reply(db::cert_status_body(
            r.extensions()
                .get::<setjoin_tls::PeerCertificate>()
                .map(|leaf| leaf.0.as_ref()),
        )),
        Action::SmimeList => {
            let Some(admin) = admin else {
                return status_problem(403, "Forbidden", c.scheme, id);
            };
            match db::list(factory, admin).await {
                Ok(body) => reply(body),
                Err(_) => status_problem(500, "database error", c.scheme, id),
            }
        }
        Action::SmimeImport => {
            let Some(admin) = admin else {
                return status_problem(403, "Forbidden", c.scheme, id);
            };
            let domain_scope = admin.enforced_domain_scope().unwrap_or(0);
            let Ok(form) = parse_form(&mut r).await else {
                return status_problem(400, "failed to parse form", c.scheme, id);
            };
            let label = form.label.unwrap_or_default().trim().to_owned();
            let label = if label.is_empty() {
                "imported".to_owned()
            } else {
                label
            };
            let Some(cert) = form.cert else {
                return status_problem(400, "missing cert file", c.scheme, id);
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            let certs = match db::validate_chain(&cert, now) {
                Ok(certs) => certs,
                Err(db::ChainError::Expired) => {
                    return status_problem(400, "certificate is already expired", c.scheme, id)
                }
                Err(db::ChainError::Invalid) => {
                    return status_problem(400, "not a valid PEM certificate", c.scheme, id)
                }
            };
            match db::import(factory, user, &label, &certs, domain_scope, operation).await {
                CommandOutcome::Committed(_) => reply(db::import_body(&certs[0].fingerprint)),
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "failed to store trust anchor", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        Action::SmimeDelete => {
            let Some(admin) = admin else {
                return status_problem(403, "Forbidden", c.scheme, id);
            };
            let domain_scope = admin.enforced_domain_scope().unwrap_or(0);
            let seg = segment(r.uri().path(), 5);
            let Ok(target) = seg.parse::<i64>() else {
                return status_problem(400, "invalid id", c.scheme, id);
            };
            match db::delete(factory, user, target, domain_scope, operation).await {
                CommandOutcome::Committed(true) => reply(db::ok_body()),
                CommandOutcome::Committed(false) => {
                    status_problem(404, "trust anchor not found", c.scheme, id)
                }
                CommandOutcome::RolledBack(_) => {
                    status_problem(500, "database error", c.scheme, id)
                }
                CommandOutcome::Unknown { operation } => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
            }
        }
        _ => unreachable!("only smime actions are dispatched here"),
    }
}
