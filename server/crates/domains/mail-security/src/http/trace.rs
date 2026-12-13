//! F06 slice `trace`: HTTP side of the admin trace list, CSV export, timeline
//! and user trace routes (#684).

use super::{chunked_json_response, segment, Action, Body, RequestContext};
use crate::received::{self, Identity};
use crate::trace as db;
use hyper::{Request, Response};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_authz::Authorized;
use setjoin_http_wire::input::time::timestamp;
use setjoin_http_wire::query::{parse_query, query_param, unescape_percent};
use setjoin_http_wire::response::status_problem;

pub const DEFAULT_JMAP_BASE: &str = "http://127.0.0.1/jmap/download";

pub fn jmap_base_from_listen_addr(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return DEFAULT_JMAP_BASE.to_owned();
    }
    let (has_http_scheme, authority) = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        if !scheme.eq_ignore_ascii_case("http") {
            return DEFAULT_JMAP_BASE.to_owned();
        }
        let rest = &trimmed[idx + 3..];
        (true, rest.split(['/', '?', '#']).next().unwrap_or(""))
    } else {
        if trimmed.contains(['/', '?', '#']) {
            return DEFAULT_JMAP_BASE.to_owned();
        }
        (false, trimmed)
    };
    if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
        return DEFAULT_JMAP_BASE.to_owned();
    }
    let candidate = if !has_http_scheme {
        if let Some(rest) = authority.strip_prefix(':') {
            format!("127.0.0.1:{rest}")
        } else if let Some(rest) = authority.strip_prefix("*:") {
            format!("127.0.0.1:{rest}")
        } else {
            authority.to_owned()
        }
    } else {
        authority.to_owned()
    };
    let Ok(parsed) = candidate.parse::<hyper::http::uri::Authority>() else {
        return DEFAULT_JMAP_BASE.to_owned();
    };
    let host = parsed.host();
    if host.is_empty() {
        return DEFAULT_JMAP_BASE.to_owned();
    }
    let port = match parsed.port_u16() {
        Some(0) | Some(443) => return DEFAULT_JMAP_BASE.to_owned(),
        Some(p) => p,
        None if has_http_scheme => 80,
        None => return DEFAULT_JMAP_BASE.to_owned(),
    };
    let target_host = match host {
        "0.0.0.0" | "[::]" => "127.0.0.1",
        other => other,
    };
    if port == 80 {
        format!("http://{target_host}/jmap/download")
    } else {
        format!("http://{target_host}:{port}/jmap/download")
    }
}

#[derive(Clone)]
pub struct TraceConfig {
    pub identity: Option<Identity>,
    pub jmap_base: String,
    client: Option<reqwest::Client>,
}

impl TraceConfig {
    pub fn from_env() -> Self {
        Self::from_env_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_env_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let host = get("HOSTNAME").filter(|v| !v.is_empty());
        let internal = match get("INTERNAL_DOMAINS") {
            Some(v) => v,
            None => host.clone().unwrap_or_else(|| "localhost".into()),
        };
        let listen = get("GATEWAY_LISTEN")
            .filter(|v| !v.trim().is_empty())
            .or_else(|| get("LISTEN_ADDR").filter(|v| !v.trim().is_empty()));
        let cfg = Self::new(Some(Identity::from_config(
            host.as_deref().unwrap_or("localhost"),
            &internal,
        )));
        match listen {
            Some(addr) => cfg.with_jmap_base(&jmap_base_from_listen_addr(&addr)),
            None => cfg,
        }
    }

    pub fn new(identity: Option<Identity>) -> Self {
        setjoin_tls::install_default_provider();
        Self {
            identity,
            jmap_base: DEFAULT_JMAP_BASE.to_owned(),
            client: reqwest::Client::builder().no_proxy().build().ok(),
        }
    }

    pub fn with_jmap_base(mut self, base: &str) -> Self {
        self.jmap_base = base.to_owned();
        self
    }
}

async fn fetch_header_bytes(config: &TraceConfig, r: &Request<Body>, url: &str) -> Option<Vec<u8>> {
    let client = config.client.as_ref()?;
    let mut request = client.get(url);
    for name in ["authorization", "cookie"] {
        if let Some(v) = r.headers().get(name).filter(|v| !v.is_empty()) {
            request = request.header(name, v.clone());
        }
    }
    let mut response = tokio::time::timeout(std::time::Duration::from_secs(30), request.send())
        .await
        .ok()?
        .ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let mut out: Vec<u8> = vec![];
    while out.len() < received::MAX_HEADER_BYTES {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(30), response.chunk())
            .await
            .ok()?;
        match chunk {
            Ok(Some(bytes)) => out.extend_from_slice(&bytes),
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    out.truncate(received::MAX_HEADER_BYTES);
    Some(out)
}

fn filters(r: &Request<Body>) -> Option<db::Filters> {
    let (fields, malformed) = parse_query(r.uri().query());
    if malformed {
        return None;
    }
    let get = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let text = |name| get(name).unwrap_or_default().to_owned();
    Some(db::Filters {
        from: text("from"),
        to: text("to"),
        subject: text("subject"),
        event: text("event"),
        status: text("status"),
        date_from: get("dateFrom").map(timestamp).transpose().ok()?,
        date_to: get("dateTo").map(timestamp).transpose().ok()?,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn handle(
    what: Action,
    r: Request<Body>,
    c: &RequestContext<'_>,
    id: &str,
    factory: &TxFactory,
    auth: &Authorized,
    client_ip: &str,
    admin: Option<&AdminPermissionProof>,
    config: &TraceConfig,
) -> Response<Body> {
    let head = r.method() == hyper::Method::HEAD;
    let reply = |body: String, status: u16| chunked_json_response(body, status, head, c.scheme, id);
    let db_error = || status_problem(500, "database error", c.scheme, id);
    let path = r.uri().path().to_owned();
    match what {
        Action::TraceList => {
            let Some(admin) = admin else {
                return status_problem(403, "Forbidden", c.scheme, id);
            };
            let Some(f) = filters(&r) else {
                return status_problem(400, "invalid filter", c.scheme, id);
            };
            let get = |name: &str| query_param(r.uri().query(), name).unwrap_or_default();
            let (limit, offset) = db::page(&get("limit"), &get("offset"));
            match db::admin_list(factory, admin, &f, limit, offset).await {
                Ok(body) => reply(body, 200),
                Err(_) => db_error(),
            }
        }
        Action::TraceExport => {
            let Some(admin) = admin else {
                return status_problem(403, "Forbidden", c.scheme, id);
            };
            let result = match filters(&r) {
                Some(f) => db::admin_export(factory, admin, &f).await,
                None => return status_problem(400, "invalid filter", c.scheme, id),
            };
            match result {
                Ok(body) => {
                    let mut response = reply(body, 200);
                    let headers = response.headers_mut();
                    headers.insert(
                        "content-type",
                        hyper::header::HeaderValue::from_static("text/csv"),
                    );
                    headers.insert(
                        "content-disposition",
                        hyper::header::HeaderValue::from_static(
                            "attachment; filename=\"message-trace.csv\"",
                        ),
                    );
                    response
                }
                Err(_) => db_error(),
            }
        }
        Action::TraceTimeline => {
            let Some(admin) = admin else {
                return status_problem(403, "Forbidden", c.scheme, id);
            };
            let raw = unescape_percent(path.split('/').nth(4).unwrap_or(""));
            if std::str::from_utf8(&raw).is_err() {
                return status_problem(400, "invalid message ID", c.scheme, id);
            }
            let message_id = segment(&path, 4);
            match db::timeline(factory, admin, &message_id).await {
                Ok(body) => reply(body, 200),
                Err(_) => db_error(),
            }
        }
        Action::MessageTrace => {
            let Some(identity) = config.identity.as_ref() else {
                return status_problem(503, "service unavailable", c.scheme, id);
            };
            let Ok(email_id) = segment(&path, 3).parse::<i64>() else {
                return status_problem(400, "invalid email ID", c.scheme, id);
            };
            let Ok(mb) = factory
                .mint_primary_mailbox_from_authorized(auth, client_ip)
                .await
            else {
                return db_error();
            };
            let Ok(cap) = mb.require_read() else {
                return status_problem(403, "Forbidden", c.scheme, id);
            };
            let om = match db::owned(factory, &cap, email_id).await {
                Ok(Some(om)) => om,
                Ok(None) => return status_problem(404, "email not found", c.scheme, id),
                Err(_) => return db_error(),
            };
            match db::is_sent(factory, &cap, &om).await {
                Ok(true) => {
                    return match db::outbound(factory, &cap, &om, &config.jmap_base).await {
                        Ok(body) => reply(body, 200),
                        Err(_) => db_error(),
                    }
                }
                Ok(false) => {}
                Err(_) => return db_error(),
            }
            let url = db::download_url(&config.jmap_base, &om);
            match fetch_header_bytes(config, &r, &url).await {
                Some(raw) => reply(
                    received::parse_trace(&raw, identity).unwrap_or_else(received::empty_trace),
                    200,
                ),
                None => reply(received::empty_trace(), 200),
            }
        }
        _ => unreachable!("only trace actions are dispatched here"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jmap_base_derives_from_listen_addr_with_clean_fallback() {
        assert_eq!(jmap_base_from_listen_addr(":80"), DEFAULT_JMAP_BASE);
        assert_eq!(jmap_base_from_listen_addr("0.0.0.0:80"), DEFAULT_JMAP_BASE);
        assert_eq!(jmap_base_from_listen_addr("[::]:80"), DEFAULT_JMAP_BASE);
        assert_eq!(
            jmap_base_from_listen_addr("127.0.0.1:80"),
            DEFAULT_JMAP_BASE
        );
        assert_eq!(
            jmap_base_from_listen_addr(":8080"),
            "http://127.0.0.1:8080/jmap/download"
        );
        assert_eq!(
            jmap_base_from_listen_addr("0.0.0.0:8090"),
            "http://127.0.0.1:8090/jmap/download"
        );
        assert_eq!(
            jmap_base_from_listen_addr("[::]:8090"),
            "http://127.0.0.1:8090/jmap/download"
        );
        assert_eq!(
            jmap_base_from_listen_addr("127.0.0.1:8090"),
            "http://127.0.0.1:8090/jmap/download"
        );
        assert_eq!(
            jmap_base_from_listen_addr("[::1]:8090"),
            "http://[::1]:8090/jmap/download"
        );
        assert_eq!(
            jmap_base_from_listen_addr("[::1]:80"),
            "http://[::1]/jmap/download"
        );
        assert_eq!(
            jmap_base_from_listen_addr("localhost:3000"),
            "http://localhost:3000/jmap/download"
        );
        assert_eq!(
            jmap_base_from_listen_addr("http://127.0.0.1"),
            DEFAULT_JMAP_BASE
        );
        assert_eq!(
            jmap_base_from_listen_addr("http://127.0.0.1:8090"),
            "http://127.0.0.1:8090/jmap/download"
        );
        assert_eq!(
            jmap_base_from_listen_addr("https://127.0.0.1:8443"),
            DEFAULT_JMAP_BASE
        );
        assert_eq!(jmap_base_from_listen_addr(":443"), DEFAULT_JMAP_BASE);
        assert_eq!(
            jmap_base_from_listen_addr("bad host:8080"),
            DEFAULT_JMAP_BASE
        );
        assert_eq!(
            jmap_base_from_listen_addr("user@127.0.0.1:8080"),
            DEFAULT_JMAP_BASE
        );
        assert_eq!(jmap_base_from_listen_addr(""), DEFAULT_JMAP_BASE);
        assert_eq!(jmap_base_from_listen_addr(":0"), DEFAULT_JMAP_BASE);
        assert_eq!(jmap_base_from_listen_addr("127.0.0.1:"), DEFAULT_JMAP_BASE);
        assert_eq!(jmap_base_from_listen_addr("not-an-addr"), DEFAULT_JMAP_BASE);

        let tls_env = TraceConfig::from_env_lookup(|k| match k {
            "LISTEN_ADDR" => Some(":443".into()),
            _ => None,
        });
        assert_eq!(tls_env.jmap_base, DEFAULT_JMAP_BASE);
    }
}
