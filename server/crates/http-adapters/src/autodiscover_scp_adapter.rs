//! Unmounted SCP lookup. POST Outlook POX or `{"email":"user@example.org"}`.
//! Both forms return `{"urls":[...]}` in attempt order. This adapter never
//! contacts the directory or an endpoint and never exports planner diagnostics.
#![forbid(unsafe_code)]

use crate::{Body, RequestContext};
use bytes::Bytes;
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::ids::MailboxId;
use setjoin_http_wire::{
    autodiscover,
    autodiscover_conformance::MAX_JSON_BYTES,
    autodiscover_scp_plan::{plan_scp_lookup, Lookup, Scp},
    input, json_text_line, response,
};

#[derive(Default)]
pub struct AutodiscoverScpAdapter {
    pub enabled: bool,
}

/// Current mailbox membership and site resolved by the host.
#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub mailbox: MailboxId,
    pub tenant_id: i64,
    pub email: &'a str,
    pub site: Option<&'a str>,
}

/// One tenant's complete directory tree, including unscoped bindings.
/// The allowlist must come from independent service configuration.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub tenant_id: i64,
    pub root: &'a str,
    pub allowed_hosts: &'a [&'a str],
    pub records: &'a [Scp<'a>],
}

impl AutodiscoverScpAdapter {
    /// Resolve the snapshot only from the verified principal, never Host,
    /// query parameters or the requested address. Supply the listener's
    /// validated request ID.
    pub async fn handle<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        resolve: impl FnOnce(&MailboxPrincipal) -> Option<(Scope<'a>, Snapshot<'a>)>,
    ) -> Response<Body> {
        let result = match principal {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(principal) => {
                authenticated(
                    request,
                    || principal.require_read().ok().map(|read| read.mailbox()),
                    || resolve(principal),
                )
                .await
            }
        };
        reply(result, ctx, request_id)
    }
}

fn reply(result: Result<String, StatusCode>, ctx: &RequestContext, id: &str) -> Response<Body> {
    let scheme = ctx.identity.proto;
    let status = match result {
        Ok(json) => return response::json_response(json, StatusCode::OK, scheme, id),
        Err(status) => status,
    };
    let mut reply = response::empty_response(status, scheme, id);
    if status == StatusCode::UNAUTHORIZED {
        reply.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        reply
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
    }
    reply
}

enum Format {
    Pox,
    Json,
}

fn request_format(headers: &HeaderMap) -> Option<Format> {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let value = values.next()?;
    if values.next().is_some() || value.len() > 128 {
        return None;
    }
    let mut parts = value.to_str().ok()?.split(';').map(str::trim_ascii);
    let mime = parts.next()?;
    if let Some(param) = parts.next() {
        if parts.next().is_some()
            || !(param.eq_ignore_ascii_case("charset=utf-8")
                || param.eq_ignore_ascii_case("charset=\"utf-8\""))
        {
            return None;
        }
    }
    if mime.eq_ignore_ascii_case("text/xml") || mime.eq_ignore_ascii_case("application/xml") {
        Some(Format::Pox)
    } else if mime.eq_ignore_ascii_case("application/json") {
        Some(Format::Json)
    } else {
        None
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Address {
    email: String,
}

#[derive(Serialize)]
struct Ranked {
    urls: Vec<String>,
}

async fn authenticated<'a>(
    mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    authorize: impl FnOnce() -> Option<MailboxId>,
    resolve: impl FnOnce() -> Option<(Scope<'a>, Snapshot<'a>)>,
) -> Result<String, StatusCode> {
    if request.headers().contains_key(header::CONTENT_ENCODING) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let mailbox = authorize().ok_or(StatusCode::FORBIDDEN)?;
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let format = request_format(request.headers()).ok_or(StatusCode::UNSUPPORTED_MEDIA_TYPE)?;
    let limit = match format {
        Format::Pox => autodiscover::MAX_BODY_BYTES,
        Format::Json => MAX_JSON_BYTES,
    };
    let bytes = input::read_body(&mut request, limit)
        .await
        .map_err(|code| match code {
            413 => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        })?;
    let email = match format {
        Format::Pox => {
            autodiscover::parse_pox_request(&bytes)
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .email
        }
        Format::Json => {
            let input::Object(address) = input::parse_json::<input::Object<Address>>(&bytes)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            address.email
        }
    };
    let (user, host) = email.split_once('@').ok_or(StatusCode::BAD_REQUEST)?;
    if email.len() > 254
        || user.len() > 64
        || user.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || input::domain(host).is_err()
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let (scope, snapshot) = resolve().ok_or(StatusCode::NOT_FOUND)?;
    if mailbox != scope.mailbox
        || scope.tenant_id <= 0
        || scope.tenant_id != snapshot.tenant_id
        || scope.email.len() != email.len()
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let (local, domain) = scope.email.split_once('@').ok_or(StatusCode::NOT_FOUND)?;
    if user != local || !host.eq_ignore_ascii_case(domain) {
        return Err(StatusCode::NOT_FOUND);
    }
    rank(domain, scope.site, snapshot)
}

fn rank(domain: &str, site: Option<&str>, snapshot: Snapshot<'_>) -> Result<String, StatusCode> {
    let lookup = Lookup {
        root: snapshot.root,
        domain,
        site,
        allowed_hosts: snapshot.allowed_hosts,
    };
    // The planner bounds both the number and length of canonical URLs and
    // validates even excluded branches before publishing any attempts.
    let plan =
        plan_scp_lookup(&lookup, snapshot.records).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if plan.attempts.is_empty() {
        return Err(StatusCode::NOT_FOUND);
    }
    let urls = plan
        .attempts
        .into_iter()
        .map(|attempt| attempt.url)
        .collect();
    serde_json::to_string(&Ranked { urls })
        .map(json_text_line)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::Frame;
    use serde_json::{json, Value};

    const JSON: &str = r#"{"email":"Sam@EXAMPLE.ORG"}"#;
    const POX: &str = "<Autodiscover><Request><EMailAddress>Sam@example.org</EMailAddress>\
        <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\
        </AcceptableResponseSchema></Request></Autodiscover>";
    const WEST: &str = "https://w.example.org/autodiscover/autodiscover.xml";
    const EAST: &str = "https://e.example.org/autodiscover/autodiscover.xml";
    const ANY: &str = "https://a.example.org/autodiscover/autodiscover.svc";
    const EXCLUDED: &str = "https://x.example.org/autodiscover/autodiscover.xml";

    const fn binding(endpoint: &'static str, keywords: &'static [&'static str]) -> Scp<'static> {
        Scp {
            directory: "Forest",
            keywords,
            endpoint: Some(endpoint),
        }
    }

    const SNAPSHOT: Snapshot<'static> = Snapshot {
        tenant_id: 7,
        root: "forest",
        allowed_hosts: &[
            "a.example.org",
            "w.example.org",
            "e.example.org",
            "x.example.org",
        ],
        records: &[
            binding(EAST, &["Site=East"]),
            binding(EXCLUDED, &["Domain=other.org", "Site=West"]),
            binding(ANY, &[]),
            binding(WEST, &["Domain=example.org", "Site=West"]),
        ],
    };

    fn scope() -> Scope<'static> {
        Scope {
            mailbox: MailboxId::new(12).unwrap(),
            tenant_id: 7,
            email: "Sam@example.org",
            site: Some("WEST"),
        }
    }

    fn readable() -> Option<MailboxId> {
        MailboxId::new(12).ok()
    }

    fn post(mime: &str, data: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request::post("/")
            .header(header::CONTENT_TYPE, mime)
            .body(Full::new(data.into()))
            .unwrap()
    }

    async fn refused(response: Response<Body>, status: u16) {
        assert_eq!(response.status().as_u16(), status);
        let headers = response.headers();
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers["x-request-id"], REQUEST_ID);
        assert_eq!(
            headers.contains_key(header::WWW_AUTHENTICATE),
            status == 401
        );
        assert!(!headers.contains_key(header::LOCATION));
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn default_off_then_authentication_before_any_input_or_lookup() {
        for (adapter, status) in [
            (AutodiscoverScpAdapter::default(), 404),
            (AutodiscoverScpAdapter { enabled: true }, 401),
        ] {
            let unread = futures_util::stream::poll_fn::<Result<Frame<Bytes>, ()>, _>(|_| {
                panic!("unexpected body read")
            });
            let request = Request::get("/?site=West")
                .header(header::CONTENT_ENCODING, "gzip")
                .body(StreamBody::new(unread))
                .unwrap();
            let response = adapter
                .handle(request, None, &context(), REQUEST_ID, |_| {
                    panic!("unexpected directory lookup")
                })
                .await;
            refused(response, status).await;
        }
    }

    async fn reject_input(
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        status: u16,
    ) {
        let result =
            authenticated(request, readable, || panic!("unexpected directory lookup")).await;
        let response = reply(result, &context(), REQUEST_ID);
        if status == 405 {
            assert_eq!(response.headers()[header::ALLOW], "POST");
        }
        refused(response, status).await;
    }

    #[tokio::test]
    async fn encoding_precedes_method_and_requires_one_supported_content_type() {
        for encoding in ["gzip", "identity", ""] {
            let mut request = post("application/json", JSON);
            request
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
            reject_input(request, 415).await;
        }
        for (encoding, expected) in [(true, 415), (false, 403)] {
            let mut request = Request::new(Full::new(Bytes::new()));
            if encoding {
                request
                    .headers_mut()
                    .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            }
            let result =
                authenticated(request, || None, || panic!("unexpected directory lookup")).await;
            refused(reply(result, &context(), REQUEST_ID), expected).await;
        }
        reject_input(Request::new(Full::new(Bytes::new())), 405).await;
        for types in [
            vec![],
            vec!["text/plain"],
            vec!["text/xml; charset=utf-16"],
            vec!["application/json; charset=utf-8; charset=utf-8"],
            vec!["text/xml", "application/json"],
        ] {
            let mut request = Request::post("/").body(Full::new(Bytes::new())).unwrap();
            for mime in types {
                request
                    .headers_mut()
                    .append(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            }
            reject_input(request, 415).await;
        }
    }

    #[tokio::test]
    async fn rejects_incomplete_ambiguous_or_caller_scoped_documents() {
        for body in [
            r#"["Sam@example.org"]"#,
            r#"{"email":"Sam@example.org","em\u0061il":"Sam@example.org"}"#,
            r#"{"email":"Sam@example.org","site":"East"}"#,
            r#"{"email":"Sam@example.org","tenant_id":7}"#,
            r#"{"email":"Sam@example.org","allowed_hosts":[]}"#,
            r#"{"email":"Sam@example.org"}{}"#,
            r#"{"email":"Sam..x@example.org"}"#,
            r#"{"email":"Sam@example.org@other.org"}"#,
            POX,
        ] {
            reject_input(post("application/json", body), 400).await;
        }
        for body in [
            format!("<!DOCTYPE x>{POX}"),
            format!("{POX}{POX}"),
            POX.replace("2006a", "2006b"),
            JSON.to_owned(),
        ] {
            reject_input(post("text/xml", body), 400).await;
        }
    }

    #[tokio::test]
    async fn caps_complete_documents_across_frames_and_fails_on_transport_errors() {
        for (mime, body, cap) in [
            ("text/xml", POX, autodiscover::MAX_BODY_BYTES),
            ("application/json", JSON, MAX_JSON_BYTES),
        ] {
            let mut bytes = body.as_bytes().to_vec();
            bytes.resize(cap, b' ');
            let exact = Bytes::from(bytes);
            let request = post(mime, exact.clone());
            let result = authenticated(request, readable, || Some((scope(), SNAPSHOT))).await;
            assert!(result.is_ok());
            for (last, status) in [
                (Ok(Frame::data(Bytes::from_static(b" "))), 413),
                (Err("transport failure"), 400),
            ] {
                let frames = futures_util::stream::iter([Ok(Frame::data(exact.clone())), last]);
                let request = Request::post("/")
                    .header(header::CONTENT_TYPE, mime)
                    .body(StreamBody::new(frames))
                    .unwrap();
                reject_input(request, status).await;
            }
        }
    }

    #[tokio::test]
    async fn both_formats_return_only_tenant_urls_in_verified_site_order() {
        for (mime, body, site, expected) in [
            (
                "Application/XML; charset=\"UTF-8\"",
                POX,
                "West",
                [WEST, ANY, EAST],
            ),
            (
                "application/json; charset=utf-8",
                JSON,
                "East",
                [EAST, ANY, WEST],
            ),
        ] {
            let mut request = post(mime, body);
            *request.uri_mut() = "/?tenant=99&site=Other".parse().unwrap();
            request
                .headers_mut()
                .insert(header::HOST, HeaderValue::from_static("other.org"));
            let current = Scope {
                site: Some(site),
                ..scope()
            };
            let result = authenticated(request, readable, || Some((current, SNAPSHOT))).await;
            let response = reply(result, &context(), REQUEST_ID);
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap(),
                json!({"urls": expected})
            );
        }
    }

    #[tokio::test]
    async fn denies_scope_mismatches_and_never_publishes_partial_plans() {
        let invalid = [
            binding(WEST, &[]),
            binding(
                "https://unknown.example.org/autodiscover/autodiscover.xml",
                &["Domain=other.org"],
            ),
        ];
        let excluded = [binding(EXCLUDED, &["Domain=other.org"])];
        for (current, snapshot, status) in [
            (
                Scope {
                    mailbox: MailboxId::new(13).unwrap(),
                    ..scope()
                },
                SNAPSHOT,
                404,
            ),
            (
                Scope {
                    email: "sam@example.org",
                    ..scope()
                },
                SNAPSHOT,
                404,
            ),
            (
                Scope {
                    email: "Sam@other.org",
                    ..scope()
                },
                SNAPSHOT,
                404,
            ),
            (
                scope(),
                Snapshot {
                    tenant_id: 8,
                    ..SNAPSHOT
                },
                404,
            ),
            (
                Scope {
                    tenant_id: 0,
                    ..scope()
                },
                Snapshot {
                    tenant_id: 0,
                    ..SNAPSHOT
                },
                404,
            ),
            (
                scope(),
                Snapshot {
                    records: &excluded,
                    ..SNAPSHOT
                },
                404,
            ),
            (
                scope(),
                Snapshot {
                    records: &invalid,
                    ..SNAPSHOT
                },
                503,
            ),
            (
                Scope {
                    site: Some(""),
                    ..scope()
                },
                SNAPSHOT,
                503,
            ),
        ] {
            let result = authenticated(post("application/json", JSON), readable, || {
                Some((current, snapshot))
            })
            .await;
            refused(reply(result, &context(), REQUEST_ID), status).await;
        }
    }
}
