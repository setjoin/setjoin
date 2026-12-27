//! Unmounted SRV discovery. POST Outlook POX or `{"email":"user@example.org"}`
//! for `{"urls":[...]}` in attempt order. No live DNS, redirects or connections.
//! Clients must revalidate and pin public addresses before connecting.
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
    autodiscover_srv_lookup::{SrvLookup, SrvRecord},
    input, json_text_line, response,
};
use std::net::IpAddr;

#[derive(Default)]
pub struct AutodiscoverSrvAdapter {
    pub enabled: bool,
}

/// Current mailbox membership resolved by the host.
#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub mailbox: MailboxId,
    pub tenant_id: i64,
    pub email: &'a str,
}

/// Complete SRV and A/AAAA answers for the verified mailbox domain.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub tenant_id: i64,
    pub records: &'a [SrvRecord<'a>],
    /// Supply an empty slice unless tenant configuration approves exact hosts.
    pub approved_targets: &'a [&'a str],
    /// Read the snapshot by canonical hostname. Return an empty slice on
    /// missing, incomplete or failed resolution, never a filtered subset.
    pub addresses: &'a (dyn Fn(&str) -> &'a [IpAddr] + Sync),
}

impl AutodiscoverSrvAdapter {
    /// Supply the listener's validated request ID. Select the scope and
    /// snapshot solely from the principal, independent of Host and user input.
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

async fn read_email(
    mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
) -> Result<String, StatusCode> {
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
    match format {
        Format::Pox => autodiscover::parse_pox_request(&bytes)
            .map(|pox| pox.email)
            .map_err(|_| StatusCode::BAD_REQUEST),
        Format::Json => input::parse_json::<input::Object<Address>>(&bytes)
            .map(|input::Object(address)| address.email)
            .map_err(|_| StatusCode::BAD_REQUEST),
    }
}

async fn authenticated<'a>(
    request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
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
    let email = read_email(request).await?;
    let (user, host) = email.split_once('@').ok_or(StatusCode::BAD_REQUEST)?;
    if email.len() > 254
        || user.len() > 64
        || user.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || host.ends_with('.')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let lookup = SrvLookup::new(host).map_err(|_| StatusCode::BAD_REQUEST)?;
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

    // Validate the entire bounded RRset, including every fallback, before
    // projecting only public HTTPS URLs. All DNS failures look the same.
    let endpoints = lookup
        .rank(
            snapshot.records,
            snapshot.approved_targets,
            snapshot.addresses,
        )
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let urls = endpoints.iter().map(|endpoint| endpoint.url()).collect();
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
    use setjoin_http_wire::autodiscover_srv_lookup::{
        MAX_ADDRESSES, MAX_APPROVED_TARGETS, MAX_RECORDS,
    };
    use std::net::Ipv4Addr;

    const JSON: &str = r#"{"email":"Sam@EXAMPLE.ORG"}"#;
    const POX: &str = "<Autodiscover><Request><EMailAddress>Sam@example.org</EMailAddress>\
        <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\
        </AcceptableResponseSchema></Request></Autodiscover>";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const MAIL: SrvRecord<'static> = SrvRecord {
        owner: "_autodiscover._tcp.example.org.",
        priority: 1,
        weight: 3,
        port: 443,
        target: "Mail.Example.org.",
    };
    const BACKUP: SrvRecord<'static> = SrvRecord {
        target: "secondary.example.org",
        priority: 2,
        ..MAIL
    };
    const SNAPSHOT: Snapshot<'static> = Snapshot {
        tenant_id: 7,
        records: &[BACKUP, MAIL],
        approved_targets: &[],
        addresses: &|_| &[PUBLIC],
    };

    fn scope() -> Scope<'static> {
        Scope {
            mailbox: MailboxId::new(12).unwrap(),
            tenant_id: 7,
            email: "Sam@example.org",
        }
    }

    fn readable() -> Option<MailboxId> {
        Some(scope().mailbox)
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
        if status == 405 {
            assert_eq!(headers[header::ALLOW], "POST");
        }
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    async fn reject_input(
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        status: u16,
    ) {
        let result =
            authenticated(request, readable, || panic!("unexpected snapshot lookup")).await;
        refused(reply(result, &context(), REQUEST_ID), status).await;
    }

    #[tokio::test]
    async fn disabled_then_unauthenticated_then_unsupported_encoding_without_body_reads() {
        for (adapter, status) in [
            (AutodiscoverSrvAdapter::default(), 404),
            (AutodiscoverSrvAdapter { enabled: true }, 401),
        ] {
            let unread = futures_util::stream::poll_fn::<Result<Frame<Bytes>, ()>, _>(|_| {
                panic!("unexpected body read")
            });
            let request = Request::get("/")
                .header(header::CONTENT_ENCODING, "gzip")
                .body(StreamBody::new(unread))
                .unwrap();
            let response = adapter
                .handle(request, None, &context(), REQUEST_ID, |_| {
                    panic!("unexpected lookup")
                })
                .await;
            refused(response, status).await;
        }
        for encoding in ["gzip", "identity", ""] {
            let unread = futures_util::stream::poll_fn::<Result<Frame<Bytes>, ()>, _>(|_| {
                panic!("unexpected body read")
            });
            let request = Request::get("/")
                .header(header::CONTENT_ENCODING, encoding)
                .body(StreamBody::new(unread))
                .unwrap();
            let result = authenticated(request, || None, || panic!("unexpected lookup")).await;
            refused(reply(result, &context(), REQUEST_ID), 415).await;
        }
    }

    #[tokio::test]
    async fn requires_read_access_post_and_one_supported_content_type() {
        let result = authenticated(
            post("application/json", JSON),
            || None,
            || panic!("unexpected lookup"),
        )
        .await;
        refused(reply(result, &context(), REQUEST_ID), 403).await;
        reject_input(Request::new(Full::new(Bytes::new())), 405).await;
        for types in [
            vec![],
            vec!["text/plain"],
            vec!["text/xml; charset=utf-16"],
            vec!["application/json; charset=utf-8; charset=utf-8"],
            vec!["application/json", "application/json"],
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
    async fn refuses_caller_supplied_dns_scope_and_invalid_documents() {
        for body in [
            r#"["Sam@example.org"]"#,
            r#"{"email":"Sam@example.org","em\u0061il":"Sam@example.org"}"#,
            r#"{"email":"Sam@example.org","records":[]}"#,
            r#"{"email":"Sam@example.org","approved_targets":["other.org"]}"#,
            r#"{"email":"Sam@example.org","tenant_id":7}"#,
            r#"{"email":"Sam@example.org"}{}"#,
            r#"{"email":"Sam..x@example.org"}"#,
            r#"{"email":"Sam@example.org@other.org"}"#,
            r#"{"email":"Sam@example.org."}"#,
            r#"{"email":"Sam@host.local"}"#,
        ] {
            reject_input(post("application/json", body), 400).await;
        }
        for body in [
            format!("<!DOCTYPE x>{POX}"),
            format!("{POX}{POX}"),
            JSON.to_owned(),
        ] {
            reject_input(post("text/xml", body), 400).await;
        }
    }

    #[tokio::test]
    async fn checks_complete_body_at_each_limit_and_rejects_late_transport_errors() {
        for (mime, body, limit) in [
            ("text/xml", POX, autodiscover::MAX_BODY_BYTES),
            ("application/json", JSON, MAX_JSON_BYTES),
        ] {
            let mut bytes = body.as_bytes().to_vec();
            bytes.resize(limit, b' ');
            let exact = Bytes::from(bytes);
            let result = authenticated(post(mime, exact.clone()), readable, || {
                Some((scope(), SNAPSHOT))
            })
            .await;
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
    async fn mailbox_and_tenant_must_match_before_address_lookup() {
        let missing = authenticated(post("application/json", JSON), readable, || None).await;
        refused(reply(missing, &context(), REQUEST_ID), 404).await;
        for current in [
            Scope {
                mailbox: MailboxId::new(13).unwrap(),
                ..scope()
            },
            Scope {
                email: "sam@example.org",
                ..scope()
            },
            Scope {
                email: "Sam@example.net",
                ..scope()
            },
            Scope {
                tenant_id: 8,
                ..scope()
            },
            Scope {
                tenant_id: 0,
                ..scope()
            },
        ] {
            let snapshot = Snapshot {
                tenant_id: if current.tenant_id == 0 { 0 } else { 7 },
                addresses: &|_| panic!("unexpected address lookup"),
                ..SNAPSHOT
            };
            let result = authenticated(post("application/json", JSON), readable, || {
                Some((current, snapshot))
            })
            .await;
            refused(reply(result, &context(), REQUEST_ID), 404).await;
        }
    }

    #[tokio::test]
    async fn both_formats_expose_only_deduplicated_ranked_https_urls() {
        let records = [
            BACKUP,
            MAIL,
            SrvRecord {
                target: "mail.example.org",
                weight: 1,
                ..MAIL
            },
            SrvRecord {
                target: "extra.example.net",
                weight: 2,
                ..MAIL
            },
        ];
        let snapshot = Snapshot {
            tenant_id: 7,
            records: &records,
            approved_targets: &["extra.example.net"],
            addresses: &|_| &[PUBLIC],
        };
        for (mime, body) in [
            ("Application/XML; charset=\"UTF-8\"", POX),
            ("application/json; charset=utf-8", JSON),
        ] {
            let mut request = post(mime, body);
            *request.uri_mut() = "/?domain=other.org".parse().unwrap();
            request
                .headers_mut()
                .insert(header::HOST, HeaderValue::from_static("other.org"));
            let result = authenticated(request, readable, || Some((scope(), snapshot))).await;
            let response = reply(result, &context(), REQUEST_ID);
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(response.headers()["x-request-id"], REQUEST_ID);
            assert!(!response.headers().contains_key(header::LOCATION));
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap(),
                json!({"urls": [
                    "https://mail.example.org/autodiscover/autodiscover.xml",
                    "https://extra.example.net/autodiscover/autodiscover.xml",
                    "https://secondary.example.org/autodiscover/autodiscover.xml"
                ]})
            );
        }
    }

    #[tokio::test]
    async fn bad_rrsets_fail_before_resolution_without_disclosing_why() {
        for bad in [
            SrvRecord {
                port: 8443,
                ..BACKUP
            },
            SrvRecord {
                owner: "_autodiscover._tcp.other.org",
                ..BACKUP
            },
            SrvRecord {
                target: "other.org",
                ..BACKUP
            },
            SrvRecord {
                target: ".",
                ..BACKUP
            },
        ] {
            let records = [MAIL, bad];
            let snapshot = Snapshot {
                records: &records,
                addresses: &|_| panic!("invalid RRset reached address lookup"),
                ..SNAPSHOT
            };
            let result = authenticated(post("application/json", JSON), readable, || {
                Some((scope(), snapshot))
            })
            .await;
            refused(reply(result, &context(), REQUEST_ID), 503).await;
        }
    }

    #[tokio::test]
    async fn missing_oversized_or_mixed_dns_answers_never_expose_partial_results() {
        for snapshot in [
            Snapshot {
                records: &[],
                ..SNAPSHOT
            },
            Snapshot {
                records: &[MAIL; MAX_RECORDS + 1],
                ..SNAPSHOT
            },
            Snapshot {
                approved_targets: &["example.net"; MAX_APPROVED_TARGETS + 1],
                ..SNAPSHOT
            },
            Snapshot {
                addresses: &|_| &[],
                ..SNAPSHOT
            },
            Snapshot {
                addresses: &|_| &[PUBLIC; MAX_ADDRESSES + 1],
                ..SNAPSHOT
            },
            Snapshot {
                addresses: &|name| match name {
                    "secondary.example.org" => &[PUBLIC, IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    _ => &[PUBLIC],
                },
                ..SNAPSHOT
            },
        ] {
            let result = authenticated(post("application/json", JSON), readable, || {
                Some((scope(), snapshot))
            })
            .await;
            refused(reply(result, &context(), REQUEST_ID), 503).await;
        }
    }
}
