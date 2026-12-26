//! Unmounted OAB v4 manifest verification. A successful POST validates only
//! the manifest. Downloads still require their own size and digest checks.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use setjoin_http_wire::{
    input::read_body,
    oab_binpatch::{Error as ManifestError, Scope},
    oab_manifest_verifier::{verify_manifest, Error, MAX_MANIFEST_BYTES},
    response::Body,
};
use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct OabManifestAdapter {
    pub enabled: bool,
}

/// The host supplies both values from the same trusted publication. The
/// digest covers the exact oab.xml bytes, independently of file SHAs in XML.
pub struct Publication {
    pub scope: Scope,
    pub sha256: [u8; 32],
}

impl OabManifestAdapter {
    /// Resolve the caller's live tenant and address book policy from verified
    /// credentials. Never infer either scope or the digest from the request.
    pub async fn handle(
        &self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        authorized: Option<Scope>,
        publication: &Publication,
    ) -> Response<Body> {
        if !self.enabled {
            return response(StatusCode::NOT_FOUND);
        }
        let Some(scope) = authorized else {
            return response(StatusCode::UNAUTHORIZED);
        };
        if request.method() != Method::POST {
            return response(StatusCode::METHOD_NOT_ALLOWED);
        }
        if !xml_content_type(request.headers()) {
            return response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        if scope.tenant_id <= 0 || scope.abp_id <= 0 || scope != publication.scope {
            return response(StatusCode::FORBIDDEN);
        }
        let xml = match read_body(&mut request, MAX_MANIFEST_BYTES).await {
            Ok(xml) => xml,
            Err(413) => return response(StatusCode::PAYLOAD_TOO_LARGE),
            Err(_) => return response(StatusCode::BAD_REQUEST),
        };
        let digest: [u8; 32] = Sha256::digest(&xml).into();
        if digest != publication.sha256 {
            return response(StatusCode::BAD_REQUEST);
        }
        response(match verify_manifest(&xml, publication.scope, scope) {
            Ok(_) => StatusCode::NO_CONTENT,
            Err(Error::InvalidManifest(ManifestError::WrongScope)) => StatusCode::FORBIDDEN,
            Err(Error::InvalidManifest(
                ManifestError::LimitExceeded | ManifestError::ExpansionLimit,
            )) => StatusCode::PAYLOAD_TOO_LARGE,
            Err(_) => StatusCode::BAD_REQUEST,
        })
    }
}

fn xml_content_type(headers: &HeaderMap) -> bool {
    if headers.contains_key(CONTENT_ENCODING) {
        return false;
    }
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let Some(value) = values.next().filter(|v| v.len() <= 64) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim_ascii);
    values.next().is_none()
        && parts.next().is_some_and(|media| {
            media.eq_ignore_ascii_case("application/xml") || media.eq_ignore_ascii_case("text/xml")
        })
        && parts.next().is_none_or(|param| {
            param.eq_ignore_ascii_case("charset=utf-8")
                || param.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        && parts.next().is_none()
}

fn response(status: StatusCode) -> Response<Body> {
    let mut reply = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(ALLOW, HeaderValue::from_static("POST"));
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{Full, StreamBody};
    use hyper::body::{Body as _, Frame};
    use std::cell::Cell;

    const ON: OabManifestAdapter = OabManifestAdapter { enabled: true };
    const SCOPE: Scope = Scope {
        tenant_id: 12,
        abp_id: 7,
    };
    const XML: &str = r#"<OAB><OAL id="team" dn="/o=Team" name="Team">
        <Full seq="3" ver="32" size="100" uncompressedsize="16"
            SHA="a54cbcfe9efb7832aa9bf78378951e1d6feae890ba1f14cf7502bcfd691b1545">full.lzx</Full>
        <Diff seq="3" ver="32" size="48" uncompressedsize="16"
            SHA="a54cbcfe9efb7832aa9bf78378951e1d6feae890ba1f14cf7502bcfd691b1545">3.binpatch</Diff>
        </OAL></OAB>"#;

    fn publication(xml: &[u8]) -> Publication {
        Publication {
            scope: SCOPE,
            sha256: Sha256::digest(xml).into(),
        }
    }

    fn post<B>(body: B) -> Request<B> {
        Request::post("/")
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(body)
            .unwrap()
    }

    fn check(reply: Response<Body>, status: StatusCode) {
        assert_eq!(reply.status(), status);
        assert!(reply.body().is_end_stream());
        let headers = reply.headers();
        assert_eq!(headers[CACHE_CONTROL], "private, no-store");
        assert_eq!(
            headers.contains_key(WWW_AUTHENTICATE),
            status == StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            headers.contains_key(ALLOW),
            status == StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[tokio::test]
    async fn admission_precedes_body_and_never_trusts_request_scope() {
        let published = publication(XML.as_bytes());
        let polled = Cell::new(false);
        let request = || {
            let body = Full::new(Bytes::from_static(XML.as_bytes())).map_frame(|frame| {
                polled.set(true);
                frame
            });
            Request::post("/OAB/12/7/oab.xml?tenant_id=12&abp_id=7")
                .header("x-tenant-id", "12")
                .header("x-abp-id", "7")
                .body(body)
                .unwrap()
        };
        check(
            OabManifestAdapter::default()
                .handle(request(), None, &published)
                .await,
            StatusCode::NOT_FOUND,
        );
        check(
            ON.handle(request(), None, &published).await,
            StatusCode::UNAUTHORIZED,
        );
        let foreign = Scope { abp_id: 8, ..SCOPE };
        check(
            ON.handle(request(), Some(foreign), &published).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        );
        let xml_request = || {
            let mut req = request();
            req.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
            req
        };
        check(
            OabManifestAdapter::default()
                .handle(xml_request(), Some(SCOPE), &published)
                .await,
            StatusCode::NOT_FOUND,
        );
        for mut get in [request(), xml_request()] {
            *get.method_mut() = Method::GET;
            let reply = ON.handle(get, Some(SCOPE), &published).await;
            assert_eq!(reply.headers()[ALLOW], "POST");
            check(reply, StatusCode::METHOD_NOT_ALLOWED);
        }
        let no_policy = Scope { abp_id: 0, ..SCOPE };
        let invalid_tenant = Scope {
            tenant_id: -1,
            ..SCOPE
        };
        let other_tenant = Scope {
            tenant_id: 13,
            ..SCOPE
        };
        for (caller, owner) in [
            (foreign, SCOPE),
            (SCOPE, other_tenant),
            (no_policy, no_policy),
            (invalid_tenant, invalid_tenant),
        ] {
            let book = Publication {
                scope: owner,
                ..published
            };
            check(
                ON.handle(xml_request(), Some(caller), &book).await,
                StatusCode::FORBIDDEN,
            );
        }
        assert!(!polled.get());
    }

    #[tokio::test]
    async fn rejects_ambiguous_or_encoded_xml() {
        let published = publication(XML.as_bytes());
        for value in [
            "application/json",
            "application/xmlx",
            "text/xml, application/xml",
            "application/xml; charset=utf-16",
            "text/xml; charset=utf-8; charset=utf-8",
        ] {
            let req = Request::post("/")
                .header(CONTENT_TYPE, value)
                .body(Empty::<Bytes>::new())
                .unwrap();
            check(
                ON.handle(req, Some(SCOPE), &published).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            );
        }
        for (name, value) in [
            (CONTENT_TYPE, "application/xml"),
            (CONTENT_ENCODING, "gzip"),
        ] {
            let mut req = post(Empty::<Bytes>::new());
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            check(
                ON.handle(req, Some(SCOPE), &published).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            );
        }
    }

    #[tokio::test]
    async fn requires_both_exact_publication_and_valid_manifest() {
        let published = publication(XML.as_bytes());
        let req = Request::post("/")
            .header(CONTENT_TYPE, "Text/XML; Charset=\"UTF-8\"")
            .body(Full::new(Bytes::from_static(XML.as_bytes())))
            .unwrap();
        check(
            ON.handle(req, Some(SCOPE), &published).await,
            StatusCode::NO_CONTENT,
        );
        let other = post(Full::new(Bytes::from(XML.replace("Team", "Other"))));
        check(
            ON.handle(other, Some(SCOPE), &published).await,
            StatusCode::BAD_REQUEST,
        );
        for xml in [
            String::new(),
            format!("<!DOCTYPE OAB>{XML}"),
            format!("{XML}<extra/>"),
            XML.replace("full.lzx", "../full.lzx"),
            XML.replace("Diff seq=\"3\"", "Diff seq=\"2\""),
        ] {
            let book = publication(xml.as_bytes());
            let req = post(Full::new(Bytes::from(xml)));
            check(
                ON.handle(req, Some(SCOPE), &book).await,
                StatusCode::BAD_REQUEST,
            );
        }
    }

    #[tokio::test]
    async fn maps_declared_expansion_and_file_limits_to_413() {
        for xml in [
            XML.replace("uncompressedsize=\"16\"", "uncompressedsize=\"10001\""),
            XML.replace("size=\"100\"", "size=\"4294967295\""),
        ] {
            let book = publication(xml.as_bytes());
            let req = post(Full::new(Bytes::from(xml)));
            check(
                ON.handle(req, Some(SCOPE), &book).await,
                StatusCode::PAYLOAD_TOO_LARGE,
            );
        }
    }

    #[tokio::test]
    async fn enforces_the_limit_across_frames_and_requires_a_complete_read() {
        let mut exact = XML.as_bytes().to_vec();
        exact.resize(MAX_MANIFEST_BYTES, b' ');
        let published = publication(&exact);
        let bytes = Bytes::from(exact);
        let req = post(Full::new(bytes.clone()));
        check(
            ON.handle(req, Some(SCOPE), &published).await,
            StatusCode::NO_CONTENT,
        );
        for (last, status) in [
            (
                Ok(Frame::data(Bytes::from_static(b" "))),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (Err("transport failure"), StatusCode::BAD_REQUEST),
        ] {
            let frames = futures_util::stream::iter([Ok(Frame::data(bytes.clone())), last]);
            let req = post(StreamBody::new(frames));
            check(ON.handle(req, Some(SCOPE), &published).await, status);
        }
    }
}
