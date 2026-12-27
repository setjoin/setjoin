//! Opt-in EWS SOAP 1.1 admission. The host supplies a verified mailbox
//! principal and the implementation of each admitted operation.
#![forbid(unsafe_code)]

use std::future::Future;

use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_http_wire::ews_soap::{self, Operation, SoapError};
use setjoin_http_wire::{input, response};

use crate::{Body, RequestContext};

#[derive(Default)]
pub struct EwsHandler {
    pub enabled: bool,
}

impl EwsHandler {
    /// Dispatch only the operation identified by the SOAP body. The caller
    /// must validate operation fields and authorize access to each target.
    pub async fn handle<'a, F>(
        &self,
        request: Request<Body>,
        principal: Option<&'a MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        dispatch: impl FnOnce(&'a MailboxPrincipal, Operation, Vec<u8>) -> F,
    ) -> Response<Body>
    where
        F: Future<Output = Response<Body>>,
    {
        if !self.enabled {
            return response::empty_response(StatusCode::NOT_FOUND, ctx.identity.proto, request_id);
        }
        let Some(principal) = principal else {
            let mut reply =
                response::empty_response(StatusCode::UNAUTHORIZED, ctx.identity.proto, request_id);
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
            return reply;
        };
        handle_authenticated(request, ctx, request_id, |operation, body| {
            dispatch(principal, operation, body)
        })
        .await
    }
}

fn soap_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Some((media, parameter)) = value.split_once(';') else {
        return value.trim().eq_ignore_ascii_case("text/xml");
    };
    let parameter = parameter.trim();
    media.trim().eq_ignore_ascii_case("text/xml")
        && (parameter.eq_ignore_ascii_case("charset=utf-8")
            || parameter.eq_ignore_ascii_case("charset=\"utf-8\""))
}

async fn handle_authenticated<F>(
    mut request: Request<Body>,
    ctx: &RequestContext,
    request_id: &str,
    dispatch: impl FnOnce(Operation, Vec<u8>) -> F,
) -> Response<Body>
where
    F: Future<Output = Response<Body>>,
{
    let reject = |status| response::empty_response(status, ctx.identity.proto, request_id);
    if request.method() != Method::POST {
        let mut reply = reject(StatusCode::METHOD_NOT_ALLOWED);
        reply
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return reply;
    }
    if !soap_content_type(request.headers()) {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let body = match input::read_body(&mut request, ews_soap::MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(413) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return reject(StatusCode::BAD_REQUEST),
    };
    let operation = match ews_soap::classify_request(&body) {
        Ok(operation) => operation,
        Err(SoapError::UnsupportedOperation) => {
            let mut reply = response::plain_response(
                concat!(
                    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">",
                    "<s:Body><s:Fault><faultcode>s:Client</faultcode>",
                    "<faultstring>NotImplemented</faultstring></s:Fault></s:Body></s:Envelope>"
                )
                .into(),
                StatusCode::NOT_IMPLEMENTED,
                ctx.identity.proto,
                request_id,
            );
            reply.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/xml; charset=utf-8"),
            );
            return reply;
        }
        Err(SoapError::TooLarge) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return reject(StatusCode::BAD_REQUEST),
    };
    let mut reply = dispatch(operation, body).await;
    reply
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::Frame;

    fn envelope(name: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages'>\
             <s:Body><m:{name}/></s:Body></s:Envelope>"
        )
    }

    fn post(body: impl Into<Bytes>) -> Request<Body> {
        Request::post("/")
            .header(header::CONTENT_TYPE, "text/xml")
            .body(
                Full::new(body.into())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    fn assert_status(reply: &Response<Body>, status: StatusCode) {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
    }

    async fn refused(request: Request<Body>, status: StatusCode) -> Response<Body> {
        let reply = handle_authenticated(request, &context(), REQUEST_ID, |_, _| async {
            panic!("rejected request reached dispatch")
        })
        .await;
        assert_status(&reply, status);
        reply
    }

    #[tokio::test]
    async fn disabled_and_missing_principal_take_precedence_over_parsing() {
        for (handler, status) in [
            (EwsHandler::default(), StatusCode::NOT_FOUND),
            (EwsHandler { enabled: true }, StatusCode::UNAUTHORIZED),
        ] {
            let mut request = post("invalid");
            request.headers_mut().clear();
            let reply = handler
                .handle(request, None, &context(), REQUEST_ID, |_, _, _| async {
                    panic!("unauthenticated request reached dispatch")
                })
                .await;
            assert_status(&reply, status);
            assert_eq!(
                reply.headers().contains_key(header::WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
        }
    }

    #[tokio::test]
    async fn requires_post_and_one_soap_11_media_type() {
        let mut get = post("");
        *get.method_mut() = Method::GET;
        let reply = refused(get, StatusCode::METHOD_NOT_ALLOWED).await;
        assert_eq!(reply.headers()[header::ALLOW], "POST");

        for types in [
            &[][..],
            &["application/soap+xml"],
            &["application/xml"],
            &["text/xmlx"],
            &["text/xml; charset=utf-16"],
            &["text/xml; charset=utf-8; charset=utf-8"],
            &["text/xml; action=FindItem"],
            &["text/xml", "text/xml"],
        ] {
            let mut request = post("");
            request.headers_mut().clear();
            for value in types {
                request
                    .headers_mut()
                    .append(header::CONTENT_TYPE, HeaderValue::from_static(value));
            }
            refused(request, StatusCode::UNSUPPORTED_MEDIA_TYPE).await;
        }
    }

    #[tokio::test]
    async fn dispatches_the_body_operation_and_prevents_caching() {
        for (name, operation) in [
            ("FindFolder", Operation::FindFolder),
            ("FindItem", Operation::FindItem),
            ("GetItem", Operation::GetItem),
            ("SyncFolderHierarchy", Operation::SyncFolderHierarchy),
            ("SyncFolderItems", Operation::SyncFolderItems),
            ("GetUserAvailabilityRequest", Operation::GetUserAvailability),
        ] {
            let xml = envelope(name);
            let mut request = post(xml.clone());
            request.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("Text/XML; Charset=\"UTF-8\""),
            );
            let reply =
                handle_authenticated(request, &context(), REQUEST_ID, |op, body| async move {
                    assert_eq!(op, operation);
                    assert_eq!(body, xml.as_bytes());
                    let mut reply = Response::new(Body::default());
                    reply
                        .headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("public"));
                    reply
                })
                .await;
            assert_status(&reply, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn distinguishes_invalid_soap_from_unsupported_operations() {
        refused(
            post(envelope("GetItem") + "trailing"),
            StatusCode::BAD_REQUEST,
        )
        .await;
        refused(post("<!DOCTYPE x>"), StatusCode::BAD_REQUEST).await;
        let reply = refused(post(envelope("DeleteItem")), StatusCode::NOT_IMPLEMENTED).await;
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "text/xml; charset=utf-8"
        );
        let body = reply.into_body().collect().await.unwrap().to_bytes();
        let xml = std::str::from_utf8(&body).unwrap();
        assert!(xml.contains("<faultstring>NotImplemented</faultstring>"));
        assert!(!xml.contains("DeleteItem"));
    }

    #[tokio::test]
    async fn counts_frames_and_rejects_transport_failure_after_valid_xml() {
        let mut bytes = envelope("FindItem").into_bytes();
        bytes.resize(ews_soap::MAX_BODY_BYTES, b' ');
        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(bytes))),
            Ok(Frame::data(Bytes::from_static(b" "))),
        ];
        *request.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
        refused(request, StatusCode::PAYLOAD_TOO_LARGE).await;

        let mut request = post("");
        let frames = [
            Ok(Frame::data(Bytes::from(envelope("GetItem")))),
            Err("broken stream".into()),
        ];
        *request.body_mut() = StreamBody::new(futures_util::stream::iter(frames)).boxed();
        refused(request, StatusCode::BAD_REQUEST).await;
    }
}
