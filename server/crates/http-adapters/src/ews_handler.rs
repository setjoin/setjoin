//! Opt-in EWS SOAP 1.1 admission. The host supplies a verified mailbox
//! principal and the implementation of each admitted operation.
#![forbid(unsafe_code)]

use std::future::Future;

use http_body_util::{BodyExt, Collected, Full, Limited};
use hyper::body::Body as _;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::ids::Generation;
use setjoin_http_wire::ews_dispatch::{self, Operation, Route};
use setjoin_http_wire::ews_soap::{self, SoapError};
use setjoin_http_wire::{input, response};

use crate::ews_dispatch::NotificationStream;
use crate::{Body, BoxError, RequestContext};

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
        if principal.generation() == Generation(0) || principal.require_read().is_err() {
            return refusal(StatusCode::FORBIDDEN, ctx, request_id);
        }
        handle_authenticated(request, ctx, request_id, |operation, body| {
            dispatch(principal, operation, body)
        })
        .await
    }
}

const BAD: StatusCode = StatusCode::BAD_REQUEST;

/// Both HTTP entry points validate the same framing before routing.
pub(super) async fn read_operation(
    request: &mut Request<Body>,
) -> Result<(Operation, Vec<u8>), StatusCode> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let headers = request.headers();
    let unsupported = StatusCode::UNSUPPORTED_MEDIA_TYPE;
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let media = types
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(unsupported)?;
    let (mime, parameter) = media
        .split_once(';')
        .map_or((media, None), |(mime, param)| (mime, Some(param.trim())));
    if headers.contains_key(header::CONTENT_ENCODING)
        || types.next().is_some()
        || !mime.trim().eq_ignore_ascii_case("text/xml")
        || parameter.is_some_and(|v| {
            !v.eq_ignore_ascii_case("charset=utf-8") && !v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
    {
        return Err(unsupported);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let length = if let Some(raw) = lengths.next() {
        let text = raw.to_str().map_err(|_| BAD)?;
        if lengths.next().is_some()
            || headers.contains_key(header::TRANSFER_ENCODING)
            || text.is_empty()
            || !text.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BAD);
        }
        Some(
            text.parse::<usize>()
                .ok()
                .filter(|&n| n <= ews_soap::MAX_BODY_BYTES)
                .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?,
        )
    } else {
        None
    };
    let body = input::read_body(request, ews_soap::MAX_BODY_BYTES)
        .await
        .map_err(|status| {
            if status == 413 {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                BAD
            }
        })?;
    if length.is_some_and(|n| n != body.len()) {
        return Err(BAD);
    }
    let operation = ews_dispatch::classify(&body).map_err(|error| match error {
        ews_dispatch::Error::MailboxScope => StatusCode::FORBIDDEN,
        ews_dispatch::Error::Soap(SoapError::UnsupportedOperation) => StatusCode::NOT_IMPLEMENTED,
        ews_dispatch::Error::Soap(SoapError::TooLarge) => StatusCode::PAYLOAD_TOO_LARGE,
        ews_dispatch::Error::Soap(_) => BAD,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    })?;
    Ok((operation, body))
}

pub(super) fn refusal(
    status: StatusCode,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let (class, code) = match status {
        StatusCode::BAD_REQUEST | StatusCode::NOT_IMPLEMENTED | StatusCode::CONFLICT => {
            ("Client", "ErrorUnsupported")
        }
        StatusCode::FORBIDDEN => ("Client", "ErrorAccessDenied"),
        status if status.is_server_error() => ("Server", "ErrorInternalServerError"),
        _ => {
            let mut reply = response::empty_response(status, ctx.identity.proto, request_id);
            if status == StatusCode::METHOD_NOT_ALLOWED {
                reply
                    .headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("POST"));
            }
            return reply;
        }
    };
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:e="http://schemas.microsoft.com/exchange/services/2006/errors"><s:Body><s:Fault><faultcode>s:{class}</faultcode><faultstring>{code}</faultstring><detail><e:ResponseCode>{code}</e:ResponseCode></detail></s:Fault></s:Body></s:Envelope>"#
    );
    let mut reply = response::plain_response(xml, status, ctx.identity.proto, request_id);
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    reply
}

// Resolve Limited's boxed-error conversion for the concrete HTTP body before
// the collector becomes part of either dispatch future.
fn collect_response(
    body: Body,
) -> impl Future<Output = Result<Collected<bytes::Bytes>, BoxError>> + Send {
    Limited::new(body, ews_soap::MAX_BODY_BYTES).collect()
}

/// An unavailable callback, missing result or wrong operation must never
/// become a successful SOAP response. Keep live notifications streaming.
pub(super) async fn finish(
    operation: Operation,
    mut reply: Response<Body>,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let internal = || refusal(StatusCode::INTERNAL_SERVER_ERROR, ctx, request_id);
    reply
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    match reply.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => return reply,
        StatusCode::NOT_FOUND => return refusal(StatusCode::NOT_IMPLEMENTED, ctx, request_id),
        status if status.is_client_error() || status.is_server_error() => {
            return refusal(status, ctx, request_id);
        }
        _ => return internal(),
    }
    if operation.route() == Route::Streaming
        && reply.extensions().get::<NotificationStream>().is_some()
    {
        if reply.body().is_end_stream() {
            return internal();
        }
    } else {
        let body = std::mem::take(reply.body_mut());
        let Ok(collected) = collect_response(body).await else {
            return internal();
        };
        let bytes = collected.to_bytes();
        if ews_soap::validate_response(&bytes, operation).is_err() {
            return internal();
        }
        *reply.body_mut() = Full::new(bytes).map_err(|never| match never {}).boxed();
    }
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    reply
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
    let (operation, body) = match read_operation(&mut request).await {
        Ok(input) => input,
        Err(status) => return refusal(status, ctx, request_id),
    };
    finish(operation, dispatch(operation, body).await, ctx, request_id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use bytes::Bytes;
    use http_body_util::StreamBody;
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
        for &(name, operation) in Operation::ELEMENTS {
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
                    let stem = op.name();
                    let xml = envelope("Reply").replace("<m:Reply/>", &format!(
                        "<m:{stem}Response><m:ResponseCode>NoError</m:ResponseCode></m:{stem}Response>"
                    ));
                    let mut reply = response::plain_response(xml, StatusCode::OK, "https", REQUEST_ID);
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
        let xml = envelope("CreateItem");
        for bad in [
            format!("{xml}trailing"),
            "<!DOCTYPE x>".to_owned(),
            xml.replace("<m:CreateItem/>", ""),
            xml.replace("<m:CreateItem/>", "<m:CreateItem><m:Items></m:CreateItem>"),
            xml.replace("<m:CreateItem/>", "<m:CreateItem/><m:GetItem/>"),
            xml.replace("<m:CreateItem/>", "<m:CreateItem xmlns:m='urn:spoof'/>"),
            xml.replace("2006/messages", "2006/types"),
            xml.replace("soap/envelope/", "soap/other/"),
            xml.replace(
                "<m:CreateItem/>",
                &format!(
                    "<m:CreateItem>{}{}</m:CreateItem>",
                    "<m:x>".repeat(ews_dispatch::MAX_DEPTH),
                    "</m:x>".repeat(ews_dispatch::MAX_DEPTH)
                ),
            ),
        ] {
            let reply = refused(post(bad), BAD).await;
            assert_fault(reply, "ErrorUnsupported").await;
        }
        let reply = refused(
            post(envelope("HiddenOperation")),
            StatusCode::NOT_IMPLEMENTED,
        )
        .await;
        assert_fault(reply, "ErrorUnsupported").await;
        let spoof = xml.replace(
            "<s:Body>",
            "<s:Header><m:AccountId>42</m:AccountId></s:Header><s:Body>",
        );
        assert_fault(
            refused(post(spoof), StatusCode::FORBIDDEN).await,
            "ErrorAccessDenied",
        )
        .await;
    }

    async fn assert_fault(reply: Response<Body>, code: &str) {
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "text/xml; charset=utf-8"
        );
        let body = reply.into_body().collect().await.unwrap().to_bytes();
        let xml = std::str::from_utf8(&body).unwrap();
        assert!(xml.contains("<s:Fault>"));
        assert!(xml.contains(&format!("<faultstring>{code}</faultstring>")));
        assert!(xml.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        assert!(!xml.contains("HiddenOperation"));
        assert!(!xml.contains("NoError"));
    }

    #[tokio::test]
    async fn empty_wrong_or_unavailable_results_never_report_success() {
        for &(name, _) in Operation::ELEMENTS {
            let reply =
                handle_authenticated(post(envelope(name)), &context(), REQUEST_ID, |_, _| async {
                    Response::new(Body::default())
                })
                .await;
            assert_status(&reply, StatusCode::INTERNAL_SERVER_ERROR);
            assert_fault(reply, "ErrorInternalServerError").await;
        }
        for xml in [
            "OK".to_owned(),
            envelope("Reply").replace(
                "<m:Reply/>",
                "<m:GetItemResponse><m:ResponseMessages/></m:GetItemResponse>",
            ),
            envelope("GetItemResponse"),
            ews_soap::response_envelope(Operation::FindItem, "NoError", None).unwrap(),
            "x".repeat(ews_soap::MAX_BODY_BYTES + 1),
        ] {
            let reply =
                handle_authenticated(
                    post(envelope("GetItem")),
                    &context(),
                    REQUEST_ID,
                    |_, _| async move {
                        response::plain_response(xml, StatusCode::OK, "https", REQUEST_ID)
                    },
                )
                .await;
            assert_status(&reply, StatusCode::INTERNAL_SERVER_ERROR);
            assert_fault(reply, "ErrorInternalServerError").await;
        }
        for (status, code) in [
            (StatusCode::NOT_IMPLEMENTED, "ErrorUnsupported"),
            (StatusCode::FORBIDDEN, "ErrorAccessDenied"),
            (StatusCode::SERVICE_UNAVAILABLE, "ErrorInternalServerError"),
        ] {
            let reply = handle_authenticated(
                post(envelope("GetItem")),
                &context(),
                REQUEST_ID,
                |_, _| async move { response::empty_response(status, "https", REQUEST_ID) },
            )
            .await;
            assert_status(&reply, status);
            assert_fault(reply, code).await;
        }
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
