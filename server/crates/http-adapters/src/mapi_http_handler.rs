//! Opt-in MS-OXCMAPIHTTP mailbox adapter. The host authenticates the
//! caller and binds the mailbox and session before dispatch.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_http_wire::{input::read_body, mapi_http, mapi_rop};

#[derive(Default)]
pub struct MapiHttpHandler {
    pub enabled: bool,
}

/// The DN, correlation fields and object handles are untrusted protocol data.
/// Only Execute carries a decoded RgbIn.
pub struct ValidatedRequest<'a> {
    pub headers: mapi_http::Headers<'a>,
    pub frame: mapi_http::Frame<'a, mapi_http::Request<'a>>,
    pub rops: Option<mapi_rop::RopBuffer<mapi_rop::RopRequest<'a>>>,
}

impl MapiHttpHandler {
    /// Supply the verified mailbox from the host's admission gate. Dispatch
    /// owns session and operation permissions and returns the result of
    /// `mapi_http::encode_response` without HTTP or DONE metadata.
    pub async fn handle(
        &self,
        request: Request<Body>,
        mailbox: Option<&MailboxPrincipal>,
        dispatch: impl AsyncFnOnce(
            &MailboxPrincipal,
            ValidatedRequest<'_>,
        ) -> Result<Vec<u8>, mapi_http::Error>,
    ) -> Response<Body> {
        if !self.enabled {
            return refusal(StatusCode::NOT_FOUND);
        }
        let Some(mailbox) = mailbox else {
            return refusal(StatusCode::UNAUTHORIZED);
        };
        authenticated(request, async move |operation| {
            dispatch(mailbox, operation).await
        })
        .await
    }
}

fn validate_headers(headers: &HeaderMap) -> Result<mapi_http::Headers<'_>, StatusCode> {
    if headers.len() > mapi_http::MAX_HEADERS {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    // Iterating every value preserves duplicates for the singleton checks.
    let mut fields = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        if name == header::CONTENT_TYPE
            && !value
                .trim_ascii()
                .eq_ignore_ascii_case(mapi_http::CONTENT_TYPE)
        {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        fields.push((name.as_str(), value));
    }
    mapi_http::validate_headers(&fields).map_err(|error| match error {
        mapi_http::Error::LimitExceeded => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        mapi_http::Error::MissingHeader("Content-Type") => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        _ => StatusCode::BAD_REQUEST,
    })
}

async fn authenticated(
    mut request: Request<Body>,
    dispatch: impl AsyncFnOnce(ValidatedRequest<'_>) -> Result<Vec<u8>, mapi_http::Error>,
) -> Response<Body> {
    if request.method() != Method::POST {
        return refusal(StatusCode::METHOD_NOT_ALLOWED);
    }
    let fields = std::mem::take(request.headers_mut());
    let headers = match validate_headers(&fields) {
        Ok(headers) => headers,
        Err(status) => return refusal(status),
    };
    let kind = headers.request_type;
    let bytes = match read_body(&mut request, mapi_http::MAX_FRAME_BYTES).await {
        Ok(bytes) => bytes,
        Err(413) => return refusal(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return refusal(StatusCode::BAD_REQUEST),
    };
    let frame = match mapi_http::parse_request(kind, &bytes) {
        Ok(frame) => frame,
        Err(mapi_http::Error::LimitExceeded) => return refusal(StatusCode::PAYLOAD_TOO_LARGE),
        Err(_) => return refusal(StatusCode::BAD_REQUEST),
    };
    let (rops, max_out) = match &frame.body {
        mapi_http::Request::Execute {
            rop_buffer,
            max_rop_out,
            ..
        } => {
            let Ok(rops) = mapi_rop::decode_rgb_in(rop_buffer) else {
                return refusal(StatusCode::BAD_REQUEST);
            };
            (Some(rops), *max_rop_out as usize)
        }
        _ => (None, 0),
    };
    let Ok(reply) = dispatch(ValidatedRequest {
        headers,
        frame,
        rops,
    })
    .await
    else {
        return refusal(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Ok(parsed) = mapi_http::parse_response(kind, &reply) else {
        return refusal(StatusCode::INTERNAL_SERVER_ERROR);
    };
    if let mapi_http::Response::Execute {
        error_code,
        rop_buffer,
        ..
    } = parsed.body
    {
        if rop_buffer.len() > max_out
            || ((error_code == 0 || !rop_buffer.is_empty())
                && mapi_rop::decode_rgb_out(rop_buffer).is_err())
        {
            return refusal(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    // A completed operation has no intermediate PROCESSING records.
    response(
        StatusCode::OK,
        [b"DONE\r\n\r\n".as_slice(), &reply].concat(),
    )
}

pub(crate) fn refusal(status: StatusCode) -> Response<Body> {
    response(status, Vec::new())
}

fn response(status: StatusCode, bytes: Vec<u8>) -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::OK {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mapi_http::CONTENT_TYPE),
        );
        headers.insert("x-responsecode", HeaderValue::from_static("0"));
    } else if status != StatusCode::NOT_FOUND {
        headers.insert("x-responsecode", HeaderValue::from_static("1"));
    }
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(header::ALLOW, HeaderValue::from_static("POST"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use mapi_http::{encode_response, Frame, Response as Reply};

    fn request(kind: &str, body: Vec<u8>) -> Request<Body> {
        Request::post("/")
            .header("X-RequestType", kind)
            .header("X-ClientInfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("X-RequestId", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("X-ClientApplication", "Outlook/16.0.1234.5678")
            .header(header::CONTENT_TYPE, "Application/MAPI-HTTP")
            .body(
                Full::new(Bytes::from(body))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    async fn refused(response: Response<Body>, status: u16) {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        if status == 401 {
            assert_eq!(
                response.headers()[header::WWW_AUTHENTICATE],
                "Negotiate, Bearer realm=\"mailserver\""
            );
        } else {
            assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
        }
        if status == 404 {
            assert!(!response.headers().contains_key("x-responsecode"));
        } else {
            assert_eq!(response.headers()["x-responsecode"], "1");
        }
        assert!(!response.headers().contains_key(header::CONTENT_TYPE));
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    async fn reject(request: Request<Body>, status: u16) {
        let response = authenticated(request, async |_| panic!("unexpected dispatch")).await;
        if status == 405 {
            assert_eq!(response.headers()[header::ALLOW], "POST");
        }
        refused(response, status).await;
    }

    #[tokio::test]
    async fn disabled_and_unauthenticated_requests_stop_before_validation() {
        for (handler, status) in [
            (MapiHttpHandler::default(), 404),
            (MapiHttpHandler { enabled: true }, 401),
        ] {
            let mut req = request("Invalid", vec![]);
            req.headers_mut()
                .insert("x-user-id", HeaderValue::from_static("1"));
            let response = handler
                .handle(req, None, async |_, _| panic!("unexpected dispatch"))
                .await;
            refused(response, status).await;
        }
    }

    #[tokio::test]
    async fn post_requires_single_valid_bounded_headers() {
        let valid = || request("Disconnect", vec![0; 4]);
        let mut req = valid();
        *req.method_mut() = Method::GET;
        reject(req, 405).await;
        for name in [
            "x-clientinfo",
            "x-requestid",
            "x-requesttype",
            "x-clientapplication",
            "content-type",
        ] {
            let mut req = valid();
            req.headers_mut().remove(name);
            reject(req, if name == "content-type" { 415 } else { 400 }).await;
            let mut req = valid();
            let value = req.headers()[name].clone();
            req.headers_mut().append(name, value);
            reject(req, 400).await;
        }
        for (name, value, status) in [
            ("x-requestid", "bad", 400),
            ("x-requesttype", "Bind", 400),
            ("content-type", "application/mapi-http-extra", 415),
        ] {
            let mut req = valid();
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            reject(req, status).await;
        }
        let mut req = valid();
        for _ in 0..mapi_http::MAX_HEADERS {
            req.headers_mut()
                .append("extra", HeaderValue::from_static("a"));
        }
        reject(req, 431).await;
    }

    // One RopRelease targeting slot zero, followed by its handle table.
    fn execute(max_out: u32) -> Request<Body> {
        let mut bytes = vec![
            0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 4, 0, 9, 0, 9, 0, 5, 0, 1, 7, 0, 42, 0, 0, 0,
        ];
        bytes.extend(max_out.to_le_bytes());
        bytes.extend([0; 4]);
        request("Execute", bytes)
    }

    #[tokio::test]
    async fn rejects_bad_frames_and_invalid_inner_rops_before_dispatch() {
        reject(request("Connect", vec![0; 20]), 400).await;
        reject(request("Disconnect", vec![0; 5]), 400).await;
        reject(
            request("Execute", vec![0; mapi_http::MAX_FRAME_BYTES + 1]),
            413,
        )
        .await;
        reject(execute(u32::MAX), 413).await;
        // Valid RPC_HEADER_EXT, but RopSize exceeds the two-byte payload.
        let invalid = vec![
            0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 4, 0, 2, 0, 2, 0, 3, 0, 64, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert!(mapi_http::parse_request(mapi_http::RequestType::Execute, &invalid).is_ok());
        reject(request("Execute", invalid), 400).await;
    }

    fn encode(body: Reply<'_>) -> Result<Vec<u8>, mapi_http::Error> {
        encode_response(&Frame {
            body,
            auxiliary: vec![],
        })
    }

    #[tokio::test]
    async fn failed_or_malformed_replies_never_reach_the_client() {
        for reply in [
            Err(mapi_http::Error::InvalidStatus),
            Ok(vec![0; 11]),
            Ok(vec![0; 13]),
            Ok(vec![0; mapi_http::MAX_FRAME_BYTES + 1]),
        ] {
            let response =
                authenticated(request("Disconnect", vec![0; 4]), async move |_| reply).await;
            refused(response, 500).await;
        }
    }

    async fn completed(response: Response<Body>) -> Vec<u8> {
        assert_eq!(response.status(), 200);
        assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()["x-responsecode"], "0");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            mapi_http::CONTENT_TYPE
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        bytes.strip_prefix(b"DONE\r\n\r\n").unwrap().to_vec()
    }

    #[tokio::test]
    async fn connect_and_disconnect_return_complete_protocol_replies() {
        let mut bytes = b"/o=A\0".to_vec();
        bytes.extend([0; 20]);
        let response = authenticated(request("Connect", bytes), async |op| {
            assert!(matches!(
                op.frame.body,
                mapi_http::Request::Connect {
                    user_dn: "/o=A",
                    ..
                }
            ));
            assert!(op.rops.is_none());
            encode(Reply::Connect {
                error_code: 0,
                polls_max: 10,
                retry_count: 3,
                retry_delay: 5,
                dn_prefix: "",
                display_name: String::new(),
            })
        })
        .await;
        let body = completed(response).await;
        assert!(mapi_http::parse_response(mapi_http::RequestType::Connect, &body).is_ok());
        let response = authenticated(request("Disconnect", vec![0; 4]), async |op| {
            assert_eq!(op.frame.body, mapi_http::Request::Disconnect);
            assert!(op.rops.is_none());
            encode(Reply::Disconnect { error_code: 0 })
        })
        .await;
        assert_eq!(completed(response).await, [0; 12]);
    }

    #[tokio::test]
    async fn execute_checks_both_rop_buffers_and_honors_max_rop_out() {
        let out = mapi_rop::encode_rgb_out(&[], &[mapi_rop::EMPTY_HANDLE]).unwrap();
        let limit = out.len() as u32;
        for max in [limit, limit - 1] {
            let response = authenticated(execute(max), async |op| {
                let input = op.rops.unwrap();
                assert_eq!(input.handles, [42]);
                assert_eq!(input.rops[0].opcode, mapi_rop::RopCode::Release);
                encode(Reply::Execute {
                    error_code: 0,
                    flags: 0,
                    rop_buffer: &out,
                })
            })
            .await;
            if max == limit {
                let body = completed(response).await;
                let parsed =
                    mapi_http::parse_response(mapi_http::RequestType::Execute, &body).unwrap();
                assert!(
                    matches!(parsed.body, Reply::Execute { rop_buffer, .. } if rop_buffer == out)
                );
            } else {
                refused(response, 500).await;
            }
        }
        let response = authenticated(execute(64), async |_| {
            encode(Reply::Execute {
                error_code: 0,
                flags: 0,
                rop_buffer: &[0, 0, 4, 0, 2, 0, 2, 0, 3, 0],
            })
        })
        .await;
        refused(response, 500).await;
    }
}
