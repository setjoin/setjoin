//! Unmounted Apple Mail profile download. POST an empty JSON object over
//! HTTPS. Only the host selects the mailbox, account, endpoints and UUIDs.
#![forbid(unsafe_code)]

use crate::{Body, RequestContext};
use bytes::Bytes;
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_http_wire::{autodiscover_mobile_config as profile, input, response};

const MAX_BODY_BYTES: usize = 1024;

#[derive(Default)]
pub struct AutodiscoverMobileConfigAdapter {
    pub enabled: bool,
}

impl AutodiscoverMobileConfigAdapter {
    /// Supply the verified principal, its own trusted profile settings and
    /// the gateway's bounded request ID. Never derive settings from Host or URI.
    pub async fn handle(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        principal: Option<&MailboxPrincipal>,
        settings: &profile::Settings<'_>,
        ctx: &RequestContext,
        request_id: &str,
    ) -> Response<Body> {
        let scheme = ctx.identity.proto;
        // Keep the wire request-ID limit even if the caller bypasses the gateway.
        let request_id = if request_id.len() <= 64 {
            request_id
        } else {
            ""
        };
        if !self.enabled {
            return response::empty_response(StatusCode::NOT_FOUND, scheme, request_id);
        }
        let Some(principal) = principal else {
            let mut reply = response::empty_response(StatusCode::UNAUTHORIZED, scheme, request_id);
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
            return reply;
        };
        if principal.require_owner().is_err() {
            return response::empty_response(StatusCode::FORBIDDEN, scheme, request_id);
        }
        authorized(request, settings, scheme, request_id).await
    }
}

fn json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next().filter(|v| v.len() <= 64) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim_ascii);
    values.next().is_none()
        && parts
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("application/json"))
        && parts.next().is_none_or(|v| {
            v.eq_ignore_ascii_case("charset=utf-8") || v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        && parts.next().is_none()
}

async fn authorized(
    mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    settings: &profile::Settings<'_>,
    scheme: &str,
    request_id: &str,
) -> Response<Body> {
    let reject = |status| response::empty_response(status, scheme, request_id);
    if scheme != "https" {
        return reject(StatusCode::FORBIDDEN);
    }
    if request.method() != Method::POST {
        let mut reply = reject(StatusCode::METHOD_NOT_ALLOWED);
        reply
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return reply;
    }
    if request.headers().contains_key(header::CONTENT_ENCODING)
        || !json_content_type(request.headers())
    {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.uri().query().is_some() {
        return reject(StatusCode::BAD_REQUEST);
    }
    match input::read_bounded_json::<input::Fields>(&mut request, MAX_BODY_BYTES).await {
        Ok(fields) if fields.0.is_empty() => {}
        Err(input::JsonBodyError::TooLarge) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
        _ => return reject(StatusCode::BAD_REQUEST),
    }

    // The wire builder bounds and escapes every field and caps the final plist.
    let Ok(xml) = profile::build_mobile_config(settings) else {
        return reject(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut reply = response::plain_response(xml, StatusCode::OK, scheme, request_id);
    reply.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(profile::CONTENT_TYPE),
    );
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::body::Frame;
    use profile::{Account, Settings};

    fn settings() -> Settings<'static> {
        Settings {
            profile_uuid: 1,
            account_uuid: 2,
            email: "sam@example.org",
            display_name: "Sam & Co",
            account: Account::ActiveSync {
                url: "https://mail.example.org/Microsoft-Server-ActiveSync",
            },
        }
    }

    fn post(body: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request::post("/")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(body.into()))
            .unwrap()
    }

    fn check_headers(reply: &Response<Body>, status: StatusCode) {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(reply.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(reply.headers()["x-request-id"], REQUEST_ID);
    }

    async fn refused(reply: Response<Body>, status: StatusCode) {
        check_headers(&reply, status);
        assert!(!reply.headers().contains_key(header::CONTENT_TYPE));
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn hidden_then_challenged_before_media_type_or_body_checks() {
        for (adapter, status) in [
            (
                AutodiscoverMobileConfigAdapter::default(),
                StatusCode::NOT_FOUND,
            ),
            (
                AutodiscoverMobileConfigAdapter { enabled: true },
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let mut request = post(vec![0; MAX_BODY_BYTES + 1]);
            request.headers_mut().clear();
            let reply = adapter
                .handle(request, None, &settings(), &context(), REQUEST_ID)
                .await;
            assert_eq!(
                reply.headers().contains_key(header::WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
            refused(reply, status).await;
        }
    }

    #[tokio::test]
    async fn requires_https_post_and_one_unencoded_json_media_type() {
        let s = settings();
        refused(
            authorized(post("{}"), &s, "http", REQUEST_ID).await,
            StatusCode::FORBIDDEN,
        )
        .await;
        let mut get = post("{}");
        *get.method_mut() = Method::GET;
        let reply = authorized(get, &s, "https", REQUEST_ID).await;
        assert_eq!(reply.headers()[header::ALLOW], "POST");
        refused(reply, StatusCode::METHOD_NOT_ALLOWED).await;

        for types in [
            &[][..],
            &["text/plain"],
            &["application/jsonx"],
            &["application/json; charset=utf-16"],
            &["application/json; charset=utf-8; charset=utf-8"],
            &["application/json", "application/json"],
        ] {
            let mut request = post(vec![0; MAX_BODY_BYTES + 1]);
            request.headers_mut().clear();
            for value in types {
                request
                    .headers_mut()
                    .append(header::CONTENT_TYPE, HeaderValue::from_static(value));
            }
            refused(
                authorized(request, &s, "https", REQUEST_ID).await,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            )
            .await;
        }
        let mut encoded = post("{}");
        encoded
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        refused(
            authorized(encoded, &s, "https", REQUEST_ID).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        )
        .await;
    }

    #[tokio::test]
    async fn rejects_overrides_malformed_documents_and_invalid_host_settings() {
        let s = settings();
        let mut query = post("{}");
        *query.uri_mut() = "/?account=ews".parse().unwrap();
        for request in [
            query,
            post(""),
            post("[]"),
            post("{}{}"),
            post(r#"{"email":"other@example.org"}"#),
            post(r#"{"password":null}"#),
            post(r#"{"host":"other.example.org"}"#),
        ] {
            refused(
                authorized(request, &s, "https", REQUEST_ID).await,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        for invalid in [
            Settings {
                account_uuid: s.profile_uuid,
                ..s
            },
            Settings {
                display_name: &"x".repeat(profile::MAX_DISPLAY_NAME_BYTES + 1),
                ..s
            },
            Settings {
                account: Account::ActiveSync {
                    url: "https://example.net/Microsoft-Server-ActiveSync",
                },
                ..s
            },
        ] {
            refused(
                authorized(post("{}"), &invalid, "https", REQUEST_ID).await,
                StatusCode::INTERNAL_SERVER_ERROR,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn bounds_the_complete_stream_and_rejects_partial_reads() {
        let mut exact = b"{}".to_vec();
        exact.resize(MAX_BODY_BYTES, b' ');
        let s = settings();
        let reply = authorized(post(exact.clone()), &s, "https", REQUEST_ID).await;
        check_headers(&reply, StatusCode::OK);
        for (last, status) in [
            (
                Ok(Frame::data(Bytes::from_static(b" "))),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (Err("read failed"), StatusCode::BAD_REQUEST),
        ] {
            let frames =
                futures_util::stream::iter([Ok(Frame::data(Bytes::from(exact.clone()))), last]);
            let request = post("{}").map(|_| StreamBody::new(frames));
            refused(authorized(request, &s, "https", REQUEST_ID).await, status).await;
        }
    }

    #[tokio::test]
    async fn serves_only_the_credential_free_wire_profile() {
        for account in [
            settings().account,
            Account::ExchangeWebServices {
                url: "https://mail.example.org/EWS/Exchange.asmx",
            },
            Account::ImapSmtp {
                imap_host: "imap.example.org",
                smtp_host: "smtp.example.org",
            },
        ] {
            let s = Settings {
                account,
                ..settings()
            };
            let mut request = post("{}");
            request.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("Application/JSON; charset=\"UTF-8\""),
            );
            request
                .headers_mut()
                .insert(header::HOST, HeaderValue::from_static("other.example.net"));
            let reply = authorized(request, &s, "https", REQUEST_ID).await;
            check_headers(&reply, StatusCode::OK);
            assert_eq!(
                reply.headers()[header::CONTENT_TYPE],
                "application/x-apple-aspen-config"
            );
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            assert!(bytes.len() <= profile::MAX_PROFILE_BYTES);
            let xml = std::str::from_utf8(&bytes).unwrap();
            assert_eq!(xml, profile::build_mobile_config(&s).unwrap());
            assert!(xml.contains("Sam &amp; Co"));
            // EmailAuthPassword is a method name. No key may carry a credential.
            for field in xml.split("<key>").skip(1) {
                let (key, _) = field.split_once("</key>").unwrap();
                for forbidden in ["password", "secret", "token", "certificate"] {
                    assert!(!key.to_ascii_lowercase().contains(forbidden));
                }
            }
        }
    }
}
