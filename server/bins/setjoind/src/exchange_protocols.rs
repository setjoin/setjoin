//! Request-scoped admission for the optional non-browser protocol endpoints.
#![forbid(unsafe_code)]

use hyper::header::{HeaderValue, AUTHORIZATION, COOKIE, WWW_AUTHENTICATE};
use hyper::{HeaderMap, Request, Response, StatusCode};
use setjoin_authz::auth_authority::{AuthAuthority, AuthFuture};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_http_adapters::exchange_protocol_router::{
    Endpoint, ExchangeProtocolRouter, ProtocolHost, ProtocolSurfaceFlags,
};
use setjoin_http_adapters::{jmap, Body, RequestContext};
use setjoin_http_wire::response::{empty_response, request_id};
use std::sync::Arc;

pub fn parse_exchange_protocols(raw: Option<&str>) -> Result<ProtocolSurfaceFlags, String> {
    let mut flags = ProtocolSurfaceFlags::default();
    let Some(raw) = raw else { return Ok(flags) };
    if raw.trim() == "all" {
        return Ok(ProtocolSurfaceFlags::ALL);
    }
    for token in raw.split(',').map(str::trim) {
        let flag = match token {
            "autodiscover" => &mut flags.autodiscover,
            "ews" => &mut flags.ews,
            "eas" => &mut flags.eas,
            "mapi_http" => &mut flags.mapi_http,
            "oab" => &mut flags.oab,
            "drive_git" => &mut flags.drive_git,
            "all" => return Err("SETJOIN_EXCHANGE_PROTOCOLS: all must appear alone".into()),
            "" => return Err("SETJOIN_EXCHANGE_PROTOCOLS: empty protocol".into()),
            _ => return Err("SETJOIN_EXCHANGE_PROTOCOLS: unknown protocol".into()),
        };
        if *flag {
            return Err(format!("SETJOIN_EXCHANGE_PROTOCOLS: duplicate {token}"));
        }
        *flag = true;
    }
    Ok(flags)
}

pub enum ExchangeDenial {
    Unauthorized,
    Forbidden,
}

/// The credential's original authority and an independent live grant for this request.
/// The host must reauthorize operation targets in the owning transaction.
pub struct ExchangeSession {
    pub authenticated: AuthorityKey,
    pub current: AuthorityKey,
    pub host: Box<dyn ProtocolHost + Send + Sync>,
}

impl ExchangeSession {
    fn admits(&self, endpoint: Endpoint<'_>) -> bool {
        let key = self.authenticated;
        if key.generation.0 == 0 || key.check_current(self.current).is_err() {
            return false;
        }
        match endpoint {
            Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => {
                matches!(key.scope, ResourceScope::Drive(_))
            }
            Endpoint::Autodiscover
            | Endpoint::Ews
            | Endpoint::Mapi
            | Endpoint::Eas
            | Endpoint::Oab(_) => self.host.mailbox().is_some_and(|principal| {
                principal.actor() == key.actor
                    && ResourceScope::Mailbox(principal.mailbox()) == key.scope
                    && principal.generation() == key.generation
                    && principal.require_read().is_ok()
            }),
        }
    }
}

/// Verify the single explicit Authorization credential and resolve live grants on
/// every call. Headers are cookie-free. No provider receives the body stream.
pub trait ExchangeHostProvider: Send + Sync {
    fn authenticate<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        headers: &'a HeaderMap,
        ctx: &'a RequestContext,
    ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>>;
}

#[derive(Clone)]
pub(crate) enum BoundProvider {
    Mailbox(Arc<crate::exchange_backend::ProductionExchangeBackend>),
    Service(Arc<dyn crate::exchange_service_host::ExchangeService>),
    Explicit(Arc<dyn ExchangeHostProvider>),
}

pub struct AuthAuthorityProtocolHost {
    authority: Option<Arc<dyn AuthAuthority>>,
}

impl AuthAuthorityProtocolHost {
    pub fn new(authority: Option<Arc<dyn AuthAuthority>>) -> Self {
        Self { authority }
    }
}

impl ExchangeHostProvider for AuthAuthorityProtocolHost {
    fn authenticate<'a>(
        &'a self,
        _: Endpoint<'a>,
        headers: &'a HeaderMap,
        _: &'a RequestContext,
    ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>> {
        Box::pin(async move {
            use ExchangeDenial::{Forbidden, Unauthorized};
            let (scheme, token) = credential(headers).ok_or(Unauthorized)?;
            // AuthAuthority only introspects OAuth tokens. Never send a password
            // or a Kerberos ticket to the OAuth endpoint.
            if !scheme.eq_ignore_ascii_case("Bearer") {
                return Err(Unauthorized);
            }
            let claims = self
                .authority
                .as_ref()
                .ok_or(Unauthorized)?
                .introspect_token(token)
                .await
                .map_err(|_| Unauthorized)?;
            if claims["active"] != true
                || claims["aud"] != "mailserver-gateway"
                || claims["token_type"] != "Bearer"
                || !claims["sub"]
                    .as_str()
                    .is_some_and(|id| id.parse::<i64>().is_ok_and(|id| id > 0))
            {
                return Err(Unauthorized);
            }
            // Active OAuth status alone supplies no scoped grant, generation,
            // sealed mailbox principal, device, publication or repository.
            Err(Forbidden)
        })
    }
}

fn credential(headers: &HeaderMap) -> Option<(&str, &str)> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    if values.next().is_some()
        || token.is_empty()
        || token.bytes().any(|b| b.is_ascii_whitespace() || b == b',')
        || !["Bearer", "Basic", "Negotiate"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        return None;
    }
    Some((scheme, token))
}

// Never let the policy gate and the service select different IDs from a
// repeated field. The wire helper replaces invalid or absent IDs with a UUID.
fn dispatch_id(headers: &HeaderMap, random: Option<[u8; 16]>) -> Option<String> {
    let mut values = headers.get_all("x-request-id").iter();
    let single = values
        .next()
        .filter(|_| values.next().is_none())
        .filter(|v| v.to_str().is_ok());
    let id = request_id(single, random.unwrap_or_default());
    // Without entropy only a validated, unchanged inbound ID is usable.
    // Never publish the wire helper's deterministic fallback.
    (random.is_some() || single.is_some_and(|v| v.as_bytes() == id.as_bytes())).then_some(id)
}

pub(super) async fn dispatch(
    router: &ExchangeProtocolRouter,
    provider: &BoundProvider,
    gate: Option<&dyn setjoin_http_adapters::http_gate::HttpPolicyGate>,
    mut req: Request<Body>,
    ctx: &RequestContext,
) -> Response<Body> {
    let Some(id) = dispatch_id(req.headers(), jmap::random()) else {
        let mut reply = empty_response(StatusCode::SERVICE_UNAVAILABLE, ctx.identity.proto, "");
        reply.headers_mut().remove("x-request-id");
        return reply;
    };
    let reject = |status| empty_response(status, ctx.identity.proto, &id);
    let Ok(http_id) = HeaderValue::from_str(&id) else {
        return reject(StatusCode::INTERNAL_SERVER_ERROR);
    };
    req.headers_mut().insert("x-request-id", http_id.clone());
    req.headers_mut().remove(COOKIE);
    if !router.matches(req.uri().path()) {
        return reject(StatusCode::NOT_FOUND);
    }
    let uri = req.uri().clone();
    let Some(endpoint) = ExchangeProtocolRouter::recognize(uri.path()) else {
        return reject(StatusCode::NOT_FOUND);
    };
    let challenge = HeaderValue::from_static(match endpoint {
        Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => "Basic realm=\"setjoin-drive-git\"",
        Endpoint::Eas if matches!(provider, BoundProvider::Mailbox(_)) => {
            "Bearer realm=\"mailserver\""
        }
        Endpoint::Eas => "Basic realm=\"mailserver\"",
        _ => "Negotiate, Bearer realm=\"mailserver\"",
    });
    let mapi = matches!(endpoint, Endpoint::Mapi);
    let result = match provider {
        BoundProvider::Mailbox(backend) => match gate {
            Some(gate) => backend.dispatch(gate, endpoint, req, ctx, id.clone()).await,
            None => return reject(StatusCode::SERVICE_UNAVAILABLE),
        },
        BoundProvider::Service(service) => {
            service
                .dispatch_request(endpoint, req, ctx, id.clone())
                .await
        }
        BoundProvider::Explicit(provider) if credential(req.headers()).is_some() => {
            match provider.authenticate(endpoint, req.headers(), ctx).await {
                Ok(mut session) if session.admits(endpoint) => {
                    req.extensions_mut().insert(session.authenticated);
                    Ok(router.dispatch(req, ctx, &id, session.host.as_mut()).await)
                }
                Ok(_) => Err(ExchangeDenial::Forbidden),
                Err(denial) => Err(denial),
            }
        }
        BoundProvider::Explicit(_) => Err(ExchangeDenial::Unauthorized),
    };
    let mut reply = match result {
        Ok(reply) => reply,
        Err(ExchangeDenial::Unauthorized) => reject(StatusCode::UNAUTHORIZED),
        Err(ExchangeDenial::Forbidden) => reject(StatusCode::FORBIDDEN),
    };
    if reply.status() == StatusCode::UNAUTHORIZED {
        reply
            .headers_mut()
            .entry(WWW_AUTHENTICATE)
            .or_insert(challenge);
    }
    if mapi
        && matches!(
            reply.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        )
    {
        reply
            .headers_mut()
            .entry("x-responsecode")
            .or_insert(HeaderValue::from_static("1"));
    }
    // The HTTP ID belongs to this request even if an adapter minted its own.
    // Leave MAPI X-RequestId and all other service headers intact.
    reply.headers_mut().insert("x-request-id", http_id);
    reply
}

// Some protocol adapters emit their own responses without an HTTP ID.
// MAPI's X-RequestId is a separate protocol field.
pub(super) fn with_request_id(mut reply: Response<Body>, id: &str) -> Response<Body> {
    let valid = !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b > 32 && b < 127);
    let Some(Ok(value)) = valid.then(|| HeaderValue::from_str(id)) else {
        // A direct service caller violated the validated-ID contract. Keep
        // the protocol result and any existing ID. Never log the input.
        eprintln!("Exchange dispatch received an invalid HTTP request ID");
        return reply;
    };
    reply.headers_mut().insert("x-request-id", value);
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_service_host::ExchangeService;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::header::{ALLOW, RETRY_AFTER};
    use setjoin_authz::clientip::ClientIdentity;
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

    const URI: &str = "/mapi/emsmdb/?MailboxId=user%40example.org";
    const MAPI_ID: &str = "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23";

    fn context() -> RequestContext {
        RequestContext {
            identity: ClientIdentity {
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        }
    }

    fn request() -> Request<Body> {
        Request::post(URI)
            .header(COOKIE, "ignored")
            .header("x-request-id", "http-id")
            .header("x-requestid", MAPI_ID)
            .header("x-correlation-id", "client-trace")
            .header("x-test", "first")
            .header("x-test", "second")
            .extension(42_u32)
            .body(
                Full::new(Bytes::from_static(b"\x00\xff"))
                    .map_err(|e| match e {})
                    .boxed(),
            )
            .unwrap()
    }

    enum Service {
        Reply(StatusCode),
        Unauthorized,
        Forbidden,
    }

    impl ExchangeService for Service {
        fn dispatch_request<'a>(
            &'a self,
            endpoint: Endpoint<'a>,
            request: Request<Body>,
            ctx: &'a RequestContext,
            id: String,
        ) -> AuthFuture<'a, Result<Response<Body>, ExchangeDenial>> {
            Box::pin(async move {
                assert_eq!(endpoint, Endpoint::Mapi);
                assert_eq!(ctx.identity.proto, "https");
                assert_eq!(request.method(), hyper::Method::POST);
                assert_eq!(request.uri().path_and_query().unwrap().as_str(), URI);
                assert_eq!(request.extensions().get::<u32>(), Some(&42));
                let headers = request.headers();
                assert!(!headers.contains_key(COOKIE));
                assert_eq!(headers.get_all("x-request-id").iter().count(), 1);
                assert_eq!(headers["x-request-id"], id);
                assert_eq!(headers["x-requestid"], MAPI_ID);
                assert_eq!(headers["x-correlation-id"], "client-trace");
                assert_eq!(headers.get_all("x-test").iter().count(), 2);
                let status = match self {
                    Self::Unauthorized => return Err(ExchangeDenial::Unauthorized),
                    Self::Forbidden => return Err(ExchangeDenial::Forbidden),
                    Self::Reply(status) => *status,
                };
                let mut reply = Response::builder()
                    .status(status)
                    .header("x-requestid", MAPI_ID)
                    .header("x-correlation-id", "service-trace")
                    .header("x-responsecode", "5")
                    .header("x-service-id", id);
                if status == StatusCode::UNAUTHORIZED {
                    reply = reply
                        .header(WWW_AUTHENTICATE, "Negotiate")
                        .header(WWW_AUTHENTICATE, "Bearer");
                }
                if status == StatusCode::METHOD_NOT_ALLOWED {
                    reply = reply.header(ALLOW, "POST");
                }
                if status == StatusCode::TOO_MANY_REQUESTS {
                    reply = reply.header(RETRY_AFTER, "7");
                }
                Ok(reply.body(request.into_body()).unwrap())
            })
        }
    }

    async fn send(service: Service, req: Request<Body>) -> Response<Body> {
        dispatch(
            &ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL),
            &BoundProvider::Service(Arc::new(service)),
            None,
            req,
            &context(),
        )
        .await
    }

    #[tokio::test]
    async fn full_request_preserves_protocol_responses_and_distinct_ids() {
        for status in [
            StatusCode::OK,
            StatusCode::PARTIAL_CONTENT,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::NOT_IMPLEMENTED,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let reply = send(Service::Reply(status), request()).await;
            assert_eq!(reply.status(), status);
            let headers = reply.headers();
            assert_eq!(headers["x-request-id"], "http-id");
            assert_eq!(headers["x-service-id"], "http-id");
            assert_eq!(headers["x-requestid"], MAPI_ID);
            assert_eq!(headers["x-correlation-id"], "service-trace");
            assert_eq!(headers["x-responsecode"], "5");
            if status == StatusCode::UNAUTHORIZED {
                let mut challenges = headers.get_all(WWW_AUTHENTICATE).iter();
                assert_eq!(challenges.next().unwrap(), "Negotiate");
                assert_eq!(challenges.next().unwrap(), "Bearer");
                assert!(challenges.next().is_none());
            } else {
                assert!(!headers.contains_key(WWW_AUTHENTICATE));
            }
            if status == StatusCode::METHOD_NOT_ALLOWED {
                assert_eq!(headers[ALLOW], "POST");
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(headers[RETRY_AFTER], "7");
            }
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&bytes[..], b"\x00\xff");
        }
    }

    #[tokio::test]
    async fn admission_denials_and_disabled_paths_remain_distinct() {
        for (service, status) in [
            (Service::Unauthorized, StatusCode::UNAUTHORIZED),
            (Service::Forbidden, StatusCode::FORBIDDEN),
        ] {
            let reply = send(service, request()).await;
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers()["x-request-id"], "http-id");
            assert_eq!(reply.headers()["x-responsecode"], "1");
            assert_eq!(
                reply.headers().contains_key(WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
        }
        let reply = dispatch(
            &ExchangeProtocolRouter::default(),
            &BoundProvider::Service(Arc::new(Service::Unauthorized)),
            None,
            request(),
            &context(),
        )
        .await;
        assert_eq!(reply.status(), StatusCode::NOT_FOUND);
        assert_eq!(reply.headers()["x-request-id"], "http-id");
        assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
        assert!(!reply.headers().contains_key("x-responsecode"));
    }

    #[tokio::test]
    async fn missing_mailbox_gate_returns_correlated_service_unavailable() {
        let pool = setjoin_pg::AppPool::from_dsn("application_name=setjoin_exchange", 1).unwrap();
        let factory = setjoin_authz::principals::TxFactory::new(pool);
        let backend =
            crate::exchange_backend::ProductionExchangeBackend::new(&factory, None).unwrap();
        let reply = dispatch(
            &ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL),
            &BoundProvider::Mailbox(Arc::new(backend)),
            None,
            request(),
            &context(),
        )
        .await;
        assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.headers()["x-request-id"], "http-id");
        assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
    }

    #[tokio::test]
    async fn missing_invalid_and_ambiguous_ids_get_one_shared_replacement() {
        let random = [7; 16];
        let fallback = request_id(None, random);
        assert_eq!(
            dispatch_id(request().headers(), None).as_deref(),
            Some("http-id")
        );
        for values in [vec![], vec!["a b"], vec!["first", "second"]] {
            let mut req = request();
            req.headers_mut().remove("x-request-id");
            for value in values {
                req.headers_mut()
                    .append("x-request-id", HeaderValue::from_static(value));
            }
            assert_eq!(dispatch_id(req.headers(), None), None);
            assert_eq!(dispatch_id(req.headers(), Some(random)).unwrap(), fallback);
            let reply = send(Service::Reply(StatusCode::OK), req).await;
            let headers = reply.headers();
            assert_eq!(headers["x-request-id"].len(), 36);
            assert_eq!(headers["x-service-id"], headers["x-request-id"]);
            assert_eq!(headers["x-requestid"], MAPI_ID);
        }
    }

    #[tokio::test]
    async fn non_ascii_request_id_is_replaced_with_one_shared_uuid() {
        let mut req = request();
        let value = HeaderValue::from_bytes(b"caf\xc3\xa9").unwrap();
        req.headers_mut().insert("x-request-id", value);
        assert_eq!(dispatch_id(req.headers(), None), None);

        let reply = send(Service::Reply(StatusCode::OK), req).await;
        assert_eq!(reply.status(), StatusCode::OK);
        let headers = reply.headers();
        let id = headers["x-request-id"].to_str().unwrap();
        assert_eq!(setjoin_contracts::ids::parse_uuid(id).as_deref(), Some(id));
        assert_eq!(headers["x-service-id"], id);
        assert_eq!(headers["x-requestid"], MAPI_ID);
    }

    #[test]
    fn invalid_direct_service_id_keeps_the_existing_error_and_headers() {
        let mut reply = Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .header("x-request-id", "existing")
            .header("x-requestid", MAPI_ID)
            .body(Body::default())
            .unwrap();
        for id in ["", "a b", "invalid\r\nid", "caf\u{00e9}", &"a".repeat(65)] {
            reply = with_request_id(reply, id);
            assert_eq!(reply.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(reply.headers()["x-request-id"], "existing");
            assert_eq!(reply.headers()["x-requestid"], MAPI_ID);
        }
        let limit = "a".repeat(64);
        let reply = with_request_id(reply, &limit);
        assert_eq!(reply.headers()["x-request-id"], limit);
    }

    #[test]
    fn matching_keys_without_a_mailbox_principal_do_not_authorize_eas_or_oab() {
        struct Unbound;
        impl ProtocolHost for Unbound {}
        let key = AuthorityKey {
            actor: ActorId::new(1).unwrap(),
            scope: ResourceScope::Mailbox(MailboxId::new(2).unwrap()),
            generation: Generation(1),
        };
        let session = ExchangeSession {
            authenticated: key,
            current: key,
            host: Box::new(Unbound),
        };
        assert!(!session.admits(Endpoint::Eas));
        assert!(!session.admits(Endpoint::Oab("oab.xml")));
    }
}
