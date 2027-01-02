//! Explicit provider admission and common Exchange HTTP response handling.
//! Keep this module independent of concrete server backends so the adapter
//! conformance suites can exercise the same gateway boundary.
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
use setjoin_identity::exchange_auth_profile::AuthMechanism;
use std::future::Future;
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

#[derive(Clone, Copy)]
pub enum ExchangeDenial {
    Unauthorized,
    /// Only for a verifier enabled by trusted tenant and TLS policy on this
    /// route. The built-in Bearer backends must use plain Unauthorized.
    UnauthorizedWithLegacyAuth(AuthMechanism),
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
    /// Report a working legacy verifier for this exact route (including
    /// separate EMSMDB and NSPI policy). Require verified TLS 1.2+ and, for
    /// Basic, explicit tenant opt-in. Never infer support from client headers.
    /// The authenticated host must still enforce the live protocol profile.
    fn legacy_auth(&self, _path: &str, _ctx: &RequestContext) -> Option<AuthMechanism> {
        None
    }

    fn authenticate<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        headers: &'a HeaderMap,
        ctx: &'a RequestContext,
    ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>>;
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

// Syntax only. In particular, a standalone NTLM token still needs an opted-in
// verifier and must never be sent to OAuth introspection.
fn credential(headers: &HeaderMap) -> Option<(&str, &str)> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    if values.next().is_some()
        || token.is_empty()
        || token.bytes().any(|b| b.is_ascii_whitespace() || b == b',')
        || !["Bearer", "Basic", "Negotiate", "NTLM"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        return None;
    }
    Some((scheme, token))
}

fn challenge(endpoint: Endpoint<'_>, legacy: Option<AuthMechanism>) -> HeaderValue {
    use AuthMechanism::{BasicOverTls, NegotiateNtlm};
    HeaderValue::from_static(match (endpoint, legacy) {
        (Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_), _) => "Basic realm=\"setjoin-drive-git\"",
        (Endpoint::Autodiscover | Endpoint::Ews, Some(BasicOverTls)) => {
            "Basic realm=\"mailserver\", Bearer realm=\"mailserver\""
        }
        (Endpoint::Eas, Some(BasicOverTls)) => "Basic realm=\"mailserver\"",
        (Endpoint::Mapi | Endpoint::Oab(_), Some(NegotiateNtlm)) => "NTLM",
        _ => "Bearer realm=\"mailserver\"",
    })
}

// Never let the policy gate and the service select different IDs from a
// repeated field. The wire helper replaces invalid or absent IDs with a UUID.
pub(super) fn dispatch_id(headers: &HeaderMap, random: Option<[u8; 16]>) -> Option<String> {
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
    provider: &dyn ExchangeHostProvider,
    req: Request<Body>,
    ctx: &RequestContext,
) -> Response<Body> {
    let uri = req.uri().clone();
    dispatch_with_policy(
        router,
        uri.path(),
        req,
        ctx,
        |endpoint, mut req, id| async move {
            let exchange = !matches!(endpoint, Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_));
            let legacy = if ctx.identity.proto == "https" && exchange {
                provider.legacy_auth(req.uri().path(), ctx)
            } else {
                None
            };
            let unauthorized = legacy.map_or(
                ExchangeDenial::Unauthorized,
                ExchangeDenial::UnauthorizedWithLegacyAuth,
            );
            let (scheme, _) = credential(req.headers()).ok_or(unauthorized)?;
            // XML, SOAP and both JSON paths share one endpoint. Check the
            // exact HTTPS path before handing a password to that verifier.
            if endpoint == Endpoint::Autodiscover
                && scheme.eq_ignore_ascii_case("Basic")
                && legacy != Some(AuthMechanism::BasicOverTls)
            {
                return Err(unauthorized);
            }
            if scheme.eq_ignore_ascii_case("NTLM")
                && (!matches!(endpoint, Endpoint::Mapi | Endpoint::Oab(_))
                    || legacy != Some(AuthMechanism::NegotiateNtlm))
            {
                return Err(unauthorized);
            }
            let mut session = match provider.authenticate(endpoint, req.headers(), ctx).await {
                Err(
                    ExchangeDenial::Unauthorized | ExchangeDenial::UnauthorizedWithLegacyAuth(_),
                ) => {
                    return Err(unauthorized);
                }
                result => result?,
            };
            if !session.admits(endpoint) {
                return Err(ExchangeDenial::Forbidden);
            }
            req.extensions_mut().insert(session.authenticated);
            let mut reply = router.dispatch(req, ctx, &id, session.host.as_mut()).await;
            if exchange && reply.status() == StatusCode::UNAUTHORIZED {
                // The router's generic denial has no knowledge of this route's
                // verifiers. Full-request service continuations bypass this path.
                reply.headers_mut().remove(WWW_AUTHENTICATE);
            }
            Ok((reply, legacy))
        },
    )
    .await
}

// Borrow the endpoint from the caller's URI snapshot so the callback returns
// one concrete Send future while taking ownership of the request stream.
pub(super) async fn dispatch_with<'a, F>(
    router: &ExchangeProtocolRouter,
    path: &'a str,
    req: Request<Body>,
    ctx: &RequestContext,
    _mailbox_backend: bool,
    dispatch: impl FnOnce(Endpoint<'a>, Request<Body>, String) -> F + Send,
) -> Response<Body>
where
    F: Future<Output = Result<Response<Body>, ExchangeDenial>> + Send,
{
    // Backend selection alone says nothing about legacy authentication.
    dispatch_with_policy(router, path, req, ctx, |endpoint, mut req, id| async move {
        if endpoint == Endpoint::Autodiscover {
            router.restrict_discovery(&mut req);
        }
        dispatch(endpoint, req, id).await.map(|reply| (reply, None))
    })
    .await
}

async fn dispatch_with_policy<'a, F>(
    router: &ExchangeProtocolRouter,
    path: &'a str,
    mut req: Request<Body>,
    ctx: &RequestContext,
    dispatch: impl FnOnce(Endpoint<'a>, Request<Body>, String) -> F + Send,
) -> Response<Body>
where
    F: Future<Output = Result<(Response<Body>, Option<AuthMechanism>), ExchangeDenial>> + Send,
{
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
    if path != req.uri().path() || !router.matches(path) {
        return reject(StatusCode::NOT_FOUND);
    }
    let Some(endpoint) = ExchangeProtocolRouter::recognize(path) else {
        return reject(StatusCode::NOT_FOUND);
    };
    let https = ctx.identity.proto == "https";
    let (mut reply, legacy) = match dispatch(endpoint, req, id.clone()).await {
        Ok(result) => result,
        Err(ExchangeDenial::Unauthorized) => (reject(StatusCode::UNAUTHORIZED), None),
        Err(ExchangeDenial::UnauthorizedWithLegacyAuth(mechanism)) => {
            (reject(StatusCode::UNAUTHORIZED), Some(mechanism))
        }
        Err(ExchangeDenial::Forbidden) => (reject(StatusCode::FORBIDDEN), None),
    };
    // EWS also uses the route policy on full-request service denials. Other
    // services can supply handshake continuations and Git owns its challenges.
    if reply.status() == StatusCode::UNAUTHORIZED
        && (endpoint == Endpoint::Ews || !reply.headers().contains_key(WWW_AUTHENTICATE))
    {
        let legacy = legacy.filter(|_| https);
        reply
            .headers_mut()
            .insert(WWW_AUTHENTICATE, challenge(endpoint, legacy));
    }
    if endpoint == Endpoint::Autodiscover
        && https
        && (reply.status().is_success() || reply.status() == StatusCode::UNAUTHORIZED)
    {
        // POX, SOAP and JSON share the same enabled discovery service.
        for name in ["x-soap-enabled", "x-oauth-enabled"] {
            reply
                .headers_mut()
                .entry(name)
                .or_insert(HeaderValue::from_static("True"));
        }
    }
    if endpoint == Endpoint::Mapi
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
pub(crate) fn with_request_id(mut reply: Response<Body>, id: &str) -> Response<Body> {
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
    use hyper::Method;
    use setjoin_authz::clientip::ClientIdentity;
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MAPI_ID: &str = "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23";
    const BEARER: &str = r#"Bearer realm="mailserver""#;

    fn context(proto: &'static str) -> RequestContext {
        RequestContext {
            identity: ClientIdentity {
                client_ip: std::net::Ipv4Addr::UNSPECIFIED.into(),
                proto,
            },
        }
    }

    #[tokio::test]
    async fn https_challenges_require_a_route_verifier_and_preserve_mapi_denials() {
        use AuthMechanism::{BasicOverTls, NegotiateNtlm};
        const DISCOVERY: &str = r#"Basic realm="mailserver", Bearer realm="mailserver""#;
        const BASIC: &str = r#"Basic realm="mailserver""#;
        const EAS: &str = "/Microsoft-Server-ActiveSync";
        const XML: &str = "/Autodiscover/Autodiscover.xml";
        const SOAP: &str = "/autodiscover/autodiscover.svc";
        const JSON: &str = "/autodiscover/autodiscover.json";
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);
        for (method, path, mechanism, expected) in [
            (Method::POST, XML, BasicOverTls, DISCOVERY),
            (Method::POST, SOAP, BasicOverTls, DISCOVERY),
            (Method::GET, JSON, BasicOverTls, DISCOVERY),
            (Method::POST, "/EWS/Exchange.asmx", BasicOverTls, DISCOVERY),
            (Method::OPTIONS, EAS, BasicOverTls, BASIC),
            (Method::POST, EAS, BasicOverTls, BASIC),
            (Method::POST, "/mapi/emsmdb/", NegotiateNtlm, "NTLM"),
            (Method::POST, "/mapi/nspi/", NegotiateNtlm, "NTLM"),
            (Method::GET, "/OAB/oab.xml", NegotiateNtlm, "NTLM"),
        ] {
            for enabled in [false, true] {
                let req = Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header("x-request-id", "probe")
                    .body(Body::default())
                    .unwrap();
                let denial = if enabled {
                    ExchangeDenial::UnauthorizedWithLegacyAuth(mechanism)
                } else {
                    ExchangeDenial::Unauthorized
                };
                let reply =
                    dispatch_with(&router, path, req, &context("https"), true, |_, _, _| {
                        std::future::ready(Err(denial))
                    })
                    .await;
                assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{path}");
                let headers = reply.headers();
                assert_eq!(headers["x-request-id"], "probe");
                assert_eq!(headers.get_all(WWW_AUTHENTICATE).iter().count(), 1);
                assert_eq!(
                    headers[WWW_AUTHENTICATE],
                    if enabled { expected } else { BEARER },
                    "{path}"
                );
                assert_eq!(
                    headers.get("x-responsecode").map(HeaderValue::as_bytes),
                    path.starts_with("/mapi/").then_some(b"1".as_slice())
                );
                for name in ["x-soap-enabled", "x-oauth-enabled"] {
                    assert_eq!(
                        headers.get(name).map(HeaderValue::as_bytes),
                        matches!(path, XML | SOAP | JSON).then_some(b"True".as_slice())
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn ews_service_denials_replace_all_challenges_with_the_route_policy() {
        const BASIC_AND_BEARER: &str = r#"Basic realm="mailserver", Bearer realm="mailserver""#;
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);
        let path = "/EWS/Exchange.asmx";
        let basic = Some(AuthMechanism::BasicOverTls);
        for (proto, legacy, expected) in [
            ("https", None, BEARER),
            ("http", basic, BEARER),
            ("https", basic, BASIC_AND_BEARER),
        ] {
            let req = Request::post(path)
                .header("x-request-id", "ews-revoked")
                .body(Body::default())
                .unwrap();
            let reply = dispatch_with_policy(&router, path, req, &context(proto), |_, _, _| {
                let reply = Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(WWW_AUTHENTICATE, "Negotiate")
                    .header(WWW_AUTHENTICATE, BEARER)
                    .header("x-request-id", "adapter-id")
                    .header("x-correlation-id", "service-trace")
                    .body(Body::default())
                    .unwrap();
                std::future::ready(Ok((reply, legacy)))
            })
            .await;
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            let headers = reply.headers();
            assert_eq!(headers.get_all(WWW_AUTHENTICATE).iter().count(), 1);
            assert_eq!(headers[WWW_AUTHENTICATE], expected);
            assert_eq!(headers["x-request-id"], "ews-revoked");
            assert_eq!(headers["x-correlation-id"], "service-trace");
        }
    }

    #[tokio::test]
    async fn full_request_handshake_continuations_keep_their_tokens_and_distinct_ids() {
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);
        for (path, continuation) in [
            ("/mapi/emsmdb/", "NTLM TlRMTVNTUAACAAAA"),
            ("/mapi/nspi/", "Negotiate YII="),
            ("/OAB/oab.xml", "NTLM TlRMTVNTUAACAAAA"),
        ] {
            let req = Request::builder()
                .method(if path.starts_with("/mapi/") {
                    Method::POST
                } else {
                    Method::GET
                })
                .uri(path)
                .header("x-request-id", "handshake")
                .body(Body::default())
                .unwrap();
            let reply = dispatch_with(&router, path, req, &context("https"), false, |_, _, _| {
                let mut reply = Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(WWW_AUTHENTICATE, continuation)
                    .header("x-request-id", "adapter");
                if path.starts_with("/mapi/") {
                    reply = reply.header("x-requestid", MAPI_ID);
                }
                std::future::ready(Ok(reply.body(Body::default()).unwrap()))
            })
            .await;
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            let headers = reply.headers();
            assert_eq!(headers.get_all(WWW_AUTHENTICATE).iter().count(), 1);
            assert_eq!(headers[WWW_AUTHENTICATE], continuation);
            assert_eq!(headers["x-request-id"], "handshake");
            if path.starts_with("/mapi/") {
                assert_eq!(headers["x-requestid"], MAPI_ID);
                assert_eq!(headers["x-responsecode"], "1");
            }
        }
    }

    #[tokio::test]
    async fn discovery_capabilities_preserve_service_headers_and_stay_off_disabled_routes() {
        let path = "/autodiscover/autodiscover.json/v1.0/user%40example.org";
        for enabled in [false, true] {
            let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
                autodiscover: enabled,
                ..Default::default()
            });
            let req = Request::get(path).body(Body::default()).unwrap();
            let reply = dispatch_with(&router, path, req, &context("https"), false, |_, _, _| {
                assert!(enabled);
                let mut reply = Response::new(Body::default());
                reply
                    .headers_mut()
                    .insert("x-oauth-enabled", HeaderValue::from_static("False"));
                std::future::ready(Ok(reply))
            })
            .await;
            assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
            if enabled {
                assert_eq!(reply.status(), StatusCode::OK);
                assert_eq!(reply.headers()["x-soap-enabled"], "True");
                assert_eq!(reply.headers()["x-oauth-enabled"], "False");
            } else {
                assert_eq!(reply.status(), StatusCode::NOT_FOUND);
                assert!(!reply.headers().contains_key("x-soap-enabled"));
                assert!(!reply.headers().contains_key("x-oauth-enabled"));
            }
        }
    }

    #[tokio::test]
    async fn autodiscover_basic_credentials_reach_only_the_exact_https_verifier() {
        use http_body_util::{BodyExt, StreamBody};
        use hyper::header::ALLOW;
        use setjoin_http_adapters::BoxError;

        const BASIC: &str = "bAsIc YTpi";
        const PATHS: [&str; 4] = [
            "/Autodiscover/Autodiscover.xml",
            "/autodiscover/autodiscover.svc",
            "/Autodiscover/Autodiscover.json?Email=a%40example.org&Protocol=EWS",
            "/autodiscover/autodiscover.json/v1.0/a%40example.org?Protocol=EWS",
        ];
        struct Verifier {
            path: &'static str,
            calls: AtomicUsize,
        }
        impl ExchangeHostProvider for Verifier {
            fn legacy_auth(&self, path: &str, ctx: &RequestContext) -> Option<AuthMechanism> {
                assert_eq!(ctx.identity.proto, "https");
                (path == self.path).then_some(AuthMechanism::BasicOverTls)
            }

            fn authenticate<'a>(
                &'a self,
                endpoint: Endpoint<'a>,
                headers: &'a HeaderMap,
                _: &'a RequestContext,
            ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>> {
                assert_eq!(endpoint, Endpoint::Autodiscover);
                assert_eq!(headers[AUTHORIZATION], BASIC);
                assert!(!headers.contains_key(COOKIE));
                self.calls.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Err(ExchangeDenial::Unauthorized) })
            }
        }
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);
        for supported in PATHS {
            let provider = Verifier {
                path: supported.split('?').next().unwrap(),
                calls: AtomicUsize::new(0),
            };
            for path in PATHS.into_iter().chain([
                "/autodiscover/autodiscover.xml",
                "/Autodiscover/scp",
                "/Autodiscover/srv",
            ]) {
                for proto in ["https", "http"] {
                    let eligible = proto == "https" && path == supported;
                    type Frame = Result<hyper::body::Frame<bytes::Bytes>, BoxError>;
                    let frames = futures_util::stream::poll_fn::<Frame, _>(|_| {
                        panic!("denied discovery body was polled")
                    });
                    let req = Request::post(path)
                        .header(AUTHORIZATION, BASIC)
                        .header(COOKIE, "ignored")
                        .body(StreamBody::new(frames).boxed())
                        .unwrap();
                    let reply = dispatch(&router, &provider, req, &context(proto)).await;
                    assert_eq!(
                        provider.calls.swap(0, Ordering::Relaxed),
                        usize::from(eligible),
                        "{proto} {path}"
                    );
                    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
                    assert!(!reply.headers().contains_key(ALLOW));
                    assert_eq!(reply.headers().get_all(WWW_AUTHENTICATE).iter().count(), 1);
                    assert_eq!(
                        reply.headers()[WWW_AUTHENTICATE],
                        if eligible {
                            r#"Basic realm="mailserver", Bearer realm="mailserver""#
                        } else {
                            BEARER
                        }
                    );
                    assert!(reply
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .is_empty());
                }
            }
        }
    }

    #[tokio::test]
    async fn standalone_ntlm_requires_one_credential_and_an_enabled_https_verifier() {
        struct Verifier(AtomicUsize);
        impl ExchangeHostProvider for Verifier {
            fn legacy_auth(&self, path: &str, _: &RequestContext) -> Option<AuthMechanism> {
                (path == "/mapi/nspi/").then_some(AuthMechanism::NegotiateNtlm)
            }

            fn authenticate<'a>(
                &'a self,
                endpoint: Endpoint<'a>,
                headers: &'a HeaderMap,
                _: &'a RequestContext,
            ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>> {
                assert_eq!(endpoint, Endpoint::Mapi);
                assert_eq!(headers[AUTHORIZATION], "nTlM opaque");
                assert!(!headers.contains_key(COOKIE));
                self.0.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Err(ExchangeDenial::Unauthorized) })
            }
        }
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);
        let provider = Verifier(AtomicUsize::new(0));
        let nspi = "/mapi/nspi/";
        for (proto, path, values, calls) in [
            ("https", nspi, vec![], 0),
            ("https", nspi, vec!["NTLM "], 0),
            ("https", nspi, vec!["NTLM a, Bearer b"], 0),
            ("https", nspi, vec!["NTLM a", "NTLM b"], 0),
            ("http", nspi, vec!["NTLM opaque"], 0),
            ("https", "/mapi/emsmdb/", vec!["NTLM opaque"], 0),
            ("https", nspi, vec!["nTlM opaque"], 1),
        ] {
            let mut req = Request::post(path).header(COOKIE, "ignored");
            for value in values {
                req = req.header(AUTHORIZATION, value);
            }
            let req = req.body(Body::default()).unwrap();
            let reply = dispatch(&router, &provider, req, &context(proto)).await;
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(provider.0.swap(0, Ordering::Relaxed), calls);
            assert_eq!(
                reply.headers()[WWW_AUTHENTICATE],
                if proto == "https" && path == nspi {
                    "NTLM"
                } else {
                    BEARER
                }
            );
        }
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
