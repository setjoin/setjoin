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

// The gateway advertises Negotiate and accepts NTLM only within that handshake.
// The lower-level router also supports hosts that verify standalone NTLM.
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
    dispatch_with(
        router,
        uri.path(),
        req,
        ctx,
        false,
        |endpoint, mut req, id| async move {
            credential(req.headers()).ok_or(ExchangeDenial::Unauthorized)?;
            let mut session = provider.authenticate(endpoint, req.headers(), ctx).await?;
            if !session.admits(endpoint) {
                return Err(ExchangeDenial::Forbidden);
            }
            req.extensions_mut().insert(session.authenticated);
            Ok(router.dispatch(req, ctx, &id, session.host.as_mut()).await)
        },
    )
    .await
}

// Borrow the endpoint from the caller's URI snapshot so the callback returns
// one concrete Send future while taking ownership of the request stream.
pub(super) async fn dispatch_with<'a, F>(
    router: &ExchangeProtocolRouter,
    path: &'a str,
    mut req: Request<Body>,
    ctx: &RequestContext,
    mailbox_backend: bool,
    dispatch: impl FnOnce(Endpoint<'a>, Request<Body>, String) -> F + Send,
) -> Response<Body>
where
    F: Future<Output = Result<Response<Body>, ExchangeDenial>> + Send,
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
    let challenge = HeaderValue::from_static(match endpoint {
        Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => "Basic realm=\"setjoin-drive-git\"",
        Endpoint::Eas if mailbox_backend => "Bearer realm=\"mailserver\"",
        Endpoint::Eas => "Basic realm=\"mailserver\"",
        _ => "Negotiate, Bearer realm=\"mailserver\"",
    });
    let mapi = matches!(endpoint, Endpoint::Mapi);
    let mut reply = match dispatch(endpoint, req, id.clone()).await {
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
    use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

    const MAPI_ID: &str = "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23";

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
