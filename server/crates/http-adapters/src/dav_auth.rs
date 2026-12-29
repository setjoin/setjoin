//! Shared HTTP Basic (#355a) and Kerberos/SPNEGO Negotiate (#355b) credential
//! verification for DAV and native Drive token routes.
use crate::{http_gate::capture_device_proof_body, Body, RequestContext};
use base64::{engine::general_purpose::STANDARD, Engine};
use hyper::{header, HeaderMap, Request, Response};
use setjoin_authz::{
    auth_chain::Chain,
    basic::PasswordCache,
    kerberos::KerberosValidator,
    policy_gate::{
        BoxFuture as GateBoxFuture, GateAdmission, GateCredential, GateDenial, GateRequest,
        GateThreatAction, GateThreatMeta, PolicyGate, ProtocolSurface, ThreatAdapter,
    },
    principals::{TxFactory, UserPrincipal},
    token::{self, KeySource},
};
use setjoin_threat::{ConnectionMeta, ThreatAction, ThreatGate};
use std::{sync::Arc, time::Duration};

pub struct ThreatBridge(pub Arc<dyn ThreatGate>);

impl ThreatBridge {
    fn to_meta(meta: &GateThreatMeta) -> ConnectionMeta {
        ConnectionMeta {
            source_ip: meta.source_ip.clone(),
            username: meta.username.clone(),
            protocol: meta.protocol.clone(),
            user_agent: meta.user_agent.clone(),
            user_id: meta.user_id,
            app_password: meta.app_password,
            device_bound: meta.device_bound,
            ..Default::default()
        }
    }

    fn from_action(action: ThreatAction) -> GateThreatAction {
        match action {
            ThreatAction::Allow => GateThreatAction::Allow,
            ThreatAction::Reject => GateThreatAction::Reject,
            ThreatAction::Tarpitted => GateThreatAction::Tarpitted,
            ThreatAction::RateLimited => GateThreatAction::RateLimited,
        }
    }
}

impl ThreatAdapter for ThreatBridge {
    fn intercept<'a>(
        &'a self,
        meta: &'a GateThreatMeta,
    ) -> GateBoxFuture<'a, (GateThreatAction, Duration)> {
        let cm = Self::to_meta(meta);
        Box::pin(async move {
            let (action, delay) = self.0.intercept(&cm).await;
            (Self::from_action(action), delay)
        })
    }

    fn check_account_lockout<'a>(
        &'a self,
        meta: &'a GateThreatMeta,
    ) -> GateBoxFuture<'a, (GateThreatAction, Duration)> {
        let cm = Self::to_meta(meta);
        Box::pin(async move {
            let (action, delay) = self.0.check_account_lockout(&cm).await;
            (Self::from_action(action), delay)
        })
    }

    fn record_result<'a>(
        &'a self,
        meta: &'a GateThreatMeta,
        success: bool,
        user_id: i64,
    ) -> GateBoxFuture<'a, ()> {
        let cm = Self::to_meta(meta);
        Box::pin(async move { self.0.record_result(&cm, success, user_id).await })
    }

    fn record_ip_failure<'a>(&'a self, meta: &'a GateThreatMeta) -> GateBoxFuture<'a, ()> {
        let cm = Self::to_meta(meta);
        Box::pin(async move { self.0.record_ip_failure(&cm).await })
    }

    fn evaluate_post_auth<'a>(
        &'a self,
        meta: &'a mut GateThreatMeta,
    ) -> GateBoxFuture<'a, (GateThreatAction, String)> {
        let mut cm = Self::to_meta(meta);
        Box::pin(async move {
            let (action, reason) = self.0.evaluate_post_auth(&mut cm).await;
            (Self::from_action(action), reason)
        })
    }
}

#[derive(Clone)]
pub struct DavBasicAuth {
    pub chain: Option<Arc<Chain>>,
    pub password_cache: Arc<PasswordCache>,
    pub threat: Option<Arc<dyn ThreatGate>>,
    pub kerberos: Option<Arc<dyn KerberosValidator>>,
}

impl Default for DavBasicAuth {
    fn default() -> Self {
        Self {
            chain: None,
            password_cache: Arc::new(PasswordCache::new()),
            threat: None,
            kerberos: None,
        }
    }
}

impl DavBasicAuth {
    fn build_gate<K: KeySource + 'static>(
        &self,
        tx_factory: &TxFactory,
        keys: Arc<K>,
        issuer: &str,
    ) -> PolicyGate<K> {
        let mut gate = PolicyGate::from_tx_factory(tx_factory.clone(), keys, issuer)
            .with_password_cache(self.password_cache.clone())
            .with_guest_allowlist(Arc::new(crate::http_gate::GatewayGuestAllowlist));
        if let Some(chain) = &self.chain {
            gate = gate.with_auth_chain(chain.clone());
        }
        if let Some(kerberos) = &self.kerberos {
            gate = gate.with_kerberos(kerberos.clone());
        }
        if let Some(threat) = &self.threat {
            gate = gate.with_threat(Arc::new(ThreatBridge(threat.clone())));
        }
        gate
    }

    /// Admit a DAV request (`CalDav` / `CardDav`) exclusively via [`PolicyGate`].
    #[allow(clippy::too_many_arguments)]
    pub async fn admit_dav<K: KeySource + 'static>(
        &self,
        gate: Option<&PolicyGate<K>>,
        tx_factory: &TxFactory,
        keys: &Arc<K>,
        issuer: &str,
        surface: ProtocolSurface,
        r: &mut Request<Body>,
        c: &RequestContext,
    ) -> Result<(setjoin_authz::Authorized, UserPrincipal), Response<Body>> {
        let owned;
        let gate = match gate {
            Some(g) => g,
            None => {
                owned = self.build_gate(tx_factory, keys.clone(), issuer);
                &owned
            }
        };
        let admission = match self
            .run_surface_gate(gate, Some(tx_factory), surface, r, c)
            .await
        {
            Ok(adm) => adm,
            Err((denial, denied_user)) => {
                return Err(map_dav_denial(surface, tx_factory, r, c, denial, denied_user).await);
            }
        };
        let auth = match admission.to_authorized(tx_factory.app_pool(), false).await {
            Ok(auth) => auth,
            Err(_) => {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                return Err(crate::caldav::reply(
                    500,
                    String::new(),
                    None,
                    c.identity.proto,
                    id,
                ));
            }
        };
        let Ok(user_principal) = admission.mint_user(tx_factory).await else {
            let id = crate::jmap::reply::request_id(
                r.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or([0; 16]),
            );
            return Err(crate::caldav::reply(
                500,
                String::new(),
                None,
                c.identity.proto,
                id,
            ));
        };
        Ok((auth, user_principal))
    }

    /// Admit a `DriveNativeToken` request exclusively via [`PolicyGate`].
    pub async fn admit_drive_native<K: KeySource + 'static>(
        &self,
        gate: Option<&PolicyGate<K>>,
        tx_factory: &TxFactory,
        keys: &Arc<K>,
        issuer: &str,
        r: &mut Request<Body>,
        c: &RequestContext,
    ) -> Result<GateAdmission, Response<Body>> {
        let owned;
        let gate = match gate {
            Some(g) => g,
            None => {
                owned = self.build_gate(tx_factory, keys.clone(), issuer);
                &owned
            }
        };
        let had_jwt = token::presented(r.headers()).is_some()
            && !has_scheme(r.headers(), b"Basic ")
            && !has_scheme(r.headers(), b"Negotiate ");
        match self
            .run_surface_gate(
                gate,
                Some(tx_factory),
                ProtocolSurface::DriveNativeToken,
                r,
                c,
            )
            .await
        {
            Ok(adm) => Ok(adm),
            Err((denial, _)) => Err(map_drive_native_denial(r, c, denial, had_jwt).await),
        }
    }

    async fn run_surface_gate<K: KeySource + 'static>(
        &self,
        gate: &PolicyGate<K>,
        tx_factory: Option<&TxFactory>,
        surface: ProtocolSurface,
        r: &mut Request<Body>,
        c: &RequestContext,
    ) -> Result<GateAdmission, (GateDenial, Option<UserPrincipal>)> {
        if crate::http_gate::duplicate_authorization(r.headers()) {
            return Err((GateDenial::InvalidCredential, None));
        }
        let body_bytes = capture_device_proof_body(r).await;
        let full_path = r
            .uri()
            .path_and_query()
            .map_or("/", |pq| pq.as_str())
            .to_owned();
        let method = r.method().as_str().to_owned();
        let ua = r
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let headers = r.headers().clone();
        let tls_active = c.identity.proto == "https";
        let drive_path = surface == ProtocolSurface::DriveNativeToken;

        let has_bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h.strip_prefix("Bearer ").is_some_and(|s| !s.is_empty()));
        if let Some(raw_token) = token::presented(&headers) {
            let req = GateRequest {
                surface,
                credential: GateCredential::Jwt {
                    token: &raw_token,
                    from_cookie: !has_bearer,
                },
                client_ip: c.identity.client_ip,
                user_agent: &ua,
                method: &method,
                path: &full_path,
                scheme: c.identity.proto,
                allowed_origin_host: "",
                production: false,
                headers: Some(&headers),
                body: body_bytes.as_deref(),
                tls_active,
                require_tls: false,
                drive_path,
                required_app: None,
                now_secs: None,
            };
            match gate.admit_with_denied_user(&req, tx_factory).await {
                Ok(adm) => return Ok(adm),
                Err((GateDenial::InvalidCredential, _))
                    if !has_bearer
                        && (has_scheme(&headers, b"Negotiate ")
                            || has_scheme(&headers, b"Basic ")) => {}
                Err(err) => return Err(err),
            }
        }

        if has_scheme(&headers, b"Negotiate ") {
            if !self.chain.as_ref().is_some_and(|ch| ch.kerberos_allowed()) || !gate.has_kerberos()
            {
                return Err((GateDenial::AuthMethodDisabled("kerberos"), None));
            }
            if !gate.has_threat() {
                return Err((
                    GateDenial::Unavailable("threat gate unavailable".into()),
                    None,
                ));
            }
            let req = GateRequest {
                surface,
                credential: GateCredential::Negotiate { headers: &headers },
                client_ip: c.identity.client_ip,
                user_agent: &ua,
                method: &method,
                path: &full_path,
                scheme: c.identity.proto,
                allowed_origin_host: "",
                production: false,
                headers: Some(&headers),
                body: body_bytes.as_deref(),
                tls_active,
                require_tls: false,
                drive_path,
                required_app: None,
                now_secs: None,
            };
            return gate.admit_with_denied_user(&req, tx_factory).await;
        }

        if has_scheme(&headers, b"Basic ") {
            let Some((email, secret)) = parse_basic_header(&headers) else {
                return Err((GateDenial::InvalidCredential, None));
            };
            if !gate.has_threat() {
                if !self.chain.as_deref().is_none_or(Chain::basic_allowed) {
                    return Err((GateDenial::AuthMethodDisabled("basic"), None));
                }
                return Err((
                    GateDenial::Unavailable("threat gate unavailable".into()),
                    None,
                ));
            }
            let req = GateRequest {
                surface,
                credential: GateCredential::Password {
                    email: &email,
                    secret: &secret,
                },
                client_ip: c.identity.client_ip,
                user_agent: &ua,
                method: &method,
                path: &full_path,
                scheme: c.identity.proto,
                allowed_origin_host: "",
                production: false,
                headers: Some(&headers),
                body: body_bytes.as_deref(),
                tls_active,
                require_tls: false,
                drive_path,
                required_app: None,
                now_secs: None,
            };
            return gate.admit_with_denied_user(&req, tx_factory).await;
        }

        Err((GateDenial::InvalidCredential, None))
    }
}

async fn map_dav_denial(
    surface: ProtocolSurface,
    tx: &TxFactory,
    r: &Request<Body>,
    c: &RequestContext,
    denial: GateDenial,
    denied_user: Option<UserPrincipal>,
) -> Response<Body> {
    match denial {
        GateDenial::ThreatRejected { delay } => {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            crate::deny::unauthorized(r.headers(), c)
        }
        GateDenial::InvalidCredential
        | GateDenial::SpnegoFailed
        | GateDenial::TotpRefused
        | GateDenial::ThreatRateLimited
        | GateDenial::AuthMethodDisabled(_)
        | GateDenial::GuestRefused
        | GateDenial::GuestNotFound
        | GateDenial::AgentAccessDisabled
        | GateDenial::GuestInactive
        | GateDenial::MailboxBlocked
        | GateDenial::NoPrimaryMailbox
        | GateDenial::DeviceBoundRefused
        | GateDenial::MalformedSyntax(_) => crate::deny::unauthorized(r.headers(), c),
        GateDenial::SessionRevoked => {
            crate::deny::native_or_unauthorized(crate::deny::Refusal::Revoked, r.headers(), c)
        }
        GateDenial::DenylistUnavailable => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::middleware(
                401,
                "session_revoked",
                "Session verification unavailable — re-authenticate.",
            ),
            false,
        ),
        GateDenial::TokenBindingFailed => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::runtime_binding(),
            false,
        ),
        GateDenial::SignInFrequencyExpired => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::middleware(
                401,
                "sign_in_frequency",
                "Session expired — re-authenticate.",
            ),
            true,
        ),
        GateDenial::DeviceComplianceFailed { title, detail } => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::middleware(403, &title, &detail),
            false,
        ),
        GateDenial::DeviceRevoked => {
            let body = crate::problem::Problem::new(
                403,
                "This device's access has been revoked. Contact your administrator.",
            )
            .body();
            crate::http_gate::policy_response(r, c, hyper::StatusCode::FORBIDDEN, body, false)
        }
        GateDenial::DeviceLockdown => {
            let body = crate::problem::Problem::new(
                403,
                "device not enrolled — contact your administrator",
            )
            .code("BZ095")
            .body();
            crate::http_gate::policy_response(r, c, hyper::StatusCode::FORBIDDEN, body, false)
        }
        GateDenial::PolicyBlocked {
            reason,
            remediation,
            terms_id,
            ..
        } => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::runtime_block(&reason, &remediation, terms_id),
            false,
        ),
        GateDenial::StepUpRequired { reason, .. } => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::middleware(401, "step_up_required", &reason),
            true,
        ),
        GateDenial::EntitlementDenied(_) => {
            let client_ip = c.identity.client_ip.to_string();
            if let Some(user_principal) = denied_user {
                match surface {
                    ProtocolSurface::CalDav => {
                        let _ =
                            setjoin_calendar::dav::blocked_audit(tx, &user_principal, &client_ip)
                                .await;
                    }
                    ProtocolSurface::CardDav => {
                        let _ = setjoin_calendar::carddav::blocked_audit(
                            tx,
                            &user_principal,
                            &client_ip,
                        )
                        .await;
                    }
                    _ => {}
                }
            }
            let id = crate::jmap::reply::request_id(
                r.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or([0; 16]),
            );
            let instance = setjoin_http_wire::query::path_text(r.uri().path());
            let body = crate::problem::Problem::new(
                403,
                "Access to this application is not permitted for your account.",
            )
            .kind("https://setjoin.com/errors/forbidden")
            .instance(&instance)
            .body();
            let mut response = crate::caldav::reply(
                403,
                body,
                Some("application/problem+json"),
                c.identity.proto,
                id,
            );
            if let Ok(language) = crate::chat_channels::problem_language(r.headers()).parse() {
                response.headers_mut().insert("content-language", language);
            }
            response
        }
        GateDenial::CsrfOrOriginRejected => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::middleware(403, "csrf_failed", "CSRF validation failed"),
            false,
        ),
        GateDenial::EdgeRateLimited => {
            crate::jmap::limit::rate_limited(r.headers().get("x-request-id"))
        }
        GateDenial::ProtocolDisabled(_) => crate::http_gate::protocol_disabled(r, c),
        GateDenial::TlsRequired | GateDenial::Unavailable(_) => {
            crate::http_gate::problem(r.headers(), &c.identity, 503, "service unavailable")
        }
    }
}

async fn map_drive_native_denial(
    r: &Request<Body>,
    c: &RequestContext,
    denial: GateDenial,
    is_jwt: bool,
) -> Response<Body> {
    match denial {
        GateDenial::ThreatRejected { delay } => {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            crate::deny::unauthorized(r.headers(), c)
        }
        GateDenial::CsrfOrOriginRejected => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::middleware(403, "csrf_failed", "CSRF validation failed"),
            false,
        ),
        GateDenial::DeviceBoundRefused => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::Problem::new(
                403,
                "native tokens are unavailable to device-bound sessions",
            )
            .body(),
            false,
        ),
        GateDenial::GuestNotFound | GateDenial::AgentAccessDisabled | GateDenial::GuestRefused => {
            if is_jwt {
                crate::http_gate::not_found(r.headers(), &c.identity)
            } else {
                crate::deny::unauthorized(r.headers(), c)
            }
        }
        GateDenial::GuestInactive => {
            crate::http_gate::problem(r.headers(), &c.identity, 401, "Unauthorized")
        }
        GateDenial::SessionRevoked => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::middleware(
                401,
                "session_revoked",
                "Session has been revoked. Sign in again.",
            ),
            false,
        ),
        GateDenial::DenylistUnavailable => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::middleware(
                401,
                "session_revoked",
                "Session verification unavailable — re-authenticate.",
            ),
            false,
        ),
        GateDenial::TokenBindingFailed => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::runtime_binding(),
            false,
        ),
        GateDenial::SignInFrequencyExpired => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::middleware(
                401,
                "sign_in_frequency",
                "Session expired — re-authenticate.",
            ),
            true,
        ),
        GateDenial::DeviceComplianceFailed { title, detail } => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::middleware(403, &title, &detail),
            false,
        ),
        GateDenial::DeviceRevoked => {
            let body = crate::problem::Problem::new(
                403,
                "This device's access has been revoked. Contact your administrator.",
            )
            .body();
            crate::http_gate::policy_response(r, c, hyper::StatusCode::FORBIDDEN, body, false)
        }
        GateDenial::DeviceLockdown => {
            let body = crate::problem::Problem::new(
                403,
                "device not enrolled — contact your administrator",
            )
            .code("BZ095")
            .body();
            crate::http_gate::policy_response(r, c, hyper::StatusCode::FORBIDDEN, body, false)
        }
        GateDenial::PolicyBlocked {
            reason,
            remediation,
            terms_id,
            ..
        } => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::runtime_block(&reason, &remediation, terms_id),
            false,
        ),
        GateDenial::StepUpRequired { reason, .. } => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::middleware(401, "step_up_required", &reason),
            true,
        ),
        GateDenial::EntitlementDenied(_) => crate::http_gate::policy_response(
            r,
            c,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::Problem::new(
                403,
                "Access to this application is not permitted for your account.",
            )
            .kind("https://setjoin.com/errors/forbidden")
            .body(),
            false,
        ),
        GateDenial::EdgeRateLimited => {
            crate::jmap::limit::rate_limited(r.headers().get("x-request-id"))
        }
        GateDenial::ProtocolDisabled(_) => crate::http_gate::protocol_disabled(r, c),
        GateDenial::TlsRequired | GateDenial::Unavailable(_) => {
            crate::http_gate::problem(r.headers(), &c.identity, 503, "service unavailable")
        }
        GateDenial::InvalidCredential
        | GateDenial::SpnegoFailed
        | GateDenial::TotpRefused
        | GateDenial::ThreatRateLimited
        | GateDenial::AuthMethodDisabled(_)
        | GateDenial::MailboxBlocked
        | GateDenial::NoPrimaryMailbox
        | GateDenial::MalformedSyntax(_) => crate::deny::unauthorized(r.headers(), c),
    }
}

pub(crate) fn has_scheme(headers: &HeaderMap, prefix: &[u8]) -> bool {
    headers
        .get(hyper::header::AUTHORIZATION)
        .is_some_and(|v| v.as_bytes().starts_with(prefix))
}

fn parse_basic_header(headers: &HeaderMap) -> Option<(String, String)> {
    let encoded = headers
        .get(hyper::header::AUTHORIZATION)?
        .as_bytes()
        .strip_prefix(b"Basic ")?;
    let decoded = STANDARD.decode(encoded).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (email, secret) = text.split_once(':')?;
    Some((email.to_owned(), secret.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use hyper::header::{HeaderValue, AUTHORIZATION};

    fn auth_headers(value: &[u8]) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_bytes(value).unwrap());
        h
    }

    #[test]
    fn parse_basic_header_enforces_case_strict_base64_and_colon() {
        assert_eq!(
            parse_basic_header(&auth_headers(b"Basic dXNlcjpzZWNyZXQ=")),
            Some(("user".into(), "secret".into()))
        );
        assert_eq!(
            parse_basic_header(&auth_headers(b"Basic dXNlcjpzZTpjcmV0")),
            Some(("user".into(), "se:cret".into()))
        );
        assert_eq!(
            parse_basic_header(&auth_headers(b"basic dXNlcjpzZWNyZXQ=")),
            None
        );
        assert_eq!(parse_basic_header(&auth_headers(b"Basic !!!")), None);
        assert_eq!(
            parse_basic_header(&auth_headers(b"Basic dXNlcjpzZWNyZXQ")),
            None
        );
        assert_eq!(parse_basic_header(&auth_headers(b"Basic dXNlcg==")), None);
        assert_eq!(parse_basic_header(&auth_headers(b"Basic //86YWI=")), None);
    }

    #[tokio::test]
    async fn map_dav_and_drive_native_denials_cover_all_variants() {
        let pool = setjoin_pg::AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db", 1).unwrap();
        let tx = TxFactory::without_listener(pool, None);
        let ctx = RequestContext {
            identity: crate::ClientIdentity {
                client_ip: "127.0.0.1".parse().unwrap(),
                proto: "https",
            },
        };
        let req = Request::get("/dav/cal")
            .header(hyper::header::AUTHORIZATION, "Basic dXNlcjpzZWNyZXQ=")
            .body(
                http_body_util::Empty::<bytes::Bytes>::new()
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let denials = vec![
            GateDenial::ThreatRejected {
                delay: std::time::Duration::ZERO,
            },
            GateDenial::InvalidCredential,
            GateDenial::SessionRevoked,
            GateDenial::DenylistUnavailable,
            GateDenial::TokenBindingFailed,
            GateDenial::SignInFrequencyExpired,
            GateDenial::DeviceComplianceFailed {
                title: "noncompliant",
                detail: "update",
            },
            GateDenial::DeviceRevoked,
            GateDenial::DeviceLockdown,
            GateDenial::PolicyBlocked {
                reason: "blocked".into(),
                remediation: "contact admin".into(),
                terms_id: 1,
                correlation_id: None,
            },
            GateDenial::StepUpRequired {
                reason: "mfa".into(),
                correlation_id: None,
            },
            GateDenial::EntitlementDenied("calendar".into()),
            GateDenial::CsrfOrOriginRejected,
            GateDenial::EdgeRateLimited,
            GateDenial::ProtocolDisabled("feature.caldav"),
            GateDenial::TlsRequired,
            GateDenial::Unavailable("down".into()),
            GateDenial::DeviceBoundRefused,
            GateDenial::GuestNotFound,
            GateDenial::GuestInactive,
            GateDenial::GuestRefused,
        ];
        for d in denials {
            let r1 =
                map_dav_denial(ProtocolSurface::CalDav, &tx, &req, &ctx, d.clone(), None).await;
            assert!(r1.status().as_u16() >= 400);
            let r2 = map_drive_native_denial(&req, &ctx, d.clone(), true).await;
            assert!(r2.status().as_u16() >= 400);
            let r3 = map_drive_native_denial(&req, &ctx, d, false).await;
            assert!(r3.status().as_u16() >= 400);
        }

        struct NoKeys;
        impl KeySource for NoKeys {
            async fn key(&self, _kid: &str) -> Option<setjoin_authz::token::VerifyingKey> {
                None
            }
        }
        struct NoKrb;
        impl KerberosValidator for NoKrb {
            fn validate_spnego<'a>(
                &'a self,
                _token: &'a [u8],
            ) -> setjoin_authz::kerberos::ValidateFuture<'a> {
                Box::pin(async { Err(setjoin_authz::kerberos::KerberosError::MalformedToken("x")) })
            }
        }
        let dav = DavBasicAuth {
            chain: Some(Arc::new(Chain::default())),
            password_cache: Arc::new(PasswordCache::new()),
            threat: None,
            kerberos: Some(Arc::new(NoKrb)),
        };
        let gate = dav.build_gate(&tx, Arc::new(NoKeys), "https://iss.test");
        let mut duplicate = req;
        duplicate
            .headers_mut()
            .append(AUTHORIZATION, HeaderValue::from_static("Bearer fixture"));
        for surface in [
            ProtocolSurface::CalDav,
            ProtocolSurface::CardDav,
            ProtocolSurface::DriveNativeToken,
        ] {
            let result = dav
                .run_surface_gate(&gate, Some(&tx), surface, &mut duplicate, &ctx)
                .await;
            assert!(matches!(result, Err((GateDenial::InvalidCredential, None))));
        }
    }
}
