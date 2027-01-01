//! Read-only mail console report for GET /admin/exchange-protocols.
#![forbid(unsafe_code)]

use hyper::header::{HeaderValue, ALLOW, WWW_AUTHENTICATE};
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use serde_json::json;
use setjoin_admin_adapters::exchange_protocols_admin::{self, BackendHealth, Posture, Surface};
use setjoin_authz::policy_gate::{BoxFuture as GateFuture, GateAdmission, ProtocolSurface};
use setjoin_authz::principals::TxFactory;
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_edge_contract::{
    ExchangeProtocolImplementation as Implementation, ExchangeProtocolReport,
    ExchangeProtocolStatus,
};
use setjoin_http_adapters::exchange_protocol_router::ProtocolSurfaceFlags;
use setjoin_http_adapters::{http_gate, BoxFuture, ClientIdentity, Intercept, RequestContext};
use setjoin_http_wire::{autodiscover::PublishedProtocols, json_line, response, response::Body};
use setjoin_pg::Type;
use std::sync::{Arc, Weak};

use crate::exchange_protocols::BoundProvider;

pub(crate) const ENDPOINT: &str = "/admin/exchange-protocols";

pub(crate) type HealthProbe = dyn Fn(Surface) -> BackendHealth + Send + Sync;

#[derive(Clone, Copy)]
struct MailboxReport {
    published: Option<PublishedProtocols>,
}

impl MailboxReport {
    fn implementation(
        &self,
        surface: Surface,
        flags: ProtocolSurfaceFlags,
    ) -> Option<Implementation> {
        Some(match surface {
            Surface::Autodiscover => {
                let published = self.published?;
                if published.ews != flags.ews || published.oab || published.mapi_http {
                    return None;
                }
                if published.ews {
                    Implementation::DiscoveryWithEws
                } else {
                    Implementation::DiscoveryOnly
                }
            }
            Surface::Ews => Implementation::EwsSubset,
            Surface::MapiHttp => Implementation::MapiNoSupport,
            Surface::ActiveSync | Surface::OabV4 => Implementation::QualificationOnly,
            Surface::DriveGit => return None,
        })
    }
}

pub(crate) fn bind_listener<B>(
    req: &mut Request<B>,
    flags: ProtocolSurfaceFlags,
    provider: Option<&BoundProvider>,
    secure: bool,
) {
    let extensions = req.extensions_mut();
    extensions.insert(flags);
    extensions.remove::<Weak<HealthProbe>>();
    extensions.remove::<MailboxReport>();
    if let (true, Some(BoundProvider::Mailbox(backend))) = (secure, provider) {
        extensions.insert(MailboxReport {
            published: backend.published_protocols(),
        });
    }
}

struct ReportBinding {
    flags: ProtocolSurfaceFlags,
    probe: Weak<HealthProbe>,
}

impl ReportBinding {
    /// Only the TLS copy carries the exact nonempty flags from preflight.
    fn attach<B>(&self, req: &mut Request<B>) {
        if req.extensions().get::<ProtocolSurfaceFlags>() == Some(&self.flags) {
            req.extensions_mut().insert(self.probe.clone());
        }
    }
}

/// The router supplies listener flags before admission. Carry the matching
/// host's probe through the same request without a process-wide registry.
struct ReportGate {
    inner: Arc<dyn http_gate::HttpPolicyGate>,
    binding: ReportBinding,
}

pub(crate) fn bind_probe(
    routes: &mut crate::RouteTable,
    flags: ProtocolSurfaceFlags,
    probe: Weak<HealthProbe>,
) {
    if let Some(inner) = routes.policy_gate.take() {
        routes.policy_gate = Some(Arc::new(ReportGate {
            inner,
            binding: ReportBinding { flags, probe },
        }));
    }
}

impl http_gate::HttpPolicyGate for ReportGate {
    fn initialize(&self) -> GateFuture<'_, ()> {
        self.inner.initialize()
    }

    fn shutdown(&self) -> GateFuture<'_, ()> {
        self.inner.shutdown()
    }

    fn check_optional_guest_belt<'a>(
        &'a self,
        headers: &'a HeaderMap,
        method: &'a str,
        path: &'a str,
        surface: ProtocolSurface,
        identity: &'a ClientIdentity,
    ) -> GateFuture<'a, Option<Response<Body>>> {
        self.inner
            .check_optional_guest_belt(headers, method, path, surface, identity)
    }

    fn admit_http<'a>(
        &'a self,
        req: &'a mut Request<Body>,
        ctx: &'a RequestContext,
        surface: ProtocolSurface,
        requires_session: bool,
    ) -> GateFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
        self.binding.attach(req);
        self.inner.admit_http(req, ctx, surface, requires_session)
    }
}

fn backend_health<B>(request: &Request<B>, surface: Surface) -> BackendHealth {
    request
        .extensions()
        .get::<Weak<HealthProbe>>()
        .and_then(Weak::upgrade)
        .map_or(BackendHealth::Unavailable, |probe| probe(surface))
}

#[derive(Default)]
pub(crate) struct Report(pub(crate) Option<TxFactory>);

impl Intercept for Report {
    fn matches(&self, req: &Request<Body>) -> bool {
        req.method() == Method::GET && req.uri().path().strip_prefix("/api") == Some(ENDPOINT)
    }

    fn requires_session(&self, _: &Request<Body>) -> bool {
        true
    }

    fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        let factory = self.0.clone();
        Box::pin(async move {
            let Some(&flags) = req.extensions().get::<ProtocolSurfaceFlags>() else {
                return http_gate::problem(req.headers(), &ctx.identity, 503, "Unavailable");
            };
            let (session, current) = match req.extensions().get::<GateAdmission>() {
                None => (None, None),
                Some(admission) => {
                    let resolved = match factory {
                        Some(factory) => AdminSession::resolve(admission, &factory).await,
                        None => None,
                    };
                    let Some((session, current)) = resolved else {
                        let id = response::request_id(
                            req.headers().get("x-request-id"),
                            response::random_operation().unwrap_or_default(),
                        );
                        return forbidden(ctx.identity.proto, &id);
                    };
                    (Some(session), Some(current))
                }
            };
            handle_get_exchange_protocols(
                &req,
                ctx.identity.proto,
                session,
                current,
                flags,
                |surface| backend_health(&req, surface),
            )
        })
    }
}

/// The host resolves this independently for the current report. Never derive
/// tenant identity from a domain restriction, header or query parameter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdminBinding {
    pub actor: ActorId,
    pub tenant_id: i64,
    pub generation: Generation,
}

pub(crate) struct AdminSession {
    authenticated: AdminBinding,
    global_mail_grant: Option<(ActorId, i64)>,
}

impl AdminSession {
    /// Compare the signed access JTI (AuthServer::access_jti) with the sole
    /// live refresh generation. Neither clock time nor family alone identifies it.
    async fn resolve(
        admission: &GateAdmission,
        factory: &TxFactory,
    ) -> Option<(Self, AdminBinding)> {
        if admission.is_guest()
            || admission.impersonator().is_some()
            || admission.token_family().is_empty()
            || admission.token_id().is_empty()
            || admission.issued_at() <= 0
        {
            return None;
        }
        let auth = admission
            .to_authorized(factory.app_pool(), false)
            .await
            .ok()?;
        if !auth.context().signed_admin() || auth.context().signed_domain_scope().is_some() {
            return None;
        }
        let admin = admission.mint_admin(factory).await.ok()?;
        let grant = admin
            .require_global_permission(&["reports.read", "mail.security"])
            .ok()?;
        let user = admission.mint_user(factory).await.ok()?;
        let rows = factory
            .run_user_read_pipelined(
                &user,
                "SELECT d.id, left(encode(sha256(live.token_hash), 'hex'), 32), u.id, u.domain_id, live.id
                   FROM users u
                   JOIN domains d ON lower(d.name) = lower(split_part($3, '@', 2))
                   JOIN oauth_tokens live ON live.user_id = u.id
                  WHERE u.id = $1 AND u.enabled AND u.email = $3
                    AND live.family_id = $2::text::uuid
                    AND live.token_type = 'refresh' AND live.revoked_at IS NULL
                    AND live.rotated_at IS NULL AND live.expires_at > now()
                  LIMIT 2",
                &[
                    (&admission.user_id(), Type::INT8),
                    (&admission.token_family(), Type::TEXT),
                    (&admission.email(), Type::TEXT),
                ],
            )
            .await
            .ok()?;
        let [row] = rows.as_slice() else { return None };
        if row.try_get::<_, &str>(1).ok()? != admission.token_id() {
            return None;
        }
        let generation = Generation(row.try_get::<_, i64>(4).ok()?.try_into().ok()?);
        let authenticated = AdminBinding {
            actor: admission.actor(),
            tenant_id: row.try_get(0).ok()?,
            generation,
        };
        let current = AdminBinding {
            actor: ActorId::new(row.try_get(2).ok()?).ok()?,
            tenant_id: row.try_get(3).ok()?,
            generation,
        };
        let global_mail_grant = Some((grant.actor(), user.domain_id()?));
        Some((
            Self {
                authenticated,
                global_mail_grant,
            },
            current,
        ))
    }

    fn admits(&self, current: Option<AdminBinding>) -> bool {
        let binding = self.authenticated;
        binding.tenant_id > 0
            && binding.generation != Generation(0)
            && current == Some(binding)
            && self.global_mail_grant == Some((binding.actor, binding.tenant_id))
    }
}

pub(crate) fn method_not_allowed<B>(request: &Request<B>, scheme: &str) -> Response<Body> {
    let id = response::request_id(
        request.headers().get("x-request-id"),
        response::random_operation().unwrap_or_default(),
    );
    let mut reply =
        response::instance_problem(405, "Method Not Allowed", ENDPOINT, Some("en"), scheme, &id);
    reply
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET"));
    if request.method() == Method::HEAD {
        reply = reply.map(|_| {
            response::empty_response(StatusCode::METHOD_NOT_ALLOWED, scheme, &id).into_body()
        });
    }
    reply
}

fn forbidden(scheme: &str, id: &str) -> Response<Body> {
    response::instance_problem(403, "Forbidden", ENDPOINT, Some("en"), scheme, id)
}

/// Pass the gateway's live flags and return Unavailable for missing or stale
/// backend evidence. Only admitted, enabled surfaces reach the callback.
pub(crate) fn handle_get_exchange_protocols<B>(
    request: &Request<B>,
    scheme: &str,
    session: Option<AdminSession>,
    current: Option<AdminBinding>,
    flags: ProtocolSurfaceFlags,
    health: impl Fn(Surface) -> BackendHealth,
) -> Response<Body> {
    if request.method() != Method::GET {
        return method_not_allowed(request, scheme);
    }
    let id = response::request_id(
        request.headers().get("x-request-id"),
        response::random_operation().unwrap_or_default(),
    );
    let problem = |status, detail| {
        response::instance_problem(status, detail, ENDPOINT, Some("en"), scheme, &id)
    };
    let path = request.uri().path();
    if path.strip_prefix("/api").unwrap_or(path) != ENDPOINT {
        return response::status_problem(404, "Not Found", scheme, &id);
    }
    let Some(session) = session else {
        let mut reply = problem(401, "Unauthorized");
        reply.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
        return reply;
    };
    if !session.admits(current) {
        return forbidden(scheme, &id);
    }

    let mailbox = request.extensions().get::<MailboxReport>();
    let surfaces =
        exchange_protocols_admin::project_status(flags, health).map(|(surface, posture)| {
            let id = match surface {
                Surface::Autodiscover => "autodiscover",
                Surface::Ews => "ews",
                Surface::ActiveSync => "activesync",
                Surface::MapiHttp => "mapi-http",
                Surface::OabV4 => "oab-v4",
                Surface::DriveGit => "drive-git",
            };
            let (enabled, health) = match posture {
                Posture::Disabled => (false, "disabled"),
                Posture::BackendUnavailable => (true, "unknown"),
                Posture::Unhealthy => (true, "unhealthy"),
                Posture::Healthy => (true, "healthy"),
            };
            ExchangeProtocolStatus {
                id: id.into(),
                enabled,
                health: health.into(),
                implementation: mailbox
                    .filter(|_| enabled)
                    .and_then(|report| report.implementation(surface, flags)),
            }
        });
    let report = ExchangeProtocolReport {
        surfaces: surfaces.into(),
    };
    response::json_response(json_line(&json!(report)), StatusCode::OK, scheme, &id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_protocols::tests::{mailbox, Service};
    use http_body_util::BodyExt;
    use hyper::header::{CACHE_CONTROL, CONTENT_TYPE};
    use serde_json::Value;
    use std::cell::RefCell;

    fn binding() -> AdminBinding {
        AdminBinding {
            actor: ActorId::new(7).unwrap(),
            tenant_id: 12,
            generation: Generation(3),
        }
    }

    fn session(authenticated: AdminBinding) -> AdminSession {
        AdminSession {
            authenticated,
            global_mail_grant: Some((authenticated.actor, authenticated.tenant_id)),
        }
    }

    fn request(method: Method) -> Request<()> {
        Request::builder()
            .method(method)
            .uri("/admin/exchange-protocols")
            .header("x-request-id", "status-test")
            .body(())
            .unwrap()
    }

    async fn body(reply: Response<Body>, status: StatusCode) -> Value {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(reply.headers()["x-request-id"], "status-test");
        let media = if status == StatusCode::OK {
            "application/json"
        } else {
            "application/problem+json"
        };
        assert_eq!(reply.headers()[CONTENT_TYPE], media);
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn unexpected_health(surface: Surface) -> BackendHealth {
        panic!("unexpected health lookup for {surface:?}")
    }

    fn mailbox_request(method: Method, flags: ProtocolSurfaceFlags) -> Request<()> {
        let mut req = request(method);
        let provider = mailbox(flags.autodiscover.then_some(flags));
        bind_listener(&mut req, flags, Some(&provider), true);
        req
    }

    async fn read(req: &Request<()>) -> Value {
        let reply = handle_get_exchange_protocols(
            req,
            "https",
            Some(session(binding())),
            Some(binding()),
            *req.extensions().get::<ProtocolSurfaceFlags>().unwrap(),
            |surface| backend_health(req, surface),
        );
        body(reply, StatusCode::OK).await
    }

    #[tokio::test]
    async fn mailbox_reports_only_the_selected_protocol_without_claiming_health() {
        for (name, id, detail) in [
            ("autodiscover", "autodiscover", Some("discovery-only")),
            ("ews", "ews", Some("ews-subset")),
            ("eas", "activesync", Some("qualification-only")),
            ("mapi_http", "mapi-http", Some("mapi-no-support")),
            ("oab", "oab-v4", Some("qualification-only")),
            ("drive_git", "drive-git", None),
        ] {
            let flags = crate::parse_exchange_protocols(Some(name)).unwrap();
            let report = read(&mailbox_request(Method::GET, flags)).await;
            let rows = report["surfaces"].as_array().unwrap();
            assert_eq!(rows.len(), 6);
            assert!(rows.iter().any(|row| row["id"] == id));
            for row in rows {
                let enabled = row["id"] == id;
                assert_eq!(row["enabled"], enabled);
                assert_eq!(row["health"], if enabled { "unknown" } else { "disabled" });
                assert_eq!(
                    row.get("implementation"),
                    detail.filter(|_| enabled).map(Value::from).as_ref()
                );
            }
        }
    }

    #[tokio::test]
    async fn discovery_needs_matching_publication_on_this_listener() {
        let both = crate::parse_exchange_protocols(Some("autodiscover,ews")).unwrap();
        let only = crate::parse_exchange_protocols(Some("autodiscover")).unwrap();
        let mut req = mailbox_request(Method::GET, both);
        assert_eq!(
            read(&req).await["surfaces"][0]["implementation"],
            "discovery-with-ews"
        );
        for (flags, discovery) in [(both, None), (both, Some(only)), (only, Some(both))] {
            bind_listener(&mut req, flags, Some(&mailbox(discovery)), true);
            let report = read(&req).await;
            assert!(report["surfaces"][0].get("implementation").is_none());
            if flags.ews {
                assert_eq!(report["surfaces"][1]["implementation"], "ews-subset");
            }
        }
    }

    #[tokio::test]
    async fn changing_listeners_drops_stale_implementation_and_probe() {
        let flags = crate::parse_exchange_protocols(Some("ews")).unwrap();
        let stock = mailbox(None);
        let explicit =
            BoundProvider::Explicit(Arc::new(crate::AuthAuthorityProtocolHost::new(None)));
        let service = BoundProvider::Service(Arc::new(Service::Unauthorized));
        let probe: Arc<HealthProbe> = Arc::new(|_| BackendHealth::Healthy);
        let mut req = request(Method::GET);
        req.headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        for (secure, provider) in [
            (false, Some(&stock)),
            (true, None),
            (true, Some(&explicit)),
            (true, Some(&service)),
        ] {
            bind_listener(&mut req, flags, Some(&stock), true);
            req.extensions_mut().insert(Arc::downgrade(&probe));
            bind_listener(&mut req, flags, provider, secure);
            assert_eq!(
                read(&req).await["surfaces"][1],
                json!({"id": "ews", "enabled": true, "health": "unknown"})
            );
        }
    }

    #[tokio::test]
    async fn live_report_tracks_only_the_bound_surface_and_expires_with_the_host() {
        // A service channel exposes both a live receiver and a stopped one.
        let (sender, receiver) = tokio::sync::mpsc::channel::<()>(1);
        let probe: Arc<HealthProbe> = Arc::new(move |surface| match surface {
            Surface::Ews if sender.is_closed() => BackendHealth::Unhealthy,
            Surface::Ews => BackendHealth::Healthy,
            Surface::MapiHttp => BackendHealth::Unavailable,
            other => unexpected_health(other),
        });
        let flags = ProtocolSurfaceFlags {
            ews: true,
            mapi_http: true,
            ..Default::default()
        };
        let report = ReportBinding {
            flags,
            probe: Arc::downgrade(&probe),
        };
        let mut req = request(Method::GET);
        req.extensions_mut().insert(ProtocolSurfaceFlags::default());
        report.attach(&mut req);
        assert_eq!(
            backend_health(&req, Surface::Ews),
            BackendHealth::Unavailable
        );
        let service = BoundProvider::Service(Arc::new(Service::Unauthorized));
        bind_listener(&mut req, flags, Some(&service), true);
        let missing = read(&req).await;
        assert_eq!(missing["surfaces"][1]["health"], "unknown");
        report.attach(&mut req);
        let live = read(&req).await;
        assert_eq!(live["surfaces"][1]["health"], "healthy");
        assert!(live["surfaces"][1].get("implementation").is_none());
        assert_eq!(live["surfaces"][3]["health"], "unknown");
        drop(receiver);
        let stopped = read(&req).await;
        assert_eq!(stopped["surfaces"][1]["health"], "unhealthy");
        drop(probe);
        assert_eq!(read(&req).await, missing);
    }

    #[tokio::test]
    async fn default_off_reports_all_six_without_health_lookups() {
        let reply = handle_get_exchange_protocols(
            &mailbox_request(Method::GET, ProtocolSurfaceFlags::default()),
            "https",
            Some(session(binding())),
            Some(binding()),
            ProtocolSurfaceFlags::default(),
            unexpected_health,
        );
        let rows = [
            "autodiscover",
            "ews",
            "activesync",
            "mapi-http",
            "oab-v4",
            "drive-git",
        ]
        .map(|id| json!({"id": id, "enabled": false, "health": "disabled"}));
        assert_eq!(body(reply, StatusCode::OK).await, json!({"surfaces": rows}));
    }

    #[tokio::test]
    async fn partial_rollout_keeps_missing_evidence_distinct_from_disabled() {
        let calls = RefCell::new(Vec::new());
        let reply = handle_get_exchange_protocols(
            &request(Method::GET),
            "https",
            Some(session(binding())),
            Some(binding()),
            ProtocolSurfaceFlags {
                ews: true,
                eas: true,
                drive_git: true,
                ..Default::default()
            },
            |surface| {
                calls.borrow_mut().push(surface);
                match surface {
                    Surface::Ews => BackendHealth::Unavailable,
                    Surface::ActiveSync => BackendHealth::Unhealthy,
                    Surface::DriveGit => BackendHealth::Healthy,
                    _ => unexpected_health(surface),
                }
            },
        );
        assert_eq!(
            calls.into_inner(),
            [Surface::Ews, Surface::ActiveSync, Surface::DriveGit]
        );
        assert_eq!(
            body(reply, StatusCode::OK).await,
            json!({"surfaces": [
                {"id": "autodiscover", "enabled": false, "health": "disabled"},
                {"id": "ews", "enabled": true, "health": "unknown"},
                {"id": "activesync", "enabled": true, "health": "unhealthy"},
                {"id": "mapi-http", "enabled": false, "health": "disabled"},
                {"id": "oab-v4", "enabled": false, "health": "disabled"},
                {"id": "drive-git", "enabled": true, "health": "healthy"}
            ]})
        );
    }

    #[tokio::test]
    async fn missing_session_challenges_even_with_forged_identity_headers() {
        let mut req = mailbox_request(Method::GET, ProtocolSurfaceFlags::ALL);
        req.headers_mut()
            .insert("x-admin", HeaderValue::from_static("true"));
        let reply = handle_get_exchange_protocols(
            &req,
            "https",
            None,
            Some(binding()),
            ProtocolSurfaceFlags::ALL,
            unexpected_health,
        );
        assert_eq!(
            reply.headers()[WWW_AUTHENTICATE],
            "Negotiate, Bearer realm=\"mailserver\""
        );
        let problem = body(reply, StatusCode::UNAUTHORIZED).await;
        assert_eq!(problem["status"], 401);
        assert!(problem.get("surfaces").is_none());
    }

    #[tokio::test]
    async fn unprivileged_stale_or_cross_tenant_sessions_are_indistinguishable() {
        let valid = binding();
        let other = ActorId::new(8).unwrap();
        let stale = Generation(2);
        let with_grant = |global_mail_grant| AdminSession {
            authenticated: valid,
            global_mail_grant,
        };
        let other_actor = AdminBinding {
            actor: other,
            ..valid
        };
        let other_tenant = AdminBinding {
            tenant_id: 13,
            ..valid
        };
        let old = AdminBinding {
            generation: stale,
            ..valid
        };
        let invalid_tenant = AdminBinding {
            tenant_id: 0,
            ..valid
        };
        let invalid_generation = AdminBinding {
            generation: Generation(0),
            ..valid
        };
        for (caller, current) in [
            (with_grant(None), Some(valid)),
            (with_grant(Some((other, valid.tenant_id))), Some(valid)),
            (
                with_grant(Some((valid.actor, other_tenant.tenant_id))),
                Some(valid),
            ),
            (session(valid), None),
            (session(valid), Some(other_actor)),
            (session(valid), Some(other_tenant)),
            (session(old), Some(valid)),
            (session(invalid_tenant), Some(invalid_tenant)),
            (session(invalid_generation), Some(invalid_generation)),
        ] {
            let reply = handle_get_exchange_protocols(
                &mailbox_request(Method::GET, ProtocolSurfaceFlags::ALL),
                "https",
                Some(caller),
                current,
                ProtocolSurfaceFlags::ALL,
                unexpected_health,
            );
            assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
            assert_eq!(
                body(reply, StatusCode::FORBIDDEN).await,
                json!({
                    "type": "about:blank", "title": "Forbidden", "status": 403,
                    "detail": "Forbidden", "instance": "/admin/exchange-protocols"
                })
            );
        }
    }

    #[tokio::test]
    async fn api_mount_accepts_only_the_report_path() {
        for (path, expected) in [
            ("/api/admin/exchange-protocols", StatusCode::OK),
            (
                "/api/admin/exchange-protocols/ews/revoke",
                StatusCode::NOT_FOUND,
            ),
        ] {
            let mut req = request(Method::GET);
            *req.uri_mut() = path.parse().unwrap();
            let reply = handle_get_exchange_protocols(
                &req,
                "https",
                Some(session(binding())),
                Some(binding()),
                ProtocolSurfaceFlags::default(),
                unexpected_health,
            );
            assert_eq!(reply.status(), expected);
        }
    }

    #[tokio::test]
    async fn only_get_is_allowed_even_for_admins() {
        for method in [
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
        ] {
            let is_head = method == Method::HEAD;
            let reply = handle_get_exchange_protocols(
                &mailbox_request(method, ProtocolSurfaceFlags::ALL),
                "https",
                Some(session(binding())),
                Some(binding()),
                ProtocolSurfaceFlags::ALL,
                unexpected_health,
            );
            assert_eq!(reply.headers()[ALLOW], "GET");
            if is_head {
                assert_eq!(reply.status(), StatusCode::METHOD_NOT_ALLOWED);
                assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
                assert_eq!(reply.headers()[CONTENT_TYPE], "application/problem+json");
                assert_eq!(reply.headers()["x-request-id"], "status-test");
                let bytes = reply.into_body().collect().await.unwrap().to_bytes();
                assert!(bytes.is_empty());
            } else {
                let problem = body(reply, StatusCode::METHOD_NOT_ALLOWED).await;
                assert_eq!(problem["status"], 405);
                assert!(problem.get("surfaces").is_none());
            }
        }
    }
}
