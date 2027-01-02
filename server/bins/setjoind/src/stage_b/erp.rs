//! Only the boot provider can supply evidence for a catalog-selected reducer.
#![forbid(unsafe_code)]

use super::{request_id, Handler};
use hyper::{Method, Request, Response};
use setjoin_authz::{policy_gate::GateAdmission, principals::TxFactory};
use setjoin_edge_contract::erp_api_contract::ReducerContract;
use setjoin_http_adapters::{
    deny,
    erp_http_router::{Binding, ErpHttpRouter},
    Body, BoxFuture, Intercept, RequestContext,
};
use std::{future::Future, sync::Arc};

// Reserve the reducer namespace without taking over web pages such as /erp/shell.
pub(super) const PREFIX: &str = "/erp/erp_";

/// Resolve fresh session evidence and a verified principal for this admission.
/// Return None if the same user's live binding cannot be established.
pub trait ErpHost: Send + Sync + 'static {
    /// Owned evidence kept alive until the router finishes this request.
    type Lease: Send;

    /// Insert fresh state into the empty slot and borrow it for the binding.
    fn resolve<'a>(
        &'a self,
        factory: &'a TxFactory,
        admission: &'a GateAdmission,
        contract: ReducerContract,
        lease: &'a mut Option<Self::Lease>,
    ) -> impl Future<Output = Option<Binding<'a>>> + Send;
}

struct ErpRoute<H>(TxFactory, Arc<ErpHttpRouter>, Arc<H>);

pub(super) fn recognizes(path: &str) -> bool {
    if path.starts_with(PREFIX) {
        return true;
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let cleaned = format!("/{}", parts.join("/"));
    cleaned.starts_with(PREFIX)
}

pub(super) fn bind(factory: TxFactory, router: ErpHttpRouter, host: impl ErpHost) -> Handler {
    Arc::new(ErpRoute(factory, Arc::new(router), Arc::new(host)))
}

impl<H: ErpHost> Intercept for ErpRoute<H> {
    fn matches(&self, req: &Request<Body>) -> bool {
        // Reject malformed segments before the gateway requests a session.
        req.uri()
            .path()
            .strip_prefix(PREFIX)
            .is_some_and(|name| !name.contains(['/', '%']))
    }

    fn requires_session(&self, req: &Request<Body>) -> bool {
        req.method() == Method::POST
    }

    fn handle(&self, mut req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        let (factory, router, host) = (self.0.clone(), self.1.clone(), self.2.clone());
        Box::pin(async move {
            let admission = req.extensions_mut().remove::<GateAdmission>();
            if req.method() == Method::POST {
                let Some(user) = &admission else {
                    return deny::unauthorized(req.headers(), &ctx);
                };
                if user.agent_grant_id().is_some()
                    || user.is_guest()
                    || user.impersonator().is_some()
                {
                    return ctx.problem(403, "forbidden", &request_id(&req));
                }
            }
            let (host, factory, admission) = (host.as_ref(), &factory, admission.as_ref());
            let mut lease = None;
            dispatch(&router, req, &ctx, |contract| {
                let lease = &mut lease;
                async move { host.resolve(factory, admission?, contract, lease).await }
            })
            .await
        })
    }
}

async fn dispatch<'a, F>(
    router: &ErpHttpRouter,
    req: Request<Body>,
    ctx: &RequestContext,
    resolve: impl FnOnce(ReducerContract) -> F,
) -> Response<Body>
where
    F: Future<Output = Option<Binding<'a>>>,
{
    let id = request_id(&req);
    router.handle(req, ctx, &id, resolve).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        router::stage_b_tests::{bound, gateway, request, send, RefuseSession, Stub},
        stage_b::{Endpoint, Services},
    };
    use http_body_util::BodyExt;
    use hyper::{header, StatusCode};
    use setjoin_contracts::ids::ActorId;
    use setjoin_edge_contract::erp_api_contract::{
        CurrentCompanyRolesRequest, ReducerRequest, ERP_API_CONTRACTS,
    };
    use setjoin_http_adapters::{
        erp_v030_http::{Execution, Principal, Session},
        ClientIdentity,
    };
    use setjoin_pg::VerifiedUser;
    use std::{
        future::ready,
        net::Ipv4Addr,
        time::{Duration, Instant},
    };

    const ON: ErpHttpRouter = ErpHttpRouter { erp_enabled: true };

    struct NoLookup;

    impl ErpHost for NoLookup {
        type Lease = ();

        async fn resolve<'a>(
            &'a self,
            _: &'a TxFactory,
            _: &'a GateAdmission,
            _: ReducerContract,
            _: &'a mut Option<Self::Lease>,
        ) -> Option<Binding<'a>> {
            panic!("unadmitted request reached ERP host")
        }
    }

    struct CompanyLease<P> {
        user: P,
        selected_role: String,
    }

    type CompanyLookup<A, P> = fn(&A, ReducerContract) -> Option<(Session, P, String)>;

    struct CompanyHost<A, P> {
        lookup: CompanyLookup<A, P>,
    }

    impl<A, P> CompanyHost<A, P> {
        async fn resolve_company<'a>(
            &self,
            admission: &A,
            contract: ReducerContract,
            lease: &'a mut Option<CompanyLease<P>>,
        ) -> Option<(Session, &'a P, &'a str)> {
            let (session, user, selected_role) = (self.lookup)(admission, contract)?;
            let state = lease.insert(CompanyLease {
                user,
                selected_role,
            });
            tokio::task::yield_now().await;
            Some((session, &state.user, &state.selected_role))
        }
    }

    impl ErpHost for CompanyHost<GateAdmission, VerifiedUser> {
        type Lease = CompanyLease<VerifiedUser>;

        async fn resolve<'a>(
            &'a self,
            factory: &'a TxFactory,
            admission: &'a GateAdmission,
            contract: ReducerContract,
            lease: &'a mut Option<Self::Lease>,
        ) -> Option<Binding<'a>> {
            let (session, user, selected_role) =
                self.resolve_company(admission, contract, lease).await?;
            if user.actor() != admission.actor() || user.agent_grant_id().is_some() {
                return None;
            }
            Some(Binding::Database {
                session,
                execution: Execution {
                    pool: factory.app_pool(),
                    principal: Principal::Company {
                        user,
                        selected_role,
                    },
                    deadline: Instant::now() + Duration::from_secs(1),
                },
            })
        }
    }

    #[tokio::test]
    async fn company_bindings_borrow_independent_request_leases() {
        // Only authz can issue GateAdmission and VerifiedUser. Exercise the
        // same lookup and borrowing code with actor IDs as fixture principals.
        let host = CompanyHost {
            lookup: |actor: &ActorId, contract| {
                assert_eq!(contract, CurrentCompanyRolesRequest::CONTRACT);
                Some((
                    Session::Company {
                        authenticated: None,
                        live: None,
                        now_utc_ms: 0,
                    },
                    Arc::new(*actor),
                    format!("role-{}", actor.get()),
                ))
            },
        };
        let contract = CurrentCompanyRolesRequest::CONTRACT;
        let mut first = None;
        let mut second = None;
        let (_, user, role) = host
            .resolve_company(&ActorId::new(1).unwrap(), contract, &mut first)
            .await
            .unwrap();
        let (_, other_user, other_role) = host
            .resolve_company(&ActorId::new(2).unwrap(), contract, &mut second)
            .await
            .unwrap();
        let first_user = Arc::downgrade(user);
        let second_user = Arc::downgrade(other_user);
        assert_eq!((other_user.get(), other_role), (2, "role-2"));
        drop(second);
        assert!(second_user.upgrade().is_none());
        assert_eq!((user.get(), role), (1, "role-1"));
        drop(first);
        assert!(first_user.upgrade().is_none());
    }

    async fn assert_empty(reply: Response<Body>) {
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.is_empty());
    }

    // The shared gateway fixture panics on any body poll. Stub also panics
    // on either guest or session admission.
    async fn assert_closed(services: Services) {
        assert_eq!(ERP_API_CONTRACTS.len(), 44);
        let mut table = bound(services);
        table.policy_gate = Some(Arc::new(Stub));
        let gateway = gateway(table);
        for contract in ERP_API_CONTRACTS {
            let path = format!("/erp/{}", contract.reducer);
            for method in [Method::POST, Method::GET, Method::HEAD] {
                let reply = send(&gateway, request(method.clone(), &path)).await;
                assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{method} {path}");
                assert!(!reply.headers().contains_key(header::ALLOW));
                assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
                if method == Method::HEAD {
                    assert_empty(reply).await;
                }
            }
        }
    }

    #[tokio::test]
    async fn every_contract_is_closed_by_default() {
        assert_closed(Services::default()).await;
    }

    #[test]
    fn reducer_namespace_does_not_shadow_web_pages() {
        for path in ["/erp/shell", "/erp/accounting", "/erp/inventory"] {
            assert!(Endpoint::recognize(path).is_none(), "{path}");
        }
    }

    #[tokio::test]
    async fn disabled_router_clears_even_a_previous_binding() {
        let off = ErpHttpRouter { erp_enabled: false };
        assert_closed(
            Services::default()
                .with_erp(ON, NoLookup)
                .with_erp(off, NoLookup),
        )
        .await;
    }

    async fn assert_malformed_paths_closed(paths: &[&str]) {
        for erp_enabled in [false, true] {
            let router = ErpHttpRouter { erp_enabled };
            let mut table = bound(Services::default().with_erp(router, NoLookup));
            table.policy_gate = Some(Arc::new(Stub));
            let gateway = gateway(table);
            for &path in paths {
                let reply = send(&gateway, request(Method::POST, path)).await;
                assert_eq!(
                    reply.status(),
                    StatusCode::NOT_FOUND,
                    "{erp_enabled} {path}"
                );
                assert!(!reply.headers().contains_key(header::LOCATION));
                assert!(!reply.headers().contains_key(header::ALLOW));
                assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
            }
        }
    }

    #[tokio::test]
    async fn malformed_reducer_paths_fail_closed_before_body_reads() {
        assert_malformed_paths_closed(&[
            "/erp/erp_company_create/",
            "/%65rp/erp_company_create",
            "/erp/%65rp_company_create",
            "/erp/erp_%63ompany_create",
        ])
        .await;
    }

    #[tokio::test]
    async fn double_slash_does_not_redirect_to_a_reducer() {
        assert_malformed_paths_closed(&[
            "/erp//erp_company_create",
            "//erp/erp_company_create",
            "/erp/./erp_company_create",
            "/x/../erp/erp_company_create",
        ])
        .await;
    }

    #[tokio::test]
    async fn enabled_posts_require_admission_and_dispatch_only_the_selected_contract() {
        let mut table = bound(Services::default().with_erp(ON, NoLookup));
        let anonymous = gateway(table.clone());
        table.policy_gate = Some(Arc::new(RefuseSession));
        let protected = gateway(table);
        let ctx = RequestContext {
            identity: ClientIdentity {
                client_ip: Ipv4Addr::UNSPECIFIED.into(),
                proto: "https",
            },
        };
        for &contract in ERP_API_CONTRACTS {
            let path = format!("/erp/{}", contract.reducer);
            let reply = send(&anonymous, request(Method::POST, &path)).await;
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{path}");
            assert!(reply.headers().contains_key(header::WWW_AUTHENTICATE));
            let denied = send(&protected, request(Method::POST, &path)).await;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN, "{path}");

            // GateAdmission is sealed. Exercise the same dispatch with a
            // resolver that records the selection and declines database work.
            let mut selected = None;
            let reply = dispatch(&ON, request(Method::POST, &path), &ctx, |actual| {
                selected = Some(actual);
                ready(None)
            })
            .await;
            assert_eq!(selected, Some(contract));
            assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(reply.headers()["x-request-id"], "mount-test");
        }
    }

    #[tokio::test]
    async fn router_owns_method_errors_and_hides_unknown_reducers() {
        let mut table = bound(Services::default().with_erp(ON, NoLookup));
        table.policy_gate = Some(Arc::new(Stub));
        let gateway = gateway(table);
        for contract in ERP_API_CONTRACTS {
            let path = format!("/erp/{}", contract.reducer);
            for method in [Method::GET, Method::DELETE, Method::HEAD, Method::OPTIONS] {
                let reply = send(&gateway, request(method.clone(), &path)).await;
                assert_eq!(
                    reply.status(),
                    StatusCode::METHOD_NOT_ALLOWED,
                    "{method} {path}"
                );
                assert_eq!(reply.headers()[header::ALLOW], "POST");
                if method == Method::HEAD {
                    assert_empty(reply).await;
                }
            }
        }
        let unknown = send(&gateway, request(Method::GET, "/erp/erp_unknown")).await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert!(!unknown.headers().contains_key(header::ALLOW));
    }

    #[tokio::test]
    async fn no_auth_listener_or_api_alias_and_no_pre_admission_proof_buffering() {
        let mut table = bound(Services::default().with_erp(ON, NoLookup));
        table.policy_gate = Some(Arc::new(Stub));
        let gateway = gateway(table);
        let path = format!("/erp/{}", ERP_API_CONTRACTS[0].reducer);
        let auth = gateway.clone().with_auth_routes();
        let reply = send(&auth, request(Method::POST, &path)).await;
        assert_eq!(reply.status(), StatusCode::NOT_FOUND);
        for contract in ERP_API_CONTRACTS {
            let alias = format!("/api/erp/{}", contract.reducer);
            let reply = send(&gateway, request(Method::POST, &alias)).await;
            assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{alias}");
            assert!(!reply.headers().contains_key(header::LOCATION));
            assert!(!reply.headers().contains_key(header::ALLOW));
            assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
        }
        let mut req = request(Method::POST, &path);
        for name in [
            "x-device-id",
            "x-device-hmac",
            "x-device-nonce",
            "x-device-timestamp",
            "x-device-body-sha256",
        ] {
            req.headers_mut().insert(name, "present".parse().unwrap());
        }
        assert_eq!(send(&gateway, req).await.status(), StatusCode::FORBIDDEN);
    }
}
