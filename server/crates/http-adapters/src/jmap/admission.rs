//! Front-door authorization adapters shared across JMAP transports.
use super::{JmapCommands, KeySource};
use crate::{Body, RequestContext};
use hyper::{header::HeaderMap, Request, Response};
use setjoin_authz::{
    clientip::ClientIdentity,
    policy_gate::check_push_app_entitlement,
    push::{authenticate_detailed, http_admission_allowed, revoked, PushAuthError},
    Authorized,
};
use setjoin_jmap::ports::{
    AdmissionScope, BoxFuture, JmapAdmissionPort, PushAuthOutcome,
    RequestContext as DomainRequestContext,
};

impl<K: KeySource + 'static> JmapCommands<K> {
    pub(super) async fn admit_http(
        &self,
        req: Request<Body>,
        ctx: &RequestContext,
        scope: crate::deny::Scope,
    ) -> Result<(Request<Body>, setjoin_authz::Authorized), Response<Body>> {
        if let Some(admission) = req
            .extensions()
            .get::<setjoin_authz::policy_gate::GateAdmission>()
            .cloned()
        {
            if scope == crate::deny::Scope::Member && admission.is_guest() {
                return Err(crate::deny::native(
                    crate::deny::Refusal::Guest,
                    req.headers(),
                    ctx,
                ));
            }
            let authorized = match admission
                .to_authorized(self.tx_factory.app_pool(), false)
                .await
            {
                Ok(auth) => auth,
                Err(_) => {
                    return Err(crate::http_gate::problem(
                        req.headers(),
                        &ctx.identity,
                        503,
                        "service unavailable",
                    ));
                }
            };
            return Ok((req, authorized));
        }
        let authorized =
            match crate::deny::admit(&self.exec, &self.keys, &self.issuer, &req, scope).await {
                Ok(authorized) => authorized,
                Err(refusal) => return Err(crate::deny::answer(refusal, req, ctx).await),
            };
        let identity = authorized.context();
        let Some(denylist) = &self.denylist else {
            return Err(crate::http_gate::revoked_problem(
                req.headers(),
                &ctx.identity,
                "Session verification unavailable — re-authenticate.",
            ));
        };
        let Ok(issued) = jiff::Timestamp::from_second(authorized.issued_at()) else {
            return Err(crate::http_gate::problem(
                req.headers(),
                &ctx.identity,
                503,
                "service unavailable",
            ));
        };
        if denylist.is_revoked(
            identity.user_id(),
            authorized.token_id(),
            authorized.token_family(),
            issued,
        ) {
            return Err(crate::deny::native_or_unauthorized(
                crate::deny::Refusal::Revoked,
                req.headers(),
                ctx,
            ));
        }
        if !denylist.loaded() {
            return Err(crate::http_gate::revoked_problem(
                req.headers(),
                &ctx.identity,
                "Session verification unavailable — re-authenticate.",
            ));
        }
        Ok((req, authorized))
    }
}

impl<K: KeySource + 'static> JmapAdmissionPort for JmapCommands<K> {
    fn admit_http<'a>(
        &'a self,
        req: Request<Body>,
        ctx: &'a DomainRequestContext,
        scope: AdmissionScope,
    ) -> BoxFuture<'a, Result<(Request<Body>, Authorized), Response<Body>>> {
        Box::pin(async move {
            let scope = match scope {
                AdmissionScope::Member => crate::deny::Scope::Member,
                AdmissionScope::User => crate::deny::Scope::User,
            };
            let ctx = RequestContext {
                identity: ctx.identity.clone(),
            };
            self.admit_http(req, &ctx, scope).await
        })
    }
    fn gate_problem(
        &self,
        headers: &HeaderMap,
        identity: &ClientIdentity,
        status: u16,
        detail: &str,
    ) -> Response<Body> {
        crate::http_gate::problem(headers, identity, status, detail)
    }

    fn unauthorized(&self, headers: &HeaderMap, ctx: &DomainRequestContext) -> Response<Body> {
        let route_ctx = RequestContext {
            identity: ctx.identity.clone(),
        };
        crate::deny::unauthorized(headers, &route_ctx)
    }

    fn check_push_app_entitlement<'a>(
        &'a self,
        user_id: i64,
        is_guest: bool,
        app: &'a str,
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async move {
            check_push_app_entitlement(self.tx_factory.app_pool(), user_id, is_guest, app)
                .await
                .map_err(|_| ())
        })
    }

    fn push_http_admission_allowed<'a>(&'a self) -> BoxFuture<'a, bool> {
        Box::pin(http_admission_allowed(&self.exec))
    }

    fn push_authenticate_and_check_revoked<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, PushAuthOutcome> {
        Box::pin(async move {
            let identity =
                match authenticate_detailed(&self.exec, &self.keys, &self.issuer, token).await {
                    Ok(id) => id,
                    Err(PushAuthError::GuestUnavailable) => return PushAuthOutcome::Unavailable,
                    Err(PushAuthError::GuestInactive) => return PushAuthOutcome::RevokedOrInactive,
                    Err(PushAuthError::Invalid) => return PushAuthOutcome::Invalid,
                };
            if revoked(&self.exec, &identity).await {
                PushAuthOutcome::RevokedOrInactive
            } else {
                PushAuthOutcome::Admitted(identity)
            }
        })
    }

    fn capture_device_proof_body<'a>(
        &'a self,
        req: &'a mut Request<Body>,
    ) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(crate::http_gate::capture_device_proof_body(req))
    }
    fn allows_native_prefetch(&self, policy: &serde_json::Value) -> bool {
        crate::attachment::allows_native_prefetch(policy)
    }
    fn command_authorization<'a>(
        &'a self,
        identity: &'a setjoin_authz::push::PushIdentity,
    ) -> BoxFuture<'a, Option<Authorized>> {
        Box::pin(identity.command_authorization(&self.exec))
    }
}
