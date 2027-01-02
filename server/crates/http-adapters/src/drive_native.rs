//! #333 native Drive token issuance; proof and mint live in shared authz/identity.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response, StatusCode};
use setjoin_authz::{
    auth_authority::{AuthAuthority, AuthAuthorityError, DriveTokenRequest},
    policy_gate::PolicyGate,
    push,
    token::KeySource,
};
use setjoin_http_wire::response;
use setjoin_identity::drive_token::Refused;
use setjoin_pg::AppPool;
use std::sync::Arc;

/// Scoped Drive native-token HMAC secret (`DRIVE_NATIVE_TOKEN_SECRET`), falling
/// back to `JWT_SECRET` in co-located / legacy deployments.
pub fn drive_native_secret_from_env() -> Option<String> {
    std::env::var("DRIVE_NATIVE_TOKEN_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("JWT_SECRET").ok().filter(|s| !s.is_empty()))
}

pub struct NativeTokenRoute<K: KeySource + 'static> {
    exec: AppPool,
    keys: Arc<K>,
    issuer: String,
    signer: Option<Arc<setjoin_identity::drive_token::Issuer>>,
    authority: Option<Arc<dyn AuthAuthority>>,
    basic: crate::dav_auth::DavBasicAuth,
    tx_factory: setjoin_authz::principals::TxFactory,
    policy_gate: Option<Arc<PolicyGate<K>>>,
}
impl<K: KeySource + 'static> NativeTokenRoute<K> {
    pub fn new(exec: AppPool, keys: Arc<K>, issuer: String, secret: Option<&str>) -> Self {
        let signer = secret.filter(|s| !s.is_empty()).map(|s| {
            Arc::new(setjoin_identity::drive_token::Issuer::new(
                s.as_bytes(),
                issuer.clone(),
            ))
        });
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        Self {
            exec,
            keys,
            issuer,
            signer,
            authority: None,
            basic: crate::dav_auth::DavBasicAuth::default(),
            tx_factory,
            policy_gate: None,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    pub fn with_policy_gate(mut self, policy_gate: Arc<PolicyGate<K>>) -> Self {
        self.policy_gate = Some(policy_gate);
        self
    }
    /// Delegate Drive native-token minting to an [`AuthAuthority`] when no
    /// local signing secret is configured on this HTTP node.
    pub fn with_authority(mut self, authority: Arc<dyn AuthAuthority>) -> Self {
        self.authority = Some(authority);
        self
    }
    pub fn with_chain(mut self, chain: Option<Arc<setjoin_authz::auth_chain::Chain>>) -> Self {
        self.basic.chain = chain;
        self
    }
    pub fn with_basic_auth(mut self, basic: crate::dav_auth::DavBasicAuth) -> Self {
        self.basic = basic;
        self
    }
}
impl<K: KeySource + 'static> Intercept for NativeTokenRoute<K> {
    fn owns_policy_gate(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        r.method() == hyper::Method::POST && r.uri().path() == "/api/drive/native-token"
    }
    fn admits_member(&self, h: hyper::HeaderMap, _scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            let Some(t) = setjoin_authz::token::presented(&h) else {
                return false;
            };
            matches!(push::authenticate_drive(&exec,&*keys,&issuer,&t).await,Ok(p) if !p.is_guest())
        })
    }
    fn handle(&self, mut r: Request<Body>, context: RequestContext) -> BoxFuture<Response<Body>> {
        let (keys, issuer, signer, authority, basic, tx_factory, policy_gate) = (
            self.keys.clone(),
            self.issuer.clone(),
            self.signer.clone(),
            self.authority.clone(),
            self.basic.clone(),
            self.tx_factory.clone(),
            self.policy_gate.clone(),
        );
        Box::pin(async move {
            let id = response::request_id(
                r.headers().get("x-request-id"),
                response::random_operation().unwrap_or_default(),
            );
            let scheme = context.identity.proto;
            // Preserve CSRF-before-auth ordering (#491) ahead of credential parsing & PolicyGate.
            if !matches!(
                *r.method(),
                hyper::Method::GET | hyper::Method::HEAD | hyper::Method::OPTIONS
            ) && !setjoin_authz::csrf::allows(r.headers(), context.identity.proto)
            {
                let problem = crate::problem::Problem::new(403, "CSRF validation failed")
                    .title("csrf_failed");
                return response::render_problem(&problem, None, scheme, &id);
            }
            let admission = match basic
                .admit_drive_native(
                    policy_gate.as_deref(),
                    &tx_factory,
                    &keys,
                    &issuer,
                    &mut r,
                    &context,
                )
                .await
            {
                Ok(adm) => adm,
                Err(resp) => return *resp,
            };
            let source = admission.to_push_identity();
            let issued = if let Some(signer) = signer {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs() as i64);
                signer.issue(&source, now).map_err(|e| match e {
                    Refused::DeviceBound => AuthAuthorityError::DeviceBound,
                    Refused::Expired => AuthAuthorityError::Expired,
                })
            } else if let Some(authority) = authority {
                let req = DriveTokenRequest {
                    user_id: source.user_id(),
                    email: source.email().to_owned(),
                    jti: source.token_id().to_owned(),
                    family: source.token_family().to_owned(),
                    account_type: source.account_type().to_owned(),
                    actor_id: source.act(),
                    expires_at: source.expires_at(),
                    device_bound: source.has_device_binding(),
                };
                authority
                    .mint_drive_token(req)
                    .await
                    .map(|minted| minted.raw_json)
            } else {
                return context.problem(500, "native-token minting is not configured", &id);
            };
            match issued {
                Ok(body) => response::json_response(body, StatusCode::OK, scheme, &id),
                Err(AuthAuthorityError::DeviceBound) => context.problem(
                    403,
                    "native tokens are unavailable to device-bound sessions",
                    &id,
                ),
                Err(AuthAuthorityError::Expired) => context.problem(401, "session expired", &id),
                Err(AuthAuthorityError::Unavailable(_)) => {
                    context.problem(503, "service unavailable", &id)
                }
                Err(_) => context.problem(500, "native-token minting is not configured", &id),
            }
        })
    }
}
