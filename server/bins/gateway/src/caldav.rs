//! Gateway `CalDavRoute` thin adapter over `setjoin_calendar::http::caldav`.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::{
    policy_gate::{PolicyGate, ProtocolSurface},
    token::KeySource,
};
pub(crate) use setjoin_calendar::http::caldav::reply;
pub(crate) use setjoin_http_wire::input::read_body;
use setjoin_pg::AppPool;
use std::sync::Arc;
mod timezone;

pub struct CalDavRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    timezones: Arc<timezone::Timezones>,
    basic: crate::dav_auth::DavBasicAuth,
    tx_factory: setjoin_authz::principals::TxFactory,
    policy_gate: Option<Arc<PolicyGate<K>>>,
}

impl<K: KeySource + 'static> CalDavRoute<K> {
    pub async fn new(exec: AppPool, keys: Arc<K>, issuer: String) -> Self {
        let timezones = timezone::Timezones::warm(&exec).await;
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        Self {
            exec,
            keys,
            issuer,
            timezones,
            basic: crate::dav_auth::DavBasicAuth::default(),
            tx_factory,
            policy_gate: None,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    pub fn with_basic_auth(mut self, basic: crate::dav_auth::DavBasicAuth) -> Self {
        self.basic = basic;
        self
    }
    pub fn with_policy_gate(mut self, policy_gate: Arc<PolicyGate<K>>) -> Self {
        self.policy_gate = Some(policy_gate);
        self
    }
    pub fn start_timezone_listener(&self, direct: String) {
        self.timezones.start(self.exec.clone(), direct);
    }
    pub fn start_timezone_hub(&self, hub: setjoin_pg::ListenHub) {
        self.timezones.start_with_hub(self.exec.clone(), hub);
    }
    pub fn timezone_listening(&self) -> bool {
        self.timezones.listening()
    }
}

impl<K: KeySource + 'static> Intercept for CalDavRoute<K> {
    fn shutdown(&self) {
        self.timezones.stop();
    }
    fn owns_policy_gate(&self, _r: &Request<Body>) -> bool {
        true
    }
    fn requires_session(&self, _r: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        setjoin_calendar::http::caldav::matches(r.uri().path())
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_user_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (keys, issuer, timezones, basic, tx, policy_gate) = (
            self.keys.clone(),
            self.issuer.clone(),
            self.timezones.clone(),
            self.basic.clone(),
            self.tx_factory.clone(),
            self.policy_gate.clone(),
        );
        Box::pin(async move {
            let (auth, user_principal) = match basic
                .admit_dav(
                    policy_gate.as_deref(),
                    &tx,
                    &keys,
                    &issuer,
                    ProtocolSurface::CalDav,
                    &mut r,
                    &c,
                )
                .await
            {
                Ok(ok) => ok,
                Err(response) => return response,
            };
            let dom_c = setjoin_calendar::http::RequestContext {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            setjoin_calendar::http::caldav::handle(
                &tx,
                &auth,
                &user_principal,
                timezones.cache(),
                r,
                dom_c,
            )
            .await
        })
    }
}
