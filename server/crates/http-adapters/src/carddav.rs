//! Gateway `CardDavRoute` thin adapter over `setjoin_calendar::http::carddav`.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use serde_json::Value;
use setjoin_authz::{
    policy_gate::{PolicyGate, ProtocolSurface},
    principals::UserPrincipal,
    token::KeySource,
};
use setjoin_calendar::http::carddav::{self, CardDavGalPort};
use setjoin_calendar::sql as cal_sql;
use setjoin_pg::{AppPool, WorkerPool};
use std::sync::Arc;

struct GatewayCardDavGal(WorkerPool);

impl CardDavGalPort for GatewayCardDavGal {
    fn search_users<'a>(
        &'a self,
        user: &'a UserPrincipal,
        id: Option<i64>,
        text: &'a str,
        limit: Option<i64>,
    ) -> setjoin_calendar::http::BoxFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let uid = user.user().get();
            let pattern = format!("%{text}%");
            let contract = if setjoin_contracts::mutants::on("gal-manager-disclosed") {
                &cal_sql::CARDDAV_GAL_USERS_MUTANT
            } else {
                &cal_sql::CARDDAV_GAL_USERS
            };
            let Ok(mut tx) = self.0.begin_repeatable_read_only().await else {
                return Vec::new();
            };
            let res = tx
                .query_contract(contract, &[&uid, &id, &text, &pattern, &limit])
                .await;
            let _ = tx.rollback().await;
            res.unwrap_or_default()
                .iter()
                .filter_map(|r| r.try_get::<_, String>(0).ok())
                .filter_map(|raw| serde_json::from_str(&raw).ok())
                .collect()
        })
    }
}

pub struct CardDavRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    basic: crate::dav_auth::DavBasicAuth,
    tx_factory: setjoin_authz::principals::TxFactory,
    policy_gate: Option<Arc<PolicyGate<K>>>,
}

impl<K: KeySource + 'static> CardDavRoute<K> {
    pub fn new(exec: AppPool, keys: Arc<K>, issuer: String) -> Self {
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        Self {
            exec,
            worker: None,
            keys,
            issuer,
            basic: crate::dav_auth::DavBasicAuth::default(),
            tx_factory,
            policy_gate: None,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    pub fn with_worker(mut self, worker: WorkerPool) -> Self {
        self.worker = Some(worker);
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
}

impl<K: KeySource + 'static> Intercept for CardDavRoute<K> {
    fn owns_policy_gate(&self, _r: &Request<Body>) -> bool {
        true
    }
    fn requires_session(&self, _: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        carddav::matches(r.uri().path())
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
        let (worker, keys, issuer, basic, tx, policy_gate) = (
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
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
                    ProtocolSurface::CardDav,
                    &mut r,
                    &c,
                )
                .await
            {
                Ok(ok) => ok,
                Err(response) => return response,
            };
            let gal = worker.map(GatewayCardDavGal);
            let dom_c = setjoin_calendar::http::RequestContext {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            carddav::handle(
                &tx,
                gal.as_ref().map(|g| g as &dyn CardDavGalPort),
                &auth,
                &user_principal,
                r,
                dom_c,
            )
            .await
        })
    }
}

pub struct Unregistered {
    pub fallback: crate::catchall::CatchallRoute,
}

impl Intercept for Unregistered {
    fn matches(&self, r: &Request<Body>) -> bool {
        carddav::matches(r.uri().path())
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        if !matches!(*r.method(), hyper::Method::GET | hyper::Method::HEAD) {
            return Box::pin(async move { crate::surface::unregistered(&r, c.identity.proto) });
        }
        self.fallback.handle(r, c)
    }
}
