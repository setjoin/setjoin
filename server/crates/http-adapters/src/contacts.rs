//! Gateway `ContactsRoute` thin adapter over `setjoin_calendar::http::contacts`.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_calendar::http::contacts;
use setjoin_pg::AppPool;
use std::sync::Arc;

pub struct ContactsRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

impl<K: KeySource + 'static> Intercept for ContactsRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        contacts::matches(r.uri().path())
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer, tx) = (
            self.exec.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.tx_factory.clone(),
        );
        Box::pin(async move {
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let dom_c = setjoin_calendar::http::RequestContext {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            contacts::handle(
                &tx,
                auth,
                r,
                dom_c,
                &setjoin_directory_sync::ldap::canonical_address,
            )
            .await
        })
    }
}
