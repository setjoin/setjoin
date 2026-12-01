//! Thin gateway adapter for `POST /api/recovery/uploads`; logic lives in
//! `setjoin_blobs::http::recovery_begin`.

use std::sync::Arc;

use hyper::{Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_blobs::http::recovery_begin::{handle_begin, matches_begin_route};

pub use setjoin_blobs::http::recovery_begin::ReceiptKeys;

use crate::{recovery::RecoveryCommands, Body, BoxFuture, Intercept, RequestContext};

pub struct BeginRoute<K: KeySource + 'static>(
    pub Arc<RecoveryCommands<K>>,
    pub Option<Arc<ReceiptKeys>>,
);

impl<K: KeySource + 'static> Intercept for BeginRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }

    fn matches(&self, r: &Request<Body>) -> bool {
        matches_begin_route(r.method(), r.uri().path())
    }

    fn admits_member(&self, h: hyper::HeaderMap, _s: &'static str) -> BoxFuture<bool> {
        let c = self.0.clone();
        Box::pin(async move { c.admits_member(&h, "POST", "/api/recovery/uploads").await })
    }

    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let commands = self.0.clone();
        let keys = self.1.clone();
        Box::pin(async move {
            let (r, a) = match commands
                .admit_route(r, &c, commands.store.is_some() && keys.is_some())
                .await
            {
                Ok(ok) => ok,
                Err(response) => return response,
            };
            let Ok(db) = commands.mint_db(&a, &c).await else {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                return setjoin_http_wire::bare_problem(
                    500,
                    "recovery control operation failed",
                    c.identity.proto,
                    &id,
                );
            };
            handle_begin(r, c.identity.proto, keys.as_deref(), &db).await
        })
    }
}
