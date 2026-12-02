//! Thin gateway adapter for `POST /api/recovery/uploads/{session}/finalize`;
//! logic lives in `setjoin_blobs::http::recovery_finalize`.

use std::sync::Arc;

use hyper::{Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_blobs::http::recovery_finalize::{handle_finalize, matches_finalize_route};

pub use setjoin_blobs::http::recovery_finalize::{ClamAV, MalwareScanner};

use crate::{recovery::RecoveryCommands, Body, BoxFuture, Intercept, RequestContext};

pub struct FinalizeRoute<K: KeySource + 'static>(
    pub Arc<RecoveryCommands<K>>,
    pub Option<Arc<dyn MalwareScanner>>,
);

impl<K: KeySource + 'static> Intercept for FinalizeRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }

    fn matches(&self, r: &Request<Body>) -> bool {
        matches_finalize_route(r.method(), r.uri().path())
    }

    fn admits_member(&self, h: hyper::HeaderMap, _s: &'static str) -> BoxFuture<bool> {
        let commands = self.0.clone();
        Box::pin(async move {
            commands
                .admits_member(&h, "POST", "/api/recovery/uploads/x/finalize")
                .await
        })
    }

    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let commands = self.0.clone();
        let scanner = self.1.clone();
        Box::pin(async move {
            let (r, a) = match commands.admit_route(r, &c, commands.store.is_some()).await {
                Ok(ok) => ok,
                Err(response) => return response,
            };
            let Ok(db) = commands.mint_db(&a, &c).await else {
                let id = crate::jmap::reply::request_id(
                    r.headers().get("x-request-id"),
                    crate::jmap::random().unwrap_or([0; 16]),
                );
                return setjoin_http_wire::bare_problem(
                    400,
                    "mail recovery operation failed",
                    c.identity.proto,
                    &id,
                );
            };
            handle_finalize(
                r,
                c.identity.proto,
                &db,
                commands.store.as_deref(),
                scanner.as_deref(),
            )
            .await
        })
    }
}
