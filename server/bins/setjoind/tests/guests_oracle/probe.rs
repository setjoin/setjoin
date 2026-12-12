//! Deliberate adapter fault at the real HTTP boundary, never a rewritten observation.
use hyper::{Request, Response};
use setjoin_admin_adapters::guests::GuestsRoute;
use setjoin_authz::token::KeySource;
use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext};
pub struct Probe<K: KeySource + 'static> {
    pub inner: GuestsRoute<K>,
    pub changed_status: bool,
    pub unfiltered: bool,
    pub fallback: Option<std::net::SocketAddr>,
}
impl<K: KeySource + 'static> Intercept for Probe<K> {
    fn matches(&self, r: &Request<Body>) -> bool {
        self.inner.matches(r)
    }
    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        self.inner.admits_member(h, s)
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        if self.unfiltered {
            let exec = self.inner.exec.clone();
            let worker = self.inner.worker.clone();
            let keys = self.inner.keys.clone();
            let issuer = self.inner.issuer.clone();
            let fallback = self.fallback;
            return Box::pin(async move {
                let Some(auth) = setjoin_authz::authorize_request(
                    &exec,
                    &keys,
                    &issuer,
                    r.headers(),
                    c.identity.proto,
                )
                .await
                else {
                    if let Some(addr) = fallback {
                        return crate::common::replay_client(addr)
                            .forward(r, &c.identity)
                            .await;
                    }
                    return Response::builder()
                        .status(hyper::StatusCode::BAD_GATEWAY)
                        .body(crate::common::full("bad gateway\n"))
                        .expect("test response");
                };
                let user = auth.context().user_id();
                let source = setjoin_guests::sql::GUEST_LIST.sql;
                let guarded="WHERE guest_admin_can_reach_with_permission($1,g.user_id,'guests.view')\n\t\t   OR guest_admin_can_reach_with_permission($1,g.user_id,'guests.manage')";
                assert!(source.contains(guarded));
                let sql = source.replace(guarded, "WHERE $1::bigint>0");
                let mut tx = worker
                    .begin_repeatable_read_only()
                    .await
                    .expect("unfiltered owner tx");
                let rows = tx
                    .query(&sql, &[(&user, setjoin_pg::Type::INT8)])
                    .await
                    .expect("unfiltered owner query");
                let _ = tx.rollback().await;
                let body: String = rows[0].get(0);
                let mut response = Response::new(crate::common::full(body + "\n"));
                response.headers_mut().insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("application/json"),
                );
                return response;
            });
        }
        let future = self.inner.handle(r, c);
        let changed = self.changed_status;
        Box::pin(async move {
            let mut response = future.await;
            if changed {
                *response.status_mut() = hyper::StatusCode::IM_A_TEAPOT;
            }
            response
        })
    }
}
pub fn rejected(
    result: Result<(), crate::common::BoxError>,
    route: &str,
) -> Result<(), crate::common::BoxError> {
    let error = result
        .expect_err("planted status mutant survived")
        .to_string();
    if !error.contains("/response/status") {
        return Err(format!("mutant failed outside response status: {error}").into());
    }
    eprintln!("MUTANT-REJECTED: {route} :: changed-status");
    Ok(())
}
pub async fn no_go(address: std::net::SocketAddr) -> Result<(), crate::common::BoxError> {
    let response = crate::common::send(
        address,
        Request::get("/_gateway/metrics").body(crate::common::full(""))?,
    )
    .await;
    let body = String::from_utf8(crate::common::body_bytes(response).await.to_vec())?;
    if !setjoin_conformance::active_metrics(&body) {
        return Err(format!("invalid host metrics {body}").into());
    }
    Ok(())
}
