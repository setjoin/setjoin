//! Group `monitor`: `GET /admin/monitor/live` and `GET /admin/reports/summary`, both
//! behind `requireMailPerm` and read-only. Go answers a failed summary with a minimal
//! problem; the live counters never fail.
use setjoin_http_wire::response::status_problem;
use super::super::Body;
use super::{Action, Env};
use hyper::Request;
use hyper::Response;

pub(super) async fn run(what: Action, r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    match what {
        Action::MonitorLive => {
            let sections = setjoin_http_wire::query::query_param(r.uri().query(), "sections")
                .unwrap_or_default();
            let goroutines = tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks() as u64;
            let body = crate::monitor::live(e.factory, e.admin, &sections, goroutines).await;
            e.reply(body, 200)
        }
        _ => {
            let raw =
                setjoin_http_wire::query::query_param(r.uri().query(), "days").unwrap_or_default();
            let days = crate::monitor::days(&raw);
            let period = if raw.is_empty() { "7" } else { raw.as_str() };
            match crate::monitor::summary(e.factory, e.admin, period, days).await {
                Ok(body) => e.reply(body, 200),
                Err(_) => status_problem(500, "database error", e.c.scheme, e.id),
            }
        }
    }
}
