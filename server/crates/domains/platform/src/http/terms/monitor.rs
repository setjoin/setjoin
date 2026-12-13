//! Live counters and periodic reports require one unambiguous selector.
use super::super::Body;
use super::{Action, Env};
use crate::monitor;
use hyper::{Request, Response};
use setjoin_http_wire::response::status_problem;

pub(super) async fn run(what: Action, r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    let (pairs, invalid) = setjoin_http_wire::query::parse_query(r.uri().query());
    let error = |detail| status_problem(400, detail, e.c.scheme, e.id);
    let result = match what {
        Action::MonitorLive => {
            let mut fields = pairs.iter().filter(|(key, _)| key == "sections");
            let sections = match fields.next().map(|(_, v)| v.as_str()) {
                None | Some("") => monitor::SECTIONS.to_vec(),
                Some(raw) => raw.split(',').collect(),
            };
            if invalid
                || fields.next().is_some()
                || sections.len() > monitor::SECTIONS.len()
                || sections.iter().enumerate().any(|(i, name)| {
                    !monitor::SECTIONS.contains(name) || sections[..i].contains(name)
                })
            {
                return error("invalid monitor sections");
            }
            let tasks = tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks() as u64;
            monitor::live(e.factory, e.admin, &sections, tasks).await
        }
        _ => {
            let mut fields = pairs.iter().filter(|(key, _)| key == "days");
            let days = match fields.next().map(|(_, v)| v.as_str()) {
                None => Some(7),
                Some(s) if s.bytes().all(|b| b.is_ascii_digit()) => {
                    s.parse::<i64>().ok().filter(|n| (1..=90).contains(n))
                }
                _ => None,
            };
            let Some(days) = days.filter(|_| !invalid && fields.next().is_none()) else {
                return error("days must be a single integer from 1 to 90");
            };
            monitor::summary(e.factory, e.admin, days).await
        }
    };
    match result {
        Ok(body) => e.reply(body, 200),
        Err(_) => status_problem(500, "database error", e.c.scheme, e.id),
    }
}
