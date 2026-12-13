//! Curated applications projection (`GET /admin/apps`) and retired mutation
//! entry points (`POST /admin/apps/{appId}/operations*` -> 410 Gone).
use super::super::{office_response, render, Body};
use super::{Action, Env};
use crate::apps;
use hyper::Request;
use hyper::Response;
use setjoin_http_wire::problem::Problem;

const RETIRED_TYPE: &str = "https://setjoin.com/errors/managed-office-delivery-retired";
const RETIRED_TITLE: &str = "Managed Office delivery retired";
const RETIRED_DETAIL: &str = "Managed Collabora CODE installation and recovery are retired because in-gateway container management is no longer supported.";
const RETIRED_REMEDIATION: &str = "Provision Collabora CODE externally and configure the Office provider under Admin > System > Office.";

pub(super) async fn run(what: Action, _r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    if what == Action::AppList {
        return match apps::list(e.factory, e.admin).await {
            Ok(body) => e.reply(body, 200),
            Err(f) => office_response::reducer_problem(&f, &e.raw_path, true, e.c.scheme, e.id),
        };
    }
    render(
        &Problem::new(410, RETIRED_DETAIL)
            .kind(RETIRED_TYPE)
            .title(RETIRED_TITLE)
            .instance(e.instance_path)
            .remediation(RETIRED_REMEDIATION),
        Some(&e.language),
        e.c.scheme,
        e.id,
    )
}
