//! Bounded deployment request decoder and lifecycle adapter.
use super::{Body, RequestContext};
use crate::deploy::{Node, StartError, Wizard};
use hyper::{Request, Response};
use setjoin_http_wire::input::{parse_json, Object};
use setjoin_http_wire::response::status_problem;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    nodes: Vec<Object<Node>>,
}

pub async fn serve(
    start: bool,
    wizard: &Wizard,
    r: &mut Request<Body>,
    user: setjoin_authz::principals::UserPrincipal,
    admin: &setjoin_authz::principals::AdminPermissionProof,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    if !start {
        wizard.reset().await;
        return setjoin_http_wire::response::no_content(c.scheme, id);
    }
    // Bound and validate the complete object before changing wizard state.
    let body = read_capped(r)
        .await
        .and_then(|bytes| parse_json::<Object<Input>>(&bytes).ok());
    let Some(Object(body)) = body else {
        return status_problem(400, "invalid JSON body", c.scheme, id);
    };
    if body.nodes.len() != 3 {
        return status_problem(
            400,
            "exactly 3 nodes required for HA deployment",
            c.scheme,
            id,
        );
    }
    // #542: hostnames/IP literals and POSIX user names only; nothing else reaches a command.
    let nodes = body
        .nodes
        .into_iter()
        .map(|Object(node)| node)
        .collect::<Vec<_>>();
    if let Err(detail) = crate::deploy::validate(&nodes) {
        return status_problem(400, detail, c.scheme, id);
    }
    if let Err(error) = wizard.begin(nodes, user, admin).await {
        let (status, detail) = match error {
            StartError::Active => (409, "Deployment already in progress."),
            StartError::Fenced => (500, "Deploy failed. Check the server logs for details."),
        };
        return status_problem(status, detail, c.scheme, id);
    }
    setjoin_http_wire::response::json_response(
        "{\"status\":\"deploying\"}\n".into(),
        hyper::StatusCode::ACCEPTED,
        c.scheme,
        id,
    )
}

/// Request body cap for the deployment start route.
const BODY_CAP: usize = 1 << 20;

/// The whole request body, or `None` when it exceeds [`BODY_CAP`] or fails to arrive.
async fn read_capped(r: &mut Request<Body>) -> Option<Vec<u8>> {
    // Test-only bug restoration (deploy-body-uncapped): no size bound.
    let cap = BODY_CAP;
    setjoin_http_wire::input::read_body(r, cap).await.ok()
}
