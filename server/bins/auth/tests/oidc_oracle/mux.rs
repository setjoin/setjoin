//! Public namespace ownership and the auth handler's own unknown-child replies.
use super::*;

pub(super) async fn run(route: &str, kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let public = matches!(
        route,
        "authorize_mux" | "oauth_namespace" | "gateway_oauth_mux"
    );
    let env = grants::Env::start(public).await?;
    let result = check(&env, route, kind).await;
    env.close().await?;
    result
}

pub(super) async fn check(env: &grants::Env, route: &str, kind: &str) -> Result<(), Err> {
    let mut headers =
        json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"});
    let path = match route {
        "well_known_mux" => "/.well-known/not-a-provider-route",
        "authorize_mux" => "/authorize/unknown",
        "oauth_namespace" => "/oauth",
        "gateway_oauth_mux" | "oauth_mux" => "/oauth/unknown",
        _ => return Err("unknown namespace".into()),
    };
    if matches!(route, "well_known_mux" | "oauth_mux") {
        headers["vary"] = json!("Origin")
    } else {
        headers["cache-control"] = json!("no-store")
    }
    let (body, hs) = match kind {
        "success" => ("", vec![]),
        "cross-tenant" => ("", vec![("authorization", "Bearer foreign")]),
        "invalid-input" => ("{", vec![]),
        _ => return Err("unknown namespace check".into()),
    };
    env.send("GET", path, body.into(), &hs).await?.verify((
        404,
        headers,
        json!("404 page not found\n"),
    ))
}
