//! Chat presence: authenticated user scope, independent of mailbox ownership.
use super::JmapCommands;
use crate::connections::ConnectionRegistry;
use crate::{Body, BoxFuture, RequestContext};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_contracts::ids::ActorId;
use std::{collections::HashSet, sync::Arc};

pub struct PresenceRoute {
    pub commands: Arc<JmapCommands>,
    pub registry: ConnectionRegistry,
}
impl PresenceRoute {
    pub fn matches(&self, r: &Request<Body>) -> bool {
        matches!(*r.method(), Method::GET | Method::HEAD) && r.uri().path() == "/api/chat/presence"
    }
    pub fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let commands = self.commands.clone();
        let registry = self.registry.clone();
        Box::pin(async move {
            // Fail closed natively with 503 if HTTP admission gate is closed.
            if !commands.admission.push_http_admission_allowed().await {
                return super::push::problem_response(&r, &c, 503, "service unavailable", "");
            }
            let Some(token) = setjoin_authz::token::extract(r.headers()) else {
                return commands.admission.unauthorized(r.headers(), &c);
            };
            use crate::ports::PushAuthOutcome;
            let identity = match commands
                .admission
                .push_authenticate_and_check_revoked(&token)
                .await
            {
                PushAuthOutcome::Admitted(identity) => identity,
                PushAuthOutcome::Unavailable => {
                    return super::push::problem_response(&r, &c, 503, "service unavailable", "")
                }
                PushAuthOutcome::Invalid => {
                    return commands.admission.unauthorized(r.headers(), &c)
                }
                PushAuthOutcome::RevokedOrInactive => {
                    return super::push::problem_response(&r, &c, 401, "Unauthorized", "")
                }
            };
            if (identity.is_guest()
                && !enabled(&commands.tx_factory, "feature.guest_accounts").await)
                || !enabled(&commands.tx_factory, "feature.chat").await
            {
                return super::push::plain(&r, &c, StatusCode::NOT_FOUND, "404 page not found\n");
            }
            let user = identity.user_id();
            let Ok(actor) = ActorId::new(user) else {
                return commands.admission.unauthorized(r.headers(), &c);
            };
            let mut nonce = [0; 16];
            let _ = getrandom::getrandom(&mut nonce);
            let id = super::reply::request_id(r.headers().get("x-request-id"), nonce);
            let language = setjoin_http_wire::response::accept_language(r.headers());
            let user_principal = commands
                .tx_factory
                .mint_capability_user(actor, "", "")
                .await;
            if !commands
                .tx_factory
                .run_public_read_contract(&crate::sql::SEAM_APP_ENTITLED, &[&user, &"chat"])
                .await
                .is_ok_and(|r| {
                    r.first().and_then(|row| row.try_get::<_, bool>(0).ok()) == Some(true)
                })
            {
                if let Ok(ref principal) = user_principal {
                    let _ = commands
                        .tx_factory
                        .audit_app_blocked(principal, "chat", &c.identity.client_ip.to_string())
                        .await;
                }
                let body = crate::problem::Problem::new(
                    403,
                    "Access to this application is not permitted for your account.",
                )
                .kind("https://setjoin.com/errors/forbidden")
                .instance("/chat/presence")
                .body();
                let mut response = super::reply::response(body, c.identity.proto, id);
                *response.status_mut() = StatusCode::FORBIDDEN;
                response.headers_mut().insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("application/problem+json"),
                );
                if let Ok(value) = language.parse() {
                    response.headers_mut().insert("content-language", value);
                }
                return response;
            }
            let raw = query(r.uri().query().unwrap_or(""));
            let mut ids = Vec::new();
            let mut keys = Vec::new();
            for key in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let Ok(value) = key.parse::<i64>() else {
                    return problem(400, "invalid userIds", "/chat/presence", &c, id, &language);
                };
                ids.push(value);
                keys.push(key.to_owned());
            }
            let mut admitted = HashSet::new();
            if identity.is_guest() && !ids.is_empty() {
                let Ok(ref principal) = user_principal else {
                    return problem(
                        500,
                        "presence scope lookup failed",
                        "/chat/presence",
                        &c,
                        id,
                        &language,
                    );
                };
                match commands
                    .tx_factory
                    .run_user_read_contract(
                        principal,
                        &crate::sql::PRESENCE_CO_MEMBERS,
                        &[&user, &ids],
                    )
                    .await
                {
                    Ok(rows) => {
                        admitted.extend(rows.iter().filter_map(|r| r.try_get::<_, i64>(0).ok()));
                    }
                    Err(_) => {
                        return problem(
                            500,
                            "presence scope lookup failed",
                            "/chat/presence",
                            &c,
                            id,
                            &language,
                        );
                    }
                }
            }
            let mut out = serde_json::Map::new();
            for (key, user) in keys.into_iter().zip(ids) {
                out.insert(
                    key,
                    serde_json::Value::Bool(
                        (!identity.is_guest() || admitted.contains(&user))
                            && registry.is_online(user),
                    ),
                );
            }
            super::reply::response(
                serde_json::Value::Object(out).to_string() + "\n",
                c.identity.proto,
                id,
            )
        })
    }
}

/// Go's URL.Query discards an invalid pair while retaining other pairs.
fn query(raw: &str) -> String {
    for field in raw.split('&') {
        if field.contains(';') || !valid_escapes(field.as_bytes()) {
            continue;
        }
        if let Some((key, value)) = url::form_urlencoded::parse(field.as_bytes()).next() {
            if key == "userIds" {
                return value.into_owned();
            }
        }
    }
    String::new()
}
fn valid_escapes(bytes: &[u8]) -> bool {
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            if at + 2 >= bytes.len() || !bytes[at + 1..at + 3].iter().all(u8::is_ascii_hexdigit) {
                return false;
            }
            at += 3;
        } else {
            at += 1
        }
    }
    true
}

async fn enabled(exec: &crate::TxFactory, key: &str) -> bool {
    exec.run_public_read_contract(&crate::sql::PRESENCE_ENABLED, &[&key])
        .await
        .is_ok_and(|r| r[0].get::<_, bool>(0))
}

fn problem(
    status: u16,
    detail: &str,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    setjoin_http_wire::response::render_problem(
        &crate::problem::Problem::new(status, detail).instance(path),
        Some(language),
        c.identity.proto,
        &id,
    )
}
