//! Chat presence: authenticated user scope, independent of mailbox ownership.
use super::{token::KeySource, JmapCommands};
use crate::connections::ConnectionRegistry;
use crate::ports::{Body, BoxFuture, PushAuthOutcome, RequestContext};
use hyper::{Method, Request, Response, StatusCode};
use std::{collections::HashSet, sync::Arc};

pub struct PresenceRoute<K: KeySource + 'static> {
    pub commands: Arc<JmapCommands<K>>,
    pub registry: ConnectionRegistry,
}

impl<K: KeySource + 'static> PresenceRoute<K> {
    pub fn matches(&self, r: &Request<Body>) -> bool {
        matches!(*r.method(), Method::GET | Method::HEAD) && r.uri().path() == "/api/chat/presence"
    }

    pub fn handle(
        &self,
        r: Request<Body>,
        c: RequestContext,
    ) -> BoxFuture<'static, Response<Body>> {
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
            let identity = match commands
                .admission
                .push_authenticate_and_check_revoked(&token)
                .await
            {
                PushAuthOutcome::Admitted(identity) => identity,
                PushAuthOutcome::Unavailable => {
                    return super::push::problem_response(&r, &c, 503, "service unavailable", "")
                }
                PushAuthOutcome::RevokedOrInactive => {
                    return super::push::problem_response(&r, &c, 401, "Unauthorized", "")
                }
                PushAuthOutcome::Invalid => {
                    return commands.admission.unauthorized(r.headers(), &c)
                }
            };
            if (identity.is_guest()
                && !commands
                    .presence
                    .feature_enabled(&commands.tx_factory, "feature.guest_accounts")
                    .await)
                || !commands
                    .presence
                    .feature_enabled(&commands.tx_factory, "feature.chat")
                    .await
            {
                return super::push::plain(&r, &c, StatusCode::NOT_FOUND, "404 page not found\n");
            }
            let user = identity.user_id();
            let Ok(actor) = setjoin_contracts::ids::ActorId::new(user) else {
                return commands.admission.unauthorized(r.headers(), &c);
            };
            let mut nonce = [0; 16];
            let _ = getrandom::getrandom(&mut nonce);
            let id = super::reply::request_id(r.headers().get("x-request-id"), nonce);
            let language = setjoin_http_wire::accept_language(r.headers());
            let entitled = commands
                .presence
                .chat_entitled(&commands.tx_factory, user)
                .await
                .unwrap_or(false);
            if !entitled {
                if let Ok(principal) = commands
                    .tx_factory
                    .mint_capability_user(actor, "", "")
                    .await
                {
                    let _ = commands
                        .tx_factory
                        .audit_app_blocked(&principal, "chat", &c.identity.client_ip.to_string())
                        .await;
                }
                let body = setjoin_http_wire::Problem::new(
                    403,
                    "Access to this application is not permitted for your account.",
                )
                .kind("https://setjoin.com/errors/forbidden")
                .instance("/chat/presence")
                .body();
                let mut response = super::reply::response(body, c.identity.proto, id);
                *response.status_mut() = StatusCode::FORBIDDEN;
                response
                    .headers_mut()
                    .insert("content-type", "application/problem+json".parse().unwrap());
                response
                    .headers_mut()
                    .insert("content-language", language.parse().unwrap());
                return response;
            }
            let Ok(pairs) = parse_user_ids_query(r.uri().query().unwrap_or("")) else {
                return presence_problem(
                    400,
                    "invalid userIds",
                    "/chat/presence",
                    &c,
                    id,
                    &language,
                );
            };
            let ids: Vec<i64> = pairs.iter().map(|(_, v)| *v).collect();
            let mut admitted = HashSet::new();
            if identity.is_guest() && !ids.is_empty() {
                match commands
                    .presence
                    .chat_co_member_ids(&commands.tx_factory, user, &ids)
                    .await
                {
                    Ok(rows) => {
                        admitted.extend(rows);
                    }
                    Err(()) => {
                        return presence_problem(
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
            let out = filter_presence_map(pairs, identity.is_guest(), &admitted, |u| {
                registry.is_online(u)
            });
            super::reply::response(
                serde_json::Value::Object(out).to_string() + "\n",
                c.identity.proto,
                id,
            )
        })
    }
}

fn presence_problem(
    status: u16,
    detail: &str,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    setjoin_http_wire::instance_problem(status, detail, path, Some(language), c.identity.proto, &id)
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

pub fn parse_user_ids_query(raw_query: &str) -> Result<Vec<(String, i64)>, ()> {
    let raw = query(raw_query);
    let mut pairs = Vec::new();
    for key in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let value = key.parse::<i64>().map_err(|_| ())?;
        pairs.push((key.to_owned(), value));
    }
    Ok(pairs)
}

pub fn filter_presence_map(
    pairs: Vec<(String, i64)>,
    is_guest: bool,
    admitted: &HashSet<i64>,
    is_online: impl Fn(i64) -> bool,
) -> serde_json::Map<String, serde_json::Value> {
    let mut out = serde_json::Map::new();
    for (key, user) in pairs {
        out.insert(
            key,
            serde_json::Value::Bool((!is_guest || admitted.contains(&user)) && is_online(user)),
        );
    }
    out
}
