//! F08 slice `webhooks` HTTP handlers (#302/#684).
use setjoin_http_wire::response::status_problem;
use super::{json_body, segment, unknown_outcome, Body, BoxFuture, RequestContext};
use crate::{
    webhook_secret::SecretCodec,
    webhooks::{self as db, Failure},
};
use hyper::{Method, Request, Response};
use serde::de::{MapAccess, Visitor};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, StatementFailure};

pub struct CreateWebhook<'a> {
    pub owner: i64,
    pub url: &'a str,
    pub sealed: &'a [u8],
    pub key_id: &'a str,
    pub types_json: &'a str,
    pub scope: &'a str,
}

pub struct RotateWebhook<'a> {
    pub sub_id: i64,
    pub owner: i64,
    pub sealed_prev: &'a Option<Vec<u8>>,
    pub key_id: &'a str,
    pub sealed_new: &'a [u8],
    pub stored: &'a Option<Vec<u8>>,
    pub current_key: &'a Option<String>,
}

pub trait PlatformWebhooksWorkerPort: Send + Sync {
    fn webhook_create<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        request: CreateWebhook<'a>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<CommandOutcome<i64, StatementFailure>, ()>>;

    fn webhook_delete<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        sub_id: i64,
        owner: i64,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<CommandOutcome<bool, StatementFailure>, ()>>;

    fn webhook_rotate_update<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        request: RotateWebhook<'a>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<CommandOutcome<bool, StatementFailure>, ()>>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    List,
    Create,
    Delete,
    Rotate,
    Deliveries,
    Events,
}

pub fn action(method: &Method, path: &str) -> Option<Action> {
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let (post, delete) = (*method == Method::POST, *method == Method::DELETE);
    let table: [(bool, &str, Action); 6] = [
        (reads, "/api/admin/webhooks", Action::List),
        (post, "/api/admin/webhooks", Action::Create),
        (delete, "/api/admin/webhooks/{id}", Action::Delete),
        (
            post,
            "/api/admin/webhooks/{id}/rotate-secret",
            Action::Rotate,
        ),
        (
            reads,
            "/api/admin/webhooks/{id}/deliveries",
            Action::Deliveries,
        ),
        (reads, "/api/admin/webhooks/events", Action::Events),
    ];
    table
        .iter()
        .filter(|(ok, pattern, _)| {
            *ok && setjoin_edge_contract::routes::path_score(pattern, path).is_some()
        })
        .max_by_key(|(_, pattern, _)| setjoin_edge_contract::routes::path_score(pattern, path))
        .map(|(_, _, action)| *action)
}

pub fn gate(what: Action) -> &'static [&'static str] {
    match what {
        Action::Create | Action::Delete | Action::Rotate => &crate::SYSTEM_CONFIG,
        _ => &crate::SYSTEM_CONSOLE,
    }
}

#[derive(Default)]
struct CreateBody {
    url: String,
    event_types: Vec<String>,
    scope: String,
}

impl<'de> serde::Deserialize<'de> for CreateBody {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = CreateBody;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<CreateBody, E> {
                Ok(CreateBody::default())
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<CreateBody, M::Error> {
                let mut body = CreateBody::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "url" => {
                            if let Some(text) = map.next_value::<Option<String>>()? {
                                body.url = text;
                            }
                        }
                        "eventTypes" => {
                            if let Some(list) = map.next_value::<Option<Vec<Option<String>>>>()? {
                                body.event_types =
                                    list.into_iter().map(Option::unwrap_or_default).collect();
                            }
                        }
                        "scope" => {
                            if let Some(text) = map.next_value::<Option<String>>()? {
                                body.scope = text;
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(body)
            }
        }
        decoder.deserialize_any(Fields)
    }
}

pub fn valid_webhook_url(raw: &str) -> bool {
    if !setjoin_authz::ssrf::valid_url(raw) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Domain(domain)) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            lower != "localhost" && !lower.ends_with(".localhost")
        }
        _ => true,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_authorized(
    what: Action,
    mut r: Request<Body>,
    c: RequestContext<'_>,
    factory: &TxFactory,
    worker: &dyn PlatformWebhooksWorkerPort,
    codec: &SecretCodec,
    user_principal: &UserPrincipal,
    admin: &AdminPermissionProof,
    operation: [u8; 16],
    id: &str,
) -> Response<Body> {
    let head = r.method() == Method::HEAD;
    let reply = |body: String, status: u16| {
        setjoin_http_wire::response::chunked_json_response(body, status, head, c.scheme, id)
    };
    let path = r.uri().path().to_owned();
    let target = || segment(&path, 4).parse::<i64>().ok();
    let owner = user_principal.user().get();
    let failed = |failure: Failure| match failure {
        Failure::Detail(text) | Failure::Stored(text) => status_problem(500, text, c.scheme, id),
        Failure::NotFound => status_problem(404, "not found", c.scheme, id),
        Failure::Database => status_problem(500, "database error", c.scheme, id),
    };
    match what {
        Action::Events => reply(db::event_catalog(), 200),
        Action::List => match db::list(factory, admin, owner).await {
            Ok(body) => reply(body, 200),
            Err(_) => status_problem(500, "database error", c.scheme, id),
        },
        Action::Deliveries => {
            let Some(sub_id) = target() else {
                return status_problem(400, "invalid webhook id", c.scheme, id);
            };
            match db::deliveries(factory, admin, sub_id, owner).await {
                Ok(body) => reply(body, 200),
                Err(_) => status_problem(500, "query failed", c.scheme, id),
            }
        }
        Action::Create => {
            let invalid = || status_problem(400, "url and eventTypes required", c.scheme, id);
            let Ok(mut body) = json_body::<CreateBody>(&mut r, 16 << 20).await else {
                return invalid();
            };
            if body.url.is_empty() || body.event_types.is_empty() {
                return invalid();
            }
            if body.scope.is_empty() {
                body.scope = "self".into();
            }
            if let Err(detail) = db::create_refusal(&body.url, &body.event_types, &body.scope) {
                return status_problem(400, detail, c.scheme, id);
            }
            if !valid_webhook_url(&body.url) {
                return status_problem(400, "invalid webhook url", c.scheme, id);
            }
            let prepared = match db::prepare_create(codec, &body.event_types) {
                Ok(p) => p,
                Err(other) => return failed(other),
            };
            match worker
                .webhook_create(
                    admin,
                    CreateWebhook {
                        owner,
                        url: &body.url,
                        sealed: &prepared.sealed,
                        key_id: &prepared.key_id,
                        types_json: &prepared.types_json,
                        scope: &body.scope,
                    },
                    operation,
                )
                .await
            {
                Ok(CommandOutcome::Committed(created_id)) => reply(
                    db::format_created(created_id, &body.scope, &prepared.secret, &body.url),
                    201,
                ),
                Ok(CommandOutcome::RolledBack(_)) => {
                    status_problem(500, "create failed", c.scheme, id)
                }
                Ok(CommandOutcome::Unknown { operation }) => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
                Err(()) => status_problem(500, "database error", c.scheme, id),
            }
        }
        Action::Delete => {
            let Some(sub_id) = target() else {
                return status_problem(400, "invalid webhook id", c.scheme, id);
            };
            match worker.webhook_delete(admin, sub_id, owner, operation).await {
                Ok(CommandOutcome::Committed(true)) => {
                    setjoin_http_wire::response::no_content(c.scheme, id)
                }
                Ok(CommandOutcome::Committed(false)) => {
                    status_problem(404, "not found", c.scheme, id)
                }
                Ok(CommandOutcome::RolledBack(_)) => {
                    status_problem(500, "database error", c.scheme, id)
                }
                Ok(CommandOutcome::Unknown { operation }) => {
                    unknown_outcome(&setjoin_pg::operation_hex(operation), c.scheme, id)
                }
                Err(()) => status_problem(500, "database error", c.scheme, id),
            }
        }
        Action::Rotate => {
            let Some(sub_id) = target() else {
                return status_problem(400, "invalid webhook id", c.scheme, id);
            };
            let (secret, sealed_new) = match db::prepare_rotate_new(codec) {
                Ok(pair) => pair,
                Err(failure) => return failed(failure),
            };
            let key_id = codec.active_key_id().to_owned();
            for attempt in 0u16..5 {
                let current = match db::rotate_read(factory, admin, sub_id, owner).await {
                    Ok(Some(row)) => row,
                    Ok(None) => return failed(Failure::NotFound),
                    Err(failure) => return failed(failure),
                };
                let sealed_prev = match db::prepare_rotate_prev(codec, &current) {
                    Ok(prev) => prev,
                    Err(failure) => return failed(failure),
                };
                let mut op = operation;
                op[14..16].copy_from_slice(&attempt.to_be_bytes());
                match worker
                    .webhook_rotate_update(
                        admin,
                        RotateWebhook {
                            sub_id,
                            owner,
                            sealed_prev: &sealed_prev,
                            key_id: &key_id,
                            sealed_new: &sealed_new,
                            stored: &current.stored,
                            current_key: &current.key,
                        },
                        op,
                    )
                    .await
                {
                    Ok(CommandOutcome::Committed(true)) => {
                        return reply(db::format_rotated(&secret), 200);
                    }
                    Ok(CommandOutcome::Committed(false)) => continue,
                    Ok(CommandOutcome::RolledBack(_)) => return failed(Failure::Database),
                    Ok(CommandOutcome::Unknown { operation }) => {
                        return unknown_outcome(
                            &setjoin_pg::operation_hex(operation),
                            c.scheme,
                            id,
                        );
                    }
                    Err(()) => return status_problem(500, "database error", c.scheme, id),
                }
            }
            failed(Failure::Database)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::valid_webhook_url;

    #[test]
    fn valid_webhook_url_blocks_ssrf_and_bad_schemes() {
        for bad in [
            "",
            "ftp://example.com/hook",
            "javascript:alert(1)",
            "http://127.0.0.1/hook",
            "http://localhost/hook",
            "https://sub.localhost/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/hook",
            "http://192.168.1.1/hook",
            "http://[::1]/hook",
        ] {
            assert!(!valid_webhook_url(bad), "should reject {bad:?}");
        }
        for ok in [
            "https://plat4-new.example/hook",
            "http://hooks.example.org:8443/events",
            "https://plat4-new.example/h?a=<b>&c=\u{2028}",
        ] {
            assert!(valid_webhook_url(ok), "should accept {ok:?}");
        }
    }
}
