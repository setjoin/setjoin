//! F08 slice `webhooks` HTTP handlers (#302/#684).
use super::{bare, json_body, segment, unknown_outcome, Body, BoxFuture, RequestContext};
use crate::{
    webhook_secret::SecretCodec,
    webhooks::{self as db, Failure},
};
use hyper::{Method, Request, Response};
use serde::de::{MapAccess, Visitor};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, StatementFailure};

pub trait PlatformWebhooksWorkerPort: Send + Sync {
    fn webhook_create<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        owner: i64,
        url: &'a str,
        sealed: &'a [u8],
        key_id: &'a str,
        types_json: &'a str,
        scope: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<CommandOutcome<i64, StatementFailure>, ()>>;

    fn webhook_delete<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        sub_id: i64,
        owner: i64,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<CommandOutcome<bool, StatementFailure>, ()>>;

    #[allow(clippy::too_many_arguments)]
    fn webhook_rotate_update<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        sub_id: i64,
        owner: i64,
        sealed_prev: &'a Option<Vec<u8>>,
        key_id: &'a str,
        sealed_new: &'a [u8],
        legacy: &'a Option<String>,
        stored: &'a Option<Vec<u8>>,
        current_key: &'a Option<String>,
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
                    match setjoin_http_wire::fold(&key).as_str() {
                        "url" => {
                            if let Some(text) = map.next_value::<Option<String>>()? {
                                body.url = text;
                            }
                        }
                        "eventtypes" => {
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
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    !matches!(url.host_str(), Some("localhost"))
        && !url
            .host_str()
            .is_some_and(|host| host.ends_with(".localhost"))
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
        let chunked = body.len() > 2048 && !head;
        let mut response = setjoin_http_wire::json_response(
            body,
            hyper::StatusCode::from_u16(status).expect("status"),
            c.scheme,
            id,
        );
        if chunked {
            response.headers_mut().insert(
                "transfer-encoding",
                hyper::header::HeaderValue::from_static("chunked"),
            );
        }
        response
    };
    let path = r.uri().path().to_owned();
    let target = || segment(&path, 4).parse::<i64>().ok();
    let owner = user_principal.user().get();
    let failed = |failure: Failure| match failure {
        Failure::Detail(text) | Failure::Stored(text) => bare(500, text, &c, id),
        Failure::NotFound => bare(404, "not found", &c, id),
        Failure::Database => bare(500, "database error", &c, id),
    };
    match what {
        Action::Events => reply(db::event_catalog(), 200),
        Action::List => match db::list(factory, admin, owner).await {
            Ok(body) => reply(body, 200),
            Err(_) => bare(500, "database error", &c, id),
        },
        Action::Deliveries => {
            let Some(sub_id) = target() else {
                return bare(400, "invalid webhook id", &c, id);
            };
            match db::deliveries(factory, admin, sub_id, owner).await {
                Ok(body) => reply(body, 200),
                Err(_) => bare(500, "query failed", &c, id),
            }
        }
        Action::Create => {
            let invalid = || bare(400, "url and eventTypes required", &c, id);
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
                return bare(400, detail, &c, id);
            }
            if !valid_webhook_url(&body.url) {
                return bare(400, "invalid webhook url", &c, id);
            }
            let prepared = match db::prepare_create(codec, &body.event_types) {
                Ok(p) => p,
                Err(other) => return failed(other),
            };
            match worker
                .webhook_create(
                    admin,
                    owner,
                    &body.url,
                    &prepared.sealed,
                    &prepared.key_id,
                    &prepared.types_json,
                    &body.scope,
                    operation,
                )
                .await
            {
                Ok(CommandOutcome::Committed(created_id)) => reply(
                    db::format_created(created_id, &body.scope, &prepared.secret, &body.url),
                    201,
                ),
                Ok(CommandOutcome::RolledBack(_)) => bare(500, "create failed", &c, id),
                Ok(CommandOutcome::Unknown { operation }) => unknown_outcome(operation, &c, id),
                Err(()) => bare(500, "database error", &c, id),
            }
        }
        Action::Delete => {
            let Some(sub_id) = target() else {
                return bare(400, "invalid webhook id", &c, id);
            };
            match worker.webhook_delete(admin, sub_id, owner, operation).await {
                Ok(CommandOutcome::Committed(true)) => {
                    let mut response = reply(String::new(), 204);
                    response.headers_mut().remove("content-type");
                    response
                }
                Ok(CommandOutcome::Committed(false)) => bare(404, "not found", &c, id),
                Ok(CommandOutcome::RolledBack(_)) => bare(500, "database error", &c, id),
                Ok(CommandOutcome::Unknown { operation }) => unknown_outcome(operation, &c, id),
                Err(()) => bare(500, "database error", &c, id),
            }
        }
        Action::Rotate => {
            let Some(sub_id) = target() else {
                return bare(400, "invalid webhook id", &c, id);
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
                        sub_id,
                        owner,
                        &sealed_prev,
                        &key_id,
                        &sealed_new,
                        &current.legacy,
                        &current.stored,
                        &current.key,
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
                        return unknown_outcome(operation, &c, id);
                    }
                    Err(()) => return bare(500, "database error", &c, id),
                }
            }
            failed(Failure::Database)
        }
    }
}
