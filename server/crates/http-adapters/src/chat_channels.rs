//! F12 channel and conversation routes.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use serde::Deserialize;
use serde_json::value::RawValue;
use setjoin_authz::token::KeySource;
use setjoin_http_wire::input::{read_bounded_json, read_json_object, JsonBodyError, Object};
use setjoin_pg::AppPool;
use std::sync::Arc;

// These commands have closed sets of fields. The open payloads retain
// PostgreSQL precision by passing the validated JSON through as raw values.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SendMessage {
    #[serde(default)]
    body: String,
    parent_id: Option<i64>,
    #[serde(default)]
    mentions: Vec<i64>,
    broadcast: Option<String>,
    msg_type: Option<String>,
    attachments: Option<Box<RawValue>>,
    payload: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ScheduleMessage {
    #[serde(default)]
    body: String,
    parent_id: Option<i64>,
    #[serde(default)]
    mentions: Vec<i64>,
    broadcast: Option<String>,
    fire_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreatePoll {
    #[serde(default)]
    question: String,
    options: Option<Vec<String>>,
    #[serde(default)]
    multi: bool,
    closes_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateChannel {
    name: String,
    #[serde(default)]
    topic: String,
    #[serde(default)]
    visibility: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UpdateChannel {
    name: Option<String>,
    topic: Option<String>,
    archived: Option<bool>,
    post_permission: Option<String>,
    broadcast_permission: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkRead {
    seq: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationLevel {
    level: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AddMember {
    user_id: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestPreview {
    #[serde(default)]
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct InviteDomain {
    member_domain: String,
    #[serde(default)]
    contact_addr: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RemoveDomain {
    member_domain: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FederatedDm {
    #[serde(default)]
    remote_addr: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DirectMessage {
    user_ids: Option<Vec<i64>>,
}

pub struct ChannelRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub federation_local_domain: String,
    pub unfurl: Option<Arc<crate::chat_unfurl::Unfurl>>,
    pub federation_typing: Option<Arc<crate::federation_typing::Typing>>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}
impl<K: KeySource + 'static> Intercept for ChannelRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        matches!(*r.method(), Method::GET | Method::HEAD)
            && [
                "/api/chat/channels/browse",
                "/api/chat/conversations",
                "/api/chat/channels/{id}/members",
                "/api/chat/channels/{id}/members/search",
                "/api/chat/channels/{id}/pins",
                "/api/chat/channels/{id}/readers",
                "/api/chat/channels/{id}/messages",
                "/api/chat/channels/{id}/messages/since",
                "/api/chat/channels/{id}/changes",
                "/api/chat/channels/{id}/federation",
            ]
            .iter()
            .any(|path| crate::routes::path_score(path, r.uri().path()).is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels", r.uri().path()).is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/join", r.uri().path())
                    .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/typing", r.uri().path())
                    .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/read", r.uri().path())
                    .is_some())
            || (r.method() == Method::PUT
                && crate::routes::path_score("/api/chat/channels/{id}/notif", r.uri().path())
                    .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/members", r.uri().path())
                    .is_some())
            || (r.method() == Method::PATCH
                && crate::routes::path_score("/api/chat/channels/{id}", r.uri().path()).is_some())
            || (r.method() == Method::DELETE
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/members/{userId}",
                    r.uri().path(),
                )
                .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/dm", r.uri().path()).is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/dm/federated", r.uri().path()).is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/federation", r.uri().path())
                    .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/federation/invite",
                    r.uri().path(),
                )
                .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/federation/remove",
                    r.uri().path(),
                )
                .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/space", r.uri().path())
                    .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/members/guest-preview",
                    r.uri().path(),
                )
                .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/messages", r.uri().path())
                    .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/polls", r.uri().path())
                    .is_some())
            || (r.method() == Method::POST
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/messages/schedule",
                    r.uri().path(),
                )
                .is_some())
    }
    fn admits_member(&self, h: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_user_request(&exec, &keys, &issuer, &h, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer, factory) = (
            self.exec.clone(),
            self.keys.clone(),
            self.issuer.clone(),
            self.tx_factory.clone(),
        );
        let local_domain = self.federation_local_domain.clone();
        let federation_typing = self.federation_typing.clone();
        let unfurl = self.unfurl.clone();
        Box::pin(async move {
            let language = problem_language(r.headers());
            let id = crate::jmap::reply::request_id(
                r.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or([0; 16]),
            );
            // The mount must be a literal /api segment.
            if r.uri()
                .path()
                .split('/')
                .nth(1)
                .is_some_and(|segment| segment != "api")
            {
                let mut reply = crate::jmap::reply::response(
                    "404 page not found\n".into(),
                    c.identity.proto,
                    id,
                );
                *reply.status_mut() = hyper::StatusCode::NOT_FOUND;
                reply.headers_mut().insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                return reply;
            }
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::User).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            match setjoin_chat::channels::enabled(&factory).await {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    let mut reply = problem(404, "not found", "", &c, id, &language);
                    reply.headers_mut().remove("content-language");
                    return reply;
                }
            }
            let conversation =
                crate::routes::path_score("/api/chat/conversations", r.uri().path()).is_some();
            let decoded = setjoin_http_wire::query::path_text(r.uri().path());
            let path = decoded.strip_prefix("/api").unwrap_or(&decoded).to_owned();
            let client_ip = c.identity.client_ip.to_string();
            let Ok(user) = factory.mint_user_from_authorized(&auth, &client_ip).await else {
                return problem(500, "request failed", &path, &c, id, &language);
            };
            if r.method() == Method::POST
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/messages/schedule",
                    r.uri().path(),
                )
                .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let Ok(ScheduleMessage {
                    body,
                    parent_id: parent,
                    mentions,
                    broadcast,
                    fire_at: fire,
                }) = read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                if fire
                    .as_ref()
                    .is_some_and(|s| s.parse::<jiff::Timestamp>().is_err())
                {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                }
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return json_response(
                    setjoin_chat::channels::schedule(
                        &factory, &user, channel, body, parent, mentions, broadcast, fire,
                        operation,
                    )
                    .await,
                    201,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/polls", r.uri().path())
                    .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let Ok(CreatePoll {
                    question,
                    options,
                    multi,
                    closes_at: closes,
                }) = read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return json_response(
                    setjoin_chat::channels::poll(
                        &factory, &user, channel, question, options, multi, closes, operation,
                    )
                    .await,
                    201,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/messages", r.uri().path())
                    .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let SendMessage {
                    body,
                    parent_id: parent,
                    mentions,
                    broadcast,
                    msg_type,
                    attachments,
                    payload,
                } = match read_bounded_json::<Object<SendMessage>>(&mut r, 1 << 20).await {
                    Ok(Object(command)) => command,
                    Err(JsonBodyError::TooLarge) => return too_large(&path, &c, id, &language),
                    Err(_) => return invalid_json(&path, &c, id, &language),
                };
                let attachments = attachments.as_deref().map_or("[]", RawValue::get);
                let Ok(array) = serde_json::from_str::<Vec<&RawValue>>(attachments) else {
                    return problem(400, "invalid attachments", &path, &c, id, &language);
                };
                if !array.is_empty() {
                    match setjoin_chat::channels::drive_enabled(&factory).await {
                        Ok(true) => {}
                        Ok(false) => {
                            let mut reply = problem(404, "not found", "", &c, id, &language);
                            reply.headers_mut().remove("content-language");
                            return reply;
                        }
                        Err(_) => return problem(500, "request failed", &path, &c, id, &language),
                    }
                }
                let msg_type = msg_type
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "text".into());
                if !matches!(msg_type.as_str(), "text" | "voice" | "question") {
                    return problem(400, "invalid msgType", &path, &c, id, &language);
                }
                let attachments = attachments.to_owned();
                let payload = payload.map(|raw| raw.get().to_owned());
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                let unfurl_body = unfurl.as_ref().map(|_| body.clone());
                let outcome = setjoin_chat::channels::send(
                    &factory,
                    &user,
                    channel,
                    body,
                    parent,
                    mentions,
                    broadcast,
                    attachments,
                    msg_type,
                    payload,
                    operation,
                )
                .await;
                if let (Some(unfurl), Some(body), setjoin_pg::CommandOutcome::Committed(sent)) =
                    (&unfurl, &unfurl_body, &outcome)
                {
                    unfurl.trigger(&user, sent, body);
                }
                return json_response(outcome, 201, &path, &c, id, &language);
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/join", r.uri().path())
                    .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return void_response(
                    setjoin_chat::channels::join(&factory, &user, channel, operation).await,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/typing", r.uri().path())
                    .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let debounced = federation_typing
                    .as_ref()
                    .is_some_and(|typing| typing.debounced(channel));
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                let outcome =
                    setjoin_chat::channels::typing(&factory, &user, channel, operation).await;
                if matches!(&outcome, setjoin_pg::CommandOutcome::Committed(())) && !debounced {
                    if let Some(typing) = federation_typing {
                        typing.send(
                            factory.clone(),
                            user.clone(),
                            auth.context().clone(),
                            channel,
                        );
                    }
                }
                return void_response(outcome, &path, &c, id, &language);
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/read", r.uri().path())
                    .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid id", &path, &c, id, &language),
                };
                let Ok(MarkRead { seq: value }) = read_json_object(&mut r, 1 << 20).await else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return void_response(
                    setjoin_chat::channels::mark_read(&factory, &user, channel, value, operation)
                        .await,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::PUT
                && crate::routes::path_score("/api/chat/channels/{id}/notif", r.uri().path())
                    .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid id", &path, &c, id, &language),
                };
                let Ok(NotificationLevel { level: value }) =
                    read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return void_response(
                    setjoin_chat::channels::notif(&factory, &user, channel, value, operation).await,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/members", r.uri().path())
                    .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid id", &path, &c, id, &language),
                };
                let Ok(AddMember { user_id: value }) = read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return void_response(
                    setjoin_chat::channels::add_member(&factory, &user, channel, value, operation)
                        .await,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::PATCH
                && crate::routes::path_score("/api/chat/channels/{id}", r.uri().path()).is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid id", &path, &c, id, &language),
                };
                let Ok(UpdateChannel {
                    name,
                    topic,
                    archived,
                    post_permission,
                    broadcast_permission,
                }) = read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let patch = setjoin_chat::channels::ChannelPatch {
                    name,
                    topic,
                    archived,
                    post_permission,
                    broadcast_permission,
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return void_response(
                    setjoin_chat::channels::update(&factory, &user, channel, patch, operation)
                        .await,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::DELETE
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/members/{userId}",
                    r.uri().path(),
                )
                .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let target = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(6)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid user id", &path, &c, id, &language),
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return void_response(
                    setjoin_chat::channels::remove_member(
                        &factory, &user, channel, target, operation,
                    )
                    .await,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if matches!(*r.method(), Method::GET | Method::HEAD)
                && crate::routes::path_score("/api/chat/channels/{id}/federation", r.uri().path())
                    .is_some()
            {
                match setjoin_chat::channels::federation_enabled(&factory).await {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        let mut reply = problem(404, "not found", "", &c, id, &language);
                        reply.headers_mut().remove("content-language");
                        return reply;
                    }
                }
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                return match setjoin_chat::channels::federation_roster(&factory, &user, channel)
                    .await
                {
                    Ok(raw) => match crate::jmap::reply::compact_json(&raw) {
                        Some(body) => {
                            crate::jmap::reply::response(body + "\n", c.identity.proto, id)
                        }
                        None => problem(500, "request failed", &path, &c, id, &language),
                    },
                    Err(error) => failure(&error, &path, &c, id, &language),
                };
            }
            if r.method() == Method::POST
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/federation/remove",
                    r.uri().path(),
                )
                .is_some()
            {
                match setjoin_chat::channels::federation_enabled(&factory).await {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        let mut reply = problem(404, "not found", "", &c, id, &language);
                        reply.headers_mut().remove("content-language");
                        return reply;
                    }
                }
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid id", &path, &c, id, &language),
                };
                let Ok(RemoveDomain {
                    member_domain: domain,
                }) = read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return void_response(
                    setjoin_chat::channels::federation_remove(
                        &factory, &user, channel, domain, operation,
                    )
                    .await,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/federation/invite",
                    r.uri().path(),
                )
                .is_some()
            {
                match setjoin_chat::channels::federation_enabled(&factory).await {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        let mut reply = problem(404, "not found", "", &c, id, &language);
                        reply.headers_mut().remove("content-language");
                        return reply;
                    }
                }
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid id", &path, &c, id, &language),
                };
                let Ok(InviteDomain {
                    member_domain: domain,
                    contact_addr: contact,
                }) = read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return void_response(
                    setjoin_chat::channels::federation_invite(
                        &factory, &user, channel, domain, contact, operation,
                    )
                    .await,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/federation", r.uri().path())
                    .is_some()
            {
                match setjoin_chat::channels::federation_enabled(&factory).await {
                    Ok(true) if !local_domain.is_empty() => {}
                    Ok(_) | Err(_) => {
                        let mut reply = problem(404, "not found", "", &c, id, &language);
                        reply.headers_mut().remove("content-language");
                        return reply;
                    }
                }
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return json_response(
                    setjoin_chat::channels::federation_bind(
                        &factory,
                        &user,
                        channel,
                        local_domain,
                        operation,
                    )
                    .await,
                    200,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/dm/federated", r.uri().path()).is_some()
            {
                match setjoin_chat::channels::federation_enabled(&factory).await {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        let mut reply = problem(404, "not found", "", &c, id, &language);
                        reply.headers_mut().remove("content-language");
                        return reply;
                    }
                }
                let Ok(FederatedDm {
                    remote_addr: remote,
                }) = read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                if remote.trim().is_empty() {
                    return problem(400, "remoteAddr is required", &path, &c, id, &language);
                }
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return scalar_response(
                    setjoin_chat::channels::federated_dm(&factory, &user, remote, operation).await,
                    "channelId",
                    200,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/dm", r.uri().path()).is_some()
            {
                let Ok(DirectMessage { user_ids: others }) =
                    read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return scalar_response(
                    setjoin_chat::channels::dm(&factory, &user, others, operation).await,
                    "channelId",
                    200,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels/{id}/space", r.uri().path())
                    .is_some()
            {
                match setjoin_chat::channels::drive_enabled(&factory).await {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        let mut response = problem(404, "not found", "", &c, id, &language);
                        response.headers_mut().remove("content-language");
                        return response;
                    }
                }
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                return scalar_response(
                    setjoin_chat::channels::space(&factory, &user, channel, operation).await,
                    "spaceId",
                    200,
                    &path,
                    &c,
                    id,
                    &language,
                );
            }
            if r.method() == Method::POST
                && crate::routes::path_score(
                    "/api/chat/channels/{id}/members/guest-preview",
                    r.uri().path(),
                )
                .is_some()
            {
                let channel = match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                };
                let Ok(GuestPreview { email }) = read_json_object(&mut r, 1 << 20).await else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                if email.trim().is_empty() {
                    let mut response = problem(400, "email is required", &path, &c, id, &language);
                    let raw = crate::problem::Problem::new(400, "email is required")
                        .kind("https://setjoin.com/problems/chat/invalid-arguments")
                        .instance(&path)
                        .body();
                    crate::problem::set_body(&mut response, raw);
                    return response;
                }
                return match setjoin_chat::channels::preview(&factory, &user, channel, &email).await
                {
                    Ok(raw) => crate::jmap::reply::response(
                        crate::jmap::reply::compact_json(&raw).expect("reducer JSON") + "\n",
                        c.identity.proto,
                        id,
                    ),
                    Err(error) => failure(&error, &path, &c, id, &language),
                };
            }
            if r.method() == Method::POST
                && crate::routes::path_score("/api/chat/channels", r.uri().path()).is_some()
            {
                let Ok(CreateChannel {
                    name,
                    topic,
                    visibility,
                }) = read_json_object(&mut r, 1 << 20).await
                else {
                    return problem(400, "invalid JSON", &path, &c, id, &language);
                };
                let Some(operation) = crate::jmap::random() else {
                    return problem(500, "request failed", &path, &c, id, &language);
                };
                let result = setjoin_chat::channels::create(
                    &factory,
                    &user,
                    &name,
                    if topic.is_empty() { None } else { Some(topic) },
                    if visibility.is_empty() {
                        "public"
                    } else {
                        &visibility
                    },
                    operation,
                )
                .await;
                return match result {
                    setjoin_pg::CommandOutcome::Committed(channel) => {
                        let mut response = crate::jmap::reply::response(
                            format!("{{\"channelId\":{channel}}}\n"),
                            c.identity.proto,
                            id,
                        );
                        *response.status_mut() = hyper::StatusCode::CREATED;
                        response
                    }
                    setjoin_pg::CommandOutcome::Unknown { operation, .. } => {
                        unknown(operation, &path, &c, id, &language)
                    }
                    setjoin_pg::CommandOutcome::RolledBack(error) => {
                        rejected(&error, &path, &c, id, &language)
                    }
                };
            }
            let roster =
                crate::routes::path_score("/api/chat/channels/{id}/members", r.uri().path())
                    .is_some();
            let search =
                crate::routes::path_score("/api/chat/channels/{id}/members/search", r.uri().path())
                    .is_some();
            let pins =
                crate::routes::path_score("/api/chat/channels/{id}/pins", r.uri().path()).is_some();
            let readers =
                crate::routes::path_score("/api/chat/channels/{id}/readers", r.uri().path())
                    .is_some();
            let messages =
                crate::routes::path_score("/api/chat/channels/{id}/messages", r.uri().path())
                    .is_some();
            let since =
                crate::routes::path_score("/api/chat/channels/{id}/messages/since", r.uri().path())
                    .is_some();
            let changes =
                crate::routes::path_score("/api/chat/channels/{id}/changes", r.uri().path())
                    .is_some();
            let channel = if roster || search || pins || readers || messages || since || changes {
                match r
                    .uri()
                    .path()
                    .split('/')
                    .nth(4)
                    .and_then(|s| setjoin_http_wire::query::path_text(s).parse::<i64>().ok())
                {
                    Some(v) => v,
                    None => return problem(400, "invalid channel id", &path, &c, id, &language),
                }
            } else {
                0
            };
            let drive = if conversation {
                setjoin_chat::channels::drive_enabled(&factory)
                    .await
                    .unwrap_or(false)
            } else {
                false
            };
            let query = crate::chat::query(&r, "q").unwrap_or_default();
            let (mut before, mut limit, mut around) = (None, None, None);
            if messages {
                for (key, target) in [
                    ("beforeSeq", &mut before),
                    ("limit", &mut limit),
                    ("aroundSeq", &mut around),
                ] {
                    *target = match optional_int(&r, key) {
                        Ok(v) => v,
                        Err(()) => {
                            return problem(
                                400,
                                &format!("invalid {key}"),
                                &path,
                                &c,
                                id,
                                &language,
                            )
                        }
                    };
                }
            }
            let seq = if since {
                match optional_int(&r, "seq") {
                    Ok(v) => v,
                    Err(()) => return problem(400, "invalid seq", &path, &c, id, &language),
                }
            } else {
                None
            };
            let (changes_since, changes_limit) = if changes {
                let parsed_since = match strict_query_int(&r, "since") {
                    Ok(Some(v)) if v >= 0 => v,
                    Ok(None) => 0,
                    _ => return problem(400, "invalid since", &path, &c, id, &language),
                };
                let parsed_limit = match strict_query_int(&r, "limit") {
                    Ok(Some(v)) if v > 0 => match i32::try_from(v) {
                        Ok(n) => Some(n),
                        Err(_) => return problem(400, "invalid limit", &path, &c, id, &language),
                    },
                    Ok(None) => None,
                    _ => return problem(400, "invalid limit", &path, &c, id, &language),
                };
                (parsed_since, parsed_limit)
            } else {
                (0, None)
            };
            let replay_budget = if since
                || (messages && crate::chat::query(&r, "maxBytes").is_some())
            {
                match (
                    strict_query_int(&r, "limit"),
                    strict_query_int(&r, "maxBytes"),
                ) {
                    (Ok(None), Ok(None)) => None,
                    (Ok(Some(limit @ 1..=64)), Ok(Some(bytes @ 3..=2_097_152)))
                        if before.is_none() && around.is_none() =>
                    {
                        Some((limit, bytes))
                    }
                    _ => return problem(400, "invalid replay budget", &path, &c, id, &language),
                }
            } else {
                None
            };
            let mut more = None;
            let mut cursor = None;
            let result = if changes {
                setjoin_chat::channels::changes(
                    &factory,
                    &user,
                    channel,
                    changes_since,
                    changes_limit,
                )
                .await
            } else if let Some((limit, bytes)) = replay_budget {
                let start = since.then(|| seq.unwrap_or(0));
                setjoin_chat::channels::message_page(&factory, &user, channel, start, limit, bytes)
                    .await
                    .map(|(body, seq, has_more)| {
                        cursor = Some(seq);
                        more = Some(has_more);
                        body
                    })
            } else if since {
                setjoin_chat::channels::since(&factory, &user, channel, seq)
                    .await
                    .map(|(body, seq)| {
                        cursor = Some(seq);
                        body
                    })
            } else if messages {
                setjoin_chat::channels::messages(&factory, &user, channel, before, limit, around)
                    .await
            } else if readers {
                setjoin_chat::channels::readers(&factory, &user, channel).await
            } else if pins {
                setjoin_chat::channels::pins(&factory, &user, channel).await
            } else if search {
                setjoin_chat::channels::mention_search(&factory, &user, channel, &query).await
            } else if roster {
                setjoin_chat::channels::roster(&factory, &user, channel).await
            } else if conversation {
                setjoin_chat::channels::conversations(&factory, &user).await
            } else {
                setjoin_chat::channels::browse(&factory, &user).await
            };
            match result {
                Ok(raw) => {
                    let raw = if conversation {
                        format!(
                            "{{\"attachmentsEnabled\":{},\"conversations\":{raw}}}",
                            drive && !user.is_guest()
                        )
                    } else {
                        raw
                    };
                    // Bounded pages use the exact PostgreSQL JSON encoding measured by the reducer.
                    let body = if more.is_some() {
                        Some(raw)
                    } else {
                        crate::jmap::reply::compact_json(&raw)
                    };
                    match body {
                        Some(body) => {
                            let mut response =
                                crate::jmap::reply::response(body + "\n", c.identity.proto, id);
                            if let Some(more) = more {
                                response.headers_mut().insert(
                                    "x-setjoin-chat-more",
                                    hyper::header::HeaderValue::from_static(if more {
                                        "1"
                                    } else {
                                        "0"
                                    }),
                                );
                            }
                            if let Some(cursor) = cursor {
                                response.headers_mut().insert(
                                    "x-setjoin-chat-cursor",
                                    cursor.to_string().parse().expect("integer cursor"),
                                );
                            }
                            response
                        }
                        None => problem(500, "request failed", &path, &c, id, &language),
                    }
                }
                Err(error) if changes && error.sqlstate.as_deref() == Some("BZ011") => {
                    let mut response = crate::jmap::reply::response(
                        "{\"type\":\"cannotCalculateChanges\"}\n".to_owned(),
                        c.identity.proto,
                        id,
                    );
                    *response.status_mut() = hyper::StatusCode::CONFLICT;
                    response
                }
                Err(error) => failure(&error, &path, &c, id, &language),
            }
        })
    }
}

pub(crate) fn failure(
    error: &setjoin_pg::StatementFailure,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    let Some(code) = error.sqlstate.as_deref() else {
        return problem(500, "request failed", path, c, id, language);
    };
    // Chat slug table and shared class fallback. Nested Drive
    // errors retain the generic surface; only Chat codes expose Chat slugs.
    let (status, slug, detail) = match code {
        "BZ160" | "BZ172" => (400, Some("invalid-arguments"), "invalidArguments"),
        "BZ161" | "BZ163" | "BZ164" | "BZ166" | "BZ167" | "BZ171" | "BZ173" | "BZ175" | "BZ176"
        | "BZ194" | "BZ204" | "BZ211" | "BZ213" | "BZ215" | "BZ216" | "BZ219" | "BZ220" => {
            (403, Some("forbidden"), "forbidden")
        }
        "BZ140" => (403, None, "forbidden"),
        "BZ169" | "BZ170" => (404, Some("not-found"), "notFound"),
        "BZ139" => (404, None, "notFound"),
        "BZ205" => (409, Some("conflict"), "conflict"),
        "BZ193" => (409, Some("immutable"), "conflict"),
        "BZ192" | "BZ198" => (409, Some("state-mismatch"), "conflict"),
        "BZ142" | "BZ143" | "BZ145" | "BZ146" | "BZ147" | "BZ149" | "BZ150" => {
            (409, None, "conflict")
        }
        "BZ162" | "BZ165" | "BZ168" | "BZ177" | "BZ178" | "BZ179" | "BZ191" | "BZ195" | "BZ197"
        | "BZ206" | "BZ209" | "BZ210" | "BZ212" => {
            (422, Some("invalid-arguments"), "unprocessable")
        }
        "BZ141" | "BZ144" => (422, None, "unprocessable"),
        "BZ196" => (507, Some("sending-quota-exceeded"), "overQuota"),
        "BZ148" => (507, None, "overQuota"),
        _ => return problem(500, "request failed", path, c, id, language),
    };
    let mut response = problem(status, detail, path, c, id, language);
    if let Some(slug) = slug {
        let body = crate::chat::problem_json(
            &format!("https://setjoin.com/problems/chat/{slug}"),
            crate::problem::title(status),
            status,
            detail,
            path,
            Some(code),
        );
        use http_body_util::BodyExt;
        *response.body_mut() = http_body_util::Full::new(bytes::Bytes::from(body))
            .map_err(|never| match never {})
            .boxed();
    }
    response
}

fn optional_int(r: &Request<Body>, key: &str) -> Result<Option<i64>, ()> {
    crate::chat::query(r, key)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<i64>().map_err(|_| ()))
        .transpose()
}

use setjoin_http_wire::query::decode_query_component_strict;

fn strict_query_int(r: &Request<Body>, key: &str) -> Result<Option<i64>, ()> {
    let Some(query) = r.uri().query() else {
        return Ok(None);
    };
    if query.is_empty() {
        return Ok(None);
    }
    let mut found = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (pair, None),
        };
        let decoded_k = decode_query_component_strict(raw_k)?;
        if decoded_k != key {
            continue;
        }
        if found.is_some() {
            return Err(());
        }
        let raw_v = raw_v.ok_or(())?;
        let decoded_v = decode_query_component_strict(raw_v)?;
        if decoded_v.is_empty() {
            return Err(());
        }
        let parsed = decoded_v.parse::<i64>().map_err(|_| ())?;
        found = Some(parsed);
    }
    Ok(found)
}

pub(crate) fn problem(
    status: u16,
    detail: &str,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    let mut response = crate::chat::problem(status, detail, path, c, id);
    response.headers_mut().insert(
        "content-language",
        language.parse().expect("validated language tag"),
    );
    response
}
pub(crate) use setjoin_http_wire::response::accept_language as problem_language;

pub(crate) enum ReadError {
    Transport,
    TooLarge,
}
pub(crate) async fn read_body(r: &mut Request<Body>) -> Result<Vec<u8>, ReadError> {
    use http_body_util::BodyExt;
    let mut out = Vec::new();
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.map_err(|_| ReadError::Transport)?;
        if let Some(bytes) = frame.data_ref() {
            if out.len() + bytes.len() > 1 << 20 {
                return Err(ReadError::TooLarge);
            }
            out.extend_from_slice(bytes);
        }
    }
    Ok(out)
}
pub(crate) fn decode_fields(bytes: &[u8]) -> Result<crate::chat::Fields, ()> {
    setjoin_http_wire::input::parse_json(bytes).map_err(|_| ())
}
pub(crate) use setjoin_http_wire::input::text_field;
fn rejected(
    error: &setjoin_pg::Rejection<setjoin_pg::StatementFailure>,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    match error {
        setjoin_pg::Rejection::Body(e) | setjoin_pg::Rejection::Statement(e) => {
            failure(e, path, c, id, language)
        }
        _ => problem(500, "request failed", path, c, id, language),
    }
}
fn unknown(
    operation: setjoin_contracts::ids::OperationId,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    let mut response = problem(503, "chat command outcome unknown", path, c, id, language);
    response.headers_mut().insert(
        "x-operation-id",
        setjoin_pg::operation_hex(operation)
            .parse()
            .expect("opaque operation ID"),
    );
    response
}

fn void_response(
    result: setjoin_pg::CommandOutcome<(), setjoin_pg::StatementFailure>,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    match result {
        setjoin_pg::CommandOutcome::Committed(()) => {
            setjoin_http_wire::response::no_content(c.identity.proto, &id)
        }
        setjoin_pg::CommandOutcome::Unknown { operation, .. } => {
            unknown(operation, path, c, id, language)
        }
        setjoin_pg::CommandOutcome::RolledBack(error) => rejected(&error, path, c, id, language),
    }
}

fn scalar_response(
    result: setjoin_pg::CommandOutcome<i64, setjoin_pg::StatementFailure>,
    key: &str,
    status: u16,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    match result {
        setjoin_pg::CommandOutcome::Committed(value) => {
            let mut response = crate::jmap::reply::response(
                format!("{{\"{key}\":{value}}}\n"),
                c.identity.proto,
                id,
            );
            *response.status_mut() = hyper::StatusCode::from_u16(status).expect("static status");
            response
        }
        setjoin_pg::CommandOutcome::Unknown { operation, .. } => {
            unknown(operation, path, c, id, language)
        }
        setjoin_pg::CommandOutcome::RolledBack(error) => rejected(&error, path, c, id, language),
    }
}

fn json_response(
    result: setjoin_pg::CommandOutcome<String, setjoin_pg::StatementFailure>,
    status: u16,
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    match result {
        setjoin_pg::CommandOutcome::Committed(value) => {
            let Some(body) = crate::jmap::reply::compact_json(&value) else {
                return problem(500, "request failed", path, c, id, language);
            };
            let mut response = crate::jmap::reply::response(body + "\n", c.identity.proto, id);
            *response.status_mut() = hyper::StatusCode::from_u16(status).expect("static status");
            response
        }
        setjoin_pg::CommandOutcome::Unknown { operation, .. } => {
            unknown(operation, path, c, id, language)
        }
        setjoin_pg::CommandOutcome::RolledBack(error) => rejected(&error, path, c, id, language),
    }
}

pub(crate) fn invalid_json(
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    let mut response = problem(400, "invalid JSON body", path, c, id, language);
    let raw = crate::problem::Problem::new(400, "invalid JSON body")
        .kind("https://setjoin.com/errors/invalid-json")
        .instance(path)
        .body();
    crate::problem::set_body(&mut response, raw);
    response
}

pub(crate) fn too_large(
    path: &str,
    c: &RequestContext,
    id: String,
    language: &str,
) -> Response<Body> {
    let mut response = problem(
        413,
        "request body exceeds the allowed size",
        path,
        c,
        id,
        language,
    );
    let raw = crate::problem::Problem::new(413, "request body exceeds the allowed size")
        .kind("https://setjoin.com/errors/too-large")
        .instance(path)
        .body();
    crate::problem::set_body(&mut response, raw);
    response
}
