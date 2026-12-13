//! F20 Assist (#271) serves `POST /assist/complete` and `POST /assist/stream`, plus
//! the typed problem and provider helpers `POST /chat/messages/{id}/translate`
//! shares. The HTTP host mounts these routes under `/api`.
//!
//! Authentication is the shared request chain; an unauthenticated or
//! unverifiable caller is handled by shared admission. Provider secrets use
//! the foundation config-secret codec; decrypt failures fail closed.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_http_wire::{
    input::{read_json_object, Object},
    json_string,
};
use setjoin_pg::{AppPool, Type};
use setjoin_static::assist as logic;
use std::sync::Arc;

pub struct AssistRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

/// Feature toggle lookup for a default-OFF key; `None` when the read failed
/// so the caller fails closed.
pub(crate) async fn feature_on(exec: &AppPool, key: &str) -> Option<bool> {
    let rows = exec
        .run_public_read_pipelined(
            "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key=$1),false)",
            &[(&key, Type::TEXT)],
        )
        .await
        .ok()?;
    Some(rows[0].get::<_, bool>(0))
}

/// Localized Assist failures carry a typed Problem Details URI.
pub(crate) fn typed_problem(
    status: u16,
    slug: &str,
    title: &str,
    detail: &str,
    instance: &str,
    language: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    let mut response = crate::chat::problem(status, detail, instance, c, id);
    let kind = format!("https://setjoin.com/errors/{slug}");
    let body = crate::problem::Problem::new(status, detail)
        .kind(&kind)
        .title(title)
        .instance(instance)
        .body();
    *response.body_mut() = Full::new(Bytes::from(body)).map_err(|n| match n {}).boxed();
    if let Ok(value) = language.parse() {
        response.headers_mut().insert("content-language", value);
    }
    response
}

pub(crate) fn bad_gateway(
    instance: &str,
    language: &str,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    typed_problem(
        502,
        "internal-error",
        "Bad Gateway",
        "The AI assist provider returned an error. Please try again.",
        instance,
        language,
        c,
        id,
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    messages: Vec<Object<Message>>,
    #[serde(default)]
    context: String,
    #[serde(default)]
    locale: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: String,
    content: String,
}

impl From<Completion> for logic::Request {
    fn from(request: Completion) -> Self {
        Self {
            messages: request
                .messages
                .into_iter()
                .map(|Object(m)| logic::Message {
                    role: m.role,
                    content: m.content,
                })
                .collect(),
            context: request.context,
            locale: request.locale,
        }
    }
}

impl<K: KeySource + 'static> Intercept for AssistRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        *r.method() == Method::POST
            && ["/api/assist/complete", "/api/assist/stream"]
                .iter()
                .any(|p| crate::routes::path_score(p, r.uri().path()).is_some())
    }

    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &h, s)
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
        let language = crate::chat_channels::problem_language(r.headers());
        Box::pin(async move {
            let mut nonce = [0; 16];
            if getrandom::getrandom(&mut nonce).is_err() {
                return typed_problem(
                    503,
                    "service-unavailable",
                    "Service Unavailable",
                    "AI assist is temporarily unavailable.",
                    "",
                    &language,
                    &c,
                    String::new(),
                );
            }
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), nonce);
            // Check the raw API prefix before decoding the resource path.
            if r.uri().path().split('/').nth(1).is_some_and(|p| p != "api") {
                let mut response = crate::jmap::reply::response(
                    "404 page not found\n".into(),
                    c.identity.proto,
                    id,
                );
                *response.status_mut() = hyper::StatusCode::NOT_FOUND;
                response.headers_mut().insert(
                    "content-type",
                    hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                return response;
            }
            let decoded = setjoin_http_wire::query::path_text(r.uri().path());
            let instance = decoded.strip_prefix("/api").unwrap_or(&decoded).to_owned();
            let verdict =
                crate::deny::admit(&exec, &*keys, &issuer, &r, crate::deny::Scope::Member).await;
            if let Err(refusal) = verdict {
                return crate::deny::answer(refusal, r, &c).await;
            }
            if instance == "/assist/stream" {
                return typed_problem(
                    501,
                    "not-implemented",
                    "Not Implemented",
                    "Streaming is not yet available. Use POST /assist/complete instead.",
                    &instance,
                    &language,
                    &c,
                    id,
                );
            }
            // feature.assist retired in V311 (#762): assist is always enabled.
            let invalid = |c: &RequestContext, id: String, detail: &str| {
                typed_problem(
                    422,
                    "validation-failed",
                    "Validation Failed",
                    detail,
                    &instance,
                    &language,
                    c,
                    id,
                )
            };
            let Ok(envelope) = read_json_object::<Completion>(&mut r, 1 << 20).await else {
                return invalid(&c, id, "Invalid JSON in request body.");
            };
            let request = logic::Request::from(envelope);
            if let Err(why) = logic::validate(&request) {
                return invalid(&c, id, why.detail());
            }
            let config = match logic::load_config(&factory).await {
                Ok(config) => config,
                Err(logic::ConfigError::NotConfigured) => {
                    return typed_problem(
                        503,
                        "service-unavailable",
                        "Service Unavailable",
                        "AI assist is not configured. An administrator must set assist.provider_url and assist.model.",
                        &instance,
                        &language,
                        &c,
                        id,
                    )
                }
                Err(logic::ConfigError::Unavailable) => {
                    return typed_problem(
                        503,
                        "service-unavailable",
                        "Service Unavailable",
                        "AI assist is temporarily unavailable.",
                        &instance,
                        &language,
                        &c,
                        id,
                    )
                }
            };
            match logic::complete(&config, &request).await {
                Ok(content) => {
                    let body = format!("{{\"content\":{}}}\n", json_string(&content));
                    crate::jmap::reply::response(body, c.identity.proto, id)
                }
                Err(logic::UpstreamError) => bad_gateway(&instance, &language, &c, id),
            }
        })
    }
}
