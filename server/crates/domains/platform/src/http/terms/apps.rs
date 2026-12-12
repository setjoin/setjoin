//! Curated applications require a provider generation and one matching
//! idempotency key. Recovery uses the operation generation.
use super::super::{office_response, Body};
use super::{Action, Env};
use crate::apps;
use hyper::Request;
use hyper::Response;
use serde_json::value::RawValue;
use setjoin_http_wire::response::status_problem;

use setjoin_http_wire::input::Object;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Operation {
    kind: Option<String>,
    provider_id: Option<String>,
    expected_provider_generation: Option<i64>,
    idempotency_key: Option<String>,
    request: Option<Box<RawValue>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Recover {
    #[serde(default)]
    expected_generation: i64,
}
async fn decode<T: serde::de::DeserializeOwned>(r: &mut Request<Body>) -> Result<T, &'static str> {
    setjoin_http_wire::input::read_bounded_json::<Object<T>>(r, 64 << 10)
        .await
        .map(|Object(body)| body)
        .map_err(|error| match error {
            setjoin_http_wire::input::JsonBodyError::Trailing => {
                "exactly one JSON value is required"
            }
            _ => "invalid JSON body",
        })
}

pub(super) async fn run(what: Action, mut r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    let reason = r
        .headers()
        .get("x-audit-reason")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let app = setjoin_http_wire::query::segment(r.uri().path(), 4);
    let operation_id = setjoin_http_wire::query::segment(r.uri().path(), 6);
    let finish =
        |outcome| match office_response::command_result(outcome, &e.raw_path, e.c.scheme, e.id) {
            Ok(body) => e.reply(body, 202),
            Err(response) => *response,
        };
    if what == Action::AppList {
        return match apps::list(e.factory, e.admin).await {
            Ok(body) => e.reply(body, 200),
            Err(f) => office_response::reducer_problem(&f, &e.raw_path, true, e.c.scheme, e.id),
        };
    }
    // The required-reason middleware runs before the handler.
    if reason.is_empty() && apps::reason_required(e.factory, e.admin).await {
        apps::reason_missing(e.factory, e.user, &e.c.client_ip.to_string(), e.operation).await;
        return status_problem(400, "reason_required", e.c.scheme, e.id);
    }
    if app != "collabora-code" {
        return status_problem(404, "unknown curated application", e.c.scheme, e.id);
    }
    if what == Action::AppRequest {
        let fields = match decode::<Operation>(&mut r).await {
            Ok(f) => f,
            Err(detail) => return status_problem(400, detail, e.c.scheme, e.id),
        };
        let key = fields.idempotency_key.unwrap_or_default();
        let canonical = apps::uuid(&key).filter(|u| *u == key);
        let header = r
            .headers()
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if canonical.is_none() || header != key {
            return status_problem(
                400,
                "one canonical Idempotency-Key must match body idempotencyKey",
                e.c.scheme,
                e.id,
            );
        }
        let Some(request) = fields.request else {
            return status_problem(400, "request is required", e.c.scheme, e.id);
        };
        return finish(
            apps::request(
                e.factory,
                e.admin,
                fields.kind.as_deref().unwrap_or(""),
                fields.provider_id.as_deref().unwrap_or(""),
                fields.expected_provider_generation.unwrap_or(0),
                &key,
                request.get(),
                &reason,
                e.operation,
            )
            .await,
        );
    }
    let Some(operation_uuid) = apps::uuid(&operation_id) else {
        return status_problem(400, "operationId must be a UUID", e.c.scheme, e.id);
    };
    let generation = match decode::<Recover>(&mut r).await {
        Ok(g) => g.expected_generation,
        Err(detail) => return status_problem(400, detail, e.c.scheme, e.id),
    };
    finish(
        apps::recover(
            e.factory,
            e.admin,
            &operation_uuid,
            generation,
            &reason,
            e.operation,
        )
        .await,
    )
}
