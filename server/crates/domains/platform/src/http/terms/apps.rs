//! Group `apps`: the curated-application console of Go's `OfficeHandler`
//! (`/admin/apps*`). Reads need `apps.view|apps.manage`, operations `apps.manage` plus the
//! required-reason policy of the `apps` area. Each route is one reducer call; refusals
//! decided by a reducer use the Office admin problem mapping.
use super::super::Body;
use super::{Action, Env};
use crate::apps;
use hyper::Request;
use hyper::Response;
use serde::de::{MapAccess, Visitor};
use serde_json::value::RawValue;

/// The fields of Go's `officeAppOperationBody`/`officeAppRecoverBody` (decoded with
/// `DisallowUnknownFields`): `null` leaves a field unset except for the raw `request`.
#[derive(Default)]
struct Fields {
    kind: Option<String>,
    provider: Option<String>,
    generation: Option<i64>,
    key: Option<String>,
    request: Option<Box<RawValue>>,
}
struct Strict(Fields);
/// `officeAppRecoverBody`: only `expectedGeneration`.
struct Recover(i64);
impl<'de> serde::Deserialize<'de> for Recover {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Recover;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Recover, E> {
                Ok(Recover(0))
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Recover, M::Error> {
                let mut generation = 0;
                while let Some(key) = map.next_key::<String>()? {
                    if setjoin_http_wire::fold(&key) != "expectedgeneration" {
                        return Err(serde::de::Error::custom("unknown field"));
                    }
                    if let Some(n) = map.next_value::<Option<serde_json::Number>>()? {
                        generation = n
                            .as_i64()
                            .ok_or_else(|| serde::de::Error::custom("not an integer"))?;
                    }
                }
                Ok(Recover(generation))
            }
        }
        decoder.deserialize_any(V)
    }
}
impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Strict;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Strict, E> {
                Ok(Strict(Fields::default()))
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Strict, M::Error> {
                let mut fields = Fields::default();
                while let Some(key) = map.next_key::<String>()? {
                    match setjoin_http_wire::fold(&key).as_str() {
                        "kind" => {
                            fields.kind = map.next_value::<Option<String>>()?.or(fields.kind);
                        }
                        "providerid" => {
                            fields.provider =
                                map.next_value::<Option<String>>()?.or(fields.provider);
                        }
                        "expectedprovidergeneration" => {
                            if let Some(n) = map.next_value::<Option<serde_json::Number>>()? {
                                fields.generation =
                                    Some(n.as_i64().ok_or_else(|| {
                                        serde::de::Error::custom("not an integer")
                                    })?);
                            }
                        }
                        "idempotencykey" => {
                            fields.key = map.next_value::<Option<String>>()?.or(fields.key);
                        }
                        "request" => {
                            fields.request = Some(map.next_value::<Box<RawValue>>()?);
                        }
                        _ => return Err(serde::de::Error::custom("unknown field")),
                    }
                }
                Ok(Strict(fields))
            }
        }
        decoder.deserialize_any(V)
    }
}

/// Go's `decodeOfficeBody`: a 64 KiB `MaxBytesReader`, strict fields, then exactly one
/// value. `Err` carries Go's detail.
async fn decode<T: serde::de::DeserializeOwned>(r: &mut Request<Body>) -> Result<T, &'static str> {
    use http_body_util::BodyExt;
    const CAP: usize = 64 << 10;
    let mut bytes = Vec::new();
    let mut over = false;
    while let Some(frame) = r.body_mut().frame().await {
        let Ok(frame) = frame else {
            return Err("invalid JSON body");
        };
        if let Ok(data) = frame.into_data() {
            let room = (CAP + 1).saturating_sub(bytes.len());
            bytes.extend_from_slice(&data[..data.len().min(room)]);
            if bytes.len() > CAP {
                over = true;
                break;
            }
        }
    }
    let visible = &bytes[..bytes.len().min(CAP)];
    let fixed = setjoin_http_wire::go_json_bytes(visible);
    let mut stream = serde_json::Deserializer::from_slice(&fixed).into_iter::<T>();
    let Some(Ok(first)) = stream.next() else {
        return Err("invalid JSON body");
    };
    let used = stream.byte_offset();
    let rest = &fixed[used.min(fixed.len())..];
    if over
        || rest
            .iter()
            .any(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Err("exactly one JSON value is required");
    }
    Ok(first)
}

pub(super) async fn run(what: Action, mut r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    let reason = r
        .headers()
        .get("x-audit-reason")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut segments = r.uri().path().split('/');
    let app = setjoin_http_wire::go_utf8(&setjoin_http_wire::unescape_percent(
        segments.nth(4).unwrap_or(""),
    ));
    let operation_id = setjoin_http_wire::go_utf8(&setjoin_http_wire::unescape_percent(
        r.uri().path().split('/').nth(6).unwrap_or(""),
    ));
    let finish = |outcome| match office_command_result(outcome, &e.raw_path, e.c, e.id) {
        Ok(body) => {
            let mut response = e.reply(body, 202);
            response.headers_mut().insert(
                "content-type",
                hyper::header::HeaderValue::from_static("application/json"),
            );
            response
        }
        Err(reply) => reply,
    };
    if what == Action::AppList {
        return match apps::list(e.factory, e.admin).await {
            Ok(body) => e.reply(body, 200),
            Err(f) => office_reducer_problem(&f, &e.raw_path, true, e.c, e.id),
        };
    }
    // The required-reason middleware runs before the handler.
    if reason.is_empty() && apps::reason_required(e.factory, e.admin).await {
        apps::reason_missing(e.factory, e.user, &e.c.client_ip.to_string(), e.operation).await;
        return e.bare(400, "reason_required");
    }
    if app != "collabora-code" {
        return e.bare(404, "unknown curated application");
    }
    if what == Action::AppRequest {
        let fields = match decode::<Strict>(&mut r).await {
            Ok(f) => f.0,
            Err(detail) => return e.bare(400, detail),
        };
        let key = fields.key.clone().unwrap_or_default();
        let canonical = apps::uuid(&key).filter(|u| *u == key);
        let header = r
            .headers()
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if canonical.is_none() || header != key {
            return e.bare(
                400,
                "one canonical Idempotency-Key must match body idempotencyKey",
            );
        }
        let Some(request) = fields.request else {
            return e.bare(400, "request is required");
        };
        return finish(
            apps::request(
                e.factory,
                e.admin,
                fields.kind.as_deref().unwrap_or(""),
                fields.provider.as_deref().unwrap_or(""),
                fields.generation.unwrap_or(0),
                &key,
                request.get(),
                &reason,
                e.operation,
            )
            .await,
        );
    }
    let Some(operation_uuid) = apps::uuid(&operation_id) else {
        return e.bare(400, "operationId must be a UUID");
    };
    let generation = match decode::<Recover>(&mut r).await {
        Ok(g) => g.0,
        Err(detail) => return e.bare(400, detail),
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

fn office_reducer_problem(
    e: &setjoin_pg::StatementFailure,
    path: &str,
    admin: bool,
    c: &super::super::RequestContext<'_>,
    request_id: &str,
) -> Response<Body> {
    let (status, detail, slug) = match e.sqlstate.as_deref() {
        Some("BZ321") => (404, "notFound", "not-found"),
        Some("BZ322") => (400, "invalidArguments", "invalid-arguments"),
        Some("BZ323") => (403, "forbidden", "forbidden"),
        Some("BZ324") => (
            409,
            "stateMismatch",
            if admin {
                "state-mismatch"
            } else {
                "session-stale"
            },
        ),
        Some("BZ325") => (409, "conflict", "lock-conflict"),
        Some("BZ326") => (409, "stateMismatch", "replay-conflict"),
        Some("BZ327") => (409, "conflict", "provider-unavailable"),
        Some("BZ139") => (404, "notFound", ""),
        Some("BZ140" | "BZ253") => (403, "forbidden", ""),
        Some("BZ141" | "BZ144") => (422, "unprocessable", ""),
        Some(
            "BZ142" | "BZ143" | "BZ145" | "BZ146" | "BZ147" | "BZ149" | "BZ150" | "BZ254" | "BZ255"
            | "BZ256",
        ) => (409, "conflict", ""),
        Some("BZ148") => (507, "overQuota", ""),
        Some("BZ252") => (400, "invalidArguments", ""),
        _ => (500, "request failed", ""),
    };
    let decoded = setjoin_http_wire::go_utf8(&setjoin_http_wire::unescape_percent(path));
    let instance = decoded.strip_prefix("/api").unwrap_or(&decoded);
    let kind = if slug.is_empty() {
        "about:blank".to_owned()
    } else {
        format!("https://setjoin.com/problems/office/{slug}")
    };
    let mut problem = setjoin_http_wire::Problem::new(status, detail)
        .kind(&kind)
        .instance(instance);
    if !slug.is_empty() {
        if let Some(code) = e.sqlstate.as_deref() {
            problem = problem.code(code);
        }
    }
    setjoin_http_wire::problem_response(&problem, Some("en"), c.scheme, request_id)
}

fn office_command_result<T>(
    out: setjoin_pg::CommandOutcome<T, setjoin_pg::StatementFailure>,
    path: &str,
    c: &super::super::RequestContext<'_>,
    request_id: &str,
) -> Result<T, Response<Body>> {
    match out {
        setjoin_pg::CommandOutcome::Committed(v) => Ok(v),
        setjoin_pg::CommandOutcome::RolledBack(reason) => {
            let e = match reason {
                setjoin_pg::Rejection::Body(e) | setjoin_pg::Rejection::Statement(e) => e,
                _ => setjoin_pg::StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "Office command failed".into(),
                },
            };
            Err(office_reducer_problem(
                &e,
                path,
                path.starts_with("/api/admin/"),
                c,
                request_id,
            ))
        }
        setjoin_pg::CommandOutcome::Unknown { operation } => {
            Err(super::super::unknown_outcome(operation, c, request_id))
        }
    }
}
