//! Project the verified administration context onto shared HTTP problems.

use crate::{Body, RequestContext};
use hyper::Response;
use setjoin_http_wire::{problem::Problem, response};

pub(crate) fn problem(
    status: u16,
    detail: &str,
    path: &str,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    response::instance_problem(status, detail, path, Some("en"), c.identity.proto, id)
}

pub(crate) fn conflict(detail: &str, path: &str, c: &RequestContext, id: &str) -> Response<Body> {
    response::render_problem(
        &Problem::new(409, detail)
            .kind("https://setjoin.com/errors/conflict")
            .instance(path),
        Some("en"),
        c.identity.proto,
        id,
    )
}

pub(crate) fn reducer(
    status: u16,
    code: &str,
    detail: &str,
    remediation: &str,
    path: &str,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    response::reducer_problem(
        status,
        code,
        detail,
        remediation,
        path,
        Some("en"),
        c.identity.proto,
        id,
    )
}

#[cfg(test)]
pub(crate) mod response_projection {
    use crate::{Body, RequestContext};
    use http_body_util::BodyExt;
    use hyper::Response;
    use serde_json::{json, Value};
    use setjoin_pg::StatementFailure;

    pub(crate) const REQUEST_ID: &str = "projection-test";

    pub(crate) fn context() -> RequestContext {
        RequestContext {
            identity: setjoin_http_adapters::ClientIdentity {
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        }
    }

    pub(crate) fn failure(code: &str) -> StatementFailure {
        StatementFailure {
            sqlstate: Some(code.into()),
            message: "internal diagnostic".into(),
            hint: Some("internal hint".into()),
        }
    }

    // http-wire/DOX.md requires the entire RFC 9457 envelope, including
    // explicit false, and omits database diagnostics and lookup IDs.
    pub(crate) async fn assert_problem(
        response: Response<Body>,
        status: u16,
        detail: &str,
        instance: &str,
        language: Option<&str>,
        fields: Value,
    ) {
        assert_eq!(response.status().as_u16(), status);
        let headers = response.headers();
        assert_eq!(headers["content-type"], "application/problem+json");
        assert_eq!(headers["x-request-id"], REQUEST_ID);
        assert!(!headers.contains_key("x-operation-id"));
        assert_eq!(
            headers.get("content-language").map(|v| v.to_str().unwrap()),
            language
        );
        let mut expected = json!({
            "type": "about:blank",
            "title": hyper::StatusCode::from_u16(status).unwrap().canonical_reason().unwrap(),
            "status": status, "detail": detail, "instance": instance,
        });
        expected
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
    }

    pub(crate) async fn assert_reducer(
        response: Response<Body>,
        code: &str,
        status: u16,
        detail: &str,
        path: &str,
        remediation: &str,
    ) {
        assert_problem(response, status, detail, path, Some("en"), json!({
            "type": format!("https://setjoin.com/problems/reducer/{}", code.to_ascii_lowercase()),
            "code": code, "remediation": remediation, "retryable": false,
        })).await;
    }
}
