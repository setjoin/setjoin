//! RFC 9457 responses use the generated Edge schema across HTTP surfaces.
//! Protocols with a smaller projection, such as JMAP, opt into it explicitly.

use hyper::StatusCode;
use setjoin_edge_contract::ProblemDetails;

pub fn title(status: u16) -> &'static str {
    StatusCode::from_u16(status)
        .ok()
        .and_then(|code| code.canonical_reason())
        .unwrap_or("HTTP Error")
}

/// An HTTP problem and its status come from the same Edge payload.
#[derive(serde::Serialize)]
#[serde(transparent)]
pub struct Problem(ProblemDetails);

impl Problem {
    pub fn new(status: u16, detail: &str) -> Self {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self(ProblemDetails {
            r#type: Some("about:blank".into()),
            title: Some(title(status.as_u16()).into()),
            status: i32::from(status.as_u16()),
            detail: Some(detail.into()),
            instance: Some(String::new()),
            remediation: None,
            remediation_tou_id: None,
            code: None,
            retryable: None,
            holder_id: None,
        })
    }

    pub fn status(&self) -> StatusCode {
        StatusCode::from_u16(self.0.status as u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    pub fn kind(mut self, kind: &str) -> Self {
        self.0.r#type = Some(kind.into());
        self
    }

    pub fn instance(mut self, instance: &str) -> Self {
        self.0.instance = Some(instance.into());
        self
    }

    pub fn title(mut self, title: &str) -> Self {
        self.0.title = Some(title.into());
        self
    }

    pub fn remediation(mut self, remediation: &str) -> Self {
        self.0.remediation = Some(remediation.into());
        self
    }

    pub fn terms(mut self, terms_id: i64) -> Self {
        self.0.remediation_tou_id = (terms_id != 0).then_some(terms_id);
        self
    }

    pub fn code(mut self, code: &str) -> Self {
        self.0.code = (!code.is_empty()).then(|| code.to_owned());
        self
    }

    pub fn retryable(mut self, retryable: bool) -> Self {
        self.0.retryable = Some(retryable);
        self
    }

    pub fn holder_id(mut self, holder: i64) -> Self {
        self.0.holder_id = Some(holder);
        self
    }

    /// Add the validation extension to the same Edge payload. Only the approved
    /// extension can be set here. Callers cannot overwrite the status or type.
    pub fn invalid_parameter_body(&self, field: &str, message: &str) -> String {
        let Ok(mut value) = serde_json::to_value(&self.0) else {
            return self.body();
        };
        value["invalid-params"] = serde_json::json!([{"field": field, "message": message}]);
        value.to_string() + "\n"
    }

    pub fn body(&self) -> String {
        encode(&self.0) + "\n"
    }
}

fn encode(problem: &ProblemDetails) -> String {
    // All fields are JSON scalars. Even a future encoding failure must preserve
    // the response's status and must never include serializer diagnostics.
    serde_json::to_string(problem).unwrap_or_else(|_| format!("{{\"status\":{}}}", problem.status))
}

/// JMAP request errors carry the registered URN, status and optional detail.
/// Transport framing is added by the caller.
pub fn jmap(status: u16, kind: &str, detail: &str) -> String {
    let mut problem =
        Problem::new(status, detail).kind(&format!("urn:ietf:params:jmap:error:{kind}"));
    problem.0.instance = None;
    problem.0.title = None;
    if detail.is_empty() {
        problem.0.detail = None;
    }
    encode(&problem.0)
}

/// Replace the body, preserving status and non-framing headers.
pub fn set_body<E>(
    response: &mut hyper::Response<http_body_util::combinators::BoxBody<bytes::Bytes, E>>,
    text: String,
) {
    use http_body_util::BodyExt;
    for name in ["content-length", "transfer-encoding", "trailer"] {
        response.headers_mut().remove(name);
    }
    let text = crate::response::body_for_status(response.status(), text);
    *response.body_mut() = http_body_util::Full::new(bytes::Bytes::from(text))
        .map_err(|never| match never {})
        .boxed();
}

pub fn middleware(status: u16, title: &str, detail: &str) -> String {
    Problem::new(status, detail).title(title).body()
}

pub fn runtime_block(detail: &str, remediation: &str, terms_id: i64) -> String {
    Problem::new(403, detail)
        .title("access_blocked")
        .remediation(remediation)
        .terms(terms_id)
        .body()
}

pub fn runtime_binding() -> String {
    Problem::new(401, "Token binding verification failed.")
        .title("token_binding_failed")
        .code("dpop_admission")
        .body()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_titles_match_http_and_invalid_status_falls_back_consistently() {
        for status in 400..=599 {
            let code = StatusCode::from_u16(status).unwrap();
            if let Some(reason) = code.canonical_reason() {
                assert_eq!(title(status), reason);
            }
        }
        let problem = Problem::new(0, "internal error");
        assert_eq!(problem.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let fields: ProblemDetails = serde_json::from_str(&problem.body()).unwrap();
        assert_eq!(fields.status, 500);
        assert_eq!(fields.title.as_deref(), Some("Internal Server Error"));
    }

    #[test]
    fn runtime_problems_preserve_policy_remediation_and_binding_codes() {
        let block: ProblemDetails =
            serde_json::from_str(&runtime_block("terms required", "terms", 53)).unwrap();
        assert_eq!(block.status, 403);
        assert_eq!(block.title.as_deref(), Some("access_blocked"));
        assert_eq!(block.remediation.as_deref(), Some("terms"));
        assert_eq!(block.remediation_tou_id, Some(53));
        let binding: ProblemDetails = serde_json::from_str(&runtime_binding()).unwrap();
        assert_eq!(binding.status, 401);
        assert_eq!(binding.code.as_deref(), Some("dpop_admission"));
        let revoked: ProblemDetails =
            serde_json::from_str(&middleware(401, "session_revoked", "revoked")).unwrap();
        assert_eq!(revoked.title.as_deref(), Some("session_revoked"));
        assert_eq!(revoked.status, 401);
    }

    #[test]
    fn jmap_omits_http_specific_fields_and_empty_detail() {
        let fields: serde_json::Value = serde_json::from_str(&jmap(400, "notJSON", "")).unwrap();
        assert_eq!(
            fields,
            serde_json::json!({
                "type": "urn:ietf:params:jmap:error:notJSON",
                "status":400
            })
        );
        let detail: ProblemDetails = serde_json::from_str(&jmap(400, "notJSON", "<bad>")).unwrap();
        assert_eq!(detail.detail.as_deref(), Some("<bad>"));
    }
}
