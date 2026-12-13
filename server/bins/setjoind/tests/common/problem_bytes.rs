//! Check the HTTP status, required Problem Details fields, extensions and framing.
//! Object member order is immaterial. The JMAP transport uses its registered URNs.
use serde_json::Value;
use setjoin_edge_contract::ProblemDetails;

pub fn check(status: u16, raw: &[u8]) -> Result<(), String> {
    let mut doc: Value = setjoin_http_wire::input::parse_json(raw).map_err(|e| e.to_string())?;
    if doc["status"] != status || !(400..600).contains(&status) {
        return Err(format!("problem status disagrees with HTTP {status}"));
    }
    let kind = doc["type"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("missing problem type")?;
    if let Some(name) = kind.strip_prefix("urn:ietf:params:jmap:error:") {
        let valid_limit = match (name, doc.get("limit")) {
            ("limit", Some(limit)) => matches!(
                limit.as_str(),
                Some("maxSizeRequest" | "maxCallsInRequest" | "maxSizeMethodArguments")
            ),
            ("limit", None) | (_, Some(_)) => false,
            (_, None) => true,
        };
        if name.is_empty()
            || !valid_limit
            || doc.get("detail").is_some_and(|v| !v.is_string())
            || doc.as_object().is_none_or(|m| {
                m.keys()
                    .any(|k| !matches!(k.as_str(), "type" | "status" | "detail" | "limit"))
            })
        {
            return Err("invalid JMAP request problem".into());
        }
        return Ok(());
    }
    if !raw.ends_with(b"}\n") || raw[..raw.len() - 1].contains(&b'\n') {
        return Err("expected a single JSON line".into());
    }
    if !doc["detail"].is_string() || !doc["instance"].is_string() {
        return Err("problem requires detail and instance".into());
    }
    let title = doc["title"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("missing problem title")?;
    if kind == "about:blank" {
        let valid = match title {
            "session_revoked" | "sign_in_frequency" | "step_up_required" => status == 401,
            "token_binding_failed" => status == 401 && doc["code"] == "dpop_admission",
            "access_blocked" => {
                status == 403
                    && doc["remediation"].is_string()
                    && doc
                        .get("remediation_tou_id")
                        .is_none_or(|v| v.as_i64().is_some_and(|n| n != 0))
            }
            "device_compliance_unverifiable" | "csrf_failed" => status == 403,
            _ => {
                hyper::StatusCode::from_u16(status)
                    .ok()
                    .and_then(|s| s.canonical_reason())
                    == Some(title)
            }
        };
        if !valid {
            return Err(format!("unexpected title for HTTP {status}"));
        }
    }

    // The promotion conflict adds the dialog's typed preview. Only this code and
    // status may carry these fields. The route checks each value against fixtures.
    if doc["code"] == "policy_impact" {
        if status != 409 {
            return Err("unexpected impact status".into());
        }
        let map = doc.as_object_mut().ok_or("problem object")?;
        for field in ["would_block_users", "would_block_admins", "shown", "total"] {
            if !map.remove(field).is_some_and(|v| v.is_u64()) {
                return Err(format!("invalid {field}"));
            }
        }
        if !map
            .remove("self_locked_out")
            .is_some_and(|v| v.is_boolean())
            || !map
                .remove("window")
                .is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        {
            return Err("invalid lockout or window".into());
        }
        for field in ["blocked_users", "admin_users"] {
            let users = map.remove(field).ok_or("missing impact user list")?;
            let expected = if field == "blocked_users" { 3 } else { 2 };
            for user in users.as_array().ok_or("impact user list")? {
                if user.as_object().is_none_or(|v| v.len() != expected)
                    || user["id"].as_i64().is_none_or(|id| id <= 0)
                    || user["address"].as_str().is_none_or(str::is_empty)
                    || (expected == 3 && !user["is_admin"].is_boolean())
                {
                    return Err("invalid impact user".into());
                }
            }
        }
    }
    if let Some(fields) = doc.as_object_mut().and_then(|v| v.remove("invalid-params")) {
        let params = fields.as_array().ok_or("invalid-params must be an array")?;
        if params.is_empty()
            || params.iter().any(|p| {
                p.as_object().is_none_or(|m| m.len() != 2)
                    || !p["field"].is_string()
                    || !p["message"].is_string()
            })
        {
            return Err("invalid parameter details".into());
        }
    }
    let fields: ProblemDetails = serde_json::from_value(doc.clone()).map_err(|e| e.to_string())?;
    if serde_json::to_value(&fields).map_err(|e| e.to_string())? != doc {
        return Err("unexpected fields outside the Edge problem schema".into());
    }
    Ok(())
}

/// A HEAD response may carry the media type with no bytes. The route test
/// verifies whether an empty body is appropriate for its method.
pub fn check_if_problem(status: u16, content_type: Option<&str>, bytes: &[u8]) {
    if !bytes.is_empty()
        && content_type.is_some_and(|c| c.split(';').next() == Some("application/problem+json"))
    {
        check(status, bytes).expect("invalid Problem Details response");
    }
}

/// Exhausting any front door budget has the same RFC 9457 contract.
pub async fn rate_limited(response: hyper::Response<hyper::body::Incoming>) {
    assert_eq!(response.status().as_u16(), 429);
    setjoin_conformance::check::header(
        response.headers(),
        "content-type",
        Some("application/problem+json"),
    )
    .unwrap();
    let bytes = super::body_bytes(response).await;
    let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        document,
        setjoin_conformance::check::problem(429, "", "rate limit exceeded")
    );
}
