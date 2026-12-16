//! Exchange response contracts. The project and run views are projections of
//! fixture rows. A HEAD is paired with a real GET to check the framing boundary.
use super::*;
use state::Effects;
use tokio_postgres::Client;

pub fn refusal(
    action: &str,
    kind: &str,
    path: &str,
    fx: &Fx,
    e: &mut Effects,
) -> Result<Option<Value>, BoxError> {
    let problem = |code, msg: &str| check::problem(code, path, msg);
    let reducer = |code: &str| {
        let (status, detail, remedy) = match code {
            "BZ316" => (
                400,
                "invalidArguments",
                "Correct the request fields and retry.",
            ),
            "BZ317" => (
                404,
                "notFound",
                "Refresh the target identifier and retry only if the resource still exists.",
            ),
            "BZ318" | "BZ319" => (
                409,
                "conflict",
                "Refresh current state, resolve the conflict, and retry.",
            ),
            "BZ320" => (
                422,
                "unprocessable",
                "Correct the requested operation using the documented runbook and retry.",
            ),
            _ => unreachable!("unknown reducer error"),
        };
        let mut v = problem(status, detail);
        v["type"] = json!(format!(
            "https://setjoin.com/problems/reducer/{}",
            code.to_ascii_lowercase()
        ));
        v["code"] = json!(code);
        v["remediation"] = json!(remedy);
        v["retryable"] = json!(false);
        v
    };
    Ok(Some(match (action, kind) {
        (_, "denied") => {
            e.audit.push(json!({"user_id":null,"action":"console.denied","target_type":"console","target_id":null,
                "before_state":{"actor":"x@test","target":path,"missingPermission":plan::permission(action)},"after_state":null,"notes":path,"ip":null}));
            check::problem(403, "", "Forbidden")
        }
        ("create-project", "reason-required") => {
            e.audit.push(json!({"user_id":fx.a.user,"action":"sensitive_action.reason_missing","target_type":"","target_id":null,
                "before_state":null,"after_state":null,"notes":"exchange.assessment.run","ip":"127.0.0.1"}));
            check::problem(400, "", "reason_required")
        }
        (_, "weak-aal" | "stale-aal") => problem(403, "fresh AAL2 authority is required"),
        (_, "unknown-field") => problem(400, "json: unknown field \"unexpected\""),
        (
            "create-project",
            "malformed-body" | "extra-body" | "empty-body" | "top-array" | "top-scalar"
            | "duplicate",
        ) => problem(400, "invalid JSON object"),
        ("create-project", "type-error") => {
            problem(400, "invalid domainId: expected int64, got string")
        }
        ("create-run", "wrong-version") => {
            problem(400, "invalid registryVersion: expected int, got string")
        }
        ("create-project", "mis-cased") => problem(400, "json: unknown field \"DomainId\""),
        ("runs", "invalid") => problem(400, "invalid project id"),
        ("audit", "invalid") => problem(400, "invalid run id"),
        ("audit" | "bundle" | "publish", "foreign") => problem(404, "assessment run not found"),
        ("bundle", "invalid") => problem(400, "bundle digest mismatch"),
        ("bundle", "empty") => problem(400, "bundle is empty"),
        ("bundle", "bad-generation") => problem(400, "X-Run-Generation must be a positive integer"),
        ("bundle", "bad-sha") => problem(400, "X-Content-SHA256 is required"),
        ("bundle", "put-denied") => problem(503, "artifact storage write failed"),
        ("publish", "put-denied") => problem(503, "publication receipt storage failed"),
        ("publish", "invalid") => problem(503, "publication receipt signing is unavailable"),
        ("publish", "missing-snapshot" | "unassessed" | "stale-cell" | "bad-state") => {
            reducer("BZ320")
        }
        (
            "create-project" | "create-run" | "transition" | "attestation" | "decision" | "resolve"
            | "delete",
            "foreign" | "group-scope",
        ) => reducer("BZ317"),
        (
            "create-project" | "create-run" | "attestation" | "decision" | "delete",
            "invalid" | "locale-invalid",
        ) => reducer("BZ316"),
        ("transition" | "decision", "repeat")
        | ("resolve", "invalid")
        | ("bundle", "stale-generation") => reducer("BZ318"),
        ("transition", "invalid") | ("bundle", "bad-state") => reducer("BZ319"),
        _ => return Ok(None),
    }))
}

pub async fn registry(c: &Client) -> Result<Value, BoxError> {
    let raw:String=c.query_one("SELECT projection::text FROM exchange_registry_snapshots ORDER BY registry_version DESC LIMIT 1",&[]).await?.get(0);
    Ok(serde_json::from_str(&raw)?)
}

pub fn read(
    fx: &Fx,
    action: &str,
    kind: &str,
    before: &Value,
    registry: &Value,
) -> Result<Value, BoxError> {
    let at = "2026-01-01T00:00:00Z";
    Ok(match (action, kind) {
        ("registry", "seeded" | "head" | "invalid" | "foreign") => registry.clone(),
        ("projects", "success" | "head" | "invalid" | "foreign") => {
            let project = |id: i64, domain: i64, name: &str, user: i64| json!({"id":id,"domainId":domain,"name":name,"state":"active","retentionUntil":null,"createdBy":user,"createdAt":at,"updatedAt":at});
            let a = project(fx.pa, fx.a.domain, "Project A", fx.a.user);
            if kind == "foreign" {
                json!([a])
            } else {
                json!([project(fx.pb, fx.b.domain, "Project B", fx.b.user), a])
            }
        }
        ("runs", "foreign") => json!([]),
        ("runs", "success" | "head") => {
            let mut run = fx.spec.clone();
            run.as_object_mut().ok_or("fixture run spec")?.extend(json!({"id":fx.ra,"projectId":fx.pa,"generation":1,"state":"created","errorCode":null,"createdAt":at,"updatedAt":at,"completedAt":null}).as_object().unwrap().clone());
            json!([run])
        }
        ("audit", "success" | "head") => {
            let mut view = json!({});
            for table in ["claims", "attestations", "evidence", "publications"] {
                let rows = before[table]
                    .as_array()
                    .ok_or("audit seed")?
                    .iter()
                    .filter(|r| r["run_id"] == fx.ra)
                    .collect::<Vec<_>>();
                if rows.len() != 1 {
                    return Err(format!("missing audit fixture {table}").into());
                }
                view[table] = json!(rows);
            }
            view
        }
        _ => return Err(format!("no Exchange read expectation for {action}/{kind}").into()),
    })
}

pub async fn verify(
    response: Response<hyper::body::Incoming>,
    kind: &str,
    want: u16,
    expected: &Value,
    head_len: Option<usize>,
) -> Result<usize, BoxError> {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = common::body_bytes_unchecked(response).await;
    let media = if want >= 400 {
        "application/problem+json"
    } else {
        "application/json"
    };
    let mut extra = vec![];
    if want >= 400 && expected["instance"] != "" {
        extra.push((
            "content-language",
            if kind == "locale-invalid" {
                "zh-CN"
            } else {
                "en"
            },
        ));
    }
    if let Some(n) = head_len {
        if !bytes.is_empty() || status != want {
            return Err("wrong HEAD status or body".into());
        }
        check::header(&headers, "content-type", Some(media))?;
        check::header(&headers, "transfer-encoding", None)?;
        check::header(
            &headers,
            "content-length",
            (n <= 2048).then(|| n.to_string()).as_deref(),
        )?;
    } else {
        if bytes.len() > 2048 {
            if status != want {
                return Err(format!("expected {want}, got {status}").into());
            }
            check::header(&headers, "content-type", Some(media))?;
            check::header(&headers, "content-length", None)?;
            extra.push(("transfer-encoding", "chunked"));
        } else {
            check::reply(status, &headers, &bytes, want, Some(media))?;
        }
        if want >= 400 {
            common::problem_bytes::check(status, &bytes)?;
        }
        if !bytes.ends_with(b"\n") {
            return Err("missing Exchange JSON newline".into());
        }
        let json: Value = setjoin_http_wire::input::parse_json(&bytes)?;
        check::same("Exchange response", expected, &json)?;
    }
    check::api_headers(&headers, REQUEST_ID, &extra)?;
    Ok(bytes.len())
}
