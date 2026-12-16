//! Operator calls are admitted on the private listener before reading the body.
use super::{json_response, problem, problem_with_header, Resp};
use crate::{deadline, envelope, invalid, sql, SYSTEM_UPGRADE};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::{header, HeaderMap, Method, Request};
use serde::Deserialize;
use serde_json::{Map, Value};
use setjoin_authz::{
    principals::{AdminPermissionProof, TxFactory},
    token::KeySource,
    Scope,
};
use setjoin_contracts::{ids::parse_nonzero_uuid, rfc3339::parse_strict};
use setjoin_http_wire::{
    input::{parse_json, Object},
    response::{random_operation, BoxError},
};
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use setjoin_schema::BUILD_VERSION;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoverySet {
    recovery_set_id: String,
    timeline_id: String,
    source_release_id: String,
    schema_version: i32,
    manifest_digest: String,
    checks: Map<String, Value>,
    created_at: String,
    expires_at: String,
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreProof {
    proof_id: String,
    recovery_set_id: String,
    target_id: String,
    checks: Map<String, Value>,
    proved_at: String,
    reason: String,
}

fn canonical(id: &str) -> bool {
    parse_nonzero_uuid(id).as_deref() == Some(id)
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let all = headers.get_all(name);
    let mut values = all.iter();
    let value = std::str::from_utf8(values.next()?.as_bytes()).ok()?;
    values.next().is_none().then_some(value)
}

fn reason_matches(expected: &str, reason: &str) -> bool {
    expected == reason
        && reason == reason.trim()
        && (8..=1024).contains(&reason.chars().count())
        && !reason.chars().any(char::is_control)
}

// Let PostgreSQL round the original fractional seconds once, at storage precision.
fn timestamp(raw: &str) -> bool {
    parse_strict(raw).is_some() && raw.parse::<jiff::Timestamp>().is_ok()
}

fn result(rows: &[setjoin_pg::Row]) -> Result<Option<Value>, StatementFailure> {
    let [row] = rows else {
        return Err(invalid());
    };
    let raw = row.try_get::<_, Option<String>>(0).map_err(|_| invalid())?;
    raw.map(|raw| {
        parse_json::<Map<String, Value>>(raw.as_bytes())
            .map(Value::Object)
            .map_err(|_| invalid())
    })
    .transpose()
}

fn written(rows: Vec<setjoin_pg::Row>, _audited: bool) -> Result<Value, StatementFailure> {
    result(&rows)?.ok_or_else(invalid)
}

fn refusal(error: StatementFailure) -> Resp {
    match error.sqlstate.as_deref() {
        Some("BZ243") => problem(409, "conflicting backup evidence"),
        Some("BZ245") => problem(422, "ineligible recovery set"),
        Some("BZ250") => problem(403, "forbidden"),
        Some("BZ251") => problem(400, "invalid backup evidence"),
        _ => problem(500, "backup evidence query failed"),
    }
}

fn outcome(command: CommandOutcome<Value, StatementFailure>) -> Resp {
    match command {
        CommandOutcome::Committed(value) => json_response(200, &value),
        CommandOutcome::RolledBack(Rejection::Statement(e) | Rejection::Body(e)) => refusal(e),
        CommandOutcome::RolledBack(_) => problem(503, "backup evidence unavailable"),
        CommandOutcome::Unknown { .. } => problem(503, "operation outcome unknown"),
    }
}

async fn record(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    path: &str,
    reason: &str,
    body: &[u8],
) -> Resp {
    let bad = || problem(400, "invalid backup evidence or audit reason");
    let Some(operation) = random_operation() else {
        return problem(503, "service unavailable");
    };
    let Ok(payload) = std::str::from_utf8(body) else {
        return bad();
    };
    let env = envelope(admin.actor(), admin.generation(), operation, payload);
    if path == "/operator/backup/recovery-sets" {
        let Ok(Object(set)) = parse_json::<Object<RecoverySet>>(body) else {
            return bad();
        };
        if !reason_matches(reason, &set.reason)
            || !canonical(&set.recovery_set_id)
            || !canonical(&set.timeline_id)
            || set.source_release_id != BUILD_VERSION
            || set.schema_version <= 0
            || set.manifest_digest.len() != 64
            || !set
                .manifest_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return bad();
        }
        if !timestamp(&set.created_at) || !timestamp(&set.expires_at) {
            return bad();
        }
        let checks = Value::Object(set.checks).to_string();
        outcome(
            factory
                .run_admin_audited_reducer_contract(
                    admin,
                    &env,
                    deadline(),
                    &sql::BACKUP_RECOVERY_SET_RECORD,
                    &[
                        &set.recovery_set_id,
                        &set.timeline_id,
                        &set.source_release_id,
                        &set.schema_version,
                        &set.manifest_digest,
                        &checks,
                        &set.created_at,
                        &set.expires_at,
                    ],
                    written,
                )
                .await,
        )
    } else {
        let Ok(Object(proof)) = parse_json::<Object<RestoreProof>>(body) else {
            return bad();
        };
        if !reason_matches(reason, &proof.reason)
            || !canonical(&proof.proof_id)
            || !canonical(&proof.recovery_set_id)
            || proof.target_id.is_empty()
            || proof.target_id.len() > 128
            || !proof.target_id.as_bytes()[0].is_ascii_alphanumeric()
            || !proof
                .target_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        {
            return bad();
        }
        if !timestamp(&proof.proved_at) {
            return bad();
        }
        let checks = Value::Object(proof.checks).to_string();
        outcome(
            factory
                .run_admin_audited_reducer_contract(
                    admin,
                    &env,
                    deadline(),
                    &sql::BACKUP_RESTORE_PROOF_RECORD,
                    &[
                        &proof.proof_id,
                        &proof.recovery_set_id,
                        &proof.target_id,
                        &checks,
                        &proof.proved_at,
                    ],
                    written,
                )
                .await,
        )
    }
}

pub async fn operator_backup<B>(
    req: Request<B>,
    peer_allowed: bool,
    factory: &TxFactory,
    keys: &impl KeySource,
    issuer: &str,
) -> Resp
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    if !peer_allowed {
        return problem(403, "operator peer required");
    }
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    let (method, allow) = match path {
        "/operator/backup/context" => (Method::GET, "GET"),
        "/operator/backup/recovery-sets" | "/operator/backup/restore-proofs" => {
            (Method::POST, "POST")
        }
        _ if path.starts_with("/operator/backup/recovery-sets/") => (Method::GET, "GET"),
        _ => return problem(404, "not found"),
    };
    if method != parts.method {
        return problem_with_header(405, "method not allowed", Some((header::ALLOW, allow)));
    }
    if single(&parts.headers, "authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_none_or(|token| token.is_empty() || token.contains(char::is_whitespace))
    {
        return problem_with_header(
            401,
            "bearer token required",
            Some((header::WWW_AUTHENTICATE, "Bearer")),
        );
    }
    let auth = match setjoin_authz::admit(
        factory.app_pool(),
        keys,
        issuer,
        &parts.headers,
        method.as_str(),
        path,
        Scope::Member,
    )
    .await
    {
        Ok(auth) => auth,
        Err(setjoin_authz::Refusal::Unavailable) => {
            return problem(503, "authentication unavailable")
        }
        Err(_) => {
            return problem_with_header(
                401,
                "invalid bearer token",
                Some((header::WWW_AUTHENTICATE, "Bearer")),
            )
        }
    };
    let actor = auth.context();
    if !actor.signed_admin() || actor.actor_id().is_some() || actor.signed_domain_scope().is_some()
    {
        return problem(403, "forbidden");
    }
    let Ok(principal) = factory.mint_admin_from_authorized(&auth, "127.0.0.1").await else {
        return problem(403, "forbidden");
    };
    let Ok(admin) = principal.require_global_permission(&SYSTEM_UPGRADE) else {
        return problem(403, "forbidden");
    };
    if !principal.is_unconfined() {
        return problem(403, "forbidden");
    }
    if method == Method::POST {
        let Some(reason) = single(&parts.headers, "x-audit-reason") else {
            return problem(400, "audit reason required");
        };
        let Ok(data) = Limited::new(body, 64 * 1024).collect().await else {
            return problem(400, "invalid JSON body");
        };
        return record(factory, &admin, path, reason, &data.to_bytes()).await;
    }
    let actor = admin.actor().get();
    let rows = if let Some(id) = path.strip_prefix("/operator/backup/recovery-sets/") {
        if !canonical(id) {
            return problem(400, "invalid recovery set id");
        }
        factory
            .run_admin_read_contract(&admin, &sql::BACKUP_RECOVERY_SET_READ, &[&actor, &id])
            .await
    } else {
        factory
            .run_admin_read_contract(&admin, &sql::BACKUP_RECOVERY_CONTEXT_READ, &[&actor])
            .await
    };
    match rows.and_then(|rows| result(&rows)) {
        Ok(Some(mut value)) => {
            if path == "/operator/backup/context" {
                value["sourceReleaseId"] = Value::from(BUILD_VERSION);
            }
            json_response(200, &value)
        }
        Ok(None) if path != "/operator/backup/context" => problem(404, "recovery set not found"),
        Ok(None) => problem(500, "missing backup context"),
        Err(e) => refusal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_one_credential_and_matching_audit_reason() {
        for name in ["authorization", "x-audit-reason"] {
            let mut headers = HeaderMap::new();
            assert_eq!(single(&headers, name), None);
            headers.append(name, "Bearer test".parse().unwrap());
            assert_eq!(single(&headers, name), Some("Bearer test"));
            headers.append(name, "Bearer test".parse().unwrap());
            assert_eq!(single(&headers, name), None);
        }
        for count in [7, 8, 1024, 1025] {
            let text = "x".repeat(count);
            assert_eq!(reason_matches(&text, &text), matches!(count, 8 | 1024));
        }
        assert!(!reason_matches("register backup", "register proof"));
        for text in [
            " unsafe whitespace",
            "trailing ",
            "line\nbreak",
            "control\u{7f}",
        ] {
            assert!(!reason_matches(text, text));
        }
    }

    #[test]
    fn evidence_requires_canonical_ids_and_strict_objects() {
        assert!(canonical("aaaaaaaa-0000-4000-8000-000000000001"));
        assert!(!canonical("AAAAAAAA-0000-4000-8000-000000000001"));
        assert!(!canonical("00000000-0000-0000-0000-000000000000"));
        assert!(timestamp("2027-01-01T00:00:00.123456789Z"));
        assert!(!timestamp("2027-01-01"));
        let proof = r#"{"proofId":"a","recoverySetId":"b","targetId":"c","checks":{},"provedAt":"d","reason":"test proof"}"#;
        assert!(parse_json::<Object<RestoreProof>>(proof.as_bytes()).is_ok());
        for extra in [r#""actor":5,"#, r#""reason":"duplicate","#] {
            let body = proof.replacen('{', &format!("{{{extra}"), 1);
            assert!(parse_json::<Object<RestoreProof>>(body.as_bytes()).is_err());
        }
    }
}
