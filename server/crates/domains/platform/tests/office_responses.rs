//! Shared Office and curated-app response contract.
use http_body_util::BodyExt;
use setjoin_contracts::ids::OperationId;
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use setjoin_platform::http::office_response::{command_result, reducer_problem};

fn failure(code: &str) -> StatementFailure {
    StatementFailure {
        sqlstate: Some(code.to_owned()),
        message: "private database detail".into(),
        hint: None,
    }
}

#[tokio::test]
async fn an_uncertain_office_commit_keeps_the_legacy_detail_and_lookup_id() {
    let unknown: CommandOutcome<(), _> = CommandOutcome::Unknown {
        operation: OperationId([0xab; 16]),
    };
    let reply = command_result(unknown, "/api/admin/apps/key", "https", "req").unwrap_err();
    assert_eq!(reply.status(), 503);
    assert_eq!(reply.headers()["content-type"], "application/problem+json");
    assert_eq!(reply.headers()["x-request-id"], "req");
    assert_eq!(reply.headers()["x-operation-id"], "ab".repeat(16));
    assert!(!reply.headers().contains_key("content-language"));
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes, "{\"type\":\"about:blank\",\"title\":\"Service Unavailable\",\"status\":503,\"detail\":\"commit outcome unknown\",\"instance\":\"\"}\n");
}

#[tokio::test]
async fn rolled_back_office_commands_keep_the_admin_and_session_error_vocabulary() {
    for (path, instance, slug) in [
        ("/api/admin/apps/A%26B", "/admin/apps/A&B", "state-mismatch"),
        ("/api/office/files/42", "/office/files/42", "session-stale"),
    ] {
        for reason in [
            Rejection::Body(failure("BZ324")),
            Rejection::Statement(failure("BZ324")),
        ] {
            let out: CommandOutcome<(), _> = CommandOutcome::RolledBack(reason);
            let reply = command_result(out, path, "https", "req").unwrap_err();
            assert_eq!(reply.status(), 409);
            assert_eq!(reply.headers()["content-language"], "en");
            assert!(!reply.headers().contains_key("x-operation-id"));
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes,format!("{{\"type\":\"https://setjoin.com/problems/office/{slug}\",\"title\":\"Conflict\",\"status\":409,\"detail\":\"stateMismatch\",\"instance\":\"{instance}\",\"code\":\"BZ324\"}}\n"));
        }
    }
}

#[tokio::test]
async fn office_projection_does_not_leak_unknown_failures_or_assign_drive_errors_office_codes() {
    for (code, status, detail) in [
        ("BZ148", 507, "overQuota"),
        ("XX000", 500, "request failed"),
    ] {
        let reply = reducer_problem(&failure(code), "/api/admin/apps", true, "https", "req");
        assert_eq!(reply.status(), status);
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["detail"], detail);
        assert_eq!(value["type"], "about:blank");
        assert!(value.get("code").is_none());
        assert!(!value.to_string().contains("private database detail"));
    }
    let out = CommandOutcome::Committed("result");
    assert_eq!(
        command_result(out, "/api/admin/apps", "https", "req").unwrap(),
        "result"
    );
}
