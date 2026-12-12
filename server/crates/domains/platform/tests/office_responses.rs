//! Shared Office and curated-app response contract.
use http_body_util::BodyExt;
use hyper::Response;
use serde_json::{json, Value};
use setjoin_contracts::ids::OperationId;
use setjoin_edge_contract::ProblemDetails;
use setjoin_http_wire::response::Body;
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use setjoin_platform::http::office_response::{command_result, reducer_problem};

fn failure(code: &str) -> StatementFailure {
    StatementFailure {
        sqlstate: Some(code.to_owned()),
        message: "private database detail".into(),
        hint: None,
    }
}

async fn assert_problem(reply: Response<Body>, expected: Value) {
    assert_eq!(reply.headers()["content-type"], "application/problem+json");
    assert_eq!(reply.headers()["cache-control"], "no-store");
    assert_eq!(reply.headers()["x-request-id"], "req");
    let status = reply.status();
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    assert!(bytes.ends_with(b"}\n"));
    let problem: ProblemDetails = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(problem.status, i32::from(status.as_u16()));
    // The Edge DTO permits extensions. Check the complete object for extra fields.
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
}

#[tokio::test]
async fn an_uncertain_office_commit_keeps_the_legacy_detail_and_lookup_id() {
    let unknown: CommandOutcome<(), _> = CommandOutcome::Unknown {
        operation: OperationId([0xab; 16]),
    };
    let reply = command_result(unknown, "/api/admin/apps/key", "https", "req").unwrap_err();
    assert_eq!(reply.status(), 503);
    assert_eq!(reply.headers()["x-operation-id"], "ab".repeat(16));
    assert!(!reply.headers().contains_key("content-language"));
    assert_problem(
        *reply,
        json!({
            "type": "about:blank", "title": "Service Unavailable", "status": 503,
            "detail": "commit outcome unknown", "instance": "",
        }),
    )
    .await;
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
            assert_problem(
                *reply,
                json!({
                    "type": format!("https://setjoin.com/problems/office/{slug}"),
                    "title": "Conflict", "status": 409, "detail": "stateMismatch",
                    "instance": instance, "code": "BZ324",
                }),
            )
            .await;
        }
    }
}

#[tokio::test]
async fn office_projection_does_not_leak_unknown_failures_or_assign_drive_errors_office_codes() {
    for (code, status, title, detail) in [
        ("BZ148", 507, "Insufficient Storage", "overQuota"),
        ("XX000", 500, "Internal Server Error", "request failed"),
    ] {
        let reply = reducer_problem(&failure(code), "/api/admin/apps", true, "https", "req");
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()["content-language"], "en");
        assert!(!reply.headers().contains_key("x-operation-id"));
        assert_problem(
            reply,
            json!({
                "type": "about:blank", "title": title, "status": status,
                "detail": detail, "instance": "/admin/apps",
            }),
        )
        .await;
    }
    let out = CommandOutcome::Committed("result");
    assert_eq!(
        command_result(out, "/api/admin/apps", "https", "req").unwrap(),
        "result"
    );
}
