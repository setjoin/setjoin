//! Byte-exact clamd and CAPE requests. Each explicit path includes health,
//! failure mode, submission, polling and message placement as applicable.
use super::{
    mail::{group, run, Policy, ACCEPT},
    *,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cape {
    Disabled,
    Health,
    Submitted,
    Polled,
}
fn request(method: &str, path: &str) -> Value {
    json!({"kind":"cape","method":method,"path":path,"authorization":"Token smtp6-cape-key"})
}

pub(super) fn start(case: &Value, policy: Policy) -> Vec<Value> {
    let mut calls = vec![];
    if case["pipeline"]["clam_reply"]
        .as_str()
        .is_some_and(|s| !s.is_empty() && s != "unavailable")
    {
        calls.push(json!({"kind":"clamav","command":"nPING\n"}));
    }
    if policy.cape != Cape::Disabled {
        calls.push(request("GET", "/apiv2/tasks/status/health/"));
    }
    calls
}

pub(super) fn observe(calls: &mut Vec<Value>, policy: Policy, raw: &[u8]) {
    for _ in 0..policy.scans {
        calls.push(json!({"kind":"clamav","command":"nINSTREAM\n","length":raw.len(),"data":raw}));
    }
    if matches!(policy.cape, Cape::Submitted | Cape::Polled) {
        let mut post = request("POST", "/apiv2/tasks/create/file/");
        post["filename"] = json!("attachment.bin");
        post["length"] = json!(raw.len());
        post["data"] = json!(raw);
        calls.push(post);
        if policy.cape == Cape::Polled {
            calls.push(request("GET", "/apiv2/tasks/view/42"));
        }
    }
}

pub(super) const SCAN: Policy = Policy { scans: 1, ..ACCEPT };
pub(super) const TEMP: Reply = Code(451, "4.3.0 Temporary failure, please try again later");
pub(super) const DETECTED: Policy = Policy {
    quarantine: Some("Eicar.Test"),
    ..SCAN
};
const UNAVAILABLE: Policy = Policy {
    quarantine: Some("ClamAV:unavailable"),
    ..SCAN
};
#[tokio::test]
async fn clamd_result_connection_reuse_and_quarantine_rollback() {
    group(
        include_str!("../../../oracle/security-av-requests.json"),
        &[
            ("av-clean", SCAN),
            ("av-detected", DETECTED),
            ("av-error", UNAVAILABLE),
            ("av-unexpected", UNAVAILABLE),
            (
                "av-eof",
                Policy {
                    scans: 2,
                    ..UNAVAILABLE
                },
            ),
            (
                "av-unavailable",
                Policy {
                    scans: 0,
                    ..UNAVAILABLE
                },
            ),
            ("av-nil-client", ACCEPT),
            ("av-toggle-disabled", ACCEPT),
            ("av-health-error-still-scans", SCAN),
            ("av-closed-cache-next-message-reconnects", SCAN),
            (
                "av-quarantine-failure-rolls-back",
                Policy {
                    status: TEMP,
                    ..SCAN
                },
            ),
        ],
        true,
    )
    .await;
}

const SANDBOX: &str = include_str!("../../../oracle/security-sandbox-requests.json");
pub(super) const POLL: Policy = Policy {
    cape: Cape::Polled,
    ..SCAN
};
const SUBMIT: Policy = Policy {
    cape: Cape::Submitted,
    ..SCAN
};
const CLOSED: Policy = Policy {
    quarantine: Some("Sandbox:"),
    ..SUBMIT
};
#[tokio::test]
async fn sandbox_domain_disposition_and_failure_mode() {
    const HEALTH: Policy = Policy {
        cape: Cape::Health,
        ..SCAN
    };
    group(
        SANDBOX,
        &[
            ("sandbox-clean", POLL),
            (
                "sandbox-malicious-quarantines",
                Policy {
                    quarantine: Some("Sandbox:CAPE.Test"),
                    ..POLL
                },
            ),
            (
                "sandbox-suspicious-quarantines",
                Policy {
                    quarantine: Some("Sandbox:Suspicious:CAPE.Test"),
                    ..POLL
                },
            ),
            (
                "sandbox-reject-tempfails",
                Policy {
                    status: Code(550, "5.7.1 Message rejected by malware sandbox policy"),
                    uploaded: false,
                    ..POLL
                },
            ),
            ("sandbox-domain-disabled", HEALTH),
            ("sandbox-no-risk-types", HEALTH),
            ("sandbox-submit-fails-open", SUBMIT),
            ("sandbox-submit-fails-closed", CLOSED),
            ("sandbox-view-status-ignored", POLL),
            ("sandbox-invalid-json-open", POLL),
            ("sandbox-zero-id-closed", CLOSED),
            ("sandbox-timeout-closed", CLOSED),
            (
                "sandbox-clam-outage-closes-gate",
                Policy {
                    cape: Cape::Health,
                    ..UNAVAILABLE
                },
            ),
            (
                "sandbox-runs-with-av-toggle-off",
                Policy {
                    scans: 0,
                    quarantine: Some("Sandbox:CAPE.Test"),
                    ..POLL
                },
            ),
        ],
        true,
    )
    .await;
}
fn strict_case() -> Value {
    let cases: Vec<Value> = serde_json::from_str(SANDBOX).unwrap();
    let mut case = cases
        .into_iter()
        .find(|c| c["name"] == "sandbox-clean")
        .unwrap();
    case["pipeline"]["cape_fail_mode"] = json!("closed");
    case
}

#[tokio::test]
async fn malformed_submission_does_not_start_polling() {
    for body in [
        r#"{"TASK_ID":42}"#,
        r#"{"task_id":1,"task_id":42}"#,
        r#"[42]"#,
        r#"{"task_id":null}"#,
    ] {
        let mut case = strict_case();
        case["pipeline"]["submit_response"] = json!(body);
        run(&case, CLOSED, true).await;
    }
}

#[tokio::test]
async fn malformed_report_does_not_clear_the_message() {
    for body in [
        r#"{"task":{"id":42,"status":"reported"},"info":{"SCORE":0}}"#,
        r#"{"task":{"id":42,"status":"completed"},"info":{"score":9,"score":0}}"#,
        r#"{"task":{"id":42,"status":"reported"},"info":[0,[]]}"#,
        r#"{"task":{"id":77,"status":"reported"},"info":{"score":0}}"#,
    ] {
        let mut case = strict_case();
        case["pipeline"]["view_response"] = json!(body);
        run(
            &case,
            Policy {
                cape: Cape::Polled,
                ..CLOSED
            },
            true,
        )
        .await;
    }
}

#[tokio::test]
async fn scanner_peers_receive_the_opaque_body_without_decoding() {
    let mut case = strict_case();
    let header = case["steps"][3]["send"]
        .as_str()
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
        .0;
    case["steps"][3] = json!({
        "send":format!("{}\r\n\r\n",header.replace("application/pdf","APPLICATION/PDF")),
        "send_base64":STANDARD.encode(b"\xff\x00data\r\n.\r\n"),
    });
    run(&case, POLL, true).await;
}
