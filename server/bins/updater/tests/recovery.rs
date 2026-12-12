use std::process::Command;

#[test]
fn recovery_status_and_evidence_cover_unified_units() {
    let output = Command::new("python3")
        .arg(format!("{}/tests/recovery.py", env!("CARGO_MANIFEST_DIR")))
        .arg(env!("CARGO_BIN_EXE_setjoin-updater"))
        .output()
        .expect("Python recovery oracle");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn recovery_authorization_and_forced_previous_unified_release() {
    let output = Command::new("python3")
        .env("REL3_RECOVERY_CASE", "activation")
        .arg(format!("{}/tests/recovery.py", env!("CARGO_MANIFEST_DIR")))
        .arg(env!("CARGO_BIN_EXE_setjoin-updater"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn recovery_usage_and_invalid_reason_exit_codes() {
    let output = Command::new("python3")
        .env("REL3_RECOVERY_CASE", "arguments")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/recovery.py"))
        .arg(env!("CARGO_BIN_EXE_setjoin-updater"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn recovery_evidence_reports_unavailable_units() {
    let output = Command::new("python3")
        .env("REL3_RECOVERY_CASE", "unavailable-units")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/recovery.py"))
        .arg(env!("CARGO_BIN_EXE_setjoin-updater"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn recovery_rejects_a_stale_or_replaced_service_process() {
    for case in ["stale-pid", "changed-pid"] {
        let output = Command::new("python3")
            .env("REL3_RECOVERY_CASE", case)
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/recovery.py"))
            .arg(env!("CARGO_BIN_EXE_setjoin-updater"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}: {}",
            case,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
