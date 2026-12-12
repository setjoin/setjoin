//! The operator CLI is tested as a subprocess with synthetic accounts and peers.
fn run(group: &str) {
    let status = std::process::Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/process.py"))
        .arg(group)
        .arg(env!("CARGO_BIN_EXE_mailctl"))
        .status()
        .expect("Python 3 is required to drive the CLI");
    assert!(status.success(), "mailctl {group} failed");
}

#[test]
fn commands_and_loopback_requests() {
    run("commands");
}

#[test]
fn isolated_accounts_and_terminal() {
    run("accounts");
}

#[test]
fn rejects_changed_requests_outputs_status_and_file_modes() {
    run("self-test");
}

#[test]
fn strict_json_responses_and_requests() {
    run("wire");
}
