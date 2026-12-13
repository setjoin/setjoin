#[test]
fn application_recovery_export_and_verified_registration() {
    let status = std::process::Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/recovery.py"))
        .arg(env!("CARGO_BIN_EXE_mailctl"))
        .status()
        .expect("recovery checks requires Python and PostgreSQL tools");
    assert!(
        status.success(),
        "application recovery process tests failed"
    );
}
