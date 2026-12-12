/// Serialize the preflight and the complete round trip under libtest.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn backup_preflight_checks_restore_capacity_and_roundtrip_database_isolation() {
    let _serial = serial();
    let status = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/backup_preflight.py"
        ))
        .status()
        .expect("backup preflight requires Python");
    assert!(status.success(), "backup preflight checks failed");
}

#[test]
fn backup_restore_round_trips_and_authentication() {
    let _serial = serial();
    let status = std::process::Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/backup.py"))
        .arg(env!("CARGO_BIN_EXE_mailctl"))
        .status()
        .expect("backup process test requires Python and PostgreSQL tools");
    assert!(status.success(), "backup process checks failed");
}
