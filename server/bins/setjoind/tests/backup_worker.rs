/// The backup tests restore the assigned database, so libtest must run them in turn.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn ensure_exclusive_lock() {
    if let Some(direct) = ["DB_DIRECT_DSN", "TEST_DB_DSN", "DB_DSN"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
    {
        setjoin_conformance::harness::ensure_exclusive_db_ownership(&direct)
            .expect("acquire exclusive test DB lock");
    }
}

fn run_backup(with_recovery: bool) {
    let _serial = serial();
    ensure_exclusive_lock();
    let mut command = std::process::Command::new("python3");
    command
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../mailctl/tests/backup_worker.py"
        ))
        .arg(env!("CARGO_BIN_EXE_setjoind"));
    if with_recovery {
        command.arg("--with-mail-recovery");
    }
    let status = command
        .status()
        .expect("backup worker tests require Python, PostgreSQL tools and OpenSSL");
    assert!(status.success(), "backup worker checks failed");
}

#[test]
fn backup_worker_publication_retention_and_replication() {
    run_backup(false);
}

#[test]
fn backup_effects_require_db_dsn() {
    let _serial = serial();
    use std::os::unix::fs::PermissionsExt;
    let key = std::env::temp_dir().join(format!("gofree-mctl4-worker-key-{}", std::process::id()));
    std::fs::write(&key, "00".repeat(32)).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_setjoind"))
        .arg("--subsystems=workers")
        .env_clear()
        .envs(std::env::vars_os().filter(|(key, _)| key == "LLVM_PROFILE_FILE"))
        .env("GATEWAY_LISTEN", "127.0.0.1:0")
        .env("BACKUP_SIGNING_KEY_FILE", &key)
        .env("BACKUP_PROVIDER", "s3")
        .env("BACKUP_BUCKET", "fixture")
        .output()
        .unwrap();
    std::fs::remove_file(key).unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("DB_DSN is required for backup-engine")
    );
}

#[test]
fn backup_commits_while_recovery_cleanup_is_enabled() {
    run_backup(true);
}
