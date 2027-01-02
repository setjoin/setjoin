//! Isolate protected Drive versions and EWS fences. The lane wrapper
//! creates it before the test executable starts and drops it after exit, even
//! when fixture setup fails or the test panics. Never clone the busy parent.

use crate::common::BoxError;
use setjoin_conformance::{
    db_gate::{self, DbGate},
    harness::Db,
};
use std::{env, path::Path, process::Command};
use url::Url;

pub(super) fn ledger(line: &str) -> Result<(), BoxError> {
    use std::io::Write;
    if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
        writeln!(
            std::fs::OpenOptions::new().append(true).open(path)?,
            "{line}"
        )?;
    }
    Ok(())
}

pub(super) enum Execution {
    Here(Db),
    Reaped,
}

// The wrapper interpolates these identifiers in CREATE DATABASE and sed.
// Use the disposable families from scripts/load-test-schema.sh.
fn disposable(name: &str) -> bool {
    name.len() <= 63
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && (matches!(name, "mailserver_test" | "setjoin_post_upgrade_smoke")
            || name.starts_with("mailserver_determinism_")
            || name.ends_with("_e2e")
            || name.contains("_e2e_"))
}

fn fresh(name: &str, prefix: &str) -> bool {
    disposable(name)
        && prefix.contains("_e2e_")
        && name.strip_prefix(prefix).is_some_and(|suffix| {
            suffix.len() == 24
                && suffix
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

fn owner_url(db: &Db) -> Result<Url, BoxError> {
    let owner = Url::parse(&db.dsn)?;
    let name = owner
        .path()
        .strip_prefix('/')
        .filter(|name| disposable(name))
        .ok_or("expected a disposable test database")?;
    for (dsn, role) in [
        (db.dsn.as_str(), None),
        (db.direct.as_str(), None),
        (
            db.app.as_deref().ok_or("DB_APP_DSN required")?,
            Some("setjoin_app"),
        ),
        (
            db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
            Some("setjoin_worker"),
        ),
    ] {
        let uri = Url::parse(dsn)?;
        let config = dsn.parse::<tokio_postgres::Config>()?;
        if !matches!(uri.scheme(), "postgres" | "postgresql")
            || uri.host_str().is_none()
            || uri.host_str() != owner.host_str()
            || uri.port() != owner.port()
            || uri.path() != owner.path()
            || config.get_dbname() != Some(name)
            || uri.fragment().is_some()
            || uri.query_pairs().any(|(key, _)| {
                matches!(
                    key.as_ref(),
                    "dbname" | "host" | "hostaddr" | "port" | "user"
                )
            })
            || role.is_some_and(|user| config.get_user() != Some(user))
        {
            return Err("expected matching test URLs and separate app and worker roles".into());
        }
    }
    Ok(owner)
}

pub(super) fn dispatch() -> Result<Execution, BoxError> {
    let DbGate::Run {
        dsn,
        direct,
        app,
        worker,
    } = db_gate::resolve(|key| env::var(key).ok())
    else {
        return Err("test database required".into());
    };
    let db = Db {
        dsn,
        direct,
        app,
        worker,
    };
    let mut admin = owner_url(&db)?;
    let name = admin.path()[1..].to_owned();
    let template = env::var("LANE_TEMPLATE_DB")
        .map_err(|_| "set LANE_TEMPLATE_DB to an idle test template")?;
    let prefix = env::var("LANE_DB_PREFIX").unwrap_or_else(|_| "gofree_e2e_lane_".into());
    if !disposable(&template)
        || !disposable(&prefix)
        || !prefix.contains("_e2e_")
        || prefix.len() > 63 - 24
    {
        return Err("expected a disposable template and safe lane prefix".into());
    }
    let thread = std::thread::current();
    let test = thread.name().ok_or("missing exact test name")?;
    let (case, child_key) = match test {
        "migration::job_delete_fenced" => ("migration-http", "SETJOIN_EWS_CLONE_CASE"),
        name if name.starts_with("drive_b_recorded::") => {
            ("drive3-http", "SETJOIN_DRIVE_B_CLONE_CASE")
        }
        name if name.starts_with("drive_core_dispatch::") => {
            ("drive2-executable", "SETJOIN_DRIVE_CORE_CLONE_CASE")
        }
        _ => return Err("unexpected clone test name".into()),
    };
    // Reuse a fresh nextest clone. Leave pooled slots untouched and give them
    // the same fresh inner clone as serial libtest.
    let child = env::var_os(child_key);
    if child.is_some() || (env::var_os("NEXTEST_RUN_ID").is_some() && fresh(&name, &prefix)) {
        let base = env::var("LANE_BASE_DB")?;
        if !fresh(&name, &prefix)
            || !disposable(&base)
            || name == base
            || name == template
            || name != env::var("LANE_TEST_DB")?
            || name != env::var("PGDATABASE")?
            || child.is_some_and(|case| case != test)
        {
            return Err("test did not receive its fresh database".into());
        }
        ledger(&format!("Assigned {case} clone {name}"))?;
        let db = Db::for_case(case).ok_or("test database required")?;
        return Ok(Execution::Here(db));
    }

    admin.set_path("/postgres");
    let wrapper =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../scripts/nextest-db-wrapper.sh");
    let mut command = Command::new("bash");
    // Keep nextest pool and coverage controls in the parent. The outer coverage
    // wrapper collects both processes via LLVM_PROFILE_FILE.
    command
        .env_clear()
        .envs(setjoin_conformance::coverage_env());
    for key in [
        "PATH",
        "LD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "TZ",
        "PGTZ",
        "TMPDIR",
        "GOFREE_RESOURCE_PREFIX",
        "GOFREE_RESOURCE_LEDGER",
        "LANE_LEAK_LOG",
    ] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    ledger(&format!("Plan {case} clone {prefix}<24 hex> for {test}"))?;
    let output = command
        .arg(wrapper)
        .arg(env::current_exe()?)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(child_key, test)
        .env("LANE_ADMIN_DSN", admin.as_str())
        .env("LANE_BASE_DB", name)
        .env("LANE_TEMPLATE_DB", template)
        .env("LANE_DB_PREFIX", prefix)
        .env("REQUIRE_DB", "1")
        .env("TEST_DB_DSN", &db.dsn)
        .env("DB_DSN", &db.dsn)
        .env("DB_DIRECT_DSN", &db.direct)
        .env("DB_APP_DSN", db.app_dsn())
        .env("DB_WORKER_DSN", db.worker_dsn())
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success()
        || !stdout.contains("test result: ok. 1 passed;")
        || stderr.contains("LANE-DB-LEAK:")
        || stderr.contains("-SKIP")
    {
        return Err(format!("{test} failed ({})\n{stdout}\n{stderr}", output.status).into());
    }
    ledger(&format!("Wrapper reaped {case} clone for {test}"))?;
    Ok(Execution::Reaped)
}

#[test]
fn requires_fresh_wrapper_clone() {
    let prefix = "drive_e2e_lane_";
    assert!(fresh("drive_e2e_lane_0123456789abcdef01234567", prefix));
    for name in [
        "postgres",
        "mailserver_test",
        "drive_e2e_lane_base",
        "drive_e2e_lane_slot_1",
        "drive_e2e_lane_0123456789abcdef0123456",
        "another_e2e_lane_0123456789abcdef01234567",
        "drive_e2e_lane_0123456789abcdef0123456g",
    ] {
        assert!(!fresh(name, prefix));
    }
    assert!(!disposable("bad_e2e_\""));
    assert!(!disposable(&format!("bad_e2e_{}", "x".repeat(56))));
}

#[test]
fn rejects_split_or_substituted_pools() {
    let owner = "postgres://owner@localhost/mailserver_test?sslmode=disable";
    let mut db = Db {
        dsn: owner.into(),
        direct: owner.into(),
        app: Some("postgres://setjoin_app@localhost/mailserver_test".into()),
        worker: Some("postgres://setjoin_worker@localhost/mailserver_test".into()),
    };
    assert!(owner_url(&db).is_ok());
    db.direct = "postgres://owner@localhost/another_e2e_parent".into();
    assert!(owner_url(&db).is_err());
    db.direct = owner.into();
    db.worker = db.app.clone();
    assert!(owner_url(&db).is_err());
    db.worker = None;
    assert!(owner_url(&db).is_err());
}
