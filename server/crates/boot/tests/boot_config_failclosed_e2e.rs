#![forbid(unsafe_code)]

use setjoin_boot::{run_for_subsystems, HostConfig, Subsystems};
use setjoin_pg::rls_preflight::DsnRoleSummary;
use std::process::Command;

const APP: &str = "postgresql://setjoin_app@db.example.org/mail";
const WORKER: &str = "postgresql://setjoin_worker@db.example.org/mail";

fn config(settings: &[(&str, &str)]) -> HostConfig {
    let environment = settings
        .iter()
        .map(|&(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    HostConfig::load(&environment).expect("parse host settings")
}

#[test]
fn required_settings_follow_the_selected_subsystems() {
    assert_eq!(config(&[]).validate().unwrap_err(), "DB_DSN is required");
    let host = config(&[("DB_DSN", APP), ("DB_WORKER_DSN", WORKER)]);
    for selection in ["http", "workers", "http,workers"] {
        assert_eq!(
            host.validate_for(Subsystems::parse(selection).unwrap())
                .unwrap_err(),
            "MINIO_ACCESS_KEY and MINIO_SECRET_KEY must be set"
        );
    }
    let auth = Subsystems::parse("auth").unwrap();
    assert_eq!(
        host.validate_for(auth).unwrap_err(),
        "JWT_SECRET must be at least 32 characters for profile standard"
    );
    let key = "x".repeat(32);
    config(&[
        ("DB_DSN", APP),
        ("DB_WORKER_DSN", WORKER),
        ("JWT_SECRET", &key),
    ])
    .validate_for(auth)
    .expect("auth alone needs no object storage");
}

#[test]
fn validation_prioritizes_missing_dsn_then_profile_regardless_of_input_order() {
    let yaml = format!("db:\n  dsn: '{APP}'\n");
    for (dsn, expected) in [
        ("", "DB_DSN is required"),
        (
            APP,
            "CRYPTO_ALGORITHM_PROFILE must be standard, smx, or hybrid",
        ),
    ] {
        let mut overrides = [
            ("DB_DSN".to_owned(), dsn.to_owned()),
            ("CRYPTO_ALGORITHM_PROFILE".to_owned(), "unknown".to_owned()),
            ("TLS_CERT".to_owned(), "server.pem".to_owned()),
        ];
        for _ in 0..2 {
            let host = HostConfig::parse_ordered(&yaml, &overrides).unwrap();
            assert_eq!(host.validate().unwrap_err(), expected);
            overrides.reverse();
        }
    }
}

#[test]
fn mixed_all_and_individual_flags_are_rejected_in_either_order() {
    for flags in ["--subsystems=all,workers", "--subsystems=http,auth,all"] {
        assert_eq!(
            Subsystems::parse(flags).unwrap_err(),
            "subsystems: 'all' cannot be combined with individual subsystem names"
        );
    }
}

#[test]
fn external_imap_requires_both_tls_settings() {
    let protocols = Subsystems::parse("--subsystems=protocols").unwrap();
    let mut settings = vec![
        ("DB_DSN", APP),
        ("DB_WORKER_DSN", WORKER),
        ("IMAP_ADDR", "192.0.2.10:143"),
        ("SMTP_SUBMISSION_ADDR", ""),
    ];
    assert_eq!(
        config(&settings).validate_for(protocols).unwrap_err(),
        "TLS_CERT and TLS_KEY are required when IMAP_ADDR listens beyond loopback; IMAP authentication must not be exposed without STARTTLS"
    );
    settings.push(("TLS_CERT", "server.pem"));
    assert_eq!(
        config(&settings).validate_for(protocols).unwrap_err(),
        "TLS_CERT and TLS_KEY must both be set or both empty"
    );
    settings.push(("TLS_KEY", "server.key"));
    config(&settings).validate_for(protocols).unwrap();
}

#[test]
fn worker_fallback_and_alternate_dsn_spelling_do_not_separate_roles() {
    for (worker, distinct) in [
        (None, false),
        (
            Some("host=worker.example.org user=setjoin_app dbname=mail"),
            false,
        ),
        (Some(WORKER), true),
    ] {
        let mut settings = vec![("DB_DSN", APP)];
        if let Some(dsn) = worker {
            settings.push(("DB_WORKER_DSN", dsn));
        }
        let host = config(&settings);
        let roles = DsnRoleSummary::from_dsns(
            Some(&host.string("db.dsn")),
            Some(&host.string("db.worker_dsn")),
            None,
        );
        assert_eq!(roles.app_role.as_deref(), Some("setjoin_app"));
        assert_eq!(
            roles.worker_role.as_deref(),
            Some(if distinct {
                "setjoin_worker"
            } else {
                "setjoin_app"
            })
        );
        assert_eq!(roles.distinct_roles, distinct);
    }
}

// Boot reads process-wide settings. Re-execute only the selected Rust test so
// parallel tests never inherit its DSNs or mutate the caller's environment.
const CHILD: &str = "SETJOIN_BOOT_REFUSAL_CHILD";

fn boot_log(test: &str, dsn: &str) -> String {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env_clear()
        .env(CHILD, "1")
        .env("DB_DSN", dsn)
        .env("DB_OWNER_DSN", dsn)
        .output()
        .expect("run isolated boot test");
    assert!(output.status.success(), "{test} failed in child process");
    String::from_utf8(output.stderr).unwrap()
}

#[tokio::test]
async fn malformed_dsn_refuses_boot_without_echoing_input() {
    const BAD: &str = "postgresql://setjoin_app@db.example.org:invalid/mail";
    if std::env::var_os(CHILD).is_some() {
        let err = run_for_subsystems(Subsystems::parse("workers").unwrap(), true)
            .await
            .unwrap_err();
        assert_eq!(err.exit_code, 1);
        assert_eq!(err.to_string(), "database pool failed");
        return;
    }
    let log = boot_log("malformed_dsn_refuses_boot_without_echoing_input", BAD);
    assert!(!log.contains("db.example.org"));
    let event: serde_json::Value = serde_json::from_str(&log).unwrap();
    assert_eq!(event["level"], "ERROR");
    assert_eq!(event["msg"], "database pool failed");
}

#[tokio::test]
async fn missing_worker_and_shared_owner_refuse_boot() {
    if std::env::var_os(CHILD).is_some() {
        // Protocols run the RLS checks without worker recovery or owner DDL.
        let err = run_for_subsystems(Subsystems::parse("protocols").unwrap(), true)
            .await
            .unwrap_err();
        assert_eq!(err.exit_code, 1);
        assert_eq!(
            err.message,
            "native-RLS boot check FAILED — refusing to start"
        );
        return;
    }
    let Some(dsn) = std::env::var("TEST_DB_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        assert!(
            !matches!(std::env::var("REQUIRE_DB").as_deref(), Ok("1" | "true")),
            "TEST_DB_DSN is required for the boot role check"
        );
        std::io::Write::write_all(
            &mut std::io::stderr(),
            b"CONFORMANCE-SKIP (reason=no-db case=boot_config_failclosed_e2e) missing TEST_DB_DSN\n",
        )
        .unwrap();
        return;
    };
    let log = boot_log("missing_worker_and_shared_owner_refuse_boot", &dsn);
    for key in ["DB_WORKER_DSN", "DB_OWNER_DSN"] {
        let prefix = format!("native-RLS boot check: DB_DSN and {key} share role ");
        assert!(
            log.lines().any(|line| {
                serde_json::from_str::<serde_json::Value>(line).is_ok_and(|event| {
                    event["level"] == "ERROR"
                        && event["msg"]
                            .as_str()
                            .is_some_and(|msg| msg.starts_with(&prefix))
                })
            }),
            "missing role collision diagnostic for {key}"
        );
    }
}
