#![forbid(unsafe_code)]

use setjoin_boot::{run, run_for_subsystems, HostConfig, Subsystems};
use std::process::Command;

const APP: &str = "postgresql://setjoin_app@db.example.org/mail";
const DIRECT: &str = "postgresql://listener@db.example.org/mail";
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
    let host = config(&[
        ("DB_DSN", APP),
        ("DB_DIRECT_DSN", DIRECT),
        ("DB_WORKER_DSN", WORKER),
    ]);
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
        ("DB_DIRECT_DSN", DIRECT),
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
        ("DB_DIRECT_DSN", DIRECT),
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
fn legacy_edge_validation_does_not_require_stage_b_dsns() {
    let host = config(&[
        ("DB_DSN", APP),
        ("CRYPTO_ALGORITHM_PROFILE", "smx"),
        ("MINIO_ACCESS_KEY", "access"),
        ("MINIO_SECRET_KEY", "secret"),
    ]);
    host.validate_for(Subsystems::parse("http,workers").unwrap())
        .unwrap();
    assert!(host.validate_credentials(true).is_err());
    assert_eq!(
        host.validate_runtime_dsns(),
        Err("DB_DIRECT_DSN is required")
    );
}

#[test]
fn host_settings_never_infer_credentials_or_accept_owner_overrides() {
    assert_eq!(
        config(&[("DB_DSN", " \t ")]).validate_credentials(false),
        Err("DB_DSN is required".into())
    );
    let host = config(&[("DB_DSN", APP)]);
    for key in ["db.direct_dsn", "db.worker_dsn", "db.owner_dsn"] {
        assert_eq!(host.string(key), "");
    }
    assert_eq!(
        host.validate_runtime_dsns().unwrap_err(),
        "DB_DIRECT_DSN is required"
    );
    let yaml = format!("db:\n  dsn: '{APP}'\n  direct_dsn: '{DIRECT}'\n  worker_dsn: '{WORKER}'\n");
    let host = HostConfig::parse_ordered(&yaml, &[]).unwrap();
    assert!(host.validate_runtime_dsns().is_ok());
    for (key, value) in [
        ("DB_OWNER_DSN", ""),
        ("DB_OWNER_DSN", "user=operator"),
        ("DB_DIRECT_DSN", APP),
        (
            "DB_WORKER_DSN",
            "host=worker.example.org user=setjoin_app dbname=mail",
        ),
        ("DB_WORKER_DSN", ""),
    ] {
        let settings = HostConfig::parse_ordered(&yaml, &[(key.into(), value.into())]).unwrap();
        assert!(settings.validate_runtime_dsns().is_err());
    }
    for value in ["null", "{}", "{user: operator}"] {
        let owner =
            HostConfig::parse_ordered(&format!("{yaml}  owner_dsn: {value}\n"), &[]).unwrap();
        assert_eq!(
            owner.validate_runtime_dsns(),
            Err("DB_OWNER_DSN must be absent from runtime units")
        );
    }
    let owner_only = config(&[("DB_OWNER_DSN", ""), ("DB_DSN", "")]);
    assert_eq!(
        owner_only.validate_runtime_dsns(),
        Err("DB_OWNER_DSN must be absent from runtime units")
    );
}

#[test]
fn malformed_yaml_cannot_disable_worm_or_drop_a_scoped_secret() {
    for (yaml, error) in [
        ("worm:\n  mode: [compliance]", "WORM_MODE must be a string"),
        (
            "worm:\n  mode: {policy: compliance}",
            "WORM_MODE must be a string",
        ),
        (
            "worm:\n  mode: compliance\n  retention_days: {days: 3650}",
            "WORM_RETENTION_DAYS must be a scalar",
        ),
        (
            "worm:\n  mode: compliance\n  retention_days: null",
            "WORM_RETENTION_DAYS must be a scalar",
        ),
        (
            "approval:\n  link_secret: {}",
            "scoped secret must be a string",
        ),
    ] {
        assert_eq!(
            HostConfig::parse_ordered(yaml, &[]).err().as_deref(),
            Some(error)
        );
    }
    let host = HostConfig::parse_ordered(
        "worm:\n  mode: {}\n  retention_days: {}\napproval:\n  link_secret: {}",
        &[
            ("WORM_MODE".into(), "governance".into()),
            ("WORM_RETENTION_DAYS".into(), "3650".into()),
            ("APPROVAL_LINK_SECRET".into(), "ab".repeat(32)),
        ],
    )
    .unwrap();
    assert_eq!(host.string("worm.mode"), "governance");
    assert_eq!(host.string("worm.retention_days"), "3650");
    assert!(host.boolean("worm.legal_hold_enabled"));
    assert_eq!(*host.approval_link_root().unwrap().unwrap(), [0xab; 32]);
}

#[test]
fn approval_links_reject_current_and_previous_token_keys() {
    let http = Subsystems::parse("http").unwrap();
    let root = "6b".repeat(32);
    for name in [
        "JWT_SECRET",
        "JWT_MAIL_ATTACHMENT_SECRET",
        "JWT_MAIL_ATTACHMENT_PREVIOUS_SECRET",
        "JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET",
        "MAIL_ATTACHMENT_TOKEN_SECRET",
        "MAIL_ATTACHMENT_TOKEN_PREVIOUS_SECRET",
        "DRIVE_NATIVE_TOKEN_SECRET",
    ] {
        for (key, reused) in [
            ("k".repeat(32), true),
            (root.clone(), true),
            (root.to_ascii_uppercase(), true),
            ("x".repeat(32), false),
        ] {
            let host = config(&[
                ("DB_DSN", APP),
                ("MINIO_ACCESS_KEY", "access"),
                ("MINIO_SECRET_KEY", "secret"),
                ("JWT_LINK_PROTECT_TOKEN_VERSION", "2"),
                ("APPROVAL_LINK_SECRET", &root),
                (name, &key),
            ]);
            if reused {
                let error = host.validate_for(http).unwrap_err();
                assert!(error.starts_with("APPROVAL_LINK_SECRET"), "{name}");
                assert!(!error.contains(&key));
            } else {
                host.validate_for(http).unwrap();
            }
        }
    }
}

#[test]
fn malformed_yaml_policies_cannot_silently_select_defaults() {
    let http = Subsystems::parse("http").unwrap();
    let key = "x".repeat(32);
    let env = [
        ("DB_DSN".into(), APP.into()),
        ("MINIO_ACCESS_KEY".into(), "access".into()),
        ("MINIO_SECRET_KEY".into(), "secret".into()),
    ];
    for (section, field, valid) in [
        ("crypto", "algorithm_profile", "standard"),
        ("db", "encryption_key", key.as_str()),
        ("audit", "hmac_key", key.as_str()),
        ("jwt", "mail_attachment_secret", key.as_str()),
        ("jwt", "mail_attachment_previous_secret", key.as_str()),
        ("jwt", "link_protect_token_previous_secret", key.as_str()),
        ("jwt", "link_protect_token_version", "2"),
        ("s3", "endpoint", "storage.example.org"),
        ("s3", "bucket", "archive"),
        ("s3", "secure", "true"),
        ("sandbox", "fail_mode", "closed"),
        ("smime", "encrypt_algorithm", "aes-256-gcm"),
    ] {
        let name = format!("{section}_{field}").to_ascii_uppercase();
        let mut overrides = env.to_vec();
        overrides.push((name.clone(), valid.into()));
        if field == "link_protect_token_previous_secret" {
            overrides.push(("JWT_LINK_PROTECT_TOKEN_VERSION".into(), "2".into()));
        }
        for bad in ["{value: invalid}", "[invalid]", "null"] {
            let yaml = format!("{section}:\n  {field}: {bad}\n");
            let host = HostConfig::parse_ordered(&yaml, &env).unwrap();
            assert_eq!(
                host.validate_for(http),
                Err(format!("{name} must be a scalar"))
            );
            let host = HostConfig::parse_ordered(&yaml, &overrides).unwrap();
            assert_eq!(host.string(&format!("{section}.{field}")), valid);
            host.validate_for(http).unwrap();
        }
    }
}

#[test]
fn malformed_yaml_cannot_reset_boot_paths_or_drop_the_geoip_pin() {
    for (section, field, valid) in [
        ("config", "path", "custom.env".to_owned()),
        ("geoip", "db_path", "operator.mmdb".to_owned()),
        ("geoip", "db_sha256", "ab".repeat(32)),
        ("tls", "cert", "server.pem".to_owned()),
        ("tls", "key", "server.key".to_owned()),
    ] {
        let key = format!("{section}.{field}");
        let name = format!("{section}_{field}").to_ascii_uppercase();
        let overrides = [(name.clone(), valid.clone())];
        for bad in ["{value: invalid}", "[invalid]", "null"] {
            let yaml = format!("{section}:\n  {field}: {bad}\n");
            assert_eq!(
                HostConfig::parse_ordered(&yaml, &[]).err(),
                Some(format!("{name} must be a scalar"))
            );
            let host = HostConfig::parse_ordered(&yaml, &overrides).unwrap();
            assert_eq!(host.explicit(&key).as_ref(), Some(&valid));
        }
    }
}

#[test]
fn identity_keyring_yaml_requires_scalars_after_overrides() {
    let env = [
        ("DB_DSN".into(), APP.into()),
        ("JWT_SECRET".into(), "x".repeat(32)),
        ("MINIO_ACCESS_KEY".into(), "access".into()),
        ("MINIO_SECRET_KEY".into(), "secret".into()),
    ];
    for (field, valid) in [
        ("config_secret_key", "ab".repeat(32)),
        ("config_secret_key_version", "2".to_owned()),
        ("config_secret_retiring_keys", "{}".to_owned()),
    ] {
        let name = format!("IDENTITY_{}", field.to_ascii_uppercase());
        let mut overrides = env.to_vec();
        overrides.push((name.clone(), valid.clone()));
        for bad in ["{value: invalid}", "[invalid]", "null"] {
            let yaml = format!("identity:\n  {field}: {bad}\n");
            let host = HostConfig::parse_ordered(&yaml, &env).unwrap();
            let fixed = HostConfig::parse_ordered(&yaml, &overrides).unwrap();
            assert_eq!(fixed.string(&format!("identity.{field}")), valid);
            for selection in ["auth", "workers"] {
                let subsystems = Subsystems::parse(selection).unwrap();
                assert_eq!(
                    host.validate_for(subsystems),
                    Err(format!("{name} must be a scalar"))
                );
                fixed.validate_for(subsystems).unwrap();
            }
        }
    }
}

#[test]
fn yaml_cannot_publish_a_second_value_for_a_validated_setting() {
    let settings = [
        ("DB_DSN".into(), APP.into()),
        ("TLS_KEY".into(), "key".into()),
    ];
    for yaml in [
        "db_dsn: ''",
        "db_owner_dsn: null",
        "db:\n  worker:\n    dsn: other",
        "DB:\n  DIRECT_DSN: other",
        "tls:\n  key_file: other",
    ] {
        assert_eq!(
            HostConfig::parse_ordered(yaml, &settings).err().as_deref(),
            Some("ambiguous startup environment setting")
        );
    }
    let host = HostConfig::parse_ordered("db:\n  dsn: original", &settings).unwrap();
    assert_eq!(host.explicit("db.dsn").as_deref(), Some(APP));
}

#[test]
fn invalid_environment_entries_fail_before_installation() {
    for yaml in [
        "'invalid=name': value",
        r#""invalid\0name": value"#,
        r#"hostname: "invalid\0value""#,
    ] {
        assert_eq!(
            HostConfig::parse_ordered(yaml, &[]).err().as_deref(),
            Some("invalid startup environment name or value")
        );
    }
}

// Re-execute just this test so parallel tests never share a changed environment.
const CHILD: &str = "SETJOIN_BOOT_REFUSAL_CHILD";

#[tokio::test]
async fn invalid_runtime_settings_refuse_before_io_without_echoing_input() {
    if std::env::var_os(CHILD).is_some() {
        let err = run().await.unwrap_err();
        assert_eq!(err.exit_code, 1);
        assert!(!format!("{err:?}").contains("example.org"));
        return;
    }
    for (name, value, expected) in [
        (
            "DB_OWNER_DSN",
            Some(""),
            "DB_OWNER_DSN must be absent from runtime units",
        ),
        (
            "DB_OWNER_DSN",
            Some("user=operator"),
            "DB_OWNER_DSN must be absent from runtime units",
        ),
        ("DB_WORKER_DSN", None, "DB_WORKER_DSN is required"),
        ("DB_DIRECT_DSN", None, "DB_DIRECT_DSN is required"),
        (
            "DB_DIRECT_DSN",
            Some(APP),
            "DB_DSN and DB_DIRECT_DSN must be distinct",
        ),
        (
            "DB_DSN",
            Some("postgresql://app@db.example.org:invalid/mail"),
            "database pool failed",
        ),
    ] {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "invalid_runtime_settings_refuse_before_io_without_echoing_input",
                "--nocapture",
            ])
            .env_clear()
            .env(CHILD, "1")
            .env("DB_DSN", APP)
            .env("DB_DIRECT_DSN", DIRECT)
            .env("DB_WORKER_DSN", WORKER);
        if let Some(value) = value {
            child.env(name, value);
        } else {
            child.env_remove(name);
        }
        let output = child.output().unwrap();
        assert!(output.status.success(), "child failed for {name}");
        let event: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(event, serde_json::json!({"level":"ERROR","msg":expected}));
    }
}

#[tokio::test]
async fn legacy_bare_boot_requires_absent_or_empty_request_dsn() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    const NAME: &str = "legacy_bare_boot_requires_absent_or_empty_request_dsn";
    const INVALID: &str = "runtime database settings must be valid UTF-8";
    if let Ok(case) = std::env::var(CHILD) {
        let result = run_for_subsystems(Subsystems::parse("workers").unwrap(), true).await;
        if case == "bare" {
            assert!(result.is_ok());
        } else {
            let err = result.unwrap_err();
            assert_eq!(err.exit_code, 1);
            assert_eq!(err.message, INVALID);
        }
        return;
    }
    for case in [
        "absent",
        "empty",
        "DB_DSN",
        "DB_WORKER_DSN",
        "DB_OWNER_DSN",
        "DB_ENCRYPTION_KEY",
        "AUDIT_HMAC_KEY",
    ] {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", NAME, "--nocapture"]).env_clear();
        let bare = matches!(case, "absent" | "empty");
        if bare {
            child.env(CHILD, "bare");
            if case == "empty" {
                child.env("DB_DSN", "");
            }
        } else {
            child
                .env(CHILD, "refuse")
                .env("DB_DSN", "postgresql://app@db.example.org:invalid/mail")
                .env(case, OsString::from_vec(vec![0xff]));
        }
        let output = child.output().unwrap();
        assert!(output.status.success(), "child failed for {case}");
        if bare {
            assert!(output.stderr.is_empty());
        } else {
            let event: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(event, serde_json::json!({"level":"ERROR","msg":INVALID}));
        }
    }
}

#[tokio::test]
async fn identity_keyring_rejects_non_unicode_before_io() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    const NAME: &str = "identity_keyring_rejects_non_unicode_before_io";
    const INVALID: &str = "runtime database settings must be valid UTF-8";
    if let Ok(selection) = std::env::var(CHILD) {
        let err = run_for_subsystems(Subsystems::parse(&selection).unwrap(), true)
            .await
            .unwrap_err();
        assert_eq!(err.exit_code, 1);
        assert_eq!(err.message, INVALID);
        return;
    }
    for selection in ["auth", "workers"] {
        for name in [
            "IDENTITY_CONFIG_SECRET_KEY",
            "IDENTITY_CONFIG_SECRET_KEY_VERSION",
            "IDENTITY_CONFIG_SECRET_RETIRING_KEYS",
        ] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env_clear()
                .env(CHILD, selection)
                .env("DB_DSN", "postgresql://app@db.example.org:invalid/mail")
                .env(name, OsString::from_vec(vec![0xff]))
                .output()
                .unwrap();
            assert!(output.status.success(), "{selection} {name}");
            let event: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
            assert_eq!(event, serde_json::json!({"level":"ERROR","msg":INVALID}));
        }
    }
}

#[tokio::test]
async fn non_unicode_geoip_settings_preserve_operator_authority() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    const NAME: &str = "non_unicode_geoip_settings_preserve_operator_authority";
    if std::env::var_os(CHILD).is_some() {
        let err = run_for_subsystems(Subsystems::parse("protocols").unwrap(), true)
            .await
            .unwrap_err();
        assert_eq!(err.message, "database pool failed");
        return;
    }
    for name in ["GEOIP_DB_PATH", "GEOIP_DB_SHA256"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env_clear()
            .env(CHILD, "1")
            .env("DB_DSN", "postgresql://app@db.example.org:invalid/mail")
            .env("GEOIP_DB_PATH", "operator.mmdb")
            .env(name, OsString::from_vec(vec![0xff; 256]))
            .output()
            .unwrap();
        assert!(output.status.success(), "{name}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains("download-cache path"));
        if name == "GEOIP_DB_PATH" {
            assert!(stderr.contains("operator-provided database"));
        } else {
            assert!(stderr.contains("invalid GEOIP_DB_SHA256 — country resolution NOT armed"));
            assert!(!stderr.contains("without a digest pin"));
        }
    }
}

#[tokio::test]
async fn auth_rejects_non_unicode_config_path_before_io() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    const NAME: &str = "auth_rejects_non_unicode_config_path_before_io";
    const INVALID: &str = "CONFIG_PATH must be valid UTF-8";
    if std::env::var_os(CHILD).is_some() {
        let err = run_for_subsystems(Subsystems::parse("auth").unwrap(), true)
            .await
            .unwrap_err();
        assert_eq!(err.exit_code, 1);
        assert_eq!(err.message, INVALID);
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .env_clear()
        .env(CHILD, "1")
        .env("DB_DSN", "postgresql://app@db.example.org:invalid/mail")
        .env("CONFIG_PATH", OsString::from_vec(vec![0xff]))
        .output()
        .unwrap();
    assert!(output.status.success());
    let event: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(event, serde_json::json!({"level":"ERROR","msg":INVALID}));
}

#[tokio::test]
async fn legacy_worker_boot_reaches_request_pool_without_direct_dsn() {
    const NAME: &str = "legacy_worker_boot_reaches_request_pool_without_direct_dsn";
    if std::env::var_os(CHILD).is_some() {
        let err = run_for_subsystems(Subsystems::parse("workers").unwrap(), true)
            .await
            .unwrap_err();
        assert_eq!(err.exit_code, 1);
        assert_eq!(err.message, "database pool failed");
        return;
    }
    // A malformed request URI stops before any network or owner connection.
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .env_clear()
        .env(CHILD, "1")
        .env("DB_DSN", "postgresql://app@db.example.org:invalid/mail")
        .env("DB_WORKER_DSN", WORKER)
        .env("DB_OWNER_DSN", "user=operator")
        .output()
        .unwrap();
    assert!(output.status.success());
    let event: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(
        event,
        serde_json::json!({"level":"ERROR","msg":"database pool failed"})
    );
}
