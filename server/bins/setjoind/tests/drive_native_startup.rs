//! Deployment key floor must be checked before the native signer serves.
use crate::common;
use crate::common::boot::CommandBootExt;

#[test]
fn weak_native_signing_secret_is_rejected_before_listening() {
    use std::os::unix::process::CommandExt;
    let output = common::setjoin_server_cmd()
        .arg0("gofree-idlogin3-weak-drive-key")
        .env_clear()
        .env("GATEWAY_LISTEN", "127.0.0.1:0")
        .env(
            "DB_DSN",
            std::env::var("DB_APP_DSN").expect("DB_APP_DSN required"),
        )
        .env(
            "AUTHSERVER_JWKS_URL",
            "http://127.0.0.1:1/.well-known/jwks.json",
        )
        .env("DRIVE_NATIVE_TOKEN_SECRET", "weak")
        .output_boot()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("DRIVE_NATIVE_TOKEN_SECRET must be at least 32 characters"),
        "{stderr}"
    );

    let unified = std::process::Command::new(common::setjoind_bin())
        .arg("--subsystems=all")
        .env_clear()
        .env("GATEWAY_LISTEN", "127.0.0.1:0")
        .env(
            "DB_DSN",
            std::env::var("DB_APP_DSN").expect("DB_APP_DSN required"),
        )
        .env(
            "AUTHSERVER_JWKS_URL",
            "http://127.0.0.1:1/.well-known/jwks.json",
        )
        .env("JWT_SECRET", "weak")
        .output_boot()
        .unwrap();
    assert!(!unified.status.success());
    let unified_err = String::from_utf8(unified.stderr).unwrap();
    assert!(
        unified_err.contains("invalid JWT configuration"),
        "{unified_err}"
    );
}
