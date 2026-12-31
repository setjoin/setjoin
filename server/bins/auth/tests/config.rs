//! Deployment configuration is a public seam; child processes isolate env state.
use setjoin_authz::es256::EcAlgorithm;
use std::os::unix::process::CommandExt;
use std::process::Command;
fn child(test: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .arg0(format!(
            "{}-config-probe",
            std::env::var("GOFREE_RESOURCE_PREFIX").unwrap_or_else(|_| "gofree-idlogin1".into())
        ))
        .args(["--exact", &format!("config::{test}"), "--nocapture"])
        .env_remove("SETJOIN_CONFIG")
        .env_remove("JWT_SIGNING_ALG")
        .env("CRYPTO_ALGORITHM_PROFILE", "standard")
        .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
        .env("DB_DSN", std::env::var("TEST_DB_DSN").unwrap())
        .env("LISTEN_ADDR", "127.0.0.1:0")
        .env("IDLOGIN1_CONFIG_PROBE", "1");
    command
}
#[test]
fn go_boolean_spellings_preserve_enabled_security_controls() {
    if std::env::var_os("IDLOGIN1_CONFIG_PROBE").is_some() {
        let cfg = setjoin_auth::Config::from_env().unwrap();
        for key in [
            "threat_feed",
            "geo_block",
            "spray_detect",
            "captcha",
            "tarpit",
        ] {
            assert_eq!(
                cfg.threat.overrides.get(&format!("feature.{key}")),
                Some(&true),
                "{key}"
            );
        }
        assert!(
            !cfg.cookie_secure,
            "Go does not read COOKIE_SECURE; TLS configuration supplies the default"
        );
        assert!(cfg.trust_proxy);
        return;
    }
    let out = child("go_boolean_spellings_preserve_enabled_security_controls")
        .env("THREAT_FEED_ENABLED", "TRUE")
        .env("GEO_BLOCK_ENABLED", "1")
        .env("SPRAY_DETECT_ENABLED", "True")
        .env("CAPTCHA_ENABLED", "t")
        .env("TARPIT_ENABLED", "T")
        .env("COOKIE_SECURE", "True")
        .env("AUTH_TRUST_PROXY", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn check_explicit_selection(mut cfg: setjoin_auth::Config) {
    // An assignment is explicit even if it spells the automatic default.
    for (value, selected) in [
        ("ES256", Some(EcAlgorithm::Es256)),
        ("ES384", Some(EcAlgorithm::Es384)),
        ("ES256", Some(EcAlgorithm::Es256)),
        ("", None),
    ] {
        cfg.signing_alg = value.into();
        assert_eq!(cfg.selected_ec_algorithm().unwrap(), selected);
        assert_eq!(cfg.signing_alg.to_string(), cfg.effective_signing_alg());
    }
    cfg.signing_alg = String::from("ES256").into();
    assert_eq!(
        cfg.selected_ec_algorithm().unwrap(),
        Some(EcAlgorithm::Es256)
    );
    cfg.profile = setjoin_config_secret::CryptoProfile::Smx;
    assert!(cfg.selected_ec_algorithm().is_err());
    cfg.signing_alg = "ES384".into();
    assert!(cfg.selected_ec_algorithm().is_err());
    cfg.signing_alg = "".into();
    assert_eq!(cfg.selected_ec_algorithm().unwrap(), None);
    assert_eq!(cfg.effective_signing_alg(), "SM2");
}

#[test]
fn smx_profile_keeps_go_s_sixteen_byte_secret_floor() {
    if std::env::var_os("IDLOGIN1_CONFIG_PROBE").is_some() {
        let cfg = setjoin_auth::Config::from_env().unwrap();
        assert!(cfg.sm2_pem.is_some());
        assert_eq!(cfg.signing_alg, "SM2");
        assert_eq!(cfg.effective_signing_alg(), "SM2");
        assert_eq!(cfg.selected_ec_algorithm().unwrap(), None);
        std::env::set_var("CRYPTO_ALGORITHM_PROFILE", "hybrid");
        std::env::set_var("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes");
        let hybrid_sm2 = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(hybrid_sm2.signing_alg, "SM2");
        assert_eq!(hybrid_sm2.effective_signing_alg(), "SM2");
        std::env::set_var("JWT_SIGNING_ALG", "HS256");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::set_var("JWT_SIGNING_ALG", "ES256");
        let explicit_es256 = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(explicit_es256.signing_alg, "ES256");
        assert_eq!(explicit_es256.effective_signing_alg(), "ES256");
        assert_eq!(
            explicit_es256.selected_ec_algorithm().unwrap(),
            Some(EcAlgorithm::Es256)
        );
        std::env::set_var("JWT_SIGNING_ALG", "ES384");
        let hybrid_es384 = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(hybrid_es384.effective_signing_alg(), "ES384");
        assert_eq!(
            hybrid_es384.selected_ec_algorithm().unwrap(),
            Some(EcAlgorithm::Es384)
        );
        std::env::set_var("JWT_SIGNING_ALG", "SM2");
        let explicit_hybrid_sm2 = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(explicit_hybrid_sm2.signing_alg, "SM2");
        assert_eq!(explicit_hybrid_sm2.selected_ec_algorithm().unwrap(), None);
        std::env::set_var("JWT_SIGNING_ALG", "RS256");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::remove_var("JWT_SIGNING_ALG");
        std::env::remove_var("SM2_PRIVATE_KEY_FILE");
        let hybrid_no_sm2 = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(hybrid_no_sm2.signing_alg, "ES256");
        assert_eq!(hybrid_no_sm2.effective_signing_alg(), "ES256");
        assert_eq!(hybrid_no_sm2.selected_ec_algorithm().unwrap(), None);
        check_explicit_selection(hybrid_no_sm2);
        std::env::set_var("JWT_SIGNING_ALG", "ES384");
        let hybrid_es384 = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(hybrid_es384.effective_signing_alg(), "ES384");
        assert_eq!(
            hybrid_es384.selected_ec_algorithm().unwrap(),
            Some(EcAlgorithm::Es384)
        );
        std::env::set_var("JWT_SIGNING_ALG", "SM2");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::set_var("JWT_SIGNING_ALG", "HS256");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::remove_var("JWT_SIGNING_ALG");
        std::env::set_var("CRYPTO_ALGORITHM_PROFILE", "standard");
        let standard_es256 = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(standard_es256.signing_alg, "ES256");
        assert_eq!(standard_es256.effective_signing_alg(), "ES256");
        assert_eq!(standard_es256.selected_ec_algorithm().unwrap(), None);
        check_explicit_selection(standard_es256);
        std::env::set_var("JWT_SIGNING_ALG", "ES384");
        let standard_es384 = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(standard_es384.signing_alg, "ES384");
        assert_eq!(
            standard_es384.selected_ec_algorithm().unwrap(),
            Some(EcAlgorithm::Es384)
        );
        for invalid in ["es384", " ES384", "ES384 ", "P-384", "ES512"] {
            std::env::set_var("JWT_SIGNING_ALG", invalid);
            assert!(setjoin_auth::Config::from_env().is_err(), "{invalid:?}");
        }
        std::env::set_var("JWT_SIGNING_ALG", "HS256");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::set_var("JWT_SIGNING_ALG", "SM2");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::remove_var("JWT_SIGNING_ALG");
        std::env::set_var("CRYPTO_ALGORITHM_PROFILE", "smx");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::set_var(
            "SM2_PRIVATE_KEY_FILE",
            std::env::var("IDLOGIN1_SM2_KEY_PATH").unwrap_or_default(),
        );
        std::env::set_var("JWT_SIGNING_ALG", "HS256");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::set_var("JWT_SIGNING_ALG", "ES256");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::set_var("JWT_SIGNING_ALG", "ES384");
        assert!(setjoin_auth::Config::from_env().is_err());
        std::env::remove_var("JWT_SIGNING_ALG");
        return;
    }
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let path =
        std::env::temp_dir().join(format!("gofree-idlogin1-config-{}.pem", std::process::id()));
    std::fs::write(&path, fixture["sm2_pem"].as_str().unwrap()).unwrap();
    let out = child("smx_profile_keeps_go_s_sixteen_byte_secret_floor")
        .env("IDLOGIN1_SM2_KEY_PATH", &path)
        .env("CRYPTO_ALGORITHM_PROFILE", "smx")
        .env("JWT_SECRET", "at-least-16-chars")
        .env("SM2_PRIVATE_KEY_FILE", &path)
        .output();
    std::fs::remove_file(path).unwrap();
    let out = out.unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn empty_request_database_is_refused_before_auth_startup() {
    if std::env::var_os("IDLOGIN1_CONFIG_PROBE").is_some() {
        for unified in [false, true] {
            let result = setjoin_auth::Config::from_env_for(unified);
            assert_eq!(result.err().as_deref(), Some("DB_DSN required"));
        }
        return;
    }
    let out = child("empty_request_database_is_refused_before_auth_startup")
        .env("DB_DSN", "")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn webauthn_relying_party_environment_overrides_yaml() {
    if std::env::var_os("IDLOGIN1_CONFIG_PROBE").is_some() {
        let cfg = setjoin_auth::Config::from_env().unwrap();
        assert_eq!(cfg.webauthn_rp_id, "env.example.test");
        assert_eq!(cfg.webauthn_rp_name, "Environment RP");
        assert_eq!(cfg.webauthn_rp_origin, "https://env.example.test");
        return;
    }
    let path =
        std::env::temp_dir().join(format!("gofree-idmfa2-config-{}.yaml", std::process::id()));
    std::fs::write(&path,"webauthn:\n  rp_id: yaml.example.test\n  rp_name: YAML RP\n  rp_origin: https://yaml.example.test\n").unwrap();
    let out = child("webauthn_relying_party_environment_overrides_yaml")
        .env("SETJOIN_CONFIG", &path)
        .env("WEBAUTHN_RP_ID", "env.example.test")
        .env("WEBAUTHN_RP_NAME", "Environment RP")
        .env("WEBAUTHN_RP_ORIGIN", "https://env.example.test")
        .output();
    std::fs::remove_file(path).unwrap();
    let out = out.unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn auth_url_without_port_keeps_go_auth_listener_port_for_process_swap() {
    if std::env::var_os("IDLOGIN1_CONFIG_PROBE").is_some() {
        assert_eq!(
            setjoin_auth::Config::from_env().unwrap().listen,
            "127.0.0.1:8443"
        );
        return;
    }
    for url in ["http://127.0.0.1", "https://127.0.0.1"] {
        let out = child("auth_url_without_port_keeps_go_auth_listener_port_for_process_swap")
            .env_remove("LISTEN_ADDR")
            .env("AUTHSERVER_URL", url)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{url}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn rp_boot_and_mapping_settings_are_independent_of_op() {
    if std::env::var_os("IDLOGIN1_CONFIG_PROBE").is_some() {
        let cfg = setjoin_auth::Config::from_env().unwrap();
        assert!(cfg.oidc_rp_enabled);
        assert!(!cfg.oidc_enabled);
        assert!(cfg.jit_enabled);
        assert!(cfg.sso_allow_super_admin_mapping);
        return;
    }
    let out = child("rp_boot_and_mapping_settings_are_independent_of_op")
        .env("OIDC_ENABLED", "TRUE")
        .env("OIDC_PROVIDER_ENABLED", "false")
        .env("JIT_ENABLED", "1")
        .env("SSO_ALLOW_SUPER_ADMIN_MAPPING", "t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
