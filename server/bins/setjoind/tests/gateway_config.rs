//! Operator-visible defaults and precedence at the host configuration boundary.
use serde_json::json;
use setjoin_http_adapters::configuration::Settings;
use std::collections::BTreeMap;

fn settings(yaml: &str, env: &[(&str, &str)]) -> Settings {
    let environment = env
        .iter()
        .map(|&(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Settings::parse(yaml, &environment).unwrap()
}

#[test]
fn defaults_expose_ports_and_disabled_connectors() {
    let initial = settings("", &[]);
    assert_eq!(
        initial.projection(),
        json!({
            "network.mode":"",
            "website.dir":"",
            "scim.enabled":"false",
            "ad.sync_enabled":"false",
            "ldap.sync_enabled":"false",
            "imap.tls_addr":":993",
            "auth.login_field":"",
            "auth.login_domain_hint":"",
            "crypto.algorithm_profile":"standard",
        })
    );
}

#[test]
fn yaml_and_environment_overrides_preserve_untouched_values() {
    let yaml = r#"
network:
  mode: china
website:
  dir: /operator/web
scim:
  enabled: true
ad:
  sync_enabled: true
ldap:
  sync_enabled: true
imap:
  tls_addr: ""
auth:
  login_field: upn
  login_domain_hint: example.test
"#;
    let mut expected = settings("", &[]).projection();
    for (k, v) in [
        ("network.mode", "china"),
        ("website.dir", "/operator/web"),
        ("scim.enabled", "true"),
        ("ad.sync_enabled", "true"),
        ("ldap.sync_enabled", "true"),
        ("imap.tls_addr", ""),
        ("auth.login_field", "upn"),
        ("auth.login_domain_hint", "example.test"),
    ] {
        expected[k] = json!(v);
    }
    assert_eq!(settings(yaml, &[]).projection(), expected);
    expected["network.mode"] = json!("airgap");
    expected["scim.enabled"] = json!("false");
    expected["ad.sync_enabled"] = json!("false");
    assert_eq!(
        settings(
            yaml,
            &[
                ("NETWORK_MODE", "airgap"),
                ("SCIM_ENABLED", "false"),
                ("AD_SYNC_ENABLED", "false")
            ]
        )
        .projection(),
        expected
    );

    let mut cleared = settings("", &[]).projection();
    cleared["imap.tls_addr"] = json!("");
    assert_eq!(
        settings(
            "network:\n  mode: china\nimap:\n  tls_addr: :9993\n",
            &[("NETWORK_MODE", ""), ("IMAP_TLS_ADDR", "")]
        )
        .projection(),
        cleared
    );
}

#[test]
fn literal_dots_in_yaml_cannot_override_a_nested_setting() {
    let nested = "network:\n  mode: global\nscim:\n  enabled: false\n";
    let literal = "network.mode: china\nscim.enabled: true\n";
    assert_eq!(
        settings(literal, &[]).projection(),
        settings("", &[]).projection()
    );
    assert_eq!(
        settings(&format!("{nested}{literal}"), &[]).projection(),
        settings(nested, &[]).projection()
    );
    assert_eq!(settings(nested, &[]).string("network.mode"), "global");
}

#[test]
fn environment_aliases_and_boolean_spellings_converge() {
    let mut expected = settings("", &[]).projection();
    expected["network.mode"] = json!("global");
    assert_eq!(
        settings("", &[("NETWORK__MODE", "global")]).projection(),
        expected
    );
    for key in ["scim.enabled", "ad.sync_enabled", "ldap.sync_enabled"] {
        expected[key] = json!("true");
    }
    let env = [
        ("SCIM_ENABLED", "TRUE"),
        ("AD_SYNC_ENABLED", "1"),
        ("LDAP_SYNC_ENABLED", "t"),
        ("NETWORK__MODE", "global"),
    ];
    assert_eq!(settings("", &env).projection(), expected);
}

#[test]
fn login_environment_is_effective_with_or_without_a_yaml_key() {
    let env = [
        ("AUTH_LOGIN_FIELD", "upn"),
        ("AUTH_LOGIN_DOMAIN_HINT", "env.test"),
    ];
    let mut expected = settings("", &[]).projection();
    expected["auth.login_field"] = json!("upn");
    expected["auth.login_domain_hint"] = json!("env.test");
    for yaml in [
        "",
        "auth:\n  login_field: email\n  login_domain_hint: file.test\n",
    ] {
        assert_eq!(settings(yaml, &env).projection(), expected);
    }
}

#[test]
fn login_field_and_domain_hint_decode_from_yaml_and_env_with_precedence() {
    let from_yaml = Settings::parse(
        "auth:\n  login_field: upn\n  login_domain_hint: corp.example\n",
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(from_yaml.string("auth.login_field"), "upn");
    assert_eq!(from_yaml.string("auth.login_domain_hint"), "corp.example");

    let env = BTreeMap::from([
        ("AUTH_LOGIN_FIELD".to_string(), "email".to_string()),
        (
            "AUTH_LOGIN_DOMAIN_HINT".to_string(),
            "override.example".to_string(),
        ),
    ]);
    let from_env = Settings::parse(
        "auth:\n  login_field: upn\n  login_domain_hint: corp.example\n",
        &env,
    )
    .unwrap();
    assert_eq!(from_env.string("auth.login_field"), "email");
    assert_eq!(
        from_env.string("auth.login_domain_hint"),
        "override.example"
    );
}
