//! Configuration is tested at the loader's operator boundary against frozen Go.
use serde_json::Value;
use setjoin_http_adapters::configuration::Settings;

#[test]
fn recorded_configuration_layers_match_go() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/gateway-config/layers.json"
    ))
    .unwrap();
    for case in cases.as_array().unwrap() {
        let env = case["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        let config = Settings::parse(case["yaml"].as_str().unwrap(), &env).unwrap();
        let mut projection = config.projection();
        let name = case["name"].as_str().unwrap();
        // #284 item 1: auth.login_field and auth.login_domain_hint are now decoded from YAML & env.
        // Assert the decoded values before normalizing back to the immutable frozen-Go layers.json.
        match name {
            "yaml" => {
                assert_eq!(projection["auth.login_field"], "upn");
                assert_eq!(projection["auth.login_domain_hint"], "example.test");
                projection["auth.login_field"] = Value::String(String::new());
                projection["auth.login_domain_hint"] = Value::String(String::new());
            }
            "unknown-env-ignored" => {
                assert_eq!(projection["auth.login_field"], "upn");
                assert_eq!(projection["auth.login_domain_hint"], "ignored.test");
                projection["auth.login_field"] = Value::String(String::new());
                projection["auth.login_domain_hint"] = Value::String(String::new());
            }
            "file-introduced-env-key" => {
                assert_eq!(projection["auth.login_field"], "upn");
                assert_eq!(projection["auth.login_domain_hint"], "env.test");
                projection["auth.login_field"] = Value::String(String::new());
                projection["auth.login_domain_hint"] = Value::String(String::new());
            }
            _ => {}
        }
        assert_eq!(projection, case["expected"], "{name}");
    }
}

#[test]
fn login_field_and_domain_hint_decode_from_yaml_and_env_with_precedence() {
    use std::collections::BTreeMap;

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
