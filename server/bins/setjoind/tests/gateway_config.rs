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

#[test]
fn config_file_selection_and_environment_overrides_preserve_explicit_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("host.yml");
    std::fs::write(
        &path,
        "network:\n  mode: global\nwebsite:\n  dir: '/site #1' # keep this path\ns3:\n  secure: true\n",
    ).unwrap();
    let file = (
        "SETJOIN_CONFIG".to_owned(),
        path.to_str().unwrap().to_owned(),
    );
    let loaded = Settings::load(&BTreeMap::from([file.clone()])).unwrap();
    assert_eq!(loaded.projection()["network.mode"], "global");
    assert_eq!(loaded.explicit("website.dir").as_deref(), Some("/site #1"));
    assert_eq!(loaded.explicit("s3.secure").as_deref(), Some("true"));
    assert_eq!(loaded.explicit("imap.tls_addr"), None);

    let overridden = Settings::load_ordered(&[
        ("SETJOIN_CONFIG".into(), dir.path().to_str().unwrap().into()),
        file,
        ("NETWORK_MODE".into(), "china".into()),
        ("NETWORK__MODE".into(), "airgap".into()),
        ("WEBSITE_DIR".into(), String::new()),
    ])
    .unwrap();
    assert_eq!(overridden.projection()["network.mode"], "airgap");
    assert_eq!(overridden.explicit("website.dir").as_deref(), Some(""));
    assert!(overridden.boolean("s3.secure"));

    let cleared = settings("s3:\n  secure: null\n", &[]);
    assert_eq!(cleared.explicit("s3.secure"), None);
    assert!(!cleared.boolean("s3.secure"));
}

#[test]
fn unreadable_or_nonmapping_config_does_not_fall_back_to_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("host.yml");
    let load = |p: &std::path::Path| {
        Settings::load(&BTreeMap::from([(
            "SETJOIN_CONFIG".into(),
            p.to_str().unwrap().into(),
        )]))
    };
    assert_eq!(
        load(&path).err(),
        Some(format!(
            "open {}: no such file or directory",
            path.display()
        ))
    );
    assert!(load(dir.path())
        .is_err_and(|error| error.starts_with(&format!("open {}: ", dir.path().display()))));
    std::fs::write(&path, "- website\n- network\n").unwrap();
    assert_eq!(
        load(&path).err().as_deref(),
        Some("yaml: configuration must be a mapping")
    );
    std::fs::write(&path, "website: [\n").unwrap();
    assert!(load(&path).is_err_and(|error| error.starts_with("yaml: ")));
}

#[test]
fn tagged_yaml_numbers_and_quoted_literals_have_distinct_boolean_meanings() {
    for (input, expected) in [
        ("0x1", true),
        ("0o1", true),
        ("0b1", true),
        ("0x_1", true),
        ("0o_1", true),
        ("0b_1", true),
        ("0_1", true),
        ("1_0e-1", true),
        ("1_0.0_0e-0_1", true),
        ("1.0_0", true),
        ("!!float \"1_0e-1\"", true),
        ("!<tag:yaml.org,2002:float> '1_0e-1'", true),
        ("!!str 1_0e-1", false),
        ("'0_1'", false),
        ("\"1_0e-1\"", false),
        ("1_0", false),
        ("-0_1", false),
        ("false", false),
    ] {
        let cfg = settings(&format!("s3:\n  secure: {input} # scalar\n"), &[]);
        assert_eq!(cfg.boolean("s3.secure"), expected, "{input}");
    }
}

#[test]
fn upload_size_preserves_integer_bases_and_unparsed_separators() {
    for (input, expected) in [
        ("0x_F_F", "255"),
        ("0o7_7", "63"),
        ("0b1_010", "10"),
        ("0_10", "8"),
        ("-0_10", "-8"),
        ("1_024", "1024"),
        ("'1_024'", "1_024"),
        ("!!str 1_024", "1_024"),
        ("1__2", "1__2"),
        ("1_.2", "1_.2"),
        ("1._2", "1._2"),
        ("1e+_2", "1e+_2"),
        ("0x_1_", "0x_1_"),
        ("0o7_8", "0o7_8"),
        ("0b1_2", "0b1_2"),
    ] {
        let cfg = settings(&format!("max:\n  upload_size: {input}\n"), &[]);
        assert_eq!(
            cfg.explicit("max.upload_size").as_deref(),
            Some(expected),
            "{input}"
        );
    }
}
