//! Source document, mapping and directory test requests.
use super::write::{Ctx, Plan};
use super::{ALPHA_KEY, BETA_KEY, GAMMA_KEY};
use crate::common::BoxError;
use serde_json::json;

const IDEM: &str = "95300000-0000-4000-8000-000000000001";
const IDEM_OTHER: &str = "95300000-0000-4000-8000-000000000002";
const REASON: &str = "admin7 reason <&>";
const NEW_KEY: &str = "admin7-new";
const DELTA_KEY: &str = "admin7-probead";
pub const PROBE_BASE: &str = "DC=probe,DC=example,DC=test";
/// Port of the fake directory a `probe-*` dry run points its source at (#400).
pub static PROBE_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

/// Dry runs of an AD or LDAP source whose secrets are set probe the directory.
pub fn is_probe(action: &str, label: &str) -> bool {
    action == "dry-run" && label.starts_with("probe-")
}

pub fn is_write(action: &str) -> bool {
    matches!(
        action,
        "create" | "put" | "plan" | "secret-set" | "secret-rotate" | "dry-run" | "mappings-put"
    )
}

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "create" => ("POST", "/admin/identity/v2/sources"),
        "put" => ("PUT", "/admin/identity/v2/sources/{sourceKey}"),
        "plan" => ("POST", "/admin/identity/v2/sources/plan"),
        "secret-set" => (
            "PUT",
            "/admin/identity/v2/sources/{sourceKey}/secrets/{name}",
        ),
        "secret-rotate" => (
            "POST",
            "/admin/identity/v2/sources/{sourceKey}/secrets/{name}/rotate",
        ),
        "dry-run" => ("POST", "/admin/identity/v2/sources/{sourceKey}/dry-run"),
        "mappings-put" => ("PUT", "/admin/identity/group-mappings/{type}/{id}"),
        _ => panic!("unknown idv2 source action {action}"),
    }
}

fn doc(key: &str, name: &str, spec: serde_json::Value) -> serde_json::Value {
    json!({"apiVersion": "setjoin.io/v1", "kind": "IdentitySource", "metadata": {"sourceKey": key, "displayName": name}, "spec": spec})
}

const LDAP_SPEC: &str = r#"{"type":"ldap","baseDN":"dc=example,dc=test","subjectAttribute":"entryUUID","endpoint":{"host":"ldap.test","port":636,"tls":"ldaps"}}"#;

pub async fn seal_fixtures(
    owner: &tokio_postgres::Client,
    codec: &setjoin_config_secret::ConfigSecretCodec,
    action: &str,
    label: &str,
) -> Result<(), BoxError> {
    if !is_write(action) {
        return Ok(());
    }
    let gamma_secret = matches!((action, label), ("dry-run", "success" | "repeat"));
    let gamma_doc = if label == "invalid-doc" {
        r#"{"apiVersion":"setjoin.io/v1"}"#.to_owned()
    } else {
        r#"{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{"sourceKey":"admin7-gamma","displayName":"Admin7 Gamma"},"spec":{"type":"scim"}}"#.to_owned()
    };
    let probe = is_probe(action, label);
    let port = PROBE_PORT.load(std::sync::atomic::Ordering::SeqCst);
    let secret_text = if label == "probe-bad-secret" {
        "!!!"
    } else {
        "c2VjcmV0"
    };
    let source_spec = |kind: &str, subject: &str| {
        format!(
            r#"{{"type":"{kind}","baseDN":"{PROBE_BASE}","subjectAttribute":"{subject}","bindDN":"CN=svc,{PROBE_BASE}","endpoint":{{"host":"127.0.0.1","port":{port},"tls":"ldaps"}}}}"#
        )
    };
    let beta_spec = if probe {
        source_spec("ldap", "entryUUID")
    } else {
        LDAP_SPEC.to_owned()
    };
    if probe {
        // A draft LDAP source at generation 1 (what a fresh source looks like) and an AD twin.
        owner.batch_execute("UPDATE identity_sources SET state='draft',generation=1,last_failure_at=NULL,last_error_code=NULL WHERE source_key='admin7-beta'").await?;
        owner
            .execute(
                "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state,generation,mapping_version) \
                 VALUES($1,'Admin7 Probe AD','ad','{\"authenticate\": true, \"provision_lifecycle\": false, \"stable_immutable_subject\": true}'::jsonb,'draft',1,2)",
                &[&DELTA_KEY],
            )
            .await?;
    }
    let delta_spec = source_spec("ad", "objectGUID");
    let gamma_secrets = if gamma_secret {
        r#"{"bearerToken":"dG9r"}"#
    } else {
        "{}"
    };
    for (key, plain) in [
        (ALPHA_KEY, r#"{"document":{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{"sourceKey":"admin7-alpha","displayName":"Admin7 Alpha <&>"},"spec":{"type":"local"}},"secrets":{}}"#.to_owned()),
        (BETA_KEY, format!(r#"{{"document":{{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{{"sourceKey":"admin7-beta","displayName":"Admin7 Beta"}},"spec":{beta_spec}}},"secrets":{{"bindPassword":"{secret_text}"}}}}"#)),
        (GAMMA_KEY, format!(r#"{{"document":{gamma_doc},"secrets":{gamma_secrets}}}"#)),
    ] {
        let sealed = codec.encrypt(&format!("identity_source.{key}"), plain.as_bytes())?;
        owner
            .execute("UPDATE identity_sources SET config_envelope=$2,config_key_version=1 WHERE source_key=$1", &[&key, &sealed])
            .await?;
    }
    if probe {
        let plain = format!(
            r#"{{"document":{{"apiVersion":"setjoin.io/v1","kind":"IdentitySource","metadata":{{"sourceKey":"{DELTA_KEY}","displayName":"Admin7 Probe AD"}},"spec":{delta_spec}}},"secrets":{{"bindPassword":"{secret_text}"}}}}"#
        );
        let sealed = codec.encrypt(&format!("identity_source.{DELTA_KEY}"), plain.as_bytes())?;
        owner
            .execute("UPDATE identity_sources SET config_envelope=$2,config_key_version=1 WHERE source_key=$1", &[&DELTA_KEY, &sealed])
            .await?;
    }
    Ok(())
}

/// Group-mapping fixtures: one SAML registration and one OIDC provider.
pub async fn mapping_fixtures(
    owner: &tokio_postgres::Client,
    action: &str,
) -> Result<(), BoxError> {
    if action != "mappings-put" {
        return Ok(());
    }
    owner
        .batch_execute(
            "INSERT INTO saml_sp_registrations(idp_entity_id,idp_sso_url,idp_cert_enc,sp_entity_id,sp_acs_url,group_mappings,enabled) VALUES \
             ('admin7-idp-a','https://idp.test/sso','\\x00'::bytea,'sp-a','https://sp.test/acs','[{\"idp_group\": \"old\"}]'::jsonb,true); \
             INSERT INTO system_config(key,value) VALUES ('oidc_provider_admin7a_config','{\"name\": \"admin7-oidc-a\", \"client_id\": \"c1\", \"scopes\": [\"openid\"]}'::jsonb) ON CONFLICT (key) DO NOTHING;",
        )
        .await?;
    Ok(())
}

fn mappings_plan(c: &Ctx<'_>) -> Plan {
    let label = c.label;
    let headers: Vec<(String, String)> = vec![
        ("content-type".into(), "application/json".into()),
        ("x-audit-reason".into(), REASON.into()),
    ];
    let (mut kind, mut id) = ("saml".to_string(), "admin7-idp-a".to_string());
    let mut body = r#"[{"idp_group":"eng","distribution_group_id":5,"department_id":9},{"idp_group":"ops <&>"}]"#.to_string();
    let mut repeat = false;
    match label {
        "repeat" => repeat = true,
        "oidc" => {
            kind = "oidc".into();
            id = "admin7a".into()
        }
        "with-role" => body = r#"[{"idp_group":"audit","admin_role":"auditor"}]"#.into(),
        "role-no-manage" => {
            body = r#"[{"idp_group":"audit","admin_role":"auditor"}]"#.into();
        }
        "role-perm-missing" => {
            body = r#"[{"idp_group":"audit","admin_role":"read_only"}]"#.into();
        }
        "unknown-role" => {
            body = r#"[{"idp_group":"audit","admin_role":"root"}]"#.into();
        }
        "invalid-type" => {
            kind = "ldap".into();
        }
        "oidc-missing" => {
            kind = "oidc".into();
            id = "admin7zz".into();
        }
        "saml-missing" => id = "admin7-nothing".into(),
        "bad-json" => {
            body = "[{\"idp_group\":".into();
        }
        "null-body" => body = "null".into(),
        "not-array" => {
            body = r#"{"idp_group":"eng"}"#.into();
        }
        "bad-type" => {
            body = r#"[{"idp_group":7}]"#.into();
        }
        "empty-group" => {
            body = r#"[{"idp_group":"  "}]"#.into();
        }
        "control-char" => {
            body = "[{\"idp_group\":\"a\\u0001b\"}]".into();
        }
        "long-group" => {
            body = format!("[{{\"idp_group\":\"{}\"}}]", "g".repeat(1025));
        }
        "too-many" => {
            body = format!("[{}]", vec!["{\"idp_group\":\"g\"}"; 101].join(","));
        }
        "folded" => body = body.replace("idp_group", "IDP_GROUP"),
        "duplicate" => body = r#"[{"idp_group":"first","idp_group":"second"}]"#.into(),
        "trailing" => body = r#"[{"idp_group":"eng"}] garbage"#.into(),
        _ => {}
    }
    let path = "/admin/identity/group-mappings/{type}/{id}"
        .replace("{type}", &kind)
        .replace("{id}", &id);
    Plan {
        method: "PUT",
        path,
        headers,
        body,
        repeat,
        repeat_headers: vec![],
    }
}

pub fn plan(c: &Ctx<'_>) -> Plan {
    if c.action == "mappings-put" {
        return mappings_plan(c);
    }
    let (action, label) = (c.action, c.label);
    let (method, pattern) = route(action);
    let mut headers: Vec<(String, String)> = vec![
        ("content-type".into(), "application/json".into()),
        ("x-audit-reason".into(), REASON.into()),
        ("idempotency-key".into(), IDEM.into()),
    ];
    let mut repeat = false;
    let mut repeat_headers: Vec<(String, String)> = vec![];
    let mut key = match action {
        "create" | "plan" => NEW_KEY.to_string(),
        "put" => GAMMA_KEY.to_string(),
        "secret-set" | "secret-rotate" => BETA_KEY.to_string(),
        "dry-run" if label == "probe-ad" => DELTA_KEY.to_string(),
        "dry-run" if label.starts_with("probe-") => BETA_KEY.to_string(),
        _ => GAMMA_KEY.to_string(),
    };
    let mut name = "bindPassword".to_string();
    // The document a create/put/plan carries, and its generation header.
    let mut document = match (action, label) {
        ("create", "ad") => doc(&key, "Admin7 New", serde_json::from_str(r#"{"type":"ad","baseDN":"dc=x","subjectAttribute":"objectGUID","endpoint":{"host":"h","port":636,"tls":"ldaps"}}"#).unwrap()),
        ("create", "exists") => doc(GAMMA_KEY, "Admin7 Gamma", json!({"type": "scim"})),
        ("put" | "plan", "unchanged") => doc(ALPHA_KEY, "Admin7 Alpha <&>", json!({"type": "local"})),
        ("plan", "changed") => doc(ALPHA_KEY, "Admin7 Alpha <&>", json!({"type": "local", "passwordPolicy": {"minLength": 12}})),
        ("put", "not-draft") => doc(ALPHA_KEY, "Admin7 Alpha <&>", json!({"type": "local", "passwordPolicy": {"minLength": 12}})),
        ("put", _) => doc(GAMMA_KEY, "Admin7 Gamma \u{e9}", json!({"type": "scim", "deletionPolicy": "suspend"})),
        (_, _) => doc(&key, "Admin7 New", json!({"type": "scim"})),
    };
    match label {
        "bad-api-version" => document["apiVersion"] = json!("v2"),
        "bad-metadata" => document["metadata"]["sourceKey"] = json!("-bad"),
        "spec-no-type" => document["spec"] = json!({"baseDN": "x"}),
        "spec-unknown-field" => document["spec"] = json!({"type": "scim", "endpoint": {}}),
        "unknown-type" => document["spec"] = json!({"type": "ftp"}),
        "bad-endpoint" => document["spec"] = serde_json::from_str(r#"{"type":"ad","baseDN":"dc=x","subjectAttribute":"objectGUID","endpoint":{"host":"h","port":0,"tls":"ldaps"}}"#).unwrap(),
        "bad-ad-subject" => document["spec"] = serde_json::from_str(r#"{"type":"ad","baseDN":"dc=x","subjectAttribute":"cn","endpoint":{"host":"h","port":636,"tls":"ldaps"}}"#).unwrap(),
        "bad-capability" => document["spec"] = json!({"type": "scim", "capabilities": {"fly": true}}),
        "unknown-field-doc" => document["extra"] = json!(1),
        "doc-string" => document = json!("x"),
        "doc-array" => document = json!([1]),
        "doc-number" => document = json!(5),
        "doc-bool" => document = json!(true),
        "doc-api-type" => document["apiVersion"] = json!(5),
        "doc-kind-type" => document["kind"] = json!(true),
        "doc-kind-object" => document["kind"] = json!({"a": 1}),
        "doc-metadata-string" => document["metadata"] = json!("x"),
        "doc-metadata-array" => document["metadata"] = json!([1]),
        "doc-key-type" => document["metadata"]["sourceKey"] = json!(7),
        "doc-display-type" => document["metadata"]["displayName"] = json!([1]),
        "doc-type-before-unknown" => {
            document["apiVersion"] = json!(5);
            document["extra"] = json!(1);
        }
        "doc-unknown-before-type" => {
            document["aaa"] = json!(1);
            document["apiVersion"] = json!(5);
        }
        "doc-metadata-unknown-before-type" => {
            document["metadata"] = serde_json::from_str(r#"{"bogus":1,"sourceKey":7}"#).unwrap()
        }
        "doc-metadata-type-before-unknown" => {
            document["metadata"] = serde_json::from_str(r#"{"sourceKey":7,"bogus":1}"#).unwrap()
        }
        "path-mismatch" => key = "admin7-other-key".to_string(),
        _ => {}
    }
    let document_text = document.to_string();
    let generation = match (action, label) {
        ("put", "stale") | ("secret-set" | "secret-rotate" | "dry-run", "stale") => "9".to_string(),
        ("put", "not-draft") => "3".to_string(),
        ("put", "unchanged") => "3".to_string(),
        ("secret-set" | "secret-rotate", _) => "5".to_string(),
        _ => "1".to_string(),
    };
    let mut body = match action {
        "create" | "put" => {
            json!({"document": document, "reason": REASON, "idempotencyKey": IDEM}).to_string()
        }
        "plan" => document_text.clone(),
        "dry-run" => {
            json!({"expectedGeneration": generation, "idempotencyKey": IDEM, "reason": REASON})
                .to_string()
        }
        _ => "new-secret".to_string(),
    };
    if matches!(action, "put" | "secret-set" | "secret-rotate" | "dry-run")
        || (action == "create" && label == "exists")
    {
        headers.push(("if-match".into(), format!("\"{generation}\"")));
    }
    if matches!(action, "secret-set" | "secret-rotate") {
        headers.retain(|(k, _)| k != "content-type");
        headers.push(("content-type".into(), "application/octet-stream".into()));
        headers.push(("x-identity-reason".into(), REASON.into()));
    }
    if action == "plan" {
        headers.retain(|(k, _)| matches!(k.as_str(), "content-type"));
    }
    match label {
        "repeat" => {
            repeat = true;
            if action == "create" {
                repeat_headers.push(("if-match".into(), "\"1\"".into()));
            }
        }
        "bad-json" => {
            body = "{\"document\":".into();
        }
        "unknown-field" => {
            body = body.replacen('{', "{\"extra\":1,", 1);
        }
        "doc-null" => {
            body = if action == "plan" {
                "null".into()
            } else {
                json!({"document": null, "reason": REASON, "idempotencyKey": IDEM}).to_string()
            };
        }
        "doc-missing" => {
            body = json!({"reason": REASON, "idempotencyKey": IDEM}).to_string();
        }
        "if-match-new" => {
            headers.push(("if-match".into(), "\"1\"".into()));
        }
        "key-mismatch" => {
            headers.retain(|(k, _)| k != "idempotency-key");
            headers.push(("idempotency-key".into(), IDEM_OTHER.into()));
        }
        "bad-idem" => {
            headers.retain(|(k, _)| k != "idempotency-key");
            headers.push(("idempotency-key".into(), "nope".into()));
        }
        "reason-mismatch" => {
            headers.retain(|(k, _)| k != "x-audit-reason");
            headers.push(("x-audit-reason".into(), "another".into()));
        }
        "oversize" => {
            if matches!(action, "secret-set" | "secret-rotate") {
                body = "x".repeat(70000);
            } else {
                body = json!({"document": document, "reason": "x".repeat(70000), "idempotencyKey": IDEM}).to_string();
            }
        }
        "no-if-match" => {
            headers.retain(|(k, _)| k != "if-match");
        }
        "not-draft" => {
            key = ALPHA_KEY.to_string();
        }
        "bad-media" => {
            headers.retain(|(k, _)| k != "content-type");
            headers.push(("content-type".into(), "text/plain".into()));
        }
        "bad-name" => {
            name = "nope".into();
        }
        "bad-key" => {
            key = "-bad".into();
        }
        "missing-source" => {
            key = "admin7-nothing".into();
        }
        "empty" => {
            body.clear();
        }
        "not-configured" => {
            key = GAMMA_KEY.into();
            name = "bearerToken".into();
        }
        "set-gamma" => {
            key = GAMMA_KEY.into();
            name = "bearerToken".into();
        }
        _ => {}
    }
    if matches!(action, "secret-set" | "secret-rotate") && label != "stale" {
        let current = if key == GAMMA_KEY { "1" } else { "5" };
        headers.retain(|(k, _)| k != "if-match");
        if label != "no-if-match" {
            headers.push(("if-match".into(), format!("\"{current}\"")));
        }
    }
    let path = pattern
        .replace("{sourceKey}", &key)
        .replace("{name}", &name);
    Plan {
        method,
        path,
        headers,
        body,
        repeat,
        repeat_headers,
    }
}

pub async fn start_probe_directory(
    label: &str,
) -> Result<Option<setjoin_conformance::ldap_fake::FakeLdap>, BoxError> {
    use setjoin_conformance::ldap_fake::{Entry, FakeLdap, Transport, CA_PEM};
    let ca = std::env::temp_dir().join("setjoin-idv2-probe-ca.pem");
    std::fs::write(&ca, CA_PEM)?;
    std::env::set_var("SSL_CERT_FILE", &ca);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    PROBE_PORT.store(
        listener.local_addr()?.port(),
        std::sync::atomic::Ordering::SeqCst,
    );
    if label == "probe-down" {
        return Ok(None);
    }
    let fake = FakeLdap::on(listener, Transport::Ldaps)?;
    fake.set_credentials(
        &format!("CN=svc,{PROBE_BASE}"),
        if label == "probe-bad-password" {
            "other"
        } else {
            "secret"
        },
    );
    let dn = |cn: &str| format!("CN={cn},OU=People,{PROBE_BASE}");
    let guid: Vec<u8> = (1..=16).collect();
    fake.set_entries(vec![
        Entry::new(
            &dn("ann"),
            &[
                ("objectClass", "person"),
                ("cn", "ann"),
                ("mail", "ann@probe.test"),
                ("entryUUID", "u-ann"),
            ],
        ),
        Entry::new(
            &dn("amy"),
            &[
                ("objectClass", "user"),
                ("objectCategory", "person"),
                ("mail", "amy@probe.test"),
                ("uSNChanged", "7"),
            ],
        )
        .with_bin("objectGUID", &guid),
    ]);
    fake.fail_search(label == "probe-search-failure");
    Ok(Some(fake))
}
