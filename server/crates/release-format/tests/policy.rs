use crate::fixtures;
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde_json::Value;
use setjoin_release_format::{Manifest, Purpose, TrustStore, TrustedKey, VerifyOptions};

fn fixture() -> (Vec<u8>, TrustedKey, VerifyOptions) {
    let v: Value = fixtures::vectors();
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "signed_manifest")
        .unwrap();
    (
        c["input"]["document"].as_str().unwrap().as_bytes().to_vec(),
        TrustedKey {
            id: c["input"]["key_id"].as_str().unwrap().into(),
            purpose: Purpose::Release,
            public_key: STANDARD_NO_PAD
                .decode(c["input"]["public_key_base64"].as_str().unwrap())
                .unwrap(),
            test_only: false,
            organization_artifact_set: Default::default(),
        },
        VerifyOptions {
            now: c["input"]["now"].as_str().unwrap().parse().unwrap(),
            minimum_threshold: 1,
            ..Default::default()
        },
    )
}
#[test]
fn verification_refuses_wrong_scope_rollback_equivocation_and_signature_purpose() {
    let (bytes, key, valid) = fixture();
    let store = TrustStore::new(vec![key.clone()], false).unwrap();
    let verified = store.verify_manifest(&bytes, &valid).unwrap();
    let mut options = Vec::new();
    let mut o = valid.clone();
    o.channel = "enterprise".into();
    options.push(o);
    let mut o = valid.clone();
    o.platform = "windows".into();
    options.push(o);
    let mut o = valid.clone();
    o.architecture = "arm64".into();
    options.push(o);
    let mut o = valid.clone();
    o.current_version = "1.0.0".into();
    options.push(o);
    let mut o = valid.clone();
    o.last_metadata_version = 8;
    options.push(o);
    let mut o = valid.clone();
    o.last_metadata_version = 7;
    o.last_metadata_digest = "wrong".into();
    options.push(o);
    let mut o = valid.clone();
    o.now = "2026-07-31T23:59:59Z".parse().unwrap();
    options.push(o);
    for o in options {
        assert!(store.verify_manifest(&bytes, &o).is_err(), "{o:?}");
    }
    let mut same = valid.clone();
    same.last_metadata_version = 7;
    same.last_metadata_digest = verified.digest;
    assert!(store.verify_manifest(&bytes, &same).is_ok());
    for purpose in [
        Purpose::Entitlement,
        Purpose::Recovery,
        Purpose::AuditChain,
        Purpose::OfflineUpdate,
        Purpose::Organization,
    ] {
        let mut other = key.clone();
        other.purpose = purpose;
        assert!(TrustStore::new(vec![other], false)
            .unwrap()
            .verify_manifest(&bytes, &valid)
            .is_err());
    }
    assert!(TrustStore::new(vec![], false)
        .unwrap()
        .verify_manifest(&bytes, &valid)
        .is_err());
    let mut test_key = key.clone();
    test_key.test_only = true;
    assert!(TrustStore::new(vec![test_key.clone()], false).is_err());
    assert!(TrustStore::new(vec![test_key], true)
        .unwrap()
        .verify_manifest(&bytes, &valid)
        .is_ok());
    assert!(TrustStore::new(vec![key.clone(), key], false).is_err());
}

#[test]
fn malformed_inventory_migration_gates_and_registry_are_rejected_before_signing() {
    let (bytes, _, _) = fixture();
    let original: Value = serde_json::from_slice(&bytes).unwrap();
    let mut invalid = Vec::new();
    for (pointer, value) in [
        ("/schema_version", 2.into()),
        ("/schema_to", 179.into()),
        ("/artifacts/0/id", "../outside".into()),
        ("/artifacts/0/sha256", "A".repeat(64).into()),
        ("/artifacts/0/size", 0.into()),
        ("/artifacts/0/target", "core_mailserverd".into()),
        ("/migrations/0/transaction_required", false.into()),
        ("/migrations/0/class", "contract".into()),
        ("/migrations/0/sha256", "0".repeat(64).into()),
        (
            "/health_gates/preflight",
            serde_json::json!(["arbitrary command"]),
        ),
        ("/signing/threshold", 0.into()),
    ] {
        let mut m = original.clone();
        *m.pointer_mut(pointer).unwrap() = value;
        invalid.push(m);
    }
    let mut no_registry = original.clone();
    no_registry["schema_from"] = 183.into();
    no_registry["schema_to"] = 184.into();
    invalid.push(no_registry);
    for m in invalid {
        assert!(Manifest::parse(&serde_json::to_vec(&m).unwrap()).is_err());
    }
    let mut oversized = bytes;
    oversized.extend(vec![b' '; setjoin_release_format::MAX_DOCUMENT_BYTES]);
    assert!(Manifest::parse(&oversized).is_err());
}

#[test]
fn canonical_timestamps_reject_leap_seconds_like_go() {
    let (bytes, _, _) = fixture();
    let mut m: Value = serde_json::from_slice(&bytes).unwrap();
    m["published_at"] = "2026-07-31T23:59:60Z".into();
    assert!(Manifest::parse(&serde_json::to_vec(&m).unwrap()).is_err());
}

#[test]
fn only_complete_unified_core_is_accepted() {
    let (bytes, _, _) = fixture();
    let original: Value = serde_json::from_slice(&bytes).unwrap();
    let sample_artifact = original["artifacts"][0].clone();
    let make_core = |id: &str, class: &str, target: &str| {
        let mut a = sample_artifact.clone();
        a["id"] = id.into();
        a["class"] = class.into();
        a["target"] = target.into();
        a["cohort"] = "core".into();
        a["media_type"] = "application/octet-stream".into();
        a
    };
    let rebuild = |extra: Vec<Value>, drop_classes: &[&str]| {
        let mut m = original.clone();
        let mut artifacts: Vec<Value> = m["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| !drop_classes.contains(&a["class"].as_str().unwrap()))
            .cloned()
            .collect();
        artifacts.extend(extra);
        artifacts.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        m["artifacts"] = Value::Array(artifacts);
        m
    };

    let retired = [
        ("mailserverd", "core_mailserverd"),
        ("authserverd", "core_authserverd"),
        ("setjoin-gateway", "core_setjoin_gateway"),
        ("setjoin-server", "core_setjoin_server"),
        ("setjoin-auth", "core_setjoin_auth"),
    ];
    let names = ["mailserverd", "authserverd", "setjoin-gateway", "setjoind"];
    let unified = make_core("setjoind", "setjoind", "core_setjoind");
    let good = rebuild(vec![unified.clone()], &names);
    Manifest::parse(&serde_json::to_vec(&good).unwrap()).unwrap();
    for (class, target) in retired {
        let mixed = rebuild(
            vec![unified.clone(), make_core(class, class, target)],
            &names,
        );
        assert!(
            Manifest::parse(&serde_json::to_vec(&mixed).unwrap()).is_err(),
            "{class}"
        );
    }
    for pair in [[retired[3], retired[4]], [retired[0], retired[1]]] {
        for include_unified in [false, true] {
            let mut artifacts: Vec<_> = pair
                .iter()
                .map(|(class, target)| make_core(class, class, target))
                .collect();
            if include_unified {
                artifacts.push(unified.clone());
            }
            let mixed = rebuild(artifacts, &names);
            assert!(
                Manifest::parse(&serde_json::to_vec(&mixed).unwrap()).is_err(),
                "{pair:?}"
            );
        }
    }
    for required in ["setjoind", "mailctl", "webmail"] {
        let mut incomplete = good.clone();
        incomplete["artifacts"]
            .as_array_mut()
            .unwrap()
            .retain(|artifact| artifact["class"] != required);
        assert!(
            Manifest::parse(&serde_json::to_vec(&incomplete).unwrap()).is_err(),
            "{required}"
        );
    }
    let mut misplaced = good;
    for a in misplaced["artifacts"].as_array_mut().unwrap() {
        a["cohort"] = "alternate".into();
    }
    assert!(Manifest::parse(&serde_json::to_vec(&misplaced).unwrap()).is_err());
}
