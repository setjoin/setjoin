use super::*;
const ID: &str = "00000000-0000-4000-8000-000000000001";
const OTHER: &str = "00000000-0000-4000-8000-000000000002";
const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-02T00:00:00Z";

#[test]
fn exact_window() {
    let mut m = Manifest {
        created_at: START.into(),
        expires_at: END.into(),
        ..Default::default()
    };
    for (raw, ok) in [
        ("2025-12-31T23:59:59.999999Z", false),
        ("2025-12-31T23:59:59Z", false),
        (START, true),
        ("2026-01-01T23:59:59.999999Z", true),
        (END, false),
    ] {
        assert_eq!(check_fresh(&m, instant(raw).unwrap()).is_ok(), ok, "{raw}");
    }
    assert!(check_fresh(&m, Timestamp::UNIX_EPOCH).is_err());
    assert!(!uuid("00000000-0000-0000-0000-000000000000"));
    assert!(!uuid("00000000-0000-4000-8000-00000000000F"));
    m.expires_at = "2026-01-01T01:00:00Z".into();
    assert!(check_fresh(&m, instant(&m.expires_at).unwrap()).is_err());
    m.expires_at = "2026-01-02T00:00:00.000001Z".into();
    assert!(check_fresh(&m, instant(START).unwrap()).is_err());
    for bad in [
        "",
        "2026-01-01 00:00:00Z",
        "2026-01-01T00:00:60Z",
        "1970-01-01T00:00:00Z",
    ] {
        assert!(instant(bad).is_err())
    }
}

fn keys() -> Keys<'static> {
    Keys {
        hmac: &[2; 32],
        protected_key: &[1; 32],
        protected_id: "db",
    }
}

pub(crate) fn expected(e: &Envelope) -> ExpectedSet<'_> {
    ExpectedSet {
        recovery_set_id: ID,
        installation_id: OTHER,
        timeline_id: ID,
        source_release_id: "2026.1.0",
        schema_version: 1,
        manifest_digest: Some(&e.manifest_sha256),
    }
}

pub(crate) async fn verified_fixture() -> (impl Drop, Store, VerifiedSet) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

    let path = std::env::temp_dir().join(format!(
        "setjoin-recovery-{}-{}-{}",
        std::process::id(),
        Timestamp::now().as_nanosecond(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&path).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap()
        }
    }
    let cleanup = Cleanup(path.clone());
    let store = Store::driver("posix", "", "", path.to_str().unwrap(), "", "").unwrap();
    let hash = digest(b"abc");
    let blob = format!("blobs/{hash}");
    store.put(&blob, b"abc".to_vec()).await.unwrap();
    async fn put(store: &Store, key: &str, data: &[u8]) -> Artifact {
        store.put(key, data.to_vec()).await.unwrap();
        artifact(store, key).await.unwrap()
    }
    let inventory = serde_json::json!({
        "type": "incr",
        "timestamp": "20260101T000000Z",
        "hashes": [hash],
        "count": 1,
        "total_size": 3,
    });
    let m = Manifest {
        version: MANIFEST_VERSION,
        recovery_set_id: ID.into(),
        installation_id: OTHER.into(),
        timeline_id: ID.into(),
        source_release_id: "2026.1.0".into(),
        schema_version: 1,
        created_at: START.into(),
        expires_at: END.into(),
        database: put(
            &store,
            &format!("recovery-sets/{ID}/database.dump"),
            b"PGDMP",
        )
        .await,
        database_restore_list: put(
            &store,
            &format!("recovery-sets/{ID}/database.list"),
            b"contents",
        )
        .await,
        blobs: put(
            &store,
            "manifests/incr-20260101T000000Z.json",
            inventory.to_string().as_bytes(),
        )
        .await,
        configuration: put(
            &store,
            "config-20260101T000000Z.json",
            br#"{"k":{"encrypted":true,"value":"\"ciphertext\""}}"#,
        )
        .await,
        protected_key_evidence: ProtectedKey {
            mode: "external".into(),
            key_id: "db".into(),
            fingerprint: digest(&[1; 32]),
        },
        feature_toggle_sha256: digest(b"null"),
        counts: Counts {
            blobs: 1,
            blob_bytes: 3,
            ..Default::default()
        },
        representative_ids: Some(vec![format!("blob:{hash}")]),
    };
    let e = commit(&store, m, &[2; 32]).await.unwrap();
    let verified = verify_for_context(&store, keys(), expected(&e), instant(START).unwrap())
        .await
        .unwrap();
    (cleanup, store, verified)
}

#[tokio::test]
async fn registered_objects_and_context() {
    let (_cleanup, store, verified) = verified_fixture().await;
    let e = verified.envelope();
    let blob = format!("blobs/{}", digest(b"abc"));
    let expected = expected(e);
    let now = instant(START).unwrap();
    for bad in [
        ExpectedSet {
            installation_id: ID,
            ..expected
        },
        ExpectedSet {
            timeline_id: OTHER,
            ..expected
        },
        ExpectedSet {
            source_release_id: "2026.1.1",
            ..expected
        },
        ExpectedSet {
            schema_version: 2,
            ..expected
        },
        ExpectedSet {
            manifest_digest: Some("wrong"),
            ..expected
        },
        ExpectedSet {
            recovery_set_id: "../bad",
            ..expected
        },
    ] {
        assert!(verify_for_context(&store, keys(), bad, now).await.is_err())
    }
    for bad in [
        Keys {
            hmac: &[0; 32],
            ..keys()
        },
        Keys {
            protected_id: "other",
            ..keys()
        },
        Keys {
            protected_key: &[0; 32],
            ..keys()
        },
    ] {
        assert!(verify_for_context(&store, bad, expected, now)
            .await
            .is_err())
    }
    store.put(&blob, b"xyz".to_vec()).await.unwrap();
    assert!(verify_for_context(&store, keys(), expected, now)
        .await
        .is_err());
    store.put(&blob, b"abc".to_vec()).await.unwrap();
    store
        .delete(&e.manifest.database_restore_list.object_key)
        .await
        .unwrap();
    assert!(verify_for_context(&store, keys(), expected, now)
        .await
        .is_err());
}

#[tokio::test]
async fn unrestorable_nul_cannot_replace_recovery_commit() -> Result<(), String> {
    let (_cleanup, store, verified) = verified_fixture().await;
    let marker = format!("recovery-sets/{ID}/manifest.json");
    let previous = store.body_digest(&marker).await?;
    let config = |key: &str, value: &str| {
        json(&serde_json::json!({(key): {"encrypted": false, "value": value}})).into_bytes()
    };
    let literal = config("key", r#""\\u0000""#);
    assert!(serde_json::from_slice::<UniqueConfig>(&literal).is_ok());
    for bytes in [
        config("k\0ey", "1"),
        config("key", r#"{"\u0000":1}"#),
        config("key", r#"["\\\u0000"]"#),
        config("key", r#"{"a":"\u0000","a":1}"#),
    ] {
        let mut m = verified.envelope().manifest.clone();
        store.put(&m.configuration.object_key, bytes).await?;
        m.configuration = artifact(&store, &m.configuration.object_key).await?;
        assert_eq!(
            commit(&store, m, keys().hmac).await.err().as_deref(),
            Some("invalid protected configuration")
        );
        assert_eq!(store.body_digest(&marker).await?, previous);
    }
    Ok(())
}

#[test]
fn configuration_requires_unique_keys_and_jsonb_text() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut sealed = serde_json::json!({
        "format":"setjoin-config-secret","version":1,"keyVersion":1,"sourceKey":"legacy:system",
        "ciphertext":URL_SAFE_NO_PAD.encode([b"EK01".as_slice(), &[0;37]].concat()),
    });
    assert!(protected_value(&sealed));
    sealed["ciphertext"] = "truncated".into();
    assert!(!protected_value(&sealed));
    for invalid in [
        r#"{"x":{"encrypted":true,"value":"ciphertext"}}"#,
        r#"{"x":{"encrypted":true,"value":"null"}}"#,
        r#"{"x":{"value":"42"}}"#,
        r#"{"x":{"encrypted":false,"value":"1"},"x":{"encrypted":false,"value":"2"}}"#,
    ] {
        assert!(serde_json::from_str::<UniqueConfig>(invalid).is_err());
    }
}
