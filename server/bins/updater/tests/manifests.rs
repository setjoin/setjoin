use serde_json::{json, Value};
use std::{fs, process::Command};

#[test]
fn updater_accepts_and_rejects_recorded_go_manifests() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/shared-vectors/goldens/release.json"
    ))
    .unwrap();
    let temp = tempfile::tempdir().unwrap();
    for case in corpus["cases"].as_array().unwrap() {
        let i = &case["input"];
        if i["operation"] != "verify_manifest" {
            continue;
        }
        fs::write(
            temp.path().join("manifest.json"),
            i["document"].as_str().unwrap(),
        )
        .unwrap();
        let roots = json!({"schema_version":1,"purpose":"release","keys":[{
            "id":i["key_id"],"algorithm":"ed25519","public_key":i["public_key_base64"]
        }]});
        fs::write(temp.path().join("roots.json"), roots.to_string()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
            .args(["verify", "--manifest"])
            .arg(temp.path().join("manifest.json"))
            .arg("--trust-roots")
            .arg(temp.path().join("roots.json"))
            .arg("--now")
            .arg(i["now"].as_str().unwrap())
            .arg("--minimum-threshold")
            .arg(i["minimum_threshold"].to_string())
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            case["output"]["accepted"].as_bool().unwrap(),
            "{}: {}",
            case["name"],
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() {
            let actual: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(actual["sha256"], case["output"]["sha256"]);
            assert_eq!(actual["canonical"], case["output"]["canonical"]);
            assert_eq!(actual["signer_key_ids"], case["output"]["signer_key_ids"]);
            // The same signed bytes under a different trust root must fail.
            let wrong = roots
                .to_string()
                .replace(i["key_id"].as_str().unwrap(), "wrong-key");
            fs::write(temp.path().join("roots.json"), wrong).unwrap();
            assert!(!Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
                .args(["verify", "--manifest"])
                .arg(temp.path().join("manifest.json"))
                .arg("--trust-roots")
                .arg(temp.path().join("roots.json"))
                .arg("--now")
                .arg(i["now"].as_str().unwrap())
                .args(["--minimum-threshold", "1"])
                .output()
                .unwrap()
                .status
                .success());
        }
    }
}

#[test]
fn updater_manifest_policy_matches_frozen_go_wrong_keys_and_rollback() {
    let corpus: Value = serde_json::from_str(include_str!("goldens/manifest-policy.json")).unwrap();
    let temp = tempfile::tempdir().unwrap();
    for case in corpus["cases"].as_array().unwrap() {
        fs::write(
            temp.path().join("manifest.json"),
            case["manifest"].to_string(),
        )
        .unwrap();
        fs::write(temp.path().join("roots.json"), case["roots"].to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"));
        command
            .args(["verify", "--manifest"])
            .arg(temp.path().join("manifest.json"))
            .arg("--trust-roots")
            .arg(temp.path().join("roots.json"));
        for flag in case["flags"].as_array().unwrap() {
            command.arg(flag.as_str().unwrap());
        }
        let output = command.output().unwrap();
        assert_eq!(
            output.status.success(),
            case["output"]["accepted"].as_bool().unwrap(),
            "{}: {}",
            case["name"],
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() {
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result, case["output"], "{}", case["name"]);
        } else {
            assert_eq!(
                String::from_utf8(output.stderr).unwrap().trim(),
                case["output"]["error"].as_str().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
}

#[test]
fn updater_verify_enforces_not_after_and_anti_replay_with_rollback_exemption() {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use setjoin_release_format::Manifest;

    let temp = tempfile::tempdir().unwrap();
    let doc: Value = serde_json::from_str(include_str!(
        "../../../crates/release-format/tests/goldens/updater-fixtures.json"
    ))
    .unwrap();
    let mut mv = doc["samples"][0]["manifest"].clone();
    mv["release_id"] = "rel-not-after-2.1.0".into();
    mv["version"] = "2.1.0".into();
    mv["published_at"] = "2026-11-01T00:00:00Z".into();
    mv["expires_at"] = "2026-12-01T00:00:00Z".into();
    mv["not_after"] = "2026-11-10T00:00:00Z".into();
    mv["signing"]["threshold"] = 2.into();
    mv["signatures"] = Value::Null;

    let k1 = Ed25519KeyPair::from_seed_unchecked(&[31u8; 32]).unwrap();
    let k2 = Ed25519KeyPair::from_seed_unchecked(&[37u8; 32]).unwrap();
    let mut manifest = Manifest::parse(&serde_json::to_vec(&mv).unwrap()).unwrap();
    manifest
        .sign_with("key-1", |b| Ok(k1.sign(b).as_ref().to_vec()))
        .unwrap();
    manifest
        .sign_with("key-2", |b| Ok(k2.sign(b).as_ref().to_vec()))
        .unwrap();
    fs::write(
        temp.path().join("manifest.json"),
        manifest.marshal().unwrap(),
    )
    .unwrap();
    let roots = json!({
        "schema_version": 1,
        "purpose": "release",
        "keys": [
            {"id": "key-1", "algorithm": "ed25519", "public_key": STANDARD_NO_PAD.encode(k1.public_key().as_ref())},
            {"id": "key-2", "algorithm": "ed25519", "public_key": STANDARD_NO_PAD.encode(k2.public_key().as_ref())}
        ]
    });
    fs::write(temp.path().join("roots.json"), roots.to_string()).unwrap();

    // 1. Fresh (now <= not_after) passes.
    let ok = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
        .args(["verify", "--manifest"])
        .arg(temp.path().join("manifest.json"))
        .arg("--trust-roots")
        .arg(temp.path().join("roots.json"))
        .args(["--now", "2026-11-10T00:00:00Z"])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // 2. Expired past not_after (even before expires_at) fails.
    let expired = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
        .args(["verify", "--manifest"])
        .arg(temp.path().join("manifest.json"))
        .arg("--trust-roots")
        .arg(temp.path().join("roots.json"))
        .args(["--now", "2026-11-10T00:00:01Z"])
        .output()
        .unwrap();
    assert!(!expired.status.success());
    assert!(String::from_utf8_lossy(&expired.stderr).contains("expired"));

    // 3. Older than installed version fails without --rollback...
    let downgrade = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
        .args(["verify", "--manifest"])
        .arg(temp.path().join("manifest.json"))
        .arg("--trust-roots")
        .arg(temp.path().join("roots.json"))
        .args([
            "--now",
            "2026-11-05T00:00:00Z",
            "--installed-version",
            "2.2.0",
        ])
        .output()
        .unwrap();
    assert!(!downgrade.status.success());
    assert!(String::from_utf8_lossy(&downgrade.stderr).contains("older than installed"));

    // 4. ...and succeeds when --rollback is explicitly passed.
    let rollback = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
        .args(["verify", "--manifest"])
        .arg(temp.path().join("manifest.json"))
        .arg("--trust-roots")
        .arg(temp.path().join("roots.json"))
        .args([
            "--now",
            "2026-11-05T00:00:00Z",
            "--installed-version",
            "2.2.0",
            "--rollback",
        ])
        .output()
        .unwrap();
    assert!(
        rollback.status.success(),
        "{}",
        String::from_utf8_lossy(&rollback.stderr)
    );
}
