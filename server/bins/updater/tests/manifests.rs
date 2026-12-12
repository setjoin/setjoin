#[path = "../../../crates/release-format/tests/fixtures/mod.rs"]
mod fixtures;
use serde_json::{json, Value};
use std::{fs, process::Command};

#[test]
fn updater_accepts_and_rejects_signed_manifests() {
    let corpus: Value = fixtures::vectors();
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
fn updater_manifest_policy_rejects_wrong_keys_tampering_and_rollback() {
    let doc: Value = serde_json::from_str(include_str!(
        "../../../crates/release-format/tests/fixtures/updater-manifests.json"
    ))
    .unwrap();
    let sample = &doc["samples"][0];
    let temp = tempfile::tempdir().unwrap();
    const SIGNATURE: &str = "release signature threshold not met";
    let digest = "f".repeat(64);
    for (name, args, error) in [
        ("fixture-success", vec![], None),
        ("wrong-key-id", vec![], Some(SIGNATURE)),
        ("wrong-public-key", vec![], Some(SIGNATURE)),
        ("tampered-manifest", vec![], Some(SIGNATURE)),
        (
            "metadata-rollback",
            vec!["--last-metadata-version", "2"],
            Some("release metadata rollback detected"),
        ),
        (
            "metadata-equivocation",
            vec![
                "--last-metadata-version",
                "1",
                "--last-metadata-digest",
                &digest,
            ],
            Some("release metadata equivocation detected"),
        ),
        (
            "wrong-channel",
            vec!["--channel", "enterprise"],
            Some("wrong release channel"),
        ),
        (
            "wrong-architecture",
            vec!["--architecture", "arm64"],
            Some("wrong architecture"),
        ),
        ("production-threshold", vec![], Some(SIGNATURE)),
    ] {
        let mut manifest = sample["manifest"].clone();
        let mut roots = json!({"schema_version":1,"purpose":"release","keys":[{
            "id":sample["key_id"],"algorithm":"ed25519","public_key":sample["public_key"],"test_only":true
        }]});
        let mut threshold = "1";
        match name {
            "wrong-key-id" => roots["keys"][0]["id"] = "wrong-key".into(),
            "wrong-public-key" => {
                roots["keys"][0]["public_key"] =
                    "yFOtDwzSthmuqSzuxP1Wok1kmdWEznklfkXP2BObYKc".into()
            }
            "tampered-manifest" => manifest["version"] = "9.9.9".into(),
            "production-threshold" => threshold = "2",
            _ => {}
        }
        fs::write(temp.path().join("manifest.json"), manifest.to_string()).unwrap();
        fs::write(temp.path().join("roots.json"), roots.to_string()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
            .args(["verify", "--manifest"])
            .arg(temp.path().join("manifest.json"))
            .arg("--trust-roots")
            .arg(temp.path().join("roots.json"))
            .args([
                "--allow-test-roots",
                "--now",
                "2026-11-05T00:00:00Z",
                "--minimum-threshold",
                threshold,
            ])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            error.is_none(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if let Some(error) = error {
            assert_eq!(
                String::from_utf8(output.stderr).unwrap().trim(),
                error,
                "{name}"
            );
        } else {
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                result,
                json!({"accepted":true, "sha256":"6272b694e69c19e99089f5c1de9d93eedf79f657926a2e3700c2301138db0710", "canonical":sample["canonical"],"signer_key_ids":[sample["key_id"]]})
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
        "../../../crates/release-format/tests/fixtures/updater-manifests.json"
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

#[test]
fn updater_fetch_cli_supports_execution_config_and_mirror_precedence() {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use setjoin_release_format::{sha256, Manifest};
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        sync::Arc,
        thread,
    };

    fn start_server(routes: BTreeMap<String, (u16, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes = Arc::new(routes);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let routes = Arc::clone(&routes);
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = routes
                        .get(path)
                        .cloned()
                        .unwrap_or_else(|| (404, b"not found".to_vec()));
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let hdr = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&body);
                });
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    let rid = "rel-exec-cfg-2.2.0";
    let temp = tempfile::tempdir().unwrap();
    let doc: Value = serde_json::from_str(include_str!(
        "../../../crates/release-format/tests/fixtures/updater-manifests.json"
    ))
    .unwrap();
    let mut mv = doc["samples"][0]["manifest"].clone();
    mv["release_id"] = rid.into();
    mv["version"] = "2.2.0".into();
    mv["published_at"] = "2026-11-01T00:00:00Z".into();
    mv["expires_at"] = "2026-12-01T00:00:00Z".into();
    mv["not_after"] = "2026-11-20T00:00:00Z".into();
    mv["signing"]["threshold"] = 2.into();
    mv["signatures"] = Value::Null;

    let mut bodies = BTreeMap::new();
    for a in mv["artifacts"].as_array_mut().unwrap() {
        let id = a["id"].as_str().unwrap().to_owned();
        let data = format!("cli-fetch-{id}").into_bytes();
        a["size"] = (data.len() as u64).into();
        a["sha256"] = sha256(&data).into();
        bodies.insert(id, data);
    }

    let k1 = Ed25519KeyPair::from_seed_unchecked(&[41u8; 32]).unwrap();
    let k2 = Ed25519KeyPair::from_seed_unchecked(&[43u8; 32]).unwrap();
    let mut manifest = Manifest::parse(&serde_json::to_vec(&mv).unwrap()).unwrap();
    manifest
        .sign_with("key-1", |b| Ok(k1.sign(b).as_ref().to_vec()))
        .unwrap();
    manifest
        .sign_with("key-2", |b| Ok(k2.sign(b).as_ref().to_vec()))
        .unwrap();
    let raw_manifest = manifest.marshal().unwrap();

    let mut good_routes = BTreeMap::new();
    good_routes.insert(format!("/{rid}/manifest.json"), (200, raw_manifest));
    for (id, body) in &bodies {
        good_routes.insert(format!("/{rid}/{id}"), (200, body.clone()));
    }
    let cfg_mirror_url = start_server(good_routes.clone());
    let env_mirror_url = start_server(good_routes.clone());
    let cli_mirror_url = start_server(good_routes.clone());
    let origin_url = start_server(good_routes);

    let roots = json!({
        "schema_version": 1,
        "purpose": "release",
        "keys": [
            {"id": "key-1", "algorithm": "ed25519", "public_key": STANDARD_NO_PAD.encode(k1.public_key().as_ref())},
            {"id": "key-2", "algorithm": "ed25519", "public_key": STANDARD_NO_PAD.encode(k2.public_key().as_ref())}
        ]
    });
    fs::write(temp.path().join("roots.json"), roots.to_string()).unwrap();

    let exec_cfg = temp.path().join("execution.json");
    fs::write(
        &exec_cfg,
        json!({
            "version": 1,
            "enabled": false,
            "releaseOrigin": origin_url,
            "releaseMirrors": [cfg_mirror_url]
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&exec_cfg, fs::Permissions::from_mode(0o600)).unwrap();

    // 1. --execution-config provides releaseOrigin + releaseMirrors when --origin/--mirrors/env are omitted.
    let dest1 = temp.path().join("out-cfg");
    let out1 = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
        .args(["fetch", "--execution-config"])
        .arg(&exec_cfg)
        .args(["--release-id", rid, "--trust-roots"])
        .arg(temp.path().join("roots.json"))
        .arg("--dest")
        .arg(&dest1)
        .args(["--now", "2026-11-10T00:00:00Z"])
        .env_remove("SETJOIN_RELEASE_MIRRORS")
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(
        j1["manifest_source"]
            .as_str()
            .unwrap()
            .trim_end_matches('/'),
        cfg_mirror_url
    );

    // 2. SETJOIN_RELEASE_MIRRORS takes precedence over execution.json releaseMirrors.
    let dest2 = temp.path().join("out-env");
    let out2 = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
        .args(["fetch", "--execution-config"])
        .arg(&exec_cfg)
        .args(["--release-id", rid, "--trust-roots"])
        .arg(temp.path().join("roots.json"))
        .arg("--dest")
        .arg(&dest2)
        .args(["--now", "2026-11-10T00:00:00Z"])
        .env("SETJOIN_RELEASE_MIRRORS", &env_mirror_url)
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "{}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let j2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(
        j2["manifest_source"]
            .as_str()
            .unwrap()
            .trim_end_matches('/'),
        env_mirror_url
    );

    // 3. --mirrors takes precedence over SETJOIN_RELEASE_MIRRORS and execution.json.
    let dest3 = temp.path().join("out-cli");
    let out3 = Command::new(env!("CARGO_BIN_EXE_setjoin-updater"))
        .args(["fetch", "--execution-config"])
        .arg(&exec_cfg)
        .args([
            "--mirrors",
            &cli_mirror_url,
            "--release-id",
            rid,
            "--trust-roots",
        ])
        .arg(temp.path().join("roots.json"))
        .arg("--dest")
        .arg(&dest3)
        .args(["--now", "2026-11-10T00:00:00Z"])
        .env("SETJOIN_RELEASE_MIRRORS", &env_mirror_url)
        .output()
        .unwrap();
    assert!(
        out3.status.success(),
        "{}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let j3: Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(
        j3["manifest_source"]
            .as_str()
            .unwrap()
            .trim_end_matches('/'),
        cli_mirror_url
    );
}
