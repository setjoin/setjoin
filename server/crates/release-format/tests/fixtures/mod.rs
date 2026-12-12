//! Native signed test inputs. Signatures and hashes were computed independently
//! using Python cryptography Ed25519 with the public synthetic seed below.
use serde_json::{json, Value};

pub fn vectors() -> Value {
    let raw = include_str!("release.json").trim_end();
    let canonical = raw.replace("\"signatures\":[]", "\"signatures\":null");
    let signed = raw.replace(
        "\"signatures\":[]",
        r#""signatures":[{"key_id":"fixture-key","algorithm":"ed25519","value":"1Ftyp4Wkk4hrtdcYH4YV82SFWxufh+q4Adp/YLLNlrJg02QXg3AvPnZExRkyx/N49C5q6MZKcJXcBAfKPhMADA"}]"#,
    );
    let positive = json!({"accepted":true,"canonical":canonical,"sha256":"d4ce37ec0755f6ac1522e725156617e0212c492d83af0694ce99c4c6202b1526","signer_key_ids":["fixture-key"]});
    let mut cases = vec![json!({
        "name":"sign_manifest",
        "input":{"document":raw,"operation":"sign_manifest","key_id":"fixture-key","seed_utf8":"0123456789abcdef0123456789abcdef"},
        "output":{"document":signed}
    })];
    for (name, bytes, accepted) in [
        ("signed_manifest", signed.clone(), true),
        ("whitespace", format!(" \n{signed}\t"), true),
        ("expiry_boundary", signed.clone(), false),
        ("verifier_threshold", signed.clone(), false),
        (
            "tampered_version",
            signed.replace("\"version\":\"2.1.0\"", "\"version\":\"2.1.1\""),
            false,
        ),
        (
            "unknown_field",
            signed.replacen('{', "{\"unexpected\":true,", 1),
            false,
        ),
        (
            "duplicate_key",
            signed.replacen('{', "{\"schema_version\":1,", 1),
            false,
        ),
        ("malformed_json", "{".into(), false),
    ] {
        let now = if name == "expiry_boundary" {
            "2026-08-08T00:00:00Z"
        } else {
            "2026-08-02T00:00:00Z"
        };
        let threshold = if name == "verifier_threshold" { 2 } else { 1 };
        let expected = if accepted {
            positive.clone()
        } else {
            json!({"accepted":false})
        };
        cases.push(json!({"name":name,"input":{"operation":"verify_manifest","document":bytes,"key_id":"fixture-key","minimum_threshold":threshold,"now":now,"public_key_base64":"I7xUkSwebpLEqGglyGfif/3FVb/71CRPF6Jqv//ull0"},"output":expected}));
    }
    for (name, content, size, error) in [
        ("artifact_sha256", "abc", 3, ""),
        (
            "artifact_hash_mismatch",
            "abd",
            3,
            "artifact \"fixture\" digest mismatch",
        ),
        (
            "artifact_size_mismatch",
            "abc",
            4,
            "artifact \"fixture\" size mismatch: read 3 of 4 bytes",
        ),
    ] {
        cases.push(json!({"name":name,"input":{"operation":"verify_artifact","content_utf8":content,"size":size,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},"output":{"accepted":error.is_empty(),"error":error}}));
    }
    json!({"cases":cases})
}
