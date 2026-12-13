use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn threshold_binds_exact_bytes_and_distinct_production_keys() {
    let data = br#"{"version":"2027.1.0"}"#;
    let mut keys = Vec::new();
    let mut signatures = Vec::new();
    for i in 1..=2 {
        let key = Ed25519KeyPair::from_seed_unchecked(&[i; 32]).unwrap();
        keys.push(json!({"id":i.to_string(),"algorithm":"ed25519","public_key":STANDARD_NO_PAD.encode(key.public_key().as_ref()),"test_only":true}));
        signatures.push(json!({"keyId":i.to_string(),"signature":STANDARD_NO_PAD.encode(key.sign(data).as_ref())}));
    }
    let mut doc = json!({"schema_version":1,"purpose":"release","keys":keys});
    let raw = doc.to_string();
    assert!(roots(raw.as_bytes(), false).is_err());
    let trust = roots(raw.as_bytes(), true).unwrap();
    let sig = serde_json::to_vec(&signatures).unwrap();
    authenticate(&trust, data, &sig).unwrap();
    assert!(authenticate(&trust, &[&data[..], b" "].concat(), &sig).is_err());
    assert!(authenticate(&trust, data, &serde_json::to_vec(&signatures[..1]).unwrap()).is_err());
    signatures[1] = signatures[0].clone();
    assert!(authenticate(&trust, data, &serde_json::to_vec(&signatures).unwrap()).is_err());
    doc["keys"][1]["public_key"] = doc["keys"][0]["public_key"].clone();
    assert!(roots(doc.to_string().as_bytes(), true).is_err());
    assert!(strict::<Vec<Signature>>(br#"[{"keyId":"a","keyId":"b","signature":"x"}]"#).is_err());
    assert!(strict::<Vec<Signature>>(br#"[{"keyId":"a","signature":"x","extra":true}]"#).is_err());
}
#[test]
fn validity_and_boundaries_are_numeric() {
    let start = "2027-01-01T00:00:00Z";
    let end = "2027-01-02T00:00:00Z";
    assert!(lifetime(start, end, timestamp(start).unwrap(), false).is_ok());
    assert!(lifetime(start, end, timestamp(end).unwrap(), false).is_err());
    assert!(lifetime(
        start,
        end,
        timestamp("2026-12-31T23:59:59Z").unwrap(),
        false
    )
    .is_err());
    assert!(timestamp("2027-01-01 00:00:00Z").is_err());
    for bad in ["0.0.0", "v2027.1.0", "2027.01.0", "2027.1.01", "2027.13.1"] {
        assert!(version(bad).is_err())
    }
    assert!(version("2027.10.0").unwrap() > version("2027.9.20").unwrap());
}

#[test]
fn production_policy_rejects_other_purposes_and_nested_extras() {
    let key = |id: u8| {
        json!({
            "id": id.to_string(), "algorithm":"ed25519",
            "public_key":STANDARD_NO_PAD.encode([id;32])
        })
    };
    let mut doc = json!({"schema_version":1,"purpose":"release","keys":[key(1),key(2)]});
    assert!(roots(doc.to_string().as_bytes(), false).is_ok());
    doc["purpose"] = json!("client");
    assert!(roots(doc.to_string().as_bytes(), false).is_err());
    doc["purpose"] = json!("release");
    doc["keys"][0]["algorithm"] = json!("other");
    assert!(roots(doc.to_string().as_bytes(), false).is_err());
    doc["keys"][0] = key(1);
    doc["keys"][0]["unexpected"] = json!(true);
    assert!(roots(doc.to_string().as_bytes(), false).is_err());
}
