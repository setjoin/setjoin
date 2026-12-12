//! Preserve every historical Received-header input and every decoded field.
//! ERR means the parser cannot render an RFC 3339 timestamp. The HTTP layer
//! supplies the empty inbound document in that case.
use setjoin_mail_security::received::{parse_trace, Identity};

#[test]
fn parse_trace_matches_recorded_go() {
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("received_vectors.json")).expect("vectors");
    assert_eq!(vectors.len(), 265);
    let identity = Identity::from_config("mail.test", "internal.example");
    for (index, vector) in vectors.iter().enumerate() {
        let raw = hex(vector["raw"].as_str().expect("input hex"));
        let expected = vector["want"].as_str().expect("expected trace");
        let actual = parse_trace(&raw, &identity);
        if expected == "ERR" {
            assert!(actual.is_none(), "vector {index} should be unrenderable");
            continue;
        }
        let expected: serde_json::Value = serde_json::from_str(expected).expect("valid vector");
        let rendered = actual.unwrap_or_else(|| panic!("missing trace for vector {index}"));
        let actual: serde_json::Value =
            serde_json::from_str(&rendered).expect("valid trace document");
        assert_eq!(expected, actual, "received vector {index}");
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
