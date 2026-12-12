//! Train through the public model with independent sparse feature sets and
//! byte-for-byte checks on both the initial seed and the persisted update.
use base64::{engine::general_purpose::STANDARD, Engine};
use setjoin_mail_security::spam_model::Model;

#[path = "../../../../tests/conformance/spam-trainer/reference.rs"]
mod reference;
use reference::SparseModel;

fn message(name: &str) -> Vec<u8> {
    let inputs: std::collections::BTreeMap<String, String> = serde_json::from_str(include_str!(
        "../../../../tests/conformance/spam-trainer/messages.json"
    ))
    .unwrap();
    assert_eq!(inputs.len(), 9);
    STANDARD.decode(&inputs[name]).unwrap()
}

fn verify(
    name: &str,
    user: i64,
    raw: &[u8],
    features: &[&[u8]],
    weight: f64,
    steps: usize,
) -> Vec<u8> {
    let mut reference = SparseModel::new(user, features.iter().copied(), weight);
    let seed = reference.seal();
    let mut model = Model::load(user, &seed).unwrap();
    assert!(
        model.save() == seed,
        "{name}: load/save changed initial coordinates"
    );
    assert_eq!(
        model.score(raw).to_bits(),
        reference.score().to_bits(),
        "{name}: initial probability"
    );
    for n in 0..steps {
        let spam = n % 3 != 0;
        model.train(raw, spam);
        reference.learn(spam);
        assert_eq!(
            model.score(raw).to_bits(),
            reference.score().to_bits(),
            "{name}: score after update {n}"
        );
    }
    let expected = reference.seal();
    let persisted = model.save();
    assert_eq!(persisted.len(), expected.len());
    assert!(
        persisted == expected,
        "{name}: first mismatched byte {:?}",
        persisted.iter().zip(expected).position(|(v, e)| *v != e)
    );
    persisted
}

#[test]
fn weighted_sender_and_offer_features_are_stable_across_updates() {
    let raw = message("offer");
    let tokens: &[&[u8]] = &[
        b"from:sender@example.test",
        b"s:urgent",
        b"s:free",
        b"s:offer",
        b"s:limited",
        b"s:time",
        b"allcaps",
        b"url:example.test:8080",
        b"path:offer now",
        b"path:Win",
        b"ct:html",
        b"w:click",
        b"w:https",
        b"w:shop",
        b"w:example",
        b"w:test",
        b"w:offer",
        b"w:now",
        b"w:win",
        b"w:free",
        b"w:prize",
        b"w:million",
        b"w:from",
        b"w:forged",
        b"w:body",
        b"susp:million",
        b"susp:prize",
        b"susp:click",
        b"susp:free",
        b"susp:offer",
        b"miss:mid",
        b"miss:date",
    ];
    for (user, weight) in (-17..=-11).zip([0.0, 0.1, -0.1, 0.7, -2.3, 700.0, -700.0]) {
        verify(&format!("sender {weight}"), user, &raw, tokens, weight, 23);
    }
}

fn train(name: &str, user: i64, features: &[&[u8]]) -> Vec<u8> {
    verify(name, user, &message(name), features, 0.0, 9)
}

#[test]
fn continuation_of_duplicate_subject_cannot_change_first_subject() {
    let features: &[&[u8]] = &[
        b"s:first",
        b"ct:plain",
        b"w:hello",
        b"w:world",
        b"w:lottery",
        b"susp:lottery",
    ];
    let duplicate = train("duplicate-subject", 8, features);
    let clean=b"Subject: First\nContent-Type: text/plain\nDate:\nMessage-ID:\n\nHello <b>WORLD</b> lottery";
    assert!(duplicate == verify("single subject", 8, clean, features, 0.0, 9));
}

#[test]
fn malformed_headers_body_boundaries_and_raw_path_tokens() {
    train(
        "unicode",
        9,
        &[
            b"from:addr:no address",
            "url:例子.测试".as_bytes(),
            b"path:a",
            b"path:b",
            b"path:C",
            b"w:https",
            b"w:http",
            b"w:test",
            b"w:bad",
            b"w:path",
            b"miss:mid",
            b"miss:date",
        ],
    );
    train("headers-only", 10, &[b"s:body", b"miss:mid", b"miss:date"]);
    train(
        "invalid-utf8",
        11,
        &[b"w:xyz", b"w:abc", b"miss:mid", b"miss:date"],
    );
    train(
        "userinfo",
        12,
        &[
            b"from:x@y.test",
            b"url:example.test",
            b"path:A",
            b"path:..",
            b"path:B",
            b"path:a",
            b"url:x.test",
            b"path:a+b",
            b"w:http",
            b"w:user",
            b"w:example",
            b"w:test",
            b"w:frag",
            b"w:https",
            b"miss:mid",
            b"miss:date",
        ],
    );
}

#[test]
fn simple_lowercase_is_pinned_to_unicode_15() {
    let raw = message("simple-lowercase");
    let uppercase = std::str::from_utf8(&raw)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .strip_prefix("From: ")
        .unwrap();
    assert_eq!(uppercase.chars().count(), 1433);
    // The input enumerates the Unicode 15 simple lowercase sources. For
    // capital I with dot, only the first character of the full mapping applies.
    let lower = uppercase
        .chars()
        .map(|v| v.to_lowercase().next().unwrap())
        .collect::<String>();
    let from = format!("from:addr:{lower}");
    verify(
        "lowercase",
        101,
        &raw,
        &[
            from.as_bytes(),
            b"s:unicode",
            b"w:hello",
            b"w:world",
            b"miss:mid",
            b"miss:date",
        ],
        0.0,
        9,
    );
    // U+1C89 acquired a mapping after Unicode 15.
    train(
        "case-version",
        102,
        &[
            "from:addr:\u{1c89}".as_bytes(),
            b"w:hello",
            b"w:world",
            b"miss:mid",
            b"miss:date",
        ],
    );
}

#[test]
fn host_escaping_literal_addresses_and_case_sensitive_paths() {
    train(
        "url-grammar",
        103,
        &[
            b"s:urls",
            "url:café.test".as_bytes(),
            b"path:escapedHost",
            b"url:pct%.test",
            b"path:percentHost",
            "url:\u{fffd}.invalid".as_bytes(),
            b"path:invalidUtf8",
            b"path:zone",
            b"url:x.test:",
            b"path:emptyPort",
            b"url:host].test",
            b"path:closingBracket",
            b"url:host.test",
            b"path:\xff",
            b"path:a",
            b"path:b",
            b"path:..",
            b"path:KeepCase",
            b"url:h.test",
            b"path:passEsc",
            "url:ho\u{fffd}st.test".as_bytes(),
            b"path:nonAsciiHost",
            b"w:http",
            b"w:caf",
            b"w:test",
            b"w:escapedhost",
            b"w:pct",
            b"w:percenthost",
            b"w:invalid",
            b"w:invalidutf8",
            b"w:user",
            b"w:bad",
            b"w:info",
            b"w:baduser",
            b"w:prefix",
            b"w:badliteral",
            b"w:badipv4",
            b"w:fe80",
            b"w:zone",
            b"w:badzone",
            b"w:unbracketed",
            b"w:abc",
            b"w:badport",
            b"w:badcolons",
            b"w:emptyport",
            b"w:host",
            b"w:closingbracket",
            b"w:escapedslash",
            b"w:keepcase",
            b"w:passesc",
            b"w:nonasciiuser",
            b"w:nonasciihost",
            b"miss:mid",
            b"miss:date",
        ],
    );
}

#[test]
fn sealed_input_rejects_wrong_user_length_version_and_numeric_state() {
    let mut bytes = SparseModel::new(17, [], 0.0).seal();
    assert!(Model::load(18, &bytes).is_err());
    assert!(Model::load(17, &bytes[1..]).is_err());
    for pos in [0, 8, 12] {
        bytes[pos] ^= 1;
        assert!(Model::load(17, &bytes).is_err());
        bytes[pos] ^= 1;
    }
    for (table, invalid) in [(0, f64::NAN), (1, f64::INFINITY), (2, -1.0)] {
        let offset = 16 + table * reference::WIDTH * 8;
        bytes[offset..offset + 8].copy_from_slice(&invalid.to_le_bytes());
        assert!(Model::load(17, &bytes).is_err());
        bytes[offset..offset + 8].fill(0);
    }
}
