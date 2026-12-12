//! Receiving-domain ARC tests use the active schema and an OpenSSL verifier,
//! independent of the production mail-auth signer.
use super::{
    authentication::PASS,
    mail::{group, Policy, ACCEPT},
    *,
};
use crate::dkim::rsa;
use openssl::{hash::MessageDigest, sha::sha256, sign::Verifier};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug)]
pub(super) enum Key {
    Active,
    Inactive,
    Broken,
    Pkcs8,
}
pub(super) async fn install(owner: &Client, key: Key) {
    let pair = rsa();
    let pem = match key {
        Key::Pkcs8 => pair.private_key_to_pem_pkcs8().unwrap(),
        Key::Broken => b"broken".to_vec(),
        _ => pair.rsa().unwrap().private_key_to_pem().unwrap(),
    };
    let public = String::from_utf8(pair.public_key_to_pem().unwrap()).unwrap();
    let private = String::from_utf8(pem).unwrap();
    let active = !matches!(key, Key::Inactive);
    assert_eq!(owner.execute(
        "INSERT INTO domain_signing_keys(domain_id,selector,algorithm,public_key_pem,private_key_pem,active)
         SELECT id,'current','rsa-sha256',$1,$2,$3 FROM domains WHERE name='smtp1.test'",
         &[&public,&private,&active]
    ).await.unwrap(),1);
}

fn tags(value: &str) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();
    for pair in value.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (name, val) = pair.split_once('=').unwrap();
        assert!(
            tags.insert(name.to_owned(), val.replace(' ', "")).is_none(),
            "duplicate {name}"
        );
    }
    assert_eq!(tags["i"], "1");
    assert_eq!(tags["a"], "rsa-sha256");
    assert_eq!(tags["d"], "smtp1.test");
    assert_eq!(tags["s"], "current");
    tags
}

fn verify_signed(data: &str, field: &str, value: &str, sig: &str) {
    let (before, after) = value.split_once("b=").unwrap();
    let tail = after.find(';').map_or("", |i| &after[i..]);
    let input = format!("{data}{field}:{before}b={tail}");
    let pair = rsa();
    let mut verifier = Verifier::new(MessageDigest::sha256(), &pair).unwrap();
    assert!(
        verifier
            .verify_oneshot(&STANDARD.decode(sig).unwrap(), input.as_bytes())
            .unwrap(),
        "invalid {field}"
    );
}

pub(super) fn verified(original: &[u8], blobs: &Blobs) -> Vec<u8> {
    let objects = blobs.0.lock().unwrap();
    assert_eq!(objects.len(), 1);
    let stored = STANDARD.decode(objects.values().next().unwrap()).unwrap();
    let prefix = stored
        .strip_suffix(original)
        .expect("sealing changed original message");
    let mut raw_fields = vec![];
    for line in std::str::from_utf8(prefix)
        .unwrap()
        .strip_suffix("\r\n")
        .unwrap()
        .split("\r\n")
    {
        if line.starts_with([' ', '\t']) {
            let last: &mut String = raw_fields.last_mut().unwrap();
            last.push_str(line);
        } else {
            raw_fields.push(line.to_owned());
        }
    }
    let [seal, ams, aar]: [String; 3] = raw_fields.try_into().expect("exactly one new ARC set");
    let relaxed = |line: &str, field: &str| {
        line.strip_prefix(field)
            .unwrap()
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let seal = relaxed(&seal, "ARC-Seal:");
    let ams = relaxed(&ams, "ARC-Message-Signature:");
    let aar = relaxed(&aar, "ARC-Authentication-Results:");
    for result in [
        "i=1; mailserver;",
        "spf=pass",
        "dmarc=pass",
        "sender@dmarc.smtp2.test",
        "header.from=dmarc.smtp2.test",
    ] {
        assert!(aar.contains(result), "missing {result} in {aar}");
    }
    let seal_tags = tags(&seal);
    assert_eq!(seal_tags["cv"], "none");
    let data = format!("arc-authentication-results:{aar}\r\narc-message-signature:{ams}\r\n");
    verify_signed(&data, "arc-seal", &seal, &seal_tags["b"]);
    let ams_tags = tags(&ams);
    assert_eq!(ams_tags["c"], "relaxed/relaxed");
    let (head, body) = std::str::from_utf8(original)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap();
    assert_eq!(ams_tags["bh"], STANDARD.encode(sha256(body.as_bytes())));
    let mut expected = BTreeSet::from([
        "from",
        "to",
        "subject",
        "date",
        "message-id",
        "mime-version",
        "content-type",
    ]);
    let mut data = String::new();
    for name in ams_tags["h"].to_ascii_lowercase().split(':') {
        assert!(expected.remove(name), "unexpected {name}");
        for line in head.split("\r\n") {
            let (key, value) = line.split_once(':').unwrap();
            if key.eq_ignore_ascii_case(name) {
                data.push_str(&format!("{name}:{}\r\n", value.trim()));
            }
        }
    }
    assert!(expected.is_empty(), "missing ARC coverage {expected:?}");
    verify_signed(&data, "arc-message-signature", &ams, &ams_tags["b"]);
    [prefix, original].concat()
}

const ACTIVE: Policy = Policy {
    arc_key: Some(Key::Active),
    ..PASS
};
const SEALED: Policy = Policy {
    sealed: true,
    ..ACTIVE
};

#[tokio::test]
async fn only_active_receiving_keys_seal_first_sets() {
    group(
        include_str!("../../../oracle/arc-requests.json"),
        &[
            ("no-receiving-key", PASS),
            ("active-rsa-pkcs1", SEALED),
            (
                "inactive-key",
                Policy {
                    arc_key: Some(Key::Inactive),
                    ..PASS
                },
            ),
            (
                "malformed-pem",
                Policy {
                    arc_key: Some(Key::Broken),
                    ..PASS
                },
            ),
            (
                "active-rsa-pkcs8",
                Policy {
                    arc_key: Some(Key::Pkcs8),
                    ..SEALED
                },
            ),
            ("arc-toggle-off", ACTIVE),
            (
                "dmarc-toggle-off-implies-no-arc",
                Policy {
                    spf: "pass",
                    arc_key: Some(Key::Active),
                    ..ACCEPT
                },
            ),
            ("incomplete-set", ACTIVE),
            ("lowercase-seal", ACTIVE),
            ("arc-seal-in-body", SEALED),
        ],
        false,
    )
    .await;
}

#[tokio::test]
async fn malformed_sets_are_never_extended() {
    group(
        include_str!("../../../oracle/arc-bounds-requests.json"),
        &[
            ("max-i64", ACTIVE),
            ("above-i64", ACTIVE),
            ("numeric-prefix", ACTIVE),
        ],
        false,
    )
    .await;
}
