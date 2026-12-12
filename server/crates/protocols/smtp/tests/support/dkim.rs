//! An independent signer for the public SMTP and mail authentication interfaces.
//! Explicit canonical inputs make changes to whitespace, folding and body
//! length observable. The service uses mail-auth with a different crypto backend.
use base64::{engine::general_purpose::STANDARD, Engine};
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    sha::sha256,
    sign::Signer,
};
use serde_json::{json, Value};

pub const DOMAIN: &str = "dkim.smtp2.test";
pub const FIELDS:&str="From: Alice <sender@dkim.smtp2.test>\r\nTo: alice@smtp1.test\r\nSubject: DKIM fixture\r\nDate: Thu, 10 Sep 2026 10:00:00 +0000\r\n";
pub const BODY: &str = "body line\r\nsecond line\r\n";
const RELAXED:&str="from:Alice <sender@dkim.smtp2.test>\r\nto:alice@smtp1.test\r\nsubject:DKIM fixture\r\ndate:Thu, 10 Sep 2026 10:00:00 +0000\r\n";
pub const QUERY: &str = "txt:sel._domainkey.dkim.smtp2.test";

pub fn message(body: &str) -> String {
    format!("{FIELDS}Message-Id: <smtp2-interop-dkim@remote.test>\r\n\r\n{body}")
}

pub fn rsa() -> PKey<Private> {
    PKey::private_key_from_pem(include_bytes!("../../oracle/auth-fixture/rsa.pem")).unwrap()
}

pub fn dns() -> Value {
    let key = STANDARD.encode(rsa().public_key_to_der().unwrap());
    json!({(QUERY):[format!("v=DKIM1; k=rsa; p={key}")]})
}

/// Construct a standard signature over the four named headers, with the
/// canonical body supplied separately from the transmitted bytes (RFC 6376).
pub fn signed(wire: &str, body: &str, mode: &str, tags: &str, algorithm: &str) -> String {
    let (headers, name) = match mode {
        "simple/simple" => (FIELDS, "DKIM-Signature: "),
        "relaxed/relaxed" => (RELAXED, "dkim-signature:"),
        _ => panic!("unhandled canonicalization"),
    };
    let a = if algorithm == "ed-direct" {
        "ed25519-sha256"
    } else {
        algorithm
    };
    let hash = STANDARD.encode(sha256(body.as_bytes()));
    let signature = format!(
        "v=1; a={a}; c={mode}; d={DOMAIN}; s=sel; {tags}h=from:to:subject:date; bh={hash}; b="
    );
    let canonical = format!("{headers}{name}{signature}");
    let bytes = canonical.as_bytes();
    let result = match algorithm {
        "rsa-sha256" => {
            let key = rsa();
            let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
            signer.sign_oneshot_to_vec(bytes).unwrap()
        }
        "ed-direct" | "ed25519-sha256" => {
            let key = ed_key();
            let mut signer = Signer::new_without_digest(&key).unwrap();
            let digest = sha256(bytes);
            signer
                .sign_oneshot_to_vec(if algorithm == "ed-direct" {
                    bytes
                } else {
                    &digest
                })
                .unwrap()
        }
        _ => panic!("unhandled signing algorithm"),
    };
    format!(
        "DKIM-Signature: {signature}{}\r\n{wire}",
        STANDARD.encode(result)
    )
}
pub fn ed_key() -> PKey<Private> {
    PKey::private_key_from_pem(include_bytes!("../../oracle/auth-fixture/ed25519.pem")).unwrap()
}
pub fn rsa_message() -> String {
    signed(&message(BODY), BODY, "relaxed/relaxed", "", "rsa-sha256")
}
