//! OIDC Core 3.1.3.6, 3.3.2.11 and RFC 7518 section 3.4.
//! OpenSSL signs and verifies independently of ring. Hash vectors use the
//! left half of .NET SHA256 and SHA384 on ASCII "access" and "code".
use super::*;
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, PointConversionForm},
    ecdsa::EcdsaSig,
    nid::Nid,
    pkey::{PKey, Private},
    sha::{sha256, sha384},
};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
};

struct KeyFiles(PathBuf);

impl KeyFiles {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("oidc-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    fn install_ec(&self, curve: Nid) -> PKey<Private> {
        let group = EcGroup::from_curve_name(curve).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        fs::write(
            self.0.join("private"),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        key
    }

    fn load(&self) -> Result<SigningKey, String> {
        SigningKey::load(
            self.0.join("private").to_str().unwrap(),
            self.0.join("public").to_str().unwrap(),
        )
    }
}

impl Drop for KeyFiles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn es384_signer() -> SigningKey {
    let files = KeyFiles::new();
    files.install_ec(Nid::SECP384R1);
    files.load().unwrap()
}

fn assert_discovery(key: &SigningKey, algorithm: &str) {
    let doc: Value = serde_json::from_str(&key.discovery("op.test")).unwrap();
    assert_eq!(doc["issuer"], "https://op.test");
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        json!([algorithm])
    );
    for endpoint in ["introspection", "revocation"] {
        assert_eq!(
            doc[format!("{endpoint}_endpoint_auth_signing_alg_values_supported")],
            json!(["RS256"])
        );
    }
}

fn assert_id_links(key: &SigningKey, at_hash: &str, c_hash: &str) {
    let reply = TokenReply {
        access: "access".into(),
        id: String::new(),
        refresh: String::new(),
        validity: 300,
        scopes: vec!["openid".into()],
    };
    for code in ["code", ""] {
        let claims = reply
            .id_token_claims(
                "https://op.test",
                "client",
                ActorId::new(42).unwrap(),
                key,
                code,
            )
            .unwrap();
        let token = key.sign(&claims).unwrap();
        let verified = key.verify(&token).unwrap();
        assert_eq!(verified["at_hash"], at_hash);
        if code.is_empty() {
            assert!(verified.get("c_hash").is_none());
        } else {
            assert_eq!(verified["c_hash"], c_hash);
        }
    }
}

#[test]
fn missing_private_key_generates_rsa_and_reopens_with_rs256_links() {
    let files = KeyFiles::new();
    let key = files.load().unwrap();
    let jwks: Value = serde_json::from_str(&key.jwks()).unwrap();
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
    let jwk = &jwks["keys"][0];
    assert_eq!(jwk["kty"], "RSA");
    assert_eq!(jwk["alg"], "RS256");
    assert_eq!(jwk["e"], "AQAB");
    assert_eq!(B64.decode(jwk["n"].as_str().unwrap()).unwrap().len(), 256);
    assert_discovery(&key, "RS256");
    assert_id_links(&key, "oFYf1knNtrqnhAVfBRuteQ", "VpTQii5T_8rgwxA-Wtb2Bw");
    let token = key.sign(&json!({"sub":"42"})).unwrap();
    assert_eq!(files.load().unwrap().verify(&token).unwrap()["sub"], "42");
    assert!(es384_signer().verify(&token).is_none());
}

#[test]
fn p384_file_publishes_one_pinned_key_and_issues_es384_tokens() {
    let files = KeyFiles::new();
    let private = files.install_ec(Nid::SECP384R1);
    let before = fs::read(files.0.join("private")).unwrap();
    let key = files.load().unwrap();
    assert_discovery(&key, "ES384");
    assert_id_links(
        &key,
        "SeGOaEgS6QNKbB7vkLM3y8nujeY4Ple3",
        "AzKOq95bWVDxjAKcy2yGAwrfulZCkcSh",
    );
    let public = PKey::public_key_from_pem(&fs::read(files.0.join("public")).unwrap()).unwrap();
    let spki = public.public_key_to_der().unwrap();
    assert_eq!(spki, private.public_key_to_der().unwrap());
    let kid = B64.encode(sha256(&spki));
    let ec = public.ec_key().unwrap();
    let point = ec
        .public_key()
        .to_bytes(
            ec.group(),
            PointConversionForm::UNCOMPRESSED,
            &mut BigNumContext::new().unwrap(),
        )
        .unwrap();
    let jwks: Value = serde_json::from_str(&key.jwks()).unwrap();
    assert_eq!(
        jwks,
        json!({"keys":[{
            "use":"sig", "kty":"EC", "kid":kid, "alg":"ES384", "crv":"P-384",
            "x": B64.encode(&point[1..49]), "y": B64.encode(&point[49..97])
        }]})
    );
    let claims = json!({"iss":"https://op.test", "sub":"42", "jti":"abc", "exp":i64::MAX});
    let token = key.sign(&claims).unwrap();
    let (input, signature) = token.rsplit_once('.').unwrap();
    let (header, _) = input.split_once('.').unwrap();
    let header: Value = serde_json::from_slice(&B64.decode(header).unwrap()).unwrap();
    assert_eq!(header, json!({"alg":"ES384","typ":"JWT","kid":kid}));
    let raw = B64.decode(signature).unwrap();
    assert_eq!(raw.len(), 96);
    let sig = EcdsaSig::from_private_components(
        BigNum::from_slice(&raw[..48]).unwrap(),
        BigNum::from_slice(&raw[48..]).unwrap(),
    )
    .unwrap();
    assert!(sig.verify(&sha384(input.as_bytes()), &ec).unwrap());
    let reopened = files.load().unwrap();
    assert_eq!(reopened.jwks(), key.jwks());
    assert_eq!(reopened.verify(&token), Some(claims));
    let cipher = CodeCipher::new(b"test").unwrap();
    assert!(access(&reopened, &cipher, "https://op.test", &token).is_some());
    assert!(access(&reopened, &cipher, "https://wrong.test", &token).is_none());
    assert!(reopened
        .verify(&format!("{input}.{}", B64.encode(&raw[..64])))
        .is_none());
    assert!(fs::read(files.0.join("private")).unwrap() == before);
    for (file, mode) in [("private", 0o600), ("public", 0o644)] {
        assert_eq!(
            fs::metadata(files.0.join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            mode
        );
    }
}

#[test]
fn valid_p384_signatures_require_the_configured_algorithm_and_key_id() {
    let files = KeyFiles::new();
    let key = files.install_ec(Nid::SECP384R1);
    let signer = files.load().unwrap();
    let kid = B64.encode(sha256(&key.public_key_to_der().unwrap()));
    let signed = |header: &str| {
        let input = format!("{}.{}", B64.encode(header), B64.encode(br#"{"sub":"42"}"#));
        let sig = EcdsaSig::sign(&sha384(input.as_bytes()), &key.ec_key().unwrap()).unwrap();
        let mut raw = sig.r().to_vec_padded(48).unwrap();
        raw.extend(sig.s().to_vec_padded(48).unwrap());
        format!("{input}.{}", B64.encode(raw))
    };
    let token = signed(&json!({"alg":"ES384","kid":kid}).to_string());
    assert_eq!(signer.verify(&token).unwrap()["sub"], "42");
    for header in [
        json!({"alg":"RS256","kid":kid}).to_string(),
        json!({"alg":"ES256","kid":kid}).to_string(),
        json!({"alg":"ES384","kid":"different"}).to_string(),
        json!({"alg":"ES384"}).to_string(),
        format!(r#"{{"alg":"RS256","alg":"ES384","kid":"{kid}"}}"#),
        format!(r#"{{"alg":"ES384","kid":"wrong","kid":"{kid}"}}"#),
    ] {
        assert!(signer.verify(&signed(&header)).is_none());
    }
}

#[test]
fn unsupported_and_invalid_keys_are_neither_replaced_nor_published() {
    let files = KeyFiles::new();
    let p256 = files.install_ec(Nid::X9_62_PRIME256V1);
    let unsupported = PKey::generate_ed25519().unwrap();
    for bytes in [
        p256.private_key_to_pem_pkcs8().unwrap(),
        unsupported.private_key_to_pem_pkcs8().unwrap(),
        b"-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----".to_vec(),
    ] {
        let private = files.0.join("private");
        fs::write(&private, &bytes).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(files.load().is_err());
        assert_eq!(
            fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(fs::read(private).unwrap() == bytes);
        assert!(!files.0.join("public").exists());
    }
}

#[test]
fn p384_accepts_an_omitted_public_point_but_rejects_an_inconsistent_one() {
    use base64::engine::general_purpose::STANDARD;
    // RFC 5208 PrivateKeyInfo with RFC 5915 ECPrivateKey, version 1, a
    // named P-384 curve and a 48-byte scalar. The publicKey field is optional.
    let files = KeyFiles::new();
    let key = files.install_ec(Nid::SECP384R1);
    let jwt = files.load().unwrap().sign(&json!({"sub":"42"})).unwrap();
    let scalar = key
        .ec_key()
        .unwrap()
        .private_key()
        .to_vec_padded(48)
        .unwrap();
    let mut der = vec![
        0x30, 0x4e, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x37, 0x30, 0x35, 0x02, 0x01, 0x01,
        0x04, 0x30,
    ];
    der.extend(&scalar);
    let install = |der: &[u8]| {
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        fs::write(files.0.join("private"), pem).unwrap();
    };
    install(&der);
    assert_eq!(files.load().unwrap().verify(&jwt).unwrap()["sub"], "42");

    let public = fs::read(files.0.join("public")).unwrap();
    let other = files
        .install_ec(Nid::SECP384R1)
        .ec_key()
        .unwrap()
        .private_key()
        .to_vec_padded(48)
        .unwrap();
    let mut inconsistent = key.private_key_to_pkcs8().unwrap();
    let start = inconsistent
        .windows(48)
        .position(|w| w == scalar.as_slice())
        .unwrap();
    inconsistent[start..start + 48].copy_from_slice(&other);
    install(&inconsistent);
    assert!(files.load().is_err());
    assert_eq!(fs::read(files.0.join("public")).unwrap(), public);
}
