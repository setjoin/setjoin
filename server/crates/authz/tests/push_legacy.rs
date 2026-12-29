//! #356a + #758: push-seam claim checks for ES256 and SM2 tokens, plus Drive-native isolation.
//! No database: a refused token fails before any read (`Invalid`); a token
//! whose claims pass reaches the guest lookup, which fails against an
//! unreachable pool (`GuestUnavailable`).
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use setjoin_authz::{
    es256::VerifyingKey,
    profile_jwt::{sign_sm2, ProfileKeys},
    push::{authenticate_detailed, authenticate_drive, PushAuthError},
    token::KeySource,
};

const SECRET: &[u8] = b"push356a-test-secret-at-least-32-bytes";
const TEST_KID: &str = "es256-push356a";

fn pem() -> String {
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    f["sm2_pem"].as_str().unwrap().to_owned()
}

fn es256_sk() -> SigningKey {
    SigningKey::from_slice(&[5u8; 32]).unwrap()
}

fn sign_es256(claims: &str) -> String {
    let h = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"alg":"ES256","kid":"{TEST_KID}","typ":"JWT"}}"#
    ));
    let p = URL_SAFE_NO_PAD.encode(claims);
    let sig: Signature = es256_sk().sign(format!("{h}.{p}").as_bytes());
    format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

struct TestKeys {
    vk: VerifyingKey,
    profile: ProfileKeys,
}

impl KeySource for TestKeys {
    fn profile_keys(&self) -> Option<&ProfileKeys> {
        Some(&self.profile)
    }
    async fn key(&self, kid: &str) -> Option<VerifyingKey> {
        (kid == TEST_KID).then_some(self.vk)
    }
}

fn keys() -> TestKeys {
    let sk = es256_sk();
    let vk = VerifyingKey::from_sec1(sk.verifying_key().to_sec1_point(false).as_bytes()).unwrap();
    TestKeys {
        vk,
        profile: ProfileKeys::from_pem(Some(&pem()), Some(SECRET)).unwrap(),
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn claims(extra: Value) -> Value {
    let now = now();
    let mut c = json!({"uid":42,"typ":"access","jti":"push356a","fam":"push356a","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
    if let (Some(map), Some(more)) = (c.as_object_mut(), extra.as_object()) {
        map.extend(more.clone());
    }
    c
}

async fn admitted(token: &str, issuer: &str) -> bool {
    let pool =
        setjoin_pg::AppPool::from_dsn("postgres://push356a@127.0.0.1:1/push356a", 1).unwrap();
    match authenticate_detailed(&pool, &keys(), issuer, token).await {
        Err(PushAuthError::GuestUnavailable) => true,
        Err(PushAuthError::Invalid) => false,
        Err(other) => panic!("unexpected refusal {other:?}"),
        Ok(_) => panic!("an unreachable guest lookup cannot admit"),
    }
}

async fn admitted_drive(token: &str, issuer: &str) -> bool {
    let exec =
        setjoin_pg::AppPool::from_dsn("postgres://push356a@127.0.0.1:1/push356a", 1).unwrap();
    match authenticate_drive(&exec, &keys(), issuer, token).await {
        Err(PushAuthError::GuestUnavailable) => true,
        Err(PushAuthError::Invalid) => false,
        Err(other) => panic!("unexpected refusal {other:?}"),
        Ok(_) => panic!("an unreachable guest lookup cannot admit"),
    }
}

#[tokio::test]
async fn claim_separation_for_es256_and_sm2() {
    let base = claims(json!({}));
    assert!(admitted(&sign_es256(&base.to_string()), "mailserver").await);
    assert!(admitted(&sign_sm2(&pem(), &base.to_string()).unwrap(), "mailserver").await);
    let now = now();
    let mut missing_iat = base.clone();
    missing_iat.as_object_mut().unwrap().remove("iat");
    for (name, c) in [
        (
            "fractional exp",
            claims(json!({"exp":(now + 600) as f64 + 0.5})),
        ),
        (
            "fractional iat",
            claims(json!({"iat":(now - 10) as f64 + 0.5})),
        ),
        (
            "fractional past nbf",
            claims(json!({"nbf":(now - 10) as f64 + 0.5})),
        ),
        (
            "valid mam",
            claims(json!({"mam":{"policy_version":3,"watermark":true}})),
        ),
        ("string exp", claims(json!({"exp":(now + 600).to_string()}))),
        (
            "fractional string exp",
            claims(json!({"exp":format!("{}.5", now + 600)})),
        ),
    ] {
        assert!(
            admitted(&sign_es256(&c.to_string()), "mailserver").await,
            "ES256 {name}"
        );
        assert!(
            admitted(&sign_sm2(&pem(), &c.to_string()).unwrap(), "mailserver").await,
            "SM2 {name}"
        );
    }
    let refused = [
        ("wrong audience", claims(json!({"aud":["other-audience"]}))),
        ("wrong issuer", claims(json!({"iss":"other-issuer"}))),
        ("missing iat", missing_iat),
        ("mfa_pending", claims(json!({"typ":"mfa_pending"}))),
        ("refresh", claims(json!({"typ":"refresh"}))),
        ("force_pw_change", claims(json!({"typ":"force_pw_change"}))),
        ("password_reset", claims(json!({"typ":"password_reset"}))),
        ("nbf in the future", claims(json!({"nbf":now+300}))),
        ("expired", claims(json!({"exp":now-1}))),
        ("drive scope", claims(json!({"scp":"drive"}))),
        (
            "fractional exp floors to expired",
            claims(json!({"exp":(now - 1) as f64 + 0.9})),
        ),
        (
            "fractional future nbf",
            claims(json!({"nbf":(now + 300) as f64 + 0.5})),
        ),
        (
            "mam policy_version string",
            claims(json!({"mam":{"policy_version":"bad"}})),
        ),
        (
            "mam max_offline_days string",
            claims(json!({"mam":{"max_offline_days":"7"}})),
        ),
        (
            "identity_fence source_id string",
            claims(json!({"identity_fence":{"source_id":"1"}})),
        ),
        (
            "attachment account_id string",
            claims(json!({"attachment":{"account_id":"1"}})),
        ),
        (
            "non-numeric string exp",
            claims(json!({"exp":"not-a-number"})),
        ),
        (
            "whitespace string exp",
            claims(json!({"exp":format!(" {}", now + 600)})),
        ),
        (
            "leading-zero string exp",
            claims(json!({"exp":format!("0{}", now + 600)})),
        ),
    ];
    for (name, c) in refused {
        assert!(
            !admitted(&sign_es256(&c.to_string()), "mailserver").await,
            "ES256 {name}"
        );
        assert!(
            !admitted(&sign_sm2(&pem(), &c.to_string()).unwrap(), "mailserver").await,
            "SM2 {name}"
        );
    }
}

#[tokio::test]
async fn push_and_drive_require_positive_subject_and_actor_before_guest_lookup() {
    let mut missing_uid = claims(json!({}));
    missing_uid.as_object_mut().unwrap().remove("uid");
    for invalid in [
        missing_uid,
        claims(json!({"uid": null})),
        claims(json!({"uid": 0})),
        claims(json!({"uid": -1})),
        claims(json!({"act": 0})),
        claims(json!({"act": -1})),
    ] {
        let token = sign_es256(&invalid.to_string());
        assert!(!admitted(&token, "mailserver").await, "{invalid}");
        assert!(!admitted_drive(&token, "mailserver").await, "{invalid}");
    }
    let token = sign_es256(&claims(json!({"act": 7})).to_string());
    assert!(admitted(&token, "mailserver").await);
    assert!(admitted_drive(&token, "mailserver").await);
}

#[tokio::test]
async fn drive_native_push_admitted_only_on_drive_with_drive_scope() {
    use ring::hmac;
    let sign_drive = |kid: &str, c: &Value| {
        let h = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"HS256","kid":"{kid}","typ":"JWT"}}"#));
        let p = URL_SAFE_NO_PAD.encode(c.to_string());
        let signed = format!("{h}.{p}");
        let sig = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, SECRET),
            signed.as_bytes(),
        );
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    };
    let scoped = sign_drive(
        "mailserver-drive-native-1",
        &claims(json!({"scp": "drive"})),
    );
    assert!(admitted_drive(&scoped, "mailserver").await);
    assert!(!admitted(&scoped, "mailserver").await);

    let unscoped = sign_drive("mailserver-drive-native-1", &claims(json!({})));
    assert!(!admitted_drive(&unscoped, "mailserver").await);

    let legacy_hmac = sign_drive("authserver-hmac-1", &claims(json!({})));
    assert!(!admitted(&legacy_hmac, "mailserver").await);
    assert!(!admitted_drive(&legacy_hmac, "mailserver").await);
}

/// F10: an empty configured issuer refuses everything, even a token whose iss is empty.
#[tokio::test]
async fn empty_issuer_refuses_every_token() {
    let token = sign_es256(&claims(json!({"iss":""})).to_string());
    assert!(!admitted(&token, "").await);
    let token = sign_es256(&claims(json!({})).to_string());
    assert!(!admitted(&token, "").await);
}
