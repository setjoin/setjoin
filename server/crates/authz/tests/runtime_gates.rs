use serde_json::{json, Value};
use setjoin_authz::{
    es256::VerifyingKey,
    profile_jwt::ProfileKeys,
    runtime::Proof,
    token::KeySource,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};

const TEST_KID: &str = "es256-runtime-gates";
const DRIVE_SECRET: &[u8] = b"authzgates-drive-secret-32-bytes-long";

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
fn test_signing_key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}
fn keys() -> TestKeys {
    let sk = test_signing_key();
    let vk = VerifyingKey::from_sec1(sk.verifying_key().to_sec1_point(false).as_bytes()).unwrap();
    TestKeys {
        vk,
        profile: ProfileKeys::drive_native(DRIVE_SECRET),
    }
}
fn sign_es256(claims: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"ES256","kid":"{TEST_KID}","typ":"JWT"}}"#));
    let p = URL_SAFE_NO_PAD.encode(claims.to_string());
    let sig: Signature = test_signing_key().sign(format!("{h}.{p}").as_bytes());
    format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}
async fn proof(device: Value) -> Proof {
    let claims = json!({"uid":42,"typ":"access","iat":1700000000,"exp":4102444800i64,"iss":"mailserver","aud":["mailserver-gateway"],"device":device});
    let token = sign_es256(&claims);
    Proof::verify(&token, "mailserver", 1_800_000_000.0, &keys(), false)
        .await
        .unwrap()
}
#[tokio::test]
async fn device_compliance_requires_a_claim_and_denies_wipe_or_quarantine() {
    for(device,expected)in[
  (Value::Null,Some(("device_compliance_unverifiable","Device compliance could not be verified from this token. Sign in again from your device."))),
  (json!({"trust_tier":"quarantined"}),Some(("Forbidden","Device is quarantined. Check compliance status in device settings."))),
  (json!({"trust_tier":"compliant","wipe_requested":true}),Some(("Forbidden","Device has been wiped. Contact your administrator."))),
  (json!({"trust_tier":"compliant"}),None),
 ]{assert_eq!(proof(device).await.compliance_denial(),expected);}
}

#[tokio::test]
async fn malformed_signed_device_claim_does_not_gain_runtime_admission() {
    let claims = json!({"uid":42,"typ":"access","iat":1700000000,"exp":4102444800i64,"iss":"mailserver","aud":["mailserver-gateway"],"device":{"trust_tier":"compliant","wipe_requested":"false"}});
    let token = sign_es256(&claims);
    assert!(
        Proof::verify(&token, "mailserver", 1_800_000_000.0, &keys(), false)
            .await
            .is_none()
    );
    assert!(
        setjoin_authz::token::verify(&token, "mailserver", 1_800_000_000.0, &keys())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn proof_verify_isolates_drive_native_token_to_drive_surface_with_drive_scope() {
    use ring::hmac;
    let sign_drive = |scp: Option<&str>| {
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","kid":"mailserver-drive-native-1","typ":"JWT"}"#);
        let mut claims = json!({"uid":42,"typ":"access","iat":1700000000,"exp":4102444800i64,"iss":"mailserver","aud":["mailserver-gateway"]});
        if let Some(s) = scp {
            claims["scp"] = json!(s);
        }
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signed = format!("{h}.{p}");
        let sig = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, DRIVE_SECRET), signed.as_bytes());
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    };
    let scoped = sign_drive(Some("drive"));
    let unscoped = sign_drive(None);
    assert!(Proof::verify(&scoped, "mailserver", 1_800_000_000.0, &keys(), true).await.is_some());
    assert!(Proof::verify(&scoped, "mailserver", 1_800_000_000.0, &keys(), false).await.is_none());
    assert!(Proof::verify(&unscoped, "mailserver", 1_800_000_000.0, &keys(), true).await.is_none());
}

/// Owner-approved security fix 2026-11-05 (#499): the runtime verifier binds the
/// proof to the access token through `ath`. The frozen WebCrypto vector carried no
/// `ath` and was accepted by Go; it is now refused (divergence record: authzgates).
#[test]
fn dpop_proof_binds_access_token_uri_and_rejects_replay() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use sha2::{Digest, Sha256};
    let key = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let point = key.verifying_key().to_sec1_point(false);
    let jwk = json!({"kty":"EC","crv":"P-256","x":B64.encode(point.x().unwrap()),"y":B64.encode(point.y().unwrap())});
    let jkt = setjoin_authz::dpop::thumbprint(&jwk).unwrap();
    let make = |jti: &str, ath: Option<&str>| {
        let h = B64.encode(json!({"typ":"dpop+jwt","alg":"ES256","jwk":jwk}).to_string());
        let mut claims = json!({"htm":"POST","htu":"https://mail.example.com/jmap","iat":1751500000,"jti":jti});
        if let Some(ath) = ath {
            claims["ath"] = json!(B64.encode(Sha256::digest(ath.as_bytes())));
        }
        let p = B64.encode(claims.to_string());
        let sig: Signature = key.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", B64.encode(sig.to_bytes()))
    };
    let verify = |proof: &str, uri: &str, token: &str, cache: &setjoin_authz::dpop::ReplayCache| {
        setjoin_authz::dpop::verify(proof, "POST", uri, &jkt, 1751500000.0, cache, token)
    };
    let uri = "https://mail.example.com/jmap";
    let cache = setjoin_authz::dpop::ReplayCache::default();
    let bound = make("j1", Some("access-token-1"));
    assert!(verify(&bound, uri, "access-token-1", &cache));
    assert!(!verify(&bound, uri, "access-token-1", &cache), "replay");
    let fresh = setjoin_authz::dpop::ReplayCache::default();
    assert!(!verify(&make("j2", None), uri, "access-token-1", &fresh), "a proof without ath must be refused");
    assert!(!verify(&make("j3", Some("another-token")), uri, "access-token-1", &fresh), "ath of a different token");
    assert!(!verify(&make("j4", Some("access-token-1")), "https://mail.example.com/other", "access-token-1", &fresh), "uri binding");
}

#[test]
fn frozen_go_country_fixture_requires_cache_pin_but_accepts_operator_authority() {
    use setjoin_authz::geoip::CountryDb;
    let bytes = include_bytes!("../../../tests/conformance/authzgates/us.mmdb").to_vec();
    let db = CountryDb::from_bytes(bytes.clone(), false, "").unwrap();
    assert_eq!(db.country("203.0.113.5".parse().unwrap()), "US");
    assert!(CountryDb::from_bytes(bytes.clone(), true, "").is_err());
    assert!(CountryDb::from_bytes(bytes, false, &"00".repeat(32)).is_err());
}

/// Owner-approved security fix 2026-11-05 (#499): the replay cache keeps every entry
/// for the whole proof window; a full cache refuses new proofs instead of evicting
/// live ones, and entries expire only after the retention period.
#[test]
fn dpop_replay_cache_refuses_new_proofs_instead_of_evicting_live_ones() {
    let cache = setjoin_authz::dpop::ReplayCache::with_capacity(3);
    for (i, jti) in ["a", "b", "c"].iter().enumerate() {
        assert!(cache.add(jti, 1000.0 + i as f64));
    }
    assert!(!cache.add("d", 1010.0), "a full cache must refuse a new proof");
    assert!(!cache.add("a", 1011.0), "the oldest live proof must still be a replay");
    assert!(cache.add("d", 1400.0), "expired entries free room");
}

#[test]
fn dpop_verify_without_ath_checks_binding_and_replay_without_requiring_ath() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let key = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let other_key = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let jwk_for = |sk: &SigningKey| {
        let point = sk.verifying_key().to_sec1_point(false);
        json!({"kty":"EC","crv":"P-256","x":B64.encode(point.x().unwrap()),"y":B64.encode(point.y().unwrap())})
    };
    let jwk = jwk_for(&key);
    let jkt = setjoin_authz::dpop::thumbprint(&jwk).unwrap();
    let make = |sk: &SigningKey, jti: &str, htm: &str, htu: &str, iat: i64, ath: Option<&str>| {
        let h = B64.encode(json!({"typ":"dpop+jwt","alg":"ES256","jwk":jwk_for(sk)}).to_string());
        let mut claims = json!({"htm":htm,"htu":htu,"iat":iat,"jti":jti});
        if let Some(ath) = ath {
            claims["ath"] = json!(ath);
        }
        let p = B64.encode(claims.to_string());
        let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", B64.encode(sig.to_bytes()))
    };
    let uri = "https://mail.example.com/auth/session/token";
    let now = 1751500000.0;
    let cache = setjoin_authz::dpop::ReplayCache::default();

    let no_ath = make(&key, "r1", "GET", uri, 1751500000, None);
    assert!(setjoin_authz::dpop::verify_without_ath(
        &no_ath, "GET", uri, &jkt, now, &cache
    ));
    assert!(
        !setjoin_authz::dpop::verify_without_ath(&no_ath, "GET", uri, &jkt, now, &cache),
        "replayed jti must be rejected"
    );

    // Stale-tab proof carrying an ath claim is also accepted when recovery omits ath check.
    let with_ath = make(&key, "r2", "HEAD", uri, 1751500000, Some("stale-ath"));
    assert!(setjoin_authz::dpop::verify_without_ath(
        &with_ath, "HEAD", uri, &jkt, now, &cache
    ));

    let fresh = setjoin_authz::dpop::ReplayCache::default();
    assert!(
        !setjoin_authz::dpop::verify_without_ath(
            &make(&key, "r3", "POST", uri, 1751500000, None),
            "GET",
            uri,
            &jkt,
            now,
            &fresh
        ),
        "bad htm"
    );
    assert!(
        !setjoin_authz::dpop::verify_without_ath(
            &make(
                &key,
                "r4",
                "GET",
                "https://mail.example.com/other",
                1751500000,
                None
            ),
            "GET",
            uri,
            &jkt,
            now,
            &fresh
        ),
        "bad htu"
    );
    assert!(
        !setjoin_authz::dpop::verify_without_ath(
            &make(&other_key, "r5", "GET", uri, 1751500000, None),
            "GET",
            uri,
            &jkt,
            now,
            &fresh
        ),
        "bad jkt"
    );
    assert!(
        !setjoin_authz::dpop::verify_without_ath(
            &make(&key, "r6", "GET", uri, 1751500100, None),
            "GET",
            uri,
            &jkt,
            now,
            &fresh
        ),
        "bad iat outside 60s skew"
    );
}
