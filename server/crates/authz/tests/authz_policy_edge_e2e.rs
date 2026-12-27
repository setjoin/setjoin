#![forbid(unsafe_code)]

use serde_json::{json, Value};
use setjoin_authz::{
    scope_token_binding_guard::{
        Binding, Denied, GrantStatus, ProofBinding, ScopeToken, ScopeTokenBindingGuard,
        MAX_SKEW_SECS,
    },
    signing_keys::KeySet,
    token::{self, AUDIENCE},
};

const ISSUER: &str = "https://auth.example.com";

fn signing_keys() -> KeySet {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let hex = fixture["envelope"].as_str().unwrap();
    let envelope: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    KeySet::from_sealed(
        fixture["kid"].as_str().unwrap(),
        &envelope,
        fixture["secret"].as_str().unwrap().as_bytes(),
    )
    .unwrap()
}

fn access_claims() -> Value {
    json!({
        "iss": ISSUER, "aud": AUDIENCE, "typ": "access", "uid": 42,
        "iat": 990, "nbf": 1000, "exp": 1100
    })
}

#[tokio::test]
async fn signed_access_token_has_no_implicit_clock_leeway() {
    let keys = signing_keys();
    let jwt = keys.sign(&access_claims().to_string()).unwrap();
    for (now, valid) in [
        (999.0, false),
        (1000.0, true),
        (1099.0, true),
        (1100.0, false),
    ] {
        assert_eq!(
            token::verify(&jwt, ISSUER, now, &keys).await.is_some(),
            valid,
            "at {now}"
        );
    }
    assert!(
        token::verify(&format!("{jwt}.extra"), ISSUER, 1000.0, &keys)
            .await
            .is_none()
    );

    // Keep the original signature over a different, otherwise valid payload.
    let mut changed = access_claims();
    changed["uid"] = json!(43);
    let other = keys.sign(&changed.to_string()).unwrap();
    let (body, _) = other.rsplit_once('.').unwrap();
    let (_, signature) = jwt.rsplit_once('.').unwrap();
    let tampered = format!("{body}.{signature}");
    assert!(token::verify(&tampered, ISSUER, 1000.0, &keys)
        .await
        .is_none());
}

#[tokio::test]
async fn valid_signature_cannot_override_claim_or_route_restrictions() {
    let keys = signing_keys();
    let mut claims = access_claims();
    claims["scp"] = json!("drive");
    let drive = keys.sign(&claims.to_string()).unwrap();
    assert!(token::verify_drive(&drive, ISSUER, 1000.0, &keys)
        .await
        .is_some());
    assert!(token::verify(&drive, ISSUER, 1000.0, &keys).await.is_none());

    for (field, value) in [
        ("iss", json!("https://other.example.com")),
        ("aud", json!("mailserver-gateway-extra")),
        ("aud", json!(["other"])),
        ("aud", json!([AUDIENCE, 42])),
        ("typ", json!("refresh")),
        ("uid", json!(0)),
        ("iat", Value::Null),
        ("exp", Value::Null),
        ("nbf", json!(true)),
        ("scp", json!("drive.write")),
    ] {
        let mut claims = access_claims();
        claims[field] = value;
        let jwt = keys.sign(&claims.to_string()).unwrap();
        assert!(
            token::verify(&jwt, ISSUER, 1000.0, &keys).await.is_none(),
            "{field}"
        );
        assert!(
            token::verify_drive(&jwt, ISSUER, 1000.0, &keys)
                .await
                .is_none(),
            "{field}"
        );
    }
}

const GRANT: Binding<'static> = Binding {
    tenant_id: 17,
    audience: AUDIENCE,
    issuer: ISSUER,
    subject_id: 42,
    generation: 3,
};
const PROOF: ProofBinding = ProofBinding::Dpop([7; 32]);
const READ: &[&str] = &["mail.read"];
const CEILING: &[&str] = &["mail.read", "mail.write"];

fn scoped_token() -> ScopeToken<'static> {
    ScopeToken {
        binding: GRANT,
        confirmation: Some(PROOF),
        scopes: READ,
        nbf: 1000,
        exp: 1100,
    }
}

fn guard(skew: i64) -> ScopeTokenBindingGuard<'static> {
    ScopeTokenBindingGuard::new(GRANT, PROOF, CEILING, skew).unwrap()
}

#[test]
fn skew_extends_both_bounds_but_clock_rollback_cannot_restore_access() {
    for invalid in [-1, 301] {
        assert!(matches!(
            ScopeTokenBindingGuard::new(GRANT, PROOF, CEILING, invalid),
            Err(Denied)
        ));
    }
    let token = scoped_token();
    for skew in [0, 1, 300] {
        let mut gate = guard(skew);
        let mut check =
            |now| gate.authorize(GrantStatus::Active(GRANT), &token, Some(PROOF), READ, now);
        assert_eq!(check(999 - skew), Err(Denied));
        assert_eq!(check(1000 - skew), Ok(()));
        assert_eq!(check(1099 + skew), Ok(()));
        assert_eq!(check(1100 + skew), Err(Denied));
        assert_eq!(check(1099 + skew), Err(Denied));
    }
}

#[test]
fn skew_never_repairs_an_invalid_or_overflowing_lifetime() {
    let mut gate = guard(MAX_SKEW_SECS);
    let mut token = scoped_token();
    for exp in [999, 1000, i64::MAX] {
        token.exp = exp;
        assert_eq!(
            gate.authorize(GrantStatus::Active(GRANT), &token, Some(PROOF), READ, 1000),
            Err(Denied)
        );
    }
}

#[test]
fn token_and_live_authority_must_independently_match_the_binding() {
    let mut gate = guard(0);
    let mut check =
        |status, token: &ScopeToken<'_>| gate.authorize(status, token, Some(PROOF), READ, 1000);
    let token = scoped_token();
    assert_eq!(check(GrantStatus::Unavailable, &token), Err(Denied));
    for binding in [
        Binding {
            tenant_id: 18,
            ..GRANT
        },
        Binding {
            audience: "other",
            ..GRANT
        },
        Binding {
            generation: 2,
            ..GRANT
        },
    ] {
        let foreign = ScopeToken {
            binding,
            ..scoped_token()
        };
        assert_eq!(check(GrantStatus::Active(GRANT), &foreign), Err(Denied));
        assert_eq!(check(GrantStatus::Active(binding), &token), Err(Denied));
        assert_eq!(check(GrantStatus::Active(binding), &foreign), Err(Denied));
    }
    assert_eq!(check(GrantStatus::Active(GRANT), &token), Ok(()));
}

#[test]
fn signed_confirmation_and_presented_proof_must_both_match_the_grant() {
    let mut gate = guard(0);
    let mut check = |confirmation, presented| {
        let token = ScopeToken {
            confirmation,
            ..scoped_token()
        };
        gate.authorize(GrantStatus::Active(GRANT), &token, presented, READ, 1000)
    };
    for invalid in [
        None,
        Some(ProofBinding::Pop([7; 32])),
        Some(ProofBinding::Dpop([8; 32])),
    ] {
        assert_eq!(check(invalid, Some(PROOF)), Err(Denied));
        assert_eq!(check(Some(PROOF), invalid), Err(Denied));
        assert_eq!(check(invalid, invalid), Err(Denied));
    }
    assert_eq!(check(Some(PROOF), Some(PROOF)), Ok(()));
}

#[test]
fn revocation_or_generation_advance_survives_stale_active_evidence() {
    for event in [
        GrantStatus::Revoked(GRANT),
        GrantStatus::Active(Binding {
            generation: 4,
            ..GRANT
        }),
    ] {
        let mut gate = guard(0);
        let token = scoped_token();
        let mut check = |status| gate.authorize(status, &token, Some(PROOF), READ, 1000);
        assert_eq!(check(GrantStatus::Active(GRANT)), Ok(()));
        assert_eq!(check(event), Err(Denied));
        assert_eq!(check(GrantStatus::Active(GRANT)), Err(Denied));
    }
}

#[test]
fn route_requires_a_subset_of_the_token_and_the_entire_token_must_fit_the_ceiling() {
    let mut gate = guard(0);
    let mut check = |scopes, required: &[&str]| {
        let token = ScopeToken {
            scopes,
            ..scoped_token()
        };
        gate.authorize(
            GrantStatus::Active(GRANT),
            &token,
            Some(PROOF),
            required,
            1000,
        )
    };
    assert_eq!(check(CEILING, READ), Ok(()));
    assert_eq!(check(READ, CEILING), Err(Denied));
    assert_eq!(check(&["mail.read", "mail.admin"], READ), Err(Denied));
    assert_eq!(check(&["mail.read", "mail.read"], READ), Err(Denied));
    assert_eq!(check(READ, &[]), Err(Denied));
    assert_eq!(check(CEILING, &["mail.*"]), Err(Denied));
    assert_eq!(check(CEILING, CEILING), Ok(()));
}
