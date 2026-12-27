//! Signed session boundaries and process-local identity guards.
#![forbid(unsafe_code)]

use data_encoding::BASE32_NOPAD;
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
};
use serde_json::{json, Value};
use setjoin_authz::signing_keys::KeySet;
use setjoin_config_secret::{seal_column, CryptoProfile};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_identity::{
    issuance::{SessionError, SessionProof},
    login, password_reset_token_guard as reset, password_spray_bucket_guard as spray,
    session::Session,
    session_revoke_epoch_guard as epoch, totp, totp_replay_window_guard as otp,
};
use std::time::{SystemTime, UNIX_EPOCH};

const ISSUER: &str = "https://auth.example.org";

fn keys() -> KeySet {
    let rng = SystemRandom::new();
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let mut master = [0; 32];
    rng.fill(&mut master).unwrap();
    let sealed = seal_column(der.as_ref(), &master, CryptoProfile::Standard).unwrap();
    KeySet::from_sealed("continuity", &sealed, &master).unwrap()
}

fn claims(kind: &str) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({
        "iss": ISSUER, "aud": ["mailserver-gateway"], "typ": kind,
        "iat": now, "nbf": now - 60, "exp": now + 300,
        "uid": 42, "sub": "42", "email": "member@example.org",
        "jti": login::random_jti().unwrap()
    })
}

fn verified(keys: &KeySet, claims: &Value) -> Session {
    let token = keys.sign(&claims.to_string()).unwrap();
    Session::verify(&token, Some(keys), None, ISSUER).unwrap()
}

#[test]
fn only_access_tokens_for_positive_users_become_session_proofs() {
    let keys = keys();
    for kind in ["refresh", "mfa_pending"] {
        let session = verified(&keys, &claims(kind));
        assert!(matches!(
            SessionProof::from_session(&session),
            Err(SessionError::WrongType)
        ));
    }
    let mut access = claims("access");
    access["domain"] = json!(7);
    access["fam"] = json!(login::random_jti().unwrap());
    let session = verified(&keys, &access);
    let proof = SessionProof::from_session(&session).ok().unwrap();
    assert_eq!(proof.user(), 42);
    for field in ["domain", "fam", "jti", "email"] {
        assert_eq!(proof.claims()[field], access[field]);
    }
    access["uid"] = json!(0);
    assert!(matches!(
        SessionProof::from_session(&verified(&keys, &access)),
        Err(SessionError::Invalid)
    ));
}

#[test]
fn session_verification_enforces_signature_issuer_dates_and_claim_types() {
    let signer = keys();
    let access = claims("access");
    let token = signer.sign(&access.to_string()).unwrap();
    assert!(Session::verify(&token, Some(&signer), None, ISSUER).is_some());
    assert!(Session::verify(&token, Some(&keys()), None, ISSUER).is_none());
    assert!(Session::verify(&token, Some(&signer), None, "https://auth.example.net").is_none());
    for (field, value) in [
        ("aud", json!(["another-service"])),
        ("exp", json!(1)),
        ("nbf", json!(access["iat"].as_u64().unwrap() + 120)),
        ("domain", json!("7")),
        ("uid", json!("42")),
    ] {
        let mut invalid = access.clone();
        invalid[field] = value;
        let token = signer.sign(&invalid.to_string()).unwrap();
        assert!(
            Session::verify(&token, Some(&signer), None, ISSUER).is_none(),
            "{field}"
        );
    }
}

#[test]
fn session_revocation_is_terminal_only_for_the_matching_tenant_and_generation() {
    use epoch::{Binding, Denial, SessionRevokeEpochGuard, Status};
    let actor = ActorId::new(42).unwrap();
    let owner = Binding::new(7, actor, Generation(2)).unwrap();
    let mut guard = SessionRevokeEpochGuard::new(owner, 1).unwrap();
    for other in [
        Binding::new(8, actor, Generation(2)).unwrap(),
        Binding::new(7, actor, Generation(1)).unwrap(),
    ] {
        assert_eq!(
            guard.observe(other, Status::Revoked),
            Err(Denial::WrongBinding)
        );
    }
    assert_eq!(guard.observe(owner, Status::Active), Ok(()));
    assert_eq!(guard.observe(owner, Status::Revoked), Err(Denial::Revoked));
    assert_eq!(guard.observe(owner, Status::Active), Err(Denial::Revoked));
}

#[test]
fn pending_user_can_claim_a_totp_once_and_replay_triggers_backoff() {
    let mut pending = claims("mfa_pending");
    pending["amr"] = json!(["pwd"]);
    let session = verified(&keys(), &pending);
    let actor = otp::Actor {
        tenant_id: 7,
        user_id: session.user(),
        enabled: true,
    };
    let credential = otp::Credential {
        binding: otp::Binding {
            tenant_id: 7,
            user_id: 42,
            credential_id: 3,
        },
        status: otp::Status::Enabled,
    };
    let mut seed = [0; 20];
    SystemRandom::new().fill(&mut seed).unwrap();
    let code = |now| totp::code(&BASE32_NOPAD.encode(&seed), now).unwrap();
    let policy = otp::Policy {
        skew_steps: 0,
        failure_limit: 1,
        initial_backoff_seconds: 45,
        ..Default::default()
    };
    assert!(otp::TotpReplayWindowGuard::new(
        credential,
        &seed,
        otp::Policy {
            skew_steps: 2,
            ..policy
        }
    )
    .is_err());
    let mut guard = otp::TotpReplayWindowGuard::new(credential, &seed, policy).unwrap();
    let first = code(300);
    let foreign = otp::Actor {
        tenant_id: 8,
        ..actor
    };
    assert_eq!(
        guard.verify(foreign, credential, 300, &first),
        Err(otp::Denied)
    );
    assert_eq!(guard.verify(actor, credential, 300, &first), Ok(()));
    assert_eq!(totp::factors(&session), ["pwd", "otp"]);
    assert_eq!(
        guard.verify(actor, credential, 300, &first),
        Err(otp::Denied)
    );
    // The next step is valid throughout both sides of the lock deadline.
    let next = code(330);
    assert_eq!(
        guard.verify(actor, credential, 344, &next),
        Err(otp::Denied)
    );
    assert_eq!(guard.verify(actor, credential, 345, &next), Ok(()));
    guard.observe(otp::Credential {
        status: otp::Status::Revoked,
        ..credential
    });
    assert_eq!(
        guard.verify(actor, credential, 360, &code(360)),
        Err(otp::Denied)
    );
}

#[test]
fn password_failures_follow_the_account_across_peers_but_stay_in_one_tenant() {
    use spray::{Attempt, Binding, Live, PasswordSprayBucketGuard, Policy, Refusal, TenantBuckets};
    let policy = Policy {
        max_failures: 2,
        window_secs: 60,
        ..Default::default()
    };
    let account = |tenant| Live {
        binding: Binding::new(tenant, ActorId::new(42).unwrap(), Generation(1)).unwrap(),
        eligible: true,
        compromised: false,
        revoked: false,
        policy,
    };
    let owner = account(7);
    let other = account(8);
    let mut local = TenantBuckets::new(7, policy).unwrap();
    let mut foreign = TenantBuckets::new(8, policy).unwrap();
    let mut guard = PasswordSprayBucketGuard::new(owner.binding);
    let mut peer_guard = PasswordSprayBucketGuard::new(other.binding);
    let first = Attempt::new("192.0.2.1", None);
    let second = Attempt::new("198.51.100.2", None);
    assert_eq!(guard.check(&mut foreign, owner, first, 100), Err(Refusal));
    assert_eq!(guard.check(&mut local, other, first, 100), Err(Refusal));
    assert_eq!(guard.record_failure(&mut local, owner, first, 100), Refusal);
    assert_eq!(guard.check(&mut local, owner, second, 101), Ok(()));
    assert_eq!(
        guard.record_failure(&mut local, owner, second, 101),
        Refusal
    );
    assert_eq!(guard.check(&mut local, owner, first, 159), Err(Refusal));
    assert_eq!(peer_guard.check(&mut foreign, other, first, 159), Ok(()));
    assert_eq!(guard.check(&mut local, owner, first, 160), Ok(()));
}

#[test]
fn reset_tokens_are_tenant_bound_superseded_single_use_and_expiring() {
    let owner = reset::Account {
        binding: reset::Binding {
            tenant_id: 7,
            user_id: ActorId::new(42).unwrap(),
            generation: Generation(1),
        },
        enabled: true,
        direct_user: true,
    };
    let foreign = reset::Account {
        binding: reset::Binding {
            tenant_id: 8,
            ..owner.binding
        },
        ..owner
    };
    let policy = reset::Policy {
        max_ttl_secs: 60,
        account_limit: 4,
        tenant_limit: 4,
    };
    let mut guard = reset::PasswordResetTokenGuard::new(7, policy).unwrap();
    let issue = |guard: &mut reset::PasswordResetTokenGuard, now| {
        let mut delivered = None;
        guard.issue(Some(owner), 60, now, |token| delivered = Some(*token));
        delivered.unwrap()
    };
    let old = issue(&mut guard, 100);
    let current = issue(&mut guard, 101);
    assert!(!guard.consume(Some(owner), &old, 102));
    guard.revoke(foreign.binding, &current);
    assert!(!guard.consume(Some(foreign), &current, 103));
    assert!(guard.consume(Some(owner), &current, 160));
    assert!(!guard.consume(Some(owner), &current, 160));
    let revoked = issue(&mut guard, 170);
    guard.revoke(owner.binding, &revoked);
    assert!(!guard.consume(Some(owner), &revoked, 171));
    let expiring = issue(&mut guard, 180);
    assert!(!guard.consume(Some(owner), &expiring, 240));
}
