#![forbid(unsafe_code)]

//! Database-independent approval boundaries. The host's suite_admin exercises
//! the live eligibility queries, row locks and decision reducers.

use base64::{engine::general_purpose::URL_SAFE, Engine};
use ring::{hkdf, hmac};
use serde_json::{json, Value};
use setjoin_approvals::{
    email::{require_active, Capability, LinkKey},
    valid_consumer, validated_mail_status, validated_status,
};
use setjoin_authz::{
    delegated_consent_scope_guard::{
        AppBinding, ConsentBinding, DelegatedConsentScopeGuard, Denied, Status,
    },
    policy::eval::{evaluate, Context, Policy, Snapshot},
};
use setjoin_contracts::ids::Generation;

const ROOT: [u8; 32] = [0x42; 32];
const EXPIRY: i64 = 1_800_000_000;

fn claims() -> Value {
    json!({
        "v": 1, "p": "approval-email", "r": 71, "a": 42, "d": "approve",
        "e": EXPIRY, "consumer": "drive.share", "revision": 3
    })
}

// The notifier's signer is private. Encode the documented wire format
// independently so even invalid claims can carry a valid signature.
fn signed_link(body: &Value) -> String {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"setjoin/approval-email/v1").extract(&ROOT);
    let info = [b"setjoin/approval-email/signing/hmac-sha256".as_slice()];
    let key: hmac::Key = prk.expand(&info, hmac::HMAC_SHA256).unwrap().into();
    let payload = URL_SAFE.encode(body.to_string());
    let tag = hmac::sign(&key, payload.as_bytes());
    format!("{payload}.{}", URL_SAFE.encode(tag.as_ref()))
}

fn review(consumer: &str) -> Capability {
    let mut body = claims();
    body["consumer"] = json!(consumer);
    let key = LinkKey::derive(&ROOT).unwrap();
    Capability::verify(&signed_link(&body), &key, EXPIRY - 1).unwrap()
}

#[test]
fn editable_policies_and_email_review_have_distinct_consumer_lists() {
    let key = LinkKey::derive(&ROOT).unwrap();
    for (consumer, editable, email) in [
        ("drive.share", true, true),
        ("drive.export", true, true),
        ("mail.external_send", true, true),
        ("mail.group_moderation", true, true),
        ("guest.invite", true, false),
        ("rbac.jit_activation", true, false),
        ("drive.access", false, false),
        ("drive.share ", false, false),
        ("", false, false),
    ] {
        assert_eq!(valid_consumer(consumer), editable, "{consumer:?}");
        let mut body = claims();
        body["consumer"] = json!(consumer);
        let link = Capability::verify(&signed_link(&body), &key, EXPIRY - 1);
        assert_eq!(link.is_some(), email, "{consumer:?}");
        if let Some(link) = link {
            assert_eq!(link.consumer(), consumer);
        }
    }
}

#[test]
fn signed_request_accepts_only_the_corresponding_decision_result() {
    let key = LinkKey::derive(&ROOT).unwrap();
    for (decision, expected) in [("approve", "applied"), ("deny", "denied")] {
        let mut body = claims();
        body["d"] = json!(decision);
        let link = Capability::verify(&signed_link(&body), &key, EXPIRY - 1).unwrap();
        assert_eq!(link.request_id(), 71);
        assert_eq!(link.actor_user_id().unwrap().get(), 42);
        assert_eq!(link.decision(), decision);
        for status in ["applied", "denied", "pending", "cancelled", "apply_failed"] {
            assert_eq!(
                validated_status(status.into(), link.decision()).is_ok(),
                status == expected,
                "{decision} / {status}"
            );
        }
    }
}

#[test]
fn changing_any_request_binding_invalidates_the_original_signature() {
    let key = LinkKey::derive(&ROOT).unwrap();
    let original = signed_link(&claims());
    let (_, signature) = original.split_once('.').unwrap();
    for (field, replacement) in [
        ("r", json!(72)),
        ("a", json!(43)),
        ("d", json!("deny")),
        ("e", json!(EXPIRY + 1)),
        ("consumer", json!("drive.export")),
        ("revision", json!(4)),
    ] {
        let mut body = claims();
        body[field] = replacement;
        let changed = signed_link(&body);
        assert!(Capability::verify(&changed, &key, EXPIRY - 1).is_some());
        let (payload, _) = changed.split_once('.').unwrap();
        let altered = format!("{payload}.{signature}");
        assert!(
            Capability::verify(&altered, &key, EXPIRY - 1).is_none(),
            "{field}"
        );
    }
}

#[test]
fn valid_signature_cannot_authorize_invalid_claims() {
    let key = LinkKey::derive(&ROOT).unwrap();
    for (field, value) in [
        ("r", json!(0)),
        ("a", json!(-1)),
        ("revision", json!(0)),
        ("e", Value::Null),
        ("e", json!(0)),
        ("e", json!(-1)),
        ("e", json!((EXPIRY + 1).to_string())),
        ("e", json!(1_800_000_000.5)),
        ("e", json!(u64::MAX)),
        ("p", json!("guest.invite")),
        ("v", json!(2)),
        ("d", json!("cancel")),
        ("admin", json!(true)),
    ] {
        let mut body = claims();
        body[field] = value;
        assert!(
            Capability::verify(&signed_link(&body), &key, EXPIRY - 1).is_none(),
            "{field}"
        );
    }
}

#[test]
fn expiry_is_exclusive_and_rotation_revokes_both_decisions() {
    let key = LinkKey::derive(&ROOT).unwrap();
    let replacement = LinkKey::derive(&[0x43; 32]).unwrap();
    for decision in ["approve", "deny"] {
        let mut body = claims();
        body["d"] = json!(decision);
        let token = signed_link(&body);
        assert!(Capability::verify(&token, &key, EXPIRY - 1).is_some());
        assert!(Capability::verify(&token, &key, EXPIRY).is_none());
        assert!(Capability::verify(&token, &key, EXPIRY + 1).is_none());
        assert!(Capability::verify(&token, &replacement, EXPIRY - 1).is_none());
    }
}

#[test]
fn inactive_request_is_refused_even_while_signature_remains_valid() {
    // After a decision the lock/recheck yields no pending row. Verification
    // alone is stateless, so replay refusal belongs to require_active.
    let error = require_active(&[]).unwrap_err();
    assert_eq!(error.sqlstate.as_deref(), Some("BZ108"));
    assert!(validated_status("cancelled".into(), review("drive.share").decision()).is_err());
}

#[test]
fn guest_policy_blocks_even_the_actor_named_in_the_link() {
    let mut actor = Context {
        user_id: review("drive.share").actor_user_id().unwrap().get(),
        ..Context::default()
    };
    let snapshot = Snapshot {
        policies: vec![Policy::from_document(json!({
            "id": 9, "name": "Block guests", "scope_type": "guests",
            "conditions": {}, "actions": {"action": "block"}
        }))],
        ..Snapshot::default()
    };
    assert_eq!(evaluate(&snapshot, &actor).decision, "allow");
    actor.is_guest = true;
    let result = evaluate(&snapshot, &actor);
    assert_eq!(result.policy_id, 9);
    assert_eq!(result.decision, "block");
}

#[test]
fn stale_active_observations_cannot_restore_revoked_consent_or_app() {
    let app = AppBinding {
        tenant_id: 7,
        client_id: "review-client",
        generation: Generation(1),
    };
    let consent = ConsentBinding {
        app,
        subject: review("drive.share").actor_user_id().unwrap(),
        subject_generation: Generation(2),
        consent_id: 12,
        generation: Generation(3),
    };
    for (app_event, consent_event) in [
        (Status::Revoked(app), Status::Unavailable),
        (Status::Unavailable, Status::Revoked(consent)),
    ] {
        let mut guard = DelegatedConsentScopeGuard::new(
            consent,
            "https://example.org/callback",
            &["drive.read"],
            &["drive.read"],
            EXPIRY - 60,
            60,
        )
        .unwrap();
        let active = (Status::Active(app), Status::Active(consent));
        assert_eq!(guard.observe(active.0, active.1), Ok(()));
        assert_eq!(guard.observe(app_event, consent_event), Err(Denied));
        assert_eq!(guard.observe(active.0, active.1), Err(Denied));
    }
}

#[test]
fn lost_send_authority_is_a_failed_application_even_after_approval() {
    let link = review("mail.external_send");
    let failed =
        validated_mail_status(link.consumer(), "apply_failed".into(), link.decision()).unwrap();
    assert_eq!(failed, "apply_failed");
    assert!(validated_mail_status("mail.external_send", failed.clone(), "deny").is_err());
    assert!(validated_mail_status("mail.group_moderation", failed, "approve").is_err());
}
