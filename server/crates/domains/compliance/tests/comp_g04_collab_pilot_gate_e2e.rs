//! G04 (#1152) Web collaboration admission and per-dispatch checks.

// Exercise the production policy in this test binary without a cross-family crate dependency.
#[path = "../../conditional-access/src/web_collab_pilot.rs"]
mod web_collab_pilot;

use setjoin_contracts::ids::ActorId;
use web_collab_pilot::{Enrollment, InvalidInput, PilotSession, WebCollabPilot};

fn key(tenant: i64, user: i64, flag: &str) -> Enrollment {
    let actor = ActorId::new(user).expect("valid actor");
    Enrollment::new(tenant, actor, flag).expect("valid enrollment")
}

fn admit(pilot: &WebCollabPilot, key: &Enrollment) -> PilotSession {
    let session = pilot.admit(key).expect("enabled tenant and enrolled user");
    assert!(pilot.is_active(&session, key));
    session
}

#[test]
fn each_session_matches_only_its_own_enrolled_tuple() {
    let mut pilot = WebCollabPilot::default();
    let keys = [
        key(1, 7, "feature.chat"),
        key(1, 8, "feature.chat"),
        key(2, 7, "feature.chat"),
        key(1, 7, "feature.Chat"),
        key(1, 7, "feature.chat.attachments"),
    ];
    pilot.enroll(keys[0].clone());
    assert!(pilot.admit(&keys[0]).is_none());
    pilot.enable_tenant(1).unwrap();
    pilot.enable_tenant(2).unwrap();
    for other in &keys[1..] {
        assert!(pilot.admit(other).is_none());
        pilot.enroll(other.clone());
    }

    // Every target is independently admissible, so a mismatch must fail on session binding.
    for (i, enrolled) in keys.iter().enumerate() {
        let session = admit(&pilot, enrolled);
        for (j, current) in keys.iter().enumerate() {
            assert_eq!(pilot.is_active(&session, current), i == j, "key {i} -> {j}");
        }
    }
}

#[test]
fn denying_one_user_revokes_all_their_sessions_for_only_that_feature() {
    let mut pilot = WebCollabPilot::default();
    let chat = key(1, 7, "feature.chat");
    let peer = key(1, 8, "feature.chat");
    let meet = key(1, 7, "feature.meet");
    pilot.enable_tenant(1).unwrap();
    for enrollment in [&chat, &peer, &meet] {
        pilot.enroll(enrollment.clone());
    }
    let tabs = [admit(&pilot, &chat), admit(&pilot, &chat)];
    let peer_session = admit(&pilot, &peer);
    let meeting = admit(&pilot, &meet);

    pilot.deny(chat.clone());
    assert!(pilot.admit(&chat).is_none());
    for tab in &tabs {
        assert!(!pilot.is_active(tab, &chat));
    }
    assert!(pilot.is_active(&peer_session, &peer));
    assert!(pilot.is_active(&meeting, &meet));

    pilot.enroll(chat.clone());
    assert!(pilot.admit(&chat).is_none());
    pilot.clear_rule(&chat);
    assert!(pilot.admit(&chat).is_none());
    pilot.enroll(chat.clone());
    let fresh = admit(&pilot, &chat);
    for tab in &tabs {
        assert!(!pilot.is_active(tab, &chat));
    }
    pilot.clear_rule(&chat);
    assert!(!pilot.is_active(&fresh, &chat));
    assert!(pilot.is_active(&peer_session, &peer));
    assert!(pilot.is_active(&meeting, &meet));
}

#[test]
fn staged_restart_preserves_denials_and_never_revives_old_sessions() {
    let mut pilot = WebCollabPilot::default();
    let first = key(1, 7, "feature.chat");
    let second = key(2, 7, "feature.chat");
    let blocked = key(1, 8, "feature.chat");
    pilot.deny(blocked.clone());
    pilot.enroll(blocked.clone());
    pilot.enroll(first.clone());
    pilot.enroll(second.clone());
    pilot.enable_tenant(1).unwrap();
    pilot.enable_tenant(2).unwrap();
    assert!(pilot.admit(&blocked).is_none());
    let original = admit(&pilot, &first);
    let other = admit(&pilot, &second);

    pilot.disable_tenant(1);
    assert!(!pilot.is_active(&original, &first));
    assert!(pilot.admit(&first).is_none());
    assert!(pilot.is_active(&other, &second));
    pilot.enable_tenant(1).unwrap();
    let restarted = admit(&pilot, &first);
    assert!(!pilot.is_active(&original, &first));

    pilot.kill_switch();
    assert!(!pilot.is_active(&restarted, &first));
    assert!(!pilot.is_active(&other, &second));
    assert!(pilot.admit(&first).is_none());
    assert!(pilot.admit(&second).is_none());

    pilot.enable_tenant(1).unwrap();
    pilot.enroll(blocked.clone());
    assert!(pilot.admit(&blocked).is_none());
    let restored = admit(&pilot, &first);
    assert!(!pilot.is_active(&original, &first));
    assert!(!pilot.is_active(&restarted, &first));
    assert!(pilot.admit(&second).is_none());
    pilot.enable_tenant(2).unwrap();
    let second_session = admit(&pilot, &second);
    pilot.enable_tenant(2).unwrap();
    pilot.enroll(second.clone());
    assert!(pilot.is_active(&second_session, &second));
    assert!(!pilot.is_active(&other, &second));
    assert!(pilot.is_active(&restored, &first));
}

#[test]
fn enrollment_checks_tenant_and_the_full_feature_flag() {
    let actor = ActorId::new(7).unwrap();
    for tenant in [-1, 0] {
        assert_eq!(
            Enrollment::new(tenant, actor, "feature.chat").err(),
            Some(InvalidInput::Tenant)
        );
    }
    let limit = format!("feature.{}", "x_y-1".repeat(24));
    assert!(Enrollment::new(1, actor, &limit).is_ok());
    let oversized = format!("{limit}x");
    for flag in [
        "feature.*",
        "feature..chat",
        "feature.chat ",
        "feature.chât",
        oversized.as_str(),
    ] {
        assert_eq!(
            Enrollment::new(1, actor, flag).err(),
            Some(InvalidInput::FeatureFlag),
            "{flag:?}"
        );
    }
}
