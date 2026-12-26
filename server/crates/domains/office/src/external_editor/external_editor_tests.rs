#![forbid(unsafe_code)]

use super::*;
use std::time::{Duration, UNIX_EPOCH};

const ISOLATED: Environment = Environment::IsolatedQualification;
const LOCK: &[u8] = b"opaque-lock-2024-06-15";

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_718_409_600 + seconds) // 2024-06-15 UTC
}

fn pin() -> Binding<'static> {
    Binding {
        provider: "office1",
        generation: Generation(2),
        actor: ActorId::new(7).unwrap(),
        space: SpaceId::new(8).unwrap(),
        node: NodeId::new(9).unwrap(),
        version: VersionId::new(10).unwrap(),
        lock_id: [1; 16],
        lock_sha256: Digest(Sha256::digest(LOCK).into()),
        lock_expires_at: at(60),
        save_as_allowed: false,
        max_bytes: 1024,
    }
}

fn round_trip(binding: Binding<'static>) -> [Observation<'static>; 3] {
    let sample = |action, seconds, size| Observation {
        at: at(seconds),
        head: binding.version,
        measured_size: size,
        callback: Callback {
            action,
            binding,
            lock: LOCK,
            size,
        },
    };
    [
        sample(Action::Open, 0, 512),
        sample(Action::Save, 1, 1024),
        sample(Action::Close, 2, 1024),
    ]
}

fn rejects_each_stage(change: impl Fn(&mut Observation<'static>), reason: Refusal) {
    for index in 0..3 {
        let mut samples = round_trip(pin());
        change(&mut samples[index]);
        assert_eq!(pin().verify_callback(&samples[index]), Err(reason));
        assert_eq!(
            qualify(ISOLATED, pin(), samples, at(90)).unwrap_err(),
            reason,
            "callback {index}"
        );
    }
}

#[test]
fn missing_identity_cannot_qualify_even_if_all_callbacks_agree() {
    for (binding, reason) in [
        (
            Binding {
                provider: " ",
                ..pin()
            },
            Refusal::ProviderMismatch,
        ),
        (
            Binding {
                generation: Generation(0),
                ..pin()
            },
            Refusal::ProviderMismatch,
        ),
        (
            Binding {
                lock_id: [0; 16],
                ..pin()
            },
            Refusal::LockMismatch,
        ),
    ] {
        assert_eq!(
            qualify(ISOLATED, binding, round_trip(binding), at(90)).unwrap_err(),
            reason
        );
    }
}

#[test]
fn isolated_evidence_cannot_be_minted_or_redeemed_in_production() {
    assert_eq!(
        qualify(Environment::Production, pin(), round_trip(pin()), at(90)).unwrap_err(),
        Refusal::IsolationRequired
    );
    let receipt = qualify(ISOLATED, pin(), round_trip(pin()), at(90)).unwrap();
    assert_eq!(receipt.verify_for(ISOLATED, at(2)), Ok(pin()));
    assert_eq!(
        receipt.verify_for(Environment::Production, at(2)),
        Err(Refusal::IsolationRequired)
    );
    for time in [at(1), at(90)] {
        assert_eq!(
            receipt.verify_for(ISOLATED, time),
            Err(Refusal::QualificationExpired)
        );
    }
    assert_eq!(
        qualify(ISOLATED, pin(), round_trip(pin()), at(2)).unwrap_err(),
        Refusal::QualificationExpired
    );
}

#[test]
fn requires_an_ordered_open_save_close() {
    for (index, action) in [(0, Action::Save), (1, Action::Close), (2, Action::Open)] {
        let mut samples = round_trip(pin());
        samples[index].callback.action = action;
        assert_eq!(
            qualify(ISOLATED, pin(), samples, at(90)).unwrap_err(),
            Refusal::CallbackOrder
        );
    }
    let mut samples = round_trip(pin());
    samples[1].at = at(3);
    assert_eq!(
        qualify(ISOLATED, pin(), samples, at(90)).unwrap_err(),
        Refusal::CallbackOrder
    );
}

#[test]
fn provider_and_file_identity_must_match_the_independent_pin() {
    rejects_each_stage(
        |s| s.callback.binding.provider = "office2",
        Refusal::ProviderMismatch,
    );
    rejects_each_stage(
        |s| s.callback.binding.generation = Generation(3),
        Refusal::ProviderMismatch,
    );
    rejects_each_stage(
        |s| s.callback.binding.actor = ActorId::new(11).unwrap(),
        Refusal::IdentityMismatch,
    );
    rejects_each_stage(
        |s| s.callback.binding.space = SpaceId::new(12).unwrap(),
        Refusal::IdentityMismatch,
    );
    rejects_each_stage(
        |s| s.callback.binding.node = NodeId::new(13).unwrap(),
        Refusal::IdentityMismatch,
    );
    let other = Binding {
        actor: ActorId::new(11).unwrap(),
        ..pin()
    };
    assert_eq!(
        qualify(ISOLATED, pin(), round_trip(other), at(90)).unwrap_err(),
        Refusal::IdentityMismatch
    );
}

#[test]
fn neither_a_stale_callback_nor_a_changed_head_can_rebase_the_probe() {
    let newer = VersionId::new(11).unwrap();
    rejects_each_stage(
        |s| s.callback.binding.version = newer,
        Refusal::StaleVersion,
    );
    rejects_each_stage(|s| s.head = newer, Refusal::StaleVersion);
    rejects_each_stage(
        |s| {
            s.head = newer;
            s.callback.binding.version = newer;
        },
        Refusal::StaleVersion,
    );
}

#[test]
fn verifies_lock_identity_actual_bytes_digest_and_exact_deadline() {
    rejects_each_stage(
        |s| s.callback.binding.lock_id = [2; 16],
        Refusal::LockMismatch,
    );
    rejects_each_stage(|s| s.callback.lock = b"", Refusal::LockMismatch);
    rejects_each_stage(|s| s.callback.lock = b"other", Refusal::LockDigestMismatch);
    rejects_each_stage(
        |s| s.callback.binding.lock_sha256 = Digest([3; 32]),
        Refusal::LockDigestMismatch,
    );
    for expiry in [at(59), at(61)] {
        rejects_each_stage(
            |s| s.callback.binding.lock_expires_at = expiry,
            Refusal::LockExpiryMismatch,
        );
    }
    for seconds in 0..=2 {
        let binding = Binding {
            lock_expires_at: at(seconds),
            ..pin()
        };
        assert_eq!(
            qualify(ISOLATED, binding, round_trip(binding), at(90)).unwrap_err(),
            Refusal::ExpiredLock
        );
    }
}

#[test]
fn save_as_requires_explicit_permission_and_unchanged_policy() {
    rejects_each_stage(
        |s| s.callback.binding.save_as_allowed = true,
        Refusal::SaveAsPolicyMismatch,
    );
    let mut samples = round_trip(pin());
    samples[1].callback.action = Action::SaveAs;
    assert_eq!(
        qualify(ISOLATED, pin(), samples, at(90)).unwrap_err(),
        Refusal::SaveAsDenied
    );
    let allowed = Binding {
        save_as_allowed: true,
        ..pin()
    };
    let mut samples = round_trip(allowed);
    samples[1].callback.action = Action::SaveAs;
    assert!(qualify(ISOLATED, allowed, samples, at(90)).is_ok());
}

#[test]
fn sizes_must_be_measured_bounded_and_preserved_on_close() {
    rejects_each_stage(
        |s| s.callback.binding.max_bytes = 2048,
        Refusal::SizePolicyMismatch,
    );
    rejects_each_stage(|s| s.callback.size -= 1, Refusal::SizeMismatch);
    for size in [0, 1025, u64::MAX] {
        rejects_each_stage(
            |s| {
                s.measured_size = size;
                s.callback.size = size;
            },
            Refusal::SizeOutOfBounds,
        );
    }
    for max_bytes in [0, MAX_FILE_BYTES + 1] {
        let binding = Binding { max_bytes, ..pin() };
        assert_eq!(
            qualify(ISOLATED, binding, round_trip(binding), at(90)).unwrap_err(),
            Refusal::SizePolicyMismatch
        );
    }
    let mut samples = round_trip(pin());
    samples[2].measured_size = 512;
    samples[2].callback.size = 512;
    assert_eq!(
        qualify(ISOLATED, pin(), samples, at(90)).unwrap_err(),
        Refusal::SizeMismatch
    );
}

#[test]
fn every_exit_blocks_new_sessions_and_live_access_controls_flush() {
    let ready = ProviderState {
        admin_enabled: true,
        qualified_until: Some(at(60)),
        healthy: true,
    };
    assert!(ready.effective_enabled(at(59)));
    assert_eq!(
        ready.active_session(at(59), Access::Write),
        Disposition::Continue
    );
    let unhealthy = ProviderState {
        healthy: false,
        ..ready
    };
    let lost = ProviderState {
        qualified_until: None,
        ..ready
    };
    let disabled = ProviderState {
        admin_enabled: false,
        ..ready
    };
    for (state, now) in [
        (unhealthy, at(1)),
        (lost, at(1)),
        (disabled, at(1)),
        (ready, at(60)),
    ] {
        assert!(!state.effective_enabled(now));
        assert_eq!(
            state.active_session(now, Access::Write),
            Disposition::FlushAndClose
        );
        assert_eq!(
            state.active_session(now, Access::ReadOnly),
            Disposition::ForceReadOnly
        );
        assert_eq!(
            state.active_session(now, Access::Revoked),
            Disposition::Evict
        );
    }
    assert_eq!(
        ready.active_session(at(1), Access::Revoked),
        Disposition::Evict
    );
}

#[test]
fn outage_and_recovery_preserve_both_admin_choices() {
    for admin_enabled in [false, true] {
        let mut state = ProviderState {
            admin_enabled,
            qualified_until: Some(at(60)),
            healthy: true,
        };
        assert_eq!(state.effective_enabled(at(0)), admin_enabled);
        state.healthy = false;
        assert!(!state.effective_enabled(at(1)));
        assert_eq!(state.admin_enabled, admin_enabled);
        state.qualified_until = None;
        state.healthy = true;
        assert!(!state.effective_enabled(at(2)));
        assert_eq!(state.admin_enabled, admin_enabled);
        state.qualified_until = Some(at(90));
        assert_eq!(state.effective_enabled(at(3)), admin_enabled);
        assert_eq!(state.admin_enabled, admin_enabled);
    }
}
