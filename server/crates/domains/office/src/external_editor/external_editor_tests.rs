#![forbid(unsafe_code)]

use super::channel::{
    Blocker, Channel, Denial, Health, Live, Qualification, Revision, Scope, Session,
};
use super::*;
use setjoin_contracts::ids::MailboxId;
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

fn round_trip(binding: Binding<'_>) -> [Observation<'_>; 3] {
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

#[test]
fn callback_bounds_match_provider_ids_and_utf8_lock_lengths() {
    let max_provider = "a".repeat(64);
    let oversized = "a".repeat(65);
    for provider in ["a", "1a", "aB", "a/b", "a\0", "a ", &oversized] {
        let binding = Binding { provider, ..pin() };
        let [sample, ..] = round_trip(binding);
        assert_eq!(
            binding.verify_callback(&sample),
            Err(Refusal::ProviderMismatch)
        );
    }

    let max_lock = "📝".repeat(4096);
    let too_many_chars = "a".repeat(4097);
    let too_many_bytes = "📝".repeat(4097);
    for (lock, result) in [
        (max_lock.as_bytes(), Ok(())),
        (too_many_chars.as_bytes(), Err(Refusal::LockMismatch)),
        (too_many_bytes.as_bytes(), Err(Refusal::LockMismatch)),
        (b"\xff".as_slice(), Err(Refusal::LockMismatch)),
        (b"x\r\n".as_slice(), Err(Refusal::LockMismatch)),
    ] {
        let binding = Binding {
            provider: &max_provider,
            lock_sha256: Digest(Sha256::digest(lock).into()),
            ..pin()
        };
        let [mut sample, ..] = round_trip(binding);
        sample.callback.lock = lock;
        assert_eq!(binding.verify_callback(&sample), result);
    }
}

fn ready_channel() -> Channel<'static> {
    let revision = Revision {
        tenant_id: 1,
        provider: pin().provider,
        generation: pin().generation,
        config_sha256: Digest([2; 32]),
    };
    Channel {
        revision,
        admin_enabled: true,
        draining: false,
        active_qualification_id: Some([3; 16]),
        qualification: Some(Qualification {
            environment: Environment::Production,
            id: [3; 16],
            revision: Revision {
                generation: Generation(1),
                ..revision
            },
            issued_at: at(0),
            expires_at: at(50),
        }),
        health: Some(Health {
            revision,
            observed_at: at(0),
            expires_at: at(40),
            healthy_and_available: true,
        }),
    }
}

fn live(seconds: u64) -> Live<'static> {
    Live {
        now: at(seconds),
        scope: Scope {
            tenant_id: 1,
            account: MailboxId::new(4).unwrap(),
            launch_id: [5; 16],
            fence: Generation(6),
        },
        binding: pin(),
        expires_at: at(55),
        access: Access::Write,
    }
}

fn opened() -> Session<'static> {
    let [open, ..] = round_trip(pin());
    Session::open(&ready_channel(), live(0), &open).unwrap()
}

#[test]
fn evidence_must_match_the_active_configuration_and_activation_step() {
    let ready = ready_channel();
    let q = ready.qualification.unwrap();
    let h = ready.health.unwrap();
    assert_eq!(ready.admission(at(39)), Ok(()));
    assert_eq!(ready.admission(at(40)), Err(Blocker::Unhealthy));
    assert_eq!(ready.admission(at(50)), Err(Blocker::Unqualified));

    let invalid = |channel: Channel<'_>| {
        assert_eq!(channel.admission(at(1)), Err(Blocker::InvalidEvidence));
        assert_eq!(opened().review(&channel, live(1)), Disposition::Evict);
    };
    for qualification in [
        Qualification {
            environment: ISOLATED,
            ..q
        },
        Qualification { id: [9; 16], ..q },
        Qualification {
            issued_at: at(2),
            ..q
        },
        Qualification {
            revision: ready.revision,
            ..q
        },
        Qualification {
            revision: Revision {
                config_sha256: Digest([7; 32]),
                ..q.revision
            },
            ..q
        },
        Qualification {
            revision: Revision {
                tenant_id: 2,
                ..q.revision
            },
            ..q
        },
        Qualification {
            revision: Revision {
                provider: "other",
                ..q.revision
            },
            ..q
        },
    ] {
        invalid(Channel {
            qualification: Some(qualification),
            ..ready
        });
    }
    for health in [
        Health {
            observed_at: at(2),
            ..h
        },
        Health {
            revision: q.revision,
            ..h
        },
        Health {
            revision: Revision {
                tenant_id: 2,
                ..h.revision
            },
            ..h
        },
    ] {
        invalid(Channel {
            health: Some(health),
            ..ready
        });
    }
    for revision in [
        Revision {
            tenant_id: 0,
            ..ready.revision
        },
        Revision {
            generation: Generation(u64::MAX),
            ..ready.revision
        },
        Revision {
            config_sha256: Digest([0; 32]),
            ..ready.revision
        },
    ] {
        let bad = Channel { revision, ..ready };
        assert_eq!(bad.admission(at(1)), Err(Blocker::InvalidRevision));
    }
}

#[test]
fn empty_channel_and_replaced_qualification_cannot_reuse_a_launch() {
    let mut channel = ready_channel();
    channel.qualification = None;
    channel.health = None;
    channel.active_qualification_id = None;
    assert_eq!(channel.admission(at(1)), Err(Blocker::Unqualified));
    let mut session = opened();
    assert_eq!(
        session.review(&channel, live(1)),
        Disposition::FlushAndClose
    );

    let mut replacement = ready_channel();
    replacement.active_qualification_id = Some([8; 16]);
    replacement.qualification.as_mut().unwrap().id = [8; 16];
    assert_eq!(replacement.admission(at(2)), Ok(()));
    assert_eq!(session.review(&replacement, live(2)), Disposition::Evict);
    assert_eq!(opened().review(&replacement, live(2)), Disposition::Evict);
}

#[test]
fn loss_blocks_open_and_latches_exit_even_after_recovery() {
    let ready = ready_channel();
    let mut expired = ready;
    expired.qualification.as_mut().unwrap().expires_at = at(1);
    let mut unhealthy = ready;
    unhealthy.health.as_mut().unwrap().healthy_and_available = false;
    let [mut open, save, close] = round_trip(pin());
    open.at = at(1);
    for (channel, reason) in [
        (
            Channel {
                admin_enabled: false,
                ..ready
            },
            Blocker::Disabled,
        ),
        (
            Channel {
                draining: true,
                ..ready
            },
            Blocker::Draining,
        ),
        (
            Channel {
                qualification: None,
                ..ready
            },
            Blocker::Unqualified,
        ),
        (expired, Blocker::Unqualified),
        (
            Channel {
                health: None,
                ..ready
            },
            Blocker::Unhealthy,
        ),
        (unhealthy, Blocker::Unhealthy),
    ] {
        assert_eq!(
            Session::open(&channel, live(1), &open).err(),
            Some(Denial::Provider(reason))
        );
        let mut session = opened();
        assert_eq!(
            session.review(&channel, live(1)),
            Disposition::FlushAndClose
        );
        assert_eq!(channel.admin_enabled, reason != Blocker::Disabled);
        assert_eq!(
            session.verify_callback(&ready, live(1), &save),
            Ok(Disposition::FlushAndClose)
        );
        assert_eq!(
            session.verify_callback(&ready, live(1), &save),
            Err(Denial::Callback(Refusal::CallbackOrder))
        );
        assert_eq!(
            session.verify_callback(&ready, live(2), &close),
            Ok(Disposition::Evict)
        );
        assert_eq!(session.review(&ready, live(3)), Disposition::Evict);
    }
}

#[test]
fn live_scope_lease_and_time_are_rechecked_and_eviction_is_terminal() {
    let ready = ready_channel();
    let facts = live(1);
    for scope in [
        Scope {
            tenant_id: 2,
            ..facts.scope
        },
        Scope {
            account: MailboxId::new(5).unwrap(),
            ..facts.scope
        },
        Scope {
            launch_id: [6; 16],
            ..facts.scope
        },
        Scope {
            fence: Generation(7),
            ..facts.scope
        },
    ] {
        let mut session = opened();
        assert_eq!(
            session.review(&ready, Live { scope, ..facts }),
            Disposition::Evict
        );
        assert_eq!(session.review(&ready, facts), Disposition::Evict);
    }
    let mut changed = facts;
    changed.binding.actor = ActorId::new(99).unwrap();
    assert_eq!(opened().review(&ready, changed), Disposition::Evict);
    let extended = Live {
        expires_at: at(90),
        ..live(55)
    };
    assert_eq!(opened().review(&ready, extended), Disposition::Evict);
    let mut session = opened();
    assert_eq!(session.review(&ready, facts), Disposition::Continue);
    assert_eq!(session.review(&ready, live(0)), Disposition::Evict);
}

#[test]
fn access_loss_overrides_pending_flush_and_cannot_be_undone() {
    let ready = ready_channel();
    let drain = Channel {
        draining: true,
        ..ready
    };
    let [open, save, ..] = round_trip(pin());
    for (access, exit) in [
        (Access::Revoked, Disposition::Evict),
        (Access::ReadOnly, Disposition::ForceReadOnly),
    ] {
        let denied = Live { access, ..live(0) };
        assert_eq!(
            Session::open(&ready, denied, &open).err(),
            Some(Denial::AccessDenied)
        );
        let mut session = opened();
        assert_eq!(session.review(&drain, live(0)), Disposition::FlushAndClose);
        assert_eq!(
            session.verify_callback(&drain, Live { access, ..live(1) }, &save),
            Err(Denial::AccessDenied)
        );
        assert_eq!(session.review(&ready, live(2)), exit);
    }
}

#[test]
fn live_callbacks_share_the_probe_checks_and_cannot_save_as_during_exit() {
    let ready = ready_channel();
    let [_, mut save, mut close] = round_trip(pin());
    let check = |sample: &Observation<'_>, reason| {
        assert_eq!(
            opened().verify_callback(&ready, live(1), sample),
            Err(Denial::Callback(reason))
        );
    };
    save.callback.action = Action::SaveAs;
    check(&save, Refusal::SaveAsDenied);
    save.callback.action = Action::Save;
    save.callback.lock = b"stale";
    check(&save, Refusal::LockDigestMismatch);
    save.callback.lock = LOCK;
    save.head = VersionId::new(11).unwrap();
    check(&save, Refusal::StaleVersion);
    save.head = pin().version;
    let mut session = opened();
    assert_eq!(
        session.verify_callback(&ready, live(1), &save),
        Ok(Disposition::Continue)
    );
    close.measured_size = 512;
    close.callback.size = 512;
    assert_eq!(
        session.verify_callback(&ready, live(2), &close),
        Err(Denial::Callback(Refusal::SizeMismatch))
    );

    let binding = Binding {
        save_as_allowed: true,
        ..pin()
    };
    let [open, mut copy, ..] = round_trip(binding);
    let facts = |time| Live {
        binding,
        ..live(time)
    };
    copy.callback.action = Action::SaveAs;
    assert_eq!(
        Session::open(&ready, facts(0), &open)
            .unwrap()
            .verify_callback(&ready, facts(1), &copy),
        Ok(Disposition::Continue)
    );
    let mut session = Session::open(&ready, facts(0), &open).unwrap();
    let drain = Channel {
        draining: true,
        ..ready
    };
    assert_eq!(
        session.verify_callback(&drain, facts(1), &copy),
        Err(Denial::AccessDenied)
    );
}
