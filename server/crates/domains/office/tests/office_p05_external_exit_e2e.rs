//! P05 (#1063) exercises isolated probes and live session decisions in memory.
//! A proposed save never advances the Drive head.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId, NodeId, SpaceId, VersionId};
use setjoin_office::external_editor::{
    channel::{Blocker, Channel, Denial, Health, Live, Qualification, Revision, Scope, Session},
    qualify, Access, Action, Binding, Callback, Disposition, Environment, Observation, Refusal,
};
use sha2::{Digest as _, Sha256};

const LOCK: &[u8] = b"editor\tlock ";
const ORIGINAL: u64 = 512;
const EDITED: u64 = 768;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn channel(health_at: u64) -> Channel<'static> {
    let revision = Revision {
        tenant_id: 11,
        provider: "external-editor",
        generation: Generation(8),
        config_sha256: Digest([1; 32]),
    };
    Channel {
        revision,
        admin_enabled: true,
        draining: false,
        active_qualification_id: Some([2; 16]),
        qualification: Some(Qualification {
            environment: Environment::Production,
            id: [2; 16],
            revision: Revision {
                generation: Generation(7),
                ..revision
            },
            issued_at: at(4),
            expires_at: at(60),
        }),
        health: Some(Health {
            revision,
            observed_at: at(health_at),
            expires_at: at(40),
            healthy_and_available: true,
        }),
    }
}

fn writer(seconds: u64) -> Live<'static> {
    Live {
        now: at(seconds),
        scope: Scope {
            tenant_id: 11,
            account: MailboxId::new(12).unwrap(),
            launch_id: [3; 16],
            fence: Generation(4),
        },
        binding: Binding {
            provider: "external-editor",
            generation: Generation(8),
            actor: ActorId::new(13).unwrap(),
            space: SpaceId::new(14).unwrap(),
            node: NodeId::new(15).unwrap(),
            version: VersionId::new(16).unwrap(),
            lock_id: [5; 16],
            lock_sha256: Digest(Sha256::digest(LOCK).into()),
            lock_expires_at: at(30),
            save_as_allowed: true,
            max_bytes: 1024,
        },
        expires_at: at(50),
        access: Access::Write,
    }
}

fn observe(live: Live<'_>, action: Action, size: u64) -> Observation<'_> {
    Observation {
        at: live.now,
        head: live.binding.version,
        measured_size: size,
        callback: Callback {
            action,
            binding: live.binding,
            lock: LOCK,
            size,
        },
    }
}

fn open(channel: &Channel<'static>, live: Live<'static>) -> Result<Session<'static>, Denial> {
    Session::open(channel, live, &observe(live, Action::Open, ORIGINAL))
}

#[test]
fn isolated_round_trip_cannot_substitute_for_production_qualification() {
    let probe = |seconds| {
        let mut live = writer(seconds);
        live.binding.generation = Generation(7);
        live
    };
    let pin = probe(1).binding;
    let samples = || {
        [
            observe(probe(1), Action::Open, ORIGINAL),
            observe(probe(2), Action::SaveAs, EDITED),
            observe(probe(3), Action::Close, EDITED),
        ]
    };
    let isolated = Environment::IsolatedQualification;
    assert_eq!(
        qualify(Environment::Production, pin, samples(), at(10)).err(),
        Some(Refusal::IsolationRequired)
    );
    let receipt = qualify(isolated, pin, samples(), at(10)).unwrap();
    assert_eq!(receipt.verify_for(isolated, at(3)), Ok(pin));
    assert_eq!(
        receipt.verify_for(Environment::Production, at(6)),
        Err(Refusal::IsolationRequired)
    );
    assert_eq!(
        receipt.verify_for(isolated, at(10)),
        Err(Refusal::QualificationExpired)
    );

    let ready = channel(5);
    let mut isolated_only = ready;
    isolated_only.qualification.as_mut().unwrap().environment = isolated;
    assert_eq!(
        open(&isolated_only, writer(6)).err(),
        Some(Denial::Provider(Blocker::InvalidEvidence))
    );
    assert!(open(&ready, writer(6)).is_ok());
}

#[test]
fn close_after_save_as_still_checks_the_original_head_and_exact_lock_bytes() {
    let ready = channel(5);
    let mut session = open(&ready, writer(6)).unwrap();
    let copy = observe(writer(7), Action::SaveAs, EDITED);
    assert_eq!(
        session.verify_callback(&ready, writer(7), &copy),
        Ok(Disposition::Continue)
    );
    let mut close = observe(writer(8), Action::Close, EDITED);
    close.head = VersionId::new(17).unwrap();
    assert_eq!(
        session.verify_callback(&ready, writer(8), &close),
        Err(Denial::Callback(Refusal::StaleVersion))
    );
    close.head = writer(8).binding.version;
    close.callback.lock = b"editor\tlock";
    assert_eq!(
        session.verify_callback(&ready, writer(8), &close),
        Err(Denial::Callback(Refusal::LockDigestMismatch))
    );
    close.callback.lock = LOCK;
    assert_eq!(
        session.verify_callback(&ready, writer(8), &close),
        Ok(Disposition::Evict)
    );
}

#[test]
fn health_from_the_qualified_generation_cannot_rescue_a_pending_flush() {
    let ready = channel(5);
    let mut session = open(&ready, writer(6)).unwrap();
    let missing = Channel {
        health: None,
        ..ready
    };
    assert_eq!(
        session.review(&missing, writer(7)),
        Disposition::FlushAndClose
    );

    // Activation advanced the generation. Even a fresh sample for the
    // pre-activation revision contradicts the live session's evidence.
    let mut wrong = channel(8);
    wrong.health.as_mut().unwrap().revision = ready.qualification.unwrap().revision;
    assert_eq!(wrong.admission(at(8)), Err(Blocker::InvalidEvidence));
    let save = observe(writer(8), Action::Save, EDITED);
    assert_eq!(
        session.verify_callback(&wrong, writer(8), &save),
        Err(Denial::AccessDenied)
    );
    assert_eq!(session.review(&channel(9), writer(9)), Disposition::Evict);
}

#[test]
fn recovery_admits_a_fresh_launch_but_the_exiting_writer_can_only_flush_once() {
    let ready = channel(5);
    let recovered = channel(8);
    let mut disabled = ready;
    disabled.admin_enabled = false;
    let mut draining = ready;
    draining.draining = true;
    let mut withdrawn = ready;
    withdrawn.qualification = None;
    withdrawn.active_qualification_id = None;
    let mut offline = ready;
    offline.health = None;

    for (blocked, reason) in [
        (disabled, Blocker::Disabled),
        (draining, Blocker::Draining),
        (withdrawn, Blocker::Unqualified),
        (offline, Blocker::Unhealthy),
    ] {
        let mut session = open(&ready, writer(6)).unwrap();
        assert_eq!(
            open(&blocked, writer(7)).err(),
            Some(Denial::Provider(reason))
        );
        assert_eq!(
            session.review(&blocked, writer(7)),
            Disposition::FlushAndClose
        );

        let mut fresh = writer(8);
        fresh.scope.launch_id = [6; 16];
        let mut new_session = open(&recovered, fresh).unwrap();
        let copy = observe(writer(8), Action::SaveAs, EDITED);
        assert_eq!(
            new_session.verify_callback(&recovered, fresh, &copy),
            Ok(Disposition::Continue)
        );
        assert_eq!(
            session.verify_callback(&recovered, writer(8), &copy),
            Err(Denial::AccessDenied)
        );

        let mut save = observe(writer(9), Action::Save, EDITED);
        save.callback.size = ORIGINAL;
        assert_eq!(
            session.verify_callback(&recovered, writer(9), &save),
            Err(Denial::Callback(Refusal::SizeMismatch))
        );
        save.callback.size = EDITED;
        assert_eq!(
            session.verify_callback(&recovered, writer(9), &save),
            Ok(Disposition::FlushAndClose)
        );
        assert_eq!(
            session.verify_callback(&recovered, writer(9), &save),
            Err(Denial::Callback(Refusal::CallbackOrder))
        );
        let close = observe(writer(10), Action::Close, EDITED);
        assert_eq!(
            session.verify_callback(&recovered, writer(10), &close),
            Ok(Disposition::Evict)
        );
        assert_eq!(session.review(&recovered, writer(11)), Disposition::Evict);
    }
}

#[test]
fn access_loss_after_a_proposal_controls_whether_a_matching_close_is_allowed() {
    let ready = channel(5);
    let draining = Channel {
        draining: true,
        ..ready
    };
    for access in [Access::ReadOnly, Access::Revoked] {
        let mut session = open(&ready, writer(6)).unwrap();
        let save = observe(writer(7), Action::Save, EDITED);
        assert_eq!(
            session.verify_callback(&draining, writer(7), &save),
            Ok(Disposition::FlushAndClose)
        );
        let changed = Live {
            access,
            ..writer(8)
        };
        let exit = session.review(&draining, changed);
        let close = observe(writer(9), Action::Close, EDITED);
        if access == Access::ReadOnly {
            assert_eq!(exit, Disposition::ForceReadOnly);
            assert_eq!(
                session.review(&ready, writer(9)),
                Disposition::ForceReadOnly
            );
            let original = observe(writer(9), Action::Close, ORIGINAL);
            assert_eq!(
                session.verify_callback(&ready, writer(9), &original),
                Err(Denial::Callback(Refusal::SizeMismatch))
            );
            assert_eq!(
                session.verify_callback(&ready, writer(9), &close),
                Ok(Disposition::Evict)
            );
        } else {
            assert_eq!(exit, Disposition::Evict);
            assert_eq!(
                session.verify_callback(&ready, writer(9), &close),
                Err(Denial::AccessDenied)
            );
        }
        assert_eq!(session.review(&ready, writer(10)), Disposition::Evict);
    }
}

#[test]
fn a_later_lease_cannot_extend_the_lock_or_a_shortened_session_during_exit() {
    let ready = channel(5);
    let draining = Channel {
        draining: true,
        ..ready
    };
    for (lease, deadline) in [(50, 30), (15, 15)] {
        let mut session = open(&ready, writer(6)).unwrap();
        let revised = Live {
            expires_at: at(lease),
            ..writer(7)
        };
        assert_eq!(
            session.review(&draining, revised),
            Disposition::FlushAndClose
        );
        let last = writer(deadline - 1);
        let save = observe(last, Action::Save, EDITED);
        assert_eq!(
            session.verify_callback(&ready, last, &save),
            Ok(Disposition::FlushAndClose)
        );
        let expired = writer(deadline);
        assert_eq!(ready.admission(expired.now), Ok(()));
        let close = observe(expired, Action::Close, EDITED);
        assert_eq!(
            session.verify_callback(&ready, expired, &close),
            Err(Denial::AccessDenied)
        );
        assert_eq!(
            session.review(&ready, writer(deadline + 1)),
            Disposition::Evict
        );
    }
}
