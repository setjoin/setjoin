#![forbid(unsafe_code)]

use setjoin_contracts::ids::ActorId;
use setjoin_devices::{
    client_version_policy::{Action, Client, ClientVersionPolicy, PlatformFloor},
    eas_ping_backoff_guard as ping, eas_provision_nonce as provision,
    eas_wipe_command_guard as command,
    exchange_mobile_policy::{
        CheckIn, Enrollment, Error, Event, EvictionFailed, MobileDevice, MobileDeviceMailboxPolicy,
        SessionRevoker, State, WipeLevel,
    },
    mdm_compliance_eval::{
        AuditSnapshot, EnrollmentState, Policy, Posture, QuarantineReason, Revocation, Violations,
    },
    remote_wipe_ledger::Binding,
};
use setjoin_http_wire::eas_sync::RemoteWipe;
use std::{cell::RefCell, num::NonZeroU32};

const TENANT: i64 = 7;
const POLICY: Policy<'static> = Policy {
    min_os_version: "18.2",
    require_device_encryption: true,
    min_passcode_length: 6,
    require_biometric: true,
    grace_period_mins: 1,
    wipe_on_revocation: Some(WipeLevel::Account),
};
const HEALTHY: Posture<'static> = Posture {
    os_version: Some("18.2"),
    encryption_enabled: Some(true),
    passcode_length: Some(6),
    biometric_enabled: Some(true),
    jailbroken_or_rooted: Some(false),
};
const MAILBOX: MobileDeviceMailboxPolicy<'static> = MobileDeviceMailboxPolicy {
    default_access: Action::Allow,
    matching_rules: &[],
    versions: ClientVersionPolicy {
        floors: &[PlatformFloor {
            platform: "ios",
            min_app_version: "3.0",
        }],
        overrides: &[],
    },
    policy_key: NonZeroU32::MIN,
    min_password_length: 6,
    max_inactivity_minutes: 5,
    max_failed_attempts: 5,
    require_device_encryption: true,
};

fn enrollment(owner: i64, device: i64, generation: u64) -> Enrollment {
    Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap()
}

fn binding(enrollment: Enrollment) -> Binding {
    Binding {
        tenant_id: TENANT,
        enrollment,
    }
}

fn facts(enrollment: Enrollment) -> EnrollmentState {
    EnrollmentState {
        enrollment,
        revocation: Revocation::Active,
        noncompliant_since: None,
    }
}

fn check_in(enroll_state: &'static str, snapshot: AuditSnapshot, now: i64) -> Event<'static> {
    Event::CheckIn {
        policy: &MAILBOX,
        now,
        report: CheckIn {
            client: Client {
                platform: "ios",
                client_family: "EAS",
                app_version: "3.1",
                user_agent: "Mail/3.1",
            },
            enroll_state,
            compliance_status: snapshot.compliance_status(),
            mam_locked: false,
            wipe_requested: false,
            applied_policy_key: Some(MAILBOX.policy_key),
            passcode_compliant: true,
            password_length: 6,
            inactivity_minutes: 5,
            max_failed_attempts: 5,
            encryption_enabled: true,
        },
    }
}

fn device(binding: Binding, state: State) -> ping::Device {
    ping::Device {
        binding,
        state: Some(state),
        remote_wipe: RemoteWipe::None,
    }
}

// Withdraw the active Ping authorization without permanently closing a binding
// that may only be quarantined. Terminal facts are observed separately.
struct PingSessions(RefCell<ping::Guard>);

impl PingSessions {
    fn new() -> Self {
        Self(RefCell::new(
            ping::Guard::new(ping::Policy {
                tenant_id: TENANT,
                min_heartbeat_seconds: 120,
                max_heartbeat_seconds: 600,
                max_folders: 4,
                max_bindings: 4,
            })
            .unwrap(),
        ))
    }
}

impl SessionRevoker for &PingSessions {
    fn revoke_and_evict(&mut self, enrollment: Enrollment) -> Result<(), EvictionFailed> {
        let target = binding(enrollment);
        let withdrawn = ping::Device {
            binding: target,
            state: None,
            remote_wipe: RemoteWipe::None,
        };
        match self.0.borrow_mut().refresh(target, withdrawn, 100) {
            Err(ping::Denial::DeviceNotAllowed) => Ok(()),
            _ => Err(EvictionFailed),
        }
    }
}

#[test]
fn approval_and_current_compliance_are_both_required() {
    let target = enrollment(11, 21, 1);
    let sessions = PingSessions::new();
    let mut mobile = MobileDevice::enroll(target, &sessions);
    assert_eq!(mobile.state(), State::Quarantined);
    let active = facts(target);
    let good = POLICY.evaluate(target, active, HEALTHY, 100);
    assert_eq!(good, AuditSnapshot::Compliant);
    assert_eq!(
        mobile.apply(target, check_in("enrolled", good, 100)),
        Ok(State::Quarantined)
    );
    assert_eq!(
        mobile.apply(target, check_in("approved", good, 100)),
        Ok(State::Allowed)
    );

    let failing = EnrollmentState {
        noncompliant_since: Some(101),
        ..active
    };
    let outdated = Posture {
        os_version: Some("18.1"),
        ..HEALTHY
    };
    let violations = Violations {
        outdated_os: true,
        ..Violations::default()
    };
    let grace = POLICY.evaluate(target, failing, outdated, 160);
    assert_eq!(
        grace,
        AuditSnapshot::Grace {
            violations,
            remaining_secs: 1
        }
    );
    let expired = POLICY.evaluate(target, failing, outdated, 161);
    assert_eq!(
        expired,
        AuditSnapshot::Quarantined(QuarantineReason::Noncompliant(violations))
    );
    for (now, decision) in [(160, grace), (161, expired)] {
        assert_eq!(
            mobile.apply(target, check_in("approved", decision, now)),
            Ok(State::Quarantined)
        );
    }
    let recovered = POLICY.evaluate(target, failing, HEALTHY, 162);
    assert_eq!(
        mobile.apply(target, check_in("approved", recovered, 162)),
        Ok(State::Allowed)
    );
}

#[test]
fn revocation_evicts_only_the_target_and_wipe_requires_matching_receipt() {
    let target = enrollment(11, 21, 1);
    let sessions = PingSessions::new();
    let mut mobile = MobileDevice::enroll(target, &sessions);
    let good = POLICY.evaluate(target, facts(target), HEALTHY, 100);
    assert_eq!(
        mobile.apply(target, check_in("approved", good, 100)),
        Ok(State::Allowed)
    );
    let live = device(binding(target), mobile.state());
    let peer = device(binding(enrollment(12, 21, 1)), State::Allowed);
    let ping = ping::Ping {
        heartbeat_seconds: 120,
        folder_count: 1,
    };
    let poll = sessions
        .0
        .borrow_mut()
        .admit(live.binding, live, ping, 100)
        .unwrap();
    let other = sessions
        .0
        .borrow_mut()
        .admit(peer.binding, peer, ping, 100)
        .unwrap();

    let revoked = EnrollmentState {
        revocation: Revocation::Revoked,
        ..facts(target)
    };
    let decision = POLICY.evaluate(target, revoked, HEALTHY, 100);
    let AuditSnapshot::Revoked { wipe: Some(level) } = decision else {
        panic!("expected authorized account wipe, got {decision:?}");
    };
    assert_eq!(level, WipeLevel::Account);
    assert_eq!(mobile.apply(target, Event::Revoke), Ok(State::Revoked));
    assert_eq!(
        sessions
            .0
            .borrow_mut()
            .finish(poll, live, ping::End::Response, 100),
        Err(ping::Denial::StalePoll)
    );
    assert_eq!(
        sessions
            .0
            .borrow_mut()
            .finish(other, peer, ping::End::Response, 100),
        Ok(())
    );
    assert_eq!(
        mobile.apply(target, check_in("approved", good, 100)),
        Ok(State::Revoked)
    );

    assert_eq!(
        mobile.apply(target, Event::RequestWipe(level)),
        Ok(State::WipeRequested(Some(level)))
    );
    let mut guard = command::Guard::new(live.binding).unwrap();
    guard.observe(device(live.binding, mobile.state())).unwrap();
    assert!(guard.is_fenced());
    assert!(matches!(
        guard.deliver(live, 101),
        Err(command::Denial::Fenced)
    ));
    assert_eq!(
        mobile.apply(target, Event::ConfirmExecution(level)),
        Err(Error::InvalidTransition)
    );
    assert_eq!(
        mobile.apply(target, Event::AcknowledgeWipe(WipeLevel::Device)),
        Err(Error::InvalidTransition)
    );
    assert_eq!(
        mobile.apply(target, Event::AcknowledgeWipe(level)),
        Ok(State::WipeAcknowledged(level))
    );
    let fresh = enrollment(11, 22, 2);
    assert_eq!(
        mobile.apply(target, Event::ReEnroll(fresh)),
        Err(Error::InvalidTransition)
    );
    assert_eq!(
        mobile.apply(target, Event::ConfirmExecution(level)),
        Ok(State::WipeExecuted(level))
    );
    assert_eq!(
        mobile.apply(target, check_in("approved", good, 102)),
        Ok(State::WipeExecuted(level))
    );

    for invalid in [
        enrollment(12, 22, 2),
        enrollment(11, 21, 2),
        enrollment(11, 22, 1),
    ] {
        assert_eq!(
            mobile.apply(target, Event::ReEnroll(invalid)),
            Err(Error::InvalidTransition)
        );
    }
    assert_eq!(
        mobile.apply(target, Event::ReEnroll(fresh)),
        Ok(State::Quarantined)
    );
    assert_eq!(
        mobile.apply(target, Event::RequestWipe(level)),
        Err(Error::WrongEnrollment)
    );
    let current = POLICY.evaluate(fresh, facts(fresh), HEALTHY, 103);
    assert_eq!(
        mobile.apply(fresh, check_in("approved", current, 103)),
        Ok(State::Allowed)
    );
}

#[test]
fn device_wipe_rejects_receipts_from_another_owner_device_or_generation() {
    let target = enrollment(11, 21, 2);
    let sessions = PingSessions::new();
    let mut mobile = MobileDevice::enroll(target, &sessions);
    let level = WipeLevel::Device;
    let pending = State::WipeRequested(Some(level));
    assert_eq!(mobile.apply(target, Event::RequestWipe(level)), Ok(pending));
    for foreign in [
        enrollment(12, 21, 2),
        enrollment(11, 22, 2),
        enrollment(11, 21, 1),
    ] {
        assert_eq!(
            mobile.apply(foreign, Event::AcknowledgeWipe(level)),
            Err(Error::WrongEnrollment)
        );
        assert_eq!(mobile.state(), pending);
    }
    for _ in 0..2 {
        assert_eq!(
            mobile.apply(target, Event::AcknowledgeWipe(level)),
            Ok(State::WipeAcknowledged(level))
        );
    }
    assert_eq!(
        mobile.apply(enrollment(11, 21, 1), Event::ConfirmExecution(level)),
        Err(Error::WrongEnrollment)
    );
    assert_eq!(mobile.state(), State::WipeAcknowledged(level));
    assert_eq!(
        mobile.apply(target, Event::ConfirmExecution(level)),
        Ok(State::WipeExecuted(level))
    );
}

#[test]
fn foreign_bindings_cannot_consume_provision_or_fence_the_owner() {
    let owner = enrollment(11, 21, 2);
    assert!(Enrollment::new(owner.owner, 21, 0).is_none());
    assert!(Enrollment::new(owner.owner, 0, 2).is_none());
    let live = binding(owner);
    let ledger = provision::ProvisionNonceLedger::new(1, 30).unwrap();
    let challenge = ledger.issue(live, 100).unwrap();
    let mut guard = command::Guard::new(live).unwrap();
    for foreign in [
        Binding {
            tenant_id: TENANT + 1,
            ..live
        },
        binding(enrollment(12, 21, 2)),
        binding(enrollment(11, 22, 2)),
        binding(enrollment(11, 21, 1)),
    ] {
        assert_eq!(
            ledger.consume(foreign, &challenge.nonce, 101),
            Err(provision::Denial::InvalidChallenge)
        );
        assert_eq!(
            guard.observe(device(foreign, State::Revoked)),
            Err(command::Denial::BindingMismatch)
        );
        assert!(!guard.is_fenced());
        if foreign.tenant_id == TENANT {
            let revoked = EnrollmentState {
                revocation: Revocation::Revoked,
                ..facts(foreign.enrollment)
            };
            assert_eq!(
                POLICY.evaluate(owner, revoked, HEALTHY, 101),
                AuditSnapshot::Quarantined(QuarantineReason::EnrollmentMismatch)
            );
        }
    }
    assert_eq!(ledger.consume(live, &challenge.nonce, 102), Ok(()));
    assert_eq!(
        ledger.consume(live, &challenge.nonce, 102),
        Err(provision::Denial::InvalidChallenge)
    );
    guard.observe(device(live, State::Revoked)).unwrap();
    assert!(guard.is_fenced());
}
