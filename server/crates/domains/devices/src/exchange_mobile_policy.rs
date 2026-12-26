//! In-memory Exchange ActiveSync access for one authoritative enrollment.
//! Callers resolve ownership, live grants, effective rules and committed MDM,
//! MAM and lockdown facts before dispatch. Never construct an enrollment from
//! a client report. Replay outstanding wipes before admitting traffic on restart.
//! Only a successful check-in returning `Allowed` admits mailbox traffic.
#![forbid(unsafe_code)]

use crate::client_version_policy::{Action, Client, ClientVersionPolicy};
use setjoin_contracts::ids::ActorId;
use std::num::{NonZeroU32, NonZeroU64};

/// Use the canonical devices.id, never the MAM registry id. Generation is
/// issued by the enrollment authority and increases across replacements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Enrollment {
    pub owner: ActorId,
    device_id: i64,
    pub generation: NonZeroU64,
}

impl Enrollment {
    pub fn new(owner: ActorId, device_id: i64, generation: u64) -> Option<Self> {
        (device_id > 0).then_some(Self {
            owner,
            device_id,
            generation: NonZeroU64::new(generation)?,
        })
    }

    pub fn device_id(self) -> i64 {
        self.device_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WipeLevel {
    Account,
    Device,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Quarantined,
    Allowed,
    Blocked,
    Revoked,
    /// The MAM projection can signal a wipe before its MDM level is known.
    WipeRequested(Option<WipeLevel>),
    WipeAcknowledged(WipeLevel),
    /// Client-attested execution. The old enrollment remains unusable.
    WipeExecuted(WipeLevel),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongEnrollment,
    InvalidTransition,
    EvictionFailed,
}

/// Effective provisioning policy. Matching ABQ rules include device-specific
/// and device-class decisions. The organization default applies on no match.
pub struct MobileDeviceMailboxPolicy<'a> {
    pub default_access: Action,
    pub matching_rules: &'a [Action],
    pub versions: ClientVersionPolicy<'a>,
    pub policy_key: NonZeroU32,
    pub min_password_length: u8,
    pub max_inactivity_minutes: u16,
    pub max_failed_attempts: u8,
    pub require_device_encryption: bool,
}

/// Authoritative posture for this enrollment plus the current EAS client.
/// An absent provision key or unknown status never establishes compliance.
#[derive(Clone, Copy)]
pub struct CheckIn<'a> {
    pub client: Client<'a>,
    pub enroll_state: &'a str,
    pub compliance_status: &'a str,
    pub mam_locked: bool,
    pub wipe_requested: bool,
    pub applied_policy_key: Option<NonZeroU32>,
    pub passcode_compliant: bool,
    pub password_length: u8,
    pub inactivity_minutes: u16,
    pub max_failed_attempts: u8,
    pub encryption_enabled: bool,
}

impl MobileDeviceMailboxPolicy<'_> {
    fn version_action(&self, client: Client<'_>, now: i64) -> Action {
        // Bound scans before normalization. Version::parse already caps each
        // version (including override endpoints) at 43 bytes.
        const LABEL: usize = 128;
        const AGENT: usize = 1024;
        if now < 0
            || client.platform.len() > LABEL
            || client.client_family.len() > LABEL
            || client.user_agent.len() > AGENT
            || self.versions.floors.len() > 64
            || self.versions.overrides.len() > 256
            || self
                .versions
                .floors
                .iter()
                .any(|f| f.platform.len() > LABEL)
            || self.versions.overrides.iter().any(|r| {
                r.client_family.len() > LABEL
                    || r.user_agent_prefix.is_some_and(|p| p.len() > AGENT)
            })
        {
            return Action::Block;
        }
        self.versions.evaluate(client, now).action
    }

    fn access(&self, report: CheckIn<'_>, now: i64) -> State {
        if report.enroll_state == "revoked" {
            return State::Revoked;
        }
        if report.mam_locked
            || self.matching_rules.len() > 256
            || self.min_password_length == 0
            || self.max_inactivity_minutes == 0
            || self.max_failed_attempts == 0
        {
            return State::Blocked;
        }
        let enrollment = match report.enroll_state {
            "approved" => Action::Allow,
            "enrolled" => Action::Quarantine,
            _ => Action::Block,
        };
        let compliance = match report.compliance_status {
            "compliant" => Action::Allow,
            "grace" | "quarantined" | "unknown" => Action::Quarantine,
            _ => Action::Block,
        };
        let abq = self
            .matching_rules
            .iter()
            .copied()
            .max()
            .unwrap_or(self.default_access);
        let action = abq
            .max(enrollment)
            .max(compliance)
            .max(self.version_action(report.client, now));
        if action == Action::Block {
            return State::Blocked;
        }
        if action == Action::Quarantine
            || report.applied_policy_key != Some(self.policy_key)
            || !report.passcode_compliant
            || report.password_length < self.min_password_length
            || !(1..=self.max_inactivity_minutes).contains(&report.inactivity_minutes)
            || !(1..=self.max_failed_attempts).contains(&report.max_failed_attempts)
            || (self.require_device_encryption && !report.encryption_enabled)
        {
            return State::Quarantined;
        }
        State::Allowed
    }
}

pub enum Event<'a> {
    CheckIn {
        policy: &'a MobileDeviceMailboxPolicy<'a>,
        report: CheckIn<'a>,
        /// Trusted Unix seconds for client version rules.
        now: i64,
    },
    Revoke,
    RequestWipe(WipeLevel),
    AcknowledgeWipe(WipeLevel),
    ConfirmExecution(WipeLevel),
    ReEnroll(Enrollment),
}

impl State {
    fn transition(self, event: Event<'_>) -> Result<Self, Error> {
        use State::*;
        match (self, event) {
            (WipeRequested(None), Event::RequestWipe(level)) => Ok(WipeRequested(Some(level))),
            (WipeRequested(Some(l)) | WipeAcknowledged(l), Event::RequestWipe(level))
                if l == level =>
            {
                Ok(self)
            }
            (WipeRequested(Some(l)) | WipeAcknowledged(l), Event::AcknowledgeWipe(level))
                if l == level =>
            {
                Ok(WipeAcknowledged(l))
            }
            (WipeAcknowledged(l) | WipeExecuted(l), Event::ConfirmExecution(level))
                if l == level =>
            {
                Ok(WipeExecuted(l))
            }
            (
                WipeRequested(_) | WipeAcknowledged(_) | WipeExecuted(_),
                Event::CheckIn { .. } | Event::Revoke,
            ) => Ok(self),
            (WipeRequested(_) | WipeAcknowledged(_) | WipeExecuted(_), _) => {
                Err(Error::InvalidTransition)
            }
            (_, Event::RequestWipe(level)) => Ok(WipeRequested(Some(level))),
            (_, Event::CheckIn { report, .. }) if report.wipe_requested => Ok(WipeRequested(None)),
            (Revoked, Event::CheckIn { .. }) | (_, Event::Revoke) => Ok(Revoked),
            (
                _,
                Event::CheckIn {
                    policy,
                    report,
                    now,
                },
            ) => Ok(policy.access(report, now)),
            _ => Err(Error::InvalidTransition),
        }
    }
}

/// Revoke credentials and synchronously close all live sessions for exactly
/// this binding. Implementations must tolerate retries after partial failure.
pub trait SessionRevoker {
    fn revoke_and_evict(&mut self, enrollment: Enrollment) -> Result<(), EvictionFailed>;
}

#[derive(Clone, Copy, Debug)]
pub struct EvictionFailed;

enum Eviction {
    Unchecked,
    Pending,
    Complete,
}

/// Serialize check-ins and administrative events for the enrollment. A failed
/// eviction keeps the denial in force and must succeed before access can resume.
pub struct MobileDevice<R> {
    enrollment: Enrollment,
    state: State,
    eviction: Eviction,
    sessions: R,
}

impl<R: SessionRevoker> MobileDevice<R> {
    pub fn enroll(enrollment: Enrollment, sessions: R) -> Self {
        Self {
            enrollment,
            state: State::Quarantined,
            eviction: Eviction::Unchecked,
            sessions,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn apply(&mut self, target: Enrollment, event: Event<'_>) -> Result<State, Error> {
        if target != self.enrollment {
            return Err(Error::WrongEnrollment);
        }
        let (binding, state) = if let Event::ReEnroll(fresh) = event {
            if !matches!(self.state, State::Revoked | State::WipeExecuted(_))
                || fresh.owner != target.owner
                || fresh.device_id == target.device_id
                || fresh.generation <= target.generation
            {
                return Err(Error::InvalidTransition);
            }
            (fresh, State::Quarantined)
        } else {
            (target, self.state.transition(event)?)
        };
        let reset_eviction = binding != target || state == State::Allowed;
        // Latch denial before calling out. Even a first quarantine can have
        // live sessions after restart. Wipe progress never reopens admission.
        if !reset_eviction {
            self.state = state;
            if matches!(self.eviction, Eviction::Unchecked) {
                self.eviction = Eviction::Pending;
            }
        }
        if matches!(self.eviction, Eviction::Pending) {
            self.sessions
                .revoke_and_evict(target)
                .map_err(|_| Error::EvictionFailed)?;
            self.eviction = Eviction::Complete;
        }
        if reset_eviction {
            self.eviction = Eviction::Unchecked;
        }
        self.enrollment = binding;
        self.state = state;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_version_policy::{OverrideRule, PlatformFloor};
    use std::ops::Bound::Unbounded;
    use WipeLevel::{Account, Device};

    #[derive(Default)]
    struct Sessions {
        live: Vec<Enrollment>,
        calls: Vec<Enrollment>,
        unavailable: bool,
    }

    impl SessionRevoker for Sessions {
        fn revoke_and_evict(&mut self, enrollment: Enrollment) -> Result<(), EvictionFailed> {
            self.calls.push(enrollment);
            if self.unavailable {
                return Err(EvictionFailed);
            }
            self.live.retain(|binding| *binding != enrollment);
            Ok(())
        }
    }

    fn binding(id: i64, generation: u64) -> Enrollment {
        Enrollment::new(ActorId::new(7).unwrap(), id, generation).unwrap()
    }

    const REPORT: CheckIn<'static> = CheckIn {
        client: Client {
            platform: "ios",
            client_family: "EAS",
            app_version: "1.10",
            user_agent: "Sync/1",
        },
        enroll_state: "approved",
        compliance_status: "compliant",
        mam_locked: false,
        wipe_requested: false,
        applied_policy_key: Some(NonZeroU32::MIN),
        passcode_compliant: true,
        password_length: 6,
        inactivity_minutes: 5,
        max_failed_attempts: 10,
        encryption_enabled: true,
    };

    fn policy<'a>() -> MobileDeviceMailboxPolicy<'a> {
        MobileDeviceMailboxPolicy {
            default_access: Action::Quarantine,
            matching_rules: &[Action::Allow],
            versions: ClientVersionPolicy {
                floors: &[PlatformFloor {
                    platform: "iOS",
                    min_app_version: "1.10",
                }],
                overrides: &[],
            },
            policy_key: NonZeroU32::MIN,
            min_password_length: 6,
            max_inactivity_minutes: 5,
            max_failed_attempts: 10,
            require_device_encryption: true,
        }
    }

    fn check<'a>(policy: &'a MobileDeviceMailboxPolicy<'a>, report: CheckIn<'a>) -> Event<'a> {
        Event::CheckIn {
            policy,
            report,
            now: 100,
        }
    }

    fn connected(target: Enrollment) -> MobileDevice<Sessions> {
        let mut device = MobileDevice::enroll(target, Sessions::default());
        assert_eq!(device.state(), State::Quarantined);
        assert_eq!(
            device.apply(target, check(&policy(), REPORT)),
            Ok(State::Allowed)
        );
        device
            .sessions
            .live
            .extend([target, binding(99, 1), target]);
        device
    }

    #[test]
    fn wipe_preempts_every_access_path_until_fresh_enrollment() {
        let old = binding(11, 1);
        let fresh = binding(12, 2);
        let mut device = connected(old);
        let requested = State::WipeRequested(Some(Device));
        assert_eq!(device.apply(old, Event::RequestWipe(Device)), Ok(requested));
        assert_eq!(device.sessions.live, [binding(99, 1)]);
        assert_eq!(device.apply(old, Event::RequestWipe(Device)), Ok(requested));
        assert_eq!(device.sessions.calls, [old]);
        for event in [
            Event::RequestWipe(Account),
            Event::AcknowledgeWipe(Account),
            Event::ConfirmExecution(Device),
            Event::ReEnroll(fresh),
        ] {
            assert_eq!(device.apply(old, event), Err(Error::InvalidTransition));
            assert_eq!(device.state(), requested);
        }
        let acknowledged = State::WipeAcknowledged(Device);
        let executed = State::WipeExecuted(Device);
        for (event, state) in [
            (check(&policy(), REPORT), requested),
            (Event::Revoke, requested),
            (Event::AcknowledgeWipe(Device), acknowledged),
            (Event::AcknowledgeWipe(Device), acknowledged),
            (Event::RequestWipe(Device), acknowledged),
            (check(&policy(), REPORT), acknowledged),
            (Event::ConfirmExecution(Device), executed),
            (Event::ConfirmExecution(Device), executed),
            (check(&policy(), REPORT), executed),
        ] {
            assert_eq!(device.apply(old, event), Ok(state));
        }
        assert_eq!(device.sessions.calls, [old]);
        assert_eq!(
            device.apply(old, Event::RequestWipe(Device)),
            Err(Error::InvalidTransition)
        );
        for stale in [
            old,
            binding(11, 2),
            binding(12, 1),
            Enrollment {
                owner: ActorId::new(8).unwrap(),
                ..fresh
            },
        ] {
            assert_eq!(
                device.apply(old, Event::ReEnroll(stale)),
                Err(Error::InvalidTransition)
            );
        }
        assert_eq!(
            device.apply(old, Event::ReEnroll(fresh)),
            Ok(State::Quarantined)
        );
        assert_eq!(
            device.apply(old, check(&policy(), REPORT)),
            Err(Error::WrongEnrollment)
        );
        assert_eq!(
            device.apply(old, Event::RequestWipe(Account)),
            Err(Error::WrongEnrollment)
        );
        assert_eq!(
            device.apply(fresh, check(&policy(), REPORT)),
            Ok(State::Allowed)
        );
    }

    #[test]
    fn mam_wipe_flag_preempts_bad_client_and_cannot_invent_a_level() {
        let target = binding(11, 1);
        let mut device = connected(target);
        let report = CheckIn {
            client: Client {
                app_version: "bad",
                ..REPORT.client
            },
            wipe_requested: true,
            mam_locked: true,
            ..REPORT
        };
        for event in [check(&policy(), report), check(&policy(), REPORT)] {
            assert_eq!(device.apply(target, event), Ok(State::WipeRequested(None)));
        }
        assert_eq!(device.sessions.live, [binding(99, 1)]);
        assert_eq!(
            device.apply(target, Event::AcknowledgeWipe(Device)),
            Err(Error::InvalidTransition)
        );
        assert_eq!(
            device.apply(target, Event::RequestWipe(Account)),
            Ok(State::WipeRequested(Some(Account)))
        );
        assert_eq!(
            device.apply(target, Event::AcknowledgeWipe(Account)),
            Ok(State::WipeAcknowledged(Account))
        );
    }

    #[test]
    fn failed_eviction_never_rolls_back_wipe_or_allows_early_recovery() {
        let target = binding(11, 1);
        let mut device = connected(target);
        device.sessions.unavailable = true;
        let locked = CheckIn {
            mam_locked: true,
            ..REPORT
        };
        for report in [locked, REPORT] {
            assert_eq!(
                device.apply(target, check(&policy(), report)),
                Err(Error::EvictionFailed)
            );
            assert_eq!(device.state(), State::Blocked);
        }
        assert_eq!(
            device.apply(target, Event::RequestWipe(Account)),
            Err(Error::EvictionFailed)
        );
        assert_eq!(device.state(), State::WipeRequested(Some(Account)));
        device.sessions.unavailable = false;
        assert_eq!(
            device.apply(target, check(&policy(), REPORT)),
            Ok(State::WipeRequested(Some(Account)))
        );
        assert_eq!(device.sessions.live, [binding(99, 1)]);
    }

    #[test]
    fn first_quarantine_evicts_existing_sessions_and_recovery_rearms_eviction() {
        let target = binding(11, 1);
        let sessions = Sessions {
            live: vec![target],
            ..Sessions::default()
        };
        let mut device = MobileDevice::enroll(target, sessions);
        let report = CheckIn {
            applied_policy_key: None,
            ..REPORT
        };
        assert_eq!(
            device.apply(target, check(&policy(), report)),
            Ok(State::Quarantined)
        );
        assert!(device.sessions.live.is_empty());
        assert_eq!(
            device.apply(target, check(&policy(), REPORT)),
            Ok(State::Allowed)
        );
        device.sessions.live.push(target);
        assert_eq!(device.apply(target, Event::Revoke), Ok(State::Revoked));
        assert!(device.sessions.live.is_empty());
        assert_eq!(device.sessions.calls, [target, target]);
    }

    #[test]
    fn lockdown_revocation_is_terminal_and_scoped() {
        let target = binding(11, 1);
        let revoked = CheckIn {
            enroll_state: "revoked",
            ..REPORT
        };
        for event in [Event::Revoke, check(&policy(), revoked)] {
            let mut device = connected(target);
            assert_eq!(
                device.apply(binding(12, 1), Event::Revoke),
                Err(Error::WrongEnrollment)
            );
            assert!(device.sessions.calls.is_empty());
            assert_eq!(device.apply(target, event), Ok(State::Revoked));
            assert_eq!(device.sessions.live, [binding(99, 1)]);
            assert_eq!(
                device.apply(target, check(&policy(), REPORT)),
                Ok(State::Revoked)
            );
        }
    }

    #[test]
    fn abq_and_version_severity_are_independent_of_provisioning() {
        let target = binding(11, 1);
        let mut device = connected(target);
        let mut p = policy();
        p.matching_rules = &[];
        assert_eq!(
            device.apply(target, check(&p, REPORT)),
            Ok(State::Quarantined)
        );
        assert_eq!(device.sessions.live, [binding(99, 1)]);
        p.matching_rules = &[Action::Allow, Action::Block, Action::Quarantine];
        assert_eq!(device.apply(target, check(&p, REPORT)), Ok(State::Blocked));
        p.matching_rules = &[Action::Quarantine, Action::Allow];
        assert_eq!(
            device.apply(target, check(&p, REPORT)),
            Ok(State::Quarantined)
        );
        for app_version in ["1.9", "", "1.10-rc"] {
            let report = CheckIn {
                client: Client {
                    app_version,
                    ..REPORT.client
                },
                ..REPORT
            };
            assert_eq!(device.apply(target, check(&p, report)), Ok(State::Blocked));
        }
        p.matching_rules = &[Action::Allow];
        p.versions.overrides = &[OverrideRule {
            id: 1,
            action: Action::Quarantine,
            client_family: "eas",
            user_agent_prefix: None,
            min_version: Unbounded,
            max_version: Unbounded,
            expires_at: Some(101),
        }];
        assert_eq!(
            device.apply(target, check(&p, REPORT)),
            Ok(State::Quarantined)
        );
        let expired = Event::CheckIn {
            policy: &p,
            report: REPORT,
            now: 101,
        };
        assert_eq!(device.apply(target, expired), Ok(State::Allowed));
    }

    #[test]
    fn every_provisioning_and_compliance_gate_evicts_before_returning() {
        let target = binding(11, 1);
        for report in [
            CheckIn {
                enroll_state: "enrolled",
                ..REPORT
            },
            CheckIn {
                compliance_status: "grace",
                ..REPORT
            },
            CheckIn {
                compliance_status: "unknown",
                ..REPORT
            },
            CheckIn {
                compliance_status: "quarantined",
                ..REPORT
            },
            CheckIn {
                applied_policy_key: None,
                ..REPORT
            },
            CheckIn {
                applied_policy_key: NonZeroU32::new(2),
                ..REPORT
            },
            CheckIn {
                passcode_compliant: false,
                ..REPORT
            },
            CheckIn {
                password_length: 5,
                ..REPORT
            },
            CheckIn {
                inactivity_minutes: 6,
                ..REPORT
            },
            CheckIn {
                inactivity_minutes: 0,
                ..REPORT
            },
            CheckIn {
                max_failed_attempts: 11,
                ..REPORT
            },
            CheckIn {
                encryption_enabled: false,
                ..REPORT
            },
        ] {
            let mut device = connected(target);
            assert_eq!(
                device.apply(target, check(&policy(), report)),
                Ok(State::Quarantined)
            );
            assert_eq!(device.sessions.live, [binding(99, 1)]);
            assert_eq!(
                device.apply(target, check(&policy(), REPORT)),
                Ok(State::Allowed)
            );
        }
        for report in [
            CheckIn {
                enroll_state: "unenrolled",
                ..REPORT
            },
            CheckIn {
                compliance_status: "non_compliant",
                ..REPORT
            },
            CheckIn {
                compliance_status: "",
                ..REPORT
            },
            CheckIn {
                mam_locked: true,
                ..REPORT
            },
        ] {
            let mut device = connected(target);
            assert_eq!(
                device.apply(target, check(&policy(), report)),
                Ok(State::Blocked)
            );
            assert_eq!(device.sessions.live, [binding(99, 1)]);
        }
    }

    #[test]
    fn invalid_bindings_and_oversized_inputs_fail_closed() {
        let target = binding(11, u64::MAX);
        assert!(Enrollment::new(target.owner, 0, 1).is_none());
        assert!(Enrollment::new(target.owner, 11, 0).is_none());
        let mut device = connected(target);
        let agent = "x".repeat(1025);
        let report = CheckIn {
            client: Client {
                user_agent: &agent,
                ..REPORT.client
            },
            ..REPORT
        };
        assert_eq!(
            device.apply(target, check(&policy(), report)),
            Ok(State::Blocked)
        );
        let mut p = policy();
        p.matching_rules = &[Action::Allow; 257];
        assert_eq!(device.apply(target, check(&p, REPORT)), Ok(State::Blocked));
        p.matching_rules = &[Action::Allow];
        p.max_failed_attempts = 0;
        assert_eq!(device.apply(target, check(&p, REPORT)), Ok(State::Blocked));
        assert_eq!(device.apply(target, Event::Revoke), Ok(State::Revoked));
        assert_eq!(
            device.apply(target, Event::ReEnroll(binding(12, 1))),
            Err(Error::InvalidTransition)
        );
    }
}
