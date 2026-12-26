//! In-memory ActiveSync allow/block/quarantine transitions for one enrollment.
//! Resolve the authenticated target, tenant policy and committed snapshot
//! independently on the server. Times are trusted Unix seconds. An error
//! denies access and produces no notification. An ABQ allow still requires
//! the separate provisioning, compliance and session checks.
#![forbid(unsafe_code)]

use crate::client_version_policy::Action;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;

pub const MAX_OVERRIDE_SECS: i64 = 30 * 86_400;
pub const MAX_NOTIFICATION_WINDOW_SECS: i64 = 7 * 86_400;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// Applies when no live personal override exists.
    pub default_access: Action,
    /// Positive tenant ceiling on the entire lifetime, including elapsed time.
    pub max_override_secs: i64,
    /// Minimum interval between committed quarantine notifications.
    pub notification_window_secs: i64,
}

/// One authorized exception for this exact owner, device and generation.
/// Every action requires an exclusive expiry. Never refresh issuance on retry.
#[derive(Clone, Copy)]
pub struct PersonalOverride {
    pub binding: Binding,
    pub action: Action,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct QuarantineNotice {
    pub binding: Binding,
    pub committed_at: i64,
}

/// Supply the previous ABQ state with any revocation or wipe already applied.
/// Use a missing state for stale or unavailable evidence. Absent overrides and
/// notices must be confirmed absent. Keep notice history on quarantine exit.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: Option<State>,
    pub personal_override: Option<PersonalOverride>,
    pub last_notice: Option<QuarantineNotice>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    InvalidPolicy,
    InvalidClock,
    MissingState,
    InvalidOverride,
    InvalidNotice,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    TenantDefault,
    PersonalOverride { expires_at: i64 },
    OverrideExpired,
    Revoked,
    WipeFenced,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    pub previous: State,
    pub next: State,
    pub reason: Reason,
    pub notify_quarantine: bool,
}

impl Policy {
    /// Reevaluate on each check-in and at override expiry. Serialize per binding
    /// and commit any notice intent and its timestamp with the transition.
    /// Suppressed attempts never slide the window. A reminder is eligible at
    /// the exact boundary even if the device remained quarantined.
    pub fn plan(&self, target: Binding, snapshot: Snapshot, now: i64) -> Result<Plan, Denial> {
        if self.tenant_id <= 0
            || target.tenant_id != self.tenant_id
            || snapshot.binding != target
            || snapshot
                .personal_override
                .is_some_and(|rule| rule.binding != target)
            || snapshot
                .last_notice
                .is_some_and(|notice| notice.binding != target)
        {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_OVERRIDE_SECS).contains(&self.max_override_secs)
            || !(1..=MAX_NOTIFICATION_WINDOW_SECS).contains(&self.notification_window_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }

        let (action, source) = self.access(snapshot.personal_override, now)?;
        let notice_due = match snapshot.last_notice {
            None => true,
            Some(notice) => {
                if !(0..=now).contains(&notice.committed_at) {
                    return Err(Denial::InvalidNotice);
                }
                let elapsed = now
                    .checked_sub(notice.committed_at)
                    .ok_or(Denial::InvalidNotice)?;
                elapsed >= self.notification_window_secs
            }
        };

        let previous = snapshot.state.ok_or(Denial::MissingState)?;
        let (next, reason) = match previous {
            State::Revoked => (previous, Reason::Revoked),
            State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_) => {
                (previous, Reason::WipeFenced)
            }
            State::Allowed | State::Blocked | State::Quarantined => {
                let next = match action {
                    Action::Allow => State::Allowed,
                    Action::Block => State::Blocked,
                    Action::Quarantine => State::Quarantined,
                };
                (next, source)
            }
        };
        Ok(Plan {
            previous,
            next,
            reason,
            notify_quarantine: next == State::Quarantined && notice_due,
        })
    }

    fn access(&self, rule: Option<PersonalOverride>, now: i64) -> Result<(Action, Reason), Denial> {
        let Some(rule) = rule else {
            return Ok((self.default_access, Reason::TenantDefault));
        };
        let lifetime = rule
            .expires_at
            .checked_sub(rule.issued_at)
            .ok_or(Denial::InvalidOverride)?;
        if !(0..=now).contains(&rule.issued_at) || !(1..=self.max_override_secs).contains(&lifetime)
        {
            return Err(Denial::InvalidOverride);
        }
        if now >= rule.expires_at {
            return Ok((self.default_access, Reason::OverrideExpired));
        }
        Ok((
            rule.action,
            Reason::PersonalOverride {
                expires_at: rule.expires_at,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;

    const POLICY: Policy = Policy {
        tenant_id: 3,
        default_access: Action::Quarantine,
        max_override_secs: 100,
        notification_window_secs: 10,
    };

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(ActorId::new(owner).unwrap(), device, generation).unwrap(),
        }
    }

    fn snapshot(state: State) -> Snapshot {
        Snapshot {
            binding: binding(3, 7, 11, 1),
            state: Some(state),
            personal_override: None,
            last_notice: None,
        }
    }

    fn personal(binding: Binding, action: Action) -> PersonalOverride {
        PersonalOverride {
            binding,
            action,
            issued_at: 100,
            expires_at: 200,
        }
    }

    #[test]
    fn tenant_default_can_change_or_keep_each_abq_state() {
        for previous in [State::Allowed, State::Blocked, State::Quarantined] {
            let device = snapshot(previous);
            for (default_access, next) in [
                (Action::Allow, State::Allowed),
                (Action::Block, State::Blocked),
                (Action::Quarantine, State::Quarantined),
            ] {
                let policy = Policy {
                    default_access,
                    ..POLICY
                };
                assert_eq!(
                    policy.plan(device.binding, device, 0),
                    Ok(Plan {
                        previous,
                        next,
                        reason: Reason::TenantDefault,
                        notify_quarantine: next == State::Quarantined,
                    })
                );
            }
        }
    }

    #[test]
    fn personal_action_applies_from_issuance_until_exclusive_expiry() {
        for (action, active, default_access, fallback) in [
            (
                Action::Allow,
                State::Allowed,
                Action::Quarantine,
                State::Quarantined,
            ),
            (
                Action::Quarantine,
                State::Quarantined,
                Action::Block,
                State::Blocked,
            ),
            (Action::Block, State::Blocked, Action::Allow, State::Allowed),
        ] {
            let policy = Policy {
                default_access,
                ..POLICY
            };
            let mut device = snapshot(fallback);
            device.personal_override = Some(personal(device.binding, action));
            for now in [100, 199] {
                let plan = policy.plan(device.binding, device, now).unwrap();
                assert_eq!(plan.next, active);
                assert_eq!(plan.reason, Reason::PersonalOverride { expires_at: 200 });
                assert_eq!(plan.notify_quarantine, active == State::Quarantined);
            }
            device.state = Some(active);
            for now in [200, 201] {
                let plan = policy.plan(device.binding, device, now).unwrap();
                assert_eq!(plan.next, fallback);
                assert_eq!(plan.reason, Reason::OverrideExpired);
                assert_eq!(plan.notify_quarantine, fallback == State::Quarantined);
            }
        }
    }

    #[test]
    fn revocation_and_wipes_survive_allow_and_suppress_quarantine_notices() {
        for state in [
            State::Revoked,
            State::WipeRequested(None),
            State::WipeRequested(Some(WipeLevel::Account)),
            State::WipeAcknowledged(WipeLevel::Device),
            State::WipeExecuted(WipeLevel::Account),
        ] {
            let mut device = snapshot(state);
            let reason = if state == State::Revoked {
                Reason::Revoked
            } else {
                Reason::WipeFenced
            };
            let expected = Ok(Plan {
                previous: state,
                next: state,
                reason,
                notify_quarantine: false,
            });
            assert_eq!(POLICY.plan(device.binding, device, 100), expected);
            let allow = Policy {
                default_access: Action::Allow,
                ..POLICY
            };
            assert_eq!(allow.plan(device.binding, device, 100), expected);
            device.personal_override = Some(personal(device.binding, Action::Allow));
            assert_eq!(POLICY.plan(device.binding, device, 100), expected);
        }
    }

    #[test]
    fn dedup_follows_the_last_commit_across_retries_and_reentry() {
        let mut device = snapshot(State::Allowed);
        let target = device.binding;
        let first = POLICY.plan(target, device, 100).unwrap();
        assert!(first.notify_quarantine);
        device.state = Some(first.next);
        device.last_notice = Some(QuarantineNotice {
            binding: target,
            committed_at: 100,
        });
        for now in [100, 101, 109] {
            assert!(!POLICY.plan(target, device, now).unwrap().notify_quarantine);
        }
        device.state = Some(State::Blocked);
        let reentry = POLICY.plan(target, device, 109).unwrap();
        assert_eq!(reentry.next, State::Quarantined);
        assert!(!reentry.notify_quarantine);
        device.state = Some(reentry.next);
        assert!(POLICY.plan(target, device, 110).unwrap().notify_quarantine);
        device.last_notice = Some(QuarantineNotice {
            binding: target,
            committed_at: 110,
        });
        assert!(!POLICY.plan(target, device, 110).unwrap().notify_quarantine);
    }

    #[test]
    fn another_tenant_cannot_grant_access_or_suppress_a_notice() {
        let mut device = snapshot(State::Quarantined);
        let foreign = Binding {
            tenant_id: 4,
            ..device.binding
        };
        device.personal_override = Some(personal(foreign, Action::Allow));
        assert_eq!(
            POLICY.plan(device.binding, device, 100),
            Err(Denial::BindingMismatch)
        );
        device.personal_override = None;
        device.last_notice = Some(QuarantineNotice {
            binding: foreign,
            committed_at: 100,
        });
        assert_eq!(
            POLICY.plan(device.binding, device, 100),
            Err(Denial::BindingMismatch)
        );
    }

    #[test]
    fn every_record_must_match_even_if_expired_or_fenced() {
        let device = snapshot(State::Revoked);
        let target = device.binding;
        let denied = Err(Denial::BindingMismatch);
        for other in [
            binding(4, 7, 11, 1),
            binding(3, 8, 11, 1),
            binding(3, 7, 12, 1),
            binding(3, 7, 11, 2),
        ] {
            assert_eq!(POLICY.plan(other, device, 200), denied);
            let foreign = Snapshot {
                binding: other,
                ..device
            };
            assert_eq!(POLICY.plan(target, foreign, 200), denied);
            let foreign_rule = Snapshot {
                personal_override: Some(personal(other, Action::Allow)),
                ..device
            };
            assert_eq!(POLICY.plan(target, foreign_rule, 200), denied);
            let foreign_notice = Snapshot {
                last_notice: Some(QuarantineNotice {
                    binding: other,
                    committed_at: 200,
                }),
                ..device
            };
            assert_eq!(POLICY.plan(target, foreign_notice, 200), denied);
        }
        for tenant_id in [-1, 0, 4] {
            let policy = Policy {
                tenant_id,
                ..POLICY
            };
            assert_eq!(policy.plan(target, device, 200), denied);
        }
        let invalid = Snapshot {
            binding: binding(0, 7, 11, 1),
            ..device
        };
        let policy = Policy {
            tenant_id: 0,
            ..POLICY
        };
        assert_eq!(policy.plan(invalid.binding, invalid, 200), denied);
    }

    #[test]
    fn invalid_windows_are_rejected_even_during_a_wipe() {
        let device = snapshot(State::WipeRequested(None));
        for max_override_secs in [-1, 0, MAX_OVERRIDE_SECS + 1] {
            let policy = Policy {
                max_override_secs,
                ..POLICY
            };
            assert_eq!(
                policy.plan(device.binding, device, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for notification_window_secs in [-1, 0, MAX_NOTIFICATION_WINDOW_SECS + 1] {
            let policy = Policy {
                notification_window_secs,
                ..POLICY
            };
            assert_eq!(
                policy.plan(device.binding, device, 100),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn policy_ceilings_are_inclusive() {
        let policy = Policy {
            max_override_secs: MAX_OVERRIDE_SECS,
            notification_window_secs: MAX_NOTIFICATION_WINDOW_SECS,
            ..POLICY
        };
        let mut device = snapshot(State::Blocked);
        device.personal_override = Some(PersonalOverride {
            binding: device.binding,
            action: Action::Quarantine,
            issued_at: 0,
            expires_at: MAX_OVERRIDE_SECS,
        });
        device.last_notice = Some(QuarantineNotice {
            binding: device.binding,
            committed_at: 0,
        });
        let plan = policy
            .plan(device.binding, device, MAX_NOTIFICATION_WINDOW_SECS)
            .unwrap();
        assert_eq!(
            plan.reason,
            Reason::PersonalOverride {
                expires_at: MAX_OVERRIDE_SECS
            }
        );
        assert!(plan.notify_quarantine);
    }

    #[test]
    fn invalid_override_never_falls_back_to_allow_even_after_expiry() {
        let policy = Policy {
            default_access: Action::Allow,
            ..POLICY
        };
        let mut device = snapshot(State::Blocked);
        for (issued_at, expires_at) in [
            (-1, 10),
            (201, 202),
            (100, 100),
            (100, 99),
            (0, 101),
            (100, 201),
            (100, i64::MAX),
            (100, i64::MIN),
        ] {
            device.personal_override = Some(PersonalOverride {
                issued_at,
                expires_at,
                ..personal(device.binding, Action::Block)
            });
            assert_eq!(
                policy.plan(device.binding, device, 200),
                Err(Denial::InvalidOverride)
            );
        }
    }

    #[test]
    fn missing_state_and_bad_timestamps_never_authorize() {
        let policy = Policy {
            default_access: Action::Allow,
            ..POLICY
        };
        let mut device = snapshot(State::Allowed);
        assert_eq!(
            policy.plan(device.binding, device, -1),
            Err(Denial::InvalidClock)
        );
        device.state = None;
        assert_eq!(
            policy.plan(device.binding, device, 100),
            Err(Denial::MissingState)
        );
        device.state = Some(State::Allowed);
        for committed_at in [i64::MIN, -1, 101, i64::MAX] {
            device.last_notice = Some(QuarantineNotice {
                binding: device.binding,
                committed_at,
            });
            assert_eq!(
                policy.plan(device.binding, device, 100),
                Err(Denial::InvalidNotice)
            );
        }
    }

    #[test]
    fn elapsed_time_at_the_clock_limit_does_not_overflow() {
        let mut device = snapshot(State::Quarantined);
        device.last_notice = Some(QuarantineNotice {
            binding: device.binding,
            committed_at: i64::MAX - 1,
        });
        let plan = POLICY.plan(device.binding, device, i64::MAX).unwrap();
        assert!(!plan.notify_quarantine);
    }
}
