//! In-memory litigation hold notices for one tenant. Use verified directory
//! assignments whose custodian IDs are user IDs. Keep one guard for the batch
//! and feed committed releases to observe_release before processing more work.
//! Times are trusted UTC Unix seconds, including the epoch.
//! The caller must serialize live hold and grant checks with durable notice,
//! acknowledgement, audit and delivery queue writes. No action releases a hold.
#![forbid(unsafe_code)]

use crate::custodian_hold_matrix::{Assignment, HoldState, MAX_ROWS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::HashMap;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_VERSIONS_PER_HOLD: usize = 64;
pub const MAX_REMINDERS: u8 = 30;
pub const MAX_ESCALATION_SECONDS: i64 = 365 * 86_400;

/// Operational identifiers never appear in audit descriptors or errors.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct NoticeKey {
    pub tenant_id: i64,
    pub hold_id: i64,
    pub custodian_id: i64,
    pub notice_version: i64,
}

/// Fixed at issuance. Every planned reminder must fit strictly before the
/// escalation deadline. Missed reminders never postpone escalation.
#[derive(Clone, Copy)]
pub struct Policy {
    pub reminder_interval_seconds: i64,
    pub max_reminders: u8,
    pub escalate_after_seconds: i64,
}

impl Policy {
    fn deadline(self, now: i64) -> Result<i64, Error> {
        if self.reminder_interval_seconds <= 0
            || !(1..=MAX_REMINDERS).contains(&self.max_reminders)
            || !(1..=MAX_ESCALATION_SECONDS).contains(&self.escalate_after_seconds)
        {
            return Err(Error::InvalidPolicy);
        }
        let last = self
            .reminder_interval_seconds
            .checked_mul(i64::from(self.max_reminders))
            .ok_or(Error::InvalidPolicy)?;
        if last >= self.escalate_after_seconds {
            return Err(Error::InvalidPolicy);
        }
        now.checked_add(self.escalate_after_seconds)
            .filter(|&deadline| deadline <= MAX_UNIX_SECONDS)
            .ok_or(Error::InvalidTime)
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDescriptor {
    Issued,
    Reminded { ordinal: u8 },
    Escalated,
    Acknowledged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidInventory,
    InvalidPolicy,
    InvalidTime,
    InvalidVersion,
    Released,
    AlreadyAcknowledged,
    AlreadyEscalated,
    NotDue,
    VersionLimit,
    AllocationFailed,
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn require_writer(user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Error> {
    require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
    check_writer(
        (user.user(), user.generation()),
        (admin.actor(), admin.generation()),
        admin.sod_enforced(),
        admin.active_sod_classes().contains("security"),
        |required| admin.require_global_permission(required).is_ok(),
    )
}

fn check_writer(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    sod_enforced: bool,
    security_class: bool,
    has_global: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Error> {
    if user != admin || (sod_enforced && !security_class) || !has_global(&["compliance.write"]) {
        return Err(Error::Forbidden);
    }
    Ok(())
}

struct Notice {
    version: i64,
    policy: Policy,
    escalate_at: i64,
    last_event: i64,
    reminders: u8,
    escalated: bool,
    acknowledged_at: Option<i64>,
}

impl Notice {
    fn follow_up(&mut self, now: i64) -> Result<AuditDescriptor, Error> {
        if self.escalated {
            return Err(Error::AlreadyEscalated);
        }
        let event = if now >= self.escalate_at {
            self.escalated = true;
            AuditDescriptor::Escalated
        } else {
            let elapsed = now.checked_sub(self.last_event).ok_or(Error::InvalidTime)?;
            if elapsed < self.policy.reminder_interval_seconds
                || self.reminders >= self.policy.max_reminders
            {
                return Err(Error::NotDue);
            }
            self.reminders = self.reminders.checked_add(1).ok_or(Error::InvalidPolicy)?;
            AuditDescriptor::Reminded {
                ordinal: self.reminders,
            }
        };
        self.last_event = now;
        Ok(event)
    }
}

struct HoldNotices {
    custodian_id: i64,
    case_id: i64,
    location_id: i64,
    state: HoldState,
    // Append only. Only the newest version can receive an acknowledgement.
    versions: Vec<Notice>,
}

/// At most MAX_ROWS assignments per tenant, including released holds.
/// A full history refuses new versions without evicting evidence.
pub struct NoticeGuard {
    tenant_id: i64,
    holds: HashMap<i64, HoldNotices>,
}

impl NoticeGuard {
    /// Initialize a fresh batch from a complete authorized litigation hold
    /// inventory. A hold ID identifies one assignment for its entire lifetime.
    pub fn new(tenant_id: i64, assignments: &[Assignment]) -> Result<Self, Error> {
        if tenant_id <= 0
            || assignments.len() > MAX_ROWS
            || assignments.iter().any(|a| {
                a.tenant_id != tenant_id
                    || a.hold_id <= 0
                    || a.custodian_id <= 0
                    || a.case_id <= 0
                    || a.location_id <= 0
            })
        {
            return Err(Error::InvalidInventory);
        }
        let mut holds = HashMap::new();
        holds
            .try_reserve(assignments.len())
            .map_err(|_| Error::AllocationFailed)?;
        for a in assignments {
            let entry = HoldNotices {
                custodian_id: a.custodian_id,
                case_id: a.case_id,
                location_id: a.location_id,
                state: a.state,
                versions: Vec::new(),
            };
            if holds.insert(a.hold_id, entry).is_some() {
                return Err(Error::InvalidInventory);
            }
        }
        Ok(Self { tenant_id, holds })
    }

    /// Supply only committed release evidence from the hold authority.
    /// This fence is idempotent and independent of clocks, versions and quotas.
    pub fn observe_release(&mut self, released: Assignment) -> Result<(), Error> {
        if released.tenant_id != self.tenant_id
            || released.hold_id <= 0
            || released.custodian_id <= 0
            || released.state != HoldState::Released
        {
            return Err(Error::Forbidden);
        }
        let hold = self.assignment(released.hold_id, released.custodian_id)?;
        if released.case_id != hold.case_id || released.location_id != hold.location_id {
            return Err(Error::Forbidden);
        }
        hold.state = HoldState::Released;
        Ok(())
    }

    fn assignment(&mut self, hold_id: i64, custodian_id: i64) -> Result<&mut HoldNotices, Error> {
        self.holds
            .get_mut(&hold_id)
            .filter(|hold| hold.custodian_id == custodian_id)
            .ok_or(Error::Forbidden)
    }

    fn validate(&self, tenant: Option<i64>, key: NoticeKey, now: i64) -> Result<(), Error> {
        if tenant != Some(self.tenant_id)
            || key.tenant_id != self.tenant_id
            || key.hold_id <= 0
            || key.custodian_id <= 0
        {
            return Err(Error::Forbidden);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Error::InvalidTime);
        }
        if key.notice_version <= 0 {
            return Err(Error::InvalidVersion);
        }
        Ok(())
    }

    fn active(&mut self, key: NoticeKey) -> Result<&mut Vec<Notice>, Error> {
        let hold = self.assignment(key.hold_id, key.custodian_id)?;
        if hold.state == HoldState::Released {
            return Err(Error::Released);
        }
        Ok(&mut hold.versions)
    }

    /// A positive, strictly newer version supersedes the pending notice.
    /// An earlier acknowledgement remains attached to its original version.
    pub fn issue(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        key: NoticeKey,
        policy: Policy,
        now: i64,
    ) -> Result<AuditDescriptor, Error> {
        require_writer(user, admin)?;
        self.issue_for(user.domain_id(), key, policy, now)
    }

    fn issue_for(
        &mut self,
        tenant: Option<i64>,
        key: NoticeKey,
        policy: Policy,
        now: i64,
    ) -> Result<AuditDescriptor, Error> {
        self.validate(tenant, key, now)?;
        let escalate_at = policy.deadline(now)?;
        let versions = self.active(key)?;
        if let Some(previous) = versions.last() {
            if key.notice_version <= previous.version {
                return Err(Error::InvalidVersion);
            }
            if now < previous.last_event {
                return Err(Error::InvalidTime);
            }
        }
        if versions.len() >= MAX_VERSIONS_PER_HOLD {
            return Err(Error::VersionLimit);
        }
        versions
            .try_reserve(1)
            .map_err(|_| Error::AllocationFailed)?;
        versions.push(Notice {
            version: key.notice_version,
            policy,
            escalate_at,
            last_event: now,
            reminders: 0,
            escalated: false,
            acknowledged_at: None,
        });
        Ok(AuditDescriptor::Issued)
    }

    fn pending(
        &mut self,
        tenant: Option<i64>,
        key: NoticeKey,
        now: i64,
    ) -> Result<&mut Notice, Error> {
        self.validate(tenant, key, now)?;
        let notice = self
            .active(key)?
            .last_mut()
            .filter(|n| n.version == key.notice_version)
            .ok_or(Error::InvalidVersion)?;
        if now < notice.last_event {
            return Err(Error::InvalidTime);
        }
        if notice.acknowledged_at.is_some() {
            return Err(Error::AlreadyAcknowledged);
        }
        Ok(notice)
    }

    /// Claim at most one due action. The interval runs from the actual
    /// previous send, so polling late cannot produce a burst of reminders.
    pub fn follow_up(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        key: NoticeKey,
        now: i64,
    ) -> Result<AuditDescriptor, Error> {
        require_writer(user, admin)?;
        self.pending(user.domain_id(), key, now)?.follow_up(now)
    }

    /// The direct custodian may still acknowledge after escalation.
    pub fn acknowledge(
        &mut self,
        user: &UserPrincipal,
        key: NoticeKey,
        now: i64,
    ) -> Result<AuditDescriptor, Error> {
        require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
        self.acknowledge_for(user.domain_id(), user.user(), key, now)
    }

    fn acknowledge_for(
        &mut self,
        tenant: Option<i64>,
        actor: ActorId,
        key: NoticeKey,
        now: i64,
    ) -> Result<AuditDescriptor, Error> {
        if actor.get() != key.custodian_id {
            return Err(Error::Forbidden);
        }
        let notice = self.pending(tenant, key, now)?;
        notice.acknowledged_at = Some(now);
        notice.last_event = now;
        Ok(AuditDescriptor::Acknowledged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuditDescriptor::*;

    const HOLD: Assignment = Assignment {
        tenant_id: 11001,
        hold_id: 22002,
        case_id: 33003,
        custodian_id: 44004,
        location_id: 55005,
        state: HoldState::Active,
    };
    const TENANT: Option<i64> = Some(HOLD.tenant_id);
    const KEY: NoticeKey = NoticeKey {
        tenant_id: HOLD.tenant_id,
        hold_id: HOLD.hold_id,
        custodian_id: HOLD.custodian_id,
        notice_version: 1,
    };
    const POLICY: Policy = Policy {
        reminder_interval_seconds: 10,
        max_reminders: 2,
        escalate_after_seconds: 50,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn issued() -> NoticeGuard {
        let mut guard = NoticeGuard::new(HOLD.tenant_id, &[HOLD]).unwrap();
        assert_eq!(guard.issue_for(TENANT, KEY, POLICY, 0), Ok(Issued));
        guard
    }

    fn poll(guard: &mut NoticeGuard, now: i64) -> Result<AuditDescriptor, Error> {
        guard.pending(TENANT, KEY, now)?.follow_up(now)
    }

    fn ack(guard: &mut NoticeGuard, key: NoticeKey, now: i64) -> Result<AuditDescriptor, Error> {
        guard.acknowledge_for(TENANT, actor(HOLD.custodian_id), key, now)
    }

    #[test]
    fn only_direct_sessions_and_matching_global_security_writers() {
        let user = (actor(1), Generation(7));
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor(2)), None),
            (false, None, Some("")),
            (false, None, Some("delegated")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
        let write = |wanted: &[&str]| wanted == ["compliance.write"];
        for admin in [(actor(2), user.1), (user.0, Generation(8))] {
            assert_eq!(
                check_writer(user, admin, true, true, write),
                Err(Error::Forbidden)
            );
        }
        for permission in ["compliance.read", "audit.export", "mail.export", ""] {
            assert_eq!(
                check_writer(user, user, true, true, |wanted| wanted
                    .contains(&permission)),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            check_writer(user, user, true, false, write),
            Err(Error::Forbidden)
        );
        assert_eq!(check_writer(user, user, true, true, write), Ok(()));
        assert_eq!(check_writer(user, user, false, false, write), Ok(()));
    }

    #[test]
    fn inventory_and_capacity_are_tenant_local() {
        for invalid in [
            Assignment {
                tenant_id: 8,
                ..HOLD
            },
            Assignment { hold_id: 0, ..HOLD },
            Assignment {
                location_id: -1,
                ..HOLD
            },
            Assignment {
                custodian_id: 0,
                ..HOLD
            },
            Assignment { case_id: 0, ..HOLD },
        ] {
            assert_eq!(
                NoticeGuard::new(HOLD.tenant_id, &[invalid]).err(),
                Some(Error::InvalidInventory)
            );
        }
        assert_eq!(
            NoticeGuard::new(HOLD.tenant_id, &[HOLD, HOLD]).err(),
            Some(Error::InvalidInventory)
        );
        assert_eq!(
            NoticeGuard::new(HOLD.tenant_id, &vec![HOLD; MAX_ROWS + 1]).err(),
            Some(Error::InvalidInventory)
        );

        let mut full = issued();
        for version in 2..=MAX_VERSIONS_PER_HOLD {
            let key = NoticeKey {
                notice_version: i64::try_from(version).unwrap(),
                ..KEY
            };
            assert_eq!(full.issue_for(TENANT, key, POLICY, 0), Ok(Issued));
        }
        let key = NoticeKey {
            notice_version: i64::MAX,
            ..KEY
        };
        assert_eq!(
            full.issue_for(TENANT, key, POLICY, 0),
            Err(Error::VersionLimit)
        );
        let other = Assignment {
            tenant_id: 8,
            ..HOLD
        };
        let mut independent = NoticeGuard::new(8, &[other]).unwrap();
        let foreign = NoticeKey {
            tenant_id: 8,
            ..KEY
        };
        assert_eq!(
            independent.issue_for(Some(8), foreign, POLICY, 0),
            Ok(Issued)
        );
    }

    #[test]
    fn wrong_actor_or_tenant_never_probes_notice_state() {
        let mut guard = issued();
        let owner = actor(KEY.custodian_id);
        for tenant in [None, Some(0), Some(9)] {
            assert_eq!(
                guard.issue_for(tenant, KEY, POLICY, 0),
                Err(Error::Forbidden)
            );
            assert_eq!(
                guard.acknowledge_for(tenant, owner, KEY, 0),
                Err(Error::Forbidden)
            );
        }
        for key in [KEY, NoticeKey { hold_id: 9, ..KEY }] {
            assert_eq!(
                guard.acknowledge_for(TENANT, actor(9), key, 0),
                Err(Error::Forbidden)
            );
        }
        for key in [
            NoticeKey {
                tenant_id: 9,
                ..KEY
            },
            NoticeKey { hold_id: 9, ..KEY },
            NoticeKey {
                custodian_id: 9,
                ..KEY
            },
        ] {
            assert_eq!(
                guard.issue_for(TENANT, key, POLICY, 0),
                Err(Error::Forbidden)
            );
            assert_eq!(
                guard.acknowledge_for(TENANT, actor(key.custodian_id), key, 0),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(ack(&mut guard, KEY, 0), Ok(Acknowledged));
    }

    #[test]
    fn unissued_and_superseded_notices_cannot_be_acknowledged() {
        let mut guard = NoticeGuard::new(HOLD.tenant_id, &[HOLD]).unwrap();
        assert_eq!(ack(&mut guard, KEY, 0), Err(Error::InvalidVersion));
        for notice_version in [0, -1] {
            let key = NoticeKey {
                notice_version,
                ..KEY
            };
            assert_eq!(
                guard.issue_for(TENANT, key, POLICY, 0),
                Err(Error::InvalidVersion)
            );
        }
        assert_eq!(guard.issue_for(TENANT, KEY, POLICY, 0), Ok(Issued));
        let next = NoticeKey {
            notice_version: 2,
            ..KEY
        };
        assert_eq!(guard.issue_for(TENANT, next, POLICY, 1), Ok(Issued));
        assert_eq!(ack(&mut guard, KEY, 2), Err(Error::InvalidVersion));
        assert_eq!(ack(&mut guard, next, 2), Ok(Acknowledged));
    }

    #[test]
    fn maximum_policy_can_escalate_at_the_last_representable_second() {
        let mut guard = NoticeGuard::new(HOLD.tenant_id, &[HOLD]).unwrap();
        let policy = Policy {
            max_reminders: MAX_REMINDERS,
            escalate_after_seconds: MAX_ESCALATION_SECONDS,
            ..POLICY
        };
        let start = MAX_UNIX_SECONDS - MAX_ESCALATION_SECONDS;
        assert_eq!(
            guard.issue_for(TENANT, KEY, policy, start + 1),
            Err(Error::InvalidTime)
        );
        assert_eq!(guard.issue_for(TENANT, KEY, policy, start), Ok(Issued));
        assert_eq!(poll(&mut guard, MAX_UNIX_SECONDS), Ok(Escalated));
        assert_eq!(ack(&mut guard, KEY, MAX_UNIX_SECONDS), Ok(Acknowledged));
    }

    #[test]
    fn versions_cannot_rewrite_or_inherit_an_ack() {
        let mut guard = issued();
        let next = NoticeKey {
            notice_version: 2,
            ..KEY
        };
        assert_eq!(ack(&mut guard, next, 1), Err(Error::InvalidVersion));
        assert_eq!(ack(&mut guard, KEY, 2), Ok(Acknowledged));
        assert_eq!(ack(&mut guard, KEY, 3), Err(Error::AlreadyAcknowledged));
        assert_eq!(poll(&mut guard, 50), Err(Error::AlreadyAcknowledged));
        assert_eq!(
            guard.issue_for(TENANT, KEY, POLICY, 3),
            Err(Error::InvalidVersion)
        );
        assert_eq!(
            guard.issue_for(TENANT, next, POLICY, 1),
            Err(Error::InvalidTime)
        );
        assert_eq!(guard.issue_for(TENANT, next, POLICY, 3), Ok(Issued));
        assert_eq!(ack(&mut guard, KEY, 4), Err(Error::InvalidVersion));
        assert_eq!(poll(&mut guard, 53), Err(Error::InvalidVersion));
        assert_eq!(ack(&mut guard, next, 4), Ok(Acknowledged));
        let history = guard
            .holds
            .get(&KEY.hold_id)
            .unwrap()
            .versions
            .iter()
            .map(|n| (n.version, n.acknowledged_at))
            .collect::<Vec<_>>();
        assert_eq!(history, [(1, Some(2)), (2, Some(4))]);
    }

    #[test]
    fn reminders_are_spaced_capped_and_superseded_by_one_escalation() {
        let mut guard = issued();
        assert_eq!(poll(&mut guard, 9), Err(Error::NotDue));
        assert_eq!(poll(&mut guard, 15), Ok(Reminded { ordinal: 1 }));
        assert_eq!(poll(&mut guard, 15), Err(Error::NotDue));
        assert_eq!(poll(&mut guard, 24), Err(Error::NotDue));
        assert_eq!(poll(&mut guard, 25), Ok(Reminded { ordinal: 2 }));
        assert_eq!(poll(&mut guard, 49), Err(Error::NotDue));
        assert_eq!(poll(&mut guard, 50), Ok(Escalated));
        assert_eq!(poll(&mut guard, 51), Err(Error::AlreadyEscalated));
        assert_eq!(ack(&mut guard, KEY, 49), Err(Error::InvalidTime));
        assert_eq!(ack(&mut guard, KEY, 51), Ok(Acknowledged));
        assert_eq!(poll(&mut issued(), 90), Ok(Escalated));
    }

    #[test]
    fn invalid_clocks_and_policies_fail_before_lookup_or_mutation() {
        let mut guard = issued();
        let unknown = NoticeKey { hold_id: 9, ..KEY };
        for now in [-1, i64::MIN, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(ack(&mut guard, unknown, now), Err(Error::InvalidTime));
            assert_eq!(poll(&mut guard, now), Err(Error::InvalidTime));
            assert_eq!(
                guard.issue_for(TENANT, unknown, POLICY, now),
                Err(Error::InvalidTime)
            );
        }
        for policy in [
            Policy {
                reminder_interval_seconds: 0,
                ..POLICY
            },
            Policy {
                reminder_interval_seconds: -1,
                ..POLICY
            },
            Policy {
                reminder_interval_seconds: i64::MAX,
                ..POLICY
            },
            Policy {
                max_reminders: 0,
                ..POLICY
            },
            Policy {
                max_reminders: MAX_REMINDERS + 1,
                ..POLICY
            },
            Policy {
                escalate_after_seconds: 20,
                ..POLICY
            },
            Policy {
                escalate_after_seconds: MAX_ESCALATION_SECONDS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.issue_for(TENANT, unknown, policy, 0),
                Err(Error::InvalidPolicy)
            );
        }
        assert_eq!(
            guard.issue_for(TENANT, unknown, POLICY, MAX_UNIX_SECONDS),
            Err(Error::InvalidTime)
        );
        assert_eq!(poll(&mut guard, 10), Ok(Reminded { ordinal: 1 }));
        assert_eq!(ack(&mut guard, KEY, 9), Err(Error::InvalidTime));
        assert_eq!(ack(&mut guard, KEY, 10), Ok(Acknowledged));
    }

    #[test]
    fn release_is_terminal_even_before_issue_and_after_a_clock_error() {
        let released = Assignment {
            state: HoldState::Released,
            ..HOLD
        };
        let mut guard = issued();
        for wrong in [
            Assignment {
                tenant_id: 9,
                ..released
            },
            Assignment {
                custodian_id: 9,
                ..released
            },
            Assignment {
                hold_id: 9,
                ..released
            },
            Assignment {
                case_id: 9,
                ..released
            },
            Assignment {
                location_id: 9,
                ..released
            },
        ] {
            assert_eq!(guard.observe_release(wrong), Err(Error::Forbidden));
        }
        assert_eq!(poll(&mut guard, 10), Ok(Reminded { ordinal: 1 }));
        assert_eq!(guard.observe_release(released), Ok(()));
        assert_eq!(ack(&mut guard, KEY, -1), Err(Error::InvalidTime));
        assert_eq!(guard.observe_release(released), Ok(()));
        assert_eq!(guard.observe_release(HOLD), Err(Error::Forbidden));
        assert_eq!(ack(&mut guard, KEY, 11), Err(Error::Released));
        assert_eq!(poll(&mut guard, 50), Err(Error::Released));
        let next = NoticeKey {
            notice_version: 2,
            ..KEY
        };
        assert_eq!(
            guard.issue_for(TENANT, next, POLICY, 11),
            Err(Error::Released)
        );
        let mut closed = NoticeGuard::new(HOLD.tenant_id, &[released]).unwrap();
        assert_eq!(
            closed.issue_for(TENANT, KEY, POLICY, 0),
            Err(Error::Released)
        );
    }

    #[test]
    fn audit_and_denials_have_only_closed_codes_and_counts() {
        let mut guard = issued();
        let event = poll(&mut guard, 10).unwrap();
        assert_eq!(format!("{event:?}"), "Reminded { ordinal: 1 }");
        let denial = guard
            .acknowledge_for(TENANT, actor(8), KEY, 10)
            .unwrap_err();
        assert_eq!(format!("{denial:?}"), "Forbidden");
    }
}
