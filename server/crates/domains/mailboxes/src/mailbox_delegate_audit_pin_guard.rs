//! Preflight a FullAccess or SendAs insertion under the mailbox grant lock.
//! Resolve the directory, staged audit entry and pre-insert roster independently
//! of the request. Commit the exact grant, audit entry and durable replay receipt
//! together in the reducer. Admission alone conveys no mailbox or send authority.
//! Keep one guard across retries. Rotate the generation on loss of guard state.
#![forbid(unsafe_code)]

use crate::recoverable_items::Hold;
pub use crate::shared_delegation_depth_guard::{
    Grant as DirectoryGrant, MAX_DELEGATES_PER_MAILBOX, MAX_GRANTS,
};
use setjoin_authz::principals::{AdminPrincipal, DelegatePermission, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
pub const MAX_TTL_SECS: i64 = 365 * 86_400;
pub const MAX_REPLAYS: usize = 4096;
pub const FULL_ACCESS: u8 = 1;
pub const SEND_AS: u8 = 2;
const BOTH: u8 = FULL_ACCESS | SEND_AS;

const MANAGE: &str = "sharing.manage";
// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The catalog parity test covers every entry.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    MANAGE,
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub max_delegates: usize,
    pub max_ttl_secs: i64,
    /// Nonempty subset of FULL_ACCESS | SEND_AS.
    pub permission_mask: u8,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub delegate_id: ActorId,
    pub permission: DelegatePermission,
    pub expires_at: i64,
    pub audit_sha256: [u8; 32],
}

/// Trusted audit record joined to the directory. The unique digest covers
/// the binding, grantor, delegate, permission and both Unix timestamps.
/// The interval includes issued_at and excludes expires_at.
#[derive(Clone, Copy)]
pub struct Grant {
    pub binding: Binding,
    pub directory: DirectoryGrant,
    pub granted_by: ActorId,
    pub issued_at: i64,
    pub expires_at: i64,
    pub audit_sha256: [u8; 32],
}

/// Supply known fences even on partial reads. None means unknown, including
/// for a missing or truncated roster. An empty slice confirms zero rows.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub compromised: Option<bool>,
    pub revoked: Option<bool>,
    pub disabled: Option<bool>,
    pub quarantined: Option<bool>,
    pub policy: Option<Policy>,
    pub proposed: Option<Grant>,
    pub roster: Option<&'a [Grant]>,
}

/// Internal codes only. Give untrusted callers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    Unavailable,
    InvalidPolicy,
    InvalidTime,
    Expired,
    InvalidDigest,
    DuplicateGrant,
    MailboxLimit,
    Replay,
    ReplayLimit,
    AllocationFailed,
}

struct Session<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_manage: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Session<'a> {
    fn new(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global_manage: admin.global_any(&[MANAGE]),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != self.admin
            || self.user.1 != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        request: Request,
        check_reach: impl FnOnce(ActorId, Binding) -> bool,
    ) -> Result<ActorId, Denial> {
        let tenant = request.binding.tenant_id;
        self.require_direct_user(request.binding)?;
        // A second assignment could supply reach that the manager lacks.
        if self.user.0 == request.delegate_id
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || self.global_manage
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || self.permissions.contains("users.impersonate")
            || !self.permissions.contains(MANAGE)
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            || !check_reach(self.user.0, request.binding)
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

pub struct MailboxDelegateAuditPinGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    used: Vec<(CtOutput<Sha256>, i64)>,
}

impl MailboxDelegateAuditPinGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Policy {
                binding,
                max_delegates: MAX_DELEGATES_PER_MAILBOX,
                max_ttl_secs: MAX_TTL_SECS,
                permission_mask: BOTH,
            },
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless evidence can strengthen a terminal fence. Only a fresh
    /// generation can release one. Quarantine is checked after authorization.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.compromised == Some(true), Denial::Compromised),
            (live.revoked == Some(true), Denial::Revoked),
            (live.disabled == Some(true), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Resolve fresh sealed principals and live manager reach over this mailbox.
    /// A successful check consumes the audit digest until exclusive expiry.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        request: Request,
        now: i64,
        check_reach: impl FnOnce(ActorId, Binding) -> bool,
    ) -> Result<(), Denial> {
        self.check(live, request, now, || {
            Session::new(user, admin).authorize(request, check_reach)
        })
    }

    fn check(
        &mut self,
        live: &Snapshot<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce() -> Result<ActorId, Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        self.observe(live)?;
        let actor = authorize()?;
        if live.quarantined == Some(true) {
            return Err(Denial::Quarantined);
        }
        if live.quarantined != Some(false)
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
            || live.compromised != Some(false)
            || live.revoked != Some(false)
            || live.disabled != Some(false)
        {
            return Err(Denial::Unavailable);
        }

        let policy = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Remember valid tightening even on a refused grant. Reclaim receipts
        // only together with the clock advance that prevents their revival.
        self.held_floor = policy;
        self.last_now = now;
        self.used.retain(|(_, end)| *end > now);

        let proposed = live.proposed.ok_or(Denial::Unavailable)?;
        let key = digest(request.audit_sha256)?;
        if proposed.granted_by != actor
            || proposed.directory.delegate.actor_id != request.delegate_id
            || proposed.directory.permission != request.permission
            || proposed.expires_at != request.expires_at
            || digest(proposed.audit_sha256)? != key
        {
            return Err(Denial::InvalidDigest);
        }
        if now >= proposed.expires_at {
            return Err(Denial::Expired);
        }
        let mut replay = false;
        for (seen, _) in &self.used {
            replay |= *seen == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::ReplayLimit);
        }
        policy.check_roster(live.roster.ok_or(Denial::Unavailable)?, proposed, &key, now)?;
        self.used
            .try_reserve(1)
            .map_err(|_| Denial::AllocationFailed)?;
        self.used.push((key, proposed.expires_at));
        Ok(())
    }
}

fn digest(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let key = CtOutput::<Sha256>::new(bytes.into());
    if key == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(key)
}

pub(super) fn check_roster_digests(rows: &[Grant], pin: &CtOutput<Sha256>) -> Result<(), Denial> {
    let mut seen = HashSet::new();
    seen.try_reserve(rows.len())
        .map_err(|_| Denial::AllocationFailed)?;
    for row in rows {
        if digest(row.audit_sha256)? == *pin || !seen.insert(row.audit_sha256) {
            return Err(Denial::Replay);
        }
    }
    Ok(())
}

impl Policy {
    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let permission_mask = self.permission_mask & live.permission_mask;
        if live.binding != self.binding
            || !(1..=MAX_DELEGATES_PER_MAILBOX).contains(&live.max_delegates)
            || !(1..=MAX_TTL_SECS).contains(&live.max_ttl_secs)
            || live.permission_mask & !BOTH != 0
            || permission_mask == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding: self.binding,
            max_delegates: self.max_delegates.min(live.max_delegates),
            max_ttl_secs: self.max_ttl_secs.min(live.max_ttl_secs),
            permission_mask,
        })
    }

    fn check_roster(
        self,
        rows: &[Grant],
        proposed: Grant,
        pin: &CtOutput<Sha256>,
        now: i64,
    ) -> Result<(), Denial> {
        let count = rows
            .len()
            .checked_add(1)
            .filter(|n| *n <= MAX_GRANTS)
            .ok_or(Denial::Unavailable)?;
        let mut active = HashMap::<ActorId, u8>::new();
        active
            .try_reserve(count.min(self.max_delegates))
            .map_err(|_| Denial::AllocationFailed)?;
        let mut include = |row: &Grant| {
            let dir = row.directory;
            let tenant = self.binding.tenant_id;
            if row.binding != self.binding
                || dir.tenant_id != tenant
                || dir.mailbox.tenant_id != tenant
                || dir.mailbox.mailbox_id != self.binding.mailbox_id
                || !dir.mailbox_enabled
                || dir.delegate.tenant_id != tenant
                || !dir.delegate.active
                || dir.guest
                || dir.agent
                || dir.delegate.actor_id == row.granted_by
                || dir.owner != proposed.directory.owner
                || dir.owner.is_some_and(|o| {
                    o.tenant_id != tenant || !o.active || o.actor_id == dir.delegate.actor_id
                })
            {
                return Err(Denial::Forbidden);
            }
            let bit = match dir.permission {
                DelegatePermission::FullAccess => FULL_ACCESS,
                DelegatePermission::SendAs => SEND_AS,
                _ => return Err(Denial::Forbidden),
            };
            if !(0..=now).contains(&row.issued_at)
                || row.expires_at <= row.issued_at
                || row.expires_at > MAX_TIME
            {
                return Err(Denial::InvalidTime);
            }
            if row.expires_at <= now {
                return Ok(());
            }
            let deadline = row
                .issued_at
                .checked_add(self.max_ttl_secs)
                .ok_or(Denial::InvalidTime)?;
            if row.expires_at > deadline {
                return Err(Denial::InvalidTime);
            }
            if self.permission_mask & bit == 0 {
                return Err(Denial::Forbidden);
            }
            // A delegate can hold each right independently, but uses one slot.
            let id = dir.delegate.actor_id;
            if active.len() >= self.max_delegates && !active.contains_key(&id) {
                return Err(Denial::MailboxLimit);
            }
            let rights = active.entry(id).or_default();
            if *rights & bit != 0 {
                return Err(Denial::DuplicateGrant);
            }
            *rights |= bit;
            Ok(())
        };
        include(&proposed)?;
        check_roster_digests(rows, pin)?;
        for row in rows {
            include(row)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_drift_diff::{Grantee, Mailbox};
    use DelegatePermission::{FullAccess, SendAs};
    use Denial::*;
    use MailboxDelegateAuditPinGuard as Guard;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(2).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> Guard {
        Guard::new(binding()).unwrap()
    }

    fn grant(id: i64, permission: DelegatePermission, key: u8) -> Grant {
        Grant {
            binding: binding(),
            directory: DirectoryGrant {
                tenant_id: 7,
                mailbox: Mailbox {
                    mailbox_id: binding().mailbox_id,
                    tenant_id: 7,
                },
                mailbox_enabled: true,
                owner: None,
                delegate: Grantee {
                    tenant_id: 7,
                    actor_id: actor(id),
                    active: true,
                },
                guest: false,
                agent: false,
                permission,
            },
            granted_by: actor(1),
            issued_at: 0,
            expires_at: 100,
            audit_sha256: [key; 32],
        }
    }

    fn request(g: Grant) -> Request {
        Request {
            binding: g.binding,
            delegate_id: g.directory.delegate.actor_id,
            permission: g.directory.permission,
            expires_at: g.expires_at,
            audit_sha256: g.audit_sha256,
        }
    }

    fn live(proposed: Grant, roster: &[Grant]) -> Snapshot<'_> {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            compromised: Some(false),
            revoked: Some(false),
            disabled: Some(false),
            quarantined: Some(false),
            policy: Some(Policy {
                binding: binding(),
                max_delegates: 2,
                max_ttl_secs: 100,
                permission_mask: BOTH,
            }),
            proposed: Some(proposed),
            roster: Some(roster),
        }
    }

    fn allow() -> Result<ActorId, Denial> {
        Ok(actor(1))
    }

    fn admit(guard: &mut Guard, snapshot: &Snapshot<'_>, now: i64) -> Result<(), Denial> {
        guard.check(snapshot, request(snapshot.proposed.unwrap()), now, allow)
    }

    #[test]
    fn binding_precedes_every_fence_and_observation() {
        let b = binding();
        assert!(matches!(
            Guard::new(Binding { tenant_id: 0, ..b }),
            Err(InvalidScope)
        ));
        assert!(matches!(
            Guard::new(Binding {
                generation: Generation(0),
                ..b
            }),
            Err(InvalidScope)
        ));
        let row = grant(2, FullAccess, 1);
        let clean = live(row, &[]);
        let held = Snapshot {
            hold: Some(Hold::Discovery),
            ..clean
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(3).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let req = Request {
                binding: foreign,
                ..request(row)
            };
            let other = Snapshot {
                binding: foreign,
                ..held
            };
            assert_eq!(g.check(&held, req, 0, allow), Err(InvalidScope));
            assert_eq!(g.observe(&other), Err(InvalidScope));
            assert_eq!(admit(&mut g, &other, 0), Err(InvalidScope));
            assert_eq!(g.observe(&clean), Ok(()));
            let quarantine = Snapshot {
                quarantined: Some(true),
                ..clean
            };
            assert_eq!(g.check(&quarantine, req, 0, allow), Err(InvalidScope));
            assert_eq!(g.observe(&held), Err(LegalHold));
            assert_eq!(g.check(&clean, req, 0, allow), Err(InvalidScope));
            assert_eq!(g.observe(&other), Err(InvalidScope));
        }
    }

    #[test]
    fn clockless_terminal_priority_survives_partial_reads_and_denied_actors() {
        let mut g = guard();
        let row = grant(2, FullAccess, 1);
        let clean = live(row, &[]);
        let mut s = Snapshot {
            policy: None,
            roster: None,
            hold: None,
            disabled: Some(true),
            ..clean
        };
        assert_eq!(g.observe(&s), Err(Disabled));
        s.revoked = Some(true);
        assert_eq!(
            g.check(&s, request(row), -1, || Err(Forbidden)),
            Err(Revoked)
        );
        assert_eq!(g.observe(&clean), Err(Revoked));
        s.compromised = Some(true);
        assert_eq!(g.observe(&s), Err(Compromised));
        s.locked = Some(true);
        assert_eq!(g.observe(&s), Err(Locked));
        s.immutable = Some(true);
        assert_eq!(g.observe(&s), Err(Immutable));
        s.hold = Some(Hold::Litigation);
        assert_eq!(g.observe(&s), Err(LegalHold));
        assert_eq!(g.observe(&clean), Err(LegalHold));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn authorization_before_quarantine_or_any_policy_clock_or_roster_check() {
        let row = grant(2, SendAs, 1);
        let clean = live(row, &[]);
        let mut g = guard();
        let quarantined = Snapshot {
            quarantined: Some(true),
            ..clean
        };
        for s in [
            quarantined,
            Snapshot {
                immutable: None,
                ..clean
            },
            Snapshot {
                policy: None,
                ..clean
            },
            Snapshot {
                roster: None,
                ..clean
            },
            clean,
        ] {
            for now in [5, i64::MAX] {
                assert_eq!(
                    g.check(&s, request(row), now, || Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(admit(&mut g, &quarantined, 5), Err(Quarantined));
        assert_eq!(g.last_now, 0);
        assert_eq!(g.held_floor.max_delegates, MAX_DELEGATES_PER_MAILBOX);
        assert_eq!(admit(&mut g, &clean, 0), Ok(()));
    }

    #[test]
    fn incomplete_evidence_never_admits_or_consumes_a_pin() {
        let row = grant(2, FullAccess, 1);
        let clean = live(row, &[]);
        let mut g = guard();
        for s in [
            Snapshot {
                hold: None,
                ..clean
            },
            Snapshot {
                immutable: None,
                ..clean
            },
            Snapshot {
                locked: None,
                ..clean
            },
            Snapshot {
                compromised: None,
                ..clean
            },
            Snapshot {
                revoked: None,
                ..clean
            },
            Snapshot {
                disabled: None,
                ..clean
            },
            Snapshot {
                quarantined: None,
                ..clean
            },
            Snapshot {
                proposed: None,
                ..clean
            },
            Snapshot {
                roster: None,
                ..clean
            },
        ] {
            assert_eq!(g.check(&s, request(row), 1, allow), Err(Unavailable));
        }
        assert_eq!(admit(&mut g, &clean, 1), Ok(()));
    }

    #[test]
    fn disjoint_live_policy_cannot_wedge_floor_move_clock_or_reclaim_pins() {
        let mut g = guard();
        let mut s = live(grant(2, FullAccess, 1), &[]);
        s.policy.as_mut().unwrap().permission_mask = FULL_ACCESS;
        assert_eq!(admit(&mut g, &s, 10), Ok(()));
        let held = g.held_floor;
        let disjoint = Policy {
            permission_mask: SEND_AS,
            max_delegates: 1,
            max_ttl_secs: 1,
            ..held
        };
        let invalid = Snapshot {
            policy: Some(disjoint),
            ..s
        };
        assert_eq!(admit(&mut g, &invalid, 101), Err(InvalidPolicy));
        assert!(g.held_floor == held);
        assert_eq!((g.last_now, g.used.len()), (10, 1));
        assert_eq!(admit(&mut g, &s, 10), Err(Replay));
        let fresh = live(grant(3, FullAccess, 2), &[]);
        assert_eq!(admit(&mut g, &fresh, 11), Ok(()));
        assert!(g.held_floor == held);
    }

    #[test]
    fn invalid_limits_and_clocks_cannot_tighten_or_age_state() {
        let s = live(grant(2, SendAs, 1), &[]);
        let mut g = guard();
        assert_eq!(admit(&mut g, &s, 5), Ok(()));
        let held = g.held_floor;
        let p = Policy {
            max_delegates: 1,
            permission_mask: FULL_ACCESS,
            ..held
        };
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..binding()
                },
                ..p
            }),
            Some(Policy {
                max_delegates: 0,
                ..p
            }),
            Some(Policy {
                max_delegates: MAX_DELEGATES_PER_MAILBOX + 1,
                ..p
            }),
            Some(Policy {
                max_ttl_secs: 0,
                ..p
            }),
            Some(Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..p
            }),
            Some(Policy {
                permission_mask: 0,
                ..p
            }),
            Some(Policy {
                permission_mask: 5,
                ..p
            }),
        ] {
            assert_eq!(
                admit(&mut g, &Snapshot { policy, ..s }, 101),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                admit(
                    &mut g,
                    &Snapshot {
                        policy: Some(p),
                        ..s
                    },
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == held);
        assert_eq!((g.last_now, g.used.len()), (5, 1));
        assert_eq!(admit(&mut g, &s, 5), Err(Replay));
    }

    #[test]
    fn valid_tightening_survives_a_denied_grant_and_later_relaxation() {
        let mut g = guard();
        let mut s = live(grant(2, SendAs, 1), &[]);
        s.policy = Some(Policy {
            max_ttl_secs: 50,
            permission_mask: FULL_ACCESS,
            max_delegates: 1,
            ..s.policy.unwrap()
        });
        s.proposed.as_mut().unwrap().expires_at = 50;
        assert_eq!(admit(&mut g, &s, 0), Err(Forbidden));
        let wide = live(s.proposed.unwrap(), &[]);
        assert_eq!(admit(&mut g, &wide, 0), Err(Forbidden));
        let mut row = grant(2, FullAccess, 2);
        assert_eq!(admit(&mut g, &live(row, &[]), 0), Err(InvalidTime));
        row.expires_at = 50;
        let other = Grant {
            expires_at: 50,
            ..grant(3, FullAccess, 3)
        };
        assert_eq!(admit(&mut g, &live(row, &[other]), 0), Err(MailboxLimit));
        assert_eq!(admit(&mut g, &live(row, &[]), 0), Ok(()));
    }

    #[test]
    fn audit_pin_requires_exact_staged_actor_target_right_and_expiry() {
        let row = grant(2, SendAs, 1);
        let s = live(row, &[]);
        let mut g = guard();
        let req = request(row);
        for bad in [
            Request {
                delegate_id: actor(3),
                ..req
            },
            Request {
                permission: FullAccess,
                ..req
            },
            Request {
                expires_at: 99,
                ..req
            },
            Request {
                audit_sha256: [0; 32],
                ..req
            },
            Request {
                audit_sha256: [2; 32],
                ..req
            },
        ] {
            assert_eq!(g.check(&s, bad, 0, allow), Err(InvalidDigest));
        }
        assert_eq!(g.check(&s, req, 0, || Ok(actor(4))), Err(InvalidDigest));
        let zero = grant(2, SendAs, 0);
        assert_eq!(admit(&mut g, &live(zero, &[]), 0), Err(InvalidDigest));
        assert_eq!(
            admit(&mut g, &live(row, &[grant(3, FullAccess, 0)]), 0),
            Err(InvalidDigest)
        );
        assert_eq!(
            admit(&mut g, &live(row, &[grant(3, FullAccess, 1)]), 0),
            Err(Replay)
        );
        assert!(g.used.is_empty());
        assert_eq!(admit(&mut g, &s, 0), Ok(()));
    }

    #[test]
    fn lifetime_is_measured_from_issue_instead_of_retry() {
        let row = grant(2, FullAccess, 1);
        for bad in [
            Grant {
                issued_at: -1,
                ..row
            },
            Grant {
                issued_at: 51,
                ..row
            },
            Grant {
                expires_at: 101,
                ..row
            },
            Grant {
                expires_at: i64::MAX,
                ..row
            },
        ] {
            assert_eq!(admit(&mut guard(), &live(bad, &[]), 50), Err(InvalidTime));
        }
        assert_eq!(admit(&mut guard(), &live(row, &[]), 100), Err(Expired));
        let last = Grant {
            issued_at: MAX_TIME - 1,
            expires_at: MAX_TIME,
            ..row
        };
        assert_eq!(admit(&mut guard(), &live(last, &[]), MAX_TIME - 1), Ok(()));
        assert_eq!(
            admit(&mut guard(), &live(last, &[]), MAX_TIME),
            Err(Expired)
        );
    }

    #[test]
    fn reject_ineligible_or_foreign_directory_joins_anywhere() {
        let row = grant(2, FullAccess, 1);
        let other = grant(3, SendAs, 2);
        let dir = other.directory;
        let delegate = dir.delegate;
        let foreign = Grantee {
            tenant_id: 9,
            ..delegate
        };
        for directory in [
            DirectoryGrant {
                tenant_id: 9,
                ..dir
            },
            DirectoryGrant {
                mailbox: Mailbox {
                    tenant_id: 9,
                    ..dir.mailbox
                },
                ..dir
            },
            DirectoryGrant {
                mailbox: Mailbox {
                    mailbox_id: MailboxId::new(5).unwrap(),
                    ..dir.mailbox
                },
                ..dir
            },
            DirectoryGrant {
                mailbox_enabled: false,
                ..dir
            },
            DirectoryGrant {
                delegate: foreign,
                ..dir
            },
            DirectoryGrant {
                delegate: Grantee {
                    active: false,
                    ..delegate
                },
                ..dir
            },
            DirectoryGrant {
                delegate: Grantee {
                    actor_id: actor(1),
                    ..delegate
                },
                ..dir
            },
            DirectoryGrant {
                owner: Some(foreign),
                ..dir
            },
            DirectoryGrant {
                owner: Some(delegate),
                ..dir
            },
            DirectoryGrant { guest: true, ..dir },
            DirectoryGrant { agent: true, ..dir },
            DirectoryGrant {
                permission: DelegatePermission::Read,
                ..dir
            },
            DirectoryGrant {
                permission: DelegatePermission::SendOnBehalf,
                ..dir
            },
            DirectoryGrant {
                permission: DelegatePermission::ManageCalendar,
                ..dir
            },
        ] {
            let bad = Grant { directory, ..other };
            assert_eq!(admit(&mut guard(), &live(bad, &[]), 0), Err(Forbidden));
            assert_eq!(admit(&mut guard(), &live(row, &[bad]), 0), Err(Forbidden));
        }
        let stale = Grant {
            binding: Binding {
                generation: Generation(4),
                ..binding()
            },
            ..other
        };
        assert_eq!(admit(&mut guard(), &live(stale, &[]), 0), Err(InvalidScope));
        assert_eq!(
            guard().check(&live(stale, &[]), request(other), 0, allow),
            Err(Forbidden)
        );
        assert_eq!(admit(&mut guard(), &live(row, &[stale]), 0), Err(Forbidden));
    }

    #[test]
    fn existing_grants_cannot_share_an_audit_digest() {
        let mut g = guard();
        let proposed = grant(2, FullAccess, 1);
        let mut rows = [grant(2, SendAs, 2), grant(3, SendAs, 2)];
        assert_eq!(admit(&mut g, &live(proposed, &rows), 1), Err(Replay));
        rows[1] = grant(3, SendAs, 3);
        assert_eq!(admit(&mut g, &live(proposed, &rows), 1), Ok(()));
    }

    #[test]
    fn distinct_rights_share_one_slot_and_expired_rows_still_bound_raw_input() {
        let row = grant(2, FullAccess, 1);
        let send = grant(2, SendAs, 2);
        let other = grant(3, SendAs, 3);
        let extra = grant(4, FullAccess, 4);
        let expired = Grant {
            expires_at: 1,
            ..extra
        };
        assert_eq!(
            admit(&mut guard(), &live(row, &[send, other, expired]), 1),
            Ok(())
        );
        assert_eq!(
            admit(&mut guard(), &live(row, &[send, other, extra]), 1),
            Err(MailboxLimit)
        );
        let duplicate = grant(2, FullAccess, 5);
        assert_eq!(
            admit(&mut guard(), &live(row, &[duplicate]), 1),
            Err(DuplicateGrant)
        );
        let rows = vec![expired; MAX_GRANTS];
        assert_eq!(admit(&mut guard(), &live(row, &rows), 1), Err(Unavailable));
    }

    #[test]
    fn replay_is_per_pin_bounded_and_reclaimed_at_exclusive_expiry() {
        let mut g = guard();
        let short = live(
            Grant {
                expires_at: 10,
                ..grant(2, FullAccess, 1)
            },
            &[],
        );
        let long = live(grant(3, SendAs, 2), &[]);
        assert_eq!(admit(&mut g, &short, 1), Ok(()));
        assert_eq!(admit(&mut g, &short, 1), Err(Replay));
        assert_eq!(admit(&mut g, &long, 2), Ok(()));
        g.used
            .resize_with(MAX_REPLAYS, || (digest([5; 32]).unwrap(), 99));
        let fresh = live(grant(4, FullAccess, 3), &[]);
        assert_eq!(admit(&mut g, &fresh, 9), Err(ReplayLimit));
        assert_eq!(admit(&mut g, &fresh, 10), Ok(()));
        assert_eq!(g.used.len(), MAX_REPLAYS);
        assert_eq!(admit(&mut g, &short, 9), Err(InvalidTime));
        assert_eq!(admit(&mut g, &short, 10), Err(Expired));
        assert_eq!(admit(&mut g, &long, 10), Err(Replay));
        assert_eq!(admit(&mut g, &long, 99), Err(Replay));
        assert_eq!(g.used.len(), 2);
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_tenant_security_manager_requires_one_unconfined_role_and_live_reach() {
        let req = request(grant(2, FullAccess, 1));
        let security = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let identity = (actor(1), binding().generation);
        let session = Session {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global_manage: false,
            classes: Some(&security),
            permissions: &permissions,
        };
        let reach = |id, scope| id == actor(1) && scope == binding();
        assert_eq!(session.authorize(req, reach), Ok(actor(1)));
        assert_eq!(session.authorize(req, |_, _| false), Err(Forbidden));
        assert_eq!(
            session.authorize(
                Request {
                    delegate_id: actor(1),
                    ..req
                },
                reach
            ),
            Err(Forbidden)
        );
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        let wrong = BTreeSet::from(["audit".to_owned()]);
        let stale = (actor(1), Generation(2));
        for bad in [
            Session {
                direct: false,
                ..session
            },
            Session {
                domain: None,
                ..session
            },
            Session {
                domain: Some(8),
                ..session
            },
            Session {
                admin: (actor(3), identity.1),
                ..session
            },
            Session {
                admin: stale,
                ..session
            },
            Session {
                user: stale,
                admin: stale,
                ..session
            },
            Session {
                admin_scope: None,
                ..session
            },
            Session {
                admin_scope: Some(8),
                ..session
            },
            Session {
                roles: 0,
                ..session
            },
            Session {
                roles: 2,
                ..session
            },
            Session {
                global_manage: true,
                ..session
            },
            Session {
                unconfined: false,
                ..session
            },
            Session {
                classes: None,
                ..session
            },
            Session {
                classes: Some(&mixed),
                ..session
            },
            Session {
                classes: Some(&wrong),
                ..session
            },
        ] {
            assert_eq!(bad.authorize(req, |_, _| true), Err(Forbidden));
        }
        let all = SECURITY_PERMISSIONS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(
            Session {
                permissions: &all,
                ..session
            }
            .authorize(req, reach),
            Ok(actor(1))
        );
        for permissions in [
            BTreeSet::from(["sharing.read".to_owned()]),
            BTreeSet::from([MANAGE.to_owned(), "users.impersonate".to_owned()]),
            BTreeSet::from([MANAGE.to_owned(), "system.config".to_owned()]),
            BTreeSet::from([MANAGE.to_owned(), "sharing.manage\u{fe0f}".to_owned()]),
        ] {
            assert_eq!(
                Session {
                    permissions: &permissions,
                    ..session
                }
                .authorize(req, reach),
                Err(Forbidden)
            );
        }
    }
}
