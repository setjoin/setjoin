//! Preflight one SendAs or SendOnBehalf grant under the mailbox grant lock.
//! Keep one guard per mailbox generation across admins and retries. Rotate the
//! generation on state loss. The reducer must serialize the complete roster
//! read with the grant, audit and replay receipt writes. Admission grants no
//! send authority. Expose only a uniform refusal outside the trusted caller.
#![forbid(unsafe_code)]

pub use crate::mailbox_delegate_audit_pin_guard::{
    Binding, Denial, DirectoryGrant, Grant, Request, MAX_DELEGATES_PER_MAILBOX, MAX_GRANTS,
    MAX_REPLAYS, MAX_TTL_SECS, SEND_AS,
};
use crate::recoverable_items::Hold;
use setjoin_authz::principals::{AdminPrincipal, DelegatePermission, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
pub const SEND_ON_BEHALF: u8 = 4; // Keep the audit guard's FullAccess bit reserved.
const BOTH: u8 = SEND_AS | SEND_ON_BEHALF;
const MANAGE: &str = "sharing.manage";

// The security column of admin-identity's private PERM_CLASSES, including
// shared reads. A parity test checks the entire column.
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
pub struct Policy {
    pub binding: Binding,
    pub max_delegates: usize,
    pub max_ttl_secs: i64,
    /// Nonempty subset of SEND_AS | SEND_ON_BEHALF.
    pub allowed_kinds: u8,
}

impl Policy {
    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let allowed_kinds = self.allowed_kinds & live.allowed_kinds;
        if live.binding != self.binding
            || !(1..=MAX_DELEGATES_PER_MAILBOX).contains(&live.max_delegates)
            || !(1..=MAX_TTL_SECS).contains(&live.max_ttl_secs)
            || live.allowed_kinds & !BOTH != 0
            || allowed_kinds == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding: self.binding,
            max_delegates: self.max_delegates.min(live.max_delegates),
            max_ttl_secs: self.max_ttl_secs.min(live.max_ttl_secs),
            allowed_kinds,
        })
    }
}

/// Trusted facts resolved independently of the request. Supply known fences
/// even on partial reads. None means unknown, including a truncated roster.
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
    /// Staged audit record joined to the eligible delegate and mailbox.
    pub proposed: Option<Grant>,
    /// Complete pre-insert roster for both send rights, including owners
    /// resolved from the directory. None on a directory owner means ownerless.
    pub roster: Option<&'a [Grant]>,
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

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        // The session and the mailbox have independent generation counters.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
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
        self.require_direct_user(tenant)?;
        // With two roles an unrelated assignment could supply the OU reach.
        if self.user.0 == request.delegate_id
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_manage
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

pub struct MailboxDelegateSendAsCapGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    used: Vec<(CtOutput<Sha256>, i64)>,
}

impl MailboxDelegateSendAsCapGuard {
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
                allowed_kinds: BOTH,
            },
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless observation of trusted terminal evidence. Only a stronger
    /// fence can replace one already observed for this generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Discovery | Hold::Litigation));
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

    /// Check live manager reach over this binding. A successful preflight
    /// consumes the staged audit digest until the grant's exclusive expiry.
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
        if live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
            || live.compromised != Some(false)
            || live.revoked != Some(false)
            || live.disabled != Some(false)
            || live.quarantined != Some(false)
        {
            return Err(Denial::Unavailable);
        }

        let policy = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Commit valid tightening even if the proposal fails. Age receipts
        // only after pinning the clock so rollback cannot revive a used key.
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
        if proposed.expires_at <= now {
            return Err(Denial::Expired);
        }
        let mut replay = false;
        for (seen, _) in &self.used {
            replay |= seen == &key;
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

impl Policy {
    fn check_roster(
        self,
        rows: &[Grant],
        proposed: Grant,
        key: &CtOutput<Sha256>,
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
        crate::mailbox_delegate_audit_pin_guard::check_roster_digests(rows, key)?;
        for row in std::iter::once(&proposed).chain(rows) {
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
            let kind = match dir.permission {
                DelegatePermission::SendAs => SEND_AS,
                DelegatePermission::SendOnBehalf => SEND_ON_BEHALF,
                _ => return Err(Denial::Forbidden),
            };
            if !(0..=now).contains(&row.issued_at)
                || row.expires_at <= row.issued_at
                || row.expires_at > MAX_TIME
            {
                return Err(Denial::InvalidTime);
            }
            if row.expires_at <= now {
                continue;
            }
            let ttl = row
                .expires_at
                .checked_sub(row.issued_at)
                .ok_or(Denial::InvalidTime)?;
            if ttl > self.max_ttl_secs {
                return Err(Denial::InvalidTime);
            }
            if self.allowed_kinds & kind == 0 {
                return Err(Denial::Forbidden);
            }
            // Both rights share a slot. Never grow past the reserved bound.
            let id = dir.delegate.actor_id;
            if let Some(rights) = active.get_mut(&id) {
                if *rights & kind != 0 {
                    return Err(Denial::DuplicateGrant);
                }
                *rights |= kind;
            } else {
                if active.len() >= self.max_delegates {
                    return Err(Denial::MailboxLimit);
                }
                active.insert(id, kind);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_drift_diff::{Grantee, Mailbox};
    use setjoin_contracts::ids::MailboxId;
    use DelegatePermission::{SendAs, SendOnBehalf};
    use Denial::*;
    use MailboxDelegateSendAsCapGuard as Guard;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(2).unwrap(),
            generation: Generation(9),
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
                    tenant_id: 7,
                    mailbox_id: binding().mailbox_id,
                },
                mailbox_enabled: true,
                owner: None,
                delegate: Grantee {
                    actor_id: actor(id),
                    tenant_id: 7,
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

    fn request(row: Grant) -> Request {
        Request {
            binding: row.binding,
            delegate_id: row.directory.delegate.actor_id,
            permission: row.directory.permission,
            expires_at: row.expires_at,
            audit_sha256: row.audit_sha256,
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
                allowed_kinds: BOTH,
            }),
            proposed: Some(proposed),
            roster: Some(roster),
        }
    }

    fn allow() -> Result<ActorId, Denial> {
        Ok(actor(1))
    }

    fn admit(g: &mut Guard, s: &Snapshot<'_>, now: i64) -> Result<(), Denial> {
        g.check(s, request(s.proposed.unwrap()), now, allow)
    }

    #[test]
    fn foreign_requests_and_snapshots_neither_disclose_nor_set_fences() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(InvalidScope)));
        }
        let row = grant(2, SendAs, 1);
        let clean = live(row, &[]);
        let held = Snapshot {
            hold: Some(Hold::Discovery),
            ..clean
        };
        let quarantine = Snapshot {
            quarantined: Some(true),
            ..clean
        };
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(3).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(10),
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
            for s in [held, quarantine] {
                assert_eq!(g.check(&s, req, 0, || unreachable!()), Err(InvalidScope));
            }
            assert_eq!(admit(&mut g, &other, 0), Err(InvalidScope));
            assert_eq!(g.observe(&clean), Ok(()));
            assert_eq!(g.observe(&held), Err(LegalHold));
            assert_eq!(g.check(&clean, req, 0, allow), Err(InvalidScope));
            assert_eq!(g.observe(&other), Err(InvalidScope));
        }
    }

    #[test]
    fn clockless_fences_only_strengthen_even_on_partial_reads() {
        let mut g = guard();
        let row = grant(2, SendAs, 1);
        let clean = live(row, &[]);
        let mut s = Snapshot {
            hold: None,
            policy: None,
            roster: None,
            ..clean
        };
        s.disabled = Some(true);
        assert_eq!(g.observe(&s), Err(Disabled));
        s.revoked = Some(true);
        assert_eq!(
            g.check(&s, request(row), i64::MAX, || unreachable!()),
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
    fn authorize_before_quarantine_missing_evidence_policy_clock_and_inventory() {
        let row = grant(2, SendAs, 1);
        let clear = live(row, &[]);
        let quarantine = Snapshot {
            quarantined: Some(true),
            ..clear
        };
        let mut g = guard();
        let initial = g.held_floor;
        for s in [
            quarantine,
            Snapshot {
                policy: None,
                ..clear
            },
            Snapshot {
                roster: None,
                ..clear
            },
            Snapshot {
                hold: None,
                ..clear
            },
            clear,
        ] {
            for now in [1, i64::MAX] {
                assert_eq!(
                    g.check(&s, request(row), now, || Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.observe(&quarantine), Ok(()));
        assert_eq!(admit(&mut g, &quarantine, 5), Err(Quarantined));
        assert!(g.held_floor == initial);
        assert_eq!(g.last_now, 0);
        for s in [
            Snapshot {
                hold: None,
                ..clear
            },
            Snapshot {
                immutable: None,
                ..clear
            },
            Snapshot {
                locked: None,
                ..clear
            },
            Snapshot {
                compromised: None,
                ..clear
            },
            Snapshot {
                revoked: None,
                ..clear
            },
            Snapshot {
                disabled: None,
                ..clear
            },
            Snapshot {
                quarantined: None,
                ..clear
            },
            Snapshot {
                proposed: None,
                ..clear
            },
            Snapshot {
                roster: None,
                ..clear
            },
        ] {
            assert_eq!(g.check(&s, request(row), 0, allow), Err(Unavailable));
        }
        assert_eq!(admit(&mut g, &clear, 0), Ok(()));
    }

    #[test]
    fn stale_looser_policy_cannot_restore_count_ttl_or_kinds_after_denial() {
        let mut g = guard();
        let short = Grant {
            expires_at: 50,
            ..grant(2, SendAs, 1)
        };
        let other = Grant {
            expires_at: 50,
            ..grant(3, SendAs, 2)
        };
        let banned = Grant {
            expires_at: 50,
            ..grant(4, SendOnBehalf, 3)
        };
        let wide = live(banned, &[]);
        let tight = Policy {
            binding: binding(),
            max_delegates: 1,
            max_ttl_secs: 50,
            allowed_kinds: SEND_AS,
        };
        let strict = Snapshot {
            policy: Some(tight),
            ..wide
        };
        assert_eq!(admit(&mut g, &strict, 1), Err(Forbidden));
        assert_eq!(admit(&mut g, &wide, 1), Err(Forbidden));
        let long = live(grant(2, SendAs, 4), &[]);
        assert_eq!(admit(&mut g, &long, 1), Err(InvalidTime));
        assert_eq!(admit(&mut g, &live(short, &[other]), 1), Err(MailboxLimit));
        assert_eq!(admit(&mut g, &live(short, &[banned]), 1), Err(Forbidden));
        assert_eq!(admit(&mut g, &live(short, &[]), 1), Ok(()));
        assert!(g.held_floor == tight);
    }

    #[test]
    fn disjoint_kinds_leave_floor_clock_and_replay_cache_intact() {
        let mut g = guard();
        let mut s = live(grant(2, SendOnBehalf, 1), &[]);
        s.policy.as_mut().unwrap().allowed_kinds = SEND_ON_BEHALF;
        assert_eq!(admit(&mut g, &s, 2), Ok(()));
        let held = g.held_floor;
        let disjoint = Policy {
            allowed_kinds: SEND_AS,
            max_ttl_secs: 1,
            max_delegates: 1,
            ..held
        };
        let bad = Snapshot {
            policy: Some(disjoint),
            ..s
        };
        assert_eq!(admit(&mut g, &bad, 100), Err(InvalidPolicy));
        assert!(g.held_floor == held);
        assert_eq!((g.last_now, g.used.len()), (2, 1));
        assert_eq!(admit(&mut g, &s, 2), Err(Replay));
        assert_eq!(
            admit(&mut g, &live(grant(3, SendOnBehalf, 2), &[]), 3),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_or_clock_cannot_tighten_or_reclaim() {
        let mut g = guard();
        let s = live(grant(2, SendAs, 1), &[]);
        assert_eq!(admit(&mut g, &s, 5), Ok(()));
        let held = g.held_floor;
        let tight = Policy {
            max_delegates: 1,
            allowed_kinds: SEND_AS,
            max_ttl_secs: 10,
            ..held
        };
        let foreign = Binding {
            tenant_id: 8,
            ..binding()
        };
        for policy in [
            None,
            Some(Policy {
                binding: foreign,
                ..tight
            }),
            Some(Policy {
                allowed_kinds: 0,
                ..tight
            }),
            Some(Policy {
                allowed_kinds: BOTH | 1,
                ..tight
            }),
            Some(Policy {
                max_delegates: 0,
                ..tight
            }),
            Some(Policy {
                max_delegates: MAX_DELEGATES_PER_MAILBOX + 1,
                ..tight
            }),
            Some(Policy {
                max_ttl_secs: 0,
                ..tight
            }),
            Some(Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..tight
            }),
        ] {
            assert_eq!(
                admit(&mut g, &Snapshot { policy, ..s }, 101),
                Err(InvalidPolicy)
            );
        }
        let strict = Snapshot {
            policy: Some(tight),
            ..s
        };
        for now in [-1, 4, MAX_TIME + 1, i64::MAX] {
            assert_eq!(admit(&mut g, &strict, now), Err(InvalidTime));
        }
        assert!(g.held_floor == held);
        assert_eq!((g.last_now, g.used.len()), (5, 1));
        assert_eq!(admit(&mut g, &s, 5), Err(Replay));
    }

    #[test]
    fn existing_send_rights_cannot_share_an_audit_digest() {
        let mut g = guard();
        let proposed = grant(2, SendAs, 1);
        let mut rows = [grant(2, SendOnBehalf, 2), grant(3, SendOnBehalf, 2)];
        assert_eq!(admit(&mut g, &live(proposed, &rows), 1), Err(Replay));
        rows[1] = grant(3, SendOnBehalf, 3);
        assert_eq!(admit(&mut g, &live(proposed, &rows), 1), Ok(()));
    }

    #[test]
    fn active_people_share_slots_across_rights_but_cannot_repeat_a_right() {
        let row = grant(2, SendAs, 1);
        let second = grant(2, SendOnBehalf, 2);
        let other = grant(3, SendOnBehalf, 3);
        let extra = grant(4, SendAs, 4);
        let expired = Grant {
            expires_at: 1,
            ..extra
        };
        assert_eq!(
            admit(&mut guard(), &live(row, &[second, other, expired]), 1),
            Ok(())
        );
        assert_eq!(
            admit(&mut guard(), &live(row, &[second, other, extra]), 1),
            Err(MailboxLimit)
        );
        let duplicate = grant(2, SendAs, 5);
        assert_eq!(
            admit(&mut guard(), &live(row, &[duplicate]), 1),
            Err(DuplicateGrant)
        );
        let rows = vec![expired; MAX_GRANTS];
        assert_eq!(admit(&mut guard(), &live(row, &rows), 1), Err(Unavailable));
    }

    #[test]
    fn both_proposal_and_inventory_require_matching_eligible_directory_rows() {
        let row = grant(2, SendAs, 1);
        let other = grant(3, SendOnBehalf, 2);
        let dir = other.directory;
        let delegate = dir.delegate;
        let foreign = Grantee {
            tenant_id: 8,
            ..delegate
        };
        for directory in [
            DirectoryGrant {
                tenant_id: 8,
                ..dir
            },
            DirectoryGrant {
                mailbox: Mailbox {
                    tenant_id: 8,
                    ..dir.mailbox
                },
                ..dir
            },
            DirectoryGrant {
                mailbox: Mailbox {
                    mailbox_id: MailboxId::new(9).unwrap(),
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
                permission: DelegatePermission::FullAccess,
                ..dir
            },
            DirectoryGrant {
                permission: DelegatePermission::Read,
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
                generation: Generation(8),
                ..binding()
            },
            ..other
        };
        assert_eq!(
            guard().check(&live(stale, &[]), request(other), 0, allow),
            Err(Forbidden)
        );
        assert_eq!(admit(&mut guard(), &live(row, &[stale]), 0), Err(Forbidden));
    }

    #[test]
    fn full_lifetime_is_bounded_and_expiry_is_exclusive() {
        let row = grant(2, SendOnBehalf, 1);
        let other = grant(3, SendAs, 2);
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
            assert_eq!(
                admit(&mut guard(), &live(other, &[bad]), 50),
                Err(InvalidTime)
            );
        }
        let mut g = guard();
        assert_eq!(admit(&mut g, &live(row, &[]), 100), Err(Expired));
        assert_eq!(admit(&mut g, &live(row, &[]), 99), Err(InvalidTime));
        let end = Grant {
            issued_at: MAX_TIME - 100,
            expires_at: MAX_TIME,
            ..other
        };
        assert_eq!(admit(&mut g, &live(end, &[]), MAX_TIME - 1), Ok(()));
        assert_eq!(admit(&mut g, &live(end, &[]), MAX_TIME), Err(Expired));
    }

    #[test]
    fn staged_grant_must_match_actor_request_and_nonzero_digest() {
        let mut g = guard();
        let row = grant(2, SendOnBehalf, 1);
        let s = live(row, &[]);
        let req = request(row);
        for bad in [
            Request {
                delegate_id: actor(3),
                ..req
            },
            Request {
                permission: SendAs,
                ..req
            },
            Request {
                expires_at: 99,
                ..req
            },
            Request {
                audit_sha256: [2; 32],
                ..req
            },
            Request {
                audit_sha256: [0; 32],
                ..req
            },
        ] {
            assert_eq!(g.check(&s, bad, 1, allow), Err(InvalidDigest));
        }
        assert_eq!(g.check(&s, req, 1, || Ok(actor(3))), Err(InvalidDigest));
        let zero = grant(3, SendAs, 0);
        assert_eq!(admit(&mut g, &live(zero, &[]), 1), Err(InvalidDigest));
        assert_eq!(admit(&mut g, &live(row, &[zero]), 1), Err(InvalidDigest));
        assert_eq!(admit(&mut g, &live(row, &[row]), 1), Err(Replay));
        assert_eq!(admit(&mut g, &s, 1), Ok(()));
    }

    #[test]
    fn replay_is_per_key_and_capacity_returns_at_exclusive_expiry() {
        let mut g = guard();
        let short = live(
            Grant {
                expires_at: 10,
                ..grant(2, SendAs, 1)
            },
            &[],
        );
        let long = live(grant(3, SendOnBehalf, 2), &[]);
        let fresh = live(grant(4, SendAs, 3), &[]);
        assert_eq!(admit(&mut g, &short, 0), Ok(()));
        assert_eq!(admit(&mut g, &short, 0), Err(Replay));
        assert_eq!(admit(&mut g, &long, 1), Ok(()));
        g.used
            .resize_with(MAX_REPLAYS, || (digest([5; 32]).unwrap(), 99));
        assert_eq!(admit(&mut g, &fresh, 9), Err(ReplayLimit));
        assert_eq!(admit(&mut g, &fresh, 10), Ok(()));
        assert_eq!(g.used.len(), MAX_REPLAYS);
        assert_eq!(admit(&mut g, &short, 10), Err(Expired));
        assert_eq!(admit(&mut g, &long, 99), Err(Replay));
        assert_eq!(g.used.len(), 2);
    }

    #[test]
    fn security_subset_matches_the_canonical_permission_catalog() {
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
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_one_tenant_security_role_with_matching_nonzero_sessions_and_reach() {
        let req = request(grant(2, SendAs, 1));
        let security = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([MANAGE.to_owned()]);
        let identity = (actor(1), Generation(3));
        let valid = Session {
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
        let reach = |id, b| id == actor(1) && b == binding();
        assert_ne!(identity.1, binding().generation);
        assert_eq!(valid.authorize(req, reach), Ok(actor(1)));
        assert_eq!(valid.authorize(req, |_, _| false), Err(Forbidden));
        let self_grant = Request {
            delegate_id: actor(1),
            ..req
        };
        assert_eq!(valid.authorize(self_grant, reach), Err(Forbidden));
        let all = SECURITY_PERMISSIONS
            .iter()
            .map(|p| (*p).to_owned())
            .collect();
        let full = Session {
            permissions: &all,
            ..valid
        };
        assert_eq!(full.authorize(req, reach), Ok(actor(1)));

        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        let audit = BTreeSet::from(["audit".to_owned()]);
        let zero = (actor(1), Generation(0));
        for bad in [
            Session {
                direct: false,
                ..valid
            },
            Session {
                domain: None,
                ..valid
            },
            Session {
                domain: Some(8),
                ..valid
            },
            Session {
                user: zero,
                admin: zero,
                ..valid
            },
            Session {
                admin: (actor(3), identity.1),
                ..valid
            },
            Session {
                admin: (actor(1), binding().generation),
                ..valid
            },
            Session {
                admin_scope: None,
                ..valid
            },
            Session {
                admin_scope: Some(8),
                ..valid
            },
            Session { roles: 0, ..valid },
            Session { roles: 2, ..valid },
            Session {
                unconfined: false,
                ..valid
            },
            Session {
                global_manage: true,
                ..valid
            },
            Session {
                classes: None,
                ..valid
            },
            Session {
                classes: Some(&mixed),
                ..valid
            },
            Session {
                classes: Some(&audit),
                ..valid
            },
        ] {
            assert_eq!(bad.authorize(req, |_, _| unreachable!()), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["sharing.read".to_owned()]),
            BTreeSet::from([MANAGE.to_owned(), "users.impersonate".to_owned()]),
            BTreeSet::from([MANAGE.to_owned(), "users.create".to_owned()]),
            BTreeSet::from([MANAGE.to_owned(), "sharing.unknown".to_owned()]),
        ] {
            let bad = Session {
                permissions: &permissions,
                ..valid
            };
            assert_eq!(bad.authorize(req, |_, _| unreachable!()), Err(Forbidden));
        }
    }
}
