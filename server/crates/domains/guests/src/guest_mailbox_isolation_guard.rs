//! Serialize preflight and lifecycle notifications through one guard per
//! binding. Restore committed fences before serving after restart. A successful
//! check covers one shared resource only. Reducers retain durable authority.
#![forbid(unsafe_code)]

use super::guest_session_scope_guard::{GuestStatus, MAX_RESOURCES};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::HashSet;

// Last UTC second of year 9999, consistent with guest session admission.
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    /// Host domain of the external guest account.
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub target_mailbox_id: MailboxId,
    pub generation: Generation,
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0
            || self.generation == Generation(0)
            || i64::try_from(self.generation.0).is_err()
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Supply fresh, committed lifecycle evidence independently of the request.
#[derive(Clone, Copy)]
pub struct LiveMailbox {
    pub binding: Binding,
    /// Resolve ownership from the mailbox record independently of the guest.
    pub mailbox_tenant_id: i64,
    pub status: GuestStatus,
    pub domain_blocked: bool,
}

/// Classify at dispatch. Resource IDs are positive, mailbox-local identifiers
/// for individually shared items. They never identify a folder or a directory.
#[derive(Clone, Copy)]
pub enum Action {
    ReadResource { resource_id: i64 },
    FullAccess,
    SendAs,
    SendOnBehalf,
    Admin,
    EnumerateGal,
    DiscoverMailbox,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub action: Action,
}

/// Internal only. Map all failures to the same externally visible refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    Revoked,
    DomainBlocked,
}

/// Complete effective read grants for a single binding. No wildcard,
/// inherited mailbox permission or implicit membership grants access.
pub struct ResourceAcl {
    binding: Binding,
    allowed: HashSet<i64>,
}

impl ResourceAcl {
    pub fn new(binding: Binding, allowed: &[i64]) -> Result<Self, Denial> {
        binding.validate()?;
        if allowed.len() > MAX_RESOURCES {
            return Err(Denial::InvalidPolicy);
        }
        let mut ids = HashSet::new();
        ids.try_reserve(allowed.len())
            .map_err(|_| Denial::InvalidPolicy)?;
        for &id in allowed {
            if id <= 0 || !ids.insert(id) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Self {
            binding,
            allowed: ids,
        })
    }
}

// Only the sealed principal can supply these fields at the public boundary.
#[derive(Clone, Copy)]
struct Actor {
    id: ActorId,
    domain: Option<i64>,
    generation: Generation,
    guest: bool,
    delegated: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            domain: user.domain_id(),
            generation: user.generation(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.guest
            || self.delegated
            || self.domain != Some(binding.tenant_id)
            || self.id != binding.guest_id
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct GuestMailboxIsolationGuard {
    binding: Binding,
    revoked: bool,
    domain_blocked: bool,
    last_now: i64,
}

impl GuestMailboxIsolationGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        binding.validate()?;
        Ok(Self {
            binding,
            revoked: false,
            domain_blocked: false,
            last_now: 0,
        })
    }

    /// Also call without a request on lifecycle changes. A matching terminal
    /// observation returns its denial even when successfully recorded.
    pub fn observe(&mut self, live: LiveMailbox) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.domain_blocked |= live.domain_blocked;
        self.revoked |= matches!(
            live.status,
            GuestStatus::Revoked | GuestStatus::Disabled | GuestStatus::Expired
        );
        if self.domain_blocked {
            return Err(Denial::DomainBlocked);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Use server UTC Unix seconds. Resolve only fresh, complete ACLs for
    /// this exact binding. Return None on missing or unverifiable policy.
    pub fn authorize<'a>(
        &mut self,
        user: &UserPrincipal,
        live: LiveMailbox,
        request: Request,
        now: i64,
        lookup: impl FnOnce(Binding) -> Option<&'a ResourceAcl>,
    ) -> Result<(), Denial> {
        self.evaluate(user.into(), live, request, now, lookup)
    }

    fn evaluate<'a>(
        &mut self,
        actor: Actor,
        live: LiveMailbox,
        request: Request,
        now: i64,
        lookup: impl FnOnce(Binding) -> Option<&'a ResourceAcl>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        actor.require_direct_user(self.binding)?;
        if request.binding != self.binding
            || live.mailbox_tenant_id != self.binding.tenant_id
            || live.status != GuestStatus::Active
        {
            return Err(Denial::Forbidden);
        }
        let Action::ReadResource { resource_id } = request.action else {
            return Err(Denial::Forbidden);
        };
        if resource_id <= 0 {
            return Err(Denial::Forbidden);
        }
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let acl = lookup(self.binding)
            .filter(|acl| acl.binding == self.binding)
            .ok_or(Denial::InvalidPolicy)?;
        if !acl.allowed.contains(&resource_id) {
            return Err(Denial::Forbidden);
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: ActorId::new(11).unwrap(),
            target_mailbox_id: MailboxId::new(23).unwrap(),
            generation: Generation(3),
        }
    }

    fn guest() -> Actor {
        Actor {
            id: binding().guest_id,
            domain: Some(binding().tenant_id),
            generation: binding().generation,
            guest: true,
            delegated: false,
        }
    }

    fn live() -> LiveMailbox {
        LiveMailbox {
            binding: binding(),
            mailbox_tenant_id: binding().tenant_id,
            status: GuestStatus::Active,
            domain_blocked: false,
        }
    }

    fn read() -> Request {
        Request {
            binding: binding(),
            action: Action::ReadResource { resource_id: 41 },
        }
    }

    fn guard() -> GuestMailboxIsolationGuard {
        GuestMailboxIsolationGuard::new(binding()).unwrap()
    }

    fn no_lookup(_: Binding) -> Option<&'static ResourceAcl> {
        panic!("unexpected ACL lookup")
    }

    fn allowed(guard: &mut GuestMailboxIsolationGuard, now: i64) {
        let acl = ResourceAcl::new(binding(), &[41]).unwrap();
        assert_eq!(
            guard.evaluate(guest(), live(), read(), now, |key| {
                assert!(key == binding());
                Some(&acl)
            }),
            Ok(())
        );
    }

    #[test]
    fn only_an_exact_current_grant_allows_a_read() {
        let mut guard = guard();
        allowed(&mut guard, 0);
        for ids in [&[][..], &[40, 42]] {
            let acl = ResourceAcl::new(binding(), ids).unwrap();
            assert_eq!(
                guard.evaluate(guest(), live(), read(), 1, |_| Some(&acl)),
                Err(Forbidden)
            );
        }
        let ids: Vec<_> = (1..=MAX_RESOURCES).map(|id| id as i64).collect();
        let acl = ResourceAcl::new(binding(), &ids).unwrap();
        assert_eq!(
            guard.evaluate(guest(), live(), read(), 1, |_| Some(&acl)),
            Ok(())
        );
        let mut oversized = ids;
        oversized.push(i64::MAX);
        for invalid in [&[41, 0][..], &[41, -1], &[41, 41], &oversized] {
            assert!(matches!(
                ResourceAcl::new(binding(), invalid),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn delegation_discovery_and_invalid_targets_never_reach_the_acl() {
        let mut guard = guard();
        for action in [
            Action::FullAccess,
            Action::SendAs,
            Action::SendOnBehalf,
            Action::Admin,
            Action::EnumerateGal,
            Action::DiscoverMailbox,
            Action::ReadResource { resource_id: 0 },
            Action::ReadResource { resource_id: -1 },
        ] {
            let request = Request { action, ..read() };
            assert_eq!(
                guard.evaluate(guest(), live(), request, 10, no_lookup),
                Err(Forbidden)
            );
        }
        for mailbox_tenant_id in [0, -1, 8] {
            let foreign = LiveMailbox {
                mailbox_tenant_id,
                ..live()
            };
            assert_eq!(
                guard.evaluate(guest(), foreign, read(), 10, no_lookup),
                Err(Forbidden)
            );
        }
        allowed(&mut guard, 0);
    }

    #[test]
    fn requires_a_direct_guest_of_the_host_in_the_same_generation() {
        let mut guard = guard();
        for actor in [
            Actor {
                domain: None,
                ..guest()
            },
            Actor {
                domain: Some(8),
                ..guest()
            },
            Actor {
                guest: false,
                ..guest()
            },
            Actor {
                delegated: true,
                ..guest()
            },
            Actor {
                id: ActorId::new(12).unwrap(),
                ..guest()
            },
            Actor {
                generation: Generation(0),
                ..guest()
            },
            Actor {
                generation: Generation(4),
                ..guest()
            },
        ] {
            assert_eq!(
                guard.evaluate(actor, live(), read(), 20, no_lookup),
                Err(Forbidden)
            );
        }
        let invited = LiveMailbox {
            status: GuestStatus::Invited,
            ..live()
        };
        assert_eq!(
            guard.evaluate(guest(), invited, read(), 20, no_lookup),
            Err(Forbidden)
        );
        allowed(&mut guard, 0);
    }

    #[test]
    fn rejects_invalid_bindings_at_construction() {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(u64::MAX),
                ..binding()
            },
        ] {
            assert!(matches!(
                GuestMailboxIsolationGuard::new(invalid),
                Err(Forbidden)
            ));
            assert!(matches!(ResourceAcl::new(invalid, &[41]), Err(Forbidden)));
        }
    }

    #[test]
    fn every_binding_field_is_checked_on_evidence_request_and_policy() {
        let mut guard = guard();
        for other in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                guest_id: ActorId::new(12).unwrap(),
                ..binding()
            },
            Binding {
                target_mailbox_id: MailboxId::new(24).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let foreign = LiveMailbox {
                binding: other,
                status: GuestStatus::Revoked,
                domain_blocked: true,
                ..live()
            };
            assert_eq!(guard.observe(foreign), Err(Forbidden));
            let request = Request {
                binding: other,
                ..read()
            };
            assert_eq!(
                guard.evaluate(guest(), live(), request, 10, no_lookup),
                Err(Forbidden)
            );
            let acl = ResourceAcl::new(other, &[41]).unwrap();
            assert_eq!(
                guard.evaluate(guest(), live(), read(), 10, |_| Some(&acl)),
                Err(InvalidPolicy)
            );
            allowed(&mut guard, 1);
        }
    }

    #[test]
    fn terminal_evidence_precedes_actor_request_clock_and_policy() {
        for (status, domain_blocked, reason) in [
            (GuestStatus::Revoked, false, Revoked),
            (GuestStatus::Disabled, false, Revoked),
            (GuestStatus::Expired, false, Revoked),
            (GuestStatus::Active, true, DomainBlocked),
            (GuestStatus::Revoked, true, DomainBlocked),
        ] {
            let mut guard = guard();
            let terminal = LiveMailbox {
                status,
                domain_blocked,
                ..live()
            };
            let actor = Actor {
                guest: false,
                ..guest()
            };
            let request = Request {
                action: Action::Admin,
                ..read()
            };
            assert_eq!(
                guard.evaluate(actor, terminal, request, -1, no_lookup),
                Err(reason)
            );
            let invited = LiveMailbox {
                status: GuestStatus::Invited,
                ..live()
            };
            assert_eq!(
                guard.evaluate(guest(), invited, read(), i64::MAX, no_lookup),
                Err(reason)
            );
            assert_eq!(
                guard.evaluate(guest(), live(), read(), 1, no_lookup),
                Err(reason)
            );
            let foreign = LiveMailbox {
                binding: Binding {
                    generation: Generation(0),
                    ..binding()
                },
                ..terminal
            };
            assert_eq!(guard.observe(foreign), Err(Forbidden));
            assert_eq!(guard.observe(live()), Err(reason));
        }
    }

    #[test]
    fn clockless_observations_survive_replay_and_stay_local() {
        let mut first = guard();
        let revoked = LiveMailbox {
            status: GuestStatus::Revoked,
            ..live()
        };
        assert_eq!(first.observe(revoked), Err(Revoked));
        assert_eq!(first.observe(live()), Err(Revoked));
        let blocked = LiveMailbox {
            domain_blocked: true,
            ..live()
        };
        assert_eq!(first.observe(blocked), Err(DomainBlocked));
        assert_eq!(first.observe(live()), Err(DomainBlocked));

        let next = Binding {
            generation: Generation(4),
            ..binding()
        };
        let mut second = GuestMailboxIsolationGuard::new(next).unwrap();
        assert_eq!(second.observe(blocked), Err(Forbidden));
        assert_eq!(
            second.observe(LiveMailbox {
                binding: next,
                ..live()
            }),
            Ok(())
        );
    }

    #[test]
    fn invalid_clock_or_missing_policy_cannot_advance_or_rewind_time() {
        let mut guard = guard();
        allowed(&mut guard, 10);
        for now in [i64::MIN, -1, 9, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(guest(), live(), read(), now, no_lookup),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            guard.evaluate(guest(), live(), read(), MAX_UTC_SECS, |_| None),
            Err(InvalidPolicy)
        );
        assert_eq!(guard.last_now, 10);
        allowed(&mut guard, 10);
        allowed(&mut guard, MAX_UTC_SECS);
    }
}
