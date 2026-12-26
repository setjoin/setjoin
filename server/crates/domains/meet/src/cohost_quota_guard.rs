//! Serialize one guard per tenant, meeting and room. Bind handles to verified
//! connections and feed committed admissions, departures and revocations in
//! order. Revoke on loss of membership and end every room on meeting end.
//! Reducers own durable authority. The caller owns media eviction and retries.
#![forbid(unsafe_code)]

use super::host_transfer_guard::Membership;
use super::lobby_guest_policy::Identity;
use super::rtc_session_policy::RoomId;
use setjoin_contracts::ids::{ActorId, MeetingId, ReferenceId};
use std::sync::Arc;

pub const MAX_COHOSTS: usize = 32;
const MAX_PARTICIPANTS: usize = 1024;
const MAX_REVOKED: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant: ReferenceId,
    pub meeting: MeetingId,
    pub room: RoomId,
}

/// Use the directory's membership in this tenant. Authenticated guests also
/// have user IDs, so identity alone cannot establish eligibility.
#[derive(Clone, Copy, Debug)]
pub struct Participant {
    pub scope: Scope,
    pub identity: Identity,
    pub membership: Membership,
}

impl Participant {
    fn eligible_user(self) -> Result<ActorId, Denial> {
        match (self.identity, self.membership) {
            (Identity::User(user), Membership::TenantMember) => Ok(user),
            _ => Err(Denial::Ineligible),
        }
    }
}

/// Opaque admission, unique across reconnects and guard replacements.
pub struct Session(Arc<Participant>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    PrimaryHost,
    CoHost,
    Attendee,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Promote,
    Demote,
    Kick,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidQuota,
    Ineligible,
    AlreadyActive,
    Inactive,
    Revoked,
    Forbidden,
    PrimaryHostProtected,
    InvalidTransition,
    QuotaReached,
    Capacity,
    StaleEpoch,
    EpochExhausted,
    Closed,
}

pub struct CohostQuotaGuard {
    scope: Scope,
    limit: usize,
    host: Option<ActorId>,
    active: Vec<Arc<Participant>>,
    cohosts: Vec<ActorId>,
    revoked: Vec<Identity>,
    epoch: u64,
}

impl CohostQuotaGuard {
    /// Initialize from the active primary host. The host occupies no quota slot.
    pub fn new(host: Participant, limit: usize) -> Result<(Self, Session), Denial> {
        if host.scope.room == 0 {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_COHOSTS).contains(&limit) {
            return Err(Denial::InvalidQuota);
        }
        let mut guard = Self {
            scope: host.scope,
            limit,
            host: Some(host.eligible_user()?),
            active: Vec::new(),
            cohosts: Vec::new(),
            revoked: Vec::new(),
            epoch: 1,
        };
        guard
            .cohosts
            .try_reserve_exact(limit)
            .map_err(|_| Denial::Capacity)?;
        let session = guard.join(host)?;
        Ok((guard, session))
    }

    fn check_scope(&self, scope: Scope) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        self.host.ok_or(Denial::Closed)?;
        Ok(())
    }

    /// Track an already admitted participant, including guests subject to kick.
    /// A rejoin never restores a previous grant.
    pub fn join(&mut self, participant: Participant) -> Result<Session, Denial> {
        self.check_scope(participant.scope)?;
        if self.revoked.contains(&participant.identity) {
            return Err(Denial::Revoked);
        }
        if self
            .active
            .iter()
            .any(|p| p.identity == participant.identity)
        {
            return Err(Denial::AlreadyActive);
        }
        if self.active.len() >= MAX_PARTICIPANTS {
            return Err(Denial::Capacity);
        }
        self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let session = Session(Arc::new(participant));
        self.active.push(Arc::clone(&session.0));
        Ok(session)
    }

    fn check_session(&self, session: &Session) -> Result<(), Denial> {
        self.check_scope(session.0.scope)?;
        if !self.active.iter().any(|p| Arc::ptr_eq(p, &session.0)) {
            return Err(Denial::Inactive);
        }
        Ok(())
    }

    /// Bind queued commands to this guard and recheck roles at this epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn cohosts(&self, scope: Scope) -> Result<&[ActorId], Denial> {
        self.check_scope(scope)?;
        Ok(&self.cohosts)
    }

    pub fn role(&self, session: &Session, expected_epoch: u64) -> Result<Role, Denial> {
        self.check_session(session)?;
        if self.epoch != expected_epoch {
            return Err(Denial::StaleEpoch);
        }
        Ok(match session.0.identity {
            Identity::User(id) if self.host == Some(id) => Role::PrimaryHost,
            Identity::User(id) if self.cohosts.contains(&id) => Role::CoHost,
            _ => Role::Attendee,
        })
    }

    /// Only the primary host delegates. A co-host can kick ordinary attendees.
    pub fn change(
        &mut self,
        actor: &Session,
        target: &Session,
        expected_epoch: u64,
        action: Action,
    ) -> Result<u64, Denial> {
        let actor_role = self.role(actor, expected_epoch)?;
        let target_role = self.role(target, expected_epoch)?;
        match (actor_role, action, target_role) {
            (_, _, Role::PrimaryHost) => return Err(Denial::PrimaryHostProtected),
            (Role::PrimaryHost, Action::Promote, Role::Attendee) => {
                let user = target.0.eligible_user()?;
                if self.cohosts.len() >= self.limit {
                    return Err(Denial::QuotaReached);
                }
                self.advance()?;
                self.cohosts.push(user);
            }
            (Role::PrimaryHost, Action::Demote, Role::CoHost) => {
                self.advance()?;
                self.remove_grant(target.0.identity);
            }
            (Role::PrimaryHost, Action::Kick, Role::Attendee | Role::CoHost)
            | (Role::CoHost, Action::Kick, Role::Attendee) => {
                return self.revoke(self.scope, target.0.identity);
            }
            (Role::PrimaryHost, _, _) => return Err(Denial::InvalidTransition),
            _ => return Err(Denial::Forbidden),
        }
        Ok(self.epoch)
    }

    /// Apply a committed leave to the original admission, even across role changes.
    pub fn leave(&mut self, session: &Session) -> Result<u64, Denial> {
        self.check_session(session)?;
        self.evict(session.0.identity)
    }

    /// Apply committed authority loss even before admission. This bars rejoining
    /// for the lifetime of the guard. Route participant kicks through `change`.
    pub fn revoke(&mut self, scope: Scope, identity: Identity) -> Result<u64, Denial> {
        self.check_scope(scope)?;
        if self.revoked.contains(&identity) {
            return Ok(self.epoch);
        }
        if self.revoked.len() >= MAX_REVOKED || self.revoked.try_reserve(1).is_err() {
            // Never retain authority if a revocation cannot be remembered.
            self.advance()?;
            self.close();
            return Err(Denial::Capacity);
        }
        self.revoked.push(identity);
        self.evict(identity)
    }

    /// Apply a committed meeting end, never a participant request.
    pub fn meeting_ended(&mut self, scope: Scope) -> Result<u64, Denial> {
        self.check_scope(scope)?;
        self.advance()?;
        self.close();
        Ok(self.epoch)
    }

    fn remove_grant(&mut self, identity: Identity) {
        self.cohosts.retain(|&id| Identity::User(id) != identity);
    }

    fn evict(&mut self, identity: Identity) -> Result<u64, Denial> {
        self.advance()?;
        if self.host.map(Identity::User) == Some(identity) {
            self.close();
        } else {
            self.active.retain(|p| p.identity != identity);
            self.remove_grant(identity);
        }
        Ok(self.epoch)
    }

    fn advance(&mut self) -> Result<(), Denial> {
        let Some(next) = self.epoch.checked_add(1) else {
            self.close();
            return Err(Denial::EpochExhausted);
        };
        self.epoch = next;
        Ok(())
    }

    fn close(&mut self) {
        self.host = None;
        self.active.clear();
        self.cohosts.clear();
        self.revoked.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn member(id: i64) -> Participant {
        Participant {
            scope: Scope {
                tenant: ReferenceId::new(1).unwrap(),
                meeting: MeetingId::new(2).unwrap(),
                room: 3,
            },
            identity: Identity::User(user(id)),
            membership: Membership::TenantMember,
        }
    }

    #[test]
    fn invalid_policy_and_nil_room_cannot_start_a_roster() {
        for limit in [0, MAX_COHOSTS + 1, usize::MAX] {
            assert!(matches!(
                CohostQuotaGuard::new(member(1), limit),
                Err(Denial::InvalidQuota)
            ));
        }
        let mut host = member(1);
        host.scope.room = 0;
        assert!(matches!(
            CohostQuotaGuard::new(host, 1),
            Err(Denial::InvalidScope)
        ));
    }

    #[test]
    fn guests_external_and_anonymous_attendees_cannot_host() -> Result<(), Denial> {
        let (mut guard, host) = CohostQuotaGuard::new(member(1), 1)?;
        let anonymous = Identity::Anonymous(ReferenceId::new(1).unwrap());
        for participant in [
            Participant {
                membership: Membership::GuestAccount,
                ..member(2)
            },
            Participant {
                membership: Membership::External,
                ..member(3)
            },
            Participant {
                membership: Membership::Unverified,
                ..member(4)
            },
            Participant {
                identity: anonymous,
                ..member(1)
            },
        ] {
            assert!(matches!(
                CohostQuotaGuard::new(participant, 1),
                Err(Denial::Ineligible)
            ));
            let guest = guard.join(participant)?;
            assert_eq!(
                guard.change(&host, &guest, 1, Action::Promote),
                Err(Denial::Ineligible)
            );
            assert_eq!(guard.role(&guest, 1)?, Role::Attendee);
        }
        assert!(guard.cohosts(member(1).scope)?.is_empty());
        assert_eq!(guard.role(&host, 1)?, Role::PrimaryHost);
        Ok(())
    }

    #[test]
    fn last_slot_is_exclusive_and_demotion_releases_it() -> Result<(), Denial> {
        let (mut guard, host) = CohostQuotaGuard::new(member(1), 1)?;
        let first = guard.join(member(2))?;
        let second = guard.join(member(3))?;
        assert_eq!(guard.change(&host, &first, 1, Action::Promote), Ok(2));
        assert_eq!(
            guard.change(&host, &second, 1, Action::Promote),
            Err(Denial::StaleEpoch)
        );
        assert_eq!(
            guard.change(&host, &first, 2, Action::Promote),
            Err(Denial::InvalidTransition)
        );
        assert_eq!(
            guard.change(&host, &second, 2, Action::Promote),
            Err(Denial::QuotaReached)
        );
        assert_eq!(guard.cohosts(member(1).scope)?, &[user(2)]);
        assert_eq!(guard.role(&second, 2)?, Role::Attendee);
        guard.change(&host, &first, 2, Action::Demote)?;
        assert_eq!(guard.role(&first, 2), Err(Denial::StaleEpoch));
        assert_eq!(guard.role(&first, 3)?, Role::Attendee);
        assert_eq!(
            guard.change(&host, &first, 3, Action::Demote),
            Err(Denial::InvalidTransition)
        );
        assert_eq!(
            guard.change(&first, &second, 3, Action::Kick),
            Err(Denial::Forbidden)
        );
        guard.change(&host, &second, 3, Action::Promote)?;
        assert_eq!(guard.cohosts(member(1).scope)?, &[user(3)]);
        Ok(())
    }

    #[test]
    fn primary_host_is_immutable_and_only_host_delegates() -> Result<(), Denial> {
        let (mut guard, host) = CohostQuotaGuard::new(member(1), 2)?;
        let deputy = guard.join(member(2))?;
        let attendee = guard.join(member(3))?;
        guard.change(&host, &deputy, 1, Action::Promote)?;
        for action in [Action::Promote, Action::Demote, Action::Kick] {
            for actor in [&host, &deputy, &attendee] {
                assert_eq!(
                    guard.change(actor, &host, 2, action),
                    Err(Denial::PrimaryHostProtected)
                );
            }
            assert_eq!(
                guard.change(&attendee, &deputy, 2, action),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                guard.change(&deputy, &deputy, 2, action),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.change(&deputy, &attendee, 2, Action::Promote),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.role(&host, 2)?, Role::PrimaryHost);
        assert_eq!(guard.role(&deputy, 2)?, Role::CoHost);
        guard.change(&deputy, &attendee, 2, Action::Kick)?;
        assert_eq!(guard.role(&attendee, 3), Err(Denial::Inactive));
        assert!(matches!(guard.join(member(3)), Err(Denial::Revoked)));
        guard.change(&host, &deputy, 3, Action::Kick)?;
        assert_eq!(guard.role(&deputy, 4), Err(Denial::Inactive));
        assert!(guard.cohosts(member(1).scope)?.is_empty());
        Ok(())
    }

    #[test]
    fn cohosts_can_kick_guests_but_cannot_remove_peers() -> Result<(), Denial> {
        let (mut guard, host) = CohostQuotaGuard::new(member(1), 2)?;
        let first = guard.join(member(2))?;
        let second = guard.join(member(3))?;
        let anonymous = Participant {
            identity: Identity::Anonymous(ReferenceId::new(3).unwrap()),
            membership: Membership::External,
            ..member(3)
        };
        let guest = guard.join(anonymous)?;
        guard.change(&host, &first, 1, Action::Promote)?;
        guard.change(&host, &second, 2, Action::Promote)?;
        for action in [Action::Demote, Action::Kick] {
            assert_eq!(
                guard.change(&first, &second, 3, action),
                Err(Denial::Forbidden)
            );
        }
        guard.change(&first, &guest, 3, Action::Kick)?;
        assert!(matches!(guard.join(anonymous), Err(Denial::Revoked)));
        assert_eq!(guard.role(&second, 4)?, Role::CoHost);
        assert_eq!(guard.cohosts(member(1).scope)?, &[user(2), user(3)]);
        Ok(())
    }

    #[test]
    fn leave_releases_slot_and_stale_sessions_cannot_affect_rejoins() -> Result<(), Denial> {
        let (mut guard, host) = CohostQuotaGuard::new(member(1), 1)?;
        let old = guard.join(member(2))?;
        let other = guard.join(member(3))?;
        guard.change(&host, &old, 1, Action::Promote)?;
        assert!(matches!(guard.join(member(2)), Err(Denial::AlreadyActive)));
        guard.leave(&old)?;
        assert!(guard.cohosts(member(1).scope)?.is_empty());
        let current = guard.join(member(2))?;
        assert_eq!(guard.role(&current, 3)?, Role::Attendee);
        guard.change(&host, &current, 3, Action::Promote)?;
        assert_eq!(guard.leave(&old), Err(Denial::Inactive));
        assert_eq!(
            guard.change(&old, &other, 4, Action::Kick),
            Err(Denial::Inactive)
        );
        assert_eq!(
            guard.change(&host, &old, 4, Action::Demote),
            Err(Denial::Inactive)
        );
        assert_eq!(guard.role(&current, 4)?, Role::CoHost);
        Ok(())
    }

    #[test]
    fn revocation_evicts_immediately_and_fences_late_joins() -> Result<(), Denial> {
        let scope = member(1).scope;
        let (mut guard, host) = CohostQuotaGuard::new(member(1), 1)?;
        let deputy = guard.join(member(2))?;
        guard.change(&host, &deputy, 1, Action::Promote)?;
        assert_eq!(guard.revoke(scope, member(2).identity), Ok(3));
        assert_eq!(guard.revoke(scope, member(2).identity), Ok(3));
        assert_eq!(guard.role(&deputy, 3), Err(Denial::Inactive));
        assert!(guard.cohosts(scope)?.is_empty());
        guard.revoke(scope, member(3).identity)?;
        for id in [2, 3] {
            assert!(matches!(guard.join(member(id)), Err(Denial::Revoked)));
        }
        let replacement = guard.join(member(4))?;
        guard.change(&host, &replacement, 4, Action::Promote)?;
        assert_eq!(guard.cohosts(scope)?, &[user(4)]);
        Ok(())
    }

    #[test]
    fn meeting_end_or_loss_of_primary_closes_every_session() -> Result<(), Denial> {
        let scope = member(1).scope;
        for event in 0..3 {
            let (mut guard, host) = CohostQuotaGuard::new(member(1), 1)?;
            let deputy = guard.join(member(2))?;
            guard.change(&host, &deputy, 1, Action::Promote)?;
            let result = match event {
                0 => guard.meeting_ended(scope),
                1 => guard.leave(&host),
                _ => guard.revoke(scope, member(1).identity),
            };
            assert_eq!(result, Ok(3));
            assert!(guard.cohosts.is_empty());
            assert!(guard.active.is_empty());
            assert_eq!(guard.role(&deputy, 3), Err(Denial::Closed));
            assert_eq!(
                guard.change(&host, &deputy, 3, Action::Demote),
                Err(Denial::Closed)
            );
            assert!(matches!(guard.join(member(1)), Err(Denial::Closed)));
        }
        Ok(())
    }

    #[test]
    fn scope_and_admission_must_match_for_commands_reads_and_events() -> Result<(), Denial> {
        let scope = member(1).scope;
        let (mut guard, host) = CohostQuotaGuard::new(member(1), 1)?;
        let target = guard.join(member(2))?;
        for foreign in [
            Scope {
                tenant: ReferenceId::new(2).unwrap(),
                ..scope
            },
            Scope {
                meeting: MeetingId::new(3).unwrap(),
                ..scope
            },
            Scope { room: 4, ..scope },
        ] {
            let owner = Participant {
                scope: foreign,
                ..member(1)
            };
            let (mut other, actor) = CohostQuotaGuard::new(owner, 1)?;
            let participant = Participant {
                scope: foreign,
                ..member(2)
            };
            let peer = other.join(participant)?;
            assert!(matches!(guard.join(participant), Err(Denial::InvalidScope)));
            assert_eq!(guard.cohosts(foreign), Err(Denial::InvalidScope));
            assert_eq!(
                guard.change(&actor, &target, 1, Action::Promote),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                guard.change(&host, &peer, 1, Action::Kick),
                Err(Denial::InvalidScope)
            );
            assert_eq!(guard.leave(&peer), Err(Denial::InvalidScope));
            assert_eq!(
                guard.revoke(foreign, member(1).identity),
                Err(Denial::InvalidScope)
            );
            assert_eq!(guard.meeting_ended(foreign), Err(Denial::InvalidScope));
        }
        let (_, replaced) = CohostQuotaGuard::new(member(1), 1)?;
        assert_eq!(
            guard.change(&replaced, &target, 1, Action::Promote),
            Err(Denial::Inactive)
        );
        assert_eq!(guard.change(&host, &target, 1, Action::Promote), Ok(2));
        Ok(())
    }

    #[test]
    fn hard_limits_bound_active_roster_and_fail_closed_on_lost_revocation() -> Result<(), Denial> {
        let (mut guard, host) = CohostQuotaGuard::new(member(1), MAX_COHOSTS)?;
        for id in 2..=33 {
            let target = guard.join(member(id))?;
            guard.change(&host, &target, guard.epoch(), Action::Promote)?;
        }
        let next = guard.join(member(34))?;
        assert_eq!(
            guard.change(&host, &next, guard.epoch(), Action::Promote),
            Err(Denial::QuotaReached)
        );
        for id in 35..=1024 {
            guard.join(member(id))?;
        }
        assert!(matches!(guard.join(member(1025)), Err(Denial::Capacity)));
        for id in 1025..=5120 {
            guard.revoke(member(1).scope, member(id).identity)?;
        }
        assert_eq!(
            guard.revoke(member(1).scope, member(2).identity),
            Err(Denial::Capacity)
        );
        assert_eq!(guard.role(&host, guard.epoch()), Err(Denial::Closed));
        Ok(())
    }

    #[test]
    fn exhausted_epoch_never_preserves_authority() -> Result<(), Denial> {
        let (mut guard, host) = CohostQuotaGuard::new(member(1), 1)?;
        let target = guard.join(member(2))?;
        guard.epoch = u64::MAX - 1;
        guard.change(&host, &target, guard.epoch(), Action::Promote)?;
        assert_eq!(guard.leave(&target), Err(Denial::EpochExhausted));
        assert_eq!(guard.role(&target, u64::MAX), Err(Denial::Closed));
        assert!(guard.cohosts.is_empty());
        Ok(())
    }
}
