//! One serialized projection per tenant and meeting, across all rooms. Bind
//! sessions to verified admissions, never to client-supplied identities or roles.
//! Feed committed departures immediately, including on loss of membership.
//! Discard on meeting end or loss of authority. Reducers own durable changes
//! and the caller owns media eviction. This guard performs no I/O.
#![forbid(unsafe_code)]

pub use super::breakout_allocator::MAX_PARTICIPANTS;
pub use super::cohost_quota_guard::MAX_COHOSTS;
use super::rtc_session_policy::{Identity, Role as AdmissionRole};
use std::sync::Arc;

pub const MAX_PRESENTERS: usize = 32;
const MAX_KICKS: usize = 4096;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
}

/// Independent limits on simultaneous active grants. Both must be positive.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_cohosts: usize,
    pub max_presenters: usize,
}

/// Guest accounts have user IDs too. Keep their admission class independent
/// of the mutable meeting role, even after a promotion to presenter.
#[derive(Clone, Copy)]
pub struct Participant {
    pub scope: Scope,
    pub identity: Identity,
    pub admission: AdmissionRole,
}

impl Participant {
    fn validate(self) -> Result<(), Denial> {
        match (self.identity, self.admission) {
            (
                Identity::User(1..),
                AdmissionRole::Host | AdmissionRole::Member | AdmissionRole::GuestAccount,
            )
            | (Identity::Guest(1..), AdmissionRole::PublicGuest) => Ok(()),
            _ => Err(Denial::InvalidParticipant),
        }
    }
}

/// Server-held proof of one admission. A reconnect gets a distinct handle.
pub struct Session(Arc<Participant>);

struct Seat {
    participant: Arc<Participant>,
    role: Role,
}

/// Ordered by privilege for the self-escalation check.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Role {
    Attendee,
    Presenter,
    CoHost,
    Host,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    SetRole(Role),
    Kick,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    InvalidParticipant,
    AlreadyActive,
    Inactive,
    Kicked,
    Forbidden,
    SelfEscalation,
    GuestRestricted,
    NoChange,
    LastHost,
    CoHostLimit,
    PresenterLimit,
    Capacity,
    Closed,
}

pub struct ParticipantRoleCap {
    scope: Scope,
    policy: Policy,
    active: Vec<Seat>,
    kicked: Vec<Identity>,
}

impl ParticipantRoleCap {
    /// Bootstrap only from the meeting's verified active host.
    pub fn new(host: Participant, policy: Policy) -> Result<(Self, Session), Denial> {
        if host.scope.tenant_id <= 0 || host.scope.meeting_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_COHOSTS).contains(&policy.max_cohosts)
            || !(1..=MAX_PRESENTERS).contains(&policy.max_presenters)
        {
            return Err(Denial::InvalidPolicy);
        }
        host.validate()?;
        if host.admission != AdmissionRole::Host {
            return Err(Denial::Forbidden);
        }
        let mut guard = Self {
            scope: host.scope,
            policy,
            active: Vec::new(),
            kicked: Vec::new(),
        };
        let session = guard.register(host, Role::Host)?;
        Ok((guard, session))
    }

    fn check_scope(&self, scope: Scope) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        Ok(())
    }

    fn register(&mut self, participant: Participant, role: Role) -> Result<Session, Denial> {
        if self.active.len() >= MAX_PARTICIPANTS {
            return Err(Denial::Capacity);
        }
        self.active.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let session = Session(Arc::new(participant));
        self.active.push(Seat {
            participant: Arc::clone(&session.0),
            role,
        });
        Ok(session)
    }

    /// Joining never grants or restores a role, even for a returning host.
    pub fn join(&mut self, participant: Participant) -> Result<Session, Denial> {
        self.check_scope(participant.scope)?;
        participant.validate()?;
        if self.active.is_empty() {
            return Err(Denial::Closed);
        }
        if self.kicked.contains(&participant.identity) {
            return Err(Denial::Kicked);
        }
        if self
            .active
            .iter()
            .any(|s| s.participant.identity == participant.identity)
        {
            return Err(Denial::AlreadyActive);
        }
        self.register(participant, Role::Attendee)
    }

    pub fn role(&self, session: &Session) -> Result<Role, Denial> {
        self.check_scope(session.0.scope)?;
        self.active_role(session)
    }

    fn active_role(&self, session: &Session) -> Result<Role, Denial> {
        if self.active.is_empty() {
            return Err(Denial::Closed);
        }
        self.active
            .iter()
            .find(|s| Arc::ptr_eq(&s.participant, &session.0))
            .map(|s| s.role)
            .ok_or(Denial::Inactive)
    }

    fn count(&self, role: Role) -> usize {
        self.active.iter().filter(|s| s.role == role).count()
    }

    /// Only hosts assign roles. Co-hosts may kick ordinary attendees.
    /// Resolve both live roles and enforce the destination cap under one borrow.
    pub fn change(
        &mut self,
        actor: &Session,
        target: &Session,
        action: Action,
    ) -> Result<(), Denial> {
        // A foreign target must fail before even an inactive actor is observed.
        self.check_scope(actor.0.scope)?;
        self.check_scope(target.0.scope)?;
        let authority = self.active_role(actor)?;
        let current = self.active_role(target)?;
        if authority != Role::Host {
            if Arc::ptr_eq(&actor.0, &target.0)
                && matches!(action, Action::SetRole(next) if next > current)
            {
                return Err(Denial::SelfEscalation);
            }
            if (authority, action, current) != (Role::CoHost, Action::Kick, Role::Attendee) {
                return Err(Denial::Forbidden);
            }
        }
        if action == Action::SetRole(current) {
            return Err(Denial::NoChange);
        }
        if current == Role::Host && self.count(Role::Host) <= 1 {
            return Err(Denial::LastHost);
        }
        match action {
            Action::SetRole(next) => {
                if matches!(next, Role::Host | Role::CoHost)
                    && !matches!(
                        target.0.admission,
                        AdmissionRole::Host | AdmissionRole::Member
                    )
                {
                    return Err(Denial::GuestRestricted);
                }
                if next == Role::CoHost && self.count(next) >= self.policy.max_cohosts {
                    return Err(Denial::CoHostLimit);
                }
                if next == Role::Presenter && self.count(next) >= self.policy.max_presenters {
                    return Err(Denial::PresenterLimit);
                }
                let seat = self
                    .active
                    .iter_mut()
                    .find(|s| Arc::ptr_eq(&s.participant, &target.0))
                    .ok_or(Denial::Inactive)?;
                seat.role = next;
            }
            Action::Kick => {
                if self.kicked.len() >= MAX_KICKS {
                    return Err(Denial::Capacity);
                }
                self.kicked.try_reserve(1).map_err(|_| Denial::Capacity)?;
                self.kicked.push(target.0.identity);
                self.active
                    .retain(|s| !Arc::ptr_eq(&s.participant, &target.0));
            }
        }
        Ok(())
    }

    /// A committed disconnect cannot be refused. Losing the final host
    /// retires the entire projection instead of leaving a hostless meeting.
    pub fn depart(&mut self, session: &Session) -> Result<(), Denial> {
        if self.role(session)? == Role::Host && self.count(Role::Host) == 1 {
            self.active.clear();
        } else {
            self.active
                .retain(|s| !Arc::ptr_eq(&s.participant, &session.0));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Kick, SetRole};
    use Role::{Attendee, CoHost, Host, Presenter};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        meeting_id: 11,
    };
    const POLICY: Policy = Policy {
        max_cohosts: 1,
        max_presenters: 1,
    };
    const OWNER: Participant = Participant {
        scope: SCOPE,
        identity: Identity::User(1),
        admission: AdmissionRole::Host,
    };

    fn member(id: i64) -> Participant {
        Participant {
            identity: Identity::User(id),
            admission: AdmissionRole::Member,
            ..OWNER
        }
    }

    #[test]
    fn bootstrap_validates_scope_policy_and_host_proof() {
        for (tenant_id, meeting_id) in [(0, 1), (1, 0), (-1, 1), (1, -1)] {
            let host = Participant {
                scope: Scope {
                    tenant_id,
                    meeting_id,
                },
                ..OWNER
            };
            assert!(matches!(
                ParticipantRoleCap::new(
                    host,
                    Policy {
                        max_cohosts: 0,
                        ..POLICY
                    }
                ),
                Err(Denial::InvalidScope)
            ));
        }
        for (max_cohosts, max_presenters) in [
            (0, 1),
            (1, 0),
            (MAX_COHOSTS + 1, 1),
            (1, MAX_PRESENTERS + 1),
            (usize::MAX, usize::MAX),
        ] {
            assert!(matches!(
                ParticipantRoleCap::new(
                    OWNER,
                    Policy {
                        max_cohosts,
                        max_presenters
                    }
                ),
                Err(Denial::InvalidPolicy)
            ));
        }
        assert!(matches!(
            ParticipantRoleCap::new(member(1), POLICY),
            Err(Denial::Forbidden)
        ));
        for admission in [AdmissionRole::GuestAccount, AdmissionRole::PublicGuest] {
            assert!(ParticipantRoleCap::new(Participant { admission, ..OWNER }, POLICY).is_err());
        }
    }

    #[test]
    fn both_scopes_precede_liveness_and_closed_state() -> Result<(), Denial> {
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                meeting_id: 12,
                ..SCOPE
            },
        ] {
            let (mut guard, host) = ParticipantRoleCap::new(OWNER, POLICY)?;
            let stale = guard.join(member(2))?;
            guard.depart(&stale)?;
            let foreign = Participant { scope, ..OWNER };
            let (_, other) = ParticipantRoleCap::new(foreign, POLICY)?;
            assert!(matches!(guard.join(foreign), Err(Denial::InvalidScope)));
            assert_eq!(
                guard.change(&stale, &other, Kick),
                Err(Denial::InvalidScope)
            );
            assert_eq!(
                guard.change(&other, &stale, Kick),
                Err(Denial::InvalidScope)
            );
            assert_eq!(guard.depart(&other), Err(Denial::InvalidScope));
            assert_eq!(guard.role(&other), Err(Denial::InvalidScope));
            guard.depart(&host)?;
            assert_eq!(guard.change(&host, &other, Kick), Err(Denial::InvalidScope));
        }
        Ok(())
    }

    #[test]
    fn host_floor_counts_only_live_hosts_and_survives_failed_changes() -> Result<(), Denial> {
        let (mut guard, host) = ParticipantRoleCap::new(OWNER, POLICY)?;
        let peer = guard.join(member(2))?;
        guard.change(&host, &peer, SetRole(CoHost))?;
        for action in [SetRole(Attendee), SetRole(Presenter), SetRole(CoHost), Kick] {
            assert_eq!(guard.change(&host, &host, action), Err(Denial::LastHost));
            assert_eq!(guard.role(&host)?, Host);
        }
        assert_eq!(
            guard.change(&host, &host, SetRole(Host)),
            Err(Denial::NoChange)
        );
        guard.change(&host, &peer, SetRole(Host))?;
        guard.change(&host, &host, SetRole(CoHost))?;
        assert_eq!(guard.change(&peer, &peer, Kick), Err(Denial::LastHost));
        guard.change(&peer, &host, SetRole(Host))?;
        guard.change(&peer, &host, Kick)?;
        assert_eq!(guard.role(&host), Err(Denial::Inactive));
        assert!(matches!(guard.join(OWNER), Err(Denial::Kicked)));
        assert_eq!(
            guard.change(&peer, &peer, SetRole(Presenter)),
            Err(Denial::LastHost)
        );
        Ok(())
    }

    #[test]
    fn guest_status_survives_presentation_and_identity_aliases() -> Result<(), Denial> {
        let (mut guard, host) = ParticipantRoleCap::new(OWNER, POLICY)?;
        for participant in [
            Participant {
                admission: AdmissionRole::GuestAccount,
                ..member(2)
            },
            Participant {
                identity: Identity::Guest(1),
                admission: AdmissionRole::PublicGuest,
                ..OWNER
            },
        ] {
            let guest = guard.join(participant)?;
            guard.change(&host, &guest, SetRole(Presenter))?;
            for role in [Host, CoHost] {
                let denied = guard.change(&host, &guest, SetRole(role));
                assert_eq!(denied, Err(Denial::GuestRestricted));
                assert_eq!(format!("{denied:?}"), "Err(GuestRestricted)");
                assert_eq!(guard.role(&guest)?, Presenter);
            }
            guard.change(&host, &guest, SetRole(Attendee))?;
        }
        for participant in [
            member(0),
            member(-1),
            Participant {
                identity: Identity::Guest(2),
                ..member(2)
            },
            Participant {
                admission: AdmissionRole::PublicGuest,
                ..member(3)
            },
        ] {
            assert!(matches!(
                guard.join(participant),
                Err(Denial::InvalidParticipant)
            ));
        }
        assert!(matches!(guard.join(member(2)), Err(Denial::AlreadyActive)));
        Ok(())
    }

    #[test]
    fn quotas_are_independent_and_check_demotions_too() -> Result<(), Denial> {
        let policy = Policy {
            max_presenters: 2,
            ..POLICY
        };
        let (mut guard, host) = ParticipantRoleCap::new(OWNER, policy)?;
        let presenter = guard.join(member(5))?;
        guard.change(&host, &presenter, SetRole(Presenter))?;
        let a = guard.join(member(2))?;
        let b = guard.join(member(3))?;
        let c = guard.join(member(4))?;
        guard.change(&host, &a, SetRole(CoHost))?;
        guard.change(&host, &b, SetRole(Presenter))?;
        assert_eq!(
            guard.change(&host, &b, SetRole(CoHost)),
            Err(Denial::CoHostLimit)
        );
        assert_eq!(
            guard.change(&host, &a, SetRole(Presenter)),
            Err(Denial::PresenterLimit)
        );
        assert_eq!(guard.role(&a)?, CoHost);
        assert_eq!(guard.role(&b)?, Presenter);
        guard.change(&host, &c, SetRole(Host))?;
        assert_eq!(
            guard.change(&host, &c, SetRole(CoHost)),
            Err(Denial::CoHostLimit)
        );
        assert_eq!(guard.role(&c)?, Host);
        guard.change(&host, &a, SetRole(Attendee))?;
        guard.change(&host, &b, SetRole(CoHost))?;
        guard.change(&host, &c, SetRole(Presenter))?;
        guard.change(&host, &b, Kick)?;
        guard.change(&host, &a, SetRole(CoHost))?;
        guard.depart(&c)?;
        guard.change(&host, &a, SetRole(Presenter))?;
        Ok(())
    }

    #[test]
    fn roster_and_kick_capacity_are_local_and_do_not_partially_evict() -> Result<(), Denial> {
        let (mut guard, host) = ParticipantRoleCap::new(OWNER, POLICY)?;
        for id in (2..).take(MAX_KICKS) {
            let target = guard.join(member(id))?;
            guard.change(&host, &target, Kick)?;
        }
        let target = guard.join(member(i64::MAX))?;
        assert_eq!(guard.change(&host, &target, Kick), Err(Denial::Capacity));
        assert_eq!(guard.role(&target)?, Attendee);
        assert!(matches!(guard.join(member(2)), Err(Denial::Kicked)));

        let scope = Scope {
            tenant_id: 8,
            ..SCOPE
        };
        let (mut other, owner) = ParticipantRoleCap::new(Participant { scope, ..OWNER }, POLICY)?;
        let participant = |id| Participant {
            scope,
            ..member(id)
        };
        let first = other.join(participant(2))?;
        for id in (3..).take(MAX_PARTICIPANTS - 2) {
            other.join(participant(id))?;
        }
        assert!(matches!(
            other.join(participant(i64::MAX)),
            Err(Denial::Capacity)
        ));
        other.change(&owner, &first, Kick)?;
        other.join(participant(i64::MAX))?;
        Ok(())
    }

    #[test]
    fn non_hosts_cannot_escalate_or_delegate() -> Result<(), Denial> {
        let (mut guard, host) = ParticipantRoleCap::new(OWNER, POLICY)?;
        let actor = guard.join(member(2))?;
        let peer = guard.join(member(3))?;
        for (current, next) in [(Attendee, Presenter), (Presenter, CoHost), (CoHost, Host)] {
            assert_eq!(
                guard.change(&actor, &actor, SetRole(next)),
                Err(Denial::SelfEscalation)
            );
            assert_eq!(
                guard.change(&actor, &peer, SetRole(next)),
                Err(Denial::Forbidden)
            );
            assert_eq!(guard.change(&actor, &host, Kick), Err(Denial::Forbidden));
            assert_eq!(guard.role(&actor)?, current);
            if current == CoHost {
                guard.change(&actor, &peer, Kick)?;
            } else {
                assert_eq!(guard.change(&actor, &peer, Kick), Err(Denial::Forbidden));
            }
            guard.change(&host, &actor, SetRole(next))?;
        }
        Ok(())
    }

    #[test]
    fn departures_invalidate_handles_and_last_host_disconnect_closes() -> Result<(), Denial> {
        let (mut guard, host) = ParticipantRoleCap::new(OWNER, POLICY)?;
        let peer = guard.join(member(2))?;
        guard.change(&host, &peer, SetRole(Host))?;
        guard.depart(&host)?;
        let replacement = guard.join(OWNER)?;
        assert_eq!(guard.role(&replacement)?, Attendee);
        assert_eq!(guard.change(&host, &peer, Kick), Err(Denial::Inactive));
        assert_eq!(guard.change(&peer, &host, Kick), Err(Denial::Inactive));
        assert_eq!(guard.depart(&host), Err(Denial::Inactive));
        let (_, unrelated) = ParticipantRoleCap::new(OWNER, POLICY)?;
        assert_eq!(guard.change(&unrelated, &peer, Kick), Err(Denial::Inactive));
        assert_eq!(guard.change(&peer, &peer, Kick), Err(Denial::LastHost));
        guard.depart(&peer)?;
        assert_eq!(guard.role(&replacement), Err(Denial::Closed));
        assert!(matches!(guard.join(member(3)), Err(Denial::Closed)));
        Ok(())
    }
}
