//! Serialize all meetings of one verified tenant through one guard. Use a
//! common monotonic server clock in milliseconds and stable principals across
//! reconnects, including anonymous retries. Never use request IDs as identities.
//! Apply committed bans and evictions in order and restore them before serving
//! after a restart. Reducers still own admission and media authorization.
//!
//! Each room uses the existing waiting-room identity and room limits. The
//! tenant ceilings apply across all its meetings, including rotating rooms.
#![forbid(unsafe_code)]

use crate::host_transfer_guard::{Membership, Role};
use crate::lobby_guest_policy::{Decision, Identity, KNOCK_TTL, MAX_PENDING};
pub use crate::lobby_rate_guard::Scope;
use crate::waiting_room_guard::{GUEST_LIMIT, RATE_WINDOW, ROOM_LIMIT};
use setjoin_contracts::ids::{MeetingId, ReferenceId};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

const MAX_MEETINGS: usize = 256;
const MAX_REVOKED_PER_MEETING: usize = 4096;
/// Live knocks across all open rooms of one tenant.
pub const MAX_TENANT_PENDING: usize = 1_000;
/// Successful knocks per tenant in a rolling RATE_WINDOW.
pub const TENANT_JOIN_LIMIT: usize = 1_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidLimit,
    Forbidden,
    Revoked,
    InvalidTime,
    AlreadyPending,
    QueueFull,
    RateLimited,
    StaleKnock,
    Capacity,
}

/// Fresh, server-verified roster and directory facts for the caller. Guest
/// accounts can have user IDs, so membership is independent of meeting role.
#[derive(Clone, Copy)]
pub struct Moderator {
    pub scope: Scope,
    pub identity: Identity,
    pub membership: Membership,
    pub role: Role,
    pub active: bool,
}

/// Opaque server handle for exactly one knock, even across guard replacements.
#[derive(Clone)]
pub struct KnockId(Arc<Scope>);

pub struct Pending {
    pub id: KnockId,
    pub identity: Identity,
    pub expires_at_ms: i64,
}

pub enum Resolution {
    Admitted(Identity),
    Denied,
}

struct Charge {
    meeting: MeetingId,
    identity: Identity,
    expires_at_ms: i64,
}

struct Room {
    limit: usize,
    pending: Vec<Pending>,
    revoked: Vec<Identity>,
    sealed: bool,
}

impl Room {
    fn check(&self, identity: Identity) -> Result<(), Denial> {
        if self.revoked.contains(&identity) {
            return Err(Denial::Revoked);
        }
        if self.sealed {
            return Err(Denial::Capacity);
        }
        Ok(())
    }

    fn check_target(&self, actor: Moderator, target: Identity) -> Result<(), Denial> {
        self.check(target)?;
        if actor.identity == target {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct WaitingRoomCapGuard {
    tenant: ReferenceId,
    rooms: HashMap<MeetingId, Room>,
    recent: Vec<Charge>,
    last_ms: i64,
}

fn deadline(now_ms: i64, duration: Duration) -> Result<i64, Denial> {
    let millis = i64::try_from(duration.as_millis()).map_err(|_| Denial::InvalidTime)?;
    now_ms.checked_add(millis).ok_or(Denial::InvalidTime)
}

impl WaitingRoomCapGuard {
    pub fn new(tenant: ReferenceId) -> Self {
        Self {
            tenant,
            rooms: HashMap::new(),
            recent: Vec::new(),
            last_ms: 0,
        }
    }

    /// Register a committed meeting once. A knock cannot create a room or
    /// replace its policy, queue or revocation history.
    pub fn open(&mut self, scope: Scope, limit: usize) -> Result<(), Denial> {
        if scope.tenant != self.tenant || self.rooms.contains_key(&scope.meeting) {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_PENDING).contains(&limit) {
            return Err(Denial::InvalidLimit);
        }
        if self.rooms.len() >= MAX_MEETINGS {
            return Err(Denial::Capacity);
        }
        self.rooms.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.rooms.insert(
            scope.meeting,
            Room {
                limit,
                pending: Vec::new(),
                revoked: Vec::new(),
                sealed: false,
            },
        );
        Ok(())
    }

    fn room(&mut self, scope: Scope) -> Result<&mut Room, Denial> {
        if scope.tenant != self.tenant {
            return Err(Denial::InvalidScope);
        }
        self.rooms
            .get_mut(&scope.meeting)
            .ok_or(Denial::InvalidScope)
    }

    // Require a clock usable for both deadlines, even on reads. Otherwise a
    // bad timestamp could drain every queue and pin the tenant clock forever.
    fn deadlines(&self, now_ms: i64) -> Result<(i64, i64), Denial> {
        if now_ms < 0 || now_ms < self.last_ms {
            return Err(Denial::InvalidTime);
        }
        let expires_at_ms = deadline(now_ms, KNOCK_TTL)?;
        let charge_until = deadline(now_ms, RATE_WINDOW)?;
        Ok((expires_at_ms, charge_until))
    }

    fn advance(&mut self, now_ms: i64) {
        if now_ms > self.last_ms {
            self.last_ms = now_ms;
            self.recent.retain(|c| now_ms < c.expires_at_ms);
            for room in self.rooms.values_mut() {
                room.pending.retain(|p| now_ms < p.expires_at_ms);
            }
        }
    }

    /// Charge only successful enqueues. Decisions and revocations never refund
    /// a rolling window, and a duplicate cannot extend its place in the FIFO.
    pub fn knock(
        &mut self,
        scope: Scope,
        identity: Identity,
        now_ms: i64,
    ) -> Result<KnockId, Denial> {
        self.room(scope)?.check(identity)?;
        let (expires_at_ms, charge_until) = self.deadlines(now_ms)?;
        self.advance(now_ms);
        let total = self.rooms.values().flat_map(|r| &r.pending).count();
        let room = self
            .rooms
            .get_mut(&scope.meeting)
            .ok_or(Denial::InvalidScope)?;
        if room.pending.iter().any(|p| p.identity == identity) {
            return Err(Denial::AlreadyPending);
        }
        if room.pending.len() >= room.limit || total >= MAX_TENANT_PENDING {
            return Err(Denial::QueueFull);
        }
        let joins = self.recent.iter().filter(|c| c.meeting == scope.meeting);
        if self.recent.len() >= TENANT_JOIN_LIMIT
            || joins.clone().count() >= ROOM_LIMIT
            || joins.filter(|c| c.identity == identity).count() >= GUEST_LIMIT
        {
            return Err(Denial::RateLimited);
        }
        self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        room.pending.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let id = KnockId(Arc::new(scope));
        self.recent.push(Charge {
            meeting: scope.meeting,
            identity,
            expires_at_ms: charge_until,
        });
        room.pending.push(Pending {
            id: id.clone(),
            identity,
            expires_at_ms,
        });
        Ok(id)
    }

    fn moderate(
        &mut self,
        scope: Scope,
        actor: Moderator,
        now_ms: i64,
    ) -> Result<&mut Room, Denial> {
        if scope.tenant != self.tenant || actor.scope != scope {
            return Err(Denial::InvalidScope);
        }
        if !actor.active
            || !matches!(actor.identity, Identity::User(_))
            || actor.membership != Membership::TenantMember
            || !matches!(actor.role, Role::Host | Role::CoHost)
        {
            return Err(Denial::Forbidden);
        }
        self.deadlines(now_ms)?;
        self.room(scope)?.check(actor.identity)?;
        self.advance(now_ms);
        self.room(scope)
    }

    pub fn pending(
        &mut self,
        scope: Scope,
        actor: Moderator,
        now_ms: i64,
    ) -> Result<&[Pending], Denial> {
        Ok(&self.moderate(scope, actor, now_ms)?.pending)
    }

    /// The handle supplies the target scope independently of the moderator.
    pub fn decide(
        &mut self,
        actor: Moderator,
        id: &KnockId,
        decision: Decision,
        now_ms: i64,
    ) -> Result<Resolution, Denial> {
        let room = self.moderate(*id.0, actor, now_ms)?;
        let target = room
            .pending
            .iter()
            .find(|p| Arc::ptr_eq(&p.id.0, &id.0))
            .ok_or(Denial::StaleKnock)?
            .identity;
        room.check_target(actor, target)?;
        room.pending.retain(|p| !Arc::ptr_eq(&p.id.0, &id.0));
        Ok(match decision {
            Decision::Admit => Resolution::Admitted(target),
            Decision::Deny => Resolution::Denied,
        })
    }

    /// Validate the entire live batch before consuming any of its requests.
    pub fn admit_all(
        &mut self,
        scope: Scope,
        actor: Moderator,
        now_ms: i64,
    ) -> Result<Vec<Identity>, Denial> {
        let room = self.moderate(scope, actor, now_ms)?;
        let mut admitted = Vec::new();
        admitted
            .try_reserve_exact(room.pending.len())
            .map_err(|_| Denial::Capacity)?;
        for p in &room.pending {
            room.check_target(actor, p.identity)?;
            admitted.push(p.identity);
        }
        room.pending.clear();
        Ok(admitted)
    }

    /// Apply a committed ban or eviction, even for an absent participant.
    /// Never displace a fence. Exhaustion closes only the affected meeting.
    pub fn revoke(&mut self, scope: Scope, identity: Identity) -> Result<(), Denial> {
        let room = self.room(scope)?;
        if room.revoked.contains(&identity) {
            return Ok(());
        }
        if room.sealed
            || room.revoked.len() >= MAX_REVOKED_PER_MEETING
            || room.revoked.try_reserve(1).is_err()
        {
            room.sealed = true;
            room.pending.clear();
            return Err(Denial::Capacity);
        }
        room.revoked.push(identity);
        room.pending.retain(|p| p.identity != identity);
        Ok(())
    }

    /// Only after a committed meeting end. Never reuse the meeting ID.
    /// Keep outstanding charges so room churn cannot reset the tenant cap.
    pub fn end_meeting(&mut self, scope: Scope) -> Result<(), Denial> {
        self.room(scope)?;
        self.rooms.remove(&scope.meeting);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::ActorId;

    fn scope(tenant: i64, meeting: i64) -> Scope {
        Scope {
            tenant: ReferenceId::new(tenant).unwrap(),
            meeting: MeetingId::new(meeting).unwrap(),
        }
    }

    fn guest(id: usize) -> Identity {
        Identity::Anonymous(ReferenceId::new(i64::try_from(id).unwrap()).unwrap())
    }

    fn host(scope: Scope) -> Moderator {
        Moderator {
            scope,
            identity: Identity::User(ActorId::new(1).unwrap()),
            membership: Membership::TenantMember,
            role: Role::Host,
            active: true,
        }
    }

    #[test]
    fn scope_precedes_state_and_clock_checks() -> Result<(), Denial> {
        let room = scope(1, 1);
        let other = scope(1, 2);
        let foreign = scope(2, 1);
        let mut guard = WaitingRoomCapGuard::new(room.tenant);
        for limit in [0, MAX_PENDING + 1, usize::MAX] {
            assert_eq!(guard.open(room, limit), Err(Denial::InvalidLimit));
        }
        guard.open(room, 1)?;
        guard.revoke(room, guest(2))?;
        let id = guard.knock(room, guest(1), 0)?;
        for invalid in [other, foreign] {
            assert_eq!(
                guard.knock(invalid, guest(2), -1).err(),
                Some(Denial::InvalidScope)
            );
            assert_eq!(guard.revoke(invalid, guest(1)), Err(Denial::InvalidScope));
            assert_eq!(guard.end_meeting(invalid), Err(Denial::InvalidScope));
        }
        assert_eq!(guard.open(foreign, 1), Err(Denial::InvalidScope));
        assert_eq!(guard.open(room, 2), Err(Denial::InvalidScope));
        guard.open(other, 1)?;
        for actor in [host(other), host(foreign)] {
            assert_eq!(
                guard.decide(actor, &id, Decision::Deny, -1).err(),
                Some(Denial::InvalidScope)
            );
            assert_eq!(
                guard.admit_all(room, actor, 999_999),
                Err(Denial::InvalidScope)
            );
        }
        assert_eq!(guard.admit_all(room, host(room), 0)?, [guest(1)]);
        Ok(())
    }

    #[test]
    fn only_active_member_hosts_and_cohosts_can_moderate() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = WaitingRoomCapGuard::new(room.tenant);
        guard.open(room, 2)?;
        let owner = host(room);
        let cohost = Moderator {
            identity: Identity::User(ActorId::new(2).unwrap()),
            role: Role::CoHost,
            ..owner
        };
        for actor in [owner, cohost] {
            let id = guard.knock(room, guest(1), 0)?;
            guard.knock(room, guest(2), 0)?;
            for invalid in [
                Moderator {
                    active: false,
                    ..actor
                },
                Moderator {
                    membership: Membership::GuestAccount,
                    ..actor
                },
                Moderator {
                    membership: Membership::External,
                    ..actor
                },
                Moderator {
                    membership: Membership::Unverified,
                    ..actor
                },
                Moderator {
                    identity: guest(3),
                    ..actor
                },
                Moderator {
                    role: Role::Member,
                    ..actor
                },
            ] {
                for (target, denial) in [
                    (room, Denial::Forbidden),
                    (scope(1, 2), Denial::Forbidden),
                    (scope(2, 1), Denial::InvalidScope),
                ] {
                    let actor = Moderator {
                        scope: target,
                        ..invalid
                    };
                    assert_eq!(guard.pending(target, actor, 1).err(), Some(denial));
                    assert_eq!(guard.admit_all(target, actor, 1), Err(denial));
                }
                for decision in [Decision::Admit, Decision::Deny] {
                    assert_eq!(
                        guard.decide(invalid, &id, decision, 1).err(),
                        Some(Denial::Forbidden)
                    );
                }
            }
            assert!(matches!(
                guard.decide(actor, &id, Decision::Deny, 0)?,
                Resolution::Denied
            ));
            let another = guard.knock(room, guest(3), 0)?;
            assert!(matches!(
                guard.decide(actor, &another, Decision::Admit, 0)?,
                Resolution::Admitted(identity) if identity == guest(3)
            ));
            assert_eq!(guard.admit_all(room, actor, 0)?, [guest(2)]);
        }
        Ok(())
    }

    #[test]
    fn stale_handles_do_not_cross_guard_replacements() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut old = WaitingRoomCapGuard::new(room.tenant);
        old.open(room, 1)?;
        let stale = old.knock(room, guest(1), 0)?;
        let mut current = WaitingRoomCapGuard::new(room.tenant);
        current.open(room, 1)?;
        current.knock(room, guest(1), 0)?;
        assert_eq!(
            current.decide(host(room), &stale, Decision::Admit, 0).err(),
            Some(Denial::StaleKnock)
        );
        assert_eq!(current.admit_all(room, host(room), 0)?, [guest(1)]);
        Ok(())
    }

    #[test]
    fn self_admission_cannot_partially_drain_a_batch() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = WaitingRoomCapGuard::new(room.tenant);
        guard.open(room, 2)?;
        let actor = host(room);
        guard.knock(room, guest(1), 0)?;
        let own = guard.knock(room, actor.identity, 0)?;
        assert_eq!(
            guard.decide(actor, &own, Decision::Admit, 0).err(),
            Some(Denial::Forbidden)
        );
        assert_eq!(guard.admit_all(room, actor, 0), Err(Denial::Forbidden));
        assert_eq!(guard.pending(room, actor, 0)?.len(), 2);
        Ok(())
    }

    #[test]
    fn expiry_releases_capacity_without_retargeting_old_decisions() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = WaitingRoomCapGuard::new(room.tenant);
        guard.open(room, 2)?;
        let actor = host(room);
        let first = guard.knock(room, guest(1), 0)?;
        guard.knock(room, guest(2), 1)?;
        let expiry = deadline(0, KNOCK_TTL)?;
        assert_eq!(
            guard.knock(room, guest(1), expiry - 1).err(),
            Some(Denial::AlreadyPending)
        );
        assert_eq!(
            guard.knock(room, guest(3), expiry - 1).err(),
            Some(Denial::QueueFull)
        );
        let replacement = guard.knock(room, guest(1), expiry)?;
        assert_eq!(
            guard.decide(actor, &first, Decision::Admit, expiry).err(),
            Some(Denial::StaleKnock)
        );
        assert_eq!(guard.admit_all(room, actor, expiry)?, [guest(2), guest(1)]);
        assert_eq!(
            guard
                .decide(actor, &replacement, Decision::Deny, expiry)
                .err(),
            Some(Denial::StaleKnock)
        );
        Ok(())
    }

    #[test]
    fn bans_and_evictions_fence_queued_absent_and_privileged_users() -> Result<(), Denial> {
        let room = scope(1, 1);
        let other = scope(1, 2);
        let mut guard = WaitingRoomCapGuard::new(room.tenant);
        guard.open(room, 2)?;
        guard.open(other, 1)?;
        let actor = host(room);
        let id = guard.knock(room, guest(1), 0)?;
        guard.knock(room, guest(2), 0)?;
        guard.revoke(room, guest(1))?;
        guard.revoke(room, guest(1))?;
        guard.revoke(room, guest(3))?;
        guard.knock(room, guest(4), 0)?;
        assert_eq!(guard.knock(room, guest(1), 0).err(), Some(Denial::Revoked));
        assert_eq!(
            guard.decide(actor, &id, Decision::Admit, 0).err(),
            Some(Denial::StaleKnock)
        );
        assert_eq!(guard.admit_all(room, actor, 0)?, [guest(2), guest(4)]);
        guard.revoke(room, actor.identity)?;
        assert_eq!(guard.admit_all(room, actor, 0), Err(Denial::Revoked));
        guard.knock(other, guest(1), 1_000_000)?;
        for identity in [guest(1), guest(3), actor.identity] {
            assert_eq!(
                guard.knock(room, identity, 1_000_000).err(),
                Some(Denial::Revoked)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_time_cannot_sweep_or_poison_either_ledger() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = WaitingRoomCapGuard::new(room.tenant);
        guard.open(room, 2)?;
        let actor = host(room);
        let id = guard.knock(room, guest(1), 10)?;
        let missing = scope(1, 2);
        for invalid in [i64::MIN, -1, 9, i64::MAX - 60_000, i64::MAX] {
            assert_eq!(
                guard.pending(missing, host(missing), invalid).err(),
                Some(Denial::InvalidTime)
            );
            assert_eq!(
                guard.knock(room, guest(2), invalid).err(),
                Some(Denial::InvalidTime)
            );
            assert_eq!(
                guard.admit_all(room, actor, invalid),
                Err(Denial::InvalidTime)
            );
            assert_eq!(guard.last_ms, 10);
            assert_eq!(guard.recent.len(), 1);
        }
        assert!(
            matches!(guard.decide(actor, &id, Decision::Admit, 10)?, Resolution::Admitted(i) if i == guest(1))
        );
        Ok(())
    }

    #[test]
    fn rolling_limits_survive_decisions_and_identity_rotation() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = WaitingRoomCapGuard::new(room.tenant);
        guard.open(room, 1)?;
        let actor = host(room);
        for _ in 0..GUEST_LIMIT {
            let id = guard.knock(room, guest(1), 0)?;
            guard.decide(actor, &id, Decision::Deny, 0)?;
        }
        assert_eq!(
            guard.knock(room, guest(1), 1).err(),
            Some(Denial::RateLimited)
        );
        for n in GUEST_LIMIT..ROOM_LIMIT {
            let id = guard.knock(room, guest(n), 1)?;
            guard.decide(actor, &id, Decision::Admit, 1)?;
        }
        let boundary = deadline(0, RATE_WINDOW)?;
        assert_eq!(
            guard.knock(room, guest(999), boundary - 1).err(),
            Some(Denial::RateLimited)
        );
        guard.knock(room, guest(1), boundary)?;
        Ok(())
    }

    #[test]
    fn tenant_caps_span_meetings_without_starving_another_tenant() -> Result<(), Denial> {
        let extra = scope(1, 99);
        let mut guard = WaitingRoomCapGuard::new(extra.tenant);
        guard.open(extra, 1)?;
        for n in 0..MAX_TENANT_PENDING {
            let room = scope(1, i64::try_from(n / MAX_PENDING + 1).unwrap());
            if n % MAX_PENDING == 0 {
                guard.open(room, MAX_PENDING)?;
            }
            guard.knock(room, guest(n + 1), 0)?;
        }
        assert_eq!(
            guard.knock(extra, guest(1), 0).err(),
            Some(Denial::QueueFull)
        );
        guard.end_meeting(scope(1, 1))?;
        assert_eq!(
            guard.knock(extra, guest(1), 0).err(),
            Some(Denial::RateLimited)
        );
        let independent = scope(2, 1);
        let mut second = WaitingRoomCapGuard::new(independent.tenant);
        second.open(independent, 1)?;
        second.knock(independent, guest(1), 0)?;
        guard.knock(extra, guest(1), deadline(0, RATE_WINDOW)?)?;
        Ok(())
    }

    #[test]
    fn exhausted_fences_seal_only_the_affected_room() -> Result<(), Denial> {
        let room = scope(1, 1);
        let other = scope(1, 2);
        let mut guard = WaitingRoomCapGuard::new(room.tenant);
        guard.open(room, 1)?;
        guard.open(other, 1)?;
        let extra = guest(MAX_REVOKED_PER_MEETING + 1);
        guard.knock(room, extra, 0)?;
        for n in 1..=MAX_REVOKED_PER_MEETING {
            guard.revoke(room, guest(n))?;
        }
        guard.revoke(room, guest(1))?;
        assert_eq!(guard.revoke(room, extra), Err(Denial::Capacity));
        assert_eq!(guard.knock(room, guest(1), 0).err(), Some(Denial::Revoked));
        assert_eq!(guard.knock(room, extra, 0).err(), Some(Denial::Capacity));
        assert_eq!(guard.admit_all(room, host(room), 0), Err(Denial::Capacity));
        guard.knock(other, extra, 0)?;
        Ok(())
    }
}
