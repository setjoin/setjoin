//! Keep one serialized guard per tenant and meeting lobby. Use committed scope,
//! current moderator facts, server monotonic time and stable verified identities.
//! Bind anonymous retries to the original principal, even across request IDs.
//! Only a successful knock should notify the host. Reducers still own durable
//! admission and revocation. Rebuild from authority before serving after restart.
#![forbid(unsafe_code)]

use crate::lobby_guest_policy::{Decision, Identity, KNOCK_TTL, MAX_PENDING};
use setjoin_contracts::ids::{ActorId, MeetingId, ReferenceId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const KNOCK_COOLDOWN: Duration = Duration::from_secs(10);
pub const INITIAL_LOCKOUT: Duration = Duration::from_secs(30);
pub const MAX_LOCKOUT: Duration = Duration::from_secs(15 * 60);
const MAX_COHOSTS: usize = 32;
const MAX_TRACKED: usize = 4096;
const MAX_REVOKED: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant: ReferenceId,
    pub meeting: MeetingId,
}

#[derive(Clone, Copy)]
pub struct Moderation<'a> {
    pub scope: Scope,
    pub actor: ActorId,
    pub host: ActorId,
    pub cohosts: &'a [ActorId],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Closed,
    Revoked,
    InvalidTime,
    Cooldown,
    LockedOut,
    AlreadyPending,
    QueueFull,
    StaleKnock,
    Capacity,
}

/// Server-held handle, unique even across guard replacements.
#[derive(Clone, Debug)]
pub struct KnockId(Arc<()>);

impl PartialEq for KnockId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for KnockId {}

pub struct Pending {
    pub id: KnockId,
    pub identity: Identity,
    pub expires_at: Instant,
    knocked_at: Instant,
    lockout_on_denial: Duration,
}

enum Retry {
    Admitted { knocked_at: Instant },
    Denied { at: Instant, duration: Duration },
}

impl Retry {
    // Remember a denial for one idle lobby TTL after its lockout ends.
    fn retain(&self, now: Instant) -> bool {
        match *self {
            Self::Admitted { knocked_at } => {
                now.saturating_duration_since(knocked_at) < KNOCK_COOLDOWN
            }
            Self::Denied { at, duration } => {
                now.saturating_duration_since(at).saturating_sub(duration) < KNOCK_TTL
            }
        }
    }
}

pub struct LobbyRateGuard {
    scope: Scope,
    pending: Vec<Pending>,
    history: BTreeMap<Identity, Retry>,
    revoked: BTreeSet<Identity>,
    last_time: Option<Instant>,
    closed: bool,
}

impl LobbyRateGuard {
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            pending: Vec::new(),
            history: BTreeMap::new(),
            revoked: BTreeSet::new(),
            last_time: None,
            closed: false,
        }
    }

    fn check_scope(&self, scope: Scope) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::Forbidden);
        }
        if self.closed {
            return Err(Denial::Closed);
        }
        Ok(())
    }

    fn authorize(&self, caller: Moderation<'_>) -> Result<(), Denial> {
        self.check_scope(caller.scope)?;
        if caller.cohosts.len() > MAX_COHOSTS
            || (caller.actor != caller.host && !caller.cohosts.contains(&caller.actor))
            || self.revoked.contains(&Identity::User(caller.actor))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn expire(&mut self, now: Instant) -> Result<(), Denial> {
        if self.last_time.is_some_and(|last| now < last) {
            return Err(Denial::InvalidTime);
        }
        self.last_time = Some(now);
        self.pending.retain(|p| now < p.expires_at);
        Ok(())
    }

    /// Failed retries never refresh a deadline, change FIFO order or add a strike.
    pub fn knock(
        &mut self,
        scope: Scope,
        identity: Identity,
        now: Instant,
    ) -> Result<KnockId, Denial> {
        self.check_scope(scope)?;
        if self.revoked.contains(&identity) {
            return Err(Denial::Revoked);
        }
        self.expire(now)?;
        if let Some(p) = self.pending.iter().find(|p| p.identity == identity) {
            return Err(
                if now.saturating_duration_since(p.knocked_at) < KNOCK_COOLDOWN {
                    Denial::Cooldown
                } else {
                    Denial::AlreadyPending
                },
            );
        }
        let lockout_on_denial = match self.history.get(&identity).filter(|r| r.retain(now)) {
            Some(Retry::Admitted { .. }) => return Err(Denial::Cooldown),
            Some(Retry::Denied { at, duration }) => {
                if now.saturating_duration_since(*at) < *duration {
                    return Err(Denial::LockedOut);
                }
                duration
                    .checked_mul(2)
                    .ok_or(Denial::Capacity)?
                    .min(MAX_LOCKOUT)
            }
            None => INITIAL_LOCKOUT,
        };
        if self.pending.len() >= MAX_PENDING {
            return Err(Denial::QueueFull);
        }
        // Each pending guest reserves a history slot for the host's decision.
        // Prune idle records only under pressure, never displace a live lockout.
        let limit = MAX_TRACKED
            .checked_sub(self.pending.len())
            .ok_or(Denial::Capacity)?;
        if self.history.len() >= limit && !self.history.contains_key(&identity) {
            self.history.retain(|_, retry| retry.retain(now));
            if self.history.len() >= limit {
                return Err(Denial::Capacity);
            }
        }
        let expires_at = now.checked_add(KNOCK_TTL).ok_or(Denial::InvalidTime)?;
        self.pending.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let id = KnockId(Arc::new(()));
        self.history.remove(&identity);
        self.pending.push(Pending {
            id: id.clone(),
            identity,
            expires_at,
            knocked_at: now,
            lockout_on_denial,
        });
        Ok(id)
    }

    pub fn pending(&mut self, caller: Moderation<'_>, now: Instant) -> Result<&[Pending], Denial> {
        self.authorize(caller)?;
        self.expire(now)?;
        Ok(&self.pending)
    }

    /// Resolve once against the live queue. Admission resets the denial streak
    /// while preserving the cooldown measured from the original knock.
    pub fn decide(
        &mut self,
        caller: Moderation<'_>,
        id: &KnockId,
        decision: Decision,
        now: Instant,
    ) -> Result<Identity, Denial> {
        self.authorize(caller)?;
        self.expire(now)?;
        let pending = self
            .pending
            .iter()
            .find(|p| &p.id == id)
            .ok_or(Denial::StaleKnock)?;
        let target = pending.identity;
        if target == Identity::User(caller.actor) {
            return Err(Denial::Forbidden);
        }
        let retry = match decision {
            Decision::Admit => Retry::Admitted {
                knocked_at: pending.knocked_at,
            },
            Decision::Deny => Retry::Denied {
                at: now,
                duration: pending.lockout_on_denial,
            },
        };
        self.history.insert(target, retry);
        self.pending.retain(|p| &p.id != id);
        Ok(target)
    }

    /// Apply committed revocation synchronously, even for an absent actor.
    /// If the fence cannot be recorded, retire the entire lobby.
    pub fn revoke(&mut self, scope: Scope, identity: Identity) -> Result<(), Denial> {
        self.check_scope(scope)?;
        if self.revoked.contains(&identity) {
            return Ok(());
        }
        if self.revoked.len() >= MAX_REVOKED {
            self.end_meeting(scope)?;
            return Err(Denial::Capacity);
        }
        self.revoked.insert(identity);
        self.pending.retain(|p| p.identity != identity);
        self.history.remove(&identity);
        Ok(())
    }

    /// A committed meeting end is terminal and independent of clock progress.
    pub fn end_meeting(&mut self, scope: Scope) -> Result<(), Denial> {
        self.check_scope(scope)?;
        self.closed = true;
        self.pending.clear();
        self.history.clear();
        self.revoked.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(tenant: i64, meeting: i64) -> Scope {
        Scope {
            tenant: ReferenceId::new(tenant).unwrap(),
            meeting: MeetingId::new(meeting).unwrap(),
        }
    }

    fn guest(id: usize) -> Identity {
        Identity::Anonymous(ReferenceId::new(i64::try_from(id).unwrap()).unwrap())
    }

    fn host(scope: Scope) -> Moderation<'static> {
        let actor = ActorId::new(1).unwrap();
        Moderation {
            scope,
            actor,
            host: actor,
            cohosts: &[],
        }
    }

    #[test]
    fn retries_keep_one_fifo_slot_and_the_original_expiry() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = LobbyRateGuard::new(room);
        let now = Instant::now();
        let first = guard.knock(room, guest(1), now)?;
        assert_eq!(guard.knock(room, guest(1), now), Err(Denial::Cooldown));
        let later = now + KNOCK_COOLDOWN;
        for n in 2..=MAX_PENDING {
            guard.knock(room, guest(n), later)?;
        }
        assert_eq!(
            guard.knock(room, guest(1), later),
            Err(Denial::AlreadyPending)
        );
        let expiry = now + KNOCK_TTL;
        let before = expiry - Duration::from_nanos(1);
        assert_eq!(
            guard.knock(room, guest(999), before),
            Err(Denial::QueueFull)
        );
        let queue = guard.pending(host(room), before)?;
        assert_eq!(queue.len(), MAX_PENDING);
        assert_eq!(queue.first().unwrap().id, first);
        assert_eq!(queue.first().unwrap().expires_at, expiry);
        let replacement = guard.knock(room, guest(1), expiry)?;
        assert_ne!(first, replacement);
        assert_eq!(
            guard.decide(host(room), &first, Decision::Admit, expiry),
            Err(Denial::StaleKnock)
        );
        let queue = guard.pending(host(room), expiry)?;
        assert_eq!(queue.first().unwrap().identity, guest(2));
        assert_eq!(queue.last().unwrap().id, replacement);
        Ok(())
    }

    #[test]
    fn only_host_denials_escalate_from_decision_time_and_stop_at_the_cap() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = LobbyRateGuard::new(room);
        let mut now = Instant::now();
        let actor = guest(2);
        for seconds in [30, 60, 120, 240, 480, 900, 900] {
            let id = guard.knock(room, actor, now)?;
            now += Duration::from_secs(20);
            assert_eq!(guard.decide(host(room), &id, Decision::Deny, now)?, actor);
            assert_eq!(
                guard.decide(host(room), &id, Decision::Deny, now),
                Err(Denial::StaleKnock)
            );
            assert_eq!(guard.knock(room, actor, now), Err(Denial::LockedOut));
            now += Duration::from_secs(seconds);
            assert_eq!(
                guard.knock(room, actor, now - Duration::from_nanos(1)),
                Err(Denial::LockedOut)
            );
        }
        let id = guard.knock(room, actor, now)?;
        guard.decide(host(room), &id, Decision::Admit, now)?;
        now += KNOCK_COOLDOWN;
        assert_eq!(
            guard.knock(room, actor, now - Duration::from_nanos(1)),
            Err(Denial::Cooldown)
        );
        let id = guard.knock(room, actor, now)?;
        guard.decide(host(room), &id, Decision::Deny, now)?;
        guard.knock(room, actor, now + INITIAL_LOCKOUT)?;
        Ok(())
    }

    #[test]
    fn tenant_meeting_and_handle_must_all_match() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = LobbyRateGuard::new(room);
        let now = Instant::now();
        let actor = guest(3);
        let id = guard.knock(room, actor, now)?;
        for other in [scope(2, 1), scope(1, 2)] {
            let later = now + KNOCK_TTL;
            assert_eq!(guard.knock(other, actor, later), Err(Denial::Forbidden));
            assert!(matches!(
                guard.pending(host(other), later),
                Err(Denial::Forbidden)
            ));
            assert_eq!(
                guard.decide(host(other), &id, Decision::Admit, later),
                Err(Denial::Forbidden)
            );
            assert_eq!(guard.revoke(other, actor), Err(Denial::Forbidden));
            assert_eq!(guard.end_meeting(other), Err(Denial::Forbidden));
            let mut second = LobbyRateGuard::new(other);
            let separate = second.knock(other, actor, now)?;
            assert_eq!(
                second.decide(host(other), &id, Decision::Admit, now),
                Err(Denial::StaleKnock)
            );
            second.decide(host(other), &separate, Decision::Deny, now)?;
            assert_eq!(second.knock(other, actor, now), Err(Denial::LockedOut));
        }
        let foreign = LobbyRateGuard::new(room).knock(room, actor, now)?;
        assert_eq!(
            guard.decide(host(room), &foreign, Decision::Admit, now),
            Err(Denial::StaleKnock)
        );
        assert_eq!(guard.decide(host(room), &id, Decision::Admit, now)?, actor);
        Ok(())
    }

    #[test]
    fn only_live_moderators_can_resolve_another_identity() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = LobbyRateGuard::new(room);
        let now = Instant::now();
        let user = ActorId::new(2).unwrap();
        let own = guard.knock(room, Identity::User(user), now)?;
        let id = guard.knock(room, guest(2), now)?;
        let member = Moderation {
            actor: user,
            ..host(room)
        };
        let oversized = [user; MAX_COHOSTS + 1];
        for invalid in [
            member,
            Moderation {
                cohosts: &oversized,
                ..member
            },
        ] {
            assert!(matches!(
                guard.pending(invalid, now),
                Err(Denial::Forbidden)
            ));
            assert_eq!(
                guard.decide(invalid, &id, Decision::Deny, now),
                Err(Denial::Forbidden)
            );
        }
        let cohost = Moderation {
            cohosts: &[user],
            ..member
        };
        assert_eq!(
            guard.decide(cohost, &own, Decision::Admit, now),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.decide(cohost, &id, Decision::Deny, now)?, guest(2));
        guard.revoke(room, Identity::User(user))?;
        assert!(matches!(guard.pending(cohost, now), Err(Denial::Forbidden)));
        assert!(guard.pending(host(room), now)?.is_empty());
        Ok(())
    }

    #[test]
    fn revocation_and_end_evict_immediately_and_fence_old_handles() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = LobbyRateGuard::new(room);
        let now = Instant::now();
        let id = guard.knock(room, guest(1), now)?;
        let other = guard.knock(room, guest(2), now)?;
        guard.revoke(room, guest(1))?;
        guard.revoke(room, guest(1))?;
        assert_eq!(guard.pending(host(room), now)?.len(), 1);
        assert_eq!(
            guard.decide(host(room), &id, Decision::Admit, now),
            Err(Denial::StaleKnock)
        );
        guard.decide(host(room), &other, Decision::Deny, now)?;
        guard.revoke(room, guest(2))?;
        assert!(guard.history.is_empty());
        let later = now + KNOCK_TTL + MAX_LOCKOUT;
        for n in 1..=2 {
            assert_eq!(guard.knock(room, guest(n), later), Err(Denial::Revoked));
        }
        let last = guard.knock(room, guest(3), later)?;
        guard.end_meeting(room)?;
        assert!(guard.pending.is_empty() && guard.history.is_empty() && guard.revoked.is_empty());
        assert_eq!(guard.knock(room, guest(4), later), Err(Denial::Closed));
        assert_eq!(
            guard.decide(host(room), &last, Decision::Admit, later),
            Err(Denial::Closed)
        );
        assert!(matches!(
            guard.pending(host(room), later),
            Err(Denial::Closed)
        ));
        Ok(())
    }

    #[test]
    fn rollback_cannot_resurrect_expired_knocks_or_shorten_lockouts() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = LobbyRateGuard::new(room);
        let now = Instant::now();
        let id = guard.knock(room, guest(1), now)?;
        let later = now + KNOCK_TTL;
        assert!(guard.pending(host(room), later)?.is_empty());
        assert_eq!(
            guard.decide(host(room), &id, Decision::Admit, now),
            Err(Denial::InvalidTime)
        );
        assert_eq!(guard.knock(room, guest(1), now), Err(Denial::InvalidTime));
        let id = guard.knock(room, guest(1), later)?;
        assert_eq!(
            guard.decide(host(room), &id, Decision::Deny, now),
            Err(Denial::InvalidTime)
        );
        guard.decide(host(room), &id, Decision::Deny, later)?;
        assert_eq!(guard.knock(room, guest(1), later), Err(Denial::LockedOut));
        Ok(())
    }

    #[test]
    fn full_history_preserves_live_penalties_and_reclaims_idle_slots() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = LobbyRateGuard::new(room);
        let now = Instant::now();
        for n in 1..=MAX_TRACKED {
            let id = guard.knock(room, guest(n), now)?;
            guard.decide(host(room), &id, Decision::Deny, now)?;
        }
        let fresh = guest(MAX_TRACKED + 1);
        assert_eq!(guard.knock(room, fresh, now), Err(Denial::Capacity));
        assert_eq!(guard.knock(room, guest(1), now), Err(Denial::LockedOut));
        let retry = now + INITIAL_LOCKOUT;
        let id = guard.knock(room, guest(1), retry)?;
        assert_eq!(guard.knock(room, fresh, retry), Err(Denial::Capacity));
        guard.decide(host(room), &id, Decision::Deny, retry)?;
        guard.knock(room, fresh, retry + KNOCK_TTL)?;
        assert_eq!(guard.history.len(), 1);
        Ok(())
    }

    #[test]
    fn exhausted_revocation_storage_closes_instead_of_dropping_fences() -> Result<(), Denial> {
        let room = scope(1, 1);
        let mut guard = LobbyRateGuard::new(room);
        let now = Instant::now();
        let extra = guest(MAX_REVOKED + 1);
        guard.knock(room, extra, now)?;
        for n in 1..=MAX_REVOKED {
            guard.revoke(room, guest(n))?;
        }
        guard.revoke(room, guest(1))?;
        assert_eq!(guard.revoke(room, extra), Err(Denial::Capacity));
        assert!(guard.pending.is_empty());
        assert_eq!(guard.knock(room, extra, now), Err(Denial::Closed));
        assert_eq!(guard.knock(room, guest(1), now), Err(Denial::Closed));
        Ok(())
    }
}
