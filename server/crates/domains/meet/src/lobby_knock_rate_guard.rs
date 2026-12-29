//! Serialize member knocks and public join requests for all meetings of one
//! tenant through one guard. Use monotonic server milliseconds. After state
//! loss, wait for outstanding reservations and charges to expire before reuse.
//! Reducers own durable queue changes, bans and admission. This guard reserves
//! a pending slot and never grants access to a meeting.
#![forbid(unsafe_code)]

pub use crate::lobby_guest_policy::Identity;
use crate::lobby_guest_policy::{KNOCK_TTL, MAX_PENDING};
pub use crate::lobby_rate_guard::Scope;
use crate::waiting_room_cap_guard::{MAX_TENANT_PENDING, TENANT_JOIN_LIMIT};
use crate::waiting_room_guard::{GUEST_LIMIT, RATE_WINDOW, ROOM_LIMIT};
use setjoin_contracts::ids::{MeetingId, ReferenceId};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Shared by both routes across the tenant in a rolling minute. The gateway's
/// separate IP and slug limit still applies to public requests.
pub const IP_LIMIT: usize = 20;
const MAX_BANS: usize = 4096;
const MAX_NAME_BYTES: usize = 256;

/// Fresh, committed facts for the resolved target. Supply the complete ban list.
#[derive(Clone, Copy)]
pub struct Lobby<'a> {
    pub scope: Scope,
    pub active: bool,
    pub locked: bool,
    pub banned: &'a [Identity],
    pub pending_limit: usize,
}

/// Verified independently of the target and body. Bind anonymous retries to
/// one stable server identity. Use the trusted transport's resolved client IP.
#[derive(Clone, Copy)]
pub struct Actor {
    pub scope: Scope,
    pub identity: Identity,
    pub eligible: bool,
    pub ip: IpAddr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    InvalidName,
    AlreadyPending,
    QueueFull,
    RateLimited,
    Capacity,
}

/// Server-only receipt. A stale completion cannot release a later reservation.
#[must_use]
pub struct KnockId(Arc<Scope>);

struct Pending {
    scope: Arc<Scope>,
    actor: Identity,
    expires_ms: i64,
}

struct Charge {
    meeting: MeetingId,
    actor: Identity,
    ip: IpAddr,
    expires_ms: i64,
}

pub struct LobbyKnockRateGuard {
    tenant: ReferenceId,
    last_seen_ms: i64,
    pending: Vec<Pending>,
    recent: Vec<Charge>,
}

impl LobbyKnockRateGuard {
    pub fn new(tenant: ReferenceId) -> Self {
        Self {
            tenant,
            last_seen_ms: 0,
            pending: Vec::new(),
            recent: Vec::new(),
        }
    }

    /// Charge actor and IP across meetings, plus the meeting and tenant
    /// budgets, only for a new pending request. Keep the receipt until the
    /// reducer confirms that the request is no longer pending.
    /// Denials never update the clock, refresh deadlines or evict live entries.
    pub fn knock(
        &mut self,
        lobby: Lobby<'_>,
        actor: Actor,
        display_name: &str,
        now_ms: i64,
    ) -> Result<KnockId, Denial> {
        let ip = actor.ip.to_canonical();
        if lobby.scope.tenant != self.tenant
            || actor.scope != lobby.scope
            || !actor.eligible
            || ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(Denial::Forbidden);
        }
        if now_ms < 0 || now_ms < self.last_seen_ms {
            return Err(Denial::InvalidTime);
        }
        let pending_until = deadline(now_ms, KNOCK_TTL)?;
        let charge_until = deadline(now_ms, RATE_WINDOW)?;
        if !lobby.active || lobby.locked {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_PENDING).contains(&lobby.pending_limit) || lobby.banned.len() > MAX_BANS {
            return Err(Denial::InvalidPolicy);
        }
        if lobby.banned.contains(&actor.identity) {
            return Err(Denial::Forbidden);
        }
        if display_name.len() > MAX_NAME_BYTES
            || !crate::has_visible_text(display_name)
            || display_name.chars().any(forbidden)
        {
            return Err(Denial::InvalidName);
        }

        let meeting = lobby.scope.meeting;
        let pending = self.pending.iter().filter(|p| now_ms < p.expires_ms);
        let room = pending.clone().filter(|p| p.scope.meeting == meeting);
        if room.clone().any(|p| p.actor == actor.identity) {
            return Err(Denial::AlreadyPending);
        }
        if room.count() >= lobby.pending_limit || pending.count() >= MAX_TENANT_PENDING {
            return Err(Denial::QueueFull);
        }

        // A single bounded log limits memory even when every actor and IP is new.
        let live = self.recent.iter().filter(|c| now_ms < c.expires_ms);
        if live.clone().count() >= TENANT_JOIN_LIMIT
            || live.clone().filter(|c| c.meeting == meeting).count() >= ROOM_LIMIT
            || live.clone().filter(|c| c.actor == actor.identity).count() >= GUEST_LIMIT
            || live.filter(|c| c.ip == ip).count() >= IP_LIMIT
        {
            return Err(Denial::RateLimited);
        }

        // Expirations are ordered. Reserve only if pruning won't free a slot.
        if self.pending.first().is_none_or(|p| now_ms < p.expires_ms) {
            self.pending.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        if self.recent.first().is_none_or(|c| now_ms < c.expires_ms) {
            self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        let id = KnockId(Arc::new(lobby.scope));
        self.pending.retain(|p| now_ms < p.expires_ms);
        self.recent.retain(|c| now_ms < c.expires_ms);
        self.pending.push(Pending {
            scope: Arc::clone(&id.0),
            actor: actor.identity,
            expires_ms: pending_until,
        });
        self.recent.push(Charge {
            meeting,
            actor: actor.identity,
            ip,
            expires_ms: charge_until,
        });
        self.last_seen_ms = now_ms;
        Ok(id)
    }

    /// Release only on confirmed removal or non-creation, including a ban or
    /// meeting end. Keep the slot on an unknown outcome. Never refund a charge.
    pub fn finish(&mut self, scope: Scope, id: &KnockId) -> Result<(), Denial> {
        if scope.tenant != self.tenant || scope != *id.0 {
            return Err(Denial::Forbidden);
        }
        self.pending.retain(|p| !Arc::ptr_eq(&p.scope, &id.0));
        Ok(())
    }
}

fn deadline(now_ms: i64, duration: Duration) -> Result<i64, Denial> {
    let ms = i64::try_from(duration.as_millis()).map_err(|_| Denial::InvalidTime)?;
    now_ms.checked_add(ms).ok_or(Denial::InvalidTime)
}

fn forbidden(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
                | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::ActorId;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn lobby(tenant: i64, meeting: i64) -> Lobby<'static> {
        Lobby {
            scope: Scope {
                tenant: ReferenceId::new(tenant).unwrap(),
                meeting: MeetingId::new(meeting).unwrap(),
            },
            active: true,
            locked: false,
            banned: &[],
            pending_limit: MAX_PENDING,
        }
    }

    fn guest(room: Lobby<'_>, n: usize) -> Actor {
        let id = ReferenceId::new(i64::try_from(n).unwrap()).unwrap();
        Actor {
            scope: room.scope,
            identity: Identity::Anonymous(id),
            eligible: true,
            ip: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::try_from(n).unwrap()).into(),
        }
    }

    #[test]
    fn scope_eligibility_locks_and_bans_precede_queue_and_rate_checks() -> Result<(), Denial> {
        let room = lobby(1, 1);
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        let user = Actor {
            identity: Identity::User(ActorId::new(1).unwrap()),
            ..guest(room, 1)
        };
        let id = guard.knock(room, user, "Member", 1)?;
        let banned = [user.identity, guest(room, 2).identity];
        let blocked = Lobby {
            banned: &banned,
            ..room
        };
        for (target, caller) in [
            (lobby(2, 1), guest(lobby(2, 1), 1)),
            (room, guest(lobby(2, 1), 1)),
            (room, guest(lobby(1, 2), 1)),
            (
                room,
                Actor {
                    eligible: false,
                    ..user
                },
            ),
            (
                Lobby {
                    active: false,
                    ..room
                },
                user,
            ),
            (
                Lobby {
                    locked: true,
                    ..room
                },
                user,
            ),
            (blocked, user),
            (blocked, guest(room, 2)),
        ] {
            assert_eq!(
                guard.knock(target, caller, "Private", 2).err(),
                Some(Denial::Forbidden)
            );
        }
        assert_eq!(guard.last_seen_ms, 1);
        assert_eq!(guard.recent.len(), 1);
        guard.finish(room.scope, &id)?;
        // User and anonymous principals can have the same numeric ID.
        let _id = guard.knock(blocked, guest(room, 1), "Guest", 1)?;
        Ok(())
    }

    #[test]
    fn invalid_time_cannot_probe_bans_expire_entries_or_pin_the_clock() -> Result<(), Denial> {
        let room = lobby(1, 1);
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        let caller = guest(room, 1);
        let _id = guard.knock(room, caller, "Guest", 10)?;
        let banned = [caller.identity];
        let blocked = Lobby {
            banned: &banned,
            ..room
        };
        for now in [i64::MIN, -1, 9, i64::MAX - 60_000, i64::MAX] {
            for target in [
                room,
                blocked,
                Lobby {
                    locked: true,
                    ..room
                },
            ] {
                assert_eq!(
                    guard.knock(target, caller, "Guest", now).err(),
                    Some(Denial::InvalidTime)
                );
            }
        }
        assert_eq!(guard.last_seen_ms, 10);
        assert_eq!(guard.recent.len(), 1);
        assert_eq!(
            guard.knock(room, caller, "Guest", 10).err(),
            Some(Denial::AlreadyPending)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_and_peer_fail_closed_without_charges() {
        let room = lobby(1, 1);
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        let caller = guest(room, 1);
        let oversized = vec![caller.identity; MAX_BANS + 1];
        for target in [
            Lobby {
                pending_limit: 0,
                ..room
            },
            Lobby {
                pending_limit: MAX_PENDING + 1,
                ..room
            },
            Lobby {
                banned: &oversized,
                ..room
            },
        ] {
            assert_eq!(
                guard.knock(target, caller, "Guest", 1).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for ip in [
            IpAddr::V4(Ipv4Addr::BROADCAST),
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().into(),
            Ipv4Addr::new(224, 0, 0, 1).into(),
        ] {
            assert_eq!(
                guard.knock(room, Actor { ip, ..caller }, "Guest", 1).err(),
                Some(Denial::Forbidden)
            );
        }
        assert!(guard.pending.is_empty() && guard.recent.is_empty());
    }

    #[test]
    fn names_are_bounded_single_line_and_denials_carry_no_input() -> Result<(), Denial> {
        let room = lobby(1, 1);
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        let caller = guest(room, 1);
        for name in ["", " \u{3000}", "\u{fe0f}", &"a".repeat(MAX_NAME_BYTES + 1)] {
            assert_eq!(
                guard.knock(room, caller, name, 1).err(),
                Some(Denial::InvalidName)
            );
        }
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{85}',
            '\u{ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let name = format!("Private{ch}Name");
            let denial = guard.knock(room, caller, &name, 1).err();
            assert_eq!(format!("{denial:?}"), "Some(InvalidName)");
        }
        assert!(guard.recent.is_empty());
        let _id = guard.knock(room, caller, &"é".repeat(MAX_NAME_BYTES / 2), 0)?;
        Ok(())
    }

    #[test]
    fn queue_slots_expire_once_and_stale_receipts_cannot_remove_replacements() -> Result<(), Denial>
    {
        let room = Lobby {
            pending_limit: 1,
            ..lobby(1, 1)
        };
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        let caller = guest(room, 1);
        let first = guard.knock(room, caller, "First", 0)?;
        let expiry = deadline(0, KNOCK_TTL)?;
        assert_eq!(
            guard.knock(room, caller, "Rename", expiry - 1).err(),
            Some(Denial::AlreadyPending)
        );
        for other in [lobby(2, 1), lobby(1, 2)] {
            assert_eq!(guard.finish(other.scope, &first), Err(Denial::Forbidden));
        }
        let next = guest(room, 2);
        assert_eq!(
            guard.knock(room, next, "Next", expiry - 1).err(),
            Some(Denial::QueueFull)
        );
        let replacement = guard.knock(room, caller, "Again", expiry)?;
        guard.finish(room.scope, &first)?;
        assert_eq!(
            guard.knock(room, next, "Next", expiry).err(),
            Some(Denial::QueueFull)
        );
        guard.finish(room.scope, &replacement)?;
        let _id = guard.knock(room, next, "Next", expiry)?;
        assert_eq!(guard.recent.len(), 2);
        Ok(())
    }

    #[test]
    fn actor_budget_follows_identity_across_ips_rooms_and_completions() -> Result<(), Denial> {
        let room = lobby(1, 1);
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        let caller = guest(room, 1);
        for n in 0..GUEST_LIMIT {
            let target = lobby(1, i64::try_from(n + 1).unwrap());
            let actor = Actor {
                identity: caller.identity,
                ..guest(target, n + 1)
            };
            let id = guard.knock(target, actor, "Guest", i64::try_from(n).unwrap())?;
            guard.finish(target.scope, &id)?;
        }
        let boundary = deadline(0, RATE_WINDOW)?;
        assert_eq!(
            guard.knock(room, caller, "Rename", boundary - 1).err(),
            Some(Denial::RateLimited)
        );
        let id = guard.knock(room, caller, "Guest", boundary)?;
        guard.finish(room.scope, &id)?;
        assert_eq!(
            guard.knock(room, caller, "Guest", boundary).err(),
            Some(Denial::RateLimited)
        );
        Ok(())
    }

    #[test]
    fn ip_budget_spans_routes_rooms_and_mapped_ipv4_spellings() -> Result<(), Denial> {
        let room = lobby(1, 1);
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        for n in 1..=IP_LIMIT {
            let actor = Actor {
                ip: ip.into(),
                ..guest(room, n)
            };
            let _id = guard.knock(room, actor, "Guest", 0)?;
        }
        let other = lobby(1, 2);
        let member = Actor {
            ip: ip.to_ipv6_mapped().into(),
            identity: Identity::User(ActorId::new(1).unwrap()),
            ..guest(other, 1)
        };
        let boundary = deadline(0, RATE_WINDOW)?;
        assert_eq!(
            guard.knock(other, member, "Member", boundary - 1).err(),
            Some(Denial::RateLimited)
        );
        let _id = guard.knock(other, member, "Member", boundary)?;
        Ok(())
    }

    #[test]
    fn meeting_budget_survives_queue_drain_and_allows_other_rooms() -> Result<(), Denial> {
        let room = lobby(1, 1);
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        for n in 1..=ROOM_LIMIT {
            let id = guard.knock(room, guest(room, n), "Guest", 0)?;
            guard.finish(room.scope, &id)?;
        }
        let other = lobby(1, 2);
        let _id = guard.knock(other, guest(other, 1), "Guest", 0)?;
        let boundary = deadline(0, RATE_WINDOW)?;
        let next = guest(room, ROOM_LIMIT + 1);
        assert_eq!(
            guard.knock(room, next, "Guest", boundary - 1).err(),
            Some(Denial::RateLimited)
        );
        let _id = guard.knock(room, next, "Guest", boundary)?;
        Ok(())
    }

    #[test]
    fn tenant_caps_bound_churn_and_cannot_starve_another_tenant() -> Result<(), Denial> {
        let room = lobby(1, 1);
        let mut guard = LobbyKnockRateGuard::new(room.scope.tenant);
        let first = guard.knock(room, guest(room, 1), "Guest", 0)?;
        for n in 2..=MAX_TENANT_PENDING {
            let target = lobby(1, i64::try_from(n).unwrap());
            let _id = guard.knock(target, guest(target, n), "Guest", 0)?;
        }
        let next = guest(room, MAX_TENANT_PENDING + 1);
        assert_eq!(
            guard.knock(room, next, "Next", 0).err(),
            Some(Denial::QueueFull)
        );
        guard.finish(room.scope, &first)?;
        assert_eq!(
            guard.knock(room, next, "Next", 0).err(),
            Some(Denial::RateLimited)
        );
        let other = lobby(2, 1);
        let mut independent = LobbyKnockRateGuard::new(other.scope.tenant);
        let _id = independent.knock(other, guest(other, 1), "Guest", 0)?;
        let _id = guard.knock(room, next, "Next", deadline(0, RATE_WINDOW)?)?;
        assert_eq!(guard.pending.len(), MAX_TENANT_PENDING);
        assert_eq!(guard.recent.len(), 1);
        Ok(())
    }
}
