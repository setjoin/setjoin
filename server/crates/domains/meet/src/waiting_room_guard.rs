//! Serialize knocks and moderation through one guard for the meeting lifetime.
//! Use server monotonic time and stable, verified identities across retries.
//! A fresh anonymous request ID cannot identify a previously banned guest by
//! itself. Bind retries to the original principal before calling this guard.
//!
//! Reducers own durable bans and admission. Restore bans before serving a
//! restarted meeting. A queue decision alone never authorizes a media grant.
#![forbid(unsafe_code)]

use crate::lobby_guest_policy::{Decision, Identity, KNOCK_TTL, MAX_PENDING};
use setjoin_contracts::ids::{ActorId, MeetingId};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const KNOCK_COOLDOWN: Duration = Duration::from_secs(10);
pub const RATE_WINDOW: Duration = Duration::from_secs(60);
pub const GUEST_LIMIT: usize = 3;
pub const ROOM_LIMIT: usize = 100;
const MAX_NAME_BYTES: usize = 256;
const MAX_COHOSTS: usize = 32;
const MAX_BANS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Banned,
    InvalidName,
    InvalidTime,
    Cooldown,
    AlreadyPending,
    RateLimited,
    QueueFull,
    StaleKnock,
    Capacity,
}

/// Supply the verified caller and current committed roster together on every
/// operation. Never take moderator IDs or role assertions from a request.
#[derive(Clone, Copy)]
pub struct Moderation<'a> {
    pub meeting: MeetingId,
    pub actor: ActorId,
    pub host: ActorId,
    pub cohosts: &'a [ActorId],
}

impl Moderation<'_> {
    fn includes(self, user: ActorId) -> bool {
        self.host == user || self.cohosts.contains(&user)
    }
}

/// Server-held handle. Even a replacement guard for the same meeting cannot
/// resolve an old handle against a new request from the same guest.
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
    pub display_name: String,
    pub expires_at: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    Admitted(Identity),
    Denied(Identity),
}

struct KnockTime {
    identity: Identity,
    retry_at: Instant,
    expires_at: Instant,
}

pub struct WaitingRoomGuard {
    meeting: MeetingId,
    pending: Vec<Pending>,
    recent: Vec<KnockTime>,
    banned: BTreeSet<Identity>,
    sealed: bool,
    last_time: Option<Instant>,
}

impl WaitingRoomGuard {
    pub fn new(meeting: MeetingId) -> Self {
        Self {
            meeting,
            pending: Vec::new(),
            recent: Vec::new(),
            banned: BTreeSet::new(),
            sealed: false,
            last_time: None,
        }
    }

    fn check(&self, identity: Identity) -> Result<(), Denial> {
        if self.banned.contains(&identity) {
            return Err(Denial::Banned);
        }
        if self.sealed {
            return Err(Denial::Capacity);
        }
        Ok(())
    }

    fn authorize(&self, caller: Moderation<'_>) -> Result<(), Denial> {
        if caller.meeting != self.meeting
            || caller.cohosts.len() > MAX_COHOSTS
            || !caller.includes(caller.actor)
        {
            return Err(Denial::Forbidden);
        }
        self.check(Identity::User(caller.actor))
    }

    /// Can also run during idle periods. Deadlines are exclusive and bans
    /// never expire. Reject a clock regression before touching either list.
    pub fn evict_expired(&mut self, now: Instant) -> Result<(), Denial> {
        if self.last_time.is_some_and(|last| now < last) {
            return Err(Denial::InvalidTime);
        }
        self.last_time = Some(now);
        self.pending.retain(|entry| now < entry.expires_at);
        self.recent.retain(|knock| now < knock.expires_at);
        Ok(())
    }

    /// Only a new queue entry should notify moderators. Count these knocks
    /// over a rolling window even after decisions. Rejected retries cannot
    /// extend deadlines, change names or consume another guest's budget.
    pub fn knock(
        &mut self,
        identity: Identity,
        display_name: &str,
        now: Instant,
    ) -> Result<KnockId, Denial> {
        self.check(identity)?;
        self.evict_expired(now)?;
        let attempts = self.recent.iter().filter(|k| k.identity == identity);
        if attempts.clone().any(|k| now < k.retry_at) {
            return Err(Denial::Cooldown);
        }
        if self.pending.iter().any(|entry| entry.identity == identity) {
            return Err(Denial::AlreadyPending);
        }
        if self.pending.len() >= MAX_PENDING {
            return Err(Denial::QueueFull);
        }
        if self.recent.len() >= ROOM_LIMIT || attempts.count() >= GUEST_LIMIT {
            return Err(Denial::RateLimited);
        }

        let display_name = sanitize(display_name)?;
        let expires_at = now.checked_add(KNOCK_TTL).ok_or(Denial::InvalidTime)?;
        let timing = KnockTime {
            identity,
            retry_at: now.checked_add(KNOCK_COOLDOWN).ok_or(Denial::InvalidTime)?,
            expires_at: now.checked_add(RATE_WINDOW).ok_or(Denial::InvalidTime)?,
        };
        self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.pending.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let id = KnockId(Arc::new(()));
        self.recent.push(timing);
        self.pending.push(Pending {
            id: id.clone(),
            identity,
            display_name,
            expires_at,
        });
        Ok(id)
    }

    pub fn pending(&mut self, caller: Moderation<'_>, now: Instant) -> Result<&[Pending], Denial> {
        self.authorize(caller)?;
        self.evict_expired(now)?;
        Ok(&self.pending)
    }

    /// Consume exactly one live knock. A normal denial allows a later retry.
    pub fn decide(
        &mut self,
        caller: Moderation<'_>,
        id: &KnockId,
        decision: Decision,
        now: Instant,
    ) -> Result<Resolution, Denial> {
        self.authorize(caller)?;
        self.evict_expired(now)?;
        let target = self
            .pending
            .iter()
            .find(|entry| &entry.id == id)
            .ok_or(Denial::StaleKnock)?
            .identity;
        self.check(target)?;
        if target == Identity::User(caller.actor) {
            return Err(Denial::Forbidden);
        }
        self.pending.retain(|entry| &entry.id != id);
        Ok(match decision {
            Decision::Admit => Resolution::Admitted(target),
            Decision::Deny => Resolution::Denied(target),
        })
    }

    /// Ban even if the guest has left the queue. Never evict a prior ban to
    /// make space. If the next ban cannot be recorded, close the guard.
    pub fn ban(&mut self, caller: Moderation<'_>, target: Identity) -> Result<(), Denial> {
        self.authorize(caller)?;
        if matches!(target, Identity::User(user) if caller.includes(user)) {
            return Err(Denial::Forbidden);
        }
        if self.banned.contains(&target) {
            return Ok(());
        }
        if self.banned.len() >= MAX_BANS {
            self.sealed = true;
            return Err(Denial::Capacity);
        }
        self.banned.insert(target);
        self.pending.retain(|entry| entry.identity != target);
        Ok(())
    }
}

fn sanitize(raw: &str) -> Result<String, Denial> {
    if raw.len() > MAX_NAME_BYTES {
        return Err(Denial::InvalidName);
    }
    let mut name = String::new();
    name.try_reserve_exact(raw.len())
        .map_err(|_| Denial::Capacity)?;
    for ch in raw.chars() {
        // Strip Cc, Unicode bidi controls, line/paragraph separators and
        // invisible word breaks while preserving joiners in names and emoji.
        if !(name.is_empty() && ch.is_whitespace())
            && !ch.is_control()
            && !matches!(
                ch,
                '\u{ad}' | '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
            )
        {
            name.push(ch);
        }
    }
    name.truncate(name.trim_end().len());
    if name
        .chars()
        .all(|ch| ch.is_whitespace() || matches!(ch, '\u{200c}' | '\u{200d}'))
    {
        return Err(Denial::InvalidName);
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::ReferenceId;

    fn user(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn guest(id: i64) -> Identity {
        Identity::Anonymous(ReferenceId::new(id).unwrap())
    }

    fn room() -> WaitingRoomGuard {
        WaitingRoomGuard::new(MeetingId::new(1).unwrap())
    }

    fn caller(actor: i64, cohosts: &[ActorId]) -> Moderation<'_> {
        Moderation {
            meeting: MeetingId::new(1).unwrap(),
            actor: user(actor),
            host: user(1),
            cohosts,
        }
    }

    #[test]
    fn only_current_room_moderators_can_view_decide_or_ban() -> Result<(), Denial> {
        let mut guard = room();
        let now = Instant::now();
        let target = Identity::User(user(3));
        let first = guard.knock(target, "Guest", now)?;
        let second = guard.knock(guest(3), "Guest", now)?;
        let cohosts = [user(2)];
        let host = caller(1, &cohosts);
        let cohost = caller(2, &cohosts);
        let foreign = Moderation {
            meeting: MeetingId::new(2).unwrap(),
            ..host
        };
        let oversized = [user(2); MAX_COHOSTS + 1];
        for invalid in [
            caller(3, &cohosts),
            caller(2, &[]),
            foreign,
            caller(2, &oversized),
        ] {
            assert!(matches!(
                guard.pending(invalid, now),
                Err(Denial::Forbidden)
            ));
            assert_eq!(guard.ban(invalid, target), Err(Denial::Forbidden));
            for action in [Decision::Admit, Decision::Deny] {
                assert_eq!(
                    guard.decide(invalid, &first, action, now),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!(
            guard.ban(cohost, Identity::User(host.actor)),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.pending(cohost, now)?.len(), 2);
        assert_eq!(
            guard.decide(cohost, &second, Decision::Admit, now)?,
            Resolution::Admitted(guest(3))
        );
        assert_eq!(
            guard.decide(host, &first, Decision::Deny, now)?,
            Resolution::Denied(target)
        );
        assert_eq!(
            guard.decide(host, &second, Decision::Deny, now),
            Err(Denial::StaleKnock)
        );
        assert!(guard.pending(host, now)?.is_empty());
        Ok(())
    }

    #[test]
    fn decisions_cannot_cross_guards_or_approve_the_caller() -> Result<(), Denial> {
        let mut guard = room();
        let now = Instant::now();
        let host = caller(1, &[]);
        let target = Identity::User(user(2));
        let old = room().knock(target, "Same", now)?;
        let live = guard.knock(target, "Same", now)?;
        assert_eq!(
            guard.decide(host, &old, Decision::Admit, now),
            Err(Denial::StaleKnock)
        );
        assert_eq!(
            guard.decide(caller(2, &[user(2)]), &live, Decision::Admit, now),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.decide(host, &live, Decision::Admit, now)?,
            Resolution::Admitted(target)
        );
        Ok(())
    }

    #[test]
    fn cooldown_and_rolling_budget_survive_decisions_and_name_changes() -> Result<(), Denial> {
        let mut guard = room();
        let start = Instant::now();
        let host = caller(1, &[]);
        let target = guest(1);
        let mut now = start;
        for _ in 0..GUEST_LIMIT {
            let request = guard.knock(target, "A", now)?;
            guard.decide(host, &request, Decision::Deny, now)?;
            now += KNOCK_COOLDOWN;
            assert_eq!(
                guard.knock(target, "B", now - Duration::from_nanos(1)),
                Err(Denial::Cooldown)
            );
        }
        assert_eq!(guard.knock(target, "B", now), Err(Denial::RateLimited));
        guard.knock(guest(2), "A", now)?;
        let boundary = start + RATE_WINDOW;
        assert_eq!(
            guard.knock(target, "B", boundary - Duration::from_nanos(1)),
            Err(Denial::RateLimited)
        );
        let request = guard.knock(target, "B", boundary)?;
        guard.decide(host, &request, Decision::Deny, boundary)?;
        assert_eq!(guard.knock(target, "B", boundary), Err(Denial::Cooldown));
        Ok(())
    }

    #[test]
    fn rotating_identities_cannot_bypass_the_room_budget() -> Result<(), Denial> {
        let mut guard = room();
        let now = Instant::now();
        let host = caller(1, &[]);
        for n in 1..=ROOM_LIMIT {
            let id = guard.knock(guest(i64::try_from(n).unwrap()), "Guest", now)?;
            guard.decide(host, &id, Decision::Deny, now)?;
        }
        assert!(guard.pending(host, now)?.is_empty());
        let fresh = guest(999);
        assert_eq!(guard.knock(fresh, "Guest", now), Err(Denial::RateLimited));
        guard.knock(fresh, "Guest", now + RATE_WINDOW)?;
        Ok(())
    }

    #[test]
    fn retries_preserve_fifo_name_and_ttl_and_expiry_frees_space() -> Result<(), Denial> {
        let mut guard = room();
        let now = Instant::now();
        let host = caller(1, &[]);
        let first = guard.knock(guest(1), "First", now)?;
        for n in 2..=MAX_PENDING {
            guard.knock(guest(i64::try_from(n).unwrap()), "Later", now + RATE_WINDOW)?;
        }
        let deadline = now + KNOCK_TTL;
        let before = deadline - Duration::from_nanos(1);
        assert_eq!(
            guard.knock(guest(1), "Changed", before),
            Err(Denial::AlreadyPending)
        );
        assert_eq!(
            guard.knock(guest(999), "Extra", before),
            Err(Denial::QueueFull)
        );
        let head = guard.pending(host, before)?.first().unwrap();
        assert_eq!(head.id, first);
        assert_eq!(head.display_name, "First");
        assert_eq!(head.expires_at, deadline);
        assert_eq!(
            guard.decide(host, &first, Decision::Admit, deadline),
            Err(Denial::StaleKnock)
        );
        let replacement = guard.knock(guest(1), "New", deadline)?;
        assert_ne!(replacement, first);
        assert_eq!(
            guard.decide(host, &first, Decision::Deny, deadline),
            Err(Denial::StaleKnock)
        );
        let queue = guard.pending(host, deadline)?;
        assert_eq!(queue.len(), MAX_PENDING);
        assert_eq!(queue.first().unwrap().identity, guest(2));
        assert_eq!(queue.last().unwrap().id, replacement);
        assert_eq!(
            guard.decide(host, &replacement, Decision::Admit, before),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            guard.knock(guest(999), "Extra", before),
            Err(Denial::InvalidTime)
        );
        assert_eq!(guard.pending(host, deadline + RATE_WINDOW)?.len(), 1);
        guard.evict_expired(deadline + KNOCK_TTL)?;
        assert!(guard.pending.is_empty());
        assert!(guard.recent.is_empty());
        Ok(())
    }

    #[test]
    fn bans_remove_pending_and_precede_all_retry_checks() -> Result<(), Denial> {
        let mut guard = room();
        let now = Instant::now();
        let cohosts = [user(2)];
        let cohost = caller(2, &cohosts);
        let host = caller(1, &cohosts);
        let id = guard.knock(guest(3), "Guest", now)?;
        guard.ban(cohost, guest(3))?;
        guard.ban(host, guest(3))?;
        assert_eq!(guard.knock(guest(3), "", now), Err(Denial::Banned));
        assert_eq!(
            guard.decide(host, &id, Decision::Admit, now),
            Err(Denial::StaleKnock)
        );
        guard.knock(Identity::User(user(3)), "Guest", now)?;
        guard.ban(host, Identity::User(user(4)))?;
        let later = now + KNOCK_TTL;
        guard.evict_expired(later)?;
        assert_eq!(guard.knock(guest(3), "Renamed", later), Err(Denial::Banned));
        assert_eq!(
            guard.knock(Identity::User(user(4)), "Other", later),
            Err(Denial::Banned)
        );
        assert!(matches!(
            guard.pending(caller(4, &[user(4)]), later),
            Err(Denial::Banned)
        ));
        Ok(())
    }

    #[test]
    fn exhausted_ban_storage_seals_the_queue_without_forgetting_bans() -> Result<(), Denial> {
        let mut guard = room();
        let host = caller(1, &[]);
        let now = Instant::now();
        let pending = guard.knock(Identity::User(user(3)), "Guest", now)?;
        for n in 1..=MAX_BANS {
            guard.ban(host, guest(i64::try_from(n).unwrap()))?;
        }
        guard.ban(host, guest(1))?;
        assert_eq!(guard.ban(host, guest(i64::MAX)), Err(Denial::Capacity));
        assert_eq!(guard.banned.len(), MAX_BANS);
        assert_eq!(guard.knock(guest(1), "Old", now), Err(Denial::Banned));
        assert_eq!(
            guard.knock(guest(i64::MAX), "New", now),
            Err(Denial::Capacity)
        );
        assert_eq!(
            guard.decide(host, &pending, Decision::Admit, now),
            Err(Denial::Capacity)
        );
        Ok(())
    }

    #[test]
    fn names_are_bounded_single_line_and_preserve_scripts() -> Result<(), Denial> {
        let mut guard = room();
        let now = Instant::now();
        let host = caller(1, &[]);
        let controls: String = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').collect();
        let bidi = "\u{061c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}";
        for invalid in [
            "",
            "  ",
            &controls,
            bidi,
            "\u{200b}\u{200d} \u{200c}",
            &"a".repeat(MAX_NAME_BYTES + 1),
        ] {
            assert_eq!(
                guard.knock(guest(1), invalid, now),
                Err(Denial::InvalidName)
            );
        }
        let name = format!(" 你好{controls}سلام{bidi}\u{2028}\u{2029}👩\u{200d}💻 ");
        guard.knock(guest(1), &name, now)?;
        let max = "é".repeat(MAX_NAME_BYTES / 2);
        guard.knock(guest(2), &max, now)?;
        let queue = guard.pending(host, now)?;
        assert_eq!(queue.first().unwrap().display_name, "你好سلام👩\u{200d}💻");
        assert_eq!(queue.last().unwrap().display_name, max);
        Ok(())
    }
}
