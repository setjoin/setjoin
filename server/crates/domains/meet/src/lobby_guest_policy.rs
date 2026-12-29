//! In-memory admission policy for one shared set of meetings. Supply only
//! committed meeting facts, verified principals and server monotonic time.
//! Reducers still own entitlement, guest lifecycle and durable media fences.
//! A policy admission alone never authorizes minting a LiveKit token.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, MeetingId, ReferenceId};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const MAX_PENDING: usize = 100;
pub const KNOCK_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_MEETINGS: usize = 256;
const MAX_PARTICIPANTS: usize = 1024;
const MAX_DOMAINS: usize = 64;
const MAX_COHOSTS: usize = 32;
const MAX_BREAKOUTS: usize = 20;
const MAX_REVOKED: usize = 4096;

/// Authenticated guest accounts also use User. Anonymous identities are
/// bound to the server-issued guest request, never a display name or email.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Identity {
    User(ActorId),
    Anonymous(ReferenceId),
}

impl Identity {
    fn media_identity(self) -> String {
        match self {
            Self::User(id) => format!("u:{}", id.get()),
            Self::Anonymous(id) => format!("g:{}", id.get()),
        }
    }
}

/// The domain must come from the authenticated tenant directory. Use None
/// for accounts without verified tenant membership, including external guests.
pub enum Applicant<'a> {
    Authenticated {
        user: ActorId,
        verified_tenant_domain: Option<&'a str>,
    },
    Anonymous(ReferenceId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    InvalidDomain,
    UnknownMeeting,
    Forbidden,
    Locked,
    Revoked,
    QueueFull,
    Capacity,
    InvalidTime,
    StaleKnock,
    EvictionFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Knock {
    pub id: u64,
    pub identity: Identity,
    pub expires_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Admitted,
    Waiting(Knock),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Admit,
    Deny,
}

fn domain(value: &str) -> Result<String, Error> {
    if value.len() > 253
        || !value.contains('.')
        || !value.bytes().any(|b| b.is_ascii_alphabetic())
        || !value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::InvalidDomain);
    }
    Ok(value.to_ascii_lowercase())
}

pub struct MeetingPolicy {
    moderators: BTreeSet<ActorId>,
    domains: BTreeSet<String>,
    locked: bool,
    rooms: Vec<String>,
}

impl MeetingPolicy {
    /// Supply the parent and every breakout covered by the meeting snapshot.
    pub fn new(
        host: ActorId,
        cohosts: &[ActorId],
        allowed_domains: &[&str],
        locked: bool,
        parent: &str,
        breakouts: &[&str],
    ) -> Result<Self, Error> {
        if cohosts.len() > MAX_COHOSTS
            || allowed_domains.len() > MAX_DOMAINS
            || breakouts.len() > MAX_BREAKOUTS
        {
            return Err(Error::InvalidPolicy);
        }
        let rooms = std::iter::once(parent)
            .chain(breakouts.iter().copied())
            .map(|room| {
                if room.len() != 36 {
                    return Err(Error::InvalidPolicy);
                }
                parse_nonzero_uuid(room).ok_or(Error::InvalidPolicy)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            moderators: std::iter::once(host)
                .chain(cohosts.iter().copied())
                .collect(),
            domains: allowed_domains
                .iter()
                .map(|d| domain(d))
                .collect::<Result<_, _>>()?,
            locked,
            rooms,
        })
    }
}

struct Meeting {
    policy: MeetingPolicy,
    pending: Vec<Knock>,
    admitted: BTreeSet<Identity>,
    last_time: Option<Instant>,
}

impl Meeting {
    fn admit(&mut self, identity: Identity) -> Result<(), Error> {
        if self.admitted.len() >= MAX_PARTICIPANTS {
            return Err(Error::Capacity);
        }
        self.admitted.insert(identity);
        self.pending.retain(|k| k.identity != identity);
        Ok(())
    }

    fn expire(&mut self, now: Instant) -> Result<(), Error> {
        if self.last_time.is_some_and(|previous| now < previous) {
            return Err(Error::InvalidTime);
        }
        self.last_time = Some(now);
        self.pending.retain(|k| now < k.expires_at);
        Ok(())
    }
}

/// Share one instance across rooms. Never discard a revocation to make space.
#[derive(Default)]
pub struct Lobby {
    meetings: BTreeMap<MeetingId, Meeting>,
    revoked: BTreeSet<Identity>,
    sealed: bool,
}

impl Lobby {
    /// Apply current committed facts in order, including role changes and
    /// breakout rotation. Never transfer admissions to a different parent.
    pub fn apply_policy(&mut self, id: MeetingId, policy: MeetingPolicy) -> Result<(), Error> {
        if let Some(meeting) = self.meetings.get_mut(&id) {
            if meeting.policy.rooms.first() != policy.rooms.first() {
                return Err(Error::InvalidPolicy);
            }
            meeting.policy = policy;
            return Ok(());
        }
        if self.meetings.len() >= MAX_MEETINGS {
            return Err(Error::Capacity);
        }
        self.meetings.insert(
            id,
            Meeting {
                policy,
                pending: Vec::new(),
                admitted: BTreeSet::new(),
                last_time: None,
            },
        );
        Ok(())
    }

    /// Release state after committed meeting end and room teardown.
    pub fn forget_ended(&mut self, id: MeetingId) {
        self.meetings.remove(&id);
    }

    fn check(&self, identity: Identity) -> Result<(), Error> {
        if self.sealed {
            return Err(Error::Capacity);
        }
        if self.revoked.contains(&identity) {
            return Err(Error::Revoked);
        }
        Ok(())
    }

    fn moderated(&mut self, id: MeetingId, actor: ActorId) -> Result<&mut Meeting, Error> {
        self.check(Identity::User(actor))?;
        self.meetings
            .get_mut(&id)
            .filter(|meeting| meeting.policy.moderators.contains(&actor))
            .ok_or(Error::Forbidden)
    }

    /// Locking preserves existing admissions. Pending knocks keep their
    /// original deadline and cannot be admitted until the room reopens.
    pub fn set_locked(&mut self, id: MeetingId, actor: ActorId, locked: bool) -> Result<(), Error> {
        self.moderated(id, actor)?.policy.locked = locked;
        Ok(())
    }

    pub fn request(
        &mut self,
        id: MeetingId,
        applicant: Applicant<'_>,
        now: Instant,
    ) -> Result<Admission, Error> {
        // A delayed decision must not resolve to another applicant after a lobby rebuild.
        static LAST_KNOCK: AtomicU64 = AtomicU64::new(0);
        self.request_with_counter(id, applicant, now, &LAST_KNOCK)
    }

    fn request_with_counter(
        &mut self,
        id: MeetingId,
        applicant: Applicant<'_>,
        now: Instant,
        last_knock: &AtomicU64,
    ) -> Result<Admission, Error> {
        let (identity, verified) = match applicant {
            Applicant::Authenticated {
                user,
                verified_tenant_domain,
            } => (Identity::User(user), verified_tenant_domain),
            Applicant::Anonymous(request) => (Identity::Anonymous(request), None),
        };
        self.check(identity)?;
        let meeting = self.meetings.get_mut(&id).ok_or(Error::UnknownMeeting)?;
        meeting.expire(now)?;
        if meeting.admitted.contains(&identity) {
            return Ok(Admission::Admitted);
        }
        let moderator =
            matches!(identity, Identity::User(user) if meeting.policy.moderators.contains(&user));
        if meeting.policy.locked && !moderator {
            return Err(Error::Locked);
        }
        if moderator
            || verified
                .map(domain)
                .transpose()?
                .is_some_and(|d| meeting.policy.domains.contains(&d))
        {
            meeting.admit(identity)?;
            return Ok(Admission::Admitted);
        }
        if let Some(knock) = meeting.pending.iter().find(|k| k.identity == identity) {
            return Ok(Admission::Waiting(*knock));
        }
        if meeting.pending.len() >= MAX_PENDING {
            return Err(Error::QueueFull);
        }
        let expires_at = now.checked_add(KNOCK_TTL).ok_or(Error::InvalidTime)?;
        let previous = last_knock
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Capacity)?;
        let knock = Knock {
            id: previous + 1,
            identity,
            expires_at,
        };
        meeting.pending.push(knock);
        Ok(Admission::Waiting(knock))
    }

    pub fn pending(
        &mut self,
        id: MeetingId,
        actor: ActorId,
        now: Instant,
    ) -> Result<&[Knock], Error> {
        let meeting = self.moderated(id, actor)?;
        meeting.expire(now)?;
        Ok(&meeting.pending)
    }

    /// Resolve the target exclusively from this meeting's live knock.
    pub fn decide(
        &mut self,
        id: MeetingId,
        actor: ActorId,
        knock_id: u64,
        decision: Decision,
        now: Instant,
    ) -> Result<(), Error> {
        let meeting = self.moderated(id, actor)?;
        meeting.expire(now)?;
        let target = meeting
            .pending
            .iter()
            .find(|k| k.id == knock_id)
            .ok_or(Error::StaleKnock)?
            .identity;
        if target == Identity::User(actor) {
            return Err(Error::Forbidden);
        }
        match decision {
            Decision::Admit if meeting.policy.locked => return Err(Error::Locked),
            Decision::Admit => meeting.admit(target)?,
            Decision::Deny => meeting.pending.retain(|k| k.id != knock_id),
        }
        Ok(())
    }

    pub fn is_admitted(&self, id: MeetingId, identity: Identity) -> bool {
        self.check(identity).is_ok()
            && self
                .meetings
                .get(&id)
                .is_some_and(|m| m.admitted.contains(&identity))
    }

    /// Apply a committed lifecycle revocation synchronously, before I/O.
    /// Await the returned future immediately outside the lobby lock, passing
    /// an async closure calling LiveKit::remove_participant(room, identity).
    /// Durable eviction intents remain responsible for stale tokens and retries.
    pub fn revoke(
        &mut self,
        identity: Identity,
        mut remove: impl AsyncFnMut(&str, &str) -> Result<(), ()>,
    ) -> impl Future<Output = Result<(), Error>> {
        if self.revoked.len() >= MAX_REVOKED && !self.revoked.contains(&identity) {
            self.sealed = true;
        } else {
            self.revoked.insert(identity);
        }
        let mut rooms = BTreeSet::new();
        for meeting in self.meetings.values_mut() {
            meeting.pending.retain(|k| k.identity != identity);
            if meeting.admitted.remove(&identity) {
                rooms.extend(meeting.policy.rooms.iter().cloned());
            }
        }
        let sealed = self.sealed;
        async move {
            let media_identity = identity.media_identity();
            let mut result = if sealed { Err(Error::Capacity) } else { Ok(()) };
            for room in rooms {
                if remove(&room, &media_identity).await.is_err() {
                    result = Err(Error::EvictionFailed);
                }
            }
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    const MAIN: &str = "00000000-0000-4000-8000-000000000001";
    const CHILD: &str = "00000000-0000-4000-8000-000000000002";
    const OTHER: &str = "00000000-0000-4000-8000-000000000003";

    fn user(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn meeting(id: i64) -> MeetingId {
        MeetingId::new(id).unwrap()
    }

    fn member(id: i64, domain: Option<&str>) -> Applicant<'_> {
        Applicant::Authenticated {
            user: user(id),
            verified_tenant_domain: domain,
        }
    }

    fn lobby() -> Lobby {
        let mut lobby = Lobby::default();
        let first =
            MeetingPolicy::new(user(1), &[user(2)], &["Example.ORG"], false, MAIN, &[CHILD])
                .unwrap();
        let second = MeetingPolicy::new(user(3), &[], &[], false, OTHER, &[]).unwrap();
        lobby.apply_policy(meeting(1), first).unwrap();
        lobby.apply_policy(meeting(2), second).unwrap();
        lobby
    }

    fn knock(lobby: &mut Lobby, room: i64, who: i64, now: Instant) -> Knock {
        let Admission::Waiting(knock) = lobby
            .request(meeting(room), member(who, None), now)
            .unwrap()
        else {
            panic!("expected waiting room");
        };
        knock
    }

    fn ready<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        let Poll::Ready(output) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("test removal must complete synchronously");
        };
        output
    }

    #[test]
    fn only_exact_verified_tenant_domains_bypass() {
        let mut lobby = lobby();
        let now = Instant::now();
        let id = meeting(1);
        assert_eq!(
            lobby.request(id, member(4, Some("EXAMPLE.org")), now),
            Ok(Admission::Admitted)
        );
        for domain in [
            None,
            Some("sub.example.org"),
            Some("example.org.invalid"),
            Some("otherexample.org"),
        ] {
            assert!(matches!(
                lobby.request(id, member(5, domain), now),
                Ok(Admission::Waiting(_))
            ));
        }
        let guest = Applicant::Anonymous(ReferenceId::new(1).unwrap());
        assert!(matches!(
            lobby.request(id, guest, now),
            Ok(Admission::Waiting(_))
        ));
        assert!(matches!(
            lobby.request(meeting(2), member(4, Some("example.org")), now),
            Ok(Admission::Waiting(_))
        ));
    }

    #[test]
    fn malformed_or_oversized_domains_and_room_lists_fail_closed() {
        for bad in [
            "",
            "*",
            "*.org",
            "a@b.org",
            "a..org",
            "-a.org",
            "a-.org",
            "a.org.",
            " x.org",
            "127.0.0.1",
            "é.org",
            &"a.".repeat(128),
            &format!("{}.org", "a".repeat(64)),
        ] {
            assert!(matches!(
                MeetingPolicy::new(user(1), &[], &[bad], false, MAIN, &[]),
                Err(Error::InvalidDomain)
            ));
        }
        assert!(
            MeetingPolicy::new(user(1), &[], &["a.org"; MAX_DOMAINS + 1], false, MAIN, &[])
                .is_err()
        );
        assert!(
            MeetingPolicy::new(user(1), &[], &[], false, MAIN, &[CHILD; MAX_BREAKOUTS + 1])
                .is_err()
        );
        assert!(MeetingPolicy::new(user(1), &[], &[], false, "", &[]).is_err());
        assert!(MeetingPolicy::new(
            user(1),
            &[],
            &[],
            false,
            MAIN,
            &["00000000-0000-0000-0000-000000000000"]
        )
        .is_err());
        assert_eq!(
            lobby().request(meeting(1), member(4, Some("*.org")), Instant::now()),
            Err(Error::InvalidDomain)
        );
    }

    #[test]
    fn lock_fences_bypass_knocks_and_admit_but_preserves_attendees() {
        let mut lobby = lobby();
        let id = meeting(1);
        let now = Instant::now();
        let pending = knock(&mut lobby, 1, 4, now);
        lobby
            .request(id, member(5, Some("example.org")), now)
            .unwrap();
        assert_eq!(lobby.set_locked(id, user(3), true), Err(Error::Forbidden));
        lobby.set_locked(id, user(2), true).unwrap();
        for moderator in [1, 2] {
            assert_eq!(
                lobby.request(id, member(moderator, None), now),
                Ok(Admission::Admitted)
            );
        }
        assert!(lobby.is_admitted(id, Identity::User(user(5))));
        for applicant in [
            member(6, Some("example.org")),
            member(7, None),
            Applicant::Anonymous(ReferenceId::new(8).unwrap()),
        ] {
            assert_eq!(lobby.request(id, applicant, now), Err(Error::Locked));
        }
        assert_eq!(
            lobby.decide(id, user(1), pending.id, Decision::Admit, now),
            Err(Error::Locked)
        );
        lobby.set_locked(id, user(1), false).unwrap();
        lobby
            .decide(id, user(2), pending.id, Decision::Admit, now)
            .unwrap();
        assert!(lobby.is_admitted(id, pending.identity));
    }

    #[test]
    fn decisions_require_current_meeting_authority_and_consume_once() {
        let mut lobby = lobby();
        let now = Instant::now();
        let id = meeting(1);
        let request = knock(&mut lobby, 1, 4, now);
        for action in [Decision::Admit, Decision::Deny] {
            for unauthorized in [3, 4, 5] {
                assert_eq!(
                    lobby.decide(id, user(unauthorized), request.id, action, now),
                    Err(Error::Forbidden)
                );
            }
            assert_eq!(
                lobby.decide(meeting(2), user(3), request.id, action, now),
                Err(Error::StaleKnock)
            );
        }
        assert_eq!(lobby.pending(id, user(4), now), Err(Error::Forbidden));
        assert_eq!(lobby.pending(id, user(2), now).unwrap(), &[request]);
        lobby
            .decide(id, user(1), request.id, Decision::Deny, now)
            .unwrap();
        assert!(!lobby.is_admitted(id, request.identity));
        let retry = knock(&mut lobby, 1, 4, now);
        assert_eq!(
            lobby.decide(id, user(1), request.id, Decision::Admit, now),
            Err(Error::StaleKnock)
        );
        lobby
            .decide(id, user(2), retry.id, Decision::Admit, now)
            .unwrap();
        assert_eq!(
            lobby.decide(id, user(1), retry.id, Decision::Deny, now),
            Err(Error::StaleKnock)
        );
    }

    #[test]
    fn stale_decisions_cannot_target_a_new_applicant_after_lobby_replacement() {
        let now = Instant::now();
        let stale = knock(&mut lobby(), 1, 4, now);
        let mut current = lobby();
        let live = knock(&mut current, 1, 5, now);
        let id = meeting(1);
        for decision in [Decision::Admit, Decision::Deny] {
            assert_eq!(
                current.decide(id, user(1), stale.id, decision, now),
                Err(Error::StaleKnock)
            );
        }
        assert_eq!(current.pending(id, user(1), now).unwrap(), &[live]);
        assert!(!current.is_admitted(id, live.identity));
    }

    #[test]
    fn promotion_cannot_authorize_a_decision_on_the_moderators_own_knock() {
        let mut lobby = lobby();
        let id = meeting(1);
        let now = Instant::now();
        let pending = knock(&mut lobby, 1, 4, now);
        let policy = MeetingPolicy::new(user(1), &[user(4)], &[], false, MAIN, &[CHILD]).unwrap();
        lobby.apply_policy(id, policy).unwrap();
        for decision in [Decision::Admit, Decision::Deny] {
            assert_eq!(
                lobby.decide(id, user(4), pending.id, decision, now),
                Err(Error::Forbidden)
            );
            assert!(!lobby.is_admitted(id, pending.identity));
            assert_eq!(lobby.pending(id, user(1), now).unwrap(), &[pending]);
        }
        lobby
            .decide(id, user(1), pending.id, Decision::Admit, now)
            .unwrap();
        assert!(lobby.is_admitted(id, pending.identity));
    }

    #[test]
    fn duplicate_does_not_extend_ttl_and_expiry_frees_capacity_at_deadline() {
        let mut lobby = lobby();
        let id = meeting(1);
        let now = Instant::now();
        let first = knock(&mut lobby, 1, 4, now);
        for n in 1..MAX_PENDING {
            knock(&mut lobby, 1, 4 + i64::try_from(n).unwrap(), now);
        }
        let before = first.expires_at - Duration::from_nanos(1);
        assert_eq!(knock(&mut lobby, 1, 4, before), first);
        assert_eq!(
            lobby.request(id, member(500, None), before),
            Err(Error::QueueFull)
        );
        assert_eq!(
            lobby.request(id, member(1, None), before),
            Ok(Admission::Admitted)
        );
        let retry = knock(&mut lobby, 1, 4, first.expires_at);
        assert_ne!(retry.id, first.id);
        assert_eq!(
            lobby.pending(id, user(1), first.expires_at).unwrap(),
            &[retry]
        );
        assert_eq!(
            lobby.decide(id, user(2), first.id, Decision::Admit, first.expires_at),
            Err(Error::StaleKnock)
        );
        assert_eq!(
            lobby.decide(id, user(2), retry.id, Decision::Deny, retry.expires_at),
            Err(Error::StaleKnock)
        );
        assert_eq!(
            lobby.request(id, member(6, None), before),
            Err(Error::InvalidTime)
        );
    }

    #[test]
    fn refreshed_policy_fences_demoted_cohost_and_covers_new_breakouts() {
        let mut lobby = lobby();
        let now = Instant::now();
        let id = meeting(1);
        let pending = knock(&mut lobby, 1, 4, now);
        lobby
            .request(id, member(5, Some("example.org")), now)
            .unwrap();
        let new_child = "00000000-0000-4000-8000-000000000004";
        let updated =
            MeetingPolicy::new(user(1), &[user(6)], &[], false, MAIN, &[CHILD, new_child]).unwrap();
        lobby.apply_policy(id, updated).unwrap();
        let wrong_parent = MeetingPolicy::new(user(1), &[], &[], false, OTHER, &[]).unwrap();
        assert_eq!(
            lobby.apply_policy(id, wrong_parent),
            Err(Error::InvalidPolicy)
        );
        for action in [Decision::Admit, Decision::Deny] {
            assert_eq!(
                lobby.decide(id, user(2), pending.id, action, now),
                Err(Error::Forbidden)
            );
        }
        lobby
            .decide(id, user(6), pending.id, Decision::Admit, now)
            .unwrap();
        let mut rooms = Vec::new();
        ready(lobby.revoke(Identity::User(user(5)), async |room, _| {
            rooms.push(room.to_owned());
            Ok(())
        }))
        .unwrap();
        assert_eq!(rooms, [MAIN, CHILD, new_child]);
        lobby.forget_ended(id);
        assert!(!lobby.is_admitted(id, pending.identity));
        assert_eq!(
            lobby.request(id, member(1, None), now),
            Err(Error::UnknownMeeting)
        );
    }

    #[test]
    fn exhausted_counters_never_reuse_knocks_or_drop_revocation_fences() {
        let mut lobby = lobby();
        let now = Instant::now();
        let id = meeting(1);
        let exhausted = AtomicU64::new(u64::MAX);
        assert_eq!(
            lobby.request_with_counter(id, member(4, None), now, &exhausted),
            Err(Error::Capacity)
        );
        assert!(lobby.pending(id, user(1), now).unwrap().is_empty());
        lobby
            .request_with_counter(id, member(5, Some("example.org")), now, &exhausted)
            .unwrap();
        for n in 1..=MAX_REVOKED {
            let guest = ReferenceId::new(i64::try_from(n).unwrap()).unwrap();
            lobby.revoked.insert(Identity::Anonymous(guest));
        }
        let mut calls = 0;
        let result = ready(lobby.revoke(Identity::User(user(5)), async |_, _| {
            calls += 1;
            Ok(())
        }));
        assert_eq!(result, Err(Error::Capacity));
        assert_eq!(calls, 2);
        assert_eq!(lobby.revoked.len(), MAX_REVOKED);
        assert!(!lobby.is_admitted(id, Identity::User(user(5))));
        assert_eq!(
            lobby.request(id, member(5, Some("example.org")), now),
            Err(Error::Capacity)
        );
    }

    #[test]
    fn global_revocation_fences_before_io_and_attempts_every_room_after_failure() {
        let mut lobby = lobby();
        let now = Instant::now();
        let target = Identity::User(user(4));
        for (room, host) in [(1, 1), (2, 3)] {
            let request = knock(&mut lobby, room, 4, now);
            lobby
                .decide(meeting(room), user(host), request.id, Decision::Admit, now)
                .unwrap();
        }
        let unaffected = knock(&mut lobby, 1, 5, now);
        let mut calls = Vec::new();
        let removal = lobby.revoke(target, async |room, identity| {
            calls.push((room.to_owned(), identity.to_owned()));
            if room == MAIN {
                Err(())
            } else {
                Ok(())
            }
        });
        for id in [meeting(1), meeting(2)] {
            assert!(!lobby.is_admitted(id, target));
            assert_eq!(
                lobby.request(id, member(4, Some("example.org")), now),
                Err(Error::Revoked)
            );
        }
        assert_eq!(ready(removal), Err(Error::EvictionFailed));
        assert_eq!(
            calls,
            [MAIN, CHILD, OTHER].map(|room| (room.to_owned(), "u:4".to_owned()))
        );
        assert_eq!(
            lobby.pending(meeting(1), user(1), now).unwrap(),
            &[unaffected]
        );
    }

    #[test]
    fn revocation_cancels_pending_and_disables_moderator_authority() {
        let mut lobby = lobby();
        let now = Instant::now();
        let id = meeting(1);
        let pending = knock(&mut lobby, 1, 4, now);
        ready(lobby.revoke(Identity::User(user(2)), async |_, _| Ok(()))).unwrap();
        assert_eq!(
            lobby.decide(id, user(2), pending.id, Decision::Admit, now),
            Err(Error::Revoked)
        );
        assert_eq!(lobby.request(id, member(2, None), now), Err(Error::Revoked));
        ready(lobby.revoke(pending.identity, async |_, _| Ok(()))).unwrap();
        assert_eq!(
            lobby.decide(id, user(1), pending.id, Decision::Admit, now),
            Err(Error::StaleKnock)
        );
        assert_eq!(
            lobby.request(meeting(2), member(4, None), now),
            Err(Error::Revoked)
        );
    }

    #[test]
    fn anonymous_guest_eviction_is_distinct_from_user_with_same_number() {
        let mut lobby = lobby();
        let now = Instant::now();
        let id = meeting(1);
        let guest = ReferenceId::new(1).unwrap();
        let Admission::Waiting(request) =
            lobby.request(id, Applicant::Anonymous(guest), now).unwrap()
        else {
            panic!("guest bypassed lobby");
        };
        lobby
            .decide(id, user(1), request.id, Decision::Admit, now)
            .unwrap();
        let mut calls = 0;
        ready(lobby.revoke(request.identity, async |_, identity| {
            assert_eq!(identity, "g:1");
            calls += 1;
            Ok(())
        }))
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(
            lobby.request(id, Applicant::Anonymous(guest), now),
            Err(Error::Revoked)
        );
        assert_eq!(
            lobby.request(id, member(1, None), now),
            Ok(Admission::Admitted)
        );
    }
}
