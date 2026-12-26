//! In-memory fence for one tenant. Serialize dispatch with committed sponsor
//! changes. Supply verified identities and server UTC Unix seconds only. This
//! check cannot grant membership or replace the transactional admission checks.
//! Drop the old fence before replacing tenant rules, even if loading fails.
//! Dropping it disconnects all grants. Never restore it from request data.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::{mpsc, Arc};

pub const MAX_TTL_SECS: i64 = 7 * 86_400;
pub const MAX_USES: usize = 16;
pub const MAX_INVITES: usize = 4_096;
pub const MAX_SPONSORSHIPS: usize = 4_096;
pub const MAX_DOMAINS_PER_LIST: usize = 256;

/// SHA-256 of a fresh, never reused, server-generated 256-bit token.
/// Compute this on the server. A client-supplied digest is not proof.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct TokenDigest(pub [u8; 32]);

/// The transport must close on disconnection, including while idle.
pub type Eviction = mpsc::Receiver<Infallible>;

/// Internal diagnostics only. Send an opaque refusal to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidDomain,
    LocalDomain,
    Blocked,
    NotAllowed,
    InvalidSponsor,
    InvalidToken,
    DuplicateToken,
    InvalidTime,
    InvalidTtl,
    InvalidUseLimit,
    Capacity,
    WrongGuest,
    AlreadyRedeemed,
    Exhausted,
    Expired,
    Revoked,
}

/// The authenticated local actor and channel, never a nominated owner.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Sponsor {
    pub tenant_id: i64,
    pub channel_id: i64,
    pub user_id: i64,
}

/// Current authenticated guest and target. Supply the verified domain alone.
#[derive(Clone, Copy)]
pub struct Guest<'a> {
    pub tenant_id: i64,
    pub channel_id: i64,
    pub user_id: i64,
    pub domain: &'a str,
}

/// Keep this handle private to the admitted guest. Check it on each dispatch.
pub struct GuestGrant {
    digest: TokenDigest,
    user_id: i64,
}

struct Registration {
    grant: Arc<GuestGrant>,
    // Sole sender. Revocation wakes the transport without a polling interval.
    _liveness: mpsc::SyncSender<Infallible>,
}

struct Invite {
    sponsor: Sponsor,
    domain: String,
    expires_at_secs: i64,
    max_uses: usize,
    revoked: bool,
    // Retain spent uses even when the guest drops the handle or disconnects.
    uses: BTreeMap<i64, Registration>,
}

impl Invite {
    fn revoke(&mut self) {
        self.revoked = true;
        self.uses.clear();
    }

    fn check_guest(&self, guest: Guest<'_>) -> Result<(), Denial> {
        if guest.tenant_id != self.sponsor.tenant_id
            || guest.channel_id != self.sponsor.channel_id
            || guest.user_id <= 0
            || guest.user_id == self.sponsor.user_id
            || !self.domain.eq_ignore_ascii_case(guest.domain)
        {
            return Err(Denial::WrongGuest);
        }
        Ok(())
    }
}

pub struct GuestInviteFence {
    tenant_id: i64,
    local: String,
    allowed: BTreeSet<String>,
    blocked: BTreeSet<String>,
    ttl_cap_secs: i64,
    last_secs: i64,
    sponsors: BTreeSet<Sponsor>,
    invites: BTreeMap<TokenDigest, Invite>,
}

impl GuestInviteFence {
    /// Starts with no authorized sponsors. Exact allows only. A block covers
    /// the named domain and all descendants, even if explicitly allowed.
    pub fn new(
        tenant_id: i64,
        local_domain: &str,
        allowed: &[&str],
        blocked: &[&str],
        ttl_cap_secs: i64,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_TTL_SECS).contains(&ttl_cap_secs)
            || allowed.len() > MAX_DOMAINS_PER_LIST
            || blocked.len() > MAX_DOMAINS_PER_LIST
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            local: domain(local_domain)?,
            allowed: allowed
                .iter()
                .map(|s| domain(s))
                .collect::<Result<_, _>>()?,
            blocked: blocked
                .iter()
                .map(|s| domain(s))
                .collect::<Result<_, _>>()?,
            ttl_cap_secs,
            last_secs: 0,
            sponsors: BTreeSet::new(),
            invites: BTreeMap::new(),
        })
    }

    fn external_domain(&self, name: &str) -> Result<String, Denial> {
        let peer = domain(name)?;
        if peer == self.local {
            return Err(Denial::LocalDomain);
        }
        let mut suffix = peer.as_str();
        loop {
            if self.blocked.contains(suffix) {
                return Err(Denial::Blocked);
            }
            let Some((_, parent)) = suffix.split_once('.') else {
                break;
            };
            suffix = parent;
        }
        if !self.allowed.contains(&peer) {
            return Err(Denial::NotAllowed);
        }
        Ok(peer)
    }

    /// Project only a current local member's verified invite permission.
    pub fn grant_sponsorship(&mut self, actor: Sponsor) -> Result<(), Denial> {
        if actor.tenant_id != self.tenant_id || actor.channel_id <= 0 || actor.user_id <= 0 {
            return Err(Denial::InvalidSponsor);
        }
        if self.sponsors.len() >= MAX_SPONSORSHIPS && !self.sponsors.contains(&actor) {
            return Err(Denial::Capacity);
        }
        self.sponsors.insert(actor);
        Ok(())
    }

    /// Apply a channel permission loss, or a tenant departure across channels.
    fn withdraw(&mut self, matches: impl Fn(Sponsor) -> bool) {
        self.sponsors.retain(|s| !matches(*s));
        for invite in self.invites.values_mut() {
            if matches(invite.sponsor) {
                invite.revoke();
            }
        }
    }

    pub fn revoke_sponsorship(&mut self, actor: Sponsor) {
        self.withdraw(|s| s == actor);
    }

    pub fn sponsor_departed(&mut self, tenant_id: i64, user_id: i64) {
        self.withdraw(|s| s.tenant_id == tenant_id && s.user_id == user_id);
    }

    /// Only the issuing sponsor can revoke this token. Keep the spent digest
    /// until expiry so rejoining cannot revive the invite or reset its budget.
    pub fn revoke(&mut self, actor: Sponsor, digest: TokenDigest) -> Result<(), Denial> {
        let invite = self.invites.get_mut(&digest).ok_or(Denial::InvalidToken)?;
        if invite.sponsor != actor {
            return Err(Denial::InvalidSponsor);
        }
        invite.revoke();
        Ok(())
    }

    fn advance(&mut self, now_secs: i64) -> Result<(), Denial> {
        if now_secs < self.last_secs {
            return Err(Denial::InvalidTime);
        }
        self.last_secs = now_secs;
        Ok(())
    }

    /// Run at expiry to wake idle transports and reclaim slots. Active calls
    /// always check the exclusive deadline even if the timer has not run.
    pub fn expire_due(&mut self, now_secs: i64) -> Result<(), Denial> {
        self.advance(now_secs)?;
        self.invites
            .retain(|_, invite| now_secs < invite.expires_at_secs);
        Ok(())
    }

    /// Returns the exclusive UTC deadline shared by the token and its grants.
    /// A single-use invitation has max_uses = 1.
    pub fn issue(
        &mut self,
        actor: Sponsor,
        digest: TokenDigest,
        guest_domain: &str,
        max_uses: usize,
        ttl_secs: i64,
        now_secs: i64,
    ) -> Result<i64, Denial> {
        if !self.sponsors.contains(&actor) {
            return Err(Denial::InvalidSponsor);
        }
        if digest.0 == [0; 32] {
            return Err(Denial::InvalidToken);
        }
        if !(1..=MAX_USES).contains(&max_uses) {
            return Err(Denial::InvalidUseLimit);
        }
        if !(1..=self.ttl_cap_secs).contains(&ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expires_at_secs = now_secs.checked_add(ttl_secs).ok_or(Denial::InvalidTime)?;
        let domain = self.external_domain(guest_domain)?;
        self.advance(now_secs)?;
        if self.invites.contains_key(&digest) {
            return Err(Denial::DuplicateToken);
        }
        if self.invites.len() >= MAX_INVITES {
            self.expire_due(now_secs)?;
            if self.invites.len() >= MAX_INVITES {
                return Err(Denial::Capacity);
            }
        }
        self.invites.insert(
            digest,
            Invite {
                sponsor: actor,
                domain,
                expires_at_secs,
                max_uses,
                revoked: false,
                uses: BTreeMap::new(),
            },
        );
        Ok(expires_at_secs)
    }

    fn live_invite(&mut self, digest: TokenDigest, now_secs: i64) -> Result<&mut Invite, Denial> {
        self.advance(now_secs)?;
        let invite = self.invites.get_mut(&digest).ok_or(Denial::InvalidToken)?;
        if now_secs >= invite.expires_at_secs {
            invite.revoke();
            return Err(Denial::Expired);
        }
        if invite.revoked || !self.sponsors.contains(&invite.sponsor) {
            return Err(Denial::Revoked);
        }
        Ok(invite)
    }

    /// Charge exactly one use after all checks, under the same exclusive borrow.
    pub fn redeem(
        &mut self,
        digest: TokenDigest,
        guest: Guest<'_>,
        now_secs: i64,
    ) -> Result<(Arc<GuestGrant>, Eviction), Denial> {
        let invite = self.live_invite(digest, now_secs)?;
        invite.check_guest(guest)?;
        if invite.uses.len() >= invite.max_uses {
            return Err(Denial::Exhausted);
        }
        if invite.uses.contains_key(&guest.user_id) {
            return Err(Denial::AlreadyRedeemed);
        }
        let grant = Arc::new(GuestGrant {
            digest,
            user_id: guest.user_id,
        });
        let (sender, eviction) = mpsc::sync_channel(0);
        invite.uses.insert(
            guest.user_id,
            Registration {
                grant: Arc::clone(&grant),
                _liveness: sender,
            },
        );
        Ok((grant, eviction))
    }

    /// Exhaustion prevents new redemptions but does not evict prior guests.
    pub fn authorize(
        &mut self,
        grant: &Arc<GuestGrant>,
        guest: Guest<'_>,
        now_secs: i64,
    ) -> Result<(), Denial> {
        let invite = self.live_invite(grant.digest, now_secs)?;
        invite.check_guest(guest)?;
        // Allocation identity also fences handles from a replaced registry.
        if guest.user_id != grant.user_id
            || !invite
                .uses
                .get(&guest.user_id)
                .is_some_and(|r| Arc::ptr_eq(&r.grant, grant))
        {
            return Err(Denial::WrongGuest);
        }
        Ok(())
    }
}

// Same ASCII DNS host grammar as channel_federation_policy. Do not trim,
// accept address literals, interpret wildcards or strip trailing dots.
fn domain(name: &str) -> Result<String, Denial> {
    if name.len() > 253
        || !name
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.starts_with(|c: char| c.is_ascii_alphabetic()))
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denial::InvalidDomain);
    }
    Ok(name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpsc::TryRecvError::{Disconnected, Empty};

    const OWNER: Sponsor = Sponsor {
        tenant_id: 1,
        channel_id: 2,
        user_id: 3,
    };
    const GUEST: Guest<'static> = Guest {
        tenant_id: 1,
        channel_id: 2,
        user_id: 4,
        domain: "peer.test",
    };
    const OTHER: Guest<'static> = Guest {
        user_id: 5,
        ..GUEST
    };
    const KEY: TokenDigest = TokenDigest([1; 32]);
    const NEXT: TokenDigest = TokenDigest([2; 32]);

    fn fence() -> GuestInviteFence {
        let mut f =
            GuestInviteFence::new(1, "local.test", &["Peer.Test", "other.test"], &[], 60).unwrap();
        f.grant_sponsorship(OWNER).unwrap();
        f
    }

    #[test]
    fn exact_allow_and_parent_block_on_label_boundaries() {
        let mut f = GuestInviteFence::new(
            1,
            "LOCAL.test",
            &[
                "local.test",
                "Peer.Test",
                "bad.test",
                "a.b.bad.test",
                "notbad.test",
            ],
            &["BAD.test"],
            MAX_TTL_SECS,
        )
        .unwrap();
        f.grant_sponsorship(OWNER).unwrap();
        for (name, why) in [
            ("local.TEST", Denial::LocalDomain),
            ("Bad.TEST", Denial::Blocked),
            ("a.b.BAD.test", Denial::Blocked),
            ("other.bad.test", Denial::Blocked),
            ("sub.peer.test", Denial::NotAllowed),
            ("peer.test.example", Denial::NotAllowed),
        ] {
            assert_eq!(f.issue(OWNER, KEY, name, 1, 1, 0), Err(why));
        }
        assert_eq!(
            f.issue(OWNER, KEY, "NOTbad.test", 1, MAX_TTL_SECS, 0),
            Ok(MAX_TTL_SECS)
        );
        let mut empty = GuestInviteFence::new(1, "local.test", &[], &[], 1).unwrap();
        empty.grant_sponsorship(OWNER).unwrap();
        assert_eq!(
            empty.issue(OWNER, KEY, GUEST.domain, 1, 1, 0),
            Err(Denial::NotAllowed)
        );
    }

    #[test]
    fn malformed_domains_and_partial_policies_fail_closed() {
        let mut f = fence();
        for name in [
            "",
            "test",
            ".test",
            "peer..test",
            "peer.test.",
            " peer.test",
            "peer.test\n",
            "person@peer.test",
            "peer.test:443",
            "*.test",
            "-peer.test",
            "peer-.test",
            "pe_er.test",
            "péér.test",
            "192.0.2.1",
            &"a".repeat(254),
            &format!("{}.test", "b".repeat(64)),
        ] {
            assert_eq!(
                f.issue(OWNER, KEY, name, 1, 1, 0),
                Err(Denial::InvalidDomain)
            );
            assert!(GuestInviteFence::new(1, name, &[], &[], 1).is_err());
            assert!(GuestInviteFence::new(1, "local.test", &[name], &[], 1).is_err());
            assert!(GuestInviteFence::new(1, "local.test", &[GUEST.domain], &[name], 1).is_err());
        }
        let long = [GUEST.domain; MAX_DOMAINS_PER_LIST + 1];
        assert!(GuestInviteFence::new(1, "local.test", &long, &[], 1).is_err());
        assert!(GuestInviteFence::new(1, "local.test", &[], &long, 1).is_err());
        assert!(GuestInviteFence::new(0, "local.test", &[], &[], 1).is_err());
    }

    #[test]
    fn invalid_limits_and_utc_overflow_cannot_issue() {
        let mut f = fence();
        for ttl in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert!(GuestInviteFence::new(1, "local.test", &[], &[], ttl).is_err());
        }
        for ttl in [-1, 0, 61, i64::MAX] {
            assert_eq!(
                f.issue(OWNER, KEY, GUEST.domain, 1, ttl, 0),
                Err(Denial::InvalidTtl)
            );
        }
        for count in [0, MAX_USES + 1, usize::MAX] {
            assert_eq!(
                f.issue(OWNER, KEY, GUEST.domain, count, 1, 0),
                Err(Denial::InvalidUseLimit)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                f.issue(OWNER, KEY, GUEST.domain, 1, 1, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            f.issue(OWNER, TokenDigest([0; 32]), GUEST.domain, 1, 1, 0),
            Err(Denial::InvalidToken)
        );
        assert_eq!(f.redeem(KEY, GUEST, 0).err(), Some(Denial::InvalidToken));
    }

    #[test]
    fn deadline_is_exclusive_and_rollback_never_restores_access() {
        let mut f = fence();
        assert_eq!(f.issue(OWNER, KEY, GUEST.domain, 2, 60, 10), Ok(70));
        assert_eq!(f.redeem(KEY, GUEST, 9).err(), Some(Denial::InvalidTime));
        let (grant, signal) = f.redeem(KEY, GUEST, 69).unwrap();
        assert_eq!(f.authorize(&grant, GUEST, 69), Ok(()));
        assert_eq!(f.redeem(KEY, OTHER, 70).err(), Some(Denial::Expired));
        assert_eq!(signal.try_recv(), Err(Disconnected));
        assert_eq!(f.authorize(&grant, GUEST, 70), Err(Denial::Expired));
        assert_eq!(f.authorize(&grant, GUEST, 69), Err(Denial::InvalidTime));
        assert_eq!(f.expire_due(69), Err(Denial::InvalidTime));
        f.expire_due(70).unwrap();
        assert!(f.redeem(KEY, OTHER, 70).is_err());
    }

    #[test]
    fn denials_do_not_spend_a_single_use_and_grants_are_bound() {
        let mut f = fence();
        f.issue(OWNER, KEY, "PEER.TEST", 1, 10, 0).unwrap();
        let wrong = [
            Guest {
                user_id: 0,
                ..GUEST
            },
            Guest {
                user_id: OWNER.user_id,
                ..GUEST
            },
            Guest {
                tenant_id: 9,
                ..GUEST
            },
            Guest {
                channel_id: 9,
                ..GUEST
            },
            Guest {
                domain: "other.test",
                ..GUEST
            },
            Guest {
                domain: "peer.test.",
                ..GUEST
            },
        ];
        for guest in wrong {
            assert_eq!(f.redeem(KEY, guest, 0).err(), Some(Denial::WrongGuest));
        }
        let (grant, _) = f.redeem(KEY, GUEST, 0).unwrap();
        for guest in wrong.into_iter().chain([OTHER]) {
            assert_eq!(f.authorize(&grant, guest, 0), Err(Denial::WrongGuest));
        }
        assert_eq!(
            f.issue(OWNER, KEY, GUEST.domain, 2, 60, 0),
            Err(Denial::DuplicateToken)
        );
        assert_eq!(f.redeem(KEY, GUEST, 0).err(), Some(Denial::Exhausted));
        assert_eq!(f.redeem(KEY, OTHER, 0).err(), Some(Denial::Exhausted));
        assert_eq!(f.authorize(&grant, GUEST, 0), Ok(()));
        let mut replacement = fence();
        replacement
            .issue(OWNER, KEY, GUEST.domain, 1, 10, 0)
            .unwrap();
        replacement.redeem(KEY, GUEST, 0).unwrap();
        assert_eq!(
            replacement.authorize(&grant, GUEST, 0),
            Err(Denial::WrongGuest)
        );
    }

    #[test]
    fn bounded_uses_survive_disconnect_and_replays() {
        let mut f = fence();
        f.issue(OWNER, KEY, GUEST.domain, MAX_USES, 10, 0).unwrap();
        drop(f.redeem(KEY, GUEST, 0).unwrap());
        assert_eq!(f.redeem(KEY, GUEST, 0).err(), Some(Denial::AlreadyRedeemed));
        for n in 1..MAX_USES {
            let guest = Guest {
                user_id: 100 + i64::try_from(n).unwrap(),
                ..GUEST
            };
            drop(f.redeem(KEY, guest, 0).unwrap());
        }
        assert_eq!(f.redeem(KEY, OTHER, 0).err(), Some(Denial::Exhausted));
    }

    #[test]
    fn only_the_live_channel_sponsor_can_issue_or_revoke() {
        let mut f = fence();
        for actor in [
            Sponsor {
                tenant_id: 2,
                ..OWNER
            },
            Sponsor {
                channel_id: 0,
                ..OWNER
            },
            Sponsor {
                user_id: -1,
                ..OWNER
            },
        ] {
            assert_eq!(f.grant_sponsorship(actor), Err(Denial::InvalidSponsor));
        }
        let other = Sponsor {
            user_id: 7,
            ..OWNER
        };
        assert_eq!(
            f.issue(other, KEY, GUEST.domain, 1, 10, 0),
            Err(Denial::InvalidSponsor)
        );
        f.grant_sponsorship(other).unwrap();
        f.issue(OWNER, KEY, GUEST.domain, 2, 10, 0).unwrap();
        let (grant, signal) = f.redeem(KEY, GUEST, 0).unwrap();
        assert_eq!(f.revoke(other, KEY), Err(Denial::InvalidSponsor));
        assert_eq!(signal.try_recv(), Err(Empty));
        f.revoke(OWNER, KEY).unwrap();
        f.revoke(OWNER, KEY).unwrap();
        assert_eq!(signal.try_recv(), Err(Disconnected));
        assert_eq!(f.authorize(&grant, GUEST, 0), Err(Denial::Revoked));
        assert_eq!(f.redeem(KEY, OTHER, 0).err(), Some(Denial::Revoked));
    }

    #[test]
    fn departure_evicts_all_owned_channels_without_touching_other_sponsors() {
        let mut f = fence();
        let second = Sponsor {
            channel_id: 8,
            ..OWNER
        };
        let other = Sponsor {
            user_id: 9,
            ..OWNER
        };
        let pending = TokenDigest([3; 32]);
        let independent = TokenDigest([4; 32]);
        for (actor, key) in [
            (OWNER, KEY),
            (second, NEXT),
            (OWNER, pending),
            (other, independent),
        ] {
            f.grant_sponsorship(actor).unwrap();
            f.issue(actor, key, GUEST.domain, 1, 10, 0).unwrap();
        }
        let (grant, a) = f.redeem(KEY, GUEST, 0).unwrap();
        let (_, b) = f
            .redeem(
                NEXT,
                Guest {
                    channel_id: 8,
                    ..GUEST
                },
                0,
            )
            .unwrap();
        let (unrelated, c) = f.redeem(independent, GUEST, 0).unwrap();
        f.sponsor_departed(2, OWNER.user_id);
        assert_eq!(a.try_recv(), Err(Empty));
        f.sponsor_departed(1, OWNER.user_id);
        assert_eq!(a.try_recv(), Err(Disconnected));
        assert_eq!(b.try_recv(), Err(Disconnected));
        assert_eq!(c.try_recv(), Err(Empty));
        assert_eq!(f.authorize(&unrelated, GUEST, 0), Ok(()));
        assert_eq!(
            f.issue(second, KEY, GUEST.domain, 1, 1, 0),
            Err(Denial::InvalidSponsor)
        );
        f.grant_sponsorship(OWNER).unwrap();
        assert_eq!(f.authorize(&grant, GUEST, 0), Err(Denial::Revoked));
        assert_eq!(f.redeem(pending, GUEST, 0).err(), Some(Denial::Revoked));
        assert_eq!(
            f.issue(OWNER, pending, GUEST.domain, 1, 1, 0),
            Err(Denial::DuplicateToken)
        );
        f.revoke_sponsorship(other);
        assert_eq!(c.try_recv(), Err(Disconnected));
    }

    #[test]
    fn full_registry_keeps_live_grants_and_reclaims_only_due_slots() {
        let mut f = fence();
        f.issue(OWNER, KEY, GUEST.domain, 1, 1, 0).unwrap();
        let (_, signal) = f.redeem(KEY, GUEST, 0).unwrap();
        for n in 1..MAX_INVITES {
            let mut key = [0; 32];
            for (byte, value) in key.iter_mut().zip(n.to_be_bytes()) {
                *byte = value;
            }
            f.issue(OWNER, TokenDigest(key), GUEST.domain, 1, 2, 0)
                .unwrap();
        }
        assert_eq!(
            f.issue(OWNER, NEXT, GUEST.domain, 1, 1, 0),
            Err(Denial::Capacity)
        );
        assert_eq!(signal.try_recv(), Err(Empty));
        assert_eq!(f.issue(OWNER, NEXT, GUEST.domain, 1, 1, 1), Ok(2));
        assert_eq!(signal.try_recv(), Err(Disconnected));
        let (_, live) = f.redeem(NEXT, GUEST, 1).unwrap();
        drop(f);
        assert_eq!(live.try_recv(), Err(Disconnected));
    }

    #[test]
    fn diagnostics_never_echo_an_address_or_domain() {
        let mut f = fence();
        let result = f.issue(OWNER, KEY, "person@private.test", 1, 1, 0);
        assert_eq!(format!("{result:?}"), "Err(InvalidDomain)");
        let result = f.issue(OWNER, KEY, "private.test", 1, 1, 0);
        assert_eq!(format!("{result:?}"), "Err(NotAllowed)");
    }
}
