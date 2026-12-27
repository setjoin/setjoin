//! Serialize one guard per tenant with account changes and session issuance.
//! Use fresh server projections, trusted proxy-resolved IPs and Unix seconds.
//! A restart invalidates links and loses cooldown history. Multiple writers
//! require shared atomic storage. This guard never issues a session or skips MFA.
#![forbid(unsafe_code)]

use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::net::IpAddr;

pub const MAX_TTL_SECS: i64 = 300;
pub const MIN_COOLDOWN_SECS: i64 = 30;
pub const WINDOW_SECS: i64 = 900;
pub const MAX_TENANT_ISSUES: usize = 4_096;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    pub cooldown_secs: i64,
    pub tenant_limit: usize,
}

/// The server selects the expected flow independently of the presented link.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
    BrowserLogin,
    NativeLogin,
}

/// Live directory and policy decision for this exact user. Any privileged
/// assignment excludes login, even when the current session lacks admin scope.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum AccountStatus {
    EnabledMember,
    PrivilegedAdmin,
    Ineligible,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Subject {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Account {
    subject: Subject,
    status: AccountStatus,
}

impl Account {
    /// Re-resolve on every operation. Keep identity separate from eligibility
    /// so a promotion or disable cannot prevent a matching terminal observation.
    pub fn require_direct_user(
        tenant_id: i64,
        user: &UserPrincipal,
        status: AccountStatus,
    ) -> Option<Self> {
        if tenant_id <= 0
            || user.domain_id() != Some(tenant_id)
            || user.generation() == Generation(0)
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return None;
        }
        Some(Self {
            subject: Subject {
                tenant_id,
                user_id: user.user(),
                generation: user.generation(),
            },
            status,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Terminal {
    Consumed,
    Expired,
    Revoked,
    Superseded,
}

type Hash = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Option<Hash> {
    let value = Hash::new(bytes.into());
    (value != Hash::new([0; 32].into())).then_some(value)
}

fn token_digest(token: &[u8]) -> Option<Hash> {
    let token: &[u8; 32] = token.try_into().ok()?;
    nonzero(*token)?;
    nonzero(Sha256::digest(token).into())
}

// An unkeyed address hash would be enumerable over the IPv4 address space.
fn peer_tag(key: &hmac::Key, peer: IpAddr) -> Option<Hash> {
    let peer = peer.to_canonical();
    if peer.is_unspecified() || peer.is_multicast() {
        return None;
    }
    let tag = match peer {
        IpAddr::V4(ip) if ip.is_broadcast() => return None,
        IpAddr::V4(ip) => hmac::sign(key, &ip.octets()),
        IpAddr::V6(ip) => hmac::sign(key, &ip.octets()),
    };
    nonzero(tag.as_ref().try_into().ok()?)
}

struct Receipt {
    subject: Subject,
    purpose: Purpose,
    token_sha256: Hash,
    peer: Hash,
    expires_at: i64,
    resend_at: i64,
    counted_until: i64,
    terminal: Option<Terminal>,
}

pub struct MagicLinkTokenGuard {
    tenant_id: i64,
    policy: Policy,
    peer_key: hmac::Key,
    receipts: Vec<Receipt>,
    last_seen: i64,
    sequence: u64,
}

impl MagicLinkTokenGuard {
    pub fn new(tenant_id: i64, policy: Policy) -> Option<Self> {
        if tenant_id <= 0
            || !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || !(MIN_COOLDOWN_SECS..=WINDOW_SECS).contains(&policy.cooldown_secs)
            || !(1..=MAX_TENANT_ISSUES).contains(&policy.tenant_limit)
        {
            return None;
        }
        let mut receipts = Vec::new();
        receipts.try_reserve_exact(policy.tenant_limit).ok()?;
        Some(Self {
            tenant_id,
            policy,
            peer_key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).ok()?,
            receipts,
            last_seen: 0,
            sequence: 0,
        })
    }

    /// Send the same delayed acknowledgement even for an unresolved account.
    /// Only queue private delivery to the verified address in the callback.
    pub fn issue(
        &mut self,
        account: Option<Account>,
        purpose: Purpose,
        peer: IpAddr,
        ttl_secs: i64,
        now: i64,
        deliver: impl FnOnce(&[u8; 32]),
    ) {
        if let Some(token) = self.mint(account, purpose, peer, ttl_secs, now) {
            deliver(&token);
        }
    }

    fn mint(
        &mut self,
        account: Option<Account>,
        purpose: Purpose,
        peer: IpAddr,
        ttl_secs: i64,
        now: i64,
    ) -> Option<[u8; 32]> {
        let Account { subject, status } = account?;
        if subject.tenant_id != self.tenant_id
            || subject.generation == Generation(0)
            || status != AccountStatus::EnabledMember
            || now < 0
            || now < self.last_seen
            || !(1..=self.policy.max_ttl_secs).contains(&ttl_secs)
        {
            return None;
        }
        let expires_at = now.checked_add(ttl_secs)?;
        let resend_at = now.checked_add(self.policy.cooldown_secs)?;
        let counted_until = now.checked_add(WINDOW_SECS)?;
        let sequence = self.sequence.checked_add(1)?;
        let peer = peer_tag(&self.peer_key, peer)?;

        if self.receipts.iter().any(|r| {
            r.subject.user_id == subject.user_id && r.subject.generation > subject.generation
        }) {
            return None;
        }
        // A valid clock observation fences rollback even on a refused resend.
        // The rolling budget covers the longest TTL and cooldown.
        self.last_seen = now;
        self.receipts.retain(|r| now < r.counted_until);
        // Changing flow, generation or IP cannot reset the account cooldown.
        if self.receipts.len() >= self.policy.tenant_limit
            || self
                .receipts
                .iter()
                .any(|r| r.subject.user_id == subject.user_id && now < r.resend_at)
        {
            return None;
        }

        let mut entropy = [0; 32];
        SystemRandom::new().fill(&mut entropy).ok()?;
        nonzero(entropy)?;
        let token: [u8; 32] = Sha256::new()
            .chain_update(b"setjoin/identity/magic-link/v1\0")
            .chain_update(sequence.to_be_bytes())
            .chain_update(entropy)
            .finalize()
            .into();
        let token_sha256 = token_digest(&token)?;

        for receipt in &mut self.receipts {
            if receipt.subject.user_id == subject.user_id && receipt.terminal.is_none() {
                receipt.terminal = Some(if now >= receipt.expires_at {
                    Terminal::Expired
                } else {
                    Terminal::Superseded
                });
            }
        }
        self.receipts.push(Receipt {
            subject,
            purpose,
            token_sha256,
            peer,
            expires_at,
            resend_at,
            counted_until,
            terminal: None,
        });
        self.sequence = sequence;
        Some(token)
    }

    fn pending(
        &mut self,
        subject: Subject,
        purpose: Purpose,
        digest: Hash,
    ) -> Option<&mut Receipt> {
        if subject.tenant_id != self.tenant_id || subject.generation == Generation(0) {
            return None;
        }
        let mut matched = None;
        for receipt in &mut self.receipts {
            if (receipt.token_sha256 == digest)
                & (receipt.subject == subject)
                & (receipt.purpose == purpose)
            {
                matched = Some(receipt);
            }
        }
        matched.filter(|r| r.terminal.is_none())
    }

    /// Apply trusted terminal evidence (including revocation) by stored hash.
    /// No clock, policy or current eligibility can defer or undo it.
    pub fn observe_terminal(
        &mut self,
        account: Account,
        purpose: Purpose,
        token_sha256: [u8; 32],
        terminal: Terminal,
    ) {
        if let Some(receipt) =
            nonzero(token_sha256).and_then(|digest| self.pending(account.subject, purpose, digest))
        {
            receipt.terminal = Some(terminal);
        }
    }

    /// Spend the first exact presentation even on denial. Only true permits
    /// continuing this login flow. Never retry after a downstream failure.
    #[must_use]
    pub fn consume(
        &mut self,
        account: Option<Account>,
        purpose: Purpose,
        presented: &[u8],
        peer: IpAddr,
        now: i64,
    ) -> bool {
        let (Some(account), Some(digest)) = (account, token_digest(presented)) else {
            return false;
        };
        let last_seen = self.last_seen;
        let Some(receipt) = self.pending(account.subject, purpose, digest) else {
            return false;
        };
        let expired = now >= receipt.expires_at || last_seen >= receipt.expires_at;
        receipt.terminal = Some(if expired {
            Terminal::Expired
        } else {
            Terminal::Consumed
        });
        let expected_peer = receipt.peer.clone();
        if now < 0
            || now < last_seen
            || now.checked_add(WINDOW_SECS).is_none()
            || account.status != AccountStatus::EnabledMember
            || peer_tag(&self.peer_key, peer).is_none_or(|tag| tag != expected_peer)
        {
            return false;
        }
        self.last_seen = now;
        !expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Purpose::{BrowserLogin, NativeLogin};

    const POLICY: Policy = Policy {
        max_ttl_secs: MAX_TTL_SECS,
        cooldown_secs: 60,
        tenant_limit: 5,
    };
    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

    fn guard() -> MagicLinkTokenGuard {
        MagicLinkTokenGuard::new(1, POLICY).unwrap()
    }

    fn member(id: i64, generation: u64) -> Account {
        Account {
            subject: Subject {
                tenant_id: 1,
                user_id: ActorId::new(id).unwrap(),
                generation: Generation(generation),
            },
            status: AccountStatus::EnabledMember,
        }
    }

    fn issue(guard: &mut MagicLinkTokenGuard, user: Account, now: i64) -> [u8; 32] {
        let mut delivered = None;
        guard.issue(Some(user), BrowserLogin, PEER, MAX_TTL_SECS, now, |token| {
            delivered = Some(*token);
        });
        delivered.unwrap()
    }

    fn digest(token: &[u8; 32]) -> [u8; 32] {
        Sha256::digest(token).into()
    }

    #[test]
    fn rejects_invalid_limits_without_clamping() {
        for tenant in [-1, 0] {
            assert!(MagicLinkTokenGuard::new(tenant, POLICY).is_none());
        }
        for max_ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let policy = Policy {
                max_ttl_secs,
                ..POLICY
            };
            assert!(MagicLinkTokenGuard::new(1, policy).is_none());
        }
        for cooldown_secs in [-1, 0, MIN_COOLDOWN_SECS - 1, WINDOW_SECS + 1, i64::MAX] {
            let policy = Policy {
                cooldown_secs,
                ..POLICY
            };
            assert!(MagicLinkTokenGuard::new(1, policy).is_none());
        }
        for tenant_limit in [0, MAX_TENANT_ISSUES + 1, usize::MAX] {
            let policy = Policy {
                tenant_limit,
                ..POLICY
            };
            assert!(MagicLinkTokenGuard::new(1, policy).is_none());
        }
    }

    #[test]
    fn exact_binding_precedes_any_latch_or_clock_effect() {
        let mut guard = guard();
        let user = member(1, 1);
        let token = issue(&mut guard, user, 0);
        let mut foreign = user;
        foreign.subject.tenant_id = 2;
        for wrong in [foreign, member(1, 0), member(1, 2), member(2, 1)] {
            guard.observe_terminal(wrong, BrowserLogin, digest(&token), Terminal::Revoked);
            assert!(!guard.consume(Some(wrong), BrowserLogin, &token, PEER, i64::MAX));
        }
        guard.observe_terminal(user, NativeLogin, digest(&token), Terminal::Revoked);
        guard.observe_terminal(user, BrowserLogin, [0; 32], Terminal::Revoked);
        assert!(nonzero([0; 32]).is_none());
        assert!(!guard.consume(None, BrowserLogin, &token, PEER, 10));
        assert!(!guard.consume(Some(user), NativeLogin, &token, PEER, 10));
        let mut altered = token;
        altered[31] ^= 1;
        for wrong in [
            &[][..],
            &token[..31],
            &[0; 32],
            &[1; 33],
            &altered,
            &digest(&token),
        ] {
            assert!(!guard.consume(Some(user), BrowserLogin, wrong, PEER, 10));
        }
        assert_eq!(guard.receipts[0].terminal, None);
        assert!(guard.consume(Some(user), BrowserLogin, &token, PEER, 0));
        assert!(!guard.consume(Some(user), BrowserLogin, &token, PEER, 0));
        assert_eq!(guard.receipts[0].terminal, Some(Terminal::Consumed));
    }

    #[test]
    fn terminal_evidence_is_unconditional_and_first_observation_wins() {
        for terminal in [
            Terminal::Revoked,
            Terminal::Expired,
            Terminal::Superseded,
            Terminal::Consumed,
        ] {
            let mut guard = guard();
            let user = member(1, 1);
            let token = issue(&mut guard, user, 0);
            let disabled = Account {
                status: AccountStatus::Ineligible,
                ..user
            };
            guard.observe_terminal(disabled, BrowserLogin, digest(&token), terminal);
            for now in [-1, i64::MAX, 0] {
                assert!(!guard.consume(Some(user), BrowserLogin, &token, PEER, now));
            }
            guard.observe_terminal(user, BrowserLogin, digest(&token), Terminal::Revoked);
            guard.observe_terminal(user, BrowserLogin, digest(&token), Terminal::Consumed);
            issue(&mut guard, user, POLICY.cooldown_secs);
            assert_eq!(guard.receipts[0].terminal, Some(terminal));
        }
    }

    #[test]
    fn privileged_and_ineligible_accounts_cannot_issue_or_finish_login() {
        for status in [AccountStatus::PrivilegedAdmin, AccountStatus::Ineligible] {
            let mut guard = guard();
            let user = member(1, 1);
            let denied = Account { status, ..user };
            guard.issue(Some(denied), NativeLogin, PEER, 1, 10, |_| {
                panic!("delivery")
            });
            let token = issue(&mut guard, user, 0);
            assert!(!guard.consume(Some(denied), BrowserLogin, &token, PEER, 1));
            assert_eq!(guard.receipts[0].terminal, Some(Terminal::Consumed));
            assert!(!guard.consume(Some(user), BrowserLogin, &token, PEER, 1));
            assert_eq!(guard.last_seen, 0);
        }
    }

    #[test]
    fn ip_skew_spends_the_link_and_mapped_ipv4_is_canonical() {
        let mut guard = guard();
        let user = member(1, 1);
        let token = issue(&mut guard, user, 0);
        assert!(!guard.consume(Some(user), BrowserLogin, &token, OTHER, 0));
        assert!(!guard.consume(Some(user), BrowserLogin, &token, PEER, 0));
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        let next = issue(&mut guard, user, 60);
        assert!(guard.consume(Some(user), BrowserLogin, &next, mapped, 60));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let native = guard.mint(Some(user), NativeLogin, v6, 1, 120).unwrap();
        assert!(guard.consume(Some(user), NativeLogin, &native, v6, 120));
        for invalid in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(guard
                .mint(Some(user), NativeLogin, invalid.into(), 1, 180)
                .is_none());
        }
    }

    #[test]
    fn invalid_issue_cannot_supersede_or_advance_the_clock() {
        let mut guard = guard();
        let user = member(1, 1);
        let token = issue(&mut guard, user, 10);
        let mut foreign = user;
        foreign.subject.tenant_id = 2;
        for invalid in [None, Some(foreign), Some(member(1, 0))] {
            assert!(guard.mint(invalid, BrowserLogin, PEER, 1, 100).is_none());
        }
        for (ttl, now) in [
            (1, -1),
            (1, 9),
            (0, 100),
            (-1, 100),
            (MAX_TTL_SECS + 1, 100),
            (1, i64::MAX),
            (1, i64::MAX - 1),
            (1, i64::MAX - POLICY.cooldown_secs),
        ] {
            assert!(guard
                .mint(Some(user), BrowserLogin, PEER, ttl, now)
                .is_none());
        }
        assert_eq!(guard.sequence, 1);
        guard.sequence = u64::MAX;
        assert!(guard.mint(Some(user), BrowserLogin, PEER, 1, 100).is_none());
        assert_eq!(guard.last_seen, 10);
        assert_eq!(guard.receipts.len(), 1);
        assert!(guard.consume(Some(user), BrowserLogin, &token, PEER, 10));
    }

    #[test]
    fn ttl_is_exclusive_and_bad_clocks_only_burn_the_matching_link() {
        for (now, expected) in [
            (-1, Terminal::Consumed),
            (9, Terminal::Consumed),
            (12, Terminal::Expired),
            (i64::MAX, Terminal::Expired),
        ] {
            let policy = Policy {
                max_ttl_secs: 2,
                ..POLICY
            };
            let mut guard = MagicLinkTokenGuard::new(1, policy).unwrap();
            let user = member(1, 1);
            let other = member(2, 1);
            assert!(guard.mint(Some(user), BrowserLogin, PEER, 3, 10).is_none());
            let token = guard.mint(Some(user), BrowserLogin, PEER, 2, 10).unwrap();
            let second = guard.mint(Some(other), BrowserLogin, PEER, 2, 10).unwrap();
            assert!(!guard.consume(Some(user), BrowserLogin, &token, PEER, now));
            assert!(!guard.consume(Some(user), BrowserLogin, &token, PEER, 10));
            guard.observe_terminal(user, BrowserLogin, digest(&token), Terminal::Revoked);
            assert_eq!(guard.receipts[0].terminal, Some(expected));
            if now != 12 {
                assert!(guard.consume(Some(other), BrowserLogin, &second, PEER, 11));
            }
        }
    }

    #[test]
    fn refused_resend_cannot_reopen_a_short_lived_link_on_rollback() {
        let mut guard = guard();
        let user = member(1, 1);
        let token = guard.mint(Some(user), BrowserLogin, PEER, 1, 0).unwrap();
        assert!(guard.mint(Some(user), BrowserLogin, PEER, 1, 1).is_none());
        assert!(!guard.consume(Some(user), BrowserLogin, &token, PEER, 0));
        assert_eq!(guard.receipts[0].terminal, Some(Terminal::Expired));
        issue(&mut guard, user, POLICY.cooldown_secs);
    }

    #[test]
    fn cooldown_and_replacement_span_flows_ips_and_generations() {
        let mut guard = guard();
        let user = member(1, 1);
        let next = member(1, 2);
        let old = issue(&mut guard, user, 0);
        let unrelated = issue(&mut guard, member(2, 1), 0);
        assert!(guard.mint(Some(next), NativeLogin, OTHER, 1, 59).is_none());
        assert_eq!(guard.receipts[0].terminal, None);
        let current = guard.mint(Some(next), NativeLogin, OTHER, 300, 60).unwrap();
        assert_eq!(guard.receipts[0].terminal, Some(Terminal::Superseded));
        assert!(!guard.consume(Some(user), BrowserLogin, &old, PEER, -1));
        assert!(guard.mint(Some(user), BrowserLogin, PEER, 1, 120).is_none());
        assert!(guard.consume(Some(next), NativeLogin, &current, OTHER, 60));
        assert!(guard.consume(Some(member(2, 1)), BrowserLogin, &unrelated, PEER, 60));
        assert!(guard.mint(Some(next), BrowserLogin, PEER, 1, 119).is_none());
        let revoked = issue(&mut guard, next, 120);
        guard.observe_terminal(next, BrowserLogin, digest(&revoked), Terminal::Revoked);
        assert!(guard.mint(Some(next), BrowserLogin, PEER, 1, 179).is_none());
        issue(&mut guard, next, 180);
    }

    #[test]
    fn rolling_tenant_cap_never_evicts_live_receipts_or_blocks_another_tenant() {
        let policy = Policy {
            tenant_limit: 2,
            ..POLICY
        };
        let mut first = MagicLinkTokenGuard::new(1, policy).unwrap();
        let mut second = MagicLinkTokenGuard::new(2, policy).unwrap();
        let user = member(1, 1);
        let mut foreign = user;
        foreign.subject.tenant_id = 2;
        issue(&mut first, user, 0);
        let live = issue(&mut first, user, 60);
        assert!(first
            .mint(Some(member(2, 1)), BrowserLogin, PEER, 1, 60)
            .is_none());
        assert!(first.consume(Some(user), BrowserLogin, &live, PEER, 61));
        assert!(first
            .mint(Some(user), BrowserLogin, PEER, 1, WINDOW_SECS - 1)
            .is_none());
        issue(&mut second, foreign, 0);
        issue(&mut first, user, WINDOW_SECS);
        assert_eq!(first.receipts.len(), 2);
    }
}
