//! In-memory preflight for external invitations. Serialize operations through
//! one guard per tenant under the lifecycle lock. Use server Unix seconds,
//! fresh guest and policy projections, and increasing server invitation IDs.
//! Invalidate outstanding invitations on state loss. The reducers still own
//! live scope checks, atomic acceptance, audit and durable revocation.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

/// Use the guest invitation default of seven fixed days as the hard limit.
pub const MAX_TTL_SECS: i64 = 7 * 86_400;
pub const MAX_DOMAINS_PER_LIST: usize = 256;
pub const MAX_PENDING_PER_TENANT: usize = 4_096;
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// All failures have the same public representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    /// Server-selected deployment partition, independent of mail routing.
    pub tenant_id: i64,
    pub host_domain_id: i64,
    pub guest_id: i64,
    pub invite_id: i64,
}

impl Binding {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.host_domain_id > 0 && self.guest_id > 0 && self.invite_id > 0
    }
}

/// Trusted guest record. Set revoked for any terminal evidence, including
/// consumption elsewhere, disablement or supersession by reinvitation.
#[derive(Clone, Copy)]
pub struct LiveInvite<'a> {
    pub binding: Binding,
    pub email: &'a str,
    pub guest_expires_at: Option<i64>,
    pub revoked: bool,
}

impl LiveInvite<'_> {
    fn expiry_limit(self) -> Result<i64, Denied> {
        match self.guest_expires_at {
            None => Ok(MAX_UTC_SECS),
            Some(end @ 0..=MAX_UTC_SECS) => Ok(end),
            Some(_) => Err(Denied),
        }
    }
}

#[derive(Clone, Copy)]
pub struct TenantPolicy<'a> {
    pub tenant_id: i64,
    pub max_ttl_secs: i64,
    /// Exact ASCII DNS names, including valid IDNA A-labels. Empty denies all.
    pub allowed_domains: &'a [&'a str],
    /// A block covers the named domain and all descendants.
    pub blocked_domains: &'a [&'a str],
}

/// Server projection of live guests.manage reach on one assignment,
/// including domain, OU and set restrictions. Never derive from request IDs.
#[derive(Clone, Copy)]
pub struct GuestReach {
    pub actor: ActorId,
    pub generation: Generation,
    pub binding: Binding,
}

/// Single-operation authority. Obtain fresh principals and guest reach
/// for each issue or administrative revocation.
pub struct Inviter(Binding);

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denied> {
    if guest
        || impersonator.is_some()
        || agent_grant.is_some()
        || user != admin
        || user.1 == Generation(0)
    {
        return Err(Denied);
    }
    Ok(())
}

impl Inviter {
    /// An ordinary member may only submit for approval. AdminPrincipal
    /// minting enforces the active assignment and SoD rules.
    pub fn authorize(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        reach: GuestReach,
    ) -> Result<Self, Denied> {
        let actor = (user.user(), user.generation());
        require_direct_user(
            actor,
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        Self::from_reach(actor, admin.enforced_domain_scope(), reach, |permission| {
            admin.require_permission(permission).is_ok()
        })
    }

    fn from_reach(
        actor: (ActorId, Generation),
        domain_scope: Option<i64>,
        reach: GuestReach,
        permitted: impl FnOnce(&str) -> bool,
    ) -> Result<Self, Denied> {
        if !reach.binding.valid()
            || actor != (reach.actor, reach.generation)
            || domain_scope.is_some_and(|id| id != reach.binding.host_domain_id)
            || !permitted("guests.manage")
        {
            return Err(Denied);
        }
        Ok(Self(reach.binding))
    }
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

type Hash = CtOutput<Sha256>;

impl TenantPolicy<'_> {
    fn validate(&self) -> Result<(), Denied> {
        if !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || self.allowed_domains.len() > MAX_DOMAINS_PER_LIST
            || self.blocked_domains.len() > MAX_DOMAINS_PER_LIST
            || !self
                .allowed_domains
                .iter()
                .chain(self.blocked_domains)
                .all(|d| valid_domain(d))
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn mailbox(&self, email: &str) -> Result<Hash, Denied> {
        self.validate()?;
        self.allowed_mailbox(email)
    }

    fn allowed_mailbox(&self, email: &str) -> Result<Hash, Denied> {
        if email.len() > 254 {
            return Err(Denied);
        }
        let (local, domain) = email.split_once('@').ok_or(Denied)?;
        if local.len() > 64
            || local.split('.').any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
            || !valid_domain(domain)
            || !self
                .allowed_domains
                .iter()
                .any(|d| domain.eq_ignore_ascii_case(d))
        {
            return Err(Denied);
        }
        let mut suffix = domain;
        loop {
            if self
                .blocked_domains
                .iter()
                .any(|d| suffix.eq_ignore_ascii_case(d))
            {
                return Err(Denied);
            }
            let Some((_, parent)) = suffix.split_once('.') else {
                break;
            };
            suffix = parent;
        }
        Ok(Hash::new(Sha256::digest(email.to_ascii_lowercase())))
    }
}

// guest_mail::credential hashes the unpadded base64url text of 32 random
// bytes. The last sextet has two zero padding bits.
fn token_hash(token: &str) -> Result<Hash, Denied> {
    if token.len() != 43
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || !token
            .as_bytes()
            .last()
            .is_some_and(|b| b"AEIMQUYcgkosw048".contains(b))
    {
        return Err(Denied);
    }
    let hash = Hash::new(Sha256::digest(token.as_bytes()));
    if hash == Hash::new(Sha256::digest([b'A'; 43])) {
        return Err(Denied);
    }
    Ok(hash)
}

struct Pending {
    binding: Binding,
    mailbox: Hash,
    token: Hash,
    ttl_secs: i64,
    expires_at: i64,
}

impl Pending {
    fn expired(
        &self,
        now: i64,
        policy: Result<&TenantPolicy<'_>, Denied>,
        guest_limit: Result<i64, Denied>,
    ) -> bool {
        now >= self.expires_at
            || policy.is_ok_and(|p| self.ttl_secs > p.max_ttl_secs)
            || guest_limit.is_ok_and(|end| self.expires_at > end)
    }
}

pub struct GuestInviteExpiryGuard {
    tenant_id: i64,
    capacity: usize,
    last_seen: i64,
    // Retire spent IDs without retaining unbounded tombstones.
    last_issued: i64,
    pending: Vec<Pending>,
}

impl GuestInviteExpiryGuard {
    pub fn new(tenant_id: i64, capacity: usize) -> Result<Self, Denied> {
        if tenant_id <= 0 || !(1..=MAX_PENDING_PER_TENANT).contains(&capacity) {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            capacity,
            last_seen: 0,
            last_issued: 0,
            pending: Vec::new(),
        })
    }

    fn retire(&mut self, binding: Binding) {
        self.pending.retain(|entry| entry.binding != binding);
        // Latch revoked IDs irreversibly so pre-issue, out-of-order, or
        // post-restart revocations cannot be re-issued with the same binding.
        self.last_issued = self.last_issued.max(binding.invite_id);
    }

    /// Idempotent even after expiry. No clock or policy can veto this fence.
    pub fn revoke(&mut self, inviter: Inviter) -> Result<(), Denied> {
        if inviter.0.tenant_id != self.tenant_id || !inviter.0.valid() {
            return Err(Denied);
        }
        self.retire(inviter.0);
        Ok(())
    }

    fn check_live(
        &mut self,
        live: LiveInvite<'_>,
        policy: &TenantPolicy<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        let binding = live.binding;
        if binding.tenant_id != self.tenant_id || !binding.valid() {
            return Err(Denied);
        }
        // Independently authenticated terminal evidence must survive even a
        // malformed presentation, stale clock or unavailable policy.
        if live.revoked {
            self.retire(binding);
            return Err(Denied);
        }
        if policy.tenant_id != self.tenant_id || !(self.last_seen..=MAX_UTC_SECS).contains(&now) {
            return Err(Denied);
        }
        Ok(())
    }

    fn advance(&mut self, now: i64) {
        self.last_seen = now;
        self.pending.retain(|entry| now < entry.expires_at);
    }

    /// Supply a fresh, unique server-generated credential. Returns the
    /// exclusive deadline. Reject requests extending past either ceiling.
    pub fn issue(
        &mut self,
        inviter: Inviter,
        live: LiveInvite<'_>,
        policy: &TenantPolicy<'_>,
        ttl_secs: i64,
        token: &str,
        now: i64,
    ) -> Result<i64, Denied> {
        if inviter.0 != live.binding || inviter.0.tenant_id != self.tenant_id {
            return Err(Denied);
        }
        self.check_live(live, policy, now)?;
        if live.binding.invite_id <= self.last_issued {
            // A rejected retry can still carry expiry evidence for the original invite.
            let validated = policy.validate().map(|()| policy);
            let guest_limit = live.expiry_limit();
            self.pending.retain(|entry| {
                entry.binding != live.binding || !entry.expired(now, validated, guest_limit)
            });
            return Err(Denied);
        }
        if !(1..=policy.max_ttl_secs).contains(&ttl_secs) {
            return Err(Denied);
        }
        let expires_at = now.checked_add(ttl_secs).ok_or(Denied)?;
        if expires_at > live.expiry_limit()? {
            return Err(Denied);
        }
        let mailbox = policy.mailbox(live.email)?;
        let token = token_hash(token)?;
        self.advance(now);
        if self.pending.len() >= self.capacity {
            return Err(Denied);
        }
        let mut duplicate = false;
        for entry in &self.pending {
            duplicate |= (entry.token == token)
                | (entry.mailbox == mailbox)
                | (entry.binding.guest_id == live.binding.guest_id);
        }
        if duplicate {
            return Err(Denied);
        }
        self.pending.try_reserve(1).map_err(|_| Denied)?;
        self.pending.push(Pending {
            binding: live.binding,
            mailbox,
            token,
            ttl_secs,
            expires_at,
        });
        self.last_issued = live.binding.invite_id;
        Ok(expires_at)
    }

    /// Consume exactly once. Recheck the current guest and domain policy
    /// before acceptance. Failed presentations cannot rewind the clock.
    pub fn redeem(
        &mut self,
        live: LiveInvite<'_>,
        policy: &TenantPolicy<'_>,
        token: &str,
        now: i64,
    ) -> Result<(), Denied> {
        self.check_live(live, policy, now)?;
        let guest_limit = live.expiry_limit();
        let validated = policy.validate().map(|()| policy);
        let mailbox = validated.and_then(|p| p.allowed_mailbox(live.email));
        let token = token_hash(token);
        let mut known_binding = false;
        let mut redeemed = false;
        // Compare both hashes for every slot, even for an unknown binding.
        // A shorter live ceiling retires only the affected invitation.
        self.pending.retain(|entry| {
            let bound = entry.binding == live.binding;
            known_binding |= bound;
            let token_matches = token.as_ref().is_ok_and(|hash| entry.token == *hash);
            let mailbox_matches = mailbox.as_ref().is_ok_and(|hash| entry.mailbox == *hash);
            let credentials = token_matches & mailbox_matches & guest_limit.is_ok();
            let expired = entry.expired(now, validated, guest_limit);
            redeemed |= bound & credentials & !expired;
            !(bound && (credentials || expired))
        });
        if known_binding && guest_limit.is_ok() && mailbox.is_ok() && token.is_ok() {
            self.advance(now);
        }
        redeemed.then_some(()).ok_or(Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        host_domain_id: 7,
        guest_id: 2,
        invite_id: 3,
    };
    const LIVE: LiveInvite<'static> = LiveInvite {
        binding: BINDING,
        email: "Guest+one@Partner.example",
        guest_expires_at: None,
        revoked: false,
    };
    const POLICY: TenantPolicy<'static> = TenantPolicy {
        tenant_id: 1,
        max_ttl_secs: 60,
        allowed_domains: &["PARTNER.example", "xn--bcher-kva.example"],
        blocked_domains: &[],
    };

    fn token() -> String {
        "Q".repeat(43)
    }

    fn issued() -> GuestInviteExpiryGuard {
        let mut guard = GuestInviteExpiryGuard::new(1, 2).unwrap();
        assert_eq!(
            guard.issue(Inviter(BINDING), LIVE, &POLICY, 60, &token(), 10),
            Ok(70)
        );
        guard
    }

    #[test]
    fn only_the_same_direct_user_and_generation_can_manage() {
        let actor = ActorId::new(1).unwrap();
        let other = ActorId::new(2).unwrap();
        let user = (actor, Generation(1));
        let stale = (actor, Generation(0));
        assert_eq!(
            require_direct_user(stale, stale, false, None, None),
            Err(Denied)
        );
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (admin, guest, impersonator, grant) in [
            ((other, Generation(1)), false, None, None),
            ((actor, Generation(2)), false, None, None),
            (user, true, None, None),
            (user, false, Some(other), None),
            (user, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(user, admin, guest, impersonator, grant),
                Err(Denied)
            );
        }
    }

    #[test]
    fn management_requires_exact_permission_and_current_guest_reach() {
        let actor = ActorId::new(9).unwrap();
        let user = (actor, Generation(1));
        let reach = GuestReach {
            actor,
            generation: Generation(1),
            binding: BINDING,
        };
        let manage = |permission: &str| permission == "guests.manage";
        assert!(Inviter::from_reach(user, Some(7), reach, manage).is_ok());
        assert!(Inviter::from_reach(user, None, reach, |p| p == "guests.view").is_err());
        assert!(Inviter::from_reach(user, Some(1), reach, manage).is_err());
        for bad in [
            GuestReach {
                generation: Generation(2),
                ..reach
            },
            GuestReach {
                actor: ActorId::new(8).unwrap(),
                ..reach
            },
            GuestReach {
                binding: Binding {
                    host_domain_id: 0,
                    ..BINDING
                },
                ..reach
            },
        ] {
            assert!(Inviter::from_reach(user, None, bad, manage).is_err());
        }
    }

    #[test]
    fn both_lists_are_strict_even_after_a_match() {
        assert!(POLICY.mailbox("a@XN--BCHER-KVA.example").is_ok());
        for invalid in [
            "",
            "localhost",
            ".example",
            "a..example",
            "a.example.",
            "-a.example",
            "a-.example",
            "a_b.example",
            "%61.example",
            "example.org:80",
            "127.1",
            "0x7f.0x1",
            "0x7f000001",
            "[::1]",
            "xn--a.example",
            "partner.\u{200b}example",
            "x.\tcom",
        ] {
            assert!(!valid_domain(invalid));
            let allowed = ["partner.example", invalid];
            let bad_allow = TenantPolicy {
                allowed_domains: &allowed,
                ..POLICY
            };
            let blocked = [invalid];
            let bad_block = TenantPolicy {
                blocked_domains: &blocked,
                ..POLICY
            };
            assert!(bad_allow.mailbox(LIVE.email).is_err());
            assert!(bad_block.mailbox(LIVE.email).is_err());
        }
        assert!(!valid_domain(&format!("{}.example", "a".repeat(64))));
        assert!(!valid_domain(&"a.".repeat(128)));
        let oversized = ["partner.example"; MAX_DOMAINS_PER_LIST + 1];
        for policy in [
            TenantPolicy {
                allowed_domains: &[],
                ..POLICY
            },
            TenantPolicy {
                allowed_domains: &oversized,
                ..POLICY
            },
            TenantPolicy {
                blocked_domains: &oversized,
                ..POLICY
            },
            TenantPolicy {
                blocked_domains: &["partner.EXAMPLE"],
                ..POLICY
            },
        ] {
            assert!(policy.mailbox(LIVE.email).is_err());
        }
    }

    #[test]
    fn exact_allow_and_label_boundary_block_with_no_header_syntax() {
        let policy = TenantPolicy {
            allowed_domains: &["a.partner.example", "notpartner.example"],
            blocked_domains: &["PARTNER.example"],
            ..POLICY
        };
        assert!(policy.mailbox("a@a.partner.example").is_err());
        assert!(policy.mailbox("a@notpartner.example").is_ok());
        for address in [
            "a@sub.partner.example",
            "a@partner.example.evil",
            "@partner.example",
            "a..b@partner.example",
            "a@@partner.example",
            "a@partner.example\r\n",
            "a\tb@partner.example",
            "x <a@partner.example>",
            "a\u{202e}@partner.example",
            "a\u{e0001}@partner.example",
            "a\u{00ad}@partner.example",
        ] {
            assert!(POLICY.mailbox(address).is_err());
        }
        assert!(POLICY
            .mailbox(&format!("{}@partner.example", "a".repeat(65)))
            .is_err());
    }

    #[test]
    fn issuance_rejects_bad_windows_without_spending_capacity_or_time() {
        let mut guard = GuestInviteExpiryGuard::new(1, 1).unwrap();
        for (max_ttl_secs, ttl, now) in [
            (0, 1, 10),
            (-1, 1, 10),
            (MAX_TTL_SECS + 1, 1, 10),
            (60, 61, 10),
            (60, 0, 10),
            (60, -1, 10),
            (60, 60, -1),
            (60, 60, i64::MAX),
        ] {
            let policy = TenantPolicy {
                max_ttl_secs,
                ..POLICY
            };
            assert_eq!(
                guard.issue(Inviter(BINDING), LIVE, &policy, ttl, &token(), now),
                Err(Denied)
            );
        }
        let short = LiveInvite {
            guest_expires_at: Some(59),
            ..LIVE
        };
        assert_eq!(
            guard.issue(Inviter(BINDING), short, &POLICY, 60, &token(), 0),
            Err(Denied)
        );
        let policy = TenantPolicy {
            max_ttl_secs: MAX_TTL_SECS,
            ..POLICY
        };
        let exact = LiveInvite {
            guest_expires_at: Some(MAX_TTL_SECS),
            ..LIVE
        };
        assert_eq!(
            guard.issue(Inviter(BINDING), exact, &policy, MAX_TTL_SECS, &token(), 0),
            Ok(MAX_TTL_SECS)
        );
    }

    #[test]
    fn invite_deadline_must_fit_the_redemption_utc_range() {
        let mut guard = GuestInviteExpiryGuard::new(1, 1).unwrap();
        let start = MAX_UTC_SECS - 60;
        assert_eq!(
            guard.issue(Inviter(BINDING), LIVE, &POLICY, 60, &token(), start + 1),
            Err(Denied)
        );
        assert_eq!(
            guard.issue(Inviter(BINDING), LIVE, &POLICY, 60, &token(), start),
            Ok(MAX_UTC_SECS)
        );
    }

    #[test]
    fn invalid_utc_times_do_not_consume_or_expire_a_pending_invite() {
        let mut guard = issued();
        let invalid = LiveInvite {
            guest_expires_at: Some(MAX_UTC_SECS + 1),
            ..LIVE
        };
        assert_eq!(guard.redeem(invalid, &POLICY, &token(), 11), Err(Denied));
        assert_eq!(
            guard.redeem(LIVE, &POLICY, &token(), MAX_UTC_SECS + 1),
            Err(Denied)
        );
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 10), Ok(()));
    }

    #[test]
    fn invalid_guest_deadline_cannot_mask_invite_expiry_or_a_tighter_policy() {
        for (end, now, max_ttl_secs) in [(-1, 70, 60), (MAX_UTC_SECS + 1, 11, 59)] {
            let mut guard = issued();
            let live = LiveInvite {
                guest_expires_at: Some(end),
                ..LIVE
            };
            let policy = TenantPolicy {
                max_ttl_secs,
                ..POLICY
            };
            assert_eq!(guard.redeem(live, &policy, &token(), now), Err(Denied));
            assert_eq!(guard.last_seen, 10);
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 69), Err(Denied));
        }
    }

    #[test]
    fn negative_guest_deadline_is_invalid_but_epoch_is_expired() {
        for end in [i64::MIN, -1, 0] {
            let mut guard = issued();
            let live = LiveInvite {
                guest_expires_at: Some(end),
                ..LIVE
            };
            assert_eq!(guard.redeem(live, &POLICY, &token(), 11), Err(Denied));
            if end < 0 {
                assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 10), Ok(()));
            } else {
                assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 12), Err(Denied));
            }
        }
    }

    #[test]
    fn malformed_or_wrong_tokens_never_consume_or_disclose() {
        let mut guard = issued();
        for bad in [
            "".into(),
            "A".repeat(43),
            "Q".repeat(44),
            "Q".repeat(42),
            "B".repeat(43),
            format!("{}\nA", "a".repeat(41)),
        ] {
            assert!(token_hash(&bad).is_err());
            assert_eq!(guard.redeem(LIVE, &POLICY, &bad, 11), Err(Denied));
        }
        for bad in [
            format!("A{}", "Q".repeat(42)),
            format!("{}A", "Q".repeat(42)),
        ] {
            let result = guard.redeem(LIVE, &POLICY, &bad, 12);
            assert_eq!(format!("{result:?}"), "Err(Denied)");
        }
        let wrong = LiveInvite {
            email: "other@partner.example",
            ..LIVE
        };
        assert_eq!(guard.redeem(wrong, &POLICY, &token(), 12), Err(Denied));
        let same = LiveInvite {
            email: "guest+ONE@PARTNER.EXAMPLE",
            ..LIVE
        };
        assert_eq!(guard.redeem(same, &POLICY, &token(), 12), Ok(()));
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 12), Err(Denied));
        assert_eq!(
            guard.issue(Inviter(BINDING), LIVE, &POLICY, 60, &token(), 12),
            Err(Denied)
        );
    }

    #[test]
    fn clock_is_monotonic_even_after_failed_redemption_and_expiry_is_exclusive() {
        let mut guard = issued();
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), -1), Err(Denied));
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 9), Err(Denied));
        assert_eq!(
            guard.redeem(LIVE, &POLICY, &"M".repeat(43), 69),
            Err(Denied)
        );
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 68), Err(Denied));
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 69), Ok(()));
        let mut expired = issued();
        assert_eq!(expired.redeem(LIVE, &POLICY, &token(), 70), Err(Denied));
        assert_eq!(expired.redeem(LIVE, &POLICY, &token(), 69), Err(Denied));
    }

    #[test]
    fn live_policy_is_rechecked_and_a_shorter_ceiling_cannot_be_undone() {
        for policy in [
            TenantPolicy {
                max_ttl_secs: i64::MAX,
                ..POLICY
            },
            TenantPolicy {
                allowed_domains: &[],
                ..POLICY
            },
            TenantPolicy {
                blocked_domains: &["partner.example"],
                ..POLICY
            },
        ] {
            assert_eq!(issued().redeem(LIVE, &policy, &token(), 11), Err(Denied));
        }
        for (live, policy) in [
            (
                LIVE,
                TenantPolicy {
                    max_ttl_secs: 59,
                    ..POLICY
                },
            ),
            (
                LiveInvite {
                    guest_expires_at: Some(69),
                    ..LIVE
                },
                POLICY,
            ),
        ] {
            let mut guard = issued();
            assert_eq!(guard.redeem(live, &policy, &token(), 11), Err(Denied));
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 11), Err(Denied));
        }
    }

    #[test]
    fn malformed_token_cannot_hide_a_shorter_invite_ceiling() {
        let shortened = LiveInvite {
            guest_expires_at: Some(69),
            ..LIVE
        };
        let stricter = TenantPolicy {
            max_ttl_secs: 59,
            ..POLICY
        };
        for (live, policy) in [(shortened, POLICY), (LIVE, stricter)] {
            let mut guard = issued();
            assert_eq!(guard.redeem(live, &policy, "", 11), Err(Denied));
            assert_eq!(guard.last_seen, 10);
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 12), Err(Denied));
        }
    }

    #[test]
    fn domain_denial_cannot_hide_a_shorter_ceiling() {
        let blocked = TenantPolicy {
            blocked_domains: &["partner.example"],
            ..POLICY
        };
        let stricter = TenantPolicy {
            max_ttl_secs: 59,
            ..blocked
        };
        let shortened = LiveInvite {
            guest_expires_at: Some(69),
            ..LIVE
        };
        for (live, policy) in [(shortened, blocked), (LIVE, stricter)] {
            let mut guard = issued();
            assert_eq!(guard.redeem(live, &policy, &token(), 11), Err(Denied));
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 12), Err(Denied));
        }
        let mut guard = issued();
        assert_eq!(guard.redeem(LIVE, &blocked, &token(), 11), Err(Denied));
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 12), Ok(()));
    }

    #[test]
    fn empty_allowlist_cannot_hide_expiry_or_a_shorter_ceiling() {
        let empty = TenantPolicy {
            allowed_domains: &[],
            ..POLICY
        };
        for (max_ttl_secs, now) in [(60, 70), (59, 11)] {
            let mut guard = issued();
            let policy = TenantPolicy {
                max_ttl_secs,
                ..empty
            };
            assert_eq!(guard.redeem(LIVE, &policy, &token(), now), Err(Denied));
            assert_eq!(guard.last_seen, 10);
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 69), Err(Denied));
        }
        let mut guard = issued();
        assert_eq!(guard.redeem(LIVE, &empty, &token(), 11), Err(Denied));
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 12), Ok(()));
    }

    #[test]
    fn malformed_policy_cannot_mask_invite_expiry_or_a_shorter_guest_deadline() {
        let malformed = TenantPolicy {
            allowed_domains: &["partner.example", "bad..example"],
            max_ttl_secs: 59,
            ..POLICY
        };
        let shortened = LiveInvite {
            guest_expires_at: Some(69),
            ..LIVE
        };
        for (live, now) in [(LIVE, 70), (shortened, 11)] {
            let mut guard = issued();
            assert_eq!(guard.redeem(live, &malformed, &token(), now), Err(Denied));
            assert_eq!(guard.last_seen, 10);
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 69), Err(Denied));
        }
        let mut guard = issued();
        assert_eq!(guard.redeem(LIVE, &malformed, &token(), 11), Err(Denied));
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 12), Ok(()));
    }

    #[test]
    fn malformed_token_at_expiry_cannot_reopen_the_invite_on_clock_rollback() {
        let mut guard = issued();
        assert_eq!(guard.redeem(LIVE, &POLICY, "", 70), Err(Denied));
        assert_eq!(guard.last_seen, 10);
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 69), Err(Denied));
    }

    #[test]
    fn rejected_issue_retry_cannot_hide_expiry_or_a_shorter_ceiling() {
        let shortened = LiveInvite {
            guest_expires_at: Some(69),
            ..LIVE
        };
        let stricter = TenantPolicy {
            max_ttl_secs: 59,
            ..POLICY
        };
        for (live, policy, now) in [
            (LIVE, POLICY, 70),
            (shortened, POLICY, 11),
            (LIVE, stricter, 11),
        ] {
            let mut guard = issued();
            assert_eq!(
                guard.issue(Inviter(BINDING), live, &policy, 1, &"M".repeat(43), now),
                Err(Denied)
            );
            assert_eq!(guard.last_seen, 10);
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 69), Err(Denied));
        }
    }

    #[test]
    fn rejected_issue_retry_only_retires_an_expired_exact_binding() {
        let mut guard = issued();
        let foreign = Binding {
            guest_id: 4,
            ..BINDING
        };
        for (binding, now) in [(foreign, 70), (BINDING, 69)] {
            let live = LiveInvite { binding, ..LIVE };
            assert_eq!(
                guard.issue(Inviter(binding), live, &POLICY, 1, &"M".repeat(43), now),
                Err(Denied)
            );
        }
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 69), Ok(()));
    }

    #[test]
    fn matching_revocation_always_wins_and_cannot_be_reissued() {
        let revoked = LiveInvite {
            revoked: true,
            email: "",
            ..LIVE
        };
        let invalid = TenantPolicy {
            max_ttl_secs: -1,
            ..POLICY
        };
        for now in [-1, 9, 10, 70, i64::MAX] {
            let mut guard = issued();
            assert_eq!(guard.redeem(revoked, &invalid, "", now), Err(Denied));
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 10), Err(Denied));
            let mut guard = issued();
            assert_eq!(
                guard.issue(Inviter(BINDING), revoked, &invalid, 0, "", now),
                Err(Denied)
            );
            assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 10), Err(Denied));
        }
        let mut guard = issued();
        assert_eq!(guard.revoke(Inviter(BINDING)), Ok(()));
        assert_eq!(guard.revoke(Inviter(BINDING)), Ok(()));
        assert_eq!(
            guard.issue(Inviter(BINDING), LIVE, &POLICY, 60, &token(), 10),
            Err(Denied)
        );
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 10), Err(Denied));
    }

    #[test]
    fn foreign_evidence_does_not_burn_the_invite_or_advance_tenant_time() {
        let mut guard = issued();
        let foreign = TenantPolicy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.redeem(LIVE, &foreign, &token(), i64::MAX),
            Err(Denied)
        );
        for binding in [
            Binding {
                host_domain_id: 8,
                ..BINDING
            },
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                invite_id: 4,
                ..BINDING
            },
            Binding {
                guest_id: 3,
                ..BINDING
            },
        ] {
            let other = LiveInvite { binding, ..LIVE };
            assert_eq!(guard.redeem(other, &POLICY, &token(), 70), Err(Denied));
            assert_eq!(guard.last_seen, 10);
            let revoked = LiveInvite {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(
                guard.redeem(revoked, &POLICY, &token(), i64::MAX),
                Err(Denied)
            );
            assert_eq!(
                guard.issue(Inviter(binding), LIVE, &POLICY, 1, &token(), 60),
                Err(Denied)
            );
        }
        assert_eq!(guard.redeem(LIVE, &POLICY, &token(), 10), Ok(()));
    }

    #[test]
    fn tenant_caps_and_case_folded_mailbox_and_token_uniqueness() {
        for (tenant, capacity) in [(0, 1), (1, 0), (1, MAX_PENDING_PER_TENANT + 1)] {
            assert!(GuestInviteExpiryGuard::new(tenant, capacity).is_err());
        }
        let mut guard = issued();
        let binding = Binding {
            guest_id: 4,
            invite_id: 4,
            ..BINDING
        };
        let duplicate = LiveInvite {
            binding,
            email: "guest+ONE@partner.EXAMPLE",
            ..LIVE
        };
        let unique = LiveInvite {
            email: "b@partner.example",
            ..duplicate
        };
        let second = "M".repeat(43);
        assert_eq!(
            guard.issue(Inviter(binding), duplicate, &POLICY, 1, &second, 10),
            Err(Denied)
        );
        assert_eq!(
            guard.issue(Inviter(binding), unique, &POLICY, 1, &token(), 10),
            Err(Denied)
        );
        assert_eq!(
            guard.issue(Inviter(binding), unique, &POLICY, 1, &second, 10),
            Ok(11)
        );
        assert_eq!(guard.redeem(unique, &POLICY, &token(), 10), Err(Denied));
        assert_eq!(guard.redeem(LIVE, &POLICY, &second, 10), Err(Denied));
        let next = Binding {
            guest_id: 5,
            invite_id: 5,
            ..BINDING
        };
        let third = LiveInvite {
            binding: next,
            email: "c@partner.example",
            ..LIVE
        };
        assert_eq!(
            guard.issue(Inviter(next), third, &POLICY, 1, &"Y".repeat(43), 10),
            Err(Denied)
        );
        let mut other = GuestInviteExpiryGuard::new(2, 1).unwrap();
        let foreign = Binding {
            tenant_id: 2,
            ..BINDING
        };
        let live = LiveInvite {
            binding: foreign,
            ..LIVE
        };
        let policy = TenantPolicy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            other.issue(Inviter(foreign), live, &policy, 1, &token(), 0),
            Ok(1)
        );
        assert_eq!(
            guard.issue(Inviter(next), third, &POLICY, 1, &"Y".repeat(43), 11),
            Ok(12)
        );
    }

    #[test]
    fn pre_issue_revoke_latches_id_and_invalid_redeem_does_not_advance_clock() {
        let mut guard = GuestInviteExpiryGuard::new(1, 2).unwrap();
        let future = Binding {
            invite_id: 7,
            ..BINDING
        };
        let future_live = LiveInvite {
            binding: future,
            ..LIVE
        };
        assert_eq!(guard.revoke(Inviter(future)), Ok(()));
        assert_eq!(
            guard.issue(Inviter(future), future_live, &POLICY, 1, &token(), 10),
            Err(Denied)
        );
        let after = Binding {
            invite_id: 8,
            ..BINDING
        };
        let after_live = LiveInvite {
            binding: after,
            ..LIVE
        };
        let wrong_inviter = Inviter(future);
        let revoked_live = LiveInvite {
            revoked: true,
            ..after_live
        };
        assert_eq!(
            guard.issue(wrong_inviter, revoked_live, &POLICY, 1, &token(), 10),
            Err(Denied)
        );
        assert_eq!(
            guard.issue(Inviter(after), after_live, &POLICY, 10, &token(), 10),
            Ok(20)
        );
        let bad_policy = TenantPolicy {
            max_ttl_secs: -1,
            ..POLICY
        };
        assert_eq!(
            guard.redeem(after_live, &bad_policy, &token(), i64::MAX),
            Err(Denied)
        );
        assert_eq!(guard.redeem(after_live, &POLICY, &token(), 11), Ok(()));
    }
}
