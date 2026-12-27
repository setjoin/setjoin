//! Serialize one guard per receiving tenant across SMTP sessions. The host
//! supplies the current generation, trusted clock, resolved recipient owner
//! and actual peer. Keep the public bypass list fixed for this generation.
//! Restore terminal evidence and policy floors before reuse after a restart.
//!
//! Defer first contact and early retries. Only Pass and Bypass clear this
//! check. Keep denials internal and enforce all other delivery checks.
#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
};

pub const MAX_BYPASS_IPS: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Tenant configuration epoch, independent of the recipient's generation.
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub min_defer_secs: i64,
    pub max_retry_secs: i64,
    pub max_triplets_per_tenant: usize,
    pub max_triplets_per_user: usize,
}

pub const LIMITS: Policy = Policy {
    min_defer_secs: 1,
    max_retry_secs: 7 * 86_400,
    max_triplets_per_tenant: 4096,
    max_triplets_per_user: 256,
};

impl Policy {
    fn validate(self, held: Self) -> Result<(), Denial> {
        if self.min_defer_secs < held.min_defer_secs
            || self.min_defer_secs > self.max_retry_secs
            || self.max_retry_secs > held.max_retry_secs
            || !(1..=held.max_triplets_per_tenant).contains(&self.max_triplets_per_tenant)
            || !(1..=held.max_triplets_per_user).contains(&self.max_triplets_per_user)
            || self.max_triplets_per_user > self.max_triplets_per_tenant
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    pub user_id: i64,
    pub peer: IpAddr,
    /// Parsed ASCII dot-atom mailboxes, without display names or brackets.
    pub envelope_sender: &'a str,
    pub envelope_recipient: &'a str,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Defer,
    Pass,
    Bypass,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Aborted,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    InvalidPeer,
    InvalidAddress,
    InvalidFingerprint,
    Capacity,
}

/// Construct in the host with setjoin-authz, url and sha2 0.10 (digest's
/// mac feature enabled by hmac). Use the local recipient principal.
#[macro_export]
macro_rules! spam_greylist_subnet_cap_guard {
    ($binding:expr, $policy:expr, $bypass:expr $(,)?) => {
        $crate::spam_greylist_subnet_cap_guard::GreylistSubnetCapGuard::with_host(
            $binding,
            $policy,
            $bypass,
            |user: &::setjoin_authz::principals::UserPrincipal, tenant_id, owner| {
                user.domain_id() == Some(tenant_id)
                    && user.user().get() == owner
                    && user.generation().0 != 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host))
                    if host.eq_ignore_ascii_case(name))
            },
            |parts| {
                use ::sha2::{Digest, Sha256};
                let mut hash = Sha256::new();
                for part in parts {
                    hash.update(part);
                }
                hash.finalize().into()
            },
            |left, right| {
                use ::sha2::{digest::CtOutput, Sha256};
                CtOutput::<Sha256>::new(left.into()) == CtOutput::new(right.into())
            },
        )
    };
}

type Fingerprint = [u8; 32];

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Key {
    owner: i64,
    fingerprint: Fingerprint,
}

pub struct GreylistSubnetCapGuard<'a, User> {
    binding: Binding,
    held_floor: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    bypass: &'a [IpAddr],
    require_direct_user: fn(&User, i64, i64) -> bool,
    is_domain: fn(&str) -> bool,
    fingerprint: fn(&[&[u8]]) -> Fingerprint,
    same_digest: fn(Fingerprint, Fingerprint) -> bool,
    first_seen: HashMap<Key, i64>,
    order: VecDeque<Key>,
    counts: HashMap<i64, usize>,
}

impl<'a, User> GreylistSubnetCapGuard<'a, User> {
    /// Trusted host macro hook. Validate the complete list before accepting
    /// any bypass. Never source callbacks from mail or client input.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy,
        bypass: &'a [IpAddr],
        require_direct_user: fn(&User, i64, i64) -> bool,
        is_domain: fn(&str) -> bool,
        fingerprint: fn(&[&[u8]]) -> Fingerprint,
        same_digest: fn(Fingerprint, Fingerprint) -> bool,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == 0 {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(LIMITS)?;
        if bypass.len() > MAX_BYPASS_IPS || !bypass.iter().copied().all(public_address) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            held_floor: policy,
            terminal: None,
            last_now: 0,
            bypass,
            require_direct_user,
            is_domain,
            fingerprint,
            same_digest,
            first_seen: HashMap::new(),
            order: VecDeque::new(),
            counts: HashMap::new(),
        })
    }

    /// Observe matching terminal evidence even without a clock or user.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked {
            Denial::Revoked
        } else if live.aborted {
            Denial::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Both retry bounds are inclusive, measured from first contact.
    /// Tightening applies to existing windows. Lower caps stop new admissions
    /// until enough entries expire. Relaxation needs a new epoch.
    pub fn check(
        &mut self,
        live: Live,
        user: &User,
        now: i64,
        delivery: Delivery<'_>,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        let owner = delivery.user_id;
        if owner <= 0 || !(self.require_direct_user)(user, self.binding.tenant_id, owner) {
            return Err(Denial::Forbidden);
        }
        let policy = live.policy;
        policy.validate(self.held_floor)?;
        if now < 0
            || now < self.last_now
            || now
                .checked_add(policy.max_retry_secs)
                .is_none_or(|end| end > MAX_UNIX_SECONDS)
        {
            return Err(Denial::InvalidClock);
        }
        let oldest = now
            .checked_sub(policy.max_retry_secs)
            .ok_or(Denial::InvalidClock)?;
        let ready = now
            .checked_sub(policy.min_defer_secs)
            .ok_or(Denial::InvalidClock)?;
        let peer = delivery.peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Denial::InvalidPeer);
        }
        let sender = mailbox(delivery.envelope_sender, self.is_domain)?;
        let recipient = mailbox(delivery.envelope_recipient, self.is_domain)?;
        let bypass = self.bypass.iter().any(|ip| ip.to_canonical() == peer);
        let key = if bypass {
            None
        } else {
            // The mapped marker survives /24 masking and cannot occur
            // in a native /56 with its low 72 bits cleared.
            let prefix = match peer {
                IpAddr::V4(ip) => ip.to_ipv6_mapped().to_bits() & (u128::MAX << 8),
                IpAddr::V6(ip) => ip.to_bits() & (u128::MAX << 72),
            };
            let fingerprint = (self.fingerprint)(&[
                &prefix.to_be_bytes(),
                sender.as_bytes(),
                b"\0",
                recipient.as_bytes(),
            ]);
            if (self.same_digest)(fingerprint, [0; 32]) {
                return Err(Denial::InvalidFingerprint);
            }
            Some(Key { owner, fingerprint })
        };

        self.last_now = now;
        self.held_floor = policy;
        self.reclaim(oldest)?;
        let Some(key) = key else {
            return Ok(Decision::Bypass);
        };
        if let Some(&first) = self.first_seen.get(&key) {
            return Ok(if first <= ready {
                Decision::Pass
            } else {
                Decision::Defer
            });
        }
        self.track(key, now)?;
        Ok(Decision::Defer)
    }

    // First-seen order is also expiry order, even when the TTL shrinks.
    // Neither rejected nor successful retries refresh the window.
    fn reclaim(&mut self, oldest: i64) -> Result<(), Denial> {
        while let Some(&key) = self.order.front() {
            if *self.first_seen.get(&key).ok_or(Denial::Capacity)? >= oldest {
                break;
            }
            let count = self.counts.get_mut(&key.owner).ok_or(Denial::Capacity)?;
            *count = count.checked_sub(1).ok_or(Denial::Capacity)?;
            if *count == 0 {
                self.counts.remove(&key.owner);
            }
            self.first_seen.remove(&key);
            self.order.pop_front();
        }
        Ok(())
    }

    fn track(&mut self, key: Key, now: i64) -> Result<(), Denial> {
        let count = self.counts.get(&key.owner).copied().unwrap_or(0);
        if self.first_seen.len() >= self.held_floor.max_triplets_per_tenant
            || count >= self.held_floor.max_triplets_per_user
        {
            return Err(Denial::Capacity);
        }
        let next = count.checked_add(1).ok_or(Denial::Capacity)?;
        self.first_seen
            .try_reserve(1)
            .map_err(|_| Denial::Capacity)?;
        self.order.try_reserve(1).map_err(|_| Denial::Capacity)?;
        if count == 0 {
            self.counts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        self.first_seen.insert(key, now);
        self.order.push_back(key);
        self.counts.insert(key.owner, next);
        Ok(())
    }
}

fn mailbox(raw: &str, is_domain: fn(&str) -> bool) -> Result<String, Denial> {
    if raw.len() > 254 {
        return Err(Denial::InvalidAddress);
    }
    let (local, domain) = raw.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || !domain.contains('.')
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !is_domain(domain)
    {
        return Err(Denial::InvalidAddress);
    }
    let mut canonical = String::new();
    canonical
        .try_reserve(raw.len())
        .map_err(|_| Denial::Capacity)?;
    canonical.push_str(raw);
    canonical.make_ascii_lowercase();
    Ok(canonical)
}

// Same public-address exclusions as the DNSBL and URIBL guards.
fn public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !ip.is_multicast()
                && !matches!(
                    ip.octets(),
                    [0 | 240..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        hash::{DefaultHasher, Hash, Hasher},
        net::Ipv4Addr,
    };
    use Decision::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: 1,
    };
    const POLICY: Policy = Policy {
        min_defer_secs: 10,
        max_retry_secs: 60,
        max_triplets_per_tenant: 8,
        max_triplets_per_user: 4,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        policy: POLICY,
        revoked: false,
        aborted: false,
    };
    const MAIL: Delivery<'static> = Delivery {
        user_id: 11,
        peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        envelope_sender: "Sender@out.test",
        envelope_recipient: "Recipient@in.test",
    };

    type Guard<'a> = GreylistSubnetCapGuard<'a, i64>;

    fn guard(bypass: &[IpAddr]) -> Result<Guard<'_>, Denial> {
        new(BINDING, POLICY, bypass)
    }

    // Stand-ins for the host's sealed user, domain parser and digest.
    fn new(binding: Binding, policy: Policy, bypass: &[IpAddr]) -> Result<Guard<'_>, Denial> {
        Guard::with_host(
            binding,
            policy,
            bypass,
            |user, tenant, owner| tenant == 7 && *user == owner,
            |name| name.to_ascii_lowercase().ends_with(".test"),
            |parts| {
                let mut hash = DefaultHasher::new();
                parts.hash(&mut hash);
                let mut key = [0; 32];
                for chunk in key.as_chunks_mut::<8>().0 {
                    *chunk = hash.finish().to_be_bytes();
                }
                key
            },
            |a, b| a == b,
        )
    }

    fn submit(g: &mut Guard<'_>, now: i64, mail: Delivery<'_>) -> Result<Decision, Denial> {
        g.check(LIVE, &mail.user_id, now, mail)
    }

    #[test]
    fn wrong_binding_cannot_observe_or_disclose_a_latch() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: 2,
                ..BINDING
            },
        ] {
            let mut g = guard(&[])?;
            if binding.tenant_id == 0 || binding.generation == 0 {
                assert!(matches!(new(binding, POLICY, &[]), Err(InvalidBinding)));
            }
            let foreign = Live {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            g.observe(LIVE)?;
            assert_eq!(
                g.observe(Live {
                    aborted: true,
                    ..LIVE
                }),
                Err(Aborted)
            );
            assert_eq!(g.check(foreign, &0, -1, MAIL), Err(InvalidBinding));
            assert_eq!(submit(&mut g, 10, MAIL), Err(Aborted));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_user_policy_clock_and_bypass() -> Result<(), Denial> {
        for (revoked, aborted, reason) in [
            (true, false, Revoked),
            (false, true, Aborted),
            (true, true, Revoked),
        ] {
            let ip = "8.8.8.8".parse().unwrap();
            let list = [ip];
            let mut g = guard(&list)?;
            let bad = Live {
                revoked,
                aborted,
                policy: Policy {
                    min_defer_secs: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(g.check(bad, &0, -1, MAIL), Err(reason));
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(submit(&mut g, i64::MAX, MAIL), Err(reason));
            assert_eq!(
                submit(&mut g, 10, Delivery { peer: ip, ..MAIL }),
                Err(reason)
            );
            assert!(g.first_seen.is_empty());
        }
        Ok(())
    }

    #[test]
    fn reject_invalid_construction_instead_of_clamping() {
        assert!(new(BINDING, LIMITS, &[]).is_ok());
        for policy in [
            Policy {
                min_defer_secs: 0,
                ..LIMITS
            },
            Policy {
                min_defer_secs: -1,
                ..LIMITS
            },
            Policy {
                min_defer_secs: 61,
                ..POLICY
            },
            Policy {
                max_retry_secs: LIMITS.max_retry_secs + 1,
                ..LIMITS
            },
            Policy {
                max_triplets_per_tenant: 0,
                ..LIMITS
            },
            Policy {
                max_triplets_per_tenant: LIMITS.max_triplets_per_tenant + 1,
                ..LIMITS
            },
            Policy {
                max_triplets_per_user: LIMITS.max_triplets_per_user + 1,
                ..LIMITS
            },
        ] {
            assert!(matches!(new(BINDING, policy, &[]), Err(InvalidPolicy)));
        }
    }

    #[test]
    fn invalid_inputs_do_not_age_windows_or_change_floors() -> Result<(), Denial> {
        let mut g = guard(&[])?;
        assert_eq!(submit(&mut g, 1, MAIL), Ok(Defer));
        let tighter = Live {
            policy: Policy {
                min_defer_secs: 12,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(g.check(tighter, &12, 100, MAIL), Err(Forbidden));
        assert_eq!(
            submit(&mut g, 100, Delivery { user_id: 0, ..MAIL }),
            Err(Forbidden)
        );
        for now in [-1, 0, MAX_UNIX_SECONDS, i64::MAX - 1, i64::MAX] {
            assert_eq!(g.check(tighter, &11, now, MAIL), Err(InvalidClock));
        }
        for policy in [
            Policy {
                min_defer_secs: 0,
                ..POLICY
            },
            Policy {
                min_defer_secs: 9,
                ..POLICY
            },
            Policy {
                min_defer_secs: 61,
                ..POLICY
            },
            Policy {
                max_retry_secs: -1,
                ..POLICY
            },
            Policy {
                max_retry_secs: 61,
                ..tighter.policy
            },
            Policy {
                max_retry_secs: i64::MAX,
                ..POLICY
            },
            Policy {
                max_triplets_per_user: 0,
                ..POLICY
            },
            Policy {
                max_triplets_per_user: 5,
                ..POLICY
            },
            Policy {
                max_triplets_per_tenant: 3,
                ..POLICY
            },
            Policy {
                max_triplets_per_tenant: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.check(Live { policy, ..LIVE }, &11, 100, MAIL),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.held_floor, POLICY);
        assert_eq!(submit(&mut g, 11, MAIL), Ok(Pass));
        Ok(())
    }

    #[test]
    fn mapped_ipv4_and_case_share_a_24_but_mailboxes_and_owners_are_distinct() -> Result<(), Denial>
    {
        let mut g = guard(&[])?;
        assert_eq!(submit(&mut g, 0, MAIL), Ok(Defer));
        let retry = Delivery {
            peer: "::ffff:192.0.2.254".parse().unwrap(),
            envelope_sender: "sender@OUT.TEST",
            envelope_recipient: "recipient@IN.TEST",
            ..MAIL
        };
        assert_eq!(submit(&mut g, 9, retry), Ok(Defer));
        assert_eq!(submit(&mut g, 10, retry), Ok(Pass));
        for other in [
            Delivery {
                peer: "192.0.3.1".parse().unwrap(),
                ..MAIL
            },
            Delivery {
                envelope_sender: "other@out.test",
                ..MAIL
            },
            Delivery {
                envelope_recipient: "other@in.test",
                ..MAIL
            },
            Delivery {
                user_id: 12,
                ..MAIL
            },
        ] {
            assert_eq!(submit(&mut g, 10, other), Ok(Defer));
        }
        assert_eq!(g.order.len(), 5);
        Ok(())
    }

    #[test]
    fn ipv6_uses_exactly_56_bits_and_retries_never_extend_ttl() -> Result<(), Denial> {
        let mut g = guard(&[])?;
        let v6 = |ip: &str| Delivery {
            peer: ip.parse().unwrap(),
            ..MAIL
        };
        let first = v6("2001:db8:1:ab00::1");
        let same = v6("2001:db8:1:abff:ffff:ffff:ffff:ffff");
        assert_eq!(submit(&mut g, 0, first), Ok(Defer));
        assert_eq!(submit(&mut g, 10, same), Ok(Pass));
        assert_eq!(submit(&mut g, 10, v6("2001:db8:1:aa00::1")), Ok(Defer));
        assert_eq!(submit(&mut g, 60, same), Ok(Pass));
        assert_eq!(submit(&mut g, 61, first), Ok(Defer));
        assert_eq!(submit(&mut g, 70, same), Ok(Defer));
        assert_eq!(submit(&mut g, 71, same), Ok(Pass));
        assert_eq!(g.order.len(), 1);
        Ok(())
    }

    #[test]
    fn tighter_retry_window_applies_to_existing_triplets_including_equality() -> Result<(), Denial>
    {
        let mut g = guard(&[])?;
        assert_eq!(submit(&mut g, 0, MAIL), Ok(Defer));
        let tight = Live {
            policy: Policy {
                min_defer_secs: 15,
                max_retry_secs: 15,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(g.check(tight, &11, 10, MAIL), Ok(Defer));
        assert_eq!(submit(&mut g, 100, MAIL), Err(InvalidPolicy));
        assert_eq!(g.check(tight, &11, 15, MAIL), Ok(Pass));
        assert_eq!(g.check(tight, &11, 16, MAIL), Ok(Defer));
        assert_eq!(g.order.len(), 1);
        Ok(())
    }

    #[test]
    fn full_table_serves_retries_and_releases_only_expired_owners() -> Result<(), Denial> {
        let mut g = guard(&[])?;
        let live = Live {
            policy: Policy {
                max_triplets_per_tenant: 2,
                max_triplets_per_user: 1,
                ..POLICY
            },
            ..LIVE
        };
        let other = Delivery {
            envelope_sender: "other@out.test",
            ..MAIL
        };
        let second = Delivery {
            user_id: 12,
            ..MAIL
        };
        let third = Delivery {
            user_id: 13,
            ..MAIL
        };
        assert_eq!(g.check(live, &11, 0, MAIL), Ok(Defer));
        assert_eq!(g.check(live, &11, 1, other), Err(Capacity));
        assert_eq!(g.check(live, &12, 5, second), Ok(Defer));
        assert_eq!(g.check(live, &13, 60, third), Err(Capacity));
        assert_eq!(g.check(live, &11, 60, MAIL), Ok(Pass));
        assert_eq!(g.check(live, &13, 61, third), Ok(Defer));
        assert!(!g.counts.contains_key(&11));
        assert_eq!(g.check(live, &12, 65, second), Ok(Pass));
        assert_eq!(g.check(live, &11, 66, other), Ok(Defer));
        assert_eq!(g.check(live, &11, 200, MAIL), Ok(Defer));
        assert_eq!(g.counts.len(), 1);
        assert_eq!(g.order.len(), 1);
        assert_eq!(g.first_seen.len(), 1);
        Ok(())
    }

    #[test]
    fn bypass_is_exact_canonical_public_ip_only() -> Result<(), Denial> {
        let list = [
            "::ffff:8.8.8.8".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ];
        let mut g = guard(&list)?;
        for peer in ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700:4700::1111"] {
            let mail = Delivery {
                peer: peer.parse().unwrap(),
                ..MAIL
            };
            assert_eq!(submit(&mut g, 10, mail), Ok(Bypass));
            assert_eq!(submit(&mut g, 9, mail), Err(InvalidClock));
            assert_eq!(g.check(LIVE, &12, 11, mail), Err(Forbidden));
            assert_eq!(
                submit(
                    &mut g,
                    11,
                    Delivery {
                        envelope_sender: "",
                        ..mail
                    }
                ),
                Err(InvalidAddress)
            );
        }
        assert!(g.first_seen.is_empty());
        for peer in ["8.8.8.9", "2606:4700:4700::1112"] {
            assert_eq!(
                submit(
                    &mut g,
                    11,
                    Delivery {
                        peer: peer.parse().unwrap(),
                        ..MAIL
                    }
                ),
                Ok(Defer)
            );
        }
        Ok(())
    }

    #[test]
    fn reject_entire_allowlist_on_special_use_or_excess_entries() {
        let public = "8.8.8.8".parse().unwrap();
        for raw in [
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2002::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
            "64:ff9b::a00:1",
        ] {
            assert!(matches!(
                guard(&[public, raw.parse().unwrap()]),
                Err(InvalidPolicy)
            ));
        }
        assert!(guard(&[public; MAX_BYPASS_IPS]).is_ok());
        assert!(matches!(
            guard(&[public; MAX_BYPASS_IPS + 1]),
            Err(InvalidPolicy)
        ));
    }

    #[test]
    fn malformed_envelopes_peers_and_missing_fingerprints_leave_no_state() -> Result<(), Denial> {
        let mut g = guard(&[])?;
        for raw in [
            "",
            "<>",
            "@in.test",
            "a..b@in.test",
            "a@-in.test",
            "a@in.test.",
            "a@in..test",
            "a@127.1",
            "a@0177.0.0.1",
            "a@0x7f.1",
            "a@[::1]",
            "a@@in.test",
            "a\r\n@in.test",
            "a\u{c}@in.test",
            "a\u{85}@in.test",
            "a\u{a0}@in.test",
            "a\u{202e}@in.test",
            "a\u{200b}@in.test",
            "a\u{115f}@in.test",
            "a\u{1160}@in.test",
            "a\u{3164}@in.test",
            "a\u{ffa0}@in.test",
            "a\u{fe0f}@in.test",
            "a\u{e0100}@in.test",
            &format!("{}@in.test", "x".repeat(65)),
            &"x".repeat(255),
        ] {
            for mail in [
                Delivery {
                    envelope_sender: raw,
                    ..MAIL
                },
                Delivery {
                    envelope_recipient: raw,
                    ..MAIL
                },
            ] {
                assert_eq!(submit(&mut g, 10, mail), Err(InvalidAddress));
            }
        }
        for peer in ["::", "::ffff:0.0.0.0", "224.0.0.1", "255.255.255.255"] {
            assert_eq!(
                submit(
                    &mut g,
                    10,
                    Delivery {
                        peer: peer.parse().unwrap(),
                        ..MAIL
                    }
                ),
                Err(InvalidPeer)
            );
        }
        g.fingerprint = |_| [0; 32];
        assert_eq!(submit(&mut g, 10, MAIL), Err(InvalidFingerprint));
        assert_eq!(g.last_now, 0);
        assert!(g.order.is_empty());
        Ok(())
    }
}
