//! Process-local backscatter protection for outbound NDRs and DSNs. Share one
//! guard across tenants. Charge once per report after notification selection
//! and before enqueueing. Only `Ok(())` permits a report, sent with `MAIL FROM:<>`.
//! The caller owns trusted envelope evidence, replay protection and coordination
//! across processes and restarts.
#![forbid(unsafe_code)]

use crate::dsn_delivery_status::Origin;
pub use crate::dsn_rate_guard::{Attempt, RecipientEvidence};
use crate::inbound::loop_breaker::{self, LoopBreaker};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;

pub const MAX_EVENTS: usize = 16_384;
pub const MAX_WINDOW_SECS: i64 = 86_400;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_MAILBOX_BYTES: usize = 254;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// All three caps cover exactly (now - window_secs, now].
    pub window_secs: i64,
    pub per_tenant: usize,
    /// Across tenants and targets. Must leave room for another peer.
    pub per_peer: usize,
    /// Across peers and tenants so a single mailbox cannot be flooded.
    pub per_target: usize,
    /// Maximum number of live reports across all producers.
    pub capacity: usize,
}

/// Internal diagnostics only. Never reflect quota state in SMTP replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidLimits,
    InvalidScope,
    InvalidTime,
    ClockRegression,
    NullSender,
    UnverifiedSender,
    UnverifiedRecipients,
    InvalidMailbox,
    TargetMismatch,
    InvalidHeaders,
    Suppressed,
    TenantLimit,
    PeerLimit,
    TargetLimit,
    Capacity,
}

// A validated dot-atom mailbox cannot contain the NUL padding. Keep these
// keys private and out of Debug, with no per-address heap allocation.
type Target = [u8; MAX_MAILBOX_BYTES];

fn check_headers(headers: &[(&str, &str)]) -> Result<(), Rejection> {
    let mut remaining = MAX_HEADER_BYTES;
    let mut seen_auto = false;
    for &(name, value) in headers {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .and_then(|n| n.checked_sub(3)) // colon and CRLF, even for empty fields
            .ok_or(Rejection::InvalidHeaders)?;
        if value.chars().any(|c| {
            (c.is_control() && c != '\t')
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}' | '\u{feff}'
                )
        }) {
            return Err(Rejection::InvalidHeaders);
        }
        if name.eq_ignore_ascii_case("Auto-Submitted") {
            if seen_auto {
                return Err(Rejection::Suppressed);
            }
            seen_auto = true;
        }
    }
    Ok(())
}

fn verified_target(
    attempt: Attempt<'_>,
    headers: Option<&[(&str, &str)]>,
) -> Result<Target, Rejection> {
    let sender = attempt.original_sender;
    if matches!(sender, "" | "<>") {
        return Err(Rejection::NullSender);
    }
    if attempt.origin != Origin::AcceptedVerifiedSender {
        return Err(Rejection::UnverifiedSender);
    }
    if attempt.recipients != RecipientEvidence::Verified {
        return Err(Rejection::UnverifiedRecipients);
    }
    if sender.len() > MAX_MAILBOX_BYTES
        || attempt.rcpt_to.len() > MAX_MAILBOX_BYTES
        || sender.starts_with('<')
        || sender.trim_ascii() != sender
    {
        return Err(Rejection::InvalidMailbox);
    }
    let headers = headers.ok_or(Rejection::InvalidHeaders)?;
    check_headers(headers)?;
    // LoopBreaker validates the ASCII mailbox and field names, checks cycles
    // and handles Auto-Submitted (including unknown keywords) and bulk mail.
    let assessment =
        LoopBreaker::default()
            .check(headers, sender)
            .map_err(|error| match error {
                loop_breaker::Rejection::InvalidRecipient => Rejection::InvalidMailbox,
                loop_breaker::Rejection::InvalidHeader => Rejection::InvalidHeaders,
                _ => Rejection::Suppressed,
            })?;
    if assessment.suppress.non_delivery_report || assessment.suppress.delivery_report {
        return Err(Rejection::Suppressed);
    }
    if !sender.eq_ignore_ascii_case(attempt.rcpt_to) {
        return Err(Rejection::TargetMismatch);
    }
    let mut target = [0; MAX_MAILBOX_BYTES];
    for (slot, byte) in target.iter_mut().zip(sender.bytes()) {
        *slot = byte.to_ascii_lowercase();
    }
    Ok(target)
}

struct Event {
    expires_at: i64,
    tenant: i64,
    peer: IpAddr,
    target: Target,
}

// Every live key has at least one report in the FIFO. Refusals never create
// keys or extend deadlines, even when the peer rotates through new addresses.
pub struct BounceDsnRateGuard {
    limits: Limits,
    last_seen: i64,
    events: VecDeque<Event>,
    tenants: HashMap<i64, usize>,
    peers: HashMap<IpAddr, usize>,
    targets: HashMap<Target, usize>,
}

fn next_count<K: Eq + Hash>(
    counts: &HashMap<K, usize>,
    key: &K,
    limit: usize,
    rejection: Rejection,
) -> Result<usize, Rejection> {
    let current = counts.get(key).copied().unwrap_or(0);
    if current >= limit {
        return Err(rejection);
    }
    current.checked_add(1).ok_or(Rejection::Capacity)
}

fn release<K: Eq + Hash>(counts: &mut HashMap<K, usize>, key: &K) -> Result<(), Rejection> {
    let count = counts.get_mut(key).ok_or(Rejection::Capacity)?;
    *count = count.checked_sub(1).ok_or(Rejection::Capacity)?;
    if *count == 0 {
        counts.remove(key);
    }
    Ok(())
}

impl BounceDsnRateGuard {
    pub fn new(limits: Limits) -> Result<Self, Rejection> {
        if !(1..=MAX_WINDOW_SECS).contains(&limits.window_secs)
            || !(2..=MAX_EVENTS).contains(&limits.capacity)
            || !(1..limits.capacity).contains(&limits.per_peer)
            || !(1..=limits.capacity).contains(&limits.per_tenant)
            || !(1..=limits.capacity).contains(&limits.per_target)
        {
            return Err(Rejection::InvalidLimits);
        }
        Ok(Self {
            limits,
            last_seen: 0,
            events: VecDeque::new(),
            tenants: HashMap::new(),
            peers: HashMap::new(),
            targets: HashMap::new(),
        })
    }

    /// Supply the original socket peer and all unfolded original headers,
    /// including duplicates. Pass None if unavailable. Sample server UTC Unix
    /// seconds under the guard's lock. Even refusals fence clock rollback.
    pub fn try_acquire(
        &mut self,
        attempt: Attempt<'_>,
        peer: IpAddr,
        headers: Option<&[(&str, &str)]>,
        now_unix: i64,
    ) -> Result<(), Rejection> {
        let tenant = attempt.tenant_id;
        let peer = peer.to_canonical();
        if tenant <= 0
            || peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidScope);
        }
        if now_unix < 0 {
            return Err(Rejection::InvalidTime);
        }
        let limits = self.limits;
        let expires_at = now_unix
            .checked_add(limits.window_secs)
            .ok_or(Rejection::InvalidTime)?;
        if now_unix < self.last_seen {
            return Err(Rejection::ClockRegression);
        }
        self.last_seen = now_unix;
        let target = verified_target(attempt, headers)?;

        while let Some(event) = self.events.front() {
            if event.expires_at > now_unix {
                break;
            }
            release(&mut self.tenants, &event.tenant)?;
            release(&mut self.peers, &event.peer)?;
            release(&mut self.targets, &event.target)?;
            self.events.pop_front();
        }

        // Check every cap before growing any table, then reserve all storage
        // before charging the first dimension.
        let peers = next_count(&self.peers, &peer, limits.per_peer, Rejection::PeerLimit)?;
        let tenants = next_count(
            &self.tenants,
            &tenant,
            limits.per_tenant,
            Rejection::TenantLimit,
        )?;
        let targets = next_count(
            &self.targets,
            &target,
            limits.per_target,
            Rejection::TargetLimit,
        )?;
        if self.events.len() >= limits.capacity {
            return Err(Rejection::Capacity);
        }
        self.events
            .try_reserve(1)
            .and_then(|()| self.peers.try_reserve(1))
            .and_then(|()| self.tenants.try_reserve(1))
            .and_then(|()| self.targets.try_reserve(1))
            .map_err(|_| Rejection::Capacity)?;
        self.peers.insert(peer, peers);
        self.tenants.insert(tenant, tenants);
        self.targets.insert(target, targets);
        self.events.push_back(Event {
            expires_at,
            tenant,
            peer,
            target,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Rejection::*;

    const A: &str = "User+tag@example.test";
    const B: &str = "b@example.test";
    const C: &str = "c@example.test";

    fn limits() -> Limits {
        Limits {
            window_secs: 10,
            per_tenant: 3,
            per_peer: 2,
            per_target: 2,
            capacity: 6,
        }
    }

    fn attempt(tenant_id: i64, sender: &str) -> Attempt<'_> {
        Attempt {
            tenant_id,
            original_sender: sender,
            origin: Origin::AcceptedVerifiedSender,
            recipients: RecipientEvidence::Verified,
            rcpt_to: sender,
        }
    }

    fn peer(id: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, id])
    }

    #[test]
    fn rejects_unbounded_or_disabled_limits_and_requires_peer_headroom() {
        let valid = limits();
        for window_secs in [-1, 0, MAX_WINDOW_SECS + 1, i64::MAX] {
            assert!(matches!(
                BounceDsnRateGuard::new(Limits {
                    window_secs,
                    ..valid
                }),
                Err(InvalidLimits)
            ));
        }
        for capacity in [0, 1, MAX_EVENTS + 1, usize::MAX] {
            assert!(matches!(
                BounceDsnRateGuard::new(Limits { capacity, ..valid }),
                Err(InvalidLimits)
            ));
        }
        for n in [0, valid.capacity + 1, usize::MAX] {
            for policy in [
                Limits {
                    per_tenant: n,
                    ..valid
                },
                Limits {
                    per_peer: n,
                    ..valid
                },
                Limits {
                    per_target: n,
                    ..valid
                },
            ] {
                assert!(matches!(
                    BounceDsnRateGuard::new(policy),
                    Err(InvalidLimits)
                ));
            }
        }
        assert!(matches!(
            BounceDsnRateGuard::new(Limits {
                per_peer: valid.capacity,
                ..valid
            }),
            Err(InvalidLimits)
        ));
    }

    #[test]
    fn checks_scope_before_suppression_and_charges_only_verified_envelopes() {
        let mut guard = BounceDsnRateGuard::new(limits()).unwrap();
        let good = attempt(1, A);
        for tenant in [-1, 0] {
            assert_eq!(
                guard.try_acquire(attempt(tenant, "<>"), peer(1), None, 1),
                Err(InvalidScope)
            );
        }
        for ip in [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "ff02::1",
            "255.255.255.255",
        ] {
            assert_eq!(
                guard.try_acquire(attempt(1, ""), ip.parse().unwrap(), None, 1),
                Err(InvalidScope)
            );
        }
        let mut submit = |a| guard.try_acquire(a, peer(1), Some(&[]), 0);
        for sender in ["", "<>"] {
            assert_eq!(submit(attempt(1, sender)), Err(NullSender));
        }
        for origin in [Origin::Unverified, Origin::Rejected] {
            assert_eq!(submit(Attempt { origin, ..good }), Err(UnverifiedSender));
        }
        for recipients in [RecipientEvidence::default(), RecipientEvidence::Forged] {
            assert_eq!(
                submit(Attempt { recipients, ..good }),
                Err(UnverifiedRecipients)
            );
        }
        for rcpt_to in [B, "user@example.test", "user+tag@other.test", "a@b.test\n"] {
            assert_eq!(submit(Attempt { rcpt_to, ..good }), Err(TargetMismatch));
        }
        for bad in [
            " a@example.test",
            "<a@example.test>",
            "a..b@example.test",
            "x@-example.test",
            "a@\u{202e}b.test",
            "a@b.test\r\n",
            "a\tb@example.test",
            &"x".repeat(255),
        ] {
            assert_eq!(submit(attempt(1, bad)), Err(InvalidMailbox));
        }
        assert!(guard.events.is_empty());
        assert_eq!(guard.try_acquire(good, peer(1), Some(&[]), 0), Ok(()));
    }

    #[test]
    fn requires_bounded_original_headers_and_suppresses_automatic_mail_and_loops() {
        let mut guard = BounceDsnRateGuard::new(limits()).unwrap();
        let mut submit =
            |fields: Option<&[(&str, &str)]>| guard.try_acquire(attempt(1, A), peer(1), fields, 0);
        assert_eq!(submit(None), Err(InvalidHeaders));
        for keyword in ["auto-generated", "Auto-Replied; owner=x", "", "unknown"] {
            assert_eq!(
                submit(Some(&[("auto-SUBMITTED", keyword)])),
                Err(Suppressed)
            );
        }
        assert_eq!(
            submit(Some(&[("Auto-Submitted", "No"), ("AUTO-SUBMITTED", "no")])),
            Err(Suppressed)
        );
        for field in [
            ("Precedence", "bulk"),
            ("X-Auto-Response-Suppress", "NDR"),
            ("X-Loop", "user+TAG@EXAMPLE.TEST"),
        ] {
            assert_eq!(submit(Some(&[field])), Err(Suppressed));
        }
        for value in [
            "\0", "\r", "\n", "\u{0b}", "\u{85}", "\u{061c}", "\u{2028}", "\u{2029}", "\u{202e}",
            "\u{2066}", "\u{feff}",
        ] {
            assert_eq!(submit(Some(&[("Subject", value)])), Err(InvalidHeaders));
        }
        assert_eq!(submit(Some(&[("Bad:name", "x")])), Err(InvalidHeaders));
        let big = "a".repeat(MAX_HEADER_BYTES / 2);
        assert_eq!(
            submit(Some(&[("A", &big), ("B", &big)])),
            Err(InvalidHeaders)
        );
        assert_eq!(submit(Some(&[("Auto-Submitted", " NO ; x=y")])), Ok(()));
        assert_eq!(guard.events.len(), 1);
    }

    #[test]
    fn unfolded_tabs_are_allowed_and_still_checked_for_loops_and_suppression() {
        let mut guard = BounceDsnRateGuard::new(limits()).unwrap();
        for field in [
            ("X-Loop", "\tuser+TAG@EXAMPLE.TEST\t"),
            ("X-Auto-Response-Suppress", "OOF,\tNDR"),
        ] {
            assert_eq!(
                guard.try_acquire(attempt(1, A), peer(1), Some(&[field]), 0),
                Err(Suppressed)
            );
        }
        let fields = [("Subject", "one\ttwo"), ("Auto-Submitted", "\tno\t")];
        assert_eq!(
            guard.try_acquire(attempt(1, A), peer(1), Some(&fields), 0),
            Ok(())
        );
        assert_eq!(guard.events.len(), 1);
    }

    #[test]
    fn target_window_slides_across_tenants_peers_and_mailbox_case_variants() {
        let mut guard = BounceDsnRateGuard::new(limits()).unwrap();
        let mixed = Attempt {
            rcpt_to: "user+TAG@EXAMPLE.TEST",
            ..attempt(1, A)
        };
        assert_eq!(guard.try_acquire(mixed, peer(1), Some(&[]), 0), Ok(()));
        let mut submit =
            |t, id| guard.try_acquire(attempt(2, mixed.rcpt_to), peer(id), Some(&[]), t);
        assert_eq!(submit(8, 2), Ok(()));
        assert_eq!(submit(9, 3), Err(TargetLimit));
        assert_eq!(submit(10, 3), Ok(()));
        assert_eq!(submit(17, 4), Err(TargetLimit));
        assert_eq!(submit(18, 4), Ok(()));
    }

    #[test]
    fn one_peer_cannot_fill_the_table_by_rotating_tenants_and_targets() {
        let mut guard = BounceDsnRateGuard::new(limits()).unwrap();
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(
            guard.try_acquire(attempt(1, A), mapped, Some(&[]), 0),
            Ok(())
        );
        assert_eq!(
            guard.try_acquire(attempt(2, B), peer(1), Some(&[]), 1),
            Ok(())
        );
        for tenant in 3..1000 {
            let target = format!("user{tenant}@example.test");
            assert_eq!(
                guard.try_acquire(attempt(tenant, &target), peer(1), Some(&[]), 9),
                Err(PeerLimit)
            );
        }
        assert_eq!(guard.events.len(), 2);
        assert_eq!(guard.peers.len(), 1);
        assert_eq!(guard.targets.len(), 2);
        assert_eq!(guard.tenants.len(), 2);
        assert_eq!(
            guard.try_acquire(attempt(3, C), peer(2), Some(&[]), 9),
            Ok(())
        );
        assert_eq!(
            guard.try_acquire(attempt(3, C), peer(1), Some(&[]), 10),
            Ok(())
        );
    }

    #[test]
    fn tenant_and_capacity_refusals_neither_charge_nor_evict_live_entries() {
        let mut guard = BounceDsnRateGuard::new(Limits {
            capacity: 4,
            ..limits()
        })
        .unwrap();
        let mut submit = |t, tenant, id, target| {
            guard.try_acquire(attempt(tenant, target), peer(id), Some(&[]), t)
        };
        assert_eq!(submit(0, 1, 1, A), Ok(()));
        assert_eq!(submit(1, 1, 2, A), Ok(()));
        assert_eq!(submit(2, 1, 3, B), Ok(()));
        assert_eq!(submit(3, 1, 3, C), Err(TenantLimit));
        assert_eq!(submit(3, 2, 3, C), Ok(()));
        assert_eq!(submit(9, 3, 4, B), Err(Capacity));
        assert_eq!(submit(9, 3, 4, A), Err(TargetLimit));
        assert_eq!(submit(9, 3, 3, B), Err(PeerLimit));
        assert_eq!(submit(10, 1, 4, B), Ok(()));
        assert_eq!(submit(20, 4, 5, C), Ok(()));
        assert_eq!(guard.events.len(), 1);
        assert_eq!(guard.peers.len(), 1);
        assert_eq!(guard.tenants.len(), 1);
        assert_eq!(guard.targets.len(), 1);
    }

    #[test]
    fn invalid_time_cannot_sweep_or_poison_the_clock_and_refusals_fence_rollback() {
        let mut guard = BounceDsnRateGuard::new(Limits {
            per_target: 1,
            ..limits()
        })
        .unwrap();
        let mut submit = |t, sender| guard.try_acquire(attempt(1, sender), peer(1), Some(&[]), t);
        assert_eq!(submit(-1, "<>"), Err(InvalidTime));
        assert_eq!(submit(0, A), Ok(()));
        assert_eq!(submit(i64::MAX, A), Err(InvalidTime));
        assert_eq!(submit(5, A), Err(TargetLimit));
        assert_eq!(submit(4, B), Err(ClockRegression));
        assert_eq!(submit(7, ""), Err(NullSender));
        assert_eq!(submit(6, B), Err(ClockRegression));
        assert_eq!(submit(7, B), Ok(()));
        assert_eq!(submit(i64::MAX - 10, A), Ok(()));
        assert_eq!(submit(i64::MAX - 9, B), Err(InvalidTime));
        assert_eq!(guard.events.len(), 1);
        assert_eq!(guard.last_seen, i64::MAX - 10);
    }
}
