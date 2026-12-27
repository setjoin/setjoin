//! Process-local RCPT TO admission. Share one guard across sessions and tenants.
//! Create a fresh Message on MAIL and discard it on reset or completion. Neither
//! reset nor disconnect refunds hourly charges. Restart loses this history.
//!
//! Sample monotonic seconds under the guard's lock. Release it for directory
//! lookup and any connector tarpit delay. Only try_rcpt returning Ok authorizes
//! appending a recipient. Keep the listener's independent wire and DSN limits.
#![forbid(unsafe_code)]

use crate::inbound::loop_breaker::LoopBreaker;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

pub const MAX_RECIPIENTS: usize = 1000;
pub const MAX_EVENTS: usize = 16_384;
const HOUR_SECS: i64 = 3600;
const MAX_MAILBOX_BYTES: usize = 254;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Distinct accepted recipients across the entire envelope.
    pub per_message: usize,
    /// Accepted recipients and confirmed misses across all peers.
    pub per_tenant_per_hour: usize,
    /// Same charges across all tenants for one canonical socket peer.
    pub per_peer_per_hour: usize,
    /// Start delaying refusals on this peer's Nth live miss.
    pub invalid_threshold: usize,
    /// Global live event bound. Each tenant and peer must leave headroom.
    pub capacity: usize,
}

/// Trusted resolution of this exact recipient within the routed tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup {
    Found,
    Missing,
    Failed,
}

/// Internal diagnostics only. Keep quota and directory details off the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidLimits,
    InvalidScope,
    InvalidTime,
    ClockRegression,
    InvalidMailbox,
    LookupFailed,
    UnknownRecipient,
    /// Delay the negative reply using the connector's bounded tarpit policy.
    Tarpit,
    /// Already admitted for this envelope. Do not append a second copy.
    Duplicate,
    MessageLimit,
    PeerLimit,
    TenantLimit,
    Capacity,
}

// NUL cannot occur in a valid mailbox. Keep addresses out of Debug and out
// of the shared ledger. The message alone owns this bounded deduplication set.
type Mailbox = [u8; MAX_MAILBOX_BYTES];

fn mailbox(address: &str) -> Result<Mailbox, Rejection> {
    // LoopBreaker accepts outer whitespace and angle brackets in headers.
    // Require its bare ASCII dot-atom and DNS-label profile here.
    if address.len() > MAX_MAILBOX_BYTES
        || address.starts_with('<')
        || address.trim_ascii() != address
        || LoopBreaker::default().check(&[], address).is_err()
    {
        return Err(Rejection::InvalidMailbox);
    }
    let (_, domain) = address.split_once('@').ok_or(Rejection::InvalidMailbox)?;
    // reqwest re-exports Url. HTTPS uses the same host parser as
    // url::Host::parse, after the label checks have excluded URL syntax.
    let url =
        reqwest::Url::parse(&format!("https://{domain}")).map_err(|_| Rejection::InvalidMailbox)?;
    if !url
        .domain()
        .is_some_and(|name| name.eq_ignore_ascii_case(domain))
    {
        return Err(Rejection::InvalidMailbox);
    }

    let mut key = [0; MAX_MAILBOX_BYTES];
    for (slot, byte) in key.iter_mut().zip(address.bytes()) {
        *slot = byte.to_ascii_lowercase();
    }
    Ok(key)
}

pub struct Message {
    peer: IpAddr,
    accepted: HashMap<Mailbox, i64>,
}

impl Message {
    /// Supply the trusted socket address without a port or HELO claims.
    pub fn new(peer: IpAddr) -> Result<Self, Rejection> {
        let peer = peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidScope);
        }
        Ok(Self {
            peer,
            accepted: HashMap::new(),
        })
    }
}

#[derive(Clone, Copy, Default)]
struct PeerUsage {
    total: usize,
    misses: usize,
}

struct Event {
    expires_at: i64,
    tenant: i64,
    peer: IpAddr,
    missing: bool,
}

struct CheckedRcpt {
    key: Mailbox,
    expires_at: i64,
    tenant_count: usize,
    peer_usage: PeerUsage,
}

/// Each indexed tenant and peer owns at least one event in the expiry FIFO.
/// Expiration removes idle keys. The global event bound also bounds every
/// counter, so incrementing a counter below its limit cannot overflow.
pub struct RcptLimitWindowGuard {
    limits: Limits,
    last_seen: i64,
    events: VecDeque<Event>,
    tenants: HashMap<i64, usize>,
    peers: HashMap<IpAddr, PeerUsage>,
}

impl RcptLimitWindowGuard {
    pub fn new(limits: Limits) -> Result<Self, Rejection> {
        if !(1..=MAX_RECIPIENTS).contains(&limits.per_message)
            || !(2..=MAX_EVENTS).contains(&limits.capacity)
            || !(1..limits.capacity).contains(&limits.per_tenant_per_hour)
            || !(1..limits.capacity).contains(&limits.per_peer_per_hour)
            || !(1..=limits.per_peer_per_hour).contains(&limits.invalid_threshold)
        {
            return Err(Rejection::InvalidLimits);
        }
        Ok(Self {
            limits,
            last_seen: 0,
            events: VecDeque::new(),
            tenants: HashMap::new(),
            peers: HashMap::new(),
        })
    }

    fn expire(&mut self, now: i64) -> Result<(), Rejection> {
        while let Some(event) = self.events.front() {
            if event.expires_at > now {
                break;
            }
            let tenant = self
                .tenants
                .get_mut(&event.tenant)
                .ok_or(Rejection::Capacity)?;
            let peer = self.peers.get_mut(&event.peer).ok_or(Rejection::Capacity)?;
            let remaining = tenant.checked_sub(1).ok_or(Rejection::Capacity)?;
            let total = peer.total.checked_sub(1).ok_or(Rejection::Capacity)?;
            let misses = peer
                .misses
                .checked_sub(usize::from(event.missing))
                .filter(|&n| n <= total)
                .ok_or(Rejection::Capacity)?;

            *tenant = remaining;
            *peer = PeerUsage { total, misses };
            if remaining == 0 {
                self.tenants.remove(&event.tenant);
            }
            if total == 0 {
                self.peers.remove(&event.peer);
            }
            self.events.pop_front();
        }
        Ok(())
    }

    // A valid observation fences rollback even when a quota denies the RCPT.
    // Invalid scope, address or deadline must never age out another peer.
    fn check(
        &mut self,
        message: &Message,
        tenant: i64,
        address: &str,
        now: i64,
    ) -> Result<CheckedRcpt, Rejection> {
        if tenant <= 0 {
            return Err(Rejection::InvalidScope);
        }
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        let expires_at = now.checked_add(HOUR_SECS).ok_or(Rejection::InvalidTime)?;
        if now < self.last_seen {
            return Err(Rejection::ClockRegression);
        }
        let key = mailbox(address)?;
        let previous = message.accepted.get(&key);
        if previous.is_some_and(|&owner| owner != tenant) {
            return Err(Rejection::InvalidScope);
        }

        self.last_seen = now;
        self.expire(now)?;
        let peer_usage = self.peers.get(&message.peer).copied().unwrap_or_default();
        if peer_usage.misses >= self.limits.invalid_threshold {
            return Err(Rejection::Tarpit);
        }
        if previous.is_some() {
            return Err(Rejection::Duplicate);
        }
        if message.accepted.len() >= self.limits.per_message {
            return Err(Rejection::MessageLimit);
        }
        if peer_usage.total >= self.limits.per_peer_per_hour {
            return Err(Rejection::PeerLimit);
        }
        let tenant_count = self.tenants.get(&tenant).copied().unwrap_or(0);
        if tenant_count >= self.limits.per_tenant_per_hour {
            return Err(Rejection::TenantLimit);
        }
        if self.events.len() >= self.limits.capacity {
            return Err(Rejection::Capacity);
        }
        Ok(CheckedRcpt {
            key,
            expires_at,
            tenant_count,
            peer_usage,
        })
    }

    /// Optional early refusal before lookup. Use the positive tenant ID from
    /// trusted routing and a bare envelope mailbox. This reserves no capacity.
    pub fn preflight(
        &mut self,
        message: &Message,
        tenant: i64,
        address: &str,
        now: i64,
    ) -> Result<(), Rejection> {
        self.check(message, tenant, address, now).map(|_| ())
    }

    /// Recheck after lookup. Charge each newly admitted address and every
    /// confirmed miss in (now - 3600, now]. A miss never takes a message slot.
    /// Once tarpitted, further probes cannot extend the penalty.
    pub fn try_rcpt(
        &mut self,
        message: &mut Message,
        tenant: i64,
        address: &str,
        lookup: Lookup,
        now: i64,
    ) -> Result<(), Rejection> {
        let checked = self.check(message, tenant, address, now)?;
        let missing = match lookup {
            Lookup::Found => false,
            Lookup::Missing => true,
            Lookup::Failed => return Err(Rejection::LookupFailed),
        };
        let peer = message.peer;
        let mut usage = checked.peer_usage;
        let next = checked
            .tenant_count
            .checked_add(1)
            .ok_or(Rejection::Capacity)?;
        usage.total = usage.total.checked_add(1).ok_or(Rejection::Capacity)?;
        if missing {
            usage.misses = usage.misses.checked_add(1).ok_or(Rejection::Capacity)?;
        }

        // Reserve every growing collection before committing any charge.
        self.events
            .try_reserve(1)
            .and_then(|()| {
                self.tenants
                    .try_reserve(usize::from(checked.tenant_count == 0))
            })
            .and_then(|()| {
                self.peers
                    .try_reserve(usize::from(checked.peer_usage.total == 0))
            })
            .and_then(|()| message.accepted.try_reserve(usize::from(!missing)))
            .map_err(|_| Rejection::Capacity)?;
        self.events.push_back(Event {
            expires_at: checked.expires_at,
            tenant,
            peer,
            missing,
        });
        self.tenants.insert(tenant, next);
        self.peers.insert(peer, usage);
        if missing {
            return Err(if usage.misses >= self.limits.invalid_threshold {
                Rejection::Tarpit
            } else {
                Rejection::UnknownRecipient
            });
        }
        message.accepted.insert(checked.key, tenant);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Lookup::*;
    use Rejection::*;

    const A: &str = "First.Last+tag@example.test";
    const B: &str = "b@example.test";
    const C: &str = "c@example.test";

    fn limits() -> Limits {
        Limits {
            per_message: 2,
            per_tenant_per_hour: 4,
            per_peer_per_hour: 3,
            invalid_threshold: 2,
            capacity: 6,
        }
    }

    fn message(id: u8) -> Message {
        Message::new(IpAddr::from([192, 0, 2, id])).unwrap()
    }

    #[test]
    fn rejects_disabled_unbounded_and_starving_limits() {
        let base = limits();
        let invalid = |value| {
            assert!(matches!(
                RcptLimitWindowGuard::new(value),
                Err(InvalidLimits)
            ));
        };
        for capacity in [0, 1, MAX_EVENTS + 1, usize::MAX] {
            invalid(Limits { capacity, ..base });
        }
        for per_message in [0, MAX_RECIPIENTS + 1, usize::MAX] {
            invalid(Limits {
                per_message,
                ..base
            });
        }
        for n in [0, base.capacity, base.capacity + 1, usize::MAX] {
            invalid(Limits {
                per_tenant_per_hour: n,
                ..base
            });
            invalid(Limits {
                per_peer_per_hour: n,
                ..base
            });
        }
        for invalid_threshold in [0, base.per_peer_per_hour + 1, usize::MAX] {
            invalid(Limits {
                invalid_threshold,
                ..base
            });
        }
        for ip in [
            "0.0.0.0",
            "::",
            "ff02::1",
            "224.0.0.1",
            "255.255.255.255",
            "::ffff:0.0.0.0",
        ] {
            assert!(matches!(
                Message::new(ip.parse().unwrap()),
                Err(InvalidScope)
            ));
        }
    }

    #[test]
    fn dedup_folds_both_parts_and_preserves_tags_dots_and_envelope_lifetime() {
        let mut guard = RcptLimitWindowGuard::new(limits()).unwrap();
        let mut mail = message(1);
        assert_eq!(guard.try_rcpt(&mut mail, 1, A, Found, 0), Ok(()));
        let alias = "first.LAST+TAG@EXAMPLE.test";
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, alias, Found, 1),
            Err(Duplicate)
        );
        assert_eq!(
            guard.try_rcpt(&mut mail, 2, alias, Found, 2),
            Err(InvalidScope)
        );
        assert_eq!(
            guard.try_rcpt(&mut mail, 2, "first.last@example.test", Found, 2),
            Ok(())
        );
        assert_eq!(guard.try_rcpt(&mut mail, 2, B, Found, 2), Err(MessageLimit));
        assert_eq!(guard.events.len(), 2);
        assert_ne!(mailbox(A), mailbox("firstlast+tag@example.test"));
        assert_eq!(guard.try_rcpt(&mut message(1), 1, A, Found, 3), Ok(()));
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, alias, Found, 3603),
            Err(Duplicate)
        );
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, B, Found, 3603),
            Err(MessageLimit)
        );
        assert!(guard.events.is_empty());
    }

    #[test]
    fn preflight_is_advisory_and_peer_cannot_rotate_tenants_or_ip_forms() {
        let mut guard = RcptLimitWindowGuard::new(limits()).unwrap();
        let mut pending = Message::new("::ffff:192.0.2.1".parse().unwrap()).unwrap();
        assert_eq!(guard.preflight(&pending, 4, A, 0), Ok(()));
        assert!(guard.events.is_empty());
        for tenant in 1..=3 {
            assert_eq!(guard.try_rcpt(&mut message(1), tenant, A, Found, 0), Ok(()));
        }
        assert_eq!(guard.try_rcpt(&mut pending, 4, A, Found, 1), Err(PeerLimit));
        assert!(pending.accepted.is_empty());
        assert!(!guard.tenants.contains_key(&4));
        assert_eq!(guard.try_rcpt(&mut message(2), 4, A, Found, 1), Ok(()));
        assert_eq!(guard.peers.len(), 2);
    }

    #[test]
    fn tenant_limit_leaves_room_and_full_ledger_never_evicts_live_entries() {
        let mut guard = RcptLimitWindowGuard::new(limits()).unwrap();
        for id in 1..=4 {
            assert_eq!(guard.try_rcpt(&mut message(id), 1, A, Found, 0), Ok(()));
        }
        let mut next = message(5);
        assert_eq!(
            guard.try_rcpt(&mut next, 1, B, Missing, 1),
            Err(TenantLimit)
        );
        assert!(!guard.peers.contains_key(&next.peer));
        assert_eq!(
            guard.try_rcpt(&mut next, 2, B, Missing, 1),
            Err(UnknownRecipient)
        );
        assert_eq!(guard.try_rcpt(&mut next, 2, B, Found, 2), Ok(()));
        for id in 6..=100 {
            assert_eq!(
                guard.try_rcpt(&mut message(id), 3, A, Found, 3599),
                Err(Capacity)
            );
        }
        assert_eq!(
            (guard.events.len(), guard.tenants.len(), guard.peers.len()),
            (6, 2, 5)
        );
        assert_eq!(guard.preflight(&next, 3, A, 3600), Ok(()));
        assert_eq!(
            (guard.events.len(), guard.tenants.len(), guard.peers.len()),
            (2, 1, 1)
        );
        assert_eq!(guard.preflight(&next, 3, A, 3602), Ok(()));
        assert!(guard.events.is_empty() && guard.tenants.is_empty() && guard.peers.is_empty());
    }

    #[test]
    fn exact_sliding_hour_for_each_charge_and_refusals_fence_rollback() {
        let mut guard = RcptLimitWindowGuard::new(Limits {
            per_peer_per_hour: 2,
            per_tenant_per_hour: 2,
            ..limits()
        })
        .unwrap();
        let mut mail = message(1);
        assert_eq!(guard.try_rcpt(&mut mail, 1, A, Found, 100), Ok(()));
        assert_eq!(guard.try_rcpt(&mut mail, 1, B, Found, 3599), Ok(()));
        let mut fresh = message(1);
        assert_eq!(
            guard.try_rcpt(&mut fresh, 2, C, Found, 3600),
            Err(PeerLimit)
        );
        assert_eq!(
            guard.try_rcpt(&mut message(2), 1, A, Found, 3699),
            Err(TenantLimit)
        );
        assert_eq!(guard.preflight(&fresh, 2, C, 3698), Err(ClockRegression));
        assert_eq!(guard.try_rcpt(&mut fresh, 1, C, Found, 3700), Ok(()));
        assert_eq!(
            guard.try_rcpt(&mut fresh, 1, B, Found, 7198),
            Err(PeerLimit)
        );
        assert_eq!(guard.try_rcpt(&mut fresh, 1, B, Found, 7199), Ok(()));
    }

    #[test]
    fn repeated_misses_tarpit_peer_across_resets_without_refreshing_penalty() {
        let mut guard = RcptLimitWindowGuard::new(limits()).unwrap();
        let mut mail = message(1);
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, A, Failed, 0),
            Err(LookupFailed)
        );
        assert!(guard.events.is_empty());
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, A, Missing, 0),
            Err(UnknownRecipient)
        );
        assert_eq!(guard.try_rcpt(&mut mail, 1, A, Missing, 5), Err(Tarpit));
        assert!(mail.accepted.is_empty());
        let mut fresh = message(1);
        assert_eq!(guard.preflight(&fresh, 2, B, 6), Err(Tarpit));
        assert_eq!(guard.try_rcpt(&mut fresh, 2, B, Found, 7), Err(Tarpit));
        assert_eq!(guard.try_rcpt(&mut message(2), 1, B, Found, 8), Ok(()));
        assert_eq!(guard.try_rcpt(&mut fresh, 2, C, Missing, 3599), Err(Tarpit));
        assert_eq!(guard.events.len(), 3);
        assert_eq!(guard.try_rcpt(&mut fresh, 2, B, Found, 3600), Ok(()));
        assert_eq!(guard.try_rcpt(&mut fresh, 2, C, Missing, 3601), Err(Tarpit));
        assert_eq!(guard.try_rcpt(&mut fresh, 2, C, Found, 3605), Ok(()));
    }

    #[test]
    fn misses_charge_both_hourly_budgets_without_using_message_slots() {
        let mut guard = RcptLimitWindowGuard::new(Limits {
            per_message: 1,
            per_tenant_per_hour: 1,
            per_peer_per_hour: 2,
            ..limits()
        })
        .unwrap();
        let mut mail = message(1);
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, A, Missing, 0),
            Err(UnknownRecipient)
        );
        assert_eq!(guard.preflight(&message(2), 1, B, 1), Err(TenantLimit));
        assert_eq!(guard.try_rcpt(&mut mail, 2, B, Found, 1), Ok(()));
        assert_eq!(guard.preflight(&message(1), 3, C, 2), Err(PeerLimit));
        assert_eq!(guard.preflight(&message(1), 1, C, 3600), Ok(()));
    }

    #[test]
    fn bad_scope_and_clock_cannot_sweep_or_advance_state_even_on_duplicate() {
        let mut guard = RcptLimitWindowGuard::new(limits()).unwrap();
        let mut mail = message(1);
        assert_eq!(guard.try_rcpt(&mut mail, 1, A, Found, 10), Ok(()));
        for (tenant, now, expected) in [
            (0, 5000, InvalidScope),
            (-1, 5000, InvalidScope),
            (2, 5000, InvalidScope),
            (1, -1, InvalidTime),
            (1, 9, ClockRegression),
            (1, i64::MAX - 3599, InvalidTime),
            (1, i64::MAX, InvalidTime),
        ] {
            assert_eq!(
                guard.try_rcpt(&mut mail, tenant, A, Found, now),
                Err(expected)
            );
            assert_eq!(guard.last_seen, 10);
            assert_eq!(
                (guard.events.len(), guard.tenants.len(), guard.peers.len()),
                (1, 1, 1)
            );
            assert_eq!(mail.accepted.len(), 1);
        }
        assert_eq!(guard.try_rcpt(&mut mail, 1, B, Found, 10), Ok(()));
        assert_eq!(
            guard.try_rcpt(&mut message(2), 1, A, Found, i64::MAX - 3600),
            Ok(())
        );
        assert_eq!(
            guard.events.front().map(|event| event.expires_at),
            Some(i64::MAX)
        );
    }

    #[test]
    fn bare_mailboxes_only_and_errors_never_echo_addresses() {
        let mut guard = RcptLimitWindowGuard::new(limits()).unwrap();
        let mut mail = message(1);
        for bad in [
            "",
            "<>",
            "<a@example.test>",
            " a@example.test",
            "a@example.test ",
            ".a@example.test",
            "a..b@example.test",
            "a@a@b",
            "a@a..b",
            "a@-x.test",
            "a@a.test.",
            "a@example.test/other",
            "a@%65xample.test",
            "a@xn--a.test",
            "a@192.0.2.1",
            "a@0xc0000201",
            "a@0xc0.0.2.1",
            "a@[::1]",
            "a\t@example.test",
            "a@example.test\r\n",
            "a\0@example.test",
            "a\u{202e}@example.test",
            "a\u{200b}@example.test",
            "a\u{e0001}@example.test",
            &format!("{}@example.test", "a".repeat(65)),
            &format!("a@{}.test", "b".repeat(64)),
            &"x".repeat(255),
        ] {
            let result = guard.try_rcpt(&mut mail, 1, bad, Found, 4000);
            assert_eq!(result, Err(InvalidMailbox));
            assert_eq!(format!("{result:?}"), "Err(InvalidMailbox)");
        }
        assert_eq!(guard.last_seen, 0);
        assert!(mail.accepted.is_empty() && guard.events.is_empty());
        let valid = format!(
            "{}@{}.{}.{}.test",
            "a".repeat(64),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(56)
        );
        assert_eq!(valid.len(), MAX_MAILBOX_BYTES);
        assert_eq!(guard.try_rcpt(&mut mail, 1, &valid, Found, 0), Ok(()));
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, "a@xn--bcher-kva.test", Found, 0),
            Ok(())
        );
    }
}
