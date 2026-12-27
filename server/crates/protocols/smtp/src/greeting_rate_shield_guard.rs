//! Process-local SMTP admission before EHLO. Share one guard across listeners.
//! Use monotonic milliseconds and the socket peer. Keep the session until the
//! transport closes, including during implicit TLS, delays and after EHLO.
//! Only decrypted SMTP octets count as input. Never pass a TLS handshake.
//!
//! Monitor reads through the entire 220 write and flush. On any error stop
//! processing, apply an early talker's delay once outside the accept loop,
//! then close. No command, greeting text or peer identity belongs in a reply
//! or diagnostic. Restart loses the sliding window.
#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const MAX_CONNECTIONS: usize = 16_384;
pub const MAX_EVENTS: usize = 16_384;
pub const MAX_WINDOW_MS: i64 = 86_400_000;
pub const MAX_DELAY_MS: i64 = 600_000;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// IP and subnet quotas span all tenants.
    pub per_ip: usize,
    pub per_subnet: usize,
    pub per_tenant: usize,
    pub global: usize,
}

impl Limits {
    fn valid(self, ceiling: usize) -> bool {
        (1..=ceiling).contains(&self.global)
            && (1..=self.global).contains(&self.per_tenant)
            && (1..=self.global).contains(&self.per_subnet)
            && (1..=self.per_subnet).contains(&self.per_ip)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub concurrent: Limits,
    pub rate: Limits,
    pub window_ms: i64,
    /// Minimum silence before starting the 220 reply.
    pub greeting_delay_ms: i64,
    /// Additional delay before closing an early talker without a greeting.
    pub tarpit_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Limit {
    Ip,
    Subnet,
    Tenant,
    Global,
}

/// Fixed internal diagnostics. Never expose which budget was exhausted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidScope,
    InvalidTime,
    ClockRegression,
    Unavailable,
    Concurrent(Limit),
    Rate(Limit),
    WrongBinding,
    Dropped,
    Banned,
    EarlyTalker { tarpit_ms: i64 },
    BadSequence,
}

#[derive(Clone, Copy)]
struct Source {
    tenant: i64,
    peer: IpAddr,
}

impl Source {
    fn new(tenant: i64, peer: IpAddr) -> Result<Self, Rejection> {
        let peer = peer.to_canonical();
        if tenant <= 0
            || peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidScope);
        }
        Ok(Self { tenant, peer })
    }

    fn subnet(self) -> IpAddr {
        match self.peer {
            IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) & (u32::MAX << 8)).into()),
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 80)).into()),
        }
    }
}

// Every key has at least one live session or one unexpired event. Removing
// idle keys bounds each index by its pool's global limit even under churn.
#[derive(Default)]
struct Counts {
    total: usize,
    ips: HashMap<IpAddr, usize>,
    subnets: HashMap<IpAddr, usize>,
    tenants: HashMap<i64, usize>,
}

fn decrement<K: Eq + Hash>(map: &mut HashMap<K, usize>, key: &K) -> Result<(), Rejection> {
    let count = map.get_mut(key).ok_or(Rejection::Unavailable)?;
    *count = count.checked_sub(1).ok_or(Rejection::Unavailable)?;
    if *count == 0 {
        map.remove(key);
    }
    Ok(())
}

impl Counts {
    fn charge(
        &mut self,
        source: Source,
        limits: Limits,
        reject: fn(Limit) -> Rejection,
    ) -> Result<(), Rejection> {
        let next = |used: usize, limit, scope| {
            used.checked_add(1)
                .filter(|&n| n <= limit)
                .ok_or_else(|| reject(scope))
        };
        let subnet = source.subnet();
        let total = next(self.total, limits.global, Limit::Global)?;
        let tenant = next(
            self.tenants.get(&source.tenant).copied().unwrap_or(0),
            limits.per_tenant,
            Limit::Tenant,
        )?;
        let network = next(
            self.subnets.get(&subnet).copied().unwrap_or(0),
            limits.per_subnet,
            Limit::Subnet,
        )?;
        let ip = next(
            self.ips.get(&source.peer).copied().unwrap_or(0),
            limits.per_ip,
            Limit::Ip,
        )?;

        self.tenants
            .try_reserve(usize::from(tenant == 1))
            .and_then(|()| self.subnets.try_reserve(usize::from(network == 1)))
            .and_then(|()| self.ips.try_reserve(usize::from(ip == 1)))
            .map_err(|_| Rejection::Unavailable)?;
        self.tenants.insert(source.tenant, tenant);
        self.subnets.insert(subnet, network);
        self.ips.insert(source.peer, ip);
        self.total = total;
        Ok(())
    }

    fn release(&mut self, source: Source) -> Result<(), Rejection> {
        decrement(&mut self.ips, &source.peer)?;
        decrement(&mut self.subnets, &source.subnet())?;
        decrement(&mut self.tenants, &source.tenant)?;
        self.total = self.total.checked_sub(1).ok_or(Rejection::Unavailable)?;
        Ok(())
    }
}

#[derive(Default)]
struct Ledger {
    active: Counts,
    rate: Counts,
    expiries: VecDeque<(i64, Source)>,
    last_now: i64,
    failed: bool,
}

impl Ledger {
    fn expire(&mut self, now_ms: i64) -> Result<(), Rejection> {
        while let Some(&(deadline, source)) = self.expiries.front() {
            if deadline > now_ms {
                break;
            }
            if let Err(error) = self.rate.release(source) {
                self.failed = true;
                return Err(error);
            }
            self.expiries.pop_front();
        }
        Ok(())
    }
}

pub struct GreetingRateShieldGuard {
    policy: Policy,
    ledger: Mutex<Ledger>,
}

impl GreetingRateShieldGuard {
    pub fn new(policy: Policy) -> Result<Self, Rejection> {
        if !policy.concurrent.valid(MAX_CONNECTIONS)
            || !policy.rate.valid(MAX_EVENTS)
            || !(1..=MAX_WINDOW_MS).contains(&policy.window_ms)
            || !(1..=MAX_DELAY_MS).contains(&policy.greeting_delay_ms)
            || !(1..=MAX_DELAY_MS).contains(&policy.tarpit_ms)
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            policy,
            ledger: Mutex::default(),
        })
    }

    /// The tenant is trusted listener routing, never a client claim. Count
    /// attempts in (now - window, now], including concurrency refusals. A
    /// rate refusal cannot extend the window. Valid refusals fence rollback.
    pub fn connect(
        self: &Arc<Self>,
        tenant: i64,
        peer: IpAddr,
        now_ms: i64,
    ) -> Result<Session, Rejection> {
        let source = Source::new(tenant, peer)?;
        if now_ms < 0 {
            return Err(Rejection::InvalidTime);
        }
        let expires = now_ms
            .checked_add(self.policy.window_ms)
            .ok_or(Rejection::InvalidTime)?;
        let send_at = now_ms
            .checked_add(self.policy.greeting_delay_ms)
            .ok_or(Rejection::InvalidTime)?;
        let mut ledger = self.ledger.lock().map_err(|_| Rejection::Unavailable)?;
        if ledger.failed {
            return Err(Rejection::Unavailable);
        }
        if now_ms < ledger.last_now {
            return Err(Rejection::ClockRegression);
        }
        let binding = Binding::fresh()?;
        ledger.last_now = now_ms;
        ledger.expire(now_ms)?;
        if ledger.expiries.len() >= self.policy.rate.global {
            return Err(Rejection::Rate(Limit::Global));
        }
        ledger
            .expiries
            .try_reserve(1)
            .map_err(|_| Rejection::Unavailable)?;
        ledger
            .rate
            .charge(source, self.policy.rate, Rejection::Rate)?;
        ledger.expiries.push_back((expires, source));
        ledger
            .active
            .charge(source, self.policy.concurrent, Rejection::Concurrent)?;
        Ok(Session {
            guard: Arc::clone(self),
            source,
            binding,
            last_now: now_ms,
            phase: Phase::Waiting { send_at },
            terminal: None,
        })
    }
}

/// Opaque connection identity, unique even across replacement guards and
/// simultaneous connections from the same socket peer. Save it at admission.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding(u64);

impl Binding {
    fn fresh() -> Result<Self, Rejection> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map(Self)
            .map_err(|_| Rejection::Unavailable)
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub dropped: bool,
    pub banned: bool,
}

enum Phase {
    Waiting { send_at: i64 },
    Writing,
    Ready,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    WaitUntil { at_ms: i64 },
    SendBanner,
    AwaitFlush,
    Ready,
}

/// Owns exactly one concurrency slot. Cancellation releases it without
/// refunding a rate charge. A ban or tarpit keeps the slot until close.
#[must_use]
pub struct Session {
    guard: Arc<GreetingRateShieldGuard>,
    source: Source,
    binding: Binding,
    last_now: i64,
    phase: Phase,
    terminal: Option<Rejection>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session([redacted])")
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(mut ledger) = self.guard.ledger.lock() {
            if ledger.active.release(self.source).is_err() {
                ledger.failed = true;
            }
        }
    }
}

impl Session {
    pub fn binding(&self) -> Binding {
        self.binding
    }

    fn stop(&mut self, reason: Rejection) -> Rejection {
        *self.terminal.get_or_insert(reason)
    }

    /// Record trusted disconnect or ban evidence even without a usable
    /// clock. A successful observation alone never authorizes a greeting.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Rejection> {
        if live.binding != self.binding {
            return Err(Rejection::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.banned {
            return Err(self.stop(Rejection::Banned));
        }
        if live.dropped {
            return Err(self.stop(Rejection::Dropped));
        }
        Ok(())
    }

    /// Report all pending SMTP input, even a partial octet sequence seen in
    /// the same poll as flush completion. Signal completion exactly once,
    /// after the final CRLF is flushed. Only Ready permits command parsing.
    /// This session's clock advances independently of other sockets.
    pub fn advance(
        &mut self,
        live: Snapshot,
        now_ms: i64,
        pending: &[u8],
        banner_flushed: bool,
    ) -> Result<Action, Rejection> {
        self.observe(live)?;
        if !pending.is_empty() && !matches!(self.phase, Phase::Ready) {
            return Err(self.stop(Rejection::EarlyTalker {
                tarpit_ms: self.guard.policy.tarpit_ms,
            }));
        }
        if now_ms < 0 {
            return Err(Rejection::InvalidTime);
        }
        if now_ms < self.last_now {
            return Err(Rejection::ClockRegression);
        }
        self.last_now = now_ms;
        match (&self.phase, banner_flushed) {
            (Phase::Waiting { send_at }, false) if now_ms < *send_at => {
                Ok(Action::WaitUntil { at_ms: *send_at })
            }
            (Phase::Waiting { .. }, false) => {
                self.phase = Phase::Writing;
                Ok(Action::SendBanner)
            }
            (Phase::Writing, false) => Ok(Action::AwaitFlush),
            (Phase::Writing, true) => {
                self.phase = Phase::Ready;
                Ok(Action::Ready)
            }
            (Phase::Ready, false) => Ok(Action::Ready),
            _ => Err(self.stop(Rejection::BadSequence)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Rejection::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const A: IpAddr = IpAddr::V4(IP);
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254));
    const C: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    const POLICY: Policy = Policy {
        concurrent: Limits {
            per_ip: 1,
            per_subnet: 2,
            per_tenant: 3,
            global: 4,
        },
        rate: Limits {
            per_ip: 4,
            per_subnet: 8,
            per_tenant: 10,
            global: 16,
        },
        window_ms: 100,
        greeting_delay_ms: 5,
        tarpit_ms: 25,
    };

    fn guard(policy: Policy) -> Result<Arc<GreetingRateShieldGuard>, Rejection> {
        GreetingRateShieldGuard::new(policy).map(Arc::new)
    }

    fn live(session: &Session) -> Snapshot {
        Snapshot {
            binding: session.binding(),
            dropped: false,
            banned: false,
        }
    }

    #[test]
    fn rejects_out_of_range_policies_without_clamping() {
        let limits = POLICY.concurrent;
        for bad in [
            Limits {
                per_ip: 0,
                ..limits
            },
            Limits {
                per_ip: 3,
                ..limits
            },
            Limits {
                per_subnet: 0,
                ..limits
            },
            Limits {
                per_subnet: 5,
                ..limits
            },
            Limits {
                per_tenant: 0,
                ..limits
            },
            Limits {
                per_tenant: 5,
                ..limits
            },
            Limits {
                global: 0,
                ..limits
            },
            Limits {
                global: usize::MAX,
                ..limits
            },
        ] {
            for policy in [
                Policy {
                    rate: bad,
                    ..POLICY
                },
                Policy {
                    concurrent: bad,
                    ..POLICY
                },
            ] {
                assert!(matches!(guard(policy), Err(InvalidPolicy)));
            }
        }
        for n in [i64::MIN, 0, i64::MAX] {
            for policy in [
                Policy {
                    window_ms: n,
                    ..POLICY
                },
                Policy {
                    tarpit_ms: n,
                    ..POLICY
                },
                Policy {
                    greeting_delay_ms: n,
                    ..POLICY
                },
            ] {
                assert!(matches!(guard(policy), Err(InvalidPolicy)));
            }
        }
    }

    #[test]
    fn only_a_completed_banner_unlocks_commands() -> Result<(), Rejection> {
        let g = guard(POLICY)?;
        let mut s = g.connect(1, A, 0)?;
        let ok = live(&s);
        assert_eq!(
            s.advance(ok, 4, b"", false)?,
            Action::WaitUntil { at_ms: 5 }
        );
        assert_eq!(s.advance(ok, -1, b"", false), Err(InvalidTime));
        assert_eq!(s.advance(ok, 3, b"", false), Err(ClockRegression));
        assert_eq!(s.advance(ok, 5, b"", false)?, Action::SendBanner);
        assert_eq!(s.advance(ok, 8, b"", false)?, Action::AwaitFlush);
        assert_eq!(s.advance(ok, 7, b"", true), Err(ClockRegression));
        assert_eq!(s.advance(ok, 8, b"", true)?, Action::Ready);
        assert_eq!(
            s.advance(ok, 8, b"EHLO host.example\r\n", false)?,
            Action::Ready
        );
        assert_eq!(s.advance(ok, 8, b"", true), Err(BadSequence));
        assert_eq!(s.advance(ok, -1, b"", false), Err(BadSequence));
        drop(s);

        let mut s = g.connect(1, A, 10)?;
        let ok = live(&s);
        assert_eq!(s.advance(ok, 15, b"", true), Err(BadSequence));
        assert_eq!(s.advance(ok, 16, b"", false), Err(BadSequence));
        Ok(())
    }

    #[test]
    fn even_one_early_octet_wins_over_flush_and_stays_terminal() -> Result<(), Rejection> {
        let g = guard(POLICY)?;
        let early = Err(EarlyTalker { tarpit_ms: 25 });
        for (writing, at, input, flushed) in [
            (false, 0, b"\0".as_slice(), false),
            (false, 5, b"EHLO host.example\r\nMAIL FROM:<>\r\n", false),
            (true, -1, b"\xff", false),
            (true, 9, b"E", true),
        ] {
            let mut s = g.connect(1, A, 0)?;
            let ok = live(&s);
            if writing {
                assert_eq!(s.advance(ok, 5, b"", false)?, Action::SendBanner);
            }
            assert_eq!(s.advance(ok, at, input, flushed), early);
            assert_eq!(s.advance(ok, 100, b"", true), early);
            assert_eq!(s.advance(ok, -1, b"", false), early);
        }
        assert_eq!(g.connect(1, A, 99).unwrap_err(), Rate(Limit::Ip));
        Ok(())
    }

    #[test]
    fn binding_then_first_terminal_evidence_precede_every_other_check() -> Result<(), Rejection> {
        let g = guard(POLICY)?;
        let mut s = g.connect(1, A, 0)?;
        let ok = live(&s);
        let other = guard(POLICY)?.connect(1, A, 0)?;
        let foreign = Snapshot {
            banned: true,
            ..live(&other)
        };
        assert_eq!(s.advance(foreign, -1, b"x", true), Err(WrongBinding));
        assert_eq!(s.advance(ok, 5, b"", false)?, Action::SendBanner);
        assert_eq!(s.advance(ok, 6, b"", true)?, Action::Ready);
        let dropped = Snapshot {
            dropped: true,
            ..ok
        };
        assert_eq!(s.advance(dropped, -1, b"x", true), Err(Dropped));
        assert_eq!(s.observe(foreign), Err(WrongBinding));
        assert_eq!(s.observe(Snapshot { banned: true, ..ok }), Err(Dropped));
        assert_eq!(s.advance(ok, 7, b"", false), Err(Dropped));
        drop(s);

        let mut s = g.connect(1, A, 8)?;
        assert_eq!(s.observe(dropped), Err(WrongBinding));
        let ok = live(&s);
        assert_eq!(
            s.observe(Snapshot {
                banned: true,
                dropped: true,
                ..ok
            }),
            Err(Banned)
        );
        assert_eq!(s.advance(ok, 0, b"", true), Err(Banned));
        assert_eq!(s.advance(ok, 9, b"", false), Err(Banned));
        assert_eq!(g.connect(1, A, 9).unwrap_err(), Concurrent(Limit::Ip));
        Ok(())
    }

    fn v6(prefix: u16, host: u16) -> IpAddr {
        Ipv6Addr::new(0x2001, 0xdb8, prefix, host, 0, 0, 0, 1).into()
    }

    #[test]
    fn both_pools_enforce_canonical_peer_subnet_tenant_and_global_caps() -> Result<(), Rejection> {
        for rate in [false, true] {
            let mut policy = POLICY;
            let reject: fn(Limit) -> Rejection = if rate {
                policy.rate = POLICY.concurrent;
                policy.concurrent = POLICY.rate;
                Rate
            } else {
                Concurrent
            };
            let g = guard(policy)?;
            let _a = g.connect(1, IP.to_ipv6_mapped().into(), 1)?;
            assert_eq!(g.connect(2, A, 1).unwrap_err(), reject(Limit::Ip));
            let _b = g.connect(1, B, 1)?;
            let neighbor = IpAddr::from([192, 0, 2, 2]);
            assert_eq!(
                g.connect(2, neighbor, 1).unwrap_err(),
                reject(Limit::Subnet)
            );
            let _c = g.connect(1, C, 1)?;
            assert_eq!(
                g.connect(1, v6(1, 0), 1).unwrap_err(),
                reject(Limit::Tenant)
            );
            let _d = g.connect(2, v6(1, 0), 1)?;
            assert_eq!(
                g.connect(3, v6(2, 0), 1).unwrap_err(),
                reject(Limit::Global)
            );

            let g = guard(policy)?;
            let _first = g.connect(1, v6(1, 0), 0)?;
            let _last = g.connect(2, v6(1, u16::MAX), 0)?;
            assert_eq!(
                g.connect(3, v6(1, 99), 0).unwrap_err(),
                reject(Limit::Subnet)
            );
            let _next = g.connect(3, v6(2, 0), 0)?;
        }
        Ok(())
    }

    #[test]
    fn rolling_window_counts_refusals_without_extending_or_refunding() -> Result<(), Rejection> {
        let g = guard(Policy {
            rate: Limits {
                per_ip: 2,
                ..POLICY.rate
            },
            ..POLICY
        })?;
        let slot = g.connect(1, A, 0)?;
        assert_eq!(g.connect(1, A, 30).unwrap_err(), Concurrent(Limit::Ip));
        drop(slot);
        assert_eq!(g.connect(1, A, 99).unwrap_err(), Rate(Limit::Ip));
        assert_eq!(g.connect(2, C, 98).unwrap_err(), ClockRegression);
        drop(g.connect(1, A, 100)?);
        assert_eq!(g.connect(1, A, 129).unwrap_err(), Rate(Limit::Ip));
        let held = g.connect(1, A, 130)?;
        assert_eq!(g.connect(1, A, 230).unwrap_err(), Concurrent(Limit::Ip));
        drop(held);
        drop(g.connect(1, A, 230)?);
        drop(g.connect(2, C, 330)?);

        let ledger = g.ledger.lock().map_err(|_| Unavailable)?;
        assert_eq!(ledger.active.total, 0);
        assert!(ledger.active.ips.is_empty());
        assert!(ledger.active.subnets.is_empty());
        assert!(ledger.active.tenants.is_empty());
        assert_eq!(ledger.expiries.len(), 1);
        assert_eq!(ledger.rate.total, 1);
        assert_eq!(ledger.rate.ips.len(), 1);
        assert_eq!(ledger.rate.subnets.len(), 1);
        assert_eq!(ledger.rate.tenants.len(), 1);
        Ok(())
    }

    #[test]
    fn invalid_sources_and_overflow_cannot_age_or_rewind_history() -> Result<(), Rejection> {
        for delay in [5, 101] {
            let g = guard(Policy {
                greeting_delay_ms: delay,
                ..POLICY
            })?;
            let _held = g.connect(1, A, 1)?;
            for peer in [
                Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().into(),
                Ipv4Addr::BROADCAST.into(),
                IpAddr::from([224, 0, 0, 1]),
                Ipv6Addr::UNSPECIFIED.into(),
                IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
            ] {
                assert_eq!(g.connect(1, peer, 500).unwrap_err(), InvalidScope);
            }
            assert_eq!(g.connect(0, A, 500).unwrap_err(), InvalidScope);
            assert_eq!(g.connect(-1, B, 500).unwrap_err(), InvalidScope);
            assert_eq!(g.connect(1, B, -1).unwrap_err(), InvalidTime);
            assert_eq!(g.connect(1, B, 0).unwrap_err(), ClockRegression);
            let last = i64::MAX - delay.max(POLICY.window_ms);
            assert_eq!(g.connect(1, B, last + 1).unwrap_err(), InvalidTime);
            assert_eq!(g.connect(1, A, 2).unwrap_err(), Concurrent(Limit::Ip));
            assert_eq!(g.ledger.lock().map_err(|_| Unavailable)?.expiries.len(), 2);
            let mut s = g.connect(1, B, last)?;
            let ok = live(&s);
            assert_eq!(s.advance(ok, i64::MAX, b"", false)?, Action::SendBanner);
            assert_eq!(s.advance(ok, i64::MAX, b"", true)?, Action::Ready);
        }
        Ok(())
    }

    #[test]
    fn concurrent_admission_is_atomic_and_cancellation_releases_once() -> Result<(), Rejection> {
        let g = guard(POLICY)?;
        let workers = std::array::from_fn::<_, 4, _>(|_| {
            let g = Arc::clone(&g);
            std::thread::spawn(move || g.connect(1, A, 0))
        });
        let mut winner = None;
        for worker in workers {
            match worker.join().map_err(|_| Unavailable)? {
                Ok(s) => assert!(winner.replace(s).is_none()),
                Err(reason) => assert_eq!(reason, Concurrent(Limit::Ip)),
            }
        }
        assert!(winner.is_some());
        drop(winner);
        drop(g.connect(1, A, 100)?);
        Ok(())
    }

    #[test]
    fn diagnostics_never_include_peer_or_input() -> Result<(), Rejection> {
        let g = guard(POLICY)?;
        let mut s = g.connect(1, A, 0)?;
        let ok = live(&s);
        let result = s.advance(ok, 0, b"EHLO private.example\r\n", false);
        assert_eq!(format!("{s:?}"), "Session([redacted])");
        assert_eq!(format!("{result:?}"), "Err(EarlyTalker { tarpit_ms: 25 })");
        Ok(())
    }
}
