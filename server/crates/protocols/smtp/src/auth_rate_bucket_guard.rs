//! Process-local SMTP AUTH admission. Share one guard per routed tenant across
//! connections and generations. Retain its session across RSET, EHLO, STARTTLS
//! and reauthentication. Restart loses rate history.
//!
//! Charge before verification, including unknown accounts. Admission permits
//! only a verification attempt. Keep TLS, SASL, shared threat checks, real or
//! dummy verification and authorization in submission. Recheck terminal evidence
//! after asynchronous work. Deny on every error and keep SMTP replies generic.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Generation;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

pub const MAX_ACCOUNT_BYTES: usize = 512;
pub const MAX_BUCKETS: usize = 16_384;
pub const MAX_BURST: u32 = 1_024;
pub const MAX_INTERVAL_MS: i64 = 86_400_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    pub burst: u32,
    /// Milliseconds to replenish one token.
    pub refill_ms: i64,
}

impl Rate {
    fn valid(self, idle_ms: i64) -> bool {
        (1..=MAX_BURST).contains(&self.burst)
            && self.refill_ms > 0
            && self
                .refill_ms
                .checked_mul(i64::from(self.burst))
                .is_some_and(|span| span <= idle_ms)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub per_account: Rate,
    pub per_ip: Rate,
    pub base_backoff_ms: i64,
    pub max_backoff_ms: i64,
    /// Must cover both full refills and the longest backoff.
    pub idle_ms: i64,
    /// Combined account and IP slots. One rotating source or login must
    /// leave space for at least one independent pair (see [Self::minimum_buckets]).
    pub buckets_per_tenant: usize,
}

impl Policy {
    /// Minimum tenant capacity for these rates and idle time. Returns None
    /// for invalid rates or times. A result above MAX_BUCKETS cannot fit.
    pub fn minimum_buckets(self) -> Option<usize> {
        if !(1..=MAX_INTERVAL_MS).contains(&self.idle_ms)
            || !(1..=self.idle_ms).contains(&self.max_backoff_ms)
            || !(1..=self.max_backoff_ms).contains(&self.base_backoff_ms)
            || !self.per_account.valid(self.idle_ms)
            || !self.per_ip.valid(self.idle_ms)
        {
            return None;
        }
        // A denial can refresh the other key's idle timer only while it is
        // depleted, within one refill of its last debit. Further probes during
        // backoff cannot refresh it. Bound admissions across that whole span.
        let fanout = |rate: Rate, other: Rate| {
            let span = self.idle_ms.checked_add(other.refill_ms)?;
            let refills = span.checked_div(rate.refill_ms)?;
            usize::try_from(refills.checked_add(i64::from(rate.burst))?).ok()
        };
        let accounts = fanout(self.per_ip, self.per_account)?;
        let ips = fanout(self.per_account, self.per_ip)?;
        // The rotating key itself and two slots for an unrelated pair.
        accounts.max(ips).checked_add(3)
    }

    fn valid(self) -> bool {
        self.buckets_per_tenant <= MAX_BUCKETS
            && self
                .minimum_buckets()
                .is_some_and(|n| n <= self.buckets_per_tenant)
    }
}

/// Trusted listener identity. Never reuse a binding for another connection.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub banned: bool,
    pub aborted: bool,
}

/// Internal diagnostics. A delay never identifies the depleted dimension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidBinding,
    InvalidPolicy,
    InvalidPeer,
    InvalidAccount,
    InvalidTime,
    ClockRegression,
    Banned,
    Aborted,
    Backoff { retry_after_ms: i64 },
    Capacity,
    Unavailable,
}

// Keep plaintext identifiers out of the ledger, including for unknown users.
// These digests are private map keys, never credentials or log identifiers.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum Key {
    Account([u8; 32]),
    Ip([u8; 32]),
}

impl Key {
    fn account(value: &str) -> Result<Self, Rejection> {
        if value.is_empty()
            || value.len() > MAX_ACCOUNT_BYTES
            || !value.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Rejection::InvalidAccount);
        }
        let mut folded = [0; MAX_ACCOUNT_BYTES];
        for (slot, byte) in folded.iter_mut().zip(value.bytes()) {
            *slot = byte.to_ascii_lowercase();
        }
        // NUL is forbidden in the input, so zero padding is unambiguous.
        Ok(Self::Account(Sha256::digest(folded).into()))
    }

    fn peer(peer: IpAddr) -> Result<Self, Rejection> {
        let peer = peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidPeer);
        }
        let digest = match peer {
            IpAddr::V4(ip) => Sha256::digest(ip.octets()),
            IpAddr::V6(ip) => Sha256::digest(ip.octets()),
        };
        Ok(Self::Ip(digest.into()))
    }
}

pub struct AuthRateBucketGuard {
    tenant_id: i64,
    policy: Policy,
    ledger: Mutex<Ledger>,
}

impl AuthRateBucketGuard {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Rejection> {
        if tenant_id <= 0 {
            return Err(Rejection::InvalidBinding);
        }
        if !policy.valid() {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            ledger: Mutex::default(),
        })
    }

    /// Bind the trusted socket peer once. Opening a connection neither
    /// allocates buckets nor resets history for a reconnecting peer.
    pub fn connect(self: &Arc<Self>, binding: Binding, peer: IpAddr) -> Result<Session, Rejection> {
        if binding.tenant_id != self.tenant_id
            || binding.conn_id == 0
            || binding.generation == Generation(0)
        {
            return Err(Rejection::InvalidBinding);
        }
        Ok(Session {
            guard: Arc::clone(self),
            binding,
            peer: Key::peer(peer)?,
            terminal: None,
        })
    }
}

pub struct Session {
    guard: Arc<AuthRateBucketGuard>,
    binding: Binding,
    peer: Key,
    terminal: Option<Rejection>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session([redacted])")
    }
}

impl Session {
    /// The first matching terminal signal survives every later snapshot.
    /// This check needs neither a clock nor access to the shared ledger.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Rejection> {
        if live.binding != self.binding {
            return Err(Rejection::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.banned {
            self.terminal = Some(Rejection::Banned);
        } else if live.aborted {
            self.terminal = Some(Rejection::Aborted);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Supply the current trusted policy, untrimmed login and nondecreasing
    /// monotonic milliseconds. A changed policy cannot reinterpret old debt.
    /// Never pass a password, bearer token or encoded SASL response.
    pub fn admit(
        &mut self,
        live: Snapshot,
        policy: Policy,
        account: &str,
        now: i64,
    ) -> Result<(), Rejection> {
        self.observe(live)?;
        if policy != self.guard.policy {
            return Err(Rejection::InvalidPolicy);
        }
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        // Validation guarantees this horizon covers every possible deadline.
        let expires = now
            .checked_add(policy.idle_ms)
            .ok_or(Rejection::InvalidTime)?;
        let account = Key::account(account)?;
        let mut ledger = self
            .guard
            .ledger
            .lock()
            .map_err(|_| Rejection::Unavailable)?;
        ledger.charge(policy, account, self.peer, now, expires)
    }
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    // Time at which the bucket would be full without another admission.
    // Each token adds one interval, preserving fractional refill credit.
    full_at: i64,
    retry_at: i64,
    backoff_ms: i64,
    expires: i64,
}

impl Bucket {
    /// Stage either one debit or the penalty for an over-limit request.
    fn project(
        mut self,
        rate: Rate,
        policy: Policy,
        now: i64,
        expires: i64,
    ) -> Result<Self, Rejection> {
        if self.retry_at > now {
            return Ok(self);
        }
        self.expires = expires;
        // One token is available when at most (burst - 1) intervals
        // remain until full. Never accumulate credit beyond a full bucket.
        let allowance = i64::from(rate.burst)
            .checked_sub(1)
            .and_then(|n| n.checked_mul(rate.refill_ms))
            .ok_or(Rejection::InvalidPolicy)?;
        let ready = self
            .full_at
            .checked_sub(allowance)
            .ok_or(Rejection::InvalidTime)?;
        if ready <= now {
            self.full_at = self
                .full_at
                .max(now)
                .checked_add(rate.refill_ms)
                .ok_or(Rejection::InvalidTime)?;
        } else {
            self.backoff_ms = if self.backoff_ms == 0 {
                policy.base_backoff_ms
            } else {
                self.backoff_ms
                    .checked_mul(2)
                    .ok_or(Rejection::InvalidPolicy)?
                    .min(policy.max_backoff_ms)
            };
            self.retry_at = now
                .checked_add(self.backoff_ms)
                .ok_or(Rejection::InvalidTime)?
                .max(ready);
        }
        Ok(self)
    }
}

#[derive(Default)]
struct Ledger {
    buckets: HashMap<Key, Bucket>,
    next_expiry: Option<i64>,
    last_now: i64,
}

impl Ledger {
    fn charge(
        &mut self,
        policy: Policy,
        account: Key,
        peer: Key,
        now: i64,
        expires: i64,
    ) -> Result<(), Rejection> {
        if now < self.last_now {
            return Err(Rejection::ClockRegression);
        }
        let project = |key, rate| {
            self.buckets
                .get(&key)
                .copied()
                .filter(|b| b.expires > now)
                .unwrap_or_default()
                .project(rate, policy, now, expires)
        };
        let user = project(account, policy.per_account)?;
        let ip = project(peer, policy.per_ip)?;
        let updates = [(account, user), (peer, ip)];
        let retry_at = user.retry_at.max(ip.retry_at);
        self.last_now = now;
        if retry_at > now {
            // Only depleted, already present keys receive a penalty. Never
            // spend the other token or allocate a slot for a denied probe.
            for (key, bucket) in updates {
                if bucket.retry_at > now {
                    *self.buckets.get_mut(&key).ok_or(Rejection::Unavailable)? = bucket;
                }
            }
            return Err(Rejection::Backoff {
                retry_after_ms: retry_at.checked_sub(now).ok_or(Rejection::InvalidTime)?,
            });
        }
        self.make_room([account, peer], policy.buckets_per_tenant, now)?;
        for (key, bucket) in updates {
            self.buckets.insert(key, bucket);
        }
        self.next_expiry = Some(self.next_expiry.map_or(expires, |at| at.min(expires)));
        Ok(())
    }

    fn make_room(&mut self, keys: [Key; 2], cap: usize, now: i64) -> Result<(), Rejection> {
        // A sweep can remove either requested key, so recount afterwards.
        // Refusals at capacity cannot force repeated scans before an expiry.
        let missing =
            |map: &HashMap<Key, Bucket>| keys.iter().filter(|key| !map.contains_key(key)).count();
        let fits = |n: usize, more| n.checked_add(more).is_some_and(|total| total <= cap);
        let mut needed = missing(&self.buckets);
        if !fits(self.buckets.len(), needed) && self.next_expiry.is_some_and(|at| at <= now) {
            self.next_expiry = None;
            self.buckets.retain(|_, bucket| {
                if bucket.expires <= now {
                    return false;
                }
                self.next_expiry = Some(
                    self.next_expiry
                        .map_or(bucket.expires, |at| at.min(bucket.expires)),
                );
                true
            });
            needed = missing(&self.buckets);
        }
        if !fits(self.buckets.len(), needed) {
            return Err(Rejection::Capacity);
        }
        self.buckets
            .try_reserve(needed)
            .map_err(|_| Rejection::Capacity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Rejection::*;

    const RATE: Rate = Rate {
        burst: 2,
        refill_ms: 10,
    };
    const POLICY: Policy = Policy {
        per_account: RATE,
        per_ip: RATE,
        base_backoff_ms: 3,
        max_backoff_ms: 25,
        idle_ms: 100,
        buckets_per_tenant: 16,
    };
    const LIVE: Snapshot = Snapshot {
        binding: Binding {
            tenant_id: 1,
            conn_id: 1,
            generation: Generation(1),
        },
        banned: false,
        aborted: false,
    };
    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

    fn guard(policy: Policy) -> Arc<AuthRateBucketGuard> {
        Arc::new(AuthRateBucketGuard::new(1, policy).unwrap())
    }

    fn open(guard: &Arc<AuthRateBucketGuard>, id: u8) -> Session {
        let binding = Binding {
            conn_id: u64::from(id),
            ..LIVE.binding
        };
        guard
            .connect(binding, IpAddr::from([192, 0, 2, id]))
            .unwrap()
    }

    impl Session {
        fn attempt(&mut self, account: &str, now: i64) -> Result<(), Rejection> {
            let live = Snapshot {
                binding: self.binding,
                ..LIVE
            };
            self.admit(live, self.guard.policy, account, now)
        }
    }

    #[test]
    fn binding_precedes_new_and_existing_terminal_evidence() {
        assert!(matches!(
            AuthRateBucketGuard::new(0, POLICY),
            Err(InvalidBinding)
        ));
        let g = guard(POLICY);
        for invalid in [
            Binding {
                tenant_id: 2,
                ..LIVE.binding
            },
            Binding {
                conn_id: 0,
                ..LIVE.binding
            },
            Binding {
                generation: Generation(0),
                ..LIVE.binding
            },
        ] {
            assert_eq!(g.connect(invalid, PEER).unwrap_err(), InvalidBinding);
        }
        for binding in [
            Binding {
                tenant_id: 2,
                ..LIVE.binding
            },
            Binding {
                conn_id: 2,
                ..LIVE.binding
            },
            Binding {
                generation: Generation(2),
                ..LIVE.binding
            },
        ] {
            let mut session = open(&g, 1);
            let foreign = Snapshot {
                binding,
                banned: true,
                ..LIVE
            };
            assert_eq!(session.observe(foreign), Err(InvalidBinding));
            assert_eq!(session.observe(LIVE), Ok(()));
            assert_eq!(
                session.observe(Snapshot {
                    aborted: true,
                    ..LIVE
                }),
                Err(Aborted)
            );
            assert_eq!(session.observe(foreign), Err(InvalidBinding));
            assert_eq!(session.observe(LIVE), Err(Aborted));
        }
        assert!(g.ledger.lock().unwrap().buckets.is_empty());
    }

    #[test]
    fn terminal_signals_win_over_invalid_inputs_and_stay_connection_local() {
        let g = guard(POLICY);
        let bad = Policy {
            idle_ms: 0,
            ..POLICY
        };
        for (id, banned, aborted, reason) in [
            (1, true, false, Banned),
            (2, false, true, Aborted),
            (3, true, true, Banned),
        ] {
            let mut s = open(&g, id);
            let live = Snapshot {
                binding: s.binding,
                banned,
                aborted,
            };
            assert_eq!(s.admit(live, bad, "", -1), Err(reason));
            assert_eq!(s.attempt("a", i64::MAX), Err(reason));
            assert_eq!(s.attempt("a", 0), Err(reason));
        }
        let next = Binding {
            generation: Generation(2),
            ..LIVE.binding
        };
        assert_eq!(g.connect(next, PEER).unwrap().attempt("a", 0), Ok(()));
    }

    #[test]
    fn refuses_non_unicast_peers_including_mapped_addresses() {
        let g = guard(POLICY);
        for addr in [
            "::",
            "ff02::1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
        ] {
            assert_eq!(
                g.connect(LIVE.binding, addr.parse().unwrap()).unwrap_err(),
                InvalidPeer
            );
        }
        assert!(g
            .connect(LIVE.binding, "2001:db8::1".parse().unwrap())
            .is_ok());
    }

    #[test]
    fn only_bounded_graphic_ascii_logins_reach_the_ledger() {
        let g = guard(POLICY);
        let mut s = open(&g, 1);
        for value in [
            "",
            " a",
            "a b",
            "a\t",
            "a\r\n",
            "a\0b",
            "a\u{c}",
            "a\u{7f}",
            "a\u{85}",
            "a\u{a0}",
            "é",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "a\u{202e}",
            "\u{200b}",
            "a\u{fe0f}",
            "a\u{e0100}",
            &"x".repeat(MAX_ACCOUNT_BYTES + 1),
        ] {
            assert_eq!(s.attempt(value, 1000), Err(InvalidAccount));
        }
        assert!(g.ledger.lock().unwrap().buckets.is_empty());
        assert_eq!(s.attempt(&"X".repeat(MAX_ACCOUNT_BYTES), 0), Ok(()));
        assert_eq!(format!("{s:?}"), "Session([redacted])");
    }

    #[test]
    fn rejects_invalid_policy_without_clamping_or_overflow() {
        let invalid = |p| assert!(matches!(AuthRateBucketGuard::new(1, p), Err(InvalidPolicy)));
        for policy in [
            Policy {
                buckets_per_tenant: 1,
                ..POLICY
            },
            Policy {
                buckets_per_tenant: MAX_BUCKETS + 1,
                ..POLICY
            },
            Policy {
                base_backoff_ms: 0,
                ..POLICY
            },
            Policy {
                base_backoff_ms: 26,
                ..POLICY
            },
            Policy {
                max_backoff_ms: 101,
                ..POLICY
            },
            Policy {
                idle_ms: MAX_INTERVAL_MS + 1,
                ..POLICY
            },
        ] {
            invalid(policy);
        }
        invalid(Policy {
            per_ip: Rate {
                burst: MAX_BURST + 1,
                refill_ms: 1,
            },
            idle_ms: MAX_INTERVAL_MS,
            ..POLICY
        });
        for rate in [
            Rate { burst: 0, ..RATE },
            Rate {
                refill_ms: 0,
                ..RATE
            },
            Rate {
                refill_ms: -1,
                ..RATE
            },
            Rate {
                refill_ms: 51,
                ..RATE
            },
            Rate {
                refill_ms: i64::MAX,
                ..RATE
            },
        ] {
            invalid(Policy {
                per_account: rate,
                ..POLICY
            });
            invalid(Policy {
                per_ip: rate,
                ..POLICY
            });
        }
    }

    #[test]
    fn invalid_clock_and_policy_do_not_advance_or_reclaim() {
        let g = guard(POLICY);
        let mut s = open(&g, 1);
        assert_eq!(s.attempt("a", 10), Ok(()));
        for bad in [
            Policy {
                base_backoff_ms: -1,
                ..POLICY
            },
            Policy {
                buckets_per_tenant: 17,
                ..POLICY
            },
        ] {
            assert_eq!(s.admit(LIVE, bad, "a", 500), Err(InvalidPolicy));
        }
        for now in [-1, i64::MAX, i64::MAX - POLICY.idle_ms + 1] {
            assert_eq!(s.attempt("a", now), Err(InvalidTime));
        }
        assert_eq!(s.attempt("a", 9), Err(ClockRegression));
        assert_eq!(g.ledger.lock().unwrap().last_now, 10);
        assert_eq!(s.attempt("a", 10), Ok(()));
        assert_eq!(s.attempt("a", 10), Err(Backoff { retry_after_ms: 10 }));
        let edge = i64::MAX - POLICY.idle_ms;
        assert_eq!(s.attempt("a", edge), Ok(()));
        assert_eq!(s.attempt("a", edge), Ok(()));
        assert_eq!(s.attempt("a", edge), Err(Backoff { retry_after_ms: 10 }));
    }

    #[test]
    fn account_and_peer_limits_span_sessions_without_cross_charging() {
        let g = guard(POLICY);
        let mut first = open(&g, 1);
        let mut other = open(&g, 2);
        let binding = Binding {
            conn_id: 3,
            generation: Generation(2),
            ..LIVE.binding
        };
        let mut mapped = g
            .connect(binding, "::ffff:192.0.2.1".parse().unwrap())
            .unwrap();
        assert_eq!(first.attempt("A@Example.test", 0), Ok(()));
        assert_eq!(other.attempt("a@example.TEST", 0), Ok(()));
        let blocked = Err(Backoff { retry_after_ms: 10 });
        assert_eq!(first.attempt("a@example.test", 0), blocked);
        // That denial left the first IP's second token intact.
        assert_eq!(mapped.attempt("b", 0), Ok(()));
        assert_eq!(first.attempt("c", 0), blocked);
        assert_eq!(mapped.attempt("b", 0), blocked);
        assert_eq!(g.ledger.lock().unwrap().buckets.len(), 4);
        // Neither denial spent b's remaining token.
        assert_eq!(other.attempt("B", 0), Ok(()));
        assert_eq!(open(&g, 4).attempt("d", 0), Ok(()));
    }

    #[test]
    fn partial_refill_is_preserved_and_both_waits_must_elapse() {
        let g = guard(Policy {
            per_ip: Rate {
                refill_ms: 7,
                ..RATE
            },
            base_backoff_ms: 1,
            buckets_per_tenant: 24,
            ..POLICY
        });
        let mut s = open(&g, 1);
        assert_eq!(s.attempt("a", 0), Ok(()));
        assert_eq!(s.attempt("a", 3), Ok(()));
        assert_eq!(s.attempt("a", 4), Err(Backoff { retry_after_ms: 6 }));
        assert_eq!(s.attempt("a", 7), Err(Backoff { retry_after_ms: 3 }));
        assert_eq!(s.attempt("a", 10), Ok(()));
        assert_eq!(s.attempt("a", 11), Err(Backoff { retry_after_ms: 9 }));
        assert_eq!(s.attempt("a", 20), Ok(()));
        assert_eq!(s.attempt("a", 40), Ok(()));
        assert_eq!(s.attempt("a", 40), Ok(()));
        assert_eq!(s.attempt("a", 40), Err(Backoff { retry_after_ms: 10 }));
    }

    #[test]
    fn exponential_backoff_caps_resets_and_cannot_be_extended_by_polling() {
        let one = Rate {
            burst: 1,
            refill_ms: 1,
        };
        let mut s = open(
            &guard(Policy {
                per_ip: one,
                per_account: one,
                buckets_per_tenant: 105,
                ..POLICY
            }),
            1,
        );
        let mut now = 0;
        for delay in [3, 6, 12, 24, 25, 25] {
            assert_eq!(s.attempt("a", now), Ok(()));
            assert_eq!(
                s.attempt("a", now),
                Err(Backoff {
                    retry_after_ms: delay
                })
            );
            now += delay;
            assert_eq!(s.attempt("a", now - 1), Err(Backoff { retry_after_ms: 1 }));
        }
        let idle = now - 25 + POLICY.idle_ms;
        assert_eq!(s.attempt("a", idle), Ok(()));
        assert_eq!(s.attempt("a", idle), Err(Backoff { retry_after_ms: 3 }));
    }

    #[test]
    fn one_key_rotating_its_counterpart_leaves_room_for_an_unrelated_pair() {
        assert_eq!(POLICY.minimum_buckets(), Some(16));
        assert!(matches!(
            AuthRateBucketGuard::new(
                1,
                Policy {
                    buckets_per_tenant: 15,
                    ..POLICY
                }
            ),
            Err(InvalidPolicy)
        ));
        let by_ip = guard(POLICY);
        let by_account = guard(POLICY);
        let mut source = open(&by_ip, 1);
        for id in 1..=40 {
            let now = (i64::from(id) - 2).max(0) * RATE.refill_ms;
            assert_eq!(source.attempt(&id.to_string(), now), Ok(()));
            assert_eq!(open(&by_account, id).attempt("a", now), Ok(()));
        }
        for g in [by_ip, by_account] {
            assert_eq!(open(&g, 41).attempt("other", 380), Ok(()));
        }
    }

    fn occupy_twelve_slots(g: &Arc<AuthRateBucketGuard>, now: i64) {
        for id in 10..16 {
            assert_eq!(open(g, id).attempt(&id.to_string(), now), Ok(()));
        }
    }

    #[test]
    fn pressure_reclaims_only_idle_keys_and_never_latches_capacity() {
        let g = guard(POLICY);
        let mut a = open(&g, 1);
        let mut b = open(&g, 2);
        let mut c = open(&g, 3);
        assert_eq!(a.attempt("a", 0), Ok(()));
        assert_eq!(b.attempt("b", 50), Ok(()));
        occupy_twelve_slots(&g, 50);
        assert_eq!(c.attempt("c", 99), Err(Capacity));
        assert_eq!(b.attempt("b", 99), Ok(()));
        assert_eq!(b.attempt("b", 99), Ok(()));
        assert_eq!(c.attempt("c", 100), Ok(()));
        assert_eq!(b.attempt("b", 100), Err(Backoff { retry_after_ms: 9 }));
        assert_eq!(a.attempt("a", 100), Err(Capacity));
        assert_eq!(g.ledger.lock().unwrap().buckets.len(), 16);

        let tenant = Arc::new(AuthRateBucketGuard::new(2, POLICY).unwrap());
        let binding = Binding {
            tenant_id: 2,
            ..LIVE.binding
        };
        assert_eq!(
            tenant.connect(binding, PEER).unwrap().attempt("a", 0),
            Ok(())
        );
        assert_eq!(a.attempt("a", 200), Ok(()));
        assert_eq!(g.ledger.lock().unwrap().buckets.len(), 2);
    }

    #[test]
    fn sweep_recounts_requested_keys_and_capacity_does_not_partially_debit() {
        let g = guard(POLICY);
        let mut a = open(&g, 1);
        let mut b = open(&g, 2);
        assert_eq!(a.attempt("a", 0), Ok(()));
        assert_eq!(b.attempt("a", 90), Ok(()));
        occupy_twelve_slots(&g, 90);
        assert_eq!(open(&g, 16).attempt("10", 90), Ok(()));
        // Only the first IP expires. Replacing it and adding a new
        // account still needs two slots.
        assert_eq!(a.attempt("b", 100), Err(Capacity));
        assert_eq!(b.attempt("b", 100), Ok(()));
        assert_eq!(b.attempt("c", 100), Err(Capacity));
        assert_eq!(b.attempt("b", 100), Ok(()));
        assert_eq!(g.ledger.lock().unwrap().buckets.len(), 16);
    }
}
