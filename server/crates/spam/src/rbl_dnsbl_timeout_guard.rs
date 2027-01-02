//! Preflight one SMTP peer and the complete configured zone list once per
//! message. Share a guard across all listeners for a verified tenant. Stop on
//! denial, never retry a prefix or create a fresh guard to reset the budget.
//! Dispatch admitted work immediately. Only the trusted resolver receives
//! addresses and zones. Never log them or use a clean signal to grant delivery.
#![forbid(unsafe_code)]

use std::{
    collections::VecDeque,
    future::{poll_fn, Future},
    net::IpAddr,
    pin::pin,
    task::Poll,
    time::{Duration, Instant},
};

pub const MAX_ZONES_PER_MESSAGE: usize = 16;
pub const MAX_LOOKUPS_PER_WINDOW: usize = 4096;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 5_000;
const MAX_IP_BYTES: usize = 45;
const MAX_DNS_NAME_BYTES: usize = 253;

/// Live settings from the tenant configuration. Changing the limits does
/// not discard previously admitted queries.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_zones_per_message: usize,
    pub max_lookups_per_window: usize,
    pub timeout_ms: u64,
    pub strict: bool,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_ZONES_PER_MESSAGE).contains(&self.max_zones_per_message)
            || !(1..=MAX_LOOKUPS_PER_WINDOW).contains(&self.max_lookups_per_window)
            || self.max_zones_per_message > self.max_lookups_per_window
            || !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidTarget,
    UnsafeTarget,
    InvalidZone,
    TooManyZones,
    RateLimited,
    Capacity,
}

/// The resolver must verify provider-specific listing codes. Map unexpected
/// answers, transport failures and ambiguous negative responses to Failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Answer {
    Listed,
    NxDomain,
    NoData,
    ServFail,
    Timeout,
    Failure,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Listed,
    /// Every zone returned a definitive negative.
    Clean,
    /// Strict policy requires deferral.
    TempFail,
    /// Relaxed policy allows other checks to continue without a clean signal.
    Inconclusive,
}

/// Construct in the host that owns the workspace URL parser. Rust's strict
/// IP parser must independently agree before any address is admitted.
#[macro_export]
macro_rules! rbl_dnsbl_timeout_guard {
    ($tenant:expr, $window_seconds:expr $(,)?) => {
        $crate::rbl_dnsbl_timeout_guard::RblDnsblTimeoutGuard::with_parser(
            $tenant,
            $window_seconds,
            |host| match ::url::Host::parse(host).ok()? {
                ::url::Host::Ipv4(ip) => Some(::std::net::IpAddr::V4(ip)),
                ::url::Host::Ipv6(ip) => Some(::std::net::IpAddr::V6(ip)),
                ::url::Host::Domain(_) => None,
            },
        )
    };
}

pub struct RblDnsblTimeoutGuard {
    tenant_id: i64,
    window_seconds: i64,
    parse_host: fn(&str) -> Option<IpAddr>,
    last_now: i64,
    // One expiry per charged query, ordered by admission time.
    expiries: VecDeque<i64>,
}

impl RblDnsblTimeoutGuard {
    /// Trusted parser adapter for the host macro.
    #[doc(hidden)]
    pub fn with_parser(
        tenant_id: i64,
        window_seconds: i64,
        parse_host: fn(&str) -> Option<IpAddr>,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_WINDOW_SECONDS).contains(&window_seconds) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            window_seconds,
            parse_host,
            last_now: 0,
            expiries: VecDeque::new(),
        })
    }

    /// Charge the entire batch atomically in a rolling window. Supply
    /// monotonic seconds and a bare IP literal from the trusted SMTP peer.
    /// Cancellation, early listings and timeouts do not refund the charge.
    pub fn admit<'a>(
        &mut self,
        tenant_id: i64,
        now: i64,
        policy: Policy,
        target: &str,
        zones: &'a [&'a str],
    ) -> Result<Batch<'a>, Denial> {
        if tenant_id != self.tenant_id {
            return Err(Denial::Forbidden);
        }
        policy.validate()?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expiry = now
            .checked_add(self.window_seconds)
            .ok_or(Denial::InvalidTime)?;
        if zones.is_empty() {
            return Err(Denial::InvalidZone);
        }
        if zones.len() > policy.max_zones_per_message {
            return Err(Denial::TooManyZones);
        }
        let expired = self.expiries.partition_point(|&end| end <= now);
        let live = self
            .expiries
            .len()
            .checked_sub(expired)
            .ok_or(Denial::Capacity)?;
        let total = live.checked_add(zones.len()).ok_or(Denial::Capacity)?;
        if total > policy.max_lookups_per_window {
            return Err(Denial::RateLimited);
        }

        let address = public_target(target, self.parse_host)?;
        // Reversing four decimal labels preserves length. IPv6 uses 32
        // nibbles separated by 31 dots. Include the dot before the zone.
        let reverse_len = match address {
            IpAddr::V4(ip) => ip
                .octets()
                .iter()
                .try_fold(3usize, |len, octet| {
                    len.checked_add(match octet {
                        0..=9 => 1,
                        10..=99 => 2,
                        _ => 3,
                    })
                })
                .ok_or(Denial::Capacity)?,
            IpAddr::V6(_) => 63,
        };
        for (index, zone) in zones.iter().enumerate() {
            if !valid_zone(zone, reverse_len)
                || zones
                    .iter()
                    .take(index)
                    .any(|other| other.eq_ignore_ascii_case(zone))
            {
                return Err(Denial::InvalidZone);
            }
        }

        if total > self.expiries.len() {
            let extra = total
                .checked_sub(self.expiries.len())
                .ok_or(Denial::Capacity)?;
            self.expiries
                .try_reserve(extra)
                .map_err(|_| Denial::Capacity)?;
        }
        self.expiries.drain(..expired);
        self.expiries
            .extend(std::iter::repeat_n(expiry, zones.len()));
        self.last_now = now;
        Ok(Batch {
            address,
            zones,
            timeout: Duration::from_millis(policy.timeout_ms),
            strict: policy.strict,
        })
    }
}

fn valid_zone(zone: &str, reverse_len: usize) -> bool {
    if zone.len() > MAX_DNS_NAME_BYTES
        || reverse_len
            .checked_add(1)
            .and_then(|n| n.checked_add(zone.len()))
            .is_none_or(|n| n > MAX_DNS_NAME_BYTES)
    {
        return false;
    }
    let Some((_, suffix)) = zone.rsplit_once('.') else {
        return false;
    };
    suffix.len() >= 2
        && suffix.bytes().all(|b| b.is_ascii_alphabetic())
        && ![
            "localhost",
            "local",
            "internal",
            "arpa",
            "onion",
            "invalid",
            "alt",
        ]
        .iter()
        .any(|s| suffix.eq_ignore_ascii_case(s))
        && zone.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label
                    .get(..4)
                    .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn public_target(raw: &str, parse_host: fn(&str) -> Option<IpAddr>) -> Result<IpAddr, Denial> {
    if raw.len() > MAX_IP_BYTES {
        return Err(Denial::InvalidTarget);
    }
    // Reject integer, abbreviated, octal, hex and escaped IPv4 forms before
    // the URL parser can normalize them. Host syntax brackets IPv6 only.
    let ip = raw.parse::<IpAddr>().map_err(|_| Denial::InvalidTarget)?;
    let parsed = if ip.is_ipv6() {
        let mut host = String::new();
        host.try_reserve(MAX_IP_BYTES + 2)
            .map_err(|_| Denial::Capacity)?;
        host.push('[');
        host.push_str(raw);
        host.push(']');
        parse_host(&host)
    } else {
        parse_host(raw)
    };
    if parsed != Some(ip) {
        return Err(Denial::InvalidTarget);
    }
    let address = ip.to_canonical();
    // Keep the outbound exclusions in url_shortener_risk_guard, including
    // metadata, CGNAT, documentation, transition and reserved ranges.
    let public = match address {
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
    };
    public.then_some(address).ok_or(Denial::UnsafeTarget)
}

/// Single-use admission. Dropping it leaves the full reservation charged.
#[must_use]
pub struct Batch<'a> {
    address: IpAddr,
    zones: &'a [&'a str],
    timeout: Duration,
    strict: bool,
}

impl<'a> Batch<'a> {
    /// Use one cancellation-safe, nonblocking DNS request per zone with no
    /// retries or search suffixes. Supply a monotonic timer such as Tokio's
    /// sleep. Release the tenant guard before awaiting this operation.
    pub async fn resolve<F, T>(
        self,
        mut lookup: impl FnMut(IpAddr, &'a str) -> F,
        mut sleep: impl FnMut(Duration) -> T,
    ) -> Verdict
    where
        F: Future<Output = Answer>,
        T: Future<Output = ()>,
    {
        let mut verdict = Verdict::Clean;
        for zone in self.zones {
            let start = Instant::now();
            let mut timer = pin!(sleep(self.timeout));
            let mut query = pin!(lookup(self.address, zone));
            let answer = poll_fn(|cx| {
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Answer::Timeout);
                }
                let reply = query.as_mut().poll(cx);
                if start.elapsed() >= self.timeout
                    || (reply.is_ready() && timer.as_mut().poll(cx).is_ready())
                {
                    Poll::Ready(Answer::Timeout)
                } else {
                    reply
                }
            })
            .await;
            match answer {
                Answer::Listed => return Verdict::Listed,
                Answer::NxDomain | Answer::NoData => {}
                Answer::ServFail | Answer::Timeout | Answer::Failure => {
                    verdict = if self.strict {
                        Verdict::TempFail
                    } else {
                        Verdict::Inconclusive
                    };
                }
            }
        }
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{pending, ready},
        task::{Context, Waker},
    };

    const POLICY: Policy = Policy {
        max_zones_per_message: 2,
        max_lookups_per_window: 3,
        timeout_ms: MIN_TIMEOUT_MS,
        strict: true,
    };
    const PEER: &str = "1.1.1.1";
    const ZONES: &[&str] = &["one.example", "two.example"];
    const ONE: &[&str] = &["one.example"];

    // The host supplies url. Model its bracketed IPv6 contract here.
    fn parse(host: &str) -> Option<IpAddr> {
        if host.contains(':') {
            host.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
        } else {
            host.parse().ok()
        }
    }

    fn guard() -> Result<RblDnsblTimeoutGuard, Denial> {
        RblDnsblTimeoutGuard::with_parser(7, 10, parse)
    }

    fn poll(future: impl Future<Output = Verdict>) -> Poll<Verdict> {
        pin!(future).poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn invalid_settings_and_time_cannot_advance_the_window() -> Result<(), Denial> {
        for window in [0, -1, MAX_WINDOW_SECONDS + 1, i64::MAX] {
            assert_eq!(
                RblDnsblTimeoutGuard::with_parser(7, window, parse).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            RblDnsblTimeoutGuard::with_parser(0, 10, parse).err(),
            Some(Denial::Forbidden)
        );
        let mut g = guard()?;
        let _ = g.admit(7, 1, POLICY, PEER, ZONES)?;
        for policy in [
            Policy {
                max_zones_per_message: 0,
                ..POLICY
            },
            Policy {
                max_zones_per_message: MAX_ZONES_PER_MESSAGE + 1,
                max_lookups_per_window: MAX_LOOKUPS_PER_WINDOW,
                ..POLICY
            },
            Policy {
                max_lookups_per_window: 0,
                ..POLICY
            },
            Policy {
                max_lookups_per_window: 1,
                ..POLICY
            },
            Policy {
                max_lookups_per_window: MAX_LOOKUPS_PER_WINDOW + 1,
                ..POLICY
            },
            Policy {
                timeout_ms: MIN_TIMEOUT_MS - 1,
                ..POLICY
            },
            Policy {
                timeout_ms: MAX_TIMEOUT_MS + 1,
                ..POLICY
            },
            Policy {
                timeout_ms: u64::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.admit(7, 100, policy, PEER, ONE).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX - 9, i64::MAX] {
            assert_eq!(
                g.admit(7, now, POLICY, PEER, ONE).err(),
                Some(Denial::InvalidTime)
            );
        }
        assert_eq!(
            g.admit(8, 100, POLICY, PEER, ONE).err(),
            Some(Denial::Forbidden)
        );
        assert_eq!(g.last_now, 1);
        assert_eq!(g.expiries, [11, 11]);
        let ceiling = Policy {
            max_zones_per_message: MAX_ZONES_PER_MESSAGE,
            max_lookups_per_window: MAX_LOOKUPS_PER_WINDOW,
            timeout_ms: MAX_TIMEOUT_MS,
            strict: true,
        };
        assert!(g.admit(7, 1, ceiling, PEER, ONE).is_ok());
        Ok(())
    }

    #[test]
    fn rolling_budget_charges_whole_batches_and_reuses_only_expired_slots() -> Result<(), Denial> {
        let mut g = guard()?;
        assert_eq!(
            g.admit(7, 0, POLICY, PEER, &["a.example", "b.example", "c.example"])
                .err(),
            Some(Denial::TooManyZones)
        );
        assert!(g.admit(7, 0, POLICY, PEER, ZONES).is_ok());
        assert_eq!(
            g.admit(7, 5, POLICY, PEER, ZONES).err(),
            Some(Denial::RateLimited)
        );
        assert!(g.admit(7, 5, POLICY, PEER, ONE).is_ok());
        assert_eq!(
            g.admit(7, 9, POLICY, "8.8.8.8", ONE).err(),
            Some(Denial::RateLimited)
        );
        assert!(g.admit(7, 10, POLICY, PEER, ZONES).is_ok());
        assert_eq!(g.expiries, [15, 20, 20]);
        let tighter = Policy {
            max_lookups_per_window: 2,
            ..POLICY
        };
        assert_eq!(
            g.admit(7, 15, tighter, PEER, ONE).err(),
            Some(Denial::RateLimited)
        );
        assert!(g.admit(7, 15, POLICY, PEER, ONE).is_ok());
        assert_eq!(g.expiries, [20, 20, 25]);
        assert!(guard()?.admit(7, 0, POLICY, PEER, ZONES).is_ok());
        Ok(())
    }

    #[test]
    fn suppress_special_and_ambiguous_targets_before_charging() -> Result<(), Denial> {
        let mut g = guard()?;
        for raw in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:a9fe:a9fe",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            assert_eq!(
                g.admit(7, 10, POLICY, raw, ONE).err(),
                Some(Denial::UnsafeTarget)
            );
        }
        for raw in [
            "",
            "host.example",
            "1.1",
            "16843009",
            "0x01010101",
            "01.1.1.1",
            "1.1.1.1.",
            "1.1.1.1:53",
            "%31.1.1.1",
            "1.1.1.1\n",
            "::ffff:01.1.1.1",
            &"1".repeat(46),
        ] {
            assert_eq!(
                g.admit(7, 10, POLICY, raw, ONE).err(),
                Some(Denial::InvalidTarget)
            );
        }
        assert!(g.expiries.is_empty());
        assert_eq!(g.last_now, 0);
        assert_eq!(
            public_target(PEER, |_| "8.8.8.8".parse().ok()),
            Err(Denial::InvalidTarget)
        );
        assert_eq!(
            public_target("::ffff:1.1.1.1", parse)?,
            public_target(PEER, parse)?
        );
        assert!(g.admit(7, 0, POLICY, "2606:4700:4700::1111", ONE).is_ok());
        Ok(())
    }

    #[test]
    fn reject_entire_invalid_zone_list_including_invisible_tail() -> Result<(), Denial> {
        let mut g = guard()?;
        assert_eq!(
            g.admit(7, 1, POLICY, PEER, &[]).err(),
            Some(Denial::InvalidZone)
        );
        for bad in [
            "",
            ".example",
            "bl..example",
            "bl.example.",
            "bl",
            "bl.local",
            "bl.OnIoN",
            "bl.INVALID",
            "bl.alt",
            "1.1.1.1",
            "-bl.example",
            "bl-.example",
            "xn--bl.example",
            "bl_.example",
            "ONE.EXAMPLE",
            &format!("{}.example", "z".repeat(64)),
            &"z".repeat(254),
        ] {
            assert_eq!(
                g.admit(7, 1, POLICY, PEER, &["one.example", bad]).err(),
                Some(Denial::InvalidZone)
            );
        }
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let zone = format!("b{c}l.example");
            assert_eq!(
                g.admit(7, 1, POLICY, PEER, &[&zone]).err(),
                Some(Denial::InvalidZone)
            );
        }
        assert_eq!(g.last_now, 0);
        assert!(g.expiries.is_empty());
        let label = "a".repeat(63);
        let zone = format!("{label}.{label}.{}", "b".repeat(61));
        let v6 = "2606:4700:4700::1111";
        assert!(g.admit(7, 0, POLICY, v6, &[&zone]).is_ok());
        assert_eq!(
            g.admit(7, 1, POLICY, v6, &[&format!("{zone}b")]).err(),
            Some(Denial::InvalidZone)
        );
        Ok(())
    }

    #[test]
    fn only_complete_negatives_are_clean_and_listings_win() -> Result<(), Denial> {
        for (first, second, strict, expected) in [
            (Answer::NxDomain, Answer::NoData, true, Verdict::Clean),
            (Answer::ServFail, Answer::NxDomain, true, Verdict::TempFail),
            (Answer::NoData, Answer::Timeout, true, Verdict::TempFail),
            (Answer::Failure, Answer::NoData, true, Verdict::TempFail),
            (Answer::Timeout, Answer::Listed, true, Verdict::Listed),
            (
                Answer::ServFail,
                Answer::Timeout,
                false,
                Verdict::Inconclusive,
            ),
            (Answer::Listed, Answer::ServFail, false, Verdict::Listed),
        ] {
            let mut g = guard()?;
            let batch = g.admit(7, 0, Policy { strict, ..POLICY }, PEER, ZONES)?;
            let result = poll(batch.resolve(
                |_, zone| ready(if zone == "one.example" { first } else { second }),
                |_| pending(),
            ));
            assert_eq!(result, Poll::Ready(expected));
            assert_eq!(g.expiries.len(), 2);
        }
        Ok(())
    }

    #[test]
    fn timer_cancels_a_pending_query_without_polling_it_again() -> Result<(), Denial> {
        use std::cell::Cell;

        let mut g = guard()?;
        let batch = g.admit(7, 0, POLICY, PEER, ONE)?;
        let elapsed = Cell::new(false);
        let mut result = pin!(batch.resolve(
            |_, _| poll_fn(|_| {
                assert!(!elapsed.get());
                Poll::Pending
            }),
            |_| poll_fn(|_| {
                if elapsed.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(result.as_mut().poll(&mut cx), Poll::Pending);
        elapsed.set(true);
        assert_eq!(
            result.as_mut().poll(&mut cx),
            Poll::Ready(Verdict::TempFail)
        );
        Ok(())
    }

    #[test]
    fn deadline_reached_during_lookup_poll_prevents_a_clean_verdict() -> Result<(), Denial> {
        use std::cell::Cell;

        for (strict, expected) in [(true, Verdict::TempFail), (false, Verdict::Inconclusive)] {
            let elapsed = Cell::new(false);
            let batch = guard()?.admit(7, 0, Policy { strict, ..POLICY }, PEER, ONE)?;
            let result = poll(batch.resolve(
                |_, _| {
                    poll_fn(|_| {
                        elapsed.set(true);
                        Poll::Ready(Answer::NoData)
                    })
                },
                |_| {
                    poll_fn(|_| {
                        if elapsed.get() {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                },
            ));
            assert_eq!(result, Poll::Ready(expected));
        }
        Ok(())
    }

    #[test]
    fn deadline_wins_a_tie_and_timeout_does_not_disable_a_zone() -> Result<(), Denial> {
        let mut g = guard()?;
        let mut timers = 0;
        let batch = g.admit(7, 0, POLICY, PEER, ZONES)?;
        let result = poll(batch.resolve(
            |_, _| ready(Answer::NxDomain),
            |duration| {
                assert_eq!(duration, Duration::from_millis(POLICY.timeout_ms));
                timers += 1;
                ready(())
            },
        ));
        assert_eq!(result, Poll::Ready(Verdict::TempFail));
        assert_eq!(timers, 2);
        let retry = g.admit(7, 1, POLICY, PEER, ONE)?;
        assert_eq!(
            poll(retry.resolve(|_, _| ready(Answer::Listed), |_| pending())),
            Poll::Ready(Verdict::Listed)
        );
        assert_eq!(
            g.admit(7, 1, POLICY, PEER, ONE).err(),
            Some(Denial::RateLimited)
        );
        Ok(())
    }
}
