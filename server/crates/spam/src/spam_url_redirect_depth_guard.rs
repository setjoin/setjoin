//! One serialized guard per server-issued message scan. Call begin for each
//! original link and follow for each absolute redirect **before** dispatch.
//! Supply complete, fresh DNS answers for that target. Disable automatic
//! redirects, pin a checked address and stop expansion on any denial.
//! Never restart a denied chain as a new original.
//!
//! This guard does no I/O. Only the current expansion borrows sensitive
//! inputs. Its budget stays charged on cancellation or network failure.
#![forbid(unsafe_code)]

use crate::spam_uribl_redirect_guard::{self as uribl, Chain, SpamUriblRedirectGuard};
pub use crate::spam_uribl_redirect_guard::{Hop, MAX_DNS_ANSWERS, MAX_HOPS};
pub use crate::url_shortener_risk_guard::{MAX_URLS, MAX_URL_BYTES};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub scan_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Every original and redirect, including duplicates across chains.
    pub max_urls: usize,
    /// Redirects per chain. The original has depth zero.
    pub max_hops: usize,
    /// Applies to both raw and canonical targets.
    pub max_url_bytes: usize,
}

pub const LIMITS: Policy = Policy {
    max_urls: MAX_URLS,
    max_hops: MAX_HOPS,
    max_url_bytes: MAX_URL_BYTES,
};

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_urls).contains(&self.max_urls)
            || !(1..=ceiling.max_hops).contains(&self.max_hops)
            || !(1..=ceiling.max_url_bytes).contains(&self.max_url_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    InvalidPolicy,
    InvalidTime,
    TooManyUrls,
    TooManyHops,
    Capacity,
    Target(uribl::Denial),
}

/// Construct in the host with url 2. The shared URIBL parser checks
/// url::Host::parse against the full URL and the original literal spelling.
#[macro_export]
macro_rules! spam_url_redirect_depth_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_url_redirect_depth_guard::SpamUrlRedirectDepthGuard::with_validator(
            $binding,
            $policy,
            |tenant| $crate::spam_uribl_redirect_guard!(tenant),
        )
    };
}

pub struct SpamUrlRedirectDepthGuard {
    binding: Binding,
    held_floor: Policy,
    revoked: bool,
    admitted: usize,
    validator: SpamUriblRedirectGuard,
}

impl SpamUrlRedirectDepthGuard {
    /// Trusted host macro hook. The validator owns the monotonic clock and
    /// canonical cycle checks for this scan.
    #[doc(hidden)]
    pub fn with_validator(
        binding: Binding,
        policy: Policy,
        make: fn(i64) -> Result<SpamUriblRedirectGuard, uribl::Denial>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.scan_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(LIMITS)?;
        Ok(Self {
            binding,
            held_floor: policy,
            revoked: false,
            admitted: 0,
            validator: make(binding.tenant_id).map_err(Denial::Target)?,
        })
    }

    /// Feed trusted revocation evidence even without a valid clock or policy.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if self.revoked || live.revoked {
            self.revoked = true;
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Start a separate chain without resetting the message budget.
    pub fn begin<'scan, 'url>(
        &'scan mut self,
        live: Live,
        now: i64,
        original: Hop<'url>,
    ) -> Result<Expansion<'scan, 'url>, Denial> {
        Expansion {
            scan: self,
            original,
            redirects: Vec::new(),
        }
        .admit(live, now, None)
    }
}

/// Keep this handle until the chain ends. Dropping it releases all borrowed
/// URLs and addresses. It cannot be cloned to branch or rewind a redirect.
#[must_use]
pub struct Expansion<'scan, 'url> {
    scan: &'scan mut SpamUrlRedirectDepthGuard,
    original: Hop<'url>,
    redirects: Vec<Hop<'url>>,
}

impl<'url> Expansion<'_, 'url> {
    pub fn depth(&self) -> usize {
        self.redirects.len()
    }

    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        self.scan.observe(live)
    }

    /// A failed redirect consumes the chain. Retain the returned handle
    /// to check the next Location before making another request.
    pub fn follow(self, live: Live, now: i64, next: Hop<'url>) -> Result<Self, Denial> {
        self.admit(live, now, Some(next))
    }

    fn admit(mut self, live: Live, now: i64, next: Option<Hop<'url>>) -> Result<Self, Denial> {
        self.observe(live)?;
        let policy = live.policy;
        policy.validate(self.scan.held_floor)?;
        if now < 0 || now == i64::MAX {
            return Err(Denial::InvalidTime);
        }
        let admitted = self
            .scan
            .admitted
            .checked_add(1)
            .filter(|&n| n <= policy.max_urls)
            .ok_or(Denial::TooManyUrls)?;
        if let Some(hop) = next {
            if self.depth() >= policy.max_hops {
                return Err(Denial::TooManyHops);
            }
            self.redirects
                .try_reserve(1)
                .map_err(|_| Denial::Capacity)?;
            self.redirects.push(hop);
        }

        // Recheck the short prefix under the live limits. This uses the
        // same canonical request keys and public-IP rules as offline scans.
        // Only the new target costs a URL.
        let limits = uribl::Policy {
            max_uris: policy.max_urls,
            max_hops: policy.max_hops,
            max_uri_bytes: policy.max_url_bytes,
        };
        let chain = Chain {
            original: self.original,
            redirects: &self.redirects,
        };
        let _ = self
            .scan
            .validator
            .evaluate(live.binding.tenant_id, limits, now, &[chain])
            .map_err(|reason| match reason {
                uribl::Denial::InvalidTime => Denial::InvalidTime,
                other => Denial::Target(other),
            })?;
        self.scan.admitted = admitted;
        self.scan.held_floor = policy;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surbl_uri_extract_cap_guard::Query;
    use std::net::{IpAddr, Ipv4Addr};

    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const START: &str = "https://example.com/a";
    const NEXT: &str = "http://other.example.com/b";
    const BINDING: Binding = Binding {
        tenant_id: 1,
        scan_id: 2,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        policy: LIMITS,
        revoked: false,
    };

    // The host owns url 2. Supply its parsed results for these fixtures,
    // including the legacy IPv4 spellings that must fail the raw check.
    fn guard(binding: Binding, policy: Policy) -> Result<SpamUrlRedirectDepthGuard, Denial> {
        SpamUrlRedirectDepthGuard::with_validator(binding, policy, |tenant| {
            SpamUriblRedirectGuard::with_parser(tenant, |raw, host| {
                let query = match host {
                    "134744072" | "010.010.010.010" | "8.526344" | "0x8080808" => {
                        Query::Address(PUBLIC)
                    }
                    _ => match host.trim_matches(['[', ']']).parse() {
                        Ok(ip) => Query::Address(ip),
                        Err(_) => Query::Domain(host.to_ascii_lowercase()),
                    },
                };
                let target = match raw {
                    "HTTPS://EXAMPLE.COM:443/path/../a" => START,
                    _ => raw,
                };
                Some((query, target.to_owned()))
            })
        })
    }

    fn hop(url: &str) -> Hop<'_> {
        Hop {
            url,
            addresses: &[PUBLIC],
        }
    }

    #[test]
    fn binding_precedes_revocation_even_with_invalid_clock_and_policy() -> Result<(), Denial> {
        let mut scan = guard(BINDING, LIMITS)?;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                scan_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(guard(binding, LIMITS).err(), Some(Denial::InvalidBinding));
        }
        let revoked = Live {
            revoked: true,
            policy: Policy {
                max_urls: 0,
                ..LIMITS
            },
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                scan_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            assert_eq!(
                scan.observe(Live { binding, ..revoked }),
                Err(Denial::InvalidBinding)
            );
        }
        let chain = scan.begin(LIVE, 0, hop(START))?;
        assert_eq!(
            chain.follow(revoked, -1, hop(NEXT)).err(),
            Some(Denial::Revoked)
        );
        assert_eq!(scan.observe(LIVE), Err(Denial::Revoked));
        assert_eq!(
            scan.observe(Live {
                binding: Binding {
                    scan_id: 7,
                    ..BINDING
                },
                ..LIVE
            }),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            scan.begin(LIVE, -1, hop(START)).err(),
            Some(Denial::Revoked)
        );
        Ok(())
    }

    #[test]
    fn bad_policy_and_time_never_charge_or_change_floors() -> Result<(), Denial> {
        let mut scan = guard(BINDING, LIMITS)?;
        drop(scan.begin(LIVE, 10, hop(START))?);
        for policy in [
            Policy {
                max_urls: 0,
                ..LIMITS
            },
            Policy {
                max_urls: MAX_URLS + 1,
                ..LIMITS
            },
            Policy {
                max_hops: 0,
                ..LIMITS
            },
            Policy {
                max_hops: MAX_HOPS + 1,
                ..LIMITS
            },
            Policy {
                max_url_bytes: 0,
                ..LIMITS
            },
            Policy {
                max_url_bytes: usize::MAX,
                ..LIMITS
            },
        ] {
            assert_eq!(guard(BINDING, policy).err(), Some(Denial::InvalidPolicy));
            assert_eq!(
                scan.begin(Live { policy, ..LIVE }, 99, hop(START)).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Policy {
                max_urls: 3,
                max_hops: 1,
                ..LIMITS
            },
            ..LIVE
        };
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                scan.begin(tight, now, hop(START)).err(),
                Some(Denial::InvalidTime)
            );
        }
        assert_eq!(scan.admitted, 1);
        assert_eq!(scan.held_floor, LIMITS);
        drop(scan.begin(tight, 10, hop(START))?);
        assert_eq!(
            scan.begin(LIVE, 99, hop(START)).err(),
            Some(Denial::InvalidPolicy)
        );
        drop(scan.begin(tight, 10, hop(START))?);
        assert_eq!(scan.admitted, 3);
        Ok(())
    }

    #[test]
    fn depth_resets_but_each_original_and_redirect_spends_message_budget() -> Result<(), Denial> {
        let live = Live {
            policy: Policy {
                max_hops: 1,
                max_urls: 4,
                ..LIMITS
            },
            ..LIVE
        };
        let mut scan = guard(BINDING, live.policy)?;
        let chain = scan.begin(live, 0, hop(START))?;
        assert_eq!(chain.depth(), 0);
        let chain = chain.follow(live, 1, hop(NEXT))?;
        assert_eq!(chain.depth(), 1);
        assert_eq!(
            chain.follow(live, 2, hop("https://example.com/c")).err(),
            Some(Denial::TooManyHops)
        );
        drop(
            scan.begin(live, 1, hop(START))?
                .follow(live, 1, hop(NEXT))?,
        );
        assert_eq!(
            scan.begin(live, 1, hop(START)).err(),
            Some(Denial::TooManyUrls)
        );
        assert_eq!(scan.admitted, 4);
        Ok(())
    }

    #[test]
    fn redirects_cannot_overrun_the_last_message_slot() -> Result<(), Denial> {
        let mut scan = guard(BINDING, LIMITS)?;
        for _ in 1..MAX_URLS {
            drop(scan.begin(LIVE, 1, hop(START))?);
        }
        let chain = scan.begin(LIVE, 1, hop(START))?;
        assert_eq!(
            chain.follow(LIVE, 1, hop(NEXT)).err(),
            Some(Denial::TooManyUrls)
        );
        assert_eq!(scan.admitted, MAX_URLS);
        Ok(())
    }

    #[test]
    fn tighter_byte_limit_rechecks_the_prefix_before_dispatch() -> Result<(), Denial> {
        let mut scan = guard(BINDING, LIMITS)?;
        let tight = Live {
            policy: Policy {
                max_url_bytes: START.len(),
                ..LIMITS
            },
            ..LIVE
        };
        let chain = scan.begin(LIVE, 2, hop(NEXT))?;
        assert_eq!(
            chain.follow(tight, 3, hop(START)).err(),
            Some(Denial::Target(uribl::Denial::UriTooLong))
        );
        let chain = scan.begin(tight, 2, hop(START))?;
        assert_eq!(
            chain.follow(tight, 1, hop(START)).err(),
            Some(Denial::InvalidTime)
        );
        assert_eq!(scan.admitted, 2);
        Ok(())
    }

    #[test]
    fn repeated_canonical_targets_at_any_depth_close_the_chain() -> Result<(), Denial> {
        let mut scan = guard(BINDING, LIMITS)?;
        for alias in [
            START,
            NEXT,
            "https://example.com/%61",
            "HTTPS://EXAMPLE.COM:443/path/../a",
        ] {
            let chain = scan
                .begin(LIVE, 0, hop(START))?
                .follow(LIVE, 0, hop(NEXT))?;
            assert_eq!(
                chain.follow(LIVE, 90, hop(alias)).err(),
                Some(Denial::Target(uribl::Denial::RedirectLoop))
            );
        }
        assert_eq!(scan.admitted, 8);
        Ok(())
    }

    #[test]
    fn reject_dangerous_schemes_and_hidden_text_on_every_target() -> Result<(), Denial> {
        let mut scan = guard(BINDING, LIMITS)?;
        for bad in [
            "javascript:run()",
            "data:text/plain,abc",
            "file:///x",
            "gopher://example.com/",
            "ftp://example.com",
            "//example.com",
            "https://@example.com/",
            "https://example.com/%0c",
            "https://example.com/%E2%80%AE",
            "https://example.com/%250A",
        ] {
            assert!(scan.begin(LIVE, 90, hop(bad)).is_err());
            assert!(scan
                .begin(LIVE, 0, hop(START))?
                .follow(LIVE, 90, hop(bad))
                .is_err());
        }
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let url = format!("{NEXT}/{c}/../x");
            assert_eq!(
                scan.begin(LIVE, 0, hop(START))?
                    .follow(LIVE, 90, hop(&url))
                    .err(),
                Some(Denial::Target(uribl::Denial::InvalidUri))
            );
        }
        Ok(())
    }

    #[test]
    fn public_answers_cannot_mask_unsafe_or_noncanonical_literals() -> Result<(), Denial> {
        let mut scan = guard(BINDING, LIMITS)?;
        for host in [
            "localhost",
            "x.LOCALHOST",
            "metadata.google.internal",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "168.63.129.16",
            "134744072",
            "010.010.010.010",
            "8.526344",
            "0x8080808",
            "[::1]",
            "[fe80::1]",
            "[fd00:ec2::254]",
            "[::ffff:127.0.0.1]",
            "[::ffff:169.254.169.254]",
        ] {
            let url = format!("https://{host}/");
            assert_eq!(
                scan.begin(LIVE, 0, hop(START))?
                    .follow(LIVE, 90, hop(&url))
                    .err(),
                Some(Denial::Target(uribl::Denial::UnsafeHost))
            );
        }
        drop(scan.begin(LIVE, 0, hop("https://8.8.8.8/"))?);
        Ok(())
    }

    #[test]
    fn every_dns_answer_must_be_public_and_denials_are_content_free() -> Result<(), Denial> {
        let mut scan = guard(BINDING, LIMITS)?;
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        for addresses in [&[][..], &[PUBLIC, mapped], &[PUBLIC; MAX_DNS_ANSWERS + 1]] {
            let next = Hop {
                url: NEXT,
                addresses,
            };
            let denied = scan
                .begin(LIVE, 0, hop(START))?
                .follow(LIVE, 90, next)
                .err();
            assert_eq!(denied, Some(Denial::Target(uribl::Denial::UnsafeDns)));
            assert_eq!(format!("{denied:?}"), "Some(Target(UnsafeDns))");
        }
        Ok(())
    }
}
