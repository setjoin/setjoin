//! Evaluate one resolved envelope destination at each automatic forwarding hop.
//! Refresh the trusted directory, tenant policy and item hold on every attempt.
//! The reducer must recheck the decision and commit delivery, local retention
//! and audit together. A receipt alone grants no authority.
#![forbid(unsafe_code)]

pub use crate::recoverable_items::Hold;
pub use crate::send_recipient_quota::Mailbox;

/// Limit per domain list, including duplicates.
pub const MAX_DOMAINS: usize = 100;
/// A tenant can impose a lower positive limit.
pub const MAX_HOPS: usize = 10;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Tier {
    #[default]
    Off,
    Internal,
    /// Internal destinations plus explicitly approved external domains.
    Allowlist,
    On,
}

/// One live snapshot for the authorized mailbox. Supply the complete lists of
/// exact DNS names. Missing hold evidence is distinct from `Some(Hold::None)`.
#[derive(Clone, Copy)]
pub struct LivePolicy<'a> {
    pub mailbox: Mailbox,
    pub primary_address: &'a str,
    pub hold: Option<Hold>,
    pub tier: Tier,
    pub internal_domains: &'a [&'a str],
    pub approved_domains: &'a [&'a str],
    /// Inclusive limit on completed forwards, including the proposed hop.
    pub max_hops: usize,
}

/// Resolve aliases to their final bare addresses before evaluation. Use the
/// transport's complete trace, never a user-supplied hop count or header.
#[derive(Clone, Copy)]
pub struct AutoForward<'a> {
    pub mailbox: Mailbox,
    pub destination: &'a str,
    pub keep_copy: bool,
    pub hop_count: usize,
    /// One canonical forwarding address per completed hop, excluding this one.
    pub prior_forwarders: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Internal,
    ApprovedExternal,
    External,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardPlan {
    pub route: Route,
    /// Append the current primary address to the trace on successful handoff.
    pub next_hop_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    MissingPolicy,
    InvalidScope,
    Disabled,
    InvalidPolicy,
    UnknownHold,
    CopyRequired,
    InvalidSource,
    InvalidDestination,
    HopLimit,
    InvalidTrace,
    ForwardingLoop,
    ExternalBlocked,
    DomainNotApproved,
}

/// Fixed-size audit data for both outcomes. No addresses, domain names, trace
/// entries or message data are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct AuditReceipt {
    pub mailbox: Mailbox,
    pub tier: Option<Tier>,
    pub hop_count: usize,
    /// A denial always leaves the local delivery intact.
    pub keep_copy: bool,
    pub decision: Result<ForwardPlan, Denial>,
}

/// Supply `None` for an unavailable or incomplete snapshot. A held item
/// requires an explicit keep-copy request even for an internal destination.
pub fn evaluate(request: AutoForward<'_>, live: Option<&LivePolicy<'_>>) -> AuditReceipt {
    let mailbox = request.mailbox;
    let (tier, decision) = match live {
        None => (None, Err(Denial::MissingPolicy)),
        Some(policy)
            if mailbox.tenant_id <= 0 || mailbox.mailbox_id <= 0 || mailbox != policy.mailbox =>
        {
            (None, Err(Denial::InvalidScope))
        }
        Some(policy) => (Some(policy.tier), policy.check(request)),
    };
    AuditReceipt {
        mailbox,
        tier,
        hop_count: request.hop_count,
        keep_copy: request.keep_copy || decision.is_err(),
        decision,
    }
}

impl LivePolicy<'_> {
    fn check(&self, request: AutoForward<'_>) -> Result<ForwardPlan, Denial> {
        use Denial::*;

        if !(1..=MAX_HOPS).contains(&self.max_hops)
            || !(1..=MAX_DOMAINS).contains(&self.internal_domains.len())
            || self.approved_domains.len() > MAX_DOMAINS
            || !self
                .internal_domains
                .iter()
                .chain(self.approved_domains)
                .all(|d| valid_domain(d))
        {
            return Err(InvalidPolicy);
        }
        if self.hold.ok_or(UnknownHold)? != Hold::None && !request.keep_copy {
            return Err(CopyRequired);
        }
        let source_domain = address_domain(self.primary_address).ok_or(InvalidSource)?;
        if !listed(source_domain, self.internal_domains) {
            return Err(InvalidSource);
        }
        let domain = address_domain(request.destination).ok_or(InvalidDestination)?;
        let next_hop_count = request
            .hop_count
            .checked_add(1)
            .filter(|&count| count <= self.max_hops)
            .ok_or(HopLimit)?;
        check_trace(self.primary_address, request)?;

        let route = match self.tier {
            Tier::Off => return Err(Disabled),
            _ if listed(domain, self.internal_domains) => Route::Internal,
            Tier::Internal => return Err(ExternalBlocked),
            Tier::Allowlist if listed(domain, self.approved_domains) => Route::ApprovedExternal,
            Tier::Allowlist => return Err(DomainNotApproved),
            Tier::On => Route::External,
        };
        Ok(ForwardPlan {
            route,
            next_hop_count,
        })
    }
}

fn listed(domain: &str, domains: &[&str]) -> bool {
    domains.iter().any(|d| d.eq_ignore_ascii_case(domain))
}

fn check_trace(source: &str, request: AutoForward<'_>) -> Result<(), Denial> {
    let prior = request.prior_forwarders;
    if prior.len() != request.hop_count {
        return Err(Denial::InvalidTrace);
    }
    if source.eq_ignore_ascii_case(request.destination) {
        return Err(Denial::ForwardingLoop);
    }
    // At most MAX_HOPS - 1 entries. Check the whole path without allocating
    // a set or accepting a trace that already contains a cycle.
    for (index, &address) in prior.iter().enumerate() {
        if address_domain(address).is_none() {
            return Err(Denial::InvalidTrace);
        }
        if address.eq_ignore_ascii_case(source)
            || address.eq_ignore_ascii_case(request.destination)
            || prior
                .iter()
                .take(index)
                .any(|p| p.eq_ignore_ascii_case(address))
        {
            return Err(Denial::ForwardingLoop);
        }
    }
    Ok(())
}

// Bare ASCII dot-atoms only. Bound the whole path before scanning any bytes.
fn address_domain(address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && valid_domain(domain))
    .then_some(domain)
}

// ASCII case is the only normalization. Require a qualified DNS name and
// reject IDNA A-labels at every depth, even under the unrestricted tier.
fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.rsplit_once('.').is_some_and(|(_, last)| {
            last.bytes().any(|b| b.is_ascii_alphabetic())
                && !last
                    .strip_prefix("0x")
                    .or_else(|| last.strip_prefix("0X"))
                    .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        && domain.split('.').all(|label| {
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

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const MAILBOX: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 7,
    };
    const INTERNAL: &str = "other@Branch.Test";
    const APPROVED: &str = "team+work@Partner.TEST";
    const OTHER: &str = "other@outside.test";
    const POLICY: LivePolicy<'static> = LivePolicy {
        mailbox: MAILBOX,
        primary_address: "owner@example.test",
        hold: Some(Hold::None),
        tier: Tier::Allowlist,
        internal_domains: &["EXAMPLE.test", "branch.test"],
        approved_domains: &["partner.test"],
        max_hops: 3,
    };
    const REQUEST: AutoForward<'static> = AutoForward {
        mailbox: MAILBOX,
        destination: APPROVED,
        keep_copy: false,
        hop_count: 0,
        prior_forwarders: &[],
    };

    fn to(destination: &str) -> AutoForward<'_> {
        AutoForward {
            destination,
            ..REQUEST
        }
    }

    fn check(request: AutoForward<'_>, policy: LivePolicy<'_>) -> Result<Route, Denial> {
        let receipt = evaluate(request, Some(&policy));
        match receipt.decision {
            Ok(plan) => {
                assert_eq!(receipt.keep_copy, request.keep_copy);
                Ok(plan.route)
            }
            Err(reason) => {
                assert!(receipt.keep_copy);
                Err(reason)
            }
        }
    }

    #[test]
    fn tiers_apply_to_exact_tenant_and_approved_domains() {
        let internal = Ok(Route::Internal);
        let external = Ok(Route::External);
        assert_eq!(Tier::default(), Tier::Off);
        for (tier, expected) in [
            (Tier::Off, [Err(Disabled); 3]),
            (
                Tier::Internal,
                [internal, Err(ExternalBlocked), Err(ExternalBlocked)],
            ),
            (
                Tier::Allowlist,
                [
                    internal,
                    Ok(Route::ApprovedExternal),
                    Err(DomainNotApproved),
                ],
            ),
            (Tier::On, [internal, external, external]),
        ] {
            let policy = LivePolicy { tier, ..POLICY };
            let actual = [INTERNAL, APPROVED, OTHER].map(|address| check(to(address), policy));
            assert_eq!(actual, expected);
        }
        let revoked = LivePolicy {
            approved_domains: &[],
            ..POLICY
        };
        assert_eq!(check(REQUEST, revoked), Err(DomainNotApproved));
    }

    #[test]
    fn no_suffix_subdomain_or_local_part_matches() {
        for destination in [
            "x@sub.partner.test",
            "x@notpartner.test",
            "x@partner.test.invalid",
            "partner.test@outside.test",
            "x@sub.example.test",
            "x@otherexample.test",
        ] {
            assert_eq!(check(to(destination), POLICY), Err(DomainNotApproved));
        }
    }

    #[test]
    fn empty_internal_domains_invalidate_the_policy_before_source_checks() {
        let policy = LivePolicy {
            internal_domains: &[],
            ..POLICY
        };
        assert_eq!(check(REQUEST, policy), Err(InvalidPolicy));
    }

    #[test]
    fn invalid_domain_anywhere_invalidates_the_entire_snapshot() {
        let label = "a".repeat(64);
        let long = format!("{label}.test");
        for bad in [
            "",
            "test",
            "*.test",
            "partner.test.",
            ".partner.test",
            "a..test",
            "-a.test",
            "a-.test",
            "a_b.test",
            " partner.test",
            "partner.test ",
            "p\u{430}rtner.test",
            "partner\u{3002}test",
            "x.Xn--pple-43d.test",
            "xn--bcher-kva.test",
            "192.0.2.1",
            "0xc0.0X00.0x02.0X01",
            "8.0x",
            "x.test\r\n",
            &long,
        ] {
            let approved = LivePolicy {
                approved_domains: &["partner.test", bad],
                ..POLICY
            };
            let internal = LivePolicy {
                internal_domains: &["example.test", bad],
                ..POLICY
            };
            assert_eq!(check(REQUEST, approved), Err(InvalidPolicy));
            assert_eq!(check(REQUEST, internal), Err(InvalidPolicy));
            let target = format!("x@{bad}");
            let on = LivePolicy {
                tier: Tier::On,
                ..POLICY
            };
            assert_eq!(check(to(&target), on), Err(InvalidDestination));
        }
    }

    #[test]
    fn bare_address_validation_covers_source_target_and_history() {
        for bad in [
            "",
            "@example.test",
            "a..b@example.test",
            "a@b@example.test",
            "X <a@example.test>",
            "a@example.test,b@example.test",
            "a@example.test\r\nBcc:x@partner.test",
            "a\0@example.test",
            "a\u{202e}@example.test",
            "x@[::1]",
            "a@example.test ",
        ] {
            let source = LivePolicy {
                primary_address: bad,
                ..POLICY
            };
            assert_eq!(check(REQUEST, source), Err(InvalidSource));
            assert_eq!(check(to(bad), POLICY), Err(InvalidDestination));
            let trace = AutoForward {
                hop_count: 1,
                prior_forwarders: &[bad],
                ..REQUEST
            };
            assert_eq!(check(trace, POLICY), Err(InvalidTrace));
        }
        let foreign = LivePolicy {
            primary_address: OTHER,
            ..POLICY
        };
        assert_eq!(check(REQUEST, foreign), Err(InvalidSource));
    }

    #[test]
    fn size_limits_are_inclusive_and_lists_cannot_be_truncated() {
        let local = "x".repeat(64);
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(domain.len(), 253);
        assert!(valid_domain(&domain));
        assert!(!valid_domain(&format!("{domain}b")));
        let address = format!("{local}@{label}.{label}.{}", "b".repeat(61));
        assert_eq!(address.len(), 254);
        assert!(address_domain(&address).is_some());
        assert!(address_domain(&format!("{address}b")).is_none());
        assert!(address_domain(&format!("x{local}@a.test")).is_none());
        let full = LivePolicy {
            approved_domains: &["partner.test"; MAX_DOMAINS],
            ..POLICY
        };
        assert_eq!(check(REQUEST, full), Ok(Route::ApprovedExternal));
        let excess = ["example.test"; MAX_DOMAINS + 1];
        for policy in [
            LivePolicy {
                internal_domains: &excess,
                ..POLICY
            },
            LivePolicy {
                approved_domains: &excess,
                ..POLICY
            },
        ] {
            assert_eq!(check(REQUEST, policy), Err(InvalidPolicy));
        }
    }

    #[test]
    fn missing_or_foreign_snapshot_never_discloses_policy() {
        let absent = evaluate(REQUEST, None);
        assert_eq!(absent.decision, Err(MissingPolicy));
        assert!(absent.keep_copy);
        assert_eq!(absent.tier, None);
        for mailbox in [
            Mailbox {
                tenant_id: 2,
                ..MAILBOX
            },
            Mailbox {
                mailbox_id: 8,
                ..MAILBOX
            },
        ] {
            let receipt = evaluate(REQUEST, Some(&LivePolicy { mailbox, ..POLICY }));
            assert_eq!(receipt.decision, Err(InvalidScope));
            assert_eq!(receipt.tier, None);
            assert_eq!(receipt.mailbox, MAILBOX);
        }
        for mailbox in [
            Mailbox {
                tenant_id: 0,
                ..MAILBOX
            },
            Mailbox {
                mailbox_id: -1,
                ..MAILBOX
            },
        ] {
            assert_eq!(
                check(
                    AutoForward { mailbox, ..REQUEST },
                    LivePolicy { mailbox, ..POLICY }
                ),
                Err(InvalidScope)
            );
        }
    }

    #[test]
    fn hold_must_be_known_and_held_items_require_explicit_copy() {
        for destination in [INTERNAL, APPROVED, OTHER] {
            let request = to(destination);
            let keep = AutoForward {
                keep_copy: true,
                ..request
            };
            let mut policy = LivePolicy {
                tier: Tier::On,
                ..POLICY
            };
            assert!(check(request, policy).is_ok());
            for hold in [Hold::Litigation, Hold::Discovery] {
                policy.hold = Some(hold);
                assert_eq!(check(request, policy), Err(CopyRequired));
                assert!(check(keep, policy).is_ok());
            }
            policy.hold = None;
            assert_eq!(check(request, policy), Err(UnknownHold));
            assert_eq!(check(keep, policy), Err(UnknownHold));
        }
    }

    #[test]
    fn even_on_rejects_self_forward_returns_and_preexisting_cycles() {
        let policy = LivePolicy {
            tier: Tier::On,
            ..POLICY
        };
        assert_eq!(check(to("OWNER@Example.Test"), policy), Err(ForwardingLoop));
        for prior in [
            ["Owner@EXAMPLE.test", OTHER],
            [OTHER, "TEAM+work@partner.test"],
            [OTHER, "Other@OUTSIDE.test"],
        ] {
            let request = AutoForward {
                hop_count: prior.len(),
                prior_forwarders: &prior,
                ..REQUEST
            };
            assert_eq!(check(request, policy), Err(ForwardingLoop));
        }
    }

    #[test]
    fn one_hop_remaining_requires_a_complete_trace_and_charges_once() {
        let request = AutoForward {
            hop_count: 2,
            prior_forwarders: &[INTERNAL, OTHER],
            ..REQUEST
        };
        assert_eq!(
            evaluate(request, Some(&POLICY)).decision,
            Ok(ForwardPlan {
                route: Route::ApprovedExternal,
                next_hop_count: 3
            })
        );
        let full = LivePolicy {
            max_hops: request.hop_count,
            ..POLICY
        };
        assert_eq!(check(request, full), Err(HopLimit));
        let missing = AutoForward {
            hop_count: 1,
            ..REQUEST
        };
        let extra = AutoForward {
            hop_count: 1,
            ..request
        };
        let overflow = AutoForward {
            hop_count: usize::MAX,
            ..request
        };
        assert_eq!(check(missing, POLICY), Err(InvalidTrace));
        assert_eq!(check(extra, POLICY), Err(InvalidTrace));
        assert_eq!(check(overflow, POLICY), Err(HopLimit));
        for max_hops in [0, MAX_HOPS + 1, usize::MAX] {
            assert_eq!(
                check(REQUEST, LivePolicy { max_hops, ..POLICY }),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn receipts_are_independent_of_addresses_on_accept_and_deny() {
        let request = AutoForward {
            hop_count: 1,
            prior_forwarders: &[OTHER],
            ..REQUEST
        };
        let renamed = AutoForward {
            destination: "new@new.test",
            prior_forwarders: &[INTERNAL],
            ..request
        };
        for tier in [Tier::Allowlist, Tier::Internal] {
            let policy = LivePolicy { tier, ..POLICY };
            let changed = LivePolicy {
                primary_address: "renamed@branch.test",
                approved_domains: &["new.test"],
                ..policy
            };
            let receipt = evaluate(request, Some(&policy));
            assert_eq!(receipt, evaluate(renamed, Some(&changed)));
            assert_eq!(receipt.tier, Some(tier));
            assert_eq!(receipt.hop_count, 1);
            assert_eq!(receipt.decision.is_ok(), tier == Tier::Allowlist);
            let audit = format!("{receipt:?}");
            assert!(!audit.contains('@') && !audit.contains(".test"));
        }
    }
}
