//! Offline check for a single recipient tenant and one resolved RFC 5322 From
//! domain. Supply the complete, authorized tenant snapshot and trusted results
//! for this delivery. Never derive scope or authentication from message headers.
//! Every denial stops ordinary delivery. Success leaves other checks in force.
#![forbid(unsafe_code)]

use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};

/// Count all rows, including duplicates, across the tenant's transport rules.
pub const MAX_ENTRIES_PER_TENANT: usize = MAX_DOMAINS;

pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Complete, nonempty inventory of exact primary domains.
    pub primary_domains: &'a [&'a str],
    /// Exact domains or `*.example.test` for descendants at any depth.
    /// Supply IDNs as DNS A-labels throughout, including the sender.
    pub blocked_domains: &'a [&'a str],
}

/// The evaluator's effective DMARC result, after alignment and policy checks.
#[derive(Clone, Copy)]
pub enum Dmarc<'a> {
    /// The verified From domain, not a potentially different DKIM or SPF domain.
    Pass {
        from_domain: &'a str,
    },
    /// A completed evaluation with no enforcement and no authenticated pass.
    NoEnforcement,
    Quarantine,
    Reject,
    /// Missing, ambiguous or incomplete evidence.
    Unknown,
}

/// Fixed reasons only. Never report identifiers, addresses or matched rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Limit,
    InvalidPolicy,
    PrimaryDomain,
    InvalidSender,
    InvalidAuthentication,
    DmarcReject,
    OrganizationBlock,
    DmarcQuarantine,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Continue,
    /// A preference for downstream spam scoring only.
    UserAllowlisted,
}

/// Borrow the validated snapshot immutably. Rebuild on policy or domain changes.
pub struct Guard<'a> {
    tenant_id: i64,
    entries: &'a [&'a str],
}

fn valid_domain(tenant_id: i64, domain: &str) -> bool {
    // The shared rules validator checks DNS lengths and ASCII grammar, excludes
    // all numeric host endings (including hex IPv4), then uses the same IDNA
    // host parser as url::Host::parse via setjoin_authz::ssrf::valid_url.
    DomainPolicy::new(tenant_id, &[DomainRule::Exact(domain)], &[], &[]).is_ok()
}

fn matches_domain(entry: &str, domain: &str) -> bool {
    // Validated wildcards retain the leading dot for a whole-label boundary.
    let Some(suffix) = entry.strip_prefix('*') else {
        return domain.eq_ignore_ascii_case(entry);
    };
    domain
        .len()
        .checked_sub(suffix.len())
        .and_then(|at| domain.split_at_checked(at))
        .is_some_and(|(prefix, tail)| !prefix.is_empty() && tail.eq_ignore_ascii_case(suffix))
}

impl<'a> Guard<'a> {
    /// Check the independently resolved tenant before inspecting any inventory.
    pub fn new(tenant_id: i64, policy: Policy<'a>) -> Result<Self, Denial> {
        if tenant_id <= 0 || tenant_id != policy.tenant_id {
            return Err(Denial::InvalidScope);
        }
        if policy.blocked_domains.len() > MAX_ENTRIES_PER_TENANT
            || policy.primary_domains.len() > MAX_DOMAINS
        {
            return Err(Denial::Limit);
        }
        if policy.primary_domains.is_empty()
            || policy
                .primary_domains
                .iter()
                .any(|name| !valid_domain(tenant_id, name))
        {
            return Err(Denial::InvalidPolicy);
        }
        for &entry in policy.blocked_domains {
            // A '*' consumes at least one octet of the DNS presentation limit.
            if entry.len() > 253 {
                return Err(Denial::InvalidPolicy);
            }
            let base = entry.strip_prefix("*.").unwrap_or(entry);
            if !valid_domain(tenant_id, base) {
                return Err(Denial::InvalidPolicy);
            }
            // Also forbid a wildcard rooted directly at a primary domain,
            // even though the wildcard only matches its descendants.
            if policy
                .primary_domains
                .iter()
                .any(|primary| primary.eq_ignore_ascii_case(base) || matches_domain(entry, primary))
            {
                return Err(Denial::PrimaryDomain);
            }
        }
        Ok(Self {
            tenant_id,
            entries: policy.blocked_domains,
        })
    }

    /// Recheck the delivery tenant before examining the sender. A personal
    /// allowlist hit for this recipient can only affect an aligned DMARC pass.
    pub fn evaluate(
        &self,
        tenant_id: i64,
        sender_domain: &str,
        dmarc: Dmarc<'_>,
        user_allowlisted: bool,
    ) -> Result<Decision, Denial> {
        if tenant_id != self.tenant_id {
            return Err(Denial::InvalidScope);
        }
        if !valid_domain(tenant_id, sender_domain) {
            return Err(Denial::InvalidSender);
        }
        let blocked = self
            .entries
            .iter()
            .any(|entry| matches_domain(entry, sender_domain));
        match dmarc {
            Dmarc::Reject => Err(Denial::DmarcReject),
            _ if blocked => Err(Denial::OrganizationBlock),
            Dmarc::Quarantine => Err(Denial::DmarcQuarantine),
            Dmarc::Unknown => Err(Denial::InvalidAuthentication),
            Dmarc::NoEnforcement => Ok(Decision::Continue),
            Dmarc::Pass { from_domain } => {
                if !from_domain.eq_ignore_ascii_case(sender_domain) {
                    return Err(Denial::InvalidAuthentication);
                }
                if user_allowlisted {
                    Ok(Decision::UserAllowlisted)
                } else {
                    Ok(Decision::Continue)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy<'a>(blocked_domains: &'a [&'a str]) -> Policy<'a> {
        Policy {
            tenant_id: 1,
            primary_domains: &["home.test", "mail.xn--bcher-kva.test"],
            blocked_domains,
        }
    }

    #[test]
    fn scope_precedes_limits_policy_and_message_checks() -> Result<(), Denial> {
        let excess = ["*"; MAX_ENTRIES_PER_TENANT + 1];
        for (tenant_id, owner) in [(1, 2), (0, 0), (-1, -1)] {
            let mut snapshot = policy(&excess);
            snapshot.tenant_id = owner;
            assert_eq!(
                Guard::new(tenant_id, snapshot).err(),
                Some(Denial::InvalidScope)
            );
        }
        let guard = Guard::new(1, policy(&["private.test"]))?;
        for name in ["private.test", "invalid.", "other.test"] {
            assert_eq!(
                guard.evaluate(2, name, Dmarc::Reject, true),
                Err(Denial::InvalidScope)
            );
        }
        Ok(())
    }

    #[test]
    fn cap_counts_duplicates_and_is_local_to_each_tenant() -> Result<(), Denial> {
        let full = ["blocked.test"; MAX_ENTRIES_PER_TENANT];
        let first = Guard::new(1, policy(&full))?;
        let other = ["other.test"; MAX_ENTRIES_PER_TENANT];
        let second = Guard::new(
            2,
            Policy {
                tenant_id: 2,
                ..policy(&other)
            },
        )?;
        assert_eq!(
            first.evaluate(1, "blocked.test", Dmarc::NoEnforcement, false),
            Err(Denial::OrganizationBlock)
        );
        assert_eq!(
            second.evaluate(2, "blocked.test", Dmarc::NoEnforcement, false),
            Ok(Decision::Continue)
        );
        let excess = ["blocked.test"; MAX_ENTRIES_PER_TENANT + 1];
        assert_eq!(Guard::new(1, policy(&excess)).err(), Some(Denial::Limit));
        let primaries = ["home.test"; MAX_DOMAINS + 1];
        let snapshot = Policy {
            primary_domains: &primaries,
            ..policy(&[])
        };
        assert_eq!(Guard::new(1, snapshot).err(), Some(Denial::Limit));
        Ok(())
    }

    #[test]
    fn every_primary_is_protected_even_from_ancestor_wildcards() {
        for entry in [
            "HOME.test",
            "*.Home.Test",
            "mail.XN--BCHER-KVA.test",
            "*.xn--bcher-kva.TEST",
        ] {
            assert_eq!(
                Guard::new(1, policy(&["other.test", entry])).err(),
                Some(Denial::PrimaryDomain)
            );
        }
        let empty = Policy {
            primary_domains: &[],
            ..policy(&[])
        };
        assert_eq!(Guard::new(1, empty).err(), Some(Denial::InvalidPolicy));
        assert!(Guard::new(1, policy(&["xn--bcher-kva.test", "*.not-home.test"])).is_ok());
    }

    #[test]
    fn wildcard_requires_a_whole_descendant_label() -> Result<(), Denial> {
        let guard = Guard::new(
            1,
            policy(&["EXACT.test", "*.Partner.test", "xn--bcher-kva.example"]),
        )?;
        for name in [
            "exact.TEST",
            "a.partner.test",
            "a.b.PARTNER.test",
            "XN--BCHER-KVA.example",
        ] {
            assert_eq!(
                guard.evaluate(1, name, Dmarc::NoEnforcement, false),
                Err(Denial::OrganizationBlock)
            );
        }
        for name in [
            "sub.exact.test",
            "partner.test",
            "notpartner.test",
            "a-partner.test",
            "a.partner.test.evil",
        ] {
            assert_eq!(
                guard.evaluate(1, name, Dmarc::NoEnforcement, false),
                Ok(Decision::Continue)
            );
        }
        for entry in [
            "*",
            "*.",
            "*.test",
            "*.*.example.test",
            "*example.test",
            "a.*.test",
            "example.test.*",
            "*.example.test.",
        ] {
            assert_eq!(
                Guard::new(1, policy(&[entry])).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_names_fail_in_every_inventory_and_at_delivery() -> Result<(), Denial> {
        let guard = Guard::new(1, policy(&[]))?;
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        let suffix = format!("{label}.{label}.{label}.{}", "b".repeat(59));
        let wildcard = format!("*.{suffix}");
        let patterns = [wildcard.as_str()];
        let boundary = Guard::new(1, policy(&patterns))?;
        assert_eq!(
            boundary.evaluate(1, &format!("a.{suffix}"), Dmarc::NoEnforcement, false),
            Err(Denial::OrganizationBlock)
        );
        assert_eq!(
            Guard::new(1, policy(&[&format!("{wildcard}b")])).err(),
            Some(Denial::InvalidPolicy)
        );
        assert_eq!(
            guard.evaluate(1, &longest, Dmarc::NoEnforcement, false)?,
            Decision::Continue
        );
        for bad in [
            "",
            "localhost",
            "8.8.8.8",
            "0x08080808",
            "0X08.0x8",
            "010.010.010.010",
            "[2001:db8::1]",
            "example.0x",
            "xn--a.test",
            "xn--.test",
            "bücher.test",
            "bad\u{3002}test",
            "a.test.",
            "a.test..",
            "a..test",
            ".a.test",
            "-a.test",
            "a-.test",
            "a_test.test",
            "a%2etest",
            "a.test:443",
            "a.test/path",
            "x@a.test",
            " a.test",
            "a.test ",
            "a\t.test",
            "a\r\n.test",
            "a\u{200b}.test",
            "a\u{202e}.test",
            "a\u{feff}.test",
            "a\u{ad}.test",
            "a\u{34f}.test",
            "a\u{180e}.test",
            "a\u{2028}.test",
            "a\u{2029}.test",
            "a\u{e0061}.test",
            &format!("{label}a.test"),
            &format!("{longest}b"),
        ] {
            assert_eq!(
                Guard::new(1, policy(&["ok.test", bad])).err(),
                Some(Denial::InvalidPolicy)
            );
            let snapshot = Policy {
                primary_domains: &["home.test", bad],
                ..policy(&[])
            };
            assert_eq!(Guard::new(1, snapshot).err(), Some(Denial::InvalidPolicy));
            assert_eq!(
                guard.evaluate(1, bad, Dmarc::NoEnforcement, true),
                Err(Denial::InvalidSender)
            );
        }
        Ok(())
    }

    #[test]
    fn neither_authentication_nor_preferences_can_downgrade_security() -> Result<(), Denial> {
        let guard = Guard::new(1, policy(&["bad.test", "*.bad.test"]))?;
        for listed in [false, true] {
            for name in ["bad.test", "sub.bad.test"] {
                for result in [
                    Dmarc::Pass { from_domain: name },
                    Dmarc::Quarantine,
                    Dmarc::Unknown,
                ] {
                    assert_eq!(
                        guard.evaluate(1, name, result, listed),
                        Err(Denial::OrganizationBlock)
                    );
                }
                assert_eq!(
                    guard.evaluate(1, name, Dmarc::Reject, listed),
                    Err(Denial::DmarcReject)
                );
            }
            for (result, reason) in [
                (Dmarc::Reject, Denial::DmarcReject),
                (Dmarc::Quarantine, Denial::DmarcQuarantine),
                (Dmarc::Unknown, Denial::InvalidAuthentication),
                (
                    Dmarc::Pass {
                        from_domain: "other.test",
                    },
                    Denial::InvalidAuthentication,
                ),
            ] {
                assert_eq!(guard.evaluate(1, "ok.test", result, listed), Err(reason));
            }
        }
        let pass = Dmarc::Pass {
            from_domain: "OK.test",
        };
        assert_eq!(
            guard.evaluate(1, "ok.test", pass, true)?,
            Decision::UserAllowlisted
        );
        assert_eq!(
            guard.evaluate(1, "ok.test", pass, false)?,
            Decision::Continue
        );
        assert_eq!(
            guard.evaluate(1, "ok.test", Dmarc::NoEnforcement, true)?,
            Decision::Continue
        );
        Ok(())
    }

    #[test]
    fn diagnostics_are_content_free() -> Result<(), Denial> {
        let guard = Guard::new(1, policy(&["private.test"]))?;
        let denial = guard.evaluate(1, "private.test", Dmarc::NoEnforcement, true);
        assert_eq!(format!("{denial:?}"), "Err(OrganizationBlock)");
        let invalid = Guard::new(1, policy(&["private.test."])).err();
        assert_eq!(format!("{invalid:?}"), "Some(InvalidPolicy)");
        Ok(())
    }
}
