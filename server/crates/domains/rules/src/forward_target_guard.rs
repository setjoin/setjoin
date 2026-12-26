//! Preflight all redirects and blind copies for one authorized transport delivery.
//! Supply the server's current tenant policy, effective DLP classification and
//! resolved envelope mailboxes after alias and group expansion. Never infer the
//! original recipient or classification from message headers. No mail is sent.
#![forbid(unsafe_code)]

use crate::rule_action_throttle::MAX_DELIVERIES_PER_TRIGGER;

pub const MAX_DOMAINS_PER_LIST: usize = 100;
const MAX_DOMAIN_BYTES: usize = 253;

/// Exact ASCII DNS names, case insensitive. List subdomains separately.
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Verified tenant domains are trusted for sensitive mail.
    pub internal_domains: &'a [&'a str],
    /// Empty disables external forwarding.
    pub allowed_external_domains: &'a [&'a str],
    /// Must be a subset of the external allowlist.
    pub trusted_external_domains: &'a [&'a str],
    /// Inclusive across both kinds of delivery, including repeated addresses.
    pub max_recipients: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Classification {
    /// Missing, incomplete or stale evidence.
    Unknown,
    Normal,
    Sensitive,
}

#[derive(Clone, Copy)]
pub enum Target<'a> {
    Redirect(&'a str),
    Bcc(&'a str),
}

/// Fixed reasons only. No mailbox, domain, policy text or DLP evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    UnknownClassification,
    NoTargets,
    FanOutExceeded,
    InvalidTarget,
    DeliveryLoop,
    ExternalDomainDenied,
    SensitiveDestination,
}

fn listed(domain: &str, names: &[&str]) -> bool {
    names.iter().any(|name| domain.eq_ignore_ascii_case(name))
}

fn valid_domain(domain: &str) -> bool {
    if domain.len() > MAX_DOMAIN_BYTES
        || !domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    let Some((_, last)) = domain.rsplit_once('.') else {
        return false;
    };

    // authz runs the same special-host parser as url::Host::parse, but also
    // admits public IPs. Exclude every WHATWG numeric ending, including octal,
    // shortened IPv4, bare 0x and overflow, before consulting it for IDNA.
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    const SCHEME: &str = "https://";
    let mut url = String::new();
    if url
        .try_reserve_exact(SCHEME.len() + MAX_DOMAIN_BYTES)
        .is_err()
    {
        return false;
    }
    url.push_str(SCHEME);
    url.push_str(domain);
    setjoin_authz::ssrf::valid_url(&url)
}

// Same bare ASCII dot-atom subset as exchange_transport_rules. Never trim,
// decode or extract an address from a display name or recipient list.
fn mailbox_domain(address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        && valid_domain(domain))
    .then_some(domain)
}

impl Policy<'_> {
    fn valid(&self) -> bool {
        (1..=MAX_DELIVERIES_PER_TRIGGER).contains(&self.max_recipients)
            && !self.internal_domains.is_empty()
            && [
                self.internal_domains,
                self.allowed_external_domains,
                self.trusted_external_domains,
            ]
            .iter()
            .all(|list| {
                list.len() <= MAX_DOMAINS_PER_LIST && list.iter().all(|name| valid_domain(name))
            })
            && self
                .allowed_external_domains
                .iter()
                .all(|name| !listed(name, self.internal_domains))
            && self
                .trusted_external_domains
                .iter()
                .all(|name| listed(name, self.allowed_external_domains))
    }

    /// Validate the entire expanded batch before executing any action. Use the
    /// authenticated tenant and current envelope recipient for this branch.
    pub fn validate(
        &self,
        tenant_id: i64,
        original_recipient: &str,
        classification: Classification,
        targets: &[Target<'_>],
    ) -> Result<(), Denial> {
        if tenant_id <= 0
            || self.tenant_id != tenant_id
            || mailbox_domain(original_recipient).is_none()
        {
            return Err(Denial::InvalidScope);
        }
        if !self.valid() {
            return Err(Denial::InvalidPolicy);
        }
        let sensitive = match classification {
            Classification::Unknown => return Err(Denial::UnknownClassification),
            Classification::Normal => false,
            Classification::Sensitive => true,
        };
        if targets.is_empty() {
            return Err(Denial::NoTargets);
        }
        if targets.len() > self.max_recipients {
            return Err(Denial::FanOutExceeded);
        }
        for &target in targets {
            let (Target::Redirect(address) | Target::Bcc(address)) = target;
            let domain = mailbox_domain(address).ok_or(Denial::InvalidTarget)?;
            if address.eq_ignore_ascii_case(original_recipient) {
                return Err(Denial::DeliveryLoop);
            }
            if listed(domain, self.internal_domains) {
                continue;
            }
            if !listed(domain, self.allowed_external_domains) {
                return Err(Denial::ExternalDomainDenied);
            }
            if sensitive && !listed(domain, self.trusted_external_domains) {
                return Err(Denial::SensitiveDestination);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Classification::{Normal, Sensitive, Unknown};
    use super::Target::{Bcc, Redirect};
    use super::*;

    const SOURCE: &str = "owner@example.test";
    const LOCAL: &str = "archive+rules@EXAMPLE.TEST";
    const PARTNER: &str = "audit@partner.test";
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        internal_domains: &["Example.test"],
        allowed_external_domains: &["PARTNER.test", "vault.test"],
        trusted_external_domains: &["Vault.TEST"],
        max_recipients: 2,
    };

    #[test]
    fn exact_domains_only_and_one_denial_rejects_the_batch() {
        assert_eq!(
            POLICY.validate(7, SOURCE, Normal, &[Redirect(PARTNER), Bcc(LOCAL)]),
            Ok(())
        );
        for address in [
            "a@sub.example.test",
            "a@sub.partner.test",
            "a@notpartner.test",
            "a@partner.test.other.test",
        ] {
            for target in [Redirect(address), Bcc(address)] {
                assert_eq!(
                    POLICY.validate(7, SOURCE, Normal, &[Bcc(LOCAL), target]),
                    Err(Denial::ExternalDomainDenied)
                );
            }
        }
        let local_only = Policy {
            allowed_external_domains: &[],
            trusted_external_domains: &[],
            ..POLICY
        };
        assert_eq!(
            local_only.validate(7, SOURCE, Normal, &[Redirect(PARTNER)]),
            Err(Denial::ExternalDomainDenied)
        );
    }

    #[test]
    fn ordinary_external_permission_does_not_grant_sensitive_access() {
        assert_eq!(
            POLICY.validate(
                7,
                SOURCE,
                Sensitive,
                &[Redirect(LOCAL), Bcc("log@vault.test")]
            ),
            Ok(())
        );
        for target in [Redirect(PARTNER), Bcc(PARTNER)] {
            assert_eq!(
                POLICY.validate(7, SOURCE, Sensitive, &[Bcc(LOCAL), target]),
                Err(Denial::SensitiveDestination)
            );
        }
        assert_eq!(
            POLICY.validate(7, SOURCE, Unknown, &[Redirect(LOCAL)]),
            Err(Denial::UnknownClassification)
        );
    }

    #[test]
    fn fan_out_counts_all_expanded_deliveries_including_duplicates() {
        assert_eq!(
            POLICY.validate(7, SOURCE, Normal, &[]),
            Err(Denial::NoTargets)
        );
        assert_eq!(
            POLICY.validate(
                7,
                SOURCE,
                Normal,
                &[Redirect(LOCAL), Bcc(LOCAL), Bcc(PARTNER)]
            ),
            Err(Denial::FanOutExceeded)
        );
        let policy = Policy {
            max_recipients: MAX_DELIVERIES_PER_TRIGGER,
            ..POLICY
        };
        assert_eq!(
            policy.validate(7, SOURCE, Normal, &[Bcc(LOCAL); MAX_DELIVERIES_PER_TRIGGER]),
            Ok(())
        );
        assert_eq!(
            policy.validate(
                7,
                SOURCE,
                Normal,
                &[Bcc(LOCAL); MAX_DELIVERIES_PER_TRIGGER + 1]
            ),
            Err(Denial::FanOutExceeded)
        );
    }

    #[test]
    fn self_delivery_is_case_insensitive_for_both_actions() {
        for target in [Redirect("OWNER@Example.TEST"), Bcc(SOURCE)] {
            assert_eq!(
                POLICY.validate(7, SOURCE, Normal, &[Redirect(LOCAL), target]),
                Err(Denial::DeliveryLoop)
            );
        }
    }

    #[test]
    fn validate_scope_and_entire_policy_before_batch_decisions() {
        for (tenant, source) in [(0, SOURCE), (8, SOURCE), (7, "missing"), (7, "a@127.1")] {
            assert_eq!(
                POLICY.validate(tenant, source, Normal, &[]),
                Err(Denial::InvalidScope)
            );
        }
        let too_many = ["unused.test"; MAX_DOMAINS_PER_LIST + 1];
        for policy in [
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                internal_domains: &too_many,
                ..POLICY
            },
            Policy {
                allowed_external_domains: &["example.test"],
                trusted_external_domains: &[],
                ..POLICY
            },
            Policy {
                allowed_external_domains: &["vault.test", "*.test"],
                ..POLICY
            },
            Policy {
                trusted_external_domains: &["outside.test"],
                ..POLICY
            },
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_DELIVERIES_PER_TRIGGER + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                policy.validate(7, SOURCE, Normal, &[]),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                policy.validate(7, SOURCE, Sensitive, &[Bcc(LOCAL)]),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn literals_numeric_hosts_and_invalid_dns_are_never_eligible() {
        for name in [
            "[IPv6:::1]",
            "[::1]",
            "[192.0.2.1]",
            "8.8.8.8",
            "8.8",
            "010.010.010.010",
            "0x08080808",
            "0X08.0x8",
            "134744072",
            "999.999.999.999",
            "example.09",
            "a.0x",
            "a.0xFFFFFFFFFF",
            "localhost",
            ".test",
            "a..test",
            "a.test.",
            "-a.test",
            "a-.test",
            "a_b.test",
            "a%2etest.test",
            "xn--a.test",
            "a.test:25",
            "a.test/path",
            "a.test@other.test",
            "a\u{2066}.test",
            "a\u{2028}.test",
        ] {
            let domains = ["vault.test", name];
            let policy = Policy {
                allowed_external_domains: &domains,
                ..POLICY
            };
            assert_eq!(
                policy.validate(7, SOURCE, Normal, &[Bcc(LOCAL)]),
                Err(Denial::InvalidPolicy)
            );
            let address = format!("a@{name}");
            assert_eq!(
                POLICY.validate(7, SOURCE, Normal, &[Redirect(&address)]),
                Err(Denial::InvalidTarget)
            );
        }
    }

    #[test]
    fn reject_ambiguous_mailboxes_controls_and_bidi_without_trimming() {
        for address in [
            "",
            "@example.test",
            "x@",
            "a@@example.test",
            "a..b@example.test",
            ".a@example.test",
            "a.@example.test",
            " a@example.test",
            "a@example.test ",
            "A <a@example.test>",
            "a@example.test,b@partner.test",
            "a\r\nBcc:x@example.test",
            "x\0@example.test",
            "x\u{85}@example.test",
            "x\u{202e}@example.test",
            "x\u{2028}@example.test",
            "x\u{2029}@example.test",
            "x@example.test\t",
        ] {
            assert_eq!(
                POLICY.validate(7, SOURCE, Normal, &[Bcc(address)]),
                Err(Denial::InvalidTarget)
            );
            assert_eq!(
                POLICY.validate(7, address, Normal, &[Redirect(LOCAL)]),
                Err(Denial::InvalidScope)
            );
        }
    }

    #[test]
    fn byte_limits_are_inclusive() {
        let label = "a".repeat(63);
        let domain = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(valid_domain(&domain));
        assert!(!valid_domain(&format!("{domain}b")));
        assert!(!valid_domain(&format!("{label}a.test")));
        let local = "x".repeat(64);
        let host = format!("{label}.{label}.{}", "c".repeat(61));
        assert!(mailbox_domain(&format!("{local}@{host}")).is_some());
        assert!(mailbox_domain(&format!("{local}@{host}c")).is_none());
        assert!(mailbox_domain(&format!("{local}x@example.test")).is_none());
    }

    #[test]
    fn refusal_diagnostics_contain_only_the_reason() {
        let result = POLICY.validate(7, SOURCE, Sensitive, &[Bcc(PARTNER)]);
        assert_eq!(format!("{result:?}"), "Err(SensitiveDestination)");
    }
}
