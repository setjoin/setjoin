//! Per-recipient outbound policy. Callers supply bare ASCII DNS names and the
//! final message size in bytes. Lookup performs no DNS, SMTP or database I/O.
use std::{cmp::Reverse, collections::BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressSpace {
    /// Exact domain, `*.domain` for descendants at all depths, or `*`.
    pub pattern: String,
    /// Exchange assigns a cost of 1 through 100 to each address space.
    pub cost: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoutingTarget {
    DirectMx,
    SmartHost { host: String, port: u16 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinimumSecurity {
    Opportunistic,
    RequiredTls,
    Dane,
    MtaSts,
}

/// Evidence from the transport for this destination and session. A feature
/// flag, advertised STARTTLS or a testing-mode policy provides no proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportEvidence {
    Plaintext,
    Tls {
        dane_verified: bool,
        mta_sts_enforced: bool,
    },
}

impl MinimumSecurity {
    /// Check the connector floor before sending. Independent transport
    /// requirements still apply even for an opportunistic connector.
    #[must_use]
    pub fn allows(self, evidence: TransportEvidence) -> bool {
        let TransportEvidence::Tls {
            dane_verified,
            mta_sts_enforced,
        } = evidence
        else {
            return self == Self::Opportunistic;
        };
        match self {
            Self::Opportunistic | Self::RequiredTls => true,
            Self::Dane => dane_verified,
            Self::MtaSts => mta_sts_enforced,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendConnector {
    pub name: String,
    pub enabled: bool,
    pub address_spaces: Vec<AddressSpace>,
    pub target: RoutingTarget,
    pub minimum_security: MinimumSecurity,
    pub max_message_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllowedOofType {
    None,
    External,
    InternalOnly,
    ExternalLegacy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteDomainPolicy {
    /// Uses the same pattern syntax as a connector address space.
    pub domain: String,
    pub allowed_oof_type: AllowedOofType,
    pub auto_forward_enabled: bool,
    pub auto_reply_enabled: bool,
    pub tnef_enabled: bool,
    pub delivery_report_enabled: bool,
    pub ndr_enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    InvalidDomain,
    InvalidPattern,
    InvalidConnector,
    InvalidSmartHost,
    NoConnector,
    MessageTooLarge,
    DuplicateRemoteDomain,
    NoRemoteDomain,
}

// Require DNS host labels and reject numeric top-level labels, including
// dotted IPv4 literals. Never trim whitespace or controls from routing input.
fn valid_hostname(name: &str) -> bool {
    if name.len() > 253 {
        return false;
    }
    let last = name.rsplit_once('.').map_or(name, |(_, label)| label);
    !last.bytes().all(|b| b.is_ascii_digit())
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Both names are ASCII after validation. For a given destination the matching
// suffixes are nested, so their byte lengths give a strict specificity order.
fn specificity(domain: &str, pattern: &str) -> Result<Option<usize>, PolicyError> {
    if pattern == "*" {
        return Ok(Some(0));
    }
    let wildcard = pattern.strip_prefix("*.");
    let suffix = wildcard.unwrap_or(pattern);
    if !valid_hostname(suffix) {
        return Err(PolicyError::InvalidPattern);
    }
    let (prefix, tail) = domain.split_at(domain.len().saturating_sub(suffix.len()));
    let boundary = if wildcard.is_some() {
        prefix.ends_with('.')
    } else {
        prefix.is_empty()
    };
    Ok((boundary && tail.eq_ignore_ascii_case(suffix)).then_some(suffix.len()))
}

/// Only enabled connectors participate. Invalid active configuration rejects
/// the lookup. Prefer the longest suffix, then lowest cost, then the unique
/// connector name in byte order. Apply the winning size limit without rerouting.
pub fn select_connector<'a>(
    connectors: &'a [SendConnector],
    domain: &str,
    message_bytes: u64,
) -> Result<&'a SendConnector, PolicyError> {
    if !valid_hostname(domain) {
        return Err(PolicyError::InvalidDomain);
    }
    let mut names = BTreeSet::new();
    let mut best = None;
    for connector in connectors.iter().filter(|c| c.enabled) {
        if connector.name.trim().is_empty()
            || !connector.name.chars().all(|c| !c.is_control())
            || !names.insert(connector.name.as_str())
            || connector.address_spaces.is_empty()
            || connector.max_message_bytes == 0
        {
            return Err(PolicyError::InvalidConnector);
        }
        if let RoutingTarget::SmartHost { host, port } = &connector.target {
            if *port == 0 || !valid_hostname(host) {
                return Err(PolicyError::InvalidSmartHost);
            }
        }
        for space in &connector.address_spaces {
            if !(1..=100).contains(&space.cost) {
                return Err(PolicyError::InvalidConnector);
            }
            let Some(length) = specificity(domain, &space.pattern)? else {
                continue;
            };
            let rank = (Reverse(length), space.cost, connector.name.as_str());
            if best.is_none_or(|(previous, _)| rank < previous) {
                best = Some((rank, connector));
            }
        }
    }
    let (_, winner) = best.ok_or(PolicyError::NoConnector)?;
    if message_bytes > winner.max_message_bytes {
        return Err(PolicyError::MessageTooLarge);
    }
    Ok(winner)
}

/// Select one complete policy without inheriting flags from broader matches.
/// A default policy must be configured explicitly with `*`.
pub fn remote_domain_policy<'a>(
    policies: &'a [RemoteDomainPolicy],
    domain: &str,
) -> Result<&'a RemoteDomainPolicy, PolicyError> {
    if !valid_hostname(domain) {
        return Err(PolicyError::InvalidDomain);
    }
    let mut seen = BTreeSet::new();
    let mut best = None;
    for policy in policies {
        let Some(length) = specificity(domain, &policy.domain)? else {
            continue;
        };
        // Two matching suffixes of equal length are the same DNS pattern.
        if !seen.insert(length) {
            return Err(PolicyError::DuplicateRemoteDomain);
        }
        if best.is_none_or(|(previous, _)| length > previous) {
            best = Some((length, policy));
        }
    }
    best.map(|(_, policy)| policy)
        .ok_or(PolicyError::NoRemoteDomain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connector(name: &str, pattern: &str, cost: u16) -> SendConnector {
        SendConnector {
            name: name.into(),
            enabled: true,
            address_spaces: vec![AddressSpace {
                pattern: pattern.into(),
                cost,
            }],
            target: RoutingTarget::DirectMx,
            minimum_security: MinimumSecurity::RequiredTls,
            max_message_bytes: 1024,
        }
    }

    #[test]
    fn longest_suffix_precedes_cost_and_respects_label_boundaries() {
        let routes = [
            connector("default", "*", 1),
            connector("children", "*.Example.com", 2),
            connector("nested", "*.eu.example.com", 50),
            connector("exact", "mail.eu.example.com", 100),
        ];
        for (domain, index) in [
            ("MAIL.EU.Example.COM", 3),
            ("a.b.eu.example.com", 2),
            ("eu.example.com", 1),
            ("example.com", 0),
            ("badexample.com", 0),
            ("example.com.other", 0),
        ] {
            assert_eq!(select_connector(&routes, domain, 1), Ok(&routes[index]));
        }
    }

    #[test]
    fn cost_belongs_to_the_matching_space_and_ties_are_order_independent() {
        let mut first = connector("alpha", "*", 1);
        first.address_spaces.push(AddressSpace {
            pattern: "example.com".into(),
            cost: 10,
        });
        let mut routes = [first, connector("beta", "example.com", 9)];
        assert_eq!(select_connector(&routes, "example.com", 1), Ok(&routes[1]));
        routes[1].address_spaces[0].cost = 10;
        assert_eq!(select_connector(&routes, "example.com", 1), Ok(&routes[0]));
        routes.reverse();
        assert_eq!(select_connector(&routes, "example.com", 1), Ok(&routes[1]));
    }

    #[test]
    fn empty_disabled_and_unmatched_routes_never_imply_direct_mx() {
        let mut disabled = connector("disabled", "*", 1);
        disabled.enabled = false;
        let routes = [disabled, connector("active", "example.com", 10)];
        for candidates in [&routes[..0], &routes[..1], &routes[..]] {
            assert_eq!(
                select_connector(candidates, "other.test", 1),
                Err(PolicyError::NoConnector)
            );
        }
        assert_eq!(select_connector(&routes, "example.com", 1), Ok(&routes[1]));
    }

    #[test]
    fn invalid_active_connectors_block_permissive_fallback() {
        let mut empty = connector("empty", "*", 1);
        empty.address_spaces.clear();
        let mut zero_limit = connector("limit", "*", 1);
        zero_limit.max_message_bytes = 0;
        for invalid in [
            empty,
            zero_limit,
            connector(" ", "*", 1),
            connector("low", "*", 0),
            connector("high", "*", 101),
            connector("duplicate", "example.com", 5),
        ] {
            let routes = [connector("duplicate", "*", 1), invalid];
            assert_eq!(
                select_connector(&routes, "example.com", 1),
                Err(PolicyError::InvalidConnector)
            );
        }
    }

    #[test]
    fn malformed_patterns_invalidate_both_lookups_even_after_a_match() {
        for pattern in ["", "*.", "*example.com", "*.*.test", "a.*.test", "a..test"] {
            let routes = [connector("default", "*", 1), connector("bad", pattern, 2)];
            assert_eq!(
                select_connector(&routes, "example.com", 1),
                Err(PolicyError::InvalidPattern)
            );
            assert_eq!(
                remote_domain_policy(&[policy("*"), policy(pattern)], "example.com"),
                Err(PolicyError::InvalidPattern)
            );
        }
    }

    #[test]
    fn catch_all_cannot_accept_invalid_recipients() {
        for domain in [
            "",
            "*",
            ".test",
            "a..test",
            "user@test",
            "a.test\r\n",
            "a.test ",
        ] {
            assert_eq!(
                select_connector(&[connector("default", "*", 1)], domain, 1),
                Err(PolicyError::InvalidDomain)
            );
            assert_eq!(
                remote_domain_policy(&[policy("*")], domain),
                Err(PolicyError::InvalidDomain)
            );
        }
    }

    #[test]
    fn winning_smart_host_retains_security_and_enforces_inclusive_limit() {
        let mut relay = connector("relay", "example.com", 1);
        relay.target = RoutingTarget::SmartHost {
            host: "mx-2.example.test".into(),
            port: 2525,
        };
        relay.minimum_security = MinimumSecurity::Dane;
        relay.max_message_bytes = 512;
        let routes = [
            connector("default", "*", 1),
            connector("expensive", "example.com", 2),
            relay,
        ];
        assert_eq!(
            select_connector(&routes, "example.com", 512),
            Ok(&routes[2])
        );
        for size in [513, u64::MAX] {
            assert_eq!(
                select_connector(&routes, "example.com", size),
                Err(PolicyError::MessageTooLarge)
            );
        }
    }

    #[test]
    fn rejects_invalid_smart_host_names_and_ports() {
        let too_long = format!("{}xx", "a.".repeat(126));
        for (host, port) in [
            ("relay.test", 0),
            ("", 25),
            (" relay.test", 25),
            ("relay.test\r", 25),
            ("relay.test\n", 25),
            ("relay\0.test", 25),
            ("relay\x7f.test", 25),
            ("relay.test:25", 25),
            ("-relay.test", 25),
            ("relay-.test", 25),
            ("relay..test", 25),
            ("relay_test", 25),
            ("*.test", 25),
            ("192.0.2.1", 25),
            (&"a".repeat(64), 25),
            (&too_long, 25),
        ] {
            let mut relay = connector("relay", "example.com", 1);
            relay.target = RoutingTarget::SmartHost {
                host: host.into(),
                port,
            };
            assert_eq!(
                select_connector(&[relay, connector("default", "*", 1)], "example.com", 1),
                Err(PolicyError::InvalidSmartHost),
                "{host:?} port {port}"
            );
        }
    }

    #[test]
    fn tls_is_mandatory_except_for_opportunistic_and_proofs_are_independent() {
        use MinimumSecurity::*;
        assert!(Opportunistic.allows(TransportEvidence::Plaintext));
        for minimum in [RequiredTls, Dane, MtaSts] {
            assert!(!minimum.allows(TransportEvidence::Plaintext));
        }
        for dane_verified in [false, true] {
            for mta_sts_enforced in [false, true] {
                let evidence = TransportEvidence::Tls {
                    dane_verified,
                    mta_sts_enforced,
                };
                assert!(Opportunistic.allows(evidence));
                assert!(RequiredTls.allows(evidence));
                assert_eq!(Dane.allows(evidence), dane_verified);
                assert_eq!(MtaSts.allows(evidence), mta_sts_enforced);
            }
        }
    }

    fn policy(domain: &str) -> RemoteDomainPolicy {
        RemoteDomainPolicy {
            domain: domain.into(),
            allowed_oof_type: AllowedOofType::None,
            auto_forward_enabled: false,
            auto_reply_enabled: false,
            tnef_enabled: false,
            delivery_report_enabled: false,
            ndr_enabled: false,
        }
    }

    #[test]
    fn remote_domain_returns_the_complete_most_specific_policy() {
        let policies = [
            policy("mail.eu.example.com"),
            RemoteDomainPolicy {
                allowed_oof_type: AllowedOofType::InternalOnly,
                auto_forward_enabled: true,
                tnef_enabled: true,
                ..policy("*.eu.example.com")
            },
            RemoteDomainPolicy {
                allowed_oof_type: AllowedOofType::ExternalLegacy,
                auto_reply_enabled: true,
                delivery_report_enabled: true,
                ndr_enabled: true,
                ..policy("*.example.com")
            },
            RemoteDomainPolicy {
                allowed_oof_type: AllowedOofType::External,
                ..policy("*")
            },
        ];
        for (domain, index) in [
            ("MAIL.eu.example.com", 0),
            ("a.b.eu.example.com", 1),
            ("eu.example.com", 2),
            ("example.com", 3),
        ] {
            assert_eq!(
                remote_domain_policy(&policies, domain),
                Ok(&policies[index])
            );
        }
    }

    #[test]
    fn missing_or_duplicate_remote_domains_fail_closed() {
        assert_eq!(
            remote_domain_policy(&[policy("*.test")], "example.com"),
            Err(PolicyError::NoRemoteDomain)
        );
        assert_eq!(
            remote_domain_policy(&[policy("*.test"), policy("*.TEST")], "a.test"),
            Err(PolicyError::DuplicateRemoteDomain)
        );
    }
}
