//! Exchange accepted domains (#1565). Evaluate one envelope recipient against
//! trusted policy and directory data. This does no I/O or relay authorization.
//! The transport must check resolved addresses and enforce the selected TLS
//! profile and version on the actual connection, including on reuse.
#![forbid(unsafe_code)]

use crate::{
    outbound::{
        connector_policy::PolicyError,
        tls_connector_profile::{TlsConnectorProfile, TlsMode},
    },
    relay_hop_guard::MAX_HOPS,
};
use rustls_pki_types::DnsName;
use std::{collections::BTreeSet, net::IpAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainKind {
    Authoritative,
    InternalRelay,
    ExternalRelay,
}

#[derive(Clone, Copy)]
pub struct AcceptedDomain<'a> {
    pub tenant_id: i64,
    /// Exact DNS name or *.suffix for descendants at any depth.
    pub pattern: &'a str,
    pub kind: DomainKind,
    /// Explicit binding for relay. Never inherited from a broader pattern.
    pub connector_id: Option<u64>,
}

#[derive(Clone, Copy)]
pub struct CoexistenceConnector<'a> {
    pub tenant_id: i64,
    pub connector_id: u64,
    /// Independent destination restriction using the same pattern syntax.
    pub destination: &'a str,
    pub smart_hosts: &'a [&'a str],
    pub require_tls: bool,
    /// IANA protocol version, 0x0303 (TLS 1.2) or 0x0304 (TLS 1.3).
    pub min_tls_version: u16,
    pub tls_profile: TlsConnectorProfile<'a>,
    /// Test fixtures default to false. Production has no local-address override.
    #[cfg(test)]
    pub allow_local_hosts: bool,
}

#[derive(Clone, Copy)]
pub struct RelayHop<'a> {
    pub tenant_id: i64,
    /// Actual recipient domain, even when the route was a wildcard.
    pub domain: &'a str,
    pub connector_id: u64,
}

#[derive(Clone, Copy)]
pub struct Trace<'a> {
    /// Incoming Received count, e.g. from crate::relay_hop_guard::Receipt.
    pub received_hops: usize,
    /// Capture X-Setjoin-Relay-Hop before stripping internal headers. Supply
    /// zero if absent and reject malformed or ambiguous counts upstream.
    pub relay_hops: usize,
    /// Includes the proposed hop. The two counters can describe the same hops.
    pub max_hops: usize,
    pub history: &'a [RelayHop<'a>],
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum Route<'a> {
    DeliverLocal,
    RejectUnknownRecipient,
    RelayViaConnector {
        connector_id: u64,
        smart_host: &'a str,
        require_tls: bool,
    },
    RejectNotAccepted,
    RejectLoopDetected,
    RejectInsecureConnector,
    RejectNoConnector,
}

pub struct Policy<'a> {
    pub domains: &'a [AcceptedDomain<'a>],
    pub connectors: &'a [CoexistenceConnector<'a>],
}

// DnsName checks ASCII, label boundaries, lengths and numeric final labels.
// Exclude its underscore extension, IDNA A-labels and legacy hex IP forms.
pub(super) fn dns_name(value: &str) -> Option<&str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    DnsName::try_from(name).ok()?;
    let (_, last) = name.rsplit_once('.')?;
    if last.is_empty()
        || name.contains('_')
        || name.split('.').any(|label| {
            label
                .get(..4)
                .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
        })
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(name)
}

struct Pattern<'a> {
    suffix: &'a str,
    wildcard: bool,
}

impl<'a> Pattern<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        let suffix = value.strip_prefix("*.");
        Some(Self {
            suffix: dns_name(suffix.unwrap_or(value))?,
            wildcard: suffix.is_some(),
        })
    }

    fn matches(&self, domain: &str) -> bool {
        if !self.wildcard {
            return self.suffix.eq_ignore_ascii_case(domain);
        }
        // Both names are ASCII. A wildcard must consume at least one label.
        let (prefix, tail) = domain.split_at(domain.len().saturating_sub(self.suffix.len()));
        prefix.ends_with('.') && tail.eq_ignore_ascii_case(self.suffix)
    }
}

impl<'a> CoexistenceConnector<'a> {
    /// Check destination coverage and every configured target before selecting
    /// the first. Never skip an unsafe entry or fall back to MX delivery.
    pub fn validate_for(&self, recipient_domain: &str) -> Result<&'a str, PolicyError> {
        if self.tenant_id <= 0 || self.connector_id == 0 {
            return Err(PolicyError::InvalidConnector);
        }
        let destination = Pattern::parse(self.destination).ok_or(PolicyError::InvalidPattern)?;
        if !destination.matches(dns_name(recipient_domain).ok_or(PolicyError::InvalidDomain)?) {
            return Err(PolicyError::NoConnector);
        }
        let TlsMode::DomainValidation { reference } = self.tls_profile.mode else {
            return Err(PolicyError::InvalidConnector);
        };
        if !self.require_tls
            || !matches!(self.min_tls_version, 0x0303 | 0x0304)
            || self.tls_profile.certificate_pin.is_none()
            || (dns_name(reference).is_none() && reference.parse::<IpAddr>().is_err())
        {
            return Err(PolicyError::InvalidConnector);
        }
        for &host in self.smart_hosts {
            let valid = match host.parse::<IpAddr>() {
                Ok(ip) => self.allows_address(ip),
                Err(_) => dns_name(host)
                    .and_then(|name| name.rsplit_once('.'))
                    .is_some_and(|(_, tld)| !tld.eq_ignore_ascii_case("localhost")),
            };
            if !valid {
                return Err(PolicyError::InvalidSmartHost);
            }
        }
        self.smart_hosts
            .first()
            .copied()
            .ok_or(PolicyError::InvalidSmartHost)
    }

    /// Apply to the actual socket destination after DNS resolution as well.
    #[must_use]
    pub fn allows_address(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) {
            return false;
        }
        #[cfg(test)]
        if self.allow_local_hosts {
            return true;
        }
        !ip.is_loopback()
            && !ip.is_unspecified()
            && match ip {
                IpAddr::V4(v4) => !v4.is_link_local(),
                IpAddr::V6(v6) => !v6.is_unicast_link_local(),
            }
    }
}

impl Trace<'_> {
    fn allows(&self, next: RelayHop<'_>) -> bool {
        let prior_hops = self
            .received_hops
            .max(self.relay_hops)
            .max(self.history.len());
        if !(1..=MAX_HOPS).contains(&self.max_hops) || prior_hops >= self.max_hops {
            return false;
        }
        if self.history.is_empty() {
            return true;
        }
        let mut seen = BTreeSet::new();
        self.history.iter().chain([&next]).all(|hop| {
            hop.tenant_id > 0
                && hop.connector_id > 0
                && dns_name(hop.domain).is_some_and(|name| {
                    seen.insert((hop.tenant_id, name.to_ascii_lowercase(), hop.connector_id))
                })
        })
    }
}

impl<'a> Policy<'a> {
    /// Supply the authenticated tenant and the directory result for this exact
    /// recipient in that tenant. Defer lookup errors before calling this method.
    pub fn route(
        &self,
        tenant_id: i64,
        recipient_domain: &str,
        local_recipient: bool,
        trace: Trace<'_>,
    ) -> Route<'a> {
        use Route::*;

        let Some((index, domain)) = self.select_domain(tenant_id, recipient_domain) else {
            return RejectNotAccepted;
        };
        let Some(rule) = self.domains.get(index) else {
            return RejectNotAccepted;
        };
        match rule.kind {
            DomainKind::Authoritative | DomainKind::InternalRelay if local_recipient => {
                return DeliverLocal;
            }
            DomainKind::Authoritative => return RejectUnknownRecipient,
            DomainKind::InternalRelay | DomainKind::ExternalRelay => {}
        }

        let Some(connector_id) = rule.connector_id.filter(|&id| id != 0) else {
            return RejectNoConnector;
        };
        let mut candidates = self
            .connectors
            .iter()
            .filter(|c| c.tenant_id == tenant_id && c.connector_id == connector_id);
        let Some(connector) = candidates.next() else {
            return RejectNoConnector;
        };
        if candidates.next().is_some() {
            return RejectNoConnector;
        }
        let smart_host = match connector.validate_for(domain) {
            Ok(host) => host,
            Err(PolicyError::NoConnector | PolicyError::InvalidPattern) => {
                return RejectNoConnector
            }
            Err(_) => return RejectInsecureConnector,
        };
        if !trace.allows(RelayHop {
            tenant_id,
            domain,
            connector_id,
        }) {
            return RejectLoopDetected;
        }
        RelayViaConnector {
            connector_id,
            smart_host,
            require_tls: connector.require_tls,
        }
    }

    // The router checks the enabled bit at the same index before DN resolution.
    pub(super) fn select_domain<'n>(
        &self,
        tenant_id: i64,
        domain: &'n str,
    ) -> Option<(usize, &'n str)> {
        let domain = dns_name(domain)?;
        if tenant_id <= 0 {
            return None;
        }
        let mut best = None;
        let mut longest = 0;
        for (index, rule) in self.domains.iter().enumerate() {
            if rule.tenant_id != tenant_id {
                continue;
            }
            let pattern = Pattern::parse(rule.pattern)?;
            if pattern.matches(domain) && pattern.suffix.len() >= longest {
                // Equal matching lengths identify duplicate canonical rules.
                // Only a strictly more specific match can resolve the ambiguity.
                best = (pattern.suffix.len() > longest).then_some(index);
                longest = pattern.suffix.len();
            }
        }
        best.map(|index| (index, domain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DomainKind::*;
    use Route::*;

    const DOMAIN: AcceptedDomain<'static> = AcceptedDomain {
        tenant_id: 7,
        pattern: "Example.COM.",
        kind: InternalRelay,
        connector_id: Some(42),
    };
    const TLS: TlsConnectorProfile<'static> = TlsConnectorProfile {
        mode: TlsMode::DomainValidation {
            reference: "mx.partner.test",
        },
        certificate_pin: Some([1; 32]),
    };
    const CONNECTOR: CoexistenceConnector<'static> = CoexistenceConnector {
        tenant_id: 7,
        connector_id: 42,
        destination: "EXAMPLE.com",
        smart_hosts: &["mx.partner.test", "192.0.2.10", "2001:db8::10"],
        require_tls: true,
        min_tls_version: 0x0303,
        tls_profile: TLS,
        allow_local_hosts: false,
    };
    const TRACE: Trace<'static> = Trace {
        received_hops: 0,
        relay_hops: 0,
        max_hops: 4,
        history: &[],
    };
    const POLICY: Policy<'static> = Policy {
        domains: &[DOMAIN],
        connectors: &[CONNECTOR],
    };
    const RELAY: Route<'static> = RelayViaConnector {
        connector_id: 42,
        smart_host: "mx.partner.test",
        require_tls: true,
    };

    #[test]
    fn directory_hit_and_miss_for_every_kind() {
        for (kind, hit, miss) in [
            (Authoritative, DeliverLocal, RejectUnknownRecipient),
            (InternalRelay, DeliverLocal, RELAY),
            (ExternalRelay, RELAY, RELAY),
        ] {
            let policy = Policy {
                domains: &[AcceptedDomain { kind, ..DOMAIN }],
                connectors: &[CONNECTOR],
            };
            assert_eq!(policy.route(7, "eXaMpLe.com.", true, TRACE), hit);
            assert_eq!(policy.route(7, "example.com", false, TRACE), miss);
            assert_eq!(
                policy.route(7, "sub.example.com", true, TRACE),
                RejectNotAccepted
            );
        }
    }

    #[test]
    fn wildcard_requires_a_label_and_exact_beats_longest_suffix_in_any_order() {
        let mut domains = [
            AcceptedDomain {
                pattern: "*.EXAmple.com.",
                kind: ExternalRelay,
                ..DOMAIN
            },
            AcceptedDomain {
                pattern: "*.Team.example.com",
                kind: Authoritative,
                ..DOMAIN
            },
            AcceptedDomain {
                pattern: "a.team.example.com",
                ..DOMAIN
            },
        ];
        for _ in 0..2 {
            let policy = Policy {
                domains: &domains,
                connectors: &[CoexistenceConnector {
                    destination: "*.example.COM.",
                    ..CONNECTOR
                }],
            };
            let route = |name| policy.route(7, name, false, TRACE);
            for outside in ["example.com", "badexample.com", "a.example.com.evil"] {
                assert_eq!(route(outside), RejectNotAccepted);
            }
            assert_eq!(route("team.example.com"), RELAY);
            assert_eq!(route("A.b.TEAM.example.com."), RejectUnknownRecipient);
            assert_eq!(route("A.Team.example.com."), RELAY);
            domains.reverse();
        }
    }

    #[test]
    fn foreign_policy_and_connector_ids_cannot_authorize_relay() {
        let foreign = CoexistenceConnector {
            tenant_id: 8,
            ..CONNECTOR
        };
        let policy = Policy {
            domains: &[
                DOMAIN,
                AcceptedDomain {
                    tenant_id: 8,
                    kind: Authoritative,
                    ..DOMAIN
                },
            ],
            connectors: &[foreign],
        };
        assert_eq!(
            policy.route(7, "example.com", false, TRACE),
            RejectNoConnector
        );
        assert_eq!(
            policy.route(8, "example.com", false, TRACE),
            RejectUnknownRecipient
        );
        assert_eq!(
            policy.route(9, "example.com", true, TRACE),
            RejectNotAccepted
        );
        assert_eq!(
            policy.route(0, "example.com", true, TRACE),
            RejectNotAccepted
        );
        let both = Policy {
            connectors: &[foreign, CONNECTOR],
            ..policy
        };
        assert_eq!(both.route(7, "example.com", false, TRACE), RELAY);
    }

    #[test]
    fn relay_requires_unique_explicit_binding_and_matching_destination() {
        for kind in [InternalRelay, ExternalRelay] {
            let rule = AcceptedDomain { kind, ..DOMAIN };
            for connectors in [
                &[][..],
                &[CoexistenceConnector {
                    connector_id: 41,
                    ..CONNECTOR
                }],
                &[CoexistenceConnector {
                    destination: "*.example.com",
                    ..CONNECTOR
                }],
                &[CoexistenceConnector {
                    destination: "*",
                    ..CONNECTOR
                }],
                &[CONNECTOR, CONNECTOR],
            ] {
                let policy = Policy {
                    domains: &[rule],
                    connectors,
                };
                assert_eq!(
                    policy.route(7, "example.com", false, TRACE),
                    RejectNoConnector
                );
            }
            let unbound = Policy {
                domains: &[AcceptedDomain {
                    connector_id: None,
                    ..rule
                }],
                connectors: &[CONNECTOR],
            };
            assert_eq!(
                unbound.route(7, "example.com", false, TRACE),
                RejectNoConnector
            );
        }
        let local = Policy {
            connectors: &[],
            ..POLICY
        };
        assert_eq!(local.route(7, "example.com", true, TRACE), DeliverLocal);
    }

    #[test]
    fn ambiguous_or_unbound_exact_rule_never_falls_back() {
        let broad = AcceptedDomain {
            pattern: "*.example.com",
            kind: ExternalRelay,
            ..DOMAIN
        };
        let exact = AcceptedDomain {
            pattern: "a.example.com",
            connector_id: None,
            ..DOMAIN
        };
        let duplicate = AcceptedDomain {
            pattern: "A.EXAMPLE.COM.",
            ..DOMAIN
        };
        let policy = Policy {
            domains: &[broad, exact],
            connectors: &[CoexistenceConnector {
                destination: "*.example.com",
                ..CONNECTOR
            }],
        };
        assert_eq!(
            policy.route(7, "a.example.com", false, TRACE),
            RejectNoConnector
        );
        let conflict = Policy {
            domains: &[exact, duplicate, broad],
            ..policy
        };
        assert_eq!(
            conflict.route(7, "a.example.com", false, TRACE),
            RejectNotAccepted
        );
    }

    #[test]
    fn require_tls_version_pin_and_hostname_verification_together() {
        for connector in [
            CoexistenceConnector {
                require_tls: false,
                ..CONNECTOR
            },
            CoexistenceConnector {
                min_tls_version: 0x0302,
                ..CONNECTOR
            },
            CoexistenceConnector {
                min_tls_version: 0xffff,
                ..CONNECTOR
            },
            CoexistenceConnector {
                tls_profile: TlsConnectorProfile {
                    certificate_pin: None,
                    ..TLS
                },
                ..CONNECTOR
            },
            CoexistenceConnector {
                tls_profile: TlsConnectorProfile {
                    mode: TlsMode::RequireCaSigned,
                    ..TLS
                },
                ..CONNECTOR
            },
            CoexistenceConnector {
                tls_profile: TlsConnectorProfile {
                    mode: TlsMode::DomainValidation { reference: "" },
                    ..TLS
                },
                ..CONNECTOR
            },
        ] {
            let policy = Policy {
                connectors: &[connector],
                ..POLICY
            };
            assert_eq!(
                policy.route(7, "example.com", false, TRACE),
                RejectInsecureConnector
            );
        }
        let strong = CoexistenceConnector {
            min_tls_version: 0x0304,
            ..CONNECTOR
        };
        assert_eq!(strong.validate_for("example.com"), Ok("mx.partner.test"));
    }

    #[test]
    fn validate_entire_smart_host_list_including_backups() {
        let empty = CoexistenceConnector {
            smart_hosts: &[],
            ..CONNECTOR
        };
        assert_eq!(
            empty.validate_for("example.com"),
            Err(PolicyError::InvalidSmartHost)
        );
        for invalid in [
            "",
            "relay",
            "relay:25",
            "mx..test",
            "*.example.com",
            "a.localhost.",
            "mx.test\r\n",
            "127.1",
            "127.0.0.1.",
            "0x7f.0x1",
            "0127.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "224.0.0.1",
        ] {
            let connector = CoexistenceConnector {
                smart_hosts: &["mx.partner.test", invalid],
                ..CONNECTOR
            };
            assert_eq!(
                connector.validate_for("example.com"),
                Err(PolicyError::InvalidSmartHost),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn local_addresses_need_explicit_test_override_even_when_mapped() {
        for host in [
            "127.0.0.2",
            "0.0.0.0",
            "169.254.1.2",
            "::1",
            "::",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
            "::ffff:169.254.1.2",
        ] {
            let connector = CoexistenceConnector {
                smart_hosts: &[host],
                ..CONNECTOR
            };
            assert_eq!(
                connector.validate_for("example.com"),
                Err(PolicyError::InvalidSmartHost)
            );
            let fixture = CoexistenceConnector {
                allow_local_hosts: true,
                ..connector
            };
            assert_eq!(fixture.validate_for("example.com"), Ok(host));
        }
    }

    #[test]
    fn received_and_marker_counts_each_reserve_room_for_this_hop() {
        let route = |trace| POLICY.route(7, "example.com", false, trace);
        assert_eq!(
            route(Trace {
                received_hops: 3,
                relay_hops: 3,
                ..TRACE
            }),
            RELAY
        );
        for count in [4, 5, usize::MAX] {
            assert_eq!(
                route(Trace {
                    received_hops: count,
                    ..TRACE
                }),
                RejectLoopDetected
            );
            assert_eq!(
                route(Trace {
                    relay_hops: count,
                    ..TRACE
                }),
                RejectLoopDetected
            );
        }
        for max_hops in [0, MAX_HOPS + 1] {
            assert_eq!(route(Trace { max_hops, ..TRACE }), RejectLoopDetected);
        }
    }

    #[test]
    fn cycle_key_uses_all_three_fields_and_normalizes_the_actual_domain() {
        let hop = RelayHop {
            tenant_id: 7,
            domain: "ExAmPle.Com.",
            connector_id: 42,
        };
        let other = RelayHop {
            tenant_id: 8,
            ..hop
        };
        let route = |history: &[RelayHop<'_>]| {
            POLICY.route(7, "example.com", false, Trace { history, ..TRACE })
        };
        assert_eq!(
            route(&[
                other,
                RelayHop {
                    domain: "other.test",
                    ..hop
                },
                RelayHop {
                    connector_id: 43,
                    ..hop
                }
            ]),
            RELAY
        );
        assert_eq!(route(&[hop, other]), RejectLoopDetected);
        assert_eq!(route(&[other, other]), RejectLoopDetected);
        for invalid in [
            RelayHop {
                tenant_id: 0,
                ..hop
            },
            RelayHop {
                tenant_id: -1,
                ..hop
            },
            RelayHop {
                connector_id: 0,
                ..hop
            },
        ] {
            assert_eq!(route(&[invalid]), RejectLoopDetected);
        }
    }

    #[test]
    fn shared_wildcard_connector_distinguishes_sibling_domains() {
        let policy = Policy {
            domains: &[AcceptedDomain {
                pattern: "*.example.com",
                ..DOMAIN
            }],
            connectors: &[CoexistenceConnector {
                destination: "*.example.com",
                ..CONNECTOR
            }],
        };
        let trace = Trace {
            history: &[RelayHop {
                tenant_id: 7,
                domain: "A.Example.Com.",
                connector_id: 42,
            }],
            ..TRACE
        };
        assert_eq!(
            policy.route(7, "a.example.com", false, trace),
            RejectLoopDetected
        );
        assert_eq!(policy.route(7, "b.example.com", false, trace), RELAY);
    }

    #[test]
    fn invalid_names_never_match_as_input_or_policy() {
        for invalid in [
            "",
            "*",
            ".",
            "..",
            "*.",
            "*.*.example.com",
            "a.*.example.com",
            "example.com..",
            ".example.com",
            "a..example.com",
            " example.com",
            "example.com\r\n",
            "bad_name.test",
            "-bad.test",
            "bad-.test",
            "ex\u{0430}mple.com",
            "XN--exmple-4nf.com",
            "192.0.2.1",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}com", "abc.".repeat(63)),
        ] {
            assert!(dns_name(invalid).is_none(), "{invalid:?}");
            assert_eq!(POLICY.route(7, invalid, true, TRACE), RejectNotAccepted);
            let policy = Policy {
                domains: &[
                    DOMAIN,
                    AcceptedDomain {
                        pattern: invalid,
                        ..DOMAIN
                    },
                ],
                connectors: &[],
            };
            assert_eq!(
                policy.route(7, "example.com", true, TRACE),
                RejectNotAccepted,
                "{invalid:?}"
            );
        }
    }
}
