//! EX13-17 Stage B (#1565). Final routing check for one envelope recipient.
//! Supply trusted directory, DNS and socket observations, refreshed on reuse.
//! This does no I/O and grants no permission to relay on behalf of a sender.

use crate::{
    accepted_domains::{
        AcceptedDomain, CoexistenceConnector, DomainKind, Policy, RelayHop, Route, Trace,
    },
    outbound::tls_connector_profile::{TlsEvidence, Transport},
    relay_hop_guard,
};
use rustls_pki_types::DnsName;
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub struct DomainRule<'a> {
    pub domain: AcceptedDomain<'a>,
    /// Keep disabled rules in the snapshot so they still shadow broader matches.
    pub enabled: bool,
}

pub struct AcceptedDomainsRouter<'a> {
    rules: &'a [DomainRule<'a>],
    domains: Vec<AcceptedDomain<'a>>,
    connectors: &'a [CoexistenceConnector<'a>],
}

#[derive(Clone, Copy)]
pub struct Mx<'a> {
    pub host: &'a str,
    pub addresses: &'a [IpAddr],
}

pub struct RelayAttempt<'a> {
    pub tenant_id: i64,
    pub connector_id: u64,
    pub inbound: relay_hop_guard::Policy<'a>,
    pub peer: &'a str,
    /// Complete unfolded headers, newest first, before stripping internal fields.
    pub headers: &'a [(&'a str, &'a str)],
    pub history: &'a [RelayHop<'a>],
    /// All addresses of this relay, including externally advertised addresses.
    pub local_addresses: &'a [IpAddr],
    /// Complete MX resolution for the recipient domain. Required for ExternalRelay.
    pub mx: &'a [Mx<'a>],
    /// Actual outbound target and connected address, independent of the banner.
    pub host: &'a str,
    pub address: IpAddr,
    pub tls: TlsEvidence<'a>,
    pub now_unix: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Delivery<'a> {
    Local,
    InternalRelay {
        connector_id: u64,
        smart_host: &'a str,
    },
    ExternalRelay {
        connector_id: u64,
        mx: &'a str,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    NotAccepted,
    UnknownRecipient,
    NoConnector,
    WrongTarget,
    LoopDetected,
    InvalidTrace,
    TlsRequired,
}

fn bare(name: &str) -> &str {
    if let Some(value) = name.strip_suffix('.') {
        return value;
    }
    name
}

fn same_host(left: &str, right: &str) -> bool {
    match (left.parse::<IpAddr>(), right.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a.to_canonical() == b.to_canonical(),
        (Err(_), Err(_)) => bare(left).eq_ignore_ascii_case(bare(right)),
        _ => false,
    }
}

impl<'a> AcceptedDomainsRouter<'a> {
    /// Project a complete configuration snapshot once, including disabled entries.
    pub fn new(rules: &'a [DomainRule<'a>], connectors: &'a [CoexistenceConnector<'a>]) -> Self {
        Self {
            rules,
            domains: rules.iter().map(|rule| rule.domain).collect(),
            connectors,
        }
    }

    fn policy(&self) -> Policy<'_> {
        Policy {
            domains: &self.domains,
            connectors: self.connectors,
        }
    }

    pub(super) fn enabled_kind(&self, tenant_id: i64, name: &str) -> Result<DomainKind, Rejection> {
        self.policy()
            .select_domain(tenant_id, name)
            .and_then(|(index, _)| self.rules.get(index))
            .filter(|rule| rule.enabled)
            .map(|rule| rule.domain.kind)
            .ok_or(Rejection::NotAccepted)
    }

    /// Use the authenticated tenant and a successful directory lookup for this
    /// exact recipient. A lookup error must never be supplied as a local miss.
    pub fn route(
        &self,
        tenant_id: i64,
        recipient_domain: &str,
        local_recipient: bool,
        attempt: Option<&RelayAttempt<'_>>,
    ) -> Result<Delivery<'_>, Rejection> {
        use Rejection::*;
        let name = bare(recipient_domain);
        let kind = self.enabled_kind(tenant_id, recipient_domain)?;
        let policy = self.policy();
        let trace = match attempt {
            Some(hop) if hop.tenant_id != tenant_id => return Err(NotAccepted),
            Some(hop) => hop.trace()?,
            // Only a local delivery may succeed without a relay attempt.
            None => Trace {
                received_hops: 0,
                relay_hops: 0,
                max_hops: 1,
                history: &[],
            },
        };
        let route = policy.route(tenant_id, recipient_domain, local_recipient, trace);
        let (connector_id, smart_host) = match route {
            Route::DeliverLocal => return Ok(Delivery::Local),
            Route::RejectUnknownRecipient => return Err(UnknownRecipient),
            Route::RejectNotAccepted => return Err(NotAccepted),
            Route::RejectLoopDetected => return Err(LoopDetected),
            Route::RejectNoConnector => return Err(NoConnector),
            Route::RejectInsecureConnector
            | Route::RelayViaConnector {
                require_tls: false, ..
            } => return Err(TlsRequired),
            Route::RelayViaConnector {
                connector_id,
                smart_host,
                require_tls: true,
            } => (connector_id, smart_host),
        };
        let hop = attempt.ok_or(TlsRequired)?;
        if hop.connector_id != connector_id || !same_host(smart_host, hop.host) {
            return Err(WrongTarget);
        }
        let connector = self
            .connectors
            .iter()
            .find(|c| c.tenant_id == tenant_id && c.connector_id == connector_id)
            .ok_or(NoConnector)?;
        hop.check_target(connector, name, kind)?;
        let TlsEvidence::Negotiated(session) = hop.tls else {
            return Err(TlsRequired);
        };
        if session.version < connector.min_tls_version
            || connector.tls_profile.evaluate(hop.tls, hop.now_unix) != Ok(Transport::Tls)
        {
            return Err(TlsRequired);
        }
        match kind {
            DomainKind::InternalRelay => Ok(Delivery::InternalRelay {
                connector_id,
                smart_host,
            }),
            DomainKind::ExternalRelay => Ok(Delivery::ExternalRelay {
                connector_id,
                mx: smart_host,
            }),
            DomainKind::Authoritative => Err(NotAccepted),
        }
    }
}

impl RelayAttempt<'_> {
    fn check_received(&self, identity: &str) -> Result<usize, Rejection> {
        let guard = relay_hop_guard::Policy {
            local_relay: identity,
            max_hops: self.inbound.max_hops,
            trusted_relays: self.inbound.trusted_relays,
        };
        let checked = guard.check(self.peer, self.headers).map_err(trace_error)?;
        Ok(checked.receipt.hop_count)
    }

    fn trace(&self) -> Result<Trace<'_>, Rejection> {
        let received_hops = self.check_received(self.inbound.local_relay)?;
        let mut markers = self
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("X-Setjoin-Relay-Hop"));
        let relay_hops = match markers.next() {
            None => 0,
            Some((_, value))
                if markers.next().is_none() && value.bytes().all(|b| b.is_ascii_digit()) =>
            {
                value.parse().map_err(|_| Rejection::InvalidTrace)?
            }
            Some(_) => return Err(Rejection::InvalidTrace),
        };
        Ok(Trace {
            received_hops,
            relay_hops,
            max_hops: self.inbound.max_hops,
            history: self.history,
        })
    }

    fn check_target(
        &self,
        connector: &CoexistenceConnector<'_>,
        domain: &str,
        kind: DomainKind,
    ) -> Result<(), Rejection> {
        use Rejection::*;
        let local = self.inbound.local_relay;
        let is_local = |ip: IpAddr| {
            self.local_addresses
                .iter()
                .any(|own| own.to_canonical() == ip.to_canonical())
        };
        if self.local_addresses.is_empty() || !connector.allows_address(self.address) {
            return Err(WrongTarget);
        }
        if is_local(self.address)
            || connector
                .smart_hosts
                .iter()
                .any(|host| same_host(host, local) || host.parse::<IpAddr>().is_ok_and(is_local))
        {
            return Err(LoopDetected);
        }
        if self
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical() != self.address.to_canonical())
        {
            return Err(WrongTarget);
        }
        // Received may identify either end of the proposed hop by name or IP.
        self.check_received(self.host)?;
        for address in self.local_addresses.iter().chain([&self.address]) {
            self.check_received(&address.to_canonical().to_string())?;
        }
        if kind == DomainKind::ExternalRelay {
            let mut found = false;
            for mx in self.mx {
                if same_host(mx.host, local)
                    || same_host(mx.host, domain)
                    || mx.addresses.iter().copied().any(is_local)
                {
                    return Err(LoopDetected);
                }
                if mx.addresses.is_empty()
                    || mx.host.contains('_')
                    || DnsName::try_from(mx.host).is_err()
                    || mx.addresses.iter().any(|ip| !connector.allows_address(*ip))
                {
                    return Err(WrongTarget);
                }
                found |= same_host(mx.host, self.host)
                    && mx
                        .addresses
                        .iter()
                        .any(|ip| ip.to_canonical() == self.address.to_canonical());
            }
            if !found {
                return Err(WrongTarget);
            }
        }
        Ok(())
    }
}

fn trace_error(error: relay_hop_guard::Rejection) -> Rejection {
    match error {
        relay_hop_guard::Rejection::TooManyHops | relay_hop_guard::Rejection::RoutingLoop => {
            Rejection::LoopDetected
        }
        _ => Rejection::InvalidTrace,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::tls_connector_profile::{
        RevocationStatus, TlsConnectorProfile, TlsMode, TlsSession,
    };
    use sha2::{Digest, Sha256};
    use std::net::Ipv4Addr;
    use DomainKind::*;
    use Rejection::*;
    use TlsEvidence::*;

    const DOMAIN: &str = "mail.example";
    const HOST: &str = "mx.partner.example";
    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const REMOTE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    const MX: Mx<'static> = Mx {
        host: HOST,
        addresses: &[REMOTE],
    };

    fn rule(pattern: &str, kind: DomainKind) -> DomainRule<'_> {
        DomainRule {
            domain: AcceptedDomain {
                tenant_id: 7,
                pattern,
                kind,
                connector_id: Some(42),
            },
            enabled: true,
        }
    }

    fn connector(leaf: &[u8]) -> CoexistenceConnector<'static> {
        CoexistenceConnector {
            tenant_id: 7,
            connector_id: 42,
            destination: DOMAIN,
            smart_hosts: &[HOST],
            require_tls: true,
            min_tls_version: 0x0304,
            tls_profile: TlsConnectorProfile {
                mode: TlsMode::DomainValidation { reference: HOST },
                certificate_pin: Some(Sha256::digest(leaf).into()),
            },
            allow_local_hosts: false,
        }
    }

    fn attempt(tls: TlsEvidence<'_>) -> RelayAttempt<'_> {
        RelayAttempt {
            tenant_id: 7,
            connector_id: 42,
            inbound: relay_hop_guard::Policy {
                local_relay: "edge.example",
                max_hops: 2,
                trusted_relays: &["192.0.2.9"],
            },
            peer: "192.0.2.9",
            headers: &[],
            history: &[],
            local_addresses: &[LOCAL],
            mx: &[MX],
            host: "MX.Partner.Example.",
            address: REMOTE,
            tls,
            now_unix: 1_750_000_000,
        }
    }

    fn session(leaf_der: &[u8]) -> TlsSession<'_> {
        TlsSession {
            version: 0x0304,
            ca_verified: true,
            revocation: RevocationStatus::Good,
            leaf_der,
        }
    }

    #[test]
    fn authoritative_miss_never_relays_and_internal_hit_stays_local() {
        let rules = [
            rule(DOMAIN, Authoritative),
            rule("shared.example", InternalRelay),
        ];
        let router = AcceptedDomainsRouter::new(&rules, &[]);
        for name in ["MAIL.example.", "shared.example"] {
            assert_eq!(router.route(7, name, true, None), Ok(Delivery::Local));
        }
        assert_eq!(router.route(7, DOMAIN, false, None), Err(UnknownRecipient));
        assert_eq!(
            router.route(7, "shared.example", false, None),
            Err(NoConnector)
        );
        assert_eq!(
            router.route(7, "sub.mail.example", true, None),
            Err(NotAccepted)
        );
    }

    #[test]
    fn wildcard_requires_a_label_and_disabled_winners_block_fallback() {
        let mut rules = [
            rule("*.mail.example", Authoritative),
            DomainRule {
                enabled: false,
                ..rule("*.TEAM.mail.example.", InternalRelay)
            },
            rule("x.team.mail.example", Authoritative),
            DomainRule {
                enabled: false,
                ..rule("a.mail.example", ExternalRelay)
            },
        ];
        for _ in 0..2 {
            let router = AcceptedDomainsRouter::new(&rules, &[]);
            for name in [
                DOMAIN,
                "badmail.example",
                "a.mail.example.evil",
                "a.mail.example.",
                "b.c.team.mail.example",
                "a..mail.example",
            ] {
                assert_eq!(
                    router.route(7, name, true, None),
                    Err(NotAccepted),
                    "{name}"
                );
            }
            for name in [
                "team.mail.example",
                "X.Team.mail.example.",
                "d.e.mail.example",
            ] {
                assert_eq!(router.route(7, name, true, None), Ok(Delivery::Local));
            }
            rules.reverse();
        }
    }

    #[test]
    fn tenant_scope_covers_rules_connectors_and_session() {
        let mut foreign = rule(DOMAIN, Authoritative);
        foreign.domain.tenant_id = 8;
        let rules = [rule(DOMAIN, ExternalRelay), foreign];
        let connectors = [CoexistenceConnector {
            tenant_id: 8,
            ..connector(&[])
        }];
        let router = AcceptedDomainsRouter::new(&rules, &connectors);
        assert_eq!(router.route(8, DOMAIN, true, None), Ok(Delivery::Local));
        assert_eq!(router.route(7, DOMAIN, true, None), Err(NoConnector));
        for tenant in [0, 9] {
            assert_eq!(router.route(tenant, DOMAIN, true, None), Err(NotAccepted));
        }
        let mut hop = attempt(StartTlsUnavailable);
        hop.tenant_id = 8;
        let own = [connector(&[])];
        let router = AcceptedDomainsRouter::new(&rules, &own);
        assert_eq!(router.route(7, DOMAIN, false, Some(&hop)), Err(NotAccepted));
    }

    #[test]
    fn internal_relay_rejects_self_and_unbound_targets() {
        let rules = [rule(DOMAIN, InternalRelay)];
        let connectors = [connector(&[])];
        let router = AcceptedDomainsRouter::new(&rules, &connectors);
        let mut hop = attempt(StartTlsUnavailable);
        hop.mx = &[];
        hop.address = LOCAL;
        assert_eq!(
            router.route(7, DOMAIN, false, Some(&hop)),
            Err(LoopDetected)
        );
        hop.address = REMOTE;
        hop.inbound.local_relay = HOST;
        assert_eq!(
            router.route(7, DOMAIN, false, Some(&hop)),
            Err(LoopDetected)
        );
        hop.inbound.local_relay = "edge.example";
        hop.host = "other.example";
        assert_eq!(router.route(7, DOMAIN, false, Some(&hop)), Err(WrongTarget));
        hop.host = HOST;
        hop.connector_id = 43;
        assert_eq!(router.route(7, DOMAIN, false, Some(&hop)), Err(WrongTarget));
    }

    #[test]
    fn verified_relays_reserve_the_last_hop() -> Result<(), Box<dyn std::error::Error>> {
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])?.cert;
        let leaf = cert.der().as_ref();
        let connectors = [connector(leaf)];
        for (kind, delivery) in [
            (
                InternalRelay,
                Delivery::InternalRelay {
                    connector_id: 42,
                    smart_host: HOST,
                },
            ),
            (
                ExternalRelay,
                Delivery::ExternalRelay {
                    connector_id: 42,
                    mx: HOST,
                },
            ),
        ] {
            let rules = [rule(DOMAIN, kind)];
            let router = AcceptedDomainsRouter::new(&rules, &connectors);
            let mut hop = attempt(Negotiated(session(leaf)));
            hop.headers = &[
                ("Received", "by upstream.example"),
                ("X-Setjoin-Relay-Hop", "1"),
            ];
            if kind == InternalRelay {
                hop.mx = &[];
            }
            assert_eq!(
                router.route(7, DOMAIN, kind == ExternalRelay, Some(&hop)),
                Ok(delivery)
            );
        }
        Ok(())
    }

    #[test]
    fn proxy_relays_require_verified_hops() -> Result<(), Box<dyn std::error::Error>> {
        use crate::proxy_address_lookup::{LookupError, ProxyAddressLookup};
        use crate::proxy_rcpt::{Binding, Error, ProxyRcptRouter, RcptRoute};
        use setjoin_contracts::ids::Generation;

        let binding = Binding {
            tenant_id: 7,
            listener_id: 1,
            generation: Generation(3),
        };
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])?.cert;
        let leaf = cert.der().as_ref();
        let connectors = [connector(leaf)];
        let primary = "ada@mail.example";
        for kind in [InternalRelay, ExternalRelay] {
            let rules = [rule(DOMAIN, kind)];
            let rows = [(7, 11, Some(primary), [("SMTP", primary)].into_iter())];
            let lookup = ProxyAddressLookup::build(7, rows.into_iter(), || {
                Ok(|_, _: &str| Err(LookupError::Ambiguous))
            })
            .map_err(|_| "invalid directory fixture")?;
            let router = ProxyRcptRouter::new(
                binding,
                AcceptedDomainsRouter::new(&rules, &connectors),
                lookup,
            )
            .map_err(|_| "invalid listener fixture")?;
            let hop = attempt(Negotiated(session(leaf)));
            let target = if kind == InternalRelay {
                "unknown@mail.example"
            } else {
                primary
            };
            assert_eq!(
                router.route(binding, target, None),
                Err(Error::Routing(TlsRequired))
            );
            let expected = if kind == InternalRelay {
                Delivery::InternalRelay {
                    connector_id: 42,
                    smart_host: HOST,
                }
            } else {
                Delivery::ExternalRelay {
                    connector_id: 42,
                    mx: HOST,
                }
            };
            assert_eq!(
                router.route(binding, target, Some(&hop)),
                Ok(RcptRoute::Relay(expected))
            );
            assert_eq!(
                router.route(binding, "IMCEAEX-_cn=Old@mail.example", Some(&hop)),
                Err(Error::Lookup(LookupError::Ambiguous))
            );
            let mut foreign = hop;
            foreign.connector_id = 0;
            assert_eq!(
                router.route(binding, target, Some(&foreign)),
                Err(Error::InvalidBinding)
            );
            foreign.connector_id = 42;
            foreign.tenant_id = 8;
            assert_eq!(
                router.route(binding, target, Some(&foreign)),
                Err(Error::InvalidBinding)
            );
        }
        Ok(())
    }

    #[test]
    fn both_relays_reject_tls_downgrades() -> Result<(), Box<dyn std::error::Error>> {
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])?.cert;
        let leaf = cert.der().as_ref();
        let valid = session(leaf);
        for kind in [InternalRelay, ExternalRelay] {
            let rules = [rule(DOMAIN, kind)];
            let connectors = [connector(leaf)];
            let router = AcceptedDomainsRouter::new(&rules, &connectors);
            assert_eq!(router.route(7, DOMAIN, false, None), Err(TlsRequired));
            for tls in [
                StartTlsUnavailable,
                HandshakeFailed,
                Negotiated(TlsSession {
                    version: 0x0303,
                    ..valid
                }),
                Negotiated(TlsSession {
                    ca_verified: false,
                    ..valid
                }),
                Negotiated(TlsSession {
                    revocation: RevocationStatus::Unknown,
                    ..valid
                }),
            ] {
                assert_eq!(
                    router.route(7, DOMAIN, false, Some(&attempt(tls))),
                    Err(TlsRequired)
                );
            }
            for bad in [
                connector(b"wrong pin"),
                CoexistenceConnector {
                    tls_profile: TlsConnectorProfile {
                        mode: TlsMode::DomainValidation {
                            reference: "other.example",
                        },
                        ..connector(leaf).tls_profile
                    },
                    ..connector(leaf)
                },
                CoexistenceConnector {
                    require_tls: false,
                    ..connector(leaf)
                },
            ] {
                let bad_connectors = [bad];
                let router = AcceptedDomainsRouter::new(&rules, &bad_connectors);
                assert_eq!(
                    router.route(7, DOMAIN, false, Some(&attempt(Negotiated(valid)))),
                    Err(TlsRequired)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn repeated_hops_received_cycles_and_exhausted_counters_deny_both_relays() {
        let connectors = [connector(&[])];
        for kind in [InternalRelay, ExternalRelay] {
            let rules = [rule(DOMAIN, kind)];
            let router = AcceptedDomainsRouter::new(&rules, &connectors);
            let mut hop = attempt(StartTlsUnavailable);
            for headers in [
                &[("Received", "from EDGE.example. by upstream.example")][..],
                &[("received", "by mx.partner.example")],
                &[("Received", "by [192.0.2.1]")],
                &[("Received", "from [192.0.2.2] by upstream.example")],
                &[("Received", "by a.example"), ("Received", "by A.example.")],
                &[("Received", "by a.example"), ("Received", "by b.example")],
                &[("x-setjoin-relay-hop", "2")],
            ] {
                hop.headers = headers;
                assert_eq!(
                    router.route(7, DOMAIN, false, Some(&hop)),
                    Err(LoopDetected)
                );
            }
            hop.headers = &[];
            hop.history = &[RelayHop {
                tenant_id: 7,
                domain: "MAIL.Example.",
                connector_id: 42,
            }];
            assert_eq!(
                router.route(7, DOMAIN, false, Some(&hop)),
                Err(LoopDetected)
            );
        }
    }

    #[test]
    fn malformed_or_ambiguous_trace_cannot_reset_the_count() {
        let rules = [rule(DOMAIN, ExternalRelay)];
        let connectors = [connector(&[])];
        let router = AcceptedDomainsRouter::new(&rules, &connectors);
        for headers in [
            &[("Received", "from no-receiver.example")][..],
            &[("X-Setjoin-Relay-Hop", "-1")],
            &[("X-Setjoin-Relay-Hop", "0"), ("x-setjoin-relay-hop", "1")],
        ] {
            let mut hop = attempt(StartTlsUnavailable);
            hop.headers = headers;
            assert_eq!(
                router.route(7, DOMAIN, false, Some(&hop)),
                Err(InvalidTrace)
            );
        }
    }

    #[test]
    fn external_checks_every_mx_name_and_address_and_binds_the_socket() {
        let rules = [rule(DOMAIN, ExternalRelay)];
        let connectors = [connector(&[])];
        let router = AcceptedDomainsRouter::new(&rules, &connectors);
        let check = |mx: &[Mx<'_>]| {
            let mut hop = attempt(StartTlsUnavailable);
            hop.mx = mx;
            router.route(7, DOMAIN, false, Some(&hop))
        };
        for host in ["EDGE.example.", "MAIL.example."] {
            assert_eq!(check(&[MX, Mx { host, ..MX }]), Err(LoopDetected));
        }
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        assert_eq!(
            check(&[
                MX,
                Mx {
                    host: "alias.example",
                    addresses: &[mapped]
                }
            ]),
            Err(LoopDetected)
        );
        assert_eq!(check(&[]), Err(WrongTarget));
        assert_eq!(
            check(&[Mx {
                host: "other.example",
                ..MX
            }]),
            Err(WrongTarget)
        );
        let mut hop = attempt(StartTlsUnavailable);
        hop.address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        assert_eq!(router.route(7, DOMAIN, false, Some(&hop)), Err(WrongTarget));
    }
}
