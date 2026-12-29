//! EX13-17 (#1565). Final delivery check for a mailbox-scoped transport claim.
//! Build the router from the company's authorized directory and connector snapshot.
//! Advance the listener generation on policy, directory or ownership changes.
//! Refresh grants, session and socket evidence before every send, including retries.

use crate::{
    accepted_domains_router::RelayAttempt,
    inbound::loop_breaker::{self, LoopBreaker},
    proxy_rcpt::RcptRoute,
    rcpt_domain_relay_guard::{Session, Source},
    relay_coexistence_guard::{self as relay, JournalReceipt, RelayCoexistenceGuard},
    relay_hop_guard::MAX_HOPS,
};
use setjoin_contracts::ids::MailboxId;

/// The transport's originating mailbox, independent of a local recipient's owner.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MailboxScope {
    pub company_id: i64,
    pub mailbox_id: MailboxId,
}

/// Fresh server-side authorization for exactly one original envelope recipient.
#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub transport: relay::Scope,
    pub mailbox: MailboxScope,
    pub recipient: &'a str,
    /// None permits local delivery only. Never derive this from a selected route.
    pub relay_connector: Option<u64>,
}

/// Supply all unfolded fields before stripping, including duplicates. A relay
/// attempt carries its own headers so both guards always inspect the same trace.
#[derive(Clone, Copy)]
pub enum Trace<'a> {
    Local(&'a [(&'a str, &'a str)]),
    Relay(&'a RelayAttempt<'a>),
}

pub struct Request<'a> {
    /// None on revocation, loss of the transport claim or unavailable authority.
    pub live: Option<Grant<'a>>,
    pub session: Session<'a>,
    /// Bare RCPT before any rewrite or case normalization.
    pub recipient: &'a str,
    /// Previously accepted recipients in this envelope, including duplicates.
    pub accepted: usize,
    pub trace: Trace<'a>,
    pub receipt: Option<JournalReceipt>,
}

pub struct AcceptedDomainsCoexistenceGuard<'a> {
    pub transport: RelayCoexistenceGuard<'a>,
    pub mailbox: MailboxScope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidGrant,
    RelayDenied,
    InvalidTrace,
    LoopDetected,
    Transport(relay::Denial),
}

impl AcceptedDomainsCoexistenceGuard<'_> {
    /// Relay only the original RCPT. Keep the returned hop count in trusted
    /// history and strip internal fields before egress. Never retry a denial
    /// through a less restrictive route.
    pub fn route(&self, request: Request<'_>) -> Result<relay::Admission<'_>, Denial> {
        let grant = request.live.ok_or(Denial::InvalidGrant)?;
        if self.mailbox.company_id <= 0
            || grant.mailbox != self.mailbox
            || grant.transport != self.transport.scope
            || grant.recipient != request.recipient
            || grant.relay_connector == Some(0)
        {
            return Err(Denial::InvalidGrant);
        }
        if let Source::Submission { mailbox, .. } = &request.session.source {
            if mailbox.mailbox() != self.mailbox.mailbox_id {
                return Err(Denial::InvalidGrant);
            }
        }

        // The transport independently checks the actual connector against the
        // winning domain rule. It cannot return a relay without an attempt.
        let (headers, attempt) = match request.trace {
            Trace::Local(fields) => (fields, None),
            Trace::Relay(hop) => {
                if grant.relay_connector != Some(hop.connector_id)
                    || hop.tenant_id != grant.transport.binding.tenant_id
                {
                    return Err(Denial::RelayDenied);
                }
                (hop.headers, Some(hop))
            }
        };
        let admission = self
            .transport
            .admit(relay::Request {
                live: grant.transport,
                session: request.session,
                recipient: request.recipient,
                accepted: request.accepted,
                attempt,
                receipt: request.receipt,
            })
            .map_err(Denial::Transport)?;

        check_loops(headers, request.recipient)?;
        if let RcptRoute::Local { primary, .. } = &admission.route {
            check_local_marker(headers)?;
            if !primary.eq_ignore_ascii_case(request.recipient) {
                check_loops(headers, primary)?;
            }
        }
        Ok(admission)
    }
}

// The router enforces the marker ceiling only on relay. Reserve one hop
// even on local delivery and reject ambiguous counts before stripping.
fn check_local_marker(headers: &[(&str, &str)]) -> Result<(), Denial> {
    let mut seen = false;
    for &(name, value) in headers {
        if !name.eq_ignore_ascii_case("X-Setjoin-Relay-Hop") {
            continue;
        }
        if seen || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Denial::InvalidTrace);
        }
        seen = true;
        if value.parse::<usize>().map_err(|_| Denial::InvalidTrace)? >= MAX_HOPS {
            return Err(Denial::LoopDetected);
        }
    }
    Ok(())
}

fn check_loops(headers: &[(&str, &str)], recipient: &str) -> Result<(), Denial> {
    let breaker = LoopBreaker {
        max_hops: MAX_HOPS - 1,
    };
    breaker
        .check(headers, recipient)
        .map_err(|error| match error {
            loop_breaker::Rejection::InvalidHeader | loop_breaker::Rejection::InvalidRecipient => {
                Denial::InvalidTrace
            }
            _ => Denial::LoopDetected,
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        accepted_domains::{AcceptedDomain, CoexistenceConnector, DomainKind, RelayHop},
        accepted_domains_router::{AcceptedDomainsRouter, Delivery, DomainRule, Mx, Rejection},
        envelope::Envelope,
        outbound::tls_connector_profile::{
            RevocationStatus, TlsConnectorProfile, TlsEvidence, TlsMode, TlsSession,
        },
        proxy_address_lookup::{LookupError, ProxyAddressLookup},
        proxy_rcpt::{self, Binding, ProxyRcptRouter},
        rcpt_domain_relay_guard as rcpt, relay_hop_guard,
    };
    use setjoin_contracts::ids::Generation;
    use sha2::{Digest, Sha256};
    use std::net::{IpAddr, Ipv4Addr};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 11,
        generation: Generation(3),
    };
    const CLAIM: relay::Scope = relay::Scope {
        binding: BINDING,
        owner_id: 17,
        transport_id: 19,
    };
    const PRIMARY: &str = "user@local.mail.example";
    const ALIAS: &str = "alias@shared.mail.example";
    const MISS: &str = "other@shared.mail.example";
    const EXTERNAL: &str = "alias@remote.mail.example";
    const HOST: &str = "mx.partner.example";
    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const REMOTE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

    const fn rule(pattern: &'static str, kind: DomainKind) -> DomainRule<'static> {
        DomainRule {
            domain: AcceptedDomain {
                tenant_id: 7,
                pattern,
                kind,
                connector_id: Some(23),
            },
            enabled: true,
        }
    }

    const RULES: [DomainRule<'static>; 3] = [
        rule("local.mail.example", DomainKind::Authoritative),
        rule("shared.mail.example", DomainKind::InternalRelay),
        rule("remote.mail.example", DomainKind::ExternalRelay),
    ];

    struct Fixture<'a> {
        routes: ProxyRcptRouter<'a>,
        permissions: rcpt::RcptDomainRelayGuard,
        mailbox: MailboxScope,
    }

    impl<'a> Fixture<'a> {
        fn new(connectors: &'a [CoexistenceConnector<'a>]) -> Result<Self, Denial> {
            Self::with_rules(&RULES, connectors, 2)
        }

        fn with_rules(
            rules: &'a [DomainRule<'a>],
            connectors: &'a [CoexistenceConnector<'a>],
            max_recipients: usize,
        ) -> Result<Self, Denial> {
            let entries = [("SMTP", PRIMARY), ("smtp", ALIAS), ("smtp", EXTERNAL)];
            let rows = [(7, 29, Some(PRIMARY), entries.into_iter())];
            let lookup = ProxyAddressLookup::build(7, rows.into_iter(), || {
                Ok(|_, _: &str| Err(LookupError::Ambiguous))
            })
            .map_err(|_| Denial::InvalidGrant)?;
            let routes = ProxyRcptRouter::new(
                BINDING,
                AcceptedDomainsRouter::new(rules, connectors),
                lookup,
            )
            .map_err(|_| Denial::InvalidGrant)?;
            let permissions = rcpt::RcptDomainRelayGuard::new(rcpt::Policy {
                tenant_id: 7,
                generation: BINDING.generation,
                accepted_domains: &[rcpt::AcceptedDomain {
                    tenant_id: 7,
                    name: "local.mail.example",
                    verified: true,
                }],
                partner: Some(rcpt::Partner {
                    tenant_id: 7,
                    connector_id: 31,
                    destinations: &["shared.mail.example", "remote.mail.example"],
                }),
                allow_ip_literals: false,
                max_recipients,
                max_hops: 3,
            })
            .map_err(|_| Denial::InvalidGrant)?;
            let mailbox = MailboxScope {
                company_id: 37,
                mailbox_id: MailboxId::new(41).map_err(|_| Denial::InvalidGrant)?,
            };
            Ok(Self {
                routes,
                permissions,
                mailbox,
            })
        }

        fn guard(&self) -> AcceptedDomainsCoexistenceGuard<'_> {
            AcceptedDomainsCoexistenceGuard {
                transport: RelayCoexistenceGuard {
                    routes: &self.routes,
                    permissions: &self.permissions,
                    scope: CLAIM,
                    journal: Some(relay::JournalPolicy::NotRequired),
                },
                mailbox: self.mailbox,
            }
        }

        fn request<'b>(&self, recipient: &'b str, trace: Trace<'b>) -> Request<'b> {
            Request {
                live: Some(Grant {
                    transport: CLAIM,
                    mailbox: self.mailbox,
                    recipient,
                    relay_connector: match trace {
                        Trace::Local(_) => None,
                        Trace::Relay(_) => Some(23),
                    },
                }),
                session: Session {
                    tenant_id: 7,
                    generation: BINDING.generation,
                    tls_active: true,
                    source: Source::Partner {
                        verified_connector_id: Some(31),
                    },
                },
                recipient,
                accepted: 0,
                trace,
                receipt: None,
            }
        }
    }

    fn connector(leaf: &[u8]) -> CoexistenceConnector<'static> {
        CoexistenceConnector {
            tenant_id: 7,
            connector_id: 23,
            destination: "*.mail.example",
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

    fn attempt(leaf_der: &[u8]) -> RelayAttempt<'_> {
        RelayAttempt {
            tenant_id: 7,
            connector_id: 23,
            inbound: relay_hop_guard::Policy {
                local_relay: "edge.example",
                max_hops: 3,
                trusted_relays: &["192.0.2.9"],
            },
            peer: "192.0.2.9",
            headers: &[],
            history: &[],
            local_addresses: &[LOCAL],
            mx: &[Mx {
                host: HOST,
                addresses: &[REMOTE],
            }],
            host: HOST,
            address: REMOTE,
            tls: TlsEvidence::Negotiated(TlsSession {
                version: 0x0304,
                ca_verified: true,
                revocation: RevocationStatus::Good,
                leaf_der,
            }),
            now_unix: 1_750_000_000,
        }
    }

    fn routing(error: Rejection) -> Denial {
        Denial::Transport(relay::Denial::Routing(proxy_rcpt::Error::Routing(error)))
    }

    fn authorization(error: rcpt::Rejection) -> Denial {
        Denial::Transport(relay::Denial::Authorization(error))
    }

    const LOCAL_DELIVERY: relay::Admission<'static> = relay::Admission {
        route: RcptRoute::Local {
            owner: 29,
            primary: PRIMARY,
        },
        relay_hops: None,
    };

    const VIA_HOST: relay::Admission<'static> = relay::Admission {
        route: RcptRoute::Relay(Delivery::InternalRelay {
            connector_id: 23,
            smart_host: HOST,
        }),
        relay_hops: Some(1),
    };

    #[test]
    fn mixed_envelope_binds_each_rcpt_to_its_own_delivery() -> Result<(), Denial> {
        const MX: &str = "mx.remote.example";
        const REMOTE_MISS: &str = "other@remote.mail.example";
        const VIA_MX: relay::Admission<'static> = relay::Admission {
            route: RcptRoute::Relay(Delivery::ExternalRelay {
                connector_id: 47,
                mx: MX,
            }),
            relay_hops: Some(1),
        };

        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned(), MX.to_owned()])
            .map_err(|_| Denial::InvalidGrant)?
            .cert;
        let leaf = cert.der().as_ref();
        let mut rules = RULES;
        rules[2].domain.connector_id = Some(47);
        let internal = connector(leaf);
        let external = CoexistenceConnector {
            connector_id: 47,
            smart_hosts: &[MX],
            tls_profile: TlsConnectorProfile {
                mode: TlsMode::DomainValidation { reference: MX },
                ..internal.tls_profile
            },
            ..internal
        };
        let connectors = [external, internal];
        let fixture = Fixture::with_rules(&rules, &connectors, 6)?;
        let guard = fixture.guard();
        let smart_host = attempt(leaf);
        let mx = RelayAttempt {
            connector_id: 47,
            host: MX,
            mx: &[Mx {
                host: MX,
                addresses: &[REMOTE],
            }],
            ..attempt(leaf)
        };
        let mut envelope = Envelope::mail("FROM:<>").expect("null reverse path");
        let local_only = Trace::Local(&[]);
        let shared = Trace::Relay(&smart_host);
        let remote = Trace::Relay(&mx);
        let wrong_target = routing(Rejection::WrongTarget);
        let unknown = routing(Rejection::UnknownRecipient);
        let full = authorization(rcpt::Rejection::TooManyRecipients);
        // Both connectors cover the wildcard. Even a matching grant and socket
        // for the adjacent RCPT cannot override the exact domain binding.
        for (target, trace, grant, expected) in [
            (PRIMARY, local_only, None, Ok(LOCAL_DELIVERY)),
            ("other@local.mail.example", shared, Some(23), Err(unknown)),
            (EXTERNAL, remote, Some(47), Ok(VIA_MX)),
            (MISS, remote, Some(47), Err(wrong_target)),
            (ALIAS, shared, Some(23), Ok(LOCAL_DELIVERY)),
            (MISS, shared, Some(23), Ok(VIA_HOST)),
            (EXTERNAL, shared, Some(23), Err(wrong_target)),
            (REMOTE_MISS, remote, Some(47), Ok(VIA_MX)),
            (ALIAS, local_only, None, Ok(LOCAL_DELIVERY)),
            (EXTERNAL, remote, Some(47), Err(full)),
        ] {
            let recipient = envelope
                .rcpt(&format!("TO:<{target}> ORCPT=rfc822;{PRIMARY}"))
                .expect("valid RCPT");
            let mut request = fixture.request(&recipient.address, trace);
            request.accepted = envelope.to.len();
            let live = request.live.as_mut().ok_or(Denial::InvalidGrant)?;
            live.relay_connector = grant;
            let result = guard.route(request);
            assert_eq!(result, expected, "{target}");
            if result.is_ok() {
                envelope.accept(recipient);
            }
        }
        assert_eq!(
            envelope.to,
            [PRIMARY, EXTERNAL, ALIAS, MISS, REMOTE_MISS, ALIAS]
        );
        Ok(())
    }

    #[test]
    fn mixed_envelope_local_admission_never_authorizes_relay() -> Result<(), Denial> {
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])
            .map_err(|_| Denial::InvalidGrant)?
            .cert;
        let leaf = cert.der().as_ref();
        let connectors = [connector(leaf)];
        let fixture = Fixture::new(&connectors)?;
        let hop = attempt(leaf);
        let denied = authorization(rcpt::Rejection::RelayDenied);
        // Let both domains pass the inbound domain check for local delivery.
        // The final guard must still veto either kind of remote handoff.
        let names = ["shared.mail.example", "remote.mail.example"];
        let domains = names.map(|name| rcpt::AcceptedDomain {
            tenant_id: BINDING.tenant_id,
            name,
            verified: true,
        });
        let local_only = rcpt::RcptDomainRelayGuard::new(rcpt::Policy {
            tenant_id: BINDING.tenant_id,
            generation: BINDING.generation,
            accepted_domains: &domains,
            partner: None,
            allow_ip_literals: false,
            max_recipients: 2,
            max_hops: 3,
        })
        .map_err(authorization)?;
        let mut guard = fixture.guard();
        guard.transport.permissions = &local_only;
        for tls_active in [false, true] {
            let mut local = fixture.request(ALIAS, Trace::Local(&[]));
            local.session.source = Source::Inbound;
            local.session.tls_active = tls_active;
            assert_eq!(guard.route(local), Ok(LOCAL_DELIVERY));
            for target in [MISS, EXTERNAL, "other@unlisted.mail.example"] {
                let mut next = fixture.request(target, Trace::Relay(&hop));
                next.accepted = 1;
                next.session.source = Source::Inbound;
                next.session.tls_active = tls_active;
                assert_eq!(guard.route(next), Err(denied), "{target}");
            }
        }
        // Even a verified partner cannot reuse the previous recipient's grant.
        let partner = fixture.guard();
        let first = fixture.request(MISS, Trace::Relay(&hop));
        let grant = first.live;
        assert_eq!(partner.route(first), Ok(VIA_HOST));
        let mut next = fixture.request(EXTERNAL, Trace::Relay(&hop));
        next.accepted = 1;
        next.live = grant;
        assert_eq!(partner.route(next), Err(Denial::InvalidGrant));
        let mut unlisted = fixture.request("other@unlisted.mail.example", Trace::Relay(&hop));
        unlisted.accepted = 1;
        assert_eq!(partner.route(unlisted), Err(denied));
        Ok(())
    }

    #[test]
    fn authoritative_and_internal_hits_need_no_relay_grant() -> Result<(), Denial> {
        let fixture = Fixture::new(&[])?;
        let guard = fixture.guard();
        for recipient in [PRIMARY, "ALIAS@Shared.Mail.Example"] {
            let admitted = guard.route(fixture.request(recipient, Trace::Local(&[])))?;
            assert_eq!(
                admitted.route,
                RcptRoute::Local {
                    owner: 29,
                    primary: PRIMARY
                }
            );
            assert_eq!(admitted.relay_hops, None);
        }
        assert_eq!(
            guard.route(fixture.request("missing@local.mail.example", Trace::Local(&[]))),
            Err(routing(Rejection::UnknownRecipient))
        );
        for recipient in [MISS, EXTERNAL] {
            assert_eq!(
                guard.route(fixture.request(recipient, Trace::Local(&[]))),
                Err(routing(Rejection::NoConnector))
            );
        }
        Ok(())
    }

    #[test]
    fn lookup_errors_and_invalid_recipients_never_become_misses() -> Result<(), Denial> {
        let fixture = Fixture::new(&[])?;
        let guard = fixture.guard();
        let target = "IMCEAEX-_cn=Old@shared.mail.example";
        assert_eq!(
            guard.route(fixture.request(target, Trace::Local(&[]))),
            Err(Denial::Transport(relay::Denial::Routing(
                proxy_rcpt::Error::Lookup(LookupError::Ambiguous)
            )))
        );
        for recipient in [
            "",
            "user@local.mail.example.evil",
            "user@@local.mail.example",
            "user@local.mail.example\r\n",
            "user@foreign.example",
        ] {
            assert!(guard
                .route(fixture.request(recipient, Trace::Local(&[])))
                .is_err());
        }
        Ok(())
    }

    #[test]
    fn revocation_or_any_scope_change_invalidates_the_grant() -> Result<(), Denial> {
        let fixture = Fixture::new(&[])?;
        let guard = fixture.guard();
        let request = || fixture.request(PRIMARY, Trace::Local(&[]));
        let grant = request().live.ok_or(Denial::InvalidGrant)?;
        assert!(guard.route(request()).is_ok());
        let other = MailboxId::new(999).map_err(|_| Denial::InvalidGrant)?;
        for live in [
            None,
            Some(Grant {
                recipient: ALIAS,
                ..grant
            }),
            Some(Grant {
                relay_connector: Some(0),
                ..grant
            }),
            Some(Grant {
                mailbox: MailboxScope {
                    company_id: 999,
                    ..grant.mailbox
                },
                ..grant
            }),
            Some(Grant {
                mailbox: MailboxScope {
                    mailbox_id: other,
                    ..grant.mailbox
                },
                ..grant
            }),
            Some(Grant {
                transport: relay::Scope {
                    transport_id: 999,
                    ..CLAIM
                },
                ..grant
            }),
            Some(Grant {
                transport: relay::Scope {
                    owner_id: 999,
                    ..CLAIM
                },
                ..grant
            }),
        ] {
            let result = guard.route(Request { live, ..request() });
            assert_eq!(result, Err(Denial::InvalidGrant));
            assert_eq!(format!("{result:?}"), "Err(InvalidGrant)");
        }
        for binding in [
            Binding {
                tenant_id: 999,
                ..BINDING
            },
            Binding {
                listener_id: 999,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let live = Some(Grant {
                transport: relay::Scope { binding, ..CLAIM },
                ..grant
            });
            assert_eq!(
                guard.route(Request { live, ..request() }),
                Err(Denial::InvalidGrant)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_company_fails_even_if_the_claim_matches() -> Result<(), Denial> {
        let mut fixture = Fixture::new(&[])?;
        for company_id in [0, -1] {
            fixture.mailbox.company_id = company_id;
            assert_eq!(
                fixture
                    .guard()
                    .route(fixture.request(PRIMARY, Trace::Local(&[]))),
                Err(Denial::InvalidGrant)
            );
        }
        Ok(())
    }

    #[test]
    fn loop_headers_cover_original_alias_and_rewritten_primary() -> Result<(), Denial> {
        let fixture = Fixture::new(&[])?;
        let guard = fixture.guard();
        let check =
            |headers: &[(&str, &str)]| guard.route(fixture.request(ALIAS, Trace::Local(headers)));
        for name in ["x-LoOp", "DELIVERED-to"] {
            for address in [ALIAS, " <USER@LOCAL.mail.example> "] {
                assert_eq!(
                    check(&[(name, "other@example.test"), (name, address)]),
                    Err(Denial::LoopDetected)
                );
            }
            assert!(check(&[(name, "user+tag@local.mail.example")]).is_ok());
        }
        assert_eq!(
            check(&[("X-Loop", "bad\r\nInjected: value")]),
            Err(Denial::InvalidTrace)
        );
        Ok(())
    }

    #[test]
    fn local_trace_rejects_ambiguous_markers_and_reserves_one_hop() -> Result<(), Denial> {
        let fixture = Fixture::new(&[])?;
        let guard = fixture.guard();
        let check =
            |headers: &[(&str, &str)]| guard.route(fixture.request(PRIMARY, Trace::Local(headers)));
        let marker = "X-Setjoin-Relay-Hop";
        for value in ["", "+1", "-1", "1 ", "1,2", "18446744073709551616"] {
            assert_eq!(check(&[(marker, value)]), Err(Denial::InvalidTrace));
        }
        assert_eq!(
            check(&[(marker, "1"), ("x-setjoin-relay-hop", "1")]),
            Err(Denial::InvalidTrace)
        );
        assert!(check(&[(marker, "127")]).is_ok());
        assert_eq!(check(&[(marker, "128")]), Err(Denial::LoopDetected));
        let received = [("Received", "by prior.example"); MAX_HOPS];
        assert!(check(&received[..MAX_HOPS - 1]).is_ok());
        assert_eq!(check(&received), Err(Denial::LoopDetected));
        Ok(())
    }

    #[test]
    fn internal_miss_and_external_hit_relay_with_one_hop_reserved() -> Result<(), Denial> {
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])
            .map_err(|_| Denial::InvalidGrant)?
            .cert;
        let leaf = cert.der().as_ref();
        let connectors = [connector(leaf)];
        let fixture = Fixture::new(&connectors)?;
        let guard = fixture.guard();
        let mut hop = attempt(leaf);
        hop.headers = &[
            ("Received", "by prior.example"),
            ("x-setjoin-relay-hop", "2"),
        ];
        for (recipient, delivery) in [
            (
                MISS,
                Delivery::InternalRelay {
                    connector_id: 23,
                    smart_host: HOST,
                },
            ),
            (
                EXTERNAL,
                Delivery::ExternalRelay {
                    connector_id: 23,
                    mx: HOST,
                },
            ),
        ] {
            let result = guard.route(fixture.request(recipient, Trace::Relay(&hop)))?;
            assert_eq!(result.route, RcptRoute::Relay(delivery));
            assert_eq!(result.relay_hops, Some(3));
            assert_eq!(
                guard.route(fixture.request(recipient, Trace::Local(&[]))),
                Err(routing(Rejection::TlsRequired))
            );
        }
        hop.mx = &[];
        assert_eq!(
            guard.route(fixture.request(EXTERNAL, Trace::Relay(&hop))),
            Err(routing(Rejection::WrongTarget))
        );
        assert!(guard
            .route(fixture.request(MISS, Trace::Relay(&hop)))
            .is_ok());
        hop.headers = &[("X-Loop", MISS)];
        assert_eq!(
            guard.route(fixture.request(MISS, Trace::Relay(&hop))),
            Err(Denial::LoopDetected)
        );
        Ok(())
    }

    #[test]
    fn relay_requires_both_an_exact_connector_grant_and_sender_authority() -> Result<(), Denial> {
        let connectors = [connector(&[])];
        let fixture = Fixture::new(&connectors)?;
        let guard = fixture.guard();
        let mut hop = attempt(&[]);
        for relay_connector in [None, Some(31)] {
            let mut request = fixture.request(MISS, Trace::Relay(&hop));
            request
                .live
                .as_mut()
                .ok_or(Denial::InvalidGrant)?
                .relay_connector = relay_connector;
            assert_eq!(guard.route(request), Err(Denial::RelayDenied));
        }
        let mut inbound = fixture.request(MISS, Trace::Relay(&hop));
        inbound.session.source = Source::Inbound;
        assert_eq!(
            guard.route(inbound),
            Err(Denial::Transport(relay::Denial::Authorization(
                rcpt::Rejection::RelayDenied
            )))
        );
        hop.tenant_id = 8;
        assert_eq!(
            guard.route(fixture.request(MISS, Trace::Relay(&hop))),
            Err(Denial::RelayDenied)
        );
        hop.tenant_id = 7;
        hop.connector_id = 47;
        let mut wrong = fixture.request(MISS, Trace::Relay(&hop));
        wrong
            .live
            .as_mut()
            .ok_or(Denial::InvalidGrant)?
            .relay_connector = Some(47);
        assert_eq!(guard.route(wrong), Err(routing(Rejection::WrongTarget)));
        Ok(())
    }

    #[test]
    fn transport_rechecks_revocation_and_journal_on_reuse() -> Result<(), Denial> {
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])
            .map_err(|_| Denial::InvalidGrant)?
            .cert;
        let leaf = cert.der().as_ref();
        let connectors = [connector(leaf)];
        let fixture = Fixture::new(&connectors)?;
        let mut guard = fixture.guard();
        let mut hop = attempt(leaf);
        let TlsEvidence::Negotiated(session) = hop.tls else {
            return Err(Denial::InvalidGrant);
        };
        assert!(guard
            .route(fixture.request(EXTERNAL, Trace::Relay(&hop)))
            .is_ok());
        for revocation in [RevocationStatus::Revoked, RevocationStatus::Unknown] {
            hop.tls = TlsEvidence::Negotiated(TlsSession {
                revocation,
                ..session
            });
            assert_eq!(
                guard.route(fixture.request(EXTERNAL, Trace::Relay(&hop))),
                Err(routing(Rejection::TlsRequired))
            );
        }
        hop.tls = TlsEvidence::Negotiated(session);
        guard.transport.journal = None;
        assert_eq!(
            guard.route(fixture.request(EXTERNAL, Trace::Relay(&hop))),
            Err(Denial::Transport(relay::Denial::MissingJournalPolicy))
        );
        Ok(())
    }

    #[test]
    fn relay_rejects_repeated_routes_received_cycles_and_bad_markers() -> Result<(), Denial> {
        let connectors = [connector(&[])];
        let fixture = Fixture::new(&connectors)?;
        let guard = fixture.guard();
        let mut hop = attempt(&[]);
        let check = |hop: &RelayAttempt<'_>| guard.route(fixture.request(MISS, Trace::Relay(hop)));
        for headers in [
            &[("Received", "by EDGE.example.")][..],
            &[("Received", "by mx.partner.example")],
            &[("X-Setjoin-Relay-Hop", "3")],
        ] {
            hop.headers = headers;
            assert_eq!(check(&hop), Err(routing(Rejection::LoopDetected)));
        }
        hop.headers = &[("X-Setjoin-Relay-Hop", "0"), ("x-setjoin-relay-hop", "1")];
        assert_eq!(check(&hop), Err(routing(Rejection::InvalidTrace)));
        hop.headers = &[];
        hop.history = &[RelayHop {
            tenant_id: 7,
            domain: "SHARED.mail.example.",
            connector_id: 23,
        }];
        assert_eq!(check(&hop), Err(routing(Rejection::LoopDetected)));
        Ok(())
    }
}
