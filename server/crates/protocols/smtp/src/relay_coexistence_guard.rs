//! Stage B (#1565, #1567). Final check for one original RCPT under a live transport claim.
//! Pin the directory, relay permissions and journal selection to one listener generation.
//! Check every required copy before releasing the primary. A missing rule lookup is
//! a missing policy. Only a successful lookup can establish an exemption.
//! Refresh the claim, principals and socket evidence on every attempt, including retries.
//! The journal worker owns report validation, persistence and alerts. Never send a sender
//! DSN for a journal failure or acknowledge a primary on an uncertain commit.
#![forbid(unsafe_code)]

use crate::{
    accepted_domains_router::RelayAttempt,
    proxy_rcpt::{self, Binding, ProxyRcptRouter, RcptRoute},
    rcpt_domain_relay_guard::{self as relay, RcptDomainRelayGuard},
};
use setjoin_contracts::ids::Generation;
use std::fmt;

/// Server-assigned transport record and its owner, independent of the Internet
/// Message-ID and the recipient's directory identity.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub binding: Binding,
    pub owner_id: i64,
    pub transport_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct JournalCopy {
    pub rule_id: i64,
    pub journal_mailbox_id: i64,
    /// Digest of the exact verified, wrapped report for this selection.
    pub report_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalFailureMode {
    DeadLetterWithAlert,
    FailClosedReject,
}

/// Only an explicit negative rule decision permits NotRequired.
#[derive(Clone, Copy)]
pub enum JournalPolicy {
    NotRequired,
    Required {
        copy: JournalCopy,
        mode: JournalFailureMode,
    },
}

/// Only confirmed worker outcomes can supply a receipt. Map missing evidence,
/// pending retries, lost claims and uncertain commits to None.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Settlement {
    Delivered,
    /// The report pin, immutable record and redacted operator alert committed
    /// atomically after a definite delivery failure.
    DeadLetterWithAlert,
}

#[derive(Clone, Copy)]
pub struct JournalReceipt {
    pub scope: Scope,
    pub copy: JournalCopy,
    pub settlement: Settlement,
}

pub struct RelayCoexistenceGuard<'a> {
    pub routes: &'a ProxyRcptRouter<'a>,
    pub permissions: &'a RcptDomainRelayGuard,
    pub scope: Scope,
    pub journal: Option<JournalPolicy>,
}

pub struct Request<'a> {
    /// From the current exclusive claim, never SMTP arguments or headers.
    pub live: Scope,
    pub session: relay::Session<'a>,
    pub recipient: &'a str,
    /// Count before this RCPT, including duplicates.
    pub accepted: usize,
    /// Complete pre-strip trace and verified next-hop observations for relay.
    pub attempt: Option<&'a RelayAttempt<'a>>,
    pub receipt: Option<JournalReceipt>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Authorization(relay::Rejection),
    Routing(proxy_rcpt::Error),
    InvalidTrace,
    MissingJournalPolicy,
    InvalidJournalCopy,
    UnconfirmedJournal,
    JournalMismatch,
    JournalFailed,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission<'a> {
    pub route: RcptRoute<'a>,
    /// Persist in trusted routing history only. Strip internal headers before egress.
    pub relay_hops: Option<usize>,
}

impl fmt::Debug for JournalReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalReceipt")
            .field("settlement", &self.settlement)
            .finish_non_exhaustive()
    }
}

impl RelayCoexistenceGuard<'_> {
    fn check_journal(&self, receipt: Option<JournalReceipt>) -> Result<(), Denial> {
        let (copy, mode) = match self.journal.ok_or(Denial::MissingJournalPolicy)? {
            JournalPolicy::NotRequired if receipt.is_none() => return Ok(()),
            JournalPolicy::NotRequired => return Err(Denial::JournalMismatch),
            JournalPolicy::Required { copy, mode } => (copy, mode),
        };
        if copy.rule_id <= 0 || copy.journal_mailbox_id <= 0 || copy.report_sha256 == [0; 32] {
            return Err(Denial::InvalidJournalCopy);
        }
        let proof = receipt.ok_or(Denial::UnconfirmedJournal)?;
        if proof.scope != self.scope || proof.copy != copy {
            return Err(Denial::JournalMismatch);
        }
        match (proof.settlement, mode) {
            (Settlement::Delivered, _)
            | (Settlement::DeadLetterWithAlert, JournalFailureMode::DeadLetterWithAlert) => Ok(()),
            (Settlement::DeadLetterWithAlert, JournalFailureMode::FailClosedReject) => {
                Err(Denial::JournalFailed)
            }
        }
    }

    /// Use the original recipient for relay. Only local delivery may substitute
    /// the directory primary. Any denial blocks this delivery without fallback.
    pub fn admit(&self, request: Request<'_>) -> Result<Admission<'_>, Denial> {
        let binding = self.scope.binding;
        if binding.tenant_id <= 0
            || binding.listener_id == 0
            || binding.generation == Generation(0)
            || self.scope.owner_id <= 0
            || self.scope.transport_id <= 0
            || request.live != self.scope
            || request.session.tenant_id != binding.tenant_id
            || request.session.generation != binding.generation
        {
            return Err(Denial::InvalidScope);
        }
        if let relay::Source::Submission { user, .. } = &request.session.source {
            if user.user().get() != self.scope.owner_id {
                return Err(Denial::InvalidScope);
            }
        }
        // Authorize the raw RCPT before looking up a directory owner. The final
        // relay check below uses the full trace after the router validates it.
        let permission = self
            .permissions
            .admit(request.session, request.accepted, 0, request.recipient)
            .map_err(Denial::Authorization)?;
        let route = self
            .routes
            .route(binding, request.recipient, request.attempt)
            .map_err(Denial::Routing)?;
        let relay_hops = match &route {
            RcptRoute::Local { .. } => None,
            RcptRoute::Relay(_) => {
                if permission.route() == relay::Route::Local {
                    return Err(Denial::Authorization(relay::Rejection::RelayDenied));
                }
                // The router has verified TLS and bounded and validated the trace.
                // Apply the independent sender ceiling to the same incoming hops.
                let hop = request.attempt.ok_or(Denial::InvalidTrace)?;
                let prior = prior_hops(hop, binding.tenant_id)?;
                permission
                    .delivery_address(prior, true)
                    .map_err(Denial::Authorization)?;
                Some(prior.checked_add(1).ok_or(Denial::InvalidTrace)?)
            }
        };
        self.check_journal(request.receipt)?;
        Ok(Admission { route, relay_hops })
    }
}

// Received, the internal marker and history may all describe the same hops.
// The router rejects duplicate markers and repeated canonical route tuples.
fn prior_hops(hop: &RelayAttempt<'_>, tenant_id: i64) -> Result<usize, Denial> {
    if hop.history.iter().any(|entry| entry.tenant_id != tenant_id) {
        return Err(Denial::InvalidTrace);
    }
    let mut received = 0;
    let mut marker = 0;
    for (name, value) in hop.headers {
        if name.eq_ignore_ascii_case("Received") {
            received += 1;
        } else if name.eq_ignore_ascii_case("X-Setjoin-Relay-Hop") {
            marker = value.parse::<usize>().map_err(|_| Denial::InvalidTrace)?;
        }
    }
    Ok(received.max(marker).max(hop.history.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        accepted_domains::{AcceptedDomain, CoexistenceConnector, DomainKind, RelayHop},
        accepted_domains_router::{AcceptedDomainsRouter, Delivery, DomainRule, Mx, Rejection},
        outbound::tls_connector_profile::{
            RevocationStatus, TlsConnectorProfile, TlsEvidence, TlsMode, TlsSession,
        },
        proxy_address_lookup::{LookupError, ProxyAddressLookup},
        relay_hop_guard,
    };
    use sha2::{Digest, Sha256};
    use std::net::{IpAddr, Ipv4Addr};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 9,
        generation: Generation(3),
    };
    const SCOPE: Scope = Scope {
        binding: BINDING,
        owner_id: 11,
        transport_id: 13,
    };
    const COPY: JournalCopy = JournalCopy {
        rule_id: 17,
        journal_mailbox_id: 19,
        report_sha256: [23; 32],
    };
    const RECEIPT: JournalReceipt = JournalReceipt {
        scope: SCOPE,
        copy: COPY,
        settlement: Settlement::Delivered,
    };
    const PRIMARY: &str = "user@local.mail.example";
    const SHARED: &str = "alias@shared.mail.example";
    const MISS: &str = "other@shared.mail.example";
    const EXTERNAL: &str = "alias@external.mail.example";
    const HOST: &str = "mx.partner.example";
    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const REMOTE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    const PREVIOUS: RelayHop<'static> = RelayHop {
        tenant_id: 7,
        domain: "prior.mail.example",
        connector_id: 31,
    };

    const fn rule(pattern: &'static str, kind: DomainKind) -> DomainRule<'static> {
        DomainRule {
            domain: AcceptedDomain {
                tenant_id: 7,
                pattern,
                kind,
                connector_id: Some(29),
            },
            enabled: true,
        }
    }

    const RULES: &[DomainRule<'static>] = &[
        rule("local.mail.example", DomainKind::Authoritative),
        rule("shared.mail.example", DomainKind::InternalRelay),
        rule("external.mail.example", DomainKind::ExternalRelay),
    ];

    fn connector(leaf: &[u8]) -> CoexistenceConnector<'static> {
        CoexistenceConnector {
            tenant_id: 7,
            connector_id: 29,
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
            connector_id: 29,
            inbound: relay_hop_guard::Policy {
                local_relay: "edge.example",
                max_hops: 2,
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

    fn permissions(max_hops: usize) -> Result<RcptDomainRelayGuard, Denial> {
        RcptDomainRelayGuard::new(relay::Policy {
            tenant_id: 7,
            generation: BINDING.generation,
            accepted_domains: &[relay::AcceptedDomain {
                tenant_id: 7,
                name: "local.mail.example",
                verified: true,
            }],
            partner: Some(relay::Partner {
                tenant_id: 7,
                connector_id: 5,
                destinations: &["shared.mail.example", "external.mail.example"],
            }),
            allow_ip_literals: false,
            max_recipients: 2,
            max_hops,
        })
        .map_err(Denial::Authorization)
    }

    fn router<'a>(
        connectors: &'a [CoexistenceConnector<'a>],
    ) -> Result<ProxyRcptRouter<'a>, Denial> {
        let entries = [("SMTP", PRIMARY), ("smtp", SHARED), ("smtp", EXTERNAL)];
        let rows = [(7, 37, Some(PRIMARY), entries.into_iter())];
        let lookup = ProxyAddressLookup::build(7, rows.into_iter(), || {
            Ok(|_, _: &str| Err(LookupError::Ambiguous))
        })
        .map_err(|e| Denial::Routing(proxy_rcpt::Error::Lookup(e)))?;
        ProxyRcptRouter::new(
            BINDING,
            AcceptedDomainsRouter::new(RULES, connectors),
            lookup,
        )
        .map_err(Denial::Routing)
    }

    fn guard<'a>(
        routes: &'a ProxyRcptRouter<'a>,
        permissions: &'a RcptDomainRelayGuard,
    ) -> RelayCoexistenceGuard<'a> {
        RelayCoexistenceGuard {
            routes,
            permissions,
            scope: SCOPE,
            journal: Some(JournalPolicy::Required {
                copy: COPY,
                mode: JournalFailureMode::FailClosedReject,
            }),
        }
    }

    fn request<'a>(recipient: &'a str, attempt: Option<&'a RelayAttempt<'a>>) -> Request<'a> {
        Request {
            live: SCOPE,
            session: relay::Session {
                tenant_id: 7,
                generation: BINDING.generation,
                tls_active: true,
                source: relay::Source::Partner {
                    verified_connector_id: Some(5),
                },
            },
            recipient,
            accepted: 1,
            attempt,
            receipt: Some(RECEIPT),
        }
    }

    fn routing(reason: Rejection) -> Denial {
        Denial::Routing(proxy_rcpt::Error::Routing(reason))
    }

    #[test]
    fn local_resolution_and_authoritative_misses_never_fall_back() -> Result<(), Denial> {
        let routes = router(&[])?;
        let permissions = permissions(2)?;
        let guard = guard(&routes, &permissions);
        for recipient in [PRIMARY, SHARED] {
            let admission = guard.admit(request(recipient, None))?;
            assert_eq!(admission.relay_hops, None);
            assert_eq!(
                admission.route,
                RcptRoute::Local {
                    owner: 37,
                    primary: PRIMARY
                }
            );
            assert_eq!(format!("{:?}", admission.route), "Local([redacted])");
        }
        assert_eq!(
            guard.admit(request("unknown@local.mail.example", None)),
            Err(routing(Rejection::UnknownRecipient))
        );
        for recipient in [MISS, EXTERNAL] {
            assert_eq!(
                guard.admit(request(recipient, None)),
                Err(routing(Rejection::NoConnector))
            );
        }
        assert_eq!(
            guard.admit(request("IMCEAEX-_cn=Old@shared.mail.example", None)),
            Err(Denial::Routing(proxy_rcpt::Error::Lookup(
                LookupError::Ambiguous
            )))
        );
        Ok(())
    }

    #[test]
    fn relay_authority_and_last_hop() -> Result<(), Box<dyn std::error::Error>> {
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])?.cert;
        let leaf = cert.der().as_ref();
        let connectors = [connector(leaf)];
        let routes = router(&connectors).map_err(|_| "invalid router")?;
        let normal = permissions(2).map_err(|_| "invalid permission")?;
        let strict = permissions(1).map_err(|_| "invalid permission")?;
        let local = RcptDomainRelayGuard::new(relay::Policy {
            tenant_id: 7,
            generation: BINDING.generation,
            accepted_domains: &[relay::AcceptedDomain {
                tenant_id: 7,
                name: "shared.mail.example",
                verified: true,
            }],
            partner: None,
            allow_ip_literals: false,
            max_recipients: 2,
            max_hops: 2,
        })
        .map_err(|_| "invalid local permission")?;
        let mut hop = attempt(leaf);
        let mut inbound = request(MISS, Some(&hop));
        inbound.session.source = relay::Source::Inbound;
        assert_eq!(
            guard(&routes, &local).admit(inbound),
            Err(Denial::Authorization(relay::Rejection::RelayDenied))
        );
        assert_eq!(
            guard(&routes, &strict)
                .admit(request(MISS, Some(&hop)))
                .map(|a| a.relay_hops),
            Ok(Some(1))
        );
        hop.headers = &[
            ("Received", "by prior.example"),
            ("X-Setjoin-Relay-Hop", "1"),
        ];
        hop.history = &[PREVIOUS];
        for (recipient, delivery) in [
            (
                MISS,
                Delivery::InternalRelay {
                    connector_id: 29,
                    smart_host: HOST,
                },
            ),
            (
                EXTERNAL,
                Delivery::ExternalRelay {
                    connector_id: 29,
                    mx: HOST,
                },
            ),
        ] {
            assert_eq!(
                guard(&routes, &normal).admit(request(recipient, Some(&hop))),
                Ok(Admission {
                    route: RcptRoute::Relay(delivery),
                    relay_hops: Some(2)
                })
            );
            assert_eq!(
                guard(&routes, &strict).admit(request(recipient, Some(&hop))),
                Err(Denial::Authorization(relay::Rejection::TooManyHops))
            );
        }
        let mut unconfirmed = request(EXTERNAL, Some(&hop));
        unconfirmed.receipt = None;
        assert_eq!(
            guard(&routes, &normal).admit(unconfirmed),
            Err(Denial::UnconfirmedJournal)
        );
        hop.history = &[RelayHop {
            tenant_id: 8,
            ..PREVIOUS
        }];
        assert_eq!(
            guard(&routes, &normal).admit(request(MISS, Some(&hop))),
            Err(Denial::InvalidTrace)
        );
        Ok(())
    }

    #[test]
    fn each_trace_source_can_exhaust_the_sender_limit() -> Result<(), Box<dyn std::error::Error>> {
        let cert = rcgen::generate_simple_self_signed(vec![HOST.to_owned()])?.cert;
        let leaf = cert.der().as_ref();
        let connectors = [connector(leaf)];
        let routes = router(&connectors).map_err(|_| "invalid router")?;
        let strict = permissions(1).map_err(|_| "invalid permission")?;
        let full = permissions(relay_hop_guard::MAX_HOPS).map_err(|_| "invalid permission")?;
        let mut hop = attempt(leaf);
        let check = |hop: &RelayAttempt<'_>, limits: &RcptDomainRelayGuard| {
            guard(&routes, limits)
                .admit(request(MISS, Some(hop)))
                .map(|a| a.relay_hops)
        };
        let exhausted = Err(Denial::Authorization(relay::Rejection::TooManyHops));
        hop.headers = &[("Received", "by prior.example")];
        assert_eq!(check(&hop, &strict), exhausted);
        hop.headers = &[("x-setjoin-relay-hop", "1")];
        assert_eq!(check(&hop, &strict), exhausted);
        hop.headers = &[];
        hop.history = &[PREVIOUS];
        assert_eq!(check(&hop, &strict), exhausted);
        hop.history = &[];
        hop.inbound.max_hops = relay_hop_guard::MAX_HOPS;
        hop.headers = &[("X-Setjoin-Relay-Hop", "127")];
        assert_eq!(check(&hop, &full), Ok(Some(128)));
        hop.headers = &[("X-Setjoin-Relay-Hop", "128")];
        assert_eq!(check(&hop, &full), Err(routing(Rejection::LoopDetected)));
        Ok(())
    }

    #[test]
    fn disabled_transport_and_incomplete_or_looping_traces_block_relay() -> Result<(), Denial> {
        let connectors = [connector(&[])];
        let routes = router(&connectors)?;
        let permissions = permissions(2)?;
        let guard = guard(&routes, &permissions);
        for recipient in [MISS, EXTERNAL] {
            let mut hop = attempt(&[]);
            hop.tls = TlsEvidence::StartTlsUnavailable;
            let check = |hop: &RelayAttempt<'_>| guard.admit(request(recipient, Some(hop)));
            assert_eq!(
                guard.admit(request(recipient, None)),
                Err(routing(Rejection::TlsRequired))
            );
            assert_eq!(check(&hop), Err(routing(Rejection::TlsRequired)));
            hop.connector_id = 0;
            assert_eq!(
                check(&hop),
                Err(Denial::Routing(proxy_rcpt::Error::InvalidBinding))
            );
            hop.connector_id = 29;
            hop.tenant_id = 8;
            assert_eq!(
                check(&hop),
                Err(Denial::Routing(proxy_rcpt::Error::InvalidBinding))
            );
            hop.tenant_id = 7;
            for max in [0, relay_hop_guard::MAX_HOPS + 1, usize::MAX] {
                hop.inbound.max_hops = max;
                assert_eq!(check(&hop), Err(routing(Rejection::InvalidTrace)));
            }
            hop.inbound.max_hops = 2;
            for headers in [
                &[("Received", "by EDGE.Example.")][..],
                &[("Received", "by mx.partner.example")],
                &[("Received", "by a.example"), ("Received", "by b.example")],
                &[("X-Setjoin-Relay-Hop", "2")],
            ] {
                hop.headers = headers;
                assert_eq!(check(&hop), Err(routing(Rejection::LoopDetected)));
            }
            for headers in [
                &[("X-Setjoin-Relay-Hop", "-1")][..],
                &[("X-Setjoin-Relay-Hop", "18446744073709551616")],
                &[("X-Setjoin-Relay-Hop", "1"), ("x-setjoin-relay-hop", "0")],
            ] {
                hop.headers = headers;
                assert_eq!(check(&hop), Err(routing(Rejection::InvalidTrace)));
            }
            hop.headers = &[];
            let domain = if recipient == MISS {
                "SHARED.mail.example."
            } else {
                "EXTERNAL.mail.example."
            };
            let returning = [RelayHop {
                tenant_id: 7,
                connector_id: 29,
                domain,
            }];
            hop.history = &returning;
            assert_eq!(check(&hop), Err(routing(Rejection::LoopDetected)));
            hop.history = &[RelayHop {
                connector_id: 0,
                ..PREVIOUS
            }];
            assert_eq!(check(&hop), Err(routing(Rejection::LoopDetected)));
            hop.history = &[PREVIOUS, PREVIOUS];
            assert_eq!(check(&hop), Err(routing(Rejection::LoopDetected)));
            hop.inbound.max_hops = relay_hop_guard::MAX_HOPS;
            assert_eq!(check(&hop), Err(routing(Rejection::LoopDetected)));
        }
        Ok(())
    }

    #[test]
    fn trusted_network_or_tls_alone_cannot_authorize_a_relay() -> Result<(), Denial> {
        let routes = router(&[])?;
        let permissions = permissions(2)?;
        let guard = guard(&routes, &permissions);
        for id in [None, Some(0), Some(4)] {
            let mut req = request(MISS, None);
            req.session.source = relay::Source::Partner {
                verified_connector_id: id,
            };
            assert_eq!(
                guard.admit(req),
                Err(Denial::Authorization(relay::Rejection::RelayDenied))
            );
        }
        let mut req = request(MISS, None);
        req.session.tls_active = false;
        assert_eq!(
            guard.admit(req),
            Err(Denial::Authorization(relay::Rejection::TlsRequired))
        );
        let mut req = request(EXTERNAL, None);
        req.session.source = relay::Source::Inbound;
        assert_eq!(
            guard.admit(req),
            Err(Denial::Authorization(relay::Rejection::RelayDenied))
        );
        let mut req = request(PRIMARY, None);
        req.accepted = 2;
        assert_eq!(
            guard.admit(req),
            Err(Denial::Authorization(relay::Rejection::TooManyRecipients))
        );
        Ok(())
    }

    #[test]
    fn scopes_must_be_positive_and_current_even_when_both_sides_agree() -> Result<(), Denial> {
        let routes = router(&[])?;
        let permissions = permissions(2)?;
        let mut guard = guard(&routes, &permissions);
        let bound = |binding| Scope { binding, ..SCOPE };
        for scope in [
            Scope {
                owner_id: 0,
                ..SCOPE
            },
            Scope {
                owner_id: -1,
                ..SCOPE
            },
            Scope {
                transport_id: 0,
                ..SCOPE
            },
            Scope {
                transport_id: i64::MIN,
                ..SCOPE
            },
            bound(Binding {
                tenant_id: 0,
                ..BINDING
            }),
            bound(Binding {
                tenant_id: -1,
                ..BINDING
            }),
            bound(Binding {
                listener_id: 0,
                ..BINDING
            }),
            bound(Binding {
                generation: Generation(0),
                ..BINDING
            }),
        ] {
            guard.scope = scope;
            let mut req = request(PRIMARY, None);
            req.live = scope;
            req.session.tenant_id = scope.binding.tenant_id;
            req.session.generation = scope.binding.generation;
            assert_eq!(guard.admit(req), Err(Denial::InvalidScope));
        }
        guard.scope = SCOPE;
        for scope in [
            Scope {
                owner_id: 12,
                ..SCOPE
            },
            Scope {
                transport_id: 14,
                ..SCOPE
            },
            bound(Binding {
                tenant_id: 8,
                ..BINDING
            }),
            bound(Binding {
                listener_id: 10,
                ..BINDING
            }),
            bound(Binding {
                generation: Generation(2),
                ..BINDING
            }),
        ] {
            let mut req = request(PRIMARY, None);
            req.live = scope;
            assert_eq!(guard.admit(req), Err(Denial::InvalidScope));
            let mut req = request(PRIMARY, None);
            req.receipt = Some(JournalReceipt { scope, ..RECEIPT });
            assert_eq!(guard.admit(req), Err(Denial::JournalMismatch));
        }
        let mut req = request(PRIMARY, None);
        req.session.generation = Generation(4);
        assert_eq!(guard.admit(req), Err(Denial::InvalidScope));
        let mut req = request(PRIMARY, None);
        req.session.tenant_id = 8;
        assert_eq!(guard.admit(req), Err(Denial::InvalidScope));
        Ok(())
    }

    #[test]
    fn only_explicit_exemption_or_confirmed_settlement_allows_delivery() -> Result<(), Denial> {
        let routes = router(&[])?;
        let permissions = permissions(2)?;
        let mut guard = guard(&routes, &permissions);
        let check = |guard: &RelayCoexistenceGuard<'_>, receipt| {
            guard
                .admit(Request {
                    receipt,
                    ..request(PRIMARY, None)
                })
                .map(|_| ())
        };
        guard.journal = None;
        assert_eq!(check(&guard, None), Err(Denial::MissingJournalPolicy));
        assert_eq!(
            check(&guard, Some(RECEIPT)),
            Err(Denial::MissingJournalPolicy)
        );
        guard.journal = Some(JournalPolicy::NotRequired);
        assert_eq!(check(&guard, None), Ok(()));
        assert_eq!(check(&guard, Some(RECEIPT)), Err(Denial::JournalMismatch));

        let dead_letter = JournalReceipt {
            settlement: Settlement::DeadLetterWithAlert,
            ..RECEIPT
        };
        for (mode, result) in [
            (JournalFailureMode::DeadLetterWithAlert, Ok(())),
            (
                JournalFailureMode::FailClosedReject,
                Err(Denial::JournalFailed),
            ),
        ] {
            guard.journal = Some(JournalPolicy::Required { copy: COPY, mode });
            assert_eq!(check(&guard, None), Err(Denial::UnconfirmedJournal));
            assert_eq!(check(&guard, Some(RECEIPT)), Ok(()));
            assert_eq!(check(&guard, Some(dead_letter)), result);
            for copy in [
                JournalCopy {
                    rule_id: 18,
                    ..COPY
                },
                JournalCopy {
                    journal_mailbox_id: 20,
                    ..COPY
                },
                JournalCopy {
                    report_sha256: [24; 32],
                    ..COPY
                },
            ] {
                for proof in [RECEIPT, dead_letter] {
                    assert_eq!(
                        check(&guard, Some(JournalReceipt { copy, ..proof })),
                        Err(Denial::JournalMismatch)
                    );
                }
            }
        }
        assert_eq!(
            format!("{dead_letter:?}"),
            "JournalReceipt { settlement: DeadLetterWithAlert, .. }"
        );
        Ok(())
    }

    #[test]
    fn matching_invalid_journal_keys_do_not_authorize_delivery() -> Result<(), Denial> {
        let routes = router(&[])?;
        let permissions = permissions(2)?;
        let mut guard = guard(&routes, &permissions);
        for copy in [
            JournalCopy { rule_id: 0, ..COPY },
            JournalCopy {
                rule_id: -1,
                ..COPY
            },
            JournalCopy {
                journal_mailbox_id: 0,
                ..COPY
            },
            JournalCopy {
                journal_mailbox_id: -1,
                ..COPY
            },
            JournalCopy {
                report_sha256: [0; 32],
                ..COPY
            },
        ] {
            guard.journal = Some(JournalPolicy::Required {
                copy,
                mode: JournalFailureMode::DeadLetterWithAlert,
            });
            let mut req = request(PRIMARY, None);
            req.receipt = Some(JournalReceipt { copy, ..RECEIPT });
            assert_eq!(guard.admit(req), Err(Denial::InvalidJournalCopy));
        }
        Ok(())
    }
}
