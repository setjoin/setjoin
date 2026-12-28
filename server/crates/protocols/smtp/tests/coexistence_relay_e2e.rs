//! #1565. Recheck the original envelope and the live transport evidence on each send.

use rcgen::{date_time_ymd, CertificateParams, KeyPair};
use setjoin_contracts::ids::{Generation, MailboxId};
use setjoin_smtp::{
    accepted_domains::{AcceptedDomain, CoexistenceConnector, DomainKind},
    accepted_domains_coexistence_guard::{
        AcceptedDomainsCoexistenceGuard, Denial, Grant, MailboxScope, Request, Trace,
    },
    accepted_domains_router::{
        AcceptedDomainsRouter, Delivery, DomainRule, Mx, Rejection, RelayAttempt,
    },
    outbound::tls_connector_profile::{
        Rejection as TlsRejection, RevocationStatus, TlsConnectorProfile, TlsEvidence, TlsMode,
        TlsSession,
    },
    proxy_address_lookup::{LookupError, ProxyAddressLookup},
    proxy_rcpt::{self, Binding, ProxyRcptRouter, RcptRoute},
    rcpt_domain_relay_guard as rcpt,
    relay_coexistence_guard::{self as relay, Admission, JournalPolicy, RelayCoexistenceGuard},
    relay_hop_guard::{self, MAX_HOPS},
};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const TENANT: i64 = 41;
const INBOUND: u64 = 17;
const OUTBOUND: u64 = 23;
const CLAIM: relay::Scope = relay::Scope {
    binding: Binding {
        tenant_id: TENANT,
        listener_id: 3,
        generation: Generation(7),
    },
    owner_id: 61,
    transport_id: 73,
};
const PRIMARY: &str = "alex@local.mail.example";
const ALIAS: &str = "Sales@Shared.Mail.Example";
const MISS: &str = "support@shared.mail.example";
const EXTERNAL: &str = "sales@remote.mail.example";
const HOST: &str = "mx.partner.example";
const MARKER: &str = "X-Setjoin-Relay-Hop";

fn mailbox() -> MailboxScope {
    MailboxScope {
        company_id: 37,
        mailbox_id: MailboxId::new(53).expect("originating mailbox"),
    }
}

fn request<'a>(recipient: &'a str, trace: Trace<'a>) -> Request<'a> {
    Request {
        live: Some(Grant {
            transport: CLAIM,
            mailbox: mailbox(),
            recipient,
            relay_connector: match trace {
                Trace::Local(_) => None,
                Trace::Relay(_) => Some(OUTBOUND),
            },
        }),
        session: rcpt::Session {
            tenant_id: TENANT,
            generation: CLAIM.binding.generation,
            tls_active: true,
            source: rcpt::Source::Partner {
                verified_connector_id: Some(INBOUND),
            },
        },
        recipient,
        accepted: 0,
        trace,
        receipt: None,
    }
}

fn routing(error: Rejection) -> Denial {
    Denial::Transport(relay::Denial::Routing(proxy_rcpt::Error::Routing(error)))
}

fn authorization(error: rcpt::Rejection) -> Denial {
    Denial::Transport(relay::Denial::Authorization(error))
}

fn routes<'a>(connectors: &'a [CoexistenceConnector<'a>]) -> ProxyRcptRouter<'a> {
    const fn rule(pattern: &'static str, kind: DomainKind) -> DomainRule<'static> {
        DomainRule {
            domain: AcceptedDomain {
                tenant_id: TENANT,
                pattern,
                kind,
                connector_id: Some(OUTBOUND),
            },
            enabled: true,
        }
    }
    const RULES: &[DomainRule<'static>] = &[
        rule("local.mail.example", DomainKind::Authoritative),
        rule("shared.mail.example", DomainKind::InternalRelay),
        rule("remote.mail.example", DomainKind::ExternalRelay),
    ];
    let addresses = [("SMTP", PRIMARY), ("smtp", ALIAS), ("smtp", EXTERNAL)];
    let rows = [(TENANT, 89, Some(PRIMARY), addresses.into_iter())];
    let directory = ProxyAddressLookup::build(TENANT, rows.into_iter(), || {
        Ok(|_, _: &str| Err(LookupError::Ambiguous))
    })
    .expect("authorized directory");
    ProxyRcptRouter::new(
        CLAIM.binding,
        AcceptedDomainsRouter::new(RULES, connectors),
        directory,
    )
    .expect("matching directory and listener")
}

fn with_partner(
    check: impl FnOnce(AcceptedDomainsCoexistenceGuard<'_>, RelayAttempt<'_>, TlsConnectorProfile<'_>),
) {
    let mut params = CertificateParams::new(vec![HOST.to_owned()]).expect("partner SAN");
    params.not_before = date_time_ymd(2025, 1, 1);
    params.not_after = date_time_ymd(2026, 1, 1);
    let now_unix = params.not_after.unix_timestamp();
    let cert = params
        .self_signed(&KeyPair::generate().expect("ephemeral signing key"))
        .expect("partner certificate");
    let leaf_der = cert.der().as_ref();
    let tls_profile = TlsConnectorProfile {
        mode: TlsMode::DomainValidation { reference: HOST },
        certificate_pin: Some(Sha256::digest(leaf_der).into()),
    };
    let connectors = [CoexistenceConnector {
        tenant_id: TENANT,
        connector_id: OUTBOUND,
        destination: "*.mail.example",
        smart_hosts: &[HOST],
        require_tls: true,
        min_tls_version: 0x0304,
        tls_profile,
    }];
    let routes = routes(&connectors);
    let permissions = rcpt::RcptDomainRelayGuard::new(rcpt::Policy {
        tenant_id: TENANT,
        generation: CLAIM.binding.generation,
        accepted_domains: &[rcpt::AcceptedDomain {
            tenant_id: TENANT,
            name: "local.mail.example",
            verified: true,
        }],
        partner: Some(rcpt::Partner {
            tenant_id: TENANT,
            connector_id: INBOUND,
            destinations: &["shared.mail.example", "remote.mail.example"],
        }),
        allow_ip_literals: false,
        max_recipients: 3,
        max_hops: 3,
    })
    .expect("partner policy");
    let guard = AcceptedDomainsCoexistenceGuard {
        transport: RelayCoexistenceGuard {
            routes: &routes,
            permissions: &permissions,
            scope: CLAIM,
            journal: Some(JournalPolicy::NotRequired),
        },
        mailbox: mailbox(),
    };

    // Distinct synthetic socket identities. No DNS or connection is involved.
    let peer = Ipv4Addr::LOCALHOST.to_string();
    let address = IpAddr::V6(Ipv6Addr::from_bits(u128::from(OUTBOUND)));
    let hop = RelayAttempt {
        tenant_id: TENANT,
        connector_id: OUTBOUND,
        inbound: relay_hop_guard::Policy {
            local_relay: "edge.mail.example",
            max_hops: 4,
            trusted_relays: &[&peer],
        },
        peer: &peer,
        headers: &[("Received", "by prior.example"), (MARKER, "2")],
        history: &[],
        local_addresses: &[IpAddr::V6(Ipv6Addr::LOCALHOST)],
        mx: &[Mx {
            host: HOST,
            addresses: &[address],
        }],
        host: HOST,
        address,
        tls: TlsEvidence::Negotiated(TlsSession {
            version: 0x0304,
            ca_verified: true,
            revocation: RevocationStatus::Good,
            leaf_der,
        }),
        now_unix,
    };
    check(guard, hop, tls_profile);
}

#[test]
fn mixed_envelope_preserves_each_route_and_counts_repeated_recipients() {
    with_partner(|guard, hop, _| {
        let local = Admission {
            route: RcptRoute::Local {
                owner: 89,
                primary: PRIMARY,
            },
            relay_hops: None,
        };
        let internal = Admission {
            route: RcptRoute::Relay(Delivery::InternalRelay {
                connector_id: OUTBOUND,
                smart_host: HOST,
            }),
            relay_hops: Some(3),
        };
        let external = Admission {
            route: RcptRoute::Relay(Delivery::ExternalRelay {
                connector_id: OUTBOUND,
                mx: HOST,
            }),
            relay_hops: Some(3),
        };
        // The external address is in the directory too. It must still go to MX.
        for (accepted, (recipient, trace, expected)) in [
            (ALIAS, Trace::Local(&[]), local),
            (MISS, Trace::Relay(&hop), internal),
            (EXTERNAL, Trace::Relay(&hop), external),
        ]
        .into_iter()
        .enumerate()
        {
            let send = || {
                guard.route(Request {
                    accepted,
                    ..request(recipient, trace)
                })
            };
            let first = send();
            assert_eq!(send(), first);
            assert_eq!(first, Ok(expected));
        }
        for accepted in [3, usize::MAX] {
            let retry = Request {
                accepted,
                ..request(EXTERNAL, Trace::Relay(&hop))
            };
            assert_eq!(
                guard.route(retry),
                Err(authorization(rcpt::Rejection::TooManyRecipients))
            );
        }
    });
}

#[test]
fn only_a_complete_valid_directory_miss_can_use_the_smart_host() {
    with_partner(|guard, hop, _| {
        let send = |recipient: &str| guard.route(request(recipient, Trace::Relay(&hop)));
        let local_part = "a".repeat(64);
        let valid = format!("{local_part}@shared.mail.example");
        let too_long = format!("{local_part}b@shared.mail.example");
        let admitted = send(&valid).expect("maximum local part");
        assert_eq!(
            admitted.route,
            RcptRoute::Relay(Delivery::InternalRelay {
                connector_id: OUTBOUND,
                smart_host: HOST,
            })
        );
        assert_eq!(
            send(&too_long),
            Err(authorization(rcpt::Rejection::InvalidRecipient))
        );
        assert_eq!(
            send("IMCEAEX-_cn=Old@shared.mail.example"),
            Err(Denial::Transport(relay::Denial::Routing(
                proxy_rcpt::Error::Lookup(LookupError::Ambiguous)
            )))
        );
        assert_eq!(
            send("missing@local.mail.example"),
            Err(routing(Rejection::UnknownRecipient))
        );
        assert_eq!(send(&valid), Ok(admitted));
    });
}

#[test]
fn replay_requires_the_original_mailbox_claim_recipient_and_live_session() {
    with_partner(|guard, mut hop, _| {
        let send = || request(ALIAS, Trace::Local(&[]));
        let baseline = guard.route(send());
        assert!(baseline.is_ok());
        let reject_change = |change: fn(&mut Grant<'_>)| {
            let mut retry = send();
            change(retry.live.as_mut().expect("live grant"));
            assert_eq!(guard.route(retry), Err(Denial::InvalidGrant));
        };
        reject_change(|g| g.recipient = "sales@shared.mail.example");
        reject_change(|g| g.recipient = PRIMARY);
        reject_change(|g| g.mailbox.company_id += 1);
        reject_change(|g| g.mailbox.mailbox_id = MailboxId::new(89).expect("other mailbox"));
        reject_change(|g| g.transport.owner_id += 1);
        reject_change(|g| g.transport.transport_id += 1);
        reject_change(|g| g.transport.binding.tenant_id += 1);
        reject_change(|g| g.transport.binding.listener_id += 1);
        reject_change(|g| g.transport.binding.generation = Generation(8));

        let mut foreign = send();
        foreign.session.tenant_id += 1;
        assert_eq!(
            guard.route(foreign),
            Err(Denial::Transport(relay::Denial::InvalidScope))
        );
        hop.tenant_id += 1;
        assert_eq!(
            guard.route(request(MISS, Trace::Relay(&hop))),
            Err(Denial::RelayDenied)
        );
        assert_eq!(guard.route(send()), baseline);
    });
}

#[test]
fn expired_or_revoked_socket_cannot_release_a_retry_even_with_a_valid_pin() {
    with_partner(|mut guard, mut hop, profile| {
        let TlsEvidence::Negotiated(session) = hop.tls else {
            panic!("expected negotiated partner TLS");
        };
        let expires = hop.now_unix;
        assert!(guard.route(request(EXTERNAL, Trace::Relay(&hop))).is_ok());

        // The fine-grained TLS reason is intentionally collapsed at the routing boundary.
        guard.transport.journal = None;
        let send = |hop: &RelayAttempt<'_>| guard.route(request(EXTERNAL, Trace::Relay(hop)));
        assert_eq!(
            send(&hop),
            Err(Denial::Transport(relay::Denial::MissingJournalPolicy))
        );
        for (now, revocation, reason) in [
            (expires, RevocationStatus::Revoked, TlsRejection::Revoked),
            (
                expires,
                RevocationStatus::Unknown,
                TlsRejection::RevocationUnknown,
            ),
            (expires + 1, RevocationStatus::Good, TlsRejection::Expired),
            (
                expires + 1,
                RevocationStatus::Revoked,
                TlsRejection::Expired,
            ),
        ] {
            hop.now_unix = now;
            hop.tls = TlsEvidence::Negotiated(TlsSession {
                revocation,
                ..session
            });
            assert_eq!(profile.evaluate(hop.tls, now), Err(reason));
            assert_eq!(send(&hop), Err(routing(Rejection::TlsRequired)));
        }
        // A withdrawn transport grant wins even over stale socket and journal evidence.
        let mut revoked = request(EXTERNAL, Trace::Relay(&hop));
        revoked.live = None;
        revoked.accepted = usize::MAX;
        assert_eq!(guard.route(revoked), Err(Denial::InvalidGrant));
    });
}

#[test]
fn journal_retry_requires_the_complete_report_and_scope_before_release() {
    with_partner(|mut guard, hop, _| {
        let copy = relay::JournalCopy {
            rule_id: 5,
            journal_mailbox_id: 31,
            report_sha256: Sha256::digest(b"wrapped journal report").into(),
        };
        guard.transport.journal = Some(JournalPolicy::Required {
            copy,
            mode: relay::JournalFailureMode::FailClosedReject,
        });
        let deliver = |receipt| {
            guard.route(Request {
                receipt,
                ..request(MISS, Trace::Relay(&hop))
            })
        };
        assert_eq!(
            deliver(None),
            Err(Denial::Transport(relay::Denial::UnconfirmedJournal))
        );
        let receipt = relay::JournalReceipt {
            scope: CLAIM,
            copy,
            settlement: relay::Settlement::Delivered,
        };
        let confirmed = deliver(Some(receipt));
        assert!(confirmed.is_ok());
        let mut changed = receipt;
        changed.copy.report_sha256[31] ^= 1;
        let mut stale = receipt;
        stale.scope.transport_id += 1;
        for mismatch in [changed, stale] {
            assert_eq!(
                deliver(Some(mismatch)),
                Err(Denial::Transport(relay::Denial::JournalMismatch))
            );
        }
        assert_eq!(deliver(Some(receipt)), confirmed);
    });
}

#[test]
fn relay_rechecks_connector_authority_and_the_last_backup_mx() {
    with_partner(|guard, hop, _| {
        let send = |hop: &RelayAttempt<'_>| guard.route(request(EXTERNAL, Trace::Relay(hop)));
        let baseline = send(&hop);
        assert!(baseline.is_ok());
        for relay_connector in [None, Some(INBOUND)] {
            let mut retry = request(EXTERNAL, Trace::Relay(&hop));
            retry.live.as_mut().expect("live grant").relay_connector = relay_connector;
            assert_eq!(guard.route(retry), Err(Denial::RelayDenied));
        }
        let mut inbound = request(EXTERNAL, Trace::Relay(&hop));
        inbound.session.source = rcpt::Source::Inbound;
        assert_eq!(
            guard.route(inbound),
            Err(authorization(rcpt::Rejection::RelayDenied))
        );

        let backup = Mx {
            host: "backup.partner.example",
            addresses: hop.local_addresses,
        };
        let mx = [hop.mx[0], backup];
        let mut retry = RelayAttempt { mx: &mx, ..hop };
        assert_eq!(send(&retry), Err(routing(Rejection::LoopDetected)));
        retry.mx = &mx[..1];
        assert_eq!(send(&retry), baseline);
    });
}

#[test]
fn relay_reserves_the_final_hop_and_rejects_an_unrepresentable_marker() {
    with_partner(|guard, hop, _| {
        let send = |hop: &RelayAttempt<'_>| guard.route(request(MISS, Trace::Relay(hop)));
        let admitted = send(&hop).expect("last permitted hop");
        assert_eq!(admitted.relay_hops, Some(3));
        let overflow = format!("{}0", usize::MAX);
        let largest = usize::MAX.to_string();
        let cases = [
            ([(MARKER, "3")], authorization(rcpt::Rejection::TooManyHops)),
            ([(MARKER, "4")], routing(Rejection::LoopDetected)),
            (
                [(MARKER, largest.as_str())],
                routing(Rejection::LoopDetected),
            ),
            (
                [(MARKER, overflow.as_str())],
                routing(Rejection::InvalidTrace),
            ),
        ];
        let mut retry = hop;
        for (headers, denial) in &cases {
            retry.headers = headers;
            assert_eq!(send(&retry), Err(*denial));
        }
    });
}

#[test]
fn local_alias_checks_the_entire_trace_before_and_after_rewriting() {
    with_partner(|guard, _, _| {
        let deliver = |headers: &[(&str, &str)]| guard.route(request(ALIAS, Trace::Local(headers)));
        let mut headers = vec![("Received", "by prior.example"); MAX_HOPS - 1];
        let last = (MAX_HOPS - 1).to_string();
        let full = MAX_HOPS.to_string();
        headers.push((MARKER, &last));
        let baseline = deliver(&headers);
        assert!(baseline.is_ok());
        for (field, denial) in [
            (("Received", "by first.example"), Denial::LoopDetected),
            (("x-setjoin-relay-hop", "1"), Denial::InvalidTrace),
            (("X-Loop", ALIAS), Denial::LoopDetected),
            (
                ("Delivered-To", " <ALEX@LOCAL.MAIL.EXAMPLE> "),
                Denial::LoopDetected,
            ),
            (("X-Loop", "bad\r\nvalue"), Denial::InvalidTrace),
        ] {
            headers.push(field);
            assert_eq!(deliver(&headers), Err(denial));
            assert_eq!(headers.pop(), Some(field));
        }
        assert_eq!(deliver(&headers), baseline);
        assert_eq!(deliver(&[(MARKER, &full)]), Err(Denial::LoopDetected));
    });
}
