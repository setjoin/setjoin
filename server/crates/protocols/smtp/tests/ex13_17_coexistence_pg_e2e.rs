//! #1565. Follow a PostgreSQL accepted-domain switch through SMTP admission.

use rcgen::{date_time_ymd, CertificateParams, KeyPair};
use setjoin_conformance::harness::Db;
use setjoin_contracts::ids::{Generation, MailboxId};
use setjoin_smtp::{
    accepted_domains::{AcceptedDomain, CoexistenceConnector, DomainKind, RelayHop},
    accepted_domains_coexistence_guard::{
        AcceptedDomainsCoexistenceGuard, Denial, Grant, MailboxScope, Request, Trace,
    },
    accepted_domains_router::{
        AcceptedDomainsRouter, Delivery, DomainRule, Mx, Rejection, RelayAttempt,
    },
    outbound::tls_connector_profile::{
        RevocationStatus, TlsConnectorProfile, TlsEvidence, TlsMode, TlsSession,
    },
    proxy_address_lookup::ProxyAddressLookup,
    proxy_rcpt::{self, Binding, ProxyRcptRouter, RcptRoute},
    rcpt_domain_relay_guard as rcpt,
    relay_coexistence_guard::{self as relay, Admission, JournalPolicy, RelayCoexistenceGuard},
    relay_hop_guard,
};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio_postgres::{NoTls, Row, Transaction};
use DomainKind::{Authoritative, ExternalRelay, InternalRelay};

const DOMAIN: &str = "mk.test";
const OLD: &str = "/o=Legacy/cn=Ada West";
const CURRENT: &str = "/o=New/cn=Ada";
const REPLY: &str = "IMCEAEX-_o=Legacy_cn=Ada+20West@MK.TEST";
const MISS: &str = "unlisted@mk.test";
const INBOUND: u64 = 17;
const OUTBOUND: u64 = 23;
const HOST: &str = "mx.partner.example";
const LOCAL: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
// The connector rejects loopback targets, so give its synthetic MX a distinct address.
const REMOTE: IpAddr = IpAddr::V6(Ipv6Addr::from_bits(OUTBOUND as u128));
const MX: Mx<'static> = Mx {
    host: HOST,
    addresses: &[REMOTE],
};

struct Account {
    tenant: i64,
    user: i64,
    mailbox: i64,
    primary: String,
}

async fn seed(tx: &Transaction<'_>) -> Account {
    let mailbox: i64 = tx
        .query_one("SELECT public.mk_account('ex13-coex')", &[])
        .await
        .expect("fixture mailbox")
        .get(0);
    let row = tx
        .query_one(
            "SELECT s.domain_id, s.user_id, m.email,
                    set_config('app.current_tenant_id', s.domain_id::text, true),
                    set_config('app.current_user_id', s.user_id::text, true),
                    set_config('app.current_mailbox_id', s.mailbox_id::text, true)
             FROM public.account_scope($1) s
             JOIN public.mailboxes m ON m.id = s.mailbox_id AND m.user_id = s.user_id
             WHERE m.id = $1 AND m.domain_id = s.domain_id",
            &[&mailbox],
        )
        .await
        .expect("bind the fixture owner");
    let account = Account {
        tenant: row.get(0),
        user: row.get(1),
        mailbox,
        primary: row.get(2),
    };
    assert_ne!(account.user, mailbox);
    tx.execute(
        "WITH rights AS (
             INSERT INTO public.admin_role_groups(name, permissions)
             VALUES ($1, ARRAY['domains.write','users.create']) RETURNING id
         )
         INSERT INTO public.admin_role_assignments(user_id, role_group_id)
         SELECT $2::bigint, id FROM rights",
        &[&format!("coex-{mailbox}"), &account.user],
    )
    .await
    .expect("authorize both policy writers");
    tx.execute(
        "INSERT INTO public.coexistence_connectors(tenant_id, connector_id, destination, enabled)
         VALUES ($1, $2, $3, true)",
        &[&account.tenant, &(OUTBOUND as i64), &DOMAIN],
    )
    .await
    .expect("import the exact destination");
    for (scheme, value, legacy) in [
        ("SMTP", account.primary.as_str(), false),
        ("X500", OLD, true),
        ("X500", CURRENT, true),
    ] {
        tx.query_one(
            "SELECT public.mailbox_proxy_address_set($1, 'upsert', $2, $3, NULL, $4)",
            &[&mailbox, &scheme, &value, &legacy],
        )
        .await
        .expect("publish proxy address");
    }
    account
}

async fn proxies(tx: &Transaction<'_>, account: &Account) -> Vec<Row> {
    tx.query(
        "SELECT scheme, address_value, is_primary, is_legacy_exchange_dn,
                public.mailbox_proxy_address_resolve($1, scheme || ':' || address_value) AS reply
         FROM public.mailbox_proxy_address_list($1)
         WHERE mailbox_id = $1 AND tenant_id = $2 ORDER BY id",
        &[&account.mailbox, &account.tenant],
    )
    .await
    .expect("read both generations after the policy switch")
}

fn directory<'a>(account: &Account, rows: &'a [Row]) -> ProxyAddressLookup<'a> {
    let expected = [
        ("SMTP", account.primary.as_str(), true, false),
        ("X500", OLD, false, false),
        ("X500", CURRENT, false, true),
    ];
    assert_eq!(rows.len(), expected.len());
    for (row, (scheme, value, primary, current)) in rows.iter().zip(expected) {
        assert_eq!(row.get::<_, &str>("scheme"), scheme);
        assert_eq!(row.get::<_, &str>("address_value"), value);
        assert_eq!(row.get::<_, bool>("is_primary"), primary);
        assert_eq!(row.get::<_, bool>("is_legacy_exchange_dn"), current);
        assert_eq!(row.get::<_, &str>("reply"), account.primary.as_str());
    }
    let tenant_id = account.tenant;
    let owner = account.user;
    let primary = rows[1].get::<_, &str>("reply");
    let entries = rows.iter().map(|row| {
        (
            row.get::<_, &str>("scheme"),
            row.get::<_, &str>("address_value"),
        )
    });
    let snapshot = [(tenant_id, owner, Some(primary), entries)];
    // The host owns the codec. This fixed IMCEAEX vector names the historical
    // DN whose resolved primary feeds the SMTP index above.
    ProxyAddressLookup::build(tenant_id, snapshot.into_iter(), || {
        Ok(
            move |tenant, target: &str| {
                Ok((tenant == tenant_id && target == REPLY).then_some(owner))
            },
        )
    })
    .expect("tenant directory")
}

async fn switch(
    tx: &Transaction<'_>,
    tenant: i64,
    previous: i64,
    kind: DomainKind,
) -> (DomainRule<'static>, i64) {
    let (name, hit, miss) = match kind {
        Authoritative => ("Authoritative", "DeliverLocal", "RejectUnknownRecipient"),
        InternalRelay => ("InternalRelay", "DeliverLocal", "InternalRelay"),
        ExternalRelay => ("ExternalRelay", "ExternalRelay", "ExternalRelay"),
    };
    let connector = (kind != Authoritative).then_some(OUTBOUND as i64);
    let row = tx
        .query_one(
            "SELECT tenant_id, domain_name, kind, connector_id, enabled, revision
             FROM public.accepted_domain_apply('MK.TEST', $1, $2, $3, true)",
            &[&previous, &name, &connector],
        )
        .await
        .expect("apply accepted domain");
    assert_eq!(row.get::<_, i64>(0), tenant);
    assert_eq!(row.get::<_, &str>(1), DOMAIN);
    assert_eq!(row.get::<_, &str>(2), name);
    assert_eq!(row.get::<_, Option<i64>>(3), connector);
    let revision = row.get::<_, i64>("revision");
    assert_eq!(revision, previous + 1);
    for (local, expected) in [(true, hit), (false, miss)] {
        let candidate = tx
            .query_one(
                "SELECT route, connector_id, revision
                 FROM public.accepted_domain_route($1, $2, $3)",
                &[&tenant, &DOMAIN, &local],
            )
            .await
            .expect("worker candidate");
        assert_eq!(candidate.get::<_, &str>(0), expected);
        let expected_id = match expected {
            "InternalRelay" | "ExternalRelay" => Some(OUTBOUND as i64),
            _ => None,
        };
        assert_eq!(candidate.get::<_, Option<i64>>(1), expected_id);
        assert_eq!(candidate.get::<_, i64>(2), revision);
    }
    let rule = DomainRule {
        domain: AcceptedDomain {
            tenant_id: tenant,
            pattern: DOMAIN,
            kind,
            connector_id: row
                .get::<_, Option<i64>>(3)
                .map(|id| u64::try_from(id).expect("connector")),
        },
        enabled: row.get(4),
    };
    (rule, revision)
}

async fn exercise(
    case: &str,
    modes: &[DomainKind],
    check: impl Fn(DomainKind, &Account, &AcceptedDomainsCoexistenceGuard<'_>, RelayAttempt<'_>),
) {
    // mk_account uses the same domain for every mailbox. Serialize its policy writers.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case(case) else {
        return;
    };
    let (mut client, connection) = tokio_postgres::connect(db.worker_dsn(), NoTls)
        .await
        .expect("connect routing worker");
    let driver = tokio::spawn(connection);
    let tx = client.transaction().await.expect("fixture transaction");
    let account = seed(&tx).await;
    let tenant_id = account.tenant;
    let mut params = CertificateParams::new(vec![HOST.to_owned()]).expect("MX SAN");
    params.not_before = date_time_ymd(2025, 1, 1);
    params.not_after = date_time_ymd(2027, 1, 1);
    let cert = params
        .self_signed(&KeyPair::generate().expect("ephemeral key"))
        .expect("MX certificate");
    let leaf_der = cert.der().as_ref();
    let connectors = [CoexistenceConnector {
        tenant_id,
        connector_id: OUTBOUND,
        destination: DOMAIN,
        smart_hosts: &[HOST],
        require_tls: true,
        min_tls_version: 0x0304,
        tls_profile: TlsConnectorProfile {
            mode: TlsMode::DomainValidation { reference: HOST },
            certificate_pin: Some(Sha256::digest(leaf_der).into()),
        },
    }];
    let peer = Ipv4Addr::LOCALHOST.to_string();
    let mut revision = 0;
    for &kind in modes {
        let (rule, next) = switch(&tx, tenant_id, revision, kind).await;
        revision = next;
        let rules = [rule];
        let binding = Binding {
            tenant_id,
            listener_id: 1,
            generation: Generation(u64::try_from(revision).expect("policy revision")),
        };
        let rows = proxies(&tx, &account).await;
        let routes = ProxyRcptRouter::new(
            binding,
            AcceptedDomainsRouter::new(&rules, &connectors),
            directory(&account, &rows),
        )
        .expect("bind directory and policy");
        let permissions = rcpt::RcptDomainRelayGuard::new(rcpt::Policy {
            tenant_id,
            generation: binding.generation,
            accepted_domains: &[rcpt::AcceptedDomain {
                tenant_id,
                name: "origin.example",
                verified: true,
            }],
            partner: Some(rcpt::Partner {
                tenant_id,
                connector_id: INBOUND,
                destinations: &[DOMAIN],
            }),
            allow_ip_literals: false,
            max_recipients: 5,
            max_hops: 3,
        })
        .expect("independent receive connector");
        let guard = AcceptedDomainsCoexistenceGuard {
            mailbox: MailboxScope {
                company_id: tenant_id,
                mailbox_id: MailboxId::new(account.mailbox).expect("mailbox"),
            },
            transport: RelayCoexistenceGuard {
                routes: &routes,
                permissions: &permissions,
                scope: relay::Scope {
                    binding,
                    owner_id: account.user,
                    transport_id: 11,
                },
                journal: Some(JournalPolicy::NotRequired),
            },
        };
        let attempt = RelayAttempt {
            tenant_id,
            connector_id: OUTBOUND,
            inbound: relay_hop_guard::Policy {
                local_relay: "edge.example",
                max_hops: 3,
                trusted_relays: &[&peer],
            },
            peer: &peer,
            headers: &[
                ("Received", "by prior.example"),
                ("X-Setjoin-Relay-Hop", "2"),
            ],
            history: &[],
            local_addresses: &[LOCAL],
            mx: &[MX],
            host: HOST,
            address: REMOTE,
            tls: TlsEvidence::Negotiated(TlsSession {
                version: 0x0304,
                ca_verified: true,
                revocation: RevocationStatus::Good,
                leaf_der,
            }),
            now_unix: date_time_ymd(2026, 1, 1).unix_timestamp(),
        };
        check(kind, &account, &guard, attempt);
    }
    tx.rollback()
        .await
        .expect("discard fixture and policy changes");
    drop(client);
    driver.await.expect("worker task").expect("worker shutdown");
}

fn send<'a>(
    guard: &'a AcceptedDomainsCoexistenceGuard<'_>,
    recipient: &str,
    trace: Trace<'_>,
) -> Result<Admission<'a>, Denial> {
    guard.route(request(guard, recipient, trace))
}

fn request<'a>(
    guard: &AcceptedDomainsCoexistenceGuard<'_>,
    recipient: &'a str,
    trace: Trace<'a>,
) -> Request<'a> {
    let transport = guard.transport.scope;
    Request {
        live: Some(Grant {
            transport,
            mailbox: guard.mailbox,
            recipient,
            relay_connector: match trace {
                Trace::Local(_) => None,
                Trace::Relay(_) => Some(OUTBOUND),
            },
        }),
        session: rcpt::Session {
            tenant_id: transport.binding.tenant_id,
            generation: transport.binding.generation,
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

#[tokio::test]
async fn domain_cutover_preserves_x500_history_and_changes_the_original_rcpt_route() {
    exercise(
        "ex13-17-cutover",
        &[Authoritative, InternalRelay, ExternalRelay, Authoritative],
        |kind, account, guard, hop| {
            if kind != ExternalRelay {
                for target in [account.primary.as_str(), REPLY] {
                    assert_eq!(
                        send(guard, target, Trace::Local(&[])),
                        Ok(Admission {
                            route: RcptRoute::Local {
                                owner: account.user,
                                primary: &account.primary,
                            },
                            relay_hops: None,
                        })
                    );
                }
                let delivered = [("Delivered-To", account.primary.as_str())];
                assert_eq!(
                    send(guard, REPLY, Trace::Local(&delivered)),
                    Err(Denial::LoopDetected)
                );
            }
            let relay = |target: &str| send(guard, target, Trace::Relay(&hop));
            match kind {
                Authoritative => assert_eq!(relay(MISS), Err(routing(Rejection::UnknownRecipient))),
                InternalRelay => assert_eq!(
                    relay(MISS),
                    Ok(Admission {
                        route: RcptRoute::Relay(Delivery::InternalRelay {
                            connector_id: OUTBOUND,
                            smart_host: HOST,
                        }),
                        relay_hops: Some(3),
                    })
                ),
                ExternalRelay => {
                    for target in [REPLY, account.primary.as_str(), MISS] {
                        assert_eq!(
                            relay(target),
                            Ok(Admission {
                                route: RcptRoute::Relay(Delivery::ExternalRelay {
                                    connector_id: OUTBOUND,
                                    mx: HOST,
                                }),
                                relay_hops: Some(3),
                            })
                        );
                    }
                }
            }
        },
    )
    .await;
}

#[tokio::test]
async fn revoked_or_mismatched_grants_deny_local_and_relay_retries() {
    exercise(
        "ex13-17-grants",
        &[Authoritative, InternalRelay, ExternalRelay],
        |kind, account, guard, hop| {
            let (recipient, trace) = match kind {
                Authoritative => (REPLY, Trace::Local(&[])),
                InternalRelay => (MISS, Trace::Relay(&hop)),
                ExternalRelay => (REPLY, Trace::Relay(&hop)),
            };
            let original = || request(guard, recipient, trace);
            let grant = original().live.expect("live grant");
            let baseline = guard.route(original()).expect("authorized delivery");
            let retry = |live| guard.route(Request { live, ..original() });
            assert_eq!(retry(None), Err(Denial::InvalidGrant));

            let mut wrong_mailbox = grant;
            wrong_mailbox.mailbox.mailbox_id = MailboxId::new(account.user).expect("distinct ID");
            let mut wrong_company = grant;
            wrong_company.mailbox.company_id += 1;
            let mut stale = grant;
            stale.transport.binding.generation.0 -= 1;
            let rewritten = Grant {
                recipient: &account.primary,
                ..grant
            };
            for (field, mismatched) in [
                ("mailbox", wrong_mailbox),
                ("company", wrong_company),
                ("generation", stale),
                ("recipient", rewritten),
            ] {
                assert_eq!(
                    retry(Some(mismatched)),
                    Err(Denial::InvalidGrant),
                    "{field}"
                );
            }
            if let Trace::Relay(_) = trace {
                for relay_connector in [None, Some(INBOUND)] {
                    let denied = Grant {
                        relay_connector,
                        ..grant
                    };
                    assert_eq!(retry(Some(denied)), Err(Denial::RelayDenied));
                }
            }
            assert_eq!(retry(Some(grant)), Ok(baseline));
        },
    )
    .await;
}

#[tokio::test]
async fn a_valid_relay_candidate_cannot_revisit_a_hop_or_exhaust_the_budget() {
    exercise(
        "ex13-17-loops",
        &[InternalRelay, ExternalRelay],
        |kind, account, guard, hop| {
            let route = |attempt: &RelayAttempt<'_>| send(guard, MISS, Trace::Relay(attempt));
            let baseline = route(&hop).expect("last available hop");
            assert_eq!(baseline.relay_hops, Some(3));
            let history = [RelayHop {
                tenant_id: account.tenant,
                domain: "MK.TEST.",
                connector_id: OUTBOUND,
            }];
            let mut retry = RelayAttempt {
                history: &history,
                ..hop
            };
            let cycle = Err(routing(Rejection::LoopDetected));
            assert_eq!(route(&retry), cycle);
            retry.history = &[];
            retry.headers = &[("Received", "by MX.PARTNER.EXAMPLE")];
            assert_eq!(route(&retry), cycle);
            retry.headers = &[("X-Setjoin-Relay-Hop", "3")];
            assert_eq!(route(&retry), cycle);
            retry.headers = &[("X-Setjoin-Relay-Hop", "1"), ("x-setjoin-relay-hop", "1")];
            assert_eq!(route(&retry), Err(routing(Rejection::InvalidTrace)));
            retry.headers = &[];
            retry.mx = &[];
            if kind == ExternalRelay {
                assert_eq!(route(&retry), Err(routing(Rejection::WrongTarget)));
                retry.mx = &[
                    MX,
                    Mx {
                        host: "backup.example",
                        addresses: &[LOCAL],
                    },
                ];
                assert_eq!(route(&retry), cycle);
            } else {
                assert_eq!(
                    route(&retry).expect("smart host without MX").relay_hops,
                    Some(1)
                );
            }
        },
    )
    .await;
}

#[tokio::test]
async fn relay_retry_requires_the_bound_connector_and_fresh_pinned_tls() {
    exercise(
        "ex13-17-tls",
        &[InternalRelay, ExternalRelay],
        |kind, _, guard, mut hop| {
            let target = if kind == ExternalRelay { REPLY } else { MISS };
            let route = |attempt: &RelayAttempt<'_>| send(guard, target, Trace::Relay(attempt));
            let baseline = route(&hop).expect("pinned connection");
            assert_eq!(
                send(guard, target, Trace::Local(&[])),
                Err(routing(Rejection::TlsRequired))
            );
            let TlsEvidence::Negotiated(session) = hop.tls else {
                panic!("expected TLS");
            };
            hop.connector_id = INBOUND;
            assert_eq!(route(&hop), Err(Denial::RelayDenied));
            hop.connector_id = OUTBOUND;
            hop.host = "other.partner.example";
            assert_eq!(route(&hop), Err(routing(Rejection::WrongTarget)));
            hop.host = HOST;
            let other = CertificateParams::new(vec![HOST.to_owned()])
                .expect("same SAN")
                .self_signed(&KeyPair::generate().expect("replacement key"))
                .expect("different leaf");
            let mut retry = hop;
            for tls in [
                TlsEvidence::StartTlsUnavailable,
                TlsEvidence::HandshakeFailed,
                TlsEvidence::Negotiated(TlsSession {
                    version: 0x0303,
                    ..session
                }),
                TlsEvidence::Negotiated(TlsSession {
                    ca_verified: false,
                    ..session
                }),
                TlsEvidence::Negotiated(TlsSession {
                    revocation: RevocationStatus::Revoked,
                    ..session
                }),
                TlsEvidence::Negotiated(TlsSession {
                    leaf_der: other.der().as_ref(),
                    ..session
                }),
            ] {
                retry.tls = tls;
                assert_eq!(route(&retry), Err(routing(Rejection::TlsRequired)));
            }
            retry.tls = TlsEvidence::Negotiated(session);
            assert_eq!(route(&retry), Ok(baseline));
        },
    )
    .await;
}
