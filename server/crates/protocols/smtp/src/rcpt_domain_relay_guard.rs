//! RCPT routing for one tenant. Build from a complete trusted policy snapshot.
//! Recheck session evidence for every bare envelope recipient. Neither MAIL
//! FROM (including the null sender), EHLO nor a local-looking sender grants relay.
//! Local admission still requires tenant-scoped mailbox resolution.
//!
//! At RCPT use the current envelope length and any known prior hops. Before
//! delivery call [Admission::delivery_address] with the complete incoming
//! Received count from DATA/BDAT. Keep trace loop and transport policy checks in
//! [crate::relay_hop_guard] and [crate::exchange_transport_policy].
#![forbid(unsafe_code)]

use crate::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use crate::rcpt_limit_window_guard::MAX_RECIPIENTS;
use crate::relay_hop_guard::MAX_HOPS;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use std::{collections::HashMap, net::IpAddr};

/// Combined local and partner entries in this tenant's snapshot.
pub const MAX_DOMAINS: usize = 256;

#[derive(Clone, Copy)]
pub struct AcceptedDomain<'a> {
    pub tenant_id: i64,
    pub name: &'a str,
    pub verified: bool,
}

/// One enabled receive connector and its exact external relay destinations.
#[derive(Clone, Copy)]
pub struct Partner<'a> {
    pub tenant_id: i64,
    pub connector_id: u64,
    pub destinations: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub generation: Generation,
    pub accepted_domains: &'a [AcceptedDomain<'a>],
    pub partner: Option<Partner<'a>>,
    /// Only explicitly listed SMTP literals can ever match.
    pub allow_ip_literals: bool,
    pub max_recipients: usize,
    /// Includes the hop we are about to add.
    pub max_hops: usize,
}

pub enum Source<'a> {
    Inbound,
    /// Supply the live principals used to authorize MAIL FROM.
    Submission {
        user: &'a UserPrincipal,
        mailbox: &'a MailboxPrincipal,
    },
    /// Verified peer binding on this TLS session. A selected connector,
    /// advertised STARTTLS or peer-supplied identity is insufficient.
    Partner {
        verified_connector_id: Option<u64>,
    },
}

/// Trusted listener and routing evidence, independent of the SMTP arguments.
pub struct Session<'a> {
    pub tenant_id: i64,
    pub generation: Generation,
    pub tls_active: bool,
    pub source: Source<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidScope,
    InvalidPolicy,
    TlsRequired,
    RelayDenied,
    InvalidRecipient,
    TooManyRecipients,
    TooManyHops,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Local,
    Outbound,
    Partner,
}

/// Only the route and rejection codes are safe for diagnostics.
#[must_use]
pub struct Admission {
    route: Route,
    address: String,
    max_hops: usize,
}

impl Admission {
    pub fn route(&self) -> Route {
        self.route
    }

    /// Check the full trace and actual next-hop transport on each attempt.
    /// Incoming TLS cannot authorize a plaintext partner handoff. Keep the
    /// returned mailbox out of logs and replies.
    pub fn delivery_address(
        &self,
        received_hops: usize,
        next_hop_tls: bool,
    ) -> Result<&str, Rejection> {
        check_hops(received_hops, self.max_hops)?;
        if self.route == Route::Partner && !next_hop_tls {
            return Err(Rejection::TlsRequired);
        }
        Ok(&self.address)
    }
}

#[derive(Eq, PartialEq, Hash)]
enum Host {
    Dns(String),
    Literal(IpAddr),
}

enum Access {
    LocalOnly,
    Submit,
    Partner,
}

pub struct RcptDomainRelayGuard {
    tenant_id: i64,
    generation: Generation,
    routes: HashMap<Host, Route>,
    partner_id: Option<u64>,
    allow_ip_literals: bool,
    max_recipients: usize,
    max_hops: usize,
}

impl RcptDomainRelayGuard {
    pub fn new(policy: Policy<'_>) -> Result<Self, Rejection> {
        if policy.tenant_id <= 0 || policy.generation == Generation(0) {
            return Err(Rejection::InvalidScope);
        }
        let local = policy.accepted_domains;
        let destinations: &[&str] = policy.partner.map_or(&[], |p| p.destinations);
        let count = local
            .len()
            .checked_add(destinations.len())
            .filter(|&n| n <= MAX_DOMAINS)
            .ok_or(Rejection::InvalidPolicy)?;
        if local.is_empty()
            || !(1..=MAX_RECIPIENTS).contains(&policy.max_recipients)
            || !(1..=MAX_HOPS).contains(&policy.max_hops)
            || policy.partner.is_some_and(|p| {
                p.tenant_id != policy.tenant_id || p.connector_id == 0 || destinations.is_empty()
            })
            || local
                .iter()
                .any(|d| !d.verified || d.tenant_id != policy.tenant_id)
        {
            return Err(Rejection::InvalidPolicy);
        }

        let mut routes = HashMap::new();
        routes.try_reserve(count).map_err(|_| Rejection::Capacity)?;
        let entries = local
            .iter()
            .map(|d| (d.name, Route::Local))
            .chain(destinations.iter().map(|&name| (name, Route::Partner)));
        for (name, route) in entries {
            let key = host(name, policy.allow_ip_literals)?.ok_or(Rejection::InvalidPolicy)?;
            // A duplicate or conflicting destination invalidates the full snapshot.
            if routes.insert(key, route).is_some() {
                return Err(Rejection::InvalidPolicy);
            }
        }
        Ok(Self {
            tenant_id: policy.tenant_id,
            generation: policy.generation,
            routes,
            partner_id: policy.partner.map(|p| p.connector_id),
            allow_ip_literals: policy.allow_ip_literals,
            max_recipients: policy.max_recipients,
            max_hops: policy.max_hops,
        })
    }

    /// Count every previously accepted RCPT, including repeated addresses.
    /// Append only after admission and any required directory checks succeed.
    pub fn admit(
        &self,
        session: Session<'_>,
        accepted: usize,
        prior_hops: usize,
        address: &str,
    ) -> Result<Admission, Rejection> {
        if session.tenant_id != self.tenant_id || session.generation != self.generation {
            return Err(Rejection::InvalidScope);
        }
        if accepted >= self.max_recipients {
            return Err(Rejection::TooManyRecipients);
        }
        check_hops(prior_hops, self.max_hops)?;
        let source = match session.source {
            Source::Inbound => Access::LocalOnly,
            _ if !session.tls_active => return Err(Rejection::TlsRequired),
            Source::Submission { user, mailbox } => {
                self.require_direct_user(user, mailbox)?;
                Access::Submit
            }
            Source::Partner {
                verified_connector_id,
            } => {
                if verified_connector_id.is_none() || verified_connector_id != self.partner_id {
                    return Err(Rejection::RelayDenied);
                }
                Access::Partner
            }
        };
        self.route(source, address)
    }

    fn check_submission(&self, tls_active: bool, actor: SubmissionActor) -> Result<(), Rejection> {
        if !tls_active {
            return Err(Rejection::TlsRequired);
        }
        if actor.domain_id != Some(self.tenant_id)
            || actor.user_generation != self.generation
            || actor.user_guest
            || actor.user_impersonated
            || actor.user_agent
            || actor.mailbox_actor != actor.user_actor
            || actor.mailbox_generation != self.generation
            || actor.mailbox_impersonated
            || actor.mailbox_agent
            || !actor.mailbox_can_submit
        {
            return Err(Rejection::RelayDenied);
        }
        Ok(())
    }

    fn require_direct_user(
        &self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
    ) -> Result<(), Rejection> {
        self.check_submission(
            true,
            SubmissionActor {
                domain_id: user.domain_id(),
                user_actor: user.user().get(),
                user_generation: user.generation(),
                user_guest: user.is_guest(),
                user_impersonated: user.impersonator().is_some(),
                user_agent: user.agent_grant_id().is_some(),
                mailbox_actor: mailbox.actor().get(),
                mailbox_generation: mailbox.generation(),
                mailbox_impersonated: mailbox.impersonator().is_some(),
                mailbox_agent: mailbox.agent_grant_id().is_some(),
                mailbox_can_submit: mailbox.require_submit().is_ok(),
            },
        )
    }

    fn route(&self, source: Access, address: &str) -> Result<Admission, Rejection> {
        if address.len() > MAX_MAILBOX_BYTES {
            return Err(Rejection::InvalidRecipient);
        }
        let (local, domain) = address.split_once('@').ok_or(Rejection::InvalidRecipient)?;
        // ASCII dot-atoms only. Exclude legacy percent routes and bang paths.
        if local.len() > 64
            || !local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"#$&'*+-/=?^_`{|}~".contains(&b))
            })
        {
            return Err(Rejection::InvalidRecipient);
        }
        let key = host(domain, self.allow_ip_literals)?.ok_or(Rejection::InvalidRecipient)?;
        let route = match (self.routes.get(&key), source) {
            (Some(Route::Local), _) => Route::Local,
            (Some(Route::Partner), Access::Partner | Access::Submit) => Route::Partner,
            (None, Access::Submit) if matches!(key, Host::Dns(_)) => Route::Outbound,
            _ => return Err(Rejection::RelayDenied),
        };
        Ok(Admission {
            route,
            address: lowercase(address)?,
            max_hops: self.max_hops,
        })
    }
}

fn check_hops(prior_hops: usize, max_hops: usize) -> Result<(), Rejection> {
    prior_hops
        .checked_add(1)
        .filter(|&total| total <= max_hops)
        .map(|_| ())
        .ok_or(Rejection::TooManyHops)
}

fn lowercase(value: &str) -> Result<String, Rejection> {
    let mut result = String::new();
    result
        .try_reserve_exact(value.len())
        .map_err(|_| Rejection::Capacity)?;
    result.push_str(value);
    result.make_ascii_lowercase();
    Ok(result)
}

fn host(name: &str, allow_literals: bool) -> Result<Option<Host>, Rejection> {
    if name.len() > 253 {
        return Ok(None);
    }
    if let Some(inner) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if !allow_literals {
            return Ok(None);
        }
        let ip = match inner.split_once(':') {
            Some((tag, value)) if tag.eq_ignore_ascii_case("IPv6") => {
                value.parse().ok().map(IpAddr::V6)
            }
            Some(_) => None,
            None => inner.parse().ok().map(IpAddr::V4),
        };
        return Ok(ip
            .filter(|ip| {
                ip.to_canonical() == *ip
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            })
            .map(Host::Literal));
    }
    if !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Ok(None);
    }
    // reqwest re-exports url::Url. HTTPS uses the same special-host parser
    // as url::Host::parse. Reject numeric hosts and changes beyond ASCII case.
    let mut input = String::new();
    input
        .try_reserve_exact("https://".len() + 253)
        .map_err(|_| Rejection::Capacity)?;
    input.push_str("https://");
    input.push_str(name);
    let Ok(url) = reqwest::Url::parse(&input) else {
        return Ok(None);
    };
    if !url
        .domain()
        .is_some_and(|domain| domain.eq_ignore_ascii_case(name))
    {
        return Ok(None);
    }
    lowercase(name).map(Host::Dns).map(Some)
}

#[derive(Clone, Copy)]
struct SubmissionActor {
    domain_id: Option<i64>,
    user_actor: i64,
    user_generation: Generation,
    user_guest: bool,
    user_impersonated: bool,
    user_agent: bool,
    mailbox_actor: i64,
    mailbox_generation: Generation,
    mailbox_impersonated: bool,
    mailbox_agent: bool,
    mailbox_can_submit: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use Rejection::*;

    const LOCAL: AcceptedDomain<'static> = AcceptedDomain {
        tenant_id: 7,
        name: "Local.TEST",
        verified: true,
    };
    const PARTNER: Partner<'static> = Partner {
        tenant_id: 7,
        connector_id: 3,
        destinations: &["peer.test"],
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        generation: Generation(2),
        accepted_domains: &[LOCAL],
        partner: Some(PARTNER),
        allow_ip_literals: false,
        max_recipients: 2,
        max_hops: 3,
    };
    const INBOUND: Session<'static> = Session {
        tenant_id: 7,
        generation: Generation(2),
        tls_active: false,
        source: Source::Inbound,
    };

    fn partner(id: Option<u64>, tls_active: bool) -> Session<'static> {
        Session {
            source: Source::Partner {
                verified_connector_id: id,
            },
            tls_active,
            ..INBOUND
        }
    }

    fn decision(result: Result<Admission, Rejection>) -> Result<Route, Rejection> {
        result.map(|a| a.route())
    }

    #[test]
    fn anonymous_never_relays_even_over_tls() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(POLICY)?;
        let local = guard.admit(INBOUND, 0, 0, "Alice.A+Tag@LOCAL.test")?;
        assert_eq!(local.route(), Route::Local);
        assert_eq!(local.delivery_address(0, false)?, "alice.a+tag@local.test");
        for tls_active in [false, true] {
            for address in [
                "a@remote.test",
                "a@peer.test",
                "a@sub.local.test",
                "a@local.test.other",
            ] {
                let session = Session {
                    tls_active,
                    ..INBOUND
                };
                assert_eq!(
                    decision(guard.admit(session, 1, 0, address)),
                    Err(RelayDenied)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn partner_requires_live_tls_verified_peer_and_exact_destination() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(POLICY)?;
        let check = |id, tls, address| decision(guard.admit(partner(id, tls), 0, 0, address));
        for address in ["a@peer.test", "a@local.test"] {
            assert_eq!(check(Some(3), false, address), Err(TlsRequired));
            for id in [None, Some(0), Some(4)] {
                assert_eq!(check(id, true, address), Err(RelayDenied));
            }
        }
        assert_eq!(check(Some(3), true, "a@PEER.test"), Ok(Route::Partner));
        assert_eq!(check(Some(3), true, "a@local.test"), Ok(Route::Local));
        for address in ["a@other.test", "a@sub.peer.test"] {
            assert_eq!(check(Some(3), true, address), Err(RelayDenied));
        }
        let disabled = RcptDomainRelayGuard::new(Policy {
            partner: None,
            ..POLICY
        })?;
        for id in [None, Some(3)] {
            assert_eq!(
                decision(disabled.admit(partner(id, true), 0, 0, "a@peer.test")),
                Err(RelayDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn final_trace_and_outgoing_tls_are_independent_of_incoming_session() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(POLICY)?;
        let rcpt = guard.admit(partner(Some(3), true), 0, 0, "a@peer.test")?;
        assert_eq!(rcpt.delivery_address(2, true)?, "a@peer.test");
        assert_eq!(rcpt.delivery_address(2, false), Err(TlsRequired));
        assert_eq!(rcpt.delivery_address(3, true), Err(TooManyHops));
        assert_eq!(rcpt.delivery_address(usize::MAX, true), Err(TooManyHops));
        Ok(())
    }

    #[test]
    fn authorized_submission_preserves_local_and_partner_routes() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(POLICY)?;
        for (address, route) in [
            ("a@local.test", Route::Local),
            ("a@peer.test", Route::Partner),
            ("a@remote.test", Route::Outbound),
        ] {
            assert_eq!(decision(guard.route(Access::Submit, address)), Ok(route));
        }
        Ok(())
    }

    #[test]
    fn submission_actor_enforces_tls_and_all_ten_principal_checks() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(POLICY)?;
        let valid = SubmissionActor {
            domain_id: Some(POLICY.tenant_id),
            user_actor: 11,
            user_generation: POLICY.generation,
            user_guest: false,
            user_impersonated: false,
            user_agent: false,
            mailbox_actor: 11,
            mailbox_generation: POLICY.generation,
            mailbox_impersonated: false,
            mailbox_agent: false,
            mailbox_can_submit: true,
        };
        assert_eq!(guard.check_submission(false, valid), Err(TlsRequired));
        assert_eq!(guard.check_submission(true, valid), Ok(()));
        for denied in [
            SubmissionActor {
                domain_id: None,
                ..valid
            },
            SubmissionActor {
                domain_id: Some(POLICY.tenant_id + 1),
                ..valid
            },
            SubmissionActor {
                user_generation: Generation(POLICY.generation.0 + 1),
                ..valid
            },
            SubmissionActor {
                user_guest: true,
                ..valid
            },
            SubmissionActor {
                user_impersonated: true,
                ..valid
            },
            SubmissionActor {
                user_agent: true,
                ..valid
            },
            SubmissionActor {
                mailbox_actor: 12,
                ..valid
            },
            SubmissionActor {
                mailbox_generation: Generation(POLICY.generation.0 + 1),
                ..valid
            },
            SubmissionActor {
                mailbox_impersonated: true,
                ..valid
            },
            SubmissionActor {
                mailbox_agent: true,
                ..valid
            },
            SubmissionActor {
                mailbox_can_submit: false,
                ..valid
            },
        ] {
            assert_eq!(guard.check_submission(true, denied), Err(RelayDenied));
        }
        Ok(())
    }

    #[test]
    fn scope_and_generation_precede_recipient_processing() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(POLICY)?;
        for policy in [
            Policy {
                tenant_id: 0,
                ..POLICY
            },
            Policy {
                generation: Generation(0),
                ..POLICY
            },
        ] {
            assert!(matches!(
                RcptDomainRelayGuard::new(policy),
                Err(InvalidScope)
            ));
        }
        for session in [
            Session {
                tenant_id: 8,
                ..INBOUND
            },
            Session {
                generation: Generation(0),
                ..INBOUND
            },
            Session {
                generation: Generation(1),
                ..partner(Some(3), true)
            },
        ] {
            assert_eq!(decision(guard.admit(session, 0, 0, "")), Err(InvalidScope));
        }
        Ok(())
    }

    #[test]
    fn malformed_or_foreign_tail_invalidates_whole_snapshot() {
        for bad in [
            AcceptedDomain {
                tenant_id: 8,
                ..LOCAL
            },
            AcceptedDomain {
                verified: false,
                ..LOCAL
            },
            AcceptedDomain {
                name: "LOCAL.test",
                ..LOCAL
            },
            AcceptedDomain {
                name: "peer.test",
                ..LOCAL
            },
            AcceptedDomain {
                name: "*.test",
                ..LOCAL
            },
            AcceptedDomain {
                name: "[192.0.2.1]",
                ..LOCAL
            },
        ] {
            let policy = Policy {
                accepted_domains: &[LOCAL, bad],
                ..POLICY
            };
            assert!(matches!(
                RcptDomainRelayGuard::new(policy),
                Err(InvalidPolicy)
            ));
        }
        for bad in [
            Partner {
                tenant_id: 8,
                ..PARTNER
            },
            Partner {
                connector_id: 0,
                ..PARTNER
            },
            Partner {
                destinations: &[],
                ..PARTNER
            },
            Partner {
                destinations: &["peer.test", "a@b.test"],
                ..PARTNER
            },
        ] {
            let policy = Policy {
                partner: Some(bad),
                ..POLICY
            };
            assert!(matches!(
                RcptDomainRelayGuard::new(policy),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn exact_limits_include_candidate_and_next_hop() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(POLICY)?;
        let check = |n, hops| decision(guard.admit(INBOUND, n, hops, "a@local.test"));
        assert_eq!(check(1, 2), Ok(Route::Local));
        for n in [2, usize::MAX] {
            assert_eq!(check(n, 0), Err(TooManyRecipients));
        }
        for hops in [3, usize::MAX] {
            assert_eq!(check(0, hops), Err(TooManyHops));
        }
        let max = Policy {
            max_recipients: MAX_RECIPIENTS,
            max_hops: MAX_HOPS,
            ..POLICY
        };
        assert!(RcptDomainRelayGuard::new(max).is_ok());
        for invalid in [
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
            Policy {
                max_hops: 0,
                ..POLICY
            },
            Policy {
                max_hops: MAX_HOPS + 1,
                ..POLICY
            },
            Policy {
                accepted_domains: &[],
                ..POLICY
            },
            Policy {
                accepted_domains: &[LOCAL; MAX_DOMAINS],
                ..POLICY
            },
        ] {
            assert!(matches!(
                RcptDomainRelayGuard::new(invalid),
                Err(InvalidPolicy)
            ));
        }
        Ok(())
    }

    #[test]
    fn reject_ambiguous_paths_even_for_submission() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(POLICY)?;
        for address in [
            "",
            "<>",
            "<a@local.test>",
            "@a,@b:c@local.test",
            "@a:c@local.test",
            "a%remote.test@local.test",
            "a!b@local.test",
            "a@b@local.test",
            "a..b@local.test",
            "a@local.test\r\n",
            "a\t@local.test",
            "a@local.test.",
            "a@local..test",
            "a@local.test:25",
            "a@local.test/path",
            "a@%6cocal.test",
            "a@-local.test",
            "a@xn--.test",
            "a@192.0.2.1",
            "a@0x7f.1",
            "a@[192.0.2.1]",
            "a@[IPv6:2001:db8::1]",
            &format!("{}@local.test", "a".repeat(65)),
            &format!("a@{}.test", "b".repeat(64)),
            &format!("a@{}end.test", "abc.".repeat(62)),
        ] {
            assert_eq!(
                decision(guard.route(Access::Submit, address)),
                Err(InvalidRecipient)
            );
        }
        for c in [
            '\u{85}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            for address in [format!("a{c}@local.test"), format!("a@loc{c}al.test")] {
                assert_eq!(
                    decision(guard.admit(INBOUND, 0, 0, &address)),
                    Err(InvalidRecipient)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn literal_requires_both_opt_in_and_exact_grant() -> Result<(), Rejection> {
        let guard = RcptDomainRelayGuard::new(Policy {
            allow_ip_literals: true,
            accepted_domains: &[AcceptedDomain {
                name: "[192.0.2.1]",
                ..LOCAL
            }],
            partner: Some(Partner {
                destinations: &["[IPv6:2001:db8::1]"],
                ..PARTNER
            }),
            ..POLICY
        })?;
        assert_eq!(
            decision(guard.admit(INBOUND, 0, 0, "a@[192.0.2.1]")),
            Ok(Route::Local)
        );
        let peer = "a@[ipv6:2001:db8::1]";
        assert_eq!(decision(guard.admit(INBOUND, 0, 0, peer)), Err(RelayDenied));
        assert_eq!(
            decision(guard.admit(partner(Some(3), true), 0, 0, peer)),
            Ok(Route::Partner)
        );
        assert_eq!(
            decision(guard.route(Access::Submit, "a@[192.0.2.2]")),
            Err(RelayDenied)
        );
        for address in [
            "a@192.0.2.1",
            "a@[192.0.2.01]",
            "a@[IPv6:::ffff:192.0.2.1]",
            "a@[2001:db8::1]",
        ] {
            assert_eq!(
                decision(guard.route(Access::Submit, address)),
                Err(InvalidRecipient)
            );
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5321_0008),
            ..ProptestConfig::default()
        })]

        #[test]
        fn anonymous_acceptance_implies_exact_local_domain(
            domain in prop_oneof![".{0,260}", ".?local\\.test.?", "[Ll]ocal\\.[Tt]est"],
            tls_active in any::<bool>(),
        ) {
            let guard = RcptDomainRelayGuard::new(POLICY).unwrap();
            let result = guard.admit(Session { tls_active, ..INBOUND }, 0, 0, &format!("a@{domain}"));
            prop_assert_eq!(result.is_ok(), domain.eq_ignore_ascii_case(LOCAL.name));
        }
    }
}
