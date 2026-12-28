//! EX13-06. One listener generation pins the directory and coexistence policy
//! together. Only a successful directory miss can take the internal relay path.
#![forbid(unsafe_code)]

pub use crate::smtp_rcpt_domain_relay_guard::Binding;
use crate::{
    accepted_domains::DomainKind,
    accepted_domains_router::{AcceptedDomainsRouter, Delivery, Rejection, RelayAttempt},
    proxy_address_lookup::{rcpt_domain, LookupError, ProxyAddressLookup},
};
use setjoin_contracts::ids::Generation;
use setjoin_pg::{Type, WorkerPool};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidBinding,
    Lookup(LookupError),
    Routing(Rejection),
}

#[derive(PartialEq, Eq)]
pub enum RcptRoute<'a> {
    Local {
        owner: i64,
        primary: &'a str,
    },
    /// Relay the original recipient, never the primary. The sender still
    /// needs independent relay authorization.
    Relay(Delivery<'a>),
}

impl fmt::Debug for RcptRoute<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Local { .. } => "Local([redacted])",
            Self::Relay(_) => "Relay([redacted])",
        })
    }
}

pub struct ProxyRcptRouter<'a> {
    binding: Binding,
    domains: AcceptedDomainsRouter<'a>,
    directory: ProxyAddressLookup<'a>,
}

impl<'a> ProxyRcptRouter<'a> {
    /// Build from one authorized snapshot. Advance the listener generation on
    /// every change to the directory, accepted domains or connector policy.
    pub fn new(
        binding: Binding,
        domains: AcceptedDomainsRouter<'a>,
        directory: ProxyAddressLookup<'a>,
    ) -> Result<Self, Error> {
        if binding.tenant_id <= 0
            || binding.tenant_id != directory.tenant_id
            || binding.listener_id == 0
            || binding.generation == Generation(0)
        {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            binding,
            domains,
            directory,
        })
    }

    /// Supply the current trusted listener binding and bare, unmodified RCPT
    /// mailbox. No caller-provided domain or directory hit can override either.
    pub fn route(
        &self,
        live: Binding,
        target: &str,
        attempt: Option<&RelayAttempt<'_>>,
    ) -> Result<RcptRoute<'_>, Error> {
        let tenant = self.binding.tenant_id;
        if self.binding != live
            || attempt.is_some_and(|hop| hop.tenant_id != tenant || hop.connector_id == 0)
        {
            return Err(Error::InvalidBinding);
        }
        let domain = rcpt_domain(target).map_err(Error::Lookup)?;
        // The DN codec ignores @domain. Reject disabled, foreign and tied
        // winners before allowing even an existence lookup.
        self.domains
            .enabled_kind(tenant, domain)
            .map_err(Error::Routing)?;
        let hit = self
            .directory
            .resolve_owned(tenant, target)
            .map_err(Error::Lookup)?;
        let delivery = self
            .domains
            .route(tenant, domain, hit.is_some(), attempt)
            .map_err(Error::Routing)?;
        if delivery != Delivery::Local {
            return Ok(RcptRoute::Relay(delivery));
        }
        let (owner, primary) = hit.ok_or(Error::Routing(Rejection::UnknownRecipient))?;
        let destination = rcpt_domain(primary).map_err(Error::Lookup)?;
        if self
            .domains
            .enabled_kind(tenant, destination)
            .map_err(Error::Routing)?
            == DomainKind::ExternalRelay
        {
            return Err(Error::Routing(Rejection::NotAccepted));
        }
        Ok(RcptRoute::Local { owner, primary })
    }
}

/// The local-only MTA cannot supply relay evidence. The same fixed snapshot
/// is used for RCPT and DATA, with a fresh binding at each use.
pub(crate) struct InboundRoutes {
    pub router: ProxyRcptRouter<'static>,
    pub current: Box<dyn Fn() -> Option<Binding> + Send + Sync>,
}

impl InboundRoutes {
    pub fn local(&self, target: &str) -> Result<(i64, &str), crate::Lookup> {
        use crate::Lookup::{Failed, Missing};
        let live = (self.current)().ok_or(Failed)?;
        match self.router.route(live, target, None) {
            Ok(RcptRoute::Local { owner, primary }) => Ok((owner, primary)),
            // An internal relay miss needs a verified outbound hop. This
            // listener cannot provide one, so defer without accepting mail
            // or claiming the recipient does not exist at the smart host.
            Err(Error::Routing(Rejection::TlsRequired))
                if rcpt_domain(target).is_ok_and(|domain| {
                    self.router.domains.enabled_kind(live.tenant_id, domain)
                        == Ok(DomainKind::InternalRelay)
                }) =>
            {
                Err(Failed)
            }
            Err(Error::InvalidBinding)
            | Err(Error::Lookup(
                LookupError::InvalidSnapshot
                | LookupError::InvalidTenant
                | LookupError::MissingPrimary,
            )) => Err(Failed),
            _ => Err(Missing),
        }
    }

    /// A proxy must land on exactly one active, direct user mailbox. An alias
    /// would take precedence in the reducer, so even a shadowed primary fails.
    pub async fn mailbox(
        &self,
        db: &WorkerPool,
        owner: i64,
        primary: &str,
    ) -> Result<i64, crate::Lookup> {
        use crate::Lookup::{Failed, Missing};
        let rows = crate::worker_query(
            db,
            "SELECT m.id FROM mailboxes m \
             WHERE m.domain_id=$1 AND m.user_id=$2 AND lower(m.email)=lower($3) \
             AND m.is_primary AND m.enabled \
             AND mailbox_lifecycle_delivery_mode(m.id)<>'rejecting' \
             AND NOT EXISTS (SELECT 1 FROM aliases a WHERE lower(a.email)=lower($3)) \
             AND NOT EXISTS (SELECT 1 FROM mailboxes other \
                             WHERE other.id<>m.id AND lower(other.email)=lower($3)) \
             LIMIT 2",
            &[
                (&self.router.binding.tenant_id, Type::INT8),
                (&owner, Type::INT8),
                (&primary, Type::TEXT),
            ],
        )
        .await
        .map_err(|_| Failed)?;
        let [row] = rows.as_slice() else {
            return Err(Missing);
        };
        let id = row.try_get::<_, i64>(0).map_err(|_| Failed)?;
        if id <= 0 || !self.current_binding() {
            return Err(Failed);
        }
        Ok(id)
    }

    pub fn current_binding(&self) -> bool {
        (self.current)() == Some(self.router.binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accepted_domains::{AcceptedDomain, DomainKind::*};
    use crate::accepted_domains_router::DomainRule;
    use crate::envelope::Envelope;
    use std::sync::atomic::{AtomicBool, Ordering};

    const LIVE: Binding = Binding {
        tenant_id: 7,
        listener_id: 3,
        generation: Generation(5),
    };
    const PRIMARY: &str = "Ada@local.example";
    const LEGACY: &str = "IMCEAEX-_o=Old_cn=Ada+20+2B+5F@shared.example";
    const RULES: &[DomainRule<'static>] = &[
        rule("local.example", Authoritative),
        rule("shared.example", InternalRelay),
    ];

    const fn rule(pattern: &'static str, kind: DomainKind) -> DomainRule<'static> {
        DomainRule {
            domain: AcceptedDomain {
                tenant_id: 7,
                pattern,
                kind,
                connector_id: None,
            },
            enabled: true,
        }
    }

    fn router<'a>(
        binding: Binding,
        rules: &'a [DomainRule<'a>],
        reply: impl Fn(i64, &str) -> Result<Option<i64>, LookupError> + Send + Sync + 'a,
    ) -> Result<ProxyRcptRouter<'a>, Error> {
        let entries = [("SMTP", PRIMARY), ("smtp", "sales@shared.example")];
        let rows = [(7, 11, Some(PRIMARY), entries.into_iter())];
        let lookup =
            ProxyAddressLookup::build(7, rows.into_iter(), || Ok(reply)).map_err(Error::Lookup)?;
        ProxyRcptRouter::new(binding, AcceptedDomainsRouter::new(rules, &[]), lookup)
    }

    #[test]
    fn parsed_rcpt_routes_only_the_envelope_mailbox_and_redacts_it() -> Result<(), Error> {
        let routes = router(LIVE, RULES, |tenant, target| {
            assert_eq!(tenant, 7);
            assert!(target.eq_ignore_ascii_case(LEGACY));
            Ok(Some(11))
        })?;
        let envelope = Envelope::default();
        for target in [
            PRIMARY,
            "Sales@Shared.Example",
            LEGACY,
            &LEGACY.to_ascii_lowercase(),
        ] {
            let arg = format!("TO:<{target}> ORCPT=rfc822;other@foreign.example");
            let recipient = envelope
                .rcpt(&arg)
                .map_err(|_| Error::Lookup(LookupError::InvalidTarget))?;
            let route = routes.route(LIVE, &recipient.address, None)?;
            assert_eq!(
                route,
                RcptRoute::Local {
                    owner: 11,
                    primary: PRIMARY
                }
            );
            assert_eq!(format!("{route:?}"), "Local([redacted])");
        }
        for (unknown, denial) in [
            ("missing@local.example", Rejection::UnknownRecipient),
            ("missing@shared.example", Rejection::NoConnector),
        ] {
            assert_eq!(
                routes.route(LIVE, unknown, None),
                Err(Error::Routing(denial))
            );
        }
        Ok(())
    }

    #[test]
    fn local_listener_defers_internal_relay_misses_without_admitting_them() -> Result<(), Error> {
        use crate::accepted_domains::CoexistenceConnector;
        use crate::outbound::tls_connector_profile::{TlsConnectorProfile, TlsMode};
        use crate::Lookup::{Failed, Missing};

        const fn connected(pattern: &'static str, kind: DomainKind) -> DomainRule<'static> {
            let mut entry = rule(pattern, kind);
            entry.domain.connector_id = Some(42);
            entry
        }
        const POLICY: &[DomainRule<'static>] = &[
            RULES[0],
            RULES[1],
            connected("*.shared.example", InternalRelay),
            connected("external.shared.example", ExternalRelay),
        ];
        const HOST: &str = "mx.partner.example";
        const CONNECTORS: &[CoexistenceConnector<'static>] = &[CoexistenceConnector {
            tenant_id: LIVE.tenant_id,
            connector_id: 42,
            destination: "*.shared.example",
            smart_hosts: &[HOST],
            require_tls: true,
            min_tls_version: 0x0304,
            tls_profile: TlsConnectorProfile {
                mode: TlsMode::DomainValidation { reference: HOST },
                certificate_pin: Some([1; 32]),
            },
            allow_local_hosts: false,
        }];
        let alias = "sales@branch.shared.example";
        let entries = [("SMTP", PRIMARY), ("smtp", alias)];
        let rows = [(7, 11, Some(PRIMARY), entries.into_iter())];
        let directory =
            ProxyAddressLookup::build(7, rows.into_iter(), || Ok(|_, _: &str| Ok(None)))
                .map_err(Error::Lookup)?;
        let routes = InboundRoutes {
            router: ProxyRcptRouter::new(
                LIVE,
                AcceptedDomainsRouter::new(POLICY, CONNECTORS),
                directory,
            )?,
            current: Box::new(|| Some(LIVE)),
        };
        assert!(matches!(routes.local(alias), Ok((11, PRIMARY))));
        let miss = "missing@Branch.Shared.Example";
        assert_eq!(
            routes.router.route(LIVE, miss, None),
            Err(Error::Routing(Rejection::TlsRequired))
        );
        assert!(matches!(routes.local(miss), Err(Failed)));
        for target in [
            "missing@local.example",
            "missing@shared.example",
            "missing@external.shared.example",
            "missing@foreign.example",
        ] {
            assert!(matches!(routes.local(target), Err(Missing)));
        }
        Ok(())
    }

    #[test]
    fn only_enabled_unique_tenant_domains_reach_the_codec() -> Result<(), Error> {
        let mut foreign = rule("foreign.example", Authoritative);
        foreign.domain.tenant_id = 8;
        let rules = [
            RULES[0],
            foreign,
            rule("*.shared.example", InternalRelay),
            DomainRule {
                enabled: false,
                ..rule("off.shared.example", Authoritative)
            },
            rule("tie.shared.example", Authoritative),
            rule("TIE.shared.example.", InternalRelay),
        ];
        let invoked = AtomicBool::new(false);
        let routes = router(LIVE, &rules, |_, _| {
            invoked.store(true, Ordering::Relaxed);
            Ok(Some(11))
        })?;
        for domain in [
            "foreign.example",
            "shared.example",
            "off.shared.example",
            "tie.shared.example",
            "bad..shared.example",
            "xn--bad.shared.example",
        ] {
            let target = format!("IMCEAEX-_cn=Ada@{domain}");
            assert!(routes.route(LIVE, &target, None).is_err());
            assert!(!invoked.load(Ordering::Relaxed));
        }
        assert!(matches!(
            routes.route(LIVE, "IMCEAEX-_cn=Ada@a.b.shared.example", None),
            Ok(RcptRoute::Local { .. })
        ));
        assert!(invoked.load(Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn secondary_domains_cannot_redirect_to_unapproved_primaries() -> Result<(), Error> {
        for primary_rule in [
            rule("other.example", Authoritative),
            rule("local.example", ExternalRelay),
            DomainRule {
                enabled: false,
                ..RULES[0]
            },
        ] {
            let rules = [RULES[1], primary_rule];
            let routes = router(LIVE, &rules, |_, _| Ok(Some(11)))?;
            for target in ["sales@shared.example", LEGACY] {
                assert_eq!(
                    routes.route(LIVE, target, None),
                    Err(Error::Routing(Rejection::NotAccepted))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn bare_wire_syntax_and_encapsulated_path_limits() -> Result<(), Error> {
        let routes = router(LIVE, RULES, |_, _| Ok(Some(11)))?;
        for target in [
            "smtp:Ada@local.example",
            "X500:/cn=Ada@local.example",
            "/cn=Ada@local.example",
            "<Ada@local.example>",
            " Ada@local.example",
            "Ada@local.example.",
            "Ada@local.example\r\n",
            "Ada@@local.example",
            "Ada@local.example\0",
            "IMCEAEX-/cn=Ada@shared.example",
            "IMCEAEX-_cn=Ada+20@shared.example",
            "IMCEAEX-_cn=A.da@shared.example",
            "IMCEAEX-_cn=A+4@shared.example",
            "IMCEAEX-_cn=A+GG@shared.example",
            "IMCEAEX-_cn=A+0D@shared.example",
            "IMCEAEX-_cn=A+FF@shared.example",
            "IMCEAEX-_cn=+41da@shared.example",
            "IMCEAEX-_cn=A+2Fcn=B@shared.example",
            "IMCEAEX-_cn=+20_cn=A@shared.example",
            "IMCEAEX-_cn=A__cn=B@shared.example",
            "IMCEAEX-_cn=@shared.example",
            "IMCEAEX-_cn=Ada@@shared.example",
        ] {
            assert!(matches!(
                routes.route(LIVE, target, None),
                Err(Error::Lookup(_))
            ));
        }
        let template = "IMCEAEX-_cn=@shared.example";
        for len in [254, 255] {
            let target = template.replace('@', &format!("{}@", "a".repeat(len - template.len())));
            assert_eq!(target.len(), len);
            let result = routes.route(LIVE, &target, None);
            if len == 254 {
                assert!(matches!(result, Ok(RcptRoute::Local { .. })));
            } else {
                assert_eq!(result, Err(Error::Lookup(LookupError::LimitExceeded)));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn stale_or_unavailable_listener_never_uses_database_fallback() -> Result<(), Error> {
        let routes = router(LIVE, RULES, |_, _| Ok(Some(11)))?;
        for binding in [
            Binding {
                tenant_id: 0,
                ..LIVE
            },
            Binding {
                tenant_id: -1,
                ..LIVE
            },
            Binding {
                tenant_id: 8,
                ..LIVE
            },
            Binding {
                listener_id: 0,
                ..LIVE
            },
            Binding {
                generation: Generation(0),
                ..LIVE
            },
        ] {
            assert_eq!(
                router(binding, RULES, |_, _| Ok(None)).err(),
                Some(Error::InvalidBinding)
            );
            assert_eq!(
                routes.route(binding, LEGACY, None),
                Err(Error::InvalidBinding)
            );
        }
        for current in [
            None,
            Some(Binding {
                listener_id: 4,
                ..LIVE
            }),
            Some(Binding {
                generation: Generation(6),
                ..LIVE
            }),
        ] {
            let routes = router(LIVE, RULES, |_, _| Ok(Some(11)))?;
            let server = crate::Server::new().with_proxy_routing(routes, move || current);
            let mut target = LEGACY.to_owned();
            assert!(crate::recipient_exists(&server, &mut target).await == crate::Lookup::Failed);
            assert_eq!(target, LEGACY);
        }
        Ok(())
    }
}
