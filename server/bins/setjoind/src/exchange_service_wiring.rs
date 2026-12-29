//! Library-only Exchange preflight and operation selection (#1549, #1550).
//! The host verifies transport, headers and credentials before dispatch. It
//! must recheck authority and operation targets before execution and delivery.
#![forbid(unsafe_code)]

use setjoin_boot::gated_services_boot as boot;
use setjoin_http_adapters::{
    exchange_protocol_router::ProtocolSurfaceFlags, mapi_dispatch, mapi_nspi_oab_admission as mapi,
};
use setjoin_http_wire::{
    exchange_gateway_dispatch_codec as codec,
    mapi_ics_sync_state::Delta,
    mapi_nspi::{self, DirectoryPrincipal},
};

/// Trusted production host evidence in addition to the shared boot bindings.
#[derive(Clone, Copy, Default)]
pub struct HostBindings {
    /// Activated HTTPS listener with a loaded TLS frontend.
    pub https_ready: bool,
    pub auth_authority: bool,
    pub production_backend: bool,
    pub policy_gate: bool,
}

/// Immutable selection. No request, grant or qualification flag can add a service.
#[derive(Debug, PartialEq, Eq)]
pub struct ExchangeServiceWiring {
    protocols: ProtocolSurfaceFlags,
}

impl ExchangeServiceWiring {
    /// Validate the entire snapshot before retaining any Exchange selection.
    /// An absent protocol list leaves every dispatch path closed.
    pub fn prepare(
        flags: boot::Flags<'_>,
        bindings: boot::Bindings,
        host: HostBindings,
    ) -> Result<Self, &'static str> {
        let admitted = boot::validate(flags, bindings)?;
        // Shared boot reports the qualification surfaces only. Resolve EWS and
        // MAPI with the gateway parser against exactly the same input.
        let protocols = crate::parse_exchange_protocols(flags.exchange_protocols)
            .map_err(|_| "invalid Exchange protocol selection")?;
        if protocols.drive_git || protocols.eas != admitted.eas || protocols.oab != admitted.oab {
            return Err("inconsistent Exchange protocol admission");
        }
        if flags.exchange_protocols.is_some()
            && !(host.https_ready
                && host.auth_authority
                && host.production_backend
                && host.policy_gate)
        {
            return Err("incomplete Exchange HTTPS service bindings");
        }
        Ok(Self { protocols })
    }

    /// Includes Autodiscover for host inspection. Its handler is separate from
    /// the EWS, ActiveSync and OAB dispatch codec.
    pub fn protocols(&self) -> ProtocolSurfaceFlags {
        self.protocols
    }

    /// Supply the original binding and an independently refreshed grant.
    /// The codec checks that the raw path selects exactly the granted service.
    pub fn dispatch<'a>(
        &self,
        request: codec::Request<'_>,
        authenticated: codec::Binding,
        live: Option<codec::Grant<'a>>,
    ) -> Result<codec::Operation<'a>, codec::Error> {
        let enabled = live.filter(|grant| match grant.service {
            codec::Service::Ews => self.protocols.ews,
            codec::Service::Eas { .. } => self.protocols.eas,
            codec::Service::Oab { .. } => self.protocols.oab,
        });
        codec::dispatch(request, authenticated, enabled)
    }

    fn require_mapi(&self) -> Result<(), mapi::Error> {
        self.protocols
            .mapi_http
            .then_some(())
            .ok_or(mapi::Error::Denied)
    }

    pub fn admit_store(
        &self,
        admission: &mapi::Admission<'_>,
        target: mapi::StoreScope,
        access: mapi::StoreAccess,
    ) -> Result<(), mapi::Error> {
        self.require_mapi()?;
        admission.admit_store(target, access)
    }

    /// Preview a single download against the independently retained stream floor.
    pub fn admit_ics(
        &self,
        admission: &mapi::Admission<'_>,
        floor: mapi::Watermark<'_>,
        checkpoint: &[u8],
        page: mapi::Watermark<'_>,
        more: bool,
    ) -> Result<Option<Delta>, mapi::Error> {
        self.require_mapi()?;
        admission.admit_ics(floor, checkpoint, page, more)
    }

    /// Only NSPI unavailability can select a separately qualified OAB. The
    /// host supplies the UTC observation and deadline in the fallback evidence.
    pub fn admit_directory(
        &self,
        admission: &mapi::Admission<'_>,
        target: mapi::StoreScope,
        grant: DirectoryPrincipal,
        nspi: mapi::Nspi<'_>,
    ) -> Result<mapi::DirectoryPlan, mapi::Error> {
        self.require_mapi()?;
        if matches!(nspi, mapi::Nspi::Unavailable(_)) && !self.protocols.oab {
            return Err(mapi::Error::Denied);
        }
        admission.admit_directory(target, grant, nspi)
    }

    /// Resolve a directory DN after EWS dispatch and live mailbox admission.
    pub fn resolve_ews_dn(
        &self,
        admission: &mapi::Admission<'_>,
        directory: &mapi::LegacyDirectory<'_>,
        call: &setjoin_http_wire::ews_dispatch::Dispatch<'_, '_>,
    ) -> Result<String, mapi::Error> {
        if !self.protocols.ews {
            return Err(mapi::Error::Denied);
        }
        admission.resolve_ews_dn(directory, call)
    }

    /// Use the admitted NSPI transport. A failed lookup never switches to OAB.
    pub fn resolve_nspi_names<'s>(
        &self,
        admission: &mapi::Admission<'_>,
        directory: &mapi::LegacyDirectory<'_>,
        abp_segment: &'s str,
        scope: mapi_dispatch::Scope<'_>,
        request: &mapi_nspi::Request,
    ) -> Result<mapi_dispatch::Reply<'s>, mapi::Error> {
        self.require_mapi()?;
        admission.resolve_nspi_names(directory, abp_segment, scope, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::{Binding, EasCommand, Error, Grant, Operation, Request, Service};
    use setjoin_http_wire::{ews_dispatch, oab_binpatch as oab};

    const HOST: HostBindings = HostBindings {
        https_ready: true,
        auth_authority: true,
        production_backend: true,
        policy_gate: true,
    };

    fn ready() -> boot::Bindings {
        boot::Bindings {
            http_enabled: true,
            request_pool_configured: true,
            tls_key_bound: true,
            ..Default::default()
        }
    }

    fn selected(protocols: &str) -> boot::Flags<'_> {
        boot::Flags {
            exchange_protocols: Some(protocols),
            allow_qualification_eas: Some("1"),
            allow_qualification_oab: Some("1"),
            ..Default::default()
        }
    }

    const BOUND: Binding = Binding {
        tenant_id: 11,
        company_id: 12,
        mailbox_id: 13,
        actor_id: 14,
        generation: 15,
    };
    const EWS: Request<'static> = Request {
        method: "POST",
        path: "/ews/Exchange.asmx",
        query: None,
        body: br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">
            <s:Body><m:GetItem/></s:Body></s:Envelope>"#,
    };
    const EAS: Request<'static> = Request {
        method: "POST",
        path: "/Microsoft-Server-ActiveSync",
        query: Some("Cmd=Ping&DeviceId=Tablet1"),
        body: &[3, 1, 106, 0, 0, 13, 5],
    };
    const OAB: Request<'static> = Request {
        method: "GET",
        path: "/OAB/Staff.lzx",
        query: None,
        body: &[],
    };
    const DEVICE: Service<'static> = Service::Eas {
        device_id: "Tablet1",
    };
    const BOOK: oab::Manifest<'static> = oab::Manifest {
        scope: oab::Scope {
            tenant_id: BOUND.tenant_id,
            abp_id: 16,
        },
        id: "staff",
        dn: "/o=Staff",
        name: "Staff",
        full: oab::File {
            filename: "Staff.lzx",
            seq: 1,
            ver: oab::VERSION,
            size: 64,
            uncompressed_size: 16,
            sha: oab::Digest::Sha256([1; 32]),
        },
        diffs: &[],
    };

    fn grant(service: Service<'_>) -> Grant<'_> {
        Grant {
            binding: BOUND,
            service,
            revoked: false,
        }
    }

    #[test]
    fn live_grants_cannot_enable_unselected_services() -> Result<(), &'static str> {
        let off = ExchangeServiceWiring::prepare(
            boot::Flags {
                allow_qualification_eas: Some("1"),
                allow_qualification_oab: Some("1"),
                ..Default::default()
            },
            boot::Bindings::default(),
            HostBindings::default(),
        )?;
        assert_eq!(off.protocols(), ProtocolSurfaceFlags::default());
        let book = Service::Oab {
            abp_id: BOOK.scope.abp_id,
            publication: &BOOK,
        };
        let cases = [
            (
                "ews",
                EWS,
                Service::Ews,
                Operation::Ews(ews_dispatch::Operation::GetItem),
            ),
            ("eas", EAS, DEVICE, Operation::Eas(EasCommand::Ping)),
            ("oab", OAB, book, Operation::OabFull(BOOK.full)),
        ];
        for (name, request, service, expected) in cases {
            let live = Some(grant(service));
            assert_eq!(off.dispatch(request, BOUND, live), Err(Error::Denied));
            for selection in ["ews", "eas", "oab", "autodiscover", "mapi_http"] {
                let wiring = ExchangeServiceWiring::prepare(selected(selection), ready(), HOST)?;
                let result = wiring.dispatch(request, BOUND, live);
                if name == selection {
                    assert_eq!(result, Ok(expected));
                } else {
                    assert_eq!(result, Err(Error::Denied));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_selections_and_unqualified_mixed_snapshots_fail_atomically() {
        for raw in [
            "",
            " ",
            "ews,",
            "ews, ews",
            "all",
            "drive_git",
            "ews,unknown",
        ] {
            assert!(ExchangeServiceWiring::prepare(selected(raw), ready(), HOST).is_err());
        }
        let flags = selected(" ews, eas, mapi_http, oab ");
        for value in [
            None,
            Some(""),
            Some("true"),
            Some("01"),
            Some("1 "),
            Some("18446744073709551616"),
        ] {
            for invalid in [
                boot::Flags {
                    allow_qualification_eas: value,
                    ..flags
                },
                boot::Flags {
                    allow_qualification_oab: value,
                    ..flags
                },
            ] {
                assert!(ExchangeServiceWiring::prepare(invalid, ready(), HOST).is_err());
            }
        }
        let unapproved = boot::Flags {
            erp_routes: true,
            ..flags
        };
        assert!(ExchangeServiceWiring::prepare(unapproved, ready(), HOST).is_err());
        assert!(ExchangeServiceWiring::prepare(flags, ready(), HOST).is_ok());
    }

    #[test]
    fn every_host_binding_is_required_and_owner_presence_is_always_refused() {
        let owner = boot::Bindings {
            owner_dsn_present: true,
            ..ready()
        };
        assert!(ExchangeServiceWiring::prepare(boot::Flags::default(), owner, HOST).is_err());
        let flags = selected("ews");
        for bindings in [
            owner,
            boot::Bindings {
                http_enabled: false,
                ..ready()
            },
            boot::Bindings {
                request_pool_configured: false,
                ..ready()
            },
            boot::Bindings {
                tls_key_bound: false,
                ..ready()
            },
        ] {
            assert!(ExchangeServiceWiring::prepare(flags, bindings, HOST).is_err());
        }
        for host in [
            HostBindings {
                https_ready: false,
                ..HOST
            },
            HostBindings {
                auth_authority: false,
                ..HOST
            },
            HostBindings {
                production_backend: false,
                ..HOST
            },
            HostBindings {
                policy_gate: false,
                ..HOST
            },
        ] {
            assert!(ExchangeServiceWiring::prepare(flags, ready(), host).is_err());
        }
    }

    #[test]
    fn live_authority_is_checked_on_each_dispatch() -> Result<(), &'static str> {
        let wiring = ExchangeServiceWiring::prepare(selected("ews,eas,oab"), ready(), HOST)?;
        let live = grant(Service::Ews);
        for current in [
            None,
            Some(Grant {
                revoked: true,
                ..live
            }),
            Some(grant(DEVICE)),
            Some(Grant {
                binding: Binding {
                    generation: u64::MAX,
                    ..BOUND
                },
                ..live
            }),
            Some(Grant {
                binding: Binding {
                    company_id: 99,
                    ..BOUND
                },
                ..live
            }),
        ] {
            assert_eq!(wiring.dispatch(EWS, BOUND, current), Err(Error::Denied));
        }
        let invalid = Binding {
            actor_id: 0,
            ..BOUND
        };
        assert_eq!(
            wiring.dispatch(
                EWS,
                invalid,
                Some(Grant {
                    binding: invalid,
                    ..live
                })
            ),
            Err(Error::Denied)
        );
        let foreign = Service::Oab {
            abp_id: 42,
            publication: &BOOK,
        };
        assert_eq!(
            wiring.dispatch(OAB, BOUND, Some(grant(foreign))),
            Err(Error::Denied)
        );
        assert_eq!(
            wiring.dispatch(EWS, BOUND, Some(live)),
            Ok(Operation::Ews(ews_dispatch::Operation::GetItem))
        );
        Ok(())
    }

    #[test]
    fn raw_paths_and_queries_reach_the_codec_intact() -> Result<(), &'static str> {
        let wiring = ExchangeServiceWiring::prepare(selected("ews,eas"), ready(), HOST)?;
        for (request, error) in [
            (
                Request {
                    path: "/ews%2fExchange.asmx",
                    ..EWS
                },
                Error::UnknownEndpoint,
            ),
            (Request { body: &[], ..EWS }, Error::InvalidRequest),
        ] {
            assert_eq!(
                wiring.dispatch(request, BOUND, Some(grant(Service::Ews))),
                Err(error)
            );
        }
        let oversized = format!("Cmd=Ping&DeviceId=Tablet1&User={}", "a".repeat(4096));
        for (query, error) in [
            (
                "Cmd=Ping&DeviceId=Tablet1&%43md=Ping",
                Error::InvalidRequest,
            ),
            (oversized.as_str(), Error::InvalidRequest),
            ("Cmd=Other&DeviceId=Tablet1", Error::UnsupportedOperation),
            ("Cmd=Ping&DeviceId=Tablet2", Error::Denied),
        ] {
            let request = Request {
                query: Some(query),
                ..EAS
            };
            assert_eq!(
                wiring.dispatch(request, BOUND, Some(grant(DEVICE))),
                Err(error)
            );
        }
        Ok(())
    }
}
