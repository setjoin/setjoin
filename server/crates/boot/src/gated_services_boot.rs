//! Pre-listener checks for Exchange qualification (#1550), ERP routes (#1967)
//! and a host-selected sidecar (#1536). Validate one snapshot before mounting
//! anything. Admission never starts an engine or grants tenant access.
//!
//! Exchange uses the gateway's environment settings. ERP and sidecar requests
//! come from explicit host options and default off. The host still verifies
//! the HTTPS listener, authority, production backend and policy gate, and
//! enforces CompanyTx and per-domain authorization on each request.

use std::collections::BTreeSet;

const OWNER_FORBIDDEN: &str = "DB_OWNER_DSN must be absent from runtime units";

/// An absent SETJOIN_EXCHANGE_PROTOCOLS selects no protocols. Each qualification
/// setting applies only when its protocol is explicitly selected.
#[derive(Clone, Copy, Default)]
pub struct Flags<'a> {
    pub exchange_protocols: Option<&'a str>,
    pub allow_qualification_eas: Option<&'a str>,
    pub allow_qualification_oab: Option<&'a str>,
    pub erp_routes: bool,
    pub sidecar: SidecarFlags,
}

/// Mutually exclusive requests for one server-side artifact.
#[derive(Clone, Copy, Default)]
pub struct SidecarFlags {
    pub shadow: bool,
    pub canary: bool,
    pub enabled: bool,
}

/// Trusted host evidence, independent of requested flags. Supply presence
/// even for an empty or undecodable owner setting. Never pass secret material.
#[derive(Clone, Copy, Default)]
pub struct Bindings {
    pub owner_dsn_present: bool,
    pub http_enabled: bool,
    pub request_pool_configured: bool,
    /// HTTPS certificate and private key configured as a pair.
    pub tls_key_bound: bool,
    pub erp_rollout_approved: bool,
    /// Server eligibility and release validation must refer to the same
    /// artifact as the sidecar's independently bound service secret.
    pub sidecar_server_eligible: bool,
    pub sidecar_qualified: bool,
    pub sidecar_secret_bound: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SidecarMode {
    #[default]
    Disabled,
    Shadow,
    Canary,
    Enabled,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Admission {
    pub eas: bool,
    pub oab: bool,
    pub erp_routes: bool,
    pub sidecar: SidecarMode,
}

/// Refuse the entire selection on the first error in a fixed order.
/// All diagnostics are static so rejected input cannot reach startup logs.
pub fn validate(flags: Flags<'_>, bindings: Bindings) -> Result<Admission, &'static str> {
    if bindings.owner_dsn_present {
        return Err(OWNER_FORBIDDEN);
    }
    let mut protocols = BTreeSet::new();
    if let Some(raw) = flags.exchange_protocols {
        for name in raw.split(',').map(str::trim) {
            match name {
                "autodiscover" | "ews" | "eas" | "mapi_http" | "oab" => {}
                "all" | "drive_git" => return Err("Exchange cannot mount drive_git"),
                _ => return Err("empty or unknown Exchange protocol"),
            }
            if !protocols.insert(name) {
                return Err("duplicate Exchange protocol");
            }
        }
    }
    let eas = protocols.contains("eas");
    let oab = protocols.contains("oab");
    if eas && flags.allow_qualification_eas != Some("1") {
        return Err("eas requires SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS=1");
    }
    if oab && flags.allow_qualification_oab != Some("1") {
        return Err("oab requires SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB=1");
    }
    if flags.erp_routes && !bindings.erp_rollout_approved {
        return Err("ERP routes require explicit rollout approval");
    }
    if !protocols.is_empty() || flags.erp_routes {
        if !bindings.http_enabled || !bindings.request_pool_configured {
            return Err("gated routes require HTTP and the request database pool");
        }
        if !bindings.tls_key_bound {
            return Err("gated routes require a TLS certificate and key binding");
        }
    }

    let sidecar = match (
        flags.sidecar.shadow,
        flags.sidecar.canary,
        flags.sidecar.enabled,
    ) {
        (false, false, false) => SidecarMode::Disabled,
        (true, false, false) => SidecarMode::Shadow,
        (false, true, false) => SidecarMode::Canary,
        (false, false, true) => SidecarMode::Enabled,
        _ => return Err("conflicting sidecar admission flags"),
    };
    if sidecar != SidecarMode::Disabled {
        if !bindings.sidecar_server_eligible || !bindings.sidecar_qualified {
            return Err("sidecar requires a qualified server artifact");
        }
        if !bindings.sidecar_secret_bound {
            return Err("sidecar requires a service secret binding");
        }
    }
    Ok(Admission {
        eas,
        oab,
        erp_routes: flags.erp_routes,
        sidecar,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const READY: Bindings = Bindings {
        owner_dsn_present: false,
        http_enabled: true,
        request_pool_configured: true,
        tls_key_bound: true,
        erp_rollout_approved: true,
        sidecar_server_eligible: true,
        sidecar_qualified: true,
        sidecar_secret_bound: true,
    };

    fn all_requested() -> Flags<'static> {
        Flags {
            exchange_protocols: Some("ews, eas, autodiscover, mapi_http, oab"),
            allow_qualification_eas: Some("1"),
            allow_qualification_oab: Some("1"),
            erp_routes: true,
            sidecar: SidecarFlags {
                canary: true,
                ..SidecarFlags::default()
            },
        }
    }

    #[test]
    fn bindings_and_qualification_flags_never_select_services() {
        for bindings in [Bindings::default(), READY] {
            for value in [None, Some("0"), Some(""), Some("1")] {
                let flags = Flags {
                    allow_qualification_eas: value,
                    allow_qualification_oab: value,
                    ..Flags::default()
                };
                assert_eq!(validate(flags, bindings), Ok(Admission::default()));
            }
        }
    }

    #[test]
    fn exchange_requires_exact_independent_opt_ins() {
        for (protocols, eas, oab) in [
            (None, false, false),
            (Some("autodiscover,ews,mapi_http"), false, false),
            (Some("eas"), true, false),
            (Some("oab"), false, true),
            (Some(" oab , eas "), true, true),
        ] {
            let values = [
                None,
                Some("1"),
                Some(""),
                Some("0"),
                Some("true"),
                Some(" 1"),
                Some("1\n"),
                Some("01"),
                Some("18446744073709551616"),
            ];
            for allow_qualification_eas in values {
                for allow_qualification_oab in values {
                    let flags = Flags {
                        exchange_protocols: protocols,
                        allow_qualification_eas,
                        allow_qualification_oab,
                        ..Flags::default()
                    };
                    let result = validate(flags, READY);
                    if (!eas || allow_qualification_eas == Some("1"))
                        && (!oab || allow_qualification_oab == Some("1"))
                    {
                        assert_eq!(
                            result,
                            Ok(Admission {
                                eas,
                                oab,
                                ..Admission::default()
                            })
                        );
                    } else {
                        assert!(result.is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn rejects_ambiguous_unsupported_and_duplicate_protocols_without_echo() {
        for raw in [
            "",
            " ",
            "eas,,oab",
            ",eas,oab",
            "eas,oab,",
            "eas, eas ,oab",
            "ews,eas,oab,ews",
            "oab,eas,oab",
            "all",
            "all,eas,oab",
            "eas,oab,drive_git",
            "eas,oab,EAS",
            "eas,oab,\0",
            "eas,oab,unrecognized",
        ] {
            let flags = Flags {
                exchange_protocols: Some(raw),
                ..all_requested()
            };
            assert!(validate(flags, READY).is_err());
        }
        assert_eq!(
            validate(
                Flags {
                    exchange_protocols: Some("unrecognized"),
                    ..Flags::default()
                },
                READY
            ),
            Err("empty or unknown Exchange protocol")
        );
    }

    #[test]
    fn every_gated_route_requires_http_pool_and_tls_binding() {
        for flags in [
            Flags {
                exchange_protocols: Some("autodiscover"),
                ..Flags::default()
            },
            Flags {
                exchange_protocols: Some("ews"),
                ..Flags::default()
            },
            Flags {
                exchange_protocols: Some("mapi_http"),
                ..Flags::default()
            },
            Flags {
                exchange_protocols: Some("eas"),
                allow_qualification_eas: Some("1"),
                ..Flags::default()
            },
            Flags {
                exchange_protocols: Some("oab"),
                allow_qualification_oab: Some("1"),
                ..Flags::default()
            },
            Flags {
                erp_routes: true,
                ..Flags::default()
            },
        ] {
            assert!(validate(flags, READY).is_ok());
            for bindings in [
                Bindings {
                    http_enabled: false,
                    ..READY
                },
                Bindings {
                    request_pool_configured: false,
                    ..READY
                },
                Bindings {
                    tls_key_bound: false,
                    ..READY
                },
            ] {
                assert!(validate(flags, bindings).is_err());
            }
        }
    }

    #[test]
    fn erp_requires_both_rollout_and_explicit_route_request() {
        let flags = Flags {
            erp_routes: true,
            ..Flags::default()
        };
        let pending = Bindings {
            erp_rollout_approved: false,
            ..READY
        };
        assert_eq!(
            validate(flags, pending),
            Err("ERP routes require explicit rollout approval")
        );
        assert_eq!(validate(Flags::default(), READY), Ok(Admission::default()));
        assert_eq!(
            validate(flags, READY),
            Ok(Admission {
                erp_routes: true,
                ..Admission::default()
            })
        );
    }

    #[test]
    fn sidecar_modes_are_exclusive_and_require_independent_evidence() {
        for mask in 0_u8..8 {
            let flags = Flags {
                sidecar: SidecarFlags {
                    shadow: mask & 1 != 0,
                    canary: mask & 2 != 0,
                    enabled: mask & 4 != 0,
                },
                ..Flags::default()
            };
            let expected = match mask {
                0 => SidecarMode::Disabled,
                1 => SidecarMode::Shadow,
                2 => SidecarMode::Canary,
                4 => SidecarMode::Enabled,
                _ => {
                    assert_eq!(
                        validate(flags, READY),
                        Err("conflicting sidecar admission flags")
                    );
                    continue;
                }
            };
            assert_eq!(
                validate(flags, READY),
                Ok(Admission {
                    sidecar: expected,
                    ..Admission::default()
                })
            );
            for bindings in [
                Bindings {
                    sidecar_server_eligible: false,
                    ..READY
                },
                Bindings {
                    sidecar_qualified: false,
                    ..READY
                },
                Bindings {
                    sidecar_secret_bound: false,
                    ..READY
                },
            ] {
                assert_eq!(validate(flags, bindings).is_ok(), mask == 0);
            }
        }
    }

    #[test]
    fn whole_snapshot_is_deterministic_and_refusals_are_atomic() {
        let expected = Admission {
            eas: true,
            oab: true,
            erp_routes: true,
            sidecar: SidecarMode::Canary,
        };
        let missing = Bindings {
            sidecar_secret_bound: false,
            ..READY
        };
        let owner = Bindings {
            owner_dsn_present: true,
            ..missing
        };
        for protocols in [
            "eas,oab",
            "oab , eas",
            "ews, eas, autodiscover, mapi_http, oab",
        ] {
            let flags = Flags {
                exchange_protocols: Some(protocols),
                ..all_requested()
            };
            assert_eq!(validate(flags, READY), Ok(expected));
            assert_eq!(
                validate(flags, missing),
                Err("sidecar requires a service secret binding")
            );
            assert_eq!(validate(flags, owner), Err(OWNER_FORBIDDEN));
            assert_eq!(validate(flags, READY), Ok(expected));
        }
        assert_eq!(validate(Flags::default(), owner), Err(OWNER_FORBIDDEN));
    }
}
