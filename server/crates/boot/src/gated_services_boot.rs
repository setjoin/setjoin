//! Pre-listener checks for Exchange qualification (#1550), ERP routes (#1967)
//! and a host-selected sidecar (#1536). Validate one snapshot before mounting
//! anything. Admission never starts an engine or grants tenant access.
//!
//! Exchange uses the gateway's environment settings. ERP and sidecar requests
//! come from explicit host options and default off. The host still verifies
//! the HTTPS listener, authority, production backend and policy gate, and
//! enforces CompanyTx and per-domain authorization on each request.

use crate::{startup_guard::OWNER_FORBIDDEN, Subsystems};
use std::collections::BTreeSet;
use std::ffi::OsString;

const PROTOCOLS: &str = "SETJOIN_EXCHANGE_PROTOCOLS";
const ALLOW_EAS: &str = "SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS";
const ALLOW_OAB: &str = "SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB";

/// Only explicit protocol selection can request EAS or OAB. Preserve absence
/// separately from an empty setting.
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
    if flags.allow_qualification_eas != eas.then_some("1") {
        return Err("select eas and SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS=1 together");
    }
    if flags.allow_qualification_oab != oab.then_some("1") {
        return Err("select oab and SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB=1 together");
    }
    if flags.erp_routes && !bindings.erp_rollout_approved {
        return Err("ERP routes require explicit rollout approval");
    }
    if eas || oab || flags.erp_routes {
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

pub(super) fn check_exchange_env(subsystems: Subsystems) -> Result<(), &'static str> {
    check_exchange(subsystems, |key| std::env::var_os(key))
}

// Run before either bare-boot shortcut. The legacy subsystem path retains
// its separate maintenance contract when no Exchange settings are present.
fn check_exchange(
    subsystems: Subsystems,
    read: impl Fn(&str) -> Option<OsString>,
) -> Result<(), &'static str> {
    let protocols = read(PROTOCOLS);
    let eas = read(ALLOW_EAS);
    let oab = read(ALLOW_OAB);
    if protocols.is_none() && eas.is_none() && oab.is_none() {
        return Ok(());
    }
    if read("DB_OWNER_DSN").is_some() {
        return Err(OWNER_FORBIDDEN);
    }
    let decode = |value: Option<OsString>| {
        value
            .map(OsString::into_string)
            .transpose()
            .map_err(|_| "Exchange settings must be valid UTF-8")
    };
    let protocols = decode(protocols)?;
    let eas = decode(eas)?;
    let oab = decode(oab)?;
    let flags = Flags {
        exchange_protocols: protocols.as_deref(),
        allow_qualification_eas: eas.as_deref(),
        allow_qualification_oab: oab.as_deref(),
        ..Flags::default()
    };
    let bindings = Bindings {
        http_enabled: subsystems.http,
        request_pool_configured: configured(read("DB_DSN")),
        tls_key_bound: tls_pair_bound(read),
        ..Bindings::default()
    };
    validate(flags, bindings).map(|_| ())
}

fn configured(value: Option<OsString>) -> bool {
    value
        .as_deref()
        .and_then(|s| s.to_str())
        .is_some_and(|s| !s.trim().is_empty())
}

// HostConfig can publish both spellings of a pair. Require them to agree
// and never splice primary and fallback settings. TLS loads and verifies PEM.
fn tls_pair_bound(read: impl Fn(&str) -> Option<OsString>) -> bool {
    let primary = (read("TLS_CERT"), read("TLS_KEY"));
    let fallback = (read("TLS_CERT_FILE"), read("TLS_KEY_FILE"));
    let (cert, key) = match (primary, fallback) {
        ((None, None), pair) | (pair, (None, None)) => pair,
        (pair, alias) if pair == alias => pair,
        _ => return false,
    };
    configured(cert) && configured(key)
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
    fn bindings_never_enable_services() {
        for bindings in [Bindings::default(), READY] {
            for exchange_protocols in [None, Some("autodiscover,ews,mapi_http")] {
                let flags = Flags {
                    exchange_protocols,
                    ..Flags::default()
                };
                assert_eq!(validate(flags, bindings), Ok(Admission::default()));
            }
        }
    }

    #[test]
    fn exchange_requires_exact_independent_opt_ins() {
        for (protocols, expected_eas, expected_oab) in [
            (None, None, None),
            (Some("eas"), Some("1"), None),
            (Some("oab"), None, Some("1")),
            (Some(" oab , eas "), Some("1"), Some("1")),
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
                    if (allow_qualification_eas, allow_qualification_oab)
                        == (expected_eas, expected_oab)
                    {
                        assert_eq!(
                            result,
                            Ok(Admission {
                                eas: expected_eas.is_some(),
                                oab: expected_oab.is_some(),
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

    #[test]
    fn tls_aliases_must_agree_and_bind_nonblank_values() {
        for (alias, expected) in [("key", true), ("other", false), ("", false), ("  ", false)] {
            let bound = tls_pair_bound(|name| match name {
                "TLS_CERT" | "TLS_CERT_FILE" => Some("cert".into()),
                "TLS_KEY" => Some("key".into()),
                "TLS_KEY_FILE" => Some(alias.into()),
                _ => None,
            });
            assert_eq!(bound, expected);
        }
        for value in ["", " ", "\t"] {
            assert!(!tls_pair_bound(|_| Some(value.into())));
        }
    }

    #[test]
    fn environment_checks_run_before_bare_boot_and_do_not_mix_tls_pairs() {
        assert_eq!(check_exchange(Subsystems::NONE, |_| None), Ok(()));
        let check = |subsystems, names: &[&str]| {
            check_exchange(subsystems, |key| match key {
                PROTOCOLS => Some("oab".into()),
                ALLOW_OAB => Some("1".into()),
                "DB_OWNER_DSN" if names.contains(&key) => Some(OsString::new()),
                _ => names.contains(&key).then(|| OsString::from(key)),
            })
        };
        let primary = ["DB_DSN", "TLS_CERT", "TLS_KEY"];
        let fallback = ["DB_DSN", "TLS_CERT_FILE", "TLS_KEY_FILE"];
        assert_eq!(check(Subsystems::ALL, &primary), Ok(()));
        assert_eq!(check(Subsystems::ALL, &fallback), Ok(()));
        assert!(check(Subsystems::NONE, &primary).is_err());
        assert_eq!(
            check(Subsystems::ALL, &["DB_OWNER_DSN"]),
            Err(OWNER_FORBIDDEN)
        );
        for names in [
            &["TLS_CERT", "TLS_KEY"][..],
            &["DB_DSN", "TLS_CERT"],
            &["DB_DSN", "TLS_KEY"],
            &["DB_DSN", "TLS_CERT", "TLS_KEY_FILE"],
            &["DB_DSN", "TLS_CERT_FILE", "TLS_KEY_FILE", "TLS_KEY"],
        ] {
            assert!(check(Subsystems::ALL, names).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_is_never_treated_as_absent() {
        use std::os::unix::ffi::OsStringExt;
        for name in [
            PROTOCOLS,
            ALLOW_EAS,
            ALLOW_OAB,
            "DB_OWNER_DSN",
            "DB_DSN",
            "TLS_KEY",
            "TLS_CERT",
        ] {
            let result = check_exchange(Subsystems::ALL, |key| match key {
                k if k == name => Some(OsString::from_vec(vec![255])),
                PROTOCOLS => Some("eas".into()),
                ALLOW_EAS => Some("1".into()),
                "TLS_KEY" | "TLS_CERT" | "DB_DSN" => Some(key.into()),
                _ => None,
            });
            assert!(result.is_err());
        }
    }
}
