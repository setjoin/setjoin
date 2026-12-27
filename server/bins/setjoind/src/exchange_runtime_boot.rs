//! Optional library preflight for a dedicated TLS Exchange service host.
//! The live runtime does not call this helper. It resolves protocol flags for
//! the shared gateway without enforcing this helper's service requirements.
//!
//! An integrating caller must use `prepare` in place of the runtime flag override
//! after TLS activation and certificate loading. On success with enabled flags
//! it takes the HTTPS listener and clears the options' flags. The caller must
//! serve that listener separately and keep Exchange off the plaintext gateway.
#![forbid(unsafe_code)]

use std::env::VarError;
use std::future::Future;
use std::sync::Arc;

use setjoin_authz::auth_authority::AuthAuthority;
use setjoin_http_adapters::exchange_protocol_router::ProtocolSurfaceFlags;
use setjoin_tls::Frontend;
use tokio::net::TcpListener;

use crate::exchange_service_host::{ExchangeBackend, ServiceExchangeHostProvider};
use crate::runtime::RuntimeOptions;
use crate::{parse_exchange_protocols, ExchangeHostProvider, Gateway};

const PROTOCOLS: &str = "SETJOIN_EXCHANGE_PROTOCOLS";

fn resolve(
    setting: Result<String, VarError>,
    configured: ProtocolSurfaceFlags,
) -> Result<ProtocolSurfaceFlags, String> {
    match setting {
        Ok(raw) => parse_exchange_protocols(Some(&raw)),
        Err(VarError::NotPresent) => Ok(configured),
        Err(VarError::NotUnicode(_)) => Err(format!("{PROTOCOLS} must be UTF-8")),
    }
}

#[derive(Clone, Copy, Default)]
struct Wiring {
    http: bool,
    https_listener: bool,
    tls_frontend: bool,
    authority: bool,
    backend: bool,
}

fn validate_gateway(flags: ProtocolSurfaceFlags, wiring: Wiring) -> Result<(), String> {
    if flags == ProtocolSurfaceFlags::default() {
        return Ok(());
    }
    if !wiring.http {
        return Err(format!("{PROTOCOLS} requires the HTTP subsystem"));
    }
    if !wiring.https_listener || !wiring.tls_frontend {
        return Err(format!(
            "{PROTOCOLS} requires an activated HTTPS listener and TLS frontend"
        ));
    }
    if !wiring.authority {
        return Err(format!("{PROTOCOLS} requires an auth authority"));
    }
    if !wiring.backend {
        return Err(format!("{PROTOCOLS} requires an Exchange service backend"));
    }
    // ServiceExchangeHostProvider::authenticate cannot authorize these
    // endpoints. Never silently mount just the supported subset of a list.
    if flags.eas || flags.oab || flags.drive_git {
        return Err(format!(
            "{PROTOCOLS} requires full-request dispatch for eas, oab and drive_git"
        ));
    }
    Ok(())
}

type BindAuthority =
    Box<dyn FnOnce(Arc<dyn AuthAuthority>) -> Arc<dyn ExchangeHostProvider> + Send>;

/// A provider alone cannot prove that its optional backend is present.
/// Erase the concrete backend type only after capturing a real backend.
pub struct ServiceBackend(BindAuthority);

impl ServiceBackend {
    pub fn new<B: ExchangeBackend + 'static>(backend: Arc<B>) -> Self {
        Self(Box::new(move |authority| {
            Arc::new(ServiceExchangeHostProvider::new(
                Some(authority),
                Some(backend),
            ))
        }))
    }
}

pub struct ExchangeRuntimeBoot {
    flags: ProtocolSurfaceFlags,
    provider: Arc<dyn ExchangeHostProvider>,
    listener: TcpListener,
    frontend: Arc<Frontend>,
}

impl ExchangeRuntimeBoot {
    /// Resolve the environment once in place of the runtime's flag override.
    /// An absent setting preserves explicit options, which default to all off.
    /// On refusal leave the sockets and options untouched.
    pub fn prepare(
        options: &mut RuntimeOptions,
        frontend: Option<&Arc<Frontend>>,
        backend: Option<ServiceBackend>,
    ) -> Result<Option<Self>, String> {
        let flags = resolve(std::env::var(PROTOCOLS), options.exchange_protocols)?;
        validate_gateway(
            flags,
            Wiring {
                http: options.subsystems.http,
                https_listener: options.activated.https.is_some(),
                tls_frontend: frontend.is_some(),
                authority: options.auth_authority.is_some(),
                backend: backend.is_some(),
            },
        )?;
        if flags == ProtocolSurfaceFlags::default() {
            return Ok(None);
        }
        let (Some(authority), Some(backend), Some(frontend)) =
            (options.auth_authority.clone(), backend, frontend)
        else {
            return Err(format!("{PROTOCOLS} missing service wiring"));
        };
        let listener = options
            .activated
            .https
            .take()
            .ok_or("missing HTTPS listener")?;
        options.exchange_protocols = ProtocolSurfaceFlags::default();
        Ok(Some(Self {
            flags,
            provider: (backend.0)(authority),
            listener,
            frontend: frontend.clone(),
        }))
    }

    /// Configure only the TLS copy. A forwarded scheme on the plaintext
    /// gateway must never make Exchange available on that listener.
    pub async fn serve_until(self, gateway: Gateway, shutdown: impl Future<Output = ()>) {
        gateway
            .with_exchange_protocols(self.flags)
            .with_exchange_host_provider(self.provider)
            .serve_tls_until(self.listener, self.frontend, shutdown)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READY: Wiring = Wiring {
        http: true,
        https_listener: true,
        tls_frontend: true,
        authority: true,
        backend: true,
    };

    #[test]
    fn absent_by_default_requires_no_services_or_tls() {
        let flags = resolve(Err(VarError::NotPresent), ProtocolSurfaceFlags::default()).unwrap();
        assert_eq!(flags, ProtocolSurfaceFlags::default());
        assert_eq!(validate_gateway(flags, Wiring::default()), Ok(()));
        assert_eq!(validate_gateway(flags, READY), Ok(()));
    }

    #[test]
    fn explicit_options_survive_absence_but_never_bypass_checks() {
        let options = ProtocolSurfaceFlags {
            ews: true,
            ..Default::default()
        };
        let flags = resolve(Err(VarError::NotPresent), options).unwrap();
        assert_eq!(flags, options);
        assert!(validate_gateway(flags, Wiring::default()).is_err());
        let override_flags = resolve(Ok(" autodiscover , mapi_http ".into()), options).unwrap();
        assert_eq!(
            override_flags,
            ProtocolSurfaceFlags {
                autodiscover: true,
                mapi_http: true,
                ..Default::default()
            }
        );
        assert_eq!(validate_gateway(override_flags, READY), Ok(()));
    }

    #[test]
    fn invalid_settings_never_fall_back_to_configured_protocols() {
        for raw in [
            "",
            " ",
            ",ews",
            "ews,",
            "ews, ,oab",
            "ews, ews",
            "EWS",
            "all,ews",
            "ews,all",
            "off",
            "ews,unrecognized-input",
        ] {
            let error = resolve(Ok(raw.into()), ProtocolSurfaceFlags::ALL).unwrap_err();
            assert!(error.contains(PROTOCOLS), "{raw:?}: {error}");
            assert!(!error.contains("unrecognized-input"));
        }
    }

    #[test]
    fn non_unicode_setting_is_fatal_and_redacted() {
        use std::ffi::OsString;
        #[cfg(unix)]
        let invalid = {
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(vec![0xff])
        };
        #[cfg(windows)]
        let invalid = {
            use std::os::windows::ffi::OsStringExt;
            OsString::from_wide(&[0xd800])
        };
        assert!(invalid.to_str().is_none());
        assert_eq!(
            resolve(
                Err(VarError::NotUnicode(invalid)),
                ProtocolSurfaceFlags::ALL
            ),
            Err("SETJOIN_EXCHANGE_PROTOCOLS must be UTF-8".into())
        );
    }

    #[test]
    fn every_enabled_surface_requires_the_complete_transport_and_service() {
        for raw in [
            "autodiscover",
            "ews",
            "mapi_http",
            "eas",
            "oab",
            "drive_git",
            "all",
        ] {
            let flags = resolve(Ok(raw.into()), ProtocolSurfaceFlags::default()).unwrap();
            for (wiring, reason) in [
                (
                    Wiring {
                        http: false,
                        ..READY
                    },
                    "HTTP subsystem",
                ),
                (
                    Wiring {
                        https_listener: false,
                        ..READY
                    },
                    "HTTPS",
                ),
                (
                    Wiring {
                        tls_frontend: false,
                        ..READY
                    },
                    "TLS frontend",
                ),
                (
                    Wiring {
                        authority: false,
                        ..READY
                    },
                    "auth authority",
                ),
                (
                    Wiring {
                        backend: false,
                        ..READY
                    },
                    "service backend",
                ),
            ] {
                let error = validate_gateway(flags, wiring).unwrap_err();
                assert!(error.contains(reason), "{raw}: {error}");
            }
        }
    }

    #[test]
    fn gateway_admits_only_fully_supported_combinations() {
        let names = [
            "autodiscover",
            "ews",
            "mapi_http",
            "eas",
            "oab",
            "drive_git",
        ];
        for mask in 1..(1 << names.len()) {
            let selected: Vec<_> = names
                .iter()
                .copied()
                .enumerate()
                .filter_map(|(index, name)| (mask & (1 << index) != 0).then_some(name))
                .collect();
            let flags = resolve(Ok(selected.join(",")), ProtocolSurfaceFlags::default()).unwrap();
            let result = validate_gateway(flags, READY);
            if selected
                .iter()
                .any(|name| matches!(*name, "eas" | "oab" | "drive_git"))
            {
                assert!(result.unwrap_err().contains("full-request dispatch"));
            } else {
                assert_eq!(result, Ok(()), "{selected:?}");
            }
        }
        let all = resolve(Ok(" all ".into()), ProtocolSurfaceFlags::default()).unwrap();
        assert_eq!(all, ProtocolSurfaceFlags::ALL);
        assert!(validate_gateway(all, READY)
            .unwrap_err()
            .contains("full-request dispatch"));
    }
}
