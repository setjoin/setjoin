//! Exchange startup after TLS activation and certificate loading. Enabled
//! protocols and their service provider belong exclusively to the HTTPS copy.
#![forbid(unsafe_code)]

use std::env::VarError;
use std::future::Future;
use std::sync::Arc;

use setjoin_admin_adapters::exchange_protocols_admin::{BackendHealth, Surface};
use setjoin_authz::auth_authority::AuthAuthority;
use setjoin_http_adapters::exchange_protocol_router::ProtocolSurfaceFlags;
use setjoin_tls::Frontend;
use tokio::net::TcpListener;

use crate::exchange_backend::ProductionExchangeBackend;
use crate::exchange_protocols::BoundProvider;
use crate::exchange_protocols_admin_http::{self, HealthProbe};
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
pub struct ServiceBackend {
    bind: BindAuthority,
    probe: Option<Arc<HealthProbe>>,
}

impl ServiceBackend {
    pub fn new<B: ExchangeBackend + 'static>(backend: Arc<B>) -> Self {
        Self {
            bind: Box::new(move |authority| {
                Arc::new(ServiceExchangeHostProvider::new(
                    Some(authority),
                    Some(backend),
                ))
            }),
            probe: None,
        }
    }

    /// Read current, nonblocking evidence from the same backend as dispatch.
    /// Return Unavailable for unbound surfaces or missing or stale observations.
    pub fn with_health_probe<B: ExchangeBackend + 'static>(
        backend: Arc<B>,
        probe: fn(&B, Surface) -> BackendHealth,
    ) -> Self {
        let mut service = Self::new(backend.clone());
        service.probe = Some(Arc::new(move |surface| probe(&backend, surface)));
        service
    }
}

pub struct ExchangeRuntimeBoot {
    flags: ProtocolSurfaceFlags,
    provider: BoundProvider,
    probe: Option<Arc<HealthProbe>>,
    listener: TcpListener,
    frontend: Arc<Frontend>,
}

impl ExchangeRuntimeBoot {
    /// Resolve the environment once before starting any listeners.
    /// An absent setting preserves explicit options, which default to all off.
    /// On refusal leave the sockets and options untouched.
    pub fn prepare(
        options: &mut RuntimeOptions,
        frontend: Option<&Arc<Frontend>>,
        backend: Option<ServiceBackend>,
    ) -> Result<Option<Self>, String> {
        Self::prepare_with_setting(options, frontend, backend, std::env::var(PROTOCOLS))
    }

    fn prepare_with_setting(
        options: &mut RuntimeOptions,
        frontend: Option<&Arc<Frontend>>,
        backend: Option<ServiceBackend>,
        setting: Result<String, VarError>,
    ) -> Result<Option<Self>, String> {
        let flags = resolve(setting, options.exchange_protocols)?;
        validate_gateway(
            flags,
            Wiring {
                http: options.subsystems.http,
                https_listener: options.activated.https.is_some(),
                tls_frontend: frontend.is_some(),
                authority: options.auth_authority.is_some(),
                backend: backend.is_some() || options.tx_factory.is_some(),
            },
        )?;
        if flags == ProtocolSurfaceFlags::default() {
            return Ok(None);
        }
        let (Some(authority), Some(frontend)) = (options.auth_authority.clone(), frontend) else {
            return Err(format!("{PROTOCOLS} missing service wiring"));
        };
        let (provider, probe) = match backend {
            Some(service) => (
                BoundProvider::Explicit((service.bind)(authority)),
                service.probe,
            ),
            None => {
                let factory = options
                    .tx_factory
                    .as_ref()
                    .ok_or("missing Exchange request pool")?;
                let backend = ProductionExchangeBackend::new(factory, flags)?;
                (BoundProvider::Mailbox(Arc::new(backend)), None)
            }
        };
        let listener = options
            .activated
            .https
            .take()
            .ok_or("missing HTTPS listener")?;
        options.exchange_protocols = ProtocolSurfaceFlags::default();
        Ok(Some(Self {
            flags,
            provider,
            probe,
            listener,
            frontend: frontend.clone(),
        }))
    }

    pub(crate) fn bind_routes(&self, routes: &mut crate::RouteTable) -> Result<(), String> {
        if matches!(self.provider, BoundProvider::Mailbox(_)) && routes.policy_gate.is_none() {
            return Err(format!("{PROTOCOLS} requires the HTTP policy gate"));
        }
        if let Some(probe) = &self.probe {
            exchange_protocols_admin_http::bind_probe(routes, self.flags, Arc::downgrade(probe));
        }
        Ok(())
    }

    /// Configure only the TLS copy. A forwarded scheme on the plaintext
    /// gateway must never make Exchange available on that listener.
    pub async fn serve_until(self, gateway: Gateway, shutdown: impl Future<Output = ()>) {
        // The shared route table must not keep a stopped service healthy.
        let _probe = self.probe;
        gateway
            .with_exchange_protocols(self.flags)
            .with_bound_exchange(self.provider)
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

    fn http_options() -> RuntimeOptions {
        RuntimeOptions::new(
            setjoin_boot::Subsystems {
                http: true,
                ..setjoin_boot::Subsystems::NONE
            },
            crate::activation::Activated::default(),
            crate::activation::SdNotify::from_socket(None),
            tokio_util::sync::CancellationToken::new(),
            Arc::new(setjoin_boot::BootPosture::bare()),
        )
    }

    #[tokio::test]
    async fn absent_by_default_requires_no_services_or_tls() {
        let mut options = http_options();
        let off = |options: &mut RuntimeOptions| {
            ExchangeRuntimeBoot::prepare_with_setting(
                options,
                None,
                None,
                Err(VarError::NotPresent),
            )
        };
        assert!(off(&mut options).unwrap().is_none());
        assert_eq!(options.exchange_protocols, ProtocolSurfaceFlags::default());

        // Existing HTTPS stays with the ordinary gateway.
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        options.activated.https = Some(listener);
        assert!(off(&mut options).unwrap().is_none());
        assert_eq!(options.activated.https.unwrap().local_addr().unwrap(), addr);
    }

    #[tokio::test]
    async fn live_startup_cancels_before_serving_exchange_on_plain_http() {
        use crate::configuration::{Runtime, Settings};
        let settings = Settings::load_ordered(&[]).unwrap();
        let config = Arc::new(Runtime::new_ordered(Vec::new(), settings).unwrap());
        let mut options = http_options();
        let stop = options.shutdown.clone();
        options.exchange_protocols.ews = true;
        options.activated.http = Some(
            TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap(),
        );
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            Box::pin(crate::runtime::run_with_options(config, options)),
        )
        .await
        .expect("startup must refuse plaintext Exchange")
        .unwrap_err();
        assert!(
            error.contains(PROTOCOLS) && error.contains("HTTPS"),
            "{error}"
        );
        assert!(stop.is_cancelled());
    }

    #[tokio::test]
    async fn enabled_boot_refuses_missing_tls_authority_and_concrete_backend() {
        use setjoin_authz::auth_authority::RemoteAuthAuthority;
        let mut options = http_options();
        options.exchange_protocols.ews = true;
        let refused =
            |options: &mut RuntimeOptions, frontend: Option<&Arc<Frontend>>, reason: &str| {
                let result = ExchangeRuntimeBoot::prepare_with_setting(
                    options,
                    frontend,
                    None,
                    Err(VarError::NotPresent),
                );
                assert!(matches!(result, Err(message) if message.contains(reason)));
                assert!(options.exchange_protocols.ews);
            };
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        options.activated.https = Some(listener);
        refused(&mut options, None, "TLS frontend");

        setjoin_tls::install_default_provider();
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("TLS_CERT"), pair.cert.pem()).unwrap();
        std::fs::write(dir.path().join("TLS_KEY"), pair.signing_key.serialize_pem()).unwrap();
        let frontend = Frontend::from_env(&|name| match name {
            "TLS_CERT" | "TLS_KEY" => Some(dir.path().join(name).display().to_string()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        refused(&mut options, Some(&frontend), "auth authority");
        let authority =
            Arc::new(RemoteAuthAuthority::new("https://auth.invalid", None, "", None).unwrap());
        options.auth_authority = Some(authority.clone());
        options.exchange_host_provider = Some(Arc::new(crate::AuthAuthorityProtocolHost::new(
            Some(authority),
        )));
        refused(&mut options, Some(&frontend), "service backend");
        assert_eq!(options.activated.https.unwrap().local_addr().unwrap(), addr);
    }

    #[test]
    fn explicit_options_survive_absence_but_never_bypass_checks() {
        let default = resolve(Err(VarError::NotPresent), ProtocolSurfaceFlags::default()).unwrap();
        assert_eq!(validate_gateway(default, Wiring::default()), Ok(()));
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
