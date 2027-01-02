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
use crate::exchange_service_host::{ExchangeBackend, ExchangeService, ServiceExchangeHostProvider};
use crate::runtime::RuntimeOptions;
use crate::{parse_exchange_protocols, Gateway};

const PROTOCOLS: &str = "SETJOIN_EXCHANGE_PROTOCOLS";
const ALLOW_EAS: &str = "SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_EAS";
const ALLOW_OAB: &str = "SETJOIN_EXCHANGE_ALLOW_QUALIFICATION_OAB";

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
    service_backend: bool,
    request_pool: bool,
}

fn validate_gateway(flags: ProtocolSurfaceFlags, wiring: Wiring) -> Result<(), String> {
    if flags == ProtocolSurfaceFlags::default() {
        return Ok(());
    }
    if !wiring.http {
        return Err(format!("{PROTOCOLS} requires the HTTP subsystem"));
    }
    if !wiring.https_listener {
        return Err(format!("{PROTOCOLS} requires an activated HTTPS listener"));
    }
    if !wiring.tls_frontend {
        return Err(format!(
            "{PROTOCOLS} requires a loaded TLS frontend for HTTPS"
        ));
    }
    if !wiring.authority {
        return Err(format!("{PROTOCOLS} requires an auth authority"));
    }
    if !wiring.request_pool && !wiring.service_backend {
        return Err(format!(
            "{PROTOCOLS} requires an Exchange service backend (configure the DB_DSN request pool)"
        ));
    }
    if flags.drive_git {
        return Err(format!("{PROTOCOLS} cannot mount drive_git"));
    }
    if (flags.eas || flags.oab) && wiring.service_backend {
        return Err(format!(
            "{PROTOCOLS} eas/oab qualification requires the production Exchange backend \
             with the DB_DSN request pool. Remove the injected service backend"
        ));
    }
    Ok(())
}

type BindAuthority = Box<dyn FnOnce(Arc<dyn AuthAuthority>) -> Arc<dyn ExchangeService> + Send>;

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
        Self::prepare_with_env(options, frontend, backend, |name| std::env::var(name))
    }

    fn prepare_with_env(
        options: &mut RuntimeOptions,
        frontend: Option<&Arc<Frontend>>,
        backend: Option<ServiceBackend>,
        get: impl Fn(&str) -> Result<String, VarError>,
    ) -> Result<Option<Self>, String> {
        let setting = get(PROTOCOLS);
        let explicit = setting.is_ok();
        let flags = resolve(setting, options.exchange_protocols)?;
        validate_gateway(
            flags,
            Wiring {
                http: options.subsystems.http,
                https_listener: options.activated.https.is_some(),
                // Frontend loads certificates and admits only TLS 1.2/1.3.
                tls_frontend: frontend.is_some(),
                authority: options.auth_authority.is_some(),
                service_backend: backend.is_some() || options.exchange_backend.is_some(),
                request_pool: options.tx_factory.is_some(),
            },
        )?;
        if flags == ProtocolSurfaceFlags::default() {
            return Ok(None);
        }
        if options.exchange_host_provider.is_some() {
            return Err(format!(
                "{PROTOCOLS} cannot use a header-only provider. Configure a full-request backend"
            ));
        }
        if backend.is_some() && options.exchange_backend.is_some() {
            return Err(format!(
                "{PROTOCOLS} received two Exchange service backends"
            ));
        }
        for (enabled, name, gate) in [(flags.eas, "eas", ALLOW_EAS), (flags.oab, "oab", ALLOW_OAB)]
        {
            if !enabled {
                continue;
            }
            if !explicit {
                return Err(format!(
                    "{name} qualification requires explicit selection in {PROTOCOLS} and {gate}=1"
                ));
            }
            match get(gate) {
                Ok(value) if value == "1" => {}
                Err(VarError::NotUnicode(_)) => return Err(format!("{gate} must be UTF-8")),
                _ => {
                    return Err(format!(
                        "{PROTOCOLS} {name} qualification requires {gate}=1"
                    ))
                }
            }
        }
        let (Some(authority), Some(frontend)) = (options.auth_authority.clone(), frontend) else {
            return Err(format!("{PROTOCOLS} missing service wiring"));
        };
        let (provider, probe) = match backend.or_else(|| options.exchange_backend.take()) {
            Some(service) => (
                BoundProvider::Service((service.bind)(authority)),
                service.probe,
            ),
            None => {
                let factory = options
                    .tx_factory
                    .as_ref()
                    .ok_or("Exchange requires the DB_DSN request pool")?;
                let hostname = flags
                    .autodiscover
                    .then(|| get("HOSTNAME").map_err(|_| "Autodiscover requires HOSTNAME"))
                    .transpose()?;
                let backend =
                    ProductionExchangeBackend::new(factory, hostname.map(|host| (host, flags)))?;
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

    /// Validates and attaches an isolated owner-only trial host strictly to
    /// the production `Mailbox` provider over HTTPS. Custom `BoundProvider::Service`
    /// injection is explicitly refused.
    pub fn attach_isolated_trial(
        &mut self,
        host: &crate::exchange_trial_host::IsolatedTrialHost,
    ) -> Result<(), String> {
        crate::exchange_trial_host::refuse_service_provider_for_trial(&self.provider)?;
        let BoundProvider::Mailbox(core_backend) = &self.provider else {
            return Err("isolated trial requires BoundProvider::Mailbox".into());
        };
        if core_backend.isolated_trial().is_some() {
            return Err("isolated trial already attached".into());
        }
        let updated = core_backend
            .as_ref()
            .clone_with_isolated_trial(host.runtime().clone())?;
        self.provider = BoundProvider::Mailbox(Arc::new(updated));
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
    use crate::exchange_service_host::ServiceGrant;
    use crate::exchange_tls;
    use setjoin_authz::{
        auth_authority::{AuthFuture, AuthKeySource, RemoteAuthAuthority},
        policy_gate::PolicyGate,
        principals::TxFactory,
    };
    use setjoin_contracts::ids::ActorId;
    use setjoin_http_adapters::{exchange_protocol_router::Endpoint, RequestContext};

    const READY: Wiring = Wiring {
        http: true,
        https_listener: true,
        tls_frontend: true,
        authority: true,
        service_backend: false,
        request_pool: true,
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
            ExchangeRuntimeBoot::prepare_with_env(options, None, None, |_| {
                Err(VarError::NotPresent)
            })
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
        let mut options = http_options();
        options.exchange_protocols.ews = true;
        let refused =
            |options: &mut RuntimeOptions, frontend: Option<&Arc<Frontend>>, reason: &str| {
                let result = ExchangeRuntimeBoot::prepare_with_env(options, frontend, None, |_| {
                    Err(VarError::NotPresent)
                });
                assert!(matches!(result, Err(message) if message.contains(reason)));
                assert!(options.exchange_protocols.ews);
            };
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        options.activated.https = Some(listener);
        refused(&mut options, None, "TLS frontend");

        let (frontend, _) = exchange_tls::frontend();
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

    async fn production_options() -> RuntimeOptions {
        let mut options = http_options();
        options.activated.https = Some(
            TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap(),
        );
        options.auth_authority = Some(Arc::new(
            RemoteAuthAuthority::new("https://auth.invalid", None, "", None).unwrap(),
        ));
        // Construct the real backend with a lazy pool. Boot must do no I/O on it.
        options.tx_factory = Some(TxFactory::new(
            setjoin_pg::AppPool::from_dsn("user=setjoin_app", 1).unwrap(),
        ));
        options
    }

    fn environment<'a>(
        vars: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Result<String, VarError> + 'a {
        move |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
                .ok_or(VarError::NotPresent)
        }
    }

    #[tokio::test]
    async fn production_selection_is_opt_in_and_requires_a_policy_gate() {
        use setjoin_http_adapters::http_gate::PolicyGateHttpAdapter;

        let (frontend, _) = exchange_tls::frontend();
        for selection in ["ews", "mapi_http", "eas", "oab", "ews,mapi_http,eas,oab"] {
            let mut options = production_options().await;
            let prepare = |options: &mut RuntimeOptions, vars: &[(&str, &str)]| {
                ExchangeRuntimeBoot::prepare_with_env(
                    options,
                    Some(&frontend),
                    None,
                    environment(vars),
                )
            };
            let gates = [(ALLOW_EAS, "1"), (ALLOW_OAB, "1")];
            assert!(prepare(&mut options, &gates).unwrap().is_none());
            let selected = [(PROTOCOLS, selection), gates[0], gates[1]];
            let factory = options.tx_factory.take().unwrap();
            assert!(matches!(
                prepare(&mut options, &selected),
                Err(error) if error.contains("DB_DSN")
            ));
            assert!(options.activated.https.is_some());
            options.tx_factory = Some(factory.clone());
            let boot = prepare(&mut options, &selected).unwrap().unwrap();
            assert_eq!(boot.flags.ews, selection.contains("ews"));
            assert_eq!(boot.flags.mapi_http, selection.contains("mapi_http"));
            assert_eq!(boot.flags.eas, selection.contains("eas"));
            assert_eq!(boot.flags.oab, selection.contains("oab"));
            assert!(!boot.flags.autodiscover && !boot.flags.drive_git);
            assert_eq!(options.exchange_protocols, ProtocolSurfaceFlags::default());
            assert!(options.activated.https.is_none());
            let mut routes = crate::RouteTable::default();
            assert!(boot
                .bind_routes(&mut routes)
                .unwrap_err()
                .contains("HTTP policy gate"));
            let keys = Arc::new(AuthKeySource::new(options.auth_authority.clone().unwrap()));
            let gate = PolicyGate::from_tx_factory(factory, keys, "mailserver");
            routes = routes.with_policy_gate(PolicyGateHttpAdapter::new(Arc::new(gate)));
            boot.bind_routes(&mut routes).unwrap();
        }
    }

    #[tokio::test]
    async fn injected_services_are_exclusive_and_cannot_qualify_eas_or_oab() {
        let (frontend, _) = exchange_tls::frontend();
        let mut options = production_options().await;
        let service = || ServiceBackend::new(Arc::new(TestBackend));
        let prepare = |options: &mut RuntimeOptions, selection: &str, backend| {
            ExchangeRuntimeBoot::prepare_with_env(
                options,
                Some(&frontend),
                backend,
                environment(&[(PROTOCOLS, selection), (ALLOW_EAS, "1"), (ALLOW_OAB, "1")]),
            )
        };
        options.exchange_host_provider = Some(Arc::new(crate::AuthAuthorityProtocolHost::new(
            options.auth_authority.clone(),
        )));
        assert!(matches!(
            prepare(&mut options, "ews,eas", None),
            Err(error) if error.contains("header-only")
        ));
        options.exchange_host_provider = None;
        options.exchange_backend = Some(service());
        for selection in ["ews,eas", "mapi_http,oab", "eas,oab"] {
            assert!(matches!(
                prepare(&mut options, selection, None),
                Err(error) if error.contains("production Exchange backend")
            ));
        }
        assert!(matches!(
            prepare(&mut options, "ews", Some(service())),
            Err(error) if error.contains("two Exchange service backends")
        ));
        assert!(options.activated.https.is_some());
        assert!(options.exchange_backend.is_some());
        options.tx_factory = None;
        let boot = prepare(&mut options, "ews,mapi_http", None)
            .unwrap()
            .unwrap();
        assert!(matches!(boot.provider, BoundProvider::Service(_)));
        assert!(boot.flags.ews && boot.flags.mapi_http && !boot.flags.eas && !boot.flags.oab);
        boot.bind_routes(&mut crate::RouteTable::default()).unwrap();
    }

    #[tokio::test]
    async fn qualification_requires_explicit_selection_tls_production_and_each_exact_gate() {
        let (frontend, _) = exchange_tls::frontend();
        for (protocol, gate, other) in
            [("eas", ALLOW_EAS, ALLOW_OAB), ("oab", ALLOW_OAB, ALLOW_EAS)]
        {
            let mut options = production_options().await;
            let selected = parse_exchange_protocols(Some(protocol)).unwrap();
            let prepare = |options: &mut RuntimeOptions, vars: &[(&str, &str)]| {
                ExchangeRuntimeBoot::prepare_with_env(
                    options,
                    Some(&frontend),
                    None,
                    environment(vars),
                )
            };
            let gate_only = [(gate, "1")];
            assert!(prepare(&mut options, &gate_only).unwrap().is_none());
            options.exchange_protocols = selected;
            assert!(prepare(&mut options, &gate_only).is_err());
            for vars in [
                vec![(PROTOCOLS, protocol)],
                vec![(PROTOCOLS, protocol), (other, "1")],
                vec![(PROTOCOLS, "ews,eas,oab"), (other, "1")],
                vec![(PROTOCOLS, protocol), (gate, "0")],
                vec![(PROTOCOLS, protocol), (gate, "true")],
                vec![(PROTOCOLS, protocol), (gate, " 1")],
            ] {
                let result = prepare(&mut options, &vars);
                assert!(
                    matches!(result, Err(message) if message.contains(gate)),
                    "{vars:?}"
                );
            }

            let enabled = [(PROTOCOLS, protocol), (gate, "1")];
            let listener = options.activated.https.take();
            assert!(prepare(&mut options, &enabled).is_err());
            options.activated.https = listener;
            let factory = options.tx_factory.take();
            assert!(prepare(&mut options, &enabled).is_err());
            options.tx_factory = factory;
            assert!(ExchangeRuntimeBoot::prepare_with_env(
                &mut options,
                None,
                None,
                environment(&enabled)
            )
            .is_err());
            let fake = ServiceBackend::new(Arc::new(TestBackend));
            assert!(ExchangeRuntimeBoot::prepare_with_env(
                &mut options,
                Some(&frontend),
                Some(fake),
                environment(&enabled)
            )
            .is_err());
            assert_eq!(options.exchange_protocols, selected);

            let boot = prepare(&mut options, &enabled).unwrap().unwrap();
            assert_eq!(boot.flags, selected);
            assert!(matches!(boot.provider, BoundProvider::Mailbox(_)));
            assert!(boot.bind_routes(&mut crate::RouteTable::default()).is_err());
            assert_eq!(options.exchange_protocols, ProtocolSurfaceFlags::default());
            assert!(options.activated.https.is_none());
        }
    }

    #[tokio::test]
    async fn autodiscover_rejects_invalid_wire_endpoints_before_taking_the_listener() {
        let (frontend, _) = exchange_tls::frontend();
        let mut options = production_options().await;
        let prepare = |options: &mut RuntimeOptions, hostname: &str| {
            ExchangeRuntimeBoot::prepare_with_env(
                options,
                Some(&frontend),
                None,
                environment(&[(PROTOCOLS, "autodiscover"), ("HOSTNAME", hostname)]),
            )
        };
        for hostname in [
            "",
            "mail..test",
            "127.0.0.1",
            "mail.0xff",
            "mail.LOCAL",
            "mail.internal",
        ] {
            assert!(
                matches!(prepare(&mut options, hostname), Err(message) if message.contains("HOSTNAME"))
            );
            assert!(options.activated.https.is_some());
        }
        assert!(prepare(&mut options, "mail.example.org").unwrap().is_some());
    }

    struct TestBackend;

    impl ExchangeBackend for TestBackend {
        type Host = crate::exchange_backend::AccountHost;

        fn resolve<'a>(
            &'a self,
            _: Endpoint<'a>,
            _: ActorId,
            _: &'a serde_json::Value,
            _: &'a RequestContext,
        ) -> AuthFuture<'a, Option<ServiceGrant<Self::Host>>> {
            Box::pin(async { None })
        }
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
                        request_pool: false,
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
    fn drive_git_blocks_the_entire_list_even_with_complete_wiring() {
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
            if flags.drive_git {
                assert!(result.unwrap_err().contains("drive_git"));
            } else {
                assert_eq!(result, Ok(()), "{selected:?}");
            }
        }
        let all = resolve(Ok(" all ".into()), ProtocolSurfaceFlags::default()).unwrap();
        assert_eq!(all, ProtocolSurfaceFlags::ALL);
        assert!(validate_gateway(all, READY)
            .unwrap_err()
            .contains("drive_git"));
    }

    #[tokio::test]
    async fn attach_isolated_trial_accepts_mailbox_once_and_refuses_service() {
        use crate::exchange_mapi_session::{
            AllowedIdentity, ExecutorError, FixtureSpec, FreshnessError, FreshnessEvidence,
            IdentityBinding, IsolatedMapiExecutor, SessionView, StagedOpOutcome,
            ValidatedIsolatedOp,
        };
        use crate::exchange_trial_host::{IsolatedTrialHost, TrialHostConfig};
        use setjoin_authz::auth_authority::AuthFuture;
        use setjoin_authz::policy_gate::{GateAdmission, ProtocolSurface};
        use setjoin_http_adapters::{Body, RequestContext};

        struct NoopGate;
        impl setjoin_http_adapters::http_gate::HttpPolicyGate for NoopGate {
            fn admit_http<'a>(
                &'a self,
                _request: &'a mut hyper::Request<Body>,
                _ctx: &'a RequestContext,
                _surface: ProtocolSurface,
                _require_bearer: bool,
            ) -> AuthFuture<'a, Result<Option<GateAdmission>, hyper::Response<Body>>> {
                Box::pin(async { Ok(None) })
            }

            fn check_optional_guest_belt<'a>(
                &'a self,
                _headers: &'a hyper::HeaderMap,
                _method: &'a str,
                _path: &'a str,
                _surface: ProtocolSurface,
                _identity: &'a setjoin_http_adapters::ClientIdentity,
            ) -> AuthFuture<'a, Option<hyper::Response<Body>>> {
                Box::pin(async { None })
            }
        }
        struct NoopExec;
        impl IsolatedMapiExecutor for NoopExec {
            fn execute<'a>(
                &'a self,
                _identity: &'a IdentityBinding,
                _fixture: &'a FixtureSpec,
                _view: &'a SessionView,
                _op: &'a ValidatedIsolatedOp,
            ) -> AuthFuture<'a, Result<StagedOpOutcome, ExecutorError>> {
                Box::pin(async { Err(ExecutorError::Forbidden) })
            }
            fn verify_freshness<'a>(
                &'a self,
                _identity: &'a IdentityBinding,
                _fixture: &'a FixtureSpec,
                _evidence: &'a FreshnessEvidence,
            ) -> AuthFuture<'a, Result<(), FreshnessError>> {
                Box::pin(async { Ok(()) })
            }
        }

        let dir = std::env::temp_dir().join(format!("sj-boot-p07-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (frontend, _) = exchange_tls::frontend();
        let mut options = production_options().await;
        let core_pool = options.tx_factory.as_ref().unwrap().app_pool().clone();
        let trial_pool =
            setjoin_pg::AppPool::from_dsn("postgres://setjoin_app:pw@127.0.0.1:5432/db", 1)
                .unwrap()
                .with_audit_keys("boot-trial-enc".into(), "boot-trial-hmac".into());
        let allow = AllowedIdentity {
            actor_id: 1,
            tenant_id: 1,
            mailbox_id: 1,
            device_id: None,
        };
        let fx = FixtureSpec {
            mailbox_dn: "/o=Setjoin/cn=boot".into(),
            inbox_folder_id: 1,
            approved_message_id: 1,
            approved_contact_query: "Peer".into(),
            approved_contact_email: "peer@example.org".into(),
            out_of_policy_query: "Out".into(),
        };
        let (host, handle) = IsolatedTrialHost::prepare(
            TrialHostConfig {
                trial_id: "boot-attach".into(),
                lock_dir: dir.clone(),
                tenant_id: 1,
                probe_allowed: allow.clone(),
                active_allowed: allow,
                fixture: fx,
                drain_timeout: std::time::Duration::from_millis(50),
            },
            &core_pool,
            trial_pool,
            |_factory| Arc::new(NoopGate),
            Arc::new(NoopExec),
            #[cfg(feature = "route-tests")]
            false,
        )
        .unwrap();

        let mut mailbox_boot = ExchangeRuntimeBoot::prepare_with_env(
            &mut options,
            Some(&frontend),
            None,
            environment(&[(PROTOCOLS, "ews")]),
        )
        .unwrap()
        .unwrap();
        assert!(mailbox_boot.attach_isolated_trial(&host).is_ok());
        assert!(mailbox_boot
            .attach_isolated_trial(&host)
            .unwrap_err()
            .contains("already attached"));

        let mut svc_options = production_options().await;
        let mut svc_boot = ExchangeRuntimeBoot::prepare_with_env(
            &mut svc_options,
            Some(&frontend),
            Some(ServiceBackend::new(Arc::new(TestBackend))),
            environment(&[(PROTOCOLS, "ews")]),
        )
        .unwrap()
        .unwrap();
        assert!(svc_boot
            .attach_isolated_trial(&host)
            .unwrap_err()
            .contains("BoundProvider::Service"));

        handle.disarm_when_off().unwrap();
        drop(host);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
