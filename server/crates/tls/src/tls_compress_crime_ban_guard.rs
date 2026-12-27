//! Opt-in admission before application I/O, including on resumption. Serialize
//! checks and trusted lifecycle observations per locally resolved listener
//! generation. Retain the guard across reloads and retire it on state loss.
//! Only authenticated control-plane events may terminate the listener.
//!
//! The host supplies sealed operator principals and the actual TLS negotiation.
//! BREACH also requires a separate HTTP control. The host must enforce the
//! reported response compression policy throughout the connection. Abort on
//! every denial and return a uniform failure to the peer.
#![forbid(unsafe_code)]

use crate::cipher_suite_floor_guard::{CipherSuiteFloor, Mode};
pub use crate::client_reneg_block_guard::{TLS12, TLS13};
pub use crate::tls_ticket_key_rotation_guard::{Access, Binding, Evidence, Generation, State};
use rustls::{CipherSuite, ProtocolVersion};

pub const ALLOW_TLS12: u8 = 1;
pub const ALLOW_TLS13: u8 = 2;
const SUPPORTED: u8 = ALLOW_TLS12 | ALLOW_TLS13;

// Security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

/// Trusted operator adapter. Install once with [`crate::tls_compress_crime_ban_host!`].
pub trait Host {
    type User;
    type Admin;

    fn access<'a>(&self, user: &Self::User, admin: &'a Self::Admin) -> Access<'a>;
}

/// Expand in the listener host that owns the setjoin-authz dependency.
#[macro_export]
macro_rules! tls_compress_crime_ban_host {
    ($vis:vis $name:ident) => {
        $vis struct $name;

        impl $crate::tls_compress_crime_ban_guard::Host for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;
            type Admin = ::setjoin_authz::principals::AdminPrincipal;

            fn access<'a>(
                &self,
                user: &Self::User,
                admin: &'a Self::Admin,
            ) -> $crate::tls_compress_crime_ban_guard::Access<'a> {
                $crate::tls_compress_crime_ban_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    domain: user.domain_id(),
                    direct: !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: !admin.global_permissions().is_empty(),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            }
        }
    };
}

fn require_direct_user(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    if !access.direct
        || access.domain != Some(tenant)
        || access.user.0 <= 0
        || access.user.1 == 0
        || access.user != access.admin
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    require_direct_user(access, tenant)?;
    // One grant must supply both the domain scope and the permission.
    if access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || !access
            .classes
            .is_some_and(|c| c.len() == 1 && c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || !access.permissions.contains("security.write")
        || access.permissions.contains("users.impersonate")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Effective IANA version, TLS12 or TLS13.
    pub min_tls_version: u16,
    /// Nonempty combination of ALLOW_TLS12 and ALLOW_TLS13.
    pub allowed_versions: u8,
    /// Require RFC 5746 signaling on the initial TLS 1.2 handshake.
    pub require_rfc5746: bool,
    /// Also forbid compression of exclusively public HTTP responses.
    pub ban_http_compression: bool,
}

impl Policy {
    pub const BASELINE: Self = Self {
        min_tls_version: TLS12,
        allowed_versions: SUPPORTED,
        require_rfc5746: false,
        ban_http_compression: false,
    };

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        if !matches!(live.min_tls_version, TLS12 | TLS13) || live.allowed_versions & !SUPPORTED != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        let min_tls_version = self.min_tls_version.max(live.min_tls_version);
        let allowed_versions = self.allowed_versions
            & live.allowed_versions
            & if min_tls_version == TLS13 {
                ALLOW_TLS13
            } else {
                SUPPORTED
            };
        if allowed_versions == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            min_tls_version,
            allowed_versions,
            require_rfc5746: self.require_rfc5746 || live.require_rfc5746,
            ban_http_compression: self.ban_http_compression || live.ban_http_compression,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub evidence: Evidence,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub enum HttpCompression {
    Disabled,
    /// The HTTP layer excludes secrets and personalized content.
    PublicOnly,
    SensitiveOrUnknown,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Negotiated protocol, never the legacy record version.
    pub tls_version: u16,
    /// Entire ClientHello vector, excluding the length byte.
    pub compression_methods: &'a [u8],
    pub selected_compression: u8,
    /// Any repeat handshake, regardless of initiator or signaling.
    pub renegotiating: bool,
    pub rfc5746_signaled: bool,
    pub http_compression: HttpCompression,
    /// Actual rustls ServerConfig.ignore_client_order.
    pub ignore_client_order: bool,
    /// All eligible suites for this protocol and certificate, in provider order.
    pub server_suites: &'a [u16],
    /// Complete ClientHello cipher suite list.
    pub client_suites: &'a [u16],
    pub selected_suite: u16,
}

/// Fixed internal codes. Never log request or principal data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    Unknown,
    InvalidPolicy,
    InvalidClock,
    VersionRejected,
    Compression,
    Renegotiation,
    HttpCompression,
    CipherOrder,
}

pub struct Guard<H> {
    host: H,
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
}

impl<H: Host> Guard<H> {
    pub fn new(binding: Binding, host: H) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            host,
            binding,
            terminal: None,
            held_floor: Policy::BASELINE,
            last_now: 0,
        })
    }

    /// Clockless lifecycle input. Success alone grants no admission.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use nondecreasing local seconds. A bad handshake closes that connection
    /// while valid policy tightening persists for the listener generation.
    pub fn check(
        &mut self,
        user: &H::User,
        admin: &H::Admin,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.evidence)?;
        authorize(self.host.access(user, admin), self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            State::Unknown => return Err(Denial::Unknown),
        }

        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        self.held_floor = floor;
        self.last_now = now;

        match request.tls_version {
            TLS12 if floor.allowed_versions & ALLOW_TLS12 != 0 => {}
            TLS13 if floor.allowed_versions & ALLOW_TLS13 != 0 => {}
            _ => return Err(Denial::VersionRejected),
        }
        if request.compression_methods != [0] || request.selected_compression != 0 {
            return Err(Denial::Compression);
        }
        if request.renegotiating
            || (request.tls_version == TLS12 && floor.require_rfc5746 && !request.rfc5746_signaled)
        {
            return Err(Denial::Renegotiation);
        }
        match request.http_compression {
            HttpCompression::Disabled => {}
            HttpCompression::PublicOnly if !floor.ban_http_compression => {}
            _ => return Err(Denial::HttpCompression),
        }
        check_cipher_order(request)
    }
}

fn check_cipher_order(request: Request<'_>) -> Result<(), Denial> {
    // At most four eligible suites per version in the standard provider.
    // The TLS vector length is a two-byte count of octets.
    if !request.ignore_client_order
        || !(1..=4).contains(&request.server_suites.len())
        || !(1..=32_767).contains(&request.client_suites.len())
    {
        return Err(Denial::CipherOrder);
    }
    let version = ProtocolVersion::from(request.tls_version);
    let standard =
        CipherSuiteFloor::new(version, Mode::Standard, 0).map_err(|_| Denial::CipherOrder)?;
    let mut preferred = None;
    for (index, &suite) in request.server_suites.iter().enumerate() {
        if request
            .server_suites
            .iter()
            .take(index)
            .any(|&prior| prior == suite)
            || standard
                .check_suite(version, CipherSuite::from(suite))
                .is_err()
        {
            return Err(Denial::CipherOrder);
        }
        if preferred.is_none() && request.client_suites.contains(&suite) {
            preferred = Some(suite);
        }
    }
    if preferred != Some(request.selected_suite) {
        return Err(Denial::CipherOrder);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, sync::LazyLock};

    const LOCAL: Binding = Binding {
        tenant_id: 7,
        listener_id: 42,
        generation: Generation(3),
    };
    const TLS12_ONLY: Policy = Policy {
        allowed_versions: ALLOW_TLS12,
        ..Policy::BASELINE
    };
    const STRICT: Policy = Policy {
        min_tls_version: TLS13,
        require_rfc5746: true,
        ban_http_compression: true,
        ..Policy::BASELINE
    };
    const REQUEST: Request<'static> = Request {
        binding: LOCAL,
        tls_version: TLS13,
        compression_methods: &[0],
        selected_compression: 0,
        renegotiating: false,
        rfc5746_signaled: false,
        http_compression: HttpCompression::Disabled,
        ignore_client_order: true,
        server_suites: &[0x1301, 0x1302],
        client_suites: &[0x1302, 0x1301],
        selected_suite: 0x1301,
    };
    const OLDER: Request<'static> = Request {
        tls_version: TLS12,
        server_suites: &[0xc02f, 0xc030],
        client_suites: &[0xc030, 0xc02f],
        selected_suite: 0xc02f,
        ..REQUEST
    };

    struct TestHost;
    impl Host for TestHost {
        type User = ();
        type Admin = Access<'static>;

        fn access<'a>(&self, _: &(), admin: &'a Self::Admin) -> Access<'a> {
            *admin
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    fn admin() -> Access<'static> {
        static CLASS: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security"]));
        static WRITE: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security.write"]));
        Access {
            user: (9, 2),
            admin: (9, 2),
            domain: Some(LOCAL.tenant_id),
            direct: true,
            admin_scope: Some(LOCAL.tenant_id),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&CLASS),
            permissions: &WRITE,
        }
    }

    fn guard() -> Guard<TestHost> {
        Guard::new(LOCAL, TestHost).unwrap()
    }

    fn live(policy: Policy) -> Live {
        Live {
            binding: LOCAL,
            evidence: Evidence::default(),
            state: State::Active,
            policy,
        }
    }

    fn check(
        g: &mut Guard<TestHost>,
        policy: Policy,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.check(&(), &admin(), live(policy), request, now)
    }

    #[test]
    fn rejects_invalid_listener_handles() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..LOCAL
            },
            Binding {
                tenant_id: -1,
                ..LOCAL
            },
            Binding {
                listener_id: 0,
                ..LOCAL
            },
            Binding {
                generation: Generation(0),
                ..LOCAL
            },
        ] {
            assert!(matches!(
                Guard::new(binding, TestHost),
                Err(Denial::InvalidBinding)
            ));
        }
    }

    #[test]
    fn both_bindings_precede_reading_or_writing_any_latch() {
        let mut local = live(Policy::BASELINE);
        local.state = State::Quarantined;
        local.evidence.legal_hold = true;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..LOCAL
            },
            Binding {
                listener_id: 43,
                ..LOCAL
            },
            Binding {
                generation: Generation(4),
                ..LOCAL
            },
        ] {
            let mut g = guard();
            for latched in [false, true] {
                if latched {
                    assert_eq!(
                        g.observe(
                            LOCAL,
                            Evidence {
                                revoked: true,
                                ..Evidence::default()
                            }
                        ),
                        Err(Denial::Revoked)
                    );
                }
                let request = Request {
                    binding: foreign,
                    ..REQUEST
                };
                let other = Live {
                    binding: foreign,
                    ..local
                };
                assert_eq!(
                    g.check(&(), &admin(), local, request, -1),
                    Err(Denial::BindingMismatch)
                );
                assert_eq!(
                    g.check(&(), &admin(), other, REQUEST, -1),
                    Err(Denial::BindingMismatch)
                );
                assert_eq!(
                    g.observe(foreign, local.evidence),
                    Err(Denial::BindingMismatch)
                );
                let expected = if latched {
                    Err(Denial::Revoked)
                } else {
                    Ok(())
                };
                assert_eq!(check(&mut g, Policy::BASELINE, REQUEST, 0), expected);
            }
        }
    }

    #[test]
    fn terminal_priority_survives_bad_clock_missing_authority_and_stale_evidence() {
        let mut g = guard();
        let none = Evidence::default();
        let mut current = live(STRICT);
        current.state = State::Quarantined;
        current.policy.allowed_versions = 0;
        let indirect = Access {
            direct: false,
            ..admin()
        };
        for (evidence, reason) in [
            (
                Evidence {
                    disabled: true,
                    ..none
                },
                Denial::Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    ..none
                },
                Denial::Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    revoked: true,
                    ..none
                },
                Denial::Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..none
                },
                Denial::Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..none
                },
                Denial::Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..none
                },
                Denial::LegalHold,
            ),
        ] {
            current.evidence = evidence;
            assert_eq!(
                g.check(&(), &indirect, current, REQUEST, i64::MAX),
                Err(reason)
            );
            assert_eq!(
                g.observe(
                    LOCAL,
                    Evidence {
                        disabled: true,
                        ..none
                    }
                ),
                Err(reason)
            );
            assert_eq!(check(&mut g, Policy::BASELINE, REQUEST, 0), Err(reason));
        }
        let mut fresh = guard();
        assert_eq!(
            fresh.observe(
                LOCAL,
                Evidence {
                    compromised: true,
                    ..none
                }
            ),
            Err(Denial::Compromised)
        );
        assert_eq!(
            fresh.observe(
                LOCAL,
                Evidence {
                    revoked: true,
                    ..none
                }
            ),
            Err(Denial::Compromised)
        );
    }

    #[test]
    fn direct_single_scoped_security_role_precedes_state_policy_clock_and_inventory() {
        let mut g = guard();
        let mut invalid = live(STRICT);
        invalid.policy.allowed_versions = 0;
        let bad_request = Request {
            server_suites: &[],
            ..REQUEST
        };
        let good = admin();
        for denied in [
            Access {
                direct: false,
                ..good
            },
            Access {
                user: (0, 2),
                admin: (0, 2),
                ..good
            },
            Access {
                user: (9, 0),
                admin: (9, 0),
                ..good
            },
            Access {
                admin: (8, 2),
                ..good
            },
            Access {
                admin: (9, 3),
                ..good
            },
            Access {
                domain: None,
                ..good
            },
            Access {
                domain: Some(8),
                ..good
            },
            Access {
                admin_scope: None,
                ..good
            },
            Access {
                admin_scope: Some(8),
                ..good
            },
            Access { roles: 0, ..good },
            Access { roles: 2, ..good },
            Access {
                unconfined: false,
                ..good
            },
            Access {
                global_any: true,
                ..good
            },
            Access {
                classes: None,
                ..good
            },
        ] {
            for state in [State::Quarantined, State::Unknown, State::Active] {
                invalid.state = state;
                assert_eq!(
                    g.check(&(), &denied, invalid, bad_request, -1),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(
                g.check(&(), &denied, live(STRICT), bad_request, 8),
                Err(Denial::Forbidden)
            );
        }
        for (state, reason) in [
            (State::Quarantined, Denial::Quarantined),
            (State::Unknown, Denial::Unknown),
        ] {
            let current = Live {
                state,
                ..live(STRICT)
            };
            assert_eq!(g.check(&(), &good, current, REQUEST, 9), Err(reason));
        }
        assert_eq!(check(&mut g, Policy::BASELINE, OLDER, 0), Ok(()));
    }

    #[test]
    fn exact_security_catalog_and_subset_including_shared_reads() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(security, names(SECURITY_PERMISSIONS));
        let tenant = LOCAL.tenant_id;
        assert_eq!(
            authorize(
                Access {
                    permissions: &security,
                    ..admin()
                },
                tenant
            ),
            Ok(())
        );
        for classes in [
            names(&[]),
            names(&["audit"]),
            names(&["security", "system"]),
        ] {
            assert_eq!(
                authorize(
                    Access {
                        classes: Some(&classes),
                        ..admin()
                    },
                    tenant
                ),
                Err(Denial::Forbidden)
            );
        }
        for permissions in [
            names(&["users.read"]),
            names(&["security.write", "users.impersonate"]),
            names(&["security.write", "system.config"]),
            names(&["security.write", "unknown"]),
        ] {
            assert_eq!(
                authorize(
                    Access {
                        permissions: &permissions,
                        ..admin()
                    },
                    tenant
                ),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn only_single_null_offer_and_null_selection_pass_on_either_version() {
        let mut g = guard();
        for request in [OLDER, REQUEST] {
            for method in 1..=u8::MAX {
                for bad in [
                    Request {
                        compression_methods: &[0, method],
                        ..request
                    },
                    Request {
                        compression_methods: &[method],
                        ..request
                    },
                    Request {
                        selected_compression: method,
                        ..request
                    },
                ] {
                    assert_eq!(
                        check(&mut g, Policy::BASELINE, bad, 0),
                        Err(Denial::Compression)
                    );
                }
            }
            for methods in [&[][..], &[0, 0], &[0; 256]] {
                let bad = Request {
                    compression_methods: methods,
                    ..request
                };
                assert_eq!(
                    check(&mut g, Policy::BASELINE, bad, 0),
                    Err(Denial::Compression)
                );
            }
            assert_eq!(check(&mut g, Policy::BASELINE, request, 0), Ok(()));
        }
    }

    #[test]
    fn no_renegotiation_or_sensitive_response_compression_even_at_baseline() {
        let mut g = guard();
        for request in [OLDER, REQUEST] {
            for signaled in [false, true] {
                let reneg = Request {
                    renegotiating: true,
                    rfc5746_signaled: signaled,
                    ..request
                };
                assert_eq!(
                    check(&mut g, Policy::BASELINE, reneg, 1),
                    Err(Denial::Renegotiation)
                );
            }
            let sensitive = Request {
                http_compression: HttpCompression::SensitiveOrUnknown,
                ..request
            };
            assert_eq!(
                check(&mut g, Policy::BASELINE, sensitive, 1),
                Err(Denial::HttpCompression)
            );
        }
    }

    #[test]
    fn server_order_requires_first_common_eligible_suite_and_valid_complete_inventory() {
        let mut g = guard();
        let fallback = Request {
            client_suites: &[0x1302],
            selected_suite: 0x1302,
            ..REQUEST
        };
        for valid in [REQUEST, OLDER, fallback] {
            assert_eq!(check(&mut g, Policy::BASELINE, valid, 0), Ok(()));
        }
        for bad in [
            Request {
                ignore_client_order: false,
                ..REQUEST
            },
            Request {
                selected_suite: 0x1302,
                ..REQUEST
            },
            Request {
                selected_suite: 0xc030,
                ..OLDER
            },
            Request {
                selected_suite: 0x1303,
                ..REQUEST
            },
            Request {
                client_suites: &[0x1303],
                ..REQUEST
            },
            Request {
                client_suites: &[],
                ..REQUEST
            },
            Request {
                server_suites: &[],
                ..REQUEST
            },
            Request {
                server_suites: &[0x1301, 0x1301],
                ..REQUEST
            },
            Request {
                server_suites: &[0x1301, 0xc02f],
                ..REQUEST
            },
            Request {
                server_suites: &[0x1301, 0xffff],
                ..REQUEST
            },
            Request {
                server_suites: &[0x1301; 5],
                ..REQUEST
            },
            Request {
                client_suites: &[0x1301; 32_768],
                ..REQUEST
            },
        ] {
            let err = check(&mut g, Policy::BASELINE, bad, 0).unwrap_err();
            assert_eq!(err, Denial::CipherOrder);
            assert_eq!(format!("{err:?}"), "CipherOrder");
        }
    }

    #[test]
    fn stale_reload_cannot_undo_any_tightening_even_after_denied_handshakes() {
        let mut g = guard();
        let base = Policy::BASELINE;
        let public = Request {
            http_compression: HttpCompression::PublicOnly,
            ..REQUEST
        };
        assert_eq!(check(&mut g, base, public, 0), Ok(()));
        assert_eq!(check(&mut g, base, OLDER, 0), Ok(()));
        let signal = Policy {
            require_rfc5746: true,
            ..base
        };
        assert_eq!(check(&mut g, signal, OLDER, 1), Err(Denial::Renegotiation));
        assert_eq!(check(&mut g, base, OLDER, 1), Err(Denial::Renegotiation));
        let signaled = Request {
            rfc5746_signaled: true,
            ..OLDER
        };
        assert_eq!(check(&mut g, base, signaled, 1), Ok(()));
        let no_http = Policy {
            ban_http_compression: true,
            ..base
        };
        assert_eq!(
            check(&mut g, no_http, public, 2),
            Err(Denial::HttpCompression)
        );
        assert_eq!(check(&mut g, base, public, 2), Err(Denial::HttpCompression));
        let modern = Policy {
            min_tls_version: TLS13,
            ..base
        };
        assert_eq!(
            check(&mut g, modern, signaled, 3),
            Err(Denial::VersionRejected)
        );
        assert_eq!(
            check(&mut g, base, signaled, 3),
            Err(Denial::VersionRejected)
        );
        assert_eq!(check(&mut g, base, REQUEST, 3), Ok(()));
        assert_eq!(
            g.held_floor,
            Policy {
                allowed_versions: ALLOW_TLS13,
                ..STRICT
            }
        );
    }

    #[test]
    fn disjoint_versions_fail_before_mutating_floor_or_clock() {
        let only13 = Policy {
            allowed_versions: ALLOW_TLS13,
            ..Policy::BASELINE
        };
        for (first, other, accepted, rejected) in [
            (TLS12_ONLY, only13, OLDER, REQUEST),
            (only13, TLS12_ONLY, REQUEST, OLDER),
            (TLS12_ONLY, STRICT, OLDER, REQUEST),
        ] {
            let mut g = guard();
            assert_eq!(check(&mut g, first, accepted, 1), Ok(()));
            let conflicting = Policy {
                ban_http_compression: true,
                ..other
            };
            assert_eq!(
                check(&mut g, conflicting, rejected, 50),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!((g.held_floor, g.last_now), (first, 1));
            assert_eq!(check(&mut g, Policy::BASELINE, accepted, 2), Ok(()));
            assert_eq!(
                check(&mut g, Policy::BASELINE, rejected, 2),
                Err(Denial::VersionRejected)
            );
        }
    }

    #[test]
    fn bad_policy_and_clock_cannot_poison_a_listener() {
        let mut g = guard();
        let base = Policy::BASELINE;
        assert_eq!(check(&mut g, base, REQUEST, 0), Ok(()));
        for tls_version in [0, 0x0302, 0x0305, u16::MAX] {
            let bad = Request {
                tls_version,
                ..REQUEST
            };
            assert_eq!(check(&mut g, base, bad, 2), Err(Denial::VersionRejected));
            let invalid = Policy {
                min_tls_version: tls_version,
                ..STRICT
            };
            assert_eq!(
                check(&mut g, invalid, REQUEST, 30),
                Err(Denial::InvalidPolicy)
            );
        }
        for allowed_versions in [0, ALLOW_TLS12, SUPPORTED | 4, u8::MAX] {
            let invalid = Policy {
                allowed_versions,
                ..STRICT
            };
            assert_eq!(
                check(&mut g, invalid, REQUEST, 30),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 1, i64::MAX] {
            assert_eq!(
                check(&mut g, STRICT, REQUEST, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!((g.held_floor, g.last_now), (base, 2));
        assert_eq!(check(&mut g, base, OLDER, 2), Ok(()));
    }
}
