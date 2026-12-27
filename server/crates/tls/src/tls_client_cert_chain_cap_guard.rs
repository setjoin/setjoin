//! Additional mTLS admission after path validation and proof of possession.
//! Serialize checks and authenticated lifecycle events through one guard per
//! local listener generation. Preserve it across reloads and retire the
//! generation on state loss. Never infer operator authority from the peer.
//!
//! The verifier must account for the entire peer certificate list, rejecting
//! extraneous entries. Supply the path, validity, leaf EKU and selected local
//! anchor from that same verification. Fail closed on missing evidence,
//! including on resumption. Return a uniform refusal to peers.
#![forbid(unsafe_code)]

use rustls::server::danger::ClientCertVerified;

pub use crate::tls_client_cert_eku_guard::{ExtendedKeyUsage, MAX_CHAIN_DEPTH};
pub use crate::tls_ticket_key_rotation_guard::{Access, Binding, Evidence, Generation, State};

/// Absolute DER budget, bounded by rustls's 64 KiB certificate list limit.
pub const MAX_TOTAL_DER_BYTES: usize = 64 * 1024;
pub const MAX_CA_PINS: usize = 32;
const MAX_UNIX_SECS: i64 = 253_402_300_799; // End of X.509 GeneralizedTime year 9999.

/// Trusted adapter fixed at startup. Use [`crate::tls_client_cert_chain_cap_host!`].
pub trait Host: crate::tls_compress_crime_ban_guard::Host {
    type Digest: Eq;
    fn ct_output(bytes: [u8; 32]) -> Self::Digest;
}

/// Reuse the sealed operator projection (including `admin.sod_enforced()` and
/// rejection of all global grants) in a host with setjoin-authz and sha2 0.10
/// with digest's mac feature enabled by hmac 0.12.
#[macro_export]
macro_rules! tls_client_cert_chain_cap_host {
    ($vis:vis $name:ident) => {
        $crate::tls_compress_crime_ban_host!($vis $name);

        impl $crate::tls_client_cert_chain_cap_guard::Host for $name {
            type Digest = ::sha2::digest::CtOutput<::sha2::Sha256>;

            fn ct_output(bytes: [u8; 32]) -> Self::Digest {
                Self::Digest::new(bytes.into())
            }
        }
    };
}

// Exact security column of admin-identity's PERM_CLASSES, including shared reads.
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

fn require_direct_user(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    // Match actor and nonzero session generation independently of listener age.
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
    // One role must supply both the permission and the unrestricted OU reach.
    if access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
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

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Leaf plus intermediates, excluding the local trust anchor.
    pub max_chain_depth: usize,
    pub max_total_der_bytes: usize,
    /// Require explicit clientAuth even when the leaf has no EKU extension.
    pub strict_eku: bool,
    /// Distinct SHA-256 pins of complete DER SubjectPublicKeyInfo values.
    pub allowed_ca_spki_sha256: &'a [[u8; 32]],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub state: State,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Certificate<'a> {
    pub der: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub path_verified: &'a ClientCertVerified,
    pub chain: &'a [Certificate<'a>],
    pub leaf_eku: ExtendedKeyUsage,
    /// Hash the verifier-selected trust anchor, never the last peer certificate.
    pub trust_anchor_spki_sha256: [u8; 32],
}

/// Internal diagnostics only. No peer, certificate or principal data.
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
    InvalidDepth,
    InvalidDerSize,
    InvalidValidity,
    UntrustedAnchor,
    ClientAuthRequired,
    Capacity,
}

struct Floor<D> {
    max_chain_depth: usize,
    max_total_der_bytes: usize,
    strict_eku: bool,
    allowed_ca: Vec<D>,
}

// Always compare full digests and visit the whole bounded set, even on a hit.
fn contains_pin<D: Eq>(pins: &[D], candidate: &D) -> bool {
    let mut found = false;
    for pin in pins {
        found |= pin == candidate;
    }
    found
}

impl Policy<'_> {
    fn validated<H: Host>(self) -> Result<Floor<H::Digest>, Denial> {
        let pins = self.allowed_ca_spki_sha256;
        if !(1..=MAX_CHAIN_DEPTH).contains(&self.max_chain_depth)
            || !(1..=MAX_TOTAL_DER_BYTES).contains(&self.max_total_der_bytes)
            || !(1..=MAX_CA_PINS).contains(&pins.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut allowed_ca = Vec::new();
        allowed_ca
            .try_reserve_exact(pins.len())
            .map_err(|_| Denial::Capacity)?;
        let zero = H::ct_output([0; 32]);
        for &bytes in pins {
            let pin = H::ct_output(bytes);
            if (pin == zero) | contains_pin(&allowed_ca, &pin) {
                return Err(Denial::InvalidPolicy);
            }
            allowed_ca.push(pin);
        }
        Ok(Floor {
            max_chain_depth: self.max_chain_depth,
            max_total_der_bytes: self.max_total_der_bytes,
            strict_eku: self.strict_eku,
            allowed_ca,
        })
    }
}

impl<D: Eq> Floor<D> {
    fn intersect(&self, mut live: Self) -> Result<Self, Denial> {
        live.allowed_ca
            .retain(|pin| contains_pin(&self.allowed_ca, pin));
        if live.allowed_ca.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        live.max_chain_depth = self.max_chain_depth.min(live.max_chain_depth);
        live.max_total_der_bytes = self.max_total_der_bytes.min(live.max_total_der_bytes);
        live.strict_eku |= self.strict_eku;
        Ok(live)
    }
}

pub struct Guard<H: Host> {
    host: H,
    binding: Binding,
    held_floor: Floor<H::Digest>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<H: Host> Guard<H> {
    pub fn new(binding: Binding, initial: Policy<'_>, host: H) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            host,
            binding,
            held_floor: initial.validated::<H>()?,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless authenticated listener events. Success alone grants no access.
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

    /// Check before dispatch with nondecreasing local UTC Unix seconds.
    pub fn check(
        &mut self,
        user: &H::User,
        admin: &H::Admin,
        live: Live<'_>,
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
        let floor = self.held_floor.intersect(live.policy.validated::<H>()?)?;
        if !(0..=MAX_UNIX_SECS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // Retain valid tightening and time even when this presentation fails.
        self.held_floor = floor;
        self.last_now = now;
        self.check_chain(request, now)
    }

    fn check_chain(&self, request: Request<'_>, now: i64) -> Result<(), Denial> {
        let floor = &self.held_floor;
        if !(1..=floor.max_chain_depth).contains(&request.chain.len()) {
            return Err(Denial::InvalidDepth);
        }
        let mut total = 0usize;
        for cert in request.chain {
            total = total
                .checked_add(cert.der.len())
                .ok_or(Denial::InvalidDerSize)?;
            if cert.der.is_empty() || total > floor.max_total_der_bytes {
                return Err(Denial::InvalidDerSize);
            }
            if cert.not_before < 0
                || cert.not_after > MAX_UNIX_SECS
                || !(cert.not_before..=cert.not_after).contains(&now)
            {
                return Err(Denial::InvalidValidity);
            }
        }
        match request.leaf_eku {
            ExtendedKeyUsage::ClientAuth => {}
            ExtendedKeyUsage::Absent if !floor.strict_eku => {}
            _ => return Err(Denial::ClientAuthRequired),
        }
        let anchor = H::ct_output(request.trust_anchor_spki_sha256);
        if (anchor == H::ct_output([0; 32])) | !contains_pin(&floor.allowed_ca, &anchor) {
            return Err(Denial::UntrustedAnchor);
        }
        Ok(())
    }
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
    const A: [u8; 32] = [1; 32];
    const B: [u8; 32] = [2; 32];
    const C: [u8; 32] = [3; 32];
    const BASE: Policy<'static> = Policy {
        max_chain_depth: MAX_CHAIN_DEPTH,
        max_total_der_bytes: MAX_TOTAL_DER_BYTES,
        strict_eku: false,
        allowed_ca_spki_sha256: &[A, B],
    };
    const TIGHT: Policy<'static> = Policy {
        max_chain_depth: 2,
        max_total_der_bytes: 6,
        strict_eku: true,
        allowed_ca_spki_sha256: &[B, C],
    };
    const CERT: Certificate<'static> = Certificate {
        der: &[1, 2, 3],
        not_before: 10,
        not_after: 20,
    };

    struct TestHost;

    impl crate::tls_compress_crime_ban_guard::Host for TestHost {
        type User = ();
        type Admin = Access<'static>;
        fn access<'a>(&self, _: &(), admin: &'a Self::Admin) -> Access<'a> {
            *admin
        }
    }

    impl Host for TestHost {
        type Digest = [u8; 32];
        fn ct_output(bytes: [u8; 32]) -> Self::Digest {
            bytes
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    fn admin() -> Access<'static> {
        static CLASS: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security"]));
        static WRITE: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security.write"]));
        Access {
            user: (9, 17),
            admin: (9, 17),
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
        Guard::new(LOCAL, BASE, TestHost).unwrap()
    }

    fn live(policy: Policy<'_>) -> Live<'_> {
        Live {
            binding: LOCAL,
            state: State::Active,
            evidence: Evidence::default(),
            policy,
        }
    }

    fn request(proof: &ClientCertVerified) -> Request<'_> {
        Request {
            binding: LOCAL,
            path_verified: proof,
            chain: &[CERT, CERT],
            leaf_eku: ExtendedKeyUsage::ClientAuth,
            trust_anchor_spki_sha256: B,
        }
    }

    fn check(
        g: &mut Guard<TestHost>,
        policy: Policy<'_>,
        req: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.check(&(), &admin(), live(policy), req, now)
    }

    #[test]
    fn both_bindings_precede_observation_and_latch_disclosure() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..LOCAL
            },
            Binding {
                tenant_id: 0,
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
                Guard::new(binding, BASE, TestHost),
                Err(Denial::InvalidBinding)
            ));
        }
        let proof = ClientCertVerified::assertion();
        let req = request(&proof);
        for binding in [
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
            let mut event = live(BASE);
            event.state = State::Quarantined;
            let foreign = Request { binding, ..req };
            assert_eq!(
                g.check(&(), &admin(), event, foreign, 10),
                Err(Denial::BindingMismatch)
            );
            event.evidence.compromised = true;
            for _ in 0..2 {
                assert_eq!(
                    g.check(&(), &admin(), event, foreign, -1),
                    Err(Denial::BindingMismatch)
                );
                assert_eq!(
                    g.check(&(), &admin(), Live { binding, ..event }, req, -1),
                    Err(Denial::BindingMismatch)
                );
                assert_eq!(
                    g.observe(binding, event.evidence),
                    Err(Denial::BindingMismatch)
                );
                let revoked = Evidence {
                    revoked: true,
                    ..Evidence::default()
                };
                assert_eq!(g.observe(LOCAL, revoked), Err(Denial::Revoked));
            }
        }
    }

    #[test]
    fn terminal_priority_is_clockless_and_precedes_authorization() {
        let proof = ClientCertVerified::assertion();
        let bad = Access {
            direct: false,
            ..admin()
        };
        let mut g = guard();
        let none = Evidence::default();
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
            let event = Live {
                state: State::Quarantined,
                evidence,
                ..live(TIGHT)
            };
            assert_eq!(g.check(&(), &bad, event, request(&proof), -1), Err(reason));
            assert_eq!(g.observe(LOCAL, none), Err(reason));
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
        }
        assert_eq!(g.last_now, 0);
        let mut g = guard();
        assert_eq!(
            g.observe(
                LOCAL,
                Evidence {
                    compromised: true,
                    ..none
                }
            ),
            Err(Denial::Compromised)
        );
        assert_eq!(
            g.observe(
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
    fn session_is_independent_of_listener_and_requires_one_direct_local_grant() {
        let proof = ClientCertVerified::assertion();
        let req = request(&proof);
        let good = admin();
        let mut g = guard();
        assert_eq!(check(&mut g, BASE, req, 10), Ok(()));
        let invalid = Policy {
            max_chain_depth: 0,
            ..TIGHT
        };
        for bad in [
            Access {
                direct: false,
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
                user: (0, 17),
                admin: (0, 17),
                ..good
            },
            Access {
                user: (9, 0),
                admin: (9, 0),
                ..good
            },
            Access {
                admin: (9, 3),
                ..good
            },
            Access {
                admin: (10, 17),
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
            let empty = Request { chain: &[], ..req };
            for state in [State::Active, State::Quarantined, State::Unknown] {
                let snapshot = Live {
                    state,
                    ..live(invalid)
                };
                assert_eq!(
                    g.check(&(), &bad, snapshot, empty, i64::MAX),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(
                g.check(&(), &bad, live(TIGHT), req, 19),
                Err(Denial::Forbidden)
            );
        }
        for (state, reason) in [
            (State::Quarantined, Denial::Quarantined),
            (State::Unknown, Denial::Unknown),
        ] {
            assert_eq!(
                g.check(
                    &(),
                    &good,
                    Live {
                        state,
                        ..live(TIGHT)
                    },
                    req,
                    19
                ),
                Err(reason)
            );
        }
        assert_eq!(
            check(
                &mut g,
                BASE,
                Request {
                    trust_anchor_spki_sha256: A,
                    ..req
                },
                10
            ),
            Ok(())
        );
    }

    #[test]
    fn security_class_and_permission_subset_match_the_authoritative_catalog() {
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
        assert_eq!(
            authorize(
                Access {
                    permissions: &security,
                    ..admin()
                },
                7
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
                    7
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
                    7
                ),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn stale_policy_cannot_restore_any_limit_or_ca_even_after_a_denial() {
        let proof = ClientCertVerified::assertion();
        let req = request(&proof);
        let mut g = guard();
        let absent = Request {
            leaf_eku: ExtendedKeyUsage::Absent,
            ..req
        };
        assert_eq!(check(&mut g, BASE, absent, 10), Ok(()));
        assert_eq!(
            check(&mut g, TIGHT, absent, 11),
            Err(Denial::ClientAuthRequired)
        );
        // C appears only in the live policy, never in the installed set.
        let added = Request {
            trust_anchor_spki_sha256: C,
            ..req
        };
        assert_eq!(
            check(&mut g, TIGHT, added, 11),
            Err(Denial::UntrustedAnchor)
        );
        assert_eq!(
            check(&mut g, BASE, absent, 11),
            Err(Denial::ClientAuthRequired)
        );
        let deep = Request {
            chain: &[CERT; 3],
            ..req
        };
        assert_eq!(check(&mut g, BASE, deep, 11), Err(Denial::InvalidDepth));
        let large = Request {
            chain: &[
                CERT,
                Certificate {
                    der: &[0; 4],
                    ..CERT
                },
            ],
            ..req
        };
        assert_eq!(check(&mut g, BASE, large, 11), Err(Denial::InvalidDerSize));
        for pin in [A, C] {
            let wrong = Request {
                trust_anchor_spki_sha256: pin,
                ..req
            };
            assert_eq!(check(&mut g, BASE, wrong, 11), Err(Denial::UntrustedAnchor));
        }
        assert_eq!(check(&mut g, BASE, req, 11), Ok(()));
    }

    #[test]
    fn disjoint_intersection_is_atomic_against_the_current_floor() {
        let proof = ClientCertVerified::assertion();
        let req = request(&proof);
        let mut g = guard();
        let only_b = Policy {
            allowed_ca_spki_sha256: &[B],
            ..BASE
        };
        assert_eq!(check(&mut g, only_b, req, 10), Ok(()));
        // A was valid at installation but has since been removed.
        let disjoint = Policy {
            max_chain_depth: 1,
            max_total_der_bytes: 1,
            strict_eku: true,
            allowed_ca_spki_sha256: &[A],
        };
        assert_eq!(check(&mut g, disjoint, req, 19), Err(Denial::InvalidPolicy));
        assert_eq!(g.last_now, 10);
        let absent = Request {
            leaf_eku: ExtendedKeyUsage::Absent,
            ..req
        };
        assert_eq!(check(&mut g, BASE, absent, 10), Ok(()));
        let removed = Request {
            trust_anchor_spki_sha256: A,
            ..req
        };
        assert_eq!(
            check(&mut g, BASE, removed, 10),
            Err(Denial::UntrustedAnchor)
        );
    }

    #[test]
    fn malformed_policies_and_bad_time_cannot_poison_either_watermark() {
        let proof = ClientCertVerified::assertion();
        let req = request(&proof);
        let mut g = guard();
        assert_eq!(check(&mut g, BASE, req, 10), Ok(()));
        for bad in [
            Policy {
                max_chain_depth: 0,
                ..TIGHT
            },
            Policy {
                max_chain_depth: MAX_CHAIN_DEPTH + 1,
                ..TIGHT
            },
            Policy {
                max_total_der_bytes: 0,
                ..TIGHT
            },
            Policy {
                max_total_der_bytes: MAX_TOTAL_DER_BYTES + 1,
                ..TIGHT
            },
            Policy {
                max_total_der_bytes: usize::MAX,
                ..TIGHT
            },
            Policy {
                allowed_ca_spki_sha256: &[],
                ..TIGHT
            },
            Policy {
                allowed_ca_spki_sha256: &[B, [0; 32]],
                ..TIGHT
            },
            Policy {
                allowed_ca_spki_sha256: &[B, B],
                ..TIGHT
            },
            Policy {
                allowed_ca_spki_sha256: &[B; MAX_CA_PINS + 1],
                ..TIGHT
            },
        ] {
            assert!(matches!(
                Guard::new(LOCAL, bad, TestHost),
                Err(Denial::InvalidPolicy)
            ));
            assert_eq!(check(&mut g, bad, req, 19), Err(Denial::InvalidPolicy));
        }
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(check(&mut g, TIGHT, req, now), Err(Denial::InvalidClock));
        }
        assert_eq!(g.last_now, 10);
        assert_eq!(g.held_floor.max_chain_depth, MAX_CHAIN_DEPTH);
        assert_eq!(g.held_floor.max_total_der_bytes, MAX_TOTAL_DER_BYTES);
        assert!(!g.held_floor.strict_eku);
        let original = Request {
            trust_anchor_spki_sha256: A,
            ..req
        };
        assert_eq!(check(&mut g, BASE, original, 10), Ok(()));
    }

    #[test]
    fn depth_and_der_caps_include_every_member_and_accept_exact_limits() {
        let proof = ClientCertVerified::assertion();
        let req = request(&proof);
        let mut g = guard();
        for chain in [&[][..], &[CERT; MAX_CHAIN_DEPTH + 1]] {
            assert_eq!(
                check(&mut g, BASE, Request { chain, ..req }, 10),
                Err(Denial::InvalidDepth)
            );
        }
        let deep = Request {
            chain: &[CERT; MAX_CHAIN_DEPTH],
            ..req
        };
        assert_eq!(check(&mut g, BASE, deep, 10), Ok(()));
        let empty = Certificate { der: &[], ..CERT };
        for chain in [[empty, CERT], [CERT, empty]] {
            assert_eq!(
                check(
                    &mut g,
                    BASE,
                    Request {
                        chain: &chain,
                        ..req
                    },
                    10
                ),
                Err(Denial::InvalidDerSize)
            );
        }
        let full = Certificate {
            der: &[0; MAX_TOTAL_DER_BYTES],
            ..CERT
        };
        let one = [full];
        assert_eq!(
            check(&mut g, BASE, Request { chain: &one, ..req }, 10),
            Ok(())
        );
        let over = [CERT, full];
        assert_eq!(
            check(
                &mut g,
                BASE,
                Request {
                    chain: &over,
                    ..req
                },
                10
            ),
            Err(Denial::InvalidDerSize)
        );
        assert_eq!(check(&mut g, TIGHT, req, 10), Ok(()));
    }

    #[test]
    fn inclusive_validity_on_leaf_and_intermediates_and_no_revival() {
        let proof = ClientCertVerified::assertion();
        let req = request(&proof);
        let mut g = guard();
        let epoch = [Certificate {
            not_before: 0,
            ..CERT
        }];
        assert_eq!(
            check(
                &mut g,
                BASE,
                Request {
                    chain: &epoch,
                    ..req
                },
                0
            ),
            Ok(())
        );
        for (not_before, not_after) in [(-1, 20), (11, 20), (0, 9), (11, 9), (0, i64::MAX)] {
            let bad = Certificate {
                not_before,
                not_after,
                ..CERT
            };
            for chain in [[bad, CERT], [CERT, bad]] {
                assert_eq!(
                    check(
                        &mut g,
                        BASE,
                        Request {
                            chain: &chain,
                            ..req
                        },
                        10
                    ),
                    Err(Denial::InvalidValidity)
                );
            }
        }
        assert_eq!(check(&mut g, BASE, req, 10), Ok(()));
        assert_eq!(check(&mut g, BASE, req, 20), Ok(()));
        assert_eq!(check(&mut g, BASE, req, 21), Err(Denial::InvalidValidity));
        assert_eq!(check(&mut g, BASE, req, 20), Err(Denial::InvalidClock));
    }

    #[test]
    fn full_width_anchor_pin_and_leaf_usage_fail_closed_with_fixed_errors() {
        let proof = ClientCertVerified::assertion();
        let req = request(&proof);
        let mut g = guard();
        for i in 0..32 {
            let mut bad = B;
            bad[i] ^= 1;
            let wrong = Request {
                trust_anchor_spki_sha256: bad,
                ..req
            };
            assert_eq!(check(&mut g, BASE, wrong, 10), Err(Denial::UntrustedAnchor));
        }
        let zero = Request {
            trust_anchor_spki_sha256: [0; 32],
            ..req
        };
        assert_eq!(
            format!("{:?}", check(&mut g, BASE, zero, 10)),
            "Err(UntrustedAnchor)"
        );
        for leaf_eku in [
            ExtendedKeyUsage::Empty,
            ExtendedKeyUsage::ServerAuthOnly,
            ExtendedKeyUsage::Other,
        ] {
            assert_eq!(
                check(&mut g, BASE, Request { leaf_eku, ..req }, 10),
                Err(Denial::ClientAuthRequired)
            );
        }
    }
}
