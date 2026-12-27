//! Opt-in TLS 1.3 CertificateVerify admission (RFC 8446 §4.2.3). Serialize
//! checks and trusted lifecycle events through one guard per local listener
//! generation, including across policy reloads. Fail closed on loss of state.
//!
//! Use the sealed principal adapter from [`crate::tls_ticket_key_rotation_host!`]
//! for the administrator responsible for the live policy. Never derive the
//! binding, policy, principals, time or terminal evidence from peer input.
//! The transport owns framing, transcript and certificate verification. Supply
//! the complete signature_algorithms offer and actual selection from the same
//! handshake, independent of signature_algorithms_cert. Abort on any denial.
#![forbid(unsafe_code)]

use std::marker::PhantomData;

pub use crate::client_reneg_block_guard::TLS13;
pub use crate::tls_ticket_key_rotation_guard::{
    Access, Binding, Evidence, Generation, Host, State,
};

pub const MAX_OFFERED_SCHEMES: usize = 7;

/// Stable policy bits for the provider's TLS 1.3 handshake schemes. No
/// hash/family wildcards, legacy PKCS#1 v1.5, DSA, MD5, SHA-1 or unknown IDs.
pub const fn scheme_bit(code: u16) -> Option<u16> {
    match code {
        0x0403 => Some(1 << 0), // ecdsa_secp256r1_sha256
        0x0503 => Some(1 << 1), // ecdsa_secp384r1_sha384
        0x0603 => Some(1 << 2), // ecdsa_secp521r1_sha512
        0x0804 => Some(1 << 3), // rsa_pss_rsae_sha256
        0x0805 => Some(1 << 4), // rsa_pss_rsae_sha384
        0x0806 => Some(1 << 5), // rsa_pss_rsae_sha512
        0x0807 => Some(1 << 6), // ed25519
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Nonempty union of [`scheme_bit`] values.
    pub approved: u16,
    /// Inclusive limit on the complete decoded wire list.
    pub max_offered_schemes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        approved: (1 << MAX_OFFERED_SCHEMES) - 1,
        max_offered_schemes: MAX_OFFERED_SCHEMES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.approved == 0
            || self.approved & !ceiling.approved != 0
            || !(1..=ceiling.max_offered_schemes).contains(&self.max_offered_schemes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let approved = self.approved & live.approved;
        if approved == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            approved,
            max_offered_schemes: self.max_offered_schemes.min(live.max_offered_schemes),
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
pub struct Request<'a> {
    pub binding: Binding,
    /// Negotiated version, never ClientHello.legacy_version.
    pub version: u16,
    /// IANA SignatureScheme IDs in wire order, without filtering or deduplication.
    pub offered: &'a [u16],
    pub selected: Option<u16>,
}

/// Internal diagnostics only. Return a uniform refusal to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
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
    InvalidOfferCount,
    SchemeRejected,
    DuplicateScheme,
    InvalidSelection,
    Capacity,
}

// Exact security column of admin-identity's private PERM_CLASSES.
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
    // The host projects classes only when admin.sod_enforced(). Require
    // scope, unconfined reach and security.write to come from the same role.
    if !access.direct
        || access.domain != Some(tenant)
        || access.user.0 <= 0
        || access.user.1 == 0
        || access.user != access.admin
        || access.admin_scope != Some(tenant)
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

pub struct Guard<H: Host> {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    host: PhantomData<fn() -> H>,
}

impl<H: Host> Guard<H> {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            host: PhantomData,
        })
    }

    /// Clockless terminal observation. Stronger evidence supersedes an earlier
    /// denial in either delivery order. Success alone grants no admission.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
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

    /// Check before admitting application data. A valid policy tightening
    /// persists even when the peer's handshake is rejected.
    pub fn authorize(
        &mut self,
        user: &H::User,
        admin: &H::Admin,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.evidence)?;
        require_direct_user(H::access(user, admin), self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            State::Unknown => return Err(Denial::Unknown),
        }
        live.policy.validate(self.ceiling)?;
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        self.held_floor = floor;
        self.last_now = now;
        request.check(floor)
    }
}

impl Request<'_> {
    fn check(self, floor: Policy) -> Result<(), Denial> {
        if self.version != TLS13 {
            return Err(Denial::VersionRejected);
        }
        if !(1..=floor.max_offered_schemes).contains(&self.offered.len()) {
            return Err(Denial::InvalidOfferCount);
        }
        let mut seen = Vec::new();
        seen.try_reserve(self.offered.len())
            .map_err(|_| Denial::Capacity)?;
        for &code in self.offered {
            let bit = scheme_bit(code).ok_or(Denial::SchemeRejected)?;
            if bit & floor.approved == 0 {
                return Err(Denial::SchemeRejected);
            }
            if seen.contains(&code) {
                return Err(Denial::DuplicateScheme);
            }
            seen.push(code);
        }
        if !self.selected.is_some_and(|code| seen.contains(&code)) {
            return Err(Denial::InvalidSelection);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, sync::LazyLock};
    use Denial::*;

    const LOCAL: Binding = Binding {
        tenant_id: 17,
        listener_id: 23,
        generation: Generation(4),
    };
    const P256: u16 = 0x0403;
    const PSS: u16 = 0x0804;
    const ED: u16 = 0x0807;
    const ALL: &[u16] = &[P256, 0x0503, 0x0603, PSS, 0x0805, 0x0806, ED];
    const GOOD: Request<'static> = Request {
        binding: LOCAL,
        version: TLS13,
        offered: &[P256],
        selected: Some(P256),
    };
    const BAD_POLICY: Policy = Policy {
        approved: 0,
        ..Policy::MAX
    };

    struct TestHost;
    type TestGuard = Guard<TestHost>;

    impl Host for TestHost {
        type User = ();
        type Admin = Access<'static>;
        type Digest = ();

        fn access<'a>(_: &(), admin: &'a Self::Admin) -> Access<'a> {
            *admin
        }

        fn ct_output(_: [u8; 32]) {
            unreachable!("signature negotiation must not process key digests")
        }

        fn sha256(_: &[u8]) {
            unreachable!("signature negotiation must not process key material")
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    fn admin() -> Access<'static> {
        static CLASSES: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security"]));
        static GRANTS: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security.write"]));
        Access {
            user: (3, 8),
            admin: (3, 8),
            domain: Some(LOCAL.tenant_id),
            direct: true,
            admin_scope: Some(LOCAL.tenant_id),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&CLASSES),
            permissions: &GRANTS,
        }
    }

    fn guard() -> TestGuard {
        TestGuard::new(LOCAL, Policy::MAX).unwrap()
    }

    fn live(policy: Policy) -> Live {
        Live {
            binding: LOCAL,
            evidence: Evidence::default(),
            state: State::Active,
            policy,
        }
    }

    fn check(g: &mut TestGuard, policy: Policy, req: Request<'_>, now: i64) -> Result<(), Denial> {
        g.authorize(&(), &admin(), live(policy), req, now)
    }

    #[test]
    fn binding_precedes_observation_and_disclosure() {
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
                TestGuard::new(binding, BAD_POLICY),
                Err(InvalidBinding)
            ));
        }
        let mut denied = live(BAD_POLICY);
        denied.state = State::Quarantined;
        let mut stopped = denied;
        stopped.evidence.revoked = true;
        for binding in [
            Binding {
                tenant_id: 18,
                ..LOCAL
            },
            Binding {
                listener_id: 24,
                ..LOCAL
            },
            Binding {
                generation: Generation(5),
                ..LOCAL
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..GOOD };
            for current in [denied, stopped] {
                assert_eq!(
                    g.authorize(&(), &admin(), current, foreign, -1),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    g.authorize(&(), &admin(), Live { binding, ..current }, GOOD, -1),
                    Err(InvalidBinding)
                );
            }
            assert_eq!(check(&mut g, Policy::MAX, GOOD, 0), Ok(()));
            assert_eq!(g.observe(LOCAL, stopped.evidence), Err(Revoked));
            assert_eq!(g.observe(binding, stopped.evidence), Err(InvalidBinding));
            assert_eq!(check(&mut g, Policy::MAX, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                g.authorize(&(), &admin(), Live { binding, ..denied }, GOOD, 0),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn terminal_signals_upgrade_clocklessly_and_precede_rbac() {
        let mut g = guard();
        let actor = Access {
            direct: false,
            ..admin()
        };
        let open = Evidence::default();
        let revoked = Evidence {
            revoked: true,
            ..open
        };
        let compromised = Evidence {
            compromised: true,
            ..revoked
        };
        for (evidence, reason) in [
            (
                Evidence {
                    disabled: true,
                    ..open
                },
                Disabled,
            ),
            (revoked, Revoked),
            (compromised, Compromised),
            (
                Evidence {
                    locked: true,
                    ..open
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..open
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    ..open
                },
                LegalHold,
            ),
        ] {
            let current = Live {
                evidence,
                state: State::Quarantined,
                ..live(BAD_POLICY)
            };
            assert_eq!(g.authorize(&(), &actor, current, GOOD, -1), Err(reason));
            assert_eq!(g.observe(LOCAL, open), Err(reason));
            assert_eq!(check(&mut g, Policy::MAX, GOOD, 0), Err(reason));
        }
        let mut g = guard();
        assert_eq!(g.observe(LOCAL, compromised), Err(Compromised));
        assert_eq!(g.observe(LOCAL, revoked), Err(Compromised));
    }

    #[test]
    fn exact_security_subset_includes_shared_reads_and_refuses_impersonation() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, catalog) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = catalog.split_once("];").unwrap();
        let expected: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS);
        let a = admin();
        let all = names(SECURITY_PERMISSIONS);
        assert_eq!(
            require_direct_user(
                Access {
                    permissions: &all,
                    ..a
                },
                LOCAL.tenant_id
            ),
            Ok(())
        );
        for invalid in [
            Access { classes: None, ..a },
            Access {
                classes: Some(&names(&["system"])),
                ..a
            },
            Access {
                classes: Some(&names(&["security", "audit"])),
                ..a
            },
            Access {
                permissions: &names(&["users.read"]),
                ..a
            },
            Access {
                permissions: &names(&["security.write", "users.impersonate"]),
                ..a
            },
            Access {
                permissions: &names(&["security.write", "audit.read"]),
                ..a
            },
            Access {
                permissions: &names(&["security.write", "security.*"]),
                ..a
            },
        ] {
            assert_eq!(
                require_direct_user(invalid, LOCAL.tenant_id),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn direct_single_role_authorization_precedes_quarantine_policy_time_and_offer() {
        let mut g = guard();
        let a = admin();
        let mut current = live(BAD_POLICY);
        let empty = Request {
            offered: &[],
            ..GOOD
        };
        for actor in [
            Access { direct: false, ..a },
            Access {
                user: (0, 8),
                admin: (0, 8),
                ..a
            },
            Access {
                user: (3, 0),
                admin: (3, 0),
                ..a
            },
            Access { admin: (4, 8), ..a },
            Access { admin: (3, 9), ..a },
            Access { domain: None, ..a },
            Access {
                domain: Some(18),
                ..a
            },
            Access {
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(18),
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access {
                global_any: true,
                ..a
            },
            Access {
                unconfined: false,
                ..a
            },
        ] {
            for state in [State::Active, State::Quarantined, State::Unknown] {
                current.state = state;
                assert_eq!(g.authorize(&(), &actor, current, empty, -1), Err(Forbidden));
            }
            assert_eq!(
                g.authorize(&(), &actor, live(Policy::MAX), GOOD, 99),
                Err(Forbidden)
            );
        }
        for (state, denial) in [(State::Quarantined, Quarantined), (State::Unknown, Unknown)] {
            current.state = state;
            assert_eq!(g.authorize(&(), &a, current, empty, -1), Err(denial));
        }
        assert_eq!(check(&mut g, Policy::MAX, GOOD, 0), Ok(()));
    }

    #[test]
    fn exact_iana_codes_only_even_after_a_valid_selection() {
        let mut g = guard();
        let mut bits = 0;
        for code in 0..=u16::MAX {
            let single = Request {
                offered: &[code],
                selected: Some(code),
                ..GOOD
            };
            let mixed = Request {
                offered: &[P256, code],
                ..GOOD
            };
            if ALL.contains(&code) {
                let bit = scheme_bit(code).unwrap();
                assert!(bit.is_power_of_two());
                assert_eq!(bits & bit, 0);
                bits |= bit;
                assert_eq!(check(&mut g, Policy::MAX, single, 0), Ok(()));
                let full = Request {
                    offered: ALL,
                    ..single
                };
                assert_eq!(check(&mut g, Policy::MAX, full, 0), Ok(()));
            } else {
                assert_eq!(scheme_bit(code), None);
                for request in [single, mixed] {
                    assert_eq!(check(&mut g, Policy::MAX, request, 0), Err(SchemeRejected));
                }
            }
        }
        assert_eq!(bits, Policy::MAX.approved);
        assert_eq!(ALL.len(), MAX_OFFERED_SCHEMES);
    }

    #[test]
    fn require_tls13_and_actual_selection_from_a_bounded_unique_offer() {
        let mut g = guard();
        for version in [0, 0x0303, 0x0305, u16::MAX] {
            let req = Request { version, ..GOOD };
            assert_eq!(check(&mut g, Policy::MAX, req, 0), Err(VersionRejected));
        }
        for selected in [None, Some(PSS), Some(0x0401), Some(0x0203), Some(0xffff)] {
            let req = Request { selected, ..GOOD };
            assert_eq!(check(&mut g, Policy::MAX, req, 0), Err(InvalidSelection));
        }
        for (offered, denial) in [
            (&[][..], InvalidOfferCount),
            (&[P256; MAX_OFFERED_SCHEMES + 1], InvalidOfferCount),
            (&[P256, ED, P256], DuplicateScheme),
            (&[P256, ED, ED], DuplicateScheme),
        ] {
            let req = Request { offered, ..GOOD };
            assert_eq!(check(&mut g, Policy::MAX, req, 0), Err(denial));
        }
        assert_eq!(check(&mut g, Policy::MAX, GOOD, 0), Ok(()));
    }

    #[test]
    fn disjoint_reload_does_not_wedge_the_floor_or_advance_time() {
        let mut g = guard();
        let held = Policy {
            approved: scheme_bit(P256).unwrap() | scheme_bit(PSS).unwrap(),
            max_offered_schemes: 2,
        };
        let disjoint = Policy {
            approved: scheme_bit(ED).unwrap(),
            max_offered_schemes: 1,
        };
        let req = Request {
            offered: &[PSS, P256],
            ..GOOD
        };
        assert_eq!(check(&mut g, held, req, 7), Ok(()));
        assert_eq!(check(&mut g, disjoint, GOOD, 99), Err(InvalidPolicy));
        assert_eq!((g.held_floor, g.last_now), (held, 7));
        assert_eq!(check(&mut g, Policy::MAX, req, 7), Ok(()));
    }

    #[test]
    fn overlapping_policies_intersect_even_on_refused_handshakes() {
        let mut g = guard();
        let left = Policy {
            approved: scheme_bit(P256).unwrap() | scheme_bit(PSS).unwrap(),
            max_offered_schemes: 2,
        };
        let right = Policy {
            approved: scheme_bit(P256).unwrap() | scheme_bit(ED).unwrap(),
            ..Policy::MAX
        };
        assert_eq!(check(&mut g, left, GOOD, 0), Ok(()));
        let mixed = Request {
            offered: &[P256, PSS],
            ..GOOD
        };
        assert_eq!(check(&mut g, right, mixed, 1), Err(SchemeRejected));
        assert_eq!(g.held_floor.approved, scheme_bit(P256).unwrap());
        assert_eq!(g.held_floor.max_offered_schemes, 2);
        for code in [PSS, ED] {
            let req = Request {
                offered: &[code],
                selected: Some(code),
                ..GOOD
            };
            assert_eq!(check(&mut g, Policy::MAX, req, 1), Err(SchemeRejected));
        }
        assert_eq!(check(&mut g, Policy::MAX, GOOD, 0), Err(InvalidClock));
        assert_eq!(check(&mut g, Policy::MAX, GOOD, 1), Ok(()));
        let one = Policy {
            max_offered_schemes: 1,
            ..Policy::MAX
        };
        assert_eq!(check(&mut g, one, GOOD, 2), Ok(()));
        assert_eq!(check(&mut g, Policy::MAX, mixed, 2), Err(InvalidOfferCount));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_tighten_or_advance() {
        let ceiling = Policy {
            approved: scheme_bit(P256).unwrap() | scheme_bit(ED).unwrap(),
            max_offered_schemes: 2,
        };
        let strict = Policy {
            approved: scheme_bit(ED).unwrap(),
            max_offered_schemes: 1,
        };
        let mut g = TestGuard::new(LOCAL, ceiling).unwrap();
        assert_eq!(check(&mut g, ceiling, GOOD, 10), Ok(()));
        for policy in [
            BAD_POLICY,
            Policy {
                approved: 0x8001,
                ..strict
            },
            Policy {
                max_offered_schemes: 0,
                ..strict
            },
            Policy {
                max_offered_schemes: MAX_OFFERED_SCHEMES + 1,
                ..strict
            },
            Policy {
                max_offered_schemes: usize::MAX,
                ..strict
            },
        ] {
            assert!(matches!(TestGuard::new(LOCAL, policy), Err(InvalidPolicy)));
            assert_eq!(check(&mut g, policy, GOOD, 99), Err(InvalidPolicy));
        }
        for policy in [
            Policy {
                approved: Policy::MAX.approved,
                ..strict
            },
            Policy {
                max_offered_schemes: 3,
                ..strict
            },
        ] {
            assert_eq!(check(&mut g, policy, GOOD, 99), Err(InvalidPolicy));
        }
        for now in [i64::MIN, -1, 9, i64::MAX] {
            assert_eq!(check(&mut g, strict, GOOD, now), Err(InvalidClock));
        }
        assert_eq!((g.held_floor, g.last_now), (ceiling, 10));
        assert_eq!(check(&mut g, ceiling, GOOD, 10), Ok(()));
        assert_eq!(check(&mut g, ceiling, GOOD, i64::MAX - 1), Ok(()));
    }
}
