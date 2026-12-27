//! Opt-in, FFDHE-only listener profile (RFC 7919). Serialize admissions and
//! trusted lifecycle observations through one guard per listener generation.
//! Retain it across policy reloads. On state loss retire the generation.
//!
//! The host resolves the binding locally and supplies live control-plane
//! principals, never peer claims. The TLS stack authenticates the transcript,
//! validates public keys and supplies the actual exchange parameters. Reject
//! any error before releasing application data. This does not enable DHE in
//! the default provider or change the policy for other key exchanges.
#![forbid(unsafe_code)]

pub use crate::tls_ticket_key_rotation_guard::{Access, Binding, Evidence, Generation, State};
use rustls::ffdhe_groups::{self, FfdheGroup};
use rustls::NamedGroup;
use std::marker::PhantomData;

// IANA NamedGroup, policy bit, modulus bits, canonical public parameters.
const GROUPS: [(NamedGroup, u8, u16, FfdheGroup<'static>); 5] = [
    (NamedGroup::FFDHE2048, 1, 2048, ffdhe_groups::FFDHE2048),
    (NamedGroup::FFDHE3072, 2, 3072, ffdhe_groups::FFDHE3072),
    (NamedGroup::FFDHE4096, 4, 4096, ffdhe_groups::FFDHE4096),
    (NamedGroup::FFDHE6144, 8, 6144, ffdhe_groups::FFDHE6144),
    (NamedGroup::FFDHE8192, 16, 8192, ffdhe_groups::FFDHE8192),
];

pub const MAX_SUPPORTED_GROUPS: usize = GROUPS.len();
pub const ALL_GROUPS: u8 = 0b1_1111;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Inclusive modulus floor, at least 2048. Use 3072 for the stronger profile.
    pub min_bits: u16,
    /// Bits 0 through 4 correspond to RFC 7919 IDs 0x0100 through 0x0104.
    pub allowed_groups: u8,
    pub max_supported_groups: usize,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if self.min_bits < 2048
            || self.allowed_groups & !ALL_GROUPS != 0
            || !(1..=MAX_SUPPORTED_GROUPS).contains(&self.max_supported_groups)
            || !GROUPS
                .iter()
                .any(|&(_, bit, bits, _)| self.permits(bit, bits))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn permits(self, bit: u8, bits: u16) -> bool {
        bits >= self.min_bits && self.allowed_groups & bit != 0
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            min_bits: self.min_bits.max(live.min_bits),
            allowed_groups: self.allowed_groups & live.allowed_groups,
            max_supported_groups: self.max_supported_groups.min(live.max_supported_groups),
        }
        .validate()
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
    /// Entire ClientHello supported_groups extension data including the
    /// two-byte vector length. Never filter, truncate or deduplicate it.
    pub supported_groups: &'a [u8],
    /// Negotiated IANA code point. No unnamed or implicit DH fallback.
    pub selected_group: u16,
    /// Exact big-endian p and g from the exchange, without normalization.
    pub parameters: FfdheGroup<'a>,
    pub fresh_ephemeral_exchange: bool,
}

/// Internal reasons only. Return one uniform refusal to peers.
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
    InvalidOffer,
    DuplicateGroup,
    GroupRejected,
    InvalidSelection,
    Capacity,
}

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

fn require_direct_user(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    // A second role could supply unconfined scope for an OU-only writer.
    if !access.direct
        || access.user.0 <= 0
        || access.user.1 == 0
        || access.user != access.admin
        || access.domain != Some(tenant)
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

/// Trusted adapter for sealed principals. Fix the implementation at startup
/// with [`crate::tls_ffdhe_group_floor_host!`], independently of request data.
pub trait Host {
    type User;
    type Admin;
    fn access<'a>(user: &Self::User, admin: &'a Self::Admin) -> Access<'a>;
}

/// Invoke in the host crate that depends on setjoin-authz.
#[macro_export]
macro_rules! tls_ffdhe_group_floor_host {
    ($vis:vis $name:ident) => {
        $vis struct $name;

        impl $crate::tls_ffdhe_group_floor_guard::Host for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;
            type Admin = ::setjoin_authz::principals::AdminPrincipal;

            fn access<'a>(
                user: &Self::User,
                admin: &'a Self::Admin,
            ) -> $crate::tls_ffdhe_group_floor_guard::Access<'a> {
                $crate::tls_ffdhe_group_floor_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    domain: user.domain_id(),
                    direct: !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    global_any: admin.global_any(&["security.write", "users.impersonate"]),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            }
        }
    };
}

pub struct Guard<H: Host> {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    host: PhantomData<fn() -> H>,
}

impl<H: Host> Guard<H> {
    pub fn new(binding: Binding, initial: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: initial.validate()?,
            last_now: 0,
            host: PhantomData,
        })
    }

    /// Clockless lifecycle evidence can only increase terminal precedence.
    /// Success here alone grants no access.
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

    /// Check the current administrator and listener policy before examining
    /// the offer. Use trusted, nondecreasing Unix seconds.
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
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        // A bad peer offer cannot undo a valid control-plane tightening.
        self.held_floor = floor;
        self.last_now = now;
        request.check(floor)
    }
}

impl Request<'_> {
    fn check(self, floor: Policy) -> Result<(), Denial> {
        let [hi, lo, wire @ ..] = self.supported_groups else {
            return Err(Denial::InvalidOffer);
        };
        let (groups, remainder) = wire.as_chunks::<2>();
        if usize::from(u16::from_be_bytes([*hi, *lo])) != wire.len()
            || !remainder.is_empty()
            || !(1..=floor.max_supported_groups).contains(&groups.len())
        {
            return Err(Denial::InvalidOffer);
        }

        let mut seen = Vec::new();
        seen.try_reserve(groups.len())
            .map_err(|_| Denial::Capacity)?;
        let mut selected = None;
        for &encoded in groups {
            let id = u16::from_be_bytes(encoded);
            if seen.contains(&id) {
                return Err(Denial::DuplicateGroup);
            }
            let &(_, bit, bits, params) = GROUPS
                .iter()
                .find(|(name, ..)| u16::from(*name) == id)
                .ok_or(Denial::GroupRejected)?;
            if !floor.permits(bit, bits) {
                return Err(Denial::GroupRejected);
            }
            seen.push(id);
            if id == self.selected_group {
                selected = Some(params);
            }
        }
        // Equality against bounded public constants also rejects padded,
        // same-length custom and mismatched primes or generators.
        if !self.fresh_ephemeral_exchange || selected != Some(self.parameters) {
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

    const BINDING: Binding = Binding {
        tenant_id: 17,
        listener_id: 23,
        generation: Generation(4),
    };
    const BASE: Policy = Policy {
        min_bits: 2048,
        allowed_groups: ALL_GROUPS,
        max_supported_groups: MAX_SUPPORTED_GROUPS,
    };
    const STRICT: Policy = Policy {
        min_bits: 3072,
        allowed_groups: 0b0_0111,
        max_supported_groups: 1,
    };
    const OFFER: Request<'static> = Request {
        binding: BINDING,
        supported_groups: &[0, 2, 1, 1],
        selected_group: 0x0101,
        parameters: ffdhe_groups::FFDHE3072,
        fresh_ephemeral_exchange: true,
    };
    const SMALL: Request<'static> = Request {
        supported_groups: &[0, 2, 1, 0],
        selected_group: 0x0100,
        parameters: ffdhe_groups::FFDHE2048,
        ..OFFER
    };
    const LARGE: Request<'static> = Request {
        supported_groups: &[0, 2, 1, 4],
        selected_group: 0x0104,
        parameters: ffdhe_groups::FFDHE8192,
        ..OFFER
    };

    struct TestHost;
    type Listener = Guard<TestHost>;
    impl Host for TestHost {
        type User = ();
        type Admin = Access<'static>;
        fn access<'a>(_: &(), admin: &'a Self::Admin) -> Access<'a> {
            *admin
        }
    }

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn admin() -> Access<'static> {
        static CLASSES: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security"]));
        static GRANTS: LazyLock<BTreeSet<String>> = LazyLock::new(|| names(&["security.write"]));
        Access {
            user: (3, 8),
            admin: (3, 8),
            domain: Some(17),
            direct: true,
            admin_scope: Some(17),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&CLASSES),
            permissions: &GRANTS,
        }
    }

    fn live(policy: Policy) -> Live {
        Live {
            binding: BINDING,
            evidence: Evidence::default(),
            state: State::Active,
            policy,
        }
    }

    fn guard() -> Listener {
        Listener::new(BINDING, BASE).unwrap()
    }

    fn check(
        g: &mut Listener,
        policy: Policy,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        g.authorize(&(), &admin(), live(policy), request, now)
    }

    #[test]
    fn only_the_five_rfc7919_ids_and_their_exact_parameters_pass() {
        let all = [0, 10, 1, 0, 1, 1, 1, 2, 1, 3, 1, 4];
        for (name, bit, bits, parameters) in GROUPS {
            let selected_group = u16::from(name);
            assert_eq!(parameters.p.len() * 8, usize::from(bits));
            assert_eq!(parameters.g, &[2]);
            let request = Request {
                supported_groups: &all,
                selected_group,
                parameters,
                ..OFFER
            };
            assert_eq!(check(&mut guard(), BASE, request, 0), Ok(()));
            let [hi, lo] = selected_group.to_be_bytes();
            let single = [0, 2, hi, lo];
            let pinned = Policy {
                min_bits: bits,
                allowed_groups: bit,
                ..BASE
            };
            assert_eq!(
                check(
                    &mut guard(),
                    pinned,
                    Request {
                        supported_groups: &single,
                        ..request
                    },
                    0
                ),
                Ok(())
            );
            let mut custom = parameters.p.to_vec();
            custom[1] ^= 1;
            for bad in [
                FfdheGroup {
                    p: &custom,
                    ..parameters
                },
                FfdheGroup {
                    g: &[3],
                    ..parameters
                },
                FfdheGroup {
                    p: &[1; 128],
                    ..parameters
                },
                FfdheGroup {
                    p: &[1; 1025],
                    ..parameters
                },
            ] {
                assert_eq!(
                    check(
                        &mut guard(),
                        BASE,
                        Request {
                            parameters: bad,
                            ..request
                        },
                        0
                    ),
                    Err(InvalidSelection)
                );
            }
        }
        for id in 0..=u16::MAX {
            if !(0x0100..=0x0104).contains(&id) {
                let [hi, lo] = id.to_be_bytes();
                let bad = Request {
                    supported_groups: &[0, 4, 1, 1, hi, lo],
                    ..OFFER
                };
                assert_eq!(bad.check(BASE), Err(GroupRejected));
            }
        }
    }

    #[test]
    fn rejects_legacy_fallback_and_unoffered_or_mislabelled_selection() {
        for bad in [
            Request {
                fresh_ephemeral_exchange: false,
                ..OFFER
            },
            Request {
                selected_group: 0,
                ..OFFER
            },
            Request {
                parameters: SMALL.parameters,
                ..OFFER
            },
            Request {
                supported_groups: SMALL.supported_groups,
                ..OFFER
            },
        ] {
            let result = check(&mut guard(), BASE, bad, 0);
            assert_eq!(result, Err(InvalidSelection));
            assert_eq!(format!("{result:?}"), "Err(InvalidSelection)");
        }
    }

    #[test]
    fn checks_complete_wire_vector_before_admission() {
        let malformed: &[&[u8]] = &[
            &[],
            &[0],
            &[0, 0],
            &[0, 1, 1],
            &[0, 3, 1, 1, 1],
            &[0, 4, 1, 1],
            &[0, 2, 1, 1, 1, 2],
            &[255, 255, 1, 1],
            &[0, 12, 1, 1, 1, 2, 1, 3, 1, 4, 1, 0, 1, 1],
        ];
        let mut g = guard();
        for &supported_groups in malformed {
            assert_eq!(
                check(
                    &mut g,
                    BASE,
                    Request {
                        supported_groups,
                        ..OFFER
                    },
                    0
                ),
                Err(InvalidOffer)
            );
        }
        let duplicate = Request {
            supported_groups: &[0, 6, 1, 1, 1, 2, 1, 2],
            ..OFFER
        };
        assert_eq!(check(&mut g, BASE, duplicate, 0), Err(DuplicateGroup));
        let weak_tail = Request {
            supported_groups: &[0, 4, 1, 1, 1, 0],
            ..OFFER
        };
        assert_eq!(
            check(
                &mut g,
                Policy {
                    min_bits: 3072,
                    ..BASE
                },
                weak_tail,
                0
            ),
            Err(GroupRejected)
        );
        assert_eq!(check(&mut g, BASE, OFFER, 0), Ok(()));
    }

    #[test]
    fn stale_looser_policy_cannot_restore_any_limit_even_after_peer_denial() {
        let mut g = guard();
        assert_eq!(check(&mut g, STRICT, SMALL, 7), Err(GroupRejected));
        assert_eq!(check(&mut g, BASE, SMALL, 7), Err(GroupRejected));
        assert_eq!(check(&mut g, BASE, LARGE, 7), Err(GroupRejected));
        let two = Request {
            supported_groups: &[0, 4, 1, 1, 1, 2],
            ..OFFER
        };
        assert_eq!(check(&mut g, BASE, two, 7), Err(InvalidOffer));
        assert_eq!(check(&mut g, BASE, OFFER, 7), Ok(()));
        assert!(g.held_floor == STRICT);
    }

    #[test]
    fn disjoint_or_effectively_empty_intersection_is_atomic() {
        let mut g = guard();
        assert_eq!(check(&mut g, STRICT, OFFER, 4), Ok(()));
        for policy in [
            Policy {
                allowed_groups: 0b1_1000,
                ..BASE
            },
            // The only common bit is below the held minimum.
            Policy {
                allowed_groups: 0b1_0001,
                ..BASE
            },
            // The incoming minimum rules out every previously permitted group.
            Policy {
                min_bits: 6144,
                ..BASE
            },
        ] {
            assert!(policy.validate().is_ok());
            assert_eq!(check(&mut g, policy, LARGE, 99), Err(InvalidPolicy));
            assert!(g.held_floor == STRICT);
            assert_eq!(check(&mut g, BASE, OFFER, 4), Ok(()));
        }
    }

    #[test]
    fn bad_policy_or_clock_never_poisons_floor_or_time() {
        let mut g = guard();
        assert_eq!(check(&mut g, BASE, SMALL, 0), Ok(()));
        for policy in [
            Policy {
                min_bits: 2047,
                ..STRICT
            },
            Policy {
                min_bits: 8193,
                ..BASE
            },
            Policy {
                allowed_groups: 0,
                ..BASE
            },
            Policy {
                allowed_groups: 1,
                ..STRICT
            },
            Policy {
                allowed_groups: 0x82,
                ..STRICT
            },
            Policy {
                max_supported_groups: 0,
                ..STRICT
            },
            Policy {
                max_supported_groups: usize::MAX,
                ..STRICT
            },
        ] {
            assert!(matches!(Listener::new(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(check(&mut g, policy, OFFER, 100), Err(InvalidPolicy));
            assert_eq!(check(&mut g, BASE, SMALL, 1), Ok(()));
        }
        for now in [i64::MIN, -1, 0, i64::MAX] {
            assert_eq!(check(&mut g, STRICT, OFFER, now), Err(InvalidClock));
            assert!(g.held_floor == BASE);
            assert_eq!(check(&mut g, BASE, SMALL, 1), Ok(()));
        }
        assert_eq!(check(&mut g, BASE, LARGE, i64::MAX - 1), Ok(()));
    }

    #[test]
    fn invalid_and_foreign_bindings_never_read_or_write_latches() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                listener_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Listener::new(binding, BASE), Err(InvalidBinding)));
        }
        let revoked = Evidence {
            revoked: true,
            ..Evidence::default()
        };
        for binding in [
            Binding {
                tenant_id: 19,
                ..BINDING
            },
            Binding {
                listener_id: 25,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..OFFER };
            let quarantine = Live {
                state: State::Quarantined,
                ..live(BASE)
            };
            let stopped = Live {
                evidence: revoked,
                ..quarantine
            };
            assert_eq!(g.observe(binding, revoked), Err(InvalidBinding));
            assert_eq!(
                g.authorize(&(), &admin(), quarantine, foreign, 0),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.authorize(&(), &admin(), stopped, foreign, 0),
                Err(InvalidBinding)
            );
            assert_eq!(
                g.authorize(&(), &admin(), Live { binding, ..stopped }, OFFER, 0),
                Err(InvalidBinding)
            );
            assert_eq!(check(&mut g, BASE, OFFER, 0), Ok(()));
            assert_eq!(g.observe(BINDING, revoked), Err(Revoked));
            assert_eq!(g.observe(binding, revoked), Err(InvalidBinding));
            assert_eq!(
                g.authorize(&(), &admin(), stopped, foreign, 0),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn terminal_evidence_upgrades_without_clock_or_authority() {
        let mut g = guard();
        let open = Evidence::default();
        let actor = Access {
            direct: false,
            ..admin()
        };
        for (evidence, reason) in [
            (
                Evidence {
                    disabled: true,
                    ..open
                },
                Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    ..open
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    revoked: true,
                    ..open
                },
                Compromised,
            ),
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
            let stopped = Live {
                evidence,
                state: State::Quarantined,
                ..live(Policy {
                    min_bits: 0,
                    ..BASE
                })
            };
            assert_eq!(g.authorize(&(), &actor, stopped, OFFER, -1), Err(reason));
            assert_eq!(g.observe(BINDING, open), Err(reason));
            assert_eq!(
                g.observe(
                    BINDING,
                    Evidence {
                        disabled: true,
                        ..open
                    }
                ),
                Err(reason)
            );
            assert_eq!(check(&mut g, BASE, OFFER, 0), Err(reason));
        }
    }

    #[test]
    fn direct_tenant_security_writer_precedes_state_policy_clock_and_offer() {
        let a = admin();
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..live(STRICT)
        };
        let invalid = live(Policy {
            min_bits: 0,
            ..BASE
        });
        let empty = Request {
            supported_groups: &[],
            ..OFFER
        };
        for bad in [
            Access { direct: false, ..a },
            Access { domain: None, ..a },
            Access {
                domain: Some(18),
                ..a
            },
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
            Access { classes: None, ..a },
        ] {
            for snapshot in [quarantine, invalid, live(STRICT)] {
                assert_eq!(g.authorize(&(), &bad, snapshot, empty, -1), Err(Forbidden));
            }
            assert_eq!(
                g.authorize(&(), &bad, live(STRICT), empty, 10),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.authorize(&(), &a, quarantine, OFFER, 10),
            Err(Quarantined)
        );
        assert_eq!(
            g.authorize(
                &(),
                &a,
                Live {
                    state: State::Unknown,
                    ..quarantine
                },
                OFFER,
                10
            ),
            Err(Unknown)
        );
        assert_eq!(check(&mut g, BASE, SMALL, 0), Ok(()));
    }

    #[test]
    fn security_subset_accepts_equality_and_matches_the_catalog() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, catalog) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = catalog.split_once("];").unwrap();
        let permissions: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(permissions, names(SECURITY_PERMISSIONS));
        let a = admin();
        assert_eq!(
            require_direct_user(
                Access {
                    permissions: &permissions,
                    ..a
                },
                17
            ),
            Ok(())
        );
        for bad in [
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
        ] {
            assert_eq!(require_direct_user(bad, 17), Err(Forbidden));
        }
    }
}
