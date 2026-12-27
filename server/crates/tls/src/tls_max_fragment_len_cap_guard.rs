//! Opt-in record admission for a listener requiring an explicit negotiated
//! limit (RFC 6066 §4, RFC 8449 §§4–5). Serialize policy and lifecycle updates
//! through one guard per trusted listener generation. Retire it on state loss.
//!
//! Use [`crate::tls_ffdhe_group_floor_host!`] for the policy operator's sealed
//! principals. The transport verifies framing, extension uniqueness, the
//! transcript and the negotiated values for this direction. Check each record
//! before queueing it, atomically with the transport's outstanding count.
//! Never take identity, policy, time or inventory from the peer.
#![forbid(unsafe_code)]

pub use crate::client_reneg_block_guard::{TLS12, TLS13};
pub use crate::tls_ffdhe_group_floor_guard::{Access, Binding, Evidence, Generation, Host, State};
use std::marker::PhantomData;

const TLS12_MAX: u16 = 16_384;
const TLS13_MAX: u16 = 16_385;
/// Local queue ceiling, independent of the protocol's per-record limit.
pub const MAX_UNACKED_RECORDS: usize = 64;

/// Inclusive limits. The minimum applies to the negotiated capacity, never
/// to the amount of useful data in an individual record.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub min_limit: u16,
    pub max_limit: u16,
    pub max_unacked_records: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        min_limit: 64,
        max_limit: TLS13_MAX,
        max_unacked_records: MAX_UNACKED_RECORDS,
    };

    fn validate(self) -> Result<Self, Denial> {
        if self.min_limit < Self::MAX.min_limit
            || self.min_limit > self.max_limit
            || self.max_limit > TLS13_MAX
            || !(1..=MAX_UNACKED_RECORDS).contains(&self.max_unacked_records)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            min_limit: self.min_limit.max(live.min_limit),
            max_limit: self.max_limit.min(live.max_limit),
            max_unacked_records: self.max_unacked_records.min(live.max_unacked_records),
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
pub struct Request {
    pub binding: Binding,
    /// Negotiated version, never the legacy record header version.
    pub version: u16,
    /// Negotiated receive limit for this direction, in octets.
    pub record_size_limit: Option<u16>,
    /// Negotiated RFC 6066 wire code, not a byte count or an unselected offer.
    pub max_fragment_length: Option<u8>,
    /// TLSPlaintext fragment length for TLS 1.2. For TLS 1.3 count the
    /// complete TLSInnerPlaintext including its type and any padding.
    pub plaintext_len: usize,
    /// Trusted outstanding inventory before admitting this record.
    pub unacked_records: usize,
}

/// Internal reasons only. Give peers one uniform refusal.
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
    ConflictingExtensions,
    MissingLimit,
    InvalidLimit,
    InvalidRecord,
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
    // The host supplies classes only when admin.sod_enforced(). A second
    // role could supply unconfined reach to an OU-only writer.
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

    /// Observe trusted terminal events even when the clock or policy is
    /// unavailable. Only stronger evidence can replace a latched denial.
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

    /// Use nondecreasing local seconds. A rejected record cannot undo a
    /// valid control-plane tightening, even across stale policy reloads.
    pub fn authorize(
        &mut self,
        user: &H::User,
        admin: &H::Admin,
        live: Live,
        request: Request,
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
        self.held_floor = floor;
        self.last_now = now;
        request.check(floor)
    }
}

impl Request {
    fn check(self, floor: Policy) -> Result<(), Denial> {
        let protocol_max = match self.version {
            TLS12 => TLS12_MAX,
            TLS13 => TLS13_MAX,
            _ => return Err(Denial::VersionRejected),
        };
        let limit = match (self.record_size_limit, self.max_fragment_length) {
            (Some(_), Some(_)) => return Err(Denial::ConflictingExtensions),
            (None, None) => return Err(Denial::MissingLimit),
            (Some(limit), None) => limit,
            (None, Some(1)) => 512,
            (None, Some(2)) => 1024,
            (None, Some(3)) => 2048,
            (None, Some(4)) => 4096,
            (None, Some(_)) => return Err(Denial::InvalidLimit),
        };
        if limit > protocol_max || !(floor.min_limit..=floor.max_limit).contains(&limit) {
            return Err(Denial::InvalidLimit);
        }
        if (self.version == TLS13 && self.plaintext_len == 0)
            || self.plaintext_len > usize::from(limit)
        {
            return Err(Denial::InvalidRecord);
        }
        let projected = self
            .unacked_records
            .checked_add(1)
            .ok_or(Denial::Capacity)?;
        if projected > floor.max_unacked_records {
            return Err(Denial::Capacity);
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
    const GOOD: Request = Request {
        binding: LOCAL,
        version: TLS13,
        record_size_limit: Some(1024),
        max_fragment_length: None,
        plaintext_len: 1,
        unacked_records: 0,
    };
    const STRICT: Policy = Policy {
        min_limit: 512,
        max_limit: 2048,
        max_unacked_records: 2,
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

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|s| s.to_string()).collect()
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

    fn live(policy: Policy) -> Live {
        Live {
            binding: LOCAL,
            evidence: Evidence::default(),
            state: State::Active,
            policy,
        }
    }

    fn guard() -> Listener {
        Listener::new(LOCAL, Policy::MAX).unwrap()
    }

    fn check(g: &mut Listener, policy: Policy, req: Request, now: i64) -> Result<(), Denial> {
        g.authorize(&(), &admin(), live(policy), req, now)
    }

    #[test]
    fn binding_precedes_all_state_reads_and_writes() {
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
                Listener::new(binding, STRICT),
                Err(InvalidBinding)
            ));
        }
        let mut quarantine = live(STRICT);
        quarantine.state = State::Quarantined;
        let mut stop = quarantine;
        stop.evidence.compromised = true;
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
            for state in [quarantine, stop] {
                assert_eq!(
                    g.authorize(&(), &admin(), state, foreign, 8),
                    Err(InvalidBinding)
                );
                let other = Live { binding, ..state };
                assert_eq!(
                    g.authorize(&(), &admin(), other, GOOD, 8),
                    Err(InvalidBinding)
                );
            }
            assert_eq!(g.observe(binding, stop.evidence), Err(InvalidBinding));
            assert_eq!(check(&mut g, Policy::MAX, GOOD, 0), Ok(()));
            assert_eq!(g.observe(LOCAL, stop.evidence), Err(Compromised));
            assert_eq!(g.observe(binding, Evidence::default()), Err(InvalidBinding));
            assert_eq!(check(&mut g, STRICT, foreign, 0), Err(InvalidBinding));
            assert_eq!(
                g.authorize(&(), &admin(), Live { binding, ..stop }, GOOD, 0),
                Err(InvalidBinding)
            );
        }
    }

    #[test]
    fn clockless_evidence_upgrades_before_authorization_and_survives_stale_snapshots() {
        let empty = Evidence::default();
        let events = [
            (
                Evidence {
                    legal_hold: true,
                    ..empty
                },
                LegalHold,
            ),
            (
                Evidence {
                    immutable: true,
                    ..empty
                },
                Immutable,
            ),
            (
                Evidence {
                    locked: true,
                    ..empty
                },
                Locked,
            ),
            (
                Evidence {
                    compromised: true,
                    ..empty
                },
                Compromised,
            ),
            (
                Evidence {
                    revoked: true,
                    ..empty
                },
                Revoked,
            ),
            (
                Evidence {
                    disabled: true,
                    ..empty
                },
                Disabled,
            ),
        ];
        let bad = Access {
            direct: false,
            ..admin()
        };
        for (i, (first, reason)) in events.into_iter().enumerate() {
            for (j, (evidence, other)) in events.into_iter().enumerate() {
                let mut g = guard();
                assert_eq!(g.observe(LOCAL, first), Err(reason));
                let mut snapshot = live(STRICT);
                snapshot.evidence = evidence;
                snapshot.policy.min_limit = 0;
                snapshot.state = State::Quarantined;
                let strongest = if i <= j { reason } else { other };
                assert_eq!(
                    g.authorize(&(), &bad, snapshot, GOOD, i64::MAX),
                    Err(strongest)
                );
                assert_eq!(check(&mut g, STRICT, GOOD, 0), Err(strongest));
            }
        }
        let mut both = live(STRICT);
        both.evidence.revoked = true;
        both.evidence.compromised = true;
        assert_eq!(
            guard().authorize(&(), &bad, both, GOOD, -1),
            Err(Compromised)
        );
    }

    #[test]
    fn direct_single_role_authorization_precedes_state_policy_clock_and_inventory() {
        let a = admin();
        let mut g = guard();
        let mut bad_policy = live(STRICT);
        bad_policy.policy.max_unacked_records = 0;
        let quarantine = Live {
            state: State::Quarantined,
            ..bad_policy
        };
        let unknown = Live {
            state: State::Unknown,
            ..bad_policy
        };
        let bad_request = Request {
            record_size_limit: Some(0),
            unacked_records: usize::MAX,
            ..GOOD
        };
        for bad in [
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
                unconfined: false,
                ..a
            },
            Access {
                global_any: true,
                ..a
            },
            Access { classes: None, ..a },
        ] {
            for snapshot in [quarantine, unknown, bad_policy, live(STRICT)] {
                assert_eq!(
                    g.authorize(&(), &bad, snapshot, bad_request, -1),
                    Err(Forbidden)
                );
            }
            assert_eq!(
                g.authorize(&(), &bad, live(STRICT), GOOD, 8),
                Err(Forbidden)
            );
        }
        assert_eq!(g.authorize(&(), &a, quarantine, GOOD, -1), Err(Quarantined));
        assert_eq!(g.authorize(&(), &a, unknown, GOOD, -1), Err(Unknown));
        assert!(g.held_floor == Policy::MAX);
        assert_eq!(check(&mut g, Policy::MAX, GOOD, 0), Ok(()));
    }

    #[test]
    fn exact_security_class_and_catalog_subset_including_equality() {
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
        let verify = |access| require_direct_user(access, LOCAL.tenant_id);
        assert_eq!(
            verify(Access {
                permissions: &permissions,
                ..a
            }),
            Ok(())
        );
        for bad in [
            Access {
                classes: Some(&names(&["audit"])),
                ..a
            },
            Access {
                classes: Some(&names(&["security", "system"])),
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
                permissions: &names(&["security.write", "security.unknown"]),
                ..a
            },
        ] {
            assert_eq!(verify(bad), Err(Forbidden));
        }
    }

    #[test]
    fn record_size_limit_respects_version_and_includes_inner_type_and_padding() {
        for (version, maximum) in [(TLS12, 16_384), (TLS13, 16_385)] {
            for n in 0..=u16::MAX {
                let req = Request {
                    version,
                    record_size_limit: Some(n),
                    ..GOOD
                };
                if (64..=maximum).contains(&n) {
                    let full = Request {
                        plaintext_len: usize::from(n),
                        ..req
                    };
                    assert_eq!(full.check(Policy::MAX), Ok(()));
                    let excess = Request {
                        plaintext_len: usize::from(n) + 1,
                        ..req
                    };
                    assert_eq!(excess.check(Policy::MAX), Err(InvalidRecord));
                } else {
                    assert_eq!(req.check(Policy::MAX), Err(InvalidLimit));
                }
            }
        }
        for version in [0, 0x0302, 0x0305, u16::MAX] {
            let req = Request { version, ..GOOD };
            assert_eq!(req.check(Policy::MAX), Err(VersionRejected));
        }
        for plaintext_len in [0, usize::MAX] {
            let req = Request {
                plaintext_len,
                ..GOOD
            };
            assert_eq!(req.check(Policy::MAX), Err(InvalidRecord));
        }
    }

    #[test]
    fn require_one_negotiated_extension_and_exact_fragment_codes() {
        let missing = Request {
            record_size_limit: None,
            ..GOOD
        };
        assert_eq!(missing.check(STRICT), Err(MissingLimit));
        for code in 0..=u8::MAX {
            let both = Request {
                max_fragment_length: Some(code),
                ..GOOD
            };
            assert_eq!(both.check(STRICT), Err(ConflictingExtensions));
            let req = Request {
                record_size_limit: None,
                ..both
            };
            if !(1..=4).contains(&code) {
                assert_eq!(req.check(Policy::MAX), Err(InvalidLimit));
                continue;
            }
            let limit = 1_u16 << (8 + code);
            let exact = Policy {
                min_limit: limit,
                max_limit: limit,
                ..STRICT
            };
            let full = Request {
                plaintext_len: usize::from(limit),
                ..req
            };
            assert_eq!(full.check(exact), Ok(()));
            let too_large = Request {
                plaintext_len: full.plaintext_len + 1,
                ..req
            };
            assert_eq!(too_large.check(exact), Err(InvalidRecord));
            assert_eq!(req.check(STRICT).is_ok(), code <= 3);
        }
    }

    #[test]
    fn denied_record_still_tightens_all_limits_against_stale_reloads() {
        let mut g = guard();
        let low = Request {
            record_size_limit: Some(511),
            ..GOOD
        };
        let high = Request {
            record_size_limit: Some(2049),
            ..GOOD
        };
        assert_eq!(check(&mut g, STRICT, low, 7), Err(InvalidLimit));
        assert_eq!(check(&mut g, Policy::MAX, GOOD, 6), Err(InvalidClock));
        for req in [low, high] {
            assert_eq!(check(&mut g, Policy::MAX, req, 7), Err(InvalidLimit));
        }
        for unacked_records in [2, usize::MAX] {
            let req = Request {
                unacked_records,
                ..GOOD
            };
            assert_eq!(check(&mut g, Policy::MAX, req, 7), Err(Capacity));
        }
        for n in [512, 2048] {
            let req = Request {
                record_size_limit: Some(n),
                unacked_records: 1,
                ..GOOD
            };
            assert_eq!(check(&mut g, Policy::MAX, req, 7), Ok(()));
        }
        assert!(g.held_floor == STRICT);
    }

    #[test]
    fn disjoint_reload_is_atomic_and_touching_endpoints_are_valid() {
        let mut g = guard();
        assert_eq!(check(&mut g, STRICT, GOOD, 3), Ok(()));
        for (min_limit, max_limit) in [(64, 511), (2049, 16_385)] {
            let disjoint = Policy {
                min_limit,
                max_limit,
                max_unacked_records: 1,
            };
            assert!(Listener::new(LOCAL, disjoint).is_ok());
            assert_eq!(check(&mut g, disjoint, GOOD, 99), Err(InvalidPolicy));
            assert!(g.held_floor == STRICT);
            assert_eq!(g.last_now, 3);
        }
        let touching = Policy {
            min_limit: 2048,
            ..Policy::MAX
        };
        let at_edge = Request {
            record_size_limit: Some(2048),
            unacked_records: 1,
            ..GOOD
        };
        assert_eq!(check(&mut g, touching, at_edge, 3), Ok(()));
        assert_eq!(check(&mut g, STRICT, GOOD, 3), Err(InvalidLimit));
        assert!(
            g.held_floor
                == Policy {
                    min_limit: 2048,
                    ..STRICT
                }
        );
    }

    #[test]
    fn invalid_live_limits_and_clock_never_poison_held_state() {
        let mut g = guard();
        assert_eq!(check(&mut g, Policy::MAX, GOOD, 10), Ok(()));
        for policy in [
            Policy {
                min_limit: 63,
                ..STRICT
            },
            Policy {
                max_limit: 16_386,
                ..STRICT
            },
            Policy {
                max_limit: 511,
                ..STRICT
            },
            Policy {
                max_unacked_records: 0,
                ..STRICT
            },
            Policy {
                max_unacked_records: MAX_UNACKED_RECORDS + 1,
                ..STRICT
            },
            Policy {
                max_unacked_records: usize::MAX,
                ..STRICT
            },
        ] {
            assert!(matches!(Listener::new(LOCAL, policy), Err(InvalidPolicy)));
            assert_eq!(check(&mut g, policy, GOOD, 99), Err(InvalidPolicy));
        }
        for now in [i64::MIN, -1, 9, i64::MAX] {
            assert_eq!(check(&mut g, STRICT, GOOD, now), Err(InvalidClock));
        }
        assert!(g.held_floor == Policy::MAX);
        assert_eq!(g.last_now, 10);
        assert_eq!(check(&mut g, Policy::MAX, GOOD, 10), Ok(()));
    }
}
