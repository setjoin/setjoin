//! Administrative DKIM signing admission for one provisioned domain generation.
//! RFC 8301 recommends 2048-bit RSA, which is the local minimum. RFC 8463
//! Ed25519 is separately configurable. Both require SHA-256.
//!
//! Bind the domain and selector inventory to the resource independently of
//! requests. Serialize checks and events, persist stops and floors on restart,
//! and use a new generation for replacement pins. Only sign with the exact
//! admitted key and tags. The provider owns key validation and custody.
#![forbid(unsafe_code)]

pub use crate::dkim_key_bits_floor_guard::{
    Binding, PublicKey, State, VerificationKey, MAX_SELECTORS,
};
use crate::dkim_key_length_floor_guard::{Owner, Scope};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MIN_RSA_BITS: u16 = 2048;
const MAX_RSA_BITS: u16 = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    InvalidDomain,
    InvalidSelector,
    InvalidExpiry,
    InvalidPin,
    DuplicateSelector,
    ReusedKey,
    Capacity,
    PinMismatch,
    InvalidKey,
    UnsupportedAlgorithm,
    WeakRsa,
    BodyLengthForbidden,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub min_rsa_bits: u16,
    pub allow_rsa: bool,
    pub allow_ed25519: bool,
    pub forbid_body_length: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_rsa_bits: MIN_RSA_BITS,
            allow_rsa: true,
            allow_ed25519: true,
            forbid_body_length: true,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&self.min_rsa_bits)
            || !(self.allow_rsa || self.allow_ed25519)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            min_rsa_bits: self.min_rsa_bits.max(live.min_rsa_bits),
            allow_rsa: self.allow_rsa && live.allow_rsa,
            allow_ed25519: self.allow_ed25519 && live.allow_ed25519,
            forbid_body_length: self.forbid_body_length || live.forbid_body_length,
        }
        .validate()
    }
}

/// Trusted authority snapshot. Supply the strongest concurrent state.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy>,
}

/// Independent signer inventory. Hash the unsigned RSA modulus (fixed
/// provider-checked exponent) or the 32 raw Ed25519 public key bytes.
#[derive(Clone, Copy)]
pub struct Pin<'a> {
    pub selector: &'a str,
    pub public_key_sha256: [u8; 32],
    /// Exclusive UTC Unix second, fixed for this generation.
    pub expires_at: i64,
}

/// Supply unique parsed tags and authoritative DNS evidence for this owner.
/// The provider verifies the RSA exponent and Ed25519 point and subgroup.
/// Missing p= is None. An empty component means explicit DNS revocation.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub domain: &'a str,
    pub selector: &'a str,
    pub algorithm: &'a str,
    pub p: Option<PublicKey<'a>>,
    /// Parsed l= octets. Some(0) is still a body length tag.
    pub body_length: Option<u64>,
}

// Security column of admin-identity's private PERM_CLASSES, including shared
// grants. The catalog test below detects changes across the crate boundary.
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

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // Aggregated OU reach and permissions must come from a single local role.
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || global_any
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    // Checks sealed user.domain_id() == Some(tenant), nonzero session
    // generation, and excludes guests, impersonators and agent grants.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        admin.global_any(&crate::MAIL_SECURITY),
    )
}

type KeyDigest = CtOutput<Sha256>;

fn nonzero(digest: KeyDigest) -> Result<KeyDigest, Denial> {
    if digest == KeyDigest::new([0; 32].into()) {
        return Err(Denial::InvalidPin);
    }
    Ok(digest)
}

fn key_evidence(
    algorithm: &str,
    public: PublicKey<'_>,
    floor: Policy,
) -> Result<(VerificationKey, KeyDigest), Denial> {
    let (key, bytes) = match (algorithm, public) {
        ("rsa-sha256", PublicKey::RsaModulus(n)) if floor.allow_rsa => {
            let [first, .., last] = n else {
                return Err(Denial::InvalidKey);
            };
            if *first == 0 || last & 1 == 0 || n.len() > usize::from(MAX_RSA_BITS / 8) {
                return Err(Denial::InvalidKey);
            }
            let modulus_bits = u16::try_from(n.len())
                .ok()
                .and_then(|len| len.checked_mul(8))
                .and_then(|bits| bits.checked_sub(u16::try_from(first.leading_zeros()).ok()?))
                .ok_or(Denial::InvalidKey)?;
            if modulus_bits < floor.min_rsa_bits {
                return Err(Denial::WeakRsa);
            }
            (VerificationKey::Rsa { modulus_bits }, n)
        }
        ("ed25519-sha256", PublicKey::Ed25519(raw)) if floor.allow_ed25519 => {
            // Check the encoded y coordinate independently of the x sign bit.
            let mut y: [u8; 32] = raw.try_into().map_err(|_| Denial::InvalidKey)?;
            *y.last_mut().ok_or(Denial::InvalidKey)? &= 0x7f;
            if KeyDigest::new(y.into()) == KeyDigest::new([0; 32].into())
                || matches!(y.as_slice(), [1, rest @ ..] if rest.iter().all(|&b| b == 0))
                || matches!(y.as_slice(), [0xec..=0xff, rest @ .., 0x7f] if rest.iter().all(|&b| b == 0xff))
            {
                return Err(Denial::InvalidKey);
            }
            (VerificationKey::Ed25519, raw)
        }
        // Includes rsa-sha1, key-type confusion and all noncanonical tags.
        _ => return Err(Denial::UnsupportedAlgorithm),
    };
    Ok((key, nonzero(KeyDigest::new(Sha256::digest(bytes)))?))
}

struct Entry<'a> {
    selector: &'a str,
    digest: KeyDigest,
    expires_at: i64,
    revoked: bool,
}

pub struct KeyBitsRsaFloorGuard<'a> {
    binding: Binding,
    domain: &'a str,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    entries: Vec<Entry<'a>>,
}

impl<'a> KeyBitsRsaFloorGuard<'a> {
    /// Provision from trusted configuration once. No request can install,
    /// replace or extend a pin, including after its entry is reclaimed.
    pub fn new(
        binding: Binding,
        domain: &'a str,
        policy: Policy,
        pins: &[Pin<'a>],
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        let held_floor = policy.validate()?;
        if pins.is_empty() || pins.len() > MAX_SELECTORS {
            return Err(Denial::Capacity);
        }
        // Owner enforces ASCII LDH labels, DNS wire bounds and url::Host::parse
        // with Domain only. IP literals (including mapped IPv6) are never owners.
        Owner::new(domain, "s").map_err(|_| Denial::InvalidDomain)?;
        if domain.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(Denial::InvalidDomain);
        }
        let mut entries: Vec<Entry<'a>> = Vec::new();
        entries
            .try_reserve(pins.len())
            .map_err(|_| Denial::Capacity)?;
        for pin in pins {
            Owner::new(domain, pin.selector).map_err(|_| Denial::InvalidSelector)?;
            if pin.selector.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(Denial::InvalidSelector);
            }
            if pin.expires_at <= 0 || jiff::Timestamp::from_second(pin.expires_at).is_err() {
                return Err(Denial::InvalidExpiry);
            }
            let digest = nonzero(KeyDigest::new(pin.public_key_sha256.into()))?;
            for entry in &entries {
                if entry.selector == pin.selector {
                    return Err(Denial::DuplicateSelector);
                }
                if entry.digest == digest {
                    return Err(Denial::ReusedKey);
                }
            }
            entries.push(Entry {
                selector: pin.selector,
                digest,
                expires_at: pin.expires_at,
                revoked: false,
            });
        }
        Ok(Self {
            binding,
            domain,
            terminal: State::Active,
            held_floor,
            last_now: 0,
            entries,
        })
    }

    /// Apply trusted resource stops without a clock or policy. Quarantine
    /// is reversible and visible only during an authorized check.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(state);
        let denial = match strongest {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        Err(denial)
    }

    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<VerificationKey, Denial> {
        self.admit(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn admit(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<VerificationKey, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }

        // Commit valid authority evidence even if this candidate fails.
        self.held_floor = floor;
        self.last_now = now;
        self.entries.retain(|entry| now < entry.expires_at);

        // Exact matches to bounded ASCII names exclude aliases and invisibles.
        if request.domain != self.domain {
            return Err(Denial::InvalidDomain);
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.selector == request.selector)
            .ok_or(Denial::InvalidSelector)?;
        if matches!(
            request.p,
            Some(PublicKey::RsaModulus([]) | PublicKey::Ed25519([]))
        ) {
            entry.revoked = true;
        }
        if entry.revoked {
            return Err(Denial::Revoked);
        }
        if floor.forbid_body_length && request.body_length.is_some() {
            return Err(Denial::BodyLengthForbidden);
        }
        let (key, digest) = key_evidence(
            request.algorithm,
            request.p.ok_or(Denial::InvalidKey)?,
            floor,
        )?;
        if digest != entry.digest {
            return Err(Denial::PinMismatch);
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 11,
        domain_id: 23,
        generation: Generation(8),
    };
    const BOTH: Policy = Policy {
        min_rsa_bits: 2048,
        allow_rsa: true,
        allow_ed25519: true,
        forbid_body_length: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(BOTH),
    };
    const MODULUS: &[u8] = &[0xff; 256];
    const RAW: &[u8] = &[7; 32];
    const RSA: Request<'static> = Request {
        binding: BINDING,
        domain: "example.test",
        selector: "mail.1",
        algorithm: "rsa-sha256",
        p: Some(PublicKey::RsaModulus(MODULUS)),
        body_length: None,
    };
    const ED: Request<'static> = Request {
        selector: "mail.2",
        algorithm: "ed25519-sha256",
        p: Some(PublicKey::Ed25519(RAW)),
        ..RSA
    };
    const EMPTY: Request<'static> = Request {
        p: Some(PublicKey::RsaModulus(&[])),
        ..RSA
    };

    fn pins() -> [Pin<'static>; 2] {
        [
            Pin {
                selector: RSA.selector,
                public_key_sha256: Sha256::digest(MODULUS).into(),
                expires_at: 10,
            },
            Pin {
                selector: ED.selector,
                public_key_sha256: Sha256::digest(RAW).into(),
                expires_at: 20,
            },
        ]
    }

    fn guard() -> KeyBitsRsaFloorGuard<'static> {
        KeyBitsRsaFloorGuard::new(BINDING, RSA.domain, BOTH, &pins()).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn both_bindings_precede_observation_and_cannot_probe_stops() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                KeyBitsRsaFloorGuard::new(binding, RSA.domain, BOTH, &pins()),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 12,
                ..BINDING
            },
            Binding {
                domain_id: 24,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..RSA };
            for state in [State::Quarantined, State::LegalHold] {
                let live = Live { state, ..LIVE };
                assert_eq!(g.admit(live, foreign, 0, allow), Err(InvalidBinding));
                assert_eq!(
                    g.admit(Live { binding, ..live }, RSA, 0, allow),
                    Err(InvalidBinding)
                );
            }
            assert!(g.admit(LIVE, RSA, 0, allow).is_ok());
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Revoked));
            assert_eq!(g.observe(binding, State::LegalHold), Err(InvalidBinding));
            assert_eq!(g.admit(LIVE, foreign, 0, allow), Err(InvalidBinding));
            assert_eq!(g.observe(BINDING, State::Active), Err(Revoked));
        }
    }

    #[test]
    fn clockless_stops_only_escalate_even_when_unauthorized() {
        let mut g = guard();
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let live = Live {
                state,
                policy: None,
                ..LIVE
            };
            assert_eq!(
                g.admit(live, RSA, i64::MAX, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, State::Disabled), Err(reason));
            assert_eq!(g.admit(LIVE, RSA, 0, allow), Err(reason));
        }
    }

    #[test]
    fn authorization_hides_nonterminal_state_and_prevents_mutation() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        for (live, request, now) in [
            (quarantine, RSA, 1),
            (
                Live {
                    policy: None,
                    ..LIVE
                },
                RSA,
                1,
            ),
            (LIVE, RSA, -1),
            (LIVE, EMPTY, 1),
            (LIVE, Request { selector: "", ..ED }, 100),
            (LIVE, Request { p: None, ..RSA }, 1),
        ] {
            assert_eq!(
                g.admit(live, request, now, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.admit(quarantine, EMPTY, 1, allow), Err(Quarantined));
        assert!(g.admit(LIVE, RSA, 0, allow).is_ok());
        assert!(g.admit(LIVE, ED, 0, allow).is_ok());
    }

    #[test]
    fn every_tightening_survives_a_denied_key_and_stale_policy() {
        let mut g = guard();
        let partial = Request {
            body_length: Some(0),
            ..RSA
        };
        let mut default_guard =
            KeyBitsRsaFloorGuard::new(BINDING, RSA.domain, Policy::default(), &pins()).unwrap();
        for length in [0, 1, u64::MAX] {
            let request = Request {
                body_length: Some(length),
                ..ED
            };
            assert_eq!(
                default_guard.admit(LIVE, request, 0, allow),
                Err(BodyLengthForbidden)
            );
        }
        assert!(g.admit(LIVE, partial, 0, allow).is_ok());
        let strict = Policy {
            min_rsa_bits: 3072,
            allow_ed25519: false,
            ..Policy::default()
        };
        let live = Live {
            policy: Some(strict),
            ..LIVE
        };
        assert_eq!(g.admit(live, RSA, 2, allow), Err(WeakRsa));
        assert_eq!(g.admit(LIVE, RSA, 1, allow), Err(ClockRegression));
        assert_eq!(g.admit(LIVE, RSA, 2, allow), Err(WeakRsa));
        assert_eq!(g.admit(LIVE, partial, 2, allow), Err(BodyLengthForbidden));
        assert_eq!(g.admit(LIVE, ED, 2, allow), Err(UnsupportedAlgorithm));
        assert_eq!(g.held_floor, strict);

        let mut g = guard();
        let ed_only = Policy {
            allow_rsa: false,
            ..BOTH
        };
        let live = Live {
            policy: Some(ed_only),
            ..LIVE
        };
        assert_eq!(g.admit(live, ED, 1, allow), Ok(VerificationKey::Ed25519));
        assert_eq!(g.admit(LIVE, RSA, 2, allow), Err(UnsupportedAlgorithm));
    }

    #[test]
    fn disjoint_intersection_leaves_clock_pins_and_policy_untouched() {
        for request in [RSA, ED] {
            let first = Policy {
                allow_rsa: request.algorithm == RSA.algorithm,
                allow_ed25519: request.algorithm == ED.algorithm,
                ..BOTH
            };
            let other = Policy {
                allow_rsa: !first.allow_rsa,
                allow_ed25519: !first.allow_ed25519,
                min_rsa_bits: 8192,
                forbid_body_length: true,
            };
            let mut g = guard();
            assert!(g
                .admit(
                    Live {
                        policy: Some(first),
                        ..LIVE
                    },
                    request,
                    1,
                    allow
                )
                .is_ok());
            let live = Live {
                policy: Some(other),
                ..LIVE
            };
            assert_eq!(g.admit(live, EMPTY, 2, allow), Err(InvalidPolicy));
            assert_eq!(g.admit(live, request, 100, allow), Err(InvalidPolicy));
            assert_eq!(g.held_floor, first);
            assert_eq!(g.last_now, 1);
            assert_eq!(g.entries.len(), 2);
            assert!(g.admit(LIVE, request, 1, allow).is_ok());
        }
    }

    #[test]
    fn invalid_authority_cannot_poison_clock_policy_or_revocation() {
        let mut g = guard();
        assert!(g.admit(LIVE, RSA, 2, allow).is_ok());
        for policy in [
            None,
            Some(Policy {
                min_rsa_bits: 2047,
                ..BOTH
            }),
            Some(Policy {
                min_rsa_bits: 8193,
                ..BOTH
            }),
            Some(Policy {
                allow_rsa: false,
                allow_ed25519: false,
                ..BOTH
            }),
        ] {
            assert_eq!(
                g.admit(Live { policy, ..LIVE }, EMPTY, 100, allow),
                Err(InvalidPolicy)
            );
        }
        let live = Live {
            policy: Some(Policy::default()),
            ..LIVE
        };
        for now in [-1, i64::MAX] {
            assert_eq!(g.admit(live, EMPTY, now, allow), Err(InvalidClock));
        }
        assert_eq!(g.admit(live, EMPTY, 1, allow), Err(ClockRegression));
        assert_eq!(g.held_floor, BOTH);
        assert!(g.admit(LIVE, RSA, 2, allow).is_ok());
    }

    #[test]
    fn empty_p_is_sticky_only_for_the_bound_selector_until_expiry() {
        let mut g = guard();
        assert_eq!(
            g.admit(LIVE, Request { p: None, ..RSA }, 0, allow),
            Err(InvalidKey)
        );
        let wrong = Request {
            domain: "other.test",
            ..EMPTY
        };
        assert_eq!(g.admit(LIVE, wrong, 0, allow), Err(InvalidDomain));
        assert!(g.admit(LIVE, RSA, 0, allow).is_ok());
        let revoked = Request {
            algorithm: "rsa-sha1",
            ..EMPTY
        };
        assert_eq!(g.admit(LIVE, revoked, 1, allow), Err(Revoked));
        assert_eq!(g.admit(LIVE, RSA, 2, allow), Err(Revoked));
        assert_eq!(g.admit(LIVE, ED, 10, allow), Ok(VerificationKey::Ed25519));
        assert_eq!(g.entries.len(), 1);
        assert_eq!(g.admit(LIVE, RSA, 10, allow), Err(InvalidSelector));
        assert_eq!(g.admit(LIVE, RSA, 9, allow), Err(ClockRegression));
        let empty_ed = Request {
            p: Some(PublicKey::Ed25519(&[])),
            ..ED
        };
        assert_eq!(g.admit(LIVE, empty_ed, 11, allow), Err(Revoked));
        assert_eq!(g.admit(LIVE, ED, 11, allow), Err(Revoked));
        assert_eq!(g.admit(LIVE, ED, 20, allow), Err(InvalidSelector));
        assert!(g.entries.is_empty());
    }

    #[test]
    fn rsa_strength_uses_significant_bits_of_a_bounded_unsigned_modulus() {
        let mut short = [0xff; 256];
        short[0] = 0x7f;
        let mut padded = [0xff; 257];
        padded[0] = 0;
        for (n, expected) in [
            (&[0xff; 128][..], Err(WeakRsa)),
            (&short, Err(WeakRsa)),
            (MODULUS, Ok(VerificationKey::Rsa { modulus_bits: 2048 })),
            (
                &[0xff; 1024],
                Ok(VerificationKey::Rsa { modulus_bits: 8192 }),
            ),
            (&[0xff; 1025], Err(InvalidKey)),
            (&[0xfe; 256], Err(InvalidKey)),
            (&padded, Err(InvalidKey)),
        ] {
            let result = key_evidence(RSA.algorithm, PublicKey::RsaModulus(n), BOTH);
            assert_eq!(result.map(|(key, _)| key), expected);
        }
    }

    #[test]
    fn only_matching_sha256_algorithms_and_nonzero_pinned_keys() {
        for request in [
            Request {
                algorithm: "rsa-sha1",
                ..RSA
            },
            Request {
                algorithm: "RSA-SHA256",
                ..RSA
            },
            Request {
                algorithm: ED.algorithm,
                ..RSA
            },
            Request {
                algorithm: RSA.algorithm,
                ..ED
            },
            Request {
                algorithm: "ed25519-sha256 ",
                ..ED
            },
        ] {
            assert_eq!(
                guard().admit(LIVE, request, 0, allow),
                Err(UnsupportedAlgorithm)
            );
        }
        for raw in [&[0; 32][..], &[0xff; 32], &[7; 31], &[7; 33]] {
            let bad = Request {
                p: Some(PublicKey::Ed25519(raw)),
                ..ED
            };
            assert_eq!(guard().admit(LIVE, bad, 0, allow), Err(InvalidKey));
        }
        for bad in [
            Request {
                p: Some(PublicKey::Ed25519(&[8; 32])),
                ..ED
            },
            Request {
                p: Some(PublicKey::RsaModulus(&[0xfd; 256])),
                ..RSA
            },
            Request {
                selector: RSA.selector,
                ..ED
            },
        ] {
            let denial = guard().admit(LIVE, bad, 0, allow).unwrap_err();
            assert_eq!(denial, PinMismatch);
            // A diagnostic must never include the owner, key or digest.
            assert_eq!(format!("{denial:?}"), "PinMismatch");
        }
    }

    #[test]
    fn provisioning_requires_unique_nonzero_pins_and_bounded_expiry() {
        let [rsa, ed] = pins();
        let provision = |inventory: &[Pin<'static>]| {
            KeyBitsRsaFloorGuard::new(BINDING, RSA.domain, BOTH, inventory).map(|_| ())
        };
        assert_eq!(provision(&[]), Err(Capacity));
        assert_eq!(provision(&[rsa; MAX_SELECTORS + 1]), Err(Capacity));
        assert_eq!(provision(&[rsa, rsa]), Err(DuplicateSelector));
        assert_eq!(
            provision(&[
                rsa,
                Pin {
                    selector: ed.selector,
                    ..rsa
                }
            ]),
            Err(ReusedKey)
        );
        assert_eq!(
            provision(&[Pin {
                public_key_sha256: [0; 32],
                ..rsa
            }]),
            Err(InvalidPin)
        );
        for expires_at in [-1, 0, i64::MAX] {
            assert_eq!(provision(&[Pin { expires_at, ..rsa }]), Err(InvalidExpiry));
        }
    }

    #[test]
    fn owner_and_algorithm_reject_aliases_controls_and_invisible_text() {
        for domain in [
            "example",
            "example.test.",
            "xn--a.test",
            "127.1",
            "[::ffff:7f00:1]",
        ] {
            assert!(matches!(
                KeyBitsRsaFloorGuard::new(BINDING, domain, BOTH, &pins()),
                Err(InvalidDomain)
            ));
        }
        let [rsa, _] = pins();
        for c in [
            '\0',
            '\u{000c}',
            '\n',
            '\u{007f}',
            '\u{0085}',
            '\u{009f}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let domain = format!("a{c}.test");
            let selector = &format!("mail{c}");
            let pin = Pin { selector, ..rsa };
            assert!(matches!(
                KeyBitsRsaFloorGuard::new(BINDING, &domain, BOTH, &pins()),
                Err(InvalidDomain)
            ));
            assert!(matches!(
                KeyBitsRsaFloorGuard::new(BINDING, RSA.domain, BOTH, &[pin]),
                Err(InvalidSelector)
            ));
            let bad = Request {
                algorithm: &format!("rsa-sha256{c}"),
                ..RSA
            };
            assert_eq!(
                guard().admit(LIVE, bad, 0, allow),
                Err(UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn one_tenant_role_with_exact_security_permissions_and_enforced_sod() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let catalog: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            catalog,
            SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect()
        );

        let tenant = BINDING.tenant_id;
        let local = Some(tenant);
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let grants = BTreeSet::from(["mail.security".to_owned()]);
        let classes = Some(&security);
        let check = |scope, roles, free, sod, perms: &BTreeSet<String>, global| {
            require_security(tenant, scope, roles, free, sod, perms, global)
        };
        assert_eq!(check(local, 1, true, classes, &grants, false), Ok(()));
        assert_eq!(check(local, 1, true, classes, &catalog, false), Ok(()));
        for (scope, roles, free, sod, global) in [
            (None, 1, true, classes, false),
            (Some(12), 1, true, classes, false),
            (local, 0, true, classes, false),
            (local, 2, true, classes, false),
            (local, 1, false, classes, false),
            (local, 1, true, None, false),
            (local, 1, true, Some(&mixed), false),
            (local, 1, true, classes, true),
        ] {
            assert_eq!(
                check(scope, roles, free, sod, &grants, global),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(local, 1, true, classes, &BTreeSet::new(), false),
            Err(Forbidden)
        );
        for other in [
            "users.impersonate",
            "domains.write",
            "audit.read",
            "unknown",
        ] {
            let mut bad = grants.clone();
            bad.insert(other.to_owned());
            assert_eq!(check(local, 1, true, classes, &bad, false), Err(Forbidden));
        }
    }
}
