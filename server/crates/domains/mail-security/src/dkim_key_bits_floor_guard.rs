//! RFC 8301 / RFC 8463 key admission with a local 2048-bit RSA minimum.
//! Serialize checks and rotations for one provisioned domain generation.
//! The caller binds the DNS name to its ID, supplies fresh trusted policy,
//! time and DNS evidence, and preserves floors, stops and pins across restarts.
//! A rotation makes exactly one selector current. Superseded names and keys
//! remain reserved until their original exclusive deadlines.
//!
//! Admission never verifies a signature. Use only the admitted key and owner
//! for that operation and never fall back to an older selector on denial.
#![forbid(unsafe_code)]

pub use crate::dkim_ed25519_key_pin_guard::{Binding, PublicKey, VerificationKey};
use crate::dkim_key_length_floor_guard::{Owner, Scope};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_SELECTORS: usize = crate::dkim_key_length_floor_guard::MAX_SELECTORS;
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
    InvalidExpiry,
    InvalidDomain,
    InvalidSelector,
    UnsupportedAlgorithm,
    InvalidKey,
    WeakRsa,
    DuplicateSelector,
    ReusedKey,
    PinMismatch,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub min_rsa_bits: u16,
    pub allow_rsa: bool,
    pub allow_ed25519: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_rsa_bits: MIN_RSA_BITS,
            allow_rsa: true,
            allow_ed25519: true,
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
        }
        .validate()
    }
}

/// In increasing priority. Report the strongest matching authority signal.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy>,
}

/// Supply unambiguous parsed tags from one authoritative DNS answer for
/// this exact owner. Never take p= from the requesting user. Missing p= is
/// None. Empty p= is an empty component of the indicated type. The provider
/// validates the Ed25519 point and subgroup or the expected RSA exponent
/// and supplies the unsigned big-endian modulus without DER padding.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub domain: &'a str,
    pub selector: &'a str,
    pub algorithm: &'a str,
    pub p: Option<PublicKey<'a>>,
}

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared permissions. A catalog drift test keeps the subset check exact.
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
    // is_unconfined and permissions aggregate across grants. Do not
    // combine an OU-restricted grant with a second, unrestricted role.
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

fn authorize(
    tenant: i64,
    user: &UserPrincipal,
    admin: Option<&AdminPrincipal>,
) -> Result<(), Denial> {
    // Checks the sealed user.domain_id() == Some(tenant), nonzero generation
    // and absence of guest, impersonation and agent authority.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    let Some(admin) = admin else {
        return Ok(());
    };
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

type Pin = CtOutput<Sha256>;

fn digest(bytes: &[u8]) -> Result<Pin, Denial> {
    let pin = Pin::new(Sha256::digest(bytes));
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::InvalidKey);
    }
    Ok(pin)
}

fn key_pin(
    algorithm: &str,
    key: PublicKey<'_>,
    floor: Policy,
) -> Result<(VerificationKey, Pin), Denial> {
    match (algorithm, key) {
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
            Ok((VerificationKey::Rsa { modulus_bits }, digest(n)?))
        }
        ("ed25519-sha256", PublicKey::Ed25519(raw)) if floor.allow_ed25519 => {
            // Match the DNS key parser's canonical encoding checks. The
            // high bit is the sign of x, not part of the y coordinate.
            let mut y: [u8; 32] = raw.try_into().map_err(|_| Denial::InvalidKey)?;
            *y.last_mut().ok_or(Denial::InvalidKey)? &= 0x7f;
            if Pin::new(y.into()) == Pin::new([0; 32].into())
                || matches!(y.as_slice(), [1, tail @ ..] if tail.iter().all(|&b| b == 0))
                || matches!(y.as_slice(), [0xec..=0xff, middle @ .., 0x7f] if middle.iter().all(|&b| b == 0xff))
            {
                return Err(Denial::InvalidKey);
            }
            Ok((VerificationKey::Ed25519, digest(raw)?))
        }
        _ => Err(Denial::UnsupportedAlgorithm),
    }
}

#[derive(PartialEq)]
enum Status {
    Current,
    Superseded,
    Revoked,
}

struct Entry {
    selector: Pin,
    key: Pin,
    expires_at: i64,
    status: Status,
}

pub struct KeyBitsFloorGuard<'a> {
    binding: Binding,
    domain: &'a str,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    entries: Vec<Entry>,
}

impl<'a> KeyBitsFloorGuard<'a> {
    pub fn new(binding: Binding, domain: &'a str, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        // Owner checks DNS lengths, LDH labels and A-labels via url::Host::parse.
        // No IP family is admitted, including IPv4-mapped IPv6.
        Owner::new(domain, "s").map_err(|_| Denial::InvalidDomain)?;
        if domain.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(Denial::InvalidDomain);
        }
        Ok(Self {
            binding,
            domain,
            terminal: State::Active,
            held_floor: policy.validate()?,
            last_now: 0,
            entries: Vec::new(),
        })
    }

    /// Latch only trusted terminal evidence, independently of clock and policy.
    /// Quarantine is a reversible gate evaluated after authorization.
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

    /// Provision or replace the current pin. Deadlines are UTC Unix seconds.
    pub fn rotate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
        expires_at: i64,
    ) -> Result<VerificationKey, Denial> {
        self.apply(live, request, now, Some(expires_at), |tenant| {
            authorize(tenant, user, Some(admin))
        })
    }

    /// Re-evaluate the current pin against the exact owner and fresh DNS key.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<VerificationKey, Denial> {
        self.apply(live, request, now, None, |tenant| {
            authorize(tenant, user, None)
        })
    }

    fn apply(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        rotation: Option<i64>,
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
        if rotation.is_some_and(|end| end <= now || jiff::Timestamp::from_second(end).is_err()) {
            return Err(Denial::InvalidExpiry);
        }
        // Commit valid authority evidence even when the candidate key fails.
        self.held_floor = floor;
        self.last_now = now;
        self.entries.retain(|entry| now < entry.expires_at);

        if request.domain != self.domain {
            return Err(Denial::InvalidDomain);
        }
        Owner::new(self.domain, request.selector).map_err(|_| Denial::InvalidSelector)?;
        if request.selector.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(Denial::InvalidSelector);
        }
        let selector = digest(request.selector.as_bytes())?;
        let public = request.p.ok_or(Denial::InvalidKey)?;
        if matches!(public, PublicKey::Ed25519([]) | PublicKey::RsaModulus([])) {
            // DNS revocation applies to this owner only. A later nonempty
            // answer cannot resurrect it or affect a different selector.
            if let Some(entry) = self.entries.iter_mut().find(|e| e.selector == selector) {
                entry.status = Status::Revoked;
            }
            return Err(Denial::Revoked);
        }
        let (verification, key) = key_pin(request.algorithm, public, floor)?;
        if let Some(expires_at) = rotation {
            self.install(selector, key, expires_at)?;
        } else {
            let entry = self
                .entries
                .iter()
                .find(|e| e.selector == selector && e.key == key)
                .ok_or(Denial::PinMismatch)?;
            match entry.status {
                Status::Current => {}
                Status::Revoked => return Err(Denial::Revoked),
                Status::Superseded => return Err(Denial::PinMismatch),
            }
        }
        Ok(verification)
    }

    fn install(&mut self, selector: Pin, key: Pin, expires_at: i64) -> Result<(), Denial> {
        for entry in &self.entries {
            if entry.selector == selector {
                return Err(Denial::DuplicateSelector);
            }
            if entry.key == key {
                return Err(Denial::ReusedKey);
            }
        }
        if self.entries.len() >= MAX_SELECTORS {
            return Err(Denial::Capacity);
        }
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        // No fallible step remains. Expiry of a replacement never promotes
        // an older entry, even when its deadline is further in the future.
        for entry in &mut self.entries {
            if entry.status == Status::Current {
                entry.status = Status::Superseded;
            }
        }
        self.entries.push(Entry {
            selector,
            key,
            expires_at,
            status: Status::Current,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 5,
        domain_id: 7,
        generation: Generation(3),
    };
    const BOTH: Policy = Policy {
        min_rsa_bits: 2048,
        allow_rsa: true,
        allow_ed25519: true,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Some(BOTH),
    };
    const RSA: Request<'static> = Request {
        binding: BINDING,
        domain: "example.test",
        selector: "mail.2026",
        algorithm: "rsa-sha256",
        p: Some(PublicKey::RsaModulus(&[0xff; 256])),
    };
    const ED: Request<'static> = Request {
        selector: "next",
        algorithm: "ed25519-sha256",
        p: Some(PublicKey::Ed25519(&[7; 32])),
        ..RSA
    };

    fn guard() -> KeyBitsFloorGuard<'static> {
        KeyBitsFloorGuard::new(BINDING, RSA.domain, Policy::default()).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn neither_binding_can_observe_or_change_a_foreign_latch() {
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
                KeyBitsFloorGuard::new(binding, RSA.domain, BOTH),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 6,
                ..BINDING
            },
            Binding {
                domain_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            for state in [State::Quarantined, State::LegalHold] {
                let live = Live { state, ..LIVE };
                let request = Request { binding, ..RSA };
                assert_eq!(g.apply(live, request, 0, None, allow), Err(InvalidBinding));
                assert_eq!(
                    g.apply(Live { binding, ..live }, RSA, 0, None, allow),
                    Err(InvalidBinding)
                );
            }
            assert_eq!(g.observe(BINDING, State::Active), Ok(()));
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Revoked));
            assert_eq!(g.observe(binding, State::Compromised), Err(InvalidBinding));
            assert_eq!(
                g.apply(LIVE, Request { binding, ..ED }, 0, None, allow),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(Revoked));
        }
    }

    #[test]
    fn terminal_priority_is_clockless_and_precedes_authorization() {
        let mut g = guard();
        for (state, denial) in [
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
                g.apply(live, RSA, i64::MAX, None, |_| Err(Forbidden)),
                Err(denial)
            );
            assert_eq!(g.observe(BINDING, State::Disabled), Err(denial));
            assert_eq!(g.apply(LIVE, RSA, 0, None, allow), Err(denial));
        }
    }

    #[test]
    fn authorization_hides_quarantine_and_all_nonterminal_checks() {
        let mut g = guard();
        g.apply(LIVE, RSA, 1, Some(10), allow).unwrap();
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let empty = Request {
            p: Some(PublicKey::RsaModulus(&[])),
            ..RSA
        };
        for (live, request, now) in [
            (quarantine, RSA, 2),
            (
                Live {
                    policy: None,
                    ..LIVE
                },
                RSA,
                2,
            ),
            (LIVE, RSA, 0),
            (LIVE, RSA, -1),
            (LIVE, RSA, i64::MAX),
            (LIVE, empty, 9),
            (LIVE, RSA, 10),
            (LIVE, Request { selector: "", ..ED }, 10),
        ] {
            for rotation in [None, Some(30)] {
                assert_eq!(
                    g.apply(live, request, now, rotation, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.apply(quarantine, RSA, 8, None, allow), Err(Quarantined));
        assert!(g.apply(LIVE, RSA, 1, None, allow).is_ok());
    }

    #[test]
    fn disjoint_live_policy_cannot_wedge_the_floor_clock_or_history() {
        for (first, second, request) in [
            (
                Policy {
                    allow_ed25519: false,
                    ..BOTH
                },
                Policy {
                    allow_rsa: false,
                    ..BOTH
                },
                RSA,
            ),
            (
                Policy {
                    allow_rsa: false,
                    ..BOTH
                },
                Policy {
                    allow_ed25519: false,
                    ..BOTH
                },
                ED,
            ),
        ] {
            let mut g = guard();
            g.apply(
                Live {
                    policy: Some(first),
                    ..LIVE
                },
                request,
                1,
                Some(5),
                allow,
            )
            .unwrap();
            let disjoint = Policy {
                min_rsa_bits: 8192,
                ..second
            };
            let live = Live {
                policy: Some(disjoint),
                ..LIVE
            };
            assert_eq!(g.apply(live, request, 100, None, allow), Err(InvalidPolicy));
            assert_eq!(g.held_floor, first);
            assert_eq!(g.last_now, 1);
            assert_eq!(g.entries.len(), 1);
            assert!(g.apply(LIVE, request, 2, None, allow).is_ok());
            assert_eq!(g.held_floor, first);
            assert_eq!(
                g.apply(LIVE, request, 2, Some(6), allow),
                Err(DuplicateSelector)
            );
        }
    }

    #[test]
    fn invalid_evidence_is_atomic_and_a_valid_tightening_survives_a_weak_key() {
        let mut g = guard();
        for policy in [
            Policy {
                min_rsa_bits: 2047,
                ..BOTH
            },
            Policy {
                min_rsa_bits: 8193,
                ..BOTH
            },
            Policy {
                allow_rsa: false,
                allow_ed25519: false,
                ..BOTH
            },
        ] {
            assert!(matches!(
                KeyBitsFloorGuard::new(BINDING, RSA.domain, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                g.apply(
                    Live {
                        policy: Some(policy),
                        ..LIVE
                    },
                    ED,
                    30,
                    None,
                    allow
                ),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.apply(
                Live {
                    policy: None,
                    ..LIVE
                },
                ED,
                30,
                None,
                allow
            ),
            Err(InvalidPolicy)
        );
        let strict = Policy {
            min_rsa_bits: 3072,
            allow_ed25519: false,
            ..BOTH
        };
        let live = Live {
            policy: Some(strict),
            ..LIVE
        };
        for now in [-1, i64::MAX] {
            assert_eq!(g.apply(live, RSA, now, None, allow), Err(InvalidClock));
        }
        assert_eq!(
            g.apply(live, RSA, 30, Some(i64::MAX), allow),
            Err(InvalidExpiry)
        );
        assert_eq!(g.held_floor, BOTH);
        assert_eq!(g.last_now, 0);
        g.apply(LIVE, RSA, 0, Some(20), allow).unwrap();
        assert_eq!(g.apply(live, RSA, 2, None, allow), Err(WeakRsa));
        assert_eq!(g.apply(LIVE, RSA, 1, None, allow), Err(ClockRegression));
        assert_eq!(g.apply(LIVE, RSA, 2, None, allow), Err(WeakRsa));
        assert_eq!(
            g.apply(LIVE, ED, 2, Some(9), allow),
            Err(UnsupportedAlgorithm)
        );
        assert_eq!(g.held_floor, strict);
    }

    #[test]
    fn significant_rsa_bits_and_exact_algorithm_pairs_only() {
        let mut weak = [0xff; 256];
        weak[0] = 0x7f;
        for (n, expected) in [
            (&[0xff; 128][..], Err(WeakRsa)),
            (&weak, Err(WeakRsa)),
            (
                &[0xff; 256],
                Ok(VerificationKey::Rsa { modulus_bits: 2048 }),
            ),
            (
                &[0xff; 1024],
                Ok(VerificationKey::Rsa { modulus_bits: 8192 }),
            ),
            (&[0xff; 1025], Err(InvalidKey)),
            (&[0xfe; 256], Err(InvalidKey)),
            (&[0; 257], Err(InvalidKey)),
        ] {
            let request = Request {
                p: Some(PublicKey::RsaModulus(n)),
                ..RSA
            };
            assert_eq!(guard().apply(LIVE, request, 0, Some(9), allow), expected);
        }
        let mut identity = [0; 32];
        identity[0] = 1;
        for raw in [&[0; 32][..], &identity, &[0xff; 32], &[7; 31], &[7; 33]] {
            let request = Request {
                p: Some(PublicKey::Ed25519(raw)),
                ..ED
            };
            assert_eq!(
                guard().apply(LIVE, request, 0, Some(9), allow),
                Err(InvalidKey)
            );
        }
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
                algorithm: "ed25519-sha256 ",
                ..ED
            },
            Request {
                algorithm: ED.algorithm,
                ..RSA
            },
            Request {
                algorithm: RSA.algorithm,
                ..ED
            },
        ] {
            assert_eq!(
                guard().apply(LIVE, request, 0, Some(9), allow),
                Err(UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn lowercase_exact_owners_only_and_no_input_in_diagnostics() {
        for domain in [
            "",
            "example",
            "example.test.",
            "Example.test",
            "xn--a.test",
            "a..test",
            "127.1",
            "0x7f.1",
            "[::ffff:192.0.2.1]",
            "a%2etest",
        ] {
            assert!(matches!(
                KeyBitsFloorGuard::new(BINDING, domain, BOTH),
                Err(InvalidDomain)
            ));
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("a{ch}.test");
            assert!(matches!(
                KeyBitsFloorGuard::new(BINDING, &text, BOTH),
                Err(InvalidDomain)
            ));
            let request = Request {
                selector: &text,
                ..RSA
            };
            assert_eq!(
                guard().apply(LIVE, request, 0, Some(10), allow),
                Err(InvalidSelector)
            );
        }
        for selector in [
            "",
            "Mail.2026",
            "a.",
            "a..b",
            "-a",
            "a-",
            "a_b",
            "xn--a",
            &"a".repeat(64),
        ] {
            let request = Request { selector, ..RSA };
            assert_eq!(
                guard().apply(LIVE, request, 0, Some(10), allow),
                Err(InvalidSelector)
            );
        }
        let mut g = guard();
        g.apply(LIVE, RSA, 0, Some(10), allow).unwrap();
        let foreign = Request {
            domain: "private.test",
            ..RSA
        };
        assert_eq!(
            format!("{:?}", g.apply(LIVE, foreign, 0, None, allow)),
            "Err(InvalidDomain)"
        );
        let other = Request {
            selector: "private",
            ..RSA
        };
        assert_eq!(
            format!("{:?}", g.apply(LIVE, other, 0, None, allow)),
            "Err(PinMismatch)"
        );
        let invalid = Request {
            p: Some(PublicKey::Ed25519(b"private")),
            ..ED
        };
        assert_eq!(
            format!("{:?}", g.apply(LIVE, invalid, 0, None, allow)),
            "Err(InvalidKey)"
        );
    }

    #[test]
    fn missing_key_and_explicit_revocation_have_distinct_effects() {
        let mut g = guard();
        g.apply(LIVE, RSA, 0, Some(10), allow).unwrap();
        let missing = Request { p: None, ..RSA };
        assert_eq!(g.apply(LIVE, missing, 0, None, allow), Err(InvalidKey));
        let empty = Request {
            p: Some(PublicKey::Ed25519(&[])),
            ..ED
        };
        assert_eq!(g.apply(LIVE, empty, 0, Some(10), allow), Err(Revoked));
        assert!(g.apply(LIVE, RSA, 0, None, allow).is_ok());
        let revoke = Request {
            p: Some(PublicKey::RsaModulus(&[])),
            ..RSA
        };
        assert_eq!(g.apply(LIVE, revoke, 1, None, allow), Err(Revoked));
        assert_eq!(g.apply(LIVE, RSA, 2, None, allow), Err(Revoked));
        assert_eq!(
            g.apply(LIVE, ED, 3, Some(8), allow),
            Ok(VerificationKey::Ed25519)
        );
        assert_eq!(g.apply(LIVE, revoke, 4, None, allow), Err(Revoked));
        assert_eq!(
            g.apply(LIVE, ED, 4, None, allow),
            Ok(VerificationKey::Ed25519)
        );
    }

    #[test]
    fn cutover_reserves_name_and_key_without_fallback_or_partial_replacement() {
        let mut g = guard();
        assert_eq!(g.apply(LIVE, RSA, 0, None, allow), Err(PinMismatch));
        g.apply(LIVE, RSA, 0, Some(10), allow).unwrap();
        for expiry in [-1, 0, i64::MAX] {
            assert_eq!(
                g.apply(LIVE, ED, 0, Some(expiry), allow),
                Err(InvalidExpiry)
            );
        }
        let same_name = Request {
            selector: RSA.selector,
            ..ED
        };
        let same_key = Request {
            selector: ED.selector,
            ..RSA
        };
        assert_eq!(g.apply(LIVE, same_name, 1, None, allow), Err(PinMismatch));
        assert_eq!(
            g.apply(LIVE, same_name, 1, Some(6), allow),
            Err(DuplicateSelector)
        );
        assert_eq!(g.apply(LIVE, same_key, 1, Some(6), allow), Err(ReusedKey));
        assert!(g.apply(LIVE, RSA, 1, None, allow).is_ok());
        g.apply(LIVE, ED, 2, Some(6), allow).unwrap();
        assert_eq!(g.apply(LIVE, RSA, 2, None, allow), Err(PinMismatch));
        assert_eq!(
            g.apply(LIVE, RSA, 2, Some(9), allow),
            Err(DuplicateSelector)
        );
        assert_eq!(g.apply(LIVE, ED, 6, None, allow), Err(PinMismatch));
        assert_eq!(g.apply(LIVE, RSA, 6, None, allow), Err(PinMismatch));
        assert_eq!(g.apply(LIVE, ED, 5, None, allow), Err(ClockRegression));
    }

    #[test]
    fn full_table_never_evicts_live_pins_and_reclaims_expired_entries() {
        let mut g = guard();
        for index in 0..MAX_SELECTORS {
            let selector = index.to_string();
            let raw = Sha256::digest(selector.as_bytes());
            let request = Request {
                selector: &selector,
                p: Some(PublicKey::Ed25519(&raw)),
                ..ED
            };
            let expires = if index == 0 { 2 } else { 10 };
            g.apply(LIVE, request, 1, Some(expires), allow).unwrap();
            if index == MAX_SELECTORS - 1 {
                assert_eq!(g.apply(LIVE, RSA, 1, Some(15), allow), Err(Capacity));
                assert!(g.apply(LIVE, request, 1, None, allow).is_ok());
            }
        }
        g.apply(LIVE, RSA, 2, Some(15), allow).unwrap();
        assert_eq!(g.entries.len(), MAX_SELECTORS);
        assert!(g.apply(LIVE, RSA, 10, None, allow).is_ok());
        assert_eq!(g.entries.len(), 1);
    }

    #[test]
    fn local_single_role_must_be_a_subset_of_the_exact_security_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            security,
            SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect()
        );
        let tenant = BINDING.tenant_id;
        let local = Some(tenant);
        let classes = BTreeSet::from([String::from("security")]);
        let mixed = BTreeSet::from([String::from("security"), String::from("system")]);
        let grants = BTreeSet::from([String::from("mail.security")]);
        let check = |scope, roles, unconfined, sod, permissions: &BTreeSet<String>, global| {
            require_security(tenant, scope, roles, unconfined, sod, permissions, global)
        };
        let good = Some(&classes);
        assert_eq!(check(local, 1, true, good, &grants, false), Ok(()));
        assert_eq!(check(local, 1, true, good, &security, false), Ok(()));
        for (scope, roles, unconfined, sod, global) in [
            (None, 1, true, good, false),
            (Some(7), 1, true, good, false),
            (local, 0, true, good, false),
            (local, 2, true, good, false),
            (local, 1, false, good, false),
            (local, 1, true, None, false),
            (local, 1, true, Some(&mixed), false),
            (local, 1, true, good, true),
        ] {
            assert_eq!(
                check(scope, roles, unconfined, sod, &grants, global),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(local, 1, true, good, &BTreeSet::new(), false),
            Err(Forbidden)
        );
        for other in [
            "users.impersonate",
            "domains.write",
            "mail.security.extra",
            "audit.read",
        ] {
            let mut invalid = grants.clone();
            invalid.insert(other.into());
            assert_eq!(check(local, 1, true, good, &invalid, false), Err(Forbidden));
        }
    }
}
