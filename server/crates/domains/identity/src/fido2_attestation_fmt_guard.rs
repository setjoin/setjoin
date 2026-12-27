//! Registration screening under the identity fence. The host verifies the
//! ceremony, origin, challenge, authenticator data, signature and trust chain.
//! Project all request facts from that one verification, never from form fields.
//! An allowed model with "none" conveys no proof of hardware provenance.
//!
//! Serialize per owner generation. Persist terminal evidence, restrictions,
//! clock and spent challenges even on refusal. Invalidate outstanding ceremonies
//! on state loss. Durable credential uniqueness and enrollment stay with the host.
#![forbid(unsafe_code)]

use crate::passkey_aaguid_allow_guard::{Attestation, MAX_AAGUIDS_PER_LIST};
use crate::passkey_challenge_ttl_guard::MAX_TTL_SECS;
use crate::webauthn_sign_count_guard::MAX_CREDENTIAL_BYTES;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use std::net::IpAddr;
use subtle::{Choice, ConstantTimeEq};

pub const MAX_OBJECT_BYTES: usize = 65_536;
pub const MAX_SPENT: usize = 64;
const MAX_FORMATS: usize = 5;
const NONE: u8 = 16;
// Latest Unix second representable by the ceremony's four-digit RFC3339 year.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;

/// Internal reasons only. Use one uniform external refusal.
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
    InvalidPolicy,
    InvalidClock,
    InvalidObject,
    FormatDenied,
    ModelDenied,
    RpMismatch,
    InvalidCredential,
    InvalidChallenge,
    Replay,
    AtCapacity,
    Unavailable,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, user_id: ActorId, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
struct Actor {
    domain: Option<i64>,
    id: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. Unclassified permissions such as users.impersonate fail closed.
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

struct Writer<'a> {
    id: ActorId,
    generation: Generation,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn authorize(
        &self,
        actor: Actor,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        actor.require_direct_user(Binding::new(tenant, self.id, self.generation)?)?;
        let write = "identity.write";
        if self.admin_scope.is_some_and(|id| id != tenant)
            || !(1..=256).contains(&self.roles)
            || !self.unconfined
            || !self.classes.is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // A separate unrestricted read must never lift an OU-only write.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[write]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn nonzero(pin: Pin) -> Option<Pin> {
    (pin != Pin::new([0; 32].into())).then_some(pin)
}

fn contains(pins: &[Pin], candidate: &Pin) -> bool {
    let mut found = Choice::from(0);
    for pin in pins {
        found |= pin.ct_eq(candidate);
    }
    found.into()
}

fn format_bit(fmt: &str) -> Result<u8, Denial> {
    if fmt.len() > "fido-u2f".len() {
        return Err(Denial::FormatDenied);
    }
    match fmt {
        "packed" => Ok(1),
        "tpm" => Ok(2),
        "fido-u2f" => Ok(4),
        "apple" => Ok(8),
        "none" => Ok(NONE),
        _ => Err(Denial::FormatDenied),
    }
}

// Require canonical lower-case DNS text. Reject literal addresses (including
// mapped IPv6) and URL-parser numeric aliases before pinning an RP.
fn valid_rp(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_err()
        && name.contains('.')
        && !name.ends_with(".localhost")
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
}

/// Pin a server-approved registrable domain and SHA-256 of each raw 16-byte
/// AAGUID in WebAuthn byte order. Only an explicit "none" opts out of attestation.
#[derive(Clone, Copy)]
pub struct PolicySpec<'rp, 'a> {
    pub tenant_id: i64,
    pub rp_id: &'rp str,
    pub formats: &'a [&'a str],
    pub aaguid_sha256: &'a [[u8; 32]],
    pub max_object_bytes: usize,
}

#[derive(Clone, Copy)]
struct Floor {
    formats: u8,
    max_object_bytes: usize,
}

/// Immutable snapshot. Only the authority for the policy write needs admin
/// access. Enrollment independently requires the direct owner.
pub struct Policy<'a> {
    tenant_id: i64,
    rp_id: &'a str,
    rp_hash: Pin,
    allowed: Vec<Pin>,
    floor: Floor,
}

impl<'a> Policy<'a> {
    pub fn authorize(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        spec: PolicySpec<'a, '_>,
    ) -> Result<Self, Denial> {
        Writer {
            id: admin.actor(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(user.into(), spec.tenant_id, |wanted| {
            admin.global_any(wanted)
        })?;
        Self::validate(spec)
    }

    fn validate(spec: PolicySpec<'a, '_>) -> Result<Self, Denial> {
        if spec.tenant_id <= 0
            || !(1..=MAX_OBJECT_BYTES).contains(&spec.max_object_bytes)
            || !(1..=MAX_FORMATS).contains(&spec.formats.len())
            || !(1..=MAX_AAGUIDS_PER_LIST).contains(&spec.aaguid_sha256.len())
            || !valid_rp(spec.rp_id)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut formats = 0;
        for fmt in spec.formats {
            let bit = format_bit(fmt).map_err(|_| Denial::InvalidPolicy)?;
            if formats & bit != 0 {
                return Err(Denial::InvalidPolicy);
            }
            formats |= bit;
        }
        let mut allowed = Vec::new();
        allowed
            .try_reserve(spec.aaguid_sha256.len())
            .map_err(|_| Denial::Unavailable)?;
        let anonymous = Pin::new(Sha256::digest([0; 16]));
        for &bytes in spec.aaguid_sha256 {
            let pin = nonzero(Pin::new(bytes.into())).ok_or(Denial::InvalidPolicy)?;
            if pin == anonymous || contains(&allowed, &pin) {
                return Err(Denial::InvalidPolicy);
            }
            allowed.push(pin);
        }
        Ok(Self {
            tenant_id: spec.tenant_id,
            rp_id: spec.rp_id,
            rp_hash: nonzero(Pin::new(Sha256::digest(spec.rp_id))).ok_or(Denial::InvalidPolicy)?,
            allowed,
            floor: Floor {
                formats,
                max_object_bytes: spec.max_object_bytes,
            },
        })
    }
}

/// Fresh server evidence. Supply None if policy loading or authorization failed.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub policy: Option<&'a Policy<'a>>,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
}

/// One verified creation ceremony. Use the actual decoded object, the RP hash
/// from authenticator data and the original server challenge issuance time.
/// Never refresh the issuance time or reuse a challenge on retry.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub object: &'a [u8],
    pub fmt: &'a str,
    pub assurance: Attestation,
    pub rp_id: &'a str,
    pub rp_id_hash: [u8; 32],
    pub aaguid: [u8; 16],
    pub credential_id: &'a [u8],
    pub challenge_sha256: [u8; 32],
    pub issued_at: i64,
}

struct Spent {
    credential: Pin,
    challenge: Pin,
    until: i64,
}

pub struct Guard {
    binding: Binding,
    rp_hash: Pin,
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    spent: Vec<Spent>,
}

impl Guard {
    /// Pin the initial RP and limits. A new RP requires a fresh generation.
    pub fn new(binding: Binding, initial: &Policy<'_>) -> Result<Self, Denial> {
        if initial.tenant_id != binding.tenant_id {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            rp_hash: initial.rp_hash.clone(),
            held_floor: initial.floor,
            terminal: None,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless, grants nothing. Stronger evidence supersedes a prior fence.
    /// Quarantine is transient and only visible after owner authorization.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply trusted Unix seconds. A successful check spends this challenge
    /// and reserves its credential for the entire maximum ceremony lifetime.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, request, now, |binding| {
            Actor::from(user).require_direct_user(binding)
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live
            .policy
            .filter(|p| {
                p.tenant_id == self.binding.tenant_id
                    && p.rp_hash == self.rp_hash
                    && (self.held_floor.formats & p.floor.formats) != 0
            })
            .ok_or(Denial::InvalidPolicy)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }

        // Only validated, authorized evidence can tighten the floor or retire
        // replay entries. Keep both protections even if the proof is denied.
        self.held_floor.formats &= policy.floor.formats;
        self.held_floor.max_object_bytes = self
            .held_floor
            .max_object_bytes
            .min(policy.floor.max_object_bytes);
        self.last_now = now;
        self.spent.retain(|entry| entry.until > now);

        if request.object.is_empty() || request.object.len() > self.held_floor.max_object_bytes {
            return Err(Denial::InvalidObject);
        }
        let bit = format_bit(request.fmt)?;
        if self.held_floor.formats & bit == 0
            || (bit == NONE && request.assurance != Attestation::None)
            || (bit != NONE && request.assurance < Attestation::Trusted)
        {
            return Err(Denial::FormatDenied);
        }
        // Equality with validated lower-case text excludes suffix matches,
        // trimming, case folding and other normalization of the presentation.
        if request.rp_id != policy.rp_id || Pin::new(request.rp_id_hash.into()) != self.rp_hash {
            return Err(Denial::RpMismatch);
        }
        let model = nonzero(Pin::new(Sha256::digest(request.aaguid))).ok_or(Denial::ModelDenied)?;
        if !contains(&policy.allowed, &model) {
            return Err(Denial::ModelDenied);
        }
        if !(1..=MAX_CREDENTIAL_BYTES).contains(&request.credential_id.len()) {
            return Err(Denial::InvalidCredential);
        }
        let credential = nonzero(Pin::new(Sha256::digest(request.credential_id)))
            .ok_or(Denial::InvalidCredential)?;
        let challenge =
            nonzero(Pin::new(request.challenge_sha256.into())).ok_or(Denial::InvalidChallenge)?;
        let until = request
            .issued_at
            .checked_add(MAX_TTL_SECS)
            .ok_or(Denial::InvalidChallenge)?;
        if request.issued_at < 0
            || now < request.issued_at
            || now >= until
            || until > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidChallenge);
        }
        let mut replay = Choice::from(0);
        for entry in &self.spent {
            replay |= entry.credential.ct_eq(&credential) | entry.challenge.ct_eq(&challenge);
        }
        if bool::from(replay) {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_SPENT {
            return Err(Denial::AtCapacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Unavailable)?;
        self.spent.push(Spent {
            credential,
            challenge,
            until,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const RP: &str = "login.example.test";
    const MODEL: [u8; 16] = [7; 16];
    const ALL: &[&str] = &["packed", "tpm", "fido-u2f", "apple", "none"];

    fn binding() -> Binding {
        Binding::new(1, ActorId::new(2).unwrap(), Generation(3)).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            domain: Some(1),
            id: binding().user_id,
            generation: Generation(3),
            direct: true,
        }
    }

    fn spec(pins: &[[u8; 32]]) -> PolicySpec<'static, '_> {
        PolicySpec {
            tenant_id: 1,
            rp_id: RP,
            formats: ALL,
            aaguid_sha256: pins,
            max_object_bytes: MAX_OBJECT_BYTES,
        }
    }

    fn policy(formats: &'static [&'static str], max: usize) -> Policy<'static> {
        let pins = [Sha256::digest(MODEL).into()];
        Policy::validate(PolicySpec {
            formats,
            max_object_bytes: max,
            ..spec(&pins)
        })
        .unwrap()
    }

    fn live<'a>(policy: &'a Policy<'a>) -> Live<'a> {
        Live {
            binding: binding(),
            policy: Some(policy),
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            object: &[1, 2],
            fmt: "packed",
            assurance: Attestation::Trusted,
            rp_id: RP,
            rp_id_hash: Sha256::digest(RP).into(),
            aaguid: MODEL,
            credential_id: &[1],
            challenge_sha256: [2; 32],
            issued_at: 0,
        }
    }

    fn check(g: &mut Guard, l: Live<'_>, r: Request<'_>, now: i64) -> Result<(), Denial> {
        g.check_with(l, r, now, |b| actor().require_direct_user(b))
    }

    #[test]
    fn binding_precedes_every_read_and_write_of_terminal_or_quarantine_state() {
        let p = policy(ALL, 2);
        let b = binding();
        assert!(Binding::new(0, b.user_id, b.generation).is_err());
        assert!(Binding::new(1, b.user_id, Generation(0)).is_err());
        let mut g = Guard::new(b, &p).unwrap();
        let quarantine = Live {
            quarantined: true,
            ..live(&p)
        };
        for foreign in [
            Binding { tenant_id: 2, ..b },
            Binding {
                user_id: ActorId::new(3).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let other = Request {
                binding: foreign,
                ..request()
            };
            let hold = Live {
                legal_hold: true,
                ..quarantine
            };
            let wrong = Live {
                binding: foreign,
                ..hold
            };
            assert_eq!(g.observe(wrong), Err(InvalidBinding));
            assert_eq!(check(&mut g, wrong, request(), 0), Err(InvalidBinding));
            for l in [quarantine, hold] {
                assert_eq!(check(&mut g, l, other, 0), Err(InvalidBinding));
            }
            assert_eq!(g.terminal, None);
            let mut fenced = Guard::new(b, &p).unwrap();
            assert_eq!(fenced.observe(hold), Err(LegalHold));
            assert_eq!(fenced.observe(wrong), Err(InvalidBinding));
            assert_eq!(check(&mut fenced, live(&p), other, 0), Err(InvalidBinding));
        }
    }

    #[test]
    fn clockless_evidence_strengthens_before_authorization_and_never_weakens() {
        let p = policy(ALL, 2);
        let mut g = Guard::new(binding(), &p).unwrap();
        let l = Live {
            policy: None,
            quarantined: true,
            ..live(&p)
        };
        assert_eq!(g.observe(l), Ok(()));
        for (evidence, reason) in [
            (
                Live {
                    disabled: true,
                    ..l
                },
                Disabled,
            ),
            (Live { revoked: true, ..l }, Revoked),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..l
                },
                Compromised,
            ),
            (Live { locked: true, ..l }, Locked),
            (
                Live {
                    immutable: true,
                    ..l
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..l
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check_with(evidence, request(), -1, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(live(&p)), Err(reason));
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..l
                }),
                Err(reason)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn direct_owner_precedes_quarantine_policy_clock_size_and_replay() {
        let p = policy(ALL, 2);
        let mut g = Guard::new(binding(), &p).unwrap();
        let l = live(&p);
        let quarantine = Live {
            quarantined: true,
            ..l
        };
        assert_eq!(check(&mut g, quarantine, request(), 9), Err(Quarantined));
        assert_eq!(check(&mut g, l, request(), 0), Ok(()));
        for denied in [
            Actor {
                domain: None,
                ..actor()
            },
            Actor {
                domain: Some(2),
                ..actor()
            },
            Actor {
                id: ActorId::new(3).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(1),
                ..actor()
            },
            Actor {
                direct: false,
                ..actor()
            },
        ] {
            for (state, now) in [
                (quarantine, 9),
                (Live { policy: None, ..l }, 9),
                (l, -1),
                (l, 9),
            ] {
                for r in [
                    request(),
                    Request {
                        object: &[],
                        ..request()
                    },
                ] {
                    assert_eq!(
                        g.check_with(state, r, now, |b| denied.require_direct_user(b)),
                        Err(Forbidden)
                    );
                }
            }
        }
        assert_eq!(g.last_now, 0);
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn security_permissions_match_the_canonical_class_exactly() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["identity.write".to_owned()]);
        let writer = Writer {
            id: actor().id,
            generation: actor().generation,
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let full = SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect();
        for valid in [&permissions, &full] {
            assert_eq!(
                Writer {
                    permissions: valid,
                    ..writer
                }
                .authorize(actor(), 1, |_| false),
                Ok(())
            );
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "identity.write.extra",
            "*",
        ] {
            let mixed = BTreeSet::from(["identity.write".to_owned(), extra.to_owned()]);
            assert_eq!(
                Writer {
                    permissions: &mixed,
                    ..writer
                }
                .authorize(actor(), 1, |_| true),
                Err(Forbidden)
            );
        }
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        for invalid in [
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&mixed),
                ..writer
            },
            Writer {
                admin_scope: Some(2),
                ..writer
            },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer {
                generation: Generation(9),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::new(),
                ..writer
            },
        ] {
            assert_eq!(invalid.authorize(actor(), 1, |_| true), Err(Forbidden));
        }
        for broad in [
            Writer { roles: 2, ..writer },
            Writer {
                admin_scope: None,
                ..writer
            },
        ] {
            assert_eq!(broad.authorize(actor(), 1, |_| false), Err(Forbidden));
            assert_eq!(
                broad.authorize(actor(), 1, |keys| keys == ["identity.write"]),
                Ok(())
            );
        }
    }

    #[test]
    fn closed_formats_require_consistent_verified_assurance() {
        let p = policy(ALL, 2);
        for &fmt in ALL {
            for assurance in [
                Attestation::None,
                Attestation::SelfAttested,
                Attestation::Trusted,
                Attestation::TrustedHardware,
            ] {
                let mut g = Guard::new(binding(), &p).unwrap();
                let r = Request {
                    fmt,
                    assurance,
                    ..request()
                };
                let valid = if fmt == "none" {
                    assurance == Attestation::None
                } else {
                    assurance >= Attestation::Trusted
                };
                assert_eq!(
                    check(&mut g, live(&p), r, 0),
                    if valid { Ok(()) } else { Err(FormatDenied) }
                );
            }
        }
        let mut g = Guard::new(binding(), &p).unwrap();
        for fmt in [
            "",
            "Packed",
            " packed",
            "tpm ",
            "android-key",
            "android-safetynet",
            "apple\0",
            "fido_u2f",
        ] {
            assert_eq!(
                check(&mut g, live(&p), Request { fmt, ..request() }, 0),
                Err(FormatDenied)
            );
        }
        let pins = [Sha256::digest(MODEL).into()];
        for formats in [
            &[][..],
            &["packed", "packed"],
            &["packed", "other"],
            &["none"; 6],
        ] {
            assert!(Policy::validate(PolicySpec {
                formats,
                ..spec(&pins)
            })
            .is_err());
        }
    }

    #[test]
    fn canonical_rp_text_and_signed_hash_must_both_match() {
        let p = policy(ALL, 2);
        let mut g = Guard::new(binding(), &p).unwrap();
        let l = live(&p);
        for rp_id in [
            "",
            "localhost",
            "dev.localhost",
            "example",
            ".example.test",
            "login..test",
            "login.example.test.",
            "-bad.test",
            "bad-.test",
            "xn--.test",
            "LOGIN.example.test",
            "https://login.example.test",
            "login.example.test:443",
            "user@login.example.test",
            "login%2eexample.test",
            "127.1",
            "0x7f.1",
            "[::1]",
            "::ffff:192.0.2.1",
            &format!("{}.test", "a".repeat(64)),
            &"a.".repeat(128),
        ] {
            assert!(!valid_rp(rp_id));
            assert_eq!(
                check(&mut g, l, Request { rp_id, ..request() }, 0),
                Err(RpMismatch)
            );
        }
        for c in [
            '\u{c}',
            '\u{a0}',
            '\u{2003}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(!valid_rp(&format!("log{c}in.example.test")));
            assert_eq!(format_bit(&format!("pack{c}ed")), Err(FormatDenied));
        }
        for rp_id in [
            "example.test",
            "sub.login.example.test",
            "login.example.test.other",
        ] {
            assert_eq!(
                check(&mut g, l, Request { rp_id, ..request() }, 0),
                Err(RpMismatch)
            );
        }
        for rp_id_hash in [[0; 32], [1; 32]] {
            assert_eq!(
                check(
                    &mut g,
                    l,
                    Request {
                        rp_id_hash,
                        ..request()
                    },
                    0
                ),
                Err(RpMismatch)
            );
        }
    }

    #[test]
    fn reject_invalid_snapshots_and_require_nonzero_pinned_models_even_for_none() {
        let pin = Sha256::digest(MODEL).into();
        let anonymous = Sha256::digest([0; 16]).into();
        for pins in [
            &[][..],
            &[[0; 32]],
            &[anonymous],
            &[pin, pin],
            &[pin; MAX_AAGUIDS_PER_LIST + 1],
        ] {
            assert!(Policy::validate(spec(pins)).is_err());
        }
        for max_object_bytes in [0, MAX_OBJECT_BYTES + 1, usize::MAX] {
            assert!(Policy::validate(PolicySpec {
                max_object_bytes,
                ..spec(&[pin])
            })
            .is_err());
        }
        let p = Policy::validate(spec(&[[3; 32], pin])).unwrap();
        let mut g = Guard::new(binding(), &p).unwrap();
        for aaguid in [[0; 16], [1; 16]] {
            for r in [
                request(),
                Request {
                    fmt: "none",
                    assurance: Attestation::None,
                    ..request()
                },
            ] {
                assert_eq!(
                    check(&mut g, live(&p), Request { aaguid, ..r }, 0),
                    Err(ModelDenied)
                );
            }
        }
        for object in [&[][..], &vec![1; MAX_OBJECT_BYTES + 1]] {
            assert_eq!(
                check(
                    &mut g,
                    live(&p),
                    Request {
                        object,
                        ..request()
                    },
                    0
                ),
                Err(InvalidObject)
            );
        }
        let r = Request {
            object: &vec![1; MAX_OBJECT_BYTES],
            credential_id: &[1; MAX_CREDENTIAL_BYTES],
            ..request()
        };
        assert_eq!(check(&mut g, live(&p), r, 0), Ok(()));
    }

    #[test]
    fn invalid_evidence_never_poisons_time_or_the_floor_but_valid_tightening_survives_denial() {
        let p = policy(ALL, 4);
        let strict = policy(&["packed"], 2);
        let mut g = Guard::new(binding(), &p).unwrap();
        let pins = [Sha256::digest(MODEL).into()];
        let other_rp = Policy::validate(PolicySpec {
            rp_id: "other.test",
            formats: &["packed"],
            max_object_bytes: 1,
            ..spec(&pins)
        })
        .unwrap();
        let foreign = Policy::validate(PolicySpec {
            tenant_id: 2,
            formats: &["packed"],
            max_object_bytes: 1,
            ..spec(&pins)
        })
        .unwrap();
        for policy in [None, Some(&other_rp), Some(&foreign)] {
            assert_eq!(
                check(&mut g, Live { policy, ..live(&p) }, request(), 30),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.check_with(live(&strict), request(), 30, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                check(&mut g, live(&strict), request(), now),
                Err(InvalidClock)
            );
        }
        let none = Request {
            fmt: "none",
            assurance: Attestation::None,
            object: &[1; 4],
            ..request()
        };
        assert_eq!(check(&mut g, live(&p), none, 0), Ok(()));
        let next = Request {
            credential_id: &[3],
            challenge_sha256: [4; 32],
            ..request()
        };
        let anonymous = Request {
            fmt: "none",
            assurance: Attestation::None,
            ..next
        };
        assert_eq!(
            check(&mut g, live(&strict), anonymous, 2),
            Err(FormatDenied)
        );
        assert_eq!(check(&mut g, live(&p), anonymous, 2), Err(FormatDenied));
        assert_eq!(
            check(&mut g, live(&p), Request { fmt: "tpm", ..next }, 2),
            Err(FormatDenied)
        );
        assert_eq!(
            check(
                &mut g,
                live(&p),
                Request {
                    object: &[1; 3],
                    ..next
                },
                2
            ),
            Err(InvalidObject)
        );
        assert_eq!(check(&mut g, live(&p), next, 1), Err(InvalidClock));
        assert_eq!(check(&mut g, live(&p), next, 2), Ok(()));
    }

    #[test]
    fn replay_is_scoped_bounded_and_reclaimed_only_after_expiration() {
        let p = policy(ALL, 2);
        let l = live(&p);
        let mut g = Guard::new(binding(), &p).unwrap();
        for credential_id in [&[][..], &[0; MAX_CREDENTIAL_BYTES + 1]] {
            assert_eq!(
                check(
                    &mut g,
                    l,
                    Request {
                        credential_id,
                        ..request()
                    },
                    0
                ),
                Err(InvalidCredential)
            );
        }
        for issued_at in [-1, 1, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    l,
                    Request {
                        issued_at,
                        ..request()
                    },
                    0
                ),
                Err(InvalidChallenge)
            );
        }
        assert_eq!(
            check(
                &mut g,
                l,
                Request {
                    challenge_sha256: [0; 32],
                    ..request()
                },
                0
            ),
            Err(InvalidChallenge)
        );
        assert_eq!(check(&mut g, l, request(), 0), Ok(()));
        for r in [
            request(),
            Request {
                credential_id: &[2],
                ..request()
            },
            Request {
                challenge_sha256: [3; 32],
                ..request()
            },
        ] {
            assert_eq!(check(&mut g, l, r, 0), Err(Replay));
        }
        for id in 1..MAX_SPENT {
            let key = id.to_be_bytes();
            let r = Request {
                credential_id: &key,
                challenge_sha256: Sha256::digest(key).into(),
                issued_at: 1,
                ..request()
            };
            assert_eq!(check(&mut g, l, r, 1), Ok(()));
        }
        let next = Request {
            credential_id: &[3],
            challenge_sha256: [4; 32],
            issued_at: 1,
            ..request()
        };
        assert_eq!(check(&mut g, l, next, MAX_TTL_SECS - 1), Err(AtCapacity));
        assert_eq!(
            check(&mut g, l, request(), MAX_TTL_SECS),
            Err(InvalidChallenge)
        );
        assert_eq!(check(&mut g, l, next, MAX_TTL_SECS), Ok(()));
        assert_eq!(check(&mut g, l, request(), 0), Err(InvalidClock));
        assert_eq!(check(&mut g, l, next, MAX_TTL_SECS), Err(Replay));
        let later = Request {
            issued_at: MAX_TTL_SECS,
            challenge_sha256: [5; 32],
            ..request()
        };
        assert_eq!(check(&mut g, l, later, MAX_TTL_SECS + 1), Ok(()));
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn disjoint_live_formats_reject_without_wedging_floor_or_clock() {
        let initial = policy(&["packed", "tpm"], 4);
        let narrowed = policy(&["packed"], 4);
        let disjoint = policy(&["tpm"], 4);
        let mut g = Guard::new(binding(), &initial).unwrap();
        assert_eq!(check(&mut g, live(&narrowed), request(), 5), Ok(()));
        let before_formats = g.held_floor.formats;
        let before_now = g.last_now;
        assert_eq!(
            check(
                &mut g,
                live(&disjoint),
                Request {
                    credential_id: &[9],
                    challenge_sha256: [9; 32],
                    issued_at: 6,
                    ..request()
                },
                10
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(g.held_floor.formats, before_formats);
        assert_eq!(g.last_now, before_now);
        assert_eq!(
            check(
                &mut g,
                live(&initial),
                Request {
                    credential_id: &[10],
                    challenge_sha256: [10; 32],
                    issued_at: 6,
                    ..request()
                },
                6
            ),
            Ok(())
        );
    }
}
