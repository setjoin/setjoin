//! Public-key admission for one X.509 certificate generation. Supply the exact
//! DER SubjectPublicKeyInfo from the certificate being verified. The verifier
//! still owns path, signature, validity, identity, usage and revocation checks.
//! Serialize checks and authenticated events per binding. Restore the strongest
//! policy, clock and terminal evidence before reuse after restart.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, UintRef},
    Decode,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use x509_parser::asn1_rs::oid;

pub use crate::x509_eku_chain_intersect_guard::{Generation, Status};

pub const MIN_RSA_BITS: usize = 2048;
pub const MAX_RSA_BITS: usize = 8192;
pub const MAX_SPKI_BYTES: usize = 2048;
pub const P256: u8 = 1;
pub const P384: u8 = 2;
pub const P521: u8 = 4;
const ALL_CURVES: u8 = P256 | P384 | P521;
const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;

/// Only fixed denial codes are printable. No key material is retained.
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
    InvalidSpki,
    PinMismatch,
    UnsupportedAlgorithm,
    RsaModulus,
    RsaExponent,
    DisallowedCurve,
}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::InvalidSpki
    }
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    cert_id: i64,
    generation: Generation,
    spki: Pin,
}

impl Binding {
    /// Provision the SHA-256 pin independently of the submitted key.
    pub fn new(
        tenant_id: i64,
        cert_id: i64,
        generation: Generation,
        spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let spki = Pin::new(spki_sha256.into());
        if tenant_id <= 0
            || cert_id <= 0
            || generation == Generation(0)
            || spki == Pin::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            cert_id,
            generation,
            spki,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.cert_id == other.cert_id)
            & (self.generation == other.generation)
            & (self.spki == other.spki)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive significant bit count, 2048 through 8192.
    pub min_rsa_bits: usize,
    /// Require an odd u32 exponent of at least 65537. Otherwise require odd e >= 3.
    pub strict_exponent: bool,
    /// Nonempty bitwise union of P256, P384 and P521.
    pub allowed_curves: u8,
}

impl Policy {
    pub const STRICT: Self = Self {
        min_rsa_bits: MIN_RSA_BITS,
        strict_exponent: true,
        allowed_curves: ALL_CURVES,
    };

    fn validate(self) -> Result<Self, Denial> {
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&self.min_rsa_bits)
            || self.allowed_curves == 0
            || self.allowed_curves & !ALL_CURVES != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            min_rsa_bits: self.min_rsa_bits.max(live.min_rsa_bits),
            strict_exponent: self.strict_exponent || live.strict_exponent,
            allowed_curves: self.allowed_curves & live.allowed_curves,
        }
        .validate()
    }
}

/// Authenticated status and policy from the certificate inventory.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    /// Use cert.public_key().raw. Enforce MAX_SPKI_BYTES before buffering.
    pub spki_der: &'a [u8],
}

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. A parity test checks the catalog without a runtime domain dependency.
const WRITE: &str = "security.write";
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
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

struct Access<'a> {
    user: (i64, u64),
    admin: (i64, u64),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        // Compare the two session generations independently of the certificate.
        // A union of grants cannot prove the unconfined role grants WRITE.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct X509KeyLenRsaFloorGuard {
    expected: Binding,
    terminal: Status,
    held_floor: Policy,
    last_now: i64,
}

impl X509KeyLenRsaFloorGuard {
    pub fn new(expected: Binding, floor: Policy) -> Result<Self, Denial> {
        Ok(Self {
            expected,
            terminal: Status::Good,
            held_floor: floor.validate()?,
            last_now: 0,
        })
    }

    /// Record authenticated terminal evidence without a clock or principal.
    /// Only check evaluates transient status or grants admission.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        let effective = self.terminal.max(status);
        let reason = match effective {
            Status::Good | Status::Unknown | Status::Quarantined => return Ok(()),
            Status::Disabled => Denial::Disabled,
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
            Status::Locked => Denial::Locked,
            Status::Immutable => Denial::Immutable,
            Status::LegalHold => Denial::LegalHold,
        };
        self.terminal = effective;
        Err(reason)
    }

    /// Supply trusted nondecreasing Unix seconds and sealed session principals.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, request, now, |tenant| {
            Access {
                user: (user.user().get(), user.generation().0),
                admin: (admin.actor().get(), admin.generation().0),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant)
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.expected.matches(request.binding) {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.status)?;
        authorize(self.expected.tenant_id)?;
        let next = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // Retain authenticated tightening even when this key is rejected.
        self.held_floor = next;
        self.last_now = now;
        match live.status {
            Status::Quarantined => return Err(Denial::Quarantined),
            Status::Unknown => return Err(Denial::Unknown),
            _ => {}
        }
        let der = request.spki_der;
        if !(1..=MAX_SPKI_BYTES).contains(&der.len()) {
            return Err(Denial::InvalidSpki);
        }
        let actual = Pin::new(Sha256::digest(der));
        if actual == Pin::new([0; 32].into()) || actual != self.expected.spki {
            return Err(Denial::PinMismatch);
        }
        check_spki(der, next)
    }
}

// Each sequence must be consumed exactly, including AlgorithmIdentifier and
// the embedded PKCS#1 RSAPublicKey. No caller-provided key metadata is trusted.
pub(crate) fn check_spki(der: &[u8], policy: Policy) -> Result<(), Denial> {
    AnyRef::from_der(der)?.sequence(|fields| {
        let algorithm = AnyRef::decode(fields)?;
        let key = BitStringRef::decode(fields)?
            .as_bytes()
            .ok_or(Denial::InvalidSpki)?;
        algorithm.sequence(|params| {
            let id: ObjectIdentifier = ObjectIdentifier::decode(params)?;
            if id.as_bytes() == oid!(raw 1.2.840.113549.1.1.1) {
                <()>::decode(params)?;
                return check_rsa(key, policy);
            }
            if id.as_bytes() != oid!(raw 1.2.840.10045.2.1) {
                return Err(Denial::UnsupportedAlgorithm);
            }
            let curve: ObjectIdentifier = ObjectIdentifier::decode(params)?;
            check_ec(curve.as_bytes(), key, policy.allowed_curves)
        })
    })
}

fn check_rsa(key: &[u8], policy: Policy) -> Result<(), Denial> {
    AnyRef::from_der(key)?.sequence(|rsa| {
        // UintRef removes the sign octet. Count significant bits even for
        // non-byte-aligned policy thresholds.
        let n = UintRef::decode(rsa)?.as_bytes();
        let e = u32::decode(rsa)?;
        let first = n.first().ok_or(Denial::RsaModulus)?;
        let bits = n
            .len()
            .checked_mul(8)
            .and_then(|size| size.checked_sub(first.leading_zeros() as usize))
            .ok_or(Denial::RsaModulus)?;
        if !(policy.min_rsa_bits..=MAX_RSA_BITS).contains(&bits)
            || n.last().is_none_or(|b| b & 1 == 0)
        {
            return Err(Denial::RsaModulus);
        }
        if e & 1 == 0 || e < 3 || (policy.strict_exponent && e < 65_537) {
            return Err(Denial::RsaExponent);
        }
        Ok(())
    })
}

fn check_ec(curve: &[u8], key: &[u8], allowed: u8) -> Result<(), Denial> {
    if key.first() != Some(&4) {
        return Err(Denial::InvalidSpki);
    }
    let valid = if curve == oid!(raw 1.2.840.10045.3.1.7) && allowed & P256 != 0 {
        p256::PublicKey::from_sec1_bytes(key).is_ok()
    } else if curve == oid!(raw 1.3.132.0.34) && allowed & P384 != 0 {
        p384::PublicKey::from_sec1_bytes(key).is_ok()
    } else if curve == oid!(raw 1.3.132.0.35) && allowed & P521 != 0 {
        p521::PublicKey::from_sec1_bytes(key).is_ok()
    } else {
        return Err(Denial::DisallowedCurve);
    };
    valid.then_some(()).ok_or(Denial::InvalidSpki)
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use der::{Encode, Tag};
    use p256::elliptic_curve::sec1::ToSec1Point;

    const GEN: Generation = Generation(17);
    const RELAXED: Policy = Policy {
        strict_exponent: false,
        ..Policy::STRICT
    };
    const RSA: &str = "1.2.840.113549.1.1.1";
    const EC: &str = "1.2.840.10045.2.1";

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        AnyRef::new(Tag::Sequence, &fields.concat())
            .unwrap()
            .to_der()
            .unwrap()
    }

    fn id(oid: &str) -> Vec<u8> {
        ObjectIdentifier::new(oid).unwrap().to_der().unwrap()
    }

    fn spki(alg: &[u8], key: &[u8]) -> Vec<u8> {
        seq(&[
            alg,
            &BitStringRef::from_bytes(key).unwrap().to_der().unwrap(),
        ])
    }

    fn rsa(n: &[u8], e: u64) -> Vec<u8> {
        let key = seq(&[
            &UintRef::new(n).unwrap().to_der().unwrap(),
            &e.to_der().unwrap(),
        ]);
        spki(&seq(&[&id(RSA), b"\x05\x00"]), &key)
    }

    fn binding(der: &[u8]) -> Binding {
        Binding::new(7, 9, GEN, Sha256::digest(der).into()).unwrap()
    }

    fn live(binding: &Binding, policy: Policy) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy,
        }
    }

    fn permit(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn check(spki_der: &[u8], policy: Policy) -> Result<(), Denial> {
        let b = binding(spki_der);
        X509KeyLenRsaFloorGuard::new(b.clone(), policy)?.evaluate(
            live(&b, policy),
            Request {
                binding: &b,
                spki_der,
            },
            0,
            permit,
        )
    }

    #[test]
    fn significant_bits_exclude_sign_padding_and_unused_high_bits() {
        let mut n = [0xff; 256];
        assert_eq!(check(&rsa(&n, 65_537), Policy::STRICT), Ok(()));
        n[0] = 0x7f;
        assert_eq!(check(&rsa(&n, 65_537), Policy::STRICT), Err(RsaModulus));
        let floor = Policy {
            min_rsa_bits: 3073,
            ..Policy::STRICT
        };
        assert_eq!(check(&rsa(&[0xff; 384], 65_537), floor), Err(RsaModulus));
        let mut n = [0xff; 385];
        n[0] = 1;
        assert_eq!(check(&rsa(&n, 65_537), floor), Ok(()));
        n[384] = 2;
        assert_eq!(check(&rsa(&n, 65_537), floor), Err(RsaModulus));
        assert_eq!(check(&rsa(&[0xff; 1024], 65_537), floor), Ok(()));
        assert_eq!(check(&rsa(&[0xff; 1025], 65_537), floor), Err(RsaModulus));
    }

    #[test]
    fn exponent_must_be_odd_and_fit_the_profile() {
        let key = |e| rsa(&[0xff; 256], e);
        for e in [0, 1, 2, 65_536, 65_538] {
            assert_eq!(check(&key(e), RELAXED), Err(RsaExponent));
            assert_eq!(check(&key(e), Policy::STRICT), Err(RsaExponent));
        }
        for e in [3, 17, 65_535] {
            assert_eq!(check(&key(e), RELAXED), Ok(()));
            assert_eq!(check(&key(e), Policy::STRICT), Err(RsaExponent));
        }
        for e in [65_537, 65_539, u64::from(u32::MAX)] {
            assert_eq!(check(&key(e), Policy::STRICT), Ok(()));
        }
        assert_eq!(check(&key(u64::MAX), Policy::STRICT), Err(InvalidSpki));
    }

    #[test]
    fn named_curve_must_be_allowed_and_point_must_validate() {
        let p256 = p256::SecretKey::from_slice(&[1; 32]).unwrap().public_key();
        let p384 = p384::SecretKey::from_slice(&[1; 48]).unwrap().public_key();
        let p521 = p521::SecretKey::from_slice(&[1; 66]).unwrap().public_key();
        for (name, mask, point) in [
            (
                "1.2.840.10045.3.1.7",
                P256,
                p256.to_sec1_point(false).as_bytes().to_vec(),
            ),
            (
                "1.3.132.0.34",
                P384,
                p384.to_sec1_point(false).as_bytes().to_vec(),
            ),
            (
                "1.3.132.0.35",
                P521,
                p521.to_sec1_point(false).as_bytes().to_vec(),
            ),
        ] {
            let alg = seq(&[&id(EC), &id(name)]);
            let key = spki(&alg, &point);
            let only = |allowed_curves| Policy {
                allowed_curves,
                ..Policy::STRICT
            };
            assert_eq!(check(&key, only(mask)), Ok(()));
            assert_eq!(check(&key, only(ALL_CURVES ^ mask)), Err(DisallowedCurve));
            let mut invalid = vec![0; point.len()];
            invalid[0] = 4;
            assert_eq!(check(&spki(&alg, &invalid), only(mask)), Err(InvalidSpki));
        }
        let alg = seq(&[&id(EC), &id("1.3.132.0.33")]);
        let wrong = spki(&alg, p256.to_sec1_point(false).as_bytes());
        assert_eq!(check(&wrong, Policy::STRICT), Err(DisallowedCurve));
    }

    #[test]
    fn malformed_or_ambiguous_spki_fails_even_with_a_matching_pin() {
        let alg = seq(&[&id(RSA), b"\x05\x00"]);
        let n = UintRef::new(&[0xff; 256]).unwrap().to_der().unwrap();
        let e = 65_537_u32.to_der().unwrap();
        let key = seq(&[&n, &e]);
        let mut trailing = spki(&alg, &key);
        trailing.push(0);
        for der in [
            vec![],
            vec![1; MAX_SPKI_BYTES + 1],
            trailing,
            spki(&seq(&[&id(RSA)]), &key),
            spki(&seq(&[&id(RSA), b"\x05\x00\x05\x00"]), &key),
            spki(&alg, &seq(&[&n, &e, &e])),
            spki(&alg, &seq(&[&n, b"\x02\x01\xff"])),
            spki(&alg, &seq(&[&n, b"\x02\x04\x00\x01\x00\x01"])),
            seq(&[&alg, &BitStringRef::new(1, &key).unwrap().to_der().unwrap()]),
        ] {
            assert_eq!(check(&der, Policy::STRICT), Err(InvalidSpki));
        }
        let ed = spki(&seq(&[&id("1.3.101.112")]), &[1; 32]);
        assert_eq!(check(&ed, Policy::STRICT), Err(UnsupportedAlgorithm));
    }

    #[test]
    fn nonzero_binding_pins_the_complete_spki() {
        for result in [
            Binding::new(0, 9, GEN, [1; 32]),
            Binding::new(7, -1, GEN, [1; 32]),
            Binding::new(7, 9, Generation(0), [1; 32]),
            Binding::new(7, 9, GEN, [0; 32]),
        ] {
            assert!(matches!(result, Err(InvalidBinding)));
        }
        let der = rsa(&[0xff; 256], 65_537);
        let other = rsa(&[0xff; 256], 65_539);
        let b = binding(&der);
        let mut guard = X509KeyLenRsaFloorGuard::new(b.clone(), Policy::STRICT).unwrap();
        let req = Request {
            binding: &b,
            spki_der: &other,
        };
        assert_eq!(
            guard.evaluate(live(&b, RELAXED), req, 1, permit),
            Err(PinMismatch)
        );
    }

    #[test]
    fn stale_policy_cannot_undo_any_tightening_after_a_denied_key() {
        let der = rsa(&[0xff; 256], 3);
        let b = binding(&der);
        let req = Request {
            binding: &b,
            spki_der: &der,
        };
        let mut guard = X509KeyLenRsaFloorGuard::new(b.clone(), RELAXED).unwrap();
        let strict = Policy {
            allowed_curves: P256 | P384,
            ..Policy::STRICT
        };
        assert_eq!(guard.evaluate(live(&b, RELAXED), req, 0, permit), Ok(()));
        assert_eq!(
            guard.evaluate(live(&b, strict), req, 1, permit),
            Err(RsaExponent)
        );
        assert_eq!(
            guard.evaluate(live(&b, RELAXED), req, 1, permit),
            Err(RsaExponent)
        );
        let tighter = Policy {
            min_rsa_bits: 3072,
            allowed_curves: P384 | P521,
            ..RELAXED
        };
        assert_eq!(
            guard.evaluate(live(&b, tighter), req, 2, permit),
            Err(RsaModulus)
        );
        assert_eq!(
            guard.evaluate(live(&b, RELAXED), req, 3, permit),
            Err(RsaModulus)
        );
        assert_eq!(guard.held_floor.allowed_curves, P384);
        assert!(guard.held_floor.strict_exponent);
        assert_eq!(guard.held_floor.min_rsa_bits, 3072);
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clocks_leave_both_fences_unchanged() {
        let der = rsa(&[0xff; 256], 3);
        let b = binding(&der);
        let req = Request {
            binding: &b,
            spki_der: &der,
        };
        let floor = Policy {
            allowed_curves: P256,
            ..RELAXED
        };
        let mut guard = X509KeyLenRsaFloorGuard::new(b.clone(), RELAXED).unwrap();
        assert_eq!(guard.evaluate(live(&b, floor), req, 2, permit), Ok(()));
        let disjoint = Policy {
            min_rsa_bits: 4096,
            allowed_curves: P384,
            ..Policy::STRICT
        };
        assert!(X509KeyLenRsaFloorGuard::new(b.clone(), disjoint).is_ok());
        assert_eq!(
            guard.evaluate(live(&b, disjoint), req, 8, permit),
            Err(InvalidPolicy)
        );
        for bad in [
            Policy {
                min_rsa_bits: 2047,
                ..Policy::STRICT
            },
            Policy {
                min_rsa_bits: usize::MAX,
                ..Policy::STRICT
            },
            Policy {
                allowed_curves: 0,
                ..Policy::STRICT
            },
            Policy {
                allowed_curves: P256 | 8,
                ..Policy::STRICT
            },
        ] {
            assert!(matches!(
                X509KeyLenRsaFloorGuard::new(b.clone(), bad),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                guard.evaluate(live(&b, bad), req, 8, permit),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(live(&b, Policy::STRICT), req, now, permit),
                Err(InvalidClock)
            );
        }
        assert!(guard.held_floor == floor);
        assert_eq!(guard.last_now, 2);
        assert_eq!(guard.evaluate(live(&b, RELAXED), req, 2, permit), Ok(()));
    }

    #[test]
    fn stale_allowlist_cannot_readmit_an_excluded_curve() {
        let point = p256::SecretKey::from_slice(&[1; 32])
            .unwrap()
            .public_key()
            .to_sec1_point(false);
        let der = spki(
            &seq(&[&id(EC), &id("1.2.840.10045.3.1.7")]),
            point.as_bytes(),
        );
        let b = binding(&der);
        let req = Request {
            binding: &b,
            spki_der: &der,
        };
        let mut guard = X509KeyLenRsaFloorGuard::new(b.clone(), RELAXED).unwrap();
        let restricted = Policy {
            allowed_curves: P384,
            ..RELAXED
        };
        assert_eq!(guard.evaluate(live(&b, RELAXED), req, 1, permit), Ok(()));
        assert_eq!(
            guard.evaluate(live(&b, restricted), req, 2, permit),
            Err(DisallowedCurve)
        );
        assert_eq!(
            guard.evaluate(live(&b, RELAXED), req, 3, permit),
            Err(DisallowedCurve)
        );
    }

    #[test]
    fn foreign_request_or_live_evidence_neither_reads_nor_sets_a_latch() {
        let b = binding(&[1]);
        let req = Request {
            binding: &b,
            spki_der: &[],
        };
        let mut event = live(&b, RELAXED);
        event.status = Status::LegalHold;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..b.clone()
            },
            Binding {
                cert_id: 10,
                ..b.clone()
            },
            Binding {
                generation: Generation(18),
                ..b.clone()
            },
            binding(&[2]),
        ] {
            let mut guard = X509KeyLenRsaFloorGuard::new(b.clone(), RELAXED).unwrap();
            let wrong_req = Request {
                binding: &foreign,
                ..req
            };
            let wrong_event = Live {
                binding: &foreign,
                ..event
            };
            let never = |_| panic!("unexpected authorization");
            for _ in 0..2 {
                assert_eq!(
                    guard.evaluate(event, wrong_req, -1, never),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    guard.evaluate(wrong_event, req, -1, never),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    guard.observe(&foreign, Status::LegalHold),
                    Err(BindingMismatch)
                );
                assert_eq!(guard.observe(&b, Status::Revoked), Err(Revoked));
            }
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_increases_in_priority() {
        let b = binding(&[1]);
        let req = Request {
            binding: &b,
            spki_der: &[],
        };
        let mut guard = X509KeyLenRsaFloorGuard::new(b.clone(), RELAXED).unwrap();
        let bad = Policy {
            allowed_curves: 0,
            ..RELAXED
        };
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let event = Live {
                status,
                ..live(&b, bad)
            };
            assert_eq!(
                guard.evaluate(event, req, i64::MAX, |_| panic!("unexpected authorization")),
                Err(reason)
            );
            assert_eq!(guard.observe(&b, Status::Good), Err(reason));
            assert_eq!(guard.observe(&b, Status::Disabled), Err(reason));
        }
        assert_eq!(guard.observe(&b, Status::Revoked), Err(LegalHold));
        assert_eq!(guard.last_now, 0);
    }

    #[test]
    fn authorization_precedes_transient_status_policy_clock_and_key_checks() {
        let der = rsa(&[0xff; 256], 3);
        let b = binding(&der);
        let req = Request {
            binding: &b,
            spki_der: &[],
        };
        let mut guard = X509KeyLenRsaFloorGuard::new(b.clone(), RELAXED).unwrap();
        let denied = |_| Err(Forbidden);
        let bad = Policy {
            min_rsa_bits: 1,
            ..RELAXED
        };
        assert_eq!(
            guard.evaluate(live(&b, bad), req, 1, denied),
            Err(Forbidden)
        );
        assert_eq!(
            guard.evaluate(live(&b, RELAXED), req, -1, denied),
            Err(Forbidden)
        );
        assert_eq!(
            guard.evaluate(live(&b, Policy::STRICT), req, 9, denied),
            Err(Forbidden)
        );
        for (status, reason) in [
            (Status::Quarantined, Quarantined),
            (Status::Unknown, Unknown),
        ] {
            let event = Live {
                status,
                ..live(&b, RELAXED)
            };
            assert_eq!(guard.observe(&b, status), Ok(()));
            assert_eq!(guard.evaluate(event, req, 9, denied), Err(Forbidden));
            assert_eq!(guard.evaluate(event, req, 1, permit), Err(reason));
        }
        assert_eq!(
            guard.evaluate(
                live(&b, RELAXED),
                Request {
                    spki_der: &der,
                    ..req
                },
                1,
                permit
            ),
            Ok(())
        );
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_a_direct_single_role_tenant_security_session_can_authorize() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([WRITE.into()]);
        let valid = || Access {
            user: (5, 2),
            admin: (5, 2),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        // Session generation 2 may administer certificate generation 17.
        let der = rsa(&[0xff; 256], 65_537);
        let b = binding(&der);
        let req = Request {
            binding: &b,
            spki_der: &der,
        };
        let mut guard = X509KeyLenRsaFloorGuard::new(b.clone(), Policy::STRICT).unwrap();
        assert_eq!(
            guard.evaluate(live(&b, RELAXED), req, 0, |tenant| valid()
                .require_direct_user(tenant)),
            Ok(())
        );
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..valid()
            }
            .require_direct_user(7),
            Ok(())
        );
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let other = BTreeSet::from(["system".into()]);
        for access in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                domain: None,
                ..valid()
            },
            Access {
                domain: Some(6),
                ..valid()
            },
            Access {
                user: (0, 2),
                admin: (0, 2),
                ..valid()
            },
            Access {
                user: (5, 0),
                admin: (5, 0),
                ..valid()
            },
            Access {
                admin: (6, 2),
                ..valid()
            },
            Access {
                admin: (5, 17),
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(8),
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                global: true,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
            Access {
                classes: Some(&other),
                ..valid()
            },
        ] {
            assert_eq!(access.require_direct_user(7), Err(Forbidden));
        }
        for perms in [
            BTreeSet::from(["users.read".into()]),
            BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
            BTreeSet::from([WRITE.into(), "audit.read".into()]),
            BTreeSet::from([WRITE.into(), "security.write.extra".into()]),
        ] {
            assert_eq!(
                Access {
                    permissions: &perms,
                    ..valid()
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }
}
