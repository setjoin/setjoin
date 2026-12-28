//! Single-purpose leaf profile for RFC 5280 §§4.2.1.3, 4.2.1.9 and 4.2.1.12.
//! Apply to the exact DER authenticated by the path verifier. It still owns
//! signatures, issuer and generation association, identity, algorithm strength,
//! other critical extensions and current revocation evidence.
//!
//! Require explicit leaf BasicConstraints, one exact EKU and critical KeyUsage.
//! Signing requires digitalSignature. S/MIME and document signing also permit
//! contentCommitment. RSA server authentication also permits keyEncipherment.
//! S/MIME encryption requires RSA keyEncipherment or EC keyAgreement alone.
//!
//! Provision one guard per issuance, rotating the generation even on key reuse.
//! Serialize checks and trusted observations on it and restore durable terminal
//! events before use after restart. Never derive the pin or role from the peer.
#![forbid(unsafe_code)]

use crate::ca_chain_depth_guard::MAX_CERT_DER_BYTES;
use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier},
    Decode, Reader, SliceReader, Tag, Tagged,
};
use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Digest, Sha256};
use x509_parser::{
    asn1_rs::oid, certificate::X509Certificate, extensions::ParsedExtension, oid_registry as ids,
    x509::X509Version,
};

pub use crate::x509_name_constraints_guard::{Generation, Status};

pub const MAX_EKUS: usize = 16;
const MAX_UNIX_SECS: i64 = 253_402_300_799;

/// Only fixed denials are printable. No certificate or binding data is logged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    Compromised,
    Unknown,
    Ineligible,
    InvalidClock,
    InvalidPolicy,
    InvalidCertificate,
    InvalidValidity,
    BasicConstraints,
    KeyUsage,
    ExtendedKeyUsage,
    TooManyEkus,
    DuplicateEku,
    AnyExtendedKeyUsage,
    PurposeMismatch,
    Capacity,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    ca_id: i64,
    generation: Generation,
    leaf_spki_sha256: CtOutput<Sha256>,
}

impl Binding {
    /// Hash the entire DER SubjectPublicKeyInfo, including algorithm parameters.
    pub fn new(
        tenant_id: i64,
        ca_id: i64,
        generation: Generation,
        leaf_spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let pin = CtOutput::<Sha256>::new(leaf_spki_sha256.into());
        if tenant_id <= 0
            || ca_id <= 0
            || generation == Generation(0)
            || pin == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            ca_id,
            generation,
            leaf_spki_sha256: pin,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.ca_id == other.ca_id)
            & (self.generation == other.generation)
            & (self.leaf_spki_sha256 == other.leaf_spki_sha256)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
    SmimeSigning,
    SmimeEncryption,
    ServerAuth,
    ClientAuth,
    OcspSigning,
    CodeSigning,
    DocumentSigning,
}

impl Purpose {
    fn eku(self) -> &'static [u8] {
        match self {
            Self::ServerAuth => &oid!(raw 1.3.6.1.5.5.7.3.1),
            Self::ClientAuth => &oid!(raw 1.3.6.1.5.5.7.3.2),
            Self::CodeSigning => &oid!(raw 1.3.6.1.5.5.7.3.3),
            Self::SmimeSigning | Self::SmimeEncryption => &oid!(raw 1.3.6.1.5.5.7.3.4),
            Self::OcspSigning => &oid!(raw 1.3.6.1.5.5.7.3.9),
            Self::DocumentSigning => &oid!(raw 1.3.6.1.5.5.7.3.36), // RFC 9336
        }
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive decoding budget (1..=MAX_EKUS). Admission always requires
    /// exactly one explicit purpose, even with a larger inspection budget.
    pub max_ekus: usize,
}

/// Authenticated issuance record, independent of the supplied certificate.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

pub struct X509EkuPurposePinGuard {
    expected: Binding,
    purpose: Purpose,
    terminal: Option<Denial>,
    last_now: i64,
}

fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant_id)
        || user.user().get() <= 0
        || user.generation().0 == 0
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

impl X509EkuPurposePinGuard {
    pub fn new(expected: Binding, purpose: Purpose) -> Self {
        Self {
            expected,
            purpose,
            terminal: None,
            last_now: 0,
        }
    }

    /// Accept authenticated status without a clock, principal or leaf. A
    /// successful observation alone never authorizes use.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Good => return Ok(()),
            Status::Unknown => return Err(Denial::Unknown),
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Select the actual operation independently of the provisioned purpose.
    /// Supply nondecreasing Unix seconds and cap DER before buffering it.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        requested: Purpose,
        leaf_der: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, requested, leaf_der, now, |tenant| {
            require_direct_user(user, tenant)
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        requested: Purpose,
        leaf_der: &[u8],
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        authorize(self.expected.tenant_id)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if !(1..=MAX_EKUS).contains(&live.policy.max_ekus) {
            return Err(Denial::InvalidPolicy);
        }
        if requested != self.purpose {
            return Err(Denial::PurposeMismatch);
        }
        if !(1..=MAX_CERT_DER_BYTES).contains(&leaf_der.len()) {
            return Err(Denial::InvalidCertificate);
        }
        let leaf = crate::certificate::parse(leaf_der).map_err(|_| Denial::InvalidCertificate)?;
        if CtOutput::<Sha256>::new(Sha256::digest(leaf.public_key().raw))
            != self.expected.leaf_spki_sha256
        {
            return Err(Denial::BindingMismatch);
        }
        check_extensions(&leaf, requested, live.policy)?;
        let validity = leaf.validity();
        let start = validity.not_before.timestamp();
        let end = validity.not_after.timestamp();
        if start < 0
            || start >= end
            || end > MAX_UNIX_SECS
            || validity.not_before.to_datetime().nanosecond() != 0
            || validity.not_after.to_datetime().nanosecond() != 0
        {
            return Err(Denial::InvalidValidity);
        }
        // Remember expiry so clock rollback cannot revive the same issuance.
        self.last_now = now;
        if !(start..=end).contains(&now) {
            return Err(Denial::InvalidValidity);
        }
        Ok(())
    }
}

pub(crate) fn check_extensions(
    leaf: &X509Certificate<'_>,
    purpose: Purpose,
    policy: Policy,
) -> Result<(), Denial> {
    use Denial::*;
    if leaf.version() != X509Version::V3
        || leaf.public_key().subject_public_key.unused_bits != 0
        || leaf.extensions().iter().any(|ext| {
            matches!(
                ext.parsed_extension(),
                ParsedExtension::ParseError { .. } | ParsedExtension::Unparsed
            ) || (ext.critical
                && matches!(
                    ext.parsed_extension(),
                    ParsedExtension::UnsupportedExtension { .. }
                ))
        })
    {
        return Err(InvalidCertificate);
    }
    // This profile requires explicit BasicConstraints. The only canonical
    // DER for a leaf omits both DEFAULT FALSE and pathLenConstraint.
    let basic = leaf
        .get_extension_unique(&ids::OID_X509_EXT_BASIC_CONSTRAINTS)
        .map_err(|_| BasicConstraints)?
        .ok_or(BasicConstraints)?;
    if basic.value != b"\x30\x00" {
        return Err(BasicConstraints);
    }
    let usage = leaf
        .get_extension_unique(&ids::OID_X509_EXT_KEY_USAGE)
        .map_err(|_| KeyUsage)?
        .filter(|ext| ext.critical)
        .ok_or(KeyUsage)?;
    let bits = BitStringRef::from_der(usage.value).map_err(|_| KeyUsage)?;
    let algorithm = &leaf.public_key().algorithm.algorithm;
    let rsa = *algorithm == ids::OID_PKCS1_RSAENCRYPTION;
    let ec = *algorithm == ids::OID_KEY_TYPE_EC_PUBLIC_KEY;
    let signing_key = rsa || ec || *algorithm == ids::OID_SIG_ED25519;
    // Match the complete named bit string, including padding. No CA bits,
    // unknown bits or trailing octets may accompany an allowed operation.
    let allowed = match (bits.raw_bytes(), bits.unused_bits()) {
        ([0x80], 7) => signing_key && purpose != Purpose::SmimeEncryption, // digitalSignature
        // digitalSignature with contentCommitment
        ([0xc0], 6) => {
            signing_key && matches!(purpose, Purpose::SmimeSigning | Purpose::DocumentSigning)
        }
        ([0xa0], 5) => rsa && purpose == Purpose::ServerAuth, // + keyEncipherment
        ([0x20], 5) => rsa && purpose == Purpose::SmimeEncryption, // keyEncipherment
        ([0x08], 3) => ec && purpose == Purpose::SmimeEncryption, // keyAgreement
        _ => false,
    };
    if !allowed {
        return Err(KeyUsage);
    }
    let eku = leaf
        .get_extension_unique(&ids::OID_X509_EXT_EXTENDED_KEY_USAGE)
        .map_err(|_| ExtendedKeyUsage)?
        .ok_or(ExtendedKeyUsage)?;
    check_eku(eku.value, purpose, policy)
}

fn check_eku(value: &[u8], purpose: Purpose, policy: Policy) -> Result<(), Denial> {
    use Denial::*;
    // x509-parser's convenience flags collapse duplicates. Decode the original
    // sequence, never accepting a valid prefix followed by unconsumed bytes.
    let sequence = AnyRef::from_der(value).map_err(|_| ExtendedKeyUsage)?;
    if sequence.tag() != Tag::Sequence {
        return Err(ExtendedKeyUsage);
    }
    let mut reader = SliceReader::new(sequence.value()).map_err(|_| ExtendedKeyUsage)?;
    let mut seen = Vec::new();
    seen.try_reserve(policy.max_ekus).map_err(|_| Capacity)?;
    while !reader.is_finished() {
        if seen.len() == policy.max_ekus {
            return Err(TooManyEkus);
        }
        let id: ObjectIdentifier =
            ObjectIdentifier::decode(&mut reader).map_err(|_| ExtendedKeyUsage)?;
        if id.as_bytes() == oid!(raw 2.5.29.37.0) {
            return Err(AnyExtendedKeyUsage);
        }
        if seen.contains(&id) {
            return Err(DuplicateEku);
        }
        seen.push(id);
    }
    match seen.as_slice() {
        [] => Err(ExtendedKeyUsage),
        [only] if only.as_bytes() == purpose.eku() => Ok(()),
        _ => Err(PurposeMismatch),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Denial::*, Purpose::*, *};
    use der::{asn1::UintRef, Encode, TagNumber};

    const GEN: Generation = Generation(3);
    const SERVER: &str = "1.3.6.1.5.5.7.3.1";
    const CLIENT: &str = "1.3.6.1.5.5.7.3.2";
    const CODE: &str = "1.3.6.1.5.5.7.3.3";
    const EMAIL: &str = "1.3.6.1.5.5.7.3.4";
    const OCSP: &str = "1.3.6.1.5.5.7.3.9";
    const ANY: &str = "2.5.29.37.0";
    const BASIC: &[u8] = b"\x30\x00";
    const SIGN: &[u8] = b"\x03\x02\x07\x80";
    const END: i64 = 1_893_456_000;

    fn tagged(tag: Tag, data: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, data).unwrap().to_der().unwrap()
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn id(value: &str) -> Vec<u8> {
        ObjectIdentifier::new(value).unwrap().to_der().unwrap()
    }

    fn eku(oids: &[&str]) -> Vec<u8> {
        tagged(
            Tag::Sequence,
            &oids.iter().flat_map(|s| id(s)).collect::<Vec<_>>(),
        )
    }

    fn ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
        let flag: &[u8] = if critical { b"\x01\x01\xff" } else { &[] };
        seq(&[&id(oid), flag, &tagged(Tag::OctetString, value)])
    }

    fn spki() -> Vec<u8> {
        let modulus = UintRef::new(&[0xff; 256]).unwrap().to_der().unwrap();
        let key = seq(&[&modulus, &65537u32.to_der().unwrap()]);
        seq(&[
            &seq(&[&id("1.2.840.113549.1.1.1"), b"\x05\x00"]),
            &BitStringRef::from_bytes(&key).unwrap().to_der().unwrap(),
        ])
    }

    fn leaf(extensions: &[&[u8]]) -> Vec<u8> {
        leaf_with_key(&spki(), extensions)
    }

    // Synthetic v3 leaf with placeholder signature. The validity interval is
    // 1970-01-01 through 2030-01-01 inclusive.
    fn leaf_with_key(key: &[u8], extensions: &[&[u8]]) -> Vec<u8> {
        let signature = seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]);
        let name = seq(&[&tagged(Tag::Set, &seq(&[&id("2.5.4.3"), b"\x0c\x04test"]))]);
        let tbs = seq(&[
            b"\xa0\x03\x02\x01\x02",
            b"\x02\x01\x01",
            &signature,
            &name,
            &seq(&[b"\x17\x0d700101000000Z", b"\x17\x0d300101000000Z"]),
            &name,
            key,
            &tagged(
                Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(3),
                },
                &seq(extensions),
            ),
        ]);
        seq(&[&tbs, &signature, b"\x03\x02\x00\x01"])
    }

    pub(crate) fn cert(ku: &[u8], purposes: &[&str]) -> Vec<u8> {
        leaf(&[
            &ext("2.5.29.19", true, BASIC),
            &ext("2.5.29.15", true, ku),
            &ext("2.5.29.37", false, &eku(purposes)),
        ])
    }

    fn binding() -> Binding {
        Binding::new(1, 2, GEN, Sha256::digest(spki()).into()).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: Policy { max_ekus: MAX_EKUS },
        }
    }

    fn direct(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    fn check(purpose: Purpose, der: &[u8]) -> Result<(), Denial> {
        let pin = binding();
        X509EkuPurposePinGuard::new(pin.clone(), purpose).evaluate(
            live(&pin),
            purpose,
            der,
            0,
            direct,
        )
    }

    #[test]
    fn only_one_explicit_eku_can_authorize_the_pinned_operation() {
        let roles = [
            (SmimeSigning, EMAIL),
            (ServerAuth, SERVER),
            (ClientAuth, CLIENT),
            (OcspSigning, OCSP),
            (CodeSigning, CODE),
            (DocumentSigning, "1.3.6.1.5.5.7.3.36"),
        ];
        for (role, oid) in roles {
            let der = cert(SIGN, &[oid]);
            for (requested, _) in roles {
                let expected = if requested == role {
                    Ok(())
                } else {
                    Err(PurposeMismatch)
                };
                assert_eq!(check(requested, &der), expected);
            }
        }
        // Even a replacement certificate with the same key and a matching
        // request cannot switch an issuance provisioned for mail to TLS.
        let pin = binding();
        let mut guard = X509EkuPurposePinGuard::new(pin.clone(), SmimeSigning);
        assert_eq!(
            guard.evaluate(live(&pin), ServerAuth, &cert(SIGN, &[SERVER]), 0, direct),
            Err(PurposeMismatch)
        );
    }

    #[test]
    fn wildcard_duplicates_unknown_and_mixed_purposes_fail_closed() {
        for (oids, reason) in [
            (vec![ANY], AnyExtendedKeyUsage),
            (vec![EMAIL, ANY], AnyExtendedKeyUsage),
            (vec![EMAIL, EMAIL], DuplicateEku),
            (vec![EMAIL, CODE, EMAIL], DuplicateEku),
            (vec![EMAIL, SERVER], PurposeMismatch),
            (vec![EMAIL, "1.2.3.4"], PurposeMismatch),
            (vec!["1.3.6.1.5.5.7.3.40"], PurposeMismatch),
        ] {
            assert_eq!(check(SmimeSigning, &cert(SIGN, &oids)), Err(reason));
        }
    }

    #[test]
    fn critical_key_usage_must_fit_the_operation_and_key() {
        let encipher = b"\x03\x02\x05\x20";
        let both = b"\x03\x02\x05\xa0";
        let commitment = b"\x03\x02\x06\xc0";
        assert_eq!(check(SmimeEncryption, &cert(encipher, &[EMAIL])), Ok(()));
        assert_eq!(check(SmimeSigning, &cert(commitment, &[EMAIL])), Ok(()));
        assert_eq!(check(ServerAuth, &cert(both, &[SERVER])), Ok(()));
        assert_eq!(check(ClientAuth, &cert(both, &[CLIENT])), Err(KeyUsage));
        assert_eq!(
            check(SmimeSigning, &cert(encipher, &[EMAIL])),
            Err(KeyUsage)
        );
        assert_eq!(check(SmimeEncryption, &cert(SIGN, &[EMAIL])), Err(KeyUsage));
        assert_eq!(
            check(SmimeEncryption, &cert(b"\x03\x02\x03\x08", &[EMAIL])),
            Err(KeyUsage)
        );
        for ku in [
            b"\x03\x02\x02\x84",
            b"\x03\x02\x01\x82",
            b"\x03\x02\x00\x80",
            both,
            commitment,
        ] {
            assert_eq!(check(OcspSigning, &cert(ku, &[OCSP])), Err(KeyUsage));
        }
        for ku in [b"\x03\x03\x07\x80\x80".as_slice(), b"\x03\x02\x07\x80\x00"] {
            assert!(check(CodeSigning, &cert(ku, &[CODE])).is_err());
        }
    }

    #[test]
    fn ec_agreement_and_ed25519_signing_cannot_be_interchanged() {
        use p256::elliptic_curve::sec1::ToSec1Point;

        let key = p256::SecretKey::from_slice(&[1; 32]).unwrap().public_key();
        let point = key.to_sec1_point(false);
        let ec = seq(&[
            &seq(&[&id("1.2.840.10045.2.1"), &id("1.2.840.10045.3.1.7")]),
            &BitStringRef::from_bytes(point.as_bytes())
                .unwrap()
                .to_der()
                .unwrap(),
        ]);
        let ed = seq(&[
            &seq(&[&id("1.3.101.112")]),
            &BitStringRef::from_bytes(&[7; 32])
                .unwrap()
                .to_der()
                .unwrap(),
        ]);
        let agreement = b"\x03\x02\x03\x08";
        for (key, ku, role, expected) in [
            (&ec, agreement.as_slice(), SmimeEncryption, Ok(())),
            (&ed, agreement, SmimeEncryption, Err(KeyUsage)),
            (&ed, SIGN, SmimeSigning, Ok(())),
            (&ec, SIGN, SmimeSigning, Ok(())),
            (&ec, b"\x03\x02\x05\x20", SmimeEncryption, Err(KeyUsage)),
        ] {
            let der = leaf_with_key(
                key,
                &[
                    &ext("2.5.29.19", true, BASIC),
                    &ext("2.5.29.15", true, ku),
                    &ext("2.5.29.37", false, &eku(&[EMAIL])),
                ],
            );
            let pin = Binding::new(1, 2, GEN, Sha256::digest(key).into()).unwrap();
            let mut guard = X509EkuPurposePinGuard::new(pin.clone(), role);
            assert_eq!(guard.evaluate(live(&pin), role, &der, 0, direct), expected);
        }
    }

    #[test]
    fn reject_ca_and_missing_malformed_or_repeated_extensions() {
        let basic = ext("2.5.29.19", true, BASIC);
        let ku = ext("2.5.29.15", true, SIGN);
        let code = ext("2.5.29.37", true, &eku(&[CODE]));
        assert_eq!(check(CodeSigning, &leaf(&[&basic, &ku, &code])), Ok(()));
        for value in [b"\x30\x03\x01\x01\xff", b"\x30\x03\x02\x01\x00"] {
            let ca = ext("2.5.29.19", true, value);
            assert_eq!(
                check(CodeSigning, &leaf(&[&ca, &ku, &code])),
                Err(BasicConstraints)
            );
        }
        assert_eq!(
            check(CodeSigning, &leaf(&[&ku, &code])),
            Err(BasicConstraints)
        );
        assert_eq!(check(CodeSigning, &leaf(&[&basic, &code])), Err(KeyUsage));
        let optional = ext("2.5.29.15", false, SIGN);
        assert_eq!(
            check(CodeSigning, &leaf(&[&basic, &optional, &code])),
            Err(KeyUsage)
        );
        assert_eq!(
            check(CodeSigning, &leaf(&[&basic, &ku])),
            Err(ExtendedKeyUsage)
        );
        for extra in [&basic, &ku, &code, &ext("1.2.3.4", true, BASIC)] {
            assert_eq!(
                check(CodeSigning, &leaf(&[&basic, &ku, &code, extra])),
                Err(InvalidCertificate)
            );
        }
        for malformed in [
            eku(&[]),
            [eku(&[CODE]), vec![0]].concat(),
            seq(&[&id(CODE), b"\x05\x00"]),
        ] {
            let bad = ext("2.5.29.37", false, &malformed);
            assert!(check(CodeSigning, &leaf(&[&basic, &ku, &bad])).is_err());
        }
        assert_eq!(check(CodeSigning, &[]), Err(InvalidCertificate));
        assert_eq!(
            check(CodeSigning, &vec![0; MAX_CERT_DER_BYTES + 1]),
            Err(InvalidCertificate)
        );
    }

    #[test]
    fn scope_checks_precede_terminal_state_and_cover_the_actual_spki() {
        let hash = Sha256::digest(spki()).into();
        for bad in [
            Binding::new(0, 2, GEN, hash),
            Binding::new(1, -1, GEN, hash),
            Binding::new(1, 2, Generation(0), hash),
            Binding::new(1, 2, GEN, [0; 32]),
        ] {
            assert!(matches!(bad, Err(InvalidBinding)));
        }
        let other_key = Binding::new(1, 2, GEN, [1; 32]).unwrap();
        let mut wrong = X509EkuPurposePinGuard::new(other_key.clone(), ServerAuth);
        assert_eq!(
            wrong.evaluate(
                live(&other_key),
                ServerAuth,
                &cert(SIGN, &[SERVER]),
                0,
                direct
            ),
            Err(BindingMismatch)
        );
        let pin = binding();
        let mut guard = X509EkuPurposePinGuard::new(pin.clone(), ServerAuth);
        let others = [
            Binding::new(2, 2, GEN, hash).unwrap(),
            Binding::new(1, 3, GEN, hash).unwrap(),
            Binding::new(1, 2, Generation(4), hash).unwrap(),
            other_key,
        ];
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::Compromised),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.observe(&pin, Status::Unknown), Err(Unknown));
        assert_eq!(guard.observe(&pin, Status::Good), Ok(()));
        assert_eq!(guard.observe(&pin, Status::Revoked), Err(Revoked));
        for other in &others {
            assert_eq!(guard.observe(other, Status::Good), Err(BindingMismatch));
        }
    }

    #[test]
    fn terminal_evidence_survives_bad_actor_clock_policy_and_leaf() {
        let pin = binding();
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let mut guard = X509EkuPurposePinGuard::new(pin.clone(), ServerAuth);
            let invalid = Live {
                binding: &pin,
                status,
                policy: Policy { max_ekus: 0 },
            };
            assert_eq!(
                guard.evaluate(invalid, CodeSigning, &[], -1, |_| panic!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&pin, Status::Unknown), Err(reason));
            assert_eq!(
                guard.evaluate(live(&pin), ServerAuth, &cert(SIGN, &[SERVER]), 0, direct),
                Err(reason)
            );
            let mut restored = X509EkuPurposePinGuard::new(pin.clone(), ServerAuth);
            assert_eq!(restored.observe(&pin, status), Err(reason));
            assert_eq!(
                restored.evaluate(live(&pin), ServerAuth, &[], i64::MAX, direct),
                Err(reason)
            );
        }
    }

    #[test]
    fn inclusive_budget_and_clock_cannot_be_poisoned() {
        let pin = binding();
        let mut guard = X509EkuPurposePinGuard::new(pin.clone(), ServerAuth);
        let mut current = live(&pin);
        let der = cert(SIGN, &[SERVER]);
        assert_eq!(guard.evaluate(current, ServerAuth, &der, 1, direct), Ok(()));
        for now in [-1, 0, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(current, ServerAuth, &der, now, direct),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.evaluate(current, ServerAuth, &der, 20, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        for max_ekus in [0, MAX_EKUS + 1, usize::MAX] {
            current.policy.max_ekus = max_ekus;
            assert_eq!(
                guard.evaluate(current, ServerAuth, &der, MAX_UNIX_SECS, direct),
                Err(InvalidPolicy)
            );
        }
        current.policy.max_ekus = 1;
        assert_eq!(
            guard.evaluate(
                current,
                ServerAuth,
                &cert(SIGN, &[SERVER, CLIENT]),
                30,
                direct
            ),
            Err(TooManyEkus)
        );
        assert_eq!(guard.evaluate(current, ServerAuth, &der, 1, direct), Ok(()));
        assert_eq!(
            guard.evaluate(current, ServerAuth, &der, END, direct),
            Ok(())
        );
        assert_eq!(
            guard.evaluate(current, ServerAuth, &der, END + 1, direct),
            Err(InvalidValidity)
        );
        assert_eq!(
            guard.evaluate(current, ServerAuth, &der, END, direct),
            Err(InvalidClock)
        );
    }
}
