//! Single-use SCEP enrollment for one authenticated tenant and transaction.
//! Keep one guard per issued ID, serialize admission with revocation and persist
//! terminal outcomes before issuance. Restore them with `observe` after restart.
//! Never recycle IDs. Authenticate the SCEP envelope and transaction evidence
//! separately. Only a verified PKCS#10 signature proves possession of the key.
//!
//! This leaf profile allows exact DNS names and mailboxes. A subject, if
//! present, is a single CN repeating a SAN. Issue from the approved template,
//! never by copying arbitrary CSR attributes or extensions. RSA is bounded
//! to 2048–8192 bits. Signatures use PKCS#1 v1.5 or ECDSA with SHA-256,
//! SHA-384 or SHA-512. Only SAN, empty BasicConstraints and digitalSignature
//! KeyUsage are supported. The challenge is 1–255 visible ASCII bytes.
#![forbid(unsafe_code)]

use crate::acme_challenge_token_guard::{canonical_domain, ChallengeKind};
use der::{
    asn1::{AnyRef, BitStringRef, PrintableStringRef, UintRef},
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt;
use x509_parser::asn1_rs::oid;

pub const MAX_DER_BYTES: usize = 64 * 1024;
pub const MAX_SANS: usize = 64;
pub const MAX_TTL_SECS: i64 = 86_400;
const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Hash = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Binding,
    Forbidden,
    Consumed,
    Revoked,
    InvalidClock,
    Expired,
    InvalidPolicy,
    InvalidCsr,
    Key,
    Signature,
    Challenge,
    Name,
    Extension,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SCEP enrollment denied")
    }
}

impl std::error::Error for Denial {}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::InvalidCsr
    }
}

/// Exact, case-sensitive transaction ID from the authenticated envelope.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub transaction_id: &'a str,
}

impl Binding<'_> {
    fn fingerprint(self) -> Result<Hash, Denial> {
        if self.tenant_id <= 0
            || !(1..=128).contains(&self.transaction_id.len())
            || !self
                .transaction_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::Binding);
        }
        Ok(Hash::new(Sha256::digest(self.transaction_id)))
    }
}

/// Trusted issuance record. Use a fresh high-entropy challenge per transaction.
/// The validity interval is half-open, in Unix seconds.
pub struct Enrollment {
    pub actor_id: i64,
    pub generation: u64,
    pub challenge_sha256: [u8; 32],
    pub issued_at: i64,
    pub ttl_secs: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Pending,
    Consumed,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub binding: Binding<'a>,
    pub status: Status,
}

/// Trusted live allowlist for this tenant and enrollment. No implicit subdomains,
/// mailbox aliases or domain-wide grants. Both parts of a mailbox fold ASCII case.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub allowed_sans: &'a [&'a str],
}

pub struct Guard {
    tenant_id: i64,
    transaction: Hash,
    actor_id: i64,
    generation: u64,
    challenge: Hash,
    issued_at: i64,
    expires_at: i64,
    last_now: i64,
    closed: Option<Denial>,
}

impl fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Guard([redacted])")
    }
}

impl Guard {
    pub fn new(binding: Binding<'_>, record: Enrollment) -> Result<Self, Denial> {
        let transaction = binding.fingerprint()?;
        if record.actor_id <= 0 || record.generation == 0 {
            return Err(Denial::Forbidden);
        }
        let challenge = Hash::new(record.challenge_sha256.into());
        if challenge == Hash::new([0; 32].into())
            || record.issued_at < 0
            || !(1..=MAX_TTL_SECS).contains(&record.ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        let expires_at = record
            .issued_at
            .checked_add(record.ttl_secs)
            .filter(|end| *end <= MAX_UNIX_SECS)
            .ok_or(Denial::InvalidClock)?;
        Ok(Self {
            tenant_id: binding.tenant_id,
            transaction,
            actor_id: record.actor_id,
            generation: record.generation,
            challenge,
            issued_at: record.issued_at,
            expires_at,
            last_now: 0,
            closed: None,
        })
    }

    /// Observe every trusted terminal event, even without a user or valid clock.
    /// The first matching terminal reason survives every later observation.
    pub fn observe(&mut self, evidence: Evidence<'_>) -> Result<(), Denial> {
        if evidence.binding.tenant_id != self.tenant_id
            || evidence.binding.fingerprint()? != self.transaction
        {
            return Err(Denial::Binding);
        }
        if let Some(reason) = self.closed {
            return Err(reason);
        }
        let reason = match evidence.status {
            Status::Pending => return Ok(()),
            Status::Consumed => Denial::Consumed,
            Status::Revoked => Denial::Revoked,
        };
        self.closed = Some(reason);
        Err(reason)
    }

    fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<(i64, u64), Denial> {
        if user.domain_id() != Some(tenant_id)
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Forbidden);
        }
        Ok((user.user().get(), user.generation().0))
    }

    /// Consume exactly once. The trusted verifier must verify the PKCS#10
    /// self-signature with the embedded key on the supplied, unchanged DER.
    /// A failed proof or policy check never spends a pending challenge.
    pub fn admit(
        &mut self,
        evidence: Evidence<'_>,
        user: &UserPrincipal,
        policy: Policy<'_>,
        now: i64,
        der: &[u8],
        verify_signature: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(), Denial> {
        self.consume(
            evidence,
            |tenant| Self::require_direct_user(user, tenant),
            policy,
            now,
            der,
            verify_signature,
        )
    }

    fn consume(
        &mut self,
        evidence: Evidence<'_>,
        direct_user: impl FnOnce(i64) -> Result<(i64, u64), Denial>,
        policy: Policy<'_>,
        now: i64,
        der: &[u8],
        verify_signature: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(), Denial> {
        self.observe(evidence)?;
        if direct_user(self.tenant_id)? != (self.actor_id, self.generation) {
            return Err(Denial::Forbidden);
        }
        if policy.tenant_id != self.tenant_id {
            return Err(Denial::Binding);
        }
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) || now < self.issued_at {
            return Err(Denial::InvalidClock);
        }
        self.last_now = now;
        if now >= self.expires_at {
            return Err(Denial::Expired);
        }
        if !(1..=MAX_DER_BYTES).contains(&der.len()) {
            return Err(Denial::InvalidCsr);
        }
        policy.validate()?;
        check_csr(der, policy, &self.challenge)?;
        if !verify_signature(der) {
            return Err(Denial::Signature);
        }
        self.closed = Some(Denial::Consumed);
        Ok(())
    }
}

impl Policy<'_> {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_SANS).contains(&self.allowed_sans.len()) {
            return Err(Denial::InvalidPolicy);
        }
        for (i, &name) in self.allowed_sans.iter().enumerate() {
            if name.len() > 254
                || self
                    .allowed_sans
                    .iter()
                    .take(i)
                    .any(|s| s.eq_ignore_ascii_case(name))
            {
                return Err(Denial::InvalidPolicy);
            }
            let domain = if let Some((local, host)) = name.split_once('@') {
                if local.len() > 64
                    || !local.split('.').all(|atom| {
                        !atom.is_empty()
                            && atom.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+')
                            })
                    })
                {
                    return Err(Denial::InvalidPolicy);
                }
                host
            } else {
                name
            };
            // The sibling checks ASCII labels, excludes IPs and wildcards,
            // then runs the url::Host::parse special-host parser via authz.
            canonical_domain(ChallengeKind::Http01, domain).map_err(|_| Denial::InvalidPolicy)?;
        }
        Ok(())
    }
}

fn context(number: u32, constructed: bool) -> Tag {
    Tag::ContextSpecific {
        constructed,
        number: TagNumber(number),
    }
}

fn field<'a>(r: &mut SliceReader<'a>, tag: Tag) -> Result<&'a [u8], Denial> {
    let value = AnyRef::decode(r)?;
    if value.tag() != tag {
        return Err(Denial::InvalidCsr);
    }
    Ok(value.value())
}

fn aligned_bits<'a>(r: &mut SliceReader<'a>) -> Result<&'a [u8], Denial> {
    BitStringRef::decode(r)?
        .as_bytes()
        .filter(|bytes| !bytes.is_empty())
        .ok_or(Denial::InvalidCsr)
}

enum Key {
    Rsa(usize),
    P256,
    P384,
}

fn public_key(r: &mut SliceReader<'_>) -> Result<Key, Denial> {
    let algorithm = AnyRef::decode(r)?;
    let key = aligned_bits(r)?;
    algorithm.sequence(|a| {
        let id = field(a, Tag::ObjectIdentifier)?;
        if id == oid!(raw 1.2.840.113549.1.1.1) && AnyRef::decode(a)?.is_null() {
            return AnyRef::from_der(key)?.sequence(|rsa| {
                let n = UintRef::decode(rsa)?.as_bytes();
                let e = u64::decode(rsa)?;
                // UintRef removes the sign octet. A 256-octet magnitude can
                // still be only 2041 bits. Bound verifier work at 8192 bits.
                if !(256..=1024).contains(&n.len())
                    || (n.len() == 256 && n.first().is_none_or(|b| b & 0x80 == 0))
                    || n.last().is_none_or(|b| b & 1 == 0)
                    || !(65_537..=u64::from(u32::MAX)).contains(&e)
                    || e & 1 == 0
                {
                    return Err(Denial::Key);
                }
                Ok(Key::Rsa(n.len()))
            });
        }
        if id != oid!(raw 1.2.840.10045.2.1) || key.first() != Some(&4) {
            return Err(Denial::Key);
        }
        let curve = field(a, Tag::ObjectIdentifier)?;
        if curve == oid!(raw 1.2.840.10045.3.1.7) && p256::PublicKey::from_sec1_bytes(key).is_ok() {
            Ok(Key::P256)
        } else if curve == oid!(raw 1.3.132.0.34) && p384::PublicKey::from_sec1_bytes(key).is_ok() {
            Ok(Key::P384)
        } else {
            Err(Denial::Key)
        }
    })
}

fn signature(r: &mut SliceReader<'_>, key: &Key) -> Result<(), Denial> {
    let algorithm = AnyRef::decode(r)?;
    let bytes = aligned_bits(r)?;
    algorithm.sequence(|a| {
        let id = field(a, Tag::ObjectIdentifier)?;
        // Only fixed-hash PKCS#1 v1.5 and ECDSA. In particular, never infer
        // a SHA-2 hash from the parameterized RSASSA-PSS OID.
        let valid = match key {
            Key::Rsa(size) => {
                (id == oid!(raw 1.2.840.113549.1.1.11)
                    || id == oid!(raw 1.2.840.113549.1.1.12)
                    || id == oid!(raw 1.2.840.113549.1.1.13))
                    && (a.is_finished() || AnyRef::decode(a)?.is_null())
                    && bytes.len() == *size
                    && bytes.iter().any(|&b| b != 0)
            }
            Key::P256 | Key::P384 => {
                (id == oid!(raw 1.2.840.10045.4.3.2)
                    || id == oid!(raw 1.2.840.10045.4.3.3)
                    || id == oid!(raw 1.2.840.10045.4.3.4))
                    && match key {
                        Key::P256 => p256::ecdsa::Signature::from_der(bytes).is_ok(),
                        _ => p384::ecdsa::Signature::from_der(bytes).is_ok(),
                    }
            }
        };
        valid.then_some(()).ok_or(Denial::Signature)
    })
}

fn directory_string(value: AnyRef<'_>, max: usize) -> Result<&[u8], Denial> {
    let bytes = value.value();
    if !(1..=max).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(Denial::InvalidCsr);
    }
    match value.tag() {
        Tag::Utf8String => Ok(bytes),
        Tag::PrintableString if PrintableStringRef::new(bytes).is_ok() => Ok(bytes),
        _ => Err(Denial::InvalidCsr),
    }
}

fn subject<'a>(r: &mut SliceReader<'a>) -> Result<Option<&'a [u8]>, Denial> {
    if r.is_finished() {
        return Ok(None);
    }
    AnyRef::from_der(field(r, Tag::Set)?)?.sequence(|attr| {
        if field(attr, Tag::ObjectIdentifier)? != oid!(raw 2.5.4.3) {
            return Err(Denial::Name);
        }
        directory_string(AnyRef::decode(attr)?, 64).map(Some)
    })
}

fn names(r: &mut SliceReader<'_>, policy: Policy<'_>, cn: Option<&[u8]>) -> Result<(), Denial> {
    let mut seen = [false; MAX_SANS];
    let mut matched_cn = cn.is_none();
    if r.is_finished() {
        return Err(Denial::Name);
    }
    while !r.is_finished() {
        let name = AnyRef::decode(r)?;
        let bytes = name.value();
        // Exact membership in the prevalidated ASCII allowlist also checks
        // syntax. Require the matching GeneralName type, even for equal text.
        let index = policy
            .allowed_sans
            .iter()
            .position(|s| s.as_bytes().eq_ignore_ascii_case(bytes))
            .ok_or(Denial::Name)?;
        let slot = seen.get_mut(index).ok_or(Denial::Name)?;
        let kind = if bytes.contains(&b'@') { 1 } else { 2 };
        if *slot || name.tag() != context(kind, false) {
            return Err(Denial::Name);
        }
        *slot = true;
        matched_cn |= cn.is_some_and(|value| value.eq_ignore_ascii_case(bytes));
    }
    matched_cn.then_some(()).ok_or(Denial::Name)
}

fn extensions(value: AnyRef<'_>, policy: Policy<'_>, cn: Option<&[u8]>) -> Result<(), Denial> {
    value.sequence(|exts| {
        let mut san = false;
        let mut basic = false;
        let mut usage = false;
        while !exts.is_finished() {
            exts.sequence(|r| {
                let id = field(r, Tag::ObjectIdentifier)?;
                if Option::<bool>::decode(r)? == Some(false) {
                    return Err(Denial::Extension); // DER omits DEFAULT FALSE
                }
                let inner = field(r, Tag::OctetString)?;
                if id == oid!(raw 2.5.29.17) && !san {
                    AnyRef::from_der(inner)?.sequence(|r| names(r, policy, cn))?;
                    san = true;
                } else if id == oid!(raw 2.5.29.19) && !basic && inner == b"\x30\x00" {
                    // Empty BasicConstraints only. Neither cA nor pathLenConstraint.
                    basic = true;
                } else if id == oid!(raw 2.5.29.15) && !usage && inner == b"\x03\x02\x07\x80" {
                    usage = true; // digitalSignature only
                } else {
                    return Err(Denial::Extension);
                }
                Ok(())
            })?;
        }
        san.then_some(()).ok_or(Denial::Name)
    })
}

fn attributes(
    raw: &[u8],
    policy: Policy<'_>,
    cn: Option<&[u8]>,
    expected: &Hash,
) -> Result<(), Denial> {
    // IMPLICIT SET OF Attribute, exactly two unique, single-valued attributes.
    let mut attrs = SliceReader::new(raw)?;
    let first = attrs.tlv_bytes()?;
    let second = attrs.tlv_bytes()?;
    attrs.finish()?;
    if first >= second {
        return Err(Denial::InvalidCsr);
    }
    let mut supplied = None;
    let mut requested = None;
    for attr in [first, second] {
        AnyRef::from_der(attr)?.sequence(|r| {
            let id = field(r, Tag::ObjectIdentifier)?;
            let value = AnyRef::from_der(field(r, Tag::Set)?)?;
            if id == oid!(raw 1.2.840.113549.1.9.7) && supplied.is_none() {
                let password = directory_string(value, 255)?;
                supplied = Some(Hash::new(Sha256::digest(password)));
            } else if id == oid!(raw 1.2.840.113549.1.9.14) && requested.is_none() {
                requested = Some(value);
            } else {
                return Err(Denial::InvalidCsr);
            }
            Ok(())
        })?;
    }
    let supplied = supplied.ok_or(Denial::Challenge)?;
    if (supplied == Hash::new([0; 32].into())) | (supplied != *expected) {
        return Err(Denial::Challenge);
    }
    extensions(requested.ok_or(Denial::Extension)?, policy, cn)
}

fn check_csr(der: &[u8], policy: Policy<'_>, expected: &Hash) -> Result<(), Denial> {
    AnyRef::from_der(der)?.sequence(|outer| {
        let key = outer.sequence(|info| {
            if u8::decode(info)? != 0 {
                return Err(Denial::InvalidCsr);
            }
            let cn = info.sequence(subject)?;
            let key = info.sequence(public_key)?;
            attributes(field(info, context(0, true))?, policy, cn, expected)?;
            Ok(key)
        })?;
        signature(outer, &key)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::{asn1::ObjectIdentifier, Encode};
    use p256::{
        ecdsa::{
            signature::{Signer, Verifier},
            SigningKey,
        },
        elliptic_curve::Generate,
        pkcs8::{DecodePublicKey, EncodePublicKey},
    };
    use x509_parser::{certification_request::X509CertificationRequest, prelude::FromDer};

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        transaction_id: "Txn-123",
    };
    const PENDING: Evidence<'static> = Evidence {
        binding: BINDING,
        status: Status::Pending,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        allowed_sans: &["mail.example.org", "test+csr@example.org"],
    };
    const CHALLENGE: &[u8] = b"synthetic-test-challenge";
    const DNS: &[u8] = b"Mail.Example.org";
    const EMAIL: &[u8] = b"Test+CSR@EXAMPLE.ORG";

    fn record() -> Enrollment {
        Enrollment {
            actor_id: 9,
            generation: 2,
            challenge_sha256: Sha256::digest(CHALLENGE).into(),
            issued_at: 10,
            ttl_secs: 60,
        }
    }

    fn guard() -> Guard {
        Guard::new(BINDING, record()).unwrap()
    }

    fn direct_user(tenant: i64) -> Result<(i64, u64), Denial> {
        (tenant == BINDING.tenant_id)
            .then_some((9, 2))
            .ok_or(Denial::Forbidden)
    }

    fn tagged(tag: Tag, data: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, data).unwrap().to_der().unwrap()
    }

    fn seq(values: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &values.concat())
    }

    fn id(value: &str) -> Vec<u8> {
        ObjectIdentifier::new(value).unwrap().to_der().unwrap()
    }

    fn bits(data: &[u8]) -> Vec<u8> {
        BitStringRef::from_bytes(data).unwrap().to_der().unwrap()
    }

    fn ext(oid: &str, inner: &[u8]) -> Vec<u8> {
        seq(&[&id(oid), &tagged(Tag::OctetString, inner)])
    }

    fn san(names: &[(u32, &[u8])]) -> Vec<u8> {
        let data: Vec<_> = names
            .iter()
            .flat_map(|(n, s)| tagged(context(*n, false), s))
            .collect();
        ext("2.5.29.17", &tagged(Tag::Sequence, &data))
    }

    fn attrs(password: &[u8], extensions: &[u8]) -> Vec<u8> {
        let mut values = [
            seq(&[
                &id("1.2.840.113549.1.9.7"),
                &tagged(Tag::Set, &tagged(Tag::Utf8String, password)),
            ]),
            seq(&[
                &id("1.2.840.113549.1.9.14"),
                &tagged(Tag::Set, &seq(&[extensions])),
            ]),
        ];
        values.sort();
        values.concat()
    }

    fn info(spki: &[u8], attributes: &[u8]) -> Vec<u8> {
        let cn = seq(&[&id("2.5.4.3"), &tagged(Tag::Utf8String, DNS)]);
        seq(&[
            &[2, 1, 0],
            &seq(&[&tagged(Tag::Set, &cn)]),
            spki,
            &tagged(context(0, true), attributes),
        ])
    }

    fn signed_request() -> Vec<u8> {
        let key = SigningKey::try_generate().unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap();
        let data = info(
            spki.as_bytes(),
            &attrs(CHALLENGE, &san(&[(2, DNS), (1, EMAIL)])),
        );
        let sig: p256::ecdsa::DerSignature = key.sign(&data);
        seq(&[
            &data,
            &seq(&[&id("1.2.840.10045.4.3.2")]),
            &bits(sig.as_ref()),
        ])
    }

    fn verify(der: &[u8]) -> bool {
        let (rest, csr) = X509CertificationRequest::from_der(der).unwrap();
        let info = csr.certification_request_info;
        let key = p256::ecdsa::VerifyingKey::from_public_key_der(info.subject_pki.raw).unwrap();
        let sig = p256::ecdsa::Signature::from_der(&csr.signature_value.data).unwrap();
        rest.is_empty() && key.verify(info.raw, &sig).is_ok()
    }

    #[test]
    fn signed_request_spends_once_and_bad_proofs_do_not_spend() {
        let der = signed_request();
        let mut guard = guard();
        for principal in [(8, 2), (9, 0), (9, 3)] {
            assert_eq!(
                guard.consume(PENDING, |_| Ok(principal), POLICY, 70, &der, verify),
                Err(Denial::Forbidden)
            );
        }
        let mut other = Guard::new(
            BINDING,
            Enrollment {
                challenge_sha256: Sha256::digest(b"different-test-challenge").into(),
                ..record()
            },
        )
        .unwrap();
        assert_eq!(
            other.consume(PENDING, direct_user, POLICY, 10, &der, verify),
            Err(Denial::Challenge)
        );
        assert_eq!(other.observe(PENDING), Ok(()));
        assert_eq!(
            guard.consume(PENDING, direct_user, POLICY, 10, &der, |_| false),
            Err(Denial::Signature)
        );
        assert_eq!(
            guard.consume(PENDING, direct_user, POLICY, 11, &der, verify),
            Ok(())
        );
        assert_eq!(
            guard.consume(PENDING, |_| Err(Denial::Forbidden), POLICY, -1, &[], verify),
            Err(Denial::Consumed)
        );
        assert_eq!(
            guard.observe(Evidence {
                status: Status::Revoked,
                ..PENDING
            }),
            Err(Denial::Consumed)
        );
        assert_eq!(format!("{guard:?}"), "Guard([redacted])");
        assert_eq!(Denial::Challenge.to_string(), "SCEP enrollment denied");
    }

    #[test]
    fn binding_precedes_latch_and_first_terminal_event_wins_even_on_invalid_inputs() {
        for (status, reason) in [
            (Status::Consumed, Denial::Consumed),
            (Status::Revoked, Denial::Revoked),
        ] {
            let foreign = [
                Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                Binding {
                    transaction_id: "txn-123",
                    ..BINDING
                },
            ];
            let mut guard = guard();
            for binding in foreign {
                assert_eq!(
                    guard.observe(Evidence { binding, status }),
                    Err(Denial::Binding)
                );
            }
            assert_eq!(guard.observe(PENDING), Ok(()));
            let invalid = Policy {
                tenant_id: 8,
                allowed_sans: &[],
            };
            assert_eq!(
                guard.consume(
                    Evidence { status, ..PENDING },
                    |_| unreachable!(),
                    invalid,
                    i64::MAX,
                    &[],
                    verify
                ),
                Err(reason)
            );
            for next in [Status::Pending, Status::Consumed, Status::Revoked] {
                assert_eq!(
                    guard.observe(Evidence {
                        status: next,
                        ..PENDING
                    }),
                    Err(reason)
                );
            }
            for binding in foreign {
                assert_eq!(
                    guard.observe(Evidence { binding, status }),
                    Err(Denial::Binding)
                );
            }
            assert_eq!(
                guard.consume(PENDING, direct_user, POLICY, 12, &signed_request(), verify),
                Err(reason)
            );
        }
    }

    #[test]
    fn bounded_registration_and_monotonic_clock() {
        for record in [
            Enrollment {
                actor_id: 0,
                ..record()
            },
            Enrollment {
                generation: 0,
                ..record()
            },
            Enrollment {
                issued_at: -1,
                ..record()
            },
            Enrollment {
                issued_at: i64::MAX,
                ..record()
            },
            Enrollment {
                ttl_secs: 0,
                ..record()
            },
            Enrollment {
                ttl_secs: MAX_TTL_SECS + 1,
                ..record()
            },
            Enrollment {
                challenge_sha256: [0; 32],
                ..record()
            },
        ] {
            assert!(Guard::new(BINDING, record).is_err());
        }
        for transaction_id in ["", "id\n", "id\u{115f}", &"a".repeat(129)] {
            assert!(Guard::new(
                Binding {
                    transaction_id,
                    ..BINDING
                },
                record()
            )
            .is_err());
        }
        let mut guard = guard();
        let der = signed_request();
        assert_eq!(
            guard.consume(
                PENDING,
                |_| Err(Denial::Forbidden),
                POLICY,
                80,
                &der,
                verify
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.consume(
                PENDING,
                direct_user,
                Policy {
                    tenant_id: 8,
                    ..POLICY
                },
                80,
                &der,
                verify
            ),
            Err(Denial::Binding)
        );
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.consume(PENDING, direct_user, POLICY, now, &der, verify),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.consume(
                PENDING,
                direct_user,
                POLICY,
                10,
                &vec![0; MAX_DER_BYTES + 1],
                verify
            ),
            Err(Denial::InvalidCsr)
        );
        assert_eq!(
            guard.consume(PENDING, direct_user, POLICY, 70, &der, verify),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.consume(PENDING, direct_user, POLICY, 69, &der, verify),
            Err(Denial::InvalidClock)
        );
    }

    fn rsa_request(modulus: &[u8], exponent: u32, oid: &str) -> Vec<u8> {
        let n = UintRef::new(modulus).unwrap().to_der().unwrap();
        let key = seq(&[&n, &exponent.to_der().unwrap()]);
        let spki = seq(&[&seq(&[&id("1.2.840.113549.1.1.1"), &[5, 0]]), &bits(&key)]);
        let data = info(&spki, &attrs(CHALLENGE, &san(&[(2, DNS)])));
        // Synthetic signature bytes exercise the structural policy only.
        seq(&[
            &data,
            &seq(&[&id(oid), &[5, 0]]),
            &bits(&vec![1; modulus.len()]),
        ])
    }

    #[test]
    fn rsa_floor_uses_significant_bits_and_signature_allowlist_is_closed() {
        let check =
            |n: &[u8], e, oid| check_csr(&rsa_request(n, e, oid), POLICY, &guard().challenge);
        const SHA256: &str = "1.2.840.113549.1.1.11";
        for oid in [SHA256, "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13"] {
            assert_eq!(check(&[0x81; 256], 65537, oid), Ok(()));
            assert_eq!(check(&[0x81; 384], 65537, oid), Ok(()));
        }
        for n in [&[0xff; 255][..], &[0x7f; 256], &[0xfe; 256], &[0xff; 1025]] {
            assert_eq!(check(n, 65537, SHA256), Err(Denial::Key));
        }
        for e in [0, 1, 4] {
            assert_eq!(check(&[0xff; 256], e, SHA256), Err(Denial::Key));
        }
        for oid in [
            "1.2.840.113549.1.1.4",
            "1.2.840.113549.1.1.5",
            "1.2.840.113549.1.1.10",
            "1.2.840.10045.4.3.2",
            "1.2.3.4",
        ] {
            assert_eq!(check(&[0xff; 256], 65537, oid), Err(Denial::Signature));
        }
    }

    #[test]
    fn p384_allowed_but_unknown_curves_invalid_points_and_weak_signatures_fail() {
        let key = p384::ecdsa::SigningKey::try_generate().unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap();
        let data = info(spki.as_bytes(), &attrs(CHALLENGE, &san(&[(2, DNS)])));
        let sig: p384::ecdsa::DerSignature = key.sign(&data);
        let check = |oid| {
            let der = seq(&[&data, &seq(&[&id(oid)]), &bits(sig.as_ref())]);
            check_csr(&der, POLICY, &guard().challenge)
        };
        assert_eq!(check("1.2.840.10045.4.3.3"), Ok(()));
        for oid in [
            "1.2.840.10045.4.1",
            "1.2.840.10045.4.3.1",
            "1.2.840.113549.1.1.11",
        ] {
            assert_eq!(check(oid), Err(Denial::Signature));
        }
        for curve in ["1.3.132.0.35", "1.2.840.10045.3.1.7", "1.3.132.0.34"] {
            let spki = seq(&[
                &seq(&[&id("1.2.840.10045.2.1"), &id(curve)]),
                &bits(&[4; 65]),
            ]);
            assert!(matches!(
                AnyRef::from_der(&spki).unwrap().sequence(public_key),
                Err(Denial::Key)
            ));
        }
    }

    #[test]
    fn exact_typed_san_scope_and_leaf_only_extensions() {
        let valid = san(&[(2, DNS), (1, EMAIL)]);
        let check = |exts: &[u8], cn: Option<&[u8]>| {
            attributes(&attrs(CHALLENGE, exts), POLICY, cn, &guard().challenge)
        };
        assert_eq!(check(&valid, Some(b"mail.example.org")), Ok(()));
        assert_eq!(check(&san(&[(1, EMAIL)]), None), Ok(()));
        assert_eq!(
            check(&valid, Some(b"elsewhere.example.org")),
            Err(Denial::Name)
        );
        assert_eq!(
            check(
                &[
                    valid.clone(),
                    ext("2.5.29.19", &[0x30, 0]),
                    ext("2.5.29.15", &[3, 2, 7, 0x80])
                ]
                .concat(),
                None
            ),
            Ok(())
        );
        for bad in [
            san(&[]),
            san(&[(2, DNS), (2, b"other.example.org")]),
            san(&[(2, DNS), (2, b"mail.example.org")]),
            san(&[(2, b"*.example.org")]),
            san(&[(2, b"sub.mail.example.org")]),
            san(&[(2, b"mail.example.org.evil")]),
            san(&[(1, b"other@example.org")]),
            san(&[(1, DNS)]),
            san(&[(2, EMAIL)]),
            san(&[(7, DNS)]),
            san(&[(6, DNS)]),
        ] {
            assert_eq!(check(&bad, None), Err(Denial::Name));
        }
        for bad in [
            valid.clone(),
            ext("2.5.29.19", &[0x30, 3, 1, 1, 0xff]),
            ext("2.5.29.19", &[0x30, 3, 2, 1, 0]),
            ext("2.5.29.15", &[3, 2, 2, 4]),
            ext("1.2.3.4", &[]),
        ] {
            assert_eq!(
                check(&[valid.clone(), bad].concat(), None),
                Err(Denial::Extension)
            );
        }
    }

    #[test]
    fn reject_invalid_allowlists_including_unrequested_entries() {
        assert_eq!(POLICY.validate(), Ok(()));
        for name in [
            "MAIL.example.org",
            "*.example.org",
            "root@*.example.org",
            "*@example.org",
            "127.1",
            "0x8.0x8",
            "8.8.8.8",
            "[::1]",
            "xn--a.example",
            "a@b@c.example",
            ".a@example.org",
            "a..b@example.org",
            "user@host.example:443",
            "a%2eexample.org",
            "a.example.org.",
            "a\u{115f}.example",
            "a\u{1160}.example",
            "\u{3164}@example.org",
            "a\u{ffa0}.example",
            "a\u{fe00}.example",
            "a\u{e0100}.example",
            "a\u{202e}.example",
            "a\n.example",
        ] {
            assert_eq!(
                Policy {
                    tenant_id: 7,
                    allowed_sans: &["mail.example.org", name]
                }
                .validate(),
                Err(Denial::InvalidPolicy)
            );
        }
        for allowed_sans in [&[][..], &["a.example"; MAX_SANS + 1]] {
            assert_eq!(
                Policy {
                    tenant_id: 7,
                    allowed_sans
                }
                .validate(),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn challenge_is_single_valued_nonempty_exact_and_no_trailing_der_is_ignored() {
        let names = san(&[(2, DNS)]);
        let check = |raw: &[u8]| attributes(raw, POLICY, None, &guard().challenge);
        for bad in [
            b"".as_slice(),
            b"synthetic-test-challengE",
            b"synthetic-test-challenge ",
            b"\0",
            &[b'x'; 256],
        ] {
            assert!(check(&attrs(bad, &names)).is_err());
        }
        let raw = attrs(CHALLENGE, &names);
        let mut r = SliceReader::new(&raw).unwrap();
        let a = r.tlv_bytes().unwrap();
        let b = r.tlv_bytes().unwrap();
        for bad in [
            a.to_vec(),
            b.to_vec(),
            [b, a].concat(),
            [a, a].concat(),
            [a, b, b].concat(),
        ] {
            assert!(check(&bad).is_err());
        }
        let password = tagged(Tag::Utf8String, CHALLENGE);
        let multiple = seq(&[
            &id("1.2.840.113549.1.9.7"),
            &tagged(Tag::Set, &[password.clone(), password].concat()),
        ]);
        let request = seq(&[
            &id("1.2.840.113549.1.9.14"),
            &tagged(Tag::Set, &seq(&[&names])),
        ]);
        let mut values = [multiple, request];
        values.sort();
        assert!(check(&values.concat()).is_err());
        let mut der = signed_request();
        let mut guard = guard();
        for end in 0..der.len() {
            assert!(guard
                .consume(PENDING, direct_user, POLICY, 10, &der[..end], verify)
                .is_err());
        }
        der.push(0);
        assert!(guard
            .consume(PENDING, direct_user, POLICY, 10, &der, verify)
            .is_err());
        assert_eq!(guard.observe(PENDING), Ok(()));
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x5e71_0713_0000_0011),
            ..Default::default()
        })]
        #[test]
        fn arbitrary_der_without_verified_proof_never_spends(raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1024)) {
            let mut guard = guard();
            let result = guard.consume(PENDING, direct_user, POLICY, 10, &raw, |_| false);
            proptest::prop_assert!(result.is_err());
            proptest::prop_assert_eq!(guard.observe(PENDING), Ok(()));
        }
    }
}
