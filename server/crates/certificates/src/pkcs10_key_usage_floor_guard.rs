//! RFC 2986 leaf enrollment. Provision the SPKI pin independently of the CSR.
//! Serialize admissions and authenticated status updates per binding. Restore
//! durable terminal events with `observe` before serving requests after restart.
//! Cap the body before buffering and issue only from the approved leaf template.
//!
//! Require one extensionRequest containing BasicConstraints (CA false), KeyUsage
//! (digitalSignature, optionally keyEncipherment for RSA) and authorized SANs.
//! Only TLS server/client EKUs are supported. A single optional PKCS#9
//! unstructuredName is ignored and must never be copied into the certificate.
//! Supported signatures are RSA PKCS#1 v1.5 (2048–8192 bits, SHA-256/384/512),
//! P-256 with SHA-256 and P-384 with SHA-384.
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

pub const MAX_CSR_BYTES: usize = 64 * 1024;
pub const MAX_ATTRIBUTES: usize = 2;
pub const MAX_SANS: usize = 64;
const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;
type Result<T> = std::result::Result<T, Denial>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    Compromised,
    Unknown,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    Capacity,
    CsrSize,
    InvalidCsr,
    Key,
    Signature,
    AttributeCount,
    ExtensionRequest,
    Extension,
    BasicConstraints,
    KeyUsage,
    SanCount,
    Name,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PKCS#10 enrollment denied")
    }
}

impl std::error::Error for Denial {}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::InvalidCsr
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    account_id: i64,
    generation: Generation,
    csr_spki_sha256: Pin,
}

impl Binding {
    /// Pin the direct user's authorization generation and the SHA-256 of the
    /// complete DER SubjectPublicKeyInfo, including its algorithm parameters.
    pub fn new(
        tenant_id: i64,
        account_id: i64,
        generation: Generation,
        csr_spki_sha256: [u8; 32],
    ) -> Result<Self> {
        let csr_spki_sha256 = Pin::new(csr_spki_sha256.into());
        if tenant_id <= 0
            || account_id <= 0
            || generation == Generation(0)
            || csr_spki_sha256 == Pin::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            account_id,
            generation,
            csr_spki_sha256,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.account_id == other.account_id)
            & (self.generation == other.generation)
            & (self.csr_spki_sha256 == other.csr_spki_sha256)
    }
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Unknown,
    Revoked,
    Compromised,
}

/// Trusted account policy. Limits are inclusive. Grants are exact ASCII DNS
/// names or mailboxes, case-insensitive in both local part and domain.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_csr_bytes: usize,
    pub max_attributes: usize,
    pub max_sans: usize,
    pub allowed_sans: &'a [&'a str],
}

/// Supply authenticated status and account-specific policy independently of the
/// request. The clock counts nondecreasing Unix seconds through year 9999.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy<'a>,
    pub now: i64,
}

pub struct Guard {
    expected: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Guard([redacted])")
    }
}

impl Guard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            last_now: 0,
        }
    }

    /// Apply authenticated evidence even when no principal or clock is available.
    /// The first matching terminal reason survives every subsequent observation.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<()> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Active => return Ok(()),
            Status::Unknown => return Err(Denial::Unknown),
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// The trusted verifier must verify the self-signature with the embedded
    /// public key over the original CertificationRequestInfo in this exact DER.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        csr_der: &[u8],
        verify_signature: impl FnOnce(&[u8]) -> bool,
    ) -> Result<()> {
        self.evaluate(
            live,
            csr_der,
            || Actor {
                domain: user.domain_id(),
                account: user.user().get(),
                generation: Generation(user.generation().0),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
            },
            verify_signature,
        )
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        csr: &[u8],
        actor: impl FnOnce() -> Actor,
        verify_signature: impl FnOnce(&[u8]) -> bool,
    ) -> Result<()> {
        self.observe(live.binding, live.status)?;
        actor().require_direct_user(&self.expected)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&live.now) {
            return Err(Denial::InvalidClock);
        }
        live.policy.validate(self.expected.tenant_id, csr.len())?;
        check_csr(csr, &self.expected.csr_spki_sha256, live.policy)?;
        if !verify_signature(csr) {
            return Err(Denial::Signature);
        }
        self.last_now = live.now;
        Ok(())
    }
}

struct Actor {
    domain: Option<i64>,
    account: i64,
    generation: Generation,
    direct: bool,
}

impl Actor {
    fn require_direct_user(self, expected: &Binding) -> Result<()> {
        if !self.direct
            || self.domain != Some(expected.tenant_id)
            || self.account != expected.account_id
            || self.generation != expected.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Policy<'_> {
    fn validate(self, tenant: i64, bytes: usize) -> Result<()> {
        if self.tenant_id != tenant
            || !(1..=MAX_CSR_BYTES).contains(&self.max_csr_bytes)
            || !(1..=MAX_ATTRIBUTES).contains(&self.max_attributes)
            || !(1..=MAX_SANS).contains(&self.max_sans)
            || !(1..=MAX_SANS).contains(&self.allowed_sans.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=self.max_csr_bytes).contains(&bytes) {
            return Err(Denial::CsrSize);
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
                    || !local.split('.').all(|part| {
                        !part.is_empty()
                            && part.bytes().all(|b| {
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
            // Includes special-host parsing and rejects numeric IPv4 aliases.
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

fn field<'a>(r: &mut SliceReader<'a>, tag: Tag) -> Result<&'a [u8]> {
    let value = AnyRef::decode(r)?;
    if value.tag() != tag {
        return Err(Denial::InvalidCsr);
    }
    Ok(value.value())
}

fn bits<'a>(r: &mut SliceReader<'a>) -> Result<&'a [u8]> {
    BitStringRef::decode(r)?
        .as_bytes()
        .filter(|b| !b.is_empty())
        .ok_or(Denial::InvalidCsr)
}

#[derive(Clone, Copy)]
enum Key {
    Rsa(usize),
    P256,
    P384,
}

fn public_key(r: &mut SliceReader<'_>) -> Result<Key> {
    let algorithm = AnyRef::decode(r)?;
    let key = bits(r)?;
    algorithm.sequence(|a| {
        let id = field(a, Tag::ObjectIdentifier)?;
        if id == oid!(raw 1.2.840.113549.1.1.1) {
            <()>::decode(a)?;
            return AnyRef::from_der(key)?.sequence(|rsa| {
                let n = UintRef::decode(rsa)?.as_bytes();
                let e = u32::decode(rsa)?;
                // UintRef strips the DER sign octet. A 256-byte magnitude
                // needs its high bit set to reach 2048 significant bits.
                if !(256..=1024).contains(&n.len())
                    || (n.len() == 256 && n.first().is_none_or(|b| b & 0x80 == 0))
                    || n.last().is_none_or(|b| b & 1 == 0)
                    || e < 65_537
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

fn signature(r: &mut SliceReader<'_>, key: Key) -> Result<()> {
    let algorithm = AnyRef::decode(r)?;
    let sig = bits(r)?;
    // Only fixed SHA-2 algorithms. In particular a PSS OID alone does not
    // exclude SHA-1 defaults in its parameters.
    algorithm.sequence(|a| {
        let id = field(a, Tag::ObjectIdentifier)?;
        let valid = match key {
            Key::Rsa(size) => {
                if !a.is_finished() {
                    <()>::decode(a)?;
                }
                sig.len() == size
                    && sig.iter().any(|&b| b != 0)
                    && (id == oid!(raw 1.2.840.113549.1.1.11)
                        || id == oid!(raw 1.2.840.113549.1.1.12)
                        || id == oid!(raw 1.2.840.113549.1.1.13))
            }
            Key::P256 => {
                id == oid!(raw 1.2.840.10045.4.3.2) && p256::ecdsa::Signature::from_der(sig).is_ok()
            }
            Key::P384 => {
                id == oid!(raw 1.2.840.10045.4.3.3) && p384::ecdsa::Signature::from_der(sig).is_ok()
            }
        };
        valid.then_some(()).ok_or(Denial::Signature)
    })
}

fn subject<'a>(r: &mut SliceReader<'a>) -> Result<Option<&'a [u8]>> {
    if r.is_finished() {
        return Ok(None);
    }
    AnyRef::from_der(field(r, Tag::Set)?)?.sequence(|attr| {
        let id = field(attr, Tag::ObjectIdentifier)?;
        let value = AnyRef::decode(attr)?;
        let bytes = value.value();
        if !(1..=64).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_graphic) {
            return Err(Denial::Name);
        }
        // self_signed uses a decimal serialNumber for a SAN-only request.
        if id == oid!(raw 2.5.4.5)
            && value.tag() == Tag::PrintableString
            && bytes.iter().all(u8::is_ascii_digit)
        {
            return Ok(None);
        }
        if id != oid!(raw 2.5.4.3) {
            return Err(Denial::Name);
        }
        match value.tag() {
            Tag::Utf8String => Ok(Some(bytes)),
            Tag::PrintableString if PrintableStringRef::new(bytes).is_ok() => Ok(Some(bytes)),
            _ => Err(Denial::Name),
        }
    })
}

fn names(r: &mut SliceReader<'_>, policy: Policy<'_>, cn: Option<&[u8]>) -> Result<()> {
    let mut seen = Vec::new();
    seen.try_reserve(policy.max_sans)
        .map_err(|_| Denial::Capacity)?;
    let mut matched = cn.is_none();
    while !r.is_finished() {
        if seen.len() == policy.max_sans {
            return Err(Denial::SanCount);
        }
        let name = AnyRef::decode(r)?;
        let bytes = name.value();
        let index = policy
            .allowed_sans
            .iter()
            .position(|s| s.as_bytes().eq_ignore_ascii_case(bytes))
            .ok_or(Denial::Name)?;
        let kind = if bytes.contains(&b'@') { 1 } else { 2 };
        if name.tag() != context(kind, false) || seen.contains(&index) {
            return Err(Denial::Name);
        }
        seen.push(index);
        matched |= cn.is_some_and(|v| v.eq_ignore_ascii_case(bytes));
    }
    if seen.is_empty() {
        return Err(Denial::SanCount);
    }
    matched.then_some(()).ok_or(Denial::Name)
}

fn tls_eku(r: &mut SliceReader<'_>) -> Result<()> {
    let mut server = false;
    let mut client = false;
    while !r.is_finished() {
        let id = field(r, Tag::ObjectIdentifier)?;
        if id == oid!(raw 1.3.6.1.5.5.7.3.1) && !server {
            server = true;
        } else if id == oid!(raw 1.3.6.1.5.5.7.3.2) && !client {
            client = true;
        } else {
            return Err(Denial::Extension);
        }
    }
    (server || client).then_some(()).ok_or(Denial::Extension)
}

fn extensions(request: AnyRef<'_>, key: Key, policy: Policy<'_>, cn: Option<&[u8]>) -> Result<()> {
    request.sequence(|exts| {
        let mut basic = false;
        let mut usage = false;
        let mut san = false;
        let mut eku = false;
        while !exts.is_finished() {
            exts.sequence(|ext| {
                let id = field(ext, Tag::ObjectIdentifier)?;
                if Option::<bool>::decode(ext)? == Some(false) {
                    return Err(Denial::Extension); // DER omits DEFAULT FALSE.
                }
                let value = field(ext, Tag::OctetString)?;
                if id == oid!(raw 2.5.29.19) && !basic {
                    // Empty SEQUENCE is the only canonical CA:FALSE without pathLen.
                    if value != b"\x30\x00" {
                        return Err(Denial::BasicConstraints);
                    }
                    basic = true;
                } else if id == oid!(raw 2.5.29.15) && !usage {
                    // Exact named-bit encodings exclude keyCertSign, cRLSign,
                    // unknown bits and noncanonical padding, even in combinations.
                    if value != b"\x03\x02\x07\x80"
                        && !(matches!(key, Key::Rsa(_)) && value == b"\x03\x02\x05\xa0")
                    {
                        return Err(Denial::KeyUsage);
                    }
                    usage = true;
                } else if id == oid!(raw 2.5.29.17) && !san {
                    AnyRef::from_der(value)?.sequence(|r| names(r, policy, cn))?;
                    san = true;
                } else if id == oid!(raw 2.5.29.37) && !eku {
                    AnyRef::from_der(value)?.sequence(tls_eku)?;
                    eku = true;
                } else {
                    return Err(Denial::Extension);
                }
                Ok(())
            })?;
        }
        if !basic {
            return Err(Denial::BasicConstraints);
        }
        if !usage {
            return Err(Denial::KeyUsage);
        }
        san.then_some(()).ok_or(Denial::SanCount)
    })
}

fn attributes(raw: &[u8], key: Key, policy: Policy<'_>, cn: Option<&[u8]>) -> Result<()> {
    let mut attrs = SliceReader::new(raw)?;
    let mut previous = None;
    let mut request = None;
    let mut unstructured = false;
    for _ in 0..policy.max_attributes {
        if attrs.is_finished() {
            break;
        }
        let encoded = attrs.tlv_bytes()?;
        // DER orders the IMPLICIT SET OF by complete attribute encoding.
        if previous.is_some_and(|prev| prev >= encoded) {
            return Err(Denial::ExtensionRequest);
        }
        previous = Some(encoded);
        AnyRef::from_der(encoded)?.sequence(|attr| {
            let id = field(attr, Tag::ObjectIdentifier)?;
            // from_der consumes exactly one value inside the SET.
            let value = AnyRef::from_der(field(attr, Tag::Set)?)?;
            if id == oid!(raw 1.2.840.113549.1.9.14) && request.is_none() {
                request = Some(value);
            } else if id == oid!(raw 1.2.840.113549.1.9.2)
                && !unstructured
                && value.tag() == Tag::Ia5String
                && (1..=255).contains(&value.value().len())
                && value.value().iter().all(u8::is_ascii_graphic)
            {
                unstructured = true;
            } else {
                return Err(Denial::ExtensionRequest);
            }
            Ok(())
        })?;
    }
    if !attrs.is_finished() {
        return Err(Denial::AttributeCount);
    }
    extensions(request.ok_or(Denial::ExtensionRequest)?, key, policy, cn)
}

fn check_csr(csr: &[u8], expected: &Pin, policy: Policy<'_>) -> Result<()> {
    AnyRef::from_der(csr)?.sequence(|outer| {
        let key = outer.sequence(|info| {
            if u8::decode(info)? != 0 {
                return Err(Denial::InvalidCsr);
            }
            let cn = info.sequence(subject)?;
            let spki = info.tlv_bytes()?;
            let pin = Pin::new(Sha256::digest(spki));
            if (pin == Pin::new([0; 32].into())) | (pin != *expected) {
                return Err(Denial::BindingMismatch);
            }
            let key = AnyRef::from_der(spki)?.sequence(public_key)?;
            attributes(field(info, context(0, true))?, key, policy, cn)?;
            Ok(key)
        })?;
        signature(outer, key)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_signed::{generate, CertificateParams, Curve};
    use der::{asn1::ObjectIdentifier, Encode};
    use p256::{ecdsa::signature::Verifier, pkcs8::DecodePublicKey};
    use x509_parser::{certification_request::X509CertificationRequest, prelude::FromDer};

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_csr_bytes: MAX_CSR_BYTES,
        max_attributes: MAX_ATTRIBUTES,
        max_sans: MAX_SANS,
        allowed_sans: &["mail.example.org", "user@example.org"],
    };

    fn binding(pin: [u8; 32]) -> Binding {
        Binding::new(7, 11, Generation(3), pin).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Active,
            policy: POLICY,
            now: 10,
        }
    }

    fn actor() -> Actor {
        Actor {
            domain: Some(7),
            account: 11,
            generation: Generation(3),
            direct: true,
        }
    }

    fn signed(curve: Curve, ca: bool) -> (Binding, Vec<u8>) {
        let mut params = CertificateParams::new(1_700_000_000, 1_710_000_000);
        params.curve = curve;
        params.is_ca = ca;
        params.dns_names = &["mail.example.org"];
        if curve == Curve::P256 {
            params.common_name = Some("Mail.Example.org");
        }
        let leaf = generate(&params).unwrap();
        let cert = crate::certificate::parse(&leaf.certificate_der).unwrap();
        (
            binding(Sha256::digest(cert.public_key().raw).into()),
            leaf.csr_der,
        )
    }

    fn verify(csr: &[u8], curve: Curve) -> bool {
        let (rest, req) = X509CertificationRequest::from_der(csr).unwrap();
        let info = req.certification_request_info;
        let sig = &req.signature_value.data;
        assert!(rest.is_empty());
        match curve {
            Curve::P256 => {
                let key =
                    p256::ecdsa::VerifyingKey::from_public_key_der(info.subject_pki.raw).unwrap();
                key.verify(info.raw, &p256::ecdsa::Signature::from_der(sig).unwrap())
                    .is_ok()
            }
            Curve::P384 => {
                let key =
                    p384::ecdsa::VerifyingKey::from_public_key_der(info.subject_pki.raw).unwrap();
                key.verify(info.raw, &p384::ecdsa::Signature::from_der(sig).unwrap())
                    .is_ok()
            }
        }
    }

    #[test]
    fn generated_leaf_needs_matching_spki_and_proof_over_original_der() {
        for curve in [Curve::P256, Curve::P384] {
            let (bound, csr) = signed(curve, false);
            let mut guard = Guard::new(bound.clone());
            let mut evidence = live(&bound);
            evidence.now = 0;
            evidence.policy.max_csr_bytes = csr.len();
            evidence.policy.max_attributes = 1;
            evidence.policy.max_sans = 1;
            assert_eq!(
                guard.evaluate(evidence, &csr, actor, |der| verify(der, curve)),
                Ok(())
            );
            let other = binding([7; 32]);
            assert_eq!(
                Guard::new(other.clone()).evaluate(live(&other), &csr, actor, |_| unreachable!()),
                Err(Denial::BindingMismatch)
            );
            let mut changed = csr.clone();
            let dns = b"mail.example.org";
            let index = changed.windows(dns.len()).position(|w| w == dns).unwrap();
            changed[index] = b'M';
            assert_eq!(
                guard.evaluate(live(&bound), &changed, actor, |der| verify(der, curve)),
                Err(Denial::Signature)
            );
            assert_eq!(guard.last_now, 0);
            assert_eq!(format!("{guard:?}"), "Guard([redacted])");
            assert_eq!(Denial::Name.to_string(), "PKCS#10 enrollment denied");
        }
        let (bound, csr) = signed(Curve::P256, true);
        assert_eq!(
            Guard::new(bound.clone()).evaluate(live(&bound), &csr, actor, |_| unreachable!()),
            Err(Denial::BasicConstraints)
        );
    }

    #[test]
    fn invalid_bindings_and_indirect_or_stale_users_are_refused() {
        for (tenant, account, generation, pin) in [
            (0, 11, 3, [1; 32]),
            (7, -1, 3, [1; 32]),
            (7, 11, 0, [1; 32]),
            (7, 11, 3, [0; 32]),
        ] {
            assert!(matches!(
                Binding::new(tenant, account, Generation(generation), pin),
                Err(Denial::InvalidBinding)
            ));
        }
        let bound = binding([1; 32]);
        let mut guard = Guard::new(bound.clone());
        for bad in [
            Actor {
                domain: None,
                ..actor()
            },
            Actor {
                domain: Some(8),
                ..actor()
            },
            Actor {
                account: 12,
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(4),
                ..actor()
            },
            Actor {
                direct: false,
                ..actor()
            },
        ] {
            assert_eq!(
                guard.evaluate(live(&bound), &[], || bad, |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(guard.last_now, 0);
    }

    #[test]
    fn binding_precedes_terminal_evidence_which_precedes_all_other_checks() {
        let bound = binding([1; 32]);
        let others = [
            Binding {
                tenant_id: 8,
                ..bound.clone()
            },
            Binding {
                account_id: 12,
                ..bound.clone()
            },
            Binding {
                generation: Generation(4),
                ..bound.clone()
            },
            binding([2; 32]),
        ];
        for (status, reason) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Compromised, Denial::Compromised),
        ] {
            let mut guard = Guard::new(bound.clone());
            for other in &others {
                assert_eq!(guard.observe(other, status), Err(Denial::BindingMismatch));
            }
            assert_eq!(guard.observe(&bound, Status::Unknown), Err(Denial::Unknown));
            assert_eq!(guard.observe(&bound, Status::Active), Ok(()));
            let mut bad = live(&bound);
            bad.status = status;
            bad.now = -1;
            bad.policy.max_attributes = 0;
            assert_eq!(
                guard.evaluate(bad, &[], || unreachable!(), |_| unreachable!()),
                Err(reason)
            );
            for other in &others {
                assert_eq!(
                    guard.observe(other, Status::Active),
                    Err(Denial::BindingMismatch)
                );
            }
            for next in [
                Status::Active,
                Status::Unknown,
                Status::Revoked,
                Status::Compromised,
            ] {
                bad.status = next;
                bad.now = i64::MAX;
                assert_eq!(
                    guard.evaluate(bad, &[], || unreachable!(), |_| unreachable!()),
                    Err(reason)
                );
            }
            let mut restored = Guard::new(bound.clone());
            assert_eq!(restored.observe(&bound, status), Err(reason));
            assert_eq!(restored.observe(&bound, Status::Active), Err(reason));
        }
    }

    #[test]
    fn invalid_limits_grants_and_clock_do_not_advance_time() {
        let (bound, csr) = signed(Curve::P256, false);
        let mut guard = Guard::new(bound.clone());
        let mut evidence = live(&bound);
        let proof = |der: &[u8]| verify(der, Curve::P256);
        assert_eq!(guard.evaluate(evidence, &csr, actor, proof), Ok(()));
        for now in [-1, 9, MAX_UNIX_SECS + 1, i64::MAX] {
            evidence.now = now;
            assert_eq!(
                guard.evaluate(evidence, &csr, actor, |_| unreachable!()),
                Err(Denial::InvalidClock)
            );
        }
        evidence.now = MAX_UNIX_SECS;
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_attributes: 0,
                ..POLICY
            },
            Policy {
                max_attributes: MAX_ATTRIBUTES + 1,
                ..POLICY
            },
            Policy {
                max_sans: 0,
                ..POLICY
            },
            Policy {
                max_sans: MAX_SANS + 1,
                ..POLICY
            },
            Policy {
                max_csr_bytes: 0,
                ..POLICY
            },
            Policy {
                max_csr_bytes: usize::MAX,
                ..POLICY
            },
            Policy {
                allowed_sans: &[],
                ..POLICY
            },
            Policy {
                allowed_sans: &["mail.example.org"; MAX_SANS + 1],
                ..POLICY
            },
            Policy {
                allowed_sans: &["mail.example.org", "MAIL.example.org"],
                ..POLICY
            },
        ] {
            evidence.policy = policy;
            assert_eq!(
                guard.evaluate(evidence, &csr, actor, |_| unreachable!()),
                Err(Denial::InvalidPolicy)
            );
        }
        for invalid in [
            "127.1",
            "0x7f.1",
            "*.example.org",
            "a..b@example.org",
            "a\u{000c}.example",
            "a\u{00a0}.example",
            "a\u{115f}.example",
            "a\u{1160}.example",
            "a\u{3164}.example",
            "a\u{ffa0}.example",
            "a\u{fe00}.example",
            "a\u{e0100}.example",
            "a\u{202e}.example",
        ] {
            let grants = ["mail.example.org", invalid];
            let policy = Policy {
                allowed_sans: &grants,
                ..POLICY
            };
            assert_eq!(policy.validate(7, csr.len()), Err(Denial::InvalidPolicy));
        }
        evidence.policy = Policy {
            max_csr_bytes: csr.len() - 1,
            ..POLICY
        };
        assert_eq!(
            guard.evaluate(evidence, &csr, actor, |_| unreachable!()),
            Err(Denial::CsrSize)
        );
        assert_eq!(guard.last_now, 10);
        assert_eq!(guard.evaluate(live(&bound), &csr, actor, proof), Ok(()));
    }

    fn tagged(tag: Tag, value: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, value).unwrap().to_der().unwrap()
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn id(oid: &str) -> Vec<u8> {
        ObjectIdentifier::new(oid).unwrap().to_der().unwrap()
    }

    fn ext(oid: &str, value: &[u8]) -> Vec<u8> {
        seq(&[&id(oid), &tagged(Tag::OctetString, value)])
    }

    fn san(names: &[(u32, &[u8])]) -> Vec<u8> {
        let data: Vec<_> = names
            .iter()
            .flat_map(|(n, s)| tagged(context(*n, false), s))
            .collect();
        ext("2.5.29.17", &tagged(Tag::Sequence, &data))
    }

    fn attribute(oid: &str, value: &[u8]) -> Vec<u8> {
        seq(&[&id(oid), &tagged(Tag::Set, value)])
    }

    const REQUEST: &str = "1.2.840.113549.1.9.14";
    const DNS: &[u8] = b"mail.example.org";
    const LEAF: &[u8] = &[0x30, 0];
    const SIGN: &[u8] = &[3, 2, 7, 0x80];

    fn leaf(usage: &[u8], san: &[u8]) -> Vec<u8> {
        seq(&[&ext("2.5.29.19", LEAF), &ext("2.5.29.15", usage), san])
    }

    #[test]
    fn only_canonical_leaf_constraints_and_key_specific_usage() {
        let dns = san(&[(2, DNS)]);
        let basic = ext("2.5.29.19", LEAF);
        let usage = ext("2.5.29.15", SIGN);
        let check =
            |key, exts: &[u8]| extensions(AnyRef::from_der(exts).unwrap(), key, POLICY, None);
        assert_eq!(check(Key::P256, &leaf(SIGN, &dns)), Ok(()));
        assert_eq!(
            check(Key::P256, &seq(&[&usage, &dns])),
            Err(Denial::BasicConstraints)
        );
        assert_eq!(
            check(Key::P256, &seq(&[&basic, &dns])),
            Err(Denial::KeyUsage)
        );
        assert_eq!(
            check(Key::P256, &seq(&[&basic, &usage])),
            Err(Denial::SanCount)
        );
        for value in [
            [0x30, 3, 1, 1, 0xff],
            [0x30, 3, 1, 1, 0],
            [0x30, 3, 2, 1, 0],
        ] {
            let bad = seq(&[&ext("2.5.29.19", &value), &usage, &dns]);
            assert_eq!(check(Key::P256, &bad), Err(Denial::BasicConstraints));
        }
        let encipher = leaf(&[3, 2, 5, 0xa0], &dns);
        assert_eq!(check(Key::Rsa(256), &encipher), Ok(()));
        assert_eq!(check(Key::P256, &encipher), Err(Denial::KeyUsage));
        for (unused, mask) in [
            (2, 4),
            (1, 2),
            (2, 0x84),
            (1, 0x82),
            (1, 0x86),
            (0, 0x80),
            (0, 0),
        ] {
            let bad = leaf(&[3, 2, unused, mask], &dns);
            assert_eq!(check(Key::Rsa(256), &bad), Err(Denial::KeyUsage));
        }
        for extra in [&basic, &usage, &dns, &ext("1.2.3.4", LEAF)] {
            assert_eq!(
                check(Key::P256, &seq(&[&basic, &usage, &dns, extra])),
                Err(Denial::Extension)
            );
        }
    }

    #[test]
    fn attribute_count_order_and_single_valued_extension_request() {
        let exts = leaf(SIGN, &san(&[(2, DNS)]));
        let request = attribute(REQUEST, &exts);
        let other = attribute("1.2.840.113549.1.9.2", &tagged(Tag::Ia5String, b"test"));
        let check = |attrs: &[u8], max_attributes| {
            attributes(
                attrs,
                Key::P256,
                Policy {
                    max_attributes,
                    ..POLICY
                },
                None,
            )
        };
        let mut ordered = [request.clone(), other.clone()];
        ordered.sort();
        assert_eq!(check(&ordered.concat(), 2), Ok(()));
        assert_eq!(check(&ordered.concat(), 1), Err(Denial::AttributeCount));
        ordered.reverse();
        assert_eq!(check(&ordered.concat(), 2), Err(Denial::ExtensionRequest));
        let distinct = attribute(REQUEST, &leaf(SIGN, &san(&[(1, b"user@example.org")])));
        let mut duplicate = [request.clone(), distinct];
        duplicate.sort();
        for bad in [
            Vec::new(),
            other,
            [request.clone(), request].concat(),
            duplicate.concat(),
            attribute(REQUEST, &[exts.clone(), exts].concat()),
        ] {
            assert!(check(&bad, 2).is_err());
        }
    }

    #[test]
    fn san_limit_is_inclusive_and_grants_are_exact_typed_and_unique() {
        let check = |san: &[u8], max_sans, cn: Option<&[u8]>| {
            attributes(
                &attribute(REQUEST, &leaf(SIGN, san)),
                Key::P256,
                Policy { max_sans, ..POLICY },
                cn,
            )
        };
        let pair = san(&[(2, DNS), (1, b"User@example.org")]);
        assert_eq!(check(&pair, 2, Some(DNS)), Ok(()));
        assert_eq!(check(&pair, 1, Some(DNS)), Err(Denial::SanCount));
        assert_eq!(check(&san(&[]), 2, None), Err(Denial::SanCount));
        assert_eq!(
            check(&pair, 2, Some(b"other.example.org")),
            Err(Denial::Name)
        );
        for bad in [
            san(&[(2, DNS), (2, b"Mail.example.org")]),
            san(&[(1, DNS)]),
            san(&[(2, b"user@example.org")]),
            san(&[(2, b"sub.mail.example.org")]),
            san(&[(2, b"mail.example.org\0")]),
        ] {
            assert_eq!(check(&bad, 2, None), Err(Denial::Name));
        }
    }

    #[test]
    fn rsa_significant_bits_exponent_and_fixed_sha2_signature_allowlist() {
        let check = |n: &[u8], e: u32, algorithm: &str| {
            let key = seq(&[
                &UintRef::new(n).unwrap().to_der().unwrap(),
                &e.to_der().unwrap(),
            ]);
            let spki = seq(&[
                &seq(&[&id("1.2.840.113549.1.1.1"), &[5, 0]]),
                &BitStringRef::from_bytes(&key).unwrap().to_der().unwrap(),
            ]);
            let attrs = attribute(REQUEST, &leaf(SIGN, &san(&[(2, DNS)])));
            let info = seq(&[
                &[2, 1, 0],
                &seq(&[]),
                &spki,
                &tagged(context(0, true), &attrs),
            ]);
            // Synthetic signature tests structural admission only.
            let sig = BitStringRef::from_bytes(&vec![1; n.len()])
                .unwrap()
                .to_der()
                .unwrap();
            let csr = seq(&[&info, &seq(&[&id(algorithm), &[5, 0]]), &sig]);
            check_csr(&csr, &Pin::new(Sha256::digest(&spki)), POLICY)
        };
        const SHA256: &str = "1.2.840.113549.1.1.11";
        for alg in [SHA256, "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13"] {
            assert_eq!(check(&[0x81; 256], 65_537, alg), Ok(()));
        }
        for n in [&[0xff; 255][..], &[0x7f; 256], &[0xfe; 256], &[0xff; 1025]] {
            assert_eq!(check(n, 65_537, SHA256), Err(Denial::Key));
        }
        for e in [0, 3, 65_535, 65_536, 65_538] {
            assert_eq!(check(&[0x81; 256], e, SHA256), Err(Denial::Key));
        }
        for alg in [
            "1.2.840.113549.1.1.4", // MD5
            "1.2.840.113549.1.1.5", // SHA-1
            "1.2.840.113549.1.1.10",
            "1.2.840.10045.4.1",
            "1.2.840.10045.4.3.2",
            "1.2.3.4",
        ] {
            assert_eq!(check(&[0x81; 256], 65_537, alg), Err(Denial::Signature));
        }
    }

    #[test]
    fn ecdsa_rejects_sha1_mismatched_algorithms_and_extra_parameters() {
        let (bound, csr) = signed(Curve::P256, false);
        let (_, req) = X509CertificationRequest::from_der(&csr).unwrap();
        let info = req.certification_request_info.raw;
        let sig = BitStringRef::from_bytes(&req.signature_value.data)
            .unwrap()
            .to_der()
            .unwrap();
        let mut guard = Guard::new(bound.clone());
        for algorithm in [
            seq(&[&id("1.2.840.10045.4.1")]),
            seq(&[&id("1.2.840.113549.1.1.11")]),
            seq(&[&id("1.2.840.10045.4.3.2"), &[5, 0]]),
        ] {
            let changed = seq(&[info, &algorithm, &sig]);
            assert!(guard
                .evaluate(live(&bound), &changed, actor, |_| unreachable!())
                .is_err());
        }
        assert_eq!(guard.last_now, 0);
    }

    #[test]
    fn truncated_or_trailing_der_never_reaches_the_verifier() {
        let (bound, mut csr) = signed(Curve::P256, false);
        let mut guard = Guard::new(bound.clone());
        for end in 0..csr.len() {
            assert!(guard
                .evaluate(live(&bound), &csr[..end], actor, |_| unreachable!())
                .is_err());
        }
        csr.push(0);
        assert_eq!(
            guard.evaluate(live(&bound), &csr, actor, |_| unreachable!()),
            Err(Denial::InvalidCsr)
        );
        assert_eq!(guard.last_now, 0);
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x2986_5280_0000_0001),
            ..Default::default()
        })]
        #[test]
        fn arbitrary_der_without_proof_never_advances_time(raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1024)) {
            let bound = binding([1; 32]);
            let mut guard = Guard::new(bound.clone());
            let result = guard.evaluate(live(&bound), &raw, actor, |_| false);
            proptest::prop_assert!(result.is_err());
            proptest::prop_assert_eq!(guard.last_now, 0);
        }
    }
}
