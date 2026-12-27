//! RFC 7030 simpleenroll and simplereenroll admission for a leaf certificate.
//! Serialize admission and authenticated status updates on one guard per binding.
//! Fan out account revocations to every affected binding and restore durable
//! terminal events before serving requests after restart. Never pin from the CSR.
//!
//! The caller authenticates the EST transport, route and live enrollment record,
//! caps the body before buffering, and verifies proof of possession. Issue only
//! from the authorized leaf template. This profile permits a single optional CN
//! repeating a SAN and no identity changes during reenrollment. Supported
//! keys are RSA (2048–8192 bits), P-256/384/521 and Ed25519.
#![forbid(unsafe_code)]

use crate::acme_challenge_token_guard::{canonical_domain, ChallengeKind};
use der::{
    asn1::{AnyRef, BitStringRef, PrintableStringRef, UintRef},
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{fmt, net::IpAddr};
use x509_parser::asn1_rs::oid;

pub const MAX_CSR_BYTES: usize = 64 * 1024;
pub const MAX_SANS: usize = 64;
const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;
type Result<T> = std::result::Result<T, Denial>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    KeyCompromised,
    Unknown,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    Capacity,
    CsrSize,
    InvalidCsr,
    Key,
    Signature,
    SanCount,
    Name,
    IdentityChanged,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EST enrollment denied")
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
    enrollment_id: i64,
    generation: Generation,
    spki: Pin,
}

impl Binding {
    /// The account is the direct user, at the pinned authorization generation.
    /// Pin the complete DER SubjectPublicKeyInfo of the requested key.
    pub fn new(
        tenant_id: i64,
        account_id: i64,
        enrollment_id: i64,
        generation: Generation,
        spki_sha256: [u8; 32],
    ) -> Result<Self> {
        let spki = Pin::new(spki_sha256.into());
        if tenant_id <= 0
            || account_id <= 0
            || enrollment_id <= 0
            || generation == Generation(0)
            || spki == Pin::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            account_id,
            enrollment_id,
            generation,
            spki,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.account_id == other.account_id)
            & (self.enrollment_id == other.enrollment_id)
            & (self.generation == other.generation)
            & (self.spki == other.spki)
    }
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Unknown,
    Revoked,
    KeyCompromised,
}

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    Enroll,
    /// Supply the authenticated prior certificate's complete Name and
    /// GeneralNames DER (inside the SAN extension's OCTET STRING).
    Reenroll {
        subject_der: &'a [u8],
        san_der: &'a [u8],
    },
}

/// Trusted, enrollment-specific grants. Limits are inclusive. List exact ASCII
/// DNS names, mailboxes (both parts fold ASCII case) or IP literals. Wildcards
/// are literal grants, never patterns that authorize additional identities.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_csr_bytes: usize,
    pub max_sans: usize,
    pub allow_ip_sans: bool,
    pub allow_wildcard_sans: bool,
    pub allowed_sans: &'a [&'a str],
}

/// Independent of the request body. Select the operation from the authenticated
/// endpoint and the policy from this account's live enrollment record.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub operation: Operation<'a>,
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

    /// A matching terminal observation takes effect even without a usable
    /// clock, principal or policy. Only admission can authorize issuance.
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
            Status::KeyCompromised => Denial::KeyCompromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// The trusted verifier must validate the embedded key and PKCS#10
    /// self-signature over the original CertificationRequestInfo. In particular
    /// require strict Ed25519 verification rejecting weak keys and small order points.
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
        csr_der: &[u8],
        actor: impl FnOnce() -> Actor,
        verify_signature: impl FnOnce(&[u8]) -> bool,
    ) -> Result<()> {
        self.observe(live.binding, live.status)?;
        actor().require_direct_user(&self.expected)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&live.now) {
            return Err(Denial::InvalidClock);
        }
        let mut grants = live
            .policy
            .validate(self.expected.tenant_id, csr_der.len())?;
        check_csr(
            csr_der,
            &self.expected.spki,
            live.operation,
            live.policy.max_sans,
            &mut grants,
        )?;
        if !verify_signature(csr_der) {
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

// Prevalidate the entire grant list. Exact typed matches then validate the CSR
// without decoding, normalizing or allocating attacker-supplied strings.
struct Grant<'a> {
    name: &'a str,
    ip: Option<IpAddr>,
    used: bool,
}

impl Grant<'_> {
    fn matches(&self, san: AnyRef<'_>) -> bool {
        let value = san.value();
        match self.ip {
            Some(IpAddr::V4(ip)) => san.tag() == context(7, false) && value == ip.octets(),
            Some(IpAddr::V6(ip)) => san.tag() == context(7, false) && value == ip.octets(),
            None => {
                let kind = if self.name.contains('@') { 1 } else { 2 };
                san.tag() == context(kind, false)
                    && value.eq_ignore_ascii_case(self.name.as_bytes())
            }
        }
    }
}

impl<'a> Policy<'a> {
    fn validate(self, tenant: i64, csr_bytes: usize) -> Result<Vec<Grant<'a>>> {
        if self.tenant_id != tenant
            || !(1..=MAX_CSR_BYTES).contains(&self.max_csr_bytes)
            || !(1..=MAX_SANS).contains(&self.max_sans)
            || !(1..=MAX_SANS).contains(&self.allowed_sans.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=self.max_csr_bytes).contains(&csr_bytes) {
            return Err(Denial::CsrSize);
        }
        let mut grants: Vec<Grant<'a>> = Vec::new();
        grants
            .try_reserve(self.allowed_sans.len())
            .map_err(|_| Denial::Capacity)?;
        for &name in self.allowed_sans {
            if !(1..=254).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Denial::InvalidPolicy);
            }
            let ip = name.parse::<IpAddr>().ok();
            if ip.is_some() {
                if !self.allow_ip_sans {
                    return Err(Denial::InvalidPolicy);
                }
            } else {
                self.check_text_name(name)?;
            }
            if grants
                .iter()
                .any(|g| g.name.eq_ignore_ascii_case(name) || (ip.is_some() && ip == g.ip))
            {
                return Err(Denial::InvalidPolicy);
            }
            grants.push(Grant {
                name,
                ip,
                used: false,
            });
        }
        Ok(grants)
    }

    fn check_text_name(self, name: &str) -> Result<()> {
        let host = if let Some((local, domain)) = name.split_once('@') {
            if local.len() > 64
                || !local.split('.').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'))
                })
            {
                return Err(Denial::InvalidPolicy);
            }
            domain
        } else if let Some(base) = name.strip_prefix("*.") {
            if !self.allow_wildcard_sans || name.len() > 253 {
                return Err(Denial::InvalidPolicy);
            }
            base
        } else {
            name
        };
        // Reuse the special-host parser via authz (url::Host::parse semantics).
        // Numeric hosts including shortened, octal and hex IPv4 cannot be DNS.
        canonical_domain(ChallengeKind::Http01, host).map_err(|_| Denial::InvalidPolicy)?;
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

enum Key {
    Rsa(usize),
    Ec,
    Ed25519,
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
                let e = u64::decode(rsa)?;
                // UintRef discards the DER sign octet. Check significant bits
                // at the floor and bound signature verification to 8192 bits.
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
        if id == oid!(raw 1.3.101.112) && key.len() == 32 && key.iter().any(|&b| b != 0) {
            return Ok(Key::Ed25519);
        }
        if id != oid!(raw 1.2.840.10045.2.1) || key.first() != Some(&4) {
            return Err(Denial::Key);
        }
        let curve = field(a, Tag::ObjectIdentifier)?;
        let valid = (curve == oid!(raw 1.2.840.10045.3.1.7)
            && p256::PublicKey::from_sec1_bytes(key).is_ok())
            || (curve == oid!(raw 1.3.132.0.34) && p384::PublicKey::from_sec1_bytes(key).is_ok())
            || (curve == oid!(raw 1.3.132.0.35) && p521::PublicKey::from_sec1_bytes(key).is_ok());
        valid.then_some(Key::Ec).ok_or(Denial::Key)
    })
}

fn signature(r: &mut SliceReader<'_>, key: Key) -> Result<()> {
    let algorithm = AnyRef::decode(r)?;
    let sig = bits(r)?;
    algorithm.sequence(|a| {
        let id = field(a, Tag::ObjectIdentifier)?;
        let valid = match key {
            Key::Rsa(size) => {
                if !a.is_finished() {
                    <()>::decode(a)?;
                }
                sig.len() == size
                    && (id == oid!(raw 1.2.840.113549.1.1.11)
                        || id == oid!(raw 1.2.840.113549.1.1.12)
                        || id == oid!(raw 1.2.840.113549.1.1.13))
            }
            Key::Ec => {
                (id == oid!(raw 1.2.840.10045.4.3.2)
                    || id == oid!(raw 1.2.840.10045.4.3.3)
                    || id == oid!(raw 1.2.840.10045.4.3.4))
                    && AnyRef::from_der(sig)?.sequence(|s| -> Result<bool> {
                        let r = UintRef::decode(s)?;
                        let s = UintRef::decode(s)?;
                        Ok([r, s].iter().all(|v| {
                            v.as_bytes().len() <= 66 && v.as_bytes().iter().any(|&b| b != 0)
                        }))
                    })?
            }
            Key::Ed25519 => id == oid!(raw 1.3.101.112) && sig.len() == 64,
        };
        (valid && sig.iter().any(|&b| b != 0))
            .then_some(())
            .ok_or(Denial::Signature)
    })
}

fn subject<'a>(r: &mut SliceReader<'a>) -> Result<Option<&'a [u8]>> {
    if r.is_finished() {
        return Ok(None);
    }
    AnyRef::from_der(field(r, Tag::Set)?)?.sequence(|attr| {
        if field(attr, Tag::ObjectIdentifier)? != oid!(raw 2.5.4.3) {
            return Err(Denial::Name);
        }
        let value = AnyRef::decode(attr)?;
        let cn = value.value();
        if !(1..=64).contains(&cn.len()) || !cn.iter().all(u8::is_ascii_graphic) {
            return Err(Denial::Name);
        }
        match value.tag() {
            Tag::Utf8String => Ok(Some(cn)),
            Tag::PrintableString if PrintableStringRef::new(cn).is_ok() => Ok(Some(cn)),
            _ => Err(Denial::Name),
        }
    })
}

// Exactly one extensionRequest attribute with one value. Allow only SAN and
// the leaf constraints emitted by self_signed. Reject duplicates and CA bits.
fn extensions(raw: &[u8]) -> Result<&[u8]> {
    AnyRef::from_der(raw)?.sequence(|attr| {
        if field(attr, Tag::ObjectIdentifier)? != oid!(raw 1.2.840.113549.1.9.14) {
            return Err(Denial::InvalidCsr);
        }
        AnyRef::from_der(field(attr, Tag::Set)?)?.sequence(|exts| {
            let mut san = None;
            let mut basic = false;
            let mut usage = false;
            let mut eku = false;
            while !exts.is_finished() {
                exts.sequence(|ext| {
                    let id = field(ext, Tag::ObjectIdentifier)?;
                    if Option::<bool>::decode(ext)? == Some(false) {
                        return Err(Denial::InvalidCsr);
                    }
                    let value = field(ext, Tag::OctetString)?;
                    if id == oid!(raw 2.5.29.17) && san.is_none() {
                        san = Some(value);
                    } else if id == oid!(raw 2.5.29.19) && !basic && value == b"\x30\x00" {
                        basic = true;
                    } else if id == oid!(raw 2.5.29.15) && !usage && value == b"\x03\x02\x07\x80" {
                        usage = true;
                    } else if id == oid!(raw 2.5.29.37) && !eku {
                        AnyRef::from_der(value)?.sequence(|r| -> Result<()> {
                            if field(r, Tag::ObjectIdentifier)? != oid!(raw 1.3.6.1.5.5.7.3.1)
                                || field(r, Tag::ObjectIdentifier)? != oid!(raw 1.3.6.1.5.5.7.3.2)
                            {
                                return Err(Denial::InvalidCsr);
                            }
                            Ok(())
                        })?;
                        eku = true;
                    } else {
                        return Err(Denial::InvalidCsr);
                    }
                    Ok(())
                })?;
            }
            san.ok_or(Denial::Name)
        })
    })
}

fn check_names(
    raw: &[u8],
    cn: Option<&[u8]>,
    limit: usize,
    grants: &mut [Grant<'_>],
) -> Result<()> {
    AnyRef::from_der(raw)?.sequence(|names| {
        let mut matched = cn.is_none();
        if names.is_finished() {
            return Err(Denial::SanCount);
        }
        for _ in 0..limit {
            let san = AnyRef::decode(names)?;
            let grant = grants
                .iter_mut()
                .find(|g| !g.used && g.matches(san))
                .ok_or(Denial::Name)?;
            grant.used = true;
            matched |= cn.is_some_and(|value| value.eq_ignore_ascii_case(grant.name.as_bytes()));
            if names.is_finished() {
                return matched.then_some(()).ok_or(Denial::Name);
            }
        }
        Err(Denial::SanCount)
    })
}

fn check_csr(
    csr: &[u8],
    expected: &Pin,
    operation: Operation<'_>,
    limit: usize,
    grants: &mut [Grant<'_>],
) -> Result<()> {
    AnyRef::from_der(csr)?.sequence(|outer| {
        let key = outer.sequence(|info| {
            if u8::decode(info)? != 0 {
                return Err(Denial::InvalidCsr);
            }
            let name = info.tlv_bytes()?;
            let cn = AnyRef::from_der(name)?.sequence(subject)?;
            let spki = info.tlv_bytes()?;
            let pin = Pin::new(Sha256::digest(spki));
            if (pin == Pin::new([0; 32].into())) | (pin != *expected) {
                return Err(Denial::BindingMismatch);
            }
            let key = AnyRef::from_der(spki)?.sequence(public_key)?;
            let san = extensions(field(info, context(0, true))?)?;
            if let Operation::Reenroll {
                subject_der,
                san_der,
            } = operation
            {
                if name != subject_der || san != san_der {
                    return Err(Denial::IdentityChanged);
                }
            }
            check_names(san, cn, limit, grants)?;
            Ok(key)
        })?;
        signature(outer, key)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_signed::{generate, CertificateParams};
    use der::{asn1::ObjectIdentifier, Encode};
    use p256::{ecdsa::signature::Verifier, pkcs8::DecodePublicKey};
    use x509_parser::{certification_request::X509CertificationRequest, prelude::FromDer};

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_csr_bytes: MAX_CSR_BYTES,
        max_sans: MAX_SANS,
        allow_ip_sans: false,
        allow_wildcard_sans: false,
        allowed_sans: &["mail.example.org", "user@example.org"],
    };

    fn binding(pin: [u8; 32]) -> Binding {
        Binding::new(7, 11, 21, Generation(3), pin).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            domain: Some(7),
            account: 11,
            generation: Generation(3),
            direct: true,
        }
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Active,
            operation: Operation::Enroll,
            policy: POLICY,
            now: 10,
        }
    }

    fn signed() -> (Binding, Vec<u8>) {
        let mut params = CertificateParams::new(1_700_000_000, 1_710_000_000);
        params.common_name = Some("Mail.Example.org");
        params.dns_names = &["mail.example.org"];
        let leaf = generate(&params).unwrap();
        let cert = crate::certificate::parse(&leaf.certificate_der).unwrap();
        (
            binding(Sha256::digest(cert.public_key().raw).into()),
            leaf.csr_der,
        )
    }

    fn verify(der: &[u8]) -> bool {
        let (rest, csr) = X509CertificationRequest::from_der(der).unwrap();
        let info = csr.certification_request_info;
        let key = p256::ecdsa::VerifyingKey::from_public_key_der(info.subject_pki.raw).unwrap();
        let sig = p256::ecdsa::Signature::from_der(&csr.signature_value.data).unwrap();
        rest.is_empty() && key.verify(info.raw, &sig).is_ok()
    }

    fn tagged(tag: Tag, bytes: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, bytes).unwrap().to_der().unwrap()
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn id(oid: &str) -> Vec<u8> {
        ObjectIdentifier::new(oid).unwrap().to_der().unwrap()
    }

    #[test]
    fn enroll_and_reenroll_verify_the_same_bytes_and_pin_the_prior_identity() {
        let (bound, csr) = signed();
        let mut guard = Guard::new(bound.clone());
        let mut evidence = live(&bound);
        evidence.policy.max_csr_bytes = csr.len();
        evidence.policy.max_sans = 1;
        evidence.now = 0;
        assert_eq!(
            guard.evaluate(evidence, &csr, actor, |_| false),
            Err(Denial::Signature)
        );
        assert_eq!(guard.evaluate(evidence, &csr, actor, verify), Ok(()));
        let (_, req) = X509CertificationRequest::from_der(&csr).unwrap();
        let subject = req.certification_request_info.subject.as_raw();
        let san = seq(&[&tagged(context(2, false), b"mail.example.org")]);
        for (subject_der, san_der) in [(subject, &[][..]), (&[][..], san.as_slice())] {
            evidence.operation = Operation::Reenroll {
                subject_der,
                san_der,
            };
            assert_eq!(
                guard.evaluate(evidence, &csr, actor, verify),
                Err(Denial::IdentityChanged)
            );
        }
        evidence.operation = Operation::Reenroll {
            subject_der: subject,
            san_der: &san,
        };
        assert_eq!(guard.evaluate(evidence, &csr, actor, verify), Ok(()));
        let other = binding([3; 32]);
        assert_eq!(
            Guard::new(other.clone()).evaluate(live(&other), &csr, actor, verify),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(format!("{guard:?}"), "Guard([redacted])");
        assert_eq!(Denial::Name.to_string(), "EST enrollment denied");
    }

    #[test]
    fn reject_invalid_registration_and_wrong_or_indirect_actor() {
        for (tenant, account, enrollment, generation, pin) in [
            (0, 11, 21, 3, [1; 32]),
            (7, -1, 21, 3, [1; 32]),
            (7, 11, 0, 3, [1; 32]),
            (7, 11, 21, 0, [1; 32]),
            (7, 11, 21, 3, [0; 32]),
        ] {
            assert!(matches!(
                Binding::new(tenant, account, enrollment, Generation(generation), pin),
                Err(Denial::InvalidBinding)
            ));
        }
        let bound = binding([1; 32]);
        let mut guard = Guard::new(bound.clone());
        for bad in [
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
                domain: None,
                ..actor()
            },
            Actor {
                domain: Some(8),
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
    fn only_matching_evidence_can_set_or_read_a_terminal_latch() {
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
                enrollment_id: 22,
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
            (Status::KeyCompromised, Denial::KeyCompromised),
        ] {
            let mut guard = Guard::new(bound.clone());
            for other in &others {
                assert_eq!(guard.observe(other, status), Err(Denial::BindingMismatch));
            }
            assert_eq!(guard.observe(&bound, Status::Unknown), Err(Denial::Unknown));
            assert_eq!(guard.observe(&bound, Status::Active), Ok(()));
            let bad = Live {
                status,
                now: -1,
                policy: Policy {
                    max_sans: 0,
                    ..POLICY
                },
                ..live(&bound)
            };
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
                Status::Unknown,
                Status::Active,
                Status::Revoked,
                Status::KeyCompromised,
            ] {
                assert_eq!(guard.observe(&bound, next), Err(reason));
            }
            assert_eq!(
                guard.evaluate(live(&bound), &[], || unreachable!(), |_| unreachable!()),
                Err(reason)
            );
            let mut restored = Guard::new(bound.clone());
            assert_eq!(restored.observe(&bound, status), Err(reason));
            assert_eq!(restored.observe(&bound, Status::Active), Err(reason));
        }
    }

    #[test]
    fn caps_are_inclusive_and_bad_inputs_cannot_poison_time() {
        let (bound, csr) = signed();
        let mut guard = Guard::new(bound.clone());
        let mut evidence = live(&bound);
        assert_eq!(guard.evaluate(evidence, &csr, actor, verify), Ok(()));
        for now in [-1, 9, MAX_UNIX_SECS + 1, i64::MAX] {
            evidence.now = now;
            assert_eq!(
                guard.evaluate(evidence, &csr, actor, verify),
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
                max_csr_bytes: MAX_CSR_BYTES + 1,
                ..POLICY
            },
            Policy {
                allowed_sans: &[],
                ..POLICY
            },
            Policy {
                allowed_sans: &["a.example"; MAX_SANS + 1],
                ..POLICY
            },
            Policy {
                allowed_sans: &["a.example", "A.example"],
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.evaluate(Live { policy, ..evidence }, &csr, actor, verify),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, 10);
        evidence.policy.max_csr_bytes = csr.len() - 1;
        assert_eq!(
            guard.evaluate(evidence, &csr, actor, verify),
            Err(Denial::CsrSize)
        );
        assert_eq!(
            guard.evaluate(live(&bound), &[], actor, verify),
            Err(Denial::CsrSize)
        );
        for end in 1..csr.len() {
            assert!(guard
                .evaluate(live(&bound), &csr[..end], actor, |_| unreachable!())
                .is_err());
        }
        let mut extra = csr.clone();
        extra.push(0);
        assert_eq!(
            guard.evaluate(live(&bound), &extra, actor, verify),
            Err(Denial::InvalidCsr)
        );
        assert_eq!(guard.evaluate(live(&bound), &csr, actor, verify), Ok(()));
    }

    fn spki(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
        seq(&[
            algorithm,
            &BitStringRef::from_bytes(key).unwrap().to_der().unwrap(),
        ])
    }

    fn key_allowed(der: &[u8]) -> bool {
        AnyRef::from_der(der).unwrap().sequence(public_key).is_ok()
    }

    #[test]
    fn duplicate_attributes_hidden_names_and_ca_requests_fail_closed() {
        let san = seq(&[&tagged(context(2, false), b"mail.example.org")]);
        let ext = |oid, value: &[u8]| seq(&[&id(oid), &tagged(Tag::OctetString, value)]);
        let names = ext("2.5.29.17", &san);
        let attrs = |values: &[&[u8]]| {
            seq(&[
                &id("1.2.840.113549.1.9.14"),
                &tagged(Tag::Set, &seq(values)),
            ])
        };
        let valid = attrs(&[&names]);
        assert!(extensions(&valid).is_ok());
        for extra in [
            names.clone(),
            ext("2.5.29.19", b"\x30\x03\x01\x01\xff"),
            ext("2.5.29.15", b"\x03\x02\x02\x04"),
            ext("1.2.3.4", &san),
        ] {
            assert_eq!(
                extensions(&attrs(&[&names, &extra])),
                Err(Denial::InvalidCsr)
            );
        }
        assert_eq!(
            extensions(&[valid.as_slice(), &valid].concat()),
            Err(Denial::InvalidCsr)
        );
        let mut grants = POLICY.validate(7, MAX_CSR_BYTES).unwrap();
        assert_eq!(
            check_names(&san, Some(b"other.example.org"), 1, &mut grants),
            Err(Denial::Name)
        );
    }

    #[test]
    fn signature_algorithm_must_match_the_key() {
        let check = |key, oid, sig: &[u8]| {
            let raw = spki(&seq(&[&id(oid)]), sig);
            AnyRef::from_der(&raw)
                .unwrap()
                .sequence(|r| signature(r, key))
        };
        assert_eq!(
            check(Key::Rsa(256), "1.2.840.113549.1.1.11", &[1; 256]),
            Ok(())
        );
        assert_eq!(check(Key::Ed25519, "1.3.101.112", &[1; 64]), Ok(()));
        for denied in [
            check(Key::Ed25519, "1.3.101.112", &[1; 63]),
            check(Key::Ed25519, "1.3.101.112", &[0; 64]),
            check(Key::Ec, "1.3.101.112", &[1; 64]),
            check(Key::Rsa(256), "1.2.840.113549.1.1.5", &[1; 256]),
            check(Key::Rsa(256), "1.2.840.113549.1.1.11", &[1; 255]),
        ] {
            assert_eq!(denied, Err(Denial::Signature));
        }
    }

    #[test]
    fn rsa_floor_counts_significant_bits_and_checks_both_exponent_bounds() {
        let allowed = |n: &[u8], e: u64| {
            let rsa = seq(&[
                &UintRef::new(n).unwrap().to_der().unwrap(),
                &e.to_der().unwrap(),
            ]);
            key_allowed(&spki(&seq(&[&id("1.2.840.113549.1.1.1"), &[5, 0]]), &rsa))
        };
        assert!(allowed(&[0x81; 256], 65_537));
        assert!(allowed(&[0xff; 1024], u64::from(u32::MAX)));
        for n in [&[0xff; 255][..], &[0x7f; 256], &[0xfe; 256], &[0xff; 1025]] {
            assert!(!allowed(n, 65_537));
        }
        for e in [
            0,
            3,
            65_535,
            65_536,
            65_538,
            u64::from(u32::MAX) + 2,
            u64::MAX,
        ] {
            assert!(!allowed(&[0xff; 256], e));
        }
    }

    #[test]
    fn only_approved_curves_and_exact_ed25519_encoding() {
        use p256::{
            elliptic_curve::{sec1::ToSec1Point, Generate},
            pkcs8::EncodePublicKey,
        };
        let key = p384::ecdsa::SigningKey::try_generate().unwrap();
        assert!(key_allowed(
            key.verifying_key().to_public_key_der().unwrap().as_bytes()
        ));
        let key = p521::SecretKey::try_generate().unwrap();
        let alg = seq(&[&id("1.2.840.10045.2.1"), &id("1.3.132.0.35")]);
        assert!(key_allowed(&spki(
            &alg,
            key.public_key().to_sec1_point(false).as_bytes()
        )));
        for curve in [
            "1.3.132.0.33",
            "1.2.840.10045.3.1.7",
            "1.3.132.0.34",
            "1.3.132.0.35",
        ] {
            let alg = seq(&[&id("1.2.840.10045.2.1"), &id(curve)]);
            assert!(!key_allowed(&spki(&alg, &[4; 65])));
        }
        let ed = id("1.3.101.112");
        let alg = seq(&[&ed]);
        assert!(key_allowed(&spki(&alg, &[7; 32])));
        for bad in [&[0; 32][..], &[7; 31], &[7; 33]] {
            assert!(!key_allowed(&spki(&alg, bad)));
        }
        assert!(!key_allowed(&spki(&seq(&[&ed, &[5, 0]]), &[7; 32])));
        assert!(!key_allowed(&spki(&seq(&[&id("1.3.101.110")]), &[7; 32])));
    }

    fn names(policy: Policy<'_>, values: &[(u32, &[u8])]) -> Result<()> {
        let raw: Vec<_> = values
            .iter()
            .flat_map(|(kind, bytes)| tagged(context(*kind, false), bytes))
            .collect();
        check_names(
            &tagged(Tag::Sequence, &raw),
            None,
            policy.max_sans,
            &mut policy.validate(7, MAX_CSR_BYTES)?,
        )
    }

    #[test]
    fn typed_exact_grants_and_san_budget() {
        let dns = (2, b"Mail.Example.org".as_slice());
        let email = (1, b"User@EXAMPLE.ORG".as_slice());
        assert_eq!(names(POLICY, &[dns, email]), Ok(()));
        assert_eq!(names(POLICY, &[]), Err(Denial::SanCount));
        assert_eq!(
            names(
                Policy {
                    max_sans: 1,
                    ..POLICY
                },
                &[dns, email]
            ),
            Err(Denial::SanCount)
        );
        assert_eq!(
            names(POLICY, &[dns, (2, b"mail.example.org")]),
            Err(Denial::Name)
        );
        let wildcard = (2, b"*.example.org".as_slice());
        let ip = (7, [192, 0, 2, 1].as_slice());
        for entry in [
            ip,
            wildcard,
            (1, dns.1),
            (2, email.1),
            (6, dns.1),
            (2, b"other.example.org"),
        ] {
            assert_eq!(names(POLICY, &[entry]), Err(Denial::Name));
        }
        let allowed = Policy {
            allow_ip_sans: true,
            allow_wildcard_sans: true,
            allowed_sans: &["*.example.org", "192.0.2.1", "2001:db8::1"],
            ..POLICY
        };
        let v6 = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        assert_eq!(names(allowed, &[ip, wildcard, (7, &v6)]), Ok(()));
        assert_eq!(names(allowed, &[dns]), Err(Denial::Name));
        assert_eq!(names(allowed, &[(2, b"192.0.2.1")]), Err(Denial::Name));
        assert!(Policy {
            allow_ip_sans: false,
            ..allowed
        }
        .validate(7, MAX_CSR_BYTES)
        .is_err());
        assert!(Policy {
            allow_wildcard_sans: false,
            ..allowed
        }
        .validate(7, MAX_CSR_BYTES)
        .is_err());
    }

    #[test]
    fn reject_ambiguous_names_controls_and_invisibles_even_on_unused_grants() {
        for bad in [
            "127.1",
            "0x7f.1",
            "0177.0.0.1",
            "2130706433",
            "192.0.2.01",
            "a.*.example.org",
            "**.example.org",
            "*.*.example.org",
            "*.org",
            "a@*.example.org",
            "a..b@example.org",
            "a@b@example.org",
            "xn--a.example",
            "a%2eb.example",
            "a.example.",
        ] {
            assert!(Policy {
                allowed_sans: &[bad],
                allow_ip_sans: true,
                allow_wildcard_sans: true,
                ..POLICY
            }
            .validate(7, MAX_CSR_BYTES)
            .is_err());
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("ma{ch}il.example.org");
            assert!(Policy {
                allowed_sans: &["mail.example.org", &bad],
                ..POLICY
            }
            .validate(7, MAX_CSR_BYTES)
            .is_err());
            assert_eq!(names(POLICY, &[(2, bad.as_bytes())]), Err(Denial::Name));
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x7030_0000_0000_0001),
            ..Default::default()
        })]
        #[test]
        fn arbitrary_unverified_der_never_advances_time(raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1024)) {
            let bound = binding([1; 32]);
            let mut guard = Guard::new(bound.clone());
            proptest::prop_assert!(guard.evaluate(live(&bound), &raw, actor, |_| false).is_err());
            proptest::prop_assert_eq!(guard.last_now, 0);
        }
    }
}
