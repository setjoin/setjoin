//! DKIM key admission for one tenant. Register authorized DNS owners before
//! resolution. Supply a fresh, unambiguous TXT RR for that exact owner and a
//! trusted UTC Unix clock on every check. Keep the guard across requests and
//! preserve terminal decisions across restarts in the caller.
//!
//! This checks key encoding and policy only. The verifier must validate the
//! public key and verify the signature against the very same answer. A policy
//! success alone never authenticates mail.
#![forbid(unsafe_code)]

pub use crate::dkim_body_hash_cap_guard::VerificationKey;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use url::Host;

pub const MAX_TXT_BYTES: usize = 4096;
pub const MAX_SELECTORS: usize = 256;
const MIN_RSA_BITS: u16 = 2048;
const MAX_RSA_BITS: u16 = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidDomain,
    InvalidSelector,
    InvalidExpiry,
    ReusedOwner,
    UnknownOwner,
    Capacity,
    InvalidClock,
    ClockRegression,
    Revoked,
    Expired,
    InvalidPolicy,
    TxtTooLong,
    InvalidRecord,
    DuplicateTag,
    UnknownTag,
    UnsupportedAlgorithm,
    Testing,
    InvalidIdentity,
    InvalidKey,
    WeakRsa,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Applied to the entire concatenated TXT record, before whitespace removal.
    pub max_txt_bytes: usize,
    /// A tenant may raise the minimum through 8192 bits.
    pub min_rsa_bits: u16,
    /// Deny records with the RFC 6376 testing flag.
    pub strict: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_txt_bytes: MAX_TXT_BYTES,
            min_rsa_bits: MIN_RSA_BITS,
            strict: true,
        }
    }
}

/// Obtain a fresh scope for each request. The signing domain may be external
/// and does not identify the local tenant.
#[derive(Clone, Copy)]
pub struct Scope(i64);

impl Scope {
    pub fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0
            || user.domain_id() != Some(tenant_id)
            || user.generation() == Generation(0)
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::InvalidScope);
        }
        Ok(Self(tenant_id))
    }
}

#[derive(Clone, Copy)]
pub struct Owner<'a> {
    domain: &'a str,
    selector: &'a str,
}

fn label_valid(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn canonical_host(name: &str) -> bool {
    matches!(Host::parse(name), Ok(Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

fn domain_valid(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(label_valid)
        && canonical_host(domain)
}

impl<'a> Owner<'a> {
    pub fn new(domain: &'a str, selector: &'a str) -> Result<Self, Denial> {
        if !domain_valid(domain) {
            return Err(Denial::InvalidDomain);
        }
        // Numeric selector labels are legal. Apply IDNA checks to A-labels
        // individually so a numeric selector isn't parsed as an IP address.
        if selector
            .len()
            .checked_add("._domainkey.".len())
            .and_then(|n| n.checked_add(domain.len()))
            .is_none_or(|n| n > 253)
            || !selector.split('.').all(|label| {
                label_valid(label)
                    && (!label
                        .get(..4)
                        .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
                        || canonical_host(label))
            })
        {
            return Err(Denial::InvalidSelector);
        }
        Ok(Self { domain, selector })
    }

    fn matches(self, other: Owner<'_>) -> bool {
        self.domain.eq_ignore_ascii_case(other.domain)
            && self.selector.eq_ignore_ascii_case(other.selector)
    }
}

#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    /// Concatenate the strings of one TXT RR without separators or trimming.
    pub txt: &'a [u8],
    /// Exact a= of the signature under verification.
    pub algorithm: &'a str,
    /// Domain of i=, absent only when i= defaults to @d=.
    pub identity_domain: Option<&'a str>,
}

struct Entry<'a> {
    owner: Owner<'a>,
    expires_at: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

pub struct KeyLengthFloorGuard<'a> {
    tenant: Scope,
    entries: Vec<Entry<'a>>,
}

impl<'a> KeyLengthFloorGuard<'a> {
    pub fn new(tenant: Scope) -> Self {
        Self {
            tenant,
            entries: Vec::new(),
        }
    }

    /// Exclusive selector deadline from tenant configuration. Never extend
    /// a deadline from a DNS refresh or reuse a retired owner.
    pub fn register(
        &mut self,
        scope: Scope,
        owner: Owner<'a>,
        expires_at: i64,
    ) -> Result<(), Denial> {
        if self.tenant.0 != scope.0 {
            return Err(Denial::InvalidScope);
        }
        if expires_at <= 0 || jiff::Timestamp::from_second(expires_at).is_err() {
            return Err(Denial::InvalidExpiry);
        }
        if self.entries.iter().any(|e| e.owner.matches(owner)) {
            return Err(Denial::ReusedOwner);
        }
        if self.entries.len() >= MAX_SELECTORS {
            return Err(Denial::Capacity);
        }
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.entries.push(Entry {
            owner,
            expires_at,
            last_now: 0,
            terminal: None,
        });
        Ok(())
    }

    pub fn check(
        &mut self,
        scope: Scope,
        owner: Owner<'_>,
        evidence: Evidence<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<VerificationKey, Denial> {
        if self.tenant.0 != scope.0 {
            return Err(Denial::InvalidScope);
        }
        // The only lookup before clock admission is for terminal evidence.
        let mut entry = self.entries.iter_mut().find(|e| e.owner.matches(owner));
        if let Some(binding) = entry.as_deref_mut() {
            if let Some(reason) = binding.terminal {
                return Err(reason);
            }
            if revoked(evidence.txt) {
                binding.terminal = Some(Denial::Revoked);
                return Err(Denial::Revoked);
            }
        }
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        let binding = entry.ok_or(Denial::UnknownOwner)?;
        if now < binding.last_now {
            return Err(Denial::ClockRegression);
        }
        if now >= binding.expires_at {
            binding.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        if !(1..=MAX_TXT_BYTES).contains(&policy.max_txt_bytes)
            || !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&policy.min_rsa_bits)
        {
            return Err(Denial::InvalidPolicy);
        }
        binding.last_now = now;
        admit(owner.domain, evidence, policy)
    }
}

// Even a broken sibling tag, duplicate p=, invalid UTF-8 elsewhere or a
// smaller tenant cap cannot hide an explicit revocation. RDLENGTH is u16.
fn revoked(txt: &[u8]) -> bool {
    txt.len() <= usize::from(u16::MAX)
        && txt.split(|&b| b == b';').any(|field| {
            std::str::from_utf8(field)
                .ok()
                .and_then(|s| s.split_once('='))
                .is_some_and(|(tag, value)| trim(tag) == "p" && trim(value).is_empty())
        })
}

fn trim(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

#[derive(Default)]
struct Tags<'a> {
    version: Option<&'a str>,
    key_type: Option<&'a str>,
    public_key: Option<&'a str>,
    hash: Option<&'a str>,
    service: Option<&'a str>,
    flags: Option<&'a str>,
    notes: Option<&'a str>,
}

fn parse_tags(txt: &[u8]) -> Result<Tags<'_>, Denial> {
    if !txt.iter().all(|b| matches!(b, b' '..=b'~' | b'\t')) {
        return Err(Denial::InvalidRecord);
    }
    let record = trim(std::str::from_utf8(txt).map_err(|_| Denial::InvalidRecord)?);
    let mut tags = Tags::default();
    for (index, field) in record
        .strip_suffix(';')
        .unwrap_or(record)
        .split(';')
        .enumerate()
    {
        let (tag, value) = field.split_once('=').ok_or(Denial::InvalidRecord)?;
        let value = trim(value);
        let slot = match trim(tag) {
            "v" => {
                if tags.version.is_none() && (index != 0 || value != "DKIM1") {
                    return Err(Denial::InvalidRecord);
                }
                &mut tags.version
            }
            "k" => &mut tags.key_type,
            "p" => &mut tags.public_key,
            "h" => &mut tags.hash,
            "s" => &mut tags.service,
            "t" => &mut tags.flags,
            "n" => &mut tags.notes,
            _ => return Err(Denial::UnknownTag),
        };
        if slot.replace(value).is_some() {
            return Err(Denial::DuplicateTag);
        }
        if value.is_empty() {
            return Err(Denial::InvalidRecord);
        }
    }
    Ok(tags)
}

fn check_identity(domain: &str, identity: Option<&str>, exact: bool) -> Result<(), Denial> {
    let Some(identity) = identity else {
        return Ok(());
    };
    if !domain_valid(identity) {
        return Err(Denial::InvalidIdentity);
    }
    if identity.eq_ignore_ascii_case(domain) {
        return Ok(());
    }
    if !exact
        && identity
            .len()
            .checked_sub(domain.len())
            .and_then(|at| identity.split_at_checked(at))
            .is_some_and(|(prefix, suffix)| {
                prefix.ends_with('.') && suffix.eq_ignore_ascii_case(domain)
            })
    {
        return Ok(());
    }
    Err(Denial::InvalidIdentity)
}

fn admit(domain: &str, evidence: Evidence<'_>, policy: Policy) -> Result<VerificationKey, Denial> {
    if !(1..=MAX_TXT_BYTES).contains(&policy.max_txt_bytes)
        || !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&policy.min_rsa_bits)
    {
        return Err(Denial::InvalidPolicy);
    }
    if evidence.txt.len() > policy.max_txt_bytes {
        return Err(Denial::TxtTooLong);
    }
    let tags = parse_tags(evidence.txt)?;
    if tags.hash.is_some_and(|h| h != "sha256") {
        return Err(Denial::UnsupportedAlgorithm);
    }
    if !matches!(tags.service, None | Some("*" | "email")) {
        return Err(Denial::InvalidRecord);
    }
    let mut testing = false;
    let mut exact = false;
    if let Some(flags) = tags.flags {
        for flag in flags.split(':').map(trim) {
            match flag {
                "y" if !testing => testing = true,
                "s" if !exact => exact = true,
                _ => return Err(Denial::InvalidRecord),
            }
        }
    }
    if policy.strict && testing {
        return Err(Denial::Testing);
    }
    check_identity(domain, evidence.identity_domain, exact)?;

    let value = tags.public_key.ok_or(Denial::InvalidRecord)?;
    // At most 8192 RSA bits, DER framing and a bounded public exponent.
    let mut encoded = [0; 1440];
    let mut length = 0usize;
    for byte in value.bytes().filter(|b| !matches!(b, b' ' | b'\t')) {
        *encoded.get_mut(length).ok_or(Denial::InvalidKey)? = byte;
        length = length.checked_add(1).ok_or(Denial::InvalidKey)?;
    }
    let mut decoded = [0; 1080];
    let count = STANDARD
        .decode_slice(
            encoded.get(..length).ok_or(Denial::InvalidKey)?,
            &mut decoded,
        )
        .map_err(|_| Denial::InvalidKey)?;
    let key = decoded.get(..count).ok_or(Denial::InvalidKey)?;
    match (tags.key_type.unwrap_or("rsa"), evidence.algorithm) {
        ("rsa", "rsa-sha256") => {
            let modulus_bits = rsa_bits(key).ok_or(Denial::InvalidKey)?;
            if modulus_bits < policy.min_rsa_bits {
                return Err(Denial::WeakRsa);
            }
            Ok(VerificationKey::Rsa { modulus_bits })
        }
        ("ed25519", "ed25519-sha256") => {
            // RFC 8032 encodes y little-endian with a sign bit. Exclude
            // y = 0, 1, -1 and noncanonical y >= 2^255 - 19. The verifier
            // still owns point and subgroup validation.
            let mut y: [u8; 32] = key.try_into().map_err(|_| Denial::InvalidKey)?;
            *y.last_mut().ok_or(Denial::InvalidKey)? &= 0x7f;
            if CtOutput::<Sha256>::new(y.into()) == CtOutput::new([0; 32].into())
                || matches!(y.as_slice(), [1, tail @ ..] if tail.iter().all(|&b| b == 0))
                || matches!(y.as_slice(), [0xec..=0xff, middle @ .., 0x7f] if middle.iter().all(|&b| b == 0xff))
            {
                return Err(Denial::InvalidKey);
            }
            Ok(VerificationKey::Ed25519)
        }
        _ => Err(Denial::UnsupportedAlgorithm),
    }
}

// Fixed-depth DER profile. Accept only minimal definite lengths and consume
// every nested byte, including inside the SPKI BIT STRING.
fn der(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let body = input.strip_prefix(&[tag])?;
    let (len, rest) = match body {
        [n @ 0..=127, rest @ ..] => (usize::from(*n), rest),
        [0x81, n @ 128..=255, rest @ ..] => (usize::from(*n), rest),
        [0x82, hi, lo, rest @ ..] if *hi != 0 => {
            (usize::from(u16::from_be_bytes([*hi, *lo])), rest)
        }
        _ => return None,
    };
    rest.split_at_checked(len)
}

fn positive_integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (integer, tail) = der(input, 0x02)?;
    let magnitude = match integer {
        [0, n @ ..] if *n.first()? >= 0x80 => n,
        [1..=127, ..] => integer,
        _ => return None,
    };
    Some((magnitude, tail))
}

fn rsa_bits(key: &[u8]) -> Option<u16> {
    // rsaEncryption OID with explicit NULL parameters.
    const RSA_ALGORITHM: &[u8] = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    let (sequence, []) = der(key, 0x30)? else {
        return None;
    };
    let fields = if let Some(spki) = sequence.strip_prefix(RSA_ALGORITHM) {
        let (bits, []) = der(spki, 0x03)? else {
            return None;
        };
        let (fields, []) = der(bits.strip_prefix(&[0])?, 0x30)? else {
            return None;
        };
        fields
    } else {
        // Bare PKCS#1 RSAPublicKey.
        sequence
    };
    let (n, rest) = positive_integer(fields)?;
    let (e, []) = positive_integer(rest)? else {
        return None;
    };
    if n.last()? & 1 == 0 || e.len() > 8 || e == [1] || e.last()? & 1 == 0 {
        return None;
    }
    u16::try_from(n.len())
        .ok()?
        .checked_mul(8)?
        .checked_sub(u16::try_from(n.first()?.leading_zeros()).ok()?)
        .filter(|&bits| bits <= MAX_RSA_BITS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const TENANT: Scope = Scope(1);
    const DOMAIN: &str = "sender.test";
    // RFC 8032 section 7.1, test 1 (public component).
    const ED: Evidence<'static> = Evidence {
        txt:
            b"v=DKIM1; k=ed25519; h=sha256; s=email; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
        algorithm: "ed25519-sha256",
        identity_domain: None,
    };
    const REVOKE: Evidence<'static> = Evidence {
        txt: b"v=DKIM1; p=;",
        ..ED
    };

    fn guard() -> Result<(KeyLengthFloorGuard<'static>, Owner<'static>), Denial> {
        let owner = Owner::new(DOMAIN, "mail.2026")?;
        let mut guard = KeyLengthFloorGuard::new(TENANT);
        guard.register(TENANT, owner, 100)?;
        Ok((guard, owner))
    }

    fn tlv(tag: u8, data: &[u8]) -> Vec<u8> {
        let mut result = vec![tag];
        match data.len() {
            0..=127 => result.push(data.len() as u8),
            128..=255 => result.extend([0x81, data.len() as u8]),
            n => {
                result.push(0x82);
                result.extend((n as u16).to_be_bytes());
            }
        }
        result.extend(data);
        result
    }

    fn rsa(n: &[u8], e: &[u8]) -> Vec<u8> {
        tlv(0x30, &[tlv(2, n), tlv(2, e)].concat())
    }

    fn spki(key: &[u8]) -> Vec<u8> {
        let mut fields = vec![48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0];
        fields.extend(tlv(3, &[&[0][..], key].concat()));
        tlv(0x30, &fields)
    }

    fn check_rsa(key: &[u8], min_rsa_bits: u16) -> Result<VerificationKey, Denial> {
        let (mut guard, owner) = guard()?;
        let txt = format!("v=DKIM1; p={};", STANDARD.encode(key));
        guard.check(
            TENANT,
            owner,
            Evidence {
                txt: txt.as_bytes(),
                algorithm: "rsa-sha256",
                ..ED
            },
            Policy {
                min_rsa_bits,
                ..Policy::default()
            },
            0,
        )
    }

    #[test]
    fn counts_significant_modulus_bits_inside_pkcs1_and_spki() {
        for (bits, floor) in [
            (512usize, 2048),
            (1024, 2048),
            (2047, 2048),
            (2048, 2048),
            (2048, 2049),
            (2049, 2049),
            (3072, 3072),
            (8192, 8192),
            (8193, 2048),
        ] {
            let mut n = vec![0xff; bits.div_ceil(8)];
            if bits % 8 == 0 {
                n.insert(0, 0);
            } else {
                n[0] >>= 8 - bits % 8;
            }
            let bare = rsa(&n, &[1, 0, 1]);
            let expected = if bits < usize::from(floor) {
                Err(WeakRsa)
            } else if bits > 8192 {
                Err(InvalidKey)
            } else {
                Ok(VerificationKey::Rsa {
                    modulus_bits: bits as u16,
                })
            };
            assert_eq!(check_rsa(&bare, floor), expected);
            assert_eq!(check_rsa(&spki(&bare), floor), expected);
        }
    }

    #[test]
    fn malformed_der_cannot_inflate_strength_or_hide_extra_bytes() {
        let mut n = vec![0xff; 257];
        n[0] = 0;
        let good = rsa(&n, &[3]);
        let mut wrong_algorithm = spki(&good);
        wrong_algorithm[16] ^= 1;
        let mut unused_bit = spki(&good);
        unused_bit[23] = 1;
        let mut even = n.clone();
        even[256] = 2;
        let mut bad_length = good.clone();
        bad_length.splice(1..2, [0x83, 0]);
        for invalid in [
            wrong_algorithm,
            unused_bit,
            bad_length,
            rsa(&n[1..], &[3]),
            rsa(&[&[0][..], &n].concat(), &[3]),
            rsa(&even, &[3]),
            rsa(&n, &[]),
            rsa(&n, &[1]),
            rsa(&n, &[4]),
            rsa(&n, &[0, 3]),
            [good.clone(), vec![0]].concat(),
            spki(&[good.clone(), vec![0]].concat()),
            tlv(0x30, &[tlv(2, &n), tlv(2, &[3]), tlv(2, &[3])].concat()),
        ] {
            assert_eq!(check_rsa(&invalid, 2048), Err(InvalidKey));
        }
        let full = spki(&good);
        for end in 0..full.len() {
            assert_eq!(rsa_bits(&full[..end]), None);
        }
    }

    #[test]
    fn ed25519_requires_raw_key_and_exact_signature_algorithm() -> Result<(), Denial> {
        let (mut guard, owner) = guard()?;
        let policy = Policy::default();
        assert_eq!(
            guard.check(TENANT, owner, ED, policy, 0)?,
            VerificationKey::Ed25519
        );
        let mut identity = [0; 32];
        identity[0] = 1;
        for raw in [
            &[1; 31][..],
            &[0; 32],
            &identity,
            &[0xff; 32],
            &[2; 33],
            &[3; 64],
        ] {
            let txt = format!("k=ed25519; p={}", STANDARD.encode(raw));
            let bad = Evidence {
                txt: txt.as_bytes(),
                ..ED
            };
            assert_eq!(guard.check(TENANT, owner, bad, policy, 1), Err(InvalidKey));
        }
        for algorithm in [
            "rsa-sha1",
            "ed25519-sha1",
            "rsa-sha256",
            "ed25519-sha256\n",
            "",
        ] {
            let bad = Evidence { algorithm, ..ED };
            assert_eq!(
                guard.check(TENANT, owner, bad, policy, 1),
                Err(UnsupportedAlgorithm)
            );
        }
        let strong = rsa(&[&[0][..], &[0xff; 256]].concat(), &[3]);
        for prefix in ["h=sha1;", "h=sha1:sha256;", "h=sha256:sha1;", ""] {
            let txt = format!("{prefix}k=rsa;p={}", STANDARD.encode(&strong));
            let algorithm = if prefix.is_empty() {
                "rsa-sha1"
            } else {
                "rsa-sha256"
            };
            let bad = Evidence {
                txt: txt.as_bytes(),
                algorithm,
                ..ED
            };
            assert_eq!(
                guard.check(TENANT, owner, bad, policy, 1),
                Err(UnsupportedAlgorithm)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_and_malformed_records_without_echoing_inputs() -> Result<(), Denial> {
        let (mut guard, owner) = guard()?;
        for (suffix, expected) in [
            (";p=secret", DuplicateTag),
            (";k=rsa", DuplicateTag),
            (";v=DKIM1", DuplicateTag),
            (";h=sha256", DuplicateTag),
            (";s=*", DuplicateTag),
            (";t=s;t=y", DuplicateTag),
            (";n=note;n=note", DuplicateTag),
            (";P=secret", UnknownTag),
            (";unknown=secret", UnknownTag),
            (";x=9999999", UnknownTag),
            (";t=s:s", InvalidRecord),
            (";t=q", InvalidRecord),
            (";t=y:", InvalidRecord),
            (";;", InvalidRecord),
            (";n=note\n", InvalidRecord),
            (";n=\u{3164}", InvalidRecord),
        ] {
            let txt = [ED.txt, suffix.as_bytes()].concat();
            let bad = Evidence { txt: &txt, ..ED };
            assert_eq!(
                guard.check(TENANT, owner, bad, Policy::default(), 0),
                Err(expected)
            );
        }
        for txt in [
            "v=DKIM1",
            "v=DKIM2;p=YWJj",
            "k=rsa;v=DKIM1;p=YWJj",
            "p=++",
            "s=other;p=YWJj",
            "k=ed25519;p=secret!",
            "p=AB==",
            "p=Zg===",
        ] {
            let bad = Evidence {
                txt: txt.as_bytes(),
                ..ED
            };
            assert!(guard
                .check(TENANT, owner, bad, Policy::default(), 1)
                .is_err());
        }
        let bad = Evidence {
            txt: b"k=ed25519;p=private-marker!",
            ..ED
        };
        let error = guard.check(TENANT, owner, bad, Policy::default(), 2);
        assert_eq!(format!("{error:?}"), "Err(InvalidKey)");
        Ok(())
    }

    #[test]
    fn strict_policy_denies_testing_and_exact_flag_constrains_identity() -> Result<(), Denial> {
        let (mut guard, owner) = guard()?;
        let relaxed = Policy {
            strict: false,
            ..Policy::default()
        };
        for flags in ["y", "y:s", "s : y"] {
            let txt = [ED.txt, b"; t=", flags.as_bytes()].concat();
            let test = Evidence {
                txt: &txt,
                identity_domain: Some("SENDER.test"),
                ..ED
            };
            assert_eq!(
                guard.check(TENANT, owner, test, Policy::default(), 0),
                Err(Testing)
            );
            guard.check(TENANT, owner, test, relaxed, 0)?;
        }
        let sub = Evidence {
            identity_domain: Some("mail.SENDER.test"),
            ..ED
        };
        guard.check(TENANT, owner, sub, Policy::default(), 1)?;
        let txt = [ED.txt, b";t=s"].concat();
        let exact = Evidence { txt: &txt, ..sub };
        assert_eq!(
            guard.check(TENANT, owner, exact, relaxed, 1),
            Err(InvalidIdentity)
        );
        let bad = Evidence {
            identity_domain: Some("notsender.test"),
            ..ED
        };
        assert_eq!(
            guard.check(TENANT, owner, bad, relaxed, 1),
            Err(InvalidIdentity)
        );
        Ok(())
    }

    #[test]
    fn raw_txt_budget_and_policy_bounds_are_exact() -> Result<(), Denial> {
        let (mut guard, owner) = guard()?;
        let policy = Policy::default();
        for invalid in [
            Policy {
                max_txt_bytes: 0,
                ..policy
            },
            Policy {
                max_txt_bytes: MAX_TXT_BYTES + 1,
                ..policy
            },
            Policy {
                min_rsa_bits: 1024,
                ..policy
            },
            Policy {
                min_rsa_bits: 8193,
                ..policy
            },
        ] {
            assert_eq!(
                guard.check(TENANT, owner, ED, invalid, 0),
                Err(InvalidPolicy)
            );
        }
        for max_txt_bytes in [ED.txt.len(), MAX_TXT_BYTES] {
            let mut txt = ED.txt.to_vec();
            txt.resize(max_txt_bytes, b' ');
            let policy = Policy {
                max_txt_bytes,
                ..policy
            };
            let answer = Evidence { txt: &txt, ..ED };
            guard.check(TENANT, owner, answer, policy, 0)?;
            txt.push(b' ');
            let oversized = Evidence { txt: &txt, ..ED };
            assert_eq!(
                guard.check(TENANT, owner, oversized, policy, 0),
                Err(TxtTooLong)
            );
        }
        Ok(())
    }

    #[test]
    fn matching_revocation_precedes_every_nonterminal_check() -> Result<(), Denial> {
        let padded = [vec![b'x'; MAX_TXT_BYTES], b"; p \t= \t;P=bad".to_vec()].concat();
        let duplicate = [ED.txt, b";p="].concat();
        for txt in [REVOKE.txt, &padded, &duplicate, b"\xff;p=;k=unknown", b"p="] {
            for now in [-1, 1, 100, i64::MAX] {
                let (mut guard, owner) = guard()?;
                let same = Owner::new("SENDER.test", "MAIL.2026")?;
                guard.check(TENANT, owner, ED, Policy::default(), 5)?;
                let bad = Policy {
                    max_txt_bytes: 0,
                    ..Policy::default()
                };
                let evidence = Evidence {
                    txt,
                    algorithm: "rsa-sha1",
                    ..ED
                };
                assert_eq!(guard.check(TENANT, same, evidence, bad, now), Err(Revoked));
                assert_eq!(guard.check(TENANT, owner, ED, bad, -1), Err(Revoked));
                assert_eq!(
                    guard.check(TENANT, owner, ED, Policy::default(), 101),
                    Err(Revoked)
                );
                assert_eq!(guard.register(TENANT, same, 200), Err(ReusedOwner));
            }
        }
        Ok(())
    }

    #[test]
    fn expiry_is_exclusive_and_irreversible_even_after_clock_rollback() -> Result<(), Denial> {
        let (mut guard, owner) = guard()?;
        let policy = Policy::default();
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.check(TENANT, owner, ED, policy, now),
                Err(InvalidClock)
            );
        }
        guard.check(TENANT, owner, ED, policy, 99)?;
        assert_eq!(
            guard.check(TENANT, owner, ED, policy, 98),
            Err(ClockRegression)
        );
        assert_eq!(guard.check(TENANT, owner, ED, policy, 100), Err(Expired));
        assert_eq!(guard.check(TENANT, owner, REVOKE, policy, -1), Err(Expired));
        assert_eq!(guard.check(TENANT, owner, ED, policy, 50), Err(Expired));
        assert_eq!(guard.register(TENANT, owner, 101), Err(ReusedOwner));
        Ok(())
    }

    #[test]
    fn owners_are_bounded_dns_names_without_aliases() -> Result<(), Denial> {
        for domain in [
            "",
            "single",
            "x..test",
            "x.test.",
            "-x.test",
            "x-.test",
            "127.1",
            "192.0.2.1",
            "[::1]",
            "x%2etest",
            "xn--a.test",
            "x\u{115f}.test",
        ] {
            assert_eq!(Owner::new(domain, "s").err(), Some(InvalidDomain));
        }
        Owner::new("xn--bcher-kva.test", "a.123")?;
        let label = "x".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "0".repeat(38));
        assert_eq!(format!("{max}._domainkey.{DOMAIN}").len(), 253);
        Owner::new(DOMAIN, &max)?;
        for selector in [
            "",
            ".a",
            "a.",
            "a..b",
            "-a",
            "a-",
            "a_b",
            "a.XN--A",
            "a\t",
            "a\n",
            "a\u{1160}",
            "a\u{ffa0}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{202e}",
            &format!("{label}x"),
            &format!("{max}x"),
        ] {
            assert_eq!(Owner::new(DOMAIN, selector).err(), Some(InvalidSelector));
        }
        Ok(())
    }

    #[test]
    fn no_cross_owner_or_cross_tenant_poisoning_at_capacity() -> Result<(), Denial> {
        let names = (0..MAX_SELECTORS)
            .map(|n| n.to_string())
            .collect::<Vec<_>>();
        let mut guard = KeyLengthFloorGuard::new(TENANT);
        let policy = Policy::default();
        let owner = Owner::new(DOMAIN, "0")?;
        let other = Owner::new("other.test", "0")?;
        for expires in [-1, 0, i64::MAX] {
            assert_eq!(guard.register(TENANT, owner, expires), Err(InvalidExpiry));
        }
        for name in &names {
            guard.register(TENANT, Owner::new(DOMAIN, name)?, 100)?;
        }
        assert_eq!(guard.register(TENANT, other, 100), Err(Capacity));
        assert_eq!(
            guard.check(Scope(2), owner, REVOKE, policy, 0),
            Err(InvalidScope)
        );
        assert_eq!(
            guard.check(TENANT, other, REVOKE, policy, 0),
            Err(UnknownOwner)
        );
        guard.check(TENANT, owner, ED, policy, 99)?;
        assert_eq!(guard.check(TENANT, owner, REVOKE, policy, 0), Err(Revoked));
        assert_eq!(guard.register(TENANT, other, 100), Err(Capacity));
        guard.check(TENANT, Owner::new(DOMAIN, "1")?, ED, policy, 0)?;
        let mut independent = KeyLengthFloorGuard::new(Scope(2));
        independent.register(Scope(2), owner, 100)?;
        independent.check(Scope(2), owner, ED, policy, 0)?;
        let bad_policy = Policy {
            min_rsa_bits: 1024,
            ..policy
        };
        assert_eq!(
            independent.check(Scope(2), owner, ED, bad_policy, 90),
            Err(InvalidPolicy)
        );
        independent.check(Scope(2), owner, ED, policy, 50)?;
        Ok(())
    }
}
