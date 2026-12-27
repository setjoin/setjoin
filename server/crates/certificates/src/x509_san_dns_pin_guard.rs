//! RFC 5280 and RFC 6125/9525 DNS-ID and IP-ID checks for one pinned leaf.
//! Supply the same leaf DER used for path verification and an independently
//! configured reference host. The caller verifies signatures, trust, validity,
//! usage and name constraints and authenticates live status for this issuance.
//! Only DNS and IP SANs are supported. Subject attributes never supply identity.
//!
//! Serialize observations and checks on one guard per binding. Restore durable
//! terminal evidence before first use after restart.
#![forbid(unsafe_code)]

use der::{asn1::AnyRef, Decode, Reader, Tag, TagNumber, Tagged};
use setjoin_authz::{principals::UserPrincipal, ssrf};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::HashSet, net::IpAddr};
use x509_parser::{oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME, x509::X509Version};

pub use crate::x509_name_constraints_guard::{Generation, Status, MAX_SANS};

const MAX_LEAF_BYTES: usize = 64 * 1024;
const MAX_DNS_BYTES: usize = 253;
const MAX_UNIX_SECS: i64 = 253_402_300_799;

/// Only fixed denial codes are printable. Neither inputs nor state expose Debug.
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
    InvalidReference,
    MissingSan,
    InvalidSan,
    DuplicateSan,
    NameMismatch,
    Capacity,
}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::InvalidSan
    }
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    ca_id: i64,
    generation: Generation,
    leaf_spki_sha256: CtOutput<Sha256>,
}

impl Binding {
    /// Pin the SHA-256 of the full DER SubjectPublicKeyInfo independently.
    /// Change generation on every reissue, including when reusing the key.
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

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive combined limit in 1..=MAX_SANS.
    pub max_sans: usize,
}

/// Trusted status and policy for this exact issuance.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

pub struct X509SanDnsPinGuard {
    expected: Binding,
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

impl X509SanDnsPinGuard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            last_now: 0,
        }
    }

    /// Record authenticated evidence even without a clock, policy or principal.
    /// A successful observation alone grants no access.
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

    /// Check before each use. Pass trusted Unix seconds and a bare IP literal
    /// or ASCII DNS host without a root dot, port, wildcard or URI syntax.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        leaf_der: &[u8],
        reference: &str,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, leaf_der, reference, now, |tenant| {
            require_direct_user(user, tenant)
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        leaf_der: &[u8],
        reference: &str,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        authorize(self.expected.tenant_id)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if !(1..=MAX_SANS).contains(&live.policy.max_sans) {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=MAX_LEAF_BYTES).contains(&leaf_der.len()) {
            return Err(Denial::InvalidCertificate);
        }
        let target = Name::reference(reference)?;
        let leaf = crate::certificate::parse(leaf_der).map_err(|_| Denial::InvalidCertificate)?;
        if leaf.version() != X509Version::V3 {
            return Err(Denial::InvalidCertificate);
        }
        if CtOutput::new(Sha256::digest(leaf.public_key().raw)) != self.expected.leaf_spki_sha256 {
            return Err(Denial::BindingMismatch);
        }
        let san = leaf
            .get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)
            .map_err(|_| Denial::InvalidSan)?
            .ok_or(Denial::MissingSan)?;
        if !san.critical && leaf.subject().iter_attributes().next().is_none() {
            return Err(Denial::InvalidSan);
        }
        check_sans(san.value, &target, live.policy.max_sans)?;
        self.last_now = now;
        Ok(())
    }
}

#[derive(Eq, Hash, PartialEq)]
enum Name {
    Dns(String),
    Ip(IpAddr),
}

impl Name {
    fn reference(raw: &str) -> Result<Self, Denial> {
        if raw.len() > MAX_DNS_BYTES || raw.contains('*') {
            return Err(Denial::InvalidReference);
        }
        // std requires four decimal IPv4 octets without leading zeros, even
        // inside IPv6. Numeric aliases must also fail the DNS path below.
        if let Ok(ip) = raw.parse::<IpAddr>() {
            return Ok(Self::Ip(ip.to_canonical()));
        }
        dns(raw).map_err(|error| match error {
            Denial::Capacity => error,
            _ => Denial::InvalidReference,
        })
    }

    fn san(value: AnyRef<'_>) -> Result<Self, Denial> {
        let Tag::ContextSpecific {
            constructed: false,
            number: TagNumber(number),
        } = value.tag()
        else {
            return Err(Denial::InvalidSan);
        };
        let bytes = value.value();
        match number {
            2 => dns(std::str::from_utf8(bytes).map_err(|_| Denial::InvalidSan)?),
            // RFC 5280 iPAddress is exactly 4 or 16 network-order octets.
            7 => {
                let ip = if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
                    IpAddr::from(v4)
                } else {
                    let v6 = <[u8; 16]>::try_from(bytes).map_err(|_| Denial::InvalidSan)?;
                    IpAddr::from(v6).to_canonical()
                };
                Ok(Self::Ip(ip))
            }
            _ => Err(Denial::InvalidSan),
        }
    }

    fn covers(&self, reference: &Self) -> bool {
        match (self, reference) {
            (Self::Dns(pattern), Self::Dns(host)) => match pattern.strip_prefix("*.") {
                Some(base) => host.split_once('.').is_some_and(|(_, rest)| rest == base),
                None => pattern == host,
            },
            (Self::Ip(a), Self::Ip(b)) => a == b,
            _ => false,
        }
    }
}

fn dns(raw: &str) -> Result<Name, Denial> {
    if raw.len() > MAX_DNS_BYTES {
        return Err(Denial::InvalidSan);
    }
    let host = raw.strip_prefix("*.").unwrap_or(raw);
    // ASCII LDH before URL parsing excludes controls, invisibles, escapes,
    // empty labels and any second or partial wildcard.
    if !host.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(Denial::InvalidSan);
    }
    // Require at least two labels after any wildcard. Reject every WHATWG
    // numeric ending before an IPv4 alias can be interpreted as a DNS-ID.
    let (_, last) = host.rsplit_once('.').ok_or(Denial::InvalidSan)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidSan);
    }
    // Use authz's HTTPS authority parser for url::Host::parse semantics
    // (including A-label validation). No resolution or network access.
    const SCHEME: &str = "https://";
    let mut name = String::new();
    name.try_reserve_exact(SCHEME.len() + MAX_DNS_BYTES)
        .map_err(|_| Denial::Capacity)?;
    name.push_str(SCHEME);
    name.push_str(host);
    if !ssrf::valid_url(&name) {
        return Err(Denial::InvalidSan);
    }
    name.clear();
    name.push_str(raw);
    name.make_ascii_lowercase();
    Ok(Name::Dns(name))
}

fn check_sans(der: &[u8], target: &Name, limit: usize) -> Result<(), Denial> {
    // Read the complete extension, including any entries after a match.
    // Reject trailing DER and unsupported GeneralName forms.
    AnyRef::from_der(der)?.sequence(|reader| {
        let mut seen = HashSet::new();
        seen.try_reserve(limit).map_err(|_| Denial::Capacity)?;
        let mut matched = false;
        while !reader.is_finished() {
            if seen.len() >= limit {
                return Err(Denial::InvalidSan);
            }
            let name = Name::san(AnyRef::decode(reader)?)?;
            matched |= name.covers(target);
            if !seen.insert(name) {
                return Err(Denial::DuplicateSan);
            }
        }
        if seen.is_empty() {
            return Err(Denial::InvalidSan);
        }
        if !matched {
            return Err(Denial::NameMismatch);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_signed::{generate, CertificateParams};
    use der::Encode;
    use Denial::*;

    const GEN: Generation = Generation(2);
    const PIN: [u8; 32] = [7; 32];
    const HOST: &str = "mail.example.com";
    const IP: &[u8] = &[192, 0, 2, 1];

    fn binding(pin: [u8; 32]) -> Binding {
        Binding::new(1, 3, GEN, pin).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: Policy { max_sans: MAX_SANS },
        }
    }

    fn direct(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    fn leaf(names: &[&str], addresses: &[&str]) -> (Vec<u8>, Binding) {
        let mut params = CertificateParams::new(1, 1000);
        params.common_name = Some(HOST);
        params.dns_names = names;
        params.ip_addresses = addresses;
        let der = generate(&params).unwrap().certificate_der;
        let cert = crate::certificate::parse(&der).unwrap();
        let pin = Sha256::digest(cert.public_key().raw);
        (der, binding(pin.into()))
    }

    fn extension(names: &[(u32, &[u8])]) -> Vec<u8> {
        let mut encoded = Vec::new();
        for &(number, bytes) in names {
            let tag = Tag::ContextSpecific {
                constructed: false,
                number: TagNumber(number),
            };
            encoded.extend(AnyRef::new(tag, bytes).unwrap().to_der().unwrap());
        }
        AnyRef::new(Tag::Sequence, &encoded)
            .unwrap()
            .to_der()
            .unwrap()
    }

    fn verify(names: &[(u32, &[u8])], host: &str) -> Result<(), Denial> {
        check_sans(&extension(names), &Name::reference(host)?, MAX_SANS)
    }

    #[test]
    fn refuses_invalid_authority_and_zero_pins() {
        for result in [
            Binding::new(0, 3, GEN, PIN),
            Binding::new(1, -1, GEN, PIN),
            Binding::new(1, 3, Generation(0), PIN),
            Binding::new(1, 3, GEN, [0; 32]),
        ] {
            assert!(matches!(result, Err(InvalidBinding)));
        }
    }

    #[test]
    fn every_binding_component_is_checked_before_reading_or_setting_a_latch() {
        let expected = binding(PIN);
        let mut guard = X509SanDnsPinGuard::new(expected.clone());
        let mut changed = PIN;
        changed[31] ^= 1;
        let others = [
            Binding::new(2, 3, GEN, PIN).unwrap(),
            Binding::new(1, 4, GEN, PIN).unwrap(),
            Binding::new(1, 3, Generation(3), PIN).unwrap(),
            binding(changed),
        ];
        for other in &others {
            assert_eq!(guard.observe(other, Status::Revoked), Err(BindingMismatch));
        }
        assert_eq!(guard.observe(&expected, Status::Unknown), Err(Unknown));
        assert_eq!(guard.observe(&expected, Status::Good), Ok(()));
        assert_eq!(
            guard.observe(&expected, Status::Compromised),
            Err(Compromised)
        );
        for other in &others {
            assert_eq!(guard.observe(other, Status::Good), Err(BindingMismatch));
        }
    }

    #[test]
    fn terminal_evidence_latches_before_authorization_clock_policy_and_parsing() {
        let expected = binding(PIN);
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let mut guard = X509SanDnsPinGuard::new(expected.clone());
            let invalid = Live {
                status,
                policy: Policy { max_sans: 0 },
                ..live(&expected)
            };
            assert_eq!(
                guard.evaluate(invalid, &[], "", -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&expected, Status::Unknown), Err(reason));
            assert_eq!(
                guard.evaluate(live(&expected), &[], "", i64::MAX, direct),
                Err(reason)
            );
            let mut restored = X509SanDnsPinGuard::new(expected.clone());
            assert_eq!(restored.observe(&expected, status), Err(reason));
            assert_eq!(restored.observe(&expected, Status::Good), Err(reason));
        }
    }

    #[test]
    fn only_successful_checks_advance_the_clock() {
        let (der, expected) = leaf(&[HOST], &["192.0.2.1"]);
        let mut guard = X509SanDnsPinGuard::new(expected.clone());
        let mut current = live(&expected);
        current.policy.max_sans = 2;
        assert_eq!(guard.evaluate(current, &der, HOST, 0, direct), Ok(()));
        assert_eq!(
            guard.evaluate(current, &der, "192.0.2.1", 2, direct),
            Ok(())
        );
        for now in [-1, 1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(current, &der, HOST, now, direct),
                Err(InvalidClock)
            );
        }
        for max_sans in [0, MAX_SANS + 1, usize::MAX] {
            let invalid = Live {
                policy: Policy { max_sans },
                ..current
            };
            assert_eq!(
                guard.evaluate(invalid, &der, HOST, MAX_UNIX_SECS, direct),
                Err(InvalidPolicy)
            );
        }
        let small = Live {
            policy: Policy { max_sans: 1 },
            ..current
        };
        assert_eq!(
            guard.evaluate(small, &der, HOST, 30, direct),
            Err(InvalidSan)
        );
        assert_eq!(
            guard.evaluate(current, &der, HOST, 30, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        assert_eq!(
            guard.evaluate(current, &der, "other.example.com", 30, direct),
            Err(NameMismatch)
        );
        assert_eq!(guard.evaluate(current, &der, HOST, 2, direct), Ok(()));
    }

    #[test]
    fn only_the_pinned_leaf_san_can_satisfy_a_reference() {
        let (cn_only, cn_pin) = leaf(&[], &[]);
        let mut guard = X509SanDnsPinGuard::new(cn_pin.clone());
        assert_eq!(
            guard.evaluate(live(&cn_pin), &cn_only, HOST, 10, direct),
            Err(MissingSan)
        );
        let (der, expected) = leaf(&["*.other.example.com"], &[]);
        let mut guard = X509SanDnsPinGuard::new(expected.clone());
        let current = live(&expected);
        assert_eq!(
            guard.evaluate(current, &der, HOST, 10, direct),
            Err(NameMismatch)
        );
        let target = "server.other.example.com";
        assert_eq!(guard.evaluate(current, &der, target, 10, direct), Ok(()));
        let (substitute, _) = leaf(&[target], &[]);
        assert_eq!(
            guard.evaluate(current, &substitute, target, 10, direct),
            Err(BindingMismatch)
        );
        for invalid in [&[][..], &[0x30, 0], &vec![0; MAX_LEAF_BYTES + 1]] {
            assert_eq!(
                guard.evaluate(current, invalid, HOST, 10, direct),
                Err(InvalidCertificate)
            );
        }
    }

    #[test]
    fn dns_matching_is_case_insensitive_and_wildcards_cover_one_label_only() {
        let wildcard: &[(u32, &[u8])] = &[(2, b"*.Example.COM")];
        assert_eq!(verify(wildcard, "MAIL.example.com"), Ok(()));
        assert_eq!(verify(&[(2, b"MAIL.EXAMPLE.COM")], HOST), Ok(()));
        assert_eq!(
            verify(&[(2, HOST.as_bytes())], "a.mail.example.com"),
            Err(NameMismatch)
        );
        for host in [
            "example.com",
            "a.b.example.com",
            "mail.badexample.com",
            "192.0.2.1",
        ] {
            assert_eq!(verify(wildcard, host), Err(NameMismatch));
        }
        for pattern in ["*.com", "*.*.a.com", "f*.a.com", "a.*.com", "*", "*..a.com"] {
            assert_eq!(verify(&[(2, pattern.as_bytes())], HOST), Err(InvalidSan));
        }
        assert_eq!(verify(wildcard, "*.example.com"), Err(InvalidReference));
    }

    #[test]
    fn ip_ids_require_network_octets_and_compare_canonically() {
        let mapped = "::ffff:192.0.2.1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let v6 = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        assert_eq!(verify(&[(7, IP)], "::ffff:c000:201"), Ok(()));
        assert_eq!(verify(&[(7, &mapped)], "192.0.2.1"), Ok(()));
        assert_eq!(verify(&[(7, &v6)], "2001:0DB8:0:0:0:0:0:1"), Ok(()));
        assert_eq!(verify(&[(7, IP)], "192.0.2.2"), Err(NameMismatch));
        assert_eq!(verify(&[(7, IP)], HOST), Err(NameMismatch));
        assert_eq!(
            verify(&[(7, IP), (7, &mapped)], "192.0.2.1"),
            Err(DuplicateSan)
        );
        assert_eq!(verify(&[(7, b"192.0.2.1")], "192.0.2.1"), Err(InvalidSan));
        assert_eq!(verify(&[(2, b"192.0.2.1")], "192.0.2.1"), Err(InvalidSan));
    }

    #[test]
    fn raw_ip_aliases_never_fall_back_to_dns() {
        for raw in [
            "192.0.02.1",
            "192.0.2.01",
            "0300.0.2.1",
            "192.513",
            "3221225985",
            "0xC0000201",
            "0xC0.0.2.0X1",
            "192.0.2.1.",
            "::ffff:192.0.02.1",
            "[2001:db8::1]",
            "2001:db8::1%eth0",
            "192.0.2.1:443",
        ] {
            assert_eq!(verify(&[(7, IP)], raw), Err(InvalidReference));
            assert_eq!(verify(&[(2, raw.as_bytes())], HOST), Err(InvalidSan));
        }
    }

    #[test]
    fn dns_rejects_controls_invisibles_and_authority_syntax_on_both_sides() {
        for ch in [
            '\0',
            '\t',
            '\n',
            '\x0c',
            '\r',
            '\x7f',
            '\u{85}',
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
            let raw = format!("ma{ch}il.example.com");
            assert_eq!(verify(&[(2, HOST.as_bytes())], &raw), Err(InvalidReference));
            assert_eq!(verify(&[(2, raw.as_bytes())], HOST), Err(InvalidSan));
        }
        for raw in [
            "",
            " example.com",
            "example.com.",
            ".example.com",
            "a..example.com",
            "-x.example.com",
            "x-.example.com",
            "name_ex.example.com",
            "xn--a.example.com",
            "https://example.com",
            "a@example.com",
            "a.example.com:443",
            "%61.example.com",
        ] {
            assert_eq!(verify(&[(2, raw.as_bytes())], HOST), Err(InvalidSan));
            assert_eq!(verify(&[(2, HOST.as_bytes())], raw), Err(InvalidReference));
        }
    }

    #[test]
    fn a_match_cannot_hide_duplicates_unsupported_forms_or_malformed_der() {
        let first = (2, HOST.as_bytes());
        assert_eq!(verify(&[], HOST), Err(InvalidSan));
        assert_eq!(
            verify(&[first, (2, b"Mail.Example.Com")], HOST),
            Err(DuplicateSan)
        );
        assert_eq!(
            verify(&[(2, b"*.EXAMPLE.COM"), (2, b"*.example.com")], HOST),
            Err(DuplicateSan)
        );
        for bad in [
            (2, b"".as_slice()),
            (2, b"\xff"),
            (7, &[1, 2, 3]),
            (6, b"https://example.com"),
        ] {
            assert_eq!(verify(&[first, bad], HOST), Err(InvalidSan));
        }
        let mut trailing = extension(&[first]);
        trailing.push(0);
        assert_eq!(
            check_sans(&trailing, &Name::reference(HOST).unwrap(), MAX_SANS),
            Err(InvalidSan)
        );
    }

    #[test]
    fn name_and_count_ceilings_are_inclusive() {
        let label = "a".repeat(63);
        let host = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(host.len(), MAX_DNS_BYTES);
        assert_eq!(verify(&[(2, host.as_bytes())], &host), Ok(()));
        for raw in [
            format!("{host}b"),
            format!("a{label}.com"),
            format!("*.{host}"),
        ] {
            assert_eq!(verify(&[(2, raw.as_bytes())], HOST), Err(InvalidSan));
        }
        let hosts: Vec<_> = (0..MAX_SANS).map(|n| format!("{n}.example.com")).collect();
        let mut names: Vec<_> = hosts.iter().map(|s| (2, s.as_bytes())).collect();
        assert_eq!(verify(&names, "0.example.com"), Ok(()));
        names.push((7, IP));
        assert_eq!(verify(&names, "0.example.com"), Err(InvalidSan));
    }
}
