//! RFC 5280 §4.2.1.10 checks for one authenticated CA generation. Apply each
//! issuing CA's extension separately to every applicable subordinate certificate.
//! The path verifier owns DER, signatures, criticality and the self-issued exception.
//! Supply the complete extension and all names, including a nonempty subject DN
//! and any subject email addresses required by §4.2.1.10. Reject truncated,
//! duplicate or empty extension fields during decoding. Never drop unknown forms.
//! Reject non-contiguous IP masks before converting them to CIDR.
//!
//! This profile accepts ASCII DNS labels, dot-atom mailboxes (both parts
//! case-insensitive), absolute URIs with a DNS authority and single-valued
//! printable ASCII RDNs. A leading dot requires at least one additional label.
//! Without it, DNS bases include descendants, mailbox and URI hosts are exact.
//!
//! Serialize checks and trusted observations on the same guard. Restore durable
//! terminal events before use after restart. Passing this check grants no trust.
#![forbid(unsafe_code)]

use setjoin_authz::{principals::UserPrincipal, ssrf};
use sha2::{digest::CtOutput, Sha256};
use std::net::IpAddr;

pub use crate::ocsp_responder_pin_guard::Generation;

pub const MAX_CONSTRAINTS: usize = 256;
pub const MAX_SANS: usize = 256;
const MAX_UNIX_SECS: i64 = 253_402_300_799;

/// Only fixed denial codes are printable. Inputs and guard state omit Debug.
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
    InvalidName,
    Capacity,
    Excluded,
    NotPermitted,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    ca_id: i64,
    generation: Generation,
    ca_spki_sha256: CtOutput<Sha256>,
}

impl Binding {
    /// Pin the SHA-256 of the complete DER SubjectPublicKeyInfo independently.
    pub fn new(
        tenant_id: i64,
        ca_id: i64,
        generation: Generation,
        ca_spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let pin = CtOutput::<Sha256>::new(ca_spki_sha256.into());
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
            ca_spki_sha256: pin,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.ca_id == other.ca_id)
            & (self.generation == other.generation)
            & (self.ca_spki_sha256 == other.ca_spki_sha256)
    }
}

#[derive(Clone, Copy)]
pub enum Status {
    Good,
    Unknown,
    Revoked,
    Compromised,
}

/// Strict directoryName profile. Use single-valued RDNs in ASN.1 sequence
/// order (root first), never a split or reversed display string.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Attribute {
    Country,
    State,
    Locality,
    Organization,
    OrganizationalUnit,
    CommonName,
}

#[derive(Clone, Copy)]
pub struct Rdn<'a> {
    pub attribute: Attribute,
    pub value: &'a str,
}

/// IP bases use network/prefix CIDR, IP names use bare literals. URI bases
/// are DNS hosts, URI names are absolute. Project unsupported encodings,
/// attributes, multivalued RDNs and unknown GeneralNames as Unsupported.
#[derive(Clone, Copy)]
pub enum Name<'a> {
    Dns(&'a str),
    Ip(&'a str),
    Rfc822(&'a str),
    Uri(&'a str),
    Directory(&'a [Rdn<'a>]),
    Unsupported,
}

#[derive(Clone, Copy)]
pub struct Subtree<'a> {
    pub base: Name<'a>,
    pub minimum: u32,
    pub maximum: Option<u32>,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Combined inclusive limit across both lists.
    pub max_constraints: usize,
    /// Inclusive limit across all supplied names, including subject names.
    pub max_sans: usize,
    pub permitted: &'a [Subtree<'a>],
    pub excluded: &'a [Subtree<'a>],
}

/// Trusted current CA record. Bind its constraints to this exact generation.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy<'a>,
}

pub struct X509NameConstraintsGuard {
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

impl X509NameConstraintsGuard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            last_now: 0,
        }
    }

    /// Record authenticated evidence even without a clock, policy or actor.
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

    /// Use trusted Unix seconds and the sealed current tenant principal.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        names: &[Name<'_>],
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, names, now, |tenant| require_direct_user(user, tenant))
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        names: &[Name<'_>],
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        authorize(self.expected.tenant_id)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        live.policy.check(names)?;
        self.last_now = now;
        Ok(())
    }
}

impl Policy<'_> {
    fn check(self, names: &[Name<'_>]) -> Result<(), Denial> {
        let count = self
            .permitted
            .len()
            .checked_add(self.excluded.len())
            .ok_or(Denial::InvalidPolicy)?;
        if !(1..=MAX_CONSTRAINTS).contains(&self.max_constraints)
            || !(1..=MAX_SANS).contains(&self.max_sans)
            || !(1..=self.max_constraints).contains(&count)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(1..=self.max_sans).contains(&names.len()) {
            return Err(Denial::InvalidName);
        }

        // Validate even constraints for forms absent from this certificate.
        let mut rules = Vec::new();
        rules
            .try_reserve_exact(count)
            .map_err(|_| Denial::Capacity)?;
        for rule in self.excluded.iter().chain(self.permitted) {
            if rule.minimum != 0 || rule.maximum.is_some() {
                return Err(Denial::InvalidPolicy);
            }
            let base = parse(rule.base, true).map_err(|error| match error {
                Denial::Capacity => error,
                _ => Denial::InvalidPolicy,
            })?;
            rules.push(base);
        }
        let (excluded, permitted) = rules
            .split_at_checked(self.excluded.len())
            .ok_or(Denial::InvalidPolicy)?;
        let mut parsed = Vec::new();
        parsed
            .try_reserve_exact(names.len())
            .map_err(|_| Denial::Capacity)?;
        let denied =
            |name: &Parsed<'_>| excluded.iter().any(|base| base.covers(name) == Some(true));
        for &raw in names {
            let mut name = parse(raw, false)?;
            // A mapped SAN must survive IPv6 exclusions on its original
            // encoding and IPv4 exclusions on its canonical address.
            if let Parsed::Ip(ip, _) = &name {
                let canonical = ip.to_canonical();
                if canonical != *ip {
                    if denied(&name) {
                        return Err(Denial::Excluded);
                    }
                    name = Parsed::Ip(canonical, u128::MAX);
                }
            }
            if denied(&name) {
                return Err(Denial::Excluded);
            }
            parsed.push(name);
        }

        // Exclusions across the entire certificate precede any allow decision.
        // Within a form, one match suffices. Unmentioned forms are unrestricted.
        for name in parsed {
            let mut matches = permitted
                .iter()
                .filter_map(|base| base.covers(&name))
                .peekable();
            if matches.peek().is_some() && !matches.any(|hit| hit) {
                return Err(Denial::NotPermitted);
            }
        }
        Ok(())
    }
}

enum Parsed<'a> {
    Dns(&'a str),
    Ip(IpAddr, u128),
    Mail(Option<&'a str>, &'a str),
    Uri(&'a str),
    Directory(&'a [Rdn<'a>]),
}

impl Parsed<'_> {
    /// None means the rule applies to a different GeneralName form.
    fn covers(&self, name: &Self) -> Option<bool> {
        Some(match (self, name) {
            (Self::Dns(base), Self::Dns(host)) => domain_matches(base, host, true),
            (Self::Uri(base), Self::Uri(host)) => domain_matches(base, host, false),
            (Self::Mail(local, base), Self::Mail(Some(user), host)) => {
                local.is_none_or(|value| value.eq_ignore_ascii_case(user))
                    && domain_matches(base, host, false)
            }
            (Self::Ip(net, mask), Self::Ip(ip, _)) => {
                net.is_ipv4() == ip.is_ipv4() && bits(*ip) & mask == bits(*net)
            }
            (Self::Directory(base), Self::Directory(dn)) => {
                base.len() <= dn.len()
                    && base.iter().zip(*dn).all(|(a, b)| {
                        a.attribute == b.attribute && a.value.eq_ignore_ascii_case(b.value)
                    })
            }
            _ => return None,
        })
    }
}

fn parse(name: Name<'_>, subtree: bool) -> Result<Parsed<'_>, Denial> {
    use Denial::InvalidName;
    match name {
        Name::Dns(raw) => Ok(Parsed::Dns(domain(raw, subtree)?)),
        Name::Uri(raw) => {
            let host = if subtree {
                domain(raw, true)?
            } else {
                uri_host(raw)?
            };
            Ok(Parsed::Uri(host))
        }
        Name::Ip(raw) => parse_ip(raw, subtree),
        Name::Rfc822(raw) => {
            if raw.len() > 254 {
                return Err(InvalidName);
            }
            match raw.split_once('@') {
                Some((local, host))
                    if local.len() <= 64
                        && local.split('.').all(|atom| {
                            !atom.is_empty()
                                && atom.bytes().all(|b| {
                                    b.is_ascii_alphanumeric()
                                        || b"!#$%&'*+-/=?^_{}|~\x60".contains(&b)
                                })
                        }) =>
                {
                    Ok(Parsed::Mail(Some(local), domain(host, false)?))
                }
                None if subtree => Ok(Parsed::Mail(None, domain(raw, true)?)),
                _ => Err(InvalidName),
            }
        }
        Name::Directory(rdns) => {
            if !(1..=32).contains(&rdns.len())
                || rdns.iter().any(|rdn| {
                    let value = rdn.value;
                    !(1..=128).contains(&value.len())
                        || value.starts_with(' ')
                        || value.ends_with(' ')
                        || value.contains("  ")
                        || !value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
                        || (rdn.attribute == Attribute::Country
                            && (value.len() != 2
                                || !value.bytes().all(|b| b.is_ascii_alphabetic())))
                })
            {
                return Err(InvalidName);
            }
            Ok(Parsed::Directory(rdns))
        }
        Name::Unsupported => Err(InvalidName),
    }
}

fn domain(raw: &str, subtree: bool) -> Result<&str, Denial> {
    let host = if subtree {
        raw.strip_prefix('.').unwrap_or(raw)
    } else {
        raw
    };
    if host.len() > 253
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Denial::InvalidName);
    }
    // Reject every WHATWG numeric ending before the special-host parser
    // can reinterpret a shortened, octal or hexadecimal IPv4 spelling.
    let last = host.rsplit('.').next().ok_or(Denial::InvalidName)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidName);
    }
    // As in crl_size_fetch_guard, reach the url::Host::parse implementation
    // via authz's HTTPS parser. No DNS lookup or network access occurs.
    let mut probe = String::new();
    probe
        .try_reserve_exact(253 + "https://".len())
        .map_err(|_| Denial::Capacity)?;
    probe.push_str("https://");
    probe.push_str(host);
    if !ssrf::valid_url(&probe) {
        return Err(Denial::InvalidName);
    }
    Ok(raw)
}

fn domain_matches(base: &str, host: &str, dns: bool) -> bool {
    let suffix = base.strip_prefix('.');
    let domain = suffix.unwrap_or(base);
    if host.eq_ignore_ascii_case(domain) {
        return suffix.is_none();
    }
    (dns || suffix.is_some())
        && host
            .len()
            .checked_sub(domain.len())
            .and_then(|offset| host.split_at_checked(offset))
            .is_some_and(|(prefix, tail)| {
                prefix.ends_with('.') && tail.eq_ignore_ascii_case(domain)
            })
}

fn uri_host(raw: &str) -> Result<&str, Denial> {
    use Denial::InvalidName;
    if raw.len() > 2048
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?@!$&'()*+,;=%".contains(&b))
    {
        return Err(InvalidName);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(InvalidName)?;
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return Err(InvalidName);
    }
    for escape in rest.split('%').skip(1) {
        let pair = escape.get(..2).ok_or(InvalidName)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit())
            || !matches!(u8::from_str_radix(pair, 16), Ok(0x20..=0x5b | 0x5d..=0x7e))
        {
            return Err(InvalidName);
        }
    }
    let authority = rest.split(['/', '?']).next().ok_or(InvalidName)?;
    let host = match authority.split_once(':') {
        Some((host, port))
            if port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|n| n != 0) =>
        {
            host
        }
        Some(_) => return Err(InvalidName),
        None => authority,
    };
    if !host.contains('.') {
        return Err(InvalidName);
    }
    domain(host, false)
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u128::from(ip.to_bits()),
        IpAddr::V6(ip) => ip.to_bits(),
    }
}

fn parse_ip(raw: &str, subtree: bool) -> Result<Parsed<'_>, Denial> {
    use Denial::InvalidName;
    if raw.len() > 49 {
        return Err(InvalidName);
    }
    // std rejects non-decimal, shortened and zero-padded IPv4 components,
    // including embedded IPv4. Retain the original SAN for IPv6 exclusions.
    if !subtree {
        return Ok(Parsed::Ip(raw.parse().map_err(|_| InvalidName)?, u128::MAX));
    }
    let (address, prefix) = raw.split_once('/').ok_or(InvalidName)?;
    if (prefix.len() > 1 && prefix.starts_with('0')) || !prefix.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(InvalidName);
    }
    let prefix = prefix.parse::<u32>().map_err(|_| InvalidName)?;
    let ip = address.parse::<IpAddr>().map_err(|_| InvalidName)?;
    let width: u32 = if ip.is_ipv4() { 32 } else { 128 };
    let host_bits = width.checked_sub(prefix).ok_or(InvalidName)?;
    let ip = ip.to_canonical();
    if ip.is_ipv4() && host_bits > 32 {
        return Err(InvalidName);
    }
    let mask = if host_bits == 128 {
        0
    } else {
        u128::MAX.checked_shl(host_bits).ok_or(InvalidName)?
    };
    if bits(ip) & !mask != 0 {
        return Err(InvalidName);
    }
    Ok(Parsed::Ip(ip, mask))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Name::*;

    const GEN: Generation = Generation(2);
    const PIN: [u8; 32] = [7; 32];
    const NAMES: &[Name<'_>] = &[Dns("mail.example.com")];
    const POLICY: Policy<'_> = Policy {
        max_constraints: MAX_CONSTRAINTS,
        max_sans: MAX_SANS,
        permitted: &[rule(Dns("example.com"))],
        excluded: &[],
    };

    const fn rule(base: Name<'_>) -> Subtree<'_> {
        Subtree {
            base,
            minimum: 0,
            maximum: None,
        }
    }

    fn binding() -> Binding {
        Binding::new(1, 3, GEN, PIN).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: POLICY,
        }
    }

    fn direct(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    fn permits(base: Name<'_>, name: Name<'_>) -> Result<(), Denial> {
        Policy {
            permitted: &[rule(base)],
            ..POLICY
        }
        .check(&[name])
    }

    #[test]
    fn reject_unbound_authority() {
        for invalid in [
            Binding::new(0, 3, GEN, PIN),
            Binding::new(1, -1, GEN, PIN),
            Binding::new(1, 3, Generation(0), PIN),
            Binding::new(1, 3, GEN, [0; 32]),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
    }

    #[test]
    fn wrong_scope_neither_sets_nor_reads_a_latch() {
        let expected = binding();
        let mut guard = X509NameConstraintsGuard::new(expected.clone());
        let others = [
            Binding::new(2, 3, GEN, PIN).unwrap(),
            Binding::new(1, 4, GEN, PIN).unwrap(),
            Binding::new(1, 3, Generation(3), PIN).unwrap(),
            Binding::new(1, 3, GEN, [8; 32]).unwrap(),
        ];
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::Compromised),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.evaluate(live(&expected), NAMES, 0, direct), Ok(()));
        assert_eq!(guard.observe(&expected, Status::Revoked), Err(Revoked));
        for other in &others {
            assert_eq!(guard.observe(other, Status::Good), Err(BindingMismatch));
        }
    }

    #[test]
    fn terminal_evidence_precedes_every_admission_check() {
        let ca = binding();
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let mut guard = X509NameConstraintsGuard::new(ca.clone());
            let invalid = Live {
                status,
                policy: Policy {
                    max_sans: 0,
                    ..POLICY
                },
                ..live(&ca)
            };
            assert_eq!(guard.evaluate(invalid, &[], -1, |_| panic!()), Err(reason));
            assert_eq!(guard.observe(&ca, Status::Unknown), Err(reason));
            assert_eq!(guard.evaluate(live(&ca), NAMES, 12, direct), Err(reason));
            let mut restored = X509NameConstraintsGuard::new(ca.clone());
            assert_eq!(restored.observe(&ca, status), Err(reason));
            assert_eq!(
                restored.evaluate(live(&ca), NAMES, i64::MAX, direct),
                Err(reason)
            );
        }
    }

    #[test]
    fn only_accepted_checks_advance_the_clock() {
        let ca = binding();
        let mut guard = X509NameConstraintsGuard::new(ca.clone());
        let current = live(&ca);
        assert_eq!(guard.observe(&ca, Status::Unknown), Err(Unknown));
        assert_eq!(guard.evaluate(current, NAMES, 1, direct), Ok(()));
        for now in [-1, 0, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(current, NAMES, now, direct),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.evaluate(current, NAMES, 100, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        for policy in [
            Policy {
                max_sans: 0,
                ..POLICY
            },
            Policy {
                max_sans: MAX_SANS + 1,
                ..POLICY
            },
            Policy {
                max_constraints: 0,
                ..POLICY
            },
            Policy {
                max_constraints: usize::MAX,
                ..POLICY
            },
            Policy {
                permitted: &[],
                ..POLICY
            },
            Policy {
                excluded: &[rule(Ip("192.0.2.0/33"))],
                ..POLICY
            },
        ] {
            let invalid = Live { policy, ..current };
            assert_eq!(
                guard.evaluate(invalid, NAMES, MAX_UNIX_SECS, direct),
                Err(InvalidPolicy)
            );
            assert_eq!(guard.evaluate(current, NAMES, 1, direct), Ok(()));
        }
        assert_eq!(
            guard.evaluate(current, NAMES, MAX_UNIX_SECS, direct),
            Ok(())
        );
    }

    #[test]
    fn enforce_inclusive_combined_limits_and_reject_unsupported_rules() {
        let policy = Policy {
            max_sans: 1,
            max_constraints: 1,
            ..POLICY
        };
        assert_eq!(policy.check(NAMES), Ok(()));
        assert_eq!(policy.check(&[]), Err(InvalidName));
        assert_eq!(policy.check(&[Dns("example.com"); 2]), Err(InvalidName));
        assert_eq!(
            Policy {
                excluded: &[rule(Dns("example.org"))],
                ..policy
            }
            .check(NAMES),
            Err(InvalidPolicy)
        );
        let full = [rule(Dns("example.com")); MAX_CONSTRAINTS];
        let names = [Dns("example.com"); MAX_SANS];
        assert_eq!(
            Policy {
                permitted: &full,
                ..POLICY
            }
            .check(&names),
            Ok(())
        );
        assert_eq!(
            POLICY.check(&[Dns("example.com"); MAX_SANS + 1]),
            Err(InvalidName)
        );
        for invalid in [
            rule(Unsupported),
            Subtree {
                minimum: 1,
                ..rule(Dns("example.com"))
            },
            Subtree {
                maximum: Some(0),
                ..rule(Dns("example.com"))
            },
        ] {
            assert_eq!(
                Policy {
                    excluded: &[invalid],
                    ..POLICY
                }
                .check(NAMES),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(POLICY.check(&[Unsupported]), Err(InvalidName));
    }

    #[test]
    fn all_exclusions_precede_any_permission_failure() {
        let policy = Policy {
            permitted: &[rule(Dns("example.org")), rule(Dns("example.com"))],
            excluded: &[rule(Dns(".blocked.example.com")), rule(Ip("192.0.2.0/24"))],
            ..POLICY
        };
        let outside = Dns("example.net");
        let inside = Dns("a.blocked.example.com");
        assert_eq!(policy.check(&[outside, inside]), Err(Excluded));
        assert_eq!(policy.check(&[inside, outside]), Err(Excluded));
        assert_eq!(policy.check(&[outside, Ip("192.0.2.1")]), Err(Excluded));
        assert_eq!(
            policy.check(&[outside, Dns("example.com")]),
            Err(NotPermitted)
        );
        assert_eq!(
            policy.check(&[Dns("blocked.example.com"), Ip("2001:db8::1")]),
            Ok(())
        );
    }

    #[test]
    fn dns_requires_whole_labels_and_distinguishes_the_apex() {
        for base in ["example.com", ".example.com"] {
            assert_eq!(permits(Dns(base), Dns("A.b.EXAMPLE.COM")), Ok(()));
            for other in ["evilexample.com", "example.com.evil", "com"] {
                assert_eq!(permits(Dns(base), Dns(other)), Err(NotPermitted));
            }
        }
        assert_eq!(
            permits(Dns(".example.com"), Dns("example.com")),
            Err(NotPermitted)
        );
        assert_eq!(permits(Dns("EXAMPLE.COM"), Dns("example.com")), Ok(()));
        for name in [
            "",
            ".example.com",
            "x..example.com",
            "example.com.",
            "*.example.com",
            "-x.example.com",
            "x-.example.com",
            "x_.example.com",
            "xn--.example.com",
            &format!("{}.example.com", "a".repeat(64)),
            &"a.".repeat(128),
        ] {
            assert_eq!(POLICY.check(&[Dns(name)]), Err(InvalidName));
        }
        assert_eq!(
            permits(Dns("..example.com"), Dns("example.com")),
            Err(InvalidPolicy)
        );
    }

    #[test]
    fn numeric_lookalikes_never_become_dns_or_ip_names() {
        for value in [
            "192.0.2.001",
            "192.0.513",
            "3221225985",
            "0300.0.2.1",
            "0Xc0.0.2.1",
            "0xc0000201",
            "192.0.2.1.",
            "192.0.2.1%00",
        ] {
            for name in [Dns(value), Ip(value), Uri(&format!("https://{value}/"))] {
                assert_eq!(POLICY.check(&[name]), Err(InvalidName));
            }
            assert_eq!(
                permits(Ip(&format!("{value}/32")), Ip("192.0.2.1")),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(POLICY.check(&[Dns("192.0.2.1")]), Err(InvalidName));
        assert_eq!(POLICY.check(&[Ip("::ffff:192.0.2.001")]), Err(InvalidName));
    }

    #[test]
    fn cidr_masks_are_checked_per_family_and_mapped_ipv4_cannot_escape() {
        let deny_ipv6 = Policy {
            permitted: &[rule(Ip("192.0.2.0/24"))],
            excluded: &[rule(Ip("::/0"))],
            ..POLICY
        };
        assert_eq!(deny_ipv6.check(&[Ip("192.0.2.1")]), Ok(()));
        assert_eq!(deny_ipv6.check(&[Ip("::ffff:192.0.2.1")]), Err(Excluded));
        for (cidr, inside, outside) in [
            ("0.0.0.0/0", "192.0.2.8", "::1"),
            ("192.0.2.128/25", "192.0.2.255", "192.0.2.127"),
            ("192.0.2.1/32", "::ffff:c000:201", "192.0.2.2"),
            ("::/0", "2001:db8::1", "192.0.2.1"),
            ("2001:db8::/33", "2001:db8:7fff::", "2001:db8:8000::"),
            ("2001:db8::1/128", "2001:db8::1", "2001:db8::2"),
            ("::ffff:192.0.2.0/120", "192.0.2.9", "192.0.3.0"),
        ] {
            assert_eq!(permits(Ip(cidr), Ip(inside)), Ok(()));
            assert_eq!(permits(Ip(cidr), Ip(outside)), Err(NotPermitted));
            let policy = Policy {
                permitted: &[],
                excluded: &[rule(Ip(cidr))],
                ..POLICY
            };
            assert_eq!(policy.check(&[Ip(inside)]), Err(Excluded));
        }
        for invalid in [
            "192.0.2.1/24",
            "192.0.2.0/33",
            "192.0.2.0/024",
            "192.0.2.0/+24",
            "192.0.2.1",
            "192.0.2.0/255.255.255.0",
            "::/129",
            "::/4294967296",
            "::ffff:0:0/95",
            "::1/0",
            "::/-1",
            "::/32/32",
        ] {
            assert_eq!(permits(Ip(invalid), Ip("192.0.2.1")), Err(InvalidPolicy));
        }
    }

    #[test]
    fn mailboxes_and_uri_hosts_follow_their_own_subtree_rules() {
        assert_eq!(
            permits(Rfc822("A.B@example.com"), Rfc822("a.b@EXAMPLE.COM")),
            Ok(())
        );
        assert_eq!(
            permits(Rfc822("a@example.com"), Rfc822("b@example.com")),
            Err(NotPermitted)
        );
        for (base, host, result) in [
            ("example.com", "example.com", Ok(())),
            ("example.com", "a.example.com", Err(NotPermitted)),
            (".example.com", "example.com", Err(NotPermitted)),
            (".example.com", "b.a.EXAMPLE.COM", Ok(())),
            (".example.com", "evilexample.com", Err(NotPermitted)),
        ] {
            assert_eq!(permits(Rfc822(base), Rfc822(&format!("a@{host}"))), result);
            assert_eq!(
                permits(Uri(base), Uri(&format!("https://{host}:443/example.com"))),
                result
            );
        }
        for invalid in [
            "@example.com",
            ".a@example.com",
            "a..b@example.com",
            "a@@example.com",
        ] {
            assert_eq!(POLICY.check(&[Rfc822(invalid)]), Err(InvalidName));
        }
        for invalid in [
            "https://example.com@other.test",
            "https://example.com:65536",
            "https://192.0.2.1",
            "urn:example:test",
            "https://example.com/%0c",
            "https://example.com\\@other.test",
            "https://%65xample.com/",
        ] {
            assert_eq!(POLICY.check(&[Uri(invalid)]), Err(InvalidName));
        }
    }

    #[test]
    fn directory_subtrees_match_complete_ordered_rdns() {
        let org = Rdn {
            attribute: Attribute::Organization,
            value: "Example",
        };
        let unit = Rdn {
            attribute: Attribute::OrganizationalUnit,
            value: "Example",
        };
        let root = Directory(&[org]);
        assert_eq!(
            permits(
                root,
                Directory(&[
                    Rdn {
                        value: "EXAMPLE",
                        ..org
                    },
                    unit
                ])
            ),
            Ok(())
        );
        assert_eq!(permits(root, Directory(&[unit, org])), Err(NotPermitted));
        assert_eq!(
            permits(
                root,
                Directory(&[Rdn {
                    value: "ExampleX",
                    ..org
                }])
            ),
            Err(NotPermitted)
        );
        assert_eq!(permits(root, Directory(&[])), Err(InvalidName));
        assert_eq!(permits(root, Directory(&[org; 33])), Err(InvalidName));
    }

    #[test]
    fn reject_controls_whitespace_and_invisibles_before_normalization() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let value = format!("a{c}b.example.com");
            let dn = [Rdn {
                attribute: Attribute::CommonName,
                value: &value,
            }];
            for name in [
                Dns(&value),
                Rfc822(&format!("a{c}b@example.com")),
                Directory(&dn),
                Uri(&format!("https://example.com/a{c}b")),
            ] {
                assert_eq!(POLICY.check(&[name]), Err(InvalidName));
                assert_eq!(permits(name, Dns("example.com")), Err(InvalidPolicy));
            }
        }
    }
}
