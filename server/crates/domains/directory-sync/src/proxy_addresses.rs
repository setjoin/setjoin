//! EX13-06 Stage A. Parse a directory snapshot without changing ownership.
//! Supply tenant and recipient IDs from the authorized inventory. An IMCEAEX
//! routing domain never selects a tenant or grants delivery permission.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::{MAX_PROXIES_PER_USER, MAX_ROWS, MAX_TOTAL_PROXIES};
use setjoin_http_wire::input::domain;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

const MAX_SMTP_BYTES: usize = 254;
const MAX_DN_BYTES: usize = 1024;
const MAX_PROXY_BYTES: usize = MAX_DN_BYTES + "X500:".len();
const IMCEAEX: &str = "IMCEAEX-";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyError {
    LimitExceeded,
    InvalidProxy,
    InvalidMailbox,
    InvalidDomain,
    InvalidDn,
    InvalidImceaex,
    MultiplePrimaries,
    DuplicateAddress,
    InvalidRecipient,
    DuplicateRecipient,
    Conflict {
        tenant_id: i64,
        owner: i64,
        claimant: i64,
    },
    MissingPrimarySmtp,
}

use ProxyError::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProxyAddress<'a> {
    PrimarySmtp(&'a str),
    SecondarySmtp(&'a str),
    /// Borrow explicit X500 values and own DNs decoded from IMCEAEX aliases.
    X500(Cow<'a, str>),
    Sip(&'a str),
    Unknown {
        scheme: &'a str,
        value: &'a str,
    },
}

impl<'a> ProxyAddress<'a> {
    pub fn parse(raw: &'a str) -> Result<Self, ProxyError> {
        if raw.len() > MAX_PROXY_BYTES {
            return Err(LimitExceeded);
        }
        if !printable_ascii(raw) {
            return Err(InvalidProxy);
        }
        let (scheme, value) = raw.split_once(':').ok_or(InvalidProxy)?;
        if scheme.eq_ignore_ascii_case("smtp") {
            // An encapsulated DN can exceed the mailbox local-part limit.
            if is_imceaex(value) {
                if scheme == "SMTP" {
                    return Err(InvalidImceaex);
                }
                let (dn, _) = decode_imceaex(value)?;
                return Ok(Self::X500(Cow::Owned(dn)));
            }
            mailbox(value)?;
            // Only the exact uppercase spelling designates a primary.
            return Ok(if scheme == "SMTP" {
                Self::PrimarySmtp(value)
            } else {
                Self::SecondarySmtp(value)
            });
        }
        if scheme.eq_ignore_ascii_case("sip") {
            mailbox(value)?;
            return Ok(Self::Sip(value));
        }
        if scheme.eq_ignore_ascii_case("x500") {
            return Ok(Self::X500(Cow::Borrowed(legacy_dn(value)?)));
        }
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
            || value.trim().is_empty()
        {
            return Err(InvalidProxy);
        }
        Ok(Self::Unknown { scheme, value })
    }

    /// Canonical known prefixes, with the original spelling of opaque proxies.
    pub fn parts(&self) -> (&str, &str) {
        match self {
            Self::PrimarySmtp(value) => ("SMTP", value),
            Self::SecondarySmtp(value) => ("smtp", value),
            Self::X500(value) => ("X500", value.trim()),
            Self::Sip(value) => ("SIP", value),
            Self::Unknown { scheme, value } => (scheme, value),
        }
    }

    // DN keys always start with '/'. Other schemes share a namespace only
    // when their prefixes differ in case, including primary and alias SMTP.
    fn key(&self) -> String {
        let (scheme, value) = self.parts();
        if matches!(self, Self::X500(_)) {
            return value.to_ascii_lowercase();
        }
        let mut key = format!("{scheme}:{value}");
        key.make_ascii_lowercase();
        key
    }
}

fn printable_ascii(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn mailbox(value: &str) -> Result<(), ProxyError> {
    let (local, host) = value.split_once('@').ok_or(InvalidMailbox)?;
    if value.len() > MAX_SMTP_BYTES
        || local.len() > 64
        || local.split('.').any(str::is_empty)
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-./=?^_`{|}~".contains(&b))
    {
        return Err(InvalidMailbox);
    }
    domain(host).map_err(|_| InvalidDomain)
}

// Outer spaces are insignificant for lookup. Never trim components, collapse
// internal whitespace or interpret a second '=' inside a component value.
fn legacy_dn(raw: &str) -> Result<&str, ProxyError> {
    if raw.len() > MAX_DN_BYTES || !printable_ascii(raw) {
        return Err(InvalidDn);
    }
    let dn = raw.trim();
    for part in dn.strip_prefix('/').ok_or(InvalidDn)?.split('/') {
        let (name, value) = part.split_once('=').ok_or(InvalidDn)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric())
            || value.trim().is_empty()
        {
            return Err(InvalidDn);
        }
    }
    Ok(dn)
}

/// A recipient may have no SMTP address. Never promote an alias on its behalf.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyAddresses<'a> {
    entries: Vec<ProxyAddress<'a>>,
    primary: Option<&'a str>,
}

impl<'a> ProxyAddresses<'a> {
    pub fn parse(raw: &[&'a str]) -> Result<Self, ProxyError> {
        if raw.len() > MAX_PROXIES_PER_USER {
            return Err(LimitExceeded);
        }
        let mut entries = Vec::with_capacity(raw.len());
        let mut seen = HashSet::with_capacity(raw.len());
        let mut primary = None;
        for &text in raw {
            let entry = ProxyAddress::parse(text)?;
            if let ProxyAddress::PrimarySmtp(value) = &entry {
                if primary.replace(*value).is_some() {
                    return Err(MultiplePrimaries);
                }
            }
            if !seen.insert(entry.key()) {
                return Err(DuplicateAddress);
            }
            entries.push(entry);
        }
        Ok(Self { entries, primary })
    }

    pub fn entries(&self) -> &[ProxyAddress<'a>] {
        &self.entries
    }

    pub fn primary_smtp(&self) -> Option<&'a str> {
        self.primary
    }
}

fn is_imceaex(value: &str) -> bool {
    value
        .get(..IMCEAEX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(IMCEAEX))
}

pub(crate) fn is_plain_smtp(value: &str) -> bool {
    !is_imceaex(value) && mailbox(value).is_ok()
}

/// `[MS-OXCMAIL]` §2.1.3.1.2 uses `_` for `/` and `+HH` for special bytes.
/// Preserve DN bytes exactly. Encapsulation may exceed an ordinary 64-byte
/// local part but the complete address must still fit the SMTP path.
pub fn encode_imceaex(dn: &str, host: &str) -> Result<String, ProxyError> {
    legacy_dn(dn)?;
    domain(host).map_err(|_| InvalidDomain)?;
    let mut address = String::from(IMCEAEX);
    for byte in dn.bytes() {
        match byte {
            b'/' => address.push('_'),
            b'=' | b'-' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => address.push(char::from(byte)),
            _ => write!(address, "+{byte:02X}").map_err(|_| InvalidImceaex)?,
        }
        if address.len() + 1 + host.len() > MAX_SMTP_BYTES {
            return Err(LimitExceeded);
        }
    }
    address.push('@');
    address.push_str(&host.to_ascii_lowercase());
    Ok(address)
}

/// Decode exactly once and return the original DN and the routing domain.
pub fn decode_imceaex(address: &str) -> Result<(String, &str), ProxyError> {
    if address.len() > MAX_SMTP_BYTES || !printable_ascii(address) || !is_imceaex(address) {
        return Err(InvalidImceaex);
    }
    let (payload, host) = address
        .get(IMCEAEX.len()..)
        .and_then(|rest| rest.split_once('@'))
        .ok_or(InvalidImceaex)?;
    let mut dn = String::new();
    let mut chars = payload.chars();
    while let Some(ch) = chars.next() {
        dn.push(match ch {
            '_' => '/',
            '+' => {
                let mut digit = || {
                    chars
                        .next()
                        .and_then(|c| c.to_digit(16))
                        .ok_or(InvalidImceaex)
                };
                char::from_u32((digit()? << 4) | digit()?).ok_or(InvalidImceaex)?
            }
            other => other,
        });
    }
    // Re-encoding validates the decoded DN (including printable ASCII) and
    // rejects raw punctuation, unnecessary escapes and alternate separators.
    let canonical = encode_imceaex(&dn, host).map_err(|_| InvalidImceaex)?;
    if !canonical.eq_ignore_ascii_case(address) {
        return Err(InvalidImceaex);
    }
    Ok((dn, host))
}

#[derive(Debug)]
pub struct Recipient<'a> {
    pub tenant_id: i64,
    pub recipient_id: i64,
    pub legacy_exchange_dn: Option<&'a str>,
    pub proxy_addresses: ProxyAddresses<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution<T> {
    Resolved(T),
    NotFound,
    Ambiguous,
}

use Resolution::*;

#[derive(Clone, Copy)]
enum Claim {
    Unique(i64),
    Disputed([i64; 2]),
}

pub struct LegacyExchangeDnResolver<'a> {
    dns: HashMap<(i64, String), Claim>,
    primaries: HashMap<(i64, i64), Option<&'a str>>,
}

impl<'a> LegacyExchangeDnResolver<'a> {
    /// Preflight a proposed inventory. Reject every conflicting claim before
    /// publishing the index, including active DNs that collide with history.
    pub fn build(rows: &[Recipient<'a>]) -> Result<Self, ProxyError> {
        Self::index(rows, false)
    }

    /// For reading existing inventories only. Keep multiply owned DNs
    /// ambiguous even if one claim is current and the others historical.
    pub fn from_snapshot(rows: &[Recipient<'a>]) -> Result<Self, ProxyError> {
        Self::index(rows, true)
    }

    fn index(rows: &[Recipient<'a>], allow_ambiguous_dns: bool) -> Result<Self, ProxyError> {
        if rows.len() > MAX_ROWS {
            return Err(LimitExceeded);
        }
        let mut dns = HashMap::new();
        let mut other = HashMap::new();
        let mut primaries = HashMap::new();
        let mut remaining = MAX_TOTAL_PROXIES;
        for row in rows {
            let tenant_id = row.tenant_id;
            let id = row.recipient_id;
            if tenant_id <= 0 || id <= 0 {
                return Err(InvalidRecipient);
            }
            let proxies = &row.proxy_addresses;
            remaining = remaining
                .checked_sub(proxies.entries().len())
                .ok_or(LimitExceeded)?;
            if primaries
                .insert((tenant_id, id), proxies.primary_smtp())
                .is_some()
            {
                return Err(DuplicateRecipient);
            }
            let current = row
                .legacy_exchange_dn
                .map(legacy_dn)
                .transpose()?
                .map(|dn| ProxyAddress::X500(Cow::Borrowed(dn)));
            for entry in proxies.entries().iter().chain(current.as_ref()) {
                let is_dn = matches!(entry, ProxyAddress::X500(_));
                let owners = if is_dn { &mut dns } else { &mut other };
                let claim = owners
                    .entry((tenant_id, entry.key()))
                    .or_insert(Claim::Unique(id));
                if let Claim::Unique(owner) = *claim {
                    // The same owner can list its active DN as an X500 proxy.
                    if owner == id {
                        continue;
                    }
                    if !is_dn || !allow_ambiguous_dns {
                        return Err(Conflict {
                            tenant_id,
                            owner,
                            claimant: id,
                        });
                    }
                    *claim = Claim::Disputed([owner, id]);
                }
            }
        }
        Ok(Self { dns, primaries })
    }

    /// Look up a bare LegacyExchangeDN, X500 proxy or encapsulated SMTP
    /// address within one tenant. Never fall back to an SMTP alias.
    pub fn resolve(&self, tenant_id: i64, target: &str) -> Result<Resolution<i64>, ProxyError> {
        Ok(match self.matching_owners(tenant_id, target)? {
            [] => NotFound,
            [id] => Resolved(*id),
            _ => Ambiguous,
        })
    }

    /// NSPI counts distinct visible owners, including those without a primary.
    /// Two suffice to establish ambiguity. Never select the first for delivery.
    pub fn directory_candidates(
        &self,
        tenant_id: i64,
        target: &str,
    ) -> Result<impl ExactSizeIterator<Item = Option<&'a str>> + '_, ProxyError> {
        Ok(self
            .matching_owners(tenant_id, target)?
            .iter()
            .map(move |&id| self.primaries.get(&(tenant_id, id)).copied().flatten()))
    }

    fn matching_owners(&self, tenant_id: i64, target: &str) -> Result<&[i64], ProxyError> {
        if tenant_id <= 0 {
            return Err(InvalidRecipient);
        }
        if target.len() > MAX_PROXY_BYTES || !printable_ascii(target) {
            return Err(InvalidDn);
        }
        let target = target.trim_start();
        // A colon inside a DN component is data, not a scheme separator.
        let (scheme, value) = if target.starts_with('/') {
            ("X500", target)
        } else {
            target.split_once(':').unwrap_or(("smtp", target))
        };
        let decoded;
        let dn = if scheme.eq_ignore_ascii_case("x500") {
            value
        } else if scheme.eq_ignore_ascii_case("smtp") {
            decoded = decode_imceaex(value.trim_start())?.0;
            decoded.as_str()
        } else {
            return Err(InvalidDn);
        };
        let key = legacy_dn(dn)?.to_ascii_lowercase();
        Ok(match self.dns.get(&(tenant_id, key)) {
            None => &[],
            Some(Claim::Unique(owner)) => std::slice::from_ref(owner),
            Some(Claim::Disputed(owners)) => owners,
        })
    }

    /// Route only uniquely owned reply targets to a current primary.
    pub fn reply_address_for_x500(
        &self,
        tenant_id: i64,
        target: &str,
    ) -> Result<Resolution<&'a str>, ProxyError> {
        match self.resolve(tenant_id, target)? {
            Resolved(id) => self
                .primaries
                .get(&(tenant_id, id))
                .copied()
                .flatten()
                .map(Resolved)
                .ok_or(MissingPrimarySmtp),
            NotFound => Ok(NotFound),
            Ambiguous => Ok(Ambiguous),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProxyAddress::*;

    const DN: &str = "/O=Org/OU=Exchange Administrative Group (ABC)/CN=Recipients/CN=Ada";
    const ADDRESS: &str = "IMCEAEX-_O=Org_OU=Exchange+20Administrative+20Group+20+28ABC+29_CN=Recipients_CN=Ada@example.org";

    #[test]
    fn preserves_roles_and_opaque_values_in_directory_order() -> Result<(), ProxyError> {
        let proxies = ProxyAddresses::parse(&[
            "smtp:Alias@example.org",
            "SMTP:Ada@Example.ORG",
            "SmTp:other@example.org",
            "sIp:ada@example.org",
            "x500:  /O=Org/CN=Old Name  ",
            "Custom:Some:Value",
            "other:Some:Value",
        ])?;
        assert_eq!(proxies.primary_smtp(), Some("Ada@Example.ORG"));
        assert_eq!(
            proxies.entries(),
            &[
                SecondarySmtp("Alias@example.org"),
                PrimarySmtp("Ada@Example.ORG"),
                SecondarySmtp("other@example.org"),
                Sip("ada@example.org"),
                X500("/O=Org/CN=Old Name".into()),
                Unknown {
                    scheme: "Custom",
                    value: "Some:Value"
                },
                Unknown {
                    scheme: "other",
                    value: "Some:Value"
                },
            ]
        );
        assert_eq!(proxies.entries()[3].parts(), ("SIP", "ada@example.org"));
        assert_eq!(proxies.entries()[4].parts(), ("X500", "/O=Org/CN=Old Name"));
        Ok(())
    }

    #[test]
    fn enforces_at_most_one_primary_and_unique_keys() -> Result<(), ProxyError> {
        assert_eq!(ProxyAddresses::parse(&[])?.primary_smtp(), None);
        assert_eq!(
            ProxyAddresses::parse(&["smtp:a@example.org"])?.primary_smtp(),
            None
        );
        assert_eq!(
            ProxyAddresses::parse(&["SMTP:a@example.org", "SMTP:b@example.org"]),
            Err(MultiplePrimaries)
        );
        for pair in [
            ["smtp:A@example.org", "SMTP:a@EXAMPLE.ORG"],
            ["smtp:a@example.org", "sMtP:A@example.org"],
            ["SIP:a@example.org", "sip:A@EXAMPLE.org"],
            ["x500: /o=org/cn=A ", "X500:/O=ORG/CN=a"],
            ["X500:/O=Org/CN=A", "smtp:IMCEAEX-_o=org_cn=a@example.org"],
            [
                "smtp:IMCEAEX-_O=Org_CN=A@example.org",
                "SmTp:imceaex-_o=org_cn=a@other.org",
            ],
            ["Custom:A", "custom:a"],
        ] {
            assert_eq!(ProxyAddresses::parse(&pair), Err(DuplicateAddress));
        }
        Ok(())
    }

    #[test]
    fn rejects_bad_syntax_and_controls_before_normalization() {
        for raw in [
            "",
            "a@example.org",
            ":value",
            "bad scheme:value",
            "other: ",
            "SMTP:@example.org",
            "smtp:a@",
            "sip:@example.org",
            "SIP:a@",
            "SMTP:a@@example.org",
            "smtp:a..b@example.org",
            "SIP:a@-host.org",
            "smtp:a@example.org ",
            "SMTP:a b@example.org",
            "SMTP:a\r\n@example.org",
            "X500:",
            "x500: /cn=  ",
            "X500:/o=Org/ou=   /cn=A",
            "X500:/o=Org\n",
            "X500:/o=Org\0/cn=A",
            "SIP:a\u{7f}@example.org",
            "SMTP:\u{e9}@example.org",
            "Other:value\t",
        ] {
            assert!(ProxyAddress::parse(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn bounds_before_folding_or_indexing() {
        let local = "a".repeat(64);
        let label = "b".repeat(63);
        let host = format!("{label}.{label}.{}", "c".repeat(61));
        let mailbox = format!("SMTP:{local}@{host}");
        assert_eq!(mailbox.len(), "SMTP:".len() + MAX_SMTP_BYTES);
        assert!(ProxyAddress::parse(&mailbox).is_ok());
        for raw in [
            format!("{mailbox}c"),
            format!("smtp:{local}a@example.org"),
            format!("SIP:a@{label}b.org"),
            format!("X500:/cn={}", "x".repeat(MAX_DN_BYTES - 3)),
        ] {
            assert!(ProxyAddress::parse(&raw).is_err());
        }
        assert_eq!(
            ProxyAddresses::parse(&["smtp:x@example.org"; MAX_PROXIES_PER_USER + 1]),
            Err(LimitExceeded)
        );
    }

    #[test]
    fn exact_wire_vector_and_single_pass_round_trip() -> Result<(), ProxyError> {
        assert_eq!(encode_imceaex(DN, "Example.ORG")?, ADDRESS);
        assert_eq!(decode_imceaex(ADDRESS)?, (DN.into(), "example.org"));
        let special = "/O=Org/OU=Group/CN=A_B+20.Z-1@X";
        let wire = "IMCEAEX-_O=Org_OU=Group_CN=A+5FB+2B20+2EZ-1+40X@example.org";
        assert_eq!(encode_imceaex(special, "example.org")?, wire);
        let lower = wire.replace("IMCEAEX", "imceaex").replace("+5F", "+5f");
        assert_eq!(decode_imceaex(&lower)?.0, special);
        for dn in [" /o=A/ou=B/cn= C D  ", "/o=A/ou=B/cn=+20_00=(@.)"] {
            let encoded = encode_imceaex(dn, "example.org")?;
            assert_eq!(decode_imceaex(&encoded)?.0, dn);
        }
        let full = format!("{DN}{}", "z".repeat(MAX_SMTP_BYTES - ADDRESS.len()));
        let address = encode_imceaex(&full, "example.org")?;
        assert_eq!(address.len(), MAX_SMTP_BYTES);
        assert_eq!(decode_imceaex(&address)?.0, full);
        assert_eq!(
            encode_imceaex(&format!("{full}z"), "example.org"),
            Err(LimitExceeded)
        );
        assert_eq!(decode_imceaex(&format!("{address}z")), Err(InvalidImceaex));
        Ok(())
    }

    #[test]
    fn refuses_broken_escapes_and_injection() {
        for tail in [
            "+", "+0", "+GG", "+FZ", "++1", "+00", "+0D+0A", "+1F", "+7F", "+80", "+FF", "+2Fcn=B",
            "+3D", "+41", "+2D", "_", "/cn=B", ".", " ", "(", ")", "@invalid",
        ] {
            let address = format!("IMCEAEX-_O=Org_CN=A{tail}@example.org");
            assert_eq!(decode_imceaex(&address), Err(InvalidImceaex), "{tail}");
        }
        for tail in ["\0", "\r\n", "\t", "\u{7f}", "\u{e9}"] {
            assert!(encode_imceaex(&format!("{DN}{tail}"), "example.org").is_err());
            let address = format!("IMCEAEX-_O=Org_CN=A{tail}@example.org");
            assert_eq!(decode_imceaex(&address), Err(InvalidImceaex));
        }
        for bad in [
            "",
            "IMCEAEX-@example.org",
            "IMCEAEX-_CN=A",
            "OTHER-_CN=A@example.org",
            "IMCEAEX-/cn=A@example.org",
            "IMCEAEX-_2Fcn_3DA@example.org",
            "IMCEAEX-_O=Org_OU=+20+20_CN=A@example.org",
            "IMCEAEX-_CN=A@",
            "IMCEAEX-_CN=A@@example.org",
            "IMCEAEX-_CN=A@example.org\r\n",
        ] {
            assert_eq!(decode_imceaex(bad), Err(InvalidImceaex), "{bad:?}");
        }
        assert_eq!(encode_imceaex(DN, "bad..org"), Err(InvalidDomain));
    }

    #[test]
    fn encapsulated_proxies_only_claim_x500_names() -> Result<(), ProxyError> {
        for raw in [
            "SMTP:IMCEAEX-_O=Org_CN=A@example.org",
            "SMTP:imceaex-_O=Org_CN=A@example.org",
            "smtp:IMCEAEX-bad@example.org",
            "smtp:IMCEAEX-_O=Org_CN=A+0@example.org",
        ] {
            assert_eq!(ProxyAddress::parse(raw), Err(InvalidImceaex), "{raw}");
        }
        assert!(ADDRESS
            .split_once('@')
            .is_some_and(|(local, _)| local.len() > 64));
        let alias = format!("smtp:{ADDRESS}");
        let proxies = ProxyAddresses::parse(&[&alias, "SMTP:current@example.org"])?;
        assert_eq!(proxies.entries()[0].parts(), ("X500", DN));
        let resolver = LegacyExchangeDnResolver::build(&[Recipient {
            tenant_id: 1,
            recipient_id: 7,
            legacy_exchange_dn: None,
            proxy_addresses: proxies,
        }])?;
        for target in [
            format!("  {DN}"),
            format!("  x500: {DN}"),
            format!("  smtp: {ADDRESS}"),
            format!("  {ADDRESS}"),
        ] {
            assert_eq!(resolver.resolve(1, &target)?, Resolved(7));
            assert_eq!(
                resolver.reply_address_for_x500(1, &target)?,
                Resolved("current@example.org")
            );
        }
        for tenant in [0, -1] {
            assert_eq!(resolver.resolve(tenant, DN), Err(InvalidRecipient));
            assert_eq!(
                resolver.reply_address_for_x500(tenant, ADDRESS),
                Err(InvalidRecipient)
            );
        }
        Ok(())
    }

    #[test]
    fn strict_preflight_distinguishes_scheme_and_tenant() -> Result<(), ProxyError> {
        for (first, second) in [
            ("SMTP:User@example.org", "smtp:user@EXAMPLE.ORG"),
            ("sip:A@example.org", "SIP:a@example.org"),
            ("X500:/O=Org/CN=A", "x500: /o=org/cn=a "),
            ("X500:/O=Org/CN=A", "smtp:IMCEAEX-_o=org_cn=a@example.org"),
            ("Other:Alias", "OTHER:alias"),
        ] {
            let mut rows = [
                Recipient {
                    tenant_id: 1,
                    recipient_id: 11,
                    legacy_exchange_dn: None,
                    proxy_addresses: ProxyAddresses::parse(&[first])?,
                },
                Recipient {
                    tenant_id: 1,
                    recipient_id: 12,
                    legacy_exchange_dn: None,
                    proxy_addresses: ProxyAddresses::parse(&[second])?,
                },
            ];
            assert_eq!(
                LegacyExchangeDnResolver::build(&rows).err(),
                Some(Conflict {
                    tenant_id: 1,
                    owner: 11,
                    claimant: 12
                })
            );
            if first.starts_with("X500:") {
                let snapshot = LegacyExchangeDnResolver::from_snapshot(&rows)?;
                assert_eq!(snapshot.resolve(1, "/o=org/cn=A")?, Ambiguous);
            } else {
                assert!(matches!(
                    LegacyExchangeDnResolver::from_snapshot(&rows),
                    Err(Conflict { .. })
                ));
            }
            rows[1].tenant_id = 2;
            LegacyExchangeDnResolver::build(&rows)?;
        }
        Ok(())
    }

    #[test]
    fn split_rows_cannot_bypass_primary_uniqueness() -> Result<(), ProxyError> {
        let mut rows = [
            Recipient {
                tenant_id: 1,
                recipient_id: 7,
                legacy_exchange_dn: Some("/o=Org/cn=A:B"),
                proxy_addresses: ProxyAddresses::parse(&["SMTP:a@example.org"])?,
            },
            Recipient {
                tenant_id: 1,
                recipient_id: 7,
                legacy_exchange_dn: None,
                proxy_addresses: ProxyAddresses::parse(&["SMTP:b@example.org"])?,
            },
        ];
        assert_eq!(
            LegacyExchangeDnResolver::build(&rows).err(),
            Some(DuplicateRecipient)
        );
        rows[1].recipient_id = 0;
        assert_eq!(
            LegacyExchangeDnResolver::build(&rows).err(),
            Some(InvalidRecipient)
        );
        let resolver = LegacyExchangeDnResolver::build(&rows[..1])?;
        assert_eq!(resolver.resolve(1, "/O=org/cn=a:b")?, Resolved(7));
        Ok(())
    }

    #[test]
    fn historical_replies_follow_the_tenants_current_primary() -> Result<(), ProxyError> {
        let rows = [
            Recipient {
                tenant_id: 1,
                recipient_id: 7,
                legacy_exchange_dn: Some(" /O=New/CN=Ada "),
                proxy_addresses: ProxyAddresses::parse(&[
                    "smtp:previous@example.org",
                    "SMTP:Current@example.org",
                    "X500:/o=Org/ou=Exchange Administrative Group (ABC)/cn=Recipients/cn=Ada",
                    "x500:/o=new/cn=ada",
                ])?,
            },
            Recipient {
                tenant_id: 2,
                recipient_id: 7,
                legacy_exchange_dn: Some(DN),
                proxy_addresses: ProxyAddresses::parse(&["SMTP:second@example.org"])?,
            },
        ];
        let resolver = LegacyExchangeDnResolver::build(&rows)?;
        assert_eq!(resolver.resolve(1, "/o=new/cn=ADA")?, Resolved(7));
        assert!(resolver
            .directory_candidates(1, "/o=new/cn=ADA")?
            .eq([Some("Current@example.org")]));
        assert_eq!(resolver.resolve(2, "/o=new/cn=ADA")?, NotFound);
        for target in [
            format!("x500:  {}  ", DN.to_ascii_uppercase()),
            ADDRESS.into(),
            format!("smtp:{ADDRESS}"),
        ] {
            assert_eq!(
                resolver.reply_address_for_x500(1, &target)?,
                Resolved("Current@example.org")
            );
            assert_eq!(
                resolver.reply_address_for_x500(2, &target)?,
                Resolved("second@example.org")
            );
            assert_eq!(resolver.reply_address_for_x500(3, &target)?, NotFound);
        }
        assert_eq!(
            resolver.resolve(1, &DN.replace("Exchange ", "Exchange  "))?,
            NotFound
        );
        assert!(resolver.resolve(1, &format!("{DN}\r\n")).is_err());
        assert!(resolver
            .reply_address_for_x500(1, "SIP:/o=new/cn=ada")
            .is_err());
        assert!(resolver
            .reply_address_for_x500(1, "IMCEAEX-_CN=A+FF@example.org")
            .is_err());
        Ok(())
    }

    #[test]
    fn multiple_owners_stay_ambiguous_in_either_order() -> Result<(), ProxyError> {
        let alias = format!("smtp:{ADDRESS}");
        let explicit = format!("X500:{}", DN.to_ascii_uppercase());
        let mut rows = [
            Recipient {
                tenant_id: 1,
                recipient_id: 11,
                legacy_exchange_dn: None,
                proxy_addresses: ProxyAddresses::parse(&["SMTP:a@example.org", &alias])?,
            },
            Recipient {
                tenant_id: 1,
                recipient_id: 12,
                legacy_exchange_dn: Some(DN),
                proxy_addresses: ProxyAddresses::parse(&["SMTP:b@example.org"])?,
            },
            Recipient {
                tenant_id: 1,
                recipient_id: 13,
                legacy_exchange_dn: None,
                proxy_addresses: ProxyAddresses::parse(&[&explicit])?,
            },
        ];
        for _ in 0..2 {
            assert!(matches!(
                LegacyExchangeDnResolver::build(&rows),
                Err(Conflict { .. })
            ));
            for snapshot in [&rows[..2], &rows[..]] {
                let resolver = LegacyExchangeDnResolver::from_snapshot(snapshot)?;
                assert_eq!(resolver.resolve(1, DN)?, Ambiguous);
                assert_eq!(resolver.reply_address_for_x500(1, ADDRESS)?, Ambiguous);
                assert_eq!(resolver.directory_candidates(1, ADDRESS)?.len(), 2);
            }
            rows.reverse();
        }
        Ok(())
    }

    #[test]
    fn alias_only_recipient_cannot_supply_a_reply_mailbox() -> Result<(), ProxyError> {
        let row = Recipient {
            tenant_id: 1,
            recipient_id: 11,
            legacy_exchange_dn: Some(DN),
            proxy_addresses: ProxyAddresses::parse(&["smtp:a@example.org"])?,
        };
        let resolver = LegacyExchangeDnResolver::build(&[row])?;
        assert_eq!(resolver.resolve(1, DN)?, Resolved(11));
        assert_eq!(
            resolver.reply_address_for_x500(1, DN),
            Err(MissingPrimarySmtp)
        );
        Ok(())
    }
}
