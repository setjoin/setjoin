//! EX13-06 Stage A. Parse a directory snapshot without changing ownership.
//! Supply tenant and recipient IDs from the authorized inventory. An IMCEAEX
//! routing domain never selects a tenant or grants delivery permission.
#![forbid(unsafe_code)]

use crate::ad_diff_planner::{MAX_PROXIES_PER_USER, MAX_ROWS, MAX_TOTAL_PROXIES};
use setjoin_http_wire::input::domain;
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
    InvalidEscape,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyAddress<'a> {
    PrimarySmtp(&'a str),
    SecondarySmtp(&'a str),
    X500(&'a str),
    Sip(&'a str),
    Unknown { scheme: &'a str, value: &'a str },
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
            return Ok(Self::X500(legacy_dn(value)?));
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
    pub fn parts(self) -> (&'a str, &'a str) {
        match self {
            Self::PrimarySmtp(value) => ("SMTP", value),
            Self::SecondarySmtp(value) => ("smtp", value),
            Self::X500(value) => ("X500", value),
            Self::Sip(value) => ("SIP", value),
            Self::Unknown { scheme, value } => (scheme, value),
        }
    }

    // DN keys always start with '/'. Other schemes share a namespace only
    // when their prefixes differ in case, including primary and alias SMTP.
    fn key(self) -> String {
        if let Self::X500(dn) = self {
            return dn.to_ascii_lowercase();
        }
        let (scheme, value) = self.parts();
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
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric()) || value.is_empty() {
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
            if let ProxyAddress::PrimarySmtp(value) = entry {
                if primary.replace(value).is_some() {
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

/// Stage A uses _HH for escaped octets, including the escape marker itself.
/// Preserve DN bytes exactly. Encapsulation may exceed an ordinary 64-byte
/// local part but the complete address must still fit the SMTP path.
pub fn encode_imceaex(dn: &str, host: &str) -> Result<String, ProxyError> {
    legacy_dn(dn)?;
    domain(host).map_err(|_| InvalidDomain)?;
    let mut address = String::from(IMCEAEX);
    for byte in dn.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'-' {
            address.push(char::from(byte));
        } else {
            write!(address, "_{byte:02X}").map_err(|_| InvalidImceaex)?;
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
    if address.len() > MAX_SMTP_BYTES || !printable_ascii(address) {
        return Err(InvalidImceaex);
    }
    let (prefix, rest) = address
        .split_at_checked(IMCEAEX.len())
        .ok_or(InvalidImceaex)?;
    if !prefix.eq_ignore_ascii_case(IMCEAEX) {
        return Err(InvalidImceaex);
    }
    let (payload, host) = rest.split_once('@').ok_or(InvalidImceaex)?;
    let mut dn = String::new();
    let mut chars = payload.chars();
    while let Some(ch) = chars.next() {
        if ch == '_' {
            let mut digit = || {
                chars
                    .next()
                    .and_then(|c| c.to_digit(16))
                    .ok_or(InvalidEscape)
            };
            let byte = (digit()? << 4) | digit()?;
            if !(0x20..=0x7e).contains(&byte) {
                return Err(InvalidEscape);
            }
            dn.push(char::from(byte as u8));
        } else {
            dn.push(ch);
        }
    }
    // Reject raw punctuation, unnecessary escapes and alternate spellings
    // while allowing case variation in the prefix, hex digits and domain.
    if !encode_imceaex(&dn, host)?.eq_ignore_ascii_case(address) {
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

pub struct LegacyExchangeDnResolver<'a> {
    dns: HashMap<(i64, String), Resolution<i64>>,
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
                .map(ProxyAddress::X500);
            for entry in proxies.entries().iter().copied().chain(current) {
                let is_dn = matches!(entry, ProxyAddress::X500(_));
                let owners = if is_dn { &mut dns } else { &mut other };
                let claim = owners
                    .entry((tenant_id, entry.key()))
                    .or_insert(Resolved(id));
                if let Resolved(owner) = *claim {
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
                    *claim = Ambiguous;
                }
            }
        }
        Ok(Self { dns, primaries })
    }

    /// Look up a bare LegacyExchangeDN, X500 proxy or encapsulated SMTP
    /// address within one tenant. Never fall back to an SMTP alias.
    pub fn resolve(&self, tenant_id: i64, target: &str) -> Result<Resolution<i64>, ProxyError> {
        if target.len() > MAX_PROXY_BYTES || !printable_ascii(target) {
            return Err(InvalidDn);
        }
        // A colon inside a DN component is data, not a scheme separator.
        let (scheme, value) = if target.trim_start().starts_with('/') {
            ("X500", target)
        } else {
            target.split_once(':').unwrap_or(("smtp", target))
        };
        let decoded;
        let dn = if scheme.trim_start().eq_ignore_ascii_case("x500") {
            value
        } else if scheme.eq_ignore_ascii_case("smtp") {
            decoded = decode_imceaex(value)?.0;
            decoded.as_str()
        } else {
            return Err(InvalidDn);
        };
        let key = ProxyAddress::X500(legacy_dn(dn)?).key();
        Ok(self.dns.get(&(tenant_id, key)).copied().unwrap_or(NotFound))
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

    const DN: &str = "/o=Org/ou=Old Group/cn=Recipients/cn=A+B=(C)_2F";
    const ADDRESS: &str = "IMCEAEX-_2Fo_3DOrg_2Fou_3DOld_20Group_2Fcn_3DRecipients_2Fcn_3DA_2BB_3D_28C_29_5F2F@example.org";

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
                X500("/O=Org/CN=Old Name"),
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
        let lower = ADDRESS.replace("IMCEAEX", "imceaex").replace("_2F", "_2f");
        assert_eq!(decode_imceaex(&lower)?.0, DN);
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
        assert!(decode_imceaex(&format!("{address}z")).is_err());
        Ok(())
    }

    #[test]
    fn refuses_broken_escapes_and_injection() {
        for tail in [
            "_", "_0", "_GG", "_FZ", "_+1", "_00", "_0D_0A", "_1F", "_7F", "_80", "_FF",
        ] {
            let address = format!("IMCEAEX-_2Fcn_3DA{tail}@example.org");
            assert_eq!(decode_imceaex(&address), Err(InvalidEscape), "{tail}");
        }
        for tail in ["\0", "\r\n", "\t", "\u{7f}", "\u{e9}"] {
            assert!(encode_imceaex(&format!("{DN}{tail}"), "example.org").is_err());
            assert!(decode_imceaex(&format!("IMCEAEX-_2Fcn_3DA{tail}@example.org")).is_err());
        }
        for bad in [
            "",
            "IMCEAEX-@example.org",
            "IMCEAEX-_2Fcn_3DA",
            "OTHER-_2Fcn_3DA@example.org",
            "IMCEAEX-/cn=A@example.org",
            "IMCEAEX-_2Fcn_3DA+20@example.org",
            "IMCEAEX-_2Fcn_3DA@",
            "IMCEAEX-_2Fcn_3DA@@example.org",
            "IMCEAEX-_2Fcn_3DA@example.org\r\n",
        ] {
            assert!(decode_imceaex(bad).is_err(), "{bad:?}");
        }
        assert_eq!(encode_imceaex(DN, "bad..org"), Err(InvalidDomain));
    }

    #[test]
    fn strict_preflight_distinguishes_scheme_and_tenant() -> Result<(), ProxyError> {
        for (first, second) in [
            ("SMTP:User@example.org", "smtp:user@EXAMPLE.ORG"),
            ("sip:A@example.org", "SIP:a@example.org"),
            ("X500:/O=Org/CN=A", "x500: /o=org/cn=a "),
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
                    "X500:/o=Org/ou=Old Group/cn=Recipients/cn=A+B=(C)_2F",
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
            resolver.resolve(1, &DN.replace("Old Group", "Old  Group"))?,
            NotFound
        );
        assert!(resolver.resolve(1, &format!("{DN}\r\n")).is_err());
        assert!(resolver
            .reply_address_for_x500(1, "SIP:/o=new/cn=ada")
            .is_err());
        assert!(resolver
            .reply_address_for_x500(1, "IMCEAEX-_FF@example.org")
            .is_err());
        Ok(())
    }

    #[test]
    fn multiple_owners_stay_ambiguous_in_either_order() -> Result<(), ProxyError> {
        let mut rows = [
            Recipient {
                tenant_id: 1,
                recipient_id: 11,
                legacy_exchange_dn: Some(DN),
                proxy_addresses: ProxyAddresses::parse(&["SMTP:a@example.org"])?,
            },
            Recipient {
                tenant_id: 1,
                recipient_id: 12,
                legacy_exchange_dn: None,
                proxy_addresses: ProxyAddresses::parse(&[
                    "SMTP:b@example.org",
                    "X500:/O=ORG/OU=Old Group/CN=Recipients/CN=A+B=(C)_2F",
                ])?,
            },
            Recipient {
                tenant_id: 1,
                recipient_id: 13,
                legacy_exchange_dn: Some(DN),
                proxy_addresses: ProxyAddresses::parse(&[])?,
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
