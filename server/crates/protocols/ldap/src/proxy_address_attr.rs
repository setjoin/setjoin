//! EX13-06. Project an already visible directory recipient for the bound user.
//! The caller still applies ABP and attribute grants before filtering or paging.
#![forbid(unsafe_code)]

use crate::ad_schema_map::{
    map_ad_attributes, AdAttributes, MAX_LEGACY_DN_BYTES, MAX_PROXY_ADDRESSES, MAX_SMTP_BYTES,
};
use crate::gal_filter::MAX_REQUESTED_ATTRIBUTES;
use ldap3_proto::proto::{LdapFilter, LdapPartialAttribute};
use setjoin_authz::principals::UserPrincipal;
use std::collections::HashSet;

const PROXIES: &str = "proxyAddresses";
const LEGACY: &str = "legacyExchangeDN";
const MAX_SELECTOR_BYTES: usize = 128;
const MAX_PROXY_BYTES: usize = MAX_LEGACY_DN_BYTES + "X500:".len();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeError {
    InvalidTenant,
    InvalidEntry,
    InvalidSelector,
    InvalidAssertion,
    UnsupportedFilter,
}

/// Bind a directory-sync Recipient to the authenticated viewer. Resolve the
/// directory types in the host, which already links both crates.
#[macro_export]
macro_rules! ldap_proxy_attributes {
    ($viewer:expr, $row:expr $(,)?) => {{
        let viewer = $viewer;
        let row: &::setjoin_directory_sync::proxy_addresses::Recipient<'_> = $row;
        $crate::proxy_address_attr::ProxyAttributes::from_directory(
            viewer,
            row.tenant_id,
            row.recipient_id,
            row.proxy_addresses
                .entries()
                .iter()
                .map(::setjoin_directory_sync::proxy_addresses::ProxyAddress::parts),
            row.legacy_exchange_dn,
        )
    }};
}

#[derive(Debug, Eq, PartialEq)]
pub struct ProxyAttributes<'a> {
    proxies: Vec<String>,
    legacy: Option<&'a str>,
}

impl<'a> ProxyAttributes<'a> {
    /// Use only with ProxyAddress::parts from a directory-authorized row.
    #[doc(hidden)]
    pub fn from_directory<'p>(
        viewer: &UserPrincipal,
        tenant_id: i64,
        recipient_id: i64,
        entries: impl ExactSizeIterator<Item = (&'p str, &'p str)>,
        legacy: Option<&'a str>,
    ) -> Result<Self, AttributeError> {
        Self::scoped(
            viewer.domain_id(),
            viewer.is_guest(),
            tenant_id,
            recipient_id,
            entries,
            legacy,
        )
    }

    fn scoped<'p>(
        viewer: Option<i64>,
        is_guest: bool,
        tenant_id: i64,
        recipient_id: i64,
        entries: impl ExactSizeIterator<Item = (&'p str, &'p str)>,
        legacy: Option<&'a str>,
    ) -> Result<Self, AttributeError> {
        if is_guest || tenant_id <= 0 || viewer != Some(tenant_id) {
            return Err(AttributeError::InvalidTenant);
        }
        let count = entries.len();
        if recipient_id <= 0 || count > MAX_PROXY_ADDRESSES {
            return Err(AttributeError::InvalidEntry);
        }
        let legacy = legacy.map(checked_dn).transpose()?;
        let mut proxies = Vec::with_capacity(count);
        let mut seen = HashSet::with_capacity(count);
        let mut has_primary = false;
        for (index, (scheme, value)) in entries.enumerate() {
            // Reserve one byte for the colon before allocating a key.
            if index >= MAX_PROXY_ADDRESSES
                || scheme.len().saturating_add(value.len()) >= MAX_PROXY_BYTES
            {
                return Err(AttributeError::InvalidEntry);
            }
            let (rank, value) = match scheme {
                "SMTP" => {
                    if has_primary {
                        return Err(AttributeError::InvalidEntry);
                    }
                    has_primary = true;
                    (Some(0), checked_smtp(value)?)
                }
                "smtp" => (Some(1), checked_smtp(value)?),
                "X500" => (Some(2), checked_dn(value)?),
                "SIP" => (Some(3), checked_mailbox(value)?),
                _ if valid_opaque(scheme, value) => (None, value),
                _ => return Err(AttributeError::InvalidEntry),
            };
            let address = format!("{scheme}:{value}");
            if !seen.insert(address.to_ascii_lowercase()) {
                return Err(AttributeError::InvalidEntry);
            }
            // Opaque proxies consume the budget and must be unique too.
            if let Some(rank) = rank {
                proxies.push((rank, address));
            }
        }
        proxies.sort_unstable();
        Ok(Self {
            proxies: proxies.into_iter().map(|(_, value)| value).collect(),
            legacy,
        })
    }

    /// Evaluate a decoded presence or equality leaf before applying search
    /// selectors. Never treat unsupported predicates as false under NOT.
    pub fn matches(&self, filter: &LdapFilter) -> Result<bool, AttributeError> {
        let (name, assertion) = match filter {
            LdapFilter::Present(name) => (name, None),
            LdapFilter::Equality(name, value) => (name, Some(value.as_str())),
            _ => return Err(AttributeError::UnsupportedFilter),
        };
        let proxy = name.eq_ignore_ascii_case(PROXIES);
        if !proxy && !name.eq_ignore_ascii_case(LEGACY) {
            return Err(AttributeError::UnsupportedFilter);
        }
        let limit = if proxy {
            MAX_PROXY_BYTES
        } else {
            MAX_LEGACY_DN_BYTES
        };
        if assertion.is_some_and(|s| s.len() > limit || s.is_empty() || !printable(s)) {
            return Err(AttributeError::InvalidAssertion);
        }
        let matches = |value: &str| assertion.is_none_or(|s| value.eq_ignore_ascii_case(s));
        Ok(if proxy {
            self.proxies.iter().any(|value| matches(value))
        } else {
            self.legacy.is_some_and(matches)
        })
    }

    /// RFC 4511 selection. Empty and * select all, 1.1 alone selects none.
    pub fn project(
        &self,
        selectors: &[String],
        types_only: bool,
    ) -> Result<Vec<LdapPartialAttribute>, AttributeError> {
        if selectors.len() > MAX_REQUESTED_ATTRIBUTES
            || selectors
                .iter()
                .any(|name| name.len() > MAX_SELECTOR_BYTES || name.is_empty() || !printable(name))
        {
            return Err(AttributeError::InvalidSelector);
        }
        let selected = |name: &str| {
            selectors.is_empty()
                || selectors
                    .iter()
                    .any(|s| s == "*" || s.eq_ignore_ascii_case(name))
        };
        let mut attrs = Vec::new();
        if !self.proxies.is_empty() && selected(PROXIES) {
            attrs.push(LdapPartialAttribute {
                atype: PROXIES.to_owned(),
                vals: if types_only {
                    vec![]
                } else {
                    self.proxies.iter().map(|s| s.as_bytes().to_vec()).collect()
                },
            });
        }
        if let Some(dn) = self.legacy.filter(|_| selected(LEGACY)) {
            attrs.push(LdapPartialAttribute {
                atype: LEGACY.to_owned(),
                vals: if types_only {
                    vec![]
                } else {
                    vec![dn.as_bytes().to_vec()]
                },
            });
        }
        Ok(attrs)
    }
}

fn printable(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn valid_opaque(scheme: &str, value: &str) -> bool {
    !["smtp", "x500", "sip"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known))
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
        && printable(value)
        && !value.trim_ascii().is_empty()
}

fn checked_smtp(value: &str) -> Result<&str, AttributeError> {
    if value
        .get(.."IMCEAEX-".len())
        .is_some_and(|s| s.eq_ignore_ascii_case("IMCEAEX-"))
    {
        return Err(AttributeError::InvalidEntry);
    }
    checked_mailbox(value)
}

// The AD mapper checks ASCII dot-atoms and DNS labels. Directory-sync also
// requires a dotted domain. Preserve the original spelling for projection.
fn checked_mailbox(value: &str) -> Result<&str, AttributeError> {
    if value.len() > MAX_SMTP_BYTES
        || !value
            .split_once('@')
            .is_some_and(|(_, host)| host.contains('.'))
    {
        return Err(AttributeError::InvalidEntry);
    }
    map_ad_attributes(AdAttributes {
        mail: Some(value),
        ..AdAttributes::default()
    })
    .map_err(|_| AttributeError::InvalidEntry)?;
    Ok(value)
}

// Recipient::legacy_exchange_dn is a raw field even on a typed snapshot.
// Match the Stage A slash-separated grammar, including '=' inside a value.
fn checked_dn(value: &str) -> Result<&str, AttributeError> {
    if value.len() > MAX_LEGACY_DN_BYTES || !printable(value) {
        return Err(AttributeError::InvalidEntry);
    }
    let dn = value.trim();
    let parts = dn.strip_prefix('/').ok_or(AttributeError::InvalidEntry)?;
    for part in parts.split('/') {
        let (name, text) = part.split_once('=').ok_or(AttributeError::InvalidEntry)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric())
            || text.trim().is_empty()
        {
            return Err(AttributeError::InvalidEntry);
        }
    }
    Ok(dn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_address_resolver::{decode_imceaex, encode_imceaex, ResolveError};

    const CURRENT: &str = "/o=New/ou=People/cn=Ada";
    const OLD: &str = "/o=Old/ou=Group/cn=Ada +_";
    const PARTS: [(&str, &str); 6] = [
        ("SIP", "voice@example.org"),
        ("smtp", "z@example.org"),
        ("X500", OLD),
        ("SMTP", "Ada@Example.org"),
        ("custom", "private"),
        ("smtp", "a@example.org"),
    ];

    fn attributes<'p, const N: usize>(
        entries: [(&'p str, &'p str); N],
    ) -> Result<ProxyAttributes<'static>, AttributeError> {
        ProxyAttributes::scoped(Some(7), false, 7, 11, entries.into_iter(), None)
    }

    #[test]
    fn guest_with_matching_tenant_and_nonpositive_ids_are_denied() {
        assert_eq!(
            ProxyAttributes::scoped(Some(7), true, 7, 11, PARTS.into_iter(), Some(CURRENT)),
            Err(AttributeError::InvalidTenant)
        );
        for id in [0, -1] {
            assert_eq!(
                ProxyAttributes::scoped(Some(id), false, id, 11, PARTS.into_iter(), None),
                Err(AttributeError::InvalidTenant)
            );
            assert_eq!(
                ProxyAttributes::scoped(Some(7), false, 7, id, PARTS.into_iter(), None),
                Err(AttributeError::InvalidEntry)
            );
        }
    }

    #[test]
    fn allows_at_most_one_primary_and_unique_namespace_keys() -> Result<(), AttributeError> {
        for pair in [
            [("SMTP", "a@example.org"), ("SMTP", "b@example.org")],
            [("SMTP", "a@example.org"), ("smtp", "A@Example.org")],
            [("smtp", "a@example.org"), ("smtp", "A@Example.org")],
            [("SIP", "a@example.org"), ("SIP", "A@Example.org")],
            [("X500", "/cn=A"), ("X500", " /CN=a ")],
            [("Custom", "A"), ("custom", "a")],
        ] {
            assert_eq!(attributes(pair), Err(AttributeError::InvalidEntry));
        }
        let attrs = attributes([("SIP", "a@example.org"), ("smtp", "A@Example.org")])?;
        assert_eq!(attrs.proxies.len(), 2);
        Ok(())
    }

    #[test]
    fn rejects_noncanonical_schemes_and_invalid_mailboxes() {
        for entry in [
            ("x500", OLD),
            ("X500", "/cn="),
            ("sip", "a@example.org"),
            ("SiP", "a@example.org"),
            ("SmTp", "a@example.org"),
            ("SMTP", "IMCEAEX-_cn=A@example.org"),
            ("smtp", "imceaex-_cn=A@example.org"),
            ("bad scheme", "value"),
            ("other", " "),
        ] {
            assert_eq!(attributes([entry]), Err(AttributeError::InvalidEntry));
        }
        for value in [
            "",
            "a",
            "a@@example.org",
            "a..b@example.org",
            "a.b@example",
            "a@-example.org",
            "a@example.org ",
            "\u{e9}@example.org",
            &format!("{}@example.org", "a".repeat(65)),
            &format!("a@{}.org", "b".repeat(64)),
        ] {
            for scheme in ["SMTP", "smtp", "SIP"] {
                assert_eq!(
                    attributes([(scheme, value)]),
                    Err(AttributeError::InvalidEntry)
                );
            }
        }
    }

    #[test]
    fn mailbox_and_dn_limits_are_inclusive() -> Result<(), AttributeError> {
        let label = "b".repeat(63);
        let mail = format!("{}@{label}.{label}.{}", "a".repeat(64), "c".repeat(61));
        let dn = format!("/cn={}", "a".repeat(1020));
        assert_eq!((mail.len(), dn.len()), (254, 1024));
        let attrs = attributes([("SMTP", &mail), ("X500", &dn)])?;
        assert!(attrs.matches(&LdapFilter::Equality(PROXIES.into(), format!("X500:{dn}")))?);
        assert_eq!(
            attributes([("smtp", &format!("{mail}c"))]),
            Err(AttributeError::InvalidEntry)
        );
        assert_eq!(
            attributes([("X500", &format!("{dn}a"))]),
            Err(AttributeError::InvalidEntry)
        );
        assert_eq!(checked_dn(&dn)?, dn);
        assert_eq!(
            checked_dn(&format!("{dn}a")),
            Err(AttributeError::InvalidEntry)
        );
        Ok(())
    }

    #[test]
    fn dn_checks_outer_spaces_and_component_boundaries() {
        assert_eq!(checked_dn(" /o=Org/cn= A=B "), Ok("/o=Org/cn= A=B"));
        for dn in [
            "",
            " ",
            "/",
            "cn=A",
            "/=A",
            "/c-n=A",
            "/cn",
            "/cn=A/",
            "/o=A//cn=B",
            "/o=  /cn=B",
            "/cn=\u{e9}",
            "/cn=A\t",
        ] {
            assert_eq!(checked_dn(dn), Err(AttributeError::InvalidEntry));
        }
    }

    #[test]
    fn opaque_proxies_are_absent_and_unknown_filters_fail() -> Result<(), AttributeError> {
        let attrs = attributes([("custom", "value")])?;
        assert!(!attrs.matches(&LdapFilter::Present(PROXIES.into()))?);
        assert!(attrs.project(&[], false)?.is_empty());
        for filter in [
            LdapFilter::Present("mail".into()),
            LdapFilter::Not(Box::new(LdapFilter::Present(PROXIES.into()))),
        ] {
            assert_eq!(
                attrs.matches(&filter),
                Err(AttributeError::UnsupportedFilter)
            );
        }
        Ok(())
    }

    #[test]
    fn counts_even_unprojected_entries_when_length_is_underreported() {
        struct Opaque<'a>(std::slice::Iter<'a, String>);
        impl<'a> Iterator for Opaque<'a> {
            type Item = (&'a str, &'a str);

            fn next(&mut self) -> Option<Self::Item> {
                self.0.next().map(|s| ("other", s.as_str()))
            }
        }
        impl ExactSizeIterator for Opaque<'_> {
            fn len(&self) -> usize {
                0
            }
        }

        let values: Vec<_> = (0..=MAX_PROXY_ADDRESSES).map(|i| i.to_string()).collect();
        let scoped = |entries| ProxyAttributes::scoped(Some(7), false, 7, 11, entries, None);
        assert!(scoped(Opaque(values[..MAX_PROXY_ADDRESSES].iter())).is_ok());
        assert_eq!(
            scoped(Opaque(values.iter())),
            Err(AttributeError::InvalidEntry)
        );
    }

    #[test]
    fn order_selection_and_filters_share_one_projection() -> Result<(), AttributeError> {
        let attrs =
            ProxyAttributes::scoped(Some(7), false, 7, 11, PARTS.into_iter(), Some(CURRENT))?;
        let reversed = ProxyAttributes::scoped(
            Some(7),
            false,
            7,
            11,
            PARTS.into_iter().rev(),
            Some(CURRENT),
        )?;
        assert_eq!(attrs, reversed);
        let all = attrs.project(&[], false)?;
        let [proxies, dn] = all.as_slice() else {
            return Err(AttributeError::InvalidEntry);
        };
        assert_eq!(proxies.atype, PROXIES);
        assert_eq!(dn.atype, LEGACY);
        assert_eq!(dn.vals, [CURRENT.as_bytes().to_vec()]);
        let expected = [
            "SMTP:Ada@Example.org",
            "smtp:a@example.org",
            "smtp:z@example.org",
            "X500:/o=Old/ou=Group/cn=Ada +_",
            "SIP:voice@example.org",
        ];
        assert_eq!(proxies.vals, expected.map(|s| s.as_bytes().to_vec()));
        for value in expected {
            assert!(attrs.matches(&LdapFilter::Equality(
                "PROXYADDRESSES".into(),
                value.to_ascii_lowercase()
            ))?);
        }
        assert!(!attrs.matches(&LdapFilter::Equality(
            PROXIES.into(),
            "custom:private".into()
        ))?);
        assert!(!attrs.matches(&LdapFilter::Equality(LEGACY.into(), OLD.into()))?);
        assert!(attrs.matches(&LdapFilter::Equality(
            "legacyExchangeDN".into(),
            CURRENT.to_ascii_lowercase()
        ))?);
        assert!(attrs.matches(&LdapFilter::Present(LEGACY.into()))?);
        assert_eq!(attrs.project(&["*".into()], false)?, all);
        assert!(attrs.project(&["1.1".into()], false)?.is_empty());
        assert_eq!(
            attrs.project(&["1.1".into(), PROXIES.into()], false)?,
            &all[..1]
        );
        let selected = attrs.project(&["legacyexchangedn".into(), LEGACY.into()], true)?;
        assert_eq!(selected.len(), 1);
        assert!(selected
            .iter()
            .all(|a| a.atype == LEGACY && a.vals.is_empty()));
        Ok(())
    }

    #[test]
    fn imceaex_round_trip_preserves_only_the_historical_proxy() -> Result<(), ResolveError> {
        let encoded = encode_imceaex(OLD, "Example.ORG")?;
        assert_eq!(
            encoded,
            "IMCEAEX-_o=Old_ou=Group_cn=Ada+20+2B+5F@example.org"
        );
        let (decoded, domain) = decode_imceaex(&encoded)?;
        assert_eq!(decoded, OLD);
        assert_eq!(domain, "example.org");
        let entries = [("X500", decoded.as_str())];
        let attrs = ProxyAttributes::scoped(Some(7), false, 7, 11, entries.into_iter(), None)
            .map_err(|_| ResolveError::InvalidRecipient)?;
        assert_eq!(attrs.proxies, [format!("X500:{OLD}")]);
        assert_eq!(attrs.legacy, None);
        Ok(())
    }

    #[test]
    fn tenant_and_size_checks_precede_disclosure() -> Result<(), AttributeError> {
        for tenant in [None, Some(0), Some(8)] {
            assert_eq!(
                ProxyAttributes::scoped(tenant, false, 7, 11, PARTS.into_iter(), Some(CURRENT)),
                Err(AttributeError::InvalidTenant)
            );
        }
        let excess = [("custom", "ignored"); MAX_PROXY_ADDRESSES + 1];
        assert_eq!(
            ProxyAttributes::scoped(Some(7), false, 7, 11, excess.into_iter(), None),
            Err(AttributeError::InvalidEntry)
        );
        for bad in [
            "/cn=A\r\n",
            "/cn=A\0",
            "/cn=",
            &format!("/cn={}", "a".repeat(1021)),
        ] {
            assert_eq!(
                ProxyAttributes::scoped(Some(7), false, 7, 11, PARTS.into_iter(), Some(bad)),
                Err(AttributeError::InvalidEntry)
            );
        }
        let attrs = ProxyAttributes::scoped(Some(7), false, 7, 11, PARTS.into_iter(), None)?;
        assert!(!attrs.matches(&LdapFilter::Present(LEGACY.into()))?);
        assert_eq!(
            attrs.matches(&LdapFilter::Equality(PROXIES.into(), "SMTP:a\r\n".into())),
            Err(AttributeError::InvalidAssertion)
        );
        assert_eq!(
            attrs
                .project(&vec!["*".into(); MAX_REQUESTED_ATTRIBUTES + 1], false)
                .err(),
            Some(AttributeError::InvalidSelector)
        );
        assert_eq!(
            attrs.matches(&LdapFilter::Equality(
                PROXIES.into(),
                "a".repeat(MAX_PROXY_BYTES + 1)
            )),
            Err(AttributeError::InvalidAssertion)
        );
        Ok(())
    }
}
