//! EX13-06. Project an already visible directory recipient for the bound user.
//! The caller still applies ABP and attribute grants before filtering or paging.

use crate::ad_schema_map::{MAX_LEGACY_DN_BYTES, MAX_PROXY_ADDRESSES, MAX_SMTP_BYTES};
use crate::gal_filter::MAX_REQUESTED_ATTRIBUTES;
use ldap3_proto::proto::{LdapFilter, LdapPartialAttribute};
use setjoin_authz::principals::UserPrincipal;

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
        use setjoin_directory_sync::proxy_addresses::{ProxyAddress, Recipient};
        let row: &Recipient<'_> = $row;
        $crate::proxy_address_attr::ProxyAttributes::from_directory(
            $viewer,
            row.tenant_id,
            row.recipient_id,
            row.proxy_addresses
                .entries()
                .iter()
                .map(ProxyAddress::parts),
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
    pub fn from_directory<'p>(
        viewer: &UserPrincipal,
        tenant_id: i64,
        recipient_id: i64,
        entries: impl ExactSizeIterator<Item = (&'p str, &'p str)>,
        legacy: Option<&'a str>,
    ) -> Result<Self, AttributeError> {
        Self::scoped(viewer.domain_id(), tenant_id, recipient_id, entries, legacy)
    }

    fn scoped<'p>(
        viewer: Option<i64>,
        tenant_id: i64,
        recipient_id: i64,
        entries: impl ExactSizeIterator<Item = (&'p str, &'p str)>,
        legacy: Option<&'a str>,
    ) -> Result<Self, AttributeError> {
        if tenant_id <= 0 || viewer != Some(tenant_id) {
            return Err(AttributeError::InvalidTenant);
        }
        if recipient_id <= 0 || entries.len() > MAX_PROXY_ADDRESSES {
            return Err(AttributeError::InvalidEntry);
        }
        let legacy = legacy.map(checked_dn).transpose()?;
        let mut proxies = Vec::with_capacity(entries.len());
        for (scheme, value) in entries {
            let rank = match scheme {
                "SMTP" => 0,
                "smtp" => 1,
                "X500" => 2,
                "SIP" => 3,
                // Opaque directory proxies are neither projected nor searchable.
                _ => continue,
            };
            let value = if scheme == "X500" {
                checked_dn(value)?
            } else if value.len() <= MAX_SMTP_BYTES
                && !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_graphic())
            {
                value
            } else {
                return Err(AttributeError::InvalidEntry);
            };
            proxies.push((rank, format!("{scheme}:{value}")));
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

    #[test]
    fn order_selection_and_filters_share_one_projection() -> Result<(), AttributeError> {
        let attrs = ProxyAttributes::scoped(Some(7), 7, 11, PARTS.into_iter(), Some(CURRENT))?;
        let reversed =
            ProxyAttributes::scoped(Some(7), 7, 11, PARTS.into_iter().rev(), Some(CURRENT))?;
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
        let attrs = ProxyAttributes::scoped(Some(7), 7, 11, entries.into_iter(), None)
            .map_err(|_| ResolveError::InvalidRecipient)?;
        assert_eq!(attrs.proxies, [format!("X500:{OLD}")]);
        assert_eq!(attrs.legacy, None);
        Ok(())
    }

    #[test]
    fn tenant_and_size_checks_precede_disclosure() -> Result<(), AttributeError> {
        for tenant in [None, Some(0), Some(8)] {
            assert_eq!(
                ProxyAttributes::scoped(tenant, 7, 11, PARTS.into_iter(), Some(CURRENT)),
                Err(AttributeError::InvalidTenant)
            );
        }
        let excess = [("custom", "ignored"); MAX_PROXY_ADDRESSES + 1];
        assert_eq!(
            ProxyAttributes::scoped(Some(7), 7, 11, excess.into_iter(), None),
            Err(AttributeError::InvalidEntry)
        );
        for bad in [
            "/cn=A\r\n",
            "/cn=A\0",
            "/cn=",
            &format!("/cn={}", "a".repeat(1021)),
        ] {
            assert_eq!(
                ProxyAttributes::scoped(Some(7), 7, 11, PARTS.into_iter(), Some(bad)),
                Err(AttributeError::InvalidEntry)
            );
        }
        let attrs = ProxyAttributes::scoped(Some(7), 7, 11, PARTS.into_iter(), None)?;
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
