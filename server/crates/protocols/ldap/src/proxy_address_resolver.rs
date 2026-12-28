//! In-memory Exchange proxy index for one authorized directory snapshot.
//! Derive the tenant, ABP and IMCEAEX domain from trusted configuration and
//! the bound viewer. A successful lookup grants no delivery or read rights.
#![forbid(unsafe_code)]

use super::ad_schema_map::{
    map_ad_attributes, AdAttributes, MapError, MAX_LEGACY_DN_BYTES, MAX_PROXY_ADDRESSES,
    MAX_SMTP_BYTES,
};
pub use super::address_list_eval::Scope;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub const MAX_RECIPIENTS: usize = 1_000;
pub const MAX_TOTAL_PROXIES: usize = 16_384;
pub const MAX_SEGMENT_BYTES: usize = 256;
const MAX_PROXY_BYTES: usize = MAX_LEGACY_DN_BYTES + "X500:".len();
const IMCEAEX: &str = "IMCEAEX-";

/// One row per directory object. IDs must be stable within the tenant.
#[derive(Clone, Copy)]
pub struct Recipient<'a> {
    pub id: i64,
    pub scope: Scope<'a>,
    pub hidden: bool,
    pub proxy_addresses: &'a [&'a str],
    pub legacy_exchange_dn: Option<&'a str>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct CanonicalRecipient {
    pub id: i64,
    pub primary_smtp: String,
    pub smtp_aliases: BTreeSet<String>,
    pub sip_addresses: BTreeSet<String>,
    /// Includes decoded secondary IMCEAEX addresses. The current DN is separate.
    pub x500_aliases: BTreeSet<String>,
    pub legacy_exchange_dn: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AddressKind {
    Smtp,
    Sip,
    X500,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    InvalidScope,
    TooManyRecipients,
    TooManyProxies,
    InvalidRecipient,
    DuplicateRecipient,
    Attributes(MapError),
    InvalidDomain,
    InvalidImceaex,
    AmbiguousAddress,
    Conflict {
        kind: AddressKind,
        first_id: i64,
        second_id: i64,
    },
}

pub struct ProxyAddressResolver {
    domain: String,
    recipients: BTreeMap<i64, CanonicalRecipient>,
    owners: BTreeMap<(AddressKind, String), i64>,
}

impl ProxyAddressResolver {
    /// Validate the entire visible set before publishing any lookup result.
    /// The row limit bounds scanning even when every object is invisible.
    pub fn build(
        viewer: Scope<'_>,
        imceaex_domain: &str,
        rows: &[Recipient<'_>],
    ) -> Result<Self, ResolveError> {
        use ResolveError::*;
        let segment = viewer.abp_segment.ok_or(InvalidScope)?;
        if viewer.tenant_id <= 0
            || segment.is_empty()
            || segment.len() > MAX_SEGMENT_BYTES
            || segment.trim() != segment
            || segment.contains('*')
            || segment.contains(char::is_control)
        {
            return Err(InvalidScope);
        }
        if rows.len() > MAX_RECIPIENTS {
            return Err(TooManyRecipients);
        }
        validate_parts(imceaex_domain, None)?;
        let mut index = Self {
            domain: imceaex_domain.to_ascii_lowercase(),
            recipients: BTreeMap::new(),
            owners: BTreeMap::new(),
        };
        let mut remaining = MAX_TOTAL_PROXIES;
        for row in rows {
            if row.hidden || row.scope != viewer {
                continue;
            }
            if row.id <= 0 {
                return Err(InvalidRecipient);
            }
            if index.recipients.contains_key(&row.id) {
                return Err(DuplicateRecipient);
            }
            remaining = remaining
                .checked_sub(row.proxy_addresses.len())
                .ok_or(TooManyProxies)?;
            let recipient = canonicalize(row, &index.domain)?;
            for (kind, address) in recipient.keys() {
                if let Some(other) = index.owners.insert((kind, address.clone()), row.id) {
                    return Err(Conflict {
                        kind,
                        first_id: other.min(row.id),
                        second_id: other.max(row.id),
                    });
                }
            }
            index.recipients.insert(row.id, recipient);
        }
        Ok(index)
    }

    pub fn recipient(&self, id: i64) -> Option<&CanonicalRecipient> {
        self.recipients.get(&id)
    }

    /// Accept a typed proxy, bare SMTP address (including IMCEAEX), or raw
    /// legacyExchangeDN. Require a prefix when both bare forms are valid.
    /// A syntactically valid but invisible address is absent.
    pub fn resolve(&self, raw: &str) -> Result<Option<&CanonicalRecipient>, ResolveError> {
        use AddressKind::*;
        let invalid = ResolveError::Attributes(MapError::InvalidProxy);
        if raw.len() > MAX_PROXY_BYTES {
            return Err(invalid);
        }
        let mailbox = |value| {
            map_ad_attributes(AdAttributes {
                mail: Some(value),
                ..AdAttributes::default()
            })
            .map(|mapped| mapped.primary_smtp)
            .map_err(|_| invalid)
        };
        let key = match raw.split_once(':').unwrap_or(("smtp", raw)) {
            // Slash and equals are both legal SMTP dot-atom characters.
            _ if raw.starts_with('/') => {
                match (validate_parts(&self.domain, Some(raw)), mailbox(raw)) {
                    (Ok(()), Ok(_)) => return Err(ResolveError::AmbiguousAddress),
                    (Ok(()), Err(_)) => (X500, raw.to_ascii_lowercase()),
                    (Err(_), Ok(address)) => (Smtp, address),
                    (Err(_), Err(_)) => return Err(invalid),
                }
            }
            ("X500" | "x500", value) => {
                validate_parts(&self.domain, Some(value))?;
                (X500, value.to_ascii_lowercase())
            }
            ("SIP" | "sip", value) => (Sip, mailbox(value)?),
            ("SMTP" | "smtp", value) if is_imceaex(value) => {
                (X500, scoped_dn(value, &self.domain)?)
            }
            ("SMTP" | "smtp", value) => (Smtp, mailbox(value)?),
            _ => return Err(invalid),
        };
        Ok(self.owners.get(&key).and_then(|&id| self.recipient(id)))
    }
}

impl CanonicalRecipient {
    fn keys(&self) -> impl Iterator<Item = (AddressKind, &String)> {
        use AddressKind::*;
        std::iter::once(&self.primary_smtp)
            .chain(&self.smtp_aliases)
            .map(|s| (Smtp, s))
            .chain(self.sip_addresses.iter().map(|s| (Sip, s)))
            .chain(
                self.x500_aliases
                    .iter()
                    .chain(&self.legacy_exchange_dn)
                    .map(|s| (X500, s)),
            )
    }
}

fn canonicalize(row: &Recipient<'_>, domain: &str) -> Result<CanonicalRecipient, ResolveError> {
    use ResolveError::*;
    if row.proxy_addresses.len() > MAX_PROXY_ADDRESSES {
        return Err(TooManyProxies);
    }
    let mut ordinary = Vec::new();
    let mut x500_aliases = BTreeSet::new();
    for &raw in row.proxy_addresses {
        if raw.len() > MAX_PROXY_BYTES {
            return Err(Attributes(MapError::InvalidProxy));
        }
        // Encapsulated addresses can exceed the ordinary 64-byte local part.
        // They name a DN and cannot supply a recipient's primary mailbox.
        match raw.split_once(':') {
            Some(("SMTP", value)) if is_imceaex(value) => return Err(InvalidImceaex),
            Some(("smtp", value)) if is_imceaex(value) => {
                x500_aliases.insert(scoped_dn(value, domain)?);
            }
            _ => ordinary.push(raw),
        }
    }
    // Leave mail absent so the schema mapper requires exactly one SMTP:.
    let mapped = map_ad_attributes(AdAttributes {
        proxy_addresses: &ordinary,
        legacy_exchange_dn: row.legacy_exchange_dn,
        ..AdAttributes::default()
    })
    .map_err(Attributes)?;
    x500_aliases.extend(mapped.x500_aliases.into_iter().map(str::to_ascii_lowercase));
    let legacy_exchange_dn = mapped.legacy_exchange_dn.map(str::to_ascii_lowercase);
    if let Some(dn) = &legacy_exchange_dn {
        x500_aliases.remove(dn);
    }
    Ok(CanonicalRecipient {
        id: row.id,
        primary_smtp: mapped.primary_smtp,
        smtp_aliases: mapped.smtp_aliases,
        sip_addresses: mapped.sip_addresses,
        x500_aliases,
        legacy_exchange_dn,
    })
}

fn is_imceaex(value: &str) -> bool {
    value
        .get(..IMCEAEX.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(IMCEAEX))
}

fn scoped_dn(address: &str, domain: &str) -> Result<String, ResolveError> {
    let (dn, actual) = decode_imceaex(address)?;
    if !actual.eq_ignore_ascii_case(domain) {
        return Err(ResolveError::InvalidDomain);
    }
    Ok(dn.to_ascii_lowercase())
}

// Reuse the schema mapper's DNS label and legacy DN rules. A single local
// character validates the domain independently of the encapsulated payload.
fn validate_parts(domain: &str, dn: Option<&str>) -> Result<(), ResolveError> {
    if domain.len() > MAX_SMTP_BYTES {
        return Err(ResolveError::InvalidDomain);
    }
    map_ad_attributes(AdAttributes {
        mail: Some(&format!("x@{domain}")),
        legacy_exchange_dn: dn,
        ..AdAttributes::default()
    })
    .map(|_| ())
    .map_err(|err| match err {
        MapError::InvalidMail => ResolveError::InvalidDomain,
        other => ResolveError::Attributes(other),
    })
}

/// Preserve DN case, lowercase the DNS domain and return a bare address.
/// Slash becomes underscore. Literal underscores and pluses use +5F and +2B.
pub fn encode_imceaex(dn: &str, domain: &str) -> Result<String, ResolveError> {
    use ResolveError::InvalidImceaex;
    validate_parts(domain, Some(dn))?;
    let mut out = String::from(IMCEAEX);
    for byte in dn.bytes() {
        match byte {
            b'/' => out.push('_'),
            b'=' | b'-' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => out.push(char::from(byte)),
            _ => write!(out, "+{byte:02X}").map_err(|_| InvalidImceaex)?,
        }
        if out.len() > MAX_SMTP_BYTES {
            return Err(InvalidImceaex);
        }
    }
    out.push('@');
    out.push_str(&domain.to_ascii_lowercase());
    if out.len() > MAX_SMTP_BYTES {
        return Err(InvalidImceaex);
    }
    Ok(out)
}

/// Return the original legacy DN and the supplied domain. Re-encoding rejects
/// alternate spellings of separators and unnecessary escapes, allowing case
/// variation in the prefix and hex digits. Never recursively unescape text.
pub fn decode_imceaex(address: &str) -> Result<(String, &str), ResolveError> {
    use ResolveError::InvalidImceaex;
    if address.len() > MAX_SMTP_BYTES || !address.is_ascii() || !is_imceaex(address) {
        return Err(InvalidImceaex);
    }
    let (payload, domain) = address
        .get(IMCEAEX.len()..)
        .and_then(|s| s.split_once('@'))
        .ok_or(InvalidImceaex)?;
    let mut dn = String::new();
    let mut chars = payload.chars();
    while let Some(ch) = chars.next() {
        dn.push(match ch {
            '_' => '/',
            '+' => {
                let high = chars
                    .next()
                    .and_then(|c| c.to_digit(16))
                    .ok_or(InvalidImceaex)?;
                let low = chars
                    .next()
                    .and_then(|c| c.to_digit(16))
                    .ok_or(InvalidImceaex)?;
                char::from_u32((high << 4) | low).ok_or(InvalidImceaex)?
            }
            other => other,
        });
    }
    if !encode_imceaex(&dn, domain)?.eq_ignore_ascii_case(address) {
        return Err(InvalidImceaex);
    }
    Ok((dn, domain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use AddressKind::*;
    use ResolveError::*;

    const DOMAIN: &str = "example.org";
    const VIEWER: Scope<'static> = Scope {
        tenant_id: 7,
        abp_segment: Some("east"),
    };
    const ADA: Recipient<'static> = Recipient {
        id: 11,
        scope: VIEWER,
        hidden: false,
        proxy_addresses: &["SMTP:Ada@Example.org"],
        legacy_exchange_dn: Some("/o=Example/ou=Group/cn=Ada"),
    };
    const BOB: Recipient<'static> = Recipient {
        id: 12,
        proxy_addresses: &["SMTP:bob@example.org"],
        legacy_exchange_dn: None,
        ..ADA
    };

    fn build(rows: &[Recipient<'_>]) -> Result<ProxyAddressResolver, ResolveError> {
        ProxyAddressResolver::build(VIEWER, DOMAIN, rows)
    }

    #[test]
    fn canonicalizes_one_owner_and_keeps_namespaces_distinct() -> Result<(), ResolveError> {
        let ada = Recipient {
            proxy_addresses: &[
                "smtp:ALIAS@example.org",
                "smtp:ada@example.org",
                "SMTP:Ada@EXAMPLE.org",
                "smtp:alias@EXAMPLE.ORG",
                "SIP:Bob@example.org",
                "sip:bob@EXAMPLE.org",
                "X500:/O=Example/OU=Group/CN=Ada",
                "X500:/O=Example/OU=Old/CN=Ada",
                "x500:/o=example/ou=old/cn=ada",
                "smtp:IMCEAEX-_o=Example_ou=Old_cn=Ada@example.org",
            ],
            ..ADA
        };
        let index = build(&[ada, BOB])?;
        let expected = CanonicalRecipient {
            id: ADA.id,
            primary_smtp: "ada@example.org".into(),
            smtp_aliases: BTreeSet::from(["alias@example.org".into()]),
            sip_addresses: BTreeSet::from(["bob@example.org".into()]),
            x500_aliases: BTreeSet::from(["/o=example/ou=old/cn=ada".into()]),
            legacy_exchange_dn: Some("/o=example/ou=group/cn=ada".into()),
        };
        assert_eq!(index.recipient(ADA.id), Some(&expected));
        for query in [
            "ADA@Example.org",
            "SMTP:ALIAS@example.org",
            "smtp:ada@example.org",
            "sip:bOB@example.org",
            "X500:/o=example/ou=Old/cn=ADA",
            "/O=Example/OU=Group/CN=ADA",
            "imceaex-_O=Example_OU=Group_CN=ADA@EXAMPLE.ORG",
            "smtp:IMCEAEX-_o=Example_ou=Old_cn=Ada@example.org",
        ] {
            assert_eq!(index.resolve(query)?, Some(&expected), "{query}");
        }
        assert_eq!(index.resolve("BOB@example.org")?, index.recipient(BOB.id));
        assert_eq!(index.resolve("SIP:ada@example.org")?, None);
        assert_eq!(index.resolve("unknown@example.org")?, None);
        Ok(())
    }

    #[test]
    fn overlapping_bare_syntax_requires_a_type_even_if_only_one_owner_is_visible(
    ) -> Result<(), ResolveError> {
        let ada = Recipient {
            proxy_addresses: &["SMTP:/sales@example.org", "smtp:/o=X/ou=Y/cn=Z@example.org"],
            ..ADA
        };
        let bare = "/o=X/ou=Y/cn=Z@example.org";
        let bob = Recipient {
            legacy_exchange_dn: Some(bare),
            ..BOB
        };
        assert_eq!(build(&[ada])?.resolve(bare), Err(AmbiguousAddress));
        let index = build(&[ada, bob])?;
        assert_eq!(index.resolve(bare), Err(AmbiguousAddress));
        assert_eq!(
            index.resolve("/sales@example.org")?.map(|r| r.id),
            Some(ada.id)
        );
        assert_eq!(
            index.resolve(&format!("smtp:{bare}"))?.map(|r| r.id),
            Some(ada.id)
        );
        assert_eq!(
            index.resolve(&format!("X500:{bare}"))?.map(|r| r.id),
            Some(bob.id)
        );
        Ok(())
    }

    #[test]
    fn only_one_explicit_primary_can_supply_the_mailbox() {
        for proxies in [&[][..], &["smtp:a@example.org"], &["SIP:a@example.org"]] {
            assert_eq!(
                build(&[Recipient {
                    proxy_addresses: proxies,
                    ..ADA
                }])
                .err(),
                Some(Attributes(MapError::MissingPrimary))
            );
        }
        for second in ["SMTP:Ada@Example.org", "SMTP:b@example.org"] {
            let row = Recipient {
                proxy_addresses: &["SMTP:Ada@Example.org", second],
                ..ADA
            };
            assert_eq!(
                build(&[row]).err(),
                Some(Attributes(MapError::DuplicatePrimary))
            );
        }
        let reserved = Recipient {
            proxy_addresses: &["SMTP:IMCEAEX-_o=A_ou=B_cn=C@example.org"],
            ..ADA
        };
        assert_eq!(build(&[reserved]).err(), Some(InvalidImceaex));
    }

    #[test]
    fn conflicts_reject_the_whole_snapshot_in_either_order() {
        for (left, right, kind) in [
            ("SMTP:Bob@example.org", "SMTP:bob@example.org", Smtp),
            ("SMTP:bob@example.org", "smtp:BOB@example.org", Smtp),
            ("smtp:shared@example.org", "smtp:SHARED@example.org", Smtp),
            ("sip:shared@example.org", "SIP:Shared@example.org", Sip),
            ("X500:/o=X/ou=Y/cn=Z", "x500:/O=x/OU=y/CN=z", X500),
            (
                "X500:/o=X/ou=Y/cn=Z",
                "smtp:imceaex-_o=x_ou=y_cn=z@example.org",
                X500,
            ),
        ] {
            let a = [left, "SMTP:a@example.org"];
            let b = [right, "SMTP:b@example.org"];
            let a = Recipient {
                proxy_addresses: if left.starts_with("SMTP:") {
                    &a[..1]
                } else {
                    &a
                },
                ..ADA
            };
            let b = Recipient {
                proxy_addresses: if right.starts_with("SMTP:") {
                    &b[..1]
                } else {
                    &b
                },
                ..BOB
            };
            for rows in [[a, b], [b, a]] {
                assert_eq!(
                    build(&rows).err(),
                    Some(Conflict {
                        kind,
                        first_id: ADA.id,
                        second_id: BOB.id
                    }),
                    "{left} {right}"
                );
            }
        }
    }

    #[test]
    fn current_legacy_dn_conflicts_with_every_other_dn_form() {
        for row in [
            Recipient {
                legacy_exchange_dn: Some("/O=EXAMPLE/OU=Group/CN=Ada"),
                ..BOB
            },
            Recipient {
                proxy_addresses: &["SMTP:b@example.org", "X500:/o=Example/ou=GROUP/cn=ada"],
                ..BOB
            },
            Recipient {
                proxy_addresses: &[
                    "SMTP:b@example.org",
                    "smtp:IMCEAEX-_o=example_ou=group_cn=ada@example.org",
                ],
                ..BOB
            },
        ] {
            assert!(matches!(
                build(&[ADA, row]),
                Err(Conflict { kind: X500, .. })
            ));
        }
    }

    #[test]
    fn invisible_rows_cannot_resolve_conflict_or_poison_validation() -> Result<(), ResolveError> {
        let other = Recipient {
            proxy_addresses: &["SMTP:bob@example.org", "smtp:ada@example.org"],
            legacy_exchange_dn: ADA.legacy_exchange_dn,
            ..BOB
        };
        for excluded in [
            Recipient {
                hidden: true,
                ..other
            },
            Recipient {
                scope: Scope {
                    tenant_id: 8,
                    ..VIEWER
                },
                ..other
            },
            Recipient {
                scope: Scope {
                    abp_segment: None,
                    ..VIEWER
                },
                ..other
            },
            Recipient {
                scope: Scope {
                    abp_segment: Some("East"),
                    ..VIEWER
                },
                ..other
            },
        ] {
            let malformed = Recipient {
                id: 0,
                proxy_addresses: &["bad"],
                ..excluded
            };
            let index = build(&[excluded, malformed, ADA])?;
            assert_eq!(index.recipient(BOB.id), None);
            assert_eq!(index.resolve("bob@example.org")?, None);
            assert_eq!(
                index.resolve("ada@example.org")?.map(|r| r.id),
                Some(ADA.id)
            );
        }
        Ok(())
    }

    #[test]
    fn viewer_and_visible_object_identity_must_be_unambiguous() {
        let long = "x".repeat(MAX_SEGMENT_BYTES + 1);
        for segment in [
            None,
            Some(""),
            Some(" east"),
            Some("east*"),
            Some("e\u{85}ast"),
            Some(&long),
        ] {
            let viewer = Scope {
                abp_segment: segment,
                ..VIEWER
            };
            assert_eq!(
                ProxyAddressResolver::build(viewer, DOMAIN, &[]).err(),
                Some(InvalidScope)
            );
        }
        for tenant_id in [0, -1] {
            let viewer = Scope {
                tenant_id,
                ..VIEWER
            };
            assert_eq!(
                ProxyAddressResolver::build(viewer, DOMAIN, &[]).err(),
                Some(InvalidScope)
            );
        }
        assert_eq!(
            build(&[Recipient { id: 0, ..ADA }]).err(),
            Some(InvalidRecipient)
        );
        assert_eq!(
            build(&[ADA, Recipient { id: ADA.id, ..BOB }]).err(),
            Some(DuplicateRecipient)
        );
    }

    #[test]
    fn rejects_invalid_values_on_ingest_and_lookup() -> Result<(), ResolveError> {
        let index = build(&[ADA])?;
        for bad in [
            "",
            "SmTp:a@example.org",
            "smtp:bad..name@example.org",
            "sip:a@-example.org",
            "SIP:a@example.org\r\n",
            "smtp:a@x\0",
            "X400:unknown",
            "X500:/o=A//cn=B",
            "X500:/o=A/ou=B/cn=C\u{7f}",
            "X500:/o=A/ou=B/cn=C\tD",
            "smtp:IMCEAEX-bad@example.org",
            "smtp:IMCEAEX-_o=x_ou=y_cn=z@other.org",
        ] {
            assert!(index.resolve(bad).is_err(), "{bad:?}");
            let row = Recipient {
                proxy_addresses: &["SMTP:a@example.org", bad],
                ..ADA
            };
            assert!(build(&[row]).is_err(), "{bad:?}");
        }
        let row = Recipient {
            legacy_exchange_dn: Some("/o=A/ou=B/cn=C\n"),
            ..ADA
        };
        assert_eq!(
            build(&[row]).err(),
            Some(Attributes(MapError::InvalidLegacyDn))
        );
        Ok(())
    }

    #[test]
    fn two_segment_x500_and_imceaex_resolve_to_the_same_owner() -> Result<(), ResolveError> {
        let x500 = "X500:/o=A/cn=B";
        let address = "IMCEAEX-_o=A_cn=B@example.org";
        let index = build(&[Recipient {
            proxy_addresses: &["SMTP:ada@example.org", x500],
            ..ADA
        }])?;
        assert_eq!(decode_imceaex(address)?, ("/o=A/cn=B".into(), DOMAIN));
        for query in [x500, address] {
            assert_eq!(index.resolve(query)?.map(|r| r.id), Some(ADA.id), "{query}");
        }
        Ok(())
    }

    #[test]
    fn exchange_escape_vector_preserves_case_and_decodes_once() -> Result<(), ResolveError> {
        let dn = "/O=Example/OU=Exchange Administrative Group (ABC)/CN=Recipients/CN=A_B+20.Z-1@X";
        let address = "IMCEAEX-_O=Example_OU=Exchange+20Administrative+20Group+20+28ABC+29_CN=Recipients_CN=A+5FB+2B20+2EZ-1+40X@example.org";
        assert_eq!(encode_imceaex(dn, "Example.ORG")?, address);
        assert_eq!(decode_imceaex(address)?, (dn.into(), DOMAIN));
        assert_eq!(decode_imceaex(&address.replace("+5F", "+5f"))?.0, dn);
        let alias = format!("smtp:{address}");
        let row = Recipient {
            proxy_addresses: &["SMTP:a@example.org", &alias],
            ..ADA
        };
        let index = build(&[row])?;
        assert_eq!(index.resolve(dn)?.map(|r| r.id), Some(ADA.id));
        assert_eq!(index.resolve(address)?.map(|r| r.id), Some(ADA.id));
        assert_eq!(
            index.resolve(&address.replace(DOMAIN, "other.org")),
            Err(InvalidDomain)
        );
        Ok(())
    }

    #[test]
    fn invalid_escapes_controls_and_noncanonical_encodings_fail_closed() {
        for tail in [
            "+", "+1", "+G0", "+00", "+09", "+0A", "+0d", "+7F", "+80", "+FF", "+2Fcn=B", "+41",
            "+3D", "+5C", " ", "_", "/cn=B", "é", "\r", "@invalid",
        ] {
            let address = format!("IMCEAEX-_o=A_ou=B_cn=C{tail}@example.org");
            assert!(decode_imceaex(&address).is_err(), "{tail:?}");
        }
        for address in [
            "",
            "IMCEAEX-@example.org",
            "IMCEAEX-_o=A__cn=B@example.org",
            "IMCEAEX-_o=A_ou=B_cn=C",
            "IMCEAEX-_o=A_ou=B_cn=C@",
            "IMCEAX500-_o=A_ou=B_cn=C@example.org",
        ] {
            assert!(decode_imceaex(address).is_err(), "{address:?}");
        }
        for domain in ["", "bad..name", "a@b", "x\r\n", "-bad.example", "a_b", "é"] {
            assert_eq!(encode_imceaex("/o=A/ou=B/cn=C", domain), Err(InvalidDomain));
            assert_eq!(
                ProxyAddressResolver::build(VIEWER, domain, &[]).err(),
                Some(InvalidDomain)
            );
        }
    }

    #[test]
    fn respects_encoded_and_decoded_byte_limits() -> Result<(), ResolveError> {
        let prefix = "/o=A/ou=B/cn=";
        let n = MAX_SMTP_BYTES - IMCEAEX.len() - DOMAIN.len() - 1;
        let dn = format!("{prefix:x<n$}");
        let address = encode_imceaex(&dn, DOMAIN)?;
        assert_eq!(address.len(), MAX_SMTP_BYTES);
        assert_eq!(decode_imceaex(&address)?.0, dn);
        assert_eq!(
            encode_imceaex(&format!("{dn}x"), DOMAIN),
            Err(InvalidImceaex)
        );
        assert_eq!(decode_imceaex(&format!("{address}x")), Err(InvalidImceaex));
        let dn = format!("{prefix:x<MAX_LEGACY_DN_BYTES$}");
        let row = Recipient {
            legacy_exchange_dn: Some(&dn),
            ..ADA
        };
        let index = build(&[row])?;
        assert_eq!(
            index.resolve(&format!("X500:{dn}"))?.map(|r| r.id),
            Some(ADA.id)
        );
        assert!(index.resolve(&format!("X500:{dn}x")).is_err());
        assert!(build(&[Recipient {
            legacy_exchange_dn: Some(&format!("{dn}x")),
            ..ADA
        }])
        .is_err());
        Ok(())
    }

    #[test]
    fn aggregate_limit_charges_every_visible_value_before_deduplication() {
        let names: Vec<_> = (0..MAX_TOTAL_PROXIES / MAX_PROXY_ADDRESSES)
            .map(|n| {
                (
                    format!("SMTP:user{n}@example.org"),
                    format!("smtp:user{n}@example.org"),
                )
            })
            .collect();
        let proxies: Vec<_> = names
            .iter()
            .map(|(primary, alias)| {
                let mut values = [alias.as_str(); MAX_PROXY_ADDRESSES];
                values[0] = primary;
                values
            })
            .collect();
        let mut rows: Vec<_> = (100_i64..)
            .zip(&proxies)
            .map(|(id, proxy_addresses)| Recipient {
                id,
                proxy_addresses,
                ..BOB
            })
            .collect();
        rows.push(Recipient {
            hidden: true,
            ..ADA
        });
        assert!(build(&rows).is_ok());
        rows.push(ADA);
        assert_eq!(build(&rows).err(), Some(TooManyProxies));
    }

    #[test]
    fn counts_raw_rows_and_proxies_before_deduplication() {
        let hidden = Recipient {
            hidden: true,
            ..ADA
        };
        assert!(build(&vec![hidden; MAX_RECIPIENTS]).is_ok());
        assert_eq!(
            build(&vec![hidden; MAX_RECIPIENTS + 1]).err(),
            Some(TooManyRecipients)
        );
        let mut proxies = vec!["smtp:alias@example.org"; MAX_PROXY_ADDRESSES];
        proxies[0] = "SMTP:a@example.org";
        assert!(build(&[Recipient {
            proxy_addresses: &proxies,
            ..ADA
        }])
        .is_ok());
        proxies.push("smtp:alias@example.org");
        assert_eq!(
            build(&[Recipient {
                proxy_addresses: &proxies,
                ..ADA
            }])
            .err(),
            Some(TooManyProxies)
        );
    }
}
