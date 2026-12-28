//! Map one decoded Exchange AD entry. The caller owns directory visibility and
//! routing policy. A syntactically valid target does not authorize forwarding.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub const MAX_PROXY_ADDRESSES: usize = 128;
pub const MAX_SMTP_BYTES: usize = 254;
pub const MAX_LEGACY_DN_BYTES: usize = 1024;
const MAX_PROXY_BYTES: usize = MAX_LEGACY_DN_BYTES + "X500:".len();

/// Single-valued attributes are absent or contain their original LDAP text.
#[derive(Clone, Copy, Default)]
pub struct AdAttributes<'a> {
    pub mail: Option<&'a str>,
    pub proxy_addresses: &'a [&'a str],
    pub legacy_exchange_dn: Option<&'a str>,
    pub ms_exch_hide_from_address_lists: Option<&'a str>,
    pub ms_exch_recipient_display_type: Option<&'a str>,
    pub target_address: Option<&'a str>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ExchangeRecipient<'a> {
    pub mail: Option<String>,
    pub primary_smtp: String,
    pub smtp_aliases: BTreeSet<String>,
    pub x500_aliases: BTreeSet<&'a str>,
    pub sip_addresses: BTreeSet<String>,
    pub legacy_exchange_dn: Option<&'a str>,
    pub hidden: bool,
    pub recipient_display_type: Option<RecipientDisplayType>,
    /// Bare SMTP mailbox, independent of the primary and alias list.
    pub target_address: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    InvalidMail,
    TooManyProxies,
    InvalidProxy,
    DuplicatePrimary,
    MissingPrimary,
    InvalidLegacyDn,
    InvalidHideFlag,
    InvalidDisplayType,
    InvalidTargetAddress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientDisplayType {
    MailboxUser,
    DistributionGroup,
    PublicFolder,
    DynamicDistributionGroup,
    Organization,
    PrivateDistributionList,
    RemoteMailUser,
    ConferenceRoomMailbox,
    EquipmentMailbox,
    ArbitrationMailbox,
    MailboxPlan,
    LinkedUser,
    RoomList,
    SecurityDistributionGroup,
    SyncedMailboxUser,
    SyncedConferenceRoomMailbox,
    SyncedEquipmentMailbox,
    Unknown(i32),
}

/// The explicit SMTP primary wins over mail. Never promote an alias or target.
/// Count all proxies before deduplication. Accept only SMTP, X500 and SIP
/// proxies and keep the three namespaces separate.
pub fn map_ad_attributes(attrs: AdAttributes<'_>) -> Result<ExchangeRecipient<'_>, MapError> {
    use MapError::*;
    if attrs.proxy_addresses.len() > MAX_PROXY_ADDRESSES {
        return Err(TooManyProxies);
    }
    let mail = attrs
        .mail
        .map(|s| mailbox(s).ok_or(InvalidMail))
        .transpose()?;
    let mut primary = None;
    let mut smtp_aliases = BTreeSet::new();
    let mut x500_aliases = BTreeSet::new();
    let mut sip_addresses = BTreeSet::new();
    for &raw in attrs.proxy_addresses {
        if raw.len() > MAX_PROXY_BYTES {
            return Err(InvalidProxy);
        }
        match raw.split_once(':').ok_or(InvalidProxy)? {
            ("SMTP", _) if primary.is_some() => return Err(DuplicatePrimary),
            ("SMTP", value) => primary = Some(mailbox(value).ok_or(InvalidProxy)?),
            ("smtp", value) => {
                smtp_aliases.insert(mailbox(value).ok_or(InvalidProxy)?);
            }
            ("X500" | "x500", value) => {
                // V026 trims outer spaces after checking the raw byte limit.
                x500_aliases.insert(legacy_dn(value.trim_matches(' ')).ok_or(InvalidProxy)?);
            }
            ("SIP" | "sip", value) => {
                sip_addresses.insert(mailbox(value).ok_or(InvalidProxy)?);
            }
            _ => return Err(InvalidProxy),
        }
    }
    let primary_smtp = primary.or_else(|| mail.clone()).ok_or(MissingPrimary)?;
    smtp_aliases.remove(&primary_smtp);

    Ok(ExchangeRecipient {
        mail,
        primary_smtp,
        smtp_aliases,
        x500_aliases,
        sip_addresses,
        legacy_exchange_dn: attrs
            .legacy_exchange_dn
            .map(|s| legacy_dn(s).ok_or(InvalidLegacyDn))
            .transpose()?,
        hidden: match attrs.ms_exch_hide_from_address_lists {
            None | Some("0") => false,
            Some("1") => true,
            Some(s) if s.eq_ignore_ascii_case("true") => true,
            Some(s) if s.eq_ignore_ascii_case("false") => false,
            _ => return Err(InvalidHideFlag),
        },
        recipient_display_type: attrs
            .ms_exch_recipient_display_type
            .map(display_type)
            .transpose()?,
        target_address: attrs.target_address.map(target_address).transpose()?,
    })
}

fn target_address(raw: &str) -> Result<String, MapError> {
    raw.strip_prefix("SMTP:")
        .or_else(|| raw.strip_prefix("smtp:"))
        .and_then(mailbox)
        .ok_or(MapError::InvalidTargetAddress)
}

// Use the same ASCII dot-atom and DNS label profile as split-domain routing.
fn mailbox(value: &str) -> Option<String> {
    if value.len() > MAX_SMTP_BYTES {
        return None;
    }
    let (local, domain) = value.split_once('@')?;
    if local.len() > 64
        || local.split('.').any(str::is_empty)
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-./=?^_`{|}~".contains(&b))
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

// Historical X500 names need not follow the current Exchange o/ou/cn layout.
// The resolver and IMCEAEX codec use the original bytes after validation,
// so require an unpadded DN here and preserve whitespace inside components.
fn legacy_dn(value: &str) -> Option<&str> {
    if value.len() > MAX_LEGACY_DN_BYTES
        || !value.is_ascii()
        || value.contains(char::is_control)
        || value.trim() != value
    {
        return None;
    }
    for part in value.strip_prefix('/')?.split('/') {
        let (name, text) = part.split_once('=')?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric())
            || matches!(text.trim(), "" | "." | "..")
            || text.contains('\\')
        {
            return None;
        }
    }
    Some(value)
}

fn display_type(raw: &str) -> Result<RecipientDisplayType, MapError> {
    use RecipientDisplayType::*;
    // LDAP Integer is signed decimal. The longest i32 is "-2147483648".
    if raw.len() > 11
        || raw.starts_with('+')
        || raw.starts_with("-0")
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(MapError::InvalidDisplayType);
    }
    let number = raw
        .parse::<i32>()
        .map_err(|_| MapError::InvalidDisplayType)?;
    Ok(match number {
        0 | 1_073_741_824 => MailboxUser,
        1 => DistributionGroup,
        2 => PublicFolder,
        3 => DynamicDistributionGroup,
        4 => Organization,
        5 => PrivateDistributionList,
        6 | 1_073_741_830 => RemoteMailUser,
        7 => ConferenceRoomMailbox,
        8 => EquipmentMailbox,
        10 => ArbitrationMailbox,
        11 => MailboxPlan,
        12 => LinkedUser,
        15 => RoomList,
        1_073_741_833 => SecurityDistributionGroup,
        -2_147_483_642 | -1_073_741_818 => SyncedMailboxUser,
        -2_147_481_850 => SyncedConferenceRoomMailbox,
        -2_147_481_594 => SyncedEquipmentMailbox,
        other => Unknown(other),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy_address_resolver::{
        decode_imceaex, encode_imceaex, ProxyAddressResolver, Recipient, ResolveError, Scope,
    };

    fn entry() -> AdAttributes<'static> {
        AdAttributes {
            mail: Some("Ada@Example.org"),
            ..AdAttributes::default()
        }
    }

    #[test]
    fn maps_exchange_entry_without_mixing_address_types() -> Result<(), MapError> {
        let dn = "/o=Example/ou=Administrative Group (ABC)/cn=Recipients/cn=Ada";
        let recipient = map_ad_attributes(AdAttributes {
            mail: Some("Ada@Example.org"),
            proxy_addresses: &[
                "smtp:user@example.org",
                "smtp:Ada.L+tag@example.org",
                "SMTP:User@EXAMPLE.org",
                "smtp:ada.l+TAG@example.org",
                "X500:/O=Example/OU=Old/CN=Ada",
                "SIP:Ada@voice.example.org",
            ],
            legacy_exchange_dn: Some(dn),
            ms_exch_hide_from_address_lists: Some("TRUE"),
            ms_exch_recipient_display_type: Some("-2147483642"),
            target_address: Some("SMTP:User@route.example.org"),
        })?;
        assert_eq!(recipient.mail.as_deref(), Some("ada@example.org"));
        assert_eq!(recipient.primary_smtp, "user@example.org");
        assert_eq!(
            recipient.smtp_aliases,
            BTreeSet::from(["ada.l+tag@example.org".into()])
        );
        assert_eq!(
            recipient.x500_aliases,
            BTreeSet::from(["/O=Example/OU=Old/CN=Ada"])
        );
        assert_eq!(
            recipient.sip_addresses,
            BTreeSet::from(["ada@voice.example.org".into()])
        );
        assert_eq!(recipient.legacy_exchange_dn, Some(dn));
        assert!(recipient.hidden);
        assert_eq!(
            recipient.recipient_display_type,
            Some(RecipientDisplayType::SyncedMailboxUser)
        );
        assert_eq!(
            recipient.target_address.as_deref(),
            Some("user@route.example.org")
        );
        Ok(())
    }

    #[test]
    fn only_mail_can_supply_a_missing_primary() -> Result<(), MapError> {
        let attrs = AdAttributes {
            proxy_addresses: &["smtp:ada@example.org", "smtp:alias@example.org"],
            ..entry()
        };
        let recipient = map_ad_attributes(attrs)?;
        assert_eq!(recipient.primary_smtp, "ada@example.org");
        assert_eq!(
            recipient.smtp_aliases,
            BTreeSet::from(["alias@example.org".into()])
        );
        assert!(!recipient.hidden);
        assert_eq!(recipient.recipient_display_type, None);
        assert_eq!(recipient.target_address, None);
        assert_eq!(
            map_ad_attributes(AdAttributes {
                mail: None,
                target_address: Some("smtp:other@example.org"),
                ..attrs
            }),
            Err(MapError::MissingPrimary)
        );
        let primary_only = map_ad_attributes(AdAttributes {
            proxy_addresses: &["SMTP:ada@example.org"],
            ..AdAttributes::default()
        })?;
        assert_eq!(primary_only.primary_smtp, "ada@example.org");
        assert_eq!(primary_only.mail, None);
        Ok(())
    }

    #[test]
    fn rejects_even_identical_duplicate_primaries() {
        for second in ["SMTP:ada@example.org", "SMTP:b@example.org"] {
            assert_eq!(
                map_ad_attributes(AdAttributes {
                    proxy_addresses: &["SMTP:ada@example.org", second],
                    ..entry()
                }),
                Err(MapError::DuplicatePrimary)
            );
        }
    }

    #[test]
    fn rejects_malformed_or_ambiguous_proxies() {
        for raw in [
            "",
            "ada@example.org",
            "SmTp:ada@example.org",
            "SMTP:",
            "smtp: a@example.org",
            "SMTP:a@example.org\r\nsmtp:b@example.org",
            "smtp:a@example.org\0",
            "X500:/o=Example//cn=Ada",
            "SIP:bad",
            "other:a@example.org",
        ] {
            assert_eq!(
                map_ad_attributes(AdAttributes {
                    proxy_addresses: &["smtp:valid@example.org", raw],
                    ..entry()
                }),
                Err(MapError::InvalidProxy),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn bad_mail_fails_even_with_an_explicit_primary() {
        for raw in [
            "",
            "@example.org",
            "a@",
            "a@@example.org",
            "a..b@example.org",
            ".a@example.org",
            "a.@example.org",
            "a@-example.org",
            "a@example-.org",
            "a@example..org",
            "a@example.org\n",
            "<a@example.org>",
            "SMTP:a@example.org",
            "a@exämple.org",
        ] {
            assert_eq!(
                map_ad_attributes(AdAttributes {
                    mail: Some(raw),
                    proxy_addresses: &["SMTP:a@example.org"],
                    ..AdAttributes::default()
                }),
                Err(MapError::InvalidMail),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn historical_x500_resolves_by_dn_and_imceaex() -> Result<(), ResolveError> {
        let scope = Scope {
            tenant_id: 7,
            abp_segment: Some("east"),
        };
        let row = Recipient {
            id: 11,
            scope,
            hidden: false,
            proxy_addresses: &["SMTP:Owner@mk.test", "X500: /o=Org/cn=Old A:1 "],
            legacy_exchange_dn: Some("/o=Org/cn=New"),
        };
        let index = ProxyAddressResolver::build(scope, "mk.test", &[row])?;
        let dn = "/o=Org/cn=Old A:1";
        let address = "IMCEAEX-_o=Org_cn=Old+20A+3A1@mk.test";
        assert_eq!(encode_imceaex(dn, "mk.test")?, address);
        assert_eq!(decode_imceaex(address)?.0, dn);
        assert!(decode_imceaex("IMCEAEX-_o=Org_cn=Old+20A+3A1+20@mk.test").is_err());
        for query in [dn, "X500:/O=ORG/CN=OLD A:1", address, "/o=Org/cn=New"] {
            assert_eq!(index.resolve(query)?.map(|r| r.id), Some(row.id), "{query}");
        }
        assert_eq!(index.resolve("/o=Org/cn=Old  A:1")?, None);
        Ok(())
    }

    #[test]
    fn preserves_component_text_after_the_first_equals() {
        for dn in ["/cn= A=B", "/O=Org/OU1=Old /CN=A"] {
            assert_eq!(legacy_dn(dn), Some(dn));
        }
    }

    #[test]
    fn rejects_malformed_legacy_dn_components() {
        for raw in [
            "o=Ex/ou=Grp/cn=A",
            "/=Ex/cn=A",
            "/o=Ex/c-n=A",
            "/o=Ex/cn",
            "/o=Ex//cn=A",
            "/o=/ou=Grp/cn=A",
            "/o=Ex/ou= /cn=A",
            "/o=Ex/ou=Grp/cn=",
            "/o=Ex/ou=Grp/cn=A/",
            "/o=Ex/cn=.",
            "/o=Ex/ou=Grp/cn=..",
            "/o=Ex/cn=Å",
            "/o=Ex/ou=Grp/cn=A\r\n",
            "/o=Ex/ou=Grp/cn=A\0",
            "/o=Ex/ou=Grp/cn=A\\B",
        ] {
            assert_eq!(
                map_ad_attributes(AdAttributes {
                    legacy_exchange_dn: Some(raw),
                    ..entry()
                }),
                Err(MapError::InvalidLegacyDn),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn hide_flag_never_defaults_on_invalid_input() -> Result<(), MapError> {
        for (raw, hidden) in [("1", true), ("0", false), ("True", true), ("FALSE", false)] {
            let recipient = map_ad_attributes(AdAttributes {
                ms_exch_hide_from_address_lists: Some(raw),
                ..entry()
            })?;
            assert_eq!(recipient.hidden, hidden);
        }
        for raw in ["", "2", "yes", " TRUE", "false\r"] {
            assert_eq!(
                map_ad_attributes(AdAttributes {
                    ms_exch_hide_from_address_lists: Some(raw),
                    ..entry()
                }),
                Err(MapError::InvalidHideFlag)
            );
        }
        Ok(())
    }

    #[test]
    fn classifies_signed_display_types_and_preserves_unknown_codes() {
        use RecipientDisplayType::*;
        for (raw, expected) in [
            ("0", MailboxUser),
            ("1", DistributionGroup),
            ("2", PublicFolder),
            ("3", DynamicDistributionGroup),
            ("6", RemoteMailUser),
            ("7", ConferenceRoomMailbox),
            ("8", EquipmentMailbox),
            ("1073741824", MailboxUser),
            ("1073741833", SecurityDistributionGroup),
            ("-2147481850", SyncedConferenceRoomMailbox),
            ("-2147481594", SyncedEquipmentMailbox),
            ("-2147483648", Unknown(i32::MIN)),
            ("2147483647", Unknown(i32::MAX)),
        ] {
            assert_eq!(display_type(raw), Ok(expected));
        }
        for raw in [
            "",
            "01",
            "-0",
            "+1",
            "7\n",
            "x",
            "2147483648",
            "-2147483649",
            "123456789012",
        ] {
            assert_eq!(display_type(raw), Err(MapError::InvalidDisplayType));
        }
    }

    #[test]
    fn routing_requires_one_prefixed_smtp_mailbox() {
        assert_eq!(
            target_address("smtp:A@route.example.org"),
            Ok("a@route.example.org".into())
        );
        for raw in [
            "a@example.org",
            "SIP:a@example.org",
            "SMTP:",
            "smtp:a@b,c@d",
            "smtp:a@example.org\r\nBcc:b@example.org",
            "SMTP:a@bad_host",
            "smtp:a@example.org ",
        ] {
            assert_eq!(target_address(raw), Err(MapError::InvalidTargetAddress));
        }
    }

    #[test]
    fn limits_apply_before_deduplication_and_at_exact_byte_boundaries() {
        let proxy = "smtp:alias@example.org";
        assert!(map_ad_attributes(AdAttributes {
            proxy_addresses: &[proxy; MAX_PROXY_ADDRESSES],
            ..entry()
        })
        .is_ok());
        assert_eq!(
            map_ad_attributes(AdAttributes {
                proxy_addresses: &[proxy; MAX_PROXY_ADDRESSES + 1],
                ..entry()
            }),
            Err(MapError::TooManyProxies)
        );
        let label = "a".repeat(63);
        let address = format!("{}@{label}.{label}.{}", "b".repeat(64), "c".repeat(61));
        assert_eq!(address.len(), MAX_SMTP_BYTES);
        assert!(mailbox(&address).is_some());
        assert!(mailbox(&format!("{address}x")).is_none());
        assert!(mailbox(&format!("{}@example.org", "a".repeat(65))).is_none());
        assert!(mailbox(&format!("a@{label}x.org")).is_none());

        let dn = format!("{:x<MAX_LEGACY_DN_BYTES$}", "/o=Ex/ou=Grp/cn=");
        assert_eq!(legacy_dn(&dn), Some(dn.as_str()));
        assert!(legacy_dn(&format!("{dn}x")).is_none());
        let oversized = format!("X500:{dn}x");
        assert_eq!(
            map_ad_attributes(AdAttributes {
                proxy_addresses: &[&oversized],
                ..entry()
            }),
            Err(MapError::InvalidProxy)
        );
    }
}
