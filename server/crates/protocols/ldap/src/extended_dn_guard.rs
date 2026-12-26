//! AD Extended DN hex mode for domain principals. The caller supplies the
//! authenticated tenant's domain SID and separately verifies directory visibility
//! and the association between the GUID, SID and DN. This does not enable the
//! control on the GAL listener.
#![forbid(unsafe_code)]

use crate::control_allowlist::RequestControl;
use crate::schema_attr_validator::validate_dn;
use crate::vlv_sort_plan::MAX_DN_BYTES;
use std::fmt;

pub const LDAP_SERVER_EXTENDED_DN_OID: &str = "1.2.840.113556.1.4.529";
const GUID_BYTES: usize = 16;
const DOMAIN_SID_BYTES: usize = 24;
const OBJECT_SID_BYTES: usize = 28;
pub const MAX_EXTENDED_DN_BYTES: usize =
    "<GUID=>;<SID=>;".len() + 2 * (GUID_BYTES + OBJECT_SID_BYTES) + MAX_DN_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtendedDnError {
    InvalidControl,
    LimitExceeded,
    InvalidEnvelope,
    InvalidGuid,
    InvalidSid,
    InvalidTenantSid,
    DomainMismatch,
    InvalidDn,
}

/// Binary identifiers retain AD wire byte order. The DN retains its escapes.
#[derive(Eq, PartialEq)]
pub struct ExtendedDn<'a> {
    pub guid: [u8; GUID_BYTES],
    pub sid: [u8; OBJECT_SID_BYTES],
    pub dn: &'a str,
}

impl fmt::Debug for ExtendedDn<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExtendedDn(..)")
    }
}

/// Check a single search control. Accept the omitted default or the exact
/// BER SEQUENCE { INTEGER 0 }. String mode (1) is outside this profile.
pub fn validate_extended_dn_control(control: RequestControl<'_>) -> Result<(), ExtendedDnError> {
    match (control.oid, control.value) {
        (LDAP_SERVER_EXTENDED_DN_OID, None | Some([0x30, 3, 0x02, 1, 0])) => Ok(()),
        _ => Err(ExtendedDnError::InvalidControl),
    }
}

/// Parse exactly `<GUID=...>;<SID=...>;DN`. Both identifiers and the trusted
/// domain SID are contiguous hex octets. Require a complete S-1-5-21-X-Y-Z
/// domain and exactly one additional, nonzero RID on the object.
pub fn parse_extended_dn<'a>(
    value: &'a str,
    tenant_domain_sid_hex: &str,
) -> Result<ExtendedDn<'a>, ExtendedDnError> {
    use ExtendedDnError::*;
    let expected = tenant_domain(tenant_domain_sid_hex)?;
    if value.len() > MAX_EXTENDED_DN_BYTES {
        return Err(LimitExceeded);
    }
    let (guid, rest) = value
        .strip_prefix("<GUID=")
        .and_then(|s| s.split_once(">;<SID="))
        .ok_or(InvalidEnvelope)?;
    let (sid, dn) = rest.split_once(">;").ok_or(InvalidEnvelope)?;
    let guid = decode_hex::<GUID_BYTES>(guid)
        .filter(|id| *id != [0; GUID_BYTES])
        .ok_or(InvalidGuid)?;
    let sid = decode_hex::<OBJECT_SID_BYTES>(sid).ok_or(InvalidSid)?;
    check_domain(sid, expected)?;
    validate_dn(dn).map_err(|_| InvalidDn)?;
    Ok(ExtendedDn { guid, sid, dn })
}

fn tenant_domain(hex: &str) -> Result<[u8; 12], ExtendedDnError> {
    use ExtendedDnError::InvalidTenantSid;
    let tenant = decode_hex::<DOMAIN_SID_BYTES>(hex).ok_or(InvalidTenantSid)?;
    // Revision, subauthority count, big-endian NT authority, then little-endian
    // subauthorities. The two counts differ, so a raw prefix check is wrong.
    let [1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, expected @ ..] = tenant else {
        return Err(InvalidTenantSid);
    };
    if expected == [0; 12] {
        return Err(InvalidTenantSid);
    }
    Ok(expected)
}

fn check_domain(sid: [u8; OBJECT_SID_BYTES], expected: [u8; 12]) -> Result<(), ExtendedDnError> {
    use ExtendedDnError::*;
    let [1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, actual @ .., a, b, c, d] = sid else {
        return Err(InvalidSid);
    };
    if u32::from_le_bytes([a, b, c, d]) == 0 {
        return Err(InvalidSid);
    }
    if actual != expected {
        return Err(DomainMismatch);
    }
    Ok(())
}

fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let (pairs, tail) = hex.as_bytes().as_chunks::<2>();
    if pairs.len() != N || !tail.is_empty() {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
        let high = char::from(high).to_digit(16)?;
        let low = char::from(low).to_digit(16)?;
        *byte = u8::try_from((high << 4) | low).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ExtendedDnError::*;

    const GUID: &str = "00112233445566778899aaBBccDDeeFF";
    const DOMAIN: &str = "0104000000000005150000000100000002000000ab000000";
    const SID: &str = "0105000000000005150000000100000002000000AB000000e8030000";

    fn entry(dn: &str) -> String {
        format!("<GUID={GUID}>;<SID={SID}>;{dn}")
    }

    #[test]
    fn control_requires_the_exact_oid_and_hex_mode() {
        let control = RequestControl {
            oid: "1.2.840.113556.1.4.529",
            criticality: true,
            value: None,
        };
        assert_eq!(validate_extended_dn_control(control), Ok(()));
        let explicit = RequestControl {
            criticality: false,
            value: Some(&[0x30, 3, 2, 1, 0]),
            ..control
        };
        assert_eq!(validate_extended_dn_control(explicit), Ok(()));
        assert_eq!(
            validate_extended_dn_control(RequestControl {
                oid: "1.2.840.113556.1.4.5290",
                ..explicit
            }),
            Err(InvalidControl)
        );
        for value in [
            &[][..],
            &[0x30, 3, 2, 1],
            &[0x30, 3, 2, 1, 1],
            &[0x30, 3, 2, 1, 0, 0],
            &[0x30, 4, 2, 2, 0, 0],
        ] {
            assert_eq!(
                validate_extended_dn_control(RequestControl {
                    value: Some(value),
                    ..control
                }),
                Err(InvalidControl)
            );
        }
    }

    #[test]
    fn preserves_wire_order_and_escaped_dn() -> Result<(), ExtendedDnError> {
        let dn = r"CN=\#One\, Two\;Three+UID=a\+b,OU=J\C3\B6rg,DC=example";
        let value = entry(dn);
        let parsed = parse_extended_dn(&value, DOMAIN)?;
        assert_eq!(parsed.dn, dn);
        assert_eq!(
            parsed.guid,
            0x00112233445566778899aabbccddeeff_u128.to_be_bytes()
        );
        assert!(parsed.sid.ends_with(&1000_u32.to_le_bytes()));
        assert_eq!(format!("{parsed:?}"), "ExtendedDn(..)");
        Ok(())
    }

    #[test]
    fn rejects_missing_reordered_or_repeated_fields() {
        for value in [
            "CN=x".to_owned(),
            format!("<GUID={GUID}>;CN=x"),
            format!("<SID={SID}>;<GUID={GUID}>;CN=x"),
            format!("<GUID={GUID}>;<GUID={GUID}>;<SID={SID}>;CN=x"),
            entry(&format!("<SID={SID}>;CN=x")),
            entry("CN=x;<GUID=extra>"),
            entry("CN=x").replace(">;", "> ;"),
            entry("CN=x").replace("GUID", "GU\u{2066}ID"),
        ] {
            assert!(parse_extended_dn(&value, DOMAIN).is_err());
        }
    }

    #[test]
    fn identifiers_are_exact_width_hex() {
        let value = entry("CN=x");
        for guid in [
            "0".repeat(32),
            format!("{GUID}0"),
            GUID.replacen('0', "", 1),
            GUID.replacen('0', "+", 1),
            GUID.replace("00", "é"),
            "00112233-4455-6677-8899-aabbccddeeff".to_owned(),
        ] {
            assert_eq!(
                parse_extended_dn(&value.replace(GUID, &guid), DOMAIN),
                Err(InvalidGuid)
            );
        }
        for sid in [
            format!("{SID}00"),
            SID.replacen('0', "", 1),
            SID.replace("e8", "g8"),
            SID.replace("0105", "0205"),
            SID.replace("0105", "0104"),
            SID.replace("0515", "0615"),
            SID.replace("15000000", "00000015"),
            SID.replace("e803", "0000"),
            "S-1-5-21-1-2-171-1000".to_owned(),
        ] {
            assert_eq!(
                parse_extended_dn(&value.replace(SID, &sid), DOMAIN),
                Err(InvalidSid)
            );
        }
    }

    #[test]
    fn requires_a_complete_trusted_domain_and_matches_every_component() {
        let value = entry("CN=private");
        let oversized = "x".repeat(MAX_EXTENDED_DN_BYTES + 1);
        for tenant in [
            "",
            SID,
            "0104000000000005150000000100000002000000",
            "0105000000000005150000000100000002000000ab000000",
            "010400000000000515000000000000000000000000000000",
            "0104000000000005150000000100000002000000ab00000z",
        ] {
            for input in [value.as_str(), "bad envelope", oversized.as_str()] {
                assert_eq!(parse_extended_dn(input, tenant), Err(InvalidTenantSid));
            }
        }
        for tenant in [
            DOMAIN.replace("01000000", "03000000"),
            DOMAIN.replace("02000000", "04000000"),
            DOMAIN.replace("ab000000", "ab000001"),
        ] {
            let result = parse_extended_dn(&value, &tenant);
            assert_eq!(result, Err(DomainMismatch));
            assert_eq!(format!("{result:?}"), "Err(DomainMismatch)");
        }
    }

    #[test]
    fn rejects_invalid_assertions_and_unsafe_text_after_unescaping() {
        for dn in [
            "",
            "CN=",
            "CN= x",
            "CN=x ",
            "CN=x,",
            "CN=x+uid",
            "CN=x\\",
            r"CN=x\G0",
            "CN=x\r",
            "CN=x\u{061c}",
            "CN=x\u{202e}",
            "CN=x\u{2069}",
            r"CN=x\00",
            r"CN=x\C2\85",
            r"CN=x\E2\80\AE",
            r"CN=x,OU=y\E2\81\A6",
            r"CN=x\ff",
        ] {
            assert_eq!(parse_extended_dn(&entry(dn), DOMAIN), Err(InvalidDn));
        }
    }

    #[test]
    fn byte_limit_includes_the_envelope() {
        let value = entry(&format!("{:x<MAX_DN_BYTES$}", "CN="));
        assert_eq!(value.len(), MAX_EXTENDED_DN_BYTES);
        assert!(parse_extended_dn(&value, DOMAIN).is_ok());
        assert_eq!(
            parse_extended_dn(&format!("{value}x"), DOMAIN),
            Err(LimitExceeded)
        );
    }
}
