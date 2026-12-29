//! RFC 4511 §4.1.11 admission for GAL search requests. Inspect the original
//! controls field before codec conversion, which loses some criticality bits.
//! Callers must use only the admitted controls and enforce directory visibility
//! separately. This module neither dispatches searches nor grants admin scope.
#![forbid(unsafe_code)]

use ldap3_proto::proto::LdapResultCode::{
    self, AdminLimitExceeded, InsufficentAccessRights, ProtocolError, UnavailableCriticalExtension,
};
use std::fmt;

pub const PAGED_RESULTS_OID: &str = "1.2.840.113556.1.4.319";
pub const SERVER_SIDE_SORT_OID: &str = "1.2.840.113556.1.4.473";
pub const VLV_OID: &str = "2.16.840.1.113730.3.4.9";
pub const SHOW_DELETED_OID: &str = "1.2.840.113556.1.4.417";

pub const MAX_CONTROLS: usize = 16;
pub const MAX_OID_BYTES: usize = 128;
pub const MAX_VALUE_BYTES: usize = 16 * 1024;
pub const MAX_TOTAL_VALUE_BYTES: usize = 64 * 1024;
pub const MAX_SORT_KEYS: usize = 16;

/// Supplied by the authenticated session, never by the request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ControlScope {
    #[default]
    User,
    Admin,
}

/// A lossless view of one Control, with absent criticality defaulted to false.
#[derive(Clone, Copy)]
pub struct RequestControl<'a> {
    pub oid: &'a str,
    pub criticality: bool,
    pub value: Option<&'a [u8]>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AdmittedControl<'a> {
    pub criticality: bool,
    pub control: GalControl<'a>,
}

#[derive(Eq, PartialEq)]
pub enum GalControl<'a> {
    PagedResults {
        size: u32,
        cookie: &'a [u8],
    },
    ServerSideSort(Vec<SortKey<'a>>),
    VirtualListView {
        before_count: u32,
        after_count: u32,
        target: VlvTarget<'a>,
        context_id: Option<&'a [u8]>,
    },
    ShowDeleted,
}

impl fmt::Debug for GalControl<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PagedResults { size, .. } => f
                .debug_struct("PagedResults")
                .field("size", size)
                .finish_non_exhaustive(),
            Self::ServerSideSort(keys) => {
                f.debug_tuple("ServerSideSort").field(&keys.len()).finish()
            }
            Self::VirtualListView {
                before_count,
                after_count,
                target,
                ..
            } => f
                .debug_struct("VirtualListView")
                .field("before_count", before_count)
                .field("after_count", after_count)
                .field("target", target)
                .finish_non_exhaustive(),
            Self::ShowDeleted => f.write_str("ShowDeleted"),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct SortKey<'a> {
    pub attribute: &'a str,
    pub ordering_rule: Option<&'a str>,
    pub reverse: bool,
}

#[derive(Eq, PartialEq)]
pub enum VlvTarget<'a> {
    ByOffset { offset: u32, content_count: u32 },
    GreaterThanOrEqual(&'a [u8]),
}

impl fmt::Debug for VlvTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ByOffset {
                offset,
                content_count,
            } => f
                .debug_struct("ByOffset")
                .field("offset", offset)
                .field("content_count", content_count)
                .finish(),
            Self::GreaterThanOrEqual(_) => f.write_str("GreaterThanOrEqual(..)"),
        }
    }
}

/// Decode the complete optional LDAPMessage controls field (implicit `[0]`).
/// An empty slice means absent. An explicitly empty Controls is invalid.
pub fn decode_controls(
    field: &[u8],
    scope: ControlScope,
) -> Result<Vec<AdmittedControl<'_>>, LdapResultCode> {
    if field.is_empty() {
        return Ok(Vec::new());
    }
    let mut list = Ber::single(field, 0xa0)?;
    if list.0.is_empty() {
        return Err(ProtocolError);
    }
    let mut controls = Vec::new();
    while !list.0.is_empty() {
        if controls.len() >= MAX_CONTROLS {
            return Err(AdminLimitExceeded);
        }
        let mut fields = Ber(list.take(0x30)?);
        let oid = fields.take(0x04)?;
        if oid.len() > MAX_OID_BYTES {
            return Err(AdminLimitExceeded);
        }
        let oid = std::str::from_utf8(oid).map_err(|_| ProtocolError)?;
        let criticality = fields.boolean_or_false(0x01)?;
        let value = fields.optional(0x04)?;
        fields.finish()?;
        controls.push(RequestControl {
            oid,
            criticality,
            value,
        });
    }
    validate_controls(&controls, scope)
}

/// Validate the whole set before returning any control. Unknown optional
/// controls count against the OID, count and byte limits and are checked for
/// duplicates. A VLV window requires server-side sorting and excludes paging.
pub fn validate_controls<'a>(
    controls: &[RequestControl<'a>],
    scope: ControlScope,
) -> Result<Vec<AdmittedControl<'a>>, LdapResultCode> {
    if controls.len() > MAX_CONTROLS {
        return Err(AdminLimitExceeded);
    }
    // A critical extension must never be silently dropped, even when another
    // control with the same OID was optional or an earlier value was invalid.
    for request in controls {
        if request.oid.len() > MAX_OID_BYTES {
            return Err(AdminLimitExceeded);
        }
        if !numeric_oid(request.oid) {
            return Err(ProtocolError);
        }
        if request.criticality
            && !matches!(
                request.oid,
                PAGED_RESULTS_OID | SERVER_SIDE_SORT_OID | VLV_OID | SHOW_DELETED_OID
            )
        {
            return Err(UnavailableCriticalExtension);
        }
    }

    let mut seen = Vec::new();
    let mut remaining = MAX_TOTAL_VALUE_BYTES;
    let mut admitted = Vec::new();
    for request in controls {
        if seen.contains(&request.oid) {
            return Err(ProtocolError);
        }
        seen.push(request.oid);
        let len = request.value.map_or(0, <[u8]>::len);
        if len > MAX_VALUE_BYTES {
            return Err(AdminLimitExceeded);
        }
        remaining = remaining.checked_sub(len).ok_or(AdminLimitExceeded)?;

        let sequence = || Ber::single(request.value.ok_or(ProtocolError)?, 0x30);
        let control = match request.oid {
            PAGED_RESULTS_OID => {
                let mut fields = sequence()?;
                let size = fields.integer()?;
                let cookie = fields.take(0x04)?;
                fields.finish()?;
                GalControl::PagedResults { size, cookie }
            }
            SERVER_SIDE_SORT_OID => sort_request(sequence()?)?,
            VLV_OID => vlv_request(sequence()?)?,
            SHOW_DELETED_OID => {
                if scope != ControlScope::Admin {
                    return Err(InsufficentAccessRights);
                }
                if request.value.is_some() {
                    return Err(ProtocolError);
                }
                GalControl::ShowDeleted
            }
            _ => continue,
        };
        admitted.push(AdmittedControl {
            criticality: request.criticality,
            control,
        });
    }
    // VLV selects a window in a sorted list and cannot also page that list.
    if seen.contains(&VLV_OID)
        && (!seen.contains(&SERVER_SIDE_SORT_OID) || seen.contains(&PAGED_RESULTS_OID))
    {
        return Err(ProtocolError);
    }
    Ok(admitted)
}

// RFC 4511 LDAPOID requires numeric arcs with a valid ASN.1 root.
pub(super) fn numeric_oid(oid: &str) -> bool {
    if oid.len() > MAX_OID_BYTES
        || !oid.split('.').all(|arc| {
            !arc.is_empty()
                && (arc.len() == 1 || !arc.starts_with('0'))
                && arc.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return false;
    }
    let mut arcs = oid.split('.');
    match (arcs.next(), arcs.next()) {
        (Some("0" | "1"), Some(second)) => second.parse::<u8>().is_ok_and(|n| n <= 39),
        (Some("2"), Some(_)) => true,
        _ => false,
    }
}

fn identifier(bytes: &[u8], allow_options: bool) -> Result<&str, LdapResultCode> {
    let text = std::str::from_utf8(bytes).map_err(|_| ProtocolError)?;
    let mut parts = text.split(';');
    let name = parts.next().ok_or(ProtocolError)?;
    let key = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let descriptor = name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && key(name);
    if !(descriptor || numeric_oid(name)) || !parts.all(|part| allow_options && key(part)) {
        return Err(ProtocolError);
    }
    Ok(text)
}

// RFC 2891 SortKeyList. Only one constructed level below the value SEQUENCE.
fn sort_request(mut list: Ber<'_>) -> Result<GalControl<'_>, LdapResultCode> {
    let mut keys = Vec::new();
    while !list.0.is_empty() {
        if keys.len() >= MAX_SORT_KEYS {
            return Err(AdminLimitExceeded);
        }
        let mut key = Ber(list.take(0x30)?);
        let attribute = identifier(key.take(0x04)?, true)?;
        let ordering_rule = key
            .optional(0x80)?
            .map(|s| identifier(s, false))
            .transpose()?;
        let reverse = key.boolean_or_false(0x81)?;
        key.finish()?;
        keys.push(SortKey {
            attribute,
            ordering_rule,
            reverse,
        });
    }
    if keys.is_empty() {
        return Err(ProtocolError);
    }
    Ok(GalControl::ServerSideSort(keys))
}

fn vlv_request(mut fields: Ber<'_>) -> Result<GalControl<'_>, LdapResultCode> {
    let before_count = fields.integer()?;
    let after_count = fields.integer()?;
    let target = if let Some(bytes) = fields.optional(0xa0)? {
        let mut by_offset = Ber(bytes);
        let offset = by_offset.integer()?;
        if offset == 0 {
            return Err(ProtocolError);
        }
        let content_count = by_offset.integer()?;
        by_offset.finish()?;
        VlvTarget::ByOffset {
            offset,
            content_count,
        }
    } else {
        VlvTarget::GreaterThanOrEqual(fields.take(0x81)?)
    };
    let context_id = fields.optional(0x04)?;
    fields.finish()?;
    Ok(GalControl::VirtualListView {
        before_count,
        after_count,
        target,
        context_id,
    })
}

/// Non-recursive, exact-tag BER reader. The grammar caps both the envelope
/// and embedded values at two constructed levels each. Primitive strings
/// (including cookies) are opaque, never traversed as nested BER.
struct Ber<'a>(&'a [u8]);

impl<'a> Ber<'a> {
    fn single(bytes: &'a [u8], tag: u8) -> Result<Self, LdapResultCode> {
        let mut input = Self(bytes);
        let payload = input.take(tag)?;
        input.finish()?;
        Ok(Self(payload))
    }

    fn finish(self) -> Result<(), LdapResultCode> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError)
        }
    }

    fn take(&mut self, tag: u8) -> Result<&'a [u8], LdapResultCode> {
        let [actual, lead, rest @ ..] = self.0 else {
            return Err(ProtocolError);
        };
        if *actual != tag {
            return Err(ProtocolError);
        }
        // Same definite-length profile as wire::Codec, including long-form
        // lengths for short payloads permitted by BER.
        let (len, rest) = match *lead {
            0..=127 => (usize::from(*lead), rest),
            0x81..=0x84 => {
                let (octets, rest) = rest
                    .split_at_checked(usize::from(lead & 0x7f))
                    .ok_or(ProtocolError)?;
                let len = octets
                    .iter()
                    .try_fold(0usize, |n, &b| {
                        n.checked_mul(256)?.checked_add(usize::from(b))
                    })
                    .ok_or(ProtocolError)?;
                (len, rest)
            }
            _ => return Err(ProtocolError),
        };
        let (value, tail) = rest.split_at_checked(len).ok_or(ProtocolError)?;
        self.0 = tail;
        Ok(value)
    }

    fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, LdapResultCode> {
        if self.0.first() == Some(&tag) {
            self.take(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    fn boolean_or_false(&mut self, tag: u8) -> Result<bool, LdapResultCode> {
        match self.optional(tag)? {
            None | Some([0]) => Ok(false),
            Some([0xff]) => Ok(true),
            _ => Err(ProtocolError),
        }
    }

    // LDAP maxInt is 2^31 - 1. Reject negative and redundant sign octets.
    fn integer(&mut self) -> Result<u32, LdapResultCode> {
        let bytes = self.take(0x02)?;
        if bytes.len() > 4 || !matches!(bytes, [0..=127, ..]) || matches!(bytes, [0, 0..=127, ..]) {
            return Err(ProtocolError);
        }
        bytes.iter().try_fold(0u32, |n, &b| {
            n.checked_mul(256)
                .and_then(|v| v.checked_add(u32::from(b)))
                .ok_or(ProtocolError)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ControlScope::{Admin, User};

    const PAGE: &[u8] = b"\x30\x08\x02\x02\x00\x80\x04\x02\xff\x00";
    const SORT: &[u8] = b"\x30\x06\x30\x04\x04\x02cn";
    const VLV: &[u8] = b"\x30\x0e\x02\x01\x00\x02\x01\x03\xa0\x06\x02\x01\x01\x02\x01\x00";

    fn request<'a>(oid: &'a str, value: &'a [u8]) -> RequestControl<'a> {
        RequestControl {
            oid,
            criticality: false,
            value: Some(value),
        }
    }

    fn tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag];
        if payload.len() < 128 {
            bytes.push(u8::try_from(payload.len()).unwrap());
        } else {
            bytes.push(0x84);
            bytes.extend(u32::try_from(payload.len()).unwrap().to_be_bytes());
        }
        bytes.extend(payload);
        bytes
    }

    fn encoded(oid: &str, criticality: Option<u8>, value: Option<&[u8]>) -> Vec<u8> {
        let mut fields = tlv(4, oid.as_bytes());
        if let Some(flag) = criticality {
            fields.extend([1, 1, flag]);
        }
        if let Some(bytes) = value {
            fields.extend(tlv(4, bytes));
        }
        tlv(0x30, &fields)
    }

    #[test]
    fn debug_redacts_cookies_context_ids_and_assertions() {
        let page = AdmittedControl {
            criticality: true,
            control: GalControl::PagedResults {
                size: 10,
                cookie: &[251],
            },
        };
        let window = AdmittedControl {
            criticality: false,
            control: GalControl::VirtualListView {
                before_count: 1,
                after_count: 2,
                target: VlvTarget::GreaterThanOrEqual(&[252]),
                context_id: Some(&[253]),
            },
        };
        let controls = [page, window];
        for output in [format!("{controls:?}"), format!("{controls:#?}")] {
            assert!(output.contains("PagedResults"));
            assert!(output.contains("GreaterThanOrEqual"));
            for byte in ["251", "252", "253"] {
                assert!(!output.contains(byte));
            }
        }
    }

    #[test]
    fn paging_preserves_criticality_and_binary_cookie_ignores_optional_unknowns() {
        let field = tlv(
            0xa0,
            &[
                encoded("1.2.3", None, Some(b"\xff")),
                encoded(PAGED_RESULTS_OID, Some(0xff), Some(PAGE)),
                encoded("1.2.4", Some(0), None),
            ]
            .concat(),
        );
        assert_eq!(
            decode_controls(&field, User),
            Ok(vec![AdmittedControl {
                criticality: true,
                control: GalControl::PagedResults {
                    size: 128,
                    cookie: b"\xff\x00"
                },
            }])
        );
        for len in 1..field.len() {
            assert_eq!(decode_controls(&field[..len], User), Err(ProtocolError));
        }
    }

    #[test]
    fn invalid_oid_roots_refuse_the_whole_paged_request() {
        let page = encoded(PAGED_RESULTS_OID, None, Some(PAGE));
        for oid in ["3.1", "0.40", "1.40", "1.256.1"] {
            for flag in [None, Some(0xff)] {
                let mut controls = page.clone();
                controls.extend(encoded(oid, flag, None));
                let field = tlv(0xa0, &controls);
                assert_eq!(decode_controls(&field, User), Err(ProtocolError));
            }
        }
        for oid in ["0.39", "1.39.0", "2.999"] {
            let mut controls = page.clone();
            controls.extend(encoded(oid, None, None));
            assert_eq!(
                decode_controls(&tlv(0xa0, &controls), User),
                Ok(vec![AdmittedControl {
                    criticality: false,
                    control: GalControl::PagedResults {
                        size: 128,
                        cookie: b"\xff\x00",
                    },
                }])
            );
        }
    }

    #[test]
    fn unknown_critical_refuses_the_whole_request_including_response_oids() {
        for oid in [
            "1.2.3",
            "1.2.840.113556.1.4.474",
            "2.16.840.1.113730.3.4.10",
        ] {
            let critical = encoded(oid, Some(0xff), None);
            for first in [
                encoded(PAGED_RESULTS_OID, None, Some(PAGE)),
                encoded(PAGED_RESULTS_OID, None, Some(b"invalid")),
                encoded(oid, None, None),
            ] {
                let field = tlv(0xa0, &[first, critical.clone()].concat());
                assert_eq!(
                    decode_controls(&field, Admin),
                    Err(UnavailableCriticalExtension)
                );
            }
        }
    }

    #[test]
    fn duplicates_include_ignored_controls_and_different_criticality() {
        let page = request(PAGED_RESULTS_OID, PAGE);
        let other = request("1.2.3", b"");
        let critical = RequestControl {
            criticality: true,
            ..page
        };
        for controls in [[page, other, critical], [other, page, other]] {
            assert_eq!(validate_controls(&controls, User), Err(ProtocolError));
        }
    }

    #[test]
    fn show_deleted_requires_admin_and_absent_value() {
        for flag in [None, Some(0), Some(0xff)] {
            let field = tlv(0xa0, &encoded(SHOW_DELETED_OID, flag, None));
            assert_eq!(decode_controls(&field, User), Err(InsufficentAccessRights));
            assert_eq!(
                decode_controls(&field, Admin),
                Ok(vec![AdmittedControl {
                    criticality: flag == Some(0xff),
                    control: GalControl::ShowDeleted,
                }])
            );
        }
        assert_eq!(
            validate_controls(&[request(SHOW_DELETED_OID, b"")], Admin),
            Err(ProtocolError)
        );
    }

    #[test]
    fn sorted_window_in_either_order_supports_both_targets() {
        let sort = request(SERVER_SIDE_SORT_OID, SORT);
        let window = request(VLV_OID, VLV);
        let result = validate_controls(&[window, sort], User).unwrap();
        assert_eq!(
            result[0].control,
            GalControl::VirtualListView {
                before_count: 0,
                after_count: 3,
                target: VlvTarget::ByOffset {
                    offset: 1,
                    content_count: 0
                },
                context_id: None,
            }
        );
        let by_value = request(
            VLV_OID,
            b"\x30\x0c\x02\x01\x02\x02\x01\x01\x81\x01a\x04\x01\xff",
        );
        let result = validate_controls(&[sort, by_value], User).unwrap();
        assert_eq!(
            result[1].control,
            GalControl::VirtualListView {
                before_count: 2,
                after_count: 1,
                target: VlvTarget::GreaterThanOrEqual(b"a"),
                context_id: Some(b"\xff"),
            }
        );
        assert_eq!(validate_controls(&[window], User), Err(ProtocolError));
        assert_eq!(
            validate_controls(&[sort, window, request(PAGED_RESULTS_OID, PAGE)], User),
            Err(ProtocolError)
        );
    }

    #[test]
    fn sort_keys_preserve_order_and_defaults_and_have_a_count_limit() {
        let key = b"\x30\x04\x04\x02cn";
        let reverse = b"\x30\x0e\x04\x04mail\x80\x031.2\x81\x01\xff";
        let sort = |bytes: &[u8]| {
            let list = tlv(0x30, bytes);
            validate_controls(&[request(SERVER_SIDE_SORT_OID, &list)], User).map(|_| ())
        };
        let bytes = tlv(0x30, &[&key[..], &reverse[..]].concat());
        let result = validate_controls(&[request(SERVER_SIDE_SORT_OID, &bytes)], User).unwrap();
        assert_eq!(
            result[0].control,
            GalControl::ServerSideSort(vec![
                SortKey {
                    attribute: "cn",
                    ordering_rule: None,
                    reverse: false
                },
                SortKey {
                    attribute: "mail",
                    ordering_rule: Some("1.2"),
                    reverse: true
                },
            ])
        );
        assert_eq!(sort(&key.repeat(MAX_SORT_KEYS)), Ok(()));
        assert_eq!(
            sort(&key.repeat(MAX_SORT_KEYS + 1)),
            Err(AdminLimitExceeded)
        );
    }

    #[test]
    fn max_int_and_exact_value_limit_allow_opaque_cookie_bytes() {
        // Two six-byte long-form headers and a six-byte INTEGER.
        let cookie = vec![0x30; MAX_VALUE_BYTES - 18];
        let mut payload = vec![2, 4, 0x7f, 0xff, 0xff, 0xff];
        payload.extend(tlv(4, &cookie));
        let value = tlv(0x30, &payload);
        assert_eq!(value.len(), MAX_VALUE_BYTES);
        let field = tlv(0xa0, &encoded(PAGED_RESULTS_OID, None, Some(&value)));
        assert_eq!(
            decode_controls(&field, User),
            Ok(vec![AdmittedControl {
                criticality: false,
                control: GalControl::PagedResults {
                    size: 0x7fff_ffff,
                    cookie: &cookie,
                },
            }])
        );
    }

    #[test]
    fn count_and_byte_limits_include_ignored_controls() {
        let count = |n| {
            let controls: Vec<_> = (0..n)
                .flat_map(|i| encoded(&format!("1.{i}"), None, None))
                .collect();
            decode_controls(&tlv(0xa0, &controls), User).map(|v| v.len())
        };
        assert_eq!(count(MAX_CONTROLS), Ok(0));
        assert_eq!(count(MAX_CONTROLS + 1), Err(AdminLimitExceeded));
        let bytes = vec![0; MAX_VALUE_BYTES];
        let mut controls = vec![
            request("1.1", &bytes),
            request("1.2", &bytes),
            request("1.3", &bytes),
            request("1.4", &bytes),
        ];
        assert_eq!(validate_controls(&controls, User), Ok(vec![]));
        controls.push(request("1.5", b"x"));
        assert_eq!(validate_controls(&controls, User), Err(AdminLimitExceeded));
        let over = vec![0; MAX_VALUE_BYTES + 1];
        for oid in ["1.1", PAGED_RESULTS_OID] {
            let field = tlv(0xa0, &encoded(oid, None, Some(&over)));
            assert_eq!(decode_controls(&field, User), Err(AdminLimitExceeded));
        }
        let long_oid = format!("1.{}", "1".repeat(MAX_OID_BYTES));
        assert_eq!(
            validate_controls(&[request(&long_oid, b"")], User),
            Err(AdminLimitExceeded)
        );
    }

    #[test]
    fn malformed_envelope_oid_and_boolean_fail_closed() {
        assert_eq!(decode_controls(&[], User), Ok(vec![]));
        for field in [
            &b"\xa0\x00"[..],
            b"\x30\x00",
            b"\xa0\x80\x00\x00",
            b"\xa0\x85",
            b"\xa0\x84\xff\xff\xff\xff",
            b"\xa0\x02\x30\x00",
            b"\xa0\x09\x30\x07\x04\x031.2\x01\x00",
            b"\xa0\x07\x30\x05\x04\x031.2\x00",
        ] {
            assert_eq!(decode_controls(field, User), Err(ProtocolError));
        }
        for oid in ["", "1", ".1", "1.", "1..2", "1.02", "1.+2", "1.2\0", "1.2 "] {
            assert_eq!(
                validate_controls(&[request(oid, b"")], User),
                Err(ProtocolError)
            );
        }
        let invalid = tlv(0xa0, &encoded("1.2", Some(1), None));
        assert_eq!(decode_controls(&invalid, User), Err(ProtocolError));
    }

    #[test]
    fn exact_ber_shapes_reject_extra_nesting_and_invalid_values() {
        for (oid, valid) in [
            (PAGED_RESULTS_OID, PAGE),
            (SERVER_SIDE_SORT_OID, SORT),
            (VLV_OID, VLV),
        ] {
            let mut nested = valid.to_vec();
            for _ in 0..64 {
                nested = tlv(0x30, &nested);
            }
            let trailing = [valid, &[0]].concat();
            for value in [None, Some(&[][..]), Some(&nested[..]), Some(&trailing[..])] {
                let bad = RequestControl {
                    oid,
                    criticality: false,
                    value,
                };
                let mut controls = vec![bad];
                if oid == VLV_OID {
                    controls.push(request(SERVER_SIDE_SORT_OID, SORT));
                }
                assert_eq!(validate_controls(&controls, User), Err(ProtocolError));
            }
        }
        for value in [
            &b"\x30\x05\x02\x01\xff\x04\x00"[..],
            b"\x30\x06\x02\x02\x00\x01\x04\x00",
            b"\x30\x04\x02\x00\x04\x00",
            b"\x30\x05\x02\x01\x01\x24\x00",
            b"\x30\x06\x02\x01\x01\x04\x00\x00",
        ] {
            assert_eq!(
                validate_controls(&[request(PAGED_RESULTS_OID, value)], User),
                Err(ProtocolError)
            );
        }
        for value in [
            &b"\x30\x00"[..],
            b"\x30\x06\x30\x04\x04\x02c;",
            b"\x30\x06\x30\x04\x04\x02\xffx",
            b"\x30\x07\x30\x05\x04\x033.1",
            b"\x30\x0c\x30\x0a\x04\x02cn\x80\x041.40",
        ] {
            assert_eq!(
                validate_controls(&[request(SERVER_SIDE_SORT_OID, value)], User),
                Err(ProtocolError)
            );
        }
    }
}
