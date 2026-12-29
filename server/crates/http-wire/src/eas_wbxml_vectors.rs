//! Exchange 2019 / SE CU1 ActiveSync wire checks. The caller supplies the
//! trusted version floor and command tag, and owns authorization and cursor
//! state. Only Sync and FolderSync receive command-level validation.
#![forbid(unsafe_code)]

use crate::eas_sync::{SyncKey, MAX_WINDOW_SIZE};
use crate::wbxml::{self, Document, Element, Node};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProtocolVersion {
    V14_0,
    V14_1,
    V16_0,
    V16_1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidVersion,
    Downgrade,
    Wbxml(wbxml::Error),
    WrongRoot,
    InvalidSyncScope,
    InvalidSyncKey,
    DuplicateSyncKey,
}

impl ProtocolVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V14_0 => "14.0",
            Self::V14_1 => "14.1",
            Self::V16_0 => "16.0",
            Self::V16_1 => "16.1",
        }
    }

    fn parse(value: &str) -> Result<Self, Error> {
        [Self::V14_0, Self::V14_1, Self::V16_0, Self::V16_1]
            .into_iter()
            .find(|version| version.as_str() == value)
            .ok_or(Error::InvalidVersion)
    }

    fn check_floor(self, minimum: Self) -> Result<Self, Error> {
        if self < minimum {
            return Err(Error::Downgrade);
        }
        Ok(self)
    }
}

/// Choose the highest version in MS-ASProtocolVersions (OPTIONS). Check the
/// entire list even after seeing 16.1. Only HTTP space and tab may pad tokens.
pub fn negotiate_version(
    advertised: &str,
    minimum: ProtocolVersion,
) -> Result<ProtocolVersion, Error> {
    // Four short tokens with room for optional whitespace.
    if advertised.len() > 64 {
        return Err(Error::InvalidVersion);
    }
    let mut versions = std::collections::BTreeSet::new();
    for token in advertised.split(',') {
        let version = ProtocolVersion::parse(token.trim_matches([' ', '\t']))?;
        if !versions.insert(version) {
            return Err(Error::InvalidVersion);
        }
    }
    versions
        .last()
        .copied()
        .ok_or(Error::InvalidVersion)?
        .check_floor(minimum)
}

/// Pass all MS-ASProtocolVersion fields on the POST and the previously
/// negotiated version (or the trusted minimum for an initial request).
pub fn request_version(
    headers: &[&str],
    minimum: ProtocolVersion,
) -> Result<ProtocolVersion, Error> {
    let [value] = headers else {
        return Err(Error::InvalidVersion);
    };
    ProtocolVersion::parse(value)?.check_floor(minimum)
}

/// MS-ASWBXML (code page, local token). In particular (0, 0x12) is
/// CollectionId, while (7, 0x12) is the folder hierarchy's SyncKey.
pub type Tag = (u8, u8);
pub const SYNC: Tag = (0, 0x05);
const SYNC_KEY: Tag = (0, 0x0b);
const COLLECTION: Tag = (0, 0x0f);
const COLLECTION_ID: Tag = (0, 0x12);
const WINDOW_SIZE: Tag = (0, 0x15);
const COLLECTIONS: Tag = (0, 0x1c);
const FOLDER_KEY: Tag = (7, 0x12);
pub const FOLDER_SYNC: Tag = (7, 0x16);

fn tag(element: &Element<'_>) -> Tag {
    (element.page, element.tag)
}

fn only_child<'doc, 'wire>(
    parent: &'doc Element<'wire>,
    expected: Tag,
) -> Result<&'doc Element<'wire>, Error> {
    match parent.children.as_slice() {
        [Node::Element(child)] if tag(child) == expected => Ok(child),
        _ => Err(Error::InvalidSyncScope),
    }
}

fn text<'a>(doc: &Document<'a>, field: &Element<'a>) -> Result<&'a str, Error> {
    match field.children.as_slice() {
        [Node::Text(text)] => Ok(*text),
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(Error::Wbxml),
        _ => Err(Error::InvalidSyncScope),
    }
}

fn canonical_decimal(value: &str, max_digits: usize) -> bool {
    (1..=max_digits).contains(&value.len())
        && (value.len() == 1 || !value.starts_with('0'))
        && value.bytes().all(|b| b.is_ascii_digit())
}

fn parse_key(value: &str) -> Result<SyncKey, Error> {
    if !canonical_decimal(value, 20) {
        return Err(Error::InvalidSyncKey);
    }
    value
        .parse()
        .map(SyncKey)
        .map_err(|_| Error::InvalidSyncKey)
}

/// The adapter's read-only, single-collection Sync profile. Other commands
/// have passed WBXML framing only and still require their own command decoder.
#[derive(Debug, Eq, PartialEq)]
pub enum Frame<'a> {
    Sync {
        collection_id: &'a str,
        sync_key: SyncKey,
        window_size: u32,
    },
    FolderSync {
        sync_key: SyncKey,
    },
    Other(Document<'a>),
}

/// Supply the expected (code page, local tag) from Cmd. Decode exactly one
/// bounded WBXML 1.3 document. The shared decoder checks
/// canonical mb_u_int32 values, table offsets, nesting and OPAQUE lengths.
/// ENTITY (including malformed or overflowing references) is never supported.
pub fn validate_frame(bytes: &[u8], expected_root: Tag) -> Result<Frame<'_>, Error> {
    let doc = wbxml::decode(bytes).map_err(Error::Wbxml)?;
    if tag(&doc.root) != expected_root {
        return Err(Error::WrongRoot);
    }
    let scope = match expected_root {
        SYNC => {
            let collections = only_child(&doc.root, COLLECTIONS)?;
            only_child(collections, COLLECTION)?
        }
        FOLDER_SYNC => &doc.root,
        _ => return Ok(Frame::Other(doc)),
    };
    let mut key = None;
    let mut id = None;
    let mut size = None;
    for node in &scope.children {
        let Node::Element(field) = node else {
            return Err(Error::InvalidSyncScope);
        };
        match (expected_root, tag(field)) {
            (SYNC, SYNC_KEY) | (FOLDER_SYNC, FOLDER_KEY) => {
                if key.is_some() {
                    return Err(Error::DuplicateSyncKey);
                }
                key = Some(parse_key(text(&doc, field)?)?);
            }
            (SYNC, COLLECTION_ID) if id.is_none() => {
                let value = text(&doc, field)?;
                if !crate::eas_sync::valid_id(value) {
                    return Err(Error::InvalidSyncScope);
                }
                id = Some(value);
            }
            (SYNC, WINDOW_SIZE) if size.is_none() => {
                let value = text(&doc, field)?;
                if !canonical_decimal(value, 10) {
                    return Err(Error::InvalidSyncScope);
                }
                let window = value
                    .parse::<std::num::NonZeroU32>()
                    .map_err(|_| Error::InvalidSyncScope)?;
                size = Some(window.get().min(MAX_WINDOW_SIZE));
            }
            _ => return Err(Error::InvalidSyncScope),
        }
    }
    let sync_key = key.ok_or(Error::InvalidSyncKey)?;
    if expected_root == FOLDER_SYNC {
        return Ok(Frame::FolderSync { sync_key });
    }
    Ok(Frame::Sync {
        collection_id: id.ok_or(Error::InvalidSyncScope)?,
        sync_key,
        window_size: size.unwrap_or(MAX_WINDOW_SIZE),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wbxml::Error as Wire;
    use ProtocolVersion::*;

    // Literal wire fixtures, independent of the encoder. AirSync:Sync /
    // Collections / Collection / SyncKey=0, CollectionId=inbox.
    const INITIAL: &[u8] =
        b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03inbox\0\x01\x01\x01\x01";
    // STR_T offset 1 resolves the suffix "42". WindowSize=25.
    const NEXT: &[u8] = b"\x03\x01\x6a\x04x42\0\x45\x5c\x4f\x52\x03inbox\0\x01\x4b\x83\x01\x01\x55\x0325\0\x01\x01\x01\x01";
    const HIERARCHY: &[u8] = b"\x03\x01\x6a\0\0\x07\x56\x52\x037\0\x01\x01";

    #[test]
    fn exchange_2019_and_se_cu1_negotiate_16_1_without_fallback() {
        for list in ["14.0,14.1,16.0,16.1", "16.1, 14.0,\t16.0,14.1", "16.1"] {
            assert_eq!(negotiate_version(list, V14_0), Ok(V16_1));
        }
        for (value, version) in [
            ("14.0", V14_0),
            ("14.1", V14_1),
            ("16.0", V16_0),
            ("16.1", V16_1),
        ] {
            assert_eq!(version.as_str(), value);
            assert_eq!(negotiate_version(value, V14_0), Ok(version));
            assert_eq!(request_version(&[value], version), Ok(version));
            if version < V16_1 {
                assert_eq!(request_version(&[value], V16_1), Err(Error::Downgrade));
            }
        }
        assert_eq!(negotiate_version("16.0,14.1", V16_1), Err(Error::Downgrade));
        assert_eq!(negotiate_version("14.1,14.0", V14_1), Ok(V14_1));
        assert_eq!(request_version(&["16.1"], V16_0), Ok(V16_1));
    }

    #[test]
    fn malformed_unknown_or_ambiguous_versions_are_never_ignored() {
        for value in [
            "",
            "12.1",
            "15.0",
            "16",
            "16.10",
            "016.1",
            "16.2",
            "16.1\r\n",
            "16.1\0",
            "16.1,17.0",
            "16.1,16.1",
            ",16.1",
            "16.1,",
            "14.1,,16.1",
        ] {
            assert_eq!(negotiate_version(value, V14_0), Err(Error::InvalidVersion));
            assert_eq!(request_version(&[value], V14_0), Err(Error::InvalidVersion));
        }
        assert_eq!(
            negotiate_version(&format!("{:>65}", "16.1"), V14_0),
            Err(Error::InvalidVersion)
        );
        for headers in [&[][..], &["16.1", "16.1"], &["14.1,16.1"], &[" 16.1"]] {
            assert_eq!(request_version(headers, V14_0), Err(Error::InvalidVersion));
        }
    }

    #[test]
    fn golden_sync_and_folder_sync_keys() {
        assert_eq!(
            validate_frame(INITIAL, SYNC),
            Ok(Frame::Sync {
                collection_id: "inbox",
                sync_key: SyncKey(0),
                window_size: MAX_WINDOW_SIZE,
            })
        );
        assert_eq!(
            validate_frame(NEXT, SYNC),
            Ok(Frame::Sync {
                collection_id: "inbox",
                sync_key: SyncKey(42),
                window_size: 25,
            })
        );
        assert_eq!(
            validate_frame(HIERARCHY, FOLDER_SYNC),
            Ok(Frame::FolderSync {
                sync_key: SyncKey(7)
            })
        );
        assert_eq!(validate_frame(HIERARCHY, SYNC), Err(Error::WrongRoot));
        assert_eq!(validate_frame(INITIAL, (7, 5)), Err(Error::WrongRoot));
    }

    #[test]
    fn negotiated_sync_rejects_replay_without_consuming_the_next_key() -> Result<(), Error> {
        use crate::eas_sync::{DeviceState, Error as SyncError, PolicyKey, Provision, SyncWindow};

        let version = negotiate_version("14.0,14.1,16.0,16.1", V14_0)?;
        assert_eq!(request_version(&["16.1"], version)?, V16_1);
        let mut device = DeviceState::default();
        assert!(device.provision(Provision::RequestPolicy).is_ok());
        assert!(device.provision(Provision::AckPolicy(PolicyKey(1))).is_ok());

        let resume = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x031\0\x01\x52\x03inbox\0\x01\x55\x03999\0\x01\x01\x01\x01";
        let window = |key| {
            Ok(SyncWindow {
                sync_key: SyncKey(key),
                window_size: MAX_WINDOW_SIZE,
            })
        };
        for (bytes, expected) in [
            (INITIAL, window(1)),
            (INITIAL, Err(SyncError::InvalidSyncKey)),
            (resume, window(2)),
        ] {
            let Frame::Sync {
                collection_id,
                sync_key,
                window_size,
            } = validate_frame(bytes, SYNC)?
            else {
                return Err(Error::WrongRoot);
            };
            assert_eq!(
                device.sync(PolicyKey(2), collection_id, sync_key, window_size),
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn every_prefix_and_extra_byte_fail() {
        for (frame, root) in [(INITIAL, SYNC), (NEXT, SYNC), (HIERARCHY, FOLDER_SYNC)] {
            for end in 0..frame.len() {
                assert!(
                    validate_frame(&frame[..end], root).is_err(),
                    "accepted {end} bytes"
                );
            }
            let mut trailing = frame.to_vec();
            trailing.push(1);
            assert_eq!(
                validate_frame(&trailing, root),
                Err(Error::Wbxml(Wire::TrailingData))
            );
        }
    }

    #[test]
    fn duplicate_keys_cannot_replace_the_first_value() {
        // Re-selecting a page or switching string representations does not
        // start a new collection. Even two identical values are ambiguous.
        let same = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03i\0\x01\0\0\x4b\x030\0\x01\x01\x01\x01";
        let different = b"\x03\x01\x6a\x029\0\x45\x5c\x4f\x4b\x030\0\x01\x4b\x83\0\x01\x52\x03i\0\x01\x01\x01\x01";
        let folder = b"\x03\x01\x6a\0\0\x07\x56\x52\x037\0\x01\x52\x038\0\x01\x01";
        for (frame, root) in [
            (same.as_slice(), SYNC),
            (different.as_slice(), SYNC),
            (folder.as_slice(), FOLDER_SYNC),
        ] {
            assert_eq!(validate_frame(frame, root), Err(Error::DuplicateSyncKey));
        }
    }

    #[test]
    fn keys_require_a_single_canonical_unsigned_decimal() {
        let folder =
            |value: &str| format!("\x03\x01\x6a\0\0\x07\x56\x52\x03{value}\0\x01\x01").into_bytes();
        assert_eq!(
            validate_frame(&folder("18446744073709551615"), FOLDER_SYNC),
            Ok(Frame::FolderSync {
                sync_key: SyncKey(u64::MAX)
            })
        );
        for bad in [
            "",
            "00",
            "+1",
            "-1",
            " 1",
            "1 ",
            "18446744073709551616",
            "100000000000000000000",
        ] {
            assert_eq!(
                validate_frame(&folder(bad), FOLDER_SYNC),
                Err(Error::InvalidSyncKey)
            );
        }
        for bytes in [
            &b"\x03\x01\x6a\0\0\x07\x16"[..],
            b"\x03\x01\x6a\0\0\x07\x56\x52\x031\0\x032\0\x01\x01",
            b"\x03\x01\x6a\0\0\x07\x56\x52\xc3\x011\x01\x01",
            b"\x03\x01\x6a\0\0\x07\x56\0\0\x52\x031\0\x01\x01",
        ] {
            assert!(validate_frame(bytes, FOLDER_SYNC).is_err());
        }
    }

    #[test]
    fn window_size_rejects_zero_padding_before_clamping() {
        for value in ["01", "025", "0513"] {
            let bytes = format!(
                "\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03i\0\x01\x55\x03{value}\0\x01\x01\x01\x01"
            );
            assert_eq!(
                validate_frame(bytes.as_bytes(), SYNC),
                Err(Error::InvalidSyncScope)
            );
        }
    }

    #[test]
    fn sync_collection_ids_follow_cursor_rules_after_string_resolution() {
        let inline = |id: &str| {
            format!("\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03{id}\0\x01\x01\x01\x01")
        };
        let limit = "a".repeat(crate::eas_meeting_response::MAX_ID_BYTES);
        assert!(validate_frame(inline(&limit).as_bytes(), SYNC).is_ok());
        for id in ["0", "a b", "a\nb", &format!("{limit}x")] {
            assert_eq!(
                validate_frame(inline(id).as_bytes(), SYNC),
                Err(Error::InvalidSyncScope)
            );
        }
        // STR_T offset 1 resolves to the reserved ID "0".
        let table = b"\x03\x01\x6a\x03x0\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x83\x01\x01\x01\x01\x01";
        assert_eq!(validate_frame(table, SYNC), Err(Error::InvalidSyncScope));
    }

    #[test]
    fn sync_fields_are_scoped_and_unique() {
        for fields in [
            &b"\x4b\x030\0\x01"[..], // missing ID
            b"\x52\x03i\0\x01",      // missing key
            b"\x4b\x030\0\x01\x52\x03i\0\x01\x52\x03j\0\x01",
            b"\x4b\x030\0\x01\x52\x03i\0\x01\x55\x030\0\x01",
            b"\x4b\x030\0\x01\x52\x03i\0\x01\x55\x034294967296\0\x01",
            b"\x4b\x030\0\x01\x52\x03i\0\x01\0\x07\x52\x031\0\x01",
        ] {
            let bytes = [&b"\x03\x01\x6a\0\x45\x5c\x4f"[..], fields, b"\x01\x01\x01"].concat();
            assert!(validate_frame(&bytes, SYNC).is_err());
        }
    }

    #[test]
    fn strict_header_table_and_token_bounds() {
        for (bytes, error) in [
            (&b"\x02\x01\x6a\0\x05"[..], Wire::InvalidHeader),
            (b"\x03\x02\x6a\0\x05", Wire::InvalidHeader),
            (b"\x03\x01\x04\0\x05", Wire::InvalidHeader),
            (b"\x03\x01\x6a\x81", Wire::Truncated),
            (b"\x03\x01\x6a\x80\0\x05", Wire::InvalidInteger),
            (b"\x03\x01\x6a\x84\x80\x01", Wire::TableTooLarge),
            (b"\x03\x01\x6a\x02xy\x05", Wire::InvalidString),
            (
                b"\x03\x01\x6a\x03\xc3\xa9\0\x45\x83\x01\x01",
                Wire::InvalidOffset,
            ),
            (b"\x03\x01\x6a\0\x45\x83\x81", Wire::Truncated),
            (b"\x03\x01\x6a\0\x45\0", Wire::Truncated),
            (b"\x03\x01\x6a\0\x45\x03\xff\0\x01", Wire::InvalidString),
            (b"\x03\x01\x6a\0\x45\x85\x01", Wire::InvalidToken),
            (b"\x03\x01\x6a\0\x45\x02\x81", Wire::InvalidToken),
            (
                b"\x03\x01\x6a\0\x45\x02\x90\x80\x80\x80\0\x01",
                Wire::InvalidToken,
            ),
            (b"\x03\x01\x6a\0\x45\xc3\x81", Wire::Truncated),
            (
                b"\x03\x01\x6a\0\x45\xc3\x90\x80\x80\x80\0\x01",
                Wire::InvalidInteger,
            ),
            (
                b"\x03\x01\x6a\0\x45\xc3\x8f\xff\xff\xff\x7f\x01",
                Wire::Truncated,
            ),
            (b"\x03\x01\x6a\0\x45\xc3\x04abc", Wire::Truncated),
        ] {
            assert_eq!(
                validate_frame(bytes, SYNC),
                Err(Error::Wbxml(error)),
                "{bytes:x?}"
            );
        }
    }

    #[test]
    fn opaque_octets_are_never_reinterpreted_as_tokens() -> Result<(), Error> {
        // ComposeMail:SendMail / Mime. The payload contains END, SWITCH_PAGE,
        // ENTITY and SyncKey-looking bytes. Length 128 is encoded as 81 00.
        let mut bytes = b"\x03\x01\x6a\0\0\x15\x45\x50\xc3\x81\0".to_vec();
        bytes.extend([1, 0, 2, 0x4b].repeat(32));
        bytes.extend([1, 1]);
        let Frame::Other(doc) = validate_frame(&bytes, (21, 5))? else {
            return Err(Error::WrongRoot);
        };
        assert_eq!(wbxml::encode(&doc), Ok(bytes.clone()));
        bytes.pop();
        assert_eq!(
            validate_frame(&bytes, (21, 5)),
            Err(Error::Wbxml(Wire::Truncated))
        );
        Ok(())
    }

    #[test]
    fn nesting_includes_the_root_and_empty_leaf() {
        let mut bytes = b"\x03\x01\x6a\0".to_vec();
        bytes.extend([0x46; wbxml::MAX_DEPTH - 1]);
        let leaf = bytes.len();
        bytes.push(6);
        bytes.extend([1; wbxml::MAX_DEPTH - 1]);
        assert!(validate_frame(&bytes, (0, 6)).is_ok());
        bytes.splice(leaf..=leaf, [0x46, 6, 1]);
        assert_eq!(
            validate_frame(&bytes, (0, 6)),
            Err(Error::Wbxml(Wire::TooDeep))
        );
    }
}
