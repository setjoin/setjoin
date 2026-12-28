//! Single-attachment ActiveSync ItemOperations and legacy GetAttachment.
//!
//! Use `FetchRequest::plan_for` to resolve a reference with fresh mailbox
//! authority. Supply the prefix and inspection results from the same immutable
//! blob as the read. Serialize each plan and read with grant and device changes.
//! Never cache a plan across requests or reuse it after revocation.
#![forbid(unsafe_code)]

use crate::eas_smart_reply_mime::Owner;
use crate::eas_sync::{self, DeviceState, ItemOperation, PolicyKey};
use crate::wbxml::{self, Document, Node};

pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_REFERENCE_BYTES: usize = 2048;
pub const MAX_ATTACHMENT_BYTES: u64 = 100 << 20;
/// Leaves room for base64 and framing within the WBXML body limit.
pub const MAX_TRANSFER_BYTES: u64 = 8 << 20;
pub const PREFIX_BYTES: usize = 512;
pub const MAX_EXPANDED_BYTES: u64 = 100 << 20;
pub const MAX_EXPANSION_RATIO: u64 = 100;
pub const MAX_ZIP_ENTRIES: u32 = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Wbxml(wbxml::Error),
    RequestTooLarge,
    InvalidRequest,
    InvalidReference,
    InvalidRange,
    Sync(eas_sync::Error),
    AccessDenied,
    InvalidSize,
    TransferTooLarge,
    InvalidPrefix,
    UnsafeContent,
    UnsafeArchive,
}

/// Trusted totals from a completed, bounded server inspection, including nested
/// content. Never use client declarations or an unchecked ZIP directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZipSummary {
    pub entries: u32,
    pub compressed_bytes: u64,
    pub expanded_bytes: u64,
}

pub struct Attachment<'a> {
    pub mailbox_id: i64,
    pub file_reference: &'a str,
    pub size_bytes: u64,
    /// Bare media type from stored metadata.
    pub mime_type: &'a str,
    /// Exactly the first PREFIX_BYTES bytes, or the entire shorter object.
    pub prefix: &'a [u8],
    pub zip: Option<ZipSummary>,
}

/// The grantee binds tenant, authenticated user and represented mailbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedGrant {
    pub grantee: Owner,
    pub can_read_attachments: bool,
    pub revoked: bool,
}

/// Classify the mailbox from storage. A missing shared grant must never
/// fall back to personal mailbox access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxAccess {
    Personal { owner_user_id: i64 },
    Shared { grant: Option<SharedGrant> },
}

fn valid_actor(actor: Owner) -> bool {
    actor.tenant_id > 0 && actor.user_id > 0 && actor.mailbox_id > 0
}

impl MailboxAccess {
    /// Check the live mailbox grant before resolving attachment metadata.
    /// The planner separately binds the resolved tenant and mailbox.
    pub fn allows(self, actor: Owner) -> bool {
        if !valid_actor(actor) {
            return false;
        }
        match self {
            Self::Personal { owner_user_id } => owner_user_id == actor.user_id,
            Self::Shared { grant } => {
                grant.is_some_and(|g| g.grantee == actor && g.can_read_attachments && !g.revoked)
            }
        }
    }
}

/// All fields come from the same lookup of the stored FileReference.
pub struct ResolvedAttachment<'a> {
    pub tenant_id: i64,
    pub access: MailboxAccess,
    pub attachment: Attachment<'a>,
}

/// Read exactly length bytes at offset. Header values apply to the attachment
/// part or raw download. The outer ItemOperations response remains WBXML.
#[derive(Debug, Eq, PartialEq)]
pub struct FetchPlan {
    pub offset: u64,
    pub length: u64,
    pub total: u64,
    pub ranged: bool,
    pub content_type: &'static str,
    pub content_disposition: &'static str,
    /// X-Content-Type-Options
    pub x_content_type_options: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FetchRequest<'a> {
    file_reference: &'a str,
    /// Zero-based offset and checked byte count.
    range: Option<(u64, u64)>,
}

fn parse_range(value: &str) -> Result<(u64, u64), Error> {
    fn index(text: &str) -> Result<u64, Error> {
        if text.len() > 20
            || (text.len() > 1 && text.starts_with('0'))
            || !text.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Error::InvalidRange);
        }
        text.parse().map_err(|_| Error::InvalidRange)
    }
    if value.len() > 41 {
        return Err(Error::InvalidRange);
    }
    let (start, end) = value.split_once('-').ok_or(Error::InvalidRange)?;
    let (start, end) = (index(start)?, index(end)?);
    if end >= MAX_ATTACHMENT_BYTES {
        return Err(Error::InvalidRange);
    }
    let length = end
        .checked_sub(start)
        .and_then(|delta| delta.checked_add(1))
        .ok_or(Error::InvalidRange)?;
    if length > MAX_TRANSFER_BYTES {
        return Err(Error::TransferTooLarge);
    }
    Ok((start, length))
}

impl<'a> FetchRequest<'a> {
    /// Decoded FileReference and optional ItemOperations Range ("first-last").
    pub fn item_operations(file_reference: &'a str, range: Option<&str>) -> Result<Self, Error> {
        // Issued references are one opaque ASCII token. No path syntax,
        // percent escapes, normalization or second round of URL decoding.
        if !(1..=MAX_REFERENCE_BYTES).contains(&file_reference.len())
            || !file_reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Error::InvalidReference);
        }
        Ok(Self {
            file_reference,
            range: range.map(parse_range).transpose()?,
        })
    }

    /// Pass one decoded AttachmentName and at most one HTTP Range header.
    /// Only a single closed byte range is supported. Reject duplicate fields
    /// at the transport boundary before calling this constructor.
    pub fn get_attachment(name: &'a str, range: Option<&str>) -> Result<Self, Error> {
        let range = match range {
            Some(value) => Some(value.strip_prefix("bytes=").ok_or(Error::InvalidRange)?),
            None => None,
        };
        Self::item_operations(name, range)
    }

    pub fn file_reference(&self) -> &'a str {
        self.file_reference
    }

    /// Resolve every chunk under the authenticated tenant, user and target
    /// mailbox. The resolver must read the current grant even on retries.
    pub fn plan_for<'file>(
        &self,
        device: &DeviceState,
        policy: PolicyKey,
        actor: Owner,
        max_transfer_bytes: u64,
        resolve: impl FnOnce(Owner, &str) -> Option<ResolvedAttachment<'file>>,
    ) -> Result<FetchPlan, Error> {
        self.check_device(device, policy)?;
        if !valid_actor(actor) {
            return Err(Error::AccessDenied);
        }
        let file = resolve(actor, self.file_reference).ok_or(Error::AccessDenied)?;
        if file.tenant_id != actor.tenant_id || !file.access.allows(actor) {
            return Err(Error::AccessDenied);
        }
        self.plan_bytes(actor.mailbox_id, &file.attachment, max_transfer_bytes)
    }

    /// Lower-level planner for adapters that have already authorized the
    /// tenant and mailbox grant before supplying the attachment.
    pub fn plan(
        &self,
        device: &DeviceState,
        policy: PolicyKey,
        mailbox_id: i64,
        attachment: &Attachment<'_>,
        max_transfer_bytes: u64,
    ) -> Result<FetchPlan, Error> {
        self.check_device(device, policy)?;
        self.plan_bytes(mailbox_id, attachment, max_transfer_bytes)
    }

    fn check_device(&self, device: &DeviceState, policy: PolicyKey) -> Result<(), Error> {
        let operation = ItemOperation::FetchAttachment {
            file_reference: self.file_reference,
        };
        device
            .item_operations(policy, &[operation])
            .map_err(Error::Sync)
    }

    fn plan_bytes(
        &self,
        mailbox_id: i64,
        attachment: &Attachment<'_>,
        max_transfer_bytes: u64,
    ) -> Result<FetchPlan, Error> {
        if mailbox_id <= 0
            || mailbox_id != attachment.mailbox_id
            || self.file_reference != attachment.file_reference
        {
            return Err(Error::AccessDenied);
        }

        let total = attachment.size_bytes;
        if !(1..=MAX_ATTACHMENT_BYTES).contains(&total) {
            return Err(Error::InvalidSize);
        }
        let (offset, length) = self.range.unwrap_or((0, total));
        if length == 0 || offset.checked_add(length).is_none_or(|end| end > total) {
            return Err(Error::InvalidRange);
        }
        if length > max_transfer_bytes.min(MAX_TRANSFER_BYTES) {
            return Err(Error::TransferTooLarge);
        }
        Ok(FetchPlan {
            offset,
            length,
            total,
            ranged: self.range.is_some(),
            content_type: attachment.checked_type()?,
            content_disposition: "attachment",
            x_content_type_options: "nosniff",
        })
    }
}

impl Attachment<'_> {
    fn check_zip(&self) -> Result<(), Error> {
        let summary = self.zip.ok_or(Error::UnsafeArchive)?;
        let limit = summary
            .compressed_bytes
            .checked_mul(MAX_EXPANSION_RATIO)
            .ok_or(Error::UnsafeArchive)?;
        if !(1..=MAX_ZIP_ENTRIES).contains(&summary.entries)
            || !(1..=self.size_bytes).contains(&summary.compressed_bytes)
            || !(1..=MAX_EXPANDED_BYTES.min(limit)).contains(&summary.expanded_bytes)
        {
            return Err(Error::UnsafeArchive);
        }
        Ok(())
    }

    fn checked_type(&self) -> Result<&'static str, Error> {
        let expected = usize::try_from(self.size_bytes).map_err(|_| Error::InvalidSize)?;
        let bytes = self.prefix;
        if bytes.len() != expected.min(PREFIX_BYTES) {
            return Err(Error::InvalidPrefix);
        }
        let mime = self.mime_type;
        if mime.len() > 127 || active_content(bytes) {
            return Err(Error::UnsafeContent);
        }

        // Only emit canonical constants. A generic binary declaration never
        // upgrades to an inline type or bypasses the ZIP inspection requirement.
        let binary = "application/octet-stream";
        let detected = match bytes {
            [0x89, b'P', b'N', b'G', 13, 10, 26, 10, ..] => "image/png",
            [0xff, 0xd8, 0xff, ..] => "image/jpeg",
            [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => "image/gif",
            [b'%', b'P', b'D', b'F', b'-', ..] => "application/pdf",
            [b'P', b'K', 3, 4, ..] | [b'P', b'K', 5, 6, ..] | [b'P', b'K', 7, 8, ..] => {
                self.check_zip()?;
                "application/zip"
            }
            _ if plain_text(bytes, expected > bytes.len()) => "text/plain",
            _ => binary,
        };
        if self.zip.is_some() && detected != "application/zip" {
            return Err(Error::UnsafeArchive);
        }
        if mime.eq_ignore_ascii_case(binary) {
            Ok(binary)
        } else if mime.eq_ignore_ascii_case(detected) {
            Ok(detected)
        } else {
            Err(Error::UnsafeContent)
        }
    }
}

fn plain_text(bytes: &[u8], truncated: bool) -> bool {
    // A bounded prefix can end in the middle of a valid UTF-8 code point.
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => Some(text),
        Err(error) if truncated && error.error_len().is_none() => bytes
            .get(..error.valid_up_to())
            .and_then(|prefix| std::str::from_utf8(prefix).ok()),
        Err(_) => None,
    };
    text.is_some_and(|s| {
        s.chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n'))
    })
}

fn active_content(bytes: &[u8]) -> bool {
    // PE, ELF, Mach-O (including fat binaries), Java and WebAssembly.
    matches!(
        bytes,
        [b'M', b'Z', ..]
            | [0x7f, b'E', b'L', b'F', ..]
            | [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..]
            | [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..]
            | [0xca, 0xfe, 0xba, 0xbe | 0xbf, ..]
            | [0xbe | 0xbf, 0xba, 0xfe, 0xca, ..]
            | [0, b'a', b's', b'm', ..]
    ) || {
        let text = bytes
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(bytes)
            .trim_ascii_start();
        text.starts_with(b"#!") || text.starts_with(b"<")
    }
}

// MS-ASWBXML page and local token. Only a single Mailbox attachment Fetch
// is supported. Reject mixed batches, duplicate fields and unknown options.
type Tag = (u8, u8);
const ITEM_OPERATIONS: Tag = (20, 5);
const FETCH: Tag = (20, 6);
const STORE: Tag = (20, 7);
const OPTIONS: Tag = (20, 8);
const RANGE: Tag = (20, 9);
const FILE_REFERENCE: Tag = (17, 0x11);

fn children<'d, 'a>(node: &'d Node<'a>, tag: Tag) -> Result<&'d [Node<'a>], Error> {
    match node {
        Node::Element(e) if (e.page, e.tag) == tag => Ok(&e.children),
        _ => Err(Error::InvalidRequest),
    }
}

fn text<'a>(doc: &Document<'a>, node: &Node<'a>, tag: Tag) -> Result<&'a str, Error> {
    match children(node, tag)? {
        [Node::Text(value)] => Ok(value),
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(Error::Wbxml),
        _ => Err(Error::InvalidRequest),
    }
}

/// Decode a complete ItemOperations WBXML request, including Options/Range.
pub fn decode_item_operations(bytes: &[u8]) -> Result<FetchRequest<'_>, Error> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(Error::RequestTooLarge);
    }
    let doc = wbxml::decode(bytes).map_err(Error::Wbxml)?;
    if (doc.root.page, doc.root.tag) != ITEM_OPERATIONS {
        return Err(Error::InvalidRequest);
    }
    let [fetch] = doc.root.children.as_slice() else {
        return Err(Error::InvalidRequest);
    };
    let [store, file, options @ ..] = children(fetch, FETCH)? else {
        return Err(Error::InvalidRequest);
    };
    if text(&doc, store, STORE)? != "Mailbox" {
        return Err(Error::InvalidRequest);
    }
    let range = match options {
        [] => None,
        [options] => {
            let [range] = children(options, OPTIONS)? else {
                return Err(Error::InvalidRequest);
            };
            Some(text(&doc, range, RANGE)?)
        }
        _ => return Err(Error::InvalidRequest),
    };
    FetchRequest::item_operations(text(&doc, file, FILE_REFERENCE)?, range)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eas_sync::{Provision, ProvisionResponse, RemoteWipe};

    const ACTIVE: PolicyKey = PolicyKey(2);
    const MAILBOX: i64 = 17;
    const ACTOR: Owner = Owner {
        tenant_id: 7,
        user_id: 11,
        mailbox_id: MAILBOX,
    };

    fn device() -> DeviceState {
        let mut device = DeviceState::default();
        assert_eq!(
            device.provision(Provision::RequestPolicy),
            Ok(ProvisionResponse::PolicyOffer(PolicyKey(1)))
        );
        assert_eq!(
            device.provision(Provision::AckPolicy(PolicyKey(1))),
            Ok(ProvisionResponse::Provisioned(ACTIVE))
        );
        device
    }

    fn attachment() -> Attachment<'static> {
        Attachment {
            mailbox_id: MAILBOX,
            file_reference: "part",
            size_bytes: 5,
            mime_type: "text/plain",
            prefix: b"hello",
            zip: None,
        }
    }

    fn plan(file: &Attachment<'_>, range: Option<&str>, cap: u64) -> Result<FetchPlan, Error> {
        FetchRequest::item_operations("part", range)?.plan(&device(), ACTIVE, MAILBOX, file, cap)
    }

    #[test]
    fn wbxml_mailbox_fetch_and_legacy_download_agree() {
        // STR_T FileReference on AirSyncBase, then back to ItemOperations.
        let body = b"\x03\x01\x6a\x05part\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\
            \0\x11\x51\x83\0\x01\0\x14\x48\x49\x031-3\0\x01\x01\x01\x01";
        let request = decode_item_operations(body).unwrap();
        assert_eq!(request.file_reference(), "part");
        assert_eq!(
            FetchRequest::get_attachment("part", Some("bytes=1-3")),
            Ok(request)
        );
        assert_eq!(
            request.plan(&device(), ACTIVE, MAILBOX, &attachment(), 3),
            Ok(FetchPlan {
                offset: 1,
                length: 3,
                total: 5,
                ranged: true,
                content_type: "text/plain",
                content_disposition: "attachment",
                x_content_type_options: "nosniff",
            })
        );
        let whole = FetchRequest::get_attachment("part", None)
            .unwrap()
            .plan(&device(), ACTIVE, MAILBOX, &attachment(), 5)
            .unwrap();
        assert_eq!((whole.offset, whole.length, whole.ranged), (0, 5, false));
        assert_eq!(whole.x_content_type_options, "nosniff");
    }

    #[test]
    fn wbxml_rejects_ambiguous_fetches_and_bad_pages() {
        let traversal = b"\x03\x01\x6a\x05../x\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\
            \0\x11\x51\x83\0\x01\x01\x01";
        assert_eq!(
            decode_item_operations(traversal),
            Err(Error::InvalidReference)
        );
        let start = b"\x03\x01\x6a\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\0\x11\x51\x03part\0\x01";
        let decode =
            |tail: &[u8]| decode_item_operations(&[start.as_slice(), tail].concat()).map(|_| ());
        assert_eq!(decode(b"\x01\x01"), Ok(()));
        assert_eq!(
            decode(b"\0\x14\x48\x49\x030-8388608\0\x01\x01\x01\x01"),
            Err(Error::TransferTooLarge)
        );
        for bad in [
            &b"\x48\x49\x031-3\0\x01\x01\x01\x01"[..], // wrong page
            b"\0\x14\x48\x49\x030-1\0\x01\x49\x032-3\0\x01\x01\x01\x01",
            b"\x51\x03part\0\x01\x01\x01",
            b"\x01\0\x14\x06\x01",
            b"\0\x14\x48\x49\xc3\x030-1\x01\x01\x01\x01",
        ] {
            assert_eq!(decode(bad), Err(Error::InvalidRequest));
        }
        assert_eq!(
            decode(b"\x01\x01\x01"),
            Err(Error::Wbxml(wbxml::Error::TrailingData))
        );
        assert_eq!(
            decode_item_operations(&[0; MAX_REQUEST_BYTES + 1]),
            Err(Error::RequestTooLarge)
        );
    }

    #[test]
    fn policy_and_wipe_preempt_metadata_checks_for_both_commands() {
        let mut state = DeviceState::default();
        let check = |state: &DeviceState, key, error| {
            for request in [
                FetchRequest::get_attachment("part", None).unwrap(),
                FetchRequest::item_operations("part", Some("0-0")).unwrap(),
            ] {
                assert_eq!(
                    request.plan(state, key, 0, &attachment(), 0),
                    Err(Error::Sync(error))
                );
            }
        };
        let invalid = eas_sync::Error::InvalidPolicyKey;
        check(&state, PolicyKey(0), invalid);
        state = device();
        check(&state, PolicyKey(1), invalid);
        state.provision(Provision::RequestPolicy).unwrap();
        check(&state, ACTIVE, invalid);
        check(&state, PolicyKey(3), invalid);
        state.provision(Provision::AckPolicy(PolicyKey(3))).unwrap();
        check(&state, ACTIVE, invalid);

        let active = PolicyKey(4);
        state.request_wipe().unwrap();
        check(
            &state,
            active,
            eas_sync::Error::DeviceBlocked(RemoteWipe::Pending),
        );
        state.provision(Provision::AckRemoteWipe).unwrap();
        check(
            &state,
            active,
            eas_sync::Error::DeviceBlocked(RemoteWipe::Acked),
        );
        state.complete_wipe().unwrap();
        check(
            &state,
            active,
            eas_sync::Error::DeviceBlocked(RemoteWipe::Wiped),
        );
    }

    #[test]
    fn positive_mailbox_and_opaque_reference_must_match_exactly() {
        let limit = "a".repeat(MAX_REFERENCE_BYTES);
        assert!(FetchRequest::item_operations(&limit, None).is_ok());
        assert!(FetchRequest::item_operations("Part_7-ref", None).is_ok());
        for bad in [
            "",
            " ",
            ".",
            "..",
            "../part",
            "part/../file",
            r"..\part",
            "/part",
            "part:stream",
            "%2e%2e%2fpart",
            "%252E%252E%255Cpart",
            "part\u{202e}",
            "pa\u{7f}rt",
            "part\0",
            "part\r\n",
            " part",
            &"x".repeat(MAX_REFERENCE_BYTES + 1),
        ] {
            assert_eq!(
                FetchRequest::item_operations(bad, None),
                Err(Error::InvalidReference)
            );
            assert_eq!(
                FetchRequest::get_attachment(bad, None),
                Err(Error::InvalidReference)
            );
        }
        let request = FetchRequest::item_operations("part", None).unwrap();
        let mut file = attachment();
        file.size_bytes = 0;
        for (actor, owner) in [(0, 0), (-1, -1), (MAILBOX, 18)] {
            file.mailbox_id = owner;
            assert_eq!(
                request.plan(&device(), ACTIVE, actor, &file, 10),
                Err(Error::AccessDenied)
            );
        }
        file.mailbox_id = MAILBOX;
        for reference in ["Part", "par", "part2", "%70art"] {
            file.file_reference = reference;
            assert_eq!(plan(&file, None, 10), Err(Error::AccessDenied));
        }
    }

    #[test]
    fn scoped_fetch_binds_the_resolved_tenant_user_mailbox_and_reference() {
        let request = FetchRequest::item_operations("part", None).unwrap();
        let device = device();
        let resolve = || ResolvedAttachment {
            tenant_id: ACTOR.tenant_id,
            access: MailboxAccess::Personal {
                owner_user_id: ACTOR.user_id,
            },
            attachment: attachment(),
        };
        let check = |file| {
            request.plan_for(&device, ACTIVE, ACTOR, 5, |owner, reference| {
                assert_eq!((owner, reference), (ACTOR, "part"));
                file
            })
        };
        assert!(check(Some(resolve())).is_ok());
        assert_eq!(check(None), Err(Error::AccessDenied));
        let mut wrong = resolve();
        wrong.tenant_id += 1;
        assert_eq!(check(Some(wrong)), Err(Error::AccessDenied));
        let mut wrong = resolve();
        wrong.attachment.mailbox_id += 1;
        assert_eq!(check(Some(wrong)), Err(Error::AccessDenied));
        let mut wrong = resolve();
        wrong.attachment.file_reference = "Part";
        assert_eq!(check(Some(wrong)), Err(Error::AccessDenied));
        let mut wrong = resolve();
        wrong.access = MailboxAccess::Personal { owner_user_id: 12 };
        assert_eq!(check(Some(wrong)), Err(Error::AccessDenied));
        for actor in [
            Owner {
                tenant_id: 0,
                ..ACTOR
            },
            Owner {
                mailbox_id: -1,
                ..ACTOR
            },
            Owner {
                user_id: 0,
                ..ACTOR
            },
        ] {
            let access = MailboxAccess::Personal {
                owner_user_id: actor.user_id,
            };
            assert!(!access.allows(actor));
            assert_eq!(
                request.plan_for(&device, ACTIVE, actor, 5, |_, _| unreachable!()),
                Err(Error::AccessDenied)
            );
        }
        assert_eq!(
            request.plan_for(&device, PolicyKey(0), ACTOR, 5, |_, _| unreachable!()),
            Err(Error::Sync(eas_sync::Error::InvalidPolicyKey))
        );
    }

    #[test]
    fn shared_reads_recheck_the_exact_grant_for_every_chunk_and_retry() {
        let device = device();
        let live = SharedGrant {
            grantee: ACTOR,
            can_read_attachments: true,
            revoked: false,
        };
        let fetch = |range, grant| {
            FetchRequest::item_operations("part", Some(range))?.plan_for(
                &device,
                ACTIVE,
                ACTOR,
                2,
                |_, _| {
                    Some(ResolvedAttachment {
                        tenant_id: ACTOR.tenant_id,
                        access: MailboxAccess::Shared { grant },
                        attachment: attachment(),
                    })
                },
            )
        };
        assert!(fetch("0-1", Some(live)).is_ok());
        for range in ["0-1", "2-3", "5-6"] {
            for grant in [
                None,
                Some(SharedGrant {
                    revoked: true,
                    ..live
                }),
                Some(SharedGrant {
                    can_read_attachments: false,
                    ..live
                }),
            ] {
                assert_eq!(fetch(range, grant), Err(Error::AccessDenied));
            }
        }
        for grantee in [
            Owner {
                tenant_id: 8,
                ..ACTOR
            },
            Owner {
                mailbox_id: 18,
                ..ACTOR
            },
            Owner {
                user_id: 12,
                ..ACTOR
            },
        ] {
            assert_eq!(
                fetch("2-3", Some(SharedGrant { grantee, ..live })),
                Err(Error::AccessDenied)
            );
        }
    }

    #[test]
    fn chunk_limits_apply_before_lookup_and_offsets_cannot_wrap() {
        let exact = format!("0-{}", MAX_TRANSFER_BYTES - 1);
        assert!(FetchRequest::item_operations("part", Some(&exact)).is_ok());
        let too_long = format!("0-{MAX_TRANSFER_BYTES}");
        assert_eq!(
            FetchRequest::item_operations("part", Some(&too_long)),
            Err(Error::TransferTooLarge)
        );
        assert_eq!(
            FetchRequest::get_attachment("part", Some(&format!("bytes={too_long}"))),
            Err(Error::TransferTooLarge)
        );
        for range in [(u64::MAX, 1), (1, u64::MAX), (0, 0)] {
            let request = FetchRequest {
                file_reference: "part",
                range: Some(range),
            };
            assert_eq!(
                request.plan(&device(), ACTIVE, MAILBOX, &attachment(), u64::MAX),
                Err(Error::InvalidRange)
            );
        }
    }

    #[test]
    fn ranges_are_single_closed_decimal_and_never_clamped() {
        let file = attachment();
        for bad in [
            "",
            "-1",
            "0-",
            "4-3",
            "0-5",
            "5-5",
            "0-1-2",
            "0-1,2-3",
            " 0-1",
            "0-+1",
            "0-1\n",
            "00-1",
            "０-1",
            "bytes=0-1",
            "0-18446744073709551615",
            "18446744073709551616-18446744073709551616",
            &"1".repeat(42),
        ] {
            assert_eq!(
                plan(&file, Some(bad), 10),
                Err(Error::InvalidRange),
                "{bad:?}"
            );
        }
        for bad in ["0-1", "bytes=-2", "bytes=1-", "bytes=0-1,2-3"] {
            assert_eq!(
                FetchRequest::get_attachment("part", Some(bad)),
                Err(Error::InvalidRange)
            );
        }
        for start in 0..file.size_bytes {
            for end in start..file.size_bytes {
                let range = format!("{start}-{end}");
                let result = plan(&file, Some(&range), 5).unwrap();
                assert_eq!((result.offset, result.length), (start, end - start + 1));
                assert!(result.ranged);
            }
        }
    }

    #[test]
    fn entire_object_and_each_transfer_have_separate_hard_limits() {
        let mut file = attachment();
        assert_eq!(plan(&file, Some("0-0"), 0), Err(Error::TransferTooLarge));
        assert_eq!(plan(&file, Some("1-3"), 2), Err(Error::TransferTooLarge));
        file.prefix = &[b'x'; PREFIX_BYTES];
        file.size_bytes = MAX_TRANSFER_BYTES;
        assert!(plan(&file, None, u64::MAX).is_ok());
        file.size_bytes = MAX_ATTACHMENT_BYTES;
        assert_eq!(plan(&file, None, u64::MAX), Err(Error::TransferTooLarge));
        let oversized = format!("0-{MAX_TRANSFER_BYTES}");
        assert_eq!(
            plan(&file, Some(&oversized), u64::MAX),
            Err(Error::TransferTooLarge)
        );
        let last = MAX_ATTACHMENT_BYTES - 1;
        assert!(plan(&file, Some(&format!("{last}-{last}")), 1).is_ok());
        for size in [0, MAX_ATTACHMENT_BYTES + 1, u64::MAX] {
            file.size_bytes = size;
            assert_eq!(plan(&file, Some("0-0"), 1), Err(Error::InvalidSize));
        }
    }

    #[test]
    fn sniff_original_prefix_even_on_a_late_range() {
        let mut file = attachment();
        file.mime_type = "application/octet-stream";
        for magic in [
            &b"MZ..."[..],
            b"\x7fELF",
            b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
            b"\0asm",
            b"\xef\xbb\xbf #!",
            b"  <svg",
            b"<!DOCTYPE",
        ] {
            file.size_bytes = magic.len() as u64;
            file.prefix = magic;
            assert_eq!(plan(&file, Some("3-3"), 1), Err(Error::UnsafeContent));
        }
        file.size_bytes = 1000;
        for prefix in [&b""[..], b"ok", &[0; PREFIX_BYTES + 1]] {
            file.prefix = prefix;
            assert_eq!(plan(&file, Some("900-900"), 1), Err(Error::InvalidPrefix));
        }
    }

    #[test]
    fn text_must_be_valid_up_to_the_sniff_boundary() {
        let mut file = attachment();
        for prefix in [b"data\0", b"data\xff", b"txt\xc2\x80", b"data\xe4"] {
            file.prefix = prefix;
            assert_eq!(plan(&file, None, 5), Err(Error::UnsafeContent));
        }
        let mut prefix = [b'x'; PREFIX_BYTES];
        prefix[PREFIX_BYTES - 1] = 0xe4;
        file.prefix = &prefix;
        file.size_bytes = 1024;
        assert!(plan(&file, Some("0-0"), 1).is_ok());
    }

    #[test]
    fn canonical_types_only_and_no_inline_or_injected_headers() {
        let mut file = Attachment {
            prefix: b"\x89PNG\r\n\x1a\n",
            size_bytes: 8,
            mime_type: "ImAgE/PNG",
            ..attachment()
        };
        let result = plan(&file, None, 8).unwrap();
        assert_eq!(result.content_type, "image/png");
        assert_eq!(result.content_disposition, "attachment");
        assert_eq!(result.x_content_type_options, "nosniff");
        let oversized = "x".repeat(128);
        for mime in [
            "",
            "image/jpeg",
            "text/html",
            "image/svg+xml",
            "application/x-msdownload",
            "image/png\r\nX-Test: 1",
            "text/plain",
            &oversized,
        ] {
            file.mime_type = mime;
            assert_eq!(plan(&file, None, 8), Err(Error::UnsafeContent));
        }
        file.mime_type = "application/octet-stream";
        assert_eq!(plan(&file, None, 8).unwrap().content_type, file.mime_type);
    }

    #[test]
    fn tiny_ranges_and_generic_mime_cannot_hide_zip_bombs() {
        let mut prefix = [0; PREFIX_BYTES];
        prefix[..4].copy_from_slice(b"PK\x03\x04");
        let mut file = Attachment {
            prefix: &prefix,
            mime_type: "application/zip",
            size_bytes: 2 << 20,
            ..attachment()
        };
        let good = ZipSummary {
            entries: 2,
            compressed_bytes: 1024,
            expanded_bytes: 1024 * MAX_EXPANSION_RATIO,
        };
        assert_eq!(
            plan(&file, None, MAX_TRANSFER_BYTES),
            Err(Error::UnsafeArchive)
        );
        file.zip = Some(good);
        assert!(plan(&file, None, MAX_TRANSFER_BYTES).is_ok());
        file.mime_type = "application/octet-stream";
        for bad in [
            None,
            Some(ZipSummary {
                entries: MAX_ZIP_ENTRIES + 1,
                ..good
            }),
            Some(ZipSummary {
                compressed_bytes: 0,
                ..good
            }),
            Some(ZipSummary {
                compressed_bytes: u64::MAX,
                ..good
            }),
            Some(ZipSummary {
                compressed_bytes: file.size_bytes + 1,
                ..good
            }),
            Some(ZipSummary {
                expanded_bytes: good.expanded_bytes + 1,
                ..good
            }),
            Some(ZipSummary {
                compressed_bytes: 2 << 20,
                expanded_bytes: MAX_EXPANDED_BYTES + 1,
                ..good
            }),
        ] {
            file.zip = bad;
            assert_eq!(plan(&file, Some("999-999"), 1), Err(Error::UnsafeArchive));
        }
        let mut plain = attachment();
        plain.zip = Some(good);
        assert_eq!(plan(&plain, None, 5), Err(Error::UnsafeArchive));
    }
}
