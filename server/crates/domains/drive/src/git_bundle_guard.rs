//! Preflight a Drive Git bundle before unpacking. Git headers carry no tenant
//! identity. Bind the upload's stored owner to a live, authenticated repository
//! snapshot and check prerequisites only against that actor's visible commits.
//! The caller must still verify the pack, resolve tips, enforce per-ref policy
//! and recheck authorization at the authoritative write.
#![forbid(unsafe_code)]

use crate::git_lfs_lock_table::Access;
use crate::git_pack_delta_guard::RepoScope;
use crate::git_pack_index::{parse_pack_header, ObjectFormat, ObjectId};
use crate::git_packfile_cap::MAX_PACK_BYTES;
use crate::git_smart_http::validate_ref_name;
use crate::git_version_graph::{Oid, MAX_COMMITS};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::Generation,
};
use std::collections::BTreeSet;

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Enforce this limit at upload time too, before buffering the body.
pub const MAX_BUNDLE_BYTES: usize = MAX_HEADER_BYTES + MAX_PACK_BYTES;
pub const MAX_PREREQUISITES: usize = 512;
pub const MAX_REFS: usize = 256;
// Allow a SHA-256 ID, a space and a full 4096-byte Drive ref.
const MAX_LINE_BYTES: usize = 64 + 1 + 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleError {
    Denied,
    LimitExceeded,
    AllocationFailed,
    InvalidHeader,
    InvalidCapability,
    InvalidOid,
    InvalidRef,
    DuplicatePrerequisite,
    ConflictingRefs,
    FormatMismatch,
    MissingPrerequisite,
    InvalidPack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleVersion {
    V2,
    V3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleRef<'a> {
    pub name: &'a str,
    pub oid: ObjectId,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BundleHeader<'a> {
    pub version: BundleVersion,
    pub format: ObjectFormat,
    /// Sorted by ID. Prerequisite comments have no authority and are discarded.
    pub prerequisites: Vec<ObjectId>,
    /// Sorted by path components.
    pub refs: Vec<BundleRef<'a>>,
    /// First byte after the terminating blank line.
    pub pack_offset: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleScope {
    pub tenant_id: i64,
    /// The Drive space identifies the repository.
    pub authority: AuthorityKey,
}

/// Trusted observations from one live grant and repository snapshot.
pub struct BundleSnapshot<'a> {
    pub current: BundleScope,
    pub access: Access,
    pub format: ObjectFormat,
    /// Only commits already reachable by this actor in this repository.
    pub visible_commits: &'a BTreeSet<ObjectId>,
}

/// Check the entire upload against its independently stored owner. Never use
/// request fields for the owner or snapshot. Only the PACK framing is checked
/// here. Pass the bytes at pack_offset to the bounded pack verifier next.
pub fn validate_bundle_import<'a>(
    request: BundleScope,
    owner: RepoScope,
    snapshot: &BundleSnapshot<'_>,
    bundle: &'a [u8],
) -> Result<BundleHeader<'a>, BundleError> {
    if request != snapshot.current
        || owner.tenant_id <= 0
        || request.tenant_id != owner.tenant_id
        || request.authority.scope != ResourceScope::Drive(owner.space_id)
        || request.authority.generation == Generation(0)
        || !matches!(snapshot.access, Access::Writer | Access::Admin)
    {
        return Err(BundleError::Denied);
    }
    if snapshot.visible_commits.len() > MAX_COMMITS {
        return Err(BundleError::LimitExceeded);
    }
    let header = parse_bundle_header(bundle)?;
    if header.format != snapshot.format {
        return Err(BundleError::FormatMismatch);
    }
    let pack = bundle
        .get(header.pack_offset..)
        .ok_or(BundleError::InvalidPack)?;
    let trailer = match header.format {
        ObjectFormat::Sha1 => 20,
        ObjectFormat::Sha256 => 32,
    };
    let body_end = pack
        .len()
        .checked_sub(trailer)
        .ok_or(BundleError::InvalidPack)?;
    let body = pack.get(..body_end).ok_or(BundleError::InvalidPack)?;
    let prefix = parse_pack_header(body).map_err(|_| BundleError::InvalidPack)?;
    // After the 12-byte PACK header, each record needs at least its type/size
    // byte. Full record spans and the checksum belong to the pack verifier.
    let records = body.get(12..).ok_or(BundleError::InvalidPack)?;
    let count = usize::try_from(prefix.object_count).map_err(|_| BundleError::InvalidPack)?;
    if count > records.len() || (count == 0 && !records.is_empty()) {
        return Err(BundleError::InvalidPack);
    }
    if header
        .prerequisites
        .iter()
        .any(|id| !snapshot.visible_commits.contains(id))
    {
        return Err(BundleError::MissingPrerequisite);
    }
    Ok(header)
}

fn check_size(total_bytes: usize, header_bytes: usize) -> Result<(), BundleError> {
    if total_bytes > MAX_BUNDLE_BYTES
        || total_bytes
            .checked_sub(header_bytes)
            .is_none_or(|n| n > MAX_PACK_BYTES)
    {
        return Err(BundleError::LimitExceeded);
    }
    Ok(())
}

fn header_text(bundle: &[u8]) -> Result<(&str, usize), BundleError> {
    let window = bundle.get(..MAX_HEADER_BYTES).unwrap_or(bundle);
    let end = window.windows(2).position(|pair| pair == b"\n\n").ok_or(
        if bundle.len() >= MAX_HEADER_BYTES {
            BundleError::LimitExceeded
        } else {
            BundleError::InvalidHeader
        },
    )?;
    let pack_offset = end.checked_add(2).ok_or(BundleError::LimitExceeded)?;
    check_size(bundle.len(), pack_offset)?;
    let text = std::str::from_utf8(window.get(..end).ok_or(BundleError::InvalidHeader)?)
        .map_err(|_| BundleError::InvalidHeader)?;
    Ok((text, pack_offset))
}

/// Parse a complete LF-terminated header, optionally followed by binary pack
/// bytes. This syntax check alone grants no import rights. Drive requires
/// exactly one explicit object-format capability in v3 and none in v2.
pub fn parse_bundle_header(bundle: &[u8]) -> Result<BundleHeader<'_>, BundleError> {
    let (text, pack_offset) = header_text(bundle)?;
    let mut lines = text.split('\n');
    let (version, format) = match lines.next() {
        Some("# v2 git bundle") => (BundleVersion::V2, ObjectFormat::Sha1),
        Some("# v3 git bundle") => {
            let format = match lines.next() {
                Some("@object-format=sha1") => ObjectFormat::Sha1,
                Some("@object-format=sha256") => ObjectFormat::Sha256,
                _ => return Err(BundleError::InvalidCapability),
            };
            (BundleVersion::V3, format)
        }
        _ => return Err(BundleError::InvalidHeader),
    };

    let mut prerequisites = Vec::new();
    let mut refs = Vec::new();
    for line in lines {
        if line.len() > MAX_LINE_BYTES {
            return Err(BundleError::LimitExceeded);
        }
        if line.starts_with('@') {
            return Err(BundleError::InvalidCapability);
        }
        if line.chars().any(forbidden) {
            return Err(BundleError::InvalidHeader);
        }
        let (id, value) = line.split_once(' ').ok_or(BundleError::InvalidHeader)?;
        if let Some(id) = id.strip_prefix('-') {
            if !refs.is_empty() {
                return Err(BundleError::InvalidHeader);
            }
            push(
                &mut prerequisites,
                parse_oid(id, format)?,
                MAX_PREREQUISITES,
            )?;
        } else {
            let oid = parse_oid(id, format)?;
            check_ref(value)?;
            push(&mut refs, BundleRef { name: value, oid }, MAX_REFS)?;
        }
    }
    if refs.is_empty() {
        return Err(BundleError::InvalidHeader);
    }
    prerequisites.sort_unstable();
    if prerequisites.array_windows().any(|[a, b]| a == b) {
        return Err(BundleError::DuplicatePrerequisite);
    }
    // Component ordering keeps a ref next to its descendants even when a
    // sibling like "topic-1" would sort between "topic" and "topic/sub".
    refs.sort_unstable_by(|a, b| a.name.split('/').cmp(b.name.split('/')));
    for [a, b] in refs.array_windows() {
        if b.name
            .strip_prefix(a.name)
            .is_some_and(|s| s.is_empty() || s.starts_with('/'))
        {
            return Err(BundleError::ConflictingRefs);
        }
    }
    Ok(BundleHeader {
        version,
        format,
        prerequisites,
        refs,
        pack_offset,
    })
}

fn push<T>(items: &mut Vec<T>, item: T, limit: usize) -> Result<(), BundleError> {
    if items.len() >= limit {
        return Err(BundleError::LimitExceeded);
    }
    items
        .try_reserve(1)
        .map_err(|_| BundleError::AllocationFailed)?;
    items.push(item);
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn check_ref(name: &str) -> Result<(), BundleError> {
    // Only heads and tags are writable. In particular, no refs/notes/audit*
    // or symbolic HEAD, even for administrators.
    validate_ref_name(name).map_err(|_| BundleError::InvalidRef)?;
    let short = name
        .strip_prefix("refs/heads/")
        .or_else(|| name.strip_prefix("refs/tags/"))
        .ok_or(BundleError::InvalidRef)?;
    if matches!(short, "HEAD" | "@")
        || short.starts_with("refs/")
        || short.chars().any(char::is_whitespace)
    {
        return Err(BundleError::InvalidRef);
    }
    Ok(())
}

fn parse_oid(text: &str, format: ObjectFormat) -> Result<ObjectId, BundleError> {
    fn decode<const N: usize>(mut text: &str) -> Result<[u8; N], BundleError> {
        let mut bytes = [0; N];
        for byte in &mut bytes {
            let (pair, rest) = text.split_at_checked(2).ok_or(BundleError::InvalidOid)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| BundleError::InvalidOid)?;
            text = rest;
        }
        if !text.is_empty() || bytes == [0; N] {
            return Err(BundleError::InvalidOid);
        }
        Ok(bytes)
    }
    if !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(BundleError::InvalidOid);
    }
    Ok(match format {
        ObjectFormat::Sha1 => ObjectId::Sha1(decode(text)?),
        ObjectFormat::Sha256 => ObjectId::Sha256(Oid(decode(text)?)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, SpaceId};
    use std::fmt::Write as _;

    const V2: &str = "# v2 git bundle\n";
    const V3: &str = "# v3 git bundle\n";
    const SHA1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA256: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn owner() -> RepoScope {
        RepoScope {
            tenant_id: 7,
            space_id: SpaceId::new(5).unwrap(),
        }
    }

    fn scope() -> BundleScope {
        BundleScope {
            tenant_id: owner().tenant_id,
            authority: AuthorityKey {
                actor: ActorId::new(3).unwrap(),
                scope: ResourceScope::Drive(owner().space_id),
                generation: Generation(4),
            },
        }
    }

    fn snapshot(visible_commits: &BTreeSet<ObjectId>) -> BundleSnapshot<'_> {
        BundleSnapshot {
            current: scope(),
            access: Access::Writer,
            format: ObjectFormat::Sha1,
            visible_commits,
        }
    }

    // Only the pack prefix and room for its trailer are relevant to preflight.
    fn framed(header: &str, trailer: usize) -> Vec<u8> {
        let mut bytes = header.as_bytes().to_vec();
        bytes.extend_from_slice(b"PACK\0\0\0\x02\0\0\0\x01\x31\xff\n\n");
        bytes.extend(std::iter::repeat_n(0xff, trailer));
        bytes
    }

    #[test]
    fn v2_and_explicit_v3_sha1_preserve_the_binary_boundary() {
        for (signature, version) in [
            (V2, BundleVersion::V2),
            ("# v3 git bundle\n@object-format=sha1\n", BundleVersion::V3),
        ] {
            let text = format!("{signature}{SHA1} refs/tags/v1\n{SHA1} refs/heads/topic/x\n\n");
            let bytes = framed(&text, 20);
            let header =
                validate_bundle_import(scope(), owner(), &snapshot(&BTreeSet::new()), &bytes)
                    .unwrap();
            assert_eq!(header.version, version);
            assert_eq!(header.format, ObjectFormat::Sha1);
            assert_eq!(header.pack_offset, text.len());
            assert!(header.prerequisites.is_empty());
            assert_eq!(
                header.refs,
                [
                    BundleRef {
                        name: "refs/heads/topic/x",
                        oid: ObjectId::Sha1([0xaa; 20])
                    },
                    BundleRef {
                        name: "refs/tags/v1",
                        oid: ObjectId::Sha1([0xaa; 20])
                    },
                ]
            );
        }
    }

    #[test]
    fn v3_requires_every_prerequisite_in_the_live_repository() {
        let other = "c".repeat(64);
        let text = format!("{V3}@object-format=sha256\n-{SHA256} base commit\n-{other} \n{SHA256} refs/heads/main\n\n");
        let bytes = framed(&text, 32);
        let first = ObjectId::Sha256(Oid([0xbb; 32]));
        let second = ObjectId::Sha256(Oid([0xcc; 32]));
        let commits = BTreeSet::from([first, second]);
        let mut live = snapshot(&commits);
        assert_eq!(
            validate_bundle_import(scope(), owner(), &live, &bytes),
            Err(BundleError::FormatMismatch)
        );
        live.format = ObjectFormat::Sha256;
        live.access = Access::Admin;
        let header = validate_bundle_import(scope(), owner(), &live, &bytes).unwrap();
        assert_eq!(header.prerequisites, [first, second]);
        assert_eq!(header.refs[0].oid, first);
        let partial = BTreeSet::from([first]);
        live.visible_commits = &partial;
        assert_eq!(
            validate_bundle_import(scope(), owner(), &live, &bytes),
            Err(BundleError::MissingPrerequisite)
        );
    }

    #[test]
    fn ownership_and_live_grant_precede_all_input_checks() {
        let commits = BTreeSet::new();
        let mut live = snapshot(&commits);
        let denied = Err(BundleError::Denied);
        for foreign in [
            RepoScope {
                tenant_id: 8,
                ..owner()
            },
            RepoScope {
                space_id: SpaceId::new(6).unwrap(),
                ..owner()
            },
        ] {
            assert_eq!(validate_bundle_import(scope(), foreign, &live, &[]), denied);
        }
        let mut stale = scope();
        stale.authority.generation = Generation(3);
        assert_eq!(validate_bundle_import(stale, owner(), &live, &[]), denied);
        let mut different = scope();
        different.authority.actor = ActorId::new(9).unwrap();
        assert_eq!(
            validate_bundle_import(different, owner(), &live, &[]),
            denied
        );
        live.access = Access::Revoked;
        assert_eq!(validate_bundle_import(scope(), owner(), &live, &[]), denied);
        live.access = Access::Writer;
        live.current.authority.scope = ResourceScope::User(scope().authority.actor);
        assert_eq!(
            validate_bundle_import(live.current, owner(), &live, &[]),
            denied
        );
        live.current = scope();
        live.current.authority.generation = Generation(0);
        assert_eq!(
            validate_bundle_import(live.current, owner(), &live, &[]),
            denied
        );
        live.current = BundleScope {
            tenant_id: 0,
            ..scope()
        };
        let invalid = RepoScope {
            tenant_id: 0,
            ..owner()
        };
        assert_eq!(
            validate_bundle_import(live.current, invalid, &live, &[]),
            denied
        );
    }

    #[test]
    fn rejects_missing_truncated_or_misplaced_pack() {
        let text = format!("{V2}{SHA1} refs/heads/main\n\n");
        let mut bad_magic = framed(&text, 20);
        bad_magic[text.len()] = b'X';
        let mut impossible = framed(&text, 20);
        impossible[text.len() + 11] = 5;
        for bytes in [
            text.as_bytes().to_vec(),
            framed(&text, 15),
            framed(&text, 16),
            bad_magic,
            impossible,
        ] {
            assert_eq!(
                validate_bundle_import(scope(), owner(), &snapshot(&BTreeSet::new()), &bytes),
                Err(BundleError::InvalidPack)
            );
        }
    }

    #[test]
    fn signatures_capabilities_and_record_order_are_exact() {
        let tip = format!("{SHA1} refs/heads/main");
        for text in [
            format!("# v1 git bundle\n{tip}\n\n"),
            format!("# v2 git bundle\r\n{tip}\n\n"),
            format!("{V2}{tip}\n"),
            format!("{V2}\n"),
            format!("{V2}-{SHA1} base\n\n"),
            format!("{V2}{tip}\n-{SHA1} late\n\n"),
            format!("{V2}-{SHA1}\n{tip}\n\n"),
            format!("{V2}@object-format=sha1\n{tip}\n\n"),
            format!("{V3}{tip}\n\n"),
            format!("{V3}@object-format=SHA1\n{tip}\n\n"),
            format!("{V3}@object-format=sha512\n{tip}\n\n"),
            format!("{V3}@object-format=sha1\n@object-format=sha1\n{tip}\n\n"),
            format!("{V3}@object-format=sha1\n@filter=blob:none\n{tip}\n\n"),
            format!("{V3}@object-format=sha1\n{tip}\n@object-format=sha256\n\n"),
        ] {
            assert!(parse_bundle_header(text.as_bytes()).is_err(), "{text:?}");
        }
        let duplicate = format!("{V2}-{SHA1} one\n-{SHA1} two\n{tip}\n\n");
        assert_eq!(
            parse_bundle_header(duplicate.as_bytes()),
            Err(BundleError::DuplicatePrerequisite)
        );
    }

    #[test]
    fn checks_both_oid_positions_for_width_case_hex_and_zero() {
        for (signature, valid) in [
            (V2, SHA1),
            ("# v3 git bundle\n@object-format=sha256\n", SHA256),
        ] {
            for bad in [
                "0".repeat(valid.len()),
                valid.to_uppercase(),
                "g".repeat(valid.len()),
                valid[1..].to_owned(),
                format!("0{valid}"),
                format!("+{}", &valid[1..]),
            ] {
                for record in [
                    format!("-{bad} base\n{valid} refs/heads/main"),
                    format!("{bad} refs/heads/main"),
                ] {
                    let text = format!("{signature}{record}\n\n");
                    assert_eq!(
                        parse_bundle_header(text.as_bytes()),
                        Err(BundleError::InvalidOid)
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_protected_ambiguous_and_conflicting_names() {
        for name in [
            "HEAD",
            "refs/heads/HEAD",
            "refs/tags/HEAD",
            "refs/notes/audit",
            "refs/notes/audit-log",
            "refs/notes/audit/private",
            "refs/heads/refs/notes/audit",
            "refs/heads/../main",
            "refs/heads//a",
            "refs/tags/a.lock",
            "refs/heads/topic@{1}",
            "refs/heads/a\\b",
            "refs/heads/x y",
            "refs/heads/@",
            "main",
        ] {
            let text = format!("{V2}{SHA1} {name}\n\n");
            assert_eq!(
                parse_bundle_header(text.as_bytes()),
                Err(BundleError::InvalidRef),
                "{name}"
            );
        }
        for suffix in ["", "/sub"] {
            let text = format!(
                "{V2}{SHA1} refs/heads/a{suffix}\n{SHA1} refs/heads/a-1\n{SHA1} refs/heads/a\n\n"
            );
            assert_eq!(
                parse_bundle_header(text.as_bytes()),
                Err(BundleError::ConflictingRefs)
            );
        }
    }

    #[test]
    fn rejects_unsafe_text_even_in_discarded_comments() {
        for c in [
            '\0', '\r', '\t', '\u{85}', '\u{061c}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}',
            '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            for text in [
                format!("{V2}-{SHA1} old{c}tip\n{SHA1} refs/heads/x\n\n"),
                format!("{V2}{SHA1} refs/heads/x{c}y\n\n"),
            ] {
                assert!(parse_bundle_header(text.as_bytes()).is_err());
            }
        }
        let mut bytes = format!("{V2}{SHA1} refs/heads/").into_bytes();
        bytes.extend_from_slice(b"\xff\n\n");
        assert_eq!(parse_bundle_header(&bytes), Err(BundleError::InvalidHeader));
    }

    #[test]
    fn counts_records_before_duplicate_checks() {
        let mut text = V2.to_owned();
        for i in 1..=MAX_PREREQUISITES {
            writeln!(text, "-{i:040x} base").unwrap();
        }
        let tip = format!("{SHA1} refs/heads/main\n\n");
        assert!(parse_bundle_header(format!("{text}{tip}").as_bytes()).is_ok());
        let extra = format!("{text}-{:040x} another\n{tip}", 1);
        assert_eq!(
            parse_bundle_header(extra.as_bytes()),
            Err(BundleError::LimitExceeded)
        );

        for i in 0..MAX_REFS {
            writeln!(text, "{SHA1} refs/heads/b{i}").unwrap();
        }
        assert!(parse_bundle_header(format!("{text}\n").as_bytes()).is_ok());
        let extra = format!("{text}{SHA1} refs/heads/b0\n\n");
        assert_eq!(
            parse_bundle_header(extra.as_bytes()),
            Err(BundleError::LimitExceeded)
        );
    }

    #[test]
    fn a_short_header_cannot_donate_its_budget_to_the_pack() {
        assert_eq!(check_size(MAX_BUNDLE_BYTES, MAX_HEADER_BYTES), Ok(()));
        let limit = Err(BundleError::LimitExceeded);
        assert_eq!(check_size(MAX_BUNDLE_BYTES + 1, MAX_HEADER_BYTES), limit);
        assert_eq!(check_size(MAX_BUNDLE_BYTES, MAX_HEADER_BYTES - 1), limit);
        assert_eq!(check_size(usize::MAX, 0), limit);
    }

    #[test]
    fn header_limit_includes_both_terminating_newlines() {
        let mut text = V2.to_owned();
        for i in 1..=16 {
            writeln!(text, "-{i:040x} {}", "x".repeat(4000)).unwrap();
        }
        let tail = format!("{SHA1} refs/heads/main\n\n");
        let remaining = MAX_HEADER_BYTES - text.len() - tail.len();
        let exact = format!(
            "{text}{SHA1} refs/tags/{}\n{tail}",
            "x".repeat(remaining - SHA1.len() - " refs/tags/\n".len())
        );
        assert_eq!(
            parse_bundle_header(exact.as_bytes()).unwrap().pack_offset,
            MAX_HEADER_BYTES
        );
        let over = exact.replacen("main", "main2", 1);
        assert_eq!(
            parse_bundle_header(over.as_bytes()),
            Err(BundleError::LimitExceeded)
        );
        let long = format!("{V2}-{SHA1} {}\n{tail}", "x".repeat(MAX_LINE_BYTES));
        assert_eq!(
            parse_bundle_header(long.as_bytes()),
            Err(BundleError::LimitExceeded)
        );
    }
}
