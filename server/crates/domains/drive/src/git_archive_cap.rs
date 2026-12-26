//! Admission for one complete Git ZIP or plain TAR stream. Feed effective names
//! and exact member spans from a bounded, trusted codec. Reject ambiguous headers,
//! unsupported types (including hard links), padding inside members and truncation
//! at the codec boundary. Discard the stream on any error. Only publish staged
//! output after successful codec finalization and [`ArchiveGuard::finish`].
//!
//! Names use the portable ASCII subset from [`crate::git_lfs_lock_table::validate_path`].
//! Use a fresh root and no-follow traversal for extraction. The guard performs
//! no filesystem I/O and cannot check objects already present on disk.
#![forbid(unsafe_code)]

use crate::git_lfs_lock_table::validate_path;
use crate::git_packfile_cap::{MAX_COMPRESSION_RATIO, MAX_TOTAL_INFLATED_BYTES};
use crate::git_version_graph::{MAX_PATH_BYTES, MAX_PATH_DEPTH, MAX_TREE_NODES};
use crate::lfs_pointer::MAX_OBJECT_BYTES;
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::Generation,
};
use std::io::{self, Write};

pub const MAX_PREFIX_BYTES: usize = 256;
// Bound the retained name index independently of the number of tiny members.
const MAX_NAME_BYTES: usize = 16 << 20;
const MAX_COMPRESSED_BYTES: u64 = 2 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Zip,
    Tar,
}

/// The Drive space identifies the repository. Bind all entries to the same
/// verified actor, tenant, repository and grant generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveScope {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
}

/// Independently resolved live export permission for this snapshot.
#[derive(Debug, Clone, Copy)]
pub struct ArchiveGrant {
    pub scope: ArchiveScope,
    pub can_export: bool,
}

impl ArchiveScope {
    fn check(self, current: ArchiveGrant) -> Result<(), ArchiveError> {
        if !current.can_export
            || self != current.scope
            || self.tenant_id <= 0
            || self.authority.generation == Generation(0)
            || !matches!(self.authority.scope, ResourceScope::Drive(_))
        {
            return Err(ArchiveError::Denied);
        }
        Ok(())
    }
}

/// Trusted configuration may tighten each inclusive ceiling.
#[derive(Debug, Clone, Copy)]
pub struct ArchivePolicy {
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_prefix_bytes: usize,
    pub max_ratio: u64,
    pub max_uncompressed_bytes: u64,
}

impl Default for ArchivePolicy {
    fn default() -> Self {
        Self {
            max_entries: MAX_TREE_NODES,
            max_depth: MAX_PATH_DEPTH,
            max_prefix_bytes: MAX_PREFIX_BYTES,
            max_ratio: MAX_COMPRESSION_RATIO,
            max_uncompressed_bytes: MAX_TOTAL_INFLATED_BYTES,
        }
    }
}

impl ArchivePolicy {
    fn validate(self) -> Result<(), ArchiveError> {
        if !(1..=MAX_TREE_NODES).contains(&self.max_entries)
            || !(1..=MAX_PATH_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_PREFIX_BYTES).contains(&self.max_prefix_bytes)
            || !(1..=MAX_COMPRESSION_RATIO).contains(&self.max_ratio)
            || !(1..=MAX_TOTAL_INFLATED_BYTES).contains(&self.max_uncompressed_bytes)
        {
            return Err(ArchiveError::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

pub struct ArchiveEntry<'a> {
    pub scope: ArchiveScope,
    /// Unprefixed Git path. Only directories may have a trailing slash.
    pub path: &'a str,
    pub kind: EntryKind,
    /// ZIP member data only. For plain TAR use the logical data length for
    /// both fields, including the actual link text for a TAR symlink.
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveError {
    Denied,
    InvalidPolicy,
    InvalidPrefix,
    InvalidPath,
    PathConflict,
    UnsafeSymlink,
    EntryLimit,
    DepthLimit,
    NameLimit,
    SizeLimit,
    RatioLimit,
    InvalidStream,
    Overflow,
    AllocationFailed,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveUsage {
    pub entries: usize,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

struct Member {
    key: String,
    kind: EntryKind,
    target: Option<String>,
}

// Preserve exact spelling for link resolution on case-sensitive filesystems.
// Fold only when comparing paths for possible collisions on other filesystems.
fn compare_paths(a: &str, b: &str) -> std::cmp::Ordering {
    let fold = |byte: u8| byte.to_ascii_lowercase();
    a.bytes().map(fold).cmp(b.bytes().map(fold))
}

#[must_use = "finish the complete archive before publishing any output"]
pub struct ArchiveGuard {
    scope: ArchiveScope,
    format: ArchiveFormat,
    policy: ArchivePolicy,
    prefix_bytes: usize,
    prefix_depth: usize,
    name_bytes: usize,
    members: Vec<Member>,
    usage: Result<ArchiveUsage, ArchiveError>,
}

impl ArchiveGuard {
    /// Prefix is empty or a relative directory ending in '/'. Prepend it
    /// verbatim exactly once. It cannot provide depth credit to symlinks.
    pub fn new(
        request: ArchiveScope,
        current: ArchiveGrant,
        format: ArchiveFormat,
        prefix: &str,
        policy: ArchivePolicy,
    ) -> Result<Self, ArchiveError> {
        request.check(current)?;
        policy.validate()?;
        if prefix.len() > policy.max_prefix_bytes {
            return Err(ArchiveError::InvalidPrefix);
        }
        let mut prefix_depth = 0;
        if !prefix.is_empty() {
            let dir = prefix
                .strip_suffix('/')
                .ok_or(ArchiveError::InvalidPrefix)?;
            validate_path(dir).map_err(|_| ArchiveError::InvalidPrefix)?;
            prefix_depth = dir.split('/').count();
            if prefix_depth >= policy.max_depth {
                return Err(ArchiveError::DepthLimit);
            }
        }
        Ok(Self {
            scope: request,
            format,
            policy,
            prefix_bytes: prefix.len(),
            prefix_depth,
            name_bytes: 0,
            members: Vec::new(),
            usage: Ok(ArchiveUsage::default()),
        })
    }

    /// Check the header before invoking the codec. Write the actual decoded
    /// payload (raw target bytes for a symlink) in bounded chunks to the sink
    /// and return the exact number of compressed bytes consumed. Validate
    /// checksums and stream termination independently of declared lengths.
    /// An error permanently invalidates this guard, even if ignored.
    pub fn admit_entry(
        &mut self,
        entry: ArchiveEntry<'_>,
        decode: impl FnOnce(&mut dyn Write) -> io::Result<u64>,
    ) -> Result<(), ArchiveError> {
        let usage = self.usage?;
        self.usage = Err(ArchiveError::InvalidStream);
        self.usage = self.check_entry(usage, entry, decode);
        self.usage.map(|_| ())
    }

    fn check_entry(
        &mut self,
        mut usage: ArchiveUsage,
        entry: ArchiveEntry<'_>,
        decode: impl FnOnce(&mut dyn Write) -> io::Result<u64>,
    ) -> Result<ArchiveUsage, ArchiveError> {
        if entry.scope != self.scope {
            return Err(ArchiveError::Denied);
        }
        usage.entries = usage.entries.checked_add(1).ok_or(ArchiveError::Overflow)?;
        if usage.entries > self.policy.max_entries {
            return Err(ArchiveError::EntryLimit);
        }
        let key = self.path_key("", entry.path, entry.kind)?;
        let size = entry.uncompressed_bytes;
        if (entry.kind == EntryKind::Directory && (size != 0 || entry.compressed_bytes != 0))
            || (self.format == ArchiveFormat::Tar && entry.compressed_bytes != size)
        {
            return Err(ArchiveError::InvalidStream);
        }
        if entry.kind == EntryKind::Symlink && !(1..=MAX_PATH_BYTES as u64).contains(&size) {
            return Err(ArchiveError::UnsafeSymlink);
        }
        usage.uncompressed_bytes = usage
            .uncompressed_bytes
            .checked_add(size)
            .ok_or(ArchiveError::Overflow)?;
        usage.compressed_bytes = usage
            .compressed_bytes
            .checked_add(entry.compressed_bytes)
            .ok_or(ArchiveError::Overflow)?;
        // Per-member bounds imply the same ratio for the entire archive.
        // Other members and container overhead cannot subsidize expansion.
        let allowance = entry
            .compressed_bytes
            .checked_mul(self.policy.max_ratio)
            .ok_or(ArchiveError::Overflow)?;
        if size > MAX_OBJECT_BYTES
            || usage.uncompressed_bytes > self.policy.max_uncompressed_bytes
            || usage.compressed_bytes > MAX_COMPRESSED_BYTES
        {
            return Err(ArchiveError::SizeLimit);
        }
        if size > allowance {
            return Err(ArchiveError::RatioLimit);
        }

        let mut sink = Payload::new(entry.kind, size)?;
        let consumed = decode(&mut sink).map_err(|_| ArchiveError::InvalidStream)?;
        if consumed != entry.compressed_bytes || sink.remaining != Some(0) {
            return Err(ArchiveError::InvalidStream);
        }
        let target = sink
            .link
            .as_deref()
            .map(|bytes| self.link_key(entry.path, bytes))
            .transpose()?;
        self.members
            .try_reserve(1)
            .map_err(|_| ArchiveError::AllocationFailed)?;
        self.members.push(Member {
            key,
            kind: entry.kind,
            target,
        });
        Ok(usage)
    }

    // Include the prefix in both limits. A terminal slash makes all descendants
    // adjacent to their parent when sorted, even with siblings like "dir-old".
    fn path_key(
        &mut self,
        parent: &str,
        path: &str,
        kind: EntryKind,
    ) -> Result<String, ArchiveError> {
        let len = parent
            .len()
            .checked_add(path.len())
            .ok_or(ArchiveError::Overflow)?;
        if self
            .prefix_bytes
            .checked_add(len)
            .ok_or(ArchiveError::Overflow)?
            > MAX_PATH_BYTES
        {
            return Err(ArchiveError::NameLimit);
        }
        let path = match kind {
            EntryKind::Directory => path.strip_suffix('/').unwrap_or(path),
            _ => path,
        };
        validate_path(path).map_err(|_| ArchiveError::InvalidPath)?;
        let depth = self
            .prefix_depth
            .checked_add(parent.bytes().filter(|b| *b == b'/').count())
            .and_then(|n| n.checked_add(path.split('/').count()))
            .ok_or(ArchiveError::Overflow)?;
        if depth > self.policy.max_depth {
            return Err(ArchiveError::DepthLimit);
        }
        let capacity = len.checked_add(1).ok_or(ArchiveError::Overflow)?;
        self.name_bytes = self
            .name_bytes
            .checked_add(capacity)
            .ok_or(ArchiveError::Overflow)?;
        if self.name_bytes > MAX_NAME_BYTES {
            return Err(ArchiveError::NameLimit);
        }
        let mut key = String::new();
        key.try_reserve_exact(capacity)
            .map_err(|_| ArchiveError::AllocationFailed)?;
        key.push_str(parent);
        key.push_str(path);
        key.push('/');
        Ok(key)
    }

    fn link_key(&mut self, path: &str, bytes: &[u8]) -> Result<String, ArchiveError> {
        let mut target = std::str::from_utf8(bytes).map_err(|_| ArchiveError::UnsafeSymlink)?;
        if target.split('/').count() > self.policy.max_depth {
            return Err(ArchiveError::DepthLimit);
        }
        let mut parent = parent_dir(path);
        // Only leading parent steps can be resolved without traversing a
        // potential link. Never climb out of the unprefixed repository.
        while let Some(rest) = target.strip_prefix("../") {
            let dir = parent
                .strip_suffix('/')
                .ok_or(ArchiveError::UnsafeSymlink)?;
            parent = parent_dir(dir);
            target = rest;
        }
        self.path_key(parent, target, EntryKind::File)
            .map_err(|err| match err {
                ArchiveError::InvalidPath => ArchiveError::UnsafeSymlink,
                other => other,
            })
    }

    /// Recheck the live grant and reject aliases in either stream order.
    /// Only direct links to regular files in this same archive are supported.
    pub fn finish(mut self, current: ArchiveGrant) -> Result<ArchiveUsage, ArchiveError> {
        self.scope.check(current)?;
        let usage = self.usage?;
        self.members
            .sort_unstable_by(|a, b| compare_paths(&a.key, &b.key));
        for pair in self.members.windows(2) {
            if let [a, b] = pair {
                let covers = b
                    .key
                    .get(..a.key.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(&a.key));
                if covers && (a.kind != EntryKind::Directory || a.key.len() == b.key.len()) {
                    return Err(ArchiveError::PathConflict);
                }
            }
        }
        for target in self.members.iter().filter_map(|m| m.target.as_ref()) {
            let position = self
                .members
                .binary_search_by(|m| compare_paths(&m.key, target))
                .map_err(|_| ArchiveError::UnsafeSymlink)?;
            if !self
                .members
                .get(position)
                .is_some_and(|m| m.kind == EntryKind::File && m.key == *target)
            {
                return Err(ArchiveError::UnsafeSymlink);
            }
        }
        Ok(usage)
    }
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/')
        .and_then(|(_, name)| path.strip_suffix(name))
        .unwrap_or("")
}

// Keep only bounded link text. A failed write poisons the member even if the
// decoder suppresses the error after writing the exact declared byte count.
struct Payload {
    remaining: Option<u64>,
    link: Option<Vec<u8>>,
}

impl Payload {
    fn new(kind: EntryKind, size: u64) -> Result<Self, ArchiveError> {
        let link = if kind == EntryKind::Symlink {
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(usize::try_from(size).map_err(|_| ArchiveError::Overflow)?)
                .map_err(|_| ArchiveError::AllocationFailed)?;
            Some(bytes)
        } else {
            None
        };
        Ok(Self {
            remaining: Some(size),
            link,
        })
    }
}

impl Write for Payload {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let remaining = self.remaining.take().ok_or_else(invalid)?;
        let len = u64::try_from(bytes.len()).map_err(|_| invalid())?;
        self.remaining = Some(remaining.checked_sub(len).ok_or_else(invalid)?);
        if let Some(target) = &mut self.link {
            target.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, SpaceId};
    use ArchiveError::*;
    use ArchiveFormat::{Tar, Zip};
    use EntryKind::{Directory, File, Symlink};

    fn grant() -> ArchiveGrant {
        ArchiveGrant {
            scope: ArchiveScope {
                tenant_id: 7,
                authority: AuthorityKey {
                    actor: ActorId::new(9).unwrap(),
                    scope: ResourceScope::Drive(SpaceId::new(5).unwrap()),
                    generation: Generation(3),
                },
            },
            can_export: true,
        }
    }

    fn start(
        format: ArchiveFormat,
        prefix: &str,
        policy: ArchivePolicy,
    ) -> Result<ArchiveGuard, ArchiveError> {
        ArchiveGuard::new(grant().scope, grant(), format, prefix, policy)
    }

    fn header(path: &str, kind: EntryKind, compressed: u64, size: u64) -> ArchiveEntry<'_> {
        ArchiveEntry {
            scope: grant().scope,
            path,
            kind,
            compressed_bytes: compressed,
            uncompressed_bytes: size,
        }
    }

    fn add(
        guard: &mut ArchiveGuard,
        path: &str,
        kind: EntryKind,
        data: &[u8],
    ) -> Result<(), ArchiveError> {
        let n = data.len() as u64;
        guard.admit_entry(header(path, kind, n, n), |sink| {
            for chunk in data.chunks(2) {
                sink.write_all(chunk)?;
            }
            Ok(n)
        })
    }

    #[test]
    fn allows_forward_links_and_charges_every_member_in_both_formats() -> Result<(), ArchiveError> {
        for format in [Zip, Tar] {
            let mut guard = start(format, "project/", ArchivePolicy::default())?;
            add(&mut guard, "doc/latest", Symlink, b"../README")?;
            add(&mut guard, "doc/", Directory, b"")?;
            add(&mut guard, "README", File, b"abc")?;
            add(&mut guard, "empty", File, b"")?;
            assert_eq!(
                guard.finish(grant())?,
                ArchiveUsage {
                    entries: 4,
                    compressed_bytes: 12,
                    uncompressed_bytes: 12
                }
            );
        }
        Ok(())
    }

    #[test]
    fn checks_live_grant_at_both_boundaries_and_each_entry_scope() -> Result<(), ArchiveError> {
        let policy = ArchivePolicy::default();
        let base = grant();
        let mut changed = [base; 5];
        changed[0].scope.tenant_id += 1;
        changed[1].scope.authority.actor = ActorId::new(10).unwrap();
        changed[2].scope.authority.scope = ResourceScope::Drive(SpaceId::new(6).unwrap());
        changed[3].scope.authority.generation = Generation(4);
        changed[4].can_export = false;
        for other in changed {
            assert_eq!(
                ArchiveGuard::new(base.scope, other, Zip, "", policy).err(),
                Some(Denied)
            );
            assert_eq!(start(Zip, "", policy)?.finish(other), Err(Denied));
            if other.can_export {
                let mut guard = start(Zip, "", policy)?;
                let mut entry = header("x", File, 0, 0);
                entry.scope = other.scope;
                assert_eq!(guard.admit_entry(entry, |_| unreachable!()), Err(Denied));
                assert_eq!(guard.finish(base), Err(Denied));
            }
        }
        let mut invalid = [base; 3];
        invalid[0].scope.tenant_id = 0;
        invalid[1].scope.authority.generation = Generation(0);
        invalid[2].scope.authority.scope = ResourceScope::User(base.scope.authority.actor);
        for current in invalid {
            assert_eq!(
                ArchiveGuard::new(current.scope, current, Tar, "", policy).err(),
                Some(Denied)
            );
        }
        assert_eq!(
            start(Tar, "", policy)?.finish(base)?,
            ArchiveUsage::default()
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_policy_even_without_entries() {
        let p = ArchivePolicy::default();
        for policy in [
            ArchivePolicy {
                max_entries: 0,
                ..p
            },
            ArchivePolicy {
                max_entries: MAX_TREE_NODES + 1,
                ..p
            },
            ArchivePolicy {
                max_prefix_bytes: 0,
                ..p
            },
            ArchivePolicy {
                max_prefix_bytes: usize::MAX,
                ..p
            },
            ArchivePolicy { max_depth: 0, ..p },
            ArchivePolicy {
                max_depth: MAX_PATH_DEPTH + 1,
                ..p
            },
            ArchivePolicy { max_ratio: 0, ..p },
            ArchivePolicy {
                max_ratio: u64::MAX,
                ..p
            },
            ArchivePolicy {
                max_uncompressed_bytes: 0,
                ..p
            },
            ArchivePolicy {
                max_uncompressed_bytes: u64::MAX,
                ..p
            },
        ] {
            assert_eq!(start(Zip, "", policy).err(), Some(InvalidPolicy));
        }
    }

    #[test]
    fn prefix_counts_toward_depth_and_path_bytes() -> Result<(), ArchiveError> {
        let p = ArchivePolicy {
            max_depth: 3,
            max_prefix_bytes: 4,
            ..ArchivePolicy::default()
        };
        let mut guard = start(Tar, "a/b/", p)?;
        add(&mut guard, "f", File, b"")?;
        assert_eq!(add(&mut guard, "d/g", File, b""), Err(DepthLimit));
        assert_eq!(start(Tar, "abcd/", p).err(), Some(InvalidPrefix));
        assert_eq!(
            start(
                Tar,
                "a/b/c/",
                ArchivePolicy {
                    max_depth: 3,
                    ..ArchivePolicy::default()
                }
            )
            .err(),
            Some(DepthLimit)
        );
        let long = vec!["x".repeat(255); 16].join("/");
        let mut guard = start(Zip, "x/", ArchivePolicy::default())?;
        assert_eq!(add(&mut guard, &long, File, b""), Err(NameLimit));
        let mut guard = start(Zip, "x/", p)?;
        assert_eq!(add(&mut guard, "a/b", Symlink, b"c/d"), Err(DepthLimit));
        Ok(())
    }

    #[test]
    fn rejects_unsafe_names_in_all_three_positions() -> Result<(), ArchiveError> {
        let p = ArchivePolicy::default();
        for bad in [
            "",
            ".",
            "..",
            "a/../x",
            "a/./b",
            "/abs",
            "//host",
            r"\\host\share",
            r"x\y",
            "D:/root",
            "C:file",
            "a//b",
            ".GiT/config",
            "aux",
            "CoN.txt",
            "prn .log",
            "x/Lpt9.bin",
            "Com0",
            "nul",
            "COM\u{b9}",
            "f:ads",
            "f.",
            "f ",
            "a\0b",
            "a\nb",
            "a\u{85}",
            "a\u{61c}",
            "a\u{200f}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{2028}",
            "a\u{2029}",
        ] {
            assert_eq!(start(Zip, &format!("{bad}/"), p).err(), Some(InvalidPrefix));
            assert_eq!(
                add(&mut start(Zip, "", p)?, bad, File, b""),
                Err(InvalidPath)
            );
            assert_eq!(
                add(&mut start(Tar, "", p)?, "l", Symlink, bad.as_bytes()),
                Err(UnsafeSymlink)
            );
        }
        assert_eq!(start(Zip, "dir", p).err(), Some(InvalidPrefix));
        assert_eq!(
            add(&mut start(Zip, "", p)?, "file/", File, b""),
            Err(InvalidPath)
        );
        Ok(())
    }

    #[test]
    fn links_must_resolve_to_a_regular_file_inside_the_repository() -> Result<(), ArchiveError> {
        let p = ArchivePolicy::default();
        for target in [b"../../outside".as_slice(), b"alias/../../x", b"\xff"] {
            assert_eq!(
                add(&mut start(Zip, "root/", p)?, "dir/l", Symlink, target),
                Err(UnsafeSymlink)
            );
        }
        for target in ["missing", "link", "dir", "alias", "FILE"] {
            let mut guard = start(Tar, "", p)?;
            add(&mut guard, "file", File, b"x")?;
            add(&mut guard, "dir", Directory, b"")?;
            add(&mut guard, "link", Symlink, target.as_bytes())?;
            add(&mut guard, "alias", Symlink, b"file")?;
            assert_eq!(guard.finish(grant()), Err(UnsafeSymlink));
        }
        Ok(())
    }

    #[test]
    fn limits_raw_link_depth_and_retained_names_including_targets() -> Result<(), ArchiveError> {
        let policy = ArchivePolicy {
            max_depth: 3,
            ..ArchivePolicy::default()
        };
        let mut guard = start(Zip, "", policy)?;
        assert_eq!(
            add(&mut guard, "a/b/c", Symlink, b"../../d/e"),
            Err(DepthLimit)
        );
        let mut guard = start(Zip, "", policy)?;
        guard.name_bytes = MAX_NAME_BYTES - 5;
        add(&mut guard, "f", File, b"")?;
        assert_eq!(add(&mut guard, "l", Symlink, b"f"), Err(NameLimit));
        assert_eq!(guard.finish(grant()), Err(NameLimit));
        Ok(())
    }

    #[test]
    fn rejects_aliases_and_non_directory_ancestors_in_either_order() -> Result<(), ArchiveError> {
        for child in ["A", "A/b"] {
            for reverse in [false, true] {
                let mut guard = start(Zip, "", ArchivePolicy::default())?;
                let mut entries = [
                    ("a", Symlink, "a-old"),
                    ("a-old", File, ""),
                    (child, File, ""),
                ];
                if reverse {
                    entries.reverse();
                }
                for (path, kind, data) in entries {
                    add(&mut guard, path, kind, data.as_bytes())?;
                }
                assert_eq!(guard.finish(grant()), Err(PathConflict));
            }
        }
        Ok(())
    }

    #[test]
    fn enforces_limits_before_decoding_and_latches_failure() -> Result<(), ArchiveError> {
        let policy = ArchivePolicy {
            max_entries: 3,
            max_ratio: 4,
            max_uncompressed_bytes: 9,
            ..ArchivePolicy::default()
        };
        let mut guard = start(Zip, "", policy)?;
        add(&mut guard, "dir", Directory, b"")?;
        guard.admit_entry(header("dir/f", File, 2, 8), |sink| {
            sink.write_all(b"12345678")?;
            Ok(2)
        })?;
        add(&mut guard, "g", File, b"g")?;
        assert_eq!(
            guard.admit_entry(header("h", File, 0, 0), |_| unreachable!()),
            Err(EntryLimit)
        );
        assert_eq!(guard.finish(grant()), Err(EntryLimit));

        let mut guard = start(Zip, "", policy)?;
        add(&mut guard, "f", File, b"12345678")?;
        assert_eq!(
            guard.admit_entry(header("g", Symlink, 2, 2), |_| unreachable!()),
            Err(SizeLimit)
        );
        assert_eq!(add(&mut guard, "g", File, b""), Err(SizeLimit));
        assert_eq!(guard.finish(grant()), Err(SizeLimit));

        for (compressed, size, error) in [
            (0, 1, RatioLimit),
            (2, 9, RatioLimit),
            (u64::MAX, 1, Overflow),
            (1, MAX_OBJECT_BYTES + 1, SizeLimit),
        ] {
            let mut guard = start(Zip, "", policy)?;
            assert_eq!(
                guard.admit_entry(header("x", File, compressed, size), |_| unreachable!()),
                Err(error)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_counter_overflow_and_invalid_headers_without_reading() -> Result<(), ArchiveError> {
        for (format, kind, compressed, size, error) in [
            (Zip, File, 0, u64::MAX, Overflow),
            (Zip, File, u64::MAX, 0, Overflow),
            (Zip, File, MAX_COMPRESSED_BYTES, 0, SizeLimit),
            (Zip, Directory, 1, 1, InvalidStream),
            (Tar, File, 1, 2, InvalidStream),
            (Tar, Symlink, 4097, 4097, UnsafeSymlink),
        ] {
            let mut guard = start(format, "", ArchivePolicy::default())?;
            add(&mut guard, "first", File, b"x")?;
            assert_eq!(
                guard.admit_entry(header("bad", kind, compressed, size), |_| unreachable!()),
                Err(error)
            );
        }
        Ok(())
    }

    #[test]
    fn measured_lengths_must_match_even_when_the_codec_swallows_errors() -> Result<(), ArchiveError>
    {
        for (bytes, consumed) in [("x", 2), ("xyz", 2), ("xy", 1), ("xy", 3)] {
            let mut guard = start(Zip, "", ArchivePolicy::default())?;
            let result = guard.admit_entry(header("x", File, 2, 2), |sink| {
                for byte in bytes.bytes() {
                    let _ = sink.write_all(&[byte]);
                }
                Ok(consumed)
            });
            assert_eq!(result, Err(InvalidStream));
            assert_eq!(guard.finish(grant()), Err(InvalidStream));
        }
        let mut guard = start(Zip, "", ArchivePolicy::default())?;
        let result = guard.admit_entry(header("x", File, 0, 0), |_| {
            Err(io::ErrorKind::UnexpectedEof.into())
        });
        assert_eq!(result, Err(InvalidStream));
        assert_eq!(guard.finish(grant()), Err(InvalidStream));
        Ok(())
    }
}
