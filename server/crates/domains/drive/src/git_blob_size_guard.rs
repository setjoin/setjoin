//! Preflight one fully reconstructed Git blob against a trusted Drive quota
//! snapshot. The caller bounds decoding, verifies the object hash and live
//! write access, and rechecks both quotas atomically at publication. This
//! check neither reserves space nor authorizes an LFS transfer.
#![forbid(unsafe_code)]

use crate::git_lfs_lock_table::validate_path;
use crate::git_merge_trees::EntryMode;
use crate::git_pack_delta_guard::RepoScope;
use crate::git_pack_index::ObjectFormat;
use crate::git_version_graph::MAX_PATH_BYTES;
use crate::lfs_pointer::{parse_pointer, MAX_OBJECT_BYTES};

const SNIFF_BYTES: usize = 8_000;

#[derive(Clone, Copy)]
pub struct ByteQuota {
    pub limit_bytes: u64,
    pub used_bytes: u64,
    /// Outstanding charges excluded from used_bytes.
    pub reserved_bytes: u64,
}

impl ByteQuota {
    fn headroom(self, exceeded: BlobError) -> Result<u64, BlobError> {
        if self.limit_bytes == 0 {
            return Err(BlobError::InvalidPolicy);
        }
        let committed = self
            .used_bytes
            .checked_add(self.reserved_bytes)
            .ok_or(BlobError::Overflow)?;
        self.limit_bytes.checked_sub(committed).ok_or(exceeded)
    }
}

/// Resolve both budgets for the same tenant and Drive space (repository).
#[derive(Clone, Copy)]
pub struct BlobPolicy {
    pub scope: RepoScope,
    pub format: ObjectFormat,
    /// Inclusive raw byte limit, at most Drive's per-object ceiling.
    pub max_blob_bytes: u64,
    pub tenant: ByteQuota,
    pub repo: ByteQuota,
}

#[derive(Clone, Copy)]
pub struct BlobUpload<'a> {
    pub scope: RepoScope,
    pub oid: &'a str,
    pub mode: EntryMode,
    /// Exact uncompressed body, including the entire target for a symlink.
    pub body: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobKind {
    Text,
    Binary,
    Symlink,
    /// Only the pointer body counts here. Account for its target through LFS.
    LfsPointer {
        target_bytes: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobAdmission {
    pub kind: BlobKind,
    pub raw_bytes: u64,
    pub tenant_remaining_bytes: u64,
    pub repo_remaining_bytes: u64,
}

/// Fixed denials never echo input, object IDs or quota values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobError {
    InvalidScope,
    InvalidPolicy,
    InvalidOid,
    InvalidMode,
    UnsafeSymlink,
    InvalidLfsPointer,
    BlobTooLarge,
    /// Denied. Upload the binary separately and submit a Git LFS v1 pointer.
    UseLfsPointer,
    TenantQuotaExceeded,
    RepoQuotaExceeded,
    Overflow,
}

pub fn check_blob_upload(
    policy: BlobPolicy,
    upload: BlobUpload<'_>,
) -> Result<BlobAdmission, BlobError> {
    if policy.scope.tenant_id <= 0 || upload.scope != policy.scope {
        return Err(BlobError::InvalidScope);
    }
    if !(1..=MAX_OBJECT_BYTES).contains(&policy.max_blob_bytes) {
        return Err(BlobError::InvalidPolicy);
    }
    let tenant = policy.tenant.headroom(BlobError::TenantQuotaExceeded)?;
    let repo = policy.repo.headroom(BlobError::RepoQuotaExceeded)?;
    let width = match policy.format {
        ObjectFormat::Sha1 => 40,
        ObjectFormat::Sha256 => 64,
    };
    if upload.oid.len() != width
        || !upload
            .oid
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || upload.oid.bytes().all(|b| b == b'0')
    {
        return Err(BlobError::InvalidOid);
    }

    let raw_bytes = u64::try_from(upload.body.len()).map_err(|_| BlobError::Overflow)?;
    // LFS cannot accept targets above Drive's absolute ceiling either.
    if raw_bytes > MAX_OBJECT_BYTES {
        return Err(BlobError::BlobTooLarge);
    }
    let kind = match upload.mode {
        EntryMode::Tree => return Err(BlobError::InvalidMode),
        EntryMode::Symlink => {
            if upload.body.len() > MAX_PATH_BYTES {
                return Err(BlobError::UnsafeSymlink);
            }
            let target = std::str::from_utf8(upload.body).map_err(|_| BlobError::UnsafeSymlink)?;
            validate_path(target).map_err(|_| BlobError::UnsafeSymlink)?;
            BlobKind::Symlink
        }
        EntryMode::Blob | EntryMode::Executable => classify_file(upload.body)?,
    };
    if raw_bytes > policy.max_blob_bytes {
        return Err(if kind == BlobKind::Binary {
            BlobError::UseLfsPointer
        } else {
            BlobError::BlobTooLarge
        });
    }
    Ok(BlobAdmission {
        kind,
        raw_bytes,
        tenant_remaining_bytes: tenant
            .checked_sub(raw_bytes)
            .ok_or(BlobError::TenantQuotaExceeded)?,
        repo_remaining_bytes: repo
            .checked_sub(raw_bytes)
            .ok_or(BlobError::RepoQuotaExceeded)?,
    })
}

fn classify_file(body: &[u8]) -> Result<BlobKind, BlobError> {
    // Match GitRepoEngine's reserved prefix. Never downgrade a bad pointer
    // to ordinary text. The shared parser normalizes uppercase hex.
    if body.starts_with(b"version https://git-lfs.github.com/spec/") {
        let pointer = parse_pointer(body).map_err(|_| BlobError::InvalidLfsPointer)?;
        if body.iter().any(u8::is_ascii_uppercase)
            || pointer.oid().bytes().all(|b| b == b'0')
            || pointer.size > MAX_OBJECT_BYTES
            || (pointer.size == 0 && !pointer.matches_content(b""))
        {
            return Err(BlobError::InvalidLfsPointer);
        }
        return Ok(BlobKind::LfsPointer {
            target_bytes: pointer.size,
        });
    }

    // Git's NUL probe plus malformed UTF-8. A code point crossing the probe
    // boundary is inconclusive. Classification never relaxes the byte cap.
    let sample = body.get(..SNIFF_BYTES).unwrap_or(body);
    if sample.contains(&0)
        || std::str::from_utf8(sample)
            .is_err_and(|err| err.error_len().is_some() || sample.len() == body.len())
    {
        Ok(BlobKind::Binary)
    } else {
        Ok(BlobKind::Text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::SpaceId;

    const SHA1: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn policy() -> BlobPolicy {
        let quota = ByteQuota {
            limit_bytes: 500,
            used_bytes: 100,
            reserved_bytes: 50,
        };
        BlobPolicy {
            scope: RepoScope {
                tenant_id: 7,
                space_id: SpaceId::new(11).unwrap(),
            },
            format: ObjectFormat::Sha1,
            max_blob_bytes: 256,
            tenant: quota,
            repo: quota,
        }
    }

    fn upload(body: &[u8]) -> BlobUpload<'_> {
        BlobUpload {
            scope: policy().scope,
            oid: SHA1,
            mode: EntryMode::Blob,
            body,
        }
    }

    #[test]
    fn binds_both_scope_dimensions_even_for_empty_blobs() {
        let mut file = upload(b"");
        file.scope.tenant_id = 8;
        assert_eq!(
            check_blob_upload(policy(), file),
            Err(BlobError::InvalidScope)
        );
        file.scope = policy().scope;
        file.scope.space_id = SpaceId::new(12).unwrap();
        assert_eq!(
            check_blob_upload(policy(), file),
            Err(BlobError::InvalidScope)
        );
        let mut limits = policy();
        for tenant_id in [0, -1] {
            limits.scope.tenant_id = tenant_id;
            file.scope = limits.scope;
            assert_eq!(
                check_blob_upload(limits, file),
                Err(BlobError::InvalidScope)
            );
        }
    }

    #[test]
    fn requires_non_null_lowercase_oid_in_repository_format() {
        for (format, oid, wrong) in [
            (ObjectFormat::Sha1, SHA1, SHA256),
            (ObjectFormat::Sha256, SHA256, SHA1),
        ] {
            let limits = BlobPolicy { format, ..policy() };
            let mut file = upload(b"");
            file.oid = oid;
            assert_eq!(check_blob_upload(limits, file).unwrap().raw_bytes, 0);
            for bad in [
                wrong.to_owned(),
                oid.to_ascii_uppercase(),
                "0".repeat(oid.len()),
                oid.replacen('0', "+", 1),
                oid.replacen('0', "g", 1),
                oid.replacen('0', "", 1),
                format!("{oid}\n"),
            ] {
                let denial = check_blob_upload(limits, BlobUpload { oid: &bad, ..file });
                assert_eq!(denial, Err(BlobError::InvalidOid));
                assert_eq!(format!("{denial:?}"), "Err(InvalidOid)");
            }
        }
    }

    #[test]
    fn invalid_limits_or_overflow_precede_size_hints() {
        let file = upload(b"\0x");
        for max_blob_bytes in [0, MAX_OBJECT_BYTES + 1] {
            let limits = BlobPolicy {
                max_blob_bytes,
                ..policy()
            };
            assert_eq!(
                check_blob_upload(limits, file),
                Err(BlobError::InvalidPolicy)
            );
        }
        let mut limits = policy();
        limits.max_blob_bytes = 1;
        limits.repo.limit_bytes = 0;
        assert_eq!(
            check_blob_upload(limits, file),
            Err(BlobError::InvalidPolicy)
        );
        limits.repo.limit_bytes = 149;
        assert_eq!(
            check_blob_upload(limits, file),
            Err(BlobError::RepoQuotaExceeded)
        );
        limits.repo.used_bytes = u64::MAX;
        assert_eq!(check_blob_upload(limits, file), Err(BlobError::Overflow));
    }

    #[test]
    fn even_empty_uploads_require_both_snapshots_within_quota() {
        let mut limits = policy();
        let empty = upload(b"");
        limits.tenant.limit_bytes = 0;
        assert_eq!(
            check_blob_upload(limits, empty),
            Err(BlobError::InvalidPolicy)
        );
        limits.tenant.limit_bytes = 149;
        assert_eq!(
            check_blob_upload(limits, empty),
            Err(BlobError::TenantQuotaExceeded)
        );
        limits.tenant.limit_bytes = 150;
        limits.repo.limit_bytes = 149;
        assert_eq!(
            check_blob_upload(limits, empty),
            Err(BlobError::RepoQuotaExceeded)
        );
        limits.repo.limit_bytes = 150;
        assert!(check_blob_upload(limits, empty).is_ok());
    }

    #[test]
    fn exact_headroom_includes_reservations_and_never_wraps() {
        let mut limits = policy();
        limits.tenant.limit_bytes = 155;
        limits.repo.limit_bytes = 154;
        limits.max_blob_bytes = 4;
        let file = upload(b"a\t\r\n");
        assert_eq!(
            check_blob_upload(limits, file),
            Ok(BlobAdmission {
                kind: BlobKind::Text,
                raw_bytes: 4,
                tenant_remaining_bytes: 1,
                repo_remaining_bytes: 0,
            })
        );
        limits.repo.reserved_bytes += 1;
        assert_eq!(
            check_blob_upload(limits, file),
            Err(BlobError::RepoQuotaExceeded)
        );
        limits.repo = policy().repo;
        limits.tenant = ByteQuota {
            used_bytes: u64::MAX - 3,
            limit_bytes: u64::MAX,
            reserved_bytes: 0,
        };
        assert_eq!(
            check_blob_upload(limits, file),
            Err(BlobError::TenantQuotaExceeded)
        );
    }

    #[test]
    fn large_binaries_get_a_denial_with_a_pointer_hint() {
        let mut limits = policy();
        limits.max_blob_bytes = 3;
        for mode in [EntryMode::Blob, EntryMode::Executable] {
            let mut file = upload(b"a\0b");
            file.mode = mode;
            assert_eq!(
                check_blob_upload(limits, file).unwrap().kind,
                BlobKind::Binary
            );
            file.body = b"abc\0";
            assert_eq!(
                check_blob_upload(limits, file),
                Err(BlobError::UseLfsPointer)
            );
            file.body = b"\xffabc";
            assert_eq!(
                check_blob_upload(limits, file),
                Err(BlobError::UseLfsPointer)
            );
            file.body = b"abcd";
            assert_eq!(
                check_blob_upload(limits, file),
                Err(BlobError::BlobTooLarge)
            );
        }
    }

    #[test]
    fn probe_is_bounded_but_the_cap_covers_the_entire_blob() {
        let mut body = vec![b'a'; SNIFF_BYTES - 1];
        body.extend_from_slice("é\0".as_bytes());
        assert_eq!(classify_file(&body), Ok(BlobKind::Text));
        assert_eq!(
            check_blob_upload(policy(), upload(&body)),
            Err(BlobError::BlobTooLarge)
        );
        assert_eq!(classify_file(b"\xc3"), Ok(BlobKind::Binary));
    }

    #[test]
    fn pointers_pay_for_the_actual_git_body_and_cannot_bypass_limits() {
        let body =
            format!("version https://git-lfs.github.com/spec/v1\noid sha256:{SHA256}\nsize 4000\n");
        let file = upload(body.as_bytes());
        let size = u64::try_from(body.len()).unwrap();
        let mut limits = policy();
        limits.max_blob_bytes = size;
        let admitted = check_blob_upload(limits, file).unwrap();
        assert_eq!(admitted.kind, BlobKind::LfsPointer { target_bytes: 4000 });
        assert_eq!(admitted.raw_bytes, size);
        assert_eq!(admitted.repo_remaining_bytes, 350 - size);
        limits.max_blob_bytes = size - 1;
        assert_eq!(
            check_blob_upload(limits, file),
            Err(BlobError::BlobTooLarge)
        );
        limits.max_blob_bytes = size;
        limits.tenant.limit_bytes = 150;
        assert_eq!(
            check_blob_upload(limits, file),
            Err(BlobError::TenantQuotaExceeded)
        );
        for bad in [
            body.replace("v1", "v2"),
            body.replace(SHA256, &SHA256.to_ascii_uppercase()),
            body.replace(SHA256, &"0".repeat(64)),
            body.replace("4000", "0"),
            body.replace("4000", &(MAX_OBJECT_BYTES + 1).to_string()),
            format!("{body}extra\n"),
        ] {
            assert_eq!(
                check_blob_upload(policy(), upload(bad.as_bytes())),
                Err(BlobError::InvalidLfsPointer)
            );
        }
    }

    #[test]
    fn empty_lfs_target_requires_the_empty_digest() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let body =
            format!("version https://git-lfs.github.com/spec/v1\noid sha256:{empty}\nsize 0");
        assert_eq!(
            check_blob_upload(policy(), upload(body.as_bytes()))
                .unwrap()
                .kind,
            BlobKind::LfsPointer { target_bytes: 0 }
        );
    }

    #[test]
    fn only_portable_relative_symlink_targets_are_allowed() {
        let mut file = upload(b"docs/guide.txt");
        file.mode = EntryMode::Tree;
        assert_eq!(
            check_blob_upload(policy(), file),
            Err(BlobError::InvalidMode)
        );
        file.mode = EntryMode::Symlink;
        assert_eq!(
            check_blob_upload(policy(), file).unwrap().kind,
            BlobKind::Symlink
        );
        for target in [
            "",
            "..",
            "../x",
            "a/../x",
            "a/..",
            "/root",
            "C:/root",
            r"\\host\share",
            r"a\..\b",
            ".git/config",
            "a\0b",
            "a\nb",
            "a\u{202e}b",
            "a\u{e0001}b",
        ] {
            file.body = target.as_bytes();
            assert_eq!(
                check_blob_upload(policy(), file),
                Err(BlobError::UnsafeSymlink)
            );
        }
        file.body = b"\xff";
        assert_eq!(
            check_blob_upload(policy(), file),
            Err(BlobError::UnsafeSymlink)
        );
        file.body = &[b'a'; MAX_PATH_BYTES + 1];
        assert_eq!(
            check_blob_upload(policy(), file),
            Err(BlobError::UnsafeSymlink)
        );
    }
}
