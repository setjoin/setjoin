//! Preflight one Git LFS batch before object lookups or transfer actions.
//! Pass every decoded wire entry before OID normalization or deduplication.
//! The adapter must bound the JSON body by `lfs_pointer::MAX_BATCH_BYTES`.
//! This check reserves nothing. Recheck object visibility, actual size and
//! quota at transfer time under live authority.
#![forbid(unsafe_code)]

use crate::{
    git_lfs_quota_guard::TransferAccess,
    git_pack_delta_guard::RepoScope,
    git_pack_index_guard::ByteQuota,
    lfs_pointer::{Operation, MAX_BATCH_CONTENT_BYTES, MAX_BATCH_OBJECTS, MAX_OBJECT_BYTES},
};
use setjoin_contracts::{authority::ResourceScope, ids::Digest};

const EMPTY_OID: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Trusted repository limits and tenant-wide quota for this operation
/// (storage for uploads, download budget for downloads). All caps are inclusive.
#[derive(Clone, Copy)]
pub struct BatchPolicy {
    pub scope: RepoScope,
    pub tenant: ByteQuota,
    pub max_objects: usize,
    pub max_object_bytes: u64,
    pub max_batch_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct BatchObject<'a> {
    pub oid: &'a str,
    pub size: u64,
}

#[derive(Clone, Copy)]
pub struct Batch<'a> {
    pub operation: Operation,
    /// Only an omitted field implies the Git LFS default transfer, basic.
    pub transfers: Option<&'a [&'a str]>,
    pub objects: &'a [BatchObject<'a>],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchUsage {
    pub objects: usize,
    pub total_bytes: u64,
}

/// Fixed codes only. Never return identifiers, transfer strings or quota data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchError {
    Denied,
    InvalidPolicy,
    QuotaExceeded,
    UnsupportedTransfer,
    InvalidCount,
    InvalidOid,
    InvalidSize,
    BatchTooLarge,
}

impl BatchPolicy {
    fn authorize(self, access: TransferAccess, operation: Operation) -> Result<(), BatchError> {
        let grant = access.current.ok_or(BatchError::Denied)?;
        let allowed = match operation {
            Operation::Upload => grant.can_upload,
            Operation::Download => grant.can_download,
        };
        if !allowed
            || self.scope.tenant_id <= 0
            || access.repo != self.scope
            || grant.tenant_id != self.scope.tenant_id
            || access.request.scope != ResourceScope::Drive(self.scope.space_id)
            || access.request.generation.0 == 0
            || access.request.check_current(grant.authority).is_err()
        {
            return Err(BatchError::Denied);
        }
        Ok(())
    }

    fn budget(self) -> Result<(u64, BatchError), BatchError> {
        if self.tenant.limit_bytes == 0
            || !(1..=MAX_BATCH_OBJECTS).contains(&self.max_objects)
            || !(1..=MAX_OBJECT_BYTES).contains(&self.max_object_bytes)
            || !(1..=MAX_BATCH_CONTENT_BYTES).contains(&self.max_batch_bytes)
        {
            return Err(BatchError::InvalidPolicy);
        }
        let free = self
            .tenant
            .limit_bytes
            .checked_sub(self.tenant.used_bytes)
            .and_then(|free| free.checked_sub(self.tenant.reserved_bytes))
            .ok_or(BatchError::QuotaExceeded)?;
        if free < self.max_batch_bytes {
            Ok((free, BatchError::QuotaExceeded))
        } else {
            Ok((self.max_batch_bytes, BatchError::BatchTooLarge))
        }
    }
}

/// Supply authenticated access and an independently resolved policy for the
/// same Drive space (repository). Charge repeated entries in full, even if a
/// later transfer plan can coalesce them.
pub fn admit_lfs_batch(
    access: TransferAccess,
    policy: BatchPolicy,
    batch: Batch<'_>,
) -> Result<BatchUsage, BatchError> {
    policy.authorize(access, batch.operation)?;
    let (budget, exceeded) = policy.budget()?;
    if !matches!(batch.transfers, None | Some(["basic"])) {
        return Err(BatchError::UnsupportedTransfer);
    }
    if batch.objects.is_empty() || batch.objects.len() > policy.max_objects {
        return Err(BatchError::InvalidCount);
    }

    let mut total_bytes = 0_u64;
    for (index, object) in batch.objects.iter().enumerate() {
        let digest = Digest::from_hex(object.oid).map_err(|_| BatchError::InvalidOid)?;
        if digest.0 == [0; 32] {
            return Err(BatchError::InvalidOid);
        }
        if object.size > policy.max_object_bytes || (object.size == 0) != (object.oid == EMPTY_OID)
        {
            return Err(BatchError::InvalidSize);
        }
        total_bytes = total_bytes
            .checked_add(object.size)
            .filter(|&total| total <= budget)
            .ok_or(exceeded)?;
        // At most 100 entries of 64 bytes each. Avoid a per-request allocation.
        if batch
            .objects
            .iter()
            .take(index)
            .any(|previous| previous.oid == object.oid && previous.size != object.size)
        {
            return Err(BatchError::InvalidSize);
        }
    }
    Ok(BatchUsage {
        objects: batch.objects.len(),
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_lfs_quota_guard::Grant;
    use setjoin_contracts::{
        authority::AuthorityKey,
        ids::{ActorId, Generation, SpaceId},
    };
    use BatchError::*;

    const ABC: BatchObject<'static> = BatchObject {
        oid: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        size: 3,
    };
    const EMPTY: BatchObject<'static> = BatchObject {
        oid: EMPTY_OID,
        size: 0,
    };
    const UPLOAD: Batch<'static> = Batch {
        operation: Operation::Upload,
        transfers: Some(&["basic"]),
        objects: &[ABC],
    };
    const DOWNLOAD: Batch<'static> = Batch {
        operation: Operation::Download,
        transfers: None,
        ..UPLOAD
    };

    fn fixture() -> (TransferAccess, BatchPolicy) {
        let repo = RepoScope {
            tenant_id: 7,
            space_id: SpaceId::new(11).unwrap(),
        };
        let request = AuthorityKey {
            actor: ActorId::new(9).unwrap(),
            scope: ResourceScope::Drive(repo.space_id),
            generation: Generation(2),
        };
        let access = TransferAccess {
            repo,
            request,
            current: Some(Grant {
                tenant_id: repo.tenant_id,
                authority: request,
                can_upload: true,
                can_download: true,
            }),
            now_secs: 1,
        };
        let policy = BatchPolicy {
            scope: repo,
            tenant: ByteQuota {
                limit_bytes: 16,
                used_bytes: 7,
                reserved_bytes: 3,
            },
            max_objects: 2,
            max_object_bytes: 3,
            max_batch_bytes: 6,
        };
        (access, policy)
    }

    #[test]
    fn scope_and_live_grant_precede_all_diagnostics() {
        let (access, mut policy) = fixture();
        policy.max_objects = 0;
        let malformed = Batch {
            transfers: Some(&["private"]),
            objects: &[],
            ..UPLOAD
        };
        let deny = |a, p| assert_eq!(admit_lfs_batch(a, p, malformed), Err(Denied));
        let mut bad = access;
        bad.repo.tenant_id += 1;
        deny(bad, policy);
        bad = access;
        bad.repo.space_id = SpaceId::new(12).unwrap();
        deny(bad, policy);
        bad = access;
        bad.current.as_mut().unwrap().tenant_id += 1;
        deny(bad, policy);
        bad = access;
        bad.request.actor = ActorId::new(10).unwrap();
        deny(bad, policy);
        bad = access;
        bad.request.generation = Generation(1);
        deny(bad, policy);
        bad.request.generation = Generation(0);
        bad.current.as_mut().unwrap().authority = bad.request;
        deny(bad, policy);
        for scope in [
            ResourceScope::User(access.request.actor),
            ResourceScope::Drive(SpaceId::new(12).unwrap()),
        ] {
            bad = access;
            bad.request.scope = scope;
            bad.current.as_mut().unwrap().authority = bad.request;
            deny(bad, policy);
        }
        bad = access;
        bad.current = None;
        deny(bad, policy);
        for tenant_id in [0, -1] {
            policy.scope.tenant_id = tenant_id;
            bad = access;
            bad.repo = policy.scope;
            bad.current.as_mut().unwrap().tenant_id = tenant_id;
            deny(bad, policy);
        }
    }

    #[test]
    fn read_and_write_are_independent_and_checked_before_quota() {
        let (mut reader, policy) = fixture();
        let mut writer = reader;
        reader.current.as_mut().unwrap().can_upload = false;
        writer.current.as_mut().unwrap().can_download = false;
        let usage = Ok(BatchUsage {
            objects: 1,
            total_bytes: 3,
        });
        assert_eq!(admit_lfs_batch(writer, policy, UPLOAD), usage);
        assert_eq!(admit_lfs_batch(reader, policy, DOWNLOAD), usage);
        let mut over = policy;
        over.tenant.used_bytes = u64::MAX;
        for p in [policy, over] {
            assert_eq!(admit_lfs_batch(reader, p, UPLOAD), Err(Denied));
            assert_eq!(admit_lfs_batch(writer, p, DOWNLOAD), Err(Denied));
        }
    }

    #[test]
    fn rejects_out_of_range_policy_instead_of_clamping() {
        let (access, p) = fixture();
        let invalid =
            |policy| assert_eq!(admit_lfs_batch(access, policy, UPLOAD), Err(InvalidPolicy));
        for max_objects in [0, MAX_BATCH_OBJECTS + 1] {
            invalid(BatchPolicy { max_objects, ..p });
        }
        for max_object_bytes in [0, MAX_OBJECT_BYTES + 1] {
            invalid(BatchPolicy {
                max_object_bytes,
                ..p
            });
        }
        for max_batch_bytes in [0, MAX_BATCH_CONTENT_BYTES + 1] {
            invalid(BatchPolicy {
                max_batch_bytes,
                ..p
            });
        }
        let mut zero = p;
        zero.tenant.limit_bytes = 0;
        invalid(zero);
    }

    #[test]
    fn only_basic_is_allowed_and_denials_are_opaque() {
        let (access, policy) = fixture();
        for transfers in [
            &[][..],
            &[""],
            &["BASIC"],
            &["basic\n"],
            &["basic", "basic"],
            &["basic", "ssh"],
            &["private/path", "basic"],
        ] {
            let batch = Batch {
                transfers: Some(transfers),
                ..UPLOAD
            };
            let error = admit_lfs_batch(access, policy, batch).unwrap_err();
            assert_eq!(format!("{error:?}"), "UnsupportedTransfer");
        }
    }

    #[test]
    fn validates_original_sha256_spelling_and_empty_content() {
        let (access, policy) = fixture();
        let check = |object: BatchObject<'_>| {
            admit_lfs_batch(
                access,
                policy,
                Batch {
                    objects: &[object],
                    ..DOWNLOAD
                },
            )
        };
        for oid in [
            ABC.oid.to_ascii_uppercase(),
            format!("sha256:{}", ABC.oid),
            "0".repeat(64),
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
            format!("{}\u{202e}", "a".repeat(61)),
            format!("{}\0", "a".repeat(63)),
            "private/path".to_owned(),
        ] {
            let error = check(BatchObject { oid: &oid, ..ABC }).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidOid");
        }
        assert_eq!(
            check(EMPTY),
            Ok(BatchUsage {
                objects: 1,
                total_bytes: 0
            })
        );
        assert_eq!(check(BatchObject { size: 1, ..EMPTY }), Err(InvalidSize));
        for size in [0, 4, u64::MAX] {
            assert_eq!(check(BatchObject { size, ..ABC }), Err(InvalidSize));
        }
    }

    #[test]
    fn counts_and_charges_every_wire_entry_at_inclusive_limits() {
        let (access, mut p) = fixture();
        let check = |policy, objects| admit_lfs_batch(access, policy, Batch { objects, ..UPLOAD });
        assert_eq!(check(p, &[]), Err(InvalidCount));
        assert_eq!(check(p, &[ABC, ABC, EMPTY]), Err(InvalidCount));
        assert_eq!(
            check(p, &[ABC, BatchObject { size: 2, ..ABC }]),
            Err(InvalidSize)
        );
        assert_eq!(
            check(p, &[ABC, ABC]),
            Ok(BatchUsage {
                objects: 2,
                total_bytes: 6
            })
        );
        p.max_batch_bytes = 5;
        assert_eq!(check(p, &[ABC, ABC]), Err(BatchTooLarge));
        p.tenant.reserved_bytes += 2;
        assert_eq!(check(p, &[ABC, ABC]), Err(QuotaExceeded));
        p.max_objects = MAX_BATCH_OBJECTS;
        assert!(check(p, &[EMPTY; MAX_BATCH_OBJECTS]).is_ok());
        assert_eq!(check(p, &[EMPTY; MAX_BATCH_OBJECTS + 1]), Err(InvalidCount));
    }

    #[test]
    fn hard_content_caps_apply_even_with_unlimited_headroom() {
        let (access, mut policy) = fixture();
        policy.tenant.limit_bytes = u64::MAX;
        policy.max_objects = MAX_BATCH_OBJECTS;
        policy.max_object_bytes = MAX_OBJECT_BYTES;
        policy.max_batch_bytes = MAX_BATCH_CONTENT_BYTES;
        let full = BatchObject {
            size: MAX_OBJECT_BYTES,
            ..ABC
        };
        let mut objects = [full; 11];
        objects[10] = BatchObject {
            oid: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            size: MAX_BATCH_CONTENT_BYTES - 10 * MAX_OBJECT_BYTES,
        };
        let check = |objects: &[BatchObject<'_>]| {
            admit_lfs_batch(
                access,
                policy,
                Batch {
                    objects,
                    ..DOWNLOAD
                },
            )
        };
        assert_eq!(
            check(&objects),
            Ok(BatchUsage {
                objects: 11,
                total_bytes: MAX_BATCH_CONTENT_BYTES,
            })
        );
        objects[10].size += 1;
        assert_eq!(check(&objects), Err(BatchTooLarge));
        objects[0].size += 1;
        assert_eq!(check(&objects), Err(InvalidSize));
    }

    #[test]
    fn exhausted_and_overcommitted_tenants_fail_without_wrapping() {
        let (access, mut policy) = fixture();
        for (used_bytes, reserved_bytes) in [
            (u64::MAX, 0),
            (u64::MAX, 1),
            (1, u64::MAX),
            (u64::MAX - 3, 1),
        ] {
            policy.tenant = ByteQuota {
                limit_bytes: u64::MAX,
                used_bytes,
                reserved_bytes,
            };
            assert_eq!(
                admit_lfs_batch(access, policy, DOWNLOAD),
                Err(QuotaExceeded)
            );
        }
        policy.tenant.reserved_bytes = 0;
        assert!(admit_lfs_batch(access, policy, DOWNLOAD).is_ok());
        policy.tenant.limit_bytes = 1;
        assert_eq!(admit_lfs_batch(access, policy, UPLOAD), Err(QuotaExceeded));
    }
}
