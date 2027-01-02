//! In-memory Git LFS admission for one tenant. Share the guard across all
//! repositories and actors in the accounting period. Each repository pays
//! once per OID. Each admitted download consumes its full transfer size.
//! Supply live grants and server time, never client assertions. The caller
//! owns storage and must recheck authority and quota at atomic publication.
#![forbid(unsafe_code)]

use crate::{
    git_blob_gc_plan::BlobDigest,
    git_pack_delta_guard::RepoScope,
    lfs_multipart_plan::MAX_TTL_SECS,
    lfs_pointer::{Operation, EMPTY_OID, MAX_OBJECT_BYTES},
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{Digest, SpaceId},
};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;

pub const MAX_RESERVATIONS: usize = 4_096;
pub const MAX_OBJECTS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    InvalidPolicy,
    Denied,
    InvalidOid,
    InvalidSize,
    ConflictingSize,
    QuotaExceeded,
    CapacityExceeded,
    Overflow,
    ClockRollback,
    Expired,
    SizeMismatch,
    HashMismatch,
}

#[derive(Debug, Clone, Copy)]
pub struct QuotaPolicy {
    pub tenant_id: i64,
    pub storage_limit_bytes: u64,
    pub download_limit_bytes: u64,
    pub ttl_secs: u64,
}

/// Independently resolved for this actor, repository and operation.
/// For downloads, include visibility of the requested object in can_download.
#[derive(Debug, Clone, Copy)]
pub struct Grant {
    pub tenant_id: i64,
    pub authority: AuthorityKey,
    pub can_upload: bool,
    pub can_download: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct TransferAccess {
    pub repo: RepoScope,
    pub request: AuthorityKey,
    /// None means revoked, missing or unavailable.
    pub current: Option<Grant>,
    pub now_secs: u64,
}

impl TransferAccess {
    fn authorize(self, tenant_id: i64, operation: Operation) -> Result<(), QuotaError> {
        let grant = self.current.ok_or(QuotaError::Denied)?;
        let allowed = match operation {
            Operation::Upload => grant.can_upload,
            Operation::Download => grant.can_download,
        };
        if !allowed
            || self.repo.tenant_id != tenant_id
            || grant.tenant_id != tenant_id
            || self.request.scope != ResourceScope::Drive(self.repo.space_id)
            || self.request.generation.0 == 0
            || self.request.check_current(grant.authority).is_err()
        {
            return Err(QuotaError::Denied);
        }
        Ok(())
    }
}

type ObjectKey = (SpaceId, BlobDigest);

/// Opaque receipt for this guard. Never use it in place of a fresh grant.
/// With fixed TTL a replacement after expiry always has a later deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    repo: RepoScope,
    owner: AuthorityKey,
    oid: BlobDigest,
    size: u64,
    expires_at_secs: u64,
}

impl Reservation {
    pub fn expires_at_secs(&self) -> u64 {
        self.expires_at_secs
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum UploadDecision {
    Reserved(Reservation),
    AlreadyStored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub used_bytes: u64,
    pub reserved_bytes: u64,
    pub downloaded_bytes: u64,
}

pub struct LfsQuotaGuard {
    policy: QuotaPolicy,
    used_bytes: u64,
    downloaded_bytes: u64,
    last_now_secs: u64,
    pending: HashMap<ObjectKey, Reservation>,
    stored: HashMap<ObjectKey, u64>,
}

fn parse_object(oid: &str, size: u64) -> Result<BlobDigest, QuotaError> {
    // LfsPointer normalizes case. Check the original wire OID instead.
    let digest = Digest::from_hex(oid).map_err(|_| QuotaError::InvalidOid)?.0;
    if digest == [0; 32] {
        return Err(QuotaError::InvalidOid);
    }
    if size > MAX_OBJECT_BYTES || (size != 0 && oid == EMPTY_OID) {
        return Err(QuotaError::InvalidSize);
    }
    // The basic LFS transfer permits an empty object, with exactly one OID.
    if size == 0 {
        verify(digest, 0, b"")?;
    }
    Ok(digest)
}

fn verify(oid: BlobDigest, size: u64, content: &[u8]) -> Result<(), QuotaError> {
    if u64::try_from(content.len()) != Ok(size) {
        return Err(QuotaError::SizeMismatch);
    }
    let actual: BlobDigest = Sha256::digest(content).into();
    if actual != oid {
        return Err(QuotaError::HashMismatch);
    }
    Ok(())
}

fn charge(used: u64, reserved: u64, size: u64, limit: u64) -> Result<u64, QuotaError> {
    let total = used
        .checked_add(reserved)
        .and_then(|n| n.checked_add(size))
        .ok_or(QuotaError::Overflow)?;
    if total > limit {
        return Err(QuotaError::QuotaExceeded);
    }
    Ok(total)
}

impl LfsQuotaGuard {
    /// Initial usage covers charges outside this empty object inventory.
    /// Only objects committed through this guard become downloadable here.
    pub fn new(
        policy: QuotaPolicy,
        used_bytes: u64,
        downloaded_bytes: u64,
    ) -> Result<Self, QuotaError> {
        if policy.tenant_id <= 0
            || policy.storage_limit_bytes == 0
            || policy.download_limit_bytes == 0
            || used_bytes > policy.storage_limit_bytes
            || downloaded_bytes > policy.download_limit_bytes
            || !(1..=MAX_TTL_SECS).contains(&policy.ttl_secs)
        {
            return Err(QuotaError::InvalidPolicy);
        }
        Ok(Self {
            policy,
            used_bytes,
            downloaded_bytes,
            last_now_secs: 0,
            pending: HashMap::new(),
            stored: HashMap::new(),
        })
    }

    /// Trusted tenant maintenance. Drop only pending charges, never blobs.
    /// A clock rollback cannot revive an expired receipt.
    pub fn expire(&mut self, tenant_id: i64, now_secs: u64) -> Result<(), QuotaError> {
        if tenant_id != self.policy.tenant_id {
            return Err(QuotaError::Denied);
        }
        if now_secs < self.last_now_secs {
            return Err(QuotaError::ClockRollback);
        }
        // Reject an unrepresentable deadline before advancing the clock or sweeping.
        if now_secs.checked_add(self.policy.ttl_secs).is_none() {
            return Err(QuotaError::Overflow);
        }
        // With a positive TTL, new receipts outlive the current clock tick.
        if now_secs > self.last_now_secs {
            self.pending.retain(|_, r| r.expires_at_secs > now_secs);
            self.last_now_secs = now_secs;
        }
        Ok(())
    }

    /// Snapshot as of the last sweep. Derive the reserved total from bounded
    /// live receipts so that retries, expiry and completion cannot drift.
    pub fn usage(&self) -> Result<Usage, QuotaError> {
        let reserved_bytes = self.pending.values().try_fold(0u64, |n, r| {
            n.checked_add(r.size).ok_or(QuotaError::Overflow)
        })?;
        Ok(Usage {
            used_bytes: self.used_bytes,
            reserved_bytes,
            downloaded_bytes: self.downloaded_bytes,
        })
    }

    fn admit(&mut self, access: TransferAccess, op: Operation) -> Result<(), QuotaError> {
        access.authorize(self.policy.tenant_id, op)?;
        self.expire(access.repo.tenant_id, access.now_secs)
    }

    /// A retry by the same live owner returns the original fixed deadline.
    /// An in-flight object is never evidence of a successful upload.
    pub fn reserve_upload(
        &mut self,
        access: TransferAccess,
        oid: &str,
        size: u64,
    ) -> Result<UploadDecision, QuotaError> {
        self.admit(access, Operation::Upload)?;
        let oid = parse_object(oid, size)?;
        let key = (access.repo.space_id, oid);
        if let Some(&stored_size) = self.stored.get(&key) {
            if stored_size != size {
                return Err(QuotaError::ConflictingSize);
            }
            return Ok(UploadDecision::AlreadyStored);
        }
        if let Some(&receipt) = self.pending.get(&key) {
            if receipt.owner != access.request {
                return Err(QuotaError::Denied);
            }
            if receipt.size != size {
                return Err(QuotaError::ConflictingSize);
            }
            return Ok(UploadDecision::Reserved(receipt));
        }

        charge(
            self.used_bytes,
            self.usage()?.reserved_bytes,
            size,
            self.policy.storage_limit_bytes,
        )?;
        let expires_at_secs = access
            .now_secs
            .checked_add(self.policy.ttl_secs)
            .ok_or(QuotaError::Overflow)?;
        // Leave a slot for every live reservation to complete.
        if self.pending.len() >= MAX_RESERVATIONS
            || self
                .stored
                .len()
                .checked_add(self.pending.len())
                .is_none_or(|n| n >= MAX_OBJECTS)
        {
            return Err(QuotaError::CapacityExceeded);
        }
        self.pending
            .try_reserve(1)
            .map_err(|_| QuotaError::CapacityExceeded)?;
        let receipt = Reservation {
            repo: access.repo,
            owner: access.request,
            oid,
            size,
            expires_at_secs,
        };
        self.pending.insert(key, receipt);
        Ok(UploadDecision::Reserved(receipt))
    }

    /// Check the full staged bytes even on replay. A bad body is retryable
    /// until expiry and cannot release or consume someone else's charge.
    pub fn commit_upload(
        &mut self,
        access: TransferAccess,
        receipt: Reservation,
        content: &[u8],
    ) -> Result<(), QuotaError> {
        self.admit(access, Operation::Upload)?;
        if receipt.repo != access.repo || receipt.owner != access.request {
            return Err(QuotaError::Denied);
        }
        if access.now_secs >= receipt.expires_at_secs {
            return Err(QuotaError::Expired);
        }
        let key = (receipt.repo.space_id, receipt.oid);
        if self.stored.get(&key) == Some(&receipt.size) {
            return verify(receipt.oid, receipt.size, content);
        }
        if self.pending.get(&key) != Some(&receipt) {
            return Err(QuotaError::Denied);
        }
        verify(receipt.oid, receipt.size, content)?;
        let used = charge(
            self.used_bytes,
            0,
            receipt.size,
            self.policy.storage_limit_bytes,
        )?;
        self.stored
            .try_reserve(1)
            .map_err(|_| QuotaError::CapacityExceeded)?;
        self.stored.insert(key, receipt.size);
        self.pending.remove(&key);
        self.used_bytes = used;
        Ok(())
    }

    fn download_plan(
        &mut self,
        access: TransferAccess,
        oid: &str,
        size: u64,
    ) -> Result<(BlobDigest, u64), QuotaError> {
        self.admit(access, Operation::Download)?;
        let digest = parse_object(oid, size)?;
        if self.stored.get(&(access.repo.space_id, digest)) != Some(&size) {
            return Err(QuotaError::Denied);
        }
        let total = charge(
            self.downloaded_bytes,
            0,
            size,
            self.policy.download_limit_bytes,
        )?;
        Ok((digest, total))
    }

    /// Preflight before storage I/O. Read at most the declared size, rejecting
    /// any excess. The digest alone never authorizes delivery.
    pub fn check_download(
        &mut self,
        access: TransferAccess,
        oid: &str,
        size: u64,
    ) -> Result<BlobDigest, QuotaError> {
        self.download_plan(access, oid, size)
            .map(|(digest, _)| digest)
    }

    /// Recheck the live object grant and verify the entire bounded storage
    /// response before releasing any bytes. Never charge a failed read.
    pub fn download<'a>(
        &mut self,
        access: TransferAccess,
        oid: &str,
        size: u64,
        content: &'a [u8],
    ) -> Result<&'a [u8], QuotaError> {
        let (digest, total) = self.download_plan(access, oid, size)?;
        verify(digest, size, content)?;
        self.downloaded_bytes = total;
        Ok(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{ActorId, Generation};
    use QuotaError::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const POLICY: QuotaPolicy = QuotaPolicy {
        tenant_id: 7,
        storage_limit_bytes: 10,
        download_limit_bytes: 6,
        ttl_secs: 10,
    };

    fn access(space: i64, now_secs: u64) -> TransferAccess {
        let space_id = SpaceId::new(space).unwrap();
        let request = AuthorityKey {
            actor: ActorId::new(9).unwrap(),
            scope: ResourceScope::Drive(space_id),
            generation: Generation(2),
        };
        TransferAccess {
            repo: RepoScope {
                tenant_id: 7,
                space_id,
            },
            request,
            current: Some(Grant {
                tenant_id: 7,
                authority: request,
                can_upload: true,
                can_download: true,
            }),
            now_secs,
        }
    }

    fn reserve(guard: &mut LfsQuotaGuard, a: TransferAccess) -> Reservation {
        let UploadDecision::Reserved(r) = guard.reserve_upload(a, ABC, 3).unwrap() else {
            panic!("expected a reservation");
        };
        r
    }

    #[test]
    fn invalid_policy_or_snapshot_fails_at_construction() {
        for policy in [
            QuotaPolicy {
                tenant_id: 0,
                ..POLICY
            },
            QuotaPolicy {
                storage_limit_bytes: 0,
                ..POLICY
            },
            QuotaPolicy {
                download_limit_bytes: 0,
                ..POLICY
            },
            QuotaPolicy {
                ttl_secs: 0,
                ..POLICY
            },
            QuotaPolicy {
                ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                LfsQuotaGuard::new(policy, 0, 0),
                Err(InvalidPolicy)
            ));
        }
        for (used, downloaded) in [(11, 0), (0, 7)] {
            assert!(matches!(
                LfsQuotaGuard::new(POLICY, used, downloaded),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn canonical_oid_only_and_errors_never_reflect_input() {
        let mut guard = LfsQuotaGuard::new(POLICY, 0, 0).unwrap();
        let a = access(1, 0);
        for oid in [
            String::new(),
            ABC.to_uppercase(),
            format!("sha256:{ABC}"),
            "0".repeat(64),
            "g".repeat(64),
            "a".repeat(63),
            "a".repeat(65),
            "private/object".to_owned(),
            "unsafe://host".to_owned(),
        ] {
            let error = guard.reserve_upload(a, &oid, 3).unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidOid");
            assert_eq!(guard.check_download(a, &oid, 3), Err(InvalidOid));
        }
        for ch in [
            '\0', '\r', '\n', '\u{80}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}',
        ] {
            let oid = format!("{ch}{}", "a".repeat(64 - ch.len_utf8()));
            assert_eq!(guard.reserve_upload(a, &oid, 3), Err(InvalidOid));
        }
        assert_eq!(
            guard.reserve_upload(a, ABC, MAX_OBJECT_BYTES + 1),
            Err(InvalidSize)
        );
        assert_eq!(guard.check_download(a, ABC, u64::MAX), Err(InvalidSize));
        assert_eq!(guard.reserve_upload(a, ABC, 0), Err(HashMismatch));
        assert!(guard.pending.is_empty());
        let UploadDecision::Reserved(r) = guard.reserve_upload(a, EMPTY, 0).unwrap() else {
            panic!("expected an empty object reservation");
        };
        guard.commit_upload(a, r, b"").unwrap();
        assert_eq!(guard.download(a, EMPTY, 0, b""), Ok(b"".as_slice()));
    }

    #[test]
    fn nonzero_size_for_empty_oid_never_reserves_quota() -> Result<(), QuotaError> {
        let mut guard = LfsQuotaGuard::new(POLICY, 7, 0)?;
        let a = access(1, 1);
        let before = guard.usage()?;
        assert_eq!(guard.reserve_upload(a, EMPTY, 1), Err(InvalidSize));
        assert_eq!(guard.check_download(a, EMPTY, 1), Err(InvalidSize));
        assert_eq!(guard.usage()?, before);
        assert!(matches!(
            guard.reserve_upload(a, ABC, 3)?,
            UploadDecision::Reserved(_)
        ));
        Ok(())
    }

    #[test]
    fn exact_tenant_limit_includes_other_repositories_and_retries_are_free() {
        let mut guard = LfsQuotaGuard::new(POLICY, 4, 0).unwrap();
        let first = reserve(&mut guard, access(1, 1));
        let second = reserve(&mut guard, access(2, 2));
        assert_eq!(
            guard.reserve_upload(access(3, 2), ABC, 3),
            Err(QuotaExceeded)
        );
        let a = access(1, 5);
        assert_eq!(reserve(&mut guard, a), first);
        assert_eq!(first.expires_at_secs(), 11);
        assert_eq!(guard.reserve_upload(a, ABC, 4), Err(ConflictingSize));
        assert_eq!(guard.usage().unwrap().reserved_bytes, 6);
        guard.commit_upload(a, first, b"abc").unwrap();
        guard.commit_upload(a, first, b"abc").unwrap();
        assert_eq!(guard.commit_upload(a, first, b"xyz"), Err(HashMismatch));
        assert_eq!(
            guard.reserve_upload(a, ABC, 3),
            Ok(UploadDecision::AlreadyStored)
        );
        assert_eq!(guard.reserve_upload(a, ABC, 2), Err(ConflictingSize));
        assert_eq!(
            guard.usage().unwrap(),
            Usage {
                used_bytes: 7,
                reserved_bytes: 3,
                downloaded_bytes: 0
            }
        );
        guard.commit_upload(access(2, 5), second, b"abc").unwrap();
        assert_eq!(guard.usage().unwrap().used_bytes, 10);
        assert_eq!(guard.usage().unwrap().reserved_bytes, 0);
    }

    #[test]
    fn full_reservation_table_allows_retries_and_recovers_at_expiry() {
        let mut guard = LfsQuotaGuard::new(POLICY, 0, 0).unwrap();
        let limit = i64::try_from(MAX_RESERVATIONS).unwrap();
        let first = reserve(&mut guard, access(1, 0));
        for space in 2..=limit {
            assert!(matches!(
                guard.reserve_upload(access(space, 0), EMPTY, 0),
                Ok(UploadDecision::Reserved(_))
            ));
        }
        assert_eq!(reserve(&mut guard, access(1, 1)), first);
        assert_eq!(
            guard.reserve_upload(access(limit + 1, 1), ABC, 3),
            Err(CapacityExceeded)
        );
        let _new = reserve(&mut guard, access(limit + 1, 10));
        assert_eq!(guard.pending.len(), 1);
        assert_eq!(guard.usage().unwrap().reserved_bytes, 3);
    }

    #[test]
    fn arithmetic_overflow_never_admits_or_mutates_charges() {
        let policy = QuotaPolicy {
            storage_limit_bytes: u64::MAX,
            download_limit_bytes: u64::MAX,
            ..POLICY
        };
        let mut guard = LfsQuotaGuard::new(policy, u64::MAX - 3, u64::MAX - 2).unwrap();
        let a = access(1, 1);
        let r = reserve(&mut guard, a);
        assert_eq!(guard.reserve_upload(access(2, 1), ABC, 3), Err(Overflow));
        guard.commit_upload(a, r, b"abc").unwrap();
        assert_eq!(guard.download(a, ABC, 3, b"abc"), Err(Overflow));
        assert_eq!(guard.usage().unwrap().downloaded_bytes, u64::MAX - 2);
        assert_eq!(guard.reserve_upload(access(2, 1), ABC, 3), Err(Overflow));
        let mut fresh = LfsQuotaGuard::new(POLICY, 0, 0).unwrap();
        assert_eq!(
            fresh.reserve_upload(access(1, u64::MAX), ABC, 3),
            Err(Overflow)
        );
        assert!(fresh.pending.is_empty());
    }

    #[test]
    fn deadline_overflow_preserves_live_receipts_and_the_clock() -> Result<(), QuotaError> {
        let mut guard = LfsQuotaGuard::new(POLICY, 0, 0)?;
        let receipt = reserve(&mut guard, access(1, 1));
        assert_eq!(guard.expire(POLICY.tenant_id, u64::MAX), Err(Overflow));
        assert_eq!(
            guard.reserve_upload(access(2, u64::MAX), ABC, 3),
            Err(Overflow)
        );
        assert_eq!(guard.usage()?.reserved_bytes, 3);
        assert_eq!(reserve(&mut guard, access(1, 2)), receipt);
        guard.commit_upload(access(1, 3), receipt, b"abc")?;
        assert_eq!(guard.usage()?.used_bytes, 3);
        Ok(())
    }

    #[test]
    fn expiry_releases_only_abandoned_charges_and_fences_stale_completion() {
        let mut guard = LfsQuotaGuard::new(POLICY, 4, 0).unwrap();
        let stale = reserve(&mut guard, access(1, 0));
        let live = reserve(&mut guard, access(2, 1));
        assert_eq!(guard.expire(8, 50), Err(Denied));
        guard.expire(7, 9).unwrap();
        assert_eq!(guard.usage().unwrap().reserved_bytes, 6);
        guard.expire(7, 10).unwrap();
        guard.expire(7, 10).unwrap();
        assert_eq!(guard.usage().unwrap().reserved_bytes, 3);
        assert_eq!(
            guard.commit_upload(access(1, 9), stale, b"abc"),
            Err(ClockRollback)
        );
        let replacement = reserve(&mut guard, access(1, 10));
        assert_ne!(replacement, stale);
        assert_eq!(
            guard.commit_upload(access(1, 10), stale, b"abc"),
            Err(Expired)
        );
        guard.commit_upload(access(2, 10), live, b"abc").unwrap();
        // A new admission also sweeps expired reservations before checking quota.
        let _third = reserve(&mut guard, access(3, 20));
        assert_eq!(guard.usage().unwrap().used_bytes, 7);
        assert!(guard.check_download(access(2, 20), ABC, 3).is_ok());
        assert_eq!(guard.check_download(access(1, 20), ABC, 3), Err(Denied));
    }

    #[test]
    fn authorization_precedes_lookup_replay_and_cleanup() {
        let mut guard = LfsQuotaGuard::new(POLICY, 0, 0).unwrap();
        let a = access(1, 1);
        let receipt = reserve(&mut guard, a);
        let mut foreign = a;
        foreign.repo.tenant_id = 8;
        foreign.current.as_mut().unwrap().tenant_id = 8;
        let mut wrong_grant = a;
        wrong_grant.current.as_mut().unwrap().tenant_id = 8;
        let mut wrong_repo = a;
        wrong_repo.repo = access(2, 1).repo;
        let mut stale = a;
        stale.current.as_mut().unwrap().authority.generation = Generation(3);
        let mut invalid = a;
        invalid.request.generation = Generation(0);
        invalid.current.as_mut().unwrap().authority = invalid.request;
        let mut user = a;
        user.request.scope = ResourceScope::User(a.request.actor);
        user.current.as_mut().unwrap().authority = user.request;
        let mut impostor = a;
        impostor.request.actor = ActorId::new(10).unwrap();
        let revoked = TransferAccess { current: None, ..a };
        let denied = [
            foreign,
            wrong_grant,
            wrong_repo,
            stale,
            invalid,
            user,
            impostor,
            revoked,
        ];
        for mut bad in denied {
            bad.now_secs = 50;
            assert_eq!(guard.reserve_upload(bad, "bad", 0), Err(Denied));
            assert_eq!(guard.commit_upload(bad, receipt, b"abc"), Err(Denied));
        }
        for request in [impostor.request, stale.current.unwrap().authority] {
            let mut other = TransferAccess { request, ..a };
            other.current.as_mut().unwrap().authority = request;
            assert_eq!(guard.reserve_upload(other, ABC, 3), Err(Denied));
            assert_eq!(guard.commit_upload(other, receipt, b"abc"), Err(Denied));
        }
        assert_eq!(
            guard.commit_upload(access(2, 1), receipt, b"abc"),
            Err(Denied)
        );
        guard.commit_upload(a, receipt, b"abc").unwrap();
        for bad in denied {
            assert_eq!(guard.reserve_upload(bad, ABC, 3), Err(Denied));
            assert_eq!(guard.download(bad, ABC, 3, b"abc"), Err(Denied));
        }
        assert_eq!(guard.download(access(2, 1), ABC, 3, b"abc"), Err(Denied));
    }

    #[test]
    fn integrity_and_read_permission_are_rechecked_before_charging_delivery() {
        let mut guard = LfsQuotaGuard::new(POLICY, 0, 0).unwrap();
        let mut writer = access(1, 1);
        writer.current.as_mut().unwrap().can_download = false;
        let mut reader = access(1, 1);
        reader.current.as_mut().unwrap().can_upload = false;
        let r = reserve(&mut guard, writer);
        assert_eq!(guard.commit_upload(reader, r, b"abc"), Err(Denied));
        assert_eq!(guard.commit_upload(writer, r, b"ab"), Err(SizeMismatch));
        assert_eq!(guard.commit_upload(writer, r, b"abd"), Err(HashMismatch));
        assert_eq!(guard.check_download(reader, ABC, 3), Err(Denied));
        assert_eq!(guard.usage().unwrap().reserved_bytes, 3);
        guard.commit_upload(writer, r, b"abc").unwrap();
        assert_eq!(guard.reserve_upload(reader, ABC, 3), Err(Denied));
        assert_eq!(guard.check_download(reader, ABC, 2), Err(Denied));
        assert!(guard.check_download(reader, ABC, 3).is_ok());
        assert_eq!(guard.download(writer, ABC, 3, b"abc"), Err(Denied));
        assert_eq!(guard.download(reader, ABC, 3, b"abcd"), Err(SizeMismatch));
        assert_eq!(guard.download(reader, ABC, 3, b"abd"), Err(HashMismatch));
        assert_eq!(guard.usage().unwrap().downloaded_bytes, 0);
        for _ in 0..2 {
            assert_eq!(
                guard.download(reader, ABC, 3, b"abc"),
                Ok(b"abc".as_slice())
            );
        }
        assert_eq!(guard.check_download(reader, ABC, 3), Err(QuotaExceeded));
        assert_eq!(guard.download(reader, ABC, 3, b"abc"), Err(QuotaExceeded));
        assert_eq!(
            guard.usage().unwrap(),
            Usage {
                used_bytes: 3,
                reserved_bytes: 0,
                downloaded_bytes: 6
            }
        );
    }
}
